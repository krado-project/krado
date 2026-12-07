//! Per-peer connection task: `Hello` handshake, frame reader that answers data requests from
//! the node, writer with a byte-budgeted outgoing queue and `Ping`/`Pong` liveness.
//!
//! # Resource bounds (spec 06 §6.8)
//!
//! - **Outgoing:** messages are encoded when queued and the queue is budgeted in bytes, per
//!   peer ([`OUT_PEER_BYTES`]) and in total ([`OUT_TOTAL_BYTES`]). Messages up to
//!   [`SMALL_MESSAGE`] always fit (they are bounded by the queue length); larger ones are
//!   dropped when a budget is exhausted, and a peer whose queue is over budget is not served
//!   data requests until it has read what it asked for. `Ping` and `Pong` go ahead of queued
//!   data (D181).
//! - **Frames being received** (D181; F1, M4 of the 2026-11-15 audit): a payload above
//!   [`SMALL_FRAME`] holds twice its size against [`FRAMES_TOTAL_KIB`] (inbound peers also
//!   against [`FRAMES_INBOUND_KIB`]) while it is received and decoded ([`FrameBudget`]). A
//!   reply type above [`SMALL_FRAME`] is read only while the peer owes such a reply ([`Expect`]:
//!   our requests count what they ask for, replies settle it); otherwise its payload is
//!   discarded unread and it costs [`ban::UNSOLICITED`]. A `Tx`/`StemTx` larger than the
//!   largest valid transaction is discarded unread as wrong data, a `CompactBlock` larger than
//!   that of the largest valid block is oversized.
//! - **Incoming:** messages forwarded to the manager hold a permit for their size against a
//!   per-peer ([`IN_PEER_KIB`]) and a global ([`IN_TOTAL_KIB`]) budget from before they are
//!   decoded until the manager has processed them; a peer that exceeds its share stops being
//!   read.
//! - **Request rates:** `GetBlockData`, `GetWitness`, `GetBlockTxs` (and the other data
//!   requests) are rate-limited per peer with token buckets; a request that would wait longer
//!   than [`MAX_RATE_DELAY`] is dropped.
//! - **Serving witnesses** (D181; H7): under the node lock only the stored bytes of a block are
//!   copied ([`NetNode::serving_block`]); the requested witnesses are decoded without the lock,
//!   from a cache of recently served blocks ([`BlockCache`]); empty requests are answered
//!   without reading witnesses, and the bytes copied for uncached blocks count against a
//!   per-peer read budget.
//! - **Transactions** (D181; H2): `GetTx` is answered only for transactions announced to this
//!   peer (`InvTx`, the last [`ANNOUNCED_PER_PEER`]).
//! - **Snapshots:** manifests and nullifier chunks are served to at most
//!   [`MAX_SNAPSHOT_SERVED_PEERS`](kd_p2p::snapshot::MAX_SNAPSHOT_SERVED_PEERS) peers at once
//!   (the others get the empty reply); a slot is taken only by a reply with data, kept only by
//!   chunk replies and rotated ([`ServeSlots`], D181; H6); chain proofs and state vectors to
//!   anyone (06 §6.8).
//! - **Liveness:** a `Ping` not answered in time disconnects the peer only if nothing at all
//!   arrived from it meanwhile (D181; M6: a large reply over Tor delays the `Pong`).

use std::collections::VecDeque;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_core::types::{MAX_PROOF_BYTES, MAX_PROOFS_PER_WITNESS, Tx, Witness};
use kd_core::wire::Reader;
use kd_p2p::framing::{
    FrameAction, FrameBudget, FrameReader, FrameSizePolicy, FrameWriter, Received,
};
use kd_p2p::message::{BlockData, MAX_HEADERS, MAX_VALID_COMPACT_BLOCK_LEN, TxId, TxWithWitness};
use kd_p2p::snapshot::{
    MAX_SNAPSHOT_SERVED_PEERS, MAX_STATE_FIELDS, ServeSlots, Sigma, SnapshotManifest,
};
use kd_p2p::{
    ConnKind, FrameError, Framed, FramingConfig, HandshakeOptions, Hello, Message,
    MessageSizePolicy, MessageType, PeerStream, Services, handshake,
};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::AbortHandle;
use tokio::time::Instant;

use super::NetNode;
use super::ban::{self, BanKey};
use super::manager::{Event, PeerId};
use super::stats::{Counted, PeerTraffic};
use super::sync::witness_len;
use super::util::{BoundedSet, random_u64, with_node};
use crate::chain::BlockId;

/// Capacity of a peer's outgoing queue in messages.
pub(crate) const OUT_QUEUE: usize = 1024;
/// Capacity of a peer's queue of control messages (`Ping`, `Pong`), sent ahead of data.
const CTL_QUEUE: usize = 16;
/// Outgoing byte budget per peer.
pub(crate) const OUT_PEER_BYTES: usize = 64 * 1024 * 1024;
/// Outgoing byte budget of all peers together.
pub(crate) const OUT_TOTAL_BYTES: usize = 512 * 1024 * 1024;
/// Messages up to this size are always queued (bounded by [`OUT_QUEUE`]).
pub(crate) const SMALL_MESSAGE: usize = 64 * 1024;
/// Incoming budget per peer of messages waiting for the manager, in KiB (64 MiB).
pub(crate) const IN_PEER_KIB: u32 = 64 * 1024;
/// Incoming budget of all peers together, in KiB (512 MiB).
pub(crate) const IN_TOTAL_KIB: u32 = 512 * 1024;
/// Frames up to this size are neither budgeted nor gated by owed replies (D181): their memory
/// is bounded by the number of connections.
pub(crate) const SMALL_FRAME: u32 = 64 * 1024;
/// Budget of the frames being received from all peers, in KiB (256 MiB; a payload counts twice,
/// for the copy made while it is decoded).
pub(crate) const FRAMES_TOTAL_KIB: u32 = 256 * 1024;
/// The part of [`FRAMES_TOTAL_KIB`] inbound peers may hold, in KiB (128 MiB).
pub(crate) const FRAMES_INBOUND_KIB: u32 = 128 * 1024;
/// Transactions remembered per peer as announced to it (the only ones `GetTx` serves it, H2).
pub(crate) const ANNOUNCED_PER_PEER: usize = 4096;
/// Longest wait for a rate-limit token before a request is dropped.
pub(crate) const MAX_RATE_DELAY: Duration = Duration::from_secs(2);
/// A peer keeps its snapshot serving slot while it receives a chunk at least this often.
pub(crate) const SNAPSHOT_SLOT_IDLE: Duration = Duration::from_secs(60);
/// Stored bytes read for uncached served blocks per peer: burst and rate, in KiB (D181, H7).
const READ_BURST_KIB: u64 = 256 * 1024;
const READ_RATE_KIB: u64 = 64 * 1024;

/// Byte budget of one reply frame (leaves room for the message header).
const REPLY_BUDGET: usize = 32 * 1024 * 1024 - 1024;

/// Byte budget of the transactions answered to one `GetTx`.
pub(crate) const GET_TX_BUDGET: usize = 64 * 1024 * 1024;

/// Blocks kept in the witness cache.
const CACHE_BLOCKS: usize = 8;
/// Bytes kept in the witness cache.
const CACHE_BYTES: usize = 128 * 1024 * 1024;

/// A served block: its transactions and its stored witness body, decoded per request.
#[derive(Debug)]
pub(crate) struct CachedBlock {
    pub(crate) txs: Vec<Tx>,
    /// The stored witness body.
    wbytes: Vec<u8>,
    /// Byte range of every witness in `wbytes` (of a prefix, if the body is malformed).
    spans: Vec<(usize, usize)>,
    bytes: usize,
}

impl CachedBlock {
    /// The block of `txs` with the stored witness body `wbytes` (scanned, not decoded).
    pub(crate) fn new(txs: Vec<Tx>, wbytes: Vec<u8>) -> Self {
        let spans = witness_spans(&wbytes, txs.len());
        let bytes = txs
            .iter()
            .map(|t| t.encode().len())
            .fold(wbytes.len(), usize::saturating_add);
        Self {
            txs,
            wbytes,
            spans,
            bytes,
        }
    }

    /// The witness at `i`, decoded now.
    fn witness(&self, i: usize) -> Option<Witness> {
        let (a, b) = *self.spans.get(i)?;
        Witness::decode(self.wbytes.get(a..b)?).ok()
    }

    /// Number of transactions.
    fn len(&self) -> usize {
        self.txs.len()
    }

    /// A block of witnesses only (tests of paging).
    #[cfg(test)]
    fn from_witnesses(ws: &[Witness]) -> Self {
        let wbytes = kd_core::types::encode_witnesses(ws);
        let spans = witness_spans(&wbytes, ws.len());
        Self {
            txs: Vec::new(),
            bytes: wbytes.len(),
            wbytes,
            spans,
        }
    }
}

/// Byte ranges of the first `n` witnesses of a stored witness body, found without decoding
/// (allocating) them; stops at the first malformed one.
pub(crate) fn witness_spans(bytes: &[u8], n: usize) -> Vec<(usize, usize)> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::with_capacity(n.min(1 << 16));
    let max = usize::try_from(MAX_PROOF_BYTES).unwrap_or(usize::MAX);
    'witnesses: for _ in 0..n {
        let start = bytes.len() - r.remaining();
        let Ok(k) = r.u8() else {
            break;
        };
        if k == 0 || k > MAX_PROOFS_PER_WITNESS {
            break;
        }
        for _ in 0..k {
            if r.u8().is_err() || r.var_bytes("proof", max).is_err() {
                break 'witnesses;
            }
        }
        out.push((start, bytes.len() - r.remaining()));
    }
    out
}

/// Small LRU of [`CachedBlock`]s.
#[derive(Debug, Default)]
pub(crate) struct BlockCache {
    entries: VecDeque<(BlockId, Arc<CachedBlock>)>,
    bytes: usize,
}

impl BlockCache {
    pub(crate) fn get(&mut self, id: &BlockId) -> Option<Arc<CachedBlock>> {
        let i = self.entries.iter().position(|(k, _)| k == id)?;
        let e = self.entries.remove(i)?;
        let v = Arc::clone(&e.1);
        self.entries.push_back(e);
        Some(v)
    }

    pub(crate) fn insert(&mut self, id: BlockId, b: Arc<CachedBlock>) {
        if b.bytes > CACHE_BYTES || self.entries.iter().any(|(k, _)| *k == id) {
            return;
        }
        self.bytes = self.bytes.saturating_add(b.bytes);
        self.entries.push_back((id, b));
        while self.entries.len() > CACHE_BLOCKS || self.bytes > CACHE_BYTES {
            let Some((_, old)) = self.entries.pop_front() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(old.bytes);
        }
    }
}

/// State shared by the manager and every peer task.
#[derive(Debug)]
pub(crate) struct Shared {
    /// Bytes queued for sending, all peers.
    pub(crate) out_total: Arc<AtomicUsize>,
    /// Incoming budget of all peers (KiB permits).
    pub(crate) in_total: Arc<Semaphore>,
    /// Budget of frames being received, all peers (KiB permits, D181).
    pub(crate) frames_total: Arc<Semaphore>,
    /// The part of it inbound peers may hold (KiB permits).
    pub(crate) frames_inbound: Arc<Semaphore>,
    /// Recently served blocks.
    pub(crate) cache: Mutex<BlockCache>,
    /// Peers served snapshot data at the moment (06 §6.8).
    pub(crate) snapshot_slots: Mutex<ServeSlots<PeerId>>,
}

impl Default for Shared {
    fn default() -> Self {
        Self {
            out_total: Arc::new(AtomicUsize::new(0)),
            in_total: Arc::new(Semaphore::new(IN_TOTAL_KIB as usize)),
            frames_total: Arc::new(Semaphore::new(FRAMES_TOTAL_KIB as usize)),
            frames_inbound: Arc::new(Semaphore::new(FRAMES_INBOUND_KIB as usize)),
            cache: Mutex::new(BlockCache::default()),
            snapshot_slots: Mutex::new(ServeSlots::new(
                MAX_SNAPSHOT_SERVED_PEERS,
                SNAPSHOT_SLOT_IDLE,
            )),
        }
    }
}

impl Shared {
    /// The frame budget of a peer (06 §6.8, D181): the global pool, and for an inbound peer
    /// the inbound share as well.
    pub(crate) fn frame_budget(&self, inbound: bool) -> FrameBudget {
        let mut pools = vec![(Arc::clone(&self.frames_total), FRAMES_TOTAL_KIB)];
        if inbound {
            pools.push((Arc::clone(&self.frames_inbound), FRAMES_INBOUND_KIB));
        }
        FrameBudget {
            threshold: SMALL_FRAME,
            factor: 2,
            pools,
        }
    }
}

/// The reply types whose large frames are read only while owed ([`Expect`]).
const REPLIES: [MessageType; 12] = [
    MessageType::Peers,
    MessageType::PublicNodes,
    MessageType::Headers,
    MessageType::BlockData,
    MessageType::Witness,
    MessageType::BlockTxs,
    MessageType::Tx,
    MessageType::EpochProof,
    MessageType::ChainProof,
    MessageType::SnapshotManifest,
    MessageType::SnapshotChunk,
    MessageType::StateFields,
];

/// The replies a peer owes us (06 §6.8, D181): per reply type, the replies our requests asked
/// for (counted when the request is written) minus those received. A frame of a reply type above
/// [`SMALL_FRAME`] is read only while one is owed. Counts of requests that time out stay: a late
/// reply is still read.
#[derive(Debug, Default)]
pub(crate) struct Expect {
    owed: [AtomicU32; REPLIES.len()],
}

impl Expect {
    fn slot(ty: MessageType) -> Option<usize> {
        REPLIES.iter().position(|t| *t == ty)
    }

    /// The replies the request `msg` asks for.
    pub(crate) fn replies_to(msg: &Message) -> Vec<(MessageType, u32)> {
        let n = |len: usize| u32::try_from(len).unwrap_or(u32::MAX);
        match msg {
            Message::GetPeers => vec![(MessageType::Peers, 1), (MessageType::PublicNodes, 1)],
            Message::GetHeaders { .. } => vec![(MessageType::Headers, 1)],
            Message::GetBlockData(ids) => vec![(MessageType::BlockData, n(ids.len()))],
            Message::GetWitness { .. } => vec![(MessageType::Witness, 1)],
            Message::GetBlockTxs { .. } => vec![(MessageType::BlockTxs, 1)],
            Message::GetTx(w) => vec![(MessageType::Tx, n(w.len()))],
            Message::GetEpochProof(invs) => vec![(MessageType::EpochProof, n(invs.len()))],
            Message::GetChainProof(_) => vec![(MessageType::ChainProof, 1)],
            Message::GetSnapshotManifest { .. } => vec![(MessageType::SnapshotManifest, 1)],
            Message::GetSnapshotChunk { .. } => vec![(MessageType::SnapshotChunk, 1)],
            Message::GetStateFields { .. } => vec![(MessageType::StateFields, 1)],
            _ => Vec::new(),
        }
    }

    /// Our request asking for `n` replies of type `ty` is being sent.
    pub(crate) fn add(&self, ty: MessageType, n: u32) {
        if let Some(i) = Self::slot(ty) {
            let _ = self.owed[i].fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_add(n))
            });
        }
    }

    /// `n` replies of type `ty` arrived.
    pub(crate) fn settle(&self, ty: MessageType, n: u32) {
        if let Some(i) = Self::slot(ty) {
            let _ = self.owed[i].fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(n))
            });
        }
    }

    /// The replies of type `ty` owed now; `None` if `ty` is not a reply type.
    pub(crate) fn owed(&self, ty: MessageType) -> Option<u32> {
        Self::slot(ty).map(|i| self.owed[i].load(Ordering::Relaxed))
    }

    /// A message arrived: if it is a reply, it settles what it answers (`BlockNotFound` the
    /// `BlockData` of the blocks it names).
    pub(crate) fn received(&self, msg: &Message) {
        match msg {
            Message::BlockNotFound(list) => self.settle(
                MessageType::BlockData,
                u32::try_from(list.len()).unwrap_or(u32::MAX),
            ),
            m => self.settle(m.message_type(), 1),
        }
    }
}

/// The frame policy of a peer connection (06 §6.7, §6.8, D181): the message codec's limits,
/// a `CompactBlock` no larger than that of the largest valid block, and the frames discarded
/// unread (oversized transactions, large replies not owed).
pub(crate) struct PeerPolicy<'a> {
    pub(crate) expect: &'a Expect,
    /// Largest `Tx`/`StemTx` payload of a valid transaction.
    pub(crate) max_tx: u32,
}

impl FrameSizePolicy for PeerPolicy<'_> {
    fn classify_len(&self) -> usize {
        1
    }

    fn max_len(&self, head: &[u8]) -> u32 {
        let base = MessageSizePolicy.max_len(head);
        match head.first().copied().and_then(MessageType::from_u8) {
            Some(MessageType::CompactBlock) => {
                base.min(u32::try_from(MAX_VALID_COMPACT_BLOCK_LEN).unwrap_or(u32::MAX))
            }
            _ => base,
        }
    }

    fn action(&self, head: &[u8], len: u32) -> FrameAction {
        let Some(ty) = head.first().copied().and_then(MessageType::from_u8) else {
            return FrameAction::Keep;
        };
        if matches!(ty, MessageType::Tx | MessageType::StemTx) && len > self.max_tx {
            return FrameAction::Discard;
        }
        if len <= SMALL_FRAME {
            return FrameAction::Keep;
        }
        match self.expect.owed(ty) {
            Some(0) => FrameAction::Discard,
            _ => FrameAction::Keep,
        }
    }
}

/// The largest `Tx`/`StemTx` payload of a valid transaction: type byte, the largest
/// transaction, and a witness of the largest `WITNESS_MAX` (`witness_max`, counted like
/// [`witness_len`]) with room for its encoding.
pub(crate) fn max_tx_frame(witness_max: &[u64]) -> u32 {
    let w = witness_max.iter().copied().max().unwrap_or(0);
    let n = 1 + kd_p2p::message::MAX_TX_LEN + w + 64;
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// A stable 64-bit identity of a ban key (the snapshot slots' cooldown key).
pub(crate) fn key_hash(k: &BanKey) -> u64 {
    let mut h = DefaultHasher::new();
    k.hash(&mut h);
    h.finish()
}

/// Releases queued bytes when the frame is written or dropped.
#[derive(Debug)]
struct ByteGuard {
    n: usize,
    peer: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
}

impl Drop for ByteGuard {
    fn drop(&mut self) {
        self.peer.fetch_sub(self.n, Ordering::Relaxed);
        self.total.fetch_sub(self.n, Ordering::Relaxed);
    }
}

/// An encoded message waiting to be written.
#[derive(Debug)]
pub(crate) struct OutFrame {
    ty: MessageType,
    payload: Vec<u8>,
    /// Releases the queued bytes when the frame is written (or dropped).
    _guard: ByteGuard,
    /// The replies this request asks for ([`Expect`]).
    replies: Vec<(MessageType, u32)>,
}

/// The receiving side of a peer's outgoing queues.
#[derive(Debug)]
pub(crate) struct OutRx {
    data: mpsc::Receiver<OutFrame>,
    ctl: mpsc::Receiver<OutFrame>,
}

/// The sending side of a peer's outgoing queue, budgeted in bytes.
#[derive(Clone, Debug)]
pub(crate) struct OutQueue {
    tx: mpsc::Sender<OutFrame>,
    ctl: mpsc::Sender<OutFrame>,
    peer: Arc<AtomicUsize>,
    total: Arc<AtomicUsize>,
    peer_max: usize,
    total_max: usize,
    /// Replies the peer owes us.
    pub(crate) expect: Arc<Expect>,
    /// wtxids announced to the peer (`InvTx`): the only transactions `GetTx` serves it (H2).
    announced: Arc<Mutex<BoundedSet<TxId>>>,
}

impl OutQueue {
    pub(crate) fn new(total: Arc<AtomicUsize>, peer_max: usize, total_max: usize) -> (Self, OutRx) {
        let (tx, rx) = mpsc::channel(OUT_QUEUE);
        let (ctl, ctl_rx) = mpsc::channel(CTL_QUEUE);
        (
            Self {
                tx,
                ctl,
                peer: Arc::new(AtomicUsize::new(0)),
                total,
                peer_max,
                total_max,
                expect: Arc::default(),
                announced: Arc::new(Mutex::new(BoundedSet::new(ANNOUNCED_PER_PEER))),
            },
            OutRx {
                data: rx,
                ctl: ctl_rx,
            },
        )
    }

    /// Bytes queued for this peer.
    pub(crate) fn queued(&self) -> usize {
        self.peer.load(Ordering::Relaxed)
    }

    /// True if this peer's queue (or the global one) is over budget.
    pub(crate) fn over_budget(&self) -> bool {
        self.peer.load(Ordering::Relaxed) >= self.peer_max
            || self.total.load(Ordering::Relaxed) >= self.total_max
    }

    fn frame(&self, msg: &Message) -> Option<OutFrame> {
        let payload = msg.encode();
        let n = payload.len();
        let before_peer = self.peer.fetch_add(n, Ordering::Relaxed);
        let before_total = self.total.fetch_add(n, Ordering::Relaxed);
        let guard = ByteGuard {
            n,
            peer: Arc::clone(&self.peer),
            total: Arc::clone(&self.total),
        };
        if n > SMALL_MESSAGE
            && (before_peer.saturating_add(n) > self.peer_max
                || before_total.saturating_add(n) > self.total_max)
        {
            return None;
        }
        Some(OutFrame {
            ty: msg.message_type(),
            payload,
            _guard: guard,
            replies: Expect::replies_to(msg),
        })
    }

    /// `msg` was queued: remember the transactions it announces (H2).
    fn queued_msg(&self, msg: &Message) {
        if let Message::InvTx(invs) = msg
            && let Ok(mut a) = self.announced.lock()
        {
            for i in invs {
                a.insert(i.wtxid);
            }
        }
    }

    /// True if `wtxid` was announced to this peer (recently).
    pub(crate) fn announced(&self, wtxid: &TxId) -> bool {
        self.announced.lock().is_ok_and(|a| a.contains(wtxid))
    }

    /// Queue without waiting; false if dropped (budget, full queue or closed).
    pub(crate) fn try_send(&self, msg: &Message) -> bool {
        let ok = match self.frame(msg) {
            Some(f) => self.tx.try_send(f).is_ok(),
            None => false,
        };
        if ok {
            self.queued_msg(msg);
        }
        ok
    }

    /// Queue a control message (`Ping`, `Pong`) ahead of the data; false if dropped.
    pub(crate) fn try_send_ctl(&self, msg: &Message) -> bool {
        match self.frame(msg) {
            Some(f) => self.ctl.try_send(f).is_ok(),
            None => false,
        }
    }

    /// Queue, waiting for room in the queue (not for byte budget: an over-budget message is
    /// dropped and `Ok(false)` returned). `Err` if the writer stopped.
    pub(crate) async fn send(&self, msg: &Message) -> Result<bool, String> {
        match self.frame(msg) {
            Some(f) => {
                self.tx
                    .send(f)
                    .await
                    .map_err(|_| "writer stopped".to_owned())?;
                self.queued_msg(msg);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

/// A received message's hold on the incoming budgets (released when dropped).
#[derive(Debug)]
pub(crate) struct InPermit {
    _peer: OwnedSemaphorePermit,
    _total: OwnedSemaphorePermit,
}

/// Token bucket (integer milli-tokens).
#[derive(Debug)]
pub(crate) struct RateLimit {
    milli: u64,
    cap: u64,
    per_sec: u64,
    last: Instant,
}

impl RateLimit {
    pub(crate) fn new(cap: u64, per_sec: u64, now: Instant) -> Self {
        Self {
            milli: cap.saturating_mul(1000),
            cap,
            per_sec: per_sec.max(1),
            last: now,
        }
    }

    fn refill(&mut self, now: Instant) {
        let ms =
            u64::try_from(now.saturating_duration_since(self.last).as_millis()).unwrap_or(u64::MAX);
        self.milli = self
            .milli
            .saturating_add(ms.saturating_mul(self.per_sec))
            .min(self.cap.saturating_mul(1000));
        self.last = now;
    }

    /// Take `n` tokens now, or return how long to wait for them.
    pub(crate) fn take(&mut self, n: u64, now: Instant) -> Result<(), Duration> {
        self.refill(now);
        let want = n.min(self.cap).saturating_mul(1000);
        if self.milli >= want {
            self.milli -= want;
            return Ok(());
        }
        let deficit = want - self.milli;
        Err(Duration::from_millis(deficit.div_ceil(self.per_sec)))
    }

    /// Spend `n` tokens after the fact, down to an empty bucket (work whose size is known
    /// only once it is done).
    pub(crate) fn drain(&mut self, n: u64, now: Instant) {
        self.refill(now);
        self.milli = self.milli.saturating_sub(n.saturating_mul(1000));
    }

    /// Take `n` tokens, sleeping up to [`MAX_RATE_DELAY`]; false if the request must be
    /// dropped.
    pub(crate) async fn acquire(&mut self, n: u64) -> bool {
        match self.take(n, Instant::now()) {
            Ok(()) => true,
            Err(wait) if wait <= MAX_RATE_DELAY => {
                tokio::time::sleep(wait).await;
                self.take(n, Instant::now()).is_ok()
            }
            Err(_) => false,
        }
    }
}

/// Per-peer request rate limits.
#[derive(Debug)]
struct Limits {
    headers: RateLimit,
    block_data: RateLimit,
    witness: RateLimit,
    block_txs: RateLimit,
    tx: RateLimit,
    epoch: RateLimit,
    chain_proof: RateLimit,
    manifest: RateLimit,
    chunk: RateLimit,
    state_fields: RateLimit,
    /// Stored witness bytes copied for uncached served blocks, in KiB (H7).
    read: RateLimit,
}

impl Limits {
    /// The token buckets of 06 §6.8, from the protocol's one table
    /// ([`MessageType::request_rate`], F5 of the 2026-11-15 audit: the node kept a copy).
    fn new(now: Instant) -> Self {
        let bucket = |t: MessageType| {
            let (burst, rate) = t.request_rate().unwrap_or((1, 1));
            RateLimit::new(u64::from(burst), u64::from(rate), now)
        };
        Self {
            headers: bucket(MessageType::GetHeaders),
            block_data: bucket(MessageType::GetBlockData),
            witness: bucket(MessageType::GetWitness),
            block_txs: bucket(MessageType::GetBlockTxs),
            tx: bucket(MessageType::GetTx),
            epoch: bucket(MessageType::GetEpochProof),
            chain_proof: bucket(MessageType::GetChainProof),
            manifest: bucket(MessageType::GetSnapshotManifest),
            chunk: bucket(MessageType::GetSnapshotChunk),
            state_fields: bucket(MessageType::GetStateFields),
            read: RateLimit::new(READ_BURST_KIB, READ_RATE_KIB, now),
        }
    }
}

/// Everything a peer task needs.
pub(crate) struct PeerCtx<N> {
    pub(crate) id: PeerId,
    pub(crate) node: Arc<Mutex<N>>,
    pub(crate) events: mpsc::Sender<Event>,
    pub(crate) out: OutQueue,
    pub(crate) hello: Hello,
    pub(crate) history_allowed: bool,
    /// A Tor-zone connection: it carries stem transactions and addresses only, no data
    /// request is served on it (06 §6.8, D380).
    pub(crate) tor_zone: bool,
    pub(crate) kind: ConnKind,
    pub(crate) framing: FramingConfig,
    pub(crate) ping_interval: Duration,
    pub(crate) ping_timeout: Duration,
    pub(crate) shared: Arc<Shared>,
    pub(crate) in_peer: Arc<Semaphore>,
    pub(crate) witness_page_max: usize,
    /// Traffic counters of this connection.
    pub(crate) traffic: Arc<PeerTraffic>,
    /// The frame budget of this connection ([`Shared::frame_budget`]).
    pub(crate) budget: FrameBudget,
    /// Largest `Tx`/`StemTx` payload read ([`max_tx_frame`]).
    pub(crate) max_tx_frame: u32,
    /// The peer's identity for the snapshot slots' cooldown ([`key_hash`] of its ban key).
    pub(crate) slot_key: u64,
}

/// Outstanding `Ping`: nonce, send time, and since when (with the bytes received by then) the
/// peer's liveness is checked.
type PingState = Mutex<Option<(u64, Instant, Instant, u64)>>;

/// Aborts a task when dropped (the writer dies with the reader).
struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Return any serving slot even if the manager aborts the connection task.
struct ServingSlotOnDrop<'a>(&'a Mutex<ServeSlots<PeerId>>, PeerId);

impl Drop for ServingSlotOnDrop<'_> {
    fn drop(&mut self) {
        if let Ok(mut slots) = self.0.lock() {
            slots.release(self.1);
        }
    }
}

/// Runs a peer connection to completion and reports `Closed` to the manager.
pub(crate) async fn run<N: NetNode>(stream: PeerStream, rx: OutRx, ctx: PeerCtx<N>) {
    let id = ctx.id;
    let events = ctx.events.clone();
    let serving = ServingSlotOnDrop(&ctx.shared.snapshot_slots, id);
    if let Err(reason) = session(stream, rx, &ctx).await {
        tracing::debug!(peer = id, "connection closed: {reason}");
    }
    drop(serving);
    let _ = events.send(Event::Closed { peer: id }).await;
}

fn history_services(configured: Services, ready: bool) -> Services {
    if ready {
        configured | Services::HISTORY
    } else {
        Services(configured.bits() & !(Services::HISTORY | Services::ARCHIVE).bits())
    }
}

async fn session<N: NetNode>(
    stream: PeerStream,
    rx: OutRx,
    ctx: &PeerCtx<N>,
) -> Result<(), String> {
    // Snapshot replacement can invalidate HISTORY between manager events. Sample it
    // with the advertised tip, and do not let a configured archive bit override it.
    let (height, ready) = with_node(&ctx.node, |n| (n.tip().1, n.serves_history()))
        .await
        .ok_or_else(|| "node stopped".to_owned())?;
    let mut hello = ctx.hello.clone();
    hello.best_height = height;
    hello.services = history_services(hello.services, ctx.history_allowed && ready);
    let stream = Counted::new(stream, Arc::clone(&ctx.traffic));
    let mut framed = Framed::new(stream, ctx.framing.clone());
    let outcome = handshake(&mut framed, &hello, ctx.kind, &HandshakeOptions::default())
        .await
        .map_err(|e| format!("handshake: {e}"))?;
    ctx.events
        .send(Event::Ready {
            peer: ctx.id,
            hello: outcome.peer,
        })
        .await
        .map_err(|_| "manager stopped".to_owned())?;
    let (reader, writer) = framed.split();
    let ping: Arc<PingState> = Arc::new(Mutex::new(None));
    let writer_task = tokio::spawn(write_loop(
        writer,
        rx,
        Arc::clone(&ping),
        (ctx.ping_interval, ctx.ping_timeout),
        ctx.events.clone(),
        ctx.id,
        Arc::clone(&ctx.traffic),
        Arc::clone(&ctx.out.expect),
    ));
    let _guard = AbortOnDrop(writer_task.abort_handle());
    read_loop(reader, ctx, &ping).await
}

/// The peer's byte stream, counted.
type Stream = Counted<PeerStream>;

#[allow(clippy::too_many_arguments)]
async fn write_loop(
    mut w: FrameWriter<WriteHalf<Stream>>,
    mut rx: OutRx,
    ping: Arc<PingState>,
    (interval, timeout): (Duration, Duration),
    events: mpsc::Sender<Event>,
    id: PeerId,
    traffic: Arc<PeerTraffic>,
    expect: Arc<Expect>,
) {
    let check = (interval.min(timeout) / 2).max(Duration::from_millis(10));
    let mut tick = tokio::time::interval(check);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_ping = Instant::now();
    loop {
        let f = tokio::select! {
            biased;
            m = rx.ctl.recv() => match m {
                Some(f) => f,
                None => break,
            },
            m = rx.data.recv() => match m {
                Some(f) => f,
                None => break,
            },
            _ = tick.tick() => {
                let now = Instant::now();
                let outstanding = ping.lock().ok().and_then(|g| *g);
                match outstanding {
                    Some((nonce, sent, from, bytes))
                        if now.duration_since(from) > timeout =>
                    {
                        // No `Pong` in time: the peer is alive only if it is still sending
                        // (a large reply over Tor delays its `Pong`, M6).
                        let now_bytes = traffic.bytes_in();
                        if now_bytes > bytes {
                            if let Ok(mut g) = ping.lock() {
                                *g = Some((nonce, sent, now, now_bytes));
                            }
                            continue;
                        }
                        tracing::debug!(peer = id, "ping timeout");
                        break;
                    }
                    Some(_) => continue,
                    None if now.duration_since(last_ping) >= interval => {
                        let nonce = random_u64();
                        if let Ok(mut g) = ping.lock() {
                            *g = Some((nonce, now, now, traffic.bytes_in()));
                        }
                        last_ping = now;
                        let m = Message::Ping(nonce);
                        let payload = m.encode();
                        let r = w.write_frame(&payload).await;
                        match r {
                            Ok(()) => traffic.msg_out(m.message_type(), payload.len()),
                            Err(e) => {
                                tracing::debug!(peer = id, "write failed: {e}");
                                break;
                            }
                        }
                        continue;
                    }
                    None => continue,
                }
            }
        };
        // Count the replies before the request leaves, so that a fast reply is expected.
        for (t, n) in &f.replies {
            expect.add(*t, *n);
        }
        let r = w.write_frame(&f.payload).await;
        let (ty, len) = (f.ty, f.payload.len());
        drop(f);
        match r {
            Ok(()) => traffic.msg_out(ty, len),
            Err(FrameError::TooLarge { len, .. }) => {
                tracing::warn!(peer = id, "not sending a {len}-byte {ty:?}");
            }
            Err(e) => {
                tracing::debug!(peer = id, "write failed: {e}");
                break;
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), w.shutdown()).await;
    let _ = events.send(Event::Closed { peer: id }).await;
}

/// Whether a message type goes to the manager (holding incoming budget) rather than being
/// answered by the peer task.
fn forwarded(t: MessageType) -> bool {
    !(t.is_data_request() || matches!(t, MessageType::Ping | MessageType::Pong))
}

/// Takes the incoming budget of a `len`-byte message for the manager.
async fn in_permit<N>(ctx: &PeerCtx<N>, len: usize) -> Result<InPermit, String> {
    let kib = u32::try_from(len.div_ceil(1024)).unwrap_or(u32::MAX).max(1);
    let peer = Arc::clone(&ctx.in_peer)
        .acquire_many_owned(kib.min(IN_PEER_KIB))
        .await
        .map_err(|_| "budget closed".to_owned())?;
    let total = Arc::clone(&ctx.shared.in_total)
        .acquire_many_owned(kib.min(IN_TOTAL_KIB))
        .await
        .map_err(|_| "budget closed".to_owned())?;
    Ok(InPermit {
        _peer: peer,
        _total: total,
    })
}

async fn read_loop<N: NetNode>(
    mut reader: FrameReader<ReadHalf<Stream>>,
    ctx: &PeerCtx<N>,
    ping: &PingState,
) -> Result<(), String> {
    let mut limits = Limits::new(Instant::now());
    loop {
        let policy = PeerPolicy {
            expect: &ctx.out.expect,
            max_tx: ctx.max_tx_frame,
        };
        let (payload, frame_permit) =
            match reader.read_frame_budgeted(&policy, Some(&ctx.budget)).await {
                Ok(Received::Payload { payload, permit }) => (payload, permit),
                Ok(Received::Discarded { head, len }) => {
                    let ty = head.first().copied().and_then(MessageType::from_u8);
                    let n = usize::try_from(len).unwrap_or(usize::MAX);
                    if let Some(t) = ty {
                        ctx.traffic.msg_in(t, n);
                    }
                    match ty {
                        Some(t @ (MessageType::Tx | MessageType::StemTx)) => {
                            if t == MessageType::Tx {
                                ctx.out.expect.settle(t, 1);
                            }
                            misbehave(ctx, ban::WRONG_DATA, "transaction above WITNESS_MAX").await;
                        }
                        _ => misbehave(ctx, ban::UNSOLICITED, "unsolicited reply").await,
                    }
                    continue;
                }
                Err(FrameError::TooLarge { len, max }) => {
                    misbehave(ctx, ban::OVERSIZED, "oversized frame").await;
                    return Err(format!("oversized frame: {len} > {max}"));
                }
                Err(e) => return Err(e.to_string()),
            };
        let len = payload.len();
        // A message for the manager holds its incoming budget before it is decoded.
        let permit = match payload.first().copied().and_then(MessageType::from_u8) {
            Some(t) if forwarded(t) => Some(in_permit(ctx, len).await?),
            _ => None,
        };
        let msg = match Message::decode(&payload) {
            Ok(m) => m,
            Err(e) => {
                misbehave(ctx, ban::MALFORMED, "malformed message").await;
                return Err(format!("malformed message: {e}"));
            }
        };
        drop(payload);
        drop(frame_permit);
        ctx.out.expect.received(&msg);
        ctx.traffic.msg_in(msg.message_type(), len);
        handle(ctx, ping, &mut limits, msg, permit).await?;
    }
}

async fn misbehave<N>(ctx: &PeerCtx<N>, score: u32, reason: &'static str) {
    let _ = ctx
        .events
        .send(Event::Misbehaved {
            peer: ctx.id,
            score,
            reason,
        })
        .await;
}

async fn reply<N>(ctx: &PeerCtx<N>, msg: Message) -> Result<(), String> {
    if !ctx.out.send(&msg).await? {
        tracing::debug!(
            peer = ctx.id,
            "outgoing budget exhausted, dropping {:?}",
            msg.message_type()
        );
    }
    Ok(())
}

/// A stored block to serve, from the cache or the node (06 §6.8, D181; H7): under the node
/// lock only its transactions and, if `need(number of transactions)`, its stored witness bytes
/// are copied; the witnesses are scanned and decoded without the lock. `None` if it is not
/// held, its witnesses are pruned, `need` is false, or the peer's read budget is spent.
async fn served_block<N: NetNode>(
    ctx: &PeerCtx<N>,
    limits: &mut Limits,
    id: BlockId,
    need: impl Fn(usize) -> bool + Send + Sync + 'static,
) -> Option<Arc<CachedBlock>> {
    if let Some(b) = ctx.shared.cache.lock().ok()?.get(&id) {
        return need(b.len()).then_some(b);
    }
    // Copying a block's stored witnesses costs its size: within the peer's read budget.
    if !limits.read.acquire(1).await {
        return None;
    }
    let (txs, wbytes) = with_node(&ctx.node, move |n| n.serving_block(&id, &need))
        .await
        .flatten()?;
    let wbytes = wbytes?;
    let kib = u64::try_from(wbytes.len().div_ceil(1024)).unwrap_or(u64::MAX);
    limits.read.drain(kib, Instant::now());
    let b = tokio::task::spawn_blocking(move || Arc::new(CachedBlock::new(txs, wbytes)))
        .await
        .ok()?;
    if let Ok(mut c) = ctx.shared.cache.lock() {
        c.insert(id, Arc::clone(&b));
    }
    Some(b)
}

/// Answers requests from the node; forwards everything else to the manager.
async fn handle<N: NetNode>(
    ctx: &PeerCtx<N>,
    ping: &PingState,
    limits: &mut Limits,
    msg: Message,
    permit: Option<InPermit>,
) -> Result<(), String> {
    let is_request = msg.message_type().is_data_request();
    if is_request && ctx.tor_zone {
        // Blocks, headers, witnesses, transactions by id, epoch proofs, snapshots and history
        // are not served in the Tor zone (D380): dropped without penalty, as a request of the
        // other zone (node policy; an older peer may still ask).
        tracing::debug!(
            peer = ctx.id,
            "{:?} not served on a Tor-zone connection",
            msg.message_type()
        );
        return Ok(());
    }
    if is_request && ctx.out.over_budget() {
        // The peer is not reading what it asked for: serve nothing more for now.
        tracing::debug!(
            peer = ctx.id,
            queued = ctx.out.queued(),
            "outgoing queue over budget: request {:?} dropped",
            msg.message_type()
        );
        return Ok(());
    }
    match msg {
        Message::Ping(n) => {
            // Ahead of queued data, so that a busy connection still answers in time (M6); a
            // peer that floods `Ping`s without reading waits behind its data like before.
            if ctx.out.try_send_ctl(&Message::Pong(n)) {
                Ok(())
            } else {
                reply(ctx, Message::Pong(n)).await
            }
        }
        Message::Pong(n) => {
            if let Ok(mut g) = ping.lock()
                && let Some((nonce, sent, _, _)) = *g
                && nonce == n
            {
                ctx.traffic.set_rtt(sent.elapsed());
                *g = None;
            }
            Ok(())
        }
        Message::GetHeaders { locator, stop } => {
            if !limits.headers.acquire(1).await {
                return Ok(());
            }
            let hs = match with_node(&ctx.node, move |n| {
                n.headers_after(&locator, &stop, MAX_HEADERS)
            })
            .await
            {
                Some(Ok(headers)) => headers,
                Some(Err(error)) => {
                    tracing::warn!("local header serving failed: {error}");
                    return Ok(());
                }
                None => return Ok(()),
            };
            reply(ctx, Message::Headers(hs)).await
        }
        Message::GetBlockData(ids) => {
            if !limits.block_data.acquire(ids.len() as u64).await {
                return Ok(());
            }
            // Bodies not held are named in one `BlockNotFound` after the replies (06 §6.7,
            // D116); those left out because the queue is over budget get no answer.
            let mut missing = Vec::new();
            for id in ids {
                if ctx.out.over_budget() {
                    break;
                }
                let data = match with_node(&ctx.node, move |n| n.block_data(&id)).await {
                    Some(Ok(data)) => data,
                    Some(Err(error)) => {
                        tracing::warn!("local block serving failed: {error}");
                        return Ok(());
                    }
                    None => return Ok(()),
                };
                if let Some((header, body)) = data {
                    reply(
                        ctx,
                        Message::BlockData(Box::new(BlockData { header, body })),
                    )
                    .await?;
                } else {
                    missing.push(id);
                }
            }
            if missing.is_empty() {
                Ok(())
            } else {
                reply(ctx, Message::BlockNotFound(missing)).await
            }
        }
        Message::GetWitness { block_id, start } => {
            if !limits.witness.acquire(1).await {
                return Ok(());
            }
            // A page beyond the block's transactions is empty: nothing is read for it.
            let first = usize::try_from(start).unwrap_or(usize::MAX);
            let witnesses = match served_block(ctx, limits, block_id, move |n| first < n).await {
                Some(b) => page_witnesses(&b, first, ctx.witness_page_max),
                None => Vec::new(),
            };
            reply(
                ctx,
                Message::Witness {
                    block_id,
                    start,
                    witnesses,
                },
            )
            .await
        }
        Message::GetTx(wtxids) => {
            if !limits.tx.acquire(wtxids.len() as u64).await {
                return Ok(());
            }
            // Only transactions we announced to this peer (H2: otherwise anyone could probe
            // every node for a new transaction and find the first holder, the originator), and
            // only from the mempool: stem transactions are in the separate stem pool.
            let wtxids: Vec<TxId> = wtxids
                .into_iter()
                .filter(|w| ctx.out.announced(w))
                .collect();
            if wtxids.is_empty() {
                return Ok(());
            }
            let txs = with_node(&ctx.node, move |n| {
                let mut out = Vec::new();
                let mut used = 0usize;
                for w in &wtxids {
                    let Some(e) = n.mempool().get_by_wtxid(w) else {
                        continue;
                    };
                    used = used.saturating_add(witness_len(&e.witness));
                    if used > GET_TX_BUDGET {
                        break;
                    }
                    out.push(TxWithWitness {
                        tx: e.tx.clone(),
                        witness: e.witness.clone(),
                    });
                }
                out
            })
            .await
            .unwrap_or_default();
            for t in txs {
                reply(ctx, Message::Tx(Box::new(t))).await?;
            }
            Ok(())
        }
        Message::GetEpochProof(invs) => {
            if !limits.epoch.acquire(invs.len() as u64).await {
                return Ok(());
            }
            let proofs = with_node(&ctx.node, move |n| {
                invs.iter()
                    .filter_map(|inv| {
                        n.pending_epoch_proof(inv.epoch)
                            .filter(|e| kd_core::ids::epoch_proof_id(e) == inv.id)
                    })
                    .collect::<Vec<_>>()
            })
            .await
            .unwrap_or_default();
            for e in proofs {
                reply(ctx, Message::EpochProof(e)).await?;
            }
            Ok(())
        }
        Message::GetBlockTxs { block_id, indexes } => {
            if !limits.block_txs.acquire(1).await {
                return Ok(());
            }
            // An empty request, or one beyond the block's transactions, reads nothing (H7).
            let first = indexes
                .first()
                .map_or(usize::MAX, |i| usize::try_from(*i).unwrap_or(usize::MAX));
            let txs = if indexes.is_empty() {
                Vec::new()
            } else {
                match served_block(ctx, limits, block_id, move |n| first < n).await {
                    Some(b) => block_txs(&b, &indexes),
                    None => Vec::new(),
                }
            };
            reply(ctx, Message::BlockTxs { block_id, txs }).await
        }
        Message::GetChainProof(epoch) => {
            if !limits.chain_proof.acquire(1).await {
                return Ok(());
            }
            let proof = with_node(&ctx.node, move |n| n.chain_proof(epoch))
                .await
                .flatten();
            reply(ctx, Message::ChainProof { epoch, proof }).await
        }
        Message::GetSnapshotManifest { epoch, start } => {
            if !limits.manifest.acquire(1).await {
                return Ok(());
            }
            let now = std::time::Instant::now();
            let mut m = if slots(ctx, |s| s.may_serve(ctx.id, Some(ctx.slot_key), now)) {
                with_node(&ctx.node, move |n| n.snapshot_manifest(epoch, start))
                    .await
                    .unwrap_or_else(|| SnapshotManifest::unavailable(epoch, start))
            } else {
                slots(ctx, |s| {
                    s.refused(now);
                    true
                });
                SnapshotManifest::unavailable(epoch, start)
            };
            // A slot is taken only by a reply with data; manifests do not keep it (H6).
            if m.n_chunks > 0 && !slots(ctx, |s| s.serve(ctx.id, Some(ctx.slot_key), now, false)) {
                m = SnapshotManifest::unavailable(epoch, start);
            }
            reply(ctx, Message::SnapshotManifest(Box::new(m))).await
        }
        Message::GetSnapshotChunk { epoch, index } => {
            if !limits.chunk.acquire(1).await {
                return Ok(());
            }
            let empty = || kd_p2p::snapshot::SnapshotChunk {
                epoch,
                index,
                leaves: Vec::new(),
            };
            let now = std::time::Instant::now();
            let mut c = if slots(ctx, |s| s.may_serve(ctx.id, Some(ctx.slot_key), now)) {
                with_node(&ctx.node, move |n| n.snapshot_chunk(epoch, index))
                    .await
                    .unwrap_or_else(empty)
            } else {
                slots(ctx, |s| {
                    s.refused(now);
                    true
                });
                empty()
            };
            // Chunk replies with data keep the slot (H6).
            if !c.leaves.is_empty()
                && !slots(ctx, |s| s.serve(ctx.id, Some(ctx.slot_key), now, true))
            {
                c = empty();
            }
            reply(ctx, Message::SnapshotChunk(c)).await
        }
        Message::GetStateFields { block_id, n } => {
            if !limits.state_fields.acquire(1).await {
                return Ok(());
            }
            let n = usize::from(n).min(MAX_STATE_FIELDS);
            let fields =
                match with_node(&ctx.node, move |node| node.state_fields(&block_id, n)).await {
                    Some(Ok(fields)) => fields,
                    Some(Err(error)) => {
                        tracing::warn!("local state-field serving failed: {error}");
                        return Ok(());
                    }
                    None => return Ok(()),
                };
            let sigmas = fields
                .into_iter()
                .filter_map(|s| Sigma::from_bytes(s.encode()).ok())
                .collect();
            reply(ctx, Message::StateFields { block_id, sigmas }).await
        }
        other => {
            // Hold the message's size against the incoming budgets until the manager is done
            // (taken before it was decoded).
            let permit = match permit {
                Some(p) => p,
                None => in_permit(ctx, 1).await?,
            };
            ctx.events
                .send(Event::Message {
                    peer: ctx.id,
                    msg: other,
                    permit,
                })
                .await
                .map_err(|_| "manager stopped".to_owned())
        }
    }
}

/// Runs `f` on the shared snapshot slots (06 §6.8); false if they are unavailable.
fn slots<N>(ctx: &PeerCtx<N>, f: impl FnOnce(&mut ServeSlots<PeerId>) -> bool) -> bool {
    ctx.shared
        .snapshot_slots
        .lock()
        .is_ok_and(|mut s| f(&mut s))
}

/// Transactions of `indexes` (a prefix of them that fits into one reply frame), their
/// witnesses decoded now.
fn block_txs(b: &CachedBlock, indexes: &[u32]) -> Vec<TxWithWitness> {
    let mut out = Vec::new();
    let mut used = 0usize;
    for i in indexes {
        let i = usize::try_from(*i).unwrap_or(usize::MAX);
        let (Some(tx), Some(w)) = (b.txs.get(i), b.witness(i)) else {
            break;
        };
        used = used
            .saturating_add(tx.encode().len())
            .saturating_add(witness_len(&w));
        if used > REPLY_BUDGET && !out.is_empty() {
            break;
        }
        out.push(TxWithWitness {
            tx: tx.clone(),
            witness: w,
        });
    }
    out
}

/// Witnesses `start..` that fit into one reply frame (at least one if any exist), decoded now.
fn page_witnesses(b: &CachedBlock, start: usize, max: usize) -> Vec<Witness> {
    let mut out = Vec::new();
    let mut used = 0usize;
    for i in start..b.spans.len() {
        let Some((x, y)) = b.spans.get(i).copied() else {
            break;
        };
        used = used.saturating_add(y - x);
        if (used > REPLY_BUDGET || out.len() >= max) && !out.is_empty() {
            break;
        }
        let Some(w) = b.witness(i) else {
            break;
        };
        out.push(w);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use kd_core::types::Proof;

    #[tokio::test]
    async fn aborted_session_returns_its_snapshot_serving_slot() {
        use std::time::Instant;

        let slots = Arc::new(Mutex::new(ServeSlots::new(1, SNAPSHOT_SLOT_IDLE)));
        let (ready, waiting) = tokio::sync::oneshot::channel();
        let task = tokio::spawn({
            let slots = Arc::clone(&slots);
            async move {
                let _serving = ServingSlotOnDrop(&slots, 1);
                assert!(slots.lock().expect("slots").try_serve(1, Instant::now()));
                ready.send(()).expect("waiting for slot");
                std::future::pending::<()>().await;
            }
        });
        waiting.await.expect("first session obtained its slot");
        assert!(!slots.lock().expect("slots").try_serve(2, Instant::now()));
        task.abort();
        assert!(task.await.expect_err("task aborted").is_cancelled());
        assert!(slots.lock().expect("slots").try_serve(2, Instant::now()));
    }

    #[test]
    fn hello_history_services_follow_current_readiness() {
        let ordinary = Services::FULL | Services::SNAPSHOT | Services::ONION | Services::PUBLIC_RPC;
        let archive = ordinary | Services::ARCHIVE;
        assert_eq!(
            history_services(ordinary, true).bits(),
            (ordinary | Services::HISTORY).bits()
        );
        assert_eq!(
            history_services(archive, true).bits(),
            (archive | Services::HISTORY).bits()
        );
        assert_eq!(
            history_services(archive | Services::HISTORY, false).bits(),
            ordinary.bits()
        );
    }

    fn w(b: u8) -> Witness {
        Witness {
            proofs: vec![Proof {
                system_id: 1,
                bytes: vec![b],
            }],
        }
    }

    #[test]
    fn witness_pages_start_at_offset() {
        let b = CachedBlock::from_witnesses(&[w(0), w(1), w(2)]);
        assert_eq!(page_witnesses(&b, 1, usize::MAX), vec![w(1), w(2)]);
        assert_eq!(page_witnesses(&b, 1, 1), vec![w(1)]);
        assert_eq!(page_witnesses(&b, 0, 0), vec![w(0)]);
        assert!(page_witnesses(&b, 3, 9).is_empty());
        assert!(page_witnesses(&b, usize::MAX, 9).is_empty());
    }

    /// H7 (D181): served blocks keep their stored witness bytes and decode only the witnesses
    /// asked for; the scan of a body finds every witness's span without decoding it and stops
    /// at a malformed one.
    #[test]
    fn witness_spans_find_each_witness() {
        let ws = vec![w(7), w(8), w(9)];
        let bytes = kd_core::types::encode_witnesses(&ws);
        let spans = witness_spans(&bytes, 3);
        assert_eq!(spans.len(), 3);
        for (i, (a, b)) in spans.iter().enumerate() {
            assert_eq!(Witness::decode(&bytes[*a..*b]).expect("witness"), ws[i]);
        }
        assert_eq!(witness_spans(&bytes, 2).len(), 2);
        assert_eq!(witness_spans(&bytes[..bytes.len() - 1], 3).len(), 2);
        assert!(witness_spans(&[0], 1).is_empty());
    }

    /// F1/M4 (D181): a request counts the replies it asks for; replies settle them, a
    /// `BlockNotFound` the blocks it names; a large frame of a reply type is read only while
    /// one is owed, and oversized transactions and compact blocks are never read.
    #[test]
    fn large_replies_are_read_only_while_owed() {
        let e = Expect::default();
        let policy = PeerPolicy {
            expect: &e,
            max_tx: 400_000,
        };
        let big = SMALL_FRAME + 1;
        let head = |t: MessageType| [t.as_u8()];
        assert_eq!(
            policy.action(&head(MessageType::BlockData), big),
            FrameAction::Discard
        );
        assert_eq!(
            policy.action(&head(MessageType::BlockData), SMALL_FRAME),
            FrameAction::Keep
        );
        for (t, n) in Expect::replies_to(&Message::GetBlockData(vec![[1; 48], [2; 48]])) {
            e.add(t, n);
        }
        assert_eq!(e.owed(MessageType::BlockData), Some(2));
        assert_eq!(
            policy.action(&head(MessageType::BlockData), big),
            FrameAction::Keep
        );
        e.received(&Message::BlockNotFound(vec![[1; 48], [2; 48]]));
        assert_eq!(e.owed(MessageType::BlockData), Some(0));
        assert_eq!(
            policy.action(&head(MessageType::BlockData), big),
            FrameAction::Discard
        );
        // Unsolicited by design: a compact block is read up to the valid maximum, a stem
        // transaction up to the largest valid one.
        assert_eq!(
            policy.action(&head(MessageType::CompactBlock), big),
            FrameAction::Keep
        );
        assert_eq!(
            u64::from(policy.max_len(&head(MessageType::CompactBlock))),
            MAX_VALID_COMPACT_BLOCK_LEN
        );
        assert_eq!(
            policy.action(&head(MessageType::StemTx), 400_001),
            FrameAction::Discard
        );
        assert_eq!(
            policy.action(&head(MessageType::StemTx), 300_000),
            FrameAction::Keep
        );
        assert_eq!(e.owed(MessageType::CompactBlock), None);
    }

    #[test]
    fn outgoing_queue_is_budgeted_in_bytes() {
        let total = Arc::new(AtomicUsize::new(0));
        let big = Message::Witness {
            block_id: [0; 48],
            start: 0,
            witnesses: vec![Witness {
                proofs: vec![Proof {
                    system_id: 1,
                    bytes: vec![0; 300_000],
                }],
            }],
        };
        let (q, mut out_rx) = OutQueue::new(Arc::clone(&total), 1_000_000, 10_000_000);
        let rx = &mut out_rx.data;
        // Three ~300 kB messages fit, the fourth would exceed the 1 MB per-peer budget.
        assert!(q.try_send(&big));
        assert!(q.try_send(&big));
        assert!(q.try_send(&big));
        assert!(!q.try_send(&big));
        assert!(q.queued() < 1_000_000 && q.queued() > 900_000);
        // Small messages always fit.
        assert!(q.try_send(&Message::Ping(1)));
        assert!(!q.over_budget());
        // A second peer shares the global budget.
        let (q2, _rx2) = OutQueue::new(Arc::clone(&total), 10_000_000, 1_000_000);
        assert!(!q2.try_send(&big), "global budget exhausted");
        // Writing (receiving) a frame releases its bytes.
        drop(rx.try_recv().expect("frame"));
        assert!(q.try_send(&big));
        drop(out_rx);
        drop(q);
        drop(q2);
        assert_eq!(total.load(Ordering::Relaxed), 0);
    }

    /// F5 of the 2026-11-15 audit: the served request rates are the protocol's table.
    #[test]
    fn request_limits_follow_the_protocol_table() {
        let l = Limits::new(Instant::now());
        for (b, t) in [
            (&l.headers, MessageType::GetHeaders),
            (&l.block_data, MessageType::GetBlockData),
            (&l.witness, MessageType::GetWitness),
            (&l.block_txs, MessageType::GetBlockTxs),
            (&l.tx, MessageType::GetTx),
            (&l.epoch, MessageType::GetEpochProof),
            (&l.chain_proof, MessageType::GetChainProof),
            (&l.manifest, MessageType::GetSnapshotManifest),
            (&l.chunk, MessageType::GetSnapshotChunk),
            (&l.state_fields, MessageType::GetStateFields),
        ] {
            let (burst, rate) = t.request_rate().expect("a data request");
            assert_eq!(
                (b.cap, b.per_sec),
                (u64::from(burst), u64::from(rate)),
                "{t:?}"
            );
        }
    }

    #[test]
    fn rate_limits_refill_over_time() {
        let t0 = Instant::now();
        let mut r = RateLimit::new(10, 5, t0);
        assert!(r.take(10, t0).is_ok());
        let wait = r.take(5, t0).expect_err("empty");
        assert_eq!(wait, Duration::from_secs(1));
        assert!(r.take(5, t0 + Duration::from_secs(1)).is_ok());
        // Requests larger than the bucket cost the whole bucket.
        assert!(r.take(1000, t0 + Duration::from_secs(10)).is_ok());
        assert!(r.take(1, t0 + Duration::from_secs(10)).is_err());
    }

    #[test]
    fn block_cache_is_bounded() {
        let mut c = BlockCache::default();
        for i in 0..20u8 {
            c.insert([i; 48], Arc::new(CachedBlock::from_witnesses(&[w(i)])));
        }
        assert_eq!(c.entries.len(), CACHE_BLOCKS);
        assert!(c.get(&[0; 48]).is_none());
        assert!(c.get(&[19; 48]).is_some());
    }
}
