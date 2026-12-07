//! The manager task: peer table, connections, bans, sync (header-first, and from a snapshot:
//! [`snapsync`]), block / transaction / epoch-proof relay and Dandelion++.

mod snapsync;
mod tailproofs;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_consensus::params::{COINBASE_MATURITY, Params};
use kd_core::ids;
use kd_core::types::{EpochProof, Header, Witness};
use kd_p2p::dandelion::{Dandelion, Route};
use kd_p2p::handshake::{PROTOCOL_VERSION, PUBLIC_NODES_VERSION};
use kd_p2p::message::{
    CompactBlock, EpochProofInv, MAX_BLOCK_DATA_IDS, MAX_HEADERS, MAX_INV_TX, MAX_LOCATOR_IDS,
    MAX_PUBLIC_NODES, PeerAddr, TxId, TxInv, TxWithWitness,
};
use kd_p2p::{
    ConnKind, Direction, Hello, Listener, Message, PeerStream, Remote, Services, Transport,
    TransportError,
};
use ruint::aliases::U256;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;
use tracing::Instrument;

use super::addrbook::{self, AddrBook};
use super::ban::{self, BanKey, BanList, Score, canonical_ip, prefix_key};
use super::peer::{
    self, IN_PEER_KIB, InPermit, OUT_PEER_BYTES, OUT_TOTAL_BYTES, OutQueue, PeerCtx, SMALL_FRAME,
    Shared,
};
use super::prefill;
use super::pubnodes::PublicNodes;
use super::relay::{self, Partial, PartialSet};
use super::sync::{DataOutcome, Download, Fetch, NotFoundOutcome, WitnessOutcome, witness_len};
use super::util::{
    BoundedSet, OsRng, check_pow, random_below, random_u64, verify_epoch, verify_tx, with_node,
};
use super::zone::{RpcView, Zone};
use super::{Command, NetConfig, NetNode, PeerInfo, persist, unix_now};
use crate::chain::{BlockId, ChainError};
use crate::mempool::AdmitError;
use crate::node::{CHECKPOINT_REASON, NodeError, SubmitOutcome};

/// Local peer id.
pub(crate) type PeerId = u64;

/// Capacity of the event queue (peer tasks wait when it is full).
const EVENT_QUEUE: usize = 1024;
/// Remembered blocks / transactions per peer (announcement suppression).
const KNOWN_PER_PEER: usize = 4096;
/// Maximum outstanding `GetTx` / `GetEpochProof` entries.
const MAX_REQUESTS: usize = 50_000;
/// Recent verification durations kept for sampling (L8).
const VERIFY_SAMPLES: usize = 32;
/// Assumed verification time before any was measured (L8): a Q128 transaction proof verifies
/// in 87 / 110 ms (2→2 / 8→2, one thread, loaded 32-vCPU box) at the parameters of D384,
/// 191 / 263 ms there at 285 queries (D350), V1 in ~20 ms; 150 ms stays a safe upper guess.
const DEFAULT_VERIFY_TIME: Duration = Duration::from_millis(150);
/// Maximum outstanding `GetEpochProof` entries per peer (06 §6.3, D181; M3).
const MAX_EPOCH_REQUESTS_PER_PEER: usize = 16;
/// Maximum outstanding `GetTx` entries per peer (fewer if one reply cannot carry them,
/// [`max_tx_requests_per_peer`]).
const MAX_TX_REQUESTS_PER_PEER: usize = 256;
/// Proof verifications in flight per peer.
const MAX_VERIFY_PER_PEER: usize = 2;
/// Requested transactions of one peer waiting for verification.
const MAX_VERIFY_QUEUE: usize = 32;
/// Bytes of queued or launched relay proof inputs, all peers (D205).
const VERIFY_QUEUE_BYTES: usize = 128 * 1024 * 1024;
/// Outstanding `GetTx` entries per peer: as many as one `GetTx` reply carries
/// (`GET_TX_BUDGET` / largest `WITNESS_MAX`: 51 with Q128's 1.30 MB, 195 with V1's 0.34 MB),
/// at most [`MAX_TX_REQUESTS_PER_PEER`]; the rest would only time out (D350).
fn max_tx_requests_per_peer(witness_max: &[u64]) -> usize {
    let w = witness_max.iter().copied().max().unwrap_or(1).max(1);
    let n = u64::try_from(peer::GET_TX_BUDGET).unwrap_or(u64::MAX) / w;
    usize::try_from(n)
        .unwrap_or(usize::MAX)
        .clamp(1, MAX_TX_REQUESTS_PER_PEER)
}

/// Blocks submitted to the node per blocking call (under the node lock). Transaction proofs of a
/// block are verified one after another: a full block at the floor median (2·Z / 138 544 ≈ 57
/// Q128 proofs × 70–120 ms, D392) takes 4–7 s, so 4 blocks hold the lock about as long as 16
/// did with V1 (≈ 98 proofs × 20 ms each).
const SUBMIT_BATCH: usize = 4;
/// Longest chain extension announced block by block.
const MAX_ANNOUNCE: u64 = 8;
/// Minimum time between unsolicited header re-syncs with one peer.
const RESYNC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
/// Addresses in a `Peers` reply.
const PEERS_REPLY: usize = 250;
/// A learned onion address is relayed while its last verification (a completed handshake) is
/// younger than this (06 §6.8, D140).
const ONION_FRESH: Duration = Duration::from_secs(3 * 24 * 3600);
/// Feelers check a verified onion address again once its verification is this old.
const ONION_RECHECK: Duration = Duration::from_secs(24 * 3600);
/// The zones' state is written this often (and at shutdown).
const STATE_SAVE_INTERVAL: Duration = Duration::from_secs(600);
/// Address-book source group of onion addresses claimed by inbound peers in their `Hello`.
const ONION_INBOUND_SOURCE: &[u8] = b"onion-inbound";
/// Inbound peers protected from eviction because they recently delivered something useful.
const PROTECT_USEFUL: usize = 4;
/// Inbound peers protected from eviction because they are connected the longest.
const PROTECT_OLDEST: usize = 4;
/// Peers remembered per stem transaction as knowing that we hold it.
const MAX_STEM_KNOWERS: usize = 8;
/// Longest delay of a block completed from stem transactions (06 §6.3).
const MAX_STEM_DELAY: Duration = Duration::from_secs(5);
/// Compact blocks completed from stem transactions waiting for their time, at most; and
/// their bytes (a full set is bypassed: the block is submitted at once).
const MAX_DELAYED: usize = 4;
const MAX_DELAYED_BYTES: usize = 64 * 1024 * 1024;
/// Relayed transactions are not requested or verified while the node is more than this many
/// blocks behind the announcing peer or behind the checked headers it is downloading. A 1-byte
/// anchor is resolved against the node's own tip (03 §3.5): a transaction anchored near the
/// network's tip is then out of the node's window or, 157 or more blocks behind (window 100),
/// resolves to a wrong block, and its valid proof fails (which got honest peers banned).
const TX_RELAY_MAX_LAG: u64 = 9;
/// Pending announcements remembered per peer (06 §6.3, D181; M2): every peer that announced
/// a requested (or waiting) transaction is remembered, up to this many entries per peer, and
/// asked in turn if the requested peer does not answer.
const MAX_TX_ALTERNATES_PER_PEER: usize = 1024;

/// Events from peer tasks, the listener, dialers and verification tasks.
#[derive(Debug)]
pub(crate) enum Event {
    /// An inbound connection; [`Remote::Onion`] if it came through our onion service.
    Accepted {
        stream: PeerStream,
    },
    Dialed {
        dial: Dial,
        result: Result<PeerStream, String>,
    },
    Ready {
        peer: PeerId,
        hello: Hello,
    },
    Message {
        peer: PeerId,
        msg: Message,
        permit: InPermit,
    },
    Misbehaved {
        peer: PeerId,
        score: u32,
        reason: &'static str,
    },
    Closed {
        peer: PeerId,
    },
    TxChecked {
        from: PeerId,
        inv: TxInv,
        stem: bool,
        result: Result<(), NodeError>,
        /// How long the check took (sampled for the delay of L8).
        took: Duration,
        slot: OwnedSemaphorePermit,
    },
    EpochChecked {
        from: PeerId,
        inv: EpochProofInv,
        result: Result<(), NodeError>,
        slot: OwnedSemaphorePermit,
    },
    HeadersChecked(Box<HeadersChecked>),
    /// A check of the snapshot sync finished ([`snapsync`]).
    Snap(Box<snapsync::SnapEvent>),
    /// Fetched epoch proofs of a tail block were checked ([`tailproofs`]).
    TailProofs(Box<tailproofs::Checked>),
    /// A held block is due ([`Manager::wake_at`]).
    Wake,
}

/// Result of checking a `Headers` batch off the manager.
#[derive(Debug)]
pub(crate) struct HeadersChecked {
    peer: PeerId,
    /// Parent of the first header.
    parent: BlockId,
    /// How the batch attached: `Some(n)`: after the first `n` entries of the peer's
    /// low-work chain.
    presync_keep: Option<usize>,
    /// Cumulative work at `parent`.
    base_work: U256,
    /// Height of the stored block the chain attaches to.
    base_height: u64,
    headers: Vec<Header>,
    /// Work of each valid header (a prefix of `headers`).
    works: Vec<U256>,
    error: Option<NodeError>,
    /// The reply was a full batch (more may follow).
    full: bool,
    /// Owns the shared header-job slot even if the peer is gone.
    slot: OwnedSemaphorePermit,
}

/// How an outbound connection is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Via {
    /// Plain TCP (clearnet addresses only).
    Direct,
    /// Through the Tor SOCKS5 proxy (onion and clearnet addresses).
    Tor,
    /// Through the plain SOCKS5 proxy of [`NetConfig::proxy`] (clearnet addresses only; a
    /// clearnet-zone connection under every clearnet rule, D381).
    Proxy,
}

impl Via {
    /// The network a connection made this way runs over.
    fn kind(self) -> ConnKind {
        match self {
            Via::Direct | Via::Proxy => ConnKind::Clearnet,
            Via::Tor => ConnKind::Tor,
        }
    }

    /// Whether `a` can be reached this way.
    fn reaches(self, a: &PeerAddr) -> bool {
        match (self, a) {
            (Via::Direct | Via::Proxy, PeerAddr::Anon(_)) => false,
            (
                Via::Direct | Via::Tor | Via::Proxy,
                PeerAddr::Ipv4 { .. } | PeerAddr::Ipv6 { .. },
            )
            | (Via::Tor, PeerAddr::Anon(_)) => true,
        }
    }
}

/// What an outbound connection is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    /// A peer like any other (also every inbound connection).
    Full,
    /// A feeler (D140): closed once the handshake completed.
    Feeler,
    /// A seed (D178): only its address lists are fetched, then it is closed.
    Seed,
}

/// An outbound connection target.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Dial {
    addr: PeerAddr,
    via: Via,
}

#[derive(Debug)]
struct Peer {
    direction: Direction,
    kind: ConnKind,
    remote: Remote,
    ban_key: BanKey,
    /// Remote IP of a direct connection.
    ip: Option<IpAddr>,
    /// Inbound through our onion service.
    anon_inbound: bool,
    /// The connection runs over Tor end to end: inbound through our onion service or outbound
    /// to an onion address. Only such connections carry onion addresses (06 §6.8, D140).
    onion_path: bool,
    /// The connection's network zone (06 §6.8, D177): Tor if `onion_path`, else clearnet.
    /// Everything the peer teaches us goes into this zone's tables, and everything we tell it
    /// comes from them.
    zone: Zone,
    /// A feeler: closed once the handshake completed (D140).
    feeler: bool,
    /// A seed connection: used only to fetch the seed's address lists, then closed (D178).
    seed: bool,
    dial: Option<Dial>,
    local_addr: Option<SocketAddr>,
    out: OutQueue,
    task: AbortHandle,
    ready: bool,
    best_height: u64,
    /// Services the peer announced in `Hello`.
    services: Services,
    score: Score,
    connected: Instant,
    last_useful: Option<Instant>,
    known_blocks: BoundedSet<BlockId>,
    known_txs: BoundedSet<TxId>,
    /// The one untagged wire request, including a request whose lane has retired.
    header_wire: Option<HeaderWire>,
    /// Outstanding `GetHeaders` in the normal header lane.
    headers_since: Option<Instant>,
    /// Cursor of the last request, kept without the dropped response on local saturation.
    headers_from: Option<BlockId>,
    headers_retry: bool,
    /// A timed-out `GetHeaders` whose late reply is still accepted until then.
    headers_late_until: Option<Instant>,
    /// A `Headers` batch is being checked.
    headers_checking: bool,
    next_resync: Instant,
    /// Header sync paused because the download queue was full: resume after this id.
    sync_resume: Option<BlockId>,
    /// Checked headers of a branch that does not (yet) have more work than the best chain:
    /// `(id, header, cumulative work)`, oldest first.
    presync: Vec<(BlockId, Header, U256)>,
    /// Height of the stored block `presync` attaches to (through queued headers, maybe).
    presync_base: u64,
    /// Cumulative work of the parent of the first header of `presync`.
    presync_base_work: U256,
    getpeers_sent: bool,
    got_peers: bool,
    answered_getpeers: bool,
    /// Protocol version the peer announced in `Hello`.
    version: u32,
    /// Our `Hello` on this connection set `PUBLIC_RPC` (the connection runs over the network
    /// of our public RPC endpoint, 06 §6.8).
    advertises_rpc: bool,
    /// The peer's `RpcEndpoint` was received.
    got_rpc_endpoint: bool,
    /// The peer's `PublicNodes` was received.
    got_public_nodes: bool,
    /// Proof verifications in flight.
    verifying: usize,
    /// Admitted relay work waiting for a verification slot.
    verify_queue: VecDeque<QueuedProof>,
    /// Outstanding `GetTx` entries.
    tx_requested: usize,
    /// Fluff-phase announcements waiting for their per-peer delay (L4).
    inv_queue: Vec<TxInv>,
    /// Our `GetTx` entries it left unanswered since it last delivered one (M2: such peers are
    /// asked last).
    tx_unanswered: u32,
    /// Traffic counters of the connection.
    traffic: Arc<super::stats::PeerTraffic>,
    /// Bytes received by then, sampled about once a second (liveness of a busy peer, M6).
    rx_samples: VecDeque<(Instant, u64)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeaderLane {
    Normal(u64),
    Snapshot(u64),
}

#[derive(Clone, Copy, Debug)]
struct HeaderWire {
    lane: HeaderLane,
    expires: Instant,
}

impl HeaderWire {
    fn new(lane: HeaderLane, sent: Instant, timeout: Duration) -> Self {
        let expires = sent.checked_add(timeout.saturating_mul(2)).unwrap_or(sent);
        Self { lane, expires }
    }

    fn applies(self, current: Option<HeaderLane>, now: Instant) -> bool {
        current == Some(self.lane) && now <= self.expires
    }
}

#[derive(Debug)]
struct QueuedTx {
    tx: TxWithWitness,
    inv: TxInv,
    stem: bool,
    bytes: OwnedSemaphorePermit,
}

#[derive(Debug)]
enum QueuedProof {
    Tx(Box<QueuedTx>),
    Epoch {
        proof: EpochProof,
        inv: EpochProofInv,
        bytes: OwnedSemaphorePermit,
    },
}

impl QueuedProof {
    fn fluff_id(&self) -> Option<TxId> {
        match self {
            Self::Tx(job) if !job.stem => Some(job.inv.wtxid),
            _ => None,
        }
    }
}

/// At most one runnable entry per live peer. Re-enqueue at the back after a turn.
#[derive(Default)]
struct VerifyReady {
    order: VecDeque<PeerId>,
    members: HashSet<PeerId>,
}

impl VerifyReady {
    fn push(&mut self, peer: PeerId) {
        if self.members.insert(peer) {
            self.order.push_back(peer);
        }
    }

    fn pop(&mut self) -> Option<PeerId> {
        let peer = self.order.pop_front()?;
        self.members.remove(&peer);
        Some(peer)
    }

    fn remove(&mut self, peer: PeerId) {
        if self.members.remove(&peer) {
            self.order.retain(|p| *p != peer);
        }
    }

    fn next_turn(&mut self, budget: &VerifyBudget) -> Option<(PeerId, OwnedSemaphorePermit)> {
        if self.order.is_empty() {
            return None;
        }
        let slot = budget.start()?;
        Some((self.pop()?, slot))
    }
}

/// Budgets owned by relay work, not by the connection that delivered it.
struct VerifyBudget {
    bytes: Arc<Semaphore>,
    slots: Arc<Semaphore>,
}

impl VerifyBudget {
    fn new(bytes: usize, slots: usize) -> Self {
        Self {
            bytes: Arc::new(Semaphore::new(bytes)),
            slots: Arc::new(Semaphore::new(slots.min(Semaphore::MAX_PERMITS))),
        }
    }

    fn reserve_bytes(&self, bytes: usize) -> Option<OwnedSemaphorePermit> {
        let n = u32::try_from(bytes.max(1)).ok()?;
        Arc::clone(&self.bytes).try_acquire_many_owned(n).ok()
    }

    fn start(&self) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.slots).try_acquire_owned().ok()
    }
}

struct Manager<N: NetNode> {
    cfg: NetConfig,
    params: Params,
    node: Arc<Mutex<N>>,
    pow: Arc<N::Pow>,
    verify_sem: Arc<Semaphore>,
    verify_budget: VerifyBudget,
    verify_ready: VerifyReady,
    transport: Transport,
    events_tx: mpsc::Sender<Event>,
    shared: Arc<Shared>,
    stats: Arc<super::stats::NetStats>,
    tip_tx: watch::Sender<BlockId>,
    peers: HashMap<PeerId, Peer>,
    next_id: PeerId,
    /// Per-zone state: address book, public RPC endpoints, bans (06 §6.8, D177).
    zones: [ZoneState; 2],
    /// Recently disconnected peers, still scored by their keys (H3, D181).
    tombstones: ban::Tombstones,
    /// Verification back-off per key (H3, D181).
    backoff: ban::Backoff,
    /// Next time the zones' state is written ([`STATE_SAVE_INTERVAL`]).
    next_save: Instant,
    /// Dials in progress that are seed contacts (D178).
    seed_dials: HashSet<Dial>,
    dialing: HashSet<Dial>,
    /// Dials in progress that are feelers (D140).
    feelers: HashSet<Dial>,
    /// Time of the next feeler.
    next_feeler: Instant,
    own_listen: Option<SocketAddr>,
    download: Download,
    /// Bound retained normal and snapshot header check jobs independently of their peers.
    header_slots: Arc<Semaphore>,
    /// Snapshot sync (05 §5.10, 06 §6.9).
    snap: snapsync::Snap,
    #[cfg(test)]
    test_fields_checks: usize,
    #[cfg(test)]
    test_snapshot_install_attempts: usize,
    /// `HISTORY` download of the bodies below the base.
    history: snapsync::HistoryFetch,
    /// Background fetch of the epoch proofs of tail blocks (D115).
    tail_proofs: tailproofs::TailProofFetch,
    /// A snapshot sync that found no usable data is tried again at this time.
    snap_retry_at: Option<Instant>,
    compact: PartialSet,
    compact_late: BoundedSet<(PeerId, BlockId)>,
    /// Compact blocks completed from stem transactions without a round trip, submitted only
    /// at their time (spec 06 §6.3, D55).
    delayed: HashMap<BlockId, (Instant, Partial)>,
    tip: (BlockId, u64),
    tip_work: U256,
    /// Last tip announced to peers.
    announced: (BlockId, u64),
    tx_requests: HashMap<TxId, (PeerId, Instant)>,
    /// For a requested or waiting wtxid, the other peers that announced it
    /// ([`MAX_TX_ALTERNATES_PER_PEER`]).
    tx_alternates: HashMap<TxId, Vec<PeerId>>,
    /// Entries of each peer in `tx_alternates`.
    alt_counts: HashMap<PeerId, usize>,
    /// wtxids announced only by inbound peers so far, requested at the given time unless an
    /// outbound peer announces them first (M2; [`NetConfig::inbound_tx_delay`]).
    tx_wait: HashMap<TxId, Instant>,
    expired_requests: BoundedSet<(PeerId, TxId)>,
    epoch_requests: HashMap<EpochProofInv, (PeerId, Instant)>,
    /// wtxids of refused transactions, not requested again until the tip changes (spec 06
    /// §6.3; Bitcoin Core's `recentRejects`).
    rejects: BoundedSet<TxId>,
    /// Dandelion++ state of every stem transaction, own and relayed: with `tx_proxy_only` its
    /// relays are outbound Tor connections, so that a relay cannot tell own transactions from
    /// relayed ones (06 §6.3, D181; M1).
    dandelion: Dandelion,
    /// Own transactions waiting for a stem relay.
    held: Vec<TxId>,
    /// Transactions in the stem phase (held in the node's stem pool), with the peers that
    /// know we hold them: the peer that sent it to us as `StemTx` and the stem relays we
    /// sent it to (spec 06 §6.3). Only towards these peers may the node act on a stem
    /// transaction (not re-download it for a block, not request it when announced).
    stem: HashMap<TxId, Vec<PeerId>>,
    /// wtxids of transactions received in the fluff phase and waiting for or under proof
    /// verification (not requested again when announced meanwhile).
    verifying_txs: HashSet<TxId>,
    /// Own transactions.
    own: BoundedSet<TxId>,
    /// Durations of recent successful transaction verifications (L8).
    verify_times: VecDeque<Duration>,
    /// Matching fluffed copies whose simulated verification delay has not ended (L8).
    delayed_fluffs: Vec<(Instant, TxInv, PeerId)>,
    /// Earliest time of the next "no clearnet-zone peer" warning (D380).
    next_no_blocks_warn: Instant,
    /// Own transactions of a `tx_proxy_only` node re-sent after their embargo expired, with
    /// the Tor-zone relays that had them (06 §6.3, D380).
    restemmed: HashMap<TxId, Vec<PeerId>>,
    /// Longest low-work header chain kept per peer.
    presync_max: usize,
    /// Deepest fork worth following (blocks below the tip).
    horizon: u64,
    start: Instant,
}

/// What the node knows and keeps in one network zone (06 §6.8, D177): nothing in it is
/// served to a peer of the other zone.
#[derive(Debug)]
struct ZoneState {
    /// Addresses of the zone (IP addresses in the clearnet zone, onion addresses in the Tor
    /// zone).
    book: AddrBook,
    /// Public RPC endpoints of other nodes learned in the zone (06 §6.8, D136).
    pubnodes: PublicNodes,
    /// Bans and discouragements of peers of the zone.
    bans: BanList,
    /// The outbound peers of the last run, dialled first once (H8, D181).
    anchors: Vec<PeerAddr>,
    /// No seed of the zone is contacted before then (D178).
    next_seed: Instant,
}

impl ZoneState {
    fn new() -> Self {
        Self {
            book: AddrBook::new(random_u64()),
            pubnodes: PublicNodes::default(),
            bans: BanList::default(),
            anchors: Vec::new(),
            next_seed: Instant::now(),
        }
    }
}

/// Everything the manager starts with.
pub(crate) struct Setup<N: NetNode> {
    pub(crate) cfg: NetConfig,
    pub(crate) stats: Arc<super::stats::NetStats>,
    pub(crate) node: Arc<Mutex<N>>,
    pub(crate) transport: Transport,
    pub(crate) listener: Option<Listener>,
    pub(crate) onion_listener: Option<Listener>,
    pub(crate) cmd_rx: mpsc::Receiver<Command>,
    pub(crate) tip_tx: watch::Sender<BlockId>,
    pub(crate) params: Params,
    pub(crate) pow: Arc<N::Pow>,
}

/// Starts the manager (and the accept loops) and returns its task.
pub(crate) fn spawn<N: NetNode>(s: Setup<N>) -> JoinHandle<()> {
    let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
    let own_listen = s.listener.as_ref().map(Listener::local_addr);
    let mut accepts = Vec::new();
    if let Some(l) = s.listener {
        accepts.push(tokio::spawn(accept_loop(l, events_tx.clone())));
    }
    if let Some(l) = s.onion_listener {
        accepts.push(tokio::spawn(accept_loop(l, events_tx.clone())));
    }
    let tip = *s.tip_tx.borrow();
    let cfg = s.cfg;
    let p = &s.params;
    let horizon = p
        .anchor_window
        .max(COINBASE_MATURITY)
        .max(p.epoch_len.saturating_mul(2));
    let presync_max = usize::try_from(horizon)
        .unwrap_or(usize::MAX)
        .saturating_add(2 * MAX_HEADERS);
    let download = Download::with_limits(
        cfg.max_pending_headers,
        super::sync::MAX_BUFFERED_BYTES,
        p.witness_max,
    );
    let mut m = Manager {
        dandelion: Dandelion::new(cfg.dandelion.clone()),
        verify_sem: Arc::new(Semaphore::new(cfg.verify_threads.max(1))),
        verify_budget: VerifyBudget::new(
            VERIFY_QUEUE_BYTES,
            cfg.verify_threads.max(1).saturating_add(MAX_VERIFY_QUEUE),
        ),
        verify_ready: VerifyReady::default(),
        zones: [ZoneState::new(), ZoneState::new()],
        tombstones: ban::Tombstones::default(),
        backoff: ban::Backoff::default(),
        next_save: Instant::now() + STATE_SAVE_INTERVAL,
        seed_dials: HashSet::new(),
        params: s.params,
        node: s.node,
        pow: s.pow,
        transport: s.transport,
        events_tx,
        shared: Arc::new(Shared::default()),
        stats: s.stats,
        tip_tx: s.tip_tx,
        peers: HashMap::new(),
        next_id: 1,
        dialing: HashSet::new(),
        feelers: HashSet::new(),
        next_feeler: Instant::now(),
        own_listen,
        download,
        header_slots: Arc::new(Semaphore::new(cfg.verify_threads.max(1))),
        snap: snapsync::Snap::new(cfg.snapshot_chunks_in_flight),
        #[cfg(test)]
        test_fields_checks: 0,
        #[cfg(test)]
        test_snapshot_install_attempts: 0,
        history: snapsync::HistoryFetch::default(),
        tail_proofs: tailproofs::TailProofFetch::default(),
        snap_retry_at: None,
        compact: PartialSet::default(),
        compact_late: BoundedSet::new(4096),
        delayed: HashMap::new(),
        tip: (tip, 0),
        tip_work: U256::ZERO,
        announced: (tip, 0),
        tx_requests: HashMap::new(),
        tx_alternates: HashMap::new(),
        alt_counts: HashMap::new(),
        tx_wait: HashMap::new(),
        expired_requests: BoundedSet::new(50_000),
        epoch_requests: HashMap::new(),
        rejects: BoundedSet::new(50_000),
        held: Vec::new(),
        stem: HashMap::new(),
        verifying_txs: HashSet::new(),
        own: BoundedSet::new(10_000),
        verify_times: VecDeque::new(),
        delayed_fluffs: Vec::new(),
        next_no_blocks_warn: Instant::now(),
        restemmed: HashMap::new(),
        presync_max,
        horizon,
        start: Instant::now(),
        cfg,
    };
    let span = match own_listen {
        Some(a) => tracing::info_span!("net", node = %a),
        None => tracing::info_span!("net"),
    };
    let cmd_rx = s.cmd_rx;
    tokio::spawn(
        async move {
            m.run(events_rx, cmd_rx).await;
            for a in accepts {
                a.abort();
            }
        }
        .instrument(span),
    )
}

async fn accept_loop(mut listener: Listener, events: mpsc::Sender<Event>) {
    let mut warned = false;
    loop {
        match listener.accept().await {
            Ok(stream) => {
                if events.send(Event::Accepted { stream }).await.is_err() {
                    return;
                }
            }
            Err(e) if e.is_inbound_recoverable() => {
                // An onion listener that expects Tor's circuit ids (D137) got none: tell the
                // operator once that torrc lacks the export.
                if let TransportError::Inbound { source, .. } = &e
                    && matches!(**source, TransportError::ProxyHeader(_))
                    && !std::mem::replace(&mut warned, true)
                {
                    tracing::warn!(
                        "onion listener: a connection without Tor's PROXY header ({e}); the \
                         onion service needs `HiddenServiceExportCircuitID haproxy` in torrc"
                    );
                }
                tracing::debug!("inbound: {e}");
            }
            Err(e) => {
                tracing::warn!("listener stopped: {e}");
                return;
            }
        }
    }
}

fn peer_addr(sa: SocketAddr) -> Option<PeerAddr> {
    if sa.port() == 0 {
        return None;
    }
    match canonical_ip(sa.ip()) {
        IpAddr::V4(ip) => Some(PeerAddr::Ipv4 {
            ip,
            port: sa.port(),
        }),
        IpAddr::V6(ip) => Some(PeerAddr::Ipv6 {
            ip,
            port: sa.port(),
        }),
    }
}

/// Address-book source group of the onion addresses a peer tells us (D140): the onion host we
/// dialled, else one group for all inbound peers (they all arrive through our own service).
fn onion_source(dial: Option<&Dial>) -> Vec<u8> {
    match dial {
        Some(Dial {
            addr: PeerAddr::Anon(x),
            ..
        }) => addrbook::onion_group(x.host()),
        _ => ONION_INBOUND_SOURCE.to_vec(),
    }
}

/// The random picks of [`Manager::choose_dials`] in one zone: `n` addresses, each from the
/// verified ones (`tried`) with probability 7/10, else (or if there are none) from the
/// unverified ones (`new`), uniformly within the class (`below(n)` uniform below `n`).
fn pick_addresses(
    mut tried: Vec<PeerAddr>,
    mut new: Vec<PeerAddr>,
    n: usize,
    mut below: impl FnMut(u64) -> u64,
) -> Vec<PeerAddr> {
    let mut out = Vec::new();
    while out.len() < n && !(tried.is_empty() && new.is_empty()) {
        let from_tried = !tried.is_empty() && (new.is_empty() || below(10) < 7);
        let pool = if from_tried { &mut tried } else { &mut new };
        let k = usize::try_from(below(pool.len() as u64)).unwrap_or(0);
        out.push(pool.swap_remove(k.min(pool.len() - 1)));
    }
    out
}

/// How many new outbound connections each zone may start (06 §6.8 **Outbound connections**,
/// D197, as Monero's per-zone connection counts): its own limit less the outbound connections
/// it holds or is dialling, whatever the other zone holds.
fn zone_budgets(limits: [usize; 2], have: [usize; 2]) -> [usize; 2] {
    [
        limits[0].saturating_sub(have[0]),
        limits[1].saturating_sub(have[1]),
    ]
}

/// The IP address at the other end of a connection to an IP address: the remote address of a
/// direct connection, or the address we dialled through a Tor exit.
fn remote_ip(p: &Peer) -> Option<IpAddr> {
    p.ip.or_else(|| {
        p.dial
            .as_ref()
            .and_then(|d| socket_addr(&d.addr))
            .map(|s| canonical_ip(s.ip()))
    })
}

/// Up to `n` distinct elements of `pool`, chosen uniformly at random (`below(n)` uniform
/// below `n`).
fn sample_from<T>(mut pool: Vec<T>, n: usize, mut below: impl FnMut(u64) -> u64) -> Vec<T> {
    let mut out = Vec::with_capacity(n.min(pool.len()));
    while out.len() < n && !pool.is_empty() {
        let len = u64::try_from(pool.len()).unwrap_or(u64::MAX);
        let i = usize::try_from(below(len)).unwrap_or(0).min(pool.len() - 1);
        out.push(pool.swap_remove(i));
    }
    out
}

fn socket_addr(a: &PeerAddr) -> Option<SocketAddr> {
    match a {
        PeerAddr::Ipv4 { ip, port } => Some(SocketAddr::new(IpAddr::V4(*ip), *port)),
        PeerAddr::Ipv6 { ip, port } => Some(SocketAddr::new(IpAddr::V6(*ip), *port)),
        PeerAddr::Anon(_) => None,
    }
}

/// Network of an inbound address for connection limits: IPv4 /24, IPv6 /64.
fn inbound_group(ip: IpAddr) -> IpAddr {
    let ip = canonical_ip(ip);
    ban::mask(ip, if ip.is_ipv4() { 24 } else { 64 })
}

async fn dial(
    transport: Transport,
    d: &Dial,
    tor_proxy: Option<SocketAddr>,
    proxy: Option<SocketAddr>,
    default_port: u16,
) -> Result<PeerStream, TransportError> {
    if !d.via.reaches(&d.addr) {
        return Err(TransportError::InvalidTarget(
            "address not reachable this way",
        ));
    }
    // Fresh random SOCKS credentials for every connection: with Tor's default
    // `IsolateSOCKSAuth`, each connection gets its own circuit (and exit), so that connections
    // of one node do not share an exit or a circuit and cannot be clustered by it (M5 of the
    // 2026-11-15 audit; Bitcoin Core's `-proxyrandomize`, Monero's per-connection isolation).
    let (user, pass) = (
        format!("{:016x}", random_u64()),
        format!("{:016x}", random_u64()),
    );
    match (&d.addr, d.via) {
        (PeerAddr::Anon(a), via) => {
            let port = a.port().unwrap_or(default_port);
            match (via, tor_proxy) {
                (Via::Tor, Some(px)) => {
                    transport
                        .connect_via_socks5_with_auth(px, (a.host(), port), &user, &pass)
                        .await
                }
                _ => Err(TransportError::InvalidTarget("no Tor proxy configured")),
            }
        }
        (a, via) => {
            let Some(sa) = socket_addr(a) else {
                return Err(TransportError::InvalidTarget("bad address"));
            };
            match (via, tor_proxy) {
                (Via::Direct, _) => transport.connect(sa).await,
                // The proxy is asked for the IP address and port: nothing is resolved locally.
                (Via::Proxy, _) => match proxy {
                    Some(px) => {
                        transport
                            .connect_via_socks5(px, (&sa.ip().to_string(), sa.port()))
                            .await
                    }
                    None => Err(TransportError::InvalidTarget("no proxy configured")),
                },
                (Via::Tor, Some(px)) => {
                    transport
                        .connect_via_socks5_with_auth(
                            px,
                            (&sa.ip().to_string(), sa.port()),
                            &user,
                            &pass,
                        )
                        .await
                }
                _ => Err(TransportError::InvalidTarget("no Tor proxy configured")),
            }
        }
    }
}

/// How a `Headers` batch attaches to what we know.
struct Attach {
    /// Already checked headers between the stored block and the batch, oldest first.
    chain: Vec<Header>,
    base_work: U256,
    base_height: u64,
    presync_keep: Option<usize>,
}

impl<N: NetNode> Manager<N> {
    async fn run(&mut self, mut events: mpsc::Receiver<Event>, mut cmds: mpsc::Receiver<Command>) {
        let now = Instant::now();
        // The zones' address books, bans and anchors of the last run (H8, D181).
        self.load_state();
        // Configured peers; exclusive peers replace them (D178).
        let configured: Vec<PeerAddr> = if self.cfg.exclusive_peers.is_empty() {
            self.cfg
                .peers
                .iter()
                .filter_map(|sa| peer_addr(*sa))
                .chain(self.cfg.onion_peers.iter().cloned().map(PeerAddr::Anon))
                .collect()
        } else {
            self.cfg.exclusive_peers.clone()
        };
        for a in configured {
            self.zone_mut(Zone::of_addr(&a)).book.add_persistent(a, now);
        }
        // Checkpoints of the release (D179) for the download queue.
        if let Some(c) = with_node(&self.node, |n| n.checkpoints()).await {
            self.download.set_checkpoints(&c);
        }
        self.check_tip().await;
        if self.cfg.snapshot_sync {
            self.snap_start(false).await;
        }
        let mut tick = tokio::time::interval(self.cfg.tick);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                ev = events.recv() => match ev {
                    Some(ev) => self.on_event(ev).await,
                    None => break,
                },
                c = cmds.recv() => match c {
                    Some(Command::Shutdown) | None => break,
                    Some(c) => self.on_command(c).await,
                },
                _ = tick.tick() => self.on_tick().await,
            }
            self.publish_peer_counts();
        }
        // Keep the zones' state for the next run (with the current outbound peers as anchors).
        if let Some(job) = self.save_state() {
            let _ = job.await;
        }
        for (_, p) in self.peers.drain() {
            p.task.abort();
        }
        tracing::info!("network stopped");
    }

    // ----- zones and their persistent state (06 §6.8, D177, D181) ---------------------------

    fn zone_mut(&mut self, z: Zone) -> &mut ZoneState {
        &mut self.zones[z.index()]
    }

    fn zone(&self, z: Zone) -> &ZoneState {
        &self.zones[z.index()]
    }

    /// Restores the zones' address books, sanctions and anchors from
    /// [`NetConfig::state_dir`].
    fn load_state(&mut self) {
        let Some(dir) = self.cfg.state_dir.clone() else {
            return;
        };
        let now = Instant::now();
        let unix = unix_now();
        for z in Zone::ALL {
            let Some(f) = persist::load(&dir, z) else {
                continue;
            };
            let st = self.zone_mut(z);
            st.book = AddrBook::import(f.salt, f.entries, now);
            for (k, until, s) in f.sanctions {
                if until > unix {
                    st.bans
                        .sanction(k, s, now + Duration::from_secs(until - unix));
                }
            }
            st.anchors = f.anchors;
            tracing::info!(
                zone = z.name(),
                addresses = st.book.export().len(),
                sanctions = st.bans.len(),
                anchors = st.anchors.len(),
                "network state restored"
            );
        }
    }

    /// Writes the zones' state on a blocking thread; the job to await, if there is a state
    /// directory.
    fn save_state(&mut self) -> Option<JoinHandle<()>> {
        let dir = self.cfg.state_dir.clone()?;
        let now = Instant::now();
        let unix = unix_now();
        let mut files = Vec::new();
        for z in Zone::ALL {
            // Anchors: the outbound peers of the zone, longest connected first.
            let mut out: Vec<(&Peer, &Dial)> = self
                .peers
                .values()
                .filter(|p| p.zone == z && p.ready && p.direction == Direction::Outbound)
                .filter(|p| !p.feeler && !p.seed)
                .filter_map(|p| p.dial.as_ref().map(|d| (p, d)))
                .collect();
            out.sort_by_key(|(p, _)| p.connected);
            let anchors: Vec<PeerAddr> = out
                .into_iter()
                .take(self.cfg.anchors)
                .map(|(_, d)| d.addr.clone())
                .collect();
            let st = self.zone(z);
            let sanctions = st
                .bans
                .iter()
                .map(|(k, t, s)| {
                    let left = t.saturating_duration_since(now).as_secs();
                    (k.clone(), unix.saturating_add(left), s)
                })
                .collect();
            files.push((
                z,
                persist::ZoneFile {
                    salt: st.book.salt(),
                    entries: st.book.export(),
                    sanctions,
                    anchors,
                },
            ));
        }
        self.next_save = now + STATE_SAVE_INTERVAL;
        Some(tokio::task::spawn_blocking(move || {
            for (z, f) in files {
                if let Err(e) = persist::store(&dir, z, &f) {
                    tracing::warn!("saving the {} network state: {e}", z.name());
                }
            }
        }))
    }

    // ----- small helpers -------------------------------------------------------------------

    fn now_secs(&self) -> u64 {
        self.start.elapsed().as_secs()
    }

    /// Our `Hello` on a connection of `kind` in `zone`; in the Tor zone (to or from an onion
    /// service) it carries our own onion address (06 §6.8, D42, D140). The services are the
    /// zone's (D177): `ONION` only in the Tor zone, `PUBLIC_RPC` only where our endpoint may be
    /// advertised.
    fn hello(&self, zone: Zone, direct: bool) -> Hello {
        // Never on clearnet: it would tell every clearnet peer that the node runs Tor (L1).
        // The peer task samples dynamic HISTORY/ARCHIVE readiness with the height (D226).
        let mut services = Services(self.cfg.services.bits() & !Services::ONION.bits());
        if zone == Zone::Tor && self.cfg.tor_proxy.is_some() {
            services = services | Services::ONION;
        }
        if zone == Zone::Tor {
            // The Tor zone serves no snapshot, history or archive (D380).
            let served = Services::SNAPSHOT | Services::HISTORY | Services::ARCHIVE;
            services = Services(services.bits() & !served.bits());
        }
        // `PUBLIC_RPC` only over the network of the advertised endpoint (06 §6.8, D42).
        if self.advertises_rpc_on(zone, direct) {
            services = services | Services::PUBLIC_RPC;
        }
        Hello {
            network_id: self.cfg.network_id,
            protocol_version: PROTOCOL_VERSION,
            best_height: 0, // Filled from the same core snapshot as HISTORY in the peer task.
            services,
            anon_address: self.cfg.onion_address.clone().filter(|_| zone == Zone::Tor),
        }
    }

    /// Whether `a` is our own onion address (any port).
    fn is_own_onion(&self, a: &PeerAddr) -> bool {
        match (a, &self.cfg.onion_address) {
            (PeerAddr::Anon(x), Some(own)) => x.host() == own.host(),
            _ => false,
        }
    }

    /// Whether our public RPC endpoint may be advertised over a connection of `kind` in
    /// `zone`: only in its own zone (06 §6.8, D177), an IP endpoint only over a direct
    /// connection (a connection through a Tor exit is in the clearnet zone, but the node keeps
    /// such connections apart from its address, L2), an onion endpoint only to or from an
    /// onion service.
    fn advertises_rpc_on(&self, zone: Zone, direct: bool) -> bool {
        self.cfg
            .public_rpc
            .as_ref()
            .is_some_and(|a| Zone::of_addr(a) == zone && (zone == Zone::Tor || direct))
    }

    /// Whether the public RPC endpoints of `zone` may be handed to wallets (`get_public_nodes`,
    /// 06 §6.8): onion always, IP addresses if the node is on clearnet.
    fn serves_endpoints_of(&self, zone: Zone) -> bool {
        match zone {
            Zone::Tor => true,
            Zone::Clearnet => super::on_clearnet(&self.cfg, self.own_listen),
        }
    }

    /// Up to `n` endpoints of the tables of `zones` that may be passed on (gossip or RPC), a
    /// uniform sample of them all: live, not our own, not those of our current outbound peers.
    fn public_sample(&self, n: usize, zones: &[Zone]) -> Vec<(PeerAddr, [u8; 32], u8)> {
        let outbound: HashSet<PeerId> = self
            .peers
            .iter()
            .filter(|(_, p)| p.direction == Direction::Outbound)
            .map(|(id, _)| *id)
            .collect();
        let own = self.cfg.public_rpc.as_ref();
        let allow_private = self.cfg.allow_private_addrs;
        let now = self.now_i64();
        let mut pool = Vec::new();
        for z in zones {
            pool.extend(self.zone(*z).pubnodes.live_entries(now, |a, e| {
                own != Some(a)
                    && Zone::of_addr(a) == *z
                    && !e.connected.is_some_and(|id| outbound.contains(&id))
                    && (allow_private || addrbook::routable(a))
            }));
        }
        sample_from(pool, n, random_below)
    }

    /// [`Manager::now_secs`] for the public-endpoint table.
    fn now_i64(&self) -> i64 {
        i64::try_from(self.now_secs()).unwrap_or(i64::MAX)
    }

    fn ban_key_of(&self, remote: &Remote) -> BanKey {
        match remote {
            Remote::Direct(sa) => {
                prefix_key(sa.ip(), self.cfg.ban_prefix_v4, self.cfg.ban_prefix_v6)
            }
            Remote::Socks5 { host, .. } => BanKey::Host(host.clone()),
            Remote::Onion { circuit: Some(c) } => BanKey::Circuit(*c),
            // Unused: `spawn_peer` keys such a connection by itself.
            Remote::Onion { circuit: None } => BanKey::Conn(0),
        }
    }

    fn dial_ban_key(&self, d: &Dial) -> BanKey {
        match (&d.addr, d.via) {
            (PeerAddr::Anon(a), _) => BanKey::Host(a.host().into()),
            (a, Via::Tor) => BanKey::Host(
                socket_addr(a)
                    .map(|s| s.ip().to_string())
                    .unwrap_or_default(),
            ),
            // Through the plain proxy the peer is still known by its IP address (D381).
            (a, Via::Direct | Via::Proxy) => prefix_key(
                socket_addr(a).map_or(IpAddr::from([0, 0, 0, 0]), |s| s.ip()),
                self.cfg.ban_prefix_v4,
                self.cfg.ban_prefix_v6,
            ),
        }
    }

    /// Whether `d` may be dialled: its key is neither banned nor discouraged in its zone (06
    /// §6.8, D181), whichever way it is reached.
    fn dial_allowed(&self, d: &Dial) -> bool {
        let bans = &self.zone(Zone::of_addr(&d.addr)).bans;
        let direct = Dial {
            addr: d.addr.clone(),
            via: Via::Direct,
        };
        !bans.is_discouraged(&self.dial_ban_key(d))
            && (matches!(d.addr, PeerAddr::Anon(_))
                || !bans.is_discouraged(&self.dial_ban_key(&direct)))
    }

    fn send(&self, peer: PeerId, msg: Message) -> bool {
        let Some(p) = self.peers.get(&peer) else {
            return false;
        };
        let ok = p.out.try_send(&msg);
        if !ok {
            tracing::debug!(
                peer,
                "outgoing queue full, dropping {:?}",
                msg.message_type()
            );
        }
        ok
    }

    /// Peer counts for the RPC (`get_info`); the stem relays of own transactions are the
    /// peers [`Self::route_own`] chooses from.
    fn publish_peer_counts(&self) {
        let (mut inbound, mut outbound) = (0u64, 0u64);
        for p in self.peers.values().filter(|p| p.ready) {
            match p.direction {
                Direction::Inbound => inbound += 1,
                Direction::Outbound => outbound += 1,
            }
        }
        self.stats.set_peer_counts(super::stats::PeerCounts {
            inbound,
            outbound,
            own_tx_relays: self.outbound(self.cfg.tx_proxy_only).len() as u64,
        });
    }

    /// Ready peers that carry blocks: those of the clearnet zone. The Tor zone carries only
    /// stem transactions and its addresses (06 §6.8, D380): nothing about blocks, epoch proofs,
    /// snapshots or history is sent to, requested from or synced with a Tor-zone peer.
    fn ready_peers(&self) -> Vec<PeerId> {
        self.peers
            .iter()
            .filter(|(_, p)| p.ready && p.zone == Zone::Clearnet)
            .map(|(id, _)| *id)
            .collect()
    }

    /// Logs (at most once a minute) that the node has ready Tor-zone peers but no ready
    /// clearnet-zone peer: the Tor zone carries no blocks (D380), so it cannot sync.
    fn warn_no_block_source(&mut self) {
        let now = Instant::now();
        if self.next_no_blocks_warn > now
            || !self.ready_peers().is_empty()
            || !self.peers.values().any(|p| p.ready && p.zone == Zone::Tor)
        {
            return;
        }
        self.next_no_blocks_warn = now + Duration::from_secs(60);
        tracing::warn!(
            "only Tor-zone peers: they carry no blocks (D380); the node cannot sync until a \
             clearnet-zone connection (direct, through --proxy, or through Tor exits with \
             --tor-only) is up"
        );
    }

    /// Whether `peer` is a ready peer of the clearnet zone ([`Self::ready_peers`]).
    fn carries_blocks(&self, peer: PeerId) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|p| p.ready && p.zone == Zone::Clearnet)
    }

    /// Ready outbound peers; with `tor_zone`, those of the Tor zone only (the stem relays of a
    /// node that sends its own transactions only over Tor, 06 §6.3, D380).
    fn outbound(&self, tor_zone: bool) -> Vec<PeerId> {
        let mut v: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, p)| p.ready && p.direction == Direction::Outbound && !p.feeler)
            .filter(|(_, p)| !tor_zone || p.zone == Zone::Tor)
            .map(|(id, _)| *id)
            .collect();
        v.sort_unstable();
        v
    }

    /// Bytes received from `peer` within about the last `window`.
    fn received_within(&self, peer: PeerId, window: Duration) -> u64 {
        let Some(p) = self.peers.get(&peer) else {
            return 0;
        };
        let now = Instant::now();
        let base = p
            .rx_samples
            .iter()
            .rev()
            .find(|(t, _)| now.saturating_duration_since(*t) >= window)
            .or_else(|| p.rx_samples.front())
            .map_or(0, |(_, b)| *b);
        p.traffic.bytes_in().saturating_sub(base)
    }

    /// Samples every peer's received bytes about once a second, keeping a little more than a
    /// request timeout of history.
    fn sample_traffic(&mut self, now: Instant) {
        let keep = self.cfg.request_timeout + Duration::from_secs(2);
        for p in self.peers.values_mut() {
            if p.rx_samples
                .back()
                .is_some_and(|(t, _)| now.saturating_duration_since(*t) < Duration::from_secs(1))
            {
                continue;
            }
            p.rx_samples.push_back((now, p.traffic.bytes_in()));
            while p.rx_samples.len() > 2
                && p.rx_samples
                    .get(1)
                    .is_some_and(|(t, _)| now.saturating_duration_since(*t) >= keep)
            {
                p.rx_samples.pop_front();
            }
        }
    }

    /// The ban key of `peer`, also shortly after it disconnected ([`ban::Tombstones`]).
    fn key_of(&mut self, peer: PeerId) -> Option<BanKey> {
        match self.peers.get(&peer) {
            Some(p) => Some(p.ban_key.clone()),
            None => self.tombstones.get_mut(peer).map(|t| t.key.clone()),
        }
    }

    /// A proof or a proof of work of `peer` failed verification: its key waits before its
    /// next verification ([`ban::Backoff`], D181).
    fn verification_failed(&mut self, peer: PeerId) {
        if let Some(k) = self.key_of(peer) {
            self.backoff.failed(&k, Instant::now());
        }
    }

    /// True if proofs and proof of work of `peer` are not verified now (its key waits after a
    /// failed verification, D181); its data is dropped unverified, without penalty.
    fn verification_paused(&self, peer: PeerId) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|p| self.backoff.waiting(&p.ban_key, Instant::now()))
    }

    /// Adds `score` to the ban score of `peer`. A peer that left is still scored by its key
    /// for a while ([`ban::Tombstones`], H3): an invalid proof is sanctioned even if its sender
    /// closed the connection before the verification ended.
    fn misbehave(&mut self, peer: PeerId, score: u32, reason: &'static str) {
        let threshold = self.cfg.ban_threshold;
        let decay = self.cfg.ban_decay;
        let now = Instant::now();
        if score == ban::TIMEOUT
            && self.received_within(peer, self.cfg.request_timeout) >= u64::from(SMALL_FRAME)
        {
            // M6 (D181): the peer was busy sending (a large reply over a slow link): the
            // request moves to another peer, but this is no misbehaviour.
            tracing::debug!(peer, "{reason} while the peer was sending: not penalised");
            return;
        }
        let (key, s, outbound, zone) = if let Some(p) = self.peers.get_mut(&peer) {
            let s = p.score.add(score, now, decay);
            (
                p.ban_key.clone(),
                s,
                p.direction == Direction::Outbound,
                p.zone,
            )
        } else if let Some(t) = self.tombstones.get_mut(peer) {
            let s = t.score.add(score, now, decay);
            (t.key.clone(), s, t.outbound, t.zone)
        } else {
            return;
        };
        tracing::warn!(peer, score = s, "peer misbehaved: {reason}");
        if s >= threshold {
            self.sanction(key, outbound, zone, reason);
            self.remove_peer(peer);
        }
    }

    /// Sanctions `key` in `zone` (06 §6.8, D181): a key we dialled is banned; an inbound
    /// clearnet address is discouraged (it may be a Tor exit or a NAT shared with honest users,
    /// H5); a Tor circuit is banned for at most [`NetConfig::circuit_ban_duration`]; an onion
    /// connection without a circuit id is only closed (as Monero, which never blocks
    /// anonymity-network inbound). The caller closes the offending connection; other
    /// connections of the key answer for their own behaviour.
    fn sanction(&mut self, key: BanKey, outbound: bool, zone: Zone, reason: &'static str) {
        let duration = self.cfg.ban_duration;
        let circuit = duration.min(self.cfg.circuit_ban_duration);
        let bans = &mut self.zones[zone.index()].bans;
        match (&key, outbound) {
            (BanKey::Conn(_), _) => {}
            (BanKey::Circuit(_), _) => bans.ban(key.clone(), circuit),
            (BanKey::Prefix { .. }, false) => bans.discourage(key.clone(), duration),
            _ => bans.ban(key.clone(), duration),
        }
        tracing::warn!(zone = zone.name(), "sanctioning {key:?} ({reason})");
    }

    /// Remember that `peer` also announced `wtxid` (within its share, M2).
    fn add_alternate(&mut self, wtxid: TxId, peer: PeerId) {
        let n = self.alt_counts.entry(peer).or_insert(0);
        if *n >= MAX_TX_ALTERNATES_PER_PEER {
            return;
        }
        let alts = self.tx_alternates.entry(wtxid).or_default();
        if !alts.contains(&peer) {
            alts.push(peer);
            *n += 1;
        }
    }

    /// Forget the announcers of `wtxid`.
    fn drop_alternates(&mut self, wtxid: &TxId) {
        for p in self.tx_alternates.remove(wtxid).unwrap_or_default() {
            if let Some(n) = self.alt_counts.get_mut(&p) {
                *n = n.saturating_sub(1);
            }
        }
    }

    /// Request a transaction from the best other peer that announced it (a request failed:
    /// timeout, disconnect; or its inbound-only announcement is due): an outbound announcer
    /// before an inbound one, one that left fewer requests unanswered before one that left
    /// more, at random among equals (06 §6.3, D181; M2).
    fn rerequest_tx(&mut self, wtxid: TxId, now: Instant) {
        let Some(mut alts) = self.tx_alternates.remove(&wtxid) else {
            return;
        };
        // Peers that left are forgotten (their counts went with them), so that a list can
        // never outlive its announcers.
        alts.retain(|a| self.peers.contains_key(a));
        if self.tx_requests.contains_key(&wtxid)
            || self.tx_requests.len() >= MAX_REQUESTS
            || self.rejects.contains(&wtxid)
            || self.verifying_txs.contains(&wtxid)
        {
            self.tx_alternates.insert(wtxid, alts);
            self.drop_alternates(&wtxid);
            return;
        }
        let cap = max_tx_requests_per_peer(&self.params.witness_max);
        loop {
            let mut best: Vec<(usize, (bool, u32, u64))> = alts
                .iter()
                .enumerate()
                .filter_map(|(i, a)| {
                    let p = self.peers.get(a)?;
                    (p.ready && p.tx_requested < cap && !self.behind(*a)).then(|| {
                        let rank = (
                            p.direction != Direction::Outbound,
                            p.tx_unanswered,
                            random_below(1 << 32),
                        );
                        (i, rank)
                    })
                })
                .collect();
            best.sort_by_key(|(_, r)| *r);
            let Some((i, _)) = best.first().copied() else {
                break;
            };
            let alt = alts.swap_remove(i);
            if let Some(n) = self.alt_counts.get_mut(&alt) {
                *n = n.saturating_sub(1);
            }
            if self.send(alt, Message::GetTx(vec![wtxid])) {
                self.tx_requests.insert(wtxid, (alt, now));
                if let Some(p) = self.peers.get_mut(&alt) {
                    p.tx_requested += 1;
                }
                break;
            }
        }
        if !alts.is_empty() {
            self.tx_alternates.insert(wtxid, alts);
        }
    }

    /// The node is too far behind `peer` (its announced or delivered height) or behind the
    /// checked headers it is downloading to check relayed transactions ([`TX_RELAY_MAX_LAG`]).
    fn behind(&self, peer: PeerId) -> bool {
        let limit = self.tip.1.saturating_add(TX_RELAY_MAX_LAG);
        self.peers.get(&peer).is_some_and(|p| p.best_height > limit)
            || self.download.max_height().is_some_and(|h| h > limit)
    }

    fn useful(&mut self, peer: PeerId) {
        if let Some(p) = self.peers.get_mut(&peer) {
            p.last_useful = Some(Instant::now());
        }
    }

    fn remove_peer(&mut self, peer: PeerId) {
        let Some(p) = self.peers.remove(&peer) else {
            return;
        };
        p.task.abort();
        self.stats.unregister(peer);
        self.alt_counts.remove(&peer);
        // Verifications of its data may still be running: their result still scores its key.
        self.tombstones.insert(
            peer,
            ban::Tombstone {
                key: p.ban_key.clone(),
                score: p.score,
                outbound: p.direction == Direction::Outbound,
                zone: p.zone,
            },
        );
        let now = self.now_i64();
        self.zone_mut(p.zone).pubnodes.disconnected(peer, now);
        tracing::debug!(peer, "peer removed");
        // Dropping queued jobs returns their byte permits. Launched jobs still own
        // their permits, so removing this peer does not admit replacement work early.
        self.verify_ready.remove(peer);
        self.discard_relay_queue(p.verify_queue);
        self.download.peer_gone(peer);
        self.snap.peer_gone(peer);
        self.history.peer_gone(peer);
        self.tail_proofs.peer_gone(peer);
        self.compact.remove_peer(peer);
        let orphaned: Vec<TxId> = self
            .tx_requests
            .iter()
            .filter(|(_, (q, _))| *q == peer)
            .map(|(w, _)| *w)
            .collect();
        for w in orphaned {
            self.tx_requests.remove(&w);
            self.rerequest_tx(w, Instant::now());
        }
        self.epoch_requests.retain(|_, (q, _)| *q != peer);
        self.schedule_downloads();
    }

    // ----- events --------------------------------------------------------------------------

    async fn on_event(&mut self, ev: Event) {
        match ev {
            Event::Accepted { stream } => self.on_accepted(stream),
            Event::Dialed { dial, result } => self.on_dialed(dial, result),
            Event::Ready { peer, hello } => self.on_ready(peer, hello).await,
            Event::Message { peer, msg, permit } => {
                self.on_message(peer, msg).await;
                drop(permit);
            }
            Event::Misbehaved {
                peer,
                score,
                reason,
            } => self.misbehave(peer, score, reason),
            Event::Closed { peer } => self.remove_peer(peer),
            Event::TxChecked {
                from,
                inv,
                stem,
                result,
                took,
                slot,
            } => {
                if result.is_ok() {
                    self.verify_times.push_back(took);
                    if self.verify_times.len() > VERIFY_SAMPLES {
                        self.verify_times.pop_front();
                    }
                }
                self.on_tx_checked(from, inv, stem, result, slot).await;
            }
            Event::EpochChecked {
                from,
                inv,
                result,
                slot,
            } => self.on_epoch_checked(from, inv, result, slot),
            Event::HeadersChecked(h) => self.on_headers_checked(*h).await,
            Event::Snap(e) => self.on_snap_event(*e).await,
            Event::TailProofs(c) => self.on_tail_proofs_checked(*c).await,
            Event::Wake => {
                self.submit_delayed().await;
                self.fluff_delayed_copies(Instant::now()).await;
                self.process_ready().await;
            }
        }
    }

    async fn on_command(&mut self, c: Command) {
        match c {
            Command::OwnTx(txid) => {
                self.own.insert(txid);
                self.stem.entry(txid).or_default();
                self.route_own(txid).await;
            }
            Command::EpochProof(epoch) => {
                let e = with_node(&self.node, move |n| n.pending_epoch_proof(epoch))
                    .await
                    .flatten();
                if let Some(e) = e {
                    self.announce_epoch_proof(&e, None);
                }
            }
            Command::TipChanged => self.check_tip().await,
            Command::AddPeer(sa) => {
                if let Some(a) = peer_addr(sa) {
                    self.zone_mut(Zone::Clearnet)
                        .book
                        .add_persistent(a, Instant::now());
                    self.connect_more();
                }
            }
            Command::Peers(reply) => {
                let now = Instant::now();
                let decay = self.cfg.ban_decay;
                let list = self
                    .peers
                    .iter()
                    .map(|(id, p)| {
                        let mut score = p.score;
                        PeerInfo {
                            id: *id,
                            direction: p.direction,
                            kind: p.kind,
                            remote: match &p.remote {
                                Remote::Direct(sa) => sa.to_string(),
                                Remote::Socks5 { host, port, .. } => {
                                    format!("{host}:{port} (socks5)")
                                }
                                Remote::Onion { circuit: Some(c) } => {
                                    format!("onion service, {c}")
                                }
                                Remote::Onion { circuit: None } => "onion service".to_owned(),
                            },
                            ready: p.ready,
                            best_height: p.best_height,
                            ban_score: score.get(now, decay),
                        }
                    })
                    .collect();
                let _ = reply.send(list);
            }
            Command::PublicNodes(limit, view, reply) => {
                // The zones the asking RPC listener may see (D177): its own zone, or both for
                // the local RPC; clearnet endpoints only from a node on clearnet.
                let zones: Vec<Zone> = Zone::ALL
                    .into_iter()
                    .filter(|z| match view {
                        RpcView::Local => true,
                        RpcView::Zone(v) => v == *z,
                    })
                    .filter(|z| self.serves_endpoints_of(*z))
                    .collect();
                let list = self
                    .public_sample(limit, &zones)
                    .into_iter()
                    .map(|(a, fp, _)| super::endpoint_url_string(&a, &fp))
                    .collect();
                let _ = reply.send(list);
            }
            Command::IsBanned(ip, reply) => {
                let key = prefix_key(ip, self.cfg.ban_prefix_v4, self.cfg.ban_prefix_v6);
                let _ = reply.send(self.zone(Zone::Clearnet).bans.is_discouraged(&key));
            }
            #[cfg(test)]
            Command::TestFieldsContext(peer, boundary, reply) => {
                self.test_fields_context(peer, *boundary);
                let _ = reply.send(());
            }
            #[cfg(test)]
            Command::TestFieldsStatus(reply) => {
                let _ = reply.send((self.test_fields_checks, self.test_snapshot_install_attempts));
            }
            Command::Shutdown => {}
        }
    }

    async fn on_tick(&mut self) {
        let now = Instant::now();
        for z in &mut self.zones {
            z.bans.expire();
        }
        if now >= self.next_save {
            // Detached: the next save or the one at shutdown supersedes it.
            drop(self.save_state());
        }
        self.drop_stale_seed_connections(now);
        self.sample_traffic(now);
        self.check_tip().await;
        let timeout = self.cfg.request_timeout;
        for p in self.download.timeouts(now, timeout) {
            tracing::debug!(peer = p, "block download timed out");
            self.misbehave(p, ban::TIMEOUT, "block download timed out");
        }
        for id in self.compact.stale(now, timeout) {
            if let Some(c) = self.compact.remove(&id) {
                self.compact_late.insert((c.from, id));
                let from = c.from;
                self.download.add(id, c.header, from, c.work, c.work);
                self.download.requeue(&id, Some(from));
                self.misbehave(from, ban::TIMEOUT, "block transactions timed out");
            }
        }
        let mut expired = Vec::new();
        self.tx_requests.retain(|w, (p, t)| {
            let keep = now.duration_since(*t) <= timeout;
            if !keep {
                expired.push((*p, *w));
            }
            keep
        });
        for (p, w) in expired {
            self.expired_requests.insert((p, w));
            if let Some(peer) = self.peers.get_mut(&p) {
                peer.tx_requested = peer.tx_requested.saturating_sub(1);
                peer.tx_unanswered = peer.tx_unanswered.saturating_add(1);
            }
            self.rerequest_tx(w, now);
        }
        // Transactions announced only by inbound peers, now due (M2).
        let due: Vec<TxId> = self
            .tx_wait
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(w, _)| *w)
            .collect();
        for w in due {
            self.tx_wait.remove(&w);
            self.rerequest_tx(w, now);
        }
        self.epoch_requests
            .retain(|_, (_, t)| now.duration_since(*t) <= timeout);
        let height = self.tip.1;
        let mut resync = Vec::new();
        let mut slow_headers = Vec::new();
        let header_lane = self.snap.headers_lane();
        let mut resume = Vec::new();
        let mut header_retries = Vec::new();
        let mut retry_slots = if self.snap.active() {
            0
        } else {
            self.header_slots.available_permits()
        };
        // Resume paused header syncs once the queue has drained to half (or a full batch).
        let room = self.download.room() >= MAX_HEADERS.min(self.cfg.max_pending_headers / 2).max(1);
        for (id, p) in &mut self.peers {
            // The late interval controls validation, not reuse of the untagged
            // route. Keep it until answered without disconnecting other traffic.
            if p.headers_since
                .is_some_and(|t| now.duration_since(t) > timeout)
            {
                p.headers_since = None;
                p.headers_late_until = p.header_wire.map(|wire| wire.expires);
                if p.header_wire
                    .is_some_and(|wire| Some(wire.lane) == header_lane)
                {
                    slow_headers.push(*id);
                }
            }
            if room
                && p.header_wire.is_none()
                && p.headers_since.is_none()
                && !p.headers_checking
                && let Some(r) = p.sync_resume.take()
            {
                resume.push((*id, r));
            }
            if p.ready
                && p.zone == Zone::Clearnet
                && p.header_wire.is_none()
                && p.headers_since.is_none()
                && !p.headers_checking
            {
                if p.headers_retry && room && retry_slots != 0 {
                    header_retries.push((*id, p.headers_from));
                } else if !p.headers_retry
                    && p.best_height > height
                    && p.sync_resume.is_none()
                    && p.next_resync <= now
                {
                    resync.push(*id);
                }
            }
        }
        for id in slow_headers {
            self.misbehave(id, ban::TIMEOUT, "headers request timed out");
        }
        for (id, from) in resume {
            self.send_get_headers(id, Some(from)).await;
        }
        for (id, from) in header_retries {
            self.send_get_headers(id, from).await;
            if self.peers.get(&id).is_some_and(|p| !p.headers_retry) {
                retry_slots -= 1;
                if retry_slots == 0 {
                    break;
                }
            }
        }
        if self.download.len() == 0 && !self.snap.active() {
            for id in resync {
                self.send_get_headers(id, None).await;
            }
        }
        for (_, id) in self.download.start_deferred(now) {
            self.start_witnesses(id).await;
        }
        self.schedule_downloads();
        self.process_ready().await;
        self.snap_tick().await;
        self.history_tick().await;
        self.tail_proofs_tick().await;
        self.dandelion_tick().await;
        self.warn_no_block_source();
        self.flush_due_invs();
        self.fluff_delayed_copies(now).await;
        self.connect_more();
    }

    /// The least valuable inbound peer of the clearnet slots or, with `onion`, of the onion
    /// slots (06 §6.8 Connections, D181): never one of the [`PROTECT_USEFUL`] that most recently
    /// delivered a valid block or transaction, nor one of the [`PROTECT_OLDEST`] connected the
    /// longest; among the rest a discouraged peer first, else the youngest connection of the
    /// group with the most connections, ties broken at random. Groups: clearnet, the address
    /// group (IPv4 /16, IPv6 /32, as the address book and Bitcoin Core's net groups, so that a
    /// whole IPv6 /48 is not 65 536 groups, L3); onion, the Tor circuit, and without circuit
    /// ids every connection its own group (so the choice is random, and a client holding all
    /// onion slots is evicted by every newcomer, H4).
    fn eviction_candidate(&self, onion: bool) -> Option<PeerId> {
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        enum Group {
            Net(Vec<u8>),
            Circuit(kd_p2p::CircuitId),
            Conn(PeerId),
        }
        let mut cands: Vec<(PeerId, &Peer)> = self
            .peers
            .iter()
            .filter(|(_, p)| p.direction == Direction::Inbound && p.anon_inbound == onion)
            .map(|(id, p)| (*id, p))
            .collect();
        cands.sort_by_key(|(id, _)| *id);
        cands.sort_by_key(|(_, p)| std::cmp::Reverse(p.last_useful));
        let useful = cands
            .iter()
            .take_while(|(_, p)| p.last_useful.is_some())
            .count()
            .min(PROTECT_USEFUL);
        cands.drain(..useful);
        cands.sort_by_key(|(_, p)| p.connected);
        let oldest = PROTECT_OLDEST.min(cands.len());
        cands.drain(..oldest);
        let discouraged = cands
            .iter()
            .filter(|(_, p)| self.zone(p.zone).bans.is_discouraged(&p.ban_key))
            .max_by_key(|(_, p)| p.connected);
        if let Some((id, _)) = discouraged {
            return Some(*id);
        }
        let group = |id: PeerId, p: &Peer| match (&p.remote, p.ip) {
            (Remote::Onion { circuit: Some(c) }, _) => Group::Circuit(*c),
            (_, Some(ip)) => Group::Net(addrbook::ip_group(ip)),
            _ => Group::Conn(id),
        };
        let mut sizes: HashMap<Group, usize> = HashMap::new();
        for (id, p) in &cands {
            *sizes.entry(group(*id, p)).or_insert(0) += 1;
        }
        let max = sizes.values().copied().max()?;
        let mut biggest: Vec<&Group> = sizes
            .iter()
            .filter(|(_, n)| **n == max)
            .map(|(g, _)| g)
            .collect();
        biggest.sort_by_key(|g| format!("{g:?}"));
        let pick = usize::try_from(random_below(biggest.len() as u64)).unwrap_or(0);
        let chosen = (*biggest.get(pick)?).clone();
        cands
            .iter()
            .filter(|(id, p)| group(*id, p) == chosen)
            .max_by_key(|(_, p)| p.connected)
            .map(|(id, _)| *id)
    }

    fn on_accepted(&mut self, stream: PeerStream) {
        if let Remote::Onion { circuit } = *stream.remote() {
            // Through our onion service (06 §6.8, D137): at most `max_onion_inbound_per_circuit`
            // per Tor circuit (when the circuit ids are exported), a banned circuit refused; when
            // the `max_onion_inbound` slots are full, the least valuable onion peer is evicted
            // (H4, D181).
            if let Some(c) = circuit {
                if self.zone(Zone::Tor).bans.is_banned(&BanKey::Circuit(c)) {
                    tracing::debug!("refusing banned {c}");
                    return;
                }
                let on_circuit = self
                    .peers
                    .values()
                    .filter(|p| p.remote == Remote::Onion { circuit })
                    .count();
                if on_circuit >= self.cfg.max_onion_inbound_per_circuit {
                    tracing::debug!("onion inbound limit per circuit reached for {c}");
                    return;
                }
            }
            let n = self.peers.values().filter(|p| p.anon_inbound).count();
            if n >= self.cfg.max_onion_inbound {
                match self.eviction_candidate(true) {
                    Some(victim) => {
                        tracing::debug!(peer = victim, "onion inbound slots full: evicting");
                        self.remove_peer(victim);
                    }
                    None => {
                        tracing::debug!("onion inbound limit reached");
                        return;
                    }
                }
            }
            self.spawn_peer(stream, None, Purpose::Full);
            return;
        }
        let key = self.ban_key_of(stream.remote());
        let bans = &self.zone(Zone::Clearnet).bans;
        if bans.is_banned(&key) {
            tracing::debug!("refusing banned {key:?}");
            return;
        }
        // A discouraged address may connect while slots are free, but never evicts (D181).
        let discouraged = bans.is_discouraged(&key);
        if let Remote::Direct(sa) = stream.remote() {
            let ip = canonical_ip(sa.ip());
            let group = inbound_group(ip);
            let inbound = || {
                self.peers
                    .values()
                    .filter(|p| p.direction == Direction::Inbound && !p.anon_inbound)
            };
            if inbound().filter(|p| p.ip == Some(ip)).count() >= self.cfg.max_inbound_per_ip {
                tracing::debug!("inbound limit per address reached for {ip}");
                return;
            }
            if inbound()
                .filter(|p| p.ip.map(inbound_group) == Some(group))
                .count()
                >= self.cfg.max_inbound_per_group
            {
                tracing::debug!("inbound limit per network reached for {group}");
                return;
            }
        }
        let inbound = self
            .peers
            .values()
            .filter(|p| p.direction == Direction::Inbound && !p.anon_inbound)
            .count();
        if inbound >= self.cfg.max_inbound {
            if discouraged {
                tracing::debug!("inbound slots full: refusing discouraged {key:?}");
                return;
            }
            match self.eviction_candidate(false) {
                Some(victim) => {
                    tracing::debug!(peer = victim, "inbound slots full: evicting");
                    self.remove_peer(victim);
                }
                None => {
                    tracing::debug!("inbound limit reached");
                    return;
                }
            }
        }
        self.spawn_peer(stream, None, Purpose::Full);
    }

    fn on_dialed(&mut self, dial: Dial, result: Result<PeerStream, String>) {
        self.dialing.remove(&dial);
        let purpose = if self.feelers.remove(&dial) {
            Purpose::Feeler
        } else if self.seed_dials.remove(&dial) {
            Purpose::Seed
        } else {
            Purpose::Full
        };
        let zone = Zone::of_addr(&dial.addr);
        match result {
            Ok(stream) => {
                if !self.dial_allowed(&dial) {
                    return;
                }
                self.zone_mut(zone).book.mark_good(&dial.addr);
                self.spawn_peer(stream, Some(dial), purpose);
            }
            Err(err) => {
                tracing::debug!("connecting to {:?} failed: {err}", dial.addr);
                self.zone_mut(zone).book.mark_failed(&dial.addr);
            }
        }
    }

    /// Start a peer task (a feeler is closed after the handshake, a seed connection once the
    /// seed's address lists arrived).
    fn spawn_peer(&mut self, stream: PeerStream, dial: Option<Dial>, purpose: Purpose) {
        let id = self.next_id;
        self.next_id += 1;
        let direction = stream.direction();
        let remote = stream.remote().clone();
        // Inbound through our onion service (connections from the local Tor daemon).
        let anon_inbound = matches!(remote, Remote::Onion { .. });
        let kind = match &dial {
            Some(d) => d.via.kind(),
            None => ConnKind::of_remote(&remote),
        };
        let onion_path = anon_inbound
            || dial
                .as_ref()
                .is_some_and(|d| matches!(d.addr, PeerAddr::Anon(_)));
        let zone = Zone::of_connection(onion_path);
        let local_addr = stream.local_addr().ok();
        let (ban_key, ip) = match &remote {
            // D137: the circuit when Tor exports it, else this connection alone.
            Remote::Onion { circuit: Some(c) } => (BanKey::Circuit(*c), None),
            Remote::Onion { circuit: None } => (BanKey::Conn(id), None),
            Remote::Direct(sa) => (self.ban_key_of(&remote), Some(canonical_ip(sa.ip()))),
            Remote::Socks5 { .. } => match &dial {
                Some(d) if d.via == Via::Proxy => (self.dial_ban_key(d), None),
                _ => (self.ban_key_of(&remote), None),
            },
        };
        // A direct connection (not through Tor or the plain proxy): the only one over which
        // the node's IP public RPC endpoint is advertised (L2, D381).
        let direct =
            kind == ConnKind::Clearnet && dial.as_ref().is_none_or(|d| d.via == Via::Direct);
        let traffic = self.stats.register(id, &remote, direction, kind);
        let (out, out_rx) = OutQueue::new(
            Arc::clone(&self.shared.out_total),
            OUT_PEER_BYTES,
            OUT_TOTAL_BYTES,
        );
        let ctx = PeerCtx {
            id,
            node: Arc::clone(&self.node),
            events: self.events_tx.clone(),
            out: out.clone(),
            hello: self.hello(zone, direct),
            history_allowed: !self.cfg.state_only && zone == Zone::Clearnet,
            tor_zone: zone == Zone::Tor,
            kind,
            framing: self.cfg.framing.clone(),
            ping_interval: self.cfg.ping_interval,
            ping_timeout: self.cfg.ping_timeout,
            shared: Arc::clone(&self.shared),
            in_peer: Arc::new(Semaphore::new(IN_PEER_KIB as usize)),
            witness_page_max: self.cfg.witness_page_max,
            traffic: Arc::clone(&traffic),
            budget: self.shared.frame_budget(direction == Direction::Inbound),
            max_tx_frame: peer::max_tx_frame(&self.params.witness_max),
            slot_key: peer::key_hash(&ban_key),
        };
        let task = tokio::spawn(peer::run(stream, out_rx, ctx).in_current_span());
        tracing::debug!(
            peer = id,
            ?direction,
            ?remote,
            anon_inbound,
            ?kind,
            "connection established"
        );
        let now = Instant::now();
        self.peers.insert(
            id,
            Peer {
                direction,
                kind,
                ban_key,
                ip,
                anon_inbound,
                onion_path,
                zone,
                feeler: purpose == Purpose::Feeler,
                seed: purpose == Purpose::Seed,
                remote,
                dial,
                local_addr,
                out,
                task: task.abort_handle(),
                ready: false,
                best_height: 0,
                services: Services::empty(),
                score: Score::new(now),
                connected: now,
                last_useful: None,
                known_blocks: BoundedSet::new(KNOWN_PER_PEER),
                known_txs: BoundedSet::new(KNOWN_PER_PEER),
                header_wire: None,
                headers_since: None,
                headers_from: None,
                headers_retry: false,
                headers_late_until: None,
                headers_checking: false,
                next_resync: now,
                sync_resume: None,
                presync: Vec::new(),
                presync_base: 0,
                presync_base_work: U256::ZERO,
                getpeers_sent: false,
                got_peers: false,
                answered_getpeers: false,
                version: 0,
                advertises_rpc: self.advertises_rpc_on(zone, direct),
                got_rpc_endpoint: false,
                got_public_nodes: false,
                verifying: 0,
                verify_queue: VecDeque::new(),
                tx_requested: 0,
                inv_queue: Vec::new(),
                tx_unanswered: 0,
                rx_samples: VecDeque::from([(now, 0)]),
                traffic,
            },
        );
    }

    /// An inbound connection whose remote address is the local address of one of our own
    /// outbound connections is a connection to ourselves.
    fn self_connection(&self, peer: PeerId) -> Option<PeerId> {
        let p = self.peers.get(&peer)?;
        if p.anon_inbound {
            return None;
        }
        let (inbound_remote, outbound_local, want_dir) = match (p.direction, &p.remote) {
            (Direction::Inbound, Remote::Direct(sa)) => (Some(*sa), None, Direction::Outbound),
            (Direction::Outbound, _) => (None, p.local_addr, Direction::Inbound),
            _ => return None,
        };
        self.peers
            .iter()
            .find(|(id, q)| {
                **id != peer
                    && q.direction == want_dir
                    && match (inbound_remote, outbound_local) {
                        (Some(r), _) => q.local_addr == Some(r),
                        (None, Some(l)) => matches!(q.remote, Remote::Direct(sa) if sa == l),
                        _ => false,
                    }
            })
            .map(|(id, _)| *id)
    }

    async fn on_ready(&mut self, peer: PeerId, hello: Hello) {
        if let Some(other) = self.self_connection(peer) {
            tracing::info!("dropping connection to self");
            for id in [peer, other] {
                if let Some(d) = self.peers.get(&id).and_then(|p| p.dial.clone()) {
                    self.zone_mut(Zone::of_addr(&d.addr)).book.remove(&d.addr);
                }
                self.remove_peer(id);
            }
            return;
        }
        self.learn_hello_onion(peer, &hello);
        if self.peers.get(&peer).is_some_and(|p| p.feeler) {
            tracing::debug!(peer, "feeler verified its address");
            self.remove_peer(peer);
            return;
        }
        if self.peers.get(&peer).is_some_and(|p| p.seed) {
            // A seed (D178): ask for its address lists only; the connection is closed once
            // they arrived (or after a timeout). It is never a peer for anything else.
            if let Some(p) = self.peers.get_mut(&peer) {
                p.version = hello.protocol_version;
                p.services = hello.services;
                p.getpeers_sent = true;
            }
            if !self.send(peer, Message::GetPeers) {
                self.remove_peer(peer);
            }
            return;
        }
        let (outbound, advertise) = {
            let Some(p) = self.peers.get_mut(&peer) else {
                return;
            };
            p.ready = true;
            p.best_height = hello.best_height;
            p.services = hello.services;
            p.version = hello.protocol_version;
            (
                p.direction == Direction::Outbound,
                p.advertises_rpc && p.version >= PUBLIC_NODES_VERSION,
            )
        };
        tracing::info!(peer, height = hello.best_height, outbound, "peer ready");
        // Our public RPC endpoint, over its own network only (06 §6.8, D136).
        if advertise && let Some(a) = self.cfg.public_rpc.clone() {
            self.send(peer, Message::RpcEndpoint(a, self.cfg.public_rpc_fp));
        }
        if outbound
            && self.send(peer, Message::GetPeers)
            && let Some(p) = self.peers.get_mut(&peer)
        {
            p.getpeers_sent = true;
        }
        if !self.carries_blocks(peer) {
            // A Tor-zone peer: stem transactions and addresses only, no sync (D380).
            if outbound {
                self.retry_held().await;
            }
            self.warn_no_block_source();
            return;
        }
        if self.snap.active() {
            self.snap_on_ready(peer).await;
        } else {
            self.send_get_headers(peer, None).await;
        }
        let pending = with_node(&self.node, |n| n.pending_epoch_proofs())
            .await
            .unwrap_or_default();
        let invs: Vec<EpochProofInv> = pending
            .iter()
            .map(|e| EpochProofInv {
                epoch: e.epoch,
                id: ids::epoch_proof_id(e),
            })
            .take(kd_p2p::message::MAX_INV_EPOCH_PROOFS)
            .collect();
        if !invs.is_empty() {
            self.send(peer, Message::InvEpochProof(invs));
        }
        if outbound {
            self.retry_held().await;
        }
    }

    /// After a handshake: an address we dialled is verified (Monero's white list, Bitcoin's
    /// tried table); on a connection to or from an onion service (06 §6.8, D140) the onion
    /// address the peer claims in its `Hello` is learned (from an inbound peer as an unverified
    /// claim, [`addrbook`]).
    fn learn_hello_onion(&mut self, peer: PeerId, hello: &Hello) {
        let Some(p) = self.peers.get(&peer) else {
            return;
        };
        let (onion_path, inbound, dial) = (
            p.onion_path,
            p.direction == Direction::Inbound,
            p.dial.clone(),
        );
        if let Some(d) = &dial {
            self.zone_mut(Zone::of_addr(&d.addr))
                .book
                .mark_verified(&d.addr, unix_now());
        }
        if !onion_path {
            return;
        }
        let now = Instant::now();
        let source = onion_source(dial.as_ref());
        let Some(a) = hello.anon_address.clone().map(PeerAddr::Anon) else {
            return;
        };
        if self.cfg.tor_proxy.is_none() || self.is_own_onion(&a) {
            return;
        }
        self.zone_mut(Zone::Tor)
            .book
            .add_onion(a, &source, inbound, now, random_below);
    }

    async fn on_message(&mut self, peer: PeerId, msg: Message) {
        let Some(p) = self.peers.get(&peer) else {
            return;
        };
        if p.seed {
            // A seed connection carries only the seed's address lists (D178).
            match msg {
                Message::Peers(list) => self.on_peers(peer, list),
                Message::PublicNodes(list) => self.on_public_nodes(peer, list),
                _ => {}
            }
            return;
        }
        if !p.ready {
            return;
        }
        if p.zone == Zone::Tor
            && matches!(
                msg,
                Message::CompactBlock(_) | Message::InvTx(_) | Message::InvEpochProof(_)
            )
        {
            // The Tor zone carries stem transactions only (06 §6.8, D380): an announcement of a
            // block, a fluff-phase transaction or an epoch proof is ignored without penalty, as
            // messages of the other zone are (node policy: an older node may still send them).
            // Replies were never requested here and stay unsolicited (scored below).
            tracing::debug!(
                peer,
                "{:?} ignored on a Tor-zone connection",
                msg.message_type()
            );
            return;
        }
        match msg {
            Message::Peers(list) => self.on_peers(peer, list),
            Message::GetPeers => self.on_get_peers(peer),
            Message::RpcEndpoint(a, fp) => self.on_rpc_endpoint(peer, a, fp),
            Message::PublicNodes(list) => self.on_public_nodes(peer, list),
            Message::Headers(hs) => self.on_wire_headers(peer, hs).await,
            Message::BlockData(bd) if self.history.expects(peer, &ids::block_id(&bd.header)) => {
                let bd = *bd;
                self.history_on_block(peer, ids::block_id(&bd.header), bd.body)
                    .await;
            }
            Message::BlockData(bd)
                if self.tail_proofs.expects(peer, &ids::block_id(&bd.header)) =>
            {
                let bd = *bd;
                self.tail_proofs_on_block(peer, ids::block_id(&bd.header), bd.body);
            }
            Message::BlockNotFound(list) => self.on_block_not_found(peer, list),
            Message::BlockData(bd) => {
                let bd = *bd;
                let id = ids::block_id(&bd.header);
                match self
                    .download
                    .on_block_data(peer, &bd.header, bd.body, Instant::now())
                {
                    DataOutcome::Unsolicited => {
                        self.misbehave(peer, ban::UNSOLICITED, "unsolicited block data");
                    }
                    DataOutcome::Late | DataOutcome::Deferred => {}
                    DataOutcome::BadBody => {
                        self.misbehave(
                            peer,
                            ban::INVALID_BLOCK,
                            "block body does not match its header",
                        );
                        self.schedule_downloads();
                    }
                    DataOutcome::NeedWitnesses => self.start_witnesses(id).await,
                    DataOutcome::Ready => self.process_ready().await,
                    DataOutcome::Retry => self.schedule_downloads(),
                }
            }
            Message::Witness {
                block_id,
                start,
                witnesses,
            } => {
                match self
                    .download
                    .on_witness(peer, &block_id, start, witnesses, Instant::now())
                {
                    WitnessOutcome::Unsolicited => {
                        self.misbehave(peer, ban::UNSOLICITED, "unsolicited witnesses");
                    }
                    WitnessOutcome::Late => {}
                    o => self.on_witness_outcome(peer, block_id, o).await,
                }
            }
            Message::CompactBlock(cb) => self.on_compact(peer, *cb).await,
            Message::BlockTxs { block_id, txs } => self.on_block_txs(peer, block_id, txs).await,
            Message::InvTx(invs) => self.on_inv_tx(peer, invs).await,
            Message::Tx(t) => self.on_tx(peer, *t, false),
            Message::StemTx(t) => self.on_tx(peer, *t, true),
            Message::InvEpochProof(invs) => self.on_inv_epoch(peer, invs).await,
            Message::EpochProof(e) => self.on_epoch_proof(peer, e),
            Message::ChainProof { epoch, proof } => {
                self.snap_on_chain_proof(peer, epoch, proof).await;
            }
            Message::SnapshotManifest(m) => self.snap_on_manifest(peer, m).await,
            Message::SnapshotChunk(c) => self.snap_on_chunk(peer, c),
            Message::StateFields { block_id, sigmas } => {
                self.snap_on_fields(peer, block_id, sigmas);
            }
            // Requests and Ping/Pong are answered by the peer task.
            _ => {}
        }
    }

    // ----- addresses and connections -------------------------------------------------------

    fn on_peers(&mut self, peer: PeerId, list: Vec<PeerAddr>) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if !p.getpeers_sent {
            self.misbehave(peer, ban::UNSOLICITED, "unsolicited peers");
            return;
        }
        if p.got_peers {
            return;
        }
        p.got_peers = true;
        let zone = p.zone;
        let (seed, version) = (p.seed, p.version);
        // Source group: in the clearnet zone the peer's network group (also the address we
        // dialled through a Tor exit: every such peer its own group, H8); in the Tor zone the
        // onion host we dialled (D140).
        let source = match zone {
            Zone::Clearnet => remote_ip(p).map_or_else(|| vec![0x10], addrbook::ip_group),
            Zone::Tor => onion_source(p.dial.as_ref()),
        };
        let onions = self.cfg.tor_proxy.is_some();
        let now = Instant::now();
        for a in list {
            // Addresses of the other zone are ignored without penalty (D177): an IP address
            // learned over Tor is never served on clearnet, an onion address learned over
            // clearnet never over Tor (D42, D140).
            if Zone::of_addr(&a) != zone {
                continue;
            }
            if matches!(a, PeerAddr::Anon(_)) {
                if onions && !self.is_own_onion(&a) {
                    self.zone_mut(Zone::Tor)
                        .book
                        .add_onion(a, &source, false, now, random_below);
                }
                continue;
            }
            if !self.cfg.allow_private_addrs && !addrbook::routable(&a) {
                continue;
            }
            if socket_addr(&a).is_some_and(|sa| Some(sa) == self.own_listen) {
                continue;
            }
            self.zone_mut(Zone::Clearnet)
                .book
                .add_learned(a, &source, now);
        }
        if seed && version < PUBLIC_NODES_VERSION {
            tracing::debug!(peer, "seed connection done");
            self.remove_peer(peer);
        }
    }

    /// Answer `GetPeers` (once per connection) with a random sample of the address book of the
    /// connection's zone (D177), never our current outbound peers. In the Tor zone: our own
    /// onion address first, then learned onion addresses verified within [`ONION_FRESH`]; in
    /// the clearnet zone: IP addresses (06 §6.8, D140). One reply therefore never names both
    /// of our identities, and nothing learned in one zone is served in the other.
    fn on_get_peers(&mut self, peer: PeerId) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if p.answered_getpeers {
            return;
        }
        p.answered_getpeers = true;
        let zone = p.zone;
        let outbound: HashSet<PeerAddr> = self
            .peers
            .values()
            .filter(|p| p.direction == Direction::Outbound)
            .filter_map(|p| p.dial.as_ref().map(|d| d.addr.clone()))
            .collect();
        let own = self.own_listen;
        let allow_private = self.cfg.allow_private_addrs;
        let mut reply: Vec<PeerAddr> = Vec::new();
        if zone == Zone::Tor
            && let Some(a) = &self.cfg.onion_address
        {
            reply.push(PeerAddr::Anon(a.clone()));
        }
        let unix = unix_now();
        let sample = self.zone(zone).book.sample(
            PEERS_REPLY - reply.len(),
            |a, e| {
                if outbound.contains(a) || Zone::of_addr(a) != zone {
                    return false;
                }
                match a {
                    PeerAddr::Anon(_) => {
                        !self.is_own_onion(a)
                            && e.verified
                                .is_some_and(|t| unix.saturating_sub(t) < ONION_FRESH.as_secs())
                    }
                    _ => {
                        (allow_private || addrbook::routable(a))
                            && socket_addr(a).is_none_or(|sa| Some(sa) != own)
                    }
                }
            },
            random_below,
        );
        reply.extend(sample);
        self.send(peer, Message::Peers(reply));
        // Public RPC endpoints of the zone, to peers that know the message (06 §6.8, D136).
        if self
            .peers
            .get(&peer)
            .is_some_and(|p| p.version >= PUBLIC_NODES_VERSION)
        {
            let list = self.public_sample(MAX_PUBLIC_NODES, &[zone]);
            self.send(peer, Message::PublicNodes(list));
        }
    }

    /// Whether `a`, received from a peer, may enter the public-endpoint table: an IP address,
    /// routable except on a devnet, or an onion name with a port; not our own endpoint
    /// (06 §6.8).
    fn acceptable_endpoint(&self, a: &PeerAddr) -> bool {
        if !self.cfg.allow_private_addrs && !addrbook::routable(a) {
            return false;
        }
        if let PeerAddr::Anon(x) = a
            && x.port().is_none()
        {
            return false;
        }
        self.cfg.public_rpc.as_ref() != Some(a)
    }

    /// A peer's own public RPC endpoint and its key fingerprint (06 §6.8, D136, D162): accepted
    /// once per connection from a peer that announced `PUBLIC_RPC`, kept in the connection's
    /// zone (D177) only if it belongs to it (an IP endpoint: the connection's remote address).
    fn on_rpc_endpoint(&mut self, peer: PeerId, a: PeerAddr, fp: [u8; 32]) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if !p.services.contains(Services::PUBLIC_RPC) || p.got_rpc_endpoint {
            self.misbehave(peer, ban::UNSOLICITED, "unsolicited RPC endpoint");
            return;
        }
        p.got_rpc_endpoint = true;
        let (zone, ip, inbound) = (p.zone, remote_ip(p), p.direction == Direction::Inbound);
        if Zone::of_addr(&a) != zone {
            tracing::debug!(peer, "RPC endpoint of another zone ignored");
            return;
        }
        let same_host = match &a {
            PeerAddr::Ipv4 { ip: x, .. } => ip == Some(canonical_ip(IpAddr::V4(*x))),
            PeerAddr::Ipv6 { ip: x, .. } => ip == Some(canonical_ip(IpAddr::V6(*x))),
            PeerAddr::Anon(_) => true,
        };
        if !same_host || !self.acceptable_endpoint(&a) {
            tracing::debug!(peer, "RPC endpoint ignored");
            return;
        }
        let now = self.now_i64();
        self.zone_mut(zone)
            .pubnodes
            .direct((a, fp), peer, inbound, now);
    }

    /// Gossiped public RPC endpoints (06 §6.8, D136): accepted once per connection, after our
    /// `GetPeers`, into the connection's zone; endpoints of the other zone are ignored (D177).
    fn on_public_nodes(&mut self, peer: PeerId, list: Vec<(PeerAddr, [u8; 32], u8)>) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if !p.getpeers_sent || p.got_public_nodes {
            self.misbehave(peer, ban::UNSOLICITED, "unsolicited public nodes");
            return;
        }
        p.got_public_nodes = true;
        let (zone, seed) = (p.zone, p.seed);
        let now = self.now_i64();
        for (a, fp, age) in list {
            if Zone::of_addr(&a) == zone && self.acceptable_endpoint(&a) {
                self.zone_mut(zone).pubnodes.gossiped((a, fp), age, now);
            }
        }
        if seed {
            tracing::debug!(peer, "seed connection done");
            self.remove_peer(peer);
        }
    }

    /// Whether `a` is connected or being dialled, whichever way.
    fn is_busy(&self, a: &PeerAddr) -> bool {
        self.peers
            .values()
            .any(|p| p.dial.as_ref().is_some_and(|d| d.addr == *a))
            || self.dialing.iter().any(|d| d.addr == *a)
    }

    /// Whether `d` (this address, this way) is connected or being dialled. An address may be
    /// connected once directly and once through Tor (a `tx_proxy_only` node whose only known
    /// peer is on clearnet still needs a Tor path for its own transactions).
    fn is_busy_dial(&self, d: &Dial) -> bool {
        self.dialing.contains(d) || self.peers.values().any(|p| p.dial.as_ref() == Some(d))
    }

    /// Seeds (D178, as Monero's): a zone without a verified address that has not failed since
    /// (Monero: an empty white list) asks one seed of the zone, chosen at random, for
    /// addresses. The seed connection fetches its `Peers` (and `PublicNodes`) and is closed;
    /// the seed is never a peer for anything else and never enters the address book. At most
    /// one seed contact per zone per [`NetConfig::seed_interval`]; none in exclusive mode.
    fn seed_contact(&mut self, now: Instant) {
        if !self.cfg.exclusive_peers.is_empty() {
            return;
        }
        for z in Zone::ALL {
            if now < self.zone(z).next_seed {
                continue;
            }
            let white = self
                .zone(z)
                .book
                .iter()
                .any(|(_, e)| e.verified.is_some() && e.fails == 0);
            let busy = self.peers.values().any(|p| p.seed && p.zone == z)
                || self.seed_dials.iter().any(|d| Zone::of_addr(&d.addr) == z);
            if white || busy {
                continue;
            }
            // A Tor-only node reaches clearnet seeds through Tor exits (D174).
            let Some(via) = self.zone_via(z) else {
                continue;
            };
            let cands: Vec<Dial> = self
                .cfg
                .seeds
                .iter()
                .filter(|a| Zone::of_addr(a) == z)
                .filter(|a| socket_addr(a).is_none_or(|sa| Some(sa) != self.own_listen))
                .map(|a| Dial {
                    addr: a.clone(),
                    via,
                })
                .filter(|d| !self.dialing.contains(d) && self.dial_allowed(d))
                .collect();
            if cands.is_empty() {
                continue;
            }
            let i = usize::try_from(random_below(cands.len() as u64)).unwrap_or(0);
            let Some(d) = cands.into_iter().nth(i) else {
                continue;
            };
            self.zone_mut(z).next_seed = now + self.cfg.seed_interval;
            tracing::info!(
                zone = z.name(),
                "no verified address: fetching addresses from a seed"
            );
            self.seed_dials.insert(d.clone());
            self.start_dial(d, now);
        }
    }

    /// Seed connections that did not deliver their address lists in time are closed.
    fn drop_stale_seed_connections(&mut self, now: Instant) {
        let limit = self.cfg.request_timeout.saturating_mul(2);
        let stale: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, p)| p.seed && now.saturating_duration_since(p.connected) > limit)
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            self.remove_peer(id);
        }
    }

    /// The transport of the outbound connections of `zone`: the Tor zone through the Tor proxy
    /// (none without one), the clearnet zone directly or, for a Tor-only node, through Tor
    /// exits (D174).
    fn zone_via(&self, zone: Zone) -> Option<Via> {
        match zone {
            Zone::Tor => self.cfg.tor_proxy.map(|_| Via::Tor),
            Zone::Clearnet if self.cfg.tor_only => Some(Via::Tor),
            Zone::Clearnet if self.cfg.proxy.is_some() => Some(Via::Proxy),
            Zone::Clearnet => Some(Via::Direct),
        }
    }

    /// The outbound limit of `zone` (D197): [`NetConfig::max_outbound`] for the clearnet zone,
    /// [`NetConfig::max_tor_outbound`] for the Tor zone.
    fn zone_limit(&self, zone: Zone) -> usize {
        match zone {
            Zone::Clearnet => self.cfg.max_outbound,
            Zone::Tor => self.cfg.max_tor_outbound,
        }
    }

    /// Outbound connections of `zone`, connected or being dialled (feelers and seed contacts
    /// do not count).
    fn outbound_in(&self, zone: Zone) -> usize {
        self.peers
            .values()
            .filter(|p| p.direction == Direction::Outbound && p.zone == zone)
            .filter(|p| !p.feeler && !p.seed)
            .count()
            + self
                .dialing
                .iter()
                .filter(|d| Zone::of_addr(&d.addr) == zone)
                .filter(|d| !self.feelers.contains(*d) && !self.seed_dials.contains(*d))
                .count()
    }

    /// Fills the outbound slots of each zone up to its own limit (06 §6.8 **Outbound
    /// connections**, D197, as Monero's network zones): the onion identities of the Tor zone can
    /// never take a slot of the clearnet zone, nor the other way round, whatever order their
    /// addresses arrive in.
    fn connect_more(&mut self) {
        let now = Instant::now();
        self.seed_contact(now);
        let limits = Zone::ALL.map(|z| self.zone_limit(z));
        let have = Zone::ALL.map(|z| self.outbound_in(z));
        let budgets = zone_budgets(limits, have);
        for zone in Zone::ALL {
            let Some(via) = self.zone_via(zone) else {
                continue;
            };
            let n = budgets[zone.index()];
            if n > 0 {
                // Started at once, so that the next pass sees them as busy.
                for d in self.choose_dials(now, zone, via, n) {
                    self.start_dial(d, now);
                }
            }
        }
        if self.cfg.exclusive_peers.is_empty() {
            self.feeler(now);
        }
    }

    /// Every [`NetConfig::feeler_interval`], with a Tor proxy: a short connection to a learned
    /// onion address that was never verified (else one whose verification is older than
    /// [`ONION_RECHECK`]), closed after the handshake (06 §6.8, D140). It verifies the address
    /// so that it may be relayed and, carrying our `Hello`, tells that node our own onion
    /// address. Never to an address we are connected to or dialling.
    fn feeler(&mut self, now: Instant) {
        if self.cfg.tor_proxy.is_none() || now < self.next_feeler {
            return;
        }
        self.next_feeler = now + self.cfg.feeler_interval;
        let unix = unix_now();
        let (mut fresh, mut stale) = (Vec::new(), Vec::new());
        for (a, e) in self.zone(Zone::Tor).book.iter() {
            if e.persistent
                || !matches!(a, PeerAddr::Anon(_))
                || e.next_try > now
                || self.is_busy(a)
                || self.is_own_onion(a)
            {
                continue;
            }
            let d = Dial {
                addr: a.clone(),
                via: Via::Tor,
            };
            if !self.dial_allowed(&d) {
                continue;
            }
            match e.verified {
                None => fresh.push(d),
                Some(t) if unix.saturating_sub(t) >= ONION_RECHECK.as_secs() => stale.push(d),
                Some(_) => {}
            }
        }
        let pool = if fresh.is_empty() { stale } else { fresh };
        let n = u64::try_from(pool.len()).unwrap_or(u64::MAX);
        if n == 0 {
            return;
        }
        let i = usize::try_from(random_below(n)).unwrap_or(0);
        if let Some(d) = pool.into_iter().nth(i) {
            tracing::debug!("feeler to {:?}", d.addr);
            self.feelers.insert(d.clone());
            self.start_dial(d, now);
        }
    }

    /// Up to `n` dial targets of `zone`, reached `via` (06 §6.8 "Outbound connections", D181,
    /// D197; H8 of the 2026-11-15 audit): configured peers first, then the anchors of the last
    /// run (once), then random picks: from the verified (tried) addresses with probability 7/10,
    /// else from the unverified ones (Monero's white and gray lists, 70 %); never an unverified
    /// onion address claimed by an inbound peer (feelers verify those). A node with a Tor proxy
    /// that dials the clearnet zone directly also reaches its configured clearnet peers through
    /// Tor, so that a node sending its own transactions only over Tor has a Tor path to them.
    /// In exclusive mode only the configured (exclusive) peers.
    fn choose_dials(&mut self, now: Instant, zone: Zone, via: Via, n: usize) -> Vec<Dial> {
        let exclusive = !self.cfg.exclusive_peers.is_empty();
        let mut out: Vec<Dial> = Vec::new();
        let usable = |m: &Self, out: &[Dial], a: &PeerAddr, via: Via| {
            let d = Dial {
                addr: a.clone(),
                via,
            };
            via.reaches(a)
                && socket_addr(a).is_none_or(|sa| Some(sa) != m.own_listen)
                && !m.is_own_onion(a)
                && !m.is_busy_dial(&d)
                && !out.iter().any(|o| o.addr == *a && o.via == via)
                && m.dial_allowed(&d)
        };
        // Configured peers.
        let configured: Vec<PeerAddr> = self
            .zone(zone)
            .book
            .iter()
            .filter(|(_, e)| e.persistent && e.next_try <= now)
            .map(|(a, _)| a.clone())
            .collect();
        // One way per zone: a configured clearnet peer is no longer also dialled through Tor
        // (that connection is in the clearnet zone, which never carries own transactions of a
        // `tx_proxy_only` node any more, D380).
        for a in configured {
            if out.len() < n && usable(self, &out, &a, via) {
                out.push(Dial { addr: a, via });
            }
        }
        if exclusive {
            return out;
        }
        // Anchors of the last run, each tried once.
        let anchors = std::mem::take(&mut self.zone_mut(zone).anchors);
        let mut keep = Vec::new();
        for a in anchors {
            if !via.reaches(&a) || out.len() >= n {
                keep.push(a);
            } else if usable(self, &out, &a, via) && !self.is_busy(&a) {
                out.push(Dial { addr: a, via });
            }
        }
        self.zone_mut(zone).anchors = keep;
        // Random picks among the zone's verified and unverified candidates.
        let (mut tried, mut new) = (Vec::new(), Vec::new());
        for (a, e) in self.zone(zone).book.iter() {
            if e.persistent || e.next_try > now || (e.inbound && e.verified.is_none()) {
                continue;
            }
            // A learned address is connected one way only (two connections to one peer,
            // directly and through Tor, would let it link them).
            if !usable(self, &out, a, via) || self.is_busy(a) {
                continue;
            }
            if e.verified.is_some() {
                tried.push(a.clone());
            } else {
                new.push(a.clone());
            }
        }
        let left = n.saturating_sub(out.len());
        out.extend(
            pick_addresses(tried, new, left, random_below)
                .into_iter()
                .map(|addr| Dial { addr, via }),
        );
        out
    }

    fn start_dial(&mut self, d: Dial, now: Instant) {
        if self.cfg.tor_only && d.via == Via::Direct {
            // Never reached through `connect_more`; kept as the last line of defence.
            tracing::error!(
                "tor-only node: refusing a direct connection to {:?}",
                d.addr
            );
            return;
        }
        let base = self.cfg.reconnect_base;
        if let Some(e) = self.zone_mut(Zone::of_addr(&d.addr)).book.get_mut(&d.addr) {
            let factor = 1u32 << e.fails.min(6);
            e.next_try = now + base * factor;
        }
        self.dialing.insert(d.clone());
        let transport = self.transport.clone();
        let events = self.events_tx.clone();
        let (tor_proxy, proxy) = (self.cfg.tor_proxy, self.cfg.proxy);
        let port = self.cfg.default_port;
        tokio::spawn(async move {
            let result = dial(transport, &d, tor_proxy, proxy, port)
                .await
                .map_err(|e| e.to_string());
            let _ = events.send(Event::Dialed { dial: d, result }).await;
        });
    }

    // ----- header-first sync and block download --------------------------------------------

    /// Ask `peer` for headers (one request at a time per peer), after `from` if given.
    async fn send_get_headers(&mut self, peer: PeerId, from: Option<BlockId>) {
        let Some(lane @ HeaderLane::Normal(_)) = self.snap.headers_lane() else {
            return;
        };
        let Some(p) = self.peers.get(&peer) else {
            return;
        };
        if p.header_wire.is_some() || p.headers_since.is_some() || p.headers_checking {
            return;
        }
        let buffered = from.is_some_and(|id| {
            self.download.contains(&id) || p.presync.iter().any(|(held, _, _)| *held == id)
        });
        let Some((from, mut ours)) = with_node(&self.node, move |n| {
            let from = from.filter(|id| buffered || matches!(n.header(id), Ok(Some(_))));
            (from, n.locator(MAX_LOCATOR_IDS))
        })
        .await
        else {
            return;
        };
        let mut locator: Vec<BlockId> = from.into_iter().collect();
        locator.append(&mut ours);
        locator.truncate(MAX_LOCATOR_IDS);
        if self.send(
            peer,
            Message::GetHeaders {
                locator,
                stop: [0; 48],
            },
        ) && let Some(p) = self.peers.get_mut(&peer)
        {
            let now = Instant::now();
            p.header_wire = Some(HeaderWire::new(lane, now, self.cfg.request_timeout));
            p.headers_since = Some(now);
            p.headers_from = from;
            p.headers_retry = false;
            p.headers_late_until = None;
            p.next_resync = now + RESYNC_INTERVAL;
        }
    }

    /// Where a chain whose first parent is `parent` attaches: the end (or a prefix) of the
    /// peer's low-work chain, a queued header, or a stored block.
    fn attach_point(
        &self,
        peer: PeerId,
        parent: &BlockId,
        stored: Option<(u64, U256)>,
    ) -> Option<Attach> {
        let p = self.peers.get(&peer)?;
        if let Some(pos) = p.presync.iter().position(|(id, _, _)| id == parent) {
            let first_prev = p.presync.first().map(|(_, h, _)| h.prev_id)?;
            let mut chain = self.download.chain_to(&first_prev);
            chain.extend(p.presync[..=pos].iter().map(|(_, h, _)| h.clone()));
            return Some(Attach {
                chain,
                base_work: p.presync[pos].2,
                base_height: p.presync_base,
                presync_keep: Some(pos + 1),
            });
        }
        if let Some((height, work)) = self.download.work(parent) {
            let chain = self.download.chain_to(parent);
            let base_height = height.saturating_sub(chain.len() as u64);
            return Some(Attach {
                chain,
                base_work: work,
                base_height,
                presync_keep: None,
            });
        }
        let (height, work) = stored?;
        Some(Attach {
            chain: Vec::new(),
            base_work: work,
            base_height: height,
            presync_keep: None,
        })
    }

    async fn on_wire_headers(&mut self, peer: PeerId, hs: Vec<Header>) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(wire) = p.header_wire.take() else {
            self.misbehave(peer, ban::UNSOLICITED, "unsolicited headers");
            return;
        };
        if wire.applies(self.snap.headers_lane(), Instant::now()) {
            match wire.lane {
                HeaderLane::Normal(_) => self.on_headers(peer, hs).await,
                HeaderLane::Snapshot(_) => self.snap_on_headers(peer, hs),
            }
            return;
        }
        // Drain the obsolete reply. It proves nothing about the current locator or
        // phase, but we can now safely use this connection for a current request.
        match wire.lane {
            HeaderLane::Normal(_) => {
                p.headers_since = None;
                p.headers_late_until = None;
                p.headers_from = None;
                p.headers_retry = false;
            }
            HeaderLane::Snapshot(generation) => self.snap.drain_headers(peer, generation),
        }
        if self.snap.active() {
            self.snap_on_ready(peer).await;
        } else {
            self.send_get_headers(peer, None).await;
        }
    }

    async fn on_headers(&mut self, peer: PeerId, hs: Vec<Header>) {
        let now = Instant::now();
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        let solicited = p.headers_since.take().is_some();
        let requested_from = p.headers_from;
        let late = p.headers_late_until.take().is_some_and(|t| now <= t);
        if !solicited && !late {
            self.misbehave(peer, ban::UNSOLICITED, "unsolicited headers");
            return;
        }
        if p.headers_checking {
            return;
        }
        if hs.is_empty() {
            // Nothing beyond our chain: its claimed height is not asked for again until it
            // announces a block (06 §6.8, D181; L5).
            p.best_height = p.best_height.min(self.tip.1);
            return;
        }
        if self.verification_paused(peer) {
            // Its key sent headers without valid proof of work shortly before (D181, H3).
            tracing::debug!(peer, "headers dropped: verification back-off");
            return;
        }
        let Ok(slot) = Arc::clone(&self.header_slots).try_acquire_owned() else {
            if let Some(p) = self.peers.get_mut(&peer) {
                p.headers_retry = true;
            }
            return;
        };
        if let Some(p) = self.peers.get_mut(&peer) {
            p.headers_retry = false;
        }
        let full = hs.len() == MAX_HEADERS;
        let ids: Vec<BlockId> = hs.iter().map(ids::block_id).collect();
        for i in 1..hs.len() {
            if hs[i].prev_id != ids[i - 1] || Some(hs[i].height) != hs[i - 1].height.checked_add(1)
            {
                self.misbehave(peer, ban::BAD_HEADERS, "headers are not a chain");
                return;
            }
        }
        let ids_c = ids.clone();
        let first_prev = hs[0].prev_id;
        let Some((known, stored_prev, mut observed_tip)) = with_node(&self.node, move |n| {
            let known: Vec<bool> = ids_c.iter().map(|i| n.has_block(i)).collect();
            (
                known,
                n.header(&first_prev).map(|header| header.map(|h| h.height)),
                n.tip().1,
            )
        })
        .await
        else {
            return;
        };
        let stored_prev = match stored_prev {
            Ok(header) => header,
            Err(error) => {
                tracing::warn!(peer, "local parent-header lookup failed: {error}");
                return;
            }
        };
        // One set per batch, not a scan of the low-work chain per header (L6).
        let presync: HashSet<BlockId> = self
            .peers
            .get(&peer)
            .map(|p| p.presync.iter().map(|(x, _, _)| *x).collect())
            .unwrap_or_default();
        let in_presync = |id: &BlockId| presync.contains(id);
        // Skip what we already have (stored, queued, or in this peer's low-work chain).
        let skip = ids
            .iter()
            .enumerate()
            .take_while(|(i, id)| known[*i] || self.download.contains(id) || in_presync(id))
            .count();
        // The peer has these blocks too: another source to download them from (blocks whose
        // witnesses the first source pruned, e.g. for an archival node).
        for id in &ids[..skip] {
            self.download.add_source(id, peer);
        }
        if let Some(p) = self.peers.get_mut(&peer) {
            p.best_height = p.best_height.max(hs[hs.len() - 1].height);
        }
        if skip == hs.len() {
            if full {
                self.send_get_headers(peer, ids.last().copied()).await;
            } else if let Some(p) = self.peers.get_mut(&peer) {
                // Only headers we have: the peer's best is the last of them (L5).
                p.best_height = hs[hs.len() - 1].height;
            }
            return;
        }
        let parent = if skip == 0 { first_prev } else { ids[skip - 1] };
        let stored = if skip == 0 {
            stored_prev.map(|h| (h, U256::ZERO))
        } else if known[skip - 1] {
            Some((hs[skip - 1].height, U256::ZERO))
        } else {
            None
        };
        let stored = match stored {
            Some((h, _)) => {
                let Some((work, tip)) =
                    with_node(&self.node, move |n| (n.cumulative_work(&parent), n.tip().1)).await
                else {
                    return;
                };
                // This awaited lookup can observe GC after the first snapshot. Keep its
                // absent/present parent verdict paired with the height from the same lock.
                observed_tip = tip;
                work.map(|work| (h, work))
            }
            None => None,
        };
        let Some(attach) = self.attach_point(peer, &parent, stored) else {
            if requested_from == Some(parent) {
                // The peer answered from the cursor we supplied. Losing it locally is
                // not a peer fault; restart from the current locator instead.
                self.send_get_headers(peer, None).await;
                return;
            }
            // Live side-header collection can forget an expired parent. Its old height
            // already puts this branch outside the local reorg policy; no peer fault.
            if crate::chain::expired_parent_depth(
                hs[skip].height,
                observed_tip,
                self.params.reorg_horizon(),
            )
            .is_none()
            {
                self.misbehave(peer, ban::BAD_HEADERS, "headers do not connect");
            }
            return;
        };
        let new: Vec<Header> = hs[skip..].to_vec();
        if let Some(p) = self.peers.get_mut(&peer) {
            p.headers_checking = true;
        }
        // Linkage, timestamps and targets under the node lock; proof of work without it.
        let node = Arc::clone(&self.node);
        let pow = Arc::clone(&self.pow);
        let sem = Arc::clone(&self.verify_sem);
        let events = self.events_tx.clone();
        tokio::spawn(async move {
            let Attach {
                chain,
                base_work,
                base_height,
                presync_keep,
            } = attach;
            let new_c = new.clone();
            let jobs = with_node(&node, move |n| match n.header_jobs(&chain, &new_c) {
                Ok(j) => (j, None),
                Err((i, e)) => {
                    let prefix = new_c.get(..i).unwrap_or(&[]);
                    (n.header_jobs(&chain, prefix).unwrap_or_default(), Some(e))
                }
            })
            .await;
            let (mut jobs, mut error) = jobs.unwrap_or((Vec::new(), Some(NodeError::Corrupt)));
            if let Err((i, e)) = check_pow(jobs.clone(), pow, sem).await {
                jobs.truncate(i);
                error = Some(e);
            }
            let works = jobs.iter().map(crate::node::PowJob::work).collect();
            let _ = events
                .send(Event::HeadersChecked(Box::new(HeadersChecked {
                    peer,
                    parent,
                    presync_keep,
                    base_work,
                    base_height,
                    headers: new,
                    works,
                    error,
                    full,
                    slot,
                })))
                .await;
        });
    }

    async fn on_headers_checked(&mut self, c: HeadersChecked) {
        let HeadersChecked {
            peer,
            parent,
            presync_keep,
            base_work,
            base_height,
            mut headers,
            works,
            error,
            full,
            slot: _slot,
        } = c;
        let present = match self.peers.get_mut(&peer) {
            Some(p) => {
                p.headers_checking = false;
                true
            }
            None => false,
        };
        // The penalties count also for a peer that left while its headers were checked: it is
        // scored by its key ([`ban::Tombstones`], H3, D181), as are invalid proofs, so that a
        // header without valid proof of work or one contradicting a checkpoint (D179) cannot
        // escape its sanction by closing the connection first.
        match &error {
            Some(NodeError::BadHeader("insufficient proof of work")) => {
                self.verification_failed(peer);
                self.misbehave(
                    peer,
                    ban::INVALID_BLOCK,
                    "header without valid proof of work",
                );
            }
            // A header contradicting a checkpoint, or forking below a passed one (D179): as an
            // invalid block (Monero drops a peer whose block fails a checkpoint).
            Some(NodeError::BadHeader(CHECKPOINT_REASON) | NodeError::BelowCheckpoint) => {
                self.misbehave(peer, ban::INVALID_BLOCK, "header contradicts a checkpoint");
            }
            Some(NodeError::BadHeader(_) | NodeError::Chain(ChainError::InvalidParent)) => {
                self.misbehave(peer, ban::BAD_HEADERS, "invalid header");
            }
            Some(e) => tracing::debug!(peer, "headers not used: {e}"),
            None => {}
        }
        if !present {
            return;
        }
        headers.truncate(works.len());
        let Some(last) = headers.last() else {
            return;
        };
        let last_id = ids::block_id(last);

        // The attach point may have changed while the batch was checked.
        let still = match presync_keep {
            Some(k) => self.peers.get(&peer).is_some_and(|p| {
                p.presync.len() >= k && p.presync.get(k - 1).is_some_and(|(id, _, _)| *id == parent)
            }),
            None => {
                self.download.contains(&parent)
                    || with_node(&self.node, move |n| n.has_block(&parent))
                        .await
                        .unwrap_or(false)
            }
        };
        if !still {
            return;
        }
        let mut cum = base_work;
        let chain: Vec<(BlockId, Header, U256)> = headers
            .into_iter()
            .zip(works)
            .map(|(h, w)| {
                cum = cum.saturating_add(w);
                (ids::block_id(&h), h, cum)
            })
            .collect();
        let last_work = cum;
        let tip_work = self.tip_work;
        let tip_height = self.tip.1;
        let horizon = self.horizon;
        let presync_max = self.presync_max;
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        match presync_keep {
            Some(k) => p.presync.truncate(k),
            None => {
                p.presync.clear();
                p.presync_base = base_height;
                p.presync_base_work = base_work;
            }
        }
        p.presync.extend(chain);
        if last_work > tip_work {
            // The branch has more work than ours: download it.
            let branch = std::mem::take(&mut p.presync);
            let mut prev_work = p.presync_base_work;
            let first_prev = branch.first().map(|(_, h, _)| h.prev_id);
            let mut last_added = None;
            let mut queue_full = false;
            for (id, h, w) in branch {
                if !self.download.add(id, h, peer, w, last_work) {
                    queue_full = true;
                    break;
                }
                if let Some(own) = w.checked_sub(prev_work) {
                    self.download.set_own_work(&id, own);
                }
                prev_work = w;
                last_added = Some(id);
            }
            if let Some(fp) = first_prev {
                self.download.raise_branch_work(&fp, last_work);
            }
            if queue_full {
                // Pause: resume after the last queued header when the queue has room.
                if let Some(p) = self.peers.get_mut(&peer) {
                    p.sync_resume = Some(last_added.or(first_prev).unwrap_or(parent));
                }
            } else if full && error.is_none() {
                self.send_get_headers(peer, Some(last_id)).await;
            }
        } else if tip_height > p.presync_base.saturating_add(horizon) {
            // A fork below the reorg horizon: useless.
            tracing::debug!(peer, "ignoring a low-work fork below the reorg horizon");
            p.presync.clear();
        } else if p.presync.len() > presync_max {
            p.presync.clear();
            self.misbehave(peer, ban::BAD_HEADERS, "long low-work header chain");
        } else if full && error.is_none() {
            // Not more work than ours yet; it may still overtake.
            self.send_get_headers(peer, Some(last_id)).await;
        }
        self.schedule_downloads();
    }

    /// Start collecting the witnesses of a downloaded body: take those the node holds
    /// (mempool, stem transactions the delivering peer knows we hold, and main-chain blocks
    /// that the block's branch would replace — a competing branch often repeats their
    /// transactions) and request only the rest from the peer. Reading stored blocks is
    /// bounded ([`prefill`]): only blocks above the branch's fork point within the reorg
    /// horizon, one block per use of the node lock, at most the block's reserved witness
    /// bytes in total.
    async fn start_witnesses(&mut self, id: BlockId) {
        let Some((peer, txids)) = self.download.prefill_txids(&id) else {
            return;
        };
        let cap = self.download.witness_cap(&id).unwrap_or(0);
        // The stored block the branch attaches to (parent of its oldest queued block).
        let attach = self.download.chain_to(&id).first().map(|h| h.prev_id);
        let stem_ok = self.stem_known_to(peer);
        let horizon = self.horizon;
        let prefilled = with_node(&self.node, move |n| {
            let fork = match attach {
                Some(id) => fork_height(n, id, horizon),
                None => Ok(None),
            };
            let mut local_error = None;
            let tip = n.tip().1;
            let mut local: Vec<Option<Witness>> = Vec::with_capacity(txids.len());
            let mut hits = Vec::new();
            let mut stem_used = false;
            for (slot, t) in txids.iter().enumerate() {
                if let Some(e) = n.mempool().get(t) {
                    local.push(Some(e.witness.clone()));
                    continue;
                }
                if let Some(e) = stem_ok.contains(t).then(|| n.stem_pool().get(t)).flatten() {
                    stem_used = true;
                    local.push(Some(e.witness.clone()));
                    continue;
                }
                local.push(None);
                let (Ok(Some(fork)), Some((block, index))) = (&fork, n.tx_location(t)) else {
                    continue;
                };
                match n.header(&block) {
                    Ok(Some(header)) if prefill::reusable(header.height, *fork, tip, horizon) => {
                        hits.push(prefill::ChainHit { slot, block, index })
                    }
                    Ok(_) => {}
                    Err(error) => {
                        if local_error.is_none() {
                            local_error = Some(error);
                        }
                    }
                }
            }
            if let Err(error) = fork
                && local_error.is_none()
            {
                local_error = Some(error);
            }
            (local, hits, stem_used, local_error)
        })
        .await;
        let Some((mut local, hits, stem_used, local_error)) = prefilled else {
            return;
        };
        if let Some(error) = local_error {
            // Optional local chain reuse failed, not the peer or the block. Still apply pool
            // copies/stem timing and request the remaining witnesses, so an unsent request
            // cannot later become a timeout sanction against the honest delivering peer.
            tracing::warn!("local chain-witness prefill unavailable: {error}");
        }
        let node = Arc::clone(&self.node);
        let from_chain = prefill::load_chain_witnesses(hits, cap, |b, indexes, budget| {
            let node = Arc::clone(&node);
            async move {
                with_node(&node, move |n| n.block_witnesses_at(&b, &indexes, budget))
                    .await
                    .flatten()
            }
        })
        .await;
        for (slot, w) in from_chain {
            if let Some(s) = local.get_mut(slot) {
                *s = Some(w);
            }
        }
        let held = local.iter().flatten().count();
        if let Some(f) = self.download.prefill(&id, peer, local, Instant::now()) {
            tracing::debug!(peer, held, ?f, "collecting block witnesses");
            if f == Fetch::Ready && stem_used {
                // Complete without a round trip thanks to stem transactions: hold it as long
                // as fetching them would have taken (spec 06 §6.3, D55).
                let until = Instant::now() + self.stem_delay(peer);
                self.download.hold(&id, until);
                self.wake_at(until);
                return;
            }
            self.on_witness_outcome(peer, id, f.into()).await;
        }
    }

    /// Act on the state of a block whose witnesses are being collected from `peer`.
    async fn on_witness_outcome(&mut self, peer: PeerId, block_id: BlockId, o: WitnessOutcome) {
        match o {
            WitnessOutcome::Unsolicited => {
                self.misbehave(peer, ban::UNSOLICITED, "unsolicited witnesses");
            }
            WitnessOutcome::Late => {}
            WitnessOutcome::Next(start) => {
                tracing::trace!(peer, start, "next witness page");
                self.send(peer, Message::GetWitness { block_id, start });
            }
            WitnessOutcome::NextTxs(indexes) => {
                tracing::trace!(peer, n = indexes.len(), "missing block witnesses by index");
                self.send(peer, Message::GetBlockTxs { block_id, indexes });
            }
            WitnessOutcome::Ready => self.process_ready().await,
            WitnessOutcome::Unavailable => self.schedule_downloads(),
            WitnessOutcome::TooMany => {
                self.misbehave(peer, ban::WRONG_DATA, "too many or oversized witnesses");
                self.schedule_downloads();
            }
            WitnessOutcome::WrongTx => {
                self.misbehave(peer, ban::WRONG_DATA, "wrong block transactions");
                self.schedule_downloads();
            }
        }
    }

    fn stem_known_to(&self, peer: PeerId) -> HashSet<TxId> {
        self.stem
            .iter()
            .filter(|(_, k)| k.contains(&peer))
            .map(|(t, _)| *t)
            .collect()
    }

    /// Remember that `peer` knows we hold the stem transaction `txid`.
    fn stem_knower(&mut self, txid: TxId, peer: PeerId) {
        if let Some(k) = self.stem.get_mut(&txid)
            && !k.contains(&peer)
            && k.len() < MAX_STEM_KNOWERS
        {
            k.push(peer);
        }
    }

    /// Forget stem transactions that left the stem pool without being fluffed (mined in a
    /// block, or dropped): their embargo ends without an announcement.
    async fn sync_stem(&mut self) {
        if self.stem.is_empty() {
            return;
        }
        let ids: Vec<TxId> = self.stem.keys().copied().collect();
        let Some(gone) = with_node(&self.node, move |n| {
            ids.into_iter()
                .filter(|t| n.stem_pool().get(t).is_none())
                .collect::<Vec<TxId>>()
        })
        .await
        else {
            return;
        };
        for txid in gone {
            self.stem.remove(&txid);
            self.restemmed.remove(&txid);
            self.held.retain(|h| *h != txid);
            self.dandelion.seen_fluffed(&txid);
        }
    }

    /// A `BlockNotFound` (06 §6.7, D116): the peer does not hold these bodies. Each request
    /// for one of them moves to another source at once, without penalty; an entry not
    /// requested from this peer (and not timed out) is an unsolicited reply.
    fn on_block_not_found(&mut self, peer: PeerId, list: Vec<BlockId>) {
        let now = Instant::now();
        let mut unsolicited = false;
        let mut requeued = false;
        for id in list {
            if self.history.expects(peer, &id) {
                self.history_not_found(peer, &id, now);
            } else if self.tail_proofs.expects(peer, &id) {
                self.tail_proofs_not_found(peer, &id);
            } else {
                match self.download.on_not_found(peer, &id, now) {
                    NotFoundOutcome::Requeued => requeued = true,
                    NotFoundOutcome::Late => {}
                    NotFoundOutcome::Unsolicited => unsolicited = true,
                }
            }
        }
        if unsolicited {
            self.misbehave(peer, ban::UNSOLICITED, "unsolicited block not found");
        }
        if requeued {
            self.schedule_downloads();
        }
    }

    fn schedule_downloads(&mut self) {
        let usable: HashSet<PeerId> = self.ready_peers().into_iter().collect();
        // A block being completed from a compact block is not downloaded in full meanwhile
        // (its `BlockTxs` replies would be ambiguous); it stays queued in case that fails.
        let (compact, delayed) = (&self.compact, &self.delayed);
        let batches = self
            .download
            .schedule_except(&usable, Instant::now(), |id| {
                compact.contains(id) || delayed.contains_key(id)
            });
        for (peer, ids) in batches {
            for chunk in ids.chunks(MAX_BLOCK_DATA_IDS) {
                self.send(peer, Message::GetBlockData(chunk.to_vec()));
            }
        }
    }

    /// Round-trip-like delay for a block from `peer` completed with stem transactions.
    fn stem_delay(&self, peer: PeerId) -> Duration {
        stem_delay_for(
            self.stats.rtt(peer),
            self.cfg.stem_rtt_default,
            random_u64(),
        )
    }

    /// Deliver [`Event::Wake`] at `until`.
    fn wake_at(&self, until: Instant) {
        let events = self.events_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(until).await;
            let _ = events.send(Event::Wake).await;
        });
    }

    /// Hold a compact block completed from stem transactions until its time; gives it back
    /// if too many are held already (then it is used at once).
    fn delay_compact(&mut self, id: BlockId, partial: Partial) -> Option<Partial> {
        let bytes: usize = self.delayed.values().map(|(_, p)| p.bytes()).sum();
        if self.delayed.len() >= MAX_DELAYED
            || bytes.saturating_add(partial.bytes()) > MAX_DELAYED_BYTES
        {
            return Some(partial);
        }
        let until = Instant::now() + self.stem_delay(partial.from);
        tracing::debug!(
            peer = partial.from,
            "block completed from stem transactions: held until its time"
        );
        self.delayed.insert(id, (until, partial));
        self.wake_at(until);
        None
    }

    /// Submit the held compact blocks that are due.
    async fn submit_delayed(&mut self) {
        let now = Instant::now();
        let due: Vec<BlockId> = self
            .delayed
            .iter()
            .filter(|(_, (t, _))| *t <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in due {
            if let Some((_, p)) = self.delayed.remove(&id) {
                self.submit_compact(id, p).await;
            }
        }
    }

    /// Submit every complete block whose parent the node has, lowest first.
    async fn process_ready(&mut self) {
        let mut tip_changed = false;
        loop {
            let cands = self.download.ready_candidates();
            if cands.is_empty() {
                break;
            }
            let prevs: Vec<BlockId> = cands.iter().map(|c| c.1).collect();
            let known = with_node(&self.node, move |n| {
                prevs.iter().map(|p| n.has_block(p)).collect::<Vec<bool>>()
            })
            .await
            .unwrap_or_default();
            let mut batch = Vec::new();
            let mut included = HashSet::new();
            for (i, (id, prev)) in cands.iter().enumerate() {
                if known.get(i) == Some(&true) || included.contains(prev) {
                    batch.push(*id);
                    included.insert(*id);
                    if batch.len() >= SUBMIT_BATCH {
                        break;
                    }
                }
            }
            if batch.is_empty() {
                break;
            }
            tracing::debug!(blocks = batch.len(), "submitting downloaded blocks");
            let mut blocks = Vec::new();
            for id in &batch {
                let Some(b) = self.download.take_ready(id) else {
                    continue;
                };
                blocks.push(b);
            }
            let Some(results) = with_node(&self.node, move |n| {
                blocks
                    .into_iter()
                    .map(|b| {
                        let meta = (b.id, b.header.clone(), b.from, b.work, b.branch_work);
                        let keep = b.own;
                        if !n.has_block(&b.header.prev_id) {
                            return (meta, keep, None);
                        }
                        let r = n.submit_block(b.header, b.body, b.witnesses, Some(b.branch_work));
                        (meta, keep, Some(r))
                    })
                    .collect::<Vec<_>>()
            })
            .await
            else {
                break;
            };
            for ((id, header, from, work, branch), own, r) in results {
                match r {
                    None => {
                        // The parent failed earlier in the batch: fetch again if still wanted.
                        self.download.add(id, header, from, work, branch);
                    }
                    Some(r) => {
                        tip_changed |=
                            self.handle_submit(id, header, from, (work, branch), r, false);
                    }
                }
                // A re-queued block keeps what is known about its branch.
                self.download.restore(&id, own);
            }
        }
        if tip_changed {
            self.check_tip().await;
        }
        self.schedule_downloads();
    }

    /// Reacts to the result of submitting a block delivered by `from`. Returns true if the
    /// tip changed. `compact`: reconstructed from a compact block (a body mismatch may come
    /// from a short-id collision, so it is not the peer's fault).
    fn handle_submit(
        &mut self,
        id: BlockId,
        header: Header,
        from: PeerId,
        (work, branch): (U256, U256),
        r: Result<SubmitOutcome, NodeError>,
        compact: bool,
    ) -> bool {
        match r {
            Ok(SubmitOutcome::NewTip { disconnected }) => {
                if disconnected > 0 {
                    tracing::info!(disconnected, "reorganised to block {}", hex::encode(id));
                }
                self.useful(from);
                true
            }
            Ok(SubmitOutcome::SideBranch) => false,
            Err(NodeError::Duplicate | NodeError::Chain(ChainError::Duplicate)) => false,
            Err(NodeError::Future) => {
                tracing::debug!("block {} is too far in the future", hex::encode(id));
                false
            }
            Err(NodeError::LowWork) => {
                tracing::debug!("not storing low-work side block {}", hex::encode(id));
                self.download.drop_with_descendants(&id);
                false
            }
            Err(NodeError::BadBody) if compact => {
                self.download.add(id, header, from, work, branch);
                false
            }
            Err(NodeError::BadBody) => {
                self.download.add(id, header, from, work, branch);
                self.download.requeue(&id, Some(from));
                self.misbehave(
                    from,
                    ban::INVALID_BLOCK,
                    "block body does not match its header",
                );
                false
            }
            Err(NodeError::Orphan | NodeError::Chain(ChainError::UnknownParent)) => {
                self.download.add(id, header, from, work, branch);
                false
            }
            Err(
                e @ (NodeError::BadHeader(_)
                | NodeError::Invalid(_)
                | NodeError::Chain(ChainError::InvalidParent | ChainError::BadHeight)),
            ) => {
                tracing::warn!(peer = from, "invalid block {}: {e}", hex::encode(id));
                self.download.drop_with_descendants(&id);
                self.misbehave(from, ban::INVALID_BLOCK, "invalid block");
                false
            }
            Err(NodeError::DeepReorg(n)) => {
                tracing::warn!("refusing a reorg of {n} blocks");
                self.download.drop_with_descendants(&id);
                false
            }
            // A fork below a passed checkpoint (D179): not part of any acceptable chain; its
            // sender is penalised as for an invalid block, as Monero drops a peer whose block
            // fails a checkpoint.
            Err(NodeError::BelowCheckpoint) => {
                tracing::warn!(
                    peer = from,
                    "block {} forks below a checkpoint",
                    hex::encode(id)
                );
                self.download.drop_with_descendants(&id);
                self.misbehave(from, ban::INVALID_BLOCK, "block contradicts a checkpoint");
                false
            }
            // The local PoW hasher failed (audit consensus M1): not the block's or the peer's
            // fault; fetched again after the backoff.
            Err(NodeError::PowUnavailable(e)) => {
                tracing::warn!("block {} not checked: {e}", hex::encode(id));
                self.download.add(id, header, from, work, branch);
                self.download.requeue(&id, Some(from));
                false
            }
            Err(NodeError::EpochProofsRequired) => {
                // The peer pruned the block's epoch proofs (06 §6.7), which this node needs
                // (05 §5.10 step 4 does not cover the claim): fetch it from another peer.
                tracing::debug!(
                    peer = from,
                    "block {} needs its epoch proofs",
                    hex::encode(id)
                );
                // Peers pruned them (D93): a snapshot sync may be the only way on.
                if self.cfg.snapshot_sync && !self.snap.active() && self.snap_retry_at.is_none() {
                    self.snap_retry_at = Some(Instant::now() + self.cfg.snapshot_retry);
                }
                self.download.add(id, header, from, work, branch);
                self.download.requeue(&id, Some(from));
                false
            }
            Err(NodeError::BaseDisconnected) => {
                // Once the snapshot sync runs again, blocks of the new branch that still arrive
                // are expected to fail the same way (the v1 e2e run logged ≈ 50 warnings
                // within 5 s): warn only before it starts.
                if self.snap.active() {
                    tracing::debug!("the best chain forks below the snapshot base");
                } else {
                    tracing::warn!("the best chain forks below the snapshot base");
                }
                false
            }
            Err(e) => {
                tracing::error!("submitting block {}: {e}", hex::encode(id));
                false
            }
        }
    }

    /// Notice a tip change (from any source) and announce the new tip, and the epoch proofs
    /// that a reorganisation returned to the pending pool (N14).
    async fn check_tip(&mut self) {
        let Some((tip, work, returned)) = with_node(&self.node, |n| {
            (n.tip(), n.best_work(), n.take_returned_epoch_proofs())
        })
        .await
        else {
            return;
        };
        self.tip_work = work;
        self.download.set_tip_work(work);
        if tip != self.tip {
            self.tip = tip;
            self.tip_tx.send_replace(tip.0);
            // Most refusals depend on the chain and the pools (anchor, spent nullifiers,
            // conflicts, a full pool; with a reorganisation even the proof's statement):
            // a transaction refused before may be valid now. Re-requesting one needs a new
            // announcement, and every check before the proof is cheap (06 §6.3).
            self.rejects.clear();
            self.sync_stem().await;
        }
        if self.announced.1 == 0 && self.announced.0 == tip.0 {
            self.announced = tip;
        }
        if tip.0 != self.announced.0 {
            let (old, old_h) = self.announced;
            // A short extension of the announced chain: announce every new block in order,
            // so that peers can attach each one. Otherwise only the tip (peers that cannot
            // attach it sync headers).
            let list = with_node(&self.node, move |n| -> Result<_, NodeError> {
                let extension = tip
                    .1
                    .checked_sub(old_h)
                    .filter(|depth| (1..=MAX_ANNOUNCE).contains(depth));
                if extension.is_some() && n.main_id_at(old_h)? == Some(old) {
                    ((old_h + 1)..=tip.1)
                        .map(|height| n.main_id_at(height)?.ok_or(NodeError::Corrupt))
                        .collect()
                } else {
                    Ok(vec![tip.0])
                }
            })
            .await;
            let list = match list {
                Some(Ok(list)) => list,
                Some(Err(error)) => {
                    tracing::warn!("local announcement header lookup failed: {error}");
                    return;
                }
                None => return,
            };
            self.announced = tip;
            for id in list {
                self.announce_block(id).await;
            }
        }
        // Pending proofs are otherwise announced only on arrival, on local submission and to
        // a peer that becomes ready: a peer connected before the reorganisation that never
        // held them (the miner of the winning branch) would never learn of them, and no
        // epoch would be claimed on that branch (N14, v1 e2e run G).
        if returned.is_empty() {
            return;
        }
        tracing::debug!(
            proofs = returned.len(),
            "announcing epoch proofs returned to the pool by a reorganisation"
        );
        let invs: Vec<EpochProofInv> = returned
            .iter()
            .map(|e| EpochProofInv {
                epoch: e.epoch,
                id: ids::epoch_proof_id(e),
            })
            .collect();
        for peer in self.ready_peers() {
            for chunk in invs.chunks(kd_p2p::message::MAX_INV_EPOCH_PROOFS) {
                self.send(peer, Message::InvEpochProof(chunk.to_vec()));
            }
        }
    }

    /// Send a compact block (fresh salt per peer) to every peer that does not know it.
    async fn announce_block(&mut self, id: BlockId) {
        let data = with_node(&self.node, move |n| -> Result<_, NodeError> {
            let Some((header, body)) = n.block_data(&id)? else {
                return Ok(None);
            };
            Ok(n.block_witnesses(&id)
                .map(|witnesses| (header, body, witnesses)))
        })
        .await;
        let (header, body, witnesses) = match data {
            Some(Ok(Some(data))) => data,
            Some(Err(error)) => {
                tracing::warn!("local compact announcement lookup failed: {error}");
                return;
            }
            Some(Ok(None)) | None => return,
        };
        let targets: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, p)| p.ready && p.zone == Zone::Clearnet && !p.known_blocks.contains(&id))
            .map(|(k, _)| *k)
            .collect();
        for peer in targets {
            let cb: CompactBlock = relay::compact_block(&header, &body, &witnesses, random_u64());
            if self.send(peer, Message::CompactBlock(Box::new(cb)))
                && let Some(p) = self.peers.get_mut(&peer)
            {
                p.known_blocks.insert(id);
            }
        }
    }

    // ----- compact blocks ------------------------------------------------------------------

    async fn on_compact(&mut self, peer: PeerId, cb: CompactBlock) {
        let id = ids::block_id(&cb.header);
        if let Some(p) = self.peers.get_mut(&peer) {
            p.known_blocks.insert(id);
        }
        if self.download.add_source(&id, peer) {
            self.schedule_downloads();
            return;
        }
        if self.compact.contains(&id) || self.delayed.contains_key(&id) {
            return;
        }
        if self.verification_paused(peer) {
            tracing::debug!(peer, "compact block dropped: verification back-off");
            return;
        }
        // Header linkage and proof of work before anything is allocated for the block.
        let header = cb.header.clone();
        let Some((checked, cap, best)) = with_node(&self.node, move |n| {
            (n.check_header(&header), n.max_block_txs(), n.best_work())
        })
        .await
        else {
            return;
        };
        self.tip_work = best;
        self.download.set_tip_work(best);
        let work = match checked {
            Ok(w) => w,
            Err(NodeError::Orphan) => {
                tracing::debug!(peer, "orphan compact block: syncing headers");
                self.send_get_headers(peer, None).await;
                return;
            }
            Err(NodeError::Duplicate | NodeError::Future) => return,
            // Checkpoints (D179): a header contradicting one, or forking below a passed one,
            // is penalised as an invalid block (as Monero drops such a peer).
            Err(
                e @ (NodeError::BadHeader(_) | NodeError::Chain(_) | NodeError::BelowCheckpoint),
            ) => {
                tracing::debug!(peer, "compact block header rejected: {e}");
                self.verification_failed(peer);
                self.misbehave(
                    peer,
                    ban::INVALID_BLOCK,
                    "compact block with an invalid header",
                );
                return;
            }
            Err(e) => {
                tracing::debug!(peer, "compact block not checked: {e}");
                return;
            }
        };
        if let Some(p) = self.peers.get_mut(&peer) {
            p.best_height = p.best_height.max(cb.header.height);
        }
        if work <= best {
            // Not more work than our chain: not worth reconstructing.
            return;
        }
        if cb.short_ids.len() as u64 > cap {
            // More transactions than fit into a block (for our chain's medians): fetch the
            // block itself, whose bounds do not depend on the mempool.
            self.download.add(id, cb.header, peer, work, work);
            self.schedule_downloads();
            return;
        }
        if !relay::distinct(&cb.short_ids) {
            self.misbehave(
                peer,
                ban::WRONG_DATA,
                "compact block with duplicate short ids",
            );
            return;
        }
        let nonce = cb.nonce;
        let sids = cb.short_ids.clone();
        // Stem transactions only if the announcing peer knows we hold them: not requesting
        // them then tells it nothing new (spec 06 §6.3).
        let stem_ok = self.stem_known_to(peer);
        let Some((matched, stem_used)) = with_node(&self.node, move |n| {
            let stem = n.stem_pool().iter().filter(|e| stem_ok.contains(&e.txid));
            // Also the transactions of the node's own recent blocks: a competing branch
            // usually repeats them, and they left the pools (06 §6.4, D56).
            let recent = n.recent_txs().iter().map(|t| t as &dyn relay::PoolTx);
            let pool = n
                .mempool()
                .iter()
                .chain(stem)
                .map(|e| e as &dyn relay::PoolTx)
                .chain(recent);
            let m = relay::match_pool(pool, nonce, &sids);
            let stem_used =
                !stem_ok.is_empty() && m.iter().flatten().any(|r| stem_ok.contains(&r.txid));
            (m, stem_used)
        })
        .await
        else {
            return;
        };
        let partial = Partial::new(
            cb,
            matched,
            peer,
            Instant::now(),
            work,
            self.params.witness_max,
        );
        if partial.complete() {
            // Complete without a round trip thanks to stem transactions: used only after the
            // time fetching them would have taken, so that the node does not relay it faster
            // than nodes off the stem path (spec 06 §6.3, D55).
            let partial = if stem_used {
                match self.delay_compact(id, partial) {
                    None => return,
                    Some(p) => p,
                }
            } else {
                partial
            };
            self.submit_compact(id, partial).await;
            return;
        }
        if partial.missing_bound() > relay::PARTIAL_PER_PEER {
            // The missing transactions alone could exceed what one peer may make us store
            // (D364): download the block in full instead (`BlockData` + paged `GetWitness`,
            // which takes the witnesses the pools hold and fetches only the rest).
            tracing::debug!(
                peer,
                "compact block: missing part over budget, full download"
            );
            self.compact_late.insert((peer, id));
            self.download.add(id, partial.header, peer, work, work);
            self.schedule_downloads();
            return;
        }
        let indexes = partial.request();
        tracing::debug!(
            peer,
            missing = indexes.len(),
            "compact block: fetching transactions"
        );
        let dropped = self.compact.insert(id, partial);
        self.compact_dropped(dropped);
        if self.compact.contains(&id) {
            self.send(
                peer,
                Message::GetBlockTxs {
                    block_id: id,
                    indexes,
                },
            );
        }
    }

    /// Partial blocks dropped for the budget are downloaded as full blocks instead.
    fn compact_dropped(&mut self, dropped: Vec<(BlockId, Partial)>) {
        for (id, p) in dropped {
            tracing::debug!("partial block dropped (budget): downloading it in full");
            self.compact_late.insert((p.from, id));
            self.download.add(id, p.header, p.from, p.work, p.work);
        }
        self.schedule_downloads();
    }

    async fn submit_compact(&mut self, id: BlockId, partial: Partial) {
        let from = partial.from;
        let work = partial.work;
        let header = partial.header.clone();
        // The matched pool transactions are taken from the pools only now (D364), under the
        // same lock as the submission.
        let Some(r) = with_node(&self.node, move |n| {
            let block = partial.into_block(|r| {
                relay::resolve_pool(n.mempool(), n.stem_pool(), n.recent_txs(), r)
            })?;
            let (h, b, w) = block;
            Some(n.submit_block(h, b, w, Some(work)))
        })
        .await
        else {
            return;
        };
        let Some(r) = r else {
            // A matched transaction left the pools meanwhile: download the block in full.
            tracing::debug!(
                peer = from,
                "compact block: pool transaction gone, full download"
            );
            self.compact_late.insert((from, id));
            self.download.add(id, header, from, work, work);
            self.schedule_downloads();
            return;
        };
        if matches!(r, Err(NodeError::Orphan)) {
            self.send_get_headers(from, None).await;
            self.schedule_downloads();
            return;
        }
        if matches!(
            r,
            Ok(_) | Err(NodeError::Duplicate | NodeError::Chain(ChainError::Duplicate))
        ) {
            // Stored: a queued full download of it (headers that arrived meanwhile) is moot.
            self.download.forget_queued(&id);
        }
        if self.handle_submit(id, header, from, (work, work), r, true) {
            self.check_tip().await;
            self.process_ready().await;
        } else {
            self.schedule_downloads();
        }
    }

    async fn on_block_txs(
        &mut self,
        peer: PeerId,
        id: BlockId,
        txs: Vec<kd_p2p::message::TxWithWitness>,
    ) {
        // Routed by (peer, block): a compact block being completed from this peer, else the
        // missing witnesses of a fully downloaded block requested by index from it.
        let Some(p) = self.compact.get_mut(&id).filter(|p| p.from == peer) else {
            match self.download.on_block_txs(peer, &id, txs, Instant::now()) {
                WitnessOutcome::Unsolicited => {
                    if !self.compact_late.contains(&(peer, id)) {
                        self.misbehave(peer, ban::UNSOLICITED, "unsolicited block transactions");
                    }
                }
                o => self.on_witness_outcome(peer, id, o).await,
            }
            return;
        };
        let before = p.bytes();
        match p.fill(txs, Instant::now()) {
            Ok(()) if p.complete() => {
                if let Some(p) = self.compact.remove(&id) {
                    self.submit_compact(id, p).await;
                }
            }
            Ok(()) => {
                let indexes = p.request();
                let dropped = self.compact.grew(&id, before);
                self.compact_dropped(dropped);
                if self.compact.contains(&id) {
                    self.send(
                        peer,
                        Message::GetBlockTxs {
                            block_id: id,
                            indexes,
                        },
                    );
                }
            }
            Err(e) => {
                // Fall back to the full block (BlockData + GetWitness).
                if let Some(p) = self.compact.remove(&id) {
                    self.download.add(id, p.header, peer, p.work, p.work);
                }
                if e != relay::FillError::Empty {
                    self.misbehave(peer, ban::WRONG_DATA, "wrong block transactions");
                }
                self.schedule_downloads();
            }
        }
    }

    // ----- transactions --------------------------------------------------------------------

    async fn on_inv_tx(&mut self, peer: PeerId, invs: Vec<TxInv>) {
        let now = Instant::now();
        if let Some(p) = self.peers.get_mut(&peer) {
            for i in &invs {
                p.known_txs.insert(i.txid);
            }
        }
        for inv in &invs {
            // Only an already informed peer may end stem with the matching announcement.
            // Otherwise both the announcement and any unanswered request are ordinary.
            if self.stem.get(&inv.txid).is_some_and(|k| k.contains(&peer)) {
                self.fluff_stem(inv.txid, Some(peer), Some(inv.wtxid)).await;
            }
        }
        if self.behind(peer) {
            // Transactions the node cannot check yet are not requested.
            return;
        }
        // Already requested from another peer, or waiting: ask this one if that one does not
        // answer (every announcer is remembered, within its share, M2).
        let outbound = self
            .peers
            .get(&peer)
            .is_some_and(|p| p.direction == Direction::Outbound);
        for i in &invs {
            let requested_elsewhere = self
                .tx_requests
                .get(&i.wtxid)
                .is_some_and(|(q, _)| *q != peer);
            if requested_elsewhere || (self.tx_wait.contains_key(&i.wtxid) && !outbound) {
                self.add_alternate(i.wtxid, peer);
            }
        }
        let cands: Vec<TxInv> = invs
            .into_iter()
            .filter(|i| {
                !self.rejects.contains(&i.wtxid)
                    && !self.tx_requests.contains_key(&i.wtxid)
                    && !self.verifying_txs.contains(&i.wtxid)
                    && self.stem.get(&i.txid).is_none_or(|k| !k.contains(&peer))
            })
            .collect();
        if cands.is_empty() {
            return;
        }
        let txids: Vec<TxId> = cands.iter().map(|i| i.txid).collect();
        // Only the mempool and the chain are consulted: a stem transaction looks unknown.
        let have = with_node(&self.node, move |n| {
            txids
                .iter()
                .map(|t| n.mempool().get(t).is_some() || n.tx_location(t).is_some())
                .collect::<Vec<bool>>()
        })
        .await
        .unwrap_or_default();
        let mut want = Vec::new();
        let mut requested = self.peers.get(&peer).map_or(0, |p| p.tx_requested);
        // An inbound announcer is asked only after a delay, unless an outbound one announces
        // the transaction meanwhile (M2; Bitcoin Core's): a few inbound connections that
        // announce first and never answer cannot keep it away.
        let delay = (!outbound && !self.cfg.inbound_tx_delay.is_zero())
            .then_some(self.cfg.inbound_tx_delay);
        for (i, inv) in cands.iter().enumerate() {
            if have.get(i) != Some(&false) || self.tx_requests.contains_key(&inv.wtxid) {
                continue;
            }
            if let Some(d) = delay {
                if !self.tx_wait.contains_key(&inv.wtxid)
                    && self.tx_requests.len() + self.tx_wait.len() < MAX_REQUESTS
                {
                    self.tx_wait.insert(inv.wtxid, now + d);
                    self.add_alternate(inv.wtxid, peer);
                }
                continue;
            }
            // (`contains_key`: a wtxid listed twice in one `InvTx` is requested once.)
            if self.tx_requests.len() < MAX_REQUESTS
                && requested < max_tx_requests_per_peer(&self.params.witness_max)
            {
                self.tx_wait.remove(&inv.wtxid);
                self.tx_requests.insert(inv.wtxid, (peer, now));
                requested += 1;
                want.push(inv.wtxid);
            }
        }
        if let Some(p) = self.peers.get_mut(&peer) {
            p.tx_requested = requested;
        }
        if !want.is_empty() {
            self.send(peer, Message::GetTx(want));
        }
    }

    fn on_tx(&mut self, peer: PeerId, t: TxWithWitness, stem: bool) {
        let inv = TxInv {
            txid: ids::txid(&t.tx),
            wtxid: ids::wtxid(&t.tx, &t.witness),
        };
        let Some(p) = self.peers.get(&peer) else {
            return;
        };
        if stem {
            // Stem transactions travel to outbound relays: we accept them from inbound peers
            // only, within their verification limit.
            if p.direction != Direction::Inbound {
                self.misbehave(
                    peer,
                    ban::UNSOLICITED,
                    "stem transaction from an outbound peer",
                );
                return;
            }
            if p.verifying + p.verify_queue.len() >= MAX_VERIFY_PER_PEER {
                tracing::debug!(peer, "stem transaction dropped: verification limit");
                return;
            }
            if self.behind(peer) {
                tracing::debug!(peer, "stem transaction dropped: the node is behind");
                return;
            }
        } else {
            match self.tx_requests.get(&inv.wtxid) {
                Some((q, _)) if *q == peer => {
                    self.tx_requests.remove(&inv.wtxid);
                    self.drop_alternates(&inv.wtxid);
                    if let Some(p) = self.peers.get_mut(&peer) {
                        p.tx_requested = p.tx_requested.saturating_sub(1);
                        p.tx_unanswered = 0;
                    }
                }
                _ => {
                    if !self.expired_requests.remove(&(peer, inv.wtxid)) {
                        self.misbehave(peer, ban::UNSOLICITED, "unsolicited transaction");
                        return;
                    }
                    // A late reply to a request that timed out: still welcome.
                }
            }
        }
        let wmax = self.params.witness_max.iter().copied().max().unwrap_or(0);
        let paused = self.verification_paused(peer);
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        p.known_txs.insert(inv.txid);
        if self.rejects.contains(&inv.wtxid) {
            return;
        }
        if paused {
            // Its key sent an invalid proof shortly before: not verified now (D181, H3).
            tracing::debug!(peer, "transaction dropped: verification back-off");
            return;
        }
        let witness_bytes = witness_len(&t.witness);
        if witness_bytes as u64 > wmax {
            self.rejects.insert(inv.wtxid);
            self.misbehave(
                peer,
                ban::WRONG_DATA,
                "transaction witness above WITNESS_MAX",
            );
            return;
        }
        let size = t.tx.encode().len().saturating_add(witness_bytes);
        let Some(bytes) = self.verify_budget.reserve_bytes(size) else {
            tracing::debug!(peer, "transaction dropped: global verification byte budget");
            return;
        };
        self.enqueue_relay_proof(
            peer,
            QueuedProof::Tx(Box::new(QueuedTx {
                tx: t,
                inv,
                stem,
                bytes,
            })),
        );
    }

    fn enqueue_relay_proof(&mut self, peer: PeerId, job: QueuedProof) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if p.verify_queue.len() >= MAX_VERIFY_QUEUE {
            tracing::debug!(
                peer,
                "relay proof dropped: per-peer verification queue full"
            );
            return;
        }
        // An in-flight stem still looks unknown; only a fluff job owns this entry.
        if let Some(id) = job.fluff_id()
            && !self.verifying_txs.insert(id)
        {
            return;
        }
        p.verify_queue.push_back(job);
        self.mark_verification_ready(peer);
        self.dispatch_relay_proofs();
    }

    fn mark_verification_ready(&mut self, peer: PeerId) {
        if self
            .peers
            .get(&peer)
            .is_some_and(|p| p.verifying < MAX_VERIFY_PER_PEER && !p.verify_queue.is_empty())
        {
            self.verify_ready.push(peer);
        }
    }

    fn discard_relay_queue(&mut self, queue: VecDeque<QueuedProof>) {
        for job in queue {
            if let Some(id) = job.fluff_id() {
                self.verifying_txs.remove(&id);
            }
        }
    }

    fn dispatch_relay_proofs(&mut self) {
        while let Some((peer, slot)) = self.verify_ready.next_turn(&self.verify_budget) {
            let paused = self.verification_paused(peer);
            let Some(p) = self.peers.get_mut(&peer) else {
                continue;
            };
            if paused {
                let discarded = core::mem::take(&mut p.verify_queue);
                self.discard_relay_queue(discarded);
                continue;
            }
            if p.verifying >= MAX_VERIFY_PER_PEER {
                continue;
            }
            let Some(job) = p.verify_queue.pop_front() else {
                continue;
            };
            p.verifying += 1;
            match job {
                QueuedProof::Tx(tx) => self.start_tx_verification(peer, *tx, slot),
                QueuedProof::Epoch { proof, inv, bytes } => {
                    self.start_epoch_verification(peer, proof, inv, bytes, slot);
                }
            }
            self.mark_verification_ready(peer);
        }
    }

    /// Verify off the manager: input bytes, job count and CPU concurrency are separate.
    fn start_tx_verification(&self, peer: PeerId, job: QueuedTx, slot: OwnedSemaphorePermit) {
        let QueuedTx {
            tx: t,
            inv,
            stem,
            bytes,
        } = job;
        let node = Arc::clone(&self.node);
        let events = self.events_tx.clone();
        let sem = Arc::clone(&self.verify_sem);
        let now = unix_now();
        tokio::spawn(async move {
            let started = Instant::now();
            let result = verify_tx(&node, t.tx, t.witness, now, stem, Some(sem))
                .await
                .map(|_| ());
            drop(bytes);
            let _ = events
                .send(Event::TxChecked {
                    from: peer,
                    inv,
                    stem,
                    result,
                    took: started.elapsed(),
                    slot,
                })
                .await;
        });
    }

    /// Called after processing the verdict, including any resulting backoff or disconnect.
    fn verification_done(&mut self, peer: PeerId, slot: OwnedSemaphorePermit) {
        if let Some(p) = self.peers.get_mut(&peer) {
            p.verifying = p.verifying.saturating_sub(1);
        }
        drop(slot);
        self.mark_verification_ready(peer);
        self.dispatch_relay_proofs();
    }

    async fn on_tx_checked(
        &mut self,
        from: PeerId,
        inv: TxInv,
        stem: bool,
        result: Result<(), NodeError>,
        slot: OwnedSemaphorePermit,
    ) {
        if !stem {
            self.verifying_txs.remove(&inv.wtxid);
        }
        match result {
            Ok(()) => {
                self.useful(from);
                if stem {
                    self.route_stem(from, inv).await;
                } else {
                    self.fluff(inv, Some(from));
                }
            }
            Err(NodeError::TxRejected("invalid proof")) if self.behind(from) => {
                // The node fell behind while it was verified: the anchor may refer to a block
                // it does not have yet ([`TX_RELAY_MAX_LAG`]).
                tracing::debug!(peer = from, "transaction not checkable: the node is behind");
            }
            Err(NodeError::TxRejected("invalid proof")) => {
                self.rejects.insert(inv.wtxid);
                self.verification_failed(from);
                self.misbehave(from, ban::INVALID_PROOF, "invalid transaction proof");
            }
            Err(NodeError::Mempool(AdmitError::Duplicate)) => {
                // Already known. A fluffed copy of a transaction we hold in the stem phase
                // ends its embargo, after the time a verification of the copy would have
                // taken (L8, D181: the duplicate is noticed before the proof is checked, and an
                // immediate fluff showed that the node held it).
                if !stem && self.stem.contains_key(&inv.txid) {
                    let matches = with_node(&self.node, move |n| {
                        n.stem_pool()
                            .get(&inv.txid)
                            .is_some_and(|e| e.wtxid == inv.wtxid)
                    })
                    .await
                    .unwrap_or(false);
                    if matches && !self.delayed_fluffs.iter().any(|(_, t, _)| *t == inv) {
                        let until = Instant::now() + self.sample_verify_time();
                        self.delayed_fluffs.push((until, inv, from));
                        self.wake_at(until);
                    }
                } else if stem {
                    // Sent to us again on the stem: that peer knows we hold it.
                    self.stem_knower(inv.txid, from);
                }
            }
            Err(
                NodeError::TxRejected("state changed during verification") | NodeError::Corrupt,
            ) => {}
            Err(e) => {
                tracing::debug!(peer = from, "transaction rejected: {e}");
                // While behind, an anchor ahead of the tip fails here; once the node caught up
                // the transaction may be valid.
                if !self.behind(from) {
                    self.rejects.insert(inv.wtxid);
                }
            }
        }
        self.verification_done(from, slot);
    }

    /// Fluff phase: announce to every clearnet-zone peer that does not know it (06 §6.3,
    /// D380). Own transactions of a node with `tx_proxy_only` are never announced.
    fn fluff(&mut self, inv: TxInv, except: Option<PeerId>) {
        self.dandelion.seen_fluffed(&inv.txid);
        // Never an own transaction of a node that sends them only over Tor: it re-stems them
        // instead ([`Self::restem_own`]); this is the last line of defence.
        if self.cfg.tx_proxy_only && self.own.contains(&inv.txid) {
            tracing::debug!("own transaction not announced: tx-proxy-only (D380)");
            return;
        }
        // Clearnet-zone peers only: the Tor zone carries no fluff (06 §6.8, D380).
        let targets: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(id, p)| p.ready && Some(**id) != except && !p.known_txs.contains(&inv.txid))
            .filter(|(_, p)| p.zone == Zone::Clearnet)
            .map(|(id, _)| *id)
            .collect();
        // Queued per peer and announced after a random delay (L4, Q2; 06 §6.3, D181).
        let immediate = self.cfg.fluff_delay.is_zero();
        for peer in targets {
            let full = match self.peers.get_mut(&peer) {
                Some(p) => {
                    p.known_txs.insert(inv.txid);
                    p.inv_queue.push(inv);
                    p.inv_queue.len() >= 4 * MAX_INV_TX
                }
                None => false,
            };
            if immediate || full {
                self.flush_invs(peer);
            }
        }
    }

    /// Announce every fluff-phase transaction queued for `peer`, at most `MAX_INV_TX` per
    /// `InvTx`.
    fn flush_invs(&mut self, peer: PeerId) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        let invs = std::mem::take(&mut p.inv_queue);
        for chunk in invs.chunks(MAX_INV_TX) {
            self.send(peer, Message::InvTx(chunk.to_vec()));
        }
    }

    /// Every tick, each peer with queued announcements is flushed with probability
    /// `tick / fluff_delay`: a per-peer delay, geometrically (≈ exponentially) distributed with
    /// mean [`NetConfig::fluff_delay`] (Monero's Dandelion++ flush; L4 of the 2026-11-15
    /// audit: announcing to every peer at once let timing point at the node that fluffed
    /// first).
    fn flush_due_invs(&mut self) {
        let mean = u64::try_from(self.cfg.fluff_delay.as_micros()).unwrap_or(u64::MAX);
        let tick = u64::try_from(self.cfg.tick.as_micros()).unwrap_or(0);
        let waiting: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, p)| !p.inv_queue.is_empty())
            .map(|(id, _)| *id)
            .collect();
        for id in waiting {
            if mean == 0 || random_below(mean) < tick {
                self.flush_invs(id);
            }
        }
    }

    /// A verification time drawn from the recent ones (L8).
    fn sample_verify_time(&self) -> Duration {
        let n = self.verify_times.len() as u64;
        if n == 0 {
            return DEFAULT_VERIFY_TIME;
        }
        let i = usize::try_from(random_below(n)).unwrap_or(0);
        self.verify_times
            .get(i)
            .copied()
            .unwrap_or(DEFAULT_VERIFY_TIME)
    }

    /// Fluff the stem transactions ended by identical copies whose delay is over (L8).
    async fn fluff_delayed_copies(&mut self, now: Instant) {
        if self.delayed_fluffs.is_empty() {
            return;
        }
        let (due, wait): (Vec<_>, Vec<_>) = std::mem::take(&mut self.delayed_fluffs)
            .into_iter()
            .partition(|(t, _, _)| *t <= now);
        self.delayed_fluffs = wait;
        for (_, inv, from) in due {
            if self.stem.contains_key(&inv.txid) {
                self.fluff_stem(inv.txid, Some(from), Some(inv.wtxid)).await;
            }
        }
    }

    /// End stem on a local relay decision, or only for the exact checked copy observed on
    /// the wire. Check that copy and move it under one lock; a delayed observation must not
    /// act on a replacement witness. On a mismatch leave the original embargo in place.
    async fn fluff_stem(&mut self, txid: TxId, except: Option<PeerId>, observed: Option<TxId>) {
        let now = unix_now();
        let result = with_node(&self.node, move |n| {
            if let Some(wtxid) = observed
                && n.stem_pool().get(&txid).is_none_or(|e| e.wtxid != wtxid)
            {
                return None;
            }
            Some(match n.promote_stem(&txid, now) {
                Ok(Some(w)) => Some(w),
                Ok(None) => n.mempool().get(&txid).map(|e| e.wtxid),
                Err(_) => None,
            })
        })
        .await
        .flatten();
        let Some(result) = result else {
            return;
        };
        self.stem.remove(&txid);
        self.restemmed.remove(&txid);
        self.held.retain(|h| *h != txid);
        self.delayed_fluffs.retain(|(_, inv, _)| inv.txid != txid);
        self.dandelion.seen_fluffed(&txid);
        if self.cfg.tx_proxy_only && self.own.contains(&txid) {
            // Back in a clearnet fluff (or a block): its stem ends; the node itself still
            // never announces it (06 §6.3, D380).
            return;
        }
        if let Some(wtxid) = result {
            self.fluff(TxInv { txid, wtxid }, except);
        }
    }

    async fn route_stem(&mut self, from: PeerId, inv: TxInv) {
        // The same relays as own transactions (M1): over Tor with `tx_proxy_only`.
        let outbound = self.outbound(self.cfg.tx_proxy_only);
        let now = self.now_secs();
        self.stem.entry(inv.txid).or_default();
        self.stem_knower(inv.txid, from);
        match self
            .dandelion
            .route_stem(inv.txid, from, now, &outbound, &mut OsRng)
        {
            Route::Stem(p) => {
                let txid = inv.txid;
                let t = with_node(&self.node, move |n| n.stem_tx(&txid))
                    .await
                    .flatten();
                if let Some((tx, witness)) = t
                    && self.send(p, Message::StemTx(Box::new(TxWithWitness { tx, witness })))
                {
                    self.stem_knower(inv.txid, p);
                    if let Some(peer) = self.peers.get_mut(&p) {
                        peer.known_txs.insert(inv.txid);
                    }
                }
            }
            Route::Fluff | Route::Hold => self.fluff_stem(inv.txid, Some(from), None).await,
        }
    }

    /// Route an own transaction (in the stem pool) to a stem relay, or hold it.
    async fn route_own(&mut self, txid: TxId) {
        let t = with_node(&self.node, move |n| n.stem_tx(&txid))
            .await
            .flatten();
        let Some((tx, witness)) = t else {
            // No longer in the stem phase (fluffed, mined or dropped).
            self.held.retain(|h| *h != txid);
            self.stem.remove(&txid);
            return;
        };
        let outbound = self.outbound(self.cfg.tx_proxy_only);
        let now = self.now_secs();
        let sent = match self.dandelion.route_own(txid, now, &outbound, &mut OsRng) {
            Route::Stem(p) => {
                if self.send(p, Message::StemTx(Box::new(TxWithWitness { tx, witness }))) {
                    self.stem_knower(txid, p);
                    if let Some(peer) = self.peers.get_mut(&p) {
                        peer.known_txs.insert(txid);
                    }
                    tracing::debug!(peer = p, "own transaction sent on the stem");
                    true
                } else {
                    // The relay cannot take it now (its outgoing queue is full). An own
                    // transaction is never fluffed because of a local failure: its embargo
                    // would expire with nobody else holding it, and the node would be the
                    // first to announce it (06 §6.3). It is held, without an embargo, and
                    // routed again on the next tick.
                    self.dandelion.own_not_sent(&txid);
                    false
                }
            }
            Route::Hold | Route::Fluff => false,
        };
        if sent {
            self.held.retain(|h| *h != txid);
        } else if !self.held.contains(&txid) {
            tracing::debug!("no stem relay can take it now: holding own transaction");
            self.held.push(txid);
        }
    }

    /// The embargo of an own transaction of a `tx_proxy_only` node expired (06 §6.3, D380):
    /// the Tor zone carries no fluff and the node never announces its own transactions on
    /// clearnet, so it sends the transaction on the stem again, to a Tor-zone relay that has
    /// not had it yet (else to one again), with a new embargo — until it comes back in a
    /// clearnet fluff (identical copy, [`Self::fluff_stem`]) or in a block, or leaves the stem
    /// pool ([`Self::sync_stem`]). Without a Tor-zone relay it is held.
    async fn restem_own(&mut self, txid: TxId) {
        let t = with_node(&self.node, move |n| n.stem_tx(&txid))
            .await
            .flatten();
        let Some((tx, witness)) = t else {
            self.held.retain(|h| *h != txid);
            self.stem.remove(&txid);
            self.restemmed.remove(&txid);
            return;
        };
        let outbound = self.outbound(true);
        let now = self.now_secs();
        let mut tried = self.restemmed.remove(&txid).unwrap_or_default();
        for p in self.stem.get(&txid).into_iter().flatten() {
            if !tried.contains(p) {
                tried.push(*p);
            }
        }
        let route = self
            .dandelion
            .route_own_again(txid, now, &outbound, &tried, &mut OsRng);
        let sent = match route {
            Route::Stem(p) => {
                let msg = Message::StemTx(Box::new(TxWithWitness { tx, witness }));
                let ok = self.send(p, msg);
                if ok {
                    self.stem_knower(txid, p);
                    if let Some(peer) = self.peers.get_mut(&p) {
                        peer.known_txs.insert(txid);
                    }
                    if !tried.contains(&p) {
                        tried.push(p);
                    }
                    tracing::debug!(peer = p, "embargo expired: own transaction re-stemmed");
                } else {
                    self.dandelion.own_not_sent(&txid);
                }
                ok
            }
            Route::Hold | Route::Fluff => false,
        };
        self.restemmed.insert(txid, tried);
        if !sent && !self.held.contains(&txid) {
            tracing::debug!("embargo expired, no Tor-zone relay: holding own transaction");
            self.held.push(txid);
        }
    }

    async fn retry_held(&mut self) {
        for txid in self.held.clone() {
            self.route_own(txid).await;
        }
    }

    async fn dandelion_tick(&mut self) {
        let now = self.now_secs();
        let mut due = self.dandelion.expired(now);
        due.retain(|t| self.stem.contains_key(t));
        for txid in due {
            if self.cfg.tx_proxy_only && self.own.contains(&txid) {
                self.restem_own(txid).await;
                continue;
            }
            tracing::debug!("embargo expired: fluffing");
            self.fluff_stem(txid, None, None).await;
        }
        if !self.held.is_empty() {
            self.retry_held().await;
        }
    }

    // ----- epoch proofs --------------------------------------------------------------------

    fn announce_epoch_proof(&mut self, e: &EpochProof, except: Option<PeerId>) {
        let inv = EpochProofInv {
            epoch: e.epoch,
            id: ids::epoch_proof_id(e),
        };
        for peer in self.ready_peers() {
            if Some(peer) != except {
                self.send(peer, Message::InvEpochProof(vec![inv]));
            }
        }
    }

    async fn on_inv_epoch(&mut self, peer: PeerId, invs: Vec<EpochProofInv>) {
        // Only epochs whose last block we connected (06 §6.3, D181; M3): a proof of any
        // other epoch could not be accepted, and invented far epochs filled the table.
        let tip = self.tip.1;
        let params = &self.params;
        let cands: Vec<EpochProofInv> = invs
            .into_iter()
            .filter(|i| !self.epoch_requests.contains_key(i))
            .filter(|i| kd_consensus::econ::last_of(params, i.epoch).is_some_and(|l| l <= tip))
            .collect();
        if cands.is_empty() {
            return;
        }
        let c = cands.clone();
        let skip = with_node(&self.node, move |n| {
            c.iter()
                .map(|i| n.pending_epoch_proof(i.epoch).is_some() || n.epoch_proven(i.epoch))
                .collect::<Vec<bool>>()
        })
        .await
        .unwrap_or_default();
        let now = Instant::now();
        // At most `MAX_EPOCH_REQUESTS_PER_PEER` outstanding per peer (M3).
        let mut mine = self
            .epoch_requests
            .values()
            .filter(|(q, _)| *q == peer)
            .count();
        let mut want: Vec<EpochProofInv> = Vec::new();
        for (i, s) in cands.into_iter().zip(skip) {
            if s || want.contains(&i) {
                continue;
            }
            if mine >= MAX_EPOCH_REQUESTS_PER_PEER || self.epoch_requests.len() >= MAX_REQUESTS {
                break;
            }
            mine += 1;
            want.push(i);
        }
        for i in &want {
            self.epoch_requests.insert(*i, (peer, now));
        }
        if !want.is_empty() {
            self.send(peer, Message::GetEpochProof(want));
        }
    }

    fn on_epoch_proof(&mut self, peer: PeerId, e: EpochProof) {
        let inv = EpochProofInv {
            epoch: e.epoch,
            id: ids::epoch_proof_id(&e),
        };
        if !matches!(self.epoch_requests.get(&inv), Some((q, _)) if *q == peer) {
            self.misbehave(peer, ban::UNSOLICITED, "unsolicited epoch proof");
            return;
        }
        self.epoch_requests.remove(&inv);
        if self.verification_paused(peer) {
            tracing::debug!(peer, "epoch proof dropped: verification back-off");
            return;
        }
        let Some(p) = self.peers.get(&peer) else {
            return;
        };
        if p.verifying + p.verify_queue.len() >= MAX_VERIFY_PER_PEER {
            tracing::debug!(peer, "epoch proof dropped: verification limit");
            return;
        }
        let size = size_of_val(e.payees.as_slice()).saturating_add(e.proof.bytes.len());
        let Some(bytes) = self.verify_budget.reserve_bytes(size) else {
            tracing::debug!(peer, "epoch proof dropped: global verification byte budget");
            return;
        };
        self.enqueue_relay_proof(
            peer,
            QueuedProof::Epoch {
                proof: e,
                inv,
                bytes,
            },
        );
    }

    fn start_epoch_verification(
        &self,
        peer: PeerId,
        e: EpochProof,
        inv: EpochProofInv,
        bytes: OwnedSemaphorePermit,
        slot: OwnedSemaphorePermit,
    ) {
        let node = Arc::clone(&self.node);
        let events = self.events_tx.clone();
        let sem = Arc::clone(&self.verify_sem);
        tokio::spawn(async move {
            let result = verify_epoch(&node, e, Some(sem)).await;
            drop(bytes);
            let _ = events
                .send(Event::EpochChecked {
                    from: peer,
                    inv,
                    result,
                    slot,
                })
                .await;
        });
    }

    fn on_epoch_checked(
        &mut self,
        from: PeerId,
        inv: EpochProofInv,
        result: Result<(), NodeError>,
        slot: OwnedSemaphorePermit,
    ) {
        match result {
            Ok(()) => {
                self.useful(from);
                for peer in self.ready_peers() {
                    if peer != from {
                        self.send(peer, Message::InvEpochProof(vec![inv]));
                    }
                }
            }
            Err(NodeError::EpochRejected("invalid epoch proof" | "wrong proof system")) => {
                self.verification_failed(from);
                self.misbehave(from, ban::INVALID_PROOF, "invalid epoch proof");
            }
            Err(e) => tracing::debug!(peer = from, "epoch proof not kept: {e}"),
        }
        self.verification_done(from, slot);
    }
}

/// Height of the main-chain block where the branch through the stored block `from` leaves
/// the main chain (`from`'s own height if it is on the main chain); `None` if `from` is not
/// stored or the fork is more than `max_steps` blocks below it.
fn fork_height<N: NetNode>(
    n: &N,
    mut from: BlockId,
    max_steps: u64,
) -> Result<Option<u64>, NodeError> {
    for _ in 0..=max_steps {
        let Some(header) = n.header(&from)? else {
            return Ok(None);
        };
        if n.main_id_at(header.height)? == Some(from) {
            return Ok(Some(header.height));
        }
        from = header.prev_id;
    }
    Ok(None)
}

/// Delay before using a block completed from stem-pool transactions without a round trip
/// (spec 06 §6.3, D55): what fetching the missing transactions would have taken — the
/// measured round-trip time to the announcing peer (`rtt`, else `default`), scaled by a
/// uniformly random factor in [1, 1.5) for the transfer and the peer's processing; at most
/// [`MAX_STEM_DELAY`].
fn stem_delay_for(rtt: Option<Duration>, default: Duration, random: u64) -> Duration {
    let rtt = rtt.unwrap_or(default).min(MAX_STEM_DELAY);
    let base = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX);
    let jitter = u64::try_from((u128::from(base / 2) * u128::from(random)) >> 64).unwrap_or(0);
    Duration::from_micros(base.saturating_add(jitter)).min(MAX_STEM_DELAY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_verification_permits_follow_the_input_and_verdict() {
        let budget = VerifyBudget::new(12, 1);
        let (input, slot) = {
            let queued = budget.reserve_bytes(5).expect("queued input");
            let launched = budget.reserve_bytes(7).expect("launched input");
            let slot = budget.start().expect("job slot");
            assert!(budget.reserve_bytes(1).is_none());
            drop(queued);
            (launched, slot)
        };
        // Dropping an unstarted input returns only its own bytes, not the running
        // input's charge or the job slot. No connection object owns these permits.
        assert!(budget.reserve_bytes(6).is_none());
        assert!(budget.start().is_none());
        drop(input);
        assert!(budget.reserve_bytes(12).is_some());
        assert!(budget.start().is_none(), "the verdict still owns its slot");
        drop(slot);
        assert!(budget.start().is_some());
    }

    #[test]
    fn relay_slot_goes_to_the_waiter_before_a_busy_peer() {
        let budget = VerifyBudget::new(12, 1);
        let mut ready = VerifyReady::default();
        ready.push(1);
        let (first, slot) = ready.next_turn(&budget).expect("first turn");
        assert_eq!(first, 1);
        // The active peer keeps more work, but a second eligible peer is waiting already.
        ready.push(2);
        ready.push(2);
        assert!(ready.next_turn(&budget).is_none());
        drop(slot);
        ready.push(1);
        let (next, slot) = ready.next_turn(&budget).expect("next turn");
        assert_eq!(next, 2);
        drop(slot);
        let (next, slot) = ready.next_turn(&budget).expect("back of queue");
        assert_eq!(next, 1);
        drop(slot);
        ready.push(3);
        ready.remove(3);
        assert!(ready.next_turn(&budget).is_none());
        assert!(
            budget.start().is_some(),
            "removal did not leak a launch slot"
        );
    }

    #[test]
    fn stem_delay_mimics_a_round_trip() {
        let ms = Duration::from_millis;
        let d = |rtt, r| stem_delay_for(rtt, ms(200), r);
        assert_eq!(d(Some(ms(80)), 0), ms(80));
        assert!(d(Some(ms(80)), u64::MAX) < ms(120));
        assert!(d(Some(ms(80)), u64::MAX) > ms(119));
        assert_eq!(d(Some(ms(80)), 1 << 63), ms(100));
        // Unknown round trip: the default.
        assert_eq!(d(None, 0), ms(200));
        // Bounded.
        assert_eq!(d(Some(Duration::from_secs(60)), u64::MAX), MAX_STEM_DELAY);
        assert_eq!(d(Some(Duration::from_secs(4)), u64::MAX), MAX_STEM_DELAY);
    }

    fn v4(i: u32) -> PeerAddr {
        let b = i.to_be_bytes();
        PeerAddr::Ipv4 {
            ip: std::net::Ipv4Addr::new(20, b[1], b[2], b[3]),
            port: 1,
        }
    }

    fn onion(i: u32) -> PeerAddr {
        let host = format!("{:0>56}", format!("{i:x}"));
        PeerAddr::Anon(kd_p2p::AnonAddress::new(&format!("{host}.onion:1")).expect("onion"))
    }

    /// H8 (D181): outbound picks are random, not in table order; verified addresses are
    /// preferred (7/10) but unverified ones are still chosen.
    #[test]
    fn outbound_picks_are_random_and_prefer_verified() {
        // One verified among many unverified: picked first in about 7 of 10 rounds.
        let mut first_tried = 0;
        for _ in 0..1000 {
            let p = pick_addresses(vec![v4(0)], (1..200).map(v4).collect(), 1, random_below);
            first_tried += usize::from(p[0] == v4(0));
        }
        assert!((600..800).contains(&first_tried), "{first_tried}");
        // Not table order: the first pick among 200 unverified addresses varies.
        let firsts: HashSet<PeerAddr> = (0..50)
            .map(|_| pick_addresses(vec![], (0..200).map(v4).collect(), 1, random_below).remove(0))
            .collect();
        assert!(firsts.len() > 10, "{}", firsts.len());
        // Nothing left: fewer picks.
        assert_eq!(
            pick_addresses(vec![onion(1)], vec![onion(2)], 5, random_below).len(),
            2
        );
    }

    /// D197 (owner decision on O20, as Monero's network zones): each zone fills its own
    /// outbound slots, so a flood of onion addresses never takes more than the Tor zone's
    /// limit, and the clearnet zone still gets all of its slots, whatever order the two
    /// zones' addresses arrive in (before, the Tor slots of a Tor-only node were shared: an
    /// onion list that arrived first took every slot, N13).
    #[test]
    fn the_onion_zone_never_exceeds_its_limit_in_any_arrival_order() {
        let limits = [4, 4];
        let onions: Vec<PeerAddr> = (0..500).map(onion).collect();
        let clearnet: Vec<PeerAddr> = (0..3).map(v4).collect();
        // Arrival orders: onions first, clearnet first, both at once, and onions in batches
        // around the clearnet list.
        let orders: [&[(Zone, std::ops::Range<usize>)]; 4] = [
            &[(Zone::Tor, 0..500), (Zone::Clearnet, 0..3)],
            &[(Zone::Clearnet, 0..3), (Zone::Tor, 0..500)],
            &[
                (Zone::Tor, 0..1),
                (Zone::Clearnet, 0..1),
                (Zone::Tor, 1..500),
                (Zone::Clearnet, 1..3),
            ],
            &[
                (Zone::Tor, 0..250),
                (Zone::Clearnet, 0..3),
                (Zone::Tor, 250..500),
            ],
        ];
        for order in orders {
            for _ in 0..20 {
                // Per zone: the candidates not dialled yet, and the outbound connections.
                let mut pools: [Vec<PeerAddr>; 2] = [Vec::new(), Vec::new()];
                let mut have = [0usize; 2];
                for (zone, range) in order {
                    let list = match zone {
                        Zone::Clearnet => &clearnet[range.clone()],
                        Zone::Tor => &onions[range.clone()],
                    };
                    pools[zone.index()].extend_from_slice(list);
                    // One pass of `connect_more` after each arrival.
                    let budgets = zone_budgets(limits, have);
                    for z in Zone::ALL {
                        let i = z.index();
                        let picks =
                            pick_addresses(Vec::new(), pools[i].clone(), budgets[i], random_below);
                        assert!(picks.iter().all(|a| Zone::of_addr(a) == z));
                        pools[i].retain(|a| !picks.contains(a));
                        have[i] += picks.len();
                        assert!(have[i] <= limits[i], "{order:?}: {have:?}");
                    }
                }
                assert_eq!(have, [3, 4], "{order:?}");
            }
        }
        // A zone holding its limit gets no new slot, the other zone keeps its own.
        assert_eq!(zone_budgets([8, 2], [0, 2]), [8, 0]);
        assert_eq!(zone_budgets([4, 4], [1, 9]), [3, 0]);
    }

    #[test]
    fn addresses_round_trip_and_groups() {
        let sa: SocketAddr = "127.0.0.1:1234".parse().expect("addr");
        let a = peer_addr(sa).expect("peer addr");
        assert_eq!(socket_addr(&a), Some(sa));
        assert!(peer_addr("127.0.0.1:0".parse().expect("addr")).is_none());
        let mapped: SocketAddr = "[::ffff:10.0.0.1]:5".parse().expect("addr");
        assert!(matches!(peer_addr(mapped), Some(PeerAddr::Ipv4 { .. })));
        assert_eq!(
            inbound_group(IpAddr::from([10, 0, 0, 1])),
            inbound_group(IpAddr::from([10, 0, 0, 200]))
        );
        assert_ne!(
            inbound_group(IpAddr::from([10, 0, 1, 1])),
            inbound_group(IpAddr::from([10, 0, 0, 1]))
        );
    }
}
