//! The pool overlay (spec 06 §6.12.6–6.12.9): TLS 1.3 `X25519MLKEM768` connections through
//! `kd-p2p` with ALPN `krado-pool/1`, `Hello` with `network_id = consensus_id` and the
//! services bit `P2POOL`, push relay of shares, `PoolTip`, sync with `GetShareChain` /
//! `GetShares`, discovery inside the overlay, token buckets, ban scores, Tor-only dialling
//! (onion peers through a SOCKS5 proxy, a fresh Tor circuit per connection), an optional onion
//! listener with per-circuit limits, rotation of outbound connections, release pool seeds in
//! the address book, `GetShareTxs` serving, and the optional body check of live shares
//! (06 §6.12.3, §6.12.7, D184).
//!
//! Network zones (06 §6.12.6, D196, as the node's D177 and the aggregator overlay's D185): a
//! connection to or from an onion service is in the Tor zone, every other one (also an IP
//! address reached through a Tor exit) in the clearnet zone. Each listener has its own TLS
//! certificate ([`Transport`]); the runtime keeps an address book and bans per zone, answers
//! `GetPeers` from the connection's zone only with its own address of that zone, and learns
//! from `Peers` only the addresses of the connection's zone. Own shares that other nodes have
//! not propagated yet ([`crate::zone::OwnShares`]) are pushed, served and announced in the
//! home zone only ([`Zone::home`]); shares of others flow between the zones.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kd_p2p::framing::{FrameError, Framed, FramingConfig};
use kd_p2p::handshake::{AnonAddress, ConnKind, HandshakeOptions, Hello, Services, handshake};
use kd_p2p::message::PeerAddr;
use kd_p2p::transport::{PeerStream, Remote, Transport, TransportConfig, TransportError};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;

use crate::chain::Reject;
use crate::codec::{
    MAX_CHAIN_IDS, MAX_GET_SHARES, MAX_SHARE_TXS, PoolMessage, PoolSizePolicy, PoolType,
};
use crate::pool::{Accepted, BodyCheck, Pool, PoolEvent};
use crate::share::{Id, Share};
use crate::zone::Zone;

/// ALPN of the pool overlay.
pub const ALPN: &[u8] = b"krado-pool/1";
/// Pool protocol version.
pub const PROTOCOL_VERSION: u32 = 1;
/// Ban duration (address).
const BAN: Duration = Duration::from_secs(24 * 3600);
/// Ban duration (Tor circuit).
const CIRCUIT_BAN: Duration = Duration::from_secs(3600);
/// Ban threshold.
const BAN_SCORE: u32 = 100;
/// Shares remembered per peer as known to it.
const KNOWN_PER_PEER: usize = 4096;
/// Outgoing queue per peer (messages).
const OUT_QUEUE: usize = 256;
/// Most addresses in a `Peers` reply.
const MAX_PEERS_REPLY: usize = 250;
/// Most learned addresses kept per zone.
const MAX_BOOK: usize = 1024;
/// Most addresses learned from one connection.
const MAX_LEARNED_PER_PEER: usize = 32;
/// Failed dials after which a learned address is forgotten.
const MAX_DIAL_FAILURES: u32 = 5;
/// Messages up to this size are always queued.
const SMALL_MESSAGE: usize = 64 * 1024;
/// Outgoing bytes queued per peer beyond which larger messages are dropped.
const OUT_BUDGET: usize = 16 << 20;
/// Pacing of `GetShares` ids to one peer (its bucket refills 8 ids per second, 06 §6.12.9).
const FETCH_PER_ID: Duration = Duration::from_millis(125);
/// Bound dependency/retry work queued independently of the ancestry walk.
const MAX_NEEDED_SHARES: usize = 4 * MAX_GET_SHARES;
/// A share request unanswered this long is asked again.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// Bytes of one `ShareTxs` at most when serving (a larger answer is split, 06 §6.12.7).
pub const SHARE_TXS_PAGE: usize = 4 << 20;
/// `GetShareTxs` requests outstanding per peer, at most.
const MAX_TX_REQUESTS: usize = 4;
/// A `GetShareTxs` request is given up (and the body checked with what arrived) after this.
const TX_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Overlay settings.
#[derive(Clone, Debug)]
pub struct NetConfig {
    /// Clearnet listen address (devnets only, unless `allow_clearnet`).
    pub listen: Option<SocketAddr>,
    /// Listen address of our onion service (the local Tor daemon forwards to it).
    pub onion_listen: Option<SocketAddr>,
    /// Tor's PROXY header with circuit ids on the onion listener (D137).
    pub onion_circuit_ids: bool,
    /// Our pool onion address, sent in `Peers` replies of the Tor zone only (D196).
    pub onion_address: Option<AnonAddress>,
    /// Configured peers (always re-dialled).
    pub peers: Vec<PeerAddr>,
    /// Release seed list.
    pub seeds: Vec<PeerAddr>,
    /// SOCKS5 proxy of the Tor client.
    pub socks5: Option<SocketAddr>,
    /// Clearnet peers and listener allowed (devnets only, D170).
    pub allow_clearnet: bool,
    /// Closed mode: no address exchange, configured peers only.
    pub closed: bool,
    /// Check the bodies of received live shares with `kradod` (`--check-live-shares`,
    /// 06 §6.12.3), fetching missing transactions with `GetShareTxs`.
    pub check_live_shares: bool,
    /// Most outbound connections per network zone (06 §6.12.9, D196 as amended).
    pub max_outbound: usize,
    /// Most inbound connections.
    pub max_inbound: usize,
    /// Most inbound connections through the onion service.
    pub max_onion_inbound: usize,
    /// Most connections per Tor circuit.
    pub per_circuit: usize,
    /// Replace one outbound connection this often (`None`: never).
    pub rotate: Option<Duration>,
    /// Dial interval.
    pub dial_interval: Duration,
    /// Ban misbehaving addresses (off for localhost tests with several peers per address).
    pub ban_by_address: bool,
    /// Framing timeouts.
    pub framing: FramingConfig,
    /// Transport timeouts (the ALPN is forced to `krado-pool/1`).
    pub transport: TransportConfig,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            listen: None,
            onion_listen: None,
            onion_circuit_ids: false,
            onion_address: None,
            peers: Vec::new(),
            seeds: Vec::new(),
            socks5: None,
            allow_clearnet: false,
            closed: false,
            check_live_shares: false,
            max_outbound: 8,
            max_inbound: 32,
            max_onion_inbound: 16,
            per_circuit: 2,
            rotate: Some(Duration::from_secs(30 * 60)),
            dial_interval: Duration::from_secs(5),
            ban_by_address: true,
            framing: FramingConfig::default(),
            transport: TransportConfig::default(),
        }
    }
}

type PeerId = u64;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum BanKey {
    Ip(IpAddr),
    Host(String),
    Circuit(u32),
}

fn ban_key_of(addr: &PeerAddr) -> BanKey {
    match addr {
        PeerAddr::Ipv4 { ip, .. } => BanKey::Ip(IpAddr::V4(*ip)),
        PeerAddr::Ipv6 { ip, .. } => {
            // The /64 (06 §6.8).
            let v = u128::from(*ip) & !((1u128 << 64) - 1);
            BanKey::Ip(IpAddr::V6(std::net::Ipv6Addr::from(v)))
        }
        PeerAddr::Anon(a) => BanKey::Host(a.host().to_owned()),
    }
}

/// Token bucket (milli-tokens; may go into debt by at most 2 s of refill, 06 §6.12.9).
#[derive(Debug)]
struct Bucket {
    burst: i64,
    rate: i64,
    tokens: i64,
    last: Instant,
}

impl Bucket {
    fn new(burst: i64, rate: i64) -> Self {
        Self {
            burst: burst * 1000,
            rate,
            tokens: burst * 1000,
            last: Instant::now(),
        }
    }

    /// Takes `n` tokens, borrowing at most 2 s of refill.
    fn take(&mut self, n: u64) -> bool {
        let now = Instant::now();
        let ms = i64::try_from(now.duration_since(self.last).as_millis()).unwrap_or(i64::MAX);
        self.last = now;
        self.tokens = self
            .tokens
            .saturating_add(ms.saturating_mul(self.rate))
            .min(self.burst);
        let need = i64::try_from(n).unwrap_or(i64::MAX).saturating_mul(1000);
        let floor = -self.rate.saturating_mul(2000);
        if self.tokens.saturating_sub(need) >= floor {
            self.tokens -= need;
            true
        } else {
            false
        }
    }
}

#[derive(Debug)]
struct Buckets {
    share: Bucket,
    get_shares: Bucket,
    get_chain: Bucket,
    get_txs: Bucket,
    tip: Bucket,
}

impl Buckets {
    fn new() -> Self {
        Self {
            share: Bucket::new(16, 1),
            get_shares: Bucket::new(64, 8),
            get_chain: Bucket::new(8, 1),
            get_txs: Bucket::new(64, 8),
            tip: Bucket::new(4, 1),
        }
    }

    fn admit(&mut self, m: &PoolMessage) -> bool {
        match m {
            PoolMessage::Share { .. } => self.share.take(1),
            PoolMessage::GetShares(ids) => self.get_shares.take(ids.len() as u64),
            PoolMessage::GetShareChain { .. } => self.get_chain.take(1),
            PoolMessage::GetShareTxs { indexes, .. } => self.get_txs.take(indexes.len() as u64),
            PoolMessage::PoolTip { .. } => self.tip.take(1),
            _ => true,
        }
    }
}

/// A `GetShareTxs` we sent for a live share's body check.
#[derive(Debug)]
struct TxRequest {
    /// Transaction ids at the requested indexes not yet received.
    pending: HashMap<u32, Id>,
    /// Transactions received so far.
    got: Vec<(kd_core::types::Tx, kd_core::types::Witness)>,
    since: Instant,
}

impl TxRequest {
    fn take_matching(&mut self, index: u32, txid: &Id) -> bool {
        self.pending.remove(&index).as_ref() == Some(txid)
    }
}

/// Splits served transactions into `ShareTxs` messages of at most `max` bytes each (one
/// transaction always fits a page of its own; 06 §6.12.7).
pub fn share_txs_pages(
    share: Id,
    txs: Vec<(u32, kd_core::types::Tx, kd_core::types::Witness)>,
    max: usize,
) -> Vec<PoolMessage> {
    let mut pages = Vec::new();
    let mut cur = Vec::new();
    // Type byte, share id, count varint.
    let base = 1 + kd_core::field::ID_BYTES + 9;
    let mut size = base;
    for (i, tx, w) in txs {
        let n = 5 + tx.encode().len() + w.encode().len();
        if !cur.is_empty() && size + n > max {
            pages.push(PoolMessage::ShareTxs {
                share,
                txs: std::mem::take(&mut cur),
            });
            size = base;
        }
        size += n;
        cur.push((i, tx, w));
    }
    if !cur.is_empty() {
        pages.push(PoolMessage::ShareTxs { share, txs: cur });
    }
    pages
}

/// Learned addresses with their failed dials, one book per zone (06 §6.12.6, D196).
type Books = [Vec<(PeerAddr, u32)>; 2];

/// Puts the seeds that are not in the address book of their zone into it (while it has
/// room): at start, and for a zone whenever it has no ready pool peer (06 §6.12.6, D184, D196;
/// P2Pool reloads its seed nodes into its peer list while it has no good peers).
fn add_seeds(books: &mut Books, seeds: &[PeerAddr]) {
    reload_seeds(books, seeds, [false; 2]);
}

/// [`add_seeds`] for the zones without a ready peer (`ready` per zone).
fn reload_seeds(books: &mut Books, seeds: &[PeerAddr], ready: [bool; 2]) {
    for s in seeds {
        let zone = Zone::of_addr(s);
        if ready[zone.index()] {
            continue;
        }
        let book = &mut books[zone.index()];
        if book.len() < MAX_BOOK && !book.iter().any(|(a, _)| a == s) {
            book.push((s.clone(), 0));
        }
    }
}

/// Sync state with one peer: the ancestry walk and the shares requested.
#[derive(Debug)]
struct Sync {
    /// Ids walked so far, newest first.
    walked: Vec<Id>,
    /// Needs a page of ancestry; only a page actually queued has a reply timer.
    needs_chain: bool,
    chain_sent: Option<Instant>,
    /// Ids to fetch, oldest first.
    to_fetch: VecDeque<Id>,
    /// The id whose share is the sync base.
    base: Option<Id>,
    /// The `from` of the outstanding `GetShareChain`.
    from: Id,
}

impl Default for Sync {
    fn default() -> Self {
        Self {
            walked: Vec::new(),
            needs_chain: false,
            chain_sent: None,
            to_fetch: VecDeque::new(),
            base: None,
            from: [0; kd_core::field::ID_BYTES],
        }
    }
}

struct PeerConn {
    out: mpsc::Sender<Vec<u8>>,
    /// Bytes queued for the writer.
    queued: Arc<AtomicUsize>,
    /// Addresses learned from this connection.
    learned: usize,
    abort: AbortHandle,
    inbound: bool,
    ban_key: Option<BanKey>,
    dial_addr: Option<PeerAddr>,
    ready: bool,
    /// Its network zone (D196): Tor to or from an onion service, else clearnet.
    zone: Zone,
    /// A direct TCP connection (not through Tor): only there the own clearnet address is
    /// advertised (06 §6.12.6).
    direct: bool,
    /// The tip last announced to it (`PoolTip`).
    tip_sent: Option<Id>,
    /// The last attempt was blocked by the local writer, not a retransmission of a sent tip.
    tip_pending: bool,
    onion_inbound: Option<Option<u32>>,
    score: u32,
    /// When `score` was last decayed (1 point per minute, 06 §6.12.9).
    score_time: Instant,
    buckets: Buckets,
    known: VecDeque<Id>,
    known_set: HashSet<Id>,
    asked_peers: bool,
    answered_peers: bool,
    sync: Option<Sync>,
    /// Latest better tip announced while we already have work for this peer.
    deferred_tip: Option<(Id, u128)>,
    /// Orphan parents, uncles, full copies and unanswered requests share this queue.
    needed: VecDeque<Id>,
    /// At most one ordered batch waiting for full replies or their verification.
    requested: Vec<Id>,
    checking: HashSet<Id>,
    /// `GetShareTxs` sent to this peer, by share.
    tx_requests: HashMap<Id, TxRequest>,
    /// Requests to this peer are paced to its `GetShares` bucket (8 ids per second).
    next_fetch: Instant,
    /// When the peer last answered a request (or we last asked, with nothing outstanding).
    last_reply: Instant,
    since: Instant,
}

impl PeerConn {
    /// Queues an encoded message within the byte budget (06 §6.8 as 6.10.5).
    fn enqueue(&self, bytes: Vec<u8>) -> bool {
        let len = bytes.len();
        if len > SMALL_MESSAGE && self.queued.load(Ordering::Relaxed) + len > OUT_BUDGET {
            return false;
        }
        self.queued.fetch_add(len, Ordering::Relaxed);
        if self.out.try_send(bytes).is_err() {
            self.queued.fetch_sub(len, Ordering::Relaxed);
            return false;
        }
        true
    }

    fn can_retry_tip(&self) -> bool {
        self.tip_pending && !self.out.is_closed() && self.out.capacity() != 0
    }

    fn announce_tip(&mut self, tip: Id, side_height: u64, cum_difficulty: u128) -> Option<bool> {
        if !self.ready || self.tip_sent == Some(tip) {
            self.tip_pending = false;
            return None;
        }
        let queued = self.enqueue(
            PoolMessage::PoolTip {
                tip,
                side_height,
                cum_difficulty,
            }
            .encode(),
        );
        self.tip_pending = !queued;
        if queued {
            self.tip_sent = Some(tip);
        }
        Some(queued)
    }

    fn need_share(&mut self, id: Id) {
        if self.needed.len() < MAX_NEEDED_SHARES
            && !self.needed.contains(&id)
            && !self.requested.contains(&id)
            && !self.checking.contains(&id)
            && !self.sync.as_ref().is_some_and(|s| s.to_fetch.contains(&id))
        {
            self.needed.push_back(id);
        }
    }

    /// All full-share requests share one paced batch, including dependencies and retries.
    /// The oldest queued IDs are restored if the writer cannot accept the message.
    fn send_share_batch(&mut self, peer: PeerId, now: Instant, stored: impl Fn(&Id) -> bool) {
        if !self.requested.is_empty() || !self.checking.is_empty() || now < self.next_fetch {
            return;
        }
        let mut batch = Vec::new();
        let mut removed = Vec::new();
        while batch.len() < MAX_GET_SHARES {
            // Dependencies precede further descendants, then the walk is oldest first.
            let next = self.needed.pop_front().map(|id| (id, true)).or_else(|| {
                self.sync
                    .as_mut()?
                    .to_fetch
                    .pop_front()
                    .map(|id| (id, false))
            });
            let Some((id, dependency)) = next else {
                break;
            };
            if !batch.contains(&id) && !stored(&id) {
                batch.push(id);
                removed.push((id, dependency));
            }
        }
        if batch.is_empty() {
            return;
        }
        if !self.enqueue(PoolMessage::GetShares(batch.clone()).encode()) {
            for (id, dependency) in removed.into_iter().rev() {
                if dependency {
                    self.needed.push_front(id);
                } else if let Some(s) = &mut self.sync {
                    s.to_fetch.push_front(id);
                }
            }
            return;
        }
        self.last_reply = now;
        self.next_fetch = now + FETCH_PER_ID * u32::try_from(batch.len()).unwrap_or(1);
        tracing::trace!(target: "kd_p2pool::sync", peer, ids = batch.len(), "requesting paced share batch");
        self.requested = batch;
    }

    fn mark_known(&mut self, id: Id) {
        if self.known_set.insert(id) {
            self.known.push_back(id);
            while self.known.len() > KNOWN_PER_PEER {
                if let Some(x) = self.known.pop_front() {
                    self.known_set.remove(&x);
                }
            }
        }
    }
}

enum NetEvent {
    Inbound(Box<PeerStream>),
    Dialed {
        addr: PeerAddr,
        stream: Box<PeerStream>,
    },
    DialFailed {
        addr: PeerAddr,
    },
    Ready {
        peer: PeerId,
        hello: Hello,
    },
    Message {
        peer: PeerId,
        msg: PoolMessage,
    },
    Invalid {
        peer: PeerId,
    },
    Closed {
        peer: PeerId,
    },
    Accepted {
        pruned: bool,
        requested: bool,
        peer: PeerId,
        id: Id,
        result: Result<Accepted, Reject>,
        /// The share, kept when it may be an echo of an unpropagated own share from outside
        /// the home zone (06 §6.12.6, D196 as amended).
        echo: Option<Box<Share>>,
    },
    /// The body check of a live share from `peer` finished.
    BodyChecked {
        peer: PeerId,
        id: Id,
        result: BodyCheck,
        /// It already used transactions fetched from the peer.
        fetched: bool,
    },
}

#[derive(Debug)]
enum Control {
    Peers(oneshot::Sender<usize>),
    Books(oneshot::Sender<[usize; 2]>),
    Shutdown,
}

/// Handle of a running overlay.
#[derive(Debug)]
pub struct NetHandle {
    tx: mpsc::Sender<Control>,
    local_addr: Option<SocketAddr>,
    onion_addr: Option<SocketAddr>,
    task: JoinHandle<()>,
}

impl NetHandle {
    /// The bound clearnet listen address.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// The bound onion listen address.
    pub fn onion_addr(&self) -> Option<SocketAddr> {
        self.onion_addr
    }

    /// Number of ready peers.
    pub async fn peer_count(&self) -> usize {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Control::Peers(tx)).await.is_err() {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Number of learned addresses in the book of `zone`.
    pub async fn book_len(&self, zone: Zone) -> usize {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(Control::Books(tx)).await.is_err() {
            return 0;
        }
        rx.await.map_or(0, |b| b[zone.index()])
    }

    /// Stops the overlay and waits for it.
    pub async fn shutdown(self) {
        let _ = self.tx.send(Control::Shutdown).await;
        let _ = self.task.await;
    }
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A `PeerAddr` for a socket address.
pub fn peer_addr(a: SocketAddr) -> PeerAddr {
    match a {
        SocketAddr::V4(v4) => PeerAddr::Ipv4 {
            ip: *v4.ip(),
            port: v4.port(),
        },
        SocketAddr::V6(v6) => PeerAddr::Ipv6 {
            ip: *v6.ip(),
            port: v6.port(),
        },
    }
}

fn random_token() -> String {
    let mut b = [0u8; 16];
    let _ = getrandom::fill(&mut b);
    hex::encode(b)
}

async fn dial(
    transport: &Transport,
    socks5: Option<SocketAddr>,
    addr: &PeerAddr,
) -> Result<PeerStream, TransportError> {
    // A fresh SOCKS5 identity per connection: Tor isolates each on its own circuit.
    let (user, pass) = (random_token(), random_token());
    match (addr, socks5) {
        (PeerAddr::Ipv4 { ip, port }, None) => {
            transport.connect(SocketAddr::from((*ip, *port))).await
        }
        (PeerAddr::Ipv6 { ip, port }, None) => {
            transport.connect(SocketAddr::from((*ip, *port))).await
        }
        (PeerAddr::Ipv4 { ip, port }, Some(proxy)) => {
            let host = ip.to_string();
            transport
                .connect_via_socks5_with_auth(proxy, (host.as_str(), *port), &user, &pass)
                .await
        }
        (PeerAddr::Ipv6 { ip, port }, Some(proxy)) => {
            let host = ip.to_string();
            transport
                .connect_via_socks5_with_auth(proxy, (host.as_str(), *port), &user, &pass)
                .await
        }
        (PeerAddr::Anon(a), Some(proxy)) if a.host().ends_with(".onion") => {
            transport
                .connect_via_socks5_with_auth(
                    proxy,
                    (a.host(), a.port().unwrap_or(18_485)),
                    &user,
                    &pass,
                )
                .await
        }
        (PeerAddr::Anon(_), _) => Err(TransportError::InvalidTarget(
            "onion address without a Tor proxy",
        )),
    }
}

async fn peer_task(
    peer: PeerId,
    stream: PeerStream,
    hello: Hello,
    framing: FramingConfig,
    mut out_rx: mpsc::Receiver<Vec<u8>>,
    queued: Arc<AtomicUsize>,
    events: mpsc::Sender<NetEvent>,
) {
    let kind = ConnKind::of_remote(stream.remote());
    let mut framed = Framed::new(stream, framing);
    let options = HandshakeOptions {
        min_protocol_version: PROTOCOL_VERSION,
        ..HandshakeOptions::default()
    };
    let peer_hello = match handshake(&mut framed, &hello, kind, &options).await {
        Ok(o) if o.peer.services.contains(Services::P2POOL) => o.peer,
        _ => {
            let _ = events.send(NetEvent::Closed { peer }).await;
            return;
        }
    };
    if events
        .send(NetEvent::Ready {
            peer,
            hello: peer_hello,
        })
        .await
        .is_err()
    {
        return;
    }
    let (mut reader, mut writer) = framed.split();
    let writer_task = tokio::spawn(async move {
        while let Some(f) = out_rx.recv().await {
            let r = writer.write_frame(&f).await;
            queued.fetch_sub(f.len(), Ordering::Relaxed);
            if r.is_err() {
                break;
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), writer.shutdown()).await;
    });
    let _guard = AbortOnDrop(writer_task.abort_handle());
    loop {
        match reader.read_frame_with(&PoolSizePolicy).await {
            Ok(payload) => match PoolMessage::decode(&payload) {
                Ok(msg) => {
                    if events.send(NetEvent::Message { peer, msg }).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    tracing::debug!(peer, "invalid pool message: {e}");
                    let _ = events.send(NetEvent::Invalid { peer }).await;
                    break;
                }
            },
            Err(FrameError::TooLarge { .. }) => {
                let _ = events.send(NetEvent::Invalid { peer }).await;
                break;
            }
            Err(_) => break,
        }
    }
    let _ = events.send(NetEvent::Closed { peer }).await;
}

struct Runtime {
    cfg: NetConfig,
    pool: Arc<Pool>,
    transport: Transport,
    hello: Hello,
    peers: HashMap<PeerId, PeerConn>,
    pending_dials: HashSet<PeerAddr>,
    retry: HashMap<PeerAddr, (Instant, u32)>,
    next_peer: PeerId,
    /// Bans per zone (D196).
    banned: [HashMap<BanKey, Instant>; 2],
    /// Learned addresses per zone (D196).
    books: Books,
    ev_tx: mpsc::Sender<NetEvent>,
    own_addr: Option<PeerAddr>,
    /// The zone in which own shares originate (D196).
    home: Zone,
    /// Own shares wait for a home-zone peer (warned once per episode).
    warned_waiting: bool,
}

impl Runtime {
    fn is_banned(&mut self, zone: Zone, key: &BanKey) -> bool {
        let now = Instant::now();
        let banned = &mut self.banned[zone.index()];
        banned.retain(|_, until| *until > now);
        banned.contains_key(key)
    }

    /// `true` if `peer` is in the home zone, where unpropagated own shares are shown (06
    /// §6.12.6, D196). An unknown peer counts as outside.
    fn in_home(&self, peer: PeerId) -> bool {
        self.peers.get(&peer).is_some_and(|c| c.zone == self.home)
    }

    /// Ready outbound connections and dials in progress of `zone` (06 §6.12.9: the outbound
    /// limit is per zone, as Monero's).
    fn outbound_in(&self, zone: Zone) -> usize {
        self.peers
            .values()
            .filter(|c| c.dial_addr.is_some() && c.zone == zone)
            .count()
            + self
                .pending_dials
                .iter()
                .filter(|a| Zone::of_addr(a) == zone)
                .count()
    }

    fn register(
        &mut self,
        stream: PeerStream,
        inbound: bool,
        ban_key: Option<BanKey>,
        dial_addr: Option<PeerAddr>,
    ) {
        let peer = self.next_peer;
        self.next_peer += 1;
        let direct = ConnKind::of_remote(stream.remote()) == ConnKind::Clearnet;
        let onion_inbound = match stream.remote() {
            Remote::Onion { circuit } => Some(circuit.map(|c| c.0)),
            _ => None,
        };
        // D196: the zone follows the other end's address: an onion service (dialled through
        // the proxy, or inbound through ours) is the Tor zone, everything else clearnet.
        let zone = if onion_inbound.is_some() || matches!(dial_addr, Some(PeerAddr::Anon(_))) {
            Zone::Tor
        } else {
            Zone::Clearnet
        };
        let (out, out_rx) = mpsc::channel(OUT_QUEUE);
        let queued = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(peer_task(
            peer,
            stream,
            self.hello.clone(),
            self.cfg.framing.clone(),
            out_rx,
            Arc::clone(&queued),
            self.ev_tx.clone(),
        ));
        self.peers.insert(
            peer,
            PeerConn {
                out,
                queued,
                learned: 0,
                abort: task.abort_handle(),
                inbound,
                ban_key,
                dial_addr,
                ready: false,
                zone,
                direct,
                tip_sent: None,
                tip_pending: false,
                onion_inbound,
                score: 0,
                score_time: Instant::now(),
                buckets: Buckets::new(),
                known: VecDeque::new(),
                known_set: HashSet::new(),
                asked_peers: false,
                answered_peers: false,
                sync: None,
                deferred_tip: None,
                needed: VecDeque::new(),
                requested: Vec::new(),
                checking: HashSet::new(),
                tx_requests: HashMap::new(),
                next_fetch: Instant::now(),
                last_reply: Instant::now(),
                since: Instant::now(),
            },
        );
    }

    fn close(&mut self, peer: PeerId, ban: bool) {
        let Some(c) = self.peers.remove(&peer) else {
            return;
        };
        c.abort.abort();
        if c.sync.is_some() {
            let any = self.peers.values().any(|p| p.sync.is_some());
            self.pool.set_syncing(any);
        }
        if ban
            && self.cfg.ban_by_address
            && let Some(k) = c.ban_key
        {
            let d = match k {
                BanKey::Circuit(_) => CIRCUIT_BAN,
                _ => BAN,
            };
            self.banned[c.zone.index()].insert(k, Instant::now() + d);
        }
    }

    fn penalize(&mut self, peer: PeerId, points: u32) {
        let Some(c) = self.peers.get_mut(&peer) else {
            return;
        };
        let now = Instant::now();
        let minutes = now.duration_since(c.score_time).as_secs() / 60;
        if minutes > 0 {
            c.score = c
                .score
                .saturating_sub(u32::try_from(minutes).unwrap_or(u32::MAX));
            c.score_time = now;
        }
        c.score = c.score.saturating_add(points);
        if c.score >= BAN_SCORE {
            tracing::debug!(peer, "banning a misbehaving pool peer");
            self.close(peer, true);
        }
    }

    fn send(&mut self, peer: PeerId, msg: &PoolMessage) {
        if let Some(c) = self.peers.get(&peer)
            && c.ready
            && !c.enqueue(msg.encode())
        {
            tracing::debug!(
                peer,
                "pool peer queue full: dropping {:?}",
                msg.message_type()
            );
        }
    }

    /// The tip of `zone`: the chain's tip in the home zone; in the other zone the best stored
    /// share that is not an unpropagated own share (06 §6.12.6, D196 as amended).
    fn tip_of_zone(&self, zone: Zone) -> Option<(Id, u64, u128)> {
        self.pool.zone_tip(zone == self.home)
    }

    /// Announces each zone's tip to ready peers (06 §6.12.7), independently of share
    /// relay. A pushed share can be dropped by the peer's separate share budget or
    /// remain pending; the tip announcement still lets it request ancestry.
    fn announce_tips(&mut self, retry_only: bool) {
        if retry_only && !self.peers.values().any(PeerConn::can_retry_tip) {
            return;
        }
        let tips = Zone::ALL.map(|z| self.tip_of_zone(z));
        for (&peer, c) in &mut self.peers {
            if retry_only && !c.can_retry_tip() {
                continue;
            }
            let Some((tip, side_height, cum_difficulty)) = tips[c.zone.index()] else {
                c.tip_pending = false;
                continue;
            };
            if let Some(queued) = c.announce_tip(tip, side_height, cum_difficulty) {
                tracing::trace!(target: "kd_p2pool::sync", peer, tip = %hex::encode(tip), side_height, queued, "share tip announcement");
            }
        }
    }

    fn on_ready(&mut self, peer: PeerId) {
        let closed = self.cfg.closed;
        let Some(c) = self.peers.get_mut(&peer) else {
            return;
        };
        c.ready = true;
        if !closed {
            c.asked_peers = true;
        }
        self.announce_tips(false);
        if !closed {
            self.send(peer, &PoolMessage::GetPeers);
        }
    }

    fn on_message(&mut self, peer: PeerId, msg: PoolMessage) {
        let Some(c) = self.peers.get_mut(&peer) else {
            return;
        };
        let requested = match &msg {
            PoolMessage::Share {
                pruned: false,
                share,
            } => c.requested.contains(&share.id()),
            _ => false,
        };
        if !requested && !c.buckets.admit(&msg) {
            // Dropped (06 §6.12.9): over the peer's budget.
            tracing::trace!(target: "kd_p2pool::sync", peer, kind = ?msg.message_type(), "pool message over budget");
            return;
        }
        match msg {
            PoolMessage::Ping(n) => self.send(peer, &PoolMessage::Pong(n)),
            PoolMessage::Pong(_) => {}
            PoolMessage::GetPeers => self.on_get_peers(peer),
            PoolMessage::Peers(addrs) => self.on_peers(peer, addrs),
            PoolMessage::PoolTip {
                tip,
                cum_difficulty,
                ..
            } => {
                c.mark_known(tip);
                // D196: outside the home zone the announcement is judged against that zone's
                // tip, so that the sync decision does not reveal unpropagated own shares.
                let home = self.in_home(peer);
                let ours = self.pool.zone_tip(home).map_or(0, |t| t.2);
                let known = self.pool.known_in_zone(&tip, home);
                tracing::trace!(target: "kd_p2pool::sync", peer, tip = %hex::encode(tip), known, heavier = cum_difficulty > ours, "received share tip announcement");
                if !known && cum_difficulty > ours {
                    self.start_sync(peer, tip, cum_difficulty);
                }
            }
            PoolMessage::Share { pruned, share } => {
                let id = share.id();
                c.mark_known(id);
                if c.checking.contains(&id) {
                    return;
                }
                let is_base = !pruned && c.sync.as_ref().is_some_and(|s| s.base == Some(id));
                if requested {
                    c.requested.retain(|pending| *pending != id);
                    c.checking.insert(id);
                    c.last_reply = Instant::now();
                }
                tracing::trace!(target: "kd_p2pool::sync", peer, share = %hex::encode(id), requested, pruned, is_base, "received share for verification");
                self.accept(peer, *share, pruned, is_base, requested);
            }
            PoolMessage::GetShares(ids) => {
                let home = self.in_home(peer);
                let mut missing = Vec::new();
                for id in ids {
                    // An unpropagated own share does not exist for the other zone (D196).
                    match self.pool.share_for_zone(&id, home) {
                        Some(s) => self.send(
                            peer,
                            &PoolMessage::Share {
                                pruned: false,
                                share: Box::new((*s).clone()),
                            },
                        ),
                        None => missing.push(id),
                    }
                }
                if !missing.is_empty() {
                    self.send(peer, &PoolMessage::NotFound(missing));
                }
            }
            PoolMessage::GetShareChain { from, max } => {
                // Unpropagated own shares are at the top of the chain: no other ancestry
                // contains one, and their own is unknown to the other zone (D196).
                let home = self.in_home(peer);
                let ids =
                    self.pool
                        .ancestry_for_zone(&from, usize::from(max).min(MAX_CHAIN_IDS), home);
                tracing::trace!(target: "kd_p2pool::sync", peer, tip = %hex::encode(from), ids = ids.len(), "serving share ancestry");
                self.send(peer, &PoolMessage::ShareChain(ids));
            }
            PoolMessage::ShareChain(ids) => self.on_share_chain(peer, ids),
            PoolMessage::GetShareTxs { share, indexes } => {
                self.on_get_share_txs(peer, share, &indexes)
            }
            PoolMessage::ShareTxs { share, txs } => self.on_share_txs(peer, share, txs),
            PoolMessage::NotFound(ids) => {
                tracing::trace!(target: "kd_p2pool::sync", peer, ids = ids.len(), "pool request returned not found");
                let mut gave_up = Vec::new();
                if let Some(c) = self.peers.get_mut(&peer) {
                    let before = c.requested.len();
                    for id in &ids {
                        c.requested.retain(|pending| pending != id);
                        if let Some(r) = c.tx_requests.remove(id) {
                            gave_up.push((*id, r));
                        }
                    }
                    if c.requested.len() < before {
                        c.last_reply = Instant::now();
                    }
                }
                for (id, r) in gave_up {
                    self.check_body(peer, id, r.got, true);
                }
            }
        }
    }

    /// Serves `GetShareTxs` (06 §6.12.7, D184): the held transactions in index order, split
    /// into pages; `NotFound` for an unknown share or when none is held.
    /// An unpropagated own share is answered `NotFound` outside the home zone (D196).
    fn on_get_share_txs(&mut self, peer: PeerId, share: Id, indexes: &[u32]) {
        let held = self
            .pool
            .share_txs_for_zone(&share, indexes, self.in_home(peer))
            .unwrap_or_default();
        if held.is_empty() {
            self.send(peer, &PoolMessage::NotFound(vec![share]));
            return;
        }
        let txs = held
            .into_iter()
            .map(|(i, t)| (i, t.0.clone(), t.1.clone()))
            .collect();
        for page in share_txs_pages(share, txs, SHARE_TXS_PAGE) {
            self.send(peer, &page);
        }
    }

    /// A `ShareTxs` page for one of our `GetShareTxs` (06 §6.12.7): every entry must be a
    /// requested index whose transaction is the share's `txid` there.
    fn on_share_txs(
        &mut self,
        peer: PeerId,
        share: Id,
        txs: Vec<(u32, kd_core::types::Tx, kd_core::types::Witness)>,
    ) {
        let still_held = self.pool.share(&share).is_some();
        let Some(c) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(req) = c.tx_requests.get_mut(&share) else {
            // Not asked for (06 §6.12.9: an unsolicited reply).
            self.penalize(peer, 5);
            return;
        };
        if !still_held {
            req.got.clear();
        }
        let mut bad = false;
        for (i, tx, w) in txs {
            if !req.take_matching(i, &kd_core::ids::txid(&tx)) {
                bad = true;
                continue;
            }
            if still_held {
                req.got.push((tx, w));
            }
        }
        let done = req.pending.is_empty();
        if bad {
            // Not the requested share's transaction at its index (06 §6.12.9).
            self.penalize(peer, 20);
        }
        if done
            && let Some(r) = self
                .peers
                .get_mut(&peer)
                .and_then(|c| c.tx_requests.remove(&share))
            && still_held
        {
            self.check_body(peer, share, r.got, true);
        }
    }

    /// Checks a live share's body with `kradod` (`--check-live-shares`): first with the
    /// daemon's mempool only, then (`fetched`: after asking the peer, whatever it sent) with
    /// the transactions the peer sent; transactions are asked for at most once per share.
    fn check_body(
        &self,
        peer: PeerId,
        id: Id,
        supplied: Vec<(kd_core::types::Tx, kd_core::types::Witness)>,
        fetched: bool,
    ) {
        let pool = Arc::clone(&self.pool);
        let tx = self.ev_tx.clone();
        tokio::spawn(async move {
            let result = pool.check_body(&id, supplied).await;
            let _ = tx
                .send(NetEvent::BodyChecked {
                    peer,
                    id,
                    result,
                    fetched,
                })
                .await;
        });
    }

    /// The verdict of a live share's body check: logged (the share stays, the peer is not
    /// penalised: an honest node relays shares whose bodies it did not check, 06 §6.12.3);
    /// missing transactions are asked from the peer once.
    fn on_body_checked(&mut self, peer: PeerId, id: Id, result: BodyCheck, fetched: bool) {
        let share = hex::encode(id);
        match result {
            BodyCheck::Valid => tracing::debug!(share, "live share body valid"),
            BodyCheck::Invalid(why) => {
                tracing::warn!(share, "live share with an invalid body (kept): {why}");
            }
            BodyCheck::NotJudged(why) => {
                tracing::debug!(share, "live share body not judged: {why}")
            }
            BodyCheck::Missing(indexes) if !fetched => {
                let Some(c) = self.peers.get_mut(&peer) else {
                    return;
                };
                if c.tx_requests.len() >= MAX_TX_REQUESTS || c.tx_requests.contains_key(&id) {
                    tracing::debug!(share, "live share body not judged: transactions missing");
                    return;
                }
                let Some(held) = self.pool.share(&id) else {
                    return;
                };
                let indexes: Vec<u32> = indexes.into_iter().take(MAX_SHARE_TXS).collect();
                let Some(pending) = indexes
                    .iter()
                    .map(|&index| {
                        let txid = *held.txids.get(usize::try_from(index).ok()?)?;
                        Some((index, txid))
                    })
                    .collect::<Option<HashMap<_, _>>>()
                else {
                    return;
                };
                if pending.is_empty() || pending.len() != indexes.len() {
                    return;
                }
                if c.ready && c.enqueue(PoolMessage::GetShareTxs { share: id, indexes }.encode()) {
                    c.tx_requests.insert(
                        id,
                        TxRequest {
                            pending,
                            got: Vec::new(),
                            since: Instant::now(),
                        },
                    );
                }
            }
            BodyCheck::Missing(indexes) => tracing::debug!(
                share,
                missing = indexes.len(),
                "live share body not judged: transactions missing"
            ),
        }
    }

    fn on_get_peers(&mut self, peer: PeerId) {
        let closed = self.cfg.closed;
        let own_onion = self.cfg.onion_address.clone();
        let own_ip = self.own_addr.clone();
        let Some(c) = self.peers.get_mut(&peer) else {
            return;
        };
        if c.answered_peers {
            self.penalize(peer, 5);
            return;
        }
        c.answered_peers = true;
        let (zone, direct) = (c.zone, c.direct);
        if closed {
            self.send(peer, &PoolMessage::Peers(Vec::new()));
            return;
        }
        // D196 (as D185): the reply comes from the book of the connection's zone only, with our
        // own address of that zone first — the onion address in the Tor zone, the clearnet
        // address in the clearnet zone and only over a direct connection — so that a reply
        // never links our two identities and nothing learned in one zone is served in the
        // other.
        let mut out: Vec<PeerAddr> = Vec::new();
        let own = match zone {
            Zone::Tor => own_onion.map(PeerAddr::Anon),
            Zone::Clearnet if direct => own_ip,
            Zone::Clearnet => None,
        };
        out.extend(own);
        let outbound: HashSet<PeerAddr> = self
            .peers
            .values()
            .filter_map(|c| c.dial_addr.clone())
            .collect();
        for (a, _) in &self.books[zone.index()] {
            if out.len() >= MAX_PEERS_REPLY {
                break;
            }
            if Zone::of_addr(a) == zone && !outbound.contains(a) && !out.contains(a) {
                out.push(a.clone());
            }
        }
        self.send(peer, &PoolMessage::Peers(out));
    }

    fn on_peers(&mut self, peer: PeerId, addrs: Vec<PeerAddr>) {
        let Some(c) = self.peers.get_mut(&peer) else {
            return;
        };
        if !c.asked_peers {
            self.penalize(peer, 5);
            return;
        }
        c.asked_peers = false;
        let zone = c.zone;
        let mut learned = c.learned;
        let book = &mut self.books[zone.index()];
        for a in addrs {
            // D196: only the addresses of the connection's zone are learned (the others are
            // ignored without a penalty): an IP address received over Tor would otherwise be
            // served over clearnet and link the two identities. Clearnet addresses are only of
            // use where clearnet is allowed.
            if Zone::of_addr(&a) != zone || (zone == Zone::Clearnet && !self.cfg.allow_clearnet) {
                continue;
            }
            if learned >= MAX_LEARNED_PER_PEER {
                break;
            }
            if book.iter().any(|(x, _)| *x == a) {
                continue;
            }
            learned += 1;
            if book.len() < MAX_BOOK {
                book.push((a, 0));
            } else {
                // Full: a random entry makes room, so that no source fills the book for good.
                let mut r = [0u8; 8];
                let _ = getrandom::fill(&mut r);
                let i = usize::try_from(u64::from_le_bytes(r) % MAX_BOOK as u64).unwrap_or(0);
                book[i] = (a, 0);
            }
        }
        if let Some(c) = self.peers.get_mut(&peer) {
            c.learned = learned;
        }
    }

    fn start_sync(&mut self, peer: PeerId, tip: Id, work: u128) {
        let Some(c) = self.peers.get_mut(&peer) else {
            return;
        };
        if c.sync.is_some() {
            c.deferred_tip = Some((tip, work));
            tracing::trace!(target: "kd_p2pool::sync", peer, tip = %hex::encode(tip), "share ancestry request deferred during sync");
            return;
        }
        c.sync = Some(Sync {
            needs_chain: true,
            from: tip,
            ..Sync::default()
        });
        self.pool.set_syncing(true);
        self.send_chain_page(peer);
    }

    fn send_chain_page(&mut self, peer: PeerId) {
        let Some(c) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(s) = c
            .sync
            .as_ref()
            .filter(|s| s.needs_chain && s.chain_sent.is_none())
        else {
            return;
        };
        let from = s.from;
        let max = u16::try_from(MAX_CHAIN_IDS).unwrap_or(u16::MAX);
        if c.enqueue(PoolMessage::GetShareChain { from, max }.encode())
            && let Some(s) = &mut c.sync
        {
            s.chain_sent = Some(Instant::now());
            tracing::trace!(target: "kd_p2pool::sync", peer, tip = %hex::encode(from), "requesting share ancestry page");
        }
    }

    fn start_deferred_sync(&mut self, peer: PeerId) {
        let Some(c) = self.peers.get_mut(&peer).filter(|c| c.sync.is_none()) else {
            return;
        };
        if let Some((tip, work)) = c.deferred_tip.take() {
            let home = self.in_home(peer);
            let ours = self.pool.zone_tip(home).map_or(0, |t| t.2);
            if work > ours && !self.pool.known_in_zone(&tip, home) {
                self.start_sync(peer, tip, work);
            }
        }
    }

    /// Ends the sync with `peer` and tells the pool whether any sync is still running.
    fn end_sync(&mut self, peer: PeerId) {
        if let Some(c) = self.peers.get_mut(&peer) {
            c.sync = None;
        }
        let any = self.peers.values().any(|c| c.sync.is_some());
        self.pool.set_syncing(any);
    }

    fn on_share_chain(&mut self, peer: PeerId, ids: Vec<Id>) {
        let depth = usize::try_from(self.pool.params().prune_depth()).unwrap_or(usize::MAX);
        let home = self.in_home(peer);
        let Some(c) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(sync) = c.sync.as_mut().filter(|s| s.chain_sent.is_some()) else {
            self.penalize(peer, 5);
            return;
        };
        sync.needs_chain = false;
        sync.chain_sent = None;
        tracing::trace!(target: "kd_p2pool::sync", peer, from = %hex::encode(sync.from), ids = ids.len(), "received share ancestry");
        // The reply starts at the requested id (06 §6.12.7); an empty reply ends the sync.
        if ids.first().is_some_and(|f| *f != sync.from) {
            self.end_sync(peer);
            // Not the parent chain asked for (06 §6.12.9).
            self.penalize(peer, 20);
            return;
        }
        // Continue from the last id (the reply repeats it first).
        let skip = usize::from(sync.walked.last().is_some_and(|l| ids.first() == Some(l)));
        let full = ids.len() >= MAX_CHAIN_IDS;
        let mut met = false;
        for id in ids.into_iter().skip(skip) {
            if self.pool.known_in_zone(&id, home) {
                met = true;
                break;
            }
            sync.walked.push(id);
            if sync.walked.len() >= depth {
                break;
            }
        }
        let Some(last) = sync.walked.last().copied() else {
            self.end_sync(peer);
            return;
        };
        if !met && full && sync.walked.len() < depth {
            sync.needs_chain = true;
            sync.from = last;
            self.send_chain_page(peer);
            return;
        }
        // The walk ended: fetch oldest first. Without a stored share below, the oldest is the
        // sync base (06 §6.12.3).
        sync.to_fetch = sync.walked.iter().rev().copied().collect();
        if !met {
            sync.base = Some(last);
        }
        self.fetch_more(peer);
    }

    fn fetch_more(&mut self, peer: PeerId) {
        let home = self.in_home(peer);
        let Some(c) = self.peers.get_mut(&peer) else {
            return;
        };
        let pool = &self.pool;
        c.send_share_batch(peer, Instant::now(), |id| pool.known_in_zone(id, home));
        if c.needed.is_empty()
            && c.requested.is_empty()
            && c.checking.is_empty()
            && c.sync
                .as_ref()
                .is_some_and(|s| !s.needs_chain && s.to_fetch.is_empty())
        {
            self.end_sync(peer);
        }
    }

    /// Paces and retries sync requests (every tick): requests unanswered for
    /// [`FETCH_TIMEOUT`] (dropped by the peer's token bucket, or lost) are asked again.
    fn sync_tick(&mut self) {
        // A writer becoming available is not a new-share event. Retry only the
        // blocked peers, using their currently visible tips rather than saved ids.
        self.announce_tips(true);
        let now = Instant::now();
        let mut expired = Vec::new();
        for (p, c) in &mut self.peers {
            let old: Vec<Id> = c
                .tx_requests
                .iter()
                .filter(|(_, r)| now.duration_since(r.since) > TX_REQUEST_TIMEOUT)
                .map(|(id, _)| *id)
                .collect();
            for id in old {
                if let Some(r) = c.tx_requests.remove(&id) {
                    expired.push((*p, id, r.got));
                }
            }
        }
        for (p, id, got) in expired {
            // Checked with what arrived (still missing: not judged).
            self.check_body(p, id, got, true);
        }
        let peers: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, c)| {
                c.sync.is_some()
                    || c.deferred_tip.is_some()
                    || !c.requested.is_empty()
                    || !c.needed.is_empty()
            })
            .map(|(p, _)| *p)
            .collect();
        for p in peers {
            let timed_out = self.peers.get(&p).is_some_and(|c| {
                !c.requested.is_empty() && now.duration_since(c.last_reply) > FETCH_TIMEOUT
            });
            if timed_out {
                // An unanswered request (06 §6.12.9).
                self.penalize(p, 10);
            }
            if timed_out && let Some(c) = self.peers.get_mut(&p) {
                let again = core::mem::take(&mut c.requested);
                // Retry the same IDs in their original order before newer dependencies.
                for id in again.into_iter().rev() {
                    if !c.needed.contains(&id) {
                        if c.needed.len() >= MAX_NEEDED_SHARES {
                            c.needed.pop_back();
                        }
                        c.needed.push_front(id);
                    }
                }
            }
            let ancestry_timeout = self
                .peers
                .get(&p)
                .and_then(|c| c.sync.as_ref())
                .and_then(|s| s.chain_sent)
                .is_some_and(|sent| now.duration_since(sent) > FETCH_TIMEOUT);
            if ancestry_timeout {
                self.penalize(p, 10);
                if let Some(s) = self.peers.get_mut(&p).and_then(|c| c.sync.as_mut()) {
                    s.chain_sent = None;
                }
            }
            self.send_chain_page(p);
            self.fetch_more(p);
            self.start_deferred_sync(p);
        }
    }

    fn accept(&mut self, peer: PeerId, share: Share, pruned: bool, base: bool, requested: bool) {
        let id = share.id();
        let other_zone = !self.in_home(peer);
        // A full copy of an unpropagated own share from outside the home zone may be an echo
        // (decided after `accept` found the duplicate, D196 as amended).
        let echo = (other_zone && !pruned && self.pool.is_unpropagated_own(&id))
            .then(|| Box::new(share.clone()));
        let tx = self.ev_tx.clone();
        let pool = Arc::clone(&self.pool);
        tokio::spawn(async move {
            if other_zone && !pruned {
                pool.observe_archived_echo(&share);
            }
            let result = if base {
                pool.accept_base_from_peer(share, Some(peer), other_zone)
                    .await
            } else {
                pool.accept_from_zone(share, pruned, Some(peer), other_zone)
                    .await
            };
            let _ = tx
                .send(NetEvent::Accepted {
                    pruned,
                    requested,
                    peer,
                    id,
                    result,
                    echo,
                })
                .await;
        });
    }

    fn on_accepted(
        &mut self,
        peer: PeerId,
        id: Id,
        pruned: bool,
        requested: bool,
        result: Result<Accepted, Reject>,
        echo: Option<Box<Share>>,
    ) {
        if requested && let Some(c) = self.peers.get_mut(&peer) {
            c.checking.remove(&id);
        }
        tracing::trace!(target: "kd_p2pool::sync", peer, share = %hex::encode(id), pruned, ?result, "received share verification result");
        match result {
            Err(Reject::Duplicate) if echo.is_some() => {
                // D196 as amended: a peer outside the home zone holds the own share (a
                // byte-equal copy of the stored one): it and the own shares it names are shown
                // there now, pushed as a newly stored share would be, then the zone's tip.
                let ids = echo.map_or_else(Vec::new, |s| self.pool.echo_from_other_zone(&s));
                if !ids.is_empty() {
                    for p in ids {
                        self.relay(p, Some(peer), true);
                    }
                    self.announce_tips(false);
                }
            }
            Ok(Accepted::Stored(_) | Accepted::MainUnknown) => {}
            Ok(Accepted::Orphan(missing)) => {
                if let Some(c) = self.peers.get_mut(&peer) {
                    c.need_share(missing);
                }
            }
            Err(Reject::Orphan(missing)) => {
                // A dependency disappeared during validation. The share did not enter the
                // pending map in this path, so fetch it again after its dependency.
                if let Some(c) = self.peers.get_mut(&peer) {
                    c.need_share(missing);
                    c.need_share(id);
                }
            }
            Err(Reject::Invalid(why)) => {
                tracing::debug!(peer, share = hex::encode(id), "invalid share: {why}");
                self.penalize(peer, BAN_SCORE);
            }
            Err(Reject::Unverifiable) if pruned => {
                // A pruned share we cannot complete (incomplete context): ask for it whole.
                if let Some(c) = self.peers.get_mut(&peer) {
                    c.need_share(id);
                }
            }
            Err(e) => tracing::trace!(peer, "share not stored: {e}"),
        }
        self.fetch_more(peer);
    }

    /// Relays a newly stored share (06 §6.12.7) and announces a new tip. Own shares that the
    /// share (a validated share of another node) propagated are pushed outside the home zone
    /// first, as newly stored shares (06 §6.12.6, D196 as amended).
    fn on_pool_event(&mut self, ev: PoolEvent) {
        let (id, from, new_tip, propagated) = match ev {
            PoolEvent::Stored {
                id,
                from,
                new_tip,
                propagated,
            } => (id, from, new_tip, propagated),
            PoolEvent::Retry {
                from,
                id,
                pruned,
                result,
            } => {
                self.on_accepted(from, id, pruned, false, result, None);
                return;
            }
        };
        let changed = !propagated.is_empty();
        for p in propagated {
            self.relay(p, from, true);
        }
        if self.cfg.check_live_shares
            && let Some(peer) = from
            && let Some(zone) = self.peers.get(&peer).map(|c| c.zone)
            && let Some(share) = self.pool.share(&id)
        {
            // Live as the sender's zone sees the chain (D196).
            let tip_h = self.tip_of_zone(zone).map_or(0, |t| t.1);
            if share
                .side
                .side_height
                .saturating_add(self.pool.params().uncle_depth)
                >= tip_h
            {
                self.check_body(peer, id, Vec::new(), false);
            }
        }
        self.relay(id, from, false);
        if new_tip || changed {
            self.announce_tips(false);
        }
    }

    /// Pushes the stored share `id` as `Share` (06 §6.12.7), pruned if it has more than 4 miner
    /// outputs, to every ready peer that neither sent it (`from`) nor knows it, in each zone
    /// where it is live (within `UNCLE_DEPTH` of that zone's tip, D196). An unpropagated own
    /// share goes to the home zone only (with no ready peer there, nowhere: home-zone peers
    /// that connect later sync it); `other_zone_only` skips the home zone (a share that just
    /// stopped being hidden, which the home zone has had all along).
    fn relay(&mut self, id: Id, from: Option<PeerId>, other_zone_only: bool) {
        let Some(share) = self.pool.share(&id) else {
            return;
        };
        let depth = self.pool.params().uncle_depth;
        let live = Zone::ALL.map(|z| {
            share.side.side_height.saturating_add(depth) >= self.tip_of_zone(z).map_or(0, |t| t.1)
        });
        if !live.contains(&true) {
            return;
        }
        let own = self.pool.is_unpropagated_own(&id);
        let pruned = share.miner_outputs().len() > 4;
        let msg = PoolMessage::Share {
            pruned,
            share: Box::new(if pruned {
                share.pruned()
            } else {
                (*share).clone()
            }),
        };
        let bytes = msg.encode();
        let home = self.home;
        for (pid, c) in self.peers.iter_mut() {
            let in_home = c.zone == home;
            if !c.ready
                || Some(*pid) == from
                || c.known_set.contains(&id)
                || !live[c.zone.index()]
                || (own && !in_home)
                || (other_zone_only && in_home)
            {
                continue;
            }
            c.mark_known(id);
            let queued = c.enqueue(bytes.clone());
            tracing::trace!(target: "kd_p2pool::sync", peer = *pid, share = %hex::encode(id), queued, "relaying stored share");
        }
    }

    fn on_event(&mut self, ev: NetEvent) {
        match ev {
            NetEvent::Inbound(stream) => {
                if let Remote::Onion { circuit } = *stream.remote() {
                    self.onion_inbound(*stream, circuit.map(|c| c.0));
                    return;
                }
                let Remote::Direct(addr) = stream.remote().clone() else {
                    return;
                };
                let ip = addr.ip().to_canonical();
                let key = ban_key_of(&peer_addr(SocketAddr::new(ip, addr.port())));
                let inbound = self.peers.values().filter(|c| c.inbound).count();
                if !self.cfg.allow_clearnet
                    || self.is_banned(Zone::Clearnet, &key)
                    || inbound >= self.cfg.max_inbound
                {
                    return;
                }
                self.register(*stream, true, Some(key), None);
            }
            NetEvent::Dialed { addr, stream } => {
                self.pending_dials.remove(&addr);
                let zone = Zone::of_addr(&addr);
                if let Some(e) = self.books[zone.index()]
                    .iter_mut()
                    .find(|(a, _)| *a == addr)
                {
                    e.1 = 0;
                }
                self.retry.remove(&addr);
                let key = ban_key_of(&addr);
                if self.is_banned(zone, &key) || self.outbound_in(zone) >= self.cfg.max_outbound {
                    return;
                }
                self.register(*stream, false, Some(key), Some(addr));
            }
            NetEvent::DialFailed { addr } => {
                self.pending_dials.remove(&addr);
                let book = &mut self.books[Zone::of_addr(&addr).index()];
                if let Some(i) = book.iter().position(|(a, _)| *a == addr) {
                    book[i].1 += 1;
                    if book[i].1 >= MAX_DIAL_FAILURES {
                        book.swap_remove(i);
                    }
                }
                let fails = self.retry.get(&addr).map_or(0, |r| r.1) + 1;
                let backoff =
                    Duration::from_secs(5u64 << fails.min(6)).min(Duration::from_secs(300));
                self.retry.insert(addr, (Instant::now() + backoff, fails));
            }
            NetEvent::Ready { peer, hello } => {
                tracing::debug!(peer, height = hello.best_height, "pool peer ready");
                self.on_ready(peer);
            }
            NetEvent::Message { peer, msg } => {
                if self.peers.get(&peer).is_some_and(|c| c.ready) {
                    self.on_message(peer, msg);
                }
            }
            NetEvent::Invalid { peer } => self.penalize(peer, BAN_SCORE),
            NetEvent::Closed { peer } => self.close(peer, false),
            NetEvent::Accepted {
                pruned,
                requested,
                peer,
                id,
                result,
                echo,
            } => self.on_accepted(peer, id, pruned, requested, result, echo),
            NetEvent::BodyChecked {
                peer,
                id,
                result,
                fetched,
            } => self.on_body_checked(peer, id, result, fetched),
        }
    }

    fn onion_inbound(&mut self, stream: PeerStream, circuit: Option<u32>) {
        let onion = self
            .peers
            .values()
            .filter(|c| c.onion_inbound.is_some())
            .count();
        if onion >= self.cfg.max_onion_inbound {
            return;
        }
        let ban_key = circuit.map(BanKey::Circuit);
        if let Some(c) = circuit {
            if self.is_banned(Zone::Tor, &BanKey::Circuit(c)) {
                return;
            }
            let on = self
                .peers
                .values()
                .filter(|p| p.onion_inbound == Some(Some(c)))
                .count();
            if on >= self.cfg.per_circuit {
                return;
            }
        }
        self.register(stream, true, ban_key, None);
    }

    fn dialable(&self, a: &PeerAddr) -> bool {
        match a {
            PeerAddr::Anon(_) => self.cfg.socks5.is_some(),
            _ => self.cfg.allow_clearnet,
        }
    }

    fn dial_more(&mut self) {
        let connected: HashSet<PeerAddr> = self
            .peers
            .values()
            .filter_map(|c| c.dial_addr.clone())
            .chain(self.pending_dials.iter().cloned())
            .collect();
        let ready = Zone::ALL.map(|z| self.peers.values().any(|c| c.ready && c.zone == z));
        let mut candidates: Vec<PeerAddr> = self.cfg.peers.clone();
        if !self.cfg.closed {
            // A zone without a ready pool peer: its release seeds (again) into its address
            // book, from which they are dialled like learned addresses (06 §6.12.6, D184,
            // D196).
            reload_seeds(&mut self.books, &self.cfg.seeds, ready);
            let mut learned: Vec<PeerAddr> = self
                .books
                .iter()
                .flatten()
                .map(|(a, _)| a.clone())
                .collect();
            // A random order over the learned addresses.
            let mut seed = [0u8; 8];
            let _ = getrandom::fill(&mut seed);
            let mut x = u64::from_le_bytes(seed) | 1;
            for i in (1..learned.len()).rev() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let j = usize::try_from(x % (i as u64 + 1)).unwrap_or(0);
                learned.swap(i, j);
            }
            candidates.extend(learned);
        }
        let now = Instant::now();
        // The outbound limit is per zone (06 §6.12.9, as Monero's per-zone connection
        // limits): a busy clearnet zone never takes the slots of the home zone.
        let mut budget =
            Zone::ALL.map(|z| self.cfg.max_outbound.saturating_sub(self.outbound_in(z)));
        let mut seen = HashSet::new();
        for addr in candidates {
            let zone = Zone::of_addr(&addr);
            if budget[zone.index()] == 0
                || !seen.insert(addr.clone())
                || connected.contains(&addr)
                || Some(&addr) == self.own_addr.as_ref()
                || self
                    .cfg
                    .onion_address
                    .as_ref()
                    .is_some_and(|o| addr == PeerAddr::Anon(o.clone()))
                || self.retry.get(&addr).is_some_and(|r| r.0 > now)
                || !self.dialable(&addr)
            {
                continue;
            }
            let key = ban_key_of(&addr);
            if self.is_banned(zone, &key) {
                continue;
            }
            budget[zone.index()] -= 1;
            self.pending_dials.insert(addr.clone());
            let transport = self.transport.clone();
            let socks5 = self.cfg.socks5;
            let tx = self.ev_tx.clone();
            tokio::spawn(async move {
                let ev = match dial(&transport, socks5, &addr).await {
                    Ok(stream) => NetEvent::Dialed {
                        addr,
                        stream: Box::new(stream),
                    },
                    Err(e) => {
                        tracing::debug!(?addr, "pool dial failed: {e}");
                        NetEvent::DialFailed { addr }
                    }
                };
                let _ = tx.send(ev).await;
            });
        }
        self.check_home_zone(ready[self.home.index()]);
    }

    /// Tells the pool whether a home-zone peer is ready and warns once while own shares wait
    /// for one (06 §6.12.6: they are sent nowhere else).
    fn check_home_zone(&mut self, home_ready: bool) {
        self.pool.set_home_zone_ready(home_ready);
        let waiting = !home_ready && self.pool.unpropagated_own() > 0;
        if waiting && !self.warned_waiting {
            tracing::warn!(
                zone = self.home.name(),
                "own shares wait for a pool peer of the home zone (none is ready); they are \
                 not sent to the other zone"
            );
        }
        self.warned_waiting = waiting;
    }

    /// Replaces the oldest outbound connection of each zone that has at least two (06
    /// §6.12.6; zones are separate peer sets, D196).
    fn rotate(&mut self) {
        for zone in Zone::ALL {
            let outbound: Vec<(PeerId, Instant)> = self
                .peers
                .iter()
                .filter(|(_, c)| c.dial_addr.is_some() && c.ready && c.zone == zone)
                .map(|(p, c)| (*p, c.since))
                .collect();
            if outbound.len() < 2 {
                continue;
            }
            if let Some((p, _)) = outbound.iter().min_by_key(|(_, t)| *t) {
                tracing::debug!(
                    peer = p,
                    zone = zone.name(),
                    "rotating an outbound pool connection"
                );
                self.close(*p, false);
            }
        }
    }
}

/// Starts the overlay for `pool`.
pub async fn spawn(pool: Arc<Pool>, cfg: NetConfig) -> Result<NetHandle, TransportError> {
    let mut tcfg = cfg.transport.clone();
    tcfg.alpn = ALPN;
    let transport = Transport::with_config(tcfg)?;
    if cfg.onion_circuit_ids && cfg.onion_listen.is_none_or(|a| !a.ip().is_loopback()) {
        return Err(TransportError::InvalidTarget(
            "onion circuit ids need a loopback onion listen address",
        ));
    }
    if cfg.listen.is_some() && !cfg.allow_clearnet {
        return Err(TransportError::InvalidTarget(
            "a clearnet pool listener is allowed only on devnets (D170)",
        ));
    }
    let listener = match cfg.listen {
        Some(a) => Some(transport.bind(a).await?),
        None => None,
    };
    let onion_listener = match cfg.onion_listen {
        Some(a) => Some(transport.bind_onion(a, cfg.onion_circuit_ids).await?),
        None => None,
    };
    let local_addr = listener.as_ref().map(|l| l.local_addr());
    let onion_addr = onion_listener.as_ref().map(|l| l.local_addr());
    let own_addr = local_addr
        .filter(|a| !a.ip().is_unspecified())
        .map(peer_addr);
    let (ev_tx, mut ev_rx) = mpsc::channel(1024);
    let (ctl_tx, mut ctl_rx) = mpsc::channel(16);
    // D196: own shares originate in one zone only, Tor if the node has a Tor zone.
    let home = Zone::home(cfg.socks5.is_some(), cfg.onion_listen.is_some());
    if home == Zone::Tor && cfg.allow_clearnet {
        tracing::info!(
            "pool overlay: own shares go to onion peers only until other nodes hold them; \
             shares of others are relayed in both zones"
        );
        let onion = |a: &PeerAddr| Zone::of_addr(a) == Zone::Tor;
        let onion_source =
            cfg.peers.iter().any(onion) || (!cfg.closed && cfg.seeds.iter().any(onion));
        if !onion_source && cfg.onion_listen.is_none() {
            // A Tor proxy with IP peers only: those are reached through Tor exits and are
            // clearnet peers; own shares would wait for an onion peer that never comes.
            tracing::warn!(
                "pool overlay: the home zone is Tor (--proxy) but no onion peer or seed is \
                 configured; own shares are sent only to onion peers"
            );
        }
    }
    let hello = Hello {
        network_id: pool.consensus_id(),
        protocol_version: PROTOCOL_VERSION,
        // Always 0, as the aggregator overlay's (`kd-agg-net`): the pool only logs it, and one
        // height in both zones would link the two identities (D196).
        best_height: 0,
        services: Services::P2POOL,
        anon_address: None,
    };
    let mut events: broadcast::Receiver<PoolEvent> = pool.subscribe_events();
    let mut books: Books = [Vec::new(), Vec::new()];
    if !cfg.closed {
        add_seeds(&mut books, &cfg.seeds);
    }
    let mut rt = Runtime {
        cfg,
        pool,
        transport,
        hello,
        peers: HashMap::new(),
        pending_dials: HashSet::new(),
        retry: HashMap::new(),
        next_peer: 1,
        banned: [HashMap::new(), HashMap::new()],
        books,
        ev_tx: ev_tx.clone(),
        own_addr,
        home,
        warned_waiting: false,
    };
    let task = tokio::spawn(async move {
        let accepts: Vec<JoinHandle<()>> = [listener, onion_listener]
            .into_iter()
            .flatten()
            .map(|mut l| {
                let tx = ev_tx.clone();
                tokio::spawn(async move {
                    loop {
                        match l.accept().await {
                            Ok(s) => {
                                if tx.send(NetEvent::Inbound(Box::new(s))).await.is_err() {
                                    break;
                                }
                            }
                            Err(e) if e.is_inbound_recoverable() => {
                                tracing::debug!("pool inbound: {e}");
                            }
                            Err(_) => break,
                        }
                    }
                })
            })
            .collect();
        let mut sync_tick = tokio::time::interval(Duration::from_millis(250));
        sync_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut dialer = tokio::time::interval(rt.cfg.dial_interval);
        dialer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let rotate_every = rt
            .cfg
            .rotate
            .unwrap_or(Duration::from_secs(u64::from(u32::MAX)));
        let mut rotate = tokio::time::interval_at(Instant::now() + rotate_every, rotate_every);
        loop {
            tokio::select! {
                c = ctl_rx.recv() => match c {
                    None | Some(Control::Shutdown) => break,
                    Some(Control::Peers(tx)) => {
                        let _ = tx.send(rt.peers.values().filter(|c| c.ready).count());
                    }
                    Some(Control::Books(tx)) => {
                        let _ = tx.send(rt.books.each_ref().map(Vec::len));
                    }
                },
                Some(ev) = ev_rx.recv() => rt.on_event(ev),
                ev = events.recv() => match ev {
                    Ok(ev) => rt.on_pool_event(ev),
                    Err(broadcast::error::RecvError::Lagged(_)) => {}
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                _ = dialer.tick() => rt.dial_more(),
                _ = sync_tick.tick() => rt.sync_tick(),
                _ = rotate.tick() => {
                    if rt.cfg.rotate.is_some() {
                        rt.rotate();
                    }
                }
            }
        }
        for a in accepts {
            a.abort();
        }
        let ids: Vec<PeerId> = rt.peers.keys().copied().collect();
        for p in ids {
            rt.close(p, false);
        }
    });
    Ok(NetHandle {
        tx: ctl_tx,
        local_addr,
        onion_addr,
        task,
    })
}

/// The message types a peer may send unsolicited (for documentation and tests).
pub const UNSOLICITED: [PoolType; 6] = [
    PoolType::Ping,
    PoolType::GetPeers,
    PoolType::PoolTip,
    PoolType::Share,
    PoolType::GetShares,
    PoolType::GetShareChain,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_borrow_two_seconds() {
        let mut b = Bucket::new(4, 1);
        // Burst 4 plus 2 s of refill.
        let n = (0..20).filter(|_| b.take(1)).count();
        assert_eq!(n, 6);
    }

    fn test_peer(out: mpsc::Sender<Vec<u8>>, now: Instant) -> PeerConn {
        let task = tokio::spawn(core::future::pending::<()>());
        let abort = task.abort_handle();
        task.abort();
        PeerConn {
            out,
            queued: Arc::default(),
            learned: 0,
            abort,
            inbound: false,
            ban_key: None,
            dial_addr: None,
            ready: true,
            zone: Zone::Clearnet,
            direct: true,
            tip_sent: None,
            tip_pending: false,
            onion_inbound: None,
            score: 0,
            score_time: now,
            buckets: Buckets::new(),
            known: VecDeque::new(),
            known_set: HashSet::new(),
            asked_peers: false,
            answered_peers: false,
            sync: None,
            deferred_tip: None,
            needed: VecDeque::new(),
            requested: Vec::new(),
            checking: HashSet::new(),
            tx_requests: HashMap::new(),
            next_fetch: now,
            last_reply: now,
            since: now,
        }
    }

    #[tokio::test]
    async fn share_dependencies_and_ancestry_use_one_ordered_paced_batch() {
        let now = Instant::now();
        let (out, mut rx) = mpsc::channel(4);
        let mut p = test_peer(out, now);
        let dependency = [1; 48];
        let parent = [2; 48];
        let child = [3; 48];
        p.sync = Some(Sync {
            to_fetch: VecDeque::from([parent, child]),
            ..Sync::default()
        });
        p.need_share(dependency);
        p.need_share(dependency);
        p.need_share(parent);
        p.send_share_batch(1, now, |_| false);
        assert_eq!(p.requested, [dependency, parent, child]);
        assert_eq!(
            PoolMessage::decode(&rx.try_recv().expect("share request")),
            Ok(PoolMessage::GetShares(vec![dependency, parent, child]))
        );
        assert_eq!(p.next_fetch, now + 3 * FETCH_PER_ID);
        let next = [4; 48];
        p.need_share(next);
        p.requested.clear();
        p.checking.insert(parent);
        p.send_share_batch(1, now + 4 * FETCH_PER_ID, |_| false);
        assert!(
            rx.try_recv().is_err(),
            "wait for verification of the current batch"
        );
        p.checking.clear();
        p.send_share_batch(1, now + 2 * FETCH_PER_ID, |_| false);
        assert!(rx.try_recv().is_err(), "all batches use the same budget");
        p.send_share_batch(1, now + 3 * FETCH_PER_ID, |_| false);
        assert_eq!(
            PoolMessage::decode(&rx.try_recv().expect("next share request")),
            Ok(PoolMessage::GetShares(vec![next]))
        );
    }

    #[tokio::test]
    async fn busy_writer_retries_only_the_current_visible_tip() {
        let (out, mut rx) = mpsc::channel(1);
        let mut p = test_peer(out, Instant::now());
        let old = [2; 48];
        let current = [3; 48];
        assert!(p.enqueue(PoolMessage::Ping(1).encode()));
        assert_eq!(p.announce_tip(old, 24, 10), Some(false));
        assert!(p.tip_pending);
        assert_eq!(p.tip_sent, None);
        assert!(!p.can_retry_tip());

        assert!(rx.try_recv().is_ok());
        assert!(p.can_retry_tip());
        p.mark_known(current);
        assert_eq!(p.announce_tip(current, 25, 11), Some(true));
        assert_eq!(
            PoolMessage::decode(&rx.try_recv().expect("tip after writer recovered")),
            Ok(PoolMessage::PoolTip {
                tip: current,
                side_height: 25,
                cum_difficulty: 11,
            })
        );
        assert_eq!(p.tip_sent, Some(current));
        assert!(!p.can_retry_tip());
        assert_eq!(p.announce_tip(current, 25, 11), None);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn busy_writer_preserves_share_requests_and_their_budget() {
        let now = Instant::now();
        let (out, mut rx) = mpsc::channel(1);
        let mut p = test_peer(out, now);
        assert!(p.enqueue(PoolMessage::Ping(1).encode()));
        let parent = [2; 48];
        let child = [3; 48];
        p.need_share(parent);
        p.sync = Some(Sync {
            to_fetch: VecDeque::from([child]),
            ..Sync::default()
        });
        p.send_share_batch(1, now, |_| false);
        assert!(p.requested.is_empty());
        assert_eq!(p.next_fetch, now);
        assert_eq!(p.needed, VecDeque::from([parent]));
        assert!(rx.try_recv().is_ok());
        p.send_share_batch(1, now, |_| false);
        assert_eq!(p.requested, [parent, child]);
        assert_eq!(p.next_fetch, now + 2 * FETCH_PER_ID);
    }

    fn tx(k: u8, proof_len: usize) -> (kd_core::types::Tx, kd_core::types::Witness) {
        use kd_core::types::{Output, Proof, Shape, Tx, Witness};
        let out = Output {
            cm: [k & 0x3f; 52],
            tag: [1; 8],
            enc_v: [2; 8],
            kem_ct: None,
        };
        (
            Tx {
                shape: Shape::TwoToTwo,
                fee_tier: 0,
                anchor: 0,
                nullifiers: vec![[k & 0x3f; 36], [(k & 0x3f) ^ 1; 36]],
                outputs: [out.clone(), out],
            },
            Witness {
                proofs: vec![Proof {
                    system_id: 1,
                    bytes: vec![k; proof_len],
                }],
            },
        )
    }

    #[test]
    fn saved_share_transaction_binding_does_not_need_the_live_share() {
        let mut req = TxRequest {
            pending: HashMap::from([(1, [1; 48]), (7, [7; 48])]),
            got: Vec::new(),
            since: Instant::now(),
        };
        assert!(!req.take_matching(2, &[1; 48]));
        assert!(req.take_matching(1, &[1; 48]));
        assert!(!req.take_matching(1, &[1; 48]));
        assert!(req.take_matching(7, &[7; 48]));
        assert!(req.pending.is_empty());
    }

    /// `ShareTxs` pages stay within the limit (a single larger transaction gets a page of its
    /// own), keep the index order, and each page is a valid message.
    #[test]
    fn share_txs_are_paged() {
        let txs: Vec<_> = (0..10u32)
            .map(|i| {
                let (t, w) = tx(u8::try_from(i).expect("u8"), 30_000);
                (i * 3, t, w)
            })
            .collect();
        let pages = share_txs_pages([7; 48], txs.clone(), 100_000);
        assert!(pages.len() >= 4, "{}", pages.len());
        let mut seen = Vec::new();
        for p in &pages {
            let bytes = p.encode();
            assert!(bytes.len() <= 100_000, "{}", bytes.len());
            assert_eq!(PoolMessage::decode(&bytes).as_ref(), Ok(p));
            let PoolMessage::ShareTxs { share, txs } = p else {
                panic!("not ShareTxs");
            };
            assert_eq!(*share, [7; 48]);
            seen.extend(txs.iter().cloned());
        }
        assert_eq!(seen, txs);
        // One transaction above the limit still goes out, alone.
        let big = vec![
            (0, tx(1, 200_000).0, tx(1, 200_000).1),
            (1, tx(2, 10).0, tx(2, 10).1),
        ];
        let pages = share_txs_pages([7; 48], big, 100_000);
        assert_eq!(pages.len(), 2);
        assert!(share_txs_pages([7; 48], Vec::new(), 100_000).is_empty());
    }

    /// The page budget counts the 48-byte share id: a page of several transactions never
    /// encodes to more than `max`, also when the estimate lands exactly on the limit.
    #[test]
    fn share_txs_pages_never_exceed_the_limit() {
        let txs: Vec<_> = (0..2u32)
            .map(|i| {
                let (t, w) = tx(u8::try_from(i).expect("u8"), 5_000);
                (200 + i, t, w)
            })
            .collect();
        let body: usize = txs
            .iter()
            .map(|(_, t, w)| t.encode().len() + w.encode().len())
            .sum();
        // Every limit around the size of both transactions in one page.
        for max in body..body + 120 {
            for p in share_txs_pages([7; 48], txs.clone(), max) {
                let PoolMessage::ShareTxs { txs: page, .. } = &p else {
                    panic!("not ShareTxs");
                };
                let len = p.encode().len();
                assert!(page.len() == 1 || len <= max, "max {max}: {len}");
            }
        }
        // Both share a page once there is room for them.
        assert_eq!(share_txs_pages([7; 48], txs, body + 120).len(), 1);
    }

    /// Seeds enter the address book of their zone once each, while it has room (06 §6.12.6,
    /// D184, D196).
    #[test]
    fn seeds_enter_the_book_of_their_zone() {
        let seed = |i: u16| PeerAddr::Ipv4 {
            ip: std::net::Ipv4Addr::new(10, 0, 0, 1),
            port: 1000 + i,
        };
        let onion = PeerAddr::Anon(
            AnonAddress::new(&format!("{}.onion:9", "s".repeat(56))).expect("onion"),
        );
        let mut books: Books = [vec![(seed(0), 3)], Vec::new()];
        add_seeds(&mut books, &[seed(0), seed(1), onion.clone(), seed(1)]);
        assert_eq!(
            books[Zone::Clearnet.index()],
            vec![(seed(0), 3), (seed(1), 0)],
            "kept failures, no duplicates"
        );
        assert_eq!(books[Zone::Tor.index()], vec![(onion.clone(), 0)]);
        let full: Vec<(PeerAddr, u32)> = (0..u16::try_from(MAX_BOOK).expect("u16"))
            .map(|i| (seed(10_000 + i), 0))
            .collect();
        let mut books: Books = [full, Vec::new()];
        add_seeds(&mut books, &[seed(1), onion.clone()]);
        assert_eq!(books[Zone::Clearnet.index()].len(), MAX_BOOK);
        assert!(!books[0].iter().any(|(a, _)| *a == seed(1)));
        // A full clearnet book does not keep an onion seed out of the Tor book.
        assert_eq!(books[Zone::Tor.index()], vec![(onion, 0)]);
    }

    /// Seeds are reloaded per zone: only into the book of a zone without a ready peer
    /// (06 §6.12.6, D196 as amended).
    #[test]
    fn seeds_are_reloaded_per_zone() {
        let ip = PeerAddr::Ipv4 {
            ip: std::net::Ipv4Addr::new(10, 0, 0, 1),
            port: 1,
        };
        let onion = PeerAddr::Anon(
            AnonAddress::new(&format!("{}.onion:9", "s".repeat(56))).expect("onion"),
        );
        let seeds = [ip.clone(), onion.clone()];
        // Tor has a ready peer, clearnet none: only the clearnet seed comes back.
        let mut books: Books = [Vec::new(), Vec::new()];
        reload_seeds(&mut books, &seeds, [false, true]);
        assert_eq!(books, [vec![(ip.clone(), 0)], Vec::new()]);
        // And the other way round.
        let mut books: Books = [Vec::new(), Vec::new()];
        reload_seeds(&mut books, &seeds, [true, false]);
        assert_eq!(books, [Vec::new(), vec![(onion.clone(), 0)]]);
        // Both zones ready: nothing; neither: both.
        let mut books: Books = [Vec::new(), Vec::new()];
        reload_seeds(&mut books, &seeds, [true, true]);
        assert_eq!(books, [Vec::new(), Vec::new()]);
        reload_seeds(&mut books, &seeds, [false, false]);
        assert_eq!(books, [vec![(ip, 0)], vec![(onion, 0)]]);
    }

    #[test]
    fn ipv6_bans_cover_the_64() {
        let a = PeerAddr::Ipv6 {
            ip: "2001:db8::1".parse().expect("ip"),
            port: 1,
        };
        let b = PeerAddr::Ipv6 {
            ip: "2001:db8::ffff:2".parse().expect("ip"),
            port: 2,
        };
        assert_eq!(ban_key_of(&a), ban_key_of(&b));
    }
}
