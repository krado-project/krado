//! The overlay runtime (tokio): TLS 1.3 `X25519MLKEM768` connections through `kd-p2p` with ALPN
//! `krado-agg/1`, the `Hello` exchange with the `AGGREGATOR` service bit (overlay protocol
//! version 2 or later, D144), framing with the
//! overlay size policy, connection limits, bans, outgoing byte budgets, dialling of configured
//! peers, seeds and learned addresses (discovery only inside the overlay), and execution of the
//! [`Engine`]'s actions (proving and verification on blocking threads).
//!
//! Over Tor (06 §6.10.1, D138): onion peers are dialled through [`OverlayConfig::socks5`], the
//! listener of our own onion service ([`OverlayConfig::onion_listen`]) accepts Tor connections
//! (limited and banned per Tor circuit with [`OverlayConfig::onion_circuit_ids`], D137).
//!
//! Network zones (D185, as the node's D177): a connection to or from an onion service is in the
//! Tor zone, every other one (also an IP address reached through a Tor exit) in the clearnet
//! zone; each listener has its own TLS certificate ([`Transport`]), and the engine keeps an
//! address book per zone and answers each connection from its zone's book only.
//!
//! Own work (D185 as amended, as Monero's tx-proxy): the engine originates its own claims,
//! releases and announcements, and serves its own proofs, only in its home zone
//! ([`crate::engine::EngineConfig::home_zone`]), which the runtime sets to Tor when the
//! participant has a Tor zone.
//!
//! Seeds (D185, as the node's D178): a seed is contacted only to fetch addresses, while a zone
//! has no outbound connection and no verified learned address; the runtime sends it `GetPeers`,
//! hands the reply to the engine under the zone's rules and closes the connection. A seed never
//! reaches the engine as a peer.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use kd_p2p::framing::{FrameError, Framed, FramingConfig};
use kd_p2p::handshake::{AnonAddress, ConnKind, HandshakeOptions, Hello, Services, handshake};
use kd_p2p::message::PeerAddr;
use kd_p2p::transport::{PeerStream, Remote, Transport, TransportConfig, TransportError};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::{AbortHandle, JoinHandle};
use tokio::time::Instant;

use crate::claims::PeerId;
use crate::codec::{OverlayMessage, OverlaySizePolicy};
use crate::consts::{ALPN, OVERLAY_MIN_PROTOCOL_VERSION, OVERLAY_PROTOCOL_VERSION};
use crate::engine::{Action, Engine, EngineConfig, EngineStatus, JobOutput, PeerInfo, execute_job};
use crate::limits::{BAN_MS, BanKey, CIRCUIT_BAN_MS, ConnLimits, InboundCounter, NetGroup};
use crate::manifest::Manifest;
use crate::payee::Pd;
use crate::proof::{
    ChainSource, EpochSink, NodeProver, NodeVerifier, ProveError, VerifyError, verify_node,
};
use crate::zone::Zone;

/// Most threads of one announcement-stamp search (D186).
const STAMP_THREADS: usize = 8;

/// Messages up to this size are always queued (06 §6.8).
const SMALL_MESSAGE: usize = 64 * 1024;
/// Outgoing queue length per peer.
const OUT_QUEUE: usize = 1024;
/// Events queue of the main loop.
const EVENT_QUEUE: usize = 1024;

/// Runtime configuration.
#[derive(Clone, Debug)]
pub struct OverlayConfig {
    /// `network_id` of 06 §6.7 (the same as the main network's).
    pub network_id: [u8; 32],
    /// Overlay listen address (never the full node's address by default, design §9).
    pub listen: Option<SocketAddr>,
    /// Listen address of our overlay onion service (`--overlay-onion-bind`): the local Tor
    /// daemon forwards the service's connections there; they are Tor connections.
    pub onion_listen: Option<SocketAddr>,
    /// Every connection to [`OverlayConfig::onion_listen`] starts with Tor's PROXY header
    /// (`HiddenServiceExportCircuitID haproxy`, D137): limits and bans apply per Tor circuit.
    /// Needs a loopback [`OverlayConfig::onion_listen`].
    pub onion_circuit_ids: bool,
    /// Our onion address (`--overlay-onion-address`), advertised in `Peers` replies over Tor
    /// connections only. Needs [`OverlayConfig::onion_circuit_ids`] ([`spawn`] refuses it
    /// otherwise).
    pub onion_address: Option<AnonAddress>,
    /// Configured peers (`--overlay-peer`), always re-dialled.
    pub peers: Vec<PeerAddr>,
    /// Overlay seeds (the release list, or `--overlay-seed-node`; not used in closed mode):
    /// contacted only to fetch addresses, one at a time per zone (06 §6.10.1, D185). Onion
    /// seeds are used only with [`OverlayConfig::socks5`].
    pub seeds: Vec<PeerAddr>,
    /// Least time between two seed contacts of one zone (06 §6.10.1: one minute).
    pub seed_interval: Duration,
    /// A seed connection is closed at the latest this long after the `Hello` exchange.
    pub seed_timeout: Duration,
    /// The coordinator to follow (`--follow-assignments-from`, closed mode).
    pub coordinator: Option<PeerAddr>,
    /// SOCKS5 proxy of a Tor client: every outbound connection goes through it, and onion
    /// peers can be dialled only with it.
    pub socks5: Option<SocketAddr>,
    /// Connection limits.
    pub limits: ConnLimits,
    /// Learned addresses are dialled only while the participant has fewer connections (in and
    /// out) than this; configured peers and seeds are always dialled. A well-connected
    /// participant then does not turn its inbound peers into outbound ones, which 06 §6.8 keeps
    /// out of `Peers` replies (newcomers could not learn them).
    pub target_peers: usize,
    /// Framing timeouts.
    pub framing: FramingConfig,
    /// Transport timeouts (the ALPN is forced to `krado-agg/1`).
    pub transport: TransportConfig,
    /// Engine tick.
    pub tick: Duration,
    /// Dial attempt interval.
    pub dial_interval: Duration,
    /// Outgoing byte budget per peer.
    pub out_budget_peer: usize,
    /// Outgoing byte budget in total.
    pub out_budget_total: usize,
    /// Interval of chain-proof polling of the local node.
    pub chain_poll: Duration,
    /// Height reported in `Hello`.
    pub best_height: u64,
    /// Ban the address (IPv4 /32, IPv6 /64, proxied host) of a misbehaving peer for 24 h, as 06
    /// §6.8; `false` closes only the connection (several participants behind one address, e.g.
    /// a localhost test).
    pub ban_by_address: bool,
    /// The engine.
    pub engine: EngineConfig,
}

impl Default for OverlayConfig {
    fn default() -> Self {
        Self {
            network_id: [0; 32],
            listen: None,
            onion_listen: None,
            onion_circuit_ids: false,
            onion_address: None,
            peers: Vec::new(),
            seeds: Vec::new(),
            seed_interval: Duration::from_secs(60),
            seed_timeout: Duration::from_secs(30),
            coordinator: None,
            socks5: None,
            limits: ConnLimits::default(),
            target_peers: 8,
            framing: FramingConfig::default(),
            transport: TransportConfig::default(),
            tick: Duration::from_millis(250),
            dial_interval: Duration::from_secs(5),
            out_budget_peer: 64 << 20,
            out_budget_total: 512 << 20,
            chain_poll: Duration::from_secs(5),
            best_height: 0,
            ban_by_address: true,
            engine: EngineConfig::default(),
        }
    }
}

/// The backends a participant needs.
#[derive(Clone)]
pub struct Backends {
    /// Node prover (real: `kd-epoch`; tests: [`crate::proof::MockProver`]).
    pub prover: Arc<dyn NodeProver>,
    /// Node verifier.
    pub verifier: Arc<dyn NodeVerifier>,
    /// The local node's chain proofs.
    pub chain: Arc<dyn ChainSource>,
    /// Where finished epoch proofs go.
    pub sink: Arc<dyn EpochSink>,
}

impl std::fmt::Debug for Backends {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backends").finish_non_exhaustive()
    }
}

#[derive(Debug)]
enum Control {
    AddEpoch(Arc<Manifest>, Pd),
    DropEpoch(u64),
    Status(oneshot::Sender<EngineStatus>),
    Shutdown,
}

/// Handle of a running overlay participant.
#[derive(Debug)]
pub struct OverlayHandle {
    tx: mpsc::Sender<Control>,
    local_addr: Option<SocketAddr>,
    onion_addr: Option<SocketAddr>,
    task: JoinHandle<()>,
}

impl OverlayHandle {
    /// The bound listen address.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// The bound listen address of the onion service.
    pub fn onion_addr(&self) -> Option<SocketAddr> {
        self.onion_addr
    }

    /// Starts an epoch (its manifest is available) under `pd`.
    pub async fn add_epoch(&self, manifest: Arc<Manifest>, pd: Pd) {
        let _ = self.tx.send(Control::AddEpoch(manifest, pd)).await;
    }

    /// Drops an epoch.
    pub async fn drop_epoch(&self, epoch: u64) {
        let _ = self.tx.send(Control::DropEpoch(epoch)).await;
    }

    /// The engine's status.
    pub async fn status(&self) -> Option<EngineStatus> {
        let (tx, rx) = oneshot::channel();
        self.tx.send(Control::Status(tx)).await.ok()?;
        rx.await.ok()
    }

    /// Stops the participant and waits for it.
    pub async fn shutdown(self) {
        let _ = self.tx.send(Control::Shutdown).await;
        let _ = self.task.await;
    }
}

struct OutFrame {
    payload: Vec<u8>,
    upload: bool,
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
        msg: OverlayMessage,
    },
    Invalid {
        peer: PeerId,
    },
    Closed {
        peer: PeerId,
    },
    UploadDone {
        peer: PeerId,
    },
    JobDone {
        job: u64,
        result: Result<JobOutput, ProveError>,
    },
    Verified {
        ticket: u64,
        result: Result<(), VerifyError>,
    },
}

struct PeerConn {
    out: mpsc::Sender<OutFrame>,
    queued: Arc<AtomicUsize>,
    abort: AbortHandle,
    ip: Option<IpAddr>,
    inbound: bool,
    ban_key: Option<BanKey>,
    dial_addr: Option<PeerAddr>,
    ready: bool,
    /// Runs over Tor (dialled through the proxy, or inbound through our onion service).
    tor: bool,
    /// Inbound through our onion service: `Some(circuit)` (`None` without circuit ids).
    onion_inbound: Option<Option<kd_p2p::CircuitId>>,
    /// Its network zone (D185).
    zone: Zone,
    /// A seed contact: `GetPeers`, the reply to the engine, close (D185); never an engine peer.
    seed: bool,
    /// When a seed connection is closed at the latest.
    seed_deadline: Option<Instant>,
}

struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn peer_addr_of(a: SocketAddr) -> PeerAddr {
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

/// A `PeerAddr` for a socket address (configuration helper).
pub fn peer_addr(a: SocketAddr) -> PeerAddr {
    peer_addr_of(a)
}

fn ban_key_of(addr: &PeerAddr) -> BanKey {
    match addr {
        PeerAddr::Ipv4 { ip, .. } => BanKey::of_ip(IpAddr::V4(*ip)),
        PeerAddr::Ipv6 { ip, .. } => BanKey::of_ip(IpAddr::V6(*ip)),
        PeerAddr::Anon(a) => BanKey::Host(a.host().to_owned()),
    }
}

async fn dial(
    transport: &Transport,
    socks5: Option<SocketAddr>,
    addr: &PeerAddr,
) -> Result<PeerStream, TransportError> {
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
                .connect_via_socks5(proxy, (host.as_str(), *port))
                .await
        }
        (PeerAddr::Ipv6 { ip, port }, Some(proxy)) => {
            let host = ip.to_string();
            transport
                .connect_via_socks5(proxy, (host.as_str(), *port))
                .await
        }
        (PeerAddr::Anon(a), Some(proxy)) if a.host().ends_with(".onion") => {
            transport
                .connect_via_socks5(proxy, (a.host(), a.port().unwrap_or(18_081)))
                .await
        }
        (PeerAddr::Anon(_), _) => Err(TransportError::InvalidTarget(
            "anonymity-network address without a proxy",
        )),
    }
}

/// One connection: `Hello`, then a reader loop here and a writer task.
async fn peer_task(
    peer: PeerId,
    stream: PeerStream,
    hello: Hello,
    framing: FramingConfig,
    mut out_rx: mpsc::Receiver<OutFrame>,
    queued: Arc<AtomicUsize>,
    events: mpsc::Sender<NetEvent>,
) {
    let kind = ConnKind::of_remote(stream.remote());
    let mut framed = Framed::new(stream, framing);
    let options = HandshakeOptions {
        min_protocol_version: OVERLAY_MIN_PROTOCOL_VERSION,
        ..HandshakeOptions::default()
    };
    let outcome = handshake(&mut framed, &hello, kind, &options).await;
    let peer_hello = match outcome {
        Ok(o) if o.peer.services.contains(Services::AGGREGATOR) => o.peer,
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
    let ev = events.clone();
    let writer_task = tokio::spawn(async move {
        while let Some(f) = out_rx.recv().await {
            let len = f.payload.len();
            let r = writer.write_frame(&f.payload).await;
            queued.fetch_sub(len, Ordering::Relaxed);
            if f.upload {
                let _ = ev.send(NetEvent::UploadDone { peer }).await;
            }
            if r.is_err() {
                break;
            }
        }
        out_rx.close();
        while let Ok(f) = out_rx.try_recv() {
            queued.fetch_sub(f.payload.len(), Ordering::Relaxed);
            if f.upload {
                let _ = ev.send(NetEvent::UploadDone { peer }).await;
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), writer.shutdown()).await;
    });
    let _guard = AbortOnDrop(writer_task.abort_handle());
    loop {
        match reader.read_frame_with(&OverlaySizePolicy).await {
            Ok(payload) => match OverlayMessage::decode(&payload) {
                Ok(msg) => {
                    if events.send(NetEvent::Message { peer, msg }).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    tracing::debug!(peer, "invalid overlay message: {e}");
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
    cfg: OverlayConfig,
    backends: Backends,
    engine: Engine,
    transport: Transport,
    hello: Hello,
    peers: HashMap<PeerId, PeerConn>,
    pending_dials: HashSet<PeerAddr>,
    /// Pending dials that are seed contacts.
    seed_dials: HashSet<PeerAddr>,
    /// No seed of a zone is contacted before then.
    next_seed: [Instant; 2],
    retry: HashMap<PeerAddr, (Instant, u32)>,
    next_peer: PeerId,
    inbound: InboundCounter,
    banned: HashMap<BanKey, Instant>,
    ev_tx: mpsc::Sender<NetEvent>,
    start: Instant,
    verify_sem: Arc<Semaphore>,
    last_chain_poll: Instant,
    own_addr: Option<PeerAddr>,
}

impl Runtime {
    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn is_banned(&mut self, key: &BanKey) -> bool {
        let now = Instant::now();
        self.banned.retain(|_, until| *until > now);
        self.banned.contains_key(key)
    }

    fn register(
        &mut self,
        stream: PeerStream,
        ip: Option<IpAddr>,
        inbound: bool,
        ban_key: Option<BanKey>,
        dial_addr: Option<PeerAddr>,
        seed: bool,
    ) {
        let peer = self.next_peer;
        self.next_peer += 1;
        let tor = ConnKind::of_remote(stream.remote()) == ConnKind::Tor;
        let onion_inbound = match stream.remote() {
            Remote::Onion { circuit } => Some(*circuit),
            _ => None,
        };
        // D185: the zone follows the other end's address — an onion service (dialled through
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
                abort: task.abort_handle(),
                ip,
                inbound,
                ban_key,
                dial_addr,
                ready: false,
                tor,
                onion_inbound,
                zone,
                seed,
                seed_deadline: None,
            },
        );
    }

    fn close(&mut self, peer: PeerId, ban: bool) {
        let Some(c) = self.peers.remove(&peer) else {
            return;
        };
        c.abort.abort();
        if c.inbound
            && let Some(ip) = c.ip
        {
            self.inbound.release(ip);
        }
        if ban
            && self.cfg.ban_by_address
            && let Some(k) = c.ban_key
        {
            let ms = match k {
                BanKey::Circuit(_) => CIRCUIT_BAN_MS,
                _ => BAN_MS,
            };
            let until = Instant::now() + Duration::from_millis(ms);
            self.banned.insert(k, until);
        }
        if c.ready && !c.seed {
            let now = self.now();
            self.engine.peer_disconnected(peer, now);
        }
    }

    fn enqueue(&mut self, peer: PeerId, payload: Vec<u8>, upload: bool) -> bool {
        let total: usize = self
            .peers
            .values()
            .map(|c| c.queued.load(Ordering::Relaxed))
            .sum();
        let Some(c) = self.peers.get(&peer) else {
            return false;
        };
        if !c.ready {
            return false;
        }
        let len = payload.len();
        let mine = c.queued.load(Ordering::Relaxed);
        if len > SMALL_MESSAGE
            && (mine + len > self.cfg.out_budget_peer || total + len > self.cfg.out_budget_total)
        {
            return false;
        }
        c.queued.fetch_add(len, Ordering::Relaxed);
        if c.out.try_send(OutFrame { payload, upload }).is_err() {
            c.queued.fetch_sub(len, Ordering::Relaxed);
            return false;
        }
        true
    }

    fn apply_actions(&mut self) {
        loop {
            let actions = self.engine.drain_actions();
            if actions.is_empty() {
                return;
            }
            for a in actions {
                self.apply(a);
            }
        }
    }

    fn apply(&mut self, a: Action) {
        match a {
            Action::Send { peer, msg } => {
                if !self.enqueue(peer, msg.encode(), false) {
                    tracing::debug!(peer, "dropping {:?}", msg.message_type());
                }
            }
            Action::Upload { peer, proof } => {
                let payload = OverlayMessage::Node((*proof).clone()).encode();
                if !self.enqueue(peer, payload, true) {
                    let now = self.now();
                    self.engine.on_upload_done(peer, now);
                }
            }
            Action::Disconnect { peer, ban } => self.close(peer, ban),
            Action::Prove {
                job,
                manifest,
                spec,
                stamp_work_per_unit,
            } => {
                let prover = Arc::clone(&self.backends.prover);
                let chain = Arc::clone(&self.backends.chain);
                let tx = self.ev_tx.clone();
                let threads = std::thread::available_parallelism()
                    .map_or(1, std::num::NonZeroUsize::get)
                    .min(STAMP_THREADS);
                tokio::task::spawn_blocking(move || {
                    let result = execute_job(
                        &*prover,
                        &*chain,
                        &manifest,
                        &spec,
                        stamp_work_per_unit,
                        threads,
                    );
                    let _ = tx.blocking_send(NetEvent::JobDone { job, result });
                });
            }
            Action::Verify {
                ticket,
                manifest,
                proof,
            } => {
                let verifier = Arc::clone(&self.backends.verifier);
                let sem = Arc::clone(&self.verify_sem);
                let tx = self.ev_tx.clone();
                tokio::spawn(async move {
                    let Ok(_permit) = sem.acquire_owned().await else {
                        return;
                    };
                    let result = tokio::task::spawn_blocking(move || {
                        verify_node(&*verifier, &manifest, &proof)
                    })
                    .await
                    .unwrap_or(Err(VerifyError::Unavailable("verifier task failed")));
                    let _ = tx.send(NetEvent::Verified { ticket, result }).await;
                });
            }
            Action::Submit { proof } => {
                let sink = Arc::clone(&self.backends.sink);
                tokio::task::spawn_blocking(move || {
                    if let Err(e) = sink.submit(&proof) {
                        tracing::warn!(epoch = proof.epoch, "submit_epoch_proof failed: {e}");
                    }
                });
            }
        }
    }

    fn on_event(&mut self, ev: NetEvent) {
        let now = self.now();
        match ev {
            NetEvent::Inbound(stream) => {
                if let Remote::Onion { circuit } = *stream.remote() {
                    self.onion_inbound(*stream, circuit);
                    return;
                }
                let Remote::Direct(addr) = stream.remote().clone() else {
                    return;
                };
                let ip = addr.ip().to_canonical();
                let key = BanKey::of_ip(ip);
                if self.is_banned(&key) || !self.inbound.admit(ip, &self.cfg.limits) {
                    return;
                }
                self.register(*stream, Some(ip), true, Some(key), None, false);
            }
            NetEvent::Dialed { addr, stream } => {
                self.pending_dials.remove(&addr);
                let seed = self.seed_dials.remove(&addr);
                self.retry.remove(&addr);
                let key = ban_key_of(&addr);
                let outbound = self
                    .peers
                    .values()
                    .filter(|c| c.dial_addr.is_some())
                    .count();
                if self.is_banned(&key) || outbound >= self.cfg.limits.max_outbound {
                    return;
                }
                let ip = match &addr {
                    PeerAddr::Ipv4 { ip, .. } => Some(IpAddr::V4(*ip)),
                    PeerAddr::Ipv6 { ip, .. } => Some(IpAddr::V6(*ip)),
                    PeerAddr::Anon(_) => None,
                };
                self.register(*stream, ip, false, Some(key), Some(addr), seed);
            }
            NetEvent::DialFailed { addr } => {
                self.pending_dials.remove(&addr);
                if self.seed_dials.remove(&addr) {
                    // Seeds are paced per zone (`contact_seed`), never in the book.
                    return;
                }
                let fails = self.retry.get(&addr).map_or(0, |r| r.1) + 1;
                let backoff =
                    Duration::from_secs(5u64 << fails.min(6)).min(Duration::from_secs(300));
                self.retry
                    .insert(addr.clone(), (Instant::now() + backoff, fails));
                self.engine.dial_failed(&addr);
            }
            NetEvent::Ready { peer, hello } => {
                let Some(c) = self.peers.get_mut(&peer) else {
                    return;
                };
                c.ready = true;
                if c.seed {
                    // A seed: ask for addresses only (D185); the engine never sees it.
                    c.seed_deadline = Some(Instant::now() + self.cfg.seed_timeout);
                    if !self.enqueue(peer, OverlayMessage::GetPeers.encode(), false) {
                        self.close(peer, false);
                    }
                    return;
                }
                let coordinator = c.dial_addr.is_some() && c.dial_addr == self.cfg.coordinator;
                let info = PeerInfo {
                    outbound: c.dial_addr.is_some(),
                    coordinator,
                    addr: c.dial_addr.clone(),
                    group: c.ip.map(NetGroup::of),
                    tor: c.tor,
                    zone: c.zone,
                };
                tracing::debug!(peer, services = ?hello.services, "overlay peer ready");
                self.engine.peer_connected(peer, info, now);
            }
            NetEvent::Message { peer, msg } => {
                let Some(c) = self.peers.get(&peer) else {
                    return;
                };
                if c.seed {
                    self.on_seed_message(peer, msg);
                } else if c.ready {
                    self.engine.on_message(peer, msg, now);
                }
            }
            NetEvent::Invalid { peer } => {
                if self.peers.get(&peer).is_some_and(|c| c.seed) {
                    self.close(peer, false);
                } else {
                    self.engine.on_invalid_frame(peer, now);
                }
            }
            NetEvent::Closed { peer } => self.close(peer, false),
            NetEvent::UploadDone { peer } => self.engine.on_upload_done(peer, now),
            NetEvent::JobDone { job, result } => self.engine.on_job_done(job, result, now),
            NetEvent::Verified { ticket, result } => {
                self.engine.on_verified(ticket, result, now);
            }
        }
    }

    /// An inbound connection through our onion service (06 §6.8, D137): counted apart from
    /// the direct ones, at most `per_circuit` per Tor circuit, a banned circuit refused; without
    /// circuit ids it has no address to ban (only the connection is closed).
    fn onion_inbound(&mut self, stream: PeerStream, circuit: Option<kd_p2p::CircuitId>) {
        let onion = self
            .peers
            .values()
            .filter(|c| c.onion_inbound.is_some())
            .count();
        if onion >= self.cfg.limits.max_onion_inbound {
            return;
        }
        let ban_key = circuit.map(BanKey::Circuit);
        if let Some(c) = circuit {
            let key = BanKey::Circuit(c);
            if self.is_banned(&key) {
                return;
            }
            let on_circuit = self
                .peers
                .values()
                .filter(|p| p.onion_inbound == Some(Some(c)))
                .count();
            if on_circuit >= self.cfg.limits.per_circuit {
                return;
            }
        }
        self.register(stream, None, true, ban_key, None, false);
    }

    /// A message of a seed connection: its `Peers` reply is learned under the zone's rules and
    /// the connection closed; everything else is ignored (D185).
    fn on_seed_message(&mut self, peer: PeerId, msg: OverlayMessage) {
        let OverlayMessage::Peers(addrs) = msg else {
            return;
        };
        if let Some(c) = self.peers.get(&peer)
            && addrs.len() <= crate::addrbook::MAX_PEERS_REPLY
        {
            let (zone, group) = (c.zone, c.ip.map(NetGroup::of));
            // A seed never enters the book (it lists its own address first, by convention).
            let addrs: Vec<PeerAddr> = addrs
                .into_iter()
                .filter(|a| !self.cfg.seeds.contains(a) && Some(a) != c.dial_addr.as_ref())
                .collect();
            self.engine.learn_addresses(zone, &addrs, group);
            tracing::debug!(
                peer,
                zone = zone.name(),
                n = addrs.len(),
                "overlay seed answered"
            );
        }
        self.close(peer, false);
    }

    /// Closes seed connections past their deadline.
    fn expire_seeds(&mut self) {
        let now = Instant::now();
        let expired: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, c)| c.seed_deadline.is_some_and(|d| d <= now))
            .map(|(id, _)| *id)
            .collect();
        for p in expired {
            self.close(p, false);
        }
    }

    /// Seeds (D185, as the node's D178): a zone with no outbound connection and no verified
    /// learned address contacts one of its seeds, chosen at random, at most once per
    /// [`OverlayConfig::seed_interval`]; none in closed mode, onion seeds only with a proxy.
    fn contact_seeds(&mut self) {
        if self.cfg.engine.closed || self.cfg.seeds.is_empty() {
            return;
        }
        let now = Instant::now();
        for zone in Zone::ALL {
            if self.next_seed[zone.index()] > now
                || (zone == Zone::Tor && self.cfg.socks5.is_none())
            {
                continue;
            }
            let has_outbound = self
                .peers
                .values()
                .any(|c| c.zone == zone && c.dial_addr.is_some() && !c.seed);
            let busy = self.peers.values().any(|c| c.seed && c.zone == zone)
                || self.seed_dials.iter().any(|a| Zone::of_addr(a) == zone);
            if has_outbound || busy || self.engine.zone_has_verified(zone) {
                continue;
            }
            let mut candidates = Vec::new();
            for a in self.cfg.seeds.clone() {
                if Zone::of_addr(&a) == zone
                    && !self.pending_dials.contains(&a)
                    && !self.is_banned(&ban_key_of(&a))
                {
                    candidates.push(a);
                }
            }
            if candidates.is_empty() {
                continue;
            }
            let mut r = [0u8; 8];
            let pick = if getrandom::fill(&mut r).is_ok() {
                u64::from_le_bytes(r)
            } else {
                0
            };
            let i = usize::try_from(pick % candidates.len() as u64).unwrap_or(0);
            let addr = candidates[i].clone();
            self.next_seed[zone.index()] = now + self.cfg.seed_interval;
            tracing::debug!(zone = zone.name(), ?addr, "contacting an overlay seed");
            self.seed_dials.insert(addr.clone());
            self.spawn_dial(addr);
        }
    }

    fn spawn_dial(&mut self, addr: PeerAddr) {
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
                    tracing::debug!(?addr, "overlay dial failed: {e}");
                    NetEvent::DialFailed { addr }
                }
            };
            let _ = tx.send(ev).await;
        });
    }

    fn dial_more(&mut self) {
        let outbound = self
            .peers
            .values()
            .filter(|c| c.dial_addr.is_some())
            .count()
            + self.pending_dials.len();
        if outbound >= self.cfg.limits.max_outbound {
            return;
        }
        let connected: Vec<PeerAddr> = self
            .peers
            .values()
            .filter_map(|c| c.dial_addr.clone())
            .chain(self.pending_dials.iter().cloned())
            .collect();
        let mut candidates: Vec<PeerAddr> = self.cfg.peers.clone();
        candidates.extend(self.cfg.coordinator.clone());
        // Seeds are not dialled as peers: `contact_seeds` (D185).
        let peers = self.peers.values().filter(|c| !c.seed).count();
        if !self.cfg.engine.closed && peers < self.cfg.target_peers {
            candidates.extend(self.engine.dial_candidates(16, &connected));
        }
        let now = Instant::now();
        let mut budget = self.cfg.limits.max_outbound - outbound;
        let mut seen = HashSet::new();
        for addr in candidates {
            if budget == 0 {
                break;
            }
            if !seen.insert(addr.clone())
                || connected.contains(&addr)
                || Some(&addr) == self.own_addr.as_ref()
                || Some(&addr) == self.cfg.engine.advertise_onion.as_ref()
                || self.retry.get(&addr).is_some_and(|r| r.0 > now)
            {
                continue;
            }
            let key = ban_key_of(&addr);
            if self.is_banned(&key) {
                continue;
            }
            budget -= 1;
            self.spawn_dial(addr);
        }
    }

    fn poll_chain(&mut self) {
        if self.last_chain_poll.elapsed() < self.cfg.chain_poll {
            return;
        }
        self.last_chain_poll = Instant::now();
        for e in self.engine.epochs() {
            if self.backends.chain.has_chain(e) {
                self.engine.chain_known(e);
            }
        }
    }
}

/// Starts an overlay participant.
pub async fn spawn(
    cfg: OverlayConfig,
    backends: Backends,
) -> Result<OverlayHandle, TransportError> {
    let mut tcfg = cfg.transport.clone();
    tcfg.alpn = ALPN;
    let transport = Transport::with_config(tcfg)?;
    if cfg.onion_address.is_some() && !cfg.onion_circuit_ids {
        // Owner decision 2026-11-15 (06 §6.10.1, as the node's 06 §6.8 "Onion clients"): a
        // published onion address draws clients from the whole overlay; without circuit ids
        // a misbehaving one could only be closed, never banned.
        return Err(TransportError::InvalidTarget(
            "an own overlay onion address needs onion circuit ids",
        ));
    }
    if cfg.onion_circuit_ids && cfg.onion_listen.is_none_or(|a| !a.ip().is_loopback()) {
        // Anyone who can connect could claim any circuit id (D137).
        return Err(TransportError::InvalidTarget(
            "onion circuit ids need a loopback onion listen address",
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
    let mut cfg = cfg;
    // D138: our onion address goes only into replies over Tor; learned onion addresses are
    // dialled only through the Tor proxy.
    cfg.engine.advertise_onion = cfg.onion_address.clone().map(PeerAddr::Anon);
    cfg.engine.dial_onion = cfg.socks5.is_some();
    // D185 as amended (as Monero's tx-proxy): own work is originated in one zone only, Tor if
    // the participant has a Tor zone (a proxy to reach onion peers, or an onion listener).
    cfg.engine.home_zone = if cfg.socks5.is_some() || cfg.onion_listen.is_some() {
        Zone::Tor
    } else {
        Zone::Clearnet
    };
    if cfg.engine.home_zone == Zone::Tor {
        tracing::info!(
            "overlay: own claims, announcements and proofs go to onion peers only (they wait \
             until one is connected); other participants' work is relayed in both zones"
        );
    }
    if cfg.engine.advertise.is_none()
        && let Some(a) = local_addr
        && !a.ip().is_unspecified()
    {
        // Advertise the bound address in `Peers` replies (discovery inside the overlay).
        cfg.engine.advertise = Some(peer_addr_of(a));
    }
    let own_addr = cfg.engine.advertise.clone();
    let (ev_tx, mut ev_rx) = mpsc::channel(EVENT_QUEUE);
    let (ctl_tx, mut ctl_rx) = mpsc::channel(64);
    let hello = Hello {
        network_id: cfg.network_id,
        protocol_version: OVERLAY_PROTOCOL_VERSION,
        best_height: cfg.best_height,
        services: Services::AGGREGATOR,
        anon_address: None,
    };
    let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let mut rt = Runtime {
        engine: Engine::new(cfg.engine.clone()),
        cfg,
        backends,
        transport,
        hello,
        peers: HashMap::new(),
        pending_dials: HashSet::new(),
        seed_dials: HashSet::new(),
        next_seed: [Instant::now(); 2],
        retry: HashMap::new(),
        next_peer: 1,
        inbound: InboundCounter::default(),
        banned: HashMap::new(),
        ev_tx: ev_tx.clone(),
        start: Instant::now(),
        verify_sem: Arc::new(Semaphore::new(cpus)),
        last_chain_poll: Instant::now(),
        own_addr,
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
                                tracing::debug!("overlay inbound: {e}");
                            }
                            Err(_) => break,
                        }
                    }
                })
            })
            .collect();
        let mut tick = tokio::time::interval(rt.cfg.tick);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut dialer = tokio::time::interval(rt.cfg.dial_interval);
        dialer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                c = ctl_rx.recv() => match c {
                    None | Some(Control::Shutdown) => break,
                    Some(Control::AddEpoch(m, pd)) => {
                        let now = rt.now();
                        rt.engine.add_epoch(m, pd, now);
                    }
                    Some(Control::DropEpoch(e)) => rt.engine.drop_epoch(e),
                    Some(Control::Status(tx)) => {
                        let _ = tx.send(rt.engine.status());
                    }
                },
                Some(ev) = ev_rx.recv() => rt.on_event(ev),
                _ = tick.tick() => {
                    let now = rt.now();
                    rt.poll_chain();
                    rt.engine.tick(now);
                }
                _ = dialer.tick() => {
                    rt.expire_seeds();
                    rt.dial_more();
                    rt.contact_seeds();
                }
            }
            rt.apply_actions();
        }
        for a in accepts {
            a.abort();
        }
        let ids: Vec<PeerId> = rt.peers.keys().copied().collect();
        for p in ids {
            rt.close(p, false);
        }
    });
    Ok(OverlayHandle {
        tx: ctl_tx,
        local_addr,
        onion_addr,
        task,
    })
}
