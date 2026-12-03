//! The participant engine: a pure, deterministic state machine that holds one participant's
//! view of the overlay (claims, inventory, store, peers) and decides what to prove, claim,
//! fetch, serve and announce. It performs no I/O: the caller feeds it events with the current
//! time (milliseconds of a monotonic clock) and executes the [`Action`]s it returns. The tokio
//! runtime ([`crate::runtime`]) and the in-memory simulator ([`crate::sim`]) both drive it.
//!
//! Scheduling (design §4.3–4.4, §6.3, 06 §6.10):
//!
//! - A free worker takes, in order: the chain step, upper inner nodes, inner nodes inside its
//!   own tasks, the next checkpoint subtree of its own tasks (checkpoints are only a private
//!   work granularity: proofs below the task level are never published, D83). New tasks are
//!   claimed only when workers would otherwise be idle, at most `max_tasks` at once, in the
//!   order: an open task (per-participant random order), the task claimed for the longest time
//!   once that exceeds `steal_refs` reference task times (it is proven in full as a duplicate), a
//!   task whose announced proof could not be fetched.
//! - Every claim waits `claim_settle` before work starts; a concurrent claim with a smaller
//!   `claim_id` wins (the other side yields and releases).
//! - Task claims are leases sized to the task (`lease_refs` reference task times, the reference
//!   time being the task's units times `ref_unit_ms`), renewed once; there is no proof evidence.
//!   With positional payees the payee count is structurally ≤ 64 + 63 + 1 and needs no
//!   projection.
//! - An upper position is claimed at once by the participant that proved the child with the
//!   smaller `proof_id`, by everybody else `asm_grace` after both children became available. The
//!   root's prover claims the chain step at once.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::Arc;

use kd_p2p::message::PeerAddr;
use sha3::{Digest, Sha3_256};

use crate::addrbook::{AddrBook, MAX_PEERS_REPLY};
use crate::claims::{ClaimKind, ClaimLimits, ClaimOutcome, ClaimTable, Origin, PeerId};
use crate::codec::{
    AssignEntry, ClaimEntry, ClaimId, ClaimSecret, HaveEntry, HaveFlag, MAX_ASSIGN_FREE, MAX_HAVES,
    OverlayMessage, StatusEntry, claim_id_of,
};
use crate::consts::{
    ASM_LEASE_S, EPOCH_WINDOW, MAX_CLAIMANT_MISSES, MAX_FAILED_ALTS, MAX_HELD_PER_PEER, MAX_HINTS,
    MAX_HOPS,
};
use crate::limits::{BanScore, NetGroup, TokenBucket, ban};
use crate::manifest::{Manifest, ManifestId};
use crate::payee::{Payees, Pd, payee_positions, position_units};
use crate::position::Pos;
use crate::proof::{
    ChainProof, ChainSource, NodeProof, NodeProver, ProofId, ProveError, VerifyError, prove_subtree,
};
use crate::stamp::{self, STAMP_WORK_PER_UNIT, StampInput};
use crate::store::ProofStore;
use crate::zone::Zone;

const NO_CLAIM: ClaimId = [0; 16];

/// Role of a participant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Open overlay participant (default).
    Open,
    /// Closed-group coordinator: assigns tasks to helpers on request and assembles the top.
    /// It never holds funds (D76: every helper proves under its own `pd`).
    Coordinator,
    /// Closed-group helper: proves only what the coordinator assigns.
    Follower,
}

/// Engine tunables (defaults are the reference values of 06 §6.10).
#[derive(Clone, Debug)]
pub struct EngineConfig {
    /// Seed of the deterministic randomness (claim ids, task order, nonces). Take it from the OS.
    pub seed: [u8; 32],
    /// Parallel proving jobs.
    pub workers: usize,
    /// Own unfinished tasks at once (claim sizing).
    pub max_tasks: usize,
    /// Reference proving time per work unit (ms; an 8-thread job, design §4.2): a task's
    /// reference time `t_ref` is its units times this.
    pub ref_unit_ms: u64,
    /// Task claims are leases of `lease_refs · t_ref` (declared and granted).
    pub lease_refs: u64,
    /// Wait between making a claim and starting work (ms).
    pub claim_settle_ms: u64,
    /// An idle participant duplicates a task claimed for at least `steal_refs · t_ref`.
    pub steal_refs: u64,
    /// `ASM_GRACE` (ms).
    pub asm_grace_ms: u64,
    /// Claim-table limits.
    pub claim_limits: ClaimLimits,
    /// Fetch timeout (ms).
    pub fetch_timeout_ms: u64,
    /// Proofs in flight.
    pub max_fetches: usize,
    /// Concurrent uploads in total (at most one per peer).
    pub max_uploads: usize,
    /// Concurrent fetches made only to serve a `HINT` to a requester.
    pub max_proxy_fetches: usize,
    /// Byte quota for others' proofs.
    pub store_cap_bytes: usize,
    /// Role.
    pub mode: Mode,
    /// Interval of assignment requests of a follower (ms).
    pub assign_poll_ms: u64,
    /// Closed group: no address exchange.
    pub closed: bool,
    /// Own reachable clearnet overlay address, included in `Peers` replies over clearnet
    /// connections only.
    pub advertise: Option<PeerAddr>,
    /// Own onion overlay address (`--overlay-onion-address`), included in `Peers` replies
    /// over Tor connections only, so that it is never linked to a clearnet identity (06 §6.10.1,
    /// D42, D138).
    pub advertise_onion: Option<PeerAddr>,
    /// Learned onion addresses can be dialled (a Tor proxy is configured); without one they are
    /// kept but never offered as dial candidates.
    pub dial_onion: bool,
    /// Accept loopback/private addresses in the book (devnet).
    pub allow_local_addrs: bool,
    /// Expected hashes per credited unit of an announcement stamp: the protocol constant
    /// [`STAMP_WORK_PER_UNIT`] (06 §6.10.3, D186); every participant of an overlay must use the
    /// same value, and only tests lower it.
    pub stamp_work_per_unit: u64,
    /// The zone in which this participant originates its own work (06 §6.10.1, D185 as
    /// amended): its own claims, releases and announcements are sent, and its own proofs
    /// served, only to peers of this zone; other participants' work is relayed in both zones.
    /// The runtime sets [`Zone::Tor`] if the participant has a Tor zone (a Tor proxy or an
    /// onion listener), else [`Zone::Clearnet`].
    pub home_zone: Zone,
    /// `Ping` interval (ms).
    pub ping_interval_ms: u64,
    /// Retry delay after a failed job (ms).
    pub retry_ms: u64,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            seed: [0; 32],
            workers: 1,
            max_tasks: 2,
            ref_unit_ms: 1_300,
            lease_refs: 4,
            claim_settle_ms: 2_000,
            steal_refs: 1,
            asm_grace_ms: crate::consts::ASM_GRACE_S * 1000,
            claim_limits: ClaimLimits::default(),
            fetch_timeout_ms: 60_000,
            max_fetches: 4,
            max_uploads: 4,
            max_proxy_fetches: 8,
            store_cap_bytes: 4 << 30,
            mode: Mode::Open,
            assign_poll_ms: 5_000,
            closed: false,
            advertise: None,
            advertise_onion: None,
            dial_onion: false,
            allow_local_addrs: false,
            stamp_work_per_unit: STAMP_WORK_PER_UNIT,
            home_zone: Zone::Clearnet,
            ping_interval_ms: 60_000,
            retry_ms: 10_000,
        }
    }
}

/// What the runtime knows about a new connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    /// We dialled it.
    pub outbound: bool,
    /// It is the configured coordinator (`--follow-assignments-from`).
    pub coordinator: bool,
    /// Its dialable address (outbound connections).
    pub addr: Option<PeerAddr>,
    /// Its network group (direct connections).
    pub group: Option<NetGroup>,
    /// The connection runs over Tor (through the proxy, or inbound through our onion
    /// service): our clearnet address is never advertised on it.
    pub tor: bool,
    /// Its network zone (06 §6.10.1, D185): [`Zone::Tor`] to or from an onion service, else
    /// [`Zone::Clearnet`] (also an IP address reached through a Tor exit). Addresses are
    /// learned from and served to a connection only within its zone.
    pub zone: Zone,
}

/// A proving job.
#[derive(Clone, Debug)]
pub enum JobSpec {
    /// The whole subtree of `(level, index)` (a checkpoint, or a leaf task).
    Subtree {
        /// Level.
        level: u8,
        /// Index.
        index: u32,
        /// Payout destination.
        pd: Pd,
    },
    /// One inner node from its children.
    Inner {
        /// Level.
        level: u8,
        /// Index.
        index: u32,
        /// Payout destination.
        pd: Pd,
        /// Left child.
        left: Arc<NodeProof>,
        /// Right child (`None`: padded).
        right: Option<Arc<NodeProof>>,
    },
    /// The chain step over the root (under the root's `pd`, D145).
    Chain {
        /// Root of `T_E`.
        root: Arc<NodeProof>,
    },
}

/// Result of a job.
#[derive(Clone, Debug)]
pub enum JobOutput {
    /// A node proof, with its announcement stamp if its position is announced (D186).
    Node(NodeProof, Option<u64>),
    /// A chain proof.
    Chain(ChainProof),
}

/// What the caller must do.
#[derive(Clone, Debug)]
pub enum Action {
    /// Send a message.
    Send {
        /// Peer.
        peer: PeerId,
        /// Message.
        msg: OverlayMessage,
    },
    /// Send an `AggNode` and report [`Engine::on_upload_done`] when it is written.
    Upload {
        /// Peer.
        peer: PeerId,
        /// The proof.
        proof: Arc<NodeProof>,
    },
    /// Close a connection (and ban its address if `ban`).
    Disconnect {
        /// Peer.
        peer: PeerId,
        /// Ban for 24 h.
        ban: bool,
    },
    /// Run a proving job ([`execute_job`]) and report [`Engine::on_job_done`].
    Prove {
        /// Job id.
        job: u64,
        /// The epoch's manifest.
        manifest: Arc<Manifest>,
        /// What to prove.
        spec: JobSpec,
        /// Hashes per credited unit of the stamp of an announced proof
        /// ([`EngineConfig::stamp_work_per_unit`]).
        stamp_work_per_unit: u64,
    },
    /// Verify a received proof and report [`Engine::on_verified`].
    Verify {
        /// Ticket.
        ticket: u64,
        /// The epoch's manifest.
        manifest: Arc<Manifest>,
        /// The proof.
        proof: Arc<NodeProof>,
    },
    /// Submit a finished epoch proof to the local node.
    Submit {
        /// The chain proof with its payee list.
        proof: ChainProof,
    },
}

/// Work credited to this participant (for status and tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Credit {
    /// Epoch.
    pub epoch: u64,
    /// Position (for a subtree job: its root; the job proved every node below it).
    pub pos: Pos,
    /// Whether the whole subtree below `pos` was proven (else only `pos`).
    pub subtree: bool,
    /// Units.
    pub units: u64,
}

/// Per-epoch status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochStatus {
    /// Epoch.
    pub epoch: u64,
    /// Manifest id.
    pub manifest_id: ManifestId,
    /// Tasks `S`.
    pub tasks: u32,
    /// Tasks with a known proof.
    pub tasks_announced: u32,
    /// Own tasks (claimed, finished or not).
    pub own_tasks: usize,
    /// Others' live claims.
    pub live_claims: usize,
    /// Payee positions of the epoch (`S + T(S) ≤ 127`; no chain position, D145).
    pub payee_positions: usize,
    /// Root known.
    pub root_known: bool,
    /// Chain step done (by us or reported by the node).
    pub chain_done: bool,
}

/// Event counters (diagnostics and tests).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Own task claims made.
    pub claims: u64,
    /// Own claims given up to a concurrent smaller claim.
    pub yields: u64,
    /// Tasks taken over from stale claims.
    pub steals: u64,
    /// Tasks taken because their announced proof was unavailable.
    pub unavailable: u64,
    /// Own tasks abandoned because someone else finished them.
    pub abandoned: u64,
    /// Proofs given up after every fetch round.
    pub gave_up: u64,
    /// Upper positions claimed after the grace period (not as default assembler).
    pub late_assembly: u64,
    /// Ban points given to peers (all reasons).
    pub penalties: u64,
    /// `AggGetNode` requests sent.
    pub fetches: u64,
    /// Fetches that timed out.
    pub fetch_timeouts: u64,
}

/// Engine status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineStatus {
    /// Epochs.
    pub epochs: Vec<EpochStatus>,
    /// Connected peers.
    pub peers: usize,
    /// Running jobs.
    pub running_jobs: usize,
    /// Stored proofs.
    pub stored: usize,
    /// Own credited work.
    pub credits: Vec<Credit>,
    /// Epochs submitted.
    pub submitted: Vec<u64>,
    /// Event counters.
    pub counters: Counters,
    /// Learned overlay addresses.
    pub book: usize,
    /// Ban points given, by reason.
    pub penalty_reasons: Vec<(&'static str, u64)>,
}

// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Rng {
    seed: [u8; 32],
    counter: u64,
}

impl Rng {
    fn next(&mut self) -> [u8; 32] {
        self.counter += 1;
        let mut h = Sha3_256::new();
        Digest::update(&mut h, b"krado/agg/rng");
        Digest::update(&mut h, self.seed);
        Digest::update(&mut h, self.counter.to_le_bytes());
        h.finalize().into()
    }

    /// A new claim: its secret (known only to us until we release the claim) and its id
    /// `claim_id_of(secret)`, never the "no claim" id (D144).
    fn claim(&mut self) -> (ClaimId, ClaimSecret) {
        loop {
            let r = self.next();
            let mut secret = [0u8; 16];
            secret.copy_from_slice(&r[..16]);
            let id = claim_id_of(&secret);
            if id != NO_CLAIM {
                return (id, secret);
            }
        }
    }

    fn u64(&mut self) -> u64 {
        let r = self.next();
        let mut b = [0u8; 8];
        b.copy_from_slice(&r[..8]);
        u64::from_le_bytes(b)
    }
}

#[derive(Clone, Debug)]
struct PeerState {
    info: PeerInfo,
    ban: BanScore,
    banned: bool,
    claim_bucket: TokenBucket,
    have_bucket: TokenBucket,
    getnode_bucket: TokenBucket,
    sent_getpeers: bool,
    got_peers: bool,
    answered_getpeers: bool,
    uploading: bool,
    upload_queue: VecDeque<ProofId>,
    last_ping_ms: u64,
    /// Epochs (with manifest ids) the peer reported in its last `AggStatus`.
    epochs: BTreeSet<(u64, ManifestId)>,
    /// Our last `AggGetNode` to the peer (request pacing).
    last_getnode_ms: Option<u64>,
    /// The first address of its `Peers` reply (its own advertised address, by convention).
    advertised: Option<PeerAddr>,
}

/// Most queued uploads per peer.
const MAX_UPLOAD_QUEUE: usize = 8;

/// Proof ids remembered per epoch as relayed (06 §6.10.5, D186): an id is flooded at most once
/// per epoch, so that re-flooding a stamped fake requires pushing it out with this many fresh
/// stamps.
pub const MAX_RELAYED_IDS: usize = 8192;

#[derive(Clone, Debug)]
struct Alt {
    proof_id: ProofId,
    rel: u8,
    payees: Payees,
    holders: BTreeSet<PeerId>,
    hinters: BTreeSet<PeerId>,
    local: bool,
    own: bool,
    seen_ms: u64,
    claim_id: ClaimId,
    failed: bool,
    /// A fetch of it failed at least once (timeout, `AggNotFound`): tried after the others.
    missed: bool,
    /// Its announcement stamp (D186), carried unchanged in every announcement of it; `None`
    /// only for a verified proof whose announcement was forgotten meanwhile (not announced).
    stamp: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CpState {
    Todo,
    Running,
    Done(ProofId),
}

#[derive(Clone, Debug)]
struct Cp {
    pos: Pos,
    state: CpState,
    retry_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Running,
    Done(ProofId),
}

#[derive(Clone, Debug)]
struct OwnTask {
    claim_id: ClaimId,
    claimed_ms: u64,
    settle_until: u64,
    committed: bool,
    finished: bool,
    renewed: bool,
    cps: Vec<Cp>,
    inner: BTreeMap<Pos, Slot>,
    inner_retry_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AsmPhase {
    Claimed,
    Committed,
    Running,
    Done,
    Failed,
}

#[derive(Clone, Debug)]
struct Asm {
    phase: AsmPhase,
    claim_id: ClaimId,
    claimed_ms: u64,
    settle_until: u64,
    retry_at: u64,
}

#[derive(Debug)]
struct EpochState {
    m: Arc<Manifest>,
    pd: Pd,
    claims: ClaimTable,
    inv: BTreeMap<Pos, Vec<Alt>>,
    /// Our own claims (also those a coordinator assigned to us) with their secrets, which only
    /// [`Engine::broadcast_release`] reveals (D144).
    own_ids: HashMap<ClaimId, ClaimSecret>,
    tasks: BTreeMap<u32, OwnTask>,
    asm: BTreeMap<Pos, Asm>,
    ready_since: BTreeMap<Pos, u64>,
    order: Vec<u32>,
    announced: HashSet<ProofId>,
    /// Proof ids relayed (or announced) in this epoch: each at most once, also after its
    /// alternative was forgotten, so that a replayed stamp does not flood again (D186).
    relayed: crate::limits::BoundedSet<ProofId>,
    chain_done: bool,
    last_assign_req: Option<u64>,
    /// Positions where we already yielded once to a concurrent claim (we do not yield twice, so
    /// a griefer cannot keep us off a position by answering every claim with a smaller id).
    yielded: BTreeSet<Pos>,
    /// Failures of live claimants' alternatives per position ([`Engine::fetch_missed`]).
    claimant_misses: BTreeMap<Pos, u8>,
}

#[derive(Clone, Debug)]
struct Want {
    epoch: u64,
    pos: Pos,
    proxy: bool,
    tried: BTreeSet<PeerId>,
    /// Completed rounds over every known source.
    rounds: u8,
    /// A `HELD` announcer failed to serve it (timeout or `AggNotFound`).
    held_failed: bool,
    /// Not before (ms).
    retry_at: u64,
}

/// Rounds over every source before a proof is considered unavailable.
const FETCH_ROUNDS: u8 = 3;

#[derive(Clone, Debug)]
struct Fetch {
    want: Want,
    peer: PeerId,
    deadline_ms: u64,
}

#[derive(Clone, Copy, Debug)]
enum JobRef {
    Cp { task: u32, k: usize },
    TaskInner { task: u32, pos: Pos },
    Asm { pos: Pos },
    Chain,
}

#[derive(Clone, Debug)]
struct PendingVerify {
    want: Want,
    from: PeerId,
    proof: Arc<NodeProof>,
}

/// The participant engine.
#[derive(Debug)]
pub struct Engine {
    cfg: EngineConfig,
    rng: Rng,
    epochs: BTreeMap<u64, EpochState>,
    store: ProofStore,
    peers: BTreeMap<PeerId, PeerState>,
    pid_index: HashMap<ProofId, (u64, Pos)>,
    wanted: BTreeMap<ProofId, Want>,
    fetches: HashMap<ProofId, Fetch>,
    jobs: HashMap<u64, (u64, JobRef)>,
    next_ticket: u64,
    verifies: HashMap<u64, PendingVerify>,
    uploads_active: usize,
    pending_serves: HashMap<ProofId, Vec<PeerId>>,
    /// Fetches that timed out: their late replies are not penalised (06 §6.8).
    timed_out: crate::limits::BoundedSet<(PeerId, ProofId)>,
    /// Learned addresses, one book per zone (D185).
    books: [AddrBook; 2],
    credits: Vec<Credit>,
    submitted: Vec<u64>,
    actions: Vec<Action>,
    counters: Counters,
    penalty_reasons: BTreeMap<&'static str, u64>,
}

impl Engine {
    /// A new engine.
    pub fn new(cfg: EngineConfig) -> Self {
        Self {
            rng: Rng {
                seed: cfg.seed,
                counter: 0,
            },
            store: ProofStore::new(cfg.store_cap_bytes, 4),
            books: [
                AddrBook::new(cfg.allow_local_addrs),
                AddrBook::new(cfg.allow_local_addrs),
            ],
            cfg,
            epochs: BTreeMap::new(),
            peers: BTreeMap::new(),
            pid_index: HashMap::new(),
            wanted: BTreeMap::new(),
            fetches: HashMap::new(),
            jobs: HashMap::new(),
            next_ticket: 0,
            verifies: HashMap::new(),
            uploads_active: 0,
            pending_serves: HashMap::new(),
            timed_out: crate::limits::BoundedSet::new(1024),
            credits: Vec::new(),
            submitted: Vec::new(),
            actions: Vec::new(),
            counters: Counters::default(),
            penalty_reasons: BTreeMap::new(),
        }
    }

    /// The configuration.
    pub fn config(&self) -> &EngineConfig {
        &self.cfg
    }

    /// Takes the pending actions.
    pub fn drain_actions(&mut self) -> Vec<Action> {
        std::mem::take(&mut self.actions)
    }

    fn ticket(&mut self) -> u64 {
        self.next_ticket += 1;
        self.next_ticket
    }

    fn send(&mut self, peer: PeerId, msg: OverlayMessage) {
        self.actions.push(Action::Send { peer, msg });
    }

    fn broadcast_except(&mut self, except: Option<PeerId>, msg: &OverlayMessage) {
        let targets: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(id, p)| Some(**id) != except && !p.banned)
            .map(|(id, _)| *id)
            .collect();
        for t in targets {
            self.send(t, msg.clone());
        }
    }

    /// Sends own work (06 §6.10.1, D185 as amended): only to the peers of the home zone, so
    /// that a peer of the other zone never receives this participant's own claims, releases,
    /// announcements or proofs from it.
    fn broadcast_own(&mut self, except: Option<PeerId>, msg: &OverlayMessage) {
        let home = self.cfg.home_zone;
        let targets: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(id, p)| Some(**id) != except && !p.banned && p.info.zone == home)
            .map(|(id, _)| *id)
            .collect();
        for t in targets {
            self.send(t, msg.clone());
        }
    }

    /// `true` if `peer` is in the home zone (it may receive own work).
    fn in_home_zone(&self, peer: PeerId) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|p| p.info.zone == self.cfg.home_zone)
    }

    fn misbehave(&mut self, peer: PeerId, points: u32, reason: &'static str, now: u64) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if p.banned {
            return;
        }
        self.counters.penalties += u64::from(points);
        *self.penalty_reasons.entry(reason).or_insert(0) += u64::from(points);
        tracing::debug!(peer, points, reason, "overlay peer misbehaved");
        if p.ban.add(points, now) {
            p.banned = true;
            self.actions.push(Action::Disconnect { peer, ban: true });
        }
    }

    fn with_epoch<R>(
        &mut self,
        epoch: u64,
        f: impl FnOnce(&mut Self, &mut EpochState) -> R,
    ) -> Option<R> {
        let mut ep = self.epochs.remove(&epoch)?;
        let r = f(self, &mut ep);
        self.epochs.insert(epoch, ep);
        Some(r)
    }

    fn status_entries(&self) -> Vec<StatusEntry> {
        self.epochs
            .values()
            .map(|ep| StatusEntry {
                epoch: ep.m.epoch(),
                manifest_id: *ep.m.id(),
                packing_version: ep.m.packing_version(),
                n_leaves: ep.m.n_leaves(),
            })
            .collect()
    }

    // -----------------------------------------------------------------------------------------
    // Epochs
    // -----------------------------------------------------------------------------------------

    /// Starts working on an epoch (its manifest became available) under payout destination
    /// `pd` (a fresh one per epoch, 07 §7.8). Replaces an epoch of the same number with another
    /// manifest (reorganisation). At most `EPOCH_WINDOW` epochs are kept (the oldest is dropped).
    pub fn add_epoch(&mut self, manifest: Arc<Manifest>, pd: Pd, now: u64) {
        let epoch = manifest.epoch();
        if let Some(ep) = self.epochs.get(&epoch) {
            if ep.m.id() == manifest.id() {
                return;
            }
            self.drop_epoch(epoch);
        }
        while self.epochs.len() >= EPOCH_WINDOW {
            let Some(oldest) = self.epochs.keys().next().copied() else {
                break;
            };
            self.drop_epoch(oldest);
        }
        let mut order: Vec<(ProofId, u32)> = (0..manifest.n_tasks())
            .map(|i| {
                let mut h = Sha3_256::new();
                Digest::update(&mut h, b"krado/agg/task-order");
                Digest::update(&mut h, self.cfg.seed);
                Digest::update(&mut h, manifest.id());
                Digest::update(&mut h, i.to_le_bytes());
                (h.finalize().into(), i)
            })
            .collect();
        order.sort();
        let ep = EpochState {
            pd,
            claims: ClaimTable::new(self.cfg.claim_limits),
            inv: BTreeMap::new(),
            own_ids: HashMap::new(),
            tasks: BTreeMap::new(),
            asm: BTreeMap::new(),
            ready_since: BTreeMap::new(),
            order: order.into_iter().map(|(_, i)| i).collect(),
            announced: HashSet::new(),
            relayed: crate::limits::BoundedSet::new(MAX_RELAYED_IDS),
            chain_done: false,
            last_assign_req: None,
            yielded: BTreeSet::new(),
            claimant_misses: BTreeMap::new(),
            m: manifest,
        };
        self.epochs.insert(epoch, ep);
        let st = OverlayMessage::Status(self.status_entries());
        self.broadcast_except(None, &st);
        self.tick(now);
    }

    /// Stops working on an epoch and drops its proofs (claimed deep enough, or reorganised).
    pub fn drop_epoch(&mut self, epoch: u64) {
        self.epochs.remove(&epoch);
        self.store.drop_epoch(epoch);
        self.pid_index.retain(|_, (e, _)| *e != epoch);
        self.wanted.retain(|_, w| w.epoch != epoch);
        self.fetches.retain(|_, f| f.want.epoch != epoch);
        self.verifies.retain(|_, v| v.want.epoch != epoch);
        self.jobs.retain(|_, (e, _)| *e != epoch);
    }

    /// The node reports that a chain proof of `epoch` exists (pending or in a block): the chain
    /// step is not needed any more.
    pub fn chain_known(&mut self, epoch: u64) {
        if let Some(ep) = self.epochs.get_mut(&epoch) {
            ep.chain_done = true;
        }
    }

    /// Epochs being worked on.
    pub fn epochs(&self) -> Vec<u64> {
        self.epochs.keys().copied().collect()
    }

    // -----------------------------------------------------------------------------------------
    // Peers
    // -----------------------------------------------------------------------------------------

    /// A connection finished its handshake.
    pub fn peer_connected(&mut self, peer: PeerId, info: PeerInfo, now: u64) {
        if let Some(a) = &info.addr {
            self.books[Zone::of_addr(a).index()].succeeded(a);
        }
        let outbound = info.outbound;
        self.peers.insert(
            peer,
            PeerState {
                info,
                ban: BanScore::default(),
                banned: false,
                claim_bucket: TokenBucket::new(256, 8, now),
                have_bucket: TokenBucket::new(512, 16, now),
                getnode_bucket: TokenBucket::new(8, 1, now),
                sent_getpeers: false,
                got_peers: false,
                answered_getpeers: false,
                uploading: false,
                upload_queue: VecDeque::new(),
                last_ping_ms: now,
                epochs: BTreeSet::new(),
                last_getnode_ms: None,
                advertised: None,
            },
        );
        let st = self.status_entries();
        if !st.is_empty() {
            self.send(peer, OverlayMessage::Status(st));
        }
        if !self.cfg.closed {
            if let Some(p) = self.peers.get_mut(&peer) {
                p.sent_getpeers = true;
            }
            self.send(peer, OverlayMessage::GetPeers);
        }
        // What we hold and know is sent once the peer's `AggStatus` shows the epoch
        // (`on_status`).
        if outbound || self.cfg.mode == Mode::Follower {
            self.tick(now);
        }
    }

    /// Sends `peer` what it may have missed for `epoch`: our held
    /// proofs as `HELD` and every live claim we know (own ones and others'), with no further
    /// hops. Used when a peer's `AggStatus` shows an epoch for the first time (on connect, or
    /// when it started the epoch and dropped earlier messages of an epoch it did not know).
    fn sync_peer(&mut self, peer: PeerId, epoch: u64) {
        // Own work only to the home zone (D185 as amended); others' work to every zone.
        let home = self.in_home_zone(peer);
        let mut msgs = Vec::new();
        for ep in self.epochs.values() {
            if epoch != ep.m.epoch() {
                continue;
            }
            let (e, mid) = (ep.m.epoch(), *ep.m.id());
            let mut haves = Vec::new();
            for (pos, alts) in &ep.inv {
                let Some((level, index)) = pos.as_node() else {
                    continue;
                };
                for a in alts.iter().filter(|a| a.local && (home || !a.own)) {
                    let Some(stamp) = a.stamp else {
                        continue;
                    };
                    haves.push(HaveEntry {
                        flag: HaveFlag::Held,
                        hops: 0,
                        level,
                        index,
                        rel: a.rel,
                        proof_id: a.proof_id,
                        claim_id: a.claim_id,
                        payees: a.payees.clone(),
                        stamp,
                    });
                }
            }
            for chunk in haves.chunks(MAX_HAVES) {
                msgs.push(OverlayMessage::Have {
                    epoch: e,
                    manifest_id: mid,
                    entries: chunk.to_vec(),
                });
            }
            let mut claims: Vec<ClaimEntry> = ep
                .tasks
                .iter()
                .filter(|(_, t)| home && !t.finished)
                .map(|(i, t)| ClaimEntry {
                    pos: ep.m.task(*i),
                    claim_id: t.claim_id,
                    lease_s: self.task_lease_s(&ep.m, ep.m.task(*i)),
                })
                .collect();
            claims.extend(
                ep.asm
                    .iter()
                    .filter(|(_, a)| {
                        home && matches!(
                            a.phase,
                            AsmPhase::Claimed | AsmPhase::Committed | AsmPhase::Running
                        )
                    })
                    .map(|(pos, a)| ClaimEntry {
                        pos: *pos,
                        claim_id: a.claim_id,
                        lease_s: u16::try_from(ASM_LEASE_S).unwrap_or(300),
                    }),
            );
            claims.extend(
                ep.claims
                    .iter()
                    .filter(|c| home || !ep.own_ids.contains_key(&c.claim_id))
                    .map(|c| ClaimEntry {
                        pos: c.pos,
                        claim_id: c.claim_id,
                        lease_s: u16::try_from(c.lease_ms / 1000).unwrap_or(u16::MAX),
                    }),
            );
            for chunk in claims.chunks(crate::codec::MAX_CLAIMS) {
                msgs.push(OverlayMessage::Claim {
                    epoch: e,
                    manifest_id: mid,
                    hops: 0,
                    entries: chunk.to_vec(),
                });
            }
        }
        for m in msgs {
            self.send(peer, m);
        }
    }

    /// A connection closed.
    pub fn peer_disconnected(&mut self, peer: PeerId, now: u64) {
        if let Some(p) = self.peers.remove(&peer)
            && p.uploading
        {
            self.uploads_active = self.uploads_active.saturating_sub(1);
        }
        let lost: Vec<ProofId> = self
            .fetches
            .iter()
            .filter(|(_, f)| f.peer == peer)
            .map(|(id, _)| *id)
            .collect();
        for id in lost {
            if let Some(mut f) = self.fetches.remove(&id) {
                f.want.tried.insert(peer);
                self.wanted.insert(id, f.want);
            }
        }
        for waiting in self.pending_serves.values_mut() {
            waiting.retain(|p| *p != peer);
        }
        // Its announcements go with it: alternatives it was the last source of are forgotten
        // unless verified or failed (the per-peer `HELD` bound would otherwise not bound
        // memory across reconnections).
        let mut forgotten = Vec::new();
        for ep in self.epochs.values_mut() {
            for alts in ep.inv.values_mut() {
                alts.retain_mut(|a| {
                    a.holders.remove(&peer);
                    a.hinters.remove(&peer);
                    let keep =
                        a.local || a.failed || !a.holders.is_empty() || !a.hinters.is_empty();
                    if !keep {
                        forgotten.push(a.proof_id);
                    }
                    keep
                });
            }
        }
        for id in forgotten {
            if !self.store.contains(&id) {
                self.pid_index.remove(&id);
            }
        }
        self.pump_uploads();
        self.tick(now);
    }

    /// The connection sent a frame that is not a valid overlay message (or an oversized one).
    pub fn on_invalid_frame(&mut self, peer: PeerId, now: u64) {
        self.misbehave(peer, ban::INVALID, "invalid frame", now);
    }

    /// Learned addresses to dial (excluding `exclude`).
    pub fn dial_candidates(&self, n: usize, exclude: &[PeerAddr]) -> Vec<PeerAddr> {
        let salt = usize::try_from(self.rng.counter % 1024).unwrap_or(0);
        // Never dial a peer we are already connected to (its advertised address).
        let mut exclude = exclude.to_vec();
        exclude.extend(self.peers.values().filter_map(|p| p.advertised.clone()));
        let mut out = self.books[Zone::Clearnet.index()].sample(n, salt, &exclude);
        if self.cfg.dial_onion {
            let rest = n.saturating_sub(out.len());
            out.extend(self.books[Zone::Tor.index()].sample(rest, salt, &exclude));
        }
        out
    }

    /// A dial to a learned address failed.
    pub fn dial_failed(&mut self, addr: &PeerAddr) {
        self.books[Zone::of_addr(addr).index()].failed(addr);
    }

    /// Number of learned addresses (both zones).
    pub fn book_len(&self) -> usize {
        self.books.iter().map(AddrBook::len).sum()
    }

    /// Number of learned addresses of `zone`.
    pub fn zone_book_len(&self, zone: Zone) -> usize {
        self.books[zone.index()].len()
    }

    /// `true` if `zone` has a learned address we connected to and that has not failed since
    /// (else the runtime may ask a seed of the zone, 06 §6.10.1, D185).
    pub fn zone_has_verified(&self, zone: Zone) -> bool {
        self.books[zone.index()].has_verified()
    }

    /// Records the addresses of a `Peers` reply received over a connection of `zone` from
    /// network group `source`: only those of the zone are kept (D185; the others are ignored
    /// without a penalty), never our own.
    pub fn learn_addresses(&mut self, zone: Zone, addrs: &[PeerAddr], source: Option<NetGroup>) {
        for a in addrs {
            if Zone::of_addr(a) == zone
                && Some(a) != self.cfg.advertise.as_ref()
                && Some(a) != self.cfg.advertise_onion.as_ref()
            {
                self.books[zone.index()].add(a.clone(), source);
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Messages
    // -----------------------------------------------------------------------------------------

    /// A decoded message from `peer`.
    pub fn on_message(&mut self, peer: PeerId, msg: OverlayMessage, now: u64) {
        match self.peers.get(&peer) {
            Some(p) if !p.banned => {}
            _ => return,
        }
        match msg {
            OverlayMessage::Ping(n) => self.send(peer, OverlayMessage::Pong(n)),
            OverlayMessage::Pong(_) => {}
            OverlayMessage::Status(entries) => self.on_status(peer, &entries),
            OverlayMessage::GetPeers => self.on_get_peers(peer),
            OverlayMessage::Peers(addrs) => self.on_peers(peer, addrs, now),
            OverlayMessage::Claim {
                epoch,
                manifest_id,
                hops,
                entries,
            } => self.on_claim(peer, epoch, &manifest_id, hops, entries, now),
            OverlayMessage::Release { epoch, secrets } => {
                self.on_release(peer, epoch, &secrets, now);
            }
            OverlayMessage::Have {
                epoch,
                manifest_id,
                entries,
            } => self.on_have(peer, epoch, &manifest_id, entries, now),
            OverlayMessage::GetNode(ids) => self.on_get_node(peer, &ids, now),
            OverlayMessage::Node(p) => self.on_node(peer, p, now),
            OverlayMessage::NotFound(ids) => self.on_not_found(peer, &ids, now),
            OverlayMessage::Assign {
                epoch,
                manifest_id,
                entries,
            } => self.on_assign(peer, epoch, &manifest_id, &entries, now),
            OverlayMessage::AssignReq {
                epoch,
                manifest_id,
                free,
            } => self.on_assign_req(peer, epoch, &manifest_id, free, now),
        }
    }

    fn on_status(&mut self, peer: PeerId, entries: &[StatusEntry]) {
        let mut newly = Vec::new();
        if let Some(p) = self.peers.get_mut(&peer) {
            for e in entries {
                if p.epochs.insert((e.epoch, e.manifest_id)) {
                    newly.push((e.epoch, e.manifest_id));
                }
            }
            // Keep the set bounded by the peer's current status.
            p.epochs
                .retain(|k| entries.iter().any(|e| (e.epoch, e.manifest_id) == *k));
        }
        for (epoch, mid) in newly {
            if self.epoch_matches(epoch, &mid) {
                self.sync_peer(peer, epoch);
            }
        }
    }

    fn epoch_matches(&self, epoch: u64, manifest_id: &ManifestId) -> bool {
        self.epochs
            .get(&epoch)
            .is_some_and(|ep| ep.m.id() == manifest_id)
    }

    fn on_get_peers(&mut self, peer: PeerId) {
        let outbound_addrs: Vec<PeerAddr> = self
            .peers
            .values()
            .filter(|p| p.info.outbound)
            .filter_map(|p| p.info.addr.clone())
            .collect();
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if p.answered_getpeers {
            return;
        }
        p.answered_getpeers = true;
        // D185 (as the node's zones, D177): the reply comes from the book of the connection's
        // zone only, with our own address of that zone first — the onion address in the Tor
        // zone, the clearnet address in the clearnet zone and only over a direct connection —
        // so that a reply never links our two identities and nothing learned in one zone is
        // served in the other.
        let (zone, tor) = (p.info.zone, p.info.tor);
        let mut addrs = Vec::new();
        if !self.cfg.closed {
            let own = match zone {
                Zone::Tor => self.cfg.advertise_onion.as_ref(),
                Zone::Clearnet if !tor => self.cfg.advertise.as_ref(),
                Zone::Clearnet => None,
            };
            if let Some(a) = own {
                addrs.push(a.clone());
            }
            let mut exclude = outbound_addrs;
            exclude.extend(self.cfg.advertise.iter().cloned());
            exclude.extend(self.cfg.advertise_onion.iter().cloned());
            let salt = usize::try_from(self.rng.u64() % 4096).unwrap_or(0);
            addrs.extend(self.books[zone.index()].sample_where(
                MAX_PEERS_REPLY - addrs.len(),
                salt,
                &exclude,
                |a| Zone::of_addr(a) == zone,
            ));
        }
        self.send(peer, OverlayMessage::Peers(addrs));
    }

    fn on_peers(&mut self, peer: PeerId, addrs: Vec<PeerAddr>, now: u64) {
        let Some(p) = self.peers.get_mut(&peer) else {
            return;
        };
        if !p.sent_getpeers || p.got_peers || addrs.len() > MAX_PEERS_REPLY {
            self.misbehave(peer, ban::UNSOLICITED, "unsolicited Peers", now);
            return;
        }
        p.got_peers = true;
        // Only the addresses of the connection's zone are learned (D185): an onion address
        // received over clearnet and an IP address received over Tor are ignored.
        let zone = p.info.zone;
        let addrs: Vec<PeerAddr> = addrs
            .into_iter()
            .filter(|a| Zone::of_addr(a) == zone)
            .collect();
        // By convention a replier lists its own advertised address first (`on_get_peers`).
        p.advertised = addrs.first().cloned();
        let source = p.info.group;
        self.learn_addresses(zone, &addrs, source);
    }

    fn task_kind(ep: &EpochState, pos: Pos) -> ClaimKind {
        match pos.as_node() {
            Some((level, _)) if level == ep.m.task_level() => ClaimKind::Task,
            _ => ClaimKind::Assembly {
                ready_ms: ep.ready_since.get(&pos).copied(),
            },
        }
    }

    fn on_claim(
        &mut self,
        peer: PeerId,
        epoch: u64,
        manifest_id: &ManifestId,
        hops: u8,
        entries: Vec<ClaimEntry>,
        now: u64,
    ) {
        let n = entries.len() as u64;
        if !self
            .peers
            .get_mut(&peer)
            .is_some_and(|p| p.claim_bucket.take(n, now))
        {
            return;
        }
        if !self.epoch_matches(epoch, manifest_id) {
            return;
        }
        let relay = self
            .with_epoch(epoch, |eng, ep| {
                let mut relay = Vec::new();
                for e in entries {
                    if !ep.m.is_claimable(e.pos) || ep.own_ids.contains_key(&e.claim_id) {
                        continue;
                    }
                    let kind = Self::task_kind(ep, e.pos);
                    let cap = eng.task_lease_ms(&ep.m, e.pos);
                    let stale = eng
                        .t_ref_ms(&ep.m, e.pos)
                        .saturating_mul(eng.cfg.steal_refs);
                    let outcome = ep
                        .claims
                        .insert_capped(&e, Origin::Peer(peer), kind, now, cap);
                    if outcome == ClaimOutcome::New && kind == ClaimKind::Task {
                        ep.claims.restart_age_if_stale(e.pos, now, stale);
                    }
                    if matches!(outcome, ClaimOutcome::New | ClaimOutcome::Renewed) {
                        relay.push(e);
                    }
                }
                relay
            })
            .unwrap_or_default();
        if hops > 0 && !relay.is_empty() {
            let msg = OverlayMessage::Claim {
                epoch,
                manifest_id: *manifest_id,
                hops: hops - 1,
                entries: relay,
            };
            self.broadcast_except(Some(peer), &msg);
        }
    }

    /// `AggRelease` (D144): a secret releases the live claim whose id is its hash. A secret that
    /// matches no live claim is ignored without a penalty (it cannot be told apart from the
    /// release of a claim this participant never kept: dropped by a bound, expired, released
    /// already, or not relayed to it) and not relayed; only releases that removed a claim are.
    fn on_release(&mut self, peer: PeerId, epoch: u64, secrets: &[ClaimSecret], now: u64) {
        let n = secrets.len() as u64;
        if !self
            .peers
            .get_mut(&peer)
            .is_some_and(|p| p.claim_bucket.take(n, now))
        {
            return;
        }
        let removed: Vec<ClaimSecret> = self
            .with_epoch(epoch, |_, ep| {
                secrets
                    .iter()
                    .filter(|s| ep.claims.remove(&claim_id_of(s)).is_some())
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        if !removed.is_empty() {
            let msg = OverlayMessage::Release {
                epoch,
                secrets: removed,
            };
            self.broadcast_except(Some(peer), &msg);
        }
    }

    fn on_have(
        &mut self,
        peer: PeerId,
        epoch: u64,
        manifest_id: &ManifestId,
        entries: Vec<HaveEntry>,
        now: u64,
    ) {
        let n = entries.len() as u64;
        if !self
            .peers
            .get_mut(&peer)
            .is_some_and(|p| p.have_bucket.take(n, now))
        {
            return;
        }
        if !self.epoch_matches(epoch, manifest_id) {
            return;
        }
        let per_unit = self.cfg.stamp_work_per_unit;
        let result = self.with_epoch(epoch, |eng, ep| {
            let mut forward = Vec::new();
            let mut invalid = None;
            for e in entries {
                let pos = Pos::node(e.level, e.index);
                if !ep.m.is_announced(pos) {
                    continue;
                }
                if e.payees.len() != payee_positions(ep.m.tree(), ep.m.task_level(), pos).len() {
                    invalid = Some("announcement does not fit its position");
                    break;
                }
                // D186: every entry carries a valid stamp, checked before it is recorded or
                // relayed (one SHA3-256; an honest peer relays only entries it checked).
                if !Self::stamp_valid(ep, &e, per_unit) {
                    invalid = Some("invalid announcement stamp");
                    break;
                }
                let new = Self::add_alt(ep, pos, &e, peer, now);
                if new {
                    eng.pid_index.insert(e.proof_id, (epoch, pos));
                }
                // Each proof id is flooded at most once per epoch, also after its alternative
                // was forgotten (a replayed stamp does not travel again, D186).
                if new && ep.relayed.insert(e.proof_id) && e.hops > 0 {
                    forward.push(HaveEntry {
                        flag: HaveFlag::Hint,
                        hops: e.hops - 1,
                        ..e
                    });
                }
            }
            (forward, invalid)
        });
        let Some((forward, invalid)) = result else {
            return;
        };
        if let Some(reason) = invalid {
            self.misbehave(peer, ban::INVALID, reason, now);
        }
        for chunk in forward.chunks(MAX_HAVES) {
            let msg = OverlayMessage::Have {
                epoch,
                manifest_id: *manifest_id,
                entries: chunk.to_vec(),
            };
            self.broadcast_except(Some(peer), &msg);
        }
    }

    /// Records an announcement; `true` if the proof id is new.
    ///
    /// Bounds (06 §6.10.5): a peer holds at most [`MAX_HELD_PER_PEER`] unverified alternatives
    /// per position (failed ones included, so it cannot replace them; a `HELD` beyond its
    /// share counts as a `HINT`), and at most [`MAX_HINTS`] alternatives known only as `HINT`
    /// and not failed exist per position. A first-come bound on `HELD` let a peer that
    /// announced four fake ids first make every later holder's announcement, the real proof's
    /// included, be dropped (QA N12, `docs/qa-network.md`).
    fn add_alt(ep: &mut EpochState, pos: Pos, e: &HaveEntry, peer: PeerId, now: u64) -> bool {
        let alts = ep.inv.entry(pos).or_default();
        let held_by_peer = alts
            .iter()
            .filter(|a| !a.local && a.holders.contains(&peer))
            .count();
        let hints = alts
            .iter()
            .filter(|a| !a.local && !a.failed && a.holders.is_empty())
            .count();
        let may_hold = e.flag == HaveFlag::Held && held_by_peer < MAX_HELD_PER_PEER;
        if let Some(a) = alts.iter_mut().find(|a| a.proof_id == e.proof_id) {
            if may_hold || (e.flag == HaveFlag::Held && a.holders.contains(&peer)) {
                // A (new) holder: worth trying again if it was given up.
                if a.holders.insert(peer) {
                    a.failed = false;
                    a.missed = false;
                }
            } else {
                a.hinters.insert(peer);
            }
            if a.claim_id == NO_CLAIM {
                a.claim_id = e.claim_id;
            }
            if a.stamp.is_none() {
                // Checked by the caller; the stamp does not bind the claim (D186).
                a.stamp = Some(e.stamp);
            }
            return false;
        }
        if !may_hold && hints >= MAX_HINTS {
            return false;
        }
        let mut holders = BTreeSet::new();
        let mut hinters = BTreeSet::new();
        if may_hold {
            holders.insert(peer);
        } else {
            hinters.insert(peer);
        }
        alts.push(Alt {
            proof_id: e.proof_id,
            rel: e.rel,
            payees: e.payees.clone(),
            holders,
            hinters,
            local: false,
            own: false,
            seen_ms: now,
            claim_id: e.claim_id,
            failed: false,
            missed: false,
            stamp: Some(e.stamp),
        });
        true
    }

    /// `true` if the stamp of announcement `e` of a position of `ep` is valid (D186).
    fn stamp_valid(ep: &EpochState, e: &HaveEntry, per_unit: u64) -> bool {
        have_stamp_valid(&ep.m, e, per_unit)
    }

    fn on_get_node(&mut self, peer: PeerId, ids: &[ProofId], now: u64) {
        let n = ids.len() as u64;
        if !self
            .peers
            .get_mut(&peer)
            .is_some_and(|p| p.getnode_bucket.take(n, now))
        {
            return;
        }
        let mut not_found = Vec::new();
        let home = self.in_home_zone(peer);
        for id in ids {
            // An own proof is served in the home zone only; to the other zone this participant
            // answers as one that does not hold it (D185 as amended).
            if !home && self.store.get(id).is_some_and(|s| s.own) {
                not_found.push(*id);
                continue;
            }
            if self.store.contains(id) {
                if let Some(p) = self.peers.get_mut(&peer)
                    && p.upload_queue.len() < MAX_UPLOAD_QUEUE
                    && !p.upload_queue.contains(id)
                {
                    p.upload_queue.push_back(*id);
                }
                continue;
            }
            let proxies = self
                .wanted
                .values()
                .chain(self.fetches.values().map(|f| &f.want))
                .filter(|w| w.proxy)
                .count();
            // Proxy a proof we know of (and have not given up), never asking the requester.
            let usable = |epoch: u64, pos: Pos| {
                self.epochs
                    .get(&epoch)
                    .and_then(|ep| ep.inv.get(&pos))
                    .and_then(|v| v.iter().find(|a| &a.proof_id == id))
                    .is_some_and(|a| !a.failed)
            };
            match self.pid_index.get(id).copied() {
                Some((epoch, pos))
                    if proxies < self.cfg.max_proxy_fetches && usable(epoch, pos) =>
                {
                    self.want(epoch, pos, *id, true);
                    if let Some(w) = self.wanted.get_mut(id) {
                        w.tried.insert(peer);
                    }
                    let waiting = self.pending_serves.entry(*id).or_default();
                    if !waiting.contains(&peer) {
                        waiting.push(peer);
                    }
                }
                _ => not_found.push(*id),
            }
        }
        if !not_found.is_empty() {
            self.send(peer, OverlayMessage::NotFound(not_found));
        }
        self.pump_uploads();
        self.drive_fetches(now);
    }

    fn pump_uploads(&mut self) {
        while self.uploads_active < self.cfg.max_uploads {
            let next = self
                .peers
                .iter_mut()
                .find(|(_, p)| !p.uploading && !p.banned && !p.upload_queue.is_empty())
                .and_then(|(id, p)| p.upload_queue.pop_front().map(|pid| (*id, pid)));
            let Some((peer, pid)) = next else {
                break;
            };
            let Some(proof) = self.store.get(&pid).map(|s| Arc::clone(&s.proof)) else {
                self.send(peer, OverlayMessage::NotFound(vec![pid]));
                continue;
            };
            if let Some(p) = self.peers.get_mut(&peer) {
                p.uploading = true;
            }
            self.uploads_active += 1;
            self.actions.push(Action::Upload { peer, proof });
        }
    }

    /// An `Upload` to `peer` was written (or failed).
    pub fn on_upload_done(&mut self, peer: PeerId, _now: u64) {
        if let Some(p) = self.peers.get_mut(&peer)
            && p.uploading
        {
            p.uploading = false;
            self.uploads_active = self.uploads_active.saturating_sub(1);
        }
        self.pump_uploads();
    }

    fn on_node(&mut self, peer: PeerId, proof: NodeProof, now: u64) {
        let pid = proof.proof_id();
        if self.timed_out.contains(&(peer, pid))
            && self.fetches.get(&pid).is_some_and(|f| f.peer != peer)
        {
            // A late reply while the proof is fetched again from another peer: not penalised
            // (and not needed).
            return;
        }
        if !self.fetches.contains_key(&pid) && self.timed_out.contains(&(peer, pid)) {
            // A late reply to a request that timed out: not penalised, and still useful if the
            // proof is wanted again (re-issue it as a fetch from this peer).
            if let Some(w) = self.wanted.remove(&pid) {
                self.fetches.insert(
                    pid,
                    Fetch {
                        want: w,
                        peer,
                        deadline_ms: now + self.cfg.fetch_timeout_ms,
                    },
                );
            } else {
                return;
            }
        }
        let Some(f) = self.fetches.get(&pid) else {
            self.misbehave(peer, ban::UNSOLICITED, "unsolicited AggNode", now);
            return;
        };
        if f.peer != peer {
            self.misbehave(peer, ban::UNSOLICITED, "AggNode from another peer", now);
            return;
        }
        let Some(mut f) = self.fetches.remove(&pid) else {
            return;
        };
        if proof.epoch != f.want.epoch || proof.pos() != f.want.pos {
            self.misbehave(peer, ban::INVALID, "AggNode at the wrong position", now);
            f.want.tried.insert(peer);
            self.wanted.insert(pid, f.want);
            self.drive_fetches(now);
            return;
        }
        let Some(manifest) = self.epochs.get(&f.want.epoch).map(|ep| Arc::clone(&ep.m)) else {
            return;
        };
        let ticket = self.ticket();
        let proof = Arc::new(proof);
        self.verifies.insert(
            ticket,
            PendingVerify {
                want: f.want,
                from: peer,
                proof: Arc::clone(&proof),
            },
        );
        self.actions.push(Action::Verify {
            ticket,
            manifest,
            proof,
        });
        self.drive_fetches(now);
    }

    fn on_not_found(&mut self, peer: PeerId, ids: &[ProofId], now: u64) {
        for id in ids {
            let from_peer = self.fetches.get(id).is_some_and(|f| f.peer == peer);
            if !from_peer {
                continue;
            }
            if let Some(mut f) = self.fetches.remove(id) {
                self.with_epoch(f.want.epoch, |_, ep| {
                    Self::fetch_missed(ep, f.want.pos, id);
                });
                if self.announced_held_by(f.want.epoch, f.want.pos, id, peer) {
                    self.misbehave(peer, ban::UNSERVED, "HELD not served (AggNotFound)", now);
                    f.want.held_failed = true;
                }
                f.want.tried.insert(peer);
                self.wanted.insert(*id, f.want);
            }
        }
        self.drive_fetches(now);
    }

    fn announced_held_by(&self, epoch: u64, pos: Pos, id: &ProofId, peer: PeerId) -> bool {
        self.epochs
            .get(&epoch)
            .and_then(|ep| ep.inv.get(&pos))
            .and_then(|alts| alts.iter().find(|a| &a.proof_id == id))
            .is_some_and(|a| a.holders.contains(&peer))
    }

    /// Result of a `Verify` action.
    pub fn on_verified(&mut self, ticket: u64, result: Result<(), VerifyError>, now: u64) {
        let Some(pv) = self.verifies.remove(&ticket) else {
            return;
        };
        let pid = pv.proof.proof_id();
        let (epoch, pos) = (pv.want.epoch, pv.want.pos);
        if !self.epochs.contains_key(&epoch) {
            // The epoch was dropped meanwhile (the verifier may not know its manifest any more):
            // nothing to record, nobody to blame.
            for peer in self.pending_serves.remove(&pid).unwrap_or_default() {
                self.send(peer, OverlayMessage::NotFound(vec![pid]));
            }
            return;
        }
        match result {
            Ok(()) => {
                let ok = self
                    .with_epoch(epoch, |eng, ep| {
                        let ok = eng.accept_proof(ep, Arc::clone(&pv.proof), false, None);
                        if ok {
                            Self::evidence_of(ep, pos, &pid, now);
                        } else {
                            // The store refused it (its quota, or enough alternatives at the
                            // position): unusable to us. Before (QA N14), it stayed usable and was
                            // fetched and verified again on every tick.
                            eng.fail_alt(ep, pos, &pid);
                        }
                        ok
                    })
                    .unwrap_or(false);
                let waiting = self.pending_serves.remove(&pid).unwrap_or_default();
                for peer in waiting {
                    if ok {
                        if let Some(p) = self.peers.get_mut(&peer)
                            && p.upload_queue.len() < MAX_UPLOAD_QUEUE
                        {
                            p.upload_queue.push_back(pid);
                        }
                    } else {
                        self.send(peer, OverlayMessage::NotFound(vec![pid]));
                    }
                }
                self.pump_uploads();
            }
            Err(VerifyError::Unavailable(why)) => {
                // A local failure (QA N15; e.g. the verifier dropped the manifest): not the
                // sender's fault, so no penalty; the proof is unusable to us for now.
                tracing::debug!(epoch, "node proof not verified: {why}");
                self.with_epoch(epoch, |eng, ep| eng.fail_alt(ep, pos, &pid));
                for peer in self.pending_serves.remove(&pid).unwrap_or_default() {
                    self.send(peer, OverlayMessage::NotFound(vec![pid]));
                }
            }
            Err(_) => {
                self.misbehave(pv.from, ban::INVALID, "invalid proof", now);
                // The claim the announcement named is not voided: claim ids are public, so
                // anyone could void another participant's claim with a garbage proof naming it
                // (QA N16, `docs/qa-network.md`); unverified announcements no longer extend claims.
                let holders = self
                    .with_epoch(epoch, |eng, ep| {
                        Self::fetch_missed(ep, pos, &pid);
                        eng.fail_alt(ep, pos, &pid)
                    })
                    .unwrap_or_default();
                for h in holders {
                    if h != pv.from {
                        self.misbehave(h, ban::BAD_EVIDENCE, "fake evidence", now);
                    }
                }
                for peer in self.pending_serves.remove(&pid).unwrap_or_default() {
                    self.send(peer, OverlayMessage::NotFound(vec![pid]));
                }
            }
        }
        self.tick(now);
    }

    /// A verified proof `pid` at `pos` naming a task claim is evidence for it (extends its
    /// lease, design §4.2). Only verified proofs count: an announcement may name any claim id.
    fn evidence_of(ep: &mut EpochState, pos: Pos, pid: &ProofId, now: u64) {
        let Some(cid) = ep
            .inv
            .get(&pos)
            .and_then(|v| v.iter().find(|a| &a.proof_id == pid))
            .map(|a| a.claim_id)
            .filter(|c| *c != NO_CLAIM)
        else {
            return;
        };
        if let Some(c) = ep.claims.get(&cid)
            && c.kind == ClaimKind::Task
            && let Some(claim_task) = ep.m.task_of(c.pos)
            && ep.m.task_of(pos) == Some(claim_task)
        {
            ep.claims.evidence(&cid, pos, now);
        }
    }

    fn on_assign(
        &mut self,
        peer: PeerId,
        epoch: u64,
        manifest_id: &ManifestId,
        entries: &[AssignEntry],
        now: u64,
    ) {
        let from_coordinator = self.peers.get(&peer).is_some_and(|p| p.info.coordinator);
        if self.cfg.mode != Mode::Follower || !from_coordinator {
            self.misbehave(peer, ban::UNSOLICITED, "misdirected AggAssign", now);
            return;
        }
        if !self.epoch_matches(epoch, manifest_id) {
            return;
        }
        self.with_epoch(epoch, |eng, ep| {
            ep.last_assign_req = None;
            for e in entries {
                let Some(i) = ep.m.task_of(e.pos) else {
                    continue;
                };
                let claim_id = claim_id_of(&e.claim_secret);
                if ep.m.task(i) != e.pos || ep.tasks.contains_key(&i) || claim_id == NO_CLAIM {
                    continue;
                }
                // The coordinator floods the claim under this id; we can release it (D144).
                ep.own_ids.insert(claim_id, e.claim_secret);
                let mut task = eng.new_task(ep, i, claim_id, now);
                task.committed = true;
                ep.tasks.insert(i, task);
            }
        });
        self.tick(now);
    }

    fn on_assign_req(
        &mut self,
        peer: PeerId,
        epoch: u64,
        manifest_id: &ManifestId,
        free: u8,
        now: u64,
    ) {
        if self.cfg.mode != Mode::Coordinator {
            self.misbehave(peer, ban::UNSOLICITED, "misdirected AggAssignReq", now);
            return;
        }
        if !self
            .peers
            .get_mut(&peer)
            .is_some_and(|p| p.claim_bucket.take(u64::from(free), now))
        {
            return;
        }
        if !self.epoch_matches(epoch, manifest_id) {
            return;
        }
        let assigned = self
            .with_epoch(epoch, |eng, ep| {
                let mut out = Vec::new();
                for _ in 0..free.min(MAX_ASSIGN_FREE) {
                    let Some(i) = Self::open_task(ep) else {
                        break;
                    };
                    let pos = ep.m.task(i);
                    // The helper gets the secret (it may release the claim); everybody else the
                    // id (D144). The coordinator keeps the claim as the helper's.
                    let (_, claim_secret) = eng.rng.claim();
                    let a = AssignEntry {
                        pos,
                        claim_secret,
                        lease_s: eng.task_lease_s(&ep.m, pos),
                    };
                    let cap = eng.task_lease_ms(&ep.m, pos);
                    ep.claims.insert_capped(
                        &a.claim(),
                        Origin::Peer(peer),
                        ClaimKind::Task,
                        now,
                        cap,
                    );
                    out.push(a);
                }
                out
            })
            .unwrap_or_default();
        if assigned.is_empty() {
            return;
        }
        let claims = assigned.iter().map(AssignEntry::claim).collect();
        self.send(
            peer,
            OverlayMessage::Assign {
                epoch,
                manifest_id: *manifest_id,
                entries: assigned,
            },
        );
        let msg = OverlayMessage::Claim {
            epoch,
            manifest_id: *manifest_id,
            hops: MAX_HOPS,
            entries: claims,
        };
        self.broadcast_own(Some(peer), &msg);
    }

    // -----------------------------------------------------------------------------------------
    // Proofs, fetches
    // -----------------------------------------------------------------------------------------

    /// Stores a verified (or own) proof, marks it held and announces it if its level is
    /// announced, with `stamp` (an own proof's, from its job) or the stamp of its first
    /// announcement (D186). Returns `false` if the store refused it.
    fn accept_proof(
        &mut self,
        ep: &mut EpochState,
        proof: Arc<NodeProof>,
        own: bool,
        stamp: Option<u64>,
    ) -> bool {
        let Ok(pid) = self.store.insert(*ep.m.id(), Arc::clone(&proof), own) else {
            return false;
        };
        let pos = proof.pos();
        self.pid_index.insert(pid, (ep.m.epoch(), pos));
        if !ep.m.is_announced(pos) {
            return true;
        }
        let own_claim = if own {
            Self::own_claim_for(ep, pos)
        } else {
            NO_CLAIM
        };
        let alts = ep.inv.entry(pos).or_default();
        let (claim_id, stamp) = match alts.iter_mut().find(|a| a.proof_id == pid) {
            Some(a) => {
                a.local = true;
                a.own |= own;
                a.failed = false;
                a.missed = false;
                a.payees = proof.payees.clone();
                if a.stamp.is_none() {
                    a.stamp = stamp;
                }
                (a.claim_id, a.stamp)
            }
            None => {
                let claim_id = own_claim;
                alts.push(Alt {
                    proof_id: pid,
                    rel: proof.rel,
                    payees: proof.payees.clone(),
                    holders: BTreeSet::new(),
                    hinters: BTreeSet::new(),
                    local: true,
                    own,
                    seen_ms: 0,
                    claim_id,
                    failed: false,
                    missed: false,
                    stamp,
                });
                (claim_id, stamp)
            }
        };
        // An announcement without a stamp would be refused by every peer (D186).
        if let Some(stamp) = stamp
            && ep.announced.insert(pid)
        {
            ep.relayed.insert(pid);
            let msg = OverlayMessage::Have {
                epoch: ep.m.epoch(),
                manifest_id: *ep.m.id(),
                entries: vec![HaveEntry {
                    flag: HaveFlag::Held,
                    hops: MAX_HOPS,
                    level: proof.level,
                    index: proof.index,
                    rel: proof.rel,
                    proof_id: pid,
                    claim_id,
                    payees: proof.payees.clone(),
                    stamp,
                }],
            };
            // An own proof is announced in the home zone only; a verified proof of another
            // participant in every zone (D185 as amended).
            if own {
                self.broadcast_own(None, &msg);
            } else {
                self.broadcast_except(None, &msg);
            }
        }
        true
    }

    /// The own claim covering an own proof at `pos` (its task claim, or its assembly claim).
    fn own_claim_for(ep: &EpochState, pos: Pos) -> ClaimId {
        if let Some(a) = ep.asm.get(&pos) {
            return a.claim_id;
        }
        ep.m.task_of(pos)
            .and_then(|i| ep.tasks.get(&i))
            .map_or(NO_CLAIM, |t| t.claim_id)
    }

    fn want(&mut self, epoch: u64, pos: Pos, pid: ProofId, proxy: bool) {
        if self.store.contains(&pid) {
            return;
        }
        if let Some(f) = self.fetches.get_mut(&pid) {
            f.want.proxy |= proxy;
            return;
        }
        let w = self.wanted.entry(pid).or_insert_with(|| Want {
            epoch,
            pos,
            proxy: false,
            tried: BTreeSet::new(),
            rounds: 0,
            held_failed: false,
            retry_at: 0,
        });
        w.proxy |= proxy;
    }

    fn drive_fetches(&mut self, now: u64) {
        // Timeouts.
        let expired: Vec<ProofId> = self
            .fetches
            .iter()
            .filter(|(_, f)| now >= f.deadline_ms)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            if let Some(mut f) = self.fetches.remove(&id) {
                self.counters.fetch_timeouts += 1;
                self.timed_out.insert((f.peer, id));
                self.with_epoch(f.want.epoch, |_, ep| {
                    Self::fetch_missed(ep, f.want.pos, &id);
                });
                if self.announced_held_by(f.want.epoch, f.want.pos, &id, f.peer) {
                    self.misbehave(f.peer, ban::UNSERVED, "HELD not served (timeout)", now);
                    f.want.held_failed = true;
                }
                f.want.tried.insert(f.peer);
                self.wanted.insert(id, f.want);
            }
        }
        // Start new fetches.
        let mut gave_up = Vec::new();
        let ids: Vec<ProofId> = self.wanted.keys().copied().collect();
        for id in ids {
            if self.fetches.len() >= self.cfg.max_fetches {
                break;
            }
            let Some(w) = self.wanted.get(&id).cloned() else {
                continue;
            };
            if self.store.contains(&id) {
                self.wanted.remove(&id);
                continue;
            }
            if w.retry_at > now {
                continue;
            }
            // Untried, connected sources (`HELD` holders first).
            let candidates: Vec<PeerId> = self
                .epochs
                .get(&w.epoch)
                .and_then(|ep| ep.inv.get(&w.pos))
                .and_then(|alts| alts.iter().find(|a| a.proof_id == id))
                .map(|a| {
                    a.holders
                        .iter()
                        .chain(a.hinters.iter())
                        .filter(|p| {
                            !w.tried.contains(p) && self.peers.get(p).is_some_and(|ps| !ps.banned)
                        })
                        .copied()
                        .collect()
                })
                .unwrap_or_default();
            // Pace requests to what a peer's `AggGetNode` bucket serves: one fetch in flight
            // and at most one request per second per peer; busy sources are retried later.
            let source = candidates.iter().copied().find(|p| {
                !self.fetches.values().any(|f| f.peer == *p)
                    && self
                        .peers
                        .get(p)
                        .is_some_and(|ps| ps.last_getnode_ms.is_none_or(|t| now >= t + 1_000))
            });
            if source.is_none() && !candidates.is_empty() {
                continue;
            }
            if let Some(p) = source.and_then(|p| self.peers.get_mut(&p)) {
                p.last_getnode_ms = Some(now);
            }
            let Some(peer) = source else {
                let rounds = w.rounds + 1;
                if rounds >= FETCH_ROUNDS || w.tried.is_empty() {
                    gave_up.push((id, w));
                    self.wanted.remove(&id);
                } else if let Some(w) = self.wanted.get_mut(&id) {
                    // Every source was tried once (busy proxies, timeouts): another round later.
                    w.rounds = rounds;
                    w.tried.clear();
                    w.retry_at = now + self.cfg.fetch_timeout_ms;
                }
                continue;
            };
            self.wanted.remove(&id);
            self.counters.fetches += 1;
            self.send(peer, OverlayMessage::GetNode(vec![id]));
            self.fetches.insert(
                id,
                Fetch {
                    want: w,
                    peer,
                    deadline_ms: now + self.cfg.fetch_timeout_ms,
                },
            );
        }
        for (id, w) in gave_up {
            self.counters.gave_up += 1;
            // After every round the proof counts as unavailable (a later `HELD` announcement
            // of it from a new holder makes it usable again).
            self.with_epoch(w.epoch, |eng, ep| {
                Self::fetch_missed(ep, w.pos, &id);
                eng.fail_alt(ep, w.pos, &id);
            });
            for peer in self.pending_serves.remove(&id).unwrap_or_default() {
                self.send(peer, OverlayMessage::NotFound(vec![id]));
            }
        }
    }

    // -----------------------------------------------------------------------------------------
    // Jobs
    // -----------------------------------------------------------------------------------------

    /// Result of a `Prove` action.
    pub fn on_job_done(&mut self, job: u64, result: Result<JobOutput, ProveError>, now: u64) {
        let Some((epoch, jr)) = self.jobs.remove(&job) else {
            return;
        };
        let retry_at = now + self.cfg.retry_ms;
        let submit = self.with_epoch(epoch, |eng, ep| {
            let tree = *ep.m.tree();
            match (jr, result) {
                (JobRef::Cp { task, k }, Ok(JobOutput::Node(p, stamp))) => {
                    let pos = p.pos();
                    let p = Arc::new(p);
                    let pid = p.proof_id();
                    let ok = eng.accept_proof(ep, Arc::clone(&p), true, stamp);
                    let units = position_units(&tree, ep.m.task_level(), pos);
                    eng.credits.push(Credit {
                        epoch,
                        pos,
                        subtree: true,
                        units,
                    });
                    if let Some(t) = ep.tasks.get_mut(&task)
                        && let Some(cp) = t.cps.get_mut(k)
                    {
                        cp.state = if ok {
                            CpState::Done(pid)
                        } else {
                            CpState::Todo
                        };
                        if ok && pos == ep.m.task(task) {
                            t.finished = true;
                        }
                    }
                    None
                }
                (JobRef::TaskInner { task, pos }, Ok(JobOutput::Node(p, stamp))) => {
                    let p = Arc::new(p);
                    let pid = p.proof_id();
                    let ok = eng.accept_proof(ep, p, true, stamp);
                    eng.credits.push(Credit {
                        epoch,
                        pos,
                        subtree: false,
                        units: position_units(&tree, ep.m.task_level(), pos),
                    });
                    if let Some(t) = ep.tasks.get_mut(&task) {
                        if ok {
                            t.inner.insert(pos, Slot::Done(pid));
                            if pos == ep.m.task(task) {
                                t.finished = true;
                            }
                        } else {
                            t.inner.remove(&pos);
                        }
                    }
                    None
                }
                (JobRef::Asm { pos }, Ok(JobOutput::Node(p, stamp))) => {
                    let ok = eng.accept_proof(ep, Arc::new(p), true, stamp);
                    eng.credits.push(Credit {
                        epoch,
                        pos,
                        subtree: false,
                        units: position_units(&tree, ep.m.task_level(), pos),
                    });
                    if let Some(a) = ep.asm.get_mut(&pos) {
                        a.phase = if ok {
                            AsmPhase::Done
                        } else {
                            AsmPhase::Committed
                        };
                    }
                    None
                }
                (JobRef::Chain, Ok(JobOutput::Chain(c))) => {
                    eng.credits.push(Credit {
                        epoch,
                        pos: Pos::Chain,
                        subtree: false,
                        units: position_units(&tree, ep.m.task_level(), Pos::Chain),
                    });
                    if let Some(a) = ep.asm.get_mut(&Pos::Chain) {
                        a.phase = AsmPhase::Done;
                    }
                    ep.chain_done = true;
                    Some(c)
                }
                (jr, Err(e)) => {
                    let unprovable = matches!(e, ProveError::Unprovable(_));
                    match jr {
                        JobRef::Cp { task, k } => {
                            if let Some(cp) = ep.tasks.get_mut(&task).and_then(|t| t.cps.get_mut(k))
                            {
                                cp.state = CpState::Todo;
                                cp.retry_at = retry_at;
                            }
                        }
                        JobRef::TaskInner { task, pos } => {
                            if let Some(t) = ep.tasks.get_mut(&task) {
                                t.inner.remove(&pos);
                                t.inner_retry_at = retry_at;
                            }
                        }
                        JobRef::Asm { pos } => {
                            if let Some(a) = ep.asm.get_mut(&pos) {
                                a.phase = if unprovable {
                                    AsmPhase::Failed
                                } else {
                                    AsmPhase::Committed
                                };
                                a.retry_at = retry_at;
                            }
                        }
                        JobRef::Chain => {
                            if let Some(a) = ep.asm.get_mut(&Pos::Chain) {
                                a.phase = if unprovable {
                                    AsmPhase::Failed
                                } else {
                                    AsmPhase::Committed
                                };
                                a.retry_at = now + eng.cfg.retry_ms.min(1_000);
                            }
                        }
                    }
                    None
                }
                (jr, Ok(_)) => {
                    tracing::warn!(?jr, "job returned the wrong kind of proof");
                    None
                }
            }
        });
        if let Some(Some(c)) = submit {
            self.submitted.push(c.epoch);
            self.actions.push(Action::Submit { proof: c });
        }
        self.tick(now);
    }

    fn start_job(&mut self, epoch: u64, jr: JobRef, manifest: Arc<Manifest>, spec: JobSpec) {
        let job = self.ticket();
        self.jobs.insert(job, (epoch, jr));
        self.actions.push(Action::Prove {
            job,
            manifest,
            spec,
            stamp_work_per_unit: self.cfg.stamp_work_per_unit,
        });
    }

    fn running_jobs(&self) -> usize {
        self.jobs.len()
    }

    // -----------------------------------------------------------------------------------------
    // Scheduling
    // -----------------------------------------------------------------------------------------

    /// Periodic driver: expiries, fetch timeouts, claims, assembly decisions, job scheduling.
    pub fn tick(&mut self, now: u64) {
        self.drive_fetches(now);
        let epochs: Vec<u64> = self.epochs.keys().copied().collect();
        for e in &epochs {
            self.with_epoch(*e, |eng, ep| eng.drive_epoch(ep, now));
        }
        self.schedule(now);
        for e in &epochs {
            self.with_epoch(*e, |eng, ep| eng.claim_new_tasks(ep, now));
        }
        self.drive_fetches(now);
        self.pings(now);
    }

    fn pings(&mut self, now: u64) {
        let due: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, p)| now.saturating_sub(p.last_ping_ms) >= self.cfg.ping_interval_ms)
            .map(|(id, _)| *id)
            .collect();
        for peer in due {
            let nonce = self.rng.u64();
            if let Some(p) = self.peers.get_mut(&peer) {
                p.last_ping_ms = now;
            }
            self.send(peer, OverlayMessage::Ping(nonce));
        }
    }

    fn broadcast_claim(&mut self, ep: &EpochState, pos: Pos, claim_id: ClaimId, lease_s: u16) {
        let msg = OverlayMessage::Claim {
            epoch: ep.m.epoch(),
            manifest_id: *ep.m.id(),
            hops: MAX_HOPS,
            entries: vec![ClaimEntry {
                pos,
                claim_id,
                lease_s,
            }],
        };
        self.broadcast_own(None, &msg);
    }

    /// Releases an own claim by revealing its secret (D144).
    fn broadcast_release(&mut self, ep: &EpochState, claim_id: ClaimId) {
        let Some(secret) = ep.own_ids.get(&claim_id) else {
            return;
        };
        let msg = OverlayMessage::Release {
            epoch: ep.m.epoch(),
            secrets: vec![*secret],
        };
        self.broadcast_own(None, &msg);
    }

    /// `true` if some proof (ours or announced, not failed) exists at `pos`.
    fn has_proof(ep: &EpochState, pos: Pos) -> bool {
        ep.inv
            .get(&pos)
            .is_some_and(|v| v.iter().any(|a| !a.failed))
    }

    /// `true` if we hold a verified proof by somebody else at `pos` (an unverified announcement
    /// is not enough to abandon own work: it may be fake).
    fn has_foreign_proof(ep: &EpochState, pos: Pos) -> bool {
        ep.inv
            .get(&pos)
            .is_some_and(|v| v.iter().any(|a| !a.failed && !a.own && a.local))
    }

    /// `true` if `a` (at `pos`) is the proof of a live claimant of the position. Claim ids are
    /// public (flooded), so an announcement may name one falsely: an alternative whose fetch
    /// failed is no longer a claimant's, and after [`MAX_CLAIMANT_MISSES`] such failures at a
    /// position its claimants are not preferred any more (QA N13, `docs/qa-network.md`).
    fn is_claimant(ep: &EpochState, pos: Pos, a: &Alt) -> bool {
        a.claim_id != NO_CLAIM
            && !a.missed
            && ep.claimant_misses.get(&pos).copied().unwrap_or(0) < MAX_CLAIMANT_MISSES
            && (ep.own_ids.contains_key(&a.claim_id)
                || ep.claims.get(&a.claim_id).is_some_and(|c| c.pos == pos))
    }

    /// The best usable alternative at `pos` (design §5.2 as revised for positional payees):
    /// the proof of a live claimant of the position, then our own, then one we hold; among
    /// unverified ones, those not failed to fetch before, then those announced `HELD` (an
    /// accountable announcer) before those known only as `HINT`, then the first seen, then the
    /// smaller id.
    fn best_alt(ep: &EpochState, pos: Pos) -> Option<&Alt> {
        ep.inv
            .get(&pos)?
            .iter()
            .filter(|a| !a.failed)
            .min_by_key(|a| {
                let claimant = Self::is_claimant(ep, pos, a);
                (
                    !claimant,
                    !a.own,
                    !a.local,
                    a.missed,
                    a.holders.is_empty(),
                    a.seen_ms,
                    a.proof_id,
                )
            })
    }

    /// A fetch of alternative `id` at `pos` failed (timeout, `AggNotFound`, given up) or it did
    /// not verify: it is tried after the other alternatives from now on, and if it was preferred
    /// as a live claimant's, that counts against the position's claimant preference. A fake
    /// announcement naming a public claim id so delays an assembly by one failed fetch.
    fn fetch_missed(ep: &mut EpochState, pos: Pos, id: &ProofId) {
        let Some(i) = ep
            .inv
            .get(&pos)
            .and_then(|v| v.iter().position(|a| &a.proof_id == id))
        else {
            return;
        };
        let claimant = ep
            .inv
            .get(&pos)
            .and_then(|v| v.get(i))
            .is_some_and(|a| !a.local && Self::is_claimant(ep, pos, a));
        if claimant {
            let n = ep.claimant_misses.entry(pos).or_insert(0);
            *n = n.saturating_add(1);
        }
        if let Some(a) = ep.inv.get_mut(&pos).and_then(|v| v.get_mut(i)) {
            a.missed = true;
        }
    }

    /// Marks alternative `id` at `pos` failed (unusable to this participant until a new holder
    /// announces it) and returns its holders. At most [`MAX_FAILED_ALTS`] failed alternatives
    /// are remembered per position (the oldest beyond are forgotten).
    fn fail_alt(&mut self, ep: &mut EpochState, pos: Pos, id: &ProofId) -> Vec<PeerId> {
        let Some(alts) = ep.inv.get_mut(&pos) else {
            return Vec::new();
        };
        let mut holders = Vec::new();
        if let Some(a) = alts.iter_mut().find(|a| &a.proof_id == id) {
            a.failed = true;
            holders.extend(a.holders.iter().copied());
        }
        let mut failed: Vec<(u64, ProofId)> = alts
            .iter()
            .filter(|a| a.failed && !a.local)
            .map(|a| (a.seen_ms, a.proof_id))
            .collect();
        if failed.len() > MAX_FAILED_ALTS {
            failed.sort();
            let forget: Vec<ProofId> = failed[..failed.len() - MAX_FAILED_ALTS]
                .iter()
                .map(|x| x.1)
                .collect();
            alts.retain(|a| !forget.contains(&a.proof_id));
            for f in &forget {
                if !self.store.contains(f) {
                    self.pid_index.remove(f);
                }
            }
        }
        holders
    }

    /// Reference proving time of a task position (`units · ref_unit_ms`).
    fn t_ref_ms(&self, m: &Manifest, pos: Pos) -> u64 {
        m.units(pos).saturating_mul(self.cfg.ref_unit_ms)
    }

    /// Lease of a task claim (`lease_refs · t_ref`, at least 1 s).
    fn task_lease_ms(&self, m: &Manifest, pos: Pos) -> u64 {
        self.t_ref_ms(m, pos)
            .saturating_mul(self.cfg.lease_refs)
            .max(1_000)
    }

    /// The lease to declare on a task claim, in seconds.
    fn task_lease_s(&self, m: &Manifest, pos: Pos) -> u16 {
        u16::try_from(self.task_lease_ms(m, pos).div_ceil(1_000)).unwrap_or(u16::MAX)
    }

    fn new_task(&self, ep: &EpochState, i: u32, claim_id: ClaimId, now: u64) -> OwnTask {
        let cps =
            ep.m.checkpoints(i)
                .into_iter()
                .map(|pos| Cp {
                    pos,
                    state: CpState::Todo,
                    retry_at: 0,
                })
                .collect();
        OwnTask {
            claim_id,
            claimed_ms: now,
            settle_until: now + self.cfg.claim_settle_ms,
            committed: false,
            finished: false,
            renewed: false,
            cps,
            inner: BTreeMap::new(),
            inner_retry_at: 0,
        }
    }

    /// An open task: no proof known, no live claim, not ours.
    fn open_task(ep: &EpochState) -> Option<u32> {
        ep.order.iter().copied().find(|&i| {
            let pos = ep.m.task(i);
            !ep.tasks.contains_key(&i) && !Self::has_proof(ep, pos) && ep.claims.at(pos).is_empty()
        })
    }

    fn claim_new_tasks(&mut self, ep: &mut EpochState, now: u64) {
        if self.cfg.mode == Mode::Follower {
            self.request_assignments(ep, now);
            return;
        }
        loop {
            let live = ep.tasks.values().filter(|t| !t.finished).count();
            if live >= self.cfg.max_tasks {
                return;
            }
            let todo: usize = ep
                .tasks
                .values()
                .filter(|t| !t.finished)
                .map(|t| {
                    t.cps
                        .iter()
                        .filter(|c| c.state == CpState::Todo)
                        .count()
                        .max(usize::from(!t.committed))
                })
                .sum();
            let free = self.cfg.workers.saturating_sub(self.running_jobs());
            if todo >= free {
                return;
            }
            // 1. open (also covers expired claims).
            let mut pick = Self::open_task(ep).map(|i| (i, false));
            // 3. the task claimed for the longest time, once that exceeds `steal_refs · t_ref`
            //    (re-claiming with fresh ids does not reset it: the position's claim age counts).
            if pick.is_none() {
                pick = ep
                    .order
                    .iter()
                    .copied()
                    .filter(|i| !ep.tasks.contains_key(i) && !Self::has_proof(ep, ep.m.task(*i)))
                    .filter_map(|i| {
                        let pos = ep.m.task(i);
                        let since = ep.claims.claimed_since(pos)?;
                        let threshold = self
                            .t_ref_ms(&ep.m, pos)
                            .saturating_mul(self.cfg.steal_refs);
                        (now.saturating_sub(since) >= threshold).then_some((since, i))
                    })
                    .min()
                    .map(|(_, i)| (i, true));
            }
            // 4. announced but unavailable.
            if pick.is_none() {
                pick = ep
                    .order
                    .iter()
                    .copied()
                    .find(|i| {
                        let pos = ep.m.task(*i);
                        !ep.tasks.contains_key(i)
                            && ep.inv.get(&pos).is_some_and(|v| v.iter().all(|a| a.failed))
                            && ep.claims.at(pos).is_empty()
                    })
                    .map(|i| (i, false));
                if pick.is_some() {
                    self.counters.unavailable += 1;
                }
            }
            let Some((i, steal)) = pick else {
                return;
            };
            let pos = ep.m.task(i);
            self.counters.claims += 1;
            if steal {
                self.counters.steals += 1;
            }
            let (claim_id, secret) = self.rng.claim();
            ep.own_ids.insert(claim_id, secret);
            let task = self.new_task(ep, i, claim_id, now);
            ep.tasks.insert(i, task);
            let lease = self.task_lease_s(&ep.m, pos);
            self.broadcast_claim(ep, pos, claim_id, lease);
        }
    }

    fn request_assignments(&mut self, ep: &mut EpochState, now: u64) {
        let Some(coord) = self
            .peers
            .iter()
            .find(|(_, p)| p.info.coordinator && !p.banned)
            .map(|(id, _)| *id)
        else {
            return;
        };
        if ep
            .last_assign_req
            .is_some_and(|t| now.saturating_sub(t) < self.cfg.assign_poll_ms)
        {
            return;
        }
        let live = ep.tasks.values().filter(|t| !t.finished).count();
        let todo: usize = ep
            .tasks
            .values()
            .filter(|t| !t.finished)
            .map(|t| t.cps.iter().filter(|c| c.state == CpState::Todo).count())
            .sum();
        let free_workers = self.cfg.workers.saturating_sub(self.running_jobs());
        if live >= self.cfg.max_tasks || todo >= free_workers {
            return;
        }
        let free = u8::try_from((self.cfg.max_tasks - live).min(usize::from(MAX_ASSIGN_FREE)))
            .unwrap_or(1)
            .max(1);
        ep.last_assign_req = Some(now);
        self.send(
            coord,
            OverlayMessage::AssignReq {
                epoch: ep.m.epoch(),
                manifest_id: *ep.m.id(),
                free,
            },
        );
    }

    fn drive_epoch(&mut self, ep: &mut EpochState, now: u64) {
        ep.claims.expire(now);
        let k_task = ep.m.task_level();
        // Own tasks: settle, conflicts, renewal, abandonment.
        let task_ids: Vec<u32> = ep.tasks.keys().copied().collect();
        for i in task_ids {
            let pos = ep.m.task(i);
            let foreign_done = Self::has_foreign_proof(ep, pos);
            let Some(t) = ep.tasks.get_mut(&i) else {
                continue;
            };
            if t.finished {
                continue;
            }
            if foreign_done {
                // Someone else finished the task: stop (running jobs complete unused). If that
                // proof later turns out unavailable, the task becomes open again.
                let cid = t.claim_id;
                ep.tasks.remove(&i);
                self.counters.abandoned += 1;
                self.broadcast_release(ep, cid);
                continue;
            }
            if !t.committed && now >= t.settle_until {
                let (cid, since) = (t.claim_id, t.claimed_ms);
                let lost = ep
                    .claims
                    .at(pos)
                    .iter()
                    .any(|c| c.received_ms >= since && c.claim_id < cid);
                if lost && ep.yielded.insert(pos) {
                    self.counters.yields += 1;
                    ep.tasks.remove(&i);
                    self.broadcast_release(ep, cid);
                    continue;
                }
                if let Some(t) = ep.tasks.get_mut(&i) {
                    t.committed = true;
                }
            }
            let lease_ms = self.task_lease_ms(&ep.m, pos);
            let lease = self.task_lease_s(&ep.m, pos);
            let Some(t) = ep.tasks.get_mut(&i) else {
                continue;
            };
            // Renew the claim once, before it expires (a lease without evidence, D83).
            if t.committed
                && !t.renewed
                && now >= t.claimed_ms + lease_ms * 3 / 4
                && self.cfg.mode != Mode::Follower
            {
                t.renewed = true;
                let cid = t.claim_id;
                self.broadcast_claim(ep, pos, cid, lease);
            }
        }
        if self.cfg.mode == Mode::Follower {
            return;
        }
        // Assembly of positions above the task level, bottom-up, then the chain step.
        let tree = *ep.m.tree();
        for level in (k_task + 1)..=tree.depth() {
            for index in 0..tree.count_at(level) {
                self.drive_asm(ep, Pos::node(level, index), now);
            }
        }
        if !ep.chain_done {
            self.drive_asm(ep, Pos::Chain, now);
        }
    }

    /// The inputs of an assembly position: chosen alternatives of its children (the root for
    /// the chain step), if all exist.
    fn asm_inputs(ep: &EpochState, pos: Pos) -> Option<Vec<Alt>> {
        let tree = ep.m.tree();
        let children: Vec<Pos> = match pos {
            Pos::Chain => vec![tree.root()],
            Pos::Node { level, index } => {
                let (l, r) = tree.children(level, index)?;
                std::iter::once(l).chain(r).collect()
            }
        };
        children
            .into_iter()
            .map(|c| Self::best_alt(ep, c).cloned())
            .collect()
    }

    fn drive_asm(&mut self, ep: &mut EpochState, pos: Pos, now: u64) {
        let done_elsewhere = pos != Pos::Chain && Self::has_foreign_proof(ep, pos);
        if let Some(a) = ep.asm.get(&pos)
            && matches!(a.phase, AsmPhase::Claimed | AsmPhase::Committed)
            && done_elsewhere
        {
            let cid = a.claim_id;
            ep.asm.remove(&pos);
            self.broadcast_release(ep, cid);
            return;
        }
        if pos != Pos::Chain && Self::has_proof(ep, pos) {
            return;
        }
        let Some(inputs) = Self::asm_inputs(ep, pos) else {
            return;
        };
        let ready = *ep.ready_since.entry(pos).or_insert(now);
        ep.claims.inputs_ready(pos, ready);
        match ep.asm.get(&pos).map(|a| a.phase) {
            None => {
                let smallest_own = inputs
                    .iter()
                    .min_by_key(|a| a.proof_id)
                    .is_some_and(|a| a.own);
                // The default assembler (prover of the child with the smaller id) has the right
                // to assemble at once, whatever others claimed (claims are hints). Everybody else
                // waits `ASM_GRACE`, and is held back by others' claims at most until
                // `ready + ASM_LEASE`, so refreshed claims cannot block a position forever.
                let immediate = self.cfg.mode == Mode::Coordinator || smallest_own;
                if !immediate {
                    if now < ready + self.cfg.asm_grace_ms {
                        return;
                    }
                    if !ep.claims.at(pos).is_empty()
                        && now < ready + self.cfg.claim_limits.asm_lease_ms
                    {
                        return;
                    }
                }
                if !immediate {
                    self.counters.late_assembly += 1;
                }
                let (claim_id, secret) = self.rng.claim();
                ep.own_ids.insert(claim_id, secret);
                ep.asm.insert(
                    pos,
                    Asm {
                        phase: AsmPhase::Claimed,
                        claim_id,
                        claimed_ms: now,
                        settle_until: now + self.cfg.claim_settle_ms,
                        retry_at: 0,
                    },
                );
                let lease = u16::try_from(ASM_LEASE_S).unwrap_or(300);
                self.broadcast_claim(ep, pos, claim_id, lease);
            }
            Some(AsmPhase::Claimed) => {
                let Some(a) = ep.asm.get(&pos).cloned() else {
                    return;
                };
                if now < a.settle_until {
                    return;
                }
                let lost = ep
                    .claims
                    .at(pos)
                    .iter()
                    .any(|c| c.received_ms >= a.claimed_ms && c.claim_id < a.claim_id);
                if lost && ep.yielded.insert(pos) {
                    ep.asm.remove(&pos);
                    self.broadcast_release(ep, a.claim_id);
                    return;
                }
                if let Some(a) = ep.asm.get_mut(&pos) {
                    a.phase = AsmPhase::Committed;
                }
                self.fetch_inputs(ep, &inputs);
            }
            Some(AsmPhase::Committed) => self.fetch_inputs(ep, &inputs),
            Some(AsmPhase::Running | AsmPhase::Done | AsmPhase::Failed) => {}
        }
    }

    fn fetch_inputs(&mut self, ep: &EpochState, inputs: &[Alt]) {
        let epoch = ep.m.epoch();
        for a in inputs.iter().filter(|a| !a.local) {
            if let Some(&(_, pos)) = self.pid_index.get(&a.proof_id) {
                self.want(epoch, pos, a.proof_id, false);
            }
        }
    }

    fn local_proof(&self, pid: &ProofId) -> Option<Arc<NodeProof>> {
        self.store.get(pid).map(|s| Arc::clone(&s.proof))
    }

    fn schedule(&mut self, now: u64) {
        while self.running_jobs() < self.cfg.workers {
            let epochs: Vec<u64> = self.epochs.keys().copied().collect();
            let mut started = false;
            for e in epochs {
                if self
                    .with_epoch(e, |eng, ep| eng.next_job(ep, now))
                    .unwrap_or(false)
                {
                    started = true;
                    break;
                }
            }
            if !started {
                break;
            }
        }
    }

    /// Starts the most urgent job of the epoch, if any.
    fn next_job(&mut self, ep: &mut EpochState, now: u64) -> bool {
        let epoch = ep.m.epoch();
        let tree = *ep.m.tree();
        let pd = ep.pd;
        // 1. Chain step, 2. upper inner nodes.
        let asm_positions: Vec<Pos> = ep
            .asm
            .iter()
            .filter(|(_, a)| a.phase == AsmPhase::Committed && a.retry_at <= now)
            .map(|(p, _)| *p)
            .collect();
        let mut ordered = asm_positions;
        ordered.sort_by_key(|p| match p {
            Pos::Chain => (0u8, 0u32),
            Pos::Node { level, index } => (1 + *level, *index),
        });
        for pos in ordered {
            if pos == Pos::Chain && ep.chain_done {
                continue;
            }
            let Some(inputs) = Self::asm_inputs(ep, pos) else {
                continue;
            };
            let proofs: Option<Vec<Arc<NodeProof>>> = inputs
                .iter()
                .map(|a| a.local.then(|| self.local_proof(&a.proof_id)).flatten())
                .collect();
            let Some(proofs) = proofs else {
                continue;
            };
            let spec = match pos {
                Pos::Chain => JobSpec::Chain {
                    root: Arc::clone(&proofs[0]),
                },
                Pos::Node { level, index } => JobSpec::Inner {
                    level,
                    index,
                    pd,
                    left: Arc::clone(&proofs[0]),
                    right: proofs.get(1).cloned(),
                },
            };
            if let Some(a) = ep.asm.get_mut(&pos) {
                a.phase = AsmPhase::Running;
            }
            let jr = if pos == Pos::Chain {
                JobRef::Chain
            } else {
                JobRef::Asm { pos }
            };
            self.start_job(epoch, jr, Arc::clone(&ep.m), spec);
            return true;
        }
        // 3. Inner nodes inside own tasks.
        let k_ev = ep.m.checkpoint_level();
        let k_task = ep.m.task_level();
        let task_ids: Vec<u32> = ep.tasks.keys().copied().collect();
        for i in &task_ids {
            let Some(t) = ep.tasks.get(i) else { continue };
            if !t.committed || t.finished || t.inner_retry_at > now {
                continue;
            }
            for level in (k_ev + 1)..=k_task {
                for pos in tree.descendants_at(k_task, *i, level) {
                    if t.inner.contains_key(&pos) {
                        continue;
                    }
                    let Some((l, ix)) = pos.as_node() else {
                        continue;
                    };
                    let Some((lc, rc)) = tree.children(l, ix) else {
                        continue;
                    };
                    let child = |c: Pos| -> Option<ProofId> {
                        if c.as_node().map(|(cl, _)| cl) == Some(k_ev) {
                            t.cps
                                .iter()
                                .find(|cp| cp.pos == c)
                                .and_then(|cp| match cp.state {
                                    CpState::Done(pid) => Some(pid),
                                    _ => None,
                                })
                        } else {
                            match t.inner.get(&c) {
                                Some(Slot::Done(pid)) => Some(*pid),
                                _ => None,
                            }
                        }
                    };
                    let Some(left) = child(lc).and_then(|p| self.local_proof(&p)) else {
                        continue;
                    };
                    let right = match rc {
                        Some(rc) => match child(rc).and_then(|p| self.local_proof(&p)) {
                            Some(r) => Some(r),
                            None => continue,
                        },
                        None => None,
                    };
                    let spec = JobSpec::Inner {
                        level: l,
                        index: ix,
                        pd,
                        left,
                        right,
                    };
                    if let Some(t) = ep.tasks.get_mut(i) {
                        t.inner.insert(pos, Slot::Running);
                    }
                    self.start_job(
                        epoch,
                        JobRef::TaskInner { task: *i, pos },
                        Arc::clone(&ep.m),
                        spec,
                    );
                    return true;
                }
            }
        }
        // 4. Checkpoint subtrees of own tasks, left to right.
        for i in &task_ids {
            let Some(t) = ep.tasks.get_mut(i) else {
                continue;
            };
            if !t.committed || t.finished {
                continue;
            }
            let Some(k) = t
                .cps
                .iter()
                .position(|c| c.state == CpState::Todo && c.retry_at <= now)
            else {
                continue;
            };
            let Some((level, index)) = t.cps[k].pos.as_node() else {
                continue;
            };
            t.cps[k].state = CpState::Running;
            self.start_job(
                epoch,
                JobRef::Cp { task: *i, k },
                Arc::clone(&ep.m),
                JobSpec::Subtree { level, index, pd },
            );
            return true;
        }
        false
    }

    // -----------------------------------------------------------------------------------------
    // Status
    // -----------------------------------------------------------------------------------------

    /// A snapshot of the engine's state.
    pub fn status(&self) -> EngineStatus {
        EngineStatus {
            epochs: self
                .epochs
                .values()
                .map(|ep| EpochStatus {
                    epoch: ep.m.epoch(),
                    manifest_id: *ep.m.id(),
                    tasks: ep.m.n_tasks(),
                    tasks_announced: (0..ep.m.n_tasks())
                        .filter(|i| Self::has_proof(ep, ep.m.task(*i)))
                        .count()
                        .try_into()
                        .unwrap_or(u32::MAX),
                    own_tasks: ep.tasks.len(),
                    live_claims: ep.claims.len(),
                    payee_positions: payee_positions(ep.m.tree(), ep.m.task_level(), Pos::Chain)
                        .len(),
                    root_known: Self::has_proof(ep, ep.m.tree().root()),
                    chain_done: ep.chain_done,
                })
                .collect(),
            peers: self.peers.len(),
            running_jobs: self.jobs.len(),
            stored: self.store.len(),
            credits: self.credits.clone(),
            submitted: self.submitted.clone(),
            counters: self.counters,
            book: self.book_len(),
            penalty_reasons: self.penalty_reasons.iter().map(|(r, n)| (*r, *n)).collect(),
        }
    }

    /// Own credited work.
    pub fn credits(&self) -> &[Credit] {
        &self.credits
    }

    /// The current ban score of a peer.
    pub fn ban_score(&mut self, peer: PeerId, now: u64) -> Option<u32> {
        self.peers.get_mut(&peer).map(|p| p.ban.score(now))
    }
}

/// Executes a [`JobSpec`] with a prover (what the runtime does for an [`Action::Prove`]): the
/// proof and, if its position is announced, its announcement stamp at `stamp_work_per_unit`
/// hashes per credited unit, searched with `stamp_threads` threads (D186).
pub fn execute_job(
    prover: &dyn NodeProver,
    chain: &dyn ChainSource,
    manifest: &Manifest,
    spec: &JobSpec,
    stamp_work_per_unit: u64,
    stamp_threads: usize,
) -> Result<JobOutput, ProveError> {
    let stamped = |p: NodeProof| {
        let stamp = announcement_stamp(manifest, &p, stamp_work_per_unit, stamp_threads);
        JobOutput::Node(p, stamp)
    };
    match spec {
        JobSpec::Subtree { level, index, pd } => {
            prove_subtree(prover, manifest, *level, *index, *pd).map(stamped)
        }
        JobSpec::Inner {
            level,
            index,
            pd,
            left,
            right,
        } => prover
            .prove_inner(manifest, *level, *index, left, right.as_deref(), *pd)
            .map(stamped),
        JobSpec::Chain { root } => {
            let prev = chain
                .prev_chain(manifest.epoch())
                .ok_or_else(|| ProveError::Backend("previous chain proof not available".into()))?;
            prover
                .prove_chain(manifest, &prev, root)
                .map(JobOutput::Chain)
        }
    }
}

/// The stamp input and work of announcement `e` of `manifest` at `per_unit` hashes per unit.
fn have_stamp_input<'a>(
    manifest: &'a Manifest,
    e: &'a HaveEntry,
    per_unit: u64,
) -> (StampInput<'a>, u64) {
    let pos = Pos::node(e.level, e.index);
    let units = position_units(manifest.tree(), manifest.task_level(), pos);
    let input = StampInput {
        epoch: manifest.epoch(),
        manifest_id: manifest.id(),
        level: e.level,
        index: e.index,
        rel: e.rel,
        proof_id: &e.proof_id,
        payees: &e.payees,
    };
    (input, stamp::work(units, per_unit))
}

/// `true` if the stamp of announcement `e` of an epoch with `manifest` is valid at
/// `per_unit` hashes per credited unit (06 §6.10.3, D186).
pub fn have_stamp_valid(manifest: &Manifest, e: &HaveEntry, per_unit: u64) -> bool {
    let (input, work) = have_stamp_input(manifest, e, per_unit);
    stamp::verify(&input, e.stamp, work)
}

/// A valid stamp for announcement `e` of an epoch with `manifest` (whatever its `stamp`
/// field holds), searched with one thread.
pub fn have_stamp(manifest: &Manifest, e: &HaveEntry, per_unit: u64) -> Option<u64> {
    let (input, work) = have_stamp_input(manifest, e, per_unit);
    stamp::solve(&input, work, 1)
}

/// The announcement stamp of node proof `p` of `manifest` (D186), or `None` if its position
/// is not announced (below the task level).
pub fn announcement_stamp(
    manifest: &Manifest,
    p: &NodeProof,
    work_per_unit: u64,
    threads: usize,
) -> Option<u64> {
    let pos = p.pos();
    if !manifest.is_announced(pos) {
        return None;
    }
    let units = position_units(manifest.tree(), manifest.task_level(), pos);
    let pid = p.proof_id();
    let input = StampInput {
        epoch: manifest.epoch(),
        manifest_id: manifest.id(),
        level: p.level,
        index: p.index,
        rel: p.rel,
        proof_id: &pid,
        payees: &p.payees,
    };
    stamp::solve(&input, stamp::work(units, work_per_unit), threads)
}
