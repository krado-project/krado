//! Snapshot sync, network side (05 §5.10, 06 §6.9), and the `HISTORY` body download.
//!
//! A [`Snap`] runs in phases: **headers** (the header chain from every peer, checked like any
//! header, the economic rules on the most-work branch); **proof** (`GetChainProof` of the
//! highest claimed epoch `E*`, verified against the synced headers; lower claimed epochs if no
//! peer has it); **manifest** (`GetSnapshotManifest` from `SNAPSHOT` peers, checked against
//! `state_root(last(E*))` before any chunk is requested); **chunks** (`GetSnapshotChunk` from
//! several peers, at most 64 in flight, each verified against its chunk root on arrival);
//! **fields** (`GetStateFields` for the anchors of
//! the first blocks after the boundary); then
//! the node installs the snapshot and the normal header-first sync downloads the tail with its
//! witnesses. A node that does not need a snapshot (no block above its tip may have pruned
//! witnesses) leaves after the headers phase.
//!
//! Misbehaviour (06 §6.8): a header without valid proof of work or breaking a header rule,
//! an invalid chain proof and a manifest that does not match the PoW-covered state root are
//! invalid data (100); a chunk not matching its root is wrong data (50); unanswered requests
//! cost the timeout score. Withheld data (empty replies) only makes the node ask another peer.
//! A full local bound of the header sync is never the sending peer's fault (audit H-1), and a
//! result of a check that finishes after the sync moved on is ignored (audit L-2).
//!
//! When the sync is needed (05 §5.10 step 2, D91) is decided on the best header chain known:
//! the headers phase decides once every ready peer is done and either two peers are ready or a
//! request timeout has passed (one peer that is new or behind does not decide alone), and only
//! on a chain with the release's minimum chain work (D179); after it, the normal sync
//! re-evaluates the predicate on every header chain it queues and starts a new snapshot sync
//! when a block ahead may have pruned witnesses (audit C-1). Attempts are spaced by
//! `snapshot_retry` (audit M-2, L-3).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use kd_consensus::econ::last_of;
use kd_consensus::imt::{
    NF_LEAF_BYTES, NfLeaf, chunk_len, chunk_root, n_chunks, root_from_chunk_roots,
};
use kd_consensus::sigma::StateVector;
use kd_consensus::state::{ConsensusCrypto, ProofVerifier};
use kd_core::ids;
use kd_core::statement::ChainStatement;
use kd_core::tree::{Frontier, empty_roots};
use kd_core::types::{BlockBody, EpochProof, Header, WideDigest};
use kd_p2p::message::{MAX_BLOCK_DATA_IDS, MAX_HEADERS, MAX_LOCATOR_IDS};
use kd_p2p::snapshot::{ChunkWindow, MAX_CHUNKS_IN_FLIGHT, Sigma, SnapshotChunk, SnapshotManifest};
use kd_p2p::{Message, Services};
use ruint::aliases::U256;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

use super::{Event, HeaderLane, HeaderWire, Manager, PeerId};
use crate::chain::BlockId;
use crate::net::NetNode;
use crate::net::ban;
use crate::net::util::{BoundedSet, check_pow, with_node};
use crate::node::snapdl::TREE_NF;
use crate::node::{NodeError, SnapshotData};

/// Phase of a snapshot sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    /// Not syncing from a snapshot.
    Off,
    /// Downloading the header chain.
    Headers,
    /// Fetching the chain proof of the current candidate epoch.
    Proof,
    /// Fetching the manifest.
    Manifest,
    /// Fetching the nullifier chunks.
    Chunks,
    /// Fetching the state vectors before the boundary.
    Fields,
}

/// A result of a check done off the manager, tagged with the generation of the sync state it
/// belongs to (a result for an earlier candidate or attempt is ignored, audit L-2).
#[derive(Debug)]
pub(crate) struct SnapEvent {
    generation: u64,
    check: SnapCheck,
}

/// Results of checks done off the manager.
#[derive(Debug)]
pub(crate) enum SnapCheck {
    /// A `Headers` batch for the header sync was checked (proof of work included).
    Headers {
        peer: PeerId,
        headers: Vec<Header>,
        works: Vec<U256>,
        error: Option<NodeError>,
        full: bool,
        slot: OwnedSemaphorePermit,
    },
    /// A chain proof was verified.
    Proof {
        peer: PeerId,
        proof: EpochProof,
        /// Boxed: the 58-element chain statement with 52-byte digests (D372) makes this the
        /// largest variant.
        checked: Box<Option<(ChainStatement, bool)>>,
    },
    /// The state part of a manifest was checked.
    Manifest {
        peer: PeerId,
        manifest: Box<SnapshotManifest>,
        ok: bool,
    },
    /// The chunk roots of a manifest were checked against `nf_root`.
    Roots { ok: bool },
    /// A chunk was checked.
    Chunk {
        peer: PeerId,
        index: u32,
        leaves: Vec<NfLeaf>,
        ok: bool,
        slot: OwnedSemaphorePermit,
    },
    /// State vectors were checked.
    Fields {
        peer: PeerId,
        sigmas: Vec<StateVector>,
        ok: Result<bool, NodeError>,
    },
    /// The nullifier chunks kept from before a restart that match their chunk roots (D117).
    Resumed { chunks: Vec<(u32, Vec<NfLeaf>)> },
    /// The snapshot was installed (or refused).
    Installed(Result<(), String>),
}

/// State of a snapshot sync.
#[derive(Debug)]
pub(crate) struct Snap {
    pub(crate) phase: Phase,
    /// Generation: bumped whenever the sync starts, ends or moves to another candidate.
    generation: u64,
    /// When the headers phase started.
    started: Instant,
    /// No new attempt from the normal sync before this (spacing of attempts, audit C-1).
    cooldown_until: Option<Instant>,
    /// No new from-genesis attempt for a disconnected base before this (audit M-2).
    resync_after: Option<Instant>,
    /// Next check of the normal sync's queued header chains ([`AHEAD_CHECK`]).
    next_ahead_check: Option<Instant>,
    last_progress: Instant,
    hdr_inflight: HashMap<PeerId, (Instant, Option<BlockId>)>,
    hdr_checking: HashSet<PeerId>,
    /// Retry a locally deferred reply from a checked cursor, not saved bytes.
    hdr_deferred: HashMap<PeerId, Option<BlockId>>,
    hdr_done: HashSet<PeerId>,
    candidates: VecDeque<u64>,
    epoch: u64,
    tried: HashSet<PeerId>,
    /// Every peer asked for a proof, manifest or fields since the sync started: its late
    /// reply after the sync moved on is not unsolicited (audit L-2).
    asked: HashSet<PeerId>,
    req: Option<(PeerId, Instant)>,
    checking: bool,
    proof: Option<EpochProof>,
    boundary: Option<Header>,
    manifest: Option<Box<SnapshotManifest>>,
    roots: Vec<WideDigest>,
    manifest_peer: Option<PeerId>,
    window: ChunkWindow<PeerId>,
    /// Received work shares the request window's limit, even across generations.
    chunk_jobs: Arc<Semaphore>,
    chunks: BTreeMap<u32, Vec<NfLeaf>>,
    next_chunk: u32,
    retry: VecDeque<u32>,
    no_chunks: HashSet<PeerId>,
    chunk_checking: HashSet<u32>,
    /// Outstanding requests and checks per peer in this generation (at most [`CHUNKS_PER_PEER`]).
    chunk_peers: HashMap<PeerId, usize>,
    /// Recent retired or timed-out routes: peer, epoch, chunk index (D288).
    late_chunks: BoundedSet<(PeerId, u64, u32)>,
    /// Kept chunks are being checked: no chunk requests meanwhile (D117).
    resuming: bool,
    sigmas: Vec<StateVector>,
    installing: bool,
}

/// Chunks requested from one peer at a time (its replies are rate-limited, 06 §6.8).
const CHUNKS_PER_PEER: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkReply {
    Current,
    Late,
    Unsolicited,
}
/// Bodies requested from one `HISTORY` peer at a time.
const HISTORY_PER_PEER: usize = 16;
/// A phase without progress for this many request timeouts moves to the next candidate.
const STALL_TIMEOUTS: u32 = 10;
/// Ready peers whose header chains the headers phase waits for before it decides; with fewer,
/// it decides only after a request timeout (audit C-1).
const DECIDE_PEERS: usize = 2;
/// Interval of the check whether the header chains the normal sync queued call for a snapshot
/// sync (audit C-1).
const AHEAD_CHECK: std::time::Duration = std::time::Duration::from_secs(5);

impl Snap {
    pub(crate) fn new(window: usize) -> Self {
        let limit = window.clamp(1, MAX_CHUNKS_IN_FLIGHT);
        Self {
            phase: Phase::Off,
            generation: 0,
            started: Instant::now(),
            cooldown_until: None,
            resync_after: None,
            next_ahead_check: None,
            last_progress: Instant::now(),
            hdr_inflight: HashMap::new(),
            hdr_checking: HashSet::new(),
            hdr_deferred: HashMap::new(),
            hdr_done: HashSet::new(),
            candidates: VecDeque::new(),
            epoch: 0,
            tried: HashSet::new(),
            asked: HashSet::new(),
            req: None,
            checking: false,
            proof: None,
            boundary: None,
            manifest: None,
            roots: Vec::new(),
            manifest_peer: None,
            window: ChunkWindow::new(limit),
            chunk_jobs: Arc::new(Semaphore::new(limit)),
            chunks: BTreeMap::new(),
            next_chunk: 0,
            retry: VecDeque::new(),
            no_chunks: HashSet::new(),
            chunk_checking: HashSet::new(),
            chunk_peers: HashMap::new(),
            late_chunks: BoundedSet::new(4096),
            resuming: false,
            sigmas: Vec::new(),
            installing: false,
        }
    }

    /// Whether a snapshot sync runs (the normal header-first sync waits meanwhile).
    pub(crate) fn active(&self) -> bool {
        self.phase != Phase::Off
    }

    /// Current context for an untagged wire header request.
    pub(super) fn headers_lane(&self) -> Option<HeaderLane> {
        match self.phase {
            Phase::Off => Some(HeaderLane::Normal(self.generation)),
            Phase::Headers => Some(HeaderLane::Snapshot(self.generation)),
            _ => None,
        }
    }

    pub(super) fn drain_headers(&mut self, peer: PeerId, generation: u64) {
        if self.generation == generation {
            self.hdr_inflight.remove(&peer);
        }
    }

    pub(crate) fn peer_gone(&mut self, peer: PeerId) {
        self.hdr_inflight.remove(&peer);
        self.hdr_deferred.remove(&peer);
        self.hdr_done.remove(&peer);
        if self.req.is_some_and(|(p, _)| p == peer) {
            self.req = None;
        }
        for i in self.window.release_peer(peer) {
            self.retry.push_back(i);
        }
        self.chunk_peers.remove(&peer);
    }

    /// Unanswered requests and delivered jobs share one limit. The latter keep their
    /// permits independently of a candidate's request window.
    fn chunk_room(&self) -> bool {
        self.window.has_room() && self.window.len() < self.chunk_jobs.available_permits()
    }

    fn reserve_chunk(&mut self, index: u32, peer: PeerId, now: std::time::Instant) -> bool {
        if !self.chunk_room()
            || self.chunk_checking.contains(&index)
            || self.chunk_peers.get(&peer).copied().unwrap_or(0) >= CHUNKS_PER_PEER
            || self.late_chunks.contains(&(peer, self.epoch, index))
            || !self.window.reserve(index, peer, now)
        {
            return false;
        }
        *self.chunk_peers.entry(peer).or_insert(0) += 1;
        true
    }

    fn chunk_reply(&mut self, peer: PeerId, epoch: u64, index: u32) -> ChunkReply {
        if self.late_chunks.remove(&(peer, epoch, index)) {
            ChunkReply::Late
        } else if self.phase == Phase::Chunks
            && epoch == self.epoch
            && self
                .window
                .delivered(index, peer, std::time::Instant::now())
        {
            ChunkReply::Current
        } else {
            ChunkReply::Unsolicited
        }
    }

    fn begin_chunk_check(&mut self, index: u32) -> Option<OwnedSemaphorePermit> {
        let slot = Arc::clone(&self.chunk_jobs).try_acquire_owned().ok()?;
        self.chunk_checking.insert(index).then_some(slot)
    }

    fn chunk_done(&mut self, peer: PeerId) {
        if let Some(n) = self.chunk_peers.get_mut(&peer) {
            *n = n.saturating_sub(1);
        }
    }

    fn reset_for_epoch(&mut self, window: usize) {
        let keep_phase = self.phase;
        let candidates = std::mem::take(&mut self.candidates);
        *self = self.next(window);
        self.phase = keep_phase;
        self.candidates = candidates;
    }

    /// A fresh state of the next generation that keeps the spacing of attempts.
    fn next(&self, window: usize) -> Self {
        let mut late_chunks = self.late_chunks.clone();
        for (index, peer) in self.window.outstanding() {
            late_chunks.insert((peer, self.epoch, index));
        }
        Self {
            late_chunks,
            generation: self.generation.wrapping_add(1),
            started: self.started,
            cooldown_until: self.cooldown_until,
            resync_after: self.resync_after,
            next_ahead_check: self.next_ahead_check,
            asked: self.asked.clone(),
            chunk_jobs: Arc::clone(&self.chunk_jobs),
            ..Self::new(window)
        }
    }
}

/// No verdict if preparation did not reach the verifier or if the statement changed.
fn applicable_chain_proof_verdict(
    checked: Option<(ChainStatement, bool)>,
    current: Option<&ChainStatement>,
) -> Option<bool> {
    let (statement, valid) = checked?;
    (current == Some(&statement)).then_some(valid)
}

/// A check result of the given generation for the manager.
fn snap_event(generation: u64, check: SnapCheck) -> Event {
    Event::Snap(Box::new(SnapEvent { generation, check }))
}

/// Whether the headers phase decides now (audit C-1, L-1, D179): never on a header chain below
/// the minimum chain work; otherwise once every ready peer is done and either
/// [`DECIDE_PEERS`] peers are ready or `waited` (a request timeout since the phase started),
/// or when the phase `stalled` (no progress for a while; a peer that only repeats known
/// headers cannot hold it open).
fn headers_phase_decides(
    min_work_ok: bool,
    ready: usize,
    all_done: bool,
    waited: bool,
    stalled: bool,
) -> bool {
    min_work_ok && ((all_done && (ready >= DECIDE_PEERS || waited)) || (stalled && ready > 0))
}

/// The `HISTORY` body download (05 §5.10): bodies at or below the base, from `HISTORY` peers.
#[derive(Debug, Default)]
pub(crate) struct HistoryFetch {
    inflight: HashMap<BlockId, (PeerId, Instant)>,
    /// Requests that timed out: late replies are still used, not penalised.
    late: HashSet<(PeerId, BlockId)>,
    /// Peers that answered `BlockNotFound` for a body, and when (not asked again for it
    /// before [`crate::net::sync::NOT_FOUND_RETRY`], D116).
    not_found: HashMap<(PeerId, BlockId), Instant>,
    /// When each peer last delivered a body (a request times out only after that much
    /// silence, audit M-3).
    progress: HashMap<PeerId, Instant>,
}

impl HistoryFetch {
    pub(crate) fn expects(&self, peer: PeerId, id: &BlockId) -> bool {
        self.inflight.get(id).is_some_and(|(p, _)| *p == peer) || self.late.contains(&(peer, *id))
    }

    pub(crate) fn peer_gone(&mut self, peer: PeerId) {
        self.inflight.retain(|_, (p, _)| *p != peer);
        self.not_found.retain(|(p, _), _| *p != peer);
        self.progress.remove(&peer);
    }

    /// `peer` answered the request for `id` (a body or `BlockNotFound`, in time or late): only
    /// its own request is complete; a late reply leaves the request reassigned to another peer
    /// in flight (audit L-6: that peer's on-time reply was then unsolicited).
    pub(crate) fn answered(&mut self, peer: PeerId, id: &BlockId, now: Instant) {
        if self.inflight.get(id).is_some_and(|(p, _)| *p == peer) {
            self.inflight.remove(id);
        }
        self.late.remove(&(peer, *id));
        self.progress.insert(peer, now);
    }

    /// Requests that timed out, `(id, peer)`; their late replies are still used. A request
    /// counts from its sending or from its peer's latest delivery, whichever is later: a slow
    /// peer working through its pipelined bodies is not unresponsive (audit M-3).
    pub(crate) fn expire(&mut self, now: Instant, timeout: Duration) -> Vec<(BlockId, PeerId)> {
        let progress = &self.progress;
        let late: Vec<(BlockId, PeerId)> = self
            .inflight
            .iter()
            .filter(|(_, (p, t))| {
                now.duration_since(progress.get(p).map_or(*t, |d| (*t).max(*d))) > timeout
            })
            .map(|(id, (p, _))| (*id, *p))
            .collect();
        for (id, p) in &late {
            self.inflight.remove(id);
            if self.late.len() > 4096 {
                self.late.clear();
            }
            self.late.insert((*p, *id));
        }
        late
    }
}

/// Checks the state part of a manifest for boundary `b` (06 §6.9): `σ` against the header's
/// `state_root`, the frontier against `note_root`, the queue against `cbq_root`, `n_chunks`.
fn manifest_state_ok<C: ConsensusCrypto>(
    c: &C,
    b: u64,
    header: &Header,
    m: &SnapshotManifest,
) -> bool {
    let Some(st) = &m.state else {
        return false;
    };
    let Ok(sigma) = StateVector::decode(st.sigma.as_bytes()) else {
        return false;
    };
    if sigma.root(c, b) != header.state_root {
        return false;
    }
    let Some(f) = Frontier::from_left_siblings(sigma.note_count, &st.frontier) else {
        return false;
    };
    if f.root(c, &empty_roots(c)) != sigma.note_root {
        return false;
    }
    match kd_consensus::cbq::CoinbaseQueue::from_snapshot(c, b, &st.stale, &st.queue) {
        Some(q) if q.root() == sigma.cbq_root => {}
        _ => return false,
    }
    u64::from(m.n_chunks) == n_chunks(sigma.nf_count)
}

/// Whether nullifier chunk `index` with `leaves` matches its root (06 §6.9).
fn nf_chunk_ok<C: ConsensusCrypto>(
    c: &C,
    nf_count: u64,
    index: u32,
    root: &WideDigest,
    leaves: &[NfLeaf],
) -> bool {
    chunk_len(nf_count, u64::from(index)) == Some(leaves.len() as u64)
        && chunk_root(c, leaves).as_ref() == Some(root)
}

/// Encoding of a kept nullifier chunk: `n × (value ‖ next)`.
fn encode_nf_chunk(leaves: &[NfLeaf]) -> Vec<u8> {
    leaves.iter().flat_map(NfLeaf::encode).collect()
}

fn decode_nf_chunk(b: &[u8]) -> Option<Vec<NfLeaf>> {
    if b.is_empty() || !b.len().is_multiple_of(NF_LEAF_BYTES) {
        return None;
    }
    b.chunks_exact(NF_LEAF_BYTES).map(NfLeaf::decode).collect()
}

fn manifest_sigma(m: &SnapshotManifest) -> Option<StateVector> {
    m.state
        .as_ref()
        .and_then(|s| StateVector::decode(s.sigma.as_bytes()).ok())
}

impl<N: NetNode> Manager<N> {
    /// Focus the actual wire/async-verdict path on an already requested Fields reply. This
    /// does not skip the production root check or create a usable snapshot manifest/proof.
    #[cfg(test)]
    pub(super) fn test_fields_context(&mut self, peer: PeerId, boundary: Header) {
        self.snap = self.snap.next(self.snap_window());
        self.snap.phase = Phase::Fields;
        self.snap.boundary = Some(boundary);
        self.snap.req = Some((peer, Instant::now()));
        self.snap.asked.insert(peer);
        self.snap.tried.insert(peer);
        self.test_fields_checks = 0;
        self.test_snapshot_install_attempts = 0;
    }

    fn snap_window(&self) -> usize {
        self.cfg.snapshot_chunks_in_flight
    }

    /// Starts a snapshot sync with its headers phase (from the main tip, or from genesis when
    /// the base was disconnected).
    pub(super) async fn snap_start(&mut self, from_genesis: bool) {
        match with_node(&self.node, move |n| n.begin_header_sync(from_genesis)).await {
            Some(Ok(())) => {}
            Some(Err(error)) => {
                tracing::warn!("local header-sync initialization failed: {error}");
                return;
            }
            None => return,
        }
        self.snap = self.snap.next(self.snap_window());
        self.snap.phase = Phase::Headers;
        self.snap.started = Instant::now();
        self.snap.asked.clear();
        tracing::info!(from_genesis, "header sync for a possible snapshot sync");
        for peer in self.ready_peers() {
            self.snap_request_headers(peer, None).await;
        }
    }

    /// Ends the snapshot sync; the normal header-first sync takes over. The normal sync does
    /// not start another one before `snapshot_retry` (audit C-1).
    async fn snap_finish(&mut self) {
        self.snap = self.snap.next(self.snap_window());
        self.snap.cooldown_until = Some(Instant::now() + self.cfg.snapshot_retry);
        let _ = with_node(&self.node, |n| n.end_header_sync()).await;
        self.check_tip().await;
        for peer in self.ready_peers() {
            self.send_get_headers(peer, None).await;
        }
    }

    /// A peer became ready during a snapshot sync.
    pub(super) async fn snap_on_ready(&mut self, peer: PeerId) {
        if self.snap.phase == Phase::Headers {
            self.snap_request_headers(peer, None).await;
        }
    }

    async fn snap_request_headers(&mut self, peer: PeerId, from: Option<BlockId>) {
        let Some(lane @ HeaderLane::Snapshot(_)) = self.snap.headers_lane() else {
            return;
        };
        if self
            .peers
            .get(&peer)
            .is_none_or(|p| p.header_wire.is_some())
            || self.snap.hdr_inflight.contains_key(&peer)
            || self.snap.hdr_checking.contains(&peer)
        {
            return;
        }
        if self.verification_paused(peer) {
            self.snap.hdr_deferred.remove(&peer);
            self.snap.hdr_done.insert(peer);
            return;
        }
        // `from` only if still held (a branch evicted for room is not named, audit H-1).
        let locator = with_node(&self.node, move |n| {
            n.sync_locator_from(from, MAX_LOCATOR_IDS)
        })
        .await
        .unwrap_or_default();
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
            self.snap.hdr_inflight.insert(peer, (now, from));
            self.snap.hdr_done.remove(&peer);
            if self.snap.hdr_deferred.remove(&peer).is_some() {
                self.snap.last_progress = now;
            }
        }
    }

    /// A `Headers` reply for the header sync.
    pub(super) fn snap_on_headers(&mut self, peer: PeerId, hs: Vec<Header>) {
        let Some((_, from)) = self.snap.hdr_inflight.remove(&peer) else {
            return;
        };
        if hs.is_empty() || self.verification_paused(peer) {
            self.snap.hdr_done.insert(peer);
            return;
        }
        let Ok(slot) = Arc::clone(&self.header_slots).try_acquire_owned() else {
            self.snap.hdr_deferred.insert(peer, from);
            return;
        };
        let full = hs.len() == MAX_HEADERS;
        for i in 1..hs.len() {
            if hs[i].prev_id != ids::block_id(&hs[i - 1]) {
                self.misbehave(peer, ban::BAD_HEADERS, "headers are not a chain");
                return;
            }
        }
        self.snap.hdr_checking.insert(peer);
        let node = Arc::clone(&self.node);
        let pow = Arc::clone(&self.pow);
        let sem = Arc::clone(&self.verify_sem);
        let events = self.events_tx.clone();
        let generation = self.snap.generation;
        tokio::spawn(async move {
            let hs_c = hs.clone();
            let r = with_node(&node, move |n| n.sync_header_jobs(&hs_c)).await;
            let (skip, mut jobs, mut error) = match r {
                Some(Ok((skip, jobs))) => (skip, jobs, None),
                Some(Err((i, e))) => {
                    // The valid prefix is still used.
                    let pre = hs.get(..i).unwrap_or(&[]).to_vec();
                    let again = with_node(&node, move |n| n.sync_header_jobs(&pre)).await;
                    match again {
                        Some(Ok((skip, jobs))) => (skip, jobs, Some(e)),
                        _ => (0, Vec::new(), Some(e)),
                    }
                }
                None => (0, Vec::new(), Some(NodeError::Corrupt)),
            };
            if let Err((i, e)) = check_pow(jobs.clone(), pow, sem).await {
                jobs.truncate(i);
                error = Some(e);
            }
            let works = jobs
                .iter()
                .map(crate::node::PowJob::work)
                .collect::<Vec<_>>();
            let headers = hs.into_iter().skip(skip).take(works.len()).collect();
            let _ = events
                .send(snap_event(
                    generation,
                    SnapCheck::Headers {
                        peer,
                        headers,
                        works,
                        error,
                        full,
                        slot,
                    },
                ))
                .await;
        });
    }

    /// Results of the checks done off the manager; those of an earlier generation are stale
    /// and ignored (the state they were for is gone, audit L-2).
    pub(super) async fn on_snap_event(&mut self, ev: SnapEvent) {
        if ev.generation != self.snap.generation {
            tracing::debug!("stale snapshot-sync check result ignored");
            return;
        }
        match ev.check {
            SnapCheck::Headers {
                peer,
                headers,
                works,
                error,
                full,
                slot: _slot,
            } => {
                self.snap_headers_checked(peer, headers, works, error, full)
                    .await
            }
            SnapCheck::Proof {
                peer,
                proof,
                checked,
            } => self.snap_proof_checked(peer, proof, *checked).await,
            SnapCheck::Manifest { peer, manifest, ok } => {
                self.snap_manifest_checked(peer, manifest, ok).await;
            }
            SnapCheck::Roots { ok } => self.snap_roots_checked(ok).await,
            SnapCheck::Chunk {
                peer,
                index,
                leaves,
                ok,
                slot,
            } => self.snap_chunk_checked(peer, index, leaves, ok, slot).await,
            SnapCheck::Fields { peer, sigmas, ok } => {
                self.snap_fields_checked(peer, sigmas, ok).await;
            }
            SnapCheck::Resumed { chunks } => self.snap_resumed(chunks).await,
            SnapCheck::Installed(r) => self.snap_installed(r).await,
        }
    }

    async fn snap_headers_checked(
        &mut self,
        peer: PeerId,
        headers: Vec<Header>,
        works: Vec<U256>,
        error: Option<NodeError>,
        full: bool,
    ) {
        self.snap.hdr_checking.remove(&peer);
        if self.snap.phase != Phase::Headers {
            return;
        }
        match &error {
            Some(NodeError::BadHeader("insufficient proof of work")) => {
                self.verification_failed(peer);
                self.misbehave(
                    peer,
                    ban::INVALID_BLOCK,
                    "header without valid proof of work",
                );
            }
            Some(NodeError::BadHeader(_)) => {
                self.misbehave(peer, ban::INVALID_BLOCK, "invalid header");
            }
            // Headers on a branch marked invalid: a chain that does not connect (06 §6.8).
            Some(NodeError::Chain(_)) => {
                self.misbehave(peer, ban::BAD_HEADERS, "headers on an invalid branch");
            }
            Some(NodeError::Orphan) => {
                self.misbehave(peer, ban::BAD_HEADERS, "headers do not connect");
            }
            // A full local bound (`HeaderSyncFull`) or a local failure is not the peer's fault.
            Some(e) => tracing::debug!(peer, "synced headers not used: {e}"),
            None => {}
        }
        let last = headers.last().map(ids::block_id);
        let mut added = 0;
        if !headers.is_empty() {
            let r = with_node(&self.node, move |n| n.sync_add_headers(&headers, &works))
                .await
                .unwrap_or_default();
            if r.invalid_at.is_some() {
                self.misbehave(peer, ban::INVALID_BLOCK, "header breaks a header rule");
            }
            if r.added > 0 {
                self.snap.last_progress = Instant::now();
            }
            added = r.added;
        }
        // A full batch that added nothing (known headers only) ends this peer's part: it
        // cannot hold the phase open by repeating them (audit L-1).
        if full && error.is_none() && added > 0 && self.peers.contains_key(&peer) {
            self.snap_request_headers(peer, last).await;
        } else {
            self.snap.hdr_done.insert(peer);
        }
        self.snap_maybe_decide(false).await;
    }

    /// End of the headers phase: every ready peer said it has nothing more (or, with
    /// `timeout`, no progress for a while): choose the epoch to sync from, or none.
    async fn snap_maybe_decide(&mut self, stalled: bool) {
        if self.snap.phase != Phase::Headers
            || !self.snap.hdr_checking.is_empty()
            || (!self.snap.hdr_deferred.is_empty() && self.header_slots.available_permits() == 0)
        {
            return;
        }
        let ready = self.ready_peers();
        let all_done = !ready.is_empty() && ready.iter().all(|p| self.snap.hdr_done.contains(p));
        let waited = self.snap.started.elapsed() >= self.cfg.request_timeout;
        if !(all_done || stalled) {
            return;
        }
        let min_work_ok = with_node(&self.node, |n| n.header_sync_has_min_work())
            .await
            .unwrap_or(false);
        if !headers_phase_decides(min_work_ok, ready.len(), all_done, waited, stalled) {
            if !min_work_ok && stalled {
                // Below the release's minimum chain work (D179): no decision on this chain;
                // ask every peer again (new peers may have the real chain).
                tracing::info!(
                    "the synced header chain has less than the minimum chain work: waiting \
                     for peers with more"
                );
                self.snap.hdr_done.clear();
                self.snap.last_progress = Instant::now();
                for peer in ready {
                    self.snap_request_headers(peer, None).await;
                }
            }
            return;
        }
        let Some((cands, resync)) =
            with_node(&self.node, |n| (n.snapshot_candidates(), n.needs_resync())).await
        else {
            return;
        };
        if cands.is_empty() {
            if resync {
                tracing::warn!("recovery blocked: no eligible snapshot for the disconnected base");
            } else {
                tracing::info!("headers synced; no snapshot needed");
            }
            self.snap_finish().await;
            return;
        }
        tracing::info!(
            ?cands,
            "headers synced; syncing from a chain proof and snapshot"
        );
        self.snap.candidates = cands.into();
        self.snap_next_epoch().await;
    }

    /// Moves to the next candidate epoch (its chain proof first); without one, gives up the
    /// snapshot sync (05 §5.10 step 2: sync from genesis by step 4 alone).
    async fn snap_next_epoch(&mut self) {
        let Some(e) = self.snap.candidates.pop_front() else {
            if with_node(&self.node, |n| n.needs_resync()).await == Some(true) {
                tracing::warn!(
                    "recovery blocked: no usable proof and snapshot for the disconnected base"
                );
            } else {
                tracing::warn!("no usable chain proof and snapshot: syncing without one for now");
            }
            self.snap_retry_at = Some(Instant::now() + self.cfg.snapshot_retry);
            self.snap_finish().await;
            return;
        };
        let w = self.snap_window();
        self.snap.reset_for_epoch(w);
        self.snap.epoch = e;
        self.snap.phase = Phase::Proof;
        self.snap.last_progress = Instant::now();
        self.snap_next_proof().await;
    }

    /// Ready peers not tried yet in this step, those with `prefer` first.
    fn snap_pick(&self, prefer: Services) -> Option<PeerId> {
        let mut cands: Vec<(bool, PeerId)> = self
            .peers
            .iter()
            .filter(|(id, p)| p.ready && !self.snap.tried.contains(id))
            .map(|(id, p)| (!p.services.contains(prefer), *id))
            .collect();
        cands.sort_unstable();
        cands.first().map(|c| c.1)
    }

    async fn snap_next_proof(&mut self) {
        let Some(peer) = self.snap_pick(Services::SNAPSHOT) else {
            Box::pin(self.snap_next_epoch()).await;
            return;
        };
        self.snap.tried.insert(peer);
        self.snap.asked.insert(peer);
        if self.send(peer, Message::GetChainProof(self.snap.epoch)) {
            self.snap.req = Some((peer, Instant::now()));
        }
    }

    /// A `ChainProof` reply.
    pub(super) async fn snap_on_chain_proof(
        &mut self,
        peer: PeerId,
        epoch: u64,
        proof: Option<EpochProof>,
    ) {
        if self.snap.phase != Phase::Proof
            || self.snap.req.is_none_or(|(p, _)| p != peer)
            || epoch != self.snap.epoch
            || self.snap.checking
        {
            // A late reply of a peer asked before is not penalised (06 §6.8).
            if !self.snap.asked.contains(&peer) {
                self.misbehave(peer, ban::UNSOLICITED, "unsolicited chain proof");
            }
            return;
        }
        self.snap.req = None;
        // The `kd-core` decoder already checked the layout (leaf count, `P(n_leaves)` payees).
        let Some(e) = proof else {
            self.snap_next_proof().await;
            return;
        };
        self.snap.checking = true;
        let node = Arc::clone(&self.node);
        let sem = Arc::clone(&self.verify_sem);
        let events = self.events_tx.clone();
        let generation = self.snap.generation;
        tokio::spawn(async move {
            let e2 = e.clone();
            let r = with_node(&node, move |n| {
                n.sync_chain_statement(&e2)
                    .map(|st| (st, n.verifier_handle()))
            })
            .await;
            let checked = match r {
                Some(Ok((st, v))) => match sem.acquire_owned().await {
                    Ok(_permit) => {
                        let e3 = e.clone();
                        tokio::task::spawn_blocking(move || {
                            let ok = v.verify_epoch(&st, &e3.proof);
                            (st, ok)
                        })
                        .await
                        .ok()
                    }
                    Err(_) => None,
                },
                _ => None,
            };
            let _ = events
                .send(snap_event(
                    generation,
                    SnapCheck::Proof {
                        peer,
                        proof: e,
                        checked: Box::new(checked),
                    },
                ))
                .await;
        });
    }

    async fn snap_proof_checked(
        &mut self,
        peer: PeerId,
        proof: EpochProof,
        checked: Option<(ChainStatement, bool)>,
    ) {
        self.snap.checking = false;
        if self.snap.phase != Phase::Proof || proof.epoch != self.snap.epoch {
            return;
        }
        if checked.is_none() {
            self.snap_next_proof().await;
            return;
        }
        let Some((current, proof)) = with_node(&self.node, move |n| {
            (n.sync_chain_statement(&proof).ok(), proof)
        })
        .await
        else {
            return;
        };
        let Some(ok) = applicable_chain_proof_verdict(checked, current.as_ref()) else {
            tracing::debug!("snapshot proof statement changed during checking");
            self.snap_next_proof().await;
            return;
        };
        if !ok {
            self.misbehave(peer, ban::INVALID_PROOF, "invalid chain proof");
            self.snap_next_proof().await;
            return;
        }
        let evaluated = with_node(&self.node, move |n| {
            let installed = n.install_prefix_proof(&proof);
            (installed, proof)
        })
        .await;
        let Some((installed, proof)) = evaluated else {
            return;
        };
        match installed {
            Ok(true) => {
                tracing::info!(
                    epoch = self.snap.epoch,
                    "retained covering proof without a snapshot"
                );
                self.snap_finish().await;
                return;
            }
            Ok(false) => {}
            Err(error) => {
                tracing::debug!(%error, "local prefix proof not installed");
                Box::pin(self.snap_next_epoch()).await;
                return;
            }
        }
        let p = self.params.clone();
        let Some(b) = last_of(&p, self.snap.epoch) else {
            Box::pin(self.snap_next_epoch()).await;
            return;
        };
        let boundary = match with_node(&self.node, move |n| n.sync_header_at(b)).await {
            Some(Ok(boundary)) => boundary,
            Some(Err(error)) => {
                tracing::warn!("local snapshot boundary lookup failed: {error}");
                return;
            }
            None => return,
        };
        let Some(boundary) = boundary else {
            Box::pin(self.snap_next_epoch()).await;
            return;
        };
        tracing::info!(epoch = self.snap.epoch, peer, "chain proof verified");
        self.snap.proof = Some(proof);
        self.snap.boundary = Some(boundary);
        self.snap.phase = Phase::Manifest;
        self.snap.tried.clear();
        self.snap.last_progress = Instant::now();
        self.snap_next_manifest().await;
    }

    async fn snap_next_manifest(&mut self) {
        // Later pages come from the peer that sent the first one.
        let peer = match self.snap.manifest_peer {
            Some(p) if self.peers.contains_key(&p) => Some(p),
            _ => {
                self.snap.manifest_peer = None;
                self.snap.manifest = None;
                self.snap.roots.clear();
                self.snap_pick(Services::SNAPSHOT)
            }
        };
        let Some(peer) = peer else {
            // No peer serves this snapshot: try a lower claimed epoch.
            Box::pin(self.snap_next_epoch()).await;
            return;
        };
        self.snap.tried.insert(peer);
        self.snap.asked.insert(peer);
        let start = u32::try_from(self.snap.roots.len()).unwrap_or(u32::MAX);
        if self.send(
            peer,
            Message::GetSnapshotManifest {
                epoch: self.snap.epoch,
                start,
            },
        ) {
            self.snap.req = Some((peer, Instant::now()));
        }
    }

    /// A `SnapshotManifest` reply.
    pub(super) async fn snap_on_manifest(&mut self, peer: PeerId, m: Box<SnapshotManifest>) {
        let start = u32::try_from(self.snap.roots.len()).unwrap_or(u32::MAX);
        if self.snap.phase != Phase::Manifest
            || self.snap.req.is_none_or(|(p, _)| p != peer)
            || m.epoch != self.snap.epoch
            || m.start != start
            || self.snap.checking
        {
            if !self.snap.asked.contains(&peer) {
                self.misbehave(peer, ban::UNSOLICITED, "unsolicited snapshot manifest");
            }
            return;
        }
        self.snap.req = None;
        let Some(boundary) = self.snap.boundary.clone() else {
            return;
        };
        if m.is_unavailable() || m.block_id != ids::block_id(&boundary) {
            // Not kept by this peer, or a snapshot of another chain: ask another peer.
            self.snap.manifest_peer = None;
            self.snap_next_manifest().await;
            return;
        }
        if start > 0 && m.chunk_roots.is_empty() {
            // A later page must carry at least one root while some are missing.
            self.misbehave(peer, ban::INVALID_BLOCK, "empty manifest page");
            self.snap.manifest_peer = None;
            self.snap_next_manifest().await;
            return;
        }
        if start > 0 {
            // A later page: the same snapshot, more roots.
            if self
                .snap
                .manifest
                .as_ref()
                .is_none_or(|x| x.n_chunks != m.n_chunks)
            {
                self.misbehave(peer, ban::INVALID_BLOCK, "inconsistent manifest pages");
                self.snap.manifest_peer = None;
                self.snap_next_manifest().await;
                return;
            }
            self.snap.roots.extend_from_slice(&m.chunk_roots);
            self.snap_manifest_progress().await;
            return;
        }
        self.snap.checking = true;
        let node = Arc::clone(&self.node);
        let events = self.events_tx.clone();
        let b = boundary.height;
        let generation = self.snap.generation;
        tokio::spawn(async move {
            let c = with_node(&node, |n| n.crypto_handle()).await;
            let (ok, m) = match c {
                Some(c) => tokio::task::spawn_blocking(move || {
                    let ok = manifest_state_ok(&*c, b, &boundary, &m);
                    (ok, m)
                })
                .await
                .unwrap_or((false, Box::new(SnapshotManifest::unavailable(0, 0)))),
                None => (false, m),
            };
            let _ = events
                .send(snap_event(
                    generation,
                    SnapCheck::Manifest {
                        peer,
                        manifest: m,
                        ok,
                    },
                ))
                .await;
        });
    }

    async fn snap_manifest_checked(&mut self, peer: PeerId, m: Box<SnapshotManifest>, ok: bool) {
        self.snap.checking = false;
        if self.snap.phase != Phase::Manifest {
            return;
        }
        if !ok {
            // A manifest for a block on our chain that does not match its state root.
            self.misbehave(
                peer,
                ban::INVALID_BLOCK,
                "snapshot manifest does not match state_root",
            );
            self.snap.manifest_peer = None;
            self.snap_next_manifest().await;
            return;
        }
        self.snap.manifest_peer = Some(peer);
        self.snap.roots = m.chunk_roots.clone();
        self.snap.manifest = Some(m);
        self.snap.last_progress = Instant::now();
        self.snap_manifest_progress().await;
    }

    /// Requests the next page of chunk roots, or checks them all against `nf_root`.
    async fn snap_manifest_progress(&mut self) {
        let Some(m) = &self.snap.manifest else {
            return;
        };
        if (self.snap.roots.len() as u64) < u64::from(m.n_chunks) {
            self.snap_next_manifest().await;
            return;
        }
        let Some(sigma) = manifest_sigma(m) else {
            return;
        };
        self.snap.checking = true;
        let roots = self.snap.roots.clone();
        let node = Arc::clone(&self.node);
        let events = self.events_tx.clone();
        let generation = self.snap.generation;
        tokio::spawn(async move {
            let c = with_node(&node, |n| n.crypto_handle()).await;
            let ok = match c {
                Some(c) => tokio::task::spawn_blocking(move || {
                    root_from_chunk_roots(&*c, &roots) == Some(sigma.nf_root)
                })
                .await
                .unwrap_or(false),
                None => false,
            };
            let _ = events
                .send(snap_event(generation, SnapCheck::Roots { ok }))
                .await;
        });
    }

    async fn snap_roots_checked(&mut self, ok: bool) {
        self.snap.checking = false;
        if self.snap.phase != Phase::Manifest {
            return;
        }
        if !ok {
            if let Some(p) = self.snap.manifest_peer.take() {
                self.misbehave(p, ban::INVALID_BLOCK, "chunk roots do not give nf_root");
            }
            self.snap_next_manifest().await;
            return;
        }
        tracing::info!(chunks = self.snap.roots.len(), "snapshot manifest verified");
        self.snap.phase = Phase::Chunks;
        self.snap.tried.clear();
        self.snap.last_progress = Instant::now();
        self.snap_resume();
    }

    /// Checks the chunks kept from an interrupted download of this snapshot (D117) before
    /// any chunk is requested.
    fn snap_resume(&mut self) {
        let (Some(boundary), Some(sigma)) = (self.snap.boundary.as_ref(), self.snap_sigma()) else {
            return;
        };
        let (epoch, block) = (self.snap.epoch, ids::block_id(boundary));
        let roots = self.snap.roots.clone();
        self.snap.resuming = true;
        let node = Arc::clone(&self.node);
        let events = self.events_tx.clone();
        let generation = self.snap.generation;
        tokio::spawn(async move {
            let kept = with_node(&node, move |n| {
                (n.snapshot_download_begin(epoch, &block), n.crypto_handle())
            })
            .await;
            let chunks = match kept {
                Some((kept, c)) if !kept.is_empty() => tokio::task::spawn_blocking(move || {
                    let mut chunks = Vec::new();
                    for (tree, index, data) in kept {
                        if tree != TREE_NF {
                            continue;
                        }
                        let Some(leaves) = decode_nf_chunk(&data) else {
                            continue;
                        };
                        let ok = roots
                            .get(usize::try_from(index).unwrap_or(usize::MAX))
                            .is_some_and(|r| nf_chunk_ok(&*c, sigma.nf_count, index, r, &leaves));
                        if ok {
                            chunks.push((index, leaves));
                        }
                    }
                    chunks
                })
                .await
                .unwrap_or_default(),
                _ => Vec::new(),
            };
            let _ = events
                .send(snap_event(generation, SnapCheck::Resumed { chunks }))
                .await;
        });
    }

    async fn snap_resumed(&mut self, chunks: Vec<(u32, Vec<NfLeaf>)>) {
        if self.snap.phase != Phase::Chunks || !self.snap.resuming {
            return;
        }
        self.snap.resuming = false;
        if !chunks.is_empty() {
            tracing::info!(
                kept = chunks.len(),
                "resuming the snapshot download with kept chunks"
            );
        }
        for (i, leaves) in chunks {
            self.snap.chunks.insert(i, leaves);
        }
        self.snap.last_progress = Instant::now();
        self.snap_chunks_progress().await;
    }

    /// After a nullifier chunk: the state vectors once every chunk is there, else more
    /// requests.
    async fn snap_chunks_progress(&mut self) {
        if self.snap.chunks.len() == self.snap.roots.len() {
            tracing::info!(chunks = self.snap.chunks.len(), "snapshot chunks verified");
            self.snap.phase = Phase::Fields;
            self.snap.tried.clear();
            self.snap.last_progress = Instant::now();
            self.snap_next_fields().await;
        } else {
            self.snap_fill_chunks();
        }
    }

    /// Requests chunks while the window has room, spread over the `SNAPSHOT` peers.
    fn snap_fill_chunks(&mut self) {
        if self.snap.phase != Phase::Chunks || self.snap.resuming {
            return;
        }
        let total = u32::try_from(self.snap.roots.len()).unwrap_or(u32::MAX);
        let mut sources: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(id, p)| {
                p.ready
                    && p.zone == super::Zone::Clearnet
                    && p.services.contains(Services::SNAPSHOT)
                    && !self.snap.no_chunks.contains(id)
            })
            .map(|(id, _)| *id)
            .collect();
        sources.sort_unstable();
        if sources.is_empty() {
            return;
        }
        let mut k = 0usize;
        let mut deferred = Vec::new();
        while self.snap.chunk_room() {
            // A source with room for both requests and verification work.
            let mut free: Vec<PeerId> = sources
                .iter()
                .copied()
                .filter(|p| self.snap.chunk_peers.get(p).copied().unwrap_or(0) < CHUNKS_PER_PEER)
                .collect();
            if free.is_empty() {
                break;
            }
            let index = match self.snap.retry.pop_front() {
                Some(i) => i,
                None if self.snap.next_chunk < total => {
                    self.snap.next_chunk += 1;
                    self.snap.next_chunk - 1
                }
                None => break,
            };
            if self.snap.chunks.contains_key(&index) || self.snap.chunk_checking.contains(&index) {
                continue;
            }
            free.retain(|p| {
                !self
                    .snap
                    .late_chunks
                    .contains(&(*p, self.snap.epoch, index))
            });
            if free.is_empty() {
                // No unambiguous route for this index. Try other chunks first, but
                // keep the amount of deferred scanning per tick bounded.
                deferred.push(index);
                if deferred.len() == MAX_CHUNKS_IN_FLIGHT {
                    break;
                }
                continue;
            }
            let peer = free[usize::try_from(index).unwrap_or(0).wrapping_add(k) % free.len()];
            k += 1;
            if !self
                .snap
                .reserve_chunk(index, peer, std::time::Instant::now())
            {
                self.snap.retry.push_front(index);
                break;
            }
            if !self.send(
                peer,
                Message::GetSnapshotChunk {
                    epoch: self.snap.epoch,
                    index,
                },
            ) {
                self.snap.window.complete(index, peer);
                self.snap.chunk_done(peer);
                self.snap.retry.push_back(index);
                break;
            }
        }
        self.snap.retry.extend(deferred);
    }

    /// A `SnapshotChunk` reply.
    pub(super) fn snap_on_chunk(&mut self, peer: PeerId, c: SnapshotChunk) {
        match self.snap.chunk_reply(peer, c.epoch, c.index) {
            ChunkReply::Current => {}
            ChunkReply::Late => return,
            ChunkReply::Unsolicited => {
                self.misbehave(peer, ban::UNSOLICITED, "unsolicited snapshot chunk");
                return;
            }
        }
        if c.leaves.is_empty() {
            self.snap.chunk_done(peer);
            // The peer does not serve it (or no slot): ask the others.
            self.snap.no_chunks.insert(peer);
            self.snap.retry.push_back(c.index);
            self.snap_fill_chunks();
            return;
        }
        let Some(root) = self
            .snap
            .roots
            .get(usize::try_from(c.index).unwrap_or(usize::MAX))
            .copied()
        else {
            self.snap.chunk_done(peer);
            return;
        };
        let index = c.index;
        let Some(slot) = self.snap.begin_chunk_check(index) else {
            // The earlier request reserved room. If the local slot is unavailable,
            // retry without treating this as a verdict against the peer.
            self.snap.chunk_done(peer);
            self.snap.retry.push_back(index);
            return;
        };
        let count = self
            .snap
            .manifest
            .as_ref()
            .and_then(|m| manifest_sigma(m))
            .map_or(0, |s| s.nf_count);
        let leaves: Vec<NfLeaf> = c
            .leaves
            .into_iter()
            .map(|l| NfLeaf {
                value: l.value,
                next: l.next,
            })
            .collect();
        let node = Arc::clone(&self.node);
        let sem = Arc::clone(&self.verify_sem);
        let events = self.events_tx.clone();
        let generation = self.snap.generation;
        tokio::spawn(async move {
            let crypto = with_node(&node, |n| n.crypto_handle()).await;
            let _permit = sem.acquire_owned().await;
            let (ok, leaves) = match crypto {
                Some(cr) => tokio::task::spawn_blocking(move || {
                    let ok = chunk_len(count, u64::from(index)) == Some(leaves.len() as u64)
                        && chunk_root(&*cr, &leaves) == Some(root);
                    (ok, leaves)
                })
                .await
                .unwrap_or((false, Vec::new())),
                None => (false, leaves),
            };
            let _ = events
                .send(snap_event(
                    generation,
                    SnapCheck::Chunk {
                        peer,
                        index,
                        leaves,
                        ok,
                        slot,
                    },
                ))
                .await;
        });
    }

    async fn snap_chunk_checked(
        &mut self,
        peer: PeerId,
        index: u32,
        leaves: Vec<NfLeaf>,
        ok: bool,
        slot: OwnedSemaphorePermit,
    ) {
        if !self.snap.chunk_checking.remove(&index) {
            return;
        }
        self.snap.chunk_done(peer);
        if self.snap.phase != Phase::Chunks {
            return;
        }
        if ok {
            // Kept across restarts (D117).
            let data = encode_nf_chunk(&leaves);
            let _ = with_node(&self.node, move |n| {
                n.snapshot_download_keep(TREE_NF, index, &data);
            })
            .await;
            self.snap.chunks.insert(index, leaves);
            self.snap.last_progress = Instant::now();
        } else {
            drop(leaves);
            self.misbehave(
                peer,
                ban::WRONG_DATA,
                "snapshot chunk does not match its root",
            );
            self.snap.no_chunks.insert(peer);
            self.snap.retry.push_back(index);
        }
        drop(slot);
        if self.snap.phase == Phase::Chunks {
            self.snap_chunks_progress().await;
        }
    }

    fn snap_sigma(&self) -> Option<StateVector> {
        self.snap.manifest.as_ref().and_then(|m| manifest_sigma(m))
    }

    /// The number of state vectors before the boundary that the anchors need.
    fn snap_fields_len(&self) -> u64 {
        let b = self.snap.boundary.as_ref().map_or(0, |h| h.height);
        self.params.anchor_window.min(b)
    }

    async fn snap_next_fields(&mut self) {
        let k = self.snap_fields_len();
        if k == 0 {
            self.snap_install().await;
            return;
        }
        let b = self.snap.boundary.as_ref().map_or(0, |h| h.height);
        let first = match with_node(&self.node, move |n| n.sync_header_at(b - k)).await {
            Some(Ok(first)) => first,
            Some(Err(error)) => {
                tracing::warn!("local snapshot anchor lookup failed: {error}");
                return;
            }
            None => return,
        };
        let Some(first) = first else {
            return;
        };
        let Some(peer) = self.snap_pick(Services::SNAPSHOT) else {
            Box::pin(self.snap_next_epoch()).await;
            return;
        };
        self.snap.tried.insert(peer);
        self.snap.asked.insert(peer);
        if self.send(
            peer,
            Message::GetStateFields {
                block_id: ids::block_id(&first),
                n: u16::try_from(k).unwrap_or(u16::MAX),
            },
        ) {
            self.snap.req = Some((peer, Instant::now()));
        }
    }

    /// A `StateFields` reply.
    pub(super) fn snap_on_fields(&mut self, peer: PeerId, block_id: BlockId, sigmas: Vec<Sigma>) {
        if self.snap.phase != Phase::Fields
            || self.snap.req.is_none_or(|(p, _)| p != peer)
            || self.snap.checking
        {
            if !self.snap.asked.contains(&peer) {
                self.misbehave(peer, ban::UNSOLICITED, "unsolicited state fields");
            }
            return;
        }
        self.snap.req = None;
        let k = self.snap_fields_len();
        let b = self.snap.boundary.as_ref().map_or(0, |h| h.height);
        let svs: Vec<StateVector> = sigmas
            .iter()
            .filter_map(|s| StateVector::decode(s.as_bytes()).ok())
            .collect();
        self.snap.checking = true;
        let node = Arc::clone(&self.node);
        let events = self.events_tx.clone();
        let generation = self.snap.generation;
        tokio::spawn(async move {
            let read = with_node(&node, move |n| -> Result<_, NodeError> {
                let first = n.sync_header_at(b - k)?.ok_or(NodeError::Corrupt)?;
                if ids::block_id(&first) != block_id {
                    return Ok(None);
                }
                let mut roots = Vec::new();
                for height in b - k..b {
                    let header = n.sync_header_at(height)?.ok_or(NodeError::Corrupt)?;
                    roots.push(header.state_root);
                }
                Ok(Some((roots, n.crypto_handle())))
            })
            .await;
            let ok = match read {
                Some(Ok(Some((roots, crypto)))) if svs.len() as u64 == k => {
                    let values = svs.clone();
                    tokio::task::spawn_blocking(move || {
                        values
                            .iter()
                            .zip(&roots)
                            .enumerate()
                            .all(|(index, (state, root))| {
                                state.root(&*crypto, b - k + index as u64) == *root
                            })
                    })
                    .await
                    .map_err(|_| NodeError::Corrupt)
                }
                Some(Err(error)) => Err(error),
                Some(Ok(_)) => Ok(false),
                None => Err(NodeError::Corrupt),
            };
            let _ = events
                .send(snap_event(
                    generation,
                    SnapCheck::Fields {
                        peer,
                        sigmas: svs,
                        ok,
                    },
                ))
                .await;
        });
    }

    async fn snap_fields_checked(
        &mut self,
        peer: PeerId,
        sigmas: Vec<StateVector>,
        ok: Result<bool, NodeError>,
    ) {
        #[cfg(test)]
        {
            self.test_fields_checks += 1;
        }
        self.snap.checking = false;
        if self.snap.phase != Phase::Fields {
            return;
        }
        let ok = match ok {
            Ok(ok) => ok,
            Err(error) => {
                tracing::warn!("local snapshot state-root lookup failed: {error}");
                return;
            }
        };
        if !ok {
            if sigmas.len() as u64 == self.snap_fields_len() {
                self.misbehave(
                    peer,
                    ban::INVALID_BLOCK,
                    "state vectors do not match state_root",
                );
            }
            self.snap_next_fields().await;
            return;
        }
        self.snap.sigmas = sigmas;
        self.snap_install().await;
    }

    async fn snap_install(&mut self) {
        #[cfg(test)]
        {
            self.test_snapshot_install_attempts += 1;
        }
        if self.snap.installing {
            return;
        }
        let (Some(m), Some(proof)) = (self.snap.manifest.take(), self.snap.proof.take()) else {
            self.snap_finish().await;
            return;
        };
        let roots = std::mem::take(&mut self.snap.roots);
        let Some(parts) = m
            .state
            .as_ref()
            .and_then(|s| crate::node::boundary::parts_of(s, roots))
        else {
            self.snap_finish().await;
            return;
        };
        let leaves: Vec<NfLeaf> = std::mem::take(&mut self.snap.chunks)
            .into_values()
            .flatten()
            .collect();
        let data = SnapshotData {
            epoch: self.snap.epoch,
            proof,
            parts,
            leaves,
            sigmas: std::mem::take(&mut self.snap.sigmas),
        };
        self.snap.installing = true;
        let node = Arc::clone(&self.node);
        let events = self.events_tx.clone();
        let generation = self.snap.generation;
        tokio::spawn(async move {
            let r = with_node(&node, move |n| n.install_snapshot(data))
                .await
                .unwrap_or(Err(NodeError::Corrupt))
                .map_err(|e| e.to_string());
            let _ = events
                .send(snap_event(generation, SnapCheck::Installed(r)))
                .await;
        });
    }

    async fn snap_installed(&mut self, r: Result<(), String>) {
        match r {
            Ok(()) => tracing::info!(epoch = self.snap.epoch, "synced from a state snapshot"),
            // Refuse without publishing, for example if a local HISTORY verdict now
            // excludes this path, the state no longer matches, or storage failed. Retry
            // later (audit L-3). A local fault is not a verdict about the peer.
            Err(e) => {
                tracing::error!("state snapshot refused after verification: {e}");
                self.snap_retry_at = Some(Instant::now() + self.cfg.snapshot_retry);
            }
        }
        self.snap_finish().await;
    }

    /// The D91 predicate (05 §5.10 step 2) on the most-work header chain the normal sync
    /// queued (audit C-1): a node that decided against a snapshot on an incomplete header
    /// chain (a first peer that was new, behind or lying), or that fell behind while running,
    /// learns of blocks ahead whose witnesses honest nodes pruned only here. Then it starts a
    /// snapshot sync, whose headers phase decides on the whole chain. Checked at most every
    /// [`AHEAD_CHECK`], and not before `snapshot_retry` after the last attempt.
    async fn snap_check_ahead(&mut self, now: Instant) {
        if self.snap.next_ahead_check.is_some_and(|t| now < t)
            || self.snap.cooldown_until.is_some_and(|t| now < t)
        {
            return;
        }
        self.snap.next_ahead_check = Some(now + AHEAD_CHECK);
        let Some(top) = self.download.best_top() else {
            return;
        };
        let (best_h, proven, top_id) = (top.height, top.epochs_proven, ids::block_id(top));
        let tip = self.tip.1;
        let deep_h = best_h.saturating_sub(self.params.prune_depth);
        // A deep header at or below the tip claims epochs that end below the tip.
        if deep_h <= tip {
            return;
        }
        let Some(deep_claimed) = self
            .download
            .queued_ancestor(&top_id, deep_h)
            .map(|h| h.epochs_proven)
        else {
            return;
        };
        let info = with_node(&self.node, |n| -> Result<_, NodeError> {
            let (id, _) = n.tip();
            Ok((
                n.header(&id)?.map_or(0, |header| header.epochs_proven),
                n.base().map(|base| base.epoch),
            ))
        })
        .await;
        let (tip_claimed, base_epoch) = match info {
            Some(Ok(info)) => info,
            Some(Err(error)) => {
                tracing::warn!("local snapshot-predicate header lookup failed: {error}");
                return;
            }
            None => return,
        };
        if crate::node::headersync::snapshot_needed(
            &self.params,
            tip,
            tip_claimed,
            base_epoch,
            proven,
            deep_claimed,
        ) {
            tracing::info!(
                tip,
                ahead = best_h,
                "blocks ahead may have pruned witnesses: syncing from a snapshot"
            );
            self.snap_start(false).await;
        }
    }

    /// Housekeeping of the snapshot sync (timeouts, resync, decisions).
    pub(super) async fn snap_tick(&mut self) {
        let now = Instant::now();
        let timeout = self.cfg.request_timeout;
        if !self.snap.active() {
            if !self.cfg.snapshot_sync {
                return;
            }
            if with_node(&self.node, |n| n.needs_resync())
                .await
                .unwrap_or(false)
            {
                // A from-genesis attempt at most every `snapshot_retry` (audit M-2: a failed
                // one started again on every tick, re-verifying the whole header chain).
                if self.snap.resync_after.is_none_or(|t| t <= now) {
                    tracing::warn!("the best chain forks below the snapshot base: syncing again");
                    self.snap.resync_after = Some(now + self.cfg.snapshot_retry);
                    self.snap_retry_at = None;
                    self.snap_start(true).await;
                }
            } else if self.snap_retry_at.is_some_and(|t| t <= now) {
                self.snap_retry_at = None;
                self.snap_start(false).await;
            } else {
                self.snap_check_ahead(now).await;
            }
            return;
        }
        // HISTORY can discard a rejected staging root. Advance the network generation
        // instead of waiting for peers to extend a header tree that is no longer open.
        // Successful installation also closes the tree; wait for its result in that case.
        if !self.snap.installing
            && with_node(&self.node, |n| n.header_sync_best().is_none()).await == Some(true)
        {
            self.snap_finish().await;
            return;
        }
        // Header requests.
        let slow: Vec<PeerId> = self
            .snap
            .hdr_inflight
            .iter()
            .filter(|(_, (since, _))| now.duration_since(*since) > timeout)
            .map(|(p, _)| *p)
            .collect();
        for p in slow {
            self.snap.hdr_inflight.remove(&p);
            if self.snap.phase == Phase::Headers {
                self.snap.hdr_done.insert(p);
                self.misbehave(p, ban::TIMEOUT, "headers request timed out");
            }
        }
        if self.snap.phase == Phase::Headers {
            let mut slots = self.header_slots.available_permits();
            if slots != 0 {
                let retry: Vec<_> = self
                    .snap
                    .hdr_deferred
                    .iter()
                    .map(|(p, f)| (*p, *f))
                    .collect();
                for (peer, from) in retry {
                    self.snap_request_headers(peer, from).await;
                    if !self.snap.hdr_deferred.contains_key(&peer) {
                        slots -= 1;
                        if slots == 0 {
                            break;
                        }
                    }
                }
            }
            let stalled = self.snap.last_progress.elapsed() > timeout.saturating_mul(2);
            self.snap_maybe_decide(stalled).await;
            return;
        }
        // A phase without progress for long (peers withhold the data): the next candidate.
        if !self.snap.installing
            && now.duration_since(self.snap.last_progress) > timeout.saturating_mul(STALL_TIMEOUTS)
        {
            tracing::warn!(phase = ?self.snap.phase, "snapshot sync stalled: next candidate");
            self.snap_next_epoch().await;
            return;
        }
        // Single requests (proof, manifest, fields): timed out, or lost (the peer left or the
        // request could not be queued).
        let timed_out = self
            .snap
            .req
            .filter(|(_, t)| now.duration_since(*t) > timeout);
        if let Some((p, _)) = timed_out {
            self.snap.req = None;
            self.misbehave(p, ban::TIMEOUT, "snapshot request timed out");
        }
        let idle = self.snap.req.is_none() && !self.snap.checking && !self.snap.installing;
        if idle
            && matches!(
                self.snap.phase,
                Phase::Proof | Phase::Manifest | Phase::Fields
            )
        {
            match self.snap.phase {
                Phase::Proof => self.snap_next_proof().await,
                Phase::Manifest => {
                    if timed_out.is_some() {
                        self.snap.manifest_peer = None;
                    }
                    self.snap_next_manifest().await;
                }
                _ => self.snap_next_fields().await,
            }
        }
        if self.snap.phase == Phase::Chunks {
            let mut scored = HashSet::new();
            for (i, p) in self.snap.window.expire(std::time::Instant::now(), timeout) {
                // Once per peer and timeout round (06 §6.8).
                if scored.insert(p) {
                    self.misbehave(p, ban::TIMEOUT, "snapshot chunk timed out");
                }
                self.snap.chunk_done(p);
                self.snap.late_chunks.insert((p, self.snap.epoch, i));
                self.snap.no_chunks.insert(p);
                self.snap.retry.push_back(i);
            }
            if self.snap.window.is_empty() && self.snap.chunk_checking.is_empty() {
                // Every source failed: let them try again.
                self.snap.no_chunks.clear();
            }
            self.snap_fill_chunks();
        }
    }

    // ----- HISTORY download ------------------------------------------------------------------

    /// Requests bodies below the base from `HISTORY` peers and replays what is stored.
    pub(super) async fn history_tick(&mut self) {
        if self.snap.active() || self.cfg.state_only {
            return;
        }
        let now = Instant::now();
        let timeout = self.cfg.request_timeout;
        let mut scored = HashSet::new();
        for (_, p) in self.history.expire(now, timeout) {
            if scored.insert(p) {
                self.misbehave(p, ban::TIMEOUT, "history body timed out");
            }
        }
        let room = self
            .cfg
            .history_in_flight
            .saturating_sub(self.history.inflight.len());
        let max = self.cfg.history_in_flight;
        let wanted = with_node(&self.node, move |n| {
            match n.history_step(256) {
                // Exit before releasing the core lock to RPC or another task. The
                // durable HISTORY check or native-replay intent is retried on startup.
                Err(error @ NodeError::HistoryCorrection { .. }) => {
                    crate::fatal::exit(&error.to_string());
                }
                Err(error) => tracing::debug!(%error, "local HISTORY work will retry"),
                Ok(_) => {}
            }
            n.history_wanted(max)
        })
        .await
        .unwrap_or_default();
        if room == 0 {
            return;
        }
        let mut sources: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, p)| {
                p.ready && p.zone == super::Zone::Clearnet && p.services.contains(Services::HISTORY)
            })
            .map(|(id, _)| *id)
            .collect();
        sources.sort_unstable();
        if sources.is_empty() {
            return;
        }
        let retry = crate::net::sync::NOT_FOUND_RETRY;
        self.history
            .not_found
            .retain(|_, t| now.duration_since(*t) < retry);
        let mut todo: Vec<BlockId> = wanted
            .into_iter()
            .filter(|id| !self.history.inflight.contains_key(id))
            .take(room)
            .collect();
        let busy =
            |h: &HistoryFetch, p: PeerId| h.inflight.values().filter(|(q, _)| *q == p).count();
        for peer in sources {
            if todo.is_empty() {
                break;
            }
            let room = HISTORY_PER_PEER
                .saturating_sub(busy(&self.history, peer))
                .min(MAX_BLOCK_DATA_IDS);
            // Not the bodies this peer said it does not hold (06 §6.7, D116).
            let mut batch = Vec::new();
            todo.retain(|id| {
                if batch.len() < room && !self.history.not_found.contains_key(&(peer, *id)) {
                    batch.push(*id);
                    false
                } else {
                    true
                }
            });
            if batch.is_empty() {
                continue;
            }
            if self.send(peer, Message::GetBlockData(batch.clone())) {
                for id in batch {
                    self.history.inflight.insert(id, (peer, now));
                }
            }
        }
    }

    /// A `BlockNotFound` entry for a `HISTORY` body: another peer is asked at the next tick.
    pub(super) fn history_not_found(&mut self, peer: PeerId, id: &BlockId, now: Instant) {
        self.history.answered(peer, id, now);
        if self.history.not_found.len() > 4096 {
            self.history.not_found.clear();
        }
        self.history.not_found.insert((peer, *id), now);
    }

    /// A `BlockData` reply for the `HISTORY` download.
    pub(super) async fn history_on_block(&mut self, peer: PeerId, id: BlockId, body: BlockBody) {
        self.history.answered(peer, &id, Instant::now());
        let r = with_node(&self.node, move |n| n.put_history_body(&id, &body)).await;
        if let Some(Err(NodeError::BadBody)) = r {
            self.misbehave(
                peer,
                ban::INVALID_BLOCK,
                "history body does not match its header",
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_proof_verdict_requires_the_current_statement() {
        let current = ChainStatement {
            epoch: 1,
            state_root: [0; 52],
            accumulator: [0; 52],
            vk: [0; 52],
            payees: [0; 52],
            n_leaves: 1,
        };
        let stale = ChainStatement {
            epoch: 2,
            ..current
        };
        assert_eq!(applicable_chain_proof_verdict(None, Some(&current)), None);
        assert_eq!(
            applicable_chain_proof_verdict(Some((stale, false)), Some(&current)),
            None
        );
        assert_eq!(
            applicable_chain_proof_verdict(Some((current, true)), None),
            None
        );
        for valid in [false, true] {
            assert_eq!(
                applicable_chain_proof_verdict(Some((current, valid)), Some(&current)),
                Some(valid)
            );
        }
    }

    #[test]
    fn retained_header_results_share_slots_across_peer_and_generation_changes() {
        let slots = Arc::new(Semaphore::new(2));
        let normal = super::super::HeadersChecked {
            peer: 1,
            parent: [0; 48],
            presync_keep: None,
            base_work: U256::ZERO,
            base_height: 0,
            headers: Vec::new(),
            works: Vec::new(),
            error: None,
            full: false,
            slot: Arc::clone(&slots).try_acquire_owned().expect("normal slot"),
        };
        let mut snap = Snap::new(4);
        snap.phase = Phase::Headers;
        snap.hdr_checking.insert(2);
        snap.hdr_deferred.insert(3, Some([3; 48]));
        let previous = snap_event(
            snap.generation,
            SnapCheck::Headers {
                peer: 2,
                headers: Vec::new(),
                works: Vec::new(),
                error: None,
                full: false,
                slot: Arc::clone(&slots)
                    .try_acquire_owned()
                    .expect("snapshot slot"),
            },
        );
        snap.peer_gone(2);
        snap.peer_gone(3);
        assert!(snap.hdr_deferred.is_empty());
        let next = snap.next(4);
        assert_ne!(next.generation, snap.generation);
        drop(snap);
        assert!(slots.try_acquire().is_err());
        drop(previous); // Disposing of a stale result releases its reservation.
        let replacement = slots.try_acquire().expect("replacement slot");
        assert!(slots.try_acquire().is_err());
        drop(normal);
        drop(replacement);
        assert_eq!(slots.available_permits(), 2);
    }

    #[test]
    fn wire_header_reply_never_changes_sync_lane_or_generation() {
        let t = Instant::now();
        let timeout = Duration::from_secs(30);
        let normal = Snap::new(4);
        let first = HeaderWire::new(normal.headers_lane().expect("normal lane"), t, timeout);
        assert!(first.applies(normal.headers_lane(), t + timeout));
        assert!(!first.applies(normal.headers_lane(), t + timeout * 3));

        let mut snapshot = normal.next(4);
        snapshot.phase = Phase::Headers;
        assert!(!first.applies(snapshot.headers_lane(), t));
        let second = HeaderWire::new(snapshot.headers_lane().expect("snapshot lane"), t, timeout);
        assert!(second.applies(snapshot.headers_lane(), t));
        snapshot.hdr_inflight.insert(3, (t, None));
        snapshot.drain_headers(3, normal.generation);
        assert!(snapshot.hdr_inflight.contains_key(&3));
        snapshot.phase = Phase::Manifest;
        assert!(!second.applies(snapshot.headers_lane(), t));
        snapshot.drain_headers(3, snapshot.generation);
        assert!(snapshot.hdr_inflight.is_empty());

        let resumed = snapshot.next(4);
        assert!(!first.applies(resumed.headers_lane(), t));
        assert!(!second.applies(resumed.headers_lane(), t));
    }

    #[test]
    fn received_chunk_keeps_its_slot_until_the_verdict_is_dropped() {
        let now = std::time::Instant::now();
        let mut snap = Snap::new(2);
        assert!(snap.reserve_chunk(0, 1, now));
        assert!(snap.reserve_chunk(1, 1, now));
        assert!(snap.window.delivered(0, 1, now));
        let slot = snap.begin_chunk_check(0).expect("delivered reservation");
        assert!(!snap.reserve_chunk(2, 2, now));
        assert_eq!(snap.chunk_peers.get(&1), Some(&2));

        // Disconnect releases only the unanswered request, not the delivered check.
        snap.peer_gone(1);
        assert_eq!(snap.retry.pop_front(), Some(1));
        assert!(snap.retry.is_empty());
        let result = snap_event(
            snap.generation,
            SnapCheck::Chunk {
                peer: 1,
                index: 0,
                leaves: Vec::new(),
                ok: false,
                slot,
            },
        );
        let mut next = snap.next(2);
        drop(snap);
        assert!(next.reserve_chunk(2, 2, now));
        assert!(!next.reserve_chunk(3, 2, now));
        // A stale result is discarded, including its owned permit.
        drop(result);
        assert!(next.reserve_chunk(3, 2, now));
    }

    #[test]
    fn retired_chunk_route_cannot_complete_a_new_candidate_request() {
        let now = std::time::Instant::now();
        let mut old = Snap::new(4);
        old.phase = Phase::Chunks;
        old.epoch = 9;
        assert!(old.reserve_chunk(0, 1, now));
        old.late_chunks.insert((1, 8, 0));
        let mut next = old.next(4);
        next.phase = Phase::Chunks;
        next.epoch = 9; // Same wire epoch, different candidate manifest.
        assert!(!next.reserve_chunk(0, 1, now));
        assert!(next.reserve_chunk(0, 2, now));
        assert_eq!(next.chunk_reply(1, 7, 0), ChunkReply::Unsolicited);
        assert_eq!(next.chunk_reply(1, 8, 0), ChunkReply::Late);
        assert_eq!(next.chunk_reply(1, 9, 0), ChunkReply::Late);
        assert_eq!(next.window.len(), 1);
        assert_eq!(next.chunk_reply(2, 9, 0), ChunkReply::Current);
        assert!(next.window.is_empty());
        assert!(next.reserve_chunk(0, 1, now));
    }

    #[test]
    fn snapshot_chunk_window_cannot_exceed_the_existing_cap() {
        let snap = Snap::new(usize::MAX);
        assert_eq!(snap.chunk_jobs.available_permits(), MAX_CHUNKS_IN_FLIGHT);
    }

    /// Audit L-6, M-3: a late reply completes only its own request; requests of a peer that
    /// keeps delivering do not expire.
    #[test]
    fn history_requests_are_answered_per_peer_and_expire_on_silence() {
        let t0 = Instant::now();
        let timeout = Duration::from_secs(30);
        let mut h = HistoryFetch::default();
        let (a, b) = ([1; 48], [2; 48]);
        h.inflight.insert(a, (1, t0));
        assert_eq!(
            h.expire(t0 + Duration::from_secs(31), timeout),
            vec![(a, 1)]
        );
        assert!(h.expects(1, &a), "a late reply is still taken");
        // Reassigned to peer 2; peer 1's late reply does not complete peer 2's request.
        h.inflight.insert(a, (2, t0 + Duration::from_secs(31)));
        h.answered(1, &a, t0 + Duration::from_secs(32));
        assert!(h.expects(2, &a), "peer 2's reply is still expected");
        h.answered(2, &a, t0 + Duration::from_secs(33));
        assert!(!h.expects(2, &a) && h.inflight.is_empty());
        // Peer 3 delivers one of two pipelined bodies every 20 s: nothing expires.
        let t = t0 + Duration::from_secs(100);
        h.inflight.insert(a, (3, t));
        h.inflight.insert(b, (3, t));
        h.answered(3, &a, t + Duration::from_secs(20));
        assert!(h.expire(t + Duration::from_secs(40), timeout).is_empty());
        assert_eq!(h.expire(t + Duration::from_secs(51), timeout), vec![(b, 3)]);
    }

    /// Audit L-2, C-1, M-2: a new generation forgets the old one's state but keeps the spacing
    /// of attempts and the peers asked (their late replies are not unsolicited).
    #[test]
    fn a_new_generation_keeps_the_spacing_and_the_peers_asked() {
        let mut s = Snap::new(4);
        s.asked.insert(7);
        s.cooldown_until = Some(Instant::now());
        s.resync_after = Some(Instant::now());
        s.tried.insert(7);
        s.checking = true;
        let n = s.next(4);
        assert_eq!(n.generation, s.generation + 1);
        assert!(n.asked.contains(&7));
        assert_eq!(
            (n.cooldown_until, n.resync_after),
            (s.cooldown_until, s.resync_after)
        );
        assert!(n.tried.is_empty() && !n.checking);
    }

    /// Audit C-1, L-1, D179: when the headers phase decides.
    #[test]
    fn headers_phase_decision() {
        // Never below the minimum chain work.
        assert!(!headers_phase_decides(false, 8, true, true, true));
        // One ready peer that is done (new, behind or lying) does not decide alone at once…
        assert!(!headers_phase_decides(true, 1, true, false, false));
        // … only after a request timeout, or with a second peer.
        assert!(headers_phase_decides(true, 1, true, true, false));
        assert!(headers_phase_decides(true, 2, true, false, false));
        // Peers still sending: no decision, unless the phase stalls (a peer that only repeats
        // known headers cannot hold it open).
        assert!(!headers_phase_decides(true, 3, false, true, false));
        assert!(headers_phase_decides(true, 1, false, false, true));
        assert!(!headers_phase_decides(true, 0, false, true, true));
    }
}
