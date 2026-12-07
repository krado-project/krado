//! The `kd-epoch`-backed prover backend: one epoch's native data and canonical manifest
//! ([`EpochWork`]), and [`Backend`], which implements the overlay's per-node interface
//! (`kd_agg_net::{NodeProver, NodeVerifier, ChainSource, EpochSink}`) with the real D65/D76
//! relations (`kd_epoch::prover::Prover`). The solo scheduler ([`crate::solo`]) uses the same
//! calls, so solo and overlay participants prove, store and verify nodes identically.
//!
//! * **Statements.** The statement of a position comes from the manifest (`D_in`, `D_out`,
//!   `P_E`, `E`, `c`, `d`) and the positional payee digest `Y`, computed natively from the
//!   positional sublist that travels with the proof (04 §4.5.7). Every received or stored node
//!   proof is verified against it before it is used; every proven node is checked against it.
//! * **Leaves** are produced by the native model of `kd-epoch` (packing v1, item execution) from
//!   the epoch's data; a feeder thread streams the leaf witnesses in order and is restarted
//!   when a leaf before its position is asked for (the overlay proves one task at a time).
//! * **Resumability.** Every proven node is written to the [`DiskStore`] under the epoch's
//!   `manifest_id`; a request for a node whose stored proof has the requested payee list
//!   returns it (after verification) instead of proving again.
//! * **Threads.** With `threads_per_job > 0` each proof runs on its own rayon pool of that size
//!   (`jobs` pools); otherwise on the global pool.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use kd_agg_net::manifest::{Digest12, Manifest, ManifestId};
use kd_agg_net::payee::{Payees, Pd, compose, payee_positions, root_pd};
use kd_agg_net::position::Pos;
use kd_agg_net::proof::{
    ChainProof, ChainSource, EpochSink, NodeProof, NodeProver, NodeVerifier, PrevChain, ProveError,
    VerifyError,
};
use kd_consensus::state::EPOCH_SYSTEM_ID;
use kd_core::types::{EpochProof, Proof};
use kd_epoch::native::{EpochData, LeafJob};
use kd_epoch::prover::{Node, Prover};
use kd_epoch::statement::{
    Digest, NodeStatement, PD, PayeeClass, Pd as PdFe, ZERO, elements_n, payee_class, y_chain,
    y_task, y_upper,
};
use kd_epoch::{EpochError, RelationId};

use crate::AggError;
use crate::rpc::{NodeRpc, Submission};
use crate::store::DiskStore;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A 13-element digest of the manifest as circuit elements (D370).
fn dig12(d: &Digest12) -> Digest {
    elements_n::<13>(d.bytes()).unwrap_or(ZERO)
}

/// A `pd` as circuit elements (a wide digest, 13 elements, D338, D369).
pub fn dig8(pd: &Pd) -> PdFe {
    elements_n::<PD>(pd.bytes()).unwrap_or_else(zero8)
}

fn zero8() -> PdFe {
    [ZERO[0]; PD]
}

/// The relation of a node proof at `level` with overlay relation byte `rel`.
pub fn relation_of(level: u8, rel: u8) -> Option<RelationId> {
    if level == 1 {
        let t = kd_agg_net::packing::Template::from_u8(rel)?;
        Some(RelationId::Leaf(kd_epoch::native::packing::template(t)))
    } else if rel == kd_agg_net::consts::REL_INNER && (2..=24).contains(&level) {
        Some(RelationId::Inner(level))
    } else {
        None
    }
}

/// The overlay relation byte of a leaf template.
fn rel_of(t: kd_epoch::leaf::Template) -> u8 {
    kd_epoch::native::packing::pack_template(t).as_u8()
}

// ---------------------------------------------------------------------------------- epoch work

/// Streams the leaf witnesses of one epoch in order.
struct LeafFeed {
    rx: Option<Receiver<Result<LeafJob, EpochError>>>,
    next: u64,
}

/// Leaf witnesses buffered between the feeder and the provers.
const FEED_DEPTH: usize = 2;
/// A request this far ahead of the feeder restarts it there (skipping witness building).
const FEED_SKIP: u64 = 32;

impl LeafFeed {
    fn restart(&mut self, data: &Arc<EpochData>, from: u64) {
        self.rx = None;
        let (tx, rx): (SyncSender<Result<LeafJob, EpochError>>, _) = sync_channel(FEED_DEPTH);
        let data = Arc::clone(data);
        std::thread::spawn(move || {
            let r = kd_epoch::native::replay_from(&data, from, &mut |job| {
                tx.send(Ok(job))
                    .map_err(|_| EpochError::Relation("leaf feed stopped".into()))
            });
            if let Err(e) = r {
                let _ = tx.send(Err(e));
            }
        });
        self.rx = Some(rx);
        self.next = from;
    }

    fn get(&mut self, data: &Arc<EpochData>, i: u64) -> Result<LeafJob, EpochError> {
        if self.rx.is_none() || i < self.next || i >= self.next.saturating_add(FEED_SKIP) {
            self.restart(data, i);
        }
        loop {
            let rx = self
                .rx
                .as_ref()
                .ok_or_else(|| EpochError::Relation("leaf feed".into()))?;
            match rx.recv() {
                Ok(Ok(job)) => {
                    self.next = job.index + 1;
                    if job.index == i {
                        return Ok(job);
                    }
                }
                Ok(Err(e)) => {
                    self.rx = None;
                    return Err(e);
                }
                Err(_) => {
                    self.rx = None;
                    return Err(EpochError::Relation(format!("leaf {i} not produced")));
                }
            }
        }
    }
}

/// One epoch being proven: its native data, the canonical manifest and this participant's
/// `pd` for it.
pub struct EpochWork {
    /// The epoch's native data.
    pub data: Arc<EpochData>,
    /// The canonical manifest (packing v1, `D_j`, `manifest_id`).
    pub manifest: Arc<Manifest>,
    /// This participant's payout destination for the epoch.
    pub pd: Pd,
    /// `n(E)`.
    pub n: u64,
    /// Root level `d(n)`.
    pub d: u32,
    /// Task level.
    pub k_task: u8,
    feed: Mutex<LeafFeed>,
}

impl std::fmt::Debug for EpochWork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EpochWork")
            .field("manifest", &self.manifest)
            .finish_non_exhaustive()
    }
}

impl EpochWork {
    /// Replays the epoch natively (every transition rule) and builds its manifest with the
    /// node's implementation ([`kd_node::node::manifest::manifest_of`], the result of the RPC
    /// `get_epoch_manifest`), which checks that the overlay's packing and positions agree with
    /// the circuits'.
    pub fn new(data: EpochData, pd: Pd) -> Result<Self, AggError> {
        let m = kd_node::node::manifest::manifest_of(&data).map_err(AggError::Response)?;
        Ok(Self {
            k_task: m.manifest.task_level(),
            manifest: Arc::new(m.manifest),
            data: Arc::new(data),
            pd,
            n: m.n,
            d: m.d,
            feed: Mutex::new(LeafFeed { rx: None, next: 0 }),
        })
    }

    /// Epoch number.
    pub fn epoch(&self) -> u64 {
        self.data.epoch
    }

    /// `manifest_id`.
    pub fn id(&self) -> &ManifestId {
        self.manifest.id()
    }

    /// The witness of leaf `i`.
    pub fn leaf(&self, i: u64) -> Result<LeafJob, EpochError> {
        lock(&self.feed).get(&self.data, i)
    }

    /// The `pd` a node at `level` binds (`0^11` below the task level).
    pub fn pd_at(&self, level: u8, pd: &Pd) -> PdFe {
        if level >= self.k_task {
            dig8(pd)
        } else {
            zero8()
        }
    }

    /// `Y` of position `pos` from its positional sublist (04 §4.5.7).
    pub fn y_of(&self, pos: Pos, payees: &Payees) -> Option<Digest> {
        let tree = self.manifest.tree();
        let positions = payee_positions(tree, self.k_task, pos);
        if positions.len() != payees.len() {
            return None;
        }
        let map: BTreeMap<Pos, PdFe> = positions
            .into_iter()
            .zip(payees.pds().iter().map(dig8))
            .collect();
        let rec = |level: u8, index: u32| -> Option<Digest> { self.y_node(&map, level, index) };
        match pos {
            // The chain step binds the root's pd again (04 §4.5.7, D145).
            Pos::Chain => {
                let (l, i) = tree.root().as_node()?;
                Some(y_chain(map.get(&tree.root())?, &rec(l, i)?))
            }
            Pos::Node { level, index } => rec(level, index),
        }
    }

    fn y_node(&self, map: &BTreeMap<Pos, PdFe>, level: u8, index: u32) -> Option<Digest> {
        match payee_class(u32::from(level), self.d) {
            PayeeClass::Below => Some(ZERO),
            PayeeClass::Task => Some(y_task(map.get(&Pos::node(level, index))?)),
            PayeeClass::Upper => {
                let (l, r) = self.manifest.tree().children(level, index)?;
                let (ll, li) = l.as_node()?;
                let yl = self.y_node(map, ll, li)?;
                let yr = match r.and_then(|r| r.as_node()) {
                    Some((rl, ri)) => Some(self.y_node(map, rl, ri)?),
                    None => None,
                };
                Some(y_upper(
                    map.get(&Pos::node(level, index))?,
                    &yl,
                    yr.as_ref(),
                ))
            }
        }
    }

    /// The statement a proof of `(level, index)` with positional sublist `payees` must have.
    pub fn statement(&self, level: u8, index: u32, payees: &Payees) -> Option<NodeStatement> {
        let pos = Pos::node(level, index);
        let st = self.manifest.statement(pos)?;
        Some(NodeStatement {
            d_in: dig12(&st.d_in),
            d_out: dig12(&st.d_out),
            p: dig12(&st.p),
            epoch: st.epoch,
            y: self.y_of(pos, payees)?,
            c: st.leaves,
            d: u32::from(st.depth),
        })
    }
}

// ---------------------------------------------------------------------------------- pools

/// Per-job rayon pools.
struct Pools {
    free: Mutex<Vec<Arc<rayon::ThreadPool>>>,
    cv: Condvar,
    enabled: bool,
}

impl Pools {
    fn new(jobs: usize, threads: usize) -> Result<Self, AggError> {
        let mut free = Vec::new();
        if threads > 0 {
            for _ in 0..jobs.max(1) {
                free.push(Arc::new(
                    rayon::ThreadPoolBuilder::new()
                        .num_threads(threads)
                        .build()
                        .map_err(|e| AggError::Response(format!("thread pool: {e}")))?,
                ));
            }
        }
        Ok(Self {
            enabled: threads > 0,
            free: Mutex::new(free),
            cv: Condvar::new(),
        })
    }

    fn run<T: Send>(&self, f: impl FnOnce() -> T + Send) -> T {
        if !self.enabled {
            return f();
        }
        let pool = {
            let mut g = lock(&self.free);
            loop {
                if let Some(p) = g.pop() {
                    break p;
                }
                g = self.cv.wait(g).unwrap_or_else(PoisonError::into_inner);
            }
        };
        let out = pool.install(f);
        lock(&self.free).push(pool);
        self.cv.notify_one();
        out
    }
}

// ---------------------------------------------------------------------------------- backend

/// What happened to one node (tests, benchmarks, logs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeEvent {
    /// Epoch.
    pub epoch: u64,
    /// Level (0 = chain step).
    pub level: u8,
    /// Index.
    pub index: u32,
    /// Taken from the store instead of proven.
    pub reused: bool,
    /// Wall time of proving (or verifying a stored proof).
    pub time: Duration,
    /// Artifact bytes.
    pub bytes: usize,
}

/// How the backend reaches the node to submit epoch proofs from blocking threads.
#[derive(Clone, Debug)]
pub struct Submitter {
    /// A handle of the runtime the RPC client lives on.
    pub runtime: tokio::runtime::Handle,
    /// The node RPC.
    pub rpc: NodeRpc,
}

/// The real per-node backend.
pub struct Backend {
    prover: Arc<Prover>,
    store: DiskStore,
    works: Mutex<HashMap<ManifestId, Arc<EpochWork>>>,
    /// Chain proofs `C_E` (artifacts) of the current branch, by epoch.
    chains: Mutex<BTreeMap<u64, Vec<u8>>>,
    /// Epochs whose chain proof exists (pending or claimed at the node, or our own).
    chain_known: Mutex<BTreeSet<u64>>,
    pools: Pools,
    submitter: Mutex<Option<Submitter>>,
    events: Mutex<Vec<NodeEvent>>,
}

impl std::fmt::Debug for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backend").finish_non_exhaustive()
    }
}

fn input(e: impl std::fmt::Display) -> ProveError {
    ProveError::Input(e.to_string())
}

fn backend(e: impl std::fmt::Display) -> ProveError {
    ProveError::Backend(e.to_string())
}

impl Backend {
    /// A backend over `prover` with a store, `jobs` concurrent proofs of `threads_per_job`
    /// threads each (0: the global rayon pool).
    pub fn new(
        prover: Arc<Prover>,
        store: DiskStore,
        jobs: usize,
        threads_per_job: usize,
    ) -> Result<Self, AggError> {
        Ok(Self {
            prover,
            store,
            works: Mutex::new(HashMap::new()),
            chains: Mutex::new(BTreeMap::new()),
            chain_known: Mutex::new(BTreeSet::new()),
            pools: Pools::new(jobs, threads_per_job)?,
            submitter: Mutex::new(None),
            events: Mutex::new(Vec::new()),
        })
    }

    /// The prover.
    pub fn prover(&self) -> &Arc<Prover> {
        &self.prover
    }

    /// The store.
    pub fn store(&self) -> &DiskStore {
        &self.store
    }

    /// Sets how epoch proofs are submitted ([`EpochSink`]).
    pub fn set_submitter(&self, s: Submitter) {
        *lock(&self.submitter) = Some(s);
    }

    /// Registers an epoch's work (its manifest is then known to the prover and verifier).
    pub fn add_work(&self, w: Arc<EpochWork>) {
        lock(&self.works).insert(*w.id(), w);
    }

    /// Forgets the work of a manifest.
    pub fn remove_work(&self, id: &ManifestId) {
        lock(&self.works).remove(id);
    }

    /// The work of a manifest.
    pub fn work(&self, id: &ManifestId) -> Option<Arc<EpochWork>> {
        lock(&self.works).get(id).cloned()
    }

    fn work_of(&self, m: &Manifest) -> Result<Arc<EpochWork>, ProveError> {
        self.work(m.id())
            .ok_or_else(|| ProveError::Backend("unknown manifest".into()))
    }

    /// Records a chain proof `C_E` of the current branch (the artifact the chain step of
    /// `E + 1` builds on).
    pub fn set_chain(&self, epoch: u64, artifact: Vec<u8>) {
        lock(&self.chains).insert(epoch, artifact);
    }

    /// Whether the chain proof of `epoch` is known to exist.
    pub fn chain_known(&self, epoch: u64) -> bool {
        lock(&self.chain_known).contains(&epoch)
    }

    /// Marks the chain proof of `epoch` as existing (pending or claimed at the node).
    pub fn mark_chain_known(&self, epoch: u64) {
        lock(&self.chain_known).insert(epoch);
    }

    /// Sets whether the node holds a chain proof of `epoch` (from its current answer: a
    /// pending proof the node lost is no longer known, so the epoch is proven again).
    pub fn set_chain_known(&self, epoch: u64, known: bool) {
        let mut k = lock(&self.chain_known);
        if known {
            k.insert(epoch);
        } else {
            k.remove(&epoch);
        }
    }

    /// The artifact of `C_E`, if known.
    pub fn chain(&self, epoch: u64) -> Option<Vec<u8>> {
        lock(&self.chains).get(&epoch).cloned()
    }

    /// Forgets the chain proofs of `epoch` and later (after a reorganisation), and of epochs
    /// below `below` (claimed long ago).
    pub fn forget_chains(&self, from: u64, below: u64) {
        let mut c = lock(&self.chains);
        let _ = c.split_off(&from);
        *c = c.split_off(&below);
        let mut k = lock(&self.chain_known);
        let _ = k.split_off(&from);
        *k = k.split_off(&below);
    }

    /// Node events so far (and clears them).
    pub fn take_events(&self) -> Vec<NodeEvent> {
        std::mem::take(&mut lock(&self.events))
    }

    fn event(&self, epoch: u64, level: u8, index: u32, reused: bool, t: Instant, bytes: usize) {
        let e = NodeEvent {
            epoch,
            level,
            index,
            reused,
            time: t.elapsed(),
            bytes,
        };
        tracing::info!(
            "epoch {epoch}: node ({level}, {index}) {} in {:.2} s, {bytes} B",
            if reused { "reused" } else { "proven" },
            e.time.as_secs_f64()
        );
        lock(&self.events).push(e);
    }

    /// Decodes and verifies a node proof of `w` against the statement of its position.
    pub fn decode_verified(&self, w: &EpochWork, p: &NodeProof) -> Result<Node, VerifyError> {
        if p.epoch != w.epoch() {
            return Err(VerifyError::Structure("epoch"));
        }
        let id = relation_of(p.level, p.rel).ok_or(VerifyError::Structure("relation"))?;
        let st = w
            .statement(p.level, p.index, &p.payees)
            .ok_or(VerifyError::Payees)?;
        self.prover
            .verify_node(id, &p.artifact, &st.to_elements())
            .map_err(|e| VerifyError::Artifact(e.to_string()))
    }

    /// The stored proof of `(level, index)` with exactly `payees`, if it verifies.
    fn reuse(&self, w: &EpochWork, level: u8, index: u32, payees: &Payees) -> Option<NodeProof> {
        let p = self.store.load_node(w.epoch(), w.id(), level, index)?;
        if p.payees != *payees {
            return None;
        }
        let t = Instant::now();
        match self.decode_verified(w, &p) {
            Ok(_) => {
                self.event(w.epoch(), level, index, true, t, p.artifact.len());
                Some(p)
            }
            Err(e) => {
                tracing::warn!(
                    "epoch {}: stored node ({level}, {index}) invalid ({e}); proving it again",
                    w.epoch()
                );
                self.store.remove_node(w.epoch(), w.id(), level, index);
                None
            }
        }
    }

    /// Whether a stored proof of `(level, index)` exists (not verified).
    pub fn stored(&self, w: &EpochWork, level: u8, index: u32) -> bool {
        self.store
            .load_node(w.epoch(), w.id(), level, index)
            .is_some()
    }

    #[allow(clippy::too_many_arguments)]
    fn finish(
        &self,
        w: &EpochWork,
        level: u8,
        index: u32,
        rel: u8,
        payees: Payees,
        node: &Node,
        t: Instant,
    ) -> Result<NodeProof, ProveError> {
        let expected = w
            .statement(level, index, &payees)
            .ok_or_else(|| input("no statement"))?;
        if node.node_statement() != Some(expected) {
            return Err(ProveError::Backend(format!(
                "node ({level}, {index}): statement differs from the manifest's"
            )));
        }
        let p = NodeProof {
            epoch: w.epoch(),
            level,
            index,
            rel,
            payees,
            artifact: node.bytes.clone(),
        };
        // Work dropped meanwhile (claimed, or another branch) is not stored any more.
        if lock(&self.works).contains_key(w.id())
            && let Err(e) = self.store.save_node(w.id(), &p)
        {
            tracing::warn!("store: {e}");
        }
        self.event(w.epoch(), level, index, false, t, p.artifact.len());
        Ok(p)
    }

    /// Drops the stored children of a stored node below the task level (they are never
    /// served and never needed again).
    pub fn drop_children(&self, w: &EpochWork, level: u8, index: u32) {
        if level <= 1 || level > w.k_task {
            return;
        }
        if let Some((l, r)) = w.manifest.tree().children(level, index) {
            for c in std::iter::once(l).chain(r) {
                if let Some((cl, ci)) = c.as_node() {
                    self.store.remove_node(w.epoch(), w.id(), cl, ci);
                }
            }
        }
    }

    /// Submits a finished epoch proof (`Ok(true)`: the node keeps ours or already has one).
    pub fn submit_epoch(&self, w: &EpochWork, e: &EpochProof) -> Result<bool, String> {
        let s = lock(&self.submitter)
            .clone()
            .ok_or_else(|| "no node to submit to".to_string())?;
        let r = s
            .runtime
            .block_on(s.rpc.submit(e))
            .map_err(|e| e.to_string())?;
        match r {
            Submission::Accepted | Submission::AlreadyPending => {
                self.mark_chain_known(w.epoch());
                Ok(true)
            }
            Submission::Rejected(reason) => Err(reason),
        }
    }

    /// The `EpochProof` of a chain proof.
    pub fn epoch_proof(w: &EpochWork, c: &ChainProof) -> EpochProof {
        EpochProof {
            epoch: c.epoch,
            n_leaves: w.n,
            payees: c.payees.pds().iter().map(|p| *p.bytes()).collect(),
            proof: Proof {
                system_id: EPOCH_SYSTEM_ID,
                bytes: c.artifact.clone(),
            },
        }
    }
}

impl NodeProver for Backend {
    fn prove_leaf(&self, manifest: &Manifest, index: u32, pd: Pd) -> Result<NodeProof, ProveError> {
        let w = self.work_of(manifest)?;
        let pos = Pos::node(1, index);
        let payees = compose(manifest.tree(), w.k_task, pos, None, None, pd)
            .map_err(ProveError::Unprovable)?;
        if let Some(p) = self.reuse(&w, 1, index, &payees) {
            return Ok(p);
        }
        let job = w.leaf(u64::from(index)).map_err(backend)?;
        let rel = rel_of(job.witness.template);
        let pd8 = w.pd_at(1, &pd);
        let t = Instant::now();
        let node = self
            .pools
            .run(|| self.prover.prove_leaf(&job, w.d, &pd8))
            .map_err(backend)?;
        drop(job);
        self.finish(&w, 1, index, rel, payees, &node, t)
    }

    fn prove_inner(
        &self,
        manifest: &Manifest,
        level: u8,
        index: u32,
        left: &NodeProof,
        right: Option<&NodeProof>,
        pd: Pd,
    ) -> Result<NodeProof, ProveError> {
        let w = self.work_of(manifest)?;
        let pos = Pos::node(level, index);
        let (lp, rp) = manifest
            .tree()
            .children(level, index)
            .ok_or_else(|| input("no such inner position"))?;
        if lp != left.pos() || rp != right.map(NodeProof::pos) {
            return Err(input("children at the wrong positions"));
        }
        let payees = compose(
            manifest.tree(),
            w.k_task,
            pos,
            Some(&left.payees),
            right.map(|r| &r.payees),
            pd,
        )
        .map_err(ProveError::Unprovable)?;
        if let Some(p) = self.reuse(&w, level, index, &payees) {
            return Ok(p);
        }
        let l = self.decode_verified(&w, left).map_err(input)?;
        let r = right
            .map(|r| self.decode_verified(&w, r))
            .transpose()
            .map_err(input)?;
        let pd8 = w.pd_at(level, &pd);
        let t = Instant::now();
        let node = self
            .pools
            .run(|| self.prover.prove_inner(level, &l, r.as_ref(), &pd8))
            .map_err(backend)?;
        drop((l, r));
        let p = self.finish(
            &w,
            level,
            index,
            kd_agg_net::consts::REL_INNER,
            payees,
            &node,
            t,
        )?;
        self.drop_children(&w, level, index);
        Ok(p)
    }

    fn prove_chain(
        &self,
        manifest: &Manifest,
        prev: &PrevChain,
        root: &NodeProof,
    ) -> Result<ChainProof, ProveError> {
        let w = self.work_of(manifest)?;
        if root.pos() != manifest.tree().root() {
            return Err(input("not the root"));
        }
        if prev.epoch != w.epoch().checked_sub(1) {
            return Err(input("previous chain proof of the wrong epoch"));
        }
        // The chain step is proven under the root's pd and carries the root's list (D145).
        let pd = root_pd(&root.payees).ok_or_else(|| input("root without a payee list"))?;
        let payees = compose(
            manifest.tree(),
            w.k_task,
            Pos::Chain,
            Some(&root.payees),
            None,
            pd,
        )
        .map_err(ProveError::Unprovable)?;
        let y = w
            .y_of(Pos::Chain, &payees)
            .ok_or_else(|| input("payee list"))?;
        let rn = self.decode_verified(&w, root).map_err(input)?;
        let pn = match prev.epoch {
            None => None,
            Some(e) => Some(
                self.prover
                    .decode_node(
                        if e == 0 {
                            RelationId::Base
                        } else {
                            RelationId::Chain
                        },
                        &prev.artifact,
                    )
                    .map_err(input)?,
            ),
        };
        // C binds the previous boundary to the header record of last(E − 1) in P_E (D86).
        let boundary = match pn {
            Some(_) => Some(
                kd_epoch::native::RecordTree::new(&w.data)
                    .map_err(backend)?
                    .boundary_opening()
                    .ok_or_else(|| backend("no record of last(E − 1) in P_E"))?,
            ),
            None => None,
        };
        let t = Instant::now();
        let node = self
            .pools
            .run(|| {
                self.prover
                    .prove_chain(pn.as_ref(), &rn, boundary.as_ref(), &dig8(&pd))
            })
            .map_err(backend)?;
        let st = node
            .chain_statement()
            .ok_or_else(|| backend("no chain statement"))?;
        if st.epoch != w.epoch() || st.y != y || u64::from(st.n) != w.n || st.d != w.d {
            return Err(backend("chain statement differs from the epoch's"));
        }
        self.event(w.epoch(), 0, 0, false, t, node.bytes.len());
        let c = ChainProof {
            epoch: w.epoch(),
            payees,
            artifact: node.bytes,
        };
        if let Err(e) = self.store.save_chain(w.id(), &Self::epoch_proof(&w, &c)) {
            tracing::warn!("store: {e}");
        }
        lock(&self.chains).insert(w.epoch(), c.artifact.clone());
        Ok(c)
    }
}

impl NodeVerifier for Backend {
    fn verify_artifact(
        &self,
        manifest: &Manifest,
        pos: Pos,
        rel: u8,
        payees: &Payees,
        artifact: &[u8],
    ) -> Result<(), VerifyError> {
        let w = self
            .work(manifest.id())
            .ok_or(VerifyError::Unavailable("unknown manifest"))?;
        let (level, index) = pos.as_node().ok_or(VerifyError::Structure("position"))?;
        let p = NodeProof {
            epoch: manifest.epoch(),
            level,
            index,
            rel,
            payees: payees.clone(),
            artifact: artifact.to_vec(),
        };
        self.decode_verified(&w, &p).map(drop)
    }
}

impl ChainSource for Backend {
    fn prev_chain(&self, epoch: u64) -> Option<PrevChain> {
        match epoch.checked_sub(1) {
            None => Some(PrevChain {
                epoch: None,
                artifact: Vec::new(),
            }),
            Some(e) => self.chain(e).map(|artifact| PrevChain {
                epoch: Some(e),
                artifact,
            }),
        }
    }

    fn has_chain(&self, epoch: u64) -> bool {
        self.chain_known(epoch)
    }
}

impl EpochSink for Backend {
    fn submit(&self, proof: &ChainProof) -> Result<(), String> {
        let w = lock(&self.works)
            .values()
            .find(|w| w.epoch() == proof.epoch)
            .cloned()
            .ok_or_else(|| "unknown epoch".to_string())?;
        let e = Self::epoch_proof(&w, proof);
        if let Err(err) = self.store.save_chain(w.id(), &e) {
            tracing::warn!("store: {err}");
        }
        lock(&self.chains).insert(proof.epoch, proof.artifact.clone());
        self.submit_epoch(&w, &e).map(drop)
    }
}
