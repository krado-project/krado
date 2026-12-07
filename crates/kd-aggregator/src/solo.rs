//! The solo scheduler: proves the transition trees of several epochs node by node as early as
//! possible (D70, `docs/design/state-proofs.md` §4.2):
//!
//! * leaves of an epoch as soon as its manifest exists (`last(E)` buried `prove_depth` deep),
//!   in order, also for epochs after the next one to claim;
//! * an inner node as soon as its children are proven;
//! * the chain step `C_E` as soon as the root of `T_E` and `C_{E−1}` (own, pending or claimed)
//!   are known.
//!
//! Priorities for a free job slot: chain steps (the sequential part), then ready inner nodes,
//! then leaves; lower epochs first. Positions whose proof is stored (resumed work) are not
//! proven again; nodes below a stored ancestor are not needed.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kd_agg_net::position::Pos;
use kd_agg_net::proof::{ChainSource, NodeProof, NodeProver, PrevChain, ProveError};
use kd_core::types::EpochProof;

use crate::backend::{Backend, EpochWork};
use crate::store::DiskStore;

/// The result of a successful job.
#[derive(Debug)]
pub(crate) enum JobOk {
    /// A node proof was stored.
    Node,
    /// The epoch proof.
    Chain(Box<EpochProof>),
}

/// One unit of work.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Job {
    /// Leaf `index` of `epoch`.
    Leaf {
        /// Epoch.
        epoch: u64,
        /// Leaf index.
        index: u32,
    },
    /// Inner node `(level, index)` of `epoch`.
    Inner {
        /// Epoch.
        epoch: u64,
        /// Level.
        level: u8,
        /// Index.
        index: u32,
    },
    /// The chain step of `epoch`.
    Chain {
        /// Epoch.
        epoch: u64,
    },
}

impl Job {
    /// Its epoch.
    pub fn epoch(&self) -> u64 {
        match *self {
            Job::Leaf { epoch, .. } | Job::Inner { epoch, .. } | Job::Chain { epoch } => epoch,
        }
    }

    fn pos(&self) -> Option<(u8, u32)> {
        match *self {
            Job::Leaf { index, .. } => Some((1, index)),
            Job::Inner { level, index, .. } => Some((level, index)),
            Job::Chain { .. } => None,
        }
    }
}

/// State of the chain step of one epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainStep {
    /// Not proven.
    Todo,
    /// Being proven.
    Running,
    /// Proven (not yet accepted by the node).
    Proven(Box<EpochProof>),
    /// The node holds our proof (or another one: nothing to do).
    Submitted,
}

/// The scheduling state of one epoch.
#[derive(Debug)]
pub struct SoloEpoch {
    /// The work.
    pub work: Arc<EpochWork>,
    done: BTreeSet<(u8, u32)>,
    running: BTreeSet<(u8, u32)>,
    ready: BTreeSet<(u8, u32)>,
    cursor: u32,
    /// The chain step.
    pub chain: ChainStep,
}

impl SoloEpoch {
    /// The epoch's state, resuming from the stored proofs.
    pub fn new(work: Arc<EpochWork>, store: &DiskStore) -> Self {
        let stored = store.stored_positions(work.epoch(), work.id());
        let chain = match store.load_chain(work.epoch(), work.id()) {
            Some(e) if e.n_leaves == work.n => ChainStep::Proven(Box::new(e)),
            _ => ChainStep::Todo,
        };
        let mut s = Self {
            work,
            done: BTreeSet::new(),
            running: BTreeSet::new(),
            ready: BTreeSet::new(),
            cursor: 0,
            chain,
        };
        let tree = *s.work.manifest.tree();
        for (l, i) in stored {
            if tree.exists(l, i) {
                s.done.insert((l, i));
            }
        }
        let done: Vec<(u8, u32)> = s.done.iter().copied().collect();
        for (l, i) in done {
            s.check_parent(l, i);
        }
        s
    }

    /// Epoch.
    pub fn epoch(&self) -> u64 {
        self.work.epoch()
    }

    /// Number of positions with a proof.
    pub fn done_count(&self) -> usize {
        self.done.len()
    }

    /// Whether the root of `T_E` is proven.
    pub fn root_done(&self) -> bool {
        self.root().is_some_and(|r| self.done.contains(&r))
    }

    fn root(&self) -> Option<(u8, u32)> {
        self.work.manifest.tree().root().as_node()
    }

    /// A position is needed while neither it nor an ancestor is proven (the root also while
    /// the chain step is to be done).
    fn needed(&self, level: u8, index: u32) -> bool {
        let tree = self.work.manifest.tree();
        let (mut l, mut i) = (level, index);
        loop {
            if self.done.contains(&(l, i)) {
                return false;
            }
            match tree.parent(l, i).and_then(|p| p.as_node()) {
                Some((pl, pi)) => (l, i) = (pl, pi),
                None => return true,
            }
        }
    }

    fn children_done(&self, level: u8, index: u32) -> bool {
        let Some((l, r)) = self.work.manifest.tree().children(level, index) else {
            return false;
        };
        let has = |p: Pos| p.as_node().is_some_and(|n| self.done.contains(&n));
        has(l) && r.is_none_or(has)
    }

    fn check_parent(&mut self, level: u8, index: u32) {
        let Some((pl, pi)) = self
            .work
            .manifest
            .tree()
            .parent(level, index)
            .and_then(|p| p.as_node())
        else {
            return;
        };
        if self.children_done(pl, pi) && self.needed(pl, pi) {
            self.ready.insert((pl, pi));
        }
    }

    /// Marks a node proven.
    pub fn complete(&mut self, level: u8, index: u32) {
        self.running.remove(&(level, index));
        self.ready.remove(&(level, index));
        self.done.insert((level, index));
        self.check_parent(level, index);
    }

    /// Returns a job's position to the pool after a failure; `invalid_inputs`: its children
    /// (or root) did not verify and are proven again.
    pub fn failed(&mut self, job: &Job, invalid_inputs: bool) {
        match job.pos() {
            Some((l, i)) => {
                self.running.remove(&(l, i));
                if invalid_inputs && let Some((a, b)) = self.work.manifest.tree().children(l, i) {
                    for c in std::iter::once(a).chain(b).filter_map(|p| p.as_node()) {
                        self.done.remove(&c);
                        self.ready.remove(&c);
                    }
                    self.ready.remove(&(l, i));
                    self.cursor = 0;
                } else if l > 1 {
                    self.ready.insert((l, i));
                } else {
                    self.cursor = self.cursor.min(i);
                }
            }
            None => {
                if invalid_inputs && let Some(r) = self.root() {
                    self.done.remove(&r);
                    self.check_children_ready(r);
                    self.cursor = 0;
                }
                if self.chain == ChainStep::Running {
                    self.chain = ChainStep::Todo;
                }
            }
        }
    }

    fn check_children_ready(&mut self, (l, i): (u8, u32)) {
        if self.children_done(l, i) {
            self.ready.insert((l, i));
        }
    }

    /// The next node job of this epoch (inner nodes before leaves), if any.
    pub fn next_node(&mut self) -> Option<Job> {
        let epoch = self.epoch();
        // Highest ready level first (the critical path).
        let pick = self
            .ready
            .iter()
            .rev()
            .find(|p| !self.running.contains(p))
            .copied();
        if let Some((level, index)) = pick {
            self.ready.remove(&(level, index));
            if !self.needed(level, index) {
                return self.next_node();
            }
            self.running.insert((level, index));
            return Some(Job::Inner {
                epoch,
                level,
                index,
            });
        }
        let n = self.work.manifest.n_leaves();
        while self.cursor < n {
            let i = self.cursor;
            self.cursor += 1;
            if !self.running.contains(&(1, i)) && self.needed(1, i) {
                self.running.insert((1, i));
                return Some(Job::Leaf { epoch, index: i });
            }
        }
        None
    }

    /// Whether node work is left (ready, running or unproven leaves).
    pub fn has_node_work(&self) -> bool {
        !self.running.is_empty()
            || !self.ready.is_empty()
            || self.cursor < self.work.manifest.n_leaves()
    }
}

/// The epochs being proven, by epoch number.
pub type Epochs = BTreeMap<u64, SoloEpoch>;

/// Runs one job (on a blocking thread).
pub(crate) fn run_job(backend: &Backend, w: &EpochWork, job: Job) -> Result<JobOk, ProveError> {
    let m = &w.manifest;
    let load = |level: u8, index: u32, what: &str| {
        backend
            .store()
            .load_node(w.epoch(), w.id(), level, index)
            .ok_or_else(|| ProveError::Input(format!("{what} ({level}, {index}) not stored")))
    };
    match job {
        Job::Leaf { index, .. } => backend.prove_leaf(m, index, w.pd).map(|_| JobOk::Node),
        Job::Inner { level, index, .. } => {
            let (l, r) = m
                .tree()
                .children(level, index)
                .ok_or_else(|| ProveError::Input("no such position".into()))?;
            let node = |p: kd_agg_net::position::Pos| {
                let (cl, ci) = p.as_node().unwrap_or((0, 0));
                load(cl, ci, "child")
            };
            let left = node(l)?;
            let right = r.map(node).transpose()?;
            backend
                .prove_inner(m, level, index, &left, right.as_ref(), w.pd)
                .map(|_| JobOk::Node)
        }
        Job::Chain { .. } => {
            let (rl, ri) = m.tree().root().as_node().unwrap_or((0, 0));
            let root = load(rl, ri, "root")?;
            let prev = backend
                .prev_chain(w.epoch())
                .ok_or_else(|| ProveError::Backend("C_{E-1} is not known".into()))?;
            let c = backend.prove_chain(m, &prev, &root)?;
            Ok(JobOk::Chain(Box::new(Backend::epoch_proof(w, &c))))
        }
    }
}

/// What [`prove_alone`] did.
#[derive(Debug)]
pub struct AloneReport {
    /// Node proofs made (not counting stored ones).
    pub nodes: usize,
    /// Wall time of the transition tree (all node jobs).
    pub tree_time: Duration,
    /// The root of `T_E` (when the whole tree was proven).
    pub root: Option<NodeProof>,
    /// The epoch proof (when `prev` was given and the tree finished).
    pub chain: Option<EpochProof>,
    /// Wall time of the chain step.
    pub chain_time: Duration,
}

/// Proves one epoch with the solo scheduler on `jobs` threads, synchronously (benchmarks,
/// tools): every node of `T_E` (stopping after `max_nodes` proofs if given), then the chain
/// step over `prev` if given.
pub fn prove_alone(
    backend: &Backend,
    work: &Arc<EpochWork>,
    prev: Option<PrevChain>,
    jobs: usize,
    max_nodes: Option<usize>,
) -> Result<AloneReport, ProveError> {
    backend.add_work(work.clone());
    let mut st = SoloEpoch::new(work.clone(), backend.store());
    let t = Instant::now();
    let mut nodes = 0usize;
    let mut started = 0usize;
    std::thread::scope(|scope| -> Result<(), ProveError> {
        let (tx, rx) = std::sync::mpsc::channel::<(Job, Result<JobOk, ProveError>)>();
        let mut running = 0usize;
        loop {
            while running < jobs.max(1) && max_nodes.is_none_or(|m| started < m) {
                let Some(job) = st.next_node() else { break };
                running += 1;
                started += 1;
                let tx = tx.clone();
                let w = work.clone();
                scope.spawn(move || {
                    let _ = tx.send((job, run_job(backend, &w, job)));
                });
            }
            if running == 0 {
                return Ok(());
            }
            let (job, r) = rx
                .recv()
                .map_err(|_| ProveError::Backend("job channel".into()))?;
            running -= 1;
            match (job, r) {
                (Job::Leaf { index, .. }, Ok(_)) => st.complete(1, index),
                (Job::Inner { level, index, .. }, Ok(_)) => st.complete(level, index),
                (_, Ok(_)) => {}
                (_, Err(e)) => {
                    // Let the running jobs finish before failing.
                    while running > 0 && rx.recv().is_ok() {
                        running -= 1;
                    }
                    return Err(e);
                }
            }
            nodes += 1;
        }
    })?;
    let tree_time = t.elapsed();
    let mut report = AloneReport {
        nodes,
        tree_time,
        root: None,
        chain: None,
        chain_time: Duration::ZERO,
    };
    if !st.root_done() {
        return Ok(report);
    }
    let (rl, ri) = work.manifest.tree().root().as_node().unwrap_or((0, 0));
    report.root = backend.store().load_node(work.epoch(), work.id(), rl, ri);
    if let (Some(prev), Some(root)) = (prev, report.root.as_ref()) {
        let t = Instant::now();
        let c = backend.prove_chain(&work.manifest, &prev, root)?;
        report.chain_time = t.elapsed();
        report.chain = Some(Backend::epoch_proof(work, &c));
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use kd_agg_net::payee::{Payees, Pd};
    use kd_epoch::native::synth::{EpochBuilder, SynthBlock, genesis_start};

    /// An empty epoch of 720 blocks: n = 23 BL leaves, d = 6, every leaf a task.
    fn work() -> Arc<EpochWork> {
        let mut e = EpochBuilder::new(0, 720, 100, genesis_start());
        e.fill(|h| SynthBlock::miner(h, 2_000_000));
        Arc::new(EpochWork::new(e.build().unwrap(), Pd::new([5; 52]).unwrap()).unwrap())
    }

    fn drain(s: &mut SoloEpoch) -> Vec<Job> {
        let mut out = Vec::new();
        while let Some(j) = s.next_node() {
            out.push(j);
        }
        out
    }

    #[test]
    fn nodes_become_ready_as_children_complete_and_resume_skips_stored_work() {
        let w = work();
        assert_eq!((w.n, w.d, w.k_task), (23, 6, 1));
        let dir = tempfile::tempdir().unwrap();
        let store = DiskStore::new(dir.path());
        let mut s = SoloEpoch::new(w.clone(), &store);
        // Only leaves at first, each once.
        let leaves = drain(&mut s);
        assert_eq!(leaves.len(), 23);
        assert!(leaves.iter().all(|j| matches!(j, Job::Leaf { .. })));
        // Leaves 0 and 1 done: (2, 0) is ready; leaf 22 done: its padded parent (2, 11) too.
        s.complete(1, 0);
        s.complete(1, 1);
        s.complete(1, 22);
        let next = drain(&mut s);
        assert_eq!(
            next,
            vec![
                Job::Inner {
                    epoch: 0,
                    level: 2,
                    index: 11
                },
                Job::Inner {
                    epoch: 0,
                    level: 2,
                    index: 0
                }
            ]
        );
        // A failed inner node goes back to the ready set; a failure on invalid inputs re-opens
        // its children's leaves.
        s.failed(&next[0], false);
        assert_eq!(s.next_node(), Some(next[0]));
        s.failed(&next[1], true);
        assert_eq!(
            drain(&mut s),
            vec![
                Job::Leaf { epoch: 0, index: 0 },
                Job::Leaf { epoch: 0, index: 1 }
            ]
        );
        assert!(!s.root_done());

        // Resume: a stored (3, 1) covers leaves 4 … 7; the stored root makes everything moot.
        let node = |level: u8, index: u32| NodeProof {
            epoch: 0,
            level,
            index,
            rel: if level == 1 { 2 } else { 4 },
            payees: Payees::none(),
            artifact: vec![1],
        };
        store.save_node(w.id(), &node(3, 1)).unwrap();
        let mut r = SoloEpoch::new(w.clone(), &store);
        let jobs = drain(&mut r);
        assert_eq!(jobs.len(), 19);
        assert!(
            !jobs
                .iter()
                .any(|j| matches!(j, Job::Leaf { index: 4..=7, .. }))
        );
        store.save_node(w.id(), &node(6, 0)).unwrap();
        let mut r = SoloEpoch::new(w, &store);
        assert!(r.root_done());
        assert_eq!(r.next_node(), None);
    }

    #[test]
    fn positional_digests_agree_with_the_circuits() {
        let w = work();
        let tree = w.manifest.tree();
        let positions = kd_agg_net::payee::payee_positions(tree, w.k_task, Pos::Chain);
        let pds: Vec<Pd> = (0..positions.len())
            .map(|i| {
                let mut b = [0u8; 52];
                b[0] = u8::try_from(i % 200).unwrap();
                b[4] = 1;
                Pd::new(b).unwrap()
            })
            .collect();
        let payees = Payees::from_vec(pds.clone()).unwrap();
        let ours = w.y_of(Pos::Chain, &payees).unwrap();
        let dig: Vec<_> = pds.iter().map(crate::backend::dig8).collect();
        assert_eq!(Some(ours), kd_epoch::statement::positional_y(w.n, &dig));
        // And the consensus' digest of the same list.
        let bytes: Vec<[u8; 52]> = pds.iter().map(|p| *p.bytes()).collect();
        assert_eq!(
            kd_consensus::payee::payee_digest(&kd_consensus::crypto::PoseidonCrypto, w.n, &bytes),
            Some(kd_epoch::statement::digest_bytes(&ours))
        );
        // The chain step's Y reuses the root's pd, the list's last entry (D145).
        let (rl, ri) = tree.root().as_node().unwrap();
        assert_eq!(
            Some(ours),
            w.y_of(tree.root(), &payees)
                .map(|r| kd_epoch::statement::y_chain(
                    &crate::backend::dig8(&pds[pds.len() - 1]),
                    &r
                ))
        );
        assert_eq!((rl, ri), (tree.depth(), 0));
        // A wrong-length list has no digest.
        assert!(w.y_of(Pos::Chain, &Payees::none()).is_none());
    }
}
