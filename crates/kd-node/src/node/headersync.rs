//! Snapshot sync, node side (05 §5.10, 06 §6.9): the header chain of a node that is far
//! behind ([`HeaderSync`]), the choice of the chain proof to sync from, and the installation
//! of a verified state snapshot as the node's base ([`NodeCore::install_snapshot`]).
//!
//! Headers are checked like every header (linkage, timestamps, FTL, ASERT target, proof of
//! work by the caller, and the economic header rules 2–5 of 05 §5.4 on the header-derived
//! state of the most-work branch). Several branches may be known; the header state follows the
//! most-work valid one, and a header that breaks an economic rule invalidates its branch.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use kd_consensus::econ::{Econ, EconUndo, last_of};
use kd_consensus::imt::{NfLeaf, NullifierTree, root_from_chunk_roots};
use kd_consensus::params::MTP_WINDOW;
use kd_consensus::payee::payee_digest;
use kd_consensus::sigma::StateVector;
use kd_consensus::state::{
    Boundary, ChainState, ConsensusCrypto, EPOCH_SYSTEM_ID, ProofVerifier, SnapshotParts,
};
use kd_core::field::ID_BYTES;
use kd_core::ids;
use kd_core::statement::ChainStatement;
use kd_core::tree::Frontier;
use kd_core::types::{EpochProof, Header};
use kd_storage::BlockMeta;
use ruint::aliases::U256;

use super::{
    Base, CHECKPOINT_MISMATCH, META_BASE, NodeCore, NodeError, PowHasher, PowJob, STATUS_BELOW_BASE,
};
use crate::chain::{BlockId, HeaderTree};

/// Most headers a header sync keeps beyond what the time since genesis allows (06 §6.8: a
/// header chain cannot be much longer than the ASERT schedule without real work).
const SYNC_SLACK: u64 = 100_000;
/// Header-state undo records kept below the best synced header (audit Q-1); a switch to a
/// branch forking deeper rebuilds the header state from the root.
const ECON_UNDO_KEEP: u64 = 4096;
/// Ids of headers evicted for room that are remembered (a reply attaching to one is not the
/// peer's fault, audit H-1).
const EVICTED_MEMORY: usize = 65_536;
const LOCALLY_INVALID: NodeError =
    NodeError::Snapshot("snapshot chain contains a locally invalid block");

/// The D91 predicate (05 §5.10 step 2): whether a node whose tip is at `tip` (claiming
/// `tip_claimed` epochs; snapshot base epoch `base_epoch`) should sync from a snapshot, given
/// the best header chain ahead: its top header claims `proven` epochs, and its header
/// `PRUNE_DEPTH` below the top claims `deep_claimed`. True if some block above the tip may have
/// pruned witnesses on honest nodes (a claim of its epoch is at least `PRUNE_DEPTH` deep), or a
/// claim above the tip that is `PRUNE_DEPTH` deep and not of the highest claimed epoch, whose
/// epoch proofs honest nodes pruned (D93), cannot be validated without a base covering it.
pub fn snapshot_needed(
    p: &kd_consensus::params::Params,
    tip: u64,
    tip_claimed: u64,
    base_epoch: Option<u64>,
    proven: u64,
    deep_claimed: u64,
) -> bool {
    let pruned_ahead = deep_claimed
        .checked_sub(1)
        .and_then(|e| last_of(p, e))
        .is_some_and(|b| b > tip);
    let proofs_pruned_ahead = deep_claimed > tip_claimed
        && tip_claimed.saturating_add(1) < proven
        && base_epoch.is_none_or(|e| e.saturating_add(1) < deep_claimed);
    pruned_ahead || proofs_pruned_ahead
}

/// The header chain of a snapshot sync.
#[derive(Debug)]
pub struct HeaderSync {
    root: BlockId,
    root_height: u64,
    tree: HeaderTree,
    headers: HashMap<BlockId, Header>,
    /// Header-derived state after `econ_tip`, which follows the tree's best header.
    econ: Econ,
    econ_tip: BlockId,
    econ_undo: HashMap<BlockId, EconUndo>,
    /// `(height, id)` of the undo records, oldest first (pruned to [`ECON_UNDO_KEEP`]).
    econ_undo_order: VecDeque<(u64, BlockId)>,
    /// The header-derived state at the root (to rebuild from after a deep switch).
    root_econ: Econ,
    max_headers: usize,
    /// Rooted at genesis because the base was disconnected (the stored state does not count).
    from_genesis: bool,
    /// The exact live snapshot base a from-genesis recovery is trying to replace (D231).
    recovery_base: Option<Base>,
    /// Headers evicted for room, remembered (bounded) so that a reply attaching to one is
    /// not taken for headers that do not connect.
    evicted: HashSet<BlockId>,
}

impl HeaderSync {
    /// Height and id of the most-work header, and its cumulative work.
    pub fn best(&self) -> (BlockId, u64, U256) {
        let id = self.tree.best();
        let n = self.tree.get(&id);
        (
            id,
            n.map_or(self.root_height, |n| n.height),
            n.map_or(U256::ZERO, |n| n.cumulative_work),
        )
    }

    /// Number of headers held (beyond the root).
    pub fn len(&self) -> usize {
        self.headers.len()
    }

    /// True if no header beyond the root is held.
    pub fn is_empty(&self) -> bool {
        self.headers.is_empty()
    }

    /// True if the header is held (or is the root).
    pub fn contains(&self, id: &BlockId) -> bool {
        *id == self.root || self.headers.contains_key(id)
    }

    /// The header-derived state of the best header chain.
    pub fn econ(&self) -> &Econ {
        &self.econ
    }

    /// Height of the root (the stored block the sync started from).
    pub fn root_height(&self) -> u64 {
        self.root_height
    }

    /// Bounds the headers to `max_headers` (audit H-1): whole side branches, the least work
    /// first, go (never the best chain); returns how many headers were evicted. Their
    /// header-state records go with them.
    fn evict(&mut self) -> usize {
        if self.headers.len() <= self.max_headers {
            return 0;
        }
        // Down to 15/16 of the bound, so that eviction does not run on every batch.
        let target = self.max_headers - self.max_headers / 16;
        let removed = self.tree.evict_side_branches(target.saturating_add(1));
        if self.evicted.len().saturating_add(removed.len()) > EVICTED_MEMORY {
            self.evicted.clear();
        }
        for id in &removed {
            self.headers.remove(id);
            self.econ_undo.remove(id);
            self.evicted.insert(*id);
        }
        removed.len()
    }

    /// One staged header on the selected branch, without materializing the path.
    fn best_staged_header_at(&self, best: &BlockId, height: u64) -> Option<&Header> {
        if height <= self.root_height {
            return None;
        }
        let id = self.tree.ancestor(best, height)?;
        self.headers.get(&id)
    }

    /// The best chain's ids from the root's child up to the best header.
    fn best_path(&self) -> Vec<BlockId> {
        let mut out = Vec::new();
        let mut cur = self.tree.best();
        while cur != self.root {
            out.push(cur);
            match self.headers.get(&cur) {
                Some(h) => cur = h.prev_id,
                None => break,
            }
        }
        out.reverse();
        out
    }
}

/// Result of [`NodeCore::sync_add_headers`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncAdded {
    /// Headers inserted.
    pub added: usize,
    /// Index (into the submitted headers) of a header that broke an economic header rule.
    pub invalid_at: Option<usize>,
    /// Headers of side branches evicted for room (audit H-1).
    pub evicted: usize,
}

/// A verified snapshot, ready to install ([`NodeCore::install_snapshot`]).
#[derive(Clone, Debug)]
pub struct SnapshotData {
    /// The claimed epoch `E*`.
    pub epoch: u64,
    /// Its chain proof.
    pub proof: EpochProof,
    /// The manifest's state part and every chunk root.
    pub parts: SnapshotParts,
    /// Every nullifier leaf of the snapshot, in insertion order.
    pub leaves: Vec<NfLeaf>,
    /// `σ_h` of the blocks `b − k … b − 1` before the boundary `b` (ascending, consecutive;
    /// `k = min(ANCHOR_WINDOW, b)`), for the anchors of the first blocks after it.
    pub sigmas: Vec<StateVector>,
}

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    /// Starts a header sync from the main chain `undo_horizon` below the tip (so that a tip
    /// that peers reorganised away is no obstacle), or from the tip if the header state there
    /// is not kept; with `from_genesis`, from genesis (a node whose base was disconnected,
    /// 05 §5.10).
    pub fn begin_header_sync(&mut self, from_genesis: bool) -> Result<(), NodeError> {
        let (root, econ) = if from_genesis {
            let id = self.tree.genesis();
            let header = self.header(&id)?.ok_or(NodeError::Corrupt)?;
            let econ = Econ::from_headers(self.state.params(), &*self.crypto, &header, [])
                .map_err(|_| NodeError::Corrupt)?;
            (id, econ)
        } else {
            let tip = self.state.tip().clone();
            let height = tip.height.saturating_sub(self.undo_horizon);
            let below = match self.main_id_at(height)? {
                Some(id) => self.econ_at(&id, false)?.map(|econ| (id, econ)),
                None => None,
            };
            below.unwrap_or_else(|| (tip.id, self.state.econ().clone()))
        };
        if self.known_invalid(&self.store.read()?, &root)? {
            return Err(LOCALLY_INVALID);
        }
        let root_height = self.tree.get(&root).ok_or(NodeError::Corrupt)?.height;
        let work = self.cumulative_work(&root).ok_or(NodeError::Corrupt)?;
        let p = self.state.params();
        let elapsed = (self.clock)().saturating_sub(u64::try_from(p.genesis_time).unwrap_or(0));
        let max = (elapsed / 120).saturating_mul(2).saturating_add(SYNC_SLACK);
        self.header_sync = Some(HeaderSync {
            root,
            root_height,
            tree: HeaderTree::with_root(root, root_height, work),
            headers: HashMap::new(),
            root_econ: econ.clone(),
            econ,
            econ_tip: root,
            econ_undo: HashMap::new(),
            econ_undo_order: VecDeque::new(),
            max_headers: usize::try_from(max).unwrap_or(usize::MAX),
            from_genesis,
            recovery_base: if from_genesis { self.base } else { None },
            evicted: HashSet::new(),
        });
        Ok(())
    }

    /// Test hook: bounds the running header sync to `max` headers (the bound from the ASERT
    /// schedule is at least 100 000, too many for a test of the eviction, audit H-1).
    #[doc(hidden)]
    pub fn set_header_sync_limit(&mut self, max: usize) {
        if let Some(s) = self.header_sync.as_mut() {
            s.max_headers = max;
        }
    }

    /// Whether the best synced header chain has at least the minimum chain work of this
    /// release (D179): only then does the header sync decide whether to sync from a snapshot.
    pub fn header_sync_has_min_work(&self) -> bool {
        self.header_sync()
            .is_some_and(|s| s.best().2 >= self.checkpoints.min_work())
    }

    /// [`NodeCore::sync_locator`] preceded by `from` if the header sync still holds it (a
    /// header it evicted for room is not named, audit H-1).
    pub fn sync_locator_from(&self, from: Option<BlockId>, max: usize) -> Vec<BlockId> {
        let mut out: Vec<BlockId> = from
            .filter(|id| self.header_sync().is_some_and(|s| s.contains(id)))
            .into_iter()
            .collect();
        out.extend(self.sync_locator(max));
        out.truncate(max);
        out
    }

    /// The running header sync, excluding an obsolete disconnected-base recovery.
    pub fn header_sync(&self) -> Option<&HeaderSync> {
        self.header_sync.as_ref().filter(|sync| {
            sync.recovery_base
                .is_none_or(|base| self.base == Some(base) && self.needs_resync())
        })
    }

    /// Compare to the current checked view, not the live view at staging time (D297).
    pub(super) fn snapshot_work_improves(&self, sync: &HeaderSync) -> bool {
        let (_, _, work) = sync.best();
        self.tree
            .get(&self.state.tip().id)
            .is_some_and(|live| live.invalid || work > live.cumulative_work)
    }

    /// Do not recover to a branch that still has our live base (D231).
    fn recovery_branch_eligible(&self, sync: &HeaderSync) -> bool {
        let Some(base) = sync.recovery_base else {
            return true;
        };
        let (best, _, _) = sync.best();
        sync.tree
            .ancestor(&best, base.height)
            .is_some_and(|id| id != base.id)
            && self.snapshot_work_improves(sync)
    }

    /// Ends the header sync (its headers are dropped).
    pub fn end_header_sync(&mut self) {
        self.header_sync = None;
    }

    /// A conclusive local block rejection updates both header trees under the node lock
    /// (D222, D256), independent of how the rejection was established.
    pub(super) fn mark_block_invalid(&mut self, id: &BlockId) {
        self.tree.mark_invalid(id);
        let Some(sync) = self.header_sync.as_mut() else {
            return;
        };
        if self.tree.get(&sync.root).is_none_or(|root| root.invalid) {
            // A staging tree cannot choose a branch that diverges below its root.
            self.end_header_sync();
            return;
        }
        if sync.contains(id) {
            sync.tree.mark_invalid(id);
            while self.settle_sync().is_err() {}
        }
    }

    /// Locator of the header sync's best chain (newest first), then the main chain's.
    pub fn sync_locator(&self, max: usize) -> Vec<BlockId> {
        let Some(s) = self.header_sync() else {
            return self.locator(max);
        };
        let mut out = Vec::new();
        let mut cur = s.tree.best();
        let mut step = 1usize;
        while cur != s.root && out.len() + 8 < max {
            out.push(cur);
            for _ in 0..step {
                match s.headers.get(&cur) {
                    Some(h) if cur != s.root => cur = h.prev_id,
                    _ => break,
                }
            }
            if out.len() >= 10 {
                step = step.saturating_mul(2);
            }
        }
        if s.root == self.tree.genesis() {
            // Synced from genesis (the base was disconnected): only the synced chain counts.
            out.push(s.root);
        } else {
            // The root, then the main chain below it (never above: peers must send the
            // headers from the root on, which the sync tree can attach).
            out.push(s.root);
            let root_h = s.root_height;
            for id in self.locator(max.saturating_sub(out.len()).saturating_add(64)) {
                let below = self
                    .tree
                    .get(&id)
                    .is_some_and(|facts| facts.height < root_h);
                if below && !out.contains(&id) {
                    out.push(id);
                }
            }
        }
        out.truncate(max);
        out
    }

    fn sync_header_in(
        &self,
        rows: &kd_storage::Snapshot,
        id: &BlockId,
    ) -> Result<Option<Header>, NodeError> {
        match self
            .header_sync
            .as_ref()
            .and_then(|sync| sync.headers.get(id))
        {
            Some(header) => Ok(Some(header.clone())),
            None => self.headers_in(rows).header(id),
        }
    }

    /// The checks of a `Headers` batch for the header sync except proof of work and the
    /// economic rules: returns how many leading headers are already known and the PoW jobs of
    /// the others (their parent is the root or a header of the sync).
    pub fn sync_header_jobs(
        &self,
        hs: &[Header],
    ) -> Result<(usize, Vec<PowJob>), (usize, NodeError)> {
        let Some(s) = self.header_sync() else {
            return Err((0, NodeError::NoHeaderState));
        };
        let skip = hs
            .iter()
            .take_while(|h| {
                let id = ids::block_id(h);
                s.contains(&id) || (h.height <= s.root_height && self.has_block(&id))
            })
            .count();
        let new = &hs[skip..];
        let Some(first) = new.first() else {
            return Ok((skip, Vec::new()));
        };
        if !s.contains(&first.prev_id) {
            // A branch evicted for room is not the peer's fault (audit H-1).
            if s.evicted.contains(&first.prev_id) {
                return Err((skip, NodeError::HeaderSyncFull));
            }
            return Err((skip, NodeError::Orphan));
        }
        if s.tree.get(&first.prev_id).is_none_or(|n| n.invalid) {
            return Err((
                skip,
                NodeError::Chain(crate::chain::ChainError::InvalidParent),
            ));
        }
        // A chain longer than the ASERT schedule allows is not kept; side branches are
        // bounded by eviction ([`HeaderSync::evict`]). Neither is the sending peer's fault
        // (audit H-1: a full local bound must not get honest peers banned).
        let top = first
            .height
            .saturating_add(new.len() as u64)
            .saturating_sub(1);
        if top.saturating_sub(s.root_height) > s.max_headers as u64 {
            return Err((skip, NodeError::HeaderSyncFull));
        }
        let rows = self
            .store
            .read()
            .map_err(|error| (skip, NodeError::Store(error)))?;
        if self
            .known_invalid(&rows, &first.prev_id)
            .map_err(|error| (skip, error))?
        {
            return Err((skip, LOCALLY_INVALID));
        }
        let initial = self
            .sync_header_in(&rows, &first.prev_id)
            .map_err(|error| (skip, error))?
            .ok_or((skip, NodeError::Orphan))?;
        let mut parent = &initial;
        let mut parent_id = first.prev_id;
        // Median-time-past window of the parent's ancestors.
        let mut ts: VecDeque<u64> = VecDeque::new();
        {
            let mut cur = initial.clone();
            loop {
                ts.push_front(cur.timestamp);
                if ts.len() >= MTP_WINDOW || cur.height == 0 {
                    break;
                }
                match self
                    .sync_header_in(&rows, &cur.prev_id)
                    .map_err(|error| (skip, error))?
                {
                    Some(header) => cur = header,
                    None => break,
                }
            }
        }
        let ftl = u64::try_from(self.state.params().ftl).unwrap_or(0);
        let latest = (self.clock)().saturating_add(ftl);
        let mut ids_new: Vec<BlockId> = Vec::with_capacity(new.len());
        let mut jobs = Vec::with_capacity(new.len());
        for (i, h) in new.iter().enumerate() {
            let k = skip + i;
            if h.prev_id != parent_id || parent.height.checked_add(1) != Some(h.height) {
                return Err((k, NodeError::BadHeader("headers are not a chain")));
            }
            let id = ids::block_id(h);
            if self.known_invalid(&rows, &id).map_err(|error| (k, error))? {
                return Err((k, LOCALLY_INVALID));
            }
            // A header at a checkpoint height must be the checkpoint's block (D179).
            if !self.checkpoints.allows(h.height, &id) {
                return Err((k, CHECKPOINT_MISMATCH));
            }
            let recent: Vec<u64> = ts.iter().copied().collect();
            if kd_consensus::time::check_timestamp(h.timestamp, &recent).is_err() {
                return Err((k, NodeError::BadHeader("timestamp")));
            }
            if h.timestamp > latest {
                return Err((k, NodeError::Future));
            }
            let seed_h = kd_pow::seed_height(h.height);
            let seed = self.sync_ancestor(&first.prev_id, seed_h).or_else(|| {
                usize::try_from(seed_h.checked_sub(first.height)?)
                    .ok()
                    .and_then(|j| ids_new.get(j).copied())
            });
            let Some(seed) = seed else {
                return Err((k, NodeError::BadHeader("seed")));
            };
            jobs.push(PowJob {
                seed: kd_pow::rx_key(&seed),
                blob: h.encode(),
                target: self.target_after(parent),
            });
            ts.push_back(h.timestamp);
            if ts.len() > MTP_WINDOW {
                ts.pop_front();
            }
            parent_id = id;
            ids_new.push(parent_id);
            parent = h;
        }
        Ok((skip, jobs))
    }

    /// Ancestor at `height` of the sync header (or main-chain block) `id`.
    fn sync_ancestor(&self, id: &BlockId, height: u64) -> Option<BlockId> {
        let sync = self.header_sync.as_ref()?;
        let mut current = *id;
        loop {
            if current == sync.root {
                return self.tree.ancestor(&current, height);
            }
            let header = sync.headers.get(&current)?;
            if header.height == height {
                return Some(current);
            }
            if header.height < height {
                return None;
            }
            current = header.prev_id;
        }
    }

    /// Inserts headers that passed [`NodeCore::sync_header_jobs`] and their proof of work
    /// (`works[i]` the work of `hs[i]`), then moves the header-derived state to the most-work
    /// valid header: a header that breaks an economic header rule is invalid with its
    /// descendants.
    pub fn sync_add_headers(&mut self, hs: &[Header], works: &[U256]) -> SyncAdded {
        let mut out = SyncAdded::default();
        let ids_hs: Vec<BlockId> = hs.iter().map(ids::block_id).collect();
        // The network checks PoW outside the node lock. Do not publish across a local
        // verdict that arrived while a batch was being checked, including for unstaged ids.
        // A local verdict or storage error is not a bad-header report against the peer.
        let allowed = (|| -> Result<usize, NodeError> {
            let Some(sync) = self.header_sync() else {
                return Ok(0);
            };
            let rows = self.store.read()?;
            if self.known_invalid(&rows, &sync.root)? {
                return Ok(0);
            }
            if let Some(first) = hs.first()
                && (self.known_invalid(&rows, &first.prev_id)?
                    || sync.tree.get(&first.prev_id).is_some_and(|p| p.invalid))
            {
                return Ok(0);
            }
            let count = ids_hs.len().min(works.len());
            for (i, id) in ids_hs.iter().take(count).enumerate() {
                if self.known_invalid(&rows, id)? {
                    return Ok(i);
                }
            }
            Ok(count)
        })();
        let allowed = match allowed {
            Ok(n) => n,
            Err(error) => {
                tracing::warn!("checking local invalidity before staging headers: {error}");
                return out;
            }
        };
        if allowed == 0 {
            return out;
        }
        {
            let Some(s) = self.header_sync.as_mut() else {
                return out;
            };
            for ((h, w), id) in hs.iter().zip(works).zip(&ids_hs).take(allowed) {
                if s.contains(id) {
                    continue;
                }
                if s.tree.insert(*id, h.prev_id, h.height, *w).is_err() {
                    break;
                }
                s.headers.insert(*id, h.clone());
                out.added += 1;
            }
        }
        loop {
            match self.settle_sync() {
                Ok(()) => break,
                Err(bad) => {
                    if let Some(i) = ids_hs.iter().position(|x| *x == bad) {
                        out.invalid_at = Some(out.invalid_at.map_or(i, |j| j.min(i)));
                    }
                }
            }
        }
        if let Some(s) = self.header_sync.as_mut() {
            out.evicted = s.evict();
        }
        out
    }

    /// Moves the header state to the best header; `Err(id)` if header `id` broke a rule (it
    /// is then marked invalid; call again). A switch to a branch that forks below the kept
    /// undo records rebuilds the header state from the root (audit Q-1).
    fn settle_sync(&mut self) -> Result<(), BlockId> {
        let params = self.state.params().clone();
        let Some(s) = self.header_sync.as_mut() else {
            return Ok(());
        };
        let best = s.tree.best();
        if best == s.econ_tip {
            return Ok(());
        }
        let Some(path) = s.tree.path(&s.econ_tip, &best) else {
            return Ok(());
        };
        let apply = if path.undo.iter().all(|id| s.econ_undo.contains_key(id)) {
            for id in &path.undo {
                if let Some(u) = s.econ_undo.remove(id) {
                    s.econ.undo(u);
                }
            }
            s.econ_tip = path.fork_point;
            path.apply
        } else {
            s.econ = s.root_econ.clone();
            s.econ_undo.clear();
            s.econ_undo_order.clear();
            s.econ_tip = s.root;
            s.best_path()
        };
        for id in &apply {
            let Some(h) = s.headers.get(id).cloned() else {
                return Ok(());
            };
            match s.econ.advance(&params, &*self.crypto, &h) {
                Ok(u) => {
                    s.econ_undo.insert(*id, u);
                    s.econ_undo_order.push_back((h.height, *id));
                    s.econ_tip = *id;
                }
                Err(e) => {
                    tracing::debug!("synced header {} fails a header rule: {e}", h.height);
                    s.tree.mark_invalid(id);
                    return Err(*id);
                }
            }
        }
        // Undo records deeper than ECON_UNDO_KEEP below the best header are dropped.
        let keep_from = s.econ.tip_height().saturating_sub(ECON_UNDO_KEEP);
        while s
            .econ_undo_order
            .front()
            .is_some_and(|(h, _)| *h < keep_from)
        {
            if let Some((_, id)) = s.econ_undo_order.pop_front() {
                s.econ_undo.remove(&id);
            }
        }
        Ok(())
    }

    /// Oldest epoch that can cover the exact next block blocked by pruned proofs (D232).
    fn prefix_proof_floor(&self, sync: &HeaderSync) -> Option<u64> {
        let debt = self.proof_debt?;
        let (best, height, work) = sync.best();
        let needed = debt.claimed.checked_sub(1)?;
        if sync.from_genesis
            || self.state.tip().id != debt.parent
            || self.state.tip().height.checked_add(1) != Some(debt.height)
            || work < self.checkpoints.min_work()
            || height.checked_sub(self.state.params().prune_depth)? < debt.height
            || sync.econ.epochs_proven() <= debt.claimed
            || sync.tree.ancestor(&best, debt.height) != Some(debt.id)
            || self.covered_epoch_for(&debt.parent, needed).is_some()
        {
            return None;
        }
        Some(needed)
    }

    /// Claimed epochs to sync from, best first. Ordinary snapshots advance the tip; an exact
    /// same-prefix pruned-proof obstruction can also use a covering proof alone (D232).
    pub fn snapshot_candidates(&self) -> Vec<u64> {
        let Some(s) = self
            .header_sync()
            .filter(|s| self.recovery_branch_eligible(s))
        else {
            return Vec::new();
        };
        let p = self.state.params();
        let (best, best_h, _) = s.best();
        let proven = s.econ.epochs_proven();
        // Walk at most PRUNE_DEPTH links; claims at or below the root are not relevant.
        let deep_h = best_h.saturating_sub(p.prune_depth);
        let deep_claimed = s
            .best_staged_header_at(&best, deep_h)
            .map_or(0, |h| h.epochs_proven);
        let tip = if s.from_genesis {
            0
        } else {
            self.state.tip().height
        };
        let tip_claimed = if tip == 0 {
            0
        } else {
            self.state.epochs_proven()
        };
        let prefix = self.prefix_proof_floor(s);
        let covered = if s.from_genesis {
            self.base.map(|b| b.epoch)
        } else {
            self.covered_epoch_for(&self.state.tip().id, tip_claimed)
        };
        let ordinary = self.snapshot_work_improves(s)
            && snapshot_needed(p, tip, tip_claimed, covered, proven, deep_claimed);
        if !ordinary && prefix.is_none() {
            return Vec::new();
        }
        (0..proven)
            .rev()
            .filter(|e| {
                last_of(p, *e).is_some_and(|b| {
                    b <= best_h
                        && ((b > tip && ordinary)
                            || (b <= tip && prefix.is_some_and(|floor| *e >= floor)))
                })
            })
            .take(4)
            .collect()
    }

    /// The header of the best synced chain at `height` (root or below: the main chain).
    pub fn sync_header_at(&self, height: u64) -> Result<Option<Header>, NodeError> {
        let Some(sync) = self.header_sync() else {
            return Ok(None);
        };
        if height <= sync.root_height {
            let rows = self.store.read()?;
            let (_, header) = self
                .headers_in(&rows)
                .main(height)?
                .ok_or(NodeError::Corrupt)?;
            return Ok(Some(header));
        }
        Ok(sync
            .best_staged_header_at(&sync.tree.best(), height)
            .cloned())
    }

    /// The chain statement of a chain proof of `e.epoch` on the best synced header chain
    /// (05 §5.10, with the proof's own payee list): its form is checked here, the proof by the
    /// caller.
    pub fn sync_chain_statement(&self, e: &EpochProof) -> Result<ChainStatement, NodeError> {
        let s = self.header_sync().ok_or(NodeError::NoHeaderState)?;
        // Leaf count, `P(n_leaves)` canonical payees and the proof size (05 §5.10).
        e.check_form().map_err(NodeError::Snapshot)?;
        if e.proof.system_id != EPOCH_SYSTEM_ID {
            return Err(NodeError::Snapshot("wrong proof system"));
        }
        if e.epoch >= s.econ.epochs_proven() {
            return Err(NodeError::Snapshot("epoch not claimed on the synced chain"));
        }
        // `n(E)` needs the bodies, which a snapshot sync does not have: the statement pins the
        // proof's own leaf count `[n] ‖ [d(n)]`, and `Y` is computed natively from its list.
        let y = payee_digest(&*self.crypto, e.n_leaves, &e.payees)
            .ok_or(NodeError::Snapshot("payee list"))?;
        s.econ
            .chain_statement(e.epoch, y, e.n_leaves)
            .ok_or(NodeError::Snapshot(
                "epoch not complete on the synced chain",
            ))
    }

    /// A proof-only candidate must still cover the blocked next block on the checked local
    /// prefix. `Ok(false)` means the normal snapshot path should continue instead.
    pub fn install_prefix_proof(&mut self, proof: &EpochProof) -> Result<bool, NodeError> {
        let sync = self.header_sync().ok_or(NodeError::NoHeaderState)?;
        let height = last_of(self.state.params(), proof.epoch)
            .ok_or(NodeError::Snapshot("prefix epoch out of range"))?;
        if sync.from_genesis || height > self.state.tip().height {
            return Ok(false);
        }
        if self
            .prefix_proof_floor(sync)
            .is_none_or(|floor| proof.epoch < floor)
        {
            return Err(NodeError::Snapshot("prefix proof is no longer needed"));
        }
        let id = self.main_id_at(height)?.ok_or(NodeError::Corrupt)?;
        if self
            .sync_header_at(height)?
            .is_none_or(|h| ids::block_id(&h) != id)
            || !self.is_verified(&id)
            || self.known_invalid(&self.store.read()?, &id)?
        {
            return Err(NodeError::Snapshot(
                "prefix proof boundary is not the checked local block",
            ));
        }
        let statement = self.local_prefix_statement(proof)?;
        if self.sync_chain_statement(proof)? != statement {
            return Err(NodeError::Snapshot("prefix proof statement changed"));
        }
        self.publish_prefix_proof(
            Base {
                height,
                id,
                epoch: proof.epoch,
            },
            proof,
            &statement,
        )?;
        Ok(true)
    }

    /// Installs a verified snapshot of the best synced header chain as the node's base
    /// (05 §5.10 steps 2–3, 06 §6.9): every part is checked again against the headers (the
    /// chain proof, `σ_b` against `state_root(b)`, frontier, queue, the chunk roots and the
    /// sorted leaf list against `σ_b`, the state vectors before `b` against their headers),
    /// then the headers up to `b` become the main chain, the state is the snapshot's, and the
    /// previous state is dropped; all in one storage batch. The header sync ends.
    pub fn install_snapshot(&mut self, d: SnapshotData) -> Result<(), NodeError> {
        let p = self.state.params().clone();
        let b = last_of(&p, d.epoch).ok_or(NodeError::Snapshot("epoch out of range"))?;
        let s = self.header_sync().ok_or(NodeError::NoHeaderState)?;
        if !self.recovery_branch_eligible(s) {
            return Err(NodeError::Snapshot(
                "snapshot recovery branch is not eligible",
            ));
        }
        if !self.snapshot_work_improves(s) {
            return Err(NodeError::Snapshot("snapshot does not improve live work"));
        }
        if !s.from_genesis && b <= self.state.tip().height {
            return Err(NodeError::Snapshot(
                "ordinary snapshot would not advance the tip",
            ));
        }
        let root_h = s.root_height;
        let path = s.best_path();
        // Headers 0 ..= b of the best synced chain, and the block claiming the epoch.
        let mut chain: Vec<Header> = Vec::new();
        let r = self.store.read()?;
        if r.main_at(root_h)? != Some(s.root) {
            return Err(NodeError::Snapshot(
                "snapshot sync root left the main chain",
            ));
        }
        if self.known_invalid(&r, &s.root)? {
            return Err(LOCALLY_INVALID);
        }
        for h in 0..=b.min(root_h) {
            let id = r.main_at(h)?.ok_or(NodeError::Corrupt)?;
            if self.known_invalid(&r, &id)? {
                return Err(LOCALLY_INVALID);
            }
            chain.push(self.headers_in(&r).header(&id)?.ok_or(NodeError::Corrupt)?);
        }
        // A verdict can arrive after the best path was staged. Recheck the entire selected
        // path, including claims above the boundary, under the same exclusive NodeCore use.
        for id in &path {
            if self.known_invalid(&r, id)? {
                return Err(LOCALLY_INVALID);
            }
            let h = s.headers.get(id).ok_or(NodeError::Corrupt)?;
            if h.height <= b {
                chain.push(h.clone());
            }
        }
        drop(r);
        if chain.len() as u64 != b + 1 {
            return Err(NodeError::Snapshot("boundary beyond the synced headers"));
        }
        let claim_id = path
            .iter()
            .filter_map(|id| s.headers.get(id).map(|h| (id, h)))
            .find(|(_, h)| h.epochs_proven > d.epoch)
            .map_or([0; ID_BYTES], |(id, _)| *id);
        let (econ, _, econ_undo) = super::boundary::header_state(
            &p,
            &*self.crypto,
            chain.iter().map(Ok),
            self.undo_horizon,
        )
        .map_err(|_| NodeError::Snapshot("synced header breaks a header rule"))?;
        // The chain proof (05 §5.10), verified against the statement of these headers.
        let st = self.sync_chain_statement(&d.proof)?;
        if d.proof.epoch != d.epoch || !self.verifier.verify_epoch(&st, &d.proof.proof) {
            return Err(NodeError::Snapshot("invalid chain proof"));
        }
        // The nullifier tree: chunk roots against nf_root, leaves against the roots, the
        // single sorted list.
        let sigma = d.parts.sigma;
        if root_from_chunk_roots(&*self.crypto, &d.parts.chunk_roots) != Some(sigma.nf_root) {
            return Err(NodeError::Snapshot("chunk roots do not give nf_root"));
        }
        if d.leaves.len() as u64 != sigma.nf_count {
            return Err(NodeError::Snapshot("leaf count differs from nf_count"));
        }
        let nf = NullifierTree::from_leaves(&*self.crypto, d.leaves)
            .ok_or(NodeError::Snapshot("leaves are not one sorted list"))?;
        if nf.chunk_roots(&*self.crypto) != d.parts.chunk_roots || nf.root() != sigma.nf_root {
            return Err(NodeError::Snapshot("leaves do not match the chunk roots"));
        }
        let frontier = Frontier::from_left_siblings(sigma.note_count, &d.parts.frontier)
            .ok_or(NodeError::Snapshot("note frontier"))?;
        let cbq = kd_consensus::cbq::CoinbaseQueue::from_snapshot(
            &*self.crypto,
            b,
            &d.parts.stale,
            &d.parts.lists,
        )
        .ok_or(NodeError::Snapshot("coinbase queue"))?;
        // The state vectors before b, each against its header.
        let k = usize::try_from(p.anchor_window.min(b)).unwrap_or(usize::MAX);
        if d.sigmas.len() != k {
            return Err(NodeError::Snapshot("state vectors before the boundary"));
        }
        let mut sigmas = Vec::with_capacity(k + 1);
        for (i, sv) in d.sigmas.iter().enumerate() {
            let h = b - k as u64 + i as u64;
            let hd = &chain[usize::try_from(h).map_err(|_| NodeError::Corrupt)?];
            if sv.root(&*self.crypto, h) != hd.state_root {
                return Err(NodeError::Snapshot(
                    "state vector does not hash to state_root",
                ));
            }
            sigmas.push((h, *sv));
        }
        sigmas.push((b, sigma));
        let bh = &chain[usize::try_from(b).map_err(|_| NodeError::Corrupt)?];
        let timestamps: Vec<u64> = chain[chain.len().saturating_sub(MTP_WINDOW)..]
            .iter()
            .map(|h| h.timestamp)
            .collect();
        let bid = ids::block_id(bh);
        let state = ChainState::from_boundary(
            p.clone(),
            &*self.crypto,
            econ,
            timestamps,
            sigmas.clone(),
            Boundary {
                height: b,
                id: bid,
                timestamp: bh.timestamp,
                sigma,
                frontier,
                nf,
                cbq,
                // The bodies up to `b` are not held: `n(E)` of the epochs up to `E` is unknown
                // (claims of them are covered by the chain proof, 05 §5.10 step 4, D93).
                leaf_counts: std::collections::BTreeMap::new(),
            },
        )
        .map_err(NodeError::Snapshot)?;
        self.commit_snapshot(
            state,
            chain,
            sigmas,
            (d.epoch, d.proof, claim_id),
            econ_undo,
        )
    }

    /// Persists and adopts an installed snapshot (one storage batch).
    fn commit_snapshot(
        &mut self,
        state: ChainState,
        chain: Vec<Header>,
        sigmas: Vec<(u64, StateVector)>,
        (epoch, proof, claim_id): (u64, EpochProof, BlockId),
        econ_undo: HashMap<BlockId, EconUndo>,
    ) -> Result<(), NodeError> {
        let b = state.tip().height;
        let base = Base {
            height: b,
            id: state.tip().id,
            epoch,
        };
        let old_tip = self.state.tip().height;
        let old_end = b.min(old_tip);
        // Bind the old indexed prefix to its live endpoint once. Each row checked below
        // must link to the previous one using the live tree's parent, so this pins every
        // ancestor in the prefix without walking back from the old tip for every row.
        let old_end_id = self
            .tree
            .ancestor(&self.state.tip().id, old_end)
            .ok_or(NodeError::Corrupt)?;
        let mut old_parent = [0; ID_BYTES];
        let rows = self.store.read()?;
        let at = super::work_index::chain_facts(
            self.state.params(),
            &self.tree.genesis(),
            &chain,
            |header, expected| {
                let id = ids::block_id(header);
                let indexed = rows.main_at(header.height)?;
                let old_fact = if header.height <= old_end {
                    let old_id = indexed.ok_or(NodeError::Corrupt)?;
                    let fact = self.checked_work_fact(&rows, &old_id)?;
                    if fact.height != header.height
                        || fact.parent != old_parent
                        || (header.height == old_end && old_id != old_end_id)
                    {
                        return Err(NodeError::Corrupt);
                    }
                    old_parent = old_id;
                    Some(fact)
                } else {
                    None
                };
                if indexed == Some(id) {
                    let existing = match old_fact {
                        Some(fact) => fact,
                        None => self.checked_work_fact(&rows, &id)?,
                    };
                    if existing != *expected {
                        return Err(NodeError::Corrupt);
                    }
                } else if rows
                    .work_fact(&id)?
                    .is_some_and(|existing| existing != *expected)
                {
                    return Err(NodeError::Corrupt);
                }
                Ok(())
            },
        )?;
        if at.point.height != b || at.point.id != base.id {
            return Err(NodeError::Corrupt);
        }
        let work_index = self.work_index_at(&rows, at)?;
        drop(rows);
        let stored = self.store.read()?.nf_leaf_count()?;
        let old_boundaries: Vec<u64> = self.boundaries.keys().copied().collect();
        let old = std::mem::replace(&mut self.state, state);
        let written = (|| -> Result<(), NodeError> {
            let r = self.store.read()?;
            let batch = self.store.batch()?;
            super::work_index::chain_facts(
                self.state.params(),
                &self.tree.genesis(),
                &chain,
                |header, fact| {
                    batch.put_work_fact(&ids::block_id(header), fact)?;
                    Ok(())
                },
            )?;
            // Track exact owners of the removed rows, irrespective of retained bodies.
            let mut removed = BTreeSet::new();
            for h in (b + 1..=old_tip).rev() {
                if let Some(id) = r.main_at(h)? {
                    self.checked_work_fact(&r, &id)?;
                    removed.insert(id);
                    batch.unset_main(h)?;
                    batch.delete_sigma(h)?;
                }
            }
            for hd in &chain[1..] {
                let id = ids::block_id(hd);
                let old = r.main_at(hd.height)?;
                if let Some(owner) = old.filter(|o| *o != id) {
                    // Another chain's block leaves the main chain: its σ_h and indexes go.
                    removed.insert(owner);
                    batch.delete_sigma(hd.height)?;
                }
                if old != Some(id) {
                    batch.put_header(
                        &id,
                        &hd.encode(),
                        &BlockMeta {
                            height: hd.height,
                            cumulative_work: [0; 32],
                            status: STATUS_BELOW_BASE,
                        },
                    )?;
                    batch.set_main(hd.height, &id)?;
                }
            }
            batch.remove_canonical_indexes_owned_by(&removed)?;
            for (h, sv) in &sigmas {
                batch.put_sigma(*h, &sv.encode())?;
            }
            for x in &old_boundaries {
                batch.delete_boundary(*x)?;
            }
            batch.put_boundary(
                b,
                &super::boundary::Record::of_tip(&self.state, &*self.crypto).encode(),
            )?;
            batch.put_epoch_proof(epoch, &claim_id, &proof.encode())?;
            Self::snapshot_download_clear(&batch)?;
            batch.put_meta_value(META_BASE, &base.encode())?;
            batch.delete_meta_value(super::prefix_proof::META_PREFIX_PROOF)?;
            batch.put_meta_value(super::history::META_DONE, &[])?;
            batch.put_work_index(&work_index)?;
            self.write_state_mirror(&batch, stored)?;
            drop(r);
            batch.commit()?;
            Ok(())
        })();
        if let Err(e) = written {
            self.state = old;
            return Err(e);
        }
        // In memory: the header tree holds the new main chain only.
        let gid = self.tree.genesis();
        let gwork = self.cumulative_work(&gid).unwrap_or(U256::ZERO);
        self.tree = HeaderTree::new(gid, gwork);
        // Blocks off the new main chain are forgotten in memory (they may be submitted again).
        self.headers.retain(|id, _| *id == gid);
        self.main_headers.clear();
        self.main_headers.insert(0, gid);
        let keep_from = b.saturating_sub(self.undo_horizon);
        self.claim_heights.clear();
        let mut prev_ep = 0;
        for hd in &chain[1..] {
            let id = ids::block_id(hd);
            let parent = self
                .headers
                .get(&hd.prev_id)
                .cloned()
                .or_else(|| chain.get(usize::try_from(hd.height - 1).ok()?).cloned());
            let target = parent.map_or(self.state.params().initial_target, |ph| {
                self.target_after(&ph)
            });
            let _ = self
                .tree
                .insert(id, hd.prev_id, hd.height, kd_consensus::asert::work(target));
            for e in prev_ep..hd.epochs_proven {
                self.claim_heights.insert(e, hd.height);
            }
            prev_ep = hd.epochs_proven;
            if hd.height >= keep_from {
                self.headers.insert(id, hd.clone());
                self.main_headers.insert(hd.height, id);
            }
        }
        self.undo.clear();
        self.econ_undo = econ_undo;
        self.pending_epoch.clear();
        self.returned_epochs.clear();
        self.pruned_epochs.clear();
        self.pruned_proofs.clear();
        self.missing_proofs.clear();
        self.boundaries.clear();
        self.boundaries
            .insert(b, self.state.nullifier_tree().count());
        self.base = Some(base);
        self.prefix_proof = None;
        self.proof_debt = None;
        self.resync = false;
        self.econ_cache.clear();
        self.header_sync = None;
        self.history.reset(!self.state_only);
        self.snapshot_rebuild = Default::default();
        self.after_tip_change(Vec::new());
        tracing::info!(height = b, epoch, "state snapshot installed");
        Ok(())
    }
}
