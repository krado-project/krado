//! Bounded frontier kernel, NOT installed in NodeCore. Production authority stays with
//! the full HeaderTree until the persistent issuer/native/writer/adapter bridge exists.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use kd_storage::frontier::format::GenerationId;
use ruint::aliases::U256;

use crate::chain::{BlockId, Reorg};

/// Metadata only. A stamp is not a Store coverage capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stamp {
    /// Current session.
    pub generation: GenerationId,
    /// Committed canonical revision.
    pub canonical: u64,
    /// Committed ledger revision.
    pub ledger: u64,
    /// Covered index serial.
    pub serial: u64,
}

/// Owned current-session facts; decoded header payload is a separate cache concern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// Identifier.
    pub id: BlockId,
    /// Parent identifier.
    pub parent: BlockId,
    /// Absolute height.
    pub height: u64,
    /// Cumulative work including genesis.
    pub work: U256,
    /// Original current-session sequence.
    pub sequence: u64,
    /// Canonical membership under the bound view.
    pub main: bool,
    /// Invalid with descendants.
    pub invalid: bool,
    /// Locally refused with descendants, not invalid.
    pub refused: bool,
}
impl Facts {
    fn rank(&self) -> Rank {
        (self.work, Reverse(self.sequence), self.id)
    }
    fn eligible(&self) -> bool {
        !self.invalid && !self.refused
    }
}
type Rank = (U256, Reverse<u64>, BlockId);

/// Local failures never imply an orphan, invalid header, zero work or peer penalty.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Existing structural input verdict, distinct from local storage failures.
    #[error(transparent)]
    Chain(#[from] crate::chain::ChainError),
    /// A promised row/binding is inconsistent.
    #[error("local frontier inconsistency: {0}")]
    Corrupt(&'static str),
    /// A known root is latched but the winner cannot currently be published.
    #[error("frontier selection unavailable")]
    SelectionUnavailable,
    /// An owed bounded GC delta has not been acknowledged/published.
    #[error("frontier pending GC")]
    PendingGc,
    /// View or prepared mutation is stale.
    #[error("frontier preparation is stale")]
    Stale,
    /// Never wrap, reuse or renumber order/revisions.
    #[error("frontier counter exhausted")]
    CounterExhausted,
}
/// Kernel result.
pub type Result<T> = std::result::Result<T, Error>;

/// Trusted adapter boundary. A future production implementation MUST be constructed
/// from a genuine Store CoveredSnapshot and stable-backend contract. Stamp/row data
/// alone is not authority. Pure reference fixtures may implement this trait as a model.
pub trait ColdView {
    /// Bound committed snapshot.
    fn stamp(&self) -> Stamp;
    /// Exact canonical height lookup, with explicit local errors.
    fn main_at(&self, height: u64) -> Result<Option<Facts>>;
    /// Exact covered arbitrary-ID canonical membership; old side rows never resurrect.
    fn locate_main(&self, id: &BlockId) -> Result<Option<Facts>>;
}

#[derive(Clone, Debug)]
struct Cut {
    root: BlockId,
    height: u64,
    stamp: Stamp,
}
/// Already-established main knowledge, not a peer-declared height.
#[derive(Debug)]
pub struct KnownMain {
    facts: Facts,
    stamp: Stamp,
}
impl KnownMain {
    /// The owned facts already read before confirming invalidity.
    pub fn facts(&self) -> &Facts {
        &self.facts
    }
}

/// Original RAM collection phase. Disk queue phase B stays in the later Node bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GcPhase {
    /// Initial max/2 phase before disk reads.
    Initial,
    /// Extra phase only after acknowledged disk-queue success.
    Extra,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pending {
    phase: GcPhase,
    selected: Vec<Facts>,
    cutoff: u64,
    budget: usize,
    stamp: Stamp,
}

#[derive(Debug)]
enum PreparedPurpose {
    Ordinary,
    OwedGc(Pending),
}

/// Prepared kernel projection, not a storage receipt and not an activation API.
/// Its owned after-state is private; only the future private Node bridge may consume
/// it following a genuine checked Store receipt. Reference tests inspect the projection.
#[derive(Debug)]
pub struct Prepared {
    before: Stamp,
    mark_epoch: u64,
    residency_epoch: u64,
    purpose: PreparedPurpose,
    after: LiveChain,
}
impl Prepared {
    /// Inspect planned facts for a checked storage delta; no publication authority.
    pub fn planned(&self) -> &LiveChain {
        &self.after
    }
    /// Validate clocks AND operation scope. A pending barrier revokes ordinary
    /// projections even when committed/RAM clocks have not otherwise changed.
    pub fn matches(&self, current: &LiveChain) -> bool {
        self.before == current.stamp
            && self.mark_epoch == current.mark_epoch
            && self.residency_epoch == current.residency_epoch
            && !current.fault
            && match &self.purpose {
                PreparedPurpose::Ordinary => current.pending.is_none(),
                PreparedPurpose::OwedGc(expected) => current.pending.as_ref() == Some(expected),
            }
    }
}

/// Reorg planning avoids allocating an H-sized rejected undo path.
#[derive(Debug, PartialEq, Eq)]
pub enum PathPlan {
    /// Same output as full-tree path for an accepted-size rollback.
    Within(Reorg),
    /// Existing policy decision information, not invalidity.
    TooDeep {
        /// Common ancestor.
        fork: BlockId,
        /// Full rollback depth.
        depth: u64,
        /// First apply node, if the target is not an ancestor.
        first_apply: Option<BlockId>,
    },
}

/// Independent bounded kernel. No live NodeCore owns/activates this in the foundation.
#[derive(Debug)]
pub struct LiveChain {
    stamp: Stamp,
    horizon: u64,
    tip: Facts,
    genesis: Facts,
    next_sequence: u64,
    hot: BTreeMap<u64, BlockId>,
    nodes: HashMap<BlockId, Facts>,
    attachments: HashMap<BlockId, (u64, BlockId)>,
    children: HashMap<BlockId, BTreeSet<BlockId>>,
    eligible: BTreeSet<Rank>,
    leaves: BTreeSet<(u64, BlockId)>,
    invalid_cut: Option<Cut>,
    refused_cut: Option<Cut>,
    prefix: Option<Facts>,
    best: Option<Facts>,
    mark_epoch: u64,
    residency_epoch: u64,
    fault: bool,
    pending: Option<Pending>,
}
impl LiveChain {
    /// Build from a verifier's bounded suffix and actual side skeletons. This is not
    /// an alternative issuer for Store coverage and does not install into NodeCore.
    pub fn from_verified_parts(
        stamp: Stamp,
        horizon: u64,
        tip: Facts,
        genesis: Facts,
        hot: Vec<Facts>,
        sides: Vec<(Facts, (u64, BlockId))>,
        next_sequence: u64,
    ) -> Result<Self> {
        if !tip.main
            || !genesis.main
            || genesis.height != 0
            || genesis.parent != [0; kd_core::field::ID_BYTES]
            || genesis.sequence != 0
            || genesis.invalid
            || genesis.refused
        {
            return Err(Error::Corrupt("root/tip"));
        }
        let floor = tip.height.saturating_sub(horizon);
        let expected = tip
            .height
            .checked_sub(floor)
            .and_then(|n| n.checked_add(1))
            .ok_or(Error::CounterExhausted)?;
        if u64::try_from(hot.len()).map_err(|_| Error::CounterExhausted)? != expected {
            return Err(Error::Corrupt("hot suffix size"));
        }
        let mut result = Self {
            stamp,
            horizon,
            tip,
            genesis: genesis.clone(),
            next_sequence,
            hot: BTreeMap::new(),
            nodes: HashMap::from([(genesis.id, genesis)]),
            attachments: HashMap::new(),
            children: HashMap::new(),
            eligible: BTreeSet::new(),
            leaves: BTreeSet::new(),
            invalid_cut: None,
            refused_cut: None,
            prefix: None,
            best: None,
            mark_epoch: 0,
            residency_epoch: 0,
            fault: false,
            pending: None,
        };
        let mut previous: Option<Facts> = None;
        for (index, node) in hot.into_iter().enumerate() {
            let height = floor
                .checked_add(u64::try_from(index).map_err(|_| Error::CounterExhausted)?)
                .ok_or(Error::CounterExhausted)?;
            if !node.main
                || node.height != height
                || node.sequence >= next_sequence
                || node.invalid
                || node.refused
            {
                return Err(Error::Corrupt("hot facts"));
            }
            if let Some(parent) = &previous
                && (node.parent != parent.id
                    || node.work < parent.work
                    || node.sequence <= parent.sequence)
            {
                return Err(Error::Corrupt("hot chain"));
            }
            result.hot.insert(height, node.id);
            if result
                .nodes
                .get(&node.id)
                .is_some_and(|existing| existing != &node)
            {
                return Err(Error::Corrupt("duplicate hot identity"));
            }
            result.nodes.insert(node.id, node.clone());
            previous = Some(node);
        }
        if previous.as_ref() != Some(&result.tip) {
            return Err(Error::Corrupt("tip/suffix mismatch"));
        }
        for (node, attachment) in sides {
            if node.main
                || node.id == result.genesis.id
                || node.sequence >= next_sequence
                || attachment.0 > result.tip.height
                || result.nodes.contains_key(&node.id)
            {
                return Err(Error::Corrupt("side facts"));
            }
            result.attachments.insert(node.id, attachment);
            result.nodes.insert(node.id, node);
        }
        result.reindex();
        Ok(result)
    }
    fn copy_state(&self) -> Self {
        Self {
            stamp: self.stamp,
            horizon: self.horizon,
            tip: self.tip.clone(),
            genesis: self.genesis.clone(),
            next_sequence: self.next_sequence,
            hot: self.hot.clone(),
            nodes: self.nodes.clone(),
            attachments: self.attachments.clone(),
            children: self.children.clone(),
            eligible: self.eligible.clone(),
            leaves: self.leaves.clone(),
            invalid_cut: self.invalid_cut.clone(),
            refused_cut: self.refused_cut.clone(),
            prefix: self.prefix.clone(),
            best: self.best.clone(),
            mark_epoch: self.mark_epoch,
            residency_epoch: self.residency_epoch,
            fault: self.fault,
            pending: self.pending.clone(),
        }
    }
    fn reindex(&mut self) {
        self.children.clear();
        self.eligible.clear();
        self.leaves.clear();
        for node in self.nodes.values() {
            if node.id != self.genesis.id {
                self.children
                    .entry(node.parent)
                    .or_default()
                    .insert(node.id);
            }
            if node.eligible() {
                self.eligible.insert(node.rank());
            }
        }
        for node in self.nodes.values() {
            let implicit_main_child = node.main && node.height < self.tip.height;
            if !implicit_main_child && self.children.get(&node.id).is_none_or(BTreeSet::is_empty) {
                self.leaves.insert((node.height, node.id));
            }
        }
    }
    fn check_view(&self, view: &impl ColdView) -> Result<()> {
        if self.fault {
            return Err(Error::CounterExhausted);
        }
        if view.stamp() != self.stamp {
            return Err(Error::Stale);
        }
        Ok(())
    }
    fn check_queries(&self) -> Result<()> {
        if self.pending.is_some() {
            Err(Error::PendingGc)
        } else if self.fault {
            Err(Error::CounterExhausted)
        } else {
            Ok(())
        }
    }
    fn flags(&self, mut node: Facts) -> Result<Facts> {
        if node.main {
            for (cut, invalid) in [(&self.invalid_cut, true), (&self.refused_cut, false)] {
                if let Some(cut) = cut {
                    if cut.stamp.generation != self.stamp.generation
                        || cut.stamp.canonical != self.stamp.canonical
                    {
                        return Err(Error::Stale);
                    }
                    if node.height >= cut.height {
                        if invalid {
                            node.invalid = true;
                        } else {
                            node.refused = true;
                        }
                    }
                }
            }
        }
        Ok(node)
    }
    fn at(&self, view: &impl ColdView, height: u64) -> Result<Facts> {
        let node = view
            .main_at(height)?
            .ok_or(Error::Corrupt("promised main row missing"))?;
        if !node.main
            || node.height != height
            || height > self.tip.height
            || node.sequence >= self.next_sequence
        {
            return Err(Error::Corrupt("main binding"));
        }
        self.flags(node)
    }
    fn fact(&self, view: &impl ColdView, id: &BlockId) -> Result<Option<Facts>> {
        if let Some(node) = self.nodes.get(id) {
            return self.flags(node.clone()).map(Some);
        }
        let Some(node) = view.locate_main(id)? else {
            return Ok(None);
        };
        if !node.main
            || node.id != *id
            || node.height >= self.tip.height.saturating_sub(self.horizon)
            || node.sequence >= self.next_sequence
        {
            return Err(Error::Corrupt("cold locator"));
        }
        self.flags(node).map(Some)
    }
    /// Normal logical lookup; PendingGc cannot expose physically retained selected nodes.
    pub fn facts(&self, view: &impl ColdView, id: &BlockId) -> Result<Option<Facts>> {
        self.check_queries()?;
        self.check_view(view)?;
        self.fact(view, id)
    }
    /// Read/mint current-main knowledge before objective invalidity is confirmed.
    pub fn read_main(&self, view: &impl ColdView, height: u64) -> Result<KnownMain> {
        self.check_queries()?;
        self.check_view(view)?;
        Ok(KnownMain {
            facts: self.at(view, height)?,
            stamp: self.stamp,
        })
    }
    /// Current exact best, never an invalid old best or zero fallback after I/O failure.
    pub fn best(&self) -> Result<&Facts> {
        self.check_queries()?;
        self.best.as_ref().ok_or(Error::SelectionUnavailable)
    }
    /// Bounded RAM-node count; logical main membership is not truncated to this number.
    pub fn resident_nodes(&self) -> usize {
        self.nodes.len()
    }
    /// Logical size with checked count arithmetic.
    pub fn logical_len(&self) -> Result<u64> {
        self.check_queries()?;
        let side = u64::try_from(self.attachments.len()).map_err(|_| Error::CounterExhausted)?;
        self.tip
            .height
            .checked_add(1)
            .and_then(|n| n.checked_add(side))
            .ok_or(Error::CounterExhausted)
    }
    /// Exact prefix winner repair. Height probe count is logarithmic; the trusted view
    /// owns actual B-tree/error/integrity semantics. On failure selection stays unavailable.
    pub fn repair(&mut self, view: &impl ColdView) -> Result<()> {
        self.check_queries()?;
        self.check_view(view)?;
        let result = self.compute_prefix(view);
        match result {
            Ok(prefix) => {
                self.prefix = prefix;
                let ram = self
                    .eligible
                    .last()
                    .and_then(|(_, _, id)| self.nodes.get(id))
                    .cloned();
                self.best = match (ram, self.prefix.clone()) {
                    (Some(a), Some(b)) => Some(if a.rank() >= b.rank() { a } else { b }),
                    (Some(a), None) | (None, Some(a)) => Some(a),
                    (None, None) => Some(self.flags(self.genesis.clone())?),
                };
                Ok(())
            }
            Err(e) => {
                self.best = None;
                Err(e)
            }
        }
    }
    fn compute_prefix(&self, view: &impl ColdView) -> Result<Option<Facts>> {
        let floor = self.tip.height.saturating_sub(self.horizon);
        let Some(mut end) = floor.checked_sub(1) else {
            return Ok(None);
        };
        for cut in [&self.invalid_cut, &self.refused_cut].into_iter().flatten() {
            if cut.stamp.generation != self.stamp.generation
                || cut.stamp.canonical != self.stamp.canonical
            {
                return Err(Error::Stale);
            }
            let Some(before) = cut.height.checked_sub(1) else {
                return Ok(None);
            };
            end = end.min(before);
        }
        let goal = self.at(view, end)?.work;
        let (mut lo, mut hi) = (0, end);
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let work = self.at(view, mid)?.work;
            if work < goal {
                lo = mid.checked_add(1).ok_or(Error::CounterExhausted)?;
            } else if work == goal {
                hi = mid;
            } else {
                return Err(Error::Corrupt("nonmonotone main work"));
            }
        }
        let node = self.at(view, lo)?;
        if node.work != goal || !node.eligible() {
            return Err(Error::Corrupt("prefix candidate"));
        }
        Ok(Some(node))
    }
    /// Zero-extra-I/O irreversible known-main mark. Stale evidence cannot cut another
    /// canonical branch. This foundation rejects stale tickets locally for later rebind.
    pub fn mark_main(&mut self, known: &KnownMain, invalid: bool) -> Result<()> {
        if known.stamp.generation != self.stamp.generation
            || known.stamp.canonical != self.stamp.canonical
        {
            return Err(Error::Stale);
        }
        let cut = Cut {
            root: known.facts.id,
            height: known.facts.height,
            stamp: self.stamp,
        };
        let destination = if invalid {
            &mut self.invalid_cut
        } else {
            &mut self.refused_cut
        };
        if destination
            .as_ref()
            .is_none_or(|old| cut.height < old.height)
        {
            *destination = Some(cut);
        }
        let selected = self
            .pending
            .as_ref()
            .map(|p| p.selected.iter().map(|n| n.id).collect::<BTreeSet<_>>())
            .unwrap_or_default();
        for node in self.nodes.values_mut() {
            if selected.contains(&node.id) {
                continue;
            }
            let descendant = if node.main {
                node.height >= known.facts.height
            } else {
                self.attachments
                    .get(&node.id)
                    .is_some_and(|(h, _)| *h >= known.facts.height)
            };
            if descendant {
                if invalid {
                    node.invalid = true;
                } else {
                    node.refused = true;
                }
            }
        }
        let best_affected = self.best.as_ref().is_some_and(|n| {
            if n.main {
                n.height >= known.facts.height
            } else {
                self.attachments
                    .get(&n.id)
                    .is_some_and(|(h, _)| *h >= known.facts.height)
            }
        });
        if best_affected {
            self.best = None;
        }
        self.reindex();
        match self.mark_epoch.checked_add(1) {
            Some(next) => self.mark_epoch = next,
            None => {
                self.fault = true;
                self.best = None;
                return Err(Error::CounterExhausted);
            }
        }
        Ok(())
    }
    /// Prepare a side insert using original parent work/sequence and all eligible interiors.
    /// Native header/PoW/body validation remains upstream; this is not an acceptance API.
    pub fn prepare_side(
        &self,
        view: &impl ColdView,
        id: BlockId,
        parent: BlockId,
        height: u64,
        own_work: U256,
    ) -> Result<Prepared> {
        self.check_queries()?;
        self.check_view(view)?;
        let old_best = self.best()?;
        if self.fact(view, &id)?.is_some() {
            return Err(crate::chain::ChainError::Duplicate.into());
        }
        let p = self
            .fact(view, &parent)?
            .ok_or(crate::chain::ChainError::UnknownParent)?;
        if p.invalid {
            return Err(crate::chain::ChainError::InvalidParent.into());
        }
        if p.height.checked_add(1) != Some(height) {
            return Err(crate::chain::ChainError::BadHeight.into());
        }
        let next = self
            .next_sequence
            .checked_add(1)
            .ok_or(Error::CounterExhausted)?;
        let attachment = if p.main {
            (p.height, p.id)
        } else {
            *self
                .attachments
                .get(&p.id)
                .ok_or(Error::Corrupt("side attachment"))?
        };
        let node = Facts {
            id,
            parent,
            height,
            work: p.work.saturating_add(own_work),
            sequence: self.next_sequence,
            main: false,
            invalid: false,
            refused: p.refused,
        };
        let mut after = self.copy_state();
        after.next_sequence = next;
        after.attachments.insert(id, attachment);
        after.nodes.insert(id, node.clone());
        after.reindex();
        if node.eligible() && node.work > old_best.work {
            after.best = Some(node);
        }
        after.bump_committed()?;
        Ok(Prepared {
            before: self.stamp,
            mark_epoch: self.mark_epoch,
            residency_epoch: self.residency_epoch,
            purpose: PreparedPurpose::Ordinary,
            after,
        })
    }
    fn bump_committed(&mut self) -> Result<()> {
        self.stamp.ledger = self
            .stamp
            .ledger
            .checked_add(1)
            .ok_or(Error::CounterExhausted)?;
        self.stamp.serial = self
            .stamp
            .serial
            .checked_add(1)
            .ok_or(Error::CounterExhausted)?;
        Ok(())
    }
    /// Ancestor through actual side skeleton until a proven common main prefix.
    pub fn ancestor(
        &self,
        view: &impl ColdView,
        id: &BlockId,
        height: u64,
    ) -> Result<Option<BlockId>> {
        self.check_queries()?;
        self.check_view(view)?;
        let Some(mut node) = self.fact(view, id)? else {
            return Ok(None);
        };
        for _ in 0..=self.nodes.len() {
            if node.height == height {
                return Ok(Some(node.id));
            }
            if node.height < height {
                return Ok(None);
            }
            if node.main {
                return Ok(Some(self.at(view, height)?.id));
            }
            node = self
                .fact(view, &node.parent)?
                .ok_or(Error::Corrupt("retained side parent"))?;
        }
        Err(Error::Corrupt("side ancestry cycle"))
    }
    /// Ordinary path planning with an early depth result, not an H-sized rejected vector.
    pub fn path(
        &self,
        view: &impl ColdView,
        from: &BlockId,
        to: &BlockId,
    ) -> Result<Option<PathPlan>> {
        self.check_queries()?;
        self.check_view(view)?;
        if *from != self.tip.id {
            return Err(Error::Corrupt("ordinary path must start at canonical tip"));
        }
        let Some(mut a) = self.fact(view, from)? else {
            return Ok(None);
        };
        let Some(mut b) = self.fact(view, to)? else {
            return Ok(None);
        };
        let start_height = a.height;
        let mut fork = None;
        for _ in 0..=self.nodes.len().saturating_mul(2).saturating_add(2) {
            if a.id == b.id {
                fork = Some(a.clone());
                break;
            }
            if a.main && b.main {
                fork = Some(self.at(view, a.height.min(b.height))?);
                break;
            }
            if a.main && a.height > b.height {
                a = self.at(view, b.height)?;
            } else if b.main && b.height > a.height {
                b = self.at(view, a.height)?;
            } else if a.height >= b.height {
                a = self
                    .fact(view, &a.parent)?
                    .ok_or(Error::Corrupt("path parent"))?;
            } else {
                b = self
                    .fact(view, &b.parent)?
                    .ok_or(Error::Corrupt("path parent"))?;
            }
        }
        let fork = fork.ok_or(Error::Corrupt("path cycle"))?;
        let depth = start_height
            .checked_sub(fork.height)
            .ok_or(Error::Corrupt("fork height"))?;
        if depth > self.horizon {
            let first_apply = self.ancestor(
                view,
                to,
                fork.height.checked_add(1).ok_or(Error::CounterExhausted)?,
            )?;
            return Ok(Some(PathPlan::TooDeep {
                fork: fork.id,
                depth,
                first_apply,
            }));
        }
        let mut undo = Vec::new();
        let mut apply = Vec::new();
        for (start, output) in [(*from, &mut undo), (*to, &mut apply)] {
            let mut cur = start;
            let budget = self
                .nodes
                .len()
                .saturating_add(usize::try_from(self.horizon).unwrap_or(usize::MAX))
                .saturating_add(1);
            let mut reached = false;
            for _ in 0..budget {
                if cur == fork.id {
                    reached = true;
                    break;
                }
                let node = self
                    .fact(view, &cur)?
                    .ok_or(Error::Corrupt("path missing"))?;
                output.push(cur);
                cur = node.parent;
            }
            if !reached {
                return Err(Error::Corrupt("unbounded path"));
            }
        }
        apply.reverse();
        Ok(Some(PathPlan::Within(Reorg {
            fork_point: fork.id,
            undo,
            apply,
        })))
    }
    fn unlink_side(&mut self, id: &BlockId) -> Result<()> {
        let node = self
            .nodes
            .get(id)
            .ok_or(Error::Corrupt("GC incarnation missing"))?;
        if node.main || id == &self.genesis.id {
            return Err(Error::Corrupt("GC main/root"));
        }
        self.nodes.remove(id);
        self.attachments.remove(id);
        self.reindex();
        Ok(())
    }
    /// Freeze exactly an original RAM phase before ANY fallible publication work.
    /// The budget is the existing caller's A or C budget, not a new retention parameter.
    pub fn begin_gc(&mut self, phase: GcPhase, cutoff: u64, budget: usize) -> Result<Vec<Facts>> {
        self.check_queries()?;
        if self.best()?.id != self.tip.id {
            return Ok(Vec::new());
        }
        let mut simulation = self.copy_state();
        let mut selected = Vec::new();
        while selected.len() < budget {
            let candidate = simulation
                .leaves
                .range(..(cutoff, [0; kd_core::field::ID_BYTES]))
                .find_map(|(_, id)| {
                    let n = simulation.nodes.get(id)?;
                    (!n.main
                        && *id != simulation.genesis.id
                        && Some(*id) != simulation.best.as_ref().map(|n| n.id)
                        && *id != simulation.tip.id)
                        .then_some(*id)
                });
            let Some(id) = candidate else { break };
            let node = simulation
                .nodes
                .get(&id)
                .cloned()
                .ok_or(Error::Corrupt("leaf vanished"))?;
            simulation.unlink_side(&id)?;
            selected.push(node);
        }
        if !selected.is_empty() {
            self.pending = Some(Pending {
                phase,
                selected: selected.clone(),
                cutoff,
                budget,
                stamp: self.stamp,
            });
        }
        Ok(selected)
    }
    /// Exact owed logical phase, not normal GC/selection. No reselection/new budget and no
    /// storage ACK is fabricated: only a private future receipt bridge can install after.
    pub fn prepare_pending_gc(&self, view: &impl ColdView) -> Result<Prepared> {
        self.check_view(view)?;
        let pending = self
            .pending
            .as_ref()
            .ok_or(Error::Corrupt("no pending GC"))?;
        if pending.stamp != self.stamp || pending.selected.len() > pending.budget {
            return Err(Error::Stale);
        }
        let mut after = self.copy_state();
        for expected in &pending.selected {
            let current = after
                .nodes
                .get(&expected.id)
                .ok_or(Error::Corrupt("GC missing"))?;
            if current.sequence != expected.sequence
                || current.parent != expected.parent
                || current.height != expected.height
                || current.height >= pending.cutoff
            {
                return Err(Error::Corrupt("GC incarnation changed"));
            }
            after.unlink_side(&expected.id)?;
        }
        after.pending = None;
        after.repair(view)?;
        after.bump_committed()?;
        Ok(Prepared {
            before: self.stamp,
            mark_epoch: self.mark_epoch,
            residency_epoch: self.residency_epoch,
            purpose: PreparedPurpose::OwedGc(pending.clone()),
            after,
        })
    }
    /// The frozen phase identity, for the original A->B->C continuation driver later.
    pub fn pending_phase(&self) -> Option<GcPhase> {
        self.pending.as_ref().map(|p| p.phase)
    }
    /// Diagnostic anchored cut; never inferred by height alone after a path change.
    pub fn invalid_root(&self) -> Option<BlockId> {
        self.invalid_cut.as_ref().map(|c| c.root)
    }
}

#[cfg(test)]
mod tests;
