//! Header-first sync: the queue of blocks whose headers are known (and checked, including
//! proof of work) but that the node does not have yet, their download (`GetBlockData`, then
//! the witnesses) from the peers that announced them, and the hand-over of complete blocks to
//! the node in chain order.
//!
//! Witnesses the node already holds (its pools and main-chain blocks, matched by `txid`) are not
//! downloaded again ([`Download::prefill`]): only the missing ones are requested, with paged
//! `GetWitness` if they are a suffix of the block, else with `GetBlockTxs` and their indexes.
//! A block completed with local witnesses is checked against its `witness_root` before it is
//! handed over; on a mismatch (a different witness of the same transaction) the local copies
//! are discarded and every witness is fetched from the peer, without penalty (spec 06 §6.4).
//!
//! A claiming block whose body comes without its epoch proofs (the peer pruned them, 06 §6.7)
//! is accepted here when its `tx_root` matches; the node decides whether it can do without
//! them (05 §5.10 step 4) and otherwise asks another peer.
//!
//! Only headers of branches whose cumulative work exceeded the best chain when they arrived
//! enter the queue (the manager keeps lower-work header chains per peer until they do).
//! Queued blocks of a branch that no longer has more work than the best chain leave the queue;
//! when the queue is full, the queued headers of the branches with the least work make room for
//! a branch with more; a complete block gives up its download slot to a block of a branch with
//! more work (audit H-2). No block of a branch below the minimum chain work of the release is
//! downloaded unless the branch passes a checkpoint (D179).
//!
//! Failing sources are retried with a backoff: once every live source of a block failed in a
//! round (`BlockNotFound`, an empty witness page, a timeout, wrong data), they are asked again
//! only after [`NOT_FOUND_RETRY`], doubled per further failed round up to [`RETRY_MAX`]; after
//! [`MAX_FAILED_ROUNDS`] the block and its queued descendants are dropped (audit M-1, H-2). A
//! request times out only if its peer delivered nothing for the timeout: a slow peer that keeps
//! delivering is not penalised for its pipelined requests (audit M-3).
//!
//! Memory is bounded: at most [`MAX_IN_PROGRESS`] bodies, and the witnesses of blocks being
//! downloaded are budgeted. Before a block's witnesses are requested, the most they can
//! weigh (`Σ WITNESS_MAX(shape)` over its transactions) is reserved against a global budget
//! ([`Download::with_limits`]); every witness is checked against its `WITNESS_MAX` on
//! arrival.
//!
//! Pure bookkeeping: the manager sends the requests and submits the blocks.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Duration;

use kd_core::ids;
use kd_core::types::{BlockBody, Header, Shape, Witness};
use kd_p2p::message::{MAX_BLOCK_TXS, TxWithWitness};
use ruint::aliases::U256;
use tokio::time::Instant;

use super::manager::PeerId;
use super::util::BoundedSet;
use crate::chain::BlockId;

/// Default maximum number of headers waiting for their blocks.
pub(crate) const MAX_PENDING: usize = 50_000;
/// Maximum number of blocks being downloaded or waiting for submission (bodies in memory).
pub(crate) const MAX_IN_PROGRESS: usize = 128;
/// Maximum number of blocks requested from one peer at a time.
pub(crate) const MAX_PER_PEER: usize = 16;
/// Default budget of witness and body bytes of blocks in progress.
pub(crate) const MAX_BUFFERED_BYTES: usize = 512 * 1024 * 1024;
/// Remembered timed-out requests (late replies to them are not penalised).
const LATE_MEMORY: usize = 4096;
/// After a `BlockNotFound` (06 §6.7, D116) or any other failure, a block whose every live
/// source failed is requested from them again only after this time (the wait an unanswered
/// request used to cost), doubled after every further failed round (audit M-1).
pub(crate) const NOT_FOUND_RETRY: Duration = Duration::from_secs(30);
/// The longest wait before the failed sources of a block are asked again.
pub(crate) const RETRY_MAX: Duration = Duration::from_secs(600);
/// Rounds in which every live source of a block failed, after which the block and its queued
/// descendants are dropped (its branch is withheld; headers announce it again, audit H-2).
pub(crate) const MAX_FAILED_ROUNDS: u32 = 5;
/// Failed-round counts of blocks taken out of the queue, remembered for when they are queued
/// again (a block refused for a reason that is not its own, e.g. pruned epoch proofs).
const FAILURE_MEMORY: usize = 1024;

/// The wait after `rounds` (≥ 1) failed rounds.
fn retry_delay(rounds: u32) -> Duration {
    let mut d = NOT_FOUND_RETRY;
    for _ in 1..rounds {
        d = d.saturating_mul(2);
        if d >= RETRY_MAX {
            return RETRY_MAX;
        }
    }
    d.min(RETRY_MAX)
}

/// Download state of one block.
#[derive(Debug)]
pub(crate) enum State {
    /// Waiting for a peer.
    Queued,
    /// `GetBlockData` sent.
    Requested { peer: PeerId, since: Instant },
    /// Body received; waiting for room in the witness budget before fetching witnesses.
    AwaitBudget { peer: PeerId, body: BlockBody },
    /// Body received; witnesses are being collected (local copies, then the missing ones
    /// from the peer).
    Witnessing {
        peer: PeerId,
        since: Instant,
        body: BlockBody,
        /// The witness of every transaction, once known.
        slots: Vec<Option<Witness>>,
        /// Indexes still missing, ascending.
        missing: Vec<u32>,
        /// The missing indexes are not a suffix of the block: they are fetched with
        /// `GetBlockTxs` instead of `GetWitness` pages.
        by_index: bool,
        /// Witnesses taken from the local pools (a witness-root mismatch may then be ours).
        local: usize,
        /// [`Download::prefill`] may still be applied (nothing requested or received yet).
        fresh: bool,
        /// Witness bytes held so far.
        bytes: usize,
    },
    /// Complete; waiting for its parent or for submission.
    Ready {
        body: BlockBody,
        witnesses: Vec<Witness>,
        from: PeerId,
    },
}

/// A block whose header is known.
#[derive(Debug)]
pub(crate) struct Pending {
    pub(crate) header: Header,
    /// Cumulative work of the chain ending with this header.
    pub(crate) work: U256,
    /// Largest cumulative work of a known branch through this header.
    pub(crate) branch_work: U256,
    /// Work of this header alone (`work(target)`), if known.
    pub(crate) own: Option<U256>,
    /// Peers that announced it (headers or compact block).
    pub(crate) sources: Vec<PeerId>,
    /// Peers that failed to deliver it.
    pub(crate) excluded: Vec<PeerId>,
    pub(crate) state: State,
    /// Bytes reserved in the buffer budget (body + maximum witness bytes).
    reserved: usize,
    /// Not handed over before this time ([`Download::hold`]).
    hold: Option<Instant>,
    /// Every live source failed: not requested again before this time (audit M-1).
    retry_at: Option<Instant>,
    /// Rounds in which every live source failed.
    rounds: u32,
    /// Sources that served the body without the epoch proofs its header commits to (they
    /// pruned them, 06 §6.7): the body is taken without them only once every source did so
    /// (05 §5.10 step 4 "if no peer has it", audit L-9).
    proofless: Vec<PeerId>,
}

/// A complete block taken out of the queue for submission.
#[derive(Debug)]
pub(crate) struct ReadyBlock {
    pub(crate) id: BlockId,
    pub(crate) header: Header,
    pub(crate) body: BlockBody,
    pub(crate) witnesses: Vec<Witness>,
    pub(crate) from: PeerId,
    pub(crate) work: U256,
    pub(crate) branch_work: U256,
    pub(crate) own: Option<U256>,
}

/// Result of a `BlockData` reply.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DataOutcome {
    /// Not requested from this peer.
    Unsolicited,
    /// A reply to a request that timed out (not penalised, ignored).
    Late,
    /// The body does not match the header's roots: the peer sent wrong data.
    BadBody,
    /// The body came without the epoch proofs its header commits to (pruned by the peer, not
    /// penalised) while other sources may still have them: asked elsewhere (audit L-9).
    Retry,
    /// Body stored; request witnesses from index 0.
    NeedWitnesses,
    /// Body stored; witnesses are fetched when the budget has room.
    Deferred,
    /// The block has no transactions: complete.
    Ready,
}

/// Result of a `BlockNotFound` entry.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NotFoundOutcome {
    /// The block was requested from this peer: queued again for another source.
    Requeued,
    /// A request to this peer timed out before (not penalised, ignored).
    Late,
    /// Not requested from this peer.
    Unsolicited,
}

/// Result of a `Witness` reply.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum WitnessOutcome {
    /// Not requested from this peer (or wrong offset).
    Unsolicited,
    /// A reply to a request that timed out (not penalised, ignored).
    Late,
    /// More witnesses needed: `GetWitness` from this index.
    Next(u32),
    /// More witnesses needed: `GetBlockTxs` with these indexes.
    NextTxs(Vec<u32>),
    /// Complete.
    Ready,
    /// The peer does not have the witnesses (empty page): try another peer.
    Unavailable,
    /// More witnesses than transactions, or a witness above `WITNESS_MAX`.
    TooMany,
    /// A `BlockTxs` transaction that is not the block's transaction at its index.
    WrongTx,
}

/// The next step of collecting a block's witnesses.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Fetch {
    /// Send `GetWitness` from this index.
    Witness(u32),
    /// Send `GetBlockTxs` with these indexes.
    Txs(Vec<u32>),
    /// The block is complete.
    Ready,
}

impl From<Fetch> for WitnessOutcome {
    fn from(f: Fetch) -> Self {
        match f {
            Fetch::Witness(s) => WitnessOutcome::Next(s),
            Fetch::Txs(v) => WitnessOutcome::NextTxs(v),
            Fetch::Ready => WitnessOutcome::Ready,
        }
    }
}

fn idx(i: u32) -> usize {
    usize::try_from(i).unwrap_or(usize::MAX)
}

/// A block whose witnesses are all missing.
fn witnessing(peer: PeerId, since: Instant, body: BlockBody) -> State {
    let n = body.txs.len();
    State::Witnessing {
        peer,
        since,
        slots: vec![None; n],
        missing: (0..n).filter_map(|i| u32::try_from(i).ok()).collect(),
        body,
        by_index: false,
        local: 0,
        fresh: true,
        bytes: 0,
    }
}

/// True if `missing` (ascending) is `k..n` for some `k`.
fn is_suffix(missing: &[u32], n: usize) -> bool {
    missing
        .iter()
        .rev()
        .enumerate()
        .all(|(k, i)| n.checked_sub(k + 1) == Some(idx(*i)))
}

/// What to do next with a block whose witnesses are being collected; completes it (state
/// [`State::Ready`]) when nothing is missing. A block completed with local witnesses whose
/// `witness_root` does not match starts over without them.
fn next_fetch(p: &mut Pending, reserved: &mut usize) -> Fetch {
    let State::Witnessing {
        missing, by_index, ..
    } = &p.state
    else {
        return Fetch::Ready;
    };
    if let Some(first) = missing.first() {
        return if *by_index {
            Fetch::Txs(missing.iter().copied().take(MAX_BLOCK_TXS).collect())
        } else {
            Fetch::Witness(*first)
        };
    }
    let State::Witnessing {
        peer,
        since,
        body,
        slots,
        local,
        bytes,
        ..
    } = std::mem::replace(&mut p.state, State::Queued)
    else {
        return Fetch::Ready;
    };
    let witnesses: Vec<Witness> = slots.into_iter().flatten().collect();
    if local > 0 && ids::witness_root(&body, &witnesses) != p.header.witness_root {
        // One of our copies is a different witness of the same transaction: fetch them all.
        let mut again = witnessing(peer, since, body);
        if let State::Witnessing { fresh, .. } = &mut again {
            *fresh = false;
        }
        p.state = again;
        return Fetch::Witness(0);
    }
    // Keep only what is actually held reserved.
    let held = body.encode().len().saturating_add(bytes);
    *reserved = reserved.saturating_sub(p.reserved).saturating_add(held);
    p.reserved = held;
    p.state = State::Ready {
        body,
        witnesses,
        from: peer,
    };
    Fetch::Ready
}

/// The download queue.
#[derive(Debug)]
pub(crate) struct Download {
    blocks: HashMap<BlockId, Pending>,
    by_height: BTreeSet<(u64, BlockId)>,
    max_pending: usize,
    budget: usize,
    reserved: usize,
    /// `WITNESS_MAX` for [2→2, 8→2].
    witness_max: [u64; 2],
    late: BoundedSet<(PeerId, BlockId)>,
    /// Multiset of the `branch_work` of the queued headers (the largest is the most-work
    /// queued header chain).
    branch_works: BTreeMap<U256, usize>,
    /// Cumulative work of the node's best chain.
    tip_work: U256,
    /// The minimum chain work of the release (D179): blocks of a branch with less are not
    /// downloaded.
    min_work: U256,
    /// The checkpoints of the release: a queued header that is one anchors its branch.
    checkpoints: BTreeMap<u64, BlockId>,
    /// When each peer last delivered something requested (audit M-3).
    progress: HashMap<PeerId, Instant>,
    /// Failed-round counts of blocks taken out of the queue ([`FAILURE_MEMORY`]).
    failures: HashMap<BlockId, u32>,
}

impl Default for Download {
    fn default() -> Self {
        Self::with_limits(MAX_PENDING, MAX_BUFFERED_BYTES, [262_144, 262_144])
    }
}

fn shape_index(s: Shape) -> usize {
    match s {
        Shape::TwoToTwo => 0,
        Shape::EightToTwo => 1,
    }
}

/// Encoded length of a witness without encoding it.
pub(crate) fn witness_len(w: &Witness) -> usize {
    // u8 proof count, then per proof: u8 system id, varint length, bytes.
    w.proofs.iter().fold(1usize, |acc, p| {
        let n = p.bytes.len();
        acc.saturating_add(1)
            .saturating_add(usize::try_from(kd_p2p::message::varint_len(n as u64)).unwrap_or(10))
            .saturating_add(n)
    })
}

impl Download {
    pub(crate) fn with_limits(max_pending: usize, budget: usize, witness_max: [u64; 2]) -> Self {
        Self {
            blocks: HashMap::new(),
            by_height: BTreeSet::new(),
            max_pending: max_pending.max(1),
            budget,
            reserved: 0,
            witness_max,
            late: BoundedSet::new(LATE_MEMORY),
            branch_works: BTreeMap::new(),
            tip_work: U256::ZERO,
            min_work: U256::ZERO,
            checkpoints: BTreeMap::new(),
            progress: HashMap::new(),
            failures: HashMap::new(),
        }
    }

    /// The checkpoints and the minimum chain work of the release (D179).
    pub(crate) fn set_checkpoints(&mut self, c: &crate::checkpoints::Checkpoints) {
        self.checkpoints = c.iter().collect();
        self.min_work = c.min_work();
    }

    /// The cumulative work of the node's best chain. Queued blocks of branches that no
    /// longer have more work leave the queue unless a request for them is in flight (06 §6.8:
    /// only branches with more work than the best chain are downloaded; audit H-2).
    pub(crate) fn set_tip_work(&mut self, work: U256) {
        self.tip_work = work;
        if self.branch_works.keys().next().is_none_or(|w| *w > work) {
            return;
        }
        let stale: Vec<BlockId> = self
            .blocks
            .iter()
            .filter(|(_, p)| {
                p.branch_work <= work
                    && matches!(
                        p.state,
                        State::Queued | State::Ready { .. } | State::AwaitBudget { .. }
                    )
            })
            .map(|(id, _)| *id)
            .collect();
        for id in stale {
            self.release(&id);
            self.remove(&id);
        }
    }

    /// Cumulative work of the most-work header chain known: the node's best chain or a
    /// queued branch.
    #[cfg(test)]
    pub(crate) fn best_known_work(&self) -> U256 {
        self.branch_works
            .keys()
            .next_back()
            .copied()
            .unwrap_or(U256::ZERO)
            .max(self.tip_work)
    }

    fn count_branch_work(&mut self, old: Option<U256>, new: Option<U256>) {
        if let Some(o) = old
            && let Some(c) = self.branch_works.get_mut(&o)
        {
            *c -= 1;
            if *c == 0 {
                self.branch_works.remove(&o);
            }
        }
        if let Some(n) = new {
            *self.branch_works.entry(n).or_insert(0) += 1;
        }
    }

    /// Remove a queued header.
    fn remove(&mut self, id: &BlockId) -> Option<Pending> {
        let p = self.blocks.remove(id)?;
        self.by_height.remove(&(p.header.height, *id));
        self.count_branch_work(Some(p.branch_work), None);
        Some(p)
    }

    /// Makes room in a full queue for a header of a branch with cumulative work `better`:
    /// queued headers (no request in flight) of branches with less work go, the least work and
    /// the highest first, a sixteenth of the queue at a time (audit H-2). False if none has
    /// less work.
    fn make_room(&mut self, better: U256) -> bool {
        if self.branch_works.keys().next().is_none_or(|w| *w >= better) {
            return false;
        }
        let mut cands: Vec<(U256, Reverse<u64>, BlockId)> = self
            .blocks
            .iter()
            .filter(|(_, p)| p.branch_work < better && matches!(p.state, State::Queued))
            .map(|(id, p)| (p.branch_work, Reverse(p.header.height), *id))
            .collect();
        if cands.is_empty() {
            return false;
        }
        cands.sort_unstable();
        let n = (self.max_pending / 16).max(1);
        for (_, _, id) in cands.into_iter().take(n) {
            self.remove(&id);
        }
        true
    }

    /// The work of `id`'s header alone (`work(target)`), for a header whose parent is not
    /// queued.
    pub(crate) fn set_own_work(&mut self, id: &BlockId, own: U256) {
        if let Some(p) = self.blocks.get_mut(id) {
            p.own = Some(own);
        }
    }

    /// Restore what a block taken out of the queue knew about its branch (it is queued
    /// again).
    pub(crate) fn restore(&mut self, id: &BlockId, own: Option<U256>) {
        if let Some(p) = self.blocks.get_mut(id) {
            p.own = p.own.or(own);
        }
    }

    pub(crate) fn contains(&self, id: &BlockId) -> bool {
        self.blocks.contains_key(id)
    }

    pub(crate) fn len(&self) -> usize {
        self.blocks.len()
    }

    /// Height of the highest queued header (a branch with more work than the best chain).
    pub(crate) fn max_height(&self) -> Option<u64> {
        self.by_height.last().map(|(h, _)| *h)
    }

    /// The highest queued header of the most-work queued branch.
    pub(crate) fn best_top(&self) -> Option<&Header> {
        let most = self.branch_works.keys().next_back()?;
        self.by_height
            .iter()
            .rev()
            .filter_map(|(_, id)| self.blocks.get(id))
            .find(|p| p.branch_work == *most)
            .map(|p| &p.header)
    }

    /// The queued header at `height` on the branch ending with the queued header `top`.
    pub(crate) fn queued_ancestor(&self, top: &BlockId, height: u64) -> Option<&Header> {
        let mut cur = *top;
        loop {
            let p = self.blocks.get(&cur)?;
            if p.header.height == height {
                return Some(&p.header);
            }
            if p.header.height < height {
                return None;
            }
            cur = p.header.prev_id;
        }
    }

    /// Free places in the queue.
    pub(crate) fn room(&self) -> usize {
        self.max_pending.saturating_sub(self.blocks.len())
    }

    /// Bytes reserved for bodies and witnesses of blocks in progress.
    #[cfg(test)]
    pub(crate) fn reserved(&self) -> usize {
        self.reserved
    }

    /// Height and cumulative work of a queued header.
    pub(crate) fn work(&self, id: &BlockId) -> Option<(u64, U256)> {
        self.blocks.get(id).map(|p| (p.header.height, p.work))
    }

    /// The queued ancestors of `id` up to and including `id`, oldest first (empty if `id` is
    /// not queued).
    pub(crate) fn chain_to(&self, id: &BlockId) -> Vec<Header> {
        let mut out = Vec::new();
        let mut cur = *id;
        while let Some(p) = self.blocks.get(&cur) {
            out.push(p.header.clone());
            cur = p.header.prev_id;
            if out.len() > self.blocks.len() {
                break;
            }
        }
        out.reverse();
        out
    }

    /// Raise the branch work of `id` and its queued ancestors to at least `work`.
    pub(crate) fn raise_branch_work(&mut self, id: &BlockId, work: U256) {
        let mut cur = *id;
        let mut steps = 0usize;
        let mut raised = Vec::new();
        while let Some(p) = self.blocks.get_mut(&cur) {
            if p.branch_work >= work || steps > self.max_pending {
                break;
            }
            raised.push(p.branch_work);
            p.branch_work = work;
            cur = p.header.prev_id;
            steps += 1;
        }
        for old in raised {
            self.count_branch_work(Some(old), Some(work));
        }
    }

    /// Queue a checked header announced by `source` (or add `source` to an existing entry).
    /// `work`: cumulative work of the chain ending with it; `branch_work`: of the best known
    /// branch through it. Returns false if the queue is full.
    pub(crate) fn add(
        &mut self,
        id: BlockId,
        header: Header,
        source: PeerId,
        work: U256,
        branch_work: U256,
    ) -> bool {
        if let Some(p) = self.blocks.get_mut(&id) {
            if !p.sources.contains(&source) {
                p.sources.push(source);
            }
            let old = p.branch_work;
            p.branch_work = p.branch_work.max(branch_work);
            let new = p.branch_work;
            self.count_branch_work(Some(old), Some(new));
            return true;
        }
        // Its queued ancestors are on a branch with at least this work (they never make room
        // for their own descendant).
        self.raise_branch_work(&header.prev_id, branch_work.max(work));
        if self.blocks.len() >= self.max_pending && !self.make_room(branch_work.max(work)) {
            return false;
        }
        let own = self
            .blocks
            .get(&header.prev_id)
            .and_then(|q| work.checked_sub(q.work));
        let height = header.height;
        self.by_height.insert((height, id));
        self.count_branch_work(None, Some(branch_work.max(work)));
        self.blocks.insert(
            id,
            Pending {
                own,
                header,
                work,
                branch_work: branch_work.max(work),
                sources: vec![source],
                excluded: Vec::new(),
                state: State::Queued,
                reserved: 0,
                hold: None,
                retry_at: None,
                rounds: self.failures.remove(&id).unwrap_or(0),
                proofless: Vec::new(),
            },
        );
        // A checkpoint anchors its branch: everything up to it is on the chain the release
        // knows, which has at least the minimum chain work (D179).
        if self.checkpoints.get(&height) == Some(&id) {
            self.raise_branch_work(&id, self.min_work);
        }
        true
    }

    /// Add `source` to a queued block. Returns false if it is not queued.
    pub(crate) fn add_source(&mut self, id: &BlockId, source: PeerId) -> bool {
        match self.blocks.get_mut(id) {
            Some(p) => {
                if !p.sources.contains(&source) {
                    p.sources.push(source);
                }
                true
            }
            None => false,
        }
    }

    fn in_progress(&self) -> usize {
        self.blocks
            .values()
            .filter(|p| !matches!(p.state, State::Queued))
            .count()
    }

    fn per_peer(&self) -> HashMap<PeerId, usize> {
        let mut m = HashMap::new();
        for p in self.blocks.values() {
            if let State::Requested { peer, .. }
            | State::Witnessing { peer, .. }
            | State::AwaitBudget { peer, .. } = p.state
            {
                *m.entry(peer).or_insert(0) += 1;
            }
        }
        m
    }

    /// Assign queued blocks (lowest first) to their least-loaded usable source. Returns the
    /// `GetBlockData` batches to send.
    #[cfg(test)]
    pub(crate) fn schedule(
        &mut self,
        usable: &HashSet<PeerId>,
        now: Instant,
    ) -> Vec<(PeerId, Vec<BlockId>)> {
        self.schedule_except(usable, now, |_| false)
    }

    /// [`Download::schedule`], leaving out the blocks for which `skip` is true (blocks being
    /// completed another way, e.g. from a compact block: they stay queued).
    pub(crate) fn schedule_except(
        &mut self,
        usable: &HashSet<PeerId>,
        now: Instant,
        skip: impl Fn(&BlockId) -> bool,
    ) -> Vec<(PeerId, Vec<BlockId>)> {
        let mut budget = MAX_IN_PROGRESS.saturating_sub(self.in_progress());
        let mut load = self.per_peer();
        let mut batches: HashMap<PeerId, Vec<BlockId>> = HashMap::new();
        // Complete blocks `(height, id, branch work)`, lowest first, computed once every slot
        // is taken.
        let mut ready: Option<Vec<(u64, BlockId, U256)>> = None;
        let most_work = self.branch_works.keys().next_back().copied();
        // Blocks whose sources failed too often (dropped after the loop).
        let mut withheld = Vec::new();
        for (height, id) in &self.by_height {
            if budget == 0 {
                // A complete block gives up its slot to a block below it (it cannot be handed
                // over before that one, or another block below it, is stored) or to a block of
                // a branch with more work (audit H-2): stop once no complete block can.
                let r = ready.get_or_insert_with(|| self.ready_by_height());
                let Some(least) = r.iter().map(|x| x.2).min() else {
                    break;
                };
                if r.last().is_none_or(|(h, ..)| h <= height)
                    && most_work.is_none_or(|w| w <= least)
                {
                    break;
                }
            }
            let Some(p) = self.blocks.get_mut(id) else {
                continue;
            };
            if !matches!(p.state, State::Queued) || skip(id) {
                continue;
            }
            // Not below the minimum chain work unless anchored by a checkpoint (D179).
            if p.branch_work < self.min_work {
                continue;
            }
            let live: Vec<PeerId> = p
                .sources
                .iter()
                .copied()
                .filter(|s| usable.contains(s))
                .collect();
            if !live.is_empty() && live.iter().all(|s| p.excluded.contains(s)) {
                // Every live source failed in this round: they are asked again after a wait
                // that doubles per failed round (audit M-1); a block that keeps failing is
                // dropped with its descendants (audit H-2).
                match p.retry_at {
                    Some(t) if now >= t => {
                        p.excluded.clear();
                        p.retry_at = None;
                    }
                    Some(_) => continue,
                    None => {
                        p.rounds = p.rounds.saturating_add(1);
                        if p.rounds > MAX_FAILED_ROUNDS {
                            withheld.push(*id);
                        } else {
                            p.retry_at = Some(now + retry_delay(p.rounds));
                        }
                        continue;
                    }
                }
            }
            let best = live
                .iter()
                .copied()
                .filter(|s| !p.excluded.contains(s))
                .filter(|s| load.get(s).copied().unwrap_or(0) < MAX_PER_PEER)
                .min_by_key(|s| load.get(s).copied().unwrap_or(0));
            let Some(peer) = best else {
                continue;
            };
            if budget == 0 {
                // The slot of a complete block of a branch with less work (the least, the
                // highest among equals), else of the highest complete block above this one.
                let bw = p.branch_work;
                let Some(r) = ready.as_mut() else {
                    break;
                };
                let pick = r
                    .iter()
                    .enumerate()
                    .filter(|(_, x)| x.2 < bw)
                    .min_by_key(|(_, x)| (x.2, Reverse(x.0)))
                    .map(|(i, _)| i)
                    .or_else(|| {
                        r.last()
                            .filter(|x| x.0 > *height)
                            .map(|_| r.len().saturating_sub(1))
                    });
                let Some(i) = pick else {
                    continue;
                };
                let (_, victim, _) = r.remove(i);
                if let Some(v) = self.blocks.get_mut(&victim) {
                    self.reserved = self.reserved.saturating_sub(v.reserved);
                    v.reserved = 0;
                    v.state = State::Queued;
                }
                budget = 1;
            }
            let Some(p) = self.blocks.get_mut(id) else {
                continue;
            };
            p.state = State::Requested { peer, since: now };
            // A new round: the backoff starts again (doubled) if it fails as a whole.
            p.retry_at = None;
            *load.entry(peer).or_insert(0) += 1;
            batches.entry(peer).or_default().push(*id);
            budget -= 1;
        }
        for id in withheld {
            tracing::debug!(
                "dropping block {} and its queued descendants: no source delivers it",
                hex::encode(id)
            );
            self.drop_with_descendants(&id);
        }
        batches.into_iter().collect()
    }

    /// The complete blocks (state [`State::Ready`]) with their branch work, lowest first.
    fn ready_by_height(&self) -> Vec<(u64, BlockId, U256)> {
        self.by_height
            .iter()
            .filter_map(|(h, id)| {
                let p = self.blocks.get(id)?;
                matches!(p.state, State::Ready { .. }).then_some((*h, *id, p.branch_work))
            })
            .collect()
    }

    /// Drop the body and witnesses of a complete block and queue it again (it is fetched
    /// anew, from any of its sources).
    fn unready(&mut self, id: &BlockId) {
        self.release(id);
        if let Some(p) = self.blocks.get_mut(id)
            && matches!(p.state, State::Ready { .. })
        {
            p.state = State::Queued;
        }
    }

    fn release(&mut self, id: &BlockId) {
        if let Some(p) = self.blocks.get_mut(id) {
            self.reserved = self.reserved.saturating_sub(p.reserved);
            p.reserved = 0;
        }
    }

    fn reserve_room(&self, need: usize) -> bool {
        // A block larger than the whole budget is still downloaded, alone.
        self.reserved.saturating_add(need) <= self.budget || self.reserved == 0
    }

    /// The most witness bytes a body's transactions may carry.
    fn max_witness_bytes(&self, body: &BlockBody) -> usize {
        body.txs.iter().fold(0usize, |acc, t| {
            let w = self.witness_max[shape_index(t.shape)];
            acc.saturating_add(usize::try_from(w).unwrap_or(usize::MAX))
        })
    }

    /// A `BlockData` reply.
    pub(crate) fn on_block_data(
        &mut self,
        peer: PeerId,
        header: &Header,
        body: BlockBody,
        now: Instant,
    ) -> DataOutcome {
        let id = ids::block_id(header);
        let requested = self
            .blocks
            .get(&id)
            .is_some_and(|p| matches!(p.state, State::Requested { peer: q, .. } if q == peer));
        if !requested {
            if self.late.contains(&(peer, id)) {
                return DataOutcome::Late;
            }
            return DataOutcome::Unsolicited;
        }
        // A body without epoch proofs may be one whose proofs the peer pruned (06 §6.7).
        let proofs_ok = body.epoch_proofs.is_empty() || ids::epoch_root(&body) == header.epoch_root;
        if ids::tx_root(&body) != header.tx_root || !proofs_ok {
            self.requeue(&id, Some(peer));
            return DataOutcome::BadBody;
        }
        self.progress.insert(peer, now);
        // Without the proofs its header commits to: taken so only once no other source can
        // serve them (05 §5.10 step 4 "if no peer has it", audit L-9).
        let pruned = body.epoch_proofs.is_empty() && ids::epoch_root(&body) != header.epoch_root;
        if pruned && let Some(p) = self.blocks.get_mut(&id) {
            if !p.proofless.contains(&peer) {
                p.proofless.push(peer);
            }
            if p.sources.iter().any(|s| !p.proofless.contains(s)) {
                self.requeue(&id, Some(peer));
                return DataOutcome::Retry;
            }
        }
        let body_len = body.encode().len();
        let need = body_len.saturating_add(self.max_witness_bytes(&body));
        let room = self.reserve_room(need);
        let Some(p) = self.blocks.get_mut(&id) else {
            return DataOutcome::Unsolicited;
        };
        if body.txs.is_empty() {
            // Only the body is held: charged to the budget until it is submitted.
            p.reserved = body_len;
            self.reserved = self.reserved.saturating_add(body_len);
            p.state = State::Ready {
                body,
                witnesses: Vec::new(),
                from: peer,
            };
            return DataOutcome::Ready;
        }
        if !room {
            p.state = State::AwaitBudget { peer, body };
            return DataOutcome::Deferred;
        }
        p.reserved = need;
        self.reserved = self.reserved.saturating_add(need);
        p.state = witnessing(peer, now, body);
        DataOutcome::NeedWitnesses
    }

    /// A `BlockNotFound` entry: `peer` does not hold the body of `id` (06 §6.7, D116). A
    /// block requested from it is queued again at once, for another source, without penalty.
    pub(crate) fn on_not_found(
        &mut self,
        peer: PeerId,
        id: &BlockId,
        now: Instant,
    ) -> NotFoundOutcome {
        let requested = self
            .blocks
            .get(id)
            .is_some_and(|p| matches!(p.state, State::Requested { peer: q, .. } if q == peer));
        if !requested {
            return if self.late.contains(&(peer, *id)) {
                NotFoundOutcome::Late
            } else {
                NotFoundOutcome::Unsolicited
            };
        }
        self.progress.insert(peer, now);
        self.requeue(id, Some(peer));
        NotFoundOutcome::Requeued
    }

    /// Blocks waiting for budget whose witnesses can be fetched now: `(peer, id)` to start
    /// collecting witnesses for ([`Download::prefill`], lowest first).
    pub(crate) fn start_deferred(&mut self, now: Instant) -> Vec<(PeerId, BlockId)> {
        let waiting: Vec<(u64, BlockId)> = self
            .by_height
            .iter()
            .filter(|(_, id)| {
                self.blocks
                    .get(id)
                    .is_some_and(|p| matches!(p.state, State::AwaitBudget { .. }))
            })
            .copied()
            .collect();
        let mut out = Vec::new();
        let mut ready: Option<Vec<(u64, BlockId, U256)>> = None;
        for (height, id) in waiting {
            let Some(need) = self.blocks.get(&id).and_then(|p| match &p.state {
                State::AwaitBudget { body, .. } => Some(
                    body.encode()
                        .len()
                        .saturating_add(self.max_witness_bytes(body)),
                ),
                _ => None,
            }) else {
                continue;
            };
            if !self.reserve_room(need) {
                // Complete blocks above this one may wait for exactly this block, and their
                // budget is only freed once they are handed over: drop the highest of them
                // (they are fetched again) instead of waiting forever.
                let r = ready.get_or_insert_with(|| self.ready_by_height());
                while !self.reserve_room(need) {
                    match r.last() {
                        Some(&(h, victim, _)) if h > height => {
                            r.pop();
                            self.unready(&victim);
                        }
                        _ => break,
                    }
                }
                if !self.reserve_room(need) {
                    break;
                }
            }
            let Some(p) = self.blocks.get_mut(&id) else {
                continue;
            };
            let State::AwaitBudget { peer, body } = std::mem::replace(&mut p.state, State::Queued)
            else {
                continue;
            };
            p.reserved = need;
            self.reserved = self.reserved.saturating_add(need);
            p.state = witnessing(peer, now, body);
            out.push((peer, id));
        }
        out
    }

    /// The peer and the transaction ids of a block whose witnesses are about to be
    /// collected (nothing requested yet), for looking up local copies.
    pub(crate) fn prefill_txids(
        &self,
        id: &BlockId,
    ) -> Option<(PeerId, Vec<[u8; kd_core::field::ID_BYTES]>)> {
        match &self.blocks.get(id)?.state {
            State::Witnessing {
                peer,
                body,
                fresh: true,
                ..
            } => Some((*peer, body.txs.iter().map(ids::txid).collect())),
            _ => None,
        }
    }

    /// The witness bytes reserved for a block whose witnesses are being collected
    /// (`Σ WITNESS_MAX(shape)` over its transactions): also the most that looking up local
    /// copies in stored blocks may read ([`super::prefill`]).
    pub(crate) fn witness_cap(&self, id: &BlockId) -> Option<usize> {
        match &self.blocks.get(id)?.state {
            State::Witnessing { body, .. } => Some(self.max_witness_bytes(body)),
            _ => None,
        }
    }

    /// Fill in the witnesses the node already holds (`local[i]` for transaction `i`, from
    /// [`Download::prefill_txids`]) and say what to request from `peer`. `None` if the block
    /// is no longer waiting for that (nothing to send). A local witness above `WITNESS_MAX`
    /// is not used; a `local` of the wrong length is ignored.
    pub(crate) fn prefill(
        &mut self,
        id: &BlockId,
        peer: PeerId,
        local: Vec<Option<Witness>>,
        now: Instant,
    ) -> Option<Fetch> {
        let witness_max = self.witness_max;
        let p = self.blocks.get_mut(id)?;
        let State::Witnessing {
            peer: q,
            since,
            body,
            slots,
            missing,
            by_index,
            local: n_local,
            fresh,
            bytes,
        } = &mut p.state
        else {
            return None;
        };
        if *q != peer || !*fresh {
            return None;
        }
        *fresh = false;
        *since = now;
        if local.len() == slots.len() {
            for ((slot, w), t) in slots.iter_mut().zip(local).zip(&body.txs) {
                let Some(w) = w else {
                    continue;
                };
                let len = witness_len(&w);
                if len as u64 > witness_max[shape_index(t.shape)] {
                    continue;
                }
                *bytes = bytes.saturating_add(len);
                *slot = Some(w);
                *n_local += 1;
            }
            *missing = slots
                .iter()
                .enumerate()
                .filter(|(_, s)| s.is_none())
                .filter_map(|(i, _)| u32::try_from(i).ok())
                .collect();
            *by_index = !is_suffix(missing, slots.len());
        }
        Some(next_fetch(p, &mut self.reserved))
    }

    fn not_expected(&self, peer: PeerId, id: &BlockId) -> WitnessOutcome {
        if self.late.contains(&(peer, *id)) {
            WitnessOutcome::Late
        } else {
            WitnessOutcome::Unsolicited
        }
    }

    /// The peer could not deliver: re-queue the block without it.
    fn fail(p: &mut Pending, reserved: &mut usize, peer: PeerId) {
        p.excluded.push(peer);
        p.state = State::Queued;
        *reserved = reserved.saturating_sub(p.reserved);
        p.reserved = 0;
    }

    /// A `Witness` reply.
    pub(crate) fn on_witness(
        &mut self,
        peer: PeerId,
        id: &BlockId,
        start: u32,
        page: Vec<Witness>,
        now: Instant,
    ) -> WitnessOutcome {
        let witness_max = self.witness_max;
        let expected = self.blocks.get(id).is_some_and(|p| {
            matches!(&p.state, State::Witnessing { peer: q, missing, by_index: false, .. }
                if *q == peer && missing.first() == Some(&start))
        });
        if !expected {
            return self.not_expected(peer, id);
        }
        let Some(p) = self.blocks.get_mut(id) else {
            return WitnessOutcome::Unsolicited;
        };
        let State::Witnessing {
            since,
            body,
            slots,
            missing,
            fresh,
            bytes,
            ..
        } = &mut p.state
        else {
            return WitnessOutcome::Unsolicited;
        };
        if page.is_empty() {
            Self::fail(p, &mut self.reserved, peer);
            return WitnessOutcome::Unavailable;
        }
        // The missing indexes are `start..n`, so page entry `k` is transaction `missing[k]`.
        if page.len() > missing.len() {
            Self::fail(p, &mut self.reserved, peer);
            return WitnessOutcome::TooMany;
        }
        let oversized = page.iter().zip(missing.iter()).any(|(w, i)| {
            let max = body
                .txs
                .get(idx(*i))
                .map_or(0, |t| witness_max[shape_index(t.shape)]);
            witness_len(w) as u64 > max
        });
        if oversized {
            Self::fail(p, &mut self.reserved, peer);
            return WitnessOutcome::TooMany;
        }
        let n = page.len();
        for (w, i) in page.into_iter().zip(missing.iter()) {
            *bytes = bytes.saturating_add(witness_len(&w));
            if let Some(slot) = slots.get_mut(idx(*i)) {
                *slot = Some(w);
            }
        }
        missing.drain(..n);
        *since = now;
        *fresh = false;
        self.progress.insert(peer, now);
        next_fetch(p, &mut self.reserved).into()
    }

    /// A `BlockTxs` reply for a block whose missing witnesses were requested by index (a
    /// prefix of the requested indexes, in order). The transactions must be the block's own
    /// (equal to the body's at their index).
    pub(crate) fn on_block_txs(
        &mut self,
        peer: PeerId,
        id: &BlockId,
        txs: Vec<TxWithWitness>,
        now: Instant,
    ) -> WitnessOutcome {
        let witness_max = self.witness_max;
        let expected = self.blocks.get(id).is_some_and(
            |p| matches!(&p.state, State::Witnessing { peer: q, by_index: true, .. } if *q == peer),
        );
        if !expected {
            return self.not_expected(peer, id);
        }
        let Some(p) = self.blocks.get_mut(id) else {
            return WitnessOutcome::Unsolicited;
        };
        let State::Witnessing {
            since,
            body,
            slots,
            missing,
            fresh,
            bytes,
            ..
        } = &mut p.state
        else {
            return WitnessOutcome::Unsolicited;
        };
        if txs.is_empty() {
            Self::fail(p, &mut self.reserved, peer);
            return WitnessOutcome::Unavailable;
        }
        if txs.len() > missing.len().min(MAX_BLOCK_TXS) {
            Self::fail(p, &mut self.reserved, peer);
            return WitnessOutcome::TooMany;
        }
        let mut bad = None;
        for (t, i) in txs.iter().zip(missing.iter()) {
            match body.txs.get(idx(*i)) {
                Some(own) if *own == t.tx => {
                    if witness_len(&t.witness) as u64 > witness_max[shape_index(own.shape)] {
                        bad = Some(WitnessOutcome::TooMany);
                        break;
                    }
                }
                _ => {
                    bad = Some(WitnessOutcome::WrongTx);
                    break;
                }
            }
        }
        if let Some(bad) = bad {
            Self::fail(p, &mut self.reserved, peer);
            return bad;
        }
        let n = txs.len();
        for (t, i) in txs.into_iter().zip(missing.iter()) {
            *bytes = bytes.saturating_add(witness_len(&t.witness));
            if let Some(slot) = slots.get_mut(idx(*i)) {
                *slot = Some(t.witness);
            }
        }
        missing.drain(..n);
        *since = now;
        *fresh = false;
        self.progress.insert(peer, now);
        next_fetch(p, &mut self.reserved).into()
    }

    /// Complete blocks (lowest first), with their parents; held blocks only once their hold
    /// expired.
    pub(crate) fn ready_candidates(&self) -> Vec<(BlockId, BlockId)> {
        let now = Instant::now();
        self.by_height
            .iter()
            .filter_map(|(_, id)| {
                let p = self.blocks.get(id)?;
                (matches!(p.state, State::Ready { .. }) && p.hold.is_none_or(|t| t <= now))
                    .then_some((*id, p.header.prev_id))
            })
            .collect()
    }

    /// Do not hand over the block before `until` (a block completed from stem transactions,
    /// spec 06 §6.3).
    pub(crate) fn hold(&mut self, id: &BlockId, until: Instant) {
        if let Some(p) = self.blocks.get_mut(id) {
            p.hold = Some(until);
        }
    }

    /// Drop a block that is only queued (no request in flight): it was stored another way.
    pub(crate) fn forget_queued(&mut self, id: &BlockId) {
        if self
            .blocks
            .get(id)
            .is_some_and(|p| matches!(p.state, State::Queued))
        {
            self.remove(id);
        }
    }

    /// Remove a complete block from the queue.
    pub(crate) fn take_ready(&mut self, id: &BlockId) -> Option<ReadyBlock> {
        if !self
            .blocks
            .get(id)
            .is_some_and(|p| matches!(p.state, State::Ready { .. }))
        {
            return None;
        }
        self.release(id);
        let p = self.remove(id)?;
        if p.rounds > 0 {
            // Queued again if the node refuses it for a reason that is not the block's own
            // (e.g. its epoch proofs were pruned): its sources keep their backoff (audit M-1).
            if self.failures.len() >= FAILURE_MEMORY {
                self.failures.clear();
            }
            self.failures.insert(*id, p.rounds);
        }
        match p.state {
            State::Ready {
                body,
                witnesses,
                from,
            } => Some(ReadyBlock {
                id: *id,
                header: p.header,
                body,
                witnesses,
                from,
                work: p.work,
                branch_work: p.branch_work,
                own: p.own,
            }),
            _ => None,
        }
    }

    /// Re-queue a block that `failed` could not deliver.
    pub(crate) fn requeue(&mut self, id: &BlockId, failed: Option<PeerId>) {
        self.release(id);
        if let Some(p) = self.blocks.get_mut(id) {
            if let Some(f) = failed
                && !p.excluded.contains(&f)
            {
                p.excluded.push(f);
            }
            p.state = State::Queued;
        }
    }

    /// Drop a block and every queued descendant (the block is invalid). Returns the ids.
    pub(crate) fn drop_with_descendants(&mut self, id: &BlockId) -> Vec<BlockId> {
        let mut children: HashMap<BlockId, Vec<BlockId>> = HashMap::new();
        for (k, p) in &self.blocks {
            children.entry(p.header.prev_id).or_default().push(*k);
        }
        let mut dropped = vec![*id];
        let mut frontier = vec![*id];
        while let Some(parent) = frontier.pop() {
            for c in children.get(&parent).into_iter().flatten() {
                dropped.push(*c);
                frontier.push(*c);
            }
        }
        for d in &dropped {
            self.release(d);
            // A reply to a request in flight is late, not unsolicited (not penalised).
            if let Some(
                State::Requested { peer, .. }
                | State::Witnessing { peer, .. }
                | State::AwaitBudget { peer, .. },
            ) = self.blocks.get(d).map(|p| &p.state)
            {
                self.late.insert((*peer, *d));
            }
            self.remove(d);
        }
        dropped
    }

    /// A peer disconnected: re-queue what it was delivering, forget it as a source, and drop
    /// queued headers nobody else announced.
    pub(crate) fn peer_gone(&mut self, peer: PeerId) {
        let mut orphaned = Vec::new();
        let mut release = Vec::new();
        for (id, p) in &mut self.blocks {
            if let State::Requested { peer: q, .. }
            | State::Witnessing { peer: q, .. }
            | State::AwaitBudget { peer: q, .. } = p.state
                && q == peer
            {
                p.state = State::Queued;
                release.push(*id);
            }
            p.sources.retain(|s| *s != peer);
            p.excluded.retain(|s| *s != peer);
            if p.sources.is_empty() && matches!(p.state, State::Queued) {
                orphaned.push(*id);
            }
        }
        for id in release {
            self.release(&id);
        }
        for id in orphaned {
            self.remove(&id);
        }
        self.progress.remove(&peer);
    }

    /// Re-queue requests older than `timeout` with another source; returns the peers that
    /// timed out (each once). Their late replies are not penalised. A request counts from its
    /// sending or from its peer's latest delivery, whichever is later: a peer that delivers is
    /// slow, not unresponsive, and keeps its pipelined requests (06 §6.8, audit M-3).
    pub(crate) fn timeouts(&mut self, now: Instant, timeout: Duration) -> Vec<PeerId> {
        let mut slow = Vec::new();
        let mut release = Vec::new();
        let progress = &self.progress;
        for (id, p) in &mut self.blocks {
            if let State::Requested { peer, since } | State::Witnessing { peer, since, .. } =
                p.state
                && now.duration_since(progress.get(&peer).map_or(since, |t| since.max(*t)))
                    > timeout
            {
                if !slow.contains(&peer) {
                    slow.push(peer);
                }
                if !p.excluded.contains(&peer) {
                    p.excluded.push(peer);
                }
                self.late.insert((peer, *id));
                p.state = State::Queued;
                release.push(*id);
            }
        }
        for id in release {
            self.release(&id);
        }
        slow
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kd_core::types::{Coinbase, Proof, Tx};

    fn header(height: u64, prev: BlockId, nonce: u64) -> Header {
        Header {
            height,
            timestamp: 1,
            prev_id: prev,
            tx_root: ids::tx_root(&body(0)),
            witness_root: [0; 48],
            state_root: [0; 52],
            weight: 0,
            fees: 0,
            generated: 0,
            epochs_proven: 0,
            epoch_root: ids::epoch_root(&body(0)),
            nonce,
        }
    }

    fn header_for(height: u64, prev: BlockId, b: &BlockBody) -> Header {
        Header {
            tx_root: ids::tx_root(b),
            epoch_root: ids::epoch_root(b),
            ..header(height, prev, 0)
        }
    }

    fn body(txs: usize) -> BlockBody {
        let tx = Tx {
            shape: kd_core::types::Shape::TwoToTwo,
            fee_tier: 0,
            anchor: 0,
            nullifiers: vec![[1; 36], [2; 36]],
            outputs: std::array::from_fn(|_| kd_core::types::Output {
                cm: [0; 52],
                tag: [0; 8],
                enc_v: [0; 8],
                kem_ct: None,
            }),
        };
        BlockBody {
            coinbase: Coinbase {
                height: 1,
                outputs: vec![],
                claims: vec![],
                extra_nonce: vec![],
            },
            txs: vec![tx; txs],
            epoch_proofs: vec![],
        }
    }

    fn witness(len: usize) -> Witness {
        Witness {
            proofs: vec![Proof {
                system_id: 1,
                bytes: vec![1; len],
            }],
        }
    }

    fn one() -> U256 {
        U256::from(1u8)
    }

    #[test]
    fn witness_len_matches_encoding() {
        for n in [0, 1, 127, 128, 70_000] {
            let w = witness(n);
            assert_eq!(witness_len(&w), w.encode().len());
        }
    }

    #[test]
    fn download_flow_with_witness_pages() {
        let mut d = Download::default();
        let h1 = header(1, [0; 48], 0);
        let id1 = ids::block_id(&h1);
        let b2 = body(2);
        let h2 = header_for(2, id1, &b2);
        let id2 = ids::block_id(&h2);
        assert!(d.add(id1, h1.clone(), 7, one(), one()));
        assert!(d.add(id2, h2.clone(), 7, one(), one()));
        let now = Instant::now();
        let usable: HashSet<PeerId> = [7].into_iter().collect();
        let batches = d.schedule(&usable, now);
        assert_eq!(batches, vec![(7, vec![id1, id2])]);
        // Nothing left to schedule.
        assert!(d.schedule(&usable, now).is_empty());
        assert_eq!(
            d.on_block_data(8, &h1, body(0), now),
            DataOutcome::Unsolicited
        );
        assert_eq!(d.on_block_data(7, &h1, body(0), now), DataOutcome::Ready);
        assert_eq!(
            d.on_block_data(7, &h2, b2.clone(), now),
            DataOutcome::NeedWitnesses
        );
        assert!(d.reserved() >= 2 * 262_144);
        assert_eq!(
            d.on_witness(7, &id2, 1, vec![witness(1)], now),
            WitnessOutcome::Unsolicited
        );
        assert_eq!(
            d.on_witness(7, &id2, 0, vec![witness(1)], now),
            WitnessOutcome::Next(1)
        );
        assert_eq!(
            d.on_witness(7, &id2, 1, vec![witness(1)], now),
            WitnessOutcome::Ready
        );
        assert!(d.reserved() < 1024, "only held bytes stay reserved");
        let ready = d.ready_candidates();
        assert_eq!(ready, vec![(id1, [0; 48]), (id2, id1)]);
        let b = d.take_ready(&id2).expect("ready");
        assert_eq!(b.witnesses.len(), 2);
        assert_eq!(d.len(), 1);
        d.take_ready(&id1).expect("ready");
        assert_eq!(d.reserved(), 0);
    }

    #[test]
    fn block_not_found_moves_the_request_at_once() {
        // 06 §6.7 (D116): a peer without the body says so; the block goes to another source
        // immediately, and back to the same peers only after NOT_FOUND_RETRY.
        let mut d = Download::default();
        let b = body(0);
        let h = header_for(1, [0; 48], &b);
        let id = ids::block_id(&h);
        d.add(id, h.clone(), 1, one(), one());
        d.add_source(&id, 2);
        let usable: HashSet<PeerId> = [1, 2].into_iter().collect();
        let now = Instant::now();
        let first = d.schedule(&usable, now);
        assert_eq!(first.len(), 1);
        let (p1, _) = first[0].clone();
        let p2 = if p1 == 1 { 2 } else { 1 };
        // Unsolicited from the other peer.
        assert_eq!(d.on_not_found(p2, &id, now), NotFoundOutcome::Unsolicited);
        assert_eq!(d.on_not_found(p1, &id, now), NotFoundOutcome::Requeued);
        assert_eq!(d.schedule(&usable, now), vec![(p2, vec![id])]);
        assert_eq!(d.on_not_found(p2, &id, now), NotFoundOutcome::Requeued);
        // Both said they lack it: no new request before the retry time ...
        assert!(d.schedule(&usable, now).is_empty());
        assert!(
            d.schedule(&usable, now + NOT_FOUND_RETRY - Duration::from_secs(1))
                .is_empty()
        );
        // ... then one of them is asked again, and the body is accepted.
        let again = d.schedule(&usable, now + NOT_FOUND_RETRY);
        assert_eq!(again.len(), 1);
        let (p, _) = again[0].clone();
        assert_eq!(d.on_block_data(p, &h, b, now), DataOutcome::Ready);
        // A late entry after a timeout is ignored.
        let b2 = body(0);
        let h2 = header_for(2, id, &b2);
        let id2 = ids::block_id(&h2);
        d.add(id2, h2, 1, one(), one());
        let only1: HashSet<PeerId> = [1].into_iter().collect();
        d.schedule(&only1, now);
        assert_eq!(
            d.timeouts(now + Duration::from_secs(60), Duration::from_secs(30)),
            vec![1]
        );
        assert_eq!(d.on_not_found(1, &id2, now), NotFoundOutcome::Late);
    }

    #[test]
    fn bodies_and_witnesses_are_checked_and_budgeted() {
        // Budget for one 2-transaction block only.
        let mut d = Download::with_limits(100, 3 * 262_144, [262_144, 262_144]);
        let b = body(2);
        let ha = header_for(1, [0; 48], &b);
        let hb = Header {
            nonce: 1,
            ..ha.clone()
        };
        let (ia, ib) = (ids::block_id(&ha), ids::block_id(&hb));
        d.add(ia, ha.clone(), 1, one(), one());
        d.add(ib, hb.clone(), 1, one(), one());
        let now = Instant::now();
        let usable: HashSet<PeerId> = [1].into_iter().collect();
        d.schedule(&usable, now);
        // A body that does not match the header is the peer's fault; its only source is asked
        // again after the backoff (audit M-1), not at once.
        assert_eq!(d.on_block_data(1, &ha, body(3), now), DataOutcome::BadBody);
        assert!(d.schedule(&usable, now).is_empty());
        let now = now + NOT_FOUND_RETRY;
        assert_eq!(d.schedule(&usable, now), vec![(1, vec![ia])]);
        assert_eq!(
            d.on_block_data(1, &ha, b.clone(), now),
            DataOutcome::NeedWitnesses
        );
        assert_eq!(
            d.on_block_data(1, &hb, b.clone(), now),
            DataOutcome::Deferred
        );
        assert!(d.start_deferred(now).is_empty());
        // A witness above WITNESS_MAX is refused.
        assert_eq!(
            d.on_witness(1, &ia, 0, vec![witness(262_144)], now),
            WitnessOutcome::TooMany
        );
        // The failed block released its reservation: the deferred one starts.
        assert_eq!(d.start_deferred(now), vec![(1, ib)]);
        assert_eq!(
            d.on_witness(1, &ib, 0, vec![witness(10), witness(10)], now),
            WitnessOutcome::Ready
        );
    }

    #[test]
    fn missing_witnesses_and_timeouts_requeue_elsewhere() {
        let mut d = Download::default();
        let b = body(1);
        let h1 = header_for(1, [0; 48], &b);
        let id1 = ids::block_id(&h1);
        d.add(id1, h1.clone(), 1, one(), one());
        d.add(id1, h1.clone(), 2, one(), one());
        let now = Instant::now();
        let usable: HashSet<PeerId> = [1, 2].into_iter().collect();
        let first = d.schedule(&usable, now);
        let p = first[0].0;
        d.on_block_data(p, &h1, b.clone(), now);
        assert_eq!(
            d.on_witness(p, &id1, 0, vec![], now),
            WitnessOutcome::Unavailable
        );
        let second = d.schedule(&usable, now);
        assert_eq!(second.len(), 1);
        let q = second[0].0;
        assert_ne!(q, p, "the peer without witnesses is avoided");
        let later = now + Duration::from_secs(100);
        assert_eq!(d.timeouts(later, Duration::from_secs(10)), vec![q]);
        // A late reply of the timed-out peer is recognised (not penalised).
        assert_eq!(d.on_block_data(q, &h1, b, later), DataOutcome::Late);
        // Both failed once: they get another chance, not at once but after a backoff (audit
        // M-1: the block was requested again on every tick, forever).
        assert!(d.schedule(&usable, later).is_empty());
        assert!(
            d.schedule(&usable, later + NOT_FOUND_RETRY - Duration::from_secs(1))
                .is_empty()
        );
        assert_eq!(d.schedule(&usable, later + NOT_FOUND_RETRY).len(), 1);
    }

    /// A body with `n` distinct transactions, its witnesses, and a header committing to both.
    fn block_with(n: u8) -> (Header, BlockBody, Vec<Witness>) {
        let mut b = body(usize::from(n));
        for (k, t) in b.txs.iter_mut().enumerate() {
            let k = u8::try_from(k).expect("small");
            t.nullifiers = vec![[k; 36], [k.wrapping_add(100); 36]];
        }
        let ws: Vec<Witness> = (0..n).map(|k| witness(10 + usize::from(k))).collect();
        let h = Header {
            witness_root: ids::witness_root(&b, &ws),
            ..header_for(1, [0; 48], &b)
        };
        (h, b, ws)
    }

    fn downloading(d: &mut Download, h: &Header, b: &BlockBody, peer: PeerId) -> BlockId {
        let id = ids::block_id(h);
        d.add(id, h.clone(), peer, one(), one());
        let usable: HashSet<PeerId> = [peer].into_iter().collect();
        d.schedule(&usable, Instant::now());
        assert_eq!(
            d.on_block_data(peer, h, b.clone(), Instant::now()),
            DataOutcome::NeedWitnesses
        );
        id
    }

    fn tww(b: &BlockBody, ws: &[Witness], i: usize) -> TxWithWitness {
        TxWithWitness {
            tx: b.txs[i].clone(),
            witness: ws[i].clone(),
        }
    }

    #[test]
    fn held_skipped_and_forgotten_blocks() {
        let now = Instant::now();
        let (h, b, ws) = block_with(2);
        let mut d = Download::default();
        let id = downloading(&mut d, &h, &b, 1);
        assert_eq!(d.witness_cap(&id), Some(2 * 262_144));
        let all: Vec<Option<Witness>> = ws.iter().cloned().map(Some).collect();
        assert_eq!(d.prefill(&id, 1, all, now), Some(Fetch::Ready));
        assert_eq!(d.witness_cap(&id), None, "no longer collecting witnesses");
        // Held (completed from stem transactions): not handed over before its time.
        d.hold(&id, now + Duration::from_secs(3600));
        assert!(d.ready_candidates().is_empty());
        d.hold(&id, now);
        assert_eq!(d.ready_candidates(), vec![(id, h.prev_id)]);
        // A queued block being completed another way is not scheduled; once stored that way
        // it is forgotten (a block in flight is not).
        let mut d = Download::default();
        let h1 = header(1, [0; 48], 0);
        let id1 = ids::block_id(&h1);
        assert!(d.add(id1, h1, 7, one(), one()));
        let usable: HashSet<PeerId> = [7].into_iter().collect();
        assert!(d.schedule_except(&usable, now, |x| *x == id1).is_empty());
        assert!(d.contains(&id1));
        d.forget_queued(&id1);
        assert!(!d.contains(&id1));
        let h2 = header(1, [0; 48], 1);
        let id2 = ids::block_id(&h2);
        assert!(d.add(id2, h2, 7, one(), one()));
        assert_eq!(
            d.schedule_except(&usable, now, |_| false),
            vec![(7, vec![id2])]
        );
        d.forget_queued(&id2);
        assert!(d.contains(&id2), "requested: kept");
    }

    #[test]
    fn local_witnesses_are_not_downloaded_again() {
        let now = Instant::now();
        let (h, b, ws) = block_with(3);
        // Everything local: complete without a request.
        let mut d = Download::default();
        let id = downloading(&mut d, &h, &b, 1);
        let (peer, txids) = d.prefill_txids(&id).expect("waiting");
        assert_eq!(peer, 1);
        assert_eq!(txids, b.txs.iter().map(ids::txid).collect::<Vec<_>>());
        let all: Vec<Option<Witness>> = ws.iter().cloned().map(Some).collect();
        assert_eq!(d.prefill(&id, 1, all.clone(), now), Some(Fetch::Ready));
        assert_eq!(d.take_ready(&id).expect("ready").witnesses, ws);
        assert_eq!(d.reserved(), 0);
        // A missing suffix is paged with `GetWitness` from its first index.
        let mut d = Download::default();
        let id = downloading(&mut d, &h, &b, 1);
        let local = vec![Some(ws[0].clone()), None, None];
        assert_eq!(d.prefill(&id, 1, local, now), Some(Fetch::Witness(1)));
        // Prefill applies once.
        assert_eq!(d.prefill(&id, 1, all.clone(), now), None);
        assert!(d.prefill_txids(&id).is_none());
        assert_eq!(
            d.on_witness(1, &id, 0, vec![ws[0].clone()], now),
            WitnessOutcome::Unsolicited
        );
        assert_eq!(
            d.on_witness(1, &id, 1, vec![ws[1].clone()], now),
            WitnessOutcome::Next(2)
        );
        assert_eq!(
            d.on_witness(1, &id, 2, vec![ws[2].clone()], now),
            WitnessOutcome::Ready
        );
        assert_eq!(d.take_ready(&id).expect("ready").witnesses, ws);
        // Gaps are fetched by index with `GetBlockTxs`, checked against the body.
        let mut d = Download::default();
        let id = downloading(&mut d, &h, &b, 1);
        let local = vec![Some(ws[0].clone()), None, Some(ws[2].clone())];
        assert_eq!(d.prefill(&id, 1, local, now), Some(Fetch::Txs(vec![1])));
        assert_eq!(
            d.on_witness(1, &id, 1, vec![ws[1].clone()], now),
            WitnessOutcome::Unsolicited,
            "not requested as a page"
        );
        assert_eq!(
            d.on_block_txs(2, &id, vec![tww(&b, &ws, 1)], now),
            WitnessOutcome::Unsolicited
        );
        assert_eq!(
            d.on_block_txs(1, &id, vec![tww(&b, &ws, 1)], now),
            WitnessOutcome::Ready
        );
        assert_eq!(d.take_ready(&id).expect("ready").witnesses, ws);
        // Several gaps: answered in prefixes.
        let (h5, b5, ws5) = block_with(5);
        let mut d = Download::default();
        let id = downloading(&mut d, &h5, &b5, 1);
        let local = vec![None, Some(ws5[1].clone()), None, Some(ws5[3].clone()), None];
        assert_eq!(
            d.prefill(&id, 1, local, now),
            Some(Fetch::Txs(vec![0, 2, 4]))
        );
        assert_eq!(
            d.on_block_txs(1, &id, vec![tww(&b5, &ws5, 0)], now),
            WitnessOutcome::NextTxs(vec![2, 4])
        );
        assert_eq!(
            d.on_block_txs(1, &id, vec![tww(&b5, &ws5, 2), tww(&b5, &ws5, 4)], now),
            WitnessOutcome::Ready
        );
        assert_eq!(d.take_ready(&id).expect("ready").witnesses, ws5);
    }

    #[test]
    fn wrong_block_txs_and_foreign_local_witnesses() {
        let now = Instant::now();
        let (h, b, ws) = block_with(3);
        // A transaction that is not the block's at that index is wrong data.
        let mut d = Download::default();
        let id = downloading(&mut d, &h, &b, 1);
        let local = vec![Some(ws[0].clone()), None, Some(ws[2].clone())];
        assert_eq!(
            d.prefill(&id, 1, local.clone(), now),
            Some(Fetch::Txs(vec![1]))
        );
        assert_eq!(
            d.on_block_txs(1, &id, vec![tww(&b, &ws, 0)], now),
            WitnessOutcome::WrongTx
        );
        assert_eq!(d.reserved(), 0, "re-queued");
        // Too many, empty and oversized replies.
        for (reply, want) in [
            (
                vec![tww(&b, &ws, 1), tww(&b, &ws, 2)],
                WitnessOutcome::TooMany,
            ),
            (vec![], WitnessOutcome::Unavailable),
            (
                vec![TxWithWitness {
                    tx: b.txs[1].clone(),
                    witness: witness(262_144),
                }],
                WitnessOutcome::TooMany,
            ),
        ] {
            let mut d = Download::default();
            let id = downloading(&mut d, &h, &b, 1);
            d.prefill(&id, 1, local.clone(), now);
            assert_eq!(d.on_block_txs(1, &id, reply, now), want);
        }
        // Our copy of a transaction carries another witness than the block commits to: the
        // root does not match, so every witness is fetched from the peer.
        let mut d = Download::default();
        let id = downloading(&mut d, &h, &b, 1);
        let mut other = local.clone();
        other[1] = Some(witness(99));
        assert_eq!(d.prefill(&id, 1, other, now), Some(Fetch::Witness(0)));
        assert_eq!(
            d.on_witness(1, &id, 0, ws.clone(), now),
            WitnessOutcome::Ready
        );
        assert_eq!(d.take_ready(&id).expect("ready").witnesses, ws);
        // The same through `GetBlockTxs`: the mismatch is found when the gap is filled.
        let mut d = Download::default();
        let id = downloading(&mut d, &h, &b, 1);
        let mut other = local.clone();
        other[0] = Some(witness(98));
        assert_eq!(d.prefill(&id, 1, other, now), Some(Fetch::Txs(vec![1])));
        assert_eq!(
            d.on_block_txs(1, &id, vec![tww(&b, &ws, 1)], now),
            WitnessOutcome::Next(0)
        );
        assert_eq!(
            d.on_witness(1, &id, 0, ws.clone(), now),
            WitnessOutcome::Ready
        );
        // Local witnesses above WITNESS_MAX and a wrong-length lookup are not used.
        let mut d = Download::with_limits(100, MAX_BUFFERED_BYTES, [64, 64]);
        let id = downloading(&mut d, &h, &b, 1);
        let big = vec![Some(witness(100)), Some(ws[1].clone()), Some(ws[2].clone())];
        assert_eq!(d.prefill(&id, 1, big, now), Some(Fetch::Txs(vec![0])));
        let mut d = Download::default();
        let id = downloading(&mut d, &h, &b, 1);
        assert_eq!(d.prefill(&id, 1, vec![None], now), Some(Fetch::Witness(0)));
        assert_eq!(
            d.prefill(&ids::block_id(&header(9, [1; 48], 0)), 1, vec![], now),
            None
        );
    }

    #[test]
    fn many_timed_out_requests_of_one_peer_count_once() {
        let mut d = Download::default();
        let mut prev = [0; 48];
        for h in 1..=10 {
            let hd = header(h, prev, 0);
            prev = ids::block_id(&hd);
            d.add(prev, hd, 3, one(), one());
        }
        let now = Instant::now();
        let usable: HashSet<PeerId> = [3].into_iter().collect();
        d.schedule(&usable, now);
        let slow = d.timeouts(now + Duration::from_secs(100), Duration::from_secs(1));
        assert_eq!(slow, vec![3]);
    }

    #[test]
    fn queue_room_and_branch_work() {
        let mut d = Download::with_limits(3, MAX_BUFFERED_BYTES, [1, 1]);
        let mut prev = [0; 48];
        let mut ids_ = Vec::new();
        for h in 1..=4 {
            let hd = header(h, prev, 0);
            prev = ids::block_id(&hd);
            ids_.push(prev);
            let ok = d.add(prev, hd, 1, U256::from(h), U256::from(h));
            assert_eq!(ok, h <= 3);
        }
        assert_eq!(d.room(), 0);
        d.raise_branch_work(&ids_[2], U256::from(100u8));
        assert_eq!(d.chain_to(&ids_[2]).len(), 3);
        assert!(
            d.blocks
                .values()
                .all(|p| p.branch_work == U256::from(100u8))
        );
    }

    #[test]
    fn invalid_block_drops_descendants_and_peer_loss_forgets_headers() {
        let mut d = Download::default();
        let h1 = header(1, [0; 48], 0);
        let id1 = ids::block_id(&h1);
        let h2 = header(2, id1, 0);
        let id2 = ids::block_id(&h2);
        let h1b = header(1, [0; 48], 1);
        let id1b = ids::block_id(&h1b);
        d.add(id1, h1, 1, one(), one());
        d.add(id2, h2, 1, one(), one());
        d.add(id1b, h1b, 2, one(), one());
        let mut dropped = d.drop_with_descendants(&id1);
        dropped.sort_unstable();
        let mut want = vec![id1, id2];
        want.sort_unstable();
        assert_eq!(dropped, want);
        assert_eq!(d.len(), 1);
        d.peer_gone(2);
        assert_eq!(d.len(), 0);
    }

    /// Queue `n` checked headers after `prev` (cumulative work `base`), header `k` (1-based)
    /// of own work `own(k)`, as the manager does with a branch that has more work than the
    /// best chain; header `tx_at` commits to a body with one transaction. Returns the ids.
    fn queue_branch(
        d: &mut Download,
        n: u64,
        own: impl Fn(u64) -> U256,
        tx_at: u64,
        salt: u64,
    ) -> Vec<BlockId> {
        let mut prev = [0; 48];
        let mut cum = U256::ZERO;
        let mut headers = Vec::new();
        for k in 1..=n {
            let h = if k == tx_at {
                header_for(k, prev, &body(1))
            } else {
                header(k, prev, 0)
            };
            let h = Header { nonce: salt, ..h };
            prev = ids::block_id(&h);
            cum += own(k);
            headers.push((prev, h, cum, own(k)));
        }
        let last = cum;
        for (id, h, w, o) in &headers {
            assert!(d.add(*id, h.clone(), 1, *w, last));
            d.set_own_work(id, *o);
        }
        headers.into_iter().map(|(id, ..)| id).collect()
    }

    #[test]
    fn claiming_block_without_its_pruned_epoch_proofs_is_accepted() {
        // 06 §6.7: a peer that pruned a block's epoch proofs serves its body with n_ep = 0;
        // that is not wrong data (the node decides whether it can do without them).
        let proof = kd_core::types::EpochProof {
            epoch: 0,
            n_leaves: 1,
            payees: vec![[1; 52]; kd_core::payee::payee_count(1)],
            proof: Proof {
                system_id: 2,
                bytes: vec![7],
            },
        };
        let mut full = body(1);
        full.epoch_proofs = vec![proof];
        let h = header_for(1, [0; 48], &full);
        let id = ids::block_id(&h);
        let usable: HashSet<PeerId> = [1].into_iter().collect();
        let mut d = Download::default();
        assert!(d.add(id, h.clone(), 1, one(), one()));
        d.schedule_except(&usable, Instant::now(), |_| false);
        assert_eq!(
            d.on_block_data(1, &h, body(1), Instant::now()),
            DataOutcome::NeedWitnesses
        );
        // Other epoch proofs than the committed ones are wrong data.
        let mut d = Download::default();
        assert!(d.add(id, h.clone(), 1, one(), one()));
        d.schedule_except(&usable, Instant::now(), |_| false);
        let mut other = full.clone();
        other.epoch_proofs[0].proof.bytes = vec![8];
        assert_eq!(
            d.on_block_data(1, &h, other, Instant::now()),
            DataOutcome::BadBody
        );
    }

    #[test]
    fn best_known_work_follows_the_queue() {
        let mut d = Download::default();
        let a = queue_branch(&mut d, 10, |_| U256::from(5u8), 0, 1);
        let b = queue_branch(&mut d, 10, |_| U256::from(7u8), 0, 2);
        assert_eq!(d.best_known_work(), U256::from(70u8));
        d.drop_with_descendants(&b[0]);
        assert_eq!(d.best_known_work(), U256::from(50u8));
        d.raise_branch_work(&a[9], U256::from(60u8));
        assert_eq!(d.best_known_work(), U256::from(60u8));
        d.peer_gone(1);
        assert_eq!(d.best_known_work(), U256::ZERO);
        d.set_tip_work(U256::from(3u8));
        assert_eq!(d.best_known_work(), U256::from(3u8));
    }

    /// QA (docs/qa-network.md, N1): complete blocks whose parent is still missing must not
    /// keep the witness budget from that parent forever. Here the child's body and witnesses
    /// (each within `WITNESS_MAX`) arrive first and fill the budget; the parent's body then
    /// waits for budget that only the parent's own submission could free.
    #[test]
    fn a_parent_waiting_for_budget_is_not_starved_by_its_ready_children() {
        const W: u64 = 262_144;
        // Room for one 2-transaction block (2 · WITNESS_MAX and its body), not for two.
        let mut d = Download::with_limits(100, 3 * 262_144, [W, W]);
        let b = body(2);
        let h1 = header_for(1, [0; 48], &b);
        let id1 = ids::block_id(&h1);
        let h2 = header_for(2, id1, &b);
        let id2 = ids::block_id(&h2);
        assert!(d.add(id1, h1.clone(), 1, one(), one()));
        assert!(d.add(id2, h2.clone(), 2, one(), one()));
        let now = Instant::now();
        let usable: HashSet<PeerId> = [1, 2].into_iter().collect();
        let mut batches = d.schedule(&usable, now);
        batches.sort_unstable();
        assert_eq!(batches, vec![(1, vec![id1]), (2, vec![id2])]);
        // The child arrives first and is completed with witnesses just within WITNESS_MAX.
        assert_eq!(
            d.on_block_data(2, &h2, b.clone(), now),
            DataOutcome::NeedWitnesses
        );
        let big = witness(262_100);
        assert!(witness_len(&big) as u64 <= W);
        assert_eq!(
            d.on_witness(2, &id2, 0, vec![big.clone(), big], now),
            WitnessOutcome::Ready
        );
        // The parent's body finds no room.
        assert_eq!(
            d.on_block_data(1, &h1, b.clone(), now),
            DataOutcome::Deferred
        );
        // The child cannot be handed over before its parent is stored, so the parent has to
        // get its witnesses: time passing (ticks, timeouts) must not leave it waiting.
        let mut started = (Vec::new(), now);
        for s in [0, 1, 60, 3600] {
            let t = now + Duration::from_secs(s);
            d.timeouts(t, Duration::from_secs(30));
            let st = d.start_deferred(t);
            if !st.is_empty() {
                started = (st, t);
                break;
            }
        }
        let (started, t) = started;
        assert_eq!(
            started,
            vec![(1, id1)],
            "the parent waits for witness budget held by its own complete child: sync stalls"
        );
        // The parent completes and is handed over; the child is fetched again afterwards.
        assert_eq!(
            d.on_witness(1, &id1, 0, vec![witness(10), witness(10)], t),
            WitnessOutcome::Ready
        );
        assert!(d.take_ready(&id1).is_some());
        assert_eq!(d.schedule(&usable, now), vec![(2, vec![id2])]);
        assert_eq!(d.on_block_data(2, &h2, b, now), DataOutcome::NeedWitnesses);
    }

    /// QA (docs/qa-network.md, N2): complete blocks whose parent is still missing must not keep
    /// every download slot from that parent forever. The parent's only source lacked its body
    /// (`BlockNotFound`), the freed slot went to a higher block, and all slots end up held by
    /// complete descendants; once a source of the parent appears, it must be requested.
    #[test]
    fn a_missing_parent_is_requested_although_its_descendants_fill_every_slot() {
        let mut d = Download::default();
        let n = MAX_IN_PROGRESS as u64 + 2;
        let mut headers = Vec::new();
        let mut prev = [0; 48];
        for h in 1..=n {
            let hd = header(h, prev, 0);
            prev = ids::block_id(&hd);
            headers.push((prev, hd));
        }
        // Block 1 is announced by peer 100 only, the others by peers 1..=9.
        let peers: Vec<PeerId> = (1..=9).collect();
        for (i, (id, hd)) in headers.iter().enumerate() {
            if i == 0 {
                assert!(d.add(*id, hd.clone(), 100, one(), one()));
            } else {
                for p in &peers {
                    assert!(d.add(*id, hd.clone(), *p, one(), one()));
                }
            }
        }
        let mut usable: HashSet<PeerId> = peers.iter().copied().collect();
        usable.insert(100);
        let now = Instant::now();
        let first = d.schedule(&usable, now);
        assert!(first.contains(&(100, vec![headers[0].0])));
        // Peer 100 does not hold the body of block 1: the block is skipped for
        // NOT_FOUND_RETRY and its slot goes to the next block.
        assert_eq!(
            d.on_not_found(100, &headers[0].0, now),
            NotFoundOutcome::Requeued
        );
        let mut all = first;
        all.extend(d.schedule(&usable, now));
        // Every requested (empty) body arrives: complete, but block 1 is missing.
        for (peer, ids_) in &all {
            if *peer == 100 {
                continue;
            }
            for id in ids_ {
                let (_, hd) = headers.iter().find(|(x, _)| x == id).expect("known");
                assert_eq!(d.on_block_data(*peer, hd, body(0), now), DataOutcome::Ready);
            }
        }
        // A source that holds block 1 appears later.
        assert!(d.add_source(&headers[0].0, 50));
        usable.insert(50);
        let later = now + NOT_FOUND_RETRY + Duration::from_secs(60);
        let mut got = Vec::new();
        for s in [0, 1, 60] {
            got.extend(d.schedule(&usable, later + Duration::from_secs(s)));
        }
        assert!(
            got.iter().any(|(_, ids_)| ids_.contains(&headers[0].0)),
            "block 1 is never requested again: every slot is held by its complete descendants"
        );
    }
    /// A chain of `n` empty blocks on `start` (heights `h0 + 1 …`), queued from `peer` with
    /// cumulative work `k · own` and branch work `branch`; returns `(id, header)` lowest first.
    fn chain_on(
        d: &mut Download,
        start: (u64, BlockId),
        n: u64,
        peer: PeerId,
        own: u64,
        branch: U256,
        salt: u64,
    ) -> Vec<(BlockId, Header)> {
        let (h0, mut prev) = start;
        let mut out = Vec::new();
        for k in 1..=n {
            let hd = header(h0 + k, prev, salt);
            prev = ids::block_id(&hd);
            assert!(d.add(prev, hd.clone(), peer, U256::from(k * own), branch));
            out.push((prev, hd));
        }
        out
    }

    /// Audit M-1/H-2: when every source keeps failing, the waits double and the block is
    /// finally dropped with its queued descendants (a withheld branch does not stay queued).
    #[test]
    fn failing_sources_back_off_and_a_withheld_block_is_dropped() {
        assert_eq!(retry_delay(1), NOT_FOUND_RETRY);
        assert_eq!(retry_delay(2), NOT_FOUND_RETRY * 2);
        assert_eq!(retry_delay(30), RETRY_MAX);
        let mut d = Download::default();
        let chain = chain_on(&mut d, (0, [0; 48]), 3, 1, 1, U256::from(3u8), 0);
        let (a1, _) = chain[0];
        let usable: HashSet<PeerId> = [1].into_iter().collect();
        let mut t = Instant::now();
        for round in 1..=MAX_FAILED_ROUNDS {
            // Peer 1 says it lacks block 1 (it serves the others).
            let sent = d.schedule(&usable, t);
            assert!(
                sent.iter().any(|(_, ids_)| ids_.contains(&a1)),
                "round {round}"
            );
            assert_eq!(d.on_not_found(1, &a1, t), NotFoundOutcome::Requeued);
            assert!(!d.schedule(&usable, t).iter().any(|(_, x)| x.contains(&a1)));
            let wait = retry_delay(round);
            assert!(
                !d.schedule(&usable, t + wait - Duration::from_secs(1))
                    .iter()
                    .any(|(_, x)| x.contains(&a1)),
                "not before the backoff of round {round}"
            );
            t += wait;
        }
        // One more failed round: the block and its descendants leave the queue.
        let sent = d.schedule(&usable, t);
        assert!(sent.iter().any(|(_, x)| x.contains(&a1)));
        assert_eq!(d.on_not_found(1, &a1, t), NotFoundOutcome::Requeued);
        d.schedule(&usable, t);
        assert_eq!(d.len(), 0, "dropped with its descendants");
    }

    /// Audit H-2: complete blocks of a branch whose first block is withheld (`BlockNotFound`
    /// costs nothing) fill every download slot below the honest blocks; the honest branch has
    /// more work and must still be downloaded.
    #[test]
    fn complete_blocks_of_a_lower_work_branch_give_up_their_slots() {
        let mut d = Download::default();
        let n = MAX_IN_PROGRESS as u64;
        // The attacker's branch on a stored block at height 100: n + 1 cheap blocks, announced
        // by peer 66.
        let attack = chain_on(&mut d, (100, [3; 48]), n + 1, 66, 1, U256::from(n + 1), 7);
        let usable: HashSet<PeerId> = (1..=10).chain([66]).collect();
        let now = Instant::now();
        // Every slot goes to the attacker's blocks; it withholds the first, serves the rest.
        for _ in 0..64 {
            let sent = d.schedule(&usable, now);
            if sent.is_empty() {
                break;
            }
            for (peer, ids_) in &sent {
                for id in ids_ {
                    if *id == attack[0].0 {
                        assert_eq!(d.on_not_found(*peer, id, now), NotFoundOutcome::Requeued);
                    } else {
                        let (_, hd) = attack.iter().find(|(x, _)| x == id).expect("attack");
                        assert_eq!(d.on_block_data(*peer, hd, body(0), now), DataOutcome::Ready);
                    }
                }
            }
        }
        assert_eq!(
            d.in_progress(),
            MAX_IN_PROGRESS,
            "every slot holds a complete block"
        );
        // The node's tip passed the attacker's heights on the honest chain, which has more
        // work; its next blocks are queued above every complete block of the attacker.
        let mut honest = Vec::new();
        for p in 1..=10 {
            let mut prev = [5u8; 48];
            for k in 1..=20u64 {
                let hd = header(300 + k, prev, 1000);
                let id = ids::block_id(&hd);
                assert!(d.add(
                    id,
                    hd.clone(),
                    p,
                    U256::from(k * 1000),
                    U256::from(1u64 << 40)
                ));
                prev = id;
                if p == 1 {
                    honest.push(id);
                }
            }
        }
        let got: Vec<BlockId> = d
            .schedule(&usable, now)
            .into_iter()
            .flat_map(|x| x.1)
            .collect();
        assert!(
            got.contains(&honest[0]),
            "the honest chain gets no download slot: sync stalls"
        );
        assert!(honest.iter().all(|id| got.contains(id)));
    }

    /// Audit H-2: queued blocks of a branch that no longer has more work than the best chain
    /// leave the queue; a full queue makes room for a branch with more work.
    #[test]
    fn fallen_behind_branches_leave_and_a_full_queue_makes_room() {
        let mut d = Download::with_limits(32, MAX_BUFFERED_BYTES, [1, 1]);
        let low = chain_on(&mut d, (0, [0; 48]), 32, 1, 1, U256::from(32u8), 1);
        assert_eq!(d.room(), 0);
        // A branch with more work is queued although the queue is full.
        let high = chain_on(&mut d, (0, [0; 48]), 4, 2, 100, U256::from(400u16), 2);
        assert!(high.iter().all(|(id, _)| d.contains(id)));
        assert!(d.len() <= 32);
        // The low branch's highest blocks went first.
        assert!(!d.contains(&low[31].0) && d.contains(&low[0].0));
        // The best chain reaches the low branch's work: what is left of it goes.
        d.set_tip_work(U256::from(32u8));
        assert!(low.iter().all(|(id, _)| !d.contains(id)));
        assert!(high.iter().all(|(id, _)| d.contains(id)));
        // A branch without more work than a full queue's least is refused.
        let mut d = Download::with_limits(4, MAX_BUFFERED_BYTES, [1, 1]);
        chain_on(&mut d, (0, [0; 48]), 4, 1, 10, U256::from(40u8), 1);
        let hd = header(1, [0; 48], 9);
        assert!(!d.add(ids::block_id(&hd), hd, 3, U256::from(5u8), U256::from(5u8)));
    }

    /// Audit M-3: a request times out only if its peer delivered nothing for the timeout; a
    /// slow peer working through its pipelined requests is not penalised.
    #[test]
    fn a_slow_peer_that_keeps_delivering_does_not_time_out() {
        let mut d = Download::default();
        let chain = chain_on(&mut d, (0, [0; 48]), 8, 1, 1, U256::from(8u8), 0);
        let usable: HashSet<PeerId> = [1].into_iter().collect();
        let t0 = Instant::now();
        assert_eq!(d.schedule(&usable, t0)[0].1.len(), 8);
        let timeout = Duration::from_secs(30);
        // One body every 20 s: the later requests are older than the timeout when served.
        for (k, (_, hd)) in chain.iter().enumerate() {
            let t = t0 + Duration::from_secs(20 * (k as u64 + 1));
            assert!(d.timeouts(t, timeout).is_empty(), "block {k}");
            assert_eq!(d.on_block_data(1, hd, body(0), t), DataOutcome::Ready);
        }
        // A peer that stops delivering does time out.
        let more = chain_on(&mut d, (8, chain[7].0), 2, 1, 1, U256::from(10u8), 0);
        let t = t0 + Duration::from_secs(200);
        assert!(!d.schedule(&usable, t).is_empty());
        assert_eq!(d.timeouts(t + Duration::from_secs(31), timeout), vec![1]);
        assert!(more.iter().all(|(id, _)| d.contains(id)));
    }

    /// Audit L-9: a body without the epoch proofs its header commits to is taken only after
    /// every source served it so (another one may still hold the proofs).
    #[test]
    fn a_body_without_its_proofs_is_first_asked_elsewhere() {
        let proof = kd_core::types::EpochProof {
            epoch: 0,
            n_leaves: 1,
            payees: vec![[1; 52]; kd_core::payee::payee_count(1)],
            proof: Proof {
                system_id: 2,
                bytes: vec![7],
            },
        };
        let mut full = body(0);
        full.epoch_proofs = vec![proof];
        let h = header_for(1, [0; 48], &full);
        let id = ids::block_id(&h);
        let mut d = Download::default();
        assert!(d.add(id, h.clone(), 1, one(), one()));
        assert!(d.add_source(&id, 2));
        let usable: HashSet<PeerId> = [1, 2].into_iter().collect();
        let now = Instant::now();
        let first = d.schedule(&usable, now);
        let p = first[0].0;
        assert_eq!(d.on_block_data(p, &h, body(0), now), DataOutcome::Retry);
        let second = d.schedule(&usable, now);
        let q = second[0].0;
        assert_ne!(p, q);
        // The other source has the proofs.
        assert_eq!(
            d.on_block_data(q, &h, full.clone(), now),
            DataOutcome::Ready
        );
        // Every source pruned them: the body is taken without them.
        let mut d = Download::default();
        assert!(d.add(id, h.clone(), 1, one(), one()));
        assert!(d.add_source(&id, 2));
        let p = d.schedule(&usable, now)[0].0;
        assert_eq!(d.on_block_data(p, &h, body(0), now), DataOutcome::Retry);
        let q = d.schedule(&usable, now)[0].0;
        assert_eq!(d.on_block_data(q, &h, body(0), now), DataOutcome::Ready);
    }

    /// D179: blocks of a branch below the minimum chain work are not downloaded, unless the
    /// branch passes a checkpoint.
    #[test]
    fn minimum_chain_work_and_checkpoints_gate_downloads() {
        let usable: HashSet<PeerId> = [1].into_iter().collect();
        let now = Instant::now();
        let mut d = Download::default();
        let fake = chain_on(&mut d, (0, [0; 48]), 5, 1, 1, U256::from(5u8), 3);
        let mut real = Download::default();
        let honest = chain_on(&mut real, (0, [0; 48]), 5, 1, 1, U256::from(5u8), 4);
        let cp = crate::checkpoints::Checkpoints::new([(3, honest[2].0)], U256::from(1000u16));
        d.set_checkpoints(&cp);
        assert!(
            d.schedule(&usable, now).is_empty(),
            "a cheap chain is not downloaded"
        );
        assert!(fake.iter().all(|(id, _)| d.contains(id)));
        let mut d = Download::default();
        d.set_checkpoints(&cp);
        let honest = chain_on(&mut d, (0, [0; 48]), 5, 1, 1, U256::from(5u8), 4);
        let got: Vec<BlockId> = d
            .schedule(&usable, now)
            .into_iter()
            .flat_map(|x| x.1)
            .collect();
        assert_eq!(got.len(), 3, "up to the checkpoint: {got:?}");
        assert!(honest[..3].iter().all(|(id, _)| got.contains(id)));
    }
}
