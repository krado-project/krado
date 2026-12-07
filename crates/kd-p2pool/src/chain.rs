//! The share chain: stored shares, share validity (spec 06 §6.12.3), fork choice and pruning
//! (§6.12.4, §6.12.8), uncle selection and the payout split of a share (§6.12.5).
//!
//! Validation is split so that the caller can do the slow parts outside: [`ShareChain::prepare`]
//! (rules 1–3, local), the main-chain check of rule 4 by `kradod` (`check_template_header`,
//! giving a [`MainCheck`]), [`ShareChain::finish`] (rules 4–5, completes a pruned coinbase),
//! the proof of work of rule 6 ([`ShareChain::pow_target`], RandomX on a blocking thread), and
//! [`ShareChain::insert`].

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use kd_core::types::CoinbaseOutput;
use ruint::aliases::U256;

use crate::math::{self, Graph, Missing, Node, UncleError};
use crate::params::{ChainParams, split_seed};
use crate::share::{EXTRA_LEN, Id, Pd, Share, SideData};

/// What `kradod` reports for a share's header (rule 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainCheck {
    /// `M = cb_total(h) − Σ payout_i`.
    pub miner_total: u64,
    /// `k_h`, the number of claims.
    pub claims: u64,
    /// `D_main(h)`.
    pub d_main: U256,
    /// RandomX key for the header's height (the first 32 bytes of the seed block id).
    pub seed: [u8; 32],
}

/// Why a share is not stored.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Reject {
    /// Breaks a rule of 06 §6.12.3 (misbehaviour: 100 points).
    #[error("invalid share: {0}")]
    Invalid(&'static str),
    /// Already stored.
    #[error("duplicate share")]
    Duplicate,
    /// A parent or uncle is not stored (keep as an orphan and fetch it).
    #[error("unknown share {}", hex::encode(.0))]
    Orphan(Id),
    /// Refused by the anti-spam rule (06 §6.12.9); no penalty.
    #[error("low-difficulty share")]
    LowDifficulty,
    /// Could not be checked now (daemon or hashing unavailable); no penalty.
    #[error("share not verifiable now")]
    Unverifiable,
    /// Local main-header state did not become available; another payload would not help.
    #[error("main header state unavailable")]
    MainStateUnavailable,
}

impl From<UncleError> for Reject {
    fn from(e: UncleError) -> Self {
        match e {
            UncleError::Missing(Missing(id)) => Reject::Orphan(id),
            UncleError::TooMany => Reject::Invalid("too many uncles"),
            UncleError::Order => Reject::Invalid("uncles not ascending"),
            UncleError::Height => Reject::Invalid("uncle height"),
            UncleError::Ancestor => Reject::Invalid("uncle is an ancestor"),
            UncleError::Included => Reject::Invalid("uncle already included"),
            UncleError::Parent => Reject::Invalid("uncle's parent is not an ancestor"),
        }
    }
}

/// A share that passed [`ShareChain::prepare`].
#[derive(Clone, Debug)]
pub struct Prepared {
    /// Its node.
    pub node: Node,
    /// All of rules 2, 3 and 5 can be checked (no reference below a sync base).
    pub complete: bool,
    /// The sync base below it, if any (its height).
    pub base_height: Option<u64>,
    /// Facts observed while checking this share, even with an incomplete sync base.
    checked_uncles: Vec<Id>,
}

/// Outcome of an insertion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inserted {
    /// The share became the tip.
    pub new_tip: bool,
}

#[derive(Debug)]
struct Entry {
    share: Arc<Share>,
    node: Node,
    /// Insertion sequence (fork-choice tie-break).
    seq: u64,
    /// Height of the sync base below it (`None`: its ancestry is complete).
    base_height: Option<u64>,
    /// Work whose proof of work this node checked: this share's and its stored uncles'
    /// difficulty plus the parent's `local_work` (if stored). Fork choice compares it
    /// (06 §6.12.4), so that an unchecked `cum_difficulty` (a forged sync base) wins nothing.
    local_work: u128,
}

/// The stored share chain.
#[derive(Debug)]
pub struct ShareChain {
    params: ChainParams,
    consensus_id: [u8; 32],
    min_coinbase_output: u64,
    entries: HashMap<Id, Entry>,
    /// Direct uncle references made by retained entries.
    uncle_refs: HashMap<Id, usize>,
    /// Compact facts of evicted uncles still named by an entry; never fork candidates.
    uncle_facts: HashMap<Id, Node>,
    by_height: BTreeMap<u64, Vec<Id>>,
    tip: Option<Id>,
    seq: u64,
}

struct View<'a> {
    entries: &'a HashMap<Id, Entry>,
    uncle_facts: &'a HashMap<Id, Node>,
}

impl Graph for View<'_> {
    fn node(&self, id: &Id) -> Option<&Node> {
        self.entries.get(id).map(|e| &e.node)
    }

    fn uncle(&self, id: &Id) -> Option<&Node> {
        self.node(id).or_else(|| self.uncle_facts.get(id))
    }
}

/// The node of a share (its side data and header fields).
pub fn node_of(id: Id, s: &Share) -> Node {
    Node {
        id,
        parent: s.side.parent,
        side_height: s.side.side_height,
        difficulty: s.side.difficulty,
        cum_difficulty: s.side.cum_difficulty,
        pd: s.side.pd,
        uncles: s.side.uncles.clone(),
        timestamp: s.header.timestamp,
        main_height: s.header.height,
    }
}

/// The PPLNS window of a share on the tip, summarised (the status API, design §8.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WindowSummary {
    /// Shares walked (not counting uncles).
    pub shares: u64,
    /// Contributions: the shares and the uncles credited.
    pub entries: u64,
    /// Contributions paying an own destination.
    pub own_entries: u64,
    /// Summed weight of the window.
    pub weight: U256,
    /// Weight paying own destinations.
    pub own_weight: U256,
    /// Timestamp of the tip minus that of the oldest share walked (seconds).
    pub span_secs: u64,
}

/// Most shares of other branches kept beyond the main branch's prune depth (06 §6.12.8).
pub const MAX_SIDE_SHARES: usize = 1024;

impl ShareChain {
    /// An empty chain. `min_coinbase_output` is the main chain's `MIN_COINBASE_OUTPUT`.
    pub fn new(params: ChainParams, consensus_id: [u8; 32], min_coinbase_output: u64) -> Self {
        Self {
            params,
            consensus_id,
            min_coinbase_output,
            entries: HashMap::new(),
            uncle_refs: HashMap::new(),
            uncle_facts: HashMap::new(),
            by_height: BTreeMap::new(),
            tip: None,
            seq: 0,
        }
    }

    fn view(&self) -> View<'_> {
        View {
            entries: &self.entries,
            uncle_facts: &self.uncle_facts,
        }
    }

    /// The chain's parameters.
    pub fn params(&self) -> &ChainParams {
        &self.params
    }

    /// The chain's `consensus_id`.
    pub fn consensus_id(&self) -> &[u8; 32] {
        &self.consensus_id
    }

    /// Number of stored shares.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// No share stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The tip's node.
    pub fn tip(&self) -> Option<&Node> {
        self.tip.and_then(|t| self.entries.get(&t)).map(|e| &e.node)
    }

    /// Preserve a checked compacted incumbent on an unchanged tie, never a weaker
    /// candidate or a compact dependency.
    pub(super) fn keep_compacted_incumbent(&mut self, id: Id) {
        let Some(current) = self.tip.and_then(|tip| self.entries.get(&tip)) else {
            return;
        };
        if self
            .entries
            .get(&id)
            .is_some_and(|old| old.local_work == current.local_work)
        {
            self.tip = Some(id);
        }
    }

    /// A stored share.
    pub fn share(&self, id: &Id) -> Option<&Arc<Share>> {
        self.entries.get(id).map(|e| &e.share)
    }

    /// A stored share's node.
    pub fn node(&self, id: &Id) -> Option<&Node> {
        self.entries.get(id).map(|e| &e.node)
    }

    /// True if `id` is stored.
    pub fn contains(&self, id: &Id) -> bool {
        self.entries.contains_key(id)
    }

    pub(super) fn has_uncle_facts(&self, id: &Id) -> bool {
        self.view().uncle(id).is_some()
    }

    /// Check local payload binding without treating a journal replay as new verification.
    pub(super) fn check_journal_payload(&self, share: &Share) -> Result<(), Reject> {
        if share.coinbase.extra_nonce != share.side.extra_nonce(&self.consensus_id)
            || share.tx_root() != share.header.tx_root
        {
            return Err(Reject::Invalid("stored share payload is not bound"));
        }
        Ok(())
    }

    fn checked_uncle_node(&self, id: Id, share: &Share) -> Result<Node, Reject> {
        if share.id() != id {
            return Err(Reject::Invalid("stored uncle payload is not bound"));
        }
        self.check_journal_payload(share)?;
        let mut node = node_of(id, share);
        node.uncles = Vec::new();
        Ok(node)
    }

    /// Restore a dependency from the checked local journal while replaying its referrer.
    /// This must never insert the payload into the parent/fork table.
    pub(super) fn restore_uncle_facts(&mut self, id: Id, share: &Share) -> Result<(), Reject> {
        let node = self.checked_uncle_node(id, share)?;
        if !self.has_uncle_facts(&id) {
            self.uncle_facts.insert(id, node);
        }
        Ok(())
    }

    pub(super) fn retains_uncle(&self, id: &Id) -> bool {
        self.uncle_facts.contains_key(id)
    }

    pub(super) fn matches_retained_uncle(&self, id: &Id, share: &Share) -> bool {
        self.uncle_facts.get(id).is_some_and(|expected| {
            self.checked_uncle_node(*id, share)
                .is_ok_and(|node| node == *expected)
        })
    }

    pub(super) fn retained_uncle_ids(&self) -> Vec<Id> {
        let mut ids: Vec<_> = self.uncle_facts.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// The tip's context is complete (no sync base within reach): templates can be built.
    pub fn tip_complete(&self) -> bool {
        self.tip
            .and_then(|t| self.entries.get(&t))
            .is_some_and(|e| self.is_complete(e.node.side_height.saturating_add(1), e.base_height))
    }

    fn reach(&self) -> u64 {
        self.params.w_max + self.params.uncle_depth + 2
    }

    fn is_complete(&self, side_height: u64, base: Option<u64>) -> bool {
        base.is_none_or(|b| side_height >= b.saturating_add(self.reach()))
    }

    /// `[from, parent(from), …]`, at most `max` ids, as far as stored.
    pub fn ancestry(&self, from: &Id, max: usize) -> Vec<Id> {
        let mut out = Vec::new();
        let mut cur = self.entries.get(from);
        while let Some(e) = cur {
            if out.len() >= max {
                break;
            }
            out.push(e.node.id);
            if e.node.side_height == 0 {
                break;
            }
            cur = self.entries.get(&e.node.parent);
        }
        out
    }

    /// Rules 1–3 of 06 §6.12.3 against the stored shares (and the duplicate check).
    pub fn prepare(&self, share: &Share) -> Result<Prepared, Reject> {
        let id = share.id();
        if self.entries.contains_key(&id) {
            return Err(Reject::Duplicate);
        }
        let p = &self.params;
        // Rule 1: the commitment.
        if share.coinbase.extra_nonce.len() != EXTRA_LEN
            || share.coinbase.extra_nonce != share.side.extra_nonce(&self.consensus_id)
        {
            return Err(Reject::Invalid("extra_nonce is not the side commitment"));
        }
        let side = &share.side;
        if side.difficulty < p.min_share_difficulty {
            return Err(Reject::Invalid("difficulty below the minimum"));
        }
        if side.uncles.len() as u64 > p.max_uncles {
            return Err(Reject::Invalid("too many uncles"));
        }
        let node = node_of(id, share);
        let g = self.view();
        // Rule 2: the parent.
        let (parent, base) = if side.side_height == 0 {
            (None, None)
        } else {
            let pe = self
                .entries
                .get(&side.parent)
                .ok_or(Reject::Orphan(side.parent))?;
            if pe.node.side_height.checked_add(1) != Some(side.side_height) {
                return Err(Reject::Invalid("side height"));
            }
            (Some(&pe.node), pe.base_height)
        };
        let complete = self.is_complete(side.side_height, base);
        // Rule 2: the uncles (only the stored ones when the context is incomplete).
        match math::check_uncles(&g, parent, side.side_height, &side.uncles, p) {
            Ok(()) => {}
            // Below a sync base only the stored shares are checked.
            Err(UncleError::Missing(_)) if !complete => {}
            Err(e) => return Err(e.into()),
        }
        if complete {
            // Rule 3.
            let want = math::retarget(&g, parent, p).map_err(|Missing(id)| Reject::Orphan(id))?;
            if side.difficulty != want {
                return Err(Reject::Invalid("difficulty is not the retarget"));
            }
            let mut cum = parent.map_or(0u128, |x| x.cum_difficulty);
            cum = cum
                .checked_add(side.difficulty)
                .ok_or(Reject::Invalid("cumulative difficulty overflows"))?;
            for u in &side.uncles {
                let d = g.uncle(u).map_or(0, |n| n.difficulty);
                cum = cum
                    .checked_add(d)
                    .ok_or(Reject::Invalid("cumulative difficulty overflows"))?;
            }
            if side.cum_difficulty != cum {
                return Err(Reject::Invalid("cumulative difficulty"));
            }
        }
        let checked_uncles = side
            .uncles
            .iter()
            .copied()
            .filter(|id| g.uncle(id).is_some())
            .collect();
        Ok(Prepared {
            node,
            complete,
            base_height: base,
            checked_uncles,
        })
    }

    /// Capture additional direct uncle facts present during split checking.
    pub(super) fn note_live_uncle_facts(&self, prep: &mut Prepared) {
        for id in &prep.node.uncles {
            if !prep.checked_uncles.contains(id) && self.has_uncle_facts(id) {
                prep.checked_uncles.push(*id);
            }
        }
    }

    /// The miner outputs of a share with node `s` (06 §6.12.5): `None` if the window is not
    /// held. `Err` if no valid split exists.
    pub fn split_for(
        &self,
        s: &Node,
        prev_id: &Id,
        main: &MainCheck,
    ) -> Result<Option<Vec<CoinbaseOutput>>, Reject> {
        let g = self.view();
        let limit = math::window_limit(self.params.k, main.d_main);
        let contribs = match math::window(&g, s, limit, &self.params) {
            Ok(c) => c,
            Err(_) => return Ok(None),
        };
        let entries = kd_split::aggregate(contribs).map_err(|_| Reject::Invalid("window"))?;
        let seed = split_seed(&self.consensus_id, prev_id, &s.parent);
        let out = kd_split::split(
            main.miner_total,
            &entries,
            &seed,
            self.params.q,
            self.min_coinbase_output,
        )
        .map_err(|_| Reject::Invalid("no valid split"))?;
        Ok(Some(
            out.outputs
                .into_iter()
                .map(|(pd, value)| CoinbaseOutput { pd, value })
                .collect(),
        ))
    }

    /// The entries of the split for a share with node `s` (for `kradod`'s `miner_split`).
    pub fn split_entries(&self, s: &Node, d_main: U256) -> Result<Vec<kd_split::Entry>, Reject> {
        let g = self.view();
        let limit = math::window_limit(self.params.k, d_main);
        let contribs =
            math::window(&g, s, limit, &self.params).map_err(|Missing(id)| Reject::Orphan(id))?;
        kd_split::aggregate(contribs).map_err(|_| Reject::Invalid("window"))
    }

    /// Rules 4 and 5 of 06 §6.12.3 with `kradod`'s answer `main`; completes the coinbase of a
    /// share received pruned (`pruned`).
    pub fn finish(
        &self,
        share: &mut Share,
        prep: &Prepared,
        main: &MainCheck,
        pruned: bool,
    ) -> Result<(), Reject> {
        // Rule 4: never a step back on the main chain.
        if share.side.side_height > 0
            && let Some(pe) = self.entries.get(&share.side.parent)
            && share.header.height < pe.node.main_height
        {
            return Err(Reject::Invalid("main height below the parent's"));
        }
        // Rule 5.
        if share.coinbase.height != share.header.height {
            return Err(Reject::Invalid("coinbase height"));
        }
        if share.coinbase.claims.len() as u64 != main.claims {
            return Err(Reject::Invalid("claim count"));
        }
        let n_pay = share.n_payees();
        if share.coinbase.outputs.len() < n_pay {
            return Err(Reject::Invalid("fewer outputs than payee positions"));
        }
        if pruned && share.coinbase.outputs.len() != n_pay {
            return Err(Reject::Invalid("pruned coinbase with miner outputs"));
        }
        let want = if prep.complete {
            self.split_for(&prep.node, &share.header.prev_id, main)?
        } else {
            None
        };
        match want {
            Some(outs) => {
                if pruned {
                    share.coinbase.outputs.extend(outs);
                } else if share.miner_outputs() != outs.as_slice() {
                    return Err(Reject::Invalid("miner outputs are not the split"));
                }
            }
            None if prep.complete => return Err(Reject::Orphan(share.side.parent)),
            // The sender cannot know our context: ask for the complete share instead.
            None if pruned => return Err(Reject::Unverifiable),
            None => {}
        }
        if share.tx_root() != share.header.tx_root {
            return Err(Reject::Invalid("tx_root"));
        }
        Ok(())
    }

    /// The share target of rule 6.
    pub fn pow_target(&self, share: &Share) -> U256 {
        math::share_target(share.side.difficulty)
    }

    /// The anti-spam rule (06 §6.12.9): a share below the tip's difficulty is stored only if
    /// `2 · difficulty` reaches the difficulty of a share among the tip's `W_MAX` most recent
    /// ancestors.
    pub fn passes_anti_spam(&self, difficulty: u128) -> bool {
        self.passes_anti_spam_at(difficulty, self.tip())
    }

    /// The anti-spam rule judged at `tip` instead of the chain's tip: for a share from a peer
    /// outside the home zone the tip of that zone, so that the verdict does not depend on
    /// shares the zone does not see (06 §6.12.6, D196).
    pub fn passes_anti_spam_at(&self, difficulty: u128, tip: Option<&Node>) -> bool {
        let Some(tip) = tip else {
            return true;
        };
        if difficulty >= tip.difficulty {
            return true;
        }
        let twice = difficulty.saturating_mul(2);
        let mut cur = Some(tip);
        let mut n = 0u64;
        while let Some(x) = cur {
            if twice >= x.difficulty {
                return true;
            }
            n += 1;
            if n >= self.params.w_max || x.side_height == 0 {
                break;
            }
            cur = self.node(&x.parent);
        }
        false
    }

    /// Store a share that passed every rule (`prep` from [`ShareChain::prepare`] on this chain).
    pub fn insert(&mut self, share: Share, prep: Prepared) -> Result<Inserted, Reject> {
        let id = prep.node.id;
        if self.entries.contains_key(&id) {
            return Err(Reject::Duplicate);
        }
        if prep.node.side_height > 0 && !self.entries.contains_key(&prep.node.parent) {
            return Err(Reject::Orphan(prep.node.parent));
        }
        if let Some(id) = prep
            .checked_uncles
            .into_iter()
            .find(|id| !self.has_uncle_facts(id))
        {
            return Err(Reject::Orphan(id));
        }
        Ok(self.store(share, prep.node, prep.base_height))
    }

    /// Check the cheap and locally available uncle constraints of a sync base.
    pub(super) fn check_sync_base_uncles(&self, share: &Share) -> Result<Node, Reject> {
        let node = node_of(share.id(), share);
        math::check_base_uncles(&self.view(), &node, &self.params)?;
        Ok(node)
    }

    /// Store the oldest share of a sync range whose parent is not stored (06 §6.12.3, sync
    /// base): apply the available uncle checks as well as payload binding and the lower
    /// difficulty bound. The caller checks the main header and proof of work.
    pub fn insert_base(&mut self, share: Share) -> Result<Inserted, Reject> {
        let id = share.id();
        if self.entries.contains_key(&id) {
            return Err(Reject::Duplicate);
        }
        if share.coinbase.extra_nonce != share.side.extra_nonce(&self.consensus_id) {
            return Err(Reject::Invalid("extra_nonce is not the side commitment"));
        }
        if share.tx_root() != share.header.tx_root {
            return Err(Reject::Invalid("tx_root"));
        }
        if share.side.difficulty < self.params.min_share_difficulty {
            return Err(Reject::Invalid("difficulty below the minimum"));
        }
        let node = self.check_sync_base_uncles(&share)?;
        let base = (node.side_height > 0).then_some(node.side_height);
        Ok(self.store(share, node, base))
    }

    /// Store a share from the node's own store without checks (it was checked before it was
    /// saved). A share whose parent is missing becomes a sync base.
    pub fn insert_trusted(&mut self, share: Share) -> Result<Inserted, Reject> {
        let id = share.id();
        if self.entries.contains_key(&id) {
            return Err(Reject::Duplicate);
        }
        let node = node_of(id, &share);
        let base = if node.side_height == 0 {
            None
        } else {
            match self.entries.get(&node.parent) {
                Some(p) => p.base_height,
                None => Some(node.side_height),
            }
        };
        Ok(self.store(share, node, base))
    }

    fn store(&mut self, share: Share, node: Node, base_height: Option<u64>) -> Inserted {
        let id = node.id;
        self.seq += 1;
        let mut work = self
            .entries
            .get(&node.parent)
            .filter(|_| node.side_height > 0)
            .map_or(0, |p| p.local_work)
            .saturating_add(node.difficulty);
        let graph = self.view();
        for u in &node.uncles {
            if let Some(uncle) = graph.uncle(u) {
                work = work.saturating_add(uncle.difficulty);
            }
        }
        let better = match self.tip.and_then(|t| self.entries.get(&t)) {
            None => true,
            Some(t) => work > t.local_work && self.plausible_switch(&t.node, &node),
        };
        for uncle in &node.uncles {
            let refs = self.uncle_refs.entry(*uncle).or_default();
            *refs = refs.saturating_add(1);
        }
        // A full share accepted by the normal path supersedes a compact fact.
        self.uncle_facts.remove(&id);
        self.by_height.entry(node.side_height).or_default().push(id);
        self.entries.insert(
            id,
            Entry {
                share: Arc::new(share),
                node,
                seq: self.seq,
                base_height,
                local_work: work,
            },
        );
        if better {
            self.tip = Some(id);
        }
        self.prune();
        Inserted { new_tip: better }
    }

    /// The alternative-chain check of 06 §6.12.4 (Monero's rule, reference values): a branch
    /// ending in `new` (parent stored) that forks more than `UNCLE_DEPTH` shares below the
    /// tip `tip` becomes the tip only if the timestamps of its shares above the fork span at
    /// least 2/3 of the span of as many shares ending at `tip`. A branch whose fork point is
    /// not stored (a different history) is not checked.
    fn plausible_switch(&self, tip: &Node, new: &Node) -> bool {
        if new.parent == tip.id {
            return true;
        }
        // The new branch, newest first, down to the fork point.
        let limit = self.params.prune_depth() + 2;
        let mut branch: Vec<&Node> = vec![new];
        let mut a = self.node(&new.parent);
        let mut b = Some(tip);
        let mut steps = 0u64;
        loop {
            let (Some(x), Some(y)) = (a, b) else {
                return true;
            };
            if x.id == y.id {
                break;
            }
            steps += 1;
            if steps > limit {
                return true;
            }
            if x.side_height >= y.side_height {
                branch.push(x);
                a = if x.side_height == 0 {
                    None
                } else {
                    self.node(&x.parent)
                };
            } else {
                b = if y.side_height == 0 {
                    None
                } else {
                    self.node(&y.parent)
                };
            }
        }
        let depth = tip.side_height.saturating_sub(
            branch
                .last()
                .map_or(tip.side_height, |f| f.side_height.saturating_sub(1)),
        );
        if depth <= self.params.uncle_depth {
            return true;
        }
        // Span of the branch above the fork, and of as many shares ending at the tip.
        let n = branch.len();
        let new_span = new.timestamp.saturating_sub(branch[n - 1].timestamp);
        let mut cur = Some(tip);
        let mut first = tip.timestamp;
        for _ in 1..n {
            cur = cur.and_then(|c| {
                if c.side_height == 0 {
                    None
                } else {
                    self.node(&c.parent)
                }
            });
            match cur {
                Some(c) => first = c.timestamp,
                None => break,
            }
        }
        let cur_span = tip.timestamp.saturating_sub(first);
        u128::from(new_span) * 3 >= u128::from(cur_span) * 2
    }

    /// The best stored share that `hidden` does not cover (06 §6.12.6, D196, the tip announced
    /// outside the home zone): the tip if it is visible; else, among the visible shares from
    /// `UNCLE_DEPTH` heights below the tip's highest visible ancestor upwards, the one with
    /// the most local work, the earlier stored on a tie (the chain's own tie-break), subject to
    /// the alternative-chain check against that ancestor. Hidden shares (unpropagated own
    /// shares) are only at the top of the chain, so the scan covers the heights they compete
    /// at; with no visible ancestor every visible share is a candidate.
    pub fn best_visible(&self, hidden: impl Fn(&Id) -> bool) -> Option<&Node> {
        let tip = self.tip()?;
        if !hidden(&tip.id) {
            return Some(tip);
        }
        let mut anchor = None;
        let mut cur = Some(tip);
        while let Some(n) = cur {
            if !hidden(&n.id) {
                anchor = Some(n);
                break;
            }
            cur = if n.side_height == 0 {
                None
            } else {
                self.node(&n.parent)
            };
        }
        let lo = anchor.map_or(0, |a| a.side_height.saturating_sub(self.params.uncle_depth));
        let mut best: Option<&Entry> = anchor.and_then(|a| self.entries.get(&a.id));
        for ids in self.by_height.range(lo..).map(|(_, v)| v) {
            for id in ids {
                if hidden(id) {
                    continue;
                }
                let Some(e) = self.entries.get(id) else {
                    continue;
                };
                let better = best.is_none_or(|b| {
                    e.local_work > b.local_work || (e.local_work == b.local_work && e.seq < b.seq)
                });
                if better
                    && anchor.is_none_or(|a| a.id == e.node.id || self.plausible_switch(a, &e.node))
                {
                    best = Some(e);
                }
            }
        }
        best.map(|e| &e.node)
    }

    /// The tip's sequence number (for tests of the tie-break).
    pub fn seq_of(&self, id: &Id) -> Option<u64> {
        self.entries.get(id).map(|e| e.seq)
    }

    /// Remove a full entry; keep only the facts its surviving direct referrers need (D235).
    fn evict_entry(&mut self, id: &Id) -> Option<u64> {
        let entry = self.entries.remove(id)?;
        let height = entry.node.side_height;
        for uncle in &entry.node.uncles {
            let last = self.uncle_refs.get_mut(uncle).is_some_and(|n| {
                *n = n.saturating_sub(1);
                *n == 0
            });
            if last {
                self.uncle_refs.remove(uncle);
                self.uncle_facts.remove(uncle);
            }
        }
        if self.uncle_refs.contains_key(id) {
            let mut facts = entry.node;
            // Uncle lookup never follows an uncle's own ancestor or uncle list.
            facts.uncles = Vec::new();
            self.uncle_facts.insert(*id, facts);
        }
        Some(height)
    }

    /// Drops shares far below the tip and bounds side branches (06 §6.12.8).
    fn prune(&mut self) {
        let Some(tip) = self.tip().cloned() else {
            return;
        };
        let depth = self.params.prune_depth();
        let floor = tip.side_height.saturating_sub(depth);
        let low: Vec<u64> = self.by_height.range(..floor).map(|(h, _)| *h).collect();
        for h in low {
            if let Some(ids) = self.by_height.remove(&h) {
                for id in ids {
                    let _ = self.evict_entry(&id);
                }
            }
        }
        // Side branches: keep the main branch within the prune depth and at most
        // MAX_SIDE_SHARES others (lowest cumulative difficulty first out).
        let budget = usize::try_from(depth).unwrap_or(usize::MAX) + 1 + MAX_SIDE_SHARES;
        if self.entries.len() <= budget {
            return;
        }
        let main: std::collections::HashSet<Id> = self
            .ancestry(&tip.id, usize::try_from(depth + 1).unwrap_or(usize::MAX))
            .into_iter()
            .collect();
        let mut side: Vec<(u128, u64, Id)> = self
            .entries
            .values()
            .filter(|e| !main.contains(&e.node.id))
            .map(|e| (e.node.cum_difficulty, e.seq, e.node.id))
            .collect();
        side.sort_unstable();
        let excess = self.entries.len() - budget;
        for (_, _, id) in side.into_iter().take(excess) {
            if let Some(height) = self.evict_entry(&id)
                && let Some(v) = self.by_height.get_mut(&height)
            {
                v.retain(|x| *x != id);
            }
        }
    }

    /// Eligible uncles for a new share on `parent` (template policy, 06 §6.12.4): every stored
    /// share that rule 2 allows, up to `MAX_UNCLES`, smallest ids first.
    pub fn eligible_uncles(&self, parent: &Node) -> Vec<Id> {
        let h = parent.side_height + 1;
        let lo = h.saturating_sub(self.params.uncle_depth).max(1);
        let mut cands: Vec<Id> = self
            .by_height
            .range(lo..h)
            .flat_map(|(_, v)| v.iter().copied())
            .collect();
        cands.sort_unstable();
        let g = self.view();
        let mut out = Vec::new();
        for c in cands {
            if out.len() as u64 >= self.params.max_uncles {
                break;
            }
            let mut trial = out.clone();
            trial.push(c);
            trial.sort_unstable();
            if math::check_uncles(&g, Some(parent), h, &trial, &self.params).is_ok() {
                out = trial;
            }
        }
        out
    }

    /// The side data of a new share on the current tip (or the first share), with payout
    /// destination `pd` and `salt`. `None` while the tip's context is incomplete.
    pub fn next_side(&self, pd: Pd, salt: [u8; 16]) -> Option<SideData> {
        match self.tip() {
            None => Some(SideData {
                parent: [0; kd_core::field::ID_BYTES],
                uncles: Vec::new(),
                side_height: 0,
                difficulty: self.params.min_share_difficulty,
                cum_difficulty: self.params.min_share_difficulty,
                pd,
                salt,
            }),
            Some(t) => {
                if !self.tip_complete() {
                    return None;
                }
                self.side_on(&t.id, pd, salt)
            }
        }
    }

    /// The side data of a new share on the stored share `parent` (with every eligible
    /// uncle). `None` if `parent` is not stored or its context is incomplete.
    pub fn side_on(&self, parent: &Id, pd: Pd, salt: [u8; 16]) -> Option<SideData> {
        let g = self.view();
        let e = self.entries.get(parent)?;
        if !self.is_complete(e.node.side_height.saturating_add(1), e.base_height) {
            return None;
        }
        let t = &e.node;
        let uncles = self.eligible_uncles(t);
        let difficulty = math::retarget(&g, Some(t), &self.params).ok()?;
        let mut cum = t.cum_difficulty.checked_add(difficulty)?;
        for u in &uncles {
            cum = cum.checked_add(self.node(u)?.difficulty)?;
        }
        Some(SideData {
            parent: t.id,
            uncles,
            side_height: t.side_height + 1,
            difficulty,
            cum_difficulty: cum,
            pd,
            salt,
        })
    }

    /// The node a share with side data `side` would have (id unknown: zero).
    pub fn virtual_node(side: &SideData, timestamp: u64, main_height: u64) -> Node {
        Node {
            id: [0; kd_core::field::ID_BYTES],
            parent: side.parent,
            side_height: side.side_height,
            difficulty: side.difficulty,
            cum_difficulty: side.cum_difficulty,
            pd: side.pd,
            uncles: side.uncles.clone(),
            timestamp,
            main_height,
        }
    }

    /// The number of shares in the PPLNS window of a share on the tip (`None` if unknown).
    pub fn window_shares(&self, d_main: U256) -> Option<u64> {
        let t = self.tip()?;
        let g = self.view();
        let limit = math::window_limit(self.params.k, d_main);
        math::window_span(&g, t, limit, &self.params).ok()
    }

    /// The window of a share on the tip under the main difficulty `d_main`, with the
    /// contributions to destinations for which `own` holds counted apart (`None`: no tip, or
    /// the window is not held).
    pub fn window_summary(&self, d_main: U256, own: impl Fn(&Pd) -> bool) -> Option<WindowSummary> {
        let t = self.tip()?;
        let g = self.view();
        let limit = math::window_limit(self.params.k, d_main);
        let contribs = math::window(&g, t, limit, &self.params).ok()?;
        let shares = math::window_span(&g, t, limit, &self.params).ok()?;
        let mut s = WindowSummary {
            shares,
            ..WindowSummary::default()
        };
        for (pd, w) in &contribs {
            s.entries += 1;
            s.weight = s.weight.saturating_add(*w);
            if own(pd) {
                s.own_entries += 1;
                s.own_weight = s.own_weight.saturating_add(*w);
            }
        }
        let walked = usize::try_from(shares).unwrap_or(usize::MAX);
        let oldest = self
            .ancestry(&t.id, walked)
            .last()
            .and_then(|id| self.node(id))
            .map_or(t.timestamp, |n| n.timestamp);
        s.span_secs = t.timestamp.saturating_sub(oldest);
        Some(s)
    }

    /// Every stored share id, oldest (lowest height) first.
    pub fn ids_by_height(&self) -> Vec<Id> {
        self.by_height
            .values()
            .flat_map(|v| v.iter().copied())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kd_core::types::{Coinbase, Header};

    /// Trusted local records for this retention fixture; no peer-validation shortcuts.
    fn fixture_share(chain: &ShareChain, h: u64, parent: Id, uncles: Vec<Id>, nonce: u64) -> Share {
        let d = chain.params().min_share_difficulty;
        let parent_work = chain.node(&parent).map_or(0, |n| n.cum_difficulty);
        let uncle_work: u128 = uncles
            .iter()
            .map(|id| chain.view().uncle(id).expect("uncle").difficulty)
            .sum();
        let side = SideData {
            parent,
            uncles,
            side_height: h,
            difficulty: d,
            cum_difficulty: parent_work + d + uncle_work,
            pd: [1; 52],
            salt: [0; 16],
        };
        let mut share = Share {
            header: Header {
                height: 1,
                timestamp: 1_800_000_000 + 30 * h,
                prev_id: [1; 48],
                tx_root: [2; 48],
                witness_root: [0; 48],
                state_root: [0; 52],
                epoch_root: [0; 48],
                weight: 1,
                fees: 0,
                generated: 0,
                epochs_proven: 0,
                nonce,
            },
            coinbase: Coinbase {
                height: 1,
                outputs: vec![],
                claims: vec![],
                extra_nonce: side.extra_nonce(chain.consensus_id()),
            },
            txids: vec![],
            side,
        };
        share.header.tx_root = share.tx_root();
        share
    }

    fn stored(chain: &mut ShareChain, h: u64, parent: Id, uncles: Vec<Id>, nonce: u64) -> Id {
        let share = fixture_share(chain, h, parent, uncles, nonce);
        let id = share.id();
        chain.insert_trusted(share).expect("fixture record");
        id
    }

    #[test]
    fn insertion_requires_uncle_facts_seen_by_the_split_check() {
        let mut chain = ShareChain::new(ChainParams::devnet(), [1; 32], 1);
        let root = stored(&mut chain, 0, [0; 48], vec![], 1);
        let parent = stored(&mut chain, 1, root, vec![], 2);
        let uncle = stored(&mut chain, 1, root, vec![], 3);
        let share = fixture_share(&chain, 2, parent, vec![uncle], 4);
        let id = share.id();
        let mut prep = Prepared {
            node: node_of(id, &share),
            complete: false,
            base_height: Some(0),
            checked_uncles: Vec::new(),
        };
        chain.note_live_uncle_facts(&mut prep);
        assert_eq!(prep.checked_uncles, vec![uncle]);
        // Model retirement of the no-longer-held fact between the two locked stages.
        chain.entries.remove(&uncle);
        assert!(chain.contains(&parent));
        assert!(matches!(chain.insert(share, prep), Err(Reject::Orphan(id)) if id == uncle));
        assert!(!chain.contains(&id));
    }

    #[test]
    fn side_budget_eviction_keeps_named_uncle_facts_for_payout_and_retarget() {
        let params = ChainParams {
            w_max: 12,
            ..ChainParams::devnet()
        };
        let depth = params.prune_depth();
        let budget = usize::try_from(depth + 1).expect("fixture depth") + MAX_SIDE_SHARES;
        let mut chain = ShareChain::new(params.clone(), [7; 32], 1);
        let genesis = stored(&mut chain, 0, [0; 48], vec![], 0);
        let main = stored(&mut chain, 1, genesis, vec![], 1);
        let uncle = stored(&mut chain, 1, genesis, vec![], 2);
        let mut top = stored(&mut chain, 2, main, vec![uncle], 3);
        for h in 3..=9 {
            top = stored(&mut chain, h, top, vec![], h + 10);
        }
        assert_eq!(chain.tip().expect("tip").id, top);
        let payout = chain
            .window_summary(U256::MAX, |_| false)
            .expect("payout context");
        let target = math::retarget(&chain.view(), chain.tip(), &params).expect("retarget context");
        assert_eq!(payout.entries, payout.shares + 1);

        for n in 0..=budget - chain.len() {
            stored(
                &mut chain,
                1,
                genesis,
                vec![],
                1_000 + u64::try_from(n).expect("nonce"),
            );
        }
        assert_eq!(chain.len(), budget);
        assert!(!chain.contains(&uncle));
        assert!(
            chain.share(&uncle).is_none(),
            "no full body in the fork table"
        );
        assert!(
            chain.view().node(&uncle).is_none(),
            "not a parent or fork candidate"
        );
        assert!(
            chain.view().uncle(&uncle).is_some(),
            "a surviving share still names it"
        );
        assert_eq!(chain.window_summary(U256::MAX, |_| false), Some(payout));
        assert_eq!(
            math::retarget(&chain.view(), chain.tip(), &params),
            Ok(target)
        );

        for h in 10..=depth + 3 {
            top = stored(&mut chain, h, top, vec![], h + 10);
        }
        assert!(!chain.uncle_refs.contains_key(&uncle));
        assert!(
            chain.view().uncle(&uncle).is_none(),
            "last reference retired"
        );
    }

    #[test]
    fn compaction_preserves_the_incumbent_of_an_equal_work_tie() {
        let dir = tempfile::tempdir().expect("directory");
        let fresh = || ShareChain::new(ChainParams::devnet(), [7; 32], 1);
        let mut original = fresh();
        let mut legacy = Vec::new();
        let mut record = |height, parent, uncles, nonce| {
            let share = fixture_share(&original, height, parent, uncles, nonce);
            let bytes = share.encode();
            legacy.extend(u32::try_from(bytes.len()).expect("size").to_le_bytes());
            legacy.extend(bytes);
            let id = share.id();
            original
                .insert_trusted(share)
                .expect("local fixture record");
            id
        };
        let root = record(0, [0; 48], vec![], 0);
        let a = record(1, root, vec![], 1);
        let b = record(2, a, vec![], 2);
        let tall = record(3, b, vec![], 3);
        let c = record(1, root, vec![], 4);
        let short = record(2, c, vec![a], 5);
        assert_eq!(
            original.entries[&tall].local_work,
            original.entries[&short].local_work
        );
        assert_eq!(original.tip().expect("incumbent").id, tall);
        std::fs::write(dir.path().join("shares.dat"), &legacy).expect("legacy journal");

        let mut first = fresh();
        drop(crate::share_store::restore(dir.path(), &mut first).expect("initial compaction"));
        assert_eq!(
            first.tip().expect("same tie winner before compaction").id,
            tall
        );
        let mut reopened = fresh();
        let mut archive =
            crate::share_store::restore(dir.path(), &mut reopened).expect("versioned reopen");
        assert_eq!(
            reopened.tip().expect("same tie winner after compaction").id,
            tall
        );

        let next = fixture_share(&reopened, 4, tall, vec![], 6);
        let next_id = next.id();
        let offset = archive.append(&next).expect("append");
        reopened.insert_trusted(next).expect("new work");
        archive.retain(&reopened, next_id, offset);
        drop(archive);
        let mut reopened = fresh();
        drop(crate::share_store::restore(dir.path(), &mut reopened).expect("reopen with append"));
        assert_eq!(
            reopened.tip().expect("new work wins after reopening").id,
            next_id
        );
    }

    #[test]
    fn named_uncle_survives_compaction_and_reopen_without_becoming_a_parent() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let params = ChainParams {
            w_max: 12,
            ..ChainParams::devnet()
        };
        let network_id = [7; 32];
        let consensus_id = params.consensus_id(&network_id);
        let fresh = || ShareChain::new(params.clone(), consensus_id, 1);
        let mut chain = fresh();
        let mut legacy = Vec::new();
        let mut push = |chain: &mut ShareChain, h, parent, uncles, nonce| {
            let share = fixture_share(chain, h, parent, uncles, nonce);
            let bytes = share.encode();
            legacy.extend(u32::try_from(bytes.len()).expect("size").to_le_bytes());
            legacy.extend(bytes);
            let id = share.id();
            chain.insert_trusted(share).expect("fixture record");
            id
        };
        let genesis = push(&mut chain, 0, [0; 48], vec![], 0);
        let main = push(&mut chain, 1, genesis, vec![], 1);
        let uncle = push(&mut chain, 1, genesis, vec![], 2);
        let mut tip = push(&mut chain, 2, main, vec![uncle], 3);
        for h in 3..=9 {
            tip = push(&mut chain, h, tip, vec![], 10 + h);
        }
        let budget = usize::try_from(params.prune_depth() + 1).expect("depth") + MAX_SIDE_SHARES;
        for n in 0..=budget - chain.len() {
            push(
                &mut chain,
                1,
                genesis,
                vec![],
                1_000 + u64::try_from(n).expect("nonce"),
            );
        }
        assert!(!chain.contains(&uncle));
        let file = dir.path().join("shares.dat");
        std::fs::write(&file, &legacy).expect("legacy fixture");
        let mut migrated = fresh();
        let mut journal =
            crate::share_store::restore(dir.path(), &mut migrated).expect("migrate and compact");
        assert_eq!(migrated.retained_uncle_ids(), vec![uncle]);
        assert!(!migrated.contains(&uncle));
        assert_eq!(
            migrated.window_summary(U256::MAX, |_| false),
            chain.window_summary(U256::MAX, |_| false)
        );
        assert_eq!(std::fs::read(&file).expect("legacy unchanged"), legacy);

        let next = fixture_share(&chain, 10, tip, vec![], 20);
        let expected_tip = next.id();
        let record = journal.append(&next).expect("new journal append");
        chain.insert_trusted(next).expect("reference tip");
        journal.retain(&chain, expected_tip, record);
        assert_eq!(
            journal
                .lookup(&expected_tip)
                .expect("appended offset")
                .expect("share")
                .id(),
            expected_tip
        );
        assert_eq!(
            journal
                .lookup(&uncle)
                .expect("uncle offset")
                .expect("uncle")
                .id(),
            uncle
        );
        drop(journal);
        let mut reopened = fresh();
        crate::share_store::restore(dir.path(), &mut reopened).expect("restart and compact again");
        assert_eq!(reopened.tip().expect("tip").id, expected_tip);
        assert_eq!(reopened.retained_uncle_ids(), vec![uncle]);
        assert!(!reopened.contains(&uncle));
        assert_eq!(
            reopened.window_summary(U256::MAX, |_| false),
            chain.window_summary(U256::MAX, |_| false)
        );
        assert_eq!(
            math::retarget(&reopened.view(), reopened.tip(), &params),
            math::retarget(&chain.view(), chain.tip(), &params)
        );

        #[derive(Debug)]
        struct NoPow;
        impl crate::pool::SharePow for NoPow {
            fn pow(
                &self,
                _: [u8; 32],
                _: Vec<u8>,
            ) -> kd_stratum::source::BoxFuture<Option<[u8; 32]>> {
                Box::pin(async { None })
            }
        }
        let open_pool = || {
            let mut cfg = crate::pool::PoolConfig::new(params.clone(), network_id);
            cfg.data_dir = Some(dir.path().to_path_buf());
            let unused_rpc = crate::main_rpc::MainRpc::new(
                "http://127.0.0.1:1",
                std::time::Duration::from_secs(1),
            )
            .expect("unused local RPC configuration");
            crate::pool::Pool::new(
                cfg,
                unused_rpc,
                std::sync::Arc::new(NoPow),
                crate::payout::Payout::fixed([9; 52]),
            )
            .expect("open without network activity")
        };
        let pool = open_pool();
        let stored = pool
            .share_for_zone(&uncle, true)
            .expect("home-zone payload");
        assert_eq!(stored.id(), uncle);
        assert!(
            pool.share_for_zone(&uncle, false).is_none(),
            "archive does not assert off-home visibility"
        );
        assert!(!pool.known_in_zone(&uncle, true), "not a known full parent");
        assert!(pool.ancestry_for_zone(&uncle, 4, true).is_empty());

        pool.observe_archived_echo(&stored);
        let offered = pool
            .share_for_zone(&uncle, false)
            .expect("exact foreign echo recorded");
        assert_eq!(offered.encode(), stored.encode());
        assert!(!pool.known_in_zone(&uncle, false));
        drop(pool);
        let restarted = open_pool();
        let offered = restarted
            .share_for_zone(&uncle, false)
            .expect("positive evidence survives restart");
        assert_eq!(offered.encode(), stored.encode());
        drop(restarted);

        std::fs::write(
            dir.path().join("shares-public-v1.dat"),
            b"bad publication record",
        )
        .expect("local fault fixture");
        let recovered = open_pool();
        assert!(recovered.share_for_zone(&uncle, true).is_some());
        assert!(recovered.share_for_zone(&uncle, false).is_none());
    }
}
