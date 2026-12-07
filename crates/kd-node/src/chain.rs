//! Header tree and fork choice (spec 05 §5.5): the valid chain with the greatest cumulative work;
//! among equal work, the tip seen first.
//!
//! The tree only knows ids, parents, heights and work; validation happens elsewhere. Blocks
//! marked invalid poison their descendants. Blocks marked *refused* (a reorganisation to them
//! would exceed the undo horizon, local policy) are excluded from fork choice like invalid ones
//! but are not invalid: their descendants are inserted as refused, without an error.

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, HashSet};

use ruint::aliases::U256;

/// 48-byte block id (SHA3-384, D340).
pub type BlockId = [u8; kd_core::field::ID_BYTES];

/// An unknown parent already below the accepted undo horizon is an expired local fork,
/// not evidence that a peer sent an invalid block. A young unknown parent stays unknown.
/// The declared height is used only to refuse work, never to accept an unchecked header.
pub(crate) fn expired_parent_depth(height: u64, tip: u64, horizon: u64) -> Option<usize> {
    let parent_height = height.checked_sub(1)?;
    let depth = tip.checked_sub(parent_height)?;
    (depth > horizon).then(|| usize::try_from(depth).unwrap_or(usize::MAX))
}

/// A node of the header tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// Parent id (all zero for genesis).
    pub parent: BlockId,
    /// Height.
    pub height: u64,
    /// Cumulative work including this block.
    pub cumulative_work: U256,
    /// Marked invalid (it and all descendants are excluded from fork choice).
    pub invalid: bool,
    /// Refused by local policy (a reorganisation to it would be deeper than the undo
    /// horizon, 05 §5.10): excluded from fork choice with its descendants, but not invalid
    /// (audit H-3).
    pub refused: bool,
    /// Insertion order: equal cumulative work keeps the tip seen first (audit L1).
    seq: u64,
}

/// Errors when inserting headers.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// Parent is unknown.
    #[error("unknown parent")]
    UnknownParent,
    /// Parent is invalid.
    #[error("parent is invalid")]
    InvalidParent,
    /// Height is not parent + 1.
    #[error("bad height")]
    BadHeight,
    /// Already known.
    #[error("duplicate header")]
    Duplicate,
}

/// The header tree.
#[derive(Debug)]
pub struct HeaderTree {
    nodes: HashMap<BlockId, Node>,
    children: HashMap<BlockId, HashSet<BlockId>>,
    /// All eligible nodes, including zero-work parents that tie their children.
    eligible: BTreeSet<(U256, Reverse<u64>, BlockId)>,
    /// Physical leaves, ordered for horizon-based live-header collection.
    leaves: BTreeSet<(u64, BlockId)>,
    genesis: BlockId,
    best: BlockId,
    next_seq: u64,
}

/// Path between two tips: blocks to undo (from the old tip downwards) and to apply (from the
/// fork point upwards).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reorg {
    /// Common ancestor.
    pub fork_point: BlockId,
    /// Blocks to disconnect, old tip first.
    pub undo: Vec<BlockId>,
    /// Blocks to connect, lowest first.
    pub apply: Vec<BlockId>,
}

impl Node {
    /// Neither invalid nor refused: a candidate for the best tip.
    fn eligible(&self) -> bool {
        !self.invalid && !self.refused
    }
}

impl HeaderTree {
    /// Tree containing only the genesis block.
    pub fn new(genesis: BlockId, genesis_work: U256) -> Self {
        Self::with_root(genesis, 0, genesis_work)
    }

    /// Tree anchored at an already known block, retaining its absolute height and
    /// cumulative work. Ancestry before this root is outside this tree.
    pub fn with_root(root: BlockId, height: u64, cumulative_work: U256) -> Self {
        let mut nodes = HashMap::new();
        nodes.insert(
            root,
            Node {
                parent: [0; kd_core::field::ID_BYTES],
                height,
                cumulative_work,
                invalid: false,
                refused: false,
                seq: 0,
            },
        );
        Self {
            nodes,
            children: HashMap::new(),
            eligible: BTreeSet::from([(cumulative_work, Reverse(0), root)]),
            leaves: BTreeSet::from([(height, root)]),
            genesis: root,
            best: root,
            next_seq: 1,
        }
    }

    /// Number of nodes (the root included).
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Always false: the root is a node.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Root id (genesis, or the block anchoring a partial tree).
    pub fn genesis(&self) -> BlockId {
        self.genesis
    }

    /// Current best tip.
    pub fn best(&self) -> BlockId {
        self.best
    }

    /// Node by id.
    pub fn get(&self, id: &BlockId) -> Option<&Node> {
        self.nodes.get(id)
    }

    /// Insert a header with its own work. Returns true if it became the new best tip. A child
    /// of a refused block is refused too (and never becomes the best tip).
    pub fn insert(
        &mut self,
        id: BlockId,
        parent: BlockId,
        height: u64,
        work: U256,
    ) -> Result<bool, ChainError> {
        if self.nodes.contains_key(&id) {
            return Err(ChainError::Duplicate);
        }
        let p = self.nodes.get(&parent).ok_or(ChainError::UnknownParent)?;
        if p.invalid {
            return Err(ChainError::InvalidParent);
        }
        if p.height.checked_add(1) != Some(height) {
            return Err(ChainError::BadHeight);
        }
        let parent_height = p.height;
        let refused = p.refused;
        let cumulative_work = p.cumulative_work.saturating_add(work);
        let seq = self.next_seq;
        self.next_seq += 1;
        self.nodes.insert(
            id,
            Node {
                parent,
                height,
                cumulative_work,
                invalid: false,
                refused,
                seq,
            },
        );
        self.children.entry(parent).or_default().insert(id);
        self.leaves.remove(&(parent_height, parent));
        self.leaves.insert((height, id));
        if !refused {
            self.eligible.insert((cumulative_work, Reverse(seq), id));
        }
        let best_work = self.nodes[&self.best].cumulative_work;
        // Ties keep the first-seen tip.
        if !refused && cumulative_work > best_work {
            self.best = id;
            return Ok(true);
        }
        Ok(false)
    }

    /// Mark a block and all its descendants invalid and recompute the best valid tip
    /// (O(descendants * log(nodes)); choosing the replacement best does not scan history).
    pub fn mark_invalid(&mut self, id: &BlockId) {
        self.mark(id, |n| &mut n.invalid);
    }

    /// Exclude a block and its descendants from fork choice without marking them invalid
    /// (a reorganisation to them would be deeper than the undo horizon, audit H-3), and
    /// recompute the best tip.
    pub fn mark_refused(&mut self, id: &BlockId) {
        self.mark(id, |n| &mut n.refused);
    }

    fn mark(&mut self, id: &BlockId, flag: impl Fn(&mut Node) -> &mut bool) {
        let mut stack = vec![*id];
        while let Some(x) = stack.pop() {
            if let Some(n) = self.nodes.get_mut(&x) {
                let f = flag(n);
                if *f && x != *id {
                    continue;
                }
                *f = true;
                self.eligible
                    .remove(&(n.cumulative_work, Reverse(n.seq), x));
            }
            if let Some(ch) = self.children.get(&x) {
                stack.extend(ch.iter().copied());
            }
        }
        if self.nodes.get(&self.best).is_some_and(Node::eligible) {
            return;
        }
        self.recompute_best();
    }

    /// The best eligible tip: the greatest cumulative work, the first seen among equals
    /// (deterministic, whatever the map's iteration order, audit L1).
    fn recompute_best(&mut self) {
        self.best = self.eligible.last().map_or(self.genesis, |(_, _, id)| *id);
    }

    /// Remove one node after its child edges were removed. Callers protect the root and
    /// selected best. A newly childless parent becomes a physical leaf.
    fn unlink(&mut self, id: &BlockId) -> Option<Node> {
        let node = self.nodes.remove(id)?;
        self.eligible
            .remove(&(node.cumulative_work, Reverse(node.seq), *id));
        self.leaves.remove(&(node.height, *id));
        if let Some(children) = self.children.get_mut(&node.parent) {
            children.remove(id);
            if children.is_empty() {
                self.children.remove(&node.parent);
                if let Some(parent) = self.nodes.get(&node.parent) {
                    self.leaves.insert((parent.height, node.parent));
                }
            }
        }
        Some(node)
    }

    /// Release at most `max` physical leaves strictly below `cutoff`, protecting genesis,
    /// the selected best and the current main tip. Keeping the latter's physical ancestry
    /// protects every main-chain header without walking the main chain. Retained younger
    /// descendants likewise keep their parents until they can themselves be released.
    pub fn prune_side_leaves(
        &mut self,
        cutoff: u64,
        main_tip: &BlockId,
        max: usize,
    ) -> Vec<BlockId> {
        let mut removed = Vec::new();
        while removed.len() < max {
            let candidate = self
                .leaves
                .range(..(cutoff, [0; kd_core::field::ID_BYTES]))
                .find_map(|(_, id)| {
                    (*id != self.genesis && *id != self.best && id != main_tip).then_some(*id)
                });
            let Some(id) = candidate else { break };
            if self.unlink(&id).is_none() {
                break;
            }
            removed.push(id);
        }
        removed
    }

    /// The ids of the best chain from the root up to the best tip.
    fn best_path(&self) -> HashSet<BlockId> {
        let mut out = HashSet::new();
        let mut cur = self.best;
        while let Some(n) = self.nodes.get(&cur) {
            out.insert(cur);
            if cur == self.genesis {
                break;
            }
            cur = n.parent;
        }
        out
    }

    /// Bounds the tree to `max` nodes (the root included) by removing whole side branches
    /// (subtrees off the best chain), the one with the least work at its best tip first, the
    /// newest among equals; the best chain itself is never removed. Returns the removed ids.
    /// Used by the header sync of a node far behind (audit H-1): cheap forks cannot crowd out
    /// the chain with the most work.
    pub fn evict_side_branches(&mut self, max: usize) -> Vec<BlockId> {
        if self.nodes.len() <= max {
            return Vec::new();
        }
        let main = self.best_path();
        // Side subtrees: (most work in it, newest insertion, root id).
        let mut sides: Vec<(U256, u64, BlockId)> = Vec::new();
        for m in &main {
            for c in self.children.get(m).into_iter().flatten() {
                if main.contains(c) {
                    continue;
                }
                let (mut work, mut seq) = (U256::ZERO, 0u64);
                let mut stack = vec![*c];
                while let Some(x) = stack.pop() {
                    if let Some(n) = self.nodes.get(&x) {
                        work = work.max(n.cumulative_work);
                        seq = seq.max(n.seq);
                    }
                    stack.extend(self.children.get(&x).into_iter().flatten().copied());
                }
                sides.push((work, seq, *c));
            }
        }
        // Least work first; among equal work the most recent subtree first.
        sides.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        let mut removed = Vec::new();
        for (_, _, root) in sides {
            if self.nodes.len() <= max {
                break;
            }
            let mut stack = vec![root];
            while let Some(x) = stack.pop() {
                if let Some(ch) = self.children.remove(&x) {
                    stack.extend(ch);
                }
                if self.unlink(&x).is_some() {
                    removed.push(x);
                }
            }
        }
        removed
    }

    /// Ancestor of `id` at `height`.
    pub fn ancestor(&self, id: &BlockId, height: u64) -> Option<BlockId> {
        let mut cur = *id;
        loop {
            let n = self.nodes.get(&cur)?;
            if n.height == height {
                return Some(cur);
            }
            if n.height < height || cur == self.genesis {
                return None;
            }
            cur = n.parent;
        }
    }

    /// Reorg path from `from` (current tip) to `to` (new tip).
    pub fn path(&self, from: &BlockId, to: &BlockId) -> Option<Reorg> {
        let mut a = *from;
        let mut b = *to;
        let mut undo = Vec::new();
        let mut apply = Vec::new();
        loop {
            let na = self.nodes.get(&a)?;
            let nb = self.nodes.get(&b)?;
            if a == b {
                break;
            }
            if na.height >= nb.height {
                undo.push(a);
                a = na.parent;
            } else {
                apply.push(b);
                b = nb.parent;
            }
        }
        apply.reverse();
        Some(Reorg {
            fork_point: a,
            undo,
            apply,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> BlockId {
        [n; 48]
    }

    #[test]
    fn heavier_branch_wins_and_path_is_correct() {
        let one = U256::from(1u8);
        let mut t = HeaderTree::new(id(0), one);
        assert_eq!(t.insert(id(1), id(0), 1, one), Ok(true));
        assert_eq!(t.insert(id(2), id(1), 2, one), Ok(true));
        // Side branch from 1 with more work.
        assert_eq!(t.insert(id(12), id(1), 2, one), Ok(false)); // tie keeps first seen
        assert_eq!(t.insert(id(13), id(12), 3, U256::from(5u8)), Ok(true));
        let r = t.path(&id(2), &id(13)).expect("path");
        assert_eq!(r.fork_point, id(1));
        assert_eq!(r.undo, vec![id(2)]);
        assert_eq!(r.apply, vec![id(12), id(13)]);
    }

    #[test]
    fn invalid_blocks_poison_descendants() {
        let one = U256::from(1u8);
        let mut t = HeaderTree::new(id(0), one);
        t.insert(id(1), id(0), 1, one).ok();
        t.insert(id(2), id(1), 2, U256::from(10u8)).ok();
        t.insert(id(3), id(0), 1, U256::from(2u8)).ok();
        assert_eq!(t.best(), id(2));
        t.mark_invalid(&id(1));
        assert_eq!(t.best(), id(3));
        assert_eq!(
            t.insert(id(4), id(2), 3, one),
            Err(ChainError::InvalidParent)
        );
    }

    /// Audit L1: after the best tip is invalidated, equal-work tips resolve to the one seen
    /// first, whatever the map order (many runs of the same insertions).
    #[test]
    fn mark_invalid_keeps_the_first_seen_among_equal_work() {
        let one = U256::from(1u8);
        for round in 0..64u8 {
            let mut t = HeaderTree::new(id(0), one);
            // Ten equal-work siblings, then a heavier one that becomes best.
            for k in 1..=10u8 {
                t.insert(id(k.wrapping_add(round)), id(0), 1, one).ok();
            }
            let first = id(1u8.wrapping_add(round));
            assert_eq!(t.best(), first, "ties keep the first seen");
            t.insert(id(200), id(0), 1, U256::from(5u8)).ok();
            assert_eq!(t.best(), id(200));
            t.mark_invalid(&id(200));
            assert_eq!(t.best(), first, "round {round}");
        }
    }

    /// Audit H-3: a refused branch leaves fork choice without becoming invalid; blocks on top
    /// of it are inserted (refused) without an error.
    #[test]
    fn refused_branches_are_excluded_but_not_invalid() {
        let one = U256::from(1u8);
        let mut t = HeaderTree::new(id(0), one);
        t.insert(id(1), id(0), 1, one).ok();
        t.insert(id(2), id(0), 1, U256::from(3u8)).ok();
        assert_eq!(t.best(), id(2));
        t.mark_refused(&id(2));
        assert_eq!(t.best(), id(1));
        let n = t.get(&id(2)).expect("kept");
        assert!(n.refused && !n.invalid);
        assert_eq!(t.insert(id(3), id(2), 2, U256::from(9u8)), Ok(false));
        assert!(t.get(&id(3)).is_some_and(|n| n.refused && !n.invalid));
        assert_eq!(t.best(), id(1));
    }

    /// Audit H-1: side branches are evicted least work first; the best chain stays.
    #[test]
    fn eviction_keeps_the_best_chain_and_drops_the_cheapest_forks() {
        let one = U256::from(1u8);
        let mut t = HeaderTree::new(id(0), one);
        // Best chain 0-1-2-3 (work 10 each), a cheap long fork 4..=9 off block 1, a costlier
        // short fork 20 off block 2.
        t.insert(id(1), id(0), 1, U256::from(10u8)).ok();
        t.insert(id(2), id(1), 2, U256::from(10u8)).ok();
        t.insert(id(3), id(2), 3, U256::from(10u8)).ok();
        let mut prev = id(1);
        for k in 4..=9u8 {
            t.insert(id(k), prev, u64::from(k) - 2, one).ok();
            prev = id(k);
        }
        t.insert(id(20), id(2), 3, U256::from(9u8)).ok();
        assert_eq!(t.best(), id(3));
        assert_eq!(t.len(), 11);
        let removed = t.evict_side_branches(6);
        assert_eq!(removed.len(), 6, "the cheap fork goes first");
        assert!(t.get(&id(20)).is_some() && t.get(&id(4)).is_none());
        let removed = t.evict_side_branches(1);
        assert_eq!(removed, vec![id(20)]);
        for k in 0..=3u8 {
            assert!(t.get(&id(k)).is_some(), "the best chain stays");
        }
        assert_eq!(t.best(), id(3));
        // The removed fork can be inserted again.
        assert_eq!(t.insert(id(4), id(1), 2, one), Ok(false));
    }

    #[test]
    fn rejects_bad_headers() {
        let one = U256::from(1u8);
        let mut t = HeaderTree::new(id(0), one);
        assert_eq!(
            t.insert(id(1), id(9), 1, one),
            Err(ChainError::UnknownParent)
        );
        assert_eq!(t.insert(id(1), id(0), 2, one), Err(ChainError::BadHeight));
        t.insert(id(1), id(0), 1, one).ok();
        assert_eq!(t.insert(id(1), id(0), 1, one), Err(ChainError::Duplicate));
        assert_eq!(t.ancestor(&id(1), 0), Some(id(0)));
    }

    #[test]
    fn eligible_index_preserves_zero_work_ties_and_unknown_marks() {
        let mut tree = HeaderTree::new(id(0), U256::ZERO);
        tree.insert(id(1), id(0), 1, U256::ZERO)
            .expect("zero child");
        tree.insert(id(2), id(1), 2, U256::ZERO)
            .expect("zero grandchild");
        assert_eq!(tree.best(), id(0), "first seen includes non-leaf parents");
        tree.mark_invalid(&id(99));
        tree.mark_refused(&id(98));
        assert_eq!(tree.best(), id(0));
        tree.insert(id(3), id(2), 3, U256::from(1u8))
            .expect("positive");
        assert_eq!(tree.best(), id(3));
        tree.mark_invalid(&id(3));
        assert_eq!(tree.best(), id(0));
        tree.mark_refused(&id(1));
        assert_eq!(tree.best(), id(0));
        let mut saturated = HeaderTree::new(id(0), U256::MAX);
        saturated
            .insert(id(1), id(0), 1, U256::from(1u8))
            .expect("saturated child");
        assert_eq!(
            saturated.best(),
            id(0),
            "saturated work still keeps first seen"
        );
    }

    #[test]
    fn live_collection_peels_old_leaves_without_breaking_retained_ancestry() {
        let one = U256::from(1u8);
        let mut tree = HeaderTree::new(id(0), one);
        for index in 1..=10u8 {
            tree.insert(id(index), id(index - 1), u64::from(index), one)
                .expect("main");
        }
        tree.insert(id(20), id(1), 2, one).expect("side root");
        tree.insert(id(21), id(20), 3, one).expect("side middle");
        tree.insert(id(22), id(21), 4, one).expect("side leaf");
        assert!(
            tree.prune_side_leaves(4, &id(10), 10).is_empty(),
            "young leaf retains old parents"
        );
        assert_eq!(tree.prune_side_leaves(5, &id(10), 1), vec![id(22)]);
        assert_eq!(tree.prune_side_leaves(5, &id(10), 1), vec![id(21)]);
        assert_eq!(tree.prune_side_leaves(5, &id(10), 1), vec![id(20)]);
        assert!(tree.prune_side_leaves(100, &id(10), 20).is_empty());
        assert_eq!(tree.len(), 11);
        for height in 0..=10u8 {
            assert_eq!(tree.ancestor(&id(10), u64::from(height)), Some(id(height)));
        }
        // The selected best and current main can differ during a switch. Both chains stay.
        tree.insert(id(30), id(1), 2, U256::from(100u8))
            .expect("heavier");
        assert!(tree.prune_side_leaves(100, &id(10), 100).is_empty());
        assert_eq!(tree.best(), id(30));
    }

    #[test]
    fn expired_unknown_parent_is_local_policy_but_young_unknown_is_not() {
        assert_eq!(expired_parent_depth(2, 102, 100), Some(101));
        assert_eq!(expired_parent_depth(3, 102, 100), None, "strict horizon");
        assert_eq!(expired_parent_depth(102, 102, 100), None);
        assert_eq!(expired_parent_depth(200, 102, 100), None);
        assert_eq!(
            expired_parent_depth(0, 102, 100),
            None,
            "no genesis underflow"
        );
        assert_eq!(expired_parent_depth(u64::MAX, 1, 100), None);
    }

    #[test]
    fn strict_boundary_uses_the_tip_that_observed_the_unknown_parent() {
        let cached_manager_tip = 200;
        let core_tip_after_collection = 201;
        let header_height = 101; // declared parent height 100, horizon 100
        assert_eq!(
            expired_parent_depth(header_height, cached_manager_tip, 100),
            None
        );
        assert_eq!(
            expired_parent_depth(header_height, core_tip_after_collection, 100),
            Some(101)
        );
        // Advancing one block must not turn a legitimately collected parent into a
        // young-unknown penalty simply because the manager has not noticed that tip yet.
        assert_eq!(
            expired_parent_depth(102, core_tip_after_collection, 100),
            None
        );
    }

    /// Deliberately scan-based reference: no children, eligible or leaf indexes.
    struct Reference {
        nodes: HashMap<BlockId, Node>,
        next_seq: u64,
    }

    impl Reference {
        fn best(&self) -> BlockId {
            let mut best = id(0);
            for (candidate, node) in &self.nodes {
                if node.invalid || node.refused {
                    continue;
                }
                let old = &self.nodes[&best];
                if node.cumulative_work > old.cumulative_work
                    || (node.cumulative_work == old.cumulative_work && node.seq < old.seq)
                {
                    best = *candidate;
                }
            }
            best
        }

        fn insert(
            &mut self,
            new: BlockId,
            parent: BlockId,
            work: U256,
        ) -> Result<bool, ChainError> {
            let before = self.best();
            if self.nodes.contains_key(&new) {
                return Err(ChainError::Duplicate);
            }
            let previous = self.nodes.get(&parent).ok_or(ChainError::UnknownParent)?;
            if previous.invalid {
                return Err(ChainError::InvalidParent);
            }
            let height = previous.height + 1;
            let cumulative_work = previous.cumulative_work.saturating_add(work);
            let refused = previous.refused;
            self.nodes.insert(
                new,
                Node {
                    parent,
                    height,
                    cumulative_work,
                    invalid: false,
                    refused,
                    seq: self.next_seq,
                },
            );
            self.next_seq += 1;
            Ok(before != self.best())
        }

        fn mark(&mut self, root: &BlockId, refused: bool) {
            if let Some(node) = self.nodes.get_mut(root) {
                if refused {
                    node.refused = true
                } else {
                    node.invalid = true
                }
            }
            loop {
                let mut changed = Vec::new();
                for (candidate, node) in &self.nodes {
                    if let Some(parent) = self.nodes.get(&node.parent) {
                        let inherited = if refused {
                            parent.refused
                        } else {
                            parent.invalid
                        };
                        let marked = if refused { node.refused } else { node.invalid };
                        if inherited && !marked {
                            changed.push(*candidate)
                        }
                    }
                }
                if changed.is_empty() {
                    break;
                }
                for candidate in changed {
                    let node = self.nodes.get_mut(&candidate).expect("reference node");
                    if refused {
                        node.refused = true
                    } else {
                        node.invalid = true
                    }
                }
            }
        }

        fn collect(&mut self, cutoff: u64, main: &BlockId, max: usize) -> Vec<BlockId> {
            let mut removed = Vec::new();
            while removed.len() < max {
                let best = self.best();
                let next = self
                    .nodes
                    .iter()
                    .filter(|(candidate, node)| {
                        **candidate != id(0)
                            && **candidate != best
                            && *candidate != main
                            && node.height < cutoff
                            && !self.nodes.iter().any(|(child_id, child)| {
                                child_id != *candidate && child.parent == **candidate
                            })
                    })
                    .map(|(candidate, node)| (node.height, *candidate))
                    .min();
                let Some((_, candidate)) = next else { break };
                self.nodes.remove(&candidate);
                removed.push(candidate);
            }
            removed
        }

        fn evict(&mut self, max: usize) -> Vec<BlockId> {
            if self.nodes.len() <= max {
                return Vec::new();
            }
            let mut main = HashSet::new();
            let mut at = self.best();
            loop {
                main.insert(at);
                if at == id(0) {
                    break;
                }
                at = self.nodes[&at].parent;
            }
            let mut sides = Vec::new();
            for (candidate, node) in &self.nodes {
                if main.contains(candidate) || !main.contains(&node.parent) {
                    continue;
                }
                let descendants: Vec<BlockId> = self
                    .nodes
                    .keys()
                    .copied()
                    .filter(|descendant| {
                        let mut at = *descendant;
                        loop {
                            if at == *candidate {
                                return true;
                            }
                            if at == id(0) {
                                return false;
                            }
                            at = self.nodes[&at].parent;
                        }
                    })
                    .collect();
                let work = descendants
                    .iter()
                    .map(|id| self.nodes[id].cumulative_work)
                    .max()
                    .expect("subtree");
                let seq = descendants
                    .iter()
                    .map(|id| self.nodes[id].seq)
                    .max()
                    .expect("subtree");
                sides.push((work, seq, descendants));
            }
            sides.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
            let mut removed = Vec::new();
            for (_, _, descendants) in sides {
                if self.nodes.len() <= max {
                    break;
                }
                for descendant in descendants {
                    self.nodes.remove(&descendant);
                    removed.push(descendant);
                }
            }
            removed.sort_unstable();
            removed
        }
    }

    #[test]
    fn indexed_fork_choice_and_collection_match_a_scan_based_model() {
        let mut tree = HeaderTree::new(id(0), U256::ZERO);
        let mut reference = Reference {
            nodes: tree.nodes.clone(),
            next_seq: 1,
        };
        let mut random = 7u64;
        let mut unique = 1u64;
        for step in 0..1500u64 {
            random = random
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let mut ids: Vec<BlockId> = reference.nodes.keys().copied().collect();
            ids.sort_unstable();
            let position = usize::try_from(random % ids.len() as u64).expect("bounded index");
            let selected = ids[position];
            match step % 10 {
                0..=5 => {
                    let parent = &reference.nodes[&selected];
                    let height = parent.height + 1;
                    let mut new = [0; 48];
                    new[..8].copy_from_slice(&unique.to_le_bytes());
                    unique += 1;
                    let work = U256::from((random >> 32) % 4); // includes zero work
                    assert_eq!(
                        tree.insert(new, selected, height, work),
                        reference.insert(new, selected, work)
                    );
                }
                6 | 7 => {
                    let selected = if selected == id(0) {
                        [0xff; 48]
                    } else {
                        selected
                    };
                    if step % 10 == 6 {
                        tree.mark_invalid(&selected)
                    } else {
                        tree.mark_refused(&selected)
                    }
                    reference.mark(&selected, step % 10 == 7);
                }
                8 => {
                    let cutoff = (random >> 24) % 20;
                    let main = reference.best();
                    let budget = usize::try_from(random % 5).expect("budget");
                    assert_eq!(
                        tree.prune_side_leaves(cutoff, &main, budget),
                        reference.collect(cutoff, &main, budget)
                    );
                }
                _ => {
                    let max = reference.nodes.len().saturating_sub(3);
                    let mut removed = tree.evict_side_branches(max);
                    removed.sort_unstable();
                    assert_eq!(removed, reference.evict(max));
                }
            }
            assert_eq!(tree.best(), reference.best(), "step {step}");
            assert_eq!(tree.nodes, reference.nodes, "step {step}");
            let eligible: BTreeSet<_> = reference
                .nodes
                .iter()
                .filter(|(_, node)| !node.invalid && !node.refused)
                .map(|(id, node)| (node.cumulative_work, Reverse(node.seq), *id))
                .collect();
            assert_eq!(tree.eligible, eligible);
            let leaves: BTreeSet<_> = reference
                .nodes
                .iter()
                .filter(|(id, _)| {
                    !reference
                        .nodes
                        .iter()
                        .any(|(child_id, child)| child_id != *id && child.parent == **id)
                })
                .map(|(id, node)| (node.height, *id))
                .collect();
            assert_eq!(tree.leaves, leaves);
            let mut children: HashMap<BlockId, HashSet<BlockId>> = HashMap::new();
            for (child_id, node) in &reference.nodes {
                if *child_id != id(0) {
                    children.entry(node.parent).or_default().insert(*child_id);
                }
            }
            assert_eq!(tree.children, children);
        }
    }

    #[test]
    fn anchored_root_uses_absolute_heights_for_insert_ancestry_and_paths() {
        let one = U256::from(1u8);
        let mut tree = HeaderTree::with_root(id(40), 40, U256::from(7u8));
        let root = tree.get(&id(40)).expect("root");
        assert_eq!(root.height, 40);
        assert_eq!(root.cumulative_work, U256::from(7u8));
        assert_eq!(root.seq, 0);
        assert_eq!(tree.next_seq, 1);
        assert_eq!(tree.leaves, BTreeSet::from([(40, id(40))]));
        assert_eq!(
            tree.insert(id(1), id(40), 1, one),
            Err(ChainError::BadHeight)
        );
        assert_eq!(tree.len(), 1);
        assert_eq!(tree.insert(id(41), id(40), 41, one), Ok(true));
        assert_eq!(tree.insert(id(42), id(41), 42, one), Ok(true));
        assert_eq!(tree.insert(id(51), id(40), 41, one), Ok(false));
        assert_eq!(tree.ancestor(&id(42), 40), Some(id(40)));
        assert_eq!(tree.ancestor(&id(42), 39), None);
        assert_eq!(tree.ancestor(&id(40), 0), None);
        assert_eq!(tree.ancestor(&id(42), 43), None);
        let path = tree.path(&id(42), &id(51)).expect("root fork");
        assert_eq!(path.fork_point, id(40));
        assert_eq!(path.undo, vec![id(42), id(41)]);
        assert_eq!(path.apply, vec![id(51)]);
        assert_eq!(
            tree.path(&id(40), &id(42)).expect("from root").apply,
            vec![id(41), id(42)]
        );
    }

    #[test]
    fn anchored_fork_indexes_match_height_zero_through_marks_gc_and_eviction() {
        fn same(base: &HeaderTree, anchored: &HeaderTree, offset: u64) {
            assert_eq!(base.len(), anchored.len());
            assert_eq!(base.is_empty(), anchored.is_empty());
            assert_eq!(base.genesis(), anchored.genesis());
            assert_eq!(base.best(), anchored.best());
            assert_eq!(base.next_seq, anchored.next_seq);
            assert_eq!(base.children, anchored.children);
            assert_eq!(base.eligible, anchored.eligible);
            let leaves: BTreeSet<_> = anchored
                .leaves
                .iter()
                .map(|(height, id)| (height.checked_sub(offset).expect("absolute leaf"), *id))
                .collect();
            assert_eq!(base.leaves, leaves);
            for (id, node) in &base.nodes {
                let mut actual = anchored.get(id).expect("same node").clone();
                actual.height = actual.height.checked_sub(offset).expect("absolute node");
                assert_eq!(node, &actual);
                assert_eq!(anchored.ancestor(id, offset - 1), None);
                for height in 0..=4 {
                    assert_eq!(
                        base.ancestor(id, height),
                        anchored.ancestor(id, height + offset)
                    );
                }
                for other in base.nodes.keys() {
                    assert_eq!(base.path(id, other), anchored.path(id, other));
                }
            }
        }
        const OFFSET: u64 = 1000;
        let one = U256::from(1u8);
        for root_work in [U256::ZERO, U256::MAX - one, U256::MAX] {
            let mut base = HeaderTree::new(id(0), root_work);
            let mut anchored = HeaderTree::with_root(id(0), OFFSET, root_work);
            same(&base, &anchored, OFFSET);
            for (new, parent, work) in [
                (1, 0, U256::ZERO),
                (2, 1, one),
                (3, 0, one),
                (4, 3, one),
                (5, 0, U256::MAX),
                (6, 5, one),
            ] {
                let height = base.get(&id(parent)).expect("parent").height + 1;
                assert_eq!(
                    base.insert(id(new), id(parent), height, work),
                    anchored.insert(id(new), id(parent), height + OFFSET, work)
                );
                same(&base, &anchored, OFFSET);
            }
            base.mark_invalid(&id(5));
            anchored.mark_invalid(&id(5));
            base.mark_refused(&id(3));
            anchored.mark_refused(&id(3));
            assert_eq!(
                base.insert(id(7), id(3), 2, one),
                anchored.insert(id(7), id(3), OFFSET + 2, one)
            );
            base.mark_invalid(&id(99));
            anchored.mark_invalid(&id(99));
            same(&base, &anchored, OFFSET);
            assert_eq!(
                base.prune_side_leaves(3, &id(2), 2),
                anchored.prune_side_leaves(OFFSET + 3, &id(2), 2)
            );
            same(&base, &anchored, OFFSET);
            assert_eq!(base.evict_side_branches(3), anchored.evict_side_branches(3));
            same(&base, &anchored, OFFSET);
            assert!(anchored.get(&id(0)).is_some(), "root stays protected");
        }
    }

    #[test]
    fn anchored_height_overflow_is_rejected_without_changing_the_tree() {
        let one = U256::from(1u8);
        let mut tree = HeaderTree::with_root(id(0), u64::MAX - 1, one);
        assert_eq!(tree.insert(id(1), id(0), u64::MAX, one), Ok(true));
        assert_eq!(
            tree.insert(id(2), id(1), 0, one),
            Err(ChainError::BadHeight)
        );
        assert_eq!(tree.len(), 2);
        assert_eq!(tree.best(), id(1));
        assert_eq!(tree.ancestor(&id(1), u64::MAX - 1), Some(id(0)));
        assert_eq!(tree.ancestor(&id(1), u64::MAX - 2), None);
    }
}
