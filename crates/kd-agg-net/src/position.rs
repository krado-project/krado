//! Positions of the transition tree and canonical work units (design §3.2, 06 §6.10).
//!
//! Leaves are level 1. Position `(k, i)` covers the leaves `[i·2^(k−1), min((i+1)·2^(k−1), n))`
//! and exists iff `i·2^(k−1) < n`. The root is `(d, 0)` with `d = max(2, 1 + ⌈log2 n⌉)`. A
//! position `(k, i)`, `k ≥ 2`, whose right child does not exist is padded.
//!
//! Canonical units: `U(1, i) = U_LEAF`; `U(k, i) = U(k−1, 2i) + [right exists]·U(k−1, 2i+1) +
//! U_INNER`; the epoch total is `U(d, 0) + U_CHAIN` (the chain step, credited to the root
//! position, D145).
//!
//! The shape (`d`, level widths, existence), the subtree units and the task level are those of
//! the consensus crates ([`kd_core::payee`], 04 §4.5.3, §4.5.7); this module adds the overlay's
//! navigation (children, parents, descendants, checkpoints).

use crate::consts::{CHAIN_LEVEL, MAX_DEPTH, MAX_LEAVES, S_MAX};
#[cfg(test)]
use crate::consts::{U_CHAIN, U_INNER, U_LEAF};

/// A claimable or announceable position: a node of the transition tree or the chain step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Pos {
    /// Node `(level, index)` of the transition tree, `1 ≤ level ≤ 24`.
    Node {
        /// Level (leaves are 1).
        level: u8,
        /// Index within the level.
        index: u32,
    },
    /// The chain step `C_E` (`level = 0xFF` on the wire).
    Chain,
}

impl Pos {
    /// Node `(level, index)`.
    pub const fn node(level: u8, index: u32) -> Self {
        Self::Node { level, index }
    }

    /// The wire level byte (`0xFF` for the chain step).
    pub const fn level_byte(&self) -> u8 {
        match self {
            Self::Node { level, .. } => *level,
            Self::Chain => CHAIN_LEVEL,
        }
    }

    /// `(level, index)` of a node position.
    pub const fn as_node(&self) -> Option<(u8, u32)> {
        match self {
            Self::Node { level, index } => Some((*level, *index)),
            Self::Chain => None,
        }
    }
}

/// Shape of the transition tree over `n` leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tree {
    n: u32,
    depth: u8,
}

/// `⌈log2 n⌉` for `n ≥ 1`.
fn ceil_log2(n: u32) -> u8 {
    let bits = u32::BITS - (n - 1).leading_zeros();
    u8::try_from(if n <= 1 { 0 } else { bits }).unwrap_or(u8::MAX)
}

/// `2^(level − 1)` as u64 (`level ≥ 1`).
fn span(level: u8) -> u64 {
    1u64 << (level.saturating_sub(1)).min(63)
}

impl Tree {
    /// The tree over `n` leaves, `1 ≤ n ≤ MAX_LEAVES`.
    pub fn new(n: u32) -> Option<Self> {
        if n == 0 || n > MAX_LEAVES || !kd_core::payee::valid_leaf_count(u64::from(n)) {
            return None;
        }
        let depth = u8::try_from(kd_core::payee::root_level(u64::from(n))).ok()?;
        (depth <= MAX_DEPTH).then_some(Self { n, depth })
    }

    /// Number of leaves.
    pub fn leaves(&self) -> u32 {
        self.n
    }

    /// Root level `d`.
    pub fn depth(&self) -> u8 {
        self.depth
    }

    /// The root position.
    pub fn root(&self) -> Pos {
        Pos::node(self.depth, 0)
    }

    /// `true` if `(level, index)` is a position of this tree.
    pub fn exists(&self, level: u8, index: u32) -> bool {
        (1..=self.depth).contains(&level)
            && kd_core::payee::exists(u64::from(self.n), u32::from(level), u64::from(index))
    }

    /// `true` if `pos` is a node of this tree or the chain step.
    pub fn contains(&self, pos: Pos) -> bool {
        match pos {
            Pos::Node { level, index } => self.exists(level, index),
            Pos::Chain => true,
        }
    }

    /// Number of positions at `level`: `⌈n / 2^(level−1)⌉`.
    pub fn count_at(&self, level: u8) -> u32 {
        if !(1..=self.depth).contains(&level) {
            return 0;
        }
        let c = kd_core::payee::level_width(u64::from(self.n), u32::from(level));
        u32::try_from(c).unwrap_or(u32::MAX)
    }

    /// Leaf range `[lo, hi)` of an existing position.
    pub fn leaf_range(&self, level: u8, index: u32) -> (u32, u32) {
        let s = span(level);
        let lo = (u64::from(index) * s).min(u64::from(self.n));
        let hi = ((u64::from(index) + 1) * s).min(u64::from(self.n));
        (
            u32::try_from(lo).unwrap_or(self.n),
            u32::try_from(hi).unwrap_or(self.n),
        )
    }

    /// `true` if `(level, index)`, `level ≥ 2`, exists and its right child does not.
    pub fn is_padded(&self, level: u8, index: u32) -> bool {
        level >= 2
            && self.exists(level, index)
            && !self.exists(level - 1, index.saturating_mul(2).saturating_add(1))
    }

    /// Children of an inner position: the left one, and the right one unless padded.
    pub fn children(&self, level: u8, index: u32) -> Option<(Pos, Option<Pos>)> {
        if level < 2 || !self.exists(level, index) {
            return None;
        }
        let l = index.checked_mul(2)?;
        let r = l.checked_add(1)?;
        let right = self.exists(level - 1, r).then_some(Pos::node(level - 1, r));
        Some((Pos::node(level - 1, l), right))
    }

    /// The parent of a position below the root.
    pub fn parent(&self, level: u8, index: u32) -> Option<Pos> {
        (self.exists(level, index) && level < self.depth).then_some(Pos::node(level + 1, index / 2))
    }

    /// Canonical units `U(level, index)` of an existing position (0 otherwise): the work of
    /// its whole canonical subtree ([`kd_core::payee::subtree_units`]).
    pub fn units(&self, level: u8, index: u32) -> u64 {
        if !self.exists(level, index) {
            return 0;
        }
        kd_core::payee::subtree_units(u64::from(self.n), u32::from(level), u64::from(index))
    }

    /// Units of a position (the chain step counts the whole epoch).
    pub fn units_of(&self, pos: Pos) -> u64 {
        match pos {
            Pos::Node { level, index } => self.units(level, index),
            Pos::Chain => self.total_units(),
        }
    }

    /// The epoch total `U(d, 0) + U_CHAIN` ([`kd_core::payee::total_units`]).
    pub fn total_units(&self) -> u64 {
        kd_core::payee::total_units(u64::from(self.n))
    }

    /// `k_task`: the smallest `k ≥ 1` with `⌈n / 2^(k−1)⌉ ≤ s_max` (`s_max ≥ 1`). For the
    /// consensus `s_max = S_MAX = 2^PAYEE_DEPTH` this is the task level
    /// `max(1, d − PAYEE_DEPTH)` of 04 §4.5.7 ([`kd_core::payee::task_level`]).
    pub fn task_level(&self, s_max: u32) -> u8 {
        if s_max == S_MAX {
            return u8::try_from(kd_core::payee::task_level(u64::from(self.n))).unwrap_or(1);
        }
        let s_max = s_max.max(1);
        let mut k = 1u8;
        while self.count_at(k) > s_max && k < self.depth {
            k += 1;
        }
        k
    }

    /// `k_ev = max(1, k_task − 3)`: the level of the checkpoint positions.
    pub fn checkpoint_level(k_task: u8) -> u8 {
        k_task.saturating_sub(3).max(1)
    }

    /// The positions of `level` below (or equal to) `(top_level, top_index)`, in index order.
    pub fn descendants_at(&self, top_level: u8, top_index: u32, level: u8) -> Vec<Pos> {
        if level > top_level || !self.exists(top_level, top_index) {
            return Vec::new();
        }
        let shift = u32::from(top_level - level);
        let first = u64::from(top_index) << shift;
        let last = (u64::from(top_index) + 1) << shift;
        (first..last)
            .filter_map(|i| u32::try_from(i).ok())
            .take_while(|&i| self.exists(level, i))
            .map(|i| Pos::node(level, i))
            .collect()
    }

    /// The ancestor of `(level, index)` at `top` (`top ≥ level`).
    pub fn ancestor(level: u8, index: u32, top: u8) -> Pos {
        let shift = u32::from(top.saturating_sub(level));
        Pos::node(top, index.checked_shr(shift).unwrap_or(0))
    }
}

/// `T(S) = Σ_{j=1}^{h} ⌈S / 2^j⌉`, `h = max(1, ⌈log2 S⌉)` (design §6.2).
pub fn positions_above(s: u32) -> u32 {
    if s == 0 {
        return 0;
    }
    let h = ceil_log2(s).max(1);
    (1..=h).map(|j| s.div_ceil(1u32 << j)).sum()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn brute_units(t: &Tree) -> u64 {
        let mut total = 0;
        for level in 1..=t.depth() {
            let c = u64::from(t.count_at(level));
            total += c * u64::from(if level == 1 { U_LEAF } else { U_INNER });
        }
        total
    }

    #[test]
    fn small_trees() {
        let t = Tree::new(1).unwrap();
        assert_eq!(t.depth(), 2);
        assert!(t.is_padded(2, 0));
        assert_eq!(t.units(2, 0), 7);
        assert_eq!(t.total_units(), 12);
        let t = Tree::new(23).unwrap();
        assert_eq!(t.depth(), 6);
        assert_eq!(t.task_level(64), 1);
        let t = Tree::new(15_500).unwrap();
        assert_eq!(t.depth(), 15);
        assert_eq!(t.task_level(64), 9);
        assert_eq!(t.count_at(9), 61);
        assert_eq!(Tree::checkpoint_level(9), 6);
        assert!(Tree::new(0).is_none());
        assert!(Tree::new(MAX_LEAVES).is_some());
        assert!(Tree::new(MAX_LEAVES + 1).is_none());
    }

    #[test]
    fn units_sum_and_padding() {
        for n in 1..300u32 {
            let t = Tree::new(n).unwrap();
            assert_eq!(t.units(t.depth(), 0), brute_units(&t), "n = {n}");
            for level in 2..=t.depth() {
                let padded = (0..t.count_at(level))
                    .filter(|&i| t.is_padded(level, i))
                    .count();
                assert!(padded <= 1, "n = {n} level {level}");
                for i in 0..t.count_at(level) {
                    let (l, r) = t.children(level, i).unwrap();
                    let sum = t.units_of(l) + r.map_or(0, |r| t.units_of(r));
                    assert_eq!(t.units(level, i), sum + u64::from(U_INNER));
                }
            }
        }
    }

    #[test]
    fn feasibility_lemma() {
        for s in 1..=64 {
            assert!(s + positions_above(s) < 128, "S = {s}");
        }
        assert_eq!(positions_above(64), 63);
        // The actual positions above the task level match T(S), for many n.
        let mut n = 1u32;
        while n <= MAX_LEAVES {
            let t = Tree::new(n).unwrap();
            let k = t.task_level(64);
            let s = t.count_at(k);
            assert!(s <= 64);
            let above: u32 = ((k + 1)..=t.depth()).map(|l| t.count_at(l)).sum();
            assert!(above <= positions_above(s), "n = {n}");
            assert!(s + above < 128);
            n = n.saturating_mul(3) / 2 + 1;
        }
    }

    #[test]
    fn task_level_matches_consensus_and_brute_force() {
        let mut n = 1u32;
        while n <= MAX_LEAVES {
            let t = Tree::new(n).unwrap();
            // The general search with s_max = 64 equals the consensus task level.
            let mut k = 1u8;
            while t.count_at(k) > 64 && k < t.depth() {
                k += 1;
            }
            assert_eq!(t.task_level(S_MAX), k, "n = {n}");
            assert_eq!(t.task_level(64), k);
            // Total units by brute force.
            assert_eq!(
                t.total_units(),
                brute_units(&t) + u64::from(U_CHAIN),
                "n = {n}"
            );
            n = n.saturating_mul(5) / 4 + 1;
        }
    }

    #[test]
    fn descendants_and_ancestors() {
        let t = Tree::new(10).unwrap();
        let d = t.descendants_at(3, 2, 1);
        assert_eq!(d, vec![Pos::node(1, 8), Pos::node(1, 9)]);
        assert_eq!(Tree::ancestor(1, 9, 3), Pos::node(3, 2));
        assert_eq!(t.parent(1, 9), Some(Pos::node(2, 4)));
        assert_eq!(t.parent(t.depth(), 0), None);
    }
}
