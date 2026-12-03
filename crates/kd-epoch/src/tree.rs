//! The canonical shape of a transition tree `T_E` (04 §4.5.3) and a bounded-memory schedule
//! that builds it bottom-up from a stream of leaves.
//!
//! Leaves are level 1; position `(k, i)` exists iff `i · 2^(k−1) < n` and covers the leaves
//! `[i · 2^(k−1), min((i + 1) · 2^(k−1), n))`; the root is `(d(n), 0)`; a position whose right
//! child does not exist is padded. [`build`] consumes the leaves in order and keeps at most one
//! pending node per level (a binary counter), so an epoch of millions of leaves is built with
//! `O(MAX_DEPTH)` node proofs in memory.

use p3_field::PrimeCharacteristicRing;

use crate::config::F;
use crate::error::EpochError;
use crate::statement::{
    Dig8, NodeStatement, PayeeClass, ZERO, level_width, payee_class, root_level, y_task, y_upper,
};

/// A position of the tree: level `k ≥ 1` (leaves 1) and index `i` within the level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Position {
    /// Level.
    pub level: u32,
    /// Index from the left.
    pub index: u64,
}

impl Position {
    /// Whether the position exists in the canonical tree of `n` leaves.
    pub fn exists(&self, n: u64) -> bool {
        self.level >= 1 && self.level <= root_level(n) && self.index < level_width(n, self.level)
    }

    /// Whether an inner position is padded (its right child does not exist).
    pub fn padded(&self, n: u64) -> bool {
        self.level >= 2
            && !Position {
                level: self.level - 1,
                index: 2 * self.index + 1,
            }
            .exists(n)
    }

    /// Number of leaves under the position in the canonical tree of `n` leaves.
    pub fn leaves(&self, n: u64) -> u64 {
        let span = 1u64 << self.level.saturating_sub(1).min(63);
        let start = self.index.saturating_mul(span);
        n.min(start.saturating_add(span)).saturating_sub(start)
    }
}

/// The native statement of the inner node of level `k` over `left` and `right` (`None`:
/// padded), with prover `pd` — the statement an honest `I_k` proof exports (04 §4.5.3, §4.5.7);
/// `None` if the children do not combine (the circuit would refuse them).
pub fn combine(
    k: u32,
    left: &NodeStatement,
    right: Option<&NodeStatement>,
    pd: &Dig8,
) -> Option<NodeStatement> {
    if !(2..=crate::statement::MAX_DEPTH).contains(&k) || left.d < k || left.d > 24 {
        return None;
    }
    let full = 1u32 << (k - 2);
    let (d_out, c) = match right {
        Some(r) => {
            if left.d_out != r.d_in
                || left.p != r.p
                || left.epoch != r.epoch
                || left.d != r.d
                || left.c != full
            {
                return None;
            }
            (r.d_out, left.c.checked_add(r.c)?)
        }
        None => (left.d_out, left.c),
    };
    let y = match payee_class(k, left.d) {
        PayeeClass::Below => {
            if *pd != [F::ZERO; 8] {
                return None;
            }
            ZERO
        }
        PayeeClass::Task => y_task(pd),
        PayeeClass::Upper => y_upper(pd, &left.y, right.map(|r| &r.y)),
    };
    Some(NodeStatement {
        d_in: left.d_in,
        d_out,
        p: left.p,
        epoch: left.epoch,
        y,
        c,
        d: left.d,
    })
}

/// The native statement of a leaf with `D_in`, `D_out`, `P`, `E`, root level `d` and prover
/// `pd` (`Y` by class; `None` if `pd ≠ 0` below the task level or `d` is out of range).
pub fn leaf_statement(
    d_in: &crate::statement::Digest,
    d_out: &crate::statement::Digest,
    p: &crate::statement::Digest,
    epoch: u64,
    d: u32,
    pd: &Dig8,
) -> Option<NodeStatement> {
    if !(2..=crate::statement::MAX_DEPTH).contains(&d) {
        return None;
    }
    let y = match payee_class(1, d) {
        PayeeClass::Task => y_task(pd),
        _ => {
            if *pd != [F::ZERO; 8] {
                return None;
            }
            ZERO
        }
    };
    Some(NodeStatement {
        d_in: *d_in,
        d_out: *d_out,
        p: *p,
        epoch,
        y,
        c: 1,
        d,
    })
}

/// Builds the canonical tree of `n` leaves bottom-up. `leaf(j)` produces leaf `j` (called in
/// order `j = 0 … n − 1`), `inner(pos, left, right)` the node at `pos` from its children
/// (`right = None`: padded). Returns the root `(d(n), 0)`. At most one pending node per level is
/// kept.
pub fn build<N>(
    n: u64,
    mut leaf: impl FnMut(u64) -> Result<N, EpochError>,
    mut inner: impl FnMut(Position, N, Option<N>) -> Result<N, EpochError>,
) -> Result<N, EpochError> {
    if !crate::statement::valid_leaf_count(n) {
        return Err(EpochError::Relation(format!("invalid leaf count {n}")));
    }
    let d = root_level(n);
    let mut stack: Vec<(Position, N)> = Vec::with_capacity(d as usize + 1);
    for j in 0..n {
        let mut cur = (Position { level: 1, index: j }, leaf(j)?);
        // Combine while the new node is a right child whose left sibling is pending.
        while cur.0.index % 2 == 1 {
            let (lp, left) = stack
                .pop()
                .ok_or_else(|| EpochError::Relation("tree: missing left sibling".into()))?;
            if lp.level != cur.0.level || lp.index + 1 != cur.0.index {
                return Err(EpochError::Relation("tree: schedule out of order".into()));
            }
            let pos = Position {
                level: cur.0.level + 1,
                index: cur.0.index / 2,
            };
            cur = (pos, inner(pos, left, Some(cur.1))?);
        }
        stack.push(cur);
    }
    // The right edge: pad upwards, combining with pending left siblings, up to level d.
    let (mut pos, mut node) = stack
        .pop()
        .ok_or_else(|| EpochError::Relation("tree: no leaves".into()))?;
    while pos.level < d {
        let parent = Position {
            level: pos.level + 1,
            index: pos.index / 2,
        };
        node = if pos.index % 2 == 1 {
            let (lp, left) = stack
                .pop()
                .ok_or_else(|| EpochError::Relation("tree: missing left sibling".into()))?;
            if lp.level != pos.level || lp.index + 1 != pos.index {
                return Err(EpochError::Relation("tree: schedule out of order".into()));
            }
            inner(parent, left, Some(node))?
        } else {
            inner(parent, node, None)?
        };
        pos = parent;
    }
    if !stack.is_empty() || pos.index != 0 {
        return Err(EpochError::Relation("tree: unbalanced schedule".into()));
    }
    Ok(node)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::statement::{
        Digest, payee_count, position_index, positional_y, task_level_of, y_chain,
    };
    use std::collections::BTreeMap;

    fn dg(x: u64) -> Digest {
        core::array::from_fn(|i| F::from_u64(x * 100 + i as u64))
    }

    fn pd_of(n: u64, pos: Position) -> Dig8 {
        match position_index(n, pos.level, pos.index) {
            Some(i) => core::array::from_fn(|k| F::from_u64(1000 + 10 * i as u64 + k as u64)),
            None => [F::ZERO; 8],
        }
    }

    #[test]
    fn schedule_matches_the_canonical_shape_and_positional_y() {
        for n in [
            1u64, 2, 3, 4, 5, 7, 8, 9, 63, 64, 65, 100, 127, 128, 129, 1000,
        ] {
            let d = root_level(n);
            let seen: std::cell::RefCell<BTreeMap<Position, Option<bool>>> = Default::default();
            let root = build(
                n,
                |j| {
                    let pos = Position { level: 1, index: j };
                    seen.borrow_mut().insert(pos, None);
                    leaf_statement(&dg(j), &dg(j + 1), &dg(7), 3, d, &pd_of(n, pos))
                        .ok_or_else(|| EpochError::Relation("leaf".into()))
                },
                |pos, l, r| {
                    assert!(pos.exists(n), "n {n}: {pos:?}");
                    assert_eq!(r.is_none(), pos.padded(n), "n {n}: {pos:?}");
                    seen.borrow_mut().insert(pos, Some(r.is_none()));
                    let s = combine(pos.level, &l, r.as_ref(), &pd_of(n, pos))
                        .ok_or_else(|| EpochError::Relation("combine".into()))?;
                    assert_eq!(u64::from(s.c), pos.leaves(n));
                    Ok(s)
                },
            )
            .expect("tree");
            // Every position of the canonical tree was built exactly once.
            let expected: u64 = (1..=d).map(|k| level_width(n, k)).sum();
            assert_eq!(seen.borrow().len() as u64, expected, "n {n}");
            assert_eq!(u64::from(root.c), n);
            assert_eq!(root.d, d);
            assert_eq!(root.d_in, dg(0));
            assert_eq!(root.d_out, dg(n));
            // The chain statement's Y equals the native positional digest of the list when the
            // chain step reuses the root's pd (D145), and only then.
            let mut list = vec![[F::ZERO; 8]; payee_count(n)];
            for k in task_level_of(d)..=d {
                for i in 0..level_width(n, k) {
                    let pos = Position { level: k, index: i };
                    list[position_index(n, k, i).expect("index")] = pd_of(n, pos);
                }
            }
            let root_pd = pd_of(n, Position { level: d, index: 0 });
            assert_eq!(list.last(), Some(&root_pd));
            assert_eq!(
                positional_y(n, &list),
                Some(y_chain(&root_pd, &root.y)),
                "n {n}"
            );
            let other: Dig8 = core::array::from_fn(|k| F::from_u64(5 + k as u64));
            assert_ne!(
                positional_y(n, &list),
                Some(y_chain(&other, &root.y)),
                "n {n}"
            );
        }
    }

    #[test]
    fn combine_refuses_non_canonical_children() {
        let pd = [F::ZERO; 8];
        let l = leaf_statement(&dg(0), &dg(1), &dg(7), 0, 9, &pd).expect("leaf");
        let r = leaf_statement(&dg(1), &dg(2), &dg(7), 0, 9, &pd).expect("leaf");
        assert!(combine(2, &l, Some(&r), &pd).is_some());
        let gap = leaf_statement(&dg(5), &dg(2), &dg(7), 0, 9, &pd).expect("leaf");
        assert!(combine(2, &l, Some(&gap), &pd).is_none());
        let other_d = leaf_statement(&dg(1), &dg(2), &dg(7), 0, 10, &pd).expect("leaf");
        assert!(combine(2, &l, Some(&other_d), &pd).is_none());
        // A level-3 node whose left child is not complete.
        let two = combine(2, &l, None, &pd).expect("padded");
        assert!(combine(3, &two, Some(&two), &pd).is_none());
        // pd below the task level.
        let one: Dig8 = [F::ONE; 8];
        assert!(combine(2, &l, Some(&r), &one).is_none());
        assert!(leaf_statement(&dg(0), &dg(1), &dg(7), 0, 9, &one).is_none());
        assert!(leaf_statement(&dg(0), &dg(1), &dg(7), 0, 1, &pd).is_none());
        assert!(leaf_statement(&dg(0), &dg(1), &dg(7), 0, 25, &pd).is_none());
    }
}
