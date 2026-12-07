//! Payout destinations and **positional** payees (D76 as revised by the user, 2026-10-21).
//!
//! Every *payee position* of an epoch binds its prover's `pd`: the task positions (level
//! `k_task`, at most 64) and every position above them — at most `64 + 63 = 127` (the
//! structural bound, [`crate::position::positions_above`]). Nodes below the task level bind no
//! `pd`, and the chain step binds the root's `pd` again (D145: it is not a payee position). A
//! node proof at a payee position carries the `pd` of every payee position of its subtree in
//! canonical position order (level ascending, then index; the root last); there is no sorting
//! by `pd` and no merging. A chain proof carries the root's list unchanged. Units are computed
//! natively per position from the tree shape: a task position is credited `U(k_task, i)` (its
//! whole subtree), an upper position `U_INNER`, the root additionally `U_CHAIN` (the chain
//! step).
//!
//! This module is pure (no overlay state) so that it can move into the consensus crates with
//! packing v1. The wire encoding of a positional list is `n: varint ‖ n × pd (52 B)`; the
//! consensus digest `Y` of the positional payee tree is defined by 04 §4.5.7 (the mock backend
//! uses a SHA3 stand-in of the same positional form).

use std::collections::BTreeMap;
use std::fmt;

use kd_core::wire::{self, Reader, Writer};

use crate::consts::{MAX_EPOCH_PAYEES, U_CHAIN, U_INNER};
use crate::position::{Pos, Tree};

/// Bytes of a payout destination (a wide digest, 11 field elements, D338).
pub const PD_BYTES: usize = kd_core::field::WIDE_BYTES;

/// Largest encoding of a positional payee list: a 2-byte count and 128 `pd`s.
pub const MAX_PAYEE_LIST_LEN: usize = 2 + MAX_EPOCH_PAYEES * PD_BYTES;

/// A payout destination: a wide digest of 11 canonical field elements (4 bytes LE each).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Pd([u8; PD_BYTES]);

impl Pd {
    /// A `pd` from its bytes, if every element is canonical.
    pub fn new(bytes: [u8; PD_BYTES]) -> Option<Self> {
        wire::is_canonical(&bytes).then_some(Self(bytes))
    }

    /// The bytes.
    pub fn bytes(&self) -> &[u8; PD_BYTES] {
        &self.0
    }
}

impl fmt::Debug for Pd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Pd({}…)", hex::encode(&self.0[..6]))
    }
}

/// Why a positional payee list does not fit its position.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PayeeError {
    /// The position does not exist.
    #[error("no such position")]
    NoPosition,
    /// The list does not have one `pd` per payee position of the subtree.
    #[error("payee list has {got} entries, the position needs {want}")]
    Count {
        /// Entries carried.
        got: usize,
        /// Entries required.
        want: usize,
    },
    /// The children's lists do not fit the children.
    #[error("children's payee lists do not fit")]
    Children,
}

/// A positional payee list (possibly empty below the task level).
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct Payees(Vec<Pd>);

impl fmt::Debug for Payees {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.0.iter()).finish()
    }
}

impl Payees {
    /// No payee (a node below the task level).
    pub fn none() -> Self {
        Self(Vec::new())
    }

    /// From `pd`s in canonical position order (at most `MAX_EPOCH_PAYEES`).
    pub fn from_vec(pds: Vec<Pd>) -> Option<Self> {
        (pds.len() <= MAX_EPOCH_PAYEES).then_some(Self(pds))
    }

    /// The `pd`s in canonical position order.
    pub fn pds(&self) -> &[Pd] {
        &self.0
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// `true` below the task level.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `true` if `pd` is bound at some position.
    pub fn contains(&self, pd: &Pd) -> bool {
        self.0.contains(pd)
    }

    /// Appends the wire encoding.
    pub fn write(&self, w: &mut Writer) {
        w.varint(self.0.len() as u64);
        for pd in &self.0 {
            w.bytes(&pd.0);
        }
    }

    /// The wire encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    /// Reads a list (count bounded before allocation, every `pd` canonical).
    pub fn read(r: &mut Reader<'_>) -> wire::Result<Self> {
        let n = r.varint_max("payee count", MAX_EPOCH_PAYEES as u64)?;
        let n = usize::try_from(n).map_err(|_| wire::DecodeError::Invalid("payee count"))?;
        if n.saturating_mul(PD_BYTES) > r.remaining() {
            return Err(wire::DecodeError::Eof);
        }
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(Pd(r.canonical::<PD_BYTES>()?));
        }
        Ok(Self(v))
    }
}

/// The payee positions of the subtree of `pos` (for the chain step: every payee position of
/// the epoch, the root last; the chain step is not one itself, D145), in canonical order.
pub fn payee_positions(tree: &Tree, k_task: u8, pos: Pos) -> Vec<Pos> {
    let (top, index) = match pos {
        Pos::Chain => match tree.root().as_node() {
            Some(r) => r,
            None => return Vec::new(),
        },
        Pos::Node { level, index } => (level, index),
    };
    if !tree.exists(top, index) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for level in k_task..=top {
        out.extend(tree.descendants_at(top, index, level));
    }
    out
}

/// Units credited to the prover of payee position `pos` (0 below the task level and for the
/// chain step, whose `U_CHAIN` goes to the root position, D145). With the consensus task level
/// this is [`kd_core::payee::position_units`] (04 §4.5.7).
pub fn position_units(tree: &Tree, k_task: u8, pos: Pos) -> u64 {
    let Pos::Node { level, index } = pos else {
        return 0;
    };
    if k_task == tree.task_level(crate::consts::S_MAX) {
        let n = u64::from(tree.leaves());
        let p = kd_core::payee::Position::Node {
            level: u32::from(level),
            index: u64::from(index),
        };
        return kd_core::payee::position_units(n, p);
    }
    let own = if level == k_task {
        tree.units(level, index)
    } else if level > k_task && tree.exists(level, index) {
        u64::from(U_INNER)
    } else {
        return 0;
    };
    if pos == tree.root() {
        own + u64::from(U_CHAIN)
    } else {
        own
    }
}

/// The root position's `pd` in a positional list carried at the root or the chain step (its
/// last entry), which the chain step binds again (D145).
pub fn root_pd(payees: &Payees) -> Option<Pd> {
    payees.0.last().copied()
}

/// The list a prover of `pos` exports under `pd`, from its children's lists (`right = None`:
/// padded). For the chain step `left` is the root's list, which it carries unchanged, and `pd`
/// is not used: the chain proof binds the root's `pd` ([`root_pd`], D145). The children's lists
/// must fit.
pub fn compose(
    tree: &Tree,
    k_task: u8,
    pos: Pos,
    left: Option<&Payees>,
    right: Option<&Payees>,
    pd: Pd,
) -> Result<Payees, PayeeError> {
    let level = match pos {
        Pos::Chain => u8::MAX,
        Pos::Node { level, index } => {
            if !tree.exists(level, index) {
                return Err(PayeeError::NoPosition);
            }
            level
        }
    };
    if level < k_task {
        return Ok(Payees::none());
    }
    let want = payee_positions(tree, k_task, pos);
    if pos == Pos::Chain {
        let list = left.ok_or(PayeeError::Children)?;
        if list.len() != want.len() || list.is_empty() {
            return Err(PayeeError::Children);
        }
        return Ok(list.clone());
    }
    let mut map: BTreeMap<Pos, Pd> = BTreeMap::new();
    let children: Vec<(Pos, Option<&Payees>)> = match pos {
        Pos::Chain => Vec::new(),
        Pos::Node { level, index } => match tree.children(level, index) {
            Some((l, r)) => std::iter::once((l, left))
                .chain(r.map(|r| (r, right)))
                .collect(),
            None => Vec::new(),
        },
    };
    for (c, list) in children {
        let positions = payee_positions(tree, k_task, c);
        let empty = Payees::none();
        let list = list.unwrap_or(&empty);
        if list.len() != positions.len() {
            return Err(PayeeError::Children);
        }
        map.extend(positions.into_iter().zip(list.0.iter().copied()));
    }
    map.insert(pos, pd);
    let out: Vec<Pd> = want.iter().filter_map(|p| map.get(p).copied()).collect();
    if out.len() != want.len() {
        return Err(PayeeError::Children);
    }
    Ok(Payees(out))
}

/// Units per `pd` of a positional list carried at `pos` (checks the count).
pub fn credit_by_pd(
    tree: &Tree,
    k_task: u8,
    pos: Pos,
    payees: &Payees,
) -> Result<BTreeMap<Pd, u64>, PayeeError> {
    let positions = payee_positions(tree, k_task, pos);
    if positions.len() != payees.len() {
        return Err(PayeeError::Count {
            got: payees.len(),
            want: positions.len(),
        });
    }
    let mut out: BTreeMap<Pd, u64> = BTreeMap::new();
    for (p, pd) in positions.into_iter().zip(payees.0.iter()) {
        *out.entry(*pd).or_insert(0) += position_units(tree, k_task, p);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn pd(i: u8) -> Pd {
        let mut b = [0u8; 52];
        b[0] = i;
        Pd::new(b).unwrap()
    }

    #[test]
    fn non_canonical_pd_rejected() {
        assert!(Pd::new([0xFF; 52]).is_none());
    }

    #[test]
    fn positions_count_and_units_total() {
        for n in [1u32, 2, 23, 64, 65, 200, 15_500] {
            let t = Tree::new(n).unwrap();
            let k = t.task_level(64);
            let all = payee_positions(&t, k, Pos::Chain);
            assert!(all.len() <= 127, "n = {n}");
            assert_eq!(all.last(), Some(&t.root()), "n = {n}");
            assert_eq!(position_units(&t, k, Pos::Chain), 0);
            let total: u64 = all.iter().map(|p| position_units(&t, k, *p)).sum();
            assert_eq!(total, t.total_units(), "n = {n}");
        }
    }

    #[test]
    fn compose_follows_positions() {
        let t = Tree::new(10).unwrap(); // depth 5, k_task 1 (S = 10)
        let k = t.task_level(4); // S ≤ 4 → k = 3
        assert_eq!(k, 3);
        let below = compose(&t, k, Pos::node(2, 0), None, None, pd(1)).unwrap();
        assert!(below.is_empty());
        let a = compose(&t, k, Pos::node(3, 0), None, None, pd(1)).unwrap();
        let b = compose(&t, k, Pos::node(3, 1), None, None, pd(2)).unwrap();
        assert_eq!(a.pds(), &[pd(1)]);
        let up = compose(&t, k, Pos::node(4, 0), Some(&a), Some(&b), pd(3)).unwrap();
        assert_eq!(up.pds(), &[pd(1), pd(2), pd(3)]);
        let c = compose(&t, k, Pos::node(3, 2), None, None, pd(1)).unwrap();
        let pad = compose(&t, k, Pos::node(4, 1), Some(&c), None, pd(1)).unwrap();
        let root = compose(&t, k, t.root(), Some(&up), Some(&pad), pd(2)).unwrap();
        // The chain step carries the root's list unchanged: its own pd is not bound and its
        // units go to the root (D145).
        let chain = compose(&t, k, Pos::Chain, Some(&root), None, pd(9)).unwrap();
        assert_eq!(chain, root);
        assert_eq!(root_pd(&chain), Some(pd(2)));
        assert_eq!(chain.len(), payee_positions(&t, k, Pos::Chain).len());
        let credit = credit_by_pd(&t, k, Pos::Chain, &chain).unwrap();
        assert_eq!(credit.values().sum::<u64>(), t.total_units());
        assert!(!credit.contains_key(&pd(9)));
        assert_eq!(
            position_units(&t, k, t.root()),
            u64::from(U_INNER) + u64::from(U_CHAIN)
        );
        assert!(compose(&t, k, Pos::Chain, Some(&up), None, pd(9)).is_err());
        assert!(compose(&t, k, Pos::Chain, None, None, pd(9)).is_err());
        // Wrong children.
        assert!(compose(&t, k, Pos::node(4, 0), Some(&up), Some(&b), pd(3)).is_err());
        assert!(credit_by_pd(&t, k, Pos::Chain, &up).is_err());
    }

    #[test]
    fn codec_round_trip_and_rejections() {
        let l = Payees::from_vec(vec![pd(1), pd(1), pd(2)]).unwrap();
        let enc = l.encode();
        let mut r = Reader::new(&enc);
        assert_eq!(Payees::read(&mut r).unwrap(), l);
        r.finish().unwrap();
        assert_eq!(
            Payees::read(&mut Reader::new(&[0])).unwrap(),
            Payees::none()
        );
        assert!(Payees::read(&mut Reader::new(&[0x81, 0x01])).is_err());
        assert_eq!(
            Payees::read(&mut Reader::new(&[100, 1, 2])),
            Err(wire::DecodeError::Eof)
        );
        let mut w = Writer::new();
        w.varint(1);
        w.bytes(&[0xFF; 32]);
        assert!(Payees::read(&mut Reader::new(&w.into_bytes())).is_err());
        assert!(Payees::from_vec(vec![pd(1); 129]).is_none());
    }
}
