//! Merkle trees of the state (05 §5.3) and of the header records (04 §4.5.1) in-circuit:
//!
//! * the note tree (depth 32, `H2` nodes, empty leaf `0^10`): append at `note_count`;
//! * the nullifier tree (depth 40, `H2` nodes, leaves `H2(v ‖ [DS_NFLEAF, 0], u ‖ [0, 0])`):
//!   insertion with the low-leaf non-membership proof;
//! * the coinbase-queue tree (depth 6, nodes `S12(DS_CBQNODE, l ‖ r)`, empty slot `0^12`);
//! * the header-record tree `P_E` (depth 10, leaves `S12(DS_PREC, rec)`, nodes
//!   `S12(DS_PRECNODE, l ‖ r)`).
//!
//! Siblings are bottom-up; index bits little-endian (bit `l` set: the node at level `l` is a
//! right child). Every check is conditional on an activity flag (`flag · (x − y) = 0`); the
//! gadgets compute unconditionally.

use kd_crypto::poseidon::{DS_CBQNODE, DS_NFLEAF, DS_PREC, DS_PRECNODE};
use p3_circuit::{CircuitBuilderError, ExprId};
use p3_field::PrimeCharacteristicRing;

use super::arith::{add_flag, bit_sum, lt_bits, not};
use super::basic::{
    Cb, Res, constrain_equal, constrain_slice_if, constrain_zero_if, h2_circuit, s12_circuit,
    select_slice,
};
use crate::config::Challenge;
use crate::statement::{DIG8, WIDE};

/// Depth of the note tree.
pub const NOTE_DEPTH: usize = kd_core::tree::DEPTH;
/// Depth of the nullifier tree.
pub const NF_DEPTH: usize = kd_consensus::imt::NF_TREE_DEPTH;
/// Depth of the coinbase-queue tree.
pub const CBQ_DEPTH: usize = 6;
/// Depth of the header-record tree `P_E`.
pub const PE_DEPTH: usize = 10;
/// Elements of a header record.
pub const REC_LEN: usize = 72;
const _: () = assert!(1 << CBQ_DEPTH == kd_consensus::cbq::CBQ_SLOTS);
const _: () = assert!(1 << PE_DEPTH == kd_consensus::params::REC_SLOTS);

/// Root of a Merkle path.
pub fn path_root<C>(
    cb: &mut Cb,
    leaf: &[ExprId],
    sib: &[Vec<ExprId>],
    bits: &[ExprId],
    mut compress: C,
) -> Res<Vec<ExprId>>
where
    C: FnMut(&mut Cb, &[ExprId], &[ExprId]) -> Res<Vec<ExprId>>,
{
    if sib.len() != bits.len() {
        return Err(CircuitBuilderError::InvalidDimension {
            expected: sib.len(),
            actual: bits.len(),
        });
    }
    let mut cur = leaf.to_vec();
    for (s, &bit) in sib.iter().zip(bits) {
        if s.len() != cur.len() {
            return Err(CircuitBuilderError::InvalidDimension {
                expected: cur.len(),
                actual: s.len(),
            });
        }
        let l: Vec<ExprId> = cur
            .iter()
            .zip(s)
            .map(|(&x, &y)| cb.select(bit, y, x))
            .collect();
        // r = x + y − l (one subtraction instead of a second select).
        let r: Vec<ExprId> = cur
            .iter()
            .zip(s)
            .zip(&l)
            .map(|((&x, &y), &lv)| {
                let t = cb.add(x, y);
                cb.sub(t, lv)
            })
            .collect();
        cur = compress(cb, &l, &r)?;
    }
    Ok(cur)
}

/// `H2` node.
pub fn h2_node(cb: &mut Cb, l: &[ExprId], r: &[ExprId]) -> Res<Vec<ExprId>> {
    h2_circuit(cb, l, r)
}

/// `S12(ds, l ‖ r)` node.
fn s12_node(cb: &mut Cb, ds: u32, l: &[ExprId], r: &[ExprId]) -> Res<Vec<ExprId>> {
    let x: Vec<ExprId> = l.iter().chain(r).copied().collect();
    s12_circuit(cb, ds, &x)
}

/// The note-tree root of `leaf` at the index `bits`.
pub fn note_root(
    cb: &mut Cb,
    leaf: &[ExprId],
    sib: &[Vec<ExprId>],
    bits: &[ExprId],
) -> Res<Vec<ExprId>> {
    path_root(cb, leaf, sib, bits, h2_node)
}

/// Nullifier-tree leaf `H2(v ‖ [DS_NFLEAF, 0], u ‖ [0, 0])`.
pub fn nf_leaf(cb: &mut Cb, v: &[ExprId], u: &[ExprId]) -> Res<Vec<ExprId>> {
    let ds = cb.define_const(Challenge::from_u32(DS_NFLEAF));
    let zero = cb.define_const(Challenge::ZERO);
    let mut a = v.to_vec();
    a.extend([ds, zero]);
    let mut b = u.to_vec();
    b.extend([zero, zero]);
    h2_circuit(cb, &a, &b)
}

/// Append of `cm` to the note tree at slot `note_count` under `flag`: the slot is empty in
/// `root`, the new root uses the same siblings, `note_count < 2^32` before. `count` is the
/// 33-bit `note_count`; returns the new root and count (unchanged if `flag = 0`).
pub fn note_append(
    cb: &mut Cb,
    flag: ExprId,
    root: &[ExprId],
    count: &[ExprId],
    cm: &[ExprId],
    sib: &[Vec<ExprId>],
) -> Res<(Vec<ExprId>, Vec<ExprId>)> {
    if count.len() != NOTE_DEPTH + 1 || root.len() != WIDE || cm.len() != WIDE {
        return Err(CircuitBuilderError::InvalidDimension {
            expected: NOTE_DEPTH + 1,
            actual: count.len(),
        });
    }
    constrain_zero_if(cb, flag, count[NOTE_DEPTH]);
    let idx = &count[..NOTE_DEPTH];
    let zero = cb.define_const(Challenge::ZERO);
    let empty = vec![zero; WIDE];
    let r0 = note_root(cb, &empty, sib, idx)?;
    constrain_slice_if(cb, flag, &r0, root);
    let r1 = note_root(cb, cm, sib, idx)?;
    let new_root = select_slice(cb, flag, &r1, root);
    let (new_count, carry) = add_flag(cb, count, flag);
    constrain_equal(cb, carry, zero);
    Ok((new_root, new_count))
}

/// The private witness of one nullifier insertion (wires).
#[derive(Clone, Debug)]
pub struct NfInsertTargets {
    /// Low leaf value `lv` (8).
    pub low_value: Vec<ExprId>,
    /// Low leaf next `lu` (8).
    pub low_next: Vec<ExprId>,
    /// Low leaf index bits (40, boolean).
    pub low_bits: Vec<ExprId>,
    /// Siblings of the low leaf before the update.
    pub low_sib: Vec<Vec<ExprId>>,
    /// Siblings of slot `nf_count` after the low-leaf update.
    pub new_sib: Vec<Vec<ExprId>>,
}

/// The leaf hash `leaf(key, next)` of an indexed Merkle tree.
pub type LeafHash<'a> = dyn FnMut(&mut Cb, &[ExprId], &[ExprId]) -> Res<Vec<ExprId>> + 'a;

/// Insertion of the nullifier `v` under `flag` (05 §5.3): [`imt_insert`] on the nullifier
/// tree (depth 40, leaf [`nf_leaf`]). `count` is the 41-bit `nf_count`; returns the new root
/// and count.
pub fn nf_insert(
    cb: &mut Cb,
    flag: ExprId,
    root: &[ExprId],
    count: &[ExprId],
    v: &[ExprId],
    w: &NfInsertTargets,
) -> Res<(Vec<ExprId>, Vec<ExprId>)> {
    if v.len() != DIG8 {
        return Err(CircuitBuilderError::InvalidDimension {
            expected: DIG8,
            actual: v.len(),
        });
    }
    imt_insert(
        cb,
        NF_DEPTH,
        &mut nf_leaf,
        &[31; DIG8],
        flag,
        root,
        count,
        v,
        w,
    )
}

/// Insertion of the key `v` under `flag` into an indexed Merkle tree of `depth` levels with
/// `H2` nodes and leaf hash `leaf(key, next)` (generic over the tree; used for the nullifier
/// tree of 05 §5.3): the low leaf `(lv, lu)` is in the tree, `lv < v` and (`lu = 0`
/// or `v < lu`) with element `len − 1` most significant, it becomes `(lv, v)` with the same
/// siblings, slot `count` is empty in that intermediate tree and receives `(v, lu)`;
/// `count < 2^depth` before. Element `i` of `v`, `lv`, `lu` is decomposed into `widths[i]`
/// bits (31: canonical field elements; fewer: a range check). `count` has `depth + 1` bits;
/// returns the new root and count (unchanged if `flag = 0`).
#[allow(clippy::too_many_arguments)]
pub fn imt_insert(
    cb: &mut Cb,
    depth: usize,
    leaf: &mut LeafHash<'_>,
    widths: &[usize],
    flag: ExprId,
    root: &[ExprId],
    count: &[ExprId],
    v: &[ExprId],
    w: &NfInsertTargets,
) -> Res<(Vec<ExprId>, Vec<ExprId>)> {
    if count.len() != depth + 1
        || widths.len() != v.len()
        || widths.iter().any(|&b| b == 0 || b > 31)
        || w.low_value.len() != v.len()
        || w.low_next.len() != v.len()
        || w.low_bits.len() != depth
        || w.low_sib.len() != depth
        || w.new_sib.len() != depth
    {
        return Err(CircuitBuilderError::InvalidDimension {
            expected: depth + 1,
            actual: count.len(),
        });
    }
    constrain_zero_if(cb, flag, count[depth]);
    let idx = &count[..depth];
    // (1) the low leaf is in the tree.
    let l0 = leaf(cb, &w.low_value, &w.low_next)?;
    let r0 = path_root(cb, &l0, &w.low_sib, &w.low_bits, h2_node)?;
    constrain_slice_if(cb, flag, &r0, root);
    // (2) lv < v and (lu = +∞ or v < lu).
    let bv = element_bits_w(cb, v, widths)?;
    let bl = element_bits_w(cb, &w.low_value, widths)?;
    let bu = element_bits_w(cb, &w.low_next, widths)?;
    let lt_lv = lt_bits(cb, &bl, &bv);
    let n1 = not(cb, lt_lv);
    constrain_zero_if(cb, flag, n1);
    let lt_vu = lt_bits(cb, &bv, &bu);
    let s = bit_sum(cb, &bu);
    let n2 = not(cb, lt_vu);
    let bad = cb.mul(s, n2);
    constrain_zero_if(cb, flag, bad);
    // (3) the low leaf becomes (lv, v), same siblings.
    let l1 = leaf(cb, &w.low_value, v)?;
    let r1 = path_root(cb, &l1, &w.low_sib, &w.low_bits, h2_node)?;
    // (4) slot `count` is empty in the intermediate tree.
    let zero = cb.define_const(Challenge::ZERO);
    let empty = vec![zero; WIDE];
    let r2 = path_root(cb, &empty, &w.new_sib, idx, h2_node)?;
    constrain_slice_if(cb, flag, &r2, &r1);
    // (5) (v, lu) is written at `count` with the same siblings.
    let l2 = leaf(cb, v, &w.low_next)?;
    let r3 = path_root(cb, &l2, &w.new_sib, idx, h2_node)?;
    let new_root = select_slice(cb, flag, &r3, root);
    let (new_count, carry) = add_flag(cb, count, flag);
    constrain_equal(cb, carry, zero);
    Ok((new_root, new_count))
}

/// Decompositions of the elements of `d` into `widths[i]` bits each.
fn element_bits_w(cb: &mut Cb, d: &[ExprId], widths: &[usize]) -> Res<Vec<Vec<ExprId>>> {
    d.iter()
        .zip(widths)
        .map(|(&x, &n)| super::arith::bits(cb, x, n))
        .collect()
}

/// The coinbase-queue root with `leaf` at the slot `bits` (6 bits).
pub fn cbq_root(
    cb: &mut Cb,
    leaf: &[ExprId],
    sib: &[Vec<ExprId>],
    bits: &[ExprId],
) -> Res<Vec<ExprId>> {
    path_root(cb, leaf, sib, bits, |cb, l, r| {
        s12_node(cb, DS_CBQNODE, l, r)
    })
}

/// The header-record root `P_E` of the 72-element record `rec` at the slot `bits` (10 bits).
pub fn record_root(
    cb: &mut Cb,
    rec: &[ExprId],
    sib: &[Vec<ExprId>],
    bits: &[ExprId],
) -> Res<Vec<ExprId>> {
    if rec.len() != REC_LEN {
        return Err(CircuitBuilderError::InvalidDimension {
            expected: REC_LEN,
            actual: rec.len(),
        });
    }
    let leaf = s12_circuit(cb, DS_PREC, rec)?;
    path_root(cb, &leaf, sib, bits, |cb, l, r| {
        s12_node(cb, DS_PRECNODE, l, r)
    })
}
