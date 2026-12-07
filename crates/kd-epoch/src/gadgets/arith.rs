//! Integer arithmetic on circuit wires: bits, ranges, 16-bit limbs, comparisons, one-hot
//! vectors, LEB128 lengths.
//!
//! Every value lives in a 31-bit prime field, so integers are kept below `2^30` per wire:
//! numbers of more bits are 16-bit limbs, carries and range checks come from canonical
//! [`bits`] decompositions of small sums (the builder's only hint), products of two limbs are
//! never formed (multiply in bytes).

use p3_circuit::ExprId;
use p3_field::PrimeCharacteristicRing;

use super::basic::{Cb, Res, constant, constrain_equal};
use crate::config::{Challenge, F};

/// `1 − x`.
pub fn not(cb: &mut Cb, x: ExprId) -> ExprId {
    let one = cb.define_const(Challenge::ONE);
    cb.sub(one, x)
}

/// `a ∨ b` of booleans (`a + b − a·b`).
pub fn or(cb: &mut Cb, a: ExprId, b: ExprId) -> ExprId {
    let nb = not(cb, b);
    cb.mul_add(a, nb, b)
}

/// The constant `−x`.
pub fn neg_const(cb: &mut Cb, x: u64) -> ExprId {
    cb.define_const(-Challenge::from(F::from_u64(x)))
}

/// The canonical little-endian `n`-bit decomposition of `x` (fails at run time unless
/// `x < 2^n`; `n = 31` pins the canonical representative).
pub fn bits(cb: &mut Cb, x: ExprId, n: usize) -> Res<Vec<ExprId>> {
    cb.decompose_to_bits::<F>(x, n)
}

/// `x < 2^n` (`n ≤ 30`).
pub fn range(cb: &mut Cb, x: ExprId, n: usize) -> Res<()> {
    bits(cb, x, n).map(|_| ())
}

/// `x ≤ c` for a value known to be `< 2^n` with `c < 2^n` (`n ≤ 29`): `x < 2^n` and
/// `c − x < 2^n`.
pub fn le_const(cb: &mut Cb, x: ExprId, c: u64, n: usize) -> Res<()> {
    range(cb, x, n)?;
    let k = constant(cb, c);
    let d = cb.sub(k, x);
    range(cb, d, n)
}

/// `Σ bits_i · 2^i` of boolean wires (at most 30 bits; no booleanity checks).
pub fn recompose(cb: &mut Cb, bits: &[ExprId]) -> ExprId {
    let Some((&first, rest)) = bits.split_first() else {
        return cb.define_const(Challenge::ZERO);
    };
    let mut acc = first;
    for (i, &b) in rest.iter().enumerate() {
        let w = constant(cb, 1u64 << (i + 1));
        acc = cb.mul_add(b, w, acc);
    }
    acc
}

/// 16-bit limbs of a little-endian bit vector (the last limb may be shorter).
pub fn limbs_of_bits(cb: &mut Cb, bits: &[ExprId]) -> Vec<ExprId> {
    bits.chunks(16).map(|c| recompose(cb, c)).collect()
}

/// Bits of 16-bit limbs (each limb decomposed into 16 bits).
pub fn bits_of_limbs(cb: &mut Cb, limbs: &[ExprId]) -> Res<Vec<ExprId>> {
    let mut out = Vec::with_capacity(16 * limbs.len());
    for &l in limbs {
        out.extend(bits(cb, l, 16)?);
    }
    Ok(out)
}

/// `bits + flag` for a boolean `flag` (same width); returns the sum and the carry out.
pub fn add_flag(cb: &mut Cb, bits: &[ExprId], flag: ExprId) -> (Vec<ExprId>, ExprId) {
    let m2 = neg_const(cb, 2);
    let mut carry = flag;
    let mut out = Vec::with_capacity(bits.len());
    for &b in bits {
        let bc = cb.mul(b, carry);
        let s = cb.add(b, carry);
        out.push(cb.mul_add(bc, m2, s));
        carry = bc;
    }
    (out, carry)
}

/// `flag · x` element-wise.
pub fn scale(cb: &mut Cb, flag: ExprId, xs: &[ExprId]) -> Vec<ExprId> {
    xs.iter().map(|&x| cb.mul(flag, x)).collect()
}

/// `(1 − flag) · x` element-wise (reset to zero under `flag`).
pub fn reset(cb: &mut Cb, flag: ExprId, xs: &[ExprId]) -> Vec<ExprId> {
    xs.iter()
        .map(|&x| {
            let fx = cb.mul(flag, x);
            cb.sub(x, fx)
        })
        .collect()
}

/// `a + b` over 16-bit limbs (`b` no longer than `a`, missing limbs zero; every limb of `b`
/// below `2^16`): the sum limbs (as many as `a`) and the carry out of the top limb.
pub fn limb_add(cb: &mut Cb, a: &[ExprId], b: &[ExprId]) -> Res<(Vec<ExprId>, ExprId)> {
    let m = neg_const(cb, 1 << 16);
    assert!(
        b.len() <= a.len(),
        "limb_add: addend has more limbs than the accumulator"
    );
    let mut carry: Option<ExprId> = None;
    let mut out = Vec::with_capacity(a.len());
    for (i, &x) in a.iter().enumerate() {
        let mut s = x;
        if let Some(&y) = b.get(i) {
            s = cb.add(s, y);
        }
        if let Some(c) = carry {
            s = cb.add(s, c);
        }
        let bs = bits(cb, s, 17)?;
        out.push(cb.mul_add(bs[16], m, s));
        carry = Some(bs[16]);
    }
    let zero = cb.define_const(Challenge::ZERO);
    Ok((out, carry.unwrap_or(zero)))
}

/// `a − b mod 2^(16·len)` over 16-bit limbs (equal lengths): the difference limbs and the
/// final no-borrow bit (`1` iff `a ≥ b`).
pub fn limb_sub(cb: &mut Cb, a: &[ExprId], b: &[ExprId]) -> Res<(Vec<ExprId>, ExprId)> {
    let m = neg_const(cb, 1 << 16);
    let k0 = constant(cb, 1 << 16);
    let k1 = constant(cb, (1 << 16) - 1);
    let mut nb: Option<ExprId> = None;
    assert_eq!(a.len(), b.len(), "limb_sub: operand limb counts differ");
    let mut out = Vec::with_capacity(a.len());
    for (&x, &y) in a.iter().zip(b) {
        let d = cb.sub(x, y);
        // x − y − borrow + 2^16 with borrow = 1 − nb.
        let s = match nb {
            None => cb.add(d, k0),
            Some(n) => {
                let t = cb.add(d, k1);
                cb.add(t, n)
            }
        };
        let bs = bits(cb, s, 17)?;
        out.push(cb.mul_add(bs[16], m, s));
        nb = Some(bs[16]);
    }
    let one = cb.define_const(Challenge::ONE);
    Ok((out, nb.unwrap_or(one)))
}

/// Limbs of a constant (`n` 16-bit limbs).
pub fn const_limbs(cb: &mut Cb, x: u128, n: usize) -> Vec<ExprId> {
    (0..n)
        .map(|i| {
            let l = u64::try_from((x >> (16 * i)) & 0xffff).unwrap_or(0);
            constant(cb, l)
        })
        .collect()
}

/// Suffix ORs of a bit vector: element `i − from` is `bits[i] ∨ … ∨ bits[n − 1]` for
/// `from ≤ i < n`.
pub fn suffix_or(cb: &mut Cb, bits: &[ExprId], from: usize) -> Vec<ExprId> {
    let n = bits.len();
    let mut out = vec![ExprId::ZERO; n.saturating_sub(from)];
    let mut acc: Option<ExprId> = None;
    for i in (from..n).rev() {
        let s = match acc {
            None => bits[i],
            Some(a) => or(cb, bits[i], a),
        };
        out[i - from] = s;
        acc = Some(s);
    }
    out
}

/// `varint_len` (LEB128) of the integer with these bits, from its suffix ORs from bit 7 on
/// ([`suffix_or`] with `from = 7`): `1 + Σ_{j ≥ 1, 7j < n} [x ≥ 2^{7j}]`.
pub fn varint_len(cb: &mut Cb, n_bits: usize, suffix7: &[ExprId]) -> ExprId {
    let mut acc = cb.define_const(Challenge::ONE);
    let mut j = 7;
    while j < n_bits {
        if let Some(&s) = suffix7.get(j - 7) {
            acc = cb.add(acc, s);
        }
        j += 7;
    }
    acc
}

/// Canonical 31-bit decompositions of the elements of `d`.
pub fn element_bits(cb: &mut Cb, d: &[ExprId]) -> Res<Vec<Vec<ExprId>>> {
    d.iter().map(|&x| bits(cb, x, 31)).collect()
}

/// `a < b` for multi-element values compared as integers with the **last** element most
/// significant (inputs: [`element_bits`]); a boolean wire.
pub fn lt_bits(cb: &mut Cb, a: &[Vec<ExprId>], b: &[Vec<ExprId>]) -> ExprId {
    let one = cb.define_const(Challenge::ONE);
    let m2 = cb.define_const(-Challenge::TWO);
    let mut lt = cb.define_const(Challenge::ZERO);
    let mut eq = one;
    assert_eq!(a.len(), b.len(), "lt_bits: element counts differ");
    for (ea, eb) in a.iter().rev().zip(b.iter().rev()) {
        assert_eq!(ea.len(), eb.len(), "lt_bits: element bit widths differ");
        for (&x, &y) in ea.iter().rev().zip(eb.iter().rev()) {
            // lt += eq · (1 − x) · y ; eq ·= 1 − (x ⊕ y)
            let nx = cb.sub(one, x);
            let t = cb.mul(nx, y);
            lt = cb.mul_add(eq, t, lt);
            let xy = cb.mul(x, y);
            let s = cb.add(x, y);
            let d = cb.mul_add(xy, m2, s);
            let ne = cb.sub(one, d);
            eq = cb.mul(eq, ne);
        }
    }
    lt
}

/// Sum of all bits (zero iff every bit is zero: the sum is an integer below `p`).
pub fn bit_sum(cb: &mut Cb, bits: &[Vec<ExprId>]) -> ExprId {
    let mut acc = cb.define_const(Challenge::ZERO);
    for &b in bits.iter().flatten() {
        acc = cb.add(acc, b);
    }
    acc
}

/// `Σ_j j · oh_j`.
pub fn onehot_value(cb: &mut Cb, oh: &[ExprId]) -> ExprId {
    let mut acc = cb.define_const(Challenge::ZERO);
    for (j, &b) in oh.iter().enumerate().skip(1) {
        let k = constant(cb, j as u64);
        acc = cb.mul_add(b, k, acc);
    }
    acc
}

/// One-hot booleans with `Σ oh = 1` and `Σ j · oh_j = x`.
pub fn onehot_bind(cb: &mut Cb, oh: &[ExprId], x: ExprId) -> Res<()> {
    cb.assert_exactly_one(oh)?;
    let v = onehot_value(cb, oh);
    constrain_equal(cb, v, x);
    Ok(())
}

/// `Σ_j a_j · b_{j + shift}` (missing entries zero).
pub fn dot_shift(cb: &mut Cb, a: &[ExprId], b: &[ExprId], shift: usize) -> ExprId {
    let mut acc = cb.define_const(Challenge::ZERO);
    for (j, &x) in a.iter().enumerate() {
        if let Some(&y) = b.get(j + shift) {
            acc = cb.mul_add(x, y, acc);
        }
    }
    acc
}

/// A one-hot vector moved up by one position under the boolean `adv`
/// (`oh'_j = oh_j + adv · (oh_{j−1} − oh_j)`); the caller ensures `adv · oh_last = 0`.
pub fn onehot_shift(cb: &mut Cb, oh: &[ExprId], adv: ExprId) -> Vec<ExprId> {
    let zero = cb.define_const(Challenge::ZERO);
    (0..oh.len())
        .map(|j| {
            let prev = if j == 0 { zero } else { oh[j - 1] };
            let d = cb.sub(prev, oh[j]);
            cb.mul_add(adv, d, oh[j])
        })
        .collect()
}

/// `Σ_j sel_j · vals_j` element-wise (`vals` rows of equal length; missing rows zero).
pub fn select_rows(cb: &mut Cb, sel: &[ExprId], vals: &[Vec<ExprId>], width: usize) -> Vec<ExprId> {
    (0..width)
        .map(|k| {
            let mut acc = cb.define_const(Challenge::ZERO);
            for (s, row) in sel.iter().zip(vals) {
                if let Some(&v) = row.get(k) {
                    acc = cb.mul_add(*s, v, acc);
                }
            }
            acc
        })
        .collect()
}
