//! Shared circuit helpers.
//!
//! Implementation rules of the epoch circuit (`docs/design/state-proofs.md` §13.8):
//!
//! * a statement export is a public input or a computed value, never a raw private input;
//! * every private input enters at least one ALU operation (use [`touch`] for inputs that only
//!   feed permutation rows), otherwise the prover has no creator for its witness column.
//!
//! Constants are compared with [`constrain_equal`] (not `connect`), which never aliases a table
//! output to a constant.

use p3_circuit::{CircuitBuilder, CircuitBuilderError, ExprId};
use p3_field::PrimeCharacteristicRing;

use crate::config::{Challenge, F};

/// Circuit-builder result.
pub type Res<T> = Result<T, CircuitBuilderError>;
/// A circuit builder over the challenge field (every wire carries a base-field value).
pub type Cb = CircuitBuilder<Challenge>;

/// `target == value` without aliasing a table output to a constant.
pub fn constrain_equal(cb: &mut Cb, target: ExprId, value: ExprId) {
    let difference = cb.sub(target, value);
    let negative = cb.sub(ExprId::ZERO, target);
    let zero = cb.add(target, negative);
    cb.connect(difference, zero);
}

/// Element-wise [`constrain_equal`] (`a` and `b` of equal length).
pub fn constrain_slice(cb: &mut Cb, a: &[ExprId], b: &[ExprId]) {
    // Checked in every build: `zip` would silently constrain only the shorter prefix.
    assert_eq!(a.len(), b.len(), "constrain_slice: lengths differ");
    for (&x, &y) in a.iter().zip(b) {
        constrain_equal(cb, x, y);
    }
}

/// `flag · (a − b) = 0` element-wise: `a = b` whenever the boolean `flag` is set.
pub fn constrain_slice_if(cb: &mut Cb, flag: ExprId, a: &[ExprId], b: &[ExprId]) {
    assert_eq!(a.len(), b.len(), "constrain_slice_if: lengths differ");
    let zero = cb.define_const(Challenge::ZERO);
    for (&x, &y) in a.iter().zip(b) {
        let d = cb.sub(x, y);
        let p = cb.mul(flag, d);
        constrain_equal(cb, p, zero);
    }
}

/// `flag · x = 0`.
pub fn constrain_zero_if(cb: &mut Cb, flag: ExprId, x: ExprId) {
    let zero = cb.define_const(Challenge::ZERO);
    let p = cb.mul(flag, x);
    constrain_equal(cb, p, zero);
}

/// `x = 0`.
pub fn constrain_zero(cb: &mut Cb, x: ExprId) {
    let zero = cb.define_const(Challenge::ZERO);
    constrain_equal(cb, x, zero);
}

/// `n` private inputs.
pub fn privates(cb: &mut Cb, n: usize) -> Vec<ExprId> {
    (0..n).map(|_| cb.alloc_private_input("epoch")).collect()
}

/// `n` public inputs (witness values that are exported in the statement).
pub fn publics(cb: &mut Cb, n: usize) -> Vec<ExprId> {
    (0..n).map(|_| cb.alloc_public_input("epoch")).collect()
}

/// `n` boolean private inputs.
pub fn bools(cb: &mut Cb, n: usize) -> Vec<ExprId> {
    (0..n)
        .map(|_| {
            let b = cb.alloc_private_input("epoch bit");
            cb.assert_bool(b);
            b
        })
        .collect()
}

/// Constants.
pub fn consts(cb: &mut Cb, v: &[F]) -> Vec<ExprId> {
    v.iter()
        .map(|&x| cb.define_const(Challenge::from(x)))
        .collect()
}

/// A constant.
pub fn constant(cb: &mut Cb, x: u64) -> ExprId {
    cb.define_const(Challenge::from(F::from_u64(x)))
}

/// Makes every target an ALU operand (for private inputs that otherwise only feed permutation
/// rows): one `mul_add` per element into an unused accumulator.
pub fn touch(cb: &mut Cb, xs: &[ExprId]) {
    let k = cb.define_const(Challenge::from_u32(3));
    let mut acc = cb.define_const(Challenge::ZERO);
    for &x in xs {
        acc = cb.mul_add(x, k, acc);
    }
}

/// Element-wise `flag ? t : s` (the flag must be boolean).
pub fn select_slice(cb: &mut Cb, flag: ExprId, t: &[ExprId], s: &[ExprId]) -> Vec<ExprId> {
    assert_eq!(t.len(), s.len(), "select_slice: lengths differ");
    t.iter()
        .zip(s)
        .map(|(&t, &s)| cb.select(flag, t, s))
        .collect()
}

/// In-circuit `S12(ds, x) = H(ds, x)` with a 13-element (proof-digest) output (spec 01 §1.2,
/// D368): the rate-11 sponge of [`super::hash::h13_circuit`].
pub fn s12_circuit(cb: &mut Cb, ds: u32, x: &[ExprId]) -> Res<Vec<ExprId>> {
    super::hash::h13_circuit(cb, ds, x)
}

/// In-circuit `H(ds, x)` with output width `w ∈ {9, 13}`.
pub fn h_circuit(cb: &mut Cb, ds: u32, x: &[ExprId], w: usize) -> Res<Vec<ExprId>> {
    super::hash::h_circuit(cb, ds, x, w)
}

/// In-circuit MD2 tree node `node(a, b)` of two wide digests (13 + 13 elements, D371).
pub fn h2_circuit(cb: &mut Cb, a: &[ExprId], b: &[ExprId]) -> Res<Vec<ExprId>> {
    super::hash::node_circuit(cb, a, b)
}
