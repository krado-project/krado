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

use p3_circuit::ops::Poseidon1PermCall;
use p3_circuit::{CircuitBuilder, CircuitBuilderError, ExprId};
use p3_field::PrimeCharacteristicRing;

use crate::config::{Challenge, F, WIDTH};
use crate::geometry::PERM_CONFIG;
use crate::statement::WIDE;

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
    debug_assert_eq!(a.len(), b.len());
    for (&x, &y) in a.iter().zip(b) {
        constrain_equal(cb, x, y);
    }
}

/// `flag · (a − b) = 0` element-wise: `a = b` whenever the boolean `flag` is set.
pub fn constrain_slice_if(cb: &mut Cb, flag: ExprId, a: &[ExprId], b: &[ExprId]) {
    debug_assert_eq!(a.len(), b.len());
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
    debug_assert_eq!(t.len(), s.len());
    t.iter()
        .zip(s)
        .map(|(&t, &s)| cb.select(flag, t, s))
        .collect()
}

/// In-circuit `Sponge12(x)` (one width-24 table row per permutation); 12 outputs. As the
/// upstream `CircuitBuilder::add_hash_slice` (which takes a Poseidon2 configuration) on the
/// Poseidon1 table: one sponge chain per call, chunks of 12 overwrite the rate (a shorter last
/// chunk only its first lanes; the other lanes chain from the previous row), only the last row
/// exposes its rate outputs.
pub fn sponge12_circuit(cb: &mut Cb, x: &[ExprId]) -> Res<Vec<ExprId>> {
    let rate = PERM_CONFIG.rate_ext();
    let width = PERM_CONFIG.width_ext();
    if x.is_empty() {
        return Err(CircuitBuilderError::InvalidDimension {
            expected: 1,
            actual: 0,
        });
    }
    let chunks = x.chunks(rate).count();
    let mut outputs = Vec::new();
    for (i, chunk) in x.chunks(rate).enumerate() {
        let last = i + 1 == chunks;
        let mut inputs: Vec<Option<ExprId>> = chunk.iter().map(|&e| Some(e)).collect();
        inputs.resize(width, None);
        let (_, out) = cb.add_poseidon1_perm(&Poseidon1PermCall {
            config: PERM_CONFIG,
            new_start: i == 0,
            merkle_path: false,
            mmcs_bit: None,
            mmcs_bit2: None,
            inputs,
            out_ctl: vec![last; rate],
            return_all_outputs: false,
            absorb_len: 0,
        })?;
        outputs = out;
    }
    outputs
        .into_iter()
        .take(rate)
        .map(|o| o.ok_or(CircuitBuilderError::MissingOutput))
        .collect()
}

/// In-circuit `S12(ds, x) = Sponge12([ds, len(x)] ‖ x)`; 12 outputs.
pub fn s12_circuit(cb: &mut Cb, ds: u32, x: &[ExprId]) -> Res<Vec<ExprId>> {
    let mut v = Vec::with_capacity(x.len() + 2);
    v.push(cb.define_const(Challenge::from_u32(ds)));
    v.push(cb.define_const(Challenge::from_usize(x.len())));
    v.extend_from_slice(x);
    sponge12_circuit(cb, &v)
}

/// In-circuit `H(ds, x)` with output width `w ≤ 12` (the first `w` outputs of `S12`).
pub fn h_circuit(cb: &mut Cb, ds: u32, x: &[ExprId], w: usize) -> Res<Vec<ExprId>> {
    let mut out = s12_circuit(cb, ds, x)?;
    out.truncate(w);
    Ok(out)
}

/// In-circuit `H2(a, b)` of two wide digests (exactly 10 + 10 elements: the table takes all
/// eight capacity lanes 12..20 of a capacity-fed row or none, vendored patches 0007/0008, so a
/// shorter `b` is refused here instead of at preparation): one Poseidon1 sponge chain-start row
/// with capacity inputs and the feed-forward of `a` (10 ALU additions; the feed-forward of `b`
/// does not reach the first 10 outputs).
pub fn h2_circuit(cb: &mut Cb, a: &[ExprId], b: &[ExprId]) -> Res<Vec<ExprId>> {
    for x in [a, b] {
        if x.len() != WIDE {
            return Err(CircuitBuilderError::InvalidDimension {
                expected: WIDE,
                actual: x.len(),
            });
        }
    }
    let mut inputs: Vec<Option<ExprId>> = a.iter().chain(b).map(|&x| Some(x)).collect();
    inputs.resize(WIDTH, None);
    let (_, out) = cb.add_poseidon1_perm(&Poseidon1PermCall {
        config: PERM_CONFIG,
        new_start: true,
        merkle_path: false,
        mmcs_bit: None,
        mmcs_bit2: None,
        inputs,
        out_ctl: (0..12).map(|i| i < WIDE).collect(),
        return_all_outputs: false,
        absorb_len: 0,
    })?;
    let mut res = Vec::with_capacity(WIDE);
    for (o, &x) in out.iter().take(WIDE).zip(a) {
        let o = o.ok_or(CircuitBuilderError::MissingOutput)?;
        res.push(cb.add(o, x));
    }
    Ok(res)
}
