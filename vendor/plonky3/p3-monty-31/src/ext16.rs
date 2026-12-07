//! krado patch 0012 (degree 16, Q128 profile): fast arithmetic of the binomial extension
//! `F[X]/(X^16 - W)` on the packing of the base field.
//!
//! Patch 0010 added degree 16 through p3-field's generic schoolbook product (256 multiplications,
//! each with its own Montgomery reduction). The product here writes every output coefficient as
//! one dot product of length 16,
//!
//! ```text
//!     c_k = sum_{j <= k} a_j * b_{k-j}  +  sum_{j > k} a_j * (W * b_{k+16-j}),
//! ```
//!
//! and computes all 16 coefficients at once: with `buf = [W*b_0, ..., W*b_15, b_0, ..., b_15]`,
//! lane `k` of row `j` is `buf[16 - j + k]`, so row `j` is the contiguous window
//! `buf[16 - j..32 - j]` and `c = sum_j a_j * row_j`, a mixed dot product of packed rows with
//! scalar `a_j` (delayed reduction: one reduction per lane and block of products). On AVX-512
//! that is one vector, on AVX2 two, on NEON four; without packing it is 16 scalar dot products.
//!
//! Every Montgomery-form value of `MontyField31` is canonical (`< P`), so every correct product
//! has the same bits as the schoolbook reference.

use core::array;

use p3_field::{Algebra, Field, PackedValue, PrimeCharacteristicRing};

use crate::{FieldParameters, MontyField31};

const D: usize = 16;

type Packed<FP> = <MontyField31<FP> as Field>::Packing;

/// The number of packed vectors of one extension element.
const fn chunks<FP: FieldParameters>() -> usize {
    let width = <Packed<FP> as PackedValue>::WIDTH;
    assert!(D % width == 0);
    D / width
}

/// `a * b` modulo `X^16 - w`.
#[inline(always)]
pub(crate) fn ext16_mul<FP: FieldParameters>(
    a: &[MontyField31<FP>; D],
    b: &[MontyField31<FP>; D],
    w: MontyField31<FP>,
) -> [MontyField31<FP>; D] {
    let width = <Packed<FP> as PackedValue>::WIDTH;
    // `buf[0] = w * b_0` is never read (lane k < j of row j reads index 16 - j + k >= 1).
    let mut buf = [MontyField31::<FP>::ZERO; 2 * D];
    buf[D..].copy_from_slice(b);
    for c in 0..chunks::<FP>() {
        let lanes = c * width..(c + 1) * width;
        let wb = *Packed::<FP>::from_slice(&b[lanes.clone()]) * w;
        buf[lanes].copy_from_slice(wb.as_slice());
    }
    let mut res = [MontyField31::<FP>::ZERO; D];
    for c in 0..chunks::<FP>() {
        let base = D + c * width;
        let rows: [Packed<FP>; D] =
            array::from_fn(|j| *Packed::<FP>::from_slice(&buf[base - j..base - j + width]));
        let r = <Packed<FP> as Algebra<MontyField31<FP>>>::mixed_dot_product::<D>(&rows, a);
        res[c * width..(c + 1) * width].copy_from_slice(r.as_slice());
    }
    res
}

/// `a^2` modulo `X^16 - w` (the product of `a` with itself).
#[inline(always)]
pub(crate) fn ext16_square<FP: FieldParameters>(
    a: &[MontyField31<FP>; D],
    w: MontyField31<FP>,
) -> [MontyField31<FP>; D] {
    ext16_mul(a, a, w)
}

/// Applies a lane-wise packed operation to two extension elements.
#[inline(always)]
fn zip_packed<FP: FieldParameters>(
    a: &[MontyField31<FP>; D],
    b: &[MontyField31<FP>; D],
    op: impl Fn(Packed<FP>, Packed<FP>) -> Packed<FP>,
) -> [MontyField31<FP>; D] {
    let width = <Packed<FP> as PackedValue>::WIDTH;
    let mut res = [MontyField31::<FP>::ZERO; D];
    for c in 0..chunks::<FP>() {
        let lanes = c * width..(c + 1) * width;
        let r = op(
            *Packed::<FP>::from_slice(&a[lanes.clone()]),
            *Packed::<FP>::from_slice(&b[lanes.clone()]),
        );
        res[lanes].copy_from_slice(r.as_slice());
    }
    res
}

/// Coefficient-wise `a + b`.
#[inline(always)]
pub(crate) fn ext16_add<FP: FieldParameters>(
    a: &[MontyField31<FP>; D],
    b: &[MontyField31<FP>; D],
) -> [MontyField31<FP>; D] {
    zip_packed(a, b, |x, y| x + y)
}

/// Coefficient-wise `a - b`.
#[inline(always)]
pub(crate) fn ext16_sub<FP: FieldParameters>(
    a: &[MontyField31<FP>; D],
    b: &[MontyField31<FP>; D],
) -> [MontyField31<FP>; D] {
    zip_packed(a, b, |x, y| x - y)
}

/// `a * s` for a base-field scalar `s`.
#[inline(always)]
pub(crate) fn ext16_base_mul<FP: FieldParameters>(
    a: &[MontyField31<FP>; D],
    s: MontyField31<FP>,
) -> [MontyField31<FP>; D] {
    let width = <Packed<FP> as PackedValue>::WIDTH;
    let mut res = [MontyField31::<FP>::ZERO; D];
    for c in 0..chunks::<FP>() {
        let lanes = c * width..(c + 1) * width;
        let r = *Packed::<FP>::from_slice(&a[lanes.clone()]) * s;
        res[lanes].copy_from_slice(r.as_slice());
    }
    res
}
