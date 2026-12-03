//! Full-round MDS multiplication of the Poseidon1 AIR.
//!
//! Used by both constraint evaluation ([`crate::air`]) and trace generation
//! ([`crate::generation`]), so the two compute the same linear layer.
//!
//! krado patch: upstream multiplied widths 16 and 24 by the circulant Karatsuba convolution of
//! `circ_col` (the first column of `dense_mds`), which is the full-round matrix only when that
//! matrix is circulant. krado's width-24 instance (the Poseidon authors' reference instance for
//! KoalaBear) uses a dense Cauchy matrix, so the product is always the dense one of
//! `dense_mds`, which equals the circulant convolution whenever the matrix is circulant.

use p3_field::{Algebra, PrimeCharacteristicRing};
use p3_poseidon1::external::mds_multiply;

/// Multiply `state` by the dense MDS matrix `dense_mds`.
///
/// `_circ_col` (the matrix's first column, from which upstream rebuilt a circulant) is unused;
/// the parameter is kept so the callers and the public trace-generation signatures are
/// unchanged.
#[inline]
pub(crate) fn mds_dispatch<F: PrimeCharacteristicRing, A: Algebra<F>, const WIDTH: usize>(
    state: &mut [A; WIDTH],
    _circ_col: &[F; WIDTH],
    dense_mds: &[[F; WIDTH]; WIDTH],
) {
    mds_multiply(state, dense_mds);
}
