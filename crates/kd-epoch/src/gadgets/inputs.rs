//! Private inputs addressed by position: a gadget allocates its private inputs as contiguous
//! [`Inputs`] and fills them by position at run time, so that the filling order need not
//! follow the allocation order.

use p3_circuit::ExprId;
use p3_field::PrimeCharacteristicRing;

use super::basic::Cb;
use crate::config::{Challenge, F};
use crate::error::EpochError;

/// A contiguous block of private inputs.
#[derive(Clone, Debug)]
pub struct Inputs {
    /// Position of the first input among all private inputs of the circuit.
    pub at: usize,
    /// The input wires.
    pub ids: Vec<ExprId>,
}

impl Inputs {
    /// Allocates `n` private inputs.
    pub fn new(cb: &mut Cb, n: usize) -> Self {
        let at = cb.private_input_count();
        let ids = (0..n).map(|_| cb.alloc_private_input("leaf")).collect();
        Self { at, ids }
    }

    /// Allocates `n` boolean private inputs.
    pub fn bools(cb: &mut Cb, n: usize) -> Self {
        let s = Self::new(cb, n);
        for &b in &s.ids {
            cb.assert_bool(b);
        }
        s
    }

    /// Number of inputs.
    pub fn len(&self) -> usize {
        self.ids.len()
    }

    /// Whether the block is empty.
    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    /// The `i`-th wire.
    pub fn id(&self, i: usize) -> ExprId {
        self.ids.get(i).copied().unwrap_or(ExprId::ZERO)
    }

    /// Writes the values of the block.
    pub fn set(&self, buf: &mut [Challenge], vals: &[F]) -> Result<(), EpochError> {
        if vals.len() != self.ids.len() {
            return Err(EpochError::Circuit(format!(
                "leaf witness: {} values for {} inputs",
                vals.len(),
                self.ids.len()
            )));
        }
        let dst = buf
            .get_mut(self.at..self.at + vals.len())
            .ok_or_else(|| EpochError::Circuit("leaf witness: input position".into()))?;
        for (d, &v) in dst.iter_mut().zip(vals) {
            *d = Challenge::from(v);
        }
        Ok(())
    }

    /// Writes booleans.
    pub fn set_bools(&self, buf: &mut [Challenge], vals: &[bool]) -> Result<(), EpochError> {
        let v: Vec<F> = vals.iter().map(|&b| F::from_bool(b)).collect();
        self.set(buf, &v)
    }

    /// Writes the one-hot vector of `index` (error if out of range).
    pub fn set_onehot(&self, buf: &mut [Challenge], index: usize) -> Result<(), EpochError> {
        if index >= self.ids.len() {
            return Err(EpochError::Circuit(format!(
                "leaf witness: one-hot index {index} out of range {}",
                self.ids.len()
            )));
        }
        let v: Vec<F> = (0..self.ids.len())
            .map(|i| F::from_bool(i == index))
            .collect();
        self.set(buf, &v)
    }

    /// Writes the `n` low bits of `x` (little-endian).
    pub fn set_bits(&self, buf: &mut [Challenge], x: u64) -> Result<(), EpochError> {
        let n = self.ids.len();
        if n < 64 && x >> n != 0 {
            return Err(EpochError::Circuit(format!(
                "leaf witness: {x} does not fit in {n} bits"
            )));
        }
        let v: Vec<F> = (0..n)
            .map(|i| F::from_bool(i < 64 && (x >> i) & 1 == 1))
            .collect();
        self.set(buf, &v)
    }
}

/// Concatenated digests as field elements (each of `width` elements; error on another
/// width).
pub fn flat<const W: usize>(xs: &[[F; W]], count: usize) -> Result<Vec<F>, EpochError> {
    if xs.len() != count {
        return Err(EpochError::Circuit(format!(
            "leaf witness: {} siblings, expected {count}",
            xs.len()
        )));
    }
    Ok(xs.iter().flatten().copied().collect())
}
