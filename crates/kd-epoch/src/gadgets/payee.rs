//! The positional payee digest of a leaf (04 §4.5.7, D83): the one-hot decomposition of the
//! public `d` (`b_2 … b_24`, `Σ b = 1`, `Σ j · b_j = d`); a leaf is a task position iff
//! `d ≤ PAYEE_DEPTH + 1`; then `Y = S12(DS_PAYEE, pd)`, otherwise `pd = 0^8` and `Y = 0^12`.

use kd_crypto::poseidon::DS_PAYEE;
use p3_circuit::ExprId;
use p3_field::PrimeCharacteristicRing;

use super::arith::{not, scale};
use super::basic::{Cb, Res, constant, constrain_equal, constrain_zero_if, s12_circuit, touch};
use super::inputs::Inputs;
use crate::config::Challenge;
use crate::error::EpochError;
use crate::statement::{DIG8, Dig8, MAX_DEPTH, PAYEE_DEPTH};

/// Smallest `d` of a tree (`d(n) ≥ 2`).
pub const MIN_D: u32 = 2;

/// The payee part of a leaf.
#[derive(Clone, Debug)]
pub struct LeafPayee {
    onehot: Inputs,
    pd: Inputs,
    /// The exported `Y`.
    pub y: Vec<ExprId>,
}

impl LeafPayee {
    /// Builds the payee digest for the public `d`.
    pub fn build(cb: &mut Cb, d: ExprId) -> Res<Self> {
        let n = usize::try_from(MAX_DEPTH - MIN_D + 1).unwrap_or(0);
        let onehot = Inputs::bools(cb, n);
        let pd = Inputs::new(cb, DIG8);
        touch(cb, &pd.ids);
        cb.assert_exactly_one(&onehot.ids)?;
        let mut v = cb.define_const(Challenge::ZERO);
        let mut task = cb.define_const(Challenge::ZERO);
        for (i, &b) in onehot.ids.iter().enumerate() {
            let j = MIN_D + u32::try_from(i).unwrap_or(0);
            let k = constant(cb, u64::from(j));
            v = cb.mul_add(b, k, v);
            if j <= PAYEE_DEPTH + 1 {
                task = cb.add(task, b);
            }
        }
        constrain_equal(cb, v, d);
        let y0 = s12_circuit(cb, DS_PAYEE, &pd.ids)?;
        let y = scale(cb, task, &y0);
        let nt = not(cb, task);
        for &x in &pd.ids {
            constrain_zero_if(cb, nt, x);
        }
        Ok(Self { onehot, pd, y })
    }

    /// Fills `d` and `pd`.
    pub fn fill(&self, buf: &mut [Challenge], d: u32, pd: &Dig8) -> Result<(), EpochError> {
        if !(MIN_D..=MAX_DEPTH).contains(&d) {
            return Err(EpochError::Circuit(format!("leaf: d = {d} outside 2..=24")));
        }
        self.onehot
            .set_onehot(buf, usize::try_from(d - MIN_D).unwrap_or(usize::MAX))?;
        self.pd.set(buf, pd)
    }
}
