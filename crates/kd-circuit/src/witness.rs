//! Conversion of the shared witness/statement types (`kd_core`) into circuit field elements.

use kd_core::statement::TxStatement;
use kd_core::tree::DEPTH;
use kd_core::witness::{OutputNote, SpendInput, TxWitnessData};
use p3_field::PrimeCharacteristicRing;

use crate::error::CircuitError;
use crate::layout::MERKLE_DEPTH;
use crate::poseidon::F;
use crate::trace::{InputW, OutputW, WitnessF};

const _: () = assert!(DEPTH == MERKLE_DEPTH);

/// Field elements of `N·4` canonical little-endian bytes.
fn elems<const N: usize>(bytes: &[u8], what: &'static str) -> Result<[F; N], CircuitError> {
    if bytes.len() != 4 * N {
        return Err(CircuitError::NonCanonical(what));
    }
    let mut out = [F::ZERO; N];
    for (o, c) in out.iter_mut().zip(bytes.chunks_exact(4)) {
        let v = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        if v >= kd_crypto::poseidon::P {
            return Err(CircuitError::NonCanonical(what));
        }
        *o = F::from_u32(v);
    }
    Ok(out)
}

/// The four 16-bit limbs of `v`.
pub fn limbs(v: u64) -> [F; 4] {
    kd_crypto::encoding::u64_to_limbs(v).map(F::from_u32)
}

fn input(i: &SpendInput, idx: usize) -> Result<InputW, CircuitError> {
    if i.path.len() != MERKLE_DEPTH {
        return Err(CircuitError::PathLength {
            input: idx,
            len: i.path.len(),
        });
    }
    if i.position >> MERKLE_DEPTH != 0 {
        return Err(CircuitError::Position(i.position));
    }
    let mut path = [[F::ZERO; 13]; MERKLE_DEPTH];
    for (p, s) in path.iter_mut().zip(&i.path) {
        *p = elems(s, "Merkle sibling")?;
    }
    Ok(InputW {
        sk: elems(&i.sk, "sk")?,
        d: elems(&i.d, "diversifier")?,
        v: limbs(i.value),
        rho: elems(&i.rho, "rho")?,
        rcm: elems(&i.rcm, "rcm")?,
        path,
        bits: core::array::from_fn(|k| F::from_bool((i.position >> k) & 1 == 1)),
        dummy: F::from_bool(i.dummy),
    })
}

fn output(o: &OutputNote) -> Result<OutputW, CircuitError> {
    Ok(OutputW {
        pd: elems(&o.pd, "pd")?,
        v: limbs(o.value),
        rcm: elems(&o.rcm, "rcm")?,
    })
}

/// The circuit witness for `(statement, witness)`; checks the shape.
pub fn from_core(s: &TxStatement, w: &TxWitnessData) -> Result<WitnessF, CircuitError> {
    let n = w.inputs.len();
    if n != 2 && n != 8 {
        return Err(CircuitError::Shape(n));
    }
    if s.nullifiers.len() != n {
        return Err(CircuitError::ShapeMismatch {
            statement: s.nullifiers.len(),
            witness: n,
        });
    }
    let inputs = w
        .inputs
        .iter()
        .enumerate()
        .map(|(k, i)| input(i, k))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(WitnessF {
        inputs,
        outputs: [output(&w.outputs[0])?, output(&w.outputs[1])?],
        fee: limbs(s.fee),
    })
}

/// Public values `TxStatement::to_elements()`; `None` if an element is not canonical.
pub fn public_values(s: &TxStatement) -> Option<Vec<F>> {
    s.to_elements()
        .into_iter()
        .map(|x| (x < kd_crypto::poseidon::P).then(|| F::from_u32(x)))
        .collect()
}
