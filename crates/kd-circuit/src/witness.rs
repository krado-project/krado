//! Conversion of the shared witness/statement types (`kd_core`) into circuit field elements.

use kd_core::statement::TxStatement;
use kd_core::tree::DEPTH;
use kd_core::witness::{OutputNote, SpendInput, TxWitnessData};
use p3_field::PrimeCharacteristicRing;

use crate::error::CircuitError;
use crate::hwsig;
use crate::layout::MERKLE_DEPTH;
use crate::poseidon::F;
use crate::trace::{InputW, OutputW, SlotW, WitnessF};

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
    let mut path = [[F::ZERO; 10]; MERKLE_DEPTH];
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
        ty: F::from_bool(i.authorized),
    })
}

fn output(o: &OutputNote) -> Result<OutputW, CircuitError> {
    Ok(OutputW {
        pd: elems(&o.pd, "pd")?,
        v: limbs(o.value),
        rcm: elems(&o.rcm, "rcm")?,
    })
}

/// The circuit witness for `(statement, witness)`; checks the shape. Without an authorization
/// signature in `w` the slot gets the dummy signature of the one-time key `dummy_seed` (spec
/// 04 §4.3): the caller MUST draw it from a CSPRNG for every proof.
pub fn from_core(
    s: &TxStatement,
    w: &TxWitnessData,
    dummy_seed: &hwsig::D8,
) -> Result<WitnessF, CircuitError> {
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
    let sig = match &w.auth {
        Some(sig) => {
            if sig.h > hwsig::H_MAX
                || u64::from(sig.q) >> sig.h != 0
                || sig.chains.len() != hwsig::N_CHAINS
            {
                return Err(CircuitError::Signature);
            }
            sig.clone()
        }
        None if w.inputs.iter().any(|i| i.authorized) => {
            return Err(CircuitError::MissingSignature);
        }
        None => hwsig::dummy_signature(*dummy_seed, &s.txid),
    };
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
        slot: SlotW::from_sig(&sig),
        txid: hwsig::txid_elems(&s.txid).map(|x| F::from_u32(x.value())),
    })
}

/// Public values `TxStatement::to_elements()`; `None` if an element is not canonical.
pub fn public_values(s: &TxStatement) -> Option<Vec<F>> {
    s.to_elements()
        .into_iter()
        .map(|x| (x < kd_crypto::poseidon::P).then(|| F::from_u32(x)))
        .collect()
}
