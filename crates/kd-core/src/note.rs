//! Notes, commitments, nullifiers and `rho` (spec 03 §3.1, §3.6).
//!
//! ```text
//! cm  = H(DS_CM, pd ‖ limbs(v) ‖ rho ‖ rcm)        wide (pd wide, rho and rcm digests: 33 elements)
//! nf  = H(DS_NF, nk ‖ rho)
//! rho = H(DS_RHO, nf_0 ‖ [j])                       transaction output j
//! rho = H(DS_CBRHO, limbs(h) ‖ [k])                 coinbase output k at height h
//! rcm = H(DS_CBRCM, limbs(h) ‖ [k])                 coinbase output k at height h
//! ```

use kd_crypto::poseidon::{self, DS_CBRCM, DS_CBRHO, DS_CM, DS_NF, DS_RHO, DigestFe, Fe, WideFe};

use crate::crypto::{Result, index_fe, limbs};

/// A note (03 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Note {
    /// Payment destination (a wide digest, D338).
    pub pd: WideFe,
    /// Value in atomic units.
    pub v: u64,
    /// Unique `rho`.
    pub rho: DigestFe,
    /// Commitment randomness.
    pub rcm: DigestFe,
}

impl Note {
    /// The note commitment `cm` (wide).
    pub fn commitment(&self) -> Result<WideFe> {
        note_commitment(&self.pd, self.v, &self.rho, &self.rcm)
    }

    /// The nullifier of this note under `nk`.
    pub fn nullifier(&self, nk: &DigestFe) -> Result<DigestFe> {
        nullifier(nk, &self.rho)
    }
}

/// `cm = H(DS_CM, pd ‖ limbs(v) ‖ rho ‖ rcm)`.
pub fn note_commitment(pd: &WideFe, v: u64, rho: &DigestFe, rcm: &DigestFe) -> Result<WideFe> {
    let mut input: Vec<Fe> = Vec::with_capacity(33);
    input.extend_from_slice(pd);
    input.extend_from_slice(&limbs(v));
    input.extend_from_slice(rho);
    input.extend_from_slice(rcm);
    Ok(poseidon::sponge_wide(DS_CM, &input)?)
}

/// `nf = H(DS_NF, nk ‖ rho)`.
pub fn nullifier(nk: &DigestFe, rho: &DigestFe) -> Result<DigestFe> {
    let mut input = nk.to_vec();
    input.extend_from_slice(rho);
    Ok(poseidon::sponge_digest(DS_NF, &input)?)
}

/// `rho` of transaction output `j`: `H(DS_RHO, nf_0 ‖ [j])`.
pub fn output_rho(nf0: &DigestFe, j: u32) -> Result<DigestFe> {
    let mut input = nf0.to_vec();
    input.push(index_fe(u64::from(j))?);
    Ok(poseidon::sponge_digest(DS_RHO, &input)?)
}

fn coinbase_input(height: u64, k: u32) -> Result<Vec<Fe>> {
    let mut input = limbs(height).to_vec();
    input.push(index_fe(u64::from(k))?);
    Ok(input)
}

/// Coinbase `rho = H(DS_CBRHO, limbs(h) ‖ [k])`.
pub fn coinbase_rho(height: u64, k: u32) -> Result<DigestFe> {
    Ok(poseidon::sponge_digest(
        DS_CBRHO,
        &coinbase_input(height, k)?,
    )?)
}

/// Coinbase `rcm = H(DS_CBRCM, limbs(h) ‖ [k])`.
pub fn coinbase_rcm(height: u64, k: u32) -> Result<DigestFe> {
    Ok(poseidon::sponge_digest(
        DS_CBRCM,
        &coinbase_input(height, k)?,
    )?)
}

/// The public note of coinbase output `k` at height `h` (03 §3.6).
pub fn coinbase_note(pd: &WideFe, v: u64, height: u64, k: u32) -> Result<Note> {
    Ok(Note {
        pd: *pd,
        v,
        rho: coinbase_rho(height, k)?,
        rcm: coinbase_rcm(height, k)?,
    })
}

/// `cm` of coinbase output `k` at height `h`.
pub fn coinbase_cm(pd: &WideFe, v: u64, height: u64, k: u32) -> Result<WideFe> {
    coinbase_note(pd, v, height, k)?.commitment()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(x: u32) -> DigestFe {
        [Fe::reduce_u32(x); 9]
    }

    fn w(x: u32) -> WideFe {
        [Fe::reduce_u32(x); 13]
    }

    #[test]
    fn definitions() {
        let n = Note {
            pd: w(1),
            v: 0x0001_0002_0003_0004,
            rho: d(2),
            rcm: d(3),
        };
        let mut input = w(1).to_vec();
        input.extend([4u32, 3, 2, 1].map(Fe::reduce_u32));
        input.extend(d(2));
        input.extend(d(3));
        assert_eq!(
            n.commitment(),
            Ok(poseidon::sponge_wide(DS_CM, &input).expect("sponge"))
        );
        assert_ne!(output_rho(&d(5), 0), output_rho(&d(5), 1));
        assert_ne!(coinbase_rho(7, 0), coinbase_rcm(7, 0));
        assert!(output_rho(&d(5), poseidon::P).is_err());
        assert_eq!(input.len(), 35);
        let cb = coinbase_note(&w(9), 10, 7, 1).expect("note");
        assert_eq!(coinbase_cm(&w(9), 10, 7, 1), cb.commitment());
        assert_eq!(cb.nullifier(&d(4)), nullifier(&d(4), &cb.rho));
    }
}
