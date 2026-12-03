//! The proven state vector `σ_h` and its commitment `R_h = state_root` (spec 05 §5.3, D68),
//! and the field-element encodings shared by the D65 native computations (05 §5.3 notation):
//! `limbs16_u64`, `limbs16_u128`, digests as elements.

use kd_core::types::{Digest, ProofDigest, WideDigest};
use kd_core::wire::{DecodeError, Reader, Writer};
use kd_crypto::poseidon::DS_STATE;

use crate::state::ConsensusCrypto;

/// `limbs16_u64(x)`: four 16-bit limbs, little-endian limb order.
pub fn limbs16_u64(x: u64) -> [u32; 4] {
    kd_crypto::encoding::u64_to_limbs(x)
}

/// `limbs16_u128(x)`: eight 16-bit limbs, little-endian limb order.
pub fn limbs16_u128(x: u128) -> [u32; 8] {
    core::array::from_fn(|i| u32::try_from((x >> (16 * i)) & 0xffff).unwrap_or(0))
}

/// The elements of a byte-form digest (4 bytes little-endian each; canonical by construction,
/// every digest reaching consensus comes from a canonical decoder or from the hash functions).
pub fn elements(bytes: &[u8]) -> impl Iterator<Item = u32> + '_ {
    bytes
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
}

/// Number of field elements of `σ`.
pub const SIGMA_LEN: usize = 40;
/// Byte length of the encoding of `σ` (06 §6.7).
pub const SIGMA_BYTES: usize = 4 * SIGMA_LEN;

/// The proven state `σ_h` (05 §5.3): note-tree root and count, nullifier-tree root and count,
/// coinbase-queue root (the registry fields of D105 were removed by D132).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StateVector {
    /// `note_root`.
    pub note_root: WideDigest,
    /// `note_count`.
    pub note_count: u64,
    /// `nf_root`.
    pub nf_root: WideDigest,
    /// `nf_count`.
    pub nf_count: u64,
    /// `cbq_root`.
    pub cbq_root: ProofDigest,
}

impl StateVector {
    /// The 40 elements `note_root ‖ limbs16_u64(note_count) ‖ nf_root ‖
    /// limbs16_u64(nf_count) ‖ cbq_root`.
    pub fn to_elements(&self) -> Vec<u32> {
        let mut v = Vec::with_capacity(SIGMA_LEN);
        v.extend(elements(&self.note_root));
        v.extend_from_slice(&limbs16_u64(self.note_count));
        v.extend(elements(&self.nf_root));
        v.extend_from_slice(&limbs16_u64(self.nf_count));
        v.extend(elements(&self.cbq_root));
        v
    }

    /// The 160-byte encoding of 06 §6.7 (the 40 elements, 4 bytes little-endian each).
    pub fn encode(&self) -> [u8; SIGMA_BYTES] {
        let mut out = [0u8; SIGMA_BYTES];
        for (c, e) in out.chunks_exact_mut(4).zip(self.to_elements()) {
            c.copy_from_slice(&e.to_le_bytes());
        }
        out
    }

    /// Decode the 160-byte encoding: every element canonical and every limb `< 2^16`.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let note_root = r.canonical::<40>()?;
        let note_count = read_limbs(&mut r)?;
        let nf_root = r.canonical::<40>()?;
        let nf_count = read_limbs(&mut r)?;
        let cbq_root = r.canonical::<48>()?;
        r.finish()?;
        Ok(Self {
            note_root,
            note_count,
            nf_root,
            nf_count,
            cbq_root,
        })
    }

    /// `R_h = S12(DS_STATE, limbs16_u64(h) ‖ σ_h)`.
    pub fn root(&self, crypto: &impl ConsensusCrypto, h: u64) -> ProofDigest {
        let mut x = Vec::with_capacity(4 + SIGMA_LEN);
        x.extend_from_slice(&limbs16_u64(h));
        x.extend(self.to_elements());
        crypto.s12(DS_STATE, &x)
    }
}

fn read_limbs(r: &mut Reader<'_>) -> Result<u64, DecodeError> {
    let mut v = 0u64;
    for i in 0..4 {
        let l = u32::from_le_bytes(r.array()?);
        if l >= 1 << 16 {
            return Err(DecodeError::Invalid("state limb"));
        }
        v |= u64::from(l) << (16 * i);
    }
    Ok(v)
}

/// A digest as a wide digest with two extra elements: `d ‖ [a, b]` (the padded `H2` inputs of
/// a nullifier-tree leaf, 05 §5.3).
pub fn widen(d: &Digest, a: u32, b: u32) -> WideDigest {
    let mut w = Writer::new();
    w.bytes(d);
    w.bytes(&a.to_le_bytes());
    w.bytes(&b.to_le_bytes());
    let v = w.into_bytes();
    let mut out = [0u8; 40];
    out.copy_from_slice(&v);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limbs_and_encoding() {
        assert_eq!(limbs16_u64(0x0001_0002_0003_0004), [4, 3, 2, 1]);
        assert_eq!(limbs16_u128(u128::MAX), [0xffff; 8]);
        assert_eq!(limbs16_u128(1u128 << 112), [0, 0, 0, 0, 0, 0, 0, 1]);
        let s = StateVector {
            note_root: [1; 40],
            note_count: 0x1_0000_0001,
            nf_root: [2; 40],
            nf_count: 7,
            cbq_root: [3; 48],
        };
        let b = s.encode();
        assert_eq!(b.len(), 160);
        assert_eq!(StateVector::decode(&b), Ok(s));
        assert_eq!(s.to_elements().len(), SIGMA_LEN);
        assert_eq!(
            &b[40..56],
            &[1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(&b[56..96], &[2; 40]);
        assert_eq!(
            &b[96..112],
            &[7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(&b[112..160], &[3; 48]);
        let mut bad = b;
        bad[40..44].copy_from_slice(&(1u32 << 16).to_le_bytes());
        assert!(StateVector::decode(&bad).is_err());
        assert!(StateVector::decode(&b[..159]).is_err());
        let mut long = b.to_vec();
        long.extend_from_slice(&[0; 56]);
        assert!(StateVector::decode(&long).is_err());
        assert_eq!(widen(&[0; 32], 20, 0)[32..36], 20u32.to_le_bytes());
    }
}
