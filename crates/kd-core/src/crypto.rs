//! Field-level hashing of protocol objects (spec 01 §1.2, 04 §4.5): conversions between the
//! byte forms of `types` and field elements, the MD2 tree node (`h2`, D371) on byte digests, the transaction statement
//! hash, the statement tree and the epoch statement root (proof digests of the protocol sponge
//! `H`, D46, D64).
//!
//! The consensus hook `ConsensusCrypto` lives in `kd-consensus`, which depends on this crate;
//! its implementation `kd_consensus::crypto::PoseidonCrypto` is a thin wrapper over the
//! functions here (keeping the crate graph acyclic).

use kd_crypto::address::AddressError;
use kd_crypto::kdf::KdfError;
use kd_crypto::kem::KemError;
use kd_crypto::poseidon::{
    self, DS_STMT, DS_STMTNODE, DS_STMTROOT, DigestFe, Fe, PROOF_DIGEST_LEN, PoseidonError,
    ProofDigestFe, WIDE_LEN, WideFe,
};

use crate::statement::TxStatement;
use crate::types::{Digest, ProofDigest, WideDigest};

/// Errors of the field-dependent derivations of `kd-core` (`crypto`, `keys`, `note`,
/// `channel`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// Field element / Poseidon input error (non-canonical value, index `≥ p`, …).
    #[error(transparent)]
    Poseidon(#[from] PoseidonError),
    /// KDF error.
    #[error(transparent)]
    Kdf(#[from] KdfError),
    /// X-Wing error.
    #[error(transparent)]
    Kem(#[from] KemError),
    /// Address / key encoding error.
    #[error(transparent)]
    Address(#[from] AddressError),
    /// The operating system's CSPRNG failed.
    #[error("system randomness unavailable")]
    Randomness,
    /// A full viewing key with an owner type other than 0 (02 §2.3, D172; types 1 and 2 are
    /// reserved, D390).
    #[error("unsupported owner type {0} in a full viewing key")]
    OwnerType(u8),
}

/// Result alias.
pub type Result<T> = core::result::Result<T, CryptoError>;

/// The zero wide digest (empty note-tree leaf `E_0`).
pub const ZERO_WIDE: WideFe = [Fe::ZERO; WIDE_LEN];

/// The zero proof digest (statement-tree padding, 04 §4.5).
pub const ZERO_PROOF_DIGEST: ProofDigestFe = [Fe::ZERO; PROOF_DIGEST_LEN];

/// Bytes → digest elements (rejects non-canonical encodings).
pub fn digest_fe(b: &Digest) -> Result<DigestFe> {
    Ok(poseidon::digest_from_bytes(b)?)
}

/// Bytes → wide digest elements (rejects non-canonical encodings).
pub fn wide_fe(b: &WideDigest) -> Result<WideFe> {
    Ok(poseidon::wide_from_bytes(b)?)
}

/// Bytes → proof digest elements (rejects non-canonical encodings).
pub fn proof_digest_fe(b: &ProofDigest) -> Result<ProofDigestFe> {
    Ok(poseidon::proof_digest_from_bytes(b)?)
}

/// Digest elements → bytes.
#[must_use]
pub fn digest_bytes(d: &DigestFe) -> Digest {
    poseidon::digest_to_bytes(d)
}

/// Wide digest elements → bytes.
#[must_use]
pub fn wide_bytes(d: &WideFe) -> WideDigest {
    poseidon::wide_to_bytes(d)
}

/// Proof digest elements → bytes.
#[must_use]
pub fn proof_digest_bytes(d: &ProofDigestFe) -> ProofDigest {
    poseidon::proof_digest_to_bytes(d)
}

/// An index (`[j]`, `[k]`, `[m]` in spec formulas) as one field element; must be `< p`.
pub fn index_fe(i: u64) -> Result<Fe> {
    u32::try_from(i)
        .ok()
        .and_then(|x| Fe::new(x).ok())
        .ok_or(CryptoError::Poseidon(PoseidonError::NonCanonical {
            index: 0,
        }))
}

/// `u64 → limbs(v)`: four 16-bit limbs, little-endian limb order (spec 01 §1.1).
#[must_use]
pub fn limbs(v: u64) -> [Fe; 4] {
    kd_crypto::encoding::u64_to_limbs(v).map(Fe::reduce_u32) // every limb < 2^16 < p
}

/// The MD2 tree node `node(a, b)` (spec 01 §1.2, D371; `[RISK]`, see
/// [`kd_crypto::poseidon::node`]) on byte-form wide digests.
pub fn h2(a: &WideDigest, b: &WideDigest) -> Result<WideDigest> {
    Ok(wide_bytes(&poseidon::node(&wide_fe(a)?, &wide_fe(b)?)))
}

/// The nullifier-tree leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` (05 §5.3, D371) on byte-form digests.
pub fn nf_leaf(v: &Digest, u: &Digest) -> Result<WideDigest> {
    Ok(wide_bytes(&poseidon::nf_leaf(
        &digest_fe(v)?,
        &digest_fe(u)?,
    )))
}

/// The transaction statement hash (04 §4.5, D46, D64): `s = H(DS_STMT, statement)`
/// `= Sponge11_13([DS_STMT, len] ‖ statement)`, where `statement` is the field-element sequence
/// of 04 §4.2 ([`TxStatement::to_elements`]) and `len` its number of elements.
pub fn statement_hash(s: &TxStatement) -> Result<ProofDigestFe> {
    let e = poseidon::elements_from_u32s(&s.to_elements())?;
    Ok(poseidon::sponge_proof(DS_STMT, &e)?)
}

/// The protocol sponge with a 13-element (proof-digest) output on raw element values,
/// `S12(ds, x) = H(ds, x)` (05 §5.3 notation, D64); every value must be `< p`.
pub fn s12(ds: u32, x: &[u32]) -> Result<ProofDigest> {
    let e = poseidon::elements_from_u32s(x)?;
    Ok(proof_digest_bytes(&poseidon::sponge_proof(ds, &e)?))
}

/// `S_E`: Merkle root over the statement hashes with nodes [`statement_node`], padded
/// with the zero proof digest to the next power of two (`m = 0` pads to a single zero leaf,
/// `m = 1` gives `s_1` itself).
pub fn statement_merkle_root(hashes: &[ProofDigest]) -> Result<ProofDigestFe> {
    let n = hashes.len().max(1).next_power_of_two();
    let mut level: Vec<ProofDigestFe> = Vec::with_capacity(n);
    for h in hashes {
        level.push(proof_digest_fe(h)?);
    }
    level.resize(n, ZERO_PROOF_DIGEST);
    while level.len() > 1 {
        level = level
            .chunks_exact(2)
            .map(|pair| statement_node(&pair[0], &pair[1]))
            .collect();
    }
    Ok(level[0])
}

/// A statement-tree node: `H(DS_STMTNODE, left ‖ right)` (26 elements, four permutations).
#[must_use]
pub fn statement_node(left: &ProofDigestFe, right: &ProofDigestFe) -> ProofDigestFe {
    let mut input = [Fe::ZERO; 2 * PROOF_DIGEST_LEN];
    input[..PROOF_DIGEST_LEN].copy_from_slice(left);
    input[PROOF_DIGEST_LEN..].copy_from_slice(right);
    poseidon::sponge_proof(DS_STMTNODE, &input).expect("fixed length, constant domain")
}

/// `S_E' = H(DS_STMTROOT, S_E ‖ [m])` (04 §4.5, D46, D64).
pub fn statement_root(hashes: &[ProofDigest]) -> Result<ProofDigestFe> {
    let root = statement_merkle_root(hashes)?;
    let mut input = Vec::with_capacity(PROOF_DIGEST_LEN + 1);
    input.extend_from_slice(&root);
    input.push(index_fe(hashes.len() as u64)?);
    Ok(poseidon::sponge_proof(DS_STMTROOT, &input)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pdg(x: u32) -> ProofDigest {
        proof_digest_bytes(&[Fe::reduce_u32(x); PROOF_DIGEST_LEN])
    }

    /// `H(ds, parts…)` with a 13-element output, written out from the definition (rate 11,
    /// overwrite absorption, one squeeze permutation; D368).
    fn sponge_cat(ds: u32, parts: &[&[Fe]]) -> ProofDigestFe {
        let x = parts.concat();
        let len = Fe::reduce_u32(u32::try_from(x.len()).expect("small"));
        let e = [&[Fe::reduce_u32(ds), len][..], &x].concat();
        let mut st = [Fe::ZERO; poseidon::WIDTH];
        for c in e.chunks(11) {
            st[..c.len()].copy_from_slice(c);
            poseidon::permute(&mut st);
        }
        let mut out = [Fe::ZERO; PROOF_DIGEST_LEN];
        out[..11].copy_from_slice(&st[..11]);
        poseidon::permute(&mut st);
        out[11..].copy_from_slice(&st[..2]);
        out
    }

    #[test]
    fn statement_root_shapes() {
        let a = pdg(1);
        let b = pdg(2);
        let c = pdg(3);
        let z = proof_digest_bytes(&ZERO_PROOF_DIGEST);
        let f = |x: &ProofDigest| proof_digest_fe(x).expect("canonical");
        let node = |l: &ProofDigestFe, r: &ProofDigestFe| sponge_cat(DS_STMTNODE, &[l, r]);
        assert_eq!(statement_merkle_root(&[]), Ok(ZERO_PROOF_DIGEST));
        assert_eq!(statement_merkle_root(&[a]), Ok(f(&a)));
        assert_eq!(statement_merkle_root(&[a, b]), Ok(node(&f(&a), &f(&b))));
        assert_eq!(statement_node(&f(&a), &f(&b)), node(&f(&a), &f(&b)));
        assert_eq!(
            statement_merkle_root(&[a, b, c]),
            Ok(node(&node(&f(&a), &f(&b)), &node(&f(&c), &f(&z))))
        );
        // S_E' = H(DS_STMTROOT, S_E ‖ [m]).
        assert_eq!(
            statement_root(&[]),
            Ok(sponge_cat(DS_STMTROOT, &[&ZERO_PROOF_DIGEST, &[Fe::ZERO]]))
        );
        assert_eq!(
            statement_root(&[a, b, c]),
            Ok(sponge_cat(
                DS_STMTROOT,
                &[
                    &node(&node(&f(&a), &f(&b)), &node(&f(&c), &f(&z))),
                    &[Fe::reduce_u32(3)]
                ]
            ))
        );
        // The count is bound: [a] and [a, 0] have the same Merkle root but different S_E'.
        assert_eq!(
            statement_merkle_root(&[a, z]),
            statement_merkle_root(&[a]).map(|r| node(&r, &ZERO_PROOF_DIGEST))
        );
        assert_ne!(statement_root(&[a]), statement_root(&[a, z]));
        let mut bad = a;
        bad[..4].copy_from_slice(&poseidon::P.to_le_bytes());
        assert!(statement_root(&[bad]).is_err());
        assert!(proof_digest_fe(&bad).is_err());
        let mut bad_w = [0u8; 52];
        bad_w[..4].copy_from_slice(&poseidon::P.to_le_bytes());
        assert!(h2(&bad_w, &[0; 52]).is_err());
    }

    #[test]
    fn statement_hash_definition() {
        let st = TxStatement {
            pool_id: 1,
            root: [3; 52],
            nullifiers: vec![[1; 36], [2; 36]],
            cm_out: [[4; 52], [5; 52]],
            fee: 77,
            txid: [9; 48],
        };
        let e = poseidon::elements_from_u32s(&st.to_elements()).expect("canonical");
        assert_eq!(e.len(), 78);
        assert_eq!(statement_hash(&st), Ok(sponge_cat(DS_STMT, &[&e])));
        let mut other = st.clone();
        other.fee = 78;
        assert_ne!(statement_hash(&st), statement_hash(&other));
    }

    #[test]
    fn index_bounds() {
        assert_eq!(index_fe(5), Ok(Fe::reduce_u32(5)));
        assert!(index_fe(u64::from(poseidon::P)).is_err());
        assert!(index_fe(u64::MAX).is_err());
        assert_eq!(limbs(0x0001_0002_0003_0004).map(u32::from), [4, 3, 2, 1]);
    }
}
