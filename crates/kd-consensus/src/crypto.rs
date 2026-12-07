//! The real field hashing of consensus: [`PoseidonCrypto`] implements
//! [`Compress`](kd_core::tree::Compress) and [`ConsensusCrypto`] with the KoalaBear Poseidon1
//! instance (spec 01 §1.2, D191, 03 §3.6, 04 §4.5).
//!
//! `ConsensusCrypto` is defined in this crate and `kd-consensus` depends on `kd-core`, so the
//! implementation lives here (a type in `kd-core` could not implement it without a dependency
//! cycle). All hashing logic is in `kd_core::crypto` / `kd_core::note`; this is a thin adapter
//! from byte-form digests to field elements.
//!
//! The trait methods are infallible. Every input consensus passes in comes from a canonical
//! decoder (note commitments, tree nodes, `pd`, statement fields) or is bounded by consensus
//! limits (coinbase index < `MAX_COINBASE_OUTPUTS`, statement and epoch sizes far below `p`),
//! so the error paths of the underlying functions are unreachable. Should one be reached
//! anyway (a non-canonical byte digest, an index `≥ p`), the adapter fails closed: it returns
//! [`POISON_WIDE`] / [`POISON_PROOF`], a digest whose every element is non-canonical, so it
//! equals no canonical digest, and every hash taken over it is the poison digest again (the
//! hash functions refuse non-canonical input). A root built on it therefore never matches a
//! header's `state_root` or any verified root (all canonical, checked by the decoders): the
//! block is rejected instead of being accepted with colliding digests (audit F4/Q1; the
//! former fallback was the all-zero digest, which two different inputs would share).

use kd_core::crypto as fc;
use kd_core::statement::TxStatement;
use kd_core::tree::Compress;
use kd_core::types::{Digest, ProofDigest, WideDigest};

use crate::state::ConsensusCrypto;

/// Poseidon1 (KoalaBear, width 24, D191) hashing for consensus.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoseidonCrypto;

/// The wide digest returned for (impossible) non-canonical input: every 4-byte element is
/// `0xffff_ffff ≥ p`, so it is not canonical and equals no digest the hash functions produce.
pub const POISON_WIDE: WideDigest = [0xff; 52];
/// The proof digest returned for (impossible) non-canonical input (see [`POISON_WIDE`]).
pub const POISON_PROOF: ProofDigest = [0xff; 52];

/// Inputs reaching this adapter are canonical by construction (all decoders reject
/// non-canonical encodings), so the error path is unreachable. Debug builds and tests panic on
/// it so that any future violation of that invariant is caught; release builds return the
/// non-canonical poison digest ([`POISON_WIDE`], [`POISON_PROOF`]) instead of panicking on
/// (impossible) untrusted input: it fails every later comparison with a canonical root.
#[cold]
fn unreachable_fallback<const N: usize>() -> [u8; N] {
    if cfg!(debug_assertions) {
        panic!("PoseidonCrypto: non-canonical input reached consensus hashing");
    }
    poison()
}

/// The poison value of `N` bytes (all elements non-canonical).
pub(crate) const fn poison<const N: usize>() -> [u8; N] {
    [0xff; N]
}

impl Compress for PoseidonCrypto {
    fn h2(&self, left: &WideDigest, right: &WideDigest) -> WideDigest {
        fc::h2(left, right).unwrap_or_else(|_| unreachable_fallback())
    }

    fn nf_leaf(&self, v: &Digest, u: &Digest) -> WideDigest {
        fc::nf_leaf(v, u).unwrap_or_else(|_| unreachable_fallback())
    }
}

impl PoseidonCrypto {
    /// `S_E'` over the statement hashes of an epoch: the statement of the **D57** aggregation
    /// relations that `kd-epoch` still implements (not consensus since D65).
    pub fn statement_root(&self, hashes: &[ProofDigest]) -> ProofDigest {
        fc::statement_root(hashes)
            .map_or_else(|_| unreachable_fallback(), |h| fc::proof_digest_bytes(&h))
    }

    /// `S_E`, the D57 statement-tree root over the statement hashes (see
    /// [`PoseidonCrypto::statement_root`]).
    pub fn statement_tree_root(&self, hashes: &[ProofDigest]) -> ProofDigest {
        fc::statement_merkle_root(hashes)
            .map_or_else(|_| unreachable_fallback(), |h| fc::proof_digest_bytes(&h))
    }
}

impl ConsensusCrypto for PoseidonCrypto {
    fn coinbase_cm(&self, pd: &WideDigest, value: u64, height: u64, index: u32) -> WideDigest {
        fc::wide_fe(pd)
            .and_then(|pd| kd_core::note::coinbase_cm(&pd, value, height, index))
            .map_or_else(|_| unreachable_fallback(), |cm| fc::wide_bytes(&cm))
    }

    fn statement_hash(&self, s: &TxStatement) -> ProofDigest {
        fc::statement_hash(s)
            .map_or_else(|_| unreachable_fallback(), |h| fc::proof_digest_bytes(&h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kd_core::tree::{DEPTH, Frontier, empty_roots};

    #[test]
    fn matches_kd_core_and_tree_works() {
        let c = PoseidonCrypto;
        let pd = [7u8; 52];
        let pd_fe = fc::wide_fe(&pd).expect("canonical");
        let cm = c.coinbase_cm(&pd, 5, 10, 1);
        assert_eq!(
            cm,
            fc::wide_bytes(&kd_core::note::coinbase_cm(&pd_fe, 5, 10, 1).expect("cm"))
        );
        let empty = empty_roots(&c);
        let mut f = Frontier::default();
        assert_eq!(f.root(&c, &empty), empty[DEPTH]);
        f.append(&c, cm).expect("append");
        assert_eq!(f.root(&c, &empty), {
            let mut node = cm;
            for e in empty.iter().take(DEPTH) {
                node = c.h2(&node, e);
            }
            node
        });
        assert_eq!(
            c.s12(19, &[1, 2, 3]),
            fc::proof_digest_bytes(
                &kd_crypto::poseidon::sponge_proof(
                    19,
                    &kd_crypto::poseidon::elements_from_u32s(&[1, 2, 3]).expect("canonical")
                )
                .expect("sponge")
            )
        );
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "non-canonical input")]
    fn non_canonical_input_is_caught_in_debug_builds() {
        let _ = PoseidonCrypto.h2(&[0xff; 52], &[0; 52]);
    }

    /// Audit F4/Q1: the poison digests are not canonical, so the hash functions refuse them
    /// as input: whatever is hashed over a poison digest fails too (and yields the poison
    /// digest again in release builds), never a canonical root.
    #[test]
    fn poison_is_not_canonical_and_propagates() {
        assert!(fc::wide_fe(&POISON_WIDE).is_err());
        assert!(fc::h2(&POISON_WIDE, &[0; 52]).is_err());
        assert!(fc::h2(&[0; 52], &POISON_WIDE).is_err());
        let elems: Vec<u32> = POISON_PROOF
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert!(kd_core::crypto::s12(7, &elems).is_err());
        assert_eq!(poison::<52>(), POISON_WIDE);
        assert_eq!(poison::<52>(), POISON_PROOF);
    }

    /// Release builds (the full gate runs the tests with `--release`): non-canonical input
    /// yields the poison digest, not the zero digest that two different inputs would share.
    #[test]
    #[cfg(not(debug_assertions))]
    fn non_canonical_input_yields_poison_in_release_builds() {
        let c = PoseidonCrypto;
        assert_eq!(c.h2(&[0xff; 52], &[0; 52]), POISON_WIDE);
        assert_eq!(c.h2(&POISON_WIDE, &[1; 52]), POISON_WIDE);
        assert_eq!(c.coinbase_cm(&[0xff; 52], 1, 2, 3), POISON_WIDE);
        assert_eq!(c.s12(3, &[u32::MAX]), POISON_PROOF);
        assert_ne!(c.h2(&[0xff; 52], &[0; 52]), c.h2(&[0; 52], &[0; 52]));
    }
}
