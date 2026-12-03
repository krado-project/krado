//! The protocol field `F` (spec 01 §1.1).
//!
//! KoalaBear (decision D19: Plonky3). Field arithmetic, the Poseidon (Poseidon1, D191) instance
//! and the element type `Fe` live in `kd_crypto::poseidon`.

/// Field modulus `p`.
pub const P: u32 = 2_130_706_433; // KoalaBear: 2^31 − 2^24 + 1
const _: () = assert!(P == kd_crypto::poseidon::P);

/// Digest size in bytes (8 elements).
pub const DIGEST_BYTES: usize = 32;

/// Wide digest size in bytes (10 elements).
pub const WIDE_BYTES: usize = 40;

/// Proof digest size in bytes (12 elements, D45/D46).
pub const PROOF_DIGEST_BYTES: usize = 48;
const _: () = assert!(PROOF_DIGEST_BYTES == kd_crypto::poseidon::PROOF_DIGEST_BYTES);
