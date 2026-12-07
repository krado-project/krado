//! The protocol field `F` (spec 01 §1.1).
//!
//! KoalaBear (decision D19: Plonky3). Field arithmetic, the Poseidon (Poseidon1, D191) instance
//! and the element type `Fe` live in `kd_crypto::poseidon`.

/// Field modulus `p`.
pub const P: u32 = 2_130_706_433; // KoalaBear: 2^31 − 2^24 + 1
const _: () = assert!(P == kd_crypto::poseidon::P);

/// Digest size in bytes (9 elements, D337).
pub const DIGEST_BYTES: usize = 36;
const _: () = assert!(DIGEST_BYTES == kd_crypto::poseidon::DIGEST_BYTES);

/// Wide digest size in bytes (13 elements, D337, D369; also `ok` and `pd`, D338).
pub const WIDE_BYTES: usize = 52;
const _: () = assert!(WIDE_BYTES == kd_crypto::poseidon::WIDE_BYTES);

/// Chain id and SHA3 root size in bytes (SHA3-384, D340).
pub const ID_BYTES: usize = kd_crypto::kdf::ID_BYTES;

/// Proof digest size in bytes (13 elements, D45/D46, D370).
pub const PROOF_DIGEST_BYTES: usize = 52;
const _: () = assert!(PROOF_DIGEST_BYTES == kd_crypto::poseidon::PROOF_DIGEST_BYTES);
