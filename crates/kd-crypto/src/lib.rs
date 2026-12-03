//! `kd-crypto` — cryptographic primitives of krado v1 (milestones M1a, M1b).
//!
//! * [`encoding`] — varint, byte packing into field elements, limbs, canonical checks (01 §1.1).
//! * [`kdf`] — SHAKE256 KDF, `KDF_F`, labelled SHA3-256 (01 §1.3).
//! * [`merkle`] — SHA3 Merkle roots of block data (05 §5.2).
//! * [`seed`] — 24-word seed and master secret (02 §2.1).
//! * [`address`] — bech32m + F4Jumble addresses and viewing keys (01 §1.6, 02).
//! * [`kem`] — X-Wing KEM wrapper (01 §1.4).
//! * [`poseidon`] — field element `Fe`, the width-24 Poseidon1 permutation (D191), `Sponge12`, the protocol sponge `H`, `H2` (01 §1.2, M1b, D64).
//! * [`authsig`] — the authorization signature of owner type 1 (XMSS / Winternitz `w = 2` on
//!   Poseidon1; 01 §1.2, 02 §2.8, D152).
//!
//! All decoders return typed errors and never panic on untrusted input.

// Floating point is banned from consensus code (spec 05 §5.1, GOAL §2 item 11; also
// `clippy::float_arithmetic` in the workspace lints and `kd-consensus/tests/no_float.rs`).
#![deny(
    clippy::cast_precision_loss,
    clippy::float_cmp,
    clippy::float_cmp_const,
    clippy::lossy_float_literal
)]
#![forbid(unsafe_code)]

pub mod address;
pub mod authsig;
mod bip39_english;
pub mod encoding;
pub mod kdf;
pub mod kem;
pub mod merkle;
pub mod poseidon;
pub mod seed;
