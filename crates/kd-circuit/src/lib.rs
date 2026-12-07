//! `kd-circuit` — the v1 transaction circuit (spec 04 §4.2) and its STARK (spec 04 §4.1) on
//! Plonky3 0.9.0-rc.2: one AIR for the shapes 2→2 and 8→2, hiding FRI over Poseidon1 Merkle
//! commitments (D191; Plonky3 0.9.0-rc.2, D47), proven-soundness parameters (D6, D44).
//!
//! * [`StarkProver`] implements `kd_core::witness::TxProver` (`system_id` 1).
//! * [`StarkVerifier`] implements `kd_consensus::state::ProofVerifier`.
//! * Both use the [`q128`] geometry since D350: 128-bit quantum soundness, challenge field of
//!   degree 16, 13-element digests, [`q128::PARAMS`]; proofs are [`q128::Q128Proof`].
//! * [`config`] and [`v1`]: the former V1 geometry (quintic challenge field, 12-element digests,
//!   D45), kept as a benchmark baseline (the epoch leaves verify Q128 proofs); reachable from
//!   no node interface.
//!
//! Layout and parameters: `docs/benchmarks/circuit-params.md`.

// Floating point is banned from consensus code (spec 05 §5.1, GOAL §2 item 11; also
// `clippy::float_arithmetic` in the workspace lints and `kd-consensus/tests/no_float.rs`).
#![deny(
    clippy::cast_precision_loss,
    clippy::float_cmp,
    clippy::float_cmp_const,
    clippy::lossy_float_literal
)]

pub mod air;
pub mod codec;
pub mod config;
pub mod error;
pub mod layout;
pub mod poseidon;
pub mod q128;
mod stark;
#[doc(hidden)]
pub mod testkit;
pub mod trace;
pub mod v1;
pub mod witness;

#[cfg(test)]
mod tests;

pub use config::ProofParams;
pub use error::{CircuitError, VerifyError};
pub use stark::{
    Analysis, CachedAir, EpochProofVerifier, ShapeAir, StarkProver, StarkVerifier, air_layout,
};
