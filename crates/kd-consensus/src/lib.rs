//! `kd-consensus` — consensus rules (spec 05). Pure, deterministic, integer-only.

// Floating point is banned from consensus code (spec 05 §5.1, GOAL §2 item 11; also
// `clippy::float_arithmetic` in the workspace lints and `kd-consensus/tests/no_float.rs`).
#![deny(
    clippy::cast_precision_loss,
    clippy::float_cmp,
    clippy::float_cmp_const,
    clippy::lossy_float_literal
)]

pub mod asert;
pub mod cbq;
pub mod crypto;
pub mod econ;
pub mod imt;
pub mod packing;
pub mod params;
pub mod payee;
pub mod reward;
pub mod sigma;
pub mod state;
pub mod time;
pub mod weight;
pub mod window;
