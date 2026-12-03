//! `kd-core` — protocol data types and canonical encodings (docs/architecture.md), and the
//! field-dependent derivations of keys, notes and channels (M1b).

// Floating point is banned from consensus code (spec 05 §5.1, GOAL §2 item 11; also
// `clippy::float_arithmetic` in the workspace lints and `kd-consensus/tests/no_float.rs`).
#![deny(
    clippy::cast_precision_loss,
    clippy::float_cmp,
    clippy::float_cmp_const,
    clippy::lossy_float_literal
)]

pub mod channel;
pub mod crypto;
pub mod datadir;
pub mod field;
pub mod ids;
pub mod keys;
pub mod note;
pub mod payee;
pub mod statement;
pub mod tree;
pub mod types;
pub mod wire;
pub mod witness;
