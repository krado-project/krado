//! `kd-pow` — RandomX proof of work with the krado configuration
//! (spec 05 §5.5, decisions D12, D39 and D133).
//!
//! The vendored upstream RandomX sources (`randomx/`, see `randomx/VERSION`)
//! are built statically by `build.rs`. The only change from upstream is the
//! Argon2 salt `"kradoRX\x01"` (`randomx-config.patch`). Every VM runs
//! RandomX **v2**; the proof-of-work value is the v2 commitment
//! `Blake2b-256(blob ‖ RandomX_v2(seed, blob))` ([`Vm::pow`], [`commitment`]).
//!
//! ```no_run
//! use std::sync::Arc;
//! # fn main() -> Result<(), kd_pow::Error> {
//! let cache = Arc::new(kd_pow::Cache::new(b"seed block id")?);
//! let vm = kd_pow::Vm::light(cache)?; // one VM per thread
//! let pow: [u8; 32] = vm.pow(b"serialized header"); // compared with the target
//! let hash: [u8; 32] = vm.hash(b"serialized header"); // the raw RandomX v2 hash
//! assert_eq!(pow, kd_pow::commitment(b"serialized header", &hash));
//! # Ok(()) }
//! ```
//!
//! See [`Cache`], [`Dataset`] and [`Vm`] for memory use and thread safety.
//! `unsafe` code is confined to the private `ffi` and `rx` modules.
//!
//! * Upstream test vectors (test-only build with the upstream salt):
//!   `cargo test -p kd-pow --features upstream-salt`
//! * Project vectors: `tests/vectors.json` (checked by `tests/project.rs`).
//! * Single-thread hash rate: `cargo run --release -p kd-pow --example bench`
//! * JIT self-test for W^X-restricted hosts, run by a daemon on its own
//!   executable (`<daemon> --rx-selftest`; see [`probe_jit_self`],
//!   [`run_selftest_if_requested`] and [`JitPolicy`]) or by the stand-alone
//!   `rx-selftest` binary.

// Floating point is banned from consensus code (spec 05 §5.1, GOAL §2 item 11; also
// `clippy::float_arithmetic` in the workspace lints and `kd-consensus/tests/no_float.rs`).
#![deny(
    clippy::cast_precision_loss,
    clippy::float_cmp,
    clippy::float_cmp_const,
    clippy::lossy_float_literal
)]

#[allow(unsafe_code)]
mod ffi;
#[allow(unsafe_code)]
mod rx;
mod seed;

pub use rx::{
    Cache, Dataset, Error, HASH_SIZE, JIT_ENV, JitPolicy, MAX_SEED_LEN, Result, SELFTEST_ARG,
    SelfTest, Vm, commitment, force_jit_off, jit_self_test, probe_jit, probe_jit_self,
    run_selftest_if_requested, selftest_cli,
};
pub use seed::{RX_EPOCH, RX_LAG, rx_key, seed_height};

/// `true` iff the crate was built with the test-only `upstream-salt` feature,
/// i.e. it computes upstream (Monero) RandomX hashes, **not** krado ones.
pub const UPSTREAM_SALT: bool = cfg!(feature = "upstream-salt");

/// The Argon2 salt compiled into RandomX (`RANDOMX_ARGON_SALT`).
pub const ARGON_SALT: &[u8] = if UPSTREAM_SALT {
    b"RandomX\x03"
} else {
    b"kradoRX\x01"
};
