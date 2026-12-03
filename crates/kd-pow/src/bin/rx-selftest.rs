//! Stand-alone RandomX JIT self-test ([`kd_pow::selftest_cli`]).
//!
//! Hashes one known vector with the platform's RandomX v2 JIT
//! ([`kd_pow::jit_self_test`]: hash and commitment) and exits with status 0
//! if both are correct (or the platform has no usable JIT and the
//! interpreter is correct), 1 if they are wrong. A broken JIT may kill the
//! process (e.g. `SIGSEGV`, or an abort on a refused page-protection change
//! on hosts that forbid W^X transitions: systemd
//! `MemoryDenyWriteExecute=yes`, SELinux, PaX).
//!
//! The daemons do not need this binary: they run the same self-test on
//! their own executable (`kradod --rx-selftest`, [`kd_pow::probe_jit_self`])
//! at startup. It is kept for diagnostics and tests and is not shipped in
//! releases. The environment variable `KRADO_RANDOMX_JIT` is ignored here:
//! the point is to test the JIT itself.

use std::process::ExitCode;

fn main() -> ExitCode {
    ExitCode::from(u8::try_from(kd_pow::selftest_cli()).unwrap_or(1))
}
