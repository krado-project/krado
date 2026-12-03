//! The global allocator of krado's programs.
//!
//! The static Linux release binaries are built for `*-linux-musl` (D188). musl's allocator takes
//! a global lock and is much slower than glibc's under the multithreaded load of the provers
//! and the miner (`docs/benchmarks/musl.md`), so on musl targets the programs use mimalloc. On
//! every other target (glibc Linux, Windows, macOS) this crate does nothing and the system
//! allocator stays in place.
//!
//! A program opts in with `use kd_alloc as _;` in its `main.rs` (an unused dependency is not
//! linked).

#[cfg(target_env = "musl")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;
