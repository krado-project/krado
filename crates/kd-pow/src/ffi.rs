//! Minimal hand-written bindings to the vendored RandomX C API
//! (`randomx/src/randomx.h`). Only the functions used by the safe wrapper in
//! [`crate::rx`] are declared. Do not use these directly.

#![allow(non_camel_case_types)]

use std::ffi::{c_int, c_ulong, c_void};

/// `RANDOMX_HASH_SIZE`.
pub const RANDOMX_HASH_SIZE: usize = 32;

/// `randomx_flags` (a C enum, passed as `int`).
pub type randomx_flags = c_int;

pub const RANDOMX_FLAG_HARD_AES: randomx_flags = 2;
pub const RANDOMX_FLAG_FULL_MEM: randomx_flags = 4;
pub const RANDOMX_FLAG_JIT: randomx_flags = 8;
pub const RANDOMX_FLAG_SECURE: randomx_flags = 16;
/// Selects the RandomX v2 algorithm for a VM (`randomx_create_vm`); caches
/// and datasets do not depend on it.
pub const RANDOMX_FLAG_V2: randomx_flags = 128;

/// Opaque `randomx_cache`.
#[repr(C)]
pub struct randomx_cache {
    _private: [u8; 0],
}

/// Opaque `randomx_dataset`.
#[repr(C)]
pub struct randomx_dataset {
    _private: [u8; 0],
}

/// Opaque `randomx_vm`.
#[repr(C)]
pub struct randomx_vm {
    _private: [u8; 0],
}

unsafe extern "C" {
    /// Recommended flags for the current machine (never includes
    /// `LARGE_PAGES`, `FULL_MEM` or — except on OpenBSD — `SECURE`).
    pub safe fn randomx_get_flags() -> randomx_flags;

    /// Returns NULL on allocation failure or unsupported flags.
    pub fn randomx_alloc_cache(flags: randomx_flags) -> *mut randomx_cache;
    pub fn randomx_release_cache(cache: *mut randomx_cache);

    /// Returns NULL on allocation failure.
    pub fn randomx_alloc_dataset(flags: randomx_flags) -> *mut randomx_dataset;
    pub safe fn randomx_dataset_item_count() -> c_ulong;
    pub fn randomx_init_dataset(
        dataset: *mut randomx_dataset,
        cache: *mut randomx_cache,
        start_item: c_ulong,
        item_count: c_ulong,
    );
    pub fn randomx_release_dataset(dataset: *mut randomx_dataset);

    /// Returns NULL on failure.
    pub fn randomx_create_vm(
        flags: randomx_flags,
        cache: *mut randomx_cache,
        dataset: *mut randomx_dataset,
    ) -> *mut randomx_vm;
    pub fn randomx_destroy_vm(machine: *mut randomx_vm);

    /// `Blake2b-256(input ‖ hash_in)` into `com_out` (RandomX v2 commitment).
    pub fn randomx_calculate_commitment(
        input: *const c_void,
        input_size: usize,
        hash_in: *const c_void,
        com_out: *mut c_void,
    );
}

// The two functions of the API used here that can throw a C++ exception:
// `randomx_init_cache` (`std::bad_alloc` from its `std::string` key copy and
// the `std::vector` of reciprocals) and `randomx_calculate_hash`
// (`std::runtime_error` when a secure-mode JIT VM cannot switch its code
// pages between writable and executable, upstream #359). Every other one
// catches internally or does not allocate. An exception unwinding through an
// `extern "C"` declaration is undefined behaviour, so these are declared
// `"C-unwind"`; the callers (`rx::Cache::with_flags`, `rx::Vm::hash`) turn
// any unwind into an abort at the boundary.
unsafe extern "C-unwind" {
    pub fn randomx_init_cache(cache: *mut randomx_cache, key: *const c_void, key_size: usize);
    pub fn randomx_calculate_hash(
        machine: *mut randomx_vm,
        input: *const c_void,
        input_size: usize,
        output: *mut c_void,
    );
}
