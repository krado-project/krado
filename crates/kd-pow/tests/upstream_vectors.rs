//! Official upstream RandomX v2 test vectors (hashes and the commitment),
//! checked against a build with the upstream salt. Run with:
//!
//! ```text
//! cargo test -p kd-pow --features upstream-salt
//! ```
//!
//! This proves that the vendored sources and the FFI/wrapper compute genuine
//! RandomX v2 and its commitment; the default (project-salt) build differs
//! only in the salt.

#![cfg(feature = "upstream-salt")]

mod common;

use std::sync::Arc;

use common::{UPSTREAM_COMMITMENT_A, to_hex, upstream_vectors};
use kd_pow::{Cache, Dataset, Vm};

#[test]
fn built_with_upstream_salt() {
    const { assert!(kd_pow::UPSTREAM_SALT) };
    assert_eq!(kd_pow::ARGON_SALT, b"RandomX\x03");
}

#[test]
fn light_mode_matches_upstream_vectors() {
    let vectors = upstream_vectors();
    assert_eq!(vectors.len(), 5);
    let mut current: Option<(Vec<u8>, Vm)> = None;
    for v in &vectors {
        if current.as_ref().is_none_or(|(k, _)| *k != v.key) {
            let cache = Arc::new(Cache::new(&v.key).expect("cache"));
            current = Some((v.key.clone(), Vm::light(cache).expect("vm")));
        }
        let (_, vm) = current.as_ref().expect("vm");
        assert!(vm.is_v2());
        assert_eq!(
            to_hex(&vm.hash(&v.input)),
            v.hash,
            "upstream vector {}",
            v.name
        );
    }
}

#[test]
fn commitment_matches_upstream() {
    let v = &upstream_vectors()[0];
    let vm = Vm::light(Arc::new(Cache::new(&v.key).expect("cache"))).expect("vm");
    assert_eq!(to_hex(&vm.pow(&v.input)), UPSTREAM_COMMITMENT_A);
    let hash = vm.hash(&v.input);
    assert_eq!(
        to_hex(&kd_pow::commitment(&v.input, &hash)),
        UPSTREAM_COMMITMENT_A
    );
}

#[test]
fn self_test_uses_upstream_vector() {
    assert!(kd_pow::jit_self_test().is_ok());
}

#[test]
#[ignore = "heavy: allocates the ~2 GiB RandomX dataset; run with --ignored (docs/testing.md)"]
fn fast_mode_matches_upstream_vectors() {
    let vectors = upstream_vectors();
    let key = b"test key 000";
    let cache = Cache::new(key).expect("cache");
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let dataset = Arc::new(Dataset::new(&cache, threads).expect("dataset"));
    drop(cache);
    let vm = Vm::fast(dataset).expect("vm");
    assert!(vm.is_fast());
    let mut checked = 0;
    for v in vectors.iter().filter(|v| v.key == key) {
        assert_eq!(
            to_hex(&vm.hash(&v.input)),
            v.hash,
            "upstream vector {} (fast)",
            v.name
        );
        checked += 1;
    }
    assert_eq!(checked, 3);
}
