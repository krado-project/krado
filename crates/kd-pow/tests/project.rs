//! Tests of the project configuration (salt `"kradoRX\x01"`, RandomX v2,
//! the commitment as proof-of-work value).
//!
//! `tests/vectors.json` holds our own RandomX v2 test vectors (`hash` =
//! RandomX v2, `pow` = the commitment). Regenerate it
//! (only if the configuration deliberately changes) with
//!
//! ```text
//! cargo test -p kd-pow --test project -- --ignored regenerate_vectors
//! ```
//!
//! The fast-mode test allocates the ~2 GiB dataset.

#![cfg(not(feature = "upstream-salt"))]

mod common;

use std::sync::Arc;

use common::{from_hex, to_hex, upstream_vectors};
use kd_pow::{Cache, Dataset, Vm};
use serde_json::{Value, json};

const VECTORS_JSON: &str = include_str!("vectors.json");

/// Seeds and inputs of the committed vectors.
fn vector_inputs() -> Vec<(Vec<u8>, Vec<u8>)> {
    let zero_seed = vec![0u8; 32];
    let counting_seed: Vec<u8> = (0u8..32).collect();
    vec![
        (zero_seed.clone(), Vec::new()),
        (zero_seed, b"This is a test".to_vec()),
        (counting_seed.clone(), (0u8..80).collect()),
        (counting_seed, vec![0xff]),
        (b"test key 000".to_vec(), b"This is a test".to_vec()),
    ]
}

/// A committed vector: seed, input, RandomX v2 hash, proof-of-work value.
type Committed = (Vec<u8>, Vec<u8>, String, String);

/// Parses `tests/vectors.json`.
fn committed_vectors() -> Vec<Committed> {
    let doc: Value = serde_json::from_str(VECTORS_JSON).expect("vectors.json is JSON");
    assert_eq!(doc["salt_hex"], to_hex(kd_pow::ARGON_SALT));
    assert_eq!(doc["algorithm"], "RandomX v2");
    doc["vectors"]
        .as_array()
        .expect("vectors array")
        .iter()
        .map(|v| {
            let field = |k: &str| v[k].as_str().expect("hex string").to_owned();
            (
                from_hex(&field("seed")),
                from_hex(&field("input")),
                field("hash"),
                field("pow"),
            )
        })
        .collect()
}

fn light_vm(seed: &[u8]) -> Vm {
    Vm::light(Arc::new(Cache::new(seed).expect("cache"))).expect("vm")
}

/// Light-mode hashes of `(seed, input)` pairs, one cache per distinct seed.
fn light_hashes(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<[u8; 32]> {
    let mut current: Option<(&[u8], Vm)> = None;
    pairs
        .iter()
        .map(|(seed, input)| {
            if current.as_ref().is_none_or(|(s, _)| *s != seed.as_slice()) {
                current = Some((seed, light_vm(seed)));
            }
            current.as_ref().expect("vm").1.hash(input)
        })
        .collect()
}

#[test]
fn built_with_project_salt() {
    const { assert!(!kd_pow::UPSTREAM_SALT) };
    assert_eq!(kd_pow::ARGON_SALT, b"kradoRX\x01");
    assert_eq!(kd_pow::ARGON_SALT.len(), 8);
}

/// The light-mode RandomX **v1** hash of the first vector (seed `0^32`, empty
/// input) with the project salt, as committed before D133 (RandomX v1.2.3).
const V1_HASH_OF_FIRST_VECTOR: &str =
    "a15253a667b0c97f8b3561e6945566f6125f2656718c7a791b0a8585bbba356c";

#[test]
fn vms_run_randomx_v2() {
    let vm = light_vm(&[0u8; 32]);
    assert!(vm.is_v2());
    let hash = vm.hash(b"");
    assert_ne!(to_hex(&hash), V1_HASH_OF_FIRST_VECTOR, "v1 hash");
    assert_eq!(vm.pow(b""), kd_pow::commitment(b"", &hash));
    assert_ne!(vm.pow(b""), hash);
    let off = Vm::light_with(
        Arc::new(Cache::new_with(&[0u8; 32], kd_pow::JitPolicy::Off).expect("cache")),
        kd_pow::JitPolicy::Off,
    )
    .expect("vm");
    assert!(off.is_v2() && !off.uses_jit());
    assert_eq!(off.hash(b""), hash);
}

#[test]
fn commitment_is_blake2b_of_input_and_hash() {
    use blake2::Digest;
    type Blake2b256 = blake2::Blake2b<blake2::digest::consts::U32>;
    let vm = light_vm(&[3u8; 32]);
    for input in [&b""[..], b"x", &[0x5au8; 186][..]] {
        let hash = vm.hash(input);
        let mut h = Blake2b256::new();
        h.update(input);
        h.update(hash);
        // Independent Blake2b (RustCrypto) of input ‖ hash.
        assert_eq!(
            &kd_pow::commitment(input, &hash)[..],
            h.finalize().as_slice()
        );
        assert_eq!(vm.pow(input), kd_pow::commitment(input, &hash));
    }
    let h = [7u8; 32];
    assert_ne!(kd_pow::commitment(b"a", &h), kd_pow::commitment(b"b", &h));
    assert_ne!(
        kd_pow::commitment(b"a", &h),
        kd_pow::commitment(b"a", &[8u8; 32])
    );
}

#[test]
fn hashes_differ_from_upstream_vectors() {
    let vectors = upstream_vectors();
    let pairs: Vec<_> = vectors
        .iter()
        .map(|v| (v.key.clone(), v.input.clone()))
        .collect();
    for (v, hash) in vectors.iter().zip(light_hashes(&pairs)) {
        assert_ne!(
            to_hex(&hash),
            v.hash,
            "vector {} must differ from upstream",
            v.name
        );
    }
}

#[test]
fn committed_vectors_match() {
    let committed = committed_vectors();
    assert_eq!(committed.len(), 5);
    let pairs: Vec<_> = committed
        .iter()
        .map(|(s, i, _, _)| (s.clone(), i.clone()))
        .collect();
    assert_eq!(pairs, vector_inputs(), "vectors.json inputs");
    for ((seed, input, expected, expected_pow), hash) in committed.iter().zip(light_hashes(&pairs))
    {
        assert_eq!(
            &to_hex(&hash),
            expected,
            "seed {} input {}",
            to_hex(seed),
            to_hex(input)
        );
        assert_eq!(
            &to_hex(&kd_pow::commitment(input, &hash)),
            expected_pow,
            "pow of seed {} input {}",
            to_hex(seed),
            to_hex(input)
        );
    }
    assert_ne!(committed[0].2, V1_HASH_OF_FIRST_VECTOR);
}

#[test]
fn deterministic() {
    let seed = [7u8; 32];
    let vm1 = light_vm(&seed);
    let vm2 = light_vm(&seed);
    let a = vm1.hash(b"block header");
    assert_eq!(a, vm1.hash(b"block header"), "same VM, repeated");
    assert_eq!(a, vm2.hash(b"block header"), "independent cache and VM");
    assert_ne!(a, vm1.hash(b"block headeR"), "different input");
    assert_ne!(
        a,
        light_vm(&[8u8; 32]).hash(b"block header"),
        "different seed"
    );
    // Interleaving with other inputs does not affect the result.
    let _ = vm1.hash(&[0u8; 1000]);
    assert_eq!(a, vm1.hash(b"block header"));
}

#[test]
fn vms_share_cache_across_threads() {
    let cache = Arc::new(Cache::new(&[9u8; 32]).expect("cache"));
    let expected = Vm::light(Arc::clone(&cache)).expect("vm").hash(b"x");
    let handles: Vec<_> = (0..4)
        .map(|_| {
            let cache = Arc::clone(&cache);
            std::thread::spawn(move || Vm::light(cache).expect("vm").hash(b"x"))
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().expect("thread"), expected);
    }
}

#[test]
#[ignore = "heavy: allocates the ~2 GiB RandomX dataset; run with --ignored (docs/testing.md)"]
fn light_mode_equals_fast_mode() {
    let seed: Vec<u8> = (0u8..32).collect();
    let cache = Arc::new(Cache::new(&seed).expect("cache"));
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let dataset = Arc::new(Dataset::new(&cache, threads).expect("dataset"));
    let light = Vm::light(cache).expect("light vm");
    let fast = Vm::fast(dataset).expect("fast vm");
    assert!(!light.is_fast());
    assert!(fast.is_fast());

    let mut inputs: Vec<Vec<u8>> = vec![Vec::new(), b"This is a test".to_vec(), vec![0xff]];
    inputs.extend((0u8..8).map(|i| vec![i; 76 + usize::from(i)]));
    for input in &inputs {
        assert_eq!(
            light.hash(input),
            fast.hash(input),
            "input {}",
            to_hex(input)
        );
    }
    // And against the committed vectors for this seed.
    for (s, input, expected, expected_pow) in committed_vectors() {
        if s == seed {
            assert_eq!(to_hex(&fast.hash(&input)), expected);
            assert_eq!(to_hex(&fast.pow(&input)), expected_pow);
        }
    }
}

/// Writes `tests/vectors.json` from the current build.
#[test]
#[ignore = "regenerates tests/vectors.json"]
fn regenerate_vectors() {
    let pairs = vector_inputs();
    let vectors: Vec<Value> = pairs
        .iter()
        .zip(light_hashes(&pairs))
        .map(|((seed, input), hash)| {
            json!({
                "seed": to_hex(seed),
                "input": to_hex(input),
                "hash": to_hex(&hash),
                "pow": to_hex(&kd_pow::commitment(input, &hash)),
            })
        })
        .collect();
    let doc = json!({
        "description": "RandomX v2 with the krado configuration (spec 05 §5.5, D133): upstream RandomX master a901d5b (v2.0.1 plus later fixes), RANDOMX_FLAG_V2, RANDOMX_ARGON_SALT = \"kradoRX\\x01\". hash = RandomX_v2(seed, input); pow = randomx_calculate_commitment(input, hash) = Blake2b-256(input || hash), the proof-of-work value compared with the target; all fields hex.",
        "algorithm": "RandomX v2",
        "randomx": "master a901d5bff16517ecf5c98c92c233e8480e259fc4 (after v2.0.1)",
        "salt_hex": to_hex(kd_pow::ARGON_SALT),
        "vectors": vectors,
    });
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/vectors.json");
    let text = serde_json::to_string_pretty(&doc).expect("json") + "\n";
    std::fs::write(path, text).expect("write vectors.json");
}
