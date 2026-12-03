//! Bounded, single-thread, light-only phone diagnostic. Never allocates a dataset.
use kd_alloc as _;

use std::sync::Arc;
use std::time::{Duration, Instant};

use kd_pow::{Cache, Vm};
use serde_json::{Value, json};

fn from_hex(s: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| Ok(u8::from_str_radix(&s[i..i + 2], 16)?))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn vectors() -> Result<Value, Box<dyn std::error::Error>> {
    let doc: Value = serde_json::from_str(include_str!("../tests/vectors.json"))?;
    if kd_pow::UPSTREAM_SALT || doc["salt_hex"] != hex(kd_pow::ARGON_SALT) {
        return Err("not built with the project salt".into());
    }
    let mut results = Vec::new();
    // Each cache is dropped before the next: at most one ~256 MiB cache.
    for vector in doc["vectors"].as_array().ok_or("vectors array")? {
        let field = |name: &str| vector[name].as_str().ok_or("vector field");
        let seed = from_hex(field("seed")?)?;
        let input = from_hex(field("input")?)?;
        let vm = Vm::light(Arc::new(Cache::new(&seed)?))?;
        let hash = vm.hash(&input);
        let pow = vm.pow(&input);
        let ok = vm.is_v2() && hex(&hash) == field("hash")? && hex(&pow) == field("pow")?;
        results.push(json!({"ok": ok, "v2": vm.is_v2(), "jit": vm.uses_jit(),
            "hard_aes": vm.uses_hard_aes(), "hash": hex(&hash), "pow": hex(&pow)}));
        if !ok {
            return Err("committed RandomX vector mismatch".into());
        }
    }
    Ok(json!({"kind": "randomx_vectors", "vectors": results}))
}

fn rate(seconds: u64) -> Result<Value, Box<dyn std::error::Error>> {
    if !(1..=30).contains(&seconds) {
        return Err("seconds must be 1..30".into());
    }
    let t = Instant::now();
    let cache = Arc::new(Cache::new(&[0x42; 32])?);
    let cache_us = t.elapsed().as_micros();
    let t = Instant::now();
    let vm = Vm::light(cache)?;
    let vm_us = t.elapsed().as_micros();
    // Header-sized synthetic blobs; unique nonces bypass any repeated-input memoization.
    let mut blob = [0u8; 185];
    let t = Instant::now();
    std::hint::black_box(vm.pow(&blob));
    let first_hash_us = t.elapsed().as_micros();
    let t = Instant::now();
    let mut count = 0u64;
    while t.elapsed() < Duration::from_secs(seconds) {
        count += 1;
        blob[177..].copy_from_slice(&count.to_le_bytes());
        std::hint::black_box(vm.pow(&blob));
    }
    let elapsed_us = t.elapsed().as_micros();
    Ok(
        json!({"kind": "randomx_light_rate", "threads": 1, "blob_bytes": 185,
        "v2": vm.is_v2(), "jit": vm.uses_jit(), "hard_aes": vm.uses_hard_aes(),
        "cache_init_us": cache_us, "vm_init_us": vm_us, "first_hash_us": first_hash_us,
        "warm_hashes": count, "warm_elapsed_us": elapsed_us,
        "warm_hashes_per_second_x1000": u128::from(count) * 1_000_000_000 / elapsed_us.max(1),
        "measurement": "Vm::pow hash+commitment; synthetic header-sized blobs, no networking or full header validation"}),
    )
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().ok_or("expected vectors or light [seconds]")?;
    let out = match cmd.as_str() {
        "vectors" => vectors()?,
        "light" => rate(args.next().map_or(Ok(10), |s| s.parse())?)?,
        _ => return Err("expected vectors or light [seconds]".into()),
    };
    if args.next().is_some() {
        return Err("too many arguments".into());
    }
    println!("{out}");
    Ok(())
}
