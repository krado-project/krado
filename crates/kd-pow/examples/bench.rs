//! RandomX v2 proof-of-work rate ([`Vm::pow`]: hash + commitment) in light
//! mode (one thread: the header verification cost) and fast mode (the
//! mining rate with `THREADS` threads, default 1).
//!
//! ```text
//! cargo run --release -p kd-pow --example bench [-- SECONDS_PER_MODE [THREADS]]
//! ```
//!
//! Dataset initialisation uses all cores. The inputs are 185-byte blobs (the
//! size of a serialized header) with a varying nonce.

// The release programs' allocator (mimalloc on musl, D188; nothing elsewhere).
use kd_alloc as _;

use std::sync::Arc;
use std::time::{Duration, Instant};

use kd_pow::{Cache, Dataset, Vm};

/// Blob size: a serialized block header is 183–186 bytes.
const BLOB_LEN: usize = 185;

/// Computes proof-of-work values of blobs with varying nonce (thread `t`
/// of `n` takes the nonces `≡ t mod n`) for about `duration`; returns
/// (values, elapsed).
fn run(vm: &Vm, duration: Duration, t: u64, n: u64) -> (u64, Duration) {
    let mut blob = [0u8; BLOB_LEN];
    let start = Instant::now();
    let mut count: u64 = 0;
    let mut nonce = t;
    let mut acc = 0u8;
    while start.elapsed() < duration {
        blob[BLOB_LEN - 8..].copy_from_slice(&nonce.to_le_bytes());
        acc ^= vm.pow(&blob)[0];
        nonce += n;
        count += 1;
    }
    std::hint::black_box(acc);
    (count, start.elapsed())
}

fn report(mode: &str, vm: &Vm, n: u64, elapsed: Duration) {
    let micros = elapsed.as_micros().max(1);
    // Integer rates with one decimal (no floating point in this workspace).
    let rate_x10 = u128::from(n) * 10_000_000 / micros;
    let per_hash_us = micros / u128::from(n.max(1));
    println!(
        "{mode}: {}.{} H/s, {}.{:03} ms per hash ({n} hashes in {} ms, v2={}, jit={}, hard_aes={})",
        rate_x10 / 10,
        rate_x10 % 10,
        per_hash_us / 1000,
        per_hash_us % 1000,
        elapsed.as_millis(),
        vm.is_v2(),
        vm.uses_jit(),
        vm.uses_hard_aes()
    );
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let secs: u64 = args.next().map_or(Ok(10), |s| s.parse())?;
    let mining_threads: usize = args.next().map_or(Ok(1), |s| s.parse())?;
    let duration = Duration::from_secs(secs);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let seed = [0x42u8; 32];

    let t = Instant::now();
    let cache = Arc::new(Cache::new(&seed)?);
    println!("cache init: {} ms", t.elapsed().as_millis());

    let light = Vm::light(Arc::clone(&cache))?;
    let (n, elapsed) = run(&light, duration, 0, 1);
    report("light mode, 1 thread", &light, n, elapsed);
    drop(light);

    let t = Instant::now();
    let dataset = Arc::new(Dataset::new(&cache, threads)?);
    println!(
        "dataset init ({threads} threads): {} ms",
        t.elapsed().as_millis()
    );
    drop(cache);

    let k = mining_threads.max(1);
    let results: Vec<(u64, Duration, Vm)> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..k)
            .map(|t| {
                let dataset = Arc::clone(&dataset);
                s.spawn(move || -> Result<_, kd_pow::Error> {
                    let vm = Vm::fast(dataset)?;
                    let (n, e) = run(&vm, duration, t as u64, k as u64);
                    Ok((n, e, vm))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("bench thread"))
            .collect::<Result<_, _>>()
    })?;
    let total: u64 = results.iter().map(|r| r.0).sum();
    let longest = results.iter().map(|r| r.1).max().unwrap_or_default();
    report(
        &format!("fast mode, {k} threads"),
        &results[0].2,
        total,
        longest,
    );
    Ok(())
}
