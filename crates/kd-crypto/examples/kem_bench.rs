//! X-Wing decapsulation rate: the cost of a wallet's first-contact trial decapsulation, one per
//! output and watched subaddress (`crates/kd-wallet/src/scan.rs`), with the key expanded once
//! (`XWingDecapsKey`), as the scanner does.
//!
//! ```text
//! cargo run --release -p kd-crypto --example kem_bench [-- SECONDS [THREADS]]
//! ```
//!
//! Each of `THREADS` threads (default 1; the wallet scans on one) decapsulates 64 ciphertexts
//! in turn for `SECONDS` (default 5); the total rate is printed.

// The release programs' allocator (mimalloc on musl, D188; nothing elsewhere).
use kd_alloc as _;

use std::time::{Duration, Instant};

use kd_crypto::kem::{XWingCiphertext, XWingDecapsKey, XWingSecretKey};

fn worker(dk: &XWingDecapsKey, cts: &[XWingCiphertext], duration: Duration) -> u64 {
    let start = Instant::now();
    let mut count: u64 = 0;
    let mut acc = 0u8;
    while start.elapsed() < duration {
        for ct in cts {
            if let Ok(ss) = dk.decapsulate(ct) {
                acc ^= ss.as_bytes()[0];
            }
            count += 1;
        }
    }
    std::hint::black_box(acc);
    count
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let secs: u64 = args.next().map_or(Ok(5), |s| s.parse())?;
    let threads: u64 = args.next().map_or(Ok(1), |s| s.parse())?;
    let (dk, pk) = XWingSecretKey::from_seed([7; 32]).expand()?;
    let cts = (0u8..64)
        .map(|i| Ok(pk.encapsulate_derand(&[i; 64])?.0))
        .collect::<Result<Vec<_>, kd_crypto::kem::KemError>>()?;
    let duration = Duration::from_secs(secs);
    let start = Instant::now();
    let total: u64 = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| s.spawn(|| worker(&dk, &cts, duration)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap_or(0)).sum()
    });
    let micros = start.elapsed().as_micros().max(1);
    // Integer rate with one decimal (no floating point in this workspace).
    let rate_x10 = u128::from(total) * 10_000_000 / micros;
    println!(
        "X-Wing decapsulation: {}.{} /s with {threads} thread(s) ({total} in {} ms)",
        rate_x10 / 10,
        rate_x10 % 10,
        micros / 1000
    );
    Ok(())
}
