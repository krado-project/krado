//! Single-thread phone diagnostic of consensus (Q128, D350) proofs on synthetic testkit fixtures.
use kd_alloc as _;

use std::time::Instant;

use kd_circuit::{StarkProver, StarkVerifier, testkit};

fn peak_rss_kib() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|n| n.parse::<u64>().ok())
        })
        .map_or_else(|| "null".into(), |n| n.to_string())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let n: usize = args.next().ok_or("expected 2 or 8")?.parse()?;
    if ![2, 8].contains(&n) || args.next().is_some() {
        return Err("expected exactly one argument: 2 or 8".into());
    }
    if std::env::var("RAYON_NUM_THREADS").as_deref() != Ok("1") {
        return Err("set RAYON_NUM_THREADS=1".into());
    }
    let t = Instant::now();
    let tx = testkit::honest(n, 1);
    let fixture_us = t.elapsed().as_micros();
    let t = Instant::now();
    let prover = StarkProver::new();
    let verifier = StarkVerifier::new();
    let setup_us = t.elapsed().as_micros();
    // Fresh process per shape; first invocation is cold within this process, second reuses
    // the AIR/analysis caches. Proof hiding uses the production OS RNG, not a seeded prover.
    for iteration in 0..2 {
        let t = Instant::now();
        let bytes = prover.prove_bytes(&tx.statement, &tx.witness)?;
        let prove_us = t.elapsed().as_micros();
        let prove_peak_rss_kib = peak_rss_kib();
        let t = Instant::now();
        verifier.verify_bytes(&tx.statement, &bytes)?;
        let verify_us = t.elapsed().as_micros();
        let mut bad = tx.statement.clone();
        bad.txid[0] ^= 1;
        if verifier.verify_bytes(&bad, &bytes).is_ok() {
            return Err("proof accepted for a changed transaction id".into());
        }
        // All strings here are fixed labels and all other values are integers/booleans/null.
        println!(
            "{{\"kind\":\"transaction_proof\",\"params\":\"q128::PARAMS\",\"fixture\":\"testkit::honest\",\"fixture_seed\":1,\"inputs\":{n},\"outputs\":2,\"threads\":1,\"iteration\":{iteration},\"fixture_us\":{fixture_us},\"setup_us\":{setup_us},\"prove_us\":{prove_us},\"proof_bytes\":{},\"verify_us\":{verify_us},\"verified\":true,\"changed_txid_rejected\":true,\"prove_process_peak_rss_kib\":{prove_peak_rss_kib},\"process_peak_rss_kib\":{}}}",
            bytes.len(),
            peak_rss_kib()
        );
    }
    Ok(())
}
