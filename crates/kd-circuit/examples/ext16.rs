//! Microbenchmark of the degree-16 extension of KoalaBear (the Q128 challenge field) and a
//! phase profile of one Q128 proof.
//!
//! ```text
//! cargo run --release -p kd-circuit --example ext16 -- micro [N]
//! RAYON_NUM_THREADS=1 cargo run --release -p kd-circuit --example ext16 -- trace [n_in]
//! RAYON_NUM_THREADS=1 cargo run --release -p kd-circuit --example ext16 -- hash [seed]
//! ```
//!
//! `micro` times the scalar and packed extension operations (ns per operation, throughput over
//! independent operands) next to the schoolbook reference of p3-field (`binomial_mul`).
//! `trace` proves one statement with Plonky3's tracing spans printed on close (busy time).
//! `hash` prints the length and SHA-256 of seeded Q128 proofs (2→2 and 8→2); with one rayon
//! thread the whole proof is deterministic, so two builds that print the same hashes wrote the
//! same bytes.

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::float_arithmetic
)]

use kd_alloc as _;

use std::hint::black_box;
use std::time::Instant;

use kd_circuit::{StarkProver, StarkVerifier, q128, testkit};
use p3_field::extension::BinomialExtensionField;
use p3_field::{
    BasedVectorSpace, ExtensionField, Field, PackedFieldExtension, PackedValue,
    PrimeCharacteristicRing,
};
use p3_koala_bear::KoalaBear as F;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

type EF = BinomialExtensionField<F, 16>;
type PackedEf = <EF as ExtensionField<F>>::ExtensionPacking;
type Pf = <F as Field>::Packing;

/// The schoolbook product of p3-field (the generic path of patch 0010).
fn reference_mul(a: &EF, b: &EF) -> EF {
    let (a, b): (&[F; 16], &[F; 16]) = (
        a.as_basis_coefficients_slice().try_into().unwrap(),
        b.as_basis_coefficients_slice().try_into().unwrap(),
    );
    let mut r = [F::ZERO; 16];
    p3_field::extension::binomial_mul::<F, F, F, 16>(a, b, &mut r, F::from_u32(3));
    EF::from_basis_coefficients_slice(&r).unwrap()
}

fn time<T>(label: &str, ops: usize, mut f: impl FnMut() -> T) {
    black_box(f());
    let mut best = f64::MAX;
    for _ in 0..5 {
        let t = Instant::now();
        black_box(f());
        best = best.min(t.elapsed().as_secs_f64());
    }
    println!("{label:<34} {:>9.2} ns/op", best * 1e9 / ops as f64);
}

fn micro(n: usize) {
    let mut rng = StdRng::seed_from_u64(1);
    let a: Vec<EF> = (0..n).map(|_| rng.random()).collect();
    let b: Vec<EF> = (0..n).map(|_| rng.random()).collect();
    let s: Vec<F> = (0..n).map(|_| rng.random()).collect();
    let w = Pf::WIDTH;
    let pa: Vec<PackedEf> = a
        .chunks_exact(w)
        .map(|c| PackedEf::from_ext_fn(|i| c[i]))
        .collect();
    let pb: Vec<PackedEf> = b
        .chunks_exact(w)
        .map(|c| PackedEf::from_ext_fn(|i| c[i]))
        .collect();
    let ps: Vec<Pf> = s.chunks_exact(w).map(|c| *Pf::from_slice(c)).collect();
    println!("== ext16 micro, n = {n}, packing width {w}");
    time("scalar mul", n, || {
        a.iter().zip(&b).map(|(x, y)| *x * *y).collect::<Vec<_>>()
    });
    time("scalar mul (p3-field reference)", n, || {
        a.iter()
            .zip(&b)
            .map(|(x, y)| reference_mul(x, y))
            .collect::<Vec<_>>()
    });
    time("scalar square", n, || {
        a.iter().map(|x| x.square()).collect::<Vec<_>>()
    });
    time("scalar base mul", n, || {
        a.iter().zip(&s).map(|(x, y)| *x * *y).collect::<Vec<_>>()
    });
    time("scalar add", n, || {
        a.iter().zip(&b).map(|(x, y)| *x + *y).collect::<Vec<_>>()
    });
    time("scalar inverse", n / 16, || {
        a[..n / 16].iter().map(|x| x.inverse()).collect::<Vec<_>>()
    });
    time("scalar frobenius", n, || {
        a.iter()
            .map(p3_field::extension::HasFrobenius::frobenius)
            .collect::<Vec<_>>()
    });
    let m = pa.len();
    time("packed mul (per lane)", m * w, || {
        pa.iter().zip(&pb).map(|(x, y)| *x * *y).collect::<Vec<_>>()
    });
    time("packed square (per lane)", m * w, || {
        pa.iter().map(|x| x.square()).collect::<Vec<_>>()
    });
    time("packed base mul (per lane)", m * w, || {
        pa.iter().zip(&ps).map(|(x, y)| *x * *y).collect::<Vec<_>>()
    });
    time("packed x scalar-ext mul (per lane)", m * w, || {
        pa.iter().zip(&b).map(|(x, y)| *x * *y).collect::<Vec<_>>()
    });
}

fn trace(n_in: usize) {
    use tracing_subscriber::fmt::format::FmtSpan;
    let tx = testkit::honest(n_in, 1);
    let prover = StarkProver::with_params(q128::PARAMS);
    let verifier = StarkVerifier::with_params(q128::PARAMS);
    let bytes = prover.prove_bytes(&tx.statement, &tx.witness).unwrap();
    tracing_subscriber::fmt()
        .with_span_events(FmtSpan::CLOSE)
        .with_env_filter(std::env::var("KD_TRACE").unwrap_or_else(|_| "info".into()))
        .init();
    let t = Instant::now();
    let bytes2 = prover.prove_bytes(&tx.statement, &tx.witness).unwrap();
    println!("prove {:.1} ms", t.elapsed().as_secs_f64() * 1e3);
    let t = Instant::now();
    verifier.verify_bytes(&tx.statement, &bytes).unwrap();
    println!(
        "verify {:.2} ms ({} / {} bytes)",
        t.elapsed().as_secs_f64() * 1e3,
        bytes.len(),
        bytes2.len()
    );
}

fn hash(seed: u64) {
    use sha2::{Digest, Sha256};
    let prover = StarkProver::with_params(q128::PARAMS).insecure_seeded(seed);
    for n_in in [2, 8] {
        let tx = testkit::honest(n_in, seed);
        let bytes = prover.prove_bytes(&tx.statement, &tx.witness).unwrap();
        let digest: String = Sha256::digest(&bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        println!(
            "q128 {n_in}->2 seed {seed}: {} bytes sha256 {digest}",
            bytes.len()
        );
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_else(|| "micro".into());
    let arg = args.next().map(|v| v.parse::<usize>().unwrap());
    match cmd.as_str() {
        "micro" => micro(arg.unwrap_or(1 << 16)),
        "trace" => trace(arg.unwrap_or(2)),
        "hash" => hash(arg.map_or(199, |v| v as u64)),
        other => panic!("unknown command {other} (micro, trace or hash)"),
    }
}
