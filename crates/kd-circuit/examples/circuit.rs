//! Parameter report and benchmark of the transaction circuit.
//!
//! ```text
//! cargo run --release -p kd-circuit --example circuit -- <info|bench> [--profile v1|q128]
//!     [--n-in 2|8] [--log-blowup N] [--queries N] [--pow N] [--arity N] [--final-poly N]
//!     [--cap N] [--merged 0|1] [--prove-iters N] [--verify-iters N] [--seed N]
//! ```
//!
//! Threads: `RAYON_NUM_THREADS=1` for single-threaded proving. Without parameter options the
//! parameters of the profile are used: `kd_circuit::q128::PARAMS` (`--profile q128`, default:
//! the consensus proof system since D350, `StarkProver` / `StarkVerifier`,
//! `docs/benchmarks/q128.md`) or `ProofParams::V1` (`--profile v1`: the V1 baseline,
//! `kd_circuit::v1`); parameter options override them, in any order.

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::float_arithmetic
)]

// The release programs' allocator (mimalloc on musl, D188; nothing elsewhere).
use kd_alloc as _;

use std::time::{Duration, Instant};

use kd_circuit::codec::{self, encoded_len};
use kd_circuit::config::{GEOMETRY, Geometry};
use kd_circuit::layout::{self, TRACE_WIDTH};
use kd_circuit::q128;
use kd_circuit::v1::{V1Prover, V1Verifier};
use kd_circuit::{ProofParams, ShapeAir, StarkProver, StarkVerifier, VerifyError, testkit};
use kd_core::statement::TxStatement;

/// The proof profile under test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Profile {
    /// The V1 baseline `ProofParams::V1` (`kd_circuit::v1`).
    V1,
    /// The consensus profile `kd_circuit::q128` (D350).
    Q128,
}

impl Profile {
    fn params(self) -> ProofParams {
        match self {
            Self::V1 => ProofParams::V1,
            Self::Q128 => q128::PARAMS,
        }
    }

    fn geometry(self) -> Geometry {
        match self {
            Self::V1 => GEOMETRY,
            Self::Q128 => q128::GEOMETRY,
        }
    }
}

struct Cli {
    cmd: String,
    profile: Profile,
    n_in: usize,
    p: ProofParams,
    prove_iters: usize,
    verify_iters: usize,
    seed: u64,
}

fn parse() -> Cli {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().unwrap_or_else(|| "info".into());
    let mut profile = Profile::Q128;
    let (mut n_in, mut prove_iters, mut verify_iters, mut seed) = (2, 5, 50, 1);
    let mut overrides = Vec::new();
    while let Some(a) = args.next() {
        let v = args.next().unwrap_or_else(|| panic!("{a} needs a value"));
        if a == "--profile" {
            profile = match v.as_str() {
                "v1" => Profile::V1,
                "q128" => Profile::Q128,
                other => panic!("unknown profile {other} (v1 or q128)"),
            };
            continue;
        }
        let v: usize = v.parse().unwrap_or_else(|_| panic!("{a} needs a number"));
        match a.as_str() {
            "--n-in" => n_in = v,
            "--prove-iters" => prove_iters = v,
            "--verify-iters" => verify_iters = v,
            "--seed" => seed = v as u64,
            _ => overrides.push((a, v)),
        }
    }
    let mut p = profile.params();
    for (a, v) in overrides {
        match a.as_str() {
            "--log-blowup" => p.log_blowup = v,
            "--queries" => p.num_queries = v,
            "--pow" => p.query_pow_bits = v,
            "--arity" => p.max_log_arity = v,
            "--final-poly" => p.log_final_poly_len = [v, v],
            "--cap" => p.cap_height = v,
            "--merged" => p.randomizer_in_quotient = v != 0,
            other => panic!("unknown argument {other}"),
        }
    }
    Cli {
        cmd,
        profile,
        n_in,
        p,
        prove_iters,
        verify_iters,
        seed,
    }
}

/// The prover of the profile.
enum Prover {
    V1(V1Prover),
    Q128(StarkProver),
}

impl Prover {
    fn new(cli: &Cli) -> Self {
        match cli.profile {
            Profile::V1 => Self::V1(V1Prover::with_params(cli.p)),
            Profile::Q128 => Self::Q128(StarkProver::with_params(cli.p)),
        }
    }

    fn shape(&self, n_in: usize) -> &ShapeAir {
        match self {
            Self::V1(p) => p.shape(n_in),
            Self::Q128(p) => p.shape(n_in),
        }
        .expect("shape 2 or 8")
    }

    fn prove(&self, tx: &testkit::Tx) -> Vec<u8> {
        match self {
            Self::V1(p) => p.prove_bytes(&tx.statement, &tx.witness),
            Self::Q128(p) => p.prove_bytes(&tx.statement, &tx.witness),
        }
        .expect("prove")
    }
}

/// The verifier of the profile.
enum Verifier {
    V1(V1Verifier),
    Q128(StarkVerifier),
}

impl Verifier {
    fn new(cli: &Cli) -> Self {
        match cli.profile {
            Profile::V1 => Self::V1(V1Verifier::with_params(cli.p)),
            Profile::Q128 => Self::Q128(StarkVerifier::with_params(cli.p)),
        }
    }

    fn verify(&self, s: &TxStatement, bytes: &[u8]) -> Result<(), VerifyError> {
        match self {
            Self::V1(v) => v.verify_bytes(s, bytes),
            Self::Q128(v) => v.verify_bytes(s, bytes),
        }
    }
}

/// Runs `$body` with `$proof` (the decoded proof bytes) and `$config` (the configuration of
/// the shape) of the profile's own types.
macro_rules! with_proof {
    ($cli:expr, $bytes:expr, |$proof:ident, $config:ident| $body:block) => {
        match $cli.profile {
            Profile::V1 => {
                let $proof = codec::decode($bytes).expect("decode");
                let $config = $cli
                    .p
                    .config($cli.n_in, &mut rand::SeedableRng::seed_from_u64(0));
                $body
            }
            Profile::Q128 => {
                let $proof: q128::Q128Proof = codec::decode_as($bytes).expect("decode");
                let $config =
                    q128::config(&$cli.p, $cli.n_in, &mut rand::SeedableRng::seed_from_u64(0));
                $body
            }
        }
    };
}

fn info(cli: &Cli) {
    let prover = Prover::new(cli);
    let shape = prover.shape(cli.n_in);
    let air = shape.air();
    let p = &cli.p;
    let g = cli.profile.geometry();
    let (sp, proven, report) = match cli.profile {
        Profile::V1 => p.soundness(air),
        Profile::Q128 => p.soundness_for::<q128::Challenge>(air, &g),
    };
    let a = shape.analysis();
    let n = air.height();
    let width = TRACE_WIDTH + g.random_codewords;
    let chunks = sp.num_quotient_chunks;
    let batched = g.batched_polys(chunks);
    println!(
        "== shape {} -> 2{}",
        cli.n_in,
        match cli.profile {
            Profile::V1 => " (profile v1, baseline)",
            Profile::Q128 => " (profile q128, consensus)",
        }
    );
    println!(
        "trace rows N               {n} ({} used), committed with zk: {}",
        layout::used_rows(cli.n_in),
        2 * n
    );
    println!(
        "main columns               {TRACE_WIDTH} (+{} hiding random columns)",
        g.random_codewords
    );
    {
        use p3_air::BaseAir;
        let per = air.periodic_columns();
        println!(
            "periodic (uncommitted)     {} (sum of periods {}: in-circuit verifier Horner work)",
            per.len(),
            per.iter().map(Vec::len).sum::<usize>()
        );
    }
    println!("public values              {}", layout::pv::len(cli.n_in));
    println!(
        "constraints                {} (max degree {}; zk quotient sized for {})",
        a.constraints,
        a.degree,
        a.degree + 1
    );
    println!("quotient chunks            {chunks}");
    println!(
        "batched polynomials        {batched} (p3-security: {})",
        sp.num_batched_functions
    );
    println!(
        "log_blowup / queries       {} / {}",
        p.log_blowup, p.num_queries
    );
    println!(
        "grinding query/batch/fold/ood {}/{}/{}/{}",
        p.query_pow_bits, p.batch_pow_bits, p.commit_pow_bits, p.ood_pow_bits
    );
    println!(
        "FRI max arity / final poly 2^{} / 2^{}",
        p.max_log_arity,
        p.final_poly(cli.n_in)
    );
    println!(
        "Merkle                     {}-element digests, leaf rate {}, binary, salt {}, cap {}",
        g.digest, g.rate, g.salt_elems, p.cap_height
    );
    if cli.profile == Profile::Q128 {
        println!(
            "hash / challenge field     rate-squeeze sponge on π ({} + {} outputs), nodes = the sponge over {} elements; degree {}",
            g.rate,
            g.digest - g.rate,
            2 * g.digest,
            g.ext_degree
        );
    }
    println!(
        "randomizer                 {}",
        if p.randomizer_in_quotient {
            "in the quotient commitment (2 commitments)"
        } else {
            "separate commitment (3 commitments)"
        }
    );
    println!(
        "== p3-security proven: UDR {} / Johnson {} bits",
        proven.unique_decoding_bits, proven.list_decoding_bits
    );
    for t in report.udr.terms() {
        println!("  udr {:<26} {:.2}", t.label, t.bits.0);
    }
    println!("== project calculator command");
    println!(
        "python3 -I refimpl/soundness/fri_soundness.py --p koalabear --ext-degree {} --columns {width} \
         --constraints {} --constraint-degree {} --quotient-chunks {chunks} --batched-polys {batched} \
         --fold-arity {} --final-degree {} --trace-log {} --log-blowup {} --queries {} --grinding {} \
         --regime johnson --m 3 --digest-elems {}",
        g.ext_degree,
        a.constraints,
        a.degree + 1,
        1usize << p.max_log_arity,
        (1usize << p.final_poly(cli.n_in)) - 1,
        n.trailing_zeros() + 1,
        p.log_blowup,
        p.num_queries,
        p.query_pow_bits,
        g.digest
    );
}

fn median(mut v: Vec<Duration>) -> f64 {
    v.sort();
    v[v.len() / 2].as_secs_f64() * 1e3
}

fn peak_rss() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .map(|l| l.trim_start_matches("VmHWM:").trim().to_string())
        })
        .unwrap_or_else(|| "n/a".into())
}

fn bench(cli: &Cli) {
    info(cli);
    let tx = testkit::honest(cli.n_in, cli.seed);
    let prover = Prover::new(cli);
    let verifier = Verifier::new(cli);
    let mut times = Vec::new();
    let mut sizes = Vec::new();
    let mut bytes = Vec::new();
    for it in 0..cli.prove_iters {
        let t = Instant::now();
        bytes = prover.prove(&tx);
        let el = t.elapsed();
        println!(
            "prove {it}: {:.1} ms, {} bytes",
            el.as_secs_f64() * 1e3,
            bytes.len()
        );
        times.push(el);
        sizes.push(bytes.len());
    }
    verifier.verify(&tx.statement, &bytes).expect("verify");
    let mut vt = Vec::new();
    for _ in 0..cli.verify_iters {
        let t = Instant::now();
        verifier.verify(&tx.statement, &bytes).expect("verify");
        vt.push(t.elapsed());
    }
    // Plonky3's own entry point on the plain AIR (symbolic analysis on every call).
    with_proof!(cli, &bytes, |proof, config| {
        let pv = kd_circuit::witness::public_values(&tx.statement).expect("pv");
        let air = prover.shape(cli.n_in).air();
        let mut ut = Vec::new();
        let mut at = Vec::new();
        for _ in 0..cli.verify_iters.clamp(1, 20) {
            let t = Instant::now();
            p3_uni_stark::verify(&config, air, &proof, &pv).expect("verify");
            ut.push(t.elapsed());
            let t = Instant::now();
            let _ = kd_circuit::Analysis::of(air);
            at.push(t.elapsed());
        }
        println!(
            "verify, uncached analysis  {:.2} ms (p3_uni_stark::verify on the plain AIR); symbolic analysis alone {:.2} ms",
            median(ut),
            median(at)
        );
    });
    let mut bad = tx.statement.clone();
    bad.txid[0] ^= 1;
    assert!(verifier.verify(&bad, &bytes).is_err());
    println!("== results (n_in {})", cli.n_in);
    println!(
        "prove median               {:.1} ms over {}",
        median(times),
        cli.prove_iters
    );
    println!(
        "proof size                 min {} max {} mean {} bytes ({:.1} KiB max)",
        sizes.iter().min().unwrap(),
        sizes.iter().max().unwrap(),
        sizes.iter().sum::<usize>() / sizes.len(),
        *sizes.iter().max().unwrap() as f64 / 1024.0
    );
    println!(
        "verify median              {:.2} ms over {}",
        median(vt),
        cli.verify_iters
    );
    with_proof!(cli, &bytes, |proof, _config| {
        let (rand_open, fri) = &proof.opening_proof;
        let (mut iv, mut ip) = (0, 0);
        for o in &fri.input_openings {
            iv += encoded_len(&o.opened_values);
            ip += encoded_len(&o.opening_proof);
        }
        let (mut cv, mut cp) = (0, 0);
        for s in &fri.commit_phase_openings {
            cv += encoded_len(&s.sibling_values);
            cp += encoded_len(&s.opening_proof);
        }
        println!(
            "breakdown: commitments {} | OOD values {} | random openings {} | query rows {} | query Merkle+salts {} | FRI values {} | FRI Merkle {} ({} rounds) | final poly {}",
            encoded_len(&proof.commitments),
            encoded_len(&proof.opened_values),
            encoded_len(rand_open),
            iv,
            ip,
            cv,
            cp,
            fri.commit_phase_openings.len(),
            encoded_len(&fri.final_poly)
        );
        println!(
            "same proof, M2 encoding     {} bytes (bincode fixed-width integers)",
            bincode::serialized_size(&proof).unwrap()
        );
    });
    println!("peak RSS (VmHWM)           {}", peak_rss());
}

/// Time of the prover's phases outside Plonky3 (witness conversion, trace generation, the
/// constraint pre-check).
fn phases(cli: &Cli) {
    let tx = testkit::honest(cli.n_in, cli.seed);
    let prover = Prover::new(cli);
    let shape = prover.shape(cli.n_in);
    let (mut conv, mut gen_t, mut check) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..cli.prove_iters {
        let t = Instant::now();
        let w = kd_circuit::witness::from_core(&tx.statement, &tx.witness).expect("witness");
        let pv = kd_circuit::witness::public_values(&tx.statement).expect("pv");
        conv.push(t.elapsed());
        let t = Instant::now();
        let (trace, _) =
            kd_circuit::trace::generate(&w, shape.air().height(), kd_circuit::trace::Tamper::None);
        gen_t.push(t.elapsed());
        let t = Instant::now();
        let r = p3_air::check_all_constraints(&shape.cached(), &trace, &pv, Some(1));
        assert!(r.is_ok());
        check.push(t.elapsed());
    }
    println!(
        "witness conversion {:.2} ms | trace generation {:.2} ms | constraint check {:.2} ms",
        median(conv),
        median(gen_t),
        median(check)
    );
}

fn main() {
    let cli = parse();
    match cli.cmd.as_str() {
        "info" => info(&cli),
        "bench" => bench(&cli),
        "phases" => phases(&cli),
        other => panic!("unknown command {other}"),
    }
}
