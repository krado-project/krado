//! Parameter report and benchmark of the transaction circuit.
//!
//! ```text
//! cargo run --release -p kd-circuit --example circuit -- <info|bench> [--n-in 2|8]
//!     [--log-blowup N] [--queries N] [--pow N] [--arity N] [--final-poly N] [--cap N]
//!     [--merged 0|1] [--prove-iters N] [--verify-iters N] [--seed N]
//! ```
//!
//! Threads: `RAYON_NUM_THREADS=1` for single-threaded proving. Without parameter options the
//! consensus parameters `ProofParams::V1` are used.

#![allow(
    clippy::unwrap_used,
    clippy::cast_possible_truncation,
    clippy::float_arithmetic
)]

// The release programs' allocator (mimalloc on musl, D188; nothing elsewhere).
use kd_alloc as _;

use std::time::{Duration, Instant};

use kd_circuit::codec::{self, encoded_len};
use kd_circuit::config::{DIGEST, EXT_DEGREE, RANDOM_CODEWORDS, RATE, SALT_ELEMS};
use kd_circuit::layout::{self, TRACE_WIDTH};
use kd_circuit::{ProofParams, StarkProver, StarkVerifier, testkit};

struct Cli {
    cmd: String,
    n_in: usize,
    p: ProofParams,
    prove_iters: usize,
    verify_iters: usize,
    seed: u64,
}

fn parse() -> Cli {
    let mut args = std::env::args().skip(1);
    let mut cli = Cli {
        cmd: args.next().unwrap_or_else(|| "info".into()),
        n_in: 2,
        p: ProofParams::V1,
        prove_iters: 5,
        verify_iters: 50,
        seed: 1,
    };
    while let Some(a) = args.next() {
        let v: usize = args
            .next()
            .and_then(|v| v.parse().ok())
            .unwrap_or_else(|| panic!("{a} needs a number"));
        match a.as_str() {
            "--n-in" => cli.n_in = v,
            "--log-blowup" => cli.p.log_blowup = v,
            "--queries" => cli.p.num_queries = v,
            "--pow" => cli.p.query_pow_bits = v,
            "--arity" => cli.p.max_log_arity = v,
            "--final-poly" => cli.p.log_final_poly_len = [v, v],
            "--cap" => cli.p.cap_height = v,
            "--merged" => cli.p.randomizer_in_quotient = v != 0,
            "--prove-iters" => cli.prove_iters = v,
            "--verify-iters" => cli.verify_iters = v,
            "--seed" => cli.seed = v as u64,
            other => panic!("unknown argument {other}"),
        }
    }
    cli
}

fn info(cli: &Cli) {
    let prover = StarkProver::with_params(cli.p);
    let shape = prover.shape(cli.n_in).expect("shape 2 or 8");
    let air = shape.air();
    let p = &cli.p;
    let (sp, proven, report) = p.soundness(air);
    let a = shape.analysis();
    let n = air.height();
    let width = TRACE_WIDTH + RANDOM_CODEWORDS;
    let chunks = sp.num_quotient_chunks;
    let batched = 2 * width + chunks * (EXT_DEGREE + RANDOM_CODEWORDS) + 2 * EXT_DEGREE;
    println!("== shape {} -> 2", cli.n_in);
    println!(
        "trace rows N               {n} ({} used), committed with zk: {}",
        layout::used_rows(cli.n_in),
        2 * n
    );
    println!(
        "main columns               {TRACE_WIDTH} (+{RANDOM_CODEWORDS} hiding random columns)"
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
        "Merkle                     {DIGEST}-element digests, leaf rate {RATE}, binary, salt {SALT_ELEMS}, cap {}",
        p.cap_height
    );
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
        "python3 -I refimpl/soundness/fri_soundness.py --p koalabear --ext-degree 5 --columns {width} \
         --constraints {} --constraint-degree {} --quotient-chunks {chunks} --batched-polys {batched} \
         --fold-arity {} --final-degree {} --trace-log {} --log-blowup {} --queries {} --grinding {} \
         --regime unique --digest-elems {DIGEST}",
        a.constraints,
        a.degree + 1,
        1usize << p.max_log_arity,
        (1usize << p.final_poly(cli.n_in)) - 1,
        n.trailing_zeros() + 1,
        p.log_blowup,
        p.num_queries,
        p.query_pow_bits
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
    let prover = StarkProver::with_params(cli.p);
    let verifier = StarkVerifier::with_params(cli.p);
    let mut times = Vec::new();
    let mut sizes = Vec::new();
    let mut bytes = Vec::new();
    for it in 0..cli.prove_iters {
        let t = Instant::now();
        bytes = prover
            .prove_bytes(&tx.statement, &tx.witness)
            .expect("prove");
        let el = t.elapsed();
        println!(
            "prove {it}: {:.1} ms, {} bytes",
            el.as_secs_f64() * 1e3,
            bytes.len()
        );
        times.push(el);
        sizes.push(bytes.len());
    }
    verifier
        .verify_bytes(&tx.statement, &bytes)
        .expect("verify");
    let mut vt = Vec::new();
    for _ in 0..cli.verify_iters {
        let t = Instant::now();
        verifier
            .verify_bytes(&tx.statement, &bytes)
            .expect("verify");
        vt.push(t.elapsed());
    }
    // Plonky3's own entry point on the plain AIR (symbolic analysis on every call).
    {
        let proof = codec::decode(&bytes).expect("decode");
        let pv = kd_circuit::witness::public_values(&tx.statement).expect("pv");
        let config = cli
            .p
            .config(cli.n_in, &mut rand::SeedableRng::seed_from_u64(0));
        let air = prover.shape(cli.n_in).expect("shape").air();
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
    }
    let mut bad = tx.statement.clone();
    bad.txid[0] ^= 1;
    assert!(verifier.verify_bytes(&bad, &bytes).is_err());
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
    let proof = codec::decode(&bytes).expect("decode");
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
    println!("peak RSS (VmHWM)           {}", peak_rss());
}

/// Time of the prover's phases outside Plonky3 (witness conversion, trace generation, the
/// constraint pre-check).
fn phases(cli: &Cli) {
    let tx = testkit::honest(cli.n_in, cli.seed);
    let prover = StarkProver::with_params(cli.p);
    let shape = prover.shape(cli.n_in).expect("shape");
    let (mut conv, mut gen_t, mut check) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..cli.prove_iters {
        let t = Instant::now();
        let w = kd_circuit::witness::from_core(
            &tx.statement,
            &tx.witness,
            &testkit::test_dummy_seed(cli.seed),
        )
        .expect("witness");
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

/// Native authorization signer: key generation (`--n-in` is the tree height `h`), signing and
/// verification times, signature size.
fn sigbench(cli: &Cli) {
    use kd_circuit::hwsig::{self, SigningKey};
    let h = cli.n_in;
    let seed = core::array::from_fn(|k| kd_crypto::poseidon::Fe::reduce_u32(7 + k as u32));
    let t = Instant::now();
    let mut key = SigningKey::generate(seed, h).expect("height");
    let keygen = t.elapsed();
    let auth = key.auth_root();
    let n = cli.prove_iters.min(1 << h);
    let (mut st, mut vt) = (Vec::new(), Vec::new());
    let mut len = 0;
    for i in 0..n {
        let txid = [i as u8; 32];
        let t = Instant::now();
        let sig = key.sign(&txid).expect("leaf");
        st.push(t.elapsed());
        let t = Instant::now();
        assert!(hwsig::verify(&auth, &txid, &sig));
        vt.push(t.elapsed());
        len = sig.to_bytes().len();
    }
    println!(
        "h {h}: keygen {:.1} ms (2^{h} leaves, 1 thread) | sign median {:.3} ms | verify median {:.3} ms | signature {len} bytes",
        keygen.as_secs_f64() * 1e3,
        median(st),
        median(vt)
    );
}

fn main() {
    let cli = parse();
    match cli.cmd.as_str() {
        "info" => info(&cli),
        "bench" => bench(&cli),
        "phases" => phases(&cli),
        "sigbench" => sigbench(&cli),
        other => panic!("unknown command {other}"),
    }
}
