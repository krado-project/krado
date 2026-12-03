//! CLI: `plonky3-tx <info|bench|sweep> [--log-blowup N] [--queries N] [--query-pow N]
//! [--batch-pow N] [--commit-pow N] [--ood-pow N] [--arity N] [--final-poly N]
//! [--random-codewords N] [--height N] [--threads N] [--prove-iters N] [--verify-iters N]
//! [--dummy] [--seed N] [--target BITS]`

use std::time::{Duration, Instant};

use p3_air::BaseAir;
use p3_air::symbolic::AirLayout;
use p3_field::PrimeCharacteristicRing;
use p3_uni_stark::get_symbolic_constraints;
use plonky3_tx::air::TxAir;
use plonky3_tx::config::{CHALLENGE_FIELD_BITS, COLLISION_BITS, Params, SALT_ELEMS, soundness};
use plonky3_tx::layout::{P2_WIDTH, USED_ROWS};
use plonky3_tx::trace::{Tamper, generate};
use plonky3_tx::witness::TxWitness;
use plonky3_tx::*;
use rand::SeedableRng;
use rand::rngs::StdRng;

struct Cli {
    cmd: String,
    p: Params,
    threads: usize,
    prove_iters: usize,
    verify_iters: usize,
    dummy: bool,
    seed: u64,
    target: f64,
    zero_pow: bool,
}

fn parse() -> Cli {
    let mut args = std::env::args().skip(1);
    let mut cli = Cli {
        cmd: args.next().unwrap_or_else(|| "info".into()),
        p: Params::default(),
        threads: 0,
        prove_iters: 3,
        verify_iters: 100,
        dummy: false,
        seed: 1,
        target: 128.0,
        zero_pow: false,
    };
    while let Some(a) = args.next() {
        let mut num = || -> usize {
            args.next()
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| panic!("{a} needs a number"))
        };
        match a.as_str() {
            "--log-blowup" => cli.p.log_blowup = num(),
            "--queries" => cli.p.num_queries = num(),
            "--query-pow" => cli.p.query_pow_bits = num(),
            "--batch-pow" => cli.p.batch_pow_bits = num(),
            "--commit-pow" => cli.p.commit_pow_bits = num(),
            "--ood-pow" => cli.p.ood_pow_bits = num(),
            "--arity" => cli.p.max_log_arity = num(),
            "--final-poly" => cli.p.log_final_poly_len = num(),
            "--random-codewords" => cli.p.num_random_codewords = num(),
            "--height" => cli.p.height = num(),
            "--cap" => cli.p.cap_height = num(),
            "--zero-pow" => {
                cli.zero_pow = true;
            }
            "--threads" => cli.threads = num(),
            "--prove-iters" => cli.prove_iters = num(),
            "--verify-iters" => cli.verify_iters = num(),
            "--seed" => cli.seed = num() as u64,
            "--target" => cli.target = num() as f64,
            "--dummy" => cli.dummy = true,
            other => panic!("unknown argument {other}"),
        }
    }
    cli
}

fn print_params(p: &Params, air: &TxAir) {
    let s = soundness(p, air);
    let sp = &s.params;
    let layout = AirLayout {
        main_width: air.width(),
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
        ..Default::default()
    };
    let n_cons = get_symbolic_constraints(air, layout).len();
    println!("== parameters");
    println!("field                      KoalaBear p = 2^31 - 2^24 + 1");
    println!(
        "challenge field            quintic trinomial extension X^5 + X^2 - 1, |K| = p^5 ~ 2^{CHALLENGE_FIELD_BITS}"
    );
    println!("extension degree           5");
    println!(
        "trace rows (N)             {} ({} used), committed with zk: {}",
        air.height(),
        USED_ROWS,
        2 * air.height()
    );
    println!(
        "main columns               {} (Poseidon2 {}, registers {})",
        air.width(),
        P2_WIDTH,
        air.width() - P2_WIDTH
    );
    println!("hiding random columns      {}", p.num_random_codewords);
    println!("periodic (uncommitted)     {}", air.num_periodic_columns());
    println!("preprocessed columns       0");
    println!("public values              {}", air.num_public_values());
    println!(
        "constraints                {n_cons} (security calc: {})",
        sp.num_constraints
    );
    println!(
        "max constraint degree      {} (AIR; the zk prover adds +1 when sizing the quotient)",
        sp.air_max_constraint_degree
    );
    println!("quotient chunks            {}", sp.num_quotient_chunks);
    println!("batched polynomials        {}", sp.num_batched_functions);
    println!("max_combo (opening points) {}", sp.max_combo);
    println!("log_blowup                 {}", p.log_blowup);
    println!("num_queries                {}", p.num_queries);
    println!(
        "grinding: query/batch/commit(per round)/ood  {}/{}/{}/{}",
        p.query_pow_bits, p.batch_pow_bits, p.commit_pow_bits, p.ood_pow_bits
    );
    println!("FRI folding arity          2^{}", p.max_log_arity);
    println!("FRI final poly len         2^{}", p.log_final_poly_len);
    println!(
        "Merkle digest              {} elements (Poseidon2 w24 sponge rate 14), binary tree, salt {} elements",
        10, SALT_ELEMS
    );
    println!("collision resistance       {COLLISION_BITS} bits (credited)");
    println!("== soundness (p3-security 0.8.0)");
    println!(
        "proven  (UDR / Johnson LDR) {} / {} bits -> {}",
        s.proven.unique_decoding_bits,
        s.proven.list_decoding_bits,
        s.proven.security_bits()
    );
    let (regime, binding) = s.report.binding();
    println!(
        "binding                    {regime:?} {} = {:.2}",
        binding.label, binding.bits.0
    );
    if let Some(ldr) = &s.report.ldr {
        for t in ldr.terms() {
            println!("  ldr {:?} {:<22} {:.2}", ldr.regime, t.label, t.bits.0);
        }
    }
    for t in s.report.udr.terms() {
        println!("  udr {:<26} {:.2}", t.label, t.bits.0);
    }
    println!("conjectured (random words) {}", s.conjectured.security_bits);
    println!("legacy ethSTARK formula    {}", s.legacy.security_bits);
    println!(
        "rule of thumb q*lb/2+pow   {:.1}",
        p.num_queries as f64 * p.log_blowup as f64 / 2.0 + p.query_pow_bits as f64
    );
}

mod erased {
    pub trait Ser {
        fn size(&self) -> u64;
    }
    impl<T: serde::Serialize> Ser for T {
        fn size(&self) -> u64 {
            bincode::serialized_size(self).unwrap_or(0)
        }
    }
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn bench(cli: &Cli) {
    let p = &cli.p;
    let (air, config) = setup(p, None);
    print_params(p, &air);
    println!("== benchmark (threads: {})", rayon::current_num_threads());
    let mut rng = StdRng::seed_from_u64(cli.seed);
    let t = Instant::now();
    let w = TxWitness::random(&mut rng, cli.dummy);
    let t_wit = t.elapsed();
    let mut prove_times = Vec::new();
    let mut last = None;
    for it in 0..cli.prove_iters {
        let t = Instant::now();
        let g = generate(&w, air.height(), Tamper::None, &mut rng);
        let t_trace = t.elapsed();
        let pv = g.statement.to_public_values();
        let t = Instant::now();
        let proof = prove_tx(&config, &air, g.trace, &pv).expect("prove");
        let t_prove = t.elapsed();
        println!(
            "iter {it}: trace gen {:.3} ms, prove {:.3} ms, total {:.3} ms",
            t_trace.as_secs_f64() * 1e3,
            t_prove.as_secs_f64() * 1e3,
            (t_trace + t_prove).as_secs_f64() * 1e3
        );
        prove_times.push(t_trace + t_prove);
        last = Some((proof, pv));
    }
    let (proof, pv) = last.expect("at least one iteration");
    let bytes = serialize_proof(&proof);
    let proof2 = deserialize_proof(&bytes).expect("deserialize");
    verify_tx(&config, &air, &proof2, &pv).expect("verify");
    let mut vt: Vec<Duration> = Vec::new();
    for _ in 0..cli.verify_iters {
        let t = Instant::now();
        verify_tx(&config, &air, &proof2, &pv).expect("verify");
        vt.push(t.elapsed());
    }
    println!(
        "witness gen                {:.3} ms",
        t_wit.as_secs_f64() * 1e3
    );
    println!(
        "prove (trace+prove) median {:.3} ms over {} runs",
        median(prove_times).as_secs_f64() * 1e3,
        cli.prove_iters
    );
    println!(
        "proof size                 {} bytes ({:.1} KiB)",
        bytes.len(),
        bytes.len() as f64 / 1024.0
    );
    {
        let sz = |x: &dyn erased::Ser| x.size();
        let (rand_open, fri) = &proof.opening_proof;
        let mut input_values = 0;
        let mut input_paths = 0;
        for o in &fri.input_openings {
            input_values += bincode::serialized_size(&o.opened_values).unwrap_or(0);
            input_paths += bincode::serialized_size(&o.opening_proof).unwrap_or(0);
        }
        let mut cp_values = 0;
        let mut cp_paths = 0;
        for s in &fri.commit_phase_openings {
            cp_values += bincode::serialized_size(&s.sibling_values).unwrap_or(0);
            cp_paths += bincode::serialized_size(&s.opening_proof).unwrap_or(0);
        }
        println!(
            "  breakdown: commitments {} | OOD opened values {} | random-poly openings {} | query openings: committed rows {} + Merkle (pruned, salts) {} | FRI folds: values {} + Merkle {} ({} rounds) | final poly {}",
            sz(&proof.commitments),
            sz(&proof.opened_values),
            sz(rand_open),
            input_values,
            input_paths,
            cp_values,
            cp_paths,
            fri.commit_phase_openings.len(),
            sz(&fri.final_poly)
        );
    }
    println!(
        "verify median              {:.3} ms over {} runs",
        median(vt.clone()).as_secs_f64() * 1e3,
        cli.verify_iters
    );
    // The 0.8.0 verifier re-derives the quotient degree by symbolic evaluation of the AIR on
    // every call; this depends only on the AIR and could be cached by a node.
    let layout = AirLayout {
        main_width: air.width(),
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
        ..Default::default()
    };
    let mut st = Vec::new();
    for _ in 0..cli.verify_iters.clamp(1, 20) {
        let t = Instant::now();
        let _ =
            p3_uni_stark::get_log_num_quotient_chunks::<F, TxAir>(&air, layout, air.height(), 1);
        st.push(t.elapsed());
    }
    let sym = median(st);
    println!(
        "  of which symbolic AIR degree inference {:.3} ms -> verify excl. it {:.3} ms",
        sym.as_secs_f64() * 1e3,
        (median(vt.clone()).saturating_sub(sym)).as_secs_f64() * 1e3
    );
    let mut tampered = pv.clone();
    tampered[plonky3_tx::layout::pv::TXID] += F::ONE;
    let rej = verify_tx(&config, &air, &proof2, &tampered).is_err();
    println!("tampered txid rejected     {rej}");
    println!("peak RSS (VmHWM)           {}", peak_rss());
}

/// Peak resident set size of this process (Linux `/proc/self/status`).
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

/// For each log_blowup, the smallest query count reaching `target` proven bits with the given
/// grinding (uses the real AIR shape; the trace height follows the hiding budget).
fn sweep(cli: &Cli) {
    for lb in 1..=7 {
        let mut found = false;
        for q in 1..=400 {
            let p = Params {
                log_blowup: lb,
                num_queries: q,
                ..cli.p.clone()
            };
            let air = TxAir::new(p.trace_height());
            if p.log_blowup < 2 {
                break;
            }
            let s = soundness(&p, &air);
            if s.proven.security_bits() as f64 >= cli.target {
                let (regime, b) = s.report.binding();
                println!(
                    "log_blowup={lb} queries={q} N={} proven={} (udr {}, ldr {}) binding={regime:?}/{} conjectured={}",
                    air.height(),
                    s.proven.security_bits(),
                    s.proven.unique_decoding_bits,
                    s.proven.list_decoding_bits,
                    b.label,
                    s.conjectured.security_bits
                );
                found = true;
                break;
            }
        }
        if !found {
            println!("log_blowup={lb}: target not reached with <= 400 queries");
        }
    }
}

fn main() {
    if std::env::var_os("P3_TRACE").is_some() {
        // Span timings of the Plonky3 prover/verifier (`#[instrument]` spans), for profiling.
        tracing_subscriber::fmt()
            .with_span_events(tracing_subscriber::fmt::format::FmtSpan::CLOSE)
            .with_max_level(tracing_subscriber::filter::LevelFilter::DEBUG)
            .with_writer(std::io::stderr)
            .init();
    }
    let mut cli = parse();
    if cli.zero_pow {
        // Timing-only mode: disable every grinding site (soundness report is then lower).
        cli.p.query_pow_bits = 0;
        cli.p.batch_pow_bits = 0;
        cli.p.commit_pow_bits = 0;
        cli.p.ood_pow_bits = 0;
    }
    if cli.threads > 0 {
        rayon::ThreadPoolBuilder::new()
            .num_threads(cli.threads)
            .build_global()
            .expect("thread pool");
    }
    match cli.cmd.as_str() {
        "info" => {
            let air = TxAir::new(cli.p.trace_height());
            print_params(&cli.p, &air);
        }
        "bench" => bench(&cli),
        "sweep" => sweep(&cli),
        other => panic!("unknown command {other}"),
    }
}
