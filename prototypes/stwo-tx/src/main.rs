//! Benchmark driver: generates a random honest 2→2 transaction, proves, verifies, measures.

use std::time::Instant;

use rand::SeedableRng;
use serde::{de::DeserializeOwned, Serialize};
use stwo::core::channel::MerkleChannel;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::PcsConfig;
use stwo::core::proof::StarkProof;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleChannel;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::BackendForChannel;
use stwo_tx::air::{N_MAIN, N_PRE};
use stwo_tx::prover::*;
use stwo_tx::wide::P2WideMerkleChannel;
use stwo_tx::witness::{generate, Fault};

struct Args {
    log_blowup: u32,
    queries: usize,
    pow: u32,
    last_layer: u32,
    fold_step: u32,
    threads: usize,
    hash: String,
    n_real: usize,
    reps: usize,
    verify_reps: usize,
    seed: u64,
}

fn parse() -> Args {
    let mut a = Args {
        log_blowup: 3,
        queries: 100,
        pow: 20,
        last_layer: 0,
        fold_step: 1,
        threads: 0,
        hash: "blake2s".into(),
        n_real: 2,
        reps: 5,
        verify_reps: 100,
        seed: 1,
    };
    let v: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < v.len() {
        let key = v[i].as_str();
        let val = || v.get(i + 1).cloned().unwrap_or_else(|| panic!("missing value for {key}"));
        match key {
            "--log-blowup" => a.log_blowup = val().parse().unwrap(),
            "--queries" => a.queries = val().parse().unwrap(),
            "--pow" => a.pow = val().parse().unwrap(),
            "--last-layer" => a.last_layer = val().parse().unwrap(),
            "--fold-step" => a.fold_step = val().parse().unwrap(),
            "--threads" => a.threads = val().parse().unwrap(),
            "--hash" => a.hash = val(),
            "--real-inputs" => a.n_real = val().parse().unwrap(),
            "--reps" => a.reps = val().parse().unwrap(),
            "--verify-reps" => a.verify_reps = val().parse().unwrap(),
            "--seed" => a.seed = val().parse().unwrap(),
            "-h" | "--help" => {
                println!(
                    "stwo-tx [--log-blowup R] [--queries Q] [--pow BITS] [--last-layer L] \
                     [--fold-step F] [--threads T (0 = all)] [--hash blake2s|p2wide] \
                     [--real-inputs 1|2] [--reps N] [--verify-reps N] [--seed S]"
                );
                std::process::exit(0);
            }
            _ => panic!("unknown argument {key}"),
        }
        i += 2;
    }
    a
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

fn run<MC: MerkleChannel>(a: &Args, config: PcsConfig)
where
    SimdBackend: BackendForChannel<MC>,
    StarkProof<MC::H>: Serialize + DeserializeOwned,
{
    let mut rng = rand::rngs::StdRng::seed_from_u64(a.seed);
    let t = Instant::now();
    let vk = setup::<MC>(config);
    println!("setup (preprocessed commitment): {:.2} ms", t.elapsed().as_secs_f64() * 1e3);

    let mut prove_ms = Vec::new();
    let mut trace_ms = Vec::new();
    let mut last = None;
    for r in 0..a.reps {
        let t = Instant::now();
        let (w, stmt) = generate(&mut rng, a.n_real, Fault::None);
        let wit_ms = t.elapsed().as_secs_f64() * 1e3;
        let (proof, tm) = prove_tx::<MC>(config, &w, &stmt).expect("honest proving failed");
        println!(
            "rep {r}: witness {wit_ms:.2} ms, trace {:.2} ms, prove (incl. trace) {:.2} ms",
            tm.trace_ms, tm.prove_ms
        );
        prove_ms.push(tm.prove_ms);
        trace_ms.push(tm.trace_ms);
        last = Some((stmt, proof));
    }
    let (stmt, proof) = last.unwrap();
    let bytes = serialize_proof(&proof);
    let est = proof.size_estimate();
    let br = proof.size_breakdown_estimate();
    println!("proof size (bincode): {} bytes", bytes.len());
    println!("proof size (stwo size_estimate): {est} bytes");
    println!(
        "  breakdown: oods_samples {} | queries_values {} | fri_samples {} | fri_decommitments {} | trace_decommitments {}",
        br.oods_samples, br.queries_values, br.fri_samples, br.fri_decommitments, br.trace_decommitments
    );
    let n_sampled: usize = proof.sampled_values.iter().map(|t| t.iter().map(|c| c.len()).sum::<usize>()).sum();
    println!("sampled (column, point) pairs: {n_sampled}");

    let mut ver = Vec::new();
    for _ in 0..a.verify_reps {
        let p: StarkProof<MC::H> = deserialize_proof(&bytes).unwrap();
        let t = Instant::now();
        let res = verify_tx::<MC>(&vk, &stmt, p);
        ver.push(t.elapsed().as_secs_f64() * 1e3);
        res.expect("honest proof must verify");
    }
    println!(
        "verify: median {:.3} ms, min {:.3} ms, max {:.3} ms over {} runs (deserialization excluded)",
        median(ver.clone()),
        ver.iter().cloned().fold(f64::INFINITY, f64::min),
        ver.iter().cloned().fold(0.0, f64::max),
        ver.len()
    );
    println!(
        "prove: median {:.2} ms, min {:.2} ms over {} reps (trace gen median {:.2} ms)",
        median(prove_ms.clone()),
        prove_ms.iter().cloned().fold(f64::INFINITY, f64::min),
        prove_ms.len(),
        median(trace_ms)
    );
}

fn main() {
    let a = parse();
    if a.threads > 0 {
        rayon::ThreadPoolBuilder::new().num_threads(a.threads).build_global().unwrap();
    }
    let config = PcsConfig {
        pow_bits: a.pow,
        fri_config: FriConfig::new(a.last_layer, a.log_blowup, a.queries, a.fold_step),
        lifting_log_size: None,
    };
    {
        use stwo::core::air::Component;
        let c = stwo_tx::air::TxComponent::new(
            &mut stwo_constraint_framework::TraceLocationAllocator::new_with_preprocessed_columns(
                &stwo_tx::air::pre_ids(),
            ),
            stwo_tx::air::TxEval {
                pc: stwo_tx::air::PubConsts::zero(),
                rel: stwo_tx::air::ByteRelation::dummy(),
                claimed_sum: num_traits::Zero::zero(),
            },
            num_traits::Zero::zero(),
        );
        let offs = stwo_tx::air::mask_offsets();
        println!(
            "AIR: {} constraints (incl. 2 LogUp), max constraint degree 3, mask points: {} (main), max per column {}",
            c.n_constraints(),
            offs.iter().map(|o| o.len()).sum::<usize>(),
            offs.iter().map(|o| o.len()).max().unwrap()
        );
    }
    println!(
        "stwo-tx: 2->2 tx AIR, 2^8 rows, {N_MAIN} main + {N_PRE} preprocessed + 8 interaction columns"
    );
    println!(
        "config: log_blowup {} queries {} pow_bits {} log_last_layer {} fold_step {} hash {} threads {} real_inputs {}",
        a.log_blowup,
        a.queries,
        a.pow,
        a.last_layer,
        a.fold_step,
        a.hash,
        rayon::current_num_threads(),
        a.n_real
    );
    match a.hash.as_str() {
        "blake2s" => run::<Blake2sMerkleChannel>(&a, config),
        "p2wide" => run::<P2WideMerkleChannel>(&a, config),
        h => panic!("unknown hash {h}"),
    }
}
