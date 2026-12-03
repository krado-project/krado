//! `txbench <U2|U3|U4> [iters]`: transaction proof size and prove/verify time for the hash
//! geometry selected by the crate features (see `config::geometry`).

use std::time::Instant;

use plonky3_tx::config::{PCS_DIGEST, PCS_RATE, PCS_WIDTH, Params};
use plonky3_tx::trace::{Tamper, generate};
use plonky3_tx::witness::TxWitness;
use plonky3_tx::{prove_tx, serialize_proof, verify_tx};
use rand::SeedableRng;
use rand::rngs::StdRng;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let set = args.get(1).map(String::as_str).unwrap_or("U3");
    let iters: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(5);
    let base = Params {
        batch_pow_bits: 0,
        commit_pow_bits: 0,
        ood_pow_bits: 0,
        max_log_arity: 3,
        ..Params::default()
    };
    let p = match set {
        "U2" => Params {
            log_blowup: 2,
            num_queries: 162,
            query_pow_bits: 20,
            ..base
        },
        "U3" => Params {
            log_blowup: 3,
            num_queries: 132,
            query_pow_bits: 20,
            ..base
        },
        "U4" => Params {
            log_blowup: 4,
            num_queries: 120,
            query_pow_bits: 20,
            ..base
        },
        _ => panic!("unknown set"),
    };
    let height = p.trace_height();
    let air = plonky3_tx::air::TxAir::new(height);
    let mut rng = StdRng::seed_from_u64(3);
    let mut prove_ms = Vec::new();
    let mut verify_ms = Vec::new();
    let mut sizes = Vec::new();
    for i in 0..iters {
        let w = TxWitness::random(&mut rng, false);
        let g = generate(&w, height, Tamper::None, &mut rng);
        let pvs = g.statement.to_public_values();
        let config = p.config(Some(i as u64));
        let t = Instant::now();
        let proof = prove_tx(&config, &air, g.trace, &pvs).unwrap();
        prove_ms.push(t.elapsed().as_secs_f64() * 1e3);
        sizes.push(serialize_proof(&proof).len());
        let t = Instant::now();
        verify_tx(&config, &air, &proof, &pvs).unwrap();
        verify_ms.push(t.elapsed().as_secs_f64() * 1e3);
    }
    let med = |v: &mut Vec<f64>| {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v[v.len() / 2]
    };
    sizes.sort();
    println!(
        "geometry width {PCS_WIDTH} rate {PCS_RATE} digest {PCS_DIGEST}, set {set}, threads {}: proof {}..{} bytes, prove median {:.1} ms, verify median {:.1} ms",
        rayon::current_num_threads(),
        sizes[0],
        sizes[sizes.len() - 1],
        med(&mut prove_ms),
        med(&mut verify_ms)
    );
}
