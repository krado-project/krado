//! CLI: `epoch-agg <leaf|tree> [--tx-set T|U2|U3|U4] [--outer T|A2|A3|A4] [--threads N]
//! [--iters N]`
//!
//! `leaf`: proves two transaction proofs, aggregates them into one 2-to-1 node proof, verifies
//! it against the natively computed statement commitment and runs the negative checks.
//! `tree [--depth D]`: a full binary tree over 2^D transactions (leaves, then internal levels).

use std::time::Instant;

use epoch_agg::inner::{InnerProver, build_inner_circuit, build_root_circuit};
use epoch_agg::node::{LeafProver, TxVerifierKey, build_leaf_circuit, proof_size};
use epoch_agg::outer::OuterParams;
use epoch_agg::statement;
use p3_circuit_prover::TablePacking;
use p3_field::PrimeCharacteristicRing;
use plonky3_tx::config::Params;
use plonky3_tx::trace::{Tamper, generate};
use plonky3_tx::witness::TxWitness;
use plonky3_tx::{F, TxProof, prove_tx, serialize_proof, verify_tx};
use rand::SeedableRng;
use rand::rngs::StdRng;

fn tx_set(name: &str) -> Params {
    let base = Params {
        batch_pow_bits: 0,
        commit_pow_bits: 0,
        ood_pow_bits: 0,
        max_log_arity: 3,
        ..Params::default()
    };
    match name {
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
        // Functional testing only (insecure).
        "T" => Params {
            log_blowup: 2,
            num_queries: 4,
            query_pow_bits: 0,
            ..base
        },
        _ => panic!("unknown tx set {name}"),
    }
}

fn vm_hwm_mb() -> f64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|kb| kb.parse::<f64>().ok())
        })
        .map(|kb| kb / 1024.0)
        .unwrap_or(0.0)
}

fn ms(d: std::time::Duration) -> f64 {
    d.as_secs_f64() * 1e3
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).cloned().unwrap_or_else(|| "leaf".into());
    let get = |flag: &str, default: &str| -> String {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1).cloned())
            .unwrap_or_else(|| default.to_string())
    };
    let tx_name = get("--tx-set", "T");
    let outer_name = get("--outer", "T");
    let threads: usize = get("--threads", "0").parse().unwrap();
    let iters: usize = get("--iters", "1").parse().unwrap();
    if threads > 0 {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build_global()
            .unwrap();
    }
    let params = tx_set(&tx_name);
    let outer = OuterParams::named(&outer_name);
    println!(
        "tx set {tx_name}: {params:?}\nouter set {outer_name}: {outer:?}\nthreads: {}",
        rayon::current_num_threads()
    );

    // Honest transaction proofs.
    let depth: u32 = if cmd == "tree" {
        get("--depth", "2").parse().unwrap()
    } else {
        1
    };
    let n_tx = 1usize << depth;
    let mut rng = StdRng::seed_from_u64(7);
    let height = params.trace_height();
    let air = plonky3_tx::air::TxAir::new(height);
    let mut proofs: Vec<(TxProof, Vec<F>)> = Vec::new();
    for i in 0..n_tx {
        let w = TxWitness::random(&mut rng, i % 2 == 1);
        let g = generate(&w, height, Tamper::None, &mut rng);
        let config = params.config(Some(100 + i as u64));
        let pvs = g.statement.to_public_values();
        let t = Instant::now();
        let proof = prove_tx(&config, &air, g.trace, &pvs).expect("tx prove");
        let dt = t.elapsed();
        println!(
            "tx proof {i}: {} bytes, prove {:.1} ms",
            serialize_proof(&proof).len(),
            ms(dt)
        );
        verify_tx(&config, &air, &proof, &pvs).expect("tx verify");
        proofs.push((proof, pvs));
    }

    // Leaf node.
    let key = TxVerifierKey::new(&params);
    let leaf = build_leaf_circuit(&key, &proofs[0].0).expect("build leaf circuit");
    println!(
        "leaf circuit: {} public inputs, statement {} elements, built in {:.1} ms",
        leaf.circuit.public_flat_len,
        leaf.schema.base_len(),
        ms(leaf.build_time)
    );
    let table_packing = TablePacking::new(1, 4);
    let prover = LeafProver::new(leaf, outer, table_packing.clone());
    let verifier = prover.verifier();
    println!(
        "leaf prepare (commit relation): {:.1} ms",
        ms(prover.prepare_time)
    );

    let mut leaves = Vec::new();
    for pair in proofs.chunks(2) {
        let children = [(&pair[0].0, &pair[0].1[..]), (&pair[1].0, &pair[1].1[..])];
        let expected = statement::leaf_commitment(&pair[0].1, &pair[1].1);
        let mut last = None;
        for it in 0..iters {
            let (node, stats) = prover.prove(&key, children).expect("leaf prove");
            let t = Instant::now();
            verifier.verify(&node, &expected).expect("leaf verify");
            println!(
                "leaf node (iter {it}): run {:.1} ms, prove {:.1} ms, verify {:.1} ms, proof {} bytes, VmHWM {:.0} MB",
                ms(stats.run_time),
                ms(stats.prove_time),
                ms(t.elapsed()),
                stats.proof_bytes,
                vm_hwm_mb()
            );
            if it == 0 {
                println!("leaf tables: {:?}", stats.tables);
                println!(
                    "leaf proof shape (log_h, main, prep, perm, quotient): {:?}",
                    epoch_agg::node::proof_shape(&node)
                );
            }
            last = Some(node);
        }
        let node = last.unwrap();

        // Negative checks.
        let mut wrong = expected;
        wrong[0] += F::from_u32(1);
        assert!(
            verifier.verify(&node, &wrong).is_err(),
            "wrong statement accepted"
        );
        let swapped = statement::leaf_commitment(&pair[1].1, &pair[0].1);
        assert!(
            verifier.verify(&node, &swapped).is_err(),
            "swapped children accepted"
        );
        let mut bad_pvs = pair[1].1.clone();
        bad_pvs[plonky3_tx::layout::pv::TXID] += F::from_u32(1);
        let tampered = prover.run_with_statements(&key, children, [&pair[0].1[..], &bad_pvs[..]]);
        let msg = match &tampered {
            Ok(traces) => match prover.prepared.prove(traces) {
                Ok(p) => {
                    assert!(
                        verifier
                            .verify(&p, &statement::leaf_commitment(&pair[0].1, &bad_pvs))
                            .is_err(),
                        "tampered txid accepted"
                    );
                    "proof rejected by the verifier".to_string()
                }
                Err(e) => format!("prover failed: {e:?}"),
            },
            Err(e) => format!("circuit run failed: {e}"),
        };
        println!(
            "negative checks passed: wrong/swapped statement rejected; tampered txid in-circuit: {}",
            msg.chars().take(120).collect::<String>()
        );
        leaves.push((node, expected));
    }

    if cmd == "tree" {
        // Levels 2..=depth: internal nodes over the previous level's proofs.
        let mut child_verifier = verifier;
        let mut level_proofs = leaves;
        for level in 2..=depth {
            // The top level is the epoch root: it also binds (E, S_E', pd_agg).
            let is_root = level == depth;
            let binding = statement::RootBinding {
                epoch: 1234,
                m: n_tx as u32,
                pd_agg: [0xa5; 32],
            };
            let inner = if is_root {
                build_root_circuit(&child_verifier, &level_proofs[0].0, &outer)
            } else {
                build_inner_circuit(&child_verifier, &level_proofs[0].0, &outer)
            }
            .expect("build inner circuit");
            println!(
                "level {level} circuit: {} public inputs, built in {:.1} ms",
                inner.circuit.public_flat_len,
                ms(inner.build_time)
            );
            let iprover = InnerProver::new(inner, outer, table_packing.clone());
            let iverifier = iprover.verifier();
            println!("level {level} prepare: {:.1} ms", ms(iprover.prepare_time));
            let mut next = Vec::new();
            for (pi, pair) in level_proofs.chunks(2).enumerate() {
                let node_digest = statement::node_hash(&pair[0].1, &pair[1].1);
                let expected = if is_root {
                    statement::epoch_statement(&node_digest, &binding)
                } else {
                    node_digest.to_vec()
                };
                let runs = if pi == 0 { iters } else { 1 };
                let mut last = None;
                for it in 0..runs {
                    let (node, stats) = iprover
                        .prove_with_root(
                            &child_verifier,
                            [(&pair[0].0, &pair[0].1[..]), (&pair[1].0, &pair[1].1[..])],
                            is_root.then_some(&binding),
                        )
                        .expect("inner prove");
                    let t = Instant::now();
                    iverifier.verify(&node, &expected).expect("inner verify");
                    println!(
                        "level {level} node {pi} (iter {it}): run {:.1} ms, prove {:.1} ms, verify {:.1} ms, proof {} bytes, VmHWM {:.0} MB",
                        ms(stats.run_time),
                        ms(stats.prove_time),
                        ms(t.elapsed()),
                        proof_size(&node),
                        vm_hwm_mb()
                    );
                    if it == 0 && pi == 0 {
                        println!("level {level} tables: {:?}", stats.tables);
                        println!(
                            "level {level} proof shape (log_h, main, prep, perm, quotient): {:?}",
                            epoch_agg::node::proof_shape(&node)
                        );
                    }
                    let mut wrong = expected.clone();
                    wrong[3] += F::from_u32(1);
                    assert!(iverifier.verify(&node, &wrong).is_err());
                    if is_root {
                        let mut b = binding;
                        b.pd_agg[31] ^= 1;
                        let wrong_pd = statement::epoch_statement(&node_digest, &b);
                        assert!(
                            iverifier.verify(&node, &wrong_pd).is_err(),
                            "wrong pd_agg accepted"
                        );
                        let mut b = binding;
                        b.m += 1;
                        let wrong_m = statement::epoch_statement(&node_digest, &b);
                        assert!(
                            iverifier.verify(&node, &wrong_m).is_err(),
                            "wrong m accepted"
                        );
                        let mut b = binding;
                        b.epoch += 1;
                        let wrong_e = statement::epoch_statement(&node_digest, &b);
                        assert!(
                            iverifier.verify(&node, &wrong_e).is_err(),
                            "wrong epoch accepted"
                        );
                        println!(
                            "epoch root: (E, S_E', pd_agg) bound; wrong pd_agg / m / E rejected"
                        );
                    }
                    last = Some(node);
                }
                next.push((last.unwrap(), node_digest));
            }
            child_verifier = iverifier;
            level_proofs = next;
        }
        println!("tree of {n_tx} transactions (depth {depth}) verified");
    }
    println!("done, VmHWM {:.0} MB", vm_hwm_mb());
}
