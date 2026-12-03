//! Per-node costs of the D65 relations with the real leaves (measurement, not a check):
//! key generation of all 29 relations, one proof of every leaf template (`L2`, `L8` with real
//! transaction proofs, `BL`, `CL`), inner nodes, and the chain steps `B_0`, `C_1` of a devnet
//! chain (`support::chain`), with build, run + prove time, verification time, proof size and
//! peak RSS.
//!
//! ```text
//! EPOCH_BENCH_SET=v1|test RAYON_NUM_THREADS=16 taskset -c 0-15 \
//!   cargo test --release -p kd-epoch --test bench_nodes -- --ignored --nocapture
//! ```

use std::time::Instant;

mod support;

use kd_epoch::config::F;
use kd_epoch::native::synth::{EpochBuilder, SynthBlock, digest, synthetic_start, testkit_tx};
use kd_epoch::native::{LeafJob, replay};
use kd_epoch::prover::{NoStore, Node, Progress, Prover};
use kd_epoch::statement::{Dig8, root_level, task_level_of};
use kd_epoch::{ParamSet, RelationId};
use p3_field::PrimeCharacteristicRing;
use support::chain::{BlockPlan, Builder, Scenario, devnet};

fn hwm_mb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|kb| kb.parse::<u64>().ok())
        })
        .map_or(0, |kb| kb / 1024)
}

fn reset_hwm() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

fn report(what: &str, t: Instant, n: &Node, prover: &Prover) {
    let prove = t.elapsed();
    let v = Instant::now();
    prover
        .verify_node(n.id, &n.bytes, &n.statement)
        .expect("verifies");
    println!(
        "NODE {what:<10} {:<4} prove {:>7.2} s  verify {:>5.3} s  bytes {:>8}  peak RSS {:>6} MB",
        n.id.name(),
        prove.as_secs_f64(),
        v.elapsed().as_secs_f64(),
        n.bytes.len(),
        hwm_mb()
    );
}

#[test]
#[ignore = "measurement: minutes of proving"]
fn node_costs() {
    let set = match std::env::var("EPOCH_BENCH_SET").as_deref() {
        Ok("test") => ParamSet::TEST,
        _ => ParamSet::V1,
    };
    println!(
        "set {} threads {} loadavg {}",
        set.name,
        rayon::current_num_threads(),
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    );
    let t0 = Instant::now();
    let prover = Prover::new(set, &mut |g| {
        println!(
            "KEYGEN {:<4} heights {:?} ops {:?} build {:.1} s sample run {:.2} s prove {:.2} s key {} B hash {}",
            g.id.name(),
            g.heights,
            g.ops,
            g.build.as_secs_f64(),
            g.run.as_secs_f64(),
            g.prove.as_secs_f64(),
            g.relation.key.len(),
            hex::encode(g.relation.hash())
        );
    })
    .expect("prover");
    println!(
        "keygen {:.0} s, VK_C {}",
        t0.elapsed().as_secs_f64(),
        hex::encode(kd_epoch::statement::digest_bytes(&prover.vk().expect("vk")))
    );

    // Build and prepare every proving relation the runs below use (separately timed).
    let mut ids: Vec<RelationId> = kd_epoch::leaf::Template::ALL
        .iter()
        .map(|&t| RelationId::Leaf(t))
        .collect();
    ids.extend([
        RelationId::Inner(2),
        RelationId::Inner(3),
        RelationId::Inner(4),
        RelationId::Base,
        RelationId::Chain,
    ]);
    for id in ids {
        reset_hwm();
        let s = Instant::now();
        prover.prepare(id).expect("prepare");
        println!(
            "BUILD {:<4} {:>6.2} s  peak RSS {:>6} MB",
            id.name(),
            s.elapsed().as_secs_f64(),
            hwm_mb()
        );
    }

    // Leaves with real transactions, and CL / BL leaves, of one synthetic epoch.
    let spec: [(usize, u8, u128, u64); 3] = [(2, 0, 1, 70), (2, 1, 3, 71), (8, 0, 2, 72)];
    let txs: Vec<_> = spec
        .iter()
        .enumerate()
        .map(|(i, &(n, tier, f, a))| testkit_tx(500 + i as u64, n, tier, f, a).expect("tx"))
        .collect();
    let start = synthetic_start(79, 3, 2, |_| 1).expect("start");
    let mut e = EpochBuilder::new(4, 20, 100, start);
    for (t, &(_, _, f, a)) in txs.iter().zip(&spec) {
        e.anchor(a, t.statement.root, f);
    }
    e.fill(|h| {
        let mut b = SynthBlock::miner(h, 2_000_000);
        match h {
            81 => b.txs = vec![txs[0].clone(), txs[1].clone()],
            83 => b.txs = vec![txs[2].clone()],
            85 => {
                b = SynthBlock::miner(h, 2_000_000);
                for k in 1..80 {
                    b.coinbase.push((digest(9000 + k), 1_000_000 + k));
                }
            }
            _ => {}
        }
        b
    });
    let data = e.build().expect("epoch");
    let mut jobs: Vec<LeafJob> = Vec::new();
    let r = replay(&data, &mut |j| {
        jobs.push(j);
        Ok(())
    })
    .expect("replay");
    let d = root_level(r.n);
    let pd: Dig8 = core::array::from_fn(|i| F::from_u64(i as u64 + 1));
    let zero = [F::ZERO; 8];
    let leaf_pd = if task_level_of(d) == 1 { pd } else { zero };
    println!(
        "synthetic epoch: n = {}, d = {d}, templates {:?}",
        r.n, r.templates
    );
    let mut done = std::collections::BTreeSet::new();
    let mut proven: Vec<Node> = Vec::new();
    for j in &jobs {
        let t = j.witness.template;
        if j.index >= 2 && !done.insert(t) {
            continue;
        }
        done.insert(t);
        reset_hwm();
        let s = Instant::now();
        let n = prover.prove_leaf(j, d, &leaf_pd).expect("leaf");
        report("leaf", s, &n, &prover);
        if j.index < 2 {
            proven.push(n);
        }
    }
    if proven.len() == 2 {
        reset_hwm();
        let s = Instant::now();
        let k2_pd = if task_level_of(d) <= 2 { pd } else { zero };
        let n = prover
            .prove_inner(2, &proven[0], Some(&proven[1]), &k2_pd)
            .expect("inner");
        report("inner", s, &n, &prover);
    }

    // The chain steps `B_0`, `C_1` over the transition trees of a devnet chain (every inner
    // level and both chain relations prepared above).
    let blocks = (1..=16u64)
        .map(|h| BlockPlan {
            miner_outputs: usize::try_from(h % 4).unwrap_or(0),
            ..BlockPlan::default()
        })
        .collect();
    let chain = Builder::build(&Scenario {
        params: devnet(8),
        seed: 3,
        blocks,
    });
    let mut prev: Option<Node> = None;
    for e in 0..2u64 {
        let data = &chain.tracker.epoch_data(e).expect("epoch data");
        reset_hwm();
        let s = Instant::now();
        let out = prover.prove_epoch(data, prev.as_ref(), &pd, &mut NoStore, &mut |p| {
            if let Progress::Node(n) = p {
                println!(
                    "  E{e} ({}, {}) {:.2} s {} B",
                    n.level,
                    n.index,
                    n.prove.as_secs_f64(),
                    n.bytes
                );
            }
        });
        let out = match out {
            Ok(o) => o,
            Err(err) => {
                println!("EPOCH {e}: not proven: {err}");
                continue;
            }
        };
        println!(
            "EPOCH {e}: n = {} d = {} total {:.1} s",
            out.n,
            out.d,
            s.elapsed().as_secs_f64()
        );
        let c = out.nodes.last().expect("chain timing");
        println!(
            "NODE chain      {:<4} prove {:>7.2} s  bytes {:>8}  peak RSS {:>6} MB",
            out.chain.id.name(),
            c.prove.as_secs_f64(),
            out.chain.bytes.len(),
            hwm_mb()
        );
        assert!(out.chain.bytes.len() as u64 <= kd_core::types::MAX_EPOCH_PROOF_BYTES);
        assert_eq!(
            out.chain.id,
            if e == 0 {
                RelationId::Base
            } else {
                RelationId::Chain
            }
        );
        prev = Some(out.chain);
    }
}
