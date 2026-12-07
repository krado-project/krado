//! Benchmark of epoch aggregation through the aggregator's scheduler and backend
//! (`solo::prove_alone`: the same per-node backend, store and scheduling as the daemon) under
//! the consensus parameters (`ParamSet::V1`), on synthetic epochs of the mainnet shape
//! (`EPOCH_LEN = 720`, `ANCHOR_WINDOW = 100`):
//!
//! * `m = 0`: epoch 0 (empty blocks), the whole tree and the base chain step `B_0`;
//! * `m > 0`: epoch 1 with `m` real 2→2 transactions in its first 80 blocks (real V1 proofs;
//!   their notes in one shared note tree anchored at height 700, built with the native hashes),
//!   the whole transition tree; the chain step `C_E` costs one inner-profile node (S4, `epoch-aggregation.md` §11);
//! * `p2pool = k`: epoch 1 without transactions in which `k` blocks carry a P2Pool coinbase of
//!   257 miner outputs (`docs/design/p2pool.md` §5.2, §12.2), at heights `720 + 61·j`, so that
//!   each block's 255 non-inline outputs and their maturity 60 blocks later both fall in the
//!   epoch (2 × 255 `C` units, 8 `CL` leaves); the other blocks have one output.
//!
//! Environment: `BENCH_M` (comma-separated, default `0,100`), `BENCH_P2POOL` (comma-separated
//! `k`, default none), `BENCH_JOBS` (`jobs×threads` comma-separated, default `1x16`; empty:
//! only the leaf counts, no keys and no proofs), `BENCH_MAX_NODES` (stop after that many node
//! proofs and extrapolate; default: the whole tree), `BENCH_INNER_CACHE` (prepared inner
//! relations kept, default 16).
//!
//! `cargo test --release -p kd-aggregator --test bench_epoch -- --ignored --nocapture`

#![allow(
    clippy::unwrap_used,
    clippy::float_arithmetic,
    clippy::cast_possible_truncation
)]

use std::sync::Arc;
use std::time::Instant;

use kd_agg_net::payee::Pd;
use kd_agg_net::proof::PrevChain;
use kd_aggregator::backend::{Backend, EpochWork};
use kd_aggregator::solo::prove_alone;
use kd_aggregator::{DiskStore, keys};
use kd_circuit::{ProofParams, StarkProver};
use kd_consensus::crypto::PoseidonCrypto;
use kd_core::crypto::{digest_bytes, wide_bytes};
use kd_core::keys::{owner_key, payment_destination};
use kd_core::note::{note_commitment, nullifier, output_rho};
use kd_core::statement::TxStatement;
use kd_core::tree::{DEPTH, empty_roots};
use kd_core::types::WideDigest;
use kd_core::witness::{OutputNote, SpendInput, TxWitnessData};
use kd_crypto::poseidon::{self as native, DS_AK, DS_NK, DigestFe, Fe};
use kd_epoch::ParamSet;
use kd_epoch::native::model::{tx_implied_fee, tx_nominal_weight};
use kd_epoch::native::synth::{EpochBuilder, SynthBlock, genesis_start, synthetic_start, wide};
use kd_epoch::native::{EpochData, TxData};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use rayon::prelude::*;

const EPOCH_LEN: u64 = 720;
const ANCHOR_WINDOW: u64 = 100;
/// The anchor height of every transaction of epoch 1 (`< s(1) − 1 = 719`).
const ANCHOR: u64 = 700;
/// Blocks of epoch 1 holding transactions (heights 720 … 799, within `ANCHOR_WINDOW` of
/// `ANCHOR`).
const TX_BLOCKS: usize = 80;

fn fe(r: &mut StdRng) -> Fe {
    Fe::reduce_u64(r.random::<u64>())
}

fn dig(r: &mut StdRng) -> DigestFe {
    core::array::from_fn(|_| fe(r))
}

fn wide_r(r: &mut StdRng) -> native::WideFe {
    core::array::from_fn(|_| fe(r))
}

struct Note {
    sk: DigestFe,
    d: [Fe; 4],
    rho: DigestFe,
    rcm: DigestFe,
    nk: DigestFe,
    v: u64,
    cm: WideDigest,
}

/// `m` honest 2→2 transactions spending `2m` notes of one note tree (positions `0 … 2m − 1`)
/// at fee tier 0 with `F_min = 1`; returns the tree root and the statements with witnesses.
fn shared_tree_txs(seed: u64, m: usize) -> (WideDigest, Vec<(TxStatement, TxWitnessData)>) {
    let c = PoseidonCrypto;
    let mut r = StdRng::seed_from_u64(seed);
    let notes: Vec<Note> = (0..2 * m as u64)
        .map(|k| {
            let sk = dig(&mut r);
            let d: [Fe; 4] = core::array::from_fn(|_| fe(&mut r));
            let rho = dig(&mut r);
            let rcm = dig(&mut r);
            let ak = native::sponge_digest(DS_AK, &sk).unwrap();
            let nk = native::sponge_digest(DS_NK, &sk).unwrap();
            let ok = owner_key(&ak, &nk).unwrap();
            let pd = payment_destination(&ok, &d).unwrap();
            let v = (1u64 << 40) + k;
            let cm = wide_bytes(&note_commitment(&pd, v, &rho, &rcm).unwrap());
            Note {
                sk,
                d,
                rho,
                rcm,
                nk,
                v,
                cm,
            }
        })
        .collect();
    let empty = empty_roots(&c);
    let mut levels: Vec<Vec<WideDigest>> = vec![notes.iter().map(|n| n.cm).collect()];
    for l in 0..DEPTH {
        let cur = &levels[l];
        let next: Vec<WideDigest> = (0..cur.len().div_ceil(2))
            .into_par_iter()
            .map(|i| {
                let a = cur[2 * i];
                let b = cur.get(2 * i + 1).copied().unwrap_or(empty[l]);
                kd_core::crypto::h2(&a, &b).unwrap()
            })
            .collect();
        levels.push(next);
    }
    let root = levels[DEPTH][0];
    let path = |pos: u64| -> Vec<WideDigest> {
        (0..DEPTH)
            .map(|l| {
                let i = usize::try_from((pos >> l) ^ 1).unwrap();
                levels[l].get(i).copied().unwrap_or(empty[l])
            })
            .collect()
    };
    let nominal = tx_nominal_weight(2, [false; 2]).unwrap();
    let fee = tx_implied_fee(0, 1, nominal).unwrap();
    let txs = (0..m)
        .map(|t| {
            let ins = [&notes[2 * t], &notes[2 * t + 1]];
            let nfs: Vec<DigestFe> = ins
                .iter()
                .map(|n| nullifier(&n.nk, &n.rho).unwrap())
                .collect();
            let rest = ins[0].v + ins[1].v - fee;
            let outs = [rest / 3, rest - rest / 3];
            let mut cm_out = [[0u8; 52]; 2];
            let mut outputs = Vec::new();
            for (j, &v) in outs.iter().enumerate() {
                let pd = wide_r(&mut r);
                let rcm = dig(&mut r);
                let rho = output_rho(&nfs[0], u32::try_from(j).unwrap()).unwrap();
                cm_out[j] = wide_bytes(&note_commitment(&pd, v, &rho, &rcm).unwrap());
                outputs.push(OutputNote {
                    pd: wide_bytes(&pd),
                    value: v,
                    rcm: digest_bytes(&rcm),
                });
            }
            let inputs = ins
                .iter()
                .enumerate()
                .map(|(k, n)| SpendInput {
                    sk: digest_bytes(&n.sk),
                    d: native::elements_to_bytes(&n.d).try_into().unwrap(),
                    value: n.v,
                    rho: digest_bytes(&n.rho),
                    rcm: digest_bytes(&n.rcm),
                    path: path(2 * t as u64 + k as u64),
                    position: 2 * t as u64 + k as u64,
                    dummy: false,
                })
                .collect();
            let mut txid = [0u8; 48];
            r.fill(&mut txid);
            (
                TxStatement {
                    pool_id: 1,
                    root,
                    nullifiers: nfs.iter().map(digest_bytes).collect(),
                    cm_out,
                    fee,
                    txid,
                },
                TxWitnessData {
                    inputs,
                    outputs: [outputs[0].clone(), outputs[1].clone()],
                },
            )
        })
        .collect();
    (root, txs)
}

/// Epoch 1 with `m` transactions spread evenly over its 720 blocks (or epoch 0, empty).
fn epoch(m: usize) -> EpochData {
    if m == 0 {
        let mut e = EpochBuilder::new(0, EPOCH_LEN, ANCHOR_WINDOW, genesis_start());
        e.fill(|h| SynthBlock::miner(h, 2_000_000));
        return e.build().unwrap();
    }
    let t = Instant::now();
    let (root, txs) = shared_tree_txs(0xbe7c_0000 + m as u64, m);
    let gen_time = t.elapsed();
    let t = Instant::now();
    let proven: Vec<TxData> = txs
        .par_iter()
        .enumerate()
        .map(|(i, (st, w))| {
            let proof = StarkProver::with_params(ProofParams::V1)
                .insecure_seeded(i as u64)
                .prove_bytes(st, w)
                .unwrap();
            TxData {
                statement: st.clone(),
                anchor_height: ANCHOR,
                fee_tier: 0,
                first_contact: [false; 2],
                proof,
            }
        })
        .collect();
    println!(
        "BENCH_DATA m={m} notes+tree {:.1} s, {m} transaction proofs {:.1} s",
        gen_time.as_secs_f64(),
        t.elapsed().as_secs_f64()
    );
    let start = synthetic_start(EPOCH_LEN - 1, 3, 2, |_| 1).unwrap();
    let mut e = EpochBuilder::new(1, EPOCH_LEN, ANCHOR_WINDOW, start);
    e.anchor(ANCHOR, root, 1);
    let mut it = proven.into_iter();
    let mut k = 0usize;
    e.fill(|h| {
        // Every transaction anchors at ANCHOR, so they fit the first TX_BLOCKS blocks.
        let j = usize::try_from(h - EPOCH_LEN).unwrap().min(TX_BLOCKS - 1);
        let until = (j + 1) * m / TX_BLOCKS;
        let mut b = SynthBlock::miner(h, 2_000_000);
        while k < until {
            b.txs.push(it.next().unwrap());
            k += 1;
        }
        b
    });
    e.build().unwrap()
}

/// Outputs of a P2Pool coinbase: `Q = 256` sampled quanta plus the remainder entry at most,
/// i.e. the structural maximum of 257 miner outputs (06 §6.12.5).
const P2POOL_OUTPUTS: u64 = 257;

/// Epoch 1 without transactions; `k` blocks (heights `720 + 61·j`) have a 257-output coinbase.
fn p2pool_epoch(k: usize) -> EpochData {
    let start = synthetic_start(EPOCH_LEN - 1, 3, 2, |_| 1).unwrap();
    let mut e = EpochBuilder::new(1, EPOCH_LEN, ANCHOR_WINDOW, start);
    let pool: Vec<u64> = (0..k as u64).map(|j| EPOCH_LEN + 61 * j).collect();
    assert!(
        pool.last()
            .is_none_or(|&h| h + kd_consensus::params::COINBASE_MATURITY < 2 * EPOCH_LEN),
        "every P2Pool block must mature inside the epoch"
    );
    e.fill(|h| {
        if pool.contains(&h) {
            SynthBlock {
                coinbase: (0..P2POOL_OUTPUTS)
                    .map(|i| (wide(h * 4096 + i), 1_000_000 + i))
                    .collect(),
                ..SynthBlock::default()
            }
        } else {
            SynthBlock::miner(h, 2_000_000)
        }
    });
    e.build().unwrap()
}

fn env_list(name: &str, default: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_else(|_| default.into())
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

/// `VmHWM` of the process in MB.
fn peak_rss_mb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|k| k.parse::<u64>().ok())
        })
        .map_or(0, |kb| kb / 1024)
}

fn mean(v: &[f64]) -> f64 {
    if v.is_empty() {
        0.0
    } else {
        v.iter().sum::<f64>() / v.len() as f64
    }
}

#[test]
#[ignore = "benchmark: consensus parameters, minutes to hours"]
fn epoch_aggregation_benchmark() {
    let mut cases: Vec<(String, usize, Option<usize>)> = env_list("BENCH_M", "0,100")
        .iter()
        .map(|s| {
            let m: usize = s.parse().unwrap();
            (format!("m={m}"), m, None)
        })
        .collect();
    cases.extend(env_list("BENCH_P2POOL", "").iter().map(|s| {
        let k: usize = s.parse().unwrap();
        (format!("p2pool={k}"), 0, Some(k))
    }));
    let configs: Vec<(usize, usize)> = env_list("BENCH_JOBS", "1x16")
        .iter()
        .map(|s| {
            let (j, t) = s.split_once('x').unwrap();
            (j.parse().unwrap(), t.parse().unwrap())
        })
        .collect();
    let max_nodes: Option<usize> = std::env::var("BENCH_MAX_NODES")
        .ok()
        .and_then(|s| s.parse().ok());
    let cache: usize = std::env::var("BENCH_INNER_CACHE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(16);
    let prover = (!configs.is_empty()).then(|| {
        let t = Instant::now();
        let keydir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("bench-keys");
        let p = keys::load_prover(ParamSet::V1, &keydir, cache).unwrap();
        println!("BENCH_KEYS {:.0} s", t.elapsed().as_secs_f64());
        p
    });
    let pd = Pd::new([5; 52]).unwrap();
    for (label, m, p2pool) in cases {
        let t = Instant::now();
        let data = match p2pool {
            Some(k) => p2pool_epoch(k),
            None => epoch(m),
        };
        println!(
            "BENCH_EPOCH {label} data {:.1} s",
            t.elapsed().as_secs_f64()
        );
        let t = Instant::now();
        let work = Arc::new(EpochWork::new(data, pd).unwrap());
        let replay = t.elapsed();
        let positions: usize = (1..=work.manifest.tree().depth())
            .map(|l| work.manifest.tree().count_at(l) as usize)
            .sum();
        let template = |i: u32| {
            work.manifest
                .leaf_template(i)
                .map_or_else(|| "?".to_owned(), |t| format!("{t:?}"))
        };
        let mut templates = std::collections::BTreeMap::<String, usize>::new();
        for i in 0..work.manifest.n_leaves() {
            *templates.entry(template(i)).or_default() += 1;
        }
        println!(
            "BENCH_MANIFEST {label} n={} d={} k_task={} positions={positions} leaves {templates:?} \
             replay+manifest {:.2} s",
            work.n,
            work.d,
            work.k_task,
            replay.as_secs_f64()
        );
        let Some(prover) = &prover else { continue };
        for &(jobs, threads) in &configs {
            let dir = tempfile::tempdir().unwrap();
            let backend =
                Backend::new(prover.clone(), DiskStore::new(dir.path()), jobs, threads).unwrap();
            let prev = (work.epoch() == 0).then_some(PrevChain {
                epoch: None,
                artifact: Vec::new(),
            });
            let r = prove_alone(&backend, &work, prev, jobs, max_nodes).unwrap();
            let ev = backend.take_events();
            let leaves: Vec<f64> = ev
                .iter()
                .filter(|e| e.level == 1)
                .map(|e| e.time.as_secs_f64())
                .collect();
            let inner: Vec<f64> = ev
                .iter()
                .filter(|e| e.level >= 2)
                .map(|e| e.time.as_secs_f64())
                .collect();
            let mut by_template = std::collections::BTreeMap::<String, Vec<f64>>::new();
            for e in ev.iter().filter(|e| e.level == 1 && !e.reused) {
                by_template
                    .entry(template(e.index))
                    .or_default()
                    .push(e.time.as_secs_f64());
            }
            let by_template: Vec<String> = by_template
                .iter()
                .map(|(t, v)| format!("{t} {:.2} s ({})", mean(v), v.len()))
                .collect();
            println!(
                "BENCH_LEAVES {label} jobs={jobs} {}",
                by_template.join(", ")
            );
            let tree = r.tree_time.as_secs_f64();
            let full = tree * positions as f64 / r.nodes.max(1) as f64;
            let max_bytes = ev.iter().map(|e| e.bytes).max().unwrap_or(0);
            println!(
                "BENCH {label} n={} jobs={jobs} threads={threads} nodes={}/{positions} tree {tree:.1} s \
                 (whole tree {}{full:.0} s) leaf {:.2} s ({}) inner {:.2} s ({}) chain {:.1} s \
                 max proof {max_bytes} B per tx {:.2} s",
                work.n,
                r.nodes,
                if r.nodes < positions { "≈ " } else { "" },
                mean(&leaves),
                leaves.len(),
                mean(&inner),
                inner.len(),
                r.chain_time.as_secs_f64(),
                if m > 0 { full / m as f64 } else { 0.0 },
            );
            println!(
                "BENCH_RSS {label} jobs={jobs} peak {} MB (inner cache {cache})",
                peak_rss_mb()
            );
            prover.release();
            if let Some(c) = &r.chain {
                println!("BENCH_CHAIN {label} epoch proof {} B", c.proof.bytes.len());
            }
        }
    }
}
