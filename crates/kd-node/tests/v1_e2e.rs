//! Heavy end-to-end test of v1 with **real** transaction and epoch proofs (milestone S8 of
//! D65; network, payments, aggregation, sync, recovery and reorgs). Nothing is mocked: every daemon verifies with the real
//! `StarkVerifier` and the pinned epoch keys (`EpochVerifier::v1`), mines with real RandomX
//! (light mode, devnet minimum difficulty), and the wallets prove with the real prover.
//!
//! 1. Three `kradod` processes on 127.0.0.1 over the PQ TLS transport: node 1 mines to
//!    wallet A, node 2 to a burn address, node 3 (`--archive`) relays and serves the
//!    aggregator. `kd-wallet-cli` wallets (deterministic seeds) pay every kind of output: a
//!    first contact to a full address (2→2, KEM ciphertext), a payment on the contact channel,
//!    a first contact to B's second subaddress, a deposit address, an 8→2 payment; change goes
//!    through the self channel. Balances are checked exactly.
//! 2. The aggregator (`e2e::aggregator::aggregator_kind`: the S5 `krado-aggregator`
//!    binary with a fresh payout subaddress per epoch from `kd-wallet-rpc`, or with
//!    `KD_E2E_AGGREGATOR=harness` the in-process harness over `kd_epoch::Prover::prove_epoch`)
//!    proves every epoch with the V1 relations and submits in order; epochs 0…3 must be
//!    claimed, and every claim's payee outputs are checked in the coinbase (05 §5.7).
//! 3. Pruning: once the claim of the epoch of the first payment is `PRUNE_DEPTH` deep, nodes
//!    1 and 2 have deleted its witnesses and epoch proofs; the archival node 3 has not.
//! 4. A fresh default node (4) and a `--state-only` node (5) join: header sync, the chain proof
//!    of the latest claimed epoch (verified with the pinned keys), the snapshot manifest, the
//!    nullifier chunks, the tail with witnesses; both reach the same tip and state (σ);
//!    node 4's `HISTORY` replay completes, node 5 holds no old bodies.
//! 5. Wallet B restored from its seed against node 4 finds all its notes (light-wallet path:
//!    bodies only, SHA3 body roots and σ checked by the wallet), and verifies payment proofs
//!    created by A (one to its second subaddress).
//! 6. A stall of the proofs (05 §5.10, D71): the aggregator is held for more than `PRUNE_DEPTH`
//!    blocks (the miners mine faster meanwhile). Nothing is claimed; the nodes report the proof
//!    lag; they prune the epochs up to the last claim but keep the witnesses of every unproven
//!    epoch, also of blocks more than `PRUNE_DEPTH` deep. During the stall a payer wallet D,
//!    created and funded then, pays B's second subaddress (a first contact). A fresh node (6) syncs from the snapshot of the last claimed
//!    boundary — older than the regular snapshot window of `undo_horizon + EPOCH_LEN` — plus a
//!    tail of more than `PRUNE_DEPTH` blocks with witnesses. The aggregator resumes, catches
//!    up and every epoch is claimed in order with exact payouts; then pruning resumes (also on
//!    node 6), and the aggregator catches up with the tip again before phase 7.
//! 7. A reorganisation across an epoch boundary after a claim, and below a snapshot base: node 2
//!    is isolated and mines a private branch while the public branch crosses a boundary and
//!    claims two epochs, the second ending above the fork; a fresh node (7) syncs from the
//!    snapshot of that second epoch. On reconnection every node switches to the longer private
//!    branch, the disconnected claims return to the pool and are claimed again, and node 7,
//!    whose base was disconnected, syncs again from an older claimed boundary (05 §5.10).
//! 8. Final agreement of all seven nodes; the overlay manifests (`get_epoch_manifest`, 06
//!    §6.10.2) of the epochs the nodes keep the start state of, checked by re-packing and
//!    against the leaf counts and the aggregator's own manifests; timings, bandwidth
//!    (`get_net_stats`) and sizes are written to the report (`KD_E2E_OUT/report.json`, see
//!    docs/benchmarks/v1-e2e.md).
//!
//! Run (release; the build server, see docs/testing.md):
//!
//! ```text
//! cargo build --release -p kd-node -p kd-wallet-cli -p kd-wallet-rpc -p kd-aggregator --bins
//! cargo test --release -p kd-node --test v1_e2e -- --ignored --nocapture
//! ```
//!
//! Environment: `KD_E2E_AGGREGATOR` (`binary`, the default, or `harness`), `KD_E2E_AGG_JOBS`
//! (`--jobs` of the binary, default 2), `RAYON_NUM_THREADS` (prover threads; inherited by every
//! child process; the build server's environment defaults to 12), `KD_E2E_DELAY_MS` (miner
//! pause after each own block, default 0), `KD_E2E_FAST_THREADS` (mining threads of nodes 1
//! and 2 during the stall and until pruning resumes, default 6), `KD_E2E_OUT` (report and logs; default
//! `<work dir>/out`), `KD_E2E_DIR` (work directory, kept), `KD_E2E_KEEP` (keep the temporary
//! work directory), `KD_E2E_STOP_AFTER_PHASE` (`5`: stop after phase 5, report marked partial;
//! default: every phase), `KD_BIN_DIR` (directory of `kd-wallet-cli`,
//! `kd-wallet-rpc` and `krado-aggregator`). Every child process is killed when the test
//! ends, also on panic.
//!
//! `KD_E2E_LAGGED_REORG=1` replaces only phase 7 with the controlled expired-boundary
//! regression in `e2e::lagged_reorg` (real aggregator binary only). It proves that the retained
//! snapshot at the private winner cannot bypass node 1's HISTORY reconstruction: node 7 has
//! node 1 as its sole live peer, and mining/proving stays frozen until recovery is verified.
#![allow(
    clippy::unwrap_used,
    clippy::too_many_lines,
    clippy::cast_precision_loss
)]

mod e2e;
mod ports;

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use e2e::aggregator::{
    AggConfig, AggKind, Aggregator, aggregator_kind, binary_epochs, binary_manifests,
};
use e2e::claims::Checker;
use e2e::procs::{Devnet, NodeOpts, PASSWORD, RUN_LOG, amount, log, started};
use kd_agg_net::manifest::manifest_from_json;
use kd_core::types::{Shape, Tx};
use kd_node::node::manifest::MANIFEST_DEPTH;
use serde_json::{Value, json};

const COIN: u64 = 1_000_000_000_000;
/// Height the chain must reach before the wallets spend (coinbase maturity 60 plus the anchor
/// depth and a margin).
const START_HEIGHT: u64 = 80;
/// The all-zero wide digest (52 bytes, D369) as `--miner-pd`.
const BURN_PD: &str = "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
const _: () = assert!(BURN_PD.len() == 2 * kd_core::field::WIDE_BYTES);
const MIN: u64 = 60;

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn secs(m: u64) -> Duration {
    Duration::from_secs(m)
}

/// A deterministic 24-word seed (birthday 0).
fn mnemonic(tag: u8) -> String {
    kd_crypto::seed::Seed::new([tag; kd_crypto::seed::ENTROPY_BYTES], 0, 0)
        .expect("seed")
        .to_phrase()
}

fn restore(d: &mut Devnet, wallet: &str, node: usize, tag: u8) -> String {
    let m = mnemonic(tag);
    let v = d
        .wallet_env(wallet, node, &["restore"], &[("KD_WALLET_MNEMONIC", &m)])
        .unwrap_or_else(|e| panic!("{e}"));
    v["address"].as_str().expect("address").to_owned()
}

fn pd_of(d: &mut Devnet, wallet: &str, node: usize) -> String {
    d.wallet(wallet, node, &["miner-pd"])["pd"]
        .as_str()
        .expect("pd")
        .to_owned()
}

fn pd_bytes(s: &str) -> [u8; 52] {
    hex::decode(s).expect("hex").try_into().expect("44 bytes")
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("u64: {v}"))
}

/// A mined payment.
struct Payment {
    txid: String,
    fee: u128,
    height: u64,
    tx: Tx,
}

/// Sends `value` from `from` to `to` (through node `node`), waits until it is mined and the
/// nodes have converged two blocks above it.
fn pay(
    d: &mut Devnet,
    node: usize,
    from: &str,
    to: &str,
    value: u64,
    extra: &[&str],
    what: &str,
) -> Payment {
    let h0 = d.height(node);
    let v = value.to_string();
    let mut args = vec!["send", to, v.as_str()];
    args.extend_from_slice(extra);
    let s = d.wallet(from, node, &args);
    let txid = s["txid"].as_str().expect("txid").to_owned();
    let (height, tx) = d.wait(&format!("{what} to be mined"), secs(30 * MIN), |d| {
        d.find_tx(node, &txid, h0)
    });
    log(format!(
        "{what}: {txid} mined at height {height} ({:?})",
        tx.shape
    ));
    d.wait_converged(height + 2, 1, secs(30 * MIN));
    Payment {
        txid,
        fee: amount(&s["fee"]),
        height,
        tx,
    }
}

/// Waits until wallet `w` has more than `min` spendable.
fn wait_spendable(d: &mut Devnet, w: &str, node: usize, min: u128) {
    let deadline = Instant::now() + secs(60 * MIN);
    loop {
        let b = d.wallet(w, node, &["balance"]);
        if amount(&b["spendable"]) > min {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{w} never reached {min} spendable: {b}"
        );
        let h = d.height(node);
        d.wait_converged(h + 3, 1, secs(30 * MIN));
    }
}

/// The first height of node `i`'s main chain whose header has `epochs_proven > epoch`
/// (the block claiming `epoch`), searching `from..=to`.
fn claim_height(d: &Devnet, i: usize, epoch: u64, from: u64, to: u64) -> Option<(u64, String)> {
    let mut h = from;
    while h <= to {
        let blocks = d.blocks(i, h, (to + 1 - h).min(100));
        if blocks.is_empty() {
            return None;
        }
        for (id, header, _) in &blocks {
            if header.epochs_proven > epoch {
                return Some((header.height, id.clone()));
            }
        }
        h += blocks.len() as u64;
    }
    None
}

fn info_u64(d: &Devnet, i: usize, k: &str) -> Option<u64> {
    d.info(i).and_then(|v| v[k].as_u64())
}

/// Whether node `i` deleted the witnesses and epoch proofs of `epoch` (`get_epoch_info`).
fn epoch_pruned(d: &Devnet, i: usize, epoch: u64) -> bool {
    d.epoch_info(i, epoch).is_some_and(|v| v["pruned"] == true)
}

/// Whether node `i` serves the witnesses of its main-chain block at height `h`.
fn has_witnesses(d: &Devnet, i: usize, h: u64) -> bool {
    d.block_id_at(i, h)
        .is_some_and(|id| d.rpc(i, "get_witnesses", json!({ "id": id })).is_ok())
}

/// `σ` of the main-chain block at `h` of node `i` (hex).
fn sigma_at(d: &Devnet, i: usize, h: u64) -> Value {
    d.rpc(i, "get_blocks", json!({"from": h, "count": 1}))
        .ok()
        .and_then(|v| v.get(0).map(|b| b["state"].clone()))
        .unwrap_or(Value::Null)
}

/// The overlay manifests (`get_epoch_manifest`, 06 §6.10.2) of epoch 0 and of every epoch
/// whose start boundary the nodes keep (`undo_horizon + EPOCH_LEN` below the tip): node 3's
/// answer is re-packed and its id recomputed (`manifest_from_json`), its leaf count is the
/// consensus `n(E)`, every other node that keeps the start state answers the same id, and the
/// binary aggregator logged that manifest when it proved the epoch.
fn check_manifests(
    d: &Devnet,
    kind: AggKind,
    tip: u64,
    params: &kd_consensus::params::Params,
) -> Value {
    let len = params.epoch_len;
    let window = params.reorg_horizon() + len;
    let hi = (tip + 1).saturating_sub(MANIFEST_DEPTH) / len;
    let kept = (1..hi).filter(|e| e * len - 1 + window >= tip + 2);
    let epochs: Vec<u64> = std::iter::once(0).chain(kept).collect();
    assert!(epochs.len() >= 4, "manifests of epochs {epochs:?}");
    let mut logged = binary_manifests(&d.path("aggregator.log"));
    let mut out = Vec::new();
    for &e in &epochs {
        let v = d
            .rpc(2, "get_epoch_manifest", json!({ "epoch": e }))
            .unwrap_or_else(|err| panic!("manifest of epoch {e}: {err}"));
        let (m, blocks) = manifest_from_json(&v).unwrap_or_else(|err| panic!("epoch {e}: {err}"));
        let n_e = d.epoch_info(2, e).and_then(|i| i["n_leaves"].as_u64());
        assert_eq!(Some(u64::from(m.n_leaves())), n_e, "epoch {e}: n(E)");
        let id = hex::encode(m.id());
        let mut same = Vec::new();
        for i in (0..d.nodes.len()).filter(|&i| i != 2) {
            match d.rpc(i, "get_epoch_manifest", json!({ "epoch": e })) {
                Ok(w) => {
                    assert_eq!(
                        w["manifest_id"], v["manifest_id"],
                        "epoch {e} on {}",
                        d.nodes[i].name
                    );
                    same.push(d.nodes[i].name.clone());
                }
                // Nodes 1 and 4 (default nodes with every body) keep what node 3 keeps; the
                // others may lack the start state of an epoch or a body (below their base, a
                // HISTORY replay still running, `--state-only`).
                Err(err) => assert!(
                    ![0, 3].contains(&i),
                    "epoch {e} on {}: {err}",
                    d.nodes[i].name
                ),
            }
        }
        if kind == AggKind::Binary {
            // The aggregator may still be behind the tip (nothing is mined any more, so it
            // catches up): wait until it has prepared the epoch on the final chain.
            let prefix = &id[..16];
            let deadline = Instant::now() + Duration::from_secs(30 * 60);
            while !logged.get(&e).is_some_and(|s| s.contains(prefix)) {
                if Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_secs(5));
                logged = binary_manifests(&d.path("aggregator.log"));
            }
            assert!(
                logged.get(&e).is_some_and(|s| s.contains(prefix)),
                "epoch {e}: manifest {prefix} not among the aggregator's {:?}",
                logged.get(&e)
            );
        }
        log(format!(
            "manifest of epoch {e}: {} leaves, {} blocks, id {}…, same on {same:?}",
            m.n_leaves(),
            blocks.len(),
            &id[..16]
        ));
        out.push(json!({"epoch": e, "n": m.n_leaves(), "manifest_id": id, "same_on": same}));
    }
    json!(out)
}

#[test]
#[ignore = "heavy: five daemons, real RandomX, real transaction and epoch proofs (docs/testing.md)"]
fn v1_end_to_end_with_real_proofs() {
    let _ = started();
    let params = kd_node::config::Network::Devnet.params();
    let len = params.epoch_len;
    let prune = params.prune_depth;
    let delay = env_u64("KD_E2E_DELAY_MS", 0);
    // The harness proves on the test process's global rayon pool (RAYON_NUM_THREADS).
    let threads = usize::try_from(env_u64("RAYON_NUM_THREADS", 16)).unwrap_or(16);
    let kind = aggregator_kind();
    let lagged_reorg = match std::env::var("KD_E2E_LAGGED_REORG").as_deref() {
        Ok("1") => true,
        Ok("0") | Err(_) => false,
        Ok(other) => panic!("KD_E2E_LAGGED_REORG={other}: expected 0 or 1"),
    };
    assert!(
        !lagged_reorg || kind == AggKind::Binary,
        "lagged reorg mode requires the real aggregator binary so all proving can be frozen"
    );
    let mut d = Devnet::new(PathBuf::from(env!("CARGO_BIN_EXE_kradod")));
    if kind == AggKind::Binary {
        for b in ["krado-aggregator", "kd-wallet-rpc"] {
            assert!(
                d.bin.join(b).exists(),
                "{b} not found in {}: cargo build --release -p kd-aggregator -p kd-wallet-rpc --bins",
                d.bin.display()
            );
        }
    }
    let out = std::env::var_os("KD_E2E_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| d.path("out"));
    std::fs::create_dir_all(&out).expect("out dir");
    let _ = RUN_LOG.set(out.join("e2e.log"));
    log(format!(
        "work directory {}, output {}, aggregator {kind:?}, {threads} prover threads",
        d.dir.display(),
        out.display()
    ));
    let mut report = json!({
        "aggregator": format!("{kind:?}"),
        "lagged_reorg": lagged_reorg,
        "prover_threads": threads,
        "miner_delay_ms": delay,
        "epoch_len": len,
        "prune_depth": prune,
        "phases": {},
    });
    let phase = |report: &mut Value, name: &str, t: Instant| {
        let s = t.elapsed().as_secs_f64();
        log(format!("==== phase {name} done in {s:.0}s ===="));
        report["phases"][name] = json!(s);
    };

    // ------------------------------------------------------------------ 1. network, wallets
    let t_phase = Instant::now();
    let n1 = d.add_node("node1", vec![]);
    let n2 = d.add_node("node2", vec![]);
    let n3 = d.add_node("node3", vec![]);
    let _ = restore(&mut d, "a.wallet", n3, 0xA1);
    let addr_b = restore(&mut d, "b.wallet", n3, 0xB2);
    let _ = restore(&mut d, "g.wallet", n3, 0x61);
    let pd_a = pd_of(&mut d, "a.wallet", n3);
    let pd_g = pd_of(&mut d, "g.wallet", n3);
    let miner = |pd: &str, threads: usize| NodeOpts {
        mine: Some(pd.to_owned()),
        threads,
        delay_ms: delay,
        ..NodeOpts::default()
    };
    // Each node binds port 0; the next one is configured with the ports read back (T10).
    d.start_node(n1, miner(&pd_a, 1));
    let p1 = d.nodes[n1].p2p;
    d.nodes[n2].peers = vec![p1];
    d.start_node(n2, miner(BURN_PD, 1));
    let p2 = d.nodes[n2].p2p;
    d.nodes[n3].peers = vec![p1, p2];
    d.start_node(
        n3,
        NodeOpts {
            archive: true,
            ..NodeOpts::default()
        },
    );
    let p3 = d.nodes[n3].p2p;
    for i in [n1, n2, n3] {
        d.wait_rpc(i);
    }
    // The binary takes a fresh subaddress of wallet G per epoch from G's wallet RPC (HTTP Basic
    // credentials in the URL); the harness pays G's subaddress 0.
    let g_rpc = if kind == AggKind::Binary {
        let mut c = Command::new(d.bin.join("kd-wallet-rpc"));
        c.args(["--network", "devnet", "--wallet"])
            .arg(d.path("g.wallet"))
            .args(["--node", &d.url(n3)])
            .args(["--rpc-bind", "127.0.0.1:0"])
            .args(["--rpc-login", "agg:e2e-aggregator-secret"])
            .env("KD_WALLET_PASSWORD", PASSWORD)
            .env("RUST_LOG", "info")
            .env("NO_COLOR", "1");
        let addr = d.spawn_other_listening("wallet-rpc-g", c, ports::WALLET_RPC);
        let url = format!("http://agg:e2e-aggregator-secret@{addr}");
        d.wait("kd-wallet-rpc of G", secs(5 * MIN), |d| {
            d.call_url(&url, "get_height", Value::Null).ok().map(|_| ())
        });
        Some(url)
    } else {
        None
    };
    let agg_cfg = AggConfig {
        rpc: d.url(n3),
        params: params.clone(),
        payout: pd_bytes(&pd_g),
        payout_rpc: g_rpc.clone(),
        jobs: usize::try_from(env_u64("KD_E2E_AGG_JOBS", 2)).unwrap_or(2),
        threads,
        work: d.path("aggregator"),
        log: out.join("aggregator.log"),
    };
    let agg = Aggregator::start(&mut d, kind, agg_cfg);
    let shared = agg.shared();
    d.hooks.push(Box::new(move |_| {
        if let Some(e) = &e2e::aggregator::lock(&shared).error {
            panic!("aggregator harness failed: {e}");
        }
    }));
    let (mut checker, claims) = Checker::new(
        n3,
        (kind == AggKind::Harness).then(|| pd_bytes(&pd_g)),
        params.epoch_proof_weight,
        len,
    );
    d.hooks.push(Box::new(move |d| checker.poll(d)));

    // DoD 1: three nodes form a network and stay in consensus while two of them mine.
    let at = d.wait_converged(START_HEIGHT, 3, secs(120 * MIN));
    log(format!(
        "converged at height {at} (heights {:?})",
        d.heights()
    ));
    wait_spendable(&mut d, "a.wallet", n3, u128::from(125 * COIN));

    // DoD 2: every kind of payment.
    let t1 = pay(
        &mut d,
        n3,
        "a.wallet",
        &addr_b,
        3 * COIN,
        &[],
        "first contact",
    );
    d.wallet("a.wallet", n3, &["sync"]);
    let t2 = pay(
        &mut d,
        n3,
        "a.wallet",
        &addr_b,
        2 * COIN,
        &[],
        "contact channel",
    );
    // A pays B's second subaddress (a first contact to another full address of B).
    let sub1 = d.wallet("b.wallet", n3, &["address", "--new"]);
    assert_eq!(sub1["sub"], 1, "{sub1}");
    let sub1_addr = sub1["address"].as_str().expect("address").to_owned();
    d.wallet("a.wallet", n3, &["sync"]);
    let t4 = pay(
        &mut d,
        n3,
        "a.wallet",
        &sub1_addr,
        4 * COIN,
        &[],
        "second subaddress",
    );
    d.wallet("a.wallet", n3, &["sync"]);
    let dep = d.wallet("b.wallet", n3, &["address", "--new-deposit"]);
    let dep_addr = dep["address"].as_str().expect("deposit").to_owned();
    let t5 = pay(
        &mut d,
        n3,
        "a.wallet",
        &dep_addr,
        COIN,
        &[],
        "deposit address",
    );
    d.wallet("a.wallet", n3, &["sync"]);
    wait_spendable(&mut d, "a.wallet", n3, u128::from(102 * COIN));
    let t6 = pay(&mut d, n3, "a.wallet", &addr_b, 100 * COIN, &[], "8→2");
    let pays = [&t1, &t2, &t4, &t5, &t6];
    let fees_a: u128 = pays.iter().map(|p| p.fee).sum();
    assert_eq!(t1.tx.shape, Shape::TwoToTwo);
    assert!(
        t1.tx.outputs.iter().any(|o| o.kem_ct.is_some()),
        "first contact carries a KEM ciphertext"
    );
    assert_eq!(t2.tx.shape, Shape::TwoToTwo);
    assert!(
        t2.tx.outputs.iter().all(|o| o.kem_ct.is_none()),
        "contact channel: no KEM ciphertext"
    );
    assert_eq!(t6.tx.shape, Shape::EightToTwo, "100 coins need ≥ 3 notes");
    let last_pay = pays.iter().map(|p| p.height).max().unwrap_or(0);
    d.wait_converged(last_pay + 12, 1, secs(30 * MIN));
    let tr_b = d.wallet("b.wallet", n3, &["transfers"]);
    let list = tr_b.as_array().expect("transfers");
    let ins = list.iter().filter(|t| t["direction"] == "in").count();
    let outs: Vec<&Value> = list.iter().filter(|t| t["direction"] == "out").collect();
    assert_eq!((ins, outs.len()), (5, 0), "{tr_b}");
    let mut expect_b = u128::from(110 * COIN);
    let bal_b = d.wallet("b.wallet", n3, &["balance"]);
    assert_eq!(amount(&bal_b["total"]), expect_b, "{bal_b}");
    assert_eq!(amount(&bal_b["spendable"]), expect_b, "{bal_b}");
    report["payments"] = json!({
        "first_contact": {"txid": t1.txid, "height": t1.height, "shape": "2-2"},
        "contact_channel": {"txid": t2.txid, "height": t2.height, "shape": "2-2"},
        "second_subaddress": {"txid": t4.txid, "height": t4.height},
        "deposit": {"txid": t5.txid, "height": t5.height},
        "eight_to_two": {"txid": t6.txid, "height": t6.height, "shape": format!("{:?}", t6.tx.shape)},
    });
    phase(&mut report, "1_payments", t_phase);

    // ------------------------------------------------------------------ 2. epochs 0…3 claimed
    let t_phase = Instant::now();
    d.wait("epochs 0…3 to be claimed", secs(240 * MIN), |d| {
        (info_u64(d, n3, "epochs_proven")? >= 4).then_some(())
    });
    let tip = d.height(n3);
    let mut claim_heights = BTreeMap::new();
    for e in 0..4u64 {
        let (h, _) = claim_height(&d, n3, e, 1, tip).expect("claim");
        assert!(
            h >= (e + 1) * len - 1 + params.epoch_min_depth,
            "epoch {e} claimed at {h}"
        );
        claim_heights.insert(e, h);
    }
    log(format!("epochs 0…3 claimed at heights {claim_heights:?}"));
    phase(&mut report, "2_claims", t_phase);

    // ------------------------------------------------------------------ 3. pruning
    let t_phase = Instant::now();
    let e_tx = t1.height / len;
    let (ch_tx, _) = d.wait(
        &format!("the claim of epoch {e_tx} (first payment)"),
        secs(240 * MIN),
        |d| {
            let tip = d.height(n3);
            claim_height(d, n3, e_tx, (e_tx + 1) * len, tip)
        },
    );
    d.wait_converged(ch_tx + prune + 2, 1, secs(120 * MIN));
    let t1_id = d.block_id_at(n3, t1.height).expect("block of t1");
    let pruned_on = |d: &Devnet, i: usize| -> bool {
        d.rpc(i, "get_witnesses", json!({"id": t1_id})).is_err()
            && d.epoch_info(i, e_tx).is_some_and(|v| v["pruned"] == true)
    };
    d.wait("nodes 1 and 2 to prune", secs(20 * MIN), |d| {
        (pruned_on(d, n1) && pruned_on(d, n2)).then_some(())
    });
    assert!(
        d.rpc(n3, "get_witnesses", json!({"id": t1_id})).is_ok(),
        "the archival node keeps every witness"
    );
    assert!(d.epoch_info(n3, e_tx).is_some_and(|v| v["pruned"] == false));
    let sizes: Vec<u64> = [n1, n2, n3]
        .iter()
        .map(|&i| Devnet::du(&d.nodes[i].datadir))
        .collect();
    log(format!(
        "epoch {e_tx} (claimed at {ch_tx}) pruned on nodes 1 and 2; datadir bytes {sizes:?}"
    ));
    report["pruning"] = json!({"epoch": e_tx, "claimed_at": ch_tx, "datadir_bytes": sizes});
    phase(&mut report, "3_pruning", t_phase);

    // ------------------------------------------------------------------ 4. fresh nodes
    let t_phase = Instant::now();
    let ep_before = info_u64(&d, n3, "epochs_proven").expect("epochs_proven");
    let n4 = d.add_node("node4", vec![p1, p2, p3]);
    let n5 = d.add_node("node5", vec![p1, p2, p3]);
    d.start_node(n4, NodeOpts::default());
    d.start_node(
        n5,
        NodeOpts {
            state_only: true,
            ..NodeOpts::default()
        },
    );
    let t_sync = Instant::now();
    let mut sync = json!({});
    for (i, name) in [(n4, "node4"), (n5, "node5")] {
        d.wait(
            &format!("{name} to sync from a snapshot"),
            secs(90 * MIN),
            |d| (!d.log_lines(i, "synced from a state snapshot").is_empty()).then_some(()),
        );
        let snap_secs = t_sync.elapsed().as_secs_f64();
        let set = vec![n1, n2, n3, i];
        let h = d.height(n3);
        d.wait_converged_set(&set, h, 0, secs(60 * MIN));
        let tip_secs = t_sync.elapsed().as_secs_f64();
        sync[name] = json!({"snapshot_secs": snap_secs, "tip_secs": tip_secs});
        log(format!(
            "{name}: snapshot after {snap_secs:.0}s, tip after {tip_secs:.0}s"
        ));
    }
    d.wait("node4's HISTORY replay", secs(90 * MIN), |d| {
        (d.info(n4)?["history"] == "complete").then_some(())
    });
    sync["node4"]["history_secs"] = json!(t_sync.elapsed().as_secs_f64());
    let ep_after = info_u64(&d, n3, "epochs_proven").expect("epochs_proven");
    for (i, name) in [(n4, "node4"), (n5, "node5")] {
        let inf = d.info(i).expect("info");
        let base = inf["base"]["epoch"].as_u64().expect("base epoch");
        assert!(
            base + 1 >= ep_before && base < ep_after,
            "{name}: base epoch {base}, latest claimed {}…{}",
            ep_before - 1,
            ep_after - 1
        );
        let need = |pat: &str| {
            let l = d.log_lines(i, pat);
            assert!(!l.is_empty(), "{name}: no '{pat}' in its log");
            l.last().cloned().unwrap_or_default()
        };
        let cp = need("chain proof verified");
        assert!(cp.contains(&format!("epoch={base}")), "{name}: {cp}");
        need("snapshot manifest verified");
        need("snapshot chunks verified");
        sync[name]["base"] = inf["base"].clone();
        sync[name]["history"] = inf["history"].clone();
        log(format!(
            "{name}: base {} history {}",
            inf["base"], inf["history"]
        ));
    }
    assert!(
        !d.log_lines(n4, "HISTORY replay complete").is_empty(),
        "node 4 replayed the bodies below its base"
    );
    assert!(d.log_lines(n5, "HISTORY replay").is_empty());
    assert_eq!(d.info(n5).expect("info")["history"], "off");
    assert_eq!(d.info(n5).expect("info")["state_only"], true);
    // Same state: σ of a common block computed by every node, totals.
    let h = d.wait_converged(0, 2, secs(30 * MIN));
    let sigma = |d: &Devnet, i: usize| -> Value {
        d.rpc(i, "get_blocks", json!({"from": h, "count": 1}))
            .expect("blocks")[0]["state"]
            .clone()
    };
    let s1 = sigma(&d, n1);
    assert!(s1.is_string(), "σ at {h}: {s1}");
    for i in [n2, n3, n4, n5] {
        assert_eq!(sigma(&d, i), s1, "σ of block {h} on {}", d.nodes[i].name);
    }
    // node 4 replayed the bodies from genesis; node 5 (state-only) holds none below its base.
    assert_eq!(
        d.blocks(n4, 1, 1).len(),
        1,
        "node 4 serves the old bodies after its replay"
    );
    assert!(
        d.blocks(n5, 1, 1).is_empty(),
        "a state-only node holds no bodies at or below its base"
    );
    report["sync"] = sync;
    phase(&mut report, "4_fresh_nodes", t_phase);

    // ------------------------------------------------------------------ 5. wallet restore
    let t_phase = Instant::now();
    let b2 = restore(&mut d, "b2.wallet", n4, 0xB2);
    assert_eq!(b2, addr_b);
    let bal = d.wallet("b2.wallet", n4, &["balance"]);
    assert_eq!(
        amount(&bal["total"]),
        expect_b,
        "restored B on node 4: {bal}"
    );
    let tr = d.wallet("b2.wallet", n4, &["transfers"]);
    let ins2 = tr
        .as_array()
        .expect("transfers")
        .iter()
        .filter(|t| t["direction"] == "in")
        .count();
    assert_eq!(ins2, 5, "{tr}");
    for (p, to, value) in [(&t1, &addr_b, 3 * COIN), (&t4, &sub1_addr, 4 * COIN)] {
        let proof = d.wallet("a.wallet", n3, &["prove-payment", &p.txid])["proof"]
            .as_str()
            .expect("proof")
            .to_owned();
        let v = d.wallet("b2.wallet", n4, &["verify-payment", to, &proof]);
        assert_eq!(v["valid"], true, "{v}");
        assert_eq!(amount(&v["amount"]), u128::from(value), "{v}");
    }
    // Bandwidth up to here (restarts below reset the counters).
    let stats: Vec<Value> = (0..5)
        .map(|i| {
            d.rpc(i, "get_net_stats", Value::Null)
                .expect("get_net_stats")
        })
        .collect();
    let stats_height = d.height(n3);
    phase(&mut report, "5_restore", t_phase);
    // KD_E2E_STOP_AFTER_PHASE=5: end here (phases 6-8 not run); the report says so.
    if env_u64("KD_E2E_STOP_AFTER_PHASE", 8) <= 5 {
        report["partial"] = json!(true);
        report["completed_through_phase"] = json!("5_restore");
        report["not_run"] = json!(["6_stall", "7_reorg", "8_final"]);
        log("KD_E2E_STOP_AFTER_PHASE: stopping after phase 5; phases 6-8 not run");
        finish(report, &mut d, &agg, kind, &out, stats_height, stats);
        return;
    }

    // ------------------------------------------------------------------ 6. stall (05 §5.10)
    let t_phase = Instant::now();
    let undo = params.reorg_horizon();
    let fast = usize::try_from(env_u64("KD_E2E_FAST_THREADS", 6)).unwrap_or(6);
    agg.hold(&d, true);
    // Proofs submitted before the hold are claimed first: the stall starts at the first epoch
    // without a proof anywhere (stable for 10 s on the miner and the aggregator's node).
    let mut seen: Option<(u64, Instant)> = None;
    let e_c = d.wait(
        "the proofs submitted before the hold",
        secs(30 * MIN),
        |d| {
            let ep = info_u64(d, n3, "epochs_proven")?;
            let idle = [n1, n3]
                .iter()
                .all(|&i| d.epoch_info(i, ep).is_some_and(|v| v["pending"] == false));
            match seen {
                Some((e, t)) if idle && e == ep && t.elapsed() >= secs(10) => Some(ep),
                Some((e, _)) if idle && e == ep => None,
                _ => {
                    seen = idle.then(|| (ep, Instant::now()));
                    None
                }
            }
        },
    );
    assert!(e_c >= 1, "epochs were claimed before the stall");
    let (h_c, _) = claim_height(&d, n3, e_c - 1, 1, d.height(n3)).expect("the last claim");
    // last(e_c − 1): the boundary of the highest claimed epoch during the whole stall.
    let last_c = e_c * len - 1;
    let stall_from = d.height(n3);
    log(format!(
        "stall from height {stall_from}: epochs ≥ {e_c} unproven; the last claim (epoch {}) at \
         {h_c}; mining with {fast} threads per miner",
        e_c - 1
    ));
    d.restart_node(n1, miner(&pd_a, fast));
    d.restart_node(n2, miner(BURN_PD, fast));

    // A payer wallet D created and funded during the stall pays B's second subaddress.
    let created = d.wallet("d.wallet", n3, &["create"]);
    let addr_d = created["address"].as_str().expect("address").to_owned();
    d.wallet("a.wallet", n3, &["sync"]);
    let t_fund = pay(
        &mut d,
        n3,
        "a.wallet",
        &addr_d,
        5 * COIN,
        &[],
        "funding of payer D",
    );
    d.wallet("a.wallet", n3, &["sync"]);
    wait_spendable(&mut d, "d.wallet", n4, u128::from(2 * COIN));
    let t_d = pay(
        &mut d,
        n4,
        "d.wallet",
        &sub1_addr,
        2 * COIN,
        &[],
        "D to B's second subaddress",
    );
    expect_b += u128::from(2 * COIN);
    let expect_d = u128::from(3 * COIN) - t_d.fee;
    assert_eq!(t_d.tx.shape, Shape::TwoToTwo);
    assert!(
        t_d.tx.outputs.iter().any(|o| o.kem_ct.is_some()),
        "D's first payment to the subaddress carries a KEM ciphertext"
    );
    report["payments"]["funding_of_d"] = json!({"txid": t_fund.txid, "height": t_fund.height});
    report["payments"]["d_to_second_subaddress"] = json!({"txid": t_d.txid, "height": t_d.height});

    // Long enough that the last claim is PRUNE_DEPTH deep, the boundary of the highest claimed
    // epoch is outside the regular snapshot window (undo_horizon + EPOCH_LEN), the funding of D
    // (an unproven epoch) is PRUNE_DEPTH deep, and more than three epochs wait for a proof.
    let target = (h_c + prune + 2)
        .max(last_c + undo + len + 10)
        .max(t_fund.height + prune + 2)
        .max((e_c + 4) * len + params.epoch_min_depth);
    d.wait_converged(target, 1, secs(90 * MIN));
    let tip = d.height(n3);
    let inf = d.info(n3).expect("info");
    assert_eq!(
        u(&inf["epochs_proven"]),
        e_c,
        "nothing claimed during the stall"
    );
    assert!(u(&inf["proof_lag"]) >= 4, "{inf}");
    assert_eq!(inf["proof_lag_warning"], true, "{inf}");
    // Pruning deletes the data of claimed epochs only (05 §5.10): up to the last claim …
    d.wait(
        &format!("nodes 1 and 2 to prune epoch {}", e_c - 1),
        secs(20 * MIN),
        |d| (epoch_pruned(d, n1, e_c - 1) && epoch_pruned(d, n2, e_c - 1)).then_some(()),
    );
    // … and keeps every witness of the unproven epochs, however deep.
    let tip_epoch = tip / len;
    for i in [n1, n2, n3] {
        for e in e_c..=tip_epoch {
            assert!(
                !epoch_pruned(&d, i, e),
                "{}: unproven epoch {e} pruned",
                d.nodes[i].name
            );
        }
        for p in [&t_fund, &t_d] {
            assert!(
                has_witnesses(&d, i, p.height),
                "{}: witnesses of block {} (unproven epoch, {} deep) deleted",
                d.nodes[i].name,
                p.height,
                tip - p.height
            );
        }
    }
    assert!(
        tip - t_fund.height >= prune,
        "the funding of D is PRUNE_DEPTH deep"
    );
    log(format!(
        "stall at tip {tip}: proof lag {}, epoch {} pruned, epochs {e_c}…{tip_epoch} kept (block \
         {} with witnesses {} deep)",
        inf["proof_lag"],
        e_c - 1,
        t_fund.height,
        tip - t_fund.height
    ));

    // A fresh node syncs from the snapshot of the last claimed boundary, outside the regular
    // snapshot window, and the tail of unproven epochs with witnesses.
    let n6 = d.add_node("node6", vec![p1, p2, p3]);
    d.start_node(n6, NodeOpts::default());
    let t_sync6 = Instant::now();
    d.wait("node6 to sync from a snapshot", secs(60 * MIN), |d| {
        (!d.log_lines(n6, "synced from a state snapshot").is_empty()).then_some(())
    });
    let h = d.height(n3);
    d.wait_converged_set(&[n1, n2, n3, n6], h, 0, secs(60 * MIN));
    let sync6_secs = t_sync6.elapsed().as_secs_f64();
    let inf6 = d.info(n6).expect("info");
    assert_eq!(
        inf6["base"]["epoch"].as_u64(),
        Some(e_c - 1),
        "node6 syncs from the highest claimed epoch: {inf6}"
    );
    assert_eq!(inf6["base"]["height"].as_u64(), Some(last_c), "{inf6}");
    assert!(
        h - last_c > undo + len,
        "the boundary is outside the regular snapshot window"
    );
    let hc = d.wait_converged_set(&[n3, n6], 0, 2, secs(30 * MIN));
    assert_eq!(
        sigma_at(&d, n6, hc),
        sigma_at(&d, n3, hc),
        "σ of block {hc}"
    );
    assert!(sigma_at(&d, n6, hc).is_string());
    log(format!(
        "node6: snapshot of epoch {} (boundary {last_c}, {} below the tip) and a tail of {} \
         blocks with witnesses in {sync6_secs:.0}s",
        e_c - 1,
        h - last_c,
        h - last_c
    ));

    // The aggregator resumes and catches up: every eligible epoch is claimed, in order.
    let tip_r = d.height(n3);
    let e_end = (tip_r + 1 - params.epoch_min_depth) / len;
    agg.hold(&d, false);
    let t_res = Instant::now();
    d.wait(
        &format!("epochs {e_c}…{} to be claimed after the stall", e_end - 1),
        secs(180 * MIN),
        |d| (info_u64(d, n3, "epochs_proven")? >= e_end).then_some(()),
    );
    let catch_secs = t_res.elapsed().as_secs_f64();
    let tip = d.height(n3);
    let mut catch = BTreeMap::new();
    for e in e_c..e_end {
        let (h, _) = claim_height(&d, n3, e, h_c + 1, tip).expect("catch-up claim");
        catch.insert(e, h);
    }
    let hs: Vec<u64> = catch.values().copied().collect();
    assert!(hs.windows(2).all(|w| w[0] <= w[1]), "claims in epoch order");
    let fails = claims.lock().unwrap().failures.clone();
    assert!(fails.is_empty(), "claim checks after the stall: {fails:?}");
    log(format!(
        "after the stall: epochs {e_c}…{} claimed at {catch:?} within {catch_secs:.0}s",
        e_end - 1
    ));
    // Pruning resumes: the epoch of D's funding once its claim is PRUNE_DEPTH deep.
    let e_f = t_fund.height / len;
    let h_cf = catch[&e_f];
    d.wait_converged(h_cf + prune + 2, 1, secs(60 * MIN));
    d.wait(
        &format!("nodes 1, 2 and 6 to prune epoch {e_f}"),
        secs(20 * MIN),
        |d| {
            [n1, n2, n6]
                .iter()
                .all(|&i| epoch_pruned(d, i, e_f) && !has_witnesses(d, i, t_fund.height))
                .then_some(())
        },
    );
    assert!(!epoch_pruned(&d, n3, e_f) && has_witnesses(&d, n3, t_fund.height));
    log(format!(
        "pruning resumed: epoch {e_f} (claimed at {h_cf}) pruned on nodes 1, 2 and 6"
    ));
    d.restart_node(n1, miner(&pd_a, 1));
    d.restart_node(n2, miner(BURN_PD, 1));
    // While the miners ran fast, the aggregator may have fallen behind again (each epoch's
    // node proofs take minutes, the epochs took seconds). Phase 7 needs the last claim of the
    // common chain close to the fork, inside the snapshot window that node 7 re-syncs from:
    // wait until at most one eligible epoch is unclaimed.
    let t_up = Instant::now();
    d.wait(
        "the aggregator to catch up with the tip",
        secs(120 * MIN),
        |d| {
            let eligible = (d.height(n3) + 1).saturating_sub(params.epoch_min_depth) / len;
            (info_u64(d, n3, "epochs_proven")? + 1 >= eligible).then_some(())
        },
    );
    log(format!(
        "aggregator caught up: epochs_proven {} at tip {} after {:.0}s",
        info_u64(&d, n3, "epochs_proven").unwrap_or(0),
        d.height(n3),
        t_up.elapsed().as_secs_f64()
    ));
    report["stall"] = json!({
        "first_unproven": e_c, "last_claim": h_c, "from": stall_from, "to": tip_r,
        "proof_lag": inf["proof_lag"], "node6_base": inf6["base"], "node6_sync_secs": sync6_secs,
        "catch_up": catch.iter().map(|(e, h)| json!({"epoch": e, "claimed_at": h})).collect::<Vec<_>>(),
        "catch_up_secs": catch_secs, "pruned_after": {"epoch": e_f, "claimed_at": h_cf},
    });
    phase(&mut report, "6_stall", t_phase);

    // ------------------------------------------------------------------ 7. reorg
    let t_phase = Instant::now();
    if lagged_reorg {
        report["reorg"] = e2e::lagged_reorg::run(
            &mut d,
            &agg,
            kind,
            e2e::lagged_reorg::Case {
                params: &params,
                pd_a: &pd_a,
                nodes: [n1, n2, n3, n4, n5, n6],
                fast,
                delay,
            },
        );
    } else {
        agg.hold(&d, true);
        let e_star = d.wait("a held, eligible epoch proof", secs(240 * MIN), |d| {
            let ep = info_u64(d, n3, "epochs_proven")?;
            let ei = d.epoch_info(n3, ep)?;
            let ready = kind == AggKind::Binary || agg.has_proof(ep);
            (ready && ei["eligible"] == true && ei["pending"] == false).then_some(ep)
        });
        // An empty --peer list still discovers persisted addresses. Restrict outbound dialing
        // to an owned, non-protocol listener while the other nodes dial the old P2P port.
        let (p2_old, peers_old) = (d.nodes[n2].p2p, d.nodes[n2].peers.clone());
        let original_n2 = d.nodes[n2].opts.clone();
        let dummy = TcpListener::bind("127.0.0.1:0").expect("isolation endpoint");
        let dummy_port = dummy.local_addr().expect("dummy address").port();
        d.stop_node(n2);
        let ready_before = d.log_lines(n2, "peer ready").len();
        d.nodes[n2].peers = vec![dummy_port];
        loop {
            d.nodes[n2].p2p = 0;
            d.start_node(
                n2,
                NodeOpts {
                    exclusive_peers: true,
                    ..miner(BURN_PD, 3)
                },
            );
            // The other nodes still dial the old port.
            if d.nodes[n2].p2p != p2_old {
                break;
            }
            d.stop_node(n2);
        }
        d.wait_rpc(n2);
        let isolated_before_release = d.info(n2).expect("isolated node info");
        assert_eq!(isolated_before_release["inbound_peers"], 0);
        assert_eq!(isolated_before_release["outbound_peers"], 0);
        assert_eq!(d.log_lines(n2, "peer ready").len(), ready_before);
        let fork = d.height(n2);
        let boundary = (fork / len + 1) * len;
        agg.hold(&d, false);
        log(format!(
            "node 2 isolated at height {fork}; epoch {e_star} released; boundary {boundary}"
        ));
        let (claim_h, claim_id) = d.wait(
            &format!("the public claim of epoch {e_star} past the boundary {boundary}"),
            secs(120 * MIN),
            |d| {
                let tip = d.height(n3);
                if tip < boundary {
                    return None;
                }
                claim_height(d, n3, e_star, fork + 1, tip)
            },
        );
        assert!(claim_h > fork);
        // The first epoch whose last block is above the fork: claimed on the public branch, it is
        // the base of a fresh node that the reorganisation then disconnects (05 §5.10).
        let e_b = if (fork + 1).is_multiple_of(len) {
            fork / len + 1
        } else {
            fork / len
        };
        let last_b = (e_b + 1) * len - 1;
        let (claim_b_h, _) = d.wait(
            &format!("the public claim of epoch {e_b} (last block {last_b} above the fork)"),
            secs(120 * MIN),
            |d| {
                let tip = d.height(n3);
                claim_height(d, n3, e_b, last_b + 1, tip)
            },
        );
        d.restart_node(n1, NodeOpts::default());
        let n7 = d.add_node("node7", vec![p1, p3]);
        d.start_node(n7, NodeOpts::default());
        d.wait(
            &format!("node7 to sync from the snapshot of epoch {e_b}"),
            secs(60 * MIN),
            |d| {
                let v = d.info(n7)?;
                let synced = !d.log_lines(n7, "synced from a state snapshot").is_empty();
                (synced && u(&v["height"]) >= d.height(n3)).then_some(())
            },
        );
        let base7 = d.info(n7).expect("info")["base"].clone();
        assert_eq!(
            base7["epoch"].as_u64(),
            Some(e_b),
            "node7's base is the latest claimed epoch: {base7}"
        );
        assert_eq!(base7["height"].as_u64(), Some(last_b));
        assert!(last_b > fork, "the base is above the fork");
        log(format!(
            "node7 synced from the snapshot of epoch {e_b} (claimed at {claim_b_h}); base {last_b} \
         above the fork {fork}"
        ));
        let public: Vec<usize> = vec![n1, n3, n4, n5, n6];
        d.wait("the private branch to overtake", secs(120 * MIN), |d| {
            let hp = public.iter().chain([&n7]).map(|&i| d.height(i)).max()?;
            let h2 = d.height(n2);
            (h2 >= hp + 3 && h2 >= boundary).then_some(())
        });
        assert_ne!(
            d.block_id_at(n2, claim_h).as_deref(),
            Some(claim_id.as_str()),
            "the private branch does not have the public claim"
        );
        let isolated_before_reconnect = d.info(n2).expect("isolated winner info");
        assert_eq!(isolated_before_reconnect["inbound_peers"], 0);
        assert_eq!(isolated_before_reconnect["outbound_peers"], 0);
        assert_eq!(d.log_lines(n2, "peer ready").len(), ready_before);
        let public_tip = public.iter().map(|&i| d.height(i)).max().unwrap_or(0);
        d.stop_node(n2);
        d.nodes[n2].p2p = p2_old;
        d.nodes[n2].peers = peers_old;
        d.start_node(n2, original_n2);
        drop(dummy);
        d.wait_rpc(n2);
        let h_priv = d.height(n2);
        let id_priv = d.block_id_at(n2, h_priv).expect("private tip");
        let t_reorg = Instant::now();
        d.wait("every node on the private branch", secs(60 * MIN), |d| {
            public
                .iter()
                .all(|&i| d.block_id_at(i, h_priv).as_deref() == Some(id_priv.as_str()))
                .then_some(())
        });
        let reorg_secs = t_reorg.elapsed().as_secs_f64();
        let mut reorgs = json!({});
        for &i in &public {
            let l = d.log_lines(i, "reorganised to block");
            let last = l.last().cloned().unwrap_or_default();
            assert!(
                !last.is_empty(),
                "{} logged no reorganisation",
                d.nodes[i].name
            );
            reorgs[&d.nodes[i].name] = json!(last);
        }
        // Node 7's base is disconnected: it syncs again from an older claimed boundary of the
        // winning branch (05 §5.10, 06 §6.9).
        d.wait(
            "node7 to sync again from an older claimed boundary",
            secs(60 * MIN),
            |d| {
                let v = d.info(n7)?;
                let b = v["base"]["height"].as_u64()?;
                let on_winner = d.block_id_at(n7, h_priv).as_deref() == Some(id_priv.as_str());
                (b < last_b && v["resync"] == false && on_winner).then_some(())
            },
        );
        let resync7_secs = t_reorg.elapsed().as_secs_f64();
        let rebase7 = d.info(n7).expect("info")["base"].clone();
        let b7 = rebase7["height"].as_u64().expect("base height");
        assert!(
            b7 <= fork && rebase7["epoch"].as_u64().is_some_and(|e| e < e_b),
            "node7's new base is a claimed boundary of the common chain: {rebase7}"
        );
        assert!(
            !d.log_lines(n7, "the best chain forks below the snapshot base")
                .is_empty(),
            "node7 noticed the disconnected base"
        );
        assert!(d.log_lines(n7, "synced from a state snapshot").len() >= 2);
        log(format!(
            "node7: base {base7} disconnected; synced again from {rebase7} in {resync7_secs:.0}s"
        ));
        d.restart_node(n1, miner(&pd_a, 1));
        d.wait(
            &format!("epoch {e_star} to be claimed again on the winning branch"),
            secs(60 * MIN),
            |d| {
                let all = d.live();
                let ok = all
                    .iter()
                    .all(|&i| info_u64(d, i, "epochs_proven").is_some_and(|e| e > e_star));
                (ok && d.block_id_at(n3, claim_h).as_deref() != Some(claim_id.as_str()))
                    .then_some(())
            },
        );
        let (reclaim_h, _) =
            claim_height(&d, n3, e_star, fork + 1, d.height(n3)).expect("re-claim");
        if kind == AggKind::Harness {
            let rw = agg.with(|s| s.rewinds.clone());
            assert!(!rw.is_empty(), "the aggregator followed the reorganisation");
        } else {
            let text = std::fs::read_to_string(d.path("aggregator.log")).unwrap_or_default();
            assert!(
                text.contains("node reorganised below height"),
                "the aggregator followed the reorganisation"
            );
        }
        log(format!(
            "reorg: fork {fork}, public tip {public_tip} (claim of {e_star} at {claim_h}), private \
         tip {h_priv}; switched in {reorg_secs:.0}s; re-claimed at {reclaim_h}"
        ));
        report["reorg"] = json!({
            "fork": fork, "boundary": boundary, "epoch": e_star, "public_claim": claim_h,
            "public_tip": public_tip, "private_tip": h_priv, "switch_secs": reorg_secs,
            "reclaimed_at": reclaim_h, "logs": reorgs,
            "isolation": {"exclusive_dummy_peer": true, "ready_peers_during_isolation": 0,
                "before_release": isolated_before_release, "before_reconnect": isolated_before_reconnect},
            "aggregator_rewinds": agg.with(|s| format!("{:?}", s.rewinds)),
            "below_base": {"epoch": e_b, "public_claim": claim_b_h, "node7_base": base7,
                "node7_new_base": rebase7, "node7_resync_secs": resync7_secs},
        });
    }
    phase(&mut report, "7_reorg", t_phase);
    // Preserve completed phases even if controlled catch-up or phase 8 later fails. This is
    // explicitly a PARTIAL checkpoint, never a passing final report or an E2E success claim.
    let checkpoint = |report: &Value| {
        let mut partial = report.clone();
        partial["partial"] = json!(true);
        partial["final"] = json!(false);
        partial["completed_through_phase"] = json!("7_reorg");
        partial["status"] =
            json!("partial; final agreement, manifests and wallet assertions incomplete");
        std::fs::write(
            out.join("partial-report.json"),
            serde_json::to_string_pretty(&partial).expect("partial report JSON"),
        )
        .expect("partial report checkpoint");
    };
    checkpoint(&report);
    if lagged_reorg {
        report["post_recovery_catch_up"] = e2e::lagged_reorg::post_recovery_catch_up(
            &mut d,
            &agg,
            e2e::lagged_reorg::Case {
                params: &params,
                pd_a: &pd_a,
                nodes: [n1, n2, n3, n4, n5, n6],
                fast,
                delay,
            },
        );
        checkpoint(&report);
    }

    // ------------------------------------------------------------------ 8. final agreement
    let t_phase = Instant::now();
    // Node 2 stops mining first: node 1 then breaks any tie of their last blocks.
    d.restart_node(n2, NodeOpts::default());
    let h2 = d.height(n2);
    d.wait("node 1 to extend the chain alone", secs(30 * MIN), |d| {
        let (a, b) = (d.info(n1)?, d.info(n2)?);
        (u(&a["height"]) >= h2 + 2 && a["tip"] == b["tip"]).then_some(())
    });
    d.restart_node(n1, NodeOpts::default());
    let fin = d.wait(
        "identical tip and state on all nodes",
        secs(60 * MIN),
        |d| {
            let infos: Option<Vec<Value>> = (0..d.nodes.len()).map(|i| d.info(i)).collect();
            let infos = infos?;
            let key = |v: &Value| {
                json!([
                    v["height"],
                    v["tip"],
                    v["generated"],
                    v["note_count"],
                    v["target"],
                    v["epochs_proven"]
                ])
            };
            infos
                .iter()
                .all(|v| key(v) == key(&infos[0]))
                .then(|| infos[0].clone())
        },
    );
    log(format!("final state on all nodes: {fin}"));
    let tip = u(&fin["height"]);
    report["manifests"] = check_manifests(&d, kind, tip, &params);
    let chain = d.blocks(n3, 0, tip + 1);
    assert_eq!(chain.len() as u64, tip + 1);
    // Every claim of the final chain was checked (positional payees, split, AGG − incl). The
    // checker polls every 5 s: let it reach the last blocks (run F2 ended right after a claim
    // in the tip block, before the checker had seen it).
    let wanted: Vec<(String, usize)> = {
        let mut prev = 0u64;
        let mut w = Vec::new();
        for (id, h, _) in &chain {
            for i in 0..usize::try_from(h.epochs_proven.saturating_sub(prev)).unwrap_or(0) {
                w.push((id.clone(), i));
            }
            prev = h.epochs_proven;
        }
        w
    };
    d.wait("the claim checker to reach the tip", secs(10 * MIN), |_| {
        let c = claims.lock().unwrap();
        (wanted.iter().all(|k| c.checked.contains_key(k)) || !c.failures.is_empty()).then_some(())
    });
    let checked = claims.lock().unwrap();
    assert!(
        checked.failures.is_empty(),
        "claim checks: {:?}",
        checked.failures
    );
    let mut prev_ep = 0u64;
    let mut final_claims = Vec::new();
    let mut paid_g = 0u128;
    let mut pds: BTreeMap<u64, [u8; 52]> = BTreeMap::new();
    for (id, h, _) in &chain {
        let k = h.epochs_proven.saturating_sub(prev_ep);
        for i in 0..usize::try_from(k).unwrap_or(0) {
            let c = checked
                .checked
                .get(&(id.clone(), i))
                .unwrap_or_else(|| panic!("claim {i} of block {} was not checked", h.height));
            paid_g += c.payout;
            pds.insert(c.epoch, c.pd);
            final_claims.push(json!({"epoch": c.epoch, "height": c.height, "n": c.n,
                "positions": c.positions, "agg": c.agg.to_string(), "payout": c.payout.to_string()}));
        }
        prev_ep = h.epochs_proven;
    }
    drop(checked);
    assert!(prev_ep >= 4, "epochs 0…3 claimed on the final chain");
    if kind == AggKind::Binary {
        // 07 §7.8: a fresh payout subaddress for every epoch.
        let distinct: std::collections::BTreeSet<[u8; 52]> = pds.values().copied().collect();
        assert_eq!(
            distinct.len(),
            pds.len(),
            "one fresh payout pd per epoch: {pds:?}"
        );
    }
    let paid_pd: u128 = {
        let set: std::collections::BTreeSet<[u8; 52]> = pds.values().copied().collect();
        chain
            .iter()
            .flat_map(|(_, _, b)| b.coinbase.outputs.iter())
            .filter(|o| set.contains(&o.pd))
            .map(|o| u128::from(o.value))
            .sum()
    };
    assert_eq!(paid_pd, paid_g, "payee outputs to the aggregator's pds");
    // Payments on the final chain.
    let on_chain = |txid: &str| {
        chain
            .iter()
            .flat_map(|(_, _, b)| b.txs.iter())
            .any(|t| hex::encode(kd_core::ids::txid(t)) == txid)
    };
    for p in pays.iter().copied().chain([&t_fund, &t_d]) {
        assert!(on_chain(&p.txid), "{} not on the final chain", p.txid);
    }
    // Balances: A = its coinbase on the final chain − payments − fees; B; G = the payouts.
    let pd_a_b = pd_bytes(&pd_a);
    let sum_to = |pd: &[u8; 52]| -> u128 {
        chain
            .iter()
            .flat_map(|(_, _, b)| b.coinbase.outputs.iter())
            .filter(|o| &o.pd == pd)
            .map(|o| u128::from(o.value))
            .sum()
    };
    let mined_a = sum_to(&pd_a_b);
    let bal_a = d.wallet("a.wallet", n1, &["balance"]);
    assert_eq!(
        amount(&bal_a["total"]),
        mined_a - u128::from(115 * COIN) - fees_a - t_fund.fee,
        "{bal_a}"
    );
    let bal_d = d.wallet("d.wallet", n6, &["balance"]);
    assert_eq!(amount(&bal_d["total"]), expect_d, "{bal_d}");
    let bal_b = d.wallet("b.wallet", n2, &["balance"]);
    assert_eq!(amount(&bal_b["total"]), expect_b, "{bal_b}");
    let g_total = match &g_rpc {
        Some(url) => {
            d.call_url(url, "refresh", Value::Null).expect("refresh G");
            let v = d
                .call_url(url, "get_balance", Value::Null)
                .expect("G balance");
            amount(&v["balance"])
        }
        None => amount(&d.wallet("g.wallet", n3, &["balance"])["total"]),
    };
    assert_eq!(
        g_total, paid_g,
        "the aggregator's wallet holds every payout"
    );
    let bal_b2 = d.wallet("b2.wallet", n4, &["balance"]);
    assert_eq!(amount(&bal_b2["total"]), expect_b, "{bal_b2}");
    report["final"] = json!({
        "height": tip, "epochs_proven": prev_ep, "claims": final_claims,
        "balances": {"a": bal_a["total"], "b": bal_b["total"], "d": bal_d["total"],
            "g": g_total.to_string()},
    });
    phase(&mut report, "8_final", t_phase);

    // ------------------------------------------------------------------ report
    finish(report, &mut d, &agg, kind, &out, stats_height, stats);
}

/// Writes `report.json` (aggregator records, bandwidth, data directory sizes), kills every
/// child process and copies the logs to `out`.
fn finish(
    mut report: Value,
    d: &mut Devnet,
    agg: &Aggregator,
    kind: AggKind,
    out: &std::path::Path,
    stats_height: u64,
    stats: Vec<Value>,
) {
    let recs = agg.with(|s| {
        json!({
            "keygen_secs": s.keygen_secs,
            "epochs": s.records.iter().map(|r| json!({
                "epoch": r.epoch, "n": r.n, "d": r.d, "payees": r.payees, "nodes": r.nodes,
                "prove_secs": r.prove_secs, "leaf_secs": r.leaf_secs, "inner_secs": r.inner_secs,
                "chain_secs": r.chain_secs, "chain_bytes": r.chain_bytes,
                "max_node_bytes": r.max_node_bytes, "tip_at_start": r.tip_at_start, "load": [r.load.0, r.load.1],
            })).collect::<Vec<_>>(),
            "submissions": s.submissions.iter().map(|x| json!({
                "epoch": x.epoch, "height": x.height, "at": x.at, "outcome": x.outcome,
            })).collect::<Vec<_>>(),
        })
    });
    report["aggregator_records"] = recs;
    if kind == AggKind::Binary {
        report["aggregator_binary_epochs"] = json!(binary_epochs(&d.path("aggregator.log")));
    }
    report["net_stats_height"] = json!(stats_height);
    report["net_stats"] = json!(stats);
    report["datadir_bytes"] = json!(
        (0..d.nodes.len())
            .map(
                |i| json!({"node": d.nodes[i].name, "bytes": Devnet::du(&d.nodes[i].datadir),
                "opts": format!("{:?}", d.nodes[i].opts)})
            )
            .collect::<Vec<_>>()
    );
    report["total_secs"] = json!(started().elapsed().as_secs_f64());
    let text = serde_json::to_string_pretty(&report).expect("json");
    std::fs::write(out.join("report.json"), &text).expect("report");
    println!(
        "V1_E2E_REPORT {}",
        serde_json::to_string(&report).expect("json")
    );
    d.kill_all();
    for n in &d.nodes {
        let _ = std::fs::copy(&n.log, out.join(format!("{}.log", n.name)));
    }
    for f in ["aggregator.log", "wallet-rpc-g.log"] {
        if d.path(f).exists() {
            let _ = std::fs::copy(d.path(f), out.join(f));
        }
    }
    log("done");
}
