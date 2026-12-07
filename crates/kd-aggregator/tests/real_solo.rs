//! The aggregator end to end with **real** epoch proofs (`ParamSet::TEST` relations; real V1
//! transaction proofs) against a devnet node over JSON-RPC:
//!
//! * epochs proven ahead of time and in parallel, claimed in epoch order, the payout split per
//!   payee position (05 §5.7), a fresh `pd` per epoch from a wallet RPC, a real transaction in
//!   an epoch (an `L2` leaf over its witness fetched from the node);
//! * restart and resume from the work directory (stored node proofs reused, the key cache);
//! * restart on a chain whose deep claims' epoch proofs the node pruned (05 §5.10, D93): the
//!   replay applies the claiming blocks without their proofs and the next epoch is proven on
//!   top of the newest claimed proof, which the node keeps;
//! * a reorganisation replacing a block of the epoch being proven: the stored subtree is
//!   invalidated (another `manifest_id`), dropped, and the epoch proven again on the new branch.
//!
//! Heavy: `cargo test --release -p kd-aggregator --test real_solo -- --ignored --nocapture`.

#![allow(clippy::unwrap_used)]

mod common;

use std::time::{Duration, Instant};

use common::{BURN, COIN, InProc, NOW, Node};
use kd_agg_net::proof::NodeVerifier;
use kd_aggregator::{Aggregator, Config, PayoutSource, Retry, parse_payout};
use kd_circuit::{StarkProver, StarkVerifier};
use kd_consensus::params::Params;
use kd_crypto::address::Network;
use kd_epoch::ParamSet;
use kd_wallet::{TransferRequest, Wallet, WalletConfig};

fn config(url: String, params: Params, payout: PayoutSource, work: &std::path::Path) -> Config {
    Config {
        set: ParamSet::TEST,
        jobs: 3,
        prove_depth: 2,
        window: 4,
        poll: Duration::from_millis(300),
        retry: Retry {
            base: Duration::from_secs(1),
            max: Duration::from_secs(5),
        },
        ..Config::new(url, params, payout, work.to_path_buf())
    }
}

fn epochs_proven(node: &Node) -> u64 {
    node.lock().unwrap().state().epochs_proven()
}

fn has_pending(node: &Node) -> bool {
    let n = node.lock().unwrap();
    let e = n.state().epochs_proven();
    n.pending_epoch_proof(e).is_some()
}

/// Runs aggregator rounds, mining a block whenever the node holds a proof of the next epoch
/// to claim, until `epochs_proven ≥ target`.
async fn drive(agg: &mut Aggregator, node: &Node, target: u64, timeout: Duration) {
    let end = Instant::now() + timeout;
    while epochs_proven(node) < target {
        assert!(Instant::now() < end, "epochs not claimed in time: {agg:?}");
        agg.step().await.unwrap();
        if has_pending(node) {
            common::mine_one(node, BURN);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "heavy: real node proofs under ParamSet::TEST (key generation on first use)"]
#[allow(clippy::too_many_lines)]
async fn solo_proves_ahead_claims_in_order_and_pays_every_position() {
    let prover = common::prover();
    let p = common::params();
    let node = common::node(p.clone(), &prover);

    // A wallet with mature coinbase notes; its subaddresses 10.. are the aggregator's payouts.
    let mut wc = WalletConfig::new(p.clone(), Network::Testnet, [9; 32]);
    wc.verify_pow = false;
    let (mut w, _) =
        Wallet::create(None, "", wc, Box::new(InProc(node.clone())), "", Some(0)).unwrap();
    w.set_clock(|| NOW);
    w.set_prover(Box::new(StarkProver::new()));
    w.set_verifier(Box::new(StarkVerifier::new()));
    common::mine(&node, w.subaddress_pd(0).unwrap(), 80);
    let addrs: Vec<String> = (10..20).map(|i| w.address(i).unwrap()).collect();
    let (wallet_url, _wh) = common::wallet_rpc(addrs.clone()).await;

    // One real 2→2 transaction in epoch 4 (height 81; coinbase notes mature after 60 blocks and
    // the wallet anchors 9 blocks below its tip).
    let dest = w.address(3).unwrap();
    let t = tokio::task::block_in_place(|| {
        w.sync().unwrap();
        w.build_transfer(&TransferRequest {
            destination: dest,
            amount: 2 * COIN,
            tier: 0,
            inputs: None,
        })
        .unwrap()
    });
    tokio::task::block_in_place(|| w.broadcast(&t.txid).unwrap());
    let b = common::mine_one(&node, BURN);
    assert_eq!(b.txs.len(), 1);
    // Epochs 0 … 4 complete and deep enough.
    common::mine(&node, BURN, 99 + 2 - 81);

    let (addr, _h) = common::rpc(&node).await;
    let work = tempfile::tempdir().unwrap();
    let cfg = config(
        format!("http://{addr}"),
        p.clone(),
        PayoutSource::Wallet {
            url: wallet_url,
            token: None,
        },
        work.path(),
    );
    let mut agg = Aggregator::start(cfg, Some(prover.clone())).await.unwrap();
    let start = Instant::now();
    drive(&mut agg, &node, 5, Duration::from_secs(3600)).await;
    eprintln!(
        "epochs 0 … 4 claimed after {:.0} s",
        start.elapsed().as_secs_f64()
    );

    // Ahead of time: epoch 1 was being proven before C_0 existed, and several epochs were
    // active at once.
    let events = agg.backend().take_events();
    let first_e1 = events.iter().position(|e| e.epoch == 1).unwrap();
    let c0 = events
        .iter()
        .position(|e| e.epoch == 0 && e.level == 0)
        .unwrap();
    assert!(first_e1 < c0, "epoch 1 started only after C_0");
    assert!(events.iter().all(|e| !e.reused));
    // The transaction's epoch has an L2 leaf.
    let leaf_bytes: Vec<usize> = events
        .iter()
        .filter(|e| e.epoch == 4 && e.level == 1)
        .map(|e| e.bytes)
        .collect();
    assert!(!leaf_bytes.is_empty());

    // Claims in epoch order, each paying every position its split, to that epoch's own pd.
    let claims = common::claims_since(&node, 1);
    let epochs: Vec<u64> = claims.iter().map(|(_, e)| e.epoch).collect();
    assert_eq!(epochs, vec![0, 1, 2, 3, 4]);
    let mut pds = Vec::new();
    for (h, e) in &claims {
        let body = common::body_at(&node, *h);
        let paid = common::check_claims(&body);
        let (_, payout, outs) = paid.iter().find(|c| c.0 == e.epoch).unwrap();
        let pd = outs[0].0;
        assert!(outs.iter().all(|o| o.0 == pd), "one pd per epoch and job");
        assert!(
            addrs.iter().any(|a| parse_payout(a).unwrap() == pd),
            "the pd is a wallet subaddress"
        );
        eprintln!(
            "epoch {}: n = {}, {} positions, payout {payout}, claimed at {h}",
            e.epoch,
            e.n_leaves,
            outs.len()
        );
        pds.push(pd);
    }
    let mut distinct = pds.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), pds.len(), "a fresh pd per epoch");
    assert_eq!(agg.submitted().len(), 5);
    agg.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "heavy: real node proofs under ParamSet::TEST (key generation on first use)"]
async fn restart_resumes_from_the_work_directory() {
    let prover = common::prover();
    // Epochs of 70 blocks: epoch 0 has n = 3 leaves (two full BL leaves and a short one).
    let p = Params {
        epoch_len: 70,
        prune_depth: 200,
        ..common::params()
    };
    let node = common::node(p.clone(), &prover);
    common::mine(&node, BURN, 69 + 2);
    let (addr, _h) = common::rpc(&node).await;
    let work = tempfile::tempdir().unwrap();
    // The key cache of the work directory: the restarted aggregator loads its relations.
    kd_aggregator::keys::save(
        &prover,
        &kd_aggregator::keys::cache_dir(work.path(), &ParamSet::TEST),
    )
    .unwrap();
    let pd = [7u8; 52];
    let cfg = Config {
        jobs: 1,
        window: 1,
        ..config(
            format!("http://{addr}"),
            p.clone(),
            PayoutSource::Fixed(pd),
            work.path(),
        )
    };
    // First run: stop after two node proofs of epoch 0.
    let mut a = Aggregator::start(cfg.clone(), Some(prover.clone()))
        .await
        .unwrap();
    let mut proven = Vec::new();
    let ok = a
        .run_until(
            |a| {
                proven.extend(a.backend().take_events());
                proven.iter().filter(|e| e.epoch == 0).count() >= 2
            },
            Duration::from_secs(1800),
        )
        .await;
    assert!(ok);
    a.pause(true);
    a.drain().await;
    proven.extend(a.backend().take_events());
    a.shutdown().await;
    let n0 = kd_aggregator::DiskStore::new(work.path())
        .root()
        .join("epochs")
        .read_dir()
        .unwrap()
        .count();
    assert_eq!(n0, 1, "one epoch directory");

    // Second run, a new process state from the same directory and the key cache.
    let mut b = Aggregator::start(cfg, None).await.unwrap();
    drive(&mut b, &node, 1, Duration::from_secs(1800)).await;
    let ev = b.backend().take_events();
    let e0: Vec<_> = ev.iter().filter(|e| e.epoch == 0).collect();
    // Every position of the tree (3 leaves, 2 + 1 inner nodes) was proven exactly once over
    // both runs.
    let first: Vec<_> = proven
        .iter()
        .filter(|e| e.epoch == 0 && e.level >= 1)
        .collect();
    let second: Vec<_> = e0.iter().filter(|e| e.level >= 1 && !e.reused).collect();
    assert_eq!(first.len() + second.len(), 6, "{first:?} {second:?}");
    // The resumed run proved nothing it already had.
    for old in proven.iter().filter(|e| e.epoch == 0) {
        assert!(
            !e0.iter()
                .any(|e| !e.reused && e.level == old.level && e.index == old.index),
            "({}, {}) proven twice",
            old.level,
            old.index
        );
    }
    let claims = common::claims_since(&node, 1);
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].1.n_leaves, 3);
    for (h, _) in claims {
        for (_, _, outs) in common::check_claims(&common::body_at(&node, h)) {
            assert!(outs.iter().all(|o| o.0 == pd));
        }
    }
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "heavy: real node proofs under ParamSet::TEST (key generation on first use)"]
async fn restart_after_the_proofs_of_deep_claims_were_pruned() {
    let prover = common::prover();
    // Epochs of 70 blocks (n = 3 leaves); PRUNE_DEPTH at its floor 2 · EPOCH_LEN.
    let p = Params {
        epoch_len: 70,
        prune_depth: 140,
        ..common::params()
    };
    let node = common::node(p.clone(), &prover);
    node.lock().unwrap().set_pruning(true);
    common::mine(&node, BURN, 69 + 2);
    let (addr, _h) = common::rpc(&node).await;
    let pd = [7u8; 52];
    let cfg = |work: &std::path::Path| Config {
        jobs: 3,
        window: 1,
        ..config(
            format!("http://{addr}"),
            p.clone(),
            PayoutSource::Fixed(pd),
            work,
        )
    };
    // First run: epochs 0 and 1 claimed.
    let work_a = tempfile::tempdir().unwrap();
    let mut a = Aggregator::start(cfg(work_a.path()), Some(prover.clone()))
        .await
        .unwrap();
    drive(&mut a, &node, 1, Duration::from_secs(1800)).await;
    let tip = node.lock().unwrap().state().tip().height;
    common::mine(&node, BURN, usize::try_from(139 + 2 - tip).unwrap());
    drive(&mut a, &node, 2, Duration::from_secs(1800)).await;
    a.shutdown().await;
    let claims = common::claims_since(&node, 1);
    let heights: Vec<u64> = claims.iter().map(|(h, _)| *h).collect();
    assert_eq!(
        claims.iter().map(|(_, e)| e.epoch).collect::<Vec<_>>(),
        [0, 1]
    );
    // Both claims PRUNE_DEPTH deep: the node serves the claim of epoch 0 without its proof and
    // keeps the one of the highest claimed epoch 1; epochs 2 and 3 are complete, unclaimed.
    let tip = node.lock().unwrap().state().tip().height;
    common::mine(
        &node,
        BURN,
        usize::try_from(heights[1] + p.prune_depth + 1 - tip).unwrap(),
    );
    assert!(common::body_at(&node, heights[0]).epoch_proofs.is_empty());
    assert_eq!(common::body_at(&node, heights[1]).epoch_proofs.len(), 1);

    // A fresh aggregator (new work directory) replays the chain through the pruned claim and
    // proves epoch 2 on top of the kept C_1.
    let work_b = tempfile::tempdir().unwrap();
    let mut b = Aggregator::start(cfg(work_b.path()), Some(prover.clone()))
        .await
        .unwrap();
    drive(&mut b, &node, 3, Duration::from_secs(1800)).await;
    let tip = node.lock().unwrap().state().tip().height;
    let new = common::claims_since(&node, heights[1] + 1);
    assert_eq!(
        new.len(),
        1,
        "claims after {}: {new:?} (tip {tip})",
        heights[1]
    );
    assert_eq!(new[0].1.epoch, 2);
    for (_, _, outs) in common::check_claims(&common::body_at(&node, new[0].0)) {
        assert!(outs.iter().all(|o| o.0 == pd));
    }
    b.shutdown().await;
}

/// Copies main-chain blocks `from ..= to` of `src` to `dst`.
fn copy_blocks(src: &Node, dst: &Node, from: u64, to: u64) {
    for h in from..=to {
        let (hd, b, w) = {
            let n = src.lock().unwrap();
            let r = n.store().read().unwrap();
            let id = r.main_at(h).unwrap().unwrap();
            let hd = kd_core::types::Header::decode(&r.header(&id).unwrap().unwrap()).unwrap();
            let b =
                kd_core::types::BlockBody::decode(&r.block_data(&id).unwrap().unwrap()).unwrap();
            drop(r);
            let w = n.block_witnesses(&id).unwrap().unwrap_or_default();
            (hd, b, w)
        };
        dst.lock().unwrap().submit_block(hd, b, w).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "heavy: real node proofs under ParamSet::TEST (key generation on first use)"]
async fn reorg_of_the_epoch_invalidates_its_stored_subtree() {
    let prover = common::prover();
    let p = common::params();
    let a = common::node(p.clone(), &prover);
    let b = common::node(p.clone(), &prover);
    // Both nodes share blocks 1 … 18; A extends to 22 (epoch 0 complete, 3 deep).
    common::mine(&a, BURN, 18);
    copy_blocks(&a, &b, 1, 18);
    common::mine(&a, BURN, 4);
    let (addr, _h) = common::rpc(&a).await;
    let work = tempfile::tempdir().unwrap();
    let cfg = Config {
        jobs: 1,
        window: 1,
        ..config(
            format!("http://{addr}"),
            p.clone(),
            PayoutSource::Fixed([3u8; 52]),
            work.path(),
        )
    };
    let mut agg = Aggregator::start(cfg, Some(prover.clone())).await.unwrap();
    let mut events = Vec::new();
    assert!(
        agg.run_until(
            |g| {
                events.extend(g.backend().take_events());
                !events.is_empty()
            },
            Duration::from_secs(1800),
        )
        .await
    );
    agg.pause(true);
    agg.drain().await;
    let old = agg.work(0).unwrap();
    let old_id = *old.id();
    let stored = agg.backend().store().stored_positions(0, &old_id);
    assert!(!stored.is_empty());
    let (l, i) = stored[0];
    let old_node = agg.backend().store().load_node(0, &old_id, l, i).unwrap();
    // B replaces blocks 19 … 22 of A with a longer branch (19 … 24): block 19 of epoch 0 changes.
    common::mine(&b, [1u8; 52], 6);
    copy_blocks(&b, &a, 19, 24);
    assert_eq!(a.lock().unwrap().state().tip().height, 24);
    agg.pause(false);
    // The aggregator follows: epoch 0 under a new manifest; the old subtree is gone.
    let end = Instant::now() + Duration::from_secs(600);
    let new = loop {
        agg.step().await.unwrap();
        if let Some(w) = agg.work(0)
            && *w.id() != old_id
        {
            break w;
        }
        assert!(Instant::now() < end, "the reorganisation was not followed");
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let names: Vec<String> = agg
        .backend()
        .store()
        .root()
        .join("epochs")
        .read_dir()
        .map(|d| {
            d.flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    assert!(
        !names.contains(&format!("0-{}", hex::encode(&old_id[..8]))),
        "the old branch's subtree is still stored: {names:?}"
    );
    // The old branch's node proof does not verify under the new epoch's statement.
    assert!(
        agg.backend()
            .verify_artifact(
                &new.manifest,
                old_node.pos(),
                old_node.rel,
                &old_node.payees,
                &old_node.artifact,
            )
            .is_err()
    );
    drop(old);
    drive(&mut agg, &a, 1, Duration::from_secs(1800)).await;
    let claims = common::claims_since(&a, 19);
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].1.epoch, 0);
    common::check_claims(&common::body_at(&a, claims[0].0));
    // Nothing of the old branch was reused.
    assert!(agg.backend().take_events().iter().all(|e| !e.reused));
    agg.shutdown().await;
}
