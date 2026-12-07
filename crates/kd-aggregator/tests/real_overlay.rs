//! Overlay participants with **real** epoch proofs (`ParamSet::TEST`) over TLS 1.3
//! (`X25519MLKEM768`, ALPN `krado-agg/1`) on 127.0.0.1, sharing one epoch of a devnet node
//! (n = 3 leaves, every leaf a task): the epoch is claimed once and every participant is paid
//! its units at its positions (05 §5.7); also the closed group (one coordinator, two helpers).
//!
//! Heavy: `cargo test --release -p kd-aggregator --test real_overlay -- --ignored --nocapture`.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::{BURN, Node};
use kd_agg_net::consts::MANIFEST_DEPTH;
use kd_agg_net::engine::{EngineConfig, Mode};
use kd_agg_net::limits::ConnLimits;
use kd_agg_net::runtime::{OverlayConfig, peer_addr};
use kd_aggregator::{Aggregator, Config, PayoutSource, Retry, Role};
use kd_consensus::params::Params;
use kd_core::payee::{position_units, positions};
use kd_epoch::ParamSet;

const NET: [u8; 32] = [7; 32];

fn pd(i: usize) -> [u8; 52] {
    let mut b = [0u8; 52];
    b[..8].copy_from_slice(&(i as u64 + 11).to_le_bytes());
    b
}

fn overlay(
    i: usize,
    peers: &[SocketAddr],
    mode: Mode,
    coordinator: Option<SocketAddr>,
) -> OverlayConfig {
    let mut seed = [0u8; 32];
    seed[0] = u8::try_from(i).unwrap();
    seed[1] = 0xA7;
    OverlayConfig {
        network_id: NET,
        listen: Some(SocketAddr::from(([127, 0, 0, 1], 0))),
        peers: peers.iter().copied().map(peer_addr).collect(),
        coordinator: coordinator.map(peer_addr),
        limits: ConnLimits {
            per_ip: 64,
            per_group: 64,
            ..ConnLimits::default()
        },
        ban_by_address: false,
        tick: Duration::from_millis(50),
        dial_interval: Duration::from_millis(300),
        chain_poll: Duration::from_millis(200),
        engine: EngineConfig {
            seed,
            mode,
            closed: mode != Mode::Open,
            max_tasks: 1,
            claim_settle_ms: 500,
            asm_grace_ms: 5_000,
            // Real TEST proofs take seconds per node on a loaded server.
            ref_unit_ms: 30_000,
            steal_refs: 4,
            fetch_timeout_ms: 60_000,
            assign_poll_ms: 1_000,
            allow_local_addrs: true,
            ping_interval_ms: 10_000,
            ..EngineConfig::default()
        },
        ..OverlayConfig::default()
    }
}

fn params() -> Params {
    // Epochs of 70 blocks: epoch 0 has n = 3 leaves.
    Params {
        epoch_len: 70,
        prune_depth: 200,
        ..common::params()
    }
}

async fn participant(i: usize, url: &str, oc: OverlayConfig, work: &std::path::Path) -> Aggregator {
    let cfg = Config {
        set: ParamSet::TEST,
        jobs: 1,
        prove_depth: 2,
        window: 1,
        poll: Duration::from_millis(300),
        retry: Retry {
            base: Duration::from_secs(1),
            max: Duration::from_secs(5),
        },
        role: Role::Overlay(Box::new(oc)),
        ..Config::new(
            url,
            params(),
            PayoutSource::Fixed(pd(i)),
            work.join(i.to_string()),
        )
    };
    Aggregator::start(cfg, Some(common::prover()))
        .await
        .unwrap()
}

/// Rounds of every participant (mining whenever a proof of the next epoch is pending) until
/// epoch 0 is claimed.
async fn drive(aggs: &mut [Aggregator], node: &Node, timeout: Duration) {
    let end = Instant::now() + timeout;
    while node.lock().unwrap().state().epochs_proven() < 1 {
        if Instant::now() > end {
            for (i, a) in aggs.iter().enumerate() {
                let st = a.overlay().unwrap().status().await.unwrap();
                eprintln!(
                    "participant {i}: peers {} jobs {} stored {} credits {:?} {:?}",
                    st.peers, st.running_jobs, st.stored, st.credits, st.counters
                );
            }
            panic!("epoch 0 not claimed in time");
        }
        for a in aggs.iter_mut() {
            a.step().await.unwrap();
        }
        let pending = node.lock().unwrap().pending_epoch_proof(0).is_some();
        if pending {
            common::mine_one(node, BURN);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// The claim of epoch 0: payout per participant, units per participant (from the positional
/// list on chain), checked against each participant's own credits.
async fn check_paid(aggs: &[Aggregator], node: &Node, participants: usize) -> Vec<u64> {
    let claims = common::claims_since(node, 1);
    assert_eq!(claims.len(), 1, "epoch 0 claimed once");
    let (h, e) = &claims[0];
    assert_eq!(e.n_leaves, 3);
    let paid = common::check_claims(&common::body_at(node, *h));
    let (_, payout, outs) = &paid[0];
    let n = e.n_leaves;
    let total = kd_core::payee::total_units(n);
    let mut units: BTreeMap<[u8; 52], u64> = BTreeMap::new();
    let mut amount: BTreeMap<[u8; 52], u64> = BTreeMap::new();
    for (p, (pd, v)) in positions(n).into_iter().zip(outs) {
        *units.entry(*pd).or_default() += position_units(n, p);
        *amount.entry(*pd).or_default() += v;
    }
    let mut out = Vec::new();
    for (i, a) in aggs.iter().enumerate().take(participants) {
        let u = units.get(&pd(i)).copied().unwrap_or(0);
        let credits = a.overlay().unwrap().status().await.unwrap().credits;
        let own: u64 = credits
            .iter()
            .filter(|c| c.epoch == 0)
            .map(|c| c.units)
            .sum();
        assert_eq!(u, own, "participant {i}: units on chain = units it proved");
        let v = amount.get(&pd(i)).copied().unwrap_or(0);
        // `check_claims` checked every output against floor(payout · u_p / U(n)) per
        // position (+ the remainder at the position with the most units).
        assert_eq!(v == 0, u == 0, "participant {i}");
        eprintln!("participant {i}: {u} of {total} units, paid {v} of {payout}");
        out.push(u);
    }
    assert_eq!(units.values().sum::<u64>(), total);
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy: real node proofs under ParamSet::TEST (key generation on first use)"]
async fn three_participants_share_one_epoch_with_real_proofs_over_tls() {
    let prover = common::prover();
    let node = common::node(params(), &prover);
    // last(0) = 69 must be MANIFEST_DEPTH deep: overlay participants work on the node's
    // manifest (`get_epoch_manifest`, 06 §6.10.2).
    common::mine(&node, BURN, 69 + usize::try_from(MANIFEST_DEPTH).unwrap());
    let (addr, _h) = common::rpc(&node).await;
    let url = format!("http://{addr}");
    let work = tempfile::tempdir().unwrap();
    let first = participant(0, &url, overlay(0, &[], Mode::Open, None), work.path()).await;
    let seed = first.overlay().unwrap().local_addr().unwrap();
    let mut aggs = vec![first];
    for i in 1..3 {
        aggs.push(participant(i, &url, overlay(i, &[seed], Mode::Open, None), work.path()).await);
    }
    drive(&mut aggs, &node, Duration::from_secs(3600)).await;
    let units = check_paid(&aggs, &node, 3).await;
    for (i, u) in units.iter().enumerate() {
        assert!(*u > 0, "participant {i} did no paid work");
    }
    for a in aggs {
        a.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy: real node proofs under ParamSet::TEST (key generation on first use)"]
async fn closed_group_coordinator_with_real_proofs() {
    let prover = common::prover();
    let node = common::node(params(), &prover);
    // last(0) = 69 must be MANIFEST_DEPTH deep: overlay participants work on the node's
    // manifest (`get_epoch_manifest`, 06 §6.10.2).
    common::mine(&node, BURN, 69 + usize::try_from(MANIFEST_DEPTH).unwrap());
    let (addr, _h) = common::rpc(&node).await;
    let url = format!("http://{addr}");
    let work = tempfile::tempdir().unwrap();
    let coord = participant(
        0,
        &url,
        overlay(0, &[], Mode::Coordinator, None),
        work.path(),
    )
    .await;
    let caddr = coord.overlay().unwrap().local_addr().unwrap();
    let mut aggs = vec![coord];
    for i in 1..3 {
        aggs.push(
            participant(
                i,
                &url,
                overlay(i, &[caddr], Mode::Follower, Some(caddr)),
                work.path(),
            )
            .await,
        );
    }
    drive(&mut aggs, &node, Duration::from_secs(3600)).await;
    let units = check_paid(&aggs, &node, 3).await;
    assert!(units[1] > 0 && units[2] > 0, "helpers paid: {units:?}");
    // Helpers prove only tasks (leaves here); the coordinator assembles the top.
    for a in &aggs[1..] {
        let credits = a.overlay().unwrap().status().await.unwrap().credits;
        assert!(
            credits
                .iter()
                .all(|c| c.pos.as_node().is_some_and(|(l, _)| l == 1))
        );
    }
    for a in aggs {
        a.shutdown().await;
    }
}
