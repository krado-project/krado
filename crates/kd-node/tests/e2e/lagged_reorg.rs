//! Optional real-proof regression of an expired common-boundary snapshot (D200).
//! No production RPC or verification shortcut: snapshots are probed over the normal P2P TLS.

use std::net::{SocketAddr, TcpListener};
use std::time::{Duration, Instant};

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::imt::{NfLeaf, chunk_root, root_from_chunk_roots};
use kd_consensus::params::Params;
use kd_consensus::sigma::StateVector;
use kd_p2p::message::{Message, MessageSizePolicy};
use kd_p2p::snapshot::{SnapshotChunk, SnapshotManifest};
use kd_p2p::{ConnKind, Framed, FramingConfig, HandshakeOptions, Hello, Services, Transport};
use serde_json::{Value, json};

use super::aggregator::{AggKind, Aggregator};
use super::procs::{Devnet, NodeOpts, log};
use crate::{BURN_PD, MIN, claim_height, info_u64, secs, sigma_at};

fn paused(d: &Devnet, node: usize) -> NodeOpts {
    NodeOpts {
        mine: None,
        ..d.nodes[node].opts.clone()
    }
}

fn miner(d: &Devnet, node: usize, pd: &str, threads: usize, delay: u64) -> NodeOpts {
    NodeOpts {
        mine: Some(pd.into()),
        threads,
        delay_ms: delay,
        ..d.nodes[node].opts.clone()
    }
}

fn grow_public(
    d: &mut Devnet,
    n1: usize,
    n3: usize,
    pd: &str,
    target: u64,
    delay: u64,
    limit: Option<(Instant, u64, u64)>,
) {
    let remaining = |cap| {
        limit.map_or(cap, |(deadline, _, _)| {
            deadline.saturating_duration_since(Instant::now()).min(cap)
        })
    };
    if d.height(n3) < target {
        // The controlled drain keeps ONE warm miner alive through Ready/relay/verification.
        // This private scheduling delay is a fail-stop allowance, not a claim-delivery guarantee.
        let mining_delay = if limit.is_some() {
            delay.max(30_000)
        } else {
            delay.max(5_000)
        };
        d.restart_node(n1, miner(d, n1, pd, 1, mining_delay));
        d.wait("bounded public growth", remaining(secs(60 * MIN)), |d| {
            if let Some((deadline, ceiling, _)) = limit {
                assert!(Instant::now() < deadline, "post-recovery catch-up deadline");
                assert!(
                    d.height(n1) <= ceiling,
                    "post-recovery mining exceeded its step ceiling"
                );
            }
            let claimed = match limit {
                Some((_, _, epoch)) => {
                    info_u64(d, n1, "epochs_proven")? > epoch
                        && info_u64(d, n3, "epochs_proven")? > epoch
                }
                None => true,
            };
            (d.height(n3) >= target && claimed).then_some(())
        });
        d.restart_node(n1, paused(d, n1));
    }
    let height = d.height(n1);
    d.wait_converged_set(&[n1, n3], height, 0, remaining(secs(30 * MIN)));
}

async fn read_message(f: &mut Framed<kd_p2p::PeerStream>, want: fn(&Message) -> bool) -> Message {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let bytes = f
                .read_frame_with(&MessageSizePolicy)
                .await
                .expect("P2P frame");
            let message = Message::decode(&bytes).expect("canonical P2P message");
            if want(&message) {
                return message;
            }
            if let Message::Ping(nonce) = message {
                f.write_frame(&Message::Pong(nonce).encode())
                    .await
                    .expect("Pong");
            }
        }
    })
    .await
    .expect("P2P snapshot reply deadline")
}

/// A fresh, genuine PQ TLS peer asks only node `source`, without discovery or another source.
fn probe(
    d: &Devnet,
    source: usize,
    epoch: u64,
    chunk: bool,
) -> (SnapshotManifest, Option<SnapshotChunk>) {
    let address = SocketAddr::from(([127, 0, 0, 1], d.nodes[source].p2p));
    let genesis: [u8; 48] = hex::decode(d.block_id_at(source, 0).expect("genesis"))
        .expect("id hex")
        .try_into()
        .expect("32-byte genesis");
    let network_id = kd_node::config::Network::Devnet.network_id_for(&genesis);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("probe runtime")
        .block_on(async {
            let transport = Transport::new().expect("PQ transport");
            let stream = transport
                .connect(address)
                .await
                .expect("snapshot source connect");
            let mut framed = Framed::new(stream, FramingConfig::default());
            let hello = Hello {
                network_id,
                protocol_version: 1,
                best_height: 0,
                services: Services::FULL,
                anon_address: None,
            };
            kd_p2p::handshake(
                &mut framed,
                &hello,
                ConnKind::Clearnet,
                &HandshakeOptions::default(),
            )
            .await
            .expect("PQ handshake");
            framed
                .write_frame(&Message::GetSnapshotManifest { epoch, start: 0 }.encode())
                .await
                .expect("manifest request");
            let Message::SnapshotManifest(manifest) =
                read_message(&mut framed, |m| matches!(m, Message::SnapshotManifest(_))).await
            else {
                unreachable!()
            };
            assert_eq!(manifest.epoch, epoch);
            assert_eq!(manifest.start, 0);
            let first = if chunk && !manifest.is_unavailable() {
                framed
                    .write_frame(&Message::GetSnapshotChunk { epoch, index: 0 }.encode())
                    .await
                    .expect("chunk request");
                let Message::SnapshotChunk(first) =
                    read_message(&mut framed, |m| matches!(m, Message::SnapshotChunk(_))).await
                else {
                    unreachable!()
                };
                Some(first)
            } else {
                None
            };
            (*manifest, first)
        })
}

fn peers_only(d: &Devnet, node: usize, source_port: u16) -> Value {
    let stats = d
        .rpc(node, "get_net_stats", Value::Null)
        .expect("peer stats");
    let peers = stats["peers"].as_array().expect("peer list");
    assert_eq!(
        peers.len(),
        1,
        "recovery client has exactly one source: {stats}"
    );
    assert_eq!(peers[0]["direction"], "outbound");
    assert_eq!(peers[0]["addr"], format!("127.0.0.1:{source_port}"));
    stats
}

/// Inputs shared with the ordinary end-to-end test.
#[derive(Debug)]
pub struct Case<'a> {
    pub params: &'a Params,
    pub pd_a: &'a str,
    pub nodes: [usize; 6],
    pub fast: usize,
    pub delay: u64,
}

/// Drain the post-recovery backlog without filling the binary's unchanged four-epoch window
/// with pending proofs while all miners are stopped. Called only after phase 7 is checkpointed.
pub fn post_recovery_catch_up(d: &mut Devnet, agg: &Aggregator, case: Case<'_>) -> Value {
    let Case {
        params,
        pd_a,
        nodes,
        delay,
        ..
    } = case;
    let [n1, n2, n3, _, _, _] = nodes;
    let ordinary_one = d.nodes[n1].opts.clone();
    let ordinary_two = d.nodes[n2].opts.clone();
    assert!(ordinary_one.mine.is_some() && ordinary_two.mine.is_some());
    let started = Instant::now();
    let budget = secs(120 * MIN);
    let deadline = started + budget;
    let remaining = || deadline.saturating_duration_since(Instant::now());
    // Pause BOTH ordinary miners for proof waits; only grow_public enables the bounded miner.
    d.restart_node(n2, paused(d, n2));
    d.restart_node(n1, paused(d, n1));
    agg.hold(d, false);
    let live = d.live();
    assert_eq!(
        live.len(),
        d.nodes.len(),
        "all nodes restored before post-recovery catch-up"
    );
    d.wait_converged_set(&live, d.height(n1), 0, remaining());
    assert!(live.iter().all(|&i| d.nodes[i].opts.mine.is_none()));
    let before = d.info(n3).expect("post-recovery initial info");
    let before_tip = before["height"].as_u64().expect("height");
    let before_proven = before["epochs_proven"].as_u64().expect("epochs");
    log(format!(
        "post-recovery catch-up: paused ordinary miners at tip {before_tip}, epochs_proven {before_proven}; aggregator active"
    ));
    let mut steps = Vec::new();
    loop {
        assert!(
            Instant::now() < deadline,
            "post-recovery catch-up global budget exhausted"
        );
        assert!(live.iter().all(|&i| d.nodes[i].opts.mine.is_none()));
        let epoch = info_u64(d, n3, "epochs_proven").expect("epochs");
        let tip = d.height(n3);
        let eligible = (tip + 1).saturating_sub(params.epoch_min_depth) / params.epoch_len;
        assert!(
            epoch >= before_proven,
            "post-recovery claimed epochs must not rewind"
        );
        // Exactly the existing phase-6 catch-up criterion, with no production window change.
        if eligible <= epoch + 1 {
            break;
        }
        let ready = d.wait(
            &format!("post-recovery proof {epoch} pending or claimed"),
            remaining(),
            |d| {
                assert!(live.iter().all(|&i| d.nodes[i].opts.mine.is_none()));
                let info = d.epoch_info(n3, epoch)?;
                (info["pending"] == true || info["claimed"] == true).then_some(info)
            },
        );
        if info_u64(d, n3, "epochs_proven").expect("epochs") > epoch {
            steps.push(json!({"epoch":epoch,"action":"already-claimed","readiness":ready}));
            continue;
        }
        let from = d.height(n1);
        assert_eq!(from, d.height(n3), "proof wait kept the public tip fixed");
        let target = from + 1;
        let ceiling = from + 4;
        log(format!(
            "post-recovery catch-up: epoch {epoch} pending; keep one miner alive until claimed on nodes1/3, minimum height {target}, ceiling {ceiling}"
        ));
        grow_public(
            d,
            n1,
            n3,
            pd_a,
            target,
            delay,
            Some((deadline, ceiling, epoch)),
        );
        let after = d.info(n3).expect("post-recovery step info");
        let height = after["height"].as_u64().expect("height");
        assert!(
            (target..=ceiling).contains(&height),
            "bounded normal mining step"
        );
        let source_proven = info_u64(d, n1, "epochs_proven").expect("source epochs");
        let observer_proven = after["epochs_proven"].as_u64().expect("observer epochs");
        assert!(
            source_proven > epoch && observer_proven > epoch,
            "a controlled step succeeds only after the actual first-unclaimed claim on both nodes"
        );
        assert!(live.iter().all(|&i| d.nodes[i].opts.mine.is_none()));
        steps.push(
            json!({"epoch":epoch,"action":"keep-one-miner-until-claimed-then-pause",
            "from_height":from,"target_height":target,"height_ceiling":ceiling,
            "controlled_mining_delay_ms":delay.max(30_000),
            "node1_epochs_proven":source_proven,"node3_epochs_proven":observer_proven,
            "readiness":ready,"after":after,"ordinary_miners_paused":true}),
        );
    }
    let height = d.height(n1);
    d.wait_converged_set(&live, height, 0, remaining());
    assert!(
        Instant::now() < deadline,
        "post-recovery catch-up global budget exhausted"
    );
    let after = d.info(n3).expect("post-recovery final paused info");
    let after_tip = after["height"].as_u64().expect("height");
    let after_proven = after["epochs_proven"].as_u64().expect("epochs");
    let eligible = (after_tip + 1).saturating_sub(params.epoch_min_depth) / params.epoch_len;
    assert!(
        eligible <= after_proven + 1,
        "same catch-up criterion as phase 6"
    );
    let claims: Vec<_> = (before_proven..after_proven)
        .map(|epoch| {
            let (height, id) = claim_height(d, n3, epoch, before_tip + 1, after_tip)
                .expect("controlled post-recovery claim on the winning chain");
            json!({"epoch":epoch,"height":height,"id":id})
        })
        .collect();
    assert_eq!(claims.len() as u64, after_proven - before_proven);
    assert!(
        claims
            .windows(2)
            .all(|pair| pair[0]["height"].as_u64() <= pair[1]["height"].as_u64()),
        "post-recovery claims stay in epoch order"
    );
    let elapsed = started.elapsed().as_secs_f64();
    log(format!(
        "post-recovery catch-up: {} controlled steps, {} claims, tip {after_tip}, epochs_proven {after_proven}, eligible {eligible} in {elapsed:.0}s; restore ordinary miners",
        steps.len(),
        claims.len()
    ));
    // Parent phase 8 expects these exact ordinary mining options before it freezes its final tip.
    d.restart_node(n1, ordinary_one);
    d.restart_node(n2, ordinary_two);
    json!({"before":before,"after_paused":after,"claims":claims,"control_steps":steps,
        "eligible_after":eligible,"criterion":"eligible <= epochs_proven + 1",
        "budget_secs":budget.as_secs(),"elapsed_secs":elapsed,"aggregator_active":true,
        "proof_wait_miners_paused":true,"ordinary_mining_options_restored":true})
}

/// The ordinary phase-7 path remains separate; this mode creates its own controlled backlog.
pub fn run(d: &mut Devnet, agg: &Aggregator, kind: AggKind, case: Case<'_>) -> Value {
    let Case {
        params,
        pd_a,
        nodes,
        fast,
        delay,
    } = case;
    assert_eq!(
        kind,
        AggKind::Binary,
        "lagged mode needs SIGSTOP of the real aggregator process"
    );
    let [n1, n2, n3, n4, n5, n6] = nodes;
    let len = params.epoch_len;
    let undo = params.reorg_horizon();
    // Free inbound loopback slots for the direct probe and sole-source client. These nodes
    // remain stopped until recovery, so their retained bases cannot supply a hidden source.
    let mut stopped: Vec<_> = [n4, n5, n6]
        .into_iter()
        .map(|i| {
            let opts = d.nodes[i].opts.clone();
            d.stop_node(i);
            (i, opts)
        })
        .collect();
    agg.hold(d, true);
    d.restart_node(n2, paused(d, n2));
    let mut stable = None;
    let first_unclaimed = d.wait("drain proofs before lagged reorg", secs(30 * MIN), |d| {
        let epoch = info_u64(d, n3, "epochs_proven")?;
        let idle = [n1, n2, n3].iter().all(|&i| {
            info_u64(d, i, "epochs_proven") == Some(epoch)
                && d.epoch_info(i, epoch)
                    .is_some_and(|v| v["pending"] == false)
        });
        if idle {
            match stable {
                Some((previous, t))
                    if previous == epoch && Instant::now().duration_since(t) >= secs(10) =>
                {
                    return Some(epoch);
                }
                Some((previous, _)) if previous == epoch => {}
                _ => stable = Some((epoch, Instant::now())),
            }
        } else {
            stable = None;
        }
        None
    });
    assert!(first_unclaimed > 0);
    let old_epoch = first_unclaimed - 1;
    let old_boundary = first_unclaimed * len - 1;
    let (old_claim, _) = claim_height(d, n3, old_epoch, 1, d.height(n3)).expect("old latest claim");
    let target = (old_boundary + undo + len + 10).max(old_claim + params.prune_depth + 2);
    d.restart_node(n1, miner(d, n1, pd_a, fast, delay));
    d.wait_converged(target, 1, secs(90 * MIN));
    d.restart_node(n1, paused(d, n1));
    let common_tip = d.wait("fixed common tip", secs(30 * MIN), |d| {
        let info = d.info(n1)?;
        (d.live()
            .iter()
            .all(|&i| d.info(i).is_some_and(|v| v["tip"] == info["tip"])))
        .then_some(info)
    });
    assert_eq!(common_tip["epochs_proven"].as_u64(), Some(first_unclaimed));
    assert!(d.height(n1) > old_boundary + undo + len);
    assert!(d.height(n1) >= old_claim + params.prune_depth);
    assert_eq!(
        d.info(n1).expect("info")["base"],
        Value::Null,
        "source validates from genesis"
    );
    let (p2_old, peers_old) = (d.nodes[n2].p2p, d.nodes[n2].peers.clone());
    let original_n2 = d.nodes[n2].opts.clone();
    // Keep the dummy listener owned for the entire isolation: no reused supposedly-free port.
    let dummy = TcpListener::bind("127.0.0.1:0").expect("isolation endpoint");
    let dummy_port = dummy.local_addr().expect("dummy address").port();
    d.stop_node(n2);
    d.nodes[n2].peers = vec![dummy_port];
    loop {
        d.nodes[n2].p2p = 0;
        let mut opts = paused(d, n2);
        opts.exclusive_peers = true;
        d.start_node(n2, opts);
        if d.nodes[n2].p2p != p2_old {
            break;
        }
        d.stop_node(n2);
    }
    d.wait_rpc(n2);
    let fork = d.height(n2);
    assert_eq!(d.block_id_at(n1, fork), d.block_id_at(n2, fork));
    assert!(
        d.epoch_info(n2, first_unclaimed)
            .is_some_and(|v| v["pending"] == false)
    );
    // Capture the actual common fork before a private miner can produce its first block.
    d.restart_node(n2, miner(d, n2, BURN_PD, 3, delay));
    let e_b = if (fork + 1).is_multiple_of(len) {
        fork / len + 1
    } else {
        fork / len
    };
    let last_b = (e_b + 1) * len - 1;
    assert!(last_b > fork);
    assert!(
        e_b - first_unclaimed < undo / 4,
        "controlled backlog fits the unchanged undo policy"
    );
    log(format!(
        "lagged reorg: common latest epoch {old_epoch}, boundary {old_boundary}, claim {old_claim}, fork {fork}, public base target epoch {e_b}"
    ));
    agg.hold(d, false);
    // Bodies of e_b exist before its proof is requested; mining stops while proofs catch up.
    grow_public(
        d,
        n1,
        n3,
        pd_a,
        last_b + params.epoch_min_depth + 1,
        delay,
        None,
    );
    let mut catch_up = Vec::new();
    for epoch in first_unclaimed..=e_b {
        d.wait(
            &format!("catch-up proof {epoch} pending or claimed"),
            secs(120 * MIN),
            |d| {
                let ei = d.epoch_info(n3, epoch)?;
                (ei["pending"] == true || ei["claimed"] == true).then_some(())
            },
        );
        if epoch == e_b {
            assert!(
                d.height(n3) < last_b + len + params.epoch_min_depth,
                "a later epoch cannot already have a pending proof"
            );
            agg.hold(d, true);
        }
        if info_u64(d, n3, "epochs_proven").expect("epochs") <= epoch {
            d.restart_node(n1, miner(d, n1, pd_a, 1, delay.max(5_000)));
            d.wait(
                &format!("public catch-up claim {epoch}"),
                secs(30 * MIN),
                |d| {
                    assert!(
                        d.height(n1) - fork < undo,
                        "public mining cannot overrun the unchanged undo policy"
                    );
                    (info_u64(d, n3, "epochs_proven")? > epoch).then_some(())
                },
            );
            d.restart_node(n1, paused(d, n1));
            d.wait_converged_set(&[n1, n3], d.height(n1), 0, secs(30 * MIN));
        }
        let (height, id) =
            claim_height(d, n3, epoch, fork + 1, d.height(n3)).expect("public claim");
        catch_up.push(json!({"epoch":epoch,"height":height,"id":id}));
        assert!(
            d.height(n3) - fork < undo,
            "public rollback stays within the policy"
        );
    }
    agg.hold(d, true);
    let first_claim = catch_up[0]["height"]
        .as_u64()
        .expect("first replacement claim");
    grow_public(d, n1, n3, pd_a, first_claim + len + 1, delay, None);
    assert_eq!(
        info_u64(d, n3, "epochs_proven"),
        Some(e_b + 1),
        "no later epoch was claimed"
    );
    let public_tip = d.height(n3);
    assert!(
        public_tip - fork < undo,
        "a valid reorg, not a local-policy refusal"
    );
    assert!(
        public_tip > first_claim + len,
        "previous-boundary serving grace expired"
    );
    assert!(public_tip - old_boundary > undo + len);
    let (latest, _) = probe(d, n1, e_b, false);
    assert!(
        !latest.is_unavailable(),
        "source serves its current snapshot; no slot/capability false negative"
    );
    let (missing, _) = probe(d, n1, old_epoch, false);
    assert!(
        missing.is_unavailable(),
        "old common boundary must actually be unavailable before rollback"
    );
    let n7 = d.add_node("node7", vec![d.nodes[n1].p2p]);
    d.start_node(
        n7,
        NodeOpts {
            exclusive_peers: true,
            ..NodeOpts::default()
        },
    );
    d.wait("lagged node7 public snapshot", secs(60 * MIN), |d| {
        let info = d.info(n7)?;
        (info["base"]["height"].as_u64() == Some(last_b)
            && info["height"].as_u64() == Some(public_tip))
        .then_some(())
    });
    let base7 = d.info(n7).expect("node7 info")["base"].clone();
    d.wait("lagged private winner", secs(120 * MIN), |d| {
        (d.height(n2) >= public_tip + 6).then_some(())
    });
    d.restart_node(n2, paused(d, n2));
    let private = d.info(n2).expect("frozen winner");
    let h_priv = private["height"].as_u64().expect("height");
    let id_priv = private["tip"].as_str().expect("tip").to_owned();
    assert_eq!(private["epochs_proven"].as_u64(), Some(first_unclaimed));
    assert_eq!(private["inbound_peers"].as_u64(), Some(0));
    assert_eq!(private["outbound_peers"].as_u64(), Some(0));
    let (winner_kept, _) = probe(d, n2, old_epoch, false);
    assert!(
        !winner_kept.is_unavailable(),
        "the winner retained the old snapshot; node7 must not use it"
    );
    d.wait("snapshot probe left the isolated winner", secs(30), |d| {
        let info = d.info(n2)?;
        (info["inbound_peers"].as_u64() == Some(0) && info["outbound_peers"].as_u64() == Some(0))
            .then_some(())
    });
    let opts_three = d.nodes[n3].opts.clone();
    d.stop_node(n3);
    stopped.push((n3, opts_three));
    let peers_one = d.nodes[n1].peers.clone();
    // Only the winner dials node 1. A second Ready connection after reorganisation could
    // re-advertise inventory and hide a missing returned-proof announcement (N14).
    d.nodes[n1].peers = vec![dummy_port];
    d.restart_node(
        n1,
        NodeOpts {
            exclusive_peers: true,
            ..paused(d, n1)
        },
    );
    let before_log = d
        .log_lines(n1, "reconstructed missing claimed snapshot from HISTORY")
        .len();
    d.stop_node(n2);
    let ready_before_winner = d.log_lines(n2, "peer ready").len();
    d.nodes[n2].p2p = p2_old;
    d.nodes[n2].peers = vec![d.nodes[n1].p2p];
    d.start_node(
        n2,
        NodeOpts {
            exclusive_peers: true,
            ..paused(d, n2)
        },
    );
    let t = Instant::now();
    d.wait("source on frozen private winner", secs(60 * MIN), |d| {
        (d.block_id_at(n1, h_priv).as_deref() == Some(id_priv.as_str())).then_some(())
    });
    d.wait("exact old common-boundary recovery", secs(60 * MIN), |d| {
        let info = d.info(n7)?;
        (info["base"]["epoch"].as_u64() == Some(old_epoch)
            && info["base"]["height"].as_u64() == Some(old_boundary)
            && info["resync"] == false
            && d.block_id_at(n7, h_priv).as_deref() == Some(id_priv.as_str()))
        .then_some(())
    });
    let topology = peers_only(d, n7, d.nodes[n1].p2p);
    assert_eq!(
        d.height(n1),
        h_priv,
        "no new public mining during snapshot recovery"
    );
    assert_eq!(
        d.height(n2),
        h_priv,
        "private winner stays frozen during recovery"
    );
    assert_eq!(info_u64(d, n1, "epochs_proven"), Some(first_unclaimed));
    let logs = d.log_lines(n1, "reconstructed missing claimed snapshot from HISTORY");
    let reconstruction = logs
        .iter()
        .skip(before_log)
        .find(|line| {
            line.split("height=")
                .nth(1)
                .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
                .and_then(|s| s.parse::<u64>().ok())
                == Some(old_boundary)
        })
        .expect("source reconstructed this exact old height")
        .clone();
    let (manifest, chunk) = probe(d, n1, old_epoch, true);
    assert!(!manifest.is_unavailable());
    let header = d.header_at(n1, old_boundary).expect("old boundary header");
    let state = manifest.state.as_ref().expect("state part");
    let sigma = StateVector::decode(state.sigma.as_bytes()).expect("canonical sigma");
    assert_eq!(sigma.root(&PoseidonCrypto, old_boundary), header.state_root);
    assert_eq!(
        hex::encode(manifest.block_id),
        d.block_id_at(n1, old_boundary).expect("boundary id")
    );
    assert_eq!(
        root_from_chunk_roots(&PoseidonCrypto, &manifest.chunk_roots),
        Some(sigma.nf_root)
    );
    let chunk = chunk.expect("first chunk");
    assert_eq!((chunk.epoch, chunk.index), (old_epoch, 0));
    let leaves: Vec<_> = chunk
        .leaves
        .iter()
        .map(|l| NfLeaf {
            value: l.value,
            next: l.next,
        })
        .collect();
    assert_eq!(
        chunk_root(&PoseidonCrypto, &leaves),
        manifest.chunk_roots.first().copied()
    );
    assert_eq!(sigma_at(d, n1, h_priv), sigma_at(d, n7, h_priv));
    d.wait(
        "returned real proof reaches the frozen winner",
        secs(30 * MIN),
        |d| {
            d.epoch_info(n2, first_unclaimed)
                .filter(|v| v["pending"] == true)
        },
    );
    let pending = d
        .epoch_info(n2, first_unclaimed)
        .expect("pending proof before any mining");
    let winner_topology = peers_only(d, n2, d.nodes[n1].p2p);
    assert_eq!(winner_topology["connections_total"], 1);
    assert_eq!(winner_topology["peers"][0]["id"], 1);
    assert_eq!(d.log_lines(n2, "peer ready").len(), ready_before_winner + 1);
    let resync = d.info(n7).expect("recovered node")["base"].clone();
    let recovery_secs = t.elapsed().as_secs_f64();
    // A normal daemon restart enables mining; pending proofs are also re-advertised on ready.
    d.restart_node(n2, miner(d, n2, BURN_PD, 1, delay));
    d.wait("returned proof re-claimed", secs(60 * MIN), |d| {
        (info_u64(d, n1, "epochs_proven")? > first_unclaimed).then_some(())
    });
    let (reclaimed, claim_id) =
        claim_height(d, n1, first_unclaimed, fork + 1, d.height(n1)).expect("winning re-claim");
    let stopped_names: Vec<_> = stopped
        .iter()
        .map(|(i, _)| d.nodes[*i].name.clone())
        .collect();
    for (i, opts) in stopped {
        d.start_node(i, opts);
    }
    agg.hold(d, false);
    d.nodes[n1].peers = peers_one;
    let mut opts = miner(d, n1, pd_a, 1, delay);
    opts.exclusive_peers = false;
    d.restart_node(n1, opts);
    d.nodes[n2].peers = peers_old;
    let mut opts = original_n2;
    opts.mine = Some(BURN_PD.into());
    opts.threads = 1;
    opts.delay_ms = delay;
    d.restart_node(n2, opts);
    drop(dummy);
    // Sole-source recovery and returned-proof assertions are complete. Rejoin the normal
    // network before final restarts: the three hubs can exhaust their loopback inbound slots.
    let final_peers = [n1, n2, n3, n4, n5, n6].map(|i| d.nodes[i].p2p);
    d.nodes[n7].peers = final_peers.to_vec();
    let mut final_opts = d.nodes[n7].opts.clone();
    final_opts.exclusive_peers = false;
    d.restart_node(n7, final_opts);
    let live = d.live();
    d.wait_converged_set(&live, h_priv, 0, secs(60 * MIN));
    log(format!(
        "lagged reorg: old boundary {old_boundary} reconstructed by node1; node7 recovered through node1 only before mining in {recovery_secs:.0}s; returned epoch {first_unclaimed} re-claimed at {reclaimed}"
    ));
    json!({"mode":"lagged-expired-boundary", "common_tip":common_tip,
        "fork":fork,"public_tip":public_tip,"private_tip":h_priv,
        "old_epoch":old_epoch,"old_boundary":old_boundary,"old_claim":old_claim,"first_unclaimed":first_unclaimed,
        "public_claims":catch_up,"old_snapshot_unavailable_before_reorg":true,
        "public_latest_snapshot_available":true,"temporarily_stopped":stopped_names,
        "winner_retained_old_snapshot":true,
        "window_gap":public_tip-old_boundary,"snapshot_window":undo+len,"grace_expired_at":first_claim+len,
        "rollback_depth":public_tip-fork,"undo_horizon":undo,"node7_old_base":base7,"node7_recovered_base":resync,
        "sole_source_topology":topology,"winner_single_connection_topology":winner_topology,
        "node7_final_configured_peers":{"exclusive":false,"ports":final_peers},
        "source_reconstruction_log":reconstruction,
        "recovered_manifest":{"block_id":hex::encode(manifest.block_id),"chunks":manifest.n_chunks,"sigma_checked":true,
            "nullifier_root_checked":true,"first_chunk_checked":true},
        "control_steps":[
            {"step":"freeze-and-drain","first_unclaimed":first_unclaimed},
            {"step":"extend-common-backlog","height":fork,"old_boundary":old_boundary,"old_claim":old_claim},
            {"step":"catch-up-with-bounded-public-mining","public_height":public_tip,"last_claimed_epoch":e_b},
            {"step":"expire-serving-grace","after_height":first_claim+len,"actual_height":public_tip},
            {"step":"probe-unavailable-old-source","source":"node1","epoch":old_epoch},
            {"step":"disconnect-newer-base","old_base":base7,"fork":fork},
            {"step":"recover-with-frozen-winner","height":h_priv,"sole_source":"node1","new_base":resync},
            {"step":"verify-returned-proof-before-mining","epoch":first_unclaimed},
            {"step":"enable-mining-by-daemon-restart","reclaimed_at":reclaimed},
            {"step":"restore-normal-node7-topology","exclusive":false,"ports":final_peers}
        ],
        "all_miners_frozen_until_recovery":true,"aggregator_frozen_until_reclaim":true,
        "pending_on_winner_before_mining":pending,"recovery_secs":recovery_secs,"reclaimed_at":reclaimed,"reclaim_id":claim_id})
}
