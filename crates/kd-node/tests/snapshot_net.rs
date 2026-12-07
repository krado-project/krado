//! Snapshot sync over the network (05 §5.10, 06 §6.9) with mock hashing, mock proofs and mock
//! PoW, in-process nodes over localhost TLS: a fresh node syncs from pruning peers through a
//! chain proof and a snapshot, replays the history from them, restarts and keeps following;
//! peers that serve a forged chain proof, a forged manifest or a corrupted chunk are penalised
//! and the node syncs anyway; snapshot data is served to at most 4 peers at once.

mod common;
use common::*;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_consensus::econ::last_of;
use kd_node::net::{NetConfig, NetHandle, NetService};
use kd_node::node::HistoryStatus;
use kd_p2p::message::{Message, MessageSizePolicy};
use kd_p2p::{ConnKind, Framed, FramingConfig, HandshakeOptions, Hello, Services, Transport};
use kd_storage::Store;

const NETWORK_ID: [u8; 32] = [9; 32];
const WAIT: Duration = Duration::from_secs(300);

struct Peer {
    node: Arc<Mutex<Node>>,
    net: NetService,
    handle: NetHandle,
    addr: SocketAddr,
}

fn config(peers: Vec<SocketAddr>, snapshot: bool) -> NetConfig {
    let mut cfg = NetConfig::new(NETWORK_ID);
    cfg.listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.peers = peers;
    cfg.tick = Duration::from_millis(50);
    cfg.request_timeout = Duration::from_secs(5);
    cfg.reconnect_base = Duration::from_millis(100);
    // Every node is on 127.0.0.1: a ban would also cut the honest peers. Scores are checked.
    cfg.ban_threshold = u32::MAX;
    cfg.snapshot_sync = snapshot;
    cfg.snapshot_retry = Duration::from_secs(1);
    cfg.max_inbound_per_ip = 16;
    cfg.max_inbound_per_group = 16;
    cfg
}

async fn serve(node: Node, cfg: NetConfig) -> Peer {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let node = Arc::new(Mutex::new(node));
    let net = NetService::start(cfg, Arc::clone(&node))
        .await
        .expect("start network");
    let handle = net.handle();
    let addr = handle.local_addr().expect("listening");
    Peer {
        node,
        net,
        handle,
        addr,
    }
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn max_score(p: &Peer) -> u32 {
    p.handle
        .peers()
        .await
        .iter()
        .map(|x| x.ban_score)
        .max()
        .unwrap_or(0)
}

async fn wait_score(p: &Peer, at_least: u32, what: &str) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while max_score(p).await < at_least {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn mine(n: &mut Node, also: &mut [&mut Node]) {
    let t = n.state().tip().timestamp + 120;
    let (h, b, w) = n.block_template([1; 52], t, vec![1]).expect("template");
    let h = solve_with(n.next_seed_id(), n.next_target(), h);
    for o in also.iter_mut() {
        o.submit_block(h.clone(), b.clone(), w.clone())
            .expect("copy");
    }
    n.submit_block(h, b, w).expect("submit");
}

/// Grow `n` to `upto` with transactions at `txs` and the epochs below `CLAIMED` claimed as soon
/// as possible; every block is also given to `also`.
fn grow(n: &mut Node, upto: u64, txs: &[u64], also: &mut [&mut Node]) {
    let p = n.state().params().clone();
    while n.state().tip().height < upto {
        let h = n.state().tip().height + 1;
        if txs.contains(&h) {
            let k = u8::try_from(h % 60).expect("u8") + 1;
            let tip = n.state().tip().height;
            let (t, w) = make_tx(
                tip + 1,
                u8::try_from(tip % 256).expect("u8"),
                [k, k + 60],
                |t| n.state().tx_statement(tip + 1, t).expect("statement").0,
            );
            n.submit_tx(t, w, 0).expect("admit");
        }
        let e = n.state().epochs_proven();
        if e < CLAIMED
            && n.pending_epoch_proof(e).is_none()
            && last_of(&p, e).is_some_and(|l| l + p.epoch_min_depth <= h)
        {
            let ep = mock_epoch_proof(n, e, 4);
            n.submit_epoch_proof(ep).expect("epoch proof");
        }
        mine(n, also);
    }
}

const TXS: [u64; 6] = [3, 23, 46, 65, 130, 160];
/// Epochs 0 … 5 are claimed (epoch 5 ends at 119); later ones stay unproven (a stall).
const CLAIMED: u64 = 6;

fn pruning_node() -> Node {
    let mut n = node_with(Store::in_memory().expect("store"));
    n.set_pruning(true);
    n
}

fn summary(n: &Node) -> (u64, [u8; 48], Vec<u8>, u128) {
    let s = n.state();
    (
        s.tip().height,
        s.tip().id,
        s.sigma().encode().to_vec(),
        s.generated(),
    )
}

async fn stop(p: Peer) -> Node {
    p.net.shutdown().await;
    drop(p.handle);
    let mut shared = p.node;
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        match Arc::try_unwrap(shared) {
            Ok(n) => return n.into_inner().expect("lock"),
            Err(s) => {
                assert!(tokio::time::Instant::now() < deadline, "node still shared");
                shared = s;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fresh_node_syncs_from_a_snapshot_over_the_network() {
    // Two pruning nodes with the same chain: epochs 0 … 5 claimed, old witnesses pruned.
    let mut a = pruning_node();
    let mut b = pruning_node();
    grow(&mut a, 175, &TXS, &mut [&mut b]);
    let tx3 = a.main_id_at(3).expect("read").expect("main");
    assert!(a.block_witnesses(&tx3).expect("read").is_none(), "pruned");
    let a = serve(a, config(vec![], false)).await;
    let b = serve(b, config(vec![a.addr], false)).await;

    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("fresh.db");
    let mut f = node_with(Store::open(&path).expect("store"));
    f.set_pruning(true);
    let f = serve(f, config(vec![a.addr, b.addr], true)).await;
    let target = summary(&a.node.lock().expect("lock"));
    wait_until("the fresh node to sync", || {
        summary(&f.node.lock().expect("lock")) == target
    })
    .await;
    {
        let g = f.node.lock().expect("lock");
        let base = g.base().expect("synced from a snapshot");
        assert_eq!((base.height, base.epoch), (119, 5));
        // The witnesses of the old transaction were never downloaded.
        assert!(g.block_witnesses(&tx3).expect("read").is_none());
        assert_eq!(
            g.state().nullifier_tree().leaves(),
            a.node
                .lock()
                .expect("lock")
                .state()
                .nullifier_tree()
                .leaves()
        );
    }
    // HISTORY replay of the bodies below the base, from the HISTORY peers.
    wait_until("the history replay", || {
        f.node.lock().expect("lock").history_status() == HistoryStatus::Complete
    })
    .await;
    assert!(f.node.lock().expect("lock").is_verified(&tx3));
    // It keeps following.
    {
        let mut n = a.node.lock().expect("lock");
        grow(&mut n, 178, &[], &mut []);
    }
    a.handle.tip_changed();
    let target = summary(&a.node.lock().expect("lock"));
    wait_until("the synced node to follow", || {
        summary(&f.node.lock().expect("lock")) == target
    })
    .await;
    // Restart: the node continues from its stored state.
    let n = stop(f).await;
    let before = summary(&n);
    drop(n);
    let g = node_with(Store::open(&path).expect("reopen"));
    assert_eq!(summary(&g), before);
    assert_eq!(g.history_status(), HistoryStatus::Complete);
    let f = serve(g, config(vec![a.addr], true)).await;
    {
        let mut n = a.node.lock().expect("lock");
        grow(&mut n, 180, &[], &mut []);
    }
    a.handle.tip_changed();
    let target = summary(&a.node.lock().expect("lock"));
    wait_until("the restarted node to follow", || {
        summary(&f.node.lock().expect("lock")) == target
    })
    .await;
    for p in [a, b, f] {
        p.net.shutdown().await;
    }
}

/// Audit C-1: a fresh node whose only peer at the start is new (nothing beyond genesis)
/// decides that it needs no snapshot; when it later meets a pruning peer far ahead, the normal
/// sync finds the deep claims ahead and starts a snapshot sync (it stalled forever on the
/// pruned witnesses before).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_decided_without_a_snapshot_syncs_from_one_later() {
    let mut a = pruning_node();
    grow(&mut a, 175, &TXS, &mut []);
    let a = serve(a, config(vec![], false)).await;
    // A new node with nothing beyond genesis.
    let e = serve(pruning_node(), config(vec![], false)).await;
    let mut f = pruning_node();
    f.set_pruning(true);
    let f = serve(f, config(vec![e.addr], true)).await;
    // The headers phase ends with e alone (after a request timeout): no snapshot.
    tokio::time::sleep(Duration::from_secs(7)).await;
    {
        let g = f.node.lock().expect("lock");
        assert!(g.header_sync().is_none(), "decided");
        assert!(g.base().is_none());
        assert_eq!(g.state().tip().height, 0);
    }
    // Then the pruning peer far ahead.
    f.handle.add_peer(a.addr);
    let target = summary(&a.node.lock().expect("lock"));
    wait_until("the node to sync from a snapshot", || {
        summary(&f.node.lock().expect("lock")) == target
    })
    .await;
    assert!(f.node.lock().expect("lock").base().is_some());
    for p in [a, e, f] {
        p.net.shutdown().await;
    }
}

/// D179, audit H-3: a fresh node whose first peer serves a cheap chain of its own (longer than
/// the undo horizon) never downloads it: it contradicts a checkpoint of the release, and below
/// the checkpoint it has less than the minimum chain work. When the honest peer comes, the
/// node syncs the honest chain (before, it connected the cheap chain and refused the deeper
/// reorganisation to the honest one forever, banning the honest peers).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn checkpoints_keep_a_fresh_node_off_a_cheap_chain() {
    let mut a = node_with(Store::in_memory().expect("store"));
    grow(&mut a, 175, &TXS, &mut []);
    let mut x = node_with(Store::in_memory().expect("store"));
    // The cheap chain: no transactions, other blocks from genesis on.
    for _ in 0..130 {
        let t = x.state().tip().timestamp + 120;
        let (h, b, w) = x.block_template([7; 52], t, vec![7]).expect("template");
        let h = solve_with(x.next_seed_id(), x.next_target(), h);
        x.submit_block(h, b, w).expect("x");
    }
    let x1 = x.main_id_at(1).expect("read").expect("main");
    let cp = a.main_id_at(30).expect("read").expect("main");
    let min_work = a.cumulative_work(&cp).expect("work");
    let a = serve(a, config(vec![], false)).await;
    let x = serve(x, config(vec![], false)).await;
    let mut f = node_with(Store::in_memory().expect("store"));
    f.set_checkpoints(kd_node::checkpoints::Checkpoints::new([(30, cp)], min_work))
        .expect("checkpoints");
    let f = serve(f, config(vec![x.addr], false)).await;
    // The cheap chain's header at the checkpoint height is invalid data.
    wait_score(&f, 1, "the cheap chain's checkpoint header").await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(f.node.lock().expect("lock").state().tip().height, 0);
    assert!(!f.node.lock().expect("lock").has_block(&x1));
    f.handle.add_peer(a.addr);
    let target = summary(&a.node.lock().expect("lock"));
    wait_until("the node to sync the honest chain", || {
        summary(&f.node.lock().expect("lock")) == target
    })
    .await;
    assert!(!f.node.lock().expect("lock").has_block(&x1), "never stored");
    for p in [a, x, f] {
        p.net.shutdown().await;
    }
}

/// Verifies like the mock, but refuses the second check of a chain proof of epoch 5: the
/// snapshot sync checks the proof, then the installation checks it again and fails.
#[derive(Debug, Default)]
struct RefuseOnce(std::sync::atomic::AtomicUsize);

impl kd_consensus::state::ProofVerifier for RefuseOnce {
    fn verify_tx(&self, s: &kd_core::statement::TxStatement, p: &kd_core::types::Proof) -> bool {
        kd_consensus::state::ProofVerifier::verify_tx(&MockVerifier, s, p)
    }
    fn verify_epoch(
        &self,
        s: &kd_core::statement::ChainStatement,
        p: &kd_core::types::Proof,
    ) -> bool {
        if s.epoch == 5 && self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 1 {
            return false;
        }
        kd_consensus::state::ProofVerifier::verify_epoch(&MockVerifier, s, p)
    }
}

/// Audit L-3: a snapshot that fails to install (after its parts were verified) is tried again
/// later; the node does not fall back to a sync without it for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_that_failed_to_install_is_tried_again() {
    let mut a = pruning_node();
    let mut b = pruning_node();
    grow(&mut a, 175, &TXS, &mut [&mut b]);
    let a = serve(a, config(vec![], false)).await;
    let b = serve(b, config(vec![a.addr], false)).await;
    let mut f = kd_node::node::NodeCore::open(
        params(),
        Mock,
        RefuseOnce::default(),
        MockPow,
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("open");
    f.set_clock(|| 4_000_000_000);
    f.set_pruning(true);
    let f = Arc::new(Mutex::new(f));
    let net = NetService::start(config(vec![a.addr, b.addr], true), Arc::clone(&f))
        .await
        .expect("start");
    let target = summary(&a.node.lock().expect("lock"));
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        {
            let g = f.lock().expect("lock");
            let s = g.state();
            let now = (
                s.tip().height,
                s.tip().id,
                s.sigma().encode().to_vec(),
                s.generated(),
            );
            if now == target {
                assert!(g.base().is_some());
                assert!(
                    g.verifier_handle()
                        .0
                        .load(std::sync::atomic::Ordering::SeqCst)
                        >= 3
                );
                break;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the snapshot is not tried again"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    net.shutdown().await;
    for p in [a, b] {
        p.net.shutdown().await;
    }
}

/// How an evil peer corrupts its stored snapshot data.
#[derive(Clone, Copy, Debug)]
enum Corrupt {
    ChainProof,
    Manifest,
    Chunk,
}

async fn evil_peer_is_penalised(corrupt: Corrupt) {
    let mut a = pruning_node();
    let mut e = pruning_node();
    grow(&mut a, 175, &TXS, &mut [&mut e]);
    // The evil node serves corrupted data from its storage (its own state is honest).
    {
        let st = e.store();
        let batch = st.batch().expect("batch");
        match corrupt {
            Corrupt::ChainProof => {
                let mut p = e.chain_proof(5).expect("proof");
                p.proof.bytes[0] ^= 1;
                let (block, _) = st
                    .read()
                    .expect("read")
                    .epoch_proof(5)
                    .expect("read")
                    .expect("row");
                batch
                    .put_epoch_proof(5, &block, &p.encode())
                    .expect("write");
            }
            Corrupt::Manifest => {
                let raw = st
                    .read()
                    .expect("read")
                    .boundary(119)
                    .expect("read")
                    .expect("record");
                let mut rec = kd_node::node::boundary::Record::decode(&raw).expect("record");
                rec.parts.sigma.note_count += 1;
                batch.put_boundary(119, &rec.encode()).expect("write");
            }
            Corrupt::Chunk => {
                let raw = st
                    .read()
                    .expect("read")
                    .nf_leaf(1)
                    .expect("read")
                    .expect("leaf");
                let mut leaf = raw;
                leaf[40] ^= 1;
                batch.put_nf_leaf(1, &leaf).expect("write");
            }
        }
        batch.commit().expect("commit");
    }
    let a = serve(a, config(vec![], false)).await;
    let e = serve(e, config(vec![], false)).await;
    // The fresh node knows only the evil peer at first.
    let f = serve(pruning_node(), config(vec![e.addr], true)).await;
    let need = match corrupt {
        Corrupt::Chunk => 50,
        _ => 100,
    };
    wait_score(&f, need, &format!("{corrupt:?} to be penalised")).await;
    f.handle.add_peer(a.addr);
    let target = summary(&a.node.lock().expect("lock"));
    wait_until("the fresh node to sync anyway", || {
        summary(&f.node.lock().expect("lock")) == target
    })
    .await;
    assert!(f.node.lock().expect("lock").base().is_some());
    for p in [a, e, f] {
        p.net.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_chain_proof_is_penalised() {
    evil_peer_is_penalised(Corrupt::ChainProof).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_manifest_is_penalised() {
    evil_peer_is_penalised(Corrupt::Manifest).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn corrupted_chunk_is_penalised_and_fetched_elsewhere() {
    evil_peer_is_penalised(Corrupt::Chunk).await;
}

async fn raw_peer(addr: SocketAddr) -> Framed<kd_p2p::PeerStream> {
    let t = Transport::new().expect("transport");
    let stream = t.connect(addr).await.expect("connect");
    let mut f = Framed::new(stream, FramingConfig::default());
    let hello = Hello {
        network_id: NETWORK_ID,
        protocol_version: 1,
        best_height: 0,
        services: Services::FULL,
        anon_address: None,
    };
    let opts = HandshakeOptions {
        timeout: Duration::from_secs(5),
        ..HandshakeOptions::default()
    };
    kd_p2p::handshake(&mut f, &hello, ConnKind::Clearnet, &opts)
        .await
        .expect("handshake");
    f
}

async fn read_until(
    f: &mut Framed<kd_p2p::PeerStream>,
    mut want: impl FnMut(&Message) -> bool,
) -> Message {
    loop {
        let frame = tokio::time::timeout(
            Duration::from_secs(30),
            f.read_frame_with(&MessageSizePolicy),
        )
        .await
        .expect("reply in time")
        .expect("frame");
        let m = Message::decode(&frame).expect("decode");
        if want(&m) {
            return m;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_data_is_served_to_at_most_four_peers_at_once() {
    let mut a = pruning_node();
    grow(&mut a, 175, &TXS, &mut []);
    let block = a.main_id_at(119).expect("read").expect("main");
    let a = serve(a, config(vec![], false)).await;
    let mut raws = Vec::new();
    for _ in 0..5 {
        raws.push(raw_peer(a.addr).await);
    }
    let mut served = 0;
    for r in &mut raws {
        r.write_frame(&Message::GetSnapshotManifest { epoch: 5, start: 0 }.encode())
            .await
            .expect("send");
        let m = read_until(r, |m| matches!(m, Message::SnapshotManifest(_))).await;
        let Message::SnapshotManifest(m) = m else {
            unreachable!()
        };
        if !m.is_unavailable() {
            assert_eq!(m.block_id, block);
            served += 1;
        }
    }
    assert_eq!(
        served, 4,
        "06 §6.8: snapshot data to at most 4 peers at once"
    );
    // Chain proofs and state vectors are served to anyone; an unclaimed epoch is unavailable.
    let r = &mut raws[4];
    r.write_frame(&Message::GetChainProof(5).encode())
        .await
        .expect("send");
    let m = read_until(r, |m| matches!(m, Message::ChainProof { .. })).await;
    assert!(matches!(
        m,
        Message::ChainProof {
            epoch: 5,
            proof: Some(_)
        }
    ));
    r.write_frame(&Message::GetChainProof(7).encode())
        .await
        .expect("send");
    let m = read_until(r, |m| matches!(m, Message::ChainProof { .. })).await;
    assert!(matches!(
        m,
        Message::ChainProof {
            epoch: 7,
            proof: None
        }
    ));
    r.write_frame(
        &Message::GetStateFields {
            block_id: block,
            n: 3,
        }
        .encode(),
    )
    .await
    .expect("send");
    let m = read_until(r, |m| matches!(m, Message::StateFields { .. })).await;
    let Message::StateFields { block_id, sigmas } = m else {
        unreachable!()
    };
    assert_eq!(block_id, block);
    assert_eq!(sigmas.len(), 3);
    let s119 = a
        .node
        .lock()
        .expect("lock")
        .state_fields(&block, 1)
        .expect("local header read");
    assert_eq!(sigmas[0].as_bytes(), &s119[0].encode());
    // A disconnected peer frees its slot.
    drop(raws.remove(0));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let r = &mut raws[3];
    r.write_frame(&Message::GetSnapshotChunk { epoch: 5, index: 0 }.encode())
        .await
        .expect("send");
    let m = read_until(r, |m| matches!(m, Message::SnapshotChunk(_))).await;
    let Message::SnapshotChunk(c) = m else {
        unreachable!()
    };
    assert!(!c.leaves.is_empty());
    a.net.shutdown().await;
}
