//! Snapshot-sync gaps closed before the testnet, over the network (in-process nodes over
//! localhost TLS, mock hashing, proofs and PoW):
//!
//! * `BlockNotFound` (06 §6.7, D116): a peer without a body says so and the requester moves
//!   on at once, without penalty;
//! * a restart during the chunk download resumes with the chunks kept before it (06 §6.9,
//!   D117);
//! * epoch proofs missing in the tail after a snapshot sync are fetched later from a peer
//!   that has them, and then served (05 §5.10 step 4, D115).
//!
//! A scripted peer ([`Fake`]) answers from an honest node's data, but withholds or strips
//! what a test needs it to.

mod common;
use common::*;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_consensus::econ::last_of;
use kd_node::net::{NetConfig, NetHandle, NetService};
use kd_node::node::snapdl::TREE_NF;
use kd_p2p::message::{BlockData, MAX_HEADERS, Message, MessageSizePolicy, MessageType};
use kd_p2p::snapshot::{Sigma, SnapshotChunk};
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
    cfg.tail_proof_round = Duration::from_secs(1);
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

fn mine(n: &mut Node) {
    let t = n.state().tip().timestamp + 120;
    let (h, b, w) = n.block_template([1; 32], t, vec![1]).expect("template");
    let h = solve_with(n.next_seed_id(), n.next_target(), h);
    n.submit_block(h, b, w).expect("submit");
}

/// Grow `n` to `upto`, transactions at `txs`, a proof of every epoch in `prove` as soon as it
/// can be claimed.
fn grow(n: &mut Node, upto: u64, txs: &[u64], prove: &BTreeSet<u64>) {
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
        if prove.contains(&e)
            && n.pending_epoch_proof(e).is_none()
            && last_of(&p, e).is_some_and(|l| l + p.epoch_min_depth <= h)
        {
            let ep = mock_epoch_proof(n, e, 4);
            n.submit_epoch_proof(ep).expect("epoch proof");
        }
        mine(n);
    }
}

const TXS: [u64; 6] = [3, 23, 46, 65, 130, 160];

/// A pruning chain of 175 blocks: epochs 0 … 3 claimed as soon as possible, epochs 4 and 5
/// only after the boundary of 5 (blocks 122 and 123), so both claims are in the tail of a node
/// that syncs from the snapshot of epoch 5 (base 119).
fn source() -> Node {
    let mut n = node_with(Store::in_memory().expect("store"));
    n.set_pruning(true);
    grow(&mut n, 121, &TXS, &(0..4).collect());
    grow(&mut n, 175, &TXS, &(4..6).collect());
    assert_eq!(n.epoch_proof_height(4), Some(122));
    n
}

fn summary(n: &Node) -> (u64, [u8; 32], Vec<u8>) {
    let s = n.state();
    (s.tip().height, s.tip().id, s.sigma().encode().to_vec())
}

/// What the scripted peer does.
#[derive(Clone, Copy, Debug)]
struct Script {
    /// Answer `GetStateFields` (else never).
    fields: bool,
    /// Serve snapshot chunks (else empty replies).
    chunks: bool,
    /// `GetBlockData`: answer `BlockNotFound` for everything (else the bodies, epoch proofs
    /// stripped).
    not_found: bool,
}

/// A scripted peer answering from `src`'s data; it records the type of every message it gets.
struct Fake {
    addr: SocketAddr,
    log: Arc<Mutex<Vec<MessageType>>>,
}

impl Fake {
    async fn start(src: Arc<Mutex<Node>>, script: Script) -> Self {
        let t = Transport::new().expect("transport");
        let mut listener = t
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind");
        let addr = listener.local_addr();
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = Arc::clone(&log);
        tokio::spawn(async move {
            while let Ok(stream) = listener.accept().await {
                let src = Arc::clone(&src);
                let log = Arc::clone(&log2);
                tokio::spawn(async move {
                    let _ = fake_conn(stream, src, script, log).await;
                });
            }
        });
        Self { addr, log }
    }

    fn got(&self, t: MessageType) -> usize {
        self.log
            .lock()
            .expect("lock")
            .iter()
            .filter(|x| **x == t)
            .count()
    }
}

async fn fake_conn(
    stream: kd_p2p::PeerStream,
    src: Arc<Mutex<Node>>,
    script: Script,
    log: Arc<Mutex<Vec<MessageType>>>,
) -> Option<()> {
    let mut f = Framed::new(stream, FramingConfig::default());
    let height = src.lock().ok()?.state().tip().height;
    let hello = Hello {
        network_id: NETWORK_ID,
        protocol_version: 1,
        best_height: height,
        services: Services::FULL | Services::SNAPSHOT,
        anon_address: None,
    };
    let opts = HandshakeOptions {
        timeout: Duration::from_secs(5),
        ..HandshakeOptions::default()
    };
    kd_p2p::handshake(&mut f, &hello, ConnKind::Clearnet, &opts)
        .await
        .ok()?;
    loop {
        let frame = f.read_frame_with(&MessageSizePolicy).await.ok()?;
        let msg = Message::decode(&frame).ok()?;
        log.lock().ok()?.push(msg.message_type());
        let replies: Vec<Message> = {
            let n = src.lock().ok()?;
            match msg {
                Message::Ping(x) => vec![Message::Pong(x)],
                Message::GetPeers => vec![Message::Peers(Vec::new())],
                Message::GetHeaders { locator, stop } => {
                    vec![Message::Headers(
                        n.headers_after(&locator, &stop, MAX_HEADERS)
                            .expect("local header read"),
                    )]
                }
                Message::GetBlockData(ids) if script.not_found => {
                    vec![Message::BlockNotFound(ids)]
                }
                Message::GetBlockData(ids) => {
                    let mut out = Vec::new();
                    let mut missing = Vec::new();
                    for id in ids {
                        match n.block_data(&id).ok().flatten() {
                            Some((header, mut body)) => {
                                body.epoch_proofs.clear();
                                out.push(Message::BlockData(Box::new(BlockData { header, body })));
                            }
                            None => missing.push(id),
                        }
                    }
                    if !missing.is_empty() {
                        out.push(Message::BlockNotFound(missing));
                    }
                    out
                }
                Message::GetWitness { block_id, start } => {
                    let all = n
                        .block_witnesses(&block_id)
                        .ok()
                        .flatten()
                        .unwrap_or_default();
                    let witnesses = all
                        .get(usize::try_from(start).ok()?..)
                        .unwrap_or(&[])
                        .to_vec();
                    vec![Message::Witness {
                        block_id,
                        start,
                        witnesses,
                    }]
                }
                Message::GetChainProof(epoch) => vec![Message::ChainProof {
                    epoch,
                    proof: n.chain_proof(epoch),
                }],
                Message::GetSnapshotManifest { epoch, start } => {
                    vec![Message::SnapshotManifest(Box::new(
                        n.snapshot_manifest(epoch, start),
                    ))]
                }
                Message::GetSnapshotChunk { epoch, index } => {
                    let c = if script.chunks {
                        n.snapshot_chunk(epoch, index)
                    } else {
                        SnapshotChunk {
                            epoch,
                            index,
                            leaves: Vec::new(),
                        }
                    };
                    vec![Message::SnapshotChunk(c)]
                }
                Message::GetStateFields { block_id, n: k } if script.fields => {
                    let sigmas = n
                        .state_fields(&block_id, usize::from(k))
                        .expect("local header read")
                        .into_iter()
                        .filter_map(|s| Sigma::from_bytes(s.encode()).ok())
                        .collect();
                    vec![Message::StateFields { block_id, sigmas }]
                }
                _ => Vec::new(),
            }
        };
        for r in replies {
            f.write_frame(&r.encode()).await.ok()?;
        }
    }
}

async fn score_of(p: &Peer, addr: SocketAddr) -> Option<u32> {
    p.handle
        .peers()
        .await
        .into_iter()
        .find(|x| x.remote == addr.to_string())
        .map(|x| x.ban_score)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_during_chunk_download_resumes_and_block_not_found_moves_on() {
    let src = Arc::new(Mutex::new(source()));
    // 1. The fresh node gets the chain proof, the manifest and every chunk from a peer that
    //    never answers `GetStateFields`: it stops before installing, with its chunks kept.
    let first = Fake::start(
        Arc::clone(&src),
        Script {
            fields: false,
            chunks: true,
            not_found: false,
        },
    )
    .await;
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("fresh.db");
    let mut n = node_with(Store::open(&path).expect("store"));
    n.set_pruning(true);
    // A long timeout: the unanswered `GetStateFields` must not move the sync to another
    // candidate epoch (which would discard the kept chunks) before the restart.
    let mut cfg = config(vec![first.addr], true);
    cfg.request_timeout = Duration::from_secs(120);
    let f = serve(n, cfg).await;
    wait_until("the chunks to be kept", || {
        let g = f.node.lock().expect("lock");
        g.snapshot_download_kept(TREE_NF).expect("read") == vec![0]
    })
    .await;
    assert!(f.node.lock().expect("lock").base().is_none());
    assert!(first.got(MessageType::GetSnapshotChunk) > 0);
    // 2. Restart. The only snapshot peer now withholds every chunk and has no bodies
    //    (`BlockNotFound`); an honest node that does not serve snapshots has the blocks.
    let n = stop(f).await;
    drop(n);
    let n = {
        let mut n = node_with(Store::open(&path).expect("reopen"));
        n.set_pruning(true);
        n
    };
    let second = Fake::start(
        Arc::clone(&src),
        Script {
            fields: true,
            chunks: false,
            not_found: true,
        },
    )
    .await;
    let honest = {
        let mut a = node_with(Store::in_memory().expect("store"));
        a.set_pruning(true);
        grow(&mut a, 121, &TXS, &(0..4).collect());
        grow(&mut a, 175, &TXS, &(4..6).collect());
        let mut cfg = config(vec![], false);
        cfg.services = Services::FULL;
        serve(a, cfg).await
    };
    assert_eq!(
        summary(&honest.node.lock().expect("lock")),
        summary(&src.lock().expect("lock"))
    );
    let f = serve(n, config(vec![second.addr, honest.addr], true)).await;
    let target = summary(&src.lock().expect("lock"));
    wait_until("the restarted node to sync", || {
        summary(&f.node.lock().expect("lock")) == target
    })
    .await;
    {
        let g = f.node.lock().expect("lock");
        let base = g.base().expect("synced from the snapshot");
        assert_eq!((base.height, base.epoch), (119, 5));
        // Installed: the kept chunks are gone.
        assert!(g.snapshot_download_kept(TREE_NF).expect("read").is_empty());
    }
    // No chunk was downloaded again (06 §6.9, D117) ...
    assert_eq!(second.got(MessageType::GetSnapshotChunk), 0);
    // ... and the peer without the bodies said so and was not penalised (06 §6.7, D116).
    assert!(second.got(MessageType::GetBlockData) > 0);
    assert_eq!(score_of(&f, second.addr).await, Some(0));
    for p in [f, honest] {
        p.net.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tail_epoch_proofs_are_fetched_from_a_peer_that_has_them() {
    let src = Arc::new(Mutex::new(source()));
    // The only peer at first serves the tail without its epoch proofs (06 §6.7 `n_ep = 0`).
    let stripping = Fake::start(
        Arc::clone(&src),
        Script {
            fields: true,
            chunks: true,
            not_found: false,
        },
    )
    .await;
    let mut n = node_with(Store::in_memory().expect("store"));
    n.set_pruning(true);
    let f = serve(n, config(vec![stripping.addr], true)).await;
    let target = summary(&src.lock().expect("lock"));
    let (b122, b123) = {
        let s = src.lock().expect("lock");
        (
            s.main_id_at(122).expect("read").expect("main"),
            s.main_id_at(123).expect("read").expect("main"),
        )
    };
    wait_until("the fresh node to sync without the tail's proofs", || {
        let mut g = f.node.lock().expect("lock");
        summary(&g) == target && g.tail_proofs_wanted(10).expect("local header read") == vec![b122]
    })
    .await;
    {
        // Block 123 claims E* = 5: its proof is the verified chain proof of the sync.
        let g = f.node.lock().expect("lock");
        let body = g.block_data(&b123).expect("read").expect("body").1;
        assert_eq!(body.epoch_proofs.len(), 1);
        assert!(
            g.block_data(&b122)
                .expect("read")
                .expect("body")
                .1
                .epoch_proofs
                .is_empty()
        );
    }
    // An honest peer that has them appears: they are fetched in the background, checked and
    // stored (05 §5.10 step 4, D115).
    let honest = {
        let mut a = node_with(Store::in_memory().expect("store"));
        a.set_pruning(true);
        grow(&mut a, 121, &TXS, &(0..4).collect());
        grow(&mut a, 175, &TXS, &(4..6).collect());
        serve(a, config(vec![], false)).await
    };
    f.handle.add_peer(honest.addr);
    wait_until("the tail's epoch proofs", || {
        f.node
            .lock()
            .expect("lock")
            .tail_proofs_missing()
            .is_empty()
    })
    .await;
    let full = src
        .lock()
        .expect("lock")
        .block_data(&b122)
        .expect("read")
        .expect("body")
        .1;
    {
        let g = f.node.lock().expect("lock");
        assert_eq!(g.block_data(&b122).expect("read").expect("body").1, full);
        assert_eq!(g.chain_proof(4), src.lock().expect("lock").chain_proof(4));
    }
    assert_eq!(score_of(&f, stripping.addr).await, Some(0));
    for p in [f, honest] {
        p.net.shutdown().await;
    }
}
