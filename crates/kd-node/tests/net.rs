//! In-process multi-node tests of the networking service over localhost TLS (devnet params,
//! mock hashing, mock proofs, SHA3 mock PoW).

mod common;
use common::*;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_consensus::state::ProofVerifier;
use kd_core::ids;
use kd_core::types::{BlockBody, Proof};
use kd_node::net::{NetConfig, NetHandle, NetService, RpcView};
use kd_node::node::PowHasher;
use kd_p2p::message::{CompactBlock, Message, MessageSizePolicy};
use kd_p2p::{ConnKind, Framed, FramingConfig, HandshakeOptions, Hello, Services, Transport};
use kd_storage::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

const NETWORK_ID: [u8; 32] = [7; 32];
const WAIT: Duration = Duration::from_secs(40);

struct TestNode {
    node: Arc<Mutex<Node>>,
    net: NetService,
    handle: NetHandle,
    addr: SocketAddr,
}

/// A socket bound to a free port of 127.0.0.1 without listening: connections to it are
/// refused, and no other socket can take the port until it listens or is dropped.
fn reserved_port() -> (TcpSocket, SocketAddr) {
    let s = TcpSocket::new_v4().expect("socket");
    s.bind(SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
    let a = s.local_addr().expect("addr");
    (s, a)
}

fn config(peers: Vec<SocketAddr>) -> NetConfig {
    let mut cfg = NetConfig::new(NETWORK_ID);
    // Header-first sync from genesis (snapshot sync: tests/snapshot_sync.rs).
    cfg.snapshot_sync = false;
    cfg.listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.peers = peers;
    cfg.tick = Duration::from_millis(50);
    cfg.request_timeout = Duration::from_secs(3);
    cfg.reconnect_base = Duration::from_millis(100);
    cfg.dandelion.embargo_min_secs = 1;
    cfg.dandelion.embargo_jitter_secs = 1;
    // The relay delays of D181 (fluff announcements, inbound-only announcements) have their
    // own tests (`tests/net_hardening.rs`); here they would only slow the relay down.
    cfg.fluff_delay = Duration::ZERO;
    cfg.inbound_tx_delay = Duration::ZERO;
    cfg
}

async fn start_with(cfg: NetConfig) -> TestNode {
    // `RUST_LOG=kd_node=debug cargo test ...` shows the network log.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let net = NetService::start(cfg, Arc::clone(&node))
        .await
        .expect("start network");
    let handle = net.handle();
    let addr = handle.local_addr().expect("listening");
    TestNode {
        node,
        net,
        handle,
        addr,
    }
}

async fn start(peers: Vec<SocketAddr>) -> TestNode {
    start_with(config(peers)).await
}

impl TestNode {
    fn tip(&self) -> [u8; 48] {
        self.node.lock().expect("lock").state().tip().id
    }

    fn height(&self) -> u64 {
        self.node.lock().expect("lock").state().tip().height
    }

    /// Mine one block on this node with the mock PoW and announce it.
    fn mine(&self, miner: u8) -> ([u8; 48], BlockBody) {
        let (id, body) = {
            let mut n = self.node.lock().expect("lock");
            let t = n.state().tip().timestamp + 120;
            let (h, b, w) = n
                .block_template([miner; 52], t, vec![miner])
                .expect("template");
            let h = solve_with(n.next_seed_id(), n.next_target(), h);
            n.submit_block(h.clone(), b.clone(), w).expect("submit");
            (ids::block_id(&h), b)
        };
        self.handle.tip_changed();
        (id, body)
    }

    /// A transaction valid on top of the current tip, spending nullifiers `nfs`.
    fn tx(&self, nfs: [u8; 2]) -> (kd_core::types::Tx, kd_core::types::Witness) {
        let n = self.node.lock().expect("lock");
        let h = n.state().tip().height;
        make_tx(h + 1, u8::try_from(h % 256).expect("u8"), nfs, |t| {
            n.state().tx_statement(h + 1, t).expect("statement").0
        })
    }

    async fn ready_peers(&self) -> usize {
        self.handle.peers().await.iter().filter(|p| p.ready).count()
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

async fn wait_peers(n: &TestNode, count: usize) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while n.ready_peers().await < count {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {count} peers"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_same_tip(nodes: &[&TestNode], what: &str) {
    wait_until(what, || {
        let t = nodes[0].tip();
        nodes.iter().all(|n| n.tip() == t)
    })
    .await;
}

/// A node without configured peers bootstraps from its seed list (D127, D178): it asks the
/// seed for addresses (the seed S knows A from a third node), disconnects from it and syncs
/// from A (the selection rules — exclusive peers, anonymity networks — are unit tests of
/// `kd_node::seeds` and `kd_node::config`; the seed connection itself is checked in
/// `tests/net_hardening.rs`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_address_book_bootstraps_from_seeds() {
    let a = start(vec![]).await;
    a.mine(1);
    a.mine(1);
    // The seed S knows A's address but is not connected to it (its outbound peers are never
    // named in `Peers`): A is configured, S makes no outbound connection.
    let mut s_cfg = config(vec![a.addr]);
    s_cfg.allow_private_addrs = true;
    s_cfg.max_outbound = 0;
    let s = start_with(s_cfg).await;
    let mut cfg = config(vec![]);
    cfg.allow_private_addrs = true;
    cfg.seeds = vec![peer_addr_of(s.addr)];
    let b = start_with(cfg).await;
    wait_same_tip(&[&a, &b], "seeded node syncs").await;
    // B is not kept connected to the seed.
    wait_until_async("B leaves the seed", || async {
        s.handle.peers().await.is_empty()
    })
    .await;
    // The seed parser yields the same address as the configured-peer path.
    assert_eq!(
        kd_node::seeds::parse(&a.addr.to_string()).expect("seed"),
        peer_addr_of(a.addr)
    );
    for n in [a, b, s] {
        n.net.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_nodes_converge_after_mining() {
    let a = start(vec![]).await;
    let b = start(vec![a.addr]).await;
    let c = start(vec![a.addr]).await;
    wait_peers(&a, 2).await;
    for _ in 0..5 {
        a.mine(1);
    }
    wait_same_tip(&[&a, &b, &c], "blocks mined on A to reach B and C").await;
    assert_eq!(b.height(), 5);
    // Blocks mined on B reach C through A.
    for _ in 0..3 {
        b.mine(2);
    }
    wait_same_tip(&[&a, &b, &c], "blocks mined on B to reach A and C").await;
    assert_eq!(c.height(), 8);
    // A block with transactions only A knows: B and C fetch them with `GetBlockTxs`.
    for k in 0..3u8 {
        let (tx, w) = a.tx([100 + 2 * k, 101 + 2 * k]);
        a.node
            .lock()
            .expect("lock")
            .submit_tx(tx, w, 0)
            .expect("admit");
    }
    let (_, body) = a.mine(1);
    assert_eq!(body.txs.len(), 3);
    wait_same_tip(&[&a, &b, &c], "a block with unknown transactions").await;
    assert!(c.node.lock().expect("lock").state().is_spent(&[104; 36]));
    for n in [a, b, c] {
        n.net.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_joining_node_syncs_blocks_and_witnesses() {
    let a = start(vec![]).await;
    let mut with_txs = Vec::new();
    for i in 0..6u8 {
        a.mine(1);
        // Two transactions per block, so blocks have witnesses (fetched in pages of one).
        for k in 0..2u8 {
            let (tx, w) = a.tx([10 + 4 * i + 2 * k, 11 + 4 * i + 2 * k]);
            a.node
                .lock()
                .expect("lock")
                .submit_tx(tx, w, 0)
                .expect("admit");
        }
        let (id, body) = a.mine(1);
        assert_eq!(body.txs.len(), 2);
        with_txs.push(id);
    }
    assert_eq!(a.height(), 12);
    let mut cfg = config(vec![a.addr]);
    cfg.witness_page_max = 1;
    let d = start_with(cfg).await;
    wait_same_tip(&[&a, &d], "the late node to sync").await;
    for id in &with_txs {
        let wa = a.node.lock().expect("lock").block_witnesses(id).expect("a");
        let wd = d.node.lock().expect("lock").block_witnesses(id).expect("d");
        assert_eq!(wa, wd);
        assert_eq!(wd.expect("witnesses stored").len(), 2);
    }
    assert_eq!(
        a.node.lock().expect("lock").state().note_root(&Mock),
        d.node.lock().expect("lock").state().note_root(&Mock)
    );
    // The synced node keeps following.
    a.mine(1);
    wait_same_tip(&[&a, &d], "a new block after sync").await;
    for n in [a, d] {
        n.net.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transaction_from_a_is_mined_by_b_and_seen_by_c() {
    let b = start(vec![]).await;
    let a = start(vec![b.addr]).await;
    let c = start(vec![a.addr]).await;
    wait_peers(&a, 2).await;
    a.mine(1);
    wait_same_tip(&[&a, &b, &c], "the first block").await;
    let (tx, w) = a.tx([50, 51]);
    let txid = a
        .handle
        .submit_own_tx(&a.node, tx, w)
        .await
        .expect("own tx");
    wait_until("B to receive the transaction", || {
        b.node.lock().expect("lock").mempool().get(&txid).is_some()
    })
    .await;
    let (_, body) = b.mine(2);
    assert_eq!(body.txs.len(), 1, "B mined the transaction");
    wait_same_tip(&[&a, &b, &c], "B's block to reach A and C").await;
    let loc = c
        .node
        .lock()
        .expect("lock")
        .store()
        .read()
        .expect("read")
        .tx_location(&txid)
        .expect("index");
    assert!(loc.is_some(), "C has the transaction in its chain");
    assert!(c.node.lock().expect("lock").state().is_spent(&[50; 36]));
    wait_until("A's mempool to drop the mined transaction", || {
        a.node.lock().expect("lock").mempool().is_empty()
    })
    .await;
    for n in [a, b, c] {
        n.net.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn competing_branch_reorgs_all_nodes() {
    // A and C form one partition, B mines alone on a longer branch.
    let a = start(vec![]).await;
    let c = start(vec![a.addr]).await;
    let b = start(vec![]).await;
    wait_peers(&a, 1).await;
    a.mine(1);
    a.mine(1);
    wait_same_tip(&[&a, &c], "A's branch to reach C").await;
    let a_tip = a.tip();
    for _ in 0..4 {
        b.mine(2);
    }
    assert_ne!(a.tip(), b.tip());
    // Join the partitions.
    a.handle.add_peer(b.addr);
    wait_same_tip(&[&a, &b, &c], "everyone to reorg to B's branch").await;
    assert_eq!(a.height(), 4);
    assert!(
        !a.node
            .lock()
            .expect("lock")
            .is_main(&a_tip)
            .expect("local header read")
    );
    assert!(
        !c.node
            .lock()
            .expect("lock")
            .is_main(&a_tip)
            .expect("local header read")
    );
    // A competing block mined on A now extends the common chain.
    a.mine(1);
    wait_same_tip(&[&a, &b, &c], "a block after the reorg").await;
    for n in [a, b, c] {
        n.net.shutdown().await;
    }
}

async fn raw_peer(addr: SocketAddr) -> Option<Framed<kd_p2p::PeerStream>> {
    let t = Transport::new().expect("transport");
    let stream = t.connect(addr).await.ok()?;
    let mut f = Framed::new(stream, FramingConfig::default());
    let hello = Hello {
        network_id: NETWORK_ID,
        protocol_version: 1,
        best_height: 0,
        services: Services::FULL,
        anon_address: None,
    };
    let opts = HandshakeOptions {
        timeout: Duration::from_secs(3),
        ..HandshakeOptions::default()
    };
    kd_p2p::handshake(&mut f, &hello, ConnKind::Clearnet, &opts)
        .await
        .ok()?;
    Some(f)
}

/// Reads messages until `want` matches one (skipping others) or the connection fails.
async fn read_until(
    f: &mut Framed<kd_p2p::PeerStream>,
    mut want: impl FnMut(&Message) -> bool,
) -> Option<Message> {
    loop {
        let frame = tokio::time::timeout(WAIT, f.read_frame_with(&MessageSizePolicy))
            .await
            .ok()?
            .ok()?;
        let m = Message::decode(&frame).ok()?;
        if want(&m) {
            return Some(m);
        }
    }
}

/// True once the connection is closed by the other side.
async fn closed(f: &mut Framed<kd_p2p::PeerStream>) -> bool {
    tokio::time::timeout(WAIT, async {
        loop {
            if f.read_frame().await.is_err() {
                return true;
            }
        }
    })
    .await
    .unwrap_or(false)
}

/// The manager applies a ban when it processes the peer's misbehaviour event, which races
/// with the `is_banned` command (separate channels): poll until it shows up.
async fn banned(n: &TestNode, ip: IpAddr) -> bool {
    tokio::time::timeout(WAIT, async {
        while !n.handle.is_banned(ip).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn misbehaving_peers_are_banned_while_honest_peers_continue() {
    let a = start(vec![]).await;
    let b = start(vec![a.addr]).await;
    let c = start(vec![a.addr]).await;
    wait_peers(&a, 2).await;
    a.mine(1);
    wait_same_tip(&[&a, &b, &c], "the first block").await;
    let localhost = IpAddr::from([127, 0, 0, 1]);

    // A well-behaved request first: pings are answered.
    let mut bad = raw_peer(a.addr).await.expect("connect to A");
    bad.write_frame(&Message::Ping(77).encode())
        .await
        .expect("send");
    assert_eq!(
        read_until(&mut bad, |m| matches!(m, Message::Pong(_))).await,
        Some(Message::Pong(77))
    );

    // 1. An invalid block (coinbase pays too much, valid PoW) announced to A.
    let cb = {
        let n = a.node.lock().expect("lock");
        let t = n.state().tip().timestamp + 120;
        let (mut h, mut body, w) = n.block_template([9; 52], t, vec![9]).expect("template");
        body.coinbase.outputs[0].value += 1;
        h.tx_root = ids::tx_root(&body);
        h.witness_root = ids::witness_root(&body, &w);
        let h = solve_with(n.next_seed_id(), n.next_target(), h);
        CompactBlock {
            header: h,
            coinbase: body.coinbase,
            epoch_proofs: vec![],
            nonce: 1,
            short_ids: vec![],
        }
    };
    bad.write_frame(&Message::CompactBlock(Box::new(cb)).encode())
        .await
        .expect("send");
    assert!(
        closed(&mut bad).await,
        "A disconnects the invalid-block peer"
    );
    assert!(banned(&a, localhost).await);
    // A discourages the address (D181; H5 of the 2026-11-15 audit): an inbound address may be
    // a Tor exit or a NAT, so it may still connect while inbound slots are free; it is refused
    // only while they are full (`tests/net_hardening.rs`,
    // `a_misbehaving_inbound_address_is_discouraged_not_banned`).
    assert!(
        raw_peer(a.addr).await.is_some(),
        "a discouraged address may connect while slots are free"
    );

    // 2. A garbage frame (a truncated `Ping` body) sent to B.
    let mut bad = raw_peer(b.addr).await.expect("connect to B");
    bad.write_frame(&[0x01, 0xaa]).await.expect("send");
    assert!(closed(&mut bad).await, "B disconnects the garbage peer");
    assert!(banned(&b, localhost).await);

    // 3. An oversized frame (a 1 MiB `Ping`) sent to C.
    let mut bad = raw_peer(c.addr).await.expect("connect to C");
    // C closes the connection after the length prefix, possibly while we still write.
    let _ = bad.write_frame(&vec![0x01; 1 << 20]).await;
    assert!(
        closed(&mut bad).await,
        "C disconnects the oversized-frame peer"
    );
    assert!(banned(&c, localhost).await);

    // Honest peers keep working.
    assert_eq!(a.ready_peers().await, 2);
    c.mine(3);
    wait_same_tip(&[&a, &b, &c], "C's block after the bans").await;
    b.mine(2);
    wait_same_tip(&[&a, &b, &c], "B's block after the bans").await;
    assert_eq!(a.height(), 3);
    for n in [a, b, c] {
        n.net.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn epoch_proof_relays_and_is_mined_elsewhere() {
    let a = start(vec![]).await;
    let b = start(vec![a.addr]).await;
    wait_peers(&a, 1).await;
    a.mine(1);
    let (tx, w) = a.tx([60, 61]);
    a.node
        .lock()
        .expect("lock")
        .submit_tx(tx, w, 0)
        .expect("admit");
    a.mine(1);
    let p = a.node.lock().expect("lock").state().params().clone();
    while a.height() < p.epoch_len - 1 + p.epoch_min_depth {
        a.mine(1);
    }
    wait_same_tip(&[&a, &b], "the epoch to be deep enough on B").await;
    let ep = {
        let n = a.node.lock().expect("lock");
        mock_epoch_proof(&*n, 0, 4)
    };
    a.node
        .lock()
        .expect("lock")
        .submit_epoch_proof(ep)
        .expect("pending on A");
    a.handle.epoch_proof(0);
    wait_until("B to receive the epoch proof", || {
        b.node
            .lock()
            .expect("lock")
            .pending_epoch_proof(0)
            .is_some()
    })
    .await;
    let (_, body) = b.mine(2);
    assert_eq!(body.epoch_proofs.len(), 1);
    wait_same_tip(&[&a, &b], "B's block").await;
    assert!(a.node.lock().expect("lock").state().is_proven(0));
    a.net.shutdown().await;
    b.net.shutdown().await;
}

/// N14 (v1 e2e run G): an epoch proof that a reorganisation returns to the pending pool is
/// announced to the peers already connected. A claims epoch 0 with a proof it never announced
/// (B holds the proof only in A's block); C mines a longer branch without the claim and is
/// connected to A afterwards, when A's pending pool is empty. Once A has reorganised to C's
/// branch it holds the proof again and must announce it: C, the only node of the winning
/// branch without it, otherwise never learns of it and never claims epoch 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn epoch_proof_returned_by_a_reorg_is_announced_to_connected_peers() {
    let a = start(vec![]).await;
    let b = start(vec![a.addr]).await;
    let c = start(vec![]).await;
    wait_peers(&a, 1).await;
    a.mine(1);
    let (tx, w) = a.tx([62, 63]);
    a.node
        .lock()
        .expect("lock")
        .submit_tx(tx, w, 0)
        .expect("admit");
    a.mine(1);
    let p = a.node.lock().expect("lock").state().params().clone();
    while a.height() < p.epoch_len - 1 + p.epoch_min_depth {
        a.mine(1);
    }
    wait_same_tip(&[&a, &b], "the common chain to reach B").await;
    // C's branch: the common chain and three blocks without a claim of epoch 0.
    copy_chain(&a, &c);
    let fork = a.height();
    for _ in 0..3 {
        let (_, body) = c.mine(3);
        assert!(body.epoch_proofs.is_empty());
    }
    // A claims epoch 0 with a proof it keeps to itself.
    let ep = {
        let n = a.node.lock().expect("lock");
        mock_epoch_proof(&*n, 0, 4)
    };
    a.node
        .lock()
        .expect("lock")
        .submit_epoch_proof(ep)
        .expect("pending on A");
    let (_, body) = a.mine(1);
    assert_eq!(body.epoch_proofs.len(), 1);
    wait_same_tip(&[&a, &b], "A's claim to reach B").await;
    assert!(
        a.node
            .lock()
            .expect("lock")
            .pending_epoch_proof(0)
            .is_none()
    );
    // C joins: A's pending pool is empty at the handshake, and A reorganises to C's branch.
    a.handle.add_peer(c.addr);
    wait_same_tip(&[&a, &b, &c], "everyone to reorg to C's branch").await;
    assert_eq!(a.height(), fork + 3);
    assert!(!a.node.lock().expect("lock").state().is_proven(0));
    wait_until("C to receive the returned epoch proof", || {
        c.node
            .lock()
            .expect("lock")
            .pending_epoch_proof(0)
            .is_some()
    })
    .await;
    let (_, body) = c.mine(3);
    assert_eq!(body.epoch_proofs.len(), 1);
    wait_same_tip(&[&a, &b, &c], "C's claim").await;
    for n in [&a, &b, &c] {
        assert!(n.node.lock().expect("lock").state().is_proven(0));
    }
    for n in [a, b, c] {
        n.net.shutdown().await;
    }
}

/// Minimal SOCKS5 proxy (no authentication, CONNECT only) counting tunnels.
async fn socks5_proxy(listener: TcpListener, tunnels: Arc<AtomicUsize>) {
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let tunnels = Arc::clone(&tunnels);
        tokio::spawn(async move {
            let mut head = [0u8; 2];
            s.read_exact(&mut head).await.ok()?;
            let mut methods = vec![0u8; usize::from(head[1])];
            s.read_exact(&mut methods).await.ok()?;
            s.write_all(&[5, 0]).await.ok()?;
            let mut req = [0u8; 4];
            s.read_exact(&mut req).await.ok()?;
            let target = match req[3] {
                1 => {
                    let mut ip = [0u8; 4];
                    s.read_exact(&mut ip).await.ok()?;
                    IpAddr::from(ip).to_string()
                }
                3 => {
                    let mut len = [0u8; 1];
                    s.read_exact(&mut len).await.ok()?;
                    let mut host = vec![0u8; usize::from(len[0])];
                    s.read_exact(&mut host).await.ok()?;
                    String::from_utf8(host).ok()?
                }
                _ => return None,
            };
            let mut port = [0u8; 2];
            s.read_exact(&mut port).await.ok()?;
            let port = u16::from_be_bytes(port);
            let mut up = TcpStream::connect((target.as_str(), port)).await.ok()?;
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
            tunnels.fetch_add(1, Ordering::SeqCst);
            tokio::io::copy_bidirectional(&mut s, &mut up).await.ok()?;
            Some(())
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_transactions_only_over_tor_with_tx_proxy_only() {
    let b = start(vec![]).await;
    // Reserve a port for the proxy, which is started only later: bound but not listening, so
    // that connections to it are refused until then and nothing else takes the port (T10).
    // B's onion address: the stand-in Tor proxy below sends every tunnel to B (D380: own
    // transactions go to Tor-zone relays only, a configured clearnet peer is not dialled
    // through Tor any more).
    let (proxy_socket, proxy_addr) = reserved_port();
    let mut cfg = config(vec![b.addr]);
    cfg.onion_peers = vec![onion_addr('b')];
    cfg.tor_proxy = Some(proxy_addr);
    cfg.tx_proxy_only = true;
    cfg.max_tor_outbound = 1;
    let a = start_with(cfg).await;
    wait_peers(&a, 1).await;
    a.mine(1);
    wait_same_tip(&[&a, &b], "the first block").await;
    let (tx, w) = a.tx([70, 71]);
    let txid = a
        .handle
        .submit_own_tx(&a.node, tx, w)
        .await
        .expect("own tx");
    // Only a clearnet connection exists: the own transaction is held, not sent.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        b.node.lock().expect("lock").mempool().get(&txid).is_none(),
        "own transaction leaked over clearnet"
    );
    let listener = proxy_socket.listen(64).expect("proxy listen");
    let proxy = tokio::spawn(socks5_redirect(listener, b.addr));
    wait_until("the transaction to reach B over Tor", || {
        b.node.lock().expect("lock").mempool().get(&txid).is_some()
    })
    .await;
    let tor_peers = a
        .handle
        .peers()
        .await
        .into_iter()
        .filter(|p| p.ready && p.kind == ConnKind::Tor)
        .count();
    assert_eq!(tor_peers, 1);
    proxy.abort();
    a.net.shutdown().await;
    b.net.shutdown().await;
}

/// D174: a `tor_only` node dials nothing directly: while its Tor proxy is down it has no
/// peer at all (no fallback to a direct connection to its clearnet peer), then every
/// connection goes through the proxy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tor_only_node_makes_no_direct_connection() {
    let b = start(vec![]).await;
    // Reserve a port for the proxy, which is started only later: bound but not listening, so
    // that connections to it are refused until then and nothing else takes the port (T10).
    let (proxy_socket, proxy_addr) = reserved_port();
    let mut cfg = config(vec![b.addr]);
    cfg.tor_proxy = Some(proxy_addr);
    cfg.tx_proxy_only = true;
    cfg.tor_only = true;
    cfg.max_tor_outbound = 1;
    let a = start_with(cfg).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        a.ready_peers().await,
        0,
        "no direct connection to the clearnet peer"
    );
    assert_eq!(b.ready_peers().await, 0);
    let tunnels = Arc::new(AtomicUsize::new(0));
    let listener = proxy_socket.listen(64).expect("proxy listen");
    let proxy = tokio::spawn(socks5_proxy(listener, Arc::clone(&tunnels)));
    wait_peers(&a, 1).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let peers = a.handle.peers().await;
    assert!(!peers.is_empty());
    assert!(
        peers.iter().all(|p| p.kind == ConnKind::Tor),
        "every connection through the Tor proxy: {peers:?}"
    );
    assert!(tunnels.load(Ordering::SeqCst) >= 1);
    // A tor_only node refuses a clearnet listener and needs a proxy.
    let mut bad = config(vec![]);
    bad.tor_proxy = Some(proxy_addr);
    bad.tx_proxy_only = true;
    bad.tor_only = true;
    bad.listen = Some(SocketAddr::from(([0, 0, 0, 0], 0)));
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    assert!(NetService::start(bad, Arc::clone(&node)).await.is_err());
    let mut bad = config(vec![]);
    bad.tx_proxy_only = true;
    bad.tor_only = true;
    assert!(NetService::start(bad, node).await.is_err());
    proxy.abort();
    a.net.shutdown().await;
    b.net.shutdown().await;
}

// ----- adversarial tests (security review) ---------------------------------------------------

fn hello_at(height: u64) -> Hello {
    Hello {
        network_id: NETWORK_ID,
        protocol_version: 1,
        best_height: height,
        services: Services::FULL,
        anon_address: None,
    }
}

fn opts() -> HandshakeOptions {
    HandshakeOptions {
        timeout: Duration::from_secs(3),
        ..HandshakeOptions::default()
    }
}

/// A raw peer announcing `height` in its `Hello`.
async fn raw_peer_at(addr: SocketAddr, height: u64) -> Option<Framed<kd_p2p::PeerStream>> {
    let t = Transport::new().expect("transport");
    let stream = t.connect(addr).await.ok()?;
    let mut f = Framed::new(stream, FramingConfig::default());
    kd_p2p::handshake(&mut f, &hello_at(height), ConnKind::Clearnet, &opts())
        .await
        .ok()?;
    Some(f)
}

/// A listener for raw peers that the node under test dials.
async fn raw_listener() -> (kd_p2p::Listener, SocketAddr) {
    let t = Transport::new().expect("transport");
    let l = t
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind");
    let a = l.local_addr();
    (l, a)
}

async fn raw_accept(l: &mut kd_p2p::Listener) -> Option<Framed<kd_p2p::PeerStream>> {
    let stream = tokio::time::timeout(WAIT, l.accept()).await.ok()?.ok()?;
    let mut f = Framed::new(stream, FramingConfig::default());
    kd_p2p::handshake(&mut f, &hello_at(0), ConnKind::Clearnet, &opts())
        .await
        .ok()?;
    Some(f)
}

async fn send(f: &mut Framed<kd_p2p::PeerStream>, m: Message) {
    f.write_frame(&m.encode()).await.expect("send");
}

/// Every message received within `dur`.
async fn collect(f: &mut Framed<kd_p2p::PeerStream>, dur: Duration) -> Vec<Message> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + dur;
    while let Ok(Ok(frame)) =
        tokio::time::timeout_at(deadline, f.read_frame_with(&MessageSizePolicy)).await
    {
        match Message::decode(&frame) {
            Ok(m) => out.push(m),
            Err(_) => break,
        }
    }
    out
}

/// The highest ban score among `n`'s peers (the raw peer under test).
async fn max_score(n: &TestNode) -> u32 {
    n.handle
        .peers()
        .await
        .iter()
        .map(|p| p.ban_score)
        .max()
        .unwrap_or(0)
}

/// A header on top of `n`'s tip that does *not* meet its target.
fn without_pow(n: &Node, mut h: kd_core::types::Header) -> kd_core::types::Header {
    let seed = n.next_seed_id();
    let target = n.next_target();
    while kd_consensus::asert::meets_target(
        &MockPow
            .pow_hash(&kd_pow::rx_key(&seed), &h.encode())
            .expect("mock"),
        target,
    ) {
        h.nonce += 1;
    }
    h
}

/// A compact block on `a`'s tip (miner extra nonce `extra`) with the given short ids.
fn compact_on_tip(a: &TestNode, extra: u8, short_ids: Vec<[u8; 6]>, pow: bool) -> CompactBlock {
    let n = a.node.lock().expect("lock");
    let t = n.state().tip().timestamp + 120;
    let (h, body, _) = n.block_template([9; 52], t, vec![extra]).expect("template");
    let h = if pow {
        solve_with(n.next_seed_id(), n.next_target(), h)
    } else {
        without_pow(&n, h)
    };
    CompactBlock {
        header: h,
        coinbase: body.coinbase,
        epoch_proofs: vec![],
        nonce: 1,
        short_ids,
    }
}

fn sids(n: u32) -> Vec<[u8; 6]> {
    (0..n)
        .map(|i| {
            let b = i.to_le_bytes();
            [b[0], b[1], b[2], b[3], 0xee, 0xee]
        })
        .collect()
}

/// Item 1: a compact block is checked (PoW, short-id count, distinct short ids) before
/// anything is allocated or matched for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compact_blocks_are_checked_before_reconstruction() {
    let mut cfg = config(vec![]);
    // No request timeouts (and their penalties) during the test.
    cfg.request_timeout = Duration::from_secs(60);
    let a = start_with(cfg).await;
    a.mine(1);
    let mut p = raw_peer_at(a.addr, 0).await.expect("connect");
    // Positive control: a valid header with unknown transactions is reconstructed.
    let cb = compact_on_tip(&a, 1, sids(3), true);
    send(&mut p, Message::CompactBlock(Box::new(cb))).await;
    let r = read_until(&mut p, |m| matches!(m, Message::GetBlockTxs { .. })).await;
    assert!(
        matches!(r, Some(Message::GetBlockTxs { ref indexes, .. }) if *indexes == vec![0, 1, 2])
    );
    // More short ids than fit into a block: the full block is fetched instead.
    let cb = compact_on_tip(&a, 2, sids(100_000), true);
    let id = ids::block_id(&cb.header);
    send(&mut p, Message::CompactBlock(Box::new(cb))).await;
    let got = collect(&mut p, Duration::from_secs(2)).await;
    assert!(
        !got.iter()
            .any(|m| matches!(m, Message::GetBlockTxs { block_id, .. } if *block_id == id)),
        "a compact block above the block-size bound was reconstructed"
    );
    assert!(
        got.iter()
            .any(|m| matches!(m, Message::GetBlockData(v) if v.contains(&id))),
        "falls back to the full block"
    );
    // Duplicate short ids: penalised, not reconstructed.
    let cb = compact_on_tip(&a, 3, vec![[5; 6]; 10], true);
    let id = ids::block_id(&cb.header);
    send(&mut p, Message::CompactBlock(Box::new(cb))).await;
    let got = collect(&mut p, Duration::from_secs(2)).await;
    assert!(
        !got.iter()
            .any(|m| matches!(m, Message::GetBlockTxs { block_id, .. } if *block_id == id)),
        "a compact block with duplicate short ids was reconstructed"
    );
    assert!(max_score(&a).await >= 50);
    // No proof of work: banned at once, even with a million short ids.
    let cb = compact_on_tip(&a, 4, sids(1_000_000), false);
    send(&mut p, Message::CompactBlock(Box::new(cb))).await;
    assert!(closed(&mut p).await, "the peer is disconnected");
    assert!(a.handle.is_banned(IpAddr::from([127, 0, 0, 1])).await);
    a.net.shutdown().await;
}

/// Item 2: headers without valid proof of work get the peer banned; nothing is queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headers_without_proof_of_work_get_the_peer_banned() {
    let a = start(vec![]).await;
    a.mine(1);
    // A heavier alternative chain, the last header without valid PoW.
    let mut x = node_with(Store::in_memory().expect("store"));
    let mut hs = Vec::new();
    for _ in 0..3 {
        let t = x.state().tip().timestamp + 120;
        let (h, b, w) = x.block_template([3; 52], t, vec![3]).expect("template");
        let h = solve_with(x.next_seed_id(), x.next_target(), h);
        x.submit_block(h.clone(), b, w).expect("x block");
        hs.push(h);
    }
    let last = hs.len() - 1;
    let mut bad = hs[last].clone();
    {
        // Rewind the target of the last header: it must fail PoW against its parent.
        let mut y = node_with(Store::in_memory().expect("store"));
        for h in &hs[..last] {
            let id = ids::block_id(h);
            let (hh, bb) = x.block_data(&id).expect("data").expect("stored");
            let ww = x.block_witnesses(&id).expect("w").expect("stored");
            y.submit_block(hh, bb, ww).expect("copy");
        }
        bad = without_pow(&y, bad);
    }
    hs[last] = bad;
    let mut p = raw_peer_at(a.addr, 3).await.expect("connect");
    read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("A asks for headers");
    send(&mut p, Message::Headers(hs)).await;
    assert!(closed(&mut p).await, "the peer is disconnected");
    assert!(a.handle.is_banned(IpAddr::from([127, 0, 0, 1])).await);
    assert_eq!(a.height(), 1);
    a.net.shutdown().await;
}

/// D179 (coordinator decision of 2026-11-15): headers that contradict a checkpoint (another
/// block at its height, or a fork below a checkpoint the node passed) get their sender banned
/// in the normal sync, as Monero drops a peer whose block fails a checkpoint. Before, the first
/// cost 20 points (as headers that do not connect) and the second nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headers_contradicting_a_checkpoint_get_the_peer_banned() {
    // Another chain from genesis on, with valid proof of work.
    let mut x = node_with(Store::in_memory().expect("store"));
    let mut hs = Vec::new();
    for _ in 0..4 {
        let t = x.state().tip().timestamp + 120;
        let (h, b, w) = x.block_template([3; 52], t, vec![3]).expect("template");
        let h = solve_with(x.next_seed_id(), x.next_target(), h);
        x.submit_block(h.clone(), b, w).expect("x block");
        hs.push(h);
    }
    for below in [false, true] {
        let a = start(vec![]).await;
        let (c1, _) = a.mine(1);
        let (c2, _) = a.mine(1);
        // At the checkpoint height: the other chain's block 1 is not the checkpoint at 1.
        // Below: the other chain's block 1 forks off at genesis, below the checkpoint at 2
        // (its own height has no checkpoint).
        let (cp, sent) = if below {
            ((2, c2), hs[..1].to_vec())
        } else {
            ((1, c1), hs.clone())
        };
        a.node
            .lock()
            .expect("lock")
            .set_checkpoints(kd_node::checkpoints::Checkpoints::new(
                [cp],
                ruint::aliases::U256::ZERO,
            ))
            .expect("checkpoints");
        let mut p = raw_peer_at(a.addr, 4).await.expect("connect");
        read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. }))
            .await
            .expect("A asks for headers");
        send(&mut p, Message::Headers(sent)).await;
        assert!(
            closed(&mut p).await,
            "the peer is disconnected (below: {below})"
        );
        assert!(banned(&a, IpAddr::from([127, 0, 0, 1])).await);
        assert_eq!(a.height(), 2);
        a.net.shutdown().await;
    }
}

/// Item 2: a branch with less work than ours is not downloaded; once it has more, it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn low_work_branches_are_not_downloaded() {
    let a = start(vec![]).await;
    for _ in 0..3 {
        a.mine(1);
    }
    let mut x = node_with(Store::in_memory().expect("store"));
    let mut hs = Vec::new();
    for _ in 0..5 {
        let t = x.state().tip().timestamp + 120;
        let (h, b, w) = x.block_template([4; 52], t, vec![4]).expect("template");
        let h = solve_with(x.next_seed_id(), x.next_target(), h);
        x.submit_block(h.clone(), b, w).expect("x block");
        hs.push(h);
    }
    let mut p = raw_peer_at(a.addr, 2).await.expect("connect");
    read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("A asks for headers");
    // Two valid headers: less work than A's three blocks.
    send(&mut p, Message::Headers(hs[..2].to_vec())).await;
    let got = collect(&mut p, Duration::from_secs(2)).await;
    assert!(
        !got.iter().any(|m| matches!(m, Message::GetBlockData(_))),
        "bodies of a low-work branch were requested"
    );
    assert_eq!(
        max_score(&a).await,
        0,
        "an honest low-work branch is not penalised"
    );
    // The branch grows past A's work (announced as a compact block): it is downloaded.
    let tip = ids::block_id(&hs[4]);
    let (h, b) = x.block_data(&tip).expect("data").expect("stored");
    let cb = CompactBlock {
        header: h,
        coinbase: b.coinbase,
        epoch_proofs: vec![],
        nonce: 1,
        short_ids: vec![],
    };
    send(&mut p, Message::CompactBlock(Box::new(cb))).await;
    read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("orphan: A asks for headers");
    send(&mut p, Message::Headers(hs.clone())).await;
    let r = read_until(&mut p, |m| matches!(m, Message::GetBlockData(_))).await;
    let Some(Message::GetBlockData(v)) = r else {
        panic!("the heavier branch is not downloaded");
    };
    assert_eq!(v.first(), Some(&ids::block_id(&hs[0])));
    a.net.shutdown().await;
}

/// Item 2: witnesses above `WITNESS_MAX` are refused (and cost the peer), the block is then
/// fetched again and accepted with valid witnesses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversized_witnesses_are_refused() {
    let a = start(vec![]).await;
    a.mine(1);
    let mut x = node_with(Store::in_memory().expect("store"));
    let mut blocks = Vec::new();
    for k in 0..2u8 {
        if k == 1 {
            let h = x.state().tip().height;
            let (tx, w) = make_tx(h + 1, u8::try_from(h % 256).expect("u8"), [70, 71], |t| {
                x.state().tx_statement(h + 1, t).expect("statement").0
            });
            x.submit_tx(tx, w, 0).expect("x tx");
        }
        let t = x.state().tip().timestamp + 120;
        let (h, b, w) = x.block_template([5; 52], t, vec![5]).expect("template");
        let h = solve_with(x.next_seed_id(), x.next_target(), h);
        x.submit_block(h.clone(), b.clone(), w.clone())
            .expect("x block");
        blocks.push((h, b, w));
    }
    assert_eq!(blocks[1].1.txs.len(), 1);
    let mut p = raw_peer_at(a.addr, 2).await.expect("connect");
    read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("A asks for headers");
    send(
        &mut p,
        Message::Headers(blocks.iter().map(|b| b.0.clone()).collect()),
    )
    .await;
    let serve_data = |m: &Message| matches!(m, Message::GetBlockData(_));
    let Some(Message::GetBlockData(want)) = read_until(&mut p, serve_data).await else {
        panic!("no block request");
    };
    for id in want {
        let (h, b, _) = blocks
            .iter()
            .find(|(h, _, _)| ids::block_id(h) == id)
            .expect("requested block")
            .clone();
        send(
            &mut p,
            Message::BlockData(Box::new(kd_p2p::message::BlockData { header: h, body: b })),
        )
        .await;
    }
    let id2 = ids::block_id(&blocks[1].0);
    read_until(
        &mut p,
        |m| matches!(m, Message::GetWitness { block_id, start: 0 } if *block_id == id2),
    )
    .await
    .expect("witness request");
    // Larger than `WITNESS_MAX` of either shape (05 §5.1).
    let over = usize::try_from(params().witness_max.into_iter().max().expect("shapes"))
        .expect("usize")
        + 1;
    let huge = kd_core::types::Witness {
        proofs: vec![Proof {
            system_id: 1,
            bytes: vec![0; over],
        }],
    };
    send(
        &mut p,
        Message::Witness {
            block_id: id2,
            start: 0,
            witnesses: vec![huge],
        },
    )
    .await;
    wait_until_async("the oversized witness to be penalised", || async {
        max_score(&a).await >= 50
    })
    .await;
    // The block is requested again; honest witnesses complete it.
    loop {
        let m = read_until(&mut p, |m| {
            matches!(m, Message::GetBlockData(_) | Message::GetWitness { .. })
        })
        .await
        .expect("request again");
        match m {
            Message::GetBlockData(v) => {
                for id in v {
                    if let Some((h, b, _)) = blocks
                        .iter()
                        .find(|(h, _, _)| ids::block_id(h) == id)
                        .cloned()
                    {
                        send(
                            &mut p,
                            Message::BlockData(Box::new(kd_p2p::message::BlockData {
                                header: h,
                                body: b,
                            })),
                        )
                        .await;
                    }
                }
            }
            Message::GetWitness { block_id, start } if block_id == id2 => {
                send(
                    &mut p,
                    Message::Witness {
                        block_id,
                        start,
                        witnesses: blocks[1].2.clone(),
                    },
                )
                .await;
                break;
            }
            _ => {}
        }
    }
    wait_until("A to accept the heavier branch", || a.tip() == id2).await;
    a.net.shutdown().await;
}

async fn wait_until_async<F, Fut>(what: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + WAIT;
    while !cond().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Items 2 and 7: with a tiny download queue, header sync pauses and resumes instead of
/// requesting headers that do not connect; nobody is penalised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn header_sync_pauses_while_the_download_queue_is_full() {
    let a = start(vec![]).await;
    for _ in 0..30 {
        a.mine(1);
    }
    let mut cfg = config(vec![a.addr]);
    cfg.max_pending_headers = 4;
    let d = start_with(cfg).await;
    wait_same_tip(&[&a, &d], "the node with a small queue to sync").await;
    assert_eq!(d.height(), 30);
    assert_eq!(max_score(&d).await, 0, "D penalised A");
    assert_eq!(max_score(&a).await, 0, "A penalised D");
    a.net.shutdown().await;
    d.net.shutdown().await;
}

/// Item 4: transactions nobody asked for, and stem transactions from an outbound peer, are
/// dropped (no verification); requested ones are accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsolicited_and_misdirected_transactions_are_dropped() {
    let (mut rl, r_addr) = raw_listener().await;
    let a = start(vec![r_addr]).await;
    let mut r = raw_accept(&mut rl).await.expect("A dials R");
    a.mine(1);
    let (tx, w) = a.tx([80, 81]);
    let txid = ids::txid(&tx);
    let t = || {
        Box::new(kd_p2p::message::TxWithWitness {
            tx: tx.clone(),
            witness: w.clone(),
        })
    };
    // A stem transaction from a peer A connected to (stem goes to outbound relays only).
    send(&mut r, Message::StemTx(t())).await;
    // An unsolicited `Tx` from an inbound peer.
    let mut s = raw_peer_at(a.addr, 0).await.expect("connect");
    send(&mut s, Message::Tx(t())).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    {
        let n = a.node.lock().expect("lock");
        assert!(n.mempool().get(&txid).is_none(), "unsolicited tx accepted");
        assert!(
            n.stem_pool().get(&txid).is_none(),
            "misdirected stem accepted"
        );
    }
    let scores: Vec<u32> = a.handle.peers().await.iter().map(|p| p.ban_score).collect();
    assert!(
        scores.iter().filter(|s| **s >= 5).count() >= 2,
        "{scores:?}"
    );
    // Announced and requested: accepted.
    let inv = kd_p2p::message::TxInv {
        txid,
        wtxid: ids::wtxid(&tx, &w),
    };
    send(&mut s, Message::InvTx(vec![inv])).await;
    read_until(
        &mut s,
        |m| matches!(m, Message::GetTx(v) if v.contains(&inv.wtxid)),
    )
    .await
    .expect("A requests the transaction");
    send(&mut s, Message::Tx(t())).await;
    wait_until("the requested transaction to be accepted", || {
        a.node.lock().expect("lock").mempool().get(&txid).is_some()
    })
    .await;
    a.net.shutdown().await;
}

/// QA (docs/qa-network.md, N4): a transaction announced by several peers is requested from
/// the first; if that one never answers, it must be requested from another announcer.
/// Otherwise one silent peer that announces every transaction first keeps them out of the
/// node's mempool (the honest announcers never announce them again).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transaction_is_requested_again_from_another_announcer() {
    let a = start(vec![]).await;
    a.mine(1);
    let (tx, w) = a.tx([72, 73]);
    let txid = ids::txid(&tx);
    let inv = kd_p2p::message::TxInv {
        txid,
        wtxid: ids::wtxid(&tx, &w),
    };
    let mut silent = raw_peer_at(a.addr, 1).await.expect("connect");
    let mut honest = raw_peer_at(a.addr, 1).await.expect("connect");
    send(&mut silent, Message::InvTx(vec![inv])).await;
    read_until(
        &mut silent,
        |m| matches!(m, Message::GetTx(v) if v.contains(&inv.wtxid)),
    )
    .await
    .expect("A requests it from the first announcer");
    send(&mut honest, Message::InvTx(vec![inv])).await;
    // The first announcer does not answer (request timeout 3 s).
    let got = collect(&mut honest, Duration::from_secs(10)).await;
    assert!(
        got.iter()
            .any(|m| matches!(m, Message::GetTx(v) if v.contains(&inv.wtxid))),
        "the transaction is never requested from the second announcer"
    );
    send(
        &mut honest,
        Message::Tx(Box::new(kd_p2p::message::TxWithWitness {
            tx: tx.clone(),
            witness: w.clone(),
        })),
    )
    .await;
    wait_until("the transaction from the second announcer", || {
        a.node.lock().expect("lock").mempool().get(&txid).is_some()
    })
    .await;
    drop(silent);
    a.net.shutdown().await;
}

/// Starts the network service of `node` with the network id of its own genesis, as the daemon
/// derives it (06 §6.7, D134).
async fn start_on_own_genesis(node: Node, peers: Vec<SocketAddr>) -> TestNode {
    let genesis = node.main_id_at(0).expect("read").expect("genesis");
    let mut cfg = config(peers);
    cfg.network_id = kd_p2p::network_id("devnet", &genesis);
    let node = Arc::new(Mutex::new(node));
    let net = NetService::start(cfg, Arc::clone(&node))
        .await
        .expect("start");
    let handle = net.handle();
    let addr = handle.local_addr().expect("listening");
    TestNode {
        node,
        net,
        handle,
        addr,
    }
}

/// QA (docs/qa-network.md, N10, fixed by D134): the network id covers the genesis, so a node of
/// another genesis (another `--genesis-time`) is refused at the handshake, without a ban:
/// before, it passed the handshake, its headers never connected, and after a few resyncs
/// (20 points each) its whole address was banned, also for an honest node of the right
/// network on the same host.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_of_another_genesis_is_refused_without_banning_its_address() {
    let a = start_on_own_genesis(node_with(Store::in_memory().expect("store")), vec![]).await;
    let other = kd_consensus::params::Params {
        genesis_time: params().genesis_time + 1,
        ..params()
    };
    let mut n = kd_node::node::NodeCore::open(
        other,
        Mock,
        MockVerifier,
        MockPow,
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("open");
    n.set_clock(|| 4_000_000_000);
    let b = start_on_own_genesis(n, vec![a.addr]).await;
    assert_ne!(
        b.node.lock().expect("lock").main_id_at(0).expect("read"),
        a.node.lock().expect("lock").main_id_at(0).expect("read"),
        "control: another genesis"
    );
    b.mine(1);
    tokio::time::sleep(Duration::from_secs(35)).await;
    assert_eq!(a.ready_peers().await, 0, "refused at the handshake");
    assert_eq!(b.ready_peers().await, 0, "refused at the handshake");
    assert_eq!(a.height(), 0);
    assert!(
        !a.handle.is_banned(IpAddr::from([127, 0, 0, 1])).await,
        "the address of a node of another genesis is banned"
    );
    // A node of A's genesis on the same host connects.
    let c = start_on_own_genesis(node_with(Store::in_memory().expect("store")), vec![a.addr]).await;
    c.mine(1);
    wait_until("the block of a node on the same host", || a.height() == 1).await;
    for n in [a, b, c] {
        n.net.shutdown().await;
    }
}

/// QA (docs/qa-network.md, N3): a node far behind the network (here 200 blocks, e.g. during
/// its initial sync) resolves the 1-byte anchor of a fresh transaction against its own tip,
/// to a wrong block: the valid proof fails there. It must not request or check such
/// transactions, let alone ban the honest peer that relays them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_far_behind_does_not_ban_peers_relaying_valid_transactions() {
    let a = start(vec![]).await;
    for _ in 0..260 {
        a.mine(1);
    }
    let b = start(vec![]).await;
    {
        let src = a.node.lock().expect("lock");
        let mut dst = b.node.lock().expect("lock");
        for h in 1..=60 {
            let id = src.main_id_at(h).expect("read").expect("main");
            let (hd, body) = src.block_data(&id).expect("read").expect("stored");
            let ws = src.block_witnesses(&id).expect("read").expect("stored");
            dst.submit_block(hd, body, ws).expect("copy");
        }
    }
    assert_eq!(b.height(), 60);
    // A valid transaction at A's tip (anchor byte 260 mod 256 = 4: block 4 for B).
    let (tx, w) = a.tx([70, 71]);
    {
        let n = a.node.lock().expect("lock");
        let (s, _) = n.state().tx_statement(261, &tx).expect("valid at A");
        assert!(
            MockVerifier.verify_tx(&s, &w.proofs[0]),
            "control: valid proof"
        );
    }
    let inv = kd_p2p::message::TxInv {
        txid: ids::txid(&tx),
        wtxid: ids::wtxid(&tx, &w),
    };
    // An honest peer at A's height relays it to B.
    let mut p = raw_peer_at(b.addr, 260).await.expect("connect");
    send(&mut p, Message::InvTx(vec![inv])).await;
    let got = collect(&mut p, Duration::from_secs(2)).await;
    if got
        .iter()
        .any(|m| matches!(m, Message::GetTx(v) if v.contains(&inv.wtxid)))
    {
        send(
            &mut p,
            Message::Tx(Box::new(kd_p2p::message::TxWithWitness {
                tx: tx.clone(),
                witness: w.clone(),
            })),
        )
        .await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    assert!(
        !b.handle.is_banned(IpAddr::from([127, 0, 0, 1])).await,
        "B banned a peer for a valid transaction it cannot check yet"
    );
    assert!(
        max_score(&b).await < 100,
        "B penalised the relaying peer as for an invalid proof"
    );
    a.net.shutdown().await;
    b.net.shutdown().await;
}

/// Item 4: a misbehaving peer behind our onion service is banned by connection, never as
/// 127.0.0.1 (which would ban every onion peer and local clearnet peers).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn onion_inbound_bans_do_not_ban_loopback() {
    let mut cfg = config(vec![]);
    cfg.onion_listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    let a = start_with(cfg).await;
    let onion = a.handle.onion_addr().expect("onion listener");
    let mut bad = raw_peer_at(onion, 0).await.expect("connect via onion");
    wait_until_async("the onion peer to be ready", || async {
        a.handle
            .peers()
            .await
            .iter()
            .any(|p| p.ready && p.kind == ConnKind::Tor)
    })
    .await;
    bad.write_frame(&[0x01, 0xaa]).await.expect("send");
    assert!(closed(&mut bad).await);
    assert!(!a.handle.is_banned(IpAddr::from([127, 0, 0, 1])).await);
    assert!(
        raw_peer_at(a.addr, 0).await.is_some(),
        "loopback clearnet refused"
    );
    assert!(
        raw_peer_at(onion, 0).await.is_some(),
        "onion inbound refused"
    );
    a.net.shutdown().await;
}

/// Items 4 and 5: own transactions submitted over RPC go to the stem pool (proof verified
/// without the node lock) and are invisible to `get_mempool` until fluffed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rpc_own_transactions_go_through_the_stem_pool() {
    use jsonrpsee::core::client::ClientT;
    let a = start(vec![]).await;
    a.mine(1);
    let (addr, rpc) = kd_node::rpc::serve_with_events(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&a.node),
        Arc::new(a.handle.clone()),
    )
    .await
    .expect("rpc");
    let client = jsonrpsee_http_client::HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    let (tx, w) = a.tx([82, 83]);
    let txid = ids::txid(&tx);
    let r: serde_json::Value = client
        .request(
            "send_raw_transaction",
            jsonrpsee::rpc_params![serde_json::json!({
                "tx": hex::encode(tx.encode()),
                "witness": hex::encode(w.encode()),
            })],
        )
        .await
        .expect("send");
    assert_eq!(r["txid"], hex::encode(txid));
    {
        let n = a.node.lock().expect("lock");
        assert!(n.mempool().get(&txid).is_none());
        assert!(n.stem_pool().get(&txid).is_some());
    }
    let pool: serde_json::Value = client
        .request("get_mempool", jsonrpsee::rpc_params![])
        .await
        .expect("mempool");
    assert_eq!(pool, serde_json::json!([]));
    let mut forged = w.clone();
    forged.proofs[0].bytes[0] ^= 1;
    let (tx2, _) = a.tx([84, 85]);
    let bad: Result<serde_json::Value, _> = client
        .request(
            "send_raw_transaction",
            jsonrpsee::rpc_params![serde_json::json!({
                "tx": hex::encode(tx2.encode()),
                "witness": hex::encode(forged.encode()),
            })],
        )
        .await;
    assert!(bad.is_err());
    rpc.stop().ok();
    a.net.shutdown().await;
}

/// Item 5: a transaction in the stem phase is invisible (not served by `GetTx`, missing for
/// compact blocks from a peer that does not know we hold it, not in templates); an
/// announcement by such a peer is answered as for an unknown transaction (`GetTx`) and ends
/// the stem phase.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stem_transactions_stay_hidden_until_fluffed() {
    let (mut rl, r_addr) = raw_listener().await;
    let mut cfg = config(vec![r_addr]);
    cfg.dandelion.embargo_min_secs = 600;
    cfg.dandelion.embargo_jitter_secs = 0;
    let a = start_with(cfg).await;
    let mut r = raw_accept(&mut rl).await.expect("A dials R");
    a.mine(1);
    let (tx, w) = a.tx([90, 91]);
    let txid = ids::txid(&tx);
    let wtxid = ids::wtxid(&tx, &w);
    a.handle
        .submit_own_tx(&a.node, tx.clone(), w.clone())
        .await
        .expect("own tx");
    let m = read_until(&mut r, |m| matches!(m, Message::StemTx(_))).await;
    assert!(
        matches!(m, Some(Message::StemTx(t)) if t.tx == tx),
        "R is the stem relay"
    );
    {
        let n = a.node.lock().expect("lock");
        assert!(n.mempool().get(&txid).is_none());
        assert!(n.stem_pool().get(&txid).is_some());
        let t = n.state().tip().timestamp + 120;
        let (_, body, _) = n.block_template([1; 52], t, vec![]).expect("template");
        assert!(body.txs.is_empty(), "stem transaction in a block template");
    }
    // Another peer asks for it: nothing (as for an unknown transaction).
    let mut s = raw_peer_at(a.addr, 0).await.expect("connect");
    send(&mut s, Message::GetTx(vec![wtxid])).await;
    let got = collect(&mut s, Duration::from_secs(1)).await;
    assert!(
        !got.iter().any(|m| matches!(m, Message::Tx(_))),
        "a stem transaction was served"
    );
    // A compact block containing it from S (which does not know we hold it): treated as
    // missing.
    let cb = {
        let mut x = node_with(Store::in_memory().expect("store"));
        let n = a.node.lock().expect("lock");
        let tip = n.state().tip().id;
        let (h, b) = n.block_data(&tip).expect("data").expect("stored");
        let ws = n.block_witnesses(&tip).expect("w").expect("stored");
        x.submit_block(h, b, ws).expect("copy");
        x.submit_tx(tx.clone(), w.clone(), 0).expect("x has the tx");
        let t = x.state().tip().timestamp + 120;
        let (h, body, _) = x.block_template([6; 52], t, vec![6]).expect("template");
        assert_eq!(body.txs.len(), 1);
        let h = solve_with(x.next_seed_id(), x.next_target(), h);
        CompactBlock {
            header: h,
            coinbase: body.coinbase,
            epoch_proofs: vec![],
            nonce: 7,
            short_ids: vec![kd_p2p::message::short_id(7, &wtxid)],
        }
    };
    send(&mut s, Message::CompactBlock(Box::new(cb))).await;
    let r2 = read_until(&mut s, |m| matches!(m, Message::GetBlockTxs { .. })).await;
    assert!(
        matches!(r2, Some(Message::GetBlockTxs { ref indexes, .. }) if *indexes == vec![0]),
        "the stem transaction was used for reconstruction"
    );
    // Someone else fluffed it: A requests it like an unknown transaction ...
    send(
        &mut s,
        Message::InvTx(vec![kd_p2p::message::TxInv { txid, wtxid }]),
    )
    .await;
    read_until(
        &mut s,
        |m| matches!(m, Message::GetTx(v) if v.contains(&wtxid)),
    )
    .await
    .expect("A answers the announcement with GetTx");
    {
        let n = a.node.lock().expect("lock");
        assert!(n.mempool().get(&txid).is_none());
        assert_eq!(n.stem_pool().get(&txid).map(|e| e.wtxid), Some(wtxid));
    }
    send(
        &mut s,
        Message::Tx(Box::new(kd_p2p::message::TxWithWitness {
            tx: tx.clone(),
            witness: w.clone(),
        })),
    )
    .await;
    // ... and the stem phase ends (embargo cancelled, now in the mempool).
    wait_until("the transaction to be fluffed", || {
        let n = a.node.lock().expect("lock");
        n.mempool().get(&txid).is_some() && n.stem_pool().is_empty()
    })
    .await;
    a.net.shutdown().await;
}

/// Minimal SOCKS5 proxy (no authentication, CONNECT only) that sends every tunnel to
/// `target`, whatever was requested.
async fn socks5_redirect(listener: TcpListener, target: SocketAddr) {
    loop {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        tokio::spawn(async move {
            let mut head = [0u8; 2];
            s.read_exact(&mut head).await.ok()?;
            let mut methods = vec![0u8; usize::from(head[1])];
            s.read_exact(&mut methods).await.ok()?;
            s.write_all(&[5, 0]).await.ok()?;
            let mut req = [0u8; 4];
            s.read_exact(&mut req).await.ok()?;
            match req[3] {
                1 => {
                    let mut ip = [0u8; 4];
                    s.read_exact(&mut ip).await.ok()?;
                }
                3 => {
                    let mut len = [0u8; 1];
                    s.read_exact(&mut len).await.ok()?;
                    let mut host = vec![0u8; usize::from(len[0])];
                    s.read_exact(&mut host).await.ok()?;
                }
                _ => return None,
            }
            let mut port = [0u8; 2];
            s.read_exact(&mut port).await.ok()?;
            let mut up = TcpStream::connect(target).await.ok()?;
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
            tokio::io::copy_bidirectional(&mut s, &mut up).await.ok()?;
            Some(())
        });
    }
}

/// Item 5, D380: with `tx_proxy_only`, an own transaction goes on the stem to the Tor-zone
/// relay only; when its embargo expires it is not fluffed (the Tor zone carries no fluff) but
/// sent on the stem over Tor again, and never reaches a clearnet peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_transactions_never_fluff_over_clearnet_with_tx_proxy_only() {
    let (mut tl, t_addr) = raw_listener().await;
    let (mut cl, c_addr) = raw_listener().await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
    let proxy_addr = proxy.local_addr().expect("addr");
    let proxy_task = tokio::spawn(socks5_redirect(proxy, t_addr));
    let mut cfg = config(vec![c_addr]);
    cfg.onion_peers = vec![onion_addr('t')];
    cfg.tor_proxy = Some(proxy_addr);
    cfg.tx_proxy_only = true;
    cfg.max_tor_outbound = 1;
    let a = start_with(cfg).await;
    let mut c = raw_accept(&mut cl).await.expect("A dials C");
    let mut t = raw_accept(&mut tl).await.expect("A dials T over Tor");
    let mut s = raw_peer_at(a.addr, 0).await.expect("inbound clearnet peer");
    wait_until_async("the Tor peer to be ready", || async {
        a.handle
            .peers()
            .await
            .iter()
            .any(|p| p.ready && p.kind == ConnKind::Tor)
    })
    .await;
    a.mine(1);
    let (tx, w) = a.tx([92, 93]);
    let txid = ids::txid(&tx);
    a.handle
        .submit_own_tx(&a.node, tx, w)
        .await
        .expect("own tx");
    let is_ours = |m: &Message| matches!(m, Message::StemTx(t) if ids::txid(&t.tx) == txid);
    read_until(&mut t, is_ours)
        .await
        .expect("the stem goes over Tor");
    // T swallows it; the embargo (1-2 s in tests) expires and A sends it over Tor again.
    read_until(&mut t, is_ours)
        .await
        .expect("re-sent on the stem over Tor after the embargo");
    assert!(
        a.node.lock().expect("lock").mempool().get(&txid).is_none(),
        "not fluffed by its author"
    );
    for (name, peer) in [("outbound clearnet", &mut c), ("inbound clearnet", &mut s)] {
        let got = collect(peer, Duration::from_secs(2)).await;
        assert!(
            !got.iter().any(|m| match m {
                Message::InvTx(v) => v.iter().any(|i| i.txid == txid),
                Message::Tx(t) | Message::StemTx(t) => ids::txid(&t.tx) == txid,
                _ => false,
            }),
            "own transaction announced to the {name} peer"
        );
    }
    proxy_task.abort();
    a.net.shutdown().await;
}

fn peer_addr_of(sa: SocketAddr) -> kd_p2p::message::PeerAddr {
    match sa.ip() {
        IpAddr::V4(ip) => kd_p2p::message::PeerAddr::Ipv4 {
            ip,
            port: sa.port(),
        },
        IpAddr::V6(ip) => kd_p2p::message::PeerAddr::Ipv6 {
            ip,
            port: sa.port(),
        },
    }
}

/// Item 6: `Peers` is accepted only in reply to our `GetPeers`, once per connection;
/// `GetPeers` is answered once, without our outbound peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peers_are_accepted_only_in_reply() {
    let (mut rl, r_addr) = raw_listener().await;
    let mut cfg = config(vec![r_addr]);
    cfg.allow_private_addrs = true;
    let a = start_with(cfg).await;
    let mut r = raw_accept(&mut rl).await.expect("A dials R");
    read_until(&mut r, |m| matches!(m, Message::GetPeers))
        .await
        .expect("A asks its outbound peer for addresses");
    let decoy = TcpListener::bind("127.0.0.1:0").await.expect("decoy");
    let decoy2 = TcpListener::bind("127.0.0.1:0").await.expect("decoy2");
    let wanted = TcpListener::bind("127.0.0.1:0").await.expect("wanted");
    let mut s = raw_peer_at(a.addr, 0).await.expect("inbound peer");
    // Unsolicited: ignored (and penalised).
    send(
        &mut s,
        Message::Peers(vec![peer_addr_of(decoy.local_addr().expect("a"))]),
    )
    .await;
    // The reply to A's request: used.
    send(
        &mut r,
        Message::Peers(vec![peer_addr_of(wanted.local_addr().expect("a"))]),
    )
    .await;
    tokio::time::timeout(WAIT, wanted.accept())
        .await
        .expect("A dials the address it asked for")
        .expect("accept");
    // A second reply on the same connection: ignored.
    send(
        &mut r,
        Message::Peers(vec![peer_addr_of(decoy2.local_addr().expect("a"))]),
    )
    .await;
    for d in [&decoy, &decoy2] {
        assert!(
            tokio::time::timeout(Duration::from_secs(2), d.accept())
                .await
                .is_err(),
            "A dialed an address it did not ask for"
        );
    }
    assert!(max_score(&a).await >= 5);
    // GetPeers: a sample of the book, without A's outbound peers; answered once.
    send(&mut s, Message::GetPeers).await;
    let Some(Message::Peers(list)) = read_until(&mut s, |m| matches!(m, Message::Peers(_))).await
    else {
        panic!("no Peers reply");
    };
    assert!(
        !list.contains(&peer_addr_of(r_addr)),
        "outbound peer revealed"
    );
    send(&mut s, Message::GetPeers).await;
    let got = collect(&mut s, Duration::from_secs(1)).await;
    assert!(!got.iter().any(|m| matches!(m, Message::Peers(_))));
    a.net.shutdown().await;
}

/// Item 8: inbound connections are capped per address; when all inbound slots are taken,
/// the least valuable inbound peer is evicted for a newcomer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbound_connections_are_limited_and_evicted() {
    let mut cfg = config(vec![]);
    cfg.max_inbound_per_ip = 2;
    let a = start_with(cfg).await;
    let _p1 = raw_peer_at(a.addr, 0).await.expect("first");
    let _p2 = raw_peer_at(a.addr, 0).await.expect("second");
    assert!(
        raw_peer_at(a.addr, 0).await.is_none(),
        "third connection from one address accepted"
    );
    a.net.shutdown().await;

    let mut cfg = config(vec![]);
    cfg.max_inbound = 10;
    cfg.max_inbound_per_ip = 20;
    cfg.max_inbound_per_group = 20;
    let a = start_with(cfg).await;
    let mut conns = Vec::new();
    for _ in 0..10 {
        conns.push(raw_peer_at(a.addr, 0).await.expect("inbound"));
    }
    wait_peers(&a, 10).await;
    let _newcomer = raw_peer_at(a.addr, 0)
        .await
        .expect("a newcomer evicts a peer");
    let youngest = conns.last_mut().expect("conn");
    assert!(
        closed(youngest).await,
        "the youngest unprotected peer is evicted"
    );
    wait_peers(&a, 10).await;
    a.net.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn traffic_is_counted_per_peer_and_served_over_rpc() {
    use jsonrpsee::core::client::ClientT;
    let a = start(vec![]).await;
    let b = start(vec![a.addr]).await;
    wait_peers(&a, 1).await;
    wait_peers(&b, 1).await;
    for _ in 0..3 {
        a.mine(1);
    }
    let (tx, w) = a.tx([20, 21]);
    a.node
        .lock()
        .expect("lock")
        .submit_tx(tx, w, 0)
        .expect("admit");
    a.mine(1);
    wait_same_tip(&[&a, &b], "blocks to reach B").await;
    // Once the connection is quiet, what A sent is what B received and vice versa.
    let deadline = tokio::time::Instant::now() + WAIT;
    let (sa, sb) = loop {
        let (sa, sb) = (a.handle.net_stats(), b.handle.net_stats());
        if sa.bytes_out == sb.bytes_in && sa.bytes_in == sb.bytes_out {
            break (sa, sb);
        }
        assert!(tokio::time::Instant::now() < deadline, "{sa:?} / {sb:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(sa.peers.len(), 1);
    assert_eq!(sa.connections_total, 1);
    let pa = &sa.peers[0];
    assert_eq!(pa.direction, kd_p2p::Direction::Inbound);
    assert_eq!(sb.peers[0].direction, kd_p2p::Direction::Outbound);
    let remote: SocketAddr = pa.remote.parse().expect("remote address");
    assert!(remote.ip().is_loopback());
    assert_eq!(sb.peers[0].remote, a.addr.to_string());
    assert_eq!((pa.bytes_in, pa.bytes_out), (sa.bytes_in, sa.bytes_out));
    assert!(sa.bytes_out > 1000, "four blocks and a transaction: {sa:?}");
    // Every byte except the `Hello` exchange belongs to a counted message, frame header
    // included.
    let msg_out: u64 = sa.messages.iter().map(|m| m.out_bytes).sum();
    let msg_in: u64 = sb.messages.iter().map(|m| m.in_bytes).sum();
    assert_eq!(msg_out, msg_in);
    assert!(msg_out < sa.bytes_out && sa.bytes_out - msg_out < 4096);
    let blocks_sent: u64 = sa
        .messages
        .iter()
        .filter(|m| {
            matches!(
                m.ty,
                kd_p2p::MessageType::CompactBlock | kd_p2p::MessageType::BlockData
            )
        })
        .map(|m| m.out_count)
        .sum();
    assert!(blocks_sent >= 4, "{sa:?}");
    // The same counters over JSON-RPC.
    let (rpc_addr, rpc) = kd_node::rpc::serve_with_events(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&a.node),
        Arc::new(a.handle.clone()),
    )
    .await
    .expect("rpc");
    let client = jsonrpsee_http_client::HttpClientBuilder::default()
        .build(format!("http://{rpc_addr}"))
        .expect("client");
    let v: serde_json::Value = client
        .request("get_net_stats", jsonrpsee::rpc_params![])
        .await
        .expect("get_net_stats");
    assert!(v["bytes_out"].as_u64().expect("bytes_out") >= sa.bytes_out);
    assert_eq!(v["peers"][0]["direction"], "inbound");
    assert!(v["peers"][0]["bytes_in"].as_u64().expect("in") > 0);
    assert!(v["peers"][0]["uptime"].is_u64());
    assert!(v["peers"][0]["addr"].is_string());
    assert!(
        v["messages"]["CompactBlock"]["out_count"]
            .as_u64()
            .unwrap_or(0)
            + v["messages"]["BlockData"]["out_count"]
                .as_u64()
                .unwrap_or(0)
            >= 4
    );
    // Peer counts in `get_info`: A has only an inbound peer, so it has no stem relay for its
    // own transactions (it would hold them); B's outbound peer is one.
    let info: serde_json::Value = client
        .request("get_info", jsonrpsee::rpc_params![])
        .await
        .expect("get_info");
    assert_eq!(info["inbound_peers"], 1, "{info}");
    assert_eq!(info["outbound_peers"], 0, "{info}");
    assert_eq!(info["own_tx_relays"], 0, "{info}");
    rpc.stop().expect("stop");
    let (rpc_addr, rpc) = kd_node::rpc::serve_with_events(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&b.node),
        Arc::new(b.handle.clone()),
    )
    .await
    .expect("rpc");
    let client = jsonrpsee_http_client::HttpClientBuilder::default()
        .build(format!("http://{rpc_addr}"))
        .expect("client");
    let info: serde_json::Value = client
        .request("get_info", jsonrpsee::rpc_params![])
        .await
        .expect("get_info");
    assert_eq!(info["inbound_peers"], 0, "{info}");
    assert_eq!(info["outbound_peers"], 1, "{info}");
    assert_eq!(info["own_tx_relays"], 1, "{info}");
    rpc.stop().expect("stop");
    // Without a networking service `get_net_stats` reports an error and `get_info` no peer
    // counts.
    let (rpc_addr, rpc) =
        kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), Arc::clone(&a.node))
            .await
            .expect("rpc");
    let client = jsonrpsee_http_client::HttpClientBuilder::default()
        .build(format!("http://{rpc_addr}"))
        .expect("client");
    let r: Result<serde_json::Value, _> = client
        .request("get_net_stats", jsonrpsee::rpc_params![])
        .await;
    assert!(r.is_err());
    let info: serde_json::Value = client
        .request("get_info", jsonrpsee::rpc_params![])
        .await
        .expect("get_info");
    assert!(info["outbound_peers"].is_null(), "{info}");
    assert!(info["own_tx_relays"].is_null(), "{info}");
    rpc.stop().expect("stop");
    for n in [a, b] {
        n.net.shutdown().await;
    }
}

// ----- redundant downloads (spec 06 §6.3 stem pool, §6.4 local witnesses) ---------------

/// Counters of one message type over all of `n`'s connections.
fn msgs(n: &TestNode, ty: kd_p2p::MessageType) -> kd_node::net::stats::MessageStats {
    n.handle
        .net_stats()
        .messages
        .into_iter()
        .find(|m| m.ty == ty)
        .expect("message type")
}

/// Received messages that carry transaction witnesses (`StemTx`, `Tx`, `BlockTxs`,
/// `Witness`).
fn witness_messages_in(n: &TestNode) -> u64 {
    use kd_p2p::MessageType as T;
    [T::StemTx, T::Tx, T::BlockTxs, T::Witness]
        .into_iter()
        .map(|t| msgs(n, t).in_count)
        .sum()
}

/// Copy `from`'s main chain into `to`'s node (no networking).
fn copy_chain(from: &TestNode, to: &TestNode) {
    let src = from.node.lock().expect("lock");
    let mut dst = to.node.lock().expect("lock");
    for h in 1..=src.state().tip().height {
        let id = src.main_id_at(h).expect("read").expect("main");
        let (hd, b) = src.block_data(&id).expect("read").expect("stored");
        let ws = src.block_witnesses(&id).expect("read").expect("stored");
        dst.submit_block(hd, b, ws).expect("copy");
    }
}

/// Scenario (a) of docs/benchmarks/bandwidth.md: a block arrives while its transaction is
/// still in the stem pools along the stem path C → B → A. B and C reconstruct it from their
/// stem pools without `GetBlockTxs`, because the announcing peer (A for B, B for C) knows
/// they hold it; every node receives the transaction's witness at most once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stem_transactions_complete_blocks_announced_by_peers_that_know_them() {
    let a = start(vec![]).await;
    let mut cfg = config(vec![a.addr]);
    cfg.dandelion.fluff_permille = 0;
    cfg.dandelion.embargo_min_secs = 600;
    cfg.dandelion.embargo_jitter_secs = 0;
    let b = start_with(cfg).await;
    let mut cfg = config(vec![b.addr]);
    cfg.dandelion.embargo_min_secs = 600;
    cfg.dandelion.embargo_jitter_secs = 0;
    let c = start_with(cfg).await;
    wait_peers(&b, 2).await;
    a.mine(1);
    wait_same_tip(&[&a, &b, &c], "the first block").await;
    let (tx, w) = c.tx([110, 111]);
    let txid = c
        .handle
        .submit_own_tx(&c.node, tx, w)
        .await
        .expect("own tx");
    // C → B (stem) → A, which has no outbound peer and fluffs it.
    wait_until("A to fluff the transaction", || {
        a.node.lock().expect("lock").mempool().get(&txid).is_some()
    })
    .await;
    assert!(
        b.node
            .lock()
            .expect("lock")
            .stem_pool()
            .get(&txid)
            .is_some()
    );
    assert!(
        c.node
            .lock()
            .expect("lock")
            .stem_pool()
            .get(&txid)
            .is_some()
    );
    let (_, body) = a.mine(1);
    assert_eq!(body.txs.len(), 1);
    wait_same_tip(&[&a, &b, &c], "the block with the stem transaction").await;
    for n in [&b, &c] {
        let g = n.node.lock().expect("lock");
        assert!(g.state().is_spent(&[110; 36]));
        assert!(
            g.stem_pool().is_empty(),
            "the mined transaction left the stem pool"
        );
        assert!(g.mempool().get(&txid).is_none());
    }
    use kd_p2p::MessageType as T;
    for n in [&a, &b, &c] {
        assert_eq!(
            msgs(n, T::GetBlockTxs).out_count,
            0,
            "a stem transaction re-downloaded"
        );
        assert_eq!(msgs(n, T::GetWitness).out_count, 0);
    }
    assert_eq!(witness_messages_in(&a), 1, "A: the StemTx from B");
    assert_eq!(witness_messages_in(&b), 1, "B: the StemTx from C");
    assert_eq!(witness_messages_in(&c), 0, "C created it");
    for n in [a, b, c] {
        n.net.shutdown().await;
    }
}

/// Scenario (b) of docs/benchmarks/bandwidth.md: a block fetched in full by header-first
/// sync (`BlockData`) takes the witnesses of mempool transactions from the mempool and
/// downloads only the missing ones: a gap with `GetBlockTxs`, a missing suffix with
/// `GetWitness` from its first index, nothing if all are known.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_block_download_takes_witnesses_from_the_mempool() {
    use kd_p2p::MessageType as T;
    let e = start(vec![]).await;
    e.mine(1);
    let txs: Vec<_> = (0..3u8).map(|k| e.tx([112 + 2 * k, 113 + 2 * k])).collect();
    let bs = [
        start(vec![]).await,
        start(vec![]).await,
        start(vec![]).await,
    ];
    for b in &bs {
        copy_chain(&e, b);
    }
    for (tx, w) in &txs {
        e.node
            .lock()
            .expect("lock")
            .submit_tx(tx.clone(), w.clone(), 0)
            .expect("admit");
    }
    let (block, body) = e.mine(1);
    assert_eq!(body.txs.len(), 3);
    let wit = |i: usize| {
        txs.iter()
            .find(|(t, _)| *t == body.txs[i])
            .expect("ours")
            .1
            .clone()
    };
    // B0 holds transactions 0 and 2, B1 0 and 1, B2 all three.
    let held: [&[usize]; 3] = [&[0, 2], &[0, 1], &[0, 1, 2]];
    for (b, held) in bs.iter().zip(held) {
        for &i in held {
            b.node
                .lock()
                .expect("lock")
                .submit_tx(body.txs[i].clone(), wit(i), 0)
                .expect("admit");
        }
        b.handle.add_peer(e.addr);
    }
    for b in &bs {
        wait_same_tip(&[&e, b], "the block to be downloaded in full").await;
        let ws = b.node.lock().expect("lock").block_witnesses(&block);
        assert_eq!(ws.expect("read"), Some((0..3).map(wit).collect()));
        assert_eq!(msgs(b, T::GetBlockData).out_count, 1);
        assert_eq!(msgs(b, T::CompactBlock).in_count, 0);
    }
    // B0: exactly transaction 1, by index.
    let tx_len = |i: usize| (body.txs[i].encode().len() + wit(i).encode().len()) as u64;
    let b0 = msgs(&bs[0], T::BlockTxs);
    assert_eq!(msgs(&bs[0], T::GetBlockTxs).out_count, 1);
    assert_eq!((b0.in_count, b0.in_bytes), (1, 4 + 1 + 48 + 1 + tx_len(1)));
    assert_eq!(msgs(&bs[0], T::Witness).in_count, 0);
    // B1: one page with witness 2 only.
    let b1 = msgs(&bs[1], T::Witness);
    assert_eq!(
        (b1.in_count, b1.in_bytes),
        (1, 4 + 1 + 48 + 1 + 1 + wit(2).encode().len() as u64)
    );
    assert_eq!(msgs(&bs[1], T::BlockTxs).in_count, 0);
    // B2: nothing.
    assert_eq!(witness_messages_in(&bs[2]), 0);
    assert_eq!(msgs(&bs[2], T::GetWitness).out_count, 0);
    for n in bs {
        n.net.shutdown().await;
    }
    e.net.shutdown().await;
}

/// Announcements of transactions the node holds are not answered with `GetTx`: a mined
/// transaction, and a stem transaction announced by the stem relay we sent it to (which
/// knows we hold it; the stem phase ends without a second download).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn known_transactions_are_not_requested_again() {
    let (mut rl, r_addr) = raw_listener().await;
    let mut cfg = config(vec![r_addr]);
    cfg.dandelion.embargo_min_secs = 600;
    cfg.dandelion.embargo_jitter_secs = 0;
    let a = start_with(cfg).await;
    let mut r = raw_accept(&mut rl).await.expect("A dials R");
    a.mine(1);
    // A mined transaction.
    let (tx, w) = a.tx([120, 121]);
    let mined = kd_p2p::message::TxInv {
        txid: ids::txid(&tx),
        wtxid: ids::wtxid(&tx, &w),
    };
    a.node
        .lock()
        .expect("lock")
        .submit_tx(tx, w, 0)
        .expect("admit");
    a.mine(1);
    // An own transaction on the stem, sent to R.
    let (tx, w) = a.tx([122, 123]);
    let own = kd_p2p::message::TxInv {
        txid: ids::txid(&tx),
        wtxid: ids::wtxid(&tx, &w),
    };
    a.handle
        .submit_own_tx(&a.node, tx, w)
        .await
        .expect("own tx");
    read_until(&mut r, |m| matches!(m, Message::StemTx(_)))
        .await
        .expect("R is the stem relay");
    send(&mut r, Message::InvTx(vec![mined, own])).await;
    let got = collect(&mut r, Duration::from_secs(1)).await;
    assert!(
        !got.iter().any(|m| matches!(m, Message::GetTx(_))),
        "a known transaction was requested: {got:?}"
    );
    wait_until("the stem phase to end", || {
        let n = a.node.lock().expect("lock");
        n.mempool().get(&own.txid).is_some() && n.stem_pool().is_empty()
    })
    .await;
    a.net.shutdown().await;
}

/// A competing branch that repeats a transaction of the block it replaces: the node takes
/// the witness from its own main-chain block instead of downloading it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reorg_takes_witnesses_from_the_replaced_blocks() {
    use kd_p2p::MessageType as T;
    let e = start(vec![]).await;
    e.mine(1);
    let b = start(vec![]).await;
    copy_chain(&e, &b);
    let (tx, w) = e.tx([124, 125]);
    for n in [&e, &b] {
        n.node
            .lock()
            .expect("lock")
            .submit_tx(tx.clone(), w.clone(), 0)
            .expect("admit");
    }
    let (_, mine) = b.mine(2);
    assert_eq!(mine.txs.len(), 1, "B mined the transaction itself");
    let (_, theirs) = e.mine(1);
    assert_eq!(theirs.txs, mine.txs);
    e.mine(1);
    b.handle.add_peer(e.addr);
    wait_same_tip(&[&e, &b], "B to reorganise to E's branch").await;
    assert!(b.node.lock().expect("lock").state().is_spent(&[124; 36]));
    assert_eq!(
        msgs(&b, T::BlockData).in_count,
        2,
        "both blocks fetched in full"
    );
    assert_eq!(
        witness_messages_in(&b),
        0,
        "the witness was downloaded again"
    );
    for n in [e, b] {
        n.net.shutdown().await;
    }
}

/// A solved block on `a`'s tip containing `txs`, as a compact block (short-id nonce 7).
fn compact_with(
    a: &TestNode,
    txs: &[(kd_core::types::Tx, kd_core::types::Witness)],
    extra: u8,
) -> CompactBlock {
    let mut x = node_with(Store::in_memory().expect("store"));
    let n = a.node.lock().expect("lock");
    for h in 1..=n.state().tip().height {
        let id = n.main_id_at(h).expect("read").expect("main");
        let (hd, b) = n.block_data(&id).expect("read").expect("stored");
        let ws = n.block_witnesses(&id).expect("read").expect("stored");
        x.submit_block(hd, b, ws).expect("copy");
    }
    for (tx, w) in txs {
        x.submit_tx(tx.clone(), w.clone(), 0).expect("x has the tx");
    }
    let t = x.state().tip().timestamp + 120;
    let (h, body, _) = x.block_template([6; 52], t, vec![extra]).expect("template");
    assert_eq!(body.txs.len(), txs.len());
    let h = solve_with(x.next_seed_id(), x.next_target(), h);
    let short_ids = body
        .txs
        .iter()
        .map(|t| {
            let w = &txs.iter().find(|(u, _)| u == t).expect("ours").1;
            kd_p2p::message::short_id(7, &ids::wtxid(t, w))
        })
        .collect();
    CompactBlock {
        header: h,
        coinbase: body.coinbase,
        epoch_proofs: vec![],
        nonce: 7,
        short_ids,
    }
}

/// Finding 3 of docs/reviews/interim-2.md: headers of a block that is being completed from a
/// compact block do not start a full download of it meanwhile (whose `BlockTxs` replies
/// would be confused with the compact block's); the compact block completes and the honest
/// peer is not penalised.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headers_do_not_duplicate_a_pending_compact_block() {
    let mut cfg = config(vec![]);
    cfg.request_timeout = Duration::from_secs(60);
    let a = start_with(cfg).await;
    a.mine(1);
    let mut p = raw_peer_at(a.addr, 2).await.expect("connect");
    read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("A asks for headers");
    let (tx, w) = a.tx([26, 27]);
    let cb = compact_with(&a, &[(tx.clone(), w.clone())], 1);
    let id = ids::block_id(&cb.header);
    let header = cb.header.clone();
    send(&mut p, Message::CompactBlock(Box::new(cb))).await;
    let r = read_until(&mut p, |m| matches!(m, Message::GetBlockTxs { .. })).await;
    assert!(matches!(r, Some(Message::GetBlockTxs { block_id, .. }) if block_id == id));
    // The same block arrives as headers (the reply to A's `GetHeaders`).
    send(&mut p, Message::Headers(vec![header])).await;
    let got = collect(&mut p, Duration::from_secs(2)).await;
    assert!(
        !got.iter()
            .any(|m| matches!(m, Message::GetBlockData(v) if v.contains(&id))),
        "a full download started while the compact block is pending: {got:?}"
    );
    send(
        &mut p,
        Message::BlockTxs {
            block_id: id,
            txs: vec![kd_p2p::message::TxWithWitness { tx, witness: w }],
        },
    )
    .await;
    wait_until("the compact block to be accepted", || a.tip() == id).await;
    let got = collect(&mut p, Duration::from_secs(1)).await;
    assert!(
        !got.iter()
            .any(|m| matches!(m, Message::GetBlockData(v) if v.contains(&id))),
        "the stored block was downloaded again: {got:?}"
    );
    assert_eq!(max_score(&a).await, 0, "the honest peer was penalised");
    a.net.shutdown().await;
}

/// Finding 7 of docs/reviews/interim-2.md (D55): a compact block completed from stem-pool
/// transactions without a round trip is used (and relayed) only after a round-trip-like
/// delay; a block completed from the mempool is used at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_completed_from_the_stem_pool_are_held_for_a_round_trip() {
    const RTT: Duration = Duration::from_secs(3);
    let (mut rl, r_addr) = raw_listener().await;
    let mut cfg = config(vec![r_addr]);
    cfg.dandelion.embargo_min_secs = 600;
    cfg.dandelion.embargo_jitter_secs = 0;
    cfg.request_timeout = Duration::from_secs(60);
    cfg.stem_rtt_default = RTT;
    let a = start_with(cfg).await;
    let mut r = raw_accept(&mut rl).await.expect("A dials R");
    a.mine(1);
    // An own transaction sent to R on the stem: R knows that A holds it.
    let (tx, w) = a.tx([28, 29]);
    a.handle
        .submit_own_tx(&a.node, tx.clone(), w.clone())
        .await
        .expect("own tx");
    read_until(&mut r, |m| matches!(m, Message::StemTx(_)))
        .await
        .expect("R is the stem relay");
    let cb = compact_with(&a, &[(tx, w)], 1);
    let id = ids::block_id(&cb.header);
    let t0 = std::time::Instant::now();
    send(&mut r, Message::CompactBlock(Box::new(cb))).await;
    let got = collect(&mut r, Duration::from_secs(1)).await;
    assert!(
        !got.iter()
            .any(|m| matches!(m, Message::GetBlockTxs { .. } | Message::GetBlockData(_))),
        "the stem transaction was requested: {got:?}"
    );
    assert_ne!(a.tip(), id, "used before the delay");
    wait_until("the held block to be used", || a.tip() == id).await;
    let held = t0.elapsed();
    assert!(held >= RTT, "held only {held:?}");
    // Control: a block completed from the mempool is used at once.
    let (tx, w) = a.tx([30, 31]);
    a.node
        .lock()
        .expect("lock")
        .submit_tx(tx.clone(), w.clone(), 0)
        .expect("admit");
    let cb = compact_with(&a, &[(tx, w)], 2);
    let id = ids::block_id(&cb.header);
    let t0 = std::time::Instant::now();
    send(&mut r, Message::CompactBlock(Box::new(cb))).await;
    wait_until("the mempool block to be used", || a.tip() == id).await;
    let used = t0.elapsed();
    assert!(
        used < RTT,
        "a block without stem transactions was held: {used:?}"
    );
    a.net.shutdown().await;
}

/// The residual redundant download of docs/benchmarks/bandwidth.md (v1): a compact block of a
/// competing branch repeats a transaction that the node's own block above the fork point
/// already holds (it left the mempool when that block was connected). It is completed from
/// the node's recent main-chain transactions without `GetBlockTxs` (06 §6.4, D56 amended).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compact_block_of_a_competing_branch_reuses_own_block_transactions() {
    use kd_p2p::MessageType as T;
    let e = start(vec![]).await;
    e.mine(1);
    let mut cfg = config(vec![]);
    cfg.request_timeout = Duration::from_secs(60);
    let b = start_with(cfg).await;
    copy_chain(&e, &b);
    // B mines the transaction at height 2; E mines an empty block 2 (a competing branch that
    // B stores as a side branch, equal work).
    let (tx, w) = b.tx([40, 41]);
    b.node
        .lock()
        .expect("lock")
        .submit_tx(tx.clone(), w.clone(), 0)
        .expect("admit");
    let (b2, mine) = b.mine(2);
    assert_eq!(mine.txs.len(), 1);
    let (e2, theirs) = e.mine(1);
    assert!(theirs.txs.is_empty());
    {
        let src = e.node.lock().expect("lock");
        let (hd, body) = src.block_data(&e2).expect("read").expect("stored");
        let ws = src.block_witnesses(&e2).expect("read").expect("stored");
        let mut dst = b.node.lock().expect("lock");
        dst.submit_block(hd, body, ws).expect("side branch");
        assert_eq!(dst.state().tip().id, b2, "equal work keeps B's own block");
        assert!(dst.mempool().get(&ids::txid(&tx)).is_none(), "mined by B");
    }
    // E's block 3 repeats the transaction: announced to B as a compact block.
    let cb = compact_with(&e, &[(tx.clone(), w.clone())], 9);
    let id = ids::block_id(&cb.header);
    let mut p = raw_peer_at(b.addr, 3).await.expect("connect");
    send(&mut p, Message::CompactBlock(Box::new(cb))).await;
    wait_until("B to reorganise to E's branch", || b.tip() == id).await;
    assert!(b.node.lock().expect("lock").state().is_spent(&[40; 36]));
    let got = collect(&mut p, Duration::from_secs(1)).await;
    assert!(
        !got.iter()
            .any(|m| matches!(m, Message::GetBlockTxs { .. } | Message::GetBlockData(_))),
        "the transaction was requested again: {got:?}"
    );
    assert_eq!(msgs(&b, T::GetBlockTxs).out_count, 0);
    assert_eq!(witness_messages_in(&b), 0);
    for n in [e, b] {
        n.net.shutdown().await;
    }
}

/// Plays the local Tor daemon of an onion service with `HiddenServiceExportCircuitID haproxy`:
/// every connection to the returned address is forwarded to `target`, preceded by Tor's PROXY
/// header for circuit `circuit`.
async fn fake_tor(target: SocketAddr, circuit: u32) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut up = TcpStream::connect(target).await.ok()?;
                let header = format!(
                    "PROXY TCP6 fc00:dead:beef:4dad::{:x}:{:x} ::1 {} 38470\r\n",
                    circuit >> 16,
                    circuit & 0xffff,
                    circuit & 0xffff
                );
                up.write_all(header.as_bytes()).await.ok()?;
                tokio::io::copy_bidirectional(&mut s, &mut up).await.ok()?;
                Some(())
            });
        }
    });
    addr
}

/// D137: with Tor's circuit ids, onion inbound connections are banned and limited per Tor
/// circuit: a misbehaving circuit cannot reconnect, other circuits (and loopback clearnet
/// peers) still can, one circuit holds at most `max_onion_inbound_per_circuit` connections,
/// and a connection without Tor's PROXY header is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn onion_circuit_ids_key_bans_and_limits_per_circuit() {
    let mut cfg = config(vec![]);
    cfg.onion_listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.onion_circuit_ids = true;
    let a = start_with(cfg).await;
    let onion = a.handle.onion_addr().expect("onion listener");
    let c1 = fake_tor(onion, 1).await;
    let mut bad = raw_peer_at(c1, 0).await.expect("connect over circuit 1");
    wait_until_async("the onion peer to be ready", || async {
        a.handle
            .peers()
            .await
            .iter()
            .any(|p| p.ready && p.kind == ConnKind::Tor && p.remote.contains("circuit 1"))
    })
    .await;
    bad.write_frame(&[0x01, 0xaa]).await.expect("send");
    assert!(closed(&mut bad).await);
    assert!(
        raw_peer_at(c1, 0).await.is_none(),
        "the banned circuit reconnected"
    );
    assert!(!a.handle.is_banned(IpAddr::from([127, 0, 0, 1])).await);
    assert!(
        raw_peer_at(a.addr, 0).await.is_some(),
        "loopback clearnet refused"
    );
    let c2 = fake_tor(onion, 2).await;
    let first = raw_peer_at(c2, 0).await.expect("circuit 2");
    let second = raw_peer_at(c2, 0)
        .await
        .expect("circuit 2, second connection");
    assert!(
        raw_peer_at(c2, 0).await.is_none(),
        "more than two connections of one circuit"
    );
    assert!(raw_peer_at(fake_tor(onion, 3).await, 0).await.is_some());
    // Not the Tor daemon (no PROXY header): refused.
    assert!(raw_peer_at(onion, 0).await.is_none());
    drop((first, second));
    a.net.shutdown().await;
}

/// D136 (06 §6.8): node A advertises its onion RPC endpoint over Tor only; B, which A reaches
/// through B's onion service, learns it directly; C, connected to B over clearnet, learns it
/// from B's `PublicNodes`, and C's `get_public_nodes` returns it. A never hands out its own
/// endpoint and never sends it over clearnet. D162: the endpoint travels with the fingerprint
/// of A's RPC key, and `get_public_nodes` returns `host:port#kdn1…`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_rpc_endpoints_spread_through_gossip() {
    use jsonrpsee::core::client::ClientT;
    let fp = [0x5a; 32];
    let host_port = format!("{}.onion:38481", "a".repeat(56));
    let endpoint = format!("{host_port}#{}", kd_tls::Fingerprint(fp));
    // B: an onion service 'b' behind the fake Tor (connections on it are Tor connections).
    let (proxy_addr, services, _log) = fake_tor_onions().await;
    let b = start_onion_node('b', (proxy_addr, &services), |_| {}).await;
    // A: reaches B only through Tor, at B's onion address. (An onion endpoint is advertised
    // only to or from onion services, D177/L2: before, the test dialled B's onion listener
    // by its IP address through the proxy, a connection through a Tor exit, which must not
    // carry it.)
    let mut cfg = config(vec![]);
    cfg.onion_peers = vec![onion_addr('b')];
    cfg.tor_proxy = Some(proxy_addr);
    cfg.max_outbound = 0;
    cfg.max_tor_outbound = 1;
    cfg.public_rpc = Some(kd_node::config::parse_public_rpc(&host_port).expect("endpoint"));
    cfg.public_rpc_fp = fp;
    let a = start_with(cfg).await;
    wait_until_async("B to learn A's endpoint directly", || async {
        b.handle.public_nodes(10, RpcView::Local).await == vec![endpoint.clone()]
    })
    .await;
    // Over clearnet A neither sets PUBLIC_RPC nor sends its endpoint (D42).
    {
        let t = Transport::new().expect("transport");
        let stream = t.connect(a.addr).await.expect("connect");
        let mut f = Framed::new(stream, FramingConfig::default());
        let mut h = hello_at(0);
        h.protocol_version = kd_p2p::handshake::PROTOCOL_VERSION;
        let out = kd_p2p::handshake(&mut f, &h, ConnKind::Clearnet, &opts())
            .await
            .expect("hello");
        assert!(!out.peer.services.contains(Services::PUBLIC_RPC));
        let got = collect(&mut f, Duration::from_secs(2)).await;
        assert!(
            !got.iter().any(|m| matches!(m, Message::RpcEndpoint(..))),
            "{got:?}"
        );
    }
    // A clearnet peer of B never learns it: B learned it in its Tor zone (D177).
    let clear = start(vec![b.addr]).await;
    wait_peers(&clear, 1).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        clear
            .handle
            .public_nodes(10, RpcView::Local)
            .await
            .is_empty(),
        "an endpoint learned over Tor was served over clearnet"
    );
    clear.net.shutdown().await;
    // C, which reaches B over Tor, learns it from B.
    let mut cfg = config(vec![]);
    cfg.onion_peers = vec![onion_addr('b')];
    cfg.tor_proxy = Some(proxy_addr);
    let c = start_with(cfg).await;
    wait_until_async("C to learn A's endpoint from B", || async {
        c.handle.public_nodes(10, RpcView::Local).await == vec![endpoint.clone()]
    })
    .await;
    // ... and serves it over RPC.
    let (addr, rpc) = kd_node::rpc::serve_with_events(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&c.node),
        Arc::new(c.handle.clone()),
    )
    .await
    .expect("rpc");
    let client = jsonrpsee_http_client::HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    let r: serde_json::Value = client
        .request(
            "get_public_nodes",
            jsonrpsee::rpc_params![serde_json::json!({"limit": 5})],
        )
        .await
        .expect("get_public_nodes");
    assert_eq!(r, serde_json::json!({"nodes": [endpoint.clone()]}));
    let r: serde_json::Value = client
        .request("get_public_nodes", jsonrpsee::rpc_params![])
        .await
        .expect("get_public_nodes without parameters");
    assert_eq!(r["nodes"], serde_json::json!([endpoint.clone()]));
    let r: serde_json::Value = client
        .request("get_public_nodes", jsonrpsee::rpc_params![1])
        .await
        .expect("get_public_nodes [limit]");
    assert_eq!(r["nodes"], serde_json::json!([endpoint.clone()]));
    let bad: Result<serde_json::Value, _> = client
        .request(
            "get_public_nodes",
            jsonrpsee::rpc_params![serde_json::json!({"limit": 0})],
        )
        .await;
    assert!(bad.is_err());
    // A learns its own endpoint back from B and drops it.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(a.handle.public_nodes(10, RpcView::Local).await.is_empty());
    rpc.stop().ok();
    for n in [a, b, c] {
        n.net.shutdown().await;
    }
}

// ----- D140: onion address gossip ------------------------------------------------------------

/// Onion services known to a [`fake_tor_onions`] proxy: host → the service's listener.
type OnionServices = Arc<Mutex<std::collections::HashMap<String, SocketAddr>>>;

/// A SOCKS5 proxy (no authentication, `CONNECT` to a domain name only) standing in for Tor
/// with several onion services: a connection to a host of `services` reaches that service's
/// listener the way the local Tor daemon of the service forwards it, starting with Tor's PROXY
/// header (`HiddenServiceExportCircuitID haproxy`), each connection on a new circuit. Any other
/// target (IP addresses included) is refused. Every requested host is logged.
async fn fake_tor_onions() -> (SocketAddr, OnionServices, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let services: OnionServices = Arc::default();
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    let circuits = Arc::new(AtomicUsize::new(1));
    let (svc, lg) = (Arc::clone(&services), Arc::clone(&log));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (svc, lg, circuits) = (Arc::clone(&svc), Arc::clone(&lg), Arc::clone(&circuits));
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                s.read_exact(&mut head).await.ok()?;
                let mut methods = vec![0u8; usize::from(head[1])];
                s.read_exact(&mut methods).await.ok()?;
                s.write_all(&[5, 0]).await.ok()?;
                let mut req = [0u8; 4];
                s.read_exact(&mut req).await.ok()?;
                if req != [5, 1, 0, 3] {
                    s.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                    return None;
                }
                let mut len = [0u8; 1];
                s.read_exact(&mut len).await.ok()?;
                let mut host = vec![0u8; usize::from(len[0]) + 2];
                s.read_exact(&mut host).await.ok()?;
                let host = String::from_utf8(host[..host.len() - 2].to_vec()).ok()?;
                lg.lock().expect("log").push(host.clone());
                let target = svc.lock().expect("services").get(&host).copied();
                let Some(target) = target else {
                    s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                    return None;
                };
                let mut up = TcpStream::connect(target).await.ok()?;
                let c = circuits.fetch_add(1, Ordering::SeqCst);
                let header = format!(
                    "PROXY TCP6 fc00:dead:beef:4dad::{:x}:{:x} ::1 {} 28480\r\n",
                    (c >> 16) & 0xffff,
                    c & 0xffff,
                    c & 0xffff
                );
                up.write_all(header.as_bytes()).await.ok()?;
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                tokio::io::copy_bidirectional(&mut s, &mut up).await.ok()?;
                Some(())
            });
        }
    });
    (addr, services, log)
}

fn onion_name(c: char) -> String {
    format!("{}.onion", c.to_string().repeat(56))
}

fn onion_addr(c: char) -> kd_p2p::AnonAddress {
    kd_p2p::AnonAddress::new(&format!("{}:28480", onion_name(c))).expect("onion")
}

/// A node with its own onion service `name` behind the fake Tor proxy (circuit ids exported),
/// reaching onion peers through it; registered with the proxy once started.
async fn start_onion_node(
    name: char,
    proxy: (SocketAddr, &OnionServices),
    tune: impl FnOnce(&mut NetConfig),
) -> TestNode {
    let mut cfg = config(vec![]);
    cfg.onion_listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.onion_circuit_ids = true;
    cfg.tor_proxy = Some(proxy.0);
    cfg.onion_address = Some(onion_addr(name));
    cfg.feeler_interval = Duration::from_millis(200);
    tune(&mut cfg);
    let n = start_with(cfg).await;
    proxy.1.lock().expect("services").insert(
        onion_name(name),
        n.handle.onion_addr().expect("onion listener"),
    );
    n
}

/// A raw peer reaching onion service `name` through the proxy (a Tor connection), after the
/// `Hello` exchange; also returns the node's `Hello` as it was sent.
async fn raw_onion_peer(
    proxy: SocketAddr,
    name: char,
) -> Option<(Framed<kd_p2p::PeerStream>, Hello)> {
    let t = Transport::new().expect("transport");
    let stream = t
        .connect_via_socks5(proxy, (&onion_name(name), 28480))
        .await
        .ok()?;
    let mut f = Framed::new(stream, FramingConfig::default());
    let out = kd_p2p::handshake(&mut f, &hello_at(0), ConnKind::Tor, &opts())
        .await
        .ok()?;
    Some((f, out.peer))
}

/// The node's `Peers` reply to our `GetPeers`.
async fn peers_of(f: &mut Framed<kd_p2p::PeerStream>) -> Vec<kd_p2p::message::PeerAddr> {
    send(f, Message::GetPeers).await;
    match read_until(f, |m| matches!(m, Message::Peers(_))).await {
        Some(Message::Peers(list)) => list,
        _ => panic!("no Peers reply"),
    }
}

/// The `Peers` reply of onion service `name` over a new Tor connection, polled until `want`
/// holds.
async fn wait_onion_reply(
    proxy: SocketAddr,
    name: char,
    what: &str,
    want: impl Fn(&[kd_p2p::message::PeerAddr]) -> bool,
) -> Vec<kd_p2p::message::PeerAddr> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if let Some((mut f, _)) = raw_onion_peer(proxy, name).await {
            let list = peers_of(&mut f).await;
            if want(&list) {
                return list;
            }
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// D140: a Tor-only network grows by itself. A (own onion service) dials B through Tor and
/// names its onion address in `Hello`; B verifies it with a feeler and relays it; C, which
/// knows only B, learns A's onion address from B's `Peers` reply, dials it through the proxy
/// and connects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn onion_addresses_spread_and_new_nodes_connect_over_tor() {
    let (proxy, services, log) = fake_tor_onions().await;
    // B only accepts connections (its outbound slots as if full): an outbound peer of B would
    // be its Dandelion++ stem relay, which `Peers` never names, so only a feeler verifies A.
    let b = start_onion_node('b', (proxy, &services), |c| {
        c.max_outbound = 0;
        c.max_tor_outbound = 0;
    })
    .await;
    let a = start_onion_node('a', (proxy, &services), |c| {
        c.max_outbound = 0;
        c.onion_peers = vec![onion_addr('b')];
    })
    .await;
    // B lists A only once a connection to A completed the handshake (its feeler).
    let a_onion = kd_p2p::message::PeerAddr::Anon(onion_addr('a'));
    let b_onion = kd_p2p::message::PeerAddr::Anon(onion_addr('b'));
    let list = wait_onion_reply(proxy, 'b', "B to relay A's onion address", |l| {
        l.contains(&a_onion)
    })
    .await;
    assert_eq!(
        list.first(),
        Some(&b_onion),
        "own onion address first: {list:?}"
    );
    // C knows only B; it has no onion service of its own.
    let mut cfg = config(vec![]);
    cfg.tor_proxy = Some(proxy);
    cfg.max_outbound = 0;
    cfg.onion_peers = vec![onion_addr('b')];
    let c = start_with(cfg).await;
    let host_a = onion_name('a');
    wait_until_async("C to connect to A through Tor", || async {
        c.handle
            .peers()
            .await
            .iter()
            .any(|p| p.ready && p.kind == ConnKind::Tor && p.remote.contains(&host_a))
    })
    .await;
    // C reached A through the proxy (B's feeler did too).
    let dials_of_a = log
        .lock()
        .expect("log")
        .iter()
        .filter(|h| **h == host_a)
        .count();
    assert!(dials_of_a >= 2, "{dials_of_a}");
    for n in [a, b, c] {
        n.net.shutdown().await;
    }
}

/// D140 (06 §6.8, D42): onion and clearnet addresses never share a reply. Over clearnet a node
/// sends no onion address (neither its own, in `Hello` or `Peers`, nor learned ones) and ignores
/// those it receives; over Tor it names its own onion address first, relays verified onion
/// addresses and, since it also accepts clearnet connections, no IP address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn onion_and_clearnet_addresses_never_share_a_reply() {
    let (proxy, services, log) = fake_tor_onions().await;
    // R: B's only clearnet peer, which offers an IP address and an onion address.
    let (mut rl, r_addr) = raw_listener().await;
    let x = TcpListener::bind("127.0.0.1:0").await.expect("x");
    let x_addr = peer_addr_of(x.local_addr().expect("x addr"));
    let z = onion_addr('z');
    let b = start_onion_node('b', (proxy, &services), |c| {
        c.peers = vec![r_addr];
        c.allow_private_addrs = true;
        c.max_outbound = 1;
        c.max_tor_outbound = 0;
    })
    .await;
    let mut r = raw_accept(&mut rl).await.expect("B dials R");
    read_until(&mut r, |m| matches!(m, Message::GetPeers))
        .await
        .expect("B asks R for addresses");
    send(
        &mut r,
        Message::Peers(vec![
            x_addr.clone(),
            kd_p2p::message::PeerAddr::Anon(z.clone()),
        ]),
    )
    .await;
    // A reaches B over Tor and becomes a verified onion address of B.
    let a = start_onion_node('a', (proxy, &services), |c| {
        c.max_outbound = 0;
        c.onion_peers = vec![onion_addr('b')];
    })
    .await;
    let a_onion = kd_p2p::message::PeerAddr::Anon(onion_addr('a'));
    let b_onion = kd_p2p::message::PeerAddr::Anon(onion_addr('b'));
    let z_onion = kd_p2p::message::PeerAddr::Anon(z.clone());
    let over_tor = wait_onion_reply(proxy, 'b', "B to relay A's onion address", |l| {
        l.contains(&a_onion)
    })
    .await;
    assert_eq!(over_tor.first(), Some(&b_onion), "{over_tor:?}");
    assert!(
        over_tor
            .iter()
            .all(|a| matches!(a, kd_p2p::message::PeerAddr::Anon(_))),
        "an IP address next to B's onion address: {over_tor:?}"
    );
    assert!(
        !over_tor.contains(&z_onion),
        "learned over clearnet: {over_tor:?}"
    );
    // Over clearnet: the IP address, no onion address, and no onion address in `Hello` (the
    // raw peer keeps whatever B sent by claiming a Tor connection locally).
    let t = Transport::new().expect("transport");
    let stream = t.connect(b.addr).await.expect("connect");
    let mut f = Framed::new(stream, FramingConfig::default());
    let out = kd_p2p::handshake(&mut f, &hello_at(0), ConnKind::Tor, &opts())
        .await
        .expect("hello");
    assert_eq!(
        out.peer.anon_address, None,
        "own onion address over clearnet"
    );
    let over_clearnet = peers_of(&mut f).await;
    assert!(over_clearnet.contains(&x_addr), "{over_clearnet:?}");
    assert!(
        !over_clearnet
            .iter()
            .any(|a| matches!(a, kd_p2p::message::PeerAddr::Anon(_))),
        "an onion address over clearnet: {over_clearnet:?}"
    );
    // Over Tor, `Hello` carries B's onion address.
    let (_, hello) = raw_onion_peer(proxy, 'b').await.expect("B over Tor");
    assert_eq!(hello.anon_address, Some(onion_addr('b')));
    // The onion address R sent over clearnet was neither dialled nor relayed (B's feelers had
    // time to try it).
    tokio::time::sleep(Duration::from_secs(1)).await;
    let host_z = onion_name('z');
    assert!(!log.lock().expect("log").contains(&host_z), "Z was dialled");
    drop(r);
    for n in [a, b] {
        n.net.shutdown().await;
    }
}

/// QA (docs/qa-network.md, N19): when the stem relay cannot take an own transaction (its
/// outgoing queue at the originator is full), the transaction must stay held and go out on
/// the stem later. Before, it left the held queue with its embargo armed, and the originator
/// was the first node to fluff it when the embargo expired, revealing the origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_own_transaction_the_stem_relay_cannot_take_is_held_not_fluffed() {
    let (mut rl, r_addr) = raw_listener().await;
    let mut cfg = config(vec![r_addr]);
    // R does not answer A's `Ping`s while it does not read.
    cfg.ping_interval = Duration::from_secs(3600);
    cfg.ping_timeout = Duration::from_secs(3600);
    let a = start_with(cfg).await;
    let mut r = raw_accept(&mut rl).await.expect("A dials R");
    wait_peers(&a, 1).await;
    a.mine(1);
    let (tx, w) = a.tx([96, 97]);
    let txid = ids::txid(&tx);
    // R stops reading and sends `Ping`s: A's reader queues a `Pong` for each until its
    // outgoing queue towards R is full and the reader waits, which stalls R's writes.
    let mut nonce = 0u64;
    loop {
        nonce += 1;
        let ping = Message::Ping(nonce).encode();
        match tokio::time::timeout(Duration::from_secs(5), r.write_frame(&ping)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => panic!("R's connection failed: {e}"),
            Err(_) => break,
        }
    }
    a.handle
        .submit_own_tx(&a.node, tx.clone(), w)
        .await
        .expect("own tx");
    // The embargo (1-2 s in tests) would have expired.
    tokio::time::sleep(Duration::from_secs(4)).await;
    {
        let n = a.node.lock().expect("lock");
        assert!(
            n.mempool().get(&txid).is_none(),
            "the originator fluffed its own transaction after a failed stem send"
        );
        assert!(
            n.stem_pool().get(&txid).is_some(),
            "still in the stem phase"
        );
    }
    // R reads again: the held transaction goes out on the stem.
    let m = read_until(
        &mut r,
        |m| matches!(m, Message::StemTx(t) if ids::txid(&t.tx) == txid),
    )
    .await;
    assert!(m.is_some(), "the held transaction was never sent to R");
    a.net.shutdown().await;
}

/// QA (docs/qa-network.md, N20): a transaction refused for a reason that depends on the
/// chain (here an anchor in a block the node does not have yet) is requested again when it
/// is announced after the tip changed. Before, the reject list kept it until 50 000 newer
/// refusals pushed it out, so the node did not take it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transaction_refused_before_a_tip_change_is_requested_again() {
    let a = start(vec![]).await;
    a.mine(1);
    // X has A's chain plus a block 2 that A does not have yet; the transaction is anchored
    // at that block.
    let mut x = node_with(Store::in_memory().expect("store"));
    {
        let n = a.node.lock().expect("lock");
        let tip = n.state().tip().id;
        let (h, b) = n.block_data(&tip).expect("read").expect("stored");
        let ws = n.block_witnesses(&tip).expect("read").expect("stored");
        x.submit_block(h, b, ws).expect("copy");
    }
    let t = x.state().tip().timestamp + 120;
    let (h, b, ws) = x.block_template([2; 52], t, vec![2]).expect("template");
    let h = solve_with(x.next_seed_id(), x.next_target(), h);
    x.submit_block(h.clone(), b.clone(), ws.clone())
        .expect("block 2");
    let (tx, w) = make_tx(3, 2, [98, 99], |t| {
        x.state().tx_statement(3, t).expect("statement").0
    });
    let txid = ids::txid(&tx);
    let inv = kd_p2p::message::TxInv {
        txid,
        wtxid: ids::wtxid(&tx, &w),
    };
    let t = || {
        Box::new(kd_p2p::message::TxWithWitness {
            tx: tx.clone(),
            witness: w.clone(),
        })
    };
    let requested = |m: &Message| matches!(m, Message::GetTx(v) if v.contains(&inv.wtxid));
    // P relays it while A is at height 1: refused (anchor out of window), without penalty.
    let mut p = raw_peer_at(a.addr, 1).await.expect("connect");
    let mut s = raw_peer_at(a.addr, 1).await.expect("connect");
    send(&mut p, Message::InvTx(vec![inv])).await;
    read_until(&mut p, requested)
        .await
        .expect("A requests the transaction");
    send(&mut p, Message::Tx(t())).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(a.node.lock().expect("lock").mempool().get(&txid).is_none());
    // Control: refused, it is not requested again at the same tip.
    send(&mut s, Message::InvTx(vec![inv])).await;
    let got = collect(&mut s, Duration::from_secs(2)).await;
    assert!(!got.iter().any(requested), "control: a refused transaction");
    // A raw peer answers no request, so under load it may lose one
    // `ban::TIMEOUT` (10) for an unanswered request; the anchor itself
    // must cost nothing.
    assert!(
        max_score(&a).await <= 10,
        "no penalty for the anchor beyond one request timeout"
    );
    // Block 2 arrives; once A announced its new tip, the transaction is valid there.
    a.node
        .lock()
        .expect("lock")
        .submit_block(h, b, ws)
        .expect("block 2 at A");
    a.handle.tip_changed();
    read_until(&mut s, |m| matches!(m, Message::CompactBlock(_)))
        .await
        .expect("A announces block 2");
    send(&mut s, Message::InvTx(vec![inv])).await;
    read_until(&mut s, requested)
        .await
        .expect("the transaction refused before the tip changed is never requested again");
    send(&mut s, Message::Tx(t())).await;
    wait_until("the transaction to be accepted", || {
        a.node.lock().expect("lock").mempool().get(&txid).is_some()
    })
    .await;
    drop(p);
    a.net.shutdown().await;
}

/// D201: an expired unknown parent is a local deep-fork refusal without points, including
/// previously unseen old ids. The ordinary young unknown-parent penalty is unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_unknown_parents_are_ignored_but_young_unknown_parents_are_scored() {
    let a = start(vec![]).await;
    let horizon = a
        .node
        .lock()
        .expect("lock")
        .state()
        .params()
        .reorg_horizon();
    for _ in 0..horizon + 3 {
        a.mine(1);
    }
    let mut header = {
        let node = a.node.lock().expect("lock");
        node.block_template([3; 52], node.state().tip().timestamp + 120, vec![3])
            .expect("template")
            .0
    };
    header.prev_id = [0xea; 48]; // never known or collected: the owner-approved old age class
    let young = header.clone();
    header.height = 2;
    let old_id = ids::block_id(&header);
    let height = a.height();
    let mut old_peer = raw_peer_at(a.addr, height + 1).await.expect("old peer");
    read_until(&mut old_peer, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("old headers requested");
    send(&mut old_peer, Message::Headers(vec![header])).await;
    // This manager-handled request follows Headers on the same peer's event queue. Its
    // reply is a barrier, so a zero score cannot merely mean the header is still pending.
    send(&mut old_peer, Message::GetPeers).await;
    read_until(&mut old_peer, |m| matches!(m, Message::Peers(_)))
        .await
        .expect("old header handled");
    assert_eq!(max_score(&a).await, 0);
    assert!(!a.node.lock().expect("lock").has_block(&old_id));
    let mut young_peer = raw_peer_at(a.addr, height + 1).await.expect("young peer");
    read_until(&mut young_peer, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("young headers requested");
    send(&mut young_peer, Message::Headers(vec![young])).await;
    wait_until_async("young unknown-parent penalty", || async {
        max_score(&a).await >= 20
    })
    .await;
    assert_eq!(a.height(), height, "neither unchecked header was accepted");
    a.net.shutdown().await;
}

// ----- D380 / D381: the Tor zone carries stem transactions only; the plain proxy ----------

/// D380: a Tor-zone peer gets no block, header or fluff announcement, and its block, header
/// and witness requests are not served (dropped without penalty); the node's `Hello` there
/// claims no snapshot service. The node syncs from its clearnet peer meanwhile, although the
/// Tor-zone peer claims a far higher chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_tor_zone_carries_no_blocks() {
    let (proxy, services, _) = fake_tor_onions().await;
    let b = start(vec![]).await;
    b.mine(1);
    b.mine(2);
    let a = start_onion_node('a', (proxy, &services), |c| c.peers = vec![b.addr]).await;
    let t = Transport::new().expect("transport");
    let stream = t
        .connect_via_socks5(proxy, (&onion_name('a'), 28480))
        .await
        .expect("over Tor");
    let mut tor = Framed::new(stream, FramingConfig::default());
    let hello = kd_p2p::handshake(&mut tor, &hello_at(1000), ConnKind::Tor, &opts())
        .await
        .expect("handshake")
        .peer;
    assert!(hello.services.contains(Services::ONION));
    assert!(
        !hello.services.contains(Services::SNAPSHOT),
        "{:?}",
        hello.services
    );
    wait_same_tip(&[&a, &b], "A to sync from its clearnet peer").await;
    b.mine(3);
    wait_same_tip(&[&a, &b], "the next block over clearnet").await;
    // A's own transaction: stemmed to B (A's clearnet outbound peer), fluffed back.
    let (tx, w) = a.tx([96, 97]);
    let txid = a.handle.submit_own_tx(&a.node, tx, w).await.expect("tx");
    wait_until("the transaction to reach A's mempool", || {
        a.node.lock().expect("lock").mempool().get(&txid).is_some()
    })
    .await;
    let tip = a.tip();
    send(
        &mut tor,
        Message::GetHeaders {
            locator: vec![tip],
            stop: [0; 48],
        },
    )
    .await;
    send(&mut tor, Message::GetBlockData(vec![tip])).await;
    send(
        &mut tor,
        Message::GetWitness {
            block_id: tip,
            start: 0,
        },
    )
    .await;
    send(&mut tor, Message::GetTx(vec![txid])).await;
    let got = collect(&mut tor, Duration::from_secs(3)).await;
    let leaked: Vec<_> = got
        .iter()
        .filter(|m| !matches!(m, Message::Ping(_) | Message::Pong(_) | Message::Peers(_)))
        .filter(|m| !matches!(m, Message::GetPeers | Message::RpcEndpoint(..)))
        .map(Message::message_type)
        .collect();
    assert!(
        leaked.is_empty(),
        "sent on a Tor-zone connection: {leaked:?}"
    );
    assert!(
        !closed(&mut tor).await,
        "no penalty for a request of the other zone"
    );
    assert_eq!(max_score(&a).await, 0);
    for n in [a, b] {
        n.net.shutdown().await;
    }
}

/// D380: a stem transaction received over Tor continues Dandelion++ on clearnet: relayed
/// onward to the clearnet stem relay and fluffed to clearnet peers, never announced back
/// into the Tor zone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stem_transaction_from_the_tor_zone_is_fluffed_on_clearnet() {
    let (proxy, services, _) = fake_tor_onions().await;
    let (mut cl, c_addr) = raw_listener().await;
    let a = start_onion_node('a', (proxy, &services), |c| c.peers = vec![c_addr]).await;
    let mut c = raw_accept(&mut cl).await.expect("A dials C");
    let mut s = raw_peer_at(a.addr, 0).await.expect("inbound clearnet peer");
    a.mine(1);
    let (mut tor, _) = raw_onion_peer(proxy, 'a').await.expect("over Tor");
    wait_until_async("the Tor peer to be ready", || async {
        a.handle
            .peers()
            .await
            .iter()
            .any(|p| p.ready && p.kind == ConnKind::Tor)
    })
    .await;
    let (tx, witness) = a.tx([98, 99]);
    let txid = ids::txid(&tx);
    let stem = kd_p2p::message::TxWithWitness { tx, witness };
    send(&mut tor, Message::StemTx(Box::new(stem))).await;
    let ours = |m: &Message| match m {
        Message::InvTx(v) => v.iter().any(|i| i.txid == txid),
        Message::Tx(t) | Message::StemTx(t) => ids::txid(&t.tx) == txid,
        _ => false,
    };
    read_until(&mut c, ours)
        .await
        .expect("relayed onward to the clearnet stem relay");
    read_until(&mut s, |m| matches!(m, Message::InvTx(_)) && ours(m))
        .await
        .expect("fluffed on clearnet");
    let back = collect(&mut tor, Duration::from_secs(2)).await;
    assert!(!back.iter().any(ours), "announced into the Tor zone");
    a.net.shutdown().await;
}

/// D381: with `proxy`, outbound clearnet connections go through the plain SOCKS5 proxy and
/// stay in the clearnet zone (blocks flow); contradictory combinations are refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clearnet_connections_go_through_the_plain_proxy() {
    let b = start(vec![]).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("proxy");
    let proxy_addr = listener.local_addr().expect("addr");
    let tunnels = Arc::new(AtomicUsize::new(0));
    let proxy = tokio::spawn(socks5_proxy(listener, Arc::clone(&tunnels)));
    let mut cfg = config(vec![b.addr]);
    cfg.proxy = Some(proxy_addr);
    let a = start_with(cfg).await;
    wait_peers(&a, 1).await;
    assert!(
        tunnels.load(Ordering::SeqCst) >= 1,
        "dialled through the proxy"
    );
    let peers = a.handle.peers().await;
    assert!(
        peers.iter().all(|p| p.kind == ConnKind::Clearnet),
        "{peers:?}"
    );
    b.mine(1);
    wait_same_tip(&[&a, &b], "a block over the proxied connection").await;
    a.mine(2);
    wait_same_tip(&[&a, &b], "a block the other way").await;
    let node = || Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let mut bad = config(vec![]);
    bad.proxy = Some(proxy_addr);
    bad.tor_proxy = Some(proxy_addr);
    assert!(
        NetService::start(bad, node()).await.is_err(),
        "proxy = tor_proxy"
    );
    let mut bad = config(vec![]);
    bad.listen = None;
    bad.proxy = Some(proxy_addr);
    bad.tor_proxy = Some(SocketAddr::from(([127, 0, 0, 1], 9)));
    bad.tor_only = true;
    bad.tx_proxy_only = true;
    assert!(
        NetService::start(bad, node()).await.is_err(),
        "proxy with tor_only"
    );
    proxy.abort();
    a.net.shutdown().await;
    b.net.shutdown().await;
}
