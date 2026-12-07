//! DoD 3, "every transaction proof is verified by every node", over the network: three
//! in-process nodes connected by the real TLS transport (`kd_node::net`), each verifying with
//! the real STARK verifier (`kd_circuit::StarkVerifier`, wrapped to count calls). Peers that
//! relay transactions with invalid proofs — a tampered proof, and a valid proof of another
//! statement — are banned, and the transactions are neither admitted nor relayed; a valid
//! real-proof transaction from a wallet reaches every node, is verified by each of them and is
//! mined.
#![allow(clippy::unwrap_used)]

mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{BURN, MockPow, NOW, cfg, params, with_mock_pow};
use kd_circuit::{StarkProver, StarkVerifier};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::state::ProofVerifier;
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::{BlockBody, Header, Proof, Tx, Witness};
use kd_node::net::{NetConfig, NetHandle, NetService};
use kd_node::node::{NodeCore, PowHasher};
use kd_p2p::message::{Message, MessageSizePolicy, TxInv, TxWithWitness};
use kd_p2p::{ConnKind, Framed, FramingConfig, HandshakeOptions, Hello, Services, Transport};
use kd_storage::Store;
use kd_wallet::build::PendingTx;
use kd_wallet::node::{ChainBlock, NodeClient};
use kd_wallet::{TransferRequest, Wallet, WalletError};

const COIN: u64 = 1_000_000_000_000;
const NETWORK_ID: [u8; 32] = [8; 32];
const WAIT: Duration = Duration::from_secs(60);

/// The real verifier, counting the transaction proofs it checks.
#[derive(Debug)]
struct Counting {
    inner: StarkVerifier,
    calls: Arc<AtomicUsize>,
}

impl ProofVerifier for Counting {
    fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.verify_tx(s, proof)
    }
    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
        self.inner.verify_epoch(s, proof)
    }
}

type RealNode = Arc<Mutex<NodeCore<PoseidonCrypto, Counting, MockPow>>>;

struct TestNode {
    node: RealNode,
    net: NetService,
    handle: NetHandle,
    addr: SocketAddr,
    verified: Arc<AtomicUsize>,
}

fn real_node() -> (RealNode, Arc<AtomicUsize>) {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut n = NodeCore::open(
        params(),
        PoseidonCrypto,
        Counting {
            inner: StarkVerifier::new(),
            calls: Arc::clone(&calls),
        },
        MockPow,
        Store::in_memory().unwrap(),
        common::GENESIS_BTC,
    )
    .unwrap();
    n.set_clock(|| NOW);
    (Arc::new(Mutex::new(n)), calls)
}

async fn start(node: RealNode, verified: Arc<AtomicUsize>, peers: Vec<SocketAddr>) -> TestNode {
    let mut c = NetConfig::new(NETWORK_ID);
    // Every node syncs from genesis here (snapshot sync: kd-node/tests/snapshot_sync.rs).
    c.snapshot_sync = false;
    c.listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    c.peers = peers;
    c.tick = Duration::from_millis(50);
    c.request_timeout = Duration::from_secs(5);
    c.reconnect_base = Duration::from_millis(100);
    c.dandelion.embargo_min_secs = 1;
    c.dandelion.embargo_jitter_secs = 1;
    let net = NetService::start(c, Arc::clone(&node)).await.unwrap();
    let handle = net.handle();
    let addr = handle.local_addr().unwrap();
    TestNode {
        node,
        net,
        handle,
        addr,
        verified,
    }
}

impl TestNode {
    fn tip(&self) -> kd_core::ids::Id {
        self.node.lock().unwrap().state().tip().id
    }
    fn calls(&self) -> usize {
        self.verified.load(Ordering::SeqCst)
    }
    fn has(&self, txid: &kd_core::ids::Id) -> bool {
        let n = self.node.lock().unwrap();
        n.mempool().get(txid).is_some() || n.stem_pool().get(txid).is_some()
    }
    fn mined(&self, txid: &kd_core::ids::Id) -> bool {
        let n = self.node.lock().unwrap();
        let r = n.store().read().unwrap();
        r.tx_location(txid).unwrap().is_some()
    }
    async fn ready_peers(&self) -> usize {
        self.handle.peers().await.iter().filter(|p| p.ready).count()
    }
}

fn mine(node: &RealNode, pd: [u8; 52], count: usize) {
    for _ in 0..count {
        let mut n = node.lock().unwrap();
        let t = n.state().tip().timestamp + 120;
        let (mut h, b, w) = n.block_template(pd, t, vec![]).unwrap();
        let seed = n.next_seed_id();
        let target = n.next_target();
        while !kd_consensus::asert::meets_target(
            &MockPow
                .pow_hash(&kd_pow::rx_key(&seed), &h.encode())
                .expect("mock"),
            target,
        ) {
            h.nonce += 1;
        }
        n.submit_block(h, b, w).unwrap();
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

/// Wallet access to a node, in process.
#[derive(Clone, Debug)]
struct Client(RealNode);

impl NodeClient for Client {
    fn tip(&self) -> kd_wallet::Result<(u64, kd_core::ids::Id)> {
        let n = self.0.lock().unwrap();
        Ok((n.state().tip().height, n.state().tip().id))
    }

    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        let n = self.0.lock().unwrap();
        let r = n.store().read().unwrap();
        let mut out = Vec::new();
        for h in from..from + count {
            let Some(id) = r.main_at(h).unwrap() else {
                break;
            };
            let header = Header::decode(&r.header(&id).unwrap().unwrap()).unwrap();
            let body = BlockBody::decode(&r.block_data(&id).unwrap().unwrap()).unwrap();
            out.push(ChainBlock {
                height: h,
                id,
                header,
                body,
                verified: n.is_verified(&id),
                sigma: r
                    .sigma(h)
                    .unwrap()
                    .map(|b| kd_consensus::sigma::StateVector::decode(&b).unwrap()),
            });
        }
        Ok(out)
    }

    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        let n = self.0.lock().unwrap();
        n.state()
            .f_min_at(height)
            .ok_or_else(|| WalletError::Node("outside window".into()))
    }

    fn send_raw_transaction(&self, _: &Tx, _: &Witness) -> kd_wallet::Result<kd_core::ids::Id> {
        // The test broadcasts through the network service instead.
        Err(WalletError::Node("not used".into()))
    }

    fn mempool(&self) -> kd_wallet::Result<Vec<Tx>> {
        let n = self.0.lock().unwrap();
        Ok(n.mempool()
            .select(u64::MAX)
            .into_iter()
            .map(|e| e.tx.clone())
            .collect())
    }
}

fn real_wallet(node: &RealNode) -> Wallet {
    let mut c = cfg();
    c.allow_insecure_prover = false;
    let (mut w, _) =
        Wallet::create(None, "", c, Box::new(Client(node.clone())), "", Some(0)).unwrap();
    w.set_prover(Box::new(StarkProver::new()));
    w.set_verifier(Box::new(StarkVerifier::new()));
    with_mock_pow(w)
}

fn req(dest: &str, amount: u64) -> TransferRequest {
    TransferRequest {
        destination: dest.to_string(),
        amount,
        tier: 0,
        inputs: None,
    }
}

/// A raw (test-controlled) peer connected to `addr`.
async fn raw_peer(addr: SocketAddr) -> Framed<kd_p2p::PeerStream> {
    let t = Transport::new().unwrap();
    let stream = t.connect(addr).await.unwrap();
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
        .unwrap();
    f
}

/// Announce `tx` from a raw peer, answer the node's `GetTx` with it, and return whether the
/// node then closed the connection.
async fn relay_and_expect_ban(f: &mut Framed<kd_p2p::PeerStream>, tx: &Tx, w: &Witness) -> bool {
    let inv = TxInv {
        txid: kd_core::ids::txid(tx),
        wtxid: kd_core::ids::wtxid(tx, w),
    };
    f.write_frame(&Message::InvTx(vec![inv]).encode())
        .await
        .unwrap();
    // Wait for the request (other traffic, e.g. pings, is skipped).
    let requested = tokio::time::timeout(WAIT, async {
        loop {
            let frame = f.read_frame_with(&MessageSizePolicy).await.ok()?;
            if let Ok(Message::GetTx(v)) = Message::decode(&frame)
                && v.contains(&inv.wtxid)
            {
                return Some(());
            }
        }
    })
    .await;
    assert!(
        matches!(requested, Ok(Some(()))),
        "the node requests the announced transaction"
    );
    let msg = Message::Tx(Box::new(TxWithWitness {
        tx: tx.clone(),
        witness: w.clone(),
    }));
    f.write_frame(&msg.encode()).await.unwrap();
    tokio::time::timeout(WAIT, async { while f.read_frame().await.is_ok() {} })
        .await
        .is_ok()
}

async fn banned(n: &TestNode, ip: IpAddr) -> bool {
    tokio::time::timeout(WAIT, async {
        while !n.handle.is_banned(ip).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

fn build(w: &mut Wallet, dest: &str, amount: u64) -> PendingTx {
    tokio::task::block_in_place(|| {
        w.sync().unwrap();
        w.build_transfer(&req(dest, amount)).unwrap()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn every_node_verifies_every_proof_over_the_network() {
    // A has the money; B is the hub (A and C dial it); C mines the payment.
    let (na, ca) = real_node();
    let (nb, cb) = real_node();
    let (nc, cc) = real_node();
    let mut payer = real_wallet(&na);
    let mut payee = real_wallet(&nc);
    mine(&na, payer.subaddress_pd(0).unwrap(), 90);
    let b = start(nb, cb, vec![]).await;
    let a = start(na, ca, vec![b.addr]).await;
    let c = start(nc, cc, vec![b.addr]).await;
    let deadline = tokio::time::Instant::now() + WAIT;
    while b.ready_peers().await < 2 {
        assert!(tokio::time::Instant::now() < deadline, "B's peers");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    wait_until("B and C to sync A's chain", || {
        a.tip() == b.tip() && b.tip() == c.tip()
    })
    .await;

    // A valid payment (p1) and a second, never broadcast one (p2) whose proof is reused.
    let dest = payee.address(1).unwrap();
    let p1 = build(&mut payer, &dest, 3 * COIN);
    let p2 = build(&mut payer, &dest, 5 * COIN);
    assert_ne!(p1.txid, p2.txid);
    let localhost = IpAddr::from([127, 0, 0, 1]);

    // 1. B receives p2 with a tampered proof byte from a raw peer.
    let mut tampered = p2.witness.clone();
    let mid = tampered.proofs[0].bytes.len() / 2;
    tampered.proofs[0].bytes[mid] ^= 0x01;
    let before = (a.calls(), b.calls(), c.calls());
    let mut r1 = raw_peer(b.addr).await;
    assert!(
        relay_and_expect_ban(&mut r1, &p2.tx, &tampered).await,
        "B disconnects the peer that sent a tampered proof"
    );
    assert!(banned(&b, localhost).await, "and bans it");
    assert!(b.calls() > before.1, "B verified the proof");
    // 2. C receives p2 carrying p1's (valid) proof: a proof of another statement.
    let mut r2 = raw_peer(c.addr).await;
    assert!(
        relay_and_expect_ban(&mut r2, &p2.tx, &p1.witness).await,
        "C disconnects the peer that sent a proof of another statement"
    );
    assert!(banned(&c, localhost).await, "and bans it");
    assert!(c.calls() > before.2, "C verified the proof");
    // Neither copy was admitted or relayed: A never saw a transaction to verify.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(
        a.calls(),
        before.0,
        "an invalid transaction was relayed to A"
    );
    for n in [&a, &b, &c] {
        assert!(!n.has(&p2.txid), "invalid transaction admitted");
    }
    // The honest connections are untouched.
    assert_eq!(b.ready_peers().await, 2);

    // 3. The valid payment from A's wallet reaches every node, each verifying it.
    let before = (a.calls(), b.calls(), c.calls());
    let txid = a
        .handle
        .submit_own_tx(&a.node, p1.tx.clone(), p1.witness.clone())
        .await
        .unwrap();
    assert_eq!(txid, p1.txid);
    wait_until("the payment to reach B and C", || {
        b.node.lock().unwrap().mempool().get(&txid).is_some()
            && c.node.lock().unwrap().mempool().get(&txid).is_some()
    })
    .await;
    assert!(a.calls() > before.0, "A verified its own transaction");
    assert!(b.calls() > before.1, "B verified the relayed transaction");
    assert!(c.calls() > before.2, "C verified the relayed transaction");

    // 4. C mines it; every node connects the block and agrees. The proof is not verified a
    //    second time: each node verified it against the same statement when it admitted the
    //    payment to its mempool (step 3), and the block carries the same transaction and
    //    witness (node audit 2026-11-15 L4).
    let before = (a.calls(), b.calls(), c.calls());
    tokio::task::block_in_place(|| mine(&c.node, BURN, 1));
    c.handle.tip_changed();
    wait_until("C's block to reach A and B", || {
        a.tip() == c.tip() && b.tip() == c.tip()
    })
    .await;
    for n in [&a, &b, &c] {
        assert!(n.mined(&txid));
    }
    assert_eq!(
        (a.calls(), b.calls(), c.calls()),
        before,
        "a proof verified for the mempool was verified again when its block connected"
    );
    wait_until("the mempools to drop the mined payment", || {
        [&a, &b, &c]
            .iter()
            .all(|n| n.node.lock().unwrap().mempool().is_empty())
    })
    .await;
    tokio::task::block_in_place(|| payee.sync().unwrap());
    assert_eq!(payee.balance().unwrap().total, u128::from(3 * COIN));
    for n in [a, b, c] {
        n.net.shutdown().await;
    }
}
