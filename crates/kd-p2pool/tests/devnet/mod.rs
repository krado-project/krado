//! An in-process mock-PoW devnet for P2Pool tests: one `kd_node` daemon (mock transaction
//! crypto, mock proof of work) served over its real JSON-RPC, and pool instances connected
//! over the real overlay (TLS on localhost, clearnet as on a devnet).
#![allow(dead_code)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_consensus::params::{MAX_TARGET, Params};
use kd_consensus::state::{ConsensusCrypto, ProofVerifier};
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::tree::Compress;
use kd_core::types::{Proof, ProofDigest, WideDigest};
use kd_crypto::kdf::{Sha3Label, sha3_labeled_parts};
use kd_node::node::{NodeCore, PowHasher};
use kd_p2pool::ChainParams;
use kd_p2pool::main_rpc::MainRpc;
use kd_p2pool::net::{NetConfig, NetHandle, peer_addr};
use kd_p2pool::payout::Payout;
use kd_p2pool::pool::{Pool, PoolConfig, SharePow};
use kd_storage::Store;
use kd_stratum::source::BoxFuture;
use ruint::aliases::U256;

#[derive(Debug)]
pub struct Mock;

fn wide(parts: &[&[u8]]) -> WideDigest {
    let a = sha3_labeled_parts(Sha3Label::Node, parts);
    let b = sha3_labeled_parts(Sha3Label::Leaf, parts);
    let mut out = [0u8; 52];
    out[..48].copy_from_slice(&a);
    out[48..].copy_from_slice(&b[..4]);
    for c in out.chunks_exact_mut(4) {
        c[3] &= 0x3f;
    }
    out
}

fn proof_digest(parts: &[&[u8]]) -> ProofDigest {
    let w = wide(parts);
    let b = sha3_labeled_parts(Sha3Label::Leaf, &[&w]);
    let mut out = [0u8; 52];
    out[..48].copy_from_slice(&b);
    out[48..].copy_from_slice(&w[..4]);
    for c in out.chunks_exact_mut(4) {
        c[3] &= 0x3f;
    }
    out
}

impl Compress for Mock {
    fn h2(&self, l: &WideDigest, r: &WideDigest) -> WideDigest {
        wide(&[l, r])
    }
}

impl ConsensusCrypto for Mock {
    fn coinbase_cm(&self, pd: &WideDigest, value: u64, height: u64, index: u32) -> WideDigest {
        wide(&[
            b"cb",
            pd,
            &value.to_le_bytes(),
            &height.to_le_bytes(),
            &index.to_le_bytes(),
        ])
    }
    fn statement_hash(&self, s: &TxStatement) -> ProofDigest {
        let e: Vec<u8> = s
            .to_elements()
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect();
        proof_digest(&[b"stmt", &e])
    }
}

/// Accepts a transaction proof whose bytes are the mock statement hash (as `mempool_tx`
/// makes), and no epoch proof.
#[derive(Debug)]
pub struct NoProofs;

impl ProofVerifier for NoProofs {
    fn verify_tx(&self, s: &TxStatement, p: &Proof) -> bool {
        p.bytes == Mock.statement_hash(s).to_vec()
    }
    fn verify_epoch(&self, _: &ChainStatement, _: &Proof) -> bool {
        false
    }
}

/// The mock proof of work of the daemon and of the pools.
pub fn mock_pow(seed: &[u8; 32], blob: &[u8]) -> [u8; 32] {
    let h = sha3_labeled_parts(Sha3Label::Block, &[seed, blob]);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]);
    out
}

#[derive(Debug)]
pub struct MockPow;

impl PowHasher for MockPow {
    fn pow_hash(
        &self,
        seed: &[u8; 32],
        blob: &[u8],
    ) -> Result<[u8; 32], kd_node::node::PowUnavailable> {
        Ok(mock_pow(seed, blob))
    }
}

impl SharePow for MockPow {
    fn pow(&self, seed: [u8; 32], blob: Vec<u8>) -> BoxFuture<Option<[u8; 32]>> {
        Box::pin(async move { Some(mock_pow(&seed, &blob)) })
    }
}

/// A daemon serving its RPC on localhost: `(url, node, server handle)`.
pub async fn daemon(
    initial_target: U256,
) -> (
    String,
    Arc<Mutex<NodeCore<Mock, NoProofs, MockPow>>>,
    jsonrpsee::server::ServerHandle,
) {
    let params = Params {
        genesis_time: 1_800_000_000,
        initial_target,
        pow_limit: MAX_TARGET,
        ..Params::devnet()
    };
    let mut node = NodeCore::open(
        params,
        Mock,
        NoProofs,
        MockPow,
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("node");
    node.set_clock(|| 4_000_000_000);
    let node = Arc::new(Mutex::new(node));
    let (addr, handle) =
        kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), Arc::clone(&node))
            .await
            .expect("rpc");
    (format!("http://{addr}"), node, handle)
}

/// The in-process daemon of the tests.
pub type Daemon = Arc<Mutex<NodeCore<Mock, NoProofs, MockPow>>>;

/// Mines `n` main blocks on the first daemon (mock proof of work) and submits each to every
/// daemon of `nodes`, so that they share one chain.
pub fn mine_main(nodes: &[&Daemon], n: u64) {
    for _ in 0..n {
        let (mut header, body, ws, seed, target) = {
            let first = nodes[0].lock().expect("node");
            let h = first.state().tip().height + 1;
            let (header, body, ws) = first
                .block_template([5; 52], 1_800_000_000 + 120 * h, vec![])
                .expect("template");
            (
                header,
                body,
                ws,
                kd_pow::rx_key(&first.next_seed_id()),
                first.next_target(),
            )
        };
        while !kd_consensus::asert::meets_target(&mock_pow(&seed, &header.encode()), target) {
            header.nonce += 1;
        }
        for node in nodes {
            node.lock()
                .expect("node")
                .submit_block(header.clone(), body.clone(), ws.clone())
                .expect("block");
        }
    }
}

/// A 2→2 transaction anchored at the daemon's tip with nullifiers unique to `k` and the mock
/// proof, admitted to the daemon's mempool.
pub fn mempool_tx(node: &Daemon, k: u8) -> (kd_core::types::Tx, kd_core::types::Witness) {
    use kd_consensus::state::TX_SYSTEM_ID;
    use kd_core::types::{Output, Shape, Tx, Witness};
    let mut n = node.lock().expect("node");
    let h = n.state().tip().height;
    let out = Output {
        cm: wide(&[&[k], b"1"]),
        tag: [1; 8],
        enc_v: [2; 8],
        kem_ct: None,
    };
    let mut out2 = out.clone();
    out2.cm = wide(&[&[k], b"2"]);
    let tx = Tx {
        shape: Shape::TwoToTwo,
        fee_tier: 0,
        anchor: u8::try_from(h % 256).expect("u8"),
        nullifiers: vec![[k; 36], [k ^ 0x40; 36]],
        outputs: [out, out2],
    };
    let s = n.state().tx_statement(h + 1, &tx).expect("statement").0;
    let w = Witness {
        proofs: vec![Proof {
            system_id: TX_SYSTEM_ID,
            bytes: Mock.statement_hash(&s).to_vec(),
        }],
    };
    n.submit_tx(tx.clone(), w.clone(), 4_000_000_000)
        .expect("admitted");
    (tx, w)
}

/// Chain parameters for fast tests: `T_S = 1` (every share of one main block has the same
/// timestamp), a low minimum difficulty.
pub fn test_chain() -> ChainParams {
    ChainParams {
        t_s: 1,
        min_share_difficulty: 4,
        w_max: 200,
        ..ChainParams::devnet()
    }
}

pub struct PoolNode {
    pub pool: Arc<Pool>,
    pub net: NetHandle,
    pub runner: tokio::task::JoinHandle<()>,
    pub pd: [u8; 52],
}

/// A pool paying `pd`, connected to `peers`.
pub async fn pool_node(
    url: &str,
    params: ChainParams,
    pd: [u8; 52],
    peers: Vec<std::net::SocketAddr>,
    data_dir: Option<std::path::PathBuf>,
) -> PoolNode {
    pool_node_with(url, params, pd, peers, data_dir, |_, _| {}).await
}

/// [`pool_node`] with its pool and overlay settings adjusted by `tweak`.
pub async fn pool_node_with(
    url: &str,
    params: ChainParams,
    pd: [u8; 52],
    peers: Vec<std::net::SocketAddr>,
    data_dir: Option<std::path::PathBuf>,
    tweak: impl FnOnce(&mut PoolConfig, &mut NetConfig),
) -> PoolNode {
    let rpc = MainRpc::new(url, Duration::from_secs(30)).expect("rpc");
    let genesis = rpc.genesis_id().await.expect("genesis");
    let network_id = kd_p2p::network_id("devnet", &genesis);
    let mut cfg = PoolConfig::new(params, network_id);
    cfg.poll = Duration::from_millis(50);
    cfg.min_tx_age = 0;
    cfg.data_dir = data_dir;
    let mut net_cfg = NetConfig {
        listen: Some("127.0.0.1:0".parse().expect("addr")),
        allow_clearnet: true,
        peers: peers.into_iter().map(peer_addr).collect(),
        ban_by_address: false,
        rotate: None,
        dial_interval: Duration::from_millis(200),
        ..NetConfig::default()
    };
    tweak(&mut cfg, &mut net_cfg);
    let pool = Pool::new(cfg, rpc, Arc::new(MockPow), Payout::fixed(pd)).expect("pool");
    let runner = tokio::spawn(Arc::clone(&pool).run());
    let net = kd_p2pool::net::spawn(Arc::clone(&pool), net_cfg)
        .await
        .expect("overlay");
    PoolNode {
        pool,
        net,
        runner,
        pd,
    }
}

/// Solves the current job of `pool` with the mock proof of work and hands the hash to the pool
/// like the Stratum server would. Returns the pool's outcome.
pub async fn mine_one(pool: &Arc<Pool>, start: u64) -> Option<String> {
    let t = pool.current_template()?;
    mine_template(pool, &t, start).await
}

/// [`mine_one`] that also returns the id of the solved header (the share's id and, if it met
/// the main target, the block's).
pub async fn mine_one_id(pool: &Arc<Pool>, start: u64) -> Option<(String, [u8; 48])> {
    let t = pool.current_template()?;
    mine_template_id(pool, &t, start).await
}

/// Solves the job `t` of `pool` (e.g. a login's template) as [`mine_one`].
pub async fn mine_template(
    pool: &Arc<Pool>,
    t: &kd_stratum::job::Template,
    start: u64,
) -> Option<String> {
    mine_template_id(pool, t, start).await.map(|(o, _)| o)
}

/// [`mine_template`] that also returns the id of the solved header.
pub async fn mine_template_id(
    pool: &Arc<Pool>,
    t: &kd_stratum::job::Template,
    start: u64,
) -> Option<(String, [u8; 48])> {
    let mut nonce = start;
    loop {
        let blob = t.blob(
            0,
            (u32::try_from(nonce & 0xffff_ffff).unwrap_or(0)).to_le_bytes(),
        );
        let pow = mock_pow(&t.seed, &blob);
        if U256::from_le_bytes(pow) <= t.target {
            let id = kd_core::ids::block_id(&kd_core::types::Header::decode(&blob).ok()?);
            return pool.found_hash(t.id, blob, pow).await.ok().map(|o| (o, id));
        }
        nonce += 1;
        if nonce - start > 10_000_000 {
            return None;
        }
    }
}

/// Waits until `f` holds (up to `secs`).
pub async fn wait_for(secs: u64, mut f: impl FnMut() -> bool) -> bool {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    while tokio::time::Instant::now() < end {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    f()
}
