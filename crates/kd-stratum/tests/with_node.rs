//! End to end with an in-process daemon (real `kd_node` RPC, real light-mode RandomX
//! verification on the devnet target; mock transaction crypto): shares mined through the
//! bridge become blocks on the node, paying `--miner-pd`, and the bridge follows the tip.
//! The ignored test runs against a separately started `kradod --network devnet`.

mod common;
use common::*;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use jsonrpsee::core::client::ClientT;
use jsonrpsee::rpc_params;
use jsonrpsee_http_client::HttpClientBuilder;
use kd_consensus::params::{MAX_TARGET, Params};
use kd_consensus::state::{ConsensusCrypto, ProofVerifier};
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::tree::Compress;
use kd_core::types::{BlockBody, Digest, Proof, ProofDigest, WideDigest};
use kd_crypto::kdf::{Sha3Label, sha3_labeled_parts};
use kd_node::node::NodeCore;
use kd_node::pow::RandomxVerifier;
use kd_storage::Store;
use kd_stratum::vardiff::VardiffConfig;
use kd_stratum::{Config, Stratum, StratumStats};
use ruint::aliases::U256;
use serde_json::{Value, json};

#[derive(Debug)]
struct Mock;

fn wide(parts: &[&[u8]]) -> WideDigest {
    let a = sha3_labeled_parts(Sha3Label::Node, parts);
    let b = sha3_labeled_parts(Sha3Label::Leaf, parts);
    let mut out = [0u8; 40];
    out[..32].copy_from_slice(&a);
    out[32..].copy_from_slice(&b[..8]);
    for c in out.chunks_exact_mut(4) {
        c[3] &= 0x3f;
    }
    out
}

/// A canonical 48-byte mock proof digest.
fn proof_digest(parts: &[&[u8]]) -> ProofDigest {
    let w = wide(parts);
    let b = sha3_labeled_parts(Sha3Label::Leaf, &[&w]);
    let mut out = [0u8; 48];
    out[..40].copy_from_slice(&w);
    out[40..].copy_from_slice(&b[..8]);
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
    fn coinbase_cm(&self, pd: &Digest, value: u64, height: u64, index: u32) -> WideDigest {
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

#[derive(Debug)]
struct NoProofs;

impl ProofVerifier for NoProofs {
    fn verify_tx(&self, _: &TxStatement, _: &Proof) -> bool {
        false
    }
    fn verify_epoch(&self, _: &ChainStatement, _: &Proof) -> bool {
        false
    }
}

const PD: [u8; 32] = [5; 32];

fn config(daemon: String) -> Config {
    let mut c = Config::new(PD);
    c.bind = "127.0.0.1:0".parse().expect("bind");
    c.daemon = daemon;
    c.vardiff = VardiffConfig {
        start: 1,
        min: 1,
        max: u64::MAX,
        share_time: Duration::from_secs(30),
        retarget: Duration::from_secs(3600),
    };
    c.max_submits_per_sec = 1000;
    c.poll = Duration::from_millis(50);
    c.verify_threads = 2;
    c
}

async fn height(daemon: &str) -> u64 {
    let client = HttpClientBuilder::default().build(daemon).expect("client");
    let info: Value = client
        .request("get_info", rpc_params![])
        .await
        .expect("info");
    info["height"].as_u64().expect("height")
}

/// Mine shares on the pushed jobs until the daemon's tip reaches `target`; returns the number
/// of shares sent.
async fn mine_until(c: &mut Client, daemon: &str, mut job: Value, target: u64) -> u64 {
    let vm = vm(job["seed_hash"].as_str().expect("seed"));
    let mut shares = 0;
    let mut next = 0u32;
    while height(daemon).await < target {
        let (n, nonce, result, _) = mine(&vm, &job, next);
        next = n.wrapping_add(1);
        let r = c.submit(&job, &nonce, &result).await;
        shares += 1;
        if r["error"]["message"] == "Block expired" || r["error"]["message"] == "Invalid job id" {
            // A block was found and the tip moved, or (a slow light-mode miner on a loaded
            // machine) newer templates pushed the job out of the session's window: take the
            // newest job.
            job = c.next_job().await;
            next = 0;
            continue;
        }
        assert_eq!(r["result"]["status"], "OK", "{r}");
        assert!(shares < 10_000, "no block after {shares} shares");
    }
    shares
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn blocks_mined_through_the_bridge_reach_the_node() {
    // Test-only trivial target (1 in 16 hashes, no cap): the shares are mined with
    // light-mode RandomX in the test process, which the devnet difficulty (D118) would slow
    // down a hundredfold.
    let params = Params {
        genesis_time: 1_800_000_000,
        initial_target: U256::MAX >> 4,
        pow_limit: MAX_TARGET,
        ..Params::devnet()
    };
    let mut node = NodeCore::open(
        params,
        Mock,
        NoProofs,
        RandomxVerifier::new(),
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("node");
    node.set_clock(|| 4_000_000_000);
    let node = Arc::new(Mutex::new(node));
    let (raddr, _rpc) = kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), node)
        .await
        .expect("rpc");
    let bridge = Stratum::start(config(format!("http://{raddr}")))
        .await
        .expect("bridge");

    let (mut c, job) = login_when_ready(bridge.local_addr()).await;
    assert_eq!(job["height"], 1);
    // Devnet target 2^252: the share target is capped there, about 1 share in 16 is a block.
    let url = format!("http://{raddr}");
    let shares = mine_until(&mut c, &url, job, 2).await;
    assert!(shares >= 2);
    assert!(StratumStats::get(&bridge.stats().blocks_accepted) >= 2);

    let client = HttpClientBuilder::default()
        .build(format!("http://{raddr}"))
        .expect("client");
    let info: Value = client
        .request("get_info", rpc_params![])
        .await
        .expect("info");
    assert!(info["height"].as_u64().expect("height") >= 2, "{info}");
    let blocks: Value = client
        .request("get_blocks", rpc_params![json!({"from": 1, "count": 2})])
        .await
        .expect("blocks");
    for b in blocks.as_array().expect("array") {
        let body = BlockBody::decode(&hex::decode(b["body"].as_str().expect("body")).expect("hex"))
            .expect("body");
        assert!(!body.coinbase.outputs.is_empty());
        assert!(body.coinbase.outputs.iter().all(|o| o.pd == PD));
    }
    // The bridge follows the tip: a job for the next height arrives.
    let h = info["height"].as_u64().expect("height");
    c.job_where(|j| j["height"].as_u64() == Some(h + 1)).await;
}

/// Against a running devnet daemon:
/// `KD_STRATUM_DAEMON=http://127.0.0.1:38481 KD_STRATUM_MINER_PD=<pd> cargo test -p kd-stratum
/// --release -- --ignored real_daemon`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs a running kradod --network devnet (KD_STRATUM_DAEMON, KD_STRATUM_MINER_PD)"]
async fn real_daemon() {
    let daemon = std::env::var("KD_STRATUM_DAEMON").expect("KD_STRATUM_DAEMON");
    let pd_hex = std::env::var("KD_STRATUM_MINER_PD").expect("KD_STRATUM_MINER_PD");
    let pd = <[u8; 32]>::try_from(hex::decode(pd_hex).expect("hex").as_slice()).expect("32");
    let mut cfg = config(daemon.clone());
    cfg.miner_pd = pd;
    let bridge = Stratum::start(cfg).await.expect("bridge");
    let (mut c, job) = login_when_ready(bridge.local_addr()).await;
    let start = job["height"].as_u64().expect("height");
    mine_until(&mut c, &daemon, job, start + 2).await;
    assert!(StratumStats::get(&bridge.stats().blocks_accepted) >= 1);
}
