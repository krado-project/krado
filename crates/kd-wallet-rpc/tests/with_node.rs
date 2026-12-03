//! `kd-wallet-rpc` against a node over HTTP: an in-process `NodeCore` (Poseidon hashing, the
//! statement-hash mock prover / verifier, SHA3 mock PoW) behind the daemon's JSON-RPC, the
//! wallet served with bearer-token authentication. Exercises balance, address, transfer,
//! refresh and history. The same flow with real processes and real proofs is in
//! `crates/kd-node/tests/devnet_processes.rs` (ignored, heavy).
#![allow(clippy::unwrap_used)]

use std::sync::{Arc, Mutex};

use jsonrpsee::core::client::ClientT;
use jsonrpsee::rpc_params;
use jsonrpsee_http_client::{HeaderMap, HeaderValue, HttpClient, HttpClientBuilder};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_crypto::address::Network;
use kd_crypto::kdf::{Sha3Label, sha3_labeled_parts};
use kd_node::node::{NodeCore, PowHasher};
use kd_storage::Store;
use kd_wallet::{MockVerifier, RpcNode, Wallet, WalletConfig};
use kd_wallet_rpc::RpcAuth;
use serde_json::{Value, json};

const COIN: u64 = 1_000_000_000_000;
const NOW: u64 = 4_000_000_000;

#[derive(Debug)]
struct MockPow;
impl PowHasher for MockPow {
    fn pow_hash(
        &self,
        seed: &[u8; 32],
        blob: &[u8],
    ) -> Result<[u8; 32], kd_node::node::PowUnavailable> {
        Ok(sha3_labeled_parts(Sha3Label::Block, &[seed, blob]))
    }
}
impl kd_wallet::pow::PowHasher for MockPow {
    fn pow_hash(&self, seed: &[u8; 32], blob: &[u8]) -> [u8; 32] {
        sha3_labeled_parts(Sha3Label::Block, &[seed, blob])
    }
}

type Shared = Arc<Mutex<NodeCore<PoseidonCrypto, MockVerifier, MockPow>>>;

fn params() -> Params {
    Params {
        genesis_time: 1_800_000_000,
        ..Params::devnet()
    }
}

fn cfg() -> WalletConfig {
    let mut c = WalletConfig::new(params(), Network::Testnet, [9; 32]);
    c.allow_insecure_prover = true;
    c.verify_pow = false;
    c
}

fn new_node() -> Shared {
    let mut n = NodeCore::open(
        params(),
        PoseidonCrypto,
        MockVerifier,
        MockPow,
        Store::in_memory().unwrap(),
        [9; 32],
    )
    .unwrap();
    n.set_clock(|| NOW);
    Arc::new(Mutex::new(n))
}

fn mine(node: &Shared, pd: [u8; 32], count: usize) {
    for _ in 0..count {
        let mut n = node.lock().unwrap();
        let t = n.state().tip().timestamp + 120;
        let (mut h, b, w) = n.block_template(pd, t, vec![]).unwrap();
        let seed = n.next_seed_id();
        let target = n.next_target();
        while !kd_consensus::asert::meets_target(
            &MockPow.pow_hash(&seed, &h.encode()).expect("mock"),
            target,
        ) {
            h.nonce += 1;
        }
        n.submit_block(h, b, w).unwrap();
    }
}

fn coinbase_total(node: &Shared, pd: &[u8; 32]) -> u128 {
    let n = node.lock().unwrap();
    let r = n.store().read().unwrap();
    let mut total = 0u128;
    for h in 0..=n.state().tip().height {
        let id = r.main_at(h).unwrap().unwrap();
        let body = kd_core::types::BlockBody::decode(&r.block_data(&id).unwrap().unwrap()).unwrap();
        total += body
            .coinbase
            .outputs
            .iter()
            .filter(|o| &o.pd == pd)
            .map(|o| u128::from(o.value))
            .sum::<u128>();
    }
    total
}

fn wallet(url: &str) -> Wallet {
    let (mut w, _) = Wallet::create(
        None,
        "",
        cfg(),
        Box::new(RpcNode::new(url).unwrap()),
        "",
        Some(0),
    )
    .unwrap();
    w.set_pow_hasher(Some(Box::new(MockPow)));
    w.set_clock(|| NOW);
    w
}

fn client(url: &str, auth: Option<&str>) -> HttpClient {
    let mut h = HeaderMap::new();
    if let Some(a) = auth {
        h.insert("authorization", HeaderValue::from_str(a).unwrap());
    }
    HttpClientBuilder::default()
        .set_headers(h)
        .build(url)
        .unwrap()
}

fn amount(v: &Value) -> u128 {
    v.as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wallet_rpc_pays_through_a_node() {
    let node = new_node();
    let (addr, node_rpc) = kd_node::rpc::serve("127.0.0.1:0".parse().unwrap(), node.clone())
        .await
        .unwrap();
    let node_url = format!("http://{addr}");
    let (a, mut b, pd_a) = {
        let u = node_url.clone();
        tokio::task::spawn_blocking(move || {
            let a = wallet(&u);
            let b = wallet(&u);
            let pd = a.subaddress_pd(0).unwrap();
            (a, b, pd)
        })
        .await
        .unwrap()
    };
    let addr_a = a.address(0).unwrap();
    let addr_b = b.address(0).unwrap();
    {
        let node = node.clone();
        tokio::task::spawn_blocking(move || mine(&node, pd_a, 75))
            .await
            .unwrap();
    }
    let token = RpcAuth::random_token().unwrap();
    let (waddr, wallet_rpc) =
        kd_wallet_rpc::serve("127.0.0.1:0".parse().unwrap(), a, token.clone())
            .await
            .unwrap();
    let url = format!("http://{waddr}");
    let c = client(&url, Some(&token.header_value()));

    // Unauthenticated: refused.
    let r: Result<Value, _> = client(&url, None)
        .request("get_balance", rpc_params![])
        .await;
    assert!(r.is_err());

    let v: Value = c.request("refresh", rpc_params![]).await.unwrap();
    assert_eq!(v["height"], 75);
    let v: Value = c.request("get_signer_status", rpc_params![]).await.unwrap();
    assert_eq!(v, json!({"owner_type": 0, "signer": null}));
    let v: Value = c.request("get_height", rpc_params![]).await.unwrap();
    assert_eq!(v["height"], 75);
    let mined = coinbase_total(&node, &pd_a);
    let v: Value = c.request("get_balance", rpc_params![]).await.unwrap();
    assert_eq!(amount(&v["balance"]), mined);
    let unlocked = amount(&v["unlocked_balance"]);
    assert!(unlocked > u128::from(5 * COIN) && unlocked < mined, "{v}");
    let v: Value = c
        .request("get_address", rpc_params![json!({"index": 0})])
        .await
        .unwrap();
    assert_eq!(v["address"], addr_a.as_str());
    let v: Value = c.request("create_address", rpc_params![]).await.unwrap();
    assert_eq!(v["index"], 1);

    // Pay B; the payment is mined and visible on both sides. The preview shows what the
    // signer will show (07 §7.14); the transfer answer has the summary of what was sent.
    let pv: Value = c
        .request(
            "preview_transfer",
            rpc_params![json!({"destination": addr_b, "amount": 5 * COIN, "tier": 1})],
        )
        .await
        .unwrap();
    let ps = &pv["summary"];
    assert_eq!(ps["txs"].as_array().unwrap().len(), 1, "{pv}");
    assert_eq!(ps["txs"][0]["payments"][0]["address"], addr_b.as_str());
    assert_eq!(
        amount(&ps["txs"][0]["payments"][0]["amount"]),
        u128::from(5 * COIN)
    );
    assert_eq!(ps["txs"][0]["tier"], 1);
    assert_eq!(amount(&ps["amount"]), u128::from(5 * COIN));
    assert_eq!(pv["first_contact"], true);
    for denied in [
        json!({"destination": addr_b, "amount": 5 * COIN, "tier": 1}),
        json!({"destination": addr_b, "amount": 4 * COIN, "tier": 1,
               "confirmation": pv["confirmation"]}),
    ] {
        let error = c
            .request::<Value, _>("transfer", rpc_params![denied])
            .await
            .unwrap_err();
        assert!(error.to_string().contains("confirmation"), "{error}");
    }
    assert!(node.lock().unwrap().mempool().is_empty());
    let approved = json!({"destination": addr_b, "amount": 5 * COIN, "tier": 1,
                          "confirmation": pv["confirmation"]});
    let v: Value = c
        .request("transfer", rpc_params![approved.clone()])
        .await
        .unwrap();
    let replay = c
        .request::<Value, _>("transfer", rpc_params![approved])
        .await
        .unwrap_err();
    assert!(replay.to_string().contains("confirmation"), "{replay}");
    let fee = v["fee"].as_u64().unwrap();
    assert_eq!(v["tier"], 1);
    assert_eq!(v["summary"], pv["summary"]);
    assert_eq!(amount(&ps["fee"]), u128::from(fee));
    assert_eq!(v["txid"].as_str().unwrap().len(), 64);
    assert_eq!(node.lock().unwrap().mempool().len(), 1);
    // Insufficient funds and a malformed destination are errors, not crashes.
    let r: Result<Value, _> = c
        .request(
            "transfer",
            rpc_params![json!({"destination": addr_b, "amount": u64::MAX})],
        )
        .await;
    assert!(r.is_err());
    let r: Result<Value, _> = c
        .request(
            "transfer",
            rpc_params![json!({"destination": "kdft1nonsense", "amount": 1})],
        )
        .await;
    assert!(r.is_err());
    // A tier outside 0..=3 / "auto" is a parameter error.
    for bad in [json!(4), json!("fast"), json!(-1)] {
        let r: Result<Value, _> = c
            .request(
                "transfer",
                rpc_params![json!({"destination": addr_b, "amount": 1, "tier": bad})],
            )
            .await;
        assert!(r.is_err());
    }
    {
        let node = node.clone();
        tokio::task::spawn_blocking(move || mine(&node, [0; 32], 11))
            .await
            .unwrap();
    }
    let v: Value = c.request("refresh", rpc_params![]).await.unwrap();
    assert_eq!(v["height"], 86);
    let v: Value = c.request("get_balance", rpc_params![]).await.unwrap();
    assert_eq!(
        amount(&v["balance"]),
        mined - u128::from(5 * COIN) - u128::from(fee)
    );
    let v: Value = c.request("get_transfers", rpc_params![]).await.unwrap();
    assert_eq!(v["out"].as_array().unwrap().len(), 1, "{v}");

    // A split payment (three quarters of about 17 spendable notes need two transactions),
    // then a consolidation of what is left.
    let v: Value = c.request("get_balance", rpc_params![]).await.unwrap();
    let big = u64::try_from(amount(&v["unlocked_balance"]) / 4 * 3).unwrap();
    let pv: Value = c
        .request(
            "preview_transfer",
            rpc_params![json!({"destination": addr_b, "amount": big, "tier": 0})],
        )
        .await
        .unwrap();
    assert_eq!(pv["summary"]["txs"].as_array().unwrap().len(), 2, "{pv}");
    let v: Value = c
        .request(
            "transfer_split",
            rpc_params![json!({"destination": addr_b, "amount": big, "tier": 0,
                               "confirmation": pv["confirmation"]})],
        )
        .await
        .unwrap();
    assert_eq!(v["txs"].as_array().unwrap().len(), 2, "{v}");
    assert_eq!(amount(&v["amount"]), u128::from(big));
    assert!(
        v["txs"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["txid"].as_str().is_some_and(|x| x.len() == 64))
    );
    let split_fee = amount(&v["fee"]);
    assert_eq!(v["summary"], pv["summary"]);
    assert_eq!(amount(&v["summary"]["fee"]), split_fee);
    let pv: Value = c
        .request(
            "preview_consolidate",
            rpc_params![json!({"max_txs": 1, "tier": 0})],
        )
        .await
        .unwrap();
    assert_eq!(pv["summary"]["txs"].as_array().unwrap().len(), 1, "{pv}");
    assert_eq!(pv["summary"]["txs"][0]["payments"], json!([]));
    let v: Value = c
        .request(
            "consolidate",
            rpc_params![json!({"max_txs": 1, "tier": 0, "confirmation": pv["confirmation"]})],
        )
        .await
        .unwrap();
    assert_eq!(v["summary"], pv["summary"]);
    assert_eq!(v["txs"].as_array().unwrap().len(), 1, "{v}");
    assert!(v["notes"].as_u64().unwrap() >= 2);
    let cons_fee = amount(&v["fee"]);
    assert_eq!(node.lock().unwrap().mempool().len(), 3);
    {
        let node = node.clone();
        tokio::task::spawn_blocking(move || mine(&node, [0; 32], 1))
            .await
            .unwrap();
    }
    c.request::<Value, _>("refresh", rpc_params![])
        .await
        .unwrap();
    let v: Value = c.request("get_balance", rpc_params![]).await.unwrap();
    assert_eq!(
        amount(&v["balance"]),
        mined - u128::from(5 * COIN) - u128::from(fee) - u128::from(big) - split_fee - cons_fee
    );
    let v: Value = c.request("get_transfers", rpc_params![]).await.unwrap();
    let out = v["out"].as_array().unwrap();
    assert_eq!(out.len(), 4, "{v}");
    assert_eq!(
        out.iter().filter(|t| t["self_transfer"] == true).count(),
        1,
        "{v}"
    );
    let b_balance = tokio::task::spawn_blocking(move || {
        b.sync().unwrap();
        b.balance().unwrap()
    })
    .await
    .unwrap();
    assert_eq!(b_balance.total, u128::from(5 * COIN) + u128::from(big));

    // D182: consolidation options, then sending everything (`sweep_all`). The change of the
    // transactions above becomes spendable after 10 confirmations.
    {
        let node = node.clone();
        tokio::task::spawn_blocking(move || mine(&node, [0; 32], 11))
            .await
            .unwrap();
    }
    c.request::<Value, _>("refresh", rpc_params![])
        .await
        .unwrap();
    let pv: Value = c
        .request(
            "preview_consolidate",
            rpc_params![json!({"all": true, "below": 1, "tier": 0})],
        )
        .await
        .unwrap();
    assert_eq!(pv["summary"]["txs"], json!([]), "no note worth less than 1");
    let discarded: Value = c
        .request(
            "discard_preview",
            rpc_params![json!({"confirmation": pv["confirmation"]})],
        )
        .await
        .unwrap();
    assert_eq!(discarded["discarded"], true);
    let e = c
        .request::<Value, _>(
            "preview_consolidate",
            rpc_params![json!({"all": true, "max_txs": 2})],
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("either max_txs or all"), "{e}");
    let pv: Value = c
        .request(
            "preview_consolidate",
            rpc_params![json!({"all": true, "tier": 0})],
        )
        .await
        .unwrap();
    assert!(!pv["summary"]["txs"].as_array().unwrap().is_empty(), "{pv}");
    let pv: Value = c
        .request(
            "preview_transfer",
            rpc_params![json!({"destination": addr_b, "amount": 0, "tier": 0})],
        )
        .await
        .unwrap();
    // A new maturity changes a sweep's breakdown during the build's sync. The token cannot
    // authorize the changed amount, even though the requested arguments are unchanged.
    let before = node.lock().unwrap().mempool().len();
    {
        let node = node.clone();
        tokio::task::spawn_blocking(move || mine(&node, [0; 32], 1))
            .await
            .unwrap();
    }
    let stale = c
        .request::<Value, _>(
            "sweep_all",
            rpc_params![
                json!({"destination": addr_b, "tier": 0, "confirmation": pv["confirmation"]})
            ],
        )
        .await
        .unwrap_err();
    assert!(
        stale.to_string().contains("review the new summary"),
        "{stale}"
    );
    assert_eq!(node.lock().unwrap().mempool().len(), before);
    let pv: Value = c
        .request(
            "preview_transfer",
            rpc_params![json!({"destination": addr_b, "amount": 0, "tier": 0})],
        )
        .await
        .unwrap();
    let everything = amount(&pv["max_amount_total"]);
    assert_eq!(amount(&pv["summary"]["amount"]), everything);
    let v: Value = c
        .request(
            "sweep_all",
            rpc_params![
                json!({"destination": addr_b, "tier": 0, "confirmation": pv["confirmation"]})
            ],
        )
        .await
        .unwrap();
    assert_eq!(amount(&v["amount"]), everything, "{v}");
    assert_eq!(v["summary"], pv["summary"]);
    assert_eq!(
        v["txs"].as_array().unwrap().len(),
        pv["summary"]["txs"].as_array().unwrap().len()
    );
    let e = c
        .request::<Value, _>(
            "transfer_split",
            rpc_params![json!({"destination": addr_b, "amount": 0})],
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("sweep_all"), "{e}");

    // D190: the deep scan of one channel (nothing beyond the window here), and its parameters.
    let v: Value = c
        .request("deep_scan", rpc_params![json!({"self": true})])
        .await
        .unwrap();
    assert_eq!(
        (v["channels"].as_u64(), v["found"].as_array().map(Vec::len)),
        (Some(1), Some(0)),
        "{v}"
    );
    assert_eq!(v["height"], Value::Null, "{v}");
    let v: Value = c
        .request("deep_scan", rpc_params![json!({"deposit": 0})])
        .await
        .unwrap();
    assert_eq!(v["channels"], 1, "{v}");
    let e = c
        .request::<Value, _>(
            "deep_scan",
            rpc_params![json!({"deposit": 0, "self": true})],
        )
        .await
        .unwrap_err();
    assert!(e.to_string().contains("exactly one"), "{e}");

    wallet_rpc.stop().unwrap();
    node_rpc.stop().unwrap();
}

/// An authorized account (owner type 1, 02 §2.8) behind the wallet RPC: `transfer` is signed by
/// its software signer, and `get_signer_status` shows the high-water mark advance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authorized_wallet_rpc_signs_transfers() {
    let node = new_node();
    let (addr, node_rpc) = kd_node::rpc::serve("127.0.0.1:0".parse().unwrap(), node.clone())
        .await
        .unwrap();
    let node_url = format!("http://{addr}");
    let (a, addr_b, pd_a) = {
        let u = node_url.clone();
        tokio::task::spawn_blocking(move || {
            let (mut a, _) = Wallet::create_authorized(
                None,
                "",
                cfg(),
                Box::new(RpcNode::new(&u).unwrap()),
                "",
                Some(0),
                0,
                3,
            )
            .unwrap();
            a.set_pow_hasher(Some(Box::new(MockPow)));
            a.set_clock(|| NOW);
            let pd = a.subaddress_pd(0).unwrap();
            (a, wallet(&u).address(0).unwrap(), pd)
        })
        .await
        .unwrap()
    };
    {
        let node = node.clone();
        tokio::task::spawn_blocking(move || mine(&node, pd_a, 75))
            .await
            .unwrap();
    }
    let token = RpcAuth::random_token().unwrap();
    let (waddr, wallet_rpc) =
        kd_wallet_rpc::serve("127.0.0.1:0".parse().unwrap(), a, token.clone())
            .await
            .unwrap();
    let c = client(&format!("http://{waddr}"), Some(&token.header_value()));
    let v: Value = c.request("get_signer_status", rpc_params![]).await.unwrap();
    assert_eq!(
        v,
        json!({"owner_type": 1, "height": 3, "next_leaf": 0, "remaining": 8, "low": true})
    );
    c.request::<Value, _>("refresh", rpc_params![])
        .await
        .unwrap();
    let denied = c
        .request::<Value, _>(
            "transfer",
            rpc_params![json!({"destination": addr_b, "amount": COIN})],
        )
        .await
        .unwrap_err();
    assert!(denied.to_string().contains("confirmation"), "{denied}");
    let signer: Value = c.request("get_signer_status", rpc_params![]).await.unwrap();
    assert_eq!(signer["next_leaf"], 0);
    let pv: Value = c
        .request(
            "preview_transfer",
            rpc_params![json!({"destination": addr_b, "amount": COIN})],
        )
        .await
        .unwrap();
    let v: Value = c
        .request(
            "transfer",
            rpc_params![
                json!({"destination": addr_b, "amount": COIN, "confirmation": pv["confirmation"]})
            ],
        )
        .await
        .unwrap();
    assert_eq!(v["txid"].as_str().unwrap().len(), 64);
    // What the signer showed is what the preview showed.
    assert_eq!(v["summary"], pv["summary"]);
    assert_eq!(amount(&v["summary"]["amount"]), u128::from(COIN));
    assert_eq!(node.lock().unwrap().mempool().len(), 1);
    let v: Value = c.request("get_signer_status", rpc_params![]).await.unwrap();
    assert_eq!(v["next_leaf"], 1);
    assert_eq!(v["remaining"], 7);
    wallet_rpc.stop().unwrap();
    node_rpc.stop().unwrap();
}
