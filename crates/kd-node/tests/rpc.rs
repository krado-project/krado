//! JSON-RPC end-to-end test over HTTP with the mock node.

mod common;
use common::*;

use std::sync::{Arc, Mutex};

use jsonrpsee::core::client::ClientT;
use jsonrpsee::rpc_params;
use jsonrpsee_http_client::HttpClientBuilder;
use kd_core::types::{BlockBody, Header};
use kd_storage::Store;
use ruint::aliases::U256;
use serde_json::{Value, json};

fn hex32(v: &Value) -> [u8; 32] {
    <[u8; 32]>::try_from(
        hex::decode(v.as_str().expect("str"))
            .expect("hex")
            .as_slice(),
    )
    .expect("32")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mine_and_query_over_rpc() {
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), node.clone())
        .await
        .expect("serve");
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");

    let info: Value = client
        .request("get_info", rpc_params![])
        .await
        .expect("info");
    assert_eq!(info["height"], 0);

    for _ in 0..3 {
        let t: Value = client
            .request(
                "get_block_template",
                rpc_params![json!({"miner_pd": hex::encode([5u8; 52])})],
            )
            .await
            .expect("template");
        let header = Header::decode(&hex::decode(t["header"].as_str().expect("h")).expect("hex"))
            .expect("header");
        let target = U256::from_str_radix(
            t["target"].as_str().expect("t").trim_start_matches("0x"),
            16,
        )
        .expect("target");
        let solved = solve_with(hex32(&t["seed"]), target, header);
        let r: Value = client
            .request(
                "submit_block",
                rpc_params![json!({"header": hex::encode(solved.encode()), "body": t["body"], "witnesses": t["witnesses"]})],
            )
            .await
            .expect("submit");
        assert_eq!(r["outcome"], "new-tip");
    }
    let info: Value = client
        .request("get_info", rpc_params![])
        .await
        .expect("info");
    assert_eq!(info["height"], 3);

    let blocks: Value = client
        .request("get_blocks", rpc_params![json!({"from": 1, "count": 10})])
        .await
        .expect("blocks");
    let blocks = blocks.as_array().expect("array");
    assert_eq!(blocks.len(), 3);
    let body =
        BlockBody::decode(&hex::decode(blocks[0]["body"].as_str().expect("b")).expect("hex"))
            .expect("body");
    assert_eq!(body.coinbase.outputs[0].pd, [5; 52]);

    // A transaction submitted over RPC lands in the mempool.
    let (tx, w) = {
        let n = node.lock().expect("lock");
        let h = n.state().tip().height;
        make_tx(h + 1, u8::try_from(h % 256).expect("u8"), [40, 41], |t| {
            n.state().tx_statement(h + 1, t).expect("statement").0
        })
    };
    let r: Value = client
        .request(
            "send_raw_transaction",
            rpc_params![
                json!({"tx": hex::encode(tx.encode()), "witness": hex::encode(w.encode())})
            ],
        )
        .await
        .expect("send");
    assert_eq!(r["txid"], hex::encode(kd_core::ids::txid(&tx)));
    assert_eq!(node.lock().expect("lock").mempool().len(), 1);

    let f: Value = client
        .request("get_f_min", rpc_params![json!({"height": 2})])
        .await
        .expect("fmin");
    assert!(f["f_min"].as_str().expect("s").parse::<u128>().expect("n") > 0);

    let bad: Result<Value, _> = client
        .request(
            "send_raw_transaction",
            rpc_params![json!({"tx": "zz", "witness": ""})],
        )
        .await;
    assert!(bad.is_err());
    handle.stop().ok();
}

/// Mine one block over RPC (template, solve, submit).
async fn mine_over_rpc(client: &jsonrpsee_http_client::HttpClient) {
    let t: Value = client
        .request(
            "get_block_template",
            rpc_params![json!({"miner_pd": hex::encode([5u8; 52])})],
        )
        .await
        .expect("template");
    let header = Header::decode(&hex::decode(t["header"].as_str().expect("h")).expect("hex"))
        .expect("header");
    let target = U256::from_str_radix(
        t["target"].as_str().expect("t").trim_start_matches("0x"),
        16,
    )
    .expect("target");
    let solved = solve_with(hex32(&t["seed"]), target, header);
    let r: Value = client
        .request(
            "submit_block",
            rpc_params![json!({"header": hex::encode(solved.encode()), "body": t["body"], "witnesses": t["witnesses"]})],
        )
        .await
        .expect("submit");
    assert_eq!(r["outcome"], "new-tip");
}

/// `agg` reports the balance at the current tip, not the claim's historical payout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn epoch_info_reports_live_accrual_and_not_a_historical_payout() {
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), node.clone())
        .await
        .expect("serve");
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    let p = params();
    mine_over_rpc(&client).await;
    {
        let mut n = node.lock().expect("node");
        let h = n.state().tip().height;
        let (tx, witness) = make_tx(
            h + 1,
            u8::try_from(h % 256).expect("anchor"),
            [51, 52],
            |t| n.state().tx_statement(h + 1, t).expect("statement").0,
        );
        n.submit_tx(tx, witness, 0)
            .expect("admit mock fixture payment");
    }
    for _ in 1..p.epoch_len - 1 + p.epoch_min_depth {
        mine_over_rpc(&client).await;
    }
    let before: Value = client
        .request("get_epoch_info", rpc_params![json!({"epoch": 0})])
        .await
        .expect("unclaimed epoch");
    assert_eq!(before["claimed"], false);
    assert!(
        before["agg"]
            .as_str()
            .expect("decimal accrual")
            .parse::<u128>()
            .expect("number")
            > 0
    );
    {
        let mut n = node.lock().expect("node");
        let proof = mock_epoch_proof(&n, 0, 4);
        n.submit_epoch_proof(proof).expect("pending proof");
    }
    mine_over_rpc(&client).await;
    let after: Value = client
        .request("get_epoch_info", rpc_params![json!({"epoch": 0})])
        .await
        .expect("claimed epoch");
    assert_eq!(after["claimed"], true);
    assert_eq!(after["agg"], "0");
    let future: Value = client
        .request("get_epoch_info", rpc_params![json!({"epoch": 99})])
        .await
        .expect("future epoch");
    assert_eq!(future["claimed"], false);
    assert_eq!(future["agg"], "0");
    handle.stop().expect("stop RPC");
}

/// An own transaction (`send_raw_transaction`) survives a restart of the node (the pools are
/// in memory) and is forgotten once it is mined.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_transactions_are_kept_until_mined() {
    let path = std::env::temp_dir().join(format!("kd-node-own-txs-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let txid = {
        let node = Arc::new(Mutex::new(node_with(Store::open(&path).expect("store"))));
        let (addr, handle) =
            kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), node.clone())
                .await
                .expect("serve");
        let client = HttpClientBuilder::default()
            .build(format!("http://{addr}"))
            .expect("client");
        for _ in 0..3 {
            mine_over_rpc(&client).await;
        }
        let (tx, w) = {
            let n = node.lock().expect("lock");
            let h = n.state().tip().height;
            make_tx(h + 1, u8::try_from(h % 256).expect("u8"), [50, 51], |t| {
                n.state().tx_statement(h + 1, t).expect("statement").0
            })
        };
        let _: Value = client
            .request(
                "send_raw_transaction",
                rpc_params![
                    json!({"tx": hex::encode(tx.encode()), "witness": hex::encode(w.encode())})
                ],
            )
            .await
            .expect("send");
        let kept = node.lock().expect("lock").kept_own_txs().expect("kept");
        assert_eq!(kept, vec![(tx.clone(), w.clone())]);
        // Stop the server and drop every handle on the node so that the database closes.
        handle.stop().ok();
        handle.stopped().await;
        drop(client);
        // A connection task may still hold the node for a moment after the
        // client is dropped; wait (bounded) until this is the only handle.
        let mut node = node;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            match Arc::try_unwrap(node) {
                Ok(core) => {
                    drop(core);
                    break;
                }
                Err(still_shared) => {
                    assert!(tokio::time::Instant::now() < deadline, "only owner");
                    node = still_shared;
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
            }
        }
        kd_core::ids::txid(&tx)
    };

    // "Restart": a new node on the same database has empty pools but kept the transaction.
    let node = Arc::new(Mutex::new(node_with(Store::open(&path).expect("store"))));
    assert_eq!(node.lock().expect("lock").mempool().len(), 0);
    let kept = node.lock().expect("lock").kept_own_txs().expect("kept");
    assert_eq!(kept.len(), 1);
    assert_eq!(kd_core::ids::txid(&kept[0].0), txid);

    // Submitted again and mined: it is not submitted again (the record itself stays until
    // the block is deeper than a reorg reaches, `tests/node.rs`).
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), node.clone())
        .await
        .expect("serve");
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    let (tx, w) = kept[0].clone();
    let _: Value = client
        .request(
            "send_raw_transaction",
            rpc_params![
                json!({"tx": hex::encode(tx.encode()), "witness": hex::encode(w.encode())})
            ],
        )
        .await
        .expect("send again");
    mine_over_rpc(&client).await;
    let n = node.lock().expect("lock");
    assert!(
        n.store()
            .read()
            .expect("read")
            .tx_location(&txid)
            .expect("loc")
            .is_some()
    );
    assert!(n.kept_own_txs().expect("kept").is_empty());
    drop(n);
    handle.stop().ok();
    let _ = std::fs::remove_file(&path);
}

/// A tier-`tier` 2→2 transaction with nullifiers unique to `k`, anchored at the tip.
fn tier_tx(n: &Node, tier: u8, k: u16) -> (kd_core::types::Tx, kd_core::types::Witness) {
    use kd_consensus::state::{ConsensusCrypto, TX_SYSTEM_ID};
    let h = n.state().tip().height;
    let kb = k.to_le_bytes();
    let (mut tx, _) = make_tx(h + 1, u8::try_from(h % 256).expect("u8"), kb, |t| {
        n.state().tx_statement(h + 1, t).expect("statement").0
    });
    tx.fee_tier = tier;
    tx.nullifiers = (0..2u8)
        .map(|j| {
            let mut d = [0u8; 36];
            d[..3].copy_from_slice(&[kb[0], kb[1], j + 1]);
            d
        })
        .collect();
    let s = n.state().tx_statement(h + 1, &tx).expect("statement").0;
    let w = kd_core::types::Witness {
        proofs: vec![kd_core::types::Proof {
            system_id: TX_SYSTEM_ID,
            bytes: Mock.statement_hash(&s).to_vec(),
        }],
    };
    (tx, w)
}

/// `min_accept_tier` and `fee_info` of the node (the RPC answers' source).
fn node_floor(node: &Arc<Mutex<Node>>) -> Option<u8> {
    let n = node.lock().expect("lock");
    kd_node::rpc::min_accept_tier(&*n)
}

async fn rpc_floor(c: &jsonrpsee_http_client::HttpClient) -> (Value, Value) {
    let info: Value = c.request("get_info", rpc_params![]).await.expect("info");
    let fee: Value = c
        .request("get_fee_info", rpc_params![])
        .await
        .expect("fee info");
    assert_eq!(info["min_accept_tier"], fee["min_accept_tier"]);
    (fee["min_accept_tier"].clone(), fee)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn fee_floor_over_rpc() {
    // A small pool: Z = 400 000, so the mempool holds 8 000 000 weight units (~105 plain 2→2
    // transactions of 76 080 units).
    let p = kd_consensus::params::Params {
        full_reward_zone: 400_000,
        ..params()
    };
    let mut n = kd_node::node::NodeCore::open(
        p.clone(),
        Mock,
        MockVerifier,
        MockPow,
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("open");
    n.set_clock(|| 4_000_000_000);
    let node = Arc::new(Mutex::new(n));
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), node.clone())
        .await
        .expect("serve");
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");

    // Room: tier 0; implied fees per tier at the anchor's F_min.
    let (t, fee) = rpc_floor(&client).await;
    assert_eq!(t, json!(0));
    assert_eq!(fee["mempool_fill_permille"], 0);
    assert_eq!(fee["mempool_max_weight"], 8_000_000);
    let tiers = fee["tiers"].as_array().expect("tiers");
    assert_eq!(tiers.len(), 4);
    let fee_of =
        |i: usize, k: &str| -> u128 { tiers[i][k].as_str().expect("fee").parse().expect("u128") };
    let f_min: u128 = fee["f_min"].as_str().expect("f").parse().expect("u128");
    let w2 = kd_consensus::weight::nominal_weight(&p, 195, p.witness_max[0]);
    let w8 = kd_consensus::weight::nominal_weight(&p, 195 + 6 * 36, p.witness_max[1]);
    assert_eq!(fee_of(0, "fee_2x2"), f_min * u128::from(w2));
    assert_eq!(fee_of(0, "fee_8x2"), f_min * u128::from(w8));
    assert_eq!(fee_of(3, "fee_2x2"), 1000 * fee_of(0, "fee_2x2"));
    assert_eq!(fee_of(2, "fee_8x2"), 25 * fee_of(0, "fee_8x2"));

    // Fill with tier-0 transactions: the floor rises to 1 once less than 10 % of the pool plus
    // one 8→2 transaction is free, and stays there when the pool is completely full.
    let mut k: u16 = 0;
    let now = 4_000_000_000u64;
    let mut raised_at = None;
    loop {
        let r = {
            let mut n = node.lock().expect("lock");
            let (tx, w) = tier_tx(&n, 0, k);
            n.submit_tx(tx, w, now + u64::from(k))
        };
        k += 1;
        if r.is_err() {
            assert!(
                matches!(
                    r,
                    Err(kd_node::node::NodeError::Mempool(
                        kd_node::mempool::AdmitError::Full
                    ))
                ),
                "{r:?}"
            );
            break;
        }
        if node_floor(&node) != Some(0) && raised_at.is_none() {
            raised_at = Some(node.lock().expect("lock").mempool().weight());
        }
    }
    let used = node.lock().expect("lock").mempool().weight();
    let raised_at = raised_at.expect("the floor rose");
    assert!(raised_at + w8 + 800_000 > 8_000_000 && raised_at <= used);
    assert!(used + w2 > 8_000_000, "full");
    let (t, fee) = rpc_floor(&client).await;
    assert_eq!(t, json!(1));
    // Full: less than one 2→2 transaction is free (with Q128 weights that is up to 3.8 %).
    let free_permille = (w2 * 1000).div_ceil(8_000_000);
    assert!(fee["mempool_fill_permille"].as_u64().expect("permille") >= 1000 - free_permille);
    // The reported tier is admitted (it evicts one tier-0 entry).
    {
        let mut n = node.lock().expect("lock");
        let (tx, w) = tier_tx(&n, 1, k);
        k += 1;
        assert_eq!(
            n.submit_tx(tx, w, now + u64::from(k))
                .expect("tier 1")
                .len(),
            1
        );
    }
    assert_eq!(rpc_floor(&client).await.0, json!(1));

    // Replace the pool by top-tier transactions: the floor climbs and ends at null (none).
    let mut seen = vec![];
    loop {
        let t = node_floor(&node);
        if seen.last() != Some(&t) {
            seen.push(t);
        }
        if t.is_none() {
            break;
        }
        let mut n = node.lock().expect("lock");
        let (tx, w) = tier_tx(&n, 3, k);
        k += 1;
        n.submit_tx(tx, w, now + u64::from(k))
            .expect("tier 3 evicts");
        assert!(k < 1000);
    }
    // 3 already while lower entries remain below the (top-tier) margin: the top tier is what
    // still gets in.
    assert_eq!(seen, vec![Some(1), Some(2), Some(3), None]);
    assert_eq!(rpc_floor(&client).await.0, Value::Null);
    // The floor is for the largest shape (8→2): a smaller 2→2 may still evict the last lower
    // entry; once the pool is all top tier, a top-tier newcomer is refused.
    {
        let mut n = node.lock().expect("lock");
        let lower = n.mempool().iter().filter(|e| e.tx.fee_tier < 3).count();
        assert!(lower <= 1, "{lower}");
        for i in 0..=lower {
            let (tx, w) = tier_tx(&n, 3, k);
            k += 1;
            let r = n.submit_tx(tx, w, now + 5000 + u64::from(k));
            assert_eq!(r.is_ok(), i < lower, "{r:?}");
        }
        assert!(n.mempool().iter().all(|e| e.tx.fee_tier == 3));
    }
    handle.stop().ok();
}

/// `validate_block_template` (07 §7.8, D184): a P2Pool share's candidate block on the tip,
/// every rule except the proof of work, with mempool transactions (never the stem pool) and
/// caller-supplied ones used for the check only; nothing changes in the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)]
async fn validate_block_template_over_rpc() {
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), node.clone())
        .await
        .expect("serve");
    let client = HttpClientBuilder::default()
        .build(format!("http://{addr}"))
        .expect("client");
    for _ in 0..3 {
        mine_over_rpc(&client).await;
    }
    let t: Value = client
        .request(
            "get_block_template",
            rpc_params![json!({"miner_pd": hex::encode([5u8; 52])})],
        )
        .await
        .expect("template");
    let ts = Header::decode(&hex::decode(t["header"].as_str().expect("h")).expect("hex"))
        .expect("header")
        .timestamp;
    // A in the mempool, B only in the stem pool; the block holds both.
    let (a, b, header, body, ws, side_parent) = {
        let mut n = node.lock().expect("lock");
        let a = tier_tx(&n, 0, 1);
        let b = tier_tx(&n, 0, 2);
        n.submit_tx(a.0.clone(), a.1.clone(), 4_000_000_000)
            .expect("mempool");
        n.submit_stem_tx(b.0.clone(), b.1.clone(), 4_000_000_000)
            .expect("stem pool");
        let (h, body, ws) = n
            .state()
            .assemble_block(
                n.crypto(),
                &[a.clone(), b.clone()],
                vec![],
                [5; 52],
                vec![0x50, 1],
                ts,
            )
            .expect("assemble");
        let parent = n
            .header(&h.prev_id)
            .expect("read")
            .expect("tip header")
            .prev_id;
        (a, b, h, body, ws, parent)
    };
    assert_eq!(ws.len(), 2);
    let txids: Vec<String> = body
        .txs
        .iter()
        .map(|t| hex::encode(kd_core::ids::txid(t)))
        .collect();
    let b_id = hex::encode(kd_core::ids::txid(&b.0));
    let call = |params: Value| {
        let c = &client;
        async move {
            c.request::<Value, _>("validate_block_template", rpc_params![params])
                .await
        }
    };
    let code = |r: Result<Value, jsonrpsee::core::client::Error>| match r {
        Err(jsonrpsee::core::client::Error::Call(e)) => e.code(),
        other => panic!("expected an error, got {other:?}"),
    };
    let req = |h: &Header, cb: &kd_core::types::Coinbase, txs: Value| {
        json!({
            "header": hex::encode(h.encode()),
            "coinbase": hex::encode(cb.encode()),
            "txids": txids,
            "txs": txs,
        })
    };
    let supplied_b =
        json!([{"tx": hex::encode(b.0.encode()), "witness": hex::encode(b.1.encode())}]);
    let state_before = {
        let n = node.lock().expect("lock");
        (n.state().tip().id, n.mempool().len(), n.stem_pool().len())
    };

    // B is not in the mempool (the stem pool is never used): not judged, B missing.
    let r = call(req(&header, &body.coinbase, json!([])))
        .await
        .expect("answer");
    assert_eq!(r["valid"], Value::Null, "{r}");
    assert_eq!(r["missing"], json!([b_id]), "{r}");
    // With B supplied: valid.
    let r = call(req(&header, &body.coinbase, supplied_b.clone()))
        .await
        .expect("answer");
    assert_eq!(r["valid"], true, "{r}");
    assert_eq!(r["missing"], json!([]));
    // A supplied too (the mempool's copy is the same transaction): still valid.
    let both = json!([
        {"tx": hex::encode(a.0.encode()), "witness": hex::encode(a.1.encode())},
        {"tx": hex::encode(b.0.encode()), "witness": hex::encode(b.1.encode())},
    ]);
    let r = call(req(&header, &body.coinbase, both))
        .await
        .expect("answer");
    assert_eq!(r["valid"], true, "{r}");
    // B with a proof that does not verify: invalid (checked without the node lock).
    let mut bad = b.1.clone();
    bad.proofs[0].bytes[0] ^= 1;
    let r = call(req(
        &header,
        &body.coinbase,
        json!([{"tx": hex::encode(b.0.encode()), "witness": hex::encode(bad.encode())}]),
    ))
    .await
    .expect("answer");
    assert_eq!(r["valid"], false, "{r}");
    assert!(
        r["error"]
            .as_str()
            .expect("error")
            .contains("does not verify")
    );
    // A coinbase that is not the one the header commits to: invalid (tx_root).
    let mut cb = body.coinbase.clone();
    cb.extra_nonce.push(7);
    let r = call(req(&header, &cb, supplied_b.clone()))
        .await
        .expect("answer");
    assert_eq!(r["valid"], false, "{r}");
    // A header rule (the timestamp below the median time past): invalid.
    let mut early = header.clone();
    early.timestamp = 1;
    let r = call(req(&early, &body.coinbase, supplied_b.clone()))
        .await
        .expect("answer");
    assert_eq!(r["valid"], false, "{r}");
    // Not on the tip: not judged; an unknown parent.
    let mut side = header.clone();
    side.prev_id = side_parent;
    assert_eq!(
        code(call(req(&side, &body.coinbase, supplied_b.clone())).await),
        -32013
    );
    side.prev_id = [0xab; 48];
    assert_eq!(
        code(call(req(&side, &body.coinbase, supplied_b.clone())).await),
        -32010
    );
    // Malformed requests.
    let mut wrong = req(&header, &body.coinbase, json!([]));
    wrong["txs"] = json!([{"tx": hex::encode(b.0.encode()), "witness": "zz"}]);
    assert_eq!(code(call(wrong).await), -32602);
    let mut extra = req(&header, &body.coinbase, json!([]));
    extra["txids"] = json!([txids[0]]);
    extra["txs"] = supplied_b.clone();
    assert_eq!(
        code(call(extra).await),
        -32602,
        "a supplied transaction not in txids"
    );
    let repeated = json!([
        {"tx": hex::encode(b.0.encode()), "witness": hex::encode(b.1.encode())},
        {"tx": hex::encode(b.0.encode()), "witness": hex::encode(b.1.encode())},
    ]);
    assert_eq!(
        code(call(req(&header, &body.coinbase, repeated)).await),
        -32602
    );
    let many: Vec<Value> = (0..65).map(|_| supplied_b[0].clone()).collect();
    assert_eq!(
        code(call(req(&header, &body.coinbase, Value::Array(many))).await),
        -32602
    );
    let mut cb_bytes = body.coinbase.encode();
    cb_bytes.push(0);
    let mut trailing = req(&header, &body.coinbase, json!([]));
    trailing["coinbase"] = json!(hex::encode(cb_bytes));
    assert_eq!(code(call(trailing).await), -32602, "non-canonical coinbase");
    let mut unknown = req(&header, &body.coinbase, json!([]));
    unknown["body"] = json!("00");
    assert_eq!(code(call(unknown).await), -32602, "unknown field");

    // Nothing was admitted, relayed or applied.
    let n = node.lock().expect("lock");
    assert_eq!(
        (n.state().tip().id, n.mempool().len(), n.stem_pool().len()),
        state_before
    );
    assert!(n.mempool().get(&kd_core::ids::txid(&b.0)).is_none());
    drop(n);
    handle.stop().ok();
}
