//! End to end on a mock-PoW devnet (M4 of the P2Pool work): three pool instances exchange
//! shares over the real overlay and mine on one in-process `kd_node` daemon until a share
//! meets the main target; the block's coinbase pays the PPLNS window exactly as every pool
//! computes it. A fourth pool started later syncs the share chain and agrees on the tip.

mod devnet;

use std::time::Duration;

use devnet::*;
use jsonrpsee::core::client::ClientT;
use jsonrpsee::rpc_params;
use jsonrpsee_http_client::HttpClientBuilder;
use kd_core::types::BlockBody;
use kd_p2pool::main_rpc::MainRpc;
use ruint::aliases::U256;
use serde_json::{Value, json};

fn pd(b: u8) -> [u8; 52] {
    [b & 0x3f; 52]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pools_mine_a_block_that_pays_the_window() {
    // Main target: about 64 hashes; shares: difficulty 4 (about 1 block in 16 shares).
    let (url, _node, _rpc) = daemon(U256::MAX >> 6).await;
    let params = test_chain();
    let a = pool_node(&url, params.clone(), pd(1), vec![], None).await;
    let a_addr = a.net.local_addr().expect("addr");
    let b = pool_node(&url, params.clone(), pd(2), vec![a_addr], None).await;
    let b_addr = b.net.local_addr().expect("addr");
    let c = pool_node(&url, params.clone(), pd(3), vec![a_addr, b_addr], None).await;
    let pools = [&a, &b, &c];
    assert!(
        wait_for(30, || pools
            .iter()
            .all(|p| p.pool.current_template().is_some()))
        .await,
        "templates"
    );
    // Wait until every pool has a peer.
    for p in pools {
        let mut ok = false;
        for _ in 0..100 {
            if p.net.peer_count().await >= 1 {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(ok, "overlay connected");
    }

    let rpc = MainRpc::new(&url, Duration::from_secs(30)).expect("rpc");
    let start_height = rpc.info().await.expect("info").height;
    let mut block = None;
    let mut nonce = 0u64;
    for round in 0..400 {
        let p = pools[round % 3];
        // A peer's shares beyond its budget (06 §6.12.9: 16 at once, then 1 per second, at
        // most 2 s of debt) are dropped unread and come again only with a later share. Every
        // connection carries about one share per round: after the burst, one round a second.
        if round >= 12 {
            tokio::time::sleep(Duration::from_millis(1100)).await;
        }
        let mined = mine_one_id(&p.pool, nonce).await;
        nonce += 1_000_003;
        let Some((outcome, id)) = mined else {
            continue;
        };
        // Let the share propagate before the next pool mines. The share is identified by the
        // header just solved: it need not be the share tip (a pool may have mined on a
        // template of the previous tip, its share is then a sibling), so the tip is no
        // stand-in for it.
        let stored = |q: &&PoolNode| q.pool.share(&id).is_some();
        if outcome.split(", ").any(|o| o == "share") {
            assert!(
                wait_for(30, || pools.iter().all(stored)).await,
                "share {} of round {round} reached every pool: tips {:?}",
                hex::encode(id),
                pools.iter().map(|q| q.pool.tip()).collect::<Vec<_>>()
            );
        }
        let tip = p.pool.tip();
        wait_for(5, || pools.iter().all(|q| q.pool.tip() == tip)).await;
        if outcome.contains("block new-tip") && round >= 9 {
            block = Some(id);
            break;
        }
    }
    let block_id = block.expect("a share met the main target");
    let info = rpc.info().await.expect("info");
    assert!(info.height > start_height);

    // The block on the daemon.
    let client = HttpClientBuilder::default().build(&url).expect("client");
    let blocks: Value = client
        .request(
            "get_blocks",
            rpc_params![json!({"from": 1, "count": 500, "epoch_proofs": false})],
        )
        .await
        .expect("blocks");
    let found = blocks
        .as_array()
        .expect("array")
        .iter()
        .find(|b| b["id"] == json!(hex::encode(block_id)))
        .expect("the block is on the main chain");
    let body = BlockBody::decode(&hex::decode(found["body"].as_str().expect("body")).expect("hex"))
        .expect("body");
    // Every pool stored the share and computes the same miner outputs.
    let share = a.pool.share(&block_id).expect("share stored");
    let main = rpc.check_header(&share.header).await.expect("check");
    for p in pools {
        let s = p.pool.share(&block_id).expect("share at every pool");
        let node = kd_p2pool::chain::node_of(block_id, &s);
        let want = p
            .pool
            .with_chain(|ch| ch.split_for(&node, &s.header.prev_id, &main))
            .expect("split")
            .expect("window held");
        assert_eq!(
            body.coinbase.outputs, want,
            "coinbase pays the PPLNS window"
        );
    }
    // The window holds shares of all three miners, and the outputs sum to the miner total.
    let paid: Vec<[u8; 52]> = body.coinbase.outputs.iter().map(|o| o.pd).collect();
    for p in pools {
        assert!(paid.contains(&p.pd), "{} paid", hex::encode(p.pd));
    }
    let sum: u64 = body.coinbase.outputs.iter().map(|o| o.value).sum();
    assert_eq!(sum, main.miner_total);
    // The status API: every pool saw the block and holds a part of the window.
    for p in pools {
        let st = p.pool.status_json();
        assert!(st["pool_blocks"].as_u64().unwrap_or(0) >= 1, "{st}");
        assert!(st["last_block"]["height"].as_u64().is_some(), "{st}");
        assert!(
            st["window"]["own_entries"].as_u64().unwrap_or(0) >= 1,
            "{st}"
        );
        assert!(st["expected_payout"].as_u64().unwrap_or(0) > 0, "{st}");
        assert!(st["pool_hashrate"].as_u64().is_some(), "{st}");
    }
    let found_by: Vec<bool> = pools
        .iter()
        .map(|p| p.pool.status_json()["last_block"]["own"] == json!(true))
        .collect();
    assert!(
        found_by.contains(&true),
        "the finder marks the block as own"
    );

    // A late pool syncs the share chain and agrees on the tip.
    let d = pool_node(&url, params.clone(), pd(4), vec![a_addr], None).await;
    let tip = a.pool.tip();
    assert!(
        wait_for(30, || d.pool.tip() == tip).await,
        "late pool synced: {:?} vs {:?} ({} orphans)",
        d.pool.tip(),
        tip,
        d.pool.orphans()
    );
    for p in [a, b, c, d] {
        p.net.shutdown().await;
        p.runner.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_chains_and_bad_shares_are_refused() {
    let (url, _node, _rpc) = daemon(U256::MAX >> 6).await;
    let params = test_chain();
    let a = pool_node(&url, params.clone(), pd(1), vec![], None).await;
    let a_addr = a.net.local_addr().expect("addr");
    assert!(wait_for(30, || a.pool.current_template().is_some()).await);
    // A pool of another chain (other parameters, so another consensus_id) is refused at Hello.
    let other = kd_p2pool::ChainParams {
        min_share_difficulty: 5,
        ..params.clone()
    };
    let x = pool_node(&url, other, pd(9), vec![a_addr], None).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        x.net.peer_count().await,
        0,
        "another chain does not connect"
    );
    assert_eq!(a.net.peer_count().await, 0);

    // Own shares.
    for i in 0..3u64 {
        let before = a.pool.current_template().map(|t| t.id);
        let o = mine_one(&a.pool, i * 1_000_003).await.expect("mined");
        assert!(o.contains("share"), "{o}");
        // The next template builds on the new share.
        assert!(wait_for(10, || a.pool.current_template().map(|t| t.id) != before).await);
    }
    let (tip, height, _) = a.pool.tip().expect("tip");
    assert!(height >= 1, "a chain of shares");
    let good = (*a.pool.share(&tip).expect("share")).clone();
    // A pool without the parent keeps the share as an orphan (not an error).
    let b = pool_node(&url, params.clone(), pd(2), vec![], None).await;
    match b.pool.accept(good.clone(), false, None).await {
        Ok(kd_p2pool::pool::Accepted::Orphan(_)) => {}
        r => panic!("expected an orphan, got {r:?}"),
    }
    // Another nonce: (almost surely) above the share target.
    let mut refused = false;
    for n in 1..64u64 {
        let mut bad = good.clone();
        bad.header.nonce = good.header.nonce.wrapping_add(n << 32);
        match a.pool.accept(bad, false, None).await {
            Err(kd_p2pool::Reject::Invalid("insufficient proof of work")) => {
                refused = true;
                break;
            }
            Err(kd_p2pool::Reject::Duplicate) | Ok(_) => {}
            Err(e) => panic!("unexpected {e}"),
        }
    }
    assert!(refused, "a share without its proof of work is refused");
    // The payout destination changed after mining (same header, so same id: `a` sees a
    // duplicate; a pool without it checks the commitment first and refuses it).
    let mut stolen = good.clone();
    stolen.side.pd = pd(7);
    assert_eq!(
        a.pool.accept(stolen.clone(), false, None).await,
        Err(kd_p2pool::Reject::Duplicate)
    );
    assert_eq!(
        b.pool.accept(stolen, false, None).await,
        Err(kd_p2pool::Reject::Invalid(
            "extra_nonce is not the side commitment"
        ))
    );
    for p in [a, b, x] {
        p.net.shutdown().await;
        p.runner.abort();
    }
}
