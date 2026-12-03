//! Local historical header context through the real trusted RPC and pool overlay.
//! The two daemons and proof of work are the regular in-process devnet fixtures.

mod devnet;

use std::sync::Arc;
use std::time::Duration;

use devnet::*;
use kd_core::types::Header;
use kd_p2pool::main_rpc::MainRpc;
use kd_p2pool::pool::{Accepted, Pool};
use ruint::aliases::U256;

/// Solve on the side chain without changing the main chain of either daemon.
async fn mine_share_only(pool: &Arc<Pool>, main_target: U256) -> [u8; 32] {
    let job = pool.current_template().expect("template");
    for nonce in 0..1_000_000u32 {
        let blob = job.blob(0, nonce.to_le_bytes());
        let pow = mock_pow(&job.seed, &blob);
        let value = U256::from_le_bytes(pow);
        if value > main_target && value <= job.target {
            let header = Header::decode(&blob).expect("header");
            let id = kd_core::ids::block_id(&header);
            let answer = pool.found_hash(job.id, blob, pow).await.expect("share");
            assert!(answer.contains("share"), "{answer}");
            return id;
        }
    }
    panic!("no side-only solution for fixture");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cold_header_state_retries_without_a_new_main_tip() {
    let (url, node, _rpc) = daemon(U256::MAX >> 6).await;
    let (base_url, base_node, _base_rpc) = daemon(U256::MAX >> 6).await;
    // More than two D239 replay batches must complete for either daemon.
    mine_main(&[&node, &base_node], 129);
    let rpc = MainRpc::new(&url, Duration::from_secs(30)).expect("rpc");
    let info = rpc.info().await.expect("info");
    let source = pool_node(&url, test_chain(), [1; 32], vec![], None).await;
    assert!(wait_for(30, || source.pool.current_template().is_some()).await);
    let initial_job = source.pool.current_template().expect("job").id;
    let parent = mine_share_only(&source.pool, info.target).await;
    assert!(
        wait_for(10, || source
            .pool
            .current_template()
            .is_some_and(|t| t.id != initial_job))
        .await
    );
    let child = mine_share_only(&source.pool, info.target).await;
    let share = source.pool.share(&child).expect("child");
    assert_eq!(share.side.parent, parent);
    assert_eq!(share.header.prev_id, info.tip);

    // The parent is now older than the undo horizon. Neither daemon has accepted a
    // historical template check before; merely polling their main tips cannot warm it.
    mine_main(&[&node, &base_node], 104);
    let unchanged = rpc.info().await.expect("fixed main tip").tip;
    let late = pool_node(
        &url,
        test_chain(),
        [2; 32],
        vec![source.net.local_addr().expect("source address")],
        None,
    )
    .await;
    assert!(
        wait_for(15, || late.pool.tip().is_some_and(|t| t.0 == child)
            && late.pool.orphans() == 0)
        .await
    );
    assert!(late.pool.share(&parent).is_some());
    // Discovery can establish a second connection in the reverse direction.
    assert!(late.net.peer_count().await >= 1);

    // On a separate cold daemon, the same nonzero-height share must still be eligible
    // for sync-base admission with no stored side parent, not downgraded to an orphan.
    let base = pool_node(&base_url, test_chain(), [3; 32], vec![], None).await;
    let got = tokio::time::timeout(
        Duration::from_secs(10),
        base.pool.accept_base((*share).clone(), true),
    )
    .await
    .expect("bounded warmup");
    assert!(matches!(got, Ok(Accepted::Stored(_))), "{got:?}");
    assert_eq!(base.pool.tip().expect("sync base").0, child);
    assert!(base.pool.share(&parent).is_none());
    assert_eq!(base.pool.orphans(), 0);
    assert_eq!(rpc.info().await.expect("main tip").tip, unchanged);
    for p in [late, base, source] {
        p.net.shutdown().await;
        p.runner.abort();
    }
}
