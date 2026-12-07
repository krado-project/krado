//! The P2Pool items of D184 on the mock-PoW devnet: `GetShareTxs` serving and the live-share
//! body check with `validate_block_template` (06 §6.12.3, §6.12.7), including adversarial
//! requests from a raw overlay peer.

mod devnet;

use std::time::Duration;

use devnet::*;
use kd_p2p::framing::{Framed, FramingConfig};
use kd_p2p::handshake::{ConnKind, HandshakeOptions, Hello, Services, handshake};
use kd_p2p::transport::{PeerStream, Transport, TransportConfig};
use kd_p2pool::codec::{PoolMessage, PoolSizePolicy};
use ruint::aliases::U256;
use serde_json::json;

fn pd(b: u8) -> [u8; 52] {
    [b & 0x3f; 52]
}

/// A raw overlay peer of `pool` (TLS, `krado-pool/1`, its `Hello`).
async fn raw_peer(addr: std::net::SocketAddr, consensus_id: [u8; 32]) -> Framed<PeerStream> {
    let transport = Transport::with_config(TransportConfig {
        alpn: kd_p2pool::net::ALPN,
        ..TransportConfig::default()
    })
    .expect("transport");
    let stream = transport.connect(addr).await.expect("connect");
    let kind = ConnKind::of_remote(stream.remote());
    let mut framed = Framed::new(stream, FramingConfig::default());
    let hello = Hello {
        network_id: consensus_id,
        protocol_version: kd_p2pool::net::PROTOCOL_VERSION,
        best_height: 0,
        services: Services::P2POOL,
        anon_address: None,
    };
    let options = HandshakeOptions {
        min_protocol_version: kd_p2pool::net::PROTOCOL_VERSION,
        ..HandshakeOptions::default()
    };
    handshake(&mut framed, &hello, kind, &options)
        .await
        .expect("handshake");
    framed
}

/// The next message of type `want` (others, such as `PoolTip` and `GetPeers`, are skipped);
/// `None` if the connection closes or nothing comes within 10 s.
async fn next_of(
    f: &mut Framed<PeerStream>,
    want: fn(&PoolMessage) -> bool,
) -> Option<PoolMessage> {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let r = tokio::time::timeout_at(end, f.read_frame_with(&PoolSizePolicy))
            .await
            .ok()?;
        let m = PoolMessage::decode(&r.ok()?).expect("valid message");
        if want(&m) {
            return Some(m);
        }
    }
}

/// `GetShareTxs` is served from the templates' transactions, and a node with
/// `--check-live-shares` whose `kradod` lacks a live share's transaction fetches it from the
/// peer and checks the body with `validate_block_template` (the transaction is not admitted).
/// Unknown shares get `NotFound`; unsolicited or wrong `ShareTxs` cost the sender.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn share_txs_are_served_and_live_bodies_checked() {
    // Two daemons on the same genesis; only the first holds the transaction.
    let (url1, node1, _rpc1) = daemon(U256::MAX >> 6).await;
    let (url2, node2, _rpc2) = daemon(U256::MAX >> 6).await;
    // Early blocks cannot carry fees (G(h)): a few main blocks first, on both daemons.
    mine_main(&[&node1, &node2], 3);
    let (tx, w) = mempool_tx(&node1, 1);
    let txid = kd_core::ids::txid(&tx);
    let a = pool_node(&url1, test_chain(), pd(1), vec![], None).await;
    let a_addr = a.net.local_addr().expect("addr");
    if !wait_for(30, || a.pool.current_template().is_some()).await {
        let info = kd_p2pool::main_rpc::MainRpc::new(&url1, Duration::from_secs(30))
            .expect("rpc")
            .info()
            .await
            .expect("info");
        panic!("no template: {:?}", a.pool.build_template(info).await);
    }
    // A mines its first share before B connects. B must fetch it through tip sync rather
    // than an unsolicited live push, and retain A as the source for the body check.
    let o = mine_one(&a.pool, 0).await.expect("mined");
    assert!(o.contains("share"), "{o}");
    let (id, _, _) = a.pool.tip().expect("tip");
    let share = a.pool.share(&id).expect("share");
    assert_eq!(
        share.txids,
        vec![txid],
        "the template holds the mempool transaction"
    );
    let b = pool_node_with(&url2, test_chain(), pd(2), vec![a_addr], None, |_, n| {
        n.check_live_shares = true;
    })
    .await;
    assert!(
        wait_for(30, || b.pool.tip().map(|t| t.0) == Some(id)).await,
        "late peer fetched the tip"
    );
    assert!(
        wait_for(30, || b.pool.status_json()["bodies_valid"] == json!(1)).await,
        "body checked: {}",
        b.pool.status_json()
    );
    assert_eq!(b.pool.status_json()["bodies_invalid"], json!(0));
    // The fetched transaction went into the check only.
    assert_eq!(node2.lock().expect("node").mempool().len(), 0);

    // Serving (A): held indexes in order; others left out; unknown share: nothing.
    let held = a.pool.share_txs(&id, &[0, 1, 6143]).expect("known share");
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].0, 0);
    assert_eq!(held[0].1.0, tx);
    assert_eq!(held[0].1.1, w);
    assert!(a.pool.share_txs(&[0xee; 48], &[0]).is_none());

    // A raw peer of A.
    let mut raw = raw_peer(a_addr, a.pool.consensus_id()).await;
    let get =
        |share: [u8; 48], indexes: Vec<u32>| PoolMessage::GetShareTxs { share, indexes }.encode();
    raw.write_frame(&get(id, vec![0, 5])).await.expect("send");
    match next_of(&mut raw, |m| {
        matches!(m, PoolMessage::ShareTxs { .. } | PoolMessage::NotFound(_))
    })
    .await
    {
        Some(PoolMessage::ShareTxs { share, txs }) => {
            assert_eq!(share, id);
            assert_eq!(txs, vec![(0, tx.clone(), w.clone())]);
        }
        other => panic!("expected ShareTxs, got {other:?}"),
    }
    // Unknown share, and a known share without held transactions at those indexes: NotFound.
    for (share, idx) in [([0xee; 48], vec![0]), (id, vec![3])] {
        raw.write_frame(&get(share, idx)).await.expect("send");
        match next_of(&mut raw, |m| {
            matches!(m, PoolMessage::ShareTxs { .. } | PoolMessage::NotFound(_))
        })
        .await
        {
            Some(PoolMessage::NotFound(ids)) => assert_eq!(ids, vec![share]),
            other => panic!("expected NotFound, got {other:?}"),
        }
    }
    // Malformed (non-increasing indexes): a ban-score 100 decode failure, the connection ends.
    let mut bad = get(id, vec![1]);
    bad.push(0);
    raw.write_frame(&bad).await.expect("send");
    assert!(
        next_of(&mut raw, |_| false).await.is_none(),
        "closed after a malformed message"
    );

    // Unsolicited ShareTxs: 5 points each, the 20th reaches the ban threshold.
    let mut raw = raw_peer(a_addr, a.pool.consensus_id()).await;
    let unsolicited = PoolMessage::ShareTxs {
        share: id,
        txs: vec![(0, tx.clone(), w.clone())],
    }
    .encode();
    for _ in 0..20 {
        if raw.write_frame(&unsolicited).await.is_err() {
            break;
        }
    }
    assert!(
        next_of(&mut raw, |_| false).await.is_none(),
        "disconnected after 20 unsolicited ShareTxs"
    );
    for p in [a, b] {
        p.net.shutdown().await;
        p.runner.abort();
    }
}
