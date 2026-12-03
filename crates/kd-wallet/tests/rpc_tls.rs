//! The wallet against the node's RPC over post-quantum TLS (06 §6.11, 07 §7.11, D158–D161):
//! pinned and first-use connections, a changed key that blocks, a wrong pin, a pin that
//! replaces a remembered key, keep-alive (one handshake for several calls), and plain HTTP to
//! the same public listener from this host by first-byte detection.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use std::net::SocketAddr;
use std::sync::Arc;

use kd_node::rpc::http::PublicLimits;
use kd_tls::server::NodeKey;
use kd_wallet::node::NodeClient;
use kd_wallet::nodekeys::{KeyNotice, KeySource, NodeKeyError, NodeKeyStore};
use kd_wallet::{RpcNode, WalletError};

/// A public RPC listener of `node` with the TLS key `key` at `addr`.
async fn serve(
    node: &Shared,
    addr: SocketAddr,
    key: &NodeKey,
    limits: PublicLimits,
) -> (SocketAddr, jsonrpsee::server::ServerHandle) {
    kd_node::rpc::serve_with_options(
        addr,
        node.clone(),
        Arc::new(kd_node::rpc::NoEvents),
        kd_node::rpc::RpcOptions {
            extra_hosts: &[],
            public: Some(limits),
            tor_circuits: false,
            tls: Some(key.server_config().unwrap()),
        },
    )
    .await
    .unwrap()
}

fn key_error(e: WalletError) -> NodeKeyError {
    match e {
        WalletError::NodeKey(k) => *k,
        other => panic!("expected a key refusal, got {other}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pins_first_use_and_a_changed_key() {
    let node = new_node();
    mine(&node, BURN, 3);
    let (ka, kb) = (NodeKey::generate().unwrap(), NodeKey::generate().unwrap());
    let (fa, fb) = (ka.fingerprint(), kb.fingerprint());
    let (addr, h) = serve(
        &node,
        "127.0.0.1:0".parse().unwrap(),
        &ka,
        PublicLimits::default(),
    )
    .await;
    let keys = NodeKeyStore::in_memory();
    let k2 = Arc::clone(&keys);
    let base = format!("https://{addr}");
    let b2 = base.clone();
    tokio::task::spawn_blocking(move || {
        let (keys, base) = (k2, b2);
        let c = |url: &str| RpcNode::connect_with(url, None, Arc::clone(&keys), false).unwrap();
        // A pinned key.
        assert_eq!(c(&format!("{base}#{fa}")).tip().unwrap().0, 3);
        assert_eq!(keys.get(&addr.to_string()).unwrap().source, KeySource::Url);
        keys.forget(&addr.to_string()).unwrap();
        // First use without a fingerprint: remembered and announced.
        assert_eq!(c(&base).tip().unwrap().0, 3);
        let r = keys.get(&addr.to_string()).unwrap();
        assert_eq!((r.fp, r.source), (fa, KeySource::Tofu));
        assert!(matches!(&keys.take_notices()[..], [KeyNotice::FirstUse { fp, .. }] if *fp == fa));
        // A wrong pin fails.
        let e = key_error(c(&format!("{base}#{fb}")).tip().unwrap_err());
        assert!(
            matches!(e, NodeKeyError::UrlMismatch { expected, presented, .. }
            if expected == fb && presented == fa)
        );
    })
    .await
    .unwrap();
    // The node's key changes (same endpoint).
    h.stop().unwrap();
    h.stopped().await;
    let (addr2, h) = serve(&node, addr, &kb, PublicLimits::default()).await;
    assert_eq!(addr2, addr);
    let k2 = Arc::clone(&keys);
    tokio::task::spawn_blocking(move || {
        let keys = k2;
        let c = |url: &str| RpcNode::connect_with(url, None, Arc::clone(&keys), false).unwrap();
        // Without a fingerprint the remembered key blocks the connection.
        let e = key_error(c(&base).tip().unwrap_err());
        assert!(
            matches!(&e, NodeKeyError::Changed { expected, presented, .. }
            if *expected == fa && *presented == fb)
        );
        let msg = e.to_string();
        assert!(
            msg.contains("HAS CHANGED") && msg.contains(&fb.to_string()),
            "{msg}"
        );
        assert_eq!(
            keys.get(&addr.to_string()).unwrap().fp,
            fa,
            "nothing was learned"
        );
        // The new fingerprint in the URL connects and replaces the record, with a notice.
        assert_eq!(c(&format!("{base}#{fb}")).tip().unwrap().0, 3);
        assert!(
            matches!(&keys.take_notices()[..], [KeyNotice::Replaced { old, new, .. }]
            if *old == fa && *new == fb)
        );
        assert_eq!(keys.get(&addr.to_string()).unwrap().fp, fb);
        assert_eq!(c(&base).tip().unwrap().0, 3);
        // An advertised entry with another key is skipped without a connection.
        let adv =
            RpcNode::connect_with(&format!("{base}#{fa}"), None, Arc::clone(&keys), true).unwrap();
        assert!(matches!(
            key_error(adv.tip().unwrap_err()),
            NodeKeyError::Advertised { .. }
        ));
    })
    .await
    .unwrap();
    h.stop().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_rpc_refuses_a_store_failure_before_first_use() {
    let node = new_node();
    mine(&node, BURN, 2);
    let key = NodeKey::generate().unwrap();
    let (addr, server) = serve(
        &node,
        "127.0.0.1:0".parse().unwrap(),
        &key,
        PublicLimits::default(),
    )
    .await;
    tokio::task::spawn_blocking(move || {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("node-keys.json");
        std::fs::write(&path, b"{").unwrap();
        let keys = NodeKeyStore::open(&path, &["node_keys"]);
        let client =
            RpcNode::connect_with(&format!("https://{addr}"), None, Arc::clone(&keys), false)
                .unwrap();
        assert!(matches!(
            key_error(client.tip().unwrap_err()),
            NodeKeyError::StoreUnavailable { .. }
        ));
        assert!(keys.keys().is_empty());
        assert!(keys.take_notices().is_empty());
        std::fs::write(&path, b"{}").unwrap();
        assert_eq!(client.tip().unwrap().0, 2);
        assert_eq!(keys.get(&addr.to_string()).unwrap().source, KeySource::Tofu);
    })
    .await
    .unwrap();
    server.stop().unwrap();
}

/// One TLS handshake serves many calls (keep-alive, 07 §7.11): with a budget of one handshake
/// per client, five calls succeed on one connection; a second client (another connection)
/// is refused before its handshake. Plain HTTP from this host still works on the same port.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keep_alive_and_plain_loopback() {
    let node = new_node();
    mine(&node, BURN, 2);
    let key = NodeKey::generate().unwrap();
    let fp = key.fingerprint();
    let limits = PublicLimits {
        handshake_burst: 1,
        handshakes_per_sec: 0,
        ..PublicLimits::default()
    };
    let (addr, h) = serve(&node, "127.0.0.1:0".parse().unwrap(), &key, limits).await;
    tokio::task::spawn_blocking(move || {
        let url = format!("https://{addr}#{fp}");
        let c = RpcNode::connect(&url, None).unwrap();
        for _ in 0..5 {
            assert_eq!(c.tip().unwrap().0, 2);
        }
        let other = RpcNode::connect(&url, None).unwrap();
        assert!(other.tip().is_err(), "a second handshake over the budget");
        let plain = RpcNode::connect(&format!("http://{addr}"), None).unwrap();
        assert_eq!(plain.tip().unwrap().0, 2);
    })
    .await
    .unwrap();
    h.stop().unwrap();
}
