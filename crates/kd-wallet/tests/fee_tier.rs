//! Automatic fee tier (07 §7.2) against the node's minimum accepted tier (06 §6.3): `auto`
//! takes `max(default_tier, min_accept_tier)`, an explicit lower tier fails before anything is
//! built, a node that accepts no tier stops the send, and the fee cap still applies.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use std::sync::{Arc, Mutex};

use kd_core::types::{Tx, Witness};
use kd_wallet::node::{ChainBlock, NodeClient};
use kd_wallet::wallet::Direction;
use kd_wallet::{TIER_AUTO, TransferRequest, Wallet, WalletConfig, WalletError};

const COIN: u64 = 1_000_000_000_000;

/// The in-process node, reporting the `min_accept_tier` the test sets.
struct Floor(InProc, Arc<Mutex<Option<u8>>>);

impl NodeClient for Floor {
    fn tip(&self) -> kd_wallet::Result<(u64, kd_core::ids::Id)> {
        self.0.tip()
    }
    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        self.0.blocks(from, count)
    }
    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        self.0.f_min(height)
    }
    fn send_raw_transaction(&self, tx: &Tx, w: &Witness) -> kd_wallet::Result<kd_core::ids::Id> {
        self.0.send_raw_transaction(tx, w)
    }
    fn mempool(&self) -> kd_wallet::Result<Vec<Tx>> {
        self.0.mempool()
    }
    fn min_accept_tier(&self) -> kd_wallet::Result<Option<u8>> {
        Ok(*self.1.lock().unwrap())
    }
}

fn req(dest: &str, tier: u8) -> TransferRequest {
    TransferRequest {
        destination: dest.to_string(),
        amount: COIN,
        tier,
        inputs: None,
    }
}

fn floor_wallet(
    node: &Shared,
    cfg: WalletConfig,
    phrase: Option<&str>,
) -> (Wallet, Arc<Mutex<Option<u8>>>, String) {
    let floor = Arc::new(Mutex::new(Some(0)));
    let client = Box::new(Floor(InProc(node.clone()), floor.clone()));
    let (w, p) = match phrase {
        None => Wallet::create(None, "", cfg, client, "", Some(0)).unwrap(),
        Some(p) => (
            Wallet::restore(None, "", cfg, client, p, "").unwrap(),
            p.to_string(),
        ),
    };
    (with_mock_pow(w), floor, p)
}

#[test]
#[allow(clippy::too_many_lines)]
fn auto_tier_follows_the_node_minimum() {
    let node = new_node();
    let (b, _) = wallet(&node);
    let dest = b.address(0).unwrap();
    let (mut w, floor, phrase) = floor_wallet(&node, cfg(), None);
    mine(&node, w.subaddress_pd(0).unwrap(), 75);
    w.sync().unwrap();

    // Room (minimum 0): auto is the default tier 0.
    let q0 = w.estimate_fee(&req(&dest, 0)).unwrap();
    assert_eq!(q0.tier, 0);
    assert_eq!(w.estimate_fee(&req(&dest, TIER_AUTO)).unwrap(), q0);
    let q3 = w.estimate_fee(&req(&dest, 3)).unwrap();
    assert_eq!((q3.tier, q3.fee), (3, 1000 * q0.fee));
    // Not a tier.
    assert!(matches!(
        w.estimate_fee(&req(&dest, 4)),
        Err(WalletError::Invalid(_))
    ));

    // The node's mempool is full below tier 2.
    *floor.lock().unwrap() = Some(2);
    let q = w.estimate_fee(&req(&dest, TIER_AUTO)).unwrap();
    assert_eq!((q.tier, q.fee), (2, 25 * q0.fee));
    assert_eq!(w.estimate_fee(&req(&dest, 3)).unwrap(), q3);
    assert!(matches!(
        w.estimate_fee(&req(&dest, 1)),
        Err(WalletError::TierTooLow { tier: 1, min: 2 })
    ));
    // An explicit tier below the minimum fails before anything is reserved or built.
    let before = mempool_len(&node);
    let sent = |w: &Wallet| {
        w.transfers()
            .unwrap()
            .iter()
            .filter(|t| t.direction == Direction::Out)
            .count()
    };
    let sent_before = sent(&w);
    let err = w.build_transfer(&req(&dest, 0)).unwrap_err();
    assert!(
        matches!(err, WalletError::TierTooLow { tier: 0, min: 2 }),
        "{err}"
    );
    assert!(err.to_string().contains("use tier 2 or auto"), "{err}");
    assert_eq!(sent(&w), sent_before, "nothing recorded");
    assert_eq!(mempool_len(&node), before);
    // Auto pays the minimum and the node takes it.
    let p = w.build_transfer(&req(&dest, TIER_AUTO)).unwrap();
    assert_eq!((p.tx.fee_tier, p.fee), (2, q.fee));
    w.broadcast(&p.txid).unwrap();
    assert_eq!(mempool_len(&node), before + 1);

    // A node that accepts no tier: auto and explicit tiers both stop early.
    *floor.lock().unwrap() = None;
    for t in [TIER_AUTO, 3] {
        assert!(matches!(
            w.build_transfer(&req(&dest, t)),
            Err(WalletError::NoTierAccepted)
        ));
        assert!(matches!(
            w.estimate_fee(&req(&dest, t)),
            Err(WalletError::NoTierAccepted)
        ));
    }
    // A minimum outside FEE_TIERS counts as "none".
    *floor.lock().unwrap() = Some(4);
    assert!(matches!(
        w.estimate_fee(&req(&dest, TIER_AUTO)),
        Err(WalletError::NoTierAccepted)
    ));
    assert_eq!(mempool_len(&node), before + 1);

    // A configured default tier: auto = max(default, node minimum).
    let mut c1 = cfg();
    c1.default_tier = 1;
    let (mut w1, floor1, _) = floor_wallet(&node, c1, Some(&phrase));
    w1.sync().unwrap();
    assert_eq!(w1.estimate_fee(&req(&dest, TIER_AUTO)).unwrap().tier, 1);
    *floor1.lock().unwrap() = Some(3);
    assert_eq!(w1.estimate_fee(&req(&dest, TIER_AUTO)).unwrap().tier, 3);
    *floor1.lock().unwrap() = Some(0);
    assert_eq!(w1.estimate_fee(&req(&dest, 0)).unwrap().tier, 0);

    // The fee cap still applies: a node minimum that makes the fee exceed it is refused (the
    // wallet never falls back to a tier the node would refuse).
    let mut capped = cfg();
    capped.max_fee = Some(10 * q0.fee);
    let (mut w2, floor2, _) = floor_wallet(&node, capped, Some(&phrase));
    *floor2.lock().unwrap() = Some(2);
    let max = 10 * q0.fee;
    assert!(matches!(
        w2.build_transfer(&req(&dest, TIER_AUTO)),
        Err(WalletError::FeeTooHigh { max: m, .. }) if m == max
    ));
    *floor2.lock().unwrap() = Some(1);
    let p = w2.build_transfer(&req(&dest, TIER_AUTO)).unwrap();
    assert_eq!(p.tx.fee_tier, 1);
    assert!(p.fee <= max);
    w2.broadcast(&p.txid).unwrap();
    assert_eq!(mempool_len(&node), before + 2);
}

/// Over the daemon's RPC: the wallet reads `min_accept_tier` from `get_fee_info`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rpc_node_reports_min_accept_tier() {
    let node = new_node();
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().unwrap(), node.clone())
        .await
        .unwrap();
    let t = tokio::task::spawn_blocking(move || {
        kd_wallet::RpcNode::new(&format!("http://{addr}"))
            .unwrap()
            .min_accept_tier()
    })
    .await
    .unwrap();
    assert_eq!(t.unwrap(), Some(0));
    handle.stop().ok();
}
