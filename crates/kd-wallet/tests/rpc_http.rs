//! The wallet against the node's JSON-RPC over plain HTTP, with a wallet file that is closed
//! and reopened.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use kd_wallet::{RpcNode, TransferRequest, Wallet};

const COIN: u64 = 1_000_000_000_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wallet_over_json_rpc_with_persistent_file() {
    let node = new_node();
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().unwrap(), node.clone())
        .await
        .unwrap();
    let url = format!("http://{addr}");
    tokio::task::spawn_blocking(move || {
        let dir = tempfile::tempdir().unwrap();
        let pa = dir.path().join("a.wallet");
        let rpc = || Box::new(RpcNode::new(&url).unwrap());
        let (a, phrase) =
            Wallet::create(Some(&pa), PASSWORD, cfg(), rpc(), "pass", Some(0)).unwrap();
        let mut a = with_mock_pow(a);
        let (b, _) = Wallet::create(None, "", cfg(), rpc(), "", Some(0)).unwrap();
        let mut b = with_mock_pow(b);
        let pd = a.subaddress_pd(0).unwrap();
        mine(&node, pd, 75);
        a.sync().unwrap();
        assert_eq!(a.balance().unwrap().total, coinbase_total(&node, &pd));
        // B pays A's subaddress 1 later.
        mine(&node, BURN, 1);
        let full1 = a.address(1).unwrap();
        // B needs funds: A pays B first.
        let t = a
            .transfer(&TransferRequest {
                destination: b.address(0).unwrap(),
                amount: 5 * COIN,
                tier: 1,
                inputs: None,
            })
            .unwrap();
        // The pending payment is visible through get_mempool.
        assert_eq!(b.node().mempool().unwrap().len(), 1);
        mine(&node, BURN, 11);
        b.sync().unwrap();
        assert_eq!(b.balance().unwrap().spendable, u128::from(5 * COIN));
        let p = b
            .build_transfer(&TransferRequest {
                destination: full1,
                amount: COIN,
                tier: 0,
                inputs: None,
            })
            .unwrap();
        b.broadcast(&p.txid).unwrap();
        mine(&node, BURN, 1);
        a.sync().unwrap();
        let bal = a.balance().unwrap();
        let tx = a.sent(&t).unwrap().unwrap();
        drop(a);
        // Reopen the file: same state; the seed phrase is kept.
        assert!(matches!(
            Wallet::open(&pa, "wrong password", cfg(), rpc()),
            Err(kd_wallet::WalletError::WrongPassword)
        ));
        let mut a = with_mock_pow(Wallet::open(&pa, PASSWORD, cfg(), rpc()).unwrap());
        assert_eq!(a.balance().unwrap(), bal);
        assert_eq!(
            a.mnemonic().as_deref().map(String::as_str),
            Some(phrase.as_str())
        );
        assert_eq!(a.sent(&t).unwrap().unwrap(), tx);
        a.sync().unwrap();
        assert!(
            a.notes()
                .unwrap()
                .iter()
                .any(|n| n.value == COIN && n.dest == kd_wallet::records::Dest::Sub(1))
        );
        // Opening with the wrong network fails.
        drop(a);
        let mut other = cfg();
        other.network = kd_crypto::address::Network::Mainnet;
        assert!(Wallet::open(&pa, PASSWORD, other, rpc()).is_err());
    })
    .await
    .unwrap();
    handle.stop().unwrap();
}
