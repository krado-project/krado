//! Reorg handling: rewinding to the fork point (journal), re-inclusion of transactions, note
//! paths across the new branch, and the full-rescan fallback for a reorg below the base.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use kd_wallet::records::Dest;
use kd_wallet::{TransferRequest, Wallet};

const COIN: u64 = 1_000_000_000_000;

fn req(dest: &str, amount: u64) -> TransferRequest {
    TransferRequest {
        destination: dest.to_string(),
        amount,
        tier: 0,
        inputs: None,
    }
}

#[test]
fn reorg_rewinds_and_recovers() {
    let node = new_node();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wallet.db");
    let password = "fixture wallet password";
    let inproc = || Box::new(InProc(node.clone()));
    let (a, _) = Wallet::create(Some(&path), password, cfg(), inproc(), "", Some(0)).unwrap();
    let mut a = with_mock_pow(a);
    let (mut b, _) = wallet(&node);
    let to_b = b.address(1).unwrap();
    let followup = req(&to_b, COIN);
    let pd_a = a.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 75);
    let fork_h = height(&node);
    // Branch 1: A pays B; blocks pay A.
    let t = a.transfer(&req(&to_b, 3 * COIN)).unwrap();
    mine(&node, pd_a, 3);
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(3 * COIN));
    let fee = a.sent(&t).unwrap().unwrap().fee;
    assert_eq!(
        a.balance().unwrap().total,
        coinbase_total(&node, &pd_a) - u128::from(3 * COIN + fee)
    );
    drop(a);
    let mut a = with_mock_pow(Wallet::open(&path, password, cfg(), inproc()).unwrap());
    assert!(!a.estimate_fee(&followup).unwrap().first_contact);

    // Branch 2 (heavier): built on another node from the fork point, without the payment.
    let other = new_node();
    copy_blocks(&node, &other, 1, fork_h);
    mine(&other, BURN, 5);
    copy_blocks(&other, &node, fork_h + 1, fork_h + 5);
    assert_eq!(height(&node), fork_h + 5);
    // The node returned the payment to its mempool.
    assert_eq!(mempool_len(&node), 1);
    let rep = b.sync().unwrap();
    assert_eq!(rep.rolled_back, 3);
    assert!(!rep.rescanned);
    assert_eq!(b.balance().unwrap().total, 0);
    let rep = a.sync().unwrap();
    assert_eq!(rep.rolled_back, 3);
    // Coinbase of the orphaned blocks is gone; the payment is pending again (inputs locked).
    let bal = a.balance().unwrap();
    assert_eq!(bal.total, coinbase_total(&node, &pd_a));
    assert!(bal.locked > 0);
    assert!(a.estimate_fee(&followup).unwrap().first_contact);

    // Re-inclusion on the new branch.
    mine(&node, BURN, 1);
    b.sync().unwrap();
    a.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(3 * COIN));
    assert!(b.notes().unwrap().iter().all(|n| n.dest == Dest::Sub(1)));
    assert_eq!(
        a.balance().unwrap().total,
        coinbase_total(&node, &pd_a) - u128::from(3 * COIN + fee)
    );
    // Spending works with note paths built on the new branch (also for the contact channel).
    mine(&node, BURN, 10);
    let p = a.build_transfer(&followup).unwrap();
    assert!(p.tx.outputs[usize::from(p.payment_index)].kem_ct.is_none());
    a.broadcast(&p.txid).unwrap();
    b.transfer(&req(&a.address(0).unwrap(), COIN)).unwrap();
    mine(&node, BURN, 1);
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(
        b.balance().unwrap().total,
        u128::from(4 * COIN)
            - u128::from(COIN)
            - u128::from(
                b.transfers()
                    .unwrap()
                    .iter()
                    .filter_map(|t| t.fee)
                    .sum::<u64>()
            )
    );
}

#[test]
fn reorg_below_the_base_triggers_a_full_rescan() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let pd_a = a.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 140);
    a.sync().unwrap();
    assert_eq!(a.balance().unwrap().total, coinbase_total(&node, &pd_a));
    // A different chain (only genesis in common), longer than the reorg depth.
    let other = new_node();
    mine(&other, BURN, 5);
    mine(&other, pd_a, 140);
    a.set_node(Box::new(InProc(other.clone())));
    let rep = a.sync().unwrap();
    assert!(rep.rescanned);
    assert_eq!(a.balance().unwrap().total, coinbase_total(&other, &pd_a));
    // And it can spend on that chain.
    let (b, _) = wallet(&other);
    a.transfer(&req(&b.address(0).unwrap(), COIN)).unwrap();
    mine(&other, BURN, 1);
    a.sync().unwrap();
}

#[test]
fn deep_reorg_beyond_coinbase_maturity() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    let pd_a = a.subaddress_pd(0).unwrap();
    let pd_b = b.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 80);
    let fork_h = height(&node);
    // 70 blocks on branch 1: B mines, A pays B twice.
    a.transfer(&req(&b.address(0).unwrap(), 2 * COIN)).unwrap();
    mine(&node, pd_b, 35);
    a.transfer(&req(&b.address(0).unwrap(), COIN)).unwrap();
    mine(&node, pd_b, 35);
    a.sync().unwrap();
    b.sync().unwrap();
    assert!(b.balance().unwrap().total > u128::from(3 * COIN));
    // Branch 2: 75 blocks mined by A.
    let other = new_node();
    copy_blocks(&node, &other, 1, fork_h);
    mine(&other, pd_a, 75);
    copy_blocks(&other, &node, fork_h + 1, fork_h + 75);
    assert_eq!(height(&node), fork_h + 75);
    let rep = b.sync().unwrap();
    assert_eq!(rep.rolled_back, 70);
    assert!(!rep.rescanned);
    a.sync().unwrap();
    // B's coinbases are gone. The first payment is back in the mempool; the second one's
    // anchor was on the orphaned branch, so it is dead and its inputs are unlocked.
    assert_eq!(mempool_len(&node), 1);
    assert_eq!(b.balance().unwrap().total, 0);
    let bal = a.balance().unwrap();
    assert_eq!(bal.total, coinbase_total(&node, &pd_a));
    assert!(bal.locked > 0);
    mine(&node, BURN, 1);
    a.sync().unwrap();
    assert_eq!(a.balance().unwrap().locked, 0);
    // Resend the dropped payment (a fresh counter: the dropped one stays reserved).
    let t = a.transfer(&req(&b.address(0).unwrap(), COIN)).unwrap();
    assert_eq!(
        a.sent(&t)
            .unwrap()
            .unwrap()
            .outputs
            .iter()
            .find(|o| o.role == kd_wallet::records::OutRole::Payment)
            .unwrap()
            .n,
        2
    );
    mine(&node, BURN, 1);
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(3 * COIN));
    let fees: u128 = a
        .transfers()
        .unwrap()
        .iter()
        .filter(|t| t.height.is_some())
        .filter_map(|t| t.fee)
        .map(u128::from)
        .sum();
    assert_eq!(
        a.balance().unwrap().total,
        coinbase_total(&node, &pd_a) - u128::from(3 * COIN) - fees
    );
}
