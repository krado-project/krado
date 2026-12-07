//! The send confirmation shows what is built (07 §7.14): the breakdown of every transaction
//! from `Wallet::preview_transfer` / `Wallet::preview_consolidation` (payments, change, fee
//! tier, implied fee) equals the `Summary` of the transaction then built — for a single
//! payment, a split payment and consolidations. A confirmed build refuses a transaction whose
//! breakdown differs from the confirmed one before anything is reserved.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use kd_wallet::build::{Consolidation, PendingTx, summary_json};
use kd_wallet::summary::Breakdown;
use kd_wallet::userdata::CoinStatus;
use kd_wallet::{TransferRequest, Wallet, WalletError};

const COIN: u64 = 1_000_000_000_000;

/// A consolidation of at most `n` transactions.
fn txs(n: usize) -> Consolidation {
    Consolidation {
        max_txs: Some(n),
        below: None,
    }
}

fn req(dest: &str, amount: u64) -> TransferRequest {
    TransferRequest {
        destination: dest.to_string(),
        amount,
        tier: 0,
        inputs: None,
    }
}

fn spendable_total(w: &Wallet) -> u64 {
    w.coins()
        .unwrap()
        .into_iter()
        .filter(|c| c.status == CoinStatus::Spendable)
        .map(|c| c.note.value)
        .sum()
}

fn breakdowns(txs: &[PendingTx]) -> Vec<Breakdown> {
    txs.iter().map(|p| p.summary.breakdown()).collect()
}

/// A wallet with about 30 spendable coinbase notes and a recipient wallet.
fn setup() -> (Shared, Wallet, Wallet) {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 100);
    a.sync().unwrap();
    (node, a, b)
}

#[test]
#[allow(clippy::too_many_lines)]
fn the_preview_is_what_is_built() {
    let (node, mut a, b) = setup();
    let dest = b.address(0).unwrap();
    let pd_b = b.subaddress_pd(0).unwrap();

    // One transaction: the payment to B's pd, the change, the tier and the implied fee.
    let p = a.preview_transfer(&req(&dest, 3 * COIN)).unwrap();
    assert_eq!(p.txs.len(), 1);
    assert_eq!(
        p.quote,
        a.estimate_fee_split(&req(&dest, 3 * COIN)).unwrap()
    );
    let t = &p.txs[0];
    assert_eq!(t.payments, vec![(pd_b, 3 * COIN)]);
    assert_eq!((t.tier, t.fee), (p.quote.tier, p.quote.fee));
    let built = a
        .build_transfer_split_confirmed(&req(&dest, 3 * COIN), &p.txs)
        .unwrap();
    assert_eq!(breakdowns(&built), p.txs);
    let s = &built[0].summary;
    assert_eq!(s.txid, built[0].txid);
    assert_eq!(s.payments[0].0, usize::from(built[0].payment_index));
    // Inputs = payment + change + fee.
    let sent = a.sent(&built[0].txid).unwrap().unwrap();
    let inputs: u128 = a
        .coins()
        .unwrap()
        .iter()
        .filter(|c| sent.inputs.contains(&c.note.rho))
        .map(|c| u128::from(c.note.value))
        .sum();
    assert_eq!(
        inputs,
        u128::from(3 * COIN) + u128::from(s.change) + u128::from(s.fee)
    );
    a.broadcast(&built[0].txid).unwrap();
    mine(&node, BURN, 1);
    a.sync().unwrap();

    // A split payment: one breakdown per transaction, in build order.
    let amount = spendable_total(&a) / 10 * 7;
    let p = a.preview_transfer(&req(&dest, amount)).unwrap();
    assert!(p.txs.len() >= 2, "{} transactions", p.txs.len());
    assert_eq!(p.txs.len(), p.quote.txs);
    assert_eq!(
        p.txs.iter().map(|t| u128::from(t.fee)).sum::<u128>(),
        p.quote.total_fee
    );
    assert_eq!(
        p.txs.iter().map(Breakdown::amount).sum::<u128>(),
        u128::from(amount)
    );
    let built = a
        .build_transfer_split_confirmed(&req(&dest, amount), &p.txs)
        .unwrap();
    assert_eq!(breakdowns(&built), p.txs);
    for t in &built {
        a.broadcast(&t.txid).unwrap();
    }

    // Consolidations: no payment, the merged value is change.
    let c = a.preview_consolidation(0, &txs(2)).unwrap();
    assert!(!c.is_empty());
    assert!(c.iter().all(|t| t.payments.is_empty() && t.change > 0));
    let built = a.build_consolidation_confirmed(0, &txs(2), &c).unwrap();
    assert_eq!(breakdowns(&built), c);

    // The JSON the front ends show.
    let j = summary_json(&p.txs, Some(&dest));
    assert_eq!(j["txs"].as_array().unwrap().len(), p.txs.len());
    assert_eq!(j["txs"][0]["payments"][0]["address"], dest.as_str());
    assert_eq!(j["txs"][0]["payments"][0]["pd"], hex::encode(pd_b));
    assert_eq!(j["amount"], amount.to_string());
    assert_eq!(j["tier"], 0);
    assert_eq!(
        j["fee"],
        p.txs
            .iter()
            .map(|t| u128::from(t.fee))
            .sum::<u128>()
            .to_string()
    );
}

#[test]
fn a_changed_summary_is_refused_before_building() {
    let (_node, mut a, b) = setup();
    let dest = b.address(0).unwrap();
    let locked = a.balance().unwrap().locked;

    let p = a.preview_transfer(&req(&dest, 2 * COIN)).unwrap();
    let mut wrong = p.txs.clone();
    wrong[0].fee += 1;
    assert!(matches!(
        a.build_transfer_split_confirmed(&req(&dest, 2 * COIN), &wrong),
        Err(WalletError::SummaryChanged)
    ));
    // A different number of transactions than confirmed.
    assert!(matches!(
        a.build_transfer_split_confirmed(&req(&dest, 2 * COIN), &[]),
        Err(WalletError::SummaryChanged)
    ));
    let mut two = p.txs.clone();
    two.push(p.txs[0].clone());
    assert!(matches!(
        a.build_transfer_split_confirmed(&req(&dest, 2 * COIN), &two),
        Err(WalletError::SummaryChanged)
    ));
    let mut wrong = a.preview_consolidation(0, &txs(1)).unwrap();
    wrong[0].change -= 1;
    assert!(matches!(
        a.build_consolidation_confirmed(0, &txs(1), &wrong),
        Err(WalletError::SummaryChanged)
    ));
    // Nothing stays locked.
    assert_eq!(a.balance().unwrap().locked, locked);
    // The confirmed summary itself is built.
    let built = a
        .build_transfer_split_confirmed(&req(&dest, 2 * COIN), &p.txs)
        .unwrap();
    assert_eq!(breakdowns(&built), p.txs);
}

#[test]
fn a_type0_wallet_previews_its_summaries_too() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 100);
    a.sync().unwrap();
    let dest = b.address(0).unwrap();

    let p = a.preview_transfer(&req(&dest, COIN)).unwrap();
    let built = a.build_transfer(&req(&dest, COIN)).unwrap();
    assert_eq!(vec![built.summary.breakdown()], p.txs);
    a.abandon(&built.txid).unwrap();

    let amount = spendable_total(&a) / 10 * 7;
    let p = a.preview_transfer(&req(&dest, amount)).unwrap();
    assert!(p.txs.len() >= 2);
    let built = a.build_transfer_split(&req(&dest, amount)).unwrap();
    assert_eq!(breakdowns(&built), p.txs);
    for t in &built {
        a.abandon(&t.txid).unwrap();
    }

    let c = a.preview_consolidation(0, &txs(3)).unwrap();
    let built = a.build_consolidation(0, &txs(3)).unwrap();
    assert_eq!(breakdowns(&built), c);
}
