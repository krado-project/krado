//! Split sending and consolidation (07 §7.3) against an in-process node: a payment that needs
//! three transactions (exact fee per transaction, the quote, coin control), abandoning on a
//! failure, consolidation of the smallest notes into the wallet's own change channel, and one
//! history entry per own transaction (self-payments flagged).
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use kd_consensus::weight::{implied_fee, nominal_weight};
use kd_core::types::{Shape, Tx, Witness};
use kd_wallet::build::Consolidation;
use kd_wallet::node::{ChainBlock, NodeClient};
use kd_wallet::records::{Dest, Source};
use kd_wallet::userdata::CoinStatus;
use kd_wallet::wallet::Direction;
use kd_wallet::{TransferRequest, Wallet, WalletError};

fn req(dest: &str, amount: u64) -> TransferRequest {
    TransferRequest {
        destination: dest.to_string(),
        amount,
        tier: 0,
        inputs: None,
    }
}

/// Implied fee at tier 0 of a transaction built now: `shape` 0 = 2→2, 1 = 8→2.
fn fee(node: &Shared, shape: usize, first_contact: bool) -> u64 {
    let n = node.lock().unwrap();
    let a = n.state().tip().height - 9;
    let f = n.state().f_min_at(a).unwrap();
    let p = params();
    let len = [211u64, 427][shape] + if first_contact { 1_120 } else { 0 };
    let w = nominal_weight(&p, len, p.witness_max[shape]);
    u64::try_from(implied_fee(&p, 0, f, w).unwrap()).unwrap()
}

/// Spendable notes, largest first: `(rho, value)`.
fn spendable(w: &Wallet) -> Vec<([u8; 36], u64)> {
    let mut v: Vec<([u8; 36], u64)> = w
        .coins()
        .unwrap()
        .into_iter()
        .filter(|c| c.status == CoinStatus::Spendable)
        .map(|c| (c.note.rho, c.note.value))
        .collect();
    v.sort_by_key(|(_, v)| std::cmp::Reverse(*v));
    v
}

fn sum(v: &[([u8; 36], u64)]) -> u64 {
    v.iter().map(|(_, x)| x).sum()
}

/// A funded wallet A (about 30 spendable coinbase notes, with its seed phrase) and a
/// recipient B.
fn setup_with_phrase() -> (Shared, Wallet, Wallet, String) {
    let node = new_node();
    let (mut a, phrase) = wallet(&node);
    let (b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 100);
    a.sync().unwrap();
    assert!(spendable(&a).len() > 2 * 8);
    (node, a, b, phrase)
}

fn setup() -> (Shared, Wallet, Wallet) {
    let (node, a, b, _) = setup_with_phrase();
    (node, a, b)
}

#[test]
#[allow(clippy::too_many_lines)]
fn split_payment_in_three_transactions() {
    let (node, mut a, mut b) = setup();
    let dest = b.address(0).unwrap();
    let notes = spendable(&a);
    // Every transaction is a first contact (the channel of the first is not confirmed yet).
    let (f2, f8) = (fee(&node, 0, true), fee(&node, 1, true));
    let first = sum(&notes[..8]) - f8;
    let second = sum(&notes[8..16]) - f8;
    let amount = first + second + 1;

    // One transaction cannot pay it; the split quote can.
    assert!(matches!(
        a.estimate_fee(&req(&dest, amount)),
        Err(WalletError::InsufficientFunds { .. })
    ));
    let q = a.estimate_fee_split(&req(&dest, amount)).unwrap();
    assert_eq!((q.txs, q.total_inputs), (3, 17));
    assert_eq!(q.total_fee, u128::from(2 * f8 + f2));
    assert_eq!((q.fee, q.shape, q.inputs), (f8, Shape::EightToTwo, 8));
    assert!(q.first_contact);
    assert_eq!(q.max_amount, first);
    let max = a.estimate_fee_split(&req(&dest, 0)).unwrap();
    let all: u64 = notes
        .chunks(8)
        .map(|c| sum(c) - if c.len() <= 2 { f2 } else { f8 })
        .sum();
    assert_eq!(max.max_amount_total, all);
    assert_eq!(max.txs, notes.len().div_ceil(8));
    assert!(matches!(
        a.estimate_fee_split(&req(&dest, all + 1)),
        Err(WalletError::InsufficientFunds { .. })
    ));
    // A payment that fits one transaction quotes as before.
    let small = a.estimate_fee_split(&req(&dest, 1_000)).unwrap();
    assert_eq!(small, a.estimate_fee(&req(&dest, 1_000)).unwrap());
    assert_eq!(small.txs, 1);

    // Build all three: the eight largest notes, the next eight, then the smallest single note.
    let txs = a.build_transfer_split(&req(&dest, amount)).unwrap();
    assert_eq!(txs.len(), 3);
    assert_eq!(
        txs.iter()
            .map(|p| (p.amount, p.fee, p.inputs))
            .collect::<Vec<_>>(),
        vec![(first, f8, 8), (second, f8, 8), (1, f2, 1)]
    );
    let spent_rhos: Vec<[u8; 36]> = txs
        .iter()
        .flat_map(|p| a.sent(&p.txid).unwrap().unwrap().inputs)
        .collect();
    let mut expect: Vec<[u8; 36]> = notes[..16].iter().map(|(r, _)| *r).collect();
    expect.push(notes.last().unwrap().0);
    let mut got = spent_rhos.clone();
    got.sort_unstable();
    expect.sort_unstable();
    // Equal-valued notes are interchangeable: compare values where rhos differ.
    let value_of = |r: &[u8; 36]| notes.iter().find(|(x, _)| x == r).unwrap().1;
    let mut gv: Vec<u64> = got.iter().map(value_of).collect();
    let mut ev: Vec<u64> = expect.iter().map(value_of).collect();
    gv.sort_unstable();
    ev.sort_unstable();
    assert_eq!(gv, ev);
    assert_eq!(
        a.balance().unwrap().locked,
        u128::from(sum_of(&notes, &got))
    );
    for p in &txs {
        a.broadcast(&p.txid).unwrap();
    }
    mine(&node, BURN, 1);
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(amount));

    // History: one entry per transaction, no incoming entries for their change.
    let h = a.transfers().unwrap();
    for p in &txs {
        let rows: Vec<_> = h.iter().filter(|t| t.txid == Some(p.txid)).collect();
        assert_eq!(rows.len(), 1, "one entry per transaction");
        assert_eq!(rows[0].direction, Direction::Out);
        assert!(!rows[0].self_transfer);
        assert_eq!(rows[0].amount, u128::from(p.amount) + u128::from(p.fee));
    }
}

fn sum_of(notes: &[([u8; 36], u64)], rhos: &[[u8; 36]]) -> u64 {
    rhos.iter()
        .map(|r| notes.iter().find(|(x, _)| x == r).unwrap().1)
        .sum()
}

#[test]
fn split_with_coin_control_uses_only_the_chosen_notes() {
    let (node, mut a, b) = setup();
    let dest = b.address(0).unwrap();
    let notes = spendable(&a);
    // Ten of the smallest notes.
    let chosen: Vec<([u8; 36], u64)> = notes[notes.len() - 10..].to_vec();
    let (f2, f8) = (fee(&node, 0, true), fee(&node, 1, true));
    let amount = sum(&chosen) - f8 - f2;
    let mut r = req(&dest, amount);
    r.inputs = Some(chosen.iter().map(|(rho, _)| *rho).collect());
    let q = a.estimate_fee_split(&r).unwrap();
    assert_eq!((q.txs, q.total_inputs), (2, 10));
    assert_eq!(q.max_amount_total, amount);
    let txs = a.build_transfer_split(&r).unwrap();
    let mut used: Vec<[u8; 36]> = txs
        .iter()
        .flat_map(|p| a.sent(&p.txid).unwrap().unwrap().inputs)
        .collect();
    used.sort_unstable();
    let mut want: Vec<[u8; 36]> = chosen.iter().map(|(rho, _)| *rho).collect();
    want.sort_unstable();
    assert_eq!(used, want);
    assert_eq!(txs.iter().map(|p| p.amount).sum::<u64>(), amount);
    // Notes that are not spendable, and no notes at all.
    let mut r = req(&dest, 1);
    r.inputs = Some(
        (0..=200)
            .map(|i| [u8::try_from(i % 256).unwrap(); 36])
            .collect(),
    );
    assert!(matches!(
        a.estimate_fee_split(&r),
        Err(WalletError::Invalid(_))
    ));
    r.inputs = Some(Vec::new());
    assert!(matches!(
        a.estimate_fee_split(&r),
        Err(WalletError::Invalid(_))
    ));
}

/// The in-process node; `mempool` fails once its countdown reaches zero.
struct FailAfter(InProc, Arc<AtomicUsize>);

impl NodeClient for FailAfter {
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
        if self
            .1
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_err()
        {
            return Err(WalletError::Node("injected failure".into()));
        }
        self.0.mempool()
    }
}

#[test]
fn a_failed_split_abandons_what_was_built() {
    let (node, a0, b, phrase) = setup_with_phrase();
    drop(a0);
    let budget = Arc::new(AtomicUsize::new(usize::MAX));
    let mut a = with_mock_pow(
        Wallet::restore(
            None,
            "",
            cfg(),
            Box::new(FailAfter(InProc(node.clone()), budget.clone())),
            &phrase,
            "",
        )
        .unwrap(),
    );
    a.sync().unwrap();
    let dest = b.address(0).unwrap();
    let notes = spendable(&a);
    let amount = sum(&notes[..16]) - 2 * fee(&node, 1, true) + 1;
    // Mempool requests: plan, build 1, re-plan, build 2 (fails), ...
    budget.store(3, Ordering::SeqCst);
    let err = a.build_transfer_split(&req(&dest, amount)).unwrap_err();
    assert!(matches!(err, WalletError::Node(_)), "{err}");
    budget.store(usize::MAX, Ordering::SeqCst);
    // Nothing stays locked or pending; the first transaction is abandoned.
    assert_eq!(a.balance().unwrap().locked, 0);
    assert_eq!(spendable(&a).len(), notes.len());
    assert!(a.transfers().unwrap().iter().all(|t| t.height.is_some()));
    // And the payment then goes through.
    let txs = a.build_transfer_split(&req(&dest, amount)).unwrap();
    assert_eq!(txs.len(), 3);
}

#[test]
fn consolidation_merges_the_smallest_notes_into_own_change() {
    let (node, mut a, _) = setup();
    let notes = spendable(&a);
    let total = a.balance().unwrap().total;
    let f8 = fee(&node, 1, false);
    let two = Consolidation {
        max_txs: Some(2),
        below: None,
    };
    let txs = a.build_consolidation(0, &two).unwrap();
    assert_eq!(txs.len(), 2);
    let mut small: Vec<u64> = notes.iter().rev().take(16).map(|(_, v)| *v).collect();
    small.sort_unstable();
    let mut merged = Vec::new();
    for p in &txs {
        assert_eq!((p.fee, p.inputs, p.amount), (f8, 8, 0));
        let s = a.sent(&p.txid).unwrap().unwrap();
        let ins: Vec<[u8; 36]> = s.inputs.clone();
        merged.extend(
            ins.iter()
                .map(|r| notes.iter().find(|(x, _)| x == r).unwrap().1),
        );
        // Pending: one self-transfer entry whose amount is the fee.
        let rows: Vec<_> = a
            .transfers()
            .unwrap()
            .into_iter()
            .filter(|t| t.txid == Some(p.txid))
            .collect();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].self_transfer && rows[0].height.is_none());
        assert_eq!(rows[0].amount, u128::from(f8));
    }
    merged.sort_unstable();
    assert_eq!(merged, small, "the 16 smallest notes");
    for p in &txs {
        a.broadcast(&p.txid).unwrap();
    }
    mine(&node, BURN, 1);
    a.sync().unwrap();
    assert_eq!(a.balance().unwrap().total, total - 2 * u128::from(f8));
    // The merged notes are on the change channel.
    for p in &txs {
        let outs: Vec<_> = a
            .notes()
            .unwrap()
            .into_iter()
            .filter(|n| matches!(n.source, Source::Output { txid, .. } if txid == p.txid))
            .collect();
        assert_eq!(outs.len(), 2);
        assert!(outs.iter().all(|n| n.dest == Dest::Internal));
        let ins = sum_of(&notes, &a.sent(&p.txid).unwrap().unwrap().inputs);
        assert_eq!(outs.iter().map(|n| n.value).sum::<u64>(), ins - f8);
        let rows: Vec<_> = a
            .transfers()
            .unwrap()
            .into_iter()
            .filter(|t| t.txid == Some(p.txid))
            .collect();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].self_transfer);
        assert_eq!(rows[0].direction, Direction::Out);
        assert_eq!(rows[0].amount, u128::from(f8));
        assert_eq!(rows[0].detail, "self");
    }
    // Limits and nothing to do.
    let zero = Consolidation {
        max_txs: Some(0),
        below: None,
    };
    assert!(matches!(
        a.build_consolidation(0, &zero),
        Err(WalletError::Invalid(_))
    ));
    let (mut empty, _) = wallet(&node);
    assert!(
        empty
            .build_consolidation(0, &Consolidation::default())
            .unwrap()
            .is_empty()
    );
    assert!(
        empty
            .build_consolidation(0, &Consolidation::everything())
            .unwrap()
            .is_empty()
    );
}

/// D182: "send everything" pays every spendable note in as many transactions as needed (as
/// Monero's `sweep_all`); consolidating everything merges every note, and "below X" only
/// the notes worth less than X (as `sweep_below`).
#[test]
fn send_everything_and_consolidate_everything() {
    let (node, mut a, mut b) = setup();
    let dest = b.address(0).unwrap();
    let notes = spendable(&a);
    let n = notes.len();
    let q = a.estimate_fee_split(&req(&dest, 0)).unwrap();
    assert_eq!(q.txs, n.div_ceil(8));
    assert_eq!(q.total_inputs, n, "every note");
    let pv = a.preview_transfer(&req(&dest, 0)).unwrap();
    assert_eq!(pv.txs.len(), q.txs);
    assert_eq!(
        pv.txs.iter().map(|t| u128::from(t.fee)).sum::<u128>(),
        q.total_fee
    );
    let txs = a.build_transfer_split(&req(&dest, 0)).unwrap();
    assert_eq!(txs.len(), q.txs);
    assert_eq!(
        txs.iter().map(|p| p.amount).sum::<u64>(),
        q.max_amount_total
    );
    for p in &txs {
        a.broadcast(&p.txid).unwrap();
    }
    mine(&node, BURN, 1);
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(q.max_amount_total));

    // Consolidation of a wallet with more notes: everything, then only notes below X.
    // `groups(k)`: transactions merging `k` notes, 8 each (a single note left is not merged).
    let groups = |k: usize| k / 8 + usize::from(k % 8 >= 2);
    let (node, mut a, _) = setup();
    mine(&node, a.subaddress_pd(0).unwrap(), 40);
    a.sync().unwrap();
    let notes = spendable(&a);
    let n = notes.len();
    assert!(
        n > 8 * 4,
        "more notes than the default 4 transactions merge"
    );
    let all = a
        .preview_consolidation(0, &Consolidation::everything())
        .unwrap();
    assert_eq!(all.len(), groups(n));
    assert_eq!(
        a.preview_consolidation(0, &Consolidation::default())
            .unwrap()
            .len(),
        4
    );
    // Only notes below the median value.
    let mut vals: Vec<u64> = notes.iter().map(|(_, v)| *v).collect();
    vals.sort_unstable();
    let x = vals[n / 2];
    let small = vals.iter().filter(|v| **v < x).count();
    assert!(small >= 2);
    let below = Consolidation {
        max_txs: None,
        below: Some(x),
    };
    let txs = a.build_consolidation(0, &below).unwrap();
    assert_eq!(txs.len(), groups(small));
    for p in &txs {
        let s = a.sent(&p.txid).unwrap().unwrap();
        assert!(
            s.inputs
                .iter()
                .all(|r| notes.iter().find(|(x2, _)| x2 == r).unwrap().1 < x)
        );
    }
    for p in &txs {
        a.abandon(&p.txid).unwrap();
    }
    let txs = a
        .build_consolidation(0, &Consolidation::everything())
        .unwrap();
    assert_eq!(txs.len(), groups(n));
    assert_eq!(
        txs.iter().map(|p| p.inputs).sum::<usize>(),
        n - usize::from(n % 8 == 1)
    );
}

/// A duplicate rejection does not acknowledge the retry and does not undo the earlier
/// acknowledgement or release the transaction's inputs.
#[test]
fn a_repeated_broadcast_keeps_the_transaction_pending() {
    let (node, mut a, mut b) = setup();
    let dest = b.address(0).unwrap();
    let p = a.build_transfer(&req(&dest, 5_000_000)).unwrap();
    a.broadcast(&p.txid).unwrap();
    let locked = a.balance().unwrap().locked;
    assert!(locked > 0);
    assert!(matches!(
        a.broadcast(&p.txid),
        Err(WalletError::SendUnconfirmed { txid, cause })
            if txid == p.txid && matches!(*cause, WalletError::Rejected(_))
    ));
    let sent = a.sent(&p.txid).unwrap().unwrap();
    assert!(sent.public);
    assert_eq!(sent.status, kd_wallet::records::SentStatus::Broadcast);
    assert_eq!(a.balance().unwrap().locked, locked);
    let rows: Vec<_> = a
        .transfers()
        .unwrap()
        .into_iter()
        .filter(|t| t.txid == Some(p.txid))
        .collect();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].height.is_none(), "still pending");
    mine(&node, BURN, 1);
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, 5_000_000);
    // Once mined, the node refuses it again (spent nullifiers): it stays a mined payment.
    assert!(a.broadcast(&p.txid).is_err());
    a.sync().unwrap();
    let rows: Vec<_> = a
        .transfers()
        .unwrap()
        .into_iter()
        .filter(|t| t.txid == Some(p.txid))
        .collect();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].height.is_some());
}

#[test]
fn a_payment_to_an_own_address_is_one_self_transfer() {
    let (node, mut a, mut b) = setup();
    let own = a.address(3).unwrap();
    let p = a.build_transfer(&req(&own, 5_000_000)).unwrap();
    let pending: Vec<_> = a
        .transfers()
        .unwrap()
        .into_iter()
        .filter(|t| t.txid == Some(p.txid))
        .collect();
    assert_eq!(pending.len(), 1);
    assert!(pending[0].self_transfer);
    assert_eq!(pending[0].amount, u128::from(p.fee));
    a.broadcast(&p.txid).unwrap();
    // A payment to someone else (with change).
    let q = a
        .build_transfer(&req(&b.address(0).unwrap(), 7_000_000))
        .unwrap();
    a.broadcast(&q.txid).unwrap();
    mine(&node, BURN, 1);
    a.sync().unwrap();
    b.sync().unwrap();
    let h = a.transfers().unwrap();
    let mine_rows: Vec<_> = h.iter().filter(|t| t.txid == Some(p.txid)).collect();
    assert_eq!(mine_rows.len(), 1, "no separate incoming entry");
    assert_eq!(mine_rows[0].direction, Direction::Out);
    assert!(mine_rows[0].self_transfer);
    assert_eq!(mine_rows[0].amount, u128::from(p.fee));
    assert!(
        a.notes()
            .unwrap()
            .iter()
            .any(|n| n.dest == Dest::Sub(3) && n.value == 5_000_000)
    );
    let other: Vec<_> = h.iter().filter(|t| t.txid == Some(q.txid)).collect();
    assert_eq!(other.len(), 1);
    assert_eq!(other[0].direction, Direction::Out);
    assert!(!other[0].self_transfer);
    assert_eq!(other[0].amount, u128::from(7_000_000 + q.fee));
    // The recipient sees one incoming entry.
    let hb: Vec<_> = b
        .transfers()
        .unwrap()
        .into_iter()
        .filter(|t| t.txid == Some(q.txid))
        .collect();
    assert_eq!(hb.len(), 1);
    assert_eq!(hb[0].direction, Direction::In);
    assert_eq!(hb[0].amount, 7_000_000);
}
