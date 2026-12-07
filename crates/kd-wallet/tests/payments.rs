//! Every specified payment kind against an in-process node: first contact to a full
//! address, a later payment on the contact channel, a first contact to a second subaddress, a
//! deposit address, change via the self channel (including zero-value change),
//! shapes 2→2 and 8→2, dummy inputs. Balances are checked on both sides.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use kd_consensus::weight::{implied_fee, nominal_weight};
use kd_core::types::Shape;
use kd_wallet::TransferRequest;
use kd_wallet::build::PendingTx;
use kd_wallet::records::{Dest, OutRole};
use kd_wallet::wallet::Direction;

const COIN: u64 = 1_000_000_000_000;

fn req(dest: &str, amount: u64) -> TransferRequest {
    TransferRequest {
        destination: dest.to_string(),
        amount,
        tier: 0,
        inputs: None,
    }
}

/// Expected implied fee of a plain 2→2 transaction built now (anchor = tip − 9).
fn plain_fee(node: &Shared) -> u64 {
    let n = node.lock().unwrap();
    let a = n.state().tip().height - 9;
    let f = n.state().f_min_at(a).unwrap();
    let p = params();
    let w = nominal_weight(&p, 211, p.witness_max[0]);
    u64::try_from(implied_fee(&p, 0, f, w).unwrap()).unwrap()
}

struct Ledger {
    a_out: u128,
    b_in: u128,
    b_fees: u128,
}

fn pay(a: &mut kd_wallet::Wallet, l: &mut Ledger, r: &TransferRequest) -> PendingTx {
    let p = a.build_transfer(r).unwrap();
    a.broadcast(&p.txid).unwrap();
    l.a_out += u128::from(r.amount) + u128::from(p.fee);
    l.b_in += u128::from(r.amount);
    p
}

#[test]
#[allow(clippy::too_many_lines)]
fn every_payment_kind_with_balances() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    let pd_a = a.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 80);
    a.sync().unwrap();
    assert_eq!(a.balance().unwrap().total, coinbase_total(&node, &pd_a));
    assert!(a.balance().unwrap().immature > 0);
    let mut l = Ledger {
        a_out: 0,
        b_in: 0,
        b_fees: 0,
    };

    // 1. First contact to a full address; a single note → one dummy input.
    let full1 = b.address(1).unwrap();
    let p = pay(&mut a, &mut l, &req(&full1, 3 * COIN));
    let pi = usize::from(p.payment_index);
    assert!(p.tx.outputs[pi].kem_ct.is_some());
    assert!(p.tx.outputs[1 - pi].kem_ct.is_none());
    assert_eq!(p.tx.shape, Shape::TwoToTwo);
    let s = a.sent(&p.txid).unwrap().unwrap();
    assert_eq!(s.inputs.len(), 1, "one real input plus a dummy");
    assert_eq!(p.tx.encode().len(), 1_331);
    mine(&node, BURN, 1);
    b.sync().unwrap();
    let notes = b.notes().unwrap();
    assert_eq!(notes.len(), 1);
    assert_eq!(notes[0].dest, Dest::Sub(1));
    assert_eq!(notes[0].value, 3 * COIN);

    // 2. A later payment on the contact channel (n = 1, no ciphertext).
    let p = pay(&mut a, &mut l, &req(&full1, 2 * COIN));
    assert!(p.tx.outputs.iter().all(|o| o.kem_ct.is_none()));
    let s = a.sent(&p.txid).unwrap().unwrap();
    let pay_out = s
        .outputs
        .iter()
        .find(|o| o.role == OutRole::Payment)
        .unwrap();
    assert_eq!(pay_out.n, 1);
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, l.b_in);

    // 3. A first contact to another subaddress of B (a new contact channel).
    mine(&node, BURN, 11);
    let full2 = b.address(2).unwrap();
    let p = pay(&mut a, &mut l, &req(&full2, COIN));
    assert!(p.tx.outputs[usize::from(p.payment_index)].kem_ct.is_some());
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert!(
        b.notes()
            .unwrap()
            .iter()
            .any(|n| n.dest == Dest::Sub(2) && n.value == COIN)
    );

    // 4. Deposit address (twice: n = 0, 1).
    let (j, dep) = b.new_deposit_address().unwrap();
    pay(&mut a, &mut l, &req(&dep, COIN + COIN / 2));
    mine(&node, BURN, 1);
    let p = pay(&mut a, &mut l, &req(&dep, COIN / 4));
    let s = a.sent(&p.txid).unwrap().unwrap();
    assert_eq!(
        s.outputs
            .iter()
            .find(|o| o.role == OutRole::Payment)
            .unwrap()
            .n,
        1
    );
    mine(&node, BURN, 1);
    b.sync().unwrap();
    let deposits: Vec<u64> = b
        .notes()
        .unwrap()
        .iter()
        .filter(|n| n.dest == Dest::Deposit(j))
        .map(|n| n.value)
        .collect();
    assert_eq!(deposits.len(), 2);
    assert_eq!(deposits.iter().sum::<u64>(), COIN + COIN / 2 + COIN / 4);

    // 5. 2→2 with two real inputs (more than any single coinbase note).
    let p = pay(&mut a, &mut l, &req(&full1, 40 * COIN));
    assert_eq!(p.tx.shape, Shape::TwoToTwo);
    assert_eq!(a.sent(&p.txid).unwrap().unwrap().inputs.len(), 2);
    mine(&node, BURN, 1);

    // 6. 8→2: needs three notes, padded with five dummies.
    let p = pay(&mut a, &mut l, &req(&full1, 100 * COIN));
    assert_eq!(p.tx.shape, Shape::EightToTwo);
    assert_eq!(p.tx.nullifiers.len(), 8);
    assert_eq!(a.sent(&p.txid).unwrap().unwrap().inputs.len(), 3);
    assert_eq!(p.tx.encode().len(), 427);
    mine(&node, BURN, 1);

    // 7. Zero-value change: spend one note exactly (value = amount + fee).
    a.sync().unwrap();
    let fee = plain_fee(&node);
    let tip = a.synced_height().unwrap().unwrap();
    let note = a
        .notes()
        .unwrap()
        .into_iter()
        .filter(|n| n.spent.is_none() && n.dest == Dest::Sub(0))
        .find(|n| n.position.is_some() && n.height + 70 <= tip)
        .unwrap();
    let mut r = req(&dep, note.value - fee);
    r.inputs = Some(vec![note.rho]);
    let p = pay(&mut a, &mut l, &r);
    assert_eq!(p.fee, fee);
    let s = a.sent(&p.txid).unwrap().unwrap();
    assert_eq!(
        s.outputs
            .iter()
            .find(|o| o.role == OutRole::Change)
            .unwrap()
            .value,
        0
    );
    mine(&node, BURN, 1);

    // Balances on both sides.
    a.sync().unwrap();
    b.sync().unwrap();
    assert_eq!(mempool_len(&node), 0);
    let ab = a.balance().unwrap();
    assert_eq!(ab.total, coinbase_total(&node, &pd_a) - l.a_out);
    assert_eq!(ab.locked, 0);
    assert_eq!(b.balance().unwrap().total, l.b_in - l.b_fees);
    // Change notes exist on the self channel (including the zero-value one).
    let change: Vec<u64> = a
        .notes()
        .unwrap()
        .iter()
        .filter(|n| n.dest == Dest::Internal)
        .map(|n| n.value)
        .collect();
    assert!(change.len() >= 8);
    assert!(change.contains(&0));
    // History: B sees only incoming payments.
    let tb = b.transfers().unwrap();
    assert_eq!(
        tb.iter().filter(|t| t.direction == Direction::In).count(),
        8
    );
    assert_eq!(
        tb.iter().filter(|t| t.direction == Direction::Out).count(),
        0
    );
}
