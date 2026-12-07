//! The channel counter bound and the deep scan (07 §7.1, §7.3, D190), against an in-process
//! node with mock proofs: a payment on a counter far beyond the payee's look-ahead window — what
//! a compromised payer's PC can produce — is missed by the normal scan and found and credited by
//! a deep scan of the channel, also after a full rescan; a wallet never pays on a counter
//! `n ≥ 2^20` (a deposit address is refused, a contact channel is replaced by a new first
//! contact).
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use kd_core::types::{Tx, Witness};
use kd_wallet::deepscan::DeepScanTarget;
use kd_wallet::node::{ChainBlock, NodeClient};
use kd_wallet::records::OutRole;
use kd_wallet::{MAX_CHANNEL_COUNTER, TransferRequest, Wallet, WalletError};

const COIN: u64 = 1_000_000_000_000;

/// The ordinary scan and the discovery pass still have data. Only the subsequent replay
/// starting at this exact height is temporarily unavailable.
struct ReplayUnavailable(InProc, u64);

impl NodeClient for ReplayUnavailable {
    fn tip(&self) -> kd_wallet::Result<(u64, kd_core::ids::Id)> {
        self.0.tip()
    }

    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        if from == self.1 {
            Ok(Vec::new())
        } else {
            self.0.blocks(from, count)
        }
    }

    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        self.0.f_min(height)
    }

    fn send_raw_transaction(
        &self,
        tx: &Tx,
        witness: &Witness,
    ) -> kd_wallet::Result<kd_core::ids::Id> {
        self.0.send_raw_transaction(tx, witness)
    }

    fn mempool(&self) -> kd_wallet::Result<Vec<Tx>> {
        self.0.mempool()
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

/// The channel counter of the payment output of a sent transaction.
fn payment_n(w: &Wallet, txid: &kd_core::ids::Id) -> u32 {
    w.sent(txid)
        .unwrap()
        .unwrap()
        .outputs
        .iter()
        .find(|o| o.role == OutRole::Payment)
        .unwrap()
        .n
}

/// D190: a deposit payment on counter `2^20 − 1` (the last one a wallet builds) is not found
/// by the payee's normal scan; a deep scan of the deposit address finds it, the rescan credits
/// it as a spendable note, and it stays credited after a full rescan. The payer's next payment
/// would need counter `2^20`: refused.
#[test]
fn a_deep_scan_finds_a_deposit_payment_at_the_last_counter() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 80);
    a.sync().unwrap();
    let (j, dep) = b.new_deposit_address().unwrap();

    // A compromised PC jumps the counter: the payment uses 2^20 − 1.
    a.test_set_counter_seen(&dep, MAX_CHANNEL_COUNTER - 2)
        .unwrap();
    let p = a.build_transfer(&req(&dep, 3 * COIN)).unwrap();
    assert_eq!(payment_n(&a, &p.txid), MAX_CHANNEL_COUNTER - 1);
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    let paid_at = height(&node);

    // The normal scan misses it.
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, 0);

    mine(&node, BURN, 1);
    b.sync().unwrap();
    let retained = height(&node);
    let retained_id = b.block_id(retained).unwrap();
    b.set_node(Box::new(ReplayUnavailable(InProc(node.clone()), paid_at)));
    assert!(
        matches!(b.deep_scan(DeepScanTarget::Deposit(j)), Err(WalletError::Node(e)) if e.contains("exact retained tip"))
    );
    assert_eq!(b.synced_height().unwrap(), Some(retained));
    assert_eq!(b.block_id(retained).unwrap(), retained_id);
    assert_eq!(b.balance().unwrap().total, 0);
    b.set_node(Box::new(InProc(node.clone())));
    // Counters from the interrupted deep scan were not published either.
    b.full_rescan_reset().unwrap();
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, 0);

    // A deep scan of another deposit address finds nothing; of this one, the payment.
    let r = b.deep_scan(DeepScanTarget::Deposit(j + 1)).unwrap();
    assert_eq!((r.channels, r.found.len(), r.sync), (1, 0, None));
    let r = b.deep_scan(DeepScanTarget::Deposit(j)).unwrap();
    assert_eq!(r.channels, 1);
    assert_eq!(r.found.len(), 1, "{r:?}");
    let hit = &r.found[0];
    assert_eq!(
        (hit.height, hit.txid, hit.n, hit.value),
        (paid_at, p.txid, MAX_CHANNEL_COUNTER - 1, 3 * COIN)
    );
    assert_eq!(r.sync.unwrap().height, height(&node));
    assert_eq!(b.balance().unwrap().total, u128::from(3 * COIN));
    // Found once: a second deep scan finds nothing new.
    let r = b.deep_scan(DeepScanTarget::Deposit(j)).unwrap();
    assert!(r.found.is_empty(), "{r:?}");

    // The note is spendable (its position in the note tree is right): B pays A with it.
    mine(&node, BURN, 10);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().spendable, u128::from(3 * COIN));
    let back = b.transfer(&req(&a.address(0).unwrap(), COIN)).unwrap();
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert!(
        b.transfers()
            .unwrap()
            .iter()
            .any(|t| t.txid == Some(back) && t.height.is_some())
    );

    // A full rescan keeps the counters the deep scan found.
    let before = b.balance().unwrap().total;
    b.full_rescan_reset().unwrap();
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, before);

    // The bound (07 §7.3): the payer's next counter would be 2^20.
    a.sync().unwrap();
    assert!(matches!(
        a.build_transfer(&req(&dep, COIN)),
        Err(WalletError::CounterLimit("deposit"))
    ));
}

/// D190 for a contact channel of a type-0 payer: a payment far ahead on the channel is found by
/// a deep scan of the subaddress's contact channels; at the bound the payer makes a new first
/// contact instead of using counter `2^20`.
#[test]
fn contact_channels_deep_scan_and_bound() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 80);
    a.sync().unwrap();
    let (i, full) = b.new_address().unwrap();

    // A first contact opens the channel; once it is confirmed, a payment far ahead on it.
    let p = a.build_transfer(&req(&full, COIN)).unwrap();
    assert!(p.tx.outputs.iter().any(|o| o.kem_ct.is_some()));
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    a.sync().unwrap();
    a.test_set_counter_seen(&full, MAX_CHANNEL_COUNTER - 2)
        .unwrap();
    let p = a.build_transfer(&req(&full, 2 * COIN)).unwrap();
    assert!(p.tx.outputs.iter().all(|o| o.kem_ct.is_none()));
    assert_eq!(payment_n(&a, &p.txid), MAX_CHANNEL_COUNTER - 1);
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(COIN));
    // Subaddress 0 received nothing; subaddress `i` has the channel.
    let r = b.deep_scan(DeepScanTarget::Subaddress(0)).unwrap();
    assert_eq!((r.channels, r.found.len()), (0, 0));
    let r = b.deep_scan(DeepScanTarget::Subaddress(i)).unwrap();
    assert_eq!(r.channels, 1);
    assert_eq!(r.found.len(), 1, "{r:?}");
    assert_eq!(r.found[0].n, MAX_CHANNEL_COUNTER - 1);
    assert_eq!(b.balance().unwrap().total, u128::from(3 * COIN));

    // The next counter would be 2^20: a new first contact instead, which B finds normally.
    a.sync().unwrap();
    let p = a.build_transfer(&req(&full, COIN)).unwrap();
    assert!(p.tx.outputs.iter().any(|o| o.kem_ct.is_some()));
    assert_eq!(payment_n(&a, &p.txid), 0);
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(4 * COIN));

    // The self channel: the wallet's own change is all within the window.
    let r = a.deep_scan(DeepScanTarget::SelfChannel).unwrap();
    assert_eq!((r.channels, r.found.len()), (1, 0));
}

/// A deep scan of the self channel needs the full viewing key; of a deposit address the wallet
/// does not watch, an error.
#[test]
fn deep_scan_targets_are_checked() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    mine(&node, BURN, 2);
    let ivk = a.export_viewkey(false).unwrap();
    let mut v = with_mock_pow(
        Wallet::from_viewing_key(None, "", cfg(), Box::new(InProc(node.clone())), &ivk, 0).unwrap(),
    );
    assert!(matches!(
        v.deep_scan(DeepScanTarget::SelfChannel),
        Err(WalletError::NoFullViewingKey(_))
    ));
    assert!(matches!(
        a.deep_scan(DeepScanTarget::Deposit(1_000)),
        Err(WalletError::Invalid(_))
    ));
}

/// A payment beyond the window whose tag the window covers only later (another payer's
/// payments extend it after the block was scanned) was still never credited: the deep scan
/// decides by what was credited, not by the tag index as it is now (review of D190).
#[test]
fn a_tag_indexed_after_its_block_is_still_found() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (mut c, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 40);
    mine(&node, c.subaddress_pd(0).unwrap(), 40);
    mine(&node, BURN, 60);
    a.sync().unwrap();
    c.sync().unwrap();
    let (j, dep) = b.new_deposit_address().unwrap();
    // A compromised payer pays counter 21, beyond the payee's window [0, 20).
    a.test_set_counter_seen(&dep, 20).unwrap();
    let p = a.build_transfer(&req(&dep, 5 * COIN)).unwrap();
    assert_eq!(payment_n(&a, &p.txid), 21);
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    // Another payer of the same address uses counters 0, 1, 2: the hit on 2 extends the
    // payee's window to 22, over the tag of 21, after its block was scanned.
    for k in 0..3 {
        c.sync().unwrap();
        let p = c.build_transfer(&req(&dep, COIN)).unwrap();
        assert_eq!(payment_n(&c, &p.txid), k);
        c.broadcast(&p.txid).unwrap();
        mine(&node, BURN, 1);
    }
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(3 * COIN));
    let r = b.deep_scan(DeepScanTarget::Deposit(j)).unwrap();
    assert_eq!(r.found.len(), 1, "{r:?}");
    assert_eq!(r.found[0].n, 21);
    assert_eq!(b.balance().unwrap().total, u128::from(8 * COIN));
    assert!(
        b.deep_scan(DeepScanTarget::Deposit(j))
            .unwrap()
            .found
            .is_empty()
    );
}

/// Two payments prepared before either opening is confirmed use independent first contacts.
/// Both can be credited regardless of which is mined first. The receiver's exact opening gate
/// is covered separately by `lookup_waits_for_the_exact_contact_opening`.
#[test]
fn unconfirmed_contact_payments_have_independent_openings() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 80);
    a.sync().unwrap();
    let (_, full) = b.new_address().unwrap();
    let first = a.build_transfer(&req(&full, COIN)).unwrap();
    let second = a.build_transfer(&req(&full, 2 * COIN)).unwrap();
    for payment in [&first, &second] {
        assert_eq!(payment_n(&a, &payment.txid), 0);
        assert!(
            payment.tx.outputs[usize::from(payment.payment_index)]
                .kem_ct
                .is_some()
        );
    }
    a.broadcast(&second.txid).unwrap();
    mine(&node, BURN, 1);
    a.broadcast(&first.txid).unwrap();
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(3 * COIN));
}
