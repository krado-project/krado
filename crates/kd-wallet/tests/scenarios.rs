//! Recovery from seed, view-only wallets, duplicate tags, counter gap limit, payment proofs.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use std::collections::BTreeSet;

use kd_consensus::state::TX_SYSTEM_ID;
use kd_core::types::{Proof, Witness};
use kd_wallet::node::NodeClient;
use kd_wallet::proofs::{OutputRef, PaymentProof};
use kd_wallet::records::{Dest, NoteRec, OutKind, OutRole};
use kd_wallet::wallet::Direction;
use kd_wallet::{TransferRequest, Wallet, WalletError};

const COIN: u64 = 1_000_000_000_000;

fn req(dest: &str, amount: u64) -> TransferRequest {
    TransferRequest {
        destination: dest.to_string(),
        amount,
        tier: 0,
        inputs: None,
    }
}

fn note_set(w: &Wallet) -> BTreeSet<([u8; 36], u64, bool)> {
    w.notes()
        .unwrap()
        .iter()
        .map(|n| (n.rho, n.value, n.spent.is_some()))
        .collect()
}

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

fn change_n(w: &Wallet, txid: &kd_core::ids::Id) -> u32 {
    w.sent(txid)
        .unwrap()
        .unwrap()
        .outputs
        .iter()
        .find(|o| o.role == OutRole::Change)
        .unwrap()
        .n
}

#[test]
fn recovery_from_seed() {
    let node = new_node();
    let (mut a, phrase) = wallet(&node);
    let (mut b, b_phrase) = wallet(&node);
    let pd_a = a.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 80);
    // A pays B (first contact, contact channel, deposit), receiving change each time.
    let fb = b.address(0).unwrap();
    for _ in 0..3 {
        b.new_deposit_address().unwrap();
    }
    let (deposit_index, db) = b.new_deposit_address().unwrap();
    assert_eq!(deposit_index, 3);
    let t1 = a.transfer(&req(&fb, 2 * COIN)).unwrap();
    mine(&node, BURN, 1);
    let t2 = a.transfer(&req(&fb, COIN)).unwrap();
    mine(&node, BURN, 1);
    a.transfer(&req(&db, COIN)).unwrap();
    mine(&node, BURN, 1);
    // B pays A's subaddress 30 (unissued, inside the gap limit) and A's primary address.
    mine(&node, BURN, 10);
    let a30 = a.address(30).unwrap();
    b.transfer(&req(&a30, COIN / 2)).unwrap();
    mine(&node, BURN, 1);
    b.transfer(&req(&a.address(0).unwrap(), COIN / 3)).unwrap();
    mine(&node, BURN, 1);
    a.sync().unwrap();
    assert!(a.notes().unwrap().iter().any(|n| n.dest == Dest::Sub(30)));
    let last_change = change_n(&a, &t2) + 1; // the deposit payment used the next self counter

    let mut a2 = restore(&node, &phrase);
    let rep = a2.sync().unwrap();
    assert!(rep.blocks > 90);
    // Received notes, change and spends are recovered.
    assert_eq!(note_set(&a2), note_set(&a));
    assert_eq!(a2.balance().unwrap(), a.balance().unwrap());
    assert!(a2.notes().unwrap().iter().any(|n| n.dest == Dest::Internal));
    assert!(a2.notes().unwrap().iter().any(|n| n.spent.is_some()));
    // Allocating a new address skips the highest subaddress found by the checked scan.
    let (fresh, address) = a2.new_address().unwrap();
    assert_eq!(fresh, 31);
    assert_ne!(address, a30);
    assert_eq!(a2.new_address().unwrap().0, fresh + 1);
    // The contact list is not recoverable: paying B again makes a new first contact, and the
    // self counter continues after the highest one on chain.
    assert!(a2.contacts().unwrap().is_empty());
    let p = a2.build_transfer(&req(&fb, COIN)).unwrap();
    assert!(p.tx.outputs[usize::from(p.payment_index)].kem_ct.is_some());
    assert!(change_n(&a2, &p.txid) > last_change);
    a2.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    b.sync().unwrap();
    // B now has two contact channels from the same payer on subaddress 0, both credited.
    let from_a: u64 = b
        .notes()
        .unwrap()
        .iter()
        .filter(|n| n.dest == Dest::Sub(0))
        .map(|n| n.value)
        .sum();
    assert_eq!(from_a, 2 * COIN + COIN + COIN);

    let mut b2 = restore(&node, &b_phrase);
    b2.sync().unwrap();
    assert!(
        b2.notes()
            .unwrap()
            .iter()
            .any(|n| n.dest == Dest::Deposit(deposit_index))
    );
    assert!(b2.issued_deposit_indexes().unwrap().is_empty());
    let (first, address) = b2.new_deposit_address().unwrap();
    assert_eq!(first, deposit_index + 1);
    assert_ne!(address, db);
    assert_eq!(b2.new_deposit_address().unwrap().0, first + 1);
    assert_eq!(b2.issued_deposit_indexes().unwrap(), vec![first, first + 1]);
    assert!(matches!(
        b2.set_label(Dest::Deposit(deposit_index), "not issued here"),
        Err(WalletError::NotFound(_))
    ));
    b2.set_label(Dest::Deposit(deposit_index), "").unwrap();
    b2.set_label(Dest::Deposit(first), "issued here").unwrap();
    assert_eq!(
        b2.label(Dest::Deposit(first)).unwrap().as_deref(),
        Some("issued here")
    );
    b2.full_rescan_reset().unwrap();
    assert_eq!(b2.issued_deposit_indexes().unwrap(), vec![first, first + 1]);
    let _ = t1;
}

#[test]
fn mining_key_payouts_are_found_restored_and_spent() {
    // 02 §2.7, 07 §7.12 (D167): coinbase outputs to the mining destinations pd_{0,j} of the
    // wallet's mining key are detected (with gaps), recovered from the seed, and spendable.
    let node = new_node();
    let (mut a, phrase) = wallet(&node);
    let (mut b, _) = wallet(&node);
    let key = kd_core::keys::MiningKey::decode(
        kd_crypto::address::Network::Testnet,
        &a.mining_key().unwrap(),
    )
    .unwrap();
    let pd = |j: u32| key.pd_bytes(j).unwrap();
    mine(&node, pd(0), 3);
    mine(&node, pd(7), 2);
    mine(&node, pd(9_000), 70);
    a.sync().unwrap();
    let mined = coinbase_total(&node, &pd(0))
        + coinbase_total(&node, &pd(7))
        + coinbase_total(&node, &pd(9_000));
    let notes = a.notes().unwrap();
    assert!(notes.iter().any(|n| n.dest == Dest::Mining(0)));
    assert!(notes.iter().any(|n| n.dest == Dest::Mining(7)));
    assert!(notes.iter().any(|n| n.dest == Dest::Mining(9_000)));
    let total: u128 = notes.iter().map(|n| u128::from(n.value)).sum();
    assert_eq!(total, mined);
    // Beyond the lookahead from the highest index paid (9 000 + 10 000): not watched.
    mine(&node, pd(19_001), 1);
    a.sync().unwrap();
    assert!(
        !a.notes()
            .unwrap()
            .iter()
            .any(|n| n.dest == Dest::Mining(19_001))
    );
    // A restore from the seed finds them too.
    let mut a2 = restore(&node, &phrase);
    a2.sync().unwrap();
    assert_eq!(note_set(&a2), note_set(&a));
    // Matured mining notes are spendable like any note of the account.
    mine(&node, BURN, 10);
    a.sync().unwrap();
    let fb = b.address(0).unwrap();
    a.transfer(&req(&fb, COIN)).unwrap();
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(COIN));
    // The lookahead in force can be read back (krado-lite raises a lowered one).
    assert_eq!(a.mining_lookahead().unwrap(), kd_wallet::MINING_LOOKAHEAD);
    a.set_mining_lookahead(500).unwrap();
    assert_eq!(a.mining_lookahead().unwrap(), 500);
}

#[test]
fn view_only_wallets() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    let pd_a = a.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 75);
    a.transfer(&req(&b.address(0).unwrap(), 5 * COIN)).unwrap();
    mine(&node, BURN, 11);
    b.transfer(&req(&a.address(4).unwrap(), 2 * COIN)).unwrap();
    mine(&node, BURN, 1);
    a.sync().unwrap();

    let ivk_s = a.export_viewkey(false).unwrap();
    let fvk_s = a.export_viewkey(true).unwrap();
    assert!(ivk_s.starts_with("kdvt1") && fvk_s.starts_with("kdxt1"));
    let mut iv = with_mock_pow(
        Wallet::from_viewing_key(None, "", cfg(), Box::new(InProc(node.clone())), &ivk_s, 0)
            .unwrap(),
    );
    let mut fv = with_mock_pow(
        Wallet::from_viewing_key(None, "", cfg(), Box::new(InProc(node.clone())), &fvk_s, 0)
            .unwrap(),
    );
    iv.sync().unwrap();
    fv.sync().unwrap();
    assert_eq!(iv.level(), "incoming-view");
    assert_eq!(fv.level(), "full-view");

    // FVK: everything (received, change, spends).
    let full: Vec<NoteRec> = a.notes().unwrap();
    assert_eq!(note_set(&fv), note_set(&a));
    assert_eq!(fv.balance().unwrap().total, a.balance().unwrap().total);
    assert!(fv.notes().unwrap().iter().any(|n| n.dest == Dest::Internal));
    let out = fv
        .transfers()
        .unwrap()
        .into_iter()
        .find(|t| t.direction == Direction::Out)
        .unwrap();
    let s = a.sent(&out.txid.unwrap()).unwrap().unwrap();
    assert_eq!(out.amount, u128::from(5 * COIN + s.fee));

    // IVK: incoming only — no change, no spends.
    let inc = iv.notes().unwrap();
    assert!(
        inc.iter()
            .all(|n| n.dest != Dest::Internal && n.spent.is_none())
    );
    let expect: BTreeSet<[u8; 36]> = full
        .iter()
        .filter(|n| n.dest != Dest::Internal)
        .map(|n| n.rho)
        .collect();
    assert_eq!(inc.iter().map(|n| n.rho).collect::<BTreeSet<_>>(), expect);
    assert!(
        inc.iter()
            .any(|n| n.dest == Dest::Sub(4) && n.value == 2 * COIN)
    );
    assert!(
        iv.transfers()
            .unwrap()
            .iter()
            .all(|t| t.direction == Direction::In)
    );
    // Neither can spend.
    for w in [&mut iv, &mut fv] {
        assert!(matches!(
            w.transfer(&req(&b.address(0).unwrap(), 1)),
            Err(WalletError::ViewOnly(_))
        ));
    }
    assert!(iv.export_viewkey(true).is_err());
}

#[test]
fn duplicate_tags_from_concurrent_devices_are_both_found() {
    let node = new_node();
    let (mut a1, phrase) = wallet(&node);
    let mut a2 = restore(&node, &phrase);
    let (mut b, b_phrase) = wallet(&node);
    let pd_a = a1.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 75);
    a1.sync().unwrap();
    a2.sync().unwrap();
    let (_, dep) = b.new_deposit_address().unwrap();
    let spendable: Vec<NoteRec> = a1
        .notes()
        .unwrap()
        .into_iter()
        .filter(|n| n.position.is_some() && n.height <= 5)
        .collect();
    // Both devices build before either sees the other's transaction: same deposit counter,
    // same self counter, different inputs.
    let mut r1 = req(&dep, COIN);
    r1.inputs = Some(vec![spendable[0].rho]);
    let mut r2 = req(&dep, 2 * COIN);
    r2.inputs = Some(vec![spendable[1].rho]);
    let p1 = a1.build_transfer(&r1).unwrap();
    let p2 = a2.build_transfer(&r2).unwrap();
    assert_eq!(payment_n(&a1, &p1.txid), payment_n(&a2, &p2.txid));
    assert_eq!(change_n(&a1, &p1.txid), change_n(&a2, &p2.txid));
    let tag = |p: &kd_wallet::build::PendingTx| p.tx.outputs[usize::from(p.payment_index)].tag;
    assert_eq!(tag(&p1), tag(&p2));
    a1.broadcast(&p1.txid).unwrap();
    a2.broadcast(&p2.txid).unwrap();
    mine(&node, BURN, 1);
    b.sync().unwrap();
    let deps: Vec<u64> = b.notes().unwrap().iter().map(|n| n.value).collect();
    assert_eq!(deps.len(), 2);
    assert_eq!(deps.iter().sum::<u64>(), 3 * COIN);
    // Both change outputs (same self tag) are found by either device and on rescan.
    a1.sync().unwrap();
    let fees = u128::from(p1.fee + p2.fee);
    let expect = coinbase_total(&node, &pd_a) - u128::from(3 * COIN) - fees;
    assert_eq!(a1.balance().unwrap().total, expect);
    let mut a3 = restore(&node, &phrase);
    a3.sync().unwrap();
    assert_eq!(a3.balance().unwrap().total, expect);
    let mut b2 = restore(&node, &b_phrase);
    b2.sync().unwrap();
    assert_eq!(b2.balance().unwrap().total, u128::from(3 * COIN));
}

#[test]
fn counter_gap_limit() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (b, _) = wallet(&node);
    let (mut c, _) = wallet(&node);
    let pd_a = a.subaddress_pd(0).unwrap();
    // Dropped transactions keep their inputs locked: enough mature coinbase notes for all.
    mine(&node, pd_a, 100);
    let (_, dep) = c.new_deposit_address().unwrap();
    let (_, dep_c2) = c.new_deposit_address().unwrap();
    let full_b = b.address(0).unwrap();
    // A dropped transaction: broadcast (the node accepted it, then lost it), never mined. Its
    // counters stay reserved (it may be on the network).
    let dropped = |a: &mut Wallet, dest: &str| -> u32 {
        a.set_node(Box::new(Lossy(node.clone(), SendMode::Drop)));
        let t = a.transfer(&req(dest, COIN)).unwrap();
        a.set_node(Box::new(InProc(node.clone())));
        payment_n(a, &t)
    };
    // Deposit channel: confirmed n = 0, then dropped 1..5, a confirmed payment elsewhere,
    // dropped 6..9; n = 10 is refused.
    let t = a.transfer(&req(&dep, COIN)).unwrap();
    assert_eq!(payment_n(&a, &t), 0);
    mine(&node, BURN, 1);
    for k in 1..=5 {
        assert_eq!(dropped(&mut a, &dep), k);
    }
    let fc = a.transfer(&req(&full_b, COIN)).unwrap();
    assert_eq!(payment_n(&a, &fc), 0);
    mine(&node, BURN, 1);
    for k in 6..=9 {
        assert_eq!(dropped(&mut a, &dep), k);
    }
    assert!(matches!(
        a.build_transfer(&req(&dep, COIN)),
        Err(WalletError::GapLimit("deposit"))
    ));
    // Contact channel: dropped n = 1..4, a confirmed payment elsewhere, dropped 5..9; the next
    // payment would need n = 10 and becomes a new first contact instead.
    for k in 1..=4 {
        assert_eq!(dropped(&mut a, &full_b), k);
    }
    a.transfer(&req(&dep_c2, COIN)).unwrap();
    mine(&node, BURN, 1);
    for k in 5..=9 {
        assert_eq!(dropped(&mut a, &full_b), k);
    }
    let p = a.build_transfer(&req(&full_b, COIN)).unwrap();
    assert!(p.tx.outputs[usize::from(p.payment_index)].kem_ct.is_some());
    assert_eq!(payment_n(&a, &p.txid), 0);
    let contacts: Vec<_> = a
        .contacts()
        .unwrap()
        .into_iter()
        .filter(|c| c.kind == OutKind::Contact)
        .collect();
    assert_eq!(contacts.len(), 2);
    // Counters are never reused: the change counter is above every reserved one.
    assert!(change_n(&a, &p.txid) > change_n(&a, &fc) + 13);
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    // The recipient sees both first contacts.
    let mut b = b;
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(2 * COIN));
    c.sync().unwrap();
    assert_eq!(c.balance().unwrap().total, u128::from(2 * COIN));
}

#[test]
fn payment_proofs_valid_and_forged() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (b, _) = wallet(&node);
    let pd_a = a.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 75);
    let full_b = b.address(2).unwrap();
    let dep_b = b.deposit_address(0).unwrap();
    let t_fc = a.transfer(&req(&full_b, 3 * COIN)).unwrap();
    mine(&node, BURN, 1);
    let t_c = a.transfer(&req(&full_b, 2 * COIN)).unwrap();
    mine(&node, BURN, 1);
    let t_d = a.transfer(&req(&dep_b, COIN)).unwrap();
    mine(&node, BURN, 1);
    a.sync().unwrap();

    // A third party (any wallet with node access) verifies.
    let (mut verifier, _) = wallet(&node);
    // Proofs are checked against the verifier's own (synced) chain.
    verifier.sync().unwrap();
    let p_fc = a.payment_proof(&t_fc).unwrap();
    let p_c = a.payment_proof(&t_c).unwrap();
    let p_d = a.payment_proof(&t_d).unwrap();
    assert!(matches!(p_fc, PaymentProof::FirstContact { .. }));
    assert!(matches!(p_c, PaymentProof::Contact { n: 1, .. }));
    assert!(matches!(p_d, PaymentProof::Deposit { n: 0, .. }));
    let rt = PaymentProof::from_hex(&p_c.to_hex()).unwrap();
    assert_eq!(rt, p_c);
    assert_eq!(
        verifier.verify_payment_proof(&full_b, &p_fc).unwrap(),
        3 * COIN
    );
    assert_eq!(
        verifier.verify_payment_proof(&full_b, &p_c).unwrap(),
        2 * COIN
    );
    assert_eq!(verifier.verify_payment_proof(&dep_b, &p_d).unwrap(), COIN);

    // Wrong recipient, tampered eseed, wrong counter, kind mismatch.
    let other = b.address(3).unwrap();
    assert!(verifier.verify_payment_proof(&other, &p_fc).is_err());
    let PaymentProof::FirstContact { out, mut eseed } = p_fc.clone() else {
        unreachable!()
    };
    eseed[0] ^= 1;
    assert!(matches!(
        verifier.verify_payment_proof(&full_b, &PaymentProof::FirstContact { out, eseed }),
        Err(WalletError::ProofRejected(_))
    ));
    let PaymentProof::Contact { fc, eseed, out, .. } = p_c.clone() else {
        unreachable!()
    };
    assert!(
        verifier
            .verify_payment_proof(
                &full_b,
                &PaymentProof::Contact {
                    fc,
                    eseed,
                    n: 2,
                    out
                }
            )
            .is_err()
    );
    assert!(verifier.verify_payment_proof(&dep_b, &p_fc).is_err());

    // Forged ciphertext: a payer puts a ciphertext on chain that does not come from the
    // revealed eseed. The proof is rejected (and the recipient indeed cannot see the payment).
    let p = a
        .build_transfer(&req(&b.address(5).unwrap(), 4 * COIN))
        .unwrap();
    let eseed = a
        .contacts()
        .unwrap()
        .into_iter()
        .find_map(|c| c.fc.clone().filter(|f| f.txid == p.txid))
        .unwrap()
        .eseed;
    a.abandon(&p.txid).unwrap();
    let mut tx = p.tx.clone();
    let pi = usize::from(p.payment_index);
    if let Some(ct) = tx.outputs[pi].kem_ct.as_mut() {
        ct[100] ^= 0x55;
    }
    let mut st = p.statement.clone();
    st.txid = kd_core::ids::txid(&tx);
    let proof = kd_core::crypto::proof_digest_bytes(&kd_core::crypto::statement_hash(&st).unwrap());
    let w = Witness {
        proofs: vec![Proof {
            system_id: TX_SYSTEM_ID,
            bytes: proof.to_vec(),
        }],
    };
    let client = InProc(node.clone());
    client.send_raw_transaction(&tx, &w).unwrap();
    mine(&node, BURN, 1);
    let height = client.tip().unwrap().0;
    let forged = PaymentProof::FirstContact {
        out: OutputRef {
            height,
            txid: st.txid,
            index: p.payment_index,
        },
        eseed,
    };
    assert!(matches!(
        verifier.verify_payment_proof(&b.address(5).unwrap(), &forged),
        Err(WalletError::ProofRejected(
            "referenced block is not synced yet"
        ))
    ));
    verifier.sync().unwrap();
    assert!(matches!(
        verifier.verify_payment_proof(&b.address(5).unwrap(), &forged),
        Err(WalletError::ProofRejected(
            "ciphertext does not match the revealed eseed"
        ))
    ));
    let mut b = b;
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(6 * COIN));
}

#[test]
fn unverified_tag_match_changes_nothing() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    let pd_a = a.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 75);
    let dep = b.deposit_address(0).unwrap();
    // An output that carries B's expected tag (deposit n = 0) but whose value/commitment do not
    // verify — e.g. an observer copying the tag into its own output.
    let p = a.build_transfer(&req(&dep, COIN)).unwrap();
    a.abandon(&p.txid).unwrap();
    let mut tx = p.tx.clone();
    tx.outputs[usize::from(p.payment_index)].enc_v[0] ^= 1;
    let mut st = p.statement.clone();
    st.txid = kd_core::ids::txid(&tx);
    let proof = kd_core::crypto::proof_digest_bytes(&kd_core::crypto::statement_hash(&st).unwrap());
    let w = Witness {
        proofs: vec![Proof {
            system_id: TX_SYSTEM_ID,
            bytes: proof.to_vec(),
        }],
    };
    InProc(node.clone()).send_raw_transaction(&tx, &w).unwrap();
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, 0);
    assert!(b.notes().unwrap().is_empty());
    // A real payment is still found (n = 0 again: the abandoned build released it, and the
    // copy on chain does not verify, so the history scan does not count it).
    mine(&node, BURN, 10);
    a.transfer(&req(&dep, 2 * COIN)).unwrap();
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(2 * COIN));
}

/// A node client that serves some blocks as not checked by the node (as a node that synced
/// from a snapshot serves the blocks below its base before its HISTORY replay, 05 §5.10),
/// optionally without their `σ_h` or with a wrong one.
struct Unchecked {
    inner: InProc,
    heights: std::ops::RangeInclusive<u64>,
    sigma: SigmaMode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SigmaMode {
    Served,
    Missing,
    Wrong,
}

impl NodeClient for Unchecked {
    fn tip(&self) -> kd_wallet::Result<(u64, kd_core::ids::Id)> {
        self.inner.tip()
    }
    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<kd_wallet::node::ChainBlock>> {
        let mut v = self.inner.blocks(from, count)?;
        for b in &mut v {
            if self.heights.contains(&b.height) {
                b.verified = false;
                match self.sigma {
                    SigmaMode::Served => {}
                    SigmaMode::Missing => b.sigma = None,
                    SigmaMode::Wrong => {
                        // A σ that hashes to the header's state root is not forgeable; a
                        // dishonest node can only serve another one, which the block check
                        // refuses.
                        if let Some(s) = &mut b.sigma {
                            s.note_count += 1;
                        }
                    }
                }
            }
        }
        Ok(v)
    }
    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        self.inner.f_min(height)
    }
    fn send_raw_transaction(
        &self,
        tx: &kd_core::types::Tx,
        w: &Witness,
    ) -> kd_wallet::Result<kd_core::ids::Id> {
        self.inner.send_raw_transaction(tx, w)
    }
    fn mempool(&self) -> kd_wallet::Result<Vec<kd_core::types::Tx>> {
        self.inner.mempool()
    }
}

#[test]
fn blocks_the_node_has_not_checked_are_scanned_only_against_their_state() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let pd_a = a.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 75);
    let (b0, phrase) = wallet(&node);
    let dep = b0.deposit_address(0).unwrap();
    a.transfer(&req(&dep, 2 * COIN)).unwrap();
    mine(&node, BURN, 1);
    let tx_h = height(&node);
    mine(&node, BURN, 2);
    let open = |sigma: SigmaMode| {
        let client = Unchecked {
            inner: InProc(node.clone()),
            heights: 1..=tx_h,
            sigma,
        };
        let w = Wallet::restore(None, "", cfg(), Box::new(client), &phrase, "").unwrap();
        with_mock_pow(w)
    };
    // Without σ_h the wallet stops at the first block the node has not checked.
    let mut b = open(SigmaMode::Missing);
    let r = b.sync().unwrap();
    assert_eq!(r.unverified_at, Some(1));
    assert_eq!(b.balance().unwrap().total, 0);
    // With σ_h (the light-wallet StateFields check, 06 §6.6) it scans them, checking its note
    // tree against each σ_h, and finds the payment.
    let mut b = open(SigmaMode::Served);
    let r = b.sync().unwrap();
    assert_eq!(r.unverified_at, None);
    assert_eq!(r.height, tx_h + 2);
    assert_eq!(b.balance().unwrap().total, u128::from(2 * COIN));
    // A σ_h that does not hash to the header's state root is refused.
    let mut b = open(SigmaMode::Wrong);
    assert!(matches!(b.sync(), Err(WalletError::InconsistentChain(_))));
}
