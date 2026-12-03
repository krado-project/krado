//! Authorized accounts (owner type 1, spec 02 §2.8, 07 §7.13–7.14) in the wallet, against an
//! in-process node with mock proofs (the real-proof spend is in `real_proofs.rs`): an
//! authorized wallet receives, its software signer signs every spend, the recipient is
//! credited, a view-only wallet from the type-1 FVK sees the same history; the signer's
//! high-water mark advances per signature, survives a reopen (also without its state file), a
//! restore from seed starts at the restore floor, and the self-channel counter of a signed
//! transaction is never released.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kd_core::statement::TxStatement;
use kd_core::types::{Proof, Tx, Witness};
use kd_core::witness::{ProveError, TxProver, TxWitnessData};
use kd_crypto::authsig::{D8, Signature};
use kd_crypto::seed::Seed;
use kd_wallet::build::Consolidation;
use kd_wallet::db::{Db, Get, T};
use kd_wallet::node::{ChainBlock, NodeClient};
use kd_wallet::records::{OutRole, SentStatus};
use kd_wallet::signer::{
    PaymentChannel, Signer, SignerError, SignerStatus, SigningRequest, SoftwareSigner, Summary,
    read_marks, read_state,
};
use kd_wallet::wallet::{Direction, signer_state_path};
use kd_wallet::{MockProver, TransferRequest, Wallet, WalletError};

const COIN: u64 = 1_000_000_000_000;
/// Height of the test signing keys: 1024 leaves (room for the restore floor of 512).
const H: usize = 10;

fn req(dest: &str, amount: u64) -> TransferRequest {
    TransferRequest {
        destination: dest.to_string(),
        amount,
        tier: 0,
        inputs: None,
    }
}

fn authorized(node: &Shared, path: Option<&std::path::Path>) -> (Wallet, String) {
    let (w, phrase) = Wallet::create_authorized(
        path,
        if path.is_some() { PASSWORD } else { "" },
        cfg(),
        Box::new(InProc(node.clone())),
        "",
        Some(0),
        0,
        H,
    )
    .unwrap();
    (with_mock_pow(w), phrase)
}

fn status(w: &Wallet) -> SignerStatus {
    w.signer_status().unwrap().unwrap()
}

/// The self-channel counter of the change output of a sent transaction.
fn change_n(w: &Wallet, txid: &[u8; 32]) -> u32 {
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
#[allow(clippy::too_many_lines)]
fn authorized_account_receives_spends_and_is_seen_by_its_fvk() {
    let node = new_node();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auth.kdw");
    let (mut a, _) = authorized(&node, Some(&path));
    let (mut b, _) = wallet(&node);
    assert_eq!(a.owner_type(), Some(1));
    assert_eq!(b.owner_type(), Some(0));
    assert_eq!(a.level(), "spending");
    assert_eq!(status(&a), SignerStatus::new(H, 0));
    assert_eq!(b.signer_status().unwrap(), None);

    // The exported FVK is a type-1 `kdx`; a wallet from it is view-only.
    let fvk_s = a.export_viewkey(true).unwrap();
    assert!(fvk_s.starts_with("kdxt1"));
    let mut v = with_mock_pow(
        Wallet::from_viewing_key(None, "", cfg(), Box::new(InProc(node.clone())), &fvk_s, 0)
            .unwrap(),
    );
    assert_eq!(v.level(), "full-view");
    assert_eq!(v.owner_type(), Some(1));
    assert_eq!(v.signer_status().unwrap(), None);
    assert_eq!(v.address(0).unwrap(), a.address(0).unwrap());

    // Receive (coinbase to subaddress 0), then pay B twice (two first contacts: D183 amended).
    let pd_a = a.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 80);
    a.sync().unwrap();
    let mined = coinbase_total(&node, &pd_a);
    assert_eq!(a.balance().unwrap().total, mined);
    assert!(a.balance().unwrap().spendable > 0);
    let full_b = b.address(1).unwrap();
    let mut fees = 0u128;
    for (k, amount) in [(1u32, 3 * COIN), (2, 2 * COIN)] {
        let p = a.build_transfer(&req(&full_b, amount)).unwrap();
        let s = a.sent(&p.txid).unwrap().unwrap();
        assert!(s.signed, "an authorized spend is marked signed");
        a.broadcast(&p.txid).unwrap();
        fees += u128::from(p.fee);
        // One leaf per transaction, persisted in the state file next to the wallet.
        assert_eq!(status(&a), SignerStatus::new(H, k));
        assert_eq!(read_state(&signer_state_path(&path)).unwrap(), Some(k));
        mine(&node, BURN, 1);
    }
    b.sync().unwrap();
    a.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(5 * COIN));
    assert_eq!(
        a.balance().unwrap().total,
        mined - u128::from(5 * COIN) - fees
    );

    // The FVK wallet sees the same notes, spends and history.
    v.sync().unwrap();
    assert_eq!(v.balance().unwrap().total, a.balance().unwrap().total);
    let key = |w: &Wallet| {
        let mut n: Vec<_> = w
            .notes()
            .unwrap()
            .into_iter()
            .map(|n| (n.rho, n.value, n.spent.map(|s| s.1)))
            .collect();
        n.sort_unstable();
        n
    };
    assert_eq!(key(&v), key(&a));
    let hist = |w: &Wallet| {
        w.transfers()
            .unwrap()
            .into_iter()
            .map(|t| (t.direction, t.height, t.txid, t.amount))
            .collect::<Vec<_>>()
    };
    assert_eq!(hist(&v), hist(&a));
    assert_eq!(hist(&v).iter().filter(|t| t.0 == Direction::Out).count(), 2);
    assert!(matches!(
        v.transfer(&req(&full_b, 1)),
        Err(WalletError::ViewOnly(_))
    ));

    // Reopen: the mark comes from the state file (no key generation for the status); the
    // next signature uses the next leaf.
    drop(a);
    let mut a = with_mock_pow(
        Wallet::open(&path, PASSWORD, cfg(), Box::new(InProc(node.clone()))).unwrap(),
    );
    assert_eq!(a.owner_type(), Some(1));
    assert_eq!(a.export_viewkey(true).unwrap(), fvk_s);
    assert_eq!(status(&a), SignerStatus::new(H, 2));
    a.transfer(&req(&full_b, COIN)).unwrap();
    assert_eq!(status(&a), SignerStatus::new(H, 3));
    mine(&node, BURN, 1);

    // Reopen without the state file: the wallet's own copy of the mark is the floor.
    drop(a);
    std::fs::remove_file(signer_state_path(&path)).unwrap();
    let mut a = with_mock_pow(
        Wallet::open(&path, PASSWORD, cfg(), Box::new(InProc(node.clone()))).unwrap(),
    );
    assert_eq!(status(&a), SignerStatus::new(H, 3));
    a.transfer(&req(&full_b, COIN)).unwrap();
    assert_eq!(status(&a), SignerStatus::new(H, 4));
    assert_eq!(read_state(&signer_state_path(&path)).unwrap(), Some(4));
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(7 * COIN));
}

#[test]
fn oversized_sweep_preserves_the_last_signing_leaf() {
    let node = new_node();
    let (mut a, _) = Wallet::create_authorized(
        None,
        "",
        cfg(),
        Box::new(InProc(node.clone())),
        "",
        Some(0),
        0,
        1,
    )
    .unwrap();
    a = with_mock_pow(a);
    let (b, _) = wallet(&node);
    let dest = b.address(0).unwrap();
    mine(&node, a.subaddress_pd(0).unwrap(), 96);
    let first = a.build_transfer(&req(&dest, COIN)).unwrap();
    a.abandon(&first.txid).unwrap();
    let before = status(&a);
    assert_eq!(before.remaining, 1);
    let sweep = req(&dest, 0);
    assert!(matches!(
        a.preview_transfer(&sweep),
        Err(WalletError::SigningCapacity { needed, remaining: 1 }) if needed > 1
    ));
    assert!(matches!(
        a.build_transfer_split(&sweep),
        Err(WalletError::SigningCapacity { needed, remaining: 1 }) if needed > 1
    ));
    assert_eq!(status(&a), before, "the rejected sweep never signed");
    let single = a.build_transfer_split(&req(&dest, COIN)).unwrap();
    assert_eq!(single.len(), 1);
    assert_eq!(status(&a).remaining, 0);
}

#[test]
fn file_signer_initialization_and_legacy_restore_state_are_fail_closed() {
    const RESTORE_STATE: &[u8] = b"signer_restore";
    let node = new_node();
    let dir = tempfile::tempdir().unwrap();
    let fresh_path = dir.path().join("fresh.kdw");
    let restored_path = dir.path().join("restored.kdw");
    let (fresh, phrase) = authorized(&node, Some(&fresh_path));
    drop(fresh);
    let restored = Wallet::restore_authorized(
        Some(&restored_path),
        PASSWORD,
        cfg(),
        Box::new(InProc(node.clone())),
        &phrase,
        "",
        0,
        H,
    )
    .unwrap();
    drop(restored);
    for (path, tag) in [(&fresh_path, 2), (&restored_path, 1)] {
        let db = Db::open(path, PASSWORD).unwrap();
        let r = db.read().unwrap();
        assert!(r.get(T::Meta, b"keys").unwrap().is_some());
        assert_eq!(r.get(T::Meta, RESTORE_STATE).unwrap(), Some(vec![tag]));
    }
    let reopen = |path: &std::path::Path| {
        Wallet::open(path, PASSWORD, cfg(), Box::new(InProc(node.clone()))).unwrap()
    };
    let pending = SignerStatus::new(H, SoftwareSigner::restore_floor(0));
    assert_eq!(
        reopen(&fresh_path).signer_spend_status().unwrap(),
        Some(SignerStatus::new(H, 0))
    );
    assert_eq!(
        reopen(&restored_path).signer_spend_status().unwrap(),
        Some(pending)
    );

    // Absence and the old ready tag did not distinguish a complete recovery.
    for legacy in [None, Some(0)] {
        {
            let db = Db::open(&restored_path, PASSWORD).unwrap();
            let mut w = db.write().unwrap();
            if let Some(tag) = legacy {
                w.put_raw(T::Meta, RESTORE_STATE, &[tag]).unwrap();
            } else {
                w.del_raw(T::Meta, RESTORE_STATE).unwrap();
            }
            w.commit().unwrap();
        }
        assert_eq!(
            reopen(&restored_path).signer_spend_status().unwrap(),
            Some(pending)
        );
    }
    {
        let db = Db::open(&restored_path, PASSWORD).unwrap();
        let mut w = db.write().unwrap();
        w.put_raw(T::Meta, RESTORE_STATE, &[3]).unwrap();
        w.commit().unwrap();
    }
    assert!(matches!(
        reopen(&restored_path).signer_spend_status(),
        Err(WalletError::Corrupt("signer restore state"))
    ));
}

#[derive(Clone, Copy, Debug)]
enum RecoveryPause {
    MissingPage,
    AwaitingHistory,
    ChangedTip,
}

struct RecoverySource(InProc, RecoveryPause);

impl NodeClient for RecoverySource {
    fn tip(&self) -> kd_wallet::Result<(u64, [u8; 32])> {
        let (height, id) = self.0.tip()?;
        if matches!(self.1, RecoveryPause::ChangedTip) {
            // Model a tip observation that no longer matches the delivered blocks.
            let previous = self.0.blocks(height.saturating_sub(1), 1)?;
            return Ok((height, previous.first().expect("fixture predecessor").id));
        }
        Ok((height, id))
    }

    fn blocks(&self, from: u64, count: u64) -> kd_wallet::Result<Vec<ChainBlock>> {
        let mut blocks = self.0.blocks(from, count)?;
        match self.1 {
            RecoveryPause::MissingPage => blocks.retain(|b| b.height <= 80),
            RecoveryPause::AwaitingHistory => {
                for b in blocks.iter_mut().filter(|b| b.height > 80) {
                    b.verified = false;
                    b.sigma = None;
                }
            }
            RecoveryPause::ChangedTip => {}
        }
        Ok(blocks)
    }

    fn f_min(&self, height: u64) -> kd_wallet::Result<u128> {
        self.0.f_min(height)
    }

    fn send_raw_transaction(&self, tx: &Tx, witness: &Witness) -> kd_wallet::Result<[u8; 32]> {
        self.0.send_raw_transaction(tx, witness)
    }

    fn mempool(&self) -> kd_wallet::Result<Vec<Tx>> {
        self.0.mempool()
    }
}

#[test]
fn partial_or_changed_recovery_scan_cannot_authorize_a_signer() {
    let node = new_node();
    let (a, phrase) = authorized(&node, None);
    let (b, _) = wallet(&node);
    let to = req(&b.address(0).unwrap(), COIN);
    mine(&node, a.subaddress_pd(0).unwrap(), 82);
    drop(a);
    let dir = tempfile::tempdir().unwrap();
    for (i, mode) in [
        RecoveryPause::MissingPage,
        RecoveryPause::AwaitingHistory,
        RecoveryPause::ChangedTip,
    ]
    .into_iter()
    .enumerate()
    {
        let path = dir.path().join(format!("restore-{i}.kdw"));
        let source = || Box::new(RecoverySource(InProc(node.clone()), mode));
        let mut w = with_mock_pow(
            Wallet::restore_authorized(Some(&path), PASSWORD, cfg(), source(), &phrase, "", 0, H)
                .unwrap(),
        );
        assert!(matches!(
            w.build_transfer(&to),
            Err(WalletError::SignerRestoreIncomplete)
        ));
        assert!(
            w.balance().unwrap().total > 0,
            "a verified prefix was scanned"
        );
        assert_eq!(status(&w).next_leaf, 0);
        drop(w);
        let mut w = with_mock_pow(Wallet::open(&path, PASSWORD, cfg(), source()).unwrap());
        assert!(matches!(
            w.build_transfer(&to),
            Err(WalletError::SignerRestoreIncomplete)
        ));
        assert_eq!(status(&w).next_leaf, 0);
        assert!(!signer_state_path(&path).exists());
        drop(w);
        let db = Db::open(&path, PASSWORD).unwrap();
        let rows = db.read().unwrap();
        assert_eq!(rows.get(T::Meta, b"signer_restore").unwrap(), Some(vec![1]));
        assert!(rows.all(T::Reserved).unwrap().is_empty());
        assert!(rows.all(T::Sent).unwrap().is_empty());
    }
}

#[test]
fn restored_signer_starts_at_the_restore_floor() {
    let node = new_node();
    let (mut a, phrase) = authorized(&node, None);
    let (b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 80);
    for _ in 0..3 {
        a.transfer(&req(&b.address(0).unwrap(), COIN)).unwrap();
        mine(&node, BURN, 1);
    }
    assert_eq!(status(&a), SignerStatus::new(H, 3));
    a.sync().unwrap();

    // Restore from the seed (the old signer is retired): the first signature after the scan
    // uses a leaf at or above `highest confirmed self counter + W_self/2 + 1`, rounded up to 64.
    let mut r = with_mock_pow(
        Wallet::restore_authorized(
            None,
            "",
            cfg(),
            Box::new(InProc(node.clone())),
            &phrase,
            "",
            0,
            H,
        )
        .unwrap(),
    );
    assert_eq!(
        r.export_viewkey(true).unwrap(),
        a.export_viewkey(true).unwrap()
    );
    r.sync().unwrap();
    assert_eq!(r.balance().unwrap().total, a.balance().unwrap().total);
    let before = status(&r);
    let projected = r.signer_spend_status().unwrap().unwrap();
    assert_eq!(projected, SignerStatus::new(H, 512));
    assert_eq!(
        status(&r),
        before,
        "projection does not update the actual mark"
    );
    let p = r
        .build_transfer(&req(&b.address(0).unwrap(), COIN))
        .unwrap();
    let highest = change_n(&r, &p.txid) - 1;
    assert_eq!(
        highest, 2,
        "three earlier transactions used self counters 0, 1, 2"
    );
    let floor = SoftwareSigner::restore_floor(highest);
    assert_eq!(floor, 512);
    assert_eq!(status(&r), SignerStatus::new(H, floor + 1));
    r.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    // A second spend does not raise the floor again.
    r.transfer(&req(&b.address(0).unwrap(), COIN)).unwrap();
    assert_eq!(status(&r), SignerStatus::new(H, floor + 2));
}

/// A prover that always fails (after the signature was obtained).
#[derive(Debug)]
struct FailingProver;

impl TxProver for FailingProver {
    fn prove(&self, _: &TxStatement, _: &TxWitnessData) -> Result<Proof, ProveError> {
        Err(ProveError("test: prover failure".into()))
    }
}

/// A signer that declines while `decline` is set, else signs with the software signer.
struct Gate {
    inner: SoftwareSigner,
    decline: Arc<AtomicBool>,
    transport: bool,
}

impl Signer for Gate {
    fn auth_root(&self) -> D8 {
        self.inner.auth_root()
    }
    fn status(&self) -> SignerStatus {
        Signer::status(&self.inner)
    }
    fn restore(&mut self, highest: Option<u32>) -> Result<(), SignerError> {
        self.inner.restore(highest)
    }
    fn sign(&mut self, req: &SigningRequest) -> Result<(Summary, Signature), SignerError> {
        if self.decline.load(Ordering::SeqCst) {
            return Err(if self.transport {
                SignerError::Transport("test: connection lost".into())
            } else {
                SignerError::Declined
            });
        }
        self.inner.sign(req)
    }
    fn next_self_counter(&self) -> Option<u32> {
        self.inner.next_self_counter()
    }
}

#[test]
fn counters_of_signed_transactions_are_never_released() {
    let node = new_node();
    let (mut a, phrase) = authorized(&node, None);
    let (b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 80);
    let to = b.address(0).unwrap();

    // tx 1: self counter 0, leaf 0.
    let p = a.build_transfer(&req(&to, COIN)).unwrap();
    assert_eq!(change_n(&a, &p.txid), 0);
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);

    // Signed, then the proof fails: the transaction is abandoned but its counter (1) stays
    // reserved, since its leaf (1) was used.
    a.set_prover(Box::new(FailingProver));
    assert!(matches!(
        a.build_transfer(&req(&to, COIN)),
        Err(WalletError::Prover(_))
    ));
    assert_eq!(status(&a), SignerStatus::new(H, 2));
    a.set_prover(Box::new(MockProver));

    // A signer that declines: nothing was signed, so the counter (2) is released. A transport
    // failure (the signer may have signed): the counter (2) stays reserved.
    let master = Seed::from_phrase(&phrase).unwrap().master("").unwrap();
    let mut inner = SoftwareSigner::new(master.as_bytes(), 0, H, None, &params()).unwrap();
    inner.raise_floor(2).unwrap();
    inner.raise_self_floor(2).unwrap();
    let decline = Arc::new(AtomicBool::new(true));
    a.set_signer(Box::new(Gate {
        inner,
        decline: decline.clone(),
        transport: false,
    }))
    .unwrap();
    assert!(matches!(
        a.build_transfer(&req(&to, COIN)),
        Err(WalletError::Signer(SignerError::Declined))
    ));
    decline.store(false, Ordering::SeqCst);
    let p = a.build_transfer(&req(&to, COIN)).unwrap();
    assert_eq!(change_n(&a, &p.txid), 2, "1 is burnt, 2 was released");
    assert_eq!(status(&a), SignerStatus::new(H, 3));
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);

    let mut inner = SoftwareSigner::new(master.as_bytes(), 0, H, None, &params()).unwrap();
    inner.raise_floor(3).unwrap();
    inner.raise_self_floor(3).unwrap();
    a.set_signer(Box::new(Gate {
        inner,
        decline: decline.clone(),
        transport: true,
    }))
    .unwrap();
    decline.store(true, Ordering::SeqCst);
    assert!(matches!(
        a.build_transfer(&req(&to, COIN)),
        Err(WalletError::Signer(SignerError::Transport(_)))
    ));
    decline.store(false, Ordering::SeqCst);
    let p = a.build_transfer(&req(&to, COIN)).unwrap();
    assert_eq!(
        change_n(&a, &p.txid),
        4,
        "3 stays reserved after a transport failure"
    );
    // Abandoning a signed transaction keeps its counter as well.
    a.abandon(&p.txid).unwrap();
    assert_eq!(
        a.sent(&p.txid).unwrap().unwrap().status,
        SentStatus::Abandoned
    );
    let p = a.build_transfer(&req(&to, COIN)).unwrap();
    assert_eq!(change_n(&a, &p.txid), 5);

    // A signer of another key is refused; a type-0 wallet has no signer.
    let other = SoftwareSigner::new(&[9; 64], 0, 2, None, &params()).unwrap();
    assert!(a.set_signer(Box::new(other)).is_err());
    let (mut b, _) = wallet(&node);
    let other = SoftwareSigner::new(&[9; 64], 0, 2, None, &params()).unwrap();
    assert!(b.set_signer(Box::new(other)).is_err());
}

#[test]
fn consolidation_rejects_an_initial_plan_larger_than_the_signer_capacity() {
    let node = new_node();
    let (mut wallet, phrase) = authorized(&node, None);
    mine(&node, wallet.subaddress_pd(0).unwrap(), 80);
    wallet.sync().unwrap();
    let opts = Consolidation {
        max_txs: Some(2),
        below: None,
    };
    let preview = wallet.preview_consolidation(0, &opts).unwrap();
    assert_eq!(preview.len(), 2);
    let master = Seed::from_phrase(&phrase).unwrap().master("").unwrap();
    let mut signer = SoftwareSigner::new(master.as_bytes(), 0, H, None, &params()).unwrap();
    signer.raise_floor((1u32 << H) - 1).unwrap();
    wallet.set_signer(Box::new(signer)).unwrap();
    let before = status(&wallet);
    let spendable = wallet.balance().unwrap().spendable;
    for result in [
        wallet.preview_consolidation(0, &opts).map(|_| ()),
        wallet.build_consolidation(0, &opts).map(|_| ()),
        wallet
            .build_consolidation_confirmed(0, &opts, &preview)
            .map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(WalletError::SigningCapacity {
                needed: 2,
                remaining: 1
            })
        ));
    }
    assert_eq!(status(&wallet), before);
    assert_eq!(wallet.balance().unwrap().spendable, spendable);
}

#[test]
fn replacement_signer_must_preserve_both_durable_marks() {
    let node = new_node();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("replacement.kdw");
    let (mut w, phrase) = authorized(&node, Some(&path));
    let master = Seed::from_phrase(&phrase).unwrap().master("").unwrap();
    let signer_at = |leaf, counter| {
        let mut s = SoftwareSigner::new(master.as_bytes(), 0, H, None, &params()).unwrap();
        s.raise_floor(leaf).unwrap();
        s.raise_self_floor(counter).unwrap();
        Box::new(s)
    };
    w.set_signer(signer_at(7, 11)).unwrap();
    drop(w);

    let mut w = Wallet::open(&path, PASSWORD, cfg(), Box::new(InProc(node))).unwrap();
    assert_eq!(status(&w).next_leaf, 7);
    assert!(w.set_signer(signer_at(6, 11)).is_err());
    assert!(w.set_signer(signer_at(7, 10)).is_err());
    assert_eq!(status(&w).next_leaf, 7);
    w.set_signer(signer_at(7, 11)).unwrap();
}

/// D173: the wallet takes its self counter at or above the signer's counter mark (here raised
/// in the state file, as after a wallet database rebuilt next to a used signer), the signer
/// signs once per self counter, and the wallet keeps a copy of the mark.
#[test]
fn the_wallet_follows_the_signer_counter_mark() {
    let node = new_node();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auth.kdw");
    let (a, _) = authorized(&node, Some(&path));
    let (b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 80);
    let state = signer_state_path(&path);
    drop(a);
    let mut marks = [0u8; 8];
    marks[4..].copy_from_slice(&7u32.to_le_bytes());
    std::fs::write(&state, marks).unwrap();
    let mut a = with_mock_pow(
        Wallet::open(&path, PASSWORD, cfg(), Box::new(InProc(node.clone()))).unwrap(),
    );
    let to = b.address(0).unwrap();
    let p = a.build_transfer(&req(&to, COIN)).unwrap();
    assert_eq!(change_n(&a, &p.txid), 7, "below the signer's mark: never");
    assert_eq!(read_marks(&state).unwrap(), Some((1, 8)));
    a.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    let p = a.build_transfer(&req(&to, COIN)).unwrap();
    assert_eq!(change_n(&a, &p.txid), 8);
    assert_eq!(read_marks(&state).unwrap(), Some((2, 9)));
}

/// Records the payment channel of every request, then signs with the software signer;
/// `tamper` flips a bit of the payment output's tag first (a compromised prover).
struct Recorder {
    inner: SoftwareSigner,
    seen: Arc<std::sync::Mutex<Vec<&'static str>>>,
    tamper: Arc<AtomicBool>,
}

impl Signer for Recorder {
    fn auth_root(&self) -> D8 {
        self.inner.auth_root()
    }
    fn status(&self) -> SignerStatus {
        Signer::status(&self.inner)
    }
    fn restore(&mut self, highest: Option<u32>) -> Result<(), SignerError> {
        self.inner.restore(highest)
    }
    fn sign(&mut self, req: &SigningRequest) -> Result<(Summary, Signature), SignerError> {
        let kind = req
            .outputs
            .iter()
            .find_map(|o| match o.channel {
                Some(PaymentChannel::FirstContact { .. }) => Some("first contact"),
                Some(PaymentChannel::Contact { .. }) => Some("contact"),
                Some(PaymentChannel::Deposit { .. }) => Some("deposit"),
                None => None,
            })
            .unwrap_or("none");
        self.seen.lock().unwrap().push(kind);
        if self.tamper.load(Ordering::SeqCst) {
            let j = req
                .outputs
                .iter()
                .position(|o| o.channel.is_some())
                .unwrap();
            let mut tx = kd_core::types::Tx::decode(&req.tx).unwrap();
            tx.outputs[j].tag[0] ^= 1;
            let mut r = req.clone();
            r.tx = tx.encode();
            return self.inner.sign(&r);
        }
        self.inner.sign(req)
    }
    fn next_self_counter(&self) -> Option<u32> {
        self.inner.next_self_counter()
    }
}

/// D183: the wallet sends the payment's channel with every signing request — a first contact
/// (also for a second payment to the same address: D183 as amended 2026-11-16), a deposit —
/// and the software signer, which recomputes the payment output from it, signs them; the payee
/// receives all three. A tampered payment output is refused.
#[test]
fn the_signer_checks_every_kind_of_payment_channel() {
    let node = new_node();
    let (mut a, phrase) = authorized(&node, None);
    let (mut b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 80);
    let master = Seed::from_phrase(&phrase).unwrap().master("").unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let tamper = Arc::new(AtomicBool::new(false));
    a.set_signer(Box::new(Recorder {
        inner: SoftwareSigner::new(master.as_bytes(), 0, H, None, &params()).unwrap(),
        seen: seen.clone(),
        tamper: tamper.clone(),
    }))
    .unwrap();
    let full = b.address(0).unwrap();
    let (_, dep) = b.new_deposit_address().unwrap();
    for to in [&full, &full, &dep] {
        a.transfer(&req(to, COIN)).unwrap();
        mine(&node, BURN, 1);
    }
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["first contact", "first contact", "deposit"]
    );
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(3 * COIN));
    // A prover that changes the payment output after the user saw it: refused, nothing
    // signed.
    tamper.store(true, Ordering::SeqCst);
    let leaves = status(&a).next_leaf;
    assert!(matches!(
        a.build_transfer(&req(&full, COIN)),
        Err(WalletError::Signer(SignerError::Output(_)))
    ));
    assert_eq!(status(&a).next_leaf, leaves);
}

/// D183 as amended 2026-11-16: an authorized account pays a full address by first contact
/// every time, never over the contact channel its earlier first contact opened (which a
/// type-0 wallet uses), so its signer checks every payment completely. Both payments carry a
/// KEM ciphertext on chain and the payee receives both; the signer refuses a request over the
/// contact channel (`kd_wallet::signer` tests).
#[test]
fn an_authorized_account_pays_a_full_address_by_first_contact_every_time() {
    let node = new_node();
    let (mut a, _) = authorized(&node, None);
    let (mut t0, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 40);
    mine(&node, t0.subaddress_pd(0).unwrap(), 40);
    mine(&node, BURN, 60);
    a.sync().unwrap();
    let full = b.address(0).unwrap();
    let ct = |p: &kd_wallet::build::PendingTx| {
        p.tx.outputs.iter().filter(|o| o.kem_ct.is_some()).count()
    };
    // The authorized account: two first contacts, the second after the first is confirmed.
    let mut first_contacts = 0;
    for _ in 0..2 {
        let p = a.build_transfer(&req(&full, COIN)).unwrap();
        first_contacts += ct(&p);
        a.broadcast(&p.txid).unwrap();
        mine(&node, BURN, 1);
        a.sync().unwrap();
    }
    assert_eq!(first_contacts, 2);
    // A type-0 wallet: the second payment uses the contact channel.
    t0.sync().unwrap();
    let mut first_contacts = 0;
    for _ in 0..2 {
        let p = t0.build_transfer(&req(&full, COIN)).unwrap();
        first_contacts += ct(&p);
        t0.broadcast(&p.txid).unwrap();
        mine(&node, BURN, 1);
        t0.sync().unwrap();
    }
    assert_eq!(first_contacts, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(4 * COIN));
}

/// D190 as amended 2026-11-16: after a restore from seed the signer's counter mark follows the
/// chain. The account's last change is at self counter 800 (reached in two steps the gap
/// limit allows, as after many transactions); a restored wallet with a fresh signer (mark 0)
/// takes the next change counter 801, which the step limit (`[mark, mark + W_self / 2]`)
/// admits only because the restore raised the mark to 801.
#[test]
fn a_restored_signer_counter_mark_follows_the_chain() {
    // 2^11 leaves: room for the restore floor of counter 800.
    const H11: usize = 11;
    let node = new_node();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("auth.kdw");
    let (a, phrase) = Wallet::create_authorized(
        Some(&path),
        PASSWORD,
        cfg(),
        Box::new(InProc(node.clone())),
        "",
        Some(0),
        0,
        H11,
    )
    .unwrap();
    let (b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 80);
    let state = signer_state_path(&path);
    let to = b.address(0).unwrap();
    drop(a);
    for (leaf, self_mark) in [(0u32, 400u32), (1, 800)] {
        let mut marks = [0u8; 8];
        marks[..4].copy_from_slice(&leaf.to_le_bytes());
        marks[4..].copy_from_slice(&self_mark.to_le_bytes());
        std::fs::write(&state, marks).unwrap();
        let mut a = with_mock_pow(
            Wallet::open(&path, PASSWORD, cfg(), Box::new(InProc(node.clone()))).unwrap(),
        );
        let p = a.build_transfer(&req(&to, COIN)).unwrap();
        assert_eq!(change_n(&a, &p.txid), self_mark);
        a.broadcast(&p.txid).unwrap();
        mine(&node, BURN, 1);
        a.sync().unwrap();
    }

    let mut r = with_mock_pow(
        Wallet::restore_authorized(
            None,
            "",
            cfg(),
            Box::new(InProc(node.clone())),
            &phrase,
            "",
            0,
            H11,
        )
        .unwrap(),
    );
    r.sync().unwrap();
    let p = r.build_transfer(&req(&to, COIN)).unwrap();
    assert_eq!(change_n(&r, &p.txid), 801);
    assert_eq!(
        status(&r),
        SignerStatus::new(H11, SoftwareSigner::restore_floor(800) + 1)
    );
    r.broadcast(&p.txid).unwrap();
    mine(&node, BURN, 1);
    r.transfer(&req(&to, COIN)).unwrap();
}
