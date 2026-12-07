//! Secret handling and robustness: encryption at rest (07 §7.6), the self-channel window
//! (07 §7.3), counter release for builds that never reached the network, deposit counters
//! across wallets, header checks against a lying node, lagging nodes, fee cap, insecure prover,
//! cached decapsulation keys.
#![allow(clippy::unwrap_used)]

mod common;
use common::*;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kd_core::keys::{Fvk, Ivk};
use kd_core::statement::TxStatement;
use kd_core::types::Proof;
use kd_core::witness::{ProveError, TxProver, TxWitnessData};
use kd_crypto::seed::Seed;
use kd_wallet::records::OutRole;
use kd_wallet::{MockProver, NodeClient, TransferRequest, Wallet, WalletError};

const COIN: u64 = 1_000_000_000_000;

fn req(dest: &str, amount: u64) -> TransferRequest {
    TransferRequest {
        destination: dest.to_string(),
        amount,
        tier: 0,
        inputs: None,
    }
}

fn out_n(w: &Wallet, txid: &kd_core::ids::Id, role: OutRole) -> u32 {
    w.sent(txid)
        .unwrap()
        .unwrap()
        .outputs
        .iter()
        .find(|o| o.role == role)
        .unwrap()
        .n
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn wallet_file_is_encrypted_at_rest() {
    let node = new_node();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("w.wallet");
    let inproc = || Box::new(InProc(node.clone()));
    // A file needs a password.
    assert!(matches!(
        Wallet::create(Some(&path), "", cfg(), inproc(), "", Some(0)),
        Err(WalletError::Invalid(_))
    ));
    let (w, phrase) = Wallet::create(Some(&path), PASSWORD, cfg(), inproc(), "", Some(0)).unwrap();
    let mut w = with_mock_pow(w);
    mine(&node, w.subaddress_pd(0).unwrap(), 70);
    w.sync().unwrap();
    let (_, dep) = w.new_deposit_address().unwrap();
    let (b, _) = wallet(&node);
    // A payment stores a contact (K, eseed) and a sent record.
    w.transfer(&req(&b.address(0).unwrap(), COIN)).unwrap();
    mine(&node, BURN, 1);
    w.sync().unwrap();
    let ivk_s = w.export_viewkey(false).unwrap();
    let fvk_s = w.export_viewkey(true).unwrap();
    let contacts = w.contacts().unwrap();
    assert_eq!(contacts.len(), 1);
    drop(w);
    // Creating over an existing wallet is refused.
    assert!(Wallet::create(Some(&path), PASSWORD, cfg(), inproc(), "", Some(0)).is_err());

    // No secret appears in the file.
    let file = std::fs::read(&path).unwrap();
    let seed = Seed::from_phrase(&phrase).unwrap();
    let master = seed.master("").unwrap();
    let net = cfg().network;
    let ivk = Ivk::decode(net, &ivk_s).unwrap();
    let fvk = Fvk::decode(net, &fvk_s).unwrap();
    let dep_secret = kd_core::keys::DepositAddress::decode(net, &dep)
        .unwrap()
        .secret;
    let secrets: Vec<(&str, Vec<u8>)> = vec![
        ("entropy", seed.entropy().to_vec()),
        ("master", master.as_bytes().to_vec()),
        ("phrase", phrase.as_bytes().to_vec()),
        (
            "first word pair",
            phrase
                .split(' ')
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
                .into_bytes(),
        ),
        ("view key", ivk.view().to_vec()),
        ("out key", fvk.out().to_vec()),
        (
            "self channel",
            fvk.self_secret().unwrap().as_bytes().to_vec(),
        ),
        ("deposit secret", dep_secret.to_vec()),
        ("contact K", contacts[0].key.as_bytes().to_vec()),
        ("eseed", contacts[0].fc.as_ref().unwrap().eseed.to_vec()),
    ];
    for (what, s) in &secrets {
        assert!(!contains(&file, s), "{what} found in the wallet file");
    }
    // The records are unreadable without the key: the raw `keys` value is a sealed blob.
    {
        let db = redb::Database::open(&path).unwrap();
        let r = redb::ReadableDatabase::begin_read(&db).unwrap();
        let t = r
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new("meta"))
            .unwrap();
        let raw = t.get(b"keys".as_slice()).unwrap().unwrap().value().to_vec();
        assert!(!contains(&raw, master.as_bytes()));
        assert!(raw.len() >= 24 + 16 + 1 + 4 + 64);
        let h = r
            .open_table(redb::TableDefinition::<&[u8], &[u8]>::new("header"))
            .unwrap();
        let header = h.get(b"kdf".as_slice()).unwrap().unwrap().value().to_vec();
        let params = kd_wallet::crypt::decode_header(&header).unwrap();
        assert!(params.m_cost >= 64 * 1024 && params.t_cost >= 3 && params.p_cost >= 1);
    }
    // Wrong password: a clean error; the right one opens the wallet with all its data.
    assert!(matches!(
        Wallet::open(&path, "not it", cfg(), inproc()),
        Err(WalletError::WrongPassword)
    ));
    assert!(matches!(
        Wallet::open(&dir.path().join("missing"), PASSWORD, cfg(), inproc()),
        Err(WalletError::NotFound(_))
    ));
    let w = Wallet::open(&path, PASSWORD, cfg(), inproc()).unwrap();
    assert_eq!(w.mnemonic().unwrap().as_str(), phrase);
    assert_eq!(w.contacts().unwrap(), contacts);
}

#[test]
fn dropped_transactions_do_not_block_spending() {
    let node = new_node();
    let (mut a, phrase) = wallet(&node);
    let (mut b, _) = wallet(&node);
    let pd_a = a.subaddress_pd(0).unwrap();
    mine(&node, pd_a, 90);
    a.sync().unwrap();
    // Twelve broadcasts that the network loses: each reserves one self counter, more than the
    // old gap limit W/2 = 10 allowed.
    a.set_node(Box::new(Lossy(node.clone(), SendMode::Drop)));
    let full_b = b.address(0).unwrap();
    for k in 0..12u32 {
        let t = a.transfer(&req(&full_b, COIN)).unwrap();
        assert_eq!(out_n(&a, &t, OutRole::Change), k);
    }
    a.set_node(Box::new(InProc(node.clone())));
    let t = a.transfer(&req(&full_b, 2 * COIN)).unwrap();
    assert_eq!(out_n(&a, &t, OutRole::Change), 12);
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(2 * COIN));
    // The change at n = 12 is found, also after a restore from seed (W_self = 1000).
    a.sync().unwrap();
    let fee = a.sent(&t).unwrap().unwrap().fee;
    let expect = coinbase_total(&node, &pd_a) - u128::from(2 * COIN + fee);
    assert_eq!(a.balance().unwrap().total, expect);
    let mut a2 = restore(&node, &phrase);
    a2.sync().unwrap();
    assert_eq!(a2.balance().unwrap().total, expect);
    // The self gap limit is W_self / 2 = 500 above the highest confirmed self counter.
    assert_eq!(kd_wallet::SELF_COUNTER_GAP, 500);
    assert_eq!(kd_wallet::SELF_CHANNEL_WINDOW, 1000);
}

/// A prover that fails while `fail` is set, otherwise the mock prover.
#[derive(Debug)]
struct Flaky(Arc<AtomicBool>);

impl TxProver for Flaky {
    fn prove(&self, s: &TxStatement, w: &TxWitnessData) -> Result<Proof, ProveError> {
        if self.0.load(Ordering::SeqCst) {
            return Err(ProveError("test: prover down".into()));
        }
        MockProver.prove(s, w)
    }
}

#[test]
fn builds_that_never_reached_the_network_release_their_counters() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    let (_, dep) = b.new_deposit_address().unwrap();
    mine(&node, a.subaddress_pd(0).unwrap(), 75);
    a.sync().unwrap();
    let fail = Arc::new(AtomicBool::new(true));
    a.set_prover(Box::new(Flaky(fail.clone())));
    // 20 failed builds (prover down) do not brick spending: nothing stays reserved.
    for _ in 0..20 {
        assert!(matches!(
            a.build_transfer(&req(&dep, COIN)),
            Err(WalletError::Prover(_))
        ));
    }
    fail.store(false, Ordering::SeqCst);
    // Abandoned before any broadcast attempt: released.
    let p = a.build_transfer(&req(&dep, COIN)).unwrap();
    assert_eq!(out_n(&a, &p.txid, OutRole::Payment), 0);
    assert_eq!(out_n(&a, &p.txid, OutRole::Change), 0);
    a.abandon(&p.txid).unwrap();
    // A rejection of the first logical send does not prove non-exposure (D219).
    a.set_node(Box::new(Lossy(node.clone(), SendMode::Reject)));
    let p = a.build_transfer(&req(&dep, COIN)).unwrap();
    assert_eq!(out_n(&a, &p.txid, OutRole::Payment), 0);
    let locked = a.balance().unwrap().locked;
    assert!(locked > 0);
    assert!(matches!(
        a.broadcast(&p.txid),
        Err(WalletError::SendUnconfirmed { txid, cause })
            if txid == p.txid && matches!(*cause, WalletError::Rejected(_))
    ));
    assert!(a.sent(&p.txid).unwrap().unwrap().public);
    assert!(a.abandon(&p.txid).is_err());
    assert_eq!(a.balance().unwrap().locked, locked);
    // A transport error and a rejected retry also keep the attempted transaction pending.
    a.set_node(Box::new(Lossy(node.clone(), SendMode::Transport)));
    let p = a.build_transfer(&req(&dep, COIN)).unwrap();
    assert_eq!(out_n(&a, &p.txid, OutRole::Payment), 1);
    assert!(
        matches!(a.broadcast(&p.txid), Err(WalletError::SendUnconfirmed { txid, cause })
        if txid == p.txid && matches!(*cause, WalletError::Node(_)))
    );
    a.set_node(Box::new(Lossy(node.clone(), SendMode::RetryKeyStore)));
    let error = a
        .broadcast(&p.txid)
        .expect_err("failed retry remains unknown");
    assert!(error.to_string().contains(&hex::encode(p.txid)));
    assert!(error.to_string().contains("over this connection"));
    assert!(matches!(error, WalletError::SendUnconfirmed { txid, cause }
        if txid == p.txid && matches!(*cause, WalletError::NodeKey(_))));
    a.set_node(Box::new(Lossy(node.clone(), SendMode::WrongTxid)));
    assert!(
        matches!(a.broadcast(&p.txid), Err(WalletError::SendUnconfirmed { txid, .. }) if txid == p.txid)
    );
    let pending = a.sent(&p.txid).unwrap().unwrap();
    assert!(pending.public);
    assert_eq!(pending.status, kd_wallet::records::SentStatus::Built);
    a.set_node(Box::new(Lossy(node.clone(), SendMode::Reject)));
    assert!(a.broadcast(&p.txid).is_err());
    assert!(a.abandon(&p.txid).is_err());
    a.set_node(Box::new(InProc(node.clone())));
    let t = a.transfer(&req(&dep, 2 * COIN)).unwrap();
    assert_eq!(out_n(&a, &t, OutRole::Payment), 2);
    assert_eq!(out_n(&a, &t, OutRole::Change), 2);
    mine(&node, BURN, 1);
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(2 * COIN));
}

#[test]
fn deposit_counters_continue_across_wallets_of_the_payer() {
    let node = new_node();
    let (mut a, phrase) = wallet(&node);
    let (mut c, _) = wallet(&node);
    let (mut d, _) = wallet(&node);
    let (_, dep) = c.new_deposit_address().unwrap();
    mine(&node, a.subaddress_pd(0).unwrap(), 40);
    mine(&node, d.subaddress_pd(0).unwrap(), 40);
    mine(&node, BURN, 60);
    let t0 = a.transfer(&req(&dep, COIN)).unwrap();
    mine(&node, BURN, 1);
    let t1 = a.transfer(&req(&dep, COIN)).unwrap();
    assert_eq!(
        (
            out_n(&a, &t0, OutRole::Payment),
            out_n(&a, &t1, OutRole::Payment)
        ),
        (0, 1)
    );
    // n = 1 is still in the mempool when the restored wallet pays: it is seen there.
    let mut a2 = restore(&node, &phrase);
    let t2 = a2.transfer(&req(&dep, COIN)).unwrap();
    assert_eq!(out_n(&a2, &t2, OutRole::Payment), 2);
    mine(&node, BURN, 1);
    // Another wallet that was given the same deposit address continues after the chain history.
    let t3 = d.transfer(&req(&dep, COIN)).unwrap();
    assert_eq!(out_n(&d, &t3, OutRole::Payment), 3);
    mine(&node, BURN, 1);
    c.sync().unwrap();
    assert_eq!(c.balance().unwrap().total, u128::from(4 * COIN));
    assert_eq!(c.notes().unwrap().len(), 4);
}

#[test]
fn headers_must_carry_valid_proof_of_work() {
    let node = new_node();
    mine(&node, BURN, 5);
    // A node whose blocks do not meet the target (here: a hasher that never meets it).
    #[derive(Debug)]
    struct Never;
    impl kd_wallet::pow::PowHasher for Never {
        fn pow_hash(&self, _: &[u8; 32], _: &[u8]) -> [u8; 32] {
            [0xff; 32]
        }
    }
    let (mut w, _) = wallet(&node);
    w.set_pow_hasher(Some(Box::new(Never)));
    assert!(matches!(
        w.sync(),
        Err(WalletError::InconsistentChain(
            "block header does not meet its proof-of-work target"
        ))
    ));
    // Only the pinned genesis (which has no proof of work) is kept.
    assert_eq!(w.synced_height().unwrap(), Some(0));
    // Target recomputed from the wallet's parameters: a chain mined at an easier target than
    // ASERT allows is refused.
    let mut strict = cfg();
    strict.params.initial_target = ruint::aliases::U256::from(1u8);
    let (w, _) = Wallet::create(
        None,
        "",
        strict,
        Box::new(InProc(node.clone())),
        "",
        Some(0),
    )
    .unwrap();
    let mut w = with_mock_pow(w);
    assert!(matches!(w.sync(), Err(WalletError::InconsistentChain(_))));
    // The honest chain passes with the real target and hash.
    let (mut ok, _) = wallet(&node);
    assert_eq!(ok.sync().unwrap().height, 5);
}

#[test]
fn bodies_and_state_must_match_the_headers() {
    let node = new_node();
    mine(&node, BURN, 6);
    // The honest node serves σ_h, which hashes to state_root (05 §5.3).
    let honest = InProc(node.clone()).blocks(0, 7).unwrap();
    assert_eq!(honest.len(), 7);
    for b in &honest {
        let s = b.sigma.expect("node serves σ_h");
        assert_eq!(
            s.root(&kd_consensus::crypto::PoseidonCrypto, b.height),
            b.header.state_root
        );
        b.check().unwrap();
    }
    // A dishonest node (07 §7.1, D73): bodies or σ not matching the PoW-checked header are
    // refused and the wallet does not advance past them.
    for (t, what) in [
        (Tamper::TxRoot, "tx_root"),
        (Tamper::EpochRoot, "epoch_root"),
        (Tamper::Sigma, "state_root"),
    ] {
        let (w, _) = Wallet::create(
            None,
            "",
            cfg(),
            Box::new(Tampering(node.clone(), t, 3)),
            "",
            Some(0),
        )
        .unwrap();
        let mut w = with_mock_pow(w);
        match w.sync() {
            Err(WalletError::InconsistentChain(r)) => assert_eq!(r, what),
            other => panic!("{t:?}: {other:?}"),
        }
        assert!(w.synced_height().unwrap().is_none_or(|h| h < 3), "{t:?}");
    }
    // A body without its (pruned) epoch proofs is accepted: n_ep = 0 (06 §6.7).
    let mut b = honest[1].clone();
    b.body.epoch_proofs.clear();
    b.check().unwrap();
    // Downloaded witnesses are checked against witness_root.
    assert!(honest[1].check_witnesses(&[]).is_ok());
    assert!(matches!(
        honest[1].check_witnesses(&[kd_core::types::Witness { proofs: vec![] }]),
        Err(WalletError::InconsistentChain("witness_root"))
    ));
    let (mut ok, _) = wallet(&node);
    assert_eq!(ok.sync().unwrap().height, 6);
}

#[test]
fn payment_proofs_need_blocks_of_the_verifiers_chain() {
    let node = new_node();
    let other = new_node();
    let (mut a, _) = wallet(&node);
    let (b, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 75);
    mine(&other, BURN, 80);
    let full_b = b.address(0).unwrap();
    let t = a.transfer(&req(&full_b, COIN)).unwrap();
    mine(&node, BURN, 1);
    a.sync().unwrap();
    let proof = a.payment_proof(&t).unwrap();
    // A verifier synced to another chain refuses blocks it does not have, even if the node it
    // asks serves them.
    let (v, _) = wallet(&other);
    let mut v = v;
    v.sync().unwrap();
    v.set_node(Box::new(InProc(node.clone())));
    assert!(matches!(
        v.verify_payment_proof(&full_b, &proof),
        Err(WalletError::ProofRejected(
            "referenced block is not on the wallet's chain"
        ))
    ));
    let (mut v2, _) = wallet(&node);
    v2.sync().unwrap();
    assert_eq!(v2.verify_payment_proof(&full_b, &proof).unwrap(), COIN);
}

#[test]
fn lagging_node_does_not_rewind_the_wallet() {
    let node = new_node();
    let lagging = new_node();
    let (mut a, _) = wallet(&node);
    mine(&node, a.subaddress_pd(0).unwrap(), 30);
    copy_blocks(&node, &lagging, 1, 20);
    a.sync().unwrap();
    let before = a.balance().unwrap();
    a.set_node(Box::new(InProc(lagging.clone())));
    let r = a.sync().unwrap();
    assert_eq!((r.rolled_back, r.rescanned, r.blocks), (0, false, 0));
    assert_eq!(a.synced_height().unwrap(), Some(30));
    assert_eq!(a.balance().unwrap(), before);
    // Once it catches up, syncing continues normally.
    copy_blocks(&node, &lagging, 21, 30);
    mine(&lagging, BURN, 2);
    assert_eq!(a.sync().unwrap().height, 32);
}

#[test]
fn fee_cap_and_insecure_prover_refusal() {
    let node = new_node();
    mine(&node, BURN, 1);
    let (b, _) = wallet(&node);
    let dest = b.address(0).unwrap();
    // Fee cap.
    let mut capped = cfg();
    capped.max_fee = Some(1);
    let (w, phrase) = Wallet::create(
        None,
        "",
        capped,
        Box::new(InProc(node.clone())),
        "",
        Some(0),
    )
    .unwrap();
    let mut w = with_mock_pow(w);
    mine(&node, w.subaddress_pd(0).unwrap(), 75);
    assert!(matches!(
        w.transfer(&req(&dest, COIN)),
        Err(WalletError::FeeTooHigh { max: 1, .. })
    ));
    // Without the explicit opt-in the wallet proves with the STARK prover, even when the mock
    // is compiled in.
    let mut public = cfg();
    public.allow_insecure_prover = false;
    let w2 = Wallet::restore(
        None,
        "",
        public,
        Box::new(InProc(node.clone())),
        &phrase,
        "",
    )
    .unwrap();
    assert!(!w2.uses_insecure_prover());
    // Opted in, but with parameters that are not devnet-like: the library still refuses the
    // mock (finding 8 of docs/reviews/interim-2.md).
    let mut main_like = cfg();
    main_like.params = kd_consensus::params::Params::mainnet();
    assert!(main_like.allow_insecure_prover && !main_like.mock_prover_allowed());
    let w3 = Wallet::restore(
        None,
        "",
        main_like,
        Box::new(InProc(node.clone())),
        &phrase,
        "",
    )
    .unwrap();
    assert!(!w3.uses_insecure_prover());
    for (net, ok) in [("devnet", true), ("mainnet", false), ("testnet", false)] {
        let mut c = kd_wallet::WalletConfig::preset(net).unwrap().0;
        c.allow_insecure_prover = true;
        assert_eq!(c.mock_prover_allowed(), ok, "{net}");
    }
    // No preset opts in.
    for net in ["devnet", "mainnet", "testnet"] {
        assert!(
            !kd_wallet::WalletConfig::preset(net)
                .unwrap()
                .0
                .allow_insecure_prover
        );
    }
}

#[test]
fn scanning_reuses_expanded_decapsulation_keys() {
    let node = new_node();
    let (mut a, _) = wallet(&node);
    let (mut b, _) = wallet(&node);
    assert_eq!(b.kem_key_expansions(), u64::from(b.watched_subaddresses()));
    mine(&node, a.subaddress_pd(0).unwrap(), 75);
    // Several first contacts (each costs one trial decapsulation per watched subaddress).
    for i in 0..3 {
        a.transfer(&req(&b.address(i).unwrap(), COIN)).unwrap();
        mine(&node, BURN, 1);
    }
    b.sync().unwrap();
    assert_eq!(b.balance().unwrap().total, u128::from(3 * COIN));
    // One expansion per watched subaddress, none per trial.
    assert_eq!(b.kem_key_expansions(), u64::from(b.watched_subaddresses()));
}
