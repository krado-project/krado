//! NodeCore tests with mock hashing, mock proofs and a SHA3-based mock PoW.

mod common;
use common::*;

use kd_consensus::state::{ConsensusCrypto, ProofVerifier, TX_SYSTEM_ID};
use kd_core::ids;
use kd_core::types::{BlockBody, Header, Output, Proof, Shape, Tx, Witness};
use kd_crypto::kdf::{Sha3Label, sha3_labeled};
use kd_node::node::{NodeError, PowHasher, SubmitOutcome};
use kd_storage::Store;

fn solve(node: &Node, mut header: Header) -> Header {
    let seed = node.next_seed_id();
    let target = node.next_target();
    loop {
        let h = MockPow
            .pow_hash(&kd_pow::rx_key(&seed), &header.encode())
            .expect("mock");
        if kd_consensus::asert::meets_target(&h, target) {
            return header;
        }
        header.nonce += 1;
    }
}

fn mine(node: &mut Node, miner: u8) -> (Header, BlockBody, Vec<Witness>) {
    let t = node.state().tip().timestamp + 120;
    let (h, b, w) = node
        .block_template([miner; 52], t, vec![miner])
        .expect("template");
    let h = solve(node, h);
    node.submit_block(h.clone(), b.clone(), w.clone())
        .expect("submit");
    (h, b, w)
}

fn tx(node: &Node, nfs: [u8; 2]) -> (Tx, Witness) {
    let out = Output {
        cm: wide(&[&nfs]),
        tag: [1; 8],
        enc_v: [2; 8],
        kem_ct: None,
    };
    let mut out2 = out.clone();
    out2.cm = wide(&[&nfs, b"2"]);
    let tx = Tx {
        shape: Shape::TwoToTwo,
        fee_tier: 0,
        anchor: u8::try_from(node.state().tip().height % 256).expect("u8"),
        nullifiers: vec![[nfs[0]; 36], [nfs[1]; 36]],
        outputs: [out, out2],
    };
    let (s, _) = node
        .state()
        .tx_statement(node.state().tip().height + 1, &tx)
        .expect("statement");
    let w = Witness {
        proofs: vec![Proof {
            system_id: TX_SYSTEM_ID,
            bytes: Mock.statement_hash(&s).to_vec(),
        }],
    };
    (tx, w)
}

#[test]
fn mines_blocks_with_real_pow_checks() {
    let mut n = node_with(Store::in_memory().expect("store"));
    for _ in 0..5 {
        mine(&mut n, 1);
    }
    assert_eq!(n.state().tip().height, 5);
    // A header with insufficient work is rejected.
    let t = n.state().tip().timestamp + 120;
    let (mut h, b, w) = n.block_template([1; 52], t, vec![]).expect("template");
    let seed = n.next_seed_id();
    let target = n.next_target();
    while kd_consensus::asert::meets_target(
        &MockPow
            .pow_hash(&kd_pow::rx_key(&seed), &h.encode())
            .expect("mock"),
        target,
    ) {
        h.nonce += 1;
    }
    assert!(matches!(
        n.submit_block(h, b, w),
        Err(NodeError::BadHeader("insufficient proof of work"))
    ));
}

#[test]
fn heavier_fork_wins_and_reorgs() {
    let mut a = node_with(Store::in_memory().expect("store"));
    let mut b = node_with(Store::in_memory().expect("store"));
    let common = mine(&mut a, 1);
    b.submit_block(common.0, common.1, common.2)
        .expect("common");
    // a: 2 blocks, b: 3 blocks on top of the common block.
    let a_blocks: Vec<_> = (0..2).map(|_| mine(&mut a, 2)).collect();
    let b_blocks: Vec<_> = (0..3).map(|_| mine(&mut b, 3)).collect();
    let _ = a_blocks;
    let mut last = None;
    for (h, body, w) in b_blocks {
        last = Some(a.submit_block(h, body, w).expect("submit b block"));
    }
    assert_eq!(last, Some(SubmitOutcome::NewTip { disconnected: 2 }));
    assert_eq!(a.state().tip().id, b.state().tip().id);
    assert_eq!(a.state().generated(), b.state().generated());
    assert_eq!(a.state().note_root(&Mock), b.state().note_root(&Mock));
}

#[test]
fn transactions_flow_through_mempool_into_blocks() {
    let mut n = node_with(Store::in_memory().expect("store"));
    mine(&mut n, 1);
    let (t, w) = tx(&n, [10, 11]);
    n.submit_tx(t.clone(), w.clone(), 0).expect("admit");
    assert_eq!(n.mempool().len(), 1);
    let (t2, w2) = tx(&n, [10, 12]);
    assert!(n.submit_tx(t2, w2, 0).is_err()); // conflicts on nullifier 10
    let (_, body, _) = mine(&mut n, 1);
    assert_eq!(body.txs.len(), 1);
    assert!(n.mempool().is_empty());
    assert!(n.state().is_spent(&[10; 36]));
    let (t3, w3) = tx(&n, [10, 13]);
    assert!(matches!(
        n.submit_tx(t3, w3, 0),
        Err(NodeError::TxRejected("nullifier already spent"))
    ));
    // Forged proof rejected.
    let (t4, mut w4) = tx(&n, [20, 21]);
    w4.proofs[0].bytes[0] ^= 1;
    assert!(matches!(
        n.submit_tx(t4, w4, 0),
        Err(NodeError::TxRejected("invalid proof"))
    ));
    let _ = ids::txid(&t);
}

#[test]
fn restart_replays_stored_chain() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("node.db");
    let (tip, g, root) = {
        let mut n = node_with(Store::open(&path).expect("store"));
        for _ in 0..4 {
            mine(&mut n, 1);
        }
        let (t, w) = tx(&n, [30, 31]);
        n.submit_tx(t, w, 0).expect("tx");
        mine(&mut n, 1);
        (
            n.state().tip().clone(),
            n.state().generated(),
            n.state().note_root(&Mock),
        )
    };
    let n = node_with(Store::open(&path).expect("reopen"));
    assert_eq!(n.state().tip(), &tip);
    assert_eq!(n.state().generated(), g);
    assert_eq!(n.state().note_root(&Mock), root);
    assert!(n.state().is_spent(&[30; 36]));
    let _ = sha3_labeled(Sha3Label::Txid, b"");
}

#[test]
fn tampered_body_does_not_poison_honest_block() {
    let mut a = node_with(Store::in_memory().expect("store"));
    let mut b = node_with(Store::in_memory().expect("store"));
    let (h, body, w) = mine(&mut a, 1);
    let mut bad = body.clone();
    bad.epoch_proofs.push(kd_core::types::EpochProof {
        epoch: 0,
        n_leaves: 1,
        payees: payees(1, 1),
        proof: Proof {
            system_id: 2,
            bytes: vec![1],
        },
    });
    assert!(matches!(
        b.submit_block(h.clone(), bad, w.clone()),
        Err(NodeError::BadBody)
    ));
    let mut bad_w = w.clone();
    bad_w.push(Witness { proofs: vec![] });
    assert!(matches!(
        b.submit_block(h.clone(), body.clone(), bad_w),
        Err(NodeError::BadBody)
    ));
    assert_eq!(
        b.submit_block(h, body, w).expect("honest block"),
        SubmitOutcome::NewTip { disconnected: 0 }
    );
}

#[test]
fn future_blocks_are_held_not_accepted() {
    let mut n = node_with(Store::in_memory().expect("store"));
    n.set_clock(|| 1_800_000_000);
    let (mut h, b, w) = n
        .block_template([1; 52], 1_800_000_000 + 10_000, vec![])
        .expect("template");
    h.timestamp = 1_800_000_000 + 10_000;
    let h = solve(&n, h);
    assert!(matches!(n.submit_block(h, b, w), Err(NodeError::Future)));
}

#[test]
fn mempool_is_revalidated_after_reorg() {
    let mut a = node_with(Store::in_memory().expect("store"));
    let mut b = node_with(Store::in_memory().expect("store"));
    let common = mine(&mut a, 1);
    b.submit_block(common.0, common.1, common.2)
        .expect("common");
    // a mines block 2 with transaction X (changes the note tree); Y is anchored at block 2.
    let (x, wx) = tx(&a, [50, 51]);
    let x_id = ids::txid(&x);
    a.submit_tx(x, wx, 0).expect("admit x");
    let (_, body2, _) = mine(&mut a, 2);
    assert_eq!(body2.txs.len(), 1);
    let (y, wy) = tx(&a, [52, 53]);
    let y_id = ids::txid(&y);
    a.submit_tx(y, wy, 0).expect("admit y");
    // b's heavier branch replaces a's block 2.
    let b_blocks: Vec<_> = (0..3).map(|_| mine(&mut b, 3)).collect();
    for (h, body, w) in b_blocks {
        let _ = a.submit_block(h, body, w);
    }
    assert_eq!(a.state().tip().id, b.state().tip().id);
    assert!(
        a.mempool().get(&y_id).is_none(),
        "Y's anchor root changed: must be evicted"
    );
    assert!(
        a.mempool().get(&x_id).is_some(),
        "X (anchored on the common block) returns to the mempool"
    );
    assert!(!a.state().is_spent(&[50; 36]));
}

/// An own transaction that was mined and then "un-mined" by a reorg must stay kept on disk:
/// the pools are in memory, so a restart before it is mined again would lose it (QA
/// finding: the record was deleted as soon as the transaction was first mined). It is
/// forgotten once its block is deeper than any reorg reaches.
#[test]
fn own_transaction_survives_a_reorg_and_a_restart() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("node.db");
    let mut b = node_with(Store::in_memory().expect("store"));
    let x_id = {
        let mut a = node_with(Store::open(&path).expect("store"));
        let common = mine(&mut a, 1);
        b.submit_block(common.0, common.1, common.2)
            .expect("common");
        let (x, wx) = tx(&a, [60, 61]);
        let x_id = ids::txid(&x);
        a.submit_tx(x.clone(), wx.clone(), 0).expect("admit x");
        a.remember_own_tx(&x_id, &x.encode(), &wx.encode())
            .expect("keep");
        let (_, body, _) = mine(&mut a, 2);
        assert_eq!(body.txs.len(), 1);
        assert!(a.kept_own_txs().expect("kept").is_empty(), "mined");
        // b's heavier branch replaces the block that mined X.
        for _ in 0..3 {
            let (h, body, w) = mine(&mut b, 3);
            let _ = a.submit_block(h, body, w);
        }
        assert_eq!(a.state().tip().id, b.state().tip().id);
        assert!(a.mempool().get(&x_id).is_some(), "back in the mempool");
        assert_eq!(a.kept_own_txs().expect("kept"), vec![(x, wx)]);
        x_id
    };
    // Restart: the pools are empty, the record is still there.
    let mut a = node_with(Store::open(&path).expect("reopen"));
    assert!(a.mempool().is_empty());
    let kept = a.kept_own_txs().expect("kept");
    assert_eq!(kept.len(), 1);
    assert_eq!(ids::txid(&kept[0].0), x_id);
    let (x, wx) = kept[0].clone();
    a.submit_tx(x, wx, 0).expect("resubmit");
    let (_, body, _) = mine(&mut a, 4);
    assert_eq!(body.txs.len(), 1);
    let mined_at = a.state().tip().height;
    let own = |a: &Node| a.store().read().expect("read").own_txids().expect("ids");
    assert_eq!(own(&a), vec![x_id], "kept while a reorg can reach it");
    // Deeper than the undo horizon: forgotten.
    let mut deep = false;
    for _ in 0..1000 {
        mine(&mut a, 4);
        if own(&a).is_empty() {
            deep = true;
            break;
        }
    }
    assert!(deep, "the record of a deeply mined transaction is dropped");
    assert!(a.state().tip().height > mined_at + 1);
}

#[test]
fn epoch_proofs_flow_through_template_and_pay_out() {
    let mut n = node_with(Store::in_memory().expect("store"));
    let p = n.state().params().clone();
    mine(&mut n, 1);
    let (t, w) = tx(&n, [60, 61]);
    n.submit_tx(t, w, 0).expect("admit");
    mine(&mut n, 1);
    while n.state().tip().height < p.epoch_len - 1 + p.epoch_min_depth {
        mine(&mut n, 1);
    }
    let ep = mock_epoch_proof(&n, 0, 4);
    n.submit_epoch_proof(ep.clone()).expect("pending");
    assert!(n.submit_epoch_proof(ep).is_err()); // one per epoch
    let (_, body, _) = mine(&mut n, 1);
    assert_eq!(body.epoch_proofs.len(), 1);
    assert_eq!(body.coinbase.outputs[0].pd, [4; 52]);
    assert!(n.state().is_proven(0));
    assert_eq!(n.pending_epoch_proofs().count(), 0);
    // Statements of the epoch are available for aggregators.
    let id = n.state().tip().id;
    let _ = n.block_statements(&id).expect("statements");
}

#[test]
fn witnesses_of_proven_epochs_are_pruned_and_replay_still_works() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("node.db");
    let (tip, root, tx_block) = {
        let mut n = node_with(Store::open(&path).expect("store"));
        n.set_pruning(true);
        let p = n.state().params().clone();
        mine(&mut n, 1);
        let (t, w) = tx(&n, [70, 71]);
        n.submit_tx(t, w, 0).expect("admit");
        mine(&mut n, 1);
        let tx_block = n.state().tip().id;
        while n.state().tip().height < p.epoch_len - 1 + p.epoch_min_depth {
            mine(&mut n, 1);
        }
        let ep = mock_epoch_proof(&n, 0, 4);
        n.submit_epoch_proof(ep).expect("pending");
        mine(&mut n, 1);
        let proof_h = n.epoch_proof_height(0).expect("included");
        assert_eq!(proof_h, n.state().tip().height);
        // Not yet deep enough: witnesses kept.
        while n.state().tip().height < proof_h + p.prune_depth - 1 {
            mine(&mut n, 1);
        }
        assert!(!n.is_epoch_pruned(0));
        assert!(n.block_witnesses(&tx_block).expect("read").is_some());
        mine(&mut n, 1);
        assert!(n.is_epoch_pruned(0));
        assert!(n.block_witnesses(&tx_block).expect("read").is_none());
        // Later epochs (unproven) keep their witnesses.
        let later = n.state().tip().id;
        assert!(n.block_witnesses(&later).expect("read").is_some());
        (
            n.state().tip().clone(),
            n.state().note_root(&Mock),
            tx_block,
        )
    };
    // The pruned chain replays from storage.
    let mut n = node_with(Store::open(&path).expect("reopen"));
    assert_eq!(n.state().tip(), &tip);
    assert_eq!(n.state().note_root(&Mock), root);
    // The pruned epochs are recomputed when pruning is switched on (as the daemon does), not
    // derived from missing witnesses.
    assert!(!n.is_epoch_pruned(0));
    n.set_pruning(true);
    assert!(n.is_epoch_pruned(0));
    assert!(n.block_witnesses(&tx_block).expect("read").is_none());
    mine(&mut n, 1);
}

#[test]
fn check_header_verifies_without_storing() {
    let mut n = node_with(Store::in_memory().expect("store"));
    for _ in 0..3 {
        mine(&mut n, 1);
    }
    let t = n.state().tip().timestamp + 120;
    let (h, _, _) = n.block_template([1; 52], t, vec![]).expect("template");
    let good = solve(&n, h.clone());
    let work = n.check_header(&good).expect("valid header");
    assert!(work > n.best_work());
    assert!(!n.has_block(&ids::block_id(&good)), "nothing stored");
    // Insufficient proof of work.
    let seed = n.next_seed_id();
    let target = n.next_target();
    let mut bad = h.clone();
    while kd_consensus::asert::meets_target(
        &MockPow
            .pow_hash(&kd_pow::rx_key(&seed), &bad.encode())
            .expect("mock"),
        target,
    ) {
        bad.nonce += 1;
    }
    assert!(matches!(
        n.check_header(&bad),
        Err(NodeError::BadHeader("insufficient proof of work"))
    ));
    // Unknown parent, bad height, timestamp at or before the median time past, future.
    let mut orphan = h.clone();
    orphan.prev_id = [7; 48];
    assert!(matches!(n.check_header(&orphan), Err(NodeError::Orphan)));
    let mut high = h.clone();
    high.height += 1;
    assert!(matches!(
        n.check_header(&high),
        Err(NodeError::BadHeader("height"))
    ));
    let mut old = h.clone();
    old.timestamp = 1;
    assert!(matches!(
        n.check_header(&old),
        Err(NodeError::BadHeader("timestamp"))
    ));
    let mut future = h;
    future.timestamp = 4_000_000_000 + 100_000;
    assert!(matches!(n.check_header(&future), Err(NodeError::Future)));
    assert!(n.check_header(&good).is_ok());
    let (hh, _, _) = mine(&mut n, 1);
    assert!(matches!(n.check_header(&hh), Err(NodeError::Duplicate)));
}

#[test]
fn far_behind_side_branches_are_not_stored() {
    let mut a = node_with(Store::in_memory().expect("store"));
    let mut near = node_with(Store::in_memory().expect("store"));
    // Undo horizon on devnet: max(anchor window 100, maturity 60, 2 epochs).
    let p = a.state().params().clone();
    let horizon = p.anchor_window.max(60).max(2 * p.epoch_len);
    let mut blocks = Vec::new();
    for _ in 0..horizon + 5 {
        blocks.push(mine(&mut a, 1));
    }
    // A competing block at height 1 (behind by more than the reorg horizon): not stored.
    let mut far = node_with(Store::in_memory().expect("store"));
    let (h1, b1, w1) = mine(&mut far, 2);
    assert!(matches!(
        a.submit_block(h1.clone(), b1.clone(), w1.clone()),
        Err(NodeError::LowWork)
    ));
    assert!(!a.has_block(&ids::block_id(&h1)));
    // ... unless it is part of a checked header chain with more work than ours.
    let more = a.best_work() + ruint::aliases::U256::from(1u8);
    assert_eq!(
        a.submit_block_on_branch(h1, b1, w1, more)
            .expect("on a heavier branch"),
        SubmitOutcome::SideBranch
    );
    // A competing block near the tip is stored as a side branch.
    for (h, b, w) in blocks.iter().take(blocks.len() - 1).cloned() {
        near.submit_block(h, b, w).expect("copy");
    }
    let (hn, bn, wn) = mine(&mut near, 3);
    assert_eq!(
        a.submit_block(hn.clone(), bn, wn).expect("near side block"),
        SubmitOutcome::SideBranch
    );
    assert!(a.has_block(&ids::block_id(&hn)));
}

/// QA (docs/qa-network.md, N5): towards a peer that does not know it, a node behaves as if it
/// did not hold a stem transaction (06 §6.3, D55). A copy of a stem transaction with a bogus
/// witness (another wtxid) must be checked like a copy of an unknown transaction (its proof
/// fails, the sender is penalised), not refused as a duplicate before the proof check: that
/// difference (no ban, and the stem transaction fluffed at once) tells a probing peer which
/// nodes are on the stem path.
#[test]
fn a_bogus_copy_of_a_stem_transaction_is_checked_like_an_unknown_one() {
    let mut n = node_with(Store::in_memory().expect("store"));
    mine(&mut n, 1);
    let (held, w) = tx(&n, [44, 45]);
    n.submit_stem_tx(held.clone(), w, 0).expect("stem");
    let (unknown, _) = tx(&n, [46, 47]);
    let bogus = Witness {
        proofs: vec![Proof {
            system_id: TX_SYSTEM_ID,
            bytes: vec![0xbb; 32],
        }],
    };
    for stem in [false, true] {
        let r = |t: &Tx| {
            n.prepare_tx(t.clone(), bogus.clone(), 0, stem)
                .map(|p| p.verify(&MockVerifier))
                .map_err(|e| e.to_string())
        };
        let (a, b) = (r(&held), r(&unknown));
        assert_eq!(
            a, b,
            "stem = {stem}: a held stem transaction answers differently from an unknown one"
        );
        assert_eq!(b, Ok(false), "the bogus proof is checked and fails");
        assert!(matches!(
            n.submit_tx(held.clone(), bogus.clone(), 0),
            Err(NodeError::TxRejected("invalid proof"))
        ));
    }
    assert!(n.mempool().get(&ids::txid(&held)).is_none());
    assert!(n.stem_pool().get(&ids::txid(&held)).is_some());
}

#[test]
fn stem_pool_is_invisible_until_promoted() {
    let mut n = node_with(Store::in_memory().expect("store"));
    mine(&mut n, 1);
    let (t, w) = tx(&n, [40, 41]);
    let txid = ids::txid(&t);
    n.submit_stem_tx(t.clone(), w.clone(), 0).expect("stem");
    assert!(n.mempool().get(&txid).is_none());
    assert!(n.stem_pool().get(&txid).is_some());
    let tmpl = n
        .block_template([1; 52], n.state().tip().timestamp + 120, vec![])
        .expect("template");
    assert!(tmpl.1.txs.is_empty(), "stem transactions are not mined");
    // A fluffed copy is a duplicate of the stem transaction.
    assert!(matches!(
        n.submit_tx(t.clone(), w.clone(), 0),
        Err(NodeError::Mempool(kd_node::mempool::AdmitError::Duplicate))
    ));
    // A conflicting stem transaction is refused too.
    let (t2, w2) = tx(&n, [40, 42]);
    assert!(n.submit_stem_tx(t2, w2, 0).is_err());
    let wtxid = n.promote_stem(&txid, 0).expect("promote");
    assert_eq!(wtxid, Some(ids::wtxid(&t, &w)));
    assert!(n.mempool().get(&txid).is_some());
    assert!(n.stem_pool().is_empty());
    let (_, body, _) = mine(&mut n, 1);
    assert_eq!(body.txs.len(), 1);
}

#[test]
fn prepared_transactions_verify_without_the_node() {
    let mut n = node_with(Store::in_memory().expect("store"));
    mine(&mut n, 1);
    let (t, mut w) = tx(&n, [50, 51]);
    let p = n
        .prepare_tx(t.clone(), w.clone(), 0, false)
        .expect("prepare");
    let v = n.verifier_handle();
    assert!(p.verify(&*v));
    n.commit_tx(p, 0).expect("commit");
    assert_eq!(n.mempool().len(), 1);
    // A forged proof passes the cheap checks but not verification.
    let (t2, _) = tx(&n, [52, 53]);
    w.proofs[0].bytes[0] ^= 1;
    let p = n.prepare_tx(t2, w, 0, false).expect("prepare");
    assert!(!p.verify(&*v));
    // A prepared transaction whose state changed meanwhile is not committed.
    let (t3, w3) = tx(&n, [54, 55]);
    let p = n.prepare_tx(t3, w3, 0, false).expect("prepare");
    let (t4, w4) = tx(&n, [54, 56]);
    n.submit_tx(t4, w4, 0).expect("conflicting tx first");
    assert!(n.commit_tx(p, 0).is_err());
    let _ = t;
}

/// The storage mirror of the proven state equals the in-memory state, and every stored
/// `σ_h` hashes to its header's `state_root` (05 §5.3).
fn assert_mirror(n: &Node) {
    let r = n.store().read().expect("read");
    let tree = n.state().nullifier_tree();
    assert_eq!(r.nf_leaf_count().expect("count"), tree.count());
    for (i, l) in tree.leaves().iter().enumerate() {
        assert_eq!(
            r.nf_leaf(i as u64).expect("leaf"),
            Some(l.encode()),
            "leaf {i}"
        );
    }
    let q = n.state().coinbase_queue();
    for s in 0..kd_consensus::params::CBQ_SLOTS {
        assert_eq!(r.cbq_slot(s as u64).expect("slot"), q.slot(s), "slot {s}");
    }
    for h in 1..=n.state().tip().height {
        let id = r.main_at(h).expect("main").expect("block");
        let header = n.header(&id).expect("read").expect("header");
        let sigma =
            kd_consensus::sigma::StateVector::decode(&r.sigma(h).expect("sigma").expect("stored"))
                .expect("canonical");
        assert_eq!(sigma.root(&Mock, h), header.state_root, "height {h}");
    }
    assert_eq!(r.sigma(n.state().tip().height + 1).expect("sigma"), None);
}

#[test]
fn state_mirror_and_pending_proofs_follow_reorgs_across_a_claim() {
    let mut a = node_with(Store::in_memory().expect("store"));
    let mut b = node_with(Store::in_memory().expect("store"));
    let p = a.state().params().clone();
    // A common chain with a transaction in epoch 0, up to the last height before the claim.
    mine(&mut a, 1);
    let (t, w) = tx(&a, [60, 61]);
    a.submit_tx(t, w, 0).expect("admit");
    mine(&mut a, 1);
    while a.state().tip().height < p.epoch_len - 2 + p.epoch_min_depth {
        mine(&mut a, 1);
    }
    for h in 1..=a.state().tip().height {
        let id = a.main_id_at(h).expect("main").expect("id");
        let (hd, body) = a.block_data(&id).expect("read").expect("block");
        let ws = a.block_witnesses(&id).expect("read").expect("witnesses");
        b.submit_block(hd, body, ws).expect("copy");
    }
    assert_mirror(&a);
    // a claims epoch 0 together with a transaction; b mines a longer branch without the claim.
    let ep = mock_epoch_proof(&a, 0, 4);
    a.submit_epoch_proof(ep.clone()).expect("pending");
    let (t, w) = tx(&a, [62, 63]);
    a.submit_tx(t, w, 0).expect("admit");
    let (_, body, _) = mine(&mut a, 1);
    assert_eq!(body.epoch_proofs, vec![ep.clone()]);
    assert!(a.state().is_proven(0));
    assert!(a.pending_epoch_proof(0).is_none());
    // A proof that became pending on submission is not reported as returned (N14).
    assert!(a.take_returned_epoch_proofs().is_empty());
    assert_mirror(&a);
    let (t, w) = tx(&b, [64, 65]);
    b.submit_tx(t, w, 0).expect("admit");
    let fork: Vec<_> = (0..2).map(|_| mine(&mut b, 3)).collect();
    for (h, body, w) in fork {
        let _ = a.submit_block(h, body, w);
    }
    assert_eq!(a.state().tip().id, b.state().tip().id);
    // The claim was disconnected: the proof is pending again (its statement depends only on
    // the unchanged headers of epoch 0) and the mirror follows the new chain.
    assert!(!a.state().is_proven(0));
    assert_eq!(a.pending_epoch_proof(0), Some(&ep));
    // It is reported once, for the network layer to announce it again (N14).
    assert_eq!(a.take_returned_epoch_proofs(), vec![ep.clone()]);
    assert!(a.take_returned_epoch_proofs().is_empty());
    assert!(!a.state().is_spent(&[62; 36]));
    assert!(a.state().is_spent(&[64; 36]));
    assert_mirror(&a);
    // The returned proof is claimed by a's next template.
    let (_, body, _) = mine(&mut a, 1);
    assert_eq!(body.epoch_proofs, vec![ep]);
    assert_mirror(&a);
}

#[test]
fn state_mirror_is_rewritten_when_lost() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("node.db");
    {
        let mut n = node_with(Store::open(&path).expect("store"));
        mine(&mut n, 1);
        let (t, w) = tx(&n, [80, 81]);
        n.submit_tx(t, w, 0).expect("tx");
        mine(&mut n, 1);
        assert_mirror(&n);
    }
    {
        let s = Store::open(&path).expect("store");
        let b = s.batch().expect("batch");
        b.delete_nf_leaf(2).expect("delete");
        b.commit().expect("commit");
    }
    let n = node_with(Store::open(&path).expect("reopen"));
    assert_mirror(&n);
}

/// Log output of `f` (tracing at every level, captured for this thread only).
fn captured_logs(f: impl FnOnce()) -> String {
    #[derive(Clone)]
    struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("buf").extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf(std::sync::Arc::default());
    let w = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || w.clone())
        .finish();
    tracing::subscriber::with_default(sub, f);
    let bytes = buf.0.lock().expect("buf").clone();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// A fresh store gets the state mirror of the genesis state when the node first opens it,
/// without the "does not match" warning that the v1 end-to-end run showed at the first start
/// of every daemon; reopening finds it consistent.
#[test]
fn fresh_store_gets_the_genesis_state_mirror_without_a_warning() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("node.db");
    let logs = captured_logs(|| drop(node_with(Store::open(&path).expect("store"))));
    assert!(!logs.contains("does not match"), "{logs}");
    let logs = captured_logs(|| drop(node_with(Store::open(&path).expect("reopen"))));
    assert!(!logs.contains("does not match"), "{logs}");
    let s = Store::open(&path).expect("store");
    assert_eq!(s.read().expect("read").nf_leaf_count().expect("count"), 1);
}

/// Audit M2: a stored block that is not on the main chain (a side branch, a reorganised-out or
/// an invalid block) is deleted with its witnesses once it is deeper than any reorganisation
/// reaches; at startup also what an older release or a crash left behind.
#[test]
fn blocks_off_the_main_chain_are_deleted_below_the_reorg_horizon() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("node.db");
    let mut a = node_with(Store::open(&path).expect("store"));
    let mut b = node_with(Store::in_memory().expect("store"));
    let common = mine(&mut a, 1);
    b.submit_block(common.0, common.1, common.2)
        .expect("common");
    let (main2, _, _) = mine(&mut a, 2);
    let (t, w) = tx(&b, [90, 91]);
    b.submit_tx(t, w, 0).expect("tx");
    let (side, body, wits) = mine(&mut b, 3);
    assert!(!body.txs.is_empty());
    assert_eq!(
        a.submit_block(side.clone(), body, wits).expect("side"),
        SubmitOutcome::SideBranch
    );
    let side_id = ids::block_id(&side);
    let main_id = ids::block_id(&main2);
    let held = |a: &Node, id| {
        let r = a.store().read().expect("read");
        (
            r.header(id).expect("read").is_some(),
            r.block_data(id).expect("read").is_some(),
            r.witnesses(id).expect("read").is_some(),
        )
    };
    assert_eq!(held(&a, &side_id), (true, true, true));
    assert!(a.header(&side_id).expect("read").is_some());
    let (old_child, old_body, old_witnesses) = mine(&mut b, 4);
    // Devnet undo horizon: max(anchor window 100, maturity 60, 2 epochs).
    let p = a.state().params().clone();
    let horizon = p.anchor_window.max(60).max(2 * p.epoch_len);
    while a.state().tip().height < 2 + horizon {
        mine(&mut a, 2);
    }
    assert_eq!(
        held(&a, &side_id),
        (true, true, true),
        "a reorg could reach it"
    );
    mine(&mut a, 2);
    assert_eq!(held(&a, &side_id), (false, false, false));
    assert!(
        a.header(&side_id).expect("read").is_none(),
        "live header released too"
    );
    assert!(!a.has_block(&side_id));
    assert_eq!(a.cumulative_work(&side_id), None);
    assert!(matches!(
        a.check_header(&old_child),
        Err(NodeError::DeepReorg(_))
    ));
    let child_id = ids::block_id(&old_child);
    assert!(matches!(
        a.submit_block(old_child.clone(), old_body, old_witnesses),
        Err(NodeError::DeepReorg(_))
    ));
    assert!(
        a.store()
            .read()
            .expect("read")
            .meta(&child_id)
            .expect("meta")
            .is_none(),
        "expired unknown is not marked invalid"
    );
    let mut young_unknown = old_child;
    young_unknown.height = a.state().tip().height + 1;
    young_unknown.prev_id = [0xfe; 48];
    assert!(matches!(
        a.check_header(&young_unknown),
        Err(NodeError::Orphan)
    ));
    for height in 0..=a.state().tip().height {
        let main = a.main_id_at(height).expect("read").expect("main");
        assert!(
            a.header(&main).expect("read").is_some(),
            "all main headers kept"
        );
    }
    assert!(
        a.store()
            .read()
            .expect("read")
            .meta(&side_id)
            .expect("read")
            .is_none()
    );
    assert_eq!(held(&a, &main_id), (true, true, true), "main chain kept");
    // Left behind by an older release: collected at the next start.
    let stale = [0xee; 48];
    {
        let bt = a.store().batch().expect("batch");
        bt.put_header(
            &stale,
            b"hdr",
            &kd_storage::BlockMeta {
                height: 1,
                cumulative_work: [0; 32],
                status: 1,
            },
        )
        .expect("put");
        bt.put_block_data(&stale, b"body").expect("put");
        bt.put_witnesses(&stale, b"w").expect("put");
        bt.commit().expect("commit");
    }
    let tip = a.state().tip().clone();
    drop(a);
    let a = node_with(Store::open(&path).expect("reopen"));
    assert_eq!(a.state().tip(), &tip);
    assert_eq!(held(&a, &stale), (false, false, false));
    assert_eq!(held(&a, &main_id), (true, true, true));
}

/// Audit L1: a database of the same genesis but other consensus parameters is refused with
/// its own error instead of being read with the wrong meaning; another genesis too.
#[test]
fn a_database_of_other_parameters_or_genesis_is_refused() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("node.db");
    {
        let mut n = node_with(Store::open(&path).expect("store"));
        mine(&mut n, 1);
    }
    let other = kd_consensus::params::Params {
        prune_depth: params().prune_depth + 20,
        ..params()
    };
    let open = |p, btc| {
        kd_node::node::NodeCore::open(
            p,
            Mock,
            MockVerifier,
            MockPow,
            Store::open(&path).expect("store"),
            btc,
        )
    };
    assert!(matches!(
        open(other, [9; 32]),
        Err(NodeError::Incompatible(_))
    ));
    assert!(matches!(
        open(params(), [8; 32]),
        Err(NodeError::Incompatible(_))
    ));
    let n = open(params(), [9; 32]).expect("same parameters");
    assert_eq!(n.state().tip().height, 1);
}

/// Audit Q4: a main-chain index entry that names another block than the stored header is
/// found at startup.
#[test]
fn a_wrong_main_chain_index_is_found_at_startup() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("node.db");
    {
        let mut n = node_with(Store::open(&path).expect("store"));
        for _ in 0..3 {
            mine(&mut n, 1);
        }
        let id3 = n.main_id_at(3).expect("read").expect("main");
        let b = n.store().batch().expect("batch");
        b.set_main(2, &id3).expect("set");
        b.commit().expect("commit");
    }
    let r = kd_node::node::NodeCore::open(
        params(),
        Mock,
        MockVerifier,
        MockPow,
        Store::open(&path).expect("store"),
        [9; 32],
    );
    assert!(matches!(r, Err(NodeError::Corrupt)));
}

/// Audit L9: own transactions are kept up to a cap, and one whose nullifier the chain spent in
/// another transaction is forgotten (it can never be mined).
#[test]
fn own_transactions_are_bounded_and_dropped_when_their_spend_is_taken() {
    let mut n = node_with(Store::in_memory().expect("store"));
    mine(&mut n, 1);
    let (x, wx) = tx(&n, [80, 81]);
    let x_id = ids::txid(&x);
    n.remember_own_tx(&x_id, &x.encode(), &wx.encode())
        .expect("keep");
    // Another transaction spends nullifier 80 and is mined; x never entered the pools.
    let (y, wy) = tx(&n, [80, 82]);
    n.submit_tx(y, wy, 0).expect("admit y");
    let own = |n: &Node| n.store().read().expect("read").own_txids().expect("ids");
    assert_eq!(own(&n), vec![x_id]);
    mine(&mut n, 1);
    assert!(own(&n).is_empty(), "spent by another transaction");
    // The cap.
    for i in 0..kd_node::node::MAX_OWN_TXS {
        let mut id = [0u8; 48];
        id[..8].copy_from_slice(&(i as u64).to_le_bytes());
        n.remember_own_tx(&id, &x.encode(), &wx.encode())
            .expect("keep");
    }
    assert!(matches!(
        n.remember_own_tx(&[0xff; 48], &x.encode(), &wx.encode()),
        Err(NodeError::TxRejected(_))
    ));
}

/// Audit L5: what was pruned is recorded, so that a restart does not rewrite every pruned
/// epoch and claim again; the record is checked against the main chain before it is used.
#[test]
fn pruning_progress_is_recorded() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("node.db");
    let mark = |n: &Node, k: &str| n.store().read().expect("read").meta_value(k).expect("read");
    {
        let mut n = node_with(Store::open(&path).expect("store"));
        n.set_pruning(true);
        let p = n.state().params().clone();
        while n.state().tip().height < p.epoch_len - 1 + p.epoch_min_depth {
            mine(&mut n, 1);
        }
        let ep = mock_epoch_proof(&n, 0, 4);
        n.submit_epoch_proof(ep).expect("pending");
        mine(&mut n, 1);
        while n.state().tip().height < 2 * p.epoch_len - 1 + p.epoch_min_depth {
            mine(&mut n, 1);
        }
        let ep = mock_epoch_proof(&n, 1, 4);
        n.submit_epoch_proof(ep).expect("pending");
        mine(&mut n, 1);
        let claim1 = n.epoch_proof_height(1).expect("claimed");
        while n.state().tip().height < claim1 + p.prune_depth {
            mine(&mut n, 1);
        }
        assert!(n.is_epoch_pruned(1));
        assert!(mark(&n, "pruned_witnesses").is_some());
        // The claim of epoch 0 is pruned (epoch 1 is the highest claimed one).
        let w = mark(&n, "pruned_proofs").expect("proof mark");
        assert_eq!(
            u64::from_le_bytes(w[..8].try_into().expect("8")),
            n.epoch_proof_height(0).expect("claimed")
        );
    }
    let mut n = node_with(Store::open(&path).expect("reopen"));
    assert!(!n.is_epoch_pruned(1));
    n.set_pruning(true);
    assert!(n.is_epoch_pruned(0) && n.is_epoch_pruned(1));
    mine(&mut n, 1);
}

static L4_VERIFICATIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Counts transaction proof verifications (audit L4 test).
#[derive(Debug)]
struct CountingVerifier;
impl ProofVerifier for CountingVerifier {
    fn verify_tx(&self, s: &kd_core::statement::TxStatement, p: &Proof) -> bool {
        L4_VERIFICATIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        MockVerifier.verify_tx(s, p)
    }
    fn verify_epoch(&self, s: &kd_core::statement::ChainStatement, p: &Proof) -> bool {
        MockVerifier.verify_epoch(s, p)
    }
}

/// Audit L4: a proof the mempool verified is not verified again when its block connects, nor
/// when a reorganisation returns the transaction with the same statement.
#[test]
fn pool_verified_proofs_are_not_verified_again() {
    type Counted = kd_node::node::NodeCore<Mock, CountingVerifier, MockPow>;
    fn mine_c(n: &mut Counted) -> (Header, BlockBody, Vec<Witness>) {
        let t = n.state().tip().timestamp + 120;
        let (h, b, w) = n.block_template([1; 52], t, vec![1]).expect("template");
        let h = solve_with(n.next_seed_id(), n.next_target(), h);
        n.submit_block(h.clone(), b.clone(), w.clone())
            .expect("submit");
        (h, b, w)
    }
    let mut a: Counted = kd_node::node::NodeCore::open(
        params(),
        Mock,
        CountingVerifier,
        MockPow,
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("open");
    a.set_clock(|| 4_000_000_000);
    let mut b = node_with(Store::in_memory().expect("store"));
    let common = mine_c(&mut a);
    b.submit_block(common.0, common.1, common.2)
        .expect("common");
    let h = a.state().tip().height;
    let (x, wx) = make_tx(h + 1, u8::try_from(h % 256).expect("u8"), [40, 41], |t| {
        a.state().tx_statement(h + 1, t).expect("statement").0
    });
    let count = || L4_VERIFICATIONS.load(std::sync::atomic::Ordering::SeqCst);
    a.submit_tx(x.clone(), wx, 0).expect("admit");
    assert_eq!(count(), 1);
    let (_, body, _) = mine_c(&mut a);
    assert_eq!(body.txs, vec![x.clone()]);
    assert_eq!(count(), 1, "verified again when its block connected");
    // b's heavier branch without x: x returns to the mempool.
    for _ in 0..3 {
        let (hb, bb, wb) = mine(&mut b, 3);
        let _ = a.submit_block(hb, bb, wb);
    }
    assert_eq!(a.state().tip().id, b.state().tip().id);
    assert!(a.mempool().get(&ids::txid(&x)).is_some());
    assert_eq!(
        count(),
        1,
        "verified again when the reorganisation returned it"
    );
}
