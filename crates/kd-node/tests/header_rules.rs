//! Regression tests of the D65 native review (node findings 4–6): economic header rules on
//! every header and branch, claiming blocks without their pruned epoch proofs, the startup
//! check of the stored state mirror.

mod common;
use common::*;

use kd_core::ids;
use kd_core::types::{BlockBody, Header, Witness};
use kd_node::node::NodeError;
use kd_storage::Store;

fn mine(node: &mut Node) -> (Header, BlockBody, Vec<Witness>) {
    let t = node.state().tip().timestamp + 120;
    let (h, b, w) = node.block_template([1; 32], t, vec![1]).expect("template");
    let h = solve_with(node.next_seed_id(), node.next_target(), h);
    node.submit_block(h.clone(), b.clone(), w.clone())
        .expect("submit");
    (h, b, w)
}

/// 05 §5.4 header rules 2–5 are checked on every header of a batch and on side branches
/// (06 §6.8), not only on a header that extends the main tip.
#[test]
fn economic_header_rules_apply_to_every_header_and_branch() {
    let mut a = node_with(Store::in_memory().expect("store"));
    let blocks: Vec<_> = (0..5).map(|_| mine(&mut a)).collect();
    let hs: Vec<Header> = blocks.iter().map(|b| b.0.clone()).collect();
    let mut n = node_with(Store::in_memory().expect("store"));
    // A batch whose third header pays more fees than exist (fees_h ≤ G(h), rule 4).
    let mut bad = hs[2].clone();
    bad.fees = u128::MAX >> 1;
    let batch = vec![hs[0].clone(), hs[1].clone(), bad.clone()];
    assert!(matches!(
        n.header_jobs(&[], &batch),
        Err((2, NodeError::BadHeader("economic header rule")))
    ));
    // The same header after already checked ones (the queued chain).
    assert!(matches!(
        n.header_jobs(&hs[..2], std::slice::from_ref(&bad)),
        Err((0, NodeError::BadHeader("economic header rule")))
    ));
    assert_eq!(n.header_jobs(&[], &hs).expect("valid chain").len(), 5);
    // A side branch forking below the tip.
    for (h, b, w) in &blocks {
        n.submit_block(h.clone(), b.clone(), w.clone())
            .expect("copy");
    }
    let mut side = hs[3].clone();
    side.fees = u128::MAX >> 1;
    assert!(matches!(
        n.header_jobs(&[], std::slice::from_ref(&side)),
        Err((0, NodeError::BadHeader("economic header rule")))
    ));
    let mut ok_side = hs[3].clone();
    ok_side.nonce ^= 1;
    assert!(n.header_jobs(&[], std::slice::from_ref(&ok_side)).is_ok());
}

/// A claiming block whose epoch proofs a peer pruned (`n_ep = 0`, 06 §6.7) is not wrong data:
/// a node without a covering chain proof fetches it elsewhere, with its proofs.
#[test]
fn claiming_block_without_epoch_proofs_is_not_bad_data() {
    let mut a = node_with(Store::in_memory().expect("store"));
    let mut n = node_with(Store::in_memory().expect("store"));
    let p = a.state().params().clone();
    while a.state().tip().height < p.epoch_len - 1 + p.epoch_min_depth {
        let (h, b, w) = mine(&mut a);
        n.submit_block(h, b, w).expect("copy");
    }
    let ep = mock_epoch_proof(&a, 0, 4);
    a.submit_epoch_proof(ep).expect("pending");
    let (h, mut b, w) = mine(&mut a);
    assert_eq!(b.epoch_proofs.len(), 1);
    let full = b.clone();
    b.epoch_proofs.clear();
    assert!(matches!(
        n.submit_block(h.clone(), b, w.clone()),
        Err(NodeError::EpochProofsRequired)
    ));
    assert!(!n.has_block(&ids::block_id(&h)));
    n.submit_block(h, full, w).expect("with its proofs");
    assert!(n.state().is_proven(0));
}

/// The stored queue slots are checked at startup too: a corrupted mirror is rewritten from the
/// rebuilt state (06 §6.9 serves it).
#[test]
fn startup_checks_the_stored_queue_slots() {
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("node.db");
    {
        let mut n = node_with(Store::open(&path).expect("store"));
        for _ in 0..30 {
            mine(&mut n);
        }
        let b = n.store().batch().expect("batch");
        b.put_cbq_slot(5, &[9; 48]).expect("write");
        b.commit().expect("commit");
    }
    let n = node_with(Store::open(&path).expect("reopen"));
    let stored = n.store().read().expect("read").cbq_slot(5).expect("read");
    assert_eq!(stored, n.state().coinbase_queue().slot(5));
}
