//! D365: the unseen transaction proofs of a block are verified in parallel before the sequential
//! apply; the result of connecting is the same as before, an invalid proof is reported at its
//! index.

mod common;
use common::*;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use kd_consensus::state::{BlockError, ProofVerifier, TX_SYSTEM_ID};
use kd_core::ids;
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::{BlockBody, Header, Proof, Witness};
use kd_node::node::{NodeCore, NodeError};
use kd_storage::Store;

/// `MockVerifier` that counts transaction proof verifications.
#[derive(Debug, Default)]
struct Counting(Arc<AtomicUsize>);
impl ProofVerifier for Counting {
    fn verify_tx(&self, s: &TxStatement, p: &Proof) -> bool {
        self.0.fetch_add(1, Ordering::SeqCst);
        MockVerifier.verify_tx(s, p)
    }
    fn verify_epoch(&self, s: &ChainStatement, p: &Proof) -> bool {
        MockVerifier.verify_epoch(s, p)
    }
}

type Counted = NodeCore<Mock, Counting, MockPow>;

fn counted() -> (Counted, Arc<AtomicUsize>) {
    let c = Arc::new(AtomicUsize::new(0));
    let mut n = NodeCore::open(
        params(),
        Mock,
        Counting(Arc::clone(&c)),
        MockPow,
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("open");
    n.set_clock(|| 4_000_000_000);
    (n, c)
}

fn mine(n: &mut Node) -> (Header, BlockBody, Vec<Witness>) {
    let t = n.state().tip().timestamp + 120;
    let (h, b, w) = n.block_template([1; 52], t, vec![1]).expect("template");
    let h = solve_with(n.next_seed_id(), n.next_target(), h);
    n.submit_block(h.clone(), b.clone(), w.clone())
        .expect("submit");
    (h, b, w)
}

/// `a` holds `count` transactions in its mempool; returns the next block of `a` (not submitted
/// to `a`) and the receiving node `b`, which has `a`'s chain and an empty mempool.
fn setup(
    count: u8,
) -> (
    Node,
    Counted,
    Arc<AtomicUsize>,
    (Header, BlockBody, Vec<Witness>),
) {
    let mut a = node_with(Store::in_memory().expect("store"));
    let (mut b, calls) = counted();
    for _ in 0..2 {
        let (h, bb, w) = mine(&mut a);
        b.submit_block(h, bb, w).expect("b follows");
    }
    let h = a.state().tip().height;
    for i in 0..count {
        let (x, wx) = make_tx(
            h + 1,
            u8::try_from(h % 256).expect("u8"),
            [2 * i + 10, 2 * i + 11],
            |t| a.state().tx_statement(h + 1, t).expect("statement").0,
        );
        a.submit_tx(x, wx, 0).expect("admit");
    }
    let t = a.state().tip().timestamp + 120;
    let (hd, body, ws) = a.block_template([1; 52], t, vec![1]).expect("template");
    assert_eq!(
        body.txs.len(),
        usize::from(count),
        "all transactions in the block"
    );
    let hd = solve_with(a.next_seed_id(), a.next_target(), hd);
    calls.store(0, Ordering::SeqCst);
    (a, b, calls, (hd, body, ws))
}

/// Replaces the proofs at `bad` with garbage and re-commits the header (witness root, PoW).
fn tampered(
    a: &Node,
    blk: &(Header, BlockBody, Vec<Witness>),
    bad: &[usize],
) -> (Header, BlockBody, Vec<Witness>) {
    let (mut h, body, mut ws) = blk.clone();
    for &i in bad {
        ws[i].proofs[0] = Proof {
            system_id: TX_SYSTEM_ID,
            bytes: vec![0xee; 32],
        };
    }
    h.witness_root = ids::witness_root(&body, &ws);
    h.nonce = 0;
    (solve_with(a.next_seed_id(), a.next_target(), h), body, ws)
}

#[test]
fn unseen_block_proofs_connect_as_before() {
    let (a, mut b, calls, blk) = setup(12);
    let (h, body, ws) = blk;
    b.submit_block(h.clone(), body, ws).expect("connects");
    assert_eq!(b.state().tip().id, ids::block_id(&h));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        12,
        "every unseen proof verified exactly once"
    );
    drop(a);
}

#[test]
fn an_invalid_proof_is_reported_at_its_index() {
    for bad in [vec![0], vec![5], vec![11], vec![9, 3, 10]] {
        let (a, mut b, _, blk) = setup(12);
        let tip = b.state().tip().id;
        let (h, body, ws) = tampered(&a, &blk, &bad);
        let lowest = *bad.iter().min().expect("one");
        match b.submit_block(h, body, ws) {
            Err(NodeError::Invalid(BlockError::Tx { index, reason })) => {
                assert_eq!((index, reason), (lowest, "invalid proof"), "bad {bad:?}");
            }
            r => panic!("bad {bad:?}: {r:?}"),
        }
        assert_eq!(b.state().tip().id, tip);
        // The valid block still connects afterwards.
        let (h, body, ws) = blk;
        b.submit_block(h, body, ws).expect("valid block");
    }
}
