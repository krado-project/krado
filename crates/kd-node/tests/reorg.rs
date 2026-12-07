//! Reorganisation paths a peer can drive (dynamic audit F2, node audit H-3, consensus audit
//! M1/T2, D179), with mock hashing, proofs and PoW: a heavier branch whose third block is
//! invalid after two valid ones (the node returns to its tip with its state and pools, then
//! takes the next best branch in the same step), a hasher that cannot run (a local failure,
//! never invalidity), a reorganisation deeper than the undo horizon (refused, not invalid), the
//! rebuild of the state when undo records are missing, and checkpoints.

mod common;
use common::*;

use std::collections::HashMap;
use std::sync::Mutex;

use kd_consensus::state::{ConsensusCrypto, TX_SYSTEM_ID};
use kd_core::ids;
use kd_core::types::{BlockBody, Header, Output, Proof, Shape, Tx, Witness};
use kd_node::checkpoints::Checkpoints;
use kd_node::node::{NodeCore, NodeError, PowHasher, PowUnavailable, SubmitOutcome};
use kd_storage::Store;
use ruint::aliases::U256;

type Block = (Header, BlockBody, Vec<Witness>);

/// Encoded header → (hash calls so far, the numbers of the calls (1-based) that fail).
type Failing = HashMap<Vec<u8>, (u32, Vec<u32>)>;

/// The mock PoW, failing (as an allocation failure would) on chosen calls for chosen headers.
#[derive(Debug, Default)]
struct FlakyPow {
    fail: Mutex<Failing>,
}

impl FlakyPow {
    fn fail_call(&self, header: &Header, call: u32) {
        let mut g = self.fail.lock().expect("lock");
        g.entry(header.encode()).or_default().1.push(call);
    }
}

impl PowHasher for FlakyPow {
    fn pow_hash(&self, seed: &[u8; 32], blob: &[u8]) -> Result<[u8; 32], PowUnavailable> {
        if let Some((n, fails)) = self.fail.lock().expect("lock").get_mut(blob) {
            *n += 1;
            if fails.contains(n) {
                return Err(PowUnavailable);
            }
        }
        MockPow.pow_hash(seed, blob)
    }
}

type Flaky = NodeCore<Mock, MockVerifier, FlakyPow>;

fn flaky_node() -> Flaky {
    let mut n = NodeCore::open(
        params(),
        Mock,
        MockVerifier,
        FlakyPow::default(),
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("open");
    n.set_clock(|| 4_000_000_000);
    n
}

/// Mine a block on `n` (miner tag `tag`) without submitting it.
fn make<P: PowHasher>(n: &NodeCore<Mock, MockVerifier, P>, tag: u8) -> Block {
    let t = n.state().tip().timestamp + 120;
    let (h, b, w) = n.block_template([1; 52], t, vec![tag]).expect("template");
    (solve_with(n.next_seed_id(), n.next_target(), h), b, w)
}

/// Mine a block on `n` and submit it there.
fn mine<P: PowHasher>(n: &mut NodeCore<Mock, MockVerifier, P>, tag: u8) -> Block {
    let blk = make(n, tag);
    n.submit_block(blk.0.clone(), blk.1.clone(), blk.2.clone())
        .expect("own block");
    blk
}

fn give<P: PowHasher>(
    n: &mut NodeCore<Mock, MockVerifier, P>,
    (h, b, w): &Block,
) -> Result<SubmitOutcome, NodeError> {
    let outcome = n.submit_block(h.clone(), b.clone(), w.clone());
    let index = n
        .store()
        .read()
        .expect("read")
        .work_index()
        .expect("index")
        .expect("ready");
    assert!(index.ready);
    assert_eq!(index.tip.height, n.state().tip().height);
    assert_eq!(index.tip.id, n.state().tip().id);
    for height in 0..=n.state().tip().height {
        let id = n.main_id_at(height).expect("index").expect("main");
        assert_eq!(
            n.stored_cumulative_work(&id).expect("local work read"),
            n.cumulative_work(&id)
        );
    }
    outcome
}

/// A copy of `blk` that is invalid only through its state root (header rules, roots and proof
/// of work hold: it is stored, and fails when connected), re-solved on `parent_seed` at
/// `target`.
fn bad_state_root(blk: &Block, seed: [u8; 48], target: U256) -> Block {
    let mut h = blk.0.clone();
    h.state_root = [1; 52];
    (solve_with(seed, target, h), blk.1.clone(), blk.2.clone())
}

/// A transaction on top of the tip of `n`.
fn tx_on<P: PowHasher>(n: &NodeCore<Mock, MockVerifier, P>, nfs: [u8; 2]) -> (Tx, Witness) {
    let h = n.state().tip().height;
    let tx = Tx {
        shape: Shape::TwoToTwo,
        fee_tier: 0,
        anchor: u8::try_from(h % 256).expect("u8"),
        nullifiers: vec![[nfs[0]; 36], [nfs[1]; 36]],
        outputs: [
            Output {
                cm: wide(&[&nfs]),
                tag: [1; 8],
                enc_v: [2; 8],
                kem_ct: None,
            },
            Output {
                cm: wide(&[&nfs, b"2"]),
                tag: [1; 8],
                enc_v: [2; 8],
                kem_ct: None,
            },
        ],
    };
    let s = n.state().tx_statement(h + 1, &tx).expect("statement").0;
    let w = Witness {
        proofs: vec![Proof {
            system_id: TX_SYSTEM_ID,
            bytes: Mock.statement_hash(&s).to_vec(),
        }],
    };
    (tx, w)
}

/// Dynamic audit F2 (a), consensus audit M1/T2: a heavier branch whose third block is invalid
/// after two valid ones. The node connects the two, fails on the third, marks it invalid and
/// returns to its old tip with the same state and pools; in the same step it takes the next
/// best branch, a block whose connection had failed earlier only because the PoW hasher could
/// not run (that block was never marked invalid).
#[test]
fn failed_multi_block_reorg_rolls_back_and_takes_the_next_best_branch() {
    let mut a = flaky_node();
    let mut b = node_with(Store::in_memory().expect("store"));
    for _ in 0..5 {
        let blk = mine(&mut a, 1);
        give(&mut b, &blk).expect("common");
    }
    // A: blocks 6 (with a transaction) and 7; D: block 8 on A's tip.
    let (t6, w6) = tx_on(&a, [1, 2]);
    a.submit_tx(t6, w6, 0).expect("tx");
    let a6 = mine(&mut a, 1);
    assert_eq!(a6.1.txs.len(), 1);
    mine(&mut a, 1);
    let d8 = make(&a, 3);
    // A second transaction waits in A's mempool.
    let (t, w) = tx_on(&a, [3, 4]);
    a.submit_tx(t, w, 0).expect("tx");
    let tip7 = a.state().tip().clone();
    let sigma7 = a.state().sigma();
    let pool7: Vec<_> = a.mempool().iter().map(|e| e.txid).collect();
    assert_eq!(pool7.len(), 1);
    // B: blocks 6, 7, 8 on block 5; the copy of block 8 has a wrong state root.
    let b6 = mine(&mut b, 2);
    let b7 = mine(&mut b, 2);
    let (seed8, target8) = (b.next_seed_id(), b.next_target());
    let b8 = mine(&mut b, 2);
    let b8_bad = bad_state_root(&b8, seed8, target8);
    // Connecting D's block fails once because the hasher cannot run.
    a.pow_handle().fail_call(&d8.0, 2);
    assert!(matches!(
        give(&mut a, &d8),
        Err(NodeError::PowUnavailable(_))
    ));
    assert_eq!(a.state().tip().id, tip7.id, "not connected");
    assert_eq!(a.state().sigma(), sigma7);
    // B's 6 and 7 are side blocks (equal work); its bad 8 ties with D's 8 (seen later); B's
    // 9 on the bad 8 makes B's branch the best: the reorg connects 6 and 7, fails on 8.
    assert_eq!(give(&mut a, &b6).expect("b6"), SubmitOutcome::SideBranch);
    assert_eq!(give(&mut a, &b7).expect("b7"), SubmitOutcome::SideBranch);
    assert_eq!(
        give(&mut a, &b8_bad).expect("b8"),
        SubmitOutcome::SideBranch
    );
    let t9 = make(&b, 2);
    let mut h9 = t9.0.clone();
    h9.prev_id = ids::block_id(&b8_bad.0);
    let b9 = (
        solve_with(b.next_seed_id(), b.next_target(), h9),
        t9.1,
        t9.2,
    );
    let r = give(&mut a, &b9);
    // The failed reorg is rolled back, then D's 8 (now the best) is connected.
    assert_eq!(
        r.expect("next best branch"),
        SubmitOutcome::NewTip { disconnected: 0 }
    );
    assert_eq!(a.state().tip().id, ids::block_id(&d8.0));
    assert_eq!(a.state().tip().height, 8);
    // The invalid block's descendants are refused (D's block was never marked invalid).
    let mut on_bad = t9.0.clone();
    on_bad.prev_id = ids::block_id(&b9.0);
    on_bad.height = 10;
    assert!(matches!(
        a.check_header(&on_bad),
        Err(NodeError::Chain(kd_node::chain::ChainError::InvalidParent))
    ));
    // The pools are as before: block 6's transaction was mined again, the waiting one stays.
    let pool: Vec<_> = a.mempool().iter().map(|e| e.txid).collect();
    assert!(pool7.iter().all(|t| pool.contains(t)), "{pool:?}");
    // A node that saw only A's chain and D's block has the same state.
    let mut c = node_with(Store::in_memory().expect("store"));
    for h in 1..=8 {
        let id = a.main_id_at(h).expect("read").expect("main");
        let (hd, body) = a.block_data(&id).expect("read").expect("block");
        let w = a.block_witnesses(&id).expect("read").expect("witnesses");
        c.submit_block(hd, body, w).expect("copy");
    }
    assert_eq!(c.state().sigma(), a.state().sigma());
    assert_eq!(c.state().generated(), a.state().generated());
}

/// Consensus audit M1/T2: a block whose PoW cannot be computed now is neither connected nor
/// marked invalid; once the hasher works, the next block brings the node onto it.
#[test]
fn an_unavailable_hasher_is_not_invalidity() {
    let mut a = flaky_node();
    for _ in 0..3 {
        mine(&mut a, 1);
    }
    let blk = make(&a, 1);
    // The header check of the submission (call 1) passes, the connection (call 2) fails.
    a.pow_handle().fail_call(&blk.0, 2);
    assert!(matches!(
        give(&mut a, &blk),
        Err(NodeError::PowUnavailable(_))
    ));
    assert_eq!(a.state().tip().height, 3);
    // A failing header check is not "insufficient proof of work" either.
    let other = make(&a, 2);
    a.pow_handle().fail_call(&other.0, 1);
    assert!(matches!(
        a.check_header(&other.0),
        Err(NodeError::PowUnavailable(_))
    ));
    // The next block on top: the node connects both.
    let mut b = node_with(Store::in_memory().expect("store"));
    for h in 1..=3 {
        let id = a.main_id_at(h).expect("read").expect("main");
        let (hd, body) = a.block_data(&id).expect("read").expect("block");
        b.submit_block(hd, body, Vec::new()).expect("copy");
    }
    give(&mut b, &blk).expect("valid block");
    let next = make(&b, 1);
    assert_eq!(
        give(&mut a, &next).expect("connects"),
        SubmitOutcome::NewTip { disconnected: 0 }
    );
    assert_eq!(a.state().tip().height, 5);
    assert_eq!(a.state().sigma(), {
        give(&mut b, &next).expect("b");
        b.state().sigma()
    });
}

/// Dynamic audit F2 (b), node audit H-3: a reorganisation deeper than the undo horizon is
/// refused, but the branch is not invalid: blocks on top of it are stored as side blocks
/// without an error (peers that build on it are not penalised), and nothing is recorded as
/// invalid.
#[test]
fn a_reorg_deeper_than_the_undo_horizon_is_refused_not_invalid() {
    let mut a = node_with(Store::in_memory().expect("store"));
    let horizon = a.state().params().reorg_horizon();
    let mut b = node_with(Store::in_memory().expect("store"));
    for _ in 0..2 {
        let blk = mine(&mut a, 1);
        give(&mut b, &blk).expect("common");
    }
    let n = horizon + 5;
    for _ in 0..n {
        mine(&mut a, 1);
    }
    let branch: Vec<Block> = (0..n + 2).map(|_| mine(&mut b, 2)).collect();
    let total = b.best_work();
    let mut deep = None;
    for blk in &branch[..branch.len() - 1] {
        match a.submit_block_on_branch(blk.0.clone(), blk.1.clone(), blk.2.clone(), total) {
            Ok(SubmitOutcome::SideBranch) => {}
            Err(NodeError::DeepReorg(d)) => deep = Some(d),
            r => panic!("{r:?}"),
        }
    }
    assert!(deep.is_some_and(|d| d as u64 > horizon), "{deep:?}");
    assert_eq!(a.state().tip().height, 2 + n, "stays on its chain");
    // The next block of the refused branch: a side block, not an invalid parent.
    let last = branch.last().expect("block");
    assert_eq!(
        a.submit_block_on_branch(last.0.clone(), last.1.clone(), last.2.clone(), total)
            .expect("not invalid"),
        SubmitOutcome::SideBranch
    );
    // Its own chain grows on.
    let next = make(&a, 1);
    assert_eq!(
        give(&mut a, &next).expect("own chain"),
        SubmitOutcome::NewTip { disconnected: 0 }
    );
}

/// D179 and dynamic audit F2 (c): a stored chain that contradicts a checkpoint of a new
/// release leaves the main chain from that height (rebuilt from the boundary below it); the
/// chain through the checkpoint is then taken, which needs a state rebuilt from an older
/// boundary (undo records are missing below the first rebuild). Afterwards a header at the
/// checkpoint height with another id is invalid, and a fork below the checkpoint is refused
/// (not stored).
#[test]
fn checkpoints_roll_a_contradicting_chain_back_and_the_state_is_rebuilt() {
    let mut a = node_with(Store::in_memory().expect("store"));
    let mut c = node_with(Store::in_memory().expect("store"));
    let mut d = node_with(Store::in_memory().expect("store"));
    for _ in 0..30 {
        let blk = mine(&mut a, 1);
        give(&mut c, &blk).expect("common");
        give(&mut d, &blk).expect("common");
    }
    for _ in 30..60 {
        mine(&mut a, 1);
    }
    let mut on_c = Vec::new();
    for h in 31..=56 {
        let blk = mine(&mut c, 3);
        if h <= 50 {
            give(&mut d, &blk).expect("d follows c");
        }
        on_c.push(blk);
    }
    let cp55 = c.main_id_at(55).expect("read").expect("main");
    assert_ne!(a.main_id_at(55).expect("read"), Some(cp55));
    a.set_checkpoints(Checkpoints::new([(55, cp55)], U256::ZERO))
        .expect("checkpoints");
    assert_eq!(
        a.state().tip().height,
        54,
        "rolled back below the checkpoint"
    );
    // C's chain (fork at 30, 26 blocks, more work than A's 54): undo records of blocks 31 …
    // 39 are gone after the rebuild from the boundary 39, so the reorg rebuilds from 19.
    for blk in &on_c {
        match give(&mut a, blk) {
            Ok(_) => {}
            Err(e) => panic!("block {} of C: {e}", blk.0.height),
        }
    }
    assert_eq!(a.state().tip().id, c.state().tip().id);
    assert_eq!(a.state().sigma(), c.state().sigma());
    assert_eq!(a.state().generated(), c.state().generated());
    // Another block at the checkpoint height is invalid for this node.
    let mut x = node_with(Store::in_memory().expect("store"));
    for h in 1..=54 {
        let id = c.main_id_at(h).expect("read").expect("main");
        let (hd, body) = c.block_data(&id).expect("read").expect("block");
        x.submit_block(hd, body, Vec::new()).expect("copy");
    }
    let other55 = make(&x, 9);
    assert!(matches!(
        a.check_header(&other55.0),
        Err(NodeError::BadHeader("contradicts a checkpoint"))
    ));
    // A fork below the checkpoint is refused (not stored).
    let fork = make(&d, 8);
    assert_eq!(fork.0.height, 51);
    assert!(matches!(
        give(&mut a, &fork),
        Err(NodeError::BelowCheckpoint)
    ));
}

/// D179: below the minimum chain work, a block is stored only if its branch is known to lead
/// to it (a compact block or a miner's block on a cheap chain is not; the download passes the
/// branch's work, raised by a checkpoint on it).
#[test]
fn blocks_below_the_minimum_chain_work_need_a_branch_that_leads_to_it() {
    let mut src = node_with(Store::in_memory().expect("store"));
    let blocks: Vec<Block> = (0..5).map(|_| mine(&mut src, 1)).collect();
    let mut f = node_with(Store::in_memory().expect("store"));
    let min = src.best_work();
    f.set_checkpoints(Checkpoints::new([], min))
        .expect("checkpoints");
    let (h, b, w) = blocks[0].clone();
    assert!(matches!(
        f.submit_block(h.clone(), b.clone(), w.clone()),
        Err(NodeError::LowWork)
    ));
    assert_eq!(f.state().tip().height, 0);
    for (h, b, w) in blocks {
        f.submit_block_on_branch(h, b, w, min)
            .expect("leads to the minimum");
    }
    assert_eq!(f.state().tip().id, src.state().tip().id);
    // Past the minimum, blocks need nothing else.
    let next = mine(&mut src, 1);
    assert_eq!(
        give(&mut f, &next).expect("above the minimum"),
        SubmitOutcome::NewTip { disconnected: 0 }
    );
}
