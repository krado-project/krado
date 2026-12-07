//! Sync from a chain proof and a state snapshot (05 §5.10, 06 §6.9) with mock hashing, mock
//! proofs and mock PoW: a fresh node syncs the header chain, verifies the latest chain proof,
//! installs a verified snapshot as its base, validates the tail with witnesses and reaches the
//! same state; restarts; HISTORY replay of the bodies below the base (and an invalid old body
//! it detects); malicious snapshot parts; reorganisations across an epoch boundary and below
//! the base. The network tests are in `snapshot_net.rs`.

mod common;
use common::*;

use std::collections::BTreeSet;

use kd_consensus::econ::last_of;
use kd_consensus::imt::NfLeaf;
use kd_consensus::state::{ConsensusCrypto, ProofVerifier, TX_SYSTEM_ID};
use kd_core::ids;
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::{EpochProof, Output, Proof, Shape, Tx, Witness};
use kd_node::node::{HistoryStatus, NodeCore, NodeError, SnapshotData};
use kd_storage::Store;

type Core<V> = NodeCore<Mock, V, MockPow>;

fn core<V: ProofVerifier + Send + Sync + 'static>(
    p: kd_consensus::params::Params,
    v: V,
    store: Store,
) -> Core<V> {
    let mut n = NodeCore::open(p, Mock, v, MockPow, store, [9; 32]).expect("open");
    n.set_clock(|| 4_000_000_000);
    n
}

/// Mine one block on `n` (its pending epoch proofs and mempool) and give it to `also`.
fn mine<V: ProofVerifier>(n: &mut Core<V>, tag: u8, also: &mut [&mut Node]) -> [u8; 48] {
    let t = n.state().tip().timestamp + 120;
    let (h, b, w) = n.block_template([1; 52], t, vec![tag]).expect("template");
    let h = solve_with(n.next_seed_id(), n.next_target(), h);
    let id = ids::block_id(&h);
    for o in also.iter_mut() {
        o.submit_block(h.clone(), b.clone(), w.clone())
            .expect("copy");
    }
    n.submit_block(h, b, w).expect("submit");
    id
}

/// A transaction on top of the tip of `n` spending nullifiers `nfs` at fee tier `tier`.
fn tx_on<V: ProofVerifier>(n: &Core<V>, nfs: [u8; 2], tier: u8) -> (Tx, Witness) {
    let h = n.state().tip().height;
    let tx = Tx {
        shape: Shape::TwoToTwo,
        fee_tier: tier,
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

/// Grow `n` to height `upto`: transactions at `txs` (`(height, tier)`), a proof of every
/// epoch in `prove` as soon as it can be claimed; every block is also given to `also`.
fn grow<V: ProofVerifier>(
    n: &mut Core<V>,
    upto: u64,
    txs: &[(u64, u8)],
    prove: &BTreeSet<u64>,
    also: &mut [&mut Node],
) {
    grow_tagged(n, 1, upto, txs, prove, also);
}

/// [`grow`] with blocks marked by `tag` in their extra nonce (distinct branches).
fn grow_tagged<V: ProofVerifier>(
    n: &mut Core<V>,
    tag: u8,
    upto: u64,
    txs: &[(u64, u8)],
    prove: &BTreeSet<u64>,
    also: &mut [&mut Node],
) {
    let p = n.state().params().clone();
    while n.state().tip().height < upto {
        let h = n.state().tip().height + 1;
        for (th, tier) in txs {
            if *th == h {
                let k = u8::try_from(h % 60).expect("u8") + 1;
                let (t, w) = tx_on(n, [k, k + 60], *tier);
                n.submit_tx(t, w, 0).expect("admit");
            }
        }
        let e = n.state().epochs_proven();
        if prove.contains(&e)
            && n.pending_epoch_proof(e).is_none()
            && last_of(&p, e).is_some_and(|l| l + p.epoch_min_depth <= h)
        {
            let ep = mock_epoch_proof(n, e, 4);
            n.submit_epoch_proof(ep).expect("epoch proof");
        }
        mine(n, tag, also);
    }
}

/// The header sync of `dst` from `src`'s main chain (05 §5.10 step 1).
fn sync_headers<A: ProofVerifier, B: ProofVerifier>(
    src: &Core<A>,
    dst: &mut Core<B>,
    from_genesis: bool,
) {
    dst.begin_header_sync(from_genesis)
        .expect("local header read");
    loop {
        let loc = dst.sync_locator(64);
        let hs = src
            .headers_after(&loc, &[0; 48], 2000)
            .expect("local header read");
        if hs.is_empty() {
            break;
        }
        let (skip, jobs) = dst.sync_header_jobs(&hs).expect("header checks");
        let works: Vec<_> = jobs
            .iter()
            .map(|j| {
                assert!(j.check(&MockPow).expect("mock"));
                j.work()
            })
            .collect();
        let added = dst.sync_add_headers(&hs[skip..], &works);
        assert_eq!(added.invalid_at, None);
        if hs.len() < 2000 {
            break;
        }
    }
}

/// Everything `dst` needs to install `src`'s snapshot of `epoch` (06 §6.7 messages).
fn fetch<A: ProofVerifier>(src: &Core<A>, epoch: u64) -> SnapshotData {
    let proof = src.chain_proof(epoch).expect("chain proof");
    fetch_with_proof(src, epoch, proof)
}

/// Snapshot data and chain proof can come from different peers (06 §6.9).
fn fetch_with_proof<A: ProofVerifier>(
    src: &Core<A>,
    epoch: u64,
    proof: EpochProof,
) -> SnapshotData {
    let m = src.snapshot_manifest(epoch, 0);
    assert!(!m.is_unavailable(), "snapshot of {epoch} kept");
    let parts =
        kd_node::node::boundary::parts_of(m.state.as_ref().expect("state"), m.chunk_roots.clone())
            .expect("parts");
    let mut leaves = Vec::new();
    for i in 0..m.n_chunks {
        let c = src.snapshot_chunk(epoch, i);
        assert!(!c.leaves.is_empty());
        leaves.extend(c.leaves.iter().map(|l| NfLeaf {
            value: l.value,
            next: l.next,
        }));
    }
    let p = src.state().params();
    let b = last_of(p, epoch).expect("boundary");
    let k = p.anchor_window.min(b);
    let first = src.main_id_at(b - k).expect("read").expect("main");
    let sigmas = src
        .state_fields(&first, usize::try_from(k).expect("small"))
        .expect("local header read");
    SnapshotData {
        epoch,
        proof,
        parts,
        leaves,
        sigmas,
    }
}

/// Give `dst` the main-chain blocks `from ..= to` of `src` with their witnesses.
fn copy_tail<A: ProofVerifier, B: ProofVerifier>(
    src: &Core<A>,
    dst: &mut Core<B>,
    from: u64,
    to: u64,
) {
    for h in from..=to {
        let id = src.main_id_at(h).expect("read").expect("main");
        let (hd, b) = src.block_data(&id).expect("read").expect("block");
        let w = src.block_witnesses(&id).expect("read").expect("witnesses");
        dst.submit_block(hd, b, w).expect("tail block");
    }
}

/// What a node must agree on.
fn summary<V: ProofVerifier>(n: &Core<V>) -> (u64, [u8; 48], Vec<u8>, u128, u64, Vec<u8>) {
    assert_durable_work(n);
    let s = n.state();
    (
        s.tip().height,
        s.tip().id,
        s.sigma().encode().to_vec(),
        s.generated(),
        s.epochs_proven(),
        s.nullifier_tree()
            .leaves()
            .iter()
            .flat_map(|l| l.encode())
            .collect(),
    )
}

/// The unchanged live graph is the reference after snapshot/reorg/restart/base transitions.
fn assert_durable_work<V: ProofVerifier>(n: &Core<V>) {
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
}

fn all(range: std::ops::Range<u64>) -> BTreeSet<u64> {
    range.collect()
}

/// Transactions of the source chain (`(height, fee tier)`).
const TXS: [(u64, u8); 6] = [(3, 0), (23, 1), (46, 0), (65, 2), (130, 0), (160, 0)];

/// A pruning source chain of 175 blocks with epochs 0 … 5 claimed (epoch 5 ends at 119).
fn source() -> Node {
    let mut s = node_with(Store::in_memory().expect("store"));
    s.set_pruning(true);
    grow(&mut s, 175, &TXS, &all(0..6), &mut []);
    s
}

#[test]
fn snapshot_preflight_anchors_the_old_main_prefix_to_the_live_tip() {
    let src = source();
    let mut f = node_with(Store::in_memory().expect("store"));
    let mut fork = node_with(Store::in_memory().expect("store"));
    grow(&mut f, 118, &[], &BTreeSet::new(), &mut [&mut fork]);
    let old_end = mine(&mut f, 1, &mut []);
    let old_tip = mine(&mut f, 1, &mut []);
    let old_sigma = f.state().sigma();
    let side = mine(&mut fork, 7, &mut []);
    let (hd, body) = fork.block_data(&side).expect("read").expect("side block");
    let witnesses = fork
        .block_witnesses(&side)
        .expect("read")
        .expect("side witnesses");
    assert!(matches!(
        f.submit_block(hd, body, witnesses),
        Ok(kd_node::node::SubmitOutcome::SideBranch)
    ));
    assert_eq!(
        f.stored_cumulative_work(&side).expect("stored side work"),
        Some(f.cumulative_work(&side).expect("live side work")),
    );
    sync_headers(&src, &mut f, true);
    let data = fetch(&src, 5);

    // Substitute a real sibling at the old prefix endpoint (the new boundary).
    // Every row up to that height still has the right height, parent and work;
    // only binding the endpoint to the old live tip distinguishes the paths.
    let batch = f.store().batch().expect("batch");
    batch.set_main(119, &side).expect("change index");
    batch.commit().expect("commit fixture");
    assert!(matches!(
        f.install_snapshot(data.clone()),
        Err(NodeError::Corrupt)
    ));
    assert_eq!(f.state().tip().id, old_tip);
    assert_eq!(f.state().sigma(), old_sigma);
    assert!(f.base().is_none());
    assert!(f.header_sync().is_some());

    let batch = f.store().batch().expect("batch");
    batch.set_main(119, &old_end).expect("restore index");
    batch.commit().expect("restore fixture");
    f.install_snapshot(data)
        .expect("same snapshot with the right index");
    assert_eq!(f.state().tip().height, 119);
    assert_eq!(
        f.state().sigma(),
        src.state().sigma_at(119).expect("window")
    );
    assert_durable_work(&f);
}

#[test]
fn fresh_node_syncs_from_a_snapshot_restarts_and_replays_history() {
    let src = source();
    assert_eq!(src.state().epochs_proven(), 6);
    // Old witnesses are gone on the source (pruned): only a snapshot sync works.
    let old = src.main_id_at(3).expect("read").expect("main");
    assert!(src.block_witnesses(&old).expect("read").is_none());

    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("fresh.db");
    let mut f = node_with(Store::open(&path).expect("store"));
    f.set_pruning(true);
    sync_headers(&src, &mut f, false);
    // E* = 5 first, then lower claimed epochs (05 §5.10 step 2).
    assert_eq!(f.snapshot_candidates(), vec![5, 4, 3, 2]);
    f.install_snapshot(fetch(&src, 5)).expect("install");
    let base = f.base().expect("base");
    assert_eq!((base.height, base.epoch), (119, 5));
    assert_eq!(f.state().tip().height, 119);
    assert_eq!(
        f.state().sigma(),
        src.state().sigma_at(119).expect("window")
    );
    assert!(f.header_sync().is_none());
    // Epoch 5 is claimed only in the tail (block 122): not served yet.
    assert!(f.snapshot_manifest(5, 0).is_unavailable());
    // Restart before downloading any tail or HISTORY body: the newest locally claimed
    // block is below the base and its body is legitimately absent, not corrupt storage.
    let at_base = summary(&f);
    let latest = f.state().epochs_proven() - 1;
    let claim_height = f.epoch_proof_height(latest).expect("latest local claim");
    assert!(claim_height <= base.height);
    let claim_id = f.main_id_at(claim_height).expect("read").expect("claim");
    assert!(f.block_data(&claim_id).expect("read").is_none());
    drop(f);
    let mut f = node_with(Store::open(&path).expect("restart before tail/history"));
    f.set_pruning(true);
    assert_eq!(summary(&f), at_base);
    assert_eq!(f.base(), Some(base));
    assert_eq!(f.snapshot_rebuild_step(64).expect("incomplete HISTORY"), 0);
    // A legitimately pruned HISTORY body below the proven base must not enter D115's
    // tail-proof verifier: a bad old proof is not grounds to rebuild below that base.
    let (_, mut pruned_claim) = src
        .block_data(&claim_id)
        .expect("read")
        .expect("claim body");
    pruned_claim.epoch_proofs.clear();
    f.put_history_body(&claim_id, &pruned_claim)
        .expect("pruned HISTORY claim");
    drop(f);
    let mut f = node_with(Store::open(&path).expect("restart with pruned pre-base claim"));
    f.set_pruning(true);
    assert_eq!(summary(&f), at_base);
    assert!(
        f.tail_proofs_wanted(4)
            .expect("local header read")
            .is_empty()
    );
    // Tail with witnesses, a restart in the middle of it.
    copy_tail(&src, &mut f, 120, 150);
    let mid = summary(&f);
    drop(f);
    let mut f = node_with(Store::open(&path).expect("reopen"));
    f.set_pruning(true);
    assert_eq!(summary(&f), mid);
    assert_eq!(f.base(), Some(base));
    copy_tail(&src, &mut f, 151, 175);
    assert_eq!(summary(&f), summary(&src));
    assert!(f.block_template([1; 52], 0, vec![]).is_ok());
    // The node serves the same snapshot and chain proof as its source.
    assert_eq!(f.snapshot_manifest(5, 0), src.snapshot_manifest(5, 0));
    assert_eq!(f.chain_proof(5), src.chain_proof(5));
    assert_eq!(f.snapshot_chunk(5, 0), src.snapshot_chunk(5, 0));
    // The bodies below the base are not held; blocks there are covered by the chain proof but
    // not checked byte for byte until the HISTORY replay.
    assert!(f.block_data(&old).expect("read").is_none());
    assert!(!f.is_verified(&old));
    assert!(matches!(
        f.history_status(),
        HistoryStatus::Running {
            replayed: 0,
            base: 119
        }
    ));
    assert!(!f.serves_history());
    // HISTORY replay (05 §5.10): bodies from a HISTORY peer, checked against tx_root.
    let mut wanted = f.history_wanted(1000);
    assert_eq!(wanted.len(), 118, "one pre-base claim body is already held");
    let (_, mut bad) = src.block_data(&wanted[2]).expect("read").expect("body");
    bad.coinbase.extra_nonce.push(1);
    assert!(matches!(
        f.put_history_body(&wanted[2], &bad),
        Err(NodeError::BadBody)
    ));
    for id in wanted.drain(..) {
        let (_, b) = src.block_data(&id).expect("read").expect("body");
        f.put_history_body(&id, &b).expect("body");
    }
    while f.history_step(50).expect("replay") > 0 {}
    assert_eq!(f.history_status(), HistoryStatus::Complete);
    assert!(f.serves_history());
    assert!(f.is_verified(&old));
    // The replay restored the permanent indexes below the base.
    let tx3 = &f.block_data(&old).expect("read").expect("body").1.txs[0];
    assert!(
        f.store()
            .read()
            .expect("read")
            .tx_location(&ids::txid(tx3))
            .expect("read")
            .is_some()
    );
    // It keeps following.
    let mut src = src;
    grow(&mut src, 180, &[], &BTreeSet::new(), &mut [&mut f]);
    assert_eq!(summary(&f), summary(&src));
}

/// Audit L6/L7: the HISTORY replay continues after a restart from its last checkpoint (an
/// epoch boundary below the base) instead of from genesis, and the check of the claims above
/// the base that follows it is recorded once it passed.
#[test]
fn history_replay_resumes_after_a_restart() {
    let src = source();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("fresh.db");
    let mut f = node_with(Store::open(&path).expect("store"));
    f.set_pruning(true);
    sync_headers(&src, &mut f, false);
    f.install_snapshot(fetch(&src, 5)).expect("install");
    copy_tail(&src, &mut f, 120, 175);
    for id in f.history_wanted(1000) {
        let (_, b) = src.block_data(&id).expect("read").expect("body");
        f.put_history_body(&id, &b).expect("body");
    }
    // Blocks 1 … 50: checkpoints at the boundaries 19 and 39.
    assert_eq!(f.history_step(50).expect("replay"), 50);
    let tail_checked = |f: &Node| {
        f.store()
            .read()
            .expect("read")
            .meta_value("history_tail_checked")
            .expect("read")
    };
    assert_eq!(tail_checked(&f), None);
    drop(f);
    let mut f = node_with(Store::open(&path).expect("reopen"));
    f.set_pruning(true);
    assert_eq!(
        f.history_status(),
        HistoryStatus::Running {
            replayed: 39,
            base: 119
        }
    );
    let old = f.main_id_at(3).expect("read").expect("main");
    assert!(f.is_verified(&old), "checked before the restart");
    while f.history_step(50).expect("replay") > 0 {}
    assert_eq!(f.history_status(), HistoryStatus::Complete);
    assert_eq!(summary(&f), summary(&src));
    assert_eq!(tail_checked(&f), Some(vec![1]));
    // Nothing of the checkpoint is left.
    let r = f.store().read().expect("read");
    assert_eq!(r.meta_value("history_checkpoint").expect("read"), None);
    assert!(r.history_leaves(u64::MAX).expect("read").is_empty());
    drop(r);
    drop(f);
    let f = node_with(Store::open(&path).expect("reopen"));
    assert_eq!(f.history_status(), HistoryStatus::Complete);
}

#[test]
fn a_node_that_is_not_far_behind_does_not_need_a_snapshot() {
    let mut src = node_with(Store::in_memory().expect("store"));
    src.set_pruning(true);
    let mut f = node_with(Store::in_memory().expect("store"));
    grow(&mut src, 120, &TXS[..4], &all(0..3), &mut [&mut f]);
    grow(&mut src, 175, &[], &all(3..6), &mut []);
    // f is at 120: every block above it still has its witnesses on honest nodes.
    sync_headers(&src, &mut f, false);
    assert!(f.snapshot_candidates().is_empty());
    f.end_header_sync();
    copy_tail(&src, &mut f, 121, 175);
    assert_eq!(summary(&f), summary(&src));
    // A fresh node with a short chain (no claim PRUNE_DEPTH deep) syncs from genesis.
    let mut short = node_with(Store::in_memory().expect("store"));
    let mut g = node_with(Store::in_memory().expect("store"));
    grow(&mut short, 90, &TXS[..3], &all(0..3), &mut []);
    sync_headers(&short, &mut g, false);
    assert!(g.snapshot_candidates().is_empty());
}

/// A node whose tip is past `last(E)` but before the claim of `E` cannot continue once honest
/// nodes pruned that claim's epoch proofs (D93): it syncs from a snapshot (review finding).
#[test]
fn a_node_behind_a_pruned_claim_syncs_from_a_snapshot() {
    let mut src = node_with(Store::in_memory().expect("store"));
    src.set_pruning(true);
    let mut f = node_with(Store::in_memory().expect("store"));
    grow(&mut src, 61, &TXS[..3], &all(0..6), &mut [&mut f]);
    grow(&mut src, 175, &TXS[3..], &all(0..6), &mut []);
    // The claim of epoch 2 (block 62) lost its proofs on the source.
    let claim = src.main_id_at(62).expect("read").expect("main");
    let (h, b) = src.block_data(&claim).expect("read").expect("block");
    assert!(b.epoch_proofs.is_empty() && h.epochs_proven == 3);
    let w = src
        .block_witnesses(&claim)
        .expect("read")
        .expect("witnesses");
    assert!(matches!(
        f.submit_block(h, b, w),
        Err(NodeError::EpochProofsRequired)
    ));
    sync_headers(&src, &mut f, false);
    // Ordinary snapshots stay first; the locally held boundary of epoch 2 can
    // only be a proof-only fallback, not a snapshot replacing the current tip.
    assert_eq!(f.snapshot_candidates(), vec![5, 4, 3, 2]);
    f.install_snapshot(fetch(&src, 5)).expect("install");
    copy_tail(&src, &mut f, 120, 175);
    assert_eq!(summary(&f), summary(&src));
}

/// A node keeps serving the snapshot that was the highest claimed one for `EPOCH_LEN` blocks
/// after a newer epoch is claimed, also when it is older than the boundaries it keeps for its
/// undo horizon (06 §6.9, audit L-8): a long download of that snapshot keeps its sources.
#[test]
fn the_previous_claimed_snapshot_is_served_for_one_more_epoch() {
    let mut src = node_with(Store::in_memory().expect("store"));
    src.set_pruning(true);
    let p = src.state().params().clone();
    let b2 = last_of(&p, 2).expect("boundary");
    let served = |n: &Node, e: u64| {
        !n.snapshot_manifest(e, 0).is_unavailable() && !n.snapshot_chunk(e, 0).leaves.is_empty()
    };
    // The proofs stall after epoch 2: its boundary stays the highest claimed one, far below
    // the boundaries kept for the undo horizon.
    grow(&mut src, 230, &TXS[..3], &all(0..3), &mut []);
    assert_eq!(src.state().epochs_proven(), 3);
    assert!(b2 + p.reorg_horizon() + p.epoch_len < 230);
    assert!(served(&src, 2));
    // Epoch 3 is claimed: the snapshot of epoch 2 is still served for one epoch.
    grow(&mut src, 231, &[], &all(0..4), &mut []);
    assert_eq!(src.state().epochs_proven(), 4);
    let claim = src.epoch_proof_height(3).expect("claimed");
    assert!(served(&src, 2), "kept when the newer claim appears");
    assert!(served(&src, 3));
    grow(&mut src, claim + p.epoch_len - 1, &[], &all(0..4), &mut []);
    assert!(served(&src, 2), "kept for one epoch");
    grow(&mut src, claim + p.epoch_len, &[], &all(0..4), &mut []);
    assert!(!served(&src, 2), "dropped after the grace");
    assert!(!src.boundary_heights().contains(&b2));
    assert!(served(&src, 3));
}

#[test]
fn every_part_of_a_snapshot_is_checked_on_install() {
    let src = source();
    let fresh = || {
        let mut f = node_with(Store::in_memory().expect("store"));
        sync_headers(&src, &mut f, false);
        f
    };
    let good = fetch(&src, 5);
    let refused = |d: SnapshotData, what: &str| {
        let mut f = fresh();
        let before = summary(&f);
        assert!(
            matches!(f.install_snapshot(d), Err(NodeError::Snapshot(_))),
            "{what} accepted"
        );
        assert_eq!(summary(&f), before, "{what}: state changed");
        assert!(f.base().is_none());
    };
    let mut d = good.clone();
    d.proof.proof.bytes[0] ^= 1;
    refused(d, "forged chain proof");
    let mut d = good.clone();
    d.proof = src.chain_proof(4).expect("proof of 4");
    refused(d, "chain proof of another epoch");
    let mut d = good.clone();
    d.parts.sigma.note_count += 1;
    refused(d, "σ not hashing to state_root");
    let mut d = good.clone();
    d.parts.frontier[0][0] ^= 1;
    refused(d, "note frontier");
    let mut d = good.clone();
    d.parts.lists[59].push([5; 52]);
    refused(d, "coinbase queue");
    let mut d = good.clone();
    d.parts.chunk_roots[0][0] ^= 1;
    refused(d, "chunk roots");
    let mut d = good.clone();
    let n = d.leaves.len();
    d.leaves.swap(1, n - 1);
    refused(d, "leaves in another order");
    let mut d = good.clone();
    d.leaves.pop();
    refused(d, "a missing leaf");
    let mut d = good.clone();
    d.sigmas[0].nf_count += 1;
    refused(d, "a state vector before the boundary");
    let mut d = good.clone();
    d.sigmas.pop();
    refused(d, "too few state vectors");
    // The genuine one installs.
    let mut f = fresh();
    f.install_snapshot(good).expect("install");
    assert!(f.base().is_some());
}

#[test]
fn history_replay_detects_an_invalid_old_body() {
    // A chain produced by nodes with another fee rule (the top tier is 1000 there, 999 here):
    // its block 46 pays a top-tier fee that this node's rule refuses (the sum of the implied
    // fees differs from the header's `fees`). The chain proofs are mocks, so only the HISTORY
    // replay of the bodies below the base notices.
    let mut src = node_with(Store::in_memory().expect("store"));
    src.set_pruning(true);
    let mut txs = TXS;
    txs[2] = (46, 3);
    grow(&mut src, 175, &txs, &all(0..6), &mut []);
    let bad = src.main_id_at(46).expect("read").expect("main");
    let mut other = params();
    assert_eq!(other.fee_tiers[3], 1000);
    other.fee_tiers[3] = 999;
    let mut f = core(other, MockVerifier, Store::in_memory().expect("store"));
    sync_headers(&src, &mut f, false);
    f.install_snapshot(fetch(&src, 5)).expect("install");
    copy_tail(&src, &mut f, 120, 175);
    assert_eq!(f.state().tip().height, 175);
    for id in f.history_wanted(1000) {
        let (_, b) = src.block_data(&id).expect("read").expect("body");
        f.put_history_body(&id, &b).expect("body");
    }
    while f.history_step(50).expect("replay") > 0 {}
    // Block 46 is invalid for this node: it falls back to the state before it.
    assert_eq!(f.history_status(), HistoryStatus::Failed { height: 46 });
    assert_eq!(f.state().tip().height, 45);
    assert!(!f.is_main(&bad).expect("local header read"));
    let verdict = f
        .store()
        .read()
        .expect("read")
        .meta_value(&format!("history_rejected:{}", hex::encode(bad)))
        .expect("replay verdict");
    assert_eq!(verdict, Some(vec![1]));
    assert_eq!(
        f.stored_cumulative_work(&bad)
            .expect("invalid mathematical fact"),
        f.cumulative_work(&bad)
    );
    assert!(f.base().is_none());
    let s45 = src
        .store()
        .read()
        .expect("read")
        .sigma(45)
        .expect("read")
        .expect("σ");
    assert_eq!(f.state().sigma().encode().to_vec(), s45);
    assert_durable_work(&f);
    // No template on the invalid chain: the next block builds on 45.
    let (h, _, _) = f.block_template([1; 52], 0, vec![]).expect("template");
    assert_eq!(h.height, 46);
}

#[test]
fn snapshot_does_not_publish_a_path_with_a_persisted_local_verdict() {
    let src = source();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("history-verdict.db");
    let mut f = node_with(Store::open(&path).expect("store"));
    sync_headers(&src, &mut f, true);
    let before = summary(&f);
    let height = 150;
    let rejected = src.main_id_at(height).expect("source index").expect("id");
    let key = format!("history_rejected:{}", hex::encode(rejected));
    // Model a definitive local verdict becoming available after header checks. Its original
    // block metadata need not still be present; the selected path includes it above the base.
    let b = f.store().batch().expect("batch");
    b.put_meta_value(&key, &[1]).expect("local verdict fixture");
    b.commit().expect("commit fixture");
    assert!(matches!(
        f.install_snapshot(fetch(&src, 5)),
        Err(NodeError::Snapshot(
            "snapshot chain contains a locally invalid block"
        ))
    ));
    assert_eq!(summary(&f), before);
    assert!(f.base().is_none());
    drop(f);

    let mut f = node_with(Store::open(&path).expect("reopen"));
    f.begin_header_sync(true).expect("begin again");
    let genesis = f.main_id_at(0).expect("read").expect("genesis");
    let headers = src
        .headers_after(&[genesis], &[0; 48], 2000)
        .expect("headers");
    assert!(matches!(
        f.sync_header_jobs(&headers),
        Err((i, NodeError::Snapshot("snapshot chain contains a locally invalid block")))
            if i as u64 + 1 == height
    ));
}

#[test]
fn reorgs_across_a_boundary_and_below_the_base_after_a_snapshot_sync() {
    // A and B share blocks 1 … 135, then B mines a heavier branch (fork above the base and
    // across the boundary 139); C shares 1 … 100, then mines a heavier branch (fork below the
    // base 119).
    let mut a = node_with(Store::in_memory().expect("store"));
    a.set_pruning(true);
    let mut b = node_with(Store::in_memory().expect("store"));
    let mut c = node_with(Store::in_memory().expect("store"));
    grow(&mut a, 100, &TXS[..4], &all(0..3), &mut [&mut b, &mut c]);
    grow(&mut a, 135, &[], &all(3..6), &mut [&mut b]);
    grow(&mut a, 175, &TXS[4..], &BTreeSet::new(), &mut []);
    grow_tagged(&mut b, 2, 185, &[(150, 0)], &all(6..7), &mut []);
    grow_tagged(&mut c, 3, 195, &[], &all(3..8), &mut []);
    let mut f = node_with(Store::in_memory().expect("store"));
    sync_headers(&a, &mut f, false);
    f.install_snapshot(fetch(&a, 5)).expect("install");
    copy_tail(&a, &mut f, 120, 175);
    assert_eq!(summary(&f), summary(&a));
    let on_a = f.main_id_at(139).expect("read").expect("main");
    // B's branch: a reorg across the boundary of epoch 6.
    copy_tail(&b, &mut f, 136, 185);
    assert_eq!(summary(&f), summary(&b));
    let on_b = b.main_id_at(139).expect("read").expect("main");
    assert_ne!(on_a, on_b);
    assert!(f.boundary_heights().contains(&139));
    assert_eq!(f.snapshot_manifest(6, 0).block_id, on_b);
    assert_eq!(f.snapshot_manifest(6, 0), b.snapshot_manifest(6, 0));
    // C's branch forks below the base: the node must sync again from a snapshot (05 §5.10).
    for h in 101..=195 {
        let id = c.main_id_at(h).expect("read").expect("main");
        let (hd, body) = c.block_data(&id).expect("read").expect("block");
        let w = c.block_witnesses(&id).expect("read").expect("witnesses");
        match f.submit_block(hd, body, w) {
            Ok(_) | Err(NodeError::BaseDisconnected) => {}
            Err(e) => panic!("block {h} of C: {e}"),
        }
    }
    assert!(f.needs_resync());
    assert_eq!(summary(&f).1, summary(&b).1, "still on B until the resync");
    sync_headers(&c, &mut f, true);
    let cands = f.snapshot_candidates();
    let e = cands[0];
    f.install_snapshot(fetch(&c, e))
        .expect("install C's snapshot");
    assert!(!f.needs_resync());
    // Audit Q-2: no epoch-proof index entry names a block of the replaced chain. (The chain
    // proof of the snapshot is kept under C's block claiming it, above the new base, which is
    // not connected yet.)
    let index = |f: &Core<MockVerifier>| {
        let r = f.store().read().expect("read");
        (0..10)
            .filter_map(|ep| r.epoch_proof(ep).expect("read").map(|(blk, _)| (ep, blk)))
            .collect::<Vec<_>>()
    };
    for (ep, blk) in index(&f) {
        assert!(
            c.is_main(&blk).expect("local header read"),
            "epoch {ep}: a block of the replaced chain"
        );
    }
    let from = last_of(f.state().params(), e).expect("b") + 1;
    copy_tail(&c, &mut f, from, 195);
    assert_eq!(summary(&f), summary(&c));
    for (ep, blk) in index(&f) {
        assert!(
            f.is_main(&blk).expect("local header read"),
            "epoch {ep}: a block off the main chain"
        );
    }
}

#[test]
fn state_only_node_moves_its_base_and_deletes_old_bodies() {
    let mut src = source();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("state-only.db");
    let mut f = node_with(Store::open(&path).expect("store"));
    f.set_pruning(true);
    f.set_state_only(true);
    sync_headers(&src, &mut f, false);
    f.install_snapshot(fetch(&src, 5)).expect("install");
    copy_tail(&src, &mut f, 120, 175);
    assert_eq!(f.history_status(), HistoryStatus::Off { base: 119 });
    assert!(f.history_wanted(10).is_empty());
    assert!(!f.serves_history());
    let b130 = f.main_id_at(130).expect("read").expect("main");
    assert!(f.block_data(&b130).expect("read").is_some());
    // Epochs 6 … 9 get claimed; once the boundary of 9 (199) is PRUNE_DEPTH deep the base moves
    // there and the bodies at or below it are deleted (05 §5.10).
    grow(&mut src, 300, &[], &all(6..10), &mut [&mut f]);
    assert_eq!(summary(&f), summary(&src));
    let base = f.base().expect("base");
    assert_eq!((base.height, base.epoch), (199, 9));
    assert!(f.block_data(&b130).expect("read").is_none());
    let b250 = f.main_id_at(250).expect("read").expect("main");
    assert!(f.block_data(&b250).expect("read").is_some());
    // It restarts from what it kept.
    let before = summary(&f);
    drop(f);
    let mut f = node_with(Store::open(&path).expect("reopen"));
    f.set_state_only(true);
    assert_eq!(summary(&f), before);
    grow(&mut src, 305, &[], &BTreeSet::new(), &mut [&mut f]);
    assert_eq!(summary(&f), summary(&src));
}

#[test]
fn deleting_history_bodies_requires_replay_on_reopen() {
    let mut src = source();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("history-mode.db");
    let mut f = node_with(Store::open(&path).expect("store"));
    f.set_pruning(true);
    sync_headers(&src, &mut f, false);
    f.install_snapshot(fetch(&src, 5)).expect("install");
    copy_tail(&src, &mut f, 120, 175);
    for id in f.history_wanted(1000) {
        let (_, body) = src.block_data(&id).expect("read").expect("body");
        f.put_history_body(&id, &body).expect("history body");
    }
    while f.history_step(64).expect("replay") > 0 {}
    assert!(f.serves_history());
    assert_eq!(
        f.store()
            .read()
            .expect("read")
            .meta_value("history_done")
            .expect("marker"),
        Some(vec![1]),
    );

    let retained = f.base().expect("previous base").height;
    f.set_state_only(true);
    grow(&mut src, 300, &[], &all(6..10), &mut [&mut f]);
    let base = f.base().expect("advanced base");
    assert_eq!(base.height, 199);
    assert_eq!(f.history_status(), HistoryStatus::Off { base: base.height });
    assert!(f.block_data(&base.id).expect("read").is_none());
    drop(f);

    let expect_replay = |f: &Node| {
        assert_eq!(
            f.history_status(),
            HistoryStatus::Running {
                replayed: 0,
                base: base.height,
            },
        );
        assert!(!f.serves_history());
        let r = f.store().read().expect("read");
        for key in ["history_done", "history_tail_checked"] {
            assert!(r.meta_value(key).expect("marker").is_none());
        }
    };
    let f = node_with(Store::open(&path).expect("reopen in HISTORY mode"));
    expect_replay(&f);
    drop(f);

    // Read an older database's completion records without trusting them when the base's
    // permanent body is not present. The migration must also remove the stale tail marker.
    let legacy = Store::open(&path).expect("legacy store fixture");
    let b = legacy.batch().expect("batch");
    b.put_meta_value("history_done", &[1])
        .expect("legacy marker");
    b.put_meta_value("history_tail_checked", &[1])
        .expect("legacy marker");
    b.commit().expect("legacy fixture");
    let mut f = node_with(legacy);
    expect_replay(&f);
    // The request planner looks only a short distance ahead of the replay. Consume the
    // retained prefix first; the next requested body must be the first one removed.
    while f.history_step(64).expect("replay retained prefix") > 0 {}
    assert_eq!(
        f.history_status(),
        HistoryStatus::Running {
            replayed: retained,
            base: base.height,
        },
    );
    let first_missing = f.main_id_at(retained + 1).expect("index").expect("main");
    assert_eq!(f.history_wanted(10).first(), Some(&first_missing));
}

/// Audit H-1: cheap side branches cannot fill the header sync's bound and get the honest
/// chain refused (its sender was banned as sending "invalid" headers): side branches are
/// evicted, least work first; headers attaching to an evicted one are not taken for headers
/// that do not connect.
#[test]
fn the_header_sync_evicts_side_branches_instead_of_refusing_the_best_chain() {
    let src = source();
    // The spam: a shorter branch on genesis (less work: every devnet block has the same).
    let mut x = node_with(Store::in_memory().expect("store"));
    grow_tagged(&mut x, 7, 160, &[], &BTreeSet::new(), &mut []);
    let mut f = node_with(Store::in_memory().expect("store"));
    f.set_pruning(true);
    f.begin_header_sync(false).expect("local header read");
    f.set_header_sync_limit(200);
    let genesis = f.main_id_at(0).expect("read").expect("genesis");
    let spam = x
        .headers_after(&[genesis], &[0; 48], 150)
        .expect("local header read");
    let (skip, jobs) = f.sync_header_jobs(&spam).expect("spam checks");
    let works: Vec<_> = jobs.iter().map(kd_node::node::PowJob::work).collect();
    assert_eq!(f.sync_add_headers(&spam[skip..], &works).added, 150);
    assert_eq!(
        f.sync_header_at(100).expect("staged lookup"),
        Some(spam[99].clone()),
    );
    assert!(
        f.snapshot_candidates().is_empty(),
        "no deep claims on this branch"
    );
    // The honest chain (175 headers) does not fit beside it: the spam goes, nothing is
    // refused (the sender of the honest chain was banned for "invalid" headers).
    let honest = src
        .headers_after(&[genesis], &[0; 48], 2000)
        .expect("local header read");
    let (skip, jobs) = f
        .sync_header_jobs(&honest)
        .expect("the honest chain is not refused");
    let works: Vec<_> = jobs.iter().map(kd_node::node::PowJob::work).collect();
    let r = f.sync_add_headers(&honest[skip..], &works);
    assert_eq!((r.added, r.invalid_at), (175, None));
    assert_eq!(r.evicted, 150, "the spam branch goes");
    assert_eq!(f.header_sync().expect("sync").best().1, 175);
    for height in [0, 1, 100, 175] {
        let id = src.main_id_at(height).expect("read").expect("main");
        assert_eq!(
            f.sync_header_at(height).expect("staged lookup"),
            src.header(&id).expect("source header"),
        );
    }
    assert_eq!(f.sync_header_at(176).expect("above staged tip"), None);
    // More spam on the evicted branch: no room, not "headers that do not connect".
    let more = x
        .headers_after(&[ids::block_id(&spam[149])], &[0; 48], 10)
        .expect("local header read");
    assert!(matches!(
        f.sync_header_jobs(&more),
        Err((_, NodeError::HeaderSyncFull))
    ));
    // The sync goes on as usual.
    assert_eq!(f.snapshot_candidates(), vec![5, 4, 3, 2]);
    f.install_snapshot(fetch(&src, 5)).expect("install");
}

/// Audit M-2: a node whose base was disconnected needs no new sync once the branch through its
/// base has the most work again (the flag stayed set, and a failed attempt restarted a
/// from-genesis header sync on every tick).
#[test]
fn a_disconnected_base_needs_no_resync_once_its_branch_leads_again() {
    let mut a = node_with(Store::in_memory().expect("store"));
    a.set_pruning(true);
    let mut c = node_with(Store::in_memory().expect("store"));
    grow(&mut a, 100, &TXS[..4], &all(0..3), &mut [&mut c]);
    grow(&mut a, 175, &TXS[4..], &all(3..6), &mut []);
    grow_tagged(&mut c, 3, 195, &[], &all(3..8), &mut []);
    let mut f = node_with(Store::in_memory().expect("store"));
    sync_headers(&a, &mut f, false);
    f.install_snapshot(fetch(&a, 5)).expect("install");
    copy_tail(&a, &mut f, 120, 175);
    // Audit consensus L2: C's block 101 claims epoch 3 (covered by the chain proof of epoch
    // 5 the node synced from) but on a branch that forks below the base, so the chain proof
    // does not cover it: it is not accepted without its epoch proofs.
    {
        let id = c.main_id_at(101).expect("read").expect("main");
        let (hd, mut body) = c.block_data(&id).expect("read").expect("block");
        assert!(!body.epoch_proofs.is_empty(), "claims an epoch");
        body.epoch_proofs.clear();
        let w = c.block_witnesses(&id).expect("read").expect("witnesses");
        assert!(matches!(
            f.submit_block(hd, body, w),
            Err(NodeError::EpochProofsRequired)
        ));
    }
    for h in 101..=195 {
        let id = c.main_id_at(h).expect("read").expect("main");
        let (hd, body) = c.block_data(&id).expect("read").expect("block");
        let w = c.block_witnesses(&id).expect("read").expect("witnesses");
        match f.submit_block(hd, body, w) {
            Ok(_) | Err(NodeError::BaseDisconnected) => {}
            Err(e) => panic!("block {h} of C: {e}"),
        }
    }
    assert!(f.needs_resync());
    let before = summary(&f);
    let base = f.base();
    // A peer can send the original branch while recovery is pending. It is not a
    // recovery candidate and must not replace the already checked live state.
    sync_headers(&a, &mut f, true);
    assert!(f.snapshot_candidates().is_empty());
    assert!(matches!(
        f.install_snapshot(fetch(&a, 5)),
        Err(NodeError::Snapshot(
            "snapshot recovery branch is not eligible"
        ))
    ));
    assert_eq!(summary(&f), before);
    assert_eq!(f.base(), base);

    sync_headers(&c, &mut f, true);
    let e = *f
        .snapshot_candidates()
        .first()
        .expect("heavier fork recovery");
    let pending = fetch(&c, e);
    // A's chain overtakes C's again while the verified recovery input is pending.
    grow(&mut a, 200, &[], &BTreeSet::new(), &mut [&mut f]);
    assert_eq!(summary(&f), summary(&a));
    assert!(!f.needs_resync());
    assert!(f.header_sync().is_none());
    assert!(f.snapshot_candidates().is_empty());
    assert!(matches!(
        f.install_snapshot(pending),
        Err(NodeError::NoHeaderState)
    ));
    assert_eq!(summary(&f), summary(&a));
    assert_eq!(f.base(), base);
}

/// Test parameters under which a block template has room for two epoch proofs (the devnet's
/// `EPOCH_PROOF_WEIGHT` lets only one fit into the penalty-free weight), so that one block
/// claims two epochs.
fn two_claims_params() -> kd_consensus::params::Params {
    let p = kd_consensus::params::Params {
        epoch_proof_weight: 1_000_000,
        ..params()
    };
    assert!(2 * p.epoch_proof_weight + 64 * 1024 < p.full_reward_zone);
    p
}

/// Audit consensus H1/T1 (05 §5.10 step 4, D93): a node that synced from the snapshot of
/// `E' = 4` while `E* = 5` (the highest claimed) accepts the block claiming `{4, 5}` with its
/// proofs: `n(4)` is unknown (covered by the chain proof), `n(5)` known. It used to validate
/// that block in full (it claims past the base's epoch) and marked the honest chain invalid.
#[test]
fn a_claim_spanning_the_base_epoch_is_accepted_after_a_snapshot_sync() {
    let p = two_claims_params();
    let mut src = core(p.clone(), MockVerifier, Store::in_memory().expect("store"));
    src.set_pruning(true);
    grow(&mut src, 121, &TXS, &all(0..4), &mut []);
    // Epochs 4 and 5 claimed together in block 122.
    for e in [4, 5] {
        let ep = mock_epoch_proof(&src, e, 4);
        src.submit_epoch_proof(ep).expect("epoch proof");
    }
    grow(&mut src, 175, &TXS, &BTreeSet::new(), &mut []);
    assert_eq!(src.epoch_proof_height(4), Some(122));
    assert_eq!(src.epoch_proof_height(5), Some(122));
    let mut f = core(p.clone(), MockVerifier, Store::in_memory().expect("store"));
    f.set_pruning(true);
    sync_headers(&src, &mut f, false);
    // The snapshot of epoch 4 (a lower candidate, 05 §5.10 step 2).
    f.install_snapshot(fetch(&src, 4)).expect("install");
    let base = f.base().expect("base");
    assert_eq!((base.height, base.epoch), (last_of(&p, 4).expect("b"), 4));
    assert_eq!(f.state().leaf_count(4), None);
    copy_tail(&src, &mut f, base.height + 1, 175);
    assert_eq!(summary(&f), summary(&src));
}

/// Audit consensus T1, second case: after a sync from the snapshot of `E* = 5` (claimed late,
/// alone), a reorganisation replaces the block claiming 5 with one claiming `{5, 6}`; the node
/// follows it (it marked the honest branch invalid before).
#[test]
fn a_reorg_to_a_claim_spanning_the_base_epoch_is_followed() {
    let p = two_claims_params();
    let mut a = core(p.clone(), MockVerifier, Store::in_memory().expect("store"));
    a.set_pruning(true);
    let mut b = core(p.clone(), MockVerifier, Store::in_memory().expect("store"));
    grow(&mut a, 142, &TXS[..4], &all(0..5), &mut [&mut b]);
    assert_eq!(a.state().epochs_proven(), 5);
    // A claims 5 alone at 143; B claims 5 and 6 together at 143, and grows further.
    let ep = mock_epoch_proof(&a, 5, 4);
    a.submit_epoch_proof(ep).expect("proof 5");
    grow(&mut a, 175, &[], &BTreeSet::new(), &mut []);
    assert_eq!(a.epoch_proof_height(5), Some(143));
    for e in [5, 6] {
        let ep = mock_epoch_proof(&b, e, 5);
        b.submit_epoch_proof(ep).expect("proof");
    }
    grow_tagged(&mut b, 2, 185, &[], &BTreeSet::new(), &mut []);
    assert_eq!(b.epoch_proof_height(6), Some(143));
    let mut f = core(p, MockVerifier, Store::in_memory().expect("store"));
    f.set_pruning(true);
    sync_headers(&a, &mut f, false);
    f.install_snapshot(fetch(&a, 5)).expect("install");
    copy_tail(&a, &mut f, 120, 175);
    assert_eq!(summary(&f), summary(&a));
    copy_tail(&b, &mut f, 143, 185);
    assert_eq!(summary(&f), summary(&b));
}

/// Audit L-4 (sync; L7 of the storage audit): a node whose `HISTORY` replay finished but whose
/// check of the tail claims did not run (a crash in between) runs it at the next start and only
/// then records it as checked.
#[test]
fn the_tail_check_after_the_history_replay_survives_a_crash() {
    let src = source();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("crash.db");
    let mut f = node_with(Store::open(&path).expect("store"));
    f.set_pruning(true);
    sync_headers(&src, &mut f, false);
    f.install_snapshot(fetch(&src, 5)).expect("install");
    copy_tail(&src, &mut f, 120, 175);
    for id in f.history_wanted(1000) {
        let (_, b) = src.block_data(&id).expect("read").expect("body");
        f.put_history_body(&id, &b).expect("body");
    }
    while f.history_step(50).expect("replay") > 0 {}
    assert_eq!(f.history_status(), HistoryStatus::Complete);
    let checked = |f: &Node| {
        f.store()
            .read()
            .expect("read")
            .meta_value("history_tail_checked")
            .expect("read")
    };
    assert_eq!(checked(&f), Some(vec![1]));
    // The state a crash right after the replay's last batch leaves: replayed, check due.
    {
        let b = f.store().batch().expect("batch");
        b.delete_meta_value("history_tail_checked").expect("delete");
        b.commit().expect("commit");
    }
    drop(f);
    let f = node_with(Store::open(&path).expect("reopen"));
    assert_eq!(f.history_status(), HistoryStatus::Complete);
    assert_eq!(
        checked(&f),
        Some(vec![1]),
        "the tail check ran at the start"
    );
    assert_eq!(summary(&f), summary(&src));
}

/// A pruning source chain of 175 blocks where epochs 0 … 3 are claimed as soon as possible
/// and epochs 4 and 5 only after the boundary of 5 (blocks 122 and 123), so that both claims
/// lie in the tail of a node that syncs from the snapshot of epoch 5.
fn late_claims_source() -> Node {
    let mut s = node_with(Store::in_memory().expect("store"));
    s.set_pruning(true);
    grow(&mut s, 121, &TXS, &all(0..4), &mut []);
    grow(&mut s, 175, &TXS, &all(4..6), &mut []);
    assert_eq!(s.epoch_proof_height(4), Some(122));
    assert_eq!(s.epoch_proof_height(5), Some(123));
    s
}

#[test]
fn a_covering_proof_unblocks_pruned_claims_without_replacing_the_verified_tip() {
    let fixture = tempfile::tempdir().expect("fixture");
    let path = fixture.path().join("checked-prefix.db");
    let mut ready = node_with(Store::open(&path).expect("receiver"));
    let mut source = node_with(Store::in_memory().expect("source"));
    source.set_pruning(true);
    grow(&mut source, 121, &TXS, &all(0..4), &mut [&mut ready]);
    grow(&mut source, 250, &TXS, &all(4..6), &mut []);
    let old = summary(&ready);
    let id = source
        .main_id_at(122)
        .expect("index")
        .expect("blocked claim");
    let (header, pruned) = source.block_data(&id).expect("read").expect("block");
    let witnesses = source
        .block_witnesses(&id)
        .expect("read")
        .expect("witnesses");
    assert_eq!(source.epoch_proof_height(4), Some(122));
    assert!(source.chain_proof(4).is_none());
    assert!(
        pruned.epoch_proofs.is_empty(),
        "ordinary pruning removed the old proof"
    );
    let covering = source.chain_proof(5).expect("latest covering proof");

    sync_headers(&source, &mut ready, false);
    assert!(ready.snapshot_candidates().is_empty());
    assert!(
        ready.install_prefix_proof(&covering).is_err(),
        "no known blocked next block"
    );
    assert!(matches!(
        ready.submit_block(header.clone(), pruned.clone(), witnesses.clone()),
        Err(NodeError::EpochProofsRequired)
    ));
    assert!(ready.snapshot_candidates().contains(&5));
    assert!(
        ready.install_snapshot(fetch(&source, 5)).is_err(),
        "do not replace the checked tip"
    );
    assert!(
        ready
            .install_prefix_proof(&covering)
            .expect("covering certificate")
    );
    assert_eq!(summary(&ready), old);
    assert!(ready.base().is_none());
    assert!(ready.serves_history());
    drop(ready);

    let mut ready = node_with(Store::open(&path).expect("restart"));
    assert_eq!(summary(&ready), old);
    assert!(ready.base().is_none(), "no new rollback floor");
    ready
        .submit_block(header, pruned, witnesses)
        .expect("covered missing proof");
    assert_eq!(ready.state().tip().id, id);
    assert!(
        ready.tail_proofs_missing().contains(&id),
        "D115 still fetches the original proof"
    );
    copy_tail(&source, &mut ready, 123, 125);
    assert_eq!(
        ready.main_id_at(125).expect("index"),
        source.main_id_at(125).expect("source")
    );
}

/// [`copy_tail`], with the epoch proofs of the blocks at `strip` removed (peers that pruned or
/// never had them, 06 §6.7 `n_ep = 0`).
fn copy_tail_without_proofs<A: ProofVerifier, B: ProofVerifier>(
    src: &Core<A>,
    dst: &mut Core<B>,
    from: u64,
    to: u64,
    strip: &[u64],
) {
    for h in from..=to {
        let id = src.main_id_at(h).expect("read").expect("main");
        let (hd, mut b) = src.block_data(&id).expect("read").expect("block");
        if strip.contains(&h) {
            b.epoch_proofs.clear();
        }
        let w = src.block_witnesses(&id).expect("read").expect("witnesses");
        dst.submit_block(hd, b, w).expect("tail block");
    }
}

#[test]
fn epoch_proofs_missing_in_the_tail_are_fetched_later() {
    // 05 §5.10 step 4, 06 §6.9 (D115).
    let src = late_claims_source();
    let dir = tempfile::tempdir().expect("tmp");
    let path = dir.path().join("tail.db");
    let mut f = node_with(Store::open(&path).expect("store"));
    f.set_pruning(true);
    sync_headers(&src, &mut f, false);
    f.install_snapshot(fetch(&src, 5)).expect("install");
    copy_tail_without_proofs(&src, &mut f, 120, 175, &[122, 123]);
    assert_eq!(summary(&f), summary(&src));
    let b122 = f.main_id_at(122).expect("read").expect("main");
    let b123 = f.main_id_at(123).expect("read").expect("main");
    assert_eq!(f.tail_proofs_missing(), vec![b122, b123]);
    // The list survives a restart.
    drop(f);
    let mut f = node_with(Store::open(&path).expect("reopen"));
    f.set_pruning(true);
    assert_eq!(f.tail_proofs_missing(), vec![b122, b123]);
    // Block 123 claims E* = 5. The local copy alone cannot discharge the request.
    let cached = f
        .prepare_cached_tail_proofs(&b123)
        .expect("prepare")
        .expect("local copy");
    assert_eq!(
        f.tail_proofs_wanted(10).expect("local header read"),
        vec![b122, b123]
    );
    assert!(
        f.block_data(&b123)
            .expect("read")
            .expect("body")
            .1
            .epoch_proofs
            .is_empty()
    );
    assert!(cached.verify(&*f.verifier_handle()));
    f.commit_tail_proofs(cached, true)
        .expect("publish verified local copy");
    assert_eq!(
        f.tail_proofs_wanted(10).expect("local header read"),
        vec![b122]
    );
    let (_, full123) = src.block_data(&b123).expect("read").expect("body");
    assert_eq!(f.block_data(&b123).expect("read").expect("body").1, full123);
    // Block 122 claims epoch 4: fetched from a peer.
    let (_, full) = src.block_data(&b122).expect("read").expect("body");
    let mut none = full.clone();
    none.epoch_proofs.clear();
    assert!(matches!(
        f.put_tail_proofs(&b122, none),
        Err(kd_node::node::TailProofError::NotHeld)
    ));
    let mut wrong = full.clone();
    wrong.epoch_proofs[0].proof.bytes.push(0);
    assert!(matches!(
        f.put_tail_proofs(&b122, wrong),
        Err(kd_node::node::TailProofError::BadData)
    ));
    assert!(f.put_tail_proofs(&b122, full.clone()).expect("proofs"));
    assert!(f.tail_proofs_missing().is_empty());
    assert!(
        f.tail_proofs_wanted(10)
            .expect("local header read")
            .is_empty()
    );
    // Stored and served like any block's.
    assert_eq!(f.block_data(&b122).expect("read").expect("body").1, full);
    assert_eq!(f.chain_proof(4), src.chain_proof(4));
    assert!(matches!(
        f.put_tail_proofs(&b122, full),
        Err(kd_node::node::TailProofError::NotWanted)
    ));
    drop(f);
    let f = node_with(Store::open(&path).expect("reopen"));
    assert!(f.tail_proofs_missing().is_empty());
    assert_eq!(summary(&f), summary(&src));
}

/// Refuses every epoch proof of epoch 4 (as if the fetched proof did not verify).
#[derive(Debug)]
struct NoEpoch4;

impl ProofVerifier for NoEpoch4 {
    fn verify_tx(&self, s: &TxStatement, p: &Proof) -> bool {
        MockVerifier.verify_tx(s, p)
    }
    fn verify_epoch(&self, s: &ChainStatement, p: &Proof) -> bool {
        s.epoch != 4 && MockVerifier.verify_epoch(s, p)
    }
}

#[test]
fn a_tail_block_whose_fetched_epoch_proofs_fail_is_invalid() {
    let src = late_claims_source();
    let mut f = core(params(), NoEpoch4, Store::in_memory().expect("store"));
    f.set_pruning(true);
    sync_headers(&src, &mut f, false);
    f.install_snapshot(fetch(&src, 5)).expect("install");
    copy_tail_without_proofs(&src, &mut f, 120, 130, &[122, 123]);
    assert_eq!(f.state().tip().height, 130);
    let b122 = f.main_id_at(122).expect("read").expect("main");
    let b123 = f.main_id_at(123).expect("read").expect("main");
    let cached = f
        .prepare_cached_tail_proofs(&b123)
        .expect("prepare")
        .expect("local copy");
    assert!(cached.verify(&*f.verifier_handle()));
    f.commit_tail_proofs(cached, true)
        .expect("publish verified local copy");
    assert_eq!(
        f.tail_proofs_wanted(10).expect("local header read"),
        vec![b122]
    );
    let (_, full) = src.block_data(&b122).expect("read").expect("body");
    // The proofs match the header but do not verify: the block (and its descendants) is
    // invalid; the node follows the best chain without it (05 §5.10).
    assert!(!f.put_tail_proofs(&b122, full).expect("checked"));
    assert_eq!(f.state().tip().height, 121);
    assert_durable_work(&f);
    assert_eq!(
        f.stored_cumulative_work(&b122)
            .expect("invalid mathematical fact"),
        f.cumulative_work(&b122)
    );
    assert!(f.tail_proofs_missing().is_empty());
    let id131 = src.main_id_at(131).expect("read").expect("main");
    let (h, b) = src.block_data(&id131).expect("read").expect("block");
    let w = src
        .block_witnesses(&id131)
        .expect("read")
        .expect("witnesses");
    assert!(f.submit_block(h, b, w).is_err());
}

/// Roll back a catch-up claim after the previous claimed boundary aged out of retention.
/// The winning branch never made that claim and still has the old snapshot.
fn rolled_back_snapshot_source(store: Store) -> (Node, Node, Node) {
    let mut src = node_with(store);
    src.set_pruning(true);
    let mut winner = node_with(Store::in_memory().expect("store"));
    grow(&mut src, 230, &TXS, &all(0..3), &mut [&mut winner]);
    assert_eq!(src.state().epochs_proven(), 3);
    grow(&mut src, 271, &[], &all(0..13), &mut []);
    assert_eq!(src.state().epochs_proven(), 13);
    assert!(src.is_epoch_pruned(0), "real witnesses have been deleted");
    assert!(
        src.chain_proof(2).is_none(),
        "the old chain proof was pruned"
    );
    let mut stale = node_with(Store::in_memory().expect("store"));
    sync_headers(&src, &mut stale, false);
    stale
        .install_snapshot(fetch(&src, 12))
        .expect("losing snapshot");
    copy_tail(&src, &mut stale, 260, 271);
    let old = last_of(src.state().params(), 2).expect("old boundary");
    assert!(!src.boundary_heights().contains(&old));
    assert!(src.snapshot_manifest(2, 0).is_unavailable());
    grow_tagged(&mut winner, 2, 282, &[], &BTreeSet::new(), &mut []);
    copy_tail(&winner, &mut src, 231, 282);
    for h in 231..=282 {
        let id = winner.main_id_at(h).expect("read").expect("main");
        let (header, body) = winner.block_data(&id).expect("read").expect("body");
        let witnesses = winner
            .block_witnesses(&id)
            .expect("read")
            .expect("witnesses");
        match stale.submit_block(header, body, witnesses) {
            Ok(_) | Err(NodeError::BaseDisconnected) => {}
            Err(error) => panic!("winning block {h}: {error}"),
        }
    }
    assert!(stale.needs_resync());
    assert_eq!(summary(&src), summary(&winner));
    assert_eq!(src.state().epochs_proven(), 3);
    assert!(src.chain_proof(2).is_none());
    assert!(winner.chain_proof(2).is_some());
    assert!(!src.boundary_heights().contains(&old));
    assert!(src.snapshot_manifest(2, 0).is_unavailable());
    (src, winner, stale)
}

#[test]
fn history_reconstructs_a_snapshot_after_deep_claim_rollback() {
    let (mut src, winner, mut stale) =
        rolled_back_snapshot_source(Store::in_memory().expect("store"));
    let before = summary(&src);
    let old = last_of(src.state().params(), 2).expect("old boundary");
    // Untrusted requests do not trigger a replay, including arbitrary epochs and indexes.
    for _ in 0..3 {
        assert!(src.snapshot_manifest(2, 0).is_unavailable());
        assert!(src.snapshot_chunk(2, 0).leaves.is_empty());
        assert!(src.snapshot_manifest(u64::MAX, 0).is_unavailable());
        assert!(src.snapshot_chunk(2, u32::MAX).leaves.is_empty());
    }
    // Each deterministic replay step obeys its explicit block bound; no partial snapshot
    // is served. The background HISTORY driver completes the remaining block.
    assert_eq!(src.snapshot_rebuild_step(0).expect("zero work"), 0);
    for _ in 1..old {
        assert_eq!(src.snapshot_rebuild_step(1).expect("one block"), 1);
        assert!(src.snapshot_manifest(2, 0).is_unavailable());
    }
    src.history_step(256).expect("last background tick");
    assert_eq!(src.snapshot_manifest(2, 0), winner.snapshot_manifest(2, 0));
    assert_eq!(src.snapshot_chunk(2, 0), winner.snapshot_chunk(2, 0));
    assert_eq!(src.snapshot_rebuild_step(1).expect("already ready"), 0);
    assert_eq!(
        summary(&src),
        before,
        "reconstruction never changes live state"
    );
    assert!(
        !src.boundary_heights().contains(&old),
        "temporary cache only"
    );
    // The same rollback made a previously pruned chain proof the latest one again. Its
    // original claim is queued even though this node validated from genesis (no base).
    assert!(src.base().is_none());
    let claim_height = src.epoch_proof_height(2).expect("old claim");
    let claim_id = src.main_id_at(claim_height).expect("read").expect("claim");
    assert_eq!(
        src.tail_proofs_wanted(4).expect("local header read"),
        vec![claim_id]
    );
    let (_, claim_body) = winner
        .block_data(&claim_id)
        .expect("read")
        .expect("claim body");
    let mark = src
        .store()
        .read()
        .expect("read")
        .meta_value("pruned_proofs")
        .expect("mark");
    let mut bad = claim_body.clone();
    bad.epoch_proofs[0].proof.bytes[0] ^= 1;
    assert!(src.prepare_tail_proofs(&claim_id, bad).is_err());
    assert!(src.chain_proof(2).is_none());
    assert_eq!(
        src.store()
            .read()
            .expect("read")
            .meta_value("pruned_proofs")
            .expect("mark"),
        mark
    );
    let prepared = src
        .prepare_tail_proofs(&claim_id, claim_body)
        .expect("prepare recovery");
    assert!(prepared.verify(&MockVerifier));
    src.commit_tail_proofs(prepared, true)
        .expect("store verified proof");
    assert_eq!(src.chain_proof(2), winner.chain_proof(2));
    assert!(
        src.tail_proofs_wanted(4)
            .expect("local header read")
            .is_empty()
    );
    // A fresh node installs the recovered snapshot and reaches the winning chain's state.
    let mut fresh = node_with(Store::in_memory().expect("store"));
    sync_headers(&src, &mut fresh, false);
    fresh
        .install_snapshot(fetch(&src, 2))
        .expect("recovered snapshot");
    copy_tail(&src, &mut fresh, old + 1, src.state().tip().height);
    assert_eq!(summary(&fresh), before);
    // A node whose newer base was disconnected can also re-sync through this snapshot.
    sync_headers(&src, &mut stale, true);
    stale
        .install_snapshot(fetch(&src, 2))
        .expect("older recovered snapshot");
    assert!(!stale.needs_resync());
    copy_tail(&src, &mut stale, old + 1, src.state().tip().height);
    assert_eq!(summary(&stale), before);
    // The old cache immediately stops serving once another epoch becomes the newest claim.
    grow(&mut src, 283, &[], &all(0..4), &mut []);
    assert!(src.state().epochs_proven() > 3);
    assert!(
        src.chain_proof(2).is_none(),
        "restored old proof is pruned again"
    );
    assert!(src.snapshot_manifest(2, 0).is_unavailable());
    assert!(src.snapshot_chunk(2, 0).leaves.is_empty());
    // A newer missing boundary may start replay in the same bounded step.
    assert!(src.snapshot_rebuild_step(1).expect("refresh target") <= 1);
    assert!(src.snapshot_manifest(2, 0).is_unavailable());
}

#[test]
fn snapshot_reconstruction_restarts_and_state_only_nodes_do_not_rebuild() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("node.redb");
    let (mut src, winner, _) = rolled_back_snapshot_source(Store::open(&path).expect("store"));
    assert_eq!(src.snapshot_rebuild_step(12).expect("partial replay"), 12);
    src.set_state_only(true);
    assert_eq!(
        src.snapshot_rebuild_step(100)
            .expect("disabled partial replay"),
        0
    );
    src.set_state_only(false);
    // Enabling state-only drops partial work immediately, including its allocated tree.
    assert_eq!(
        src.snapshot_rebuild_step(12).expect("replay starts over"),
        12
    );
    drop(src);
    let mut src = node_with(Store::open(&path).expect("reopen"));
    // Startup also queues that one missing latest claim. Reacquisition invalidates the old
    // pruning mark atomically; another restart must preserve it while it remains latest.
    let claim_height = src.epoch_proof_height(2).expect("claim");
    let claim_id = src.main_id_at(claim_height).expect("read").expect("main");
    assert_eq!(
        src.tail_proofs_wanted(4).expect("local header read"),
        vec![claim_id]
    );
    let (_, body) = winner.block_data(&claim_id).expect("read").expect("body");
    assert!(src.put_tail_proofs(&claim_id, body).expect("recover proof"));
    drop(src);
    let mut src = node_with(Store::open(&path).expect("second reopen"));
    src.set_pruning(true);
    assert_eq!(src.chain_proof(2), winner.chain_proof(2));
    assert!(src.snapshot_manifest(2, 0).is_unavailable());
    let old = last_of(src.state().params(), 2).expect("old boundary");
    assert_eq!(
        src.snapshot_rebuild_step(usize::try_from(old).expect("small boundary") - 1)
            .expect("restart replay"),
        usize::try_from(old).expect("small boundary") - 1
    );
    assert!(src.snapshot_manifest(2, 0).is_unavailable());
    assert_eq!(src.snapshot_rebuild_step(1).expect("finish"), 1);
    assert_eq!(src.snapshot_manifest(2, 0), winner.snapshot_manifest(2, 0));
    grow(&mut src, 283, &[], &all(0..4), &mut []);
    assert!(
        src.chain_proof(2).is_none(),
        "restored proof re-pruned after restart"
    );
    src.set_state_only(true);
    assert!(src.snapshot_manifest(2, 0).is_unavailable());
    assert!(src.snapshot_chunk(2, 0).leaves.is_empty());
    assert_eq!(src.snapshot_rebuild_step(100).expect("disabled"), 0);
}

#[test]
fn snapshot_reconstruction_rejects_corrupt_local_history_without_repeated_work() {
    let (mut src, _, _) = rolled_back_snapshot_source(Store::in_memory().expect("store"));
    let id = src.main_id_at(10).expect("read").expect("main");
    let (_, body) = src.block_data(&id).expect("read").expect("body");
    let mut wrong = body.clone();
    wrong.coinbase.extra_nonce.push(42);
    let batch = src.store().batch().expect("batch");
    batch
        .put_block_data(&id, &wrong.encode())
        .expect("corrupt local data");
    batch.commit().expect("commit");
    assert!(src.snapshot_rebuild_step(100).is_err());
    assert!(src.snapshot_manifest(2, 0).is_unavailable());
    assert!(src.snapshot_chunk(2, 0).leaves.is_empty());
    let batch = src.store().batch().expect("batch");
    batch.put_block_data(&id, &body.encode()).expect("restore");
    batch.commit().expect("commit");
    assert_eq!(
        src.snapshot_rebuild_step(100).expect("failed target held"),
        0
    );
    assert!(src.snapshot_manifest(2, 0).is_unavailable());
}
