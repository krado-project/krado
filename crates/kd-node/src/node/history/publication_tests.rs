//! Real node/snapshot/replay fixtures with existing development proofs and zero PoW.
//! Malformed local boundary bytes are written through the normal byte-oriented Store,
//! not a runtime fault switch or a mismatched peer body.

use super::*;
use crate::backend::DevMockVerifier;
use crate::node::{PowHasher, PowUnavailable, SnapshotData};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::imt::{NfLeaf, NullifierTree};
use kd_consensus::params::Params;
use kd_consensus::payee::payee_count;
use kd_consensus::state::{EPOCH_SYSTEM_ID, TX_SYSTEM_ID};
use kd_core::types::{EpochProof, Output, Proof, Shape, Tx, Witness};

#[derive(Debug)]
struct ZeroPow;
impl PowHasher for ZeroPow {
    fn pow_hash(&self, _: &[u8; 32], _: &[u8]) -> Result<[u8; 32], PowUnavailable> {
        Ok([0; 32])
    }
}
type Core = NodeCore<PoseidonCrypto, DevMockVerifier, ZeroPow>;

fn params() -> Params {
    Params {
        genesis_time: 1_800_000_000,
        ..Params::devnet()
    }
}
fn try_open(store: Store, params: Params) -> Result<Core, NodeError> {
    NodeCore::open(
        params,
        PoseidonCrypto,
        DevMockVerifier::new(),
        ZeroPow,
        store,
        [9; 32],
    )
}

fn open(store: Store, params: Params) -> Core {
    let mut node = try_open(store, params).expect("node");
    node.set_clock(|| 4_000_000_000);
    node
}
fn mine(node: &mut Core) {
    let block = node
        .block_template([1; 32], node.state.tip().timestamp + 120, vec![1])
        .expect("template");
    node.submit_block(block.0, block.1, block.2).expect("block");
}
fn source_headers(source: &Core) -> Vec<Header> {
    source
        .headers_after(&[source.tree.genesis()], &[0; 32], 16)
        .expect("source headers")
}

fn stage_headers(node: &mut Core, headers: &[Header]) {
    let (skip, jobs) = node.sync_header_jobs(headers).expect("header checks");
    let works: Vec<_> = jobs
        .iter()
        .map(|job| {
            assert!(job.check(&ZeroPow).expect("fixture PoW"));
            job.work()
        })
        .collect();
    assert_eq!(
        node.sync_add_headers(&headers[skip..], &works).added,
        works.len()
    );
}

#[test]
fn history_verdict_reselects_the_unaffected_staged_sibling() {
    let mut node = open(Store::in_memory().expect("node"), params());
    let mut sibling = open(Store::in_memory().expect("sibling"), params());
    mine(&mut node);
    mine(&mut sibling);
    assert_eq!(node.state.tip().id, sibling.state.tip().id);
    mine(&mut node);
    let rejected = node.state.tip().id;
    for _ in 0..3 {
        mine(&mut node);
    }
    let prior_winner = node.state.tip().id;
    let b = sibling
        .block_template([2; 32], sibling.state.tip().timestamp + 120, vec![2])
        .expect("sibling template");
    sibling.submit_block(b.0, b.1, b.2).expect("sibling block");
    mine(&mut sibling);
    let other = sibling.state.tip().id;

    let primary = source_headers(&node);
    node.begin_header_sync(true).expect("sync");
    stage_headers(&mut node, &primary);
    stage_headers(&mut node, &source_headers(&sibling));
    assert_eq!(node.header_sync().expect("staging").best().0, prior_winner);

    // Apply the local verdict before committing a corrective rollback. The selected
    // staging work and its economic view must already agree on the unaffected sibling.
    node.mark_block_invalid(&rejected);
    let sync = node.header_sync().expect("staging survives");
    assert_eq!(sync.best().0, other);
    assert_eq!(sync.econ().tip_height(), sibling.state.tip().height);
    let selected = node
        .sync_header_at(3)
        .expect("header read")
        .expect("staged header");
    assert_eq!(ids::block_id(&selected), other);
    assert_eq!(
        node.state.tip().id,
        prior_winner,
        "live rollback is separate"
    );
}

#[test]
fn late_headers_cannot_extend_a_staged_parent_rejected_in_the_meantime() {
    let mut node = open(Store::in_memory().expect("node"), params());
    let mut source = open(Store::in_memory().expect("source"), params());
    for _ in 0..4 {
        mine(&mut source);
    }
    let headers = source_headers(&source);
    node.begin_header_sync(true).expect("sync");
    stage_headers(&mut node, &headers[..2]);
    let parent = ids::block_id(&headers[1]);
    let (skip, jobs) = node
        .sync_header_jobs(&headers[2..])
        .expect("initial admission");
    assert_eq!(skip, 0);
    let work: Vec<_> = jobs
        .iter()
        .map(|job| {
            assert!(job.check(&ZeroPow).expect("fixture PoW"));
            job.work()
        })
        .collect();
    // Model the common notification after full body checks establish invalidity.
    node.mark_block_invalid(&parent);
    let result = node.sync_add_headers(&headers[2..], &work);
    assert_eq!(result.added, 0);
    assert_eq!(result.invalid_at, None, "no new peer verdict");
    assert_eq!(
        node.header_sync().expect("sync").best().0,
        ids::block_id(&headers[0])
    );
}

#[test]
fn late_header_result_stops_at_a_new_local_verdict() {
    let mut node = open(Store::in_memory().expect("node"), params());
    let mut source = open(Store::in_memory().expect("source"), params());
    for _ in 0..5 {
        mine(&mut source);
    }
    node.begin_header_sync(true).expect("sync");
    let headers = source_headers(&source);
    let (skip, jobs) = node.sync_header_jobs(&headers).expect("earlier admission");
    assert_eq!(skip, 0);
    let works: Vec<_> = jobs
        .iter()
        .map(|job| {
            assert!(job.check(&ZeroPow).expect("fixture PoW"));
            job.work()
        })
        .collect();
    let rejected = ids::block_id(&headers[2]);
    let batch = node.store.batch().expect("batch");
    batch
        .put_meta_value(&rejected_key(&rejected), &[1])
        .expect("local verdict");
    batch.commit().expect("persist local verdict");

    let added = node.sync_add_headers(&headers, &works);
    assert_eq!(added.added, 2);
    assert_eq!(added.invalid_at, None, "not a peer scoring event");
    assert_eq!(
        node.header_sync().expect("staging").best().0,
        ids::block_id(&headers[1])
    );
    assert!(!node.header_sync().expect("staging").contains(&rejected));
}

#[test]
fn history_verdict_discards_staging_rooted_in_the_rejected_branch() {
    let mut node = open(Store::in_memory().expect("node"), params());
    for _ in 0..5 {
        mine(&mut node);
    }
    node.undo_horizon = 1;
    node.begin_header_sync(false).expect("sync near tip");
    assert!(node.header_sync().expect("staging").root_height() >= 4);
    let rejected = node.main_id_at(2).expect("main index").expect("block");
    node.mark_block_invalid(&rejected);
    assert!(node.header_sync().is_none());
    assert!(!node.header_sync_has_min_work());
    assert!(node.snapshot_candidates().is_empty());
}

fn transaction(node: &Core, tag: u8, fee_tier: u8) -> (Tx, Witness) {
    let tx = Tx {
        shape: Shape::TwoToTwo,
        fee_tier,
        anchor: u8::try_from(node.state.tip().height % 256).expect("anchor"),
        nullifiers: vec![[tag; 32], [tag + 1; 32]],
        outputs: [
            Output {
                cm: [tag; 40],
                tag: [tag; 8],
                enc_v: [1; 8],
                kem_ct: None,
            },
            Output {
                cm: [tag + 1; 40],
                tag: [tag + 1; 8],
                enc_v: [2; 8],
                kem_ct: None,
            },
        ],
    };
    let statement = node
        .state
        .tx_statement(node.state.tip().height + 1, &tx)
        .expect("statement")
        .0;
    let witness = Witness {
        proofs: vec![Proof {
            system_id: TX_SYSTEM_ID,
            bytes: DevMockVerifier::new().tx_proof_bytes(&statement),
        }],
    };
    (tx, witness)
}
fn next_epoch_proof(node: &Core) -> EpochProof {
    let epoch = node.state.epochs_proven();
    let leaves = node.state.leaf_count(epoch).expect("complete epoch");
    let mut proof = EpochProof {
        epoch,
        n_leaves: leaves,
        payees: vec![[3; 32]; payee_count(leaves)],
        proof: Proof {
            system_id: EPOCH_SYSTEM_ID,
            bytes: Vec::new(),
        },
    };
    let statement = node
        .state
        .chain_statement_for(node.crypto(), &proof)
        .expect("statement");
    proof.proof.bytes = DevMockVerifier::new().epoch_proof_bytes(&statement);
    proof
}

/// Existing snapshot path, not a manually forged Base/history state. Transactions on
/// checkpoint98/99 and final118/119 exercise prior and newly touched nullifier leaves.
fn fixture(receiver_store: Store, receiver_params: Params) -> (Core, Core, u64) {
    let mut source = open(Store::in_memory().expect("source"), params());
    let mut proofs = Vec::new();
    for epoch in 0..=5 {
        let last = kd_consensus::econ::last_of(source.state.params(), epoch).expect("last");
        let claim_parent = last + source.state.params().epoch_min_depth;
        while source.state.tip().height < claim_parent {
            let next = source.state.tip().height + 1;
            if let Some((tag, tier)) = match next {
                98 => Some((10, 3)),
                99 => Some((12, 0)),
                118 => Some((14, 0)),
                119 => Some((16, 0)),
                _ => None,
            } {
                let (tx, witness) = transaction(&source, tag, tier);
                source
                    .submit_tx(tx, witness, 4_000_000_000)
                    .expect("transaction");
            }
            mine(&mut source);
        }
        let proof = next_epoch_proof(&source);
        source
            .submit_epoch_proof(proof.clone())
            .expect("epoch proof");
        mine(&mut source);
        proofs.push(proof);
    }
    let mut receiver = open(receiver_store, receiver_params);
    assert_eq!(
        receiver.tree.genesis(),
        source.tree.genesis(),
        "receiver changes must preserve fixture genesis"
    );
    receiver.begin_header_sync(true).expect("header sync");
    let chain = source
        .headers_after(&[source.tree.genesis()], &[0; 32], 2000)
        .expect("headers");
    let (skip, jobs) = receiver.sync_header_jobs(&chain).expect("header checks");
    assert_eq!(skip, 0);
    let works: Vec<_> = jobs
        .iter()
        .map(|job| {
            assert!(job.check(&ZeroPow).expect("PoW"));
            job.work()
        })
        .collect();
    assert_eq!(receiver.sync_add_headers(&chain, &works).added, chain.len());
    let epoch = 5;
    let boundary = kd_consensus::econ::last_of(source.state.params(), epoch).expect("boundary");
    assert_eq!(
        boundary, 119,
        "fixture checkpoint/final transaction heights"
    );
    let manifest = source.snapshot_manifest(epoch, 0);
    let parts = super::super::boundary::parts_of(
        manifest.state.as_ref().expect("state"),
        manifest.chunk_roots.clone(),
    )
    .expect("parts");
    let mut leaves = Vec::new();
    for index in 0..manifest.n_chunks {
        let chunk = source.snapshot_chunk(epoch, index);
        leaves.extend(chunk.leaves.iter().map(|leaf| NfLeaf {
            value: leaf.value,
            next: leaf.next,
        }));
    }
    let count = source.state.params().anchor_window.min(boundary);
    let first = source
        .main_id_at(boundary - count)
        .expect("index")
        .expect("main");
    let sigmas = source
        .state_fields(&first, usize::try_from(count).expect("count"))
        .expect("fields");
    receiver
        .install_snapshot(SnapshotData {
            epoch,
            proof: proofs.pop().expect("proof5"),
            parts,
            leaves,
            sigmas,
        })
        .expect("snapshot");
    assert_eq!(receiver.base.expect("base").height, boundary);
    for id in receiver.history_wanted(1000) {
        let (header, body) = source.block_data(&id).expect("source read").expect("body");
        assert_eq!(
            ids::tx_root(&body),
            header.tx_root,
            "every supplied body is header-bound"
        );
        receiver
            .put_history_body(&id, &body)
            .expect("accepted HISTORY body");
    }
    (source, receiver, boundary)
}
fn replay_to(node: &mut Core, height: u64) {
    while node.history.at < height {
        assert_eq!(node.history_step(1).expect("valid replay"), 1);
    }
}
fn scratch_record(node: &Core) -> Vec<u8> {
    Record::of_tip(node.history.state.as_ref().expect("scratch"), node.crypto()).encode()
}

#[test]
fn misbound_local_history_body_does_not_record_a_chain_verdict() {
    let (source, mut node, boundary) = fixture(Store::in_memory().expect("receiver"), params());
    replay_to(&mut node, boundary - 1);
    let id = node.main_id_at(boundary).expect("index").expect("main");
    let prior = node
        .main_id_at(boundary - 1)
        .expect("index")
        .expect("prior");
    let (_, original) = source.block_data(&id).expect("read").expect("body");
    let (_, misplaced) = source
        .block_data(&prior)
        .expect("read")
        .expect("prior body");
    assert_ne!(ids::tx_root(&original), ids::tx_root(&misplaced));
    let live = node.state.tip().id;
    let stored = scratch_record(&node);
    let batch = node.store.batch().expect("batch");
    batch
        .put_block_data(&id, &misplaced.encode())
        .expect("local record");
    batch.commit().expect("local record commit");

    assert!(matches!(node.history_step(1), Err(NodeError::Corrupt)));
    assert_eq!(node.history.at, boundary - 1);
    assert_eq!(scratch_record(&node), stored);
    assert_eq!(node.state.tip().id, live);
    assert!(node.history.failed.is_none());
    assert!(!node.tree.get(&id).expect("known header").invalid);
    let rows = node.store.read().expect("read");
    assert_eq!(rows.meta_value(&rejected_key(&id)).expect("verdict"), None);
    drop(rows);

    let batch = node.store.batch().expect("repair batch");
    batch
        .put_block_data(&id, &original.encode())
        .expect("repair local record");
    batch.commit().expect("repair commit");
    assert_eq!(node.history_step(1).expect("retry valid replay"), 1);
    assert!(node.history.done);
}

fn copy_fixture_tail(source: &Core, node: &mut Core, boundary: u64) -> u64 {
    let tip = source.state.tip().height;
    for h in boundary + 1..=tip {
        let id = source.main_id_at(h).expect("index").expect("id");
        let (header, body) = source.block_data(&id).expect("read").expect("tail body");
        let witnesses = source
            .block_witnesses(&id)
            .expect("read")
            .expect("witnesses");
        node.submit_block(header, body, witnesses)
            .expect("tail block");
    }
    tip
}

#[test]
fn late_tail_verdict_does_not_cross_a_base_or_local_source_change() {
    use crate::node::TailProofError;

    let (source, mut node, boundary) = fixture(Store::in_memory().expect("receiver"), params());
    let tip = copy_fixture_tail(&source, &mut node, boundary);
    let id = node.state.tip().id;
    let (_, full) = source.block_data(&id).expect("read").expect("claim body");
    assert!(!full.epoch_proofs.is_empty());
    let mut pruned = full.clone();
    pruned.epoch_proofs.clear();
    let put = |node: &Core, body: &BlockBody| {
        let batch = node.store.batch().expect("batch");
        batch
            .put_block_data(&id, &body.encode())
            .expect("fixture body");
        batch.commit().expect("fixture commit");
    };
    put(&node, &pruned);
    node.note_missing_proofs(tip, id);
    let prepared = node
        .prepare_tail_proofs(&id, full.clone())
        .expect("prepared reply");
    assert!(prepared.verify(&*node.verifier_handle()));

    // Model a different base in the same fixture chain while a valid check is queued.
    let base = node.base.expect("base");
    let older_height = base.height - node.state.params().epoch_len;
    let older_id = node
        .main_id_at(older_height)
        .expect("older index")
        .expect("older base");
    node.base = Some(Base {
        height: older_height,
        id: older_id,
        epoch: base.epoch - 1,
    });
    for verdict in [true, false] {
        node.commit_tail_proofs(prepared.clone(), verdict)
            .expect("ignore stale verdict");
        assert_eq!(node.state.tip().id, id);
        assert!(node.tail_proofs_missing().contains(&id));
        assert_eq!(node.block_data(&id).expect("read").expect("body").1, pruned);
    }
    node.base = Some(base);

    let (_, misplaced) = source
        .block_data(&base.id)
        .expect("read")
        .expect("base body");
    put(&node, &misplaced);
    assert!(matches!(
        node.prepare_received_tail_proofs(&id, full),
        Err(TailProofError::Node(NodeError::Corrupt))
    ));
    assert!(matches!(
        node.commit_tail_proofs(prepared.clone(), false),
        Err(NodeError::Corrupt)
    ));
    assert!(!node.tree.get(&id).expect("known block").invalid);
    assert_eq!(node.state.tip().id, id);
    assert!(node.tail_proofs_missing().contains(&id));

    put(&node, &pruned);
    node.commit_tail_proofs(prepared, true)
        .expect("store matching result");
    assert!(!node.tail_proofs_missing().contains(&id));
    let (_, stored) = node.block_data(&id).expect("read").expect("body");
    assert!(!stored.epoch_proofs.is_empty());
}

#[test]
fn misbound_local_tail_body_does_not_publish_a_tail_verdict() {
    let (source, mut node, boundary) = fixture(Store::in_memory().expect("receiver"), params());
    let claim = copy_fixture_tail(&source, &mut node, boundary);
    replay_to(&mut node, boundary - 1);
    let id = node.main_id_at(claim).expect("index").expect("claim");
    let base_id = node.main_id_at(boundary).expect("index").expect("base");
    let (_, original) = source.block_data(&id).expect("read").expect("claim body");
    let (_, misplaced) = source
        .block_data(&base_id)
        .expect("read")
        .expect("base body");
    assert_ne!(ids::tx_root(&original), ids::tx_root(&misplaced));
    let batch = node.store.batch().expect("batch");
    batch
        .put_block_data(&id, &misplaced.encode())
        .expect("local record");
    batch.commit().expect("local record commit");

    assert!(matches!(node.history_step(1), Err(NodeError::Corrupt)));
    assert!(node.history.tail_pending.is_some());
    assert!(!node.serves_history());
    assert!(matches!(
        node.inspect_startup_tail(claim),
        Err(NodeError::Corrupt)
    ));
    assert_eq!(node.state.tip().id, id);
    assert!(!node.tree.get(&id).expect("known header").invalid);
    let rows = node.store.read().expect("read");
    assert_eq!(rows.meta_value(&rejected_key(&id)).expect("verdict"), None);
    assert_eq!(
        rows.meta_value(META_TAIL_CHECKED).expect("tail marker"),
        None
    );
    drop(rows);

    let batch = node.store.batch().expect("repair batch");
    batch
        .put_block_data(&id, &original.encode())
        .expect("repair local record");
    batch.commit().expect("repair commit");
    assert_eq!(
        node.inspect_startup_tail(claim)
            .expect("check repaired input"),
        StartupTail::Checked
    );
    assert_eq!(node.history_step(1).expect("retry on a later tick"), 0);
    assert!(node.history.tail_pending.is_none());
    assert!(node.serves_history());
    let rows = node.store.read().expect("read");
    assert_eq!(
        rows.meta_value(META_TAIL_CHECKED).expect("tail marker"),
        Some(vec![1])
    );
}

#[test]
fn startup_correction_publishes_a_rebuilt_prefix_without_the_old_live_state() {
    let dir = tempfile::tempdir().expect("fixture directory");
    let file = dir.path().join("history-restart.db");
    let (source, mut node, boundary) = fixture(Store::open(&file).expect("receiver"), params());
    let tip = copy_fixture_tail(&source, &mut node, boundary);
    replay_to(&mut node, boundary);
    let before = node.main_id_at(tip - 1).expect("index").expect("prefix");
    let rejected = node.state.tip().id;
    {
        let batch = node.store.batch().expect("batch");
        batch
            .delete_meta_value(META_TAIL_CHECKED)
            .expect("pending check");
        batch.commit().expect("pending marker commit");
    }
    assert_eq!(
        node.inspect_startup_tail(tip).expect("inspection"),
        StartupTail::Checked
    );

    // Supply a local verdict to the corrective publisher without modifying any
    // consensus body or reconstructing the stored tail in the startup state.
    node.state = open(Store::in_memory().expect("genesis"), params()).state;
    node.undo.clear();
    node.econ_undo.clear();
    assert_eq!(node.state.tip().height, 0);
    node.recover_startup_tail(tip, tip, &rejected)
        .expect("corrective write");
    assert_eq!(
        (node.state.tip().height, node.state.tip().id),
        (tip - 1, before)
    );
    let rows = node.store.read().expect("read");
    assert_eq!(rows.main_at(tip).expect("old main tip"), None);
    assert_eq!(
        rows.meta_value(&rejected_key(&rejected))
            .expect("rejection"),
        Some(vec![1])
    );
    assert_eq!(
        rows.meta_value(META_TAIL_CHECKED).expect("pending marker"),
        None
    );
    drop(rows);
    // Reopen after the corrective write, but before the completion acknowledgement.
    drop(node);
    let restarted = open(Store::open(&file).expect("open corrected file"), params());
    assert_eq!(restarted.state.tip().id, before);
    let rows = restarted.store.read().expect("read on restart");
    assert_eq!(
        rows.meta_value(META_TAIL_CHECKED)
            .expect("tail acknowledgement"),
        Some(vec![1])
    );
    assert_eq!(
        rows.meta_value(&rejected_key(&rejected))
            .expect("durable rejection"),
        Some(vec![1])
    );
}

#[test]
fn failed_definitive_live_correction_requires_the_daemon_to_stop() {
    let (source, mut node, boundary) = fixture(Store::in_memory().expect("receiver"), params());
    let tip = copy_fixture_tail(&source, &mut node, boundary);
    replay_to(&mut node, boundary);
    let id = node.state.tip().id;
    let batch = node.store.batch().expect("batch");
    batch
        .delete_meta_value(META_TAIL_CHECKED)
        .expect("pending check");
    // A local read fault after the corrective publisher has received a verdict.
    batch.put_block_data(&id, &[0]).expect("bad local row");
    batch.commit().expect("local fault fixture");

    assert!(matches!(
        node.correct_live_history_tail(tip, &id),
        Err(NodeError::HistoryCorrection { height, source })
            if height == tip && matches!(*source, NodeError::Corrupt)
    ));
    let rows = node.store.read().expect("read");
    assert_eq!(rows.main_at(tip).expect("old main index"), Some(id));
    assert_eq!(
        rows.meta_value(META_DONE).expect("replay complete"),
        Some(vec![1])
    );
    assert_eq!(
        rows.meta_value(META_TAIL_CHECKED)
            .expect("not acknowledged"),
        None
    );
    assert_eq!(
        rows.meta_value(&rejected_key(&id)).expect("not committed"),
        None
    );
}

#[test]
fn earlier_startup_rejection_discharges_the_later_tail_intent() {
    let dir = tempfile::tempdir().expect("directory");
    let file = dir.path().join("overlapping-intents.redb");
    let (source, mut node, boundary) = fixture(Store::open(&file).expect("store"), params());
    let tip = copy_fixture_tail(&source, &mut node, boundary);
    let earlier_at = boundary + 1;
    assert!(earlier_at < tip);
    let earlier = node
        .main_id_at(earlier_at)
        .expect("index")
        .expect("earlier block");
    let later = node.state.tip().id;
    let prefix = node.main_id_at(boundary).expect("index").expect("prefix");
    let rows = node.store.read().expect("read");
    let saved = rows.block_data(&later).expect("read").expect("tail body");
    drop(rows);
    let batch = node.store.batch().expect("batch");
    batch
        .put_block_data(&later, &[0])
        .expect("local read fault");
    batch.commit().expect("fixture commit");
    assert!(matches!(
        node.tail_block_invalid(tip, &later),
        Err(NodeError::TailCorrection { .. })
    ));
    assert!(node.pending_tail_rejection(tip).expect("pending").is_some());
    let batch = node.store.batch().expect("repair batch");
    batch.put_block_data(&later, &saved).expect("repair row");
    batch.commit().expect("repair commit");

    // Supply the earlier checked verdict to the startup publisher. Both local
    // conclusions must survive the single write, not obstruct one another.
    node.recover_startup_tail(tip, earlier_at, &earlier)
        .expect("earlier correction");
    assert_eq!(node.state.tip().id, prefix);
    assert!(
        node.pending_tail_rejection(boundary)
            .expect("no intent")
            .is_none()
    );
    drop(node);
    let reopened = open(Store::open(&file).expect("reopen"), params());
    let rows = reopened.store.read().expect("reader");
    assert_eq!(reopened.state.tip().id, prefix);
    for id in [earlier, later] {
        assert_eq!(
            rows.meta_value(&rejected_key(&id)).expect("stored verdict"),
            Some(vec![1])
        );
    }
}

#[test]
fn invalid_retained_tip_cannot_mine_or_advertise_verified_history() {
    use crate::checkpoints::Checkpoints;

    let (source, mut node, boundary) = fixture(Store::in_memory().expect("receiver"), params());
    let tip = copy_fixture_tail(&source, &mut node, boundary);
    replay_to(&mut node, boundary);
    let head = node.state.tip().id;
    let ts = node.state.tip().timestamp + 120;
    assert!(node.serves_history());
    assert!(node.is_verified(&head));
    let epoch = node.base.expect("base").epoch;
    assert!(node.chain_proof(epoch).is_some());
    assert!(node.snapshot_manifest(epoch, 0).state.is_some());
    assert!(node.block_template([1; 32], ts, vec![]).is_ok());

    let checkpoint = boundary - 1;
    let prefix = node
        .main_id_at(checkpoint - 1)
        .expect("read")
        .expect("prefix");
    node.set_checkpoints(Checkpoints::new(
        [(checkpoint, [8; 32])],
        Default::default(),
    ))
    .expect("checkpoint invalidates the base; new state is not available");
    assert!(node.needs_resync());
    assert_eq!(node.state.tip().id, head, "no replacement was installed");
    assert_eq!(node.main_id_at(tip).expect("index"), Some(head));
    assert!(node.is_verified(&prefix));
    assert!(!node.is_verified(&head));
    assert!(!node.serves_history());
    assert!(node.chain_proof(epoch).is_none());
    assert!(node.snapshot_manifest(epoch, 0).state.is_none());
    assert!(node.snapshot_chunk(epoch, 0).leaves.is_empty());
    assert!(matches!(
        node.block_template([1; 32], ts, vec![]),
        Err(NodeError::BaseDisconnected)
    ));
}

#[test]
fn native_rejection_recovers_mid_epoch_prefix_before_serving() {
    let dir = tempfile::tempdir().expect("directory");
    let file = dir.path().join("native-rejection.redb");
    let (source, mut node, boundary) = fixture(Store::open(&file).expect("store"), params());
    let tip = copy_fixture_tail(&source, &mut node, boundary);
    let base = node.base.expect("snapshot base");
    let rejected = node.main_id_at(boundary).expect("index").expect("block");
    let prefix = boundary - 1;
    replay_to(&mut node, prefix);
    let replay = node.history.state.as_ref().expect("checked prefix");
    let expected = (replay.tip().id, replay.sigma());
    let head = node.state.tip().id;
    let rows = node.store.read().expect("reader");
    let checkpoint = Record::decode(
        &rows
            .meta_value(META_CHECKPOINT)
            .expect("read")
            .expect("checkpoint"),
    )
    .expect("record");
    assert!(checkpoint.height < prefix);
    let saved = rows.block_data(&head).expect("read").expect("tail body");
    drop(rows);
    let batch = node.store.batch().expect("batch");
    batch.put_block_data(&head, &[0]).expect("local fault");
    batch.commit().expect("fixture commit");

    // Exercise corrective publication after a classified verdict, without generating a
    // failing network prefix or changing any consensus proof.
    assert!(matches!(
        node.history_failed(boundary, &rejected),
        Err(NodeError::HistoryCorrection { height, source })
            if height == boundary && matches!(*source, NodeError::Corrupt)
    ));
    assert_eq!(node.state.tip().id, head);
    assert_eq!(
        node.history
            .state
            .as_ref()
            .expect("scratch preserved")
            .sigma(),
        expected.1
    );
    assert_eq!(
        node.pending_native_rejection(tip).expect("intent"),
        Some(NativeRejection {
            base,
            height: boundary,
            id: rejected
        })
    );
    drop(node);
    assert!(matches!(
        try_open(Store::open(&file).expect("reopen"), params()),
        Err(NodeError::Corrupt)
    ));
    let store = Store::open(&file).expect("repair store");
    let batch = store.batch().expect("repair batch");
    batch.put_block_data(&head, &saved).expect("repair row");
    batch.commit().expect("repair commit");

    {
        let reopened = open(store, params());
        assert_eq!((reopened.state.tip().id, reopened.state.sigma()), expected);
        assert_eq!(reopened.base, None);
        assert!(
            reopened
                .pending_native_rejection(prefix)
                .expect("no intent")
                .is_none()
        );
        let rows = reopened.store.read().expect("reader");
        assert_eq!(
            rows.meta_value(META_CHECKPOINT)
                .expect("checkpoint cleared"),
            None
        );
        assert!(
            reopened
                .known_invalid(&rows, &rejected)
                .expect("rejection retained")
        );
    }
    let final_open = open(Store::open(&file).expect("second reopen"), params());
    assert_eq!(
        (final_open.state.tip().id, final_open.state.sigma()),
        expected
    );
}

#[test]
fn repeated_precommit_boundary_error_restores_scratch_cursor_touches_and_validity() {
    let (source, mut node, boundary) = fixture(Store::in_memory().expect("receiver"), params());
    replay_to(&mut node, boundary - 1);
    let id = node.main_id_at(boundary).expect("index").expect("main");
    let original = node
        .store
        .read()
        .expect("read")
        .boundary(boundary)
        .expect("boundary")
        .expect("record");
    let cursor = node.history.at;
    let scratch = scratch_record(&node);
    let touched = node.history.touched.clone();
    assert!(
        !touched.is_empty(),
        "transaction118 contributes staged checkpoint leaves"
    );
    let live_tip = node.state.tip().id;
    let live_sigma = node.state.sigma();
    let checkpoint = node
        .store
        .read()
        .expect("read")
        .meta_value(META_CHECKPOINT)
        .expect("checkpoint");
    assert!(
        checkpoint.is_some(),
        "checkpoint99 was acknowledged before this fault"
    );
    let done = node
        .store
        .read()
        .expect("read")
        .meta_value(META_DONE)
        .expect("done metadata");
    assert_eq!(
        done.as_deref(),
        Some(&[][..]),
        "snapshot resets replay with an empty marker"
    );
    assert_ne!(
        done.as_deref(),
        Some(&[1][..]),
        "replay is unfinished before the fault"
    );
    let batch = node.store.batch().expect("batch");
    batch
        .put_boundary(boundary, b"malformed LOCAL boundary record")
        .expect("local semantic fault");
    batch.commit().expect("healthy backend commit");
    for _ in 0..2 {
        assert!(matches!(node.history_step(1), Err(NodeError::Corrupt)));
        assert_eq!(node.history.at, cursor);
        assert_eq!(
            node.history.state.as_ref().expect("scratch").tip().height,
            cursor
        );
        assert_eq!(scratch_record(&node), scratch);
        assert_eq!(node.history.touched, touched);
        assert!(!node.tree.get(&id).expect("known header").invalid);
        assert_eq!(node.main_id_at(boundary).expect("index"), Some(id));
        assert_eq!(node.state.tip().id, live_tip);
        assert_eq!(node.state.sigma(), live_sigma);
        assert!(node.history.running && !node.history.done && node.history.failed.is_none());
        assert_eq!(
            node.store
                .read()
                .expect("read")
                .meta_value(META_DONE)
                .expect("done metadata"),
            done,
            "failed publication must preserve the exact unfinished marker"
        );
        assert_eq!(
            node.store
                .read()
                .expect("read")
                .meta_value(META_CHECKPOINT)
                .expect("checkpoint"),
            checkpoint
        );
    }
    let batch = node.store.batch().expect("repair batch");
    batch
        .put_boundary(boundary, &original)
        .expect("repair only local record");
    batch.commit().expect("repair");
    assert_eq!(node.history_step(1).expect("valid retry"), 1);
    assert_eq!(node.history.at, boundary);
    assert!(node.history.done && !node.history.running && node.history.failed.is_none());
    assert_eq!(
        node.store
            .read()
            .expect("read")
            .meta_value(META_DONE)
            .expect("done metadata")
            .as_deref(),
        Some(&[1][..]),
        "successful repaired replay publishes completion"
    );
    assert!(!node.tree.get(&id).expect("known").invalid);
    assert_eq!(node.main_id_at(boundary).expect("index"), Some(id));
    assert_eq!(
        node.state.sigma(),
        source.state.sigma_at(boundary).expect("source sigma")
    );
}

#[test]
fn checkpoint_ack_contains_prior_and_current_touches_and_survives_restart() {
    let directory = tempfile::tempdir().expect("temporary fixture");
    let path = directory.path().join("replay.redb");
    let (_, mut node, _) = fixture(Store::open(&path).expect("receiver"), params());
    replay_to(&mut node, 98);
    assert!(
        !node.history.touched.is_empty(),
        "transaction98 is pending checkpoint"
    );
    assert_eq!(node.history_step(1).expect("checkpoint99"), 1);
    assert!(node.history.touched.is_empty());
    let expected = scratch_record(&node);
    let rows = node.store.read().expect("read");
    let raw = rows
        .meta_value(META_CHECKPOINT)
        .expect("checkpoint")
        .expect("record");
    let record = Record::decode(&raw).expect("record");
    assert_eq!(record.height, 99);
    let count = record.parts.sigma.nf_count;
    assert!(
        count >= 5,
        "both checkpoint-adjacent transactions contribute leaves"
    );
    let leaves: Vec<_> = rows
        .history_leaves(count)
        .expect("stored leaves")
        .iter()
        .map(|bytes| NfLeaf::decode(bytes).expect("leaf"))
        .collect();
    assert_eq!(u64::try_from(leaves.len()).expect("count"), count);
    assert_eq!(
        NullifierTree::from_leaves(&PoseidonCrypto, leaves)
            .expect("complete leaf set")
            .root(),
        record.parts.sigma.nf_root
    );
    drop(rows);
    drop(node);
    let mut node = open(Store::open(&path).expect("restart"), params());
    assert_eq!(
        node.history.at, 99,
        "checkpoint must not fall back to genesis"
    );
    assert_eq!(scratch_record(&node), expected);
    replay_to(&mut node, 118);
    assert_eq!(node.history_step(1).expect("base completion"), 1);
    assert!(node.history.done && node.history.failed.is_none());
}

#[test]
fn genuine_header_bound_native_fee_failure_still_marks_the_replayed_block_invalid() {
    let mut other = params();
    other.fee_tiers[3] -= 1;
    let (source, mut node, _) = fixture(Store::in_memory().expect("receiver"), other);
    replay_to(&mut node, 97);
    let id = node.main_id_at(98).expect("index").expect("main");
    let (header, body) = source.block_data(&id).expect("read").expect("body");
    assert_eq!(
        ids::tx_root(&body),
        header.tx_root,
        "not an unbound peer payload"
    );
    assert_eq!(body.txs[0].fee_tier, 3);
    assert_eq!(
        node.history_step(1)
            .expect("objective native invalidity path"),
        0
    );
    assert_eq!(node.history.failed, Some(98));
    assert!(node.tree.get(&id).expect("known invalid").invalid);
    assert!(!node.is_main(&id).expect("membership"));
    assert_eq!(node.state().tip().height, 97);
    assert!(node.base().is_none());
    assert!(
        node.serves_history(),
        "the corrected checked prefix is ready without a reopen"
    );
}
