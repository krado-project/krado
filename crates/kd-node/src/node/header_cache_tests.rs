//! Cache/lookup regressions. Consensus fixtures use the existing development verifier and
//! zero PoW; the long-header fixture tests storage/cache shape, not header validity or proofs.

use std::collections::HashMap;

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_core::ids;
use kd_core::types::{BlockBody, Header, Witness};
use kd_storage::{BlockMeta, Store, StoreError};
use ruint::aliases::U256;

use super::header_cache::{HeaderReadView, HeaderRows};
use super::{NodeCore, NodeError, PowHasher, PowUnavailable, RestoreStep, restore_trial_steps};
use crate::backend::DevMockVerifier;
use crate::chain::{BlockId, ChainError};
use crate::checkpoints::Checkpoints;

#[derive(Debug)]
struct ZeroPow;
impl PowHasher for ZeroPow {
    fn pow_hash(&self, _: &[u8; 32], _: &[u8]) -> Result<[u8; 32], PowUnavailable> {
        Ok([0; 32])
    }
}
type Core = NodeCore<PoseidonCrypto, DevMockVerifier, ZeroPow>;

fn try_open(store: Store) -> Result<Core, NodeError> {
    let params = Params {
        genesis_time: 1_800_000_000,
        ..Params::devnet()
    };
    NodeCore::open(
        params,
        PoseidonCrypto,
        DevMockVerifier::new(),
        ZeroPow,
        store,
        [9; 32],
    )
}

fn open(store: Store) -> Core {
    let mut node = try_open(store).expect("node");
    node.set_clock(|| 4_000_000_000);
    node
}

fn mine(node: &mut Core, payee: u8) -> (Header, BlockBody, Vec<Witness>) {
    let timestamp = node.state().tip().timestamp + 120;
    let block = node
        .block_template([payee; 32], timestamp, vec![payee])
        .expect("template");
    node.submit_block(block.0.clone(), block.1.clone(), block.2.clone())
        .expect("block");
    block
}

fn extend(node: &mut Core, height: u64) {
    while node.state().tip().height < height {
        mine(node, 1);
    }
}

#[test]
fn trial_restoration_stops_at_each_failed_step() {
    let (a, b, c, d) = ([1; 32], [2; 32], [3; 32], [4; 32]);
    let expected = [
        RestoreStep::Disconnect(b),
        RestoreStep::Disconnect(a),
        RestoreStep::Connect(c),
        RestoreStep::Connect(d),
    ];
    for stop_at in 0..=expected.len() {
        let mut visited = Vec::new();
        let result = restore_trial_steps(&[a, b], &[d, c], |step| {
            let stop = visited.len() == stop_at;
            visited.push(step);
            if stop {
                Err(NodeError::Corrupt)
            } else {
                Ok(())
            }
        });
        assert_eq!(visited, expected[..(stop_at + 1).min(expected.len())]);
        assert_eq!(result.is_err(), stop_at < expected.len());
    }
}

#[test]
fn missing_undo_is_rebuilt_without_publishing_a_shorter_chain() {
    let mut node = open(Store::in_memory().expect("store"));
    extend(&mut node, 8);
    let tip = node.state().tip().id;
    let undo_ids: Vec<_> = (6..=8)
        .rev()
        .map(|h| node.main_id_at(h).expect("main row").expect("block id"))
        .collect();
    node.undo.clear();
    node.ensure_reorg_undo(5, &undo_ids).expect("rebuild undo");
    assert_eq!(node.state().tip().id, tip);
    assert_eq!(node.main_id_at(8).expect("tip row"), Some(tip));
    assert!(undo_ids.iter().all(|id| node.undo.contains_key(id)));
}

#[test]
fn a_committed_disconnect_updates_exactly_the_canonical_tip() {
    let mut node = open(Store::in_memory().expect("store"));
    let (parent, _, _) = mine(&mut node, 1);
    let (tip, _, _) = mine(&mut node, 2);
    let parent = ids::block_id(&parent);
    let tip = ids::block_id(&tip);
    assert_eq!(node.main_id_at(2).expect("tip row"), Some(tip));
    assert!(
        node.disconnect(&tip)
            .expect("disconnect checked tip")
            .is_empty()
    );
    assert_eq!(node.state().tip().id, parent);
    assert_eq!(node.main_id_at(1).expect("parent row"), Some(parent));
    assert_eq!(node.main_id_at(2).expect("removed tip row"), None);
}

#[test]
fn retained_candidate_can_retry_after_the_local_checker_recovers() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    #[derive(Debug, Default)]
    struct LocalChecker(AtomicUsize);
    impl PowHasher for LocalChecker {
        fn pow_hash(&self, _: &[u8; 32], _: &[u8]) -> Result<[u8; 32], PowUnavailable> {
            match self.0.fetch_add(1, Ordering::SeqCst) {
                1 => Err(PowUnavailable),
                _ => Ok([0; 32]),
            }
        }
    }
    let mut node = NodeCore::open(
        Params {
            genesis_time: 1_800_000_000,
            ..Params::devnet()
        },
        PoseidonCrypto,
        DevMockVerifier::new(),
        LocalChecker::default(),
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("node");
    node.set_clock(|| 4_000_000_000);
    let timestamp = node.state().tip().timestamp + 120;
    let (header, body, witnesses) = node
        .block_template([7; 32], timestamp, vec![7])
        .expect("candidate");
    let id = ids::block_id(&header);
    node.pow.0.store(0, Ordering::SeqCst);
    assert!(matches!(
        node.submit_block(header.clone(), body.clone(), witnesses.clone()),
        Err(NodeError::PowUnavailable(_))
    ));
    assert!(node.tree.get(&id).is_some());
    assert_ne!(node.state().tip().id, id);
    node.retained_fork_retry
        .as_mut()
        .expect("retry recorded")
        .after = Instant::now() + Duration::from_secs(60);
    assert!(matches!(
        node.submit_block(header.clone(), body.clone(), witnesses.clone()),
        Err(NodeError::Duplicate)
    ));
    node.retained_fork_retry
        .as_mut()
        .expect("retry still pending")
        .after = Instant::now();
    node.submit_block(header, body, witnesses)
        .expect("retained candidate adopted");
    assert_eq!(node.state().tip().id, id);
    assert!(node.retained_fork_retry.is_none());
}

#[test]
fn trial_connection_keeps_undo_until_retention_runs_on_the_settled_tip() {
    let mut node = open(Store::in_memory().expect("store"));
    extend(&mut node, 3);
    let old = node.main_id_at(1).expect("index").expect("first block");
    let tip = node.state().tip().id;
    node.undo_horizon = 1;
    assert!(node.undo.contains_key(&old));
    node.disconnect(&tip).expect("detach for trial");
    node.connect(&tip).expect("trial reconnect");
    assert!(node.undo.contains_key(&old));
    node.prune_settled_tip();
    assert!(!node.undo.contains_key(&old));
    assert!(node.undo.contains_key(&tip));
}

#[test]
fn staged_snapshot_must_still_improve_checked_live_work() {
    // Start at the staging root, so no preceding headers are absent from its tree.
    let mut node = open(Store::in_memory().expect("store"));
    node.begin_header_sync(false).expect("ordinary staging");
    assert!(!node.snapshot_work_improves(node.header_sync().expect("sync")));

    let timestamp = node.state().tip().timestamp + 120;
    let header = node
        .block_template([7; 32], timestamp, vec![7])
        .expect("next header")
        .0;
    let (_, jobs) = node
        .sync_header_jobs(std::slice::from_ref(&header))
        .expect("stage checks");
    let works: Vec<_> = jobs
        .iter()
        .map(|job| {
            assert!(job.check(&ZeroPow).expect("fixture PoW"));
            job.work()
        })
        .collect();
    assert_eq!(node.sync_add_headers(&[header], &works).added, 1);
    assert!(node.snapshot_work_improves(node.header_sync().expect("sync")));

    // Independently checking a live block can close the work gap while staging is open.
    mine(&mut node, 8);
    assert!(
        !node
            .header_sync()
            .is_some_and(|sync| node.snapshot_work_improves(sync))
    );
}

#[test]
fn checkpoint_membership_failures_propagate_after_hot_reads_and_cached_econ() {
    for corrupt in [false, true] {
        for with_attach in [false, true] {
            let mut node = open(Store::in_memory().expect("store"));
            let mut branch = open(Store::in_memory().expect("branch"));
            for _ in 0..2 {
                let block = mine(&mut node, 1);
                branch
                    .submit_block(block.0, block.1, block.2)
                    .expect("common prefix");
            }
            let checkpoint = node.main_id_at(1).expect("index").expect("main");
            node.set_checkpoints(Checkpoints::new([(1, checkpoint)], U256::ZERO))
                .expect("matching checkpoint");
            let attach = mine(&mut branch, 2).0;
            let next = mine(&mut branch, 2).0;
            let (attached, candidate) = if with_attach {
                (vec![attach.clone()], next)
            } else {
                (Vec::new(), attach.clone())
            };
            let cached_id = attached.last().map_or(node.state().tip().id, ids::block_id);
            let econ = branch
                .econ_at(&cached_id, false)
                .expect("read")
                .expect("econ");
            node.cache_econ(cached_id, econ);
            let before = node.tree.get(&node.tree.best()).expect("best").clone();
            let count = node.tree.len();
            // This injection does not affect header(), main(), or the hot MTP ancestors.
            // Cached Econ avoids econ_at's own membership check: the first failed call is
            // checkpoint_check's actual main-branch test, after both earlier preflights.
            node.test_main_membership_failure(corrupt);
            let error = node
                .header_jobs(&attached, &[candidate])
                .expect_err("local failure");
            assert_eq!(error.0, 0);
            if corrupt {
                assert!(matches!(error.1, NodeError::Corrupt));
            } else {
                assert!(matches!(error.1, NodeError::Store(StoreError::Db(_))));
            }
            assert_eq!(node.test_header_read_failures(), 1);
            assert_eq!(node.tree.len(), count, "no header/PoW job was committed");
            assert_eq!(node.tree.get(&node.tree.best()), Some(&before));
            assert!(!before.invalid && !before.refused);
            assert!(!node.has_block(&ids::block_id(&attach)));
        }
    }
}

#[test]
fn checkpoint_attach_defers_only_mismatch_and_never_below_checkpoint() {
    let mut node = open(Store::in_memory().expect("store"));
    let mut branch = open(Store::in_memory().expect("branch"));
    for _ in 0..2 {
        let block = mine(&mut node, 1);
        branch
            .submit_block(block.0, block.1, block.2)
            .expect("prefix");
    }
    let attach = mine(&mut branch, 2).0;
    let next = mine(&mut branch, 2).0;
    node.set_checkpoints(Checkpoints::new([(3, [0x55; 32])], U256::ZERO))
        .expect("future checkpoint");
    let econ = branch
        .econ_at(&ids::block_id(&attach), false)
        .expect("read")
        .expect("econ");
    node.cache_econ(ids::block_id(&attach), econ);
    node.cache_econ(node.state().tip().id, node.state().econ().clone());
    node.test_main_membership_failure(false);
    assert_eq!(
        node.header_jobs(std::slice::from_ref(&attach), &[next])
            .expect("deferred attach mismatch")
            .len(),
        1
    );
    assert!(matches!(
        node.header_jobs(&[], &[attach]),
        Err((0, NodeError::BadHeader(super::CHECKPOINT_REASON)))
    ));
    assert_eq!(
        node.test_header_read_failures(),
        0,
        "the mismatch check precedes membership I/O"
    );
    node.test_clear_header_read_failure();

    let checkpoint = node.state().tip().id;
    node.set_checkpoints(Checkpoints::new([(2, checkpoint)], U256::ZERO))
        .expect("passed checkpoint");
    let mut fork = open(Store::in_memory().expect("fork"));
    let old = mine(&mut fork, 3).0;
    let child = mine(&mut fork, 3).0;
    node.cache_econ(
        ids::block_id(&old),
        fork.econ_at(&ids::block_id(&old), false)
            .expect("read")
            .expect("econ"),
    );
    assert!(matches!(
        node.header_jobs(&[old], &[child]),
        Err((0, NodeError::BelowCheckpoint))
    ));
}

#[test]
fn required_sync_main_prefix_hole_is_local_corruption_but_absent_queries_stay_none() {
    let mut node = open(Store::in_memory().expect("store"));
    let height = node.undo_horizon + 5;
    extend(&mut node, height);
    assert!(node.sync_header_at(1).expect("inactive").is_none());
    node.begin_header_sync(false).expect("start sync");
    assert!(node.header_sync().expect("sync").root_height() >= 1);
    assert!(
        node.sync_header_at(height + 1)
            .expect("outside best path")
            .is_none()
    );
    let cold = node.main_id_at(1).expect("index").expect("main");
    assert!(!node.headers.contains_key(&cold));
    assert_eq!(
        ids::block_id(&node.sync_header_at(1).expect("read").expect("required")),
        cold
    );
    let batch = node.store.batch().expect("batch");
    batch.unset_main(1).expect("remove mandatory index row");
    batch.commit().expect("commit");
    assert!(matches!(node.sync_header_at(1), Err(NodeError::Corrupt)));
    assert!(
        node.sync_header_at(0)
            .expect("genesis unaffected")
            .is_some()
    );
    node.end_header_sync();
    assert!(node.sync_header_at(1).expect("inactive again").is_none());
}

#[test]
fn decoded_main_suffix_is_bounded_and_cold_headers_survive_restart() {
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("node.redb");
    let mut node = open(Store::open(&path).expect("store"));
    let height = node.undo_horizon + 9;
    extend(&mut node, height);
    let old = node.main_id_at(1).expect("read").expect("main");
    let expected = node.header(&old).expect("read").expect("cold header");
    assert!(!node.headers.contains_key(&old));
    assert!(node.main_headers.len() as u64 <= node.undo_horizon + 2);
    assert_eq!(
        node.tree.len() as u64,
        height + 1,
        "full fork facts intentionally remain"
    );
    let served = node
        .headers_after(&[old], &[0; 32], 3)
        .expect("historical serving");
    assert_eq!(served.len(), 3);
    assert_eq!(served[0].height, 2);
    drop(node);
    let node = open(Store::open(&path).expect("restart"));
    assert!(!node.headers.contains_key(&old));
    assert!(node.main_headers.len() as u64 <= node.undo_horizon + 2);
    assert_eq!(node.header(&old).expect("read"), Some(expected));
    assert!(node.is_main(&old).expect("membership"));
}

#[test]
fn missing_corrupt_and_wrong_id_cold_rows_are_local_errors_not_absence() {
    let mut node = open(Store::in_memory().expect("store"));
    let height = node.undo_horizon + 3;
    extend(&mut node, height);
    let id = node.main_id_at(1).expect("read").expect("main");
    assert!(!node.headers.contains_key(&id));
    let rows = node.store.read().expect("read");
    let original = rows.header(&id).expect("header").expect("bytes");
    let metadata = rows.meta(&id).expect("meta").expect("stored");
    drop(rows);
    for bytes in [Vec::new(), original[..original.len() - 1].to_vec()] {
        let batch = node.store.batch().expect("batch");
        batch
            .put_header(&id, &bytes, &metadata)
            .expect("corrupt row");
        batch.commit().expect("commit");
        assert!(matches!(node.header(&id), Err(NodeError::Corrupt)));
    }
    let mut wrong = Header::decode(&original).expect("canonical");
    wrong.nonce = wrong.nonce.wrapping_add(1);
    let batch = node.store.batch().expect("batch");
    batch
        .put_header(&id, &wrong.encode(), &metadata)
        .expect("wrong ID");
    batch.commit().expect("commit");
    assert!(matches!(node.header(&id), Err(NodeError::Corrupt)));
    let batch = node.store.batch().expect("batch");
    batch.delete_block(1, &id).expect("missing row");
    batch.commit().expect("commit");
    assert!(matches!(node.header(&id), Err(NodeError::Corrupt)));
    assert!(node.header(&[0xee; 32]).expect("true absence").is_none());
    // The encoded ID can be correct while local graph/index height metadata is wrong.
    let mut wrong_height = Header::decode(&original).expect("original");
    wrong_height.height = 2;
    let other = ids::block_id(&wrong_height);
    node.tree
        .insert(other, wrong_height.prev_id, 1, U256::from(1u8))
        .expect("inconsistent local facts fixture");
    let batch = node.store.batch().expect("batch");
    batch
        .put_header(&other, &wrong_height.encode(), &metadata)
        .expect("wrong height row");
    batch.set_main(1, &other).expect("index at original height");
    batch.commit().expect("commit");
    assert!(matches!(node.header(&other), Err(NodeError::Corrupt)));
}

#[derive(Debug)]
struct FailedRows;
impl HeaderRows for FailedRows {
    fn main_at(&self, _: u64) -> kd_storage::Result<Option<BlockId>> {
        Err(StoreError::Db("injected index read".into()))
    }
    fn header(&self, _: &BlockId) -> kd_storage::Result<Option<Vec<u8>>> {
        panic!("must stop at first I/O error")
    }
}

#[test]
fn coherent_view_propagates_io_and_keeps_the_observed_main_snapshot() {
    let mut node = open(Store::in_memory().expect("store"));
    mine(&mut node, 1);
    let id = node.main_id_at(1).expect("read").expect("main");
    node.headers.remove(&id);
    node.main_headers.remove(&1);
    let view = HeaderReadView::new(&FailedRows, &node.tree, &node.headers);
    assert!(
        matches!(view.header(&id), Err(NodeError::Store(StoreError::Db(ref text))) if text=="injected index read")
    );
    let snapshot = node.store.read().expect("snapshot");
    let batch = node.store.batch().expect("batch");
    batch.unset_main(1).expect("change current index");
    batch.commit().expect("commit");
    assert!(
        node.headers_in(&snapshot)
            .main(1)
            .expect("old coherent branch")
            .is_some()
    );
    assert!(
        matches!(node.header(&id), Err(NodeError::Corrupt)),
        "known side payload must not be silently recovered from an old disk row"
    );
}

#[test]
fn retained_side_ancestor_remains_available_after_its_disk_header_is_swept() {
    let mut node = open(Store::in_memory().expect("store"));
    mine(&mut node, 1);
    mine(&mut node, 1);
    let mut side = open(Store::in_memory().expect("side store"));
    let first = mine(&mut side, 2);
    let second = mine(&mut side, 2);
    let ancestor = ids::block_id(&first.0);
    let child = ids::block_id(&second.0);
    node.submit_block(first.0.clone(), first.1, first.2)
        .expect("side ancestor");
    node.submit_block(second.0, second.1, second.2)
        .expect("young side child");
    let height = node.undo_horizon + 2;
    extend(&mut node, height);
    node.sweep_side_blocks(height, 1000).expect("sweep");
    assert!(node.tree.get(&child).is_some());
    assert!(
        node.store
            .read()
            .expect("read")
            .header(&ancestor)
            .expect("header")
            .is_none()
    );
    assert_eq!(
        node.header(&ancestor).expect("retained side"),
        Some(first.0)
    );
}

#[test]
fn old_history_correction_promotes_cold_main_headers_before_they_become_side() {
    let mut node = open(Store::in_memory().expect("store"));
    let height = node.undo_horizon + 4;
    extend(&mut node, height);
    let id = node.main_id_at(1).expect("read").expect("main");
    let header = node.header(&id).expect("read").expect("cold");
    assert!(!node.headers.contains_key(&id));
    node.set_checkpoints(Checkpoints::new([(1, [0x55; 32])], U256::ZERO))
        .expect("corrective rollback");
    assert_eq!(node.state().tip().height, 0);
    assert!(!node.is_main(&id).expect("membership"));
    assert_eq!(
        node.header(&id).expect("known invalid side"),
        Some(header.clone())
    );
    let mut child = header;
    child.height = 2;
    child.prev_id = id;
    assert!(matches!(
        node.header_jobs(&[], &[child]),
        Err((0, NodeError::Chain(ChainError::InvalidParent)))
    ));
    assert_eq!(node.main_headers.len(), 1);
}

#[test]
fn long_stored_header_model_keeps_only_r_plus_genesis_and_preserves_cold_seed_ids() {
    let mut node = open(Store::in_memory().expect("store"));
    let genesis = node.tree.genesis();
    let mut previous = genesis;
    let template = node.header(&genesis).expect("read").expect("genesis");
    let batch = node.store.batch().expect("batch");
    let mut ids = HashMap::new();
    ids.insert(0, genesis);
    for height in 1..=5000 {
        let mut header = template.clone();
        header.height = height;
        header.prev_id = previous;
        header.timestamp += height * 120;
        header.nonce = height;
        let id = ids::block_id(&header);
        node.tree
            .insert(id, previous, height, U256::from(1u8))
            .expect("graph facts");
        batch
            .put_header(
                &id,
                &header.encode(),
                &BlockMeta {
                    height,
                    cumulative_work: [0; 32],
                    status: 0,
                },
            )
            .expect("model row");
        batch.set_main(height, &id).expect("model main");
        ids.insert(height, id);
        previous = id;
    }
    batch.commit().expect("commit");
    let rows = node.store.read().expect("read");
    let cache = node
        .prepare_main_cache(&rows, 5000)
        .expect("bounded suffix");
    drop(rows);
    node.apply_main_cache(cache, Vec::new());
    assert!(node.headers.len() as u64 <= node.undo_horizon + 2);
    assert_eq!(node.main_headers.len(), node.headers.len());
    assert_eq!(
        node.tree.len(),
        5001,
        "this step does not compact the full graph"
    );
    for height in [2112, 2113, 4160, 4161, 5001] {
        let parent = ids[&(height - 1)];
        let seed = kd_pow::seed_height(height);
        assert_eq!(node.seed_id(height, &parent), Some(ids[&seed]));
        assert!(
            node.header(&ids[&seed])
                .expect("cold main seed header")
                .is_some()
        );
    }
    let mut parent = ids[&2047];
    let mut side_seed = None;
    for height in 2048..=2112 {
        let mut header = template.clone();
        header.height = height;
        header.prev_id = parent;
        header.nonce = height + 10000;
        let id = ids::block_id(&header);
        node.tree
            .insert(id, parent, height, U256::from(1u8))
            .expect("side facts");
        if height == 2048 {
            side_seed = Some(id);
        }
        node.headers.insert(id, header);
        parent = id;
    }
    assert_eq!(
        node.seed_id(2113, &parent),
        side_seed,
        "RandomX follows the side ancestry, not main_at(seed height)"
    );
    assert_ne!(side_seed, Some(ids[&2048]));
}

#[test]
fn failed_cold_side_promotion_leaves_state_and_both_cache_indexes_unchanged() {
    let mut node = open(Store::in_memory().expect("store"));
    let height = node.undo_horizon + 3;
    extend(&mut node, height);
    let id = node.main_id_at(1).expect("read").expect("main");
    assert!(!node.headers.contains_key(&id));
    let rows = node.store.read().expect("read");
    let meta = rows.meta(&id).expect("meta").expect("record");
    assert!(rows.block_data(&id).expect("body").is_some());
    drop(rows);
    let batch = node.store.batch().expect("batch");
    batch
        .put_header(&id, b"invalid header bytes", &meta)
        .expect("corrupt header only");
    batch.commit().expect("commit");
    let tip = node.state().tip().id;
    let decoded = node.headers.clone();
    let hot = node.main_headers.clone();
    assert!(matches!(node.rebuild_to(0), Err(NodeError::Corrupt)));
    assert_eq!(node.state().tip().id, tip);
    assert_eq!(
        node.headers, decoded,
        "no premature main-to-side cache promotion"
    );
    assert_eq!(node.main_headers, hot);
}

#[test]
fn old_canonical_template_context_is_bounded_and_matches_the_recent_check() {
    let dir = tempfile::tempdir().expect("fixture directory");
    let file = dir.path().join("historic-template.db");
    let mut node = open(Store::open(&file).expect("store"));
    extend(&mut node, 96);
    let leaves = node.state().leaf_count(0).expect("complete epoch");
    let mut proof = kd_core::types::EpochProof {
        epoch: 0,
        n_leaves: leaves,
        payees: vec![[3; 32]; kd_consensus::payee::payee_count(leaves)],
        proof: kd_core::types::Proof {
            system_id: kd_consensus::state::EPOCH_SYSTEM_ID,
            bytes: Vec::new(),
        },
    };
    let statement = node
        .state()
        .chain_statement_for(node.crypto(), &proof)
        .expect("statement");
    proof.proof.bytes = DevMockVerifier::new().epoch_proof_bytes(&statement);
    node.submit_epoch_proof(proof).expect("pending claim proof");
    let timestamp = node.state().tip().timestamp + 120;
    let header = node
        .block_template([9; 32], timestamp, vec![1])
        .expect("candidate")
        .0;
    let expected = node.check_template_header(&header).expect("recent context");
    assert_eq!(expected.claims, 1);
    let tip = node.state().tip().height + node.undo_horizon + 4;
    extend(&mut node, tip);
    let before = node.state().tip().id;
    assert!(matches!(
        node.check_template_header(&header),
        Err(NodeError::NoHeaderState)
    ));
    let rows = node.store.read().expect("first batch");
    assert!(
        rows.meta_value("historic-template:64")
            .expect("cursor fact")
            .is_some()
    );
    assert!(
        rows.meta_value("historic-template:96")
            .expect("not yet indexed")
            .is_none()
    );
    let mut stale_checkpoint = rows
        .meta_value("historic-template-cursor-v1")
        .expect("checkpoint metadata")
        .expect("first batch persisted its checkpoint");
    drop(rows);
    drop(node);
    let mut node = open(Store::open(&file).expect("reopen during index warmup"));
    assert!(node.historic_templates.is_none());
    let got = node
        .check_template_header(&header)
        .expect("historical context resumes from the first checked batch");
    assert_eq!(
        (
            got.miner_total,
            got.claims,
            got.d_main,
            got.target,
            got.seed
        ),
        (
            expected.miner_total,
            expected.claims,
            expected.d_main,
            expected.target,
            expected.seed
        )
    );
    assert_eq!(node.state().tip().id, before);
    let mut bad = header.clone();
    bad.weight = u64::MAX;
    assert!(matches!(
        node.check_template_header(&bad),
        Err(NodeError::BadHeader("economic header rule"))
    ));
    drop(node);

    let mut node = open(Store::open(&file).expect("reopen"));
    assert!(node.historic_templates.is_none());
    let got = node
        .check_template_header(&header)
        .expect("persistent checked context");
    assert_eq!(got.miner_total, expected.miner_total);
    assert_eq!(got.seed, expected.seed);
    assert!(
        node.historic_templates.is_none(),
        "no new replay on a cache hit"
    );

    // A checkpoint at the right height but on another branch cannot skip the replay.
    stale_checkpoint[8..40].fill(42);
    let batch = node.store.batch().expect("foreign cursor fixture");
    batch
        .put_meta_value("historic-template-cursor-v1", &stale_checkpoint)
        .expect("replace cursor");
    batch
        .delete_meta_value("historic-template:96")
        .expect("remove cache hit");
    batch.commit().expect("commit foreign cursor fixture");
    assert!(matches!(
        node.check_template_header(&header),
        Err(NodeError::NoHeaderState)
    ));
    assert_eq!(
        node.check_template_header(&header)
            .expect("replayed valid branch")
            .miner_total,
        expected.miner_total
    );
}

#[test]
fn late_detached_body_error_aborts_the_complete_rewind_batch() {
    let dir = tempfile::tempdir().expect("fixture directory");
    let path = dir.path().join("rewind.db");
    let mut node = open(Store::open(&path).expect("store"));
    extend(&mut node, 6);
    let tip = node.state().tip().id;
    let rows = node.store.read().expect("read");
    let prefix = rows.main_at(1).expect("index").expect("prefix");
    let oldest = rows.main_at(2).expect("index").expect("detached block");
    let original = rows.block_data(&oldest).expect("read").expect("body");
    let tip_sigma = rows.sigma(6).expect("sigma");
    let work = rows.work_index().expect("work index");
    drop(rows);
    let cache = node.main_headers.clone();
    let batch = node.store.batch().expect("batch");
    batch.put_block_data(&oldest, &[0]).expect("bad local row");
    batch.commit().expect("commit local fault");

    // The descending write loop has already staged detachments for heights 6..3.
    assert!(matches!(node.rebuild_to(1), Err(NodeError::Corrupt)));
    assert_eq!(node.state().tip().id, tip);
    assert_eq!(node.main_headers, cache);
    let rows = node.store.read().expect("read after failure");
    assert_eq!(rows.main_tip_height().expect("main tip height"), Some(6));
    assert_eq!(rows.main_at(6).expect("tip index"), Some(tip));
    assert_eq!(rows.sigma(6).expect("tip sigma"), tip_sigma);
    assert_eq!(rows.work_index().expect("work index"), work);
    drop(rows);

    let batch = node.store.batch().expect("batch");
    batch
        .put_block_data(&oldest, &original)
        .expect("repair row");
    batch.commit().expect("commit repair");
    node.rebuild_to(1).expect("retry rewind");
    assert_eq!(node.state().tip().id, prefix);
    drop(node);
    let reopened = open(Store::open(&path).expect("reopen"));
    assert_eq!(reopened.state().tip().id, prefix);
    assert_eq!(reopened.main_id_at(2).expect("removed main index"), None);
}

#[test]
fn recorded_tail_rejection_recovers_before_the_tip_is_served() {
    let dir = tempfile::tempdir().expect("fixture directory");
    let file = dir.path().join("tail-rejection.redb");
    let mut node = open(Store::open(&file).expect("store"));
    extend(&mut node, 6);
    let live = node.state().tip().id;
    let id_at = |height| node.main_id_at(height).expect("index").expect("main");
    let prefix = id_at(1);
    let rejected = id_at(2);
    let damaged = id_at(4);
    let rows = node.store.read().expect("reader");
    let saved = rows.block_data(&damaged).expect("read").expect("body");
    drop(rows);
    let batch = node.store.batch().expect("batch");
    batch.put_block_data(&damaged, &[0]).expect("local fault");
    batch.commit().expect("fixture row");

    // Model an already verified verdict, then fail the corrective batch on local I/O data.
    // No peer or proof construction is needed to exercise the durable handoff.
    assert!(matches!(
        node.tail_block_invalid(2, &rejected),
        Err(NodeError::TailCorrection { height: 2, source }) if matches!(*source, NodeError::Corrupt)
    ));
    let intent = node
        .pending_tail_rejection(6)
        .expect("intent")
        .expect("recorded");
    assert_eq!((intent.height, intent.id), (2, rejected));
    assert_eq!(node.state().tip().id, live);
    assert_eq!(node.main_id_at(6).expect("uncorrected tip"), Some(live));
    drop(node);

    // Startup cannot publish the old tip while the corrective input is still unreadable.
    assert!(matches!(
        try_open(Store::open(&file).expect("reopen")),
        Err(NodeError::Corrupt)
    ));
    let store = Store::open(&file).expect("repair store");
    let batch = store.batch().expect("repair batch");
    batch.put_block_data(&damaged, &saved).expect("repair row");
    batch.commit().expect("repair commit");
    let recovered = open(store);
    assert_eq!(recovered.state().tip().id, prefix);
    assert!(
        recovered
            .pending_tail_rejection(1)
            .expect("intent cleared")
            .is_none()
    );
    let rows = recovered.store.read().expect("corrected reader");
    assert!(
        recovered
            .known_invalid(&rows, &rejected)
            .expect("rejection retained")
    );
    drop(rows);
    drop(recovered);
    let reopened = open(Store::open(&file).expect("second reopen"));
    assert_eq!(reopened.state().tip().id, prefix);
    let rows = reopened.store.read().expect("read rejection");
    assert!(
        reopened
            .known_invalid(&rows, &rejected)
            .expect("durable rejection")
    );
}

#[test]
fn forced_cold_snapshot_sync_and_state_only_restart_keep_historical_headers() {
    use super::SnapshotData;
    use super::boundary::parts_of;
    use kd_consensus::imt::NfLeaf;
    use kd_consensus::payee::payee_count;
    use kd_consensus::state::EPOCH_SYSTEM_ID;
    use kd_core::types::{EpochProof, Proof};

    let mut source = open(Store::in_memory().expect("source store"));
    let height = source.undo_horizon + 80;
    extend(&mut source, height);
    let leaves = source.state().leaf_count(0).expect("complete epoch");
    let mut proof = EpochProof {
        epoch: 0,
        n_leaves: leaves,
        payees: vec![[3; 32]; payee_count(leaves)],
        proof: Proof {
            system_id: EPOCH_SYSTEM_ID,
            bytes: Vec::new(),
        },
    };
    let statement = source
        .state()
        .chain_statement_for(source.crypto(), &proof)
        .expect("statement");
    proof.proof.bytes = DevMockVerifier::new().epoch_proof_bytes(&statement);
    source
        .submit_epoch_proof(proof.clone())
        .expect("pending proof");
    mine(&mut source, 1);
    let boundary = source.state().params().epoch_len - 1;
    let boundary_id = source.main_id_at(boundary).expect("read").expect("main");
    assert!(!source.headers.contains_key(&boundary_id));
    let genesis = source.tree.genesis();
    let chain = source
        .headers_after(&[genesis], &[0; 32], 2000)
        .expect("cold serving");
    let directory = tempfile::tempdir().expect("directory");
    let path = directory.path().join("state-only.redb");
    let mut receiver = open(Store::open(&path).expect("receiver store"));
    receiver
        .begin_header_sync(true)
        .expect("start from genesis");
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
    assert_eq!(
        receiver.header_sync().expect("sync").len(),
        chain.len(),
        "logical full sync is not truncated to the decoded cache"
    );
    let manifest = source.snapshot_manifest(0, 0);
    let parts = parts_of(
        manifest.state.as_ref().expect("state"),
        manifest.chunk_roots.clone(),
    )
    .expect("parts");
    let mut nullifiers = Vec::new();
    for index in 0..manifest.n_chunks {
        let chunk = source.snapshot_chunk(0, index);
        nullifiers.extend(chunk.leaves.iter().map(|leaf| NfLeaf {
            value: leaf.value,
            next: leaf.next,
        }));
    }
    let count = source.state().params().anchor_window.min(boundary);
    let first = source
        .main_id_at(boundary - count)
        .expect("read")
        .expect("main");
    let sigmas = source
        .state_fields(&first, usize::try_from(count).expect("small"))
        .expect("cold fields");
    receiver
        .install_snapshot(SnapshotData {
            epoch: 0,
            proof,
            parts,
            leaves: nullifiers,
            sigmas,
        })
        .expect("snapshot");
    receiver.set_state_only(true);
    for header in chain.iter().filter(|header| header.height > boundary) {
        let id = ids::block_id(header);
        let (header, body) = source.block_data(&id).expect("read").expect("body");
        receiver
            .submit_block(header, body, Vec::new())
            .expect("tail");
    }
    let old = source.main_id_at(1).expect("read").expect("main");
    assert!(!receiver.headers.contains_key(&old));
    assert!(
        receiver
            .header(&old)
            .expect("cold historical header")
            .is_some()
    );
    assert!(
        receiver
            .store
            .read()
            .expect("read")
            .block_data(&old)
            .expect("body")
            .is_none(),
        "state-only still prunes bodies, never headers"
    );
    drop(receiver);
    let mut receiver = open(Store::open(&path).expect("restart"));
    assert!(!receiver.headers.contains_key(&old));
    receiver
        .begin_header_sync(false)
        .expect("start after restart");
    assert!(
        receiver
            .sync_header_at(1)
            .expect("cold prefix below sync root")
            .is_some()
    );
    let root_height = receiver.header_sync().expect("sync").root_height();
    let (known, jobs) = receiver
        .sync_header_jobs(&chain)
        .expect("cold known prefix");
    assert_eq!(
        u64::try_from(known).expect("count"),
        root_height,
        "all known main headers below the sync root stay logically known, including cold ones"
    );
    let works: Vec<_> = jobs.iter().map(|job| job.work()).collect();
    assert_eq!(
        receiver.sync_add_headers(&chain[known..], &works).added,
        chain.len() - known
    );

    assert!(receiver.main_headers.len() as u64 <= receiver.undo_horizon + 2);
}

#[test]
fn ordinary_nonzero_root_header_sync_accepts_absolute_header_heights() {
    let mut source = open(Store::in_memory().expect("source"));
    let mut receiver = open(Store::in_memory().expect("receiver"));
    let common_height = receiver.undo_horizon + 10;
    for _ in 0..common_height {
        let (header, body, witnesses) = mine(&mut source, 1);
        receiver
            .submit_block(header, body, witnesses)
            .expect("common");
    }
    extend(&mut source, common_height + 3);
    let before = receiver.state().tip().clone();
    receiver.begin_header_sync(false).expect("ordinary sync");
    let root_height = before.height - receiver.undo_horizon;
    assert!(root_height > 0);
    let root = receiver
        .main_id_at(root_height)
        .expect("index")
        .expect("root");
    let root_work = receiver.cumulative_work(&root).expect("root work");
    let sync = receiver.header_sync().expect("sync");
    assert_eq!(sync.root_height(), root_height);
    assert_eq!(sync.best(), (root, root_height, root_work));
    let headers = source
        .headers_after(&[root], &[0; 32], 2000)
        .expect("headers");
    let (known, jobs) = receiver.sync_header_jobs(&headers).expect("header checks");
    assert_eq!(known, 0);
    let works: Vec<_> = jobs
        .iter()
        .map(|job| {
            assert!(job.check(&ZeroPow).expect("PoW"));
            job.work()
        })
        .collect();
    let added = receiver.sync_add_headers(&headers, &works);
    assert_eq!(added.added, headers.len());
    assert_eq!(added.invalid_at, None);
    assert_eq!(added.evicted, 0);
    assert_eq!(
        receiver.header_sync().expect("sync").best(),
        (
            source.state().tip().id,
            source.state().tip().height,
            source.best_work()
        )
    );
    assert_eq!(
        receiver.state().tip().id,
        before.id,
        "header sync does not install state"
    );
}
