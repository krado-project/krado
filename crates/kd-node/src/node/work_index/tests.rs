//! Disposable storage/migration fixtures and the unchanged live tree as a reference.

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::state::genesis_block;
use kd_core::types::{BlockBody, Witness};
use kd_storage::BlockMeta;

use super::*;
use crate::backend::DevMockVerifier;
use crate::chain::HeaderTree;
use crate::checkpoints::Checkpoints;
use crate::node::PowUnavailable;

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

fn open(store: Store) -> Result<Core, NodeError> {
    let mut node = NodeCore::open(
        params(),
        PoseidonCrypto,
        DevMockVerifier::new(),
        ZeroPow,
        store,
        [9; 32],
    )?;
    node.set_clock(|| 4_000_000_000);
    Ok(node)
}

fn mine(node: &mut Core, tag: u8) -> (Header, BlockBody, Vec<Witness>) {
    let timestamp = node.state().tip().timestamp + 120;
    let block = node
        .block_template([tag; 32], timestamp, vec![tag])
        .expect("template");
    node.submit_block(block.0.clone(), block.1.clone(), block.2.clone())
        .expect("checked block");
    block
}

/// These synthetic rows exercise storage derivation only, not header/body validity.
fn legacy(p: &Params, count: u64) -> (Store, Vec<Header>, HeaderTree) {
    seed_legacy(Store::in_memory().expect("store"), p, count)
}

fn seed_legacy(store: Store, p: &Params, count: u64) -> (Store, Vec<Header>, HeaderTree) {
    let (genesis, _) = genesis_block(p, &PoseidonCrypto, [9; 32]);
    let gid = ids::block_id(&genesis);
    let mut graph = HeaderTree::new(gid, asert::work(p.initial_target));
    let mut chain = vec![genesis];
    let batch = store.batch().expect("batch");
    batch
        .put_meta_value(META_PARAMS, format!("{p:?}").as_bytes())
        .expect("params");
    for height in 0..=count {
        if height > 0 {
            let parent = chain.last().expect("parent");
            let mut header = parent.clone();
            header.height = height;
            header.prev_id = ids::block_id(parent);
            header.timestamp = parent.timestamp + if height.is_multiple_of(3) { 240 } else { 30 };
            header.nonce = height;
            graph
                .insert(
                    ids::block_id(&header),
                    header.prev_id,
                    height,
                    asert::work(asert::target_after(p, parent.height, parent.timestamp)),
                )
                .expect("full reference tree");
            chain.push(header);
        }
        let header = chain.last().expect("header");
        let id = ids::block_id(header);
        batch
            .put_header(
                &id,
                &header.encode(),
                &BlockMeta {
                    height,
                    cumulative_work: if height.is_multiple_of(2) {
                        [0; 32]
                    } else {
                        [255; 32]
                    },
                    status: 5,
                },
            )
            .expect("legacy row");
        batch.set_main(height, &id).expect("main");
    }
    batch.commit().expect("commit");
    (store, chain, graph)
}

fn assert_main_work(node: &Core) {
    let rows = node.store.read().expect("read");
    let state = rows.work_index().expect("index").expect("initialized");
    assert!(state.ready);
    assert_eq!(state.tip.height, node.state.tip().height);
    assert_eq!(state.tip.id, node.state.tip().id);
    for height in 0..=node.state.tip().height {
        let id = rows.main_at(height).expect("index").expect("main");
        assert_eq!(
            node.stored_cumulative_work(&id).expect("stored read"),
            node.cumulative_work(&id),
            "work at {height} agrees with existing full tree"
        );
    }
}

#[test]
fn bounded_migration_resumes_committed_prefix_and_matches_the_full_tree() {
    let p = params();
    let (store, chain, graph) = legacy(&p, 300);
    let gid = ids::block_id(&chain[0]);
    assert!(!migrate(&store, &p, &gid, Some(1)).expect("first batch"));
    let state = store
        .read()
        .expect("read")
        .work_index()
        .expect("index")
        .expect("state");
    assert!(!state.ready);
    assert_eq!(state.cursor.as_ref().expect("cursor").point.height, 127);
    assert!(
        store
            .read()
            .expect("read")
            .work_fact(&ids::block_id(&chain[128]))
            .expect("read")
            .is_none()
    );
    // A clean stop after the next durable batch repeats validation of the old prefix,
    // then advances only after a second complete transaction.
    assert!(!migrate(&store, &p, &gid, Some(1)).expect("second batch"));
    let state = store
        .read()
        .expect("read")
        .work_index()
        .expect("index")
        .expect("state");
    assert_eq!(state.cursor.as_ref().expect("cursor").point.height, 255);
    assert!(migrate(&store, &p, &gid, None).expect("finish"));
    for header in &chain {
        let id = ids::block_id(header);
        let stored = store
            .read()
            .expect("read")
            .work_fact(&id)
            .expect("fact")
            .expect("covered");
        assert_eq!(
            U256::from_be_bytes(stored.cumulative_work),
            graph.get(&id).expect("reference").cumulative_work
        );
    }
    // A ready reopen verifies existing facts rather than rewriting arbitrary legacy work.
    assert!(migrate(&store, &p, &gid, None).expect("verify ready"));
}

#[test]
fn committed_migration_cursor_survives_a_database_close_and_reopen() {
    let p = params();
    let directory = tempfile::tempdir().expect("temporary fixture");
    let path = directory.path().join("migrating.db");
    let (store, chain, graph) = seed_legacy(Store::open(&path).expect("open"), &p, 140);
    let gid = ids::block_id(&chain[0]);
    assert!(!migrate(&store, &p, &gid, Some(1)).expect("committed first chunk"));
    drop(store);
    let store = Store::open(&path).expect("actual database reopen");
    let state = store
        .read()
        .expect("read")
        .work_index()
        .expect("index")
        .expect("state");
    assert!(!state.ready);
    assert_eq!(state.cursor.expect("cursor").point.height, 127);
    assert!(migrate(&store, &p, &gid, None).expect("resume"));
    let id = ids::block_id(chain.last().expect("last"));
    let fact = store
        .read()
        .expect("read")
        .work_fact(&id)
        .expect("fact")
        .expect("covered");
    assert_eq!(
        U256::from_be_bytes(fact.cumulative_work),
        graph.get(&id).expect("reference").cumulative_work
    );
}

#[test]
fn interrupted_migration_rejects_changed_cursor_branch_params_and_missing_prefix() {
    for corruption in 0..5 {
        let p = params();
        let (store, chain, _) = legacy(&p, 150);
        let gid = ids::block_id(&chain[0]);
        assert!(!migrate(&store, &p, &gid, Some(1)).expect("batch"));
        let mut state = store
            .read()
            .expect("read")
            .work_index()
            .expect("index")
            .expect("state");
        let batch = store.batch().expect("batch");
        match corruption {
            0 => state.cursor.as_mut().expect("cursor").cumulative_work[0] ^= 1,
            1 => state.params.push(b' '),
            2 => state.tip.id = [17; 32],
            3 => {
                batch.unset_main(5).expect("make hole");
            }
            _ => {
                let id = ids::block_id(&chain[6]);
                let mut header = chain[6].clone();
                header.prev_id = [12; 32];
                let meta = store
                    .read()
                    .expect("read")
                    .meta(&id)
                    .expect("meta")
                    .expect("row");
                batch
                    .put_header(&id, &header.encode(), &meta)
                    .expect("corrupt binding");
            }
        }
        batch.put_work_index(&state).expect("well-formed metadata");
        batch.commit().expect("commit");
        assert!(matches!(
            migrate(&store, &p, &gid, None),
            Err(NodeError::Corrupt)
        ));
    }
}

#[test]
fn missing_or_wrong_promised_fact_is_not_healed_on_ready_reopen() {
    for missing in [false, true] {
        let p = params();
        let (store, chain, graph) = legacy(&p, 5);
        let gid = ids::block_id(&chain[0]);
        let batch = store.batch().expect("batch");
        for header in &chain {
            if missing && header.height == 3 {
                continue;
            }
            let id = ids::block_id(header);
            let mut expected = fact(header, graph.get(&id).expect("reference").cumulative_work);
            if !missing && header.height == 3 {
                expected.cumulative_work[0] ^= 1;
            }
            batch.put_work_fact(&id, &expected).expect("fixture fact");
        }
        let last = chain.last().expect("last");
        let mut state = fresh(
            format!("{p:?}").as_bytes(),
            &chain[0],
            asert::work(p.initial_target),
        );
        state.tip = point(last);
        state.cursor = Some(cursor(
            last,
            graph
                .get(&ids::block_id(last))
                .expect("reference")
                .cumulative_work,
        ));
        batch.put_work_index(&state).expect("promise coverage");
        batch.commit().expect("commit");
        assert!(matches!(
            migrate(&store, &p, &gid, None),
            Err(NodeError::Corrupt)
        ));
        let id = ids::block_id(&chain[3]);
        assert_eq!(
            store
                .read()
                .expect("read")
                .work_fact(&id)
                .expect("read")
                .is_none(),
            missing
        );
    }
}

#[test]
fn genesis_offset_and_saturated_addition_keep_existing_tree_semantics() {
    let mut p = params();
    p.initial_target = U256::from(1u8);
    let (store, chain, graph) = legacy(&p, 5);
    let gid = ids::block_id(&chain[0]);
    assert!(migrate(&store, &p, &gid, None).expect("migrate"));
    let rows = store.read().expect("read");
    assert_eq!(
        U256::from_be_bytes(
            rows.work_fact(&gid)
                .expect("read")
                .expect("genesis")
                .cumulative_work
        ),
        asert::work(p.initial_target)
    );
    assert_ne!(
        graph.get(&gid).expect("genesis").cumulative_work,
        U256::ZERO
    );
    let last = ids::block_id(chain.last().expect("last"));
    assert_eq!(graph.get(&last).expect("last").cumulative_work, U256::MAX);
    assert_eq!(
        rows.work_fact(&last)
            .expect("read")
            .expect("fact")
            .cumulative_work,
        U256::MAX.to_be_bytes::<32>()
    );
}

#[test]
fn actual_node_open_migrates_a_legacy_copy_and_keeps_admitted_side_rows_unloaded() {
    let mut source = open(Store::in_memory().expect("source")).expect("node");
    for _ in 0..7 {
        mine(&mut source, 1);
    }
    let legacy = Store::in_memory().expect("legacy");
    let source_rows = source.store.read().expect("read");
    let batch = legacy.batch().expect("batch");
    // A genuine legacy database without derived records may initialize missing Params.
    for height in 0..=source.state.tip().height {
        let id = source_rows.main_at(height).expect("index").expect("main");
        let mut meta = source_rows.meta(&id).expect("meta").expect("row");
        meta.cumulative_work = [255; 32];
        batch
            .put_header(
                &id,
                &source_rows.header(&id).expect("header").expect("row"),
                &meta,
            )
            .expect("header");
        batch
            .put_block_data(
                &id,
                &source_rows.block_data(&id).expect("body").expect("row"),
            )
            .expect("body");
        if let Some(witnesses) = source_rows.witnesses(&id).expect("witnesses") {
            batch.put_witnesses(&id, &witnesses).expect("witnesses");
        }
        batch.set_main(height, &id).expect("main");
    }
    let side = [43; 32];
    batch
        .put_header(
            &side,
            b"legacy disconnected side",
            &BlockMeta {
                height: 7,
                cumulative_work: [255; 32],
                status: 3,
            },
        )
        .expect("legacy side");
    batch.commit().expect("commit");
    let restored = open(legacy).expect("actual opener migration");
    assert_eq!(restored.state.tip().id, source.state.tip().id);
    assert_main_work(&restored);
    assert!(!restored.has_block(&side));
    assert_eq!(
        restored
            .stored_cumulative_work(&side)
            .expect("unindexed side"),
        None
    );
}

#[test]
fn normal_reorg_and_old_checkpoint_correction_preserve_work_and_ready_tip() {
    let mut a = open(Store::in_memory().expect("a")).expect("node");
    let mut b = open(Store::in_memory().expect("b")).expect("node");
    for _ in 0..3 {
        let block = mine(&mut a, 1);
        b.submit_block(block.0, block.1, block.2).expect("common");
    }
    let old = mine(&mut a, 1).0;
    let mut alternate = Vec::new();
    for _ in 0..3 {
        alternate.push(mine(&mut b, 2));
    }
    for block in alternate {
        a.submit_block(block.0, block.1, block.2).expect("reorg");
    }
    assert_eq!(a.state.tip().id, b.state.tip().id);
    assert_main_work(&a);
    let old_id = ids::block_id(&old);
    assert_eq!(
        a.stored_cumulative_work(&old_id)
            .expect("disconnected fact"),
        a.cumulative_work(&old_id)
    );
    let bad = a.main_id_at(3).expect("index").expect("main");
    let fact = a.store.read().expect("read").work_fact(&bad).expect("fact");
    a.set_checkpoints(Checkpoints::new([(3, [55; 32])], U256::ZERO))
        .expect("corrective rollback");
    assert_eq!(a.state.tip().height, 2);
    assert_main_work(&a);
    assert_eq!(
        a.store.read().expect("read").work_fact(&bad).expect("fact"),
        fact
    );
    assert_eq!(
        a.store
            .read()
            .expect("read")
            .meta(&bad)
            .expect("meta")
            .expect("row")
            .status,
        3
    );
}

#[test]
fn sweeping_an_old_side_ancestor_keeps_its_live_ram_work() {
    let mut node = open(Store::in_memory().expect("store")).expect("node");
    let mut template = None;
    for _ in 0..150 {
        template = Some(mine(&mut node, 1).0);
    }
    let template = template.expect("header");
    let mut previous = node.tree.genesis();
    let mut first = None;
    for height in 1..=150 {
        let mut header = template.clone();
        header.height = height;
        header.prev_id = previous;
        header.nonce = height + 10_000;
        let id = ids::block_id(&header);
        node.tree
            .insert(id, previous, height, U256::ZERO)
            .expect("structural side skeleton");
        node.headers.insert(id, header.clone());
        if height == 1 {
            first = Some(id);
            let batch = node.store.batch().expect("batch");
            batch
                .put_header(
                    &id,
                    &header.encode(),
                    &BlockMeta {
                        height,
                        cumulative_work: [0; 32],
                        status: 1,
                    },
                )
                .expect("stored old side");
            batch
                .put_work_fact(
                    &id,
                    &fact(&header, node.cumulative_work(&id).expect("live work")),
                )
                .expect("fact");
            batch.commit().expect("commit");
        }
        previous = id;
    }
    let first = first.expect("old side");
    let before = node.cumulative_work(&first);
    for _ in 0..4 {
        node.sweep_side_blocks(150, 128).expect("sweep");
    }
    assert!(
        node.store
            .read()
            .expect("read")
            .header(&first)
            .expect("header")
            .is_none()
    );
    assert!(
        node.store
            .read()
            .expect("read")
            .work_fact(&first)
            .expect("fact")
            .is_none()
    );
    assert_eq!(node.cumulative_work(&first), before);
    assert!(node.header(&first).expect("RAM-only payload").is_some());
    assert_eq!(
        node.stored_cumulative_work(&first)
            .expect("explicit absence"),
        None
    );
    assert_main_work(&node);
}

#[test]
fn missing_promised_main_work_is_a_local_error_without_graph_invalidation() {
    let mut node = open(Store::in_memory().expect("store")).expect("node");
    for _ in 0..3 {
        mine(&mut node, 1);
    }
    let id = node.main_id_at(1).expect("index").expect("main");
    let rows = node.store.read().expect("read");
    let header = rows.header(&id).expect("header").expect("row");
    let meta = rows.meta(&id).expect("meta").expect("row");
    drop(rows);
    let batch = node.store.batch().expect("batch");
    batch.delete_block(1, &id).expect("fixture removes fact");
    batch
        .put_header(&id, &header, &meta)
        .expect("restore legacy header only");
    batch.commit().expect("commit");
    let before = node.tree.get(&id).expect("live").clone();
    assert!(matches!(
        node.stored_cumulative_work(&id),
        Err(NodeError::Corrupt)
    ));
    assert_eq!(node.tree.get(&id), Some(&before));
    assert!(!before.invalid && !before.refused);
    assert!(
        node.cumulative_work(&id).is_some(),
        "existing live work is not ranked zero"
    );
}

#[test]
fn stale_derived_fresh_rejection_preserves_prior_params_and_all_work_records() {
    for keep_state in [true, false] {
        let directory = tempfile::tempdir().expect("temporary fixture");
        let path = directory.path().join("stale-derived.db");
        let mut node = open(Store::open(&path).expect("store")).expect("node");
        for _ in 0..3 {
            mine(&mut node, 1);
        }
        let ids: Vec<_> = (0..=3)
            .map(|height| node.main_id_at(height).expect("index").expect("main"))
            .collect();
        let previous_params = b"previous Params bytes: distinct from the caller".to_vec();
        let batch = node.store.batch().expect("batch");
        batch
            .unset_main(0)
            .expect("missing main0 makes the old branch fresh");
        batch
            .put_meta_value(META_PARAMS, &previous_params)
            .expect("prior distinct Params");
        if !keep_state {
            batch
                .delete_meta_value("work_index")
                .expect("facts-only stale variant");
        }
        batch.commit().expect("prepare rejected fixture");
        let (prior_state, prior_facts, prior_main) = {
            let rows = node.store.read().expect("read");
            assert!(rows.has_work_facts().expect("derived rows remain"));
            assert_eq!(
                rows.meta_value(META_PARAMS).expect("params"),
                Some(previous_params.clone())
            );
            (
                rows.work_index().expect("state"),
                ids.iter()
                    .map(|id| rows.work_fact(id).expect("fact"))
                    .collect::<Vec<_>>(),
                (0..=3)
                    .map(|height| rows.main_at(height).expect("main"))
                    .collect::<Vec<_>>(),
            )
        };
        drop(node);
        assert!(matches!(
            open(Store::open(&path).expect("reopen")),
            Err(NodeError::Corrupt)
        ));
        let store = Store::open(&path).expect("observe rejected-open fixture");
        let rows = store.read().expect("read");
        assert_eq!(
            rows.meta_value(META_PARAMS).expect("params"),
            Some(previous_params)
        );
        assert_eq!(rows.work_index().expect("state"), prior_state);
        assert_eq!(
            ids.iter()
                .map(|id| rows.work_fact(id).expect("fact"))
                .collect::<Vec<_>>(),
            prior_facts
        );
        assert_eq!(
            (0..=3)
                .map(|height| rows.main_at(height).expect("main"))
                .collect::<Vec<_>>(),
            prior_main
        );
        assert_eq!(rows.main_at(0).expect("main0"), None);
    }
}

#[test]
fn nonfresh_derived_missing_params_rejection_preserves_the_entire_binding() {
    for state_variant in 0..3 {
        let directory = tempfile::tempdir().expect("temporary fixture");
        let path = directory.path().join("missing-derived-params.db");
        let mut node = open(Store::open(&path).expect("store")).expect("node");
        for _ in 0..3 {
            mine(&mut node, 1);
        }
        let mut caller = params();
        caller.fee_tiers[3] -= 1;
        let (other_genesis, _) = genesis_block(&caller, &PoseidonCrypto, [9; 32]);
        assert_eq!(
            ids::block_id(&other_genesis),
            node.tree.genesis(),
            "fixture must reach the nonfresh Params branch, not fail genesis compatibility"
        );
        assert_ne!(format!("{caller:?}"), format!("{:?}", node.state.params()));
        let ids: Vec<_> = (0..=3)
            .map(|height| node.main_id_at(height).expect("index").expect("main"))
            .collect();
        let batch = node.store.batch().expect("batch");
        batch
            .delete_meta_value(META_PARAMS)
            .expect("remove accepted Params only");
        match state_variant {
            0 => {}
            1 => batch
                .delete_meta_value("work_index")
                .expect("facts-only stale variant"),
            _ => batch
                .put_meta_value("work_index", b"malformed derived state")
                .expect("malformed state variant"),
        }
        batch.commit().expect("prepare fixture");
        let (prior_state, prior_facts, prior_main) = {
            let rows = node.store.read().expect("read");
            assert_eq!(rows.main_at(0).expect("genesis"), Some(ids[0]));
            assert_eq!(rows.meta_value(META_PARAMS).expect("params"), None);
            (
                rows.meta_value("work_index").expect("raw state"),
                ids.iter()
                    .map(|id| rows.work_fact(id).expect("fact"))
                    .collect::<Vec<_>>(),
                (0..=3)
                    .map(|height| rows.main_at(height).expect("main"))
                    .collect::<Vec<_>>(),
            )
        };
        drop(node);
        assert!(matches!(
            NodeCore::open(
                caller,
                PoseidonCrypto,
                DevMockVerifier::new(),
                ZeroPow,
                Store::open(&path).expect("reopen"),
                [9; 32]
            ),
            Err(NodeError::Corrupt | NodeError::Store(kd_storage::StoreError::Corrupt { .. }))
        ));
        let store = Store::open(&path).expect("observe rejected-open fixture");
        let rows = store.read().expect("read");
        assert_eq!(
            rows.meta_value(META_PARAMS).expect("params remain absent"),
            None
        );
        assert_eq!(
            rows.meta_value("work_index").expect("raw state"),
            prior_state
        );
        assert_eq!(
            ids.iter()
                .map(|id| rows.work_fact(id).expect("fact"))
                .collect::<Vec<_>>(),
            prior_facts
        );
        assert_eq!(
            (0..=3)
                .map(|height| rows.main_at(height).expect("main"))
                .collect::<Vec<_>>(),
            prior_main
        );
    }
}
