//! Pure kernel projections versus unchanged HeaderTree. These fixtures are NOT Store
//! coverage certificates or checked commit receipts, and activate no NodeCore graph.
use super::*;
use crate::chain::HeaderTree;

fn id(n: u64) -> BlockId {
    let mut out = [0; 32];
    out[..8].copy_from_slice(&n.to_le_bytes());
    out
}
#[derive(Debug)]
struct ModelView {
    stamp: Stamp,
    main: Vec<Facts>,
    fail: Option<u64>,
}
impl ColdView for ModelView {
    fn stamp(&self) -> Stamp {
        self.stamp
    }
    fn main_at(&self, height: u64) -> Result<Option<Facts>> {
        if self.fail == Some(height) {
            return Err(Error::Corrupt("injected cold read"));
        }
        Ok(usize::try_from(height)
            .ok()
            .and_then(|h| self.main.get(h))
            .cloned())
    }
    fn locate_main(&self, key: &BlockId) -> Result<Option<Facts>> {
        let found = self.main.iter().find(|n| &n.id == key).cloned();
        if found.as_ref().is_some_and(|n| self.fail == Some(n.height)) {
            return Err(Error::Corrupt("injected cold locator"));
        }
        Ok(found)
    }
}
fn fixture(
    height: u64,
    horizon: u64,
    root_work: U256,
    increment: U256,
) -> (LiveChain, ModelView, HeaderTree) {
    let stamp = Stamp {
        generation: GenerationId::new(1).expect("generation"),
        canonical: 0,
        ledger: 0,
        serial: 0,
    };
    let genesis = Facts {
        id: id(0),
        parent: [0; 32],
        height: 0,
        work: root_work,
        sequence: 0,
        main: true,
        invalid: false,
        refused: false,
    };
    let mut main = vec![genesis.clone()];
    let mut reference = HeaderTree::new(id(0), root_work);
    for h in 1..=height {
        let work = main.last().expect("parent").work.saturating_add(increment);
        reference
            .insert(id(h), id(h - 1), h, increment)
            .expect("reference");
        main.push(Facts {
            id: id(h),
            parent: id(h - 1),
            height: h,
            work,
            sequence: h,
            main: true,
            invalid: false,
            refused: false,
        });
    }
    let tip = main.last().expect("tip").clone();
    let hot = main
        .iter()
        .filter(|n| n.height >= height.saturating_sub(horizon))
        .cloned()
        .collect();
    let mut live =
        LiveChain::from_verified_parts(stamp, horizon, tip, genesis, hot, Vec::new(), height + 1)
            .expect("parts");
    let view = ModelView {
        stamp,
        main,
        fail: None,
    };
    live.repair(&view).expect("winner");
    (live, view, reference)
}
fn compare(live: &LiveChain, view: &ModelView, reference: &HeaderTree, ids: &[BlockId]) {
    assert_eq!(live.best().expect("best").id, reference.best());
    assert_eq!(
        live.logical_len().expect("size"),
        u64::try_from(reference.len()).expect("size")
    );
    for key in ids {
        let a = live.facts(view, key).expect("facts");
        let b = reference.get(key);
        assert_eq!(a.is_some(), b.is_some());
        if let (Some(a), Some(b)) = (a, b) {
            assert_eq!(
                (a.parent, a.height, a.work, a.invalid, a.refused),
                (b.parent, b.height, b.cumulative_work, b.invalid, b.refused)
            );
        }
    }
}

#[test]
fn every_eligible_interior_zero_saturated_and_side_tie_matches_full_tree() {
    for (root, increment) in [
        (U256::ZERO, U256::ZERO),
        (U256::from(1u8), U256::from(1u8)),
        (U256::MAX - U256::from(2u8), U256::from(1u8)),
        (U256::MAX, U256::from(1u8)),
    ] {
        let (mut live, mut view, mut reference) = fixture(40, 5, root, increment);
        let mut ids: Vec<BlockId> = (0..=40).map(id).collect();
        for (key, parent, height, work) in [
            (100, 10, 11, U256::ZERO),
            (101, 100, 12, U256::from(3u8)),
            (102, 3, 4, U256::MAX),
            (103, 102, 5, U256::ZERO),
        ] {
            let prepared = live
                .prepare_side(&view, id(key), id(parent), height, work)
                .expect("projected insertion");
            assert!(prepared.matches(&live));
            reference
                .insert(id(key), id(parent), height, work)
                .expect("reference insert");
            // Private test access adopts a PURE projection, not a fabricated storage ACK.
            live = prepared.after;
            view.stamp = live.stamp;
            ids.push(id(key));
            compare(&live, &view, &reference, &ids);
        }
        assert!(
            live.resident_nodes() <= 5 + 2 + 4,
            "main residency must not alias all40 heights"
        );
        let known = live.read_main(&view, 12).expect("known before invalidity");
        view.fail = Some(11);
        live.mark_main(&known, true).expect("zero extra I/O mark");
        reference.mark_invalid(&id(12));
        assert_eq!(live.invalid_root(), Some(id(12)));
        assert!(live.repair(&view).is_err());
        view.fail = None;
        live.repair(&view).expect("repair");
        compare(&live, &view, &reference, &ids);
    }
}

#[test]
fn first_cold_failure_after_confirmation_keeps_flags_without_advancing_ledger() {
    let (mut live, mut view, mut reference) = fixture(80, 10, U256::from(1u8), U256::from(1u8));
    let known = live.read_main(&view, 20).expect("known root");
    let before = live.stamp;
    view.fail = Some(19);
    live.mark_main(&known, true).expect("mark has no reads");
    reference.mark_invalid(&id(20));
    assert_eq!(
        live.stamp, before,
        "RAM mark must not advance committed ledger"
    );
    assert_eq!(live.mark_epoch, 1);
    assert!(live.best().is_err());
    assert!(live.repair(&view).is_err());
    assert_eq!(live.invalid_root(), Some(id(20)));
    view.fail = None;
    live.repair(&view).expect("repair");
    compare(
        &live,
        &view,
        &reference,
        &(0..=80).map(id).collect::<Vec<_>>(),
    );
    let mut stale = known;
    stale.stamp.canonical = 1;
    let mark = live.mark_epoch;
    assert_eq!(live.mark_main(&stale, true), Err(Error::Stale));
    assert_eq!(live.mark_epoch, mark);
}

#[test]
fn pending_gc_keeps_exact_frozen_phase_and_blocks_physical_extra_known_parent() {
    let (mut live, mut view, mut reference) = fixture(1000, 100, U256::from(1u8), U256::from(1u8));
    let p = id(20_000);
    let prepared = live
        .prepare_side(&view, p, id(898), 899, U256::ZERO)
        .expect("side leaf");
    reference
        .insert(p, id(898), 899, U256::ZERO)
        .expect("reference side");
    live = prepared.after;
    view.stamp = live.stamp;
    let known = live.read_main(&view, 100).expect("known main before GC");
    let next = live.next_sequence;
    let selected = live
        .begin_gc(GcPhase::Initial, 900, 4)
        .expect("freeze before I/O");
    let expected = reference.prune_side_leaves(900, &id(1000), 4);
    assert_eq!(selected.iter().map(|n| n.id).collect::<Vec<_>>(), expected);
    assert_eq!(expected, vec![p]);
    assert_eq!(live.pending_phase(), Some(GcPhase::Initial));
    view.fail = Some(899);
    assert!(live.prepare_pending_gc(&view).is_err());
    assert_eq!(live.facts(&view, &p), Err(Error::PendingGc));
    assert_eq!(live.best(), Err(Error::PendingGc));
    live.mark_main(&known, true)
        .expect("known mark survives pending storage fault");
    reference.mark_invalid(&id(100));
    view.fail = None;
    let owed = live
        .prepare_pending_gc(&view)
        .expect("exact owed removal, no reselection");
    assert!(owed.matches(&live));
    live = owed.after;
    view.stamp = live.stamp;
    assert_eq!(live.next_sequence, next);
    assert_eq!(live.pending_phase(), None);
    assert_eq!(live.facts(&view, &p).expect("logical absence"), None);
    compare(
        &live,
        &view,
        &reference,
        &[id(0), id(99), id(100), id(1000), p],
    );
}

#[test]
fn ancestry_beyond_horizon_uses_real_side_skeleton_and_early_deep_path() {
    let (mut live, mut view, mut reference) = fixture(2200, 100, U256::from(1u8), U256::from(1u8));
    let mut parent = id(2047);
    let first = id(30_000);
    for h in 2048..=2112 {
        let key = id(30_000 + h - 2048);
        let projected = live
            .prepare_side(&view, key, parent, h, U256::ZERO)
            .expect("side");
        reference
            .insert(key, parent, h, U256::ZERO)
            .expect("reference");
        live = projected.after;
        view.stamp = live.stamp;
        parent = key;
    }
    assert_eq!(
        live.ancestor(&view, &parent, 2048).expect("side seed"),
        Some(first)
    );
    assert_ne!(Some(first), Some(id(2048)));
    assert_eq!(
        live.ancestor(&view, &parent, 0).expect("common prefix"),
        Some(id(0))
    );
    let path = reference.path(&id(2200), &parent).expect("reference path");
    assert!(path.undo.len() > 100);
    assert_eq!(
        live.path(&view, &id(2200), &parent).expect("bounded plan"),
        Some(PathPlan::TooDeep {
            fork: path.fork_point,
            depth: u64::try_from(path.undo.len()).expect("depth"),
            first_apply: path.apply.first().copied()
        })
    );
    assert!(live.resident_nodes() <= 102 + 65, "no2112-ID main cache");
}

#[test]
fn local_cold_error_is_not_unknown_and_prepared_parent_is_revoked_by_mark() {
    let (mut live, mut view, _) = fixture(50, 5, U256::from(1u8), U256::from(1u8));
    let projected = live
        .prepare_side(&view, id(999), id(10), 11, U256::ZERO)
        .expect("prepare");
    let known = live.read_main(&view, 10).expect("known");
    view.fail = Some(10);
    assert!(matches!(live.facts(&view, &id(10)), Err(Error::Corrupt(_))));
    live.mark_main(&known, true).expect("no I/O");
    assert!(!projected.matches(&live));
    assert_eq!(live.invalid_root(), Some(id(10)));
}

#[test]
fn pending_gc_revokes_ordinary_projection_but_keeps_only_the_exact_owed_scope() {
    let (mut live, mut view, _) = fixture(1000, 100, U256::from(1u8), U256::from(1u8));
    let p = id(40_000);
    let inserted = live
        .prepare_side(&view, p, id(898), 899, U256::ZERO)
        .expect("side model");
    live = inserted.after;
    view.stamp = live.stamp;
    let known = live
        .read_main(&view, 100)
        .expect("known before confirmation");
    let ordinary = live
        .prepare_side(&view, id(40_001), id(950), 951, U256::ZERO)
        .expect("ordinary preparation");
    assert!(ordinary.matches(&live));
    let original_sequence = live.next_sequence;
    let selected = live.begin_gc(GcPhase::Initial, 900, 4).expect("freeze");
    assert_eq!(selected.iter().map(|n| n.id).collect::<Vec<_>>(), vec![p]);
    assert!(
        !ordinary.matches(&live),
        "pre-barrier after-state cannot clear pending GC"
    );
    let frozen = live.pending.clone().expect("frozen phase");
    let owed = live.prepare_pending_gc(&view).expect("private owed scope");
    assert!(
        owed.matches(&live),
        "the barrier must not block its exact owed projection"
    );
    assert!(!owed.planned().nodes.contains_key(&p));
    assert_eq!(owed.planned().next_sequence, original_sequence);
    live.mark_main(&known, true)
        .expect("zero-read confirmed mark");
    assert!(
        !owed.matches(&live),
        "old owed flags cannot overwrite a later mark"
    );
    assert!(!ordinary.matches(&live));
    let current_owed = live
        .prepare_pending_gc(&view)
        .expect("reprepare same phase");
    assert!(current_owed.matches(&live));
    assert_eq!(
        live.pending.as_ref(),
        Some(&frozen),
        "no reselection/order/budget/incarnation change"
    );
    assert_eq!(current_owed.planned().invalid_root(), Some(id(100)));
    assert_eq!(current_owed.planned().next_sequence, original_sequence);
}

#[test]
fn empty_gc_selection_does_not_revoke_an_ordinary_projection() {
    let (mut live, view, _) = fixture(20, 5, U256::from(1u8), U256::from(1u8));
    let ordinary = live
        .prepare_side(&view, id(50_000), id(10), 11, U256::ZERO)
        .expect("ordinary");
    assert!(ordinary.matches(&live));
    assert!(
        live.begin_gc(GcPhase::Initial, 15, 4)
            .expect("empty phase")
            .is_empty()
    );
    assert_eq!(live.pending_phase(), None);
    assert!(ordinary.matches(&live));
}
