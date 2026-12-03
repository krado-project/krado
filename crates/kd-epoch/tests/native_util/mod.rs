//! Shared checks of the native-model tests.
#![allow(dead_code)]

use kd_epoch::leaf::Template;
use kd_epoch::native::model::{self, block_units};
use kd_epoch::native::packing::{self, pack};
use kd_epoch::native::witness::{CoinbaseItemW, SlotW};
use kd_epoch::native::{EpochData, LeafJob, RecordTree, Replay, leaf_count, replay};
use kd_epoch::statement::{Digest, elements_n};

/// What a replay produced besides the [`Replay`].
#[derive(Debug, Default)]
pub struct Stats {
    /// Leaves per template (`L2, L8, BL, CL`).
    pub templates: [u64; 4],
    /// Active transaction slots of 2 and 8 inputs.
    pub txs: [u64; 2],
    /// Active coinbase outputs and maturing commitments.
    pub outs: u64,
    /// Maturing commitments.
    pub matured: u64,
    /// Payee-group advances.
    pub advances: u64,
}

/// Replays `data` and checks every invariant the leaf circuits rely on: `D_0 = R_{s(E)−1}`,
/// `D_n = R_{last(E)}`, the chaining of the `D_j`, `D_in = D(start)`, the slot count of every
/// template, the record openings against `P_E` (and their presence rules), the templates
/// against packing v1 and `n(E)` against `leaf_count`.
pub fn check_replay(data: &EpochData) -> (Replay, Stats) {
    let rt = RecordTree::new(data).expect("P_E");
    let p = rt.root();
    let mut stats = Stats::default();
    let mut prev: Option<Digest> = None;
    let mut next_index = 0u64;
    let mut sink = |job: LeafJob| {
        assert_eq!(job.index, next_index);
        next_index += 1;
        let w = &job.witness;
        assert_eq!(job.d_in, w.start.digest());
        if let Some(d) = prev {
            assert_eq!(d, job.d_in, "leaf {} does not chain", job.index);
        }
        prev = Some(job.d_out);
        assert_eq!(w.p, p);
        assert_eq!(w.epoch, data.epoch);
        assert_eq!(w.slots.len(), packing::slots(w.template).len());
        stats.templates[w.template.index()] += 1;
        let mut active = 0;
        let mut cl_out = false;
        for (s, kind) in w.slots.iter().zip(packing::slots(w.template)) {
            match s {
                SlotW::Boundary(b) => {
                    assert_eq!(*kind, packing::UnitKind::B);
                    let uses_rec = b.outs.iter().any(Option::is_some) || b.close.is_some();
                    assert_eq!(b.rec.is_some(), uses_rec);
                    if let Some(r) = &b.rec {
                        assert_eq!(r.root(), p, "boundary record opening");
                    }
                    stats.outs += b.outs.iter().flatten().count() as u64;
                    stats.advances += b.outs.iter().flatten().filter(|o| o.advance).count() as u64;
                    stats.matured += b.matured.iter().flatten().count() as u64;
                    if uses_rec || b.open.is_some() {
                        active += 1;
                    }
                }
                SlotW::Tx(t) => {
                    if let Some(t) = t {
                        assert_eq!(t.anchor.root(), p, "anchor record opening");
                        stats.txs[usize::from(t.nfs.len() == 8)] += 1;
                        assert_eq!(*kind == packing::UnitKind::T8, t.nfs.len() == 8);
                        active += 1;
                    }
                }
                SlotW::Coinbase(c) => {
                    assert_eq!(*kind, packing::UnitKind::C);
                    match c {
                        Some(CoinbaseItemW::Out(o)) => {
                            cl_out = true;
                            stats.outs += 1;
                            stats.advances += u64::from(o.advance);
                            active += 1;
                        }
                        Some(CoinbaseItemW::Matured(_)) => {
                            stats.matured += 1;
                            active += 1;
                        }
                        None => {}
                    }
                }
            }
        }
        assert!(active >= 1, "leaf {} has no active slot", job.index);
        assert_eq!(w.coinbase_rec.is_some(), cl_out);
        if let Some(r) = &w.coinbase_rec {
            assert_eq!(w.template, Template::Cl);
            assert_eq!(r.root(), p);
        }
        Ok(())
    };
    let r = replay(data, &mut sink).expect("replay");
    let n = r.n;
    assert_eq!(r.boundaries.len() as u64, n + 1);
    let s = data.start_height();
    let r_start = &data.records[&(s - 1)].state_root;
    let r_last = &data.records[&data.last()].state_root;
    assert_eq!(
        Some(r.boundaries[0]),
        elements_n(r_start),
        "D_0 = R_(s(E)-1)"
    );
    assert_eq!(
        Some(r.boundaries[r.boundaries.len() - 1]),
        elements_n(r_last),
        "D_n = R_last"
    );
    assert_eq!(r.p, p);
    assert_eq!(r.final_height, data.last());
    assert_eq!(n, leaf_count(data));
    let want: Vec<Template> = pack(&block_units(data))
        .iter()
        .map(|l| packing::template(l.template))
        .collect();
    assert_eq!(r.templates, want);
    // The witness-free check agrees.
    let c = model::check(data).expect("check");
    assert_eq!(c.n, n);
    assert_eq!(c.boundaries, r.boundaries);
    assert_eq!(c.final_sigma, r.final_sigma);
    (r, stats)
}

/// Asserts that the native model refuses `data` with a reason containing `needle`.
pub fn reject(data: &EpochData, needle: &str) {
    match model::check(data) {
        Ok(_) => panic!("accepted; expected refusal with {needle:?}"),
        Err(e) => {
            let s = e.to_string();
            assert!(
                s.contains(needle),
                "refused with {s:?}, expected {needle:?}"
            );
        }
    }
}
