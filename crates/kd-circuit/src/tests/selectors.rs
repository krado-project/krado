//! Selector-row tests of the block layout (spec 04 §4.4, 08 §8.6 Q18; review
//! `docs/reviews/hw-slot-q18.md`, finding 1).
//!
//! The coverage tests (`tests::coverage`) show that every constraint *expression* matters: each
//! constraint index is the unique catcher of some tamper. A selector, however, gates its
//! expression on many rows, and a layout edit that loses the selector on some of them (a carry
//! transition, a Merkle level) leaves every constraint index covered. Since `layout::Factored`
//! makes every selector identical in all blocks of a region, the smallest such loss that reaches
//! the verifier is one *pattern entry* of one region (one row of the head, the hash blocks of
//! input 0), or one segment offset of every input or of both outputs (a single segment is caught
//! by `segment_uniformity`). The tests here make every such entry matter:
//!
//! * `rows_copy_gaps` — row tampers, each asserting a violation on one named row: every copy gap
//!   a value crosses in the head, the dummy input and both outputs.
//! * `selector_mutation_sweep` — clears every such pattern entry of every logical selector in
//!   turn (head region, inputs, outputs, tail) and replays all the tests above and in
//!   `tests::coverage` against the mutated AIR (window re-evaluation, no proofs). Every mutant
//!   must be killed; the replay is checked against real test runs by
//!   `crates/kd-circuit/scripts/layout_mutate.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use super::coverage::{
    CARRIES, CENSUS_DELTAS, case_records, cell, census_records, documented_free, eval_window,
    lifetimes, live_registers, shape, trace_row, workers,
};
use crate::air::{Group, TxAir};
use crate::layout::{self, Factor, Row, S, Seg};
use crate::poseidon::F;
use crate::trace::Tamper;

/// Maps `f` over `items` on the test worker threads, keeping the order.
fn par_map<T: Sync, U: Send>(items: &[T], f: impl Fn(&T) -> U + Sync) -> Vec<U> {
    if items.is_empty() {
        return Vec::new();
    }
    let chunk = items.len().div_ceil(workers());
    let f = &f;
    std::thread::scope(|s| {
        let handles: Vec<_> = items
            .chunks(chunk)
            .map(|c| s.spawn(move || c.iter().map(f).collect::<Vec<_>>()))
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("worker"))
            .collect()
    })
}

fn shape_idx(n_in: usize) -> usize {
    usize::from(n_in == 8)
}

// ------------------------------------------------------------------ the base

/// The honest trace and public values of the base transaction.
fn honest(n_in: usize) -> (&'static RowMajorMatrix<F>, &'static [F]) {
    static H: [OnceLock<(RowMajorMatrix<F>, Vec<F>)>; 2] = [OnceLock::new(), OnceLock::new()];
    let (t, pv) = H[shape_idx(n_in)].get_or_init(|| shape(n_in).0.honest());
    (t, pv)
}

/// The constraints a jump of `col` from row `r` on violates on the window `(r − 1, r)`.
fn jump_window(air: &TxAir, t: &RowMajorMatrix<F>, pv: &[F], r: usize, col: usize) -> Vec<usize> {
    let mut next = trace_row(t, r).to_vec();
    next[col] += F::ONE;
    eval_window(air, trace_row(t, r - 1), &next, pv, r - 1, r == 1, false)
}

// ------------------------------------------------------------------ row tampers

/// A row tamper: `tamper` on the base witness, then the cell edits `(row, col, delta)`; it must
/// violate a constraint on the window of `row`.
pub(super) struct RowCase {
    pub family: &'static str,
    pub name: String,
    tamper: Tamper,
    edits: Vec<(usize, usize, F)>,
    pub row: usize,
}

/// The row tampers of shape `n_in` (module docs).
pub(super) fn row_cases(n_in: usize) -> Vec<RowCase> {
    let one = F::ONE;
    let mut v = Vec::new();
    // Copy gaps: the next permutation's input changed, the gap keeps the value its own row
    // computes (so only the copy breaks). Input 0's hash blocks (the head region), the dummy
    // input (no Merkle check, so a changed node does not need a rebuilt tree;
    // `segment_uniformity` speaks for the other inputs), both outputs.
    let height = shape(n_in).0.air.height();
    let rows = layout::schedule(n_in, height);
    let dummy = n_in - 1;
    for (g, k) in rows.iter().enumerate() {
        let wanted = match k.seg {
            Seg::Out(_) => true,
            Seg::In(i) => {
                i == dummy
                    || (i == 0
                        && g + 1 < layout::input_row(0) + layout::MERKLE_BLOCK0 * layout::BLOCK)
            }
            _ => false,
        };
        if k.row == Row::Gap && wanted && rows[g + 1].perm().is_some_and(|(_, ph)| ph == 0) {
            v.push(RowCase {
                family: "copy gap",
                name: format!("gap row {g} ({:?})", k.seg),
                tamper: Tamper::PermCell {
                    row: g + 1,
                    col: 23,
                },
                edits: vec![(g, S + 23, -one)],
                row: g,
            });
        }
    }
    v
}

/// A row tamper evaluated under the real AIR: the window of its row and the constraints
/// violated there.
pub(super) struct RowRec {
    pub family: &'static str,
    pub name: String,
    pub row: usize,
    pub local: Vec<F>,
    pub next: Vec<F>,
    pub pv: Vec<F>,
    pub violated: Vec<usize>,
}

/// Every row tamper of shape `n_in`, built once per process.
pub(super) fn row_records(n_in: usize) -> &'static [RowRec] {
    static R: [OnceLock<Vec<RowRec>>; 2] = [OnceLock::new(), OnceLock::new()];
    R[shape_idx(n_in)].get_or_init(|| {
        let base = &shape(n_in).0;
        let cases = row_cases(n_in);
        par_map(&cases, |c| {
            let (mut t, pv) = base.trace_of(base.wf.clone(), c.tamper);
            for &(r, col, d) in &c.edits {
                *cell(&mut t, r, col) += d;
            }
            let h = base.air.height();
            let local = trace_row(&t, c.row).to_vec();
            let next = trace_row(&t, (c.row + 1) % h).to_vec();
            let violated = eval_window(&base.air, &local, &next, &pv, c.row, c.row == 0, false);
            RowRec {
                family: c.family,
                name: c.name.clone(),
                row: c.row,
                local,
                next,
                pv,
                violated,
            }
        })
    })
}

/// Asserts that every row tamper of `family` (both shapes) violates a constraint on its row.
fn assert_rows(family: &str) {
    for n_in in [2, 8] {
        let recs: Vec<_> = row_records(n_in)
            .iter()
            .filter(|r| r.family == family)
            .collect();
        assert!(!recs.is_empty(), "no {family} tampers");
        let bad: Vec<_> = recs
            .iter()
            .filter(|r| r.violated.is_empty())
            .map(|r| format!("{} (row {})", r.name, r.row))
            .collect();
        assert!(
            bad.is_empty(),
            "{n_in}->2 {family}: {} of {} tampers violate nothing on their row:\n{}",
            bad.len(),
            recs.len(),
            bad.join("\n")
        );
        eprintln!("{n_in}->2 {family}: {} row tampers", recs.len());
    }
}

/// Every copy gap of the head, of the dummy input and of both outputs.
#[test]
fn rows_copy_gaps() {
    assert_rows("copy gap");
}

// ------------------------------------------------------------------ selector mutants

/// One selector mutant: logical selector `sel` cleared on `rows`, i.e. on the pattern entries
/// `(region index, pattern offset)` of `entries`.
pub(super) struct Mutant {
    pub sel: usize,
    /// `head`, `element start`, …, `path`, `inputs`, `outputs`, `tail`.
    pub kind: String,
    /// Pattern offset (head region), segment offset (inputs, outputs) or tail row offset.
    pub offset: usize,
    pub entries: Vec<(usize, usize)>,
    pub rows: Vec<usize>,
}

/// Names of the logical selectors in `Sel` order (parsed from `layout.rs`), then the per-input
/// nullifier and per-output commitment bindings.
pub(super) fn selector_names(n_in: usize) -> Vec<String> {
    let src = include_str!("../layout.rs");
    let start = src.find("pub enum Sel {").expect("Sel");
    let body = &src[start..];
    let end = body.find("\n}\n").expect("end of Sel");
    let mut v: Vec<String> = body[..end]
        .lines()
        .skip(1)
        .filter_map(|l| {
            let t = l.trim();
            (l.starts_with("    ")
                && !l.starts_with("     ")
                && t.ends_with(',')
                && !t.starts_with("//")
                && !t.starts_with('#'))
            .then(|| t.trim_end_matches(',').to_string())
        })
        .collect();
    assert_eq!(v.len(), layout::Sel::COUNT, "{v:?}");
    v.extend((0..n_in).map(|i| format!("NfOut{i}")));
    v.extend((0..layout::N_OUT).map(|j| format!("CmOut{j}")));
    v
}

/// Every mutant of shape `n_in` (module docs): each nonzero pattern entry of each selector that
/// is not a global phase column, in the head region; each segment offset in all inputs and in
/// both outputs; each tail row.
pub(super) fn mutants(n_in: usize) -> Vec<Mutant> {
    let base = &shape(n_in).0;
    let h = base.air.height();
    let rows = layout::schedule(n_in, h);
    let logical = layout::logical_columns(n_in, &rows);
    let regions = layout::regions(n_in);
    let region_of = |name: &str| regions.iter().position(|r| r.name == name).expect("region");
    let entry = |r: usize| -> (usize, usize) {
        let x = regions
            .iter()
            .position(|reg| reg.blocks.contains(&(r / layout::BLOCK)))
            .expect("a region");
        (x, r % regions[x].period)
    };
    let pattern_kinds = ["head"];
    let out0 = layout::output_row(n_in, 0);
    let out1 = layout::output_row(n_in, 1);
    let tail = layout::tail_row(n_in);
    let mut v = Vec::new();
    for (s, col) in logical.iter().enumerate() {
        if (0..h).all(|r| col[r] == col[r % layout::BLOCK]) {
            continue;
        }
        let mut push = |kind: &str, offset: usize, rs: Vec<usize>| {
            let rs: Vec<usize> = rs.into_iter().filter(|&r| col[r] != F::ZERO).collect();
            if !rs.is_empty() {
                let mut entries: Vec<_> = rs.iter().map(|&r| entry(r)).collect();
                entries.sort_unstable();
                entries.dedup();
                v.push(Mutant {
                    sel: s,
                    kind: kind.into(),
                    offset,
                    entries,
                    rows: rs,
                });
            }
        };
        for kind in pattern_kinds {
            let reg = &regions[region_of(kind)];
            for po in 0..reg.period {
                let rs = reg
                    .blocks
                    .iter()
                    .flat_map(|&b| b * layout::BLOCK..(b + 1) * layout::BLOCK)
                    .filter(|r| r % reg.period == po)
                    .collect();
                push(kind, po, rs);
            }
        }
        for o in 0..layout::ROWS_PER_INPUT {
            push(
                "inputs",
                o,
                (0..n_in).map(|i| layout::input_row(i) + o).collect(),
            );
        }
        for o in 0..layout::ROWS_PER_OUTPUT {
            push("outputs", o, vec![out0 + o, out1 + o]);
        }
        for o in 0..layout::TAIL_BLOCKS * layout::BLOCK {
            push("tail", o, vec![tail + o]);
        }
    }
    v
}

/// The AIR with mutant `m` applied to the factored selectors (a new pattern column per changed
/// region term). Region `x`'s indicator is periodic column `x` (`Factored::new` interns the
/// region indicators first, in order; checked in `selector_mutation_sweep`).
fn mutant_air(air: &TxAir, regions: &[layout::Region], m: &Mutant) -> TxAir {
    let mut f = air.factored().clone();
    let layout::Factored { columns, terms } = &mut f;
    for &(x, po) in &m.entries {
        let period = regions[x].period;
        let mut found = false;
        for t in terms[m.sel].iter_mut().filter(|t| t.region == Some(x)) {
            let mut pat = match t.pattern {
                Factor::Col(c) => columns[c].clone(),
                Factor::Const(c) => vec![c; period],
            };
            pat[po] = F::ZERO;
            columns.push(pat);
            t.pattern = Factor::Col(columns.len() - 1);
            found = true;
        }
        assert!(found, "selector {} has no term in region {x}", m.sel);
    }
    air.with_factored(f)
}

/// What kills a mutant, in the order the sweep checks them. `baseline` replays only the tests
/// that existed before this module (no row tampers or Merkle-bit lifetimes): `selector_mutation_baseline`.
pub(super) fn judge(n_in: usize, m: &Mutant, ctx: &SweepCtx, baseline: bool) -> String {
    let base = &shape(n_in).0;
    let h = base.air.height();
    let regions = layout::regions(n_in);
    let mair = mutant_air(&base.air, &regions, m);
    for &r in &m.rows {
        debug_assert_eq!(mair.factored().value(m.sel, r), F::ZERO);
    }
    let rows: BTreeSet<usize> = m.rows.iter().copied().collect();
    let eval = |local: &[F], next: &[F], pv: &[F], r: usize| {
        eval_window(&mair, local, next, pv, r, r == 0, r == h - 1)
    };
    let (t1, pv1) = honest(n_in);
    for &r in &rows {
        if !eval(trace_row(t1, r), trace_row(t1, (r + 1) % h), pv1, r).is_empty() {
            return "honest base".into();
        }
    }
    for &i in rows
        .iter()
        .filter(|_| !baseline)
        .flat_map(|r| ctx.rows_at.get(r).into_iter().flatten())
    {
        let rec = &row_records(n_in)[i];
        if eval(&rec.local, &rec.next, &rec.pv, rec.row).is_empty() {
            return format!("rows {}", rec.family);
        }
    }
    for &(r, col, want, bit) in rows
        .iter()
        .flat_map(|r| ctx.lifetime_jobs_at.get(r).into_iter().flatten())
    {
        if baseline && bit {
            continue;
        }
        if jump_window(&mair, t1, pv1, r, col) != [want] {
            return "lifetime census".into();
        }
    }
    let recs = case_records(n_in);
    for &i in &rows
        .iter()
        .flat_map(|r| ctx.cases_at.get(r).into_iter().flatten().copied())
        .collect::<BTreeSet<usize>>()
    {
        let c = &recs[i];
        let mut total = BTreeSet::new();
        for w in &c.wins {
            if rows.contains(&w.row) {
                total.extend(eval(&w.local, &w.next, &c.pv, w.row));
            } else {
                total.extend(w.violated.iter().copied());
            }
        }
        if total != c.total {
            return format!("coverage {}", c.family);
        }
    }
    let census = census_records(n_in);
    for &i in rows
        .iter()
        .flat_map(|r| [*r, (r + 1) % h])
        .flat_map(|r| ctx.cells_at.get(&r).into_iter().flatten())
    {
        let c = &census[i];
        let free = c.catch.iter().zip(CENSUS_DELTAS).all(|(ws, dx)| {
            ws.iter().all(|&w| {
                if !rows.contains(&w) {
                    return false;
                }
                let mut local = trace_row(t1, w).to_vec();
                let mut next = trace_row(t1, (w + 1) % h).to_vec();
                if w == c.row {
                    local[c.col] += F::from_u32(dx);
                } else {
                    next[c.col] += F::from_u32(dx);
                }
                eval(&local, &next, pv1, w).is_empty()
            })
        });
        if free {
            return format!("single-cell census (row {} col {})", c.row, c.col);
        }
    }
    "SURVIVED".into()
}

/// Indices that let the sweep re-evaluate only the windows a mutant can change.
pub(super) struct SweepCtx {
    /// Row tampers by their row.
    rows_at: BTreeMap<usize, Vec<usize>>,
    /// Lifetime-census jobs `(r, col, carry constraint, Merkle bit)` by `r − 1`.
    lifetime_jobs_at: BTreeMap<usize, Vec<(usize, usize, usize, bool)>>,
    /// Coverage tampers by the rows of their violating windows.
    cases_at: BTreeMap<usize, Vec<usize>>,
    /// Census cells that are not documented free, by row.
    cells_at: BTreeMap<usize, Vec<usize>>,
}

pub(super) fn sweep_ctx(n_in: usize) -> SweepCtx {
    let (base, ranges) = shape(n_in);
    let h = base.air.height();
    let mut ctx = SweepCtx {
        rows_at: BTreeMap::new(),
        lifetime_jobs_at: BTreeMap::new(),
        cases_at: BTreeMap::new(),
        cells_at: BTreeMap::new(),
    };
    for (i, r) in row_records(n_in).iter().enumerate() {
        ctx.rows_at.entry(r.row).or_default().push(i);
    }
    let regs = ranges
        .iter()
        .find(|(g, _)| *g == Group::Regs)
        .expect("Regs")
        .1
        .clone();
    for lt in lifetimes(n_in) {
        let (at, len) = CARRIES[lt.carry];
        let idx = regs.start + CARRIES[..lt.carry].iter().map(|c| c.1).sum::<usize>();
        let bit = lt.name.ends_with(" bit");
        for r in lt.first + 1..=lt.last {
            for k in 0..len {
                ctx.lifetime_jobs_at
                    .entry(r - 1)
                    .or_default()
                    .push((r, at + k, idx + k, bit));
            }
        }
    }
    for (i, c) in case_records(n_in).iter().enumerate() {
        if c.free {
            continue;
        }
        for w in &c.wins {
            ctx.cases_at.entry(w.row).or_default().push(i);
        }
    }
    let rows = layout::schedule(n_in, h);
    let live = live_registers(n_in, h);
    for (i, c) in census_records(n_in).iter().enumerate() {
        if !documented_free(c.row, rows[c.row], &live[c.row], c.col) {
            ctx.cells_at.entry(c.row).or_default().push(i);
        }
    }
    ctx
}

/// Prints every mutant as `MUTANT <Selector>@<kind>:<offset>` (the spec format of
/// `crates/kd-circuit/scripts/layout_mutate.py`, which replays mutants at the source level).
#[test]
#[ignore = "lists the selector mutants for scripts/layout_mutate.py"]
fn list_selector_mutants() {
    let names = selector_names(2);
    for m in mutants(2) {
        println!("MUTANT {}@{}:{}", names[m.sel], m.kind, m.offset);
    }
}

/// Mutants equivalent to the real AIR, with the reason (none since the signature slot left,
/// D390). The sweep fails on any other survivor.
const EQUIVALENT: &[(&str, &str, &[usize], &str)] = &[];

/// The selector-mutation sweep (module docs): every mutant of both shapes is killed by a test.
#[test]
fn selector_mutation_sweep() {
    sweep(false);
}

/// The same sweep replaying only the tests that existed before this module (the reference for
/// the "before" row of `docs/testing.md`); it reports, it does not assert.
#[test]
#[ignore = "reference run: the selector mutants the earlier tests left alive"]
fn selector_mutation_baseline() {
    sweep(true);
}

fn sweep(baseline: bool) {
    for n_in in [2, 8] {
        let base = &shape(n_in).0;
        let regions = layout::regions(n_in);
        // Region x's indicator is periodic column x (assumed by `mutant_air`).
        for (x, reg) in regions.iter().enumerate() {
            let col = &base.air.factored().columns[x];
            for (r, v) in col.iter().enumerate() {
                let inside = reg.blocks.contains(&(r / layout::BLOCK));
                assert_eq!(*v, F::from_bool(inside), "region {} indicator", reg.name);
            }
        }
        let names = selector_names(n_in);
        let all = mutants(n_in);
        let ctx = sweep_ctx(n_in);
        let verdicts = par_map(&all, |m| judge(n_in, m, &ctx, baseline));
        let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_region: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
        let mut survivors = Vec::new();
        let mut equivalents = 0;
        for (m, v) in all.iter().zip(&verdicts) {
            let kind = v.split(" (").next().unwrap_or(v);
            *kinds.entry(kind.to_string()).or_default() += 1;
            let e = by_region.entry(m.kind.as_str()).or_default();
            e.0 += 1;
            let equivalent = EQUIVALENT
                .iter()
                .any(|&(s, k, os, _)| names[m.sel] == s && m.kind == k && os.contains(&m.offset));
            if v == "SURVIVED" {
                e.1 += 1;
                equivalents += usize::from(equivalent);
                if !equivalent {
                    survivors.push(format!(
                        "{}@{}:{} (rows {:?})",
                        names[m.sel], m.kind, m.offset, m.rows
                    ));
                }
            }
        }
        eprintln!(
            "{n_in}->2: {} selector mutants, {equivalents} equivalent survivors; killed by \
             {kinds:?}; per region (mutants, survived) {by_region:?}",
            all.len()
        );
        if baseline {
            eprintln!(
                "{n_in}->2 baseline: {} non-equivalent survivors",
                survivors.len()
            );
            continue;
        }
        assert!(
            survivors.is_empty(),
            "{n_in}->2: {} selector mutants survive every test:\n{}",
            survivors.len(),
            survivors.join("\n")
        );
    }
}
