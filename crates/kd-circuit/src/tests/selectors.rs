//! Selector-row tests of the block layout (spec 04 §4.4, 08 §8.6 Q18; review
//! `docs/reviews/hw-slot-q18.md`, finding 1).
//!
//! The coverage tests (`tests::coverage`) show that every constraint *expression* matters: each
//! constraint index is the unique catcher of some tamper. A selector, however, gates its
//! expression on many rows, and a layout edit that loses the selector on some of them (a carry
//! transition, a chain step, a path level) leaves every constraint index covered. Since
//! `layout::Factored` makes every selector identical in all blocks of a region, the smallest
//! such loss that reaches the verifier is one *pattern entry* of one region (one row of the head,
//! of a checksum block or of a path block; one in-block offset of every element-start, -middle
//! or -end chain block), or one segment offset of every input or of both outputs (a single
//! segment is caught by `segment_uniformity`). The tests here make every such entry matter:
//!
//! * `slot_lifetime_suffix_census` — the slot analogue of `lifetime_suffix_census`: every live
//!   transition of every slot register and of the auth-root register `AR` (written down from
//!   the documented semantics, not from `layout::logical_columns`), including the transitions a
//!   selector *writes* (the QB row, chain steps, compressions, path levels, AUTH), must catch a
//!   jump of the register.
//! * `rows_*` — row tampers, each asserting a violation on one named row: every slot
//!   permutation's input header, every chain end with `β = 0` (in one of two base signatures),
//!   every remainder relation, every path level's `LEFT`, node placement and the root, and every
//!   copy gap a value crosses.
//! * `selector_mutation_sweep` — clears every such pattern entry of every logical selector in
//!   turn (slot regions, inputs, outputs, tail) and replays all the tests above and in
//!   `tests::coverage` against the mutated AIR (window re-evaluation, no proofs). Every mutant
//!   must be killed; the replay is checked against real test runs by
//!   `crates/kd-circuit/scripts/layout_mutate.py`.
//!
//! The second base (`base2`) is the coverage base transaction with a synthetic height-20 slot:
//! every path level real with bit 1, and a randomizer chosen so that every checksum bit is 0 in
//! one of the two base signatures.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use kd_crypto::poseidon::Fe;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;

use super::coverage::{
    CARRIES, CENSUS_DELTAS, case_records, cell, census_records, documented_free, eval_window,
    group_of, lifetimes, live_registers, shape, trace_row, violated, workers,
};
use crate::air::{Group, TxAir};
use crate::hwsig;
use crate::layout::{self, AR, Factor, Row, S, Seg, TRACE_WIDTH};
use crate::poseidon::{F, ROWS_PER_PERM};
use crate::trace::{SlotW, Tamper, WitnessF};

const PH4: usize = ROWS_PER_PERM - 1;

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

// ------------------------------------------------------------------ the second base

/// The second base trace (module docs). Not a signature of a generated key: the slot, its auth
/// root and the type-1 input absorbing it are consistent, so the trace satisfies the AIR.
pub(super) struct Base2 {
    pub wf: WitnessF,
    pub trace: RowMajorMatrix<F>,
    pub pv: Vec<F>,
}

fn checksum(bits: &[bool; hwsig::N_CHAINS]) -> u32 {
    (0..hwsig::CSUM_BITS)
        .map(|j| u32::from(bits[hwsig::MSG_BITS + j]) << j)
        .sum()
}

pub(super) fn base2(n_in: usize) -> &'static Base2 {
    static B: [OnceLock<Base2>; 2] = [OnceLock::new(), OnceLock::new()];
    B[shape_idx(n_in)].get_or_init(|| {
        let base = &shape(n_in).0;
        let fe = |x: &F| Fe::new(x.as_canonical_u32()).expect("canonical");
        let txid: [Fe; hwsig::TXID_ELEMS] = base.wf.txid.each_ref().map(fe);
        let slot1 = &base.wf.slot;
        let bits1 = hwsig::encode(&hwsig::digest(
            slot1.q.as_canonical_u32(),
            &slot1.rho.each_ref().map(fe),
            &txid,
        ))
        .expect("the base signature encodes");
        let c1 = checksum(&bits1);
        let q2 = (1u32 << hwsig::H_MAX) - 1;
        let rho2 = (0u32..1 << 20)
            .find_map(|n| {
                let rho = [n, 1, 2, 3].map(Fe::reduce_u32);
                let bits = hwsig::encode(&hwsig::digest(q2, &rho, &txid))?;
                (checksum(&bits) & c1 == 0).then_some(rho)
            })
            .expect("a randomizer with complementary checksum bits");
        let mut wf = base.wf.clone();
        wf.slot = SlotW {
            q: F::from_u32(q2),
            h: hwsig::H_MAX,
            rho: rho2.map(|x| F::from_u32(x.value())),
            chains: slot1.chains.clone(),
            path: core::array::from_fn(|l| {
                core::array::from_fn(|k| F::from_usize(1_000 * l + 31 * k + 7))
            }),
        };
        let (trace, pv) = base.trace_of(wf.clone(), Tamper::None);
        assert!(
            violated(&base.air, &trace, &pv).is_empty(),
            "{n_in}->2 second base"
        );
        Base2 { wf, trace, pv }
    })
}

/// The honest trace and public values of base `b` (1 or 2).
fn honest(n_in: usize, b: u8) -> (&'static RowMajorMatrix<F>, &'static [F]) {
    static H: [OnceLock<(RowMajorMatrix<F>, Vec<F>)>; 2] = [OnceLock::new(), OnceLock::new()];
    if b == 2 {
        let b2 = base2(n_in);
        return (&b2.trace, &b2.pv);
    }
    let (t, pv) = H[shape_idx(n_in)].get_or_init(|| shape(n_in).0.honest());
    (t, pv)
}

/// Cell `(row, col)` of the honest trace of base `b`.
fn hv(n_in: usize, b: u8, row: usize, col: usize) -> F {
    honest(n_in, b).0.values[row * TRACE_WIDTH + col]
}

// ------------------------------------------------------------------ slot lifetime census

/// Live transitions `(name, r, col)` of the slot registers and of `AR`: the value of `col` on
/// row `r` is read later and equals the value on row `r − 1` (a carry) or is written from row
/// `r − 1` (`MSG.4` into `MU`, the QB row into `MU`, `ACCW`, `CSUM`, `KC`, a chain step into
/// `KC`, `CSUM`, `REM`, `MU`, a compression into `ACCW`, a path level into `QACC`, `NPASS`, AUTH
/// into `AR`). Written down from the slot semantics (`layout::slot` docs, spec 04 §4.2
/// constraints 12–15), independently of `layout::logical_columns`.
pub(super) fn slot_live_transitions(n_in: usize) -> Vec<(String, usize, usize)> {
    use layout::slot::*;
    let r4 = |k: usize| step_row(k) + PH4;
    let mut v = Vec::new();
    let mut add =
        |name: String, rows: std::ops::RangeInclusive<usize>, cols: std::ops::Range<usize>| {
            for r in rows {
                for c in cols.clone() {
                    v.push((name.clone(), r, c));
                }
            }
        };
    add(
        "Q".into(),
        MSG_ROW + 1..=path_row(H_MAX - 1) + PH4,
        Q..Q + 1,
    );
    add(
        "MU (head)".into(),
        MSG_ROW + PH4 + 1..=CHAIN_ROW,
        MU..MU + MSG_ELEMS,
    );
    for c in 0..MSG_ELEMS {
        // Cell c holds r_{c+j} after j element loads, live until the load of element c + j ≤ 5.
        let last_load = r4((MSG_ELEMS - 1 - c) * BITS_PER_ELEM);
        add(
            format!("MU[{c}]"),
            CHAIN_ROW + 1..=last_load,
            MU + c..MU + c + 1,
        );
    }
    for k in 0..N_CHAINS {
        let (j, last) = if k < MSG_BITS {
            (k % BITS_PER_ELEM, BITS_PER_ELEM - 1)
        } else {
            (k - MSG_BITS, CSUM_BITS - 1)
        };
        if j != last {
            add(
                format!("REM after step {k}"),
                r4(k) + 1..=r4(k + 1),
                REM..REM + 1,
            );
        }
    }
    add("CSUM".into(), CHAIN_ROW..=r4(MSG_BITS), CSUM..CSUM + 1);
    add("KC".into(), CHAIN_ROW..=step_row(N_CHAINS - 1), KC..KC + 1);
    for t in 0..N_PAIRS {
        let b0 = CHAIN_ROW + t * layout::BLOCK;
        add(
            format!("PEND {t}"),
            b0 + PH4 + 1..=b0 + 2 * ROWS_PER_PERM,
            PEND..PEND + 8,
        );
    }
    add("ACCW".into(), CHAIN_ROW..=PATH_ROW - 1, ACCW..ACCW + 8);
    for l in 0..H_MAX {
        let r0 = path_row(l);
        let from = if l > 0 && r0.is_multiple_of(layout::BLOCK) {
            r0 - 1
        } else {
            r0
        };
        add(format!("LEFT {l}"), r0 + 1..=r0 + PH4, LEFT..LEFT + 8);
        for (n, c) in [("BITP", BITP), ("PASS", PASS)] {
            add(format!("{n} {l}"), from + 1..=r0 + PH4, c..c + 1);
        }
        // QACC and NPASS of level l > 0 are written by level l − 1 into row `from`.
        let first = if l > 0 { from } else { from + 1 };
        for (n, c) in [("QACC", QACC), ("NPASS", NPASS)] {
            add(format!("{n} {l}"), first..=r0 + PH4, c..c + 1);
        }
    }
    add(
        "AR".into(),
        AUTH_ROW + ROWS_PER_PERM..=layout::in_perm(n_in - 1, layout::inp::AK) + PH4,
        AR..AR + 8,
    );
    v
}

/// The constraints a jump of `col` from row `r` on violates on the window `(r − 1, r)`.
fn jump_window(air: &TxAir, t: &RowMajorMatrix<F>, pv: &[F], r: usize, col: usize) -> Vec<usize> {
    let mut next = trace_row(t, r).to_vec();
    next[col] += F::ONE;
    eval_window(air, trace_row(t, r - 1), &next, pv, r - 1, r == 1, false)
}

/// Every live transition of every slot register and of `AR`, in both shapes, catches a jump of
/// the register (by a constraint of the slot group). This is the census the single-cell census
/// cannot make: a carry or a write lost on one transition (review Q18, finding 1).
#[test]
fn slot_lifetime_suffix_census() {
    for n_in in [2, 8] {
        let (base, ranges) = shape(n_in);
        let (h, pv) = honest(n_in, 1);
        let jobs = slot_live_transitions(n_in);
        let bad: Vec<String> = par_map(&jobs, |(name, r, col)| {
            let got = jump_window(&base.air, h, pv, *r, *col);
            (got.is_empty() || got.iter().any(|&k| group_of(ranges, k).0 != Group::Slot))
                .then(|| format!("{name}: row {r} col {col} violates {got:?}"))
        })
        .into_iter()
        .flatten()
        .collect();
        assert!(
            bad.is_empty(),
            "{n_in}->2: {} of {} slot register jumps not caught:\n{}",
            bad.len(),
            jobs.len(),
            bad.join("\n")
        );
        eprintln!("{n_in}->2: {} slot register transitions", jobs.len());
    }
}

// ------------------------------------------------------------------ row tampers

/// A row tamper: `tamper` on the witness of base `base` (1 or 2), then the cell edits
/// `(row, col, delta)`; it must violate a constraint on the window of `row`.
pub(super) struct RowCase {
    pub family: &'static str,
    pub name: String,
    base: u8,
    tamper: Tamper,
    edits: Vec<(usize, usize, F)>,
    pub row: usize,
}

fn row_case(
    family: &'static str,
    name: String,
    base: u8,
    tamper: Tamper,
    edits: Vec<(usize, usize, F)>,
    row: usize,
) -> RowCase {
    RowCase {
        family,
        name,
        base,
        tamper,
        edits,
        row,
    }
}

fn one_jump(row: usize, col: usize, d: F) -> Tamper {
    let mut a = [(0, 0, F::ZERO); 4];
    a[0] = (row, col, d);
    Tamper::SlotJumps(a)
}

/// The row tampers of shape `n_in` (module docs). Bases are chosen by the honest values: a
/// chain-end tamper needs `β = 0`, which every checksum chain has in one of the two bases.
#[allow(clippy::too_many_lines)]
pub(super) fn row_cases(n_in: usize) -> Vec<RowCase> {
    use layout::slot::*;
    let r4 = |k: usize| step_row(k) + PH4;
    let one = F::ONE;
    let pc = |row: usize, col: usize| Tamper::PermCell { row, col };
    let beta = |b: u8, k: usize| hv(n_in, b, r4(k), BETA);
    let zero_base = |k: usize| [1u8, 2].into_iter().find(|&b| beta(b, k) == F::ZERO);
    let mut v = Vec::new();

    // Every slot permutation's input header (cell 0: a domain constant or the accumulator).
    let mut perms = vec![("MSG".to_string(), MSG_ROW)];
    perms.extend((0..N_CHAINS).map(|k| (format!("STEP{k}"), step_row(k))));
    perms.extend((0..N_PAIRS).map(|t| (format!("ABS{t}"), absorb_row(t))));
    perms.extend((0..H_MAX).map(|l| (format!("PATH{l}"), path_row(l))));
    perms.push(("AUTH".into(), AUTH_ROW));
    for (name, row) in perms {
        v.push(row_case(
            "header",
            format!("{name}.0 cell 0"),
            1,
            pc(row, 0),
            vec![],
            row,
        ));
    }

    // Chain ends of β = 0 steps: the even end in PEND, the odd end into the compression.
    for k in 0..N_CHAINS {
        let Some(b) = zero_base(k) else { continue };
        let tamper = if k.is_multiple_of(2) {
            one_jump(r4(k), PEND, one)
        } else {
            pc(absorb_row(k / 2), 16)
        };
        v.push(row_case(
            "chain end",
            format!("end {k} (base {b})"),
            b,
            tamper,
            vec![],
            r4(k),
        ));
    }

    // Remainder relations: the loaded value off by 2 at every step; the next remainder off by
    // one (with the next bit raised from 0 to 1, so the next relation still holds).
    for k in 0..N_CHAINS {
        let (j, last) = if k < MSG_BITS {
            (k % BITS_PER_ELEM, BITS_PER_ELEM - 1)
        } else {
            (k - MSG_BITS, CSUM_BITS - 1)
        };
        let loaded = match (j, k < MSG_BITS) {
            (0, true) => MU,
            (0, false) => CSUM,
            _ => REM,
        };
        v.push(row_case(
            "remainder",
            format!("step {k} loaded value + 2"),
            1,
            Tamper::None,
            vec![(r4(k), loaded, F::TWO)],
            r4(k),
        ));
        if j != last
            && let Some(b) = zero_base(k + 1)
        {
            let mut edits: Vec<_> = (r4(k) + 1..=r4(k + 1)).map(|r| (r, REM, one)).collect();
            edits.push((r4(k + 1), BETA, one));
            v.push(row_case(
                "remainder",
                format!("step {k} next remainder + 1 (base {b})"),
                b,
                Tamper::None,
                edits,
                r4(k),
            ));
        }
    }

    // Path levels in both bases: LEFT off the level's input, the node entering the level, the
    // root and the height entering AUTH.
    for b in [1u8, 2] {
        for l in 0..H_MAX {
            let r0 = path_row(l);
            v.push(row_case(
                "path",
                format!("LEFT {l} (base {b})"),
                b,
                one_jump(r0, LEFT, one),
                vec![],
                r0,
            ));
            let side = if hv(n_in, b, r0, BITP) == F::ZERO {
                2
            } else {
                10
            };
            let at = if l == 0 {
                PATH_ROW - 1
            } else {
                path_row(l - 1) + PH4
            };
            v.push(row_case(
                "path",
                format!("node into level {l} (base {b})"),
                b,
                pc(r0, side),
                vec![],
                at,
            ));
        }
        for (what, col) in [("root", 2), ("height", 1)] {
            v.push(row_case(
                "path",
                format!("{what} into AUTH (base {b})"),
                b,
                pc(AUTH_ROW, col),
                vec![],
                path_row(H_MAX - 1) + PH4,
            ));
        }
    }

    // Copy gaps: the next permutation's input changed, the gap keeps the value its own row
    // computes (so only the copy breaks). Slot, the dummy input (no Merkle check, so a changed
    // node does not need a rebuilt tree; `segment_uniformity` speaks for the other inputs), both
    // outputs.
    let height = shape(n_in).0.air.height();
    let rows = layout::schedule(n_in, height);
    let dummy = n_in - 1;
    for (g, k) in rows.iter().enumerate() {
        let wanted = match k.seg {
            Seg::Slot | Seg::Out(_) => true,
            Seg::In(i) => i == dummy,
            _ => false,
        };
        if k.row == Row::Gap && wanted && rows[g + 1].perm().is_some_and(|(_, ph)| ph == 0) {
            v.push(row_case(
                "copy gap",
                format!("gap row {g} ({:?})", k.seg),
                1,
                pc(g + 1, 23),
                vec![(g, S + 23, -one)],
                g,
            ));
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
        let b2 = base2(n_in);
        par_map(&cases, |c| {
            let wf = if c.base == 2 {
                b2.wf.clone()
            } else {
                base.wf.clone()
            };
            let (mut t, pv) = base.trace_of(wf, c.tamper);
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

/// Every slot permutation (message digest, 152 chain steps, 76 compressions, 20 path levels,
/// AUTH): a changed input header violates its input constraints on its phase-0 row.
#[test]
fn rows_permutation_inputs() {
    assert_rows("header");
}

/// Every chain with `β = 0` in one of the two bases: a changed end violates `Step1Out` /
/// `Step2Out` on its step row.
#[test]
fn rows_chain_ends() {
    assert_rows("chain end");
}

/// Every step's remainder relation: the loaded value and the next remainder.
#[test]
fn rows_remainders() {
    assert_rows("remainder");
}

/// Every path level in both bases (pass-through and real levels, both bits): `LEFT`, the node
/// placement, the root and the height entering AUTH.
#[test]
fn rows_path() {
    assert_rows("path");
}

/// Every copy gap of the slot, of an input and of both outputs.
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
    /// Pattern offset (slot regions), segment offset (inputs, outputs) or tail row offset.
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
/// is not a global phase column, in every slot region; each segment offset in all inputs and in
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
    let slot_kinds = [
        "head",
        "element start",
        "element middle",
        "element end",
        "checksum",
        "path",
    ];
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
        for kind in slot_kinds {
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
/// that existed before this module (no second base, row tampers, slot census or Merkle-bit
/// lifetimes): `selector_mutation_baseline`.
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
    for b in [1u8, 2] {
        if baseline && b == 2 {
            continue;
        }
        let (t, pv) = honest(n_in, b);
        for &r in &rows {
            if !eval(trace_row(t, r), trace_row(t, (r + 1) % h), pv, r).is_empty() {
                return format!("honest base {b}");
            }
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
    let (t1, pv1) = honest(n_in, 1);
    for &(r, col) in rows
        .iter()
        .filter(|_| !baseline)
        .flat_map(|r| ctx.slot_jobs_at.get(r).into_iter().flatten())
    {
        if jump_window(&mair, t1, pv1, r, col).is_empty() {
            return "slot lifetime census".into();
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
    /// Slot lifetime-census jobs `(r, col)` by the window's local row `r − 1`.
    slot_jobs_at: BTreeMap<usize, Vec<(usize, usize)>>,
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
        slot_jobs_at: BTreeMap::new(),
        lifetime_jobs_at: BTreeMap::new(),
        cases_at: BTreeMap::new(),
        cells_at: BTreeMap::new(),
    };
    for (i, r) in row_records(n_in).iter().enumerate() {
        ctx.rows_at.entry(r.row).or_default().push(i);
    }
    for (_, r, col) in slot_live_transitions(n_in) {
        ctx.slot_jobs_at.entry(r - 1).or_default().push((r, col));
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
        if !documented_free(rows[c.row], &live[c.row], c.col) {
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

/// Mutants equivalent to the real AIR, with the reason: the layout carries `REM` and `KC` on
/// every chain row that does not write them (`layout::logical_columns`), also over rows where
/// the value is never read before it is rewritten; losing such a carry changes nothing. The
/// sweep fails on any other survivor.
const EQUIVALENT: &[(&str, &str, &[usize], &str)] = &[
    (
        "CarryRem",
        "element start",
        &[1, 2],
        "REM before the element's first step, which loads MU",
    ),
    (
        "CarryRem",
        "element end",
        &[11, 12, 13, 14, 15],
        "REM after the element's last bit, which has no next remainder",
    ),
    (
        "CarryRem",
        "checksum",
        &[11, 12, 13],
        "REM after the last checksum bit",
    ),
    (
        "CarryRem",
        "checksum",
        &[16, 17, 18],
        "REM before the checksum load, which reads CSUM",
    ),
    (
        "CarryKc",
        "checksum",
        &[5, 6, 7, 8, 10, 11, 12, 13],
        "KC after the input of the last chain step",
    ),
];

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
