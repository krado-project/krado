//! Precise negative tests and constraint coverage.
//!
//! Every constraint of the AIR, signature slot included (D153, spec 08 §8.6 Q18), identified by
//! its index in evaluation order (the index `p3_air::check_all_constraints` reports), is the
//! **only** constraint violated by at least one tampered trace. Equivalently: removing any single
//! constraint (`TxAir::without_constraint`) lets a forged trace through, so no constraint is
//! redundant and every constraint is exercised by a test that fails if it is removed. This
//! covers the constraint *expressions* only: narrowing a constraint's selector to fewer rows
//! leaves every index covered here; those mutants are the subject of `tests::selectors`
//! (review `docs/reviews/hw-slot-q18.md`, finding 1). The tampers keep
//! every value derived from the broken relation consistent (`trace::Tamper`, plus edits of the
//! witness, of trace cells nothing else reads, and of public values), grouped by family below.
//!
//! `coverage_2_to_2` and `coverage_8_to_2` only evaluate constraints on traces (no
//! proofs). The named tests at the end additionally prove the tampered trace against the AIR
//! without the violated constraint and check that the full verifier rejects that proof.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::OnceLock;

use p3_air::{Air, BaseAir, DebugConstraintBuilder, check_all_constraints};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::{RowMajorMatrix, RowMajorMatrixView};
use p3_matrix::stack::ViewPair;

use super::{params, pv_from, rebuild_tree};
use crate::air::{Group, TxAir};
use crate::layout::{
    self, ACC, AR, BIT, DM, MERKLE_DEPTH, N_OUT, R, RA, RB, ROWS_PER_INPUT, ROWS_PER_OUTPUT, S,
    TRACE_WIDTH, V, pv,
};
use crate::poseidon::{F, ROWS_PER_PERM, WIDTH};
use crate::stark::{Analysis, StarkProver, StarkVerifier};
use crate::testkit::Tx;
use crate::trace::{Tamper, WitnessF, generate};
use crate::witness;

// ------------------------------------------------------------------ evaluation

/// Indices of the constraints violated on some row of `trace`.
pub(super) fn violated(air: &TxAir, trace: &RowMajorMatrix<F>, pv: &[F]) -> BTreeSet<usize> {
    check_all_constraints(air, trace, pv, None)
        .failures
        .into_iter()
        .map(|f| f.constraint)
        .collect()
}

/// Indices of the constraints violated by the window `(row, row + 1)` only.
pub(super) fn violated_at(
    air: &TxAir,
    trace: &RowMajorMatrix<F>,
    pv: &[F],
    row: usize,
) -> Vec<usize> {
    let h = air.height();
    let w = TRACE_WIDTH;
    let next = (row + 1) % h;
    let local = &trace.values[row * w..(row + 1) * w];
    let nxt = &trace.values[next * w..(next + 1) * w];
    eval_window(air, local, nxt, pv, row, row == 0, row == h - 1)
}

/// Indices of the constraints violated by the window `(local, nxt)` with the periodic values
/// of row `row` and the given first-row / last-row flags (transition = not last).
pub(super) fn eval_window(
    air: &TxAir,
    local: &[F],
    nxt: &[F],
    pv: &[F],
    row: usize,
    first: bool,
    last: bool,
) -> Vec<usize> {
    let periodic = air.periodic_values(row);
    let mut b = DebugConstraintBuilder::new(
        row,
        ViewPair::new(
            RowMajorMatrixView::new_row(local),
            RowMajorMatrixView::new_row(nxt),
        ),
        ViewPair::new(
            RowMajorMatrixView::new(&[], 0),
            RowMajorMatrixView::new(&[], 0),
        ),
        pv,
        F::from_bool(first),
        F::from_bool(last),
        F::from_bool(!last),
        &periodic,
    );
    air.eval(&mut b);
    b.into_failures()
        .into_iter()
        .map(|f| f.constraint)
        .collect()
}

/// Constraint groups in evaluation order (`TxAir::eval`).
const GROUPS: [Group; 15] = [
    Group::Perm,
    Group::Sponge,
    Group::C1,
    Group::C2,
    Group::C3,
    Group::C4,
    Group::C5,
    Group::C6,
    Group::C7,
    Group::C8,
    Group::C9,
    Group::C10,
    Group::C11,
    Group::Slot,
    Group::Regs,
];

/// The index range of every constraint group.
pub(super) fn group_ranges(air: &TxAir) -> Vec<(Group, Range<usize>)> {
    let total = Analysis::of(air).constraints;
    let mut at = 0;
    let mut out = Vec::new();
    for g in GROUPS {
        let n = total - Analysis::of(&air.without(g)).constraints;
        out.push((g, at..at + n));
        at += n;
    }
    assert_eq!(at, total, "groups partition the constraints");
    out
}

pub(super) type Shape = (Base, Vec<(Group, Range<usize>)>);

/// The base transaction of shape `n_in` and its constraint group ranges (computed once).
pub(super) fn shape(n_in: usize) -> &'static Shape {
    static SHAPES: [OnceLock<Shape>; 2] = [OnceLock::new(), OnceLock::new()];
    SHAPES[usize::from(n_in == 8)].get_or_init(|| {
        let base = Base::new(n_in);
        let ranges = group_ranges(&base.air);
        (base, ranges)
    })
}

pub(super) fn group_of(ranges: &[(Group, Range<usize>)], idx: usize) -> (Group, usize) {
    let (g, r) = ranges
        .iter()
        .find(|(_, r)| r.contains(&idx))
        .expect("index in range");
    (*g, idx - r.start)
}

// ------------------------------------------------------------------ base transaction

/// Values whose 16-bit limbs all lie in `[1, 2^16 − 2]`, so every limb can move by ±1.
const IN0: u64 = 0x7123_4567_89ab_cdef;
const OUT: [u64; 2] = [0x2111_1111_1111_1111, 0x3222_2222_2222_2222];

/// Input perm indices (5 rows each) of an input segment.
const NK: usize = 0;
const AK: usize = 1;
const OK1: usize = 2;
const OK2: usize = 3;
const PD1: usize = 4;
const PD2: usize = 5;
const NF1: usize = 6;
const NF2: usize = 7;
const CM1: usize = 8;
const CM2: usize = 9;
const CM3: usize = 10;
const fn merkle(l: usize) -> usize {
    11 + l
}
/// Output perm indices.
const RHO: usize = 0;
const OCM1: usize = 1;
const OCM2: usize = 2;
const OCM3: usize = 3;

/// A rich honest transaction: input 0 real, inputs `1 .. n_in − 1` real (8→2), the last
/// input a dummy; all limbs of all values and of the fee in `[1, 2^16 − 2]`.
pub(super) struct Base {
    pub n_in: usize,
    pub air: TxAir,
    pub tx: Tx,
    pub wf: WitnessF,
    /// The honest trace's signature-slot rows (the slot tampers pick rows and deltas by them).
    pub slot: Vec<F>,
}

/// The checksum (number of zero message bits) of the signature in `wf`'s slot.
pub(super) fn base_checksum(wf: &WitnessF) -> u32 {
    let fe = |x: &F| kd_crypto::poseidon::Fe::new(x.as_canonical_u32()).expect("canonical");
    let txid = wf.txid.each_ref().map(fe);
    let bits = crate::hwsig::encode(&crate::hwsig::digest(
        wf.slot.q.as_canonical_u32(),
        &wf.slot.rho.each_ref().map(fe),
        &txid,
    ))
    .expect("the base signature encodes");
    (0..crate::hwsig::CSUM_BITS)
        .map(|j| u32::from(bits[crate::hwsig::MSG_BITS + j]) << j)
        .sum()
}

impl Base {
    pub fn new(n_in: usize) -> Self {
        let mut ins = vec![(IN0, false)];
        for k in 1..n_in - 1 {
            ins.push((0x0101_0101_0101_0101 * (k as u64 + 1), false));
        }
        ins.push((0, true));
        // Input 0 is an authorized note (owner type 1) of a height-3 key signing with leaf 5:
        // the slot has real and pass-through path levels and both bit values.
        let mut key = crate::hwsig::SigningKey::generate(
            core::array::from_fn(|k| {
                kd_crypto::poseidon::Fe::reduce_u32(31 + u32::try_from(k).expect("k"))
            }),
            3,
        )
        .expect("key");
        for t in 0..5u8 {
            key.sign(&[t; 32]).expect("leaf");
        }
        // The base signature's checksum must stay below 64 (bit 6 clear), so that the second
        // base of `tests::selectors` can find a randomizer whose checksum shares no bit with it
        // (every checksum bit 0 in one of the two signatures). The checksum depends on the hash,
        // so the transaction seed is the first one from 500 + n_in on (steps of 1 000) that gives
        // such a signature.
        let (tx, wf) = (0u64..256)
            .find_map(|k| {
                let mut key = key.clone();
                let tx = crate::testkit::build_tx_auth(
                    500 + n_in as u64 + 1_000 * k,
                    &ins,
                    OUT,
                    &[0],
                    Some(&mut key),
                );
                let wf = witness::from_core(
                    &tx.statement,
                    &tx.witness,
                    &crate::testkit::test_dummy_seed(2),
                )
                .expect("witness");
                (base_checksum(&wf) < 64).then_some((tx, wf))
            })
            .expect("a base transaction with a checksum below 64");
        let rich = |v: &[F; 4]| {
            v.iter()
                .all(|x| (1..0xffff).contains(&x.as_canonical_u32()))
        };
        assert!(wf.inputs[..n_in - 1].iter().all(|i| rich(&i.v)));
        assert!(wf.outputs.iter().all(|o| rich(&o.v)) && rich(&wf.fee));
        let air = TxAir::new(n_in, params().trace_height(n_in));
        let (t, _) = generate(&wf, air.height(), Tamper::None);
        let slot = t.values[..layout::SLOT_ROWS * TRACE_WIDTH].to_vec();
        Self {
            n_in,
            air,
            tx,
            wf,
            slot,
        }
    }

    /// Cell `(row, col)` of the honest slot.
    pub fn sv(&self, row: usize, col: usize) -> F {
        self.slot[row * TRACE_WIDTH + col]
    }

    /// The dummy input.
    pub fn d(&self) -> usize {
        self.n_in - 1
    }

    /// Trace and public values of `wf` under `tamper`; the Merkle paths of the real inputs
    /// are rebuilt over the leaves the trace uses, the public values are what it computes.
    pub fn trace_of(&self, mut wf: WitnessF, tamper: Tamper) -> (RowMajorMatrix<F>, Vec<F>) {
        rebuild_tree(&mut wf, tamper, self.air.height());
        let (trace, comp) = generate(&wf, self.air.height(), tamper);
        for i in 0..self.n_in {
            if wf.inputs[i].dummy == F::ZERO {
                assert_eq!(comp.roots[i], comp.roots[0], "{tamper:?}: test tree");
            }
        }
        let pv = pv_from(&self.tx.statement, &wf, &comp, 0);
        (trace, pv)
    }

    pub fn honest(&self) -> (RowMajorMatrix<F>, Vec<F>) {
        self.trace_of(self.wf.clone(), Tamper::None)
    }
}

fn in_row(i: usize, perm: usize, phase: usize) -> usize {
    layout::in_perm(i, perm) + phase
}

fn out_row(n_in: usize, j: usize, perm: usize, phase: usize) -> usize {
    layout::out_perm(n_in, j, perm) + phase
}

fn in_rc(i: usize) -> usize {
    layout::in_rc(i)
}

fn out_rc(n_in: usize, j: usize) -> usize {
    layout::out_rc(n_in, j)
}

fn fee_row(n_in: usize) -> usize {
    layout::fee_row(n_in)
}

fn bal_row(n_in: usize) -> usize {
    layout::bal_row(n_in)
}

/// Last row of input segment `i`.
fn in_end(i: usize) -> usize {
    layout::input_row(i) + ROWS_PER_INPUT - 1
}

pub(super) fn trace_row(t: &RowMajorMatrix<F>, row: usize) -> &[F] {
    &t.values[row * TRACE_WIDTH..(row + 1) * TRACE_WIDTH]
}

pub(super) fn cell(t: &mut RowMajorMatrix<F>, row: usize, col: usize) -> &mut F {
    &mut t.values[row * TRACE_WIDTH + col]
}

/// Writes the 16 bits of `value` as limb `l` of a range-check row.
fn write_limb(t: &mut RowMajorMatrix<F>, row: usize, l: usize, value: u32) {
    assert!(value < 1 << 16);
    for b in 0..16 {
        *cell(t, row, 16 * l + b) = F::from_bool((value >> b) & 1 == 1);
    }
}

fn signed(x: F) -> i64 {
    let v = i64::from(x.as_canonical_u32());
    let p = i64::from(F::ORDER_U32);
    if v > p / 2 { v - p } else { v }
}

/// The integer carries of the balance row (panics if they are not in `[−16, 16)`).
fn carries_of(n_in: usize, t: &RowMajorMatrix<F>, pv: &[F]) -> [i64; 3] {
    let row = bal_row(n_in);
    let inv = F::from_u32(1 << 16).inverse();
    let mut prev = F::ZERO;
    let mut c = [0i64; 3];
    for k in 0..3 {
        let acc = t.values[row * TRACE_WIDTH + ACC + k];
        let x = (acc - pv[pv::fee(n_in) + k] + prev) * inv;
        c[k] = signed(x);
        assert!((-16..16).contains(&c[k]), "carry {k} = {}", c[k]);
        prev = x;
    }
    c
}

/// Writes carries `c` (as `c + 16` in 5 bits each) into the balance row.
fn set_carries(n_in: usize, t: &mut RowMajorMatrix<F>, c: [i64; 3]) {
    let row = bal_row(n_in);
    for (k, &ck) in c.iter().enumerate() {
        let x = u32::try_from(ck + 16).expect("carry range");
        for b in 0..5 {
            *cell(t, row, S + 5 * k + b) = F::from_bool((x >> b) & 1 == 1);
        }
    }
}

fn fix_carries(n_in: usize, t: &mut RowMajorMatrix<F>, pv: &[F]) {
    let c = carries_of(n_in, t, pv);
    set_carries(n_in, t, c);
}

// ------------------------------------------------------------------ tamper catalogue

type Build = Box<dyn Fn(&Base) -> (RowMajorMatrix<F>, Vec<F>) + Send + Sync>;

/// One tampered trace.
pub(super) struct Case {
    /// Tamper family.
    pub family: &'static str,
    /// Description.
    pub name: String,
    /// Expected to violate nothing (an intentionally free cell or witness input).
    pub free: bool,
    pub build: Build,
}

fn case(
    family: &'static str,
    name: String,
    build: impl Fn(&Base) -> (RowMajorMatrix<F>, Vec<F>) + Send + Sync + 'static,
) -> Case {
    Case {
        family,
        name,
        free: false,
        build: Box::new(build),
    }
}

fn tamper(family: &'static str, name: String, t: Tamper) -> Case {
    case(family, name, move |b| b.trace_of(b.wf.clone(), t))
}

/// A case built from an edited witness.
fn edited(
    family: &'static str,
    name: String,
    t: Tamper,
    edit: impl Fn(&Base, &mut WitnessF) + Send + Sync + 'static,
    post: impl Fn(&Base, &mut RowMajorMatrix<F>, &mut Vec<F>) + Send + Sync + 'static,
) -> Case {
    case(family, name, move |b| {
        let mut wf = b.wf.clone();
        edit(b, &mut wf);
        let (mut tr, mut pv) = b.trace_of(wf, t);
        post(b, &mut tr, &mut pv);
        (tr, pv)
    })
}

/// A case that edits the honest trace / public values only.
fn post(
    family: &'static str,
    name: String,
    f: impl Fn(&Base, &mut RowMajorMatrix<F>, &mut Vec<F>) + Send + Sync + 'static,
) -> Case {
    edited(family, name, Tamper::None, |_, _| {}, f)
}

fn none(_: &Base, _: &mut RowMajorMatrix<F>, _: &mut Vec<F>) {}

/// Witness input cells of the phase-0 rows (absorbed values that are private and free).
fn witness_cells(perm: &str) -> Vec<usize> {
    match perm {
        "PD1" => vec![10, 11],              // d[0..2]
        "PD2" => vec![0, 1],                // d[2..4]
        "CM2" | "OCM2" => vec![10, 11],     // rcm[0..2]
        "CM3" | "OCM3" => (0..6).collect(), // rcm[2..8]
        "OCM1" => (2..10).collect(),        // pd_j
        _ => vec![],
    }
}

/// All tampered traces for shape `n_in`.
#[allow(clippy::too_many_lines)]
pub(super) fn cases(n_in: usize) -> Vec<Case> {
    let d = n_in - 1;
    let pc = |row: usize, col: usize| Tamper::PermCell { row, col };
    let mut v = Vec::new();

    // Permutation rounds: every S/A cell of rows 1–4 and every A cell of row 0, in output 1's
    // CM2 (its output only reaches `cm_out[1]`). A[23] of phase 2 is the one free cell.
    for phase in 0..ROWS_PER_PERM {
        let from = if phase == 0 { WIDTH } else { 0 };
        for col in from..2 * WIDTH {
            let mut c = tamper(
                "perm round",
                format!("out1 CM2.{phase} cell {col}"),
                pc(out_row(n_in, 1, OCM2, phase), col),
            );
            c.free = phase == 2 && col == 2 * WIDTH - 1;
            v.push(c);
        }
    }

    // Phase-0 inputs of every permutation kind (the dummy input's segment and output 1):
    // sponge length, domain, zero capacity, zero padding, absorbed registers, chaining values
    // and public `nf[0]`; the private witness cells must be free.
    let firsts: [(&str, usize); 15] = [
        ("NK", in_row(d, NK, 0)),
        ("AK", in_row(d, AK, 0)),
        ("OK1", in_row(d, OK1, 0)),
        ("OK2", in_row(d, OK2, 0)),
        ("PD1", in_row(d, PD1, 0)),
        ("PD2", in_row(d, PD2, 0)),
        ("NF1", in_row(d, NF1, 0)),
        ("NF2", in_row(d, NF2, 0)),
        ("CM1", in_row(d, CM1, 0)),
        ("CM2", in_row(d, CM2, 0)),
        ("CM3", in_row(d, CM3, 0)),
        ("RHO", out_row(n_in, 1, RHO, 0)),
        ("OCM1", out_row(n_in, 1, OCM1, 0)),
        ("OCM2", out_row(n_in, 1, OCM2, 0)),
        ("OCM3", out_row(n_in, 1, OCM3, 0)),
    ];
    for (name, row) in firsts {
        let free = witness_cells(name);
        for col in 0..WIDTH {
            if name == "OK1" && col == 2 {
                continue;
            }
            let mut c = tamper("hash input", format!("{name}.0 cell {col}"), pc(row, col));
            c.free = free.contains(&col);
            v.push(c);
        }
    }

    // The owner-type flag of OK1 is 2 (X = ak + 2·(A − ak) is absorbed consistently): only its
    // booleanity fails.
    v.push(edited(
        "hash input",
        "type flag 2".into(),
        Tamper::None,
        |b, w| w.inputs[b.d()].ty = F::TWO,
        none,
    ));
    // Copy gaps: one `S` cell of the gap row of the dummy input's idle last block.
    for k in 0..WIDTH {
        v.push(post("gap", format!("copy gap cell {k}"), move |b, t, _| {
            *cell(t, in_end(b.d()), S + k) += F::ONE;
        }));
    }
    // The bit of Merkle level 1 at its phase-0 row differs from the bit the gap before it
    // carries (the placement uses the gap's copy).
    v.push(post(
        "gap",
        "bit carried across a gap".into(),
        move |b, t, _| {
            let c = cell(t, in_row(b.d(), merkle(1), 0), BIT);
            *c = F::ONE - *c;
        },
    ));

    // Signature slot: every phase-0 cell of the slot's permutation kinds (message digest, chain
    // steps of a message and of the checksum element, compressions, path levels with and
    // without a gap before them, the auth root); the generator recomputes the permutation and
    // everything downstream from the changed input. The witness cells are free: the randomizer
    // ρ, the chain values (an end is the chain value or the step's output) and the siblings
    // (leaf 5 of a height-3 key: bits 1, 0, 1, then pass-through levels with bit 0). The odd
    // chain ends a compression absorbs are in `slot_cases` (at a β = 0 chain).
    {
        use layout::slot;
        let sib = |l: usize| {
            if l < 3 && (5 >> l) & 1 == 1 {
                2..10
            } else {
                10..18
            }
        };
        let mut perms: Vec<(String, usize, Range<usize>, Range<usize>)> =
            vec![("MSG".into(), slot::MSG_ROW, 0..WIDTH, 2..6)];
        for k in [0, 1, 24, 144, 145, 151] {
            perms.push((format!("STEP{k}"), slot::step_row(k), 0..WIDTH, 2..10));
        }
        for t in [0, 37, 75] {
            perms.push((format!("ABS{t}"), slot::absorb_row(t), 0..16, 0..0));
        }
        for l in [0, 1, 2, 3, 19] {
            perms.push((format!("PATH{l}"), slot::path_row(l), 0..WIDTH, sib(l)));
        }
        perms.push(("AUTH".into(), slot::AUTH_ROW, 0..WIDTH, 0..0));
        for (name, row, cols, free) in perms {
            for col in cols {
                let mut c = tamper("slot", format!("{name}.0 cell {col}"), pc(row, col));
                c.free = free.contains(&col);
                v.push(c);
            }
        }
    }

    slot_cases(&mut v);

    // Registers: wrong initial value (`Set*`) and jumps inside a lifetime (carries).
    for k in 0..8 {
        v.push(tamper(
            "register",
            format!("sk carry {k}"),
            Tamper::SkCarry { i: d, k },
        ));
        for carry in [false, true] {
            v.push(tamper(
                "register",
                format!("nk {k} carry={carry}"),
                Tamper::NkReg { i: d, k, carry },
            ));
            v.push(tamper(
                "register",
                format!("pd {k} carry={carry}"),
                Tamper::PdReg { i: d, k, carry },
            ));
        }
        v.push(tamper(
            "register",
            format!("rho carry {k}"),
            Tamper::RhoCarry { i: d, k },
        ));
        v.push(tamper(
            "register",
            format!("rho_out {k}"),
            Tamper::RhoOut { j: 1, k },
        ));
    }
    for k in 0..4 {
        // V of output 1 jumps by e_k after CM1.4; output 0 gives up one unit to rebalance.
        v.push(edited(
            "register",
            format!("V carry {k}"),
            Tamper::VJump { j: 1, k },
            move |_, w| w.outputs[0].v[k] -= F::ONE,
            none,
        ));
    }
    // V of input 0 jumps by e_k after CM1.4 (the commitment absorbs v, the range check and the
    // balance see v + e_k: inflation); output 0 takes the extra unit.
    let jumps = [
        ("CM2.0", in_row(0, CM2, 0) - layout::input_row(0)),
        ("M6.0", in_row(0, merkle(6), 0) - layout::input_row(0)),
        ("range check", in_rc(0) - layout::input_row(0)),
    ];
    for k in 0..4 {
        for (at, from) in jumps {
            v.push(edited(
                "register",
                format!("input V carry {k} from {at}"),
                Tamper::VJumpIn { i: 0, k, from },
                move |_, w| w.outputs[0].v[k] += F::ONE,
                none,
            ));
        }
    }
    v.push(post("register", "dummy flag carry".into(), |b, t, _| {
        for r in in_rc(b.d())..=in_end(b.d()) {
            *cell(t, r, DM) = F::ZERO;
        }
    }));

    // Merkle path of the dummy input (no root check, so no tree to rebuild). Every element at
    // levels 0 (leaf), 3 and 4, and one element at every other level (each level has its own
    // selector rows): feed-forward start and carry, node placement by either bit, H2 zero
    // padding, position bit.
    for l in 0..MERKLE_DEPTH {
        let ks: Vec<usize> = if matches!(l, 0 | 3 | 4) {
            (0..10).collect()
        } else {
            vec![l % 10]
        };
        for &k in &ks {
            let phases: &[usize] = if l == 3 { &[0, 2] } else { &[0] };
            for &phase in phases {
                v.push(tamper(
                    "merkle",
                    format!("feed-forward {k} at level {l} from phase {phase}"),
                    Tamper::FeedForward { i: d, l, k, phase },
                ));
            }
            for bit in [0, 1] {
                v.push(edited(
                    "merkle",
                    format!("node {k} into level {l} placed by bit {bit}"),
                    Tamper::Node { i: d, l, k },
                    move |b, w| w.inputs[b.d()].bits[l] = F::from_u32(bit),
                    none,
                ));
            }
        }
        for col in 20..WIDTH {
            v.push(tamper(
                "merkle",
                format!("M{l}.0 cell {col}"),
                pc(in_row(d, merkle(l), 0), col),
            ));
        }
        v.push(tamper(
            "merkle",
            format!("position bit 2 at level {l}"),
            Tamper::BitIsTwo(d, l),
        ));
    }
    v.push(edited(
        "merkle",
        "dummy flag 2 on a real zero-value input".into(),
        Tamper::DummyIsTwo(d),
        |b, w| w.inputs[b.d()].dummy = F::ZERO,
        none,
    ));
    for k in 0..4 {
        v.push(edited(
            "merkle",
            format!("dummy with value limb {k}"),
            Tamper::None,
            move |b, w| {
                w.inputs[b.d()].v[k] = F::ONE;
                w.outputs[1].v[k] += F::ONE;
            },
            none,
        ));
    }

    // Public inputs.
    for k in 0..10 {
        v.push(post("public", format!("root {k}"), move |_, _, p| {
            p[pv::ROOT + k] += F::ONE;
        }));
        for j in 0..2 {
            v.push(post(
                "public",
                format!("cm_out[{j}] {k}"),
                move |b, _, p| {
                    p[pv::cm_out(b.n_in, j) + k] += F::ONE;
                },
            ));
        }
    }
    for i in 0..n_in {
        for k in 0..8 {
            v.push(tamper(
                "public",
                format!("nf[{i}] {k}"),
                Tamper::NfOut { i, k },
            ));
        }
    }

    // Range checks. A non-boolean bit cell `16 l + t` (value b + 2, i.e. limb + 2^{t+1}) in an
    // input and an output range-check row: the limb sums match the `V` registers and the
    // balance holds over the integers.
    for l in 0..4 {
        for t in 0..16 {
            let delta = F::from_u32(1 << (t + 1));
            v.push(edited(
                "range check",
                format!("bit cell {} = b + 2", 16 * l + t),
                Tamper::None,
                move |_, w| {
                    w.inputs[0].v[l] += delta;
                    w.outputs[1].v[l] += delta;
                },
                move |b, tr, _| {
                    let rows = [
                        (in_rc(0), b.wf.inputs[0].v[l]),
                        (out_rc(b.n_in, 1), b.wf.outputs[1].v[l]),
                    ];
                    for (row, orig) in rows {
                        write_limb(tr, row, l, orig.as_canonical_u32());
                        *cell(tr, row, 16 * l + t) += F::TWO;
                    }
                },
            ));
        }
        v.push(post(
            "range check",
            format!("note limb {l} ≠ bits"),
            move |b, tr, _| {
                let x = b.wf.outputs[1].v[l].as_canonical_u32() + 1;
                write_limb(tr, out_rc(b.n_in, 1), l, x);
            },
        ));
        v.push(post(
            "range check",
            format!("fee limb {l} ≠ bits"),
            move |b, tr, _| {
                let x = b.wf.fee[l].as_canonical_u32() + 1;
                write_limb(tr, fee_row(b.n_in), l, x);
            },
        ));
    }

    // Balance. Output 1 gets one more unit in limb k; with valid carries only the named
    // relation is broken.
    for k in 0..4 {
        let more = move |_: &Base, w: &mut WitnessF| w.outputs[1].v[k] += F::ONE;
        v.push(edited(
            "balance",
            format!("ACC[{k}] starts at 1"),
            Tamper::None,
            more,
            move |b, tr, p| {
                for r in 0..b.air.height() {
                    *cell(tr, r, ACC + k) += F::ONE;
                }
                fix_carries(b.n_in, tr, p);
            },
        ));
        v.push(edited(
            "balance",
            format!("ACC[{k}] jumps before the balance row"),
            Tamper::None,
            more,
            move |b, tr, p| {
                for r in bal_row(b.n_in)..b.air.height() {
                    *cell(tr, r, ACC + k) += F::ONE;
                }
                fix_carries(b.n_in, tr, p);
            },
        ));
        v.push(edited(
            "balance",
            format!("limb {k} unbalanced, honest carries"),
            Tamper::None,
            more,
            move |b, tr, _| {
                let (h, hp) = b.honest();
                set_carries(b.n_in, tr, carries_of(b.n_in, &h, &hp));
            },
        ));
    }
    // Carry bits: cell i of carry t non-boolean, another bit of the same carry flipped so the
    // carry value is unchanged.
    for t in 0..3 {
        for i in 0..5 {
            v.push(post(
                "balance",
                format!("carry {t} bit {i}"),
                move |b, tr, _| {
                    let row = bal_row(b.n_in);
                    let j = (i + 1) % 5;
                    let bj = *cell(tr, row, S + 5 * t + j);
                    let e = bj.double() - F::ONE; // bj − (1 − bj)
                    *cell(tr, row, S + 5 * t + j) = F::ONE - bj;
                    let scale = F::from_u32(1 << j) * F::from_u32(1 << i).inverse();
                    *cell(tr, row, S + 5 * t + i) += e * scale;
                },
            ));
        }
    }
    v
}

/// `+1` if `x` is even, else `−1`: `x ± 1` keeps the bit length of `x` (and the bits above).
fn pm1(x: F) -> F {
    if x.as_canonical_u32().is_multiple_of(2) {
        F::ONE
    } else {
        F::NEG_ONE
    }
}

/// `Tamper::SlotJumps` of up to four jumps `(row, col, delta)`.
fn jumps(js: &[(usize, usize, F)]) -> Tamper {
    let mut a = [(0, 0, F::ZERO); 4];
    a[..js.len()].copy_from_slice(js);
    Tamper::SlotJumps(a)
}

/// A slot tamper of register jumps computed from the base transaction.
fn slot_jumps(
    name: String,
    js: impl Fn(&Base) -> Vec<(usize, usize, F)> + Send + Sync + 'static,
) -> Case {
    case("slot", name, move |b| {
        b.trace_of(b.wf.clone(), jumps(&js(b)))
    })
}

/// Precise tampers of the signature slot (Q18), in the constraint order of
/// `TxAir::eval_slot`. The base signature (leaf q = 5 = 0b101 of a height-3 key) has real
/// levels 0–2 with bits 1, 0, 1 and pass-through levels 3–19. A register jump keeps every
/// value computed from the jumped register consistent (`Tamper::SlotJumps`); a value moved by
/// `pm1` keeps its bit length, so every remainder is still peeled exactly.
#[allow(clippy::too_many_lines)]
fn slot_cases(v: &mut Vec<Case>) {
    use layout::slot::{
        self, ACCW, AUTH_ROW, BETA, BITP, BITS_PER_ELEM, CHAIN_ROW, CSUM, KC, LEFT, MSG_BITS,
        MSG_ELEMS, MSG_ROW, MU, NPASS, PASS, PATH_ROW, PEND, Q, QACC, QB_ROW, REM, absorb_row,
        path_row, step_row,
    };
    let ph4 = ROWS_PER_PERM - 1;
    let r4 = move |k: usize| step_row(k) + ph4;
    let one = F::ONE;
    let pc = |row: usize, col: usize| Tamper::PermCell { row, col };
    // A message step with β = 0 (an even one if `even`) whose element has bits left and whose
    // loaded value is not 0 (so β = 2 can be peeled from it).
    let zero_step = move |b: &Base, even: bool| -> usize {
        (0..MSG_BITS)
            .find(|&k| {
                let j = k % BITS_PER_ELEM;
                let loaded = if j == 0 { MU } else { REM };
                b.sv(r4(k), BETA) == F::ZERO
                    && (!even || k.is_multiple_of(2))
                    && j != BITS_PER_ELEM - 1
                    && b.sv(r4(k), loaded) != F::ZERO
            })
            .expect("a zero bit")
    };

    // MSG.4 → MU; the MU carry before the QB row (the QB row splits the jumped value).
    let mu0 = MSG_ROW + ROWS_PER_PERM;
    for e in 0..MSG_ELEMS {
        for (what, row) in [("MSG.4 output", mu0), ("head carry", mu0 + 1)] {
            v.push(slot_jumps(format!("MU {e} {what}"), move |b| {
                vec![(row, MU + e, pm1(b.sv(mu0, MU + e)))]
            }));
        }
    }
    // QB row: a non-boolean quotient bit (another bit flipped, the quotient unchanged); the
    // inverse cell; the remainder into the chains and its carry.
    for e in 0..MSG_ELEMS {
        for j in 0..7 {
            v.push(post(
                "slot",
                format!("QB element {e} bit {j} not boolean"),
                move |_, t, _| {
                    let jj = (j + 1) % 7;
                    let bj = *cell(t, QB_ROW, 8 * e + jj);
                    let d = bj.double() - F::ONE;
                    *cell(t, QB_ROW, 8 * e + jj) = F::ONE - bj;
                    let scale = F::from_u32(1 << jj) * F::from_u32(1 << j).inverse();
                    *cell(t, QB_ROW, 8 * e + j) += d * scale;
                },
            ));
        }
        v.push(post(
            "slot",
            format!("QB element {e} inverse"),
            move |_, t, _| *cell(t, QB_ROW, 8 * e + 7) += F::ONE,
        ));
        for (what, row) in [("QB remainder", CHAIN_ROW), ("chain carry", CHAIN_ROW + 1)] {
            v.push(slot_jumps(format!("MU {e} {what}"), move |b| {
                vec![(row, MU + e, pm1(b.sv(CHAIN_ROW, MU + e)))]
            }));
        }
    }
    // Chain-region start values and carries.
    for (what, row) in [("start", CHAIN_ROW), ("carry", CHAIN_ROW + 1)] {
        for k in 0..8 {
            v.push(slot_jumps(format!("ACCW {k} {what}"), move |_| {
                vec![(row, ACCW + k, one)]
            }));
        }
        v.push(slot_jumps(format!("CSUM {what}"), move |_| {
            vec![(row, CSUM, one)]
        }));
        v.push(slot_jumps(format!("KC {what}"), move |_| {
            vec![(row, KC, one)]
        }));
    }
    // Step outputs: β = 2 on an even remainder (peeled consistently: REM' = rem/2 − 1,
    // CSUM' = CSUM − 1, the end is the step output); KC, REM, CSUM and MU after step 0 (an
    // element load), the REM carry.
    v.push(slot_jumps("β = 2".into(), move |b| {
        vec![(r4(zero_step(b, false)), BETA, F::TWO)]
    }));
    let s1 = r4(0) + 1;
    v.push(slot_jumps("KC update".into(), move |_| vec![(s1, KC, one)]));
    v.push(slot_jumps("REM peeling".into(), move |b| {
        vec![(s1, REM, pm1(b.sv(s1, REM)))]
    }));
    v.push(slot_jumps("REM carry".into(), move |b| {
        vec![(s1 + 1, REM, pm1(b.sv(s1, REM)))]
    }));
    v.push(slot_jumps("CSUM update".into(), move |_| {
        vec![(s1, CSUM, one)]
    }));
    for e in 0..MSG_ELEMS - 1 {
        v.push(slot_jumps(format!("MU {e} shift"), move |b| {
            vec![(s1, MU + e, pm1(b.sv(s1, MU + e)))]
        }));
    }
    // Chain ends of β = 0 steps (the even end in PEND, the odd end into the compression), the
    // PEND carry, the compression output.
    for k in 0..8 {
        v.push(slot_jumps(format!("PEND {k} end"), move |b| {
            vec![(r4(zero_step(b, true)), PEND + k, one)]
        }));
        v.push(slot_jumps(format!("PEND {k} carry"), move |_| {
            vec![(s1, PEND + k, one)]
        }));
        v.push(case("slot", format!("odd end {k}"), move |b| {
            let t = (0..slot::N_PAIRS)
                .find(|&t| b.sv(r4(2 * t + 1), BETA) == F::ZERO)
                .expect("a zero bit");
            b.trace_of(b.wf.clone(), pc(absorb_row(t), 16 + k))
        }));
        v.push(slot_jumps(format!("ACCW {k} compression"), move |_| {
            vec![(absorb_row(0) + ROWS_PER_PERM, ACCW + k, one)]
        }));
    }
    // Path. The node entering a level is changed (its input; LEFT follows it): the leaf placed
    // by bit 0 (q = 4) and by bit 1, a real level's output placed by bit 0 and by bit 1, a
    // pass-through level's output. LEFT differs from the input, or jumps.
    for k in 0..8 {
        v.push(edited(
            "slot",
            format!("leaf {k} placed by bit 0"),
            pc(path_row(0), 2 + k),
            |_, w| w.slot.q = F::from_u32(4),
            none,
        ));
        for (what, l, col) in [
            ("leaf placed by bit 1", 0, 10),
            ("node into level 1 (bit 0)", 1, 2),
            ("node into level 2 (bit 1)", 2, 10),
            ("pass-through node into level 4", 4, 2),
        ] {
            v.push(tamper(
                "slot",
                format!("{what} {k}"),
                pc(path_row(l), col + k),
            ));
        }
        v.push(slot_jumps(format!("LEFT {k} at level 1"), move |_| {
            vec![(path_row(1), LEFT + k, one)]
        }));
        v.push(slot_jumps(format!("LEFT {k} carry"), move |_| {
            vec![(path_row(1) + 1, LEFT + k, one)]
        }));
    }
    // Level 1's bit is 2 (both children are the node; q counts 2·2^1).
    v.push(slot_jumps("path bit 2".into(), move |_| {
        vec![(path_row(1), BITP, F::TWO), (0, Q, F::from_u32(4))]
    }));
    // The last level of a height-19 tree has pass flag 2 (root = out + 2·(LEFT − out), h = 18).
    v.push(edited(
        "slot",
        "pass flag 2".into(),
        jumps(&[(path_row(19), PASS, one)]),
        |_, w| w.slot.h = 19,
        none,
    ));
    // Pass-through level 3 with bit 1 (it passes the sibling; q counts 2^3).
    v.push(slot_jumps(
        "pass-through level with bit 1".into(),
        move |_| vec![(path_row(3) - 1, BITP, one), (0, Q, F::from_u32(8))],
    ));
    // QACC and NPASS: start values, updates, carries (q counts the extra 1).
    for (what, row) in [
        ("start", PATH_ROW),
        ("update", path_row(1)),
        ("carry", path_row(1) + 1),
    ] {
        v.push(slot_jumps(format!("QACC {what}"), move |_| {
            vec![(row, QACC, one), (0, Q, one)]
        }));
        v.push(slot_jumps(format!("NPASS {what}"), move |_| {
            vec![(row, NPASS, one)]
        }));
    }
    // Level 2 is a pass-through level (bit 0, q = 1) followed by the real level 3.
    v.push(slot_jumps(
        "pass-through before a real level".into(),
        move |_| {
            vec![
                (path_row(2), PASS, one),
                (path_row(2), BITP, F::NEG_ONE),
                (0, Q, -F::from_u32(4)),
                (path_row(3) - 1, PASS, F::NEG_ONE),
            ]
        },
    ));
    // The leaf index differs from the path bits.
    v.push(slot_jumps("leaf index".into(), move |_| vec![(0, Q, one)]));
    // Q jumps after MSG.0 (to q = 7: level 1's bit is 1).
    v.push(slot_jumps("Q carry".into(), move |_| {
        vec![(1, Q, F::TWO), (path_row(1), BITP, one)]
    }));
    // Path flags inside a level: level 1's bit from phase 1 (q counts 2^1); level 2 a
    // pass-through level from phase 1 (it outputs LEFT, NPASS counts it, h = 2).
    v.push(slot_jumps("BITP carry".into(), move |_| {
        vec![(path_row(1) + 1, BITP, one), (0, Q, F::TWO)]
    }));
    v.push(slot_jumps("PASS carry".into(), move |_| {
        vec![(path_row(2) + 1, PASS, one)]
    }));
    // The AUTH output, and the AR carry into the inputs.
    for k in 0..8 {
        v.push(slot_jumps(format!("AR {k} auth output"), move |_| {
            vec![(AUTH_ROW + ROWS_PER_PERM, AR + k, one)]
        }));
        v.push(slot_jumps(format!("AR {k} carry"), move |_| {
            vec![(AUTH_ROW + ROWS_PER_PERM + 1, AR + k, one)]
        }));
    }
}

// ------------------------------------------------------------------ coverage

/// Worker threads of the parallel tests: `RAYON_NUM_THREADS` if set (shared build machines),
/// else the available parallelism.
pub(super) fn workers() -> usize {
    std::env::var("RAYON_NUM_THREADS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(4, |n| n.get()))
}

/// A window `(row, row + 1)` of a trace that violates constraints: the two rows' cells and the
/// violated constraint indices.
pub(super) struct Window {
    pub row: usize,
    pub local: Vec<F>,
    pub next: Vec<F>,
    pub violated: BTreeSet<usize>,
}

/// The violating windows of `trace` under `air`.
pub(super) fn windows(air: &TxAir, trace: &RowMajorMatrix<F>, pv: &[F]) -> Vec<Window> {
    let h = air.height();
    let mut by_row: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for f in check_all_constraints(air, trace, pv, None).failures {
        by_row.entry(f.row).or_default().insert(f.constraint);
    }
    by_row
        .into_iter()
        .map(|(row, violated)| Window {
            row,
            local: trace_row(trace, row).to_vec(),
            next: trace_row(trace, (row + 1) % h).to_vec(),
            violated,
        })
        .collect()
}

/// One tamper of [`cases`] evaluated under the real AIR. Shared by `coverage_*` and the
/// selector-mutation sweep (`tests::selectors`), which re-evaluates the windows under mutated
/// selectors.
pub(super) struct CaseRec {
    pub family: &'static str,
    pub name: String,
    pub free: bool,
    pub total: BTreeSet<usize>,
    pub pv: Vec<F>,
    pub wins: Vec<Window>,
}

/// Every tamper of `cases(n_in)`, evaluated once per process (in parallel).
pub(super) fn case_records(n_in: usize) -> &'static [CaseRec] {
    static RECS: [OnceLock<Vec<CaseRec>>; 2] = [OnceLock::new(), OnceLock::new()];
    RECS[usize::from(n_in == 8)].get_or_init(|| {
        let base = &shape(n_in).0;
        let cases = cases(n_in);
        let chunk = cases.len().div_ceil(workers());
        std::thread::scope(|s| {
            let handles: Vec<_> = cases
                .chunks(chunk)
                .map(|cs| {
                    s.spawn(move || {
                        cs.iter()
                            .map(|c| {
                                let (tr, pv) = (c.build)(base);
                                let wins = windows(&base.air, &tr, &pv);
                                let total = wins
                                    .iter()
                                    .flat_map(|w| w.violated.iter().copied())
                                    .collect();
                                CaseRec {
                                    family: c.family,
                                    name: c.name.clone(),
                                    free: c.free,
                                    total,
                                    pv,
                                    wins,
                                }
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|hd| hd.join().expect("case thread"))
                .collect()
        })
    })
}

/// `expected_total`: the number of constraints of the shape (an added or removed constraint
/// shows up here).
fn coverage(n_in: usize, expected_total: usize) {
    let (base, ranges) = shape(n_in);
    let total = ranges.last().expect("groups").1.end;
    assert_eq!(total, expected_total, "{n_in}->2 constraint count");
    let (h, hp) = base.honest();
    assert!(violated(&base.air, &h, &hp).is_empty(), "honest trace");

    let recs = case_records(n_in);
    let mut bad = Vec::new();
    let mut covered: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut families: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for c in recs {
        let set = &c.total;
        let want = usize::from(!c.free);
        if set.len() != want {
            let named: Vec<_> = set.iter().map(|&i| group_of(ranges, i)).collect();
            bad.push(format!("{} / {}: violates {named:?}", c.family, c.name));
        }
        if set.len() == 1 {
            let k = *set.iter().next().expect("one");
            covered.entry(k).or_default().push(c.name.clone());
            families.entry(c.family).or_default().insert(k);
        }
    }
    assert!(bad.is_empty(), "imprecise tampers:\n{}", bad.join("\n"));
    let uncovered: Vec<_> = (0..total)
        .filter(|k| !covered.contains_key(k))
        .map(|k| (k, group_of(ranges, k)))
        .collect();
    assert!(
        uncovered.is_empty(),
        "{} of {total} constraints are not the unique catcher of any tamper: {uncovered:?}",
        uncovered.len()
    );
    eprintln!(
        "{n_in}->2: {} tampers cover all {total} constraints",
        recs.len()
    );
    for (f, s) in &families {
        eprintln!("{n_in}->2 {f}: {} constraints", s.len());
    }
}

#[test]
fn coverage_2_to_2() {
    coverage(2, 1022);
}

#[test]
fn coverage_8_to_2() {
    coverage(8, 1070);
}

#[test]
fn row_helpers_match_schedule() {
    use layout::{Perm, Row, Seg};
    for n_in in [2, 8] {
        let rows = layout::schedule(n_in, params().trace_height(n_in));
        let is = |r: usize, seg: Seg, p: Perm, ph: usize| {
            rows[r].seg == seg && rows[r].perm() == Some((p, ph))
        };
        let d = n_in - 1;
        assert!(is(in_row(d, NK, 0), Seg::In(d), Perm::Nk, 0));
        assert!(is(in_row(d, CM3, 4), Seg::In(d), Perm::Cm3, 4));
        assert!(is(
            in_row(d, merkle(31), 4),
            Seg::In(d),
            Perm::Merkle(31),
            4
        ));
        assert!(is(out_row(n_in, 1, RHO, 0), Seg::Out(1), Perm::Rho, 0));
        assert!(is(out_row(n_in, 1, OCM3, 4), Seg::Out(1), Perm::Cm3, 4));
        assert_eq!(rows[in_rc(d)].row, Row::RangeCheck);
        assert_eq!(rows[out_rc(n_in, 1)].row, Row::RangeCheck);
        assert_eq!(rows[fee_row(n_in)].row, Row::FeeCheck);
        assert_eq!(rows[bal_row(n_in)].row, Row::Balance);
    }
}

/// `without_constraint(k)` removes exactly constraint `k` and keeps the other indices.
#[test]
fn without_constraint_removes_one_index() {
    let base = &shape(2).0;
    let c = tamper("t", "t".into(), Tamper::RhoOut { j: 0, k: 3 });
    let (tr, pv) = (c.build)(base);
    let set = violated(&base.air, &tr, &pv);
    assert_eq!(set.len(), 1);
    let k = *set.iter().next().expect("one");
    assert!(violated(&base.air.without_constraint(k), &tr, &pv).is_empty());
    assert_eq!(violated(&base.air.without_constraint(k + 1), &tr, &pv), set);
}

/// Register cells live on each row, written down from the documented lifetimes (`layout`
/// module docs; independently of `layout::logical_columns`): `live[row]` holds the columns of
/// `R ‖ V ‖ AR` that a constraint reads on that row or that a carry ties to a neighbour.
pub(super) fn live_registers(n_in: usize, height: usize) -> Vec<BTreeSet<usize>> {
    use layout::slot::{self, BETA, BITP, CSUM, KC, LEFT, MU, NPASS, PASS, PEND, Q, QACC, REM};
    let mut live = vec![BTreeSet::new(); height];
    let mut put = |rows: std::ops::RangeInclusive<usize>, cols: Range<usize>| {
        for r in rows {
            live[r].extend(cols.clone());
        }
    };
    let blk = layout::BLOCK;
    // Inputs.
    for i in 0..n_in {
        let at = |p: usize, ph: usize| in_row(i, p, ph);
        let seg = layout::input_row(i)..=in_end(i);
        put(at(NK, 0)..=at(AK, 0), RA..RA + 8);
        put(at(NK, 4)..=at(PD2, 4), RB..RB + 8);
        put(at(PD2, 4)..=at(CM1, 0), RA..RA + 8);
        put(at(NF1, 0)..=at(CM1, 4), RB..RB + 8);
        for l in 0..MERKLE_DEPTH {
            put(at(merkle(l), 0)..=at(merkle(l), 4), R..R + 10);
            put(at(merkle(l), 0)..=at(merkle(l), 0), BIT..BIT + 1);
            if l > 0 && at(merkle(l), 0) % blk == 0 {
                put(at(merkle(l), 0) - 1..=at(merkle(l), 0) - 1, BIT..BIT + 1);
            }
        }
        put(seg.clone(), V..V + 4);
        put(seg, AR..AR + 8);
    }
    // The last input's carry of AR ends on the first output row.
    put(
        layout::output_row(n_in, 0)..=layout::output_row(n_in, 0),
        AR..AR + 8,
    );
    // Outputs.
    for j in 0..N_OUT {
        let at = |p: usize, ph: usize| out_row(n_in, j, p, ph);
        put(at(RHO, 4)..=at(OCM1, 4), RB..RB + 8);
        put(layout::output_row(n_in, j)..=out_rc(n_in, j), V..V + 4);
    }
    // Slot: head and chains.
    let chain = slot::CHAIN_ROW..=slot::PATH_ROW - 1;
    let msg_end = slot::CHAIN_ROW + slot::MSG_BLOCKS * blk;
    put(
        slot::MSG_ROW..=slot::path_row(slot::H_MAX - 1) + 4,
        Q..Q + 1,
    );
    put(slot::MSG_ROW + 5..=msg_end, MU..MU + 6);
    put(chain.clone(), slot::ACCW..slot::ACCW + 8);
    put(chain.clone(), REM..REM + 1);
    put(chain.clone(), KC..KC + 1);
    put(
        slot::CHAIN_ROW..=slot::step_row(slot::MSG_BITS) + 4,
        CSUM..CSUM + 1,
    );
    for t in 0..slot::N_PAIRS {
        let b0 = slot::CHAIN_ROW + t * blk;
        put(b0 + 4..=b0 + 10, PEND..PEND + 8);
        put(b0 + 4..=b0 + 4, BETA..BETA + 1);
        put(b0 + 9..=b0 + 9, BETA..BETA + 1);
    }
    // Path: a level's registers from the gap before it (if any) to its phase 4.
    for l in 0..slot::H_MAX {
        let r0 = slot::path_row(l);
        let from = if l > 0 && r0.is_multiple_of(blk) {
            r0 - 1
        } else {
            r0
        };
        put(from..=r0 + 4, LEFT..LEFT + 8);
        for c in [NPASS, BITP, PASS, QACC] {
            put(from..=r0 + 4, c..c + 1);
        }
    }
    // AR from the row after AUTH.4.
    put(slot::AUTH_ROW + 5..=slot::AUTH_ROW + 5, AR..AR + 8);
    live
}

/// The documented free cells (`layout` module docs): cells no constraint reads.
pub(super) fn documented_free(kind: layout::RowKind, live: &BTreeSet<usize>, col: usize) -> bool {
    use layout::{A, Row, Seg};
    let reg =
        (R..R + 16).contains(&col) || (V..V + 4).contains(&col) || (AR..AR + 8).contains(&col);
    if col == DM || (ACC..ACC + 4).contains(&col) {
        return false;
    }
    match kind.row {
        Row::RangeCheck | Row::FeeCheck => col >= R + 16 && reg && !live.contains(&col),
        Row::Balance => (S + 15..R + 16).contains(&col) || (reg && !live.contains(&col)),
        Row::SlotBits => col >= A + WIDTH && reg && !live.contains(&col),
        Row::Gap => {
            let copy = kind.seg != Seg::Pad;
            (A..A + WIDTH).contains(&col)
                || (!copy && (S..S + WIDTH).contains(&col))
                || (reg && !live.contains(&col))
        }
        Row::Perm { phase, .. } => {
            (phase == 2 && col == A + WIDTH - 1) || (reg && !live.contains(&col))
        }
    }
}

/// The deltas of the single-cell census.
pub(super) const CENSUS_DELTAS: [u32; 2] = [2, 12_345];

/// One cell of the honest trace in the single-cell census: for each delta of
/// [`CENSUS_DELTAS`], the local rows of the windows (`(row − 1, row)`, `(row, row + 1)`) that
/// catch the changed cell. The cell is free iff no window catches it.
pub(super) struct CellRec {
    pub row: usize,
    pub col: usize,
    pub catch: [Vec<usize>; 2],
}

impl CellRec {
    pub fn free(&self) -> bool {
        self.catch.iter().all(Vec::is_empty)
    }
}

/// The single-cell census of shape `n_in` (every cell, both deltas, window evaluation), once per
/// process. Shared by `single_cell_census` and the selector-mutation sweep.
pub(super) fn census_records(n_in: usize) -> &'static [CellRec] {
    static RECS: [OnceLock<Vec<CellRec>>; 2] = [OnceLock::new(), OnceLock::new()];
    RECS[usize::from(n_in == 8)].get_or_init(|| {
        let base = &shape(n_in).0;
        let (honest, pv) = base.honest();
        let height = base.air.height();
        let chunk = height.div_ceil(workers());
        let (air, honest, pv) = (&base.air, &honest, &pv);
        std::thread::scope(|s| {
            let handles: Vec<_> = (0..height)
                .step_by(chunk)
                .map(|from| {
                    s.spawn(move || {
                        let mut out = Vec::new();
                        for row in from..(from + chunk).min(height) {
                            for col in 0..TRACE_WIDTH {
                                let catch = CENSUS_DELTAS.map(|dx| {
                                    [(row + height - 1) % height, row]
                                        .into_iter()
                                        .filter(|&w| {
                                            let mut local = trace_row(honest, w).to_vec();
                                            let mut next =
                                                trace_row(honest, (w + 1) % height).to_vec();
                                            if w == row {
                                                local[col] += F::from_u32(dx);
                                            } else {
                                                next[col] += F::from_u32(dx);
                                            }
                                            !eval_window(
                                                air,
                                                &local,
                                                &next,
                                                pv,
                                                w,
                                                w == 0,
                                                w == height - 1,
                                            )
                                            .is_empty()
                                        })
                                        .collect()
                                });
                                out.push(CellRec { row, col, catch });
                            }
                        }
                        out
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|hd| hd.join().expect("census thread"))
                .collect()
        })
    })
}

/// Single-cell census (automated under-constraint check, spec 04 §4.4): a cell of the honest
/// trace is changed alone (by 2, and by 12345 if that is accepted); it is free iff no
/// constraint fails. The free cells are exactly the documented ones: `A[23]` of phase-2 rows,
/// registers outside their lifetimes (`live_registers`), the `A` block of gap rows, the `S`
/// block of padding gaps, the unused cells of the balance row. `ACC` and `DM` are never free. No constraint reads a
/// free cell, so its value cannot influence any constrained relation.
#[test]
fn single_cell_census() {
    for n_in in [2, 8] {
        let base = &shape(n_in).0;
        let (h, pv) = base.honest();
        let height = base.air.height();
        let rows = layout::schedule(n_in, height);
        let live = live_registers(n_in, height);
        let bad: Vec<String> = census_records(n_in)
            .iter()
            .filter(|c| c.free() != documented_free(rows[c.row], &live[c.row], c.col))
            .map(|c| format!("row {} {:?} col {}", c.row, rows[c.row], c.col))
            .collect();
        assert!(
            bad.is_empty(),
            "{n_in}->2 census differs:\n{}",
            bad.join("\n")
        );
        // The window evaluation agrees with the full check.
        let mut t = h.clone();
        *cell(&mut t, height - 1, ACC) += F::ONE;
        let full: Vec<_> = violated(&base.air, &t, &pv).into_iter().collect();
        assert_eq!(full, violated_at(&base.air, &t, &pv, height - 2));
    }
}

// ------------------------------------------------------------------ register lifetimes

/// Register carries in evaluation order (`TxAir::eval`, group `Regs`): first column, width.
pub(super) const CARRIES: [(usize, usize); 6] =
    [(RA, 8), (RB, 8), (R, 10), (V, 4), (DM, 1), (BIT, 1)];
/// Constraints of group `Regs` after the carries: the copy gaps (24).
const GAP_COPY: usize = WIDTH;
const CARRY_A: usize = 0;
const CARRY_B: usize = 1;
const CARRY_FF: usize = 2;
const CARRY_V: usize = 3;
const CARRY_DM: usize = 4;
const CARRY_BIT: usize = 5;

/// One register lifetime: the register `CARRIES[carry]` holds one value on rows
/// `first..=last`.
pub(super) struct Lifetime {
    pub name: String,
    pub carry: usize,
    pub first: usize,
    pub last: usize,
}

/// The register lifetimes of shape `n_in` as documented (`layout` module docs,
/// `circuit-params.md` §1.3), written down independently of `layout::logical_columns`,
/// including the Merkle position bit a gap carries into the level after it.
pub(super) fn lifetimes(n_in: usize) -> Vec<Lifetime> {
    let mut v = Vec::new();
    let mut add = |name: String, carry: usize, first: usize, last: usize| {
        v.push(Lifetime {
            name,
            carry,
            first,
            last,
        });
    };
    for i in 0..n_in {
        let at = |p: usize, ph: usize| in_row(i, p, ph);
        add(format!("input {i} sk"), CARRY_A, at(NK, 0), at(AK, 0));
        add(format!("input {i} nk"), CARRY_B, at(NK, 4), at(PD2, 4));
        add(format!("input {i} pd"), CARRY_A, at(PD2, 4), at(CM1, 0));
        add(format!("input {i} rho"), CARRY_B, at(NF1, 0), at(CM1, 4));
        for l in 0..MERKLE_DEPTH {
            let (m0, m4) = (at(merkle(l), 0), at(merkle(l), 4));
            add(format!("input {i} M{l} feed-forward"), CARRY_FF, m0, m4);
            // A level that starts a block gets its position bit from the gap before it.
            if l > 0 && m0.is_multiple_of(layout::BLOCK) {
                add(format!("input {i} M{l} bit"), CARRY_BIT, m0 - 1, m0);
            }
        }
        add(format!("input {i} V"), CARRY_V, at(NK, 0), in_end(i));
        add(
            format!("input {i} dummy flag"),
            CARRY_DM,
            at(NK, 0),
            in_end(i),
        );
    }
    for j in 0..N_OUT {
        let at = |p: usize, ph: usize| out_row(n_in, j, p, ph);
        add(
            format!("output {j} rho_out"),
            CARRY_B,
            at(RHO, 4),
            at(OCM1, 4),
        );
        add(
            format!("output {j} V"),
            CARRY_V,
            at(RHO, 0),
            out_rc(n_in, j),
        );
    }
    v
}

/// Lifetime-suffix census (automated under-constraint check, spec 04 §4.4). For every register
/// lifetime of every segment, every row `r` after its first and every cell `k` of the
/// register: the trace in which the register holds `x + e_k` from row `r` to the end of the
/// lifetime (a prover using one value before `r` and another after it, e.g. one `nk` in `ok`
/// and another in `nf`, or one `v` in the commitment and another in the balance) must break
/// the carry constraint of cell `k` on the transition `(r − 1, r)`. Every other carry
/// transition of the lifetime compares two honest or two shifted cells, and no carry leaves
/// the last row, so that carry is the only constraint linking the two halves. The test checks
/// that the window `(r − 1, r)` violates exactly that constraint (removing the carry selector
/// on any single transition fails it); `single_cell_census` cannot see such a gap, since a
/// single changed cell is still read by its other neighbour. The slot registers and `AR` have
/// their own census, `tests::selectors::slot_lifetime_suffix_census`.
#[test]
fn lifetime_suffix_census() {
    for n_in in [2, 8] {
        let (base, ranges) = shape(n_in);
        let regs = ranges
            .iter()
            .find(|(g, _)| *g == Group::Regs)
            .expect("Regs group")
            .1
            .clone();
        assert_eq!(
            regs.len(),
            CARRIES.iter().map(|c| c.1).sum::<usize>() + GAP_COPY
        );
        let (h, pv) = base.honest();
        let mut jobs: Vec<(String, usize, usize, usize)> = Vec::new();
        for lt in lifetimes(n_in) {
            let (at, len) = CARRIES[lt.carry];
            let idx = regs.start + CARRIES[..lt.carry].iter().map(|c| c.1).sum::<usize>();
            for r in lt.first + 1..=lt.last {
                for k in 0..len {
                    jobs.push((lt.name.clone(), r, at + k, idx + k));
                }
            }
        }
        let (air, h, pv) = (&base.air, &h, &pv);
        let threads = workers();
        let chunk = jobs.len().div_ceil(threads);
        let bad: Vec<String> = std::thread::scope(|s| {
            let handles: Vec<_> = jobs
                .chunks(chunk)
                .map(|js| {
                    s.spawn(move || {
                        let mut bad = Vec::new();
                        for (name, r, col, want) in js {
                            let mut next = trace_row(h, *r).to_vec();
                            next[*col] += F::ONE;
                            let local = trace_row(h, r - 1);
                            let got = eval_window(air, local, &next, pv, r - 1, *r == 1, false);
                            if got != [*want] {
                                bad.push(format!(
                                    "{name}: jump at row {r} col {col} violates {got:?}, \
                                     want [{want}]"
                                ));
                            }
                        }
                        bad
                    })
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|hd| hd.join().expect("census thread"))
                .collect()
        });
        assert!(
            bad.is_empty(),
            "{n_in}->2: {} of {} register jumps not caught by their carry:\n{}",
            bad.len(),
            jobs.len(),
            bad.join("\n")
        );
        eprintln!("{n_in}->2: {} lifetime-suffix jumps", jobs.len());
    }
}

/// Segment uniformity: every input segment is constrained exactly like every other input
/// segment, and every output segment like the other one. On a random trace (every cell and
/// public value uniform, first/last-row flags off) the constraints that are nonzero on a row
/// are the ones its selectors switch on. For every segment offset these sets must agree for all
/// segments of a kind, up to the bindings that tie input `i` to `nf[i]` and output `j` to
/// `cm_out[j]` (compared by position inside the segment's own block). A selector lost or added
/// on one row of one segment fails this test, and the tampers of the dummy input and output 1
/// above (`coverage_*`) speak for every segment.
#[test]
fn segment_uniformity() {
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};
    for n_in in [2, 8] {
        let (base, ranges) = shape(n_in);
        let end = |g: Group| ranges.iter().find(|(x, _)| *x == g).expect("group").1.end;
        // The nullifier bindings (8 per input) end group C5, the commitment bindings (10 per
        // output) end group C9.
        let nf = end(Group::C5) - 8 * n_in;
        let cm = end(Group::C9) - 10 * N_OUT;
        let h = base.air.height();
        let w = TRACE_WIDTH;
        let mut rng = StdRng::seed_from_u64(77);
        let mut act: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); h];
        for _ in 0..2 {
            let t: Vec<F> = (0..h * w)
                .map(|_| F::from_u64(rng.random::<u64>()))
                .collect();
            let p: Vec<F> = (0..pv::len(n_in))
                .map(|_| F::from_u64(rng.random::<u64>()))
                .collect();
            for (r, a) in act.iter_mut().enumerate() {
                let next = (r + 1) % h;
                let local = &t[r * w..(r + 1) * w];
                let nxt = &t[next * w..(next + 1) * w];
                a.extend(eval_window(&base.air, local, nxt, &p, r, false, false));
            }
        }
        // Activity of row `r` of segment `own`; a binding of the blocks `[at, at + n·len)`
        // becomes (1, element) for the segment's own block and stays (2, index) otherwise.
        let norm = |r: usize, own: usize, at: usize, n: usize, len: usize| {
            act[r]
                .iter()
                .map(|&c| {
                    if (at..at + n * len).contains(&c) {
                        let (seg, k) = ((c - at) / len, (c - at) % len);
                        if seg == own { (1, k) } else { (2, c) }
                    } else {
                        (0, c)
                    }
                })
                .collect::<BTreeSet<(usize, usize)>>()
        };
        let mut bad = Vec::new();
        for off in 0..ROWS_PER_INPUT {
            let reference = norm(layout::input_row(0) + off, 0, nf, n_in, 8);
            for i in 1..n_in {
                let got = norm(layout::input_row(i) + off, i, nf, n_in, 8);
                if got != reference {
                    let diff: Vec<_> = got.symmetric_difference(&reference).collect();
                    bad.push(format!("input {i} row {off}: {diff:?}"));
                }
            }
        }
        for off in 0..ROWS_PER_OUTPUT {
            let reference = norm(out_row(n_in, 0, 0, 0) + off, 0, cm, N_OUT, 10);
            let got = norm(out_row(n_in, 1, 0, 0) + off, 1, cm, N_OUT, 10);
            if got != reference {
                let diff: Vec<_> = got.symmetric_difference(&reference).collect();
                bad.push(format!("output 1 row {off}: {diff:?}"));
            }
        }
        assert!(
            bad.is_empty(),
            "{n_in}->2: segments constrained differently:\n{}",
            bad.join("\n")
        );
        // The blocks are the bindings: input 0 binds nf[0] on its NF2.4 row and output 0 binds
        // cm_out[0] on its CM3.4 row, and no other row does.
        let own_nf: Vec<usize> = (0..h)
            .filter(|&r| norm(r, 0, nf, n_in, 8).contains(&(1, 0)))
            .collect();
        assert_eq!(own_nf, [in_row(0, NF2, 4)]);
        let own_cm: Vec<usize> = (0..h)
            .filter(|&r| norm(r, 0, cm, N_OUT, 10).contains(&(1, 0)))
            .collect();
        assert_eq!(own_cm, [out_row(n_in, 0, OCM3, 4)]);
    }
}

// ------------------------------------------------------------------ named negative tests

/// What a named negative test must violate.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// Exactly one constraint, in this group.
    One(Group),
    /// A non-empty set of constraints, all in this group.
    Within(Group),
}

/// The precise negative-test oracle: the tampered trace violates exactly the expected
/// constraint(s); a proof made against the AIR without them verifies there, and the verifier
/// with the full AIR rejects it.
fn assert_precise(n_in: usize, c: &Case, expect: Expect) {
    let (base, ranges) = shape(n_in);
    let (trace, pv) = (c.build)(base);
    let set = violated(&base.air, &trace, &pv);
    let mut groups: Vec<Group> = Vec::new();
    for &k in &set {
        let g = group_of(ranges, k).0;
        if !groups.contains(&g) {
            groups.push(g);
        }
    }
    let weak = match expect {
        Expect::One(g) => {
            assert!(
                set.len() == 1 && groups.contains(&g),
                "{n_in}->2 {}: violates {set:?} ({groups:?}), want one constraint of {g:?}",
                c.name
            );
            base.air
                .without_constraint(*set.iter().next().expect("one"))
        }
        Expect::Within(g) => {
            assert!(
                !set.is_empty() && groups.len() == 1 && groups.contains(&g),
                "{n_in}->2 {}: violates {set:?} ({groups:?}), want only {g:?}",
                c.name
            );
            base.air.without(g)
        }
    };
    assert!(violated(&weak, &trace, &pv).is_empty());
    let prover = StarkProver::with_params(params()).insecure_seeded(7);
    let proof = prover
        .prove_with_air(&weak, trace, &pv)
        .expect("weakened AIR proves");
    let verifier = StarkVerifier::with_params(params());
    assert!(verifier.verify_proof_with_air(&weak, &proof, &pv).is_ok());
    assert!(
        verifier
            .verify_proof_with_air(&base.air, &proof, &pv)
            .is_err(),
        "{}: verifier accepts a proof violating {set:?}",
        c.name
    );
}

/// The case named `name` of shape `n_in`.
fn named(n_in: usize, name: &str) -> Case {
    cases(n_in)
        .into_iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no case {name}"))
}

macro_rules! precise_tests {
    ($($test:ident: $case:expr, $expect:expr;)*) => {
        mod negative {
            use super::*;
            $(
                #[test]
                fn $test() {
                    for n_in in [2, 8] {
                        let c: Case = ($case)(n_in);
                        assert_precise(n_in, &c, $expect);
                    }
                }
            )*
        }
    };
}

fn by_name(name: &'static str) -> impl Fn(usize) -> Case {
    move |n_in| named(n_in, name)
}

/// The leaf of the *real* input 0 is not its note commitment (the tree is rebuilt over it).
fn wrong_real_leaf(_: usize) -> Case {
    tamper(
        "merkle",
        "real leaf".into(),
        Tamper::Node { i: 0, l: 0, k: 5 },
    )
}

/// Position bit of the real input 0 is 2.
fn real_bit_two(_: usize) -> Case {
    tamper("merkle", "real bit 2".into(), Tamper::BitIsTwo(0, 3))
}

/// Output 0 limb 0 is `p − 1`, input 0 absorbs the difference: balanced modulo `p`, about
/// 2^31 units created if limbs were not range-checked.
fn value_overflow_mod_p(_: usize) -> Case {
    edited(
        "range check",
        "overflow mod p".into(),
        Tamper::None,
        |_, w| {
            let old = w.outputs[0].v[0];
            w.outputs[0].v[0] = F::NEG_ONE;
            w.inputs[0].v[0] += F::NEG_ONE - old;
        },
        none,
    )
}

/// Output 1 limb 1 is `2^16 + x`, balanced by limb 2 − 1 (same integer value).
fn limb_is_two_pow_16(_: usize) -> Case {
    edited(
        "range check",
        "limb 2^16".into(),
        Tamper::None,
        |_, w| {
            w.outputs[1].v[1] += F::from_u32(1 << 16);
            w.outputs[1].v[2] -= F::ONE;
        },
        none,
    )
}

/// `Σ in − Σ out − fee = p` over the integers with in-range limbs: the field equations hold
/// only with carries outside `[−16, 16)`, which the carry bits cannot represent.
fn balanced_only_mod_p(_: usize) -> Case {
    edited(
        "balance",
        "balanced mod p".into(),
        Tamper::None,
        |_, w| {
            // p = 2^31 − 2^24 + 1 = 0x7f00_0001: limb 0 + 1, limb 1 + 0x7f00 (split between
            // input 0 and output 0 so that every limb stays below 2^16).
            w.inputs[0].v[0] += F::ONE;
            w.inputs[0].v[1] += F::from_u32(0x7600);
            w.outputs[0].v[1] -= F::from_u32(0x0900);
            let ok = |v: &[F; 4]| v.iter().all(|x| x.as_canonical_u32() < 1 << 16);
            assert!(ok(&w.inputs[0].v) && ok(&w.outputs[0].v));
        },
        none,
    )
}

precise_tests! {
    c1_wrong_nk: by_name("nk 0 carry=false"), Expect::One(Group::C1);
    c1_ak_from_other_sk: by_name("AK.0 cell 2"), Expect::One(Group::C1);
    c2_wrong_ok: by_name("PD1.0 cell 2"), Expect::One(Group::C2);
    c2_owner_type: by_name("type flag 2"), Expect::One(Group::C2);
    c3_wrong_pd: by_name("pd 0 carry=false"), Expect::One(Group::C3);
    c4_wrong_leaf: wrong_real_leaf, Expect::One(Group::C4);
    c4_value_not_absorbed: by_name("CM1.0 cell 10"), Expect::One(Group::C4);
    c5_nf_other_key: by_name("NF1.0 cell 2"), Expect::One(Group::C5);
    c5_wrong_public_nullifier: by_name("nf[1] 3"), Expect::One(Group::C5);
    c6_path_to_another_root: by_name("root 9"), Expect::One(Group::C6);
    c6_node_chaining: by_name("node 2 into level 4 placed by bit 1"), Expect::One(Group::C6);
    c6_feed_forward: by_name("feed-forward 4 at level 3 from phase 0"), Expect::One(Group::C6);
    c6_dummy_with_value: by_name("dummy with value limb 0"), Expect::One(Group::C6);
    c7_position_bit_two: real_bit_two, Expect::One(Group::C7);
    c7_dummy_not_boolean: by_name("dummy flag 2 on a real zero-value input"), Expect::One(Group::C7);
    c8_wrong_rho_out: by_name("rho_out 0"), Expect::One(Group::C8);
    c8_rho_wrong_index: by_name("RHO.0 cell 10"), Expect::One(Group::C8);
    c9_value_not_absorbed: by_name("OCM1.0 cell 10"), Expect::One(Group::C9);
    c9_wrong_output_commitment: by_name("cm_out[1] 4"), Expect::One(Group::C9);
    c10_value_overflow_mod_p: value_overflow_mod_p, Expect::One(Group::C10);
    c10_limb_is_two_pow_16: limb_is_two_pow_16, Expect::One(Group::C10);
    c10_fee_limb_binding: by_name("fee limb 2 ≠ bits"), Expect::One(Group::C10);
    c11_balance_off_by_one: by_name("limb 0 unbalanced, honest carries"), Expect::One(Group::C11);
    c11_acc_start: by_name("ACC[1] starts at 1"), Expect::One(Group::C11);
    c11_balanced_only_mod_p: balanced_only_mod_p, Expect::Within(Group::C11);
    regs_rho_register_jump: by_name("rho carry 0"), Expect::One(Group::Regs);
    regs_value_register_jump: by_name("V carry 3"), Expect::One(Group::Regs);
    regs_input_value_register_jump: by_name("input V carry 1 from M6.0"), Expect::One(Group::Regs);
    perm_partial_sbox: by_name("out1 CM2.2 cell 30"), Expect::One(Group::Perm);
    sponge_wrong_domain: by_name("NK.0 cell 0"), Expect::One(Group::Sponge);
    sponge_wrong_length: by_name("CM1.0 cell 1"), Expect::One(Group::Sponge);
    sponge_nonzero_capacity: by_name("RHO.0 cell 12"), Expect::One(Group::Sponge);
    c3_pd_second_chunk: by_name("PD2.0 cell 5"), Expect::One(Group::C3);
}
