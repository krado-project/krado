//! Double spend by a note's own owner (docs/design/pq128.md §5.1, spec 08 §8.2, D338, D369).
//!
//! Claim: `nk` reaches a note only through `ok = H(DS_OK, [t] ‖ X ‖ nk)` and
//! `pd = H(DS_PD, ok ‖ d)` (spec 04 §4.2 constraints 2–3), while `nf = H(DS_NF, nk ‖ rho)`. Two
//! secret keys with `nk ≠ nk'` and one `ok` (or one `pd`) therefore open one leaf `cm` with two
//! nullifiers. A 13-element collision is out of reach, so the tests build the trace such a
//! collision would give: the second key `sk'` derives its own `ak'`, `nk'` (C1 holds) and the
//! `ok` sponge absorbs the first key's `X ‖ nk` (`Tamper::OkAbsorbs`), i.e. outputs the first
//! key's `ok` — exactly what `H(t ‖ X' ‖ nk') = H(t ‖ X ‖ nk)` would make it output. The only
//! constraints that trace may violate are the links "registers `X'`, `nk'` → `ok` sponge input";
//! with exactly those removed (the stand-in for "the collision makes them hold") the proof of
//! the second spend verifies against the first spend's anchor with `nf' ≠ nf`.

use std::collections::BTreeSet;

use kd_crypto::poseidon::{self as native, DS_AK, DS_NK, Fe};
use p3_air::check_all_constraints;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use super::coverage::{group_of, group_ranges};
use super::{air, base_wf, params, pv_from};
use crate::air::{Group, TxAir};
use crate::layout::{self, inp, pv};
use crate::poseidon::F;
use crate::stark::{StarkProver, StarkVerifier};
use crate::testkit::honest;
use crate::trace::{Tamper, WitnessF, generate};

fn to_fe(x: &[F]) -> Vec<Fe> {
    use p3_field::PrimeField32;
    x.iter()
        .map(|v| Fe::new(v.as_canonical_u32()).expect("canonical"))
        .collect()
}

fn to_f<const N: usize>(x: &[Fe]) -> [F; N] {
    core::array::from_fn(|k| F::from_u32(x[k].value()))
}

/// `(ak, nk)` of `sk` (native hash, spec 02 §2.1).
fn keys(sk: &[F; 9]) -> ([F; 9], [F; 9]) {
    let sk = to_fe(sk);
    let ak = native::sponge_digest(DS_AK, &sk).expect("ak");
    let nk = native::sponge_digest(DS_NK, &sk).expect("nk");
    (to_f(&ak), to_f(&nk))
}

/// `nf = H(DS_NF, nk ‖ rho)` (native).
fn nullifier(nk: &[F; 9], rho: &[F; 9]) -> [F; 9] {
    to_f(&kd_core::note::nullifier(&to_f_fe(nk), &to_f_fe(rho)).expect("nf"))
}

fn to_f_fe(x: &[F; 9]) -> [Fe; 9] {
    to_fe(x).try_into().expect("9")
}

/// A second secret key (element 0 moved by 1).
fn other_sk(sk: &[F; 9]) -> [F; 9] {
    let mut s = *sk;
    s[0] += F::ONE;
    s
}

/// The honest spend S: 2→2, input 0 a real type-0 note.
struct Spend {
    air: TxAir,
    wf: WitnessF,
    tx: crate::testkit::Tx,
    pv: Vec<F>,
    leaf: [F; 13],
    root: [F; 13],
    nf: [F; 9],
    ranges: Vec<(Group, std::ops::Range<usize>)>,
}

impl Spend {
    fn new() -> Self {
        let tx = honest(2, 61);
        let wf = base_wf(&tx);
        let air = air(2);
        let (trace, comp) = generate(&wf, air.height(), Tamper::None);
        let pv = pv_from(&tx.statement, &wf, &comp, 0);
        assert!(failures(&air, &trace, &pv).is_empty(), "S is honest");
        let ranges = group_ranges(&air);
        Self {
            leaf: comp.leaves[0],
            root: comp.roots[0],
            nf: comp.nf[0],
            air,
            wf,
            tx,
            pv,
            ranges,
        }
    }

    /// Trace and public values of S's witness with input 0's `sk` replaced, under `tamper`.
    /// `real` picks the input whose root goes into the statement.
    fn with_sk(&self, sk: [F; 9], tamper: Tamper, real: usize) -> (RowMajorMatrix<F>, Vec<F>) {
        let mut wf = self.wf.clone();
        wf.inputs[0].sk = sk;
        let (trace, comp) = generate(&wf, self.air.height(), tamper);
        let pv = pv_from(&self.tx.statement, &wf, &comp, real);
        (trace, pv)
    }

    /// Groups of a failure set.
    fn groups(&self, f: &BTreeSet<(usize, usize)>) -> BTreeSet<String> {
        f.iter()
            .map(|&(_, c)| format!("{:?}", group_of(&self.ranges, c).0))
            .collect()
    }
}

/// Every violated `(row, constraint index)`.
fn failures(air: &TxAir, trace: &RowMajorMatrix<F>, pv: &[F]) -> BTreeSet<(usize, usize)> {
    check_all_constraints(air, trace, pv, None)
        .failures
        .into_iter()
        .map(|f| (f.row, f.constraint))
        .collect()
}

fn indices(f: &BTreeSet<(usize, usize)>) -> Vec<usize> {
    f.iter()
        .map(|&(_, c)| c)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn row(perm: usize, phase: usize) -> usize {
    layout::in_perm(0, perm) + phase
}

/// Proves `trace` against `weak`; the proof verifies there and not under `full`.
fn prove_weak(full: &TxAir, weak: &TxAir, trace: RowMajorMatrix<F>, pv: &[F]) {
    let proof = StarkProver::with_params(params())
        .insecure_seeded(9)
        .prove_with_air(weak, trace, pv)
        .expect("weakened AIR proves");
    let verifier = StarkVerifier::with_params(params());
    assert!(verifier.verify_proof_with_air(weak, &proof, pv).is_ok());
    assert!(verifier.verify_proof_with_air(full, &proof, pv).is_err());
}

/// The statement of S' spends S's leaf under S's anchor with `nf'` (of `nk'`, S's `rho`).
fn assert_second_nullifier(s: &Spend, pv2: &[F], nk2: &[F; 9]) {
    let nf2: [F; 9] = core::array::from_fn(|k| pv2[pv::nf(0) + k]);
    assert_eq!(pv2[pv::ROOT..pv::ROOT + 13], s.root, "same anchor");
    assert_eq!(
        nf2,
        nullifier(nk2, &s.wf.inputs[0].rho),
        "nf' = H(nk', rho)"
    );
    assert_ne!(nf2, s.nf, "two nullifiers");
    assert_eq!(
        s.nf,
        nullifier(&keys(&s.wf.inputs[0].sk).1, &s.wf.inputs[0].rho)
    );
}

/// The C2 / C3 constraint offsets (within the group) and rows a forced `ok` / `pd` violates.
fn local(s: &Spend, f: &BTreeSet<(usize, usize)>) -> (BTreeSet<usize>, BTreeSet<usize>) {
    let offs = f.iter().map(|&(_, c)| group_of(&s.ranges, c).1).collect();
    let rows = f.iter().map(|&(r, _)| r).collect();
    (offs, rows)
}

/// (a), (b): a second key whose `ok` equals S's `ok` opens S's leaf with `nf' ≠ nf`. On the
/// full AIR only the 18 links "registers `X'`, `nk'` → `ok` sponge input" fail (C2: `ChainAk`
/// on AK.4, `ChainOk` on OK1.4); every permutation, sponge header, register, `pd`, `cm`, Merkle
/// and nullifier constraint holds. Without them (or without all of C2) the proof verifies.
#[test]
fn ok_collision_opens_one_leaf_with_two_nullifiers() {
    let s = Spend::new();
    let sk = s.wf.inputs[0].sk;
    let (ak, nk) = keys(&sk);
    let sk2 = other_sk(&sk);
    let (ak2, nk2) = keys(&sk2);
    assert_ne!(nk, nk2);
    assert_ne!(ak, ak2);
    // Type 0: X = ak. The `ok` sponge absorbs S's `X ‖ nk`, the registers hold sk''s.
    let forced = Tamper::OkAbsorbs { i: 0, x: ak, nk };
    let (trace, pv2) = s.with_sk(sk2, forced, 0);
    let mut wf = s.wf.clone();
    wf.inputs[0].sk = sk2;
    let (_, comp) = generate(&wf, s.air.height(), forced);
    assert_eq!(comp.leaves[0], s.leaf, "same leaf cm");
    assert_second_nullifier(&s, &pv2, &nk2);

    let f = failures(&s.air, &trace, &pv2);
    assert_eq!(s.groups(&f), BTreeSet::from(["C2".to_string()]), "{f:?}");
    let (offs, rows) = local(&s, &f);
    // C2 offsets: ChainAk 0..8 (`X[0..8]` into OK1), SetX 8, the type bit 9, ChainOk 10..20
    // (`X[8] ‖ nk` into OK2), 20..34 (OK2 capacity carry), ChainPd 34..43.
    let want: BTreeSet<usize> = (0..8).chain(10..20).collect();
    assert_eq!(offs, want, "only the X / nk absorption links of ok");
    assert_eq!(
        rows,
        BTreeSet::from([row(inp::AK, 4), row(inp::OK1, 4)]),
        "on AK.4 and OK1.4"
    );
    eprintln!(
        "ok collision: {} violated constraints {:?} on rows {rows:?}",
        f.len(),
        indices(&f)
    );

    // The exact links removed: nothing else fails, the proof verifies there.
    let weak = s.air.without_constraints(&indices(&f));
    assert!(failures(&weak, &trace, &pv2).is_empty());
    prove_weak(&s.air, &weak, trace.clone(), &pv2);
    // The whole group switched off.
    let weak = s.air.without(Group::C2);
    assert!(failures(&weak, &trace, &pv2).is_empty());
    prove_weak(&s.air, &weak, trace, &pv2);
}

/// (c): a second key with its own `ok' ≠ ok` whose `pd` equals S's `pd`: only the links
/// "`pd'` register → commitment input" fail (C3: `Cm1In` on CM1.0, `ChainCm2In` on CM1.4).
#[test]
fn pd_collision_opens_one_leaf_with_two_nullifiers() {
    let s = Spend::new();
    let sk2 = other_sk(&s.wf.inputs[0].sk);
    let (_, nk2) = keys(&sk2);
    // S's `pd`: the commitment's first absorbed 9 + 4 elements of S's honest trace.
    let (t0, _) = generate(&s.wf, s.air.height(), Tamper::None);
    let w = layout::TRACE_WIDTH;
    let at = |r: usize, c: usize| t0.values[r * w + c];
    let pd: [F; 13] = core::array::from_fn(|k| at(row(inp::CM1, 4), layout::RA + k));
    let forced = Tamper::CmAbsorbsPd { i: 0, pd };
    let (trace, pv2) = s.with_sk(sk2, forced, 0);
    let mut wf = s.wf.clone();
    wf.inputs[0].sk = sk2;
    let (t2, comp) = generate(&wf, s.air.height(), forced);
    assert_eq!(comp.leaves[0], s.leaf, "same leaf cm");
    let ok_at = |t: &RowMajorMatrix<F>| -> Vec<F> {
        (0..13)
            .map(|k| t.values[row(inp::OK3, 4) * w + layout::RA + k])
            .collect()
    };
    assert_ne!(ok_at(&t0), ok_at(&t2), "ok' != ok");
    assert_second_nullifier(&s, &pv2, &nk2);

    let f = failures(&s.air, &trace, &pv2);
    assert_eq!(s.groups(&f), BTreeSet::from(["C3".to_string()]), "{f:?}");
    let (offs, rows) = local(&s, &f);
    // C3 offsets: ChainPd2 0..4 and 4..20, Cm1In 20..29 (`pd[0..9]`), ChainCm2In 29..33.
    assert_eq!(
        offs,
        (20..33).collect(),
        "only the pd absorption links of cm"
    );
    assert_eq!(rows, BTreeSet::from([row(inp::CM1, 0), row(inp::CM1, 4)]));
    eprintln!(
        "pd collision: {} violated constraints {:?} on rows {rows:?}",
        f.len(),
        indices(&f)
    );
    let weak = s.air.without_constraints(&indices(&f));
    assert!(failures(&weak, &trace, &pv2).is_empty());
    prove_weak(&s.air, &weak, trace.clone(), &pv2);
    let weak = s.air.without(Group::C3);
    assert!(failures(&weak, &trace, &pv2).is_empty());
    prove_weak(&s.air, &weak, trace, &pv2);
}

/// (d) control: the second key with `ok`, `pd` derived honestly changes `cm`; under S's anchor
/// only the Merkle root check (C6) fails, so `nk` has no path to the leaf besides `ok`/`pd`.
#[test]
fn other_nk_without_collision_changes_the_leaf() {
    let s = Spend::new();
    let sk2 = other_sk(&s.wf.inputs[0].sk);
    // Input 1 (untouched, real) puts S's root into the statement.
    let (trace, pv2) = s.with_sk(sk2, Tamper::None, 1);
    let mut wf = s.wf.clone();
    wf.inputs[0].sk = sk2;
    let (_, comp) = generate(&wf, s.air.height(), Tamper::None);
    assert_ne!(comp.leaves[0], s.leaf, "cm' != cm");
    assert_eq!(pv2[pv::ROOT..pv::ROOT + 13], s.root);
    let f = failures(&s.air, &trace, &pv2);
    assert!(!f.is_empty());
    assert_eq!(s.groups(&f), BTreeSet::from(["C6".to_string()]), "{f:?}");
    let last = row(inp::mb(layout::MERKLE_DEPTH - 1), 4);
    assert!(
        f.iter().all(|&(r, _)| r == last),
        "the root row only: {f:?}"
    );
    // And the honest S proves under the full AIR's checker (sanity of the base).
    let (t0, _) = generate(&s.wf, s.air.height(), Tamper::None);
    assert!(failures(&s.air, &t0, &s.pv).is_empty());
}
