//! Inner relations `I_k`, `k = 2 … 24` (spec 04 §4.5.3, §4.5.7): verify two node proofs of
//! level `k − 1` in-circuit and combine their statements.
//!
//! * **Children.** Two slots built from a template child relation; their commitment is pinned:
//!   for `k = 2` one-hot over the four leaf relations (`L2, L8, BL, CL`), for `k ≥ 3` the
//!   commitment of `I_{k−1}`. A boolean `pad` marks a padded node: the right child is a copy of
//!   the left one (still verified) and is ignored.
//! * **Chaining** (unless padded): `L.D_out = R.D_in`, `L.P = R.P`, `L.E = R.E`, `L.d = R.d`.
//! * **Level.** `d = L.d` is decomposed one-hot over `b_k … b_24` (`Σ b_j = 1`,
//!   `Σ j · b_j = d`), so `k ≤ d ≤ 24`.
//! * **Shape.** Unpadded: `L.c = 2^(k−2)` (a constant) and `c = L.c + R.c`; padded: `c = L.c`.
//! * **Payee digest** by class (constant-coefficient sums of the `b_j`): upper iff
//!   `k ≤ d ≤ k + 5` — `S12(DS_PAYEE, pd ‖ L.Y ‖ R.Y)`, padded `S12(DS_PAYEE, pd ‖ L.Y)`; task iff
//!   `d = k + 6` — `S12(DS_PAYEE, pd)`; below iff `d ≥ k + 7` — `Y = 0^13` and `pd = 0^13`. All
//!   variants that the level admits are computed and one is selected by the class flags.
//!
//! Export: `L.D_in ‖ (pad ? L.D_out : R.D_out) ‖ L.P ‖ L.E ‖ Y ‖ [c] ‖ [L.d]` (58 elements, D376).

use p3_circuit::tables::Traces;
use p3_circuit::{Circuit, ExprId, StatementExport, StatementSchema};
use p3_circuit_prover::PreparedCircuitProver;
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use kd_crypto::poseidon::DS_PAYEE;

use crate::config::{Challenge, DIGEST, F, NodeConfig};
use crate::error::EpochError;
use crate::gadgets::basic::{
    Cb, bools, constant, constrain_equal, constrain_slice_if, constrain_zero_if, privates,
    s12_circuit, select_slice, touch,
};
use crate::geometry::enable_ops;
use crate::node::{self, NodeProof};
use crate::slot::{self, Child, Slot, Source};
use crate::statement::{
    NodeStatement, PAYEE_DEPTH, PayeeClass, Pd, ZERO, node as ns, payee_class, y_task, y_upper,
};
use crate::system::{MAX_DEPTH, ParamSet, Relation, RelationId};

const MAX_LEVEL: u8 = 24;
const _: () = assert!(MAX_LEVEL as usize == MAX_DEPTH);
/// `PAYEE_DEPTH` as a level offset.
const PD: u8 = 6;
const _: () = assert!(PD as u32 == PAYEE_DEPTH);

fn rel(e: impl core::fmt::Debug) -> EpochError {
    EpochError::Relation(format!("inner: {e:?}"))
}

/// Proves traces with a prepared relation (panics of the prover are errors).
pub fn prove(
    prepared: &PreparedCircuitProver<NodeConfig>,
    traces: &Traces<Challenge>,
) -> Result<NodeProof, EpochError> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prepared.prove(traces)))
        .map_err(|_| EpochError::Panicked("node prover"))?
        .map_err(|e| EpochError::Prover(format!("{e:?}")))
}

/// Exports `out` as the 56-element statement.
pub(crate) fn export(cb: &mut Cb, out: &[ExprId]) -> Result<StatementSchema, EpochError> {
    let exports: Vec<StatementExport> = out.iter().map(|&t| StatementExport::Base(t)).collect();
    cb.set_statement_exports::<F>(&exports).map_err(rel)
}

/// The levels `j` of the one-hot decomposition of `d` in `I_k`: `k … 24`.
fn levels(k: u8) -> core::ops::RangeInclusive<u8> {
    k..=MAX_LEVEL
}

/// A built inner circuit `I_k`.
pub struct InnerCircuit {
    /// The level `k`.
    pub level: u8,
    /// The circuit.
    pub circuit: Circuit<Challenge>,
    /// Statement layout.
    pub schema: StatementSchema,
    left: Slot,
    right: Slot,
}

impl core::fmt::Debug for InnerCircuit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InnerCircuit")
            .field("level", &self.level)
            .field("sources", &self.left.sources)
            .finish_non_exhaustive()
    }
}

/// Checks the child relations of `I_k`: the four leaves (in any order, at least one) for
/// `k = 2`, `I_{k−1}` alone for `k ≥ 3`.
fn check_children(k: u8, children: &[&Relation]) -> Result<(), EpochError> {
    if !(2..=MAX_LEVEL).contains(&k) {
        return Err(rel(format!("level {k} outside 2..=24")));
    }
    let ok = match k {
        2 => {
            !children.is_empty()
                && children.len() <= 4
                && children.iter().all(|c| matches!(c.id, RelationId::Leaf(_)))
        }
        _ => children.len() == 1 && children[0].id == RelationId::Inner(k - 1),
    };
    if ok {
        Ok(())
    } else {
        Err(rel(format!("wrong child relations for I_{k}")))
    }
}

/// Builds the circuit of `I_k` over children of `children` (the first one is the template;
/// `sample` must be an honest proof **of that relation** — the trusted verifier circuit checks
/// its table metadata against the relation — and only its shape is used).
pub fn build_circuit(
    set: &ParamSet,
    k: u8,
    children: &[&Relation],
    sample: &NodeProof,
) -> Result<InnerCircuit, EpochError> {
    check_children(k, children)?;
    let template = &children[0].verifier;
    let mut cb = Cb::new();
    enable_ops(&mut cb);
    let mut left = Slot::allocate(&mut cb, template, sample, &set.node)?;
    let mut right = Slot::allocate(&mut cb, template, sample, &set.node)?;
    let sources: Vec<Source<'_>> = children
        .iter()
        .map(|c| Source::Pinned(&c.verifier))
        .collect();
    left.pin(&mut cb, &sources)?;
    right.pin(&mut cb, &sources)?;
    let pad = bools(&mut cb, 1)[0];
    let pd = privates(&mut cb, crate::statement::PD);
    touch(&mut cb, &pd);
    let b = privates(&mut cb, levels(k).count());
    cb.assert_exactly_one(&b).map_err(rel)?;

    let (ls, rs) = (left.statement.clone(), right.statement.clone());
    let one = constant(&mut cb, 1);
    let np = cb.sub(one, pad);
    // Chaining (skipped when padded).
    constrain_slice_if(
        &mut cb,
        np,
        &ls[ns::D_OUT..ns::D_OUT + DIGEST],
        &rs[ns::D_IN..ns::D_IN + DIGEST],
    );
    constrain_slice_if(
        &mut cb,
        np,
        &ls[ns::P..ns::P + DIGEST],
        &rs[ns::P..ns::P + DIGEST],
    );
    constrain_slice_if(&mut cb, np, &ls[ns::E..ns::E + 4], &rs[ns::E..ns::E + 4]);
    constrain_slice_if(&mut cb, np, &ls[ns::D..=ns::D], &rs[ns::D..=ns::D]);
    // d = Σ j · b_j, one-hot over k … 24.
    let mut d_sum = ExprId::ZERO;
    for (&bj, j) in b.iter().zip(levels(k)) {
        let c = constant(&mut cb, u64::from(j));
        d_sum = cb.mul_add(bj, c, d_sum);
    }
    constrain_equal(&mut cb, ls[ns::D], d_sum);
    // Shape: unpadded L.c = 2^(k−2), c = L.c + (1 − pad) · R.c.
    let full = constant(&mut cb, 1u64 << (k - 2));
    let lc_diff = cb.sub(ls[ns::C], full);
    constrain_zero_if(&mut cb, np, lc_diff);
    let c = cb.mul_add(np, rs[ns::C], ls[ns::C]);
    // Class flags.
    let mut upper: Option<ExprId> = None;
    let mut task: Option<ExprId> = None;
    let mut below: Option<ExprId> = None;
    for (&bj, j) in b.iter().zip(levels(k)) {
        let slot = if j < k + PD {
            &mut upper
        } else if j == k + PD {
            &mut task
        } else {
            &mut below
        };
        *slot = Some(match *slot {
            None => bj,
            Some(acc) => cb.add(acc, bj),
        });
    }
    if let Some(below) = below {
        for &x in &pd {
            constrain_zero_if(&mut cb, below, x);
        }
    }
    let ly = &ls[ns::Y..ns::Y + DIGEST];
    let ry = &rs[ns::Y..ns::Y + DIGEST];
    let mut y: Vec<ExprId> = vec![ExprId::ZERO; DIGEST];
    if let Some(upper) = upper {
        let mut x = pd.clone();
        x.extend_from_slice(ly);
        let padded = s12_circuit(&mut cb, DS_PAYEE, &x).map_err(rel)?;
        x.extend_from_slice(ry);
        let full = s12_circuit(&mut cb, DS_PAYEE, &x).map_err(rel)?;
        let y_up = select_slice(&mut cb, pad, &padded, &full);
        assert_eq!(y_up.len(), y.len(), "upper payee digest width");
        for (yj, &u) in y.iter_mut().zip(&y_up) {
            *yj = cb.mul_add(upper, u, *yj);
        }
    }
    if let Some(task) = task {
        let y_t = s12_circuit(&mut cb, DS_PAYEE, &pd).map_err(rel)?;
        assert_eq!(y_t.len(), y.len(), "task payee digest width");
        for (yj, &t) in y.iter_mut().zip(&y_t) {
            *yj = cb.mul_add(task, t, *yj);
        }
    }

    let mut out = Vec::with_capacity(ns::LEN);
    out.extend_from_slice(&ls[ns::D_IN..ns::D_IN + DIGEST]);
    out.extend(select_slice(
        &mut cb,
        pad,
        &ls[ns::D_OUT..ns::D_OUT + DIGEST],
        &rs[ns::D_OUT..ns::D_OUT + DIGEST],
    ));
    out.extend_from_slice(&ls[ns::P..ns::P + DIGEST]);
    out.extend_from_slice(&ls[ns::E..ns::E + 4]);
    out.extend(y);
    out.push(c);
    out.push(ls[ns::D]);
    let schema = export(&mut cb, &out)?;
    let circuit = cb.build().map_err(rel)?;
    Ok(InnerCircuit {
        level: k,
        circuit,
        schema,
        left,
        right,
    })
}

/// Overrides of the honest witness (tests: non-one-hot selectors).
#[derive(Clone, Copy, Debug, Default)]
pub struct Overrides<'a> {
    /// Commitment selectors of the left slot.
    pub left_selectors: Option<&'a [Challenge]>,
    /// Commitment selectors of the right slot.
    pub right_selectors: Option<&'a [Challenge]>,
    /// The one-hot vector `b_k … b_24`.
    pub levels: Option<&'a [Challenge]>,
}

fn bit(b: bool) -> Challenge {
    if b { Challenge::ONE } else { Challenge::ZERO }
}

fn lift(v: &[F]) -> Vec<Challenge> {
    v.iter().map(|&x| Challenge::from(x)).collect()
}

impl InnerCircuit {
    /// Witness generation (`pad`: the right child is a copy of the left and is ignored).
    pub fn run(
        &self,
        left: Child<'_>,
        right: Child<'_>,
        pad: bool,
        pd: &Pd,
    ) -> Result<Traces<Challenge>, EpochError> {
        self.run_with(left, right, pad, pd, &Overrides::default())
    }

    /// [`InnerCircuit::run`] with overridden selectors (tests).
    pub fn run_with(
        &self,
        left: Child<'_>,
        right: Child<'_>,
        pad: bool,
        pd: &Pd,
        o: &Overrides<'_>,
    ) -> Result<Traces<Challenge>, EpochError> {
        let mut private = self.left.selector_values(&left, o.left_selectors)?;
        private.extend(self.right.selector_values(&right, o.right_selectors)?);
        private.push(bit(pad));
        private.extend(lift(pd));
        if let Some(b) = o.levels {
            private.extend_from_slice(b);
        } else {
            // b_j = [j = L.d]; all zero (unsatisfiable) if L.d is outside k … 24.
            let d = left
                .statement
                .get(ns::D)
                .map(PrimeField32::as_canonical_u32)
                .ok_or_else(|| EpochError::Circuit("child statement".into()))?;
            private.extend(levels(self.level).map(|j| bit(u32::from(j) == d)));
        }
        slot::execute(
            &self.circuit,
            &[(&self.left, &left), (&self.right, &right)],
            Vec::new(),
            private,
        )
    }
}

/// The statement of a valid `I_k` node over `left` and `right` (`None`: padded) with prover
/// `pd`; `None` if the children do not combine (the circuit would refuse them).
pub fn combine(
    k: u8,
    left: &NodeStatement,
    right: Option<&NodeStatement>,
    pd: &Pd,
) -> Option<NodeStatement> {
    let k32 = u32::from(k);
    if !(2..=u32::from(MAX_LEVEL)).contains(&k32) || !(k32..=u32::from(MAX_LEVEL)).contains(&left.d)
    {
        return None;
    }
    let mut out = *left;
    if let Some(r) = right {
        let full = 1u32 << (k32 - 2);
        if left.d_out != r.d_in
            || left.p != r.p
            || left.epoch != r.epoch
            || left.d != r.d
            || left.c != full
        {
            return None;
        }
        out.d_out = r.d_out;
        out.c = left.c.checked_add(r.c)?;
    }
    out.y = match payee_class(k32, left.d) {
        PayeeClass::Below => {
            if pd.iter().any(|x| *x != F::ZERO) {
                return None;
            }
            ZERO
        }
        PayeeClass::Task => y_task(pd),
        PayeeClass::Upper => y_upper(pd, &left.y, right.map(|r| &r.y)),
    };
    Some(out)
}

/// A prepared inner relation.
pub struct InnerProver {
    /// The relation (`RelationId::Inner(k)`).
    pub relation: Relation,
    /// The circuit.
    pub circuit: InnerCircuit,
    /// The committed prover.
    pub prepared: PreparedCircuitProver<NodeConfig>,
}

impl core::fmt::Debug for InnerProver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InnerProver")
            .field("relation", &self.relation)
            .finish_non_exhaustive()
    }
}

/// Builds and prepares `I_k` under the strict `set.inner` profile.
pub fn build(
    set: &ParamSet,
    k: u8,
    children: &[&Relation],
    sample: &NodeProof,
) -> Result<InnerProver, EpochError> {
    let circuit = build_circuit(set, k, children, sample)?;
    let prepared = node::prepare(
        &circuit.circuit,
        &circuit.schema,
        &set.node,
        &set.inner.packing(),
    )?;
    let relation = Relation::new(RelationId::Inner(k), prepared.verifier(), set)?;
    Ok(InnerProver {
        relation,
        circuit,
        prepared,
    })
}

impl InnerProver {
    /// Proves one node over `left` and `right` (`None`: padded, the left child is verified
    /// twice) and verifies it natively against [`combine`].
    pub fn prove(
        &self,
        left: Child<'_>,
        right: Option<Child<'_>>,
        pd: &Pd,
    ) -> Result<(NodeProof, NodeStatement), EpochError> {
        let parse = |c: &Child<'_>| {
            NodeStatement::from_elements(c.statement)
                .ok_or_else(|| EpochError::Circuit("child statement".into()))
        };
        let ls = parse(&left)?;
        let rs = right.as_ref().map(parse).transpose()?;
        let st = combine(self.circuit.level, &ls, rs.as_ref(), pd)
            .ok_or_else(|| EpochError::Circuit("children do not combine".into()))?;
        let traces = self
            .circuit
            .run(left, right.unwrap_or(left), right.is_none(), pd)?;
        let proof = prove(&self.prepared, &traces)?;
        self.relation.verify(&proof, &st.to_elements())?;
        Ok((proof, st))
    }
}
