//! Deterministic key generation of the 29 relations (spec 04 §4.5.5): `L2, L8, BL, CL`,
//! `I_2 … I_24`, `B`, `C` in [`RelationId::all`] order.
//!
//! Building `I_k` needs *some* proof of level `k − 1` for the shape of its in-circuit verifiers;
//! the relation (and so its key) does not depend on which proof is used. The generator proves
//! one sample node per level — a leaf of the first template (`L2`) with root level
//! [`SAMPLE_D`], then one padded `I_k` node over the sample below — and drops each prover as
//! soon as its sample exists (an inner prover holds ≈ 2 GB under V1). `B` and `C` take `I_2` and
//! its sample as the structural template of their slots (all inner-profile relations have one
//! structure); `C` is checked against the fixed point of the cycle ([`chain::check_cycle`]).
//!
//! The leaves come from a [`LeafProvider`] (the real leaf relations, or the stand-ins of
//! [`crate::testing`] before they exist). Each relation is reported with its table heights,
//! operation counts, build and sample-proving times, and returned with its sample proof, so a
//! per-node prover can rebuild one relation on demand ([`inner::build`], [`chain::build_base`],
//! [`chain::build_step`]) from the verifiers of its children and the cached sample.

use std::time::{Duration, Instant};

use p3_circuit::Circuit;
use p3_circuit::ops::{NpoTypeId, Op};
use p3_field::PrimeCharacteristicRing;

use crate::chain;
use crate::config::{Challenge, F};
use crate::error::EpochError;
use crate::geometry::PERM_CONFIG;
use crate::inner;
use crate::leaf::Template;
use crate::node::{self, NodeProof};
use crate::slot::Child;
use crate::statement::PD;
use crate::system::{MAX_DEPTH, ParamSet, Relation, RelationId};

/// Root level `d` of the sample leaf: every level `k ≤ 24` admits it.
pub const SAMPLE_D: u32 = 24;
const MAX_LEVEL: u8 = 24;
const _: () = assert!(MAX_LEVEL as usize == MAX_DEPTH);

/// Source of the leaf relations.
pub trait LeafProvider {
    /// A prepared leaf relation (dropped by the generator after use).
    type Prover;
    /// Builds and prepares leaf relation `template` of `set` (under `set.leaf`).
    fn build(&self, set: &ParamSet, template: Template) -> Result<Self::Prover, EpochError>;
    /// The relation of a prepared leaf.
    fn relation<'a>(&self, prover: &'a Self::Prover) -> &'a Relation;
    /// One honest proof of the prepared leaf with root level `d` (any other content) and its
    /// statement.
    fn sample(&self, prover: &Self::Prover, d: u32) -> Result<(NodeProof, Vec<F>), EpochError>;
    /// Operation counts of the leaf circuit.
    fn op_counts(&self, prover: &Self::Prover) -> OpCounts;
}

/// Operation counts of a built circuit: rows of the CONST and PUBLIC tables, ALU operations
/// (4 per ALU row), hints, and rows of the permutation (Poseidon1), recompose and other table-backed ops.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpCounts {
    /// Constants.
    pub consts: usize,
    /// Public inputs.
    pub publics: usize,
    /// ALU operations.
    pub alu: usize,
    /// Hints.
    pub hints: usize,
    /// Permutation (Poseidon1 `π`) rows.
    pub poseidon: usize,
    /// Recompose rows.
    pub recompose: usize,
    /// Other table-backed operations (the statement).
    pub other: usize,
}

impl OpCounts {
    /// Counts the operations of `c`.
    pub fn of(c: &Circuit<Challenge>) -> Self {
        let perm = NpoTypeId::poseidon1_perm(PERM_CONFIG);
        let rc = NpoTypeId::recompose_with_coeff_lookups();
        let mut n = Self::default();
        for op in &c.ops {
            match op {
                Op::Const { .. } => n.consts += 1,
                Op::Public { .. } => n.publics += 1,
                Op::Alu { .. } => n.alu += 1,
                Op::Hint { .. } => n.hints += 1,
                Op::NonPrimitiveOpWithExecutor { executor, .. } => {
                    let t = executor.op_type();
                    if *t == perm {
                        n.poseidon += 1;
                    } else if *t == rc {
                        n.recompose += 1;
                    } else {
                        n.other += 1;
                    }
                }
            }
        }
        n
    }
}

/// One generated relation.
pub struct Generated {
    /// Which relation.
    pub id: RelationId,
    /// The relation (verifier and canonical key).
    pub relation: Relation,
    /// `log2` table heights.
    pub heights: Vec<usize>,
    /// Operation counts of its circuit.
    pub ops: OpCounts,
    /// Build + prepare time.
    pub build: Duration,
    /// Witness generation of the sample node (zero without a sample).
    pub run: Duration,
    /// Proving time of the sample node (zero without a sample).
    pub prove: Duration,
    /// The sample node proof and its statement (the shape template of the next level; `L2`
    /// and every `I_k`; `None` for `L8, BL, CL, B, C`).
    pub sample: Option<(NodeProof, Vec<F>)>,
}

impl core::fmt::Debug for Generated {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Generated")
            .field("relation", &self.relation)
            .field("heights", &self.heights)
            .field("ops", &self.ops)
            .field("build", &self.build)
            .field("prove", &self.prove)
            .field("sample", &self.sample.is_some())
            .finish()
    }
}

impl Generated {
    /// The sample proof (an error if there is none).
    pub fn sample_proof(&self) -> Result<&NodeProof, EpochError> {
        self.sample
            .as_ref()
            .map(|(p, _)| p)
            .ok_or_else(|| EpochError::Relation(format!("{}: no sample", self.relation.name())))
    }
}

fn find(out: &[Generated], id: RelationId) -> Result<&Generated, EpochError> {
    out.iter()
        .find(|g| g.id == id)
        .ok_or_else(|| EpochError::Relation(format!("keygen: {} missing", id.name())))
}

/// Generates the leaves, `I_2 … I_{max_level}` and (for `max_level ≥ 2`) `B` and `C` over the
/// roots `I_2 … I_{max_level}`, reporting each relation as it is done. The consensus set uses
/// `max_level = 24` (29 relations); smaller values are for tests.
pub fn generate<P: LeafProvider>(
    set: &ParamSet,
    provider: &P,
    max_level: u8,
    report: &mut dyn FnMut(&Generated),
) -> Result<Vec<Generated>, EpochError> {
    let max_level = max_level.min(MAX_LEVEL);
    let mut out: Vec<Generated> = Vec::with_capacity(RelationId::all().len());
    for template in Template::ALL {
        let t = Instant::now();
        let prover = provider.build(set, template)?;
        let build = t.elapsed();
        let mut prove = Duration::ZERO;
        let mut sample = None;
        if template == Template::ALL[0] && max_level >= 2 {
            let t = Instant::now();
            sample = Some(provider.sample(&prover, SAMPLE_D)?);
            prove = t.elapsed();
        }
        let relation = provider.relation(&prover).clone();
        let g = Generated {
            id: RelationId::Leaf(template),
            heights: node::table_heights(&relation.verifier),
            ops: provider.op_counts(&prover),
            relation,
            build,
            run: Duration::ZERO,
            prove,
            sample,
        };
        report(&g);
        out.push(g);
    }
    for k in 2..=max_level {
        let below = if k == 2 {
            RelationId::Leaf(Template::ALL[0])
        } else {
            RelationId::Inner(k - 1)
        };
        let below_g = find(&out, below)?;
        let (sample, sample_st) = below_g
            .sample
            .as_ref()
            .ok_or_else(|| EpochError::Relation("keygen: no sample below".into()))?;
        let children: Vec<&Relation> = if k == 2 {
            out.iter()
                .filter(|g| matches!(g.id, RelationId::Leaf(_)))
                .map(|g| &g.relation)
                .collect()
        } else {
            vec![&below_g.relation]
        };
        let t = Instant::now();
        let ip = inner::build(set, k, &children, sample)?;
        let build = t.elapsed();
        let child = Child {
            proof: sample,
            verifier: &below_g.relation.verifier,
            statement: sample_st,
            source: 0,
        };
        let pd = [F::ZERO; PD];
        let t = Instant::now();
        let traces = ip.circuit.run(child, child, true, &pd)?;
        let run = t.elapsed();
        let t = Instant::now();
        let proof = inner::prove(&ip.prepared, &traces)?;
        let prove = t.elapsed();
        drop(traces);
        let left = crate::statement::NodeStatement::from_elements(sample_st)
            .ok_or_else(|| EpochError::Relation("keygen: sample statement".into()))?;
        let st = inner::combine(k, &left, None, &pd)
            .ok_or_else(|| EpochError::Relation("keygen: sample does not combine".into()))?
            .to_elements();
        ip.relation.verify(&proof, &st)?;
        let g = Generated {
            id: RelationId::Inner(k),
            heights: node::table_heights(&ip.relation.verifier),
            ops: OpCounts::of(&ip.circuit.circuit),
            relation: ip.relation.clone(),
            build,
            run,
            prove,
            sample: Some((proof, st)),
        };
        drop(ip);
        report(&g);
        out.push(g);
    }
    if max_level < 2 {
        return Ok(out);
    }
    let r0 = chain::genesis_root()?;
    let template = find(&out, RelationId::Inner(2))?;
    let template_sample = template.sample_proof()?;
    let roots: Vec<&Relation> = out
        .iter()
        .filter(|g| matches!(g.id, RelationId::Inner(_)))
        .map(|g| &g.relation)
        .collect();
    let t = Instant::now();
    let bp = chain::build_base(set, &roots, template_sample, &r0)?;
    let base = Generated {
        id: RelationId::Base,
        heights: node::table_heights(&bp.relation.verifier),
        ops: OpCounts::of(&bp.circuit.circuit),
        relation: bp.relation.clone(),
        build: t.elapsed(),
        run: Duration::ZERO,
        prove: Duration::ZERO,
        sample: None,
    };
    drop(bp);
    report(&base);
    let t = Instant::now();
    let cp = chain::build_step(
        set,
        &template.relation,
        template_sample,
        &base.relation,
        &roots,
        template_sample,
    )?;
    let step = Generated {
        id: RelationId::Chain,
        heights: node::table_heights(&cp.relation.verifier),
        ops: OpCounts::of(&cp.circuit.circuit),
        relation: cp.relation.clone(),
        build: t.elapsed(),
        run: Duration::ZERO,
        prove: Duration::ZERO,
        sample: None,
    };
    drop(cp);
    report(&step);
    out.push(base);
    out.push(step);
    Ok(out)
}

/// `VK_C` (52 bytes) of a generated set (`None` without `C`).
pub fn vk_c(generated: &[Generated]) -> Option<[u8; kd_core::field::PROOF_DIGEST_BYTES]> {
    let c = generated.iter().find(|g| g.id == RelationId::Chain)?;
    chain::vk_bytes(&c.relation.verifier).ok()
}
