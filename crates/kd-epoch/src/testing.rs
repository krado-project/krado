//! Test support (not part of the consensus API): **stand-in leaf relations**.
//!
//! A stand-in leaf has the table set of the real leaves (CONST, PUBLIC, ALU, Poseidon1,
//! recompose, statement), is prepared under `set.leaf` and exports the 56-element node statement
//! — but every statement field (`D_in`, `D_out`, `P`, `E`, `Y`, `c`, `d`) is a free public input
//! (the `E` limbs are range-checked). The inner and chain relations only see the statement and
//! the table structure of their children, so stand-ins let them be built, proven and attacked
//! with arbitrary child statements (e.g. `c ≠ 1`) before the real leaves exist. A stand-in is
//! **not** a sound leaf: it proves nothing about the epoch.
//!
//! [`StandInProvider`] plugs the stand-ins into [`crate::keygen`]; [`SET`] is a fast, insecure
//! parameter set with a small leaf profile for functional tests.

use p3_circuit::tables::Traces;
use p3_circuit::{Circuit, StatementExport, StatementSchema};
use p3_circuit_prover::PreparedCircuitProver;
use p3_field::PrimeCharacteristicRing;

use crate::config::{Challenge, F, NodeConfig, NodeParams};
use crate::error::EpochError;
use crate::gadgets::basic::{Cb, constant, publics, sponge12_circuit, touch};
use crate::geometry::enable_ops;
use crate::keygen::LeafProvider;
use crate::leaf::Template;
use crate::native::witness::RecordW;
use crate::node::{self, NodeProof};
use crate::profile::Profile;
use crate::statement::{Digest, NodeStatement, STATEMENT_LEN, node as ns};
use crate::system::{ParamSet, Relation, RelationId};

/// Fast, **insecure** parameters for functional tests with stand-in leaves: the node parameters
/// of [`ParamSet::TEST`], a small leaf profile (stand-ins are tiny) and an inner profile that
/// holds the 2-query in-circuit verifiers of `I_k`, `B` and `C`.
pub const SET: ParamSet = ParamSet {
    name: "test-standin",
    node: NodeParams::TEST,
    tx: kd_circuit::ProofParams::V1,
    leaf: Profile::fixed([8, 8, 10, 8, 8]),
    inner: Profile::fixed([12, 10, 14, 13, 14]),
};

/// Public inputs of a stand-in (the statement without its zero tail).
const INPUTS: usize = STATEMENT_LEN - 2;

fn rel(e: impl core::fmt::Debug) -> EpochError {
    EpochError::Relation(format!("stand-in leaf: {e:?}"))
}

/// A built stand-in leaf circuit.
pub struct StandInLeaf {
    /// The template it stands in for.
    pub template: Template,
    /// The variant (`0` for the stand-in relations; other values give relations of the same
    /// structure and another commitment: unpinned twins).
    pub variant: u32,
    /// The circuit.
    pub circuit: Circuit<Challenge>,
    /// Statement layout.
    pub schema: StatementSchema,
}

impl core::fmt::Debug for StandInLeaf {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StandInLeaf")
            .field("template", &self.template)
            .field("variant", &self.variant)
            .finish_non_exhaustive()
    }
}

/// Builds the stand-in circuit of `template` (the `E` limbs of the node layout are
/// range-checked).
pub fn build_circuit(template: Template, variant: u32) -> Result<StandInLeaf, EpochError> {
    build_circuit_at(template, variant, ns::E)
}

/// [`build_circuit`] with the four range-checked limbs at offset `e` (`0` for a stand-in in the
/// chain layout: a fake `prev` child of `C` with any epoch).
pub fn build_circuit_at(
    template: Template,
    variant: u32,
    e: usize,
) -> Result<StandInLeaf, EpochError> {
    if e + 4 > INPUTS {
        return Err(rel("limb offset"));
    }
    let mut cb = Cb::new();
    enable_ops(&mut cb);
    let st = publics(&mut cb, INPUTS);
    for i in 0..4 {
        cb.decompose_to_bits::<F>(st[e + i], 16).map_err(rel)?;
    }
    // A distinct constant per template and variant (distinct commitments), one Poseidon1 row
    // chain and one recompose row (the real leaves' table set).
    let tag = constant(
        &mut cb,
        0x5354_0000 + 16 * u64::from(variant) + u64::try_from(template.index()).unwrap_or(0),
    );
    let mut x = vec![tag];
    x.extend_from_slice(&st);
    let h = sponge12_circuit(&mut cb, &x).map_err(rel)?;
    touch(&mut cb, &h);
    let r = cb
        .recompose_base_coeffs_to_ext_with_coeff_lookups::<F>(&st[..5])
        .map_err(rel)?;
    touch(&mut cb, &[r]);
    let zero = constant(&mut cb, 0);
    let mut out = st;
    out.extend([zero, zero]);
    let exports: Vec<StatementExport> = out.iter().map(|&t| StatementExport::Base(t)).collect();
    let schema = cb.set_statement_exports::<F>(&exports).map_err(rel)?;
    let circuit = cb.build().map_err(rel)?;
    Ok(StandInLeaf {
        template,
        variant,
        circuit,
        schema,
    })
}

/// A prepared stand-in leaf.
pub struct StandInProver {
    /// The relation (`RelationId::Leaf(template)`).
    pub relation: Relation,
    /// The circuit.
    pub circuit: StandInLeaf,
    /// The committed prover.
    pub prepared: PreparedCircuitProver<NodeConfig>,
}

impl core::fmt::Debug for StandInProver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StandInProver")
            .field("relation", &self.relation)
            .finish_non_exhaustive()
    }
}

/// Builds and prepares the stand-in of `template` under `set.leaf`.
pub fn build(
    set: &ParamSet,
    template: Template,
    variant: u32,
) -> Result<StandInProver, EpochError> {
    prepare(
        set,
        build_circuit(template, variant)?,
        &set.leaf,
        RelationId::Leaf(template),
    )
}

/// A stand-in in the **chain layout** under `set.inner` (`E` limbs at offset 0): a relation of
/// the inner-profile structure whose proofs carry any chain statement — a fake `prev` of `C`
/// (accepted only with `vk` = its own commitment; tests of the epoch carries).
pub fn build_chain_standin(set: &ParamSet, variant: u32) -> Result<StandInProver, EpochError> {
    prepare(
        set,
        build_circuit_at(Template::L2, variant, 0)?,
        &set.inner,
        RelationId::Chain,
    )
}

fn prepare(
    set: &ParamSet,
    circuit: StandInLeaf,
    profile: &Profile,
    id: RelationId,
) -> Result<StandInProver, EpochError> {
    let prepared = node::prepare(
        &circuit.circuit,
        &circuit.schema,
        &set.node,
        &profile.packing(),
    )?;
    let relation = Relation::new(id, prepared.verifier(), set)?;
    Ok(StandInProver {
        relation,
        circuit,
        prepared,
    })
}

impl StandInProver {
    /// Witness generation for statement `st` (any values; `E` limbs must be `< 2^16`).
    pub fn run(&self, st: &NodeStatement) -> Result<Traces<Challenge>, EpochError> {
        self.run_elements(&st.to_elements())
    }

    /// Witness generation for 56 statement elements (the last two must be zero).
    pub fn run_elements(&self, st: &[F]) -> Result<Traces<Challenge>, EpochError> {
        let circ = |e: String| EpochError::Circuit(e);
        if st.len() != STATEMENT_LEN || st[INPUTS..].iter().any(|x| *x != F::ZERO) {
            return Err(circ("stand-in statement".into()));
        }
        let public: Vec<Challenge> = st[..INPUTS].iter().map(|&x| Challenge::from(x)).collect();
        let mut runner = self.circuit.circuit.runner();
        runner
            .set_public_inputs(&public)
            .map_err(|e| circ(format!("{e:?}")))?;
        runner
            .set_private_inputs(&[])
            .map_err(|e| circ(format!("{e:?}")))?;
        runner.run().map_err(|e| circ(format!("{e:?}")))
    }

    /// A proof with statement `st` (verified natively before it is returned).
    pub fn prove(&self, st: &NodeStatement) -> Result<(NodeProof, Vec<F>), EpochError> {
        self.prove_elements(&st.to_elements())
    }

    /// A proof with the statement elements `st`.
    pub fn prove_elements(&self, st: &[F]) -> Result<(NodeProof, Vec<F>), EpochError> {
        let traces = self.run_elements(st)?;
        let proof = crate::inner::prove(&self.prepared, &traces)?;
        self.relation.verify(&proof, st)?;
        Ok((proof, st.to_vec()))
    }
}

/// The statement of the keygen sample leaf: one leaf (`c = 1`) of a tree of root level `d`,
/// epoch 0, `Y = 0^12`.
pub fn sample_statement(d: u32) -> NodeStatement {
    let dig = |s: u64| core::array::from_fn(|i| F::from_u64(s + i as u64));
    NodeStatement {
        d_in: dig(100),
        d_out: dig(200),
        p: dig(300),
        epoch: 0,
        y: [F::ZERO; 12],
        c: 1,
        d,
    }
}

/// A stand-in boundary opening for `C_E` (D86): a record tree `P` whose only non-empty slot is
/// [`crate::chain::boundary_slot`], holding a record of height `tag` with `R = r` (the other
/// record fields are arbitrary). Its root ([`RecordW::root`]) is the `P` the epoch's
/// transition root must carry.
pub fn boundary(r: &Digest, tag: u64) -> RecordW {
    boundary_at(r, tag, crate::chain::boundary_slot())
}

/// [`boundary`] with the record at `slot` (tests of the slot pin).
pub fn boundary_at(r: &Digest, tag: u64, slot: u32) -> RecordW {
    use crate::gadgets::items::rl;
    let mut rec: Vec<F> = (0..72u64).map(|i| F::from_u64(7 * i + 3)).collect();
    rec[rl::H..rl::H + 4].copy_from_slice(&crate::statement::limbs16_u64(tag));
    rec[rl::R..rl::R + 12].copy_from_slice(r);
    let mut z = crate::statement::ZERO;
    let mut siblings = Vec::with_capacity(10);
    for _ in 0..10 {
        siblings.push(z);
        let mut x = z.to_vec();
        x.extend_from_slice(&z);
        z = crate::statement::s12(kd_crypto::poseidon::DS_PRECNODE, &x);
    }
    RecordW {
        rec,
        slot,
        siblings,
    }
}

/// [`LeafProvider`] of the stand-in leaves (variant 0).
#[derive(Clone, Copy, Debug, Default)]
pub struct StandInProvider;

impl LeafProvider for StandInProvider {
    type Prover = StandInProver;

    fn build(&self, set: &ParamSet, template: Template) -> Result<StandInProver, EpochError> {
        build(set, template, 0)
    }

    fn relation<'a>(&self, prover: &'a StandInProver) -> &'a Relation {
        &prover.relation
    }

    fn sample(&self, prover: &StandInProver, d: u32) -> Result<(NodeProof, Vec<F>), EpochError> {
        prover.prove(&sample_statement(d))
    }

    fn op_counts(&self, prover: &StandInProver) -> crate::keygen::OpCounts {
        crate::keygen::OpCounts::of(&prover.circuit.circuit)
    }
}
