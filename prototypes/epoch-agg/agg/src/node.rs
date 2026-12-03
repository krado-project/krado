//! The 2-to-1 leaf node: one recursion circuit that verifies two transaction proofs.
//!
//! Pipeline (low-level Plonky3-recursion API, mirroring its quintic/hiding tests):
//!
//! 1. `build_leaf_circuit`: allocate targets for both child proofs, add the in-circuit
//!    uni-STARK verifier (`verify_p3_uni_proof_circuit`) for each, hash both child statements
//!    and export the node commitment as the circuit's statement (`statement::bind_statements`).
//! 2. `LeafProver::new`: fix and commit the circuit relation once (`prepare_circuit`); this
//!    yields the trusted `CircuitVerifier` (preprocessed commitment + statement layout).
//! 3. `LeafProver::prove`: pack the child proofs into circuit inputs, restore each child's
//!    salted per-query Merkle paths from its own transcript, run the circuit, prove the traces.
//! 4. `CircuitVerifier::verify(proof, expected_statement)`: native verification against the
//!    statement the verifier computes itself from the two transaction statements.

use std::time::{Duration, Instant};

use p3_circuit::{Circuit, CircuitBuilder, NonPrimitiveOpId, StatementSchema};
use p3_circuit_prover::batch_stark_prover::{
    StatementAirBuilder, StatementPreprocessor, StatementProver, poseidon2_air_builders_d5,
    recompose_air_builders,
};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProof, BatchStarkProver, CircuitVerifier, ConstraintProfile, Poseidon2Preprocessor,
    PreparedCircuitProver, RecomposePreprocessor, TablePacking,
};
use p3_field::Field;
use p3_merkle_tree::MerkleTreeMmcs;
use p3_recursion::pcs::fri::{
    FriVerifierParams, HidingFriProofTargets, InputProofTargets, MerkleCapTargets,
    RecExtensionValMmcs, RecValHidingMmcs, Witness,
};
use p3_recursion::pcs::{restore_hiding_fri_query_paths, set_fri_mmcs_private_data};
use p3_recursion::{
    OpeningTranscript, StarkVerifierInputsBuilder, VerificationError, merge_hiding_random_openings,
    observe_opened_values, replay_uni_stark_transcript, verify_p3_uni_proof_circuit,
};
use plonky3_tx::TxProof;
use plonky3_tx::air::TxAir;
use plonky3_tx::config::{
    ChallengeMmcs, Config as TxConfig, MerkleCompress, MerkleHash, Params as TxParams, SALT_ELEMS,
    ValMmcs,
};
use plonky3_tx::layout::pv;
use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::geometry::{P2_CONFIG, PCS_DIGEST, PCS_RATE, PCS_WIDTH, pcs_perm, prepare_circuit};
use crate::outer::{OuterConfig, OuterParams};
use crate::statement;
use crate::{Challenge, F};

pub type RecHidingValMmcs =
    RecValHidingMmcs<F, PCS_DIGEST, SALT_ELEMS, MerkleHash, MerkleCompress, StdRng>;
pub type TxInputProof = InputProofTargets<F, Challenge, RecHidingValMmcs>;
pub type TxOpeningProof = HidingFriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, PCS_DIGEST, RecHidingValMmcs>,
    TxInputProof,
    Witness<F>,
>;
pub type TxComm = MerkleCapTargets<F, PCS_DIGEST>;
pub type TxVerifierInputs = StarkVerifierInputsBuilder<TxConfig, TxComm, TxOpeningProof>;
type PlainMmcs = MerkleTreeMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    MerkleHash,
    MerkleCompress,
    2,
    PCS_DIGEST,
>;
pub type NodeProof = BatchStarkProof<OuterConfig>;

/// Everything the verifier of the transaction proofs needs, fixed at circuit-build time.
pub struct TxVerifierKey {
    pub params: TxParams,
    pub air: TxAir,
    /// A config with the same parameters as the prover's (hiding randomness is irrelevant).
    pub config: TxConfig,
    pub fri: FriVerifierParams,
}

impl TxVerifierKey {
    pub fn new(params: &TxParams) -> Self {
        let p = params.clone();
        Self {
            air: TxAir::new(p.trace_height()),
            config: p.config(Some(0)),
            fri: FriVerifierParams::with_mmcs(
                p.log_blowup,
                p.log_final_poly_len,
                p.max_log_arity,
                p.commit_pow_bits,
                p.query_pow_bits,
                p.num_queries,
                P2_CONFIG,
            ),
            params: p,
        }
    }
}

/// The leaf circuit plus what is needed to fill its inputs.
pub struct LeafCircuit {
    pub circuit: Circuit<Challenge>,
    pub children: [TxVerifierInputs; 2],
    pub mmcs_ops: [Vec<NonPrimitiveOpId>; 2],
    pub schema: StatementSchema,
    pub build_time: Duration,
}

/// Build the 2-to-1 leaf circuit. `shape` is any honest transaction proof (only its shape is
/// read; every transaction proof of a parameter set has the same shape).
pub fn build_leaf_circuit(
    key: &TxVerifierKey,
    shape: &TxProof,
) -> Result<LeafCircuit, VerificationError> {
    let t0 = Instant::now();
    let mut cb = CircuitBuilder::<Challenge>::new();
    prepare_circuit(&mut cb);

    let mut children = Vec::with_capacity(2);
    let mut ops = Vec::with_capacity(2);
    for _ in 0..2 {
        let inputs = TxVerifierInputs::allocate(&mut cb, shape, None, pv::LEN);
        let mmcs_ops = verify_p3_uni_proof_circuit::<
            TxAir,
            TxConfig,
            TxComm,
            TxInputProof,
            TxOpeningProof,
            _,
            PCS_WIDTH,
            PCS_RATE,
        >(
            &key.config,
            &key.air,
            &mut cb,
            &inputs.proof_targets,
            &inputs.air_public_targets,
            &None,
            &key.fri,
            P2_CONFIG,
        )?;
        children.push(inputs);
        ops.push(mmcs_ops);
    }
    let schema = statement::bind_statements(
        &mut cb,
        &children[0].air_public_targets,
        &children[1].air_public_targets,
    );
    let circuit = cb
        .build()
        .map_err(|e| VerificationError::InvalidProofShape(format!("{e:?}")))?;
    let [c0, c1]: [TxVerifierInputs; 2] = children.try_into().ok().unwrap();
    let [o0, o1]: [Vec<NonPrimitiveOpId>; 2] = ops.try_into().ok().unwrap();
    Ok(LeafCircuit {
        circuit,
        children: [c0, c1],
        mmcs_ops: [o0, o1],
        schema,
        build_time: t0.elapsed(),
    })
}

/// Restore the per-query Merkle paths (with salts) of one child proof.
fn set_child_mmcs_data(
    key: &TxVerifierKey,
    runner: &mut p3_circuit::CircuitRunner<'_, Challenge>,
    ops: &[NonPrimitiveOpId],
    proof: &TxProof,
    public_values: &[F],
) -> Result<(), String> {
    let OpeningTranscript {
        mut challenger,
        mut commitments_with_opening_points,
    } = replay_uni_stark_transcript(&key.config, &key.air, proof, public_values, None)
        .map_err(|e| format!("transcript replay: {e:?}"))?;
    merge_hiding_random_openings::<TxConfig>(
        &mut commitments_with_opening_points,
        &proof.opening_proof.0,
    )
    .map_err(|e| format!("random openings: {e:?}"))?;
    observe_opened_values::<TxConfig>(
        &mut challenger,
        &commitments_with_opening_points,
        key.params.batch_pow_bits,
    );
    let claims: Vec<_> = commitments_with_opening_points
        .iter()
        .cloned()
        .map(Into::into)
        .collect();
    // The salted tree is re-salted from the proof's own salts; the RNG is never drawn from.
    let hiding = ValMmcs::new(
        MerkleHash::new(pcs_perm()),
        MerkleCompress::new(pcs_perm()),
        key.params.cap_height,
        StdRng::seed_from_u64(0),
    );
    let tree = PlainMmcs::new(
        MerkleHash::new(pcs_perm()),
        MerkleCompress::new(pcs_perm()),
        key.params.cap_height,
    );
    let fri_params = key.params.fri_params(ChallengeMmcs::new(hiding.clone()));
    let paths = restore_hiding_fri_query_paths(
        &fri_params,
        &hiding,
        &tree,
        &tree,
        &proof.opening_proof.1,
        &mut challenger,
        &claims,
    )
    .map_err(|e| format!("restore paths: {e:?}"))?;
    set_fri_mmcs_private_data::<F, Challenge, PCS_DIGEST>(runner, ops, &paths, P2_CONFIG)
        .map_err(|e| format!("set mmcs data: {e}"))
}

/// Timing and size of one node proof.
#[derive(Clone, Debug, Default)]
pub struct NodeStats {
    /// Circuit execution (witness generation), including Merkle-path restoration.
    pub run_time: Duration,
    pub prove_time: Duration,
    pub proof_bytes: usize,
    /// `(table, rows)` of the node's traces.
    pub tables: Vec<(String, usize)>,
}

pub type NodePreprocessors = Vec<Box<dyn NpoPreprocessor<F>>>;
pub type NodeAirBuilders = Vec<Box<dyn NpoAirBuilder<OuterConfig, 5>>>;

/// Non-primitive preprocessors and AIR builders of a node circuit.
pub fn node_tables(schema: &StatementSchema) -> (NodePreprocessors, NodeAirBuilders) {
    let preprocessors: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
        Box::new(Poseidon2Preprocessor),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    let mut air_builders = poseidon2_air_builders_d5::<OuterConfig>();
    air_builders.extend(recompose_air_builders::<OuterConfig, 5>(1, true));
    air_builders.push(Box::new(StatementAirBuilder::<5>::new(schema.clone())));
    (preprocessors, air_builders)
}

/// Prepare (commit) a node circuit relation under the outer configuration.
pub fn prepare_node(
    circuit: &Circuit<Challenge>,
    schema: &StatementSchema,
    outer: &OuterParams,
    table_packing: &TablePacking,
) -> PreparedCircuitProver<OuterConfig> {
    let mut prover =
        BatchStarkProver::new(outer.config()).with_table_packing(table_packing.clone());
    prover.register_poseidon2_table::<5>(P2_CONFIG);
    prover.register_recompose_table::<5>(true);
    prover.register_table_prover(Box::new(StatementProver::<5>::new(schema.clone())));
    let (preprocessors, air_builders) = node_tables(schema);
    prover
        .prepare_circuit::<Challenge, 5>(
            circuit,
            &preprocessors,
            &air_builders,
            ConstraintProfile::Standard,
        )
        .unwrap_or_else(|e| panic!("prepare node circuit: {e:?}"))
}

/// Per-instance shape of a node proof, for the soundness calculator:
/// `(log2 committed height, main width, preprocessed width, permutation width (ext elements),
/// quotient chunks)`.
pub fn proof_shape(proof: &NodeProof) -> Vec<(usize, usize, usize, usize, usize)> {
    proof
        .proof
        .opened_values
        .instances
        .iter()
        .zip(&proof.proof.degree_bits)
        .map(|(inst, &db)| {
            let b = &inst.base_opened_values;
            (
                db,
                b.trace_local.len(),
                b.preprocessed_local().map_or(0, |p| p.len()),
                inst.permutation_local.len(),
                b.quotient_chunks.len(),
            )
        })
        .collect()
}

pub fn proof_size(proof: &NodeProof) -> usize {
    postcard::to_allocvec(&proof.proof)
        .map(|v| v.len())
        .unwrap_or(0)
}

pub fn table_rows(traces: &p3_circuit::tables::Traces<Challenge>) -> Vec<(String, usize)> {
    let mut v = vec![
        ("const".to_string(), traces.const_trace.values.len()),
        ("public".to_string(), traces.public_trace.values.len()),
        ("alu".to_string(), traces.alu_trace.values.len()),
    ];
    for (id, t) in &traces.non_primitive_traces {
        v.push((format!("{id:?}"), t.rows()));
    }
    v
}

pub struct LeafProver {
    pub leaf: LeafCircuit,
    pub prepared: PreparedCircuitProver<OuterConfig>,
    pub prepare_time: Duration,
}

impl LeafProver {
    /// Commit the leaf circuit relation (once per parameter set).
    pub fn new(leaf: LeafCircuit, outer: OuterParams, table_packing: TablePacking) -> Self {
        let t0 = Instant::now();
        let prepared = prepare_node(&leaf.circuit, &leaf.schema, &outer, &table_packing);
        Self {
            leaf,
            prepared,
            prepare_time: t0.elapsed(),
        }
    }

    /// The trusted verifier of this node relation.
    pub fn verifier(&self) -> CircuitVerifier<OuterConfig> {
        self.prepared.verifier()
    }

    /// Run the leaf circuit on two child proofs (witness generation only).
    pub fn run(
        &self,
        key: &TxVerifierKey,
        children: [(&TxProof, &[F]); 2],
    ) -> Result<p3_circuit::tables::Traces<Challenge>, String> {
        self.run_with_statements(key, children, [children[0].1, children[1].1])
    }

    /// Like [`Self::run`], but feeds `statements` to the circuit while the host-side Merkle-path
    /// restoration uses the honest statements of `children` (to test the circuit alone).
    pub fn run_with_statements(
        &self,
        key: &TxVerifierKey,
        children: [(&TxProof, &[F]); 2],
        statements: [&[F]; 2],
    ) -> Result<p3_circuit::tables::Traces<Challenge>, String> {
        let mut public = Vec::new();
        let mut private = Vec::new();
        for (i, (proof, _)) in children.iter().enumerate() {
            let (pub_i, priv_i) = self.leaf.children[i].pack_values(statements[i], proof, &None);
            public.extend(pub_i);
            private.extend(priv_i);
        }
        if public.len() != self.leaf.circuit.public_flat_len {
            return Err(format!(
                "public input length {} != circuit {}",
                public.len(),
                self.leaf.circuit.public_flat_len
            ));
        }
        let mut runner = self.leaf.circuit.runner();
        runner
            .set_public_inputs(&public)
            .map_err(|e| format!("{e:?}"))?;
        runner
            .set_private_inputs(&private)
            .map_err(|e| format!("{e:?}"))?;
        for (i, (proof, pvs)) in children.iter().enumerate() {
            set_child_mmcs_data(key, &mut runner, &self.leaf.mmcs_ops[i], proof, pvs)?;
        }
        runner.run().map_err(|e| format!("circuit run: {e:?}"))
    }

    /// Prove that both child proofs verify against their statements.
    pub fn prove(
        &self,
        key: &TxVerifierKey,
        children: [(&TxProof, &[F]); 2],
    ) -> Result<(NodeProof, NodeStats), String> {
        let t0 = Instant::now();
        let traces = self.run(key, children)?;
        let run_time = t0.elapsed();
        let t1 = Instant::now();
        let proof = self
            .prepared
            .prove(&traces)
            .map_err(|e| format!("prove: {e:?}"))?;
        let prove_time = t1.elapsed();
        let stats = NodeStats {
            run_time,
            prove_time,
            proof_bytes: proof_size(&proof),
            tables: table_rows(&traces),
        };
        Ok((proof, stats))
    }
}
