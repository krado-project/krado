//! Internal 2-to-1 node: verifies two node proofs (batch-STARK, non-ZK) of a fixed, trusted
//! child relation and exports `node(statement_L, statement_R)`.
//!
//! The child relation is pinned: the circuit is built from the child's retained
//! `CircuitVerifier` (AIRs, table layout), its preprocessed commitment is constrained to the
//! verifier's constant, and every non-statement table public value is constrained to the
//! relation's fixed value. Only the two child statements are free, and they are hashed into the
//! exported statement. (For a uniform tree the same internal circuit is used at every level above
//! the first; this prototype builds one level.)

use std::time::{Duration, Instant};

use p3_circuit::{Circuit, CircuitBuilder, NonPrimitiveOpId, StatementSchema};
use p3_circuit_prover::{CircuitVerifier, PreparedCircuitProver, TablePacking};
use p3_lookup::logup::LogUpGadget;
use p3_recursion::backend::transcript::replay_trusted_batch_layer_transcript;
use p3_recursion::pcs::fri::{
    FriProofTargets, FriVerifierParams, InputProofTargets, MerkleCapTargets, RecExtensionValMmcs,
    RecValMmcs, Witness,
};
use p3_recursion::pcs::{restore_fri_query_paths, set_fri_mmcs_private_data};
use p3_recursion::prepared::ConstrainConstantCommitment;
use p3_recursion::verifier::verify_trusted_p3_batch_proof_circuit;
use p3_recursion::{
    BatchStarkVerifierInputsBuilder, OpeningTranscript, Target, VerificationError,
    observe_opened_values,
};
use plonky3_tx::config::{MerkleCompress, MerkleHash};

use crate::geometry::{P2_CONFIG, PCS_DIGEST, PCS_RATE, PCS_WIDTH, prepare_circuit};
use crate::node::{NodeProof, NodeStats, prepare_node, proof_size, table_rows};
use crate::outer::{OuterConfig, OuterParams};
use crate::statement;
use crate::{Challenge, F};

pub type OuterComm = MerkleCapTargets<F, PCS_DIGEST>;
pub type OuterRecMmcs = RecValMmcs<F, PCS_DIGEST, MerkleHash, MerkleCompress>;
pub type OuterInputProof = InputProofTargets<F, Challenge, OuterRecMmcs>;
pub type OuterOpening = FriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, PCS_DIGEST, OuterRecMmcs>,
    OuterInputProof,
    Witness<F>,
>;
pub type OuterVerifierInputs =
    BatchStarkVerifierInputsBuilder<OuterConfig, OuterComm, OuterOpening>;

pub fn outer_fri_verifier_params(outer: &OuterParams) -> FriVerifierParams {
    FriVerifierParams::with_mmcs(
        outer.log_blowup,
        outer.log_final_poly_len,
        outer.max_log_arity,
        outer.commit_pow_bits,
        outer.query_pow_bits,
        outer.num_queries,
        P2_CONFIG,
    )
    .with_batch_pow_bits(outer.batch_pow_bits)
}

pub struct InnerCircuit {
    pub circuit: Circuit<Challenge>,
    pub children: [OuterVerifierInputs; 2],
    pub mmcs_ops: [Vec<NonPrimitiveOpId>; 2],
    pub schema: StatementSchema,
    pub build_time: Duration,
    pub root: bool,
    outer: OuterParams,
}

/// Build the internal node circuit over two proofs of the relation `child`.
/// `shape` is any honest child proof (its statement must verify).
pub fn build_inner_circuit(
    child: &CircuitVerifier<OuterConfig>,
    shape: &NodeProof,
    outer: &OuterParams,
) -> Result<InnerCircuit, VerificationError> {
    build_node_circuit(child, shape, outer, false)
}

/// The epoch root: an internal node that also binds `(E, S_E', pd_agg)` (spec 04 §4.5).
pub fn build_root_circuit(
    child: &CircuitVerifier<OuterConfig>,
    shape: &NodeProof,
    outer: &OuterParams,
) -> Result<InnerCircuit, VerificationError> {
    build_node_circuit(child, shape, outer, true)
}

fn build_node_circuit(
    child: &CircuitVerifier<OuterConfig>,
    shape: &NodeProof,
    outer: &OuterParams,
    root: bool,
) -> Result<InnerCircuit, VerificationError> {
    let t0 = Instant::now();
    let outer = *outer;
    let fri = outer_fri_verifier_params(&outer);
    let mut cb = CircuitBuilder::<Challenge>::new();
    prepare_circuit(&mut cb);

    let stmt_instance = child
        .statement_layout()
        .table_instance()
        .ok_or_else(|| VerificationError::InvalidProofShape("child has no statement".into()))?;
    let shape_statement = shape_statement(child, shape)?;
    let fixed_tables = child
        .table_public_values(&shape_statement)
        .map_err(|e| VerificationError::InvalidProofShape(e.to_string()))?;

    let mut children = Vec::with_capacity(2);
    let mut ops = Vec::with_capacity(2);
    let mut statements: Vec<Vec<Target>> = Vec::with_capacity(2);
    for _ in 0..2 {
        let (inputs, mmcs_ops) = verify_trusted_p3_batch_proof_circuit::<
            OuterConfig,
            OuterComm,
            OuterInputProof,
            OuterOpening,
            _,
            _,
            PCS_WIDTH,
            PCS_RATE,
            5,
        >(
            child,
            &mut cb,
            shape,
            &shape_statement,
            &fri,
            &LogUpGadget::new(),
            P2_CONFIG,
        )?;
        // Pin the child relation: preprocessed commitment and fixed table public values.
        match (
            inputs.common_data.preprocessed_commitment(),
            child.common_data().preprocessed.as_ref(),
        ) {
            (Some(t), Some(c)) => t.constrain_constant(&mut cb, &c.commitment)?,
            (None, None) => {}
            _ => {
                return Err(VerificationError::InvalidProofShape(
                    "preprocessing presence mismatch".into(),
                ));
            }
        }
        for (i, (targets, values)) in inputs
            .air_public_targets
            .iter()
            .zip(&fixed_tables)
            .enumerate()
        {
            if i == stmt_instance {
                continue;
            }
            for (&t, &v) in targets.iter().zip(values) {
                let c = cb.define_const(Challenge::from(v));
                cb.connect(t, c);
            }
        }
        statements.push(inputs.air_public_targets[stmt_instance].clone());
        children.push(inputs);
        ops.push(mmcs_ops);
    }
    let node = statement::node_hash_circuit(&mut cb, &statements[0], &statements[1]);
    let exported = if root {
        statement::root_binding_circuit(&mut cb, &node)
    } else {
        node
    };
    let schema = statement::export(&mut cb, &exported);
    let circuit = cb
        .build()
        .map_err(|e| VerificationError::InvalidProofShape(format!("{e:?}")))?;
    let [c0, c1]: [OuterVerifierInputs; 2] = children.try_into().ok().unwrap();
    let [o0, o1]: [Vec<NonPrimitiveOpId>; 2] = ops.try_into().ok().unwrap();
    Ok(InnerCircuit {
        circuit,
        children: [c0, c1],
        mmcs_ops: [o0, o1],
        schema,
        build_time: t0.elapsed(),
        root,
        outer,
    })
}

/// The statement attached to an honest proof (read from its statement table).
fn shape_statement(
    child: &CircuitVerifier<OuterConfig>,
    proof: &NodeProof,
) -> Result<Vec<F>, VerificationError> {
    let idx = child.statement_layout().table_instance().unwrap();
    let s = proof.non_primitives[idx - p3_circuit_prover::batch_stark_prover::NUM_PRIMITIVE_TABLES]
        .public_values
        .clone();
    child
        .verify(proof, &s)
        .map_err(|e| VerificationError::InvalidProofShape(e.to_string()))?;
    Ok(s)
}

pub struct InnerProver {
    pub inner: InnerCircuit,
    pub prepared: PreparedCircuitProver<OuterConfig>,
    pub prepare_time: Duration,
}

impl InnerProver {
    pub fn new(inner: InnerCircuit, outer: OuterParams, table_packing: TablePacking) -> Self {
        let t0 = Instant::now();
        let prepared = prepare_node(&inner.circuit, &inner.schema, &outer, &table_packing);
        Self {
            inner,
            prepared,
            prepare_time: t0.elapsed(),
        }
    }

    pub fn verifier(&self) -> CircuitVerifier<OuterConfig> {
        self.prepared.verifier()
    }

    pub fn prove(
        &self,
        child: &CircuitVerifier<OuterConfig>,
        children: [(&NodeProof, &[F]); 2],
    ) -> Result<(NodeProof, NodeStats), String> {
        self.prove_with_root(child, children, None)
    }

    /// Prove an internal node; `root` must be given exactly for a root circuit.
    pub fn prove_with_root(
        &self,
        child: &CircuitVerifier<OuterConfig>,
        children: [(&NodeProof, &[F]); 2],
        root: Option<&statement::RootBinding>,
    ) -> Result<(NodeProof, NodeStats), String> {
        if root.is_some() != self.inner.root {
            return Err("root binding presence does not match the circuit".into());
        }
        let t0 = Instant::now();
        let mut public = Vec::new();
        let mut private = Vec::new();
        for (i, (proof, stmt)) in children.iter().enumerate() {
            let tables = child.table_public_values(stmt).map_err(|e| e.to_string())?;
            let (p, q) =
                self.inner.children[i].pack_values(&tables, &proof.proof, child.common_data());
            public.extend(p);
            private.extend(q);
        }
        if let Some(b) = root {
            public.extend(statement::root_inputs(b).into_iter().map(Challenge::from));
        }
        let mut runner = self.inner.circuit.runner();
        runner
            .set_public_inputs(&public)
            .map_err(|e| format!("{e:?}"))?;
        runner
            .set_private_inputs(&private)
            .map_err(|e| format!("{e:?}"))?;
        let mmcs = OuterParams::mmcs();
        let fri_params = self.inner.outer.fri_params();
        for (i, (proof, stmt)) in children.iter().enumerate() {
            let OpeningTranscript {
                mut challenger,
                commitments_with_opening_points,
            } = replay_trusted_batch_layer_transcript::<OuterConfig, 5>(child, proof, stmt)
                .map_err(|e| format!("{e:?}"))?;
            observe_opened_values::<OuterConfig>(
                &mut challenger,
                &commitments_with_opening_points,
                self.inner.outer.batch_pow_bits,
            );
            let claims: Vec<_> = commitments_with_opening_points
                .iter()
                .cloned()
                .map(Into::into)
                .collect();
            let paths = restore_fri_query_paths(
                &fri_params,
                &mmcs,
                &mmcs,
                &proof.proof.opening_proof,
                &mut challenger,
                &claims,
            )
            .map_err(|e| format!("restore: {e:?}"))?;
            set_fri_mmcs_private_data::<F, Challenge, PCS_DIGEST>(
                &mut runner,
                &self.inner.mmcs_ops[i],
                &paths,
                P2_CONFIG,
            )
            .map_err(|e| format!("set mmcs: {e}"))?;
        }
        let traces = runner.run().map_err(|e| format!("circuit run: {e:?}"))?;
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
