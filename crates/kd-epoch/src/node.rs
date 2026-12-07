//! Shared machinery of node circuits: table provers, preparation (commitment of a relation),
//! proof statistics.

use p3_circuit::{Circuit, StatementSchema};
use p3_circuit_prover::batch_stark_prover::{
    NUM_PRIMITIVE_TABLES, StatementAirBuilder, StatementPreprocessor, StatementProver,
    poseidon1_air_builders_d16, recompose_air_builders,
};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProof, BatchStarkProver, CircuitVerifier, ConstraintProfile, Poseidon1Preprocessor,
    PreparedCircuitProver, RecomposePreprocessor, TablePacking,
};

use crate::config::{Challenge, F, NodeConfig, NodeParams};
use crate::error::EpochError;
use crate::geometry::PERM_CONFIG;

/// A node proof (batch-STARK over all tables of a node circuit).
pub type NodeProof = BatchStarkProof<NodeConfig>;
/// The trusted verifier of one node relation.
pub type NodeVerifier = CircuitVerifier<NodeConfig>;

/// Extension degree of the challenge field.
pub const D: usize = crate::config::EXT_DEGREE;

type Preprocessors = Vec<Box<dyn NpoPreprocessor<F>>>;
type AirBuilders = Vec<Box<dyn NpoAirBuilder<NodeConfig, D>>>;

fn tables(schema: &StatementSchema) -> (Preprocessors, AirBuilders) {
    let preprocessors: Preprocessors = vec![
        Box::new(Poseidon1Preprocessor),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    let mut air_builders = poseidon1_air_builders_d16::<NodeConfig>();
    air_builders.extend(recompose_air_builders::<NodeConfig, D>(1, true));
    air_builders.push(Box::new(StatementAirBuilder::<D>::new(schema.clone())));
    (preprocessors, air_builders)
}

/// Fixes and commits a node relation (`BatchStarkProver::prepare_circuit`).
pub fn prepare(
    circuit: &Circuit<Challenge>,
    schema: &StatementSchema,
    params: &NodeParams,
    packing: &TablePacking,
) -> Result<PreparedCircuitProver<NodeConfig>, EpochError> {
    let mut prover = BatchStarkProver::new(params.config()).with_table_packing(packing.clone());
    prover.register_poseidon1_table::<D>(PERM_CONFIG);
    prover.register_recompose_table::<D>(true);
    prover.register_table_prover(Box::new(StatementProver::<D>::new(schema.clone())));
    let (preprocessors, air_builders) = tables(schema);
    prover
        .prepare_circuit::<Challenge, D>(
            circuit,
            &preprocessors,
            &air_builders,
            ConstraintProfile::Standard,
        )
        .map_err(|e| EpochError::Relation(format!("prepare: {e:?}")))
}

/// The statement attached to a node proof (its statement table's public values).
pub fn attached_statement(verifier: &NodeVerifier, proof: &NodeProof) -> Option<Vec<F>> {
    let idx = verifier.statement_layout().table_instance()?;
    proof
        .non_primitives
        .get(idx.checked_sub(NUM_PRIMITIVE_TABLES)?)
        .map(|e| e.public_values.clone())
}

/// `log2` heights of the tables of a relation, in batch order.
pub fn table_heights(verifier: &NodeVerifier) -> Vec<usize> {
    verifier.relation().trace_degree_bits().to_vec()
}
