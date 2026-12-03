//! The 2→2 transaction circuit of `prototypes/plonky3-tx` (spec 04 §4.2), ported to Plonky3
//! 0.9.0-rc.2 for the epoch-aggregation prototype. Only the proof-system hash geometry
//! (`config::geometry`) differs from the M2 prototype.

pub mod air;
pub mod config;
pub mod hash;
pub mod layout;
pub mod trace;
pub mod witness;

pub type F = p3_koala_bear::KoalaBear;

use p3_uni_stark::{Proof, prove, verify};

use crate::air::TxAir;
use crate::config::{Config, Params};

pub type TxProof = Proof<Config>;

#[derive(Debug)]
pub enum ProveError {
    Proving(String),
}

/// Prove a trace against the public values.
pub fn prove_tx(
    config: &Config,
    air: &TxAir,
    trace: p3_matrix::dense::RowMajorMatrix<F>,
    public_values: &[F],
) -> Result<TxProof, ProveError> {
    prove(config, air, trace, public_values).map_err(|e| ProveError::Proving(format!("{e:?}")))
}

pub fn verify_tx(
    config: &Config,
    air: &TxAir,
    proof: &TxProof,
    public_values: &[F],
) -> Result<(), String> {
    verify(config, air, proof, public_values).map_err(|e| format!("{e:?}"))
}

/// Serialize a proof (bincode 1, fixed-width integers: 4 bytes per field element,
/// 8-byte length prefixes for vectors).
pub fn serialize_proof(proof: &TxProof) -> Vec<u8> {
    bincode::serialize(proof).expect("serialize")
}

pub fn deserialize_proof(bytes: &[u8]) -> Result<TxProof, String> {
    bincode::deserialize(bytes).map_err(|e| e.to_string())
}

/// Convenience: build AIR + config for parameters.
pub fn setup(p: &Params, seed: Option<u64>) -> (TxAir, Config) {
    (TxAir::new(p.trace_height()), p.config(seed))
}
