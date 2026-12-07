//! The V1 baseline of the transaction STARK: the geometry of [`crate::config`] (quintic
//! challenge field, 12-element digests, [`ProofParams::V1`]) that `StarkProver` /
//! `StarkVerifier` used before D350. Since D350 the transaction proof system is the Q128
//! geometry ([`crate::q128`]); this module is kept only as a benchmark baseline
//! (`examples/circuit.rs --profile v1`) and for comparison tests.
//!
//! **Not consensus.** [`V1Prover`] and [`V1Verifier`] implement neither `TxProver` nor
//! `ProofVerifier`, their proofs carry no `system_id`, and a proof of one profile does not
//! verify under the other.

use kd_core::statement::TxStatement;
use kd_core::witness::TxWitnessData;
use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::codec::{self, TxProof};
use crate::config::{Config, ProofParams};
use crate::error::{CircuitError, VerifyError};
use crate::stark::{self, ShapeAir, Shapes};

/// Prover of the V1 baseline: canonical proof bytes. Not a `TxProver`.
#[derive(Clone, Debug)]
pub struct V1Prover {
    shapes: Shapes,
    seed: Option<u64>,
}

impl Default for V1Prover {
    fn default() -> Self {
        Self::new()
    }
}

impl V1Prover {
    /// Prover with [`ProofParams::V1`].
    pub fn new() -> Self {
        Self::with_params(ProofParams::V1)
    }

    /// Prover with other parameters (benchmarks; proofs only verify under the same ones).
    pub fn with_params(params: ProofParams) -> Self {
        Self {
            shapes: Shapes::new(params),
            seed: None,
        }
    }

    /// Deterministic hiding randomness from `seed`. **Not zero-knowledge** across proofs that
    /// share a seed; for tests and benchmarks only.
    #[must_use]
    pub fn insecure_seeded(mut self, seed: u64) -> Self {
        self.seed = Some(seed);
        self
    }

    /// The AIR of an `n_in`-input shape.
    pub fn shape(&self, n_in: usize) -> Option<&ShapeAir> {
        self.shapes.get(n_in)
    }

    /// Proves and returns the canonical proof bytes (the witness checks of
    /// `StarkProver::prove_bytes`).
    pub fn prove_bytes(
        &self,
        statement: &TxStatement,
        witness: &TxWitnessData,
    ) -> Result<Vec<u8>, CircuitError> {
        let mut rng = stark::prover_rng(self.seed)?;
        let (shape, trace, pv) = stark::prepare(&self.shapes, statement, witness)?;
        let config = self.shapes.params().config(shape.air().n_in(), &mut rng);
        let proof = p3_uni_stark::prove(&config, &shape.cached(), trace, &pv)
            .map_err(|e| CircuitError::Prover(format!("{e:?}")))?;
        Ok(codec::encode(&proof)?)
    }
}

/// Verifier of the V1 baseline. Not a `ProofVerifier`.
#[derive(Debug)]
pub struct V1Verifier {
    shapes: Shapes,
    /// Configurations of the 2→2 and 8→2 shapes.
    configs: [Config; 2],
}

impl Default for V1Verifier {
    fn default() -> Self {
        Self::new()
    }
}

impl V1Verifier {
    /// Verifier with [`ProofParams::V1`].
    pub fn new() -> Self {
        Self::with_params(ProofParams::V1)
    }

    /// Verifier with other parameters (benchmarks).
    pub fn with_params(params: ProofParams) -> Self {
        // Verification draws no randomness; the seed only fills the PCS's unused RNG slot.
        let mut rng = StdRng::seed_from_u64(0);
        Self {
            shapes: Shapes::new(params),
            configs: [params.config(2, &mut rng), params.config(8, &mut rng)],
        }
    }

    /// Verifies canonical proof bytes against a statement, with the checks of
    /// `StarkVerifier::verify_bytes`.
    pub fn verify_bytes(&self, s: &TxStatement, bytes: &[u8]) -> Result<(), VerifyError> {
        let (shape, pv) = stark::statement_shape(&self.shapes, s)?;
        let proof: TxProof = codec::decode(bytes)?;
        stark::check_degree_bits(shape, proof.degree_bits)?;
        let config = &self.configs[usize::from(shape.air().n_in() == 8)];
        stark::verify_catching(config, &shape.cached(), &proof, &pv)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pinned V1 transcript fingerprints (the consensus pins before D350; squeezes for the
    /// transaction AIR without the signature slot, D390; on the earlier AIR with Poseidon2 the
    /// squeezes were 876 067 628 / 875 126 679).
    const PIN_HASH_2: &str = "e20e49ad8810acfb6e36443f5ceea6d13ec60d94fb04f9591af6cb22c85bdcc2";
    const PIN_SQUEEZE_2: u32 = 1_227_423_493;
    const PIN_HASH_8: &str = "167b19e02d3a74837bef1a8c715b54c7c74baead82ac829f2343af26f2a6059c";
    const PIN_SQUEEZE_8: u32 = 1_675_236_142;

    #[test]
    fn api_types_are_thread_safe() {
        fn check<T: Send + Sync + 'static>() {}
        check::<V1Verifier>();
        check::<V1Prover>();
    }

    /// The V1 baseline transcript (`stark::tests::transcript_seed_and_order_are_pinned` for
    /// the consensus one).
    #[test]
    fn baseline_transcript_is_pinned() {
        let params = ProofParams::V1;
        let shapes = Shapes::new(params);
        let mut rng = StdRng::seed_from_u64(0);
        let mut report = Vec::new();
        let mut changed = false;
        for (n_in, hash, squeeze) in [
            (2, PIN_HASH_2, PIN_SQUEEZE_2),
            (8, PIN_HASH_8, PIN_SQUEEZE_8),
        ] {
            let tx = crate::testkit::honest(n_in, 40 + n_in as u64);
            let prove = |seed| {
                V1Prover::new()
                    .insecure_seeded(seed)
                    .prove_bytes(&tx.statement, &tx.witness)
                    .expect("prove")
            };
            let p1: TxProof = codec::decode(&prove(1)).expect("decode");
            let p2: TxProof = codec::decode(&prove(2)).expect("decode");
            let config = params.config(n_in, &mut rng);
            let s = shapes.get(n_in).expect("shape");
            let (got_hash, got_squeeze) = stark::tests::transcript_fingerprint!(
                s,
                n_in,
                &config,
                &p1,
                &p2,
                crate::config::Challenge
            );
            report.push(format!("{n_in}: {got_hash} {got_squeeze}"));
            changed |= got_hash != hash || got_squeeze != squeeze;
        }
        assert!(!changed, "V1 transcript pins changed: {report:?}");
    }
}
