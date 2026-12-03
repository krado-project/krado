//! `StarkProver` / `StarkVerifier`: the transaction proof system behind the shared prover and
//! verifier interfaces.
//!
//! # Cached symbolic analysis
//!
//! Plonky3's (0.8, 0.9.0-rc.2) `prove` and `verify` evaluate every constraint symbolically on each call: the
//! verifier to size the quotient (the maximal constraint degree), the prover for that and for
//! the constraint layout (how many constraints, base or extension field). Both depend only on
//! the AIR. [`CachedAir`] wraps [`TxAir`] and replaces that analysis with values computed once
//! per shape: its symbolic evaluation emits the cached number of trivial base-field
//! constraints, and `max_constraint_degree` reports the cached degree (Plonky3 takes the
//! maximum of the hint and the symbolic degree). Every other builder (prover folder, verifier
//! folder, debug checker) evaluates the real AIR. Plonky3 uses the symbolic builder for
//! nothing else; `cached_analysis_matches_symbolic` checks the equivalence.

use std::borrow::Cow;
use std::panic::{AssertUnwindSafe, catch_unwind};

use kd_consensus::state::{ProofVerifier, TX_SYSTEM_ID};
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::Proof;
use kd_core::witness::{ProveError, TxProver, TxWitnessData};
use p3_air::symbolic::{
    AirLayout, SymbolicAirBuilder, get_constraint_layout, get_max_constraint_degree_extension,
};
use p3_air::{
    Air, AirBuilder, BaseAir, DebugConstraintBuilder, WindowAccess, check_all_constraints,
};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_matrix::dense::{RowMajorMatrix, RowMajorMatrixView};
use p3_matrix::stack::ViewPair;
use p3_maybe_rayon::prelude::*;
use p3_uni_stark::{ProverConstraintFolder, VerifierConstraintFolder};
use rand::rngs::{StdRng, SysRng};
use rand::{RngExt, SeedableRng};

use crate::air::TxAir;
use crate::codec::{self, TxProof};
use crate::config::{Config, ProofParams, log2};
use crate::error::{CircuitError, VerifyError};
use crate::poseidon::F;
use crate::trace::{self, Tamper};
use crate::witness;

/// Result of the symbolic analysis of an AIR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Analysis {
    /// Maximal constraint degree.
    pub degree: usize,
    /// Number of constraints (all over the base field).
    pub constraints: usize,
}

impl Analysis {
    /// Runs Plonky3's symbolic analysis on `air`.
    ///
    /// # Panics
    /// If the AIR had extension-field constraints (it has none).
    pub fn of(air: &TxAir) -> Self {
        let layout = air_layout(air);
        let cl = get_constraint_layout::<F, F, TxAir>(air, layout);
        assert!(
            cl.ext_indices.is_empty(),
            "TxAir has only base-field constraints"
        );
        Self {
            degree: get_max_constraint_degree_extension::<F, F, TxAir>(air, layout, air.height()),
            constraints: cl.base_indices.len(),
        }
    }
}

/// The layout Plonky3 builds for `air`.
pub fn air_layout(air: &TxAir) -> AirLayout {
    AirLayout {
        preprocessed_width: 0,
        main_width: air.width(),
        num_public_values: air.num_public_values(),
        num_periodic_columns: air.num_periodic_columns(),
        ..Default::default()
    }
}

/// [`TxAir`] with its symbolic analysis replaced by a cached [`Analysis`].
#[derive(Debug)]
pub struct CachedAir<'a> {
    air: &'a TxAir,
    analysis: Analysis,
}

impl<'a> CachedAir<'a> {
    /// `air` with a freshly computed analysis (tests).
    #[cfg(test)]
    pub(crate) fn analysed(air: &'a TxAir) -> Self {
        Self {
            air,
            analysis: Analysis::of(air),
        }
    }
}

impl BaseAir<F> for CachedAir<'_> {
    fn width(&self) -> usize {
        self.air.width()
    }
    fn num_public_values(&self) -> usize {
        self.air.num_public_values()
    }
    fn num_periodic_columns(&self) -> usize {
        self.air.num_periodic_columns()
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        self.air.periodic_columns()
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        self.air.main_next_row_columns()
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(self.analysis.degree)
    }
    fn num_constraints(&self) -> Option<usize> {
        Some(self.analysis.constraints)
    }
}

impl Air<SymbolicAirBuilder<F>> for CachedAir<'_> {
    /// The cached number of degree-1 base-field constraints (same layout as the real AIR).
    fn eval(&self, builder: &mut SymbolicAirBuilder<F>) {
        let x = builder.main().current_slice()[0];
        for _ in 0..self.analysis.constraints {
            builder.assert_zero(x);
        }
    }
}

impl<'b> Air<ProverConstraintFolder<'b, Config>> for CachedAir<'_> {
    fn eval(&self, builder: &mut ProverConstraintFolder<'b, Config>) {
        self.air.eval(builder);
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
impl<'b> Air<p3_uni_stark::VectorizedConstraintFolder<'b, Config, { p3_uni_stark::QUOTIENT_ILP }>>
    for CachedAir<'_>
{
    fn eval(
        &self,
        builder: &mut p3_uni_stark::VectorizedConstraintFolder<
            'b,
            Config,
            { p3_uni_stark::QUOTIENT_ILP },
        >,
    ) {
        self.air.eval(builder);
    }
}

impl<'b> Air<VerifierConstraintFolder<'b, Config>> for CachedAir<'_> {
    fn eval(&self, builder: &mut VerifierConstraintFolder<'b, Config>) {
        self.air.eval(builder);
    }
}

impl<'b> Air<DebugConstraintBuilder<'b, F>> for CachedAir<'_> {
    fn eval(&self, builder: &mut DebugConstraintBuilder<'b, F>) {
        self.air.eval(builder);
    }
}

/// The prover's constraint pre-check, rows in parallel: true when every constraint of `air`
/// holds on every row of `trace` (the row loop of `p3_air::check_all_constraints`, with the
/// same builder and selectors). On the multithreaded prover the serial upstream loop was over a
/// tenth of the proving time (`docs/benchmarks/prove-threads.md`). False also for AIR
/// features this loop does not cover (a preprocessed trace, public boundary cells); the caller
/// then runs `check_all_constraints`, which reports the lowest failing row as before.
fn trace_satisfies(air: &CachedAir<'_>, trace: &RowMajorMatrix<F>, pv: &[F]) -> bool {
    let height = trace.height();
    let width = trace.width();
    if height == 0
        || trace.values.len() != height * width
        || air.preprocessed_trace().is_some()
        || !air.public_boundary_io().is_empty()
    {
        return false;
    }
    (0..height).into_par_iter().all(|row| {
        let next = (row + 1) % height;
        let local = &trace.values[row * width..(row + 1) * width];
        let next = &trace.values[next * width..(next + 1) * width];
        let periodic = air.periodic_values(row);
        let mut builder = DebugConstraintBuilder::new(
            row,
            ViewPair::new(
                RowMajorMatrixView::new_row(local),
                RowMajorMatrixView::new_row(next),
            ),
            ViewPair::new(
                RowMajorMatrixView::new(&[], 0),
                RowMajorMatrixView::new(&[], 0),
            ),
            pv,
            F::from_bool(row == 0),
            F::from_bool(row == height - 1),
            F::from_bool(row != height - 1),
            &periodic,
        );
        air.eval(&mut builder);
        builder.into_failures().is_empty()
    })
}

/// One shape (2→2 or 8→2): its AIR and cached analysis.
#[derive(Clone, Debug)]
pub struct ShapeAir {
    air: TxAir,
    analysis: Analysis,
}

impl ShapeAir {
    fn new(n_in: usize, params: &ProofParams) -> Self {
        let air = TxAir::new(n_in, params.trace_height(n_in));
        let analysis = Analysis::of(&air);
        Self { air, analysis }
    }

    /// The AIR.
    pub fn air(&self) -> &TxAir {
        &self.air
    }

    /// The cached analysis.
    pub fn analysis(&self) -> Analysis {
        self.analysis
    }

    /// The AIR with the cached analysis.
    pub fn cached(&self) -> CachedAir<'_> {
        CachedAir {
            air: &self.air,
            analysis: self.analysis,
        }
    }

    /// `log2` of the committed (zero-knowledge, doubled) trace height.
    pub fn degree_bits(&self) -> usize {
        log2(self.air.height()) + 1
    }
}

/// Both shapes.
#[derive(Clone, Debug)]
struct Shapes {
    params: ProofParams,
    two: ShapeAir,
    eight: ShapeAir,
}

impl Shapes {
    fn new(params: ProofParams) -> Self {
        Self {
            params,
            two: ShapeAir::new(2, &params),
            eight: ShapeAir::new(8, &params),
        }
    }

    fn get(&self, n_in: usize) -> Option<&ShapeAir> {
        match n_in {
            2 => Some(&self.two),
            8 => Some(&self.eight),
            _ => None,
        }
    }
}

/// Transaction prover (`system_id` 1).
#[derive(Clone, Debug)]
pub struct StarkProver {
    shapes: Shapes,
    seed: Option<u64>,
}

impl Default for StarkProver {
    fn default() -> Self {
        Self::new()
    }
}

impl StarkProver {
    /// Prover with the consensus parameters [`ProofParams::V1`].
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

    /// Proves and returns the canonical proof bytes.
    pub fn prove_bytes(
        &self,
        statement: &TxStatement,
        witness: &TxWitnessData,
    ) -> Result<Vec<u8>, CircuitError> {
        let mut rng = self.rng()?;
        let dummy: crate::hwsig::D8 =
            core::array::from_fn(|_| kd_crypto::poseidon::Fe::reduce_u64(rng.random::<u64>()));
        let w = witness::from_core(statement, witness, &dummy)?;
        let pv = witness::public_values(statement).ok_or(CircuitError::Statement)?;
        let shape = self
            .shapes
            .get(w.inputs.len())
            .ok_or(CircuitError::Shape(w.inputs.len()))?;
        let (trace, _) = trace::generate(&w, shape.air.height(), Tamper::None);
        if !trace_satisfies(&shape.cached(), &trace, &pv) {
            let report = check_all_constraints(&shape.cached(), &trace, &pv, Some(1));
            if let Some(f) = report.failures.first() {
                return Err(CircuitError::Unsatisfied {
                    row: f.row,
                    constraint: f.constraint,
                });
            }
        }
        let proof = self.prove_trace(&shape.cached(), trace, &pv, &mut rng)?;
        Ok(codec::encode(&proof)?)
    }

    /// Proves a trace against any variant of the AIR (negative tests).
    #[cfg(test)]
    pub(crate) fn prove_with_air(
        &self,
        air: &TxAir,
        trace: p3_matrix::dense::RowMajorMatrix<F>,
        pv: &[F],
    ) -> Result<TxProof, CircuitError> {
        let mut rng = self.rng()?;
        self.prove_trace(&CachedAir::analysed(air), trace, pv, &mut rng)
    }

    /// The prover's randomness: the seeded test generator or the operating system's CSPRNG.
    fn rng(&self) -> Result<StdRng, CircuitError> {
        match self.seed {
            Some(s) => Ok(StdRng::seed_from_u64(s)),
            None => StdRng::try_from_rng(&mut SysRng).map_err(|_| CircuitError::Randomness),
        }
    }

    /// Proves a prepared trace (no witness checks).
    fn prove_trace(
        &self,
        air: &CachedAir<'_>,
        trace: p3_matrix::dense::RowMajorMatrix<F>,
        pv: &[F],
        rng: &mut StdRng,
    ) -> Result<TxProof, CircuitError> {
        let config = self.shapes.params.config(air.air.n_in(), rng);
        p3_uni_stark::prove(&config, air, trace, pv)
            .map_err(|e| CircuitError::Prover(format!("{e:?}")))
    }
}

impl TxProver for StarkProver {
    fn prove(&self, statement: &TxStatement, witness: &TxWitnessData) -> Result<Proof, ProveError> {
        let bytes = self
            .prove_bytes(statement, witness)
            .map_err(|e| ProveError(e.to_string()))?;
        Ok(Proof {
            system_id: TX_SYSTEM_ID,
            bytes,
        })
    }
}

/// Verifier of epoch aggregation proofs (spec 04 §4.5), implemented by `kd-epoch` (which
/// depends on this crate) and plugged into [`StarkVerifier::with_epoch_verifier`].
pub trait EpochProofVerifier: Send + Sync + std::fmt::Debug {
    /// True iff `proof` is a valid chain proof for the chain statement `s` (05 §5.10).
    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool;
}

/// Transaction-proof verifier; also implements the remaining `ProofVerifier` checks. Epoch
/// proofs are delegated to the plugged-in [`EpochProofVerifier`]; without one, every epoch proof
/// is rejected.
#[derive(Debug)]
pub struct StarkVerifier {
    shapes: Shapes,
    /// Configurations of the 2→2 and 8→2 shapes.
    configs: [Config; 2],
    epoch: Option<std::sync::Arc<dyn EpochProofVerifier>>,
}

impl Default for StarkVerifier {
    fn default() -> Self {
        Self::new()
    }
}

impl StarkVerifier {
    /// Verifier with the consensus parameters [`ProofParams::V1`] (the node daemon's
    /// constructor).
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
            epoch: None,
        }
    }

    /// Plugs in the epoch-proof verifier (`kd_epoch::EpochVerifier`).
    #[must_use]
    pub fn with_epoch_verifier(mut self, v: std::sync::Arc<dyn EpochProofVerifier>) -> Self {
        self.epoch = Some(v);
        self
    }

    /// Verifies canonical proof bytes against a statement.
    pub fn verify_bytes(&self, s: &TxStatement, bytes: &[u8]) -> Result<(), VerifyError> {
        let shape = self
            .shapes
            .get(s.nullifiers.len())
            .ok_or(VerifyError::Shape(s.nullifiers.len()))?;
        let pv = witness::public_values(s).ok_or(VerifyError::Statement)?;
        let proof = codec::decode(bytes)?;
        if proof.degree_bits != shape.degree_bits() {
            return Err(VerifyError::DegreeBits {
                expected: shape.degree_bits(),
                got: proof.degree_bits,
            });
        }
        self.verify_decoded(&shape.cached(), &proof, &pv)
    }

    fn verify_decoded(
        &self,
        air: &CachedAir<'_>,
        proof: &TxProof,
        pv: &[F],
    ) -> Result<(), VerifyError> {
        let config = &self.configs[usize::from(air.air.n_in() == 8)];
        let result = catch_unwind(AssertUnwindSafe(|| {
            p3_uni_stark::verify(config, air, proof, pv)
        }))
        .map_err(|_| VerifyError::Panicked)?;
        result.map_err(|e| VerifyError::Rejected(format!("{e:?}")))
    }

    /// Verifies against any variant of the AIR (negative tests).
    #[cfg(test)]
    pub(crate) fn verify_proof_with_air(
        &self,
        air: &TxAir,
        proof: &TxProof,
        pv: &[F],
    ) -> Result<(), VerifyError> {
        self.verify_decoded(&CachedAir::analysed(air), proof, pv)
    }

    /// Verifies a witness proof (system id 1).
    pub fn verify(&self, s: &TxStatement, proof: &Proof) -> Result<(), VerifyError> {
        if proof.system_id != TX_SYSTEM_ID {
            return Err(VerifyError::SystemId(proof.system_id));
        }
        self.verify_bytes(s, &proof.bytes)
    }
}

impl ProofVerifier for StarkVerifier {
    fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool {
        self.verify(s, proof).is_ok()
    }

    /// Delegates to the plugged-in epoch verifier; without one, no epoch proof is valid.
    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
        self.epoch
            .as_ref()
            .is_some_and(|v| v.verify_epoch(s, proof))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeCharacteristicRing;
    use p3_uni_stark::get_log_num_quotient_chunks;

    /// Pinned transcript fingerprints (`transcript_seed_and_order_are_pinned`). The pattern
    /// hashes depend only on the shape; the first squeezed element depends on the challenger's
    /// permutation (the Poseidon1 reference instance since D191; with Poseidon2 it was
    /// 876 067 628 / 875 126 679).
    const PIN_HASH_2: &str = "acce3fa454e2c134e2d1cc7eaad5e1cbbf66ee75b6734caa6ddcc1bcea63c759";
    const PIN_SQUEEZE_2: u32 = 1_470_053_888;
    const PIN_HASH_8: &str = "12b77ddcc31362aff49ca86966da7c240e51f0a5657df12a250c179f98e16a2d";
    const PIN_SQUEEZE_8: u32 = 191_493_245;

    #[test]
    fn api_types_are_thread_safe() {
        fn check<T: Send + Sync + 'static>() {}
        check::<StarkVerifier>();
        check::<StarkProver>();
    }

    #[test]
    fn epoch_proofs_without_a_verifier() {
        let v = StarkVerifier::new();
        let s = ChainStatement {
            epoch: 0,
            state_root: [0; 48],
            accumulator: [0; 48],
            vk: [0; 48],
            payees: [0; 48],
            n_leaves: 1,
        };
        let p = Proof {
            system_id: 2,
            bytes: vec![],
        };
        assert!(!v.verify_epoch(&s, &p));
        // A transaction proof with another system id is rejected before decoding.
        let tx = crate::testkit::honest(2, 1);
        assert_eq!(v.verify(&tx.statement, &p), Err(VerifyError::SystemId(2)));
    }

    /// Q3 condition C1 (spec 04 §4.1, 08 §8.5, D141), element by element: a proof of one
    /// statement fails against the same statement with any single public value changed. For
    /// `pool_id` and `txid`, which take part in no constraint, this is the Fiat–Shamir binding
    /// alone.
    #[test]
    fn every_public_value_element_is_bound() {
        let v = StarkVerifier::new();
        for n_in in [2, 8] {
            let tx = crate::testkit::honest(n_in, 90 + n_in as u64);
            let bytes = StarkProver::new()
                .insecure_seeded(9)
                .prove_bytes(&tx.statement, &tx.witness)
                .expect("prove");
            let proof = codec::decode(&bytes).expect("decode");
            let shape = v.shapes.get(n_in).expect("shape");
            let pv = witness::public_values(&tx.statement).expect("statement");
            assert_eq!(pv.len(), crate::layout::pv::len(n_in));
            v.verify_decoded(&shape.cached(), &proof, &pv)
                .expect("honest proof");
            for k in 0..pv.len() {
                let mut bad = pv.clone();
                bad[k] += F::ONE;
                assert!(
                    v.verify_decoded(&shape.cached(), &proof, &bad).is_err(),
                    "public value {k} of the {n_in}-input statement is not bound"
                );
            }
        }
    }

    /// Q3 conditions C1–C2 pinned against dependency upgrades (D141): the uni-STARK transcript
    /// of each shape is seed → trace commitment → all public values → first challenge, the
    /// seed (protocol id, pattern fingerprint, instance label) is pinned by the pattern hash
    /// and by the first element the seeded challenger squeezes, and the trace commitment
    /// carries hiding randomness (two proofs of one statement commit differently).
    #[test]
    fn transcript_seed_and_order_are_pinned() {
        use p3_challenger::CanSample;
        use p3_challenger::fs::{Kind, Length};
        use p3_field::PrimeField32;
        use p3_uni_stark::{StarkGenericConfig, StarkShape};

        let params = ProofParams::V1;
        let shapes = Shapes::new(params);
        // (n_in, pattern hash, first squeezed element after the seed)
        let pinned: [(usize, &str, u32); 2] = [
            (2, PIN_HASH_2, PIN_SQUEEZE_2),
            (8, PIN_HASH_8, PIN_SQUEEZE_8),
        ];
        let mut rng = StdRng::seed_from_u64(0);
        let mut report = Vec::new();
        let mut changed = false;
        for (n_in, hash, squeeze) in pinned {
            let s = shapes.get(n_in).expect("shape");
            let tx = crate::testkit::honest(n_in, 40 + n_in as u64);
            let prover = StarkProver::new();
            let p1 = codec::decode(
                &prover
                    .clone()
                    .insecure_seeded(1)
                    .prove_bytes(&tx.statement, &tx.witness)
                    .expect("prove"),
            )
            .expect("decode");
            let p2 = codec::decode(
                &prover
                    .insecure_seeded(2)
                    .prove_bytes(&tx.statement, &tx.witness)
                    .expect("prove"),
            )
            .expect("decode");
            assert_ne!(
                p1.commitments.trace, p2.commitments.trace,
                "trace commitment carries no hiding randomness"
            );
            assert_eq!(p1.degree_bits, s.degree_bits());

            let config = params.config(n_in, &mut rng);
            let cached = s.cached();
            let shape = StarkShape::new::<F, _>(
                &cached,
                0,
                p1.degree_bits,
                p1.degree_bits - 1,
                p1.opened_values.quotient_chunks.len(),
                false,
                config.ood_proof_of_work_bits(),
            );
            let pattern = shape.pattern::<F, crate::config::Challenge>();
            let steps = pattern.interactions();
            let first_challenge = steps
                .iter()
                .position(|i| i.kind() == Kind::Challenge)
                .expect("a challenge");
            let before: Vec<(Kind, &str)> = steps[..first_challenge]
                .iter()
                .map(|i| (i.kind(), i.label()))
                .collect();
            assert_eq!(
                before,
                vec![
                    (Kind::Message, "trace_commitment"),
                    (Kind::Public, "public_values")
                ],
                "{n_in}-input transcript before the first challenge"
            );
            assert_eq!(
                steps[1].length(),
                Length::Fixed(crate::layout::pv::len(n_in))
            );

            let got_hash: String = pattern
                .pattern_hash()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let mut challenger = config.initialise_challenger();
            shape
                .domain_separator::<F, crate::config::Challenge>()
                .seed(&mut challenger);
            let x: F = challenger.sample();
            let got_squeeze = x.as_canonical_u32();
            report.push(format!("{n_in}: {got_hash} {got_squeeze}"));
            changed |= got_hash != hash || got_squeeze != squeeze;
        }
        assert!(!changed, "transcript pins changed: {report:?}");
    }

    /// The parallel pre-check accepts exactly the traces `check_all_constraints` accepts: the
    /// honest trace of each shape, and none of a set of single-cell changes (first, middle and
    /// last row; several columns).
    #[test]
    fn parallel_precheck_matches_check_all_constraints() {
        let shapes = Shapes::new(ProofParams::V1);
        for (n_in, s) in [(2, &shapes.two), (8, &shapes.eight)] {
            let tx = crate::testkit::honest(n_in, 70 + n_in as u64);
            let w = witness::from_core(
                &tx.statement,
                &tx.witness,
                &crate::testkit::test_dummy_seed(3),
            )
            .expect("witness");
            let pv = witness::public_values(&tx.statement).expect("statement");
            let (trace, _) = trace::generate(&w, s.air.height(), Tamper::None);
            let cached = s.cached();
            assert!(trace_satisfies(&cached, &trace, &pv));
            assert!(
                check_all_constraints(&cached, &trace, &pv, Some(1))
                    .failures
                    .is_empty()
            );
            let (h, width) = (trace.height(), trace.width());
            for row in [0, 1, h / 2, h - 2, h - 1] {
                for col in [0, width / 3, width - 1] {
                    let mut bad = trace.clone();
                    bad.values[row * width + col] += F::ONE;
                    let upstream = check_all_constraints(&cached, &bad, &pv, Some(1))
                        .failures
                        .is_empty();
                    assert_eq!(
                        trace_satisfies(&cached, &bad, &pv),
                        upstream,
                        "{n_in}->2, row {row}, column {col}"
                    );
                }
            }
        }
    }

    #[test]
    fn cached_analysis_matches_symbolic() {
        let shapes = Shapes::new(ProofParams::V1);
        for s in [&shapes.two, &shapes.eight] {
            let layout = air_layout(&s.air);
            let cached = s.cached();
            for zk in [0, 1] {
                let h = s.air.height();
                let real = get_log_num_quotient_chunks::<F, TxAir>(&s.air, layout, h, zk);
                let fast = get_log_num_quotient_chunks::<F, CachedAir<'_>>(&cached, layout, h, zk);
                assert_eq!(real, fast);
            }
            let real = get_constraint_layout::<F, F, TxAir>(&s.air, layout);
            let fast = get_constraint_layout::<F, F, CachedAir<'_>>(&cached, layout);
            assert_eq!(real.base_indices, fast.base_indices);
            assert_eq!(real.ext_indices, fast.ext_indices);
            assert_eq!(s.analysis.degree, crate::air::MAX_DEGREE);
        }
    }
}
