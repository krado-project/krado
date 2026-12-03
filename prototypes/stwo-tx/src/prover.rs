//! Prover and verifier for the transaction AIR, generic over the Merkle channel.

use num_traits::Zero;
use serde::{de::DeserializeOwned, Serialize};
use stwo::core::air::Component;
use stwo::core::channel::{Channel, MerkleChannel};
use stwo::core::fields::m31::{BaseField, M31};
use stwo::core::fields::qm31::SecureField;
use stwo::core::pcs::{CommitmentSchemeVerifier, PcsConfig};
use stwo::core::poly::circle::CanonicCoset;
use stwo::core::proof::StarkProof;
use stwo::core::utils::{bit_reverse_index, coset_index_to_circle_domain_index};
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::core::verifier::{verify, VerificationError};
use stwo::prover::backend::simd::column::BaseColumn;
use stwo::prover::backend::simd::m31::LOG_N_LANES;
use stwo::prover::backend::simd::qm31::PackedSecureField;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::BackendForChannel;
use stwo::prover::poly::circle::{CircleEvaluation, PolyOps};
use stwo::prover::poly::BitReversedOrder;
use stwo::prover::{prove, CommitmentSchemeProver, ProvingError};
use stwo_constraint_framework::{LogupTraceGenerator, Relation, TraceLocationAllocator};

use crate::air::*;
use crate::witness::{Statement, TxWitness};

type Evals = Vec<CircleEvaluation<SimdBackend, BaseField, BitReversedOrder>>;

/// Converts natural-order rows into bit-reversed circle-domain evaluations.
fn to_evals<const W: usize>(rows: &[[M31; W]]) -> (Evals, Vec<BaseColumn>) {
    let n = rows.len();
    let log = n.ilog2();
    let idx: Vec<usize> = (0..n)
        .map(|r| bit_reverse_index(coset_index_to_circle_domain_index(r, log), log))
        .collect();
    let domain = CanonicCoset::new(log).circle_domain();
    let mut cols = Vec::with_capacity(W);
    for c in 0..W {
        let mut v = vec![M31::zero(); n];
        for r in 0..n {
            v[idx[r]] = rows[r][c];
        }
        cols.push(BaseColumn::from_cpu(&v));
    }
    let evals = cols.iter().map(|c| CircleEvaluation::new(domain, c.clone())).collect();
    (evals, cols)
}

pub fn twiddle_log(config: &PcsConfig) -> u32 {
    LOG_N_ROWS + 1 + config.fri_config.log_blowup_factor
}

/// Verifying key: the root of the preprocessed (circuit-constant) tree.
pub struct VerifyingKey<MC: MerkleChannel> {
    pub preprocessed_root: <MC::H as MerkleHasherLifted>::Hash,
    pub config: PcsConfig,
}

pub fn setup<MC: MerkleChannel>(config: PcsConfig) -> VerifyingKey<MC>
where
    SimdBackend: BackendForChannel<MC>,
{
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(twiddle_log(&config)).circle_domain().half_coset,
    );
    let mut channel = MC::C::default();
    let mut cs = CommitmentSchemeProver::<SimdBackend, MC>::new(config, &twiddles);
    let (pre, _) = to_evals(&preprocessed_rows());
    let mut tb = cs.tree_builder();
    tb.extend_evals(pre);
    tb.commit(&mut channel);
    VerifyingKey {
        preprocessed_root: cs.roots()[0],
        config,
    }
}

fn init_channel<MC: MerkleChannel>(config: &PcsConfig, stmt: &Statement) -> MC::C {
    let mut channel = MC::C::default();
    // Domain separation + parameters + the whole statement, before any challenge.
    channel.mix_u32s(&[0x6263_7478, 1, LOG_N_ROWS, N_MAIN as u32, N_PRE as u32]);
    config.mix_into(&mut channel);
    channel.mix_u32s(&stmt.to_u32s());
    channel
}

pub struct ProveTimings {
    pub trace_ms: f64,
    pub prove_ms: f64,
}

pub fn prove_tx<MC: MerkleChannel>(
    config: PcsConfig,
    w: &TxWitness,
    stmt: &Statement,
) -> Result<(StarkProof<MC::H>, ProveTimings), ProvingError>
where
    SimdBackend: BackendForChannel<MC>,
{
    let t0 = std::time::Instant::now();
    let rows = crate::trace::build_main_rows(w, stmt);
    let t_trace = t0.elapsed().as_secs_f64() * 1e3;
    let proof = prove_rows::<MC>(config, &rows, stmt)?;
    let t_total = t0.elapsed().as_secs_f64() * 1e3;
    Ok((
        proof,
        ProveTimings {
            trace_ms: t_trace,
            prove_ms: t_total,
        },
    ))
}

/// Proves from an explicit main trace (natural row order).
pub fn prove_rows<MC: MerkleChannel>(
    config: PcsConfig,
    rows: &[[M31; N_MAIN]],
    stmt: &Statement,
) -> Result<StarkProof<MC::H>, ProvingError>
where
    SimdBackend: BackendForChannel<MC>,
{
    let twiddles = SimdBackend::precompute_twiddles(
        CanonicCoset::new(twiddle_log(&config)).circle_domain().half_coset,
    );
    let mut channel = init_channel::<MC>(&config, stmt);
    let mut cs = CommitmentSchemeProver::<SimdBackend, MC>::new(config, &twiddles);

    // Preprocessed.
    let (pre_evals, pre_cols) = to_evals(&preprocessed_rows());
    let mut tb = cs.tree_builder();
    tb.extend_evals(pre_evals);
    tb.commit(&mut channel);

    // Main.
    let (main_evals, main_cols) = to_evals(rows);
    let mut tb = cs.tree_builder();
    tb.extend_evals(main_evals);
    tb.commit(&mut channel);

    // LogUp challenge.
    let rel = ByteRelation::draw(&mut channel);

    // Interaction trace.
    let mut gen = LogupTraceGenerator::new(LOG_N_ROWS);
    let n_vec = 1 << (LOG_N_ROWS - LOG_N_LANES);
    let mut col = gen.new_col();
    for v in 0..n_vec {
        let d0: PackedSecureField = rel.combine(&[main_cols[C_R0].data[v]]);
        let d1: PackedSecureField = rel.combine(&[main_cols[C_R1].data[v]]);
        col.write_frac(v, d0 + d1, d0 * d1);
    }
    col.finalize_col();
    let mut col = gen.new_col();
    for v in 0..n_vec {
        let d: PackedSecureField = rel.combine(&[pre_cols[P_BYTE].data[v]]);
        let m: PackedSecureField = main_cols[C_MULT].data[v].into();
        col.write_frac(v, -m, d);
    }
    col.finalize_col();
    let (inter_evals, claimed_sum) = gen.finalize_last();
    let mut tb = cs.tree_builder();
    tb.extend_evals(inter_evals);
    tb.commit(&mut channel);

    let component = TxComponent::new(
        &mut TraceLocationAllocator::new_with_preprocessed_columns(&pre_ids()),
        TxEval {
            pc: PubConsts::from_statement(stmt),
            rel,
            claimed_sum,
        },
        claimed_sum,
    );
    // Stwo's prover itself rejects (ConstraintsNotSatisfied) when the composition polynomial's
    // OODS value is inconsistent, i.e. when an AIR constraint is violated.
    prove::<SimdBackend, MC>(&[&component], &mut channel, cs)
}

#[derive(Debug)]
pub enum VerifyError {
    BadStatement,
    BadConfig,
    BadStructure,
    BadPreprocessedRoot,
    Stark(VerificationError),
}

pub fn verify_tx<MC: MerkleChannel>(
    vk: &VerifyingKey<MC>,
    stmt: &Statement,
    proof: StarkProof<MC::H>,
) -> Result<(), VerifyError> {
    if !stmt.check() {
        return Err(VerifyError::BadStatement);
    }
    if proof.config != vk.config {
        return Err(VerifyError::BadConfig);
    }
    if proof.commitments.len() != 4 {
        return Err(VerifyError::BadStructure);
    }
    if proof.commitments[0] != vk.preprocessed_root {
        return Err(VerifyError::BadPreprocessedRoot);
    }
    let config = vk.config;
    let mut channel = init_channel::<MC>(&config, stmt);
    let mut cs = CommitmentSchemeVerifier::<MC>::new(config);
    let pc = PubConsts::from_statement(stmt);
    // Column sizes from the AIR (independent of challenges).
    let sizes = TxComponent::new(
        &mut TraceLocationAllocator::new_with_preprocessed_columns(&pre_ids()),
        TxEval {
            pc: pc.clone(),
            rel: ByteRelation::dummy(),
            claimed_sum: SecureField::zero(),
        },
        SecureField::zero(),
    )
    .trace_log_degree_bounds();
    cs.commit(proof.commitments[0], &sizes[0], &mut channel);
    cs.commit(proof.commitments[1], &sizes[1], &mut channel);
    let rel = ByteRelation::draw(&mut channel);
    cs.commit(proof.commitments[2], &sizes[2], &mut channel);
    // The total LogUp sum must be zero: the verifier fixes claimed_sum = 0.
    let component = TxComponent::new(
        &mut TraceLocationAllocator::new_with_preprocessed_columns(&pre_ids()),
        TxEval {
            pc,
            rel,
            claimed_sum: SecureField::zero(),
        },
        SecureField::zero(),
    );
    verify::<MC>(&[&component], &mut channel, &mut cs, proof).map_err(VerifyError::Stark)
}

pub fn serialize_proof<H: MerkleHasherLifted>(p: &StarkProof<H>) -> Vec<u8>
where
    StarkProof<H>: Serialize,
{
    bincode::serialize(p).expect("serialize")
}

pub fn deserialize_proof<H: MerkleHasherLifted>(b: &[u8]) -> Option<StarkProof<H>>
where
    StarkProof<H>: DeserializeOwned,
{
    bincode::deserialize(b).ok()
}
