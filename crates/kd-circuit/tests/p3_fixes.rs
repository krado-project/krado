//! Upstream Plonky3 fixes made after 0.9.0-rc.2 (assessment `p3-fixes`, 2026-11-16; review note
//! `docs/reviews/plonky3-post-rc2-review.md`). Each test builds the project's own types
//! (KoalaBear, width-24 Merkle trees on the permutation `π` (Poseidon1, D191); the epoch side
//! with the V1 geometry of `kd_circuit::config` (quintic challenges), the transaction PCS with
//! the consensus Q128 geometry of `kd_circuit::q128` since D350) and failed on the unpatched
//! 0.9.0-rc.2 crates. None of the fixes
//! is reachable with the consensus parameters (cap height 0, the provers' own chunk split,
//! grinding of at most 20 bits, every matrix opened at `ζ`); the backported ones are defence in
//! depth and change no transcript, proof byte or verifier key.
//!
//! | upstream | test | status |
//! |---|---|---|
//! | #2471 capped Merkle commitments bind every matrix | `capped_commitment_binds_a_short_matrix` | not backported (p3-merkle-tree is not vendored); `#[ignore]`d, held by the cap-height-0 guard below and `kd-epoch/tests/merkle_cap.rs` |
//! | #2580 hiding quotient chunk count | `hiding_quotient_ldes_check_the_chunk_count` | backported, `vendor/patches/plonky3/0007` |
//! | #2579 / #2580 grinding difficulty the field cannot sample | `fri_verifier_rejects_unsamplable_grinding_without_panicking` | backported, `vendor/patches/plonky3/0006` (PCS / FRI) and `0007` (out-of-domain grind) |
//! | #2574 matrix opened at no point | `hiding_open_refuses_a_matrix_without_points` | backported, `vendor/patches/plonky3/0008` |
//! | #2438 hiding PCS requires hiding MMCSs | none | not backported; the transaction PCS is built only from the salted `q128::ValMmcs` (`q128.rs`) |
//!
//! `transaction_commitments_have_cap_height_zero` is the guard for #2471 on the transaction side
//! (the epoch side is `kd-epoch/tests/merkle_cap.rs`); the compile-time assertions below the
//! tests are the guard for #2438.

use std::panic::{AssertUnwindSafe, catch_unwind};

use kd_circuit::config::{Challenge, Challenger, DIGEST, Dft, MerkleCompress, MerkleHash};
use kd_circuit::poseidon::F;
use kd_circuit::q128::{self, ChallengeMmcs, Pcs, Q128Proof, RANDOM_CODEWORDS, ValMmcs};
use kd_circuit::{ProofParams, StarkProver};
use kd_crypto::poseidon::new_permutation as default_perm;
use p3_challenger::{CanObserve, FieldChallenger};
use p3_commit::{ExtensionMmcs, Mmcs, Pcs as PcsApi, PolynomialSpace, UnivariateStarkPcs};
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs, TwoAdicFriPcs};
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use rand::SeedableRng;
use rand::rngs::StdRng;

/// The consensus (Q128) challenge field and challenger of the transaction PCS.
type TxChallenge = q128::Challenge;
type TxChallenger = q128::Challenger;

/// The epoch circuit's (unsalted) Merkle commitment, `kd_epoch::config::NodeMmcs`.
type PlainMmcs = MerkleTreeMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    MerkleHash,
    MerkleCompress,
    2,
    DIGEST,
>;
type PlainChallengeMmcs = ExtensionMmcs<F, Challenge, PlainMmcs>;
/// The epoch circuit's PCS, `kd_epoch::config::NodePcs`.
type PlainPcs = TwoAdicFriPcs<F, Dft, PlainMmcs, PlainChallengeMmcs>;

fn plain_mmcs(cap_height: usize) -> PlainMmcs {
    let perm = default_perm();
    PlainMmcs::new(
        MerkleHash::new(perm.clone()),
        MerkleCompress::new(perm),
        cap_height,
    )
}

fn plain_pcs(batch_pow_bits: usize) -> PlainPcs {
    PlainPcs::new(
        Dft::default(),
        plain_mmcs(0),
        FriParameters {
            log_blowup: 2,
            log_final_poly_len: 0,
            max_log_arity: 3,
            num_queries: 2,
            batch_proof_of_work_bits: batch_pow_bits,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: 0,
            mmcs: PlainChallengeMmcs::new(plain_mmcs(0)),
        },
    )
}

/// The hiding PCS of the 2-input transaction shape with the consensus parameters (Q128, as
/// `q128::config` builds it).
fn tx_pcs() -> Pcs {
    let params = q128::PARAMS;
    let hash = q128::MerkleHash::new(default_perm());
    let mut rng = StdRng::seed_from_u64(7);
    let val_mmcs = ValMmcs::new(
        hash.clone(),
        q128::MerkleCompress::new(hash),
        params.cap_height,
        StdRng::from_rng(&mut rng),
    );
    Pcs::new(
        Dft::default(),
        val_mmcs.clone(),
        params.fri_for(2, ChallengeMmcs::new(val_mmcs)),
        RANDOM_CODEWORDS,
        StdRng::from_rng(&mut rng),
    )
}

fn column(len: u32, width: usize) -> RowMajorMatrix<F> {
    RowMajorMatrix::new((1..=len).map(F::from_u32).collect(), width)
}

/// Upstream #2471. With a cap of height 2, a matrix of height 1 is injected above the cap
/// layer: the cap does not depend on it and the verifier never hashes its row, so any value
/// is accepted for it. The fix lowers the effective cap below the last injection.
///
/// Not backported: every consensus Merkle commitment has cap height 0, where no matrix is
/// injected above the cap (guards: `transaction_commitments_have_cap_height_zero` and
/// `kd-epoch/tests/merkle_cap.rs`). A cap height above 0 would require fixing both the native
/// p3-merkle-tree (upstream #2471) and the in-circuit Merkle verifier of the vendored recursion
/// (`vendor/plonky3-recursion/recursion/src/pcs/mmcs.rs`).
#[test]
#[ignore = "upstream #2471 is not backported; held by the cap-height-0 guards"]
fn capped_commitment_binds_a_short_matrix() {
    // Fails on the vendored crates: held by the cap-height-0 guards, see above.
    let mmcs = plain_mmcs(2);
    let tall = column(8, 1);
    let short = RowMajorMatrix::new(vec![F::from_u32(100)], 1);
    let dims = vec![tall.dimensions(), short.dimensions()];
    let (commit, data) = mmcs.commit(vec![tall, short]);

    let mut opening = mmcs.open_batch(0, &data);
    assert!(
        mmcs.verify_batch(&commit, &dims, 0, (&opening).into())
            .is_ok(),
        "the honest opening verifies"
    );

    opening.opened_values[1][0] += F::ONE;
    assert!(
        mmcs.verify_batch(&commit, &dims, 0, (&opening).into())
            .is_err(),
        "a tampered row of the short matrix must be rejected"
    );
}

/// Upstream #2580 (first item). The hiding quotient masks cancel only when the chunk count
/// equals the number of evaluations; the count was not checked (patch 0007).
#[test]
fn hiding_quotient_ldes_check_the_chunk_count() {
    let pcs = tx_pcs();
    // Four chunks of 1024 rows (the hiding budget of 133 queries needs at least 330), one
    // flattened extension element of degree 16 per row.
    let ext = q128::EXT_DEGREE;
    let chunks = || {
        TwoAdicMultiplicativeCoset::new(F::GENERATOR, 12)
            .expect("a two-adic coset of 2^12 points")
            .split_domains(4)
            .into_iter()
            .map(move |domain| (domain, RowMajorMatrix::new(vec![F::ONE; 1024 * ext], ext)))
    };

    // Two chunks declared for four evaluations: chunk 1 balances chunk 0 alone and chunks 2
    // and 3 keep unbalanced masks.
    let fewer = <Pcs as UnivariateStarkPcs<TxChallenge, TxChallenger>>::get_quotient_ldes(
        &pcs,
        chunks(),
        2,
    );
    assert!(
        fewer.is_err(),
        "a chunk count below the evaluation count must be an error"
    );

    // Eight chunks declared for four evaluations: chunk 7 has no evaluation.
    let more = catch_unwind(AssertUnwindSafe(|| {
        <Pcs as UnivariateStarkPcs<TxChallenge, TxChallenger>>::get_quotient_ldes(&pcs, chunks(), 8)
    }));
    assert!(
        matches!(more, Ok(Err(_))),
        "a chunk count above the evaluation count must be an error, not a panic"
    );
}

/// Upstreams #2579 and #2580. A grind of `b` bits samples the low `b` bits of one field
/// element; the challenger asserts `2^b < p`. The PCS and FRI verifiers did not check the
/// configured difficulty first, so `b = 31` over KoalaBear (`p < 2^31`) panicked in the verifier
/// (patch 0006).
#[test]
fn fri_verifier_rejects_unsamplable_grinding_without_panicking() {
    let prover = plain_pcs(0);
    let domain =
        <PlainPcs as PcsApi<Challenge, Challenger>>::natural_domain_for_degree(&prover, 16);
    let (commit, data) =
        <PlainPcs as PcsApi<Challenge, Challenger>>::commit(&prover, [(domain, column(32, 2))])
            .expect("commit");

    let perm = default_perm();
    let mut p_challenger = Challenger::new(perm.clone());
    p_challenger.observe(commit.clone());
    let zeta: Challenge = p_challenger.sample_algebra_element();
    let (opened, proof) = <PlainPcs as PcsApi<Challenge, Challenger>>::open(
        &prover,
        vec![(&data, vec![vec![zeta]]).into()],
        &mut p_challenger,
    )
    .expect("open");

    let claims = || {
        vec![
            (
                commit.clone(),
                vec![(domain, vec![(zeta, opened[0][0][0].clone())])],
            )
                .into(),
        ]
    };
    let mut v_challenger = Challenger::new(perm);
    v_challenger.observe(commit.clone());
    let v_zeta: Challenge = v_challenger.sample_algebra_element();
    assert_eq!(v_zeta, zeta);

    assert!(
        <PlainPcs as PcsApi<Challenge, Challenger>>::verify(
            &prover,
            claims(),
            &proof,
            &mut v_challenger.clone()
        )
        .is_ok(),
        "the honest opening verifies"
    );

    let strict = plain_pcs(31);
    let result = catch_unwind(AssertUnwindSafe(|| {
        <PlainPcs as PcsApi<Challenge, Challenger>>::verify(
            &strict,
            claims(),
            &proof,
            &mut v_challenger.clone(),
        )
    }));
    assert!(
        matches!(result, Ok(Err(_))),
        "a 31-bit grinding difficulty must be rejected, not panic"
    );
}

/// Upstream #2574. The verifier rejects a matrix with no claim
/// (`FriError::MatrixWithoutOpeningPoints`); the hiding prover consumed the commitment's
/// single-use masks and produced that unverifiable proof instead of refusing up front (patch
/// 0008).
#[test]
fn hiding_open_refuses_a_matrix_without_points() {
    let pcs = tx_pcs();
    // A trace of 2048 rows on its zero-knowledge extended domain of 4096 points, as the
    // uni-STARK prover commits it.
    let domain = <Pcs as PcsApi<TxChallenge, TxChallenger>>::natural_domain_for_degree(&pcs, 4096);
    let (_commit, data) =
        <Pcs as PcsApi<TxChallenge, TxChallenger>>::commit(&pcs, [(domain, column(4096, 2))])
            .expect("commit");

    let mut challenger = TxChallenger::new(default_perm());
    let result = catch_unwind(AssertUnwindSafe(|| {
        <Pcs as PcsApi<TxChallenge, TxChallenger>>::open(
            &pcs,
            vec![(&data, vec![Vec::<TxChallenge>::new()]).into()],
            &mut challenger,
        )
    }));
    assert!(
        matches!(result, Ok(Err(_))),
        "a matrix opened at no point must be refused before any transcript work"
    );
}

/// The consensus transaction parameters (Q128, D350) and the V1 baseline use single-root Merkle
/// commitments (upstream #2471 is not backported; see `capped_commitment_binds_a_short_matrix`).
const _: () = assert!(q128::PARAMS.cap_height == 0);
const _: () = assert!(ProofParams::V1.cap_height == 0);

/// Guard for the unbackported upstream #2471: every Merkle commitment of a transaction proof
/// (trace, quotient, FRI layers) is a single root, and the transaction MMCSs are built with cap
/// height 0. The epoch side is `kd-epoch/tests/merkle_cap.rs`.
#[test]
fn transaction_commitments_have_cap_height_zero() {
    assert_eq!(q128::PARAMS.cap_height, 0);
    assert_eq!(ProofParams::V1.cap_height, 0);

    // The salted input MMCS and the FRI-layer MMCS exactly as `q128::config` builds them.
    let hash = q128::MerkleHash::new(default_perm());
    let val_mmcs = ValMmcs::new(
        hash.clone(),
        q128::MerkleCompress::new(hash),
        q128::PARAMS.cap_height,
        StdRng::seed_from_u64(1),
    );
    assert_eq!(val_mmcs.cap_height(), 0);
    let (commit, _) = val_mmcs.commit_matrix(column(64, 2));
    assert_eq!(commit.num_roots(), 1);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs);
    let layer = RowMajorMatrix::new(vec![TxChallenge::ONE; 64], 2);
    let (commit, _) = challenge_mmcs.commit_matrix(layer);
    assert_eq!(commit.num_roots(), 1);

    // A real proof of each shape.
    for n_in in [2, 8] {
        let t = kd_circuit::testkit::honest(n_in, 5);
        let bytes = StarkProver::new()
            .insecure_seeded(5)
            .prove_bytes(&t.statement, &t.witness)
            .expect("transaction proof");
        let proof: Q128Proof = kd_circuit::codec::decode_as(&bytes).expect("decode");
        let c = &proof.commitments;
        assert_eq!(c.trace.num_roots(), 1, "{n_in}-input trace commitment");
        assert_eq!(c.quotient_chunks.num_roots(), 1, "{n_in}-input quotient");
        assert!(
            c.random.as_ref().is_none_or(|r| r.num_roots() == 1),
            "{n_in}-input randomization commitment"
        );
        let fri = &proof.opening_proof.1;
        assert!(!fri.commit_phase_commits.is_empty());
        for commit in &fri.commit_phase_commits {
            assert_eq!(commit.num_roots(), 1, "{n_in}-input FRI layer");
        }
    }
}

/// Guard for the unbackported upstream #2438 (`HidingFriPcs` requires hiding MMCSs): the
/// transaction PCS is a `HidingFriPcs` whose input and FRI-layer commitments are both salted
/// Merkle trees with a positive salt length (an unsalted leaf hides nothing).
type SaltedMmcs = MerkleTreeHidingMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    q128::MerkleHash,
    q128::MerkleCompress,
    StdRng,
    2,
    { q128::DIGEST },
    { q128::SALT_ELEMS },
>;
type SaltedPcs =
    HidingFriPcs<F, Dft, SaltedMmcs, ExtensionMmcs<F, TxChallenge, SaltedMmcs>, StdRng>;
const _: fn(Pcs) -> SaltedPcs = |pcs| pcs;
const _: () = assert!(q128::SALT_ELEMS > 0);
