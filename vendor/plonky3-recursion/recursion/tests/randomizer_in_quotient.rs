//! In-circuit verification of a hiding uni-STARK proof whose randomization polynomial is
//! committed in the quotient commitment (`StarkConfig::with_randomizer_in_quotient_commitment`,
//! krado's vendored Plonky3 patch), next to the upstream layout with a separate
//! randomization commitment.
//!
//! The geometry is the one the krado epoch circuit verifies transaction proofs in:
//! KoalaBear with the quintic extension, salted Merkle trees over the width-24 Poseidon1
//! permutation of `Poseidon1Config::KOALA_BEAR_D1_W24` (the Poseidon authors' reference instance:
//! Grain round constants, Cauchy matrix) with 12-element digests and 5-element salts, a rate-12
//! duplex challenger, five random codewords, the D=1 width-24 Poseidon1 circuit table. The AIR is
//! a toy whose quotient has 8 chunks under zero knowledge.

use core::marker::PhantomData;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::DuplexChallenger;
use p3_circuit::CircuitBuilder;
use p3_circuit::ops::poseidon1_perm::{KoalaBearD1Width24, Poseidon1Config};
use p3_circuit::ops::{generate_poseidon1_trace, generate_recompose_trace};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::{QuinticTrinomialExtendable, QuinticTrinomialExtensionField};
use p3_field::{Algebra, BasedVectorSpace, Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::{KOALABEAR_POSEIDON1_RC_24, KoalaBear};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::{MerkleTreeHidingMmcs, MerkleTreeMmcs};
use p3_poseidon1_circuit_air::koalabear_poseidon1_cauchy_mds_24;
use p3_recursion::pcs::fri::{
    FriVerifierParams, HidingFriProofTargets, InputProofTargets, MerkleCapTargets,
    RecExtensionValMmcs, RecValHidingMmcs, Witness,
};
use p3_recursion::pcs::{FriQueryPaths, restore_hiding_fri_query_paths, set_fri_mmcs_private_data};
use p3_recursion::public_inputs::StarkVerifierInputsBuilder;
use p3_recursion::{
    OpeningTranscript, VerificationError, merge_hiding_random_openings, observe_opened_values,
    replay_uni_stark_transcript, verify_p3_uni_proof_circuit,
};
use p3_symmetric::{
    CryptographicPermutation, PaddingFreeSponge, Permutation, TruncatedPermutation,
};
use p3_uni_stark::{Proof, StarkConfig, prove, verify};
use rand::SeedableRng;
use rand::rngs::StdRng;

type F = KoalaBear;
type Challenge = QuinticTrinomialExtensionField<F>;
type Perm = Pi;
const WIDTH: usize = 24;
const RATE: usize = 12;
const DIGEST: usize = 12;
const SALT: usize = 5;
type MerkleHash = PaddingFreeSponge<Perm, WIDTH, RATE, DIGEST>;
type MerkleCompress = TruncatedPermutation<Perm, 2, DIGEST, WIDTH>;
type ValMmcs = MerkleTreeHidingMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    MerkleHash,
    MerkleCompress,
    StdRng,
    2,
    DIGEST,
    SALT,
>;
type PlainMmcs = MerkleTreeMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    MerkleHash,
    MerkleCompress,
    2,
    DIGEST,
>;
type ChallengeMmcs = ExtensionMmcs<F, Challenge, ValMmcs>;
type Pcs = HidingFriPcs<F, Radix2DitParallel<F>, ValMmcs, ChallengeMmcs, StdRng>;
type Challenger = DuplexChallenger<F, Perm, WIDTH, RATE>;
type Config = StarkConfig<Pcs, Challenge, Challenger>;

type RecHidingValMmcs = RecValHidingMmcs<F, DIGEST, SALT, MerkleHash, MerkleCompress, StdRng>;
type InputProof = InputProofTargets<F, Challenge, RecHidingValMmcs>;
type OpeningProof = HidingFriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, DIGEST, RecHidingValMmcs>,
    InputProof,
    Witness<F>,
>;
type Comm = MerkleCapTargets<F, DIGEST>;

const P1: Poseidon1Config = Poseidon1Config::KOALA_BEAR_D1_W24;
const RANDOM_CODEWORDS: usize = 5;
const LOG_BLOWUP: usize = 2;
const LOG_FINAL_POLY_LEN: usize = 2;
const MAX_LOG_ARITY: usize = 2;
const NUM_QUERIES: usize = 4;
/// Trace height: the hiding budget needs `N >= 2 (queries + 5 * 2) = 28`.
const HEIGHT: usize = 32;
const AIR_WIDTH: usize = 6;

/// The width-24 Poseidon1 permutation of the D=1 table (`KOALA_BEAR_D1_W24`), round by round
/// in textbook form: `R_F = 8` full rounds around `R_P = 23` partial rounds, `x^3`, the Grain
/// round constants and the dense Cauchy matrix. The circuit table evaluates the same
/// permutation (in the sparse partial-round form); here it backs the native Merkle trees, the
/// challenger and the in-circuit executor alike.
#[derive(Clone)]
struct Pi {
    mds: [[F; WIDTH]; WIDTH],
}

fn pi() -> Pi {
    Pi {
        mds: koalabear_poseidon1_cauchy_mds_24(),
    }
}

impl<T: Algebra<F> + Copy + Send + Sync> Permutation<[T; WIDTH]> for Pi {
    fn permute_mut(&self, x: &mut [T; WIDTH]) {
        for (round, constants) in KOALABEAR_POSEIDON1_RC_24.iter().enumerate() {
            for (xi, &c) in x.iter_mut().zip(constants) {
                *xi += c;
            }
            if (4..27).contains(&round) {
                x[0] = x[0].cube();
            } else {
                for xi in x.iter_mut() {
                    *xi = xi.cube();
                }
            }
            let y = *x;
            *x = core::array::from_fn(|i| {
                y.iter()
                    .zip(&self.mds[i])
                    .fold(T::ZERO, |acc, (&yj, &m)| acc + yj * m)
            });
        }
    }
}

impl<T: Algebra<F> + Copy + Send + Sync> CryptographicPermutation<[T; WIDTH]> for Pi {}

/// Lifts the base-field permutation to quintic lanes, as the D=1 table expects.
#[derive(Clone)]
struct LiftPermToQuintic<Base, P> {
    perm: P,
    _base: PhantomData<Base>,
}

impl<Base, P> Permutation<[QuinticTrinomialExtensionField<Base>; WIDTH]>
    for LiftPermToQuintic<Base, P>
where
    Base: PrimeCharacteristicRing + QuinticTrinomialExtendable,
    P: Permutation<[Base; WIDTH]>,
{
    fn permute(
        &self,
        input: [QuinticTrinomialExtensionField<Base>; WIDTH],
    ) -> [QuinticTrinomialExtensionField<Base>; WIDTH] {
        let bases: [Base; WIDTH] = core::array::from_fn(|i| {
            <QuinticTrinomialExtensionField<Base> as BasedVectorSpace<Base>>::as_basis_coefficients_slice(&input[i])[0]
        });
        self.perm.permute(bases).map(|x| {
            QuinticTrinomialExtensionField::new([x, Base::ZERO, Base::ZERO, Base::ZERO, Base::ZERO])
        })
    }
}

/// `next[i] = local[i]^3 + local[i + 1 mod W]` on every transition: degree 4 with the selector,
/// so 8 quotient chunks under zero knowledge.
struct CubeChainAir;

impl<T> BaseAir<T> for CubeChainAir {
    fn width(&self) -> usize {
        AIR_WIDTH
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder> Air<AB> for CubeChainAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local: Vec<AB::Expr> = main.current_slice().iter().map(|&v| v.into()).collect();
        let next: Vec<AB::Expr> = main.next_slice().iter().map(|&v| v.into()).collect();
        let mut when_transition = builder.when_transition();
        for i in 0..AIR_WIDTH {
            when_transition.assert_eq(
                next[i].clone(),
                local[i].cube() + local[(i + 1) % AIR_WIDTH].clone(),
            );
        }
    }
}

fn trace() -> RowMajorMatrix<F> {
    let mut values: Vec<F> = (0..AIR_WIDTH as u64).map(|i| F::from_u64(3 + i)).collect();
    for row in 1..HEIGHT {
        let prev = values[(row - 1) * AIR_WIDTH..row * AIR_WIDTH].to_vec();
        values.extend((0..AIR_WIDTH).map(|i| prev[i].cube() + prev[(i + 1) % AIR_WIDTH]));
    }
    RowMajorMatrix::new(values, AIR_WIDTH)
}

const fn fri_params(mmcs: ChallengeMmcs) -> FriParameters<ChallengeMmcs> {
    FriParameters {
        log_blowup: LOG_BLOWUP,
        log_final_poly_len: LOG_FINAL_POLY_LEN,
        max_log_arity: MAX_LOG_ARITY,
        num_queries: NUM_QUERIES,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs,
    }
}

fn hiding_mmcs(seed: u64) -> ValMmcs {
    let perm = pi();
    ValMmcs::new(
        MerkleHash::new(perm.clone()),
        MerkleCompress::new(perm),
        0,
        StdRng::seed_from_u64(seed),
    )
}

fn config(merged: bool, seed: u64) -> Config {
    let val_mmcs = hiding_mmcs(seed);
    let pcs = Pcs::new(
        Radix2DitParallel::default(),
        val_mmcs.clone(),
        fri_params(ChallengeMmcs::new(val_mmcs)),
        RANDOM_CODEWORDS,
        StdRng::seed_from_u64(seed + 1),
    );
    StarkConfig::new(pcs, Challenger::new(pi())).with_randomizer_in_quotient_commitment(merged)
}

fn honest_proof(merged: bool) -> (Config, Proof<Config>) {
    let config = config(merged, 17);
    let proof = prove(&config, &CubeChainAir, trace(), &[]).expect("honest proof");
    verify(&config, &CubeChainAir, &proof, &[]).expect("natively valid");
    assert_eq!(proof.commitments.random.is_some(), !merged);
    (config, proof)
}

fn copy(proof: &Proof<Config>) -> Proof<Config> {
    postcard::from_bytes(&postcard::to_allocvec(proof).unwrap()).unwrap()
}

/// The per-query salted Merkle chains of `proof`, from its own transcript (as the krado
/// leaf circuit restores them).
fn query_paths(config: &Config, proof: &Proof<Config>) -> Vec<FriQueryPaths<F, DIGEST>> {
    let OpeningTranscript {
        mut challenger,
        mut commitments_with_opening_points,
    } = replay_uni_stark_transcript(config, &CubeChainAir, proof, &[], None)
        .expect("the transcript replays");
    merge_hiding_random_openings::<Config>(
        &mut commitments_with_opening_points,
        &proof.opening_proof.0,
    )
    .expect("random openings cover every claim");
    observe_opened_values::<Config>(&mut challenger, &commitments_with_opening_points, 0);
    let claims: Vec<_> = commitments_with_opening_points
        .iter()
        .cloned()
        .map(Into::into)
        .collect();
    let hiding = hiding_mmcs(0);
    let perm = pi();
    let tree = PlainMmcs::new(MerkleHash::new(perm.clone()), MerkleCompress::new(perm), 0);
    restore_hiding_fri_query_paths(
        &fri_params(ChallengeMmcs::new(hiding.clone())),
        &hiding,
        &tree,
        &tree,
        &proof.opening_proof.1,
        &mut challenger,
        &claims,
    )
    .expect("an honest proof's paths restore")
}

/// Builds the verifier circuit for `proof`'s shape under `config` and runs it on `proof` with
/// the Merkle witnesses `paths`.
fn run_circuit(
    config: &Config,
    proof: &Proof<Config>,
    paths: &[FriQueryPaths<F, DIGEST>],
) -> Result<(), VerificationError> {
    let mut cb = CircuitBuilder::<Challenge>::new();
    cb.enable_poseidon1_perm_base_width_24::<KoalaBearD1Width24, _>(
        generate_poseidon1_trace::<Challenge, KoalaBearD1Width24>,
        LiftPermToQuintic::<F, Perm> {
            perm: pi(),
            _base: PhantomData,
        },
    );
    cb.enable_recompose::<F>(generate_recompose_trace::<F, Challenge>);
    cb.set_recompose_coeff_ctl_for_decompose_links(true);
    let inputs =
        StarkVerifierInputsBuilder::<Config, Comm, OpeningProof>::allocate(&mut cb, proof, None, 0);
    let fri = FriVerifierParams::with_mmcs(
        LOG_BLOWUP,
        LOG_FINAL_POLY_LEN,
        MAX_LOG_ARITY,
        0,
        0,
        NUM_QUERIES,
        P1,
    );
    let ops = verify_p3_uni_proof_circuit::<
        CubeChainAir,
        Config,
        Comm,
        InputProof,
        OpeningProof,
        _,
        WIDTH,
        RATE,
    >(
        config,
        &CubeChainAir,
        &mut cb,
        &inputs.proof_targets,
        &inputs.air_public_targets,
        &None,
        &fri,
        P1,
    )?;
    let circuit = cb.build()?;
    let mut runner = circuit.runner();
    let (public, private) = inputs.pack_values(&[], proof, &None);
    runner
        .set_public_inputs(&public)
        .map_err(VerificationError::Circuit)?;
    runner
        .set_private_inputs(&private)
        .map_err(VerificationError::Circuit)?;
    set_fri_mmcs_private_data::<F, Challenge, DIGEST>(&mut runner, &ops, paths, P1)
        .map_err(|e| VerificationError::InvalidProofShape(e.to_string()))?;
    runner.run().map_err(VerificationError::Circuit)?;
    Ok(())
}

#[test]
fn honest_hiding_proofs_verify_in_circuit_in_both_layouts() {
    for merged in [false, true] {
        let (config, proof) = honest_proof(merged);
        let paths = query_paths(&config, &proof);
        run_circuit(&config, &proof, &paths).unwrap_or_else(|e| panic!("merged = {merged}: {e:?}"));
    }
}

#[test]
fn a_merged_proof_is_refused_under_the_separate_layout_and_back() {
    for merged in [false, true] {
        let (_, proof) = honest_proof(merged);
        let other = config(!merged, 17);
        assert!(replay_uni_stark_transcript(&other, &CubeChainAir, &proof, &[], None).is_err());
        let paths = query_paths(&config(merged, 17), &proof);
        assert!(
            run_circuit(&other, &proof, &paths).is_err(),
            "merged = {merged}"
        );
    }
}

#[test]
fn tampered_merged_proofs_are_rejected_in_circuit() {
    let (config, proof) = honest_proof(true);
    // Genuine Merkle witnesses of the honest proof: the circuit, not the witness restoration,
    // has to reject each tampered statement.
    let paths = query_paths(&config, &proof);
    type Tamper = fn(&mut Proof<Config>);
    let tampers: [(&str, Tamper); 7] = [
        ("opened randomization value", |p| {
            p.opened_values.random.as_mut().unwrap()[0] += Challenge::ONE;
        }),
        ("opened quotient chunk", |p| {
            p.opened_values.quotient_chunks[7][4] += Challenge::ONE;
        }),
        (
            "hidden random-codeword opening of the randomization matrix",
            |p| {
                p.opening_proof.0[1][8][0][2] += Challenge::ONE;
            },
        ),
        ("queried randomization row", |p| {
            p.opening_proof.1.input_openings[1].opened_values[0][8][0] += F::ONE;
        }),
        ("queried randomization row (random codeword column)", |p| {
            p.opening_proof.1.input_openings[1].opened_values[1][8][9] += F::ONE;
        }),
        ("randomization leaf salt", |p| {
            p.opening_proof.1.input_openings[1].opening_proof.0[2][8][4] += F::ONE;
        }),
        ("quotient commitment", |p| {
            let mut roots = p.commitments.quotient_chunks.clone().into_roots();
            roots[0][0] += F::ONE;
            p.commitments.quotient_chunks = roots.into();
        }),
    ];
    for (name, tamper) in tampers {
        let mut bad = copy(&proof);
        tamper(&mut bad);
        assert!(
            verify(&config, &CubeChainAir, &bad, &[]).is_err(),
            "natively accepted: {name}"
        );
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_circuit(&config, &bad, &paths)
        }));
        assert!(!matches!(result, Ok(Ok(()))), "accepted in circuit: {name}");
    }
}

/// `p3-batch-stark` ignores the option, so the batch-STARK verification and replay paths refuse
/// a zero-knowledge configuration that sets it instead of assuming a layout its proofs lack.
#[test]
fn batch_stark_paths_refuse_the_randomizer_in_quotient_option() {
    use p3_recursion::verifier::check_batch_randomization_layout;
    assert!(check_batch_randomization_layout(&config(false, 17)).is_ok());
    assert!(matches!(
        check_batch_randomization_layout(&config(true, 17)),
        Err(VerificationError::InvalidProofShape(_))
    ));
}
