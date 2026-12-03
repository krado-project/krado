//! The zero-knowledge randomization polynomial committed in the quotient commitment
//! (`StarkConfig::with_randomizer_in_quotient_commitment`).
//!
//! The geometry is a hiding configuration of the kind the krado transaction circuit uses:
//! KoalaBear with the quintic extension, salted Merkle commitments over the width-24 Poseidon2
//! permutation with 12-element digests and 5-element salts, a rate-12 duplex challenger and
//! five random codewords. The AIR is a toy: 73 columns, one degree-4 transition constraint per
//! column, so the quotient has 8 chunks under zero knowledge, as in that circuit.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField64};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_koala_bear::{KoalaBear, Poseidon2KoalaBear, default_koalabear_poseidon2_24};
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{Proof, RandomizationLayout, StarkConfig, StarkGenericConfig, prove, verify};
use rand::SeedableRng;
use rand::rngs::StdRng;

type Val = KoalaBear;
type Challenge = QuinticTrinomialExtensionField<Val>;
type Perm = Poseidon2KoalaBear<24>;
type MyHash = PaddingFreeSponge<Perm, 24, 12, 12>;
type MyCompress = TruncatedPermutation<Perm, 2, 12, 24>;
type ValMmcs = MerkleTreeHidingMmcs<
    <Val as Field>::Packing,
    <Val as Field>::Packing,
    MyHash,
    MyCompress,
    StdRng,
    2,
    12,
    5,
>;
type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;
type Dft = Radix2DitParallel<Val>;
type Pcs = HidingFriPcs<Val, Dft, ValMmcs, ChallengeMmcs, StdRng>;
type Challenger = DuplexChallenger<Val, Perm, 24, 12>;
type MyConfig = StarkConfig<Pcs, Challenge, Challenger>;

const WIDTH: usize = 73;
const RANDOM_CODEWORDS: usize = 5;
const EXT: usize = <Challenge as BasedVectorSpace<Val>>::DIMENSION;

/// `next[i] = local[i]^3 + local[i + 1 mod W]` on every transition: degree 4 with the selector.
struct CubeChainAir;

impl<F> BaseAir<F> for CubeChainAir {
    fn width(&self) -> usize {
        WIDTH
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
        for i in 0..WIDTH {
            when_transition.assert_eq(
                next[i].clone(),
                local[i].cube() + local[(i + 1) % WIDTH].clone(),
            );
        }
    }
}

fn trace(height: usize, start: u64) -> RowMajorMatrix<Val> {
    let mut values = Vec::with_capacity(height * WIDTH);
    values.extend((0..WIDTH as u64).map(|i| Val::from_u64(start + i)));
    for row in 1..height {
        let prev = &values[(row - 1) * WIDTH..row * WIDTH];
        let next: Vec<Val> = (0..WIDTH)
            .map(|i| prev[i].cube() + prev[(i + 1) % WIDTH])
            .collect();
        values.extend(next);
    }
    RowMajorMatrix::new(values, WIDTH)
}

/// FRI shape of one test configuration.
#[derive(Clone, Copy)]
struct Shape {
    log_blowup: usize,
    num_queries: usize,
    query_pow_bits: usize,
    max_log_arity: usize,
    log_final_poly_len: usize,
}

/// The krado parameters (`ProofParams::V1`) without query grinding, which changes no
/// proof size and only costs time.
const V1_2_2: Shape = Shape {
    log_blowup: 3,
    num_queries: 132,
    query_pow_bits: 0,
    max_log_arity: 3,
    log_final_poly_len: 8,
};
const V1_8_2: Shape = Shape {
    log_final_poly_len: 9,
    ..V1_2_2
};
/// A small shape for the many-proof tests (the hiding budget needs `N >= 2 (q + 5 * 2)`).
const SMALL: Shape = Shape {
    log_blowup: 1,
    num_queries: 10,
    query_pow_bits: 0,
    max_log_arity: 1,
    log_final_poly_len: 0,
};

fn config(shape: Shape, merged: bool, seed: u64) -> MyConfig {
    let perm = default_koalabear_poseidon2_24();
    let val_mmcs = ValMmcs::new(
        MyHash::new(perm.clone()),
        MyCompress::new(perm.clone()),
        0,
        StdRng::seed_from_u64(seed),
    );
    let fri = FriParameters {
        log_blowup: shape.log_blowup,
        log_final_poly_len: shape.log_final_poly_len,
        max_log_arity: shape.max_log_arity,
        num_queries: shape.num_queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: shape.query_pow_bits,
        mmcs: ChallengeMmcs::new(val_mmcs.clone()),
    };
    let pcs = Pcs::new(
        Dft::default(),
        val_mmcs,
        fri,
        RANDOM_CODEWORDS,
        StdRng::seed_from_u64(seed ^ 0x5eed),
    );
    StarkConfig::new(pcs, Challenger::new(perm)).with_randomizer_in_quotient_commitment(merged)
}

fn encode(proof: &Proof<MyConfig>) -> Vec<u8> {
    postcard::to_allocvec(proof).expect("proofs serialize")
}

fn decode(bytes: &[u8]) -> Proof<MyConfig> {
    postcard::from_bytes(bytes).expect("own encoding decodes")
}

fn prove_with(shape: Shape, merged: bool, height: usize, seed: u64) -> (MyConfig, Vec<u8>) {
    let config = config(shape, merged, seed);
    let proof = prove(&config, &CubeChainAir, trace(height, 3), &[]).expect("honest proof");
    let bytes = encode(&proof);
    (config, bytes)
}

fn verifies(config: &MyConfig, proof: &Proof<MyConfig>) -> bool {
    verify(config, &CubeChainAir, proof, &[]).is_ok()
}

#[test]
fn layout_follows_the_configuration() {
    assert_eq!(
        RandomizationLayout::of(&config(SMALL, false, 1)),
        RandomizationLayout::Separate
    );
    assert_eq!(
        RandomizationLayout::of(&config(SMALL, true, 1)),
        RandomizationLayout::InQuotient
    );
    assert!(!config(SMALL, false, 1).randomizer_in_quotient_commitment());
    assert_eq!(RandomizationLayout::InQuotient.quotient_matrices(8), 9);
    assert_eq!(RandomizationLayout::Separate.quotient_matrices(8), 8);
}

#[test]
fn honest_proofs_verify_in_both_layouts() {
    for merged in [false, true] {
        let (config, bytes) = prove_with(SMALL, merged, 64, 7);
        let proof = decode(&bytes);
        assert_eq!(proof.commitments.random.is_some(), !merged);
        assert_eq!(proof.opened_values.random.as_ref().map(Vec::len), Some(EXT));
        assert_eq!(proof.opened_values.quotient_chunks.len(), 8);
        // Hidden random-codeword openings: one round per commitment, one entry per matrix.
        let rounds = &proof.opening_proof.0;
        if merged {
            assert_eq!(rounds.len(), 2);
            assert_eq!(rounds[1].len(), 9);
        } else {
            assert_eq!(rounds.len(), 3);
            assert_eq!(rounds[0].len(), 1);
            assert_eq!(rounds[2].len(), 8);
        }
        // Every query opens one batch per commitment.
        let inputs = &proof.opening_proof.1.input_openings;
        assert_eq!(inputs.len(), rounds.len());
        if merged {
            // The randomization row (5 + 5 columns) closes every quotient leaf.
            for row in &inputs[1].opened_values {
                assert_eq!(row.len(), 9);
                assert_eq!(row[8].len(), EXT + RANDOM_CODEWORDS);
            }
        }
        assert!(verifies(&config, &proof), "merged = {merged}");
    }
}

#[test]
fn a_proof_verifies_only_under_its_own_layout() {
    for merged in [false, true] {
        let (_, bytes) = prove_with(SMALL, merged, 64, 9);
        let other = config(SMALL, !merged, 9);
        assert!(!verifies(&other, &decode(&bytes)), "merged = {merged}");
    }
}

#[test]
fn tampered_merged_proofs_are_rejected() {
    let (config, bytes) = prove_with(SMALL, true, 64, 11);
    assert!(verifies(&config, &decode(&bytes)));
    let (_, other_bytes) = prove_with(SMALL, true, 64, 12);
    let other = decode(&other_bytes);
    let (_, separate_bytes) = prove_with(SMALL, false, 64, 11);
    let separate = decode(&separate_bytes);

    type Tamper = Box<dyn Fn(&mut Proof<MyConfig>)>;
    let one = Challenge::ONE;
    let tampers: Vec<(&str, Tamper)> = vec![
        (
            "opened randomization value",
            Box::new(move |p| p.opened_values.random.as_mut().unwrap()[0] += one),
        ),
        (
            "last opened randomization value",
            Box::new(move |p| p.opened_values.random.as_mut().unwrap()[EXT - 1] += one),
        ),
        (
            "opened quotient chunk",
            Box::new(move |p| p.opened_values.quotient_chunks[7][2] += one),
        ),
        (
            "opened trace value",
            Box::new(move |p| p.opened_values.trace_local[40] += one),
        ),
        (
            "randomization openings swapped with a quotient chunk",
            Box::new(|p| {
                let random = p.opened_values.random.take().unwrap();
                let chunk = core::mem::replace(&mut p.opened_values.quotient_chunks[0], random);
                p.opened_values.random = Some(chunk);
            }),
        ),
        (
            "hidden random-codeword opening of the randomization matrix",
            Box::new(move |p| p.opening_proof.0[1][8][0][0] += one),
        ),
        (
            "hidden random-codeword opening of a quotient chunk",
            Box::new(move |p| p.opening_proof.0[1][3][0][RANDOM_CODEWORDS - 1] += one),
        ),
        (
            "queried randomization row value",
            Box::new(|p| p.opening_proof.1.input_openings[1].opened_values[0][8][0] += Val::ONE),
        ),
        (
            "queried randomization row value (random codeword column)",
            Box::new(|p| {
                p.opening_proof.1.input_openings[1].opened_values[3][8][EXT] += Val::ONE;
            }),
        ),
        (
            "queried quotient row value",
            Box::new(|p| p.opening_proof.1.input_openings[1].opened_values[5][2][1] += Val::ONE),
        ),
        (
            "queried randomization row dropped",
            Box::new(|p| {
                p.opening_proof.1.input_openings[1].opened_values[0].pop();
            }),
        ),
        (
            "randomization leaf salt",
            Box::new(|p| p.opening_proof.1.input_openings[1].opening_proof.0[0][8][0] += Val::ONE),
        ),
        (
            "quotient leaf salt",
            Box::new(|p| p.opening_proof.1.input_openings[1].opening_proof.0[2][0][4] += Val::ONE),
        ),
        (
            "Merkle sibling of the merged tree",
            Box::new(|p| {
                p.opening_proof.1.input_openings[1]
                    .opening_proof
                    .1
                    .sibling_hashes[0][0] += Val::ONE;
            }),
        ),
        (
            "last Merkle sibling of the merged tree",
            Box::new(|p| {
                let s = &mut p.opening_proof.1.input_openings[1]
                    .opening_proof
                    .1
                    .sibling_hashes;
                let last = s.len() - 1;
                s[last][11] += Val::ONE;
            }),
        ),
        (
            "Merkle sibling of the trace tree",
            Box::new(|p| {
                p.opening_proof.1.input_openings[0]
                    .opening_proof
                    .1
                    .sibling_hashes[1][3] += Val::ONE;
            }),
        ),
        (
            "quotient commitment of another proof",
            Box::new(move |p| {
                p.commitments.quotient_chunks = other.commitments.quotient_chunks.clone();
            }),
        ),
        (
            "quotient commitment replaced by the trace commitment",
            Box::new(|p| p.commitments.quotient_chunks = p.commitments.trace.clone()),
        ),
        (
            "a separate randomization commitment added",
            Box::new(move |p| p.commitments.random = separate.commitments.random.clone()),
        ),
        (
            "a separate randomization opening round added",
            Box::new(|p| {
                let round = p.opening_proof.0[1][8].clone();
                p.opening_proof.0.insert(0, vec![round]);
            }),
        ),
        (
            "randomization opening removed",
            Box::new(|p| p.opened_values.random = None),
        ),
    ];
    for (name, tamper) in tampers {
        let mut proof = decode(&bytes);
        tamper(&mut proof);
        assert!(!verifies(&config, &proof), "accepted: {name}");
    }
}

#[test]
fn opened_randomization_values_look_uniform() {
    // Statistical smoke test of the zero-knowledge masking, not a proof of it. Across fresh
    // proofs of one fixed witness, the randomization polynomial's evaluations at `zeta` and at
    // the queried rows must be fresh, roughly uniform field elements in both layouts.
    const PROOFS: u64 = 24;
    let p = Val::ORDER_U64 as f64;
    for merged in [false, true] {
        let mut at_zeta = Vec::new();
        let mut at_queries = Vec::new();
        for seed in 0..PROOFS {
            let (_, bytes) = prove_with(SMALL, merged, 64, 1000 + seed);
            let proof = decode(&bytes);
            for v in proof.opened_values.random.as_ref().unwrap() {
                let coefficients: &[Val] = v.as_basis_coefficients_slice();
                at_zeta.extend(coefficients.iter().map(|c| c.as_canonical_u64()));
            }
            let (round, matrix) = if merged { (1, 8) } else { (0, 0) };
            for row in &proof.opening_proof.1.input_openings[round].opened_values {
                at_queries.extend(row[matrix].iter().map(|c| c.as_canonical_u64()));
            }
        }
        for (name, samples) in [("zeta", &at_zeta), ("queries", &at_queries)] {
            let n = samples.len() as f64;
            let mean = samples.iter().map(|&x| x as f64 / p).sum::<f64>() / n;
            // Uniform on [0, 1): mean 1/2, standard deviation of the mean sqrt(1/12n).
            let sigma = (1.0 / (12.0 * n)).sqrt();
            assert!(
                (mean - 0.5).abs() < 6.0 * sigma,
                "merged = {merged}, {name}: mean {mean} over {n} samples"
            );
            // Each of the low 8 bits is balanced.
            for bit in 0..8 {
                let ones = samples.iter().filter(|&&x| (x >> bit) & 1 == 1).count() as f64;
                let dev = (ones - n / 2.0).abs() / (n / 4.0).sqrt();
                assert!(dev < 6.0, "merged = {merged}, {name}: bit {bit} {ones}/{n}");
            }
            let mut distinct = samples.clone();
            distinct.sort_unstable();
            distinct.dedup();
            // A query index drawn twice in one proof repeats its row (~2 % of the samples).
            assert!(
                distinct.len() as f64 > 0.95 * n,
                "merged = {merged}, {name}: repeated values"
            );
        }
        assert_eq!(at_zeta.len(), (PROOFS as usize) * EXT * EXT);
    }
}

#[test]
fn merged_layout_shrinks_the_proof() {
    // Trace heights of the transaction circuit's two shapes (N = 512 and 2048).
    for (label, shape, height) in [("2->2", V1_2_2, 512), ("8->2", V1_8_2, 2048)] {
        let mut sizes = [0usize; 2];
        for (i, merged) in [false, true].into_iter().enumerate() {
            const RUNS: u64 = 4;
            let mut total = 0;
            for seed in 0..RUNS {
                let (config, bytes) = prove_with(shape, merged, height, 50 + seed);
                assert!(verifies(&config, &decode(&bytes)));
                total += bytes.len();
            }
            sizes[i] = total / RUNS as usize;
        }
        let saving = 100.0 * (sizes[0] - sizes[1]) as f64 / sizes[0] as f64;
        println!(
            "{label}: {WIDTH} columns, N = {height}: separate {} bytes, merged {} bytes, -{saving:.2} %",
            sizes[0], sizes[1]
        );
        assert!(sizes[1] < sizes[0]);
    }
}

/// A zero-knowledge PCS that keeps the trait's default `get_opt_randomization_poly_ldes`
/// (`None`); everything else is the hiding PCS's.
#[derive(Clone)]
struct NoRandomLdes(Pcs);

type Inner = Pcs;
type Domain = <Inner as p3_commit::Pcs<Challenge, Challenger>>::Domain;
type InnerData = <Inner as p3_commit::Pcs<Challenge, Challenger>>::ProverData;

impl p3_commit::Pcs<Challenge, Challenger> for NoRandomLdes {
    type Domain = Domain;
    type Commitment = <Inner as p3_commit::Pcs<Challenge, Challenger>>::Commitment;
    type ProverData = InnerData;
    type Proof = <Inner as p3_commit::Pcs<Challenge, Challenger>>::Proof;
    type Error = <Inner as p3_commit::Pcs<Challenge, Challenger>>::Error;
    type ProverError = <Inner as p3_commit::Pcs<Challenge, Challenger>>::ProverError;

    fn natural_domain_for_degree(&self, degree: usize) -> Domain {
        p3_commit::Pcs::<Challenge, Challenger>::natural_domain_for_degree(&self.0, degree)
    }

    fn commit(
        &self,
        evaluations: impl IntoIterator<Item = (Domain, RowMajorMatrix<Val>)>,
    ) -> Result<(Self::Commitment, InnerData), Self::ProverError> {
        p3_commit::Pcs::<Challenge, Challenger>::commit(&self.0, evaluations)
    }

    fn open(
        &self,
        rounds: Vec<p3_commit::OpeningRequest<'_, InnerData, Challenge>>,
        challenger: &mut Challenger,
    ) -> Result<(p3_commit::OpenedValues<Challenge>, Self::Proof), Self::ProverError> {
        p3_commit::Pcs::<Challenge, Challenger>::open(&self.0, rounds, challenger)
    }

    fn verify(
        &self,
        rounds: Vec<p3_commit::CommitmentOpening<Challenge, Self::Commitment, Domain>>,
        proof: &Self::Proof,
        challenger: &mut Challenger,
    ) -> Result<(), Self::Error> {
        p3_commit::Pcs::<Challenge, Challenger>::verify(&self.0, rounds, proof, challenger)
    }
}

impl p3_commit::UnivariateStarkPcs<Challenge, Challenger> for NoRandomLdes {
    type EvaluationsOnDomain<'a> =
        <Inner as p3_commit::UnivariateStarkPcs<Challenge, Challenger>>::EvaluationsOnDomain<'a>;
    const ZK: bool = true;

    fn log_max_trace_height(&self) -> usize {
        p3_commit::UnivariateStarkPcs::<Challenge, Challenger>::log_max_trace_height(&self.0)
    }

    fn log_min_trace_height(&self) -> usize {
        p3_commit::UnivariateStarkPcs::<Challenge, Challenger>::log_min_trace_height(&self.0)
    }

    fn commit_preprocessing(
        &self,
        evaluations: impl IntoIterator<Item = (Domain, RowMajorMatrix<Val>)>,
    ) -> Result<(Self::Commitment, InnerData), Self::ProverError> {
        p3_commit::UnivariateStarkPcs::<Challenge, Challenger>::commit_preprocessing(
            &self.0,
            evaluations,
        )
    }

    fn get_quotient_ldes(
        &self,
        evaluations: impl IntoIterator<Item = (Domain, RowMajorMatrix<Val>)>,
        num_chunks: usize,
    ) -> Result<Vec<RowMajorMatrix<Val>>, Self::ProverError> {
        p3_commit::UnivariateStarkPcs::<Challenge, Challenger>::get_quotient_ldes(
            &self.0,
            evaluations,
            num_chunks,
        )
    }

    fn commit_ldes(
        &self,
        ldes: Vec<RowMajorMatrix<Val>>,
    ) -> Result<(Self::Commitment, InnerData), Self::ProverError> {
        p3_commit::UnivariateStarkPcs::<Challenge, Challenger>::commit_ldes(&self.0, ldes)
    }

    fn get_evaluations_on_domain<'a>(
        &self,
        prover_data: &'a InnerData,
        idx: usize,
        domain: Domain,
    ) -> Self::EvaluationsOnDomain<'a> {
        p3_commit::UnivariateStarkPcs::<Challenge, Challenger>::get_evaluations_on_domain(
            &self.0,
            prover_data,
            idx,
            domain,
        )
    }

    fn get_evaluations_on_domain_no_random<'a>(
        &self,
        prover_data: &'a InnerData,
        idx: usize,
        domain: Domain,
    ) -> Self::EvaluationsOnDomain<'a> {
        p3_commit::UnivariateStarkPcs::<Challenge, Challenger>::get_evaluations_on_domain_no_random(
            &self.0,
            prover_data,
            idx,
            domain,
        )
    }

    fn open_with_preprocessing(
        &self,
        rounds: Vec<p3_commit::OpeningRequest<'_, InnerData, Challenge>>,
        challenger: &mut Challenger,
        preprocessed: Option<usize>,
    ) -> Result<(p3_commit::OpenedValues<Challenge>, Self::Proof), Self::ProverError> {
        p3_commit::UnivariateStarkPcs::<Challenge, Challenger>::open_with_preprocessing(
            &self.0,
            rounds,
            challenger,
            preprocessed,
        )
    }

    fn verify_with_preprocessing(
        &self,
        rounds: Vec<p3_commit::CommitmentOpening<Challenge, Self::Commitment, Domain>>,
        proof: &Self::Proof,
        challenger: &mut Challenger,
        preprocessed: Option<usize>,
    ) -> Result<(), Self::Error> {
        p3_commit::UnivariateStarkPcs::<Challenge, Challenger>::verify_with_preprocessing(
            &self.0,
            rounds,
            proof,
            challenger,
            preprocessed,
        )
    }

    fn get_opt_randomization_poly_commitment(
        &self,
        domains: impl IntoIterator<Item = Domain>,
    ) -> Result<Option<(Self::Commitment, InnerData)>, Self::ProverError> {
        p3_commit::UnivariateStarkPcs::<Challenge, Challenger>::get_opt_randomization_poly_commitment(
            &self.0, domains,
        )
    }

    fn build_periodic_lde_table(
        &self,
        periodic_cols: &[Vec<Val>],
        trace_domain: Domain,
        quotient_domain: Domain,
    ) -> p3_commit::PeriodicLdeTable<Val> {
        p3_commit::UnivariateStarkPcs::<Challenge, Challenger>::build_periodic_lde_table(
            &self.0,
            periodic_cols,
            trace_domain,
            quotient_domain,
        )
    }
}

/// Review finding: a zero-knowledge PCS without randomization LDEs makes the merged-layout
/// prover return an error instead of panicking; the separate layout still proves.
#[test]
fn missing_randomization_ldes_are_a_proving_error() {
    let perm = default_koalabear_poseidon2_24();
    let wrapped = |merged: bool| {
        StarkConfig::new(
            NoRandomLdes(config(SMALL, merged, 21).pcs().clone()),
            Challenger::new(perm.clone()),
        )
        .with_randomizer_in_quotient_commitment(merged)
    };
    let separate = wrapped(false);
    let proof = prove(&separate, &CubeChainAir, trace(64, 3), &[]).expect("separate layout");
    assert!(verify(&separate, &CubeChainAir, &proof, &[]).is_ok());
    let merged = wrapped(true);
    assert!(matches!(
        prove(&merged, &CubeChainAir, trace(64, 3), &[]),
        Err(p3_uni_stark::ProvingError::MissingRandomizationLdes { .. })
    ));
}
