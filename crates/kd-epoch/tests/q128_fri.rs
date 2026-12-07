//! In-circuit verification of Q128 FRI openings (pq128 §2.3): the FRI/PCS verifier of a
//! degree-16 circuit checks every MMCS opening (input batches and commit-phase rounds) under the
//! rate-squeeze Merkle hasher (`kd_circuit::q128::{MerkleHash, MerkleCompress}`, rate 11,
//! 13-element digests) on the compact D=1 width-24 Poseidon1 table
//! (`p3_recursion::pcs::verify_fri_circuit_with_geometry`, `MmcsHashGeometry::RateSqueeze`).
//!
//! Both Q128 PCSs: the hiding transaction PCS (`kd_circuit::q128::Pcs`, 9 salts, 16 random
//! codewords) and the non-hiding node PCS (`TwoAdicFriPcs` over `MerkleTreeMmcs<…, 2, 13>`).
//! Every case commits and opens natively, verifies natively, then verifies the same opening in
//! the circuit; the FRI challenges and query indices are public inputs (the indices are
//! decomposed with `decompose_to_bits`, as the in-circuit challenger does), the Merkle siblings
//! are the circuit's private inputs.

#![allow(clippy::unwrap_used)]

use kd_circuit::q128::{
    self, Challenge, ChallengeMmcs, DIGEST, MerkleCompress, MerkleHash, Perm, RANDOM_CODEWORDS,
    SALT_ELEMS, ValMmcs,
};
use p3_challenger::{CanObserve, FieldChallenger};
use p3_circuit::ops::poseidon1_perm::KoalaBearD1Width24;
use p3_circuit::ops::{Poseidon1Config, generate_poseidon1_trace, generate_recompose_trace};
use p3_circuit::tables::Traces;
use p3_circuit::{Circuit, CircuitBuilder, NpoTypeId};
use p3_circuit_prover::batch_stark_prover::{poseidon1_air_builders_d16, recompose_air_builders};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProver, ConstraintProfile, Poseidon1Preprocessor, RecomposePreprocessor, TablePacking,
};
use p3_commit::{CommitmentOpening, ExtensionMmcs, OpenedValues, Pcs};
use p3_dft::Radix2DitParallel;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, PcsShape, TwoAdicFriPcs};
use p3_koala_bear::KoalaBear as F;
use p3_matrix::dense::RowMajorMatrix;
use p3_merkle_tree::{MerkleCap, MerkleTreeMmcs};
use p3_recursion::pcs::fri::{
    FriProofTargets, InputProofTargets, MerkleCapTargets, RecExtensionValMmcs, RecValHidingMmcs,
    RecValMmcs, Witness,
};
use p3_recursion::pcs::rate_squeeze::{MmcsHashGeometry, rate_squeeze_fri_private_values};
use p3_recursion::pcs::{
    FriQueryLayout, FriQueryPaths, MmcsProofTargets, replay_fri_query_layout,
    restore_fri_query_paths, restore_hiding_fri_query_paths, verify_fri_circuit_with_geometry,
};
use p3_recursion::{
    ObservableCommitment, Recursive, RecursiveExtensionMmcs, RecursiveMmcs, Target,
};
use p3_symmetric::Permutation;
use p3_uni_stark::StarkConfig;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

const CFG: Poseidon1Config = Poseidon1Config::KOALA_BEAR_D1_W24;
const D: usize = 16;

type Chal = q128::Challenger;
type Domain = TwoAdicMultiplicativeCoset<F>;
type Cap = MerkleCap<F, [F; DIGEST]>;
type Claims = Vec<CommitmentOpening<Challenge, Cap, Domain>>;
/// The non-hiding Q128 node MMCS and PCS.
type PlainMmcs = MerkleTreeMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    MerkleHash,
    MerkleCompress,
    2,
    DIGEST,
>;
type PlainExt = ExtensionMmcs<F, Challenge, PlainMmcs>;
type PlainPcs = TwoAdicFriPcs<F, Radix2DitParallel<F>, PlainMmcs, PlainExt>;
type RecPlain = RecValMmcs<F, DIGEST, MerkleHash, MerkleCompress>;
type RecHiding = RecValHidingMmcs<F, DIGEST, SALT_ELEMS, MerkleHash, MerkleCompress, StdRng>;
type RecExt<I> = RecExtensionValMmcs<F, Challenge, DIGEST, I>;
type FriT<I> =
    FriProofTargets<F, Challenge, RecExt<I>, InputProofTargets<F, Challenge, I>, Witness<F>>;
type NativeFri<I> = <FriT<I> as Recursive<Challenge>>::Input;
type CapT = MerkleCapTargets<F, DIGEST>;
type ProveConfig = StarkConfig<PlainPcs, Challenge, Chal>;

fn perm() -> Perm {
    kd_crypto::poseidon::new_permutation()
}

/// π lifted to degree-16 lanes (constant coefficient only), as the D=1 table expects.
#[derive(Clone)]
struct Lift(Perm);

impl Permutation<[Challenge; 24]> for Lift {
    fn permute(&self, input: [Challenge; 24]) -> [Challenge; 24] {
        let base: [F; 24] =
            input.map(|x| <Challenge as BasedVectorSpace<F>>::as_basis_coefficients_slice(&x)[0]);
        self.0.permute(base).map(Challenge::from)
    }
}

fn builder() -> CircuitBuilder<Challenge> {
    let mut cb = CircuitBuilder::<Challenge>::new();
    cb.enable_poseidon1_perm_base_width_24::<KoalaBearD1Width24, _>(
        generate_poseidon1_trace::<Challenge, KoalaBearD1Width24>,
        Lift(perm()),
    );
    cb.enable_recompose::<F>(generate_recompose_trace::<F, Challenge>);
    cb
}

fn plain_mmcs() -> PlainMmcs {
    let hash = MerkleHash::new(perm());
    PlainMmcs::new(hash.clone(), MerkleCompress::new(hash), 0)
}

fn hiding_mmcs(seed: u64) -> ValMmcs {
    let hash = MerkleHash::new(perm());
    ValMmcs::new(
        hash.clone(),
        MerkleCompress::new(hash),
        0,
        StdRng::seed_from_u64(seed),
    )
}

/// FRI parameters: arity up to 8 as in Q128, no grinding (the circuit does not check it).
fn fri<M>(mmcs: M, log_blowup: usize, log_final: usize, queries: usize) -> FriParameters<M> {
    FriParameters {
        log_blowup,
        log_final_poly_len: log_final,
        max_log_arity: 3,
        num_queries: queries,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs,
    }
}

/// One committed round: matrices `(log2 rows, width)` opened at `points` points each.
struct Round {
    mats: &'static [(usize, usize)],
    points: usize,
}

/// Commits `rounds`, opens them at out-of-domain points and verifies natively. Returns the
/// claims, the proof and the verifier challenger in its state before the PCS verification.
/// `hiding`: the hiding PCS commits `2^lh` rows on a domain of `2^(lh + 1)` points.
fn commit_open<P>(pcs: &P, rounds: &[Round], hiding: bool, seed: u64) -> (Claims, P::Proof, Chal)
where
    P: Pcs<Challenge, Chal, Domain = Domain, Commitment = Cap>,
    P::ProverError: core::fmt::Debug,
    P::Error: core::fmt::Debug,
{
    let mut rng = StdRng::seed_from_u64(seed);
    let mut prover = Chal::new(perm());
    let mut committed = Vec::new();
    for round in rounds {
        let evals: Vec<(Domain, RowMajorMatrix<F>)> = round
            .mats
            .iter()
            .map(|&(lh, w)| {
                let domain = pcs.natural_domain_for_degree(1 << (lh + usize::from(hiding)));
                let vals = (0..(1 << lh) * w)
                    .map(|_| F::from_u32(rng.random_range(0..0x7f00_0000)))
                    .collect();
                (domain, RowMajorMatrix::new(vals, w))
            })
            .collect();
        let domains: Vec<Domain> = evals.iter().map(|(d, _)| *d).collect();
        let (cap, data) = pcs.commit(evals).expect("commit");
        prover.observe(cap.clone());
        committed.push((cap, data, domains));
    }
    let mut verifier = prover.clone();
    let zeta: Challenge = prover.sample_algebra_element();
    let _: Challenge = verifier.sample_algebra_element();
    let points = |n: usize| -> Vec<Challenge> {
        (0..n)
            .map(|k| zeta + Challenge::from(F::from_usize(k)))
            .collect()
    };
    let requests = committed
        .iter()
        .zip(rounds)
        .map(|((_, data, domains), r)| (data, vec![points(r.points); domains.len()]).into())
        .collect();
    let (opened, proof) = pcs.open(requests, &mut prover).expect("open");
    let claims: Claims = committed
        .iter()
        .zip(&opened)
        .zip(rounds)
        .map(|(((cap, _, domains), values), r)| {
            let mats: Vec<_> = domains
                .iter()
                .zip(values)
                .map(|(d, vals)| (*d, points(r.points).into_iter().zip(vals.clone()).collect()))
                .collect::<Vec<(Domain, Vec<(Challenge, Vec<Challenge>)>)>>();
            (cap.clone(), mats).into()
        })
        .collect();
    pcs.verify(claims.clone(), &proof, &mut verifier.clone())
        .expect("native PCS verification");
    (claims, proof, verifier)
}

/// The FRI verifier's transcript state: every claimed value observed, nothing sampled.
fn replay<M>(params: &FriParameters<M>, claims: &Claims, mut challenger: Chal) -> Chal {
    PcsShape::from_claims(params, claims)
        .domain_separator::<F, Challenge>()
        .seed(&mut challenger);
    for point in claims
        .iter()
        .flat_map(|c| &c.matrices)
        .flat_map(|m| &m.points)
    {
        challenger.observe_algebra_slice(&point.values);
    }
    challenger
}

/// The hiding PCS's claims with the random codewords' openings appended.
fn merge(claims: &Claims, random: &OpenedValues<Challenge>) -> Claims {
    let mut merged = claims.clone();
    for (c, r) in merged.iter_mut().zip(random) {
        for (m, rm) in c.matrices.iter_mut().zip(r) {
            for (p, rp) in m.points.iter_mut().zip(rm) {
                p.values.extend(rp.iter().copied());
            }
        }
    }
    merged
}

/// A natively verified FRI opening with everything the circuit takes.
struct Case<I: RecursiveMmcs<F, Challenge>>
where
    FriT<I>: Recursive<Challenge>,
{
    proof: NativeFri<I>,
    /// Claims as the FRI verifier sees them (hiding: random openings merged).
    claims: Claims,
    layout: FriQueryLayout<Challenge>,
    paths: Vec<FriQueryPaths<F, DIGEST>>,
    log_blowup: usize,
}

type Paths = Vec<FriQueryPaths<F, DIGEST>>;

fn plain_case(rounds: &[Round], lb: usize, lf: usize, queries: usize, seed: u64) -> Case<RecPlain> {
    let mmcs = plain_mmcs();
    let pcs = PlainPcs::new(
        Radix2DitParallel::default(),
        mmcs.clone(),
        fri(PlainExt::new(mmcs.clone()), lb, lf, queries),
    );
    let params = fri(PlainExt::new(mmcs.clone()), lb, lf, queries);
    let (claims, proof, ch) = commit_open(&pcs, rounds, false, seed);
    let ch = replay(&params, &claims, ch);
    let layout =
        replay_fri_query_layout(&params, &mmcs, &proof, &mut ch.clone(), &claims).expect("layout");
    let paths = restore_fri_query_paths(&params, &mmcs, &mmcs, &proof, &mut ch.clone(), &claims)
        .expect("paths");
    Case {
        proof,
        claims,
        layout,
        paths,
        log_blowup: lb,
    }
}

fn hiding_case(
    rounds: &[Round],
    lb: usize,
    lf: usize,
    queries: usize,
    seed: u64,
) -> Case<RecHiding> {
    let mmcs = hiding_mmcs(seed);
    let pcs = q128::Pcs::new(
        q128::Dft::default(),
        mmcs.clone(),
        fri(ChallengeMmcs::new(mmcs.clone()), lb, lf, queries),
        RANDOM_CODEWORDS,
        StdRng::seed_from_u64(seed + 1),
    );
    let params = fri(ChallengeMmcs::new(mmcs.clone()), lb, lf, queries);
    let (claims, (random, proof), ch) = commit_open(&pcs, rounds, true, seed);
    let claims = merge(&claims, &random);
    let ch = replay(&params, &claims, ch);
    let layout =
        replay_fri_query_layout(&params, &mmcs, &proof, &mut ch.clone(), &claims).expect("layout");
    let tree = plain_mmcs();
    let paths = restore_hiding_fri_query_paths(
        &params,
        &mmcs,
        &tree,
        &tree,
        &proof,
        &mut ch.clone(),
        &claims,
    )
    .expect("paths");
    Case {
        proof,
        claims,
        layout,
        paths,
        log_blowup: lb,
    }
}

impl<I> Case<I>
where
    I: RecursiveMmcs<F, Challenge>,
    I::Proof: MmcsProofTargets,
    RecExt<I>: RecursiveExtensionMmcs<F, Challenge>,
    <RecExt<I> as RecursiveExtensionMmcs<F, Challenge>>::Commitment: ObservableCommitment,
    <RecExt<I> as RecursiveExtensionMmcs<F, Challenge>>::Proof: MmcsProofTargets,
    FriT<I>: Recursive<Challenge>,
    NativeFri<I>: Clone,
{
    /// Builds the verifier circuit and executes it on this case corrupted by `tamper`; the
    /// traces when the execution succeeds.
    fn run(
        &self,
        tamper: impl FnOnce(&mut NativeFri<I>, &mut Paths, &mut FriQueryLayout<Challenge>),
    ) -> (Circuit<Challenge>, Option<Traces<Challenge>>) {
        let (mut proof, mut paths, mut layout) =
            (self.proof.clone(), self.paths.clone(), self.layout.clone());
        // Targets from the honest shape; values from the corrupted objects.
        let mut cb = builder();
        let fri_t = FriT::<I>::new(&mut cb, &self.proof);
        tamper(&mut proof, &mut paths, &mut layout);
        let mut publics = FriT::<I>::get_values(&proof);
        let alpha = cb.public_input();
        publics.push(layout.alpha);
        let betas: Vec<Target> = layout.betas.iter().map(|_| cb.public_input()).collect();
        publics.extend(&layout.betas);
        let mut bits = Vec::new();
        for &index in &layout.indices {
            let t = cb.public_input();
            publics.push(Challenge::from(F::from_usize(index)));
            let log_h = self.layout.log_global_max_height;
            bits.push(cb.decompose_to_bits::<F>(t, log_h).expect("bits"));
        }
        let mut coms = Vec::new();
        for c in &self.claims {
            let cap = <CapT as Recursive<Challenge>>::new(&mut cb, &c.commitment);
            publics.extend(<CapT as Recursive<Challenge>>::get_values(&c.commitment));
            let mats = c
                .matrices
                .iter()
                .map(|m| {
                    let points = m
                        .points
                        .iter()
                        .map(|p| {
                            let z = cb.public_input();
                            publics.push(p.point);
                            let fz: Vec<Target> =
                                p.values.iter().map(|_| cb.public_input()).collect();
                            publics.extend(&p.values);
                            (z, fz)
                        })
                        .collect();
                    (m.domain, points)
                })
                .collect();
            coms.push((cap, mats));
        }
        let ops = verify_fri_circuit_with_geometry::<F, Challenge, RecExt<I>, I, Witness<F>, CapT>(
            &mut cb,
            &fri_t,
            alpha,
            &betas,
            &bits,
            &coms,
            self.log_blowup,
            CFG.into(),
            MmcsHashGeometry::RateSqueeze,
        )
        .expect("verifier circuit");
        assert!(ops.is_empty(), "rate-squeeze MMCS ops need no private data");
        let circuit = cb.build().expect("circuit builds");
        let mut privates = FriT::<I>::get_private_values(&proof);
        privates.extend(rate_squeeze_fri_private_values::<F, Challenge, DIGEST>(
            &paths,
        ));
        let traces = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut runner = circuit.runner();
            runner.set_public_inputs(&publics).ok()?;
            runner.set_private_inputs(&privates).ok()?;
            runner.run().ok()
        }))
        .ok()
        .flatten();
        (circuit, traces)
    }

    fn accepts(
        &self,
        tamper: impl FnOnce(&mut NativeFri<I>, &mut Paths, &mut FriQueryLayout<Challenge>),
    ) -> bool {
        self.run(tamper).1.is_some()
    }

    /// Table rows of an honest run: (Poseidon1 W24 rows, ALU ops).
    fn rows(&self) -> (usize, usize) {
        let traces = self.run(|_, _, _| {}).1.expect("honest opening runs");
        let poseidon = traces
            .non_primitive_traces
            .get(&NpoTypeId::poseidon1_perm(CFG))
            .map_or(0, |t| t.rows());
        (poseidon, traces.alu_trace.op_kind.len())
    }

    /// Negative cases shared by both PCSs: siblings (input and commit phase), FRI challenges,
    /// query indices (wrong bit; out of range), final polynomial.
    fn check_common_negatives(&self) {
        let n_in = self.paths[0].input[0].len();
        for level in [0, n_in - 1] {
            assert!(
                !self.accepts(|_, p, _| p[0].input[0][level][3] += F::ONE),
                "input sibling {level} accepted"
            );
        }
        let last_q = self.paths.len() - 1;
        assert!(
            !self.accepts(|_, p, _| p[last_q].commit_phase[0][0][12] += F::ONE),
            "commit-phase sibling accepted"
        );
        assert!(!self.accepts(|_, _, l| l.alpha += Challenge::ONE), "alpha");
        assert!(
            !self.accepts(|_, _, l| l.betas[0] += Challenge::ONE),
            "beta"
        );
        for bit in [0, self.layout.log_global_max_height - 1] {
            assert!(
                !self.accepts(|_, _, l| l.indices[0] ^= 1 << bit),
                "flipped index bit {bit} accepted"
            );
        }
        let h = self.layout.log_global_max_height;
        assert!(
            !self.accepts(|_, _, l| l.indices[0] += 1 << h),
            "out-of-range index accepted"
        );
    }
}

/// Small shapes: two or three heights, several matrices per round.
const PLAIN_ROUNDS: &[Round] = &[
    Round {
        mats: &[(6, 7), (4, 13), (6, 2)],
        points: 2,
    },
    Round {
        mats: &[(5, 20)],
        points: 1,
    },
];
/// Hiding shapes (the mask budget needs `2^lh >= 2·(16·points + queries)`).
const HIDING_ROUNDS: &[Round] = &[
    Round {
        mats: &[(7, 5), (8, 3)],
        points: 2,
    },
    Round {
        mats: &[(7, 16)],
        points: 1,
    },
];

#[test]
fn node_pcs_opening_verifies() {
    let case = plain_case(PLAIN_ROUNDS, 2, 1, 3, 41);
    assert!(case.accepts(|_, _, _| {}), "honest node opening rejected");
    case.check_common_negatives();
    assert!(
        !case.accepts(|p, _, _| p.input_openings[0].opened_values[1][2][0] += F::ONE),
        "opened value accepted"
    );
    assert!(
        !case.accepts(|p, _, _| p.final_poly[1] += Challenge::ONE),
        "final polynomial accepted"
    );
}

#[test]
fn tx_pcs_opening_verifies() {
    let case = hiding_case(HIDING_ROUNDS, 3, 2, 2, 42);
    assert!(
        case.accepts(|_, _, _| {}),
        "honest transaction opening rejected"
    );
    case.check_common_negatives();
    assert!(
        !case.accepts(|p, _, _| p.input_openings[1].opened_values[0][0][3] += F::ONE),
        "opened value accepted"
    );
    // The last committed columns are the random codewords.
    assert!(
        !case.accepts(
            |p, _, _| *p.input_openings[0].opened_values[1][1].last_mut().unwrap() += F::ONE
        ),
        "random-codeword value accepted"
    );
    assert!(
        !case
            .accepts(|p, _, _| p.input_openings[0].opening_proof.0[0][1][SALT_ELEMS - 1] += F::ONE),
        "salt accepted"
    );
    assert!(
        !case.accepts(|p, _, _| p.final_poly[0] += Challenge::ONE),
        "final polynomial accepted"
    );
}

/// Rows per query at Q128 shapes (rows of 4 queries − rows of 2 queries, halved): a
/// transaction PCS at the earlier rate-1/8 geometry (trace 88 columns, quotient 2 × 16 columns,
/// 2^12 rows on hiding domains of 2^13, blowup 8, one arity-8 fold to 2^10; transaction proofs
/// now have 79 + 16 committed columns at heights 2^10 / 2^12 and blowup 16, so this bounds the
/// current shape from above) and a node PCS (three heights, blowup 8).
#[test]
fn rows_per_query_at_q128_shapes() {
    const TX: &[Round] = &[
        Round {
            mats: &[(12, 88)],
            points: 2,
        },
        Round {
            mats: &[(12, 16), (12, 16)],
            points: 1,
        },
    ];
    const NODE: &[Round] = &[
        Round {
            mats: &[(14, 60), (12, 30), (11, 8)],
            points: 2,
        },
        Round {
            mats: &[(14, 32), (12, 32)],
            points: 1,
        },
    ];
    let per_query = |a: (usize, usize), b: (usize, usize)| ((b.0 - a.0) / 2, (b.1 - a.1) / 2);
    let tx = per_query(
        hiding_case(TX, 3, 10, 2, 51).rows(),
        hiding_case(TX, 3, 10, 4, 51).rows(),
    );
    let node = per_query(
        plain_case(NODE, 3, 10, 2, 52).rows(),
        plain_case(NODE, 3, 10, 4, 52).rows(),
    );
    println!("tx PCS per query: {} Poseidon rows, {} ALU ops", tx.0, tx.1);
    println!(
        "node PCS per query: {} Poseidon rows, {} ALU ops",
        node.0, node.1
    );
    println!(
        "tx PCS x285 queries: {} Poseidon rows, {} ALU ops",
        285 * tx.0,
        285 * tx.1
    );
    assert!(tx.0 > 0 && node.0 > 0);
}

/// A degree-16 batch-STARK configuration with the Q128 node geometry (functional size).
fn prove_config() -> ProveConfig {
    let mmcs = plain_mmcs();
    ProveConfig::new(
        PlainPcs::new(
            Radix2DitParallel::default(),
            mmcs.clone(),
            fri(PlainExt::new(mmcs), 2, 0, 2),
        ),
        Chal::new(perm()),
    )
}

/// Proves and verifies the FRI verifier circuits of both PCSs at degree 16.
#[test]
fn proves_at_degree_16() {
    let plain = plain_case(PLAIN_ROUNDS, 2, 1, 2, 61);
    let hiding = hiding_case(HIDING_ROUNDS, 3, 2, 2, 62);
    let runs = [plain.run(|_, _, _| {}), hiding.run(|_, _, _| {})];
    for (circuit, traces) in runs {
        let traces = traces.expect("honest opening runs");
        let mut prover =
            BatchStarkProver::new(prove_config()).with_table_packing(TablePacking::new(1, 4));
        prover.register_poseidon1_table::<D>(CFG);
        prover.register_recompose_table::<D>(true);
        let preprocessors: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
            Box::new(Poseidon1Preprocessor),
            Box::new(RecomposePreprocessor::new(true)),
        ];
        let mut builders: Vec<Box<dyn NpoAirBuilder<ProveConfig, D>>> =
            poseidon1_air_builders_d16::<ProveConfig>();
        builders.extend(recompose_air_builders::<ProveConfig, D>(1, true));
        let prepared = prover
            .prepare_circuit::<Challenge, D>(
                &circuit,
                &preprocessors,
                &builders,
                ConstraintProfile::Standard,
            )
            .expect("prepare");
        let proof = prepared.prove(&traces).expect("prove");
        prepared.verifier().verify(&proof, &[]).expect("verify");
    }
}
