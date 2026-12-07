//! The in-circuit Fiat–Shamir transcript of the Q128 profile: `CircuitChallenger<24, 11, _>` on
//! the D=1 width-24 Poseidon1 table (rate 12, capacity 12) emulates the native
//! `q128::Challenger = DuplexChallenger<KoalaBear, π, 24, 11>` (rate 11, capacity 13): table rate
//! lane 11 carries the sponge's first capacity element and its length tag (vendored challenger,
//! `narrow_rate_inputs`). Random transcripts shaped like a real one (13-element digests,
//! degree-16 observations and samples, query-index bits, PoW witnesses, bursts of 0..40 base
//! observations) execute with every sample equal to the native one and one permutation row per
//! native permutation; a tampered observation or a wrong PoW witness fails, and a degree-16
//! transcript relation proves and refuses tampered statements and traces.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use kd_circuit::poseidon::{F, WIDTH};
use kd_circuit::q128;
use p3_challenger::{
    CanObserve, CanSample, CanSampleBits, DuplexChallenger, FieldChallenger, GrindingChallenger,
};
use p3_circuit::ops::poseidon1_perm::KoalaBearD1Width24;
use p3_circuit::ops::{
    Poseidon1Config, Poseidon1Trace, generate_poseidon1_trace, generate_recompose_trace,
};
use p3_circuit::tables::Traces;
use p3_circuit::{Circuit, CircuitBuilder, ExprId, NpoTypeId, StatementExport, StatementSchema};
use p3_circuit_prover::batch_stark_prover::{
    StatementAirBuilder, StatementPreprocessor, StatementProver, poseidon1_air_builders_d16,
    recompose_air_builders,
};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProver, ConstraintProfile, Poseidon1Preprocessor, PreparedCircuitProver,
    RecomposePreprocessor, TablePacking,
};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_recursion::CircuitChallenger;
use p3_recursion::traits::RecursiveChallenger;
use p3_symmetric::{CryptographicPermutation, Permutation};
use p3_uni_stark::StarkConfig;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

type K = q128::Challenge;
const D: usize = 16;
type Ch = CircuitChallenger<WIDTH, { q128::RATE }, Poseidon1Config>;
type Mmcs = MerkleTreeMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    q128::MerkleHash,
    q128::MerkleCompress,
    2,
    { q128::DIGEST },
>;
type Pcs = TwoAdicFriPcs<F, Radix2DitParallel<F>, Mmcs, ExtensionMmcs<F, K, Mmcs>>;
type Config = StarkConfig<Pcs, K, q128::Challenger>;

/// One transcript step.
#[derive(Clone, Debug)]
enum Op {
    Observe(Vec<F>),
    ObserveExt(K),
    Sample,
    SampleExt,
    SampleBits(usize),
    Pow(usize),
}

/// π with a call counter (the native permutation count of a transcript).
#[derive(Clone)]
struct Counted(q128::Perm, Arc<AtomicUsize>);

impl Permutation<[F; WIDTH]> for Counted {
    fn permute_mut(&self, state: &mut [F; WIDTH]) {
        self.1.fetch_add(1, Ordering::Relaxed);
        self.0.permute_mut(state);
    }
}
impl CryptographicPermutation<[F; WIDTH]> for Counted {}

/// What the native transcript reads and produces.
struct Native {
    /// Public inputs of the circuit, in allocation order (observations, PoW witnesses).
    inputs: Vec<K>,
    /// Every sample, in order (a `SampleBits` value as a base element).
    outputs: Vec<K>,
    /// Permutations the native challenger ran.
    perms: usize,
}

fn native(ops: &[Op]) -> Native {
    let mut real = q128::Challenger::new(kd_crypto::poseidon::new_permutation());
    let calls = Arc::new(AtomicUsize::new(0));
    let mut counted = DuplexChallenger::<F, Counted, WIDTH, { q128::RATE }>::new(Counted(
        kd_crypto::poseidon::new_permutation(),
        calls.clone(),
    ));
    let (mut inputs, mut outputs) = (Vec::new(), Vec::new());
    for op in ops {
        match op {
            Op::Observe(v) => {
                for &x in v {
                    real.observe(x);
                    counted.observe(x);
                    inputs.push(K::from(x));
                }
            }
            Op::ObserveExt(e) => {
                real.observe_algebra_element(*e);
                counted.observe_algebra_element(*e);
                inputs.push(*e);
            }
            Op::Sample => {
                let s = CanSample::<F>::sample(&mut real);
                assert_eq!(s, CanSample::<F>::sample(&mut counted));
                outputs.push(K::from(s));
            }
            Op::SampleExt => {
                let s: K = real.sample_algebra_element();
                assert_eq!(s, counted.sample_algebra_element::<K>());
                outputs.push(s);
            }
            Op::SampleBits(b) => {
                let s = real.sample_bits(*b);
                assert_eq!(s, counted.sample_bits(*b));
                outputs.push(K::from(F::from_usize(s)));
            }
            Op::Pow(b) => {
                let w = real.clone().grind(*b);
                assert!(real.check_witness(*b, w), "ground witness");
                assert!(counted.check_witness(*b, w), "ground witness (counted)");
                inputs.push(K::from(w));
            }
        }
    }
    Native {
        inputs,
        outputs,
        perms: calls.load(Ordering::Relaxed),
    }
}

/// The circuit of `ops`: observations and PoW witnesses are public inputs, every sample is
/// connected to the expected value in `outputs`. Returns the circuit and the last sample target.
fn build(ops: &[Op], outputs: &[K]) -> (CircuitBuilder<K>, Option<ExprId>) {
    let mut cb = CircuitBuilder::<K>::new();
    enable_ops(&mut cb);
    let mut ch = Ch::new_koalabear_poseidon1_w24_rate11();
    let mut expected = outputs.iter();
    let mut last = None;
    for op in ops {
        let sample = match op {
            Op::Observe(v) => {
                for _ in v {
                    let t = cb.public_input();
                    RecursiveChallenger::<F, K>::observe(&mut ch, &mut cb, t);
                }
                None
            }
            Op::ObserveExt(_) => {
                let t = cb.public_input();
                RecursiveChallenger::<F, K>::observe_ext(&mut ch, &mut cb, t);
                None
            }
            Op::Sample => Some(RecursiveChallenger::<F, K>::sample(&mut ch, &mut cb)),
            Op::SampleExt => Some(RecursiveChallenger::<F, K>::sample_ext(&mut ch, &mut cb)),
            Op::SampleBits(b) => {
                let bits = RecursiveChallenger::<F, K>::sample_bits(&mut ch, &mut cb, *b)
                    .expect("sample_bits");
                let mut v = cb.define_const(K::ZERO);
                for (i, &bit) in bits.iter().enumerate() {
                    let c = cb.define_const(K::from(F::from_u64(1 << i)));
                    v = cb.mul_add(bit, c, v);
                }
                Some(v)
            }
            Op::Pow(b) => {
                let w = cb.public_input();
                RecursiveChallenger::<F, K>::check_pow_witness(&mut ch, &mut cb, *b, w)
                    .expect("check_pow_witness");
                None
            }
        };
        if let Some(s) = sample {
            let c = cb.define_const(*expected.next().expect("a native sample per sample"));
            cb.connect(s, c);
            last = Some(s);
        }
    }
    (cb, last)
}

/// Runs the circuit of `ops` on `inputs`; the traces on success.
fn execute(ops: &[Op], inputs: &[K], outputs: &[K]) -> Option<Traces<K>> {
    let circuit = build(ops, outputs).0.build().expect("build");
    let mut runner = circuit.runner();
    runner.set_public_inputs(inputs).expect("inputs");
    runner.run().ok()
}

fn perm_id() -> NpoTypeId {
    NpoTypeId::poseidon1_perm(Poseidon1Config::KOALA_BEAR_D1_W24)
}

fn perm_rows(traces: &Traces<K>) -> usize {
    traces
        .non_primitive_trace::<Poseidon1Trace<F>>(&perm_id())
        .map_or(0, |t| t.operations.len())
}

fn f(rng: &mut StdRng) -> F {
    F::from_u64(rng.random())
}

fn k(rng: &mut StdRng) -> K {
    K::from_basis_coefficients_fn(|_| f(rng))
}

/// A random transcript shaped like a real one.
fn script(seed: u64) -> Vec<Op> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut ops = Vec::new();
    for _ in 0..24 {
        ops.push(match rng.random_range(0..8u32) {
            0 => Op::Observe((0..q128::DIGEST).map(|_| f(&mut rng)).collect()),
            1 => {
                let n = rng.random_range(0..40usize);
                Op::Observe((0..n).map(|_| f(&mut rng)).collect())
            }
            2 => Op::ObserveExt(k(&mut rng)),
            3 | 4 => Op::SampleExt,
            5 => Op::Sample,
            6 => Op::SampleBits(rng.random_range(1..=24usize)),
            _ => Op::Pow(rng.random_range(1..=6usize)),
        });
    }
    ops.push(Op::SampleExt);
    ops
}

/// Hand-picked boundaries: a squeeze as the chain start, exact multiples of the rate, an
/// observation right after a full-rate absorb, samples spanning duplexes.
fn edge_scripts() -> Vec<Vec<Op>> {
    let obs = |n: u64| Op::Observe((0..n).map(|i| F::from_u64(1000 + i)).collect());
    vec![
        vec![Op::Sample, Op::SampleExt, Op::SampleExt],
        vec![obs(11), Op::Sample],
        vec![obs(11), obs(1), Op::SampleExt],
        vec![obs(22), Op::SampleExt, obs(11), Op::SampleBits(20)],
        vec![obs(10), Op::Sample, Op::Sample, obs(12), Op::SampleExt],
        vec![obs(13), Op::Pow(4), Op::SampleBits(17), Op::SampleBits(17)],
        vec![
            Op::SampleExt,
            obs(0),
            Op::SampleExt,
            obs(39),
            Op::Pow(3),
            Op::SampleExt,
        ],
    ]
}

#[test]
fn rate11_transcripts_match_native() {
    let scripts = edge_scripts().into_iter().chain((0..16).map(script));
    for (i, ops) in scripts.enumerate() {
        let n = native(&ops);
        let traces = execute(&ops, &n.inputs, &n.outputs)
            .unwrap_or_else(|| panic!("script {i}: circuit samples differ from native"));
        assert_eq!(perm_rows(&traces), n.perms, "script {i}: permutation rows");
    }
}

#[test]
fn rate11_row_counts() {
    let obs = |n: u64| Op::Observe((0..n).map(|i| F::from_u64(7 + i)).collect());
    let cases: Vec<(&str, Vec<Op>)> = vec![
        ("observe 11 (chain start)", vec![obs(11)]),
        ("observe 11 + sample", vec![obs(11), Op::Sample]),
        ("observe 13 + sample_ext", vec![obs(13), Op::SampleExt]),
        (
            "observe_ext + sample_ext",
            vec![Op::ObserveExt(K::ONE), Op::SampleExt],
        ),
        (
            "observe 13 + sample_bits 20",
            vec![obs(13), Op::SampleBits(20)],
        ),
        ("observe 13 + pow 4", vec![obs(13), Op::Pow(4)]),
    ];
    for (name, ops) in cases {
        let n = native(&ops);
        let traces = execute(&ops, &n.inputs, &n.outputs).expect("runs");
        println!(
            "{name}: perm rows {} (native {}), alu ops {}",
            perm_rows(&traces),
            n.perms,
            traces.alu_trace.op_kind.len()
        );
        assert_eq!(perm_rows(&traces), n.perms, "{name}");
    }
}

#[test]
fn tampered_observation_changes_the_samples() {
    for seed in [100, 101, 102] {
        let ops = script(seed);
        let n = native(&ops);
        assert!(
            execute(&ops, &n.inputs, &n.outputs).is_some(),
            "honest {seed}"
        );
        for i in [0, n.inputs.len() / 2, n.inputs.len() - 1] {
            let mut inputs = n.inputs.clone();
            inputs[i] += K::ONE;
            assert!(
                execute(&ops, &inputs, &n.outputs).is_none(),
                "seed {seed}: tampered input {i} accepted"
            );
        }
        // Natively the samples move too.
        let mut tampered = ops.clone();
        if let Some(Op::Observe(v)) = tampered
            .iter_mut()
            .find(|o| matches!(o, Op::Observe(v) if !v.is_empty()))
        {
            v[0] += F::ONE;
        }
        assert_ne!(native(&tampered).outputs, n.outputs, "seed {seed}");
    }
}

#[test]
fn wrong_pow_witness_fails() {
    let digest: Vec<F> = (0..13).map(|i| F::from_u64(50 + i)).collect();
    for bits in [1, 4, 8] {
        let ops = vec![Op::Observe(digest.clone()), Op::SampleExt, Op::Pow(bits)];
        let n = native(&ops);
        assert!(
            execute(&ops, &n.inputs, &n.outputs).is_some(),
            "honest witness, {bits} bits"
        );
        let honest = n.inputs[n.inputs.len() - 1];
        // The next candidates natively rejected.
        let mut prefix = q128::Challenger::new(kd_crypto::poseidon::new_permutation());
        prefix.observe_slice(&digest);
        let _: K = prefix.sample_algebra_element();
        let wrong: Vec<K> = (1..200u64)
            .map(|d| honest + K::from(F::from_u64(d)))
            .filter(|w| {
                let w = w.as_basis_coefficients_slice()[0];
                !prefix.clone().check_witness(bits, w)
            })
            .take(3)
            .collect();
        assert!(!wrong.is_empty());
        for w in wrong {
            let mut inputs = n.inputs.clone();
            *inputs.last_mut().expect("witness") = w;
            assert!(
                execute(&ops, &inputs, &n.outputs).is_none(),
                "{bits} bits: wrong witness accepted"
            );
        }
    }
}

/// A degree-16 batch-STARK configuration with the Q128 node geometry (functional size).
fn config() -> Config {
    let perm = kd_crypto::poseidon::new_permutation();
    let hash = q128::MerkleHash::new(perm.clone());
    let mmcs = Mmcs::new(hash.clone(), q128::MerkleCompress::new(hash), 0);
    let fri = FriParameters {
        log_blowup: 2,
        log_final_poly_len: 0,
        max_log_arity: 3,
        num_queries: 2,
        batch_proof_of_work_bits: 0,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 0,
        mmcs: ExtensionMmcs::new(mmcs.clone()),
    };
    Config::new(
        Pcs::new(Radix2DitParallel::default(), mmcs, fri),
        q128::Challenger::new(perm),
    )
}

/// π lifted to `K` lanes (constant coefficient only), as the D=1 table expects.
#[derive(Clone)]
struct Lift<P>(P);

impl<P: Permutation<[F; WIDTH]>> Permutation<[K; WIDTH]> for Lift<P> {
    fn permute(&self, input: [K; WIDTH]) -> [K; WIDTH] {
        let base = input.map(|x| x.as_basis_coefficients_slice()[0]);
        self.0.permute(base).map(K::from)
    }
}

fn enable_ops(cb: &mut CircuitBuilder<K>) {
    cb.enable_poseidon1_perm_base_width_24::<KoalaBearD1Width24, _>(
        generate_poseidon1_trace::<K, KoalaBearD1Width24>,
        Lift(kd_crypto::poseidon::new_permutation()),
    );
    cb.enable_recompose::<F>(generate_recompose_trace::<F, K>);
    cb.set_recompose_coeff_ctl_for_decompose_links(true);
}

fn prepare(circuit: &Circuit<K>, schema: &StatementSchema) -> PreparedCircuitProver<Config> {
    let mut prover = BatchStarkProver::new(config()).with_table_packing(TablePacking::new(1, 4));
    prover.register_poseidon1_table::<D>(Poseidon1Config::KOALA_BEAR_D1_W24);
    prover.register_recompose_table::<D>(true);
    prover.register_table_prover(Box::new(StatementProver::<D>::new(schema.clone())));
    let preprocessors: Vec<Box<dyn NpoPreprocessor<F>>> = vec![
        Box::new(Poseidon1Preprocessor),
        Box::new(RecomposePreprocessor::new(true)),
        Box::new(StatementPreprocessor::new(schema.clone())),
    ];
    let mut builders: Vec<Box<dyn NpoAirBuilder<Config, D>>> =
        poseidon1_air_builders_d16::<Config>();
    builders.extend(recompose_air_builders::<Config, D>(1, true));
    builders.push(Box::new(StatementAirBuilder::<D>::new(schema.clone())));
    prover
        .prepare_circuit::<K, D>(
            circuit,
            &preprocessors,
            &builders,
            ConstraintProfile::Standard,
        )
        .expect("a degree-16 circuit prepares")
}

#[test]
fn rate11_transcript_proves_and_refuses_tampering() {
    let ops = script(7);
    let n = native(&ops);
    let (mut cb, last) = build(&ops, &n.outputs);
    let last = last.expect("the script ends with a sample");
    let schema = cb
        .set_statement_exports::<F>(&[StatementExport::Extension(last)])
        .expect("exports");
    let circuit = cb.build().expect("build");
    let prep = prepare(&circuit, &schema);
    let statement = n.outputs[n.outputs.len() - 1]
        .as_basis_coefficients_slice()
        .to_vec();
    let traces = || {
        let mut runner = circuit.runner();
        runner.set_public_inputs(&n.inputs).expect("inputs");
        runner.run().expect("run")
    };
    let accepts = |t: &Traces<K>, st: &[F]| {
        let proof = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prep.prove(t)));
        matches!(proof, Ok(Ok(p)) if prep.verifier().verify(&p, st).is_ok())
    };
    let honest = traces();
    let rows = perm_rows(&honest);
    assert_eq!(rows, n.perms);
    let proof = prep.prove(&honest).expect("prove");
    prep.verifier()
        .verify(&proof, &statement)
        .expect("verifies");
    for i in [0, 15] {
        let mut st = statement.clone();
        st[i] += F::ONE;
        assert!(!accepts(&honest, &st), "tampered statement {i} accepted");
    }
    // Permutation inputs: the chain start's tag lane 11 and capacity lane 12, a continuation's
    // lane 11 (fed: rate + tag; or chained) and lanes 12 / 23.
    let p = honest
        .non_primitive_trace::<Poseidon1Trace<F>>(&perm_id())
        .expect("Poseidon1 trace")
        .clone();
    for (row, lane) in [
        (0, 11),
        (0, 12),
        (1, 11),
        (1, 12),
        (rows - 1, 11),
        (rows - 1, 23),
    ] {
        let mut t = p.clone();
        t.operations[row].input_values[lane] += F::ONE;
        let mut tampered = traces();
        tampered.non_primitive_traces.insert(perm_id(), Box::new(t));
        assert!(
            !accepts(&tampered, &statement),
            "tampered row {row} lane {lane} accepted"
        );
    }
}
