//! Degree-16 circuits on the vendored recursion (krado patch 0013): the challenge field of the
//! Q128 profile, `K = F[X]/(X^16 - 3)`, as the field of a `CircuitBuilder`. The ALU (binomial
//! multiplication with `W = 3`), recomposition, statement and width-24 D=1 Poseidon1 tables
//! execute like native arithmetic, and the circuit proves and verifies under a degree-16
//! batch-STARK configuration with the Q128 node geometry (rate-11 challenger, 13-element
//! rate-squeeze Merkle digests). Negative cases: a wrong assertion fails at run time, other
//! statements and tampered traces are refused.

use kd_circuit::poseidon::{F, WIDTH};
use kd_circuit::q128;
use p3_circuit::ops::poseidon1_perm::KoalaBearD1Width24;
use p3_circuit::ops::{
    Poseidon1Config, Poseidon1PermCall, generate_poseidon1_trace, generate_recompose_trace,
};
use p3_circuit::tables::Traces;
use p3_circuit::{Circuit, CircuitBuilder, ExprId, StatementExport, StatementSchema};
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
use p3_symmetric::Permutation;
use p3_uni_stark::StarkConfig;

type K = q128::Challenge;
const D: usize = 16;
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

/// A degree-16 element with distinct coefficients.
fn k(seed: u64) -> K {
    K::from_basis_coefficients_fn(|i| F::from_u64(seed * 1_000 + 7 * i as u64 + 1))
}

/// Native plain width-24 rate-12 sponge (a test-local digest exercising the D=1 table; not a
/// protocol hash: the protocol `H` is rate 11 since D368).
fn native_sponge12(x: &[F]) -> Vec<F> {
    use p3_symmetric::CryptographicHasher;
    let sponge = p3_symmetric::PaddingFreeSponge::<kd_epoch::config::Perm, 24, 12, 12>::new(
        kd_epoch::config::perm(),
    );
    let h: [F; 12] = sponge.hash_iter(x.iter().copied());
    h.to_vec()
}

/// The width-24 rate-12 sponge ([`native_sponge12`]) on the D=1 table.
fn sponge12(cb: &mut CircuitBuilder<K>, x: &[ExprId]) -> Vec<ExprId> {
    let config = Poseidon1Config::KOALA_BEAR_D1_W24;
    let (rate, width) = (config.rate_ext(), config.width_ext());
    let chunks = x.chunks(rate).count();
    let mut outputs = Vec::new();
    for (i, chunk) in x.chunks(rate).enumerate() {
        let mut inputs: Vec<Option<ExprId>> = chunk.iter().map(|&e| Some(e)).collect();
        inputs.resize(width, None);
        let (_, out) = cb
            .add_poseidon1_perm(&Poseidon1PermCall {
                config,
                new_start: i == 0,
                merkle_path: false,
                mmcs_bit: None,
                mmcs_bit2: None,
                inputs,
                out_ctl: vec![i + 1 == chunks; rate],
                return_all_outputs: false,
                absorb_len: 0,
            })
            .expect("permutation row");
        outputs = out;
    }
    outputs
        .into_iter()
        .take(rate)
        .map(|o| o.expect("output"))
        .collect()
}

/// The native values of the arithmetic test: `x·y`, `x + y`, `x − y`, `x / y`, `x·y + (x + y)`.
fn native_arith(x: K, y: K) -> [K; 5] {
    [x * y, x + y, x - y, x / y, x * y + (x + y)]
}

#[test]
fn d16_arithmetic_executes_like_native() {
    let (x, y) = (k(1), k(2));
    let native = native_arith(x, y);
    // x^16 = 3 in K: the ALU's binomial reduction must use W = 3.
    let xx = K::from_basis_coefficients_fn(|i| if i == 1 { F::ONE } else { F::ZERO });
    for wrong in [None, Some(0), Some(3), Some(4), Some(5)] {
        let mut cb = CircuitBuilder::<K>::new();
        enable_ops(&mut cb);
        let (tx, ty, tg) = (cb.public_input(), cb.public_input(), cb.public_input());
        let s = cb.add(tx, ty);
        let outs = [
            cb.mul(tx, ty),
            s,
            cb.sub(tx, ty),
            cb.div(tx, ty),
            cb.mul_add(tx, ty, s),
        ];
        let mut g = tg;
        for _ in 0..4 {
            g = cb.mul(g, g);
        }
        let mut expect = native.to_vec();
        expect.push(K::from(F::from_u32(3)));
        if let Some(i) = wrong {
            expect[i] += K::ONE;
        }
        for (o, e) in outs.iter().chain([&g]).zip(expect) {
            let c = cb.define_const(e);
            cb.connect(*o, c);
        }
        let circuit = cb.build().expect("build");
        let mut runner = circuit.runner();
        runner.set_public_inputs(&[x, y, xx]).expect("inputs");
        assert_eq!(
            runner.run().is_ok(),
            wrong.is_none(),
            "wrong output {wrong:?}"
        );
    }
}

#[test]
fn d16_decompose_recompose_and_w24_sponge_match_native() {
    let x = k(3);
    let coeffs: Vec<F> = x.as_basis_coefficients_slice().to_vec();
    for len in [1usize, 11, 12, 13, 16] {
        let input: Vec<F> = coeffs.iter().cycle().take(len).copied().collect();
        let native = native_sponge12(&input);
        for honest in [true, false] {
            let mut cb = CircuitBuilder::<K>::new();
            enable_ops(&mut cb);
            let tx = cb.public_input();
            let parts = cb.decompose_ext_to_base_coeffs::<F>(tx).expect("decompose");
            assert_eq!(parts.len(), D);
            let back = cb
                .recompose_base_coeffs_to_ext::<F>(&parts)
                .expect("recompose");
            cb.connect(back, tx);
            let ins: Vec<ExprId> = parts.iter().cycle().take(len).copied().collect();
            let out = sponge12(&mut cb, &ins);
            let mut expect = native.clone();
            if !honest {
                expect[len % 12] += F::ONE;
            }
            for (o, e) in out.iter().zip(expect) {
                let c = cb.define_const(K::from(e));
                cb.connect(*o, c);
            }
            let circuit = cb.build().expect("build");
            let mut runner = circuit.runner();
            runner.set_public_inputs(&[x]).expect("inputs");
            assert_eq!(runner.run().is_ok(), honest, "len {len}, honest {honest}");
        }
    }
}

/// A degree-16 relation: arithmetic, decomposition, recomposition and two sponge rows; the
/// statement is `x·y` (16 coefficients) and the 12-element digest of `x`'s coefficients.
struct Case {
    prep: PreparedCircuitProver<Config>,
    circuit: Circuit<K>,
    inputs: Vec<K>,
    statement: Vec<F>,
}

impl Case {
    fn new() -> Self {
        let (x, y) = (k(5), k(6));
        let mut cb = CircuitBuilder::<K>::new();
        enable_ops(&mut cb);
        let (tx, ty) = (cb.public_input(), cb.public_input());
        let prod = cb.mul(tx, ty);
        let q = cb.div(prod, ty);
        cb.connect(q, tx);
        let parts = cb.decompose_ext_to_base_coeffs::<F>(tx).expect("decompose");
        let digest = sponge12(&mut cb, &parts);
        let mut exports = vec![StatementExport::Extension(prod)];
        exports.extend(digest.iter().map(|&t| StatementExport::Base(t)));
        let schema = cb.set_statement_exports::<F>(&exports).expect("exports");
        let circuit = cb.build().expect("build");
        let prep = prepare(&circuit, &schema);
        let mut statement = (x * y).as_basis_coefficients_slice().to_vec();
        statement.extend(native_sponge12(x.as_basis_coefficients_slice()));
        Self {
            prep,
            circuit,
            inputs: vec![x, y],
            statement,
        }
    }

    fn traces(&self) -> Traces<K> {
        let mut runner = self.circuit.runner();
        runner.set_public_inputs(&self.inputs).expect("inputs");
        runner.run().expect("run")
    }

    /// Proves `traces` and verifies against `statement`; `false` on any failure.
    fn accepts(&self, traces: &Traces<K>, statement: &[F]) -> bool {
        let proof =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.prep.prove(traces)));
        match proof {
            Ok(Ok(proof)) => self.prep.verifier().verify(&proof, statement).is_ok(),
            _ => false,
        }
    }
}

#[test]
fn d16_relation_proves_and_verifies() {
    let case = Case::new();
    let traces = case.traces();
    let proof = case.prep.prove(&traces).expect("prove");
    assert_eq!(proof.ext_degree, D);
    assert_eq!(proof.w_binomial, Some(F::from_u32(3)));
    case.prep
        .verifier()
        .verify(&proof, &case.statement)
        .expect("verifies");
    for i in [0, 15, 16, case.statement.len() - 1] {
        let mut st = case.statement.clone();
        st[i] += F::ONE;
        assert!(
            !case.accepts(&traces, &st),
            "tampered statement {i} accepted"
        );
    }
}

#[test]
fn d16_tampered_alu_and_permutation_traces_are_refused() {
    let case = Case::new();
    let honest = case.traces();
    assert!(case.accepts(&honest, &case.statement), "honest");
    // An ALU output changed in one coefficient (the binomial reduction binds every one).
    let rows = honest.alu_trace.values.len();
    for (row, coeff) in [(0, 0), (0, 15), (rows / 2, 7)] {
        let mut traces = case.traces();
        let v = &mut traces.alu_trace.values[row][3];
        let mut c: Vec<F> = <K as BasedVectorSpace<F>>::as_basis_coefficients_slice(v).to_vec();
        c[coeff] += F::ONE;
        *v = K::from_basis_coefficients_slice(&c).expect("16 coefficients");
        assert!(
            !case.accepts(&traces, &case.statement),
            "tampered ALU row {row} coefficient {coeff} accepted"
        );
    }
    // A permutation input lane changed (the table's witness-bus sends are 16 wide).
    let id = p3_circuit::NpoTypeId::poseidon1_perm(Poseidon1Config::KOALA_BEAR_D1_W24);
    let p = honest
        .non_primitive_trace::<p3_circuit::ops::Poseidon1Trace<F>>(&id)
        .expect("Poseidon1 trace")
        .clone();
    for lane in [0, 11, 12, 23] {
        let mut traces = case.traces();
        let mut t = p.clone();
        t.operations[0].input_values[lane] += F::ONE;
        traces.non_primitive_traces.insert(id.clone(), Box::new(t));
        assert!(
            !case.accepts(&traces, &case.statement),
            "tampered permutation lane {lane} accepted"
        );
    }
}
