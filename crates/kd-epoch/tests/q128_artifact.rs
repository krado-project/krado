//! The Q128 node-proof artifact codec (`p3_recursion::artifact::custom_q128`): a degree-16
//! batch-STARK proof under the Q128 node geometry (13-element rate-squeeze Merkle digests,
//! rate-11 challenger, `K = F[X]/(X^16 - 3)`) round-trips through the canonical verifier-key
//! and proof encodings, the decoded proof verifies under the decoded key, and truncated,
//! extended or tampered byte strings, a wrong tag and a wrong descriptor are refused.

use kd_circuit::poseidon::{F, WIDTH};
use kd_circuit::q128;
use p3_circuit::ops::poseidon1_perm::KoalaBearD1Width24;
use p3_circuit::ops::{
    Poseidon1Config, Poseidon1PermCall, generate_poseidon1_trace, generate_recompose_trace,
};
use p3_circuit::{CircuitBuilder, ExprId, StatementExport};
use p3_circuit_prover::batch_stark_prover::{
    StatementAirBuilder, StatementPreprocessor, StatementProver, poseidon1_air_builders_d16,
    recompose_air_builders,
};
use p3_circuit_prover::common::{NpoAirBuilder, NpoPreprocessor};
use p3_circuit_prover::{
    BatchStarkProof, BatchStarkProver, CircuitVerifier, ConstraintProfile, Poseidon1Preprocessor,
    RecomposePreprocessor, TablePacking,
};
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_fri::FriParameters;
use p3_recursion::artifact::ArtifactLimits;
use p3_recursion::artifact::custom_q128::{
    self, KoalaBearD16W24Q128Config, Q128Challenge, Q128Mmcs, Q128Pcs,
};
use p3_symmetric::Permutation;

type K = Q128Challenge;
const D: usize = 16;
type Config = KoalaBearD16W24Q128Config<q128::Perm, q128::MerkleHash, q128::MerkleCompress>;
type Mmcs = Q128Mmcs<q128::MerkleHash, q128::MerkleCompress>;
type Pcs = Q128Pcs<q128::MerkleHash, q128::MerkleCompress>;

const TAG: u16 = 0xBC11;
const DESCRIPTOR: &[u8] = b"q128-artifact-test log_blowup=2 queries=2";

// The codec's configuration is the one of `kd_circuit::q128` without salts.
const _: fn(q128::Challenger) -> custom_q128::Q128Challenger<q128::Perm> = |c| c;
const _: fn(q128::Challenge) -> K = |c| c;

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

fn limits() -> ArtifactLimits {
    ArtifactLimits {
        max_verifier_bytes: 1 << 20,
        max_proof_bytes: 8 << 20,
        max_decoded_bytes: 32 << 20,
        ..ArtifactLimits::default()
    }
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

fn k(seed: u64) -> K {
    K::from_basis_coefficients_fn(|i| F::from_u64(seed * 1_000 + 7 * i as u64 + 1))
}

/// The width-24 rate-12 sponge on the D=1 table (as in `q128_d16.rs`).
/// Native plain rate-12 sponge matching [`sponge12`] (a test-local digest of the artifact
/// relation, not a protocol hash; the protocol `H` is rate 11 since D368).
fn native_sponge12(x: &[F]) -> Vec<F> {
    use p3_symmetric::CryptographicHasher;
    let sponge = p3_symmetric::PaddingFreeSponge::<kd_epoch::config::Perm, 24, 12, 12>::new(
        kd_epoch::config::perm(),
    );
    let h: [F; 12] = sponge.hash_iter(x.iter().copied());
    h.to_vec()
}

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

/// A proved degree-16 relation: statement `x·y` (16 coefficients) and the sponge digest of
/// `x`'s coefficients.
fn prove_case() -> (CircuitVerifier<Config>, BatchStarkProof<Config>, Vec<F>) {
    let (x, y) = (k(5), k(6));
    let mut cb = CircuitBuilder::<K>::new();
    cb.enable_poseidon1_perm_base_width_24::<KoalaBearD1Width24, _>(
        generate_poseidon1_trace::<K, KoalaBearD1Width24>,
        Lift(kd_crypto::poseidon::new_permutation()),
    );
    cb.enable_recompose::<F>(generate_recompose_trace::<F, K>);
    cb.set_recompose_coeff_ctl_for_decompose_links(true);
    let (tx, ty) = (cb.public_input(), cb.public_input());
    let prod = cb.mul(tx, ty);
    let parts = cb.decompose_ext_to_base_coeffs::<F>(tx).expect("decompose");
    let digest = sponge12(&mut cb, &parts);
    let mut exports = vec![StatementExport::Extension(prod)];
    exports.extend(digest.iter().map(|&t| StatementExport::Base(t)));
    let schema = cb.set_statement_exports::<F>(&exports).expect("exports");
    let circuit = cb.build().expect("build");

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
    builders.push(Box::new(StatementAirBuilder::<D>::new(schema)));
    let prep = prover
        .prepare_circuit::<K, D>(
            &circuit,
            &preprocessors,
            &builders,
            ConstraintProfile::Standard,
        )
        .expect("prepare");

    let mut runner = circuit.runner();
    runner.set_public_inputs(&[x, y]).expect("inputs");
    let traces = runner.run().expect("run");
    let proof = prep.prove(&traces).expect("prove");
    let mut statement = (x * y).as_basis_coefficients_slice().to_vec();
    statement.extend(native_sponge12(x.as_basis_coefficients_slice()));
    prep.verifier()
        .verify(&proof, &statement)
        .expect("native proof verifies");
    (prep.verifier().clone(), proof, statement)
}

#[test]
fn q128_key_and_proof_round_trip_and_reject_malformed() {
    let (verifier, proof, statement) = prove_case();
    let key = custom_q128::encode_verifier_key(&verifier, TAG, DESCRIPTOR, limits()).expect("key");
    let decoded = custom_q128::decode_verifier_key(config(), &key, TAG, DESCRIPTOR, limits())
        .expect("key decodes");
    assert_eq!(
        custom_q128::encode_verifier_key(&decoded, TAG, DESCRIPTOR, limits()).expect("re-encode"),
        key
    );
    let bytes = custom_q128::encode_proof(&verifier, &proof, TAG, limits()).expect("proof");
    let back = custom_q128::decode_proof(&decoded, &bytes, TAG, limits()).expect("proof decodes");
    assert_eq!(back.ext_degree, D);
    assert_eq!(back.w_binomial, Some(F::from_u32(3)));
    decoded
        .verify(&back, &statement)
        .expect("decoded proof verifies");
    assert_eq!(
        custom_q128::encode_proof(&decoded, &back, TAG, limits()).expect("re-encode"),
        bytes
    );
    let mut wrong = statement.clone();
    wrong[0] += F::ONE;
    assert!(decoded.verify(&back, &wrong).is_err(), "wrong statement");

    // Key: wrong tag, wrong descriptor, truncated, extended.
    let dec_key = |b: &[u8], tag: u16, desc: &[u8]| {
        custom_q128::decode_verifier_key(config(), b, tag, desc, limits()).is_ok()
    };
    assert!(!dec_key(&key, TAG + 1, DESCRIPTOR), "key tag");
    assert!(!dec_key(&key, TAG, b"other"), "key descriptor");
    for cut in [0, 1, key.len() / 2, key.len() - 1] {
        assert!(
            !dec_key(&key[..cut], TAG, DESCRIPTOR),
            "key truncated at {cut}"
        );
    }
    let mut long = key.clone();
    long.push(0);
    assert!(!dec_key(&long, TAG, DESCRIPTOR), "key extended");

    // Proof: wrong tag, truncated, extended; flipped bytes fail decoding or verification.
    let accepts = |b: &[u8]| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            custom_q128::decode_proof(&decoded, b, TAG, limits())
                .is_ok_and(|p| decoded.verify(&p, &statement).is_ok())
        }))
        .unwrap_or(false)
    };
    assert!(custom_q128::decode_proof(&decoded, &bytes, TAG + 1, limits()).is_err());
    for cut in [0, 1, bytes.len() / 2, bytes.len() - 1] {
        assert!(!accepts(&bytes[..cut]), "proof truncated at {cut}");
    }
    let mut long = bytes.clone();
    long.push(0);
    assert!(!accepts(&long), "proof extended");
    for pos in [16, bytes.len() / 3, bytes.len() / 2, bytes.len() - 5] {
        let mut t = bytes.clone();
        t[pos] ^= 0x01;
        assert!(!accepts(&t), "proof tampered at byte {pos}");
    }
}
