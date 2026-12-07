//! Transaction proof encoding vectors (spec 04 §4.1 **Proof encoding**, D199).
//!
//! `tests/vectors/tx_proof_{2,8}to2.bin` are real consensus proofs (`q128::Q128Proof`, the Q128
//! geometry since D350, shapes of D390, final polynomials of D391) of `testkit::honest(n_in, SEED)`, written by `write_proof_vectors` (the
//! V1 vectors before D350 were written by the bincode 1.3.3 encoder that defined the format).
//! Their SHA-256 is pinned: the decoder must accept them, the proofs must verify, and
//! re-encoding must give the same bytes, so any change of the encoding (or of the decoder's
//! accepted set for honest proofs) fails here.

use kd_circuit::q128::Q128Proof;
use kd_circuit::{StarkProver, StarkVerifier, codec, testkit};
use sha2::{Digest, Sha256};

/// The testkit seed of the statements and the prover seed of the vectors.
const SEED: u64 = 199;

/// (n_in, file, SHA-256 of the file).
const VECTORS: [(usize, &str, &str); 2] = [
    (
        2,
        "tx_proof_2to2.bin",
        "137686e49223cb7cad8f3c9824a07fec4393668f7a645916486f820fe4553482",
    ),
    (
        8,
        "tx_proof_8to2.bin",
        "fdd07f2c783d8db1aa4944b293a5c456544289c331604a442f4c60c2040ee991",
    ),
];

fn path(file: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(file)
}

fn sha256_hex(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

#[test]
fn proof_vectors_are_pinned_and_round_trip() {
    let v = StarkVerifier::new();
    for (n_in, file, sha) in VECTORS {
        let bytes = std::fs::read(path(file)).expect("vector file");
        assert_eq!(sha256_hex(&bytes), sha, "{file}: pinned SHA-256");
        let proof: Q128Proof = codec::decode_as(&bytes).expect("decode");
        assert_eq!(
            codec::encode_as(&proof).expect("encode"),
            bytes,
            "{file}: re-encoding"
        );
        let t = testkit::honest(n_in, SEED);
        v.verify_bytes(&t.statement, &bytes)
            .unwrap_or_else(|e| panic!("{file}: does not verify: {e:?}"));
    }
}

/// The prover still writes the vectors' proofs up to the query phase: a seeded proof of each
/// vector statement equals the committed vector in everything the transcript fixes before the
/// query grinding (commitments, opened values, the randomizer's openings, the FRI commitments and
/// final polynomial, the zero-bit grinding witnesses). The query grinding witness is the first one
/// any rayon thread finds, so the queries and their openings can differ between runs; everything
/// before them is a function of the seed alone. A change of consensus (`q128::PARAMS`) proving
/// fails here, also one made by a vendored Plonky3 patch (0011 batches challenge fields of degree
/// above 8, as the Q128 field, differently).
#[test]
fn seeded_proofs_match_the_vectors_before_the_query_phase() {
    fn enc<T: serde::Serialize + ?Sized>(x: &T) -> Vec<u8> {
        codec::wire::to_bytes(x).expect("encode")
    }

    fn parts(p: &Q128Proof) -> [(&'static str, Vec<u8>); 9] {
        let (random, fri) = &p.opening_proof;
        [
            ("degree_bits", enc(&p.degree_bits)),
            ("commitments", enc(&p.commitments)),
            ("opened values", enc(&p.opened_values)),
            ("out-of-domain grinding", enc(&p.ood_pow_witness)),
            ("randomizer openings", enc(random)),
            ("FRI batching grinding", enc(&fri.batch_pow_witness)),
            ("FRI commitments", enc(&fri.commit_phase_commits)),
            ("FRI folding grinding", enc(&fri.commit_pow_witnesses)),
            ("final polynomial", enc(&fri.final_poly)),
        ]
    }

    for (n_in, file, _) in VECTORS {
        let vector: Q128Proof =
            codec::decode_as(&std::fs::read(path(file)).expect("vector file")).expect("decode");
        let t = testkit::honest(n_in, SEED);
        let fresh: Q128Proof = codec::decode_as(
            &StarkProver::new()
                .insecure_seeded(SEED)
                .prove_bytes(&t.statement, &t.witness)
                .expect("prove"),
        )
        .expect("decode");
        for ((name, a), (_, b)) in parts(&fresh).into_iter().zip(parts(&vector)) {
            assert!(a == b, "{file}: {name} differs from the vector");
        }
    }
}

/// Writes the vector files (once per change of the proof system, then pin the SHA-256):
/// `KD_WRITE_PROOF_VECTORS=1 RAYON_NUM_THREADS=1 cargo test --release -p kd-circuit --test
/// proof_vectors -- --ignored --nocapture`.
#[test]
#[ignore = "writes the vector files"]
fn write_proof_vectors() {
    if std::env::var_os("KD_WRITE_PROOF_VECTORS").is_none() {
        return;
    }
    for (n_in, file, _) in VECTORS {
        let t = testkit::honest(n_in, SEED);
        let bytes = StarkProver::new()
            .insecure_seeded(SEED)
            .prove_bytes(&t.statement, &t.witness)
            .expect("prove");
        std::fs::create_dir_all(path(file).parent().expect("dir")).expect("mkdir");
        std::fs::write(path(file), &bytes).expect("write");
        println!("{file} {} bytes sha256 {}", bytes.len(), sha256_hex(&bytes));
    }
}
