//! Transaction proof encoding vectors (spec 04 §4.1 **Proof encoding**, D199).
//!
//! `tests/vectors/tx_proof_{2,8}to2.bin` are real proofs of `testkit::honest(n_in, SEED)`,
//! written once by the bincode 1.3.3 encoder that defined the format (`write_proof_vectors`).
//! Their SHA-256 is pinned: the decoder must accept them, the proofs must verify, and
//! re-encoding must give the same bytes, so any change of the encoding (or of the decoder's
//! accepted set for honest proofs) fails here.

use kd_circuit::{StarkProver, StarkVerifier, codec, testkit};
use sha2::{Digest, Sha256};

/// The testkit seed of the statements and the prover seed of the vectors.
const SEED: u64 = 199;

/// (n_in, file, SHA-256 of the file).
const VECTORS: [(usize, &str, &str); 2] = [
    (
        2,
        "tx_proof_2to2.bin",
        "6adad9dba114e7c7c44f38533f8303ce375b0a041303b59b25293b97f92ea836",
    ),
    (
        8,
        "tx_proof_8to2.bin",
        "aeed768bec89901b1fb92b794f45c3cd5b35574b6ba98739c784eb10ca2288ed",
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
        let proof = codec::decode(&bytes).expect("decode");
        assert_eq!(
            codec::encode(&proof).expect("encode"),
            bytes,
            "{file}: re-encoding"
        );
        let t = testkit::honest(n_in, SEED);
        v.verify_bytes(&t.statement, &bytes)
            .unwrap_or_else(|e| panic!("{file}: does not verify: {e:?}"));
    }
}

/// Writes the vector files (run once, with the encoder that defines the format):
/// `KD_WRITE_PROOF_VECTORS=1 cargo test --release -p kd-circuit --test proof_vectors -- --ignored`.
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
