//! Writes the seed inputs that need the real code to build (fixture blocks of
//! `kd_fuzz::Chain`, real transaction proofs, optionally a real epoch proof, a wallet file and
//! header) into `<corpus>/<target>/`. The seeds taken from the committed vector files come from
//! `fuzz/seed_corpus.py`.
//!
//! It is a libFuzzer binary that does all its work in the target's `init`:
//! `KD_FUZZ_SEED_OUT=<corpus dir> [KD_FUZZ_SEED_EPOCH=1] gen_seeds -runs=0`
//! (`scripts/fuzz.sh seed`). `scripts/fuzz.sh seed` builds it with `cargo fuzz build` next to
//! the targets; `seed --epoch` builds it as a plain optimised native binary (no coverage
//! instrumentation, no debug assertions), as the v1 key generation and the epoch proof take
//! hours in the fuzz build.
#![no_main]

use std::fs;
use std::path::{Path, PathBuf};

use kd_circuit::StarkProver;
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::state::{ChainState, EPOCH_SYSTEM_ID, genesis_block};
use kd_core::types::{EpochProof, Proof, Tx, Witness, encode_witnesses};
use kd_epoch::native::ChainTracker;
use kd_epoch::statement::{Dig8, bytes_of, elements_n};
use kd_epoch::{NoStore, ParamSet, Prover};
use kd_fuzz::{Chain, MockVerifier, OfflineNode, PD_AGG, WALLET_PASSWORD};
use kd_p2p::Message;
use kd_p2p::message::TxWithWitness;

fn put(root: &Path, target: &str, name: &str, bytes: &[u8]) {
    let dir = root.join(target);
    fs::create_dir_all(&dir).expect("corpus dir");
    fs::write(dir.join(name), bytes).expect("write seed");
    println!("{target}/{name}: {} bytes", bytes.len());
}

fn tx_message(tx: &Tx, w: &Witness) -> Vec<u8> {
    Message::Tx(Box::new(TxWithWitness {
        tx: tx.clone(),
        witness: w.clone(),
    }))
    .encode()
}

libfuzzer_sys::fuzz_target!(init: generate(), |_data: &[u8]| {});

fn generate() {
    let root = PathBuf::from(std::env::var("KD_FUZZ_SEED_OUT").expect("KD_FUZZ_SEED_OUT"));
    let epoch = std::env::var("KD_FUZZ_SEED_EPOCH").is_ok_and(|v| v == "1");

    // Consensus fixtures.
    let c = Chain::get();
    for (name, blk) in [("empty", &c.empty), ("with_tx", &c.with_tx)] {
        let (h, b, w) = blk;
        put(
            &root,
            "consensus_block",
            name,
            &kd_fuzz::encode_block_input(blk),
        );
        put(
            &root,
            "consensus_block",
            &format!("{name}_header"),
            &h.encode(),
        );
        put(
            &root,
            "core_header",
            &format!("fixture_{name}"),
            &h.encode(),
        );
        put(
            &root,
            "core_block_body",
            &format!("fixture_{name}"),
            &b.encode(),
        );
        put(
            &root,
            "core_coinbase",
            &format!("fixture_{name}"),
            &b.coinbase.encode(),
        );
        let mut ws = vec![u8::try_from(w.len()).unwrap_or(u8::MAX)];
        ws.extend_from_slice(&encode_witnesses(w));
        put(&root, "core_witness", &format!("fixture_body_{name}"), &ws);
        for (i, tx) in b.txs.iter().enumerate() {
            put(
                &root,
                "core_tx",
                &format!("fixture_{name}_{i}"),
                &tx.encode(),
            );
            put(
                &root,
                "p2p_message",
                &format!("fixture_tx_{name}_{i}"),
                &tx_message(tx, &w[i]),
            );
        }
    }

    // Encodings of the differential codec target's samples (D199).
    for (k, s) in kd_fuzz::codec_diff::samples().iter().enumerate() {
        let bytes = kd_circuit::codec::wire::to_bytes(s).expect("sample encodes");
        put(&root, "codec_wire_diff", &format!("sample_{k}"), &bytes);
    }

    // Real transaction proofs of statements other than the fixed ones of the proof targets
    // (testkit seed 2 instead of 1).
    let prover = StarkProver::new();
    for n_in in [2usize, 8] {
        let t = kd_circuit::testkit::honest(n_in, 2);
        let bytes = prover
            .prove_bytes(&t.statement, &t.witness)
            .expect("honest transaction proves");
        put(&root, "circuit_proof", &format!("real_{n_in}to2"), &bytes);
        put(
            &root,
            "codec_proof_diff",
            &format!("real_{n_in}to2"),
            &bytes,
        );
        let w = Witness {
            proofs: vec![Proof {
                system_id: kd_consensus::state::TX_SYSTEM_ID,
                bytes: bytes.clone(),
            }],
        };
        put(
            &root,
            "core_witness",
            &format!("real_{n_in}to2"),
            &w.encode(),
        );
    }

    // Honest authorization signatures of the fixture keys (`crypto_authsig`).
    for (k, (_, sigs)) in kd_fuzz::AuthSigFixture::get().keys.iter().enumerate() {
        for s in sigs {
            put(
                &root,
                "crypto_authsig",
                &format!("real_key{k}_h{}_q{}", s.h, s.q),
                &s.to_bytes(),
            );
        }
    }

    // Wallet header and wallet file.
    let params = kd_wallet::crypt::KdfParams::generate().expect("kdf params");
    let cipher = params.derive(WALLET_PASSWORD.as_bytes()).expect("derive");
    let header = kd_wallet::crypt::encode_header(&params, &cipher).expect("header");
    put(&root, "wallet_header", "real", &header);
    let tmp = std::env::temp_dir().join(format!("kd-fuzz-seed-{}", std::process::id()));
    fs::create_dir_all(&tmp).expect("tmp dir");
    let path = tmp.join("wallet.redb");
    let w = kd_wallet::Wallet::restore(
        Some(&path),
        WALLET_PASSWORD,
        kd_fuzz::wallet_config(),
        Box::new(OfflineNode),
        &kd_fuzz::wallet_phrase(),
        "",
    )
    .expect("wallet");
    drop(w);
    put(
        &root,
        "wallet_file",
        "real",
        &fs::read(&path).expect("wallet file"),
    );
    let _ = fs::remove_dir_all(&tmp);

    // Last: slow (key generation of the 29 v1 relations plus an epoch proof: ~7 min and ~5 GB
    // with 6 threads in the optimised build on the build server, hours in the fuzz build).
    if epoch {
        let e = real_epoch_proof();
        put(&root, "epoch_proof", "real_e0", &e.proof.bytes);
        put(&root, "core_epoch_proof", "real_e0", &e.encode());
        put(
            &root,
            "p2p_message",
            "real_epoch_proof",
            &Message::EpochProof(e).encode(),
        );
    }
}

/// A real v1 chain proof `B_0` of epoch 0 of a devnet chain of empty blocks with the fixture
/// parameters (`Chain::params`), paid to `PD_AGG` (the chain proof of another statement than
/// the fixed ones of `epoch_proof`).
fn real_epoch_proof() -> EpochProof {
    let c = PoseidonCrypto;
    let params = Chain::params();
    let (gh, gb) = genesis_block(&params, &c, Chain::GENESIS_PD);
    let mut time = gh.timestamp;
    let state = ChainState::from_genesis(params.clone(), &c, &gh, &gb).expect("genesis");
    let mut tracker = ChainTracker::from_genesis(state, &gh).expect("tracker");
    tracker.set_retain(u64::MAX);
    let data = loop {
        if let Some(d) = tracker.epoch_data(0) {
            break d;
        }
        assert!(
            tracker.state().tip().height <= 2 * params.epoch_len,
            "epoch 0 never completes"
        );
        time += Chain::SPACING;
        let (h, b, w) = tracker
            .state()
            .assemble_block(&c, &[], vec![], Chain::MINER, vec![], time)
            .expect("assemble");
        tracker
            .apply(&c, &MockVerifier, &h, &b, &w, &[0; 32])
            .expect("valid empty block");
    };
    let prover = Prover::new(ParamSet::V1, &mut |g| {
        println!("keygen {} {:?}", g.id.name(), g.heights);
    })
    .expect("v1 key generation");
    let pd: Dig8 = elements_n::<8>(&PD_AGG).expect("PD_AGG is canonical");
    let out = prover
        .prove_epoch(&data, None, &pd, &mut NoStore, &mut |_| {})
        .expect("epoch 0 proves");
    let payees = out
        .payees
        .iter()
        .map(|p| {
            let mut b = [0u8; 32];
            b.copy_from_slice(&bytes_of(p));
            b
        })
        .collect();
    EpochProof {
        epoch: 0,
        n_leaves: out.n,
        payees,
        proof: Proof {
            system_id: EPOCH_SYSTEM_ID,
            bytes: out.chain.bytes,
        },
    }
}
