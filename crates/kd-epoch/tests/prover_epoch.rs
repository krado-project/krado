//! End to end under `ParamSet::TEST`: a devnet chain (`support::chain`) → `ChainTracker` epoch
//! data → `Prover::prove_epoch` for epochs 0, 1, 2 (`B_0 → C_1 → C_2` over real transition
//! trees of the canonical shape) → the chain verifier accepts each chain proof against the
//! statement the consensus computes from headers (`R_{last(E)}`, `A_E`, `VK_C`, the positional
//! `Y`, `n`, `d(n)`) and rejects it for any other epoch, state, accumulator or payee list.
//! The per-node API is exercised by `prove_epoch` itself; the resumable store by a second run.
//!
//! Heavy (key generation of all 29 relations plus some 20 node proofs): run with
//! `cargo test --release -p kd-epoch --test prover_epoch -- --ignored --nocapture`.

mod support;

use std::collections::BTreeMap;

use kd_consensus::sigma::elements;
use kd_core::types::Proof;
use kd_epoch::config::F;
use kd_epoch::prover::{NodeStore, Progress, Prover};
use kd_epoch::statement::{ChainStmt, Pd, digest_bytes, elements_n, positional_y, root_level};
use kd_epoch::{EpochVerifier, ParamSet, RelationId};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use support::chain::{BlockPlan, Builder, Scenario, devnet};

#[derive(Default)]
struct MemStore(BTreeMap<(usize, usize), Vec<u8>>);

impl NodeStore for MemStore {
    fn load(&self, level: usize, index: usize) -> Option<Vec<u8>> {
        self.0.get(&(level, index)).cloned()
    }
    fn save(&mut self, level: usize, index: usize, bytes: &[u8]) -> Result<(), String> {
        self.0.insert((level, index), bytes.to_vec());
        Ok(())
    }
}

fn scenario() -> Scenario {
    let params = devnet(8);
    let blocks = (1..=24u64)
        .map(|h| BlockPlan {
            txs: Vec::new(),
            claims: 0,
            miner_outputs: usize::try_from(h % 5).unwrap_or(0),
            extra_nonce: usize::try_from(h % 3).unwrap_or(0),
        })
        .collect();
    Scenario {
        params,
        seed: 7,
        blocks,
    }
}

fn u32s(e: &[F]) -> Vec<u32> {
    e.iter().map(|x| x.as_canonical_u32()).collect()
}

#[test]
#[ignore = "heavy: key generation of 29 relations and ~20 node proofs under ParamSet::TEST"]
fn epochs_prove_and_verify_against_the_consensus_statement() {
    let chain = Builder::build(&scenario());
    let set = ParamSet::TEST;
    let t = std::time::Instant::now();
    let prover = Prover::new(set, &mut |g| {
        eprintln!("keygen {} {:?}", g.id.name(), g.heights)
    })
    .expect("prover");
    eprintln!("keygen {:.1} s", t.elapsed().as_secs_f64());
    let verifier = EpochVerifier::with_relations(
        set,
        prover.relation(RelationId::Base).expect("B").clone(),
        prover.relation(RelationId::Chain).expect("C").clone(),
    )
    .expect("verifier");
    let vk = prover.vk().expect("vk");
    let econ = chain.tracker.state().econ();
    let mut prev = None;
    for e in 0..3u64 {
        let data = chain.tracker.epoch_data(e).expect("epoch data");
        let pd: Pd = core::array::from_fn(|i| F::from_u64(10 * e + i as u64 + 1));
        let mut store = MemStore::default();
        let out = prover
            .prove_epoch(&data, prev.as_ref(), &pd, &mut store, &mut |p| {
                if let Progress::Node(n) = p {
                    eprintln!(
                        "E{e} node ({}, {}) {:.2} s {} B",
                        n.level,
                        n.index,
                        n.prove.as_secs_f64(),
                        n.bytes
                    );
                }
            })
            .expect("prove epoch");
        assert_eq!(out.d, root_level(out.n));
        // The statement the consensus computes from headers and the proof's list.
        let (r_last, a_e) = econ.epoch_commitment(e).expect("epoch commitment");
        let y = positional_y(out.n, &out.payees).expect("Y");
        // The circuit's positional digest equals the consensus one (kd-consensus::payee).
        let pd_bytes: Vec<[u8; kd_core::field::WIDE_BYTES]> = out
            .payees
            .iter()
            .map(|p| {
                let mut b = [0u8; kd_core::field::WIDE_BYTES];
                b.copy_from_slice(&kd_epoch::statement::bytes_of(p));
                b
            })
            .collect();
        assert_eq!(
            kd_consensus::payee::payee_digest(
                &kd_consensus::crypto::PoseidonCrypto,
                out.n,
                &pd_bytes
            ),
            Some(digest_bytes(&y))
        );
        let expected = ChainStmt {
            epoch: e,
            r: elements_n(&r_last).expect("R"),
            a: elements_n(&a_e).expect("A"),
            vk,
            y,
            n: u32::try_from(out.n).expect("n"),
            d: out.d,
        };
        assert_eq!(out.chain.chain_statement(), Some(expected));
        let proof = Proof {
            system_id: 2,
            bytes: out.chain.bytes.clone(),
        };
        verifier
            .verify_elements(&u32s(&expected.to_elements()), &proof)
            .expect("chain proof verifies");
        // The consensus entry point with the statement the node assembles.
        let cs = kd_core::statement::ChainStatement {
            epoch: e,
            state_root: r_last,
            accumulator: a_e,
            vk: digest_bytes(&vk),
            payees: digest_bytes(&y),
            n_leaves: out.n,
        };
        assert_eq!(cs.to_elements(), u32s(&expected.to_elements()));
        verifier
            .verify(&cs, &proof)
            .expect("verify(ChainStatement)");
        eprintln!(
            "epoch {e}: n = {}, d = {}, chain proof {} B, R = {}",
            out.n,
            out.d,
            out.chain.bytes.len(),
            hex::encode(&digest_bytes(&expected.r)[..8])
        );
        // Wrong statements are rejected.
        let bad = vec![
            ChainStmt {
                epoch: e + 1,
                ..expected
            },
            ChainStmt {
                r: expected.a,
                ..expected
            },
            ChainStmt {
                a: expected.r,
                ..expected
            },
            ChainStmt {
                y: expected.r,
                ..expected
            },
            ChainStmt {
                n: expected.n + 1,
                ..expected
            },
            ChainStmt {
                d: expected.d + 1,
                ..expected
            },
        ];
        for b in bad {
            assert!(
                verifier
                    .verify_elements(&u32s(&b.to_elements()), &proof)
                    .is_err(),
                "accepted a wrong statement: {b:?}"
            );
        }
        // The consensus R_{last(E)} is the header's state root.
        let last = (e + 1) * chain.params.epoch_len - 1;
        assert_eq!(
            elements(&chain.header(last).state_root).collect::<Vec<_>>(),
            u32s(&expected.r)
        );
        // Resumable: a second run reuses every stored node.
        if e == 0 {
            let mut reused = 0usize;
            let again = prover
                .prove_epoch(&data, None, &pd, &mut store, &mut |p| {
                    if let Progress::Node(n) = p
                        && n.reused
                    {
                        reused += 1;
                    }
                })
                .expect("again");
            assert!(reused > 0);
            assert_eq!(again.chain.chain_statement(), Some(expected));
        }
        prev = Some(out.chain);
    }
}
