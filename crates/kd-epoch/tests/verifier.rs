//! The chain-proof verifier (05 §5.10, 04 §4.5.5): honest `B_0` and `C_1` proofs verify against
//! the statement the node computes; a wrong `E`, `R`, `A`, `vk`, `Y`, `n` or `d`, a `B` proof
//! for `E ≥ 1`, a `C` proof for `E = 0`, another system id, oversize, non-canonical or
//! non-canonically encoded proofs are rejected.

mod common;

use common::{System, bytes, pd, proof, u32s};
use kd_core::statement::CHAIN_STATEMENT_LEN;
use kd_core::types::{MAX_EPOCH_PROOF_BYTES, Proof};
use kd_epoch::EpochVerifier;
use kd_epoch::statement::{ChainStmt, ZERO};
use p3_field::PrimeCharacteristicRing;

/// The consensus statement of `st`.
fn chain_statement(st: &ChainStmt) -> kd_core::statement::ChainStatement {
    let b = |d: &kd_epoch::statement::Digest| kd_epoch::statement::digest_bytes(d);
    kd_core::statement::ChainStatement {
        epoch: st.epoch,
        state_root: b(&st.r),
        accumulator: b(&st.a),
        vk: b(&st.vk),
        payees: b(&st.y),
        n_leaves: u64::from(st.n),
    }
}

#[test]
fn chain_verifier_checks_every_statement_field_and_the_encoding() {
    let sys = System::new();
    let pc = pd(70);
    let t0 = sys.root(0, sys.r0, false);
    let b0 = sys.base(&t0, &pc);
    let t1 = sys.root(1, b0.chain().r, true);
    let c1 = sys.step(&b0, &sys.b.relation.verifier, &t1, &pc);
    let v =
        EpochVerifier::with_relations(common::SET, sys.b.relation.clone(), sys.c.relation.clone())
            .expect("verifier");
    v.self_check().expect("self check");
    assert_eq!(
        v.vk_c().expect("vk_c"),
        kd_epoch::chain::vk_bytes(&sys.c.relation.verifier).expect("vk")
    );
    let (e0, e1) = (b0.chain(), c1.chain());
    let pb = proof(&bytes(&sys.b.relation, &b0.proof));
    let pcf = proof(&bytes(&sys.c.relation, &c1.proof));
    v.verify_elements(&u32s(&e0), &pb).expect("B_0 verifies");
    v.verify_elements(&u32s(&e1), &pcf).expect("C_1 verifies");

    // Every field of the statement.
    let one = kd_epoch::config::F::ONE;
    let cases: Vec<(&str, ChainStmt)> = vec![
        ("E", ChainStmt { epoch: 2, ..e1 }),
        ("R", ChainStmt { r: e0.r, ..e1 }),
        ("A", ChainStmt { a: e0.a, ..e1 }),
        ("vk", ChainStmt { vk: ZERO, ..e1 }),
        (
            "vk = S12(DS_VK, commit(B))",
            ChainStmt {
                vk: kd_epoch::chain::vk_digest(&sys.b.relation.verifier).expect("b"),
                ..e1
            },
        ),
        (
            "Y",
            ChainStmt {
                y: {
                    let mut y = e1.y;
                    y[3] += one;
                    y
                },
                ..e1
            },
        ),
        ("n", ChainStmt { n: e1.n + 1, ..e1 }),
        ("d", ChainStmt { d: e1.d + 1, ..e1 }),
    ];
    for (what, s) in &cases {
        assert!(
            v.verify_elements(&u32s(s), &pcf).is_err(),
            "wrong {what} accepted"
        );
    }
    // Q3 condition C1 inside the batch-STARK (D141). The comparisons above reject a wrong
    // statement before the proof is looked at; here the attached and the expected statement
    // are changed together, so each of the 56 elements must be rejected by the proof itself
    // (the transcript, which absorbs the statement before the first challenge, or the
    // statement AIR), not by the attached-statement comparison.
    for (relation, node) in [(&sys.b.relation, &b0), (&sys.c.relation, &c1)] {
        let idx = relation
            .verifier
            .statement_layout()
            .table_instance()
            .expect("statement table")
            - p3_circuit_prover::batch_stark_prover::NUM_PRIMITIVE_TABLES;
        let enc = bytes(relation, &node.proof);
        let honest = relation.decode_proof(&enc).expect("decode");
        relation.verify(&honest, &node.el).expect("honest proof");
        for k in 0..node.el.len() {
            let mut el = node.el.clone();
            el[k] += one;
            let mut p = relation.decode_proof(&enc).expect("decode");
            p.non_primitives[idx].public_values.clone_from(&el);
            match relation.verify(&p, &el) {
                Ok(()) => panic!("{}: statement element {k} not bound", relation.name()),
                Err(e) => assert!(
                    !e.to_string().contains("attached Statement values differ"),
                    "{}: element {k} rejected only by the attached-statement check",
                    relation.name()
                ),
            }
        }
    }
    // A B proof for E ≥ 1 and a C proof for E = 0 (each with its own statement otherwise).
    assert!(
        v.verify_elements(&u32s(&ChainStmt { epoch: 1, ..e0 }), &pb)
            .is_err()
    );
    assert!(
        v.verify_elements(&u32s(&ChainStmt { epoch: 0, ..e1 }), &pcf)
            .is_err()
    );
    assert!(v.verify_elements(&u32s(&e0), &pcf).is_err());
    assert!(v.verify_elements(&u32s(&e1), &pb).is_err());
    // The length of the statement: one element short and one too many (D376 removed the zero
    // tail, so the statement ends with N and D).
    let n = CHAIN_STATEMENT_LEN;
    let mut long = u32s(&e1);
    assert_eq!(long.len(), n);
    long.push(0);
    for s in [&u32s(&e1)[..n - 1], &long[..]] {
        let e = v.verify_elements(s, &pcf).expect_err("statement length");
        assert!(
            e.to_string().contains("statement length"),
            "{}: {e}",
            s.len()
        );
    }
    // Non-canonical statement elements (≥ p), even where p − x would be the right value; the
    // last two are N and D.
    for i in [0usize, 4, 30, 45, 52, n - 2, n - 1] {
        let mut s = u32s(&e1);
        s[i] = s[i].wrapping_add(kd_crypto::poseidon::P);
        let e = v
            .verify_elements(&s, &pcf)
            .expect_err("non-canonical element accepted");
        assert!(e.to_string().contains("non-canonical"), "element {i}: {e}");
    }
    // System id, size, trailing bytes, truncation.
    assert!(
        v.verify_elements(
            &u32s(&e1),
            &Proof {
                system_id: 1,
                ..pcf.clone()
            }
        )
        .is_err()
    );
    let max = usize::try_from(MAX_EPOCH_PROOF_BYTES).expect("max");
    let mut big = pcf.bytes.clone();
    big.resize(max + 1, 0);
    assert!(v.verify_elements(&u32s(&e1), &proof(&big)).is_err());
    let mut trailing = pcf.bytes.clone();
    trailing.push(0);
    assert!(v.verify_elements(&u32s(&e1), &proof(&trailing)).is_err());
    assert!(
        v.verify_elements(&u32s(&e1), &proof(&pcf.bytes[..pcf.bytes.len() - 1]))
            .is_err()
    );
    assert!(v.verify_elements(&u32s(&e1), &proof(&[])).is_err());

    // The consensus entry point: the statement is exactly `ChainStatement::to_elements`.
    for (s, p) in [(&e0, &pb), (&e1, &pcf)] {
        let cs = chain_statement(s);
        let r = v.verify(&cs, p);
        assert_eq!(cs.to_elements(), u32s(s));
        r.expect("verify(ChainStatement)");
        assert!(kd_circuit::EpochProofVerifier::verify_epoch(&v, &cs, p));
        let wrong = kd_core::statement::ChainStatement {
            epoch: s.epoch + 5,
            ..cs
        };
        assert!(v.verify(&wrong, p).is_err());
    }

    // The consensus verifier without pinned keys rejects everything but starts.
    let v1 = EpochVerifier::v1();
    if kd_epoch::keys::pins(&kd_epoch::ParamSet::V1).is_none() {
        v1.self_check().expect("no pins: nothing to check");
        assert!(v1.verify_elements(&u32s(&e1), &pcf).is_err());
    } else {
        v1.self_check().expect("pinned keys decode");
    }
    eprintln!("verifier cases done");
}
