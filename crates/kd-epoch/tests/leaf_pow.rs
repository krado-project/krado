//! The query proof of work (20 bits on Q128 transaction proofs) is checked by the in-circuit
//! transaction verifier itself, not only by the native path replay: a run whose Merkle
//! siblings come from the honest proof but whose PoW witness is changed must fail at the PoW
//! `assert_zero` (not merely at the Merkle checks its changed transcript breaks later).

use kd_epoch::config::{Challenge, SPONGE_RATE, WIDTH};
use kd_epoch::gadgets::basic::Cb;
use kd_epoch::geometry::{PERM_CONFIG, enable_ops};
use kd_epoch::leaf::{TxComm, TxContext, TxInputProof, TxOpeningProof, TxProof, TxVerifierInputs};
use kd_epoch::system::ParamSet;
use p3_circuit::{CircuitError, ExprId};
use p3_field::PrimeCharacteristicRing;

#[test]
fn tx_query_pow_is_checked_in_circuit() {
    let set = ParamSet::TEST;
    assert_eq!(
        set.tx.query_pow_bits, 20,
        "Q128 transaction proofs grind 20 bits"
    );
    let tx = TxContext::new(set.tx).expect("tx context");
    let key = &tx.keys[0];
    key.check_params().expect("params");
    assert_eq!(key.fri_params().query_pow_bits(), 20);
    // A real 20-bit proof from the consensus prover (decoded twice: proofs are not `Clone`).
    let t = kd_circuit::testkit::honest(2, 0x9e3);
    let bytes = kd_circuit::StarkProver::with_params(set.tx)
        .insecure_seeded(0x9e3)
        .prove_bytes(&t.statement, &t.witness)
        .expect("tx proof");
    let decode = || kd_circuit::codec::decode_as::<TxProof>(&bytes).expect("decode");
    let pv = &kd_circuit::witness::public_values(&t.statement).expect("pv");
    let proof = &decode();

    let mut cb = Cb::new();
    enable_ops(&mut cb);
    let inputs = TxVerifierInputs::allocate(&mut cb, proof, None, key.num_public_values());
    let ops = p3_recursion::verify_p3_uni_proof_circuit::<
        kd_circuit::air::TxAir,
        kd_circuit::q128::Config,
        TxComm,
        TxInputProof,
        TxOpeningProof,
        _,
        WIDTH,
        SPONGE_RATE,
    >(
        key.config(),
        key.air(),
        &mut cb,
        &inputs.proof_targets,
        &inputs.air_public_targets,
        &None,
        key.fri_params(),
        PERM_CONFIG,
    )
    .expect("verifier circuit");
    assert!(ops.is_empty(), "rate-squeeze siblings are private inputs");
    let circuit = cb.build().expect("build");
    let siblings = key.sibling_values(proof, pv).expect("honest siblings");

    // `Ok(())`, or the runner error (`None`: a panic).
    let run = |p: &TxProof| -> Option<Result<(), CircuitError>> {
        let (pu, mut pr) = inputs.pack_values(pv, p, &None);
        pr.extend_from_slice(&siblings);
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut r = circuit.runner();
            r.set_public_inputs(&pu)?;
            r.set_private_inputs(&pr)?;
            r.run().map(|_| ())
        }))
        .ok()
    };
    // A sampled PoW bit of 1 written into the constant-zero witness: `check_pow_witness`
    // connects each sampled bit to `ExprId::ZERO`. The witness is observed before the query
    // indices are sampled, so a wrong witness also breaks the Merkle checks of the honest
    // siblings; those run later, so without the PoW assertion the error is a different one.
    let zero = circuit.expr_to_widx.get(&ExprId::ZERO).copied();
    let pow_bit = |e: &CircuitError| {
        let (z, o) = (
            format!("{:?}", Challenge::ZERO),
            format!("{:?}", Challenge::ONE),
        );
        matches!(e, CircuitError::WitnessConflict { witness_id, existing, new, .. }
            if Some(*witness_id) == zero && *existing == z && *new == o)
    };
    assert!(matches!(run(proof), Some(Ok(()))), "honest proof");
    // The native replay refuses the tampered witness too (so siblings cannot be restored from
    // it); the circuit is run with the honest siblings and must refuse at the PoW bits.
    let mut bad = decode();
    bad.opening_proof.1.query_pow_witness += kd_epoch::config::F::ONE;
    assert!(key.sibling_values(&bad, pv).is_err(), "native refuses");
    match run(&bad) {
        Some(Err(e)) => assert!(pow_bit(&e), "refused, but not by the query PoW bits: {e:?}"),
        r => panic!("in-circuit query PoW: a wrong witness gave {r:?}"),
    }
}
