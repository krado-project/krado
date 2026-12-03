//! The signature slot (spec 04 §4.2 constraints 12–15, D153): it verifies native signatures,
//! binds them to `txid`, to the type-1 owner key and to the key's height, rejects forgeries,
//! and a transaction with a type-1 input has the same public data as any other.

use kd_core::keys::payment_destination;
use kd_core::note::note_commitment;
use kd_crypto::poseidon::{self as native, DS_NK, DS_OK, Fe};
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use super::{air, base_wf, params, pv_from, rebuild_tree, violations};
use crate::hwsig::{self, D8, SigningKey};
use crate::layout::{self, slot};
use crate::poseidon::{F, ROWS_PER_PERM};
use crate::stark::{StarkProver, StarkVerifier};
use crate::testkit::honest;
use crate::trace::{SlotW, Tamper, WitnessF, generate};

fn to_fe(x: &[F]) -> Vec<Fe> {
    x.iter()
        .map(|v| Fe::new(v.as_canonical_u32()).expect("canonical"))
        .collect()
}

fn seed(s: u32) -> D8 {
    core::array::from_fn(|k| Fe::reduce_u32(s * 100 + u32::try_from(k).expect("k")))
}

/// A 2→2 (or 8→2) witness whose input 0 is a type-1 note of `key`, signed by `sig`.
fn type1(n_in: usize, sig: &hwsig::Signature) -> (crate::testkit::Tx, WitnessF, Vec<F>) {
    let tx = honest(n_in, 77);
    let mut wf = base_wf(&tx);
    wf.slot = SlotW::from_sig(sig);
    wf.inputs[0].ty = F::ONE;
    let height = air(n_in).height();
    rebuild_tree(&mut wf, Tamper::None, height);
    let (_, comp) = generate(&wf, height, Tamper::None);
    let pv = pv_from(&tx.statement, &wf, &comp, 0);
    (tx, wf, pv)
}

#[test]
fn signer_signature_verifies_in_the_air() {
    let mut key = SigningKey::generate(seed(1), 4).expect("key");
    // Leaves 0..3 sign other transactions first.
    for t in 0..3u8 {
        key.sign(&[t; 32]).expect("leaf");
    }
    for n_in in [2, 8] {
        let txid = honest(n_in, 77).statement.txid;
        let sig = key.sign(&txid).expect("leaf");
        assert!(hwsig::verify(&key.auth_root(), &txid, &sig));
        let (_, wf, pv) = type1(n_in, &sig);
        let a = air(n_in);
        let (trace, comp) = generate(&wf, a.height(), Tamper::None);
        assert_eq!(to_fe(&comp.auth_root), key.auth_root().to_vec());
        // The input's leaf is the note commitment under ok = H(DS_OK, [1] ‖ A ‖ nk).
        let i0 = &wf.inputs[0];
        let nk = native::sponge_digest(DS_NK, &to_fe(&i0.sk)).expect("nk");
        let mut x = vec![Fe::ONE];
        x.extend_from_slice(&key.auth_root());
        x.extend_from_slice(&nk);
        let ok = native::sponge_digest(DS_OK, &x).expect("ok");
        let d: [Fe; 4] = to_fe(&i0.d).try_into().expect("4");
        let pd = payment_destination(&ok, &d).expect("pd");
        let rho: D8 = to_fe(&i0.rho).try_into().expect("8");
        let rcm: D8 = to_fe(&i0.rcm).try_into().expect("8");
        let v =
            i0.v.iter()
                .rev()
                .fold(0u64, |acc, l| (acc << 16) | u64::from(l.as_canonical_u32()));
        let cm = note_commitment(&pd, v, &rho, &rcm).expect("cm");
        assert_eq!(to_fe(&comp.leaves[0]), cm.to_vec());
        assert_eq!(
            violations(&a, &trace, &pv),
            0,
            "{n_in}-input type-1 witness"
        );
        if n_in == 2 {
            let proof = StarkProver::with_params(params())
                .insecure_seeded(5)
                .prove_with_air(&a, trace, &pv)
                .expect("prove");
            let verifier = StarkVerifier::with_params(params());
            assert!(verifier.verify_proof_with_air(&a, &proof, &pv).is_ok());
        }
    }
}

#[test]
fn dummy_slot_is_a_valid_one_time_signature() {
    for n_in in [2, 8] {
        let tx = honest(n_in, 3);
        let wf = base_wf(&tx);
        let a = air(n_in);
        let (trace, comp) = generate(&wf, a.height(), Tamper::None);
        let auth: D8 = to_fe(&comp.auth_root).try_into().expect("8");
        let dummy = hwsig::dummy_signature(crate::testkit::test_dummy_seed(1), &tx.statement.txid);
        assert_eq!(dummy.h, 0);
        assert!(hwsig::verify(&auth, &tx.statement.txid, &dummy));
        let pv = crate::witness::public_values(&tx.statement).expect("pv");
        assert_eq!(violations(&a, &trace, &pv), 0);
    }
}

#[test]
fn forgeries_are_rejected() {
    let mut key = SigningKey::generate(seed(2), 4).expect("key");
    let tx = honest(2, 77);
    let sig = key.sign(&tx.statement.txid).expect("leaf");
    let (_, wf, pv) = type1(2, &sig);
    let a = air(2);
    let bad = |wf: &WitnessF| {
        let (trace, _) = generate(wf, a.height(), Tamper::None);
        violations(&a, &trace, &pv)
    };
    assert_eq!(bad(&wf), 0);
    // Another transaction's signature from the same key.
    let mut w = wf.clone();
    w.slot = SlotW::from_sig(&key.sign(&[9u8; 32]).expect("leaf"));
    assert!(bad(&w) > 0, "signature on another txid");
    // A valid signature of another key on this txid: the note's owner key differs.
    let mut other = SigningKey::generate(seed(3), 4).expect("key");
    let mut w = wf.clone();
    w.slot = SlotW::from_sig(&other.sign(&tx.statement.txid).expect("leaf"));
    assert!(bad(&w) > 0, "another key");
    // A changed chain value, randomizer, path node or leaf index.
    for k in [0, 77, 151] {
        let mut w = wf.clone();
        w.slot.chains[k][3] += F::ONE;
        assert!(bad(&w) > 0, "chain {k}");
    }
    let mut w = wf.clone();
    w.slot.rho[0] += F::ONE;
    assert!(bad(&w) > 0, "rho");
    let mut w = wf.clone();
    w.slot.path[2][0] += F::ONE;
    assert!(bad(&w) > 0, "path");
    let mut w = wf.clone();
    w.slot.q += F::ONE;
    assert!(bad(&w) > 0, "leaf index");
    // A different height (auth root binds h); a leaf index beyond 2^h (pass-through levels).
    let mut w = wf.clone();
    w.slot.h = 5;
    assert!(bad(&w) > 0, "height");
    let mut w = wf.clone();
    w.slot.q += F::from_u32(16);
    assert!(bad(&w) > 0, "index beyond the tree");
    // Type 1 with the type flag cleared: ok absorbs ak, the leaf changes.
    let mut w = wf.clone();
    w.inputs[0].ty = F::ZERO;
    assert!(bad(&w) > 0, "type 0");
    // Dominating digest bits: flip β of a 0-chain to 1 (reveal the end without the step).
    let (mut trace, _) = generate(&wf, a.height(), Tamper::None);
    let k = (0..hwsig::N_CHAINS)
        .find(|&k| {
            trace.values[(slot::step_row(k) + ROWS_PER_PERM - 1) * layout::TRACE_WIDTH + slot::BETA]
                == F::ZERO
        })
        .expect("a zero bit");
    trace.values[(slot::step_row(k) + ROWS_PER_PERM - 1) * layout::TRACE_WIDTH + slot::BETA] =
        F::ONE;
    assert!(violations(&a, &trace, &pv) > 0, "flipped bit");
    // AR is constant after the slot.
    let (mut trace, _) = generate(&wf, a.height(), Tamper::None);
    let row = layout::input_row(1) + 3;
    trace.values[row * layout::TRACE_WIDTH + layout::AR] += F::ONE;
    assert!(violations(&a, &trace, &pv) > 0, "AR jump");
}

/// The prover API end to end: a type-1 note signed by its key proves and verifies in both
/// shapes; without the signature, with another key's signature, with a signature on another
/// transaction or with the type flag cleared it does not prove.
#[test]
fn authorized_spend_end_to_end() {
    use crate::error::CircuitError;
    use crate::testkit::build_tx_auth;
    let mut key = SigningKey::generate(seed(5), 3).expect("key");
    let verifier = StarkVerifier::new();
    for n_in in [2, 8] {
        let mut ins = vec![(5_000_000u64, false); n_in];
        ins[n_in - 1] = (0, true);
        let tx = build_tx_auth(
            40 + n_in as u64,
            &ins,
            [3_000_000, 1_000_000],
            &[0],
            Some(&mut key),
        );
        let prover = StarkProver::new().insecure_seeded(7);
        let bytes = prover
            .prove_bytes(&tx.statement, &tx.witness)
            .expect("authorized spend proves");
        verifier
            .verify_bytes(&tx.statement, &bytes)
            .expect("authorized spend verifies");
        let mut w = tx.witness.clone();
        w.auth = None;
        assert_eq!(
            prover.prove_bytes(&tx.statement, &w),
            Err(CircuitError::MissingSignature)
        );
        let mut other = SigningKey::generate(seed(6), 3).expect("key");
        let mut w = tx.witness.clone();
        w.auth = Some(other.sign(&tx.statement.txid).expect("leaf"));
        assert!(matches!(
            prover.prove_bytes(&tx.statement, &w),
            Err(CircuitError::Unsatisfied { .. })
        ));
        let mut w = tx.witness.clone();
        w.auth = Some(key.sign(&[0x55; 32]).expect("leaf"));
        assert!(matches!(
            prover.prove_bytes(&tx.statement, &w),
            Err(CircuitError::Unsatisfied { .. })
        ));
        let mut w = tx.witness.clone();
        w.inputs[0].authorized = false;
        assert!(matches!(
            prover.prove_bytes(&tx.statement, &w),
            Err(CircuitError::Unsatisfied { .. })
        ));
    }
}

/// A transaction with a type-1 input and one without have the same public data: the statement
/// layout, the AIR and verifier key, the proof's degree and opened-value layout; the proof
/// sizes differ only within the natural spread of hiding proofs. The dummy signature depends
/// on the prover's randomness, not on public data.
#[test]
fn authorized_and_plain_spends_look_alike() {
    use crate::testkit::build_tx_auth;
    let mut key = SigningKey::generate(seed(8), 2).expect("key");
    let ins = [(9_000_000u64, false), (0, true)];
    let auth = build_tx_auth(61, &ins, [5_000_000, 1_000_000], &[0], Some(&mut key));
    let plain = build_tx_auth(61, &ins, [5_000_000, 1_000_000], &[], None);
    let pa = crate::witness::public_values(&auth.statement).expect("pv");
    let pp = crate::witness::public_values(&plain.statement).expect("pv");
    assert_eq!(pa.len(), pp.len());
    let prover = StarkProver::new().insecure_seeded(3);
    let decode = |tx: &crate::testkit::Tx| {
        let b = prover
            .prove_bytes(&tx.statement, &tx.witness)
            .expect("prove");
        (crate::codec::decode(&b).expect("decode"), b.len())
    };
    let ((a, la), (p, lp)) = (decode(&auth), decode(&plain));
    assert_eq!(a.degree_bits, p.degree_bits);
    let ov = |x: &crate::codec::TxProof| {
        let o = &x.opened_values;
        (
            o.trace_local.len(),
            o.trace_next.as_ref().map(Vec::len),
            o.quotient_chunks.iter().map(Vec::len).collect::<Vec<_>>(),
        )
    };
    assert_eq!(ov(&a), ov(&p));
    assert!(la.abs_diff(lp) < 8_192, "proof sizes {la} / {lp}");
    let w1 = crate::witness::from_core(
        &plain.statement,
        &plain.witness,
        &crate::testkit::test_dummy_seed(1),
    )
    .expect("witness");
    let w2 = crate::witness::from_core(
        &plain.statement,
        &plain.witness,
        &crate::testkit::test_dummy_seed(2),
    )
    .expect("witness");
    assert_ne!(w1.slot, w2.slot);
}
