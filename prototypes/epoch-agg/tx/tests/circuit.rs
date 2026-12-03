//! Honest and negative tests for the 2→2 transaction AIR.
//!
//! Every negative test builds a trace that violates exactly one constraint of spec 04 §4.2:
//! - the full AIR reports constraint failures, and the AIR with only that constraint group
//!   removed accepts the trace (so no other constraint is violated);
//! - proving fails (the debug prover checks constraints and panics) or the proof is rejected.

use std::panic::{AssertUnwindSafe, catch_unwind};

use p3_air::check_all_constraints;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use plonky3_tx::air::{Group, TxAir};
use plonky3_tx::config::Params;
use plonky3_tx::layout::pv;
use plonky3_tx::trace::{Generated, Tamper, field_carries, generate};
use plonky3_tx::witness::{TxWitness, limbs, limbs_to_u64};
use plonky3_tx::{F, deserialize_proof, prove_tx, serialize_proof, verify_tx};
use rand::SeedableRng;
use rand::rngs::StdRng;

fn test_params() -> Params {
    Params {
        log_blowup: 2,
        num_queries: 8,
        query_pow_bits: 1,
        batch_pow_bits: 1,
        commit_pow_bits: 1,
        ood_pow_bits: 1,
        max_log_arity: 2,
        log_final_poly_len: 0,
        num_random_codewords: 5,
        height: 0,
        cap_height: 0,
    }
}

fn rng(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

fn honest(dummy: bool, seed: u64) -> TxWitness {
    TxWitness::random(&mut rng(seed), dummy)
}

fn gen_with(w: &TxWitness, tamper: Tamper, seed: u64) -> (TxAir, Generated) {
    let p = test_params();
    let air = TxAir::new(p.trace_height());
    let g = generate(w, air.height(), tamper, &mut rng(seed));
    (air, g)
}

/// Prove and verify; Ok(()) only if a proof was produced and accepted.
fn prove_and_verify(air: &TxAir, g: &Generated) -> Result<(), String> {
    let p = test_params();
    let config = p.config(Some(7));
    let pvs = g.statement.to_public_values();
    let trace = g.trace.clone();
    let res = catch_unwind(AssertUnwindSafe(|| prove_tx(&config, air, trace, &pvs)));
    match res {
        Err(_) => Err("prover panicked (constraint check)".into()),
        Ok(Err(e)) => Err(format!("prover error {e:?}")),
        Ok(Ok(proof)) => {
            let bytes = serialize_proof(&proof);
            let proof = deserialize_proof(&bytes)?;
            verify_tx(&config, air, &proof, &pvs)
        }
    }
}

fn failures(air: &TxAir, g: &Generated) -> usize {
    let pvs = g.statement.to_public_values();
    check_all_constraints(air, &g.trace, &pvs, Some(10_000))
        .failures
        .len()
}

/// The core negative-test assertion.
fn assert_violates_only(w: &TxWitness, tamper: Tamper, group: Group) {
    let (air, g) = gen_with(w, tamper, 99);
    let n_full = failures(&air, &g);
    assert!(n_full > 0, "{tamper:?}: expected constraint failures");
    let relaxed = TxAir::without(air.height(), group);
    assert_eq!(
        failures(&relaxed, &g),
        0,
        "{tamper:?}: trace must satisfy every constraint outside {group:?}"
    );
    // Without the group, the bad statement is provable: the group is what rejects it.
    prove_and_verify(&relaxed, &g).expect("relaxed AIR accepts");
    let r = prove_and_verify(&air, &g);
    assert!(r.is_err(), "{tamper:?}: proof must fail");
}

// ------------------------------------------------------------------------- honest

#[test]
fn honest_two_real_inputs() {
    let w = honest(false, 1);
    let (air, g) = gen_with(&w, Tamper::None, 1);
    assert_eq!(failures(&air, &g), 0);
    prove_and_verify(&air, &g).expect("honest proof verifies");
}

#[test]
fn honest_one_real_one_dummy() {
    let w = honest(true, 2);
    let (air, g) = gen_with(&w, Tamper::None, 2);
    assert_eq!(failures(&air, &g), 0);
    prove_and_verify(&air, &g).expect("honest proof verifies");
}

#[test]
fn honest_with_borrows_and_extreme_values() {
    // Limb borrows in every position: inputs with zero low limbs, outputs with full limbs.
    // (Values changed, so the note commitments change; the generator recomputes the root.)
    let v_in = 0x0001_0000_0001_0000u64;
    let fee = 0x0000_0000_0000_ffffu64;
    let o0 = 0x0000_ffff_ffff_ffffu64;
    let mut w2 = honest(true, 3);
    w2.inputs[0].v = limbs(v_in);
    w2.outputs[0].v = limbs(o0);
    w2.outputs[1].v = limbs(v_in - fee - o0);
    w2.fee = limbs(fee);
    let vals = [
        w2.inputs[0].v,
        w2.inputs[1].v,
        w2.outputs[0].v,
        w2.outputs[1].v,
    ];
    let c = field_carries(&vals, &w2.fee);
    assert!(
        c.iter().any(|x| x.as_canonical_u32() > 1 << 30),
        "test should exercise a negative carry"
    );
    let (air, g) = gen_with(&w2, Tamper::None, 3);
    assert_eq!(failures(&air, &g), 0);
    prove_and_verify(&air, &g).expect("borrows are accepted");
    // Maximal value u64::MAX on one input is accepted too.
    let mut w3 = honest(true, 4);
    w3.inputs[0].v = limbs(u64::MAX);
    w3.outputs[0].v = limbs(u64::MAX - 5);
    w3.outputs[1].v = limbs(0);
    w3.fee = limbs(5);
    let (air, g) = gen_with(&w3, Tamper::None, 4);
    assert_eq!(failures(&air, &g), 0);
    prove_and_verify(&air, &g).expect("u64::MAX accepted");
}

#[test]
fn honest_witness_values_balance() {
    for seed in 0..20 {
        let w = honest(seed % 2 == 0, seed);
        let vin: u128 = w
            .inputs
            .iter()
            .map(|i| limbs_to_u64(&i.v).unwrap() as u128)
            .sum();
        let vout: u128 = w
            .outputs
            .iter()
            .map(|o| limbs_to_u64(&o.v).unwrap() as u128)
            .sum::<u128>()
            + limbs_to_u64(&w.fee).unwrap() as u128;
        assert_eq!(vin, vout);
    }
}

// ------------------------------------------------------------------------- 1. ak, nk

#[test]
fn c1_wrong_nk() {
    assert_violates_only(&honest(false, 10), Tamper::WrongNk(0), Group::C1);
    assert_violates_only(&honest(false, 11), Tamper::WrongNk(1), Group::C1);
}

#[test]
fn c1_ak_from_other_sk() {
    assert_violates_only(&honest(false, 12), Tamper::AkFromOtherSk(1), Group::C1);
}

// ------------------------------------------------------------------------- 2. ok

#[test]
fn c2_wrong_ok() {
    assert_violates_only(&honest(false, 20), Tamper::WrongOk(0), Group::C2);
}

// ------------------------------------------------------------------------- 3. pd

#[test]
fn c3_wrong_pd() {
    assert_violates_only(&honest(false, 30), Tamper::WrongPd(1), Group::C3);
}

// ------------------------------------------------------------------------- 4. cm

#[test]
fn c4_wrong_input_commitment() {
    assert_violates_only(&honest(false, 40), Tamper::WrongCm(0), Group::C4);
}

// ------------------------------------------------------------------------- 5. nf

#[test]
fn c5_nf_with_another_key() {
    assert_violates_only(&honest(false, 50), Tamper::NfOtherKey(0), Group::C5);
    assert_violates_only(&honest(true, 51), Tamper::NfOtherKey(1), Group::C5);
}

// ------------------------------------------------------------------------- 6. Merkle, dummy

#[test]
fn c6_path_to_different_root() {
    assert_violates_only(&honest(false, 60), Tamper::WrongRoot, Group::C6);
}

#[test]
fn c6_dummy_with_nonzero_value() {
    let mut w = honest(true, 61);
    w.inputs[1].v = limbs(5);
    let o1 = limbs_to_u64(&w.outputs[1].v).unwrap();
    w.outputs[1].v = limbs(o1 + 5);
    assert_violates_only(&w, Tamper::None, Group::C6);
}

// ------------------------------------------------------------------------- 7. booleans

#[test]
fn c7_dummy_not_boolean() {
    // Input 1 is a real note of value 0 (so dummy·v = 0) with dummy flag 2.
    let mut w = honest(false, 70);
    let v1 = limbs_to_u64(&w.inputs[1].v).unwrap();
    w.inputs[1].v = limbs(0);
    let o0 = limbs_to_u64(&w.outputs[0].v).unwrap();
    let o1 = limbs_to_u64(&w.outputs[1].v).unwrap();
    let (n0, n1) = if o0 >= v1 {
        (o0 - v1, o1)
    } else {
        (0, o1 - (v1 - o0))
    };
    w.outputs[0].v = limbs(n0);
    w.outputs[1].v = limbs(n1);
    // Input 1's note changed: re-place it as the only real input under input 0's tree is not
    // possible, so make input 0 the dummy-free tree owner and recompute the shared root by
    // regenerating both paths.
    let w = rebuild_two_real(w, 70);
    assert_violates_only(&w, Tamper::DummyNonBoolean, Group::C7);
}

#[test]
fn c7_position_bit_not_boolean() {
    // A bit of value 2 places the current node in both halves; the generator computes the
    // resulting root, so only booleanity is violated (single real input).
    assert_violates_only(&honest(true, 71), Tamper::PosBitNonBoolean(0, 5), Group::C7);
}

// ------------------------------------------------------------------------- 8. rho_out

#[test]
fn c8_rho_not_derived_from_nf0() {
    assert_violates_only(&honest(false, 80), Tamper::RhoNotFromNf(0), Group::C8);
    assert_violates_only(&honest(false, 81), Tamper::RhoNotFromNf(1), Group::C8);
}

// ------------------------------------------------------------------------- 9. cm_out

#[test]
fn c9_wrong_output_commitment() {
    assert_violates_only(&honest(false, 90), Tamper::WrongCmOut(1), Group::C9);
}

// ------------------------------------------------------------------------- 10. range

#[test]
fn c10_value_overflow_mod_p() {
    // in = 10, out0 = −1 (limb p − 1), out1 = 11: balanced mod p, inflation of 1.
    let mut w = honest(true, 100);
    w.inputs[0].v = limbs(10);
    w.fee = limbs(0);
    w.outputs[0].v = [-F::ONE, F::ZERO, F::ZERO, F::ZERO];
    w.outputs[1].v = limbs(11);
    assert_violates_only(&w, Tamper::None, Group::C10);
}

#[test]
fn c10_limb_not_canonical() {
    // A limb of 2^16 on an input keeps the integer balance but is not a 16-bit limb.
    let mut w = honest(true, 101);
    w.inputs[0].v = [F::from_u32(1 << 16), F::ZERO, F::ZERO, F::ZERO];
    w.fee = limbs(0);
    w.outputs[0].v = limbs(1 << 16);
    w.outputs[1].v = limbs(0);
    assert_violates_only(&w, Tamper::None, Group::C10);
}

#[test]
fn c10_fee_limb_out_of_range() {
    let mut w = honest(true, 102);
    w.inputs[0].v = limbs(1 << 16);
    w.fee = [F::from_u32(1 << 16), F::ZERO, F::ZERO, F::ZERO];
    w.outputs[0].v = limbs(0);
    w.outputs[1].v = limbs(0);
    assert_violates_only(&w, Tamper::None, Group::C10);
}

// ------------------------------------------------------------------------- 11. balance

#[test]
fn c11_balance_off_by_one() {
    let mut w = honest(false, 110);
    let o1 = limbs_to_u64(&w.outputs[1].v).unwrap();
    w.outputs[1].v = limbs(o1 + 1);
    assert_violates_only(&w, Tamper::None, Group::C11);
}

#[test]
fn c11_carry_out_of_range() {
    // All limbs < 2^16, balanced modulo p, but only with carries outside [−16, 16):
    // inputs 0, out1 = 1 (inflation), out0 = (a0, a1, a2, a3) chosen so that
    // −1 − a0 = c0·2^16, c0 − a1 = c1·2^16, c1 − a2 = c2·2^16, c2 − a3 = 0 in F.
    let mut r = rng(111);
    let two16 = F::from_u32(1 << 16);
    let (a0, a1, a2, a3) = loop {
        let a1: u32 = rand::RngExt::random_range(&mut r, 0..1 << 16);
        let a2: u32 = rand::RngExt::random_range(&mut r, 0..1 << 16);
        let a3: u32 = rand::RngExt::random_range(&mut r, 0..1 << 16);
        let c2 = F::from_u32(a3);
        let c1 = F::from_u32(a2) + c2 * two16;
        let c0 = F::from_u32(a1) + c1 * two16;
        let a0 = -F::ONE - c0 * two16;
        if a0.as_canonical_u32() < 1 << 16 {
            break (a0, a1, a2, a3);
        }
    };
    let mut w = honest(true, 112);
    w.inputs[0].v = limbs(0);
    w.fee = limbs(0);
    w.outputs[0].v = [a0, F::from_u32(a1), F::from_u32(a2), F::from_u32(a3)];
    w.outputs[1].v = limbs(1);
    let vals = [w.inputs[0].v, w.inputs[1].v, w.outputs[0].v, w.outputs[1].v];
    let c = field_carries(&vals, &w.fee);
    assert!(
        c.iter()
            .any(|x| (x.as_canonical_u32() + 16) % F::ORDER_U32 >= 32),
        "carries must be out of range"
    );
    assert_violates_only(&w, Tamper::None, Group::C11);
}

// ------------------------------------------------------------------------- public inputs

#[test]
fn tampered_public_inputs_rejected() {
    let p = test_params();
    let w = honest(false, 120);
    let (air, g) = gen_with(&w, Tamper::None, 120);
    let config = p.config(Some(5));
    let pvs = g.statement.to_public_values();
    let proof = prove_tx(&config, &air, g.trace.clone(), &pvs).expect("prove");
    verify_tx(&config, &air, &proof, &pvs).expect("honest verifies");
    // Every public input: txid and pool_id are bound only by Fiat–Shamir, the rest also by
    // constraints.
    for idx in [
        pv::POOL_ID,
        pv::ROOT,
        pv::nf(0),
        pv::nf(1) + 7,
        pv::cm_out(0) + 3,
        pv::cm_out(1) + 9,
        pv::FEE,
        pv::TXID,
        pv::TXID + 10,
    ] {
        let mut t = pvs.clone();
        t[idx] += F::ONE;
        assert!(
            verify_tx(&config, &air, &proof, &t).is_err(),
            "public value {idx} not bound"
        );
    }
}

// ------------------------------------------------------------------------- helpers

/// Rebuild the tree so that both inputs (with their current values) are real notes under one
/// root; keeps everything else.
fn rebuild_two_real(mut w: TxWitness, seed: u64) -> TxWitness {
    use plonky3_tx::hash::merkle_root;
    use plonky3_tx::witness::derive_input;
    let mut r = rng(seed);
    let (_, _, _, _, cm0, _) = derive_input(&w.inputs[0]);
    let (_, _, _, _, cm1, _) = derive_input(&w.inputs[1]);
    let pos0: u32 = rand::RngExt::random(&mut r);
    let pos1 = pos0 ^ 1;
    for (inp, pos) in w.inputs.iter_mut().zip([pos0, pos1]) {
        inp.pos_bits = core::array::from_fn(|k| F::from_bool((pos >> k) & 1 == 1));
    }
    // Siblings at level 0 are each other; above, shared.
    w.inputs[0].path[0] = cm1;
    w.inputs[1].path[0] = cm0;
    for k in 1..32 {
        w.inputs[1].path[k] = w.inputs[0].path[k];
    }
    let r0 = merkle_root(&cm0, &w.inputs[0].path, &w.inputs[0].pos_bits);
    let r1 = merkle_root(&cm1, &w.inputs[1].path, &w.inputs[1].pos_bits);
    assert_eq!(r0, r1);
    w.root = r0;
    w
}
