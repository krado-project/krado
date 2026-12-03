//! Honest and negative tests (the historical prototype statement "Tests").
//!
//! Each negative test builds a witness that violates exactly one constraint of spec 04 §4.2,
//! checks with the native constraint checker that *only* that constraint's label fails, and
//! asserts that the honest prover's proof for that witness is rejected by the verifier.

use std::collections::BTreeSet;

use rand::SeedableRng;
use stwo::core::fri::FriConfig;
use stwo::core::pcs::PcsConfig;
use stwo::core::vcs_lifted::blake2_merkle::Blake2sMerkleChannel;
use stwo_tx::air::{check_native, PubConsts};
use stwo_tx::hash::m31;
use stwo_tx::prover::*;
use stwo_tx::trace::build_main_rows;
use stwo_tx::wide::P2WideMerkleChannel;
use stwo_tx::witness::{generate, Fault, Statement, TxWitness};

fn cfg() -> PcsConfig {
    PcsConfig {
        pow_bits: 4,
        fri_config: FriConfig::new(0, 2, 24, 1),
        lifting_log_size: None,
    }
}

fn gen(seed: u64, n_real: usize, fault: Fault) -> (TxWitness, Statement) {
    let mut rng = rand::rngs::StdRng::seed_from_u64(seed);
    generate(&mut rng, n_real, fault)
}

fn native_fails(w: &TxWitness, s: &Statement) -> BTreeSet<&'static str> {
    let rows = build_main_rows(w, s);
    check_native(&rows, &PubConsts::from_statement(s))
}

fn prove_verify(w: &TxWitness, s: &Statement) -> bool {
    let vk = setup::<Blake2sMerkleChannel>(cfg());
    match prove_tx::<Blake2sMerkleChannel>(cfg(), w, s) {
        // The prover refuses (OODS inconsistency) when an AIR constraint is violated.
        Err(_) => false,
        Ok((proof, _)) => verify_tx::<Blake2sMerkleChannel>(&vk, s, proof).is_ok(),
    }
}

#[test]
fn honest_two_real_inputs() {
    for seed in 0..3 {
        let (w, s) = gen(seed, 2, Fault::None);
        assert!(native_fails(&w, &s).is_empty(), "{:?}", native_fails(&w, &s));
        assert!(prove_verify(&w, &s));
    }
}

#[test]
fn honest_one_real_one_dummy() {
    let (w, s) = gen(11, 1, Fault::None);
    assert!(native_fails(&w, &s).is_empty(), "{:?}", native_fails(&w, &s));
    assert!(prove_verify(&w, &s));
}

#[test]
fn honest_wide_digest_merkle() {
    let (w, s) = gen(12, 2, Fault::None);
    let vk = setup::<P2WideMerkleChannel>(cfg());
    let (proof, _) = prove_tx::<P2WideMerkleChannel>(cfg(), &w, &s).unwrap();
    let bytes = serialize_proof(&proof);
    let proof = deserialize_proof(&bytes).unwrap();
    verify_tx::<P2WideMerkleChannel>(&vk, &s, proof).unwrap();
}

#[test]
fn proof_roundtrip_serialization() {
    let (w, s) = gen(13, 2, Fault::None);
    let vk = setup::<Blake2sMerkleChannel>(cfg());
    let (proof, _) = prove_tx::<Blake2sMerkleChannel>(cfg(), &w, &s).unwrap();
    let bytes = serialize_proof(&proof);
    let proof = deserialize_proof(&bytes).unwrap();
    verify_tx::<Blake2sMerkleChannel>(&vk, &s, proof).unwrap();
}

fn negative(fault: Fault, n_real: usize, label: &str) {
    let (w, s) = gen(100 + label.len() as u64, n_real, fault);
    let fails = native_fails(&w, &s);
    assert_eq!(fails, BTreeSet::from([label]), "fault {fault:?}: violated {fails:?}");
    assert!(!prove_verify(&w, &s), "fault {fault:?}: proof verified");
}

#[test]
fn c1_wrong_nk() {
    negative(Fault::WrongNk(0), 2, "c1");
    negative(Fault::WrongNk(1), 2, "c1");
}
#[test]
fn c2_wrong_ok() {
    negative(Fault::WrongOk(1), 2, "c2");
}
#[test]
fn c3_foreign_pd() {
    negative(Fault::WrongPd(0), 2, "c3");
}
#[test]
fn c4_wrong_cm() {
    negative(Fault::WrongCm(0), 2, "c4");
}
#[test]
fn c5_nf_other_key() {
    negative(Fault::NfOtherKey(0), 2, "c5");
    negative(Fault::NfOtherKey(1), 2, "c5");
}
#[test]
fn c6_path_to_other_root() {
    negative(Fault::WrongPath(1), 2, "c6");
}
#[test]
fn c6_dummy_with_value() {
    negative(Fault::DummyNonZero, 1, "c6");
}
#[test]
fn c7_non_boolean_position_bit() {
    negative(Fault::NonBooleanBit(0), 1, "c7");
}
#[test]
fn c8_rho_not_from_nf0() {
    negative(Fault::RhoNotFromNf(1), 2, "c8");
}
#[test]
fn c9_wrong_cm_out() {
    negative(Fault::WrongCmOut(0), 2, "c9");
}
#[test]
fn c10_limb_overflow_mod_p() {
    negative(Fault::LimbOverflow, 2, "c10");
}
#[test]
fn c11_balance_off_by_one() {
    negative(Fault::BalanceOffByOne, 2, "c11");
}
#[test]
fn c11_carry_out_of_range() {
    negative(Fault::CarryOutOfRange, 2, "c11");
}

/// A public input changed after proving: txid (bound only via Fiat–Shamir), fee, root.
#[test]
fn tampered_public_inputs() {
    let (w, s) = gen(21, 2, Fault::None);
    let vk = setup::<Blake2sMerkleChannel>(cfg());
    let (proof, _) = prove_tx::<Blake2sMerkleChannel>(cfg(), &w, &s).unwrap();
    let bytes = serialize_proof(&proof);
    let mut variants = Vec::new();
    let mut t = s.clone();
    t.txid[3] = t.txid[3] + m31(1);
    variants.push(("txid", t));
    let mut t = s.clone();
    t.pool_id = m31(2);
    variants.push(("pool_id", t));
    let mut t = s.clone();
    t.fee[0] = t.fee[0] + m31(1);
    variants.push(("fee", t));
    let mut t = s.clone();
    t.root[0] = t.root[0] + m31(1);
    variants.push(("root", t));
    let mut t = s.clone();
    t.nf.swap(0, 1);
    variants.push(("nf order", t));
    for (name, t) in variants {
        let p = deserialize_proof(&bytes).unwrap();
        assert!(verify_tx::<Blake2sMerkleChannel>(&vk, &t, p).is_err(), "tampered {name} accepted");
    }
    let p = deserialize_proof(&bytes).unwrap();
    verify_tx::<Blake2sMerkleChannel>(&vk, &s, p).unwrap();
}
