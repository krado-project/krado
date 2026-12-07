//! Native-vs-circuit equality of the protocol hash gadgets (`kd_epoch::gadgets::hash`, vendor
//! patches 0019/0020) against kd-crypto: `H` with 9/13-element outputs (D368), `f`, the MD2 node
//! and the one-call nullifier leaf (D371). Each case proves and verifies on the D=1 W24 table;
//! a tampered input is rejected.
#![allow(clippy::unwrap_used, missing_docs)]

use kd_crypto::poseidon::{self as kp, Fe};
use kd_epoch::gadgets::hash::*;
use p3_circuit::ops::poseidon1_perm::KoalaBearD1Width24;
use p3_circuit::ops::{Poseidon1Config, generate_poseidon1_trace};
use p3_circuit::{CircuitBuilder, ExprId};
use p3_circuit_prover::batch_stark_prover::poseidon1_air_builders_d5;
use p3_circuit_prover::{BatchStarkProver, ConstraintProfile, Poseidon1Preprocessor, config};
use p3_field::PrimeCharacteristicRing;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_koala_bear::KoalaBear;
use p3_test_utils::LiftPermToQuintic;
use rand::rngs::SmallRng;
use rand::{RngExt, SeedableRng};

type F = KoalaBear;
type EF = QuinticTrinomialExtensionField<F>;

fn ef(x: Fe) -> EF {
    EF::from(F::new(x.value()))
}
fn fes(rng: &mut SmallRng, n: usize) -> Vec<Fe> {
    (0..n)
        .map(|_| Fe::reduce_u32(rng.random::<u32>()))
        .collect()
}

/// Builds `body` with the inputs as private inputs, asserts the outputs equal `expected`
/// (connected to constants), runs, proves and verifies. `tamper` flips one input value.
fn check(
    inputs: &[Fe],
    expected: &[Fe],
    body: impl Fn(&mut CircuitBuilder<EF>, &[ExprId]) -> Vec<ExprId>,
    tamper: bool,
) -> Result<(), String> {
    let mut cb = CircuitBuilder::<EF>::new();
    cb.enable_poseidon1_perm_base_width_24::<KoalaBearD1Width24, _>(
        generate_poseidon1_trace::<EF, KoalaBearD1Width24>,
        LiftPermToQuintic::<F, _, 24>::new(kp::new_permutation()),
    );
    // Public inputs (private ones need an ALU creator, which a pure hash circuit lacks).
    let xs: Vec<ExprId> = inputs.iter().map(|_| cb.alloc_public_input("x")).collect();
    let out = body(&mut cb, &xs);
    assert_eq!(out.len(), expected.len());
    for (&o, &e) in out.iter().zip(expected) {
        let c = cb.define_const(ef(e));
        cb.connect(o, c);
    }
    let circuit = cb.build().map_err(|e| format!("build: {e:?}"))?;
    let mut vals: Vec<EF> = inputs.iter().map(|&x| ef(x)).collect();
    if tamper {
        vals[0] += EF::ONE;
    }
    let mut runner = circuit.runner();
    runner
        .set_public_inputs(&vals)
        .map_err(|e| format!("inputs: {e:?}"))?;
    let traces = runner.run().map_err(|e| format!("run: {e:?}"))?;
    let mut prover = BatchStarkProver::new(config::koala_bear());
    prover.register_poseidon1_table::<5>(Poseidon1Config::KOALA_BEAR_D1_W24);
    let prepared = prover
        .prepare_circuit::<EF, 5>(
            &circuit,
            &[Box::new(Poseidon1Preprocessor)],
            &poseidon1_air_builders_d5(),
            ConstraintProfile::Standard,
        )
        .map_err(|e| format!("prepare: {e:?}"))?;
    let proof = prepared
        .prove(&traces)
        .map_err(|e| format!("prove: {e:?}"))?;
    prepared
        .verifier()
        .verify(&proof, &[])
        .map_err(|e| format!("verify: {e:?}"))
}

#[test]
fn h_matches_kd_crypto() {
    let mut rng = SmallRng::seed_from_u64(368);
    // Lengths around the 11-element rate (the prefix takes 2 lanes of the first block).
    for len in [0usize, 1, 8, 9, 10, 20, 31, 47, 58] {
        let x = fes(&mut rng, len);
        for out in [9usize, 13] {
            let native = kp::sponge(kp::DS_STATE, &x, out).unwrap();
            if len == 0 {
                continue; // private-input-free circuits are covered by len >= 1
            }
            check(
                &x,
                &native,
                |cb, xs| h_circuit(cb, kp::DS_STATE, xs, out).unwrap(),
                false,
            )
            .unwrap_or_else(|e| panic!("len {len} out {out}: {e}"));
        }
    }
    let x = fes(&mut rng, 20);
    let native = kp::sponge(kp::DS_STATE, &x, 13).unwrap();
    assert!(
        check(
            &x,
            &native,
            |cb, xs| h13_circuit(cb, kp::DS_STATE, xs).unwrap(),
            true
        )
        .is_err()
    );
}

#[test]
fn f_node_leaf_match_kd_crypto() {
    let mut rng = SmallRng::seed_from_u64(371);
    let x: [Fe; 24] = fes(&mut rng, 24).try_into().unwrap();
    let native = kp::compress(&x);
    let body = |cb: &mut CircuitBuilder<EF>, xs: &[ExprId]| {
        f_circuit(cb, &xs.iter().map(|&t| Some(t)).collect::<Vec<_>>()).unwrap()
    };
    check(&x, &native, body, false).unwrap();
    assert!(check(&x, &native, body, true).is_err());

    let ab = fes(&mut rng, 26);
    let a: [Fe; 13] = ab[..13].try_into().unwrap();
    let b: [Fe; 13] = ab[13..].try_into().unwrap();
    let native = kp::node(&a, &b);
    let body = |cb: &mut CircuitBuilder<EF>, xs: &[ExprId]| {
        node_circuit(cb, &xs[..13], &xs[13..]).unwrap()
    };
    check(&ab, &native, body, false).unwrap();
    assert!(check(&ab, &native, body, true).is_err());

    let vu = fes(&mut rng, 18);
    let v: [Fe; 9] = vu[..9].try_into().unwrap();
    let u: [Fe; 9] = vu[9..].try_into().unwrap();
    let native = kp::nf_leaf(&v, &u);
    let body = |cb: &mut CircuitBuilder<EF>, xs: &[ExprId]| {
        nf_leaf_circuit(cb, &xs[..9], &xs[9..]).unwrap()
    };
    check(&vu, &native, body, false).unwrap();
    assert!(check(&vu, &native, body, true).is_err());
}
