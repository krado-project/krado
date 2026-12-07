//! Circuit tests: native/in-circuit agreement, honest proofs, tampered statements, malformed
//! proofs. Negative tests (one precise test per constraint family, and the coverage of every
//! single constraint) are in [`coverage`].

mod coverage;
mod okpd;
mod selectors;

use std::collections::BTreeMap;

use kd_core::statement::TxStatement;
use p3_air::check_all_constraints;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

use crate::air::TxAir;
use crate::config::ProofParams;
use crate::poseidon::F;
use crate::q128::Q128Proof;
use crate::stark::{CachedAir, StarkProver, StarkVerifier};
use crate::testkit::{Tx, build_tx, honest};
use crate::trace::{Computed, Tamper, WitnessF, generate};
use crate::{codec, witness};

// ------------------------------------------------------------------ circuit helpers

pub(super) fn params() -> ProofParams {
    ProofParams::V1
}

fn air(n_in: usize) -> TxAir {
    TxAir::new(n_in, params().trace_height(n_in))
}

fn cached(air: &TxAir) -> CachedAir<'_> {
    CachedAir::analysed(air)
}

fn u32s(x: &[F]) -> Vec<u32> {
    x.iter().map(PrimeField32::as_canonical_u32).collect()
}

/// Public values from what the trace computed (and the base statement's other fields).
pub(super) fn pv_from(base: &TxStatement, wf: &WitnessF, comp: &Computed, real: usize) -> Vec<F> {
    let mut v = vec![F::from_u32(base.pool_id)];
    v.extend_from_slice(&comp.roots[real]);
    for nf in &comp.nf {
        v.extend_from_slice(nf);
    }
    v.extend_from_slice(&comp.cm_out[0]);
    v.extend_from_slice(&comp.cm_out[1]);
    v.extend_from_slice(&wf.fee);
    v.extend(
        kd_crypto::encoding::pack_bytes_fixed(&base.txid)
            .into_iter()
            .map(F::from_u32),
    );
    v
}

fn violations(air: &TxAir, trace: &p3_matrix::dense::RowMajorMatrix<F>, pv: &[F]) -> usize {
    check_all_constraints(&cached(air), trace, pv, Some(16))
        .failures
        .len()
}

/// `f(x) = first13(π(x) + x)` (spec 01 §1.2).
fn ff(x: &[F; 24]) -> [F; 13] {
    let out = crate::poseidon::permute(x);
    core::array::from_fn(|k| out[k] + x[k])
}

/// The MD2 node of D371: `f(f(a ‖ b[0..11]) ‖ b[11..13] ‖ [DS_NODE] ‖ 0^8)`.
fn h2f(a: &[F; 13], b: &[F; 13]) -> [F; 13] {
    let mut x = [F::ZERO; 24];
    x[..13].copy_from_slice(a);
    x[13..].copy_from_slice(&b[..11]);
    let h1 = ff(&x);
    let mut y = [F::ZERO; 24];
    y[..13].copy_from_slice(&h1);
    y[13..15].copy_from_slice(&b[11..]);
    y[15] = F::from_u32(kd_crypto::poseidon::DS_NODE);
    ff(&y)
}

/// Re-creates the Merkle paths of the real inputs so that they share one root with the leaves
/// the (possibly tampered) trace actually uses. `BitIsTwo(i, l)` computes `H2(cur, cur)` at
/// level `l`: in the tree this is the left child `cur` with sibling `cur`.
pub(super) fn rebuild_tree(wf: &mut WitnessF, tamper: Tamper, height: usize) {
    let (_, comp) = generate(wf, height, tamper);
    let mut r = StdRng::seed_from_u64(1234);
    let real: Vec<usize> = (0..wf.inputs.len())
        .filter(|&i| wf.inputs[i].dummy == F::ZERO)
        .collect();
    let pos = |i: usize| -> u64 {
        let mut p = 0u64;
        for (l, b) in wf.inputs[i].bits.iter().enumerate() {
            let forced = matches!(tamper, Tamper::BitIsTwo(t, tl) if t == i && tl == l);
            if *b == F::ONE && !forced {
                p |= 1 << l;
            }
        }
        p
    };
    let positions: Vec<u64> = real.iter().map(|&i| pos(i)).collect();
    let mut level: BTreeMap<u64, [F; 13]> = BTreeMap::new();
    for (k, &i) in real.iter().enumerate() {
        level.insert(positions[k], comp.leaves[i]);
    }
    for l in 0..crate::layout::MERKLE_DEPTH {
        for (k, &i) in real.iter().enumerate() {
            if tamper == Tamper::BitIsTwo(i, l) {
                let idx = positions[k] >> l;
                let node = level[&idx];
                assert!(level.insert(idx ^ 1, node).is_none(), "test tree collision");
            }
        }
        let keys: Vec<u64> = level.keys().copied().collect();
        for k in keys {
            level
                .entry(k ^ 1)
                .or_insert_with(|| core::array::from_fn(|_| F::from_u64(r.random::<u64>())));
        }
        for (k, &i) in real.iter().enumerate() {
            wf.inputs[i].path[l] = level[&((positions[k] >> l) ^ 1)];
        }
        let mut up = BTreeMap::new();
        for (&k, v) in &level {
            if k & 1 == 0 {
                up.insert(k >> 1, h2f(v, &level[&(k | 1)]));
            }
        }
        level = up;
    }
}

fn base_wf(tx: &Tx) -> WitnessF {
    witness::from_core(&tx.statement, &tx.witness).expect("witness")
}

// ------------------------------------------------------------------ agreement and honest proofs

#[test]
fn circuit_hashes_agree_with_native() {
    for (n_in, seed) in [(2, 1), (2, 2), (8, 3), (2, 4)] {
        let tx = honest(n_in, seed);
        let wf = base_wf(&tx);
        let air = air(n_in);
        let (trace, comp) = generate(&wf, air.height(), Tamper::None);
        let pv = witness::public_values(&tx.statement).expect("pv");
        assert_eq!(pv_from(&tx.statement, &wf, &comp, 0), pv);
        for root in &comp.roots {
            assert_eq!(u32s(root), tx.statement.to_elements()[1..14]);
        }
        assert_eq!(violations(&air, &trace, &pv), 0);
    }
}

fn prove_verify(tx: &Tx) {
    let prover = StarkProver::new().insecure_seeded(11);
    let verifier = StarkVerifier::new();
    let proof =
        kd_core::witness::TxProver::prove(&prover, &tx.statement, &tx.witness).expect("prove");
    assert!(kd_consensus::state::ProofVerifier::verify_tx(
        &verifier,
        &tx.statement,
        &proof
    ));
    // Every statement field is bound.
    let mut s = tx.statement.clone();
    // The last txid byte (the widening added bytes 32..48).
    let last = s.txid.len() - 1;
    s.txid[last] ^= 1;
    assert!(!kd_consensus::state::ProofVerifier::verify_tx(
        &verifier, &s, &proof
    ));
}

#[test]
fn honest_2_to_2() {
    prove_verify(&honest(2, 21));
}

#[test]
fn honest_8_to_2() {
    prove_verify(&honest(8, 22));
}

#[test]
fn honest_with_dummies() {
    let tx = build_tx(23, &[(5_000, false), (0, true)], [1_000, 3_000]);
    prove_verify(&tx);
    let mut ins = vec![(0, true); 8];
    ins[3] = (9_999, false);
    ins[6] = (1, false);
    prove_verify(&build_tx(24, &ins, [5_000, 0]));
}

#[test]
fn unsatisfied_witness_is_a_prove_error() {
    let tx = honest(2, 25);
    let prover = StarkProver::new().insecure_seeded(1);
    let mut s = tx.statement.clone();
    s.fee += 1;
    assert!(matches!(
        prover.prove_bytes(&s, &tx.witness),
        Err(crate::CircuitError::Unsatisfied { .. })
    ));
    let mut w = tx.witness.clone();
    w.inputs[1].position = 1 << 32;
    assert!(prover.prove_bytes(&tx.statement, &w).is_err());
    let mut w = tx.witness.clone();
    w.inputs.pop();
    assert!(prover.prove_bytes(&tx.statement, &w).is_err());
}

// ------------------------------------------------------------------ tampered statements

#[test]
fn every_statement_field_is_bound() {
    let verifier = StarkVerifier::new();
    for n_in in [2, 8] {
        let tx = honest(n_in, 80 + n_in as u64);
        let prover = StarkProver::new().insecure_seeded(5);
        let proof =
            kd_core::witness::TxProver::prove(&prover, &tx.statement, &tx.witness).expect("prove");
        assert!(verifier.verify(&tx.statement, &proof).is_ok());
        let s0 = &tx.statement;
        let mut cases: Vec<(String, TxStatement)> = Vec::new();
        let mut s = s0.clone();
        s.pool_id = 2;
        cases.push(("pool_id".into(), s));
        // First, a byte of the widening (bytes 40.. of the 52-byte root) and the last byte.
        for byte in [0, 44, s0.root.len() - 1] {
            let mut s = s0.clone();
            s.root[byte] ^= 1;
            cases.push((format!("root byte {byte}"), s));
        }
        for i in 0..n_in {
            let mut s = s0.clone();
            s.nullifiers[i][0] ^= 1;
            cases.push((format!("nf[{i}]"), s));
        }
        for j in 0..2 {
            for byte in [20, 44, s0.cm_out[j].len() - 1] {
                let mut s = s0.clone();
                s.cm_out[j][byte] ^= 1;
                cases.push((format!("cm_out[{j}] byte {byte}"), s));
            }
        }
        for shift in [0, 16, 32, 48] {
            let mut s = s0.clone();
            s.fee ^= 1 << shift;
            cases.push((format!("fee limb {}", shift / 16), s));
        }
        // First, middle, the old last byte, one of the widening (bytes 32..48) and the last.
        for byte in [0, 13, 31, 40, s0.txid.len() - 1] {
            let mut s = s0.clone();
            s.txid[byte] ^= 0x80;
            cases.push((format!("txid byte {byte}"), s));
        }
        for (name, s) in cases {
            assert!(verifier.verify(&s, &proof).is_err(), "{name} not bound");
        }
        // Shape mismatch: the 2→2 proof against an 8-nullifier statement and vice versa.
        let mut s = s0.clone();
        if n_in == 2 {
            s.nullifiers.extend(vec![[0u8; 36]; 6]);
        } else {
            s.nullifiers.truncate(2);
        }
        assert!(verifier.verify(&s, &proof).is_err());
    }
}

// ------------------------------------------------------------------ proof layout (D44, D49)

/// V1 proofs commit the zero-knowledge randomizer as the last matrix of the quotient tree
/// (spec 04 §4.1): two commitments, no randomization commitment. A proof with a separate
/// randomizer commitment is rejected, whether an honest prover made it under the separate
/// layout or a randomization commitment was grafted onto a V1 proof; and a V1 proof does not
/// verify under the separate layout.
#[test]
fn separate_randomizer_commitment_is_rejected() {
    let verifier = StarkVerifier::new();
    let separate = ProofParams {
        randomizer_in_quotient: false,
        ..crate::q128::PARAMS
    };
    let separate_verifier = StarkVerifier::with_params(separate);
    for n_in in [2, 8] {
        let tx = honest(n_in, 60 + n_in as u64);
        let v1 = StarkProver::new()
            .insecure_seeded(3)
            .prove_bytes(&tx.statement, &tx.witness)
            .expect("prove");
        let p: Q128Proof = codec::decode_as(&v1).expect("decode");
        assert!(p.commitments.random.is_none());
        assert!(p.opened_values.random.is_some());
        // Hidden random-codeword openings: the trace tree and the quotient tree (8 chunks + R).
        assert_eq!(p.opening_proof.0.len(), 2);
        assert_eq!(p.opening_proof.0[1].len(), 9);
        assert!(verifier.verify_bytes(&tx.statement, &v1).is_ok());
        assert!(separate_verifier.verify_bytes(&tx.statement, &v1).is_err());

        let sep = StarkProver::with_params(separate)
            .insecure_seeded(3)
            .prove_bytes(&tx.statement, &tx.witness)
            .expect("prove (separate layout)");
        let sp: Q128Proof = codec::decode_as(&sep).expect("decode");
        assert!(sp.commitments.random.is_some());
        assert!(separate_verifier.verify_bytes(&tx.statement, &sep).is_ok());
        assert!(sep.len() > v1.len());
        assert!(verifier.verify_bytes(&tx.statement, &sep).is_err());

        let mut grafted: Q128Proof = codec::decode_as(&v1).expect("decode");
        grafted.commitments.random = sp.commitments.random.clone();
        let bytes = codec::encode_as(&grafted).expect("encode");
        assert!(matches!(
            verifier.verify_bytes(&tx.statement, &bytes),
            Err(crate::VerifyError::Rejected(_))
        ));
    }
}

// ------------------------------------------------------------------ malformed proofs

#[test]
fn malformed_proofs_never_panic() {
    let tx = honest(2, 90);
    let prover = StarkProver::new().insecure_seeded(9);
    let verifier = StarkVerifier::new();
    let good = prover
        .prove_bytes(&tx.statement, &tx.witness)
        .expect("prove");
    assert!(verifier.verify_bytes(&tx.statement, &good).is_ok());
    let mut r = StdRng::seed_from_u64(99);
    let check = |bytes: &[u8]| {
        let res = verifier.verify_bytes(&tx.statement, bytes);
        assert!(
            !matches!(res, Err(crate::VerifyError::Panicked)),
            "verifier panicked"
        );
        res.is_ok()
    };
    // Truncations, extensions.
    for len in (0..good.len()).step_by(997).chain([good.len() - 1]) {
        assert!(!check(&good[..len]));
    }
    let mut long = good.clone();
    long.push(0);
    assert!(!check(&long));
    // Random byte strings.
    for len in [0usize, 1, 8, 100, 4096, 70_000] {
        let junk: Vec<u8> = (0..len).map(|_| r.random()).collect();
        assert!(!check(&junk));
    }
    // Mutations: single bytes, bit flips, chunks.
    for _ in 0..300 {
        let mut m = good.clone();
        let at = r.random_range(0..m.len());
        match r.random_range(0..3) {
            0 => m[at] ^= 1 << r.random_range(0..8),
            1 => m[at] = r.random(),
            _ => {
                let end = (at + 64).min(m.len());
                for b in &mut m[at..end] {
                    *b = r.random();
                }
            }
        }
        if m != good {
            assert!(!check(&m), "mutated proof accepted at {at}");
        }
    }
    // A non-canonical but decodable variant: `degree_bits` (one varint byte) re-encoded in the
    // three-byte form `[251, u16 LE]`, which bincode 1 (the encoder before D199) accepts. The
    // codec's shortest-varint check rejects it, and so does the verifier.
    let p: Q128Proof = codec::decode_as(&good).expect("decode");
    let at = codec::encoded_len(&p.commitments)
        + codec::encoded_len(&p.opened_values)
        + codec::encoded_len(&p.opening_proof);
    let at = usize::try_from(at).expect("offset");
    assert_eq!(usize::from(good[at]), p.degree_bits);
    let deg = u16::try_from(p.degree_bits).expect("degree_bits");
    let mut long_varint = good[..at].to_vec();
    long_varint.push(251);
    long_varint.extend_from_slice(&deg.to_le_bytes());
    long_varint.extend_from_slice(&good[at + 1..]);
    assert!(matches!(
        codec::decode_as::<Q128Proof>(&long_varint),
        Err(codec::CodecError::NonCanonical)
    ));
    assert!(!check(&long_varint));
}
