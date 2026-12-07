//! Proof of work of node proofs is checked when a node proof is verified **in-circuit** (pq128
//! §2.3: the rate-squeeze FRI path, `NodeParams::fri_verifier_params`): the batch, commit-phase
//! and query grinding of the FRI verifier (`pcs::fri::targets`, `check_pow_witness`) and the
//! LogUp grinding (patch 0010, `verifier::batch_stark`). Every site runs with non-zero bits; an
//! honest child passes a slot, and wrong witnesses that the native verifier refuses for missing
//! the difficulty (`InvalidPowWitness`) are refused by the slot circuit as well. The circuit's
//! transcript equals the native one up to the witness (the honest slot accepts), so for these
//! witnesses it samples the non-zero bits the native verifier saw. Each wrong witness must be
//! refused by the PoW `assert_zero` itself ([`Run::PowBit`]), not only by the Merkle / fold
//! checks that its changed transcript breaks later.

use kd_epoch::EpochError;
use kd_epoch::config::{Challenge, F, NodeParams};
use kd_epoch::geometry::enable_ops;
use kd_epoch::leaf::Template;
use kd_epoch::node::{NodeProof, NodeVerifier};
use kd_epoch::profile::Profile;
use kd_epoch::slot::{Child, Slot, Source};
use kd_epoch::statement::NodeStatement;
use kd_epoch::system::{ParamSet, Relation};
use kd_epoch::testing;
use p3_circuit::{Circuit, CircuitBuilder, CircuitError, ExprId};
use p3_field::PrimeCharacteristicRing;

/// Grinding at every site (insecure size, functional test).
const GRIND: NodeParams = NodeParams {
    log_blowup: 2,
    num_queries: 2,
    query_pow_bits: 5,
    batch_pow_bits: 4,
    commit_pow_bits: 3,
    max_log_arity: 3,
    log_final_poly_len: 0,
    lookup_pow_bits: 4,
};

fn dig(s: u64) -> kd_epoch::statement::Digest {
    core::array::from_fn(|i| F::from_u64(s * 1000 + i as u64 + 1))
}

fn statement() -> NodeStatement {
    let mut st = testing::sample_statement(2);
    st.d_in = dig(1);
    st.d_out = dig(2);
    st
}

/// A deep copy through the canonical encoding (proofs are not `Clone`).
fn deep_copy(r: &Relation, p: &NodeProof) -> NodeProof {
    r.decode_proof(&r.encode_proof(p).expect("encode"))
        .expect("decode")
}

/// How a slot run ended.
#[derive(Debug, PartialEq, Eq)]
enum Run {
    Accepted,
    /// Refused at a proof-of-work `assert_zero`: a sampled bit of 1 written into the
    /// circuit's constant-zero witness (`check_pow_witness` connects each sampled bit to
    /// `ExprId::ZERO`). The witness is observed before alpha, the betas and the query indices
    /// are sampled, so a wrong witness also breaks the later Merkle / fold checks; those run
    /// after the PoW bits, so without the PoW assertion the run ends in [`Run::Other`].
    PowBit,
    Other(String),
}

/// Whether `e` is a sampled bit of 1 refused by the constant-zero witness.
fn pow_bit(circuit: &Circuit<Challenge>, e: &CircuitError) -> bool {
    let zero = circuit.expr_to_widx.get(&ExprId::ZERO).copied();
    let (z, o) = (
        format!("{:?}", Challenge::ZERO),
        format!("{:?}", Challenge::ONE),
    );
    matches!(e, CircuitError::WitnessConflict { witness_id, existing, new, .. }
        if Some(*witness_id) == zero && *existing == z && *new == o)
}

/// One slot over `template`, run on the values of `packed` with the FRI Merkle siblings of
/// `honest`.
fn one_slot(
    template: &NodeVerifier,
    sample: &NodeProof,
    packed: &NodeProof,
    honest: &NodeProof,
    el: &[F],
) -> Result<Run, EpochError> {
    let circ = |e: String| EpochError::Circuit(e);
    let mut cb = CircuitBuilder::<Challenge>::new();
    enable_ops(&mut cb);
    let mut slot = Slot::allocate(&mut cb, template, sample, &GRIND)?;
    slot.pin(&mut cb, &[Source::Pinned(template)])?;
    let circuit = cb.build().map_err(|e| circ(format!("{e:?}")))?;
    let child = |proof| Child {
        proof,
        verifier: template,
        statement: el,
        source: 0,
    };
    let (public, private) = slot.pack_with_paths(&child(packed), &child(honest))?;
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut runner = circuit.runner();
        runner.set_public_inputs(&public)?;
        runner.set_private_inputs(&private)?;
        runner.run().map(|_| ())
    }))
    .map_err(|_| EpochError::Panicked("slot runner"))?;
    Ok(match run {
        Ok(()) => Run::Accepted,
        Err(e) if pow_bit(&circuit, &e) => Run::PowBit,
        Err(e) => Run::Other(format!("{e:?}")),
    })
}

/// Up to `n` wrong witnesses (`w + delta`) the native verifier refuses with `reason`.
fn missing(
    rel: &Relation,
    honest: &NodeProof,
    el: &[F],
    n: usize,
    reason: &str,
    set: impl Fn(&mut NodeProof, u32),
) -> Vec<(u32, NodeProof)> {
    let mut out = Vec::new();
    for delta in 1u32..=4096 {
        if out.len() == n {
            break;
        }
        let mut bad = deep_copy(rel, honest);
        set(&mut bad, delta);
        match rel.verify(&bad, el) {
            Err(EpochError::Rejected(e)) if e.contains(reason) || e.contains("PowWitness") => {
                out.push((delta, bad));
            }
            Err(_) => {}
            Ok(()) => panic!("+{delta}: a wrong witness verifies natively"),
        }
    }
    assert_eq!(out.len(), n, "witnesses refused for {reason}");
    out
}

#[test]
fn node_pow_is_checked_in_circuit_at_every_site() {
    let set = ParamSet {
        name: "grind",
        node: GRIND,
        inner: Profile::NATURAL,
        ..testing::SET
    };
    let leaf = testing::build(&set, Template::L2, 0).expect("leaf");
    let (proof, el) = leaf.prove(&statement()).expect("honest leaf");
    let (rel, lv) = (&leaf.relation, &leaf.relation.verifier);
    assert_eq!(
        one_slot(lv, &proof, &proof, &proof, &el).expect("slot"),
        Run::Accepted,
        "honest slot with grinding everywhere"
    );
    let fri = &proof.proof.opening_proof;
    assert!(!fri.commit_pow_witnesses.is_empty(), "commit phases");

    // A slot that expects 5 query bits does not accept an honest proof without query grinding.
    let no_query = NodeParams {
        query_pow_bits: 0,
        ..GRIND
    };
    let s0 = ParamSet {
        node: no_query,
        ..set
    };
    let leaf0 = testing::build(&s0, Template::L2, 0).expect("leaf");
    let (p0, _) = leaf0.prove(&statement()).expect("honest leaf");
    // Not isolated to the PoW check: the FRI transcript seed binds the PoW bits, so the native
    // replay of the sibling packing already refuses it (an `Err` here, not a circuit run).
    assert!(
        !matches!(one_slot(lv, &proof, &p0, &p0, &el), Ok(Run::Accepted)),
        "a proof without query grinding under a 5-bit slot"
    );

    let w = fri.query_pow_witness;
    for (delta, bad) in missing(rel, &proof, &el, 3, "InvalidPowWitness(Query)", |p, d| {
        p.proof.opening_proof.query_pow_witness = w + F::from_u32(d);
    }) {
        assert_eq!(
            one_slot(lv, &proof, &bad, &proof, &el).expect("slot"),
            Run::PowBit,
            "query +{delta}: refused by the PoW bits"
        );
    }
    let w = fri.commit_pow_witnesses[0];
    for (delta, bad) in missing(
        rel,
        &proof,
        &el,
        3,
        "InvalidPowWitness(CommitPhase)",
        |p, d| {
            p.proof.opening_proof.commit_pow_witnesses[0] = w + F::from_u32(d);
        },
    ) {
        assert_eq!(
            one_slot(lv, &proof, &bad, &proof, &el).expect("slot"),
            Run::PowBit,
            "commit +{delta}: refused by the PoW bits"
        );
    }
    let w = fri.batch_pow_witness;
    for (delta, bad) in missing(rel, &proof, &el, 3, "InvalidPowWitness(Batch)", |p, d| {
        p.proof.opening_proof.batch_pow_witness = w + F::from_u32(d);
    }) {
        assert_eq!(
            one_slot(lv, &proof, &bad, &proof, &el).expect("slot"),
            Run::PowBit,
            "batch +{delta}: refused by the PoW bits"
        );
    }
    let w = proof.proof.lookup_pow_witness.expect("lookup PoW witness");
    for (delta, bad) in missing(rel, &proof, &el, 3, "LookupPowWitness", |p, d| {
        p.proof.lookup_pow_witness = Some(w + F::from_u32(d));
    }) {
        assert_eq!(
            one_slot(lv, &proof, &bad, &proof, &el).expect("slot"),
            Run::PowBit,
            "lookup +{delta}: refused by the PoW bits"
        );
    }
}
