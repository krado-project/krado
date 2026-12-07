//! Regression tests for the vendored Plonky3-recursion patches (`vendor/patches/`):
//!
//! | patch hunk | test |
//! |---|---|
//! | 0001 D=1 width-24 Poseidon1 table (`Poseidon1Config::KOALA_BEAR_D1_W24`, the authors' reference instance with the Cauchy matrix; D191) | `p0001_w24_table_matches_native_sponge`, `p0001_w24_table_constants_are_those_of_pi`, `p0001_w24_table_shape`; every proving test (the table's AIR proves each permutation row); `kd_crypto::poseidon::tests::sparse_partial_rounds_equal_textbook_rounds` (the sparse partial rounds the AIR evaluates) |
//! | 0001 hiding-MMCS salt claiming on D=1 tables | `p0001_salted_children_and_periodic_columns` |
//! | 0001 periodic columns in `declares_interactions` | `p0001_salted_children_and_periodic_columns` (the transaction AIR has 51 periodic columns) |
//! | 0001 batch-phase PoW in the in-circuit FRI verifier | `p0001_batch_pow_is_checked_in_circuit` |
//! | 0001 `CommonDataTargets::preprocessed_commitment` (child pinning of inner and chain relations) | `inner.rs`, `cycle.rs` (in-circuit: children of an unpinned relation with the same tables, of another level, or under non-one-hot selectors are refused; a twin relation's traces do not prove under the pinned one); `p0001_batch_pow_is_checked_in_circuit` uses it with one allowed relation. `verifier.rs`, `decode.rs` cover native verification of chain proofs (other statements, keys, bytes). |
//! | 0002 exact Plonky3 pins | `p0002_plonky3_versions_are_pinned` |
//! | 0003 custom verifier-key / proof artifacts | `p0003_keys_and_proofs_round_trip_and_reject_mutations`, `keys.rs`, `decode.rs` |
//! | 0004 batch-PoW witness in the counted FRI totals | upstream `p3-recursion --lib` fixtures (`pcs::fri::targets` tests, vendored) |
//! | 0005 randomizer in the quotient commitment (opening layout, in-circuit claims, native replay, transcript seed, `StarkLayoutPolicy`) | `p0001_salted_children_and_periodic_columns` (V1 transaction proofs use the merged layout; also every real-leaf test); `p0005_tx_verifier_refuses_separate_layout_tx_proofs`; vendored `recursion/tests/randomizer_in_quotient.rs` (both layouts in-circuit, cross-layout refusals, tampered merged proofs) |
//! | 0006 batch-STARK paths refuse the randomizer-in-quotient option | `p0006_batch_paths_refuse_the_randomizer_option`; vendored `recursion/tests/randomizer_in_quotient.rs::batch_stark_paths_refuse_the_randomizer_in_quotient_option` |
//! | 0007 `poseidon-circuit-cols`: capacity input lanes of the W24 shape, flag lane | vendored unit test `capacity_inputs_only_on_the_width_24_shape`; `keys.rs` (the keys are generated on the patched tables) |
//! | 0007 `poseidon1-circuit-air`: 8 capacity sends, zero-pin gate of the fed lanes, preprocessing extraction | `p0007_h2_rows_prove_and_match_native`, `p0007_tampered_h2_traces_are_rejected`; vendored unit tests `w24_d1_capacity_inputs_keep_degree_and_count_sends`, `w24_d1_capacity_fed_sponge_start_pins_only_the_unfed_lanes` |
//! | 0007 `circuit` executor: preprocessing (bus reads, flag) and layout checks of capacity-fed rows | `p0007_h2_rows_prove_and_match_native`, `p0007_capacity_input_layouts_are_restricted` |
//! | 0007 `circuit` builder: zero-fill of unset capacity input lanes | `p0007_h2_rows_prove_and_match_native` (a short `b`) |
//! | 0007 (review I1): trace layout edits (capacity inputs grafted onto another row, reordered, dropped with the capacity zeroed; the trace's `in_ctl` / `new_start` are not committed: the prover only re-derives the layout from them and refuses what it cannot represent) | `p0007_tampered_capacity_layouts_are_rejected`; vendored unit tests `w24_d1_capacity_input_layouts_are_refused` (executor), `w24_d1_capacity_flag_never_relaxes_continuations`, `w24_d1_hand_set_flag_column_never_accepts_tampered_continuation` (AIR) |
//! | 0008 executor: checked access to the capacity limbs (L2) | vendored unit test `w24_d1_short_sponge_rows_are_a_layout_error` |
//! | 0008 AIR extraction: capacity layout rules are hard errors (L3) | vendored unit test `w24_d1_extraction_refuses_unrepresentable_capacity_layouts`; `keys.rs` (keys unchanged) |
//! | 0008 rustfmt of lines added by 0007 (I2) | none (formatting only) |
//! | 0009 `p3-poseidon1-air` resolved to the vendored copy in the recursion's workspace (and `vendor/patches/plonky3/0009`: dense full-round matrix) | vendored test `dense_non_circulant_matrix_matches_textbook_permutation` (p3-poseidon1-air); the vendored `w24_d1_*` AIR tests and every proving test here (a circulant product would break the Cauchy table) |
//! | 0010 lookup PoW replayed by the in-circuit batch verifier (D192) | `p0010_lookup_pow_is_checked_natively_and_in_circuit` |
//! | 0011 artifact `Writer`: geometric buffer growth capped at the limit (same bytes) | vendored unit test `writer_grows_geometrically_within_the_limit`; `keys.rs`, `decode.rs`, `p0003_keys_and_proofs_round_trip_and_reject_mutations` (bytes and keys unchanged) |
//! | 0013 degree-16 circuits (`X^16 - 3`: degree dispatch, the width-24 D=1 table with a 16-wide witness bus, recompose / statement preprocessors, batch-transcript replay) | `q128_d16.rs` (arithmetic with `W = 3` against native, decomposition and the width-24 sponge, a degree-16 relation proven and verified under the Q128 node geometry, tampered statements, ALU and permutation traces refused); `keys.rs` (V1 keys unchanged) |
//! | 0014 in-circuit challenger at rate 11 on the width-24 table (`narrow_rate_inputs`) | `q128_challenger.rs` (23 scripts equal the native Q128 challenger, row counts, wrong observations and PoW witnesses, a degree-16 transcript proven, tampered statement and permutation inputs refused); `keys.rs` (V1 keys unchanged) |
//! | 0015 rate-squeeze MMCS gadget (`pcs::rate_squeeze`; wired into the in-circuit FRI verifier by 0017, row below) | `q128_mmcs.rs` (hash, compress, plain / hiding / extension openings against native, wrong values, salts, siblings and index bits fail) |
//! | 0016 Q128 node-proof artifacts (`artifact::custom_q128`) | `q128_artifact.rs` (key and proof round-trip, decoded proof verifies, malformed keys and proofs refused) |
//! | 0017 rate-squeeze MMCS wired into the in-circuit FRI verifier (`MmcsHashGeometry::RateSqueeze`) | `q128_fri.rs` (Q128 transaction and node PCS openings match native and prove at degree 16; tampered siblings, challenges, index, values, codewords, salts refused); `q128_mmcs.rs` (`proves_at_degree_16`) |

mod common;

use kd_circuit::{ProofParams, StarkProver, q128};
use kd_epoch::EpochError;
use kd_epoch::config::{Challenge, F, NodeParams, SPONGE_RATE, WIDTH};
use kd_epoch::gadgets::hash::h13_circuit;
use kd_epoch::geometry::{PERM_CONFIG, enable_ops};
use kd_epoch::inner;
use kd_epoch::leaf::{TxComm, TxInputProof, TxKey, TxOpeningProof, TxProof, TxVerifierInputs};
use kd_epoch::node::{self, NodeProof};
use kd_epoch::profile::Profile;
use kd_epoch::statement::{self, NodeStatement};
use kd_epoch::system::{ParamSet, Relation, RelationId};
use kd_epoch::testing;
use p3_circuit::ops::{Poseidon1PermCall, Poseidon1Trace};
use p3_circuit::{CircuitBuilder, CircuitBuilderError, ExprId, NpoTypeId, StatementExport};
use p3_field::{PrimeCharacteristicRing, PrimeField32};

fn tx(n_in: usize, seed: u64) -> (TxProof, Vec<F>) {
    let t = kd_circuit::testkit::honest(n_in, seed);
    let bytes = StarkProver::new()
        .insecure_seeded(seed)
        .prove_bytes(&t.statement, &t.witness)
        .expect("tx proof");
    let proof = kd_circuit::codec::decode_as::<TxProof>(&bytes).expect("decode");
    (
        proof,
        kd_circuit::witness::public_values(&t.statement).expect("pv"),
    )
}

/// A circuit that verifies one transaction proof in-circuit (the leaves' transaction slot) and
/// exports its public values.
struct TxCircuit {
    circuit: p3_circuit::Circuit<Challenge>,
    schema: p3_circuit::StatementSchema,
    inputs: TxVerifierInputs,
}

fn tx_circuit(key: &TxKey, sample: &TxProof) -> Result<TxCircuit, String> {
    key.check_params().map_err(|e| e.to_string())?;
    let mut cb = CircuitBuilder::<Challenge>::new();
    enable_ops(&mut cb);
    let inputs = TxVerifierInputs::allocate(&mut cb, sample, None, key.num_public_values());
    p3_recursion::verify_p3_uni_proof_circuit::<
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
    .map_err(|e| format!("{e:?}"))?;
    let exports: Vec<StatementExport> = inputs
        .air_public_targets
        .iter()
        .map(|&t| StatementExport::Base(t))
        .collect();
    let schema = cb
        .set_statement_exports::<F>(&exports)
        .map_err(|e| format!("{e:?}"))?;
    let circuit = cb.build().map_err(|e| format!("{e:?}"))?;
    Ok(TxCircuit {
        circuit,
        schema,
        inputs,
    })
}

impl TxCircuit {
    fn run(
        &self,
        key: &TxKey,
        proof: &TxProof,
        pv: &[F],
    ) -> Result<p3_circuit::tables::Traces<Challenge>, EpochError> {
        let (public, mut private) = self.inputs.pack_values(pv, proof, &None);
        private.extend(key.sibling_values(proof, pv)?);
        let mut runner = self.circuit.runner();
        runner
            .set_public_inputs(&public)
            .map_err(|e| EpochError::Circuit(format!("{e:?}")))?;
        runner
            .set_private_inputs(&private)
            .map_err(|e| EpochError::Circuit(format!("{e:?}")))?;
        runner
            .run()
            .map_err(|e| EpochError::Circuit(format!("{e:?}")))
    }
}

/// Patch 0001 (D191): the vendored width-24 Poseidon1 table (`KoalaBearD1Width24`, whose AIR
/// proves every permutation row) has exactly the constants of `π` (`kd_crypto::poseidon`): the
/// round constants, the dense Cauchy matrix of the full rounds and the sparse partial-round form
/// (proved equal to the textbook rounds by
/// `kd_crypto::poseidon::tests::sparse_partial_rounds_equal_textbook_rounds`).
#[test]
fn p0001_w24_table_constants_are_those_of_pi() {
    let (full, partial) = p3_poseidon1_circuit_air::KoalaBearD1Width24::round_constants();
    let (f, p) = kd_crypto::poseidon::layer_constants();
    assert_eq!(full.initial, f.initial);
    assert_eq!(full.terminal, f.terminal);
    assert_eq!(full.dense_mds, f.dense_mds);
    assert_eq!(partial.first_round_constants, p.first_round_constants);
    assert_eq!(partial.m_i, p.m_i);
    assert_eq!(partial.sparse_first_row, p.sparse_first_row);
    assert_eq!(partial.v, p.v);
    assert_eq!(partial.round_constants, p.round_constants);
    assert_eq!(
        partial.textbook_scalar_constants,
        p.textbook_scalar_constants
    );
    assert_eq!(partial.textbook_residual, p.textbook_residual);
    // The matrix is the documented Cauchy matrix, not a circulant.
    let m = kd_crypto::poseidon::params::mds_matrix();
    for (i, row) in full.dense_mds.iter().enumerate() {
        for (j, x) in row.iter().enumerate() {
            assert_eq!(x.as_canonical_u32(), m[i][j]);
        }
    }
    assert_ne!(full.dense_mds[1][1], full.dense_mds[0][0]);
}

/// The shape of the width-24 Poseidon1 table in the node circuits (bus-5 variant, D=5): the
/// inputs of the soundness calculation (`docs/benchmarks/epoch-params.md`,
/// `scripts/soundness.sh`). Same widths, tuples and constraint counts as the Poseidon2 table it
/// replaced (D191).
#[test]
fn p0001_w24_table_shape() {
    use p3_air::BaseAir;
    use p3_air::symbolic::AirLayout;
    use p3_batch_stark::symbolic::get_symbolic_constraints;
    use p3_lookup::Lookups;
    use p3_lookup::logup::LogUpGadget;
    use p3_poseidon1_circuit_air::{
        KoalaBearD1Width24, Poseidon1CircuitAirKoalaBearD1Width24WitnessBus5 as Air,
    };
    let air = KoalaBearD1Width24::default_air_with_preprocessed_witness_bus5(Vec::new(), 1);
    let main = BaseAir::<F>::width(&air);
    let prep = Air::preprocessed_width();
    let lookups: Lookups<F> = Lookups::from_air::<Challenge, _>(&air);
    let tuples: usize = lookups.iter().map(|l| l.elements.len()).sum();
    let width: usize = lookups
        .iter()
        .flat_map(|l| l.elements.iter().map(Vec::len))
        .max()
        .unwrap_or(0);
    let layout = AirLayout {
        preprocessed_width: prep,
        main_width: main,
        num_public_values: 0,
        permutation_width: 0,
        num_permutation_challenges: 0,
        num_permutation_values: 0,
        num_periodic_columns: 0,
    };
    let (base, ext) =
        get_symbolic_constraints::<F, Challenge, _, _>(&air, layout, &lookups, &LogUpGadget::new());
    let degree = base
        .iter()
        .map(|c| c.degree_multiple())
        .chain(ext.iter().map(|c| c.degree_multiple()))
        .max()
        .unwrap_or(0);
    eprintln!(
        "Poseidon1 W24 table: main {main}, preprocessed {prep}, lookups {}, tuples {tuples}, \
         max tuple width {width}, constraints {} + {}, degree {degree}",
        lookups.len(),
        base.len(),
        ext.len()
    );
    // Patch 0019: 12 capacity input lanes and 13 output lanes per compact row (90 -> 93
    // preprocessed columns, 35 -> 38 lookup tuples).
    assert_eq!((main, prep, tuples, degree), (240, 93, 38, 3));
    // Distinct constants of the constraints: the in-circuit verifier materialises each as a row
    // of the CONST table (`p3_circuit::symbolic::compiler`).
    let mut seen = std::collections::HashSet::new();
    let mut consts = std::collections::BTreeSet::new();
    for c in &base {
        collect_constants(c, &mut seen, &mut consts);
    }
    eprintln!(
        "Poseidon1 W24 table: {} distinct base constants",
        consts.len()
    );
    // D193: the in-circuit verifiers materialise each as a CONST row, hence the inner CONST
    // table of 2^12 (2 379 plus the other tables' and the verifiers' own constants ≤ 4 096).
    assert_eq!(consts.len(), 2379);
}

/// Distinct constants of a symbolic expression (shared sub-expressions visited once).
fn collect_constants(
    e: &p3_air::symbolic::SymbolicExpression<F>,
    seen: &mut std::collections::HashSet<usize>,
    out: &mut std::collections::BTreeSet<u32>,
) {
    use p3_air::symbolic::{BaseLeaf, SymbolicExpr};
    if !seen.insert(core::ptr::from_ref(e) as usize) {
        return;
    }
    match e {
        SymbolicExpr::Leaf(BaseLeaf::Constant(c)) => {
            out.insert(c.as_canonical_u32());
        }
        SymbolicExpr::Leaf(_) => {}
        SymbolicExpr::Add { x, y, .. }
        | SymbolicExpr::Sub { x, y, .. }
        | SymbolicExpr::Mul { x, y, .. } => {
            collect_constants(x, seen, out);
            collect_constants(y, seen, out);
        }
        SymbolicExpr::Neg { x, .. } => collect_constants(x, seen, out),
    }
}

#[test]
fn p0001_w24_table_matches_native_sponge() {
    for len in [1usize, 11, 12, 13, 24, 25, 44, 62, 110] {
        let input: Vec<F> = (0..len).map(|i| F::from_usize(7 + 1000 * i)).collect();
        let native = statement::s12(5, &input);
        for honest in [true, false] {
            let mut cb = CircuitBuilder::<Challenge>::new();
            enable_ops(&mut cb);
            let ins: Vec<_> = (0..len).map(|_| cb.public_input()).collect();
            let out = h13_circuit(&mut cb, 5, &ins).expect("hash");
            let mut expect = native;
            if !honest {
                expect[len % 13] += F::ONE;
            }
            for (o, e) in out.iter().zip(expect) {
                let c = cb.define_const(Challenge::from(e));
                cb.connect(*o, c);
            }
            let circuit = cb.build().expect("build");
            let mut runner = circuit.runner();
            runner
                .set_public_inputs(
                    &input
                        .iter()
                        .map(|&x| Challenge::from(x))
                        .collect::<Vec<_>>(),
                )
                .expect("inputs");
            assert_eq!(runner.run().is_ok(), honest, "len {len}, honest {honest}");
        }
    }
}

#[test]
fn p0001_salted_children_and_periodic_columns() {
    // Without the salt-claiming hunk, preparing a circuit that verifies a hiding (salted) proof
    // on the D=1 table fails with `UnclaimedPrivateInput`; without the periodic-column hunk,
    // building the verifier of the transaction AIR (51 periodic columns) panics.
    let k8 = TxKey::new(8, q128::PARAMS);
    assert!(p3_air::BaseAir::<F>::num_periodic_columns(k8.air()) > 0);
    let (p, pv) = tx(8, 3);
    let c = tx_circuit(&k8, &p).expect("tx verifier builds");
    let prep = node::prepare(
        &c.circuit,
        &c.schema,
        &NodeParams::TEST,
        &Profile::NATURAL.packing(),
    )
    .expect("tx verifier prepares");
    let traces = c.run(&k8, &p, &pv).expect("run");
    let proof = prep.prove(&traces).expect("prove");
    prep.verifier().verify(&proof, &pv).expect("verifies");
    // Tampered public values are refused in-circuit.
    let mut bad = pv.clone();
    bad[1] += F::ONE;
    assert!(c.run(&k8, &p, &bad).is_err());
}

/// Node parameters with grinding at every FRI site and before the LogUp challenges
/// (insecure size, functional test).
const GRIND: NodeParams = NodeParams {
    log_blowup: 2,
    num_queries: 2,
    query_pow_bits: 3,
    batch_pow_bits: 5,
    commit_pow_bits: 2,
    max_log_arity: 3,
    log_final_poly_len: 0,
    lookup_pow_bits: 6,
};

/// Builds the inner relation `I_2` of `set` (node parameters `params`) over the template leaf
/// `leaf` and runs it on `proof` of the relation `child` as both children (the honest statement
/// `st`); `Ok` if the inner proof verifies.
#[allow(clippy::too_many_arguments)]
fn run_inner_with(
    set: &ParamSet,
    params: &NodeParams,
    leaf: &testing::StandInProver,
    leaf_proof: &NodeProof,
    child: &kd_epoch::node::NodeVerifier,
    proof: &NodeProof,
    el: &[F],
    st: &NodeStatement,
) -> Result<(), EpochError> {
    let s = ParamSet {
        node: *params,
        ..*set
    };
    let ip = inner::build(&s, 2, &[&leaf.relation], leaf_proof)?;
    let ch = kd_epoch::slot::Child {
        proof,
        verifier: child,
        statement: el,
        source: 0,
    };
    let traces = ip.circuit.run(ch, ch, true, &common::PD0)?;
    let out = inner::prove(&ip.prepared, &traces)?;
    let expect = inner::combine(2, st, None, &common::PD0).expect("combine");
    ip.relation.verify(&out, &expect.to_elements())
}

/// One in-circuit verifier slot over `template`, run with the input values packed from
/// `packed` and the FRI Merkle paths of `honest` (which the native transcript replay verifies):
/// a change of a packed value that leaves the transcript alone is caught by the circuit alone.
fn one_slot(
    template: &kd_epoch::node::NodeVerifier,
    sample: &NodeProof,
    params: &NodeParams,
    packed: &NodeProof,
    honest: &NodeProof,
    el: &[F],
) -> Result<(), EpochError> {
    use kd_epoch::slot::{Child, Slot, Source};
    let circ = |e: String| EpochError::Circuit(e);
    let mut cb = CircuitBuilder::<Challenge>::new();
    enable_ops(&mut cb);
    let mut slot = Slot::allocate(&mut cb, template, sample, params)?;
    slot.pin(&mut cb, &[Source::Pinned(template)])?;
    let circuit = cb.build().map_err(|e| circ(format!("{e:?}")))?;
    let child = |proof| Child {
        proof,
        verifier: template,
        statement: el,
        source: 0,
    };
    let (public, private) = slot.pack_with_paths(&child(packed), &child(honest))?;
    let mut runner = circuit.runner();
    runner
        .set_public_inputs(&public)
        .map_err(|e| circ(format!("{e:?}")))?;
    runner
        .set_private_inputs(&private)
        .map_err(|e| circ(format!("{e:?}")))?;
    runner.run().map(|_| ()).map_err(|e| circ(format!("{e:?}")))
}

#[test]
fn p0001_batch_pow_is_checked_in_circuit() {
    let set = ParamSet {
        name: "grind",
        node: GRIND,
        inner: Profile::NATURAL,
        ..testing::SET
    };
    let leaf = testing::build(&set, kd_epoch::leaf::Template::L2, 0).expect("leaf");
    let st = common::leaf_st(common::dig(1), common::dig(2), 0, 2);
    let (leaf_proof, el) = leaf.prove(&st).expect("honest leaf");
    leaf.relation
        .verify(&leaf_proof, &el)
        .expect("honest leaf verifies");
    let run_inner = |params: &NodeParams, proof: &NodeProof| -> Result<(), EpochError> {
        let s = ParamSet {
            node: *params,
            ..set
        };
        let ip = inner::build(&s, 2, &[&leaf.relation], &leaf_proof)?;
        let ch = kd_epoch::slot::Child {
            proof,
            verifier: &leaf.relation.verifier,
            statement: &el,
            source: 0,
        };
        let traces = ip.circuit.run(ch, ch, true, &common::PD0)?;
        let out = inner::prove(&ip.prepared, &traces)?;
        let expect = inner::combine(2, &st, None, &common::PD0).expect("combine");
        ip.relation.verify(&out, &expect.to_elements())
    };
    // Honest: grinding at the batching challenge is verified in-circuit.
    run_inner(&GRIND, &leaf_proof).expect("honest recursion with batch PoW");
    // An in-circuit verifier that does not expect the batch PoW cannot replay the transcript.
    let no_batch = NodeParams {
        batch_pow_bits: 0,
        ..GRIND
    };
    assert!(run_inner(&no_batch, &leaf_proof).is_err());
    // A child proof with a wrong batch PoW witness is rejected natively and in recursion.
    let mut bad = deep_copy(&leaf.relation, &leaf_proof);
    bad.proof.opening_proof.batch_pow_witness += F::ONE;
    assert!(leaf.relation.verify(&bad, &el).is_err());
    assert!(run_inner(&GRIND, &bad).is_err());
}

/// Patch 0010 (D192): the proof of work before the LogUp challenges of a node proof is checked
/// natively (`p3-batch-stark`) and by the in-circuit batch verifier. Honest recursion with the
/// grind passes (the in-circuit transcript absorbs the witness and samples the bits exactly as
/// the native one, or every later challenge would differ); a child proved for another lookup
/// difficulty under the same preprocessing commitment, wrong witnesses (ones that miss the
/// difficulty, so the in-circuit PoW assertion itself fails, and one that meets it but breaks
/// the later transcript), a missing witness, and a non-zero witness at zero difficulty
/// (in-circuit alone: nothing is absorbed there, so only the circuit's zero check sees it) are
/// rejected.
#[test]
fn p0010_lookup_pow_is_checked_natively_and_in_circuit() {
    let set = ParamSet {
        name: "grind",
        node: GRIND,
        inner: Profile::NATURAL,
        ..testing::SET
    };
    let leaf = testing::build(&set, kd_epoch::leaf::Template::L2, 0).expect("leaf");
    let st = common::leaf_st(common::dig(1), common::dig(2), 0, 2);
    let (leaf_proof, el) = leaf.prove(&st).expect("honest leaf");
    let witness = leaf_proof
        .proof
        .lookup_pow_witness
        .expect("a node proof has lookups and a lookup PoW witness");
    leaf.relation
        .verify(&leaf_proof, &el)
        .expect("honest leaf verifies");
    let lv = &leaf.relation.verifier;
    let run = |child: &kd_epoch::node::NodeVerifier, proof: &NodeProof| {
        run_inner_with(&set, &GRIND, &leaf, &leaf_proof, child, proof, &el, &st)
    };
    run(lv, &leaf_proof).expect("honest recursion with lookup PoW");

    // The same leaf relation without lookup grinding: the same preprocessing commitment, a
    // zero witness.
    let plain = ParamSet {
        node: NodeParams {
            lookup_pow_bits: 0,
            ..GRIND
        },
        ..set
    };
    let leaf0 = testing::build(&plain, kd_epoch::leaf::Template::L2, 0).expect("leaf");
    let (p0, el0) = leaf0.prove(&st).expect("honest leaf");
    assert_eq!(el0, el);
    assert_eq!(p0.proof.lookup_pow_witness, Some(F::ZERO));
    let lv0 = &leaf0.relation.verifier;
    assert_eq!(
        kd_epoch::slot::commitment(lv0).expect("commitment"),
        kd_epoch::slot::commitment(lv).expect("commitment")
    );
    // A child proved without the grind does not pass a slot that expects it, nor the reverse.
    assert!(run(lv0, &p0).is_err(), "0-bit child under a 6-bit slot");
    let run0 = |child: &kd_epoch::node::NodeVerifier, proof: &NodeProof| {
        run_inner_with(&plain, &plain.node, &leaf0, &p0, child, proof, &el, &st)
    };
    run0(lv0, &p0).expect("honest recursion without lookup PoW");
    assert!(
        run0(lv, &leaf_proof).is_err(),
        "6-bit child under a 0-bit slot"
    );

    // Wrong witnesses, chosen deterministically by the native verifier's reason for rejecting
    // them: three that miss the 6-bit difficulty (`LookupPowWitness`, the proof-of-work check
    // itself) and one that meets it but is not the witness the proof was ground with (rejected
    // by the transcript checks after the grind). For the first three the PoW assertion of the
    // in-circuit verifier is violated, not only some later check: the circuit's transcript
    // equals the native one up to the witness (the honest slot below accepts the honest proof,
    // and the witness is absorbed right after the trace phase), so the circuit
    // samples exactly the non-zero low bits the native verifier saw.
    let pow_miss = format!(
        "Transcript(LookupPowWitness {{ bits: {} }})",
        GRIND.lookup_pow_bits
    );
    let (mut missing, mut meeting) = (Vec::new(), Vec::new());
    for delta in 1u32..=4096 {
        if missing.len() == 3 && !meeting.is_empty() {
            break;
        }
        let mut bad = deep_copy(&leaf.relation, &leaf_proof);
        bad.proof.lookup_pow_witness = Some(witness + F::from_u32(delta));
        let err = match leaf.relation.verify(&bad, &el) {
            Err(EpochError::Rejected(e)) => e,
            other => panic!("native, +{delta}: a wrong witness must be rejected, got {other:?}"),
        };
        if err.contains(&pow_miss) {
            if missing.len() < 3 {
                missing.push((delta, bad));
            }
        } else if meeting.is_empty() {
            meeting.push((delta, bad));
        }
    }
    assert_eq!(missing.len(), 3, "witnesses that miss the difficulty");
    assert_eq!(
        meeting.len(),
        1,
        "a wrong witness that meets the difficulty"
    );
    one_slot(lv, &leaf_proof, &GRIND, &leaf_proof, &leaf_proof, &el).expect("honest slot");
    for (delta, bad) in missing.iter().chain(&meeting) {
        assert!(run(lv, bad).is_err(), "recursion, +{delta}");
        assert!(
            one_slot(lv, &leaf_proof, &GRIND, bad, &leaf_proof, &el).is_err(),
            "in-circuit, +{delta}"
        );
    }
    // A missing witness is rejected as well.
    let mut none = deep_copy(&leaf.relation, &leaf_proof);
    none.proof.lookup_pow_witness = None;
    assert!(leaf.relation.verify(&none, &el).is_err());
    let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(lv, &none)));
    assert!(!matches!(built, Ok(Ok(()))));

    // At zero difficulty the witness must be zero: natively (non-canonical) and in-circuit,
    // where a non-zero witness leaves the transcript unchanged (so the honest Merkle paths
    // still apply) and only the circuit's zero check rejects it.
    let mut nz = deep_copy(&leaf0.relation, &p0);
    nz.proof.lookup_pow_witness = Some(F::ONE);
    assert!(leaf0.relation.verify(&nz, &el).is_err());
    one_slot(lv0, &p0, &plain.node, &p0, &p0, &el).expect("honest zero-difficulty slot");
    assert!(
        one_slot(lv0, &p0, &plain.node, &nz, &p0, &el).is_err(),
        "a non-zero witness at zero difficulty in-circuit"
    );
}

#[test]
fn p0005_tx_verifier_refuses_separate_layout_tx_proofs() {
    // V1 transaction proofs commit the randomizer in the quotient tree. A proof with a
    // separate randomization commitment is refused.
    let k2 = TxKey::new(2, q128::PARAMS);
    let separate = ProofParams {
        randomizer_in_quotient: false,
        ..q128::PARAMS
    };
    let t = kd_circuit::testkit::honest(2, 5);
    let bytes = StarkProver::with_params(separate)
        .insecure_seeded(5)
        .prove_bytes(&t.statement, &t.witness)
        .expect("prove (separate layout)");
    let sep = kd_circuit::codec::decode_as::<TxProof>(&bytes).expect("decode");
    assert!(sep.commitments.random.is_some());
    let pv = kd_circuit::witness::public_values(&t.statement).expect("pv");
    // A verifier circuit is not built from a separate-layout sample ...
    let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tx_circuit(&k2, &sep)));
    assert!(!matches!(built, Ok(Ok(_))));
    // ... and the V1 verifier circuit does not run on a separate-layout child.
    let (good, good_pv) = tx(2, 4);
    assert!(good.commitments.random.is_none());
    let c = tx_circuit(&k2, &good).expect("tx verifier");
    // (Packing a proof of another shape may panic in the recursion's input builder; either way
    // no trace comes out.)
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| c.run(&k2, &sep, &pv)));
    assert!(!matches!(run, Ok(Ok(_))));
    assert!(c.run(&k2, &good, &good_pv).is_ok());
}

#[test]
fn p0006_batch_paths_refuse_the_randomizer_option() {
    use p3_recursion::verifier::check_batch_randomization_layout;
    use rand::SeedableRng;
    let mut rng = rand::rngs::StdRng::seed_from_u64(0);
    // A zero-knowledge configuration with the option (the transaction proofs') is refused on
    // the batch-STARK paths; the same configuration without it, and the (non-ZK) node
    // configuration, are accepted.
    let tx = q128::config(&q128::PARAMS, 2, &mut rng);
    assert!(check_batch_randomization_layout(&tx).is_err());
    let off = q128::config(
        &ProofParams {
            randomizer_in_quotient: false,
            ..q128::PARAMS
        },
        2,
        &mut rng,
    );
    assert!(check_batch_randomization_layout(&off).is_ok());
    assert!(check_batch_randomization_layout(&NodeParams::V1.config()).is_ok());
}

#[test]
fn p0002_plonky3_versions_are_pinned() {
    let manifest = include_str!("../../../vendor/plonky3-recursion/Cargo.toml");
    for line in manifest
        .lines()
        .filter(|l| l.starts_with("p3-") && l.contains("0.9.0"))
    {
        assert!(line.contains("\"=0.9.0-rc.2\""), "unpinned: {line}");
    }
}

#[test]
fn p0003_keys_and_proofs_round_trip_and_reject_mutations() {
    let set = testing::SET;
    let leaf = testing::build(&set, kd_epoch::leaf::Template::Cl, 0).expect("leaf");
    let key = leaf.relation.key.clone();
    let id = RelationId::Leaf(kd_epoch::leaf::Template::Cl);
    let rel = Relation::from_key(id, &key, &set).expect("decodes");
    assert_eq!(rel.key, key);
    assert_eq!(rel.hash(), leaf.relation.hash());
    // Another parameter set (descriptor) does not accept the key.
    assert!(Relation::from_key(id, &key, &ParamSet::TEST).is_err());
    for i in 0..key.len() {
        let mut k = key.clone();
        k[i] ^= 0x01;
        if let Ok(r) = Relation::from_key(id, &k, &set) {
            // A mutation can only decode to another canonical key (with another hash).
            assert_eq!(r.key, k);
            assert_ne!(r.hash(), rel.hash());
        }
    }
    assert!(Relation::from_key(id, &key[..key.len() - 1], &set).is_err());
    assert!(Relation::from_key(id, &[key.as_slice(), &[0]].concat(), &set).is_err());
    // Proofs: canonical encoding round trip under the decoded key.
    let st = NodeStatement {
        c: 1,
        ..common::leaf_st(common::dig(3), common::dig(4), 9, 12)
    };
    let (p, el) = leaf.prove(&st).expect("proof");
    let bytes = leaf.relation.encode_proof(&p).expect("encode");
    let q = rel.decode_proof(&bytes).expect("decode");
    assert_eq!(rel.encode_proof(&q).expect("re-encode"), bytes);
    rel.verify(&q, &el).expect("decoded proof verifies");
}

/// A deep copy of a proof through its canonical encoding (proofs are not `Clone`).
fn deep_copy(r: &Relation, p: &NodeProof) -> NodeProof {
    let bytes = r.encode_proof(p).expect("encode");
    r.decode_proof(&bytes).expect("decode")
}

// ------------------------------------------------------------------ patches 0007/0019: f rows

/// In-circuit `f(a ‖ b) = first13(π(a ‖ b) + (a ‖ b))` (spec 01 §1.2, D371) on the D=1 W24
/// table as raw rows (patch 0007 as re-laid by 0019): one sponge chain-start row with `a` (13) in
/// lanes 0..13 and `b` (11) in lanes 13..24 — lanes 12..24 are the 12 capacity input lanes, all
/// or none fed — 13 outputs plus the feed-forward of `a` (the feed-forward of `b` is outside the
/// 13 outputs). A short `b` leaves capacity lanes unfed (refused); `extra` feeds further lanes.
fn h2_row(
    cb: &mut CircuitBuilder<Challenge>,
    a: &[ExprId],
    b: &[ExprId],
    new_start: bool,
    extra: &[(usize, ExprId)],
    absorb_len: usize,
) -> Result<Vec<ExprId>, CircuitBuilderError> {
    let mut inputs: Vec<Option<ExprId>> = a.iter().chain(b).map(|&x| Some(x)).collect();
    inputs.resize(24, None);
    for &(lane, x) in extra {
        inputs[lane] = Some(x);
    }
    let (_, out) = cb.add_poseidon1_perm(&Poseidon1PermCall {
        config: PERM_CONFIG,
        new_start,
        merkle_path: false,
        mmcs_bit: None,
        mmcs_bit2: None,
        inputs,
        out_ctl: vec![true; 13],
        return_all_outputs: false,
        absorb_len,
    })?;
    out.iter()
        .take(13)
        .zip(a)
        .map(|(o, &x)| {
            let o = o.ok_or(CircuitBuilderError::MissingOutput)?;
            Ok(cb.add(o, x))
        })
        .collect()
}

/// Deterministic field elements.
fn elems(seed: u64, n: usize) -> Vec<F> {
    let mut x = seed;
    (0..n)
        .map(|_| {
            x = x
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            F::from_u64((x >> 33) % u64::from(kd_crypto::poseidon::P))
        })
        .collect()
}

/// Native `f(a ‖ b)` of `kd_crypto` (independent of the circuit stack; `a` 13, `b` 11 elements).
fn h2_native(a: &[F], b: &[F]) -> Vec<F> {
    use kd_crypto::poseidon::{Fe, compress};
    let x: Vec<F> = a.iter().chain(b).copied().collect();
    let x: [Fe; 24] = core::array::from_fn(|i| {
        Fe::new(x.get(i).map_or(0, PrimeField32::as_canonical_u32)).expect("canonical")
    });
    compress(&x)
        .iter()
        .map(|x| F::from_u32(x.value()))
        .collect()
}

/// A relation with one H2 row per pair and one `Sponge12` hash (ordinary sponge rows in the same
/// table), its native statement and its private inputs.
struct H2Case {
    prep: p3_circuit_prover::PreparedCircuitProver<kd_epoch::config::NodeConfig>,
    circuit: p3_circuit::Circuit<Challenge>,
    statement: Vec<F>,
    private: Vec<Challenge>,
}

fn h2_case(pairs: &[(Vec<F>, Vec<F>)]) -> H2Case {
    let mut cb = CircuitBuilder::<Challenge>::new();
    enable_ops(&mut cb);
    let two = cb.define_const(Challenge::TWO);
    let mut outs = Vec::new();
    let mut statement = Vec::new();
    let mut private = Vec::new();
    for (a, b) in pairs {
        let ta: Vec<ExprId> = (0..a.len()).map(|_| cb.alloc_private_input("a")).collect();
        let tb: Vec<ExprId> = (0..b.len()).map(|_| cb.alloc_private_input("b")).collect();
        for &t in ta.iter().chain(&tb) {
            let _ = cb.mul(t, two);
        }
        outs.extend(h2_row(&mut cb, &ta, &tb, true, &[], 0).expect("H2 row"));
        statement.extend(h2_native(a, b));
        private.extend(a.iter().chain(b).map(|&x| Challenge::from(x)));
    }
    let sponge_in = elems(99, 30);
    let ts: Vec<ExprId> = sponge_in
        .iter()
        .map(|&x| cb.define_const(Challenge::from(x)))
        .collect();
    outs.extend(h13_circuit(&mut cb, 0, &ts).expect("sponge"));
    statement.extend(statement::s12(0, &sponge_in));
    let exports: Vec<StatementExport> = outs.iter().map(|&t| StatementExport::Base(t)).collect();
    let schema = cb.set_statement_exports::<F>(&exports).expect("exports");
    let circuit = cb.build().expect("build");
    let prep = node::prepare(
        &circuit,
        &schema,
        &NodeParams::TEST,
        &Profile::NATURAL.packing(),
    )
    .expect("H2 rows prepare");
    H2Case {
        prep,
        circuit,
        statement,
        private,
    }
}

impl H2Case {
    fn traces(&self) -> p3_circuit::tables::Traces<Challenge> {
        let mut runner = self.circuit.runner();
        runner.set_private_inputs(&self.private).expect("inputs");
        runner.run().expect("run")
    }

    /// Proves `traces` and verifies against `statement`; `false` on any failure.
    fn accepts(&self, traces: &p3_circuit::tables::Traces<Challenge>, statement: &[F]) -> bool {
        let proof =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.prep.prove(traces)));
        match proof {
            Ok(Ok(proof)) => self.prep.verifier().verify(&proof, statement).is_ok(),
            _ => false,
        }
    }
}

#[test]
fn p0007_h2_rows_prove_and_match_native() {
    let pairs: Vec<(Vec<F>, Vec<F>)> = (0..3)
        .map(|k| (elems(2 * k, 13), elems(2 * k + 1, 11)))
        .collect();
    let case = h2_case(&pairs);
    let traces = case.traces();
    assert!(case.accepts(&traces, &case.statement), "honest H2 rows");
    // No other statement (outputs, feed-forward, the sponge digest) is accepted.
    for i in [0, 12, 13, 25, 38, case.statement.len() - 1] {
        let mut st = case.statement.clone();
        st[i] += F::ONE;
        assert!(!case.accepts(&traces, &st), "tampered output {i} accepted");
    }
    // In-circuit: outputs constrained to the native value reject other inputs.
    let mut cb = CircuitBuilder::<Challenge>::new();
    enable_ops(&mut cb);
    let ta: Vec<ExprId> = (0..13).map(|_| cb.public_input()).collect();
    let tb: Vec<ExprId> = (0..11).map(|_| cb.public_input()).collect();
    let out = h2_row(&mut cb, &ta, &tb, true, &[], 0).expect("H2 row");
    for (o, e) in out.iter().zip(&case.statement[..13]) {
        let c = cb.define_const(Challenge::from(*e));
        cb.connect(*o, c);
    }
    let circuit = cb.build().expect("build");
    let run = |a: &[F], b: &[F]| {
        let mut runner = circuit.runner();
        let input: Vec<Challenge> = a.iter().chain(b).map(|&x| Challenge::from(x)).collect();
        runner.set_public_inputs(&input).expect("inputs");
        runner.run().is_ok()
    };
    let (a, b) = &pairs[0];
    assert!(run(a, b), "honest inputs");
    for lane in [0, 11, 12, 13, 14, 23] {
        let (mut a2, mut b2) = (a.clone(), b.clone());
        if lane < 13 {
            a2[lane] += F::ONE;
        } else {
            b2[lane - 13] += F::ONE;
        }
        assert!(!run(&a2, &b2), "tampered input lane {lane} accepted");
    }
}

#[test]
fn p0007_tampered_h2_traces_are_rejected() {
    let case = h2_case(&[(elems(5, 13), elems(6, 11))]);
    let id = NpoTypeId::poseidon1_perm(PERM_CONFIG);
    let honest = case.traces();
    assert!(case.accepts(&honest, &case.statement), "honest");
    let p2 = honest
        .non_primitive_trace::<Poseidon1Trace<F>>(&id)
        .expect("Poseidon1 trace")
        .clone();
    let row = p2
        .operations
        .iter()
        .position(|r| r.in_ctl.len() > 23 && r.in_ctl[12] && r.in_ctl[23])
        .expect("a capacity-fed row");
    // A prover that changes an input lane of the `f` row (rate lanes 0..12, capacity input
    // lanes 12..24 — all fed since patch 0019) and recomputes the permutation is rejected: the
    // lane no longer matches the witness bus, or the outputs no longer match.
    for lane in [0, 11, 12, 15, 21, 22, 23] {
        let mut traces = case.traces();
        let mut t = p2.clone();
        t.operations[row].input_values[lane] += F::ONE;
        traces.non_primitive_traces.insert(id.clone(), Box::new(t));
        assert!(
            !case.accepts(&traces, &case.statement),
            "tampered lane {lane} accepted"
        );
    }
}

/// A short `b` (5 elements): the builder zero-fills capacity lanes 18..24 from the bus (patch
/// 0007 builder). A trace with another value in one of them is rejected. Not isolated to the
/// bus binding of those lanes: the permutation output is not recomputed, so the permutation
/// constraints refuse it too; with the capacity sends of lanes 18..24 replaced by zero (a
/// scratch edit of the Poseidon1 AIR) this test still passes.
#[test]
fn p0007_zero_filled_capacity_lanes_are_bound() {
    let id = NpoTypeId::poseidon1_perm(PERM_CONFIG);
    let case = h2_case(&[(elems(9, 13), elems(10, 5))]);
    let p2 = case
        .traces()
        .non_primitive_trace::<Poseidon1Trace<F>>(&id)
        .expect("Poseidon1 trace")
        .clone();
    let row = p2
        .operations
        .iter()
        .position(|r| r.in_ctl.len() > 23 && r.in_ctl[12] && r.in_ctl[23])
        .expect("a capacity-fed row with a short b");
    assert!(
        case.accepts(&case.traces(), &case.statement),
        "honest short b"
    );
    for lane in [18, 20, 23] {
        let mut traces = case.traces();
        let mut t = p2.clone();
        t.operations[row].input_values[lane] += F::ONE;
        traces.non_primitive_traces.insert(id.clone(), Box::new(t));
        assert!(
            !case.accepts(&traces, &case.statement),
            "zero-filled lane {lane} of a short b accepted"
        );
    }
}

#[test]
fn p0007_capacity_input_layouts_are_restricted() {
    // Builds and prepares a circuit with one `f`-shaped row (patch 0019: rate lanes 0..12 and
    // all 12 capacity lanes 12..24 fed, 13 outputs); `b_len` < 11 feeds only part of the
    // capacity. Returns the error, if any.
    let attempt = |new_start: bool, b_len: usize, absorb_len: usize| {
        let mut cb = CircuitBuilder::<Challenge>::new();
        enable_ops(&mut cb);
        let two = cb.define_const(Challenge::TWO);
        let a: Vec<ExprId> = (0..13).map(|_| cb.alloc_private_input("a")).collect();
        let b: Vec<ExprId> = (0..11).map(|_| cb.alloc_private_input("b")).collect();
        for &t in a.iter().chain(&b) {
            let _ = cb.mul(t, two);
        }
        if !new_start {
            // An ordinary (rate-only) sponge chain start to continue from.
            h2_row(&mut cb, &a[..12], &[], true, &[], 0).map_err(|e| format!("{e:?}"))?;
        }
        let out = h2_row(&mut cb, &a, &b[..b_len], new_start, &[], absorb_len)
            .map_err(|e| format!("{e:?}"))?;
        let exports: Vec<StatementExport> = out.iter().map(|&t| StatementExport::Base(t)).collect();
        let schema = cb
            .set_statement_exports::<F>(&exports)
            .map_err(|e| format!("{e:?}"))?;
        let circuit = cb.build().map_err(|e| format!("{e:?}"))?;
        node::prepare(
            &circuit,
            &schema,
            &NodeParams::TEST,
            &Profile::NATURAL.packing(),
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    };
    attempt(true, 11, 0).expect("the f layout");
    // A short `b`: the builder zero-fills the unset capacity lanes with explicit constant
    // inputs (patch 0007 builder), so every capacity lane is still fed from the bus.
    for b_len in [1, 5, 10] {
        attempt(true, b_len, 0).expect("short b, zero-filled capacity");
    }
    // What patches 0018/0019 still refuse (executor `compact_sponge_capacity_fed`): capacity
    // inputs on a continuation row, with a length tag, or on part of the capacity (the builder
    // zero-fills a short `b`, so that layout is reached only by a trace edit, below and in
    // `p0007_tampered_capacity_layouts_are_rejected`). Its "capacity input slots must be empty"
    // refusal of lanes past the fed ones (upstream: lanes 20..24) is unreachable on this shape
    // since 0019: all 12 capacity lanes are input lanes.
    let err = attempt(false, 11, 0).expect_err("capacity inputs on a continuation row");
    assert!(err.contains("capacity-fed compact D=1 sponge row"), "{err}");
    let err = attempt(true, 11, 3).expect_err("capacity inputs with a length tag");
    assert!(err.contains("capacity-fed compact D=1 sponge row"), "{err}");
}

/// Review of patch 0007 (`docs/reviews/patch-0007-h2.md`, I1): a prover that edits the layout of
/// the Poseidon1 trace (not just a value) cannot graft capacity inputs onto another row, reorder
/// them, or drop them. The `capacity_fed_sponge` flag, the witness indices and the row kind that
/// the proof is checked against come from the pinned preprocessing. The trace's `in_ctl` and
/// `new_start` are not committed, but the prover reads them: the Poseidon1 prover (D191)
/// re-derives the row layout from the trace (`extract_preprocessed_from_operations`) to
/// materialize the table, refuses a layout it cannot represent (no instance, so no proof), and
/// then proves against the committed preprocessing (`air_with_committed_preprocessed`). A trace
/// layout the prover accepts therefore cannot change what the verifier checks (review
/// `docs/reviews/poseidon1-audit-p1.md`, I4).
#[test]
fn p0007_tampered_capacity_layouts_are_rejected() {
    let case = h2_case(&[(elems(5, 13), elems(6, 11)), (elems(7, 13), elems(8, 11))]);
    let id = NpoTypeId::poseidon1_perm(kd_epoch::geometry::PERM_CONFIG);
    let honest = case.traces();
    assert!(case.accepts(&honest, &case.statement), "honest");
    let p2 = honest
        .non_primitive_trace::<Poseidon1Trace<F>>(&id)
        .expect("Poseidon1 trace")
        .clone();
    // The second H2 row, so that it has a predecessor to continue from.
    let h2 = p2
        .operations
        .iter()
        .rposition(|r| r.in_ctl.len() > 23 && r.in_ctl[12] && r.in_ctl[23])
        .expect("a capacity-fed row");
    assert!(h2 > 0, "the second H2 row has a predecessor");
    let plain = p2
        .operations
        .iter()
        .position(|r| r.new_start && !r.merkle_path && r.in_ctl.len() > 23 && !r.in_ctl[12])
        .expect("an ordinary sponge chain start");
    let run = |t: Poseidon1Trace<F>| {
        let mut traces = case.traces();
        traces.non_primitive_traces.insert(id.clone(), Box::new(t));
        case.accepts(&traces, &case.statement)
    };
    // An ordinary chain start claims the H2 row's capacity inputs (flag, indices and values).
    let mut t = p2.clone();
    for lane in 12..24 {
        t.operations[plain].in_ctl[lane] = true;
        t.operations[plain].input_indices[lane] = p2.operations[h2].input_indices[lane];
        t.operations[plain].input_values[lane] = p2.operations[h2].input_values[lane];
    }
    assert!(
        !run(t),
        "capacity inputs grafted onto an ordinary chain start"
    );
    // The same with one capacity lane of the ordinary chain start changed and no bus claim.
    let mut t = p2.clone();
    t.operations[plain].input_values[12] += F::ONE;
    assert!(!run(t), "capacity of an ordinary chain start changed");
    // The H2 row's capacity witness indices swapped together with their values.
    let mut t = p2.clone();
    t.operations[h2].input_indices.swap(12, 13);
    t.operations[h2].input_values.swap(12, 13);
    assert!(!run(t), "swapped capacity inputs");
    // The trace's `in_ctl` of the H2 row cleared, honest values: the prover re-derives an ordinary
    // chain start from it, a layout it can represent, and then proves against the committed
    // preprocessing (the bus reads and the flag are fixed by the key), so this is the honest proof.
    let mut t = p2.clone();
    for lane in 12..24 {
        t.operations[h2].in_ctl[lane] = false;
    }
    assert!(run(t), "the trace's in_ctl is not committed");
    // The flag dropped and the capacity zeroed (another permutation input).
    let mut t = p2.clone();
    for lane in 12..24 {
        t.operations[h2].in_ctl[lane] = false;
        t.operations[h2].input_values[lane] = F::ZERO;
    }
    assert!(!run(t), "flag dropped, capacity zeroed");
    // The H2 row marked as a continuation of the previous row in the trace: the row kind is
    // preprocessed (fixed by the key), so a prover cannot make the H2 row chain its capacity
    // from the previous output. The Poseidon1 prover (D191) re-derives the row layout from the
    // trace and refuses capacity inputs on a continuation row (patch 0008's extraction error,
    // "no instance"), so no proof comes out at all (the Poseidon2 prover ignored the trace's
    // `new_start` and produced the honest proof).
    let mut t = p2.clone();
    t.operations[h2].new_start = false;
    let mut traces = case.traces();
    traces.non_primitive_traces.insert(id.clone(), Box::new(t));
    let refused =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| case.prep.prove(&traces)));
    assert!(
        !matches!(refused, Ok(Ok(_))),
        "the prover refuses a continuation H2 row"
    );
    // The same layout past that prover-side check, so that the key's constraints decide: the
    // trace keeps the row a chain start (the prover's layout check passes), but its permutation
    // input is the one a continuation would permute, the previous row's output capacity in lanes
    // 12..24 (no length tag: `absorb_len` 0) with the row's own rate lanes. The prover proves
    // it; the verifier rejects it, because the pinned preprocessing still makes the row a
    // capacity-fed chain start (bus reads of lanes 12..24; its
    // outputs no longer match the witness bus either). Both are constraints of the key. In a
    // debug build the prover itself evaluates every constraint and lookup on the trace before
    // committing (`p3-batch-stark` `check_constraints`, `p3-lookup` `check_lookups` under
    // `debug_assertions`) and panics on exactly these violations (the zero pins and the witness
    // bus multiplicities), so there no proof comes out at all; the release build, like a real
    // adversarial prover, skips those checks and the verifier has to reject.
    let fe = |x: F| kd_crypto::poseidon::Fe::new(x.as_canonical_u32()).expect("canonical");
    let prev = &p2.operations[h2 - 1];
    let prev_out =
        kd_crypto::poseidon::permuted(core::array::from_fn(|i| fe(prev.input_values[i])));
    let mut t = p2.clone();
    for (lane, x) in prev_out.iter().enumerate().skip(12) {
        t.operations[h2].input_values[lane] = F::from_u32(x.value());
    }
    assert_ne!(
        t.operations[h2].input_values, p2.operations[h2].input_values,
        "the continuation input differs from the chain-start input"
    );
    let mut traces = case.traces();
    traces.non_primitive_traces.insert(id.clone(), Box::new(t));
    let proved =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| case.prep.prove(&traces)));
    let proof = match proved {
        // Debug build: the prover's own constraint and lookup checks panic (see above).
        Err(_) if cfg!(debug_assertions) => return,
        Err(_) => panic!("the release prover panicked on the continuation input"),
        Ok(proof) => proof.expect("the prover proves the continuation input on a chain-start row"),
    };
    assert!(
        case.prep
            .verifier()
            .verify(&proof, &case.statement)
            .is_err(),
        "a continuation input on the pinned capacity-fed chain start"
    );
}
