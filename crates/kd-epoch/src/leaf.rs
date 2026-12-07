//! Leaf relations `L2`, `L8`, `BL`, `CL` of the transition tree (spec 04 §4.5.3) and the
//! in-circuit verification of transaction proofs they use.
//!
//! [`TxKey`] holds everything needed to verify a transaction proof of one shape in-circuit
//! (consensus parameters `kd_circuit::q128::PARAMS`, D350); [`TxContext`] the keys of both shapes and
//! deterministic sample proofs (inactive transaction slots verify a sample).

use p3_circuit::{Circuit, CircuitBuilderError, ExprId, StatementExport, StatementSchema};
use p3_circuit_prover::PreparedCircuitProver;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_recursion::pcs::fri::{
    FriVerifierParams, HidingFriProofTargets, InputProofTargets, MerkleCapTargets,
    RecExtensionValMmcs, RecValHidingMmcs, Witness,
};
use p3_recursion::pcs::rate_squeeze::{MmcsHashGeometry, rate_squeeze_fri_private_values};
use p3_recursion::pcs::restore_hiding_fri_query_paths;
use p3_recursion::verify_p3_uni_proof_circuit;
use p3_recursion::{
    OpeningTranscript, StarkVerifierInputsBuilder, merge_hiding_random_openings,
    observe_opened_values, replay_uni_stark_transcript,
};
use rand::SeedableRng;
use rand::rngs::StdRng;

use kd_circuit::ProofParams;
use kd_circuit::air::TxAir;
use kd_circuit::q128::{
    self, ChallengeMmcs, Config as TxConfig, DIGEST as TX_DIGEST, MerkleCompress as TxCompress,
    MerkleHash as TxHash, SALT_ELEMS, ValMmcs,
};

use crate::config::{Challenge, DIGEST, F, NodeConfig, SPONGE_RATE, WIDTH, perm};
use crate::error::EpochError;
use crate::gadgets::basic::{Cb, Res, constrain_slice_if, constrain_zero, publics, touch};
use crate::gadgets::items::{Close, CoinbaseOut, Consts, Matured, Open, Rec, TxItem, any};
use crate::gadgets::payee::LeafPayee;
use crate::gadgets::state::{St, StartInputs};
use crate::geometry::{PERM_CONFIG, enable_ops};
use crate::native::witness::{BoundaryW, CoinbaseItemW, LeafWitness, RhoW, SlotW};
use crate::node::NodeProof;
use crate::statement::{
    Digest, NodeStatement, PAYEE_DEPTH, Pd, STATEMENT_LEN, ZERO, limbs16_u64, y_task,
};
use crate::system::{ParamSet, Relation, RelationId};

pub(crate) type RecHidingValMmcs =
    RecValHidingMmcs<F, TX_DIGEST, SALT_ELEMS, TxHash, TxCompress, StdRng>;
pub type TxInputProof = InputProofTargets<F, Challenge, RecHidingValMmcs>;
pub type TxOpeningProof = HidingFriProofTargets<
    F,
    Challenge,
    RecExtensionValMmcs<F, Challenge, TX_DIGEST, RecHidingValMmcs>,
    TxInputProof,
    Witness<F>,
>;
pub type TxComm = MerkleCapTargets<F, TX_DIGEST>;
pub type TxVerifierInputs = StarkVerifierInputsBuilder<TxConfig, TxComm, TxOpeningProof>;
/// A decoded transaction proof (consensus system 1 = Q128, D350).
pub type TxProof = q128::Q128Proof;
type PlainMmcs =
    MerkleTreeMmcs<<F as Field>::Packing, <F as Field>::Packing, TxHash, TxCompress, 2, TX_DIGEST>;

/// Transaction shapes (number of inputs).
pub const SHAPES: [usize; 2] = [2, 8];

/// Everything needed to verify transaction proofs of one shape, fixed by consensus
/// (`kd_circuit::q128::PARAMS`, D350).
#[derive(Debug)]
pub struct TxKey {
    n_in: usize,
    params: ProofParams,
    air: TxAir,
    config: TxConfig,
    fri: FriVerifierParams,
}

impl TxKey {
    /// The key of the `n_in`-input shape under `params`.
    pub fn new(n_in: usize, params: ProofParams) -> Self {
        // Verification draws no randomness; the seed fills the PCS's unused RNG slots.
        let config = q128::config(&params, n_in, &mut StdRng::seed_from_u64(0));
        let fri = FriVerifierParams::with_mmcs(
            params.log_blowup,
            params.final_poly(n_in),
            params.max_log_arity,
            params.commit_pow_bits,
            params.query_pow_bits,
            params.num_queries,
            PERM_CONFIG,
        )
        // The in-circuit FRI verifier must grind exactly where the native one does: taking the
        // value from `params` (instead of the default 0) keeps the two in lockstep for any
        // parameter set; a mismatch would make every honest child unprovable or, worse, leave
        // the batching grind unchecked in-circuit.
        .with_batch_pow_bits(params.batch_pow_bits)
        // Q128 Merkle trees: rate-11 sponge leaves, 13-element digests (pq128-epoch §2.2).
        .with_mmcs_hash_geometry(MmcsHashGeometry::RateSqueeze);
        Self {
            n_in,
            air: TxAir::new(n_in, params.trace_height_for(n_in, q128::EXT_DEGREE)),
            params,
            config,
            fri,
        }
    }

    /// Number of inputs.
    pub fn n_in(&self) -> usize {
        self.n_in
    }

    /// Number of public values (statement elements).
    pub fn num_public_values(&self) -> usize {
        kd_circuit::layout::pv::len(self.n_in)
    }

    /// The in-circuit FRI verifier parameters (must agree with `params.fri`).
    pub fn fri_params(&self) -> &FriVerifierParams {
        &self.fri
    }

    /// Fails unless the in-circuit FRI parameters are exactly the native ones of the shape
    /// (every scalar, including the batching grind).
    pub fn check_params(&self) -> Result<(), EpochError> {
        let p = &self.params;
        let f = &self.fri;
        let pairs = [
            ("log_blowup", f.log_blowup(), p.log_blowup),
            (
                "log_final_poly_len",
                f.log_final_poly_len(),
                p.final_poly(self.n_in),
            ),
            ("max_log_arity", f.max_log_arity(), p.max_log_arity),
            ("num_queries", f.num_queries(), p.num_queries),
            ("commit_pow_bits", f.commit_pow_bits(), p.commit_pow_bits),
            ("query_pow_bits", f.query_pow_bits(), p.query_pow_bits),
            ("batch_pow_bits", f.batch_pow_bits(), p.batch_pow_bits),
        ];
        for (name, circuit, native) in pairs {
            if circuit != native {
                return Err(EpochError::Relation(format!(
                    "leaf: in-circuit {name} {circuit} != native {native}"
                )));
            }
        }
        Ok(())
    }

    /// The AIR.
    pub fn air(&self) -> &TxAir {
        &self.air
    }

    /// The native STARK configuration of the shape.
    pub fn config(&self) -> &TxConfig {
        &self.config
    }

    /// Restores the per-query salted Merkle paths of `proof` from its own transcript and returns
    /// their siblings as the private values the in-circuit verifier allocates after the proof's
    /// own (`rate_squeeze_fri_private_values` order). Fails on a proof whose native transcript
    /// does not replay (wrong proof of work included).
    pub fn sibling_values(
        &self,
        proof: &TxProof,
        public_values: &[F],
    ) -> Result<Vec<Challenge>, EpochError> {
        let err = |what: &str, e: String| EpochError::Circuit(format!("{what}: {e}"));
        let OpeningTranscript {
            mut challenger,
            mut commitments_with_opening_points,
        } = replay_uni_stark_transcript(&self.config, &self.air, proof, public_values, None)
            .map_err(|e| err("transcript replay", format!("{e:?}")))?;
        merge_hiding_random_openings::<TxConfig>(
            &mut commitments_with_opening_points,
            &proof.opening_proof.0,
        )
        .map_err(|e| err("random openings", format!("{e:?}")))?;
        observe_opened_values::<TxConfig>(
            &mut challenger,
            &commitments_with_opening_points,
            self.params.batch_pow_bits,
        );
        let claims: Vec<_> = commitments_with_opening_points
            .iter()
            .cloned()
            .map(Into::into)
            .collect();
        // The salted tree is re-salted from the proof's own salts; the RNG is never drawn from.
        let hash = TxHash::new(perm());
        let hiding = ValMmcs::new(
            hash.clone(),
            TxCompress::new(hash.clone()),
            self.params.cap_height,
            StdRng::seed_from_u64(0),
        );
        let tree = PlainMmcs::new(hash.clone(), TxCompress::new(hash), self.params.cap_height);
        let fri_params = self
            .params
            .fri_for(self.n_in, ChallengeMmcs::new(hiding.clone()));
        let paths = restore_hiding_fri_query_paths(
            &fri_params,
            &hiding,
            &tree,
            &tree,
            &proof.opening_proof.1,
            &mut challenger,
            &claims,
        )
        .map_err(|e| err("restore paths", format!("{e:?}")))?;
        Ok(rate_squeeze_fri_private_values::<F, Challenge, TX_DIGEST>(
            &paths,
        ))
    }
}

/// Transaction keys and shape samples of a parameter set.
pub struct TxContext {
    /// Keys of the 2→2 and 8→2 shapes.
    pub keys: [TxKey; 2],
    /// Deterministic sample proofs of both shapes and their public values (inactive transaction
    /// slots verify these; also the shape templates of the in-circuit verifiers).
    pub samples: [(TxProof, Vec<F>); 2],
}

impl core::fmt::Debug for TxContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TxContext").finish_non_exhaustive()
    }
}

impl TxContext {
    /// Builds the keys and proves the two sample transactions (deterministic seeds).
    pub fn new(tx: ProofParams) -> Result<Self, EpochError> {
        let mut samples = Vec::with_capacity(2);
        for (i, &n) in SHAPES.iter().enumerate() {
            let seed = 0x5eed_0000 + i as u64;
            let t = kd_circuit::testkit::honest(n, seed);
            let bytes = kd_circuit::StarkProver::with_params(tx)
                .insecure_seeded(seed)
                .prove_bytes(&t.statement, &t.witness)
                .map_err(|e| EpochError::Relation(format!("sample proof: {e}")))?;
            let proof = kd_circuit::codec::decode_as::<TxProof>(&bytes)
                .map_err(|e| EpochError::Relation(format!("sample proof: {e}")))?;
            let pv = kd_circuit::witness::public_values(&t.statement)
                .ok_or_else(|| EpochError::Relation("sample statement".into()))?;
            samples.push((proof, pv));
        }
        let [s2, s8]: [(TxProof, Vec<F>); 2] = samples
            .try_into()
            .map_err(|_| EpochError::Relation("samples".into()))?;
        Ok(Self {
            keys: [TxKey::new(2, tx), TxKey::new(8, tx)],
            samples: [s2, s8],
        })
    }

    /// Key of a shape (`n_in` inputs).
    pub fn key(&self, n_in: usize) -> Option<&TxKey> {
        SHAPES
            .iter()
            .position(|&s| s == n_in)
            .map(|i| &self.keys[i])
    }
}

/// The four leaf relations (templates of packing v1, 04 §4.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Template {
    /// `L2 = (B, B, T2, B, T2, B)`.
    L2,
    /// `L8 = (B, B, T8, B, B)`.
    L8,
    /// `BL = (B × 32)`.
    Bl,
    /// `CL = (C × 64)`.
    Cl,
}

impl Template {
    /// All templates, in key order (`L2, L8, BL, CL`).
    pub const ALL: [Self; 4] = [Self::L2, Self::L8, Self::Bl, Self::Cl];

    /// Name of the relation.
    pub const fn name(self) -> &'static str {
        match self {
            Self::L2 => "L2",
            Self::L8 => "L8",
            Self::Bl => "BL",
            Self::Cl => "CL",
        }
    }

    /// Index in [`Template::ALL`].
    pub const fn index(self) -> usize {
        match self {
            Self::L2 => 0,
            Self::L8 => 1,
            Self::Bl => 2,
            Self::Cl => 3,
        }
    }
}

/// Slot kinds of the leaf templates (packing v1 units, 04 §4.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotKind {
    /// A boundary slot (`B`).
    Boundary,
    /// A transaction slot of `n_in` inputs (`T2`, `T8`).
    Tx(usize),
    /// A coinbase slot of `CL` (`C`).
    Coinbase,
}

impl Template {
    /// The slot kinds, in order.
    pub fn slots(self) -> Vec<SlotKind> {
        use SlotKind::{Boundary as B, Coinbase as C, Tx};
        match self {
            Self::L2 => vec![B, B, Tx(2), B, Tx(2), B],
            Self::L8 => vec![B, B, Tx(8), B, B],
            Self::Bl => vec![B; BL_SLOTS],
            Self::Cl => vec![C; CL_SLOTS],
        }
    }
}

/// Boundary slots of `BL`.
pub const BL_SLOTS: usize = 32;
/// Coinbase slots of `CL`.
pub const CL_SLOTS: usize = 64;

// ---------------------------------------------------------------------------- leaf circuit

fn shape_index(n_in: usize) -> Result<usize, EpochError> {
    SHAPES
        .iter()
        .position(|&s| s == n_in)
        .ok_or_else(|| EpochError::Relation(format!("leaf: no {n_in}-input shape")))
}

/// A boundary slot: `CoinbaseOut, CoinbaseOut, Close(h), Open(h + 1), Matured, Matured`.
#[derive(Clone, Debug)]
struct BoundarySlot {
    rec: Rec,
    outs: [CoinbaseOut; 2],
    close: Close,
    open: Open,
    mats: [Matured; 2],
}

impl BoundarySlot {
    fn build(cb: &mut Cb, c: &Consts, st: &mut St, p: &[ExprId]) -> Res<Self> {
        let h0 = st.h_limbs.clone();
        let rec = Rec::alloc(cb)?;
        let o0 = CoinbaseOut::build(cb, c, st, &rec)?;
        let o1 = CoinbaseOut::build(cb, c, st, &rec)?;
        let close = Close::build(cb, c, st, &rec)?;
        let used = any(cb, &[o0.flag(), o1.flag(), close.flag()]);
        rec.check(cb, used, p);
        constrain_slice_if(cb, used, &rec.h(), &h0);
        let open = Open::build(cb, st)?;
        let m0 = Matured::build(cb, st)?;
        let m1 = Matured::build(cb, st)?;
        Ok(Self {
            rec,
            outs: [o0, o1],
            close,
            open,
            mats: [m0, m1],
        })
    }

    fn fill(&self, buf: &mut [Challenge], w: &BoundaryW) -> Result<(), EpochError> {
        self.rec.fill(buf, w.rec.as_ref())?;
        for (g, o) in self.outs.iter().zip(&w.outs) {
            g.fill(buf, o.as_ref())?;
        }
        self.close.fill(buf, w.close.as_ref())?;
        self.open.fill(buf, w.open.as_ref())?;
        for (g, m) in self.mats.iter().zip(&w.matured) {
            g.fill(buf, m.as_ref())?;
        }
        Ok(())
    }
}

/// A coinbase slot of `CL`: one `Matured` or one `CoinbaseOut`.
#[derive(Clone, Debug)]
struct CoinbaseSlot {
    mat: Matured,
    out: CoinbaseOut,
}

impl CoinbaseSlot {
    fn build(cb: &mut Cb, c: &Consts, st: &mut St, rec: &Rec) -> Res<Self> {
        let mat = Matured::build(cb, st)?;
        let out = CoinbaseOut::build(cb, c, st, rec)?;
        let both = cb.mul(mat.flag(), out.flag());
        constrain_zero(cb, both);
        Ok(Self { mat, out })
    }

    fn fill(&self, buf: &mut [Challenge], w: Option<&CoinbaseItemW>) -> Result<(), EpochError> {
        let (m, o) = match w {
            None => (None, None),
            Some(CoinbaseItemW::Matured(m)) => (Some(m), None),
            Some(CoinbaseItemW::Out(o)) => (None, Some(o)),
        };
        self.mat.fill(buf, m)?;
        self.out.fill(buf, o)
    }
}

/// The in-circuit verifier of one transaction slot.
struct TxChild {
    shape: usize,
    inputs: TxVerifierInputs,
    /// First private input of the slot.
    private_at: usize,
    /// Private inputs of the proof itself (the Merkle siblings follow).
    proof_len: usize,
    /// All private inputs of the slot (proof and siblings).
    private_len: usize,
}

#[derive(Clone, Debug)]
enum SlotG {
    Boundary(Box<BoundarySlot>),
    Tx(usize, Box<TxItem>),
    Coinbase(Box<CoinbaseSlot>),
}

/// A built leaf relation.
pub struct LeafCircuit {
    /// The template.
    pub template: Template,
    /// The circuit.
    pub circuit: Circuit<Challenge>,
    /// The exported statement layout (56 elements, node layout).
    pub schema: StatementSchema,
    children: Vec<TxChild>,
    start: StartInputs,
    payee: LeafPayee,
    slots: Vec<SlotG>,
    coinbase_rec: Option<Rec>,
    exports: Vec<ExprId>,
}

impl core::fmt::Debug for LeafCircuit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LeafCircuit")
            .field("template", &self.template)
            .finish_non_exhaustive()
    }
}

/// Builds the circuit of a leaf relation (04 §4.5.3) with the transaction keys of `tx`.
pub fn build_circuit(tx: &TxContext, template: Template) -> Result<LeafCircuit, EpochError> {
    let name = template.name();
    let rel = |e: CircuitBuilderError| rel_e(name, e);
    let consts = Consts::v1();
    consts.check()?;
    let kinds = template.slots();
    let mut cb = Cb::new();
    enable_ops(&mut cb);

    // In-circuit transaction verifiers first (their public inputs lead the public inputs).
    let mut children = Vec::new();
    for k in &kinds {
        let SlotKind::Tx(n_in) = *k else { continue };
        let shape = shape_index(n_in)?;
        let key = &tx.keys[shape];
        key.check_params()?;
        let sample = &tx.samples[shape].0;
        let private_at = cb.private_input_count();
        let inputs = TxVerifierInputs::allocate(&mut cb, sample, None, key.num_public_values());
        let proof_len = cb.private_input_count() - private_at;
        let ops = verify_p3_uni_proof_circuit::<
            TxAir,
            TxConfig,
            TxComm,
            TxInputProof,
            TxOpeningProof,
            _,
            WIDTH,
            SPONGE_RATE,
        >(
            &key.config,
            &key.air,
            &mut cb,
            &inputs.proof_targets,
            &inputs.air_public_targets,
            &None,
            &key.fri,
            PERM_CONFIG,
        )
        .map_err(|e| EpochError::Relation(format!("leaf {name}: tx verifier: {e:?}")))?;
        // Under the rate-squeeze geometry the verifier allocates the Merkle siblings itself,
        // right after the proof's private inputs, and leaves no MMCS op to load.
        if !ops.is_empty() {
            return Err(EpochError::Relation(format!(
                "leaf {name}: the transaction verifier left MMCS ops"
            )));
        }
        let private_len = cb.private_input_count() - private_at;
        children.push(TxChild {
            shape,
            inputs,
            private_at,
            proof_len,
            private_len,
        });
    }

    let e = publics(&mut cb, 4);
    let p = publics(&mut cb, DIGEST);
    let d = publics(&mut cb, 1);
    let (mut st, start, d_in) = St::start(&mut cb).map_err(rel)?;
    let payee = LeafPayee::build(&mut cb, d[0]).map_err(rel)?;
    let h0 = st.h_limbs.clone();
    let coinbase_rec = match template {
        Template::Cl => Some(Rec::alloc(&mut cb).map_err(rel)?),
        _ => None,
    };
    let mut slots = Vec::with_capacity(kinds.len());
    let mut child = 0;
    let mut out_flags = Vec::new();
    for k in &kinds {
        let g = match *k {
            SlotKind::Boundary => SlotG::Boundary(Box::new(
                BoundarySlot::build(&mut cb, &consts, &mut st, &p).map_err(rel)?,
            )),
            SlotKind::Tx(n_in) => {
                let stmt = children
                    .get(child)
                    .map(|c| c.inputs.air_public_targets.clone())
                    .ok_or_else(|| EpochError::Relation(format!("leaf {name}: child")))?;
                let item =
                    TxItem::build(&mut cb, &consts, &mut st, &p, n_in, &stmt).map_err(rel)?;
                child += 1;
                SlotG::Tx(child - 1, Box::new(item))
            }
            SlotKind::Coinbase => {
                let rec = coinbase_rec
                    .as_ref()
                    .ok_or_else(|| EpochError::Relation(format!("leaf {name}: record")))?;
                let s = CoinbaseSlot::build(&mut cb, &consts, &mut st, rec).map_err(rel)?;
                out_flags.push(s.out.flag());
                SlotG::Coinbase(Box::new(s))
            }
        };
        slots.push(g);
    }
    if let Some(rec) = &coinbase_rec {
        let used = any(&mut cb, &out_flags);
        rec.check(&mut cb, used, &p);
        constrain_slice_if(&mut cb, used, &rec.h(), &h0);
    }
    let d_out = st.digest(&mut cb).map_err(rel)?;
    // The four leaf relations have the same tables (an inner relation accepts any of them):
    // `BL` and `CL` verify no transaction proof, so one recompose row keeps that table.
    let r = cb
        .recompose_base_coeffs_to_ext_with_coeff_lookups::<F>(&recompose_row(&d_out, &d_in))
        .map_err(rel)?;
    touch(&mut cb, &[r]);

    // D_in ‖ D_out ‖ P ‖ E ‖ Y ‖ [c = 1] ‖ [d] (58 elements, D376).
    let one = cb.define_const(Challenge::ONE);
    let mut out = Vec::with_capacity(STATEMENT_LEN);
    out.extend_from_slice(&d_in);
    out.extend_from_slice(&d_out);
    out.extend_from_slice(&p);
    out.extend_from_slice(&e);
    out.extend_from_slice(&payee.y);
    out.push(one);
    out.push(d[0]);
    if out.len() != STATEMENT_LEN {
        return Err(EpochError::Relation(format!(
            "leaf {name}: statement length"
        )));
    }
    let exports: Vec<StatementExport> = out.iter().map(|&t| StatementExport::Base(t)).collect();
    let schema = cb
        .set_statement_exports::<F>(&exports)
        .map_err(|e| rel_e(name, e))?;
    let circuit = cb.build().map_err(|e| rel_e(name, e))?;
    Ok(LeafCircuit {
        template,
        circuit,
        schema,
        children,
        start,
        payee,
        slots,
        coinbase_rec,
        exports: out,
    })
}

/// The `EXT_DEGREE` (16) base coefficients of the leaf's recompose row: `D_out` (13) then the
/// first elements of `D_in` (any wires work: the row only keeps the table non-empty).
fn recompose_row(d_out: &[ExprId], d_in: &[ExprId]) -> Vec<ExprId> {
    d_out
        .iter()
        .chain(d_in)
        .copied()
        .take(crate::config::EXT_DEGREE)
        .collect()
}

fn rel_e(name: &str, e: impl core::fmt::Debug) -> EpochError {
    EpochError::Relation(format!("leaf {name}: {e:?}"))
}

fn circ(e: impl core::fmt::Debug) -> EpochError {
    EpochError::Circuit(format!("{e:?}"))
}

impl LeafCircuit {
    /// Runs the circuit (witness generation) on a leaf witness with the payee inputs `d` and
    /// `pd`. Fails on a malformed witness or on any violated constraint.
    pub fn run(
        &self,
        tx: &TxContext,
        w: &LeafWitness,
        d: u32,
        pd: &Pd,
    ) -> Result<p3_circuit::tables::Traces<Challenge>, EpochError> {
        if w.template != self.template || w.slots.len() != self.slots.len() {
            return Err(EpochError::Circuit(format!(
                "leaf {}: witness of {} with {} slots",
                self.template.name(),
                w.template.name(),
                w.slots.len()
            )));
        }
        let mut public: Vec<Challenge> = Vec::new();
        let mut buf = vec![Challenge::ZERO; self.circuit.private_flat_len];
        for (g, s) in self.slots.iter().zip(&w.slots) {
            match (g, s) {
                (SlotG::Boundary(g), SlotW::Boundary(s)) => g.fill(&mut buf, s)?,
                (SlotG::Coinbase(g), SlotW::Coinbase(s)) => g.fill(&mut buf, s.as_ref())?,
                (SlotG::Tx(i, g), SlotW::Tx(s)) => {
                    let child = self
                        .children
                        .get(*i)
                        .ok_or_else(|| EpochError::Circuit("leaf: child".into()))?;
                    let (proof, pvs): (&TxProof, &[F]) = match s {
                        Some(t) => (&*t.proof, t.public_values.as_slice()),
                        None => {
                            let (p, v) = &tx.samples[child.shape];
                            (p, v.as_slice())
                        }
                    };
                    if pvs.len() != tx.keys[child.shape].num_public_values() {
                        return Err(EpochError::Circuit(
                            "leaf witness: transaction public values".into(),
                        ));
                    }
                    let (pu, pr) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        child.inputs.pack_values(pvs, proof, &None)
                    }))
                    .map_err(|_| EpochError::Panicked("transaction proof packing"))?;
                    let siblings = tx.keys[child.shape].sibling_values(proof, pvs)?;
                    if pr.len() != child.proof_len {
                        return Err(EpochError::Circuit(
                            "leaf witness: transaction proof shape".into(),
                        ));
                    }
                    let dst = buf
                        .get_mut(child.private_at..child.private_at + child.private_len)
                        .filter(|d| d.len() == pr.len() + siblings.len())
                        .ok_or_else(|| {
                            EpochError::Circuit("leaf witness: transaction proof shape".into())
                        })?;
                    let (dp, ds) = dst.split_at_mut(pr.len());
                    dp.copy_from_slice(&pr);
                    ds.copy_from_slice(&siblings);
                    public.extend(pu);
                    g.fill(&mut buf, s.as_deref())?;
                }
                _ => {
                    return Err(EpochError::Circuit(format!(
                        "leaf {}: slot kind mismatch",
                        self.template.name()
                    )));
                }
            }
        }
        public.extend(limbs16_u64(w.epoch).map(Challenge::from));
        public.extend(w.p.iter().map(|&x| Challenge::from(x)));
        public.push(Challenge::from(F::from_u32(d)));
        if public.len() != self.circuit.public_flat_len {
            return Err(EpochError::Circuit(format!(
                "leaf: public input length {} != circuit {}",
                public.len(),
                self.circuit.public_flat_len
            )));
        }
        self.start.fill(&mut buf, &w.start)?;
        self.payee.fill(&mut buf, d, pd)?;
        if let Some(rec) = &self.coinbase_rec {
            rec.fill(&mut buf, w.coinbase_rec.as_ref())?;
        }
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut runner = self.circuit.runner();
            runner.set_public_inputs(&public).map_err(circ)?;
            runner.set_private_inputs(&buf).map_err(circ)?;
            runner.run().map_err(circ)
        }))
        .map_err(|_| EpochError::Panicked("leaf circuit runner"))?
    }

    /// The 58 statement elements a run exported (read from its witness trace).
    pub fn exported(
        &self,
        traces: &p3_circuit::tables::Traces<Challenge>,
    ) -> Result<NodeStatement, EpochError> {
        use p3_field::BasedVectorSpace;
        let mut v = Vec::with_capacity(STATEMENT_LEN);
        for id in &self.exports {
            let x = self
                .circuit
                .expr_to_widx
                .get(id)
                .and_then(|w| traces.witness_trace.get_value(*w))
                .ok_or_else(|| EpochError::Circuit("leaf: exported value".into()))?;
            let c = x.as_basis_coefficients_slice();
            if c.iter().skip(1).any(|y| *y != F::ZERO) {
                return Err(EpochError::Circuit("leaf: non-base export".into()));
            }
            v.push(c[0]);
        }
        NodeStatement::from_elements(&v)
            .ok_or_else(|| EpochError::Circuit("leaf: exported statement layout".into()))
    }

    /// Runs the circuit and returns its exported statement.
    pub fn run_statement(
        &self,
        tx: &TxContext,
        w: &LeafWitness,
        d: u32,
        pd: &Pd,
    ) -> Result<NodeStatement, EpochError> {
        let traces = self.run(tx, w, d, pd)?;
        self.exported(&traces)
    }

    /// Operation counts of the circuit.
    pub fn counts(&self) -> OpCounts {
        op_counts(&self.circuit)
    }
}

/// Operation counts of a circuit by table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpCounts {
    /// ALU operations (capacity `4 · 2^h`).
    pub alu: usize,
    /// Constants.
    pub consts: usize,
    /// Public inputs.
    pub publics: usize,
    /// Permutation (Poseidon1 `π`) rows.
    pub poseidon: usize,
    /// Recompose rows.
    pub recompose: usize,
    /// Other non-primitive rows (statement).
    pub other: usize,
    /// Hints (witness-only).
    pub hints: usize,
}

/// Counts the operations of a built circuit.
pub fn op_counts(c: &Circuit<Challenge>) -> OpCounts {
    use p3_circuit::ops::{NpoTypeId, Op};
    let perm = NpoTypeId::poseidon1_perm(PERM_CONFIG);
    let rc = NpoTypeId::recompose_with_coeff_lookups();
    let mut n = OpCounts::default();
    for op in &c.ops {
        match op {
            Op::Const { .. } => n.consts += 1,
            Op::Public { .. } => n.publics += 1,
            Op::Alu { .. } => n.alu += 1,
            Op::Hint { .. } => n.hints += 1,
            Op::NonPrimitiveOpWithExecutor { executor, .. } => {
                let t = executor.op_type();
                if *t == perm {
                    n.poseidon += 1;
                } else if *t == rc {
                    n.recompose += 1;
                } else {
                    n.other += 1;
                }
            }
        }
    }
    n
}

// ---------------------------------------------------------------------------- prover

/// A leaf relation prepared for proving.
pub struct LeafProver {
    /// The relation (verifier and canonical key).
    pub relation: Relation,
    /// The circuit.
    pub circuit: LeafCircuit,
    /// The committed prover.
    pub prepared: PreparedCircuitProver<NodeConfig>,
}

impl core::fmt::Debug for LeafProver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LeafProver")
            .field("template", &self.circuit.template)
            .finish_non_exhaustive()
    }
}

/// Builds and prepares a leaf relation under `set.leaf` (strict heights).
pub fn build(set: &ParamSet, tx: &TxContext, template: Template) -> Result<LeafProver, EpochError> {
    let circuit = build_circuit(tx, template)?;
    let prepared = crate::node::prepare(
        &circuit.circuit,
        &circuit.schema,
        &set.node,
        &set.leaf.packing(),
    )?;
    let relation = Relation::new(RelationId::Leaf(template), prepared.verifier(), set)?;
    Ok(LeafProver {
        relation,
        circuit,
        prepared,
    })
}

impl LeafProver {
    /// Runs and proves a leaf (panics of the prover are errors).
    pub fn prove(
        &self,
        tx: &TxContext,
        w: &LeafWitness,
        d: u32,
        pd: &Pd,
    ) -> Result<NodeProof, EpochError> {
        let traces = self.circuit.run(tx, w, d, pd)?;
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.prepared.prove(&traces)
        }))
        .map_err(|_| EpochError::Panicked("node prover"))?
        .map_err(|e| EpochError::Prover(format!("{e:?}")))
    }
}

impl LeafWitness {
    /// A leaf of `template` whose every slot is inactive (the identity on `start`): for key
    /// generation and tests.
    pub fn inactive(template: Template, epoch: u64, p: Digest, start: RhoW) -> Self {
        let slots = template
            .slots()
            .into_iter()
            .map(|k| match k {
                SlotKind::Boundary => SlotW::Boundary(Box::default()),
                SlotKind::Tx(_) => SlotW::Tx(None),
                SlotKind::Coinbase => SlotW::Coinbase(None),
            })
            .collect();
        Self {
            template,
            epoch,
            p,
            start,
            slots,
            coinbase_rec: None,
        }
    }

    /// The statement of a leaf with the boundary digests `d_in`, `d_out` and the payee inputs
    /// `d`, `pd`.
    pub fn statement(&self, d_out: &Digest, d: u32, pd: &Pd) -> NodeStatement {
        let task = d <= PAYEE_DEPTH + 1;
        NodeStatement {
            d_in: self.start.digest(),
            d_out: *d_out,
            p: self.p,
            epoch: self.epoch,
            y: if task { y_task(pd) } else { ZERO },
            c: 1,
            d,
        }
    }
}

// ---------------------------------------------------------------------------- key generation

/// The real leaf relations as a [`crate::keygen::LeafProvider`]: samples are all-inactive
/// leaves over a closed start state (`pd = 0^13` below the task level).
#[derive(Debug)]
pub struct LeafRelations {
    /// Transaction keys and samples.
    pub tx: TxContext,
}

impl LeafRelations {
    /// The provider for transaction parameters `tx`.
    pub fn new(tx: ProofParams) -> Result<Self, EpochError> {
        Ok(Self {
            tx: TxContext::new(tx)?,
        })
    }
}

/// A closed start state for sample leaves (any closed state is a valid start of an inactive
/// leaf).
pub fn sample_start() -> RhoW {
    use crate::native::witness::SigmaW;
    RhoW {
        h: 0,
        sigma: SigmaW {
            note_root: [F::ZERO; crate::statement::WIDE],
            note_count: 0,
            nf_root: [F::ZERO; crate::statement::WIDE],
            nf_count: 1,
            cbq_root: ZERO,
        },
        acc: None,
    }
}

impl crate::keygen::LeafProvider for LeafRelations {
    type Prover = LeafProver;

    fn build(&self, set: &ParamSet, template: Template) -> Result<LeafProver, EpochError> {
        build(set, &self.tx, template)
    }

    fn relation<'a>(&self, prover: &'a LeafProver) -> &'a Relation {
        &prover.relation
    }

    fn sample(&self, prover: &LeafProver, d: u32) -> Result<(NodeProof, Vec<F>), EpochError> {
        let start = sample_start();
        let w = LeafWitness::inactive(prover.circuit.template, 0, ZERO, start);
        let pd = if d <= PAYEE_DEPTH + 1 {
            core::array::from_fn(|i| F::from_usize(i + 1))
        } else {
            [F::ZERO; crate::statement::PD]
        };
        let proof = prover.prove(&self.tx, &w, d, &pd)?;
        let st = w.statement(&start.digest(), d, &pd).to_elements();
        Ok((proof, st))
    }

    fn op_counts(&self, prover: &LeafProver) -> crate::keygen::OpCounts {
        crate::keygen::OpCounts::of(&prover.circuit.circuit)
    }
}
