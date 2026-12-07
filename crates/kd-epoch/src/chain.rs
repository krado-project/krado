//! Chain relations `B` (epoch 0) and `C` (epochs ≥ 1) of spec 04 §4.5.4 (cyclic recursion,
//! ported from the P0 prototype, `docs/design/state-proofs.md` §13).
//!
//! * `C` verifies `prev` — a proof whose commitment is one-hot **either** `commit(B)` (a
//!   constant) **or** `vk` (its own public statement value) — and `t`, a transition root of
//!   `I_j` for one of the root relations (`I_2 … I_24`, selector `j`). It constrains
//!   `prev.vk = vk`, `E = prev.E + 1` (16-bit limbs, range-checked, boolean carries, no
//!   overflow), `t.E = E`, `t.D_in = prev.R`, `t.d = j`, the **boundary record** (D86: the
//!   record at slot `ANCHOR_WINDOW − 1` of `t.P`, i.e. `rec_{last(E−1)}`, is opened and its `R`
//!   equals `prev.R`, so `C_E` continues from the `state_root` of a header and never from an
//!   open running state), and exports
//!   `limbs16(E) ‖ t.D_out ‖ S12(DS_HIST, prev.A ‖ t.P ‖ limbs16(E)) ‖ vk ‖
//!   S12(DS_PAYEE, pd ‖ t.Y) ‖ [t.c] ‖ [t.d]` (58 elements, D376).
//! * `B` has a single slot `t` (D88) with the same root selection; it constrains `t.E = 0`,
//!   `t.D_in = R_0` (a constant) and exports `t.E ‖ t.D_out ‖ S12(DS_HIST, 0^13 ‖ t.P ‖
//!   limbs16(0)) ‖ vk ‖ Y ‖ [t.c] ‖ [t.d]` with `vk` free.
//!
//! **Root commitments.** The 23 root commitments do not fit the inner profile's CONST table
//! (2^9 rows) as constants. They are private witnesses `W` (`NODE_DIGEST` = 13 elements per root) pinned by one
//! sponge, `S12(DS_ROOTKEYS, W) = ` a constant digest, and the `t` slot's commitment is selected
//! from `W` by the one-hot selectors (`Σ_j sel_j · W_j`). By collision resistance of `S12`, `W`
//! is the list of root commitments.
//!
//! **Self-reference.** `C`'s circuit never contains its own commitment: its `prev` slot is built
//! from a structural template (any inner-profile relation with the 56-element layout, here
//! `I_2`) and the commitment is the statement value `vk`. [`check_cycle`] verifies the fixed
//! point after `C` is prepared: `B` and `C` have exactly the template's structure, so a proof
//! whose commitment is `commit(C)` is a `C` proof. `vk = S12(DS_VK, key)` binds the 13-element
//! key (a private input of `C`, the `prev` source [`PREV_SELF`]); the verifier pins
//! `vk = S12(DS_VK, commit(C))`.

use p3_circuit::tables::Traces;
use p3_circuit::{Circuit, ExprId, StatementSchema};
use p3_circuit_prover::PreparedCircuitProver;
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use kd_crypto::poseidon::{DS_HIST, DS_PAYEE};

use crate::config::{Challenge, DIGEST, F, NODE_DIGEST, NodeConfig};
use crate::error::EpochError;
use crate::gadgets::basic::{
    Cb, bools, constant, constrain_equal, constrain_slice, consts, privates, publics, s12_circuit,
    touch,
};
use crate::gadgets::items::rl;
use crate::gadgets::trees::{PE_DEPTH, REC_LEN, record_root};
use crate::geometry::enable_ops;
use crate::inner::{export, prove};
use crate::native::witness::RecordW;
use crate::node::{self, NodeProof, NodeVerifier, attached_statement};
use crate::slot::{self, Child, Slot, Source, commitment, same_shape};
use crate::statement::{
    ChainStmt, Digest, NodeStatement, PD, Pd, STATEMENT_LEN, ZERO, chain as cs, history,
    node as ns, s12, y_chain,
};
use crate::system::{MAX_DEPTH, ParamSet, Relation, RelationId};

/// Domain constant of the root-commitment list `S12(DS_ROOTKEYS, W)` (proof digest; 01 §1.2,
/// D89).
pub use kd_crypto::poseidon::DS_ROOTKEYS;
/// Domain constant of `vk = S12(DS_VK, commit(C))` (proof digest of a 13-element Q128 node
/// commitment; first value of the reserved 32–39, pq128 decision B).
pub const DS_VK: u32 = 32;
/// Index of `commit(B)` among the `prev` sources of `C`.
pub const PREV_BASE: usize = 0;
/// Index of `vk` (the relation's own key) among the `prev` sources of `C`.
pub const PREV_SELF: usize = 1;

fn rel(e: impl core::fmt::Debug) -> EpochError {
    EpochError::Relation(format!("chain: {e:?}"))
}

/// The slot of `P_E` holding `rec_{last(E−1)} = rec_{first(E) − 1}`: `ANCHOR_WINDOW − 1`
/// (slot `j` ↔ height `first(E) − ANCHOR_WINDOW + j`; independent of `EPOCH_LEN`; D86).
pub fn boundary_slot() -> u32 {
    let aw = kd_consensus::params::Params::mainnet().anchor_window;
    u32::try_from(aw.saturating_sub(1)).unwrap_or(u32::MAX)
}

/// Whether `w` is the boundary opening of `C_E` for a root with `P = p` continuing from `r`:
/// slot [`boundary_slot`], a 72-element record whose `R` is `r`, under the root `p`.
pub fn boundary_ok(w: &RecordW, p: &Digest, r: &Digest) -> bool {
    w.slot == boundary_slot()
        && w.rec.len() == REC_LEN
        && w.siblings.len() == PE_DEPTH
        && w.rec[rl::R..rl::R + DIGEST] == r[..]
        && w.root() == *p
}

fn lift(v: &[F]) -> Vec<Challenge> {
    v.iter().map(|&x| Challenge::from(x)).collect()
}

/// `R_0`, the genesis state root (05 §5.3) as field elements.
pub fn genesis_root() -> Result<Digest, EpochError> {
    let r = kd_consensus::state::genesis_state_root(&kd_consensus::crypto::PoseidonCrypto);
    crate::statement::elements_n(&r).ok_or_else(|| rel("genesis root is not canonical"))
}

/// The preprocessed commitment of a node relation (`NODE_DIGEST` elements).
pub fn node_commitment(v: &NodeVerifier) -> Result<[F; NODE_DIGEST], EpochError> {
    commitment(v)?
        .try_into()
        .map_err(|_| rel("commitment length"))
}

/// A node relation's preprocessed commitment (`NODE_DIGEST` elements).
pub type Key = [F; NODE_DIGEST];

/// `vk = S12(DS_VK, key)`: the statement value of a relation key (a 13-element proof digest,
/// D370; `VK_C` is 13 elements / 52 bytes — the 12-element `VK_C` of D360 is superseded, D377).
pub fn vk_of_key(key: &Key) -> Digest {
    s12(DS_VK, key)
}

/// `vk` of a relation: `S12(DS_VK, commit(v))`.
pub fn vk_digest(v: &NodeVerifier) -> Result<Digest, EpochError> {
    Ok(vk_of_key(&node_commitment(v)?))
}

/// `VK_C` as 52 bytes (`S12(DS_VK, commit(C))`).
pub fn vk_bytes(
    step: &NodeVerifier,
) -> Result<[u8; kd_core::field::PROOF_DIGEST_BYTES], EpochError> {
    Ok(crate::statement::digest_bytes(&vk_digest(step)?))
}

// ---------------------------------------------------------------------------- root slot

/// The root relations of a `t` slot: their levels and commitments, in selector order.
#[derive(Clone, Debug)]
pub struct Roots {
    /// Level `j` of each root relation `I_j`.
    pub levels: Vec<u8>,
    /// Commitment of each root relation (`NODE_DIGEST` elements).
    pub commitments: Vec<[F; NODE_DIGEST]>,
}

impl Roots {
    /// The roots `roots` (distinct inner relations, compatible with `roots[0]`, whose proof
    /// `sample` gives the slot's shape).
    pub fn new(roots: &[&Relation], sample: &NodeProof) -> Result<Self, EpochError> {
        let template = &roots
            .first()
            .ok_or_else(|| rel("no root relation"))?
            .verifier;
        let st = attached_statement(template, sample).ok_or_else(|| rel("root sample"))?;
        let mut levels = Vec::with_capacity(roots.len());
        let mut commitments = Vec::with_capacity(roots.len());
        for r in roots {
            let RelationId::Inner(j) = r.id else {
                return Err(rel(format!("{} is not an inner relation", r.name())));
            };
            if levels.contains(&j) {
                return Err(rel(format!("root I_{j} listed twice")));
            }
            if !same_shape(template, &st, &r.verifier, &st) {
                return Err(rel(format!(
                    "{} does not have the root structure",
                    r.name()
                )));
            }
            levels.push(j);
            commitments.push(node_commitment(&r.verifier)?);
        }
        Ok(Self {
            levels,
            commitments,
        })
    }

    /// `W` (the commitments, concatenated).
    pub fn witness(&self) -> Vec<F> {
        self.commitments.iter().flatten().copied().collect()
    }

    /// `S12(DS_ROOTKEYS, W)`.
    pub fn digest(&self) -> Digest {
        s12(DS_ROOTKEYS, &self.witness())
    }

    /// Selector index of the root relation of level `j`.
    pub fn source(&self, j: u8) -> Option<usize> {
        self.levels.iter().position(|&l| l == j)
    }
}

/// Allocates `W` (private), pins it to the roots' digest and constrains the slot's commitment
/// to a one-hot choice from `W` and `t.d` to the chosen level. Call after all slots and public
/// inputs are allocated, before any other pin of a later private input.
fn pin_roots(cb: &mut Cb, t: &mut Slot, roots: &Roots) -> Result<Vec<ExprId>, EpochError> {
    let w = privates(cb, NODE_DIGEST * roots.levels.len());
    let digest = s12_circuit(cb, DS_ROOTKEYS, &w).map_err(rel)?;
    let expected = consts(cb, &roots.digest());
    constrain_slice(cb, &digest, &expected);
    let sources: Vec<Source<'_>> = w.chunks(NODE_DIGEST).map(Source::Target).collect();
    t.pin(cb, &sources)?;
    let td = t.statement[ns::D];
    let level = if t.selectors.is_empty() {
        constant(cb, u64::from(roots.levels[0]))
    } else {
        assert_eq!(
            t.selectors.len(),
            roots.levels.len(),
            "root selectors vs root levels"
        );
        let mut acc = ExprId::ZERO;
        for (&s, &j) in t.selectors.iter().zip(&roots.levels) {
            let c = constant(cb, u64::from(j));
            acc = cb.mul_add(s, c, acc);
        }
        acc
    };
    constrain_equal(cb, td, level);
    Ok(w)
}

/// `S12(DS_PAYEE, pd ‖ t.Y)`.
fn chain_y(cb: &mut Cb, pd: &[ExprId], ts: &[ExprId]) -> Result<Vec<ExprId>, EpochError> {
    let mut x = pd.to_vec();
    x.extend_from_slice(&ts[ns::Y..ns::Y + DIGEST]);
    s12_circuit(cb, DS_PAYEE, &x).map_err(rel)
}

/// The prover's `pd` (private, bound through `Y`).
fn pd_witness(cb: &mut Cb) -> Vec<ExprId> {
    let pd = privates(cb, PD);
    touch(cb, &pd);
    pd
}

// ---------------------------------------------------------------------------- B

/// The base relation `B`.
pub struct BaseCircuit {
    /// The circuit.
    pub circuit: Circuit<Challenge>,
    /// Statement layout.
    pub schema: StatementSchema,
    /// The root relations of the `t` slot.
    pub roots: Roots,
    t: Slot,
}

impl core::fmt::Debug for BaseCircuit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BaseCircuit")
            .field("roots", &self.roots.levels)
            .finish_non_exhaustive()
    }
}

/// Builds `B` over transition roots of `roots` (`root_sample`: a proof of `roots[0]` itself, see
/// [`crate::inner::build_circuit`]) with genesis state digest `r0`.
pub fn build_base_circuit(
    set: &ParamSet,
    roots: &[&Relation],
    root_sample: &NodeProof,
    r0: &Digest,
) -> Result<BaseCircuit, EpochError> {
    let roots_v = Roots::new(roots, root_sample)?;
    let template = &roots[0].verifier;
    let mut cb = Cb::new();
    enable_ops(&mut cb);
    let mut t = Slot::allocate(&mut cb, template, root_sample, &set.node)?;
    let vk = publics(&mut cb, DIGEST);
    pin_roots(&mut cb, &mut t, &roots_v)?;
    let pd = pd_witness(&mut cb);
    let ts = t.statement.clone();
    let zero = consts(&mut cb, &ZERO);
    // t.E = 0, t.D_in = R_0.
    constrain_slice(&mut cb, &ts[ns::E..ns::E + 4], &zero[..4]);
    let r0c = consts(&mut cb, r0);
    constrain_slice(&mut cb, &ts[ns::D_IN..ns::D_IN + DIGEST], &r0c);
    // A = S12(DS_HIST, 0^13 ‖ t.P ‖ limbs16(0)).
    let mut x = zero.clone();
    x.extend_from_slice(&ts[ns::P..ns::P + DIGEST]);
    x.extend_from_slice(&zero[..4]);
    let a = s12_circuit(&mut cb, DS_HIST, &x).map_err(rel)?;
    let y = chain_y(&mut cb, &pd, &ts)?;
    let mut out = Vec::with_capacity(cs::LEN);
    out.extend_from_slice(&ts[ns::E..ns::E + 4]);
    out.extend_from_slice(&ts[ns::D_OUT..ns::D_OUT + DIGEST]);
    out.extend(a);
    out.extend(vk);
    out.extend(y);
    out.push(ts[ns::C]);
    out.push(ts[ns::D]);
    let schema = export(&mut cb, &out)?;
    let circuit = cb.build().map_err(rel)?;
    Ok(BaseCircuit {
        circuit,
        schema,
        roots: roots_v,
        t,
    })
}

impl BaseCircuit {
    /// Runs `B` over the transition root `t` (its `source` is the root index, see
    /// [`Roots::source`]) with the given `vk` and `pd`.
    pub fn run(&self, t: Child<'_>, vk: &Digest, pd: &Pd) -> Result<Traces<Challenge>, EpochError> {
        self.run_with(t, vk, pd, None)
    }

    /// [`BaseCircuit::run`] with overridden root selectors (tests).
    pub fn run_with(
        &self,
        t: Child<'_>,
        vk: &Digest,
        pd: &Pd,
        t_selectors: Option<&[Challenge]>,
    ) -> Result<Traces<Challenge>, EpochError> {
        let mut private = lift(&self.roots.witness());
        private.extend(self.t.selector_values(&t, t_selectors)?);
        private.extend(lift(pd));
        slot::execute(&self.circuit, &[(&self.t, &t)], lift(vk), private)
    }
}

/// The statement of `B` over the transition root `t` (`None` unless `t` is a root of epoch 0
/// starting at `r0`).
pub fn base_statement(t: &NodeStatement, r0: &Digest, vk: &Digest, pd: &Pd) -> Option<ChainStmt> {
    if t.epoch != 0 || t.d_in != *r0 || !(2..=24).contains(&t.d) {
        return None;
    }
    Some(ChainStmt {
        epoch: 0,
        r: t.d_out,
        a: history(&ZERO, &t.p, 0),
        vk: *vk,
        y: y_chain(pd, &t.y),
        n: t.c,
        d: t.d,
    })
}

// ---------------------------------------------------------------------------- C

/// The cyclic chain relation `C`.
pub struct StepCircuit {
    /// The circuit.
    pub circuit: Circuit<Challenge>,
    /// Statement layout.
    pub schema: StatementSchema,
    /// The root relations of the `t` slot.
    pub roots: Roots,
    prev: Slot,
    t: Slot,
}

impl core::fmt::Debug for StepCircuit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StepCircuit")
            .field("roots", &self.roots.levels)
            .finish_non_exhaustive()
    }
}

/// Builds `C`. `template` / `template_sample`: the structural template of the `prev` slot (any
/// relation of the inner profile with the 56-element layout; the sample is a proof of it);
/// `base`: `B`; `roots` / `root_sample`: the root relations of the `t` slot and a proof of
/// `roots[0]`.
pub fn build_step_circuit(
    set: &ParamSet,
    template: &Relation,
    template_sample: &NodeProof,
    base: &Relation,
    roots: &[&Relation],
    root_sample: &NodeProof,
) -> Result<StepCircuit, EpochError> {
    if base.id != RelationId::Base {
        return Err(rel("prev slot base is not B"));
    }
    let roots_v = Roots::new(roots, root_sample)?;
    let mut cb = Cb::new();
    enable_ops(&mut cb);
    let mut prev = Slot::allocate(&mut cb, &template.verifier, template_sample, &set.node)?;
    let mut t = Slot::allocate(&mut cb, &roots[0].verifier, root_sample, &set.node)?;
    let vk = publics(&mut cb, DIGEST);
    let e = publics(&mut cb, 4);
    // The key behind `vk` (private, first): `S12(DS_VK, key) = vk`, and `prev` is a proof of
    // `B` or of the relation with commitment `key`.
    let key = privates(&mut cb, NODE_DIGEST);
    let vk_key = s12_circuit(&mut cb, DS_VK, &key).map_err(rel)?;
    constrain_slice(&mut cb, &vk_key, &vk);
    prev.pin(
        &mut cb,
        &[Source::Pinned(&base.verifier), Source::Target(&key)],
    )?;
    pin_roots(&mut cb, &mut t, &roots_v)?;
    let carries = bools(&mut cb, 3);
    let pd = pd_witness(&mut cb);
    // The boundary record (D86): rec (72) and the 10 siblings of slot ANCHOR_WINDOW − 1.
    let rec = privates(&mut cb, REC_LEN);
    touch(&mut cb, &rec);
    let sib = privates(&mut cb, PE_DEPTH * DIGEST);
    touch(&mut cb, &sib);
    let ps = prev.statement.clone();
    let ts = t.statement.clone();
    let slot = boundary_slot();
    let bits: Vec<ExprId> = (0..PE_DEPTH)
        .map(|k| constant(&mut cb, u64::from((slot >> k) & 1)))
        .collect();
    let sibs: Vec<Vec<ExprId>> = sib.chunks(DIGEST).map(<[ExprId]>::to_vec).collect();
    let root = record_root(&mut cb, &rec, &sibs, &bits).map_err(rel)?;
    constrain_slice(&mut cb, &root, &ts[ns::P..ns::P + DIGEST]);
    constrain_slice(
        &mut cb,
        &rec[rl::R..rl::R + DIGEST],
        &ps[cs::R..cs::R + DIGEST],
    );
    // prev.vk = vk.
    constrain_slice(&mut cb, &ps[cs::VK..cs::VK + DIGEST], &vk);
    // E = prev.E + 1 over 16-bit limbs (range-checked; no carry out of the top limb).
    for &l in &e {
        cb.decompose_to_bits::<F>(l, 16).map_err(rel)?;
    }
    let one = constant(&mut cb, 1);
    let c16 = constant(&mut cb, 1 << 16);
    let carry_in = [one, carries[0], carries[1], carries[2]];
    for k in 0..4 {
        let rhs = cb.add(ps[cs::E + k], carry_in[k]);
        let lhs = if k < 3 {
            cb.mul_add(carries[k], c16, e[k])
        } else {
            e[k]
        };
        constrain_equal(&mut cb, lhs, rhs);
    }
    // t.E = E, t.D_in = prev.R.
    constrain_slice(&mut cb, &ts[ns::E..ns::E + 4], &e);
    constrain_slice(
        &mut cb,
        &ts[ns::D_IN..ns::D_IN + DIGEST],
        &ps[cs::R..cs::R + DIGEST],
    );
    // A = S12(DS_HIST, prev.A ‖ t.P ‖ limbs16(E)).
    let mut x = ps[cs::A..cs::A + DIGEST].to_vec();
    x.extend_from_slice(&ts[ns::P..ns::P + DIGEST]);
    x.extend_from_slice(&e);
    let a = s12_circuit(&mut cb, DS_HIST, &x).map_err(rel)?;
    let y = chain_y(&mut cb, &pd, &ts)?;
    let mut out = Vec::with_capacity(cs::LEN);
    out.extend_from_slice(&e);
    out.extend_from_slice(&ts[ns::D_OUT..ns::D_OUT + DIGEST]);
    out.extend(a);
    out.extend_from_slice(&vk);
    out.extend(y);
    out.push(ts[ns::C]);
    out.push(ts[ns::D]);
    let schema = export(&mut cb, &out)?;
    let circuit = cb.build().map_err(rel)?;
    Ok(StepCircuit {
        circuit,
        schema,
        roots: roots_v,
        prev,
        t,
    })
}

/// Run-time inputs of `C` besides the children.
#[derive(Clone, Copy, Debug)]
pub struct StepInputs<'a> {
    /// The relation's key (honest: `commit(C)`); the public `vk` is `S12(DS_VK, key)`.
    pub key: &'a Key,
    /// The epoch claimed (honest: `prev.E + 1`).
    pub epoch: u64,
    /// The payout destination bound by `Y`: consensus accepts only the root position's `pd`
    /// (04 §4.5.4, D145).
    pub pd: &'a Pd,
    /// The opening of `rec_{last(E−1)}` at slot [`boundary_slot`] of `t.P` (D86;
    /// `native::records::RecordTree::boundary_opening`).
    pub boundary: &'a RecordW,
    /// Overrides the one-hot selectors of `prev` (tests).
    pub prev_selectors: Option<&'a [Challenge]>,
    /// Overrides the one-hot selectors of `t` (tests).
    pub t_selectors: Option<&'a [Challenge]>,
    /// Overrides the root-commitment list `W` (tests).
    pub root_keys: Option<&'a [F]>,
}

impl<'a> StepInputs<'a> {
    /// Honest selectors and root list.
    pub fn new(key: &'a Key, epoch: u64, pd: &'a Pd, boundary: &'a RecordW) -> Self {
        Self {
            key,
            epoch,
            pd,
            boundary,
            prev_selectors: None,
            t_selectors: None,
            root_keys: None,
        }
    }
}

impl StepCircuit {
    /// Runs `C` over `prev` (source [`PREV_BASE`] or [`PREV_SELF`]) and `t` (source: the root
    /// index).
    pub fn run(
        &self,
        prev: Child<'_>,
        t: Child<'_>,
        inp: &StepInputs<'_>,
    ) -> Result<Traces<Challenge>, EpochError> {
        let mut public = lift(&vk_of_key(inp.key));
        public.extend(lift(&crate::statement::limbs16_u64(inp.epoch)));
        // Private inputs in allocation order: key, prev selectors, W, t selectors, carries, pd,
        // the boundary record and its siblings.
        let mut private = lift(inp.key);
        private.extend(self.prev.selector_values(&prev, inp.prev_selectors)?);
        match inp.root_keys {
            Some(w) => private.extend(lift(w)),
            None => private.extend(lift(&self.roots.witness())),
        }
        private.extend(self.t.selector_values(&t, inp.t_selectors)?);
        // Carries of prev.E + 1 (the constraints fail for any other epoch).
        let limbs = prev
            .statement
            .get(cs::E..cs::E + 3)
            .ok_or_else(|| EpochError::Circuit("prev statement".into()))?;
        let mut carry = 1u32;
        for l in limbs {
            carry = (l.as_canonical_u32().saturating_add(carry)) >> 16;
            private.push(Challenge::from_u32(carry.min(1)));
        }
        private.extend(lift(inp.pd));
        let b = inp.boundary;
        if b.rec.len() != REC_LEN || b.siblings.len() != PE_DEPTH {
            return Err(EpochError::Circuit("boundary record opening shape".into()));
        }
        private.extend(lift(&b.rec));
        for s in &b.siblings {
            private.extend(lift(s));
        }
        slot::execute(
            &self.circuit,
            &[(&self.prev, &prev), (&self.t, &t)],
            public,
            private,
        )
    }
}

/// The statement of `C` over `prev` (a chain statement), the transition root `t` and the
/// boundary opening (`None` unless they chain: `prev.vk = vk`, `t.E = prev.E + 1`,
/// `t.D_in = prev.R`, and the boundary record of `t.P` has `R = prev.R`, D86).
pub fn step_statement(
    prev: &ChainStmt,
    t: &NodeStatement,
    boundary: &RecordW,
    vk: &Digest,
    pd: &Pd,
) -> Option<ChainStmt> {
    let epoch = prev.epoch.checked_add(1)?;
    if prev.vk != *vk
        || t.epoch != epoch
        || t.d_in != prev.r
        || !(2..=24).contains(&t.d)
        || !boundary_ok(boundary, &t.p, &prev.r)
    {
        return None;
    }
    Some(ChainStmt {
        epoch,
        r: t.d_out,
        a: history(&prev.a, &t.p, epoch),
        vk: *vk,
        y: y_chain(pd, &t.y),
        n: t.c,
        d: t.d,
    })
}

// ---------------------------------------------------------------------------- provers

/// A prepared base relation.
pub struct BaseProver {
    /// The relation (`RelationId::Base`).
    pub relation: Relation,
    /// The circuit.
    pub circuit: BaseCircuit,
    /// The genesis state digest it was built with.
    pub r0: Digest,
    /// The committed prover.
    pub prepared: PreparedCircuitProver<NodeConfig>,
}

impl core::fmt::Debug for BaseProver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BaseProver")
            .field("relation", &self.relation)
            .finish_non_exhaustive()
    }
}

/// Builds and prepares `B` under the strict `set.inner` profile.
pub fn build_base(
    set: &ParamSet,
    roots: &[&Relation],
    root_sample: &NodeProof,
    r0: &Digest,
) -> Result<BaseProver, EpochError> {
    let circuit = build_base_circuit(set, roots, root_sample, r0)?;
    let prepared = node::prepare(
        &circuit.circuit,
        &circuit.schema,
        &set.node,
        &set.inner.packing(),
    )?;
    let relation = Relation::new(RelationId::Base, prepared.verifier(), set)?;
    Ok(BaseProver {
        relation,
        circuit,
        r0: *r0,
        prepared,
    })
}

/// A transition root presented to `B` or `C`: the proof, the verifier of its relation and its
/// statement.
#[derive(Clone, Copy)]
pub struct Root<'a> {
    /// The proof.
    pub proof: &'a NodeProof,
    /// The verifier of its relation.
    pub verifier: &'a NodeVerifier,
    /// Its statement.
    pub statement: &'a [F],
}

impl core::fmt::Debug for Root<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Root").finish_non_exhaustive()
    }
}

fn root_child<'a>(roots: &Roots, t: Root<'a>) -> Result<(Child<'a>, NodeStatement), EpochError> {
    let st = NodeStatement::from_elements(t.statement)
        .ok_or_else(|| EpochError::Circuit("root statement".into()))?;
    let j = u8::try_from(st.d).map_err(|_| EpochError::Circuit("root level".into()))?;
    let source = roots
        .source(j)
        .ok_or_else(|| EpochError::Circuit(format!("no root relation of level {j}")))?;
    Ok((
        Child {
            proof: t.proof,
            verifier: t.verifier,
            statement: t.statement,
            source,
        },
        st,
    ))
}

impl BaseProver {
    /// Proves `B_0` over the transition root `t` and verifies it natively.
    pub fn prove(
        &self,
        t: Root<'_>,
        vk: &Digest,
        pd: &Pd,
    ) -> Result<(NodeProof, ChainStmt), EpochError> {
        let (child, ts) = root_child(&self.circuit.roots, t)?;
        let st = base_statement(&ts, &self.r0, vk, pd)
            .ok_or_else(|| EpochError::Circuit("not a root of epoch 0 from R_0".into()))?;
        let traces = self.circuit.run(child, vk, pd)?;
        let proof = prove(&self.prepared, &traces)?;
        self.relation.verify(&proof, &st.to_elements())?;
        Ok((proof, st))
    }
}

/// A prepared chain relation.
pub struct StepProver {
    /// The relation (`RelationId::Chain`).
    pub relation: Relation,
    /// The circuit.
    pub circuit: StepCircuit,
    /// The commitment of `B` (the `prev` source [`PREV_BASE`]).
    pub base: Key,
    /// The committed prover.
    pub prepared: PreparedCircuitProver<NodeConfig>,
}

impl core::fmt::Debug for StepProver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StepProver")
            .field("relation", &self.relation)
            .finish_non_exhaustive()
    }
}

/// Builds and prepares `C` under the strict `set.inner` profile and checks the cycle
/// ([`check_cycle`] against `template`).
pub fn build_step(
    set: &ParamSet,
    template: &Relation,
    template_sample: &NodeProof,
    base: &Relation,
    roots: &[&Relation],
    root_sample: &NodeProof,
) -> Result<StepProver, EpochError> {
    let circuit = build_step_circuit(set, template, template_sample, base, roots, root_sample)?;
    let prepared = node::prepare(
        &circuit.circuit,
        &circuit.schema,
        &set.node,
        &set.inner.packing(),
    )?;
    let relation = Relation::new(RelationId::Chain, prepared.verifier(), set)?;
    check_cycle(&template.verifier, &base.verifier, &relation.verifier)?;
    Ok(StepProver {
        relation,
        circuit,
        base: node_commitment(&base.verifier)?,
        prepared,
    })
}

impl StepProver {
    /// `vk = S12(DS_VK, commit(C))`.
    pub fn vk(&self) -> Result<Digest, EpochError> {
        vk_digest(&self.relation.verifier)
    }

    /// `commit(C)` (the key behind `vk`).
    pub fn key(&self) -> Result<Key, EpochError> {
        node_commitment(&self.relation.verifier)
    }

    /// Proves `C_E` over `prev` (a proof of `B` or `C` with its chain statement), the
    /// transition root `t` and the boundary opening `boundary` of `t.P` (D86), honest
    /// `vk = S12(DS_VK, commit(C))` and `E = prev.E + 1`, and verifies it natively.
    pub fn prove(
        &self,
        prev: (&NodeProof, &NodeVerifier, &ChainStmt),
        t: Root<'_>,
        boundary: &RecordW,
        pd: &Pd,
    ) -> Result<(NodeProof, ChainStmt), EpochError> {
        let key = self.key()?;
        let vk = vk_of_key(&key);
        let (child, ts) = root_child(&self.circuit.roots, t)?;
        let st = step_statement(prev.2, &ts, boundary, &vk, pd)
            .ok_or_else(|| EpochError::Circuit("prev, t and the boundary do not chain".into()))?;
        let prev_st = prev.2.to_elements();
        let source = if node_commitment(prev.1)? == self.base {
            PREV_BASE
        } else {
            PREV_SELF
        };
        let prev_child = Child {
            proof: prev.0,
            verifier: prev.1,
            statement: &prev_st,
            source,
        };
        let traces = self.circuit.run(
            prev_child,
            child,
            &StepInputs::new(&key, st.epoch, pd, boundary),
        )?;
        let proof = prove(&self.prepared, &traces)?;
        self.relation.verify(&proof, &st.to_elements())?;
        Ok((proof, st))
    }
}

// ---------------------------------------------------------------------------- checks

/// The fixed point of the cycle: `B` and `C` have the structure of the template the `prev` slot
/// was built from (so a proof whose commitment is `commit(C)` or `commit(B)` is a proof of `C`
/// or `B`), and different commitments.
pub fn check_cycle(
    template: &NodeVerifier,
    base: &NodeVerifier,
    step: &NodeVerifier,
) -> Result<(), EpochError> {
    let st = vec![F::ZERO; STATEMENT_LEN];
    for (name, v) in [("B", base), ("C", step)] {
        if !same_shape(template, &st, v, &st) {
            return Err(rel(format!(
                "{name} does not have the template's structure"
            )));
        }
    }
    if commitment(base)? == commitment(step)? {
        return Err(rel("B and C share a commitment"));
    }
    Ok(())
}

/// Verifies a chain proof natively against `expected` (computed by the verifier): `vk` must be
/// `S12(DS_VK, commit(C))`; the key is `B`'s for epoch 0 and `C`'s otherwise.
pub fn verify_chain(
    base: &Relation,
    step: &Relation,
    proof: &NodeProof,
    expected: &ChainStmt,
) -> Result<(), EpochError> {
    if expected.vk != vk_digest(&step.verifier)? {
        return Err(EpochError::Rejected(
            "vk is not S12(DS_VK, commit(C))".into(),
        ));
    }
    let r = if expected.epoch == 0 { base } else { step };
    r.verify(proof, &expected.to_elements())
}

const _: () = assert!(MAX_DEPTH == 24);
