//! The running state `ρ = (h, σ, acc)` of the transition relations in circuit form
//! (04 §4.5.3, D87) and its digest `D(ρ)`.
//!
//! Internal form (converted at the leaf boundary):
//!
//! * `h` as 64 bits and 4 limbs (kept consistent);
//! * `note_count` as 33 bits (an append needs bit 32 = 0; the slot index is bits 0..32),
//!   `nf_count` as 41 bits (an insertion needs bit 40 = 0);
//! * `fees_acc`, `cb_acc` as 8 limbs, `weight_acc`, `grp_acc` as 4 limbs;
//! * `phase` one-hot over `{0, 1, 2, 3}` with phase 0 = closed (`acc` absent), `grp` one-hot
//!   over `0 … 4`; `out_index`, `matured_left`, `grp_n` as field elements (`≤ 1024`, `≤ 1024`,
//!   `≤ 128`).

use kd_crypto::poseidon::{DS_RUNSTATE, DS_STATE};
use p3_circuit::ExprId;
use p3_field::PrimeCharacteristicRing;

use super::arith::{bits, limbs_of_bits, onehot_value, range};
use super::basic::{Cb, Res, constrain_zero, s12_circuit, select_slice, touch};
use super::inputs::Inputs;
use super::trees::{NF_DEPTH, NOTE_DEPTH};
use crate::config::{Challenge, DIGEST, F};
use crate::error::EpochError;
use crate::native::witness::{AccW, RhoW};
use crate::statement::{WIDE, limbs16_u64, limbs16_u128};

/// Number of `grp` values (`0 … MAX_EPOCH_PROOFS_PER_BLOCK`).
pub const GRP_VALUES: usize = 5;
/// Phases (0 = closed).
pub const PHASES: usize = 4;

/// The running state on circuit wires.
#[derive(Clone, Debug)]
pub struct St {
    /// `h` (64 bits).
    pub h_bits: Vec<ExprId>,
    /// `limbs16_u64(h)`.
    pub h_limbs: Vec<ExprId>,
    /// `note_root`.
    pub note_root: Vec<ExprId>,
    /// `note_count` (33 bits).
    pub note_count: Vec<ExprId>,
    /// `nf_root`.
    pub nf_root: Vec<ExprId>,
    /// `nf_count` (41 bits).
    pub nf_count: Vec<ExprId>,
    /// `cbq_root`.
    pub cbq_root: Vec<ExprId>,
    /// `fees_acc` (8 limbs).
    pub fees: Vec<ExprId>,
    /// `weight_acc` (4 limbs).
    pub weight: Vec<ExprId>,
    /// `cb_acc` (8 limbs).
    pub cb: Vec<ExprId>,
    /// `out_index`.
    pub out_index: ExprId,
    /// One-hot phase, index 0 = closed.
    pub phase: Vec<ExprId>,
    /// `q_new`.
    pub q_new: Vec<ExprId>,
    /// `q_mat`.
    pub q_mat: Vec<ExprId>,
    /// `matured_left`.
    pub ml: ExprId,
    /// One-hot `grp`.
    pub grp: Vec<ExprId>,
    /// `grp_n`.
    pub grp_n: ExprId,
    /// `grp_acc` (4 limbs).
    pub grp_acc: Vec<ExprId>,
}

/// The private inputs of the start state.
#[derive(Clone, Debug)]
pub struct StartInputs {
    h: Inputs,
    note_root: Inputs,
    note_limbs: Inputs,
    nf_root: Inputs,
    nf_limbs: Inputs,
    cbq_root: Inputs,
    fees: Inputs,
    weight: Inputs,
    cb: Inputs,
    out_index: Inputs,
    phase: Inputs,
    q_new: Inputs,
    q_mat: Inputs,
    ml: Inputs,
    grp: Inputs,
    grp_n: Inputs,
    grp_acc: Inputs,
}

impl St {
    /// Allocates the start state and returns it with `D_in`.
    pub fn start(cb: &mut Cb) -> Res<(Self, StartInputs, Vec<ExprId>)> {
        let i = StartInputs {
            h: Inputs::new(cb, 4),
            note_root: Inputs::new(cb, WIDE),
            note_limbs: Inputs::new(cb, 4),
            nf_root: Inputs::new(cb, WIDE),
            nf_limbs: Inputs::new(cb, 4),
            cbq_root: Inputs::new(cb, DIGEST),
            fees: Inputs::new(cb, 8),
            weight: Inputs::new(cb, 4),
            cb: Inputs::new(cb, 8),
            out_index: Inputs::new(cb, 1),
            phase: Inputs::bools(cb, PHASES),
            q_new: Inputs::new(cb, DIGEST),
            q_mat: Inputs::new(cb, DIGEST),
            ml: Inputs::new(cb, 1),
            grp: Inputs::bools(cb, GRP_VALUES),
            grp_n: Inputs::new(cb, 1),
            grp_acc: Inputs::new(cb, 4),
        };
        // Range checks of the start state. The start `ρ` is bound by `D_in`, which is either
        // `R_{s(E)−1}` (closed: `acc` is unused until `Open` resets every field of it, and no
        // `S12(DS_RUNSTATE, …)` equals an `S12(DS_STATE, …)` without a collision, so an open
        // state cannot pose as the epoch's start) or the `D_out` of the previous leaf, which this
        // relation computed. By induction over the leaves every exported `ρ` is canonical: each
        // accumulator limb leaves a leaf either reset to 0 or as the output of a `limb_add`
        // (`< 2^16` by its 17-bit decomposition), the counts and `h` are recomposed from bits,
        // `out_index`, `matured_left`, `grp_n` change only by range-checked steps and the one-hot
        // `phase`, `grp` are re-encoded from one-hot wires. A start whose elements differ from
        // that canonical `ρ` has the same `D_in` only with an `S12` collision. Hence:
        // * `fees`, `weight`, `cb`, `grp_acc` need no range check here: every later use adds
        //   them in `limb_add` (decomposed sums) or compares them with record limbs;
        // * `q_new`, `q_mat`, the roots and `cbq_root` are digests: they are only hashed or
        //   compared with hash outputs, so they are merely touched (an ALU operand each);
        // * `h` and the counts are decomposed below (their bits are used), and the small fields
        //   are range-checked so that every step may assume their bounds.
        for x in [
            &i.h,
            &i.note_root,
            &i.note_limbs,
            &i.nf_root,
            &i.nf_limbs,
            &i.cbq_root,
            &i.fees,
            &i.weight,
            &i.cb,
            &i.out_index,
            &i.q_new,
            &i.q_mat,
            &i.ml,
            &i.grp_n,
            &i.grp_acc,
        ] {
            touch(cb, &x.ids);
        }
        // h: 64 bits.
        let mut h_bits = Vec::with_capacity(64);
        for &l in &i.h.ids {
            h_bits.extend(bits(cb, l, 16)?);
        }
        // note_count ≤ 2^32 (33 bits), nf_count ≤ 2^40 (41 bits); both hold in every state.
        let note_count = count_bits(cb, &i.note_limbs.ids, NOTE_DEPTH + 1)?;
        let nf_count = count_bits(cb, &i.nf_limbs.ids, NF_DEPTH + 1)?;
        cb.assert_exactly_one(&i.phase.ids)?;
        // grp one-hot over 0..=4; out_index, matured_left, grp_n small (they only change
        // through range-checked steps; checked here so that every later step may assume it).
        cb.assert_exactly_one(&i.grp.ids)?;
        range(cb, i.out_index.id(0), 11)?;
        range(cb, i.ml.id(0), 11)?;
        range(cb, i.grp_n.id(0), 8)?;
        let st = Self {
            h_bits,
            h_limbs: i.h.ids.clone(),
            note_root: i.note_root.ids.clone(),
            note_count,
            nf_root: i.nf_root.ids.clone(),
            nf_count,
            cbq_root: i.cbq_root.ids.clone(),
            fees: i.fees.ids.clone(),
            weight: i.weight.ids.clone(),
            cb: i.cb.ids.clone(),
            out_index: i.out_index.id(0),
            phase: i.phase.ids.clone(),
            q_new: i.q_new.ids.clone(),
            q_mat: i.q_mat.ids.clone(),
            ml: i.ml.id(0),
            grp: i.grp.ids.clone(),
            grp_n: i.grp_n.id(0),
            grp_acc: i.grp_acc.ids.clone(),
        };
        let mut sigma = Vec::with_capacity(crate::native::rho::SIGMA_LEN);
        sigma.extend_from_slice(&i.note_root.ids);
        sigma.extend_from_slice(&i.note_limbs.ids);
        sigma.extend_from_slice(&i.nf_root.ids);
        sigma.extend_from_slice(&i.nf_limbs.ids);
        sigma.extend_from_slice(&i.cbq_root.ids);
        let d = st.digest_with(cb, &st.h_limbs, &sigma)?;
        Ok((st, i, d))
    }

    /// `σ` (40 elements) with the given `cbq_root`.
    pub fn sigma_with(&self, cb: &mut Cb, cbq_root: &[ExprId]) -> Vec<ExprId> {
        let zero = cb.define_const(Challenge::ZERO);
        let mut v = Vec::with_capacity(crate::native::rho::SIGMA_LEN);
        v.extend_from_slice(&self.note_root);
        let mut nl = limbs_of_bits(cb, &self.note_count);
        nl.resize(4, zero);
        v.extend(nl);
        v.extend_from_slice(&self.nf_root);
        let mut fl = limbs_of_bits(cb, &self.nf_count);
        fl.resize(4, zero);
        v.extend(fl);
        v.extend_from_slice(cbq_root);
        v
    }

    /// `R_h = S12(DS_STATE, limbs16_u64(h) ‖ σ)` with the given `cbq_root`.
    pub fn state_root_with(&self, cb: &mut Cb, cbq_root: &[ExprId]) -> Res<Vec<ExprId>> {
        let mut x = self.h_limbs.clone();
        x.extend(self.sigma_with(cb, cbq_root));
        s12_circuit(cb, DS_STATE, &x)
    }

    /// The 55 elements of `acc`.
    pub fn acc(&self, cb: &mut Cb) -> Vec<ExprId> {
        let mut v = Vec::with_capacity(crate::native::rho::ACC_LEN);
        v.extend_from_slice(&self.fees);
        v.extend_from_slice(&self.weight);
        v.extend_from_slice(&self.cb);
        v.push(self.out_index);
        v.push(onehot_value(cb, &self.phase));
        v.extend_from_slice(&self.q_new);
        v.extend_from_slice(&self.q_mat);
        v.push(self.ml);
        v.push(onehot_value(cb, &self.grp));
        v.push(self.grp_n);
        v.extend_from_slice(&self.grp_acc);
        v
    }

    fn digest_with(&self, cb: &mut Cb, h: &[ExprId], sigma: &[ExprId]) -> Res<Vec<ExprId>> {
        let mut x = h.to_vec();
        x.extend_from_slice(sigma);
        let closed = s12_circuit(cb, DS_STATE, &x)?;
        x.extend(self.acc(cb));
        let open = s12_circuit(cb, DS_RUNSTATE, &x)?;
        Ok(select_slice(cb, self.phase[0], &closed, &open))
    }

    /// `D(ρ)`: `R_h` if closed, else `S12(DS_RUNSTATE, limbs16_u64(h) ‖ σ ‖ acc)`.
    pub fn digest(&self, cb: &mut Cb) -> Res<Vec<ExprId>> {
        let sigma = self.sigma_with(cb, &self.cbq_root.clone());
        let h = self.h_limbs.clone();
        self.digest_with(cb, &h, &sigma)
    }

    /// `phase ∈ set` under `flag` (`flag · Σ_{j ∉ set} phase_j = 0`).
    pub fn require_phase(&self, cb: &mut Cb, flag: ExprId, set: &[usize]) {
        let mut acc: Option<ExprId> = None;
        for (j, &p) in self.phase.iter().enumerate() {
            if !set.contains(&j) {
                acc = Some(match acc {
                    None => p,
                    Some(a) => cb.add(a, p),
                });
            }
        }
        if let Some(a) = acc {
            super::basic::constrain_zero_if(cb, flag, a);
        }
    }

    /// Sets the phase to `j` under `flag` (one-hot select with constants).
    pub fn set_phase(&mut self, cb: &mut Cb, flag: ExprId, j: usize) {
        let one = cb.define_const(Challenge::ONE);
        let zero = cb.define_const(Challenge::ZERO);
        let target: Vec<ExprId> = (0..PHASES)
            .map(|i| if i == j { one } else { zero })
            .collect();
        self.phase = select_slice(cb, flag, &target, &self.phase);
    }
}

/// Bits of a count given as 4 limbs, of total width `n` (`32 < n ≤ 48`): limbs 0 and 1 have
/// 16 bits, limb 2 has `n − 32`, limb 3 is zero.
fn count_bits(cb: &mut Cb, limbs: &[ExprId], n: usize) -> Res<Vec<ExprId>> {
    let mut out = Vec::with_capacity(n);
    out.extend(bits(cb, limbs[0], 16)?);
    out.extend(bits(cb, limbs[1], 16)?);
    out.extend(bits(cb, limbs[2], n - 32)?);
    constrain_zero(cb, limbs[3]);
    Ok(out)
}

impl StartInputs {
    /// Fills the start state from `ρ`.
    pub fn fill(&self, buf: &mut [Challenge], rho: &RhoW) -> Result<(), EpochError> {
        let s = &rho.sigma;
        if s.note_count > 1 << NOTE_DEPTH || s.nf_count > 1 << NF_DEPTH {
            return Err(EpochError::Circuit("leaf witness: start counts".into()));
        }
        self.h.set(buf, &limbs16_u64(rho.h))?;
        self.note_root.set(buf, &s.note_root)?;
        self.note_limbs.set(buf, &limbs16_u64(s.note_count))?;
        self.nf_root.set(buf, &s.nf_root)?;
        self.nf_limbs.set(buf, &limbs16_u64(s.nf_count))?;
        self.cbq_root.set(buf, &s.cbq_root)?;
        let (a, phase) = match &rho.acc {
            None => (AccW::default(), 0),
            Some(a) => {
                if !(1..=3).contains(&a.phase) {
                    return Err(EpochError::Circuit("leaf witness: start phase".into()));
                }
                (*a, a.phase)
            }
        };
        if a.out_index > 2047 || a.matured_left > 2047 || a.grp_n > 255 {
            return Err(EpochError::Circuit(
                "leaf witness: start accumulator".into(),
            ));
        }
        self.fees.set(buf, &limbs16_u128(a.fees))?;
        self.weight.set(buf, &limbs16_u64(a.weight))?;
        self.cb.set(buf, &limbs16_u128(a.cb))?;
        self.out_index.set(buf, &[F::from_u32(a.out_index)])?;
        self.phase
            .set_onehot(buf, usize::try_from(phase).unwrap_or(usize::MAX))?;
        self.q_new.set(buf, &a.q_new)?;
        self.q_mat.set(buf, &a.q_mat)?;
        self.ml.set(buf, &[F::from_u32(a.matured_left)])?;
        self.grp
            .set_onehot(buf, usize::try_from(a.grp).unwrap_or(usize::MAX))?;
        self.grp_n.set(buf, &[F::from_u32(a.grp_n)])?;
        self.grp_acc.set(buf, &limbs16_u64(a.grp_acc))
    }
}
