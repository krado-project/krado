//! The items of the transition relations (04 §4.5.2–4.5.3, exact semantics D87) as circuit
//! gadgets acting on the running state [`St`]: `Open`, `Matured`, `Tx` (state part),
//! coinbase start, `CoinbaseOut`, `Close`, and the header-record opening they use.
//!
//! Every item has a private activity flag (filled from the witness: `None` = inactive). The
//! item is computed unconditionally; its checks are multiplied by the flag and only the
//! fields it changes are selected, so an inactive item is the identity on `ρ`. Each item
//! asserts its precondition under its flag.

use kd_circuit::layout::pv;
use kd_consensus::params::{COINBASE_MATURITY, MAX_COINBASE_OUTPUTS, MAX_EPOCH_PAYEES, Params};
use kd_crypto::poseidon::{DS_CBQ, DS_CBQSTEP, DS_CBRCM, DS_CBRHO, DS_CM, DS_STATE};
use p3_circuit::ExprId;
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use super::arith::{
    add_flag, bits, bits_of_limbs, const_limbs, dot_shift, le_const, limb_add, limb_sub,
    limbs_of_bits, not, onehot_bind, onehot_shift, or, range, recompose, reset, scale, select_rows,
    suffix_or, varint_len,
};
use super::basic::{
    Cb, Res, constant, constrain_equal, constrain_slice_if, constrain_zero_if, h_circuit,
    s12_circuit, select_slice, touch,
};
use super::inputs::{Inputs, flat};
use super::state::{GRP_VALUES, St};
use super::trees::{
    CBQ_DEPTH, NF_DEPTH, NOTE_DEPTH, NfInsertTargets, PE_DEPTH, REC_LEN, cbq_root, nf_insert,
    note_append, record_root,
};
use crate::config::{Challenge, DIGEST, F};
use crate::error::EpochError;
use crate::native::witness::{
    CloseW, CoinbaseOutW, MaturedW, NfInsertW, NoteAppendW, OpenW, RecordW, TxW,
};
use crate::statement::{DIG8, WIDE, limbs16_u64};

/// Offsets of the fields of a header record (04 §4.5.1).
pub mod rl {
    /// `limbs16_u64(h)`.
    pub const H: usize = 0;
    /// `pack_fixed(block_id)` (the 48-byte SHA3-384 block id is 16 elements, D340).
    pub const BLOCK_ID: usize = 4;
    /// `R_h` (a 13-element proof digest, D370).
    pub const R: usize = BLOCK_ID + 16;
    /// `limbs16_u128(F_min)`.
    pub const F_MIN: usize = R + crate::config::DIGEST;
    /// `limbs16_u64(W')`.
    pub const W: usize = F_MIN + 8;
    /// `limbs16_u128(fees)`.
    pub const FEES: usize = W + 4;
    /// `limbs16_u128(cb_total)`.
    pub const CB_TOTAL: usize = FEES + 8;
    /// `[k_h]`.
    pub const K: usize = CB_TOTAL + 8;
    /// `limbs16_u64(payout_0) ‖ … ‖ limbs16_u64(payout_3)`.
    pub const PAYOUTS: usize = K + 1;
    /// Length (78).
    pub const LEN: usize = PAYOUTS + 16;
    const _: () = assert!(LEN == 78 && LEN == crate::gadgets::trees::REC_LEN);
}

/// Consensus constants the item gadgets hard-code (from `kd-consensus` / `kd-core`; the
/// provisional values of `Params::mainnet()`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consts {
    /// `MIN_COINBASE_OUTPUT`.
    pub min_coinbase_output: u64,
    /// `ANCHOR_WINDOW`.
    pub anchor_window: u64,
    /// `PERM_MULT`.
    pub perm_mult: u64,
    /// `FEE_TIERS`.
    pub fee_tiers: [u64; 4],
    /// `nominal_weight` of a plain transaction (no first contact), per shape `[2→2, 8→2]`.
    pub nominal_base: [u64; 2],
    /// `PERM_MULT · KEM_CT_BYTES` (one first-contact output).
    pub kem_weight: u64,
    /// Bytes of a coinbase output's `pd`.
    pub pd_bytes: u64,
}

/// The serialised length of a plain transaction of `n_in` inputs (`Tx::encode` of kd-core).
pub fn plain_tx_len(n_in: usize) -> u64 {
    use kd_core::types::{Output, Shape, Tx};
    let shape = if n_in == 8 {
        Shape::EightToTwo
    } else {
        Shape::TwoToTwo
    };
    let out = || Output {
        cm: [0; kd_core::field::WIDE_BYTES],
        tag: [0; 8],
        enc_v: [0; 8],
        kem_ct: None,
    };
    let t = Tx {
        shape,
        fee_tier: 0,
        anchor: 0,
        nullifiers: vec![[0; kd_core::field::DIGEST_BYTES]; shape.inputs()],
        outputs: [out(), out()],
    };
    t.encode().len() as u64
}

impl Consts {
    /// The constants of a parameter set.
    pub fn of(p: &Params) -> Self {
        let nominal = |i: usize, n_in: usize| {
            kd_consensus::weight::nominal_weight(p, plain_tx_len(n_in), p.witness_max[i])
        };
        Self {
            min_coinbase_output: p.min_coinbase_output,
            anchor_window: p.anchor_window,
            perm_mult: p.perm_mult,
            fee_tiers: p.fee_tiers,
            nominal_base: [nominal(0, 2), nominal(1, 8)],
            kem_weight: p.perm_mult * kd_core::types::KEM_CT_BYTES as u64,
            pd_bytes: core::mem::size_of::<kd_core::types::WideDigest>() as u64,
        }
    }

    /// The consensus constants (`Params::mainnet()`).
    pub fn v1() -> Self {
        Self::of(&Params::mainnet())
    }

    /// Largest nominal weight of a shape.
    pub fn nominal_max(&self, shape: usize) -> u64 {
        self.nominal_base[shape] + 2 * self.kem_weight
    }

    /// `nominal_weight(kind)` from the kind bits (as the circuit computes it).
    pub fn nominal(&self, shape: usize, fc: [bool; 2]) -> u64 {
        self.nominal_base[shape] + self.kem_weight * (u64::from(fc[0]) + u64::from(fc[1]))
    }

    /// Fails unless the constants fit the circuit's arithmetic.
    pub fn check(&self) -> Result<(), EpochError> {
        let bad = |w: &str| Err(EpochError::Relation(format!("leaf constants: {w}")));
        if self.min_coinbase_output >= 1 << 20 {
            return bad("MIN_COINBASE_OUTPUT ≥ 2^20");
        }
        if self.anchor_window == 0 || self.anchor_window > 255 {
            return bad("ANCHOR_WINDOW");
        }
        let tier_max = self.fee_tiers.iter().copied().max().unwrap_or(0);
        if self.fee_tiers.contains(&0) {
            return bad("FEE_TIERS");
        }
        let m = (0..2)
            .map(|s| u128::from(self.nominal_max(s)) * u128::from(tier_max))
            .max()
            .unwrap_or(0);
        if m >= 1 << 30 || (0..2).any(|s| self.nominal_max(s) >= 1 << 30) {
            return bad("fee multiplier ≥ 2^30");
        }
        if self.perm_mult * (self.pd_bytes + 10 + MAX_EXTRA) >= 1 << 16 {
            return bad("PERM_MULT");
        }
        Ok(())
    }
}

fn bits_for(x: u64) -> usize {
    (64 - x.leading_zeros()) as usize
}

const MAX_OUT: u64 = MAX_COINBASE_OUTPUTS as u64;
/// Bits of a value `≤ MAX_COINBASE_OUTPUTS` (`out_index`, `matured_left`, counts).
pub const OUT_BITS: usize = 11;
const _: () = assert!(MAX_OUT < 1 << OUT_BITS);
const PAYEE_BITS: usize = 8;
const _: () = assert!((MAX_EPOCH_PAYEES as u64) < 1 << PAYEE_BITS);
const MAX_EXTRA: u64 = kd_core::types::MAX_EXTRA_NONCE as u64;
const EXTRA_BITS: usize = 7;
const _: () = assert!(MAX_EXTRA < 1 << EXTRA_BITS);

// ---------------------------------------------------------------------------- record opening

/// An opening of a header record in `P_E` and the one-hot decomposition of its `k_h`.
#[derive(Clone, Debug)]
pub struct Rec {
    rec: Inputs,
    slot: Inputs,
    sib: Inputs,
    k: Inputs,
    root: Vec<ExprId>,
}

impl Rec {
    /// Allocates the record (72), its slot bits (10), siblings (10 × 12) and the one-hot of
    /// `k_h` (5); computes its root.
    pub fn alloc(cb: &mut Cb) -> Res<Self> {
        let rec = Inputs::new(cb, REC_LEN);
        let slot = Inputs::bools(cb, PE_DEPTH);
        let sib = Inputs::new(cb, PE_DEPTH * DIGEST);
        let k = Inputs::bools(cb, GRP_VALUES);
        touch(cb, &rec.ids);
        onehot_bind(cb, &k.ids, rec.ids[rl::K])?;
        let sibs: Vec<Vec<ExprId>> = sib.ids.chunks(DIGEST).map(<[ExprId]>::to_vec).collect();
        let root = record_root(cb, &rec.ids, &sibs, &slot.ids)?;
        Ok(Self {
            rec,
            slot,
            sib,
            k,
            root,
        })
    }

    /// `root = P` under `flag`.
    pub fn check(&self, cb: &mut Cb, flag: ExprId, p: &[ExprId]) {
        constrain_slice_if(cb, flag, &self.root, p);
    }

    /// Elements `off .. off + n` of the record.
    pub fn field(&self, off: usize, n: usize) -> Vec<ExprId> {
        self.rec.ids[off..off + n].to_vec()
    }

    /// `limbs16_u64(h)`.
    pub fn h(&self) -> Vec<ExprId> {
        self.field(rl::H, 4)
    }

    /// The one-hot of `k_h`.
    pub fn k(&self) -> &[ExprId] {
        &self.k.ids
    }

    /// The payout limbs of groups 0 … 3.
    pub fn payouts(&self) -> Vec<Vec<ExprId>> {
        (0..4).map(|j| self.field(rl::PAYOUTS + 4 * j, 4)).collect()
    }

    /// Fills the opening (`None`: a zero record, `k_h = 0`).
    pub fn fill(&self, buf: &mut [Challenge], w: Option<&RecordW>) -> Result<(), EpochError> {
        let Some(w) = w else {
            self.k.set_onehot(buf, 0)?;
            return Ok(());
        };
        if w.rec.len() != REC_LEN || w.siblings.len() != PE_DEPTH {
            return Err(EpochError::Circuit(
                "leaf witness: record opening shape".into(),
            ));
        }
        let k = usize::try_from(w.rec[rl::K].as_canonical_u32()).unwrap_or(usize::MAX);
        self.rec.set(buf, &w.rec)?;
        self.slot.set_bits(buf, u64::from(w.slot))?;
        self.sib.set(buf, &flat(&w.siblings, PE_DEPTH)?)?;
        self.k.set_onehot(buf, k)
    }
}

// ---------------------------------------------------------------------------- note append

/// The append of one commitment (`cm` given) to the note tree under `flag`.
#[derive(Clone, Debug)]
pub struct Append {
    sib: Inputs,
}

impl Append {
    /// Builds the append of `cm` into `st`'s note tree.
    pub fn build(cb: &mut Cb, st: &mut St, flag: ExprId, cm: &[ExprId]) -> Res<Self> {
        let sib = Inputs::new(cb, NOTE_DEPTH * WIDE);
        let sibs: Vec<Vec<ExprId>> = sib.ids.chunks(WIDE).map(<[ExprId]>::to_vec).collect();
        let (root, count) = note_append(cb, flag, &st.note_root, &st.note_count, cm, &sibs)?;
        st.note_root = root;
        st.note_count = count;
        Ok(Self { sib })
    }

    /// Fills the siblings.
    pub fn fill(&self, buf: &mut [Challenge], w: Option<&NoteAppendW>) -> Result<(), EpochError> {
        match w {
            None => Ok(()),
            Some(w) => self.sib.set(buf, &flat(&w.siblings, NOTE_DEPTH)?),
        }
    }
}

// ---------------------------------------------------------------------------- Matured

/// `Matured(cm)` (phase 1, `matured_left ≥ 1`).
#[derive(Clone, Debug)]
pub struct Matured {
    flag: Inputs,
    cm: Inputs,
    append: Append,
}

impl Matured {
    /// Builds the item.
    pub fn build(cb: &mut Cb, st: &mut St) -> Res<Self> {
        let flag = Inputs::bools(cb, 1);
        let f = flag.id(0);
        let cm = Inputs::new(cb, WIDE);
        st.require_phase(cb, f, &[1]);
        st.ml = cb.sub(st.ml, f);
        range(cb, st.ml, OUT_BITS)?;
        let append = Append::build(cb, st, f, &cm.ids)?;
        let mut x = st.q_mat.clone();
        x.extend_from_slice(&cm.ids);
        let q = s12_circuit(cb, DS_CBQSTEP, &x)?;
        st.q_mat = select_slice(cb, f, &q, &st.q_mat);
        Ok(Self { flag, cm, append })
    }

    /// The activity flag.
    pub fn flag(&self) -> ExprId {
        self.flag.id(0)
    }

    /// Fills the item.
    pub fn fill(&self, buf: &mut [Challenge], w: Option<&MaturedW>) -> Result<(), EpochError> {
        self.flag.set_bools(buf, &[w.is_some()])?;
        if let Some(w) = w {
            self.cm.set(buf, &w.cm)?;
        }
        self.append.fill(buf, w.map(|w| &w.append))
    }
}

// ---------------------------------------------------------------------------- CoinbaseOut

/// `CoinbaseOut(k, g, pd, v)` with `k = out_index`, including the coinbase start.
#[derive(Clone, Debug)]
pub struct CoinbaseOut {
    flag: Inputs,
    n_out: Inputs,
    advance: Inputs,
    pd: Inputs,
    v: Inputs,
}

impl CoinbaseOut {
    /// Builds the item against the record of the block (`k_h`, payouts).
    pub fn build(cb: &mut Cb, c: &Consts, st: &mut St, rec: &Rec) -> Res<Self> {
        let flag = Inputs::bools(cb, 1);
        let f = flag.id(0);
        let n_out = Inputs::new(cb, 1);
        let advance = Inputs::bools(cb, 1);
        let pd = Inputs::new(cb, crate::statement::PD);
        let v = Inputs::new(cb, 4);
        touch(cb, &pd.ids);
        let zero = cb.define_const(Challenge::ZERO);
        let vb = bits_of_limbs(cb, &v.ids)?;
        le_const(cb, n_out.id(0), MAX_OUT, OUT_BITS)?;

        // Coinbase start (phase 1 or 2, matured_left = 0).
        st.require_phase(cb, f, &[1, 2, 3]);
        let np3 = not(cb, st.phase[3]);
        let start = cb.mul(f, np3);
        constrain_zero_if(cb, start, st.ml);
        let mut x = st.h_limbs.clone();
        x.push(n_out.id(0));
        let q0 = s12_circuit(cb, DS_CBQ, &x)?;
        st.q_new = select_slice(cb, start, &q0, &st.q_new);
        st.ml = cb.select(start, n_out.id(0), st.ml);
        st.set_phase(cb, start, 3);

        // matured_left ≥ 1, decremented.
        st.ml = cb.sub(st.ml, f);
        range(cb, st.ml, OUT_BITS)?;

        // Group rule: advance closes group grp (grp_n ≥ 1, grp_acc = payout_grp).
        let adv = cb.mul(f, advance.id(0));
        let gm = cb.sub(st.grp_n, adv);
        range(cb, gm, PAYEE_BITS)?;
        let pg = select_rows(cb, &st.grp, &rec.payouts(), 4);
        constrain_slice_if(cb, adv, &st.grp_acc, &pg);
        constrain_zero_if(cb, adv, st.grp[GRP_VALUES - 1]);
        st.grp = onehot_shift(cb, &st.grp, adv);
        let t = cb.mul(adv, st.grp_n);
        st.grp_n = cb.sub(st.grp_n, t);
        st.grp_acc = reset(cb, adv, &st.grp_acc);
        // g ≤ k_h; miner output iff g = k_h.
        let k = rec.k().to_vec();
        let is_miner = dot_shift(cb, &st.grp, &k, 0);
        let mut above = vec![zero; GRP_VALUES];
        for j in (0..GRP_VALUES - 1).rev() {
            above[j] = cb.add(above[j + 1], st.grp[j + 1]);
        }
        let gt = dot_shift(cb, &k, &above, 0);
        constrain_zero_if(cb, f, gt);
        let miner = cb.mul(f, is_miner);
        let pay = cb.sub(f, miner);

        // Payee output: grp_n + 1 ≤ MAX_EPOCH_PAYEES, grp_acc + v < 2^64.
        st.grp_n = cb.add(st.grp_n, pay);
        le_const(cb, st.grp_n, MAX_EPOCH_PAYEES as u64, PAYEE_BITS)?;
        let pv = scale(cb, pay, &v.ids);
        let (ga, carry) = limb_add(cb, &st.grp_acc, &pv)?;
        constrain_equal(cb, carry, zero);
        st.grp_acc = ga;

        // Miner output: v ≥ MIN_COINBASE_OUTPUT (< 2^20), weight += PERM_MULT·(|pd| + len(v)), |pd| = 44 B.
        let s7 = suffix_or(cb, &vb, 7);
        let len = varint_len(cb, 64, &s7);
        let s20 = s7[20 - 7];
        let hi = recompose(cb, &vb[16..20]);
        let k16 = constant(cb, 1 << 16);
        let lo20 = cb.mul_add(hi, k16, v.id(0));
        let ns20 = not(cb, s20);
        let xm = cb.mul(miner, ns20);
        let kmin = constant(cb, c.min_coinbase_output);
        let dmin = cb.sub(lo20, kmin);
        let ym = cb.mul(xm, dmin);
        range(cb, ym, 20)?;
        let kp = constant(cb, c.perm_mult);
        let kb = constant(cb, c.perm_mult * c.pd_bytes);
        let w = cb.mul_add(len, kp, kb);
        let wm = cb.mul(miner, w);
        let (wt, carry) = limb_add(cb, &st.weight, &[wm])?;
        constrain_equal(cb, carry, zero);
        st.weight = wt;

        // cm = H(DS_CM, pd ‖ limbs(v) ‖ rho ‖ rcm), rho/rcm = H(DS_CBRHO/DS_CBRCM, limbs(h) ‖ [k]).
        let mut x = st.h_limbs.clone();
        x.push(st.out_index);
        let rho = h_circuit(cb, DS_CBRHO, &x, DIG8)?;
        let rcm = h_circuit(cb, DS_CBRCM, &x, DIG8)?;
        let mut y = pd.ids.clone();
        y.extend_from_slice(&v.ids);
        y.extend(rho);
        y.extend(rcm);
        let cm = h_circuit(cb, DS_CM, &y, WIDE)?;
        let mut z = st.q_new.clone();
        z.extend(cm);
        let q = s12_circuit(cb, DS_CBQSTEP, &z)?;
        st.q_new = select_slice(cb, f, &q, &st.q_new);

        // cb_acc += v (< 2^128), out_index += 1.
        let fv = scale(cb, f, &v.ids);
        let (c2, carry) = limb_add(cb, &st.cb, &fv)?;
        constrain_equal(cb, carry, zero);
        st.cb = c2;
        st.out_index = cb.add(st.out_index, f);
        Ok(Self {
            flag,
            n_out,
            advance,
            pd,
            v,
        })
    }

    /// The activity flag.
    pub fn flag(&self) -> ExprId {
        self.flag.id(0)
    }

    /// Fills the item.
    pub fn fill(&self, buf: &mut [Challenge], w: Option<&CoinbaseOutW>) -> Result<(), EpochError> {
        self.flag.set_bools(buf, &[w.is_some()])?;
        let Some(w) = w else { return Ok(()) };
        self.fill_raw(buf, w.n_out, w.advance, &w.pd, &limbs16_u64(w.v))
    }

    /// Fills an active item with the value given as raw limbs (tests: limbs `≥ 2^16` must be
    /// refused in-circuit).
    pub fn fill_raw(
        &self,
        buf: &mut [Challenge],
        n_out: u32,
        advance: bool,
        pd: &[F],
        v_limbs: &[F],
    ) -> Result<(), EpochError> {
        self.flag.set_bools(buf, &[true])?;
        self.n_out.set(buf, &[F::from_u32(n_out)])?;
        self.advance.set_bools(buf, &[advance])?;
        self.pd.set(buf, pd)?;
        self.v.set(buf, v_limbs)
    }
}

// ---------------------------------------------------------------------------- Close

/// `(bits + c) mod 2^n` for a constant `c`.
fn add_const_bits(cb: &mut Cb, bits: &[ExprId], c: u64) -> Vec<ExprId> {
    let one = cb.define_const(Challenge::ONE);
    let m2 = neg2(cb);
    let mut carry = cb.define_const(Challenge::ZERO);
    let mut out = Vec::with_capacity(bits.len());
    for (i, &b) in bits.iter().enumerate() {
        let bc = cb.mul(b, carry);
        let s = cb.add(b, carry);
        let x = cb.mul_add(bc, m2, s); // b ⊕ carry
        if (c >> i) & 1 == 0 {
            out.push(x);
            carry = bc;
        } else {
            out.push(cb.sub(one, x));
            carry = cb.sub(s, bc); // b ∨ carry
        }
    }
    out
}

fn neg2(cb: &mut Cb) -> ExprId {
    cb.define_const(-Challenge::TWO)
}

/// `Close(h)` (phase 3 after the coinbase start of an empty coinbase, `matured_left = 0`).
#[derive(Clone, Debug)]
pub struct Close {
    flag: Inputs,
    extra: Inputs,
    read: Inputs,
    old: Inputs,
    write: Inputs,
}

impl Close {
    /// Builds the item against `rec_h`.
    pub fn build(cb: &mut Cb, c: &Consts, st: &mut St, rec: &Rec) -> Res<Self> {
        let flag = Inputs::bools(cb, 1);
        let f = flag.id(0);
        let extra = Inputs::new(cb, 1);
        let read = Inputs::new(cb, CBQ_DEPTH * DIGEST);
        let old = Inputs::new(cb, DIGEST);
        let write = Inputs::new(cb, CBQ_DEPTH * DIGEST);
        let zero = cb.define_const(Challenge::ZERO);

        // Coinbase start with n_out = 0 if the block has no output; then matured_left = 0.
        st.require_phase(cb, f, &[1, 2, 3]);
        constrain_zero_if(cb, f, st.ml);
        let np3 = not(cb, st.phase[3]);
        let start = cb.mul(f, np3);
        let mut x = st.h_limbs.clone();
        x.push(zero);
        let q0 = s12_circuit(cb, DS_CBQ, &x)?;
        st.q_new = select_slice(cb, start, &q0, &st.q_new);

        // All k_h groups complete.
        let k = rec.k().to_vec();
        let eq = dot_shift(cb, &st.grp, &k, 0);
        let eqm1 = dot_shift(cb, &st.grp, &k, 1);
        let neq = not(cb, eq);
        let nc = cb.mul(f, neq);
        let ne1 = not(cb, eqm1);
        constrain_zero_if(cb, nc, ne1);
        let gm = cb.sub(st.grp_n, nc);
        range(cb, gm, PAYEE_BITS)?;
        let pg = select_rows(cb, &st.grp, &rec.payouts(), 4);
        constrain_slice_if(cb, nc, &st.grp_acc, &pg);

        // Fees, coinbase total and weight against the record.
        constrain_slice_if(cb, f, &st.fees, &rec.field(rl::FEES, 8));
        constrain_slice_if(cb, f, &st.cb, &rec.field(rl::CB_TOTAL, 8));
        let ob = bits(cb, st.out_index, OUT_BITS)?;
        let s7 = suffix_or(cb, &ob, 7);
        let ln = varint_len(cb, OUT_BITS, &s7);
        le_const(cb, extra.id(0), MAX_EXTRA, EXTRA_BITS)?;
        let t = cb.add(ln, extra.id(0));
        let kp = constant(cb, c.perm_mult);
        let wadd = cb.mul(t, kp);
        let (w2, carry) = limb_add(cb, &st.weight, &[wadd])?;
        constrain_zero_if(cb, f, carry);
        constrain_slice_if(cb, f, &w2, &rec.field(rl::W, 4));

        // Maturity: slot (h − CM) mod 64 of cbq_root holds q_mat (if h ≥ CM).
        let cm_limbs = const_limbs(cb, u128::from(COINBASE_MATURITY), 4);
        let (_, ge) = limb_sub(cb, &st.h_limbs, &cm_limbs)?;
        let slots = 1u64 << CBQ_DEPTH;
        let rbits = add_const_bits(cb, &st.h_bits[..CBQ_DEPTH], slots - COINBASE_MATURITY);
        let rsib: Vec<Vec<ExprId>> = read.ids.chunks(DIGEST).map(<[ExprId]>::to_vec).collect();
        let rr = cbq_root(cb, &st.q_mat, &rsib, &rbits)?;
        let fg = cb.mul(f, ge);
        constrain_slice_if(cb, fg, &rr, &st.cbq_root);

        // Write q_h to slot h mod 64.
        let wbits = st.h_bits[..CBQ_DEPTH].to_vec();
        let wsib: Vec<Vec<ExprId>> = write.ids.chunks(DIGEST).map(<[ExprId]>::to_vec).collect();
        let ro = cbq_root(cb, &old.ids, &wsib, &wbits)?;
        constrain_slice_if(cb, f, &ro, &st.cbq_root);
        let rn = cbq_root(cb, &st.q_new, &wsib, &wbits)?;
        let new_root = select_slice(cb, f, &rn, &st.cbq_root);

        // R_h = rec_h.R; closed.
        let r = st.state_root_with(cb, &new_root)?;
        constrain_slice_if(cb, f, &r, &rec.field(rl::R, DIGEST));
        st.cbq_root = new_root;
        st.set_phase(cb, f, 0);
        Ok(Self {
            flag,
            extra,
            read,
            old,
            write,
        })
    }

    /// The activity flag.
    pub fn flag(&self) -> ExprId {
        self.flag.id(0)
    }

    /// Fills the item.
    pub fn fill(&self, buf: &mut [Challenge], w: Option<&CloseW>) -> Result<(), EpochError> {
        self.flag.set_bools(buf, &[w.is_some()])?;
        let Some(w) = w else { return Ok(()) };
        self.extra.set(buf, &[F::from_u32(w.extra_nonce_len)])?;
        self.read
            .set(buf, &flat(&w.mature_read.siblings, CBQ_DEPTH)?)?;
        self.old.set(buf, &w.write_old)?;
        self.write.set(buf, &flat(&w.write.siblings, CBQ_DEPTH)?)
    }
}

// ---------------------------------------------------------------------------- Open

/// `Open(h + 1)` (closed before).
#[derive(Clone, Debug)]
pub struct Open {
    flag: Inputs,
    m: Inputs,
}

impl Open {
    /// Builds the item.
    pub fn build(cb: &mut Cb, st: &mut St) -> Res<Self> {
        let flag = Inputs::bools(cb, 1);
        let f = flag.id(0);
        let m = Inputs::new(cb, 1);
        let zero = cb.define_const(Challenge::ZERO);
        st.require_phase(cb, f, &[0]);
        let (hb, carry) = add_flag(cb, &st.h_bits, f);
        constrain_equal(cb, carry, zero);
        st.h_bits = hb;
        st.h_limbs = limbs_of_bits(cb, &st.h_bits);
        le_const(cb, m.id(0), MAX_OUT, OUT_BITS)?;
        let cm_limbs = const_limbs(cb, u128::from(COINBASE_MATURITY), 4);
        let (d, ge) = limb_sub(cb, &st.h_limbs, &cm_limbs)?;
        let nge = not(cb, ge);
        let fz = cb.mul(f, nge);
        constrain_zero_if(cb, fz, m.id(0));
        let mut x = d;
        x.push(m.id(0));
        let qm = s12_circuit(cb, DS_CBQ, &x)?;
        let gq = scale(cb, ge, &qm);
        st.q_mat = select_slice(cb, f, &gq, &st.q_mat);
        st.fees = reset(cb, f, &st.fees);
        st.weight = reset(cb, f, &st.weight);
        st.cb = reset(cb, f, &st.cb);
        st.q_new = reset(cb, f, &st.q_new);
        st.grp_acc = reset(cb, f, &st.grp_acc);
        st.out_index = reset(cb, f, &[st.out_index])[0];
        st.grp_n = reset(cb, f, &[st.grp_n])[0];
        st.ml = cb.select(f, m.id(0), st.ml);
        let one = cb.define_const(Challenge::ONE);
        let g0: Vec<ExprId> = (0..GRP_VALUES)
            .map(|j| if j == 0 { one } else { zero })
            .collect();
        st.grp = select_slice(cb, f, &g0, &st.grp);
        st.set_phase(cb, f, 1);
        Ok(Self { flag, m })
    }

    /// The activity flag.
    pub fn flag(&self) -> ExprId {
        self.flag.id(0)
    }

    /// Fills the item.
    pub fn fill(&self, buf: &mut [Challenge], w: Option<&OpenW>) -> Result<(), EpochError> {
        self.flag.set_bools(buf, &[w.is_some()])?;
        let Some(w) = w else { return Ok(()) };
        self.m.set(buf, &[F::from_u32(w.m)])
    }
}

// ---------------------------------------------------------------------------- Tx

/// The private inputs of one nullifier insertion.
#[derive(Clone, Debug)]
pub struct NfIns {
    lv: Inputs,
    lu: Inputs,
    bits: Inputs,
    sib1: Inputs,
    sib2: Inputs,
}

impl NfIns {
    /// Builds the insertion of `v` into `st`'s nullifier tree.
    pub fn build(cb: &mut Cb, st: &mut St, flag: ExprId, v: &[ExprId]) -> Res<Self> {
        let lv = Inputs::new(cb, DIG8);
        let lu = Inputs::new(cb, DIG8);
        let bits = Inputs::bools(cb, NF_DEPTH);
        let sib1 = Inputs::new(cb, NF_DEPTH * WIDE);
        let sib2 = Inputs::new(cb, NF_DEPTH * WIDE);
        let chunks = |i: &Inputs| -> Vec<Vec<ExprId>> {
            i.ids.chunks(WIDE).map(<[ExprId]>::to_vec).collect()
        };
        let t = NfInsertTargets {
            low_value: lv.ids.clone(),
            low_next: lu.ids.clone(),
            low_bits: bits.ids.clone(),
            low_sib: chunks(&sib1),
            new_sib: chunks(&sib2),
        };
        let (root, count) = nf_insert(cb, flag, &st.nf_root, &st.nf_count, v, &t)?;
        st.nf_root = root;
        st.nf_count = count;
        Ok(Self {
            lv,
            lu,
            bits,
            sib1,
            sib2,
        })
    }

    /// Fills the insertion.
    pub fn fill(&self, buf: &mut [Challenge], w: Option<&NfInsertW>) -> Result<(), EpochError> {
        let Some(w) = w else { return Ok(()) };
        self.lv.set(buf, &w.low_value)?;
        self.lu.set(buf, &w.low_next)?;
        self.bits.set_bits(buf, w.low_index)?;
        self.sib1.set(buf, &flat(&w.low_siblings, NF_DEPTH)?)?;
        self.sib2.set(buf, &flat(&w.new_siblings, NF_DEPTH)?)
    }
}

/// The state part of a `Tx` item (04 §4.5.2 items 2.1, 2.2, 2.4, 2.5; the proof is verified by
/// the leaf): anchor, implied fee, nullifier insertions, output appends, accumulators.
#[derive(Clone, Debug)]
pub struct TxItem {
    n_in: usize,
    flag: Inputs,
    rec: Rec,
    sigma_a: Inputs,
    tier: Inputs,
    kind: Inputs,
    nfs: Vec<NfIns>,
    cms: Vec<Append>,
}

impl TxItem {
    /// Builds the item for a transaction of `n_in` inputs whose statement (public values of
    /// the verified proof) is `stmt`.
    pub fn build(
        cb: &mut Cb,
        c: &Consts,
        st: &mut St,
        p: &[ExprId],
        n_in: usize,
        stmt: &[ExprId],
    ) -> Res<Self> {
        let shape = usize::from(n_in == 8);
        let flag = Inputs::bools(cb, 1);
        let f = flag.id(0);
        let zero = cb.define_const(Challenge::ZERO);
        let one = cb.define_const(Challenge::ONE);
        st.require_phase(cb, f, &[1, 2]);
        constrain_zero_if(cb, f, st.ml);

        // Anchor: rec_a in P_E, σ_a opens rec_a.R, σ_a.note_root = root, a + δ = h with
        // 1 ≤ δ ≤ ANCHOR_WINDOW.
        let rec = Rec::alloc(cb)?;
        rec.check(cb, f, p);
        let sigma_a = Inputs::new(cb, crate::native::rho::SIGMA_LEN);
        touch(cb, &sigma_a.ids);
        let mut x = rec.h();
        x.extend_from_slice(&sigma_a.ids);
        let ra = s12_circuit(cb, DS_STATE, &x)?;
        constrain_slice_if(cb, f, &ra, &rec.field(rl::R, DIGEST));
        constrain_slice_if(
            cb,
            f,
            &sigma_a.ids[..WIDE],
            &stmt[pv::ROOT..pv::ROOT + WIDE],
        );
        anchor_window(cb, c, f, &st.h_limbs, &rec.h())?;
        let pid = cb.sub(stmt[pv::POOL_ID], one);
        constrain_zero_if(cb, f, pid);

        // Implied fee = FEE_TIERS[tier] · F_min(a) · nominal_weight(kind) < 2^64.
        let tier = Inputs::bools(cb, 4);
        let kind = Inputs::bools(cb, 2);
        let (fee, nominal) = implied_fee_circuit(
            cb,
            c,
            shape,
            f,
            &tier.ids,
            &kind.ids,
            &rec.field(rl::F_MIN, 8),
        )?;
        let off = pv::fee(n_in);
        constrain_slice_if(cb, f, &fee, &stmt[off..off + 4]);

        // Nullifier insertions, output appends.
        let mut nfs = Vec::with_capacity(n_in);
        for i in 0..n_in {
            let o = pv::nf(i);
            nfs.push(NfIns::build(cb, st, f, &stmt[o..o + DIG8])?);
        }
        let mut cms = Vec::with_capacity(2);
        for j in 0..2 {
            let o = pv::cm_out(n_in, j);
            cms.push(Append::build(cb, st, f, &stmt[o..o + WIDE])?);
        }

        // fees_acc += fee (< 2^128), weight_acc += nominal (< 2^64), phase = 2.
        let ff = scale(cb, f, &fee);
        let (fees, cy) = limb_add(cb, &st.fees, &ff)?;
        constrain_equal(cb, cy, zero);
        st.fees = fees;
        let nb = bits(cb, nominal, bits_for(c.nominal_max(shape)))?;
        let nl = limbs_of_bits(cb, &nb);
        let fnl = scale(cb, f, &nl);
        let (w, cy) = limb_add(cb, &st.weight, &fnl)?;
        constrain_equal(cb, cy, zero);
        st.weight = w;
        st.set_phase(cb, f, 2);
        Ok(Self {
            n_in,
            flag,
            rec,
            sigma_a,
            tier,
            kind,
            nfs,
            cms,
        })
    }

    /// The activity flag.
    pub fn flag(&self) -> ExprId {
        self.flag.id(0)
    }

    /// Fills the item (`None`: inactive).
    pub fn fill(&self, buf: &mut [Challenge], w: Option<&TxW>) -> Result<(), EpochError> {
        self.flag.set_bools(buf, &[w.is_some()])?;
        let Some(w) = w else {
            self.rec.fill(buf, None)?;
            return self.tier.set_onehot(buf, 0);
        };
        if w.nfs.len() != self.n_in {
            return Err(EpochError::Circuit(format!(
                "leaf witness: {} nullifier insertions for a {}-input transaction",
                w.nfs.len(),
                self.n_in
            )));
        }
        self.rec.fill(buf, Some(&w.anchor))?;
        self.sigma_a.set(buf, &w.sigma_a.elements())?;
        self.tier.set_onehot(buf, usize::from(w.fee_tier))?;
        self.kind
            .set_bools(buf, &[w.first_contact[0], w.first_contact[1]])?;
        for (g, n) in self.nfs.iter().zip(&w.nfs) {
            g.fill(buf, Some(n))?;
        }
        for (g, a) in self.cms.iter().zip(&w.cms) {
            g.fill(buf, Some(a))?;
        }
        Ok(())
    }
}

/// `a + δ = h` with `1 ≤ δ ≤ ANCHOR_WINDOW` under `flag` (limbs of `h` and `a`).
pub fn anchor_window(cb: &mut Cb, c: &Consts, flag: ExprId, h: &[ExprId], a: &[ExprId]) -> Res<()> {
    let one = cb.define_const(Challenge::ONE);
    let (delta, nb) = limb_sub(cb, h, a)?;
    let nnb = not(cb, nb);
    constrain_zero_if(cb, flag, nnb);
    for &d in &delta[1..] {
        constrain_zero_if(cb, flag, d);
    }
    let d1 = cb.sub(delta[0], one);
    let x1 = cb.mul(flag, d1);
    range(cb, x1, 8)?;
    let aw = constant(cb, c.anchor_window);
    let d2 = cb.sub(aw, delta[0]);
    let x2 = cb.mul(flag, d2);
    range(cb, x2, 8)
}

/// The implied fee `FEE_TIERS[tier] · F_min · nominal_weight(kind)` of a transaction of shape
/// `shape` (`0`: 2→2, `1`: 8→2) as 4 limbs, and its `nominal_weight`. `tier` is one-hot (4),
/// `kind` the booleans `[fc0, fc1]`, `f_min` the 8 limbs of `F_min`; under `flag` the
/// fee is `< 2^64` (`F_min < 2^64` and no carry above byte 7). The product is formed in bytes:
/// the multiplier `m = FEE_TIERS[tier] · nominal < 2^30` and `F_min`, columns `< 2^20`.
pub fn implied_fee_circuit(
    cb: &mut Cb,
    c: &Consts,
    shape: usize,
    flag: ExprId,
    tier: &[ExprId],
    kind: &[ExprId],
    f_min: &[ExprId],
) -> Res<(Vec<ExprId>, ExprId)> {
    let zero = cb.define_const(Challenge::ZERO);
    cb.assert_exactly_one(tier)?;
    let mut mult = zero;
    for (j, &t) in tier.iter().enumerate() {
        let k = constant(cb, c.fee_tiers[j]);
        mult = cb.mul_add(t, k, mult);
    }
    let fc = cb.add(kind[0], kind[1]);
    let kk = constant(cb, c.kem_weight);
    let kb = constant(cb, c.nominal_base[shape]);
    let nominal = cb.mul_add(fc, kk, kb);
    let m = cb.mul(mult, nominal);
    let tier_max = c.fee_tiers.iter().copied().max().unwrap_or(1);
    let m_bits = bits_for(c.nominal_max(shape) * tier_max);
    let mb = bits(cb, m, m_bits)?;
    let mbytes: Vec<ExprId> = mb.chunks(8).map(|ch| recompose(cb, ch)).collect();
    for &l in &f_min[4..] {
        constrain_zero_if(cb, flag, l);
    }
    let mut fbytes = Vec::with_capacity(8);
    for &l in &f_min[..4] {
        let b = bits(cb, l, 16)?;
        fbytes.push(recompose(cb, &b[..8]));
        fbytes.push(recompose(cb, &b[8..]));
    }
    let nm = mbytes.len();
    let mut carry = zero;
    let mut fee_bytes = Vec::with_capacity(8);
    for col in 0..nm + 8 {
        let mut s = if col <= 8 { carry } else { zero };
        for (i, &mi) in mbytes.iter().enumerate() {
            if let Some(j) = col.checked_sub(i)
                && let Some(&fj) = fbytes.get(j)
            {
                s = cb.mul_add(mi, fj, s);
            }
        }
        if col < 8 {
            let sb = bits(cb, s, 20)?;
            fee_bytes.push(recompose(cb, &sb[..8]));
            carry = recompose(cb, &sb[8..]);
        } else {
            constrain_zero_if(cb, flag, s);
        }
    }
    let k256 = constant(cb, 256);
    let fee = fee_bytes
        .chunks(2)
        .map(|b| cb.mul_add(b[1], k256, b[0]))
        .collect();
    Ok((fee, nominal))
}

/// `OR` of boolean flags (`0` for none).
pub fn any(cb: &mut Cb, flags: &[ExprId]) -> ExprId {
    let mut acc = cb.define_const(Challenge::ZERO);
    for (i, &f) in flags.iter().enumerate() {
        acc = if i == 0 { f } else { or(cb, acc, f) };
    }
    acc
}

/// Native check of the fee formula (as the circuit computes it): `None` if the fee is
/// `≥ 2^64` or the tier is invalid.
pub fn implied_fee(c: &Consts, shape: usize, tier: u8, fc: [bool; 2], f_min: u128) -> Option<u64> {
    let t = *c.fee_tiers.get(usize::from(tier))?;
    let v = u128::from(t)
        .checked_mul(u128::from(c.nominal(shape, fc)))?
        .checked_mul(f_min)?;
    u64::try_from(v).ok()
}
