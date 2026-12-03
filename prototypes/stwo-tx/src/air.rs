//! The transaction AIR.
//!
//! Layout: one component of 2^8 = 256 rows. Every Poseidon2 permutation occupies two consecutive
//! rows (A = even, B = odd), see [`crate::p2::perm_rows`]; 128 permutation slots, 92 used.
//! All constraints have degree ≤ 3 (the maximum Stwo 2.3.0's lifted protocol supports with
//! `max_constraint_log_degree_bound = log_size + 1`).
//!
//! The constraints are written once, generically over [`Cx`], and used by
//! (a) the Stwo evaluator, (b) a native row checker used by the negative tests to show that a
//! faulty witness violates exactly the intended constraint, and (c) a recorder that computes the
//! mask offsets per column.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::{Add, Mul, Sub};
use std::sync::OnceLock;

use num_traits::{One, Zero};
use stwo::core::fields::m31::{BaseField, M31};
use stwo::core::fields::qm31::SecureField;
use stwo_constraint_framework::preprocessed_columns::PreProcessedColumnId;
use stwo_constraint_framework::{relation, EvalAtRow, FrameworkComponent, FrameworkEval, RelationEntry};

use crate::hash::{DIGEST, WIDE};
use crate::p2::{self, external_linear, internal_linear, HALF_FULL, PARTIAL, WIDTH};
use crate::witness::Statement;

pub const LOG_N_ROWS: u32 = 8;
pub const N_ROWS: usize = 1 << LOG_N_ROWS;
pub const N_SLOTS: usize = N_ROWS / 2;

// ---------- main trace columns ----------
pub const fn c_st(l: usize) -> usize {
    l
}
pub const fn c_q(j: usize, l: usize) -> usize {
    WIDTH + 2 * WIDTH * j + l
}
pub const fn c_s(j: usize, l: usize) -> usize {
    2 * WIDTH + 2 * WIDTH * j + l
}
pub const C_PART: usize = WIDTH + 2 * WIDTH * HALF_FULL; // 216
pub const fn c_pq(k: usize) -> usize {
    C_PART + 2 * k
}
pub const fn c_ps(k: usize) -> usize {
    C_PART + 2 * k + 1
}
pub const C_AUX: usize = C_PART + 2 * PARTIAL; // 260
pub const C_R0: usize = C_AUX + 1;
pub const C_R1: usize = C_AUX + 2;
pub const C_MULT: usize = C_AUX + 3;
pub const N_MAIN: usize = C_AUX + 4; // 264

// ---------- preprocessed columns ----------
pub const P_H: usize = 0;
pub const P_BYTE: usize = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(usize)]
pub enum Role {
    Ak = 2,
    Nk,
    Ok1,
    Ok2,
    Nf1,
    Nf2In0,
    Nf2In1,
    Pd,
    Cm1,
    Cm2,
    Cm3,
    Mk0,
    MkN,
    MkLast,
    Rho0,
    Rho1,
    Ocm1,
    Ocm2,
    Ocm3Out0,
    Ocm3Out1,
    Bal,
}
pub const N_PRE: usize = Role::Bal as usize + 1;
pub const ALL_ROLES: [Role; N_PRE - 2] = [
    Role::Ak,
    Role::Nk,
    Role::Ok1,
    Role::Ok2,
    Role::Nf1,
    Role::Nf2In0,
    Role::Nf2In1,
    Role::Pd,
    Role::Cm1,
    Role::Cm2,
    Role::Cm3,
    Role::Mk0,
    Role::MkN,
    Role::MkLast,
    Role::Rho0,
    Role::Rho1,
    Role::Ocm1,
    Role::Ocm2,
    Role::Ocm3Out0,
    Role::Ocm3Out1,
    Role::Bal,
];

pub fn pre_name(p: usize) -> String {
    match p {
        P_H => "tx_h".into(),
        P_BYTE => "tx_byte".into(),
        _ => format!("tx_sel_{:?}", ALL_ROLES[p - 2]),
    }
}
pub fn pre_ids() -> Vec<PreProcessedColumnId> {
    (0..N_PRE).map(|p| PreProcessedColumnId { id: pre_name(p) }).collect()
}

// ---------- slot layout ----------
pub const IN_SLOTS: usize = 42;
pub const fn in_base(i: usize) -> usize {
    IN_SLOTS * i
}
pub const OUT_BASE: usize = 2 * IN_SLOTS; // 84
pub const fn out_base(j: usize) -> usize {
    OUT_BASE + 4 * j
}
pub const BAL_SLOT: usize = OUT_BASE + 8; // 92
// Offsets within an input block.
pub const S_AK: usize = 0;
pub const S_NK: usize = 1;
pub const S_OK1: usize = 2;
pub const S_OK2: usize = 3;
pub const S_NF1: usize = 4;
pub const S_NF2: usize = 5;
pub const S_PD: usize = 6;
pub const S_CM1: usize = 7;
pub const S_CM2: usize = 8;
pub const S_CM3: usize = 9;
pub const S_MK0: usize = 10;
pub const S_MKLAST: usize = 41;

/// Roles of each slot (several selectors may be set on the same A row).
pub fn slot_roles() -> Vec<Vec<Role>> {
    let mut r = vec![Vec::new(); N_SLOTS];
    for i in 0..2 {
        let b = in_base(i);
        r[b + S_AK].push(Role::Ak);
        r[b + S_NK].push(Role::Nk);
        r[b + S_OK1].push(Role::Ok1);
        r[b + S_OK2].push(Role::Ok2);
        r[b + S_NF1].push(Role::Nf1);
        r[b + S_NF2].push(if i == 0 { Role::Nf2In0 } else { Role::Nf2In1 });
        r[b + S_PD].push(Role::Pd);
        r[b + S_CM1].push(Role::Cm1);
        r[b + S_CM2].push(Role::Cm2);
        r[b + S_CM3].push(Role::Cm3);
        r[b + S_MK0].push(Role::Mk0);
        for l in 1..32 {
            r[b + S_MK0 + l].push(Role::MkN);
        }
        r[b + S_MKLAST].push(Role::MkLast);
    }
    for j in 0..2 {
        let b = out_base(j);
        r[b].push(if j == 0 { Role::Rho0 } else { Role::Rho1 });
        r[b + 1].push(Role::Ocm1);
        r[b + 2].push(Role::Ocm2);
        r[b + 3].push(if j == 0 { Role::Ocm3Out0 } else { Role::Ocm3Out1 });
    }
    r[BAL_SLOT].push(Role::Bal);
    r
}

/// Preprocessed columns in natural row order.
pub fn preprocessed_rows() -> Vec<[M31; N_PRE]> {
    let roles = slot_roles();
    (0..N_ROWS)
        .map(|row| {
            let mut v = [M31::zero(); N_PRE];
            v[P_H] = if row % 2 == 0 { M31::one() } else { M31::zero() };
            v[P_BYTE] = M31::from_u32_unchecked(row as u32);
            if row % 2 == 0 {
                for role in &roles[row / 2] {
                    v[*role as usize] = M31::one();
                }
            }
            v
        })
        .collect()
}

// ---------- the constraint system ----------

/// Spec constraint labels (04 §4.2). "perm" = Poseidon2 round constraints.
pub type Label = &'static str;

pub trait Val:
    Clone
    + Add<Self, Output = Self>
    + Sub<Self, Output = Self>
    + Mul<Self, Output = Self>
    + Mul<BaseField, Output = Self>
    + From<BaseField>
{
}
impl<T> Val for T where
    T: Clone
        + Add<T, Output = T>
        + Sub<T, Output = T>
        + Mul<T, Output = T>
        + Mul<BaseField, Output = T>
        + From<BaseField>
{
}

pub trait Cx {
    type T: Val;
    fn col(&mut self, c: usize, off: isize) -> Self::T;
    fn pre(&mut self, p: usize) -> Self::T;
    fn add(&mut self, label: Label, e: Self::T);
}

/// Public values used as constants by the constraints.
#[derive(Clone, Debug)]
pub struct PubConsts {
    pub root: [M31; WIDE],
    pub nf: [[M31; DIGEST]; 2],
    pub cm_out: [[M31; WIDE]; 2],
    pub fee: [M31; 4],
}
impl PubConsts {
    pub fn from_statement(s: &Statement) -> Self {
        Self {
            root: s.root,
            nf: s.nf,
            cm_out: s.cm_out,
            fee: s.fee,
        }
    }
    pub fn zero() -> Self {
        Self {
            root: [M31::zero(); WIDE],
            nf: [[M31::zero(); DIGEST]; 2],
            cm_out: [[M31::zero(); WIDE]; 2],
            fee: [M31::zero(); 4],
        }
    }
}

fn k<T: Val>(x: u32) -> T {
    T::from(M31::from_u32_unchecked(x))
}

struct G<'a, C: Cx> {
    cx: &'a mut C,
    ycache: HashMap<isize, [C::T; WIDTH]>,
}

impl<'a, C: Cx> G<'a, C> {
    /// Input state of the slot `delta` permutations before the current one (A row).
    fn st(&mut self, delta: isize, l: usize) -> C::T {
        self.cx.col(c_st(l), -2 * delta)
    }
    /// Output state of the slot `delta` permutations before the current one (on its B row).
    fn y(&mut self, delta: isize, l: usize) -> C::T {
        let off = -2 * delta + 1;
        if !self.ycache.contains_key(&off) {
            let s: [C::T; WIDTH] = std::array::from_fn(|i| self.cx.col(c_s(HALF_FULL - 1, i), off));
            let y = external_linear(&s);
            self.ycache.insert(off, y);
        }
        self.ycache[&off][l].clone()
    }
    fn sel(&mut self, r: Role) -> C::T {
        self.cx.pre(r as usize)
    }
    fn add(&mut self, label: Label, e: C::T) {
        self.cx.add(label, e)
    }

    /// First-chunk sponge permutation: rate positions per `rate` (None = free witness),
    /// state[14] = ds, state[15..24] = 0.
    fn fresh(&mut self, sel: &C::T, label: Label, ds: u32, rate: [Option<C::T>; 14]) {
        for (l, target) in rate.into_iter().enumerate() {
            if let Some(t) = target {
                let e = sel.clone() * (self.st(0, l) - t);
                self.add(label, e);
            }
        }
        let e = sel.clone() * (self.st(0, 14) - k(ds));
        self.add(label, e);
        for l in 15..WIDTH {
            let e = sel.clone() * self.st(0, l);
            self.add(label, e);
        }
    }

    /// Continuation permutation: st[l] = Y(prev)[l] + data[l] for l < 14 (None = free data),
    /// st[l] = Y(prev)[l] for l ≥ 14.
    fn cont(&mut self, sel: &C::T, label: Label, data: [Option<C::T>; 14]) {
        for (l, d) in data.into_iter().enumerate() {
            if let Some(d) = d {
                let e = sel.clone() * (self.st(0, l) - self.y(1, l) - d);
                self.add(label, e);
            }
        }
        for l in 14..WIDTH {
            let e = sel.clone() * (self.st(0, l) - self.y(1, l));
            self.add(label, e);
        }
    }
}

fn none14<T>() -> [Option<T>; 14] {
    std::array::from_fn(|_| None)
}

pub fn eval_constraints<C: Cx>(cx: &mut C, pc: &PubConsts) {
    let one: C::T = k(1);
    // ---------------- Poseidon2 rows ----------------
    let c = p2::constants();
    let h = cx.pre(P_H);
    let st: [C::T; WIDTH] = std::array::from_fn(|l| cx.col(c_st(l), 0));
    let x_start = external_linear(&st);
    let mut x = x_start.clone();
    for j in 0..HALF_FULL {
        let mut s_j: Vec<C::T> = Vec::with_capacity(WIDTH);
        for l in 0..WIDTH {
            let rc = h.clone() * (c.ext_init[j][l] - c.ext_term[j][l]) + C::T::from(c.ext_term[j][l]);
            let t = x[l].clone() + rc;
            let q = cx.col(c_q(j, l), 0);
            let s = cx.col(c_s(j, l), 0);
            cx.add("perm", q.clone() - t.clone() * t.clone());
            cx.add("perm", s.clone() - q.clone() * q * t);
            s_j.push(s);
        }
        let s_arr: [C::T; WIDTH] = s_j.try_into().unwrap_or_else(|_| unreachable!());
        x = external_linear(&s_arr);
    }
    for kk in 0..PARTIAL {
        let t = x[0].clone() + C::T::from(c.internal[kk]);
        let pq = cx.col(c_pq(kk), 0);
        let ps = cx.col(c_ps(kk), 0);
        cx.add("perm", pq.clone() - t.clone() * t.clone());
        cx.add("perm", ps.clone() - pq.clone() * pq * t);
        x[0] = ps;
        x = internal_linear(&x);
    }
    // Row B: M_E(st) equals row A's state after the partial rounds.
    {
        let s_prev: [C::T; WIDTH] = std::array::from_fn(|l| cx.col(c_s(HALF_FULL - 1, l), -1));
        let mut xp = external_linear(&s_prev);
        for kk in 0..PARTIAL {
            xp[0] = cx.col(c_ps(kk), -1);
            xp = internal_linear(&xp);
        }
        let not_h = one.clone() - h.clone();
        for l in 0..WIDTH {
            cx.add("perm", not_h.clone() * (x_start[l].clone() - xp[l].clone()));
        }
    }

    // ---------------- wiring (glue) ----------------
    let mut g = G {
        cx,
        ycache: HashMap::new(),
    };
    let s = |x: u32| -> Option<C::T> { Some(k(x)) };

    // Input notes. Distances are in permutation slots (see slot layout).
    // AK: ak = Hs(DS_AK, sk): [8, sk, 0^5].
    let sel = g.sel(Role::Ak);
    let mut r = none14();
    r[0] = s(8);
    for l in 9..14 {
        r[l] = s(0);
    }
    g.fresh(&sel, "c1", 1, r);
    // NK: nk = Hs(DS_NK, sk), same sk as AK (one slot back).
    let sel = g.sel(Role::Nk);
    let mut r = none14();
    r[0] = s(8);
    for l in 1..9 {
        r[l] = Some(g.st(1, l));
    }
    for l in 9..14 {
        r[l] = s(0);
    }
    g.fresh(&sel, "c1", 2, r);
    // OK1: [17, 0, ak (Y of AK, 2 back), nk[0..4] (Y of NK, 1 back)].
    let sel = g.sel(Role::Ok1);
    let mut r = none14();
    r[0] = s(17);
    r[1] = s(0);
    for l in 0..8 {
        r[2 + l] = Some(g.y(2, l));
    }
    for l in 0..4 {
        r[10 + l] = Some(g.y(1, l));
    }
    // ak/nk wires carry the outputs of constraint 1; the structure is constraint 2.
    {
        // Split labels: wires of ak/nk -> "c1", constants -> "c2".
        let mut rs = none14();
        let mut rw = none14();
        for (l, v) in r.into_iter().enumerate() {
            if (2..14).contains(&l) {
                rw[l] = v;
            } else {
                rs[l] = v;
            }
        }
        g.fresh(&sel, "c2", 3, rs);
        for (l, v) in rw.into_iter().enumerate() {
            if let Some(t) = v {
                let e = sel.clone() * (g.st(0, l) - t);
                g.add("c1", e);
            }
        }
    }
    // OK2: continuation with nk[4..8] (Y of NK, 2 back), then zero padding.
    let sel = g.sel(Role::Ok2);
    let mut d = none14();
    for l in 0..4 {
        d[l] = Some(g.y(2, 4 + l));
    }
    for l in 4..14 {
        d[l] = s(0);
    }
    {
        let mut dw = none14();
        let mut ds = none14();
        for (l, v) in d.into_iter().enumerate() {
            if l < 4 {
                dw[l] = v;
            } else {
                ds[l] = v;
            }
        }
        g.cont(&sel, "c2", ds);
        for (l, v) in dw.into_iter().enumerate() {
            if let Some(t) = v {
                let e = sel.clone() * (g.st(0, l) - g.y(1, l) - t);
                g.add("c1", e);
            }
        }
    }
    // NF1: [16, nk (Y of NK, 3 back), rho[0..5] free].
    let sel = g.sel(Role::Nf1);
    let mut r = none14();
    r[0] = s(16);
    g.fresh(&sel, "c5", 6, r);
    for l in 0..8 {
        let e = sel.clone() * (g.st(0, 1 + l) - g.y(3, l));
        g.add("c1", e);
    }
    // NF2: continuation with rho[5..8] free, zero padding; nf = Y must equal public nf[i].
    let sel0 = g.sel(Role::Nf2In0);
    let sel1 = g.sel(Role::Nf2In1);
    let sel = sel0.clone() + sel1.clone();
    let mut d = none14();
    for l in 3..14 {
        d[l] = s(0);
    }
    g.cont(&sel, "c5", d);
    for l in 0..DIGEST {
        let e = sel0.clone() * (g.y(0, l) - C::T::from(pc.nf[0][l]))
            + sel1.clone() * (g.y(0, l) - C::T::from(pc.nf[1][l]));
        g.add("c5", e);
    }
    // PD: [12, ok (Y of OK2, 3 back), d free, 0].
    let sel = g.sel(Role::Pd);
    let mut r = none14();
    r[0] = s(12);
    r[13] = s(0);
    g.fresh(&sel, "c3", 4, r);
    for l in 0..8 {
        let e = sel.clone() * (g.st(0, 1 + l) - g.y(3, l));
        g.add("c2", e);
    }
    // CM1: [28, pd (Y of PD, 1 back), v free (range-checked), rho0 = NF1.st[9] (3 back)].
    let sel = g.sel(Role::Cm1);
    let mut r = none14();
    r[0] = s(28);
    r[13] = Some(g.st(3, 9));
    g.fresh(&sel, "c4", 5, r);
    for l in 0..8 {
        let e = sel.clone() * (g.st(0, 1 + l) - g.y(1, l));
        g.add("c3", e);
    }
    // CM2: data = [rho1..4 (NF1.st[10..14], 4 back), rho5..7 (NF2 data: NF2.st[0..3] −
    // Y(NF1)[0..3], 3 and 4 back), rcm0..6 free].
    let sel = g.sel(Role::Cm2);
    let mut d = none14();
    for l in 0..4 {
        d[l] = Some(g.st(4, 10 + l));
    }
    for l in 0..3 {
        d[4 + l] = Some(g.st(3, l) - g.y(4, l));
    }
    g.cont(&sel, "c4", d);
    // CM3: data = [rcm7 free, 0^13].
    let sel = g.sel(Role::Cm3);
    let mut d = none14();
    for l in 1..14 {
        d[l] = s(0);
    }
    g.cont(&sel, "c4", d);
    // Range-check decomposition of v (rows CM1.A + l, l = 0..3) — CM1 and OCM1.
    let sel_cm1 = g.sel(Role::Cm1);
    let sel_ocm1 = g.sel(Role::Ocm1);
    let sel_v = sel_cm1 + sel_ocm1;
    for l in 0..4 {
        let r0 = g.cx.col(C_R0, l as isize);
        let r1 = g.cx.col(C_R1, l as isize);
        let e = sel_v.clone() * (g.st(0, 9 + l) - r0 - r1 * M31::from_u32_unchecked(256));
        g.add("c10", e);
    }

    // Merkle path.
    let sel_mk0 = g.sel(Role::Mk0);
    let sel_mkn = g.sel(Role::MkN);
    let b = g.cx.col(C_AUX, 0);
    let nb = one.clone() - b.clone();
    for l in 0..WIDE {
        let cur0 = g.y(1, l); // cm = Y of CM3
        let curn = g.y(1, l) + g.st(1, l); // H2 feed-forward of the previous level
        let left = g.st(0, l);
        let right = g.st(0, WIDE + l);
        let e0 = sel_mk0.clone()
            * (nb.clone() * (left.clone() - cur0.clone()) + b.clone() * (right.clone() - cur0));
        g.add("c4", e0);
        let en = sel_mkn.clone()
            * (nb.clone() * (left - curn.clone()) + b.clone() * (right - curn));
        g.add("c6", en);
    }
    let sel_mk = sel_mk0 + sel_mkn;
    for l in 2 * WIDE..WIDTH {
        let e = sel_mk.clone() * g.st(0, l);
        g.add("c6", e);
    }
    g.add("c7", sel_mk * b.clone() * nb);
    // Root / dummy (last level; dummy flag in AUX of the B row).
    let sel = g.sel(Role::MkLast);
    let dm = g.cx.col(C_AUX, 1);
    let ndm = one.clone() - dm.clone();
    g.add("c7", sel.clone() * dm.clone() * ndm.clone());
    for l in 0..WIDE {
        let node = g.y(0, l) + g.st(0, l);
        let e = sel.clone() * ndm.clone() * (node - C::T::from(pc.root[l]));
        g.add("c6", e);
    }
    let dv = (S_MKLAST - S_CM1) as isize;
    for l in 0..4 {
        let e = sel.clone() * dm.clone() * g.st(dv, 9 + l);
        g.add("c6", e);
    }

    // Outputs.
    let sel0 = g.sel(Role::Rho0);
    let sel1 = g.sel(Role::Rho1);
    let sel = sel0.clone() + sel1.clone();
    let mut r = none14();
    r[0] = s(9);
    for l in 0..8 {
        r[1 + l] = Some(C::T::from(pc.nf[0][l]));
    }
    for l in 10..14 {
        r[l] = s(0);
    }
    g.fresh(&sel, "c8", 7, r);
    // st[9] = j: Rho0 -> 0, Rho1 -> 1.
    let e = sel0 * g.st(0, 9) + sel1 * (g.st(0, 9) - one.clone());
    g.add("c8", e);
    // OCM1: [28, pd free, v free, rho_out[0] = Y(RHO)[0] (1 back)].
    let sel = g.sel(Role::Ocm1);
    let mut r = none14();
    r[0] = s(28);
    g.fresh(&sel, "c9", 5, r);
    let e = sel.clone() * (g.st(0, 13) - g.y(1, 0));
    g.add("c8", e);
    // OCM2: data = [rho_out[1..8] (Y(RHO), 2 back), rcm free].
    let sel = g.sel(Role::Ocm2);
    g.cont(&sel, "c9", none14());
    for l in 0..7 {
        let e = sel.clone() * (g.st(0, l) - g.y(1, l) - g.y(2, 1 + l));
        g.add("c8", e);
    }
    // OCM3: data = [rcm7, 0^13]; Y = public cm_out[j].
    let sel0 = g.sel(Role::Ocm3Out0);
    let sel1 = g.sel(Role::Ocm3Out1);
    let sel = sel0.clone() + sel1.clone();
    let mut d = none14();
    for l in 1..14 {
        d[l] = s(0);
    }
    g.cont(&sel, "c9", d);
    for l in 0..WIDE {
        let e = sel0.clone() * (g.y(0, l) - C::T::from(pc.cm_out[0][l]))
            + sel1.clone() * (g.y(0, l) - C::T::from(pc.cm_out[1][l]));
        g.add("c9", e);
    }

    // Balance (constraint 11) at the BAL slot. Carries u_k = c_k + 16 in R0 (rows +k),
    // R1 = 8·u_k; both range-checked as bytes => u_k ∈ [0, 32).
    let sel = g.sel(Role::Bal);
    let d_in0 = (BAL_SLOT - (in_base(0) + S_CM1)) as isize;
    let d_in1 = (BAL_SLOT - (in_base(1) + S_CM1)) as isize;
    let d_out0 = (BAL_SLOT - (out_base(0) + 1)) as isize;
    let d_out1 = (BAL_SLOT - (out_base(1) + 1)) as isize;
    let mut carry: Vec<C::T> = Vec::new();
    for kk in 0..3 {
        let u = g.cx.col(C_R0, kk as isize);
        let u8 = g.cx.col(C_R1, kk as isize);
        g.add("c11", sel.clone() * (u8 - u.clone() * M31::from_u32_unchecked(8)));
        carry.push(u - k(16));
    }
    for kk in 0..4 {
        let s_in = g.st(d_in0, 9 + kk) + g.st(d_in1, 9 + kk);
        let s_out = g.st(d_out0, 9 + kk) + g.st(d_out1, 9 + kk) + C::T::from(pc.fee[kk]);
        let mut e = s_in - s_out;
        if kk > 0 {
            e = e + carry[kk - 1].clone();
        }
        if kk < 3 {
            e = e - carry[kk].clone() * M31::from_u32_unchecked(1 << 16);
        }
        g.add("c11", sel.clone() * e);
    }
}

// ---------- mask offsets (recorded once) ----------

struct Recorder {
    offs: BTreeMap<usize, BTreeSet<isize>>,
}
impl Cx for Recorder {
    type T = M31;
    fn col(&mut self, c: usize, off: isize) -> M31 {
        self.offs.entry(c).or_default().insert(off);
        M31::zero()
    }
    fn pre(&mut self, _p: usize) -> M31 {
        M31::zero()
    }
    fn add(&mut self, _label: Label, _e: M31) {}
}

/// Mask offsets used for each main-trace column (sorted).
pub fn mask_offsets() -> &'static Vec<Vec<isize>> {
    static O: OnceLock<Vec<Vec<isize>>> = OnceLock::new();
    O.get_or_init(|| {
        let mut r = Recorder {
            offs: BTreeMap::new(),
        };
        eval_constraints(&mut r, &PubConsts::zero());
        for c in [C_R0, C_R1, C_MULT] {
            r.offs.entry(c).or_default().insert(0);
        }
        (0..N_MAIN)
            .map(|c| {
                let v: Vec<isize> = r.offs.get(&c).map(|s| s.iter().copied().collect()).unwrap_or_default();
                assert!(!v.is_empty(), "column {c} unused");
                v
            })
            .collect()
    })
}

// ---------- native checker (for tests and debugging) ----------

pub struct NativeCx<'a> {
    pub rows: &'a [[M31; N_MAIN]],
    pub pre: &'a [[M31; N_PRE]],
    pub r: usize,
    pub fails: BTreeSet<Label>,
}
impl Cx for NativeCx<'_> {
    type T = M31;
    fn col(&mut self, c: usize, off: isize) -> M31 {
        let n = self.rows.len() as isize;
        let idx = (self.r as isize + off).rem_euclid(n) as usize;
        self.rows[idx][c]
    }
    fn pre(&mut self, p: usize) -> M31 {
        self.pre[self.r][p]
    }
    fn add(&mut self, label: Label, e: M31) {
        if e != M31::zero() {
            self.fails.insert(label);
        }
    }
}

/// Returns the labels of all violated constraints (including the byte range checks of the
/// lookup: "c10" for value limbs, "c11" for carries).
pub fn check_native(rows: &[[M31; N_MAIN]], pc: &PubConsts) -> BTreeSet<Label> {
    let pre = preprocessed_rows();
    let mut fails = BTreeSet::new();
    for r in 0..rows.len() {
        let mut cx = NativeCx {
            rows,
            pre: &pre,
            r,
            fails: BTreeSet::new(),
        };
        eval_constraints(&mut cx, pc);
        fails.extend(cx.fails);
    }
    // Lookup: every R0/R1 entry must be a byte (multiplicities are derived from the trace).
    let bal_rows = 2 * BAL_SLOT..2 * BAL_SLOT + 3;
    for (r, row) in rows.iter().enumerate() {
        if row[C_R0].0 >= 256 || row[C_R1].0 >= 256 {
            fails.insert(if bal_rows.contains(&r) { "c11" } else { "c10" });
        }
    }
    fails
}

// ---------- Stwo component ----------

relation!(ByteRelation, 1);

#[derive(Clone)]
pub struct TxEval {
    pub pc: PubConsts,
    pub rel: ByteRelation,
    pub claimed_sum: SecureField,
}

struct StwoCx<'a, E: EvalAtRow> {
    eval: &'a mut E,
    masks: &'a HashMap<(usize, isize), E::F>,
    pre: &'a [E::F],
}
impl<E: EvalAtRow> Cx for StwoCx<'_, E> {
    type T = E::F;
    fn col(&mut self, c: usize, off: isize) -> E::F {
        self.masks[&(c, off)].clone()
    }
    fn pre(&mut self, p: usize) -> E::F {
        self.pre[p].clone()
    }
    fn add(&mut self, _label: Label, e: E::F) {
        self.eval.add_constraint(e);
    }
}

macro_rules! fetch_n {
    ($eval:expr, $offs:expr, $($n:literal),*) => {
        match $offs.len() {
            $($n => {
                let arr: [isize; $n] = $offs.try_into().unwrap();
                $eval.next_interaction_mask(stwo_constraint_framework::ORIGINAL_TRACE_IDX, arr).to_vec()
            })*
            n => panic!("unsupported number of mask offsets: {n}"),
        }
    };
}

fn fetch<E: EvalAtRow>(eval: &mut E, offs: &[isize]) -> Vec<E::F> {
    fetch_n!(eval, offs, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
}

impl FrameworkEval for TxEval {
    fn log_size(&self) -> u32 {
        LOG_N_ROWS
    }
    fn max_constraint_log_degree_bound(&self) -> u32 {
        LOG_N_ROWS + 1
    }
    fn evaluate<E: EvalAtRow>(&self, mut eval: E) -> E {
        let pre: Vec<E::F> = (0..N_PRE)
            .map(|p| eval.get_preprocessed_column(PreProcessedColumnId { id: pre_name(p) }))
            .collect();
        let offsets = mask_offsets();
        let mut masks: HashMap<(usize, isize), E::F> = HashMap::new();
        for (c, offs) in offsets.iter().enumerate() {
            let vals = fetch(&mut eval, offs);
            for (o, v) in offs.iter().zip(vals) {
                masks.insert((c, *o), v);
            }
        }
        {
            let mut cx = StwoCx {
                eval: &mut eval,
                masks: &masks,
                pre: &pre,
            };
            eval_constraints(&mut cx, &self.pc);
        }
        // Byte range lookup: +1/(R0), +1/(R1) (one batch), −MULT/(BYTE) (second batch).
        let r0 = masks[&(C_R0, 0)].clone();
        let r1 = masks[&(C_R1, 0)].clone();
        let mult = masks[&(C_MULT, 0)].clone();
        let byte = pre[P_BYTE].clone();
        eval.add_to_relation(RelationEntry::new(&self.rel, E::EF::one(), &[r0]));
        eval.add_to_relation(RelationEntry::new(&self.rel, E::EF::one(), &[r1]));
        eval.add_to_relation(RelationEntry::new(&self.rel, -E::EF::from(mult), &[byte]));
        eval.finalize_logup_batched(&vec![0, 0, 1]);
        eval
    }
}

pub type TxComponent = FrameworkComponent<TxEval>;
