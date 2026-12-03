//! Trace generation: lays the witness out into the 256 × 264 main trace (natural row order).
//!
//! Wires (values passed between hash invocations) are taken from the witness's claimed
//! intermediate values; sponge continuations and the Merkle chain use the actual permutation
//! outputs. Every permutation row is computed honestly from its input state, so a faulty witness
//! shows up exactly at the wire / check that the fault targets.

use num_traits::Zero;
use stwo::core::fields::m31::M31;

use crate::air::*;
use crate::hash::{m31, WIDE, ZERO};
use crate::p2::{perm_rows, RowWitness, HALF_FULL, PARTIAL, WIDTH};
use crate::witness::{children, Statement, TxWitness};

fn fresh(ds: u32, rate: &[M31]) -> [M31; WIDTH] {
    assert!(rate.len() <= 14);
    let mut st = [ZERO; WIDTH];
    st[..rate.len()].copy_from_slice(rate);
    st[14] = m31(ds);
    st
}

fn cont(prev_out: &[M31; WIDTH], data: &[M31]) -> [M31; WIDTH] {
    let mut st = *prev_out;
    for (l, d) in data.iter().enumerate() {
        st[l] = st[l] + *d;
    }
    st
}

fn cat(parts: &[&[M31]]) -> Vec<M31> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

fn write_row(dst: &mut [M31; N_MAIN], w: &RowWitness) {
    for l in 0..WIDTH {
        dst[c_st(l)] = w.st[l];
        for j in 0..HALF_FULL {
            dst[c_q(j, l)] = w.q[j][l];
            dst[c_s(j, l)] = w.s[j][l];
        }
    }
    for k in 0..PARTIAL {
        dst[c_pq(k)] = w.pq[k];
        dst[c_ps(k)] = w.ps[k];
    }
}

pub struct Builder {
    pub rows: Vec<[M31; N_MAIN]>,
    /// Permutation output (row B `after_full`) per slot.
    out: Vec<[M31; WIDTH]>,
    inp: Vec<[M31; WIDTH]>,
}

impl Builder {
    fn new() -> Self {
        Self {
            rows: vec![[M31::zero(); N_MAIN]; N_ROWS],
            out: vec![[ZERO; WIDTH]; N_SLOTS],
            inp: vec![[ZERO; WIDTH]; N_SLOTS],
        }
    }
    fn perm(&mut self, slot: usize, st: [M31; WIDTH]) -> [M31; WIDTH] {
        let (a, b) = perm_rows(st);
        write_row(&mut self.rows[2 * slot], &a);
        write_row(&mut self.rows[2 * slot + 1], &b);
        self.out[slot] = b.after_full;
        self.inp[slot] = st;
        b.after_full
    }
    fn set(&mut self, row: usize, col: usize, v: M31) {
        self.rows[row][col] = v;
    }
}

pub fn build_main_rows(w: &TxWitness, stmt: &Statement) -> Vec<[M31; N_MAIN]> {
    let mut b = Builder::new();
    for (i, inp) in w.inputs.iter().enumerate() {
        let base = in_base(i);
        b.perm(base + S_AK, fresh(1, &cat(&[&[m31(8)], &inp.sk])));
        b.perm(base + S_NK, fresh(2, &cat(&[&[m31(8)], &inp.sk])));
        let ok1 = b.perm(
            base + S_OK1,
            fresh(3, &cat(&[&[m31(17), ZERO], &inp.ak, &inp.nk[0..4]])),
        );
        b.perm(base + S_OK2, cont(&ok1, &inp.nk[4..8]));
        let nf1 = b.perm(
            base + S_NF1,
            fresh(6, &cat(&[&[m31(16)], &inp.nk, &inp.rho[0..5]])),
        );
        b.perm(base + S_NF2, cont(&nf1, &inp.rho[5..8]));
        b.perm(
            base + S_PD,
            fresh(4, &cat(&[&[m31(12)], &inp.ok, &inp.d, &[ZERO]])),
        );
        let cm1 = b.perm(
            base + S_CM1,
            fresh(5, &cat(&[&[m31(28)], &inp.pd, &inp.v, &inp.rho[0..1]])),
        );
        let cm2 = b.perm(base + S_CM2, cont(&cm1, &cat(&[&inp.rho[1..8], &inp.rcm[0..7]])));
        b.perm(base + S_CM3, cont(&cm2, &inp.rcm[7..8]));
        // Range-check decomposition of v.
        for l in 0..4 {
            let row = 2 * (base + S_CM1) + l;
            let x = inp.v[l].0;
            b.set(row, C_R0, m31(x & 0xff));
            b.set(row, C_R1, m31(x >> 8));
        }
        // Merkle path.
        let mut cur: [M31; WIDE] = inp.cm; // wire: claimed cm
        for lvl in 0..32 {
            let slot = base + S_MK0 + lvl;
            let (l, r) = children(&cur, &inp.path[lvl], inp.bits[lvl]);
            let mut st = [ZERO; WIDTH];
            st[..WIDE].copy_from_slice(&l);
            st[WIDE..2 * WIDE].copy_from_slice(&r);
            let out = b.perm(slot, st);
            b.set(2 * slot, C_AUX, inp.bits[lvl]);
            cur = std::array::from_fn(|k| out[k] + st[k]);
        }
        b.set(2 * (base + S_MKLAST) + 1, C_AUX, inp.dummy);
    }
    for (j, o) in w.outputs.iter().enumerate() {
        let base = out_base(j);
        b.perm(
            base,
            fresh(7, &cat(&[&[m31(9)], &stmt.nf[0], &[m31(j as u32)]])),
        );
        let c1 = b.perm(
            base + 1,
            fresh(5, &cat(&[&[m31(28)], &o.pd, &o.v, &o.rho[0..1]])),
        );
        let c2 = b.perm(base + 2, cont(&c1, &cat(&[&o.rho[1..8], &o.rcm[0..7]])));
        b.perm(base + 3, cont(&c2, &o.rcm[7..8]));
        for l in 0..4 {
            let row = 2 * (base + 1) + l;
            let x = o.v[l].0;
            b.set(row, C_R0, m31(x & 0xff));
            b.set(row, C_R1, m31(x >> 8));
        }
    }
    // Padding slots (including BAL): permutation of the zero state.
    for slot in BAL_SLOT..N_SLOTS {
        b.perm(slot, [ZERO; WIDTH]);
    }
    for k in 0..3 {
        let row = 2 * BAL_SLOT + k;
        let u = w.carries[k] + m31(16);
        b.set(row, C_R0, u);
        b.set(row, C_R1, u * m31(8));
    }
    // Multiplicities of the byte table (values ≥ 256 cannot be matched — the lookup fails).
    let mut mult = vec![0u32; N_ROWS];
    for r in 0..N_ROWS {
        for c in [C_R0, C_R1] {
            let v = b.rows[r][c].0 as usize;
            if v < 256 {
                mult[v] += 1;
            }
        }
    }
    for (r, m) in mult.into_iter().enumerate() {
        b.rows[r][C_MULT] = m31(m);
    }
    let _ = &b.inp;
    let _ = &b.out;
    b.rows
}
