//! Trace layout: one Poseidon2 permutation per row, plus a few register columns.
//!
//! Columns
//! ```text
//!   [0, P2_WIDTH)          Poseidon2 permutation columns (p3-poseidon2-air layout);
//!                          IN = inputs[0..24], OUT = post-state of the last full round
//!   NK   (8)               nk register, constant within an input segment
//!   RHO  (8)               rho register, constant within a segment (input: witness rho;
//!                          output: rho_out_j, assigned from the RHO row)
//!   VALS (16)              value limbs v_in0, v_in1, v_out0, v_out1 (global, constant)
//!   D    (2)               dummy flags of the two inputs (global, constant)
//!   BIT  (1)               Merkle position bit of the current level
//! ```
//!
//! Rows (2→2), 113 used, padded to a power of two (≥ 128):
//! ```text
//!   input i (42 rows, base 42·i): NK, AK, OK1, OK2, PD, CM1, CM2, CM3, MERKLE×32, NF1, NF2
//!   output j (4 rows, base 84+4j): RHO, OCM1, OCM2, OCM3
//!   92..112   RC(m), m = 0..20: 16-bit range check of VALS[m] (m < 16) or fee[m-16]
//!   112       BAL: balance with signed carries (bits of c_k + 16 in IN[0..15])
//!   113..     PAD (unconstrained permutations)
//! ```
//! Row selectors are periodic columns (period = trace height), so they are not committed.

use core::borrow::Borrow;

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS, KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_24,
    KOALABEAR_S_BOX_DEGREE,
};
use p3_poseidon2_air::{Poseidon2Cols, num_cols};

use crate::F;

pub const SBOX_DEGREE: u64 = KOALABEAR_S_BOX_DEGREE;
pub const SBOX_REGISTERS: usize = 0;
pub const HALF_FULL_ROUNDS: usize = KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS;
pub const PARTIAL_ROUNDS: usize = KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_24;
pub const P2_WIDTH: usize =
    num_cols::<24, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS>();

pub const IN: usize = 0;
pub const NK: usize = P2_WIDTH;
pub const RHO: usize = NK + 8;
pub const VALS: usize = RHO + 8;
pub const D: usize = VALS + 16;
pub const BIT: usize = D + 2;
pub const TRACE_WIDTH: usize = BIT + 1;

/// Column offset of the permutation output (post-state of the last full round).
pub fn out_offset() -> usize {
    let idx: Vec<usize> = (0..P2_WIDTH).collect();
    let cols: &Poseidon2Cols<
        usize,
        24,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
    > = idx[..].borrow();
    let off = cols.ending_full_rounds[HALF_FULL_ROUNDS - 1].post[0];
    debug_assert!(
        (0..24).all(|k| cols.ending_full_rounds[HALF_FULL_ROUNDS - 1].post[k] == off + k)
    );
    debug_assert!((0..24).all(|k| cols.inputs[k] == k));
    off
}

pub const ROWS_PER_INPUT: usize = 42;
pub const MERKLE_DEPTH: usize = 32;
pub const NUM_RC: usize = 20;
pub const OUT_BASE: usize = 2 * ROWS_PER_INPUT;
pub const RC_BASE: usize = OUT_BASE + 8;
pub const BAL_ROW: usize = RC_BASE + NUM_RC;
pub const USED_ROWS: usize = BAL_ROW + 1;
pub const MIN_HEIGHT: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ty {
    Nk,
    Ak,
    Ok1,
    Ok2,
    Pd,
    Cm1,
    Cm2,
    Cm3,
    Merkle(usize),
    Nf1,
    Nf2,
    Rho,
    Ocm1,
    Ocm2,
    Ocm3,
    Rc(usize),
    Bal,
    Pad,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg {
    In(usize),
    Out(usize),
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowKind {
    pub ty: Ty,
    pub seg: Seg,
}

pub fn input_row_types() -> Vec<Ty> {
    let mut v = vec![
        Ty::Nk,
        Ty::Ak,
        Ty::Ok1,
        Ty::Ok2,
        Ty::Pd,
        Ty::Cm1,
        Ty::Cm2,
        Ty::Cm3,
    ];
    v.extend((0..MERKLE_DEPTH).map(Ty::Merkle));
    v.extend([Ty::Nf1, Ty::Nf2]);
    assert_eq!(v.len(), ROWS_PER_INPUT);
    v
}

/// Row schedule for a trace of `height` rows.
pub fn schedule(height: usize) -> Vec<RowKind> {
    assert!(height.is_power_of_two() && height >= MIN_HEIGHT);
    let mut rows = Vec::with_capacity(height);
    for i in 0..2 {
        rows.extend(input_row_types().into_iter().map(|ty| RowKind {
            ty,
            seg: Seg::In(i),
        }));
    }
    for j in 0..2 {
        rows.extend([Ty::Rho, Ty::Ocm1, Ty::Ocm2, Ty::Ocm3].map(|ty| RowKind {
            ty,
            seg: Seg::Out(j),
        }));
    }
    rows.extend((0..NUM_RC).map(|m| RowKind {
        ty: Ty::Rc(m),
        seg: Seg::None,
    }));
    rows.push(RowKind {
        ty: Ty::Bal,
        seg: Seg::None,
    });
    assert_eq!(rows.len(), USED_ROWS);
    rows.resize(
        height,
        RowKind {
            ty: Ty::Pad,
            seg: Seg::None,
        },
    );
    rows
}

/// Periodic selector columns. `L*` selectors refer to the current row, `N*` selectors are 1 on
/// row r iff row r+1 (cyclically) has the given type; constraints gated by `N*` relate the
/// current row to the next one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Sel {
    LNk,
    LAk,
    NAk,
    NOk1,
    NOk2,
    NPd,
    NCm1In0,
    NCm1In1,
    NCm2,
    NCm3,
    NM0,
    NM,
    LMerkle,
    LMLastIn0,
    LMLastIn1,
    LNf1,
    NNf2,
    LNf2In0,
    LNf2In1,
    LRhoOut0,
    LRhoOut1,
    NOcm1Out0,
    NOcm1Out1,
    NOcm2,
    NOcm3,
    LOcm3Out0,
    LOcm3Out1,
    CarryNk,
    CarryRho,
    LRc,
    LBal,
    /// First of `NUM_RC` columns `LRc(m)`.
    LRc0,
}

pub const NUM_PERIODIC: usize = Sel::LRc0 as usize + NUM_RC;

pub fn rc_sel(m: usize) -> usize {
    Sel::LRc0 as usize + m
}

/// Build the periodic columns for the given schedule.
pub fn periodic_columns(rows: &[RowKind]) -> Vec<Vec<F>> {
    let n = rows.len();
    let mut cols = vec![vec![F::ZERO; n]; NUM_PERIODIC];
    for r in 0..n {
        let cur = rows[r];
        let nxt = rows[(r + 1) % n];
        let mut set = |s: usize| cols[s][r] = F::ONE;
        use Sel::*;
        match cur.ty {
            Ty::Nk => set(LNk as usize),
            Ty::Ak => set(LAk as usize),
            Ty::Merkle(l) => {
                set(LMerkle as usize);
                if l == MERKLE_DEPTH - 1 {
                    match cur.seg {
                        Seg::In(0) => set(LMLastIn0 as usize),
                        Seg::In(1) => set(LMLastIn1 as usize),
                        _ => unreachable!(),
                    }
                }
            }
            Ty::Nf1 => set(LNf1 as usize),
            Ty::Nf2 => match cur.seg {
                Seg::In(0) => set(LNf2In0 as usize),
                Seg::In(1) => set(LNf2In1 as usize),
                _ => unreachable!(),
            },
            Ty::Rho => match cur.seg {
                Seg::Out(0) => set(LRhoOut0 as usize),
                Seg::Out(1) => set(LRhoOut1 as usize),
                _ => unreachable!(),
            },
            Ty::Ocm3 => match cur.seg {
                Seg::Out(0) => set(LOcm3Out0 as usize),
                Seg::Out(1) => set(LOcm3Out1 as usize),
                _ => unreachable!(),
            },
            Ty::Rc(m) => {
                set(LRc as usize);
                set(rc_sel(m));
            }
            Ty::Bal => set(LBal as usize),
            _ => {}
        }
        match nxt.ty {
            Ty::Ak => set(NAk as usize),
            Ty::Ok1 => set(NOk1 as usize),
            Ty::Ok2 => set(NOk2 as usize),
            Ty::Pd => set(NPd as usize),
            Ty::Cm1 => match nxt.seg {
                Seg::In(0) => set(NCm1In0 as usize),
                Seg::In(1) => set(NCm1In1 as usize),
                _ => unreachable!(),
            },
            Ty::Cm2 => set(NCm2 as usize),
            Ty::Cm3 => set(NCm3 as usize),
            Ty::Merkle(0) => set(NM0 as usize),
            Ty::Merkle(_) => set(NM as usize),
            Ty::Nf2 => set(NNf2 as usize),
            Ty::Ocm1 => match nxt.seg {
                Seg::Out(0) => set(NOcm1Out0 as usize),
                Seg::Out(1) => set(NOcm1Out1 as usize),
                _ => unreachable!(),
            },
            Ty::Ocm2 => set(NOcm2 as usize),
            Ty::Ocm3 => set(NOcm3 as usize),
            _ => {}
        }
        if r + 1 < n && cur.seg == nxt.seg {
            match cur.seg {
                Seg::In(_) => {
                    set(CarryNk as usize);
                    set(CarryRho as usize);
                }
                Seg::Out(_) => set(CarryRho as usize),
                Seg::None => {}
            }
        }
    }
    cols
}

/// Public values layout (62 elements).
pub mod pv {
    pub const POOL_ID: usize = 0;
    pub const ROOT: usize = 1;
    pub const NF0: usize = 11;
    pub const NF1: usize = 19;
    pub const CM_OUT0: usize = 27;
    pub const CM_OUT1: usize = 37;
    pub const FEE: usize = 47;
    pub const TXID: usize = 51;
    pub const LEN: usize = 62;

    pub const fn nf(i: usize) -> usize {
        NF0 + 8 * i
    }
    pub const fn cm_out(j: usize) -> usize {
        CM_OUT0 + 10 * j
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_constants() {
        assert_eq!(P2_WIDTH, 24 + 8 * 24 + 23);
        assert_eq!(out_offset(), P2_WIDTH - 24);
        assert_eq!(TRACE_WIDTH, 274);
        assert_eq!(USED_ROWS, 113);
    }
}
