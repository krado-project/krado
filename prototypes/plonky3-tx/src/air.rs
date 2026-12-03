//! The 2→2 transaction AIR (spec 04 §4.2, constraints 1–11).
//!
//! Constraint groups map to the numbered constraints of the spec. A link "value X produced by
//! one hash is absorbed by a later hash" belongs to the group that defines X.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL, KoalaBear,
};
use p3_poseidon2_air::{Poseidon2Air, RoundConstants};
use p3_uni_stark::SubAirBuilder;

use crate::F;
use crate::hash::*;
use crate::layout::*;

pub type P2Air = Poseidon2Air<
    F,
    GenericPoseidon2LinearLayersKoalaBear,
    WIDTH,
    SBOX_DEGREE,
    SBOX_REGISTERS,
    HALF_FULL_ROUNDS,
    PARTIAL_ROUNDS,
>;

pub fn p2_constants() -> RoundConstants<F, WIDTH, HALF_FULL_ROUNDS, PARTIAL_ROUNDS> {
    RoundConstants::new(
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_24_INTERNAL,
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    )
}

/// Constraint groups. `C1`..`C11` are the numbered constraints of spec 04 §4.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    /// Poseidon2 round constraints on every row.
    Perm,
    /// Register constancy (nk, rho within a segment; value limbs and dummy flags globally).
    Registers,
    C1,
    C2,
    C3,
    C4,
    C5,
    C6,
    C7,
    C8,
    C9,
    C10,
    C11,
}

#[derive(Clone)]
pub struct TxAir {
    p2: P2Air,
    periodic: Vec<Vec<F>>,
    height: usize,
    out: usize,
    /// Test-only: disable one constraint group.
    disabled: Option<Group>,
}

impl TxAir {
    pub fn new(height: usize) -> Self {
        Self {
            p2: P2Air::new(p2_constants()),
            periodic: periodic_columns(&schedule(height)),
            height,
            out: out_offset(),
            disabled: None,
        }
    }

    /// AIR with one constraint group removed (used by the negative tests to show that a
    /// tampered trace violates exactly that group).
    pub fn without(height: usize, g: Group) -> Self {
        Self {
            disabled: Some(g),
            ..Self::new(height)
        }
    }

    pub fn height(&self) -> usize {
        self.height
    }

    fn on(&self, g: Group) -> bool {
        self.disabled != Some(g)
    }
}

impl BaseAir<F> for TxAir {
    fn width(&self) -> usize {
        TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        pv::LEN
    }

    fn num_periodic_columns(&self) -> usize {
        NUM_PERIODIC
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        let mut v: Vec<usize> = (IN..IN + WIDTH).collect();
        v.extend(NK..TRACE_WIDTH);
        v
    }
}

fn c<AB: AirBuilder>(x: u32) -> AB::Expr {
    AB::Expr::from_u32(x)
}

impl<AB: AirBuilder<F = KoalaBear>> Air<AB> for TxAir {
    #[allow(clippy::needless_range_loop)]
    fn eval(&self, builder: &mut AB) {
        if self.on(Group::Perm) {
            let mut sub = SubAirBuilder::<AB, P2Air, AB::Var>::new(builder, 0..P2_WIDTH);
            self.p2.eval(&mut sub);
        }

        let main = builder.main();
        let loc: Vec<AB::Expr> = main.current_slice().iter().map(|&x| x.into()).collect();
        let nxt: Vec<AB::Expr> = main.next_slice().iter().map(|&x| x.into()).collect();
        let per: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&x| x.into())
            .collect();
        let pubv: Vec<AB::Expr> = builder.public_values().iter().map(|&x| x.into()).collect();
        let s = |sel: Sel| per[sel as usize].clone();
        let o = self.out;
        let lin = |k: usize| loc[IN + k].clone();
        let lout = |k: usize| loc[o + k].clone();
        let nin = |k: usize| nxt[IN + k].clone();
        let lnk = |k: usize| loc[NK + k].clone();
        let nnk = |k: usize| nxt[NK + k].clone();
        let lrho = |k: usize| loc[RHO + k].clone();
        let nrho = |k: usize| nxt[RHO + k].clone();
        let val = |i: usize, k: usize| loc[VALS + 4 * i + k].clone();
        let dmy = |i: usize| loc[D + i].clone();

        // Helper: assert `sel * (a - b) == 0`.
        macro_rules! gate {
            ($sel:expr, $a:expr, $b:expr) => {
                builder.assert_zero($sel.clone() * ($a - $b))
            };
        }

        // ---------------------------------------------------------------- C1: ak, nk
        if self.on(Group::C1) {
            // NK row: [8, sk, 0^5 | DS_NK, 0^9]; nk register = output.
            let sel = s(Sel::LNk);
            gate!(sel, lin(0), c::<AB>(8));
            for k in 9..WIDTH {
                let want = if k == CAPACITY_START { DS_NK } else { 0 };
                gate!(sel, lin(k), c::<AB>(want));
            }
            for k in 0..DIGEST {
                gate!(sel, lnk(k), lout(k));
            }
            // AK row: same format with DS_AK and the same sk as the NK row.
            let sel = s(Sel::LAk);
            gate!(sel, lin(0), c::<AB>(8));
            for k in 9..WIDTH {
                let want = if k == CAPACITY_START { DS_AK } else { 0 };
                gate!(sel, lin(k), c::<AB>(want));
            }
            let sel = s(Sel::NAk);
            for k in 1..9 {
                gate!(sel, nin(k), lin(k));
            }
            // ak (AK output) is absorbed by OK1 at positions 2..10.
            let sel = s(Sel::NOk1);
            for k in 0..DIGEST {
                gate!(sel, nin(2 + k), lout(k));
            }
        }

        // ---------------------------------------------------------------- C2: ok
        if self.on(Group::C2) {
            // OK1: [17, 0, ak, nk[0..4] | DS_OK, 0^9]
            let sel = s(Sel::NOk1);
            gate!(sel, nin(0), c::<AB>(17));
            gate!(sel, nin(1), c::<AB>(0));
            for k in 0..4 {
                gate!(sel, nin(10 + k), nnk(k));
            }
            for k in CAPACITY_START..WIDTH {
                let want = if k == CAPACITY_START { DS_OK } else { 0 };
                gate!(sel, nin(k), c::<AB>(want));
            }
            // OK2: state + [nk[4..8], 0^10]
            let sel = s(Sel::NOk2);
            for k in 0..WIDTH {
                let add = if k < 4 { nnk(4 + k) } else { c::<AB>(0) };
                gate!(sel, nin(k), lout(k) + add);
            }
            // ok (OK2 output) is absorbed by PD at positions 1..9.
            let sel = s(Sel::NPd);
            for k in 0..DIGEST {
                gate!(sel, nin(1 + k), lout(k));
            }
        }

        // ---------------------------------------------------------------- C3: pd
        if self.on(Group::C3) {
            // PD: [12, ok, d, 0 | DS_PD, 0^9]; d = in[9..13] is free.
            let sel = s(Sel::NPd);
            gate!(sel, nin(0), c::<AB>(12));
            gate!(sel, nin(13), c::<AB>(0));
            for k in CAPACITY_START..WIDTH {
                let want = if k == CAPACITY_START { DS_PD } else { 0 };
                gate!(sel, nin(k), c::<AB>(want));
            }
            // pd (PD output) is absorbed by CM1 at positions 1..9.
            let sel = s(Sel::NCm1In0) + s(Sel::NCm1In1);
            for k in 0..DIGEST {
                gate!(sel, nin(1 + k), lout(k));
            }
        }

        // ---------------------------------------------------------------- C4: cm (inputs)
        if self.on(Group::C4) {
            // CM1: [28, pd, v, rho0 | DS_CM, 0^9]
            let sel = s(Sel::NCm1In0) + s(Sel::NCm1In1);
            gate!(sel, nin(0), c::<AB>(28));
            gate!(sel, nin(13), nrho(0));
            for k in CAPACITY_START..WIDTH {
                let want = if k == CAPACITY_START { DS_CM } else { 0 };
                gate!(sel, nin(k), c::<AB>(want));
            }
            for i in 0..2 {
                let sel = s(if i == 0 { Sel::NCm1In0 } else { Sel::NCm1In1 });
                for k in 0..4 {
                    gate!(sel, nin(9 + k), val(i, k));
                }
            }
            // CM2: state + [rho1..7, rcm0..6]; rcm is free.
            let sel = s(Sel::NCm2);
            for k in 0..7 {
                gate!(sel, nin(k), lout(k) + nrho(k + 1));
            }
            for k in CAPACITY_START..WIDTH {
                gate!(sel, nin(k), lout(k));
            }
            // CM3: state + [rcm7, 0^13]
            let sel = s(Sel::NCm3);
            for k in 1..WIDTH {
                gate!(sel, nin(k), lout(k));
            }
            // cm (CM3 output) is the Merkle leaf: placed as left (bit 0) or right (bit 1) child.
            let sel = s(Sel::NM0);
            let bit = nxt[BIT].clone();
            for k in 0..WIDE {
                builder
                    .assert_zero(sel.clone() * (AB::Expr::ONE - bit.clone()) * (nin(k) - lout(k)));
                builder.assert_zero(sel.clone() * bit.clone() * (nin(WIDE + k) - lout(k)));
            }
        }

        // ---------------------------------------------------------------- C5: nf
        if self.on(Group::C5) {
            // NF1: [16, nk, rho0..4 | DS_NF, 0^9]
            let sel = s(Sel::LNf1);
            gate!(sel, lin(0), c::<AB>(16));
            for k in 0..DIGEST {
                gate!(sel, lin(1 + k), lnk(k));
            }
            for k in 0..5 {
                gate!(sel, lin(9 + k), lrho(k));
            }
            for k in CAPACITY_START..WIDTH {
                let want = if k == CAPACITY_START { DS_NF } else { 0 };
                gate!(sel, lin(k), c::<AB>(want));
            }
            // NF2: state + [rho5..7, 0^11]
            let sel = s(Sel::NNf2);
            for k in 0..WIDTH {
                let add = if k < 3 { nrho(5 + k) } else { c::<AB>(0) };
                gate!(sel, nin(k), lout(k) + add);
            }
            for i in 0..2 {
                let sel = s(if i == 0 { Sel::LNf2In0 } else { Sel::LNf2In1 });
                for k in 0..DIGEST {
                    gate!(sel, lout(k), pubv[pv::nf(i) + k].clone());
                }
            }
        }

        // ---------------------------------------------------------------- C6: Merkle, dummy
        if self.on(Group::C6) {
            // Level l ≥ 1: cur = H2 of the previous level = out + in (feed-forward).
            let sel = s(Sel::NM);
            let bit = nxt[BIT].clone();
            for k in 0..WIDE {
                let cur = lout(k) + lin(k);
                builder.assert_zero(
                    sel.clone() * (AB::Expr::ONE - bit.clone()) * (nin(k) - cur.clone()),
                );
                builder.assert_zero(sel.clone() * bit.clone() * (nin(WIDE + k) - cur));
            }
            // H2 input padding: in[20..24] = 0 on every Merkle row.
            let sel = s(Sel::LMerkle);
            for k in 2 * WIDE..WIDTH {
                gate!(sel, lin(k), c::<AB>(0));
            }
            // Root check unless dummy.
            for i in 0..2 {
                let sel = s(if i == 0 {
                    Sel::LMLastIn0
                } else {
                    Sel::LMLastIn1
                });
                for k in 0..WIDE {
                    builder.assert_zero(
                        sel.clone()
                            * (AB::Expr::ONE - dmy(i))
                            * (lout(k) + lin(k) - pubv[pv::ROOT + k].clone()),
                    );
                }
                // dummy ⇒ v = 0.
                for k in 0..4 {
                    builder.assert_zero(dmy(i) * val(i, k));
                }
            }
        }

        // ---------------------------------------------------------------- C7: booleans
        if self.on(Group::C7) {
            let sel = s(Sel::LMerkle);
            let b = loc[BIT].clone();
            builder.assert_zero(sel * b.clone() * (b - AB::Expr::ONE));
            for i in 0..2 {
                builder.assert_zero(dmy(i) * (dmy(i) - AB::Expr::ONE));
            }
        }

        // ---------------------------------------------------------------- C8: rho_out
        if self.on(Group::C8) {
            for j in 0..2 {
                // RHO_j: [9, nf0, j, 0^4 | DS_RHO, 0^9]; rho register = output.
                let sel = s(if j == 0 { Sel::LRhoOut0 } else { Sel::LRhoOut1 });
                gate!(sel, lin(0), c::<AB>(9));
                for k in 0..DIGEST {
                    gate!(sel, lin(1 + k), pubv[pv::nf(0) + k].clone());
                }
                gate!(sel, lin(9), c::<AB>(j as u32));
                for k in 10..WIDTH {
                    let want = if k == CAPACITY_START { DS_RHO } else { 0 };
                    gate!(sel, lin(k), c::<AB>(want));
                }
                for k in 0..DIGEST {
                    gate!(sel, lrho(k), lout(k));
                }
            }
            // rho_out absorbed by OCM1 (rho0, directly from the RHO output) and OCM2 (rho1..7).
            let sel = s(Sel::NOcm1Out0) + s(Sel::NOcm1Out1);
            gate!(sel, nin(13), lout(0));
            let sel = s(Sel::NOcm2);
            for k in 0..7 {
                gate!(sel, nin(k), lout(k) + nrho(k + 1));
            }
        }

        // ---------------------------------------------------------------- C9: cm_out
        if self.on(Group::C9) {
            // OCM1: [28, pd_j, v_j, rho0 | DS_CM, 0^9]; pd_j is free.
            let sel = s(Sel::NOcm1Out0) + s(Sel::NOcm1Out1);
            gate!(sel, nin(0), c::<AB>(28));
            for k in CAPACITY_START..WIDTH {
                let want = if k == CAPACITY_START { DS_CM } else { 0 };
                gate!(sel, nin(k), c::<AB>(want));
            }
            for j in 0..2 {
                let sel = s(if j == 0 {
                    Sel::NOcm1Out0
                } else {
                    Sel::NOcm1Out1
                });
                for k in 0..4 {
                    gate!(sel, nin(9 + k), val(2 + j, k));
                }
            }
            let sel = s(Sel::NOcm2);
            for k in CAPACITY_START..WIDTH {
                gate!(sel, nin(k), lout(k));
            }
            let sel = s(Sel::NOcm3);
            for k in 1..WIDTH {
                gate!(sel, nin(k), lout(k));
            }
            for j in 0..2 {
                let sel = s(if j == 0 {
                    Sel::LOcm3Out0
                } else {
                    Sel::LOcm3Out1
                });
                for k in 0..WIDE {
                    gate!(sel, lout(k), pubv[pv::cm_out(j) + k].clone());
                }
            }
        }

        // ---------------------------------------------------------------- C10: range checks
        if self.on(Group::C10) {
            let sel = s(Sel::LRc);
            for k in 0..16 {
                builder.assert_zero(sel.clone() * lin(k) * (lin(k) - AB::Expr::ONE));
            }
            let mut bitsum = AB::Expr::ZERO;
            for k in 0..16 {
                bitsum += lin(k) * AB::Expr::from_u32(1 << k);
            }
            for m in 0..NUM_RC {
                let target = if m < 16 {
                    val(m / 4, m % 4)
                } else {
                    pubv[pv::FEE + m - 16].clone()
                };
                gate!(per[rc_sel(m)], target, bitsum.clone());
            }
        }

        // ---------------------------------------------------------------- C11: balance
        if self.on(Group::C11) {
            let sel = s(Sel::LBal);
            for k in 0..15 {
                builder.assert_zero(sel.clone() * lin(k) * (lin(k) - AB::Expr::ONE));
            }
            // c_t = Σ_i 2^i · in[5t + i] − 16 ∈ [−16, 16)
            let carry = |t: usize| {
                let mut x = -c::<AB>(16);
                for i in 0..5 {
                    x += lin(5 * t + i) * AB::Expr::from_u32(1 << i);
                }
                x
            };
            let two16 = c::<AB>(1 << 16);
            for k in 0..4 {
                let s_in = val(0, k) + val(1, k);
                let s_out = val(2, k) + val(3, k) + pubv[pv::FEE + k].clone();
                let c_prev = if k == 0 { c::<AB>(0) } else { carry(k - 1) };
                let c_cur = if k == 3 { c::<AB>(0) } else { carry(k) };
                builder.assert_zero(sel.clone() * (s_in - s_out + c_prev - c_cur * two16.clone()));
            }
        }

        // ---------------------------------------------------------------- registers
        if self.on(Group::Registers) {
            let sel = s(Sel::CarryNk);
            for k in 0..DIGEST {
                gate!(sel, nnk(k), lnk(k));
            }
            let sel = s(Sel::CarryRho);
            for k in 0..DIGEST {
                gate!(sel, nrho(k), lrho(k));
            }
            let mut t = builder.when_transition();
            for col in VALS..D + 2 {
                t.assert_eq(nxt[col].clone(), loc[col].clone());
            }
        }
    }
}
