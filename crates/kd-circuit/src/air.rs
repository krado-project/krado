//! The transaction AIR (spec 04 §4.2, constraints 1–11), parameterised by `n_in ∈ {2, 8}`.
//!
//! Constraint groups follow the numbered constraints of the spec; a link "value X produced by
//! one hash is absorbed by a later hash" belongs to the group that defines X. [`Group::Perm`]
//! (the permutation rounds), [`Group::Sponge`] (domain separator, length and zero capacity of
//! the first permutation of every protocol sponge `H`, spec 01 §1.2, D64) and [`Group::Regs`]
//! (register carries) implement the hash and data movement that all numbered constraints rely
//! on. `H(ds, x) = Sponge11([ds, len] ‖ x)` (D368) absorbs by overwriting: a chunk of `r`
//! elements replaces `S[0..r]` and `S[r..24]` keep the previous output; a 13-element output
//! takes one more squeeze permutation. Merkle levels are the MD2 node of D371 (`[RISK]`).
//!
//! Constraint code indexes trace cells by their positions in the spec's hash inputs, so index
//! loops are used deliberately.
#![allow(clippy::needless_range_loop)]

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;

use crate::layout::{self, Sel, pv};
use crate::poseidon::{
    CE_INIT, CE_TERM, F, PARTIAL, RATE, WIDTH, eval_form, full_round, partial_forms,
};

/// Constraint groups (`C1`–`C11` are the numbered constraints of spec 04 §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Group {
    /// Permutation round constraints (Poseidon1, D191).
    Perm,
    /// Sponge headers: domain separator, length, zero capacity.
    Sponge,
    /// Register carries.
    Regs,
    /// `ak`, `nk` from `sk`.
    C1,
    /// `ok`.
    C2,
    /// `pd`.
    C3,
    /// Input note commitment.
    C4,
    /// Nullifier.
    C5,
    /// Merkle path to the root unless dummy; dummy ⇒ `v = 0`.
    C6,
    /// Booleans (dummy flags, position bits).
    C7,
    /// `rho_out`.
    C8,
    /// Output commitments.
    C9,
    /// 16-bit limbs.
    C10,
    /// Integer balance.
    C11,
}

/// The transaction AIR for one shape.
#[derive(Clone, Debug)]
pub struct TxAir {
    n_in: usize,
    height: usize,
    periodic: Vec<Vec<F>>,
    /// Factorised logical selectors (short periodic columns, `layout::Factored`).
    factored: layout::Factored,
    disabled: Option<Group>,
    /// Test hook: constraint indices replaced by the trivial constraint `0 = 0`.
    #[cfg(test)]
    skip: Vec<usize>,
}

/// A gated full round: selector, `A` from `S`, next `S` from `A`.
type Round<E> = (Sel, [E; WIDTH], [E; WIDTH]);

/// Largest constraint degree of [`TxAir`] (a phase selector times a cubic round).
pub const MAX_DEGREE: usize = 4;

impl TxAir {
    /// AIR for `n_in` inputs and trace height `height` (a power of two ≥ the used rows).
    pub fn new(n_in: usize, height: usize) -> Self {
        let rows = layout::schedule(n_in, height);
        let factored = layout::Factored::new(n_in, &rows);
        Self {
            n_in,
            height,
            periodic: factored.columns.clone(),
            factored,
            disabled: None,
            #[cfg(test)]
            skip: Vec::new(),
        }
    }

    /// The AIR with one constraint group removed (negative tests).
    #[cfg(test)]
    pub(crate) fn without(&self, g: Group) -> Self {
        Self {
            disabled: Some(g),
            ..self.clone()
        }
    }

    /// The AIR over edited factored selectors (selector-mutation tests: the prover and the
    /// verifier of such an AIR see the same edited periodic columns).
    #[cfg(test)]
    pub(crate) fn with_factored(&self, factored: layout::Factored) -> Self {
        Self {
            periodic: factored.columns.clone(),
            factored,
            ..self.clone()
        }
    }

    /// The AIR with constraint number `idx` (evaluation order, as reported by
    /// `p3_air::check_all_constraints`) replaced by `0 = 0`. The other constraints keep their
    /// indices (negative tests, mutation analysis).
    #[cfg(test)]
    pub(crate) fn without_constraint(&self, idx: usize) -> Self {
        self.without_constraints(&[idx])
    }

    /// [`Self::without_constraint`] for a set of constraint indices.
    #[cfg(test)]
    pub(crate) fn without_constraints(&self, idx: &[usize]) -> Self {
        Self {
            skip: idx.to_vec(),
            ..self.clone()
        }
    }

    /// Number of inputs.
    pub fn n_in(&self) -> usize {
        self.n_in
    }

    /// Trace height.
    pub fn height(&self) -> usize {
        self.height
    }

    fn on(&self, g: Group) -> bool {
        self.disabled != Some(g)
    }

    /// The factorised selectors.
    pub fn factored(&self) -> &layout::Factored {
        &self.factored
    }

    /// The logical selectors at the current row: `Σ region · pattern` per selector.
    fn selectors<E: p3_field::Algebra<F>>(&self, per: &[E]) -> Vec<E> {
        self.factored
            .terms
            .iter()
            .map(|terms| {
                let mut acc = E::ZERO;
                for t in terms {
                    let pat = match t.pattern {
                        layout::Factor::Col(c) => per[c].clone(),
                        layout::Factor::Const(v) => E::from(v),
                    };
                    acc += match t.region {
                        Some(r) => per[r].clone() * pat,
                        None => pat,
                    };
                }
                acc
            })
            .collect()
    }
}

impl BaseAir<F> for TxAir {
    fn width(&self) -> usize {
        layout::TRACE_WIDTH
    }

    fn num_public_values(&self) -> usize {
        pv::len(self.n_in)
    }

    fn num_periodic_columns(&self) -> usize {
        self.periodic.len()
    }

    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(MAX_DEGREE)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for TxAir {
    fn eval(&self, b: &mut AB) {
        #[cfg(test)]
        if !self.skip.is_empty() {
            self.eval_constraints(&mut skip_one::SkipOne::new(b, &self.skip));
            return;
        }
        self.eval_constraints(b);
    }
}

impl TxAir {
    #[allow(clippy::too_many_lines)]
    fn eval_constraints<AB: AirBuilder<F = F>>(&self, b: &mut AB) {
        use layout::{A, ACC, BIT, DM, R, RA, RB, RC_CELLS, S, V};
        let n_in = self.n_in;
        let main = b.main();
        let loc: Vec<AB::Expr> = main.current_slice().iter().map(|&x| x.into()).collect();
        let nxt: Vec<AB::Expr> = main.next_slice().iter().map(|&x| x.into()).collect();
        let per: Vec<AB::Expr> = b.periodic_values().iter().map(|&x| x.into()).collect();
        let per = self.selectors(&per);
        let pubv: Vec<AB::Expr> = b.public_values().iter().map(|&x| x.into()).collect();
        let sel = |s: Sel| per[s as usize].clone();
        let c = |x: u32| AB::Expr::from_u32(x);
        let blk = |row: &[AB::Expr], at: usize| -> [AB::Expr; WIDTH] {
            core::array::from_fn(|k| row[at + k].clone())
        };
        let s = blk(&loc, S);
        let a = blk(&loc, A);
        let ns = blk(&nxt, S);

        // Assert `g · (x − y) = 0`.
        macro_rules! gate {
            ($g:expr, $x:expr, $y:expr) => {
                b.assert_zero($g.clone() * ($x - $y))
            };
        }

        // ------------------------------------------------------------ permutation rounds
        if self.on(Group::Perm) {
            let rounds: [Round<AB::Expr>; 4] = [
                (
                    Sel::Ph0,
                    full_round(&s, &CE_INIT[0]),
                    full_round(&a, &CE_INIT[1]),
                ),
                (
                    Sel::Ph1,
                    full_round(&s, &CE_INIT[2]),
                    full_round(&a, &CE_INIT[3]),
                ),
                (
                    Sel::Ph3,
                    full_round(&s, &CE_TERM[1]),
                    full_round(&a, &CE_TERM[2]),
                ),
                (Sel::Ph4, full_round(&s, &CE_TERM[3]), a.clone()),
            ];
            for (ph, aux, next) in rounds {
                let g = sel(ph);
                for k in 0..WIDTH {
                    gate!(g, a[k].clone(), aux[k].clone());
                    if ph != Sel::Ph4 {
                        gate!(g, ns[k].clone(), next[k].clone());
                    }
                }
            }
            // Partial rounds.
            let g = sel(Sel::Ph2);
            let forms = partial_forms();
            let vars: Vec<AB::Expr> = s.iter().chain(&a[..PARTIAL]).cloned().collect();
            for r in 0..PARTIAL {
                gate!(g, a[r].clone(), eval_form(&forms.pre[r], &vars).cube());
            }
            let after: [AB::Expr; WIDTH] =
                core::array::from_fn(|k| eval_form(&forms.out[k], &vars));
            let next = full_round(&after, &CE_TERM[0]);
            for k in 0..WIDTH {
                gate!(g, ns[k].clone(), next[k].clone());
            }
        }

        // ------------------------------------------------------------ sponge headers, squeeze
        // First chunk of every `H`: S = [ds, len, x[0..9] | 0^13] (rate 11, D368).
        if self.on(Group::Sponge) {
            let g = sel(Sel::First);
            b.assert_zero(g.clone() * s[0].clone() - sel(Sel::DsV));
            b.assert_zero(g.clone() * s[1].clone() - sel(Sel::LenV));
            for k in RATE..WIDTH {
                b.assert_zero(g.clone() * s[k].clone());
            }
            // A 13-element output: the absorbed state enters the squeeze permutation whole;
            // the digest is its rate `A[0..11]` and the squeeze output `A[0..2]`, kept in R_a.
            let g = sel(Sel::SqChain);
            for k in 0..WIDTH {
                gate!(g, ns[k].clone(), a[k].clone());
            }
            for k in 0..RATE {
                gate!(g, loc[RA + k].clone(), a[k].clone());
            }
            let g = sel(Sel::SqOut);
            for k in 0..2 {
                gate!(g, loc[RA + RATE + k].clone(), a[k].clone());
            }
        }

        // ------------------------------------------------------------ C1: ak, nk
        if self.on(Group::C1) {
            // NK, AK = [ds, 9, sk | 0^13].
            let g = sel(Sel::SkIn);
            for k in 0..9 {
                gate!(g, s[2 + k].clone(), loc[RA + k].clone());
            }
            let g = sel(Sel::SetNk);
            for k in 0..9 {
                gate!(g, loc[RB + k].clone(), a[k].clone());
            }
        }

        // ------------------------------------------------------------ C2: ok
        if self.on(Group::C2) {
            // ok = H(DS_OK, [t] ‖ ak ‖ nk) with t = 0 (D390): OK1 = [DS_OK, 19, 0, ak[0..8] |
            // 0^13], OK2 = [ak[8], nk, state[10..24]], OK3 = squeeze; ak[8] waits in R_a[12].
            let g = sel(Sel::ChainAk);
            for k in 0..8 {
                gate!(g, ns[3 + k].clone(), a[k].clone());
            }
            gate!(sel(Sel::SetX), loc[RA + 12].clone(), a[8].clone());
            b.assert_zero(sel(Sel::Ok1In) * s[2].clone());
            let g = sel(Sel::ChainOk);
            gate!(g, ns[0].clone(), loc[RA + 12].clone());
            for k in 0..9 {
                gate!(g, ns[1 + k].clone(), loc[RB + k].clone());
            }
            for k in 10..WIDTH {
                gate!(g, ns[k].clone(), a[k].clone());
            }
            // ok (R_a after OK3) into PD1 = [DS_PD, 17, ok[0..9] | 0^13].
            let g = sel(Sel::ChainPd);
            for k in 0..9 {
                gate!(g, ns[2 + k].clone(), loc[RA + k].clone());
            }
        }

        // ------------------------------------------------------------ C3: pd
        if self.on(Group::C3) {
            // PD2 = [ok[9..13], d, state[8..24]], PD3 = squeeze.
            let g = sel(Sel::ChainPd2);
            for k in 0..4 {
                gate!(g, ns[k].clone(), loc[RA + 9 + k].clone());
            }
            for k in 8..WIDTH {
                gate!(g, ns[k].clone(), a[k].clone());
            }
            // pd (R_a after PD3) absorbed by CM1 (pd[0..9]) and CM2 (pd[9..13]).
            let g = sel(Sel::Cm1In);
            for k in 0..9 {
                gate!(g, s[2 + k].clone(), loc[RA + k].clone());
            }
            let g = sel(Sel::ChainCm2In);
            for k in 0..4 {
                gate!(g, ns[k].clone(), loc[RA + 9 + k].clone());
            }
        }

        // ------------------------------------------------------------ C4: input cm
        // CM1 = [DS_CM, 35, pd[0..9] | 0^13]; CM2 = [pd[9..13], v, rho[0..3], state[11..24]];
        // CM3 = [rho[3..9], rcm[0..5], state[11..24]]; CM4 = [rcm[5..9], state[4..24]];
        // CM5 = squeeze. Inputs take v and rho from the registers (`In`), outputs v from V and
        // rho_out from R_b (`Out`, group C8/C9).
        let cm_chain = |b: &mut AB, g2: AB::Expr, g3: AB::Expr, g4: AB::Expr, v: bool| {
            if v {
                for k in 0..4 {
                    b.assert_zero(g2.clone() * (ns[4 + k].clone() - loc[V + k].clone()));
                }
                for k in 0..3 {
                    b.assert_zero(g2.clone() * (ns[8 + k].clone() - loc[RB + k].clone()));
                }
                for k in 0..6 {
                    b.assert_zero(g3.clone() * (ns[k].clone() - loc[RB + 3 + k].clone()));
                }
            } else {
                for k in RATE..WIDTH {
                    b.assert_zero(g2.clone() * (ns[k].clone() - a[k].clone()));
                    b.assert_zero(g3.clone() * (ns[k].clone() - a[k].clone()));
                }
                for k in 4..WIDTH {
                    b.assert_zero(g4.clone() * (ns[k].clone() - a[k].clone()));
                }
            }
        };
        if self.on(Group::C4) {
            cm_chain(
                b,
                sel(Sel::ChainCm2In),
                sel(Sel::ChainCm3In),
                sel(Sel::ChainCm4In),
                true,
            );
            cm_chain(
                b,
                sel(Sel::ChainCm2In),
                sel(Sel::ChainCm3In),
                sel(Sel::ChainCm4In),
                false,
            );
            // cm (R_a after CM5) is the Merkle leaf (below).
            self.place(b, sel(Sel::ChainLeaf), &nxt, |k| loc[RA + k].clone());
        }

        // ------------------------------------------------------------ C5: nf
        if self.on(Group::C5) {
            // NF1 = [DS_NF, 18, nk | 0^13] (nk from R_b); NF2 = [rho, state[9..24]].
            let g = sel(Sel::Nf1In);
            for k in 0..9 {
                gate!(g, s[2 + k].clone(), loc[RB + k].clone());
            }
            let g = sel(Sel::ChainNf2);
            for k in 0..WIDTH {
                let x = if k < 9 {
                    loc[RB + k].clone()
                } else {
                    a[k].clone()
                };
                gate!(g, ns[k].clone(), x);
            }
            for i in 0..n_in {
                let g = per[layout::sel_nf_out(i)].clone();
                for k in 0..9 {
                    gate!(g, a[k].clone(), pubv[pv::nf(i) + k].clone());
                }
            }
        }

        // ------------------------------------------------------------ C6: Merkle, dummy
        if self.on(Group::C6) {
            // MD2 (D371, [RISK]): MA = f(left ‖ right[0..11]), MB = f(h1 ‖ right[11..13] ‖
            // [DS_NODE] ‖ 0^8), f(x) = π(x)[0..13] + x[0..13]; FF = R[0..13] keeps x[0..13].
            let g = sel(Sel::MaIn);
            for k in 0..13 {
                gate!(g, loc[R + k].clone(), s[k].clone());
            }
            let g = sel(Sel::MaOut);
            for k in 0..13 {
                gate!(g, ns[k].clone(), a[k].clone() + loc[R + k].clone());
            }
            let g = sel(Sel::MbIn);
            for k in 0..13 {
                gate!(g, loc[R + k].clone(), s[k].clone());
            }
            for k in 0..2 {
                gate!(g, s[13 + k].clone(), loc[layout::C2 + k].clone());
            }
            gate!(g, s[15].clone(), c(kd_crypto::poseidon::DS_NODE));
            for k in 16..WIDTH {
                b.assert_zero(g.clone() * s[k].clone());
            }
            self.place(b, sel(Sel::ChainNode), &nxt, |k| {
                a[k].clone() + loc[R + k].clone()
            });
            // Root unless dummy.
            let g = sel(Sel::Root);
            let real = AB::Expr::ONE - loc[DM].clone();
            for k in 0..13 {
                b.assert_zero(
                    g.clone()
                        * real.clone()
                        * (a[k].clone() + loc[R + k].clone() - pubv[pv::ROOT + k].clone()),
                );
            }
            // dummy ⇒ v = 0.
            for k in 0..4 {
                b.assert_zero(loc[DM].clone() * loc[V + k].clone());
            }
        }

        // ------------------------------------------------------------ C7: booleans
        if self.on(Group::C7) {
            let d = loc[DM].clone();
            b.assert_zero(d.clone() * (d - AB::Expr::ONE));
            let bit = loc[BIT].clone();
            b.assert_zero(sel(Sel::MaIn) * bit.clone() * (bit - AB::Expr::ONE));
        }

        // ------------------------------------------------------------ C8: rho_out
        if self.on(Group::C8) {
            // RHO1 = [DS_RHO, 10, nf0 | 0^13], RHO2 = [j, state[1..24]].
            let g = sel(Sel::RhoIn);
            for k in 0..9 {
                gate!(g, s[2 + k].clone(), pubv[pv::nf(0) + k].clone());
            }
            let g = sel(Sel::ChainRho);
            b.assert_zero(g.clone() * ns[0].clone() - sel(Sel::JV));
            for k in 1..WIDTH {
                gate!(g, ns[k].clone(), a[k].clone());
            }
            let g = sel(Sel::SetRho);
            for k in 0..9 {
                gate!(g, loc[RB + k].clone(), a[k].clone());
            }
            // rho_out absorbed by the output commitment (CM2, CM3).
            let g2 = sel(Sel::ChainCm2Out);
            for k in 0..3 {
                gate!(g2, ns[8 + k].clone(), loc[RB + k].clone());
            }
            let g3 = sel(Sel::ChainCm3Out);
            for k in 0..6 {
                gate!(g3, ns[k].clone(), loc[RB + 3 + k].clone());
            }
        }

        // ------------------------------------------------------------ C9: cm_out
        if self.on(Group::C9) {
            // pd_j and rcm are free; v_j from V.
            let g2 = sel(Sel::ChainCm2Out);
            for k in 0..4 {
                gate!(g2, ns[4 + k].clone(), loc[V + k].clone());
            }
            cm_chain(
                b,
                sel(Sel::ChainCm2Out),
                sel(Sel::ChainCm3Out),
                sel(Sel::ChainCm4Out),
                false,
            );
            for j in 0..layout::N_OUT {
                let g = per[layout::sel_cm_out(n_in, j)].clone();
                for k in 0..13 {
                    gate!(
                        g,
                        loc[RA + k].clone(),
                        pubv[pv::cm_out(n_in, j) + k].clone()
                    );
                }
            }
        }

        // ------------------------------------------------------------ C10: 16-bit limbs
        if self.on(Group::C10) {
            let any = sel(Sel::RcIn) + sel(Sel::RcOut) + sel(Sel::RcFee);
            for k in 0..RC_CELLS {
                let x = loc[k].clone();
                b.assert_zero(any.clone() * x.clone() * (x - AB::Expr::ONE));
            }
            let note = sel(Sel::RcIn) + sel(Sel::RcOut);
            let fee = sel(Sel::RcFee);
            for l in 0..4 {
                let mut sum = AB::Expr::ZERO;
                for t in 0..16 {
                    sum += loc[16 * l + t].clone() * AB::Expr::from_u32(1 << t);
                }
                gate!(note, loc[V + l].clone(), sum.clone());
                gate!(fee, pubv[pv::fee(n_in) + l].clone(), sum);
            }
        }

        // ------------------------------------------------------------ C11: balance
        if self.on(Group::C11) {
            // ACC = Σ v_in − Σ v_out, accumulated at the range-check rows.
            for k in 0..4 {
                b.when_first_row().assert_zero(loc[ACC + k].clone());
                let delta = (sel(Sel::RcIn) - sel(Sel::RcOut)) * loc[V + k].clone();
                b.when_transition()
                    .assert_zero(nxt[ACC + k].clone() - loc[ACC + k].clone() - delta);
            }
            // Carries c_t = Σ_i 2^i · S[5t + i] − 16 ∈ [−16, 16), t = 0..3.
            let g = sel(Sel::Bal);
            for k in 0..15 {
                let x = s[k].clone();
                b.assert_zero(g.clone() * x.clone() * (x - AB::Expr::ONE));
            }
            let carry = |t: usize| {
                let mut x = -c(16);
                for i in 0..5 {
                    x += s[5 * t + i].clone() * AB::Expr::from_u32(1 << i);
                }
                x
            };
            for k in 0..4 {
                let c_prev = if k == 0 { c(0) } else { carry(k - 1) };
                let c_cur = if k == 3 { c(0) } else { carry(k) };
                let lhs = loc[ACC + k].clone() - pubv[pv::fee(n_in) + k].clone() + c_prev;
                gate!(g, lhs, c_cur * c(1 << 16));
            }
        }

        // ------------------------------------------------------------ register carries
        if self.on(Group::Regs) {
            let carries = [
                (Sel::CarryA, RA, 13),
                (Sel::CarryB, RB, 9),
                (Sel::CarryFf, R, 13),
                (Sel::CarryC2, layout::C2, 2),
                (Sel::CarryV, V, 4),
                (Sel::CarryDm, DM, 1),
                (Sel::CarryBit, BIT, 1),
            ];
            for (s_c, at, len) in carries {
                let g = sel(s_c);
                for k in at..at + len {
                    gate!(g, nxt[k].clone(), loc[k].clone());
                }
            }
            // A copy gap hands its `S` block to the next row.
            {
                let g = sel(Sel::GapCopy);
                for k in 0..WIDTH {
                    gate!(g, ns[k].clone(), s[k].clone());
                }
            }
        }
    }
}

impl TxAir {
    /// Places the node `cur` (13 elements) entering a Merkle level by the next row's position
    /// bit: `bit = 0` ⇒ the left child `next S[0..13]`; `bit = 1` ⇒ the right child, its first
    /// 11 elements in `next S[13..24]` and the last two in the next row's MD2 carry `C2`.
    fn place<AB: AirBuilder<F = F>>(
        &self,
        b: &mut AB,
        g: AB::Expr,
        nxt: &[AB::Expr],
        cur: impl Fn(usize) -> AB::Expr,
    ) {
        use layout::{BIT, C2, S};
        let bit = nxt[BIT].clone();
        let left = g.clone() * (AB::Expr::ONE - bit.clone());
        let right = g * bit;
        for k in 0..13 {
            b.assert_zero(left.clone() * (nxt[S + k].clone() - cur(k)));
        }
        for k in 0..11 {
            b.assert_zero(right.clone() * (nxt[S + 13 + k].clone() - cur(k)));
        }
        for k in 0..2 {
            b.assert_zero(right.clone() * (nxt[C2 + k].clone() - cur(11 + k)));
        }
    }
}

/// Test hook behind [`TxAir::without_constraint`]: a builder that forwards everything to the
/// inner builder except the listed constraints, which it replaces by `0 = 0` (so that every
/// constraint keeps its index and the constraint count is unchanged).
#[cfg(test)]
mod skip_one {
    use p3_air::AirBuilder;
    use p3_field::PrimeCharacteristicRing;

    pub(super) struct SkipOne<'a, AB> {
        inner: &'a mut AB,
        skip: &'a [usize],
        next: usize,
    }

    impl<'a, AB> SkipOne<'a, AB> {
        pub(super) fn new(inner: &'a mut AB, skip: &'a [usize]) -> Self {
            Self {
                inner,
                skip,
                next: 0,
            }
        }
    }

    impl<AB: AirBuilder> AirBuilder for SkipOne<'_, AB> {
        type F = AB::F;
        type Expr = AB::Expr;
        type Var = AB::Var;
        type PreprocessedWindow = AB::PreprocessedWindow;
        type MainWindow = AB::MainWindow;
        type PublicVar = AB::PublicVar;
        type PeriodicVar = AB::PeriodicVar;

        fn main(&self) -> Self::MainWindow {
            self.inner.main()
        }

        fn preprocessed(&self) -> &Self::PreprocessedWindow {
            self.inner.preprocessed()
        }

        fn is_first_row(&self) -> Self::Expr {
            self.inner.is_first_row()
        }

        fn is_last_row(&self) -> Self::Expr {
            self.inner.is_last_row()
        }

        fn is_transition(&self) -> Self::Expr {
            self.inner.is_transition()
        }

        fn is_transition_window(&self, size: usize) -> Self::Expr {
            self.inner.is_transition_window(size)
        }

        fn assert_zero<I: Into<Self::Expr>>(&mut self, x: I) {
            let idx = self.next;
            self.next += 1;
            if self.skip.contains(&idx) {
                self.inner.assert_zero(Self::Expr::ZERO);
            } else {
                self.inner.assert_zero(x);
            }
        }

        fn public_values(&self) -> &[Self::PublicVar] {
            self.inner.public_values()
        }

        fn periodic_values(&self) -> &[Self::PeriodicVar] {
            self.inner.periodic_values()
        }
    }
}
