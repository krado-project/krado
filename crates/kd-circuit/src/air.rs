//! The transaction AIR (spec 04 §4.2, constraints 1–11), parameterised by `n_in ∈ {2, 8}`.
//!
//! Constraint groups follow the numbered constraints of the spec; a link "value X produced by
//! one hash is absorbed by a later hash" belongs to the group that defines X. [`Group::Perm`]
//! (the permutation rounds), [`Group::Sponge`] (domain separator, length and zero capacity of
//! the first permutation of every protocol sponge `H`, spec 01 §1.2, D64) and [`Group::Regs`]
//! (register carries) implement the hash and data movement that all numbered constraints rely
//! on. `H(ds, x) = Sponge12([ds, len] ‖ x)` absorbs by overwriting: a chunk of `r` elements
//! replaces `S[0..r]` and `S[r..24]` keep the previous output.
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
    /// The signature slot (constraints 12–15: digest, encoding, chains, compressions, XMSS
    /// path, auth root and its register).
    Slot,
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
    /// Test hook: constraint index replaced by the trivial constraint `0 = 0`.
    #[cfg(test)]
    skip: Option<usize>,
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
            skip: None,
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
        Self {
            skip: Some(idx),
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
        if let Some(skip) = self.skip {
            self.eval_constraints(&mut skip_one::SkipOne::new(b, skip));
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

        // ------------------------------------------------------------ sponge headers
        // First chunk of every `H`: S = [ds, len, x[0..10] | 0^12].
        if self.on(Group::Sponge) {
            let g = sel(Sel::First);
            b.assert_zero(g.clone() * s[0].clone() - sel(Sel::DsV));
            b.assert_zero(g.clone() * s[1].clone() - sel(Sel::LenV));
            for k in RATE..WIDTH {
                b.assert_zero(g.clone() * s[k].clone());
            }
        }

        // ------------------------------------------------------------ C1: ak, nk
        if self.on(Group::C1) {
            // NK, AK = [ds, 8, sk, 0, 0 | 0^12].
            let g = sel(Sel::SkIn);
            for k in 0..8 {
                gate!(g, s[2 + k].clone(), loc[RA + k].clone());
            }
            for k in 10..RATE {
                b.assert_zero(g.clone() * s[k].clone());
            }
            let g = sel(Sel::SetNk);
            for k in 0..8 {
                gate!(g, loc[RB + k].clone(), a[k].clone());
            }
        }

        // ------------------------------------------------------------ C2: ok
        if self.on(Group::C2) {
            // ak (AK output) into OK1 = [DS_OK, 17, 0, ak, nk[0] | 0^12].
            let g = sel(Sel::ChainAk);
            // X = ak (type 0) or the auth root `AR` (type 1, `t = OK1.S[2]`).
            for k in 0..8 {
                let x = a[k].clone() + ns[2].clone() * (loc[layout::AR + k].clone() - a[k].clone());
                gate!(g, ns[3 + k].clone(), x);
            }
            let g = sel(Sel::Ok1In);
            b.assert_zero(g.clone() * s[2].clone() * (s[2].clone() - AB::Expr::ONE));
            gate!(g, s[11].clone(), loc[RB].clone());
            // OK2 = [nk[1..8], state[7..24]].
            let g = sel(Sel::ChainOk);
            for k in 0..WIDTH {
                let x = if k < 7 {
                    loc[RB + 1 + k].clone()
                } else {
                    a[k].clone()
                };
                gate!(g, ns[k].clone(), x);
            }
            // ok (OK2 output) into PD1 = [DS_PD, 12, ok, d[0..2] | 0^12].
            let g = sel(Sel::ChainPd);
            for k in 0..8 {
                gate!(g, ns[2 + k].clone(), a[k].clone());
            }
        }

        // ------------------------------------------------------------ C3: pd
        if self.on(Group::C3) {
            // PD2 = [d[2..4], state[2..24]].
            let g = sel(Sel::ChainPd2);
            for k in 2..WIDTH {
                gate!(g, ns[k].clone(), a[k].clone());
            }
            let g = sel(Sel::SetPd);
            for k in 0..8 {
                gate!(g, loc[RA + k].clone(), a[k].clone());
            }
            // pd absorbed by CM1 of the input.
            let g = sel(Sel::Cm1In);
            for k in 0..8 {
                gate!(g, s[2 + k].clone(), loc[RA + k].clone());
            }
        }

        // ------------------------------------------------------------ C4: input cm
        if self.on(Group::C4) {
            // CM1 = [DS_CM, 28, pd, v[0..2] | 0^12].
            let g = sel(Sel::Cm1In);
            for k in 0..2 {
                gate!(g, s[10 + k].clone(), loc[V + k].clone());
            }
            // CM2 = [v[2..4], rho, rcm[0..2], state[12..24]]; CM3 = [rcm[2..8], state[6..24]].
            let g = sel(Sel::ChainCm2In);
            for k in 0..2 {
                gate!(g, ns[k].clone(), loc[V + 2 + k].clone());
            }
            for k in 0..8 {
                gate!(g, ns[2 + k].clone(), loc[RB + k].clone());
            }
            for k in RATE..WIDTH {
                gate!(g, ns[k].clone(), a[k].clone());
            }
            let g = sel(Sel::ChainCm3In);
            for k in 6..WIDTH {
                gate!(g, ns[k].clone(), a[k].clone());
            }
            // cm (CM3 output) is the Merkle leaf, left child iff the position bit is 0.
            let g = sel(Sel::ChainLeaf);
            let bit = nxt[BIT].clone();
            for k in 0..10 {
                let cur = a[k].clone();
                b.assert_zero(
                    g.clone() * (AB::Expr::ONE - bit.clone()) * (ns[k].clone() - cur.clone()),
                );
                b.assert_zero(g.clone() * bit.clone() * (ns[10 + k].clone() - cur));
            }
        }

        // ------------------------------------------------------------ C5: nf
        if self.on(Group::C5) {
            // NF1 = [DS_NF, 16, nk, rho[0..2] | 0^12]: nk from the register, rho from R_b.
            let g = sel(Sel::ChainNf1);
            for k in 0..8 {
                gate!(g, ns[2 + k].clone(), loc[RB + k].clone());
            }
            let g = sel(Sel::Nf1In);
            for k in 0..2 {
                gate!(g, s[10 + k].clone(), loc[RB + k].clone());
            }
            // NF2 = [rho[2..8], state[6..24]].
            let g = sel(Sel::ChainNf2);
            for k in 0..WIDTH {
                let x = if k < 6 {
                    loc[RB + 2 + k].clone()
                } else {
                    a[k].clone()
                };
                gate!(g, ns[k].clone(), x);
            }
            for i in 0..n_in {
                let g = per[layout::sel_nf_out(i)].clone();
                for k in 0..8 {
                    gate!(g, a[k].clone(), pubv[pv::nf(i) + k].clone());
                }
            }
        }

        // ------------------------------------------------------------ C6: Merkle, dummy
        if self.on(Group::C6) {
            // H2 input = left ‖ right ‖ 0^4; R[0..10] keeps the left child for the feed-forward.
            let g = sel(Sel::MerkleIn);
            for k in 20..WIDTH {
                b.assert_zero(g.clone() * s[k].clone());
            }
            for k in 0..10 {
                gate!(g, loc[R + k].clone(), s[k].clone());
            }
            // H2 output = π(in)[0..10] + left, placed by the next level's position bit.
            let g = sel(Sel::ChainNode);
            let bit = nxt[BIT].clone();
            for k in 0..10 {
                let cur = a[k].clone() + loc[R + k].clone();
                b.assert_zero(
                    g.clone() * (AB::Expr::ONE - bit.clone()) * (ns[k].clone() - cur.clone()),
                );
                b.assert_zero(g.clone() * bit.clone() * (ns[10 + k].clone() - cur));
            }
            // Root unless dummy.
            let g = sel(Sel::Root);
            let real = AB::Expr::ONE - loc[DM].clone();
            for k in 0..10 {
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
            b.assert_zero(sel(Sel::MerkleIn) * bit.clone() * (bit - AB::Expr::ONE));
        }

        // ------------------------------------------------------------ C8: rho_out
        if self.on(Group::C8) {
            // RHO_j = [DS_RHO, 9, nf0, j, 0 | 0^12].
            let g = sel(Sel::RhoIn);
            for k in 0..8 {
                gate!(g, s[2 + k].clone(), pubv[pv::nf(0) + k].clone());
            }
            b.assert_zero(g.clone() * s[10].clone() - sel(Sel::JV));
            b.assert_zero(g.clone() * s[11].clone());
            let g = sel(Sel::SetRho);
            for k in 0..8 {
                gate!(g, loc[RB + k].clone(), a[k].clone());
            }
            // rho_out absorbed by the output commitment (CM2).
            let g = sel(Sel::ChainCm2Out);
            for k in 0..8 {
                gate!(g, ns[2 + k].clone(), loc[RB + k].clone());
            }
        }

        // ------------------------------------------------------------ C9: cm_out
        if self.on(Group::C9) {
            // CM1 = [DS_CM, 28, pd_j, v_j[0..2] | 0^12]; pd_j is free.
            let g = sel(Sel::Cm1Out);
            for k in 0..2 {
                gate!(g, s[10 + k].clone(), loc[V + k].clone());
            }
            // CM2 = [v_j[2..4], rho_out, rcm[0..2], state[12..24]]; CM3 = [rcm[2..8], state[6..24]].
            let g = sel(Sel::ChainCm2Out);
            for k in 0..2 {
                gate!(g, ns[k].clone(), loc[V + 2 + k].clone());
            }
            for k in RATE..WIDTH {
                gate!(g, ns[k].clone(), a[k].clone());
            }
            let g = sel(Sel::ChainCm3Out);
            for k in 6..WIDTH {
                gate!(g, ns[k].clone(), a[k].clone());
            }
            for j in 0..layout::N_OUT {
                let g = per[layout::sel_cm_out(n_in, j)].clone();
                for k in 0..10 {
                    gate!(g, a[k].clone(), pubv[pv::cm_out(n_in, j) + k].clone());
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

        if self.on(Group::Slot) {
            self.eval_slot(b, &loc, &nxt, &per, &pubv);
        }

        // ------------------------------------------------------------ register carries
        if self.on(Group::Regs) {
            let carries = [
                (Sel::CarryA, RA, 8),
                (Sel::CarryB, RB, 8),
                (Sel::CarryFf, R, 10),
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
    /// Constraints of the signature slot (layout in [`layout::slot`]).
    #[allow(clippy::too_many_lines)]
    fn eval_slot<AB: AirBuilder<F = F>>(
        &self,
        b: &mut AB,
        loc: &[AB::Expr],
        nxt: &[AB::Expr],
        per: &[AB::Expr],
        pubv: &[AB::Expr],
    ) {
        use crate::hwsig::DS_WLEAF;
        use layout::slot::*;
        use layout::{A, AR, S};
        let sel = |s: Sel| per[s as usize].clone();
        let one = || AB::Expr::ONE;
        let s = |k: usize| loc[S + k].clone();
        let a = |k: usize| loc[A + k].clone();
        let ns = |k: usize| nxt[S + k].clone();
        macro_rules! gate {
            ($g:expr, $x:expr, $y:expr) => {
                b.assert_zero($g.clone() * ($x - $y))
            };
        }
        let bool_ = |b: &mut AB, g: &AB::Expr, x: AB::Expr| {
            b.assert_zero(g.clone() * x.clone() * (x - AB::Expr::ONE));
        };

        // MSG.0 = [DS_SIGMSG, q, ρ, txid, 0^7].
        let g = sel(Sel::MsgIn);
        gate!(g, s(0), sel(Sel::SDsV));
        gate!(g, s(1), loc[Q].clone());
        for k in 0..crate::hwsig::TXID_ELEMS {
            gate!(g, s(6 + k), pubv[pv::txid(self.n_in) + k].clone());
        }
        for k in 17..WIDTH {
            b.assert_zero(g.clone() * s(k));
        }
        // MSG.4: the digest elements into MU.
        let g = sel(Sel::MsgOut);
        for e in 0..MSG_ELEMS {
            gate!(g, nxt[MU + e].clone(), a(e));
        }
        // QB row: q_e bits, q_e ≠ 127, MU ← μ − 2^24·q (the remainders r_e); chain start:
        // ACCW = [DS_WLEAF, 0^7], CSUM = KC = 0.
        let g = sel(Sel::QbRow);
        for e in 0..MSG_ELEMS {
            let mut q = AB::Expr::ZERO;
            for j in 0..7 {
                let x = loc[8 * e + j].clone();
                bool_(b, &g, x.clone());
                q += x * AB::Expr::from_u32(1 << j);
            }
            gate!(
                g,
                (q.clone() - AB::Expr::from_u32(127)) * loc[8 * e + 7].clone(),
                one()
            );
            gate!(
                g,
                nxt[MU + e].clone(),
                loc[MU + e].clone() - q * AB::Expr::from_u32(1 << BITS_PER_ELEM)
            );
        }
        gate!(g, nxt[ACCW].clone(), AB::Expr::from_u32(DS_WLEAF));
        for k in 1..8 {
            b.assert_zero(g.clone() * nxt[ACCW + k].clone());
        }
        b.assert_zero(g.clone() * nxt[CSUM].clone());
        b.assert_zero(g.clone() * nxt[KC].clone());
        // STEP.0 = [DS_WCHAIN, k, x, 0^14].
        let g = sel(Sel::StepIn);
        gate!(g, s(0), sel(Sel::SDsV));
        gate!(g, s(1), loc[KC].clone());
        for k in 10..WIDTH {
            b.assert_zero(g.clone() * s(k));
        }
        // STEP.4: β boolean; the next chain index; the bits of the current element; checksum.
        let beta = loc[BETA].clone();
        let g = sel(Sel::StepOut);
        bool_(b, &g, beta.clone());
        gate!(g, nxt[KC].clone(), loc[KC].clone() + one());
        let rem_in = sel(Sel::ContRem) * loc[REM].clone()
            + sel(Sel::LoadMu) * loc[MU].clone()
            + sel(Sel::LoadCs) * loc[CSUM].clone();
        b.assert_zero(
            rem_in
                - sel(Sel::StepOut) * beta.clone()
                - sel(Sel::RemNext) * nxt[REM].clone() * AB::Expr::TWO,
        );
        let g = sel(Sel::LoadMu);
        for e in 0..MSG_ELEMS - 1 {
            gate!(g, nxt[MU + e].clone(), loc[MU + e + 1].clone());
        }
        gate!(
            sel(Sel::CsUpd),
            nxt[CSUM].clone(),
            loc[CSUM].clone() + one() - beta.clone()
        );
        // Chain ends: β = 0 ⇒ end = F(k, x) (β = 1: the end is the signature value itself).
        let not_beta = one() - beta;
        let g = sel(Sel::Step1Out) * not_beta.clone();
        for k in 0..8 {
            gate!(g, loc[PEND + k].clone(), a(k));
        }
        let g = sel(Sel::Step2Out) * not_beta;
        for k in 0..8 {
            gate!(g, ns(16 + k), a(k));
        }
        // ABS.0 = acc ‖ end_2t ‖ end_2t+1; ABS.4: acc ← out + acc.
        let g = sel(Sel::AbsIn);
        for k in 0..8 {
            gate!(g, s(k), loc[ACCW + k].clone());
            gate!(g, s(8 + k), loc[PEND + k].clone());
        }
        let g = sel(Sel::AbsOut);
        for k in 0..8 {
            gate!(g, nxt[ACCW + k].clone(), a(k) + loc[ACCW + k].clone());
        }
        // The last chain row: the leaf into path level 0, placed by its bit.
        let g = sel(Sel::PathLeaf);
        let nb = nxt[BITP].clone();
        for k in 0..8 {
            let leaf = loc[ACCW + k].clone();
            b.assert_zero(g.clone() * (one() - nb.clone()) * (ns(2 + k) - leaf.clone()));
            b.assert_zero(g.clone() * nb.clone() * (ns(10 + k) - leaf));
        }
        // PATH.0 = [DS_XNODE, l, left, right, 0^6]; LEFT = left; flags.
        let g = sel(Sel::PathIn);
        gate!(g, s(0), sel(Sel::SDsV));
        gate!(g, s(1), sel(Sel::SLevV));
        for k in 18..WIDTH {
            b.assert_zero(g.clone() * s(k));
        }
        for k in 0..8 {
            gate!(g, loc[LEFT + k].clone(), s(2 + k));
        }
        bool_(b, &g, loc[BITP].clone());
        bool_(b, &g, loc[PASS].clone());
        b.assert_zero(g.clone() * loc[PASS].clone() * loc[BITP].clone());
        let g = sel(Sel::PathInit);
        b.assert_zero(g.clone() * loc[QACC].clone());
        b.assert_zero(g.clone() * loc[NPASS].clone());
        // PATH.4: node = pass ? LEFT : out, placed by the next level's bit (a pass level is
        // followed by a pass level, whose bit is 0).
        let pass = loc[PASS].clone();
        let g = sel(Sel::PathOut);
        for k in 0..8 {
            b.assert_zero(g.clone() * (one() - nb.clone() - pass.clone()) * (ns(2 + k) - a(k)));
            b.assert_zero(g.clone() * nb.clone() * (ns(10 + k) - a(k)));
            b.assert_zero(g.clone() * pass.clone() * (ns(2 + k) - loc[LEFT + k].clone()));
        }
        b.assert_zero(
            g.clone() * (nxt[QACC].clone() - loc[QACC].clone())
                - sel(Sel::Pow2V) * loc[BITP].clone(),
        );
        gate!(g, nxt[NPASS].clone(), loc[NPASS].clone() + pass.clone());
        b.assert_zero(g.clone() * pass.clone() * (one() - nxt[PASS].clone()));
        // Last level: root and h into AUTH; the leaf index matches the path bits.
        let g = sel(Sel::PathRoot);
        for k in 0..8 {
            let out = a(k) + pass.clone() * (loc[LEFT + k].clone() - a(k));
            gate!(g, ns(2 + k), out);
        }
        let h_max = AB::Expr::from_usize(H_MAX);
        gate!(g, ns(1), h_max - loc[NPASS].clone() - pass);
        b.assert_zero(
            g.clone() * (loc[Q].clone() - loc[QACC].clone())
                - sel(Sel::Pow2VRoot) * loc[BITP].clone(),
        );
        // AUTH.0 = [DS_AUTH, h, root, 0^14]; AUTH.4 output into AR.
        let g = sel(Sel::AuthIn);
        gate!(g, s(0), sel(Sel::SDsV));
        for k in 10..WIDTH {
            b.assert_zero(g.clone() * s(k));
        }
        let g = sel(Sel::AuthOut);
        for k in 0..8 {
            gate!(g, nxt[AR + k].clone(), a(k));
        }
        // Register carries.
        let carries: [(Sel, usize, usize); 9] = [
            (Sel::CarryQ, Q, 1),
            (Sel::CarryMu, MU, MSG_ELEMS),
            (Sel::CarryRem, REM, 1),
            (Sel::CarryCs, CSUM, 1),
            (Sel::CarryKc, KC, 1),
            (Sel::CarryPend, PEND, 8),
            (Sel::CarryAccW, ACCW, 8),
            (Sel::CarryAr, AR, 8),
            (Sel::CarryPath, LEFT, 8),
        ];
        for (s_c, at, len) in carries {
            let g = sel(s_c);
            for k in at..at + len {
                gate!(g, nxt[k].clone(), loc[k].clone());
            }
        }
        let g = sel(Sel::CarryPath);
        for k in [BITP, PASS, QACC, NPASS] {
            gate!(g, nxt[k].clone(), loc[k].clone());
        }
    }
}

/// Test hook behind [`TxAir::without_constraint`]: a builder that forwards everything to the
/// inner builder except one constraint, which it replaces by `0 = 0` (so that every constraint
/// keeps its index and the constraint count is unchanged).
#[cfg(test)]
mod skip_one {
    use p3_air::AirBuilder;
    use p3_field::PrimeCharacteristicRing;

    pub(super) struct SkipOne<'a, AB> {
        inner: &'a mut AB,
        skip: usize,
        next: usize,
    }

    impl<'a, AB> SkipOne<'a, AB> {
        pub(super) fn new(inner: &'a mut AB, skip: usize) -> Self {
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
            if idx == self.skip {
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
