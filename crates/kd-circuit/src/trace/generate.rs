//! The trace generator of the block layout ([`crate::layout`]).

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use kd_crypto::poseidon::{DS_AK, DS_CM, DS_NF, DS_NK, DS_NODE, DS_OK, DS_PD, DS_RHO};

use super::{
    Computed, Gen, Tamper, WitnessF, bump, field_carries, first_chunk, overwrite, squeeze,
    write_bits,
};
use crate::layout::{
    self, ACC, BIT, C2, DM, MERKLE_DEPTH, N_OUT, R, RA, RB, ROWS_PER_INPUT, ROWS_PER_OUTPUT, Row,
    S, Seg, TRACE_WIDTH, V, inp, out,
};
use crate::poseidon::{F, ROWS_PER_PERM, WIDTH, perm_rows};

const PH4: usize = ROWS_PER_PERM - 1;

/// Builds the trace of `w` for a trace of `height` rows.
#[allow(clippy::too_many_lines)]
pub fn generate(w: &WitnessF, height: usize, tamper: Tamper) -> (RowMajorMatrix<F>, Computed) {
    use Tamper as T;
    let n_in = w.inputs.len();
    let rows = layout::schedule(n_in, height);
    let mut g = Gen {
        vals: F::zero_vec(height * TRACE_WIDTH),
        fault: match tamper {
            T::PermCell { row, col } => Some((row, col)),
            _ => None,
        },
    };
    // Idle permutations: the permutation of the zero state.
    let idle = perm_rows(&[F::ZERO; WIDTH]);
    for (r, kind) in rows.iter().enumerate() {
        if kind.perm() == Some((layout::Perm::Idle, 0)) {
            for (p, sa) in idle.iter().enumerate() {
                g.set(r + p, S, &sa[0]);
                g.set(r + p, layout::A, &sa[1]);
            }
        }
    }
    let mut roots = Vec::with_capacity(n_in);
    let mut leaves = Vec::with_capacity(n_in);
    let mut nfs: Vec<[F; 9]> = Vec::with_capacity(n_in);

    for (i, inp_w) in w.inputs.iter().enumerate() {
        let b = layout::input_row(i);
        let end = b + ROWS_PER_INPUT - 1;
        let p = |k: usize| layout::in_perm(i, k);
        // V (the note's value limbs) through the segment; CM2 absorbs it at CM1.4.
        g.reg(b, end, V, &inp_w.v);
        // NK, AK: [ds, 9, sk(9) | 0^13]; sk in R_a[0..9] from NK.0 to AK.0.
        let out = g.perm(p(inp::NK), &first_chunk(9, DS_NK, &inp_w.sk));
        let mut nk: [F; 9] = core::array::from_fn(|k| out[k]);
        g.reg(p(inp::NK), p(inp::AK), RA, &inp_w.sk);
        let mut sk_ak = inp_w.sk;
        if let T::SkCarry { i: t, k } = tamper
            && t == i
        {
            sk_ak = bump(&inp_w.sk, k);
            g.set(p(inp::AK), RA, &sk_ak);
        }
        let out = g.perm(p(inp::AK), &first_chunk(9, DS_AK, &sk_ak));
        let ak: [F; 9] = core::array::from_fn(|k| out[k]);
        // nk in R_b from NK.4 to NF1.0.
        g.reg(p(inp::NK) + PH4, p(inp::NF1), RB, &nk);
        if let T::NkReg { i: t, k, carry } = tamper
            && t == i
        {
            nk = bump(&nk, k);
            let from = if carry { p(inp::AK) } else { p(inp::NK) + PH4 };
            g.reg(from, p(inp::NF1), RB, &nk);
        }
        // OK = H(DS_OK, [0] ‖ ak ‖ nk) (D390): [DS_OK, 19, 0, ak(0..8)] / [ak(8), nk, state
        // 10..24] / squeeze; ak[8] waits in R_a[12] from AK.4 to OK1.4.
        let xs = ak;
        let mut ra = [F::ZERO; 13];
        ra[12] = xs[8];
        g.reg(p(inp::AK) + PH4, p(inp::OK1) + PH4, RA, &ra);
        if let T::XReg { i: t, carry } = tamper
            && t == i
        {
            let from = if carry { p(inp::OK1) } else { p(inp::AK) + PH4 };
            g.reg(from, p(inp::OK1) + PH4, RA + 12, &[xs[8] + F::ONE]);
        }
        // Test-only tamperings (`tests::okpd`): not compiled into non-test builds.
        #[cfg(test)]
        let forced_ok = match tamper {
            T::OkAbsorbs { i: t, x, nk } if t == i => Some((x, nk)),
            _ => None,
        };
        #[cfg(not(test))]
        let forced_ok: Option<([F; 9], [F; 9])> = None;
        let mut x = vec![F::ZERO];
        x.extend_from_slice(&forced_ok.map_or(xs, |f| f.0)[..8]);
        let st = g.perm(p(inp::OK1), &first_chunk(19, DS_OK, &x));
        let mut chunk = vec![g.get(p(inp::OK1) + PH4, RA + 12)];
        chunk.extend((0..9).map(|k| g.get(p(inp::OK1) + PH4, RB + k)));
        if let Some((fx, fnk)) = forced_ok {
            chunk = vec![fx[8]];
            chunk.extend_from_slice(&fnk);
        }
        let st = g.perm(p(inp::OK2), &overwrite(&st, &chunk));
        let ok = squeeze(&mut g, p(inp::OK3), &st);
        // `ok` in R_a from OK2.4 to PD1.4 (PD1 absorbs ok[0..9], PD2 ok[9..13]).
        g.reg(p(inp::OK2) + PH4, p(inp::PD1) + PH4, RA, &ok);
        if let T::OkReg { i: t, carry } = tamper
            && t == i
        {
            let from = if carry {
                p(inp::PD1)
            } else {
                p(inp::OK2) + PH4
            };
            g.reg(from, p(inp::PD1) + PH4, RA + 12, &[ok[12] + F::ONE]);
        }
        // PD = H(DS_PD, ok ‖ d): [DS_PD, 17, ok(0..9)] / [ok(9..13), d(4), state 8..24] /
        // squeeze.
        let st = g.perm(p(inp::PD1), &first_chunk(17, DS_PD, &ok[..9]));
        let mut chunk: Vec<F> = (9..13).map(|k| g.get(p(inp::PD1) + PH4, RA + k)).collect();
        chunk.extend_from_slice(&inp_w.d);
        let st = g.perm(p(inp::PD2), &overwrite(&st, &chunk));
        let mut pd = squeeze(&mut g, p(inp::PD3), &st);
        g.reg(p(inp::PD2) + PH4, p(inp::CM1) + PH4, RA, &pd);
        if let T::PdReg { i: t, k, carry } = tamper
            && t == i
        {
            pd = bump(&pd, k);
            let from = if carry {
                p(inp::NF1)
            } else {
                p(inp::PD2) + PH4
            };
            g.reg(from, p(inp::CM1) + PH4, RA, &pd);
        }
        // NF = H(DS_NF, nk ‖ rho): [DS_NF, 18, nk(9)] / [rho(9), state 9..24].
        let nk_nf: Vec<F> = (0..9).map(|k| g.get(p(inp::NF1), RB + k)).collect();
        let st = g.perm(p(inp::NF1), &first_chunk(18, DS_NF, &nk_nf));
        // `rho` in R_b from NF1.1 to CM2.4 (NF2, CM2 and CM3 absorb it).
        g.reg(p(inp::NF1) + 1, p(inp::CM2) + PH4, RB, &inp_w.rho);
        let out = g.perm(p(inp::NF2), &overwrite(&st, &inp_w.rho));
        let mut nf: [F; 9] = core::array::from_fn(|k| out[k]);
        if let T::NfOut { i: t, k } = tamper
            && t == i
        {
            nf = bump(&nf, k);
        }
        nfs.push(nf);
        if let T::RhoCarry { i: t, k } = tamper
            && t == i
        {
            g.reg(p(inp::NF2), p(inp::CM2) + PH4, RB, &bump(&inp_w.rho, k));
        }
        let rho_a: [F; 9] = core::array::from_fn(|k| g.get(p(inp::CM1) + PH4, RB + k));
        let rho_b: [F; 9] = core::array::from_fn(|k| g.get(p(inp::CM2) + PH4, RB + k));
        let pd_b: Vec<F> = (9..13).map(|k| g.get(p(inp::CM1) + PH4, RA + k)).collect();
        // Test-only tampering (`tests::okpd`): not compiled into non-test builds.
        #[cfg(test)]
        let (pd_cm, pd_b) = match tamper {
            T::CmAbsorbsPd { i: t, pd: f } if t == i => (f, f[9..].to_vec()),
            _ => (pd, pd_b),
        };
        #[cfg(not(test))]
        let pd_cm = pd;
        // CM = H(DS_CM, pd ‖ v ‖ rho ‖ rcm): [DS_CM, 35, pd(0..9)] / [pd(9..13), v(4),
        // rho(0..3)] / [rho(3..9), rcm(0..5)] / [rcm(5..9)] / squeeze.
        let v_cm: Vec<F> = (0..4).map(|k| g.get(p(inp::CM1) + PH4, V + k)).collect();
        let st = g.perm(p(inp::CM1), &first_chunk(35, DS_CM, &pd_cm[..9]));
        let st = g.perm(
            p(inp::CM2),
            &overwrite(&st, &[&pd_b[..], &v_cm, &rho_a[..3]].concat()),
        );
        let st = g.perm(
            p(inp::CM3),
            &overwrite(&st, &[&rho_b[3..], &inp_w.rcm[..5]].concat()),
        );
        let st = g.perm(p(inp::CM4), &overwrite(&st, &inp_w.rcm[5..]));
        let mut cm = squeeze(&mut g, p(inp::CM5), &st);
        if let T::CmReg { out: false, idx, k } = tamper
            && idx == i
        {
            cm = bump(&cm, k);
        }
        // `cm` in R_a through CM5 (the squeeze digest; ChainLeaf places it at CM5.4).
        g.reg(p(inp::CM4) + PH4, p(inp::CM5) + PH4, RA, &cm);
        let mut cur = cm;
        if let T::Node { i: t, l: 0, k } = tamper
            && t == i
        {
            cur = bump(&cur, k);
        }
        leaves.push(cur);
        // Merkle path: MD2 levels (D371). `place` is the row that places the node entering
        // level `l`; `right[11..13]` waits in C2 from the row after it to MB.0.
        let mut place = p(inp::CM5) + PH4;
        for l in 0..MERKLE_DEPTH {
            let ma = p(inp::ma(l));
            let mb = p(inp::mb(l));
            if let T::Node { i: t, l: tl, k } = tamper
                && t == i
                && tl == l
                && l > 0
            {
                cur = bump(&cur, k);
            }
            let mut bit = inp_w.bits[l];
            if tamper == T::BitIsTwo(i, l) {
                bit = F::TWO;
            }
            let sib = inp_w.path[l];
            let (left, right) = if bit == F::ZERO {
                (cur, sib)
            } else if bit == F::ONE {
                (sib, cur)
            } else {
                (cur, cur)
            };
            g.reg(place + 1, mb, C2, &right[11..]);
            g.set(ma, BIT, &[bit]);
            // A gap before MA.0 carries the bit.
            if place + 1 != ma {
                g.set(place + 1, BIT, &[bit]);
            }
            let mut x = [F::ZERO; WIDTH];
            x[..13].copy_from_slice(&left);
            x[13..].copy_from_slice(&right[..11]);
            let out = g.perm(ma, &x);
            g.reg(ma, ma + PH4, R, &left);
            let mut ff = left;
            if let T::FeedForward {
                i: t,
                l: tl,
                k,
                phase,
            } = tamper
                && t == i
                && tl == l
            {
                ff = bump(&left, k);
                g.reg(ma + phase, ma + PH4, R, &ff);
            }
            let mut h1: [F; 13] = core::array::from_fn(|k| out[k] + ff[k]);
            if let T::H1 { i: t, l: tl, k } = tamper
                && t == i
                && tl == l
            {
                h1 = bump(&h1, k);
            }
            let mut c2 = [right[11], right[12]];
            if let T::C2Jump { i: t, l: tl, k } = tamper
                && t == i
                && tl == l
            {
                c2[k] += F::ONE;
                g.reg(place + 2, mb, C2, &c2);
            }
            let mut y = [F::ZERO; WIDTH];
            y[..13].copy_from_slice(&h1);
            y[13..15].copy_from_slice(&c2);
            y[15] = F::from_u32(DS_NODE);
            let out = g.perm(mb, &y);
            g.reg(mb, mb + PH4, R, &h1);
            let mut ffb = h1;
            if let T::FeedForwardB {
                i: t,
                l: tl,
                k,
                phase,
            } = tamper
                && t == i
                && tl == l
            {
                ffb = bump(&h1, k);
                g.reg(mb + phase, mb + PH4, R, &ffb);
            }
            cur = core::array::from_fn(|k| out[k] + ffb[k]);
            place = mb + PH4;
        }
        roots.push(cur);
        // Range check: bits of the four limbs in S ‖ A ‖ R; V and DM through the segment.
        let rc = layout::in_rc(i);
        let mut v_rc = inp_w.v;
        if let T::VJumpIn { i: t, k, from } = tamper
            && t == i
        {
            debug_assert!(
                b + from > p(inp::CM1) + PH4 && from < ROWS_PER_INPUT,
                "after CM1.4"
            );
            v_rc = bump(&inp_w.v, k);
            g.reg(b + from, end, V, &v_rc);
        }
        for (l, &limb) in v_rc.iter().enumerate() {
            write_bits(&mut g, rc, 16 * l, limb, 16);
        }
        let dummy = if tamper == T::DummyIsTwo(i) {
            F::TWO
        } else {
            inp_w.dummy
        };
        g.reg(b, end, DM, &[dummy]);
    }

    let nf0 = nfs[0];
    let mut cm_out = [[F::ZERO; 13]; N_OUT];
    for (j, o) in w.outputs.iter().enumerate() {
        let b = layout::output_row(n_in, j);
        let end = b + ROWS_PER_OUTPUT - 1;
        let p = |k: usize| layout::out_perm(n_in, j, k);
        // rho_out = H(DS_RHO, nf0 ‖ [j]): [DS_RHO, 10, nf0] / [j, state 1..24].
        let st = g.perm(p(out::RHO1), &first_chunk(10, DS_RHO, &nf0));
        let o_rho = g.perm(p(out::RHO2), &overwrite(&st, &[F::from_usize(j)]));
        let mut rho: [F; 9] = core::array::from_fn(|k| o_rho[k]);
        if let T::RhoOut { j: t, k } = tamper
            && t == j
        {
            rho = bump(&rho, k);
        }
        // `rho_out` in R_b from RHO2.4 to CM2.4 (CM2 and CM3 absorb it).
        g.reg(p(out::RHO2) + PH4, p(out::CM2) + PH4, RB, &rho);
        // [DS_CM, 35, pd(0..9)] / [pd(9..13), v, rho(0..3)] / [rho(3..9), rcm(0..5)] /
        // [rcm(5..9)] / squeeze.
        let st = g.perm(p(out::CM1), &first_chunk(35, DS_CM, &o.pd[..9]));
        let st = g.perm(
            p(out::CM2),
            &overwrite(&st, &[&o.pd[9..], &o.v[..], &rho[..3]].concat()),
        );
        let st = g.perm(
            p(out::CM3),
            &overwrite(&st, &[&rho[3..], &o.rcm[..5]].concat()),
        );
        let st = g.perm(p(out::CM4), &overwrite(&st, &o.rcm[5..]));
        cm_out[j] = squeeze(&mut g, p(out::CM5), &st);
        if let T::CmReg { out: true, idx, k } = tamper
            && idx == j
        {
            cm_out[j] = bump(&cm_out[j], k);
        }
        g.reg(p(out::CM4) + PH4, p(out::CM5) + PH4, layout::RA, &cm_out[j]);
        g.reg(b, end, V, &o.v);
        let mut v_rc = o.v;
        if let T::VJump { j: t, k } = tamper
            && t == j
        {
            v_rc = bump(&o.v, k);
            g.reg(p(out::CM2), end, V, &v_rc);
        }
        for (l, &limb) in v_rc.iter().enumerate() {
            write_bits(&mut g, layout::out_rc(n_in, j), 16 * l, limb, 16);
        }
    }

    // Fee range check.
    let fee_row = layout::fee_row(n_in);
    for (l, &limb) in w.fee.iter().enumerate() {
        write_bits(&mut g, fee_row, 16 * l, limb, 16);
    }
    // Running sums: ACC on row r = Σ over range-check rows before r of ±V.
    let mut run = [F::ZERO; 4];
    for (r, kind) in rows.iter().enumerate() {
        g.set(r, ACC, &run);
        if kind.row == Row::RangeCheck {
            let sign = matches!(kind.seg, Seg::In(_));
            for (k, x) in run.iter_mut().enumerate() {
                let v = g.get(r, V + k);
                if sign {
                    *x += v;
                } else {
                    *x -= v;
                }
            }
        }
    }
    // Balance row: signed carries of the final running sums.
    let carries = field_carries(&run, &w.fee);
    for (t, &ct) in carries.iter().enumerate() {
        write_bits(
            &mut g,
            layout::bal_row(n_in),
            S + 5 * t,
            ct + F::from_u32(16),
            5,
        );
    }
    // Copy gaps take the next row's `S` (written last: the next permutation is final).
    for (r, kind) in rows.iter().enumerate() {
        if kind.row == Row::Gap && kind.seg != Seg::Pad {
            let next: [F; WIDTH] = core::array::from_fn(|k| g.get(r + 1, S + k));
            g.set(r, S, &next);
        }
    }
    (
        RowMajorMatrix::new(g.vals, TRACE_WIDTH),
        Computed {
            roots,
            leaves,
            nf: nfs,
            cm_out,
        },
    )
}
