//! The trace generator of the block layout ([`crate::layout`]).

use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;

use kd_crypto::poseidon::{DS_AK, DS_CM, DS_NF, DS_NK, DS_OK, DS_PD, DS_RHO};

use super::{
    Computed, Gen, Tamper, WitnessF, bump, field_carries, first_chunk, overwrite, write_bits,
};
use crate::layout::{
    self, ACC, AR, BIT, DM, MERKLE_DEPTH, N_OUT, R, RA, RB, ROWS_PER_INPUT, ROWS_PER_OUTPUT, Row,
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
        jumps: match tamper {
            T::SlotJumps(j) => j,
            _ => [(0, 0, F::ZERO); 4],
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
    let auth_root = slot_trace(&mut g, w);
    let mut roots = Vec::with_capacity(n_in);
    let mut leaves = Vec::with_capacity(n_in);
    let mut nfs: Vec<[F; 8]> = Vec::with_capacity(n_in);

    for (i, inp_w) in w.inputs.iter().enumerate() {
        let b = layout::input_row(i);
        let end = b + ROWS_PER_INPUT - 1;
        let p = |k: usize| layout::in_perm(i, k);
        // NK, AK
        let out = g.perm(p(inp::NK), &first_chunk(8, DS_NK, &inp_w.sk));
        let mut nk: [F; 8] = core::array::from_fn(|k| out[k]);
        g.reg(p(inp::NK), p(inp::AK), RA, &inp_w.sk);
        let mut sk_ak = inp_w.sk;
        if let T::SkCarry { i: t, k } = tamper
            && t == i
        {
            sk_ak = bump(&inp_w.sk, k);
            g.set(p(inp::AK), RA, &sk_ak);
        }
        let out = g.perm(p(inp::AK), &first_chunk(8, DS_AK, &sk_ak));
        let ak: [F; 8] = core::array::from_fn(|k| out[k]);
        g.reg(p(inp::NK) + PH4, p(inp::PD2) + PH4, RB, &nk);
        if let T::NkReg { i: t, k, carry } = tamper
            && t == i
        {
            nk = bump(&nk, k);
            let from = if carry { p(inp::AK) } else { p(inp::NK) + PH4 };
            g.reg(from, p(inp::PD2) + PH4, RB, &nk);
        }
        // OK = H(DS_OK, [t] ‖ X ‖ nk), X = ak (t = 0) or the auth root (t = 1).
        let mut x = vec![inp_w.ty];
        // X = ak + t·(A − ak): ak for t = 0, A for t = 1 (any other t only in negative tests).
        let xs: [F; 8] = core::array::from_fn(|k| ak[k] + inp_w.ty * (auth_root[k] - ak[k]));
        x.extend_from_slice(&xs);
        x.push(nk[0]);
        let st = g.perm(p(inp::OK1), &first_chunk(17, DS_OK, &x));
        let out = g.perm(p(inp::OK2), &overwrite(&st, &nk[1..]));
        let ok: [F; 8] = core::array::from_fn(|k| out[k]);
        // PD = H(DS_PD, ok ‖ d).
        let mut x = ok.to_vec();
        x.extend_from_slice(&inp_w.d[..2]);
        let st = g.perm(p(inp::PD1), &first_chunk(12, DS_PD, &x));
        let out = g.perm(p(inp::PD2), &overwrite(&st, &inp_w.d[2..]));
        let mut pd: [F; 8] = core::array::from_fn(|k| out[k]);
        g.reg(p(inp::PD2) + PH4, p(inp::CM1), RA, &pd);
        if let T::PdReg { i: t, k, carry } = tamper
            && t == i
        {
            pd = bump(&pd, k);
            let from = if carry {
                p(inp::NF1)
            } else {
                p(inp::PD2) + PH4
            };
            g.reg(from, p(inp::CM1), RA, &pd);
        }
        // NF = H(DS_NF, nk ‖ rho).
        let mut x = nk.to_vec();
        x.extend_from_slice(&inp_w.rho[..2]);
        let st = g.perm(p(inp::NF1), &first_chunk(16, DS_NF, &x));
        let out = g.perm(p(inp::NF2), &overwrite(&st, &inp_w.rho[2..]));
        let mut nf: [F; 8] = core::array::from_fn(|k| out[k]);
        if let T::NfOut { i: t, k } = tamper
            && t == i
        {
            nf = bump(&nf, k);
        }
        nfs.push(nf);
        g.reg(p(inp::NF1), p(inp::CM1) + PH4, RB, &inp_w.rho);
        if let T::RhoCarry { i: t, k } = tamper
            && t == i
        {
            g.reg(p(inp::NF2), p(inp::CM1) + PH4, RB, &bump(&inp_w.rho, k));
        }
        let rho_cm: [F; 8] = core::array::from_fn(|k| g.get(p(inp::CM1) + PH4, RB + k));
        // CM = H(DS_CM, pd ‖ v ‖ rho ‖ rcm).
        let mut x = pd.to_vec();
        x.extend_from_slice(&inp_w.v[..2]);
        let st = g.perm(p(inp::CM1), &first_chunk(28, DS_CM, &x));
        let mut chunk = inp_w.v[2..].to_vec();
        chunk.extend_from_slice(&rho_cm);
        chunk.extend_from_slice(&inp_w.rcm[..2]);
        let st = g.perm(p(inp::CM2), &overwrite(&st, &chunk));
        let out = g.perm(p(inp::CM3), &overwrite(&st, &inp_w.rcm[2..]));
        let mut cur: [F; 10] = core::array::from_fn(|k| out[k]);
        if let T::Node { i: t, l: 0, k } = tamper
            && t == i
        {
            cur = bump(&cur, k);
        }
        leaves.push(cur);
        // Merkle path.
        for l in 0..MERKLE_DEPTH {
            let r0 = p(inp::m(l));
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
            let mut input = [F::ZERO; WIDTH];
            input[..10].copy_from_slice(&left);
            input[10..20].copy_from_slice(&right);
            let out = g.perm(r0, &input);
            g.reg(r0, r0 + PH4, R, &left);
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
                g.reg(r0 + phase, r0 + PH4, R, &ff);
            }
            g.set(r0, BIT, &[bit]);
            // A gap before this level carries its bit.
            if l > 0 && rows[r0 - 1].row == Row::Gap {
                g.set(r0 - 1, BIT, &[bit]);
            }
            cur = core::array::from_fn(|k| out[k] + ff[k]);
        }
        roots.push(cur);
        // Range check: bits of the four limbs in S ‖ A ‖ R; V and DM through the segment.
        let rc = layout::in_rc(i);
        g.reg(b, end, V, &inp_w.v);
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
        // AR through every input (the last input's last row carries it into the outputs).
        g.reg(b, end + 1, AR, &auth_root);
    }

    let nf0 = nfs[0];
    let mut cm_out = [[F::ZERO; 10]; N_OUT];
    for (j, o) in w.outputs.iter().enumerate() {
        let b = layout::output_row(n_in, j);
        let end = b + ROWS_PER_OUTPUT - 1;
        let p = |k: usize| layout::out_perm(n_in, j, k);
        let mut x = nf0.to_vec();
        x.push(F::from_usize(j));
        let o_rho = g.perm(p(out::RHO), &first_chunk(9, DS_RHO, &x));
        let mut rho: [F; 8] = core::array::from_fn(|k| o_rho[k]);
        if let T::RhoOut { j: t, k } = tamper
            && t == j
        {
            rho = bump(&rho, k);
        }
        g.reg(p(out::RHO) + PH4, p(out::CM1) + PH4, RB, &rho);
        let mut x = o.pd.to_vec();
        x.extend_from_slice(&o.v[..2]);
        let st = g.perm(p(out::CM1), &first_chunk(28, DS_CM, &x));
        let mut chunk = o.v[2..].to_vec();
        chunk.extend_from_slice(&rho);
        chunk.extend_from_slice(&o.rcm[..2]);
        let st = g.perm(p(out::CM2), &overwrite(&st, &chunk));
        let o_cm = g.perm(p(out::CM3), &overwrite(&st, &o.rcm[2..]));
        cm_out[j] = core::array::from_fn(|k| o_cm[k]);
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
            auth_root,
        },
    )
}

/// A register of the signature slot: `val` is its value on the current row.
struct Reg<const N: usize> {
    col: usize,
    val: [F; N],
}

impl<const N: usize> Reg<N> {
    fn new(col: usize, val: [F; N]) -> Self {
        Self { col, val }
    }

    /// Applies the jumps of `row` (`Tamper::SlotJumps`) and writes the register there.
    fn at(&mut self, g: &mut Gen, row: usize) {
        for (i, v) in self.val.iter_mut().enumerate() {
            *v += g.jump(row, self.col + i);
        }
        g.set(row, self.col, &self.val);
    }
}

/// Writes the signature slot (rows `0..SLOT_ROWS`) and the `AR` register value; returns the
/// auth root the inputs use. An invalid signature yields a trace that violates the slot
/// constraints.
///
/// The slot's registers are simulated row by row and every value is read from the trace cell
/// the AIR reads (the quotient bits from `MU` on the QB row, `β` from the loaded remainder, the
/// chain index from `KC`, the absorbed accumulator and even end from `ACCW` and `PEND`, `LEFT`
/// from the level's input), so a register jump (`Tamper::SlotJumps`) or a changed permutation
/// input (`Tamper::PermCell`) is carried consistently into everything computed from it.
#[allow(clippy::too_many_lines)]
fn slot_trace(g: &mut Gen, w: &WitnessF) -> [F; 8] {
    use crate::hwsig::{DS_AUTH, DS_SIGMSG, DS_WCHAIN, DS_WLEAF, DS_XNODE};
    use layout::slot::*;
    let sw = &w.slot;
    let blk = layout::BLOCK;
    // Q, from MSG.0 to the last path level.
    let mut q_reg = Reg::new(Q, [sw.q]);
    for row in MSG_ROW..=path_row(H_MAX - 1) + PH4 {
        q_reg.at(g, row);
    }
    // Message digest.
    let mut inp = [F::ZERO; WIDTH];
    inp[0] = F::from_u32(DS_SIGMSG);
    inp[1] = g.get(MSG_ROW, Q);
    inp[2..6].copy_from_slice(&sw.rho);
    inp[6..17].copy_from_slice(&w.txid);
    let mu_out = g.perm(MSG_ROW, &inp);
    let mut mu: Reg<MSG_ELEMS> = Reg::new(MU, core::array::from_fn(|e| mu_out[e]));
    for row in MSG_ROW + ROWS_PER_PERM..=QB_ROW {
        mu.at(g, row);
    }
    // Quotient bits and inverses of the MU on the QB row; the remainders r_e.
    for e in 0..MSG_ELEMS {
        let x = mu.val[e].as_canonical_u32();
        let q = x >> BITS_PER_ELEM;
        mu.val[e] = F::from_u32(x & ((1 << BITS_PER_ELEM) - 1));
        for b in 0..7 {
            g.set(QB_ROW, 8 * e + b, &[F::from_bool((q >> b) & 1 == 1)]);
        }
        let z = (F::from_u32(q) - F::from_u32(127))
            .try_inverse()
            .unwrap_or(F::ZERO);
        g.set(QB_ROW, 8 * e + 7, &[z]);
    }
    // Chains and compressions, row by row. MU is a shift register (before the load of
    // element e it holds r_e, …, r_5, 0, …); REM holds the unpeeled bits; CSUM the zero bits.
    let msg_end = CHAIN_ROW + MSG_BLOCKS * blk;
    let cs_end = step_row(MSG_BITS) + PH4;
    let last_row = PATH_ROW - 1;
    let mut acc0 = [F::ZERO; 8];
    acc0[0] = F::from_u32(DS_WLEAF);
    let mut accw = Reg::new(ACCW, acc0);
    let mut rem = Reg::new(REM, [F::ZERO]);
    let mut csum = Reg::new(CSUM, [F::ZERO]);
    let mut kc = Reg::new(KC, [F::ZERO]);
    let mut pend = Reg::new(PEND, [F::ZERO; 8]);
    let half = F::TWO.inverse();
    let mut step = ([F::ZERO; 8], [F::ZERO; WIDTH]);
    let mut odd_end = [F::ZERO; 8];
    let mut abs_out = [F::ZERO; WIDTH];
    for row in CHAIN_ROW..=last_row {
        let off = (row - CHAIN_ROW) % blk;
        let pair = (row - CHAIN_ROW) / blk;
        if row <= msg_end {
            mu.at(g, row);
        }
        if row <= cs_end {
            csum.at(g, row);
        }
        rem.at(g, row);
        kc.at(g, row);
        accw.at(g, row);
        if (PH4 + 1..=2 * ROWS_PER_PERM).contains(&off) {
            pend.at(g, row);
        }
        let k = 2 * pair + off / ROWS_PER_PERM;
        match off {
            // STEP.0 = [DS_WCHAIN, k, x, 0^14].
            0 | 5 => {
                let x = sw.chains.get(k).copied().unwrap_or([F::ZERO; 8]);
                let mut inp = [F::ZERO; WIDTH];
                inp[0] = F::from_u32(DS_WCHAIN);
                inp[1] = kc.val[0];
                inp[2..10].copy_from_slice(&x);
                step = (x, g.perm(row, &inp));
            }
            // STEP.4: β = the low bit of the loaded value; the next row's registers.
            4 | 9 => {
                let (j, last) = if k < MSG_BITS {
                    (k % BITS_PER_ELEM, BITS_PER_ELEM - 1)
                } else {
                    (k - MSG_BITS, CSUM_BITS - 1)
                };
                let rem_in = match (j, k < MSG_BITS) {
                    (0, true) => mu.val[0],
                    (0, false) => csum.val[0],
                    _ => rem.val[0],
                };
                let beta = F::from_u32(rem_in.as_canonical_u32() & 1) + g.jump(row, BETA);
                g.set(row, BETA, &[beta]);
                let (x, out) = step;
                let end = if beta == F::ONE {
                    x
                } else {
                    core::array::from_fn(|i| out[i])
                };
                kc.val[0] += F::ONE;
                rem.val[0] = if j == last {
                    F::ZERO
                } else {
                    (rem_in - beta) * half
                };
                if j == 0 && k < MSG_BITS {
                    mu.val =
                        core::array::from_fn(|e| mu.val.get(e + 1).copied().unwrap_or(F::ZERO));
                }
                if k < MSG_BITS {
                    csum.val[0] += F::ONE - beta;
                }
                if k.is_multiple_of(2) {
                    pend.val = end;
                    pend.at(g, row);
                } else {
                    odd_end = end;
                }
            }
            // ABS.0 = ACCW ‖ PEND ‖ end_2t+1.
            10 => {
                let mut inp = [F::ZERO; WIDTH];
                inp[..8].copy_from_slice(&accw.val);
                inp[8..16].copy_from_slice(&pend.val);
                inp[16..24].copy_from_slice(&odd_end);
                abs_out = g.perm(row, &inp);
            }
            // ABS.4: ACCW ← out + ACCW.
            14 => accw.val = core::array::from_fn(|i| abs_out[i] + accw.val[i]),
            _ => {}
        }
    }
    // XMSS path: the leaf is ACCW on the last chain row. A level's registers live from the gap
    // before it (if any) to its phase 4; its input is placed by its first-row bit.
    let q = sw.q.as_canonical_u32();
    let mut node = accw.val;
    let (mut qacc, mut npass) = (F::ZERO, F::ZERO);
    for l in 0..H_MAX {
        let r0 = path_row(l);
        let from = if l > 0 && r0 - 1 != path_row(l - 1) + PH4 {
            r0 - 1
        } else {
            r0
        };
        let pass_l = l >= sw.h;
        let bit_l = if pass_l { 0 } else { (q >> l) & 1 };
        let mut bitp = Reg::new(BITP, [F::from_u32(bit_l)]);
        let mut pass = Reg::new(PASS, [F::from_bool(pass_l)]);
        let mut qa = Reg::new(QACC, [qacc]);
        let mut np = Reg::new(NPASS, [npass]);
        bitp.at(g, from);
        let bit = bitp.val[0];
        let sib = sw.path[l];
        let (left, right) = if bit == F::ZERO {
            (node, sib)
        } else if bit == F::ONE {
            (sib, node)
        } else {
            (node, node)
        };
        let mut inp = [F::ZERO; WIDTH];
        inp[0] = F::from_u32(DS_XNODE);
        inp[1] = F::from_usize(l);
        inp[2..10].copy_from_slice(&left);
        inp[10..18].copy_from_slice(&right);
        let out = g.perm(r0, &inp);
        // LEFT is the level's input as written (PATH.0 S[2..10]).
        let mut left_reg: Reg<8> = Reg::new(LEFT, core::array::from_fn(|i| g.get(r0, S + 2 + i)));
        for row in from..=r0 + PH4 {
            if row != from {
                bitp.at(g, row);
            }
            pass.at(g, row);
            qa.at(g, row);
            np.at(g, row);
            left_reg.at(g, row);
        }
        // Phase 4: node = out + pass·(LEFT − out); QACC += 2^l·bit; NPASS += pass.
        let p = pass.val[0];
        node = core::array::from_fn(|i| out[i] + p * (left_reg.val[i] - out[i]));
        qacc = qa.val[0] + F::from_u32(1 << l) * bitp.val[0];
        npass = np.val[0] + p;
    }
    // Auth root.
    let mut inp = [F::ZERO; WIDTH];
    inp[0] = F::from_u32(DS_AUTH);
    inp[1] = F::from_usize(H_MAX) - npass;
    inp[2..10].copy_from_slice(&node);
    let out = g.perm(AUTH_ROW, &inp);
    let mut ar: Reg<8> = Reg::new(AR, core::array::from_fn(|i| out[i]));
    ar.at(g, AUTH_ROW + ROWS_PER_PERM);
    // The inputs' AR (a jump on the first input row reaches the inputs only).
    let first = AUTH_ROW + ROWS_PER_PERM + 1;
    core::array::from_fn(|i| ar.val[i] + g.jump(first, AR + i))
}
