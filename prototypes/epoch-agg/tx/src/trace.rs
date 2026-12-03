//! Trace generation (witness → execution trace + statement), with optional tampering used by
//! the negative tests. A tampering keeps every relation honest except the targeted one, so the
//! resulting trace violates exactly one constraint group of the AIR.

use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::GenericPoseidon2LinearLayersKoalaBear;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::generate_trace_rows;
use rand::Rng;

use crate::F;
use crate::air::p2_constants;
use crate::hash::{self, PermCall, WIDE, WIDTH};
use crate::layout::*;
use crate::witness::*;

/// Ways to break exactly one relation of the statement (negative tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tamper {
    None,
    /// (1) nk register ≠ Hs(DS_NK, sk); everything downstream uses the wrong nk.
    WrongNk(usize),
    /// (1) ak computed from a different sk than nk.
    AkFromOtherSk(usize),
    /// (2) pd absorbs an ok ≠ Hs(DS_OK, [0]‖ak‖nk).
    WrongOk(usize),
    /// (3) cm absorbs a pd ≠ Hs(DS_PD, ok‖d).
    WrongPd(usize),
    /// (4) Merkle leaf ≠ Hs(DS_CM, …) of the input note.
    WrongCm(usize),
    /// (5) nf computed with another key than the nk register.
    NfOtherKey(usize),
    /// (6) Merkle path leads to a root different from the public root.
    WrongRoot,
    /// (7) dummy flag of input 1 is 2 (non-boolean).
    DummyNonBoolean,
    /// (7) a position bit of input `.0` at level `.1` is 2 (non-boolean).
    PosBitNonBoolean(usize, usize),
    /// (8) rho_out_j ≠ Hs(DS_RHO, nf[0]‖[j]).
    RhoNotFromNf(usize),
    /// (9) public cm_out_j ≠ Hs(DS_CM, pd‖v‖rho_out‖rcm).
    WrongCmOut(usize),
}

/// Everything the trace generator needs besides the trace itself.
#[derive(Clone, Debug)]
pub struct Generated {
    pub trace: RowMajorMatrix<F>,
    pub statement: Statement,
}

struct InputRows {
    calls: Vec<PermCall>,
    nk_reg: Digest,
    rho_reg: Digest,
    nf: Digest,
    root: Wide,
}

fn rand_digest_ne<R: Rng>(rng: &mut R, x: &Digest) -> Digest {
    loop {
        let y = random_digest(rng);
        if &y != x {
            return y;
        }
    }
}

fn input_rows_pre<R: Rng>(w: &InputWitness, i: usize, tamper: Tamper, rng: &mut R) -> InputPre {
    let mut calls = Vec::with_capacity(ROWS_PER_INPUT);
    // NK, AK
    let nk_true = hash::hs8(hash::DS_NK, &w.sk);
    calls.extend(hash::hs_calls(hash::DS_NK, &w.sk));
    let sk_ak = if tamper == Tamper::AkFromOtherSk(i) {
        rand_digest_ne(rng, &w.sk)
    } else {
        w.sk
    };
    calls.extend(hash::hs_calls(hash::DS_AK, &sk_ak));
    let ak = hash::hs8(hash::DS_AK, &sk_ak);
    let nk = if tamper == Tamper::WrongNk(i) {
        rand_digest_ne(rng, &nk_true)
    } else {
        nk_true
    };
    // OK
    let mut x = vec![F::ZERO];
    x.extend_from_slice(&ak);
    x.extend_from_slice(&nk);
    calls.extend(hash::hs_calls(hash::DS_OK, &x));
    let ok_true = ok_of(&ak, &nk);
    let ok = if tamper == Tamper::WrongOk(i) {
        rand_digest_ne(rng, &ok_true)
    } else {
        ok_true
    };
    // PD
    let mut x = ok.to_vec();
    x.extend_from_slice(&w.d);
    calls.extend(hash::hs_calls(hash::DS_PD, &x));
    let pd_true = pd_of(&ok, &w.d);
    let pd = if tamper == Tamper::WrongPd(i) {
        rand_digest_ne(rng, &pd_true)
    } else {
        pd_true
    };
    // CM
    let mut x = pd.to_vec();
    x.extend_from_slice(&w.v);
    x.extend_from_slice(&w.rho);
    x.extend_from_slice(&w.rcm);
    calls.extend(hash::hs_calls(hash::DS_CM, &x));
    let cm_true = cm_of(&pd, &w.v, &w.rho, &w.rcm);
    let cm = if tamper == Tamper::WrongCm(i) {
        let mut c = cm_true;
        c[3] += F::ONE;
        c
    } else {
        cm_true
    };
    InputPre { calls, nk, cm }
}

struct InputPre {
    calls: Vec<PermCall>,
    nk: Digest,
    cm: Wide,
}

/// When both inputs are real notes, make their paths consistent with the leaves actually
/// used (which differ from the honest ones under some tamperings), so that both reach one root.
fn fix_shared_paths(ws: &mut [InputWitness; 2], leaves: [&Wide; 2]) {
    let bit = |w: &InputWitness, k: usize| w.pos_bits[k] == F::ONE;
    if ws.iter().any(|w| w.dummy == F::ONE) {
        return;
    }
    if ws
        .iter()
        .any(|w| w.pos_bits.iter().any(|&b| b != F::ZERO && b != F::ONE))
    {
        return;
    }
    let Some(split) = (0..MERKLE_DEPTH)
        .rev()
        .find(|&k| bit(&ws[0], k) != bit(&ws[1], k))
    else {
        return;
    };
    let n0 = hash::merkle_root(leaves[0], &ws[0].path[..split], &ws[0].pos_bits[..split]);
    let n1 = hash::merkle_root(leaves[1], &ws[1].path[..split], &ws[1].pos_bits[..split]);
    ws[0].path[split] = n1;
    ws[1].path[split] = n0;
    for k in split + 1..MERKLE_DEPTH {
        ws[1].path[k] = ws[0].path[k];
    }
}

fn input_rows_post<R: Rng>(
    w: &InputWitness,
    i: usize,
    pre: InputPre,
    tamper: Tamper,
    rng: &mut R,
) -> InputRows {
    let InputPre { mut calls, nk, cm } = pre;
    // Merkle
    let mut bits = w.pos_bits;
    if let Tamper::PosBitNonBoolean(ti, level) = tamper
        && ti == i
    {
        bits[level] = F::TWO;
    }
    let mut cur = cm;
    for (sib, &b) in w.path.iter().zip(&bits) {
        let (l, r) = hash::merkle_children(&cur, sib, b);
        let input = hash::h2_input(&l, &r);
        let output = hash::permute(input);
        calls.push(PermCall { input, output });
        cur = hash::h2_from_call(&input, &output);
    }
    let root = cur;
    // NF
    let nk_nf = if tamper == Tamper::NfOtherKey(i) {
        rand_digest_ne(rng, &nk)
    } else {
        nk
    };
    let mut x = nk_nf.to_vec();
    x.extend_from_slice(&w.rho);
    calls.extend(hash::hs_calls(hash::DS_NF, &x));
    let nf = nf_of(&nk_nf, &w.rho);
    assert_eq!(calls.len(), ROWS_PER_INPUT);
    InputRows {
        calls,
        nk_reg: nk,
        rho_reg: w.rho,
        nf,
        root,
    }
}

struct OutputRows {
    calls: Vec<PermCall>,
    rho_reg: Digest,
    cm: Wide,
}

fn output_rows<R: Rng>(
    w: &OutputWitness,
    j: usize,
    nf0: &Digest,
    tamper: Tamper,
    rng: &mut R,
) -> OutputRows {
    let mut x = nf0.to_vec();
    x.push(F::from_usize(j));
    let mut calls = hash::hs_calls(hash::DS_RHO, &x);
    let rho_true = rho_out_of(nf0, j);
    let rho = if tamper == Tamper::RhoNotFromNf(j) {
        rand_digest_ne(rng, &rho_true)
    } else {
        rho_true
    };
    let mut x = w.pd.to_vec();
    x.extend_from_slice(&w.v);
    x.extend_from_slice(&rho);
    x.extend_from_slice(&w.rcm);
    calls.extend(hash::hs_calls(hash::DS_CM, &x));
    let mut cm = cm_of(&w.pd, &w.v, &rho, &w.rcm);
    if tamper == Tamper::WrongCmOut(j) {
        cm[0] += F::ONE;
    }
    OutputRows {
        calls,
        rho_reg: rho,
        cm,
    }
}

/// Write `x` as 16 bits into `cells` if it is a canonical value < 2^16. Otherwise (a test
/// witness that is out of range) write `x` itself into the first cell: the bit-sum relation
/// still holds, only booleanity fails.
fn write_bits(cells: &mut [F], x: F, nbits: usize) {
    let v = x.as_canonical_u32();
    if v < (1 << nbits) {
        for (k, c) in cells.iter_mut().take(nbits).enumerate() {
            *c = F::from_bool((v >> k) & 1 == 1);
        }
    } else {
        cells[0] = x;
        for c in cells.iter_mut().take(nbits).skip(1) {
            *c = F::ZERO;
        }
    }
}

/// Signed carries in the field: c_k = (Δ_k + c_{k-1}) / 2^16, so the first three balance
/// equations hold by construction; the last (Δ_3 + c_2 = 0) holds iff the balance holds mod p.
pub fn field_carries(vals: &[[F; 4]; 4], fee: &[F; 4]) -> [F; 3] {
    let inv = F::from_u32(1 << 16).inverse();
    let mut c = [F::ZERO; 3];
    let mut prev = F::ZERO;
    for k in 0..3 {
        let delta = vals[0][k] + vals[1][k] - vals[2][k] - vals[3][k] - fee[k];
        c[k] = (delta + prev) * inv;
        prev = c[k];
    }
    c
}

/// Build the trace and the statement for a witness.
pub fn generate<R: Rng>(w: &TxWitness, height: usize, tamper: Tamper, rng: &mut R) -> Generated {
    let rows = schedule(height);
    let pre0 = input_rows_pre(&w.inputs[0], 0, tamper, rng);
    let pre1 = input_rows_pre(&w.inputs[1], 1, tamper, rng);
    let mut inputs = w.inputs.clone();
    fix_shared_paths(&mut inputs, [&pre0.cm, &pre1.cm]);
    let ins = [
        input_rows_post(&inputs[0], 0, pre0, tamper, rng),
        input_rows_post(&inputs[1], 1, pre1, tamper, rng),
    ];
    let nf0 = ins[0].nf;
    let outs: Vec<OutputRows> = (0..2)
        .map(|j| output_rows(&w.outputs[j], j, &nf0, tamper, rng))
        .collect();

    let mut root = if w.inputs[0].dummy == F::ZERO {
        ins[0].root
    } else {
        ins[1].root
    };
    if tamper == Tamper::WrongRoot {
        root[0] += F::ONE;
    }
    // For real inputs the honest generator guarantees ins[i].root == w.root.
    for (i, input) in w.inputs.iter().enumerate() {
        if input.dummy != F::ONE && tamper != Tamper::WrongRoot {
            debug_assert_eq!(ins[i].root, root, "input {i} not under the root");
        }
    }

    let vals: [[F; 4]; 4] = [w.inputs[0].v, w.inputs[1].v, w.outputs[0].v, w.outputs[1].v];
    let carries = field_carries(&vals, &w.fee);

    // Permutation inputs for every row.
    let mut perm_inputs: Vec<[F; WIDTH]> = Vec::with_capacity(height);
    for input in &ins {
        perm_inputs.extend(input.calls.iter().map(|c| c.input));
    }
    for o in &outs {
        perm_inputs.extend(o.calls.iter().map(|c| c.input));
    }
    for m in 0..NUM_RC {
        let target = if m < 16 {
            vals[m / 4][m % 4]
        } else {
            w.fee[m - 16]
        };
        let mut s = [F::ZERO; WIDTH];
        write_bits(&mut s[..16], target, 16);
        perm_inputs.push(s);
    }
    let mut bal = [F::ZERO; WIDTH];
    for (k, c) in carries.iter().enumerate() {
        write_bits(&mut bal[5 * k..5 * k + 5], *c + F::from_u32(16), 5);
    }
    perm_inputs.push(bal);
    assert_eq!(perm_inputs.len(), USED_ROWS);
    perm_inputs.resize(height, [F::ZERO; WIDTH]);

    let p2 = generate_trace_rows::<
        F,
        GenericPoseidon2LinearLayersKoalaBear,
        WIDTH,
        SBOX_DEGREE,
        SBOX_REGISTERS,
        HALF_FULL_ROUNDS,
        PARTIAL_ROUNDS,
    >(perm_inputs, &p2_constants(), 0);

    let mut values = F::zero_vec(height * TRACE_WIDTH);
    for (r, row) in values.chunks_exact_mut(TRACE_WIDTH).enumerate() {
        let p2_row = p2.row_slice(r).expect("row");
        row[..P2_WIDTH].copy_from_slice(&p2_row);
        let kind = rows[r];
        match kind.seg {
            Seg::In(i) => {
                row[NK..NK + 8].copy_from_slice(&ins[i].nk_reg);
                row[RHO..RHO + 8].copy_from_slice(&ins[i].rho_reg);
            }
            Seg::Out(j) => row[RHO..RHO + 8].copy_from_slice(&outs[j].rho_reg),
            Seg::None => {}
        }
        for (i, v) in vals.iter().enumerate() {
            row[VALS + 4 * i..VALS + 4 * i + 4].copy_from_slice(v);
        }
        let dummy1 = if tamper == Tamper::DummyNonBoolean {
            F::TWO
        } else {
            w.inputs[1].dummy
        };
        row[D] = w.inputs[0].dummy;
        row[D + 1] = dummy1;
        if let (Ty::Merkle(l), Seg::In(i)) = (kind.ty, kind.seg) {
            let mut b = w.inputs[i].pos_bits[l];
            if tamper == Tamper::PosBitNonBoolean(i, l) {
                b = F::TWO;
            }
            row[BIT] = b;
        }
    }

    let statement = Statement {
        pool_id: w.pool_id,
        root,
        nf: [ins[0].nf, ins[1].nf],
        cm_out: [outs[0].cm, outs[1].cm],
        fee: w.fee,
        txid: w.txid,
    };
    let _ = WIDE;
    Generated {
        trace: RowMajorMatrix::new(values, TRACE_WIDTH),
        statement,
    }
}
