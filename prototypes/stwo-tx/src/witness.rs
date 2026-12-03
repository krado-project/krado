//! Witness and statement of the 2→2 transaction (spec 04 §4.2), with fault injection for the
//! negative tests.

use rand::Rng;
use stwo::core::fields::m31::{M31, P};

use crate::hash::*;

pub const N_IN: usize = 2;
pub const N_OUT: usize = 2;

/// Public inputs. Everything here is mixed into the Fiat–Shamir channel before any challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub pool_id: M31,
    pub root: Wide,
    pub nf: [Digest; N_IN],
    pub cm_out: [Wide; N_OUT],
    pub fee: [M31; 4],
    pub txid: [M31; 11],
}

impl Statement {
    pub fn to_u32s(&self) -> Vec<u32> {
        let mut v = vec![self.pool_id.0];
        v.extend(self.root.iter().map(|x| x.0));
        for n in &self.nf {
            v.extend(n.iter().map(|x| x.0));
        }
        for c in &self.cm_out {
            v.extend(c.iter().map(|x| x.0));
        }
        v.extend(self.fee.iter().map(|x| x.0));
        v.extend(self.txid.iter().map(|x| x.0));
        v
    }

    /// Native checks done by the verifier on the statement itself: canonical field elements
    /// (guaranteed by the M31 type when constructed by `from_u32s`) and fee limbs < 2^16
    /// (constraint 10 for the public `fee`).
    pub fn check(&self) -> bool {
        self.fee.iter().all(|l| l.0 < (1 << 16))
    }
}

#[derive(Clone, Debug)]
pub struct InputWitness {
    pub sk: Digest,
    pub d: [M31; 4],
    pub v: [M31; 4],
    pub rho: Digest,
    pub rcm: Digest,
    // Intermediate values as claimed by the witness (wired between hash invocations).
    pub ak: Digest,
    pub nk: Digest,
    pub ok: Digest,
    pub pd: Digest,
    pub cm: Wide,
    pub nf: Digest,
    pub path: [Wide; DEPTH],
    /// Position bits as field elements (honest: 0/1).
    pub bits: [M31; DEPTH],
    pub dummy: M31,
}

#[derive(Clone, Debug)]
pub struct OutputWitness {
    pub pd: Digest,
    pub v: [M31; 4],
    pub rcm: Digest,
    pub rho: Digest,
    pub cm: Wide,
}

#[derive(Clone, Debug)]
pub struct TxWitness {
    pub inputs: [InputWitness; N_IN],
    pub outputs: [OutputWitness; N_OUT],
    /// Signed carries c[0..3] of the balance check, as field elements.
    pub carries: [M31; 3],
}

/// Faults for the negative tests (each violates exactly one constraint of 04 §4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    None,
    /// 1: nk_i ≠ Hs(DS_NK, sk_i) (downstream values consistent with the wrong nk).
    WrongNk(usize),
    /// 2: ok_i ≠ Hs(DS_OK, 0 ‖ ak ‖ nk).
    WrongOk(usize),
    /// 3: pd_i ≠ Hs(DS_PD, ok ‖ d) (spending a foreign note).
    WrongPd(usize),
    /// 4: cm_i (the leaf in the tree) ≠ Hs(DS_CM, note).
    WrongCm(usize),
    /// 5: public nf[i] computed with another nullifier key.
    NfOtherKey(usize),
    /// 6: Merkle path to a different root.
    WrongPath(usize),
    /// 6: dummy input with v ≠ 0 (balance adjusted so only this rule fails).
    DummyNonZero,
    /// 7: non-boolean position bit (= 2) with a matching "selection" of children.
    NonBooleanBit(usize),
    /// 8: rho_out[j] not derived from nf[0].
    RhoNotFromNf(usize),
    /// 9: public cm_out[j] ≠ Hs(DS_CM, output note).
    WrongCmOut(usize),
    /// 10: an output limb equal to p − 1 ("−1"), compensated by the other output (inflation
    /// modulo p).
    LimbOverflow,
    /// 11: balance off by one.
    BalanceOffByOne,
    /// 11: balance holds only modulo p (outputs exceed inputs by p); carries out of range.
    CarryOutOfRange,
}

fn rand_f<R: Rng>(rng: &mut R) -> M31 {
    M31::from_u32_unchecked(rng.gen_range(0..P))
}
fn rand_arr<R: Rng, const N: usize>(rng: &mut R) -> [M31; N] {
    std::array::from_fn(|_| rand_f(rng))
}

fn bits_of(pos: u64) -> [M31; DEPTH] {
    std::array::from_fn(|k| m31(((pos >> k) & 1) as u32))
}

/// Keys and note of one input. `nk_override` etc. implement the faults.
struct NoteKeys {
    sk: Digest,
    d: [M31; 4],
    ak: Digest,
    nk: Digest,
    ok: Digest,
    pd: Digest,
}

fn keys<R: Rng>(rng: &mut R, i: usize, fault: Fault) -> NoteKeys {
    let sk: Digest = rand_arr(rng);
    let d: [M31; 4] = rand_arr(rng);
    let ak = hs8(DS_AK, &sk);
    let mut nk = hs8(DS_NK, &sk);
    if fault == Fault::WrongNk(i) {
        nk = rand_arr(rng);
    }
    let mut ok = hs8(DS_OK, &cat(&[&[ZERO], &ak, &nk]));
    if fault == Fault::WrongOk(i) {
        ok = rand_arr(rng);
    }
    let mut pd = hs8(DS_PD, &cat(&[&ok, &d]));
    if fault == Fault::WrongPd(i) {
        pd = rand_arr(rng);
    }
    NoteKeys { sk, d, ak, nk, ok, pd }
}

/// Compute carries exactly in the field: c_k = (S_in[k] − S_out[k] + c_{k−1}) / 2^16.
fn carries_field(s_in: &[M31; 4], s_out: &[M31; 4]) -> [M31; 3] {
    let inv = m31(1 << 16).inverse();
    let mut c = [ZERO; 3];
    let mut prev = ZERO;
    for k in 0..3 {
        c[k] = (s_in[k] - s_out[k] + prev) * inv;
        prev = c[k];
    }
    c
}

/// Integer carries with floor division (used when the balance does not hold).
fn carries_floor(s_in: &[M31; 4], s_out: &[M31; 4]) -> [M31; 3] {
    let mut c = [ZERO; 3];
    let mut prev: i64 = 0;
    for k in 0..3 {
        let d = s_in[k].0 as i64 - s_out[k].0 as i64 + prev;
        let ck = d.div_euclid(1 << 16);
        c[k] = M31::from(ck as i32);
        prev = ck;
    }
    c
}

fn signed(x: M31) -> i64 {
    if x.0 > P / 2 {
        x.0 as i64 - P as i64
    } else {
        x.0 as i64
    }
}

/// Generates a random transaction and its statement. `n_real` = 2 (two real inputs) or 1 (input
/// 1 is a dummy).
pub fn generate<R: Rng>(rng: &mut R, n_real: usize, fault: Fault) -> (TxWitness, Statement) {
    assert!(n_real == 1 || n_real == 2);
    let dummy = [false, n_real == 1 || fault == Fault::DummyNonZero];

    // Values.
    let fee_u: u64 = rng.gen_range(1..1 << 40);
    let v_in_u: [u64; 2] = [
        rng.gen_range(fee_u + 1..1 << 60),
        if dummy[1] { 0 } else { rng.gen_range(0..1 << 60) },
    ];
    let mut v_in = v_in_u.map(limbs);
    if fault == Fault::DummyNonZero {
        v_in[1] = limbs(rng.gen_range(1..1 << 40));
    }
    let v_in_total: u64 = v_in_u[0]
        + v_in_u[1]
        + if fault == Fault::DummyNonZero { from_limbs(&v_in[1]) } else { 0 };
    let avail = v_in_total - fee_u;
    let v0: u64 = rng.gen_range(0..=avail);
    let v_out_u = [v0, avail - v0];
    let mut v_out = v_out_u.map(limbs);
    let fee = limbs(fee_u);
    match fault {
        Fault::BalanceOffByOne => {
            // Make sure limb 0 does not overflow.
            v_out[0][0] = m31((v_out[0][0].0 + 1) & 0xffff);
            if v_out[0][0].0 == 0 {
                v_out[0][0] = m31(2); // still off (by 2 or 1 relative), never balanced
            }
        }
        Fault::CarryOutOfRange => {
            // Output 0 receives p more than balance allows; all limbs stay < 2^16.
            let nv = v_out_u[0] + P as u64;
            v_out[0] = limbs(nv);
        }
        Fault::LimbOverflow => {
            // out0.limb0 = p - 1 ("-1"), out1.limb0 += 1: balanced modulo p limb-wise.
            // Limb sums are unchanged modulo p, so the carries stay small and valid; only the
            // range check of out0.limb0 (and possibly out1.limb0) fails.
            let a = v_out[0][0];
            v_out[0][0] = m31(P - 1);
            v_out[1][0] = v_out[1][0] + a + m31(1);
        }
        _ => {}
    }

    // Balance limb sums.
    let s_in: [M31; 4] = std::array::from_fn(|k| v_in[0][k] + v_in[1][k]);
    let s_out: [M31; 4] = std::array::from_fn(|k| v_out[0][k] + v_out[1][k] + fee[k]);
    let carries = match fault {
        Fault::BalanceOffByOne => carries_floor(&s_in, &s_out),
        _ => carries_field(&s_in, &s_out),
    };
    if !matches!(fault, Fault::BalanceOffByOne | Fault::CarryOutOfRange) {
        debug_assert!(carries.iter().all(|c| signed(*c).abs() <= 16), "{carries:?}");
    }

    // Inputs.
    let mut ins: Vec<InputWitness> = Vec::new();
    for i in 0..N_IN {
        let k = keys(rng, i, fault);
        let rho: Digest = rand_arr(rng);
        let rcm: Digest = rand_arr(rng);
        let mut cm = note_cm(&k.pd, &v_in[i], &rho, &rcm);
        if fault == Fault::WrongCm(i) {
            cm = rand_arr(rng);
        }
        let nf = nullifier(&k.nk, &rho);
        ins.push(InputWitness {
            sk: k.sk,
            d: k.d,
            v: v_in[i],
            rho,
            rcm,
            ak: k.ak,
            nk: k.nk,
            ok: k.ok,
            pd: k.pd,
            cm,
            nf,
            path: [[ZERO; WIDE]; DEPTH],
            bits: [ZERO; DEPTH],
            dummy: if dummy[i] { m31(1) } else { ZERO },
        });
    }

    // Tree: both real inputs under one root with random siblings.
    let pos0: u64 = rng.gen_range(0..1u64 << 32);
    let mut pos1: u64 = rng.gen_range(0..1u64 << 32);
    while pos1 == pos0 {
        pos1 = rng.gen_range(0..1u64 << 32);
    }
    let mut path0: [Wide; DEPTH] = std::array::from_fn(|_| rand_arr(rng));
    let mut path1: [Wide; DEPTH] = std::array::from_fn(|_| rand_arr(rng));
    let root;
    if !dummy[1] {
        let l = 63 - (pos0 ^ pos1).leading_zeros() as usize; // highest differing bit
        let node_at = |leaf: &Wide, path: &[Wide; DEPTH], pos: u64, lvl: usize| {
            let mut cur = *leaf;
            for k in 0..lvl {
                cur = merkle_step(&cur, &path[k], (pos >> k) & 1 == 1);
            }
            cur
        };
        let n1 = node_at(&ins[1].cm, &path1, pos1, l);
        path0[l] = n1;
        let n0 = node_at(&ins[0].cm, &path0, pos0, l);
        path1[l] = n0;
        path1[(l + 1)..DEPTH].copy_from_slice(&path0[(l + 1)..DEPTH]);
        root = merkle_root(&ins[0].cm, &path0, pos0);
        debug_assert_eq!(root, merkle_root(&ins[1].cm, &path1, pos1));
    } else {
        root = merkle_root(&ins[0].cm, &path0, pos0);
    }
    ins[0].path = path0;
    ins[0].bits = bits_of(pos0);
    ins[1].path = path1;
    ins[1].bits = bits_of(pos1);

    let mut root_pub = root;
    match fault {
        Fault::WrongPath(i) => {
            // Replace one sibling after the root has been fixed.
            ins[i].path[17] = rand_arr(rng);
        }
        Fault::NonBooleanBit(i) => {
            // Level 5 gets bit 2 with children (left, right) = (cur + 2δ, cur + δ),
            // δ = sib − cur. The root follows the resulting (cheating) chain.
            ins[i].bits[5] = m31(2);
            root_pub = merkle_chain(&ins[i].cm, &ins[i].path, &ins[i].bits);
            // The other input would no longer open to the new root, so this fault is only
            // generated with input 1 a dummy.
            assert!(i == 0 && dummy[1], "NonBooleanBit requires i = 0 and n_real = 1");
        }
        _ => {}
    }

    // Public nullifiers. rho_out is derived from the *public* nf[0] (spec 03 §3.1).
    let nf_pub: [Digest; 2] = std::array::from_fn(|i| {
        if fault == Fault::NfOtherKey(i) {
            let other_nk: Digest = rand_arr(rng);
            nullifier(&other_nk, &ins[i].rho)
        } else {
            ins[i].nf
        }
    });

    // Outputs.
    let mut outs: Vec<OutputWitness> = Vec::new();
    let mut cm_pub = [[ZERO; WIDE]; 2];
    for j in 0..N_OUT {
        let pd: Digest = rand_arr(rng);
        let rcm: Digest = rand_arr(rng);
        let mut rho = out_rho(&nf_pub[0], j as u32);
        if fault == Fault::RhoNotFromNf(j) {
            rho = rand_arr(rng);
        }
        let cm = note_cm(&pd, &v_out[j], &rho, &rcm);
        cm_pub[j] = cm;
        if fault == Fault::WrongCmOut(j) {
            let other_rcm: Digest = rand_arr(rng);
            cm_pub[j] = note_cm(&pd, &v_out[j], &rho, &other_rcm);
        }
        outs.push(OutputWitness { pd, v: v_out[j], rcm, rho, cm });
    }

    let mut txid_bytes = [0u8; 32];
    rng.fill(&mut txid_bytes);
    let stmt = Statement {
        pool_id: m31(1),
        root: root_pub,
        nf: nf_pub,
        cm_out: cm_pub,
        fee,
        txid: pack_bytes32(&txid_bytes),
    };
    let w = TxWitness {
        inputs: [ins[0].clone(), ins[1].clone()],
        outputs: [outs[0].clone(), outs[1].clone()],
        carries,
    };
    (w, stmt)
}

pub fn from_limbs(l: &[M31; 4]) -> u64 {
    (0..4).map(|k| (l[k].0 as u64) << (16 * k)).sum()
}

/// Merkle chain with arbitrary bit values (as the AIR sees it): for a bit b the children are
/// (cur + b·δ, cur + (b−1)·δ) with δ = sib − cur when b ∉ {0, 1}; for b ∈ {0, 1} the usual order.
pub fn children(cur: &Wide, sib: &Wide, b: M31) -> (Wide, Wide) {
    if b == ZERO {
        (*cur, *sib)
    } else if b == m31(1) {
        (*sib, *cur)
    } else {
        let left = std::array::from_fn(|k| cur[k] + b * (sib[k] - cur[k]));
        let right = std::array::from_fn(|k| cur[k] + (b - m31(1)) * (sib[k] - cur[k]));
        (left, right)
    }
}

pub fn merkle_chain(leaf: &Wide, path: &[Wide; DEPTH], bits: &[M31; DEPTH]) -> Wide {
    let mut cur = *leaf;
    for k in 0..DEPTH {
        let (l, r) = children(&cur, &path[k], bits[k]);
        cur = h2(&l, &r);
    }
    cur
}
