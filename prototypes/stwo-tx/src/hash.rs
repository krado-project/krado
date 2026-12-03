//! Native `Hs`, `H2` and the note-tree Merkle root (spec 01 §1.2 as refined by the historical prototype statement).

use stwo::core::fields::m31::M31;

use crate::p2::{permute, WIDTH};

pub const RATE: usize = 14;
pub const DIGEST: usize = 8;
pub const WIDE: usize = 10;
pub const DEPTH: usize = 32;

pub const DS_AK: u32 = 1;
pub const DS_NK: u32 = 2;
pub const DS_OK: u32 = 3;
pub const DS_PD: u32 = 4;
pub const DS_CM: u32 = 5;
pub const DS_NF: u32 = 6;
pub const DS_RHO: u32 = 7;

pub type Digest = [M31; DIGEST];
pub type Wide = [M31; WIDE];

pub const fn m31(x: u32) -> M31 {
    M31::from_u32_unchecked(x)
}

pub const ZERO: M31 = m31(0);

/// Sponge `Hs(ds, x)`: rate 14, capacity 10, state[14] = ds, absorb `[len(x)] ‖ x` in chunks of
/// 14 added into state[0..14], permuting after each chunk (last chunk zero-padded).
/// Returns the full final state; callers take the first 8 or 10 elements.
pub fn hs_state(ds: u32, x: &[M31]) -> [M31; WIDTH] {
    let mut seq = Vec::with_capacity(x.len() + 1);
    seq.push(m31(x.len() as u32));
    seq.extend_from_slice(x);
    let mut state = [ZERO; WIDTH];
    state[RATE] = m31(ds);
    for chunk in seq.chunks(RATE) {
        for (i, v) in chunk.iter().enumerate() {
            state[i] = state[i] + *v;
        }
        state = permute(state);
    }
    state
}

pub fn hs8(ds: u32, x: &[M31]) -> Digest {
    let s = hs_state(ds, x);
    std::array::from_fn(|i| s[i])
}

pub fn hs10(ds: u32, x: &[M31]) -> Wide {
    let s = hs_state(ds, x);
    std::array::from_fn(|i| s[i])
}

/// `H2(a, b) = first10(π(a ‖ b ‖ 0^4) + (a ‖ b ‖ 0^4))`.
pub fn h2(a: &Wide, b: &Wide) -> Wide {
    let mut st = [ZERO; WIDTH];
    st[..WIDE].copy_from_slice(a);
    st[WIDE..2 * WIDE].copy_from_slice(b);
    let out = permute(st);
    std::array::from_fn(|i| out[i] + st[i])
}

/// Merkle step: bit = 0 → current node is the left child.
pub fn merkle_step(cur: &Wide, sib: &Wide, bit: bool) -> Wide {
    if bit {
        h2(sib, cur)
    } else {
        h2(cur, sib)
    }
}

pub fn merkle_root(leaf: &Wide, path: &[Wide; DEPTH], pos: u64) -> Wide {
    let mut cur = *leaf;
    for (k, sib) in path.iter().enumerate() {
        cur = merkle_step(&cur, sib, (pos >> k) & 1 == 1);
    }
    cur
}

pub fn limbs(v: u64) -> [M31; 4] {
    std::array::from_fn(|k| m31(((v >> (16 * k)) & 0xffff) as u32))
}

pub fn cat(parts: &[&[M31]]) -> Vec<M31> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

pub fn note_cm(pd: &Digest, v: &[M31; 4], rho: &Digest, rcm: &Digest) -> Wide {
    hs10(DS_CM, &cat(&[pd, v, rho, rcm]))
}

pub fn nullifier(nk: &Digest, rho: &Digest) -> Digest {
    hs8(DS_NF, &cat(&[nk, rho]))
}

pub fn out_rho(nf0: &Digest, j: u32) -> Digest {
    hs8(DS_RHO, &cat(&[nf0, &[m31(j)]]))
}

/// Fixed-length packing of 32 bytes into 11 field elements (3-byte LE chunks, last zero-padded).
pub fn pack_bytes32(b: &[u8; 32]) -> [M31; 11] {
    std::array::from_fn(|i| {
        let mut v = 0u32;
        for j in 0..3 {
            let idx = 3 * i + j;
            if idx < 32 {
                v |= (b[idx] as u32) << (8 * j);
            }
        }
        m31(v)
    })
}
