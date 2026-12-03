//! Native (out-of-circuit) Poseidon2 hashing exactly as in the historical prototype statement.
//!
//! One permutation `π` = Plonky3's KoalaBear Poseidon2, width 24, reference constants
//! (`default_koalabear_poseidon2_24`, R_F = 8, R_P = 23, x^3 S-box).
//!
//! - `Hs(ds, x)`: sponge, rate 14, capacity 10. `state[14] = ds`, all other elements 0.
//!   Absorb `[len(x)] ‖ x` in chunks of 14 by **adding** into `state[0..14]`, permuting after
//!   each chunk; the last partial chunk is zero-padded; there is always at least one
//!   permutation. Output `state[0..k]`.
//! - `H2(a, b) = first10(π(a ‖ b ‖ 0^4) + (a ‖ b ‖ 0^4))`.

use std::sync::OnceLock;

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{Poseidon2KoalaBear, default_koalabear_poseidon2_24};
use p3_symmetric::Permutation;

use crate::F;

pub const WIDTH: usize = 24;
pub const RATE: usize = 14;
pub const CAPACITY_START: usize = RATE;
pub const DIGEST: usize = 8;
pub const WIDE: usize = 10;

pub const DS_AK: u32 = 1;
pub const DS_NK: u32 = 2;
pub const DS_OK: u32 = 3;
pub const DS_PD: u32 = 4;
pub const DS_CM: u32 = 5;
pub const DS_NF: u32 = 6;
pub const DS_RHO: u32 = 7;

pub type Perm = Poseidon2KoalaBear<WIDTH>;

/// The single width-24 permutation used everywhere (in-circuit hash, Merkle commitments of the
/// proof system, Fiat–Shamir challenger).
pub fn perm() -> &'static Perm {
    static P: OnceLock<Perm> = OnceLock::new();
    P.get_or_init(default_koalabear_poseidon2_24)
}

pub fn permute(state: [F; WIDTH]) -> [F; WIDTH] {
    perm().permute(state)
}

/// One permutation call of a sponge: its input state and its output state.
#[derive(Clone, Copy, Debug)]
pub struct PermCall {
    pub input: [F; WIDTH],
    pub output: [F; WIDTH],
}

/// The sequence `[len(x)] ‖ x` split into zero-padded chunks of `RATE` elements.
pub fn sponge_chunks(x: &[F]) -> Vec<[F; RATE]> {
    let mut seq = Vec::with_capacity(x.len() + 1);
    seq.push(F::from_usize(x.len()));
    seq.extend_from_slice(x);
    seq.chunks(RATE)
        .map(|c| {
            let mut chunk = [F::ZERO; RATE];
            chunk[..c.len()].copy_from_slice(c);
            chunk
        })
        .collect()
}

/// Run the `Hs` sponge and return every permutation call (used by the trace generator).
pub fn hs_calls(ds: u32, x: &[F]) -> Vec<PermCall> {
    let mut state = [F::ZERO; WIDTH];
    state[CAPACITY_START] = F::from_u32(ds);
    let mut calls = Vec::new();
    for chunk in sponge_chunks(x) {
        for (s, c) in state.iter_mut().zip(chunk) {
            *s += c;
        }
        let input = state;
        state = permute(state);
        calls.push(PermCall {
            input,
            output: state,
        });
    }
    calls
}

pub fn hs<const K: usize>(ds: u32, x: &[F]) -> [F; K] {
    let calls = hs_calls(ds, x);
    let out = calls.last().expect("at least one permutation").output;
    core::array::from_fn(|i| out[i])
}

pub fn hs8(ds: u32, x: &[F]) -> [F; DIGEST] {
    hs::<DIGEST>(ds, x)
}

pub fn hs10(ds: u32, x: &[F]) -> [F; WIDE] {
    hs::<WIDE>(ds, x)
}

/// Input state of the `H2` permutation: `a ‖ b ‖ 0^4`.
pub fn h2_input(a: &[F; WIDE], b: &[F; WIDE]) -> [F; WIDTH] {
    let mut s = [F::ZERO; WIDTH];
    s[..WIDE].copy_from_slice(a);
    s[WIDE..2 * WIDE].copy_from_slice(b);
    s
}

/// `first10(π(x) + x)` for `x = a ‖ b ‖ 0^4`.
pub fn h2_from_call(input: &[F; WIDTH], output: &[F; WIDTH]) -> [F; WIDE] {
    core::array::from_fn(|i| output[i] + input[i])
}

pub fn h2(a: &[F; WIDE], b: &[F; WIDE]) -> [F; WIDE] {
    let input = h2_input(a, b);
    h2_from_call(&input, &permute(input))
}

/// Merkle root of `leaf` with siblings `path` and position bits `bits` (bit k = 0: the current
/// node is the left child at level k). Bits are field elements so tests can feed non-boolean
/// values; see [`merkle_children`].
pub fn merkle_root(leaf: &[F; WIDE], path: &[[F; WIDE]], bits: &[F]) -> [F; WIDE] {
    let mut cur = *leaf;
    for (sib, &b) in path.iter().zip(bits) {
        let (l, r) = merkle_children(&cur, sib, b);
        cur = h2(&l, &r);
    }
    cur
}

/// Children ordering. The AIR enforces `(1 − b)·(left − cur) = 0` and `b·(right − cur) = 0`;
/// for a non-boolean `b` (only produced by negative tests) both children must equal `cur`.
pub fn merkle_children(cur: &[F; WIDE], sib: &[F; WIDE], b: F) -> ([F; WIDE], [F; WIDE]) {
    if b == F::ZERO {
        (*cur, *sib)
    } else if b == F::ONE {
        (*sib, *cur)
    } else {
        (*cur, *cur)
    }
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeField32;

    use super::*;

    /// Plonky3's test vector for `default_koalabear_poseidon2_24` (p3-koala-bear 0.8.0,
    /// `test_default_koalabear_poseidon2_width_24`).
    #[test]
    fn poseidon2_width24_reference_vector() {
        let input: [u32; 24] = [
            886409618, 1327899896, 1902407911, 591953491, 648428576, 1844789031, 1198336108,
            355597330, 1799586834, 59617783, 790334801, 1968791836, 559272107, 31054313,
            1042221543, 474748436, 135686258, 263665994, 1962340735, 1741539604, 2026927696,
            449439011, 1131357108, 50869465,
        ];
        let expected: [u32; 24] = [
            382801106, 82839311, 1503190615, 1987418517, 854076995, 1862291425, 262755189,
            1050814217, 722724562, 741265943, 1026879332, 754316749, 1966025564, 1518878196,
            502200188, 1368172258, 845459257, 1711434837, 724453836, 171032289, 655223446,
            1098636135, 407832555, 1707498914,
        ];
        let out = permute(input.map(F::from_u32));
        assert_eq!(out.map(|x| x.as_canonical_u32()), expected);
    }

    #[test]
    fn sponge_chunking() {
        // len 8 → sequence of 9 → one chunk; len 13 → 14 → one chunk; len 14 → 15 → two.
        assert_eq!(sponge_chunks(&[F::ONE; 8]).len(), 1);
        assert_eq!(sponge_chunks(&[F::ONE; 13]).len(), 1);
        assert_eq!(sponge_chunks(&[F::ONE; 14]).len(), 2);
        assert_eq!(sponge_chunks(&[F::ONE; 28]).len(), 3);
        assert_eq!(sponge_chunks(&[]).len(), 1);
        let c = sponge_chunks(&[F::TWO; 3]);
        assert_eq!(c[0][0], F::from_u32(3));
        assert_eq!(c[0][3], F::TWO);
        assert_eq!(c[0][4], F::ZERO);
    }

    #[test]
    fn hs_matches_manual_sponge() {
        let x: Vec<F> = (1..=17).map(F::from_u32).collect();
        let mut s = [F::ZERO; WIDTH];
        s[14] = F::from_u32(DS_NF);
        // chunk 1: [17, 1..13]
        s[0] += F::from_u32(17);
        for i in 0..13 {
            s[1 + i] += x[i];
        }
        s = permute(s);
        for i in 0..4 {
            s[i] += x[13 + i];
        }
        s = permute(s);
        assert_eq!(hs8(DS_NF, &x)[..], s[..8]);
    }
}
