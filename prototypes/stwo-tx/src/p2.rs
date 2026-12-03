//! Poseidon2 permutation of width 24 over M31.
//!
//! Round numbers (R_F = 8, R_P = 22), round constants, the external matrix (`MDSMat4` light
//! permutation) and the internal diagonal `[-2, 2^0, 2^1, ..., 2^22]` are those of Plonky3's
//! `p3-mersenne-31` 0.8.0 instance `default_mersenne31_poseidon2_24()` (constants generated with
//! the Poseidon2 authors' Grain-LFSR script). The constants are read from that crate at runtime;
//! `tests::matches_plonky3` checks that this implementation agrees with Plonky3's permutation and
//! the reference test vector.
//!
//! The linear layers are written generically so that the same code is used for native hashing,
//! trace generation and the AIR constraints.

use std::ops::{Add, Mul, Sub};
use std::sync::OnceLock;

use p3_field::PrimeField32;
use stwo::core::fields::m31::{BaseField, M31};
use stwo::core::fields::FieldExpOps;

pub const WIDTH: usize = 24;
pub const HALF_FULL: usize = 4;
pub const PARTIAL: usize = 22;

pub struct Constants {
    /// Initial (first-half) external round constants.
    pub ext_init: [[M31; WIDTH]; HALF_FULL],
    /// Terminal (second-half) external round constants.
    pub ext_term: [[M31; WIDTH]; HALF_FULL],
    /// Internal round constants (added to state[0]).
    pub internal: [M31; PARTIAL],
    /// Inverse of the external matrix M_E (used by the two-row trace layout).
    pub me_inv: [[M31; WIDTH]; WIDTH],
}

fn conv(x: p3_mersenne_31::Mersenne31) -> M31 {
    M31::from_u32_unchecked(x.as_canonical_u32())
}

pub fn constants() -> &'static Constants {
    static C: OnceLock<Constants> = OnceLock::new();
    C.get_or_init(|| {
        let ei = p3_mersenne_31::MERSENNE31_POSEIDON2_RC_24_EXTERNAL_INITIAL;
        let et = p3_mersenne_31::MERSENNE31_POSEIDON2_RC_24_EXTERNAL_FINAL;
        let ii = p3_mersenne_31::MERSENNE31_POSEIDON2_RC_24_INTERNAL;
        assert_eq!(ei.len(), HALF_FULL);
        assert_eq!(et.len(), HALF_FULL);
        assert_eq!(ii.len(), PARTIAL);
        let ext_init = std::array::from_fn(|r| std::array::from_fn(|l| conv(ei[r][l])));
        let ext_term = std::array::from_fn(|r| std::array::from_fn(|l| conv(et[r][l])));
        let internal = std::array::from_fn(|r| conv(ii[r]));
        Constants {
            ext_init,
            ext_term,
            internal,
            me_inv: invert_external(),
        }
    })
}

/// Ring operations needed by the linear layers.
pub trait Ring:
    Clone + Add<Self, Output = Self> + Sub<Self, Output = Self> + Mul<BaseField, Output = Self>
{
}
impl<T> Ring for T where
    T: Clone + Add<T, Output = T> + Sub<T, Output = T> + Mul<BaseField, Output = T>
{
}

#[inline(always)]
fn dbl<T: Ring>(x: &T) -> T {
    x.clone() + x.clone()
}

/// Plonky3 `MDSMat4` (`apply_mat4`): [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]].
#[inline(always)]
fn mat4<T: Ring>(x: [T; 4]) -> [T; 4] {
    let t01 = x[0].clone() + x[1].clone();
    let t23 = x[2].clone() + x[3].clone();
    let t0123 = t01.clone() + t23.clone();
    let t01123 = t0123.clone() + x[1].clone();
    let t01233 = t0123 + x[3].clone();
    let y3 = t01233.clone() + dbl(&x[0]);
    let y1 = t01123.clone() + dbl(&x[2]);
    let y0 = t01123 + t01;
    let y2 = t01233 + t23;
    [y0, y1, y2, y3]
}

/// External linear layer M_E (Plonky3 `mds_light_permutation` for width 24).
pub fn external_linear<T: Ring>(state: &[T; WIDTH]) -> [T; WIDTH] {
    let mut s: [T; WIDTH] = state.clone();
    for c in 0..WIDTH / 4 {
        let y = mat4([
            state[4 * c].clone(),
            state[4 * c + 1].clone(),
            state[4 * c + 2].clone(),
            state[4 * c + 3].clone(),
        ]);
        for (i, v) in y.into_iter().enumerate() {
            s[4 * c + i] = v;
        }
    }
    let sums: [T; 4] = std::array::from_fn(|k| {
        let mut acc = s[k].clone();
        for j in 1..WIDTH / 4 {
            acc = acc + s[4 * j + k].clone();
        }
        acc
    });
    std::array::from_fn(|i| s[i].clone() + sums[i % 4].clone())
}

/// Internal linear layer M_I = 1 + Diag([-2, 2^0, 2^1, ..., 2^22]).
pub fn internal_linear<T: Ring>(state: &[T; WIDTH]) -> [T; WIDTH] {
    let mut part = state[1].clone();
    for s in &state[2..] {
        part = part + s.clone();
    }
    let full = part.clone() + state[0].clone();
    std::array::from_fn(|i| {
        if i == 0 {
            part.clone() - state[0].clone()
        } else {
            full.clone() + state[i].clone() * M31::from_u32_unchecked(1 << (i - 1))
        }
    })
}

#[inline(always)]
pub fn pow5(x: M31) -> M31 {
    let x2 = x.square();
    x2.square() * x
}

/// Native permutation (Plonky3's optimised scalar implementation of the same instance; agreement
/// with [`permute_ref`] is tested).
pub fn permute(input: [M31; WIDTH]) -> [M31; WIDTH] {
    use p3_symmetric::Permutation;
    static P: OnceLock<p3_mersenne_31::Poseidon2Mersenne31<WIDTH>> = OnceLock::new();
    let perm = P.get_or_init(p3_mersenne_31::default_mersenne31_poseidon2_24);
    let mut s: [p3_mersenne_31::Mersenne31; WIDTH] =
        std::array::from_fn(|i| p3_mersenne_31::Mersenne31::new(input[i].0));
    perm.permute_mut(&mut s);
    std::array::from_fn(|i| M31::from_u32_unchecked(s[i].as_canonical_u32()))
}

/// Reference permutation written from the round structure (same code path as the AIR).
pub fn permute_ref(input: [M31; WIDTH]) -> [M31; WIDTH] {
    let c = constants();
    let mut x = external_linear(&input);
    for r in 0..HALF_FULL {
        let y: [M31; WIDTH] = std::array::from_fn(|l| pow5(x[l] + c.ext_init[r][l]));
        x = external_linear(&y);
    }
    for r in 0..PARTIAL {
        x[0] = pow5(x[0] + c.internal[r]);
        x = internal_linear(&x);
    }
    for r in 0..HALF_FULL {
        let y: [M31; WIDTH] = std::array::from_fn(|l| pow5(x[l] + c.ext_term[r][l]));
        x = external_linear(&y);
    }
    x
}

/// Witness of one AIR row: the row's input state `st`, the squares `q` and S-box outputs `s` of
/// the four full rounds, and the squares / outputs of the 22 partial rounds.
#[derive(Clone, Debug)]
pub struct RowWitness {
    pub st: [M31; WIDTH],
    pub q: [[M31; WIDTH]; HALF_FULL],
    pub s: [[M31; WIDTH]; HALF_FULL],
    pub pq: [M31; PARTIAL],
    pub ps: [M31; PARTIAL],
    /// State after the four full rounds (= M_E(s[3])).
    pub after_full: [M31; WIDTH],
    /// State after the partial rounds.
    pub after_partial: [M31; WIDTH],
}

/// Computes one row: x = M_E(st); 4 full rounds with `rc`; 22 partial rounds.
pub fn row(st: [M31; WIDTH], rc: &[[M31; WIDTH]; HALF_FULL]) -> RowWitness {
    let c = constants();
    let mut x = external_linear(&st);
    let mut q = [[M31::from_u32_unchecked(0); WIDTH]; HALF_FULL];
    let mut s = q;
    for j in 0..HALF_FULL {
        for l in 0..WIDTH {
            let t = x[l] + rc[j][l];
            q[j][l] = t.square();
            s[j][l] = q[j][l].square() * t;
        }
        x = external_linear(&s[j]);
    }
    let after_full = x;
    let mut pq = [M31::from_u32_unchecked(0); PARTIAL];
    let mut ps = pq;
    for k in 0..PARTIAL {
        let t = x[0] + c.internal[k];
        pq[k] = t.square();
        ps[k] = pq[k].square() * t;
        x[0] = ps[k];
        x = internal_linear(&x);
    }
    RowWitness {
        st,
        q,
        s,
        pq,
        ps,
        after_full,
        after_partial: x,
    }
}

/// The two rows (A, B) of one permutation in the trace layout, and the permutation output.
///
/// Row A: st = input; computes M_E, the 4 initial full rounds and the 22 partial rounds.
/// Row B: st = M_E^{-1}(state after row A); computes the 4 terminal full rounds. The output of
/// the permutation is row B's `after_full`. Row B's partial-round columns hold an (unused but
/// honestly computed) continuation so that the per-row constraints need no gating.
pub fn perm_rows(input: [M31; WIDTH]) -> (RowWitness, RowWitness) {
    let c = constants();
    let a = row(input, &c.ext_init);
    let st_b = mat_vec(&c.me_inv, &a.after_partial);
    let b = row(st_b, &c.ext_term);
    (a, b)
}

pub fn mat_vec(m: &[[M31; WIDTH]; WIDTH], v: &[M31; WIDTH]) -> [M31; WIDTH] {
    std::array::from_fn(|i| {
        let mut acc = M31::from_u32_unchecked(0);
        for j in 0..WIDTH {
            acc = acc + m[i][j] * v[j];
        }
        acc
    })
}

/// Gauss-Jordan inversion of the external matrix over M31.
fn invert_external() -> [[M31; WIDTH]; WIDTH] {
    let zero = M31::from_u32_unchecked(0);
    let one = M31::from_u32_unchecked(1);
    // Columns of M_E are images of unit vectors.
    let mut m = [[zero; WIDTH]; WIDTH];
    for j in 0..WIDTH {
        let mut e = [zero; WIDTH];
        e[j] = one;
        let col = external_linear(&e);
        for i in 0..WIDTH {
            m[i][j] = col[i];
        }
    }
    let mut inv = [[zero; WIDTH]; WIDTH];
    for (i, row) in inv.iter_mut().enumerate() {
        row[i] = one;
    }
    for col in 0..WIDTH {
        let piv = (col..WIDTH).find(|&r| m[r][col] != zero).expect("M_E singular");
        m.swap(col, piv);
        inv.swap(col, piv);
        let f = m[col][col].inverse();
        for j in 0..WIDTH {
            m[col][j] = m[col][j] * f;
            inv[col][j] = inv[col][j] * f;
        }
        for r in 0..WIDTH {
            if r != col && m[r][col] != zero {
                let g = m[r][col];
                for j in 0..WIDTH {
                    m[r][j] = m[r][j] - g * m[col][j];
                    inv[r][j] = inv[r][j] - g * inv[col][j];
                }
            }
        }
    }
    inv
}

#[cfg(test)]
mod tests {
    use p3_mersenne_31::{default_mersenne31_poseidon2_24, Mersenne31};
    use p3_symmetric::Permutation;
    use rand::{Rng, SeedableRng};

    use super::*;

    fn to_p3(x: &[M31; WIDTH]) -> [Mersenne31; WIDTH] {
        std::array::from_fn(|i| Mersenne31::new_checked(x[i].0).unwrap())
    }

    #[test]
    fn reference_vector() {
        // Test vector of p3-mersenne-31 0.8.0 `test_default_mersenne31_poseidon2_width_24`.
        let input: [M31; WIDTH] = std::array::from_fn(|i| M31::from_u32_unchecked(i as u32));
        let expected: [u32; WIDTH] = [
            0x2040f051, 0x7261dbfa, 0x4fbd519e, 0x2320ecaf, 0x039ef27c, 0x48d60ad5, 0x73ca17ff,
            0x6023111a, 0x6c5e31e7, 0x373cd90d, 0x75a3ae11, 0x00ecc878, 0x33a7c097, 0x244c2171,
            0x7552a38e, 0x58d20817, 0x00feecb7, 0x47c43c88, 0x30d3001c, 0x24d09ba6, 0x71f241d9,
            0x1c72ab2e, 0x4749f79d, 0x61ff7579,
        ];
        let out = permute(input);
        assert_eq!(permute_ref(input), out);
        assert_eq!(out.map(|x| x.0), expected);
        let (_, b) = perm_rows(input);
        assert_eq!(b.after_full.map(|x| x.0), expected);
    }

    #[test]
    fn matches_plonky3() {
        let perm = default_mersenne31_poseidon2_24();
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        for _ in 0..200 {
            let input: [M31; WIDTH] =
                std::array::from_fn(|_| M31::from_u32_unchecked(rng.gen_range(0..(1u32 << 31) - 1)));
            let mut p3 = to_p3(&input);
            perm.permute_mut(&mut p3);
            let ours = permute_ref(input);
            assert_eq!(permute(input), ours);
            assert_eq!(ours.map(|x| x.0), p3.map(|x| x.as_canonical_u32()));
            let (_, b) = perm_rows(input);
            assert_eq!(b.after_full, ours);
        }
    }

    #[test]
    fn me_inverse() {
        let c = constants();
        let mut rng = rand::rngs::StdRng::seed_from_u64(3);
        let v: [M31; WIDTH] =
            std::array::from_fn(|_| M31::from_u32_unchecked(rng.gen_range(0..(1u32 << 31) - 1)));
        assert_eq!(external_linear(&mat_vec(&c.me_inv, &v)), v);
    }
}
