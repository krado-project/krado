//! The permutation `π` of spec 01 §1.2 spread over [`ROWS_PER_PERM`] trace rows.
//!
//! `π` is the Poseidon authors' reference instance for KoalaBear, width 24 (the instance behind
//! `kd_crypto::poseidon`, D191): 4 full rounds, 23 partial rounds, 4 full rounds, S-box `x^3`,
//! every round adds 24 round constants `C[r]` and ends with the dense Cauchy MDS matrix `M`;
//! there is no linear layer before the first round. The round constants are read from
//! `p3-koala-bear` (the same Grain output), the matrix from `kd_crypto::poseidon::params`;
//! [`tests`] checks the row decomposition against `kd_crypto::poseidon::permute`.
//!
//! Each row has a state block `S` (24 cells) and an auxiliary block `A` (24 cells). Writing
//! `FR(x, c) = M · (x + c)^3` for a full round with constants `c`:
//!
//! ```text
//! phase 0   S = input                A = FR(S, C[0])
//! phase 1   S = FR(A_0, C[1])        A = FR(S, C[2])
//! phase 2   S = FR(A_1, C[3])        A[r] = (x_0 + C[4 + r][0])^3 of partial round r, r < 23
//! phase 3   S = FR(L(S_2, A_2), C[27])          A = FR(S, C[28])
//! phase 4   S = FR(A_3, C[29])       A = FR(S, C[30]) = output
//! ```
//!
//! `L` is the state after the 23 partial rounds, an affine function of the phase-2 row (`S` and
//! the 23 committed S-box outputs; the partial rounds' constants of `x_1 … x_23` enter its
//! constant term). Every constraint has degree 3; gated by a phase selector it has degree 4,
//! which under zero knowledge needs the same 8 quotient chunks as degree 3. `A[23]` of a
//! phase-2 row is not constrained by the rounds.

use std::sync::OnceLock;

use p3_field::{Algebra, PrimeCharacteristicRing};
use p3_koala_bear::{KOALABEAR_POSEIDON_PARTIAL_ROUNDS_24, KOALABEAR_POSEIDON1_RC_24, KoalaBear};

/// Base field.
pub type F = KoalaBear;

/// Permutation width.
pub const WIDTH: usize = 24;
/// Partial rounds.
pub const PARTIAL: usize = KOALABEAR_POSEIDON_PARTIAL_ROUNDS_24;
/// Full rounds before (and after) the partial rounds.
pub const HALF_FULL: usize = 4;
/// Rows per permutation.
pub const ROWS_PER_PERM: usize = 5;
/// Rate of the protocol sponge `H` (spec 01 §1.2, D368): `S[0..11]` rate, `S[11..24]` capacity.
pub const RATE: usize = 11;
/// Variables of a partial-round affine form: `S` (24), the S-box outputs `A[0..23]`, and a
/// constant term.
pub const FORM_LEN: usize = WIDTH + PARTIAL + 1;
const CONST: usize = FORM_LEN - 1;

const _: () = assert!(PARTIAL == kd_crypto::poseidon::PARTIAL_ROUNDS);
const _: () = assert!(2 * HALF_FULL == kd_crypto::poseidon::FULL_ROUNDS);
const _: () = assert!(RATE == kd_crypto::poseidon::RATE);
const _: () = assert!(PARTIAL < WIDTH);
const _: () = assert!(KOALABEAR_POSEIDON1_RC_24.len() == 2 * HALF_FULL + PARTIAL);

/// Round constants `C[r]` of all 31 rounds, in round order.
pub const RC: [[F; WIDTH]; 2 * HALF_FULL + PARTIAL] = KOALABEAR_POSEIDON1_RC_24;
/// Constants of the initial full rounds (`C[0..4]`).
pub const CE_INIT: [[F; WIDTH]; HALF_FULL] = [RC[0], RC[1], RC[2], RC[3]];
/// Constants of the terminal full rounds (`C[27..31]`).
pub const CE_TERM: [[F; WIDTH]; HALF_FULL] = [
    RC[HALF_FULL + PARTIAL],
    RC[HALF_FULL + PARTIAL + 1],
    RC[HALF_FULL + PARTIAL + 2],
    RC[HALF_FULL + PARTIAL + 3],
];

/// The MDS matrix `M` (row-major).
pub fn mds() -> &'static [[F; WIDTH]; WIDTH] {
    static M: OnceLock<[[F; WIDTH]; WIDTH]> = OnceLock::new();
    M.get_or_init(|| kd_crypto::poseidon::params::mds_matrix().map(|r| r.map(F::from_u32)))
}

/// `M · x` in place.
pub fn mds_layer<R: Algebra<F>>(x: &mut [R; WIDTH]) {
    let m = mds();
    let y: [R; WIDTH] = core::array::from_fn(|i| {
        let mut acc = R::ZERO;
        for (c, v) in m[i].iter().zip(x.iter()) {
            acc += v.clone() * *c;
        }
        acc
    });
    *x = y;
}

/// `FR(x, c) = M · (x + c)^3`.
pub fn full_round<R: Algebra<F>>(x: &[R; WIDTH], c: &[F; WIDTH]) -> [R; WIDTH] {
    let mut y: [R; WIDTH] = core::array::from_fn(|i| (x[i].clone() + c[i]).cube());
    mds_layer(&mut y);
    y
}

/// Affine forms of the partial rounds over `(S, A[0..23], 1)` of a phase-2 row.
#[derive(Debug)]
pub struct PartialForms {
    /// `pre[r]`: the S-box input of partial round `r` (its round constant included). Only `S`
    /// and `A[0..r]` have non-zero coefficients.
    pub pre: [[F; FORM_LEN]; PARTIAL],
    /// `out[i]`: element `i` of the state after the last partial round.
    pub out: [[F; FORM_LEN]; WIDTH],
}

/// The partial-round forms (computed once).
pub fn partial_forms() -> &'static PartialForms {
    static FORMS: OnceLock<PartialForms> = OnceLock::new();
    FORMS.get_or_init(|| {
        let mut x: [[F; FORM_LEN]; WIDTH] = core::array::from_fn(|i| {
            let mut e = [F::ZERO; FORM_LEN];
            e[i] = F::ONE;
            e
        });
        let mut pre = [[F::ZERO; FORM_LEN]; PARTIAL];
        for (r, p) in pre.iter_mut().enumerate() {
            // x ← x + C[4 + r] (all 24 elements).
            for (xi, c) in x.iter_mut().zip(&RC[HALF_FULL + r]) {
                xi[CONST] += *c;
            }
            *p = x[0];
            // x_0 ← A[r], then x ← M · x (linear, applied coefficient by coefficient).
            x[0] = [F::ZERO; FORM_LEN];
            x[0][WIDTH + r] = F::ONE;
            for c in 0..FORM_LEN {
                let mut col: [F; WIDTH] = core::array::from_fn(|i| x[i][c]);
                mds_layer(&mut col);
                for (xi, v) in x.iter_mut().zip(col) {
                    xi[c] = v;
                }
            }
        }
        PartialForms { pre, out: x }
    })
}

/// Evaluates a form on `vars = S ‖ A[0..23]` (at least the variables with non-zero
/// coefficients).
pub fn eval_form<R: Algebra<F>>(form: &[F; FORM_LEN], vars: &[R]) -> R {
    let mut acc = R::from(form[CONST]);
    for (c, v) in form[..CONST].iter().zip(vars) {
        if *c != F::ZERO {
            acc += v.clone() * *c;
        }
    }
    acc
}

/// The five `(S, A)` rows of one permutation of `input`.
pub fn perm_rows(input: &[F; WIDTH]) -> [[[F; WIDTH]; 2]; ROWS_PER_PERM] {
    perm_rows_faulty(input, None)
}

/// [`perm_rows`] with `+1` added to the cell `fault = (phase, col)` (`col < 24`: `S[col]`,
/// otherwise `A[col − 24]`) as soon as it is computed; every later cell is computed from the
/// faulty value (negative tests). `None` is the honest permutation.
pub fn perm_rows_faulty(
    input: &[F; WIDTH],
    fault: Option<(usize, usize)>,
) -> [[[F; WIDTH]; 2]; ROWS_PER_PERM] {
    let fix = |phase: usize, block: usize, x: &mut [F; WIDTH]| {
        if let Some((p, c)) = fault
            && p == phase
            && c / WIDTH == block
        {
            x[c % WIDTH] += F::ONE;
        }
    };
    let forms = partial_forms();
    let mut rows = [[[F::ZERO; WIDTH]; 2]; ROWS_PER_PERM];
    // phase 0
    rows[0][0] = *input;
    fix(0, 0, &mut rows[0][0]);
    rows[0][1] = full_round(&rows[0][0], &CE_INIT[0]);
    fix(0, 1, &mut rows[0][1]);
    // phase 1
    rows[1][0] = full_round(&rows[0][1], &CE_INIT[1]);
    fix(1, 0, &mut rows[1][0]);
    rows[1][1] = full_round(&rows[1][0], &CE_INIT[2]);
    fix(1, 1, &mut rows[1][1]);
    // phase 2: the S-box outputs are faulted one by one, before later rounds use them.
    rows[2][0] = full_round(&rows[1][1], &CE_INIT[3]);
    fix(2, 0, &mut rows[2][0]);
    let mut vars = [F::ZERO; WIDTH + PARTIAL];
    vars[..WIDTH].copy_from_slice(&rows[2][0]);
    for r in 0..PARTIAL {
        let mut a = eval_form(&forms.pre[r], &vars).cube();
        if fault == Some((2, WIDTH + r)) {
            a += F::ONE;
        }
        vars[WIDTH + r] = a;
        rows[2][1][r] = a;
    }
    if fault == Some((2, 2 * WIDTH - 1)) {
        rows[2][1][WIDTH - 1] += F::ONE;
    }
    let after: [F; WIDTH] = core::array::from_fn(|i| eval_form(&forms.out[i], &vars));
    // phase 3
    rows[3][0] = full_round(&after, &CE_TERM[0]);
    fix(3, 0, &mut rows[3][0]);
    rows[3][1] = full_round(&rows[3][0], &CE_TERM[1]);
    fix(3, 1, &mut rows[3][1]);
    // phase 4
    rows[4][0] = full_round(&rows[3][1], &CE_TERM[2]);
    fix(4, 0, &mut rows[4][0]);
    rows[4][1] = full_round(&rows[4][0], &CE_TERM[3]);
    fix(4, 1, &mut rows[4][1]);
    rows
}

/// `π(input)` through the row decomposition.
pub fn permute(input: &[F; WIDTH]) -> [F; WIDTH] {
    perm_rows(input)[ROWS_PER_PERM - 1][1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use kd_crypto::poseidon::{self as native, Fe};
    use p3_field::PrimeField32;

    fn to_fe(x: &[F; WIDTH]) -> [Fe; WIDTH] {
        x.map(|v| Fe::new(v.as_canonical_u32()).expect("canonical"))
    }

    #[test]
    fn rows_reproduce_native_permutation() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..64 {
            let input: [F; WIDTH] = core::array::from_fn(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                F::from_u64(seed)
            });
            let ours = to_fe(&permute(&input));
            assert_eq!(ours, native::permuted(to_fe(&input)));
        }
        assert_eq!(
            to_fe(&permute(&[F::ZERO; WIDTH])),
            native::permuted([Fe::ZERO; WIDTH])
        );
    }

    /// The reference instance's vector (input `x_i = i`, as `kd_crypto`'s
    /// `reference_instance_vectors`), through the row decomposition.
    #[test]
    fn rows_reproduce_reference_vector() {
        let input: [F; WIDTH] = core::array::from_fn(F::from_usize);
        let expected: [u32; WIDTH] = [
            549724345, 334395441, 375694846, 1639492058, 1656791915, 1720101398, 141236591,
            732536942, 1222874106, 1088727600, 1526489088, 1553717507, 1032217154, 1157317612,
            1339328080, 1170432498, 1351077069, 203960991, 1492927315, 531130714, 1241672349,
            1040996844, 1004538717, 1753010798,
        ];
        assert_eq!(permute(&input).map(|v| v.as_canonical_u32()), expected);
    }

    #[test]
    fn partial_forms_are_causal() {
        let f = partial_forms();
        for (r, p) in f.pre.iter().enumerate() {
            assert!(p[WIDTH + r..CONST].iter().all(|c| *c == F::ZERO));
        }
    }

    /// The matrix and the round constants are the native ones.
    #[test]
    fn constants_match_native_parameters() {
        let rc = kd_crypto::poseidon::params::round_constants();
        assert_eq!(RC.map(|r| r.map(|x| x.as_canonical_u32())), rc);
        assert_eq!(
            mds().map(|r| r.map(|x| x.as_canonical_u32())),
            kd_crypto::poseidon::params::mds_matrix()
        );
    }
}
