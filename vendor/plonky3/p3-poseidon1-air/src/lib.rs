//! Algebraic Intermediate Representation (AIR) for the Poseidon1 permutation.
//!
//! # Overview
//!
//! This crate arithmetizes the [Poseidon1] hash permutation for use in STARK proof systems.
//! Each row of the execution trace computes **one full permutation** of the state.
//!
//! [Poseidon1]: https://eprint.iacr.org/2019/458
//!
//! # Poseidon1 Permutation Structure
//!
//! Poseidon1 is a substitution-permutation network (SPN) over `GF(p)^t` using the
//! \[HADES\] design strategy. Each permutation consists of three phases:
//!
//! ```text
//!   ┌──────────────────────┐   ┌──────────────────────┐   ┌──────────────────────┐
//!   │  RF/2 Full Rounds    │──▶│   RP Partial Rounds   │──▶│  RF/2 Full Rounds    │
//!   │  (beginning)         │   │   (middle)            │   │  (ending)            │
//!   └──────────────────────┘   └──────────────────────┘   └──────────────────────┘
//! ```
//!
//! ## Full Rounds
//!
//! Apply the S-box to **every** element of the state, then multiply by the MDS matrix.
//! These rounds provide resistance against statistical attacks (differential, linear).
//!
//! ```text
//!   state → AddRoundConstants → S-box(all elements) → MDS multiply → state'
//! ```
//!
//! ## Partial Rounds
//!
//! Apply the S-box to **only the first** element (`state[0]`), then multiply by the
//! MDS matrix. These rounds are cheaper but still increase the algebraic degree
//! sufficiently to resist algebraic attacks (interpolation, Groebner basis).
//!
//! ```text
//!   state → AddConstant(state[0]) → S-box(state[0]) → MDS multiply → state'
//! ```
//!
//! ## S-box
//!
//! The S-box is the power map `x → x^α`, where `α ≥ 3` is the smallest positive
//! integer satisfying `gcd(α, p - 1) = 1`. Supported degrees: 3, 5, 7, and 11.
//!
//! # Design Characteristics
//!
//! - **No initial linear layer.** The permutation starts directly with full rounds.
//! - **Dense MDS matrix.** A full `t × t` MDS matrix (typically circulant) is used
//!   in full rounds, fully mixing all state elements.
//! - **Karatsuba convolution.** Full-round MDS multiplies use Karatsuba convolution
//!   for supported widths (16, 24), reducing cost from O(t²) to O(t log²t).
//! - **Sparse partial rounds.** Partial rounds use the sparse matrix decomposition
//!   from Appendix B of the Poseidon1 paper, storing only 1 committed value per
//!   round (the S-box output for `state[0]`) instead of the full WIDTH-element
//!   post-state.

#![no_std]

extern crate alloc;

mod air;
mod columns;
mod generation;
mod mds_dispatch;
mod vectorized;

pub use air::*;
pub use columns::*;
pub use generation::*;
pub use p3_poseidon1::external::FullRoundConstants;
pub use p3_poseidon1::internal::PartialRoundConstants;
pub use vectorized::*;

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::borrow::Borrow;
    use core::mem::size_of;

    use p3_air::BaseAir;
    use p3_air::symbolic::{AirLayout, get_max_constraint_degree};
    use p3_baby_bear::{
        BABYBEAR_POSEIDON1_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON1_PARTIAL_ROUNDS_16,
        BABYBEAR_POSEIDON1_RC_16, BABYBEAR_S_BOX_DEGREE, BabyBear, MDSBabyBearData,
        default_babybear_poseidon1_16,
    };
    use p3_challenger::{HashChallenger, SerializingChallenger32};
    use p3_commit::ExtensionMmcs;
    use p3_field::extension::BinomialExtensionField;
    use p3_fri::{FriParameters, TwoAdicFriPcs};
    use p3_keccak::{Keccak256Hash, KeccakF};
    use p3_matrix::Matrix;
    use p3_merkle_tree::MerkleTreeMmcs;
    use p3_monty_31::MDSUtils;
    use p3_poseidon1::Poseidon1Constants;
    use p3_symmetric::{
        CompressionFunctionFromHasher, PaddingFreeSponge, Permutation, SerializingHasher,
    };
    use p3_uni_stark::{StarkConfig, prove, verify};

    use crate::columns::{Poseidon1Cols, num_cols};
    use crate::{Poseidon1Air, generate_trace_rows};

    type F = BabyBear;

    // BabyBear Poseidon1 parameters (width 16), imported from `p3-baby-bear`.
    const WIDTH: usize = 16;
    const SBOX_DEGREE: u64 = BABYBEAR_S_BOX_DEGREE;
    const SBOX_REGISTERS: usize = 1;
    const HALF_FULL_ROUNDS: usize = BABYBEAR_POSEIDON1_HALF_FULL_ROUNDS;
    const PARTIAL_ROUNDS: usize = BABYBEAR_POSEIDON1_PARTIAL_ROUNDS_16;

    /// Build the raw Poseidon1 constants for BabyBear width 16.
    fn babybear_poseidon1_constants_16() -> Poseidon1Constants<F, 16> {
        Poseidon1Constants {
            rounds_f: 2 * BABYBEAR_POSEIDON1_HALF_FULL_ROUNDS,
            rounds_p: BABYBEAR_POSEIDON1_PARTIAL_ROUNDS_16,
            mds_circ_col: MDSBabyBearData::MATRIX_CIRC_MDS_16_COL,
            round_constants: BABYBEAR_POSEIDON1_RC_16.to_vec(),
        }
    }

    #[test]
    fn test_column_layout() {
        // num_cols() computes the expected column count from const generics.
        let expected =
            num_cols::<WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS>();

        // size_of with T=u8 gives the actual struct size in bytes = number of fields.
        let actual = size_of::<
            Poseidon1Cols<u8, WIDTH, SBOX_DEGREE, SBOX_REGISTERS, HALF_FULL_ROUNDS, PARTIAL_ROUNDS>,
        >();

        assert_eq!(expected, actual);
    }

    #[test]
    fn test_poseidon1_air_degree_babybear() {
        let raw = babybear_poseidon1_constants_16();
        let (full, partial) = raw.to_optimized();
        let air: Poseidon1Air<
            F,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        > = Poseidon1Air::new(full, partial);

        let layout = AirLayout {
            main_width: air.width(),
            ..Default::default()
        };
        let degree = get_max_constraint_degree::<F, _>(&air, layout, 1 << 6);
        assert_eq!(
            degree, 3,
            "Expected constraint degree 3 for BabyBear (7, 1)"
        );
    }

    #[test]
    fn test_poseidon1_air_degree_sbox_11_1() {
        // The x^11 one-register S-box must report a degree bound.
        let raw = babybear_poseidon1_constants_16();
        let (full, partial) = raw.to_optimized();
        let air: Poseidon1Air<F, WIDTH, 11, 1, HALF_FULL_ROUNDS, PARTIAL_ROUNDS> =
            Poseidon1Air::new(full, partial);

        // The reported bound is what the prover queries before evaluation.
        assert_eq!(air.max_constraint_degree(), Some(5));

        // The symbolic walk over the actual constraints must agree with the bound:
        //     commit x^3, constrain x^3 = x * x * x         → degree 3
        //     output (x^3)^3 * x^2, asserted against post   → degree 5
        let layout = AirLayout {
            main_width: air.width(),
            ..Default::default()
        };
        let degree = get_max_constraint_degree::<F, _>(&air, layout, 1 << 6);
        assert_eq!(degree, 5, "Expected constraint degree 5 for (11, 1)");
    }

    #[test]
    fn test_constraint_satisfaction_sbox_11_1() {
        // Trace generation and constraint evaluation implement the (11, 1) S-box independently;
        // Check the two agree on real traces.
        let raw = babybear_poseidon1_constants_16();
        let (full, partial) = raw.to_optimized();
        let air: Poseidon1Air<F, WIDTH, 11, 1, HALF_FULL_ROUNDS, PARTIAL_ROUNDS> =
            Poseidon1Air::new(full, partial);

        // Generate 16 permutations and check every constraint row-by-row.
        let trace = air.generate_trace_rows(16, 0);
        p3_air::check_constraints(&air, &trace, &[]);
    }

    #[test]
    fn test_known_answer_babybear_16() {
        // Build AIR constants from the raw BabyBear Poseidon1 parameters.
        //
        // This applies the sparse matrix decomposition internally.
        let raw = babybear_poseidon1_constants_16();
        let (full, partial) = raw.to_optimized();

        // Generate a single permutation trace with sequential input [0..15].
        let input: [F; 16] = F::new_array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]);
        let inputs = vec![input];
        let trace = generate_trace_rows::<
            _,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        >(inputs, &full, &partial, 0);

        // One input → one row in the trace.
        assert_eq!(trace.height(), 1);

        // Compute the expected output using the reference permutation.
        let perm = default_babybear_poseidon1_16();
        let mut expected_state = input;
        perm.permute_mut(&mut expected_state);

        // Extract the final post-state from the last ending full round.
        let local = trace.row_slice(0).expect("Trace is empty");
        let row: &Poseidon1Cols<
            F,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        > = (*local).borrow();
        let final_post = &row.ending_full_rounds[HALF_FULL_ROUNDS - 1].post;

        // The AIR trace output must match the reference implementation.
        assert_eq!(final_post, &expected_state);
    }

    #[test]
    fn test_constraint_satisfaction_babybear_16() {
        let raw = babybear_poseidon1_constants_16();
        let (full, partial) = raw.to_optimized();

        let air: Poseidon1Air<
            F,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        > = Poseidon1Air::new(full, partial);

        // Generate 16 permutations and check every constraint row-by-row.
        let trace = air.generate_trace_rows(16, 0);
        p3_air::check_constraints(&air, &trace, &[]);
    }

    #[test]
    fn test_prove_verify_babybear_16() {
        type Val = BabyBear;
        type Challenge = BinomialExtensionField<Val, 4>;

        let raw = babybear_poseidon1_constants_16();
        let (full, partial) = raw.to_optimized();

        let air: Poseidon1Air<
            Val,
            WIDTH,
            SBOX_DEGREE,
            SBOX_REGISTERS,
            HALF_FULL_ROUNDS,
            PARTIAL_ROUNDS,
        > = Poseidon1Air::new(full, partial);

        // Hash function for Merkle tree leaves and Fiat-Shamir challenger.
        let byte_hash = Keccak256Hash {};

        // Sponge-based hash: absorb 17 u64 lanes from KeccakF, squeeze 4.
        let u64_hash = PaddingFreeSponge::<KeccakF, 25, 17, 4>::new(KeccakF {});

        // Serialize field elements to bytes, then hash.
        let field_hash = SerializingHasher::new(u64_hash);

        // Merkle tree compression: hash two 4-u64 digests into one.
        let compress = CompressionFunctionFromHasher::<_, 2, 4>::new(u64_hash);

        // Merkle tree MMCS: vector commitment over the base field.
        let val_mmcs = MerkleTreeMmcs::<
            [Val; p3_keccak::VECTOR_LEN],
            [u64; p3_keccak::VECTOR_LEN],
            _,
            _,
            2,
            4,
        >::new(field_hash, compress, 3);

        // Extension field MMCS for FRI (degree-4 extension of BabyBear).
        let challenge_mmcs = ExtensionMmcs::<Val, Challenge, _>::new(val_mmcs.clone());

        // Fiat-Shamir challenger seeded with an empty initial state.
        let challenger = SerializingChallenger32::<Val, HashChallenger<u8, _, 32>>::from_hasher(
            vec![],
            byte_hash,
        );

        // FRI parameters (log_blowup determines the LDE blowup factor).
        let fri_params = FriParameters::new_benchmark(challenge_mmcs);

        // Generate the trace with extra capacity for the LDE blowup.
        let trace = air.generate_trace_rows(16, fri_params.log_blowup);

        // Polynomial commitment scheme: FRI over the two-adic domain.
        let dft = p3_dft::Radix2Bowers;
        let pcs = TwoAdicFriPcs::new(dft, val_mmcs, fri_params);
        let config = StarkConfig::new(pcs, challenger);

        // Prove: generate a STARK proof for the Poseidon1 AIR.
        let proof = prove(&config, &air, trace, &[]).unwrap();

        // Verify: check the proof against the same AIR and config.
        verify(&config, &air, &proof, &[]).expect("Verification failed");
    }

    /// krado patch: a dense, non-circulant full-round matrix (a width-24 Cauchy matrix over
    /// KoalaBear, as in krado's instance). The trace equals a straight-line textbook evaluation
    /// and satisfies the AIR; upstream's circulant dispatch would have multiplied by the
    /// circulant of the matrix's first column instead.
    #[test]
    fn dense_non_circulant_matrix_matches_textbook_permutation() {
        use p3_field::{Field, PrimeCharacteristicRing, PrimeField32};
        use p3_koala_bear::{KOALABEAR_POSEIDON1_RC_24, KoalaBear};

        type K = KoalaBear;
        const W: usize = 24;
        const HALF: usize = 4;
        const RP: usize = 23;
        // Cauchy matrix 1/(x_i + y_j) with x_i = i + 1, y_j = W + j + 1: every minor non-zero.
        let mds: [[K; W]; W] = core::array::from_fn(|i| {
            core::array::from_fn(|j| K::from_usize(i + 1 + W + j + 1).inverse())
        });
        let circulant = (0..W).all(|i| (0..W).all(|j| mds[i][j] == mds[(W + i - j) % W][0]));
        assert!(!circulant, "the test matrix must not be circulant");

        let rc = KOALABEAR_POSEIDON1_RC_24;
        let partial_rc = &rc[HALF..HALF + RP];
        let (first_round_constants, round_constants, m_i, v, sparse_first_row) =
            p3_poseidon1::utils::compute_optimized_constants::<K, W>(&mds, RP, partial_rc);
        let (textbook_scalar_constants, textbook_residual) =
            p3_poseidon1::utils::forward_constant_substitution::<K, W>(&mds, partial_rc);
        let full = crate::FullRoundConstants {
            initial: rc[..HALF].to_vec(),
            terminal: rc[HALF + RP..].to_vec(),
            dense_mds: mds,
        };
        let partial = crate::PartialRoundConstants {
            first_round_constants,
            m_i,
            sparse_first_row,
            v,
            round_constants,
            textbook_scalar_constants,
            textbook_residual,
        };

        let textbook = |mut x: [K; W]| -> [K; W] {
            for (r, c) in rc.iter().enumerate() {
                for (xi, &k) in x.iter_mut().zip(c) {
                    *xi += k;
                }
                if (HALF..HALF + RP).contains(&r) {
                    x[0] = x[0].cube();
                } else {
                    for xi in &mut x {
                        *xi = xi.cube();
                    }
                }
                x = core::array::from_fn(|i| {
                    (0..W).fold(K::ZERO, |acc, j| acc + mds[i][j] * x[j])
                });
            }
            x
        };

        let inputs: vec::Vec<[K; W]> = (0..8u32)
            .map(|s| {
                core::array::from_fn(|i| {
                    K::new((s * 7919 + i as u32 * 104_729 + 1) % K::ORDER_U32)
                })
            })
            .collect();
        let air: Poseidon1Air<K, W, 3, 0, HALF, RP> =
            Poseidon1Air::new(full.clone(), partial.clone());
        let trace =
            generate_trace_rows::<_, W, 3, 0, HALF, RP>(inputs.clone(), &full, &partial, 0);
        for (row, input) in inputs.iter().enumerate() {
            let local = trace.row_slice(row).expect("row");
            let cols: &Poseidon1Cols<K, W, 3, 0, HALF, RP> = (*local).borrow();
            assert_eq!(cols.ending_full_rounds[HALF - 1].post, textbook(*input), "row {row}");
        }
        p3_air::check_constraints(&air, &trace, &[]);
    }
}
