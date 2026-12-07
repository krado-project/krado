//! Proof geometry **Q128** of the transaction STARK: the AIR, witness, trace and statement
//! checks of [`ProofParams::V1`](crate::ProofParams::V1), with a proof system whose
//! soundness is at least 128 bits against a quantum attacker in the project's model (QROM,
//! work-normalised `min(−log2 ε_rbr / 2, κ/3)`, `refimpl/soundness/fri_soundness.py`
//! `quantum_bits`; V1 stands at 64.8 bits there). Parameters, calculator output and
//! measurements: `docs/benchmarks/q128.md`.
//!
//! **Consensus since D350.** This geometry is the transaction proof system behind
//! [`crate::StarkProver`] (`TxProver`, `system_id` 1) and [`crate::StarkVerifier`]
//! (`ProofVerifier`); [`Q128Prover`] / [`Q128Verifier`] are aliases of them. The former V1
//! geometry ([`crate::config`]) is only a benchmark baseline ([`crate::v1`]); a proof of one
//! geometry does not verify under the other.
//!
//! # Geometry (V1 in brackets)
//!
//! * Challenge field `K = F[X]/(X¹⁶ − 3)` (`BinomialExtensionField<KoalaBear, 16>`, vendored
//!   patch of `p3-koala-bear`), `|K| ≈ 2^495.8` [quintic, `2^154.9`]: the ALI, DEEP, FRI
//!   batching and folding terms move from ≈ 131 bits to ≈ 470, so the query phase is the only
//!   soundness term that matters.
//! * Merkle digests of 13 elements and sponge capacity 13 (`κ = 13·log2 p = 402.9` bits,
//!   `κ/3 = 134.3`) [12 and 12: `κ/3 = 124.0`, below 128 for any query count].
//! * Leaf hash [`MerkleHash`]: the overwrite-mode sponge on π with rate 11, squeezing 11 + 2
//!   elements ([`RateSqueezeSponge`]); node compression [`MerkleCompress`]: the same sponge over
//!   the 26 elements of the two children (`CompressionFunctionFromHasher`); Fiat–Shamir: the
//!   stock `DuplexChallenger<π, 24, 11>` (capacity 13).
//! * Salts of 9 elements (279 bits) \[5\], random codewords 16 = the extension degree (the
//!   minimum `HidingFriPcs` accepts) \[5\].
//! * FRI ([`PARAMS`], D384): log_blowup 4, 133 queries \[3, 132\], 20-bit query grinding,
//!   arity 8, final polynomials of 2^9 / 2^10 coefficients (one fold, of arity 4 for the
//!   trace height 1 024 and of arity 8 for 4 096: the size optimum at rate 1/16, `docs/benchmarks/q128.md`)
//!   \[2^9 / 2^10\], no cap, randomizer in the quotient commitment (masking budget
//!   `2·(133 + 16·2) = 330`, far below the used rows). Soundness in the Johnson (list-decoding)
//!   regime with multiplicity 3 on the BCIKS20 bounds (`docs/design/pq128-jbr.md`); D350–D383
//!   shipped log_blowup 3 / 285 queries in the unique-decoding regime.
//!
//! # The one non-stock component
//!
//! Plonky3 0.9.0-rc.2 has no hasher with a 13-element output on the width-24 permutation:
//! `PaddingFreeSponge::new` asserts `OUT ≤ RATE` (p3-symmetric `sponge.rs`), and
//! `TruncatedPermutation<π, 2, 13, 24>` would need `2·13 ≤ 24`. [`RateSqueezeSponge`] is the
//! textbook sponge of Bertoni, Daemen, Peeters and Van Assche (Eurocrypt 2008): absorption
//! exactly as `PaddingFreeSponge` (zero initial state, overwrite mode, no padding), squeezing at
//! most `RATE` elements per permutation output, so no capacity element is ever output and the
//! sponge's indifferentiability bound for capacity 13 elements holds for any output length;
//! collision resistance `min(output, capacity)` = 13 elements. (The first 13 elements of a
//! single permutation output would expose two capacity elements and have no cited bound.) Like
//! `PaddingFreeSponge` and `Sponge12` it binds no length: only fixed-length inputs are safe
//! (`[a]` and `[a, 0]` collide); every leaf and node of a tree level has a length fixed by
//! the matrix dimensions the verifier knows. Cost: one permutation more per hash (a node is
//! 4 permutations). It is ours, tested against the stock sponge and challenger only, and needs
//! external review before any use beyond experiments.

use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::Field;
use p3_field::extension::BinomialExtensionField;
use p3_fri::HidingFriPcs;
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_symmetric::{CompressionFunctionFromHasher, CryptographicHasher, CryptographicPermutation};
use p3_uni_stark::StarkConfig;
use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::config::{Geometry, ProofParams};
use crate::poseidon::{F, WIDTH};

/// Overwrite-mode, padding-free sponge on a `WIDTH`-element permutation with rate `RATE` that
/// squeezes `OUT ≤ 2·RATE` elements: the first `min(OUT, RATE)` from the state after
/// absorption, the rest from one more permutation of that state (module documentation). For
/// `OUT ≤ RATE` it computes exactly Plonky3's `PaddingFreeSponge<P, WIDTH, RATE, OUT>`.
///
/// Fixed-length inputs only: inputs of different lengths can collide.
#[derive(Clone, Copy, Debug)]
pub struct RateSqueezeSponge<P, const WIDTH: usize, const RATE: usize, const OUT: usize> {
    permutation: P,
}

impl<P, const WIDTH: usize, const RATE: usize, const OUT: usize>
    RateSqueezeSponge<P, WIDTH, RATE, OUT>
{
    /// The sponge on `permutation`.
    pub const fn new(permutation: P) -> Self {
        const {
            assert!(RATE > 0);
            assert!(RATE < WIDTH);
            assert!(OUT > 0);
            assert!(OUT <= 2 * RATE);
        }
        Self { permutation }
    }

    /// The state after absorbing `input`, as `PaddingFreeSponge` absorbs: from the zero state,
    /// each block of up to `RATE` elements overwrites the leading rate positions and is followed
    /// by the permutation; an input that ends on a block boundary adds no permutation.
    pub fn absorb<T, I>(&self, input: I) -> [T; WIDTH]
    where
        T: Default + Copy,
        P: CryptographicPermutation<[T; WIDTH]>,
        I: IntoIterator<Item = T>,
    {
        let mut state = [T::default(); WIDTH];
        let mut input = input.into_iter();
        loop {
            let mut filled = 0;
            while filled < RATE {
                match input.next() {
                    Some(x) => {
                        state[filled] = x;
                        filled += 1;
                    }
                    None => break,
                }
            }
            if filled == 0 {
                return state;
            }
            self.permutation.permute_mut(&mut state);
            if filled < RATE {
                return state;
            }
        }
    }
}

impl<T, P, const WIDTH: usize, const RATE: usize, const OUT: usize> CryptographicHasher<T, [T; OUT]>
    for RateSqueezeSponge<P, WIDTH, RATE, OUT>
where
    T: Default + Copy,
    P: CryptographicPermutation<[T; WIDTH]>,
{
    fn hash_iter<I>(&self, input: I) -> [T; OUT]
    where
        I: IntoIterator<Item = T>,
    {
        let mut state = self.absorb(input);
        let mut out = [T::default(); OUT];
        let first = OUT.min(RATE);
        out[..first].copy_from_slice(&state[..first]);
        let rest = OUT - first;
        if rest > 0 {
            self.permutation.permute_mut(&mut state);
            out[first..].copy_from_slice(&state[..rest]);
        }
        out
    }
}

/// Extension degree of the challenge field.
pub const EXT_DEGREE: usize = 16;
/// Challenge field `K = F[X]/(X¹⁶ − 3)`, `|K| ≈ 2^495.8`.
pub type Challenge = BinomialExtensionField<F, EXT_DEGREE>;
/// The permutation π (the same as V1).
pub type Perm = crate::config::Perm;
/// Sponge rate of the Merkle hash and the challenger; capacity `24 − 11 = 13`.
pub const RATE: usize = 11;
/// Merkle digest length inside proofs (= the capacity).
pub const DIGEST: usize = 13;
/// Merkle leaf hash: [`RateSqueezeSponge`] on π, rate 11, 13-element digest.
pub type MerkleHash = RateSqueezeSponge<Perm, WIDTH, RATE, DIGEST>;
/// Merkle node compression: the leaf sponge over the 26 elements of the two children.
pub type MerkleCompress = CompressionFunctionFromHasher<MerkleHash, 2, DIGEST>;
/// Salt elements per leaf and matrix: 9 · 31 = 279 bits.
pub const SALT_ELEMS: usize = 9;
/// Salted (hiding) Merkle commitment.
pub type ValMmcs = MerkleTreeHidingMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    MerkleHash,
    MerkleCompress,
    StdRng,
    2,
    DIGEST,
    SALT_ELEMS,
>;
/// Commitment to extension-field matrices (FRI layers).
pub type ChallengeMmcs = ExtensionMmcs<F, Challenge, ValMmcs>;
/// DFT.
pub type Dft = Radix2DitParallel<F>;
/// Hiding FRI PCS.
pub type Pcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
/// Fiat–Shamir challenger: the stock duplex sponge, rate 11, capacity 13.
pub type Challenger = DuplexChallenger<F, Perm, WIDTH, RATE>;
/// The STARK configuration of the profile.
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;
/// A Q128 proof.
pub type Q128Proof = p3_uni_stark::Proof<Config>;

/// Random codewords of the hiding PCS (the minimum, the extension degree).
pub const RANDOM_CODEWORDS: usize = EXT_DEGREE;
/// Bits of the challenge field: `floor(16 · log2 p)` (`p^16 ≈ 2^495.8`).
pub const CHALLENGE_FIELD_BITS: usize = 495;
/// Collision resistance credited to the commitment hash by `p3-security` reports: the
/// classical birthday bound `floor(13 · log2 p / 2)` of the 13-element digest and capacity.
pub const COLLISION_BITS: usize = 201;

const _: () = assert!(<Challenge as p3_field::BasedVectorSpace<F>>::DIMENSION == EXT_DEGREE);
const _: () = assert!(
    RATE + DIGEST == WIDTH,
    "the digest is as long as the capacity"
);

/// The constants of the profile for parameter reports.
pub const GEOMETRY: Geometry = Geometry {
    ext_degree: EXT_DEGREE,
    challenge_field_bits: CHALLENGE_FIELD_BITS,
    collision_bits: COLLISION_BITS,
    random_codewords: RANDOM_CODEWORDS,
    rate: RATE,
    digest: DIGEST,
    salt_elems: SALT_ELEMS,
};

/// The Q128 parameters (D384, D391): rate 1/16 and 133 queries, the smallest count for which
/// the project calculator gives at least 128 quantum bits for both shapes in the Johnson regime
/// with multiplicity m = 3 (128.2 / 128.2 on the trace heights 1 024 / 4 096; 132 queries give
/// 127.3; `docs/design/pq128-jbr.md`), and folds of arity ≤ 8 to final polynomials of 2^9
/// (2→2) / 2^10 (8→2) coefficients, the smallest mean proofs for these heights at this rate
/// over 20 proofs each (2→2: 2^6 +9.1 %, 2^7 +7.8 %, 2^8 +2.1 %, 2^10 +4.6 %; 8→2: 2^7 +4.8 %,
/// 2^8 +1.3 %, 2^9 +2.6 %, 2^11 +6.3 %; `docs/benchmarks/q128.md` §9). D384–D389: heights
/// 4 096 / 8 192 with the signature slot, 2^10 / 2^9; D350–D383: rate 1/8, 285 queries,
/// unique-decoding regime, 2^10 / 2^11.
pub const PARAMS: ProofParams = ProofParams {
    log_blowup: 4,
    num_queries: 133,
    query_pow_bits: 20,
    batch_pow_bits: 0,
    commit_pow_bits: 0,
    ood_pow_bits: 0,
    max_log_arity: 3,
    log_final_poly_len: [9, 10],
    cap_height: 0,
    randomizer_in_quotient: true,
};

/// Builds the Q128 configuration of the `n_in`-input shape under `params`; `rng` seeds the
/// hiding randomness (salts, masks).
pub fn config(params: &ProofParams, n_in: usize, rng: &mut StdRng) -> Config {
    let perm = kd_crypto::poseidon::new_permutation();
    let hash = MerkleHash::new(perm.clone());
    let val_mmcs = ValMmcs::new(
        hash.clone(),
        MerkleCompress::new(hash),
        params.cap_height,
        StdRng::from_rng(rng),
    );
    let pcs = Pcs::new(
        Dft::default(),
        val_mmcs.clone(),
        params.fri_for(n_in, ChallengeMmcs::new(val_mmcs)),
        RANDOM_CODEWORDS,
        StdRng::from_rng(rng),
    );
    StarkConfig::new(pcs, Challenger::new(perm))
        .with_ood_proof_of_work_bits(params.ood_pow_bits)
        .with_randomizer_in_quotient_commitment(params.randomizer_in_quotient)
}

/// The consensus transaction prover ([`crate::StarkProver`], D350); this name is kept for code
/// written against stage 0, when Q128 was an experimental profile.
pub type Q128Prover = crate::StarkProver;

/// The consensus transaction verifier ([`crate::StarkVerifier`], D350); this name is kept for
/// code written against stage 0.
pub type Q128Verifier = crate::StarkVerifier;

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use p3_challenger::CanSample;
    use p3_field::extension::HasFrobenius;
    use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32, TwoAdicField};
    use p3_symmetric::{PaddingFreeSponge, PseudoCompressionFunction};
    use rand::RngExt;

    use super::*;
    use crate::layout::TRACE_WIDTH;
    use crate::{codec, testkit};

    /// One seeded 2→2 proof shared by the tests.
    fn honest2() -> &'static (testkit::Tx, Vec<u8>) {
        static PROOF: OnceLock<(testkit::Tx, Vec<u8>)> = OnceLock::new();
        PROOF.get_or_init(|| {
            let tx = testkit::honest(2, 128);
            let bytes = Q128Prover::new()
                .insecure_seeded(7)
                .prove_bytes(&tx.statement, &tx.witness)
                .expect("prove");
            (tx, bytes)
        })
    }

    #[test]
    fn api_types_are_thread_safe() {
        fn check<T: Send + Sync + 'static>() {}
        check::<Q128Verifier>();
        check::<Q128Prover>();
    }

    /// The shipped set is the documented one (`docs/benchmarks/q128.md`, calculator pins in
    /// `refimpl/soundness/test_fri_soundness.py`), and the shapes are the calculator's inputs.
    #[test]
    fn parameters_are_the_documented_set() {
        assert_eq!(
            PARAMS,
            ProofParams {
                log_blowup: 4,
                num_queries: 133,
                query_pow_bits: 20,
                batch_pow_bits: 0,
                commit_pow_bits: 0,
                ood_pow_bits: 0,
                max_log_arity: 3,
                log_final_poly_len: [9, 10],
                cap_height: 0,
                randomizer_in_quotient: true,
            }
        );
        assert_eq!(
            GEOMETRY,
            Geometry {
                ext_degree: 16,
                challenge_field_bits: 495,
                collision_bits: 201,
                random_codewords: 16,
                rate: 11,
                digest: 13,
                salt_elems: 9,
            }
        );
        // `--batched-polys`: 2·(79 + 16) + 8·(16 + 16) + (16 + 16); V1: 258.
        assert_eq!(GEOMETRY.batched_polys(8), 478);
        assert_eq!(crate::config::GEOMETRY.batched_polys(8), 258);
        let prover = Q128Prover::new();
        // (n_in, N, `--constraints`)
        for (n_in, height, constraints) in [(2, 1024, 885), (8, 4096, 939)] {
            let s = prover.shape(n_in).expect("shape");
            assert_eq!(s.air().height(), height);
            assert_eq!(s.degree_bits(), crate::config::log2(height) + 1);
            assert_eq!(s.analysis().constraints, constraints);
            // `--constraint-degree 5`: AIR degree 4 plus the zero-knowledge 1.
            assert_eq!(s.analysis().degree, 4);
            // V1's heights do not move.
            assert_eq!(ProofParams::V1.trace_height(n_in), height);
        }
    }

    /// `K = F[X]/(X¹⁶ − 3)` is a field of degree 16 with working inverses and two-adic
    /// generators of exact order.
    #[test]
    fn challenge_field_has_degree_16() {
        type K = Challenge;
        assert_eq!(<K as BasedVectorSpace<F>>::DIMENSION, 16);
        let x = K::from_basis_coefficients_fn(|i| F::from_bool(i == 1));
        assert_eq!(x.exp_u64(16), K::from(F::from_u8(3)));
        // X¹⁶ − 3 is irreducible: 3 is a quadratic non-residue and p ≡ 1 (mod 4) (Lidl and
        // Niederreiter, Theorem 3.75).
        let p = u64::from(F::ORDER_U32);
        assert_eq!(F::from_u8(3).exp_u64((p - 1) / 2), F::NEG_ONE);
        assert_eq!(p % 4, 1);
        let mut rng = StdRng::seed_from_u64(16);
        for _ in 0..16 {
            let a = K::from_basis_coefficients_fn(|_| F::from_u64(rng.random::<u64>()));
            assert_ne!(a, K::ZERO);
            assert_eq!(a * a.inverse(), K::ONE);
            assert_eq!(a.frobenius(), a.exp_u64(p));
            let mut b = a;
            for k in 1..=16 {
                b = b.frobenius();
                // a^(p^8) = a for every a only if X¹⁶ − 3 had factors of degree ≤ 8.
                if k == 8 {
                    assert_ne!(b, a);
                }
            }
            assert_eq!(b, a);
        }
        for bits in 0..=K::TWO_ADICITY {
            let g = K::two_adic_generator(bits);
            assert_eq!(g.exp_power_of_2(bits), K::ONE, "2^{bits}");
            if bits > 0 {
                assert_ne!(g.exp_power_of_2(bits - 1), K::ONE, "2^{bits}");
            }
        }
        const { assert!(Challenge::TWO_ADICITY >= F::TWO_ADICITY) };
    }

    /// [`RateSqueezeSponge`] against stock code, on the profile's real input lengths (trace,
    /// quotient and FRI-layer leaves with their salts, a node), short inputs and inputs that
    /// end on a block boundary: the first 11 outputs are `PaddingFreeSponge<π, 24, 11, 11>`;
    /// the last 2 are the first 2 of π applied to the absorbed state, checked twice:
    ///
    /// * with the stock sponge alone: overwriting the rate with its own values changes
    ///   nothing, so the stock sponge on the input completed to a block boundary with the
    ///   rate's previous values, then the first output block, ends in π of the absorbed state;
    /// * with the stock `DuplexChallenger<π, 24, 11>` seeded with the absorbed state and its
    ///   rate as output buffer: it pops a rate block from the end, then duplexes with an empty
    ///   input (a plain permutation), so sample `j` is element `10 − (j mod 11)` of block
    ///   `⌊j / 11⌋`: output `i < 11` is sample `10 − i`, output `11 + i` is sample `21 − i`.
    ///   (Observing the input instead cannot match: the challenger zero-fills the rate and adds
    ///   the absorbed length to the first capacity element.)
    #[test]
    fn rate_squeeze_sponge_matches_stock_code() {
        let perm = kd_crypto::poseidon::new_permutation();
        let ours = MerkleHash::new(perm.clone());
        let stock = PaddingFreeSponge::<Perm, WIDTH, RATE, RATE>::new(perm.clone());
        let compress = MerkleCompress::new(ours.clone());
        let trace_leaf = TRACE_WIDTH + RANDOM_CODEWORDS + SALT_ELEMS;
        let quotient_leaf = 9 * (EXT_DEGREE + RANDOM_CODEWORDS + SALT_ELEMS);
        let fri_leaf = 8 * EXT_DEGREE + SALT_ELEMS;
        let node = 2 * DIGEST;
        let mut rng = StdRng::seed_from_u64(11);
        for len in [
            1,
            RATE - 1,
            RATE,
            RATE + 1,
            2 * RATE,
            27 * RATE,
            node,
            trace_leaf,
            quotient_leaf,
            fri_leaf,
        ] {
            let input: Vec<F> = (0..len).map(|_| F::from_u64(rng.random::<u64>())).collect();
            let out: [F; DIGEST] = ours.hash_slice(&input);
            let first: [F; RATE] = stock.hash_slice(&input);
            assert_eq!(out[..RATE], first, "length {len}: first block");

            let r = len % RATE;
            let mut aligned = input.clone();
            if r != 0 {
                let previous: [F; RATE] = stock.hash_slice(&input[..len - r]);
                aligned.extend_from_slice(&previous[r..]);
            }
            assert_eq!(stock.hash_slice(&aligned), first, "length {len}: alignment");
            aligned.extend_from_slice(&first);
            let second: [F; RATE] = stock.hash_slice(&aligned);
            assert_eq!(
                out[RATE..],
                second[..DIGEST - RATE],
                "length {len}: second block"
            );

            let state = ours.absorb(input.iter().copied());
            let mut challenger = Challenger::new(perm.clone());
            challenger.sponge_state = state;
            challenger.output_buffer = state[..RATE].to_vec();
            let samples: Vec<F> = (0..2 * RATE)
                .map(|_| CanSample::<F>::sample(&mut challenger))
                .collect();
            let block0: Vec<F> = samples[..RATE].iter().rev().copied().collect();
            let block1: Vec<F> = samples[RATE..].iter().rev().copied().collect();
            assert_eq!(out[..RATE], block0[..], "length {len}: challenger block 0");
            assert_eq!(
                out[RATE..],
                block1[..DIGEST - RATE],
                "length {len}: challenger block 1"
            );

            if len == node {
                let a: [F; DIGEST] = core::array::from_fn(|k| input[k]);
                let b: [F; DIGEST] = core::array::from_fn(|k| input[DIGEST + k]);
                assert_eq!(
                    compress.compress([a, b]),
                    out,
                    "node = sponge over 26 elements"
                );
            }
        }
    }

    /// An honest 2→2 proof verifies, and what it commits is what the calculator is given:
    /// `--trace-log 11`, 8 quotient chunks, 478 batched polynomials, one fold of arity 4 to
    /// 2^9 coefficients, 133 queries, and the leaf lengths of the sponge test.
    #[test]
    fn proof_verifies_and_has_the_calculator_shape() {
        let (tx, bytes) = honest2();
        Q128Verifier::new()
            .verify_bytes(&tx.statement, bytes)
            .expect("honest proof");
        let proof: Q128Proof = codec::decode_as(bytes).expect("decode");
        assert_eq!(proof.degree_bits, 11);
        let ov = &proof.opened_values;
        assert_eq!(ov.trace_local.len(), TRACE_WIDTH);
        assert_eq!(ov.quotient_chunks.len(), 8);
        let (random, fri) = &proof.opening_proof;
        let batched = ov.trace_local.len()
            + ov.trace_next.as_ref().map_or(0, Vec::len)
            + ov.quotient_chunks.iter().map(Vec::len).sum::<usize>()
            + ov.random.as_ref().map_or(0, Vec::len)
            + random
                .iter()
                .flatten()
                .flatten()
                .map(Vec::len)
                .sum::<usize>();
        assert_eq!(batched, GEOMETRY.batched_polys(8));
        assert!(
            proof.commitments.random.is_none(),
            "randomizer in the quotient tree"
        );
        assert_eq!(fri.input_openings.len(), 2);
        let leaf = |round: usize| {
            fri.input_openings[round].opened_values[0]
                .iter()
                .map(|row| row.len() + SALT_ELEMS)
                .sum::<usize>()
        };
        assert_eq!(leaf(0), TRACE_WIDTH + RANDOM_CODEWORDS + SALT_ELEMS);
        assert_eq!(leaf(1), 9 * (EXT_DEGREE + RANDOM_CODEWORDS + SALT_ELEMS));
        assert_eq!(
            fri.input_openings[0].opened_values.len(),
            PARAMS.num_queries
        );
        assert_eq!(fri.commit_phase_openings.len(), 1);
        assert_eq!(fri.commit_phase_openings[0].sibling_values[0].len(), 3);
        assert_eq!(fri.final_poly.len(), 1 << PARAMS.log_final_poly_len[0]);
    }

    #[test]
    fn rejects_tampering_and_the_other_profile() {
        let (tx, bytes) = honest2();
        let v = Q128Verifier::new();
        for pos in [0, 1, bytes.len() / 3, bytes.len() / 2, bytes.len() - 5] {
            let mut bad = bytes.clone();
            bad[pos] ^= 1;
            assert!(v.verify_bytes(&tx.statement, &bad).is_err(), "byte {pos}");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(v.verify_bytes(&tx.statement, &longer).is_err());
        let mut s = tx.statement.clone();
        s.txid[0] ^= 1;
        assert!(v.verify_bytes(&s, bytes).is_err(), "other statement");
        let eight = testkit::honest(8, 3);
        assert!(
            v.verify_bytes(&eight.statement, bytes).is_err(),
            "other shape"
        );
        let v1 = crate::v1::V1Prover::new()
            .insecure_seeded(7)
            .prove_bytes(&tx.statement, &tx.witness)
            .expect("v1 prove");
        crate::v1::V1Verifier::new()
            .verify_bytes(&tx.statement, &v1)
            .expect("v1 proof");
        assert!(v.verify_bytes(&tx.statement, &v1).is_err(), "V1 under Q128");
        assert!(
            crate::v1::V1Verifier::new()
                .verify_bytes(&tx.statement, bytes)
                .is_err(),
            "Q128 under V1"
        );
    }

    #[test]
    fn proves_and_verifies_8_to_2() {
        let tx = testkit::honest(8, 129);
        let bytes = Q128Prover::new()
            .insecure_seeded(8)
            .prove_bytes(&tx.statement, &tx.witness)
            .expect("prove");
        let v = Q128Verifier::new();
        v.verify_bytes(&tx.statement, &bytes).expect("honest proof");
        let proof: Q128Proof = codec::decode_as(&bytes).expect("decode");
        assert_eq!(proof.degree_bits, 13);
        assert_eq!(
            proof.opening_proof.1.final_poly.len(),
            1 << PARAMS.log_final_poly_len[1]
        );
        let mut s = tx.statement.clone();
        s.txid[31] ^= 1;
        assert!(v.verify_bytes(&s, &bytes).is_err());
    }
}
