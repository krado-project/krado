//! The **V1 baseline** proof-system configuration (spec 04 §4.1 before D350; D45, D47): hiding
//! FRI over KoalaBear with the quintic challenge field, salted Merkle commitments with
//! 12-element digests and a rate-12 duplex challenger, all on the width-24 permutation `π` of
//! spec 01 §1.2 (Poseidon1, D191).
//!
//! The geometry (leaf sponge `PaddingFreeSponge<π, 24, 12, 12>`, node compression
//! `TruncatedPermutation<π, 2, 12, 24>`, 5-element salts, `DuplexChallenger<π, 24, 12>`) is the
//! one the patched Plonky3-recursion of the epoch circuit verifies (D45,
//! `prototypes/epoch-agg/tx/src/config.rs`; its width-24 permutation table moves from Poseidon2
//! to Poseidon1 in the second step of D191). It concerns only commitments inside the proof; the
//! AIR's own hashes are the protocol sponge `H` (same rate-12 geometry with a domain/length
//! prefix, D64) and `H2`.
//!
//! Since D350 the transaction proof system (`StarkProver` / `StarkVerifier`) uses the geometry
//! of [`crate::q128`]; the types and constants here keep their V1 meaning for the benchmark
//! baseline ([`crate::v1`]); the epoch leaves verify Q128 proofs. [`ProofParams`] (with
//! [`ProofParams::fri_for`], [`ProofParams::trace_height_for`]) is shared by both geometries.

use p3_air::BaseAir;
use p3_air::symbolic::AirLayout;
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{ExtensionField, Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_security::grinding::GrindingSites;
use p3_security::report::SecurityReport;
use p3_security::shape::{InstanceShape, StarkAirParams};
use p3_security::stark::proven_security_report;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{OpeningShape, ProvenSecurity, StarkConfig, StarkSecurityParams};
use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::air::TxAir;
use crate::layout;
use crate::poseidon::{F, WIDTH};

/// Challenge field `K = F[X]/(X^5 + X^2 − 1)`, `|K| ≈ 2^154.9`.
pub type Challenge = QuinticTrinomialExtensionField<F>;
/// The permutation `π`.
pub type Perm = kd_crypto::poseidon::Permutation24;
/// Sponge rate of the Merkle leaf hash and the challenger (rate = capacity = 12, D45).
pub const RATE: usize = 12;
/// Merkle digest length inside proofs (D45).
pub const DIGEST: usize = 12;
/// Merkle leaf hash: sponge on `π` (overwrite mode), rate 12, 12-element digest.
pub type MerkleHash = PaddingFreeSponge<Perm, WIDTH, RATE, DIGEST>;
/// Merkle node compression: `first12(π(a ‖ b))`.
pub type MerkleCompress = TruncatedPermutation<Perm, 2, DIGEST, WIDTH>;
/// Salt elements per leaf: 5 · 31 = 155 bits.
pub const SALT_ELEMS: usize = 5;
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
/// Fiat–Shamir challenger.
pub type Challenger = DuplexChallenger<F, Perm, WIDTH, RATE>;
/// The STARK configuration.
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;

/// Bits of the challenge field: `floor(5 · log2 p)`.
pub const CHALLENGE_FIELD_BITS: usize = 154;
/// Collision resistance credited to the commitment hash by `p3-security` (its reports cap at
/// this value; the project calculator uses the full ~309-bit digest).
pub const COLLISION_BITS: usize = 128;
/// Random codewords of the hiding PCS (the minimum, the extension degree).
pub const RANDOM_CODEWORDS: usize = 5;
/// Opening points (`ζ`, `ζ·g`).
pub const OPENING_POINTS: usize = 2;

/// FRI and grinding parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofParams {
    /// `log2` of the FRI blowup.
    pub log_blowup: usize,
    /// FRI queries.
    pub num_queries: usize,
    /// Grinding before the query phase.
    pub query_pow_bits: usize,
    /// Grinding before the FRI batching challenge.
    pub batch_pow_bits: usize,
    /// Grinding before every FRI folding challenge.
    pub commit_pow_bits: usize,
    /// Grinding before the out-of-domain point.
    pub ood_pow_bits: usize,
    /// `log2` of the maximal FRI folding arity.
    pub max_log_arity: usize,
    /// `log2` of the final polynomial length, per shape `[2→2, 8→2]`.
    pub log_final_poly_len: [usize; 2],
    /// Merkle cap height (0 = single root).
    pub cap_height: usize,
    /// The zero-knowledge randomization polynomial is the last matrix of the quotient
    /// commitment instead of a commitment of its own (vendored Plonky3 patch, D44 / D49;
    /// `docs/benchmarks/single-commitment.md`): two commitments per proof, one Merkle opening
    /// per query fewer.
    pub randomizer_in_quotient: bool,
}

impl ProofParams {
    /// The parameters of the V1 baseline (`docs/benchmarks/circuit-params.md`; consensus before
    /// D350, now [`crate::q128::PARAMS`]).
    pub const V1: Self = Self {
        log_blowup: 3,
        num_queries: 132,
        query_pow_bits: 20,
        batch_pow_bits: 0,
        commit_pow_bits: 0,
        ood_pow_bits: 0,
        max_log_arity: 3,
        // The size-optimal final polynomials of the V1 baseline on the transaction AIR of D153
        // (heights 2 048 / 4 096, `docs/design/hw-wallets-multisig.md` §11.2); kept unchanged
        // on the heights 1 024 / 4 096 without the signature slot (D390, D391): V1 is not the
        // consensus proof system, only Q128 (`q128::PARAMS`) is re-tuned.
        log_final_poly_len: [9, 10],
        cap_height: 0,
        randomizer_in_quotient: true,
    };

    /// Trace height for `n_in` inputs: the used rows and the hiding-FRI masking budget
    /// `N ≥ 2·(queries + 5·points)`, rounded up to a power of two.
    pub fn trace_height(&self, n_in: usize) -> usize {
        self.trace_height_for(n_in, EXT_DEGREE)
    }

    /// [`Self::trace_height`] for a challenge field of extension degree `ext_degree` (other
    /// proof profiles): the masking budget `N ≥ 2·(queries + ext_degree·points)` of
    /// `HidingFriPcs`.
    pub fn trace_height_for(&self, n_in: usize, ext_degree: usize) -> usize {
        let budget = 2 * (self.num_queries + ext_degree * OPENING_POINTS);
        layout::used_rows(n_in).max(budget).next_power_of_two()
    }

    /// `log2` of the final polynomial length for `n_in` inputs.
    pub fn final_poly(&self, n_in: usize) -> usize {
        self.log_final_poly_len[usize::from(n_in == 8)]
    }

    /// FRI parameters of the `n_in`-input shape over `mmcs` (also used by the epoch circuit to
    /// replay a transaction proof's query phase).
    pub fn fri(&self, n_in: usize, mmcs: ChallengeMmcs) -> FriParameters<ChallengeMmcs> {
        self.fri_for(n_in, mmcs)
    }

    /// [`Self::fri`] over the FRI-layer commitment scheme of another proof profile.
    pub fn fri_for<M>(&self, n_in: usize, mmcs: M) -> FriParameters<M> {
        FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: self.final_poly(n_in),
            max_log_arity: self.max_log_arity,
            num_queries: self.num_queries,
            batch_proof_of_work_bits: self.batch_pow_bits,
            commit_proof_of_work_bits: self.commit_pow_bits,
            query_proof_of_work_bits: self.query_pow_bits,
            mmcs,
        }
    }

    /// Builds the configuration of the `n_in`-input shape; `rng` seeds the hiding randomness
    /// (salts, masks).
    pub fn config(&self, n_in: usize, rng: &mut StdRng) -> Config {
        let perm = kd_crypto::poseidon::new_permutation();
        let val_mmcs = ValMmcs::new(
            MerkleHash::new(perm.clone()),
            MerkleCompress::new(perm.clone()),
            self.cap_height,
            StdRng::from_rng(rng),
        );
        let pcs = Pcs::new(
            Dft::default(),
            val_mmcs.clone(),
            self.fri(n_in, ChallengeMmcs::new(val_mmcs)),
            RANDOM_CODEWORDS,
            StdRng::from_rng(rng),
        );
        StarkConfig::new(pcs, Challenger::new(perm))
            .with_ood_proof_of_work_bits(self.ood_pow_bits)
            .with_randomizer_in_quotient_commitment(self.randomizer_in_quotient)
    }

    /// Plonky3's own soundness inputs for `air`.
    pub fn security_params(&self, air: &TxAir) -> StarkSecurityParams {
        self.security_params_for::<Challenge>(air, &GEOMETRY)
    }

    /// [`Self::security_params`] of a proof profile with challenge field `EF` and geometry `g`.
    pub fn security_params_for<EF: ExtensionField<F>>(
        &self,
        air: &TxAir,
        g: &Geometry,
    ) -> StarkSecurityParams {
        let layout = AirLayout {
            preprocessed_width: 0,
            main_width: air.width(),
            num_public_values: air.num_public_values(),
            num_periodic_columns: air.num_periodic_columns(),
            ..Default::default()
        };
        let domain = TwoAdicMultiplicativeCoset::new(F::ONE, log2(air.height()))
            .unwrap_or_else(|| unreachable!("trace heights are small powers of two"));
        StarkSecurityParams::from_air::<F, EF, TxAir>(
            self.regime(air.n_in()),
            air,
            layout,
            domain,
            g.challenge_field_bits,
            g.collision_bits,
            OPENING_POINTS,
            OpeningShape::hiding(g.random_codewords),
            GrindingSites {
                out_of_domain: self.ood_pow_bits,
                batch_combination: self.batch_pow_bits,
                lookup_challenge: 0,
            },
        )
    }

    fn regime(&self, n_in: usize) -> p3_security::fri::FriRegime {
        p3_security::fri::FriRegime {
            log_blowup: self.log_blowup,
            num_queries: self.num_queries,
            log_final_poly_len: self.final_poly(n_in),
            max_log_arity: self.max_log_arity,
            commit_pow_bits: self.commit_pow_bits,
            query_pow_bits: self.query_pow_bits,
        }
    }

    /// `p3-security` proven report (for the parameter tool).
    pub fn soundness(&self, air: &TxAir) -> (StarkSecurityParams, ProvenSecurity, SecurityReport) {
        self.soundness_for::<Challenge>(air, &GEOMETRY)
    }

    /// [`Self::soundness`] of a proof profile with challenge field `EF` and geometry `g`.
    pub fn soundness_for<EF: ExtensionField<F>>(
        &self,
        air: &TxAir,
        g: &Geometry,
    ) -> (StarkSecurityParams, ProvenSecurity, SecurityReport) {
        let sp = self.security_params_for::<EF>(air, g);
        let degree_bits = log2(air.height()) + 1;
        let proven = ProvenSecurity::compute_from_proof(degree_bits, &sp);
        let air_shape = StarkAirParams {
            num_constraints: sp.num_constraints,
            max_constraint_degree: sp.air_max_constraint_degree,
            num_quotient_chunks: sp.num_quotient_chunks,
            max_combo: sp.max_combo,
        };
        let shape = InstanceShape {
            log_trace_length: degree_bits,
            modulus_bits: sp.num_modulus_bits,
            collision_resistance: sp.collision_resistance,
            num_batched_functions: sp.num_batched_functions,
        };
        let report = proven_security_report(
            &self.regime(air.n_in()),
            &air_shape,
            &shape,
            &[],
            &sp.grinding,
        );
        (sp, proven, report)
    }
}

/// Extension degree of the challenge field.
pub const EXT_DEGREE: usize = 5;
const _: () = assert!(<Challenge as p3_field::BasedVectorSpace<F>>::DIMENSION == EXT_DEGREE);
const _: () = assert!(EXT_DEGREE == RANDOM_CODEWORDS);

/// The constants of a proof profile that parameter reports need besides [`ProofParams`]
/// (consensus since D350: `crate::q128::GEOMETRY`; the V1 baseline: [`GEOMETRY`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// Extension degree of the challenge field.
    pub ext_degree: usize,
    /// Bits of the challenge field credited to `p3-security`: `floor(ext_degree · log2 p)`.
    pub challenge_field_bits: usize,
    /// Collision resistance credited to the commitment hash by `p3-security`.
    pub collision_bits: usize,
    /// Random codewords of the hiding PCS.
    pub random_codewords: usize,
    /// Sponge rate of the Merkle leaf hash and the challenger.
    pub rate: usize,
    /// Merkle digest length in field elements.
    pub digest: usize,
    /// Salt elements per Merkle leaf.
    pub salt_elems: usize,
}

impl Geometry {
    /// Functions the FRI batching challenge combines with `quotient_chunks` quotient chunks: the
    /// trace columns and hiding columns at `ζ` and `ζ·g`, every quotient chunk (extension
    /// columns plus hiding columns) and the randomization polynomial at `ζ`.
    pub const fn batched_polys(&self, quotient_chunks: usize) -> usize {
        OPENING_POINTS * (layout::TRACE_WIDTH + self.random_codewords)
            + quotient_chunks * (self.ext_degree + self.random_codewords)
            + self.random_codewords
            + self.ext_degree
    }
}

/// The geometry of the V1 baseline (the constants above).
pub const GEOMETRY: Geometry = Geometry {
    ext_degree: EXT_DEGREE,
    challenge_field_bits: CHALLENGE_FIELD_BITS,
    collision_bits: COLLISION_BITS,
    random_codewords: RANDOM_CODEWORDS,
    rate: RATE,
    digest: DIGEST,
    salt_elems: SALT_ELEMS,
};

/// `log2` of a power of two.
pub fn log2(n: usize) -> usize {
    n.trailing_zeros() as usize
}
