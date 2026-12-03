//! Proof-system configuration: hiding FRI over KoalaBear with a quintic challenge field,
//! salted Merkle commitments with 10-element Poseidon2 digests, Poseidon2 duplex challenger.

use p3_air::BaseAir;
use p3_air::symbolic::AirLayout;
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{Field, PrimeCharacteristicRing};
use p3_fri::{FriParameters, HidingFriPcs};
use p3_merkle_tree::MerkleTreeHidingMmcs;
use p3_security::grinding::GrindingSites;
use p3_security::report::SecurityReport;
use p3_security::shape::{InstanceShape, StarkAirParams as P3AirShape};
use p3_security::stark::proven_security_report;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
use p3_uni_stark::{
    ConjecturedSecurity, LegacySecurity, OpeningShape, ProvenSecurity, StarkConfig,
    StarkSecurityParams,
};
use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::F;
use crate::air::TxAir;
use crate::layout::{MIN_HEIGHT, USED_ROWS};

pub type Challenge = QuinticTrinomialExtensionField<F>;

/// Proof-system hash geometry (Merkle commitments and Fiat–Shamir challenger).
///
/// The statement hashes inside the AIR (`Hs`, `H2`) do not depend on it.
#[cfg(not(any(feature = "m2-geometry", feature = "w16-geometry")))]
mod geometry {
    /// Width-24 Poseidon2, rate 12, 12-element digests: the binary Merkle shape the
    /// (patched) Plonky3-recursion D=1 width-24 table expects (rate = capacity = 12).
    pub type PcsPerm = crate::hash::Perm;
    pub const PCS_WIDTH: usize = 24;
    pub const PCS_RATE: usize = 12;
    pub const PCS_DIGEST: usize = 12;
    pub fn pcs_perm() -> PcsPerm {
        crate::hash::perm().clone()
    }
}
#[cfg(feature = "m2-geometry")]
mod geometry {
    /// The M2 configuration: width-24 Poseidon2, rate 14, 10-element digests.
    pub type PcsPerm = crate::hash::Perm;
    pub const PCS_WIDTH: usize = 24;
    pub const PCS_RATE: usize = 14;
    pub const PCS_DIGEST: usize = 10;
    pub fn pcs_perm() -> PcsPerm {
        crate::hash::perm().clone()
    }
}
#[cfg(feature = "w16-geometry")]
mod geometry {
    /// Width-16 Poseidon2, rate 8, 8-element digests (violates D35; experiment only).
    pub type PcsPerm = p3_koala_bear::Poseidon2KoalaBear<16>;
    pub const PCS_WIDTH: usize = 16;
    pub const PCS_RATE: usize = 8;
    pub const PCS_DIGEST: usize = 8;
    pub fn pcs_perm() -> PcsPerm {
        p3_koala_bear::default_koalabear_poseidon2_16()
    }
}
pub use geometry::*;

/// Leaf hash: Poseidon2 sponge (overwrite mode), `PCS_RATE`, `PCS_DIGEST`-element digest.
pub type MerkleHash = PaddingFreeSponge<PcsPerm, PCS_WIDTH, PCS_RATE, PCS_DIGEST>;
/// Node compression: first_k(π(a ‖ b ‖ 0…)).
pub type MerkleCompress = TruncatedPermutation<PcsPerm, 2, PCS_DIGEST, PCS_WIDTH>;
/// Salt elements per leaf: 5 · 31 = 155 bits ≥ 128.
pub const SALT_ELEMS: usize = 5;
pub type ValMmcs = MerkleTreeHidingMmcs<
    <F as Field>::Packing,
    <F as Field>::Packing,
    MerkleHash,
    MerkleCompress,
    StdRng,
    2,
    PCS_DIGEST,
    SALT_ELEMS,
>;
pub type ChallengeMmcs = ExtensionMmcs<F, Challenge, ValMmcs>;
pub type Dft = Radix2DitParallel<F>;
pub type Pcs = HidingFriPcs<F, Dft, ValMmcs, ChallengeMmcs, StdRng>;
pub type Challenger = DuplexChallenger<F, PcsPerm, PCS_WIDTH, PCS_RATE>;
pub type Config = StarkConfig<Pcs, Challenge, Challenger>;

/// Bits of the challenge field: floor(5 · log2 p) for KoalaBear p = 2^31 − 2^24 + 1.
pub const CHALLENGE_FIELD_BITS: usize = 154;
/// Collision resistance credited to the commitment hash. 10-element digests give ~154 bits
/// generically, but the Poseidon2 instance itself is designed for 128-bit security.
pub const COLLISION_BITS: usize = 128;

#[derive(Clone, Debug)]
pub struct Params {
    pub log_blowup: usize,
    pub num_queries: usize,
    pub query_pow_bits: usize,
    pub batch_pow_bits: usize,
    pub commit_pow_bits: usize,
    pub ood_pow_bits: usize,
    pub max_log_arity: usize,
    pub log_final_poly_len: usize,
    pub num_random_codewords: usize,
    /// Trace height override (0 = smallest height allowed by the hiding budget).
    pub height: usize,
    /// Merkle cap height (0 = single root).
    pub cap_height: usize,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            log_blowup: 4,
            num_queries: 57,
            query_pow_bits: 20,
            batch_pow_bits: 16,
            commit_pow_bits: 4,
            ood_pow_bits: 4,
            max_log_arity: 3,
            log_final_poly_len: 0,
            num_random_codewords: 5,
            height: 0,
            cap_height: 0,
        }
    }
}

impl Params {
    /// Minimal trace height: covers the used rows and the hiding-FRI masking budget
    /// `N ≥ 2·(num_queries + D·points)` with D = 5 and two opening points (zeta, zeta·g).
    pub fn trace_height(&self) -> usize {
        if self.height != 0 {
            return self.height;
        }
        let need = (2 * (self.num_queries + 5 * 2))
            .max(USED_ROWS)
            .max(MIN_HEIGHT);
        need.next_power_of_two()
    }

    pub fn fri_params(&self, mmcs: ChallengeMmcs) -> FriParameters<ChallengeMmcs> {
        FriParameters {
            log_blowup: self.log_blowup,
            log_final_poly_len: self.log_final_poly_len,
            max_log_arity: self.max_log_arity,
            num_queries: self.num_queries,
            batch_proof_of_work_bits: self.batch_pow_bits,
            commit_proof_of_work_bits: self.commit_pow_bits,
            query_proof_of_work_bits: self.query_pow_bits,
            mmcs,
        }
    }

    /// Build the configuration. `seed = None` seeds the hiding randomness from the OS.
    pub fn config(&self, seed: Option<u64>) -> Config {
        let mut seeder = match seed {
            Some(s) => StdRng::seed_from_u64(s),
            None => rand::make_rng::<StdRng>(),
        };
        let hash = MerkleHash::new(pcs_perm());
        let compress = MerkleCompress::new(pcs_perm());
        let val_mmcs = ValMmcs::new(
            hash,
            compress,
            self.cap_height,
            StdRng::from_rng(&mut seeder),
        );
        let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
        let fri = self.fri_params(challenge_mmcs);
        let pcs = Pcs::new(
            Dft::default(),
            val_mmcs,
            fri,
            self.num_random_codewords,
            StdRng::from_rng(&mut seeder),
        );
        let challenger = Challenger::new(pcs_perm());
        StarkConfig::new(pcs, challenger).with_ood_proof_of_work_bits(self.ood_pow_bits)
    }

    pub fn grinding_sites(&self) -> GrindingSites {
        GrindingSites {
            out_of_domain: self.ood_pow_bits,
            batch_combination: self.batch_pow_bits,
            lookup_challenge: 0,
        }
    }

    pub fn security_params(&self, air: &TxAir) -> StarkSecurityParams {
        let n = air.height();
        let layout = AirLayout {
            preprocessed_width: 0,
            main_width: air.width(),
            num_public_values: air.num_public_values(),
            num_periodic_columns: air.num_periodic_columns(),
            ..Default::default()
        };
        let regime = p3_security::fri::FriRegime {
            log_blowup: self.log_blowup,
            num_queries: self.num_queries,
            log_final_poly_len: self.log_final_poly_len,
            max_log_arity: self.max_log_arity,
            commit_pow_bits: self.commit_pow_bits,
            query_pow_bits: self.query_pow_bits,
        };
        let domain =
            TwoAdicMultiplicativeCoset::new(F::ONE, p3_util::log2_strict_usize(n)).expect("domain");
        StarkSecurityParams::from_air::<F, Challenge, TxAir>(
            regime,
            air,
            layout,
            domain,
            CHALLENGE_FIELD_BITS,
            COLLISION_BITS,
            2,
            OpeningShape::hiding(self.num_random_codewords),
            self.grinding_sites(),
        )
    }
}

/// Full soundness analysis for a configuration.
#[derive(Debug)]
pub struct Soundness {
    pub params: StarkSecurityParams,
    /// log2 of the committed (zk-padded) trace length.
    pub degree_bits: usize,
    pub proven: ProvenSecurity,
    pub conjectured: ConjecturedSecurity,
    pub legacy: LegacySecurity,
    pub report: SecurityReport,
}

pub fn soundness(p: &Params, air: &TxAir) -> Soundness {
    let sp = p.security_params(air);
    let degree_bits = p3_util::log2_strict_usize(air.height()) + 1;
    let proven = ProvenSecurity::compute_from_proof(degree_bits, &sp);
    let conjectured = ConjecturedSecurity::compute_from_params(&sp, degree_bits);
    let legacy = LegacySecurity::compute_from_params(&sp, degree_bits);
    let regime = p3_security::fri::FriRegime {
        log_blowup: sp.fri_log_blowup,
        num_queries: sp.fri_num_queries,
        log_final_poly_len: sp.fri_log_final_poly_len,
        max_log_arity: sp.fri_max_log_arity,
        commit_pow_bits: sp.fri_commit_proof_of_work_bits,
        query_pow_bits: sp.fri_query_proof_of_work_bits,
    };
    let air_shape = P3AirShape {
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
    let report = proven_security_report(&regime, &air_shape, &shape, &[], &sp.grinding);
    Soundness {
        params: sp,
        degree_bits,
        proven,
        conjectured,
        legacy,
        report,
    }
}
