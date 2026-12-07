//! Field-specific configurations and type aliases for the Poseidon1 circuit AIR.
//!
//! ```text
//!     Field       Extension degree   State width   Partial rounds
//!     ─────────   ────────────────   ───────────   ──────────────
//!     BabyBear    1                  16            13
//!     BabyBear    4                  16            13
//!     BabyBear    4                  24            21
//!     KoalaBear   1                  16            20
//!     KoalaBear   1                  24            23   (krado patch: Cauchy MDS)
//!     KoalaBear   4                  16            20
//!     KoalaBear   4                  24            23
//!     Goldilocks  2                   8            22
//! ```

extern crate alloc;

use alloc::vec::Vec;

use p3_baby_bear::{
    BABYBEAR_POSEIDON1_HALF_FULL_ROUNDS, BABYBEAR_POSEIDON1_PARTIAL_ROUNDS_16,
    BABYBEAR_POSEIDON1_PARTIAL_ROUNDS_24, BABYBEAR_POSEIDON1_RC_16, BABYBEAR_POSEIDON1_RC_24,
    BabyBear, MDSBabyBearData,
};
use p3_field::{Field, PrimeCharacteristicRing, PrimeField};
use p3_goldilocks::poseidon1::{
    GOLDILOCKS_POSEIDON_HALF_FULL_ROUNDS, GOLDILOCKS_POSEIDON_PARTIAL_ROUNDS_8,
    GOLDILOCKS_POSEIDON1_RC_8,
};
use p3_goldilocks::{Goldilocks, MATRIX_CIRC_MDS_8_COL};
use p3_koala_bear::{
    KOALABEAR_POSEIDON_HALF_FULL_ROUNDS, KOALABEAR_POSEIDON_PARTIAL_ROUNDS_16,
    KOALABEAR_POSEIDON_PARTIAL_ROUNDS_24, KOALABEAR_POSEIDON1_RC_16, KOALABEAR_POSEIDON1_RC_24,
    KoalaBear, MDSKoalaBearData,
};
use p3_monty_31::MDSUtils;
use p3_poseidon1::Poseidon1Constants;
use p3_poseidon1_air::{FullRoundConstants, PartialRoundConstants};

use crate::{Poseidon1CircuitAir, assert_circuit_cols_split};

/// Geometry of a supported Poseidon1 circuit configuration.
///
/// Carries the const-generic parameters of [`Poseidon1CircuitAir`] for one
/// field/width/extension-degree combination.
pub trait Poseidon1Params {
    type BaseField: PrimeField;
    /// Challenge extension degree.
    const D: usize;
    /// State width in base-field elements.
    const WIDTH: usize;
    /// State width in extension-field limbs (`WIDTH / D`).
    const WIDTH_EXT: usize;
    /// Rate in extension-field limbs.
    const RATE_EXT: usize;
    /// Capacity in extension-field limbs.
    const CAPACITY_EXT: usize;
    /// S-box polynomial degree.
    const SBOX_DEGREE: u64;
    /// Number of S-box intermediate registers.
    const SBOX_REGISTERS: usize;
    /// Number of full rounds per half.
    const HALF_FULL_ROUNDS: usize;
    /// Number of partial rounds.
    const PARTIAL_ROUNDS: usize;
}

/// Optimized (sparse-form) round constants for a Poseidon1 instance.
pub type OptimizedConstants<F, const W: usize> =
    (FullRoundConstants<F, W>, PartialRoundConstants<F, W>);

/// Build the AIR round constants from raw Poseidon1 parameters.
fn optimized_constants<F: PrimeField, const W: usize>(
    half_full_rounds: usize,
    partial_rounds: usize,
    mds_circ_col: [i64; W],
    round_constants: Vec<[F; W]>,
) -> OptimizedConstants<F, W> {
    Poseidon1Constants {
        rounds_f: 2 * half_full_rounds,
        rounds_p: partial_rounds,
        mds_circ_col,
        round_constants,
    }
    .to_optimized()
}

/// BabyBear, base-field (`D=1`) challenges, 16-element state.
pub struct BabyBearD1Width16;

impl Poseidon1Params for BabyBearD1Width16 {
    type BaseField = BabyBear;
    const D: usize = 1;
    const WIDTH: usize = 16;
    const WIDTH_EXT: usize = 16;
    const RATE_EXT: usize = 8;
    const CAPACITY_EXT: usize = 8;
    const SBOX_DEGREE: u64 = 7;
    const SBOX_REGISTERS: usize = 1;
    const HALF_FULL_ROUNDS: usize = 4;
    const PARTIAL_ROUNDS: usize = 13;
}

impl BabyBearD1Width16 {
    pub fn round_constants() -> OptimizedConstants<BabyBear, 16> {
        optimized_constants(
            BABYBEAR_POSEIDON1_HALF_FULL_ROUNDS,
            BABYBEAR_POSEIDON1_PARTIAL_ROUNDS_16,
            MDSBabyBearData::MATRIX_CIRC_MDS_16_COL,
            BABYBEAR_POSEIDON1_RC_16.to_vec(),
        )
    }

    pub fn default_air() -> Poseidon1CircuitAirBabyBearD1Width16 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirBabyBearD1Width16::new(full, partial)
    }

    pub fn default_air_with_preprocessed(
        preprocessed: Vec<BabyBear>,
        min_height: usize,
    ) -> Poseidon1CircuitAirBabyBearD1Width16 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirBabyBearD1Width16::new_with_preprocessed(full, partial, preprocessed)
            .with_min_height(min_height)
    }

    pub fn default_air_with_preprocessed_witness_bus5(
        preprocessed: Vec<BabyBear>,
        min_height: usize,
    ) -> Poseidon1CircuitAirBabyBearD1Width16WitnessBus5 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirBabyBearD1Width16WitnessBus5::new_with_preprocessed(
            full,
            partial,
            preprocessed,
        )
        .with_min_height(min_height)
    }
}

/// BabyBear, quartic extension, 16-element state.
pub struct BabyBearD4Width16;

impl Poseidon1Params for BabyBearD4Width16 {
    type BaseField = BabyBear;
    const D: usize = 4;
    const WIDTH: usize = 16;
    const WIDTH_EXT: usize = 4;
    const RATE_EXT: usize = 2;
    const CAPACITY_EXT: usize = 2;
    const SBOX_DEGREE: u64 = 7;
    const SBOX_REGISTERS: usize = 1;
    const HALF_FULL_ROUNDS: usize = 4;
    const PARTIAL_ROUNDS: usize = 13;
}

impl BabyBearD4Width16 {
    pub fn round_constants() -> OptimizedConstants<BabyBear, 16> {
        optimized_constants(
            BABYBEAR_POSEIDON1_HALF_FULL_ROUNDS,
            BABYBEAR_POSEIDON1_PARTIAL_ROUNDS_16,
            MDSBabyBearData::MATRIX_CIRC_MDS_16_COL,
            BABYBEAR_POSEIDON1_RC_16.to_vec(),
        )
    }

    pub fn default_air() -> Poseidon1CircuitAirBabyBearD4Width16 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirBabyBearD4Width16::new(full, partial)
    }

    pub fn default_air_with_preprocessed(
        preprocessed: Vec<BabyBear>,
        min_height: usize,
    ) -> Poseidon1CircuitAirBabyBearD4Width16 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirBabyBearD4Width16::new_with_preprocessed(full, partial, preprocessed)
            .with_min_height(min_height)
    }
}

/// BabyBear, quartic extension, 24-element state.
pub struct BabyBearD4Width24;

impl Poseidon1Params for BabyBearD4Width24 {
    type BaseField = BabyBear;
    const D: usize = 4;
    const WIDTH: usize = 24;
    const WIDTH_EXT: usize = 6;
    const RATE_EXT: usize = 4;
    const CAPACITY_EXT: usize = 2;
    const SBOX_DEGREE: u64 = 7;
    const SBOX_REGISTERS: usize = 1;
    const HALF_FULL_ROUNDS: usize = 4;
    const PARTIAL_ROUNDS: usize = 21;
}

impl BabyBearD4Width24 {
    pub fn round_constants() -> OptimizedConstants<BabyBear, 24> {
        optimized_constants(
            BABYBEAR_POSEIDON1_HALF_FULL_ROUNDS,
            BABYBEAR_POSEIDON1_PARTIAL_ROUNDS_24,
            MDSBabyBearData::MATRIX_CIRC_MDS_24_COL,
            BABYBEAR_POSEIDON1_RC_24.to_vec(),
        )
    }

    pub fn default_air() -> Poseidon1CircuitAirBabyBearD4Width24 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirBabyBearD4Width24::new(full, partial)
    }

    pub fn default_air_with_preprocessed(
        preprocessed: Vec<BabyBear>,
        min_height: usize,
    ) -> Poseidon1CircuitAirBabyBearD4Width24 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirBabyBearD4Width24::new_with_preprocessed(full, partial, preprocessed)
            .with_min_height(min_height)
    }
}

/// KoalaBear, base-field (`D=1`) challenges, 16-element state.
pub struct KoalaBearD1Width16;

impl Poseidon1Params for KoalaBearD1Width16 {
    type BaseField = KoalaBear;
    const D: usize = 1;
    const WIDTH: usize = 16;
    const WIDTH_EXT: usize = 16;
    const RATE_EXT: usize = 8;
    const CAPACITY_EXT: usize = 8;
    const SBOX_DEGREE: u64 = 3;
    const SBOX_REGISTERS: usize = 0;
    const HALF_FULL_ROUNDS: usize = 4;
    const PARTIAL_ROUNDS: usize = 20;
}

impl KoalaBearD1Width16 {
    pub fn round_constants() -> OptimizedConstants<KoalaBear, 16> {
        optimized_constants(
            KOALABEAR_POSEIDON_HALF_FULL_ROUNDS,
            KOALABEAR_POSEIDON_PARTIAL_ROUNDS_16,
            MDSKoalaBearData::MATRIX_CIRC_MDS_16_COL,
            KOALABEAR_POSEIDON1_RC_16.to_vec(),
        )
    }

    pub fn default_air() -> Poseidon1CircuitAirKoalaBearD1Width16 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirKoalaBearD1Width16::new(full, partial)
    }

    pub fn default_air_with_preprocessed(
        preprocessed: Vec<KoalaBear>,
        min_height: usize,
    ) -> Poseidon1CircuitAirKoalaBearD1Width16 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirKoalaBearD1Width16::new_with_preprocessed(full, partial, preprocessed)
            .with_min_height(min_height)
    }

    pub fn default_air_with_preprocessed_witness_bus5(
        preprocessed: Vec<KoalaBear>,
        min_height: usize,
    ) -> Poseidon1CircuitAirKoalaBearD1Width16WitnessBus5 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirKoalaBearD1Width16WitnessBus5::new_with_preprocessed(
            full,
            partial,
            preprocessed,
        )
        .with_min_height(min_height)
    }
}

/// `x_0 … x_23` of the Cauchy matrix `M[i][j] = 1/(x_i + y_j)` of the Poseidon authors'
/// reference instance for KoalaBear, `t = 24` (krado patch): the first 24 of the next 48 Grain
/// draws of their script `generate_params_poseidon.sage` (hadeshash `053a1390`) for
/// `1 0 31 24 3 128 0x7f000001` after the 744 accepted round constants (rejection sampling of
/// the constants consumes extra draws), reduced mod `p`.
pub const KOALABEAR_POSEIDON1_CAUCHY_XS_24: [u32; 24] = [
    201940430, 1185513296, 2056249852, 1425962677, 353031820, 79766412, 1786923764, 435330083,
    1636302796, 213916987, 1626522934, 400390028, 729679214, 1917006804, 1693460055, 1712262485,
    551236290, 58553662, 880015241, 581699362, 1175584320, 977609441, 2093171280, 851080255,
];

/// `y_0 … y_23` of the Cauchy matrix: the last 24 of those 48 draws (krado patch).
pub const KOALABEAR_POSEIDON1_CAUCHY_YS_24: [u32; 24] = [
    1051220150, 1846258739, 861632703, 374475603, 154948645, 113235285, 266813271, 2020431544,
    391455848, 732776656, 1492139243, 121720079, 466655228, 2119033285, 502190469, 912029410,
    1412333494, 100650114, 1550451837, 996199205, 481720574, 1285495474, 1788131488, 1727409113,
];

/// The dense Cauchy MDS matrix `M[i][j] = 1/(x_i + y_j)` of [`KoalaBearD1Width24`] (row-major;
/// krado patch). Every `x_i + y_j` is non-zero (the authors' script checks it, and so does the
/// test `koala_bear_d1_w24_matrix_is_the_cauchy_matrix`); an impossible zero maps to zero.
pub fn koalabear_poseidon1_cauchy_mds_24() -> [[KoalaBear; 24]; 24] {
    core::array::from_fn(|i| {
        core::array::from_fn(|j| {
            (KoalaBear::new(KOALABEAR_POSEIDON1_CAUCHY_XS_24[i])
                + KoalaBear::new(KOALABEAR_POSEIDON1_CAUCHY_YS_24[j]))
            .try_inverse()
            .unwrap_or(KoalaBear::ZERO)
        })
    })
}

/// Build the AIR round constants from raw Poseidon1 parameters with a dense (not necessarily
/// circulant) MDS matrix (krado patch): the same transformations as
/// `Poseidon1Constants::to_optimized`, which expands a circulant first column instead.
fn optimized_constants_dense<F: PrimeField, const W: usize>(
    half_full_rounds: usize,
    partial_rounds: usize,
    mds: [[F; W]; W],
    round_constants: &[[F; W]],
) -> OptimizedConstants<F, W> {
    let initial = round_constants[..half_full_rounds].to_vec();
    let partial_rc = &round_constants[half_full_rounds..half_full_rounds + partial_rounds];
    let terminal = round_constants[half_full_rounds + partial_rounds..].to_vec();
    let (first_round_constants, opt_partial_rc, m_i, v, sparse_first_row) =
        p3_poseidon1::utils::compute_optimized_constants::<F, W>(&mds, partial_rounds, partial_rc);
    let (textbook_scalar_constants, textbook_residual) =
        p3_poseidon1::utils::forward_constant_substitution::<F, W>(&mds, partial_rc);
    (
        FullRoundConstants {
            initial,
            terminal,
            dense_mds: mds,
        },
        PartialRoundConstants {
            first_round_constants,
            m_i,
            sparse_first_row,
            v,
            round_constants: opt_partial_rc,
            textbook_scalar_constants,
            textbook_residual,
        },
    )
}

/// KoalaBear, base-field (`D=1`) lanes, 24-element state (krado patch): the Poseidon authors'
/// reference instance for KoalaBear, `t = 24`, `x^3`, `R_F = 8`, `R_P = 23`, the Grain round
/// constants (equal to `KOALABEAR_POSEIDON1_RC_24`) and the Grain Cauchy MDS matrix
/// ([`koalabear_poseidon1_cauchy_mds_24`]). Plonky3's width-24 circulant is not used: it is not
/// MDS over KoalaBear.
///
/// Binary Merkle shape: `WIDTH_EXT = 24`, `RATE_EXT = CAPACITY_EXT = 12` (12-element digests).
pub struct KoalaBearD1Width24;

impl Poseidon1Params for KoalaBearD1Width24 {
    type BaseField = KoalaBear;
    const D: usize = 1;
    const WIDTH: usize = 24;
    const WIDTH_EXT: usize = 24;
    const RATE_EXT: usize = 12;
    const CAPACITY_EXT: usize = 12;
    const SBOX_DEGREE: u64 = 3;
    const SBOX_REGISTERS: usize = 0;
    const HALF_FULL_ROUNDS: usize = 4;
    const PARTIAL_ROUNDS: usize = 23;
}

impl KoalaBearD1Width24 {
    pub fn round_constants() -> OptimizedConstants<KoalaBear, 24> {
        optimized_constants_dense(
            KOALABEAR_POSEIDON_HALF_FULL_ROUNDS,
            KOALABEAR_POSEIDON_PARTIAL_ROUNDS_24,
            koalabear_poseidon1_cauchy_mds_24(),
            &KOALABEAR_POSEIDON1_RC_24,
        )
    }

    pub fn default_air() -> Poseidon1CircuitAirKoalaBearD1Width24 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirKoalaBearD1Width24::new(full, partial)
    }

    pub fn default_air_with_preprocessed(
        preprocessed: Vec<KoalaBear>,
        min_height: usize,
    ) -> Poseidon1CircuitAirKoalaBearD1Width24 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirKoalaBearD1Width24::new_with_preprocessed(full, partial, preprocessed)
            .with_min_height(min_height)
    }

    pub fn default_air_with_preprocessed_witness_bus5(
        preprocessed: Vec<KoalaBear>,
        min_height: usize,
    ) -> Poseidon1CircuitAirKoalaBearD1Width24WitnessBus5 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirKoalaBearD1Width24WitnessBus5::new_with_preprocessed(
            full,
            partial,
            preprocessed,
        )
        .with_min_height(min_height)
    }

    /// The table with witness-bus keys padded to degree 16 (krado patch: KoalaBear `X^16 - 3`).
    pub fn default_air_with_preprocessed_witness_bus16(
        preprocessed: Vec<KoalaBear>,
        min_height: usize,
    ) -> Poseidon1CircuitAirKoalaBearD1Width24WitnessBus16 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirKoalaBearD1Width24WitnessBus16::new_with_preprocessed(
            full,
            partial,
            preprocessed,
        )
        .with_min_height(min_height)
    }
}

/// KoalaBear, quartic extension, 16-element state.
pub struct KoalaBearD4Width16;

impl Poseidon1Params for KoalaBearD4Width16 {
    type BaseField = KoalaBear;
    const D: usize = 4;
    const WIDTH: usize = 16;
    const WIDTH_EXT: usize = 4;
    const RATE_EXT: usize = 2;
    const CAPACITY_EXT: usize = 2;
    const SBOX_DEGREE: u64 = 3;
    const SBOX_REGISTERS: usize = 0;
    const HALF_FULL_ROUNDS: usize = 4;
    const PARTIAL_ROUNDS: usize = 20;
}

impl KoalaBearD4Width16 {
    pub fn round_constants() -> OptimizedConstants<KoalaBear, 16> {
        optimized_constants(
            KOALABEAR_POSEIDON_HALF_FULL_ROUNDS,
            KOALABEAR_POSEIDON_PARTIAL_ROUNDS_16,
            MDSKoalaBearData::MATRIX_CIRC_MDS_16_COL,
            KOALABEAR_POSEIDON1_RC_16.to_vec(),
        )
    }

    pub fn default_air() -> Poseidon1CircuitAirKoalaBearD4Width16 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirKoalaBearD4Width16::new(full, partial)
    }

    pub fn default_air_with_preprocessed(
        preprocessed: Vec<KoalaBear>,
        min_height: usize,
    ) -> Poseidon1CircuitAirKoalaBearD4Width16 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirKoalaBearD4Width16::new_with_preprocessed(full, partial, preprocessed)
            .with_min_height(min_height)
    }
}

/// KoalaBear, quartic extension, 24-element state.
pub struct KoalaBearD4Width24;

impl Poseidon1Params for KoalaBearD4Width24 {
    type BaseField = KoalaBear;
    const D: usize = 4;
    const WIDTH: usize = 24;
    const WIDTH_EXT: usize = 6;
    const RATE_EXT: usize = 4;
    const CAPACITY_EXT: usize = 2;
    const SBOX_DEGREE: u64 = 3;
    const SBOX_REGISTERS: usize = 0;
    const HALF_FULL_ROUNDS: usize = 4;
    const PARTIAL_ROUNDS: usize = 23;
}

impl KoalaBearD4Width24 {
    pub fn round_constants() -> OptimizedConstants<KoalaBear, 24> {
        optimized_constants(
            KOALABEAR_POSEIDON_HALF_FULL_ROUNDS,
            KOALABEAR_POSEIDON_PARTIAL_ROUNDS_24,
            MDSKoalaBearData::MATRIX_CIRC_MDS_24_COL,
            KOALABEAR_POSEIDON1_RC_24.to_vec(),
        )
    }

    pub fn default_air() -> Poseidon1CircuitAirKoalaBearD4Width24 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirKoalaBearD4Width24::new(full, partial)
    }

    pub fn default_air_with_preprocessed(
        preprocessed: Vec<KoalaBear>,
        min_height: usize,
    ) -> Poseidon1CircuitAirKoalaBearD4Width24 {
        let (full, partial) = Self::round_constants();
        Poseidon1CircuitAirKoalaBearD4Width24::new_with_preprocessed(full, partial, preprocessed)
            .with_min_height(min_height)
    }
}

/// BabyBear Poseidon1 circuit AIR with `D=1` and 16-element state.
pub type Poseidon1CircuitAirBabyBearD1Width16 = Poseidon1CircuitAir<
    BabyBear,
    { BabyBearD1Width16::D },
    { BabyBearD1Width16::WIDTH },
    { BabyBearD1Width16::WIDTH_EXT },
    { BabyBearD1Width16::RATE_EXT },
    { BabyBearD1Width16::CAPACITY_EXT },
    { BabyBearD1Width16::SBOX_DEGREE },
    { BabyBearD1Width16::SBOX_REGISTERS },
    { BabyBearD1Width16::HALF_FULL_ROUNDS },
    { BabyBearD1Width16::PARTIAL_ROUNDS },
    { BabyBearD1Width16::D },
>;

/// [`BabyBearD1Width16`] with witness-bus keys padded to quintic width.
pub type Poseidon1CircuitAirBabyBearD1Width16WitnessBus5 = Poseidon1CircuitAir<
    BabyBear,
    { BabyBearD1Width16::D },
    { BabyBearD1Width16::WIDTH },
    { BabyBearD1Width16::WIDTH_EXT },
    { BabyBearD1Width16::RATE_EXT },
    { BabyBearD1Width16::CAPACITY_EXT },
    { BabyBearD1Width16::SBOX_DEGREE },
    { BabyBearD1Width16::SBOX_REGISTERS },
    { BabyBearD1Width16::HALF_FULL_ROUNDS },
    { BabyBearD1Width16::PARTIAL_ROUNDS },
    5,
>;

/// BabyBear Poseidon1 circuit AIR with quartic extension and 16-element state.
pub type Poseidon1CircuitAirBabyBearD4Width16 = Poseidon1CircuitAir<
    BabyBear,
    { BabyBearD4Width16::D },
    { BabyBearD4Width16::WIDTH },
    { BabyBearD4Width16::WIDTH_EXT },
    { BabyBearD4Width16::RATE_EXT },
    { BabyBearD4Width16::CAPACITY_EXT },
    { BabyBearD4Width16::SBOX_DEGREE },
    { BabyBearD4Width16::SBOX_REGISTERS },
    { BabyBearD4Width16::HALF_FULL_ROUNDS },
    { BabyBearD4Width16::PARTIAL_ROUNDS },
    { BabyBearD4Width16::D },
>;

/// BabyBear Poseidon1 circuit AIR with quartic extension and 24-element state.
pub type Poseidon1CircuitAirBabyBearD4Width24 = Poseidon1CircuitAir<
    BabyBear,
    { BabyBearD4Width24::D },
    { BabyBearD4Width24::WIDTH },
    { BabyBearD4Width24::WIDTH_EXT },
    { BabyBearD4Width24::RATE_EXT },
    { BabyBearD4Width24::CAPACITY_EXT },
    { BabyBearD4Width24::SBOX_DEGREE },
    { BabyBearD4Width24::SBOX_REGISTERS },
    { BabyBearD4Width24::HALF_FULL_ROUNDS },
    { BabyBearD4Width24::PARTIAL_ROUNDS },
    { BabyBearD4Width24::D },
>;

/// KoalaBear Poseidon1 circuit AIR with `D=1` and 16-element state.
pub type Poseidon1CircuitAirKoalaBearD1Width16 = Poseidon1CircuitAir<
    KoalaBear,
    { KoalaBearD1Width16::D },
    { KoalaBearD1Width16::WIDTH },
    { KoalaBearD1Width16::WIDTH_EXT },
    { KoalaBearD1Width16::RATE_EXT },
    { KoalaBearD1Width16::CAPACITY_EXT },
    { KoalaBearD1Width16::SBOX_DEGREE },
    { KoalaBearD1Width16::SBOX_REGISTERS },
    { KoalaBearD1Width16::HALF_FULL_ROUNDS },
    { KoalaBearD1Width16::PARTIAL_ROUNDS },
    { KoalaBearD1Width16::D },
>;

/// [`KoalaBearD1Width16`] with witness-bus keys padded to quintic width.
pub type Poseidon1CircuitAirKoalaBearD1Width16WitnessBus5 = Poseidon1CircuitAir<
    KoalaBear,
    { KoalaBearD1Width16::D },
    { KoalaBearD1Width16::WIDTH },
    { KoalaBearD1Width16::WIDTH_EXT },
    { KoalaBearD1Width16::RATE_EXT },
    { KoalaBearD1Width16::CAPACITY_EXT },
    { KoalaBearD1Width16::SBOX_DEGREE },
    { KoalaBearD1Width16::SBOX_REGISTERS },
    { KoalaBearD1Width16::HALF_FULL_ROUNDS },
    { KoalaBearD1Width16::PARTIAL_ROUNDS },
    5,
>;

/// KoalaBear Poseidon1 circuit AIR with `D=1` and 24-element state (krado patch, binary Merkle).
pub type Poseidon1CircuitAirKoalaBearD1Width24 = Poseidon1CircuitAir<
    KoalaBear,
    { KoalaBearD1Width24::D },
    { KoalaBearD1Width24::WIDTH },
    { KoalaBearD1Width24::WIDTH_EXT },
    { KoalaBearD1Width24::RATE_EXT },
    { KoalaBearD1Width24::CAPACITY_EXT },
    { KoalaBearD1Width24::SBOX_DEGREE },
    { KoalaBearD1Width24::SBOX_REGISTERS },
    { KoalaBearD1Width24::HALF_FULL_ROUNDS },
    { KoalaBearD1Width24::PARTIAL_ROUNDS },
    { KoalaBearD1Width24::D },
>;

/// [`KoalaBearD1Width24`] with witness-bus keys padded to quintic width (krado patch).
pub type Poseidon1CircuitAirKoalaBearD1Width24WitnessBus5 = Poseidon1CircuitAir<
    KoalaBear,
    { KoalaBearD1Width24::D },
    { KoalaBearD1Width24::WIDTH },
    { KoalaBearD1Width24::WIDTH_EXT },
    { KoalaBearD1Width24::RATE_EXT },
    { KoalaBearD1Width24::CAPACITY_EXT },
    { KoalaBearD1Width24::SBOX_DEGREE },
    { KoalaBearD1Width24::SBOX_REGISTERS },
    { KoalaBearD1Width24::HALF_FULL_ROUNDS },
    { KoalaBearD1Width24::PARTIAL_ROUNDS },
    5,
>;

/// [`KoalaBearD1Width24`] with witness-bus keys padded to degree-16 width (krado patch: the
/// KoalaBear extension `X^16 - 3` of the Q128 profile).
pub type Poseidon1CircuitAirKoalaBearD1Width24WitnessBus16 = Poseidon1CircuitAir<
    KoalaBear,
    { KoalaBearD1Width24::D },
    { KoalaBearD1Width24::WIDTH },
    { KoalaBearD1Width24::WIDTH_EXT },
    { KoalaBearD1Width24::RATE_EXT },
    { KoalaBearD1Width24::CAPACITY_EXT },
    { KoalaBearD1Width24::SBOX_DEGREE },
    { KoalaBearD1Width24::SBOX_REGISTERS },
    { KoalaBearD1Width24::HALF_FULL_ROUNDS },
    { KoalaBearD1Width24::PARTIAL_ROUNDS },
    16,
>;

/// KoalaBear Poseidon1 circuit AIR with quartic extension and 16-element state.
pub type Poseidon1CircuitAirKoalaBearD4Width16 = Poseidon1CircuitAir<
    KoalaBear,
    { KoalaBearD4Width16::D },
    { KoalaBearD4Width16::WIDTH },
    { KoalaBearD4Width16::WIDTH_EXT },
    { KoalaBearD4Width16::RATE_EXT },
    { KoalaBearD4Width16::CAPACITY_EXT },
    { KoalaBearD4Width16::SBOX_DEGREE },
    { KoalaBearD4Width16::SBOX_REGISTERS },
    { KoalaBearD4Width16::HALF_FULL_ROUNDS },
    { KoalaBearD4Width16::PARTIAL_ROUNDS },
    { KoalaBearD4Width16::D },
>;

/// KoalaBear Poseidon1 circuit AIR with quartic extension and 24-element state.
pub type Poseidon1CircuitAirKoalaBearD4Width24 = Poseidon1CircuitAir<
    KoalaBear,
    { KoalaBearD4Width24::D },
    { KoalaBearD4Width24::WIDTH },
    { KoalaBearD4Width24::WIDTH_EXT },
    { KoalaBearD4Width24::RATE_EXT },
    { KoalaBearD4Width24::CAPACITY_EXT },
    { KoalaBearD4Width24::SBOX_DEGREE },
    { KoalaBearD4Width24::SBOX_REGISTERS },
    { KoalaBearD4Width24::HALF_FULL_ROUNDS },
    { KoalaBearD4Width24::PARTIAL_ROUNDS },
    { KoalaBearD4Width24::D },
>;

/// Goldilocks, quadratic extension, 8-element state.
pub struct GoldilocksD2Width8;

impl Poseidon1Params for GoldilocksD2Width8 {
    type BaseField = Goldilocks;
    const D: usize = 2;
    const WIDTH: usize = 8;
    const WIDTH_EXT: usize = 4;
    const RATE_EXT: usize = 2;
    const CAPACITY_EXT: usize = 2;
    const SBOX_DEGREE: u64 = 7;
    const SBOX_REGISTERS: usize = 1;
    const HALF_FULL_ROUNDS: usize = 4;
    const PARTIAL_ROUNDS: usize = 22;
}

/// Goldilocks Poseidon1 circuit AIR with quadratic extension and 8-element state.
pub type Poseidon1CircuitAirGoldilocksD2Width8 = Poseidon1CircuitAir<
    Goldilocks,
    { GoldilocksD2Width8::D },
    { GoldilocksD2Width8::WIDTH },
    { GoldilocksD2Width8::WIDTH_EXT },
    { GoldilocksD2Width8::RATE_EXT },
    { GoldilocksD2Width8::CAPACITY_EXT },
    { GoldilocksD2Width8::SBOX_DEGREE },
    { GoldilocksD2Width8::SBOX_REGISTERS },
    { GoldilocksD2Width8::HALF_FULL_ROUNDS },
    { GoldilocksD2Width8::PARTIAL_ROUNDS },
    { GoldilocksD2Width8::D },
>;

/// Round constants for the Goldilocks width-8 configuration.
pub fn goldilocks_d2_width8_round_constants() -> OptimizedConstants<Goldilocks, 8> {
    optimized_constants(
        GOLDILOCKS_POSEIDON_HALF_FULL_ROUNDS,
        GOLDILOCKS_POSEIDON_PARTIAL_ROUNDS_8,
        MATRIX_CIRC_MDS_8_COL,
        GOLDILOCKS_POSEIDON1_RC_8.to_vec(),
    )
}

/// Goldilocks width-8 AIR with an empty preprocessed trace.
pub fn goldilocks_d2_width8_default_air() -> Poseidon1CircuitAirGoldilocksD2Width8 {
    let (full, partial) = goldilocks_d2_width8_round_constants();
    Poseidon1CircuitAirGoldilocksD2Width8::new(full, partial)
}

/// Goldilocks width-8 AIR with pre-populated preprocessed data.
pub fn goldilocks_d2_width8_default_air_with_preprocessed(
    preprocessed: Vec<Goldilocks>,
    min_height: usize,
) -> Poseidon1CircuitAirGoldilocksD2Width8 {
    let (full, partial) = goldilocks_d2_width8_round_constants();
    Poseidon1CircuitAirGoldilocksD2Width8::new_with_preprocessed(full, partial, preprocessed)
        .with_min_height(min_height)
}

// Pin the circuit-vs-permutation column split for every supported permutation
// shape. The `D` variants of a given width share the permutation layout, so one
// instantiation per distinct shape covers the `D=1`/`D=4` aliases too.
const _: () = assert_circuit_cols_split::<
    { BabyBearD4Width16::WIDTH },
    { BabyBearD4Width16::SBOX_DEGREE },
    { BabyBearD4Width16::SBOX_REGISTERS },
    { BabyBearD4Width16::HALF_FULL_ROUNDS },
    { BabyBearD4Width16::PARTIAL_ROUNDS },
>();
const _: () = assert_circuit_cols_split::<
    { BabyBearD4Width24::WIDTH },
    { BabyBearD4Width24::SBOX_DEGREE },
    { BabyBearD4Width24::SBOX_REGISTERS },
    { BabyBearD4Width24::HALF_FULL_ROUNDS },
    { BabyBearD4Width24::PARTIAL_ROUNDS },
>();
const _: () = assert_circuit_cols_split::<
    { KoalaBearD4Width16::WIDTH },
    { KoalaBearD4Width16::SBOX_DEGREE },
    { KoalaBearD4Width16::SBOX_REGISTERS },
    { KoalaBearD4Width16::HALF_FULL_ROUNDS },
    { KoalaBearD4Width16::PARTIAL_ROUNDS },
>();
const _: () = assert_circuit_cols_split::<
    { KoalaBearD4Width24::WIDTH },
    { KoalaBearD4Width24::SBOX_DEGREE },
    { KoalaBearD4Width24::SBOX_REGISTERS },
    { KoalaBearD4Width24::HALF_FULL_ROUNDS },
    { KoalaBearD4Width24::PARTIAL_ROUNDS },
>();
const _: () = assert_circuit_cols_split::<
    { GoldilocksD2Width8::WIDTH },
    { GoldilocksD2Width8::SBOX_DEGREE },
    { GoldilocksD2Width8::SBOX_REGISTERS },
    { GoldilocksD2Width8::HALF_FULL_ROUNDS },
    { GoldilocksD2Width8::PARTIAL_ROUNDS },
>();
