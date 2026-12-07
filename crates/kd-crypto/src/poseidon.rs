//! The in-circuit hash: one width-24 Poseidon (Poseidon1) permutation over KoalaBear (spec 01
//! §1.2, D19, D36, D191) and the constructions built on it: `Sponge12` (Plonky3's padding-free
//! overwrite sponge, D46), the protocol hash `H` (a domain- and length-bound `Sponge12`, D64,
//! [`sponge`]) and `H2` (the note tree's 2-to-1 compression).
//!
//! # Field
//!
//! `F = GF(p)`, `p = 2^31 − 2^24 + 1 = 2 130 706 433` (KoalaBear). [`Fe`] is a canonical
//! element (`u32 < p`); arithmetic is delegated to Plonky3's `p3-koala-bear` field type.
//!
//! # Permutation `π` (the Poseidon authors' reference instance for KoalaBear, `t = 24`, D191)
//!
//! The original Poseidon (Grassi et al., USENIX Security 2021, ePrint 2019/458) with the
//! parameters that the authors' script `generate_params_poseidon.sage` (reference repository
//! `extgit.iaik.tugraz.at/krypto/hadeshash`, commit `053a1390`) produces for
//! `1 0 31 24 3 128 0x7f000001`: width `t = 24`, S-box `x ↦ x^3`, `R_F = 8` full rounds
//! (4 initial + 4 terminal) and `R_P = 23` partial rounds (the script's round-number rule with
//! its margins), 31 × 24 round constants `C` and the **Cauchy matrix**
//! `M[i][j] = 1/(x_i + y_j)` from the script's Grain LFSR (`field_type = 1, α = 3, n = 31,
//! t = 24, R_F = 8, R_P = 23`; the constants first, then `x_0 … x_23, y_0 … y_23` reduced mod
//! `p`, accepted by the script's Algorithms 1–3 at the first draw). The round constants are the
//! same Grain output Plonky3 ships as `KOALABEAR_POSEIDON1_RC_24`; Plonky3's own width-24 matrix
//! (a circulant designed for BabyBear) is **not** used: it is not MDS over KoalaBear
//! (`docs/reviews/poseidon1-mds-provenance.md`). The parameter file is reproduced byte for byte
//! by `refimpl/poseidon_params/generate_params_poseidon.py`.
//!
//! With state `x = (x_0 … x_23)`:
//!
//! ```text
//! for r in 0..4:    x_i ← (x_i + C[r][i])^3  ∀i;          x ← M · x     initial full rounds
//! for r in 4..27:   x_i ← x_i + C[r][i]  ∀i;  x_0 ← x_0^3;  x ← M · x     partial rounds
//! for r in 27..31:  x_i ← (x_i + C[r][i])^3  ∀i;          x ← M · x     terminal full rounds
//! ```
//!
//! There is no linear layer before the first round; `M` is dense and used in every round. The
//! evaluation is Plonky3's (`p3-poseidon1` 0.9.0-rc.2): its generic full-round layer with `M`
//! as the matrix and its generic partial-round layer, which evaluates the partial rounds through
//! the equivalent sparse factorisation of the Poseidon paper's Appendix B (constants from
//! `p3_poseidon1::utils`). Only the composition of the two layers is ours ([`Permutation24`]),
//! because Plonky3's `Poseidon1` type accepts only circulant matrices. The textbook form above
//! is normative (`tests::documented_structure_reproduces_permutation`).
//!
//! The constants as canonical integers are available from [`params`] and exported to
//! `tests/vectors/poseidon1_koalabear_w24_constants.json` for independent implementations.
//!
//! # Constructions (spec 01 §1.2, normative)
//!
//! * `f(x) = first13(π(x) + x)` on 24 elements ([`compress`]): the tree compression with
//!   feed-forward (D371).
//! * `node(a, b) = f(f(a ‖ b[0..11]) ‖ b[11..13] ‖ [DS_NODE] ‖ 0^8)` ([`node`]): the MD2 node
//!   of the note and nullifier trees over two 13-element wide digests (two permutations, fixed
//!   length; D371, `[RISK]`: project-specific, needs external review, 08 §8.6 Q19).
//! * nullifier-tree leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` ([`nf_leaf`], one permutation).
//! * `Sponge11(x)` (D368): `RateSqueezeSponge<π, 24, 11, 13>` of `kd_circuit::q128` — rate 11,
//!   capacity 13, **overwrite** absorption, no padding, zero initial state. The input is
//!   consumed in chunks of 11: each element *overwrites* `state[i]`; after a full chunk `π` is
//!   applied. A final partial chunk overwrites only its first positions (the rest of
//!   `state[0..11]` keeps its previous values) and is then permuted. If the input ends exactly
//!   at a chunk boundary no extra permutation is applied. Output of width `w ≤ 11`:
//!   `state[0..w]`; of width 13: `state[0..11]`, then one more `π` and `state[0..2]` (the
//!   textbook squeeze, never more than the rate from one permutation output).
//! * `H(ds, x) = Sponge11_w([ds, len(x)] ‖ x)` ([`sponge`]): the domain constant and the input
//!   length are the first two absorbed elements; `w ∈ {9, 13}` is the output width of `ds`
//!   (digest; wide digest and proof digest). At least one permutation is applied.
//! * `Sponge12(x)`: Plonky3's `PaddingFreeSponge<π, 24, 12, 12>` ([`sponge12`]); since D368 no
//!   protocol hash uses it (the V1 benchmark configuration's leaf hash).

use std::fmt;
use std::ops::{Add, AddAssign, Mul, Neg, Sub};
use std::sync::OnceLock;

use p3_field::{Algebra, Field, InjectiveMonomial};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{KOALABEAR_POSEIDON1_RC_24, KoalaBear};
use p3_poseidon1::{
    FullRoundConstants, FullRoundLayer, FullRoundLayerConstructor, PartialRoundConstants,
    PartialRoundLayer, PartialRoundLayerConstructor, Poseidon1ExternalLayerGeneric,
    Poseidon1InternalLayerGeneric, mds_multiply,
};
use p3_symmetric::Permutation;
use thiserror::Error;

use crate::encoding;

/// Field modulus `p` (KoalaBear).
pub const P: u32 = encoding::KOALABEAR_P;
const _: () = assert!(P == <KoalaBear as PrimeField32>::ORDER_U32);

/// Permutation width `t`.
pub const WIDTH: usize = 24;
/// Sponge rate of `H` (`Sponge11`, D368).
pub const RATE: usize = 11;
/// Sponge capacity.
pub const CAPACITY: usize = WIDTH - RATE;
/// Largest input length of `H` plus one (`len(x) < 2^24`, spec 01 §1.2).
pub const MAX_INPUT_LEN: usize = 1 << 24;
/// Elements of a digest (9: Grover preimage ≈ 2^139, D337).
pub const DIGEST_LEN: usize = 9;
/// Elements of a wide digest (13: BHT collision ≈ 2^134.3, D369).
pub const WIDE_LEN: usize = 13;
/// Bytes of a digest.
pub const DIGEST_BYTES: usize = 4 * DIGEST_LEN;
/// Bytes of a wide digest.
pub const WIDE_BYTES: usize = 4 * WIDE_LEN;
/// Elements of a proof digest (13: BHT collision ≈ 2^134.3, D370).
pub const PROOF_DIGEST_LEN: usize = 13;
/// Bytes of a proof digest.
pub const PROOF_DIGEST_BYTES: usize = 4 * PROOF_DIGEST_LEN;
/// Rate of `Sponge12` (its capacity is `WIDTH − SPONGE12_RATE = 12`; V1 benchmark hash only).
pub const SPONGE12_RATE: usize = 12;
/// Output elements of `Sponge12`.
pub const SPONGE12_OUT: usize = 12;
/// Elements of the first `f` block of [`node`] taken from the right child (`24 − 13`).
pub const NODE_SPLIT: usize = WIDTH - WIDE_LEN;
/// S-box degree `α`.
pub const SBOX_DEGREE: u64 = 3;
/// Full rounds `R_F` (half of them before, half after the partial rounds).
pub const FULL_ROUNDS: usize = 8;
/// Partial rounds `R_P`.
pub const PARTIAL_ROUNDS: usize = 23;

const _: () = assert!(SBOX_DEGREE == p3_koala_bear::KOALABEAR_S_BOX_DEGREE);
const _: () = assert!(RATE + CAPACITY == WIDTH && CAPACITY == 13 && WIDE_LEN == CAPACITY);
const _: () = assert!(PROOF_DIGEST_LEN == WIDE_LEN && PROOF_DIGEST_LEN <= 2 * RATE);
const _: () = assert!(SPONGE12_RATE < WIDTH && NODE_SPLIT == 11);
// The second `f` block of `node`: `h1 (13) ‖ b[11..13] (2) ‖ [DS_NODE] ‖ 0^8`.
const _: () = assert!(WIDE_LEN + (WIDE_LEN - NODE_SPLIT) + 1 + 8 == WIDTH);
// The nullifier-tree leaf: `v (9) ‖ [DS_NFLEAF] ‖ u (9) ‖ 0^5`.
const _: () = assert!(2 * DIGEST_LEN + 1 + 5 == WIDTH);

/// `ak = H(DS_AK, sk)`.
pub const DS_AK: u32 = 1;
/// `nk = H(DS_NK, sk)`.
pub const DS_NK: u32 = 2;
/// Owner key `ok`.
pub const DS_OK: u32 = 3;
/// Payment destination `pd`.
pub const DS_PD: u32 = 4;
/// Note commitment `cm` (wide).
pub const DS_CM: u32 = 5;
/// Nullifier `nf`.
pub const DS_NF: u32 = 6;
/// Output `rho`.
pub const DS_RHO: u32 = 7;
/// Coinbase `rho`.
pub const DS_CBRHO: u32 = 8;
/// Coinbase `rcm`.
pub const DS_CBRCM: u32 = 9;
/// Transaction statement hash `s_i` (proof digest, 04 §4.5).
pub const DS_STMT: u32 = 16;
/// Epoch statement root `S_E'` (proof digest, 04 §4.5).
pub const DS_STMTROOT: u32 = 17;
/// Statement-tree node (proof digest, 04 §4.5, D64).
pub const DS_STMTNODE: u32 = 18;
/// State root `R_h` (proof digest, 05 §5.3; D65).
pub const DS_STATE: u32 = 19;
/// Nullifier-tree leaf tag: an element of the `H2` input of a leaf, not an `H` domain
/// (05 §5.3; D69).
pub const DS_NFLEAF: u32 = 20;
/// Coinbase-maturity queue digest `q_j` (proof digest, 05 §5.3; D68).
pub const DS_CBQ: u32 = 21;
/// Header record `rec_h` (proof digest, 04 §4.5.1; D70).
pub const DS_PREC: u32 = 22;
/// Header accumulator `A_E` (proof digest, 04 §4.5.1; D70).
pub const DS_HIST: u32 = 23;
/// Payee-list digest `Y` (proof digest, 04 §4.5.7; D76, D77).
pub const DS_PAYEE: u32 = 24;
/// In-circuit challenges of the payee-list multiset check (proof digest, 04 §4.5.7; D77).
pub const DS_PAYEE_CH: u32 = 25;
/// Coinbase-queue chaining step `q ← S12(DS_CBQSTEP, q ‖ cm_k)` (proof digest, 05 §5.3).
pub const DS_CBQSTEP: u32 = 26;
/// Node of the coinbase-queue tree `cbq_root` (proof digest, 05 §5.3).
pub const DS_CBQNODE: u32 = 27;
/// Node of the header-record tree `P_E` (proof digest, 04 §4.5.1).
pub const DS_PRECNODE: u32 = 28;
/// Running-state digest `D(ρ)` of the transition relations (proof digest, 04 §4.5.3; D82).
pub const DS_RUNSTATE: u32 = 29;
/// In-circuit pin of the root-commitment list of the chain relations `B`, `C` (proof digest,
/// 04 §4.5.4; D89).
pub const DS_ROOTKEYS: u32 = 31;
/// Note-tree and nullifier-tree node: element 15 of the second `f` block of [`node`]
/// (MD2, D371; an element of the `f` input, not an `H` domain).
pub const DS_NODE: u32 = 33;
// 30 was `DS_REGLEAF`, the registry-tree leaf (D105); retired with the registry (D132) and
// never reused (01 §1.2).
// 40-45 were the authorization-signature domains (`DS_SIGMSG`, `DS_WCHAIN`, `DS_WLEAF`,
// `DS_XNODE`, `DS_AUTH`, `DS_WSK`); retired with owner type 1 (D390) and never reused.

/// Errors of this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PoseidonError {
    /// A value is not a canonical field element (`≥ p`).
    #[error("non-canonical field element at index {index}")]
    NonCanonical {
        /// Element index within the input.
        index: usize,
    },
    /// A byte string has the wrong length.
    #[error("expected {expected} bytes, got {actual}")]
    WrongLength {
        /// Expected length.
        expected: usize,
        /// Actual length.
        actual: usize,
    },
    /// `H` output width other than 9 or 13.
    #[error("invalid sponge output width {0} (must be 9 or 13)")]
    InvalidOutputLength(usize),
    /// The domain-separation constant is not a field element.
    #[error("invalid domain-separation constant {0}")]
    InvalidDomain(u32),
    /// The input is too long (`len(x) ≥ 2^24`, spec 01 §1.2).
    #[error("sponge input of {len} elements is too long")]
    InputTooLong {
        /// Input length.
        len: usize,
    },
}

/// A canonical element of `F` (`0 ≤ value < p`).
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fe(u32);

impl Fe {
    /// Zero.
    pub const ZERO: Self = Self(0);
    /// One.
    pub const ONE: Self = Self(1);

    /// The element `x`; fails if `x ≥ p`.
    pub const fn new(x: u32) -> Result<Self, PoseidonError> {
        if x < P {
            Ok(Self(x))
        } else {
            Err(PoseidonError::NonCanonical { index: 0 })
        }
    }

    /// `x mod p`.
    #[must_use]
    pub const fn reduce_u32(x: u32) -> Self {
        Self(x % P)
    }

    /// `x mod p`.
    #[must_use]
    #[allow(clippy::cast_possible_truncation)] // the remainder is < p < 2^32
    pub const fn reduce_u64(x: u64) -> Self {
        Self((x % P as u64) as u32)
    }

    /// The canonical value.
    #[must_use]
    pub const fn value(self) -> u32 {
        self.0
    }

    /// Canonical 4-byte little-endian encoding.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 4] {
        self.0.to_le_bytes()
    }

    /// Decodes 4 little-endian bytes; rejects non-canonical values.
    pub const fn from_le_bytes(bytes: [u8; 4]) -> Result<Self, PoseidonError> {
        Self::new(u32::from_le_bytes(bytes))
    }

    /// Multiplicative inverse (`None` for zero).
    #[must_use]
    pub fn inverse(self) -> Option<Self> {
        self.kb().try_inverse().map(Self::from_kb)
    }

    /// `self^e`.
    #[must_use]
    pub fn pow(self, e: u64) -> Self {
        Self::from_kb(self.kb().exp_u64(e))
    }

    fn kb(self) -> KoalaBear {
        KoalaBear::new(self.0)
    }

    fn from_kb(x: KoalaBear) -> Self {
        Self(x.as_canonical_u32())
    }
}

// `Fe` is a plain `u32`: zeroising writes `Fe::ZERO` (volatile, via `zeroize`), so secret
// digests (`[Fe; N]`) inside key types can be wiped on drop.
impl zeroize::DefaultIsZeroes for Fe {}

impl subtle::ConstantTimeEq for Fe {
    fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl TryFrom<u32> for Fe {
    type Error = PoseidonError;
    fn try_from(x: u32) -> Result<Self, PoseidonError> {
        Self::new(x)
    }
}

impl From<Fe> for u32 {
    fn from(x: Fe) -> Self {
        x.0
    }
}

impl fmt::Debug for Fe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fe({})", self.0)
    }
}

impl fmt::Display for Fe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl Add for Fe {
    type Output = Self;
    fn add(self, rhs: Self) -> Self {
        Self::from_kb(self.kb() + rhs.kb())
    }
}

impl AddAssign for Fe {
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl Sub for Fe {
    type Output = Self;
    fn sub(self, rhs: Self) -> Self {
        Self::from_kb(self.kb() - rhs.kb())
    }
}

impl Mul for Fe {
    type Output = Self;
    fn mul(self, rhs: Self) -> Self {
        Self::from_kb(self.kb() * rhs.kb())
    }
}

impl Neg for Fe {
    type Output = Self;
    fn neg(self) -> Self {
        Self::from_kb(-self.kb())
    }
}

/// A digest as field elements.
pub type DigestFe = [Fe; DIGEST_LEN];
/// A wide digest as field elements.
pub type WideFe = [Fe; WIDE_LEN];
/// A proof digest (`Sponge12` output) as field elements.
pub type ProofDigestFe = [Fe; PROOF_DIGEST_LEN];

/// `x_0 … x_23` of the Cauchy matrix `M[i][j] = 1/(x_i + y_j)`: the first 24 of the next 48
/// Grain draws of the authors' script after the 744 accepted round constants (rejection
/// sampling of the constants consumes extra draws), reduced mod `p`.
pub const CAUCHY_XS: [u32; WIDTH] = [
    201940430, 1185513296, 2056249852, 1425962677, 353031820, 79766412, 1786923764, 435330083,
    1636302796, 213916987, 1626522934, 400390028, 729679214, 1917006804, 1693460055, 1712262485,
    551236290, 58553662, 880015241, 581699362, 1175584320, 977609441, 2093171280, 851080255,
];
/// `y_0 … y_23` of the Cauchy matrix: the last 24 of those 48 draws.
pub const CAUCHY_YS: [u32; WIDTH] = [
    1051220150, 1846258739, 861632703, 374475603, 154948645, 113235285, 266813271, 2020431544,
    391455848, 732776656, 1492139243, 121720079, 466655228, 2119033285, 502190469, 912029410,
    1412333494, 100650114, 1550451837, 996199205, 481720574, 1285495474, 1788131488, 1727409113,
];

const _: () = assert!(KOALABEAR_POSEIDON1_RC_24.len() == FULL_ROUNDS + PARTIAL_ROUNDS);

/// The matrix `M` over `F`.
fn mds_kb() -> &'static [[KoalaBear; WIDTH]; WIDTH] {
    static M: OnceLock<[[KoalaBear; WIDTH]; WIDTH]> = OnceLock::new();
    M.get_or_init(|| {
        core::array::from_fn(|i| {
            core::array::from_fn(|j| {
                // x_i + y_j ≠ 0 for every pair (checked by the script and by
                // `tests::mds_matrix_is_the_reference_cauchy_matrix`); an impossible zero maps
                // to zero instead of panicking.
                (KoalaBear::new(CAUCHY_XS[i]) + KoalaBear::new(CAUCHY_YS[j]))
                    .try_inverse()
                    .unwrap_or(KoalaBear::ZERO)
            })
        })
    })
}

/// `M` as a permutation of `[A; 24]` for any algebra over `F` (scalar and packed): a dense
/// product (`p3_mds::util::mds_multiply`).
#[derive(Clone, Copy, Debug, Default)]
pub struct CauchyMds;

impl<A: Algebra<KoalaBear> + Sync> Permutation<[A; WIDTH]> for CauchyMds {
    fn permute_mut(&self, state: &mut [A; WIDTH]) {
        mds_multiply(state, mds_kb());
    }
}

type FullLayer = Poseidon1ExternalLayerGeneric<KoalaBear, CauchyMds, WIDTH>;
type PartialLayer = Poseidon1InternalLayerGeneric<KoalaBear, WIDTH>;

/// The permutation `π`: Plonky3's generic Poseidon1 full-round and partial-round layers for the
/// authors' reference parameters (module documentation).
#[derive(Clone)]
pub struct Permutation24 {
    full: FullLayer,
    partial: PartialLayer,
}

impl fmt::Debug for Permutation24 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Poseidon(KoalaBear, t = 24, x^3, R_F = 8, R_P = 23)")
    }
}

impl<A> Permutation<[A; WIDTH]> for Permutation24
where
    A: Algebra<KoalaBear> + InjectiveMonomial<3> + Sync,
    FullLayer: FullRoundLayer<A, WIDTH, 3>,
    PartialLayer: PartialRoundLayer<A, WIDTH, 3>,
{
    fn permute_mut(&self, state: &mut [A; WIDTH]) {
        self.full.permute_state_initial(state);
        self.partial.permute_state(state);
        self.full.permute_state_terminal(state);
    }
}

impl<A> p3_symmetric::CryptographicPermutation<[A; WIDTH]> for Permutation24
where
    A: Algebra<KoalaBear> + InjectiveMonomial<3> + Sync,
    FullLayer: FullRoundLayer<A, WIDTH, 3>,
    PartialLayer: PartialRoundLayer<A, WIDTH, 3>,
{
}

/// The constants of Plonky3's Poseidon1 layers for `π`: the full rounds (round constants and the
/// dense matrix `M`) and the partial rounds in the sparse form of the Poseidon paper's
/// Appendix B (as `p3_poseidon1::Poseidon1Constants::to_optimized`, with `M` instead of a
/// circulant). The epoch circuit's Poseidon1 table (vendored
/// `p3_poseidon1_circuit_air::KoalaBearD1Width24`) must use exactly these
/// (`kd-epoch/tests/patches.rs`); `tests::sparse_partial_rounds_equal_textbook_rounds` proves the
/// sparse form equal to the textbook rounds.
#[must_use]
pub fn layer_constants() -> (
    FullRoundConstants<KoalaBear, WIDTH>,
    PartialRoundConstants<KoalaBear, WIDTH>,
) {
    let half = FULL_ROUNDS / 2;
    let rc = KOALABEAR_POSEIDON1_RC_24;
    let m = *mds_kb();
    let partial_rc = rc[half..half + PARTIAL_ROUNDS].to_vec();
    let (first_round_constants, round_constants, m_i, v, sparse_first_row) =
        p3_poseidon1::utils::compute_optimized_constants::<KoalaBear, WIDTH>(
            &m,
            PARTIAL_ROUNDS,
            &partial_rc,
        );
    let (textbook_scalar_constants, textbook_residual) =
        p3_poseidon1::utils::forward_constant_substitution::<KoalaBear, WIDTH>(&m, &partial_rc);
    (
        FullRoundConstants {
            initial: rc[..half].to_vec(),
            terminal: rc[half + PARTIAL_ROUNDS..].to_vec(),
            dense_mds: m,
        },
        PartialRoundConstants {
            first_round_constants,
            m_i,
            sparse_first_row,
            v,
            round_constants,
            textbook_scalar_constants,
            textbook_residual,
        },
    )
}

/// A new instance of `π` (for proof-system configurations; [`permute`] uses a shared one).
#[must_use]
pub fn new_permutation() -> Permutation24 {
    let (full, partial) = layer_constants();
    Permutation24 {
        full: FullLayer::new_from_constants(full),
        partial: PartialLayer::new_from_constants(partial),
    }
}

fn permutation() -> &'static Permutation24 {
    static PERM: OnceLock<Permutation24> = OnceLock::new();
    PERM.get_or_init(new_permutation)
}

/// Applies `π` in place.
pub fn permute(state: &mut [Fe; WIDTH]) {
    let mut s = state.map(Fe::kb);
    permutation().permute_mut(&mut s);
    *state = s.map(Fe::from_kb);
}

/// Returns `π(state)`.
#[must_use]
pub fn permuted(mut state: [Fe; WIDTH]) -> [Fe; WIDTH] {
    permute(&mut state);
    state
}

/// `H(ds, input)` with `out_len ∈ {9, 13}` output elements (spec 01 §1.2, D64, D368).
///
/// `ds` may be any field element (the protocol uses the `DS_*` constants, each with one output
/// width); the input length must be `< 2^24`.
pub fn sponge(ds: u32, input: &[Fe], out_len: usize) -> Result<Vec<Fe>, PoseidonError> {
    if out_len != DIGEST_LEN && out_len != WIDE_LEN {
        return Err(PoseidonError::InvalidOutputLength(out_len));
    }
    let state = sponge_state(ds, input)?;
    Ok(squeeze::<WIDE_LEN>(state)[..out_len].to_vec())
}

/// `H(ds, input)` with a digest (9 elements) output: the first 9 rate elements.
pub fn sponge_digest(ds: u32, input: &[Fe]) -> Result<DigestFe, PoseidonError> {
    let state = sponge_state(ds, input)?;
    Ok(core::array::from_fn(|i| state[i]))
}

/// `H(ds, input)` with a wide digest (13 elements) output (absorb, then the squeeze).
pub fn sponge_wide(ds: u32, input: &[Fe]) -> Result<WideFe, PoseidonError> {
    Ok(squeeze(sponge_state(ds, input)?))
}

/// `H(ds, input)` with a proof digest (13 elements) output (absorb, then the squeeze).
pub fn sponge_proof(ds: u32, input: &[Fe]) -> Result<ProofDigestFe, PoseidonError> {
    Ok(squeeze(sponge_state(ds, input)?))
}

/// Output `N ≤ 2·RATE` elements of an absorbed state: `state[0..min(N, 11)]`, then (if
/// `N > 11`) one more `π` and `state[0..N − 11]` (D368; `RateSqueezeSponge`).
fn squeeze<const N: usize>(mut state: [Fe; WIDTH]) -> [Fe; N] {
    let mut out = [Fe::ZERO; N];
    let first = N.min(RATE);
    out[..first].copy_from_slice(&state[..first]);
    if N > RATE {
        permute(&mut state);
        out[first..].copy_from_slice(&state[..N - first]);
    }
    out
}

/// The state after absorbing `[ds, len(input)] ‖ input` at rate 11 (`Sponge11`, D368).
fn sponge_state(ds: u32, input: &[Fe]) -> Result<[Fe; WIDTH], PoseidonError> {
    let ds = Fe::new(ds).map_err(|_| PoseidonError::InvalidDomain(ds))?;
    if input.len() >= MAX_INPUT_LEN {
        return Err(PoseidonError::InputTooLong { len: input.len() });
    }
    let len = Fe::reduce_u64(input.len() as u64); // < 2^24 < p
    let mut state = [Fe::ZERO; WIDTH];
    let mut pos = 0;
    for x in [ds, len].into_iter().chain(input.iter().copied()) {
        state[pos] = x; // overwrite absorption
        pos += 1;
        if pos == RATE {
            permute(&mut state);
            pos = 0;
        }
    }
    // A partial final chunk keeps `state[pos..RATE]` and is permuted; the sequence has at least
    // two elements, so a chunk boundary at the end has already permuted.
    if pos != 0 {
        permute(&mut state);
    }
    Ok(state)
}

/// `f(x) = first13(π(x) + x)`: the tree compression with feed-forward (spec 01 §1.2, D371).
#[must_use]
pub fn compress(x: &[Fe; WIDTH]) -> WideFe {
    let out = permuted(*x);
    core::array::from_fn(|i| out[i] + x[i])
}

/// MD2 tree node `node(a, b) = f(f(a ‖ b[0..11]) ‖ b[11..13] ‖ [DS_NODE] ‖ 0^8)` (spec 01
/// §1.2, D371): note-tree and nullifier-tree nodes, two permutations.
///
/// `[RISK]`: a project-specific construction (two-block truncated feed-forward compression);
/// its collision argument (spec 01 §1.2) assumes an ideal `π` and needs external review before
/// mainnet (08 §8.6 Q19).
#[must_use]
pub fn node(a: &WideFe, b: &WideFe) -> WideFe {
    let mut x = [Fe::ZERO; WIDTH];
    x[..WIDE_LEN].copy_from_slice(a);
    x[WIDE_LEN..].copy_from_slice(&b[..NODE_SPLIT]);
    let h1 = compress(&x);
    let mut y = [Fe::ZERO; WIDTH];
    y[..WIDE_LEN].copy_from_slice(&h1);
    y[WIDE_LEN..WIDE_LEN + 2].copy_from_slice(&b[NODE_SPLIT..]);
    y[WIDE_LEN + 2] = Fe::reduce_u32(DS_NODE);
    compress(&y)
}

/// Nullifier-tree leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` over a value `v` and its successor `u`
/// (9-element digests; spec 05 §5.3, D69, D371): one permutation.
#[must_use]
pub fn nf_leaf(v: &DigestFe, u: &DigestFe) -> WideFe {
    let mut x = [Fe::ZERO; WIDTH];
    x[..DIGEST_LEN].copy_from_slice(v);
    x[DIGEST_LEN] = Fe::reduce_u32(DS_NFLEAF);
    x[DIGEST_LEN + 1..2 * DIGEST_LEN + 1].copy_from_slice(u);
    compress(&x)
}

/// `Sponge12(input)`: Plonky3's `PaddingFreeSponge<π, 24, 12, 12>` (overwrite absorption,
/// no padding; see the module documentation).
#[must_use]
pub fn sponge12(input: &[Fe]) -> [Fe; SPONGE12_OUT] {
    let mut state = [Fe::ZERO; WIDTH];
    for chunk in input.chunks(SPONGE12_RATE) {
        state[..chunk.len()].copy_from_slice(chunk);
        permute(&mut state);
    }
    core::array::from_fn(|i| state[i])
}

/// Canonical bytes of `N` elements (4 bytes little-endian each).
#[must_use]
pub fn elements_to_bytes<const N: usize>(e: &[Fe; N]) -> Vec<u8> {
    e.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// Decodes exactly `4·N` bytes into `N` canonical elements.
pub fn elements_from_bytes<const N: usize>(bytes: &[u8]) -> Result<[Fe; N], PoseidonError> {
    if bytes.len() != 4 * N {
        return Err(PoseidonError::WrongLength {
            expected: 4 * N,
            actual: bytes.len(),
        });
    }
    let mut out = [Fe::ZERO; N];
    for (index, (slot, chunk)) in out.iter_mut().zip(bytes.chunks_exact(4)).enumerate() {
        let v = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        *slot = Fe::new(v).map_err(|_| PoseidonError::NonCanonical { index })?;
    }
    Ok(out)
}

/// Digest → 36 bytes.
#[must_use]
pub fn digest_to_bytes(d: &DigestFe) -> [u8; DIGEST_BYTES] {
    let mut out = [0u8; DIGEST_BYTES];
    for (chunk, x) in out.chunks_exact_mut(4).zip(d) {
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    out
}

/// 36 bytes → digest; rejects non-canonical elements.
pub fn digest_from_bytes(bytes: &[u8; DIGEST_BYTES]) -> Result<DigestFe, PoseidonError> {
    elements_from_bytes(bytes)
}

/// Wide digest → 52 bytes.
#[must_use]
pub fn wide_to_bytes(d: &WideFe) -> [u8; WIDE_BYTES] {
    let mut out = [0u8; WIDE_BYTES];
    for (chunk, x) in out.chunks_exact_mut(4).zip(d) {
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    out
}

/// 52 bytes → wide digest; rejects non-canonical elements.
pub fn wide_from_bytes(bytes: &[u8; WIDE_BYTES]) -> Result<WideFe, PoseidonError> {
    elements_from_bytes(bytes)
}

/// Proof digest → 52 bytes.
#[must_use]
pub fn proof_digest_to_bytes(d: &ProofDigestFe) -> [u8; PROOF_DIGEST_BYTES] {
    let mut out = [0u8; PROOF_DIGEST_BYTES];
    for (chunk, x) in out.chunks_exact_mut(4).zip(d) {
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    out
}

/// 52 bytes → proof digest; rejects non-canonical elements.
pub fn proof_digest_from_bytes(
    bytes: &[u8; PROOF_DIGEST_BYTES],
) -> Result<ProofDigestFe, PoseidonError> {
    elements_from_bytes(bytes)
}

/// Converts canonical `u32` values to elements; rejects any value `≥ p`.
pub fn elements_from_u32s(values: &[u32]) -> Result<Vec<Fe>, PoseidonError> {
    values
        .iter()
        .enumerate()
        .map(|(index, &v)| Fe::new(v).map_err(|_| PoseidonError::NonCanonical { index }))
        .collect()
}

/// The parameters of `π` as canonical integers, for exports and independent implementations.
pub mod params {
    use p3_field::PrimeField32;
    use p3_koala_bear::KOALABEAR_POSEIDON1_RC_24;

    use super::{FULL_ROUNDS, PARTIAL_ROUNDS, WIDTH};

    pub use super::{CAUCHY_XS, CAUCHY_YS};

    /// Rounds in total (`R_F + R_P`).
    pub const ROUNDS: usize = FULL_ROUNDS + PARTIAL_ROUNDS;

    /// The round constants `C[r][i]`, `r < 31` in round order (4 initial full, 23 partial,
    /// 4 terminal full rounds), 24 per round.
    #[must_use]
    pub fn round_constants() -> [[u32; WIDTH]; ROUNDS] {
        KOALABEAR_POSEIDON1_RC_24.map(|r| r.map(|x| x.as_canonical_u32()))
    }

    /// The MDS matrix `M` (row-major), `M[i][j] = 1/(x_i + y_j)`.
    #[must_use]
    pub fn mds_matrix() -> [[u32; WIDTH]; WIDTH] {
        super::mds_kb().map(|r| r.map(|x| x.as_canonical_u32()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fe(x: u32) -> Fe {
        Fe::new(x).expect("canonical")
    }

    /// The reference instance's vectors, computed by the port of the authors' script and their
    /// textbook `perm` (`refimpl/poseidon_params/generate_params_poseidon.py`, which reproduces
    /// the authors' published BN254 and 64-bit width-24 parameter files and test vector).
    #[test]
    fn reference_instance_vectors() {
        let iota: [u32; 24] = core::array::from_fn(|i| u32::try_from(i).unwrap_or(0));
        let expected_iota: [u32; 24] = [
            549724345, 334395441, 375694846, 1639492058, 1656791915, 1720101398, 141236591,
            732536942, 1222874106, 1088727600, 1526489088, 1553717507, 1032217154, 1157317612,
            1339328080, 1170432498, 1351077069, 203960991, 1492927315, 531130714, 1241672349,
            1040996844, 1004538717, 1753010798,
        ];
        assert_eq!(permuted(iota.map(fe)).map(u32::from), expected_iota);
        let expected_zero: [u32; 24] = [
            2105277057, 346143944, 1888714178, 1978370839, 989540366, 1402385130, 538881878,
            1073578961, 699479033, 365952514, 759498360, 956523, 2002679211, 1264172309, 826161935,
            1301967402, 1857839395, 2070593723, 2035279519, 1334115249, 1313134710, 442669789,
            818835465, 238171664,
        ];
        assert_eq!(permuted([Fe::ZERO; WIDTH]).map(u32::from), expected_zero);
    }

    /// The packed (SIMD) evaluation used by the provers agrees with the scalar one, for
    /// whichever packing this build compiles (none, AVX2, AVX-512, NEON).
    #[test]
    fn packed_permutation_matches_scalar() {
        use p3_field::{Field, PackedValue};
        type Pk = <KoalaBear as Field>::Packing;
        let lanes = Pk::WIDTH;
        let inputs: Vec<[KoalaBear; WIDTH]> = (0..lanes)
            .map(|l| {
                core::array::from_fn(|i| {
                    KoalaBear::new(Fe::reduce_u64((l * 1000 + i) as u64 * 0x9E37_79B9).value())
                })
            })
            .collect();
        let mut packed: [Pk; WIDTH] = core::array::from_fn(|i| Pk::from_fn(|l| inputs[l][i]));
        permutation().permute_mut(&mut packed);
        for (l, x) in inputs.iter().enumerate() {
            let want = permutation().permute(*x);
            let got: [KoalaBear; WIDTH] = core::array::from_fn(|i| packed[i].as_slice()[l]);
            assert_eq!(got, want, "lane {l} of {lanes}");
        }
    }

    /// `π` has a `Debug` implementation in every build (Plonky3's SIMD layer types have none;
    /// `kd-circuit`'s verifier, which holds `π` in its configurations, derives `Debug`).
    #[test]
    fn permutation_is_debug() {
        assert_eq!(
            format!("{:?}", new_permutation()),
            "Poseidon(KoalaBear, t = 24, x^3, R_F = 8, R_P = 23)"
        );
    }

    #[test]
    fn round_numbers_and_constants() {
        assert_eq!((FULL_ROUNDS, PARTIAL_ROUNDS), (8, 23));
        assert_eq!(
            params::round_constants().len(),
            FULL_ROUNDS + PARTIAL_ROUNDS
        );
        // gcd(3, p − 1) = 1: p − 1 = 2^24 · 127.
        assert_eq!(P - 1, (1 << 24) * 127);
        // Every round constant is a canonical element.
        assert!(params::round_constants().iter().flatten().all(|&c| c < P));
    }

    /// `M` is the Cauchy matrix of the documented `x`, `y` (distinct, no `x_i + y_j = 0`, so
    /// every square submatrix is a non-singular Cauchy matrix), and its first entries are the
    /// ones the authors' script prints (`['0x18cf6ac0', '0x4c16b679', '0x0c262a6d', …]`).
    #[test]
    fn mds_matrix_is_the_reference_cauchy_matrix() {
        let xs = CAUCHY_XS.map(fe);
        let ys = CAUCHY_YS.map(fe);
        let m = params::mds_matrix();
        for i in 0..WIDTH {
            for j in 0..WIDTH {
                if i < j {
                    assert_ne!(xs[i], xs[j]);
                    assert_ne!(ys[i], ys[j]);
                }
                assert_ne!(xs[i], ys[j]);
                let s = xs[i] + ys[j];
                assert_ne!(s, Fe::ZERO);
                assert_eq!(fe(m[i][j]) * s, Fe::ONE, "({i},{j})");
            }
        }
        assert_eq!(m[0][..3], [0x18cf_6ac0, 0x4c16_b679, 0x0c26_2a6d]);
    }

    /// Straight-line textbook reimplementation from the documented structure and the exported
    /// constants (Plonky3 evaluates the partial rounds through a sparse factorisation).
    #[test]
    fn documented_structure_reproduces_permutation() {
        let m = params::mds_matrix().map(|r| r.map(fe));
        let rc = params::round_constants();
        let mul = |x: &[Fe; WIDTH]| -> [Fe; WIDTH] {
            core::array::from_fn(|i| {
                m[i].iter()
                    .zip(x)
                    .fold(Fe::ZERO, |acc, (&a, &b)| acc + a * b)
            })
        };
        let reference = |mut x: [Fe; WIDTH]| {
            for (r, c) in rc.iter().enumerate() {
                for (xi, &k) in x.iter_mut().zip(c) {
                    *xi += fe(k);
                }
                let full = !(FULL_ROUNDS / 2..FULL_ROUNDS / 2 + PARTIAL_ROUNDS).contains(&r);
                if full {
                    for xi in &mut x {
                        *xi = xi.pow(3);
                    }
                } else {
                    x[0] = x[0].pow(3);
                }
                x = mul(&x);
            }
            x
        };
        for seed in 0u32..4 {
            let x: [Fe; WIDTH] = core::array::from_fn(|i| {
                Fe::reduce_u64(u64::from(seed) * 0x9E37_79B9 + (i as u64) * 0x7F4A_7C15 + 1)
            });
            assert_eq!(reference(x), permuted(x));
        }
    }

    /// An affine form `c + Σ a_i x_i + Σ b_r y_r` over `F` in the 24 input lanes `x` and the 23
    /// partial-round S-box outputs `y` (index 0 is the constant term).
    #[derive(Clone, PartialEq, Eq, Debug)]
    struct Lin(Vec<KoalaBear>);

    const LIN_LEN: usize = 1 + WIDTH + PARTIAL_ROUNDS;

    impl Lin {
        fn constant(c: KoalaBear) -> Self {
            let mut v = vec![KoalaBear::ZERO; LIN_LEN];
            v[0] = c;
            Self(v)
        }
        fn var(i: usize) -> Self {
            let mut v = vec![KoalaBear::ZERO; LIN_LEN];
            v[i] = KoalaBear::ONE;
            Self(v)
        }
        fn add(&self, o: &Self) -> Self {
            Self(self.0.iter().zip(&o.0).map(|(a, b)| *a + *b).collect())
        }
        fn scale(&self, c: KoalaBear) -> Self {
            Self(self.0.iter().map(|a| *a * c).collect())
        }
        fn dot(row: &[KoalaBear; WIDTH], s: &[Self]) -> Self {
            s.iter()
                .zip(row)
                .fold(Self::constant(KoalaBear::ZERO), |acc, (x, &c)| {
                    acc.add(&x.scale(c))
                })
        }
    }

    /// Proof (not a sampled test) that the partial rounds Plonky3 evaluates (the sparse
    /// Appendix-B form of `p3_poseidon1::partial_permute_state`, the same steps as
    /// `p3_poseidon1_air`'s `eval_sparse_partial_round`, with the constants of
    /// [`layer_constants`]) equal the textbook partial rounds of the module documentation for
    /// every input. Both are straight-line programs whose only non-linear step is the S-box on
    /// lane 0. Each program is evaluated over affine forms, the output of the S-box of round `r`
    /// replaced by a fresh variable `y_r`: if the S-box inputs of every round and the final
    /// state are the same affine forms, the two programs agree for every S-box, `x ↦ x^3`
    /// included (induction over the rounds).
    #[test]
    fn sparse_partial_rounds_equal_textbook_rounds() {
        let (full, partial) = layer_constants();
        let m = full.dense_mds;
        let rc = KOALABEAR_POSEIDON1_RC_24;
        let half = FULL_ROUNDS / 2;
        let input: Vec<Lin> = (0..WIDTH).map(|i| Lin::var(1 + i)).collect();
        let y = |r: usize| Lin::var(1 + WIDTH + r);

        // Textbook: add all round constants, S-box on lane 0, multiply by `M`.
        let mut t = input.clone();
        let mut t_sbox_in = Vec::new();
        for r in 0..PARTIAL_ROUNDS {
            for (x, c) in t.iter_mut().zip(&rc[half + r]) {
                *x = x.add(&Lin::constant(*c));
            }
            t_sbox_in.push(t[0].clone());
            t[0] = y(r);
            t = m.iter().map(|row| Lin::dot(row, &t)).collect();
        }

        // Sparse (`partial_permute_state`): first-round constants, `m_i` once, then per round
        // the S-box, the scalar constant (not in the last round) and `cheap_matmul`.
        let mut s: Vec<Lin> = input
            .iter()
            .zip(&partial.first_round_constants)
            .map(|(x, c)| x.add(&Lin::constant(*c)))
            .collect();
        s = partial.m_i.iter().map(|row| Lin::dot(row, &s)).collect();
        let mut s_sbox_in = Vec::new();
        for r in 0..PARTIAL_ROUNDS {
            s_sbox_in.push(s[0].clone());
            s[0] = y(r);
            if r + 1 < PARTIAL_ROUNDS {
                s[0] = s[0].add(&Lin::constant(partial.round_constants[r]));
            }
            let old0 = s[0].clone();
            s[0] = Lin::dot(&partial.sparse_first_row[r], &s);
            for (i, si) in s.iter_mut().enumerate().skip(1) {
                *si = si.add(&old0.scale(partial.v[r][i - 1]));
            }
        }
        assert_eq!(partial.sparse_first_row.len(), PARTIAL_ROUNDS);
        assert_eq!(partial.round_constants.len(), PARTIAL_ROUNDS - 1);
        assert_eq!(s_sbox_in.len(), PARTIAL_ROUNDS);
        for (r, (a, b)) in s_sbox_in.iter().zip(&t_sbox_in).enumerate() {
            assert_eq!(a, b, "S-box input of partial round {r}");
        }
        assert_eq!(s, t, "state after the partial rounds");
        // Not vacuous: every S-box input depends on the input lanes, and the textbook S-box
        // inputs from round 1 on depend on the previous S-box output.
        for (r, t_in) in t_sbox_in.iter().enumerate() {
            assert!(t_in.0[1..=WIDTH].iter().any(|c| *c != KoalaBear::ZERO));
            if r > 0 {
                assert_ne!(t_in.0[WIDTH + r], KoalaBear::ZERO, "round {r}");
            }
        }
    }

    /// Straight-line `H` of spec 01 §1.2 (D368): absorb `[ds, len] ‖ x` at rate 11, then the
    /// squeeze for 13-element outputs.
    fn naive_h(ds: u32, x: &[Fe], w: usize) -> Vec<Fe> {
        let mut e = vec![fe(ds), fe(u32::try_from(x.len()).expect("len"))];
        e.extend_from_slice(x);
        let mut s = [Fe::ZERO; WIDTH];
        for chunk in e.chunks(11) {
            s[..chunk.len()].copy_from_slice(chunk);
            permute(&mut s);
        }
        let mut out = s[..w.min(11)].to_vec();
        if w > 11 {
            permute(&mut s);
            out.extend_from_slice(&s[..w - 11]);
        }
        out
    }

    #[test]
    fn sponge_is_rate11_squeeze() {
        for len in [0usize, 1, 8, 9, 10, 11, 12, 19, 20, 21, 30, 31, 62, 110] {
            let x: Vec<Fe> = (0..len)
                .map(|i| Fe::reduce_u64((i as u64 + 1) * 0x1234_5679))
                .collect();
            for ds in [0, DS_CM, DS_STMTROOT] {
                assert_eq!(sponge(ds, &x, 13), Ok(naive_h(ds, &x, 13)), "len {len}");
                assert_eq!(sponge(ds, &x, 9), Ok(naive_h(ds, &x, 9)), "len {len}");
                // The 9-element output is not a prefix-of-squeeze artefact: same first 9.
                assert_eq!(
                    sponge(ds, &x, 13).map(|v| v[..9].to_vec()),
                    sponge(ds, &x, 9)
                );
                assert_eq!(sponge_digest(ds, &x).map(|d| d.to_vec()), sponge(ds, &x, 9));
                assert_eq!(sponge_wide(ds, &x).map(|d| d.to_vec()), sponge(ds, &x, 13));
                assert_eq!(sponge_proof(ds, &x).map(|d| d.to_vec()), sponge(ds, &x, 13));
            }
        }
        for w in [8, 10, 11, 12, 14] {
            assert_eq!(
                sponge(1, &[], w),
                Err(PoseidonError::InvalidOutputLength(w))
            );
        }
        assert_eq!(sponge(P, &[], 9), Err(PoseidonError::InvalidDomain(P)));
        let long = vec![Fe::ZERO; MAX_INPUT_LEN];
        assert_eq!(
            sponge_digest(1, &long),
            Err(PoseidonError::InputTooLong { len: MAX_INPUT_LEN })
        );
        // Domain separation and length binding: the empty input is one permutation of
        // `[ds, 0, 0^9 | 0^13]`, and trailing zeros change the length element.
        let mut s0 = [Fe::ZERO; WIDTH];
        s0[0] = fe(DS_AK);
        let p1 = permuted(s0);
        assert_eq!(
            sponge_digest(DS_AK, &[]).map(|d| d.to_vec()),
            Ok(p1[..9].to_vec())
        );
        let p2 = permuted(p1);
        let mut want = p1[..11].to_vec();
        want.extend_from_slice(&p2[..2]);
        assert_eq!(sponge_wide(DS_AK, &[]).map(|d| d.to_vec()), Ok(want));
        assert_ne!(sponge_digest(1, &[]), sponge_digest(1, &[Fe::ZERO]));
        let x = [fe(7); 10];
        assert_ne!(sponge_proof(1, &x[..9]), sponge_proof(1, &x));
    }

    /// Plonky3-generic reference: `kd_circuit::q128::RateSqueezeSponge` is reproduced by the
    /// rate-11 absorb + squeeze (checked against a local copy of its loop).
    #[test]
    fn sponge_matches_rate_squeeze_loop() {
        let x: Vec<Fe> = (0..40).map(|i| Fe::reduce_u64(i * 77 + 5)).collect();
        for len in [0usize, 9, 20, 31, 40] {
            let mut e = vec![fe(DS_PD), fe(u32::try_from(len).expect("len"))];
            e.extend_from_slice(&x[..len]);
            // RateSqueezeSponge::absorb
            let mut st = [Fe::ZERO; WIDTH];
            let mut it = e.into_iter();
            loop {
                let mut filled = 0;
                while filled < 11 {
                    match it.next() {
                        Some(v) => {
                            st[filled] = v;
                            filled += 1;
                        }
                        None => break,
                    }
                }
                if filled == 0 {
                    break;
                }
                permute(&mut st);
                if filled < 11 {
                    break;
                }
            }
            let mut out = st[..11].to_vec();
            permute(&mut st);
            out.extend_from_slice(&st[..2]);
            assert_eq!(sponge(DS_PD, &x[..len], 13), Ok(out), "len {len}");
        }
    }

    #[test]
    fn compress_node_and_nf_leaf_definitions() {
        let a: WideFe = core::array::from_fn(|i| fe(u32::try_from(i).unwrap_or(0) + 1));
        let b: WideFe = core::array::from_fn(|i| fe(u32::try_from(i).unwrap_or(0) + 100));
        let mut x = [Fe::ZERO; WIDTH];
        x[..13].copy_from_slice(&a);
        x[13..].copy_from_slice(&b[..11]);
        let o = permuted(x);
        let h1: WideFe = core::array::from_fn(|i| o[i] + x[i]);
        assert_eq!(compress(&x), h1);
        let mut y = [Fe::ZERO; WIDTH];
        y[..13].copy_from_slice(&h1);
        y[13] = b[11];
        y[14] = b[12];
        y[15] = fe(DS_NODE);
        let o = permuted(y);
        let want: WideFe = core::array::from_fn(|i| o[i] + y[i]);
        assert_eq!(node(&a, &b), want);
        assert_ne!(node(&a, &b), node(&b, &a));
        // The last two elements of the right child matter (second block).
        let mut b2 = b;
        b2[12] = fe(1);
        assert_ne!(node(&a, &b), node(&a, &b2));
        let v: DigestFe = core::array::from_fn(|i| fe(u32::try_from(i).unwrap_or(0) + 3));
        let u: DigestFe = core::array::from_fn(|i| fe(u32::try_from(i).unwrap_or(0) + 50));
        let mut z = [Fe::ZERO; WIDTH];
        z[..9].copy_from_slice(&v);
        z[9] = fe(DS_NFLEAF);
        z[10..19].copy_from_slice(&u);
        assert_eq!(nf_leaf(&v, &u), compress(&z));
    }

    const SPONGE12_LENGTHS: [usize; 12] = [0, 1, 11, 12, 13, 23, 24, 25, 37, 50, 62, 110];

    fn sponge12_input(len: usize) -> Vec<Fe> {
        (0..len)
            .map(|i| Fe::reduce_u64((i as u64 + 7) * 0x2545_F491 + 3))
            .collect()
    }

    /// `Sponge12` equals Plonky3's own `PaddingFreeSponge<π, 24, 12, 12>`.
    #[test]
    fn sponge12_matches_plonky3_padding_free_sponge() {
        use p3_symmetric::{CryptographicHasher, PaddingFreeSponge};
        let sponge = PaddingFreeSponge::<Permutation24, 24, 12, 12>::new(new_permutation());
        for len in SPONGE12_LENGTHS {
            let x = sponge12_input(len);
            let want: [KoalaBear; 12] = sponge.hash_iter(x.iter().map(|e| e.kb()));
            assert_eq!(sponge12(&x), want.map(Fe::from_kb), "len {len}");
        }
    }

    /// Straight-line reimplementation of the documented overwrite semantics.
    fn naive_sponge12(x: &[Fe]) -> [Fe; SPONGE12_OUT] {
        let mut s = [Fe::ZERO; WIDTH];
        let mut pos = 0;
        for &e in x {
            s[pos] = e;
            pos += 1;
            if pos == 12 {
                permute(&mut s);
                pos = 0;
            }
        }
        if pos != 0 {
            permute(&mut s);
        }
        core::array::from_fn(|k| s[k])
    }

    #[test]
    fn sponge12_matches_naive_definition() {
        for len in SPONGE12_LENGTHS {
            let x = sponge12_input(len);
            assert_eq!(sponge12(&x), naive_sponge12(&x), "len {len}");
        }
        // Empty input: the all-zero state, no permutation.
        assert_eq!(sponge12(&[]), [Fe::ZERO; SPONGE12_OUT]);
        // One element: overwrite state[0], one permutation.
        let mut s = [Fe::ZERO; WIDTH];
        s[0] = fe(5);
        assert_eq!(sponge12(&[fe(5)])[..], permuted(s)[..SPONGE12_OUT]);
        // Overwrite, not add: a partial last chunk keeps the old rate values, so (as documented
        // by Plonky3) trailing values equal to the previous state collide; callers bind lengths.
        let x = sponge12_input(13);
        let mut first = [Fe::ZERO; WIDTH];
        first[..12].copy_from_slice(&x[..12]);
        let after = permuted(first);
        let mut y = x.clone();
        y.push(after[1]);
        assert_eq!(sponge12(&x), sponge12(&y));
        // A chunk boundary adds no extra permutation.
        assert_eq!(sponge12(&x[..12])[..], after[..SPONGE12_OUT]);
    }

    #[test]
    fn byte_conversions() {
        let d: DigestFe = core::array::from_fn(|i| fe(P - 1 - u32::try_from(i).unwrap_or(0)));
        let b = digest_to_bytes(&d);
        assert_eq!(digest_from_bytes(&b), Ok(d));
        let w: WideFe = core::array::from_fn(|i| fe(u32::try_from(i).unwrap_or(0) * 77));
        assert_eq!(wide_from_bytes(&wide_to_bytes(&w)), Ok(w));
        assert_eq!(elements_to_bytes(&w), wide_to_bytes(&w).to_vec());
        let pdg: ProofDigestFe =
            core::array::from_fn(|i| fe(P - 1 - 3 * u32::try_from(i).unwrap_or(0)));
        let pb = proof_digest_to_bytes(&pdg);
        assert_eq!(proof_digest_from_bytes(&pb), Ok(pdg));
        assert_eq!(elements_to_bytes(&pdg), pb.to_vec());
        let mut bad_pd = pb;
        bad_pd[48..52].copy_from_slice(&P.to_le_bytes());
        assert_eq!(
            proof_digest_from_bytes(&bad_pd),
            Err(PoseidonError::NonCanonical { index: 12 })
        );
        let mut bad = b;
        bad[8..12].copy_from_slice(&P.to_le_bytes());
        assert_eq!(
            digest_from_bytes(&bad),
            Err(PoseidonError::NonCanonical { index: 2 })
        );
        bad[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(digest_from_bytes(&bad).is_err());
        assert_eq!(
            elements_from_bytes::<9>(&b[..35]),
            Err(PoseidonError::WrongLength {
                expected: 36,
                actual: 35
            })
        );
        assert!(Fe::new(P).is_err());
        assert_eq!(Fe::reduce_u32(P), Fe::ZERO);
        assert_eq!(Fe::reduce_u64(u64::from(P) + 5), fe(5));
    }

    #[test]
    fn field_arithmetic() {
        let a = fe(P - 1);
        assert_eq!(a + Fe::ONE, Fe::ZERO);
        assert_eq!(Fe::ZERO - Fe::ONE, a);
        assert_eq!(a * a, Fe::ONE);
        assert_eq!(-Fe::ONE, a);
        assert_eq!(Fe::ZERO.inverse(), None);
        assert_eq!(fe(3).inverse().map(|i| i * fe(3)), Some(Fe::ONE));
    }
}
