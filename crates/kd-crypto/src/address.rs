//! Address and key encoding (spec 01 §1.6, 02 §2.3–2.5, M1a brief).
//!
//! Every kind is a long encoding: `payload ‖ chk → F4Jumble → bech32m(hrp)`, with the
//! 8-byte checksum `chk = SHA3-384("krado/v1/addr-checksum" ‖ u8(len(hrp)) ‖ hrp ‖
//! payload)[0..8]` (D103, D108). The short address (`kds`) was removed (D132).
//! bech32m without the 90-character limit, using the same checksum parameters as Zcash
//! unified addresses (ZIP 316 `Bech32mZip316`: bech32m with code length `4 194 368`).
//! F4Jumble is the ZIP 316 permutation applied to `payload ‖ chk` only (no HRP padding is
//! appended, unlike Zcash unified addresses).
//!
//! Decoding checks the length bound, the bech32m checksum, the HRP, the exact encoded
//! length, the payload checksum `chk` of a long encoding, that the string is the canonical
//! encoding of the decoded payload (zero padding bits), and the payload semantics of
//! [`validate_payload`]: canonical digests over the prime `p` and the FIPS 203 check of a full
//! address's X-Wing key. Both all-lowercase and all-uppercase strings are accepted (BIP 173
//! case rule); encoders always produce lowercase.

use core::ops::Range;

use bech32::primitives::decode::{CheckedHrpstring, CheckedHrpstringError};
use bech32::{Bech32m, Checksum, Hrp};
use thiserror::Error;

use crate::encoding::{self, EncodingError};
use crate::kdf::{Sha3Label, sha3_labeled_parts};
use crate::kem::{self, KemError, XWingPublicKey};

/// Length of the payload checksum `chk` of a long encoding (01 §1.6, D103).
pub const CHECKSUM_LEN: usize = 8;

/// Length of a payment destination `pd` or an owner key `ok` (a wide digest, 13 elements; D338,
/// D369).
pub const PD_LEN: usize = 52;
/// Length of `ak` and `nk` (a digest, 9 elements; D337).
pub const KEY_DIGEST_LEN: usize = 36;
/// Full address payload: `pd (52) ‖ xwing_pk (1216)`.
pub const FULL_ADDRESS_LEN: usize = PD_LEN + kem::PUBLIC_KEY_LEN;
/// Deposit address payload: `pd' (52) ‖ dep (32)`.
pub const DEPOSIT_ADDRESS_LEN: usize = PD_LEN + 32;
/// Incoming viewing key payload: `view_a (32) ‖ ok_a (52)` (02 §2.3).
pub const INCOMING_VIEWING_KEY_LEN: usize = 32 + PD_LEN;
/// Full viewing key payload: `[t] ‖ view_a (32) ‖ out_a (32) ‖ ak_a (36) ‖ nk_a (36)` with the
/// owner type `t`, always 0; types 1 and 2 are reserved (02 §2.3, §2.8, D172, D390).
pub const FULL_VIEWING_KEY_LEN: usize = 1 + 32 + 32 + 2 * KEY_DIGEST_LEN;
/// Mining key payload: `ok_a (52) ‖ mine_a (32)` (02 §2.7, D167).
pub const MINING_KEY_LEN: usize = PD_LEN + 32;

const _: () = assert!(
    FULL_ADDRESS_LEN == 1268
        && DEPOSIT_ADDRESS_LEN == 84
        && INCOMING_VIEWING_KEY_LEN == 84
        && FULL_VIEWING_KEY_LEN == 137
        && MINING_KEY_LEN == 84
);

const BECH32_CHECKSUM_CHARS: usize = 6;
const MAX_HRP_LEN: usize = 4;

/// Longest valid encoding (a testnet full address, 2 053 characters); longer inputs are
/// rejected before parsing.
pub const MAX_ENCODED_LEN: usize =
    MAX_HRP_LEN + 1 + ((FULL_ADDRESS_LEN + CHECKSUM_LEN) * 8).div_ceil(5) + BECH32_CHECKSUM_CHARS;

/// bech32m with the ZIP 316 code length, identical to Zcash's `Bech32mZip316`.
#[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bech32mZip316 {}

impl Checksum for Bech32mZip316 {
    type MidstateRepr = <Bech32m as Checksum>::MidstateRepr;
    // ℓ^MAX_M from ZIP 316.
    const CODE_LENGTH: usize = 4_194_368;
    const CHECKSUM_LENGTH: usize = Bech32m::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = Bech32m::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = Bech32m::TARGET_RESIDUE;
}

/// Network selector; testnet HRPs append `t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    /// Main network.
    Mainnet,
    /// Test network.
    Testnet,
}

impl Network {
    /// Both networks.
    pub const ALL: [Self; 2] = [Self::Mainnet, Self::Testnet];

    /// Short name used in test vectors.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
        }
    }
}

/// The encoded object kinds and their HRPs (01 §1.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressKind {
    /// Full address (`kdf`), 02 §2.4.
    Full,
    /// Deposit address (`kdd`), 02 §2.5.
    Deposit,
    /// Incoming viewing key (`kdv`), 02 §2.3.
    IncomingViewingKey,
    /// Full viewing key (`kdx`), 02 §2.3.
    FullViewingKey,
    /// Mining key (`kdm`), 02 §2.7 (D167).
    MiningKey,
}

impl AddressKind {
    /// Every kind.
    pub const ALL: [Self; 5] = [
        Self::Full,
        Self::Deposit,
        Self::IncomingViewingKey,
        Self::FullViewingKey,
        Self::MiningKey,
    ];

    /// Exact payload length in bytes.
    #[must_use]
    pub const fn payload_len(self) -> usize {
        match self {
            Self::Full => FULL_ADDRESS_LEN,
            Self::Deposit => DEPOSIT_ADDRESS_LEN,
            Self::IncomingViewingKey => INCOMING_VIEWING_KEY_LEN,
            Self::FullViewingKey => FULL_VIEWING_KEY_LEN,
            Self::MiningKey => MINING_KEY_LEN,
        }
    }

    /// Length of the bytes inside the bech32m string: the payload plus the
    /// [`CHECKSUM_LEN`]-byte checksum (1 276 / 92 / 92 / 145 / 92).
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        self.payload_len() + CHECKSUM_LEN
    }

    /// Byte ranges of the payload that hold field-element digests and must be
    /// canonical (every 4-byte little-endian chunk `< p`): `pd` of full and deposit
    /// addresses, `ok_a` of an IVK, `ak_a` and `nk_a` of an FVK.
    #[must_use]
    #[allow(clippy::single_range_in_vec_init)] // a list of ranges, deliberately
    pub const fn digest_ranges(self) -> &'static [Range<usize>] {
        match self {
            Self::Full | Self::Deposit | Self::MiningKey => &[0..PD_LEN],
            Self::IncomingViewingKey => &[32..32 + PD_LEN],
            Self::FullViewingKey => &[65..101, 101..137],
        }
    }

    /// Human-readable part for `network`.
    #[must_use]
    pub const fn hrp(self, network: Network) -> &'static str {
        match (self, network) {
            (Self::Full, Network::Mainnet) => "kdf",
            (Self::Full, Network::Testnet) => "kdft",
            (Self::Deposit, Network::Mainnet) => "kdd",
            (Self::Deposit, Network::Testnet) => "kddt",
            (Self::IncomingViewingKey, Network::Mainnet) => "kdv",
            (Self::IncomingViewingKey, Network::Testnet) => "kdvt",
            (Self::FullViewingKey, Network::Mainnet) => "kdx",
            (Self::FullViewingKey, Network::Testnet) => "kdxt",
            (Self::MiningKey, Network::Mainnet) => "kdm",
            (Self::MiningKey, Network::Testnet) => "kdmt",
        }
    }

    /// Parses a lowercase HRP.
    #[must_use]
    pub fn from_hrp(hrp: &str) -> Option<(Self, Network)> {
        Self::ALL.into_iter().find_map(|kind| {
            Network::ALL
                .into_iter()
                .find(|&net| kind.hrp(net) == hrp)
                .map(|net| (kind, net))
        })
    }

    /// Short name used in test vectors.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Deposit => "deposit",
            Self::IncomingViewingKey => "ivk",
            Self::FullViewingKey => "fvk",
            Self::MiningKey => "mining",
        }
    }
}

/// Errors of the address module.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AddressError {
    /// The payload length does not match the kind.
    #[error("{kind:?} payload must be {expected} bytes, got {actual}")]
    WrongLength {
        /// Address kind.
        kind: AddressKind,
        /// Required length.
        expected: usize,
        /// Actual length.
        actual: usize,
    },
    /// The input string exceeds [`MAX_ENCODED_LEN`].
    #[error("encoded string of {len} bytes is too long")]
    TooLong {
        /// Length of the rejected string.
        len: usize,
    },
    /// Not a valid bech32m string (characters, case, separator or checksum).
    #[error("invalid bech32m string: {0}")]
    Bech32(#[from] CheckedHrpstringError),
    /// The HRP is not one of the known prefixes.
    #[error("unknown human-readable part {0:?}")]
    UnknownHrp(String),
    /// The HRP names a different kind or network than expected.
    #[error(
        "expected {expected_kind:?} on {expected_network:?}, found {found_kind:?} on {found_network:?}"
    )]
    UnexpectedKind {
        /// Requested kind.
        expected_kind: AddressKind,
        /// Requested network.
        expected_network: Network,
        /// Kind named by the HRP.
        found_kind: AddressKind,
        /// Network named by the HRP.
        found_network: Network,
    },
    /// The payload checksum of a long encoding does not match (01 §1.6, D103).
    #[error("payload checksum mismatch")]
    Checksum,
    /// The bech32m data has the wrong length for the kind named by the HRP.
    #[error("{kind:?} encoding must hold {expected} bytes, got {actual}")]
    WrongEncodedLength {
        /// Address kind.
        kind: AddressKind,
        /// Required length (payload plus checksum).
        expected: usize,
        /// Actual length.
        actual: usize,
    },
    /// The string decodes but is not the canonical encoding (non-zero padding bits).
    #[error("non-canonical encoding")]
    NonCanonical,
    /// A digest field of the payload is not a canonical field-element encoding.
    #[error("non-canonical digest at payload bytes {start}..{end}")]
    NonCanonicalDigest {
        /// Start of the offending field.
        start: usize,
        /// End of the offending field.
        end: usize,
    },
    /// The modulus is not supported.
    #[error(transparent)]
    Encoding(#[from] EncodingError),
    /// F4Jumble rejected the length (not expected for the defined kinds).
    #[error("F4Jumble failed")]
    F4Jumble,
    /// Internal bech32 encoding failure (not expected for the defined kinds).
    #[error("bech32 encoding failed")]
    Encode,
    /// The X-Wing public key of a full address is invalid.
    #[error(transparent)]
    Kem(#[from] KemError),
}

/// F4Jumble (ZIP 316) of `payload`; defined for lengths `48..=4 194 368`.
pub fn f4jumble(payload: &[u8]) -> Result<Vec<u8>, AddressError> {
    ::f4jumble::f4jumble(payload).map_err(|_| AddressError::F4Jumble)
}

/// Inverse of [`f4jumble`].
pub fn f4jumble_inv(payload: &[u8]) -> Result<Vec<u8>, AddressError> {
    ::f4jumble::f4jumble_inv(payload).map_err(|_| AddressError::F4Jumble)
}

fn check_len(kind: AddressKind, actual: usize) -> Result<(), AddressError> {
    let expected = kind.payload_len();
    if actual == expected {
        Ok(())
    } else {
        Err(AddressError::WrongLength {
            kind,
            expected,
            actual,
        })
    }
}

/// Semantic checks of a payload of `kind`: exact length, canonical digests over the
/// prime `p` ([`AddressKind::digest_ranges`]), and for full addresses the FIPS 203
/// encapsulation-key check of the X-Wing key.
pub fn validate_payload(kind: AddressKind, payload: &[u8], p: u32) -> Result<(), AddressError> {
    encoding::check_modulus(p)?;
    check_len(kind, payload.len())?;
    for r in kind.digest_ranges() {
        let canonical = payload
            .get(r.clone())
            .is_some_and(|field| encoding::is_canonical(field, p));
        if !canonical {
            return Err(AddressError::NonCanonicalDigest {
                start: r.start,
                end: r.end,
            });
        }
    }
    if kind == AddressKind::Full {
        XWingPublicKey::from_bytes(payload.get(PD_LEN..).unwrap_or_default())?;
    }
    Ok(())
}

/// The payload checksum of an encoding (01 §1.6, D103, D108):
/// `SHA3-384("krado/v1/addr-checksum" ‖ u8(len(hrp)) ‖ hrp ‖ payload)[0..8]`, with the
/// HRP as written (lowercase, testnet suffix included). HRPs are at most 4 bytes.
#[must_use]
pub fn payload_checksum(hrp: &str, payload: &[u8]) -> [u8; CHECKSUM_LEN] {
    let len = [u8::try_from(hrp.len()).unwrap_or(u8::MAX)];
    let h = sha3_labeled_parts(Sha3Label::AddrChecksum, &[&len, hrp.as_bytes(), payload]);
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&h[..CHECKSUM_LEN]);
    out
}

/// bech32m layer only (length check, payload checksum and F4Jumble, bech32m checksum); no
/// semantic checks.
fn encode_raw(kind: AddressKind, network: Network, payload: &[u8]) -> Result<String, AddressError> {
    check_len(kind, payload.len())?;
    let hrp_str = kind.hrp(network);
    let hrp = Hrp::parse(hrp_str).map_err(|_| AddressError::Encode)?;
    let mut x = zeroize::Zeroizing::new(Vec::with_capacity(kind.encoded_len()));
    x.extend_from_slice(payload);
    x.extend_from_slice(&payload_checksum(hrp_str, payload));
    let data = f4jumble(&x)?;
    bech32::encode_lower::<Bech32mZip316>(hrp, &data).map_err(|_| AddressError::Encode)
}

/// Encodes `payload` as an address/key string of `kind` on `network`, after
/// [`validate_payload`] over the prime `p`.
pub fn encode(
    kind: AddressKind,
    network: Network,
    payload: &[u8],
    p: u32,
) -> Result<String, AddressError> {
    validate_payload(kind, payload, p)?;
    encode_raw(kind, network, payload)
}

/// A decoded address or key. `Debug` does not print the payload (viewing keys and deposit
/// secrets are sensitive); the payload is zeroised on drop.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Decoded {
    /// Kind named by the HRP.
    #[zeroize(skip)]
    pub kind: AddressKind,
    /// Network named by the HRP.
    #[zeroize(skip)]
    pub network: Network,
    /// Payload (after F4Jumble⁻¹), of exactly `kind.payload_len()` bytes.
    pub payload: Vec<u8>,
}

impl core::fmt::Debug for Decoded {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Decoded")
            .field("kind", &self.kind)
            .field("network", &self.network)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// Decodes any address or key string and validates its payload over the prime `p`
/// (see [`validate_payload`]).
pub fn decode(s: &str, p: u32) -> Result<Decoded, AddressError> {
    encoding::check_modulus(p)?;
    if s.len() > MAX_ENCODED_LEN {
        return Err(AddressError::TooLong { len: s.len() });
    }
    let parsed = CheckedHrpstring::new::<Bech32mZip316>(s)?;
    let hrp = parsed.hrp().to_lowercase();
    let (kind, network) =
        AddressKind::from_hrp(&hrp).ok_or_else(|| AddressError::UnknownHrp(hrp.clone()))?;
    let data: Vec<u8> = parsed.byte_iter().collect();
    if data.len() != kind.encoded_len() {
        return Err(AddressError::WrongEncodedLength {
            kind,
            expected: kind.encoded_len(),
            actual: data.len(),
        });
    }
    let x = zeroize::Zeroizing::new(f4jumble_inv(&data)?);
    let (payload, chk) = x.split_at(kind.payload_len());
    if payload_checksum(&hrp, payload) != chk {
        return Err(AddressError::Checksum);
    }
    let payload = payload.to_vec();
    // Canonical form: re-encoding must reproduce the input (modulo the allowed case).
    let canonical = encode_raw(kind, network, &payload)?;
    if !canonical.eq_ignore_ascii_case(s) {
        return Err(AddressError::NonCanonical);
    }
    validate_payload(kind, &payload, p)?;
    Ok(Decoded {
        kind,
        network,
        payload,
    })
}

/// Decodes a string that must be of `kind` on `network`; returns the validated payload
/// (zeroised on drop: it may be a viewing key or a deposit secret).
pub fn decode_as(
    kind: AddressKind,
    network: Network,
    s: &str,
    p: u32,
) -> Result<zeroize::Zeroizing<Vec<u8>>, AddressError> {
    let mut d = decode(s, p)?;
    if d.kind != kind || d.network != network {
        return Err(AddressError::UnexpectedKind {
            expected_kind: kind,
            expected_network: network,
            found_kind: d.kind,
            found_network: d.network,
        });
    }
    Ok(zeroize::Zeroizing::new(core::mem::take(&mut d.payload)))
}

/// A parsed full address: `pd ‖ xwing_pk`, with the KEM key validated (FIPS 203).
/// `pd` is checked for canonicality when parsing and encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullAddress {
    /// Payment destination.
    pub pd: [u8; PD_LEN],
    /// Validated X-Wing encapsulation key.
    pub kem_pk: XWingPublicKey,
}

impl FullAddress {
    /// The 1268-byte payload.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FULL_ADDRESS_LEN] {
        let mut out = [0u8; FULL_ADDRESS_LEN];
        out[..PD_LEN].copy_from_slice(&self.pd);
        out[PD_LEN..].copy_from_slice(self.kem_pk.as_bytes());
        out
    }

    /// Parses a 1268-byte payload, validating `pd` over `p` and the X-Wing key.
    pub fn from_bytes(bytes: &[u8], p: u32) -> Result<Self, AddressError> {
        check_len(AddressKind::Full, bytes.len())?;
        encoding::check_modulus(p)?;
        let (pd_bytes, pk_bytes) = bytes.split_at(PD_LEN);
        if !encoding::is_canonical(pd_bytes, p) {
            return Err(AddressError::NonCanonicalDigest {
                start: 0,
                end: PD_LEN,
            });
        }
        let mut pd = [0u8; PD_LEN];
        pd.copy_from_slice(pd_bytes);
        let kem_pk = XWingPublicKey::from_bytes(pk_bytes)?;
        Ok(Self { pd, kem_pk })
    }

    /// `bech32m("kdf"/"kdft", F4Jumble(payload))`; `pd` must be canonical over `p`.
    pub fn encode(&self, network: Network, p: u32) -> Result<String, AddressError> {
        encode(AddressKind::Full, network, &self.to_bytes(), p)
    }

    /// Decodes and validates a full address of `network`.
    pub fn decode(network: Network, s: &str, p: u32) -> Result<Self, AddressError> {
        Self::from_bytes(&decode_as(AddressKind::Full, network, s, p)?, p)
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use crate::encoding::{KOALABEAR_P, M31_P};

    const P: u32 = KOALABEAR_P;

    /// A deterministic payload whose digest fields are canonical for both primes and
    /// whose full-address KEM key is a real X-Wing key.
    fn payload(kind: AddressKind, tag: u8) -> Vec<u8> {
        let mut v: Vec<u8> = (0..kind.payload_len())
            .map(|i| (i as u8).wrapping_mul(13).wrapping_add(tag))
            .collect();
        for r in kind.digest_ranges() {
            for chunk in v[r.clone()].chunks_mut(4) {
                chunk[3] &= 0x3f;
            }
        }
        if kind == AddressKind::Full {
            let (_, pk) = kem::keypair_from_seed([tag; 32]).expect("keygen");
            v[PD_LEN..].copy_from_slice(pk.as_bytes());
        }
        v
    }

    #[test]
    fn roundtrip_all_kinds() {
        for kind in AddressKind::ALL {
            for net in Network::ALL {
                let p = payload(kind, 3);
                let s = encode(kind, net, &p, P).expect("encode");
                assert!(s.starts_with(&format!("{}1", kind.hrp(net))), "{s}");
                assert!(s.len() <= MAX_ENCODED_LEN);
                let d = decode(&s, P).expect("decode");
                assert_eq!(
                    d,
                    Decoded {
                        kind,
                        network: net,
                        payload: p.clone()
                    }
                );
                assert_eq!(decode(&s, M31_P), Ok(d.clone()));
                assert_eq!(
                    decode_as(kind, net, &s, P),
                    Ok(zeroize::Zeroizing::new(p.clone()))
                );
                // Uppercase is accepted, mixed case is not.
                assert_eq!(decode(&s.to_ascii_uppercase(), P), Ok(d));
                let mut mixed = s.clone().into_bytes();
                let last = mixed.len() - 1;
                if mixed[last].is_ascii_alphabetic() {
                    mixed[last] = mixed[last].to_ascii_uppercase();
                    let m = String::from_utf8(mixed).expect("ascii");
                    assert!(decode(&m, P).is_err());
                }
            }
        }
        let full = encode(
            AddressKind::Full,
            Network::Testnet,
            &payload(AddressKind::Full, 0),
            P,
        )
        .expect("e");
        assert_eq!(full.len(), MAX_ENCODED_LEN);
        assert!(full.len() > 90);
    }

    #[test]
    fn wrong_kind_network_length() {
        let s = encode(
            AddressKind::Deposit,
            Network::Mainnet,
            &payload(AddressKind::Deposit, 1),
            P,
        )
        .expect("e");
        assert!(matches!(
            decode_as(AddressKind::Deposit, Network::Testnet, &s, P),
            Err(AddressError::UnexpectedKind { .. })
        ));
        assert!(matches!(
            decode_as(AddressKind::IncomingViewingKey, Network::Mainnet, &s, P),
            Err(AddressError::UnexpectedKind { .. })
        ));
        assert_eq!(
            encode(AddressKind::Deposit, Network::Mainnet, &[0u8; 85], P),
            Err(AddressError::WrongLength {
                kind: AddressKind::Deposit,
                expected: 84,
                actual: 85
            })
        );
        // A valid bech32m string with a known HRP but the wrong payload length.
        let hrp = Hrp::parse("kdd").expect("hrp");
        let s = bech32::encode_lower::<Bech32mZip316>(hrp, &[0u8; 71]).expect("e");
        assert!(matches!(
            decode(&s, P),
            Err(AddressError::WrongEncodedLength { .. })
        ));
        // The retired short-address HRPs are unknown (D132).
        for retired in ["kds", "kdst"] {
            let hrp = Hrp::parse(retired).expect("hrp");
            let s = bech32::encode_lower::<Bech32mZip316>(hrp, &[0u8; 32]).expect("e");
            assert_eq!(decode(&s, P), Err(AddressError::UnknownHrp(retired.into())));
        }
        // Unknown HRP.
        let hrp = Hrp::parse("bcq").expect("hrp");
        let s = bech32::encode_lower::<Bech32mZip316>(hrp, &[0u8; 32]).expect("e");
        assert_eq!(decode(&s, P), Err(AddressError::UnknownHrp("bcq".into())));
        // Unsupported modulus.
        assert!(matches!(decode(&s, 65_537), Err(AddressError::Encoding(_))));
    }

    #[test]
    fn rejects_bech32_not_bech32m_and_corruption() {
        let p = payload(AddressKind::Deposit, 9);
        let hrp = Hrp::parse("kdd").expect("hrp");
        let mut x = p.clone();
        x.extend_from_slice(&payload_checksum("kdd", &p));
        let b32 =
            bech32::encode_lower::<bech32::Bech32>(hrp, &f4jumble(&x).expect("j")).expect("e");
        assert!(matches!(decode(&b32, P), Err(AddressError::Bech32(_))));
        let good = encode(AddressKind::Deposit, Network::Mainnet, &p, P).expect("e");
        // Substitute each data character; all must fail.
        let bytes = good.as_bytes();
        for i in 4..bytes.len() {
            let mut b = bytes.to_vec();
            b[i] = if b[i] == b'q' { b'p' } else { b'q' };
            let s = String::from_utf8(b).expect("ascii");
            assert!(decode(&s, P).is_err(), "corruption at {i} accepted");
        }
        assert!(matches!(
            decode(&"a".repeat(MAX_ENCODED_LEN + 1), P),
            Err(AddressError::TooLong { .. })
        ));
        assert!(decode("", P).is_err());
        assert!(decode("kdd1", P).is_err());
        assert!(decode("kdd1\u{e9}", P).is_err());
    }

    #[test]
    fn rejects_nonzero_padding_bits() {
        use bech32::primitives::iter::{ByteIterExt, Fe32IterExt};
        // A deposit address: 92 encoded bytes = 736 bits → 148 characters with 4 padding
        // bits. Set one.
        let p = payload(AddressKind::Deposit, 4);
        let hrp = Hrp::parse("kdd").expect("hrp");
        let mut x = p.clone();
        x.extend_from_slice(&payload_checksum("kdd", &p));
        let data = f4jumble(&x).expect("j");
        let mut fes: Vec<bech32::Fe32> = data.iter().copied().bytes_to_fes().collect();
        assert_eq!(fes.len(), 148);
        let last = fes.len() - 1;
        fes[last] = bech32::Fe32::try_from(fes[last].to_u8() | 1).expect("fe");
        let s: String = fes
            .into_iter()
            .with_checksum::<Bech32mZip316>(&hrp)
            .chars()
            .collect();
        // Parses as bech32m and yields the same bytes, but is not canonical.
        let parsed = CheckedHrpstring::new::<Bech32mZip316>(&s).expect("valid checksum");
        assert_eq!(parsed.byte_iter().collect::<Vec<_>>(), data);
        assert_eq!(decode(&s, P), Err(AddressError::NonCanonical));
    }

    #[test]
    fn f4jumble_and_checksum_applied() {
        let p = payload(AddressKind::Deposit, 0);
        let hrp = Hrp::parse("kdd").expect("hrp");
        let mut x = p.clone();
        x.extend_from_slice(&payload_checksum("kdd", &p));
        assert_eq!(
            encode(AddressKind::Deposit, Network::Mainnet, &p, P).expect("e"),
            bech32::encode_lower::<Bech32mZip316>(hrp, &f4jumble(&x).expect("j")).expect("e")
        );
        assert_eq!(f4jumble_inv(&f4jumble(&p).expect("j")).expect("inv"), p);
    }

    /// The string lengths of 01 §1.6 (mainnet; testnet one character more).
    #[test]
    fn encoded_lengths() {
        let want = [
            (AddressKind::Full, 1276, 2052),
            (AddressKind::Deposit, 92, 158),
            (AddressKind::IncomingViewingKey, 92, 158),
            (AddressKind::FullViewingKey, 145, 242),
            (AddressKind::MiningKey, 92, 158),
        ];
        for (kind, enc, chars) in want {
            assert_eq!(kind.encoded_len(), enc);
            let s = encode(kind, Network::Mainnet, &payload(kind, 5), P).expect("e");
            assert_eq!(s.len(), chars, "{kind:?}");
            let t = encode(kind, Network::Testnet, &payload(kind, 5), P).expect("e");
            assert_eq!(t.len(), chars + 1, "{kind:?}");
        }
        assert_eq!(MAX_ENCODED_LEN, 2053);
    }

    /// bech32m data for `hrp` holding `x` jumbled (no payload checksum added).
    fn raw_jumbled(hrp: &str, x: &[u8]) -> String {
        let hrp = Hrp::parse(hrp).expect("hrp");
        bech32::encode_lower::<Bech32mZip316>(hrp, &f4jumble(x).expect("j")).expect("e")
    }

    /// D103: every single-byte corruption of a long payload (or of its checksum), re-encoded
    /// with a valid bech32m checksum, is caught by `chk`; so are a checksum computed for
    /// another HRP (kind or network), a missing checksum and a wrong length.
    #[test]
    fn payload_checksum_catches_corruption() {
        for kind in AddressKind::ALL {
            for net in Network::ALL {
                let hrp = kind.hrp(net);
                let p = payload(kind, 11);
                let mut x = p.clone();
                x.extend_from_slice(&payload_checksum(hrp, &p));
                assert_eq!(
                    decode(&raw_jumbled(hrp, &x), P).map(|d| d.payload.clone()),
                    Ok(p.clone())
                );
                for i in 0..x.len() {
                    for flip in [0x01u8, 0x80] {
                        let mut y = x.clone();
                        y[i] ^= flip;
                        assert_eq!(
                            decode(&raw_jumbled(hrp, &y), P),
                            Err(AddressError::Checksum),
                            "{kind:?} {net:?} byte {i}"
                        );
                    }
                }
                // A checksum for another HRP (the other network, or the kind of equal
                // length: deposit address vs. IVK).
                for other in AddressKind::ALL {
                    for onet in Network::ALL {
                        if (other, onet) == (kind, net) || other.payload_len() != kind.payload_len()
                        {
                            continue;
                        }
                        let mut z = p.clone();
                        z.extend_from_slice(&payload_checksum(other.hrp(onet), &p));
                        assert_eq!(
                            decode(&raw_jumbled(hrp, &z), P),
                            Err(AddressError::Checksum)
                        );
                    }
                }
                // No checksum, or one byte too many / too few.
                assert!(matches!(
                    decode(&raw_jumbled(hrp, &p), P),
                    Err(AddressError::WrongEncodedLength { .. })
                ));
                let mut long = x.clone();
                long.push(0);
                assert!(matches!(
                    decode(&raw_jumbled(hrp, &long), P),
                    Err(AddressError::WrongEncodedLength { .. } | AddressError::TooLong { .. })
                ));
                assert!(matches!(
                    decode(&raw_jumbled(hrp, &x[..x.len() - 1]), P),
                    Err(AddressError::WrongEncodedLength { .. })
                ));
            }
        }
        assert_eq!(
            payload_checksum("kdf", &[1, 2, 3]).to_vec(),
            sha3_labeled_parts(Sha3Label::AddrChecksum, &[&[3], b"kdf", &[1, 2, 3]])[..8].to_vec()
        );
    }

    /// Every single-character substitution of a long encoding is rejected.
    #[test]
    fn long_encoding_character_substitutions() {
        let s = encode(
            AddressKind::Deposit,
            Network::Mainnet,
            &payload(AddressKind::Deposit, 2),
            P,
        )
        .expect("e");
        let bytes = s.as_bytes();
        for i in 4..bytes.len() {
            for c in [b'q', b'p', b'z', b'l'] {
                if bytes[i] == c {
                    continue;
                }
                let mut b = bytes.to_vec();
                b[i] = c;
                let t = String::from_utf8(b).expect("ascii");
                assert!(decode(&t, P).is_err(), "substitution at {i} accepted");
            }
        }
    }

    #[test]
    fn rejects_noncanonical_digests() {
        for kind in AddressKind::ALL {
            for r in kind.digest_ranges() {
                for p in [KOALABEAR_P, M31_P] {
                    let mut bad = payload(kind, 6);
                    // Last 4-byte chunk of the digest := p (not < p).
                    bad[r.end - 4..r.end].copy_from_slice(&p.to_le_bytes());
                    let expect = Err(AddressError::NonCanonicalDigest {
                        start: r.start,
                        end: r.end,
                    });
                    assert_eq!(
                        encode(kind, Network::Mainnet, &bad, p).map(|_| ()),
                        expect.clone()
                    );
                    let s = encode_raw(kind, Network::Mainnet, &bad).expect("raw");
                    assert_eq!(decode(&s, p).map(|_| ()), expect.clone());
                    if kind == AddressKind::Full {
                        assert_eq!(FullAddress::from_bytes(&bad, p).map(|_| ()), expect);
                    }
                }
            }
        }
        // KoalaBear's p is canonical for M31 but not for KoalaBear.
        let mut x = payload(AddressKind::IncomingViewingKey, 2);
        x[32..36].copy_from_slice(&KOALABEAR_P.to_le_bytes());
        let s = encode_raw(AddressKind::IncomingViewingKey, Network::Mainnet, &x).expect("raw");
        assert!(decode(&s, M31_P).is_ok());
        assert!(decode(&s, KOALABEAR_P).is_err());
    }

    #[test]
    fn full_address_validates_kem_key() {
        let (_, pk) = kem::keypair_from_seed([1u8; 32]).expect("keygen");
        let fa = FullAddress {
            pd: [2u8; PD_LEN],
            kem_pk: pk,
        };
        let s = fa.encode(Network::Mainnet, P).expect("e");
        assert_eq!(FullAddress::decode(Network::Mainnet, &s, P), Ok(fa.clone()));
        assert_eq!(
            decode_as(AddressKind::Full, Network::Mainnet, &s, P),
            Ok(zeroize::Zeroizing::new(fa.to_bytes().to_vec()))
        );
        let mut bad = fa.to_bytes();
        bad[PD_LEN] = 0xff;
        bad[PD_LEN + 1] |= 0x0f;
        assert_eq!(
            encode(AddressKind::Full, Network::Mainnet, &bad, P),
            Err(AddressError::Kem(KemError::InvalidPublicKey))
        );
        let s = encode_raw(AddressKind::Full, Network::Mainnet, &bad).expect("raw");
        assert_eq!(
            decode(&s, P),
            Err(AddressError::Kem(KemError::InvalidPublicKey))
        );
        assert_eq!(
            FullAddress::decode(Network::Mainnet, &s, P),
            Err(AddressError::Kem(KemError::InvalidPublicKey))
        );
    }
}
