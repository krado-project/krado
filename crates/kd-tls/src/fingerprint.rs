//! Node RPC key fingerprints (spec 06 §6.11, D160).
//!
//! `fp = SHA-256(spki)`, where `spki` is the DER `SubjectPublicKeyInfo` of the node's
//! certificate, outer `SEQUENCE` included — the value of curl's `--pinnedpubkey sha256//…`.
//! Text form: plain bech32m (BIP-350) with HRP `kdn` and the 32 bytes as data, 62 characters.
//! It is a short encoding of a hash, not an address (01 §1.6): no payload checksum, no F4Jumble,
//! no testnet suffix.

use std::fmt;
use std::str::FromStr;

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};

/// HRP of the text form ("krado node").
pub const HRP: &str = "kdn";
/// Length of the text form: `kdn1`, 52 data characters, 6 checksum characters.
pub const TEXT_LEN: usize = 62;

/// A node's RPC key fingerprint.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Fingerprint(pub [u8; 32]);

/// Why a string is not a fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FingerprintError {
    /// Not 62 characters.
    #[error("invalid fingerprint: a fingerprint is `kdn1` followed by 58 characters")]
    Length,
    /// Upper- and lowercase letters mixed (bech32 allows either, not both).
    #[error("invalid fingerprint: mixed upper and lower case")]
    MixedCase,
    /// Not bech32m, or a typo (the checksum does not match).
    #[error("invalid fingerprint: checksum mismatch (a typo?)")]
    Checksum,
    /// Another human-readable part than `kdn`.
    #[error("invalid fingerprint: it must start with kdn1")]
    Hrp,
    /// Not exactly 32 bytes, or a non-canonical padding.
    #[error("invalid fingerprint: wrong payload")]
    Payload,
}

impl Fingerprint {
    /// The fingerprint of a DER `SubjectPublicKeyInfo`.
    pub fn of_spki(spki: &[u8]) -> Self {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, spki);
        let mut out = [0u8; 32];
        out.copy_from_slice(d.as_ref());
        Self(out)
    }

    /// The raw 32 bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The text form in groups of four characters after `kdn1` (`kdn1 abcd efgh …`), for reading
    /// aloud and comparing by eye; [`FromStr`] does not accept it.
    pub fn grouped(&self) -> String {
        let s = self.to_string();
        let (head, rest) = s.split_at(4);
        let mut out = String::with_capacity(s.len() + s.len() / 4 + 1);
        out.push_str(head);
        for (i, c) in rest.chars().enumerate() {
            if i % 4 == 0 {
                out.push(' ');
            }
            out.push(c);
        }
        out
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hrp = Hrp::parse_unchecked(HRP);
        let s = bech32::encode_lower::<Bech32m>(hrp, &self.0).map_err(|_| fmt::Error)?;
        f.write_str(&s)
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

impl FromStr for Fingerprint {
    type Err = FingerprintError;

    /// The text form, all lowercase or all uppercase (normalised to lowercase); anything else —
    /// another HRP, a bech32 (not bech32m) checksum, another payload length, mixed case — is
    /// refused.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.len() != TEXT_LEN || !s.is_ascii() {
            return Err(FingerprintError::Length);
        }
        let has_lower = s.bytes().any(|b| b.is_ascii_lowercase());
        let has_upper = s.bytes().any(|b| b.is_ascii_uppercase());
        if has_lower && has_upper {
            return Err(FingerprintError::MixedCase);
        }
        let lower = s.to_ascii_lowercase();
        let checked =
            CheckedHrpstring::new::<Bech32m>(&lower).map_err(|_| FingerprintError::Checksum)?;
        if checked.hrp().as_str() != HRP {
            return Err(FingerprintError::Hrp);
        }
        let bytes: Vec<u8> = checked.byte_iter().collect();
        let arr = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| FingerprintError::Payload)?;
        let fp = Self(arr);
        // One text per value: the padding bits must be zero.
        if fp.to_string() != lower {
            return Err(FingerprintError::Payload);
        }
        Ok(fp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trip_and_rules() {
        let fp = Fingerprint::of_spki(b"krado");
        let s = fp.to_string();
        assert_eq!(s.len(), TEXT_LEN);
        assert!(s.starts_with("kdn1"));
        assert_eq!(s.parse::<Fingerprint>(), Ok(fp));
        assert_eq!(s.to_ascii_uppercase().parse::<Fingerprint>(), Ok(fp));
        let mut mixed = s.clone();
        mixed.replace_range(5..6, &s[5..6].to_ascii_uppercase());
        if mixed != s {
            assert_eq!(
                mixed.parse::<Fingerprint>(),
                Err(FingerprintError::MixedCase)
            );
        }
        // A typo is caught by the checksum.
        let mut typo = s.clone().into_bytes();
        typo[10] = if typo[10] == b'q' { b'p' } else { b'q' };
        let typo = String::from_utf8(typo).expect("ascii");
        assert_eq!(typo.parse::<Fingerprint>(), Err(FingerprintError::Checksum));
        // Another HRP, another length, the bech32 (not bech32m) checksum.
        let other =
            bech32::encode_lower::<Bech32m>(Hrp::parse_unchecked("kdx"), &fp.0).expect("encode");
        assert_eq!(other.parse::<Fingerprint>(), Err(FingerprintError::Hrp));
        let short = bech32::encode_lower::<Bech32m>(Hrp::parse_unchecked("kdn"), &fp.0[..31])
            .expect("encode");
        assert_eq!(short.parse::<Fingerprint>(), Err(FingerprintError::Length));
        let classic = bech32::encode_lower::<bech32::Bech32>(Hrp::parse_unchecked("kdn"), &fp.0)
            .expect("encode");
        assert_eq!(
            classic.parse::<Fingerprint>(),
            Err(FingerprintError::Checksum)
        );
        for bad in ["", "kdn1", &format!(" {s}"), &format!("{s}\n")] {
            assert!(bad.parse::<Fingerprint>().is_err(), "{bad:?}");
        }
        let g = fp.grouped();
        assert!(g.starts_with("kdn1 "));
        assert_eq!(g.replace(' ', ""), s);
    }

    /// Known-answer vector: SHA-256 of the empty string as a fingerprint value (checked against
    /// the independent reference, refimpl/kd_ref/bech32m.py).
    #[test]
    fn known_answer() {
        let fp = Fingerprint::of_spki(b"");
        assert_eq!(
            fp.0[..4],
            [0xe3, 0xb0, 0xc4, 0x42],
            "SHA-256 of the empty string"
        );
        assert_eq!(fp.to_string(), KAT_EMPTY);
    }

    /// `kdn` text of SHA-256("") (computed by refimpl, see `known_answer`).
    const KAT_EMPTY: &str = "kdn1uwcvgs5clswpfxhm7nyfjmaeysn6us0yvjdexn9yjkv3k7zjhp2sv5w8rk";
}
