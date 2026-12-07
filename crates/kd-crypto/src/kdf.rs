//! SHAKE256 key derivation and labelled SHA3-384 hashing (spec 01 §1.3, M1a brief, D340).
//!
//! ```text
//! KDF(label, inputs, outlen) = SHAKE256("krado/v1/" ‖ label ‖ 0x00 ‖ enc(inputs))[0..outlen]
//! enc(inputs)                = for each input: u32le(len(input)) ‖ input
//! KDF_F(label, inputs, n, p) = [u64le(chunk_k) mod p for the 8-byte chunks of KDF(label, inputs, 8·n)]
//! sha3_labeled(label, data)  = SHA3-384("krado/v1/" ‖ label ‖ data)      48 bytes
//! ```
//!
//! Integer inputs are encoded with [`u32_input`] (4-byte little-endian) unless the
//! spec says otherwise.

use sha3::{Digest, Sha3_256, Sha3_384};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use thiserror::Error;

use crate::encoding::{self, EncodingError};

/// Domain prefix shared by every KDF and labelled hash of the protocol.
pub const DOMAIN_PREFIX: &[u8] = b"krado/v1/";

/// Bytes of a labelled hash: chain ids, SHA3 Merkle roots and key fingerprints (SHA3-384, D340).
pub const ID_BYTES: usize = 48;

/// A labelled SHA3-384 hash (`txid`, `wtxid`, `block_id`, `epoch_proof_id`, SHA3 roots).
pub type Id = [u8; ID_BYTES];

/// Upper bound on the number of field elements a single [`kdf_field`] call may derive.
pub const MAX_FIELD_ELEMENTS: usize = 1 << 16;

/// Errors of the KDF module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KdfError {
    /// The label is empty or contains a byte outside printable ASCII (0x21..=0x7e).
    #[error("invalid KDF label")]
    InvalidLabel,
    /// An input is longer than `u32::MAX` bytes and cannot be length-prefixed.
    #[error("KDF input of {len} bytes exceeds the u32 length prefix")]
    InputTooLong {
        /// Length of the rejected input.
        len: usize,
    },
    /// Too many field elements requested.
    #[error("{n} field elements requested, maximum is {MAX_FIELD_ELEMENTS}")]
    TooManyElements {
        /// Requested count.
        n: usize,
    },
    /// The modulus is not supported.
    #[error(transparent)]
    Modulus(#[from] EncodingError),
}

/// Encodes an integer KDF input as 4 little-endian bytes.
#[must_use]
pub const fn u32_input(x: u32) -> [u8; 4] {
    x.to_le_bytes()
}

fn check_label(label: &str) -> Result<(), KdfError> {
    if !label.is_empty() && label.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        Ok(())
    } else {
        Err(KdfError::InvalidLabel)
    }
}

fn kdf_reader(label: &str, inputs: &[&[u8]]) -> Result<impl XofReader, KdfError> {
    check_label(label)?;
    let mut h = Shake256::default();
    h.update(DOMAIN_PREFIX);
    h.update(label.as_bytes());
    h.update(&[0x00]);
    for input in inputs {
        let len =
            u32::try_from(input.len()).map_err(|_| KdfError::InputTooLong { len: input.len() })?;
        h.update(&len.to_le_bytes());
        h.update(input);
    }
    Ok(h.finalize_xof())
}

/// Fills `out` with `KDF(label, inputs, out.len())`.
pub fn kdf_into(label: &str, inputs: &[&[u8]], out: &mut [u8]) -> Result<(), KdfError> {
    let mut reader = kdf_reader(label, inputs)?;
    reader.read(out);
    Ok(())
}

/// Returns `KDF(label, inputs, outlen)` as a vector.
pub fn kdf(label: &str, inputs: &[&[u8]], outlen: usize) -> Result<Vec<u8>, KdfError> {
    let mut out = vec![0u8; outlen];
    kdf_into(label, inputs, &mut out)?;
    Ok(out)
}

/// Returns `KDF(label, inputs, N)` as an array.
pub fn kdf_array<const N: usize>(label: &str, inputs: &[&[u8]]) -> Result<[u8; N], KdfError> {
    let mut out = [0u8; N];
    kdf_into(label, inputs, &mut out)?;
    Ok(out)
}

/// `KDF_F(label, inputs, n)` over the prime `p`: `8·n` KDF output bytes, each 8-byte
/// chunk read as a little-endian `u64` and reduced mod `p`.
///
/// `p` must be [`encoding::KOALABEAR_P`] or [`encoding::M31_P`].
pub fn kdf_field(label: &str, inputs: &[&[u8]], n: usize, p: u32) -> Result<Vec<u32>, KdfError> {
    encoding::check_modulus(p)?;
    if n > MAX_FIELD_ELEMENTS {
        return Err(KdfError::TooManyElements { n });
    }
    let mut reader = kdf_reader(label, inputs)?;
    let modulus = u64::from(p);
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let mut chunk = [0u8; 8];
        reader.read(&mut chunk);
        let reduced = u64::from_le_bytes(chunk) % modulus;
        #[allow(clippy::cast_possible_truncation)] // reduced < p < 2^32
        out.push(reduced as u32);
    }
    Ok(out)
}

/// Labels of the protocol's labelled SHA3-384 hashes (D340).
///
/// The set is closed so that no label can be a prefix of another (the hash has no
/// separator between label and data).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sha3Label {
    /// `txid` (05).
    Txid,
    /// `wtxid` (05).
    Wtxid,
    /// `block_id` (05 §5.2).
    Block,
    /// Epoch proof id.
    Epoch,
    /// Coinbase hash in `tx_root` (05 §5.2).
    Coinbase,
    /// Seed checksum (02 §2.1).
    SeedChecksum,
    /// Merkle leaf (05 §5.2).
    Leaf,
    /// Merkle inner node (05 §5.2).
    Node,
    /// Merkle root wrapper (05 §5.2).
    Root,
    /// Compact-block short transaction id (06, "Message encoding").
    ShortId,
    /// Checksum inside long address/key encodings (01 §1.6, D103, D108).
    AddrChecksum,
    /// Fingerprint of an epoch verifier key (04 §4.5.5; renamed from `epoch-key`, D108).
    Vkey,
}

impl Sha3Label {
    /// Every label, for tests and vector generation.
    pub const ALL: [Self; 12] = [
        Self::Txid,
        Self::Wtxid,
        Self::Block,
        Self::Epoch,
        Self::Coinbase,
        Self::SeedChecksum,
        Self::Leaf,
        Self::Node,
        Self::Root,
        Self::ShortId,
        Self::AddrChecksum,
        Self::Vkey,
    ];

    /// The ASCII label string appended to [`DOMAIN_PREFIX`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Txid => "txid",
            Self::Wtxid => "wtxid",
            Self::Block => "block",
            Self::Epoch => "epoch",
            Self::Coinbase => "coinbase",
            Self::SeedChecksum => "seed-checksum",
            Self::Leaf => "leaf",
            Self::Node => "node",
            Self::Root => "root",
            Self::ShortId => "shortid",
            Self::AddrChecksum => "addr-checksum",
            Self::Vkey => "vkey",
        }
    }
}

/// `SHA3-384("krado/v1/" ‖ label ‖ part_0 ‖ part_1 ‖ …)`.
#[must_use]
pub fn sha3_labeled_parts(label: Sha3Label, parts: &[&[u8]]) -> Id {
    let mut h = Sha3_384::new();
    Digest::update(&mut h, DOMAIN_PREFIX);
    Digest::update(&mut h, label.as_str().as_bytes());
    for part in parts {
        Digest::update(&mut h, part);
    }
    h.finalize().into()
}

/// `SHA3-384("krado/v1/" ‖ label ‖ data)`.
#[must_use]
pub fn sha3_labeled(label: Sha3Label, data: &[u8]) -> Id {
    sha3_labeled_parts(label, &[data])
}

/// Plain, unlabelled `SHA3-256(data)` (used only where the spec writes `SHA3-256(x)` without a
/// label, e.g. the address binding of the first-contact `eseed`, 03 §3.3).
#[must_use]
pub fn sha3_256(data: &[u8]) -> [u8; 32] {
    Sha3_256::digest(data).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{KOALABEAR_P, M31_P};

    #[test]
    fn kdf_matches_manual_construction() {
        let inputs: [&[u8]; 2] = [b"abc", &[]];
        let out = kdf("x", &inputs, 50).expect("kdf");
        let mut h = Shake256::default();
        h.update(b"krado/v1/x\x00\x03\x00\x00\x00abc\x00\x00\x00\x00");
        let mut expect = [0u8; 50];
        h.finalize_xof().read(&mut expect);
        assert_eq!(out, expect);
        // Prefix property of the XOF.
        assert_eq!(kdf("x", &inputs, 20).expect("kdf"), expect[..20]);
        assert_eq!(kdf_array::<50>("x", &inputs).expect("kdf"), expect);
    }

    #[test]
    fn kdf_input_framing_is_unambiguous() {
        let a = kdf("t", &[b"ab", b"c"], 32).expect("kdf");
        let b = kdf("t", &[b"a", b"bc"], 32).expect("kdf");
        let c = kdf("t", &[b"abc"], 32).expect("kdf");
        let d = kdf("t", &[], 32).expect("kdf");
        let e = kdf("t", &[b""], 32).expect("kdf");
        let all = [a, b, c, d, e];
        for i in 0..all.len() {
            for j in i + 1..all.len() {
                assert_ne!(all[i], all[j]);
            }
        }
        assert_ne!(kdf("ta", &[], 32), kdf("t", &[b"a"], 32));
    }

    #[test]
    fn kdf_rejects_bad_labels() {
        for label in ["", "a b", "a\0", "é", "\n"] {
            assert_eq!(kdf(label, &[], 8), Err(KdfError::InvalidLabel), "{label:?}");
        }
        assert!(kdf("deposit-div", &[], 8).is_ok());
    }

    #[test]
    fn kdf_field_reduces() {
        for p in [KOALABEAR_P, M31_P] {
            let raw = kdf("f", &[b"in"], 8 * 9).expect("kdf");
            let elems = kdf_field("f", &[b"in"], 9, p).expect("kdf_f");
            assert_eq!(elems.len(), 9);
            for (k, e) in elems.iter().enumerate() {
                let mut c = [0u8; 8];
                c.copy_from_slice(&raw[8 * k..8 * k + 8]);
                assert_eq!(u64::from(*e), u64::from_le_bytes(c) % u64::from(p));
                assert!(*e < p);
            }
        }
        assert_eq!(kdf_field("f", &[], 0, M31_P), Ok(vec![]));
        assert!(matches!(
            kdf_field("f", &[], 1, 101),
            Err(KdfError::Modulus(_))
        ));
        assert_eq!(
            kdf_field("f", &[], MAX_FIELD_ELEMENTS + 1, M31_P),
            Err(KdfError::TooManyElements {
                n: MAX_FIELD_ELEMENTS + 1
            })
        );
    }

    #[test]
    fn labeled_hash() {
        let mut h = Sha3_384::new();
        Digest::update(&mut h, b"krado/v1/txidhello");
        let expect: Id = h.finalize().into();
        assert_eq!(sha3_labeled(Sha3Label::Txid, b"hello"), expect);
        assert_eq!(
            sha3_labeled_parts(Sha3Label::Txid, &[b"he", b"llo"]),
            expect
        );
        // Retired labels are never used again (01 §1.3: `bucket-offset` D109, `epoch-key` D108,
        // `registry` D132).
        for a in Sha3Label::ALL {
            assert!(!["bucket-offset", "epoch-key", "registry"].contains(&a.as_str()));
        }
        // No label is a prefix of another.
        for a in Sha3Label::ALL {
            for b in Sha3Label::ALL {
                if a != b {
                    assert!(!b.as_str().starts_with(a.as_str()), "{a:?} prefixes {b:?}");
                }
            }
        }
    }
}
