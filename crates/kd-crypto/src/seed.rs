//! 26-word seed (spec 02 §2.1, M1a brief, D341).
//!
//! ```text
//! payload       = entropy (256 bits) ‖ birthday (10 bits) ‖ features (3 bits)      269 bits, MSB-first
//! payload_bytes = payload packed MSB-first into 34 bytes, last 3 bits zero
//! checksum      = first 17 bits of SHA3-384("krado/v1/seed-checksum" ‖ payload_bytes)
//! words         = (payload ‖ checksum) split into 26 groups of 11 bits, MSB-first,
//!                 each indexing the BIP-39 English wordlist
//! master        = KDF("master", [entropy, passphrase_utf8], 64)
//! ```

use core::fmt;

use subtle::{Choice, ConstantTimeEq};
use thiserror::Error;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::bip39_english::WORDS;
use crate::kdf::{self, KdfError, Sha3Label, sha3_labeled};

/// Entropy bytes (256 bits, Grover ≈ 2^128; D341).
pub const ENTROPY_BYTES: usize = 32;
/// Number of words of a seed phrase (286 bits).
pub const WORD_COUNT: usize = 26;
/// Checksum bits.
pub const CHECKSUM_BITS: usize = 17;
/// Bytes of the packed payload (269 bits).
pub const PAYLOAD_BYTES: usize = 34;
/// Largest birthday value (10 bits).
pub const MAX_BIRTHDAY: u16 = (1 << 10) - 1;
/// Largest value of the 3-bit features field.
pub const MAX_FEATURES: u8 = (1 << 3) - 1;
/// The only features value supported in v1.
pub const FEATURES_V1: u8 = 0;
/// Length of the derived master secret.
pub const MASTER_BYTES: usize = 64;
/// Seconds per birthday month (02 §2.1).
pub const BIRTHDAY_MONTH_SECONDS: u64 = 2_629_746;

const ENTROPY_BITS: usize = 8 * ENTROPY_BYTES;
const PAYLOAD_BITS: usize = ENTROPY_BITS + 10 + 3;
const BITS_BYTES: usize = 36; // 286 bits
const _: () = assert!(PAYLOAD_BITS + CHECKSUM_BITS == 11 * WORD_COUNT);
const _: () = assert!(
    PAYLOAD_BYTES == PAYLOAD_BITS.div_ceil(8) && BITS_BYTES == (11 * WORD_COUNT).div_ceil(8)
);

/// Errors of the seed module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SeedError {
    /// The phrase does not have exactly 26 words.
    #[error("expected {WORD_COUNT} words, got {count}")]
    WrongWordCount {
        /// Number of words seen (capped at 27).
        count: usize,
    },
    /// A word is not in the BIP-39 English list.
    #[error("word {index} is not in the BIP-39 English wordlist")]
    UnknownWord {
        /// Position of the offending word (0-based).
        index: usize,
    },
    /// The checksum does not match.
    #[error("invalid seed checksum")]
    InvalidChecksum,
    /// The features field is not supported by this version.
    #[error("unsupported seed version (features = {features})")]
    UnsupportedVersion {
        /// The decoded or requested features value.
        features: u8,
    },
    /// The birthday does not fit in 10 bits.
    #[error("birthday {birthday} exceeds {MAX_BIRTHDAY}")]
    BirthdayOutOfRange {
        /// The rejected value.
        birthday: u16,
    },
    /// Key derivation failed.
    #[error(transparent)]
    Kdf(#[from] KdfError),
}

/// A v1 wallet seed: 256 bits of entropy, a 10-bit birthday and 3 feature bits.
///
/// The `Debug` implementation redacts the entropy; equality is constant-time; the entropy is
/// zeroised on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Seed {
    entropy: [u8; ENTROPY_BYTES],
    birthday: u16,
    features: u8,
}

impl ConstantTimeEq for Seed {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.entropy.ct_eq(&other.entropy)
            & self.birthday.ct_eq(&other.birthday)
            & self.features.ct_eq(&other.features)
    }
}

impl PartialEq for Seed {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Seed {}

/// The 64-byte master secret (02 §2.1). Zeroised on drop; `Debug` is redacted; equality is
/// constant-time.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterSecret([u8; MASTER_BYTES]);

impl MasterSecret {
    /// Wraps raw master bytes (e.g. read back from an encrypted wallet file).
    #[must_use]
    pub const fn from_bytes(bytes: [u8; MASTER_BYTES]) -> Self {
        Self(bytes)
    }

    /// The secret bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; MASTER_BYTES] {
        &self.0
    }
}

impl ConstantTimeEq for MasterSecret {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for MasterSecret {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for MasterSecret {}

impl fmt::Debug for MasterSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterSecret(<redacted>)")
    }
}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Seed")
            .field("entropy", &"<redacted>")
            .field("birthday", &self.birthday)
            .field("features", &self.features)
            .finish()
    }
}

/// Writes the `nbits` low bits of `value` MSB-first at bit offset `pos`.
fn put_bits(buf: &mut [u8], pos: usize, nbits: usize, value: u32) {
    for k in 0..nbits {
        let bit = (value >> (nbits - 1 - k)) & 1;
        let p = pos + k;
        if let Some(byte) = buf.get_mut(p / 8) {
            #[allow(clippy::cast_possible_truncation)] // bit is 0 or 1
            let b = bit as u8;
            *byte |= b << (7 - (p % 8));
        }
    }
}

/// Reads `nbits` bits MSB-first from bit offset `pos`.
fn get_bits(buf: &[u8], pos: usize, nbits: usize) -> u32 {
    let mut v = 0u32;
    for k in 0..nbits {
        let p = pos + k;
        let bit = buf.get(p / 8).map_or(0, |byte| (byte >> (7 - (p % 8))) & 1);
        v = (v << 1) | u32::from(bit);
    }
    v
}

impl Seed {
    /// Builds a seed. The birthday must be `<= 1023` and, in v1, `features` must be 0.
    pub fn new(
        entropy: [u8; ENTROPY_BYTES],
        birthday: u16,
        features: u8,
    ) -> Result<Self, SeedError> {
        if birthday > MAX_BIRTHDAY {
            return Err(SeedError::BirthdayOutOfRange { birthday });
        }
        if features != FEATURES_V1 {
            return Err(SeedError::UnsupportedVersion { features });
        }
        Ok(Self {
            entropy,
            birthday,
            features,
        })
    }

    /// The 256-bit entropy.
    #[must_use]
    pub const fn entropy(&self) -> &[u8; ENTROPY_BYTES] {
        &self.entropy
    }

    /// Months since genesis (not secret, not an input to `master`).
    #[must_use]
    pub const fn birthday(&self) -> u16 {
        self.birthday
    }

    /// Feature / version bits (0 in v1).
    #[must_use]
    pub const fn features(&self) -> u8 {
        self.features
    }

    /// The 269-bit payload packed MSB-first into 34 bytes (last 3 bits zero).
    #[must_use]
    pub fn payload_bytes(&self) -> [u8; PAYLOAD_BYTES] {
        let mut out = [0u8; PAYLOAD_BYTES];
        out[..ENTROPY_BYTES].copy_from_slice(&self.entropy);
        put_bits(&mut out, ENTROPY_BITS, 10, u32::from(self.birthday));
        put_bits(&mut out, ENTROPY_BITS + 10, 3, u32::from(self.features));
        out
    }

    /// The 17-bit checksum.
    #[must_use]
    pub fn checksum(&self) -> u32 {
        checksum_of(&Zeroizing::new(self.payload_bytes()))
    }

    fn bits(&self) -> Zeroizing<[u8; BITS_BYTES]> {
        let mut bits = Zeroizing::new([0u8; BITS_BYTES]);
        let payload = Zeroizing::new(self.payload_bytes());
        bits[..PAYLOAD_BYTES].copy_from_slice(&payload[..]);
        put_bits(
            &mut bits[..],
            PAYLOAD_BITS,
            CHECKSUM_BITS,
            checksum_of(&payload),
        );
        bits
    }

    /// The 26 words of the seed phrase.
    #[must_use]
    pub fn to_words(&self) -> [&'static str; WORD_COUNT] {
        let bits = self.bits();
        let mut words = [""; WORD_COUNT];
        for (i, w) in words.iter_mut().enumerate() {
            // An 11-bit value always indexes the 2048-word list.
            let idx = get_bits(&bits[..], 11 * i, 11) as usize;
            *w = WORDS.get(idx).copied().unwrap_or_default();
        }
        words
    }

    /// The seed phrase: the 26 words separated by single spaces.
    #[must_use]
    pub fn to_phrase(&self) -> String {
        self.to_words().join(" ")
    }

    /// Decodes 26 words (exact lowercase BIP-39 English words).
    ///
    /// Validates the word count, every word, the checksum, and that features = 0.
    pub fn from_words(words: &[&str]) -> Result<Self, SeedError> {
        if words.len() != WORD_COUNT {
            return Err(SeedError::WrongWordCount { count: words.len() });
        }
        let mut bits = Zeroizing::new([0u8; BITS_BYTES]);
        for (index, word) in words.iter().enumerate() {
            let idx = WORDS
                .binary_search(word)
                .map_err(|_| SeedError::UnknownWord { index })?;
            #[allow(clippy::cast_possible_truncation)] // idx < 2048
            put_bits(&mut bits[..], 11 * index, 11, idx as u32);
        }
        #[allow(clippy::cast_possible_truncation)] // 10 and 3 bits
        let (birthday, features) = (
            get_bits(&bits[..], ENTROPY_BITS, 10) as u16,
            get_bits(&bits[..], ENTROPY_BITS + 10, 3) as u8,
        );
        let checksum = get_bits(&bits[..], PAYLOAD_BITS, CHECKSUM_BITS);
        let mut candidate = Self {
            entropy: [0u8; ENTROPY_BYTES],
            birthday,
            features,
        };
        candidate.entropy.copy_from_slice(&bits[..ENTROPY_BYTES]);
        if candidate.checksum() != checksum {
            return Err(SeedError::InvalidChecksum);
        }
        if features != FEATURES_V1 {
            return Err(SeedError::UnsupportedVersion { features });
        }
        Ok(candidate)
    }

    /// Decodes a whitespace-separated phrase (see [`Seed::from_words`]).
    pub fn from_phrase(phrase: &str) -> Result<Self, SeedError> {
        // Bound the work on untrusted input: at most WORD_COUNT + 1 words are collected.
        let words: Vec<&str> = phrase.split_whitespace().take(WORD_COUNT + 1).collect();
        Self::from_words(&words)
    }

    /// `master = KDF("master", [entropy, UTF-8(NFKD(passphrase))], 64)`; the empty
    /// passphrase is the empty byte string. The passphrase is NFKD-normalised as in
    /// BIP-39.
    pub fn master(&self, passphrase: &str) -> Result<MasterSecret, SeedError> {
        let normalized: Zeroizing<String> = Zeroizing::new(passphrase.nfkd().collect());
        let mut out = MasterSecret([0u8; MASTER_BYTES]);
        kdf::kdf_into(
            "master",
            &[&self.entropy, normalized.as_bytes()],
            &mut out.0,
        )?;
        Ok(out)
    }
}

fn checksum_of(payload_bytes: &[u8; PAYLOAD_BYTES]) -> u32 {
    let h = sha3_labeled(Sha3Label::SeedChecksum, payload_bytes);
    (u32::from(h[0]) << 9) | (u32::from(h[1]) << 1) | (u32::from(h[2]) >> 7)
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn wordlist_is_official() {
        let mut joined = WORDS.join("\n");
        joined.push('\n');
        let digest = Sha256::digest(joined.as_bytes());
        assert_eq!(
            hex::encode(digest),
            "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
        );
        assert!(WORDS.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
    }

    fn entropy(tag: u8) -> [u8; ENTROPY_BYTES] {
        core::array::from_fn(|i| tag.wrapping_mul(31).wrapping_add(i as u8))
    }

    #[test]
    fn roundtrip() {
        for (tag, birthday) in [(0u8, 0u16), (1, 1), (2, 1023), (3, 512), (4, 77)] {
            let s = Seed::new(entropy(tag), birthday, 0).expect("seed");
            let words = s.to_words();
            assert_eq!(Seed::from_words(&words), Ok(s.clone()));
            assert_eq!(Seed::from_phrase(&s.to_phrase()), Ok(s.clone()));
            assert_eq!(
                Seed::from_phrase(&format!("  {}\n", words.join("\t "))),
                Ok(s.clone())
            );
        }
        // All-zero / all-one entropy.
        for e in [[0u8; ENTROPY_BYTES], [0xff; ENTROPY_BYTES]] {
            let s = Seed::new(e, MAX_BIRTHDAY, 0).expect("seed");
            assert_eq!(Seed::from_words(&s.to_words()), Ok(s));
        }
    }

    #[test]
    fn bit_layout() {
        let s = Seed::new([0u8; ENTROPY_BYTES], 0b11_0000_0001, 0).expect("seed");
        let p = s.payload_bytes();
        assert_eq!(p[32], 0b1100_0000);
        assert_eq!(p[33], 0b0100_0000);
        // Entropy occupies the first 256 bits verbatim.
        let s = Seed::new(entropy(9), 0, 0).expect("seed");
        assert_eq!(&s.payload_bytes()[..32], &entropy(9));
        assert_eq!(&s.payload_bytes()[32..], &[0, 0]);
        // First word = top 11 bits of entropy.
        let e = s.entropy();
        let idx = (usize::from(e[0]) << 3) | (usize::from(e[1]) >> 5);
        assert_eq!(s.to_words()[0], WORDS[idx]);
        // Bits 269..286 are the checksum; its low 11 bits are exactly the last word, its top
        // 6 bits the low bits of word 24.
        let c = s.checksum() as usize;
        assert!(c < 1 << 17);
        assert_eq!(s.to_words()[25], WORDS[c & 0x7ff]);
        let w24 = WORDS.binary_search(&s.to_words()[24]).expect("word");
        assert_eq!(w24 & 0x3f, c >> 11);
    }

    #[test]
    fn rejects() {
        let s = Seed::new(entropy(5), 100, 0).expect("seed");
        let words = s.to_words();
        assert_eq!(
            Seed::from_words(&words[..25]),
            Err(SeedError::WrongWordCount { count: 25 })
        );
        assert_eq!(
            Seed::from_words(&words[..24]),
            Err(SeedError::WrongWordCount { count: 24 })
        );
        let mut w27 = words.to_vec();
        w27.push("abandon");
        assert_eq!(
            Seed::from_words(&w27),
            Err(SeedError::WrongWordCount { count: 27 })
        );
        let long = format!("{} abandon abandon", s.to_phrase());
        assert_eq!(
            Seed::from_phrase(&long),
            Err(SeedError::WrongWordCount { count: 27 })
        );
        let mut bad = words;
        bad[7] = "notaword";
        assert_eq!(
            Seed::from_words(&bad),
            Err(SeedError::UnknownWord { index: 7 })
        );
        bad[7] = "Abandon";
        assert_eq!(
            Seed::from_words(&bad),
            Err(SeedError::UnknownWord { index: 7 })
        );
        // Swap the last word for another: the checksum (or features) must catch it.
        let mut bad = words;
        let last = WORDS.binary_search(&bad[25]).expect("word");
        bad[25] = WORDS[(last + 1) % 2048];
        assert!(matches!(
            Seed::from_words(&bad),
            Err(SeedError::InvalidChecksum | SeedError::UnsupportedVersion { .. })
        ));
        assert_eq!(
            Seed::new(entropy(1), 1024, 0),
            Err(SeedError::BirthdayOutOfRange { birthday: 1024 })
        );
        assert_eq!(
            Seed::new(entropy(1), 0, 1),
            Err(SeedError::UnsupportedVersion { features: 1 })
        );
    }

    #[test]
    fn nonzero_features_rejected_with_valid_checksum() {
        for features in 1..=MAX_FEATURES {
            let s = Seed {
                entropy: entropy(3),
                birthday: 42,
                features,
            };
            assert_eq!(
                Seed::from_words(&s.to_words()),
                Err(SeedError::UnsupportedVersion { features })
            );
        }
    }

    #[test]
    fn checksum_detects_every_single_word_change_mostly() {
        // Any single-word substitution changes the payload or the checksum; with a 17-bit
        // checksum, the probability of acceptance is ~2^-17. Check that none slips through.
        let s = Seed::new(entropy(11), 3, 0).expect("seed");
        let words = s.to_words();
        let mut accepted = 0;
        for i in 0..WORD_COUNT {
            for delta in [1usize, 2, 1000] {
                let mut w = words;
                let idx = WORDS.binary_search(&w[i]).expect("word");
                w[i] = WORDS[(idx + delta) % 2048];
                if Seed::from_words(&w).is_ok() {
                    accepted += 1;
                }
            }
        }
        assert_eq!(accepted, 0, "{accepted} corrupted phrases accepted");
    }

    #[test]
    fn master_derivation() {
        let s = Seed::new(entropy(2), 7, 0).expect("seed");
        let m0 = s.master("").expect("master");
        let expect = kdf::kdf_array::<64>("master", &[&entropy(2), b""]).expect("kdf");
        assert_eq!(m0.as_bytes(), &expect);
        assert_eq!(format!("{m0:?}"), "MasterSecret(<redacted>)");
        assert_ne!(m0, s.master("x").expect("master"));
        // Birthday is not an input to master.
        let s2 = Seed::new(entropy(2), 8, 0).expect("seed");
        assert_eq!(m0, s2.master("").expect("master"));
        assert!(!format!("{s:?}").contains(&format!("{:?}", &entropy(2)[0..4])));
    }

    #[test]
    fn zeroize_wipes_secrets() {
        let mut s = Seed::new(entropy(6), 9, 0).expect("seed");
        s.zeroize();
        assert_eq!(s.entropy(), &[0u8; ENTROPY_BYTES]);
        let mut m = Seed::new(entropy(6), 9, 0)
            .expect("seed")
            .master("")
            .expect("master");
        assert_ne!(m.as_bytes(), &[0u8; MASTER_BYTES]);
        m.zeroize();
        assert_eq!(m.as_bytes(), &[0u8; MASTER_BYTES]);
    }

    #[test]
    fn constant_time_equality() {
        let a = Seed::new(entropy(7), 1, 0).expect("seed");
        let b = Seed::new(entropy(7), 2, 0).expect("seed");
        assert!(bool::from(a.ct_eq(&a.clone())));
        assert!(!bool::from(a.ct_eq(&b)));
        assert_ne!(a, b);
    }

    #[test]
    fn passphrase_is_nfkd_normalised() {
        let s = Seed::new(entropy(4), 0, 0).expect("seed");
        // U+00E9 (precomposed) and "e" + U+0301 (decomposed) are NFKD-equal.
        let composed = s.master("caf\u{e9}").expect("master");
        let decomposed = s.master("cafe\u{301}").expect("master");
        assert_eq!(composed, decomposed);
        let expect =
            kdf::kdf_array::<64>("master", &[&entropy(4), "cafe\u{301}".as_bytes()]).expect("kdf");
        assert_eq!(composed.as_bytes(), &expect);
        // Compatibility decomposition: U+FB01 (ﬁ ligature) → "fi".
        assert_eq!(
            s.master("\u{fb01}").expect("master"),
            s.master("fi").expect("master")
        );
    }
}
