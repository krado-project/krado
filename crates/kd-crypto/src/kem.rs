//! X-Wing KEM (ML-KEM-768 + X25519), spec 01 §1.4.
//!
//! Thin wrapper over `libcrux-kem` (`Algorithm::XWingKemDraft06`), whose ML-KEM is the
//! formally verified libcrux implementation. `draft-connolly-cfrg-xwing-kem-06` through
//! `-11` (the latest revision) specify the same algorithm and the same test vectors;
//! the wrapper is checked against them in `tests/xwing_draft_vectors.rs`.
//!
//! * Key generation is deterministic from a 32-byte seed (seed-form decapsulation key).
//! * Encapsulation is derandomised: the caller supplies 64 bytes
//!   (`eseed = ML-KEM randomness (32) ‖ X25519 ephemeral secret (32)`), built as in 03 §3.3.
//! * [`XWingPublicKey::from_bytes`] performs the FIPS 203 encapsulation-key check
//!   (every coefficient of the ML-KEM key is canonical, i.e. `< q`).
//!
//! * [`XWingDecapsKey`] is the expanded decapsulation key (ML-KEM-768 decapsulation key ‖
//!   X25519 secret, 2432 bytes). Wallets expand each subaddress key once and keep it, so trial
//!   decapsulation of first-contact outputs (07 §7.1 step 3) does not re-run ML-KEM key
//!   generation per output.
//!
//! Secret types ([`XWingSecretKey`], [`XWingDecapsKey`], [`SharedSecret`]) are zeroised on drop,
//! compare in constant time and have redacted `Debug` output.
//!
//! Deviation of the underlying implementation from the draft: when the X25519 shared
//! secret is all-zero (a low-order point in the public key or ciphertext), libcrux
//! reports an error instead of producing a shared secret. Encapsulation then returns
//! [`KemError::Encapsulation`] and decapsulation [`KemError::Decapsulation`]; callers
//! treat the latter as "not addressed to this key".

use core::fmt;

use libcrux_kem::{Algorithm, PublicKey, XWing};
use libcrux_traits::kem::arrayref::Kem;
use subtle::{Choice, ConstantTimeEq};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

const ALG: Algorithm = Algorithm::XWingKemDraft06;

/// Public (encapsulation) key length.
pub const PUBLIC_KEY_LEN: usize = 1216;
/// Ciphertext length.
pub const CIPHERTEXT_LEN: usize = 1120;
/// Shared secret length.
pub const SHARED_SECRET_LEN: usize = 32;
/// Seed-form decapsulation key length.
pub const SEED_LEN: usize = 32;
/// Length of the caller-supplied encapsulation randomness.
pub const ENCAPS_RANDOMNESS_LEN: usize = 64;
/// Length of the expanded decapsulation key (ML-KEM-768 decapsulation key 2400 ‖ X25519
/// secret 32).
pub const DECAPS_KEY_LEN: usize = 2432;

/// Errors of the KEM module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum KemError {
    /// The public key has the wrong length or fails the FIPS 203 encapsulation-key check.
    #[error("invalid X-Wing public key")]
    InvalidPublicKey,
    /// The ciphertext has the wrong length.
    #[error("invalid X-Wing ciphertext length {len}")]
    InvalidCiphertext {
        /// Length of the rejected input.
        len: usize,
    },
    /// Key generation failed (not expected for any seed).
    #[error("X-Wing key generation failed")]
    KeyGeneration,
    /// Encapsulation failed (e.g. low-order X25519 component in the public key).
    #[error("X-Wing encapsulation failed")]
    Encapsulation,
    /// Decapsulation failed (e.g. low-order X25519 component in the ciphertext).
    #[error("X-Wing decapsulation failed")]
    Decapsulation,
}

/// A 32-byte X-Wing shared secret. `Debug` is redacted; zeroised on drop; constant-time `==`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SharedSecret([u8; SHARED_SECRET_LEN]);

impl ConstantTimeEq for SharedSecret {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SharedSecret {}

impl SharedSecret {
    /// The secret bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

/// Seed-form X-Wing decapsulation key. `Debug` is redacted; zeroised on drop; constant-time
/// `==`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct XWingSecretKey {
    seed: [u8; SEED_LEN],
}

impl ConstantTimeEq for XWingSecretKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.seed.ct_eq(&other.seed)
    }
}

impl PartialEq for XWingSecretKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for XWingSecretKey {}

/// Expanded X-Wing decapsulation key (ML-KEM-768 decapsulation key ‖ clamped X25519 secret),
/// derived once from an [`XWingSecretKey`]. Heap-allocated (2432 bytes), zeroised on drop,
/// `Debug` redacted, constant-time `==`.
#[derive(Clone)]
pub struct XWingDecapsKey {
    dk: Box<[u8; DECAPS_KEY_LEN]>,
}

impl Zeroize for XWingDecapsKey {
    fn zeroize(&mut self) {
        self.dk.as_mut_slice().zeroize();
    }
}

impl Drop for XWingDecapsKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for XWingDecapsKey {}

impl ConstantTimeEq for XWingDecapsKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.dk[..].ct_eq(&other.dk[..])
    }
}

impl PartialEq for XWingDecapsKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for XWingDecapsKey {}

impl fmt::Debug for XWingDecapsKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XWingDecapsKey(<redacted>)")
    }
}

impl XWingDecapsKey {
    /// Decapsulates `ct` with the expanded key (no key expansion). Same results as
    /// [`XWingSecretKey::decapsulate`]: implicit rejection for foreign ciphertexts, an error
    /// for an all-zero X25519 shared secret.
    pub fn decapsulate(&self, ct: &XWingCiphertext) -> Result<SharedSecret, KemError> {
        let mut ss = SharedSecret([0u8; SHARED_SECRET_LEN]);
        <XWing as Kem<
            PUBLIC_KEY_LEN,
            DECAPS_KEY_LEN,
            CIPHERTEXT_LEN,
            SHARED_SECRET_LEN,
            SEED_LEN,
            ENCAPS_RANDOMNESS_LEN,
        >>::decaps(&mut ss.0, &ct.bytes, &self.dk)
        .map_err(|_| KemError::Decapsulation)?;
        Ok(ss)
    }
}

impl fmt::Debug for XWingSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XWingSecretKey(<redacted>)")
    }
}

/// A validated X-Wing encapsulation key (1216 bytes: ML-KEM-768 key ‖ X25519 key).
#[derive(Clone, PartialEq, Eq)]
pub struct XWingPublicKey {
    bytes: [u8; PUBLIC_KEY_LEN],
}

impl fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XWingPublicKey(")?;
        for b in &self.bytes[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "…)")
    }
}

/// An X-Wing ciphertext (1120 bytes: ML-KEM-768 ciphertext ‖ X25519 ephemeral key).
#[derive(Clone, PartialEq, Eq)]
pub struct XWingCiphertext {
    bytes: [u8; CIPHERTEXT_LEN],
}

impl fmt::Debug for XWingCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XWingCiphertext(")?;
        for b in &self.bytes[..8] {
            write!(f, "{b:02x}")?;
        }
        write!(f, "…)")
    }
}

fn to_array<const N: usize>(v: &[u8]) -> Option<[u8; N]> {
    v.try_into().ok()
}

impl XWingSecretKey {
    /// Wraps a 32-byte seed (X-Wing seed-form decapsulation key).
    #[must_use]
    pub const fn from_seed(seed: [u8; SEED_LEN]) -> Self {
        Self { seed }
    }

    /// The seed bytes.
    #[must_use]
    pub const fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// Expands the seed into the decapsulation key and the public key (X-Wing key generation).
    pub fn expand(&self) -> Result<(XWingDecapsKey, XWingPublicKey), KemError> {
        let mut dk = XWingDecapsKey {
            dk: Box::new([0u8; DECAPS_KEY_LEN]),
        };
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        <XWing as Kem<
            PUBLIC_KEY_LEN,
            DECAPS_KEY_LEN,
            CIPHERTEXT_LEN,
            SHARED_SECRET_LEN,
            SEED_LEN,
            ENCAPS_RANDOMNESS_LEN,
        >>::keygen(&mut pk, &mut dk.dk, &self.seed)
        .map_err(|_| KemError::KeyGeneration)?;
        Ok((dk, XWingPublicKey { bytes: pk }))
    }

    /// Derives the matching public key.
    pub fn public_key(&self) -> Result<XWingPublicKey, KemError> {
        Ok(self.expand()?.1)
    }

    /// Decapsulates `ct`. ML-KEM uses implicit rejection, so a ciphertext for another
    /// key yields an unrelated secret rather than an error.
    ///
    /// This expands the key on every call; to decapsulate many ciphertexts, expand once with
    /// [`XWingSecretKey::expand`] and use [`XWingDecapsKey::decapsulate`].
    pub fn decapsulate(&self, ct: &XWingCiphertext) -> Result<SharedSecret, KemError> {
        self.expand()?.0.decapsulate(ct)
    }
}

/// Deterministic key generation from a 32-byte seed.
pub fn keypair_from_seed(
    seed: [u8; SEED_LEN],
) -> Result<(XWingSecretKey, XWingPublicKey), KemError> {
    let sk = XWingSecretKey::from_seed(seed);
    let pk = sk.public_key()?;
    Ok((sk, pk))
}

impl XWingPublicKey {
    /// Decodes and validates a public key: exact length, the FIPS 203 encapsulation-key
    /// (modulus) check of the ML-KEM-768 component, and rejection of small-order X25519 keys.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KemError> {
        let arr = to_array::<PUBLIC_KEY_LEN>(bytes).ok_or(KemError::InvalidPublicKey)?;
        PublicKey::decode(ALG, &arr).map_err(|_| KemError::InvalidPublicKey)?;
        let key = Self { bytes: arr };
        // Reject small-order X25519 halves: for them the X25519 shared secret is all-zero for
        // every ephemeral key, which libcrux reports as an encapsulation error. Such an address
        // could never be paid, so it is refused at decode time.
        key.encapsulate_derand(&[0x5a; ENCAPS_RANDOMNESS_LEN])
            .map_err(|_| KemError::InvalidPublicKey)?;
        Ok(key)
    }

    /// The encoded key.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.bytes
    }

    /// Derandomised encapsulation with caller-supplied randomness
    /// (`ML-KEM randomness (32) ‖ X25519 ephemeral secret (32)`). The randomness MUST
    /// never repeat (03 §3.3).
    pub fn encapsulate_derand(
        &self,
        randomness: &[u8; ENCAPS_RANDOMNESS_LEN],
    ) -> Result<(XWingCiphertext, SharedSecret), KemError> {
        let pk = PublicKey::decode(ALG, &self.bytes).map_err(|_| KemError::InvalidPublicKey)?;
        let (ss, ct) = pk
            .encapsulate_derand(randomness)
            .map_err(|_| KemError::Encapsulation)?;
        let ct = to_array::<CIPHERTEXT_LEN>(&ct.encode()).ok_or(KemError::Encapsulation)?;
        let ss = to_array::<SHARED_SECRET_LEN>(&ss.encode()).ok_or(KemError::Encapsulation)?;
        Ok((XWingCiphertext { bytes: ct }, SharedSecret(ss)))
    }
}

impl XWingCiphertext {
    /// Decodes a ciphertext (any 1120-byte string is a well-formed ciphertext).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KemError> {
        let bytes = to_array::<CIPHERTEXT_LEN>(bytes)
            .ok_or(KemError::InvalidCiphertext { len: bytes.len() })?;
        Ok(Self { bytes })
    }

    /// The encoded ciphertext.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; CIPHERTEXT_LEN] {
        &self.bytes
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn seed(tag: u8) -> [u8; 32] {
        core::array::from_fn(|i| tag ^ (i as u8).wrapping_mul(7))
    }

    #[test]
    fn roundtrip_and_determinism() {
        let (sk, pk) = keypair_from_seed(seed(1)).expect("keygen");
        let (_, pk2) = keypair_from_seed(seed(1)).expect("keygen");
        assert_eq!(pk, pk2);
        assert_eq!(pk.as_bytes().len(), PUBLIC_KEY_LEN);
        let r = [7u8; 64];
        let (ct, ss) = pk.encapsulate_derand(&r).expect("encaps");
        let (ct2, ss2) = pk.encapsulate_derand(&r).expect("encaps");
        assert_eq!((ct.clone(), ss.clone()), (ct2, ss2));
        assert_eq!(sk.decapsulate(&ct).expect("decaps"), ss);
        let ct_rt = XWingCiphertext::from_bytes(ct.as_bytes()).expect("ct");
        assert_eq!(sk.decapsulate(&ct_rt).expect("decaps"), ss);
        assert_eq!(XWingPublicKey::from_bytes(pk.as_bytes()), Ok(pk.clone()));
        // A different key decapsulates to an unrelated secret (implicit rejection).
        let (sk_other, _) = keypair_from_seed(seed(2)).expect("keygen");
        assert_ne!(sk_other.decapsulate(&ct).expect("decaps"), ss);
        // Different randomness, different ciphertext.
        let (ct3, ss3) = pk.encapsulate_derand(&[8u8; 64]).expect("encaps");
        assert_ne!(ct3, ct);
        assert_ne!(ss3, ss);
        assert!(!format!("{ss:?}{sk:?}").contains("07"));
    }

    /// The seed-form decapsulation of the libcrux high-level API (re-expands per call).
    fn decaps_reference(seed: &[u8; 32], ct: &XWingCiphertext) -> Option<[u8; 32]> {
        let sk = libcrux_kem::PrivateKey::decode(ALG, seed).ok()?;
        let ct = libcrux_kem::Ct::decode(ALG, ct.as_bytes()).ok()?;
        let ss = ct.decapsulate(&sk).ok()?;
        to_array::<32>(&ss.encode())
    }

    #[test]
    fn expanded_key_matches_seed_form() {
        for tag in 0..4u8 {
            let sk = XWingSecretKey::from_seed(seed(tag));
            let (dk, pk) = sk.expand().expect("expand");
            let (_, pk_ref) = libcrux_kem::key_gen_derand(ALG, sk.seed()).expect("keygen");
            assert_eq!(pk.as_bytes().as_slice(), pk_ref.encode().as_slice());
            assert_eq!(sk.public_key().expect("pk"), pk);
            let (ct, ss) = pk.encapsulate_derand(&[tag; 64]).expect("encaps");
            assert_eq!(dk.decapsulate(&ct).expect("decaps"), ss);
            assert_eq!(sk.decapsulate(&ct).expect("decaps"), ss);
            assert_eq!(decaps_reference(sk.seed(), &ct), Some(*ss.as_bytes()));
            // A foreign ciphertext: implicit rejection, identical to the reference.
            let (_, other) = keypair_from_seed(seed(tag ^ 0x80)).expect("keygen");
            let (ct2, _) = other.encapsulate_derand(&[9; 64]).expect("encaps");
            assert_eq!(
                dk.decapsulate(&ct2).ok().map(|s| *s.as_bytes()),
                decaps_reference(sk.seed(), &ct2)
            );
            assert_eq!(format!("{dk:?}"), "XWingDecapsKey(<redacted>)");
        }
    }

    #[test]
    fn secrets_zeroize_and_compare_in_constant_time() {
        let mut sk = XWingSecretKey::from_seed(seed(6));
        let (mut dk, _) = sk.expand().expect("expand");
        assert!(bool::from(sk.ct_eq(&sk.clone())));
        assert!(!bool::from(sk.ct_eq(&XWingSecretKey::from_seed(seed(7)))));
        assert_eq!(dk, dk.clone());
        sk.zeroize();
        assert_eq!(sk.seed(), &[0u8; 32]);
        dk.zeroize();
        assert!(dk.dk.iter().all(|b| *b == 0));
        let mut ss = SharedSecret([5; 32]);
        ss.zeroize();
        assert_eq!(ss.as_bytes(), &[0u8; 32]);
    }

    #[test]
    fn length_checks() {
        let (_, pk) = keypair_from_seed(seed(3)).expect("keygen");
        let b = pk.as_bytes();
        assert_eq!(
            XWingPublicKey::from_bytes(&b[..1215]),
            Err(KemError::InvalidPublicKey)
        );
        let mut long = b.to_vec();
        long.push(0);
        assert_eq!(
            XWingPublicKey::from_bytes(&long),
            Err(KemError::InvalidPublicKey)
        );
        assert_eq!(
            XWingPublicKey::from_bytes(&[]),
            Err(KemError::InvalidPublicKey)
        );
        assert_eq!(
            XWingCiphertext::from_bytes(&[0u8; 1119]),
            Err(KemError::InvalidCiphertext { len: 1119 })
        );
        assert!(XWingCiphertext::from_bytes(&[0u8; 1120]).is_ok());
    }

    #[test]
    fn fips203_encapsulation_key_check() {
        let (_, pk) = keypair_from_seed(seed(4)).expect("keygen");
        // The first 12-bit coefficient := 0xfff >= q = 3329.
        let mut bad = *pk.as_bytes();
        bad[0] = 0xff;
        bad[1] |= 0x0f;
        assert_eq!(
            XWingPublicKey::from_bytes(&bad),
            Err(KemError::InvalidPublicKey)
        );
        // The last coefficient of the ML-KEM part (bytes 1150..1152 hold its top bits).
        let mut bad = *pk.as_bytes();
        bad[1150] |= 0xf0;
        bad[1151] = 0xff;
        assert_eq!(
            XWingPublicKey::from_bytes(&bad),
            Err(KemError::InvalidPublicKey)
        );
        // q itself (0xd01) is rejected, q - 1 (0xd00) accepted.
        let mut edge = *pk.as_bytes();
        edge[0] = 0x01;
        edge[1] = (edge[1] & 0xf0) | 0x0d;
        assert_eq!(
            XWingPublicKey::from_bytes(&edge),
            Err(KemError::InvalidPublicKey)
        );
        edge[0] = 0x00;
        assert!(XWingPublicKey::from_bytes(&edge).is_ok());
        // The ρ seed (last 32 bytes of the ML-KEM key) and the X25519 key are not checked.
        let mut ok = *pk.as_bytes();
        ok[1152..1216].fill(0xff);
        assert!(XWingPublicKey::from_bytes(&ok).is_ok());
    }

    /// The address decoder applies the FIPS 203 encapsulation-key (modulus) check to every
    /// 12-bit coefficient of the ML-KEM-768 vector `t` (01 §1.6).
    #[test]
    fn public_key_modulus_check() {
        const MLKEM_Q: u16 = 3329;
        let (_, pk) = keypair_from_seed(seed(6)).expect("keygen");
        let good = *pk.as_bytes();
        assert!(XWingPublicKey::from_bytes(&good).is_ok());
        assert!(XWingPublicKey::from_bytes(&good[..1215]).is_err());
        // Every coefficient position, both halves of a 3-byte group, at q and 0xfff.
        for i in 0..768usize {
            for v in [MLKEM_Q, 0xfff] {
                let mut b = good;
                let g = (i / 2) * 3;
                if i % 2 == 0 {
                    b[g] = (v & 0xff) as u8;
                    b[g + 1] = (b[g + 1] & 0xf0) | (v >> 8) as u8;
                } else {
                    b[g + 1] = (b[g + 1] & 0x0f) | ((v & 0x0f) << 4) as u8;
                    b[g + 2] = (v >> 4) as u8;
                }
                assert!(
                    XWingPublicKey::from_bytes(&b).is_err(),
                    "coefficient {i} = {v}"
                );
            }
        }
    }

    #[test]
    fn low_order_x25519_is_an_error_not_a_panic() {
        let (sk, pk) = keypair_from_seed(seed(5)).expect("keygen");
        let (ct, _) = pk.encapsulate_derand(&[1u8; 64]).expect("encaps");
        let mut bytes = *ct.as_bytes();
        bytes[1088..].fill(0);
        let ct = XWingCiphertext::from_bytes(&bytes).expect("ct");
        assert_eq!(sk.decapsulate(&ct), Err(KemError::Decapsulation));
        let (dk, _) = sk.expand().expect("expand");
        assert_eq!(dk.decapsulate(&ct), Err(KemError::Decapsulation));
        let mut pkb = *pk.as_bytes();
        pkb[1184..].fill(0);
        // The ML-KEM part is valid, but the small-order X25519 half is refused at decode time.
        assert_eq!(
            XWingPublicKey::from_bytes(&pkb).map(|_| ()),
            Err(KemError::InvalidPublicKey)
        );
        let mut one = *pk.as_bytes();
        one[1184..].fill(0);
        one[1184] = 1; // u = 1, also small order
        assert_eq!(
            XWingPublicKey::from_bytes(&one).map(|_| ()),
            Err(KemError::InvalidPublicKey)
        );
    }
}
