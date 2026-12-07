//! Channels and first contact (spec 03 §3.2–3.3).
//!
//! ```text
//! tag_n = KDF("tag", K, n, 8)
//! mask  = KDF("out-mask", K, n, rho, 8)
//! rcm   = KDF_F("out-rcm", K, n, rho, 9)
//! enc_v = v XOR mask                          (v as 8 bytes little-endian)
//!
//! eseed    = KDF("encaps", out_a, nf_0, j, SHA3-256(FullAddress), r, 64)
//! (ct, ss) = XWing.EncapsDerand(xwing_pk, eseed)
//! K        = KDF("contact", ss, 32),  n = 0
//! ```
//!
//! `n` and `j` are 4-byte little-endian KDF inputs; `rho` and `nf_0` are given as their
//! canonical 36-byte encodings; `SHA3-256(FullAddress)` is the plain (unlabelled) SHA3-256 of
//! the 1268-byte full-address payload (a KDF input, not a chain id: it stays SHA3-256, D340).

use kd_crypto::address::FullAddress;
use kd_crypto::kdf::{self, u32_input};
use kd_crypto::kem::{SharedSecret, XWingCiphertext, XWingDecapsKey, XWingSecretKey};
use kd_crypto::poseidon::{DigestFe, WideFe};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{Result, digest_bytes};
use crate::keys::kdf_f;
use crate::note::Note;

/// A channel secret `K` (32 bytes). Zeroised on drop; `Debug` is redacted; `==` is
/// constant-time. Not `Copy`: copies of a secret are explicit (`clone`).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ChannelKey([u8; 32]);

impl ChannelKey {
    /// Wraps the 32 secret bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The secret bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for ChannelKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl ConstantTimeEq for ChannelKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl PartialEq for ChannelKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for ChannelKey {}

impl core::fmt::Debug for ChannelKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ChannelKey(<redacted>)")
    }
}
/// Length of the fresh first-contact randomness `r`.
pub const FIRST_CONTACT_RANDOMNESS_BYTES: usize = 32;

/// `tag_n = KDF("tag", K, n, 8)`.
pub fn tag(k: &ChannelKey, n: u32) -> Result<[u8; 8]> {
    Ok(kdf::kdf_array("tag", &[k.as_bytes(), &u32_input(n)])?)
}

/// `mask = KDF("out-mask", K, n, rho, 8)`.
pub fn mask(k: &ChannelKey, n: u32, rho: &DigestFe) -> Result<[u8; 8]> {
    Ok(kdf::kdf_array(
        "out-mask",
        &[k.as_bytes(), &u32_input(n), &digest_bytes(rho)],
    )?)
}

/// `rcm = KDF_F("out-rcm", K, n, rho, 9)`.
pub fn rcm(k: &ChannelKey, n: u32, rho: &DigestFe) -> Result<DigestFe> {
    kdf_f(
        "out-rcm",
        &[k.as_bytes(), &u32_input(n), &digest_bytes(rho)],
    )
}

/// `enc_v = v XOR mask` with `v` as 8 little-endian bytes.
#[must_use]
pub fn enc_v(v: u64, mask: &[u8; 8]) -> [u8; 8] {
    (v ^ u64::from_le_bytes(*mask)).to_le_bytes()
}

/// Inverse of [`enc_v`].
#[must_use]
pub fn dec_v(enc: &[u8; 8], mask: &[u8; 8]) -> u64 {
    u64::from_le_bytes(*enc) ^ u64::from_le_bytes(*mask)
}

/// Contact channel secret `K = KDF("contact", ss, 32)`.
pub fn contact_key(ss: &SharedSecret) -> Result<ChannelKey> {
    let mut k = ChannelKey([0u8; 32]);
    kdf::kdf_into("contact", &[ss.as_bytes()], &mut k.0)?;
    Ok(k)
}

/// `eseed = KDF("encaps", out_a, nf_0, j, SHA3-256(FullAddress), r, 64)`.
pub fn encaps_seed(
    out_a: &[u8; 32],
    nf0: &DigestFe,
    j: u32,
    address: &FullAddress,
    r: &[u8; FIRST_CONTACT_RANDOMNESS_BYTES],
) -> Result<[u8; 64]> {
    let addr_hash = kdf::sha3_256(&address.to_bytes());
    Ok(kdf::kdf_array(
        "encaps",
        &[out_a, &digest_bytes(nf0), &u32_input(j), &addr_hash, r],
    )?)
}

/// Payer side of a first contact. `Debug` is redacted (`eseed` and `K` are secrets); the secrets
/// are zeroised on drop; `==` is constant-time in the secrets.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct FirstContact {
    /// `eseed` (stored by the wallet for payment proofs).
    pub eseed: [u8; 64],
    /// X-Wing ciphertext carried by the output.
    #[zeroize(skip)]
    pub ct: XWingCiphertext,
    /// The new contact channel secret `K` (counter `n = 0`).
    pub key: ChannelKey,
}

impl ConstantTimeEq for FirstContact {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.eseed.ct_eq(&other.eseed)
            & self.key.ct_eq(&other.key)
            & self.ct.as_bytes().ct_eq(other.ct.as_bytes())
    }
}

impl PartialEq for FirstContact {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for FirstContact {}

impl core::fmt::Debug for FirstContact {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FirstContact")
            .field("ct", &self.ct)
            .finish_non_exhaustive()
    }
}

/// Builds a first contact to `address` for output `j` of a transaction with first nullifier
/// `nf_0`, paid from the account with outgoing root `out_a`. The 32 bytes of fresh randomness
/// `r` are drawn from the operating system's CSPRNG (spec 03 §3.3).
pub fn first_contact(
    out_a: &[u8; 32],
    nf0: &DigestFe,
    j: u32,
    address: &FullAddress,
) -> Result<FirstContact> {
    let mut r = [0u8; FIRST_CONTACT_RANDOMNESS_BYTES];
    getrandom::fill(&mut r).map_err(|_| crate::crypto::CryptoError::Randomness)?;
    first_contact_derand(out_a, nf0, j, address, &r)
}

/// Deterministic variant of [`first_contact`] with caller-supplied `r`. Only for test vectors
/// and for re-deriving a stored first contact; never call it with reused randomness.
pub fn first_contact_derand(
    out_a: &[u8; 32],
    nf0: &DigestFe,
    j: u32,
    address: &FullAddress,
    r: &[u8; FIRST_CONTACT_RANDOMNESS_BYTES],
) -> Result<FirstContact> {
    let eseed = zeroize::Zeroizing::new(encaps_seed(out_a, nf0, j, address, r)?);
    let (ct, ss) = address.kem_pk.encapsulate_derand(&eseed)?;
    Ok(FirstContact {
        eseed: *eseed,
        ct,
        key: contact_key(&ss)?,
    })
}

/// Recipient side, low level: the contact key from a first-contact ciphertext. A wrong key
/// yields an unrelated `K` (ML-KEM implicit rejection). Callers MUST check the tag and `cm`;
/// prefer [`scan_first_contact`].
pub fn receive_first_contact(sk: &XWingSecretKey, ct: &XWingCiphertext) -> Result<ChannelKey> {
    contact_key(&sk.decapsulate(ct)?)
}

/// [`scan_first_contact`] with an expanded decapsulation key (no key expansion per trial; the
/// wallet keeps one [`XWingDecapsKey`] per watched subaddress).
pub fn scan_first_contact_expanded(
    dk: &XWingDecapsKey,
    ct: &XWingCiphertext,
    out_tag: &[u8; 8],
    pd: &WideFe,
    rho: &DigestFe,
    enc: &[u8; 8],
    cm: &kd_crypto::poseidon::WideFe,
) -> Result<Option<(ChannelKey, Note)>> {
    let Ok(ss) = dk.decapsulate(ct) else {
        return Ok(None);
    };
    check_first_contact(&ss, out_tag, pd, rho, enc, cm)
}

fn check_first_contact(
    ss: &SharedSecret,
    out_tag: &[u8; 8],
    pd: &WideFe,
    rho: &DigestFe,
    enc: &[u8; 8],
    cm: &kd_crypto::poseidon::WideFe,
) -> Result<Option<(ChannelKey, Note)>> {
    let k = contact_key(ss)?;
    if tag(&k, 0)? != *out_tag {
        return Ok(None);
    }
    Ok(open_channel_output(&k, 0, pd, rho, enc, cm)?.map(|note| (k, note)))
}

/// Recipient side (spec 07 §7.1 step 3): try a first-contact output with one subaddress key.
/// Returns the channel key and the note only if decapsulation succeeds, `tag_0` matches **and**
/// `cm` verifies for `pd`. Decapsulation failures (e.g. a hostile ciphertext with a low-order
/// X25519 component) are "not for me", never an error that could stop scanning.
pub fn scan_first_contact(
    sk: &XWingSecretKey,
    ct: &XWingCiphertext,
    out_tag: &[u8; 8],
    pd: &WideFe,
    rho: &DigestFe,
    enc: &[u8; 8],
    cm: &kd_crypto::poseidon::WideFe,
) -> Result<Option<(ChannelKey, Note)>> {
    let Ok(ss) = sk.decapsulate(ct) else {
        return Ok(None);
    };
    check_first_contact(&ss, out_tag, pd, rho, enc, cm)
}

/// The on-chain values of a channel output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChannelOutput {
    /// The note (with `rcm` derived from the channel).
    pub note: Note,
    /// `tag_n`.
    pub tag: [u8; 8],
    /// `enc_v`.
    pub enc_v: [u8; 8],
}

/// Payer side: the note and on-chain fields of a payment of `v` to `pd` over `(K, n)` with the
/// output's `rho`.
pub fn channel_output(
    k: &ChannelKey,
    n: u32,
    pd: &WideFe,
    v: u64,
    rho: &DigestFe,
) -> Result<ChannelOutput> {
    let note = Note {
        pd: *pd,
        v,
        rho: *rho,
        rcm: rcm(k, n, rho)?,
    };
    Ok(ChannelOutput {
        note,
        tag: tag(k, n)?,
        enc_v: enc_v(v, &mask(k, n, rho)?),
    })
}

/// Recipient side: decrypts `enc_v` and verifies `cm` for the expected destination `pd`.
/// Returns the note if the commitment matches, `None` otherwise.
pub fn open_channel_output(
    k: &ChannelKey,
    n: u32,
    pd: &WideFe,
    rho: &DigestFe,
    enc: &[u8; 8],
    cm: &kd_crypto::poseidon::WideFe,
) -> Result<Option<Note>> {
    let note = Note {
        pd: *pd,
        v: dec_v(enc, &mask(k, n, rho)?),
        rho: *rho,
        rcm: rcm(k, n, rho)?,
    };
    Ok((note.commitment()? == *cm).then_some(note))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::SpendingKey;
    use kd_crypto::poseidon::Fe;

    #[test]
    fn first_contact_and_channel_roundtrip() {
        let payer = SpendingKey::from_master(&[1u8; 64], 0).expect("payer");
        let recipient = SpendingKey::from_master(&[2u8; 64], 0).expect("recipient");
        let addr = recipient.ivk().full_address(3).expect("addr");
        let nf0 = [Fe::reduce_u32(42); 9];
        let fc = first_contact_derand(payer.fvk().out(), &nf0, 1, &addr, &[9u8; 32]).expect("fc");
        let (sk3, _) = recipient.ivk().kem_keypair(3).expect("kp");
        assert_eq!(receive_first_contact(&sk3, &fc.ct), Ok(fc.key.clone()));
        let (sk0, _) = recipient.ivk().kem_keypair(0).expect("kp");
        assert_ne!(
            receive_first_contact(&sk0, &fc.ct).ok(),
            Some(fc.key.clone())
        );
        assert!(!format!("{fc:?}{:?}", fc.key).contains(&format!("{}", fc.key.as_bytes()[0])));
        // Fresh randomness changes eseed.
        assert_ne!(
            encaps_seed(payer.fvk().out(), &nf0, 1, &addr, &[8u8; 32]),
            Ok(fc.eseed)
        );

        let pd = recipient.ivk().subaddress_pd(3).expect("pd");
        let rho = crate::note::output_rho(&nf0, 1).expect("rho");
        let out = channel_output(&fc.key, 0, &pd, 123_456_789, &rho).expect("out");
        let cm = out.note.commitment().expect("cm");
        assert_eq!(
            open_channel_output(&fc.key, 0, &pd, &rho, &out.enc_v, &cm),
            Ok(Some(out.note))
        );
        assert_eq!(
            open_channel_output(&fc.key, 1, &pd, &rho, &out.enc_v, &cm),
            Ok(None)
        );
        assert_eq!(dec_v(&enc_v(77, &[5; 8]), &[5; 8]), 77);
        assert_ne!(tag(&fc.key, 0), tag(&fc.key, 1));

        // The expanded-key scan finds the same channel and note.
        let (dk3, _) = sk3.expand().expect("expand");
        let fc_out = channel_output(&fc.key, 0, &pd, 5, &rho).expect("out");
        let fc_cm = fc_out.note.commitment().expect("cm");
        let found = scan_first_contact_expanded(
            &dk3,
            &fc.ct,
            &fc_out.tag,
            &pd,
            &rho,
            &fc_out.enc_v,
            &fc_cm,
        )
        .expect("scan");
        assert_eq!(found, Some((fc.key.clone(), fc_out.note)));
        assert_eq!(
            scan_first_contact(&sk3, &fc.ct, &fc_out.tag, &pd, &rho, &fc_out.enc_v, &fc_cm),
            Ok(found)
        );
    }

    #[test]
    fn channel_key_zeroizes() {
        let mut k = ChannelKey::from_bytes([7; 32]);
        assert_eq!(k, ChannelKey::from([7; 32]));
        assert_ne!(k, ChannelKey::from([8; 32]));
        k.zeroize();
        assert_eq!(k.as_bytes(), &[0u8; 32]);
        assert_eq!(format!("{k:?}"), "ChannelKey(<redacted>)");
    }
}
