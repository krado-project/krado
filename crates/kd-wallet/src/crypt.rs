//! Wallet encryption at rest (spec 07 §7.6).
//!
//! ```text
//! key    = Argon2id(password, salt, m_cost, t_cost, p_cost) → 32 bytes      (RFC 9106, v0x13)
//! header = "KDWALLET" ‖ version (3) ‖ kdf (1 = Argon2id v0x13)
//!          ‖ m_cost KiB (u32 le) ‖ t_cost (u32 le) ‖ p_cost (u32 le) ‖ salt (16)
//!          ‖ check_nonce (24) ‖ XChaCha20-Poly1305(key, check_nonce, 0^32, aad = CHECK_AAD ‖ header prefix)
//! record = nonce (24, random) ‖ XChaCha20-Poly1305(key, nonce, value, aad = RECORD_AAD ‖ table ‖ record key)
//! ```
//!
//! The header is stored in plaintext (the parameters are needed before the key exists); its
//! check ciphertext makes a wrong password a clean [`WalletError::WrongPassword`] instead of a
//! decoding failure later. Binding each record to its table and key (AAD) prevents moving
//! ciphertexts between records. In-memory wallets use a random key (no KDF).

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::{Result, WalletError};

/// Argon2id memory cost in KiB (64 MiB, the minimum of 07 §7.6).
pub const KDF_M_COST: u32 = 64 * 1024;
/// Argon2id passes.
pub const KDF_T_COST: u32 = 3;
/// Argon2id lanes.
pub const KDF_P_COST: u32 = 1;
/// Salt length.
pub const SALT_LEN: usize = 16;
/// XChaCha20-Poly1305 nonce length.
pub const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;

/// Largest accepted memory cost when opening a file (1 GiB): a tampered header must not make
/// the wallet allocate unbounded memory.
const MAX_M_COST: u32 = 1024 * 1024;
/// Largest accepted pass count when opening a file.
const MAX_T_COST: u32 = 64;
/// Largest accepted lane count when opening a file.
const MAX_P_COST: u32 = 64;

const MAGIC: &[u8; 8] = b"KDWALLET";
/// File format version: 3 = the record layouts of D369 (36/52-byte digests, wide `pd`, 48-byte
/// ids, 26-word seed; D369); version-1 and -2 files are refused (no migration: no network
/// existed).
const VERSION: u8 = 3;
const KDF_ARGON2ID_13: u8 = 1;
const PREFIX_LEN: usize = 8 + 1 + 1 + 12 + SALT_LEN;
const CHECK_LEN: usize = 32;
/// Length of the encoded header.
pub const HEADER_LEN: usize = PREFIX_LEN + NONCE_LEN + CHECK_LEN + TAG_LEN;

const CHECK_AAD: &[u8] = b"krado/v1/wallet-check";
const RECORD_AAD: &[u8] = b"krado/v1/wallet-record";

/// Key-derivation parameters stored in the file header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_cost: u32,
    /// Passes.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
    /// Random salt.
    pub salt: [u8; SALT_LEN],
}

impl KdfParams {
    /// Default parameters with a fresh random salt.
    pub fn generate() -> Result<Self> {
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| WalletError::Randomness)?;
        Ok(Self {
            m_cost: KDF_M_COST,
            t_cost: KDF_T_COST,
            p_cost: KDF_P_COST,
            salt,
        })
    }

    fn check_bounds(&self) -> Result<()> {
        let ok = (KDF_M_COST..=MAX_M_COST).contains(&self.m_cost)
            && (KDF_T_COST..=MAX_T_COST).contains(&self.t_cost)
            && (KDF_P_COST..=MAX_P_COST).contains(&self.p_cost);
        if ok {
            Ok(())
        } else {
            Err(WalletError::Corrupt(
                "key-derivation parameters out of range",
            ))
        }
    }

    fn prefix(&self) -> [u8; PREFIX_LEN] {
        let mut p = [0u8; PREFIX_LEN];
        p[..8].copy_from_slice(MAGIC);
        p[8] = VERSION;
        p[9] = KDF_ARGON2ID_13;
        p[10..14].copy_from_slice(&self.m_cost.to_le_bytes());
        p[14..18].copy_from_slice(&self.t_cost.to_le_bytes());
        p[18..22].copy_from_slice(&self.p_cost.to_le_bytes());
        p[22..].copy_from_slice(&self.salt);
        p
    }

    /// `Argon2id(password, salt)` → 32-byte file key.
    pub fn derive(&self, password: &[u8]) -> Result<Cipher> {
        self.check_bounds()?;
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32))
            .map_err(|_| WalletError::Corrupt("key-derivation parameters"))?;
        let mut key = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password, &self.salt, &mut key[..])
            .map_err(|_| {
                WalletError::Invalid("password cannot be used for key derivation".into())
            })?;
        Ok(Cipher::from_key(&key))
    }
}

/// The record cipher (XChaCha20-Poly1305 under the file key; the key is zeroised on drop by
/// the `chacha20poly1305` crate).
pub struct Cipher {
    aead: XChaCha20Poly1305,
}

impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cipher(<redacted>)")
    }
}

fn random_nonce() -> Result<[u8; NONCE_LEN]> {
    let mut n = [0u8; NONCE_LEN];
    getrandom::fill(&mut n).map_err(|_| WalletError::Randomness)?;
    Ok(n)
}

fn record_aad(table: u8, key: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(RECORD_AAD.len() + 1 + key.len());
    aad.extend_from_slice(RECORD_AAD);
    aad.push(table);
    aad.extend_from_slice(key);
    aad
}

impl Cipher {
    fn from_key(key: &[u8; 32]) -> Self {
        Self {
            aead: XChaCha20Poly1305::new(&(*key).into()),
        }
    }

    /// A random key (in-memory wallets).
    pub fn random() -> Result<Self> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut key[..]).map_err(|_| WalletError::Randomness)?;
        Ok(Self::from_key(&key))
    }

    fn seal(&self, aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
        let nonce = random_nonce()?;
        let ct = self
            .aead
            .encrypt(&XNonce::from(nonce), Payload { msg: plain, aad })
            .map_err(|_| WalletError::Corrupt("record encryption"))?;
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open(&self, aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return None;
        }
        let (nonce, ct) = sealed.split_at(NONCE_LEN);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
        self.aead
            .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
            .ok()
    }

    /// Encrypt the value of record `key` in table `table`.
    pub fn seal_record(&self, table: u8, key: &[u8], value: &[u8]) -> Result<Vec<u8>> {
        self.seal(&record_aad(table, key), value)
    }

    /// Decrypt the value of record `key` in table `table`.
    pub fn open_record(&self, table: u8, key: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        self.open(&record_aad(table, key), sealed)
            .ok_or(WalletError::Corrupt(
                "encrypted record fails authentication",
            ))
    }
}

/// Encode a new header for `params`, sealing the check value under `cipher`.
pub fn encode_header(params: &KdfParams, cipher: &Cipher) -> Result<Vec<u8>> {
    let prefix = params.prefix();
    let mut aad = CHECK_AAD.to_vec();
    aad.extend_from_slice(&prefix);
    let check = cipher.seal(&aad, &[0u8; CHECK_LEN])?;
    let mut out = prefix.to_vec();
    out.extend_from_slice(&check);
    debug_assert_eq!(out.len(), HEADER_LEN);
    Ok(out)
}

/// Parse a header's KDF parameters.
pub fn decode_header(h: &[u8]) -> Result<KdfParams> {
    let bad = WalletError::Corrupt("wallet file header");
    if h.len() != HEADER_LEN || &h[..8] != MAGIC {
        return Err(bad);
    }
    if h[8] != VERSION || h[9] != KDF_ARGON2ID_13 {
        return Err(WalletError::Corrupt("unsupported wallet file version"));
    }
    let u32_at = |i: usize| -> Result<u32> {
        Ok(u32::from_le_bytes(
            h.get(i..i + 4)
                .and_then(|b| b.try_into().ok())
                .ok_or(WalletError::Corrupt("wallet file header"))?,
        ))
    };
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&h[22..PREFIX_LEN]);
    let p = KdfParams {
        m_cost: u32_at(10)?,
        t_cost: u32_at(14)?,
        p_cost: u32_at(18)?,
        salt,
    };
    p.check_bounds()?;
    Ok(p)
}

/// Derive the key from `password` and check it against the header.
pub fn unlock(header: &[u8], password: &[u8]) -> Result<Cipher> {
    let params = decode_header(header)?;
    let cipher = params.derive(password)?;
    let mut aad = CHECK_AAD.to_vec();
    aad.extend_from_slice(&header[..PREFIX_LEN]);
    match cipher.open(&aad, &header[PREFIX_LEN..]) {
        Some(v) if v == [0u8; CHECK_LEN] => Ok(cipher),
        _ => Err(WalletError::WrongPassword),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_params() -> KdfParams {
        KdfParams::generate().expect("params")
    }

    #[test]
    fn header_roundtrip_and_wrong_password() {
        let p = fast_params();
        let c = p.derive(b"correct horse").expect("derive");
        let h = encode_header(&p, &c).expect("header");
        assert_eq!(decode_header(&h).expect("decode"), p);
        let c2 = unlock(&h, b"correct horse").expect("unlock");
        let sealed = c.seal_record(3, b"k", b"secret").expect("seal");
        assert_eq!(c2.open_record(3, b"k", &sealed).expect("open"), b"secret");
        assert!(matches!(
            unlock(&h, b"wrong"),
            Err(WalletError::WrongPassword)
        ));
        // Record binding: another table or key does not authenticate.
        assert!(c.open_record(4, b"k", &sealed).is_err());
        assert!(c.open_record(3, b"j", &sealed).is_err());
        let mut t = sealed.clone();
        *t.last_mut().expect("byte") ^= 1;
        assert!(c.open_record(3, b"k", &t).is_err());
        assert!(c.open_record(3, b"k", &sealed[..20]).is_err());
        // Fresh nonce per record.
        assert_ne!(sealed, c.seal_record(3, b"k", b"secret").expect("seal"));
        assert_eq!(&sealed[NONCE_LEN..].len(), &(6 + TAG_LEN));
    }

    #[test]
    fn header_tampering_is_detected() {
        let p = fast_params();
        let c = p.derive(b"pw").expect("derive");
        let h = encode_header(&p, &c).expect("header");
        // A different (still valid) parameter set derives another key → wrong password.
        let mut h2 = h.clone();
        h2[14] = 4; // t_cost 3 → 4
        assert!(matches!(
            unlock(&h2, b"pw"),
            Err(WalletError::WrongPassword)
        ));
        // Parameters below the minimum or absurdly large are refused before any KDF work.
        let mut weak = h.clone();
        weak[10..14].copy_from_slice(&1024u32.to_le_bytes());
        assert!(matches!(unlock(&weak, b"pw"), Err(WalletError::Corrupt(_))));
        let mut huge = h.clone();
        huge[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(unlock(&huge, b"pw"), Err(WalletError::Corrupt(_))));
        assert!(decode_header(&h[..10]).is_err());
        let mut magic = h;
        magic[0] = b'X';
        assert!(decode_header(&magic).is_err());
    }
}
