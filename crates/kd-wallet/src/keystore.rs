//! Key material, subaddresses and deposit addresses (spec 02, 07 §7.4).
//!
//! A wallet holds one account's keys at one of three capability levels (02 §2.3): spending key
//! (from a 24-word seed), full viewing key, or incoming viewing key. A spending wallet holds
//! either a type-0 account (`sk`) or an authorized account (owner type 1, 02 §2.8: the prover's
//! `nsk` and the type-1 FVK; the signing key belongs to the signer, [`crate::signer`]). The set of *watched*
//! subaddresses and deposit addresses is the issued/used range plus the gap limit
//! ([`crate::SUBADDRESS_GAP`], [`crate::DEPOSIT_GAP`]).
//!
//! All in-memory key material is zeroised on drop (the key types of `kd-core` / `kd-crypto`
//! wipe themselves; the seed phrase is held in [`Zeroizing`]). Each watched subaddress keeps its
//! **expanded** X-Wing decapsulation key, so first-contact trial decapsulation (07 §7.1 step 3)
//! never re-runs key expansion while scanning.

use std::collections::HashMap;

use kd_core::crypto::digest_bytes;
use kd_core::keys::{DepositAddress, Fvk, Ivk, MiningKey, SpendingKey, authorized_secrets};
use kd_core::types::Digest;
use kd_crypto::address::Network;
use kd_crypto::kdf::{self, u32_input};
use kd_crypto::kem::XWingDecapsKey;
use kd_crypto::poseidon::{self, DS_NK, DigestFe};
use kd_crypto::seed::{ENTROPY_BYTES, MasterSecret, Seed};
use zeroize::Zeroizing;

use crate::error::{Result, WalletError};

/// Key material of the wallet.
#[derive(Clone)]
pub enum KeyMaterial {
    /// Spending key derived from a seed.
    Spending {
        /// The account key.
        key: SpendingKey,
        /// The 24-word phrase (absent when created from a raw master).
        phrase: Option<Zeroizing<String>>,
    },
    /// An authorized account (owner type 1, 02 §2.8) derived from a seed: the prover's `nsk`
    /// and the type-1 FVK. The signing key is not held here: the in-process software signer
    /// ([`crate::signer::SoftwareSigner`]) derives it from `master` when it is first needed
    /// (key generation of height `height` takes a while), and `fvk` caches its auth root.
    Authorized {
        /// Account index `a`.
        account: u32,
        /// `nsk_a` (proves for the account's notes; useless without a signature).
        nsk: Zeroizing<DigestFe>,
        /// The type-1 full viewing key (`X_a = A_a`).
        fvk: Fvk,
        /// Tree height of the signing key.
        height: u8,
        /// The master secret (the software signer's key source).
        master: MasterSecret,
        /// The 24-word phrase (absent when created from a raw master).
        phrase: Option<Zeroizing<String>>,
    },
    /// Full viewing key (view-only, complete history).
    Full(Fvk),
    /// Incoming viewing key (view-only, incoming payments).
    Incoming(Ivk),
}

impl std::fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KeyMaterial::Spending { .. } => "KeyMaterial::Spending(<redacted>)",
            KeyMaterial::Authorized { .. } => "KeyMaterial::Authorized(<redacted>)",
            KeyMaterial::Full(_) => "KeyMaterial::Full(<redacted>)",
            KeyMaterial::Incoming(_) => "KeyMaterial::Incoming(<redacted>)",
        })
    }
}

impl KeyMaterial {
    /// From a seed phrase and passphrase; also returns the seed and the master secret.
    pub fn from_phrase(
        phrase: &str,
        passphrase: &str,
        account: u32,
    ) -> Result<(Self, Seed, MasterSecret)> {
        let seed = Seed::from_phrase(phrase)?;
        let master = seed.master(passphrase)?;
        let key = SpendingKey::from_master(master.as_bytes(), account)?;
        Ok((
            KeyMaterial::Spending {
                key,
                phrase: Some(Zeroizing::new(seed.to_phrase())),
            },
            seed,
            master,
        ))
    }

    /// The authorized account `account` of `master` (02 §2.8) whose signing key has the auth
    /// root `auth_root` (computed by the signer; it is not re-derived here).
    pub fn authorized(
        master: MasterSecret,
        account: u32,
        height: u8,
        auth_root: DigestFe,
        phrase: Option<Zeroizing<String>>,
    ) -> Result<Self> {
        let (nsk, _) = authorized_secrets(master.as_bytes(), account)?;
        let nk = poseidon::sponge_digest(DS_NK, &nsk[..])
            .map_err(|e| WalletError::Invalid(e.to_string()))?;
        let a = u32_input(account);
        let view = Zeroizing::new(
            kdf::kdf_array::<32>("view", &[master.as_bytes(), &a])
                .map_err(|e| WalletError::Invalid(e.to_string()))?,
        );
        let out = Zeroizing::new(
            kdf::kdf_array::<32>("out", &[master.as_bytes(), &a])
                .map_err(|e| WalletError::Invalid(e.to_string()))?,
        );
        let fvk = Fvk::from_parts_authorized(*view, *out, auth_root, nk)?;
        Ok(KeyMaterial::Authorized {
            account,
            nsk,
            fvk,
            height,
            master,
            phrase,
        })
    }

    /// A fresh seed with OS randomness.
    pub fn generate_seed(birthday: u16) -> Result<Seed> {
        let mut entropy = Zeroizing::new([0u8; ENTROPY_BYTES]);
        getrandom::fill(&mut entropy[..]).map_err(|_| WalletError::Randomness)?;
        Ok(Seed::new(*entropy, birthday, 0)?)
    }

    /// Parse an exported viewing key (`kdv…` / `kdx…`).
    pub fn from_viewing_key(network: Network, s: &str) -> Result<Self> {
        if let Ok(f) = Fvk::decode(network, s) {
            return Ok(KeyMaterial::Full(f));
        }
        Ivk::decode(network, s)
            .map(KeyMaterial::Incoming)
            .map_err(|e| WalletError::Address(e.to_string()))
    }

    /// The incoming viewing key.
    pub fn ivk(&self) -> &Ivk {
        match self {
            KeyMaterial::Spending { key, .. } => key.ivk(),
            KeyMaterial::Authorized { fvk, .. } | KeyMaterial::Full(fvk) => fvk.ivk(),
            KeyMaterial::Incoming(i) => i,
        }
    }

    /// The full viewing key, if available.
    pub fn fvk(&self) -> Option<&Fvk> {
        match self {
            KeyMaterial::Spending { key, .. } => Some(key.fvk()),
            KeyMaterial::Authorized { fvk, .. } | KeyMaterial::Full(fvk) => Some(fvk),
            KeyMaterial::Incoming(_) => None,
        }
    }

    /// The type-0 spending key, if available.
    pub fn spending(&self) -> Option<&SpendingKey> {
        match self {
            KeyMaterial::Spending { key, .. } => Some(key),
            _ => None,
        }
    }

    /// Whether the wallet can spend (a type-0 spending key or an authorized account; the
    /// latter also needs its signer).
    pub fn can_spend(&self) -> bool {
        matches!(
            self,
            KeyMaterial::Spending { .. } | KeyMaterial::Authorized { .. }
        )
    }

    /// What a spending wallet puts into its inputs: its FVK, the input secret (`sk` of a type-0
    /// account, `nsk` of an authorized one, canonical bytes) and whether the inputs are
    /// authorized (owner type 1).
    pub fn spend_parts(&self) -> Option<(&Fvk, Zeroizing<Digest>, bool)> {
        match self {
            KeyMaterial::Spending { key, .. } => {
                Some((key.fvk(), Zeroizing::new(digest_bytes(key.sk())), false))
            }
            KeyMaterial::Authorized { fvk, nsk, .. } => {
                Some((fvk, Zeroizing::new(digest_bytes(nsk)), true))
            }
            _ => None,
        }
    }

    /// The owner type of the account (0 key, 1 authorized; 02 §2.2), if the material holds a
    /// full viewing key (an incoming viewing key does not tell).
    pub fn owner_type(&self) -> Option<u8> {
        self.fvk().map(Fvk::owner_type)
    }

    /// The seed phrase, if the material was created from one.
    pub fn phrase(&self) -> Option<&Zeroizing<String>> {
        match self {
            KeyMaterial::Spending { phrase, .. } | KeyMaterial::Authorized { phrase, .. } => {
                phrase.as_ref()
            }
            _ => None,
        }
    }

    /// Capability name (an authorized account with its signer can spend: `"spending"`; see
    /// [`Self::owner_type`]).
    pub fn level(&self) -> &'static str {
        match self {
            KeyMaterial::Spending { .. } | KeyMaterial::Authorized { .. } => "spending",
            KeyMaterial::Full(_) => "full-view",
            KeyMaterial::Incoming(_) => "incoming-view",
        }
    }
}

/// One watched subaddress.
#[derive(Clone)]
pub struct SubKey {
    /// `pd_{a,i}` (bytes).
    pub pd: Digest,
    /// `pd_{a,i}` (elements).
    pub pd_fe: DigestFe,
    /// Expanded X-Wing decapsulation key (expanded once, reused for every trial).
    pub dk: XWingDecapsKey,
}

impl std::fmt::Debug for SubKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SubKey(<redacted>)")
    }
}

/// Keys plus the derived, watched address sets.
#[derive(Debug)]
pub struct Keystore {
    /// Key material.
    pub material: KeyMaterial,
    /// Network of the addresses.
    pub network: Network,
    /// Watched subaddresses `0..subs.len()`.
    pub subs: Vec<SubKey>,
    /// `pd → i` for watched subaddresses (coinbase detection).
    pub sub_map: HashMap<Digest, u32>,
    /// Number of watched deposit addresses.
    pub deposits_watched: u32,
    /// Number of X-Wing key expansions performed (one per watched subaddress).
    pub kem_expansions: u64,
    /// The account's mining key (02 §2.7).
    pub mining: MiningKey,
    /// `pd → j` for the watched mining destinations `0..mining_watched` (07 §7.12).
    pub mining_map: HashMap<Digest, u32>,
    /// Number of watched mining destinations.
    pub mining_watched: u32,
}

impl Keystore {
    /// Build with `subs` watched subaddresses.
    pub fn new(material: KeyMaterial, network: Network, subs: u32) -> Result<Self> {
        let mining = material.ivk().mining_key()?;
        let mut k = Self {
            mining,
            mining_map: HashMap::new(),
            mining_watched: 0,
            material,
            network,
            subs: Vec::new(),
            sub_map: HashMap::new(),
            deposits_watched: 0,
            kem_expansions: 0,
        };
        k.watch_subaddresses(subs)?;
        Ok(k)
    }

    /// Extend the watched subaddresses to `0..count`.
    pub fn watch_subaddresses(&mut self, count: u32) -> Result<()> {
        let ivk = self.material.ivk().clone();
        while (self.subs.len() as u64) < u64::from(count) {
            let i =
                u32::try_from(self.subs.len()).map_err(|_| WalletError::Invalid("index".into()))?;
            let pd_fe = ivk.subaddress_pd(i)?;
            let (dk, _) = ivk.kem_decaps_key(i)?;
            self.kem_expansions += 1;
            let pd = digest_bytes(&pd_fe);
            self.sub_map.insert(pd, i);
            self.subs.push(SubKey { pd, pd_fe, dk });
        }
        Ok(())
    }

    /// Extend the watched mining destinations to `0..count`.
    pub fn watch_mining(&mut self, count: u32) -> Result<()> {
        while self.mining_watched < count {
            let j = self.mining_watched;
            self.mining_map.insert(self.mining.pd_bytes(j)?, j);
            self.mining_watched += 1;
        }
        Ok(())
    }

    /// Deposit address `j`.
    pub fn deposit(&self, j: u32) -> Result<DepositAddress> {
        Ok(self.material.ivk().deposit_address(j)?)
    }
}
