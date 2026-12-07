//! Key material, subaddresses and deposit addresses (spec 02, 07 §7.4).
//!
//! A wallet holds one account's keys at one of three capability levels (02 §2.3): spending key
//! (from a 26-word seed), full viewing key, or incoming viewing key. Every account has owner
//! type 0 (02 §2.2; types 1 and 2 are reserved, D390). The set of *watched* subaddresses and deposit addresses is the issued/used range plus the gap limit
//! ([`crate::SUBADDRESS_GAP`], [`crate::DEPOSIT_GAP`]).
//!
//! All in-memory key material is zeroised on drop (the key types of `kd-core` / `kd-crypto`
//! wipe themselves; the seed phrase is held in [`Zeroizing`]). Each watched subaddress keeps its
//! **expanded** X-Wing decapsulation key, so first-contact trial decapsulation (07 §7.1 step 3)
//! never re-runs key expansion while scanning.

use std::collections::HashMap;

use kd_core::crypto::{digest_bytes, wide_bytes};
use kd_core::keys::{DepositAddress, Fvk, Ivk, MiningKey, SpendingKey};
use kd_core::types::{Digest, WideDigest};
use kd_crypto::address::Network;
use kd_crypto::kem::XWingDecapsKey;
use kd_crypto::poseidon::WideFe;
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
        /// The 26-word phrase (absent when created from a raw master).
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
            KeyMaterial::Full(fvk) => fvk.ivk(),
            KeyMaterial::Incoming(i) => i,
        }
    }

    /// The full viewing key, if available.
    pub fn fvk(&self) -> Option<&Fvk> {
        match self {
            KeyMaterial::Spending { key, .. } => Some(key.fvk()),
            KeyMaterial::Full(fvk) => Some(fvk),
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

    /// Whether the wallet can spend (it holds a spending key).
    pub fn can_spend(&self) -> bool {
        matches!(self, KeyMaterial::Spending { .. })
    }

    /// What a spending wallet puts into its inputs: its FVK and `sk` (canonical bytes).
    pub fn spend_parts(&self) -> Option<(&Fvk, Zeroizing<Digest>)> {
        match self {
            KeyMaterial::Spending { key, .. } => {
                Some((key.fvk(), Zeroizing::new(digest_bytes(key.sk()))))
            }
            _ => None,
        }
    }

    /// The seed phrase, if the material was created from one.
    pub fn phrase(&self) -> Option<&Zeroizing<String>> {
        match self {
            KeyMaterial::Spending { phrase, .. } => phrase.as_ref(),
            _ => None,
        }
    }

    /// Capability name.
    pub fn level(&self) -> &'static str {
        match self {
            KeyMaterial::Spending { .. } => "spending",
            KeyMaterial::Full(_) => "full-view",
            KeyMaterial::Incoming(_) => "incoming-view",
        }
    }
}

/// One watched subaddress.
#[derive(Clone)]
pub struct SubKey {
    /// `pd_{a,i}` (bytes).
    pub pd: WideDigest,
    /// `pd_{a,i}` (elements).
    pub pd_fe: WideFe,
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
    pub sub_map: HashMap<WideDigest, u32>,
    /// Number of watched deposit addresses.
    pub deposits_watched: u32,
    /// Number of X-Wing key expansions performed (one per watched subaddress).
    pub kem_expansions: u64,
    /// The account's mining key (02 §2.7).
    pub mining: MiningKey,
    /// `pd → j` for the watched mining destinations `0..mining_watched` (07 §7.12).
    pub mining_map: HashMap<WideDigest, u32>,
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
            let pd = wide_bytes(&pd_fe);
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
