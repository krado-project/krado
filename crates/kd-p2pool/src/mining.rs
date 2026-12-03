//! Payout destinations from a wallet mining key (02 §2.7, 07 §7.12, D167).

use kd_core::keys::MiningKey;
use kd_crypto::address::Network;

use crate::payout::PdSource;
use crate::share::Pd;

/// The mining destinations `pd_{a,j}` of a mining key.
#[derive(Debug)]
pub struct MiningKeySource(MiningKey);

impl MiningKeySource {
    /// From a key.
    pub fn new(key: MiningKey) -> Self {
        Self(key)
    }

    /// Decodes `kdm1…` (mainnet) or `kdmt1…` (testnet and devnets).
    pub fn decode(s: &str, mainnet: bool) -> Result<Self, String> {
        let net = if mainnet {
            Network::Mainnet
        } else {
            Network::Testnet
        };
        MiningKey::decode(net, s.trim())
            .map(Self)
            .map_err(|e| format!("mining key: {e}"))
    }

    /// Destination `j`.
    pub fn destination(&self, j: u32) -> Result<Pd, String> {
        self.0.pd_bytes(j).map_err(|e| format!("mining key: {e}"))
    }
}

impl PdSource for MiningKeySource {
    fn pd(&self, j: u32) -> Option<Pd> {
        self.0.pd_bytes(j).ok()
    }
}
