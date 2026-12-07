//! Share-chain parameters and the chain identity `consensus_id` (spec 06 §6.12.1, D165, D169).

use kd_core::wire::Writer;
use sha3::{Digest, Sha3_256};

/// Label of the side-data commitment (01 §1.3).
pub const SIDE_TAG: &[u8] = b"krado/v1/p2pool-side";
/// Label of the split seed (01 §1.3).
pub const SPLIT_TAG: &[u8] = b"krado/v1/p2pool-split";
/// KDF label of the chain identity.
pub const CHAIN_KDF_LABEL: &str = "p2pool-chain";
/// Longest chain name.
pub const MAX_NAME_LEN: usize = 32;

/// The parameters of one share chain (06 §6.12.1). Every field is part of `consensus_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainParams {
    /// Chain name (1–32 printable ASCII bytes).
    pub name: String,
    /// Target share interval `T_S` in seconds.
    pub t_s: u64,
    /// PPLNS window weight `K` in main difficulties.
    pub k: u64,
    /// Most shares in the PPLNS and retarget windows (`W_MAX`).
    pub w_max: u64,
    /// `UNCLE_DEPTH`.
    pub uncle_depth: u64,
    /// `MAX_UNCLES`.
    pub max_uncles: u64,
    /// `UNCLE_PENALTY` in percent (≤ 100).
    pub uncle_penalty: u64,
    /// `MIN_SHARE_DIFFICULTY` (≥ 1).
    pub min_share_difficulty: u128,
    /// `Q`, the quanta of the sampled split.
    pub q: u32,
    /// `SPLIT_VERSION`.
    pub split_version: u64,
}

/// Invalid parameters.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid share-chain parameters: {0}")]
pub struct ParamsError(pub &'static str);

/// Hard upper bounds that keep every walk and allocation bounded whatever the parameters.
pub const MAX_W_MAX: u64 = 1 << 16;
/// Upper bound on `MAX_UNCLES` (one byte in `SideData`, and walks stay bounded).
pub const MAX_MAX_UNCLES: u64 = 16;
/// Upper bound on `UNCLE_DEPTH`.
pub const MAX_UNCLE_DEPTH: u64 = 64;
/// Upper bound on `Q` (with 4 × 128 payee outputs a coinbase stays within 1 024 outputs).
pub const MAX_Q: u32 = 512;

impl ChainParams {
    /// The `main` chain of mainnet and testnet (06 §6.12.1, D165).
    pub fn main() -> Self {
        Self {
            name: "main".into(),
            t_s: 30,
            k: 2,
            w_max: 2160,
            uncle_depth: 3,
            max_uncles: 4,
            uncle_penalty: 10,
            min_share_difficulty: 100_000,
            q: 256,
            split_version: 1,
        }
    }

    /// The `main` chain of a devnet (`MIN_SHARE_DIFFICULTY = 16`).
    pub fn devnet() -> Self {
        Self {
            min_share_difficulty: 16,
            ..Self::main()
        }
    }

    /// Checks the bounds every implementation relies on.
    pub fn check(&self) -> Result<(), ParamsError> {
        let n = self.name.as_bytes();
        if n.is_empty() || n.len() > MAX_NAME_LEN || !n.iter().all(|b| (0x21..=0x7e).contains(b)) {
            return Err(ParamsError("chain name"));
        }
        if self.t_s == 0 || self.k == 0 {
            return Err(ParamsError("T_S and K must be positive"));
        }
        if self.w_max == 0 || self.w_max > MAX_W_MAX {
            return Err(ParamsError("W_MAX out of range"));
        }
        if self.uncle_depth > MAX_UNCLE_DEPTH || self.max_uncles > MAX_MAX_UNCLES {
            return Err(ParamsError("uncle bounds"));
        }
        if self.uncle_penalty > 100 {
            return Err(ParamsError("UNCLE_PENALTY above 100"));
        }
        if self.min_share_difficulty == 0 {
            return Err(ParamsError("MIN_SHARE_DIFFICULTY is zero"));
        }
        if self.q == 0 || self.q > MAX_Q {
            return Err(ParamsError("Q out of range"));
        }
        Ok(())
    }

    /// `chain_params` (06 §6.12.1).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        let name = self.name.as_bytes();
        w.u8(u8::try_from(name.len()).unwrap_or(u8::MAX));
        w.bytes(name);
        w.varint(self.t_s);
        w.varint(self.k);
        w.varint(self.w_max);
        w.varint(self.uncle_depth);
        w.varint(self.max_uncles);
        w.varint(self.uncle_penalty);
        w.varint_u128(self.min_share_difficulty);
        w.varint(u64::from(self.q));
        w.varint(self.split_version);
        w.into_bytes()
    }

    /// `consensus_id = KDF("p2pool-chain", network_id, chain_params, 32)`.
    pub fn consensus_id(&self, network_id: &[u8; 32]) -> [u8; 32] {
        // Fails only for inputs longer than 4 GiB.
        kd_crypto::kdf::kdf_array::<32>(CHAIN_KDF_LABEL, &[network_id, &self.encode()])
            .unwrap_or([0; 32])
    }

    /// `PRUNE_DEPTH = 2 · W_MAX + UNCLE_DEPTH + 6` (06 §6.12.3).
    pub fn prune_depth(&self) -> u64 {
        2 * self.w_max + self.uncle_depth + 6
    }
}

/// `SHA3-256(tag ‖ part_0 ‖ part_1 ‖ …)`.
pub fn tagged_hash(tag: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(tag);
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// `seed = SHA3-256("krado/v1/p2pool-split" ‖ consensus_id ‖ prev_id ‖ parent)` (06 §6.12.5).
pub fn split_seed(
    consensus_id: &[u8; 32],
    prev_id: &[u8; kd_core::field::ID_BYTES],
    parent: &[u8; kd_core::field::ID_BYTES],
) -> [u8; 32] {
    tagged_hash(SPLIT_TAG, &[consensus_id, prev_id, parent])
}

#[cfg(test)]
mod tests {
    use super::*;
    use kd_crypto::kdf::Sha3Label;

    #[test]
    fn params_check() {
        ChainParams::main().check().expect("main");
        ChainParams::devnet().check().expect("devnet");
        let mut p = ChainParams::main();
        p.name = "a b".into();
        assert!(p.check().is_err());
        p.name = "x".repeat(33);
        assert!(p.check().is_err());
        let p = ChainParams {
            q: 0,
            ..ChainParams::main()
        };
        assert!(p.check().is_err());
        assert_eq!(ChainParams::main().prune_depth(), 4329);
    }

    #[test]
    fn consensus_id_covers_every_parameter() {
        let net = [7u8; 32];
        let base = ChainParams::main();
        let id = base.consensus_id(&net);
        assert_ne!(id, base.consensus_id(&[8u8; 32]));
        let variants = [
            ChainParams {
                name: "mini".into(),
                ..base.clone()
            },
            ChainParams {
                t_s: 31,
                ..base.clone()
            },
            ChainParams {
                k: 3,
                ..base.clone()
            },
            ChainParams {
                w_max: 2161,
                ..base.clone()
            },
            ChainParams {
                uncle_depth: 4,
                ..base.clone()
            },
            ChainParams {
                max_uncles: 5,
                ..base.clone()
            },
            ChainParams {
                uncle_penalty: 20,
                ..base.clone()
            },
            ChainParams::devnet(),
            ChainParams {
                q: 128,
                ..base.clone()
            },
            ChainParams {
                split_version: 2,
                ..base.clone()
            },
        ];
        for v in variants {
            assert_ne!(v.consensus_id(&net), id, "{v:?}");
        }
    }

    #[test]
    fn labels_are_prefix_free() {
        let mut all: Vec<Vec<u8>> = Sha3Label::ALL
            .iter()
            .map(|l| format!("krado/v1/{}", l.as_str()).into_bytes())
            .collect();
        all.extend([
            b"krado/v1/registry".to_vec(),
            b"krado/v1/bucket-offset".to_vec(),
            b"krado/v1/epoch-key".to_vec(),
        ]);
        for ours in [SIDE_TAG, SPLIT_TAG] {
            for other in &all {
                assert!(!ours.starts_with(other), "{other:?} prefixes ours");
                assert!(!other.starts_with(ours));
            }
        }
        assert!(!SIDE_TAG.starts_with(SPLIT_TAG) && !SPLIT_TAG.starts_with(SIDE_TAG));
    }
}
