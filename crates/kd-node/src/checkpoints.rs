//! Checkpoints compiled into each release (D179, as Monero's `src/checkpoints/checkpoints.cpp`):
//! per network, a list of `(height, block id)` and a minimum chain work.
//!
//! A node never accepts a header or block chain that contradicts a checkpoint: a header at a
//! checkpoint height with another id is invalid for it, and a header that forks off the main
//! chain below the highest checkpoint the main chain has passed is refused (Monero's
//! `is_alternative_block_allowed`). A header chain with less cumulative work than the minimum is
//! not treated as the best chain for sync decisions: the header sync of a node far behind does
//! not decide whether to sync from a snapshot on it, and no block of such a branch is
//! downloaded, unless the branch passes a checkpoint (05 §5.5, 06 §6.8, §6.9).
//!
//! Release practice (docs/testnet-launch.md): the minimum chain work is the cumulative work of the
//! block at the highest checkpoint, so that a chain passing that checkpoint has it; checkpoints
//! are at most [`MAX_CHECKPOINT_SPACING`] blocks apart from genesis up to the highest one, so
//! that the normal header-first sync, which keeps at most 50 000 headers waiting for their
//! blocks, always reaches the next checkpoint. The lists are empty and the minimum is zero for
//! networks not launched yet (and for every devnet: tests set their own).

use std::collections::BTreeMap;

use ruint::aliases::U256;

use crate::chain::BlockId;
use crate::config::Network;

/// Largest gap between consecutive checkpoints (and from genesis to the first one) that a
/// release may use: well below the 50 000 headers the download queue keeps (06 §6.8).
pub const MAX_CHECKPOINT_SPACING: u64 = 10_000;

/// The mainnet checkpoints: `(height, block id in hex)`. Empty until the launch.
const MAINNET: &[(u64, &str)] = &[];
/// The mainnet minimum chain work (hexadecimal). Zero until the launch.
const MAINNET_MIN_WORK: &str = "0";
/// The testnet checkpoints. Empty until the testnet launch.
const TESTNET: &[(u64, &str)] = &[];
/// The testnet minimum chain work. Zero until the testnet launch.
const TESTNET_MIN_WORK: &str = "0";

/// The checkpoints a node enforces.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Checkpoints {
    points: BTreeMap<u64, BlockId>,
    min_work: U256,
}

impl Checkpoints {
    /// No checkpoints and no minimum work.
    pub fn none() -> Self {
        Self::default()
    }

    /// Checkpoints `points` and the minimum chain work `min_work`. Checkpoints are never at
    /// height 0 (genesis is fixed by the parameters, 05 §5.11).
    pub fn new(points: impl IntoIterator<Item = (u64, BlockId)>, min_work: U256) -> Self {
        Self {
            points: points.into_iter().filter(|(h, _)| *h > 0).collect(),
            min_work,
        }
    }

    /// The compiled checkpoints of `network` (devnets have none).
    pub fn for_network(network: Network) -> Result<Self, String> {
        let (list, work) = match network {
            Network::Mainnet => (MAINNET, MAINNET_MIN_WORK),
            Network::Testnet => (TESTNET, TESTNET_MIN_WORK),
            Network::Devnet => (&[][..], "0"),
        };
        parse(list, work)
    }

    /// The checkpoint at `height`, if any.
    pub fn get(&self, height: u64) -> Option<BlockId> {
        self.points.get(&height).copied()
    }

    /// Whether a block `id` at `height` agrees with the checkpoints (no checkpoint there, or
    /// the same id).
    pub fn allows(&self, height: u64, id: &BlockId) -> bool {
        self.points.get(&height).is_none_or(|c| c == id)
    }

    /// The highest checkpoint at or below `height`.
    pub fn highest_at_most(&self, height: u64) -> Option<(u64, BlockId)> {
        self.points
            .range(..=height)
            .next_back()
            .map(|(h, id)| (*h, *id))
    }

    /// Every checkpoint, lowest first.
    pub fn iter(&self) -> impl Iterator<Item = (u64, BlockId)> + '_ {
        self.points.iter().map(|(h, id)| (*h, *id))
    }

    /// The minimum chain work.
    pub fn min_work(&self) -> U256 {
        self.min_work
    }

    /// True if there is neither a checkpoint nor a minimum work.
    pub fn is_empty(&self) -> bool {
        self.points.is_empty() && self.min_work.is_zero()
    }
}

/// Parses a compiled list (see [`MAINNET`]).
fn parse(list: &[(u64, &str)], min_work: &str) -> Result<Checkpoints, String> {
    let mut points = BTreeMap::new();
    let mut last = 0u64;
    for (h, hex_id) in list {
        let bytes = hex::decode(hex_id).map_err(|e| format!("checkpoint {h}: {e}"))?;
        let id: BlockId = bytes
            .try_into()
            .map_err(|_| format!("checkpoint {h}: not 48 bytes"))?;
        if *h <= last || h - last > MAX_CHECKPOINT_SPACING {
            return Err(format!(
                "checkpoint {h}: heights must increase by 1 ..= {MAX_CHECKPOINT_SPACING}"
            ));
        }
        last = *h;
        points.insert(*h, id);
    }
    let work = U256::from_str_radix(min_work, 16)
        .map_err(|e| format!("minimum chain work {min_work}: {e}"))?;
    Ok(Checkpoints {
        points,
        min_work: work,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_lists_parse() {
        for n in [Network::Mainnet, Network::Testnet, Network::Devnet] {
            let c = Checkpoints::for_network(n).expect("compiled list");
            // Not launched yet: nothing enforced (D179).
            assert!(c.is_empty(), "{n:?}");
        }
    }

    #[test]
    fn lookups_and_parsing() {
        let c = Checkpoints::new(
            [(0, [9; 48]), (10, [1; 48]), (20, [2; 48])],
            U256::from(7u8),
        );
        assert_eq!(c.get(0), None, "never genesis");
        assert!(c.allows(10, &[1; 48]) && !c.allows(10, &[3; 48]) && c.allows(11, &[3; 48]));
        assert_eq!(c.highest_at_most(9), None);
        assert_eq!(c.highest_at_most(19), Some((10, [1; 48])));
        assert_eq!(c.highest_at_most(u64::MAX), Some((20, [2; 48])));
        assert_eq!(c.min_work(), U256::from(7u8));
        let ok = parse(&[(5, &"ab".repeat(48))], "ff").expect("parses");
        assert_eq!(ok.get(5), Some([0xab; 48]));
        assert_eq!(ok.min_work(), U256::from(255u16));
        assert!(parse(&[(5, "ab")], "0").is_err(), "short id");
        assert!(parse(&[(5, &"ab".repeat(48)), (5, &"cd".repeat(48))], "0").is_err());
        let far = MAX_CHECKPOINT_SPACING + 1;
        assert!(
            parse(&[(far, &"ab".repeat(48))], "0").is_err(),
            "too far apart"
        );
        assert!(parse(&[], "xyz").is_err());
    }
}
