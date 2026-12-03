//! Packing v1 for the overlay (04 §4.5.3, D83; 06 §6.10): the canonical cut of an epoch's item
//! stream into leaves, so that every participant derives the same tree positions from chain
//! data alone.
//!
//! Packing v1 is consensus (it defines `n(E)`, 05 §5.10). This module is a thin adapter over
//! the one implementation in [`kd_consensus::packing`]: it adds the block heights of the
//! overlay's manifests, the `u32` wire types and the cut points; the unit sequence and the
//! greedy rule are those of the consensus crate.

use kd_consensus::packing::{BlockUnits, Packer, annotated_units};
pub use kd_consensus::packing::{Template, UnitKind};
pub use kd_core::types::Shape as TxShape;

use crate::consts::MAX_LEAVES;

/// What packing v1 needs to know about one block of the epoch (from its permanent body and the
/// coinbase queue; no witnesses).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockDesc {
    /// Height.
    pub height: u64,
    /// Number of maturing commitments (of the coinbase of `height − COINBASE_MATURITY`), 0
    /// below maturity.
    pub n_matured: u32,
    /// Shapes of the transactions, in block order.
    pub txs: Vec<TxShape>,
    /// Number of coinbase outputs.
    pub n_coinbase_out: u32,
}

/// One slot unit of the stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unit {
    /// Kind.
    pub kind: UnitKind,
    /// Height of the block whose items it carries (for a boundary unit: the block it closes, or
    /// `s(E)` for the first unit).
    pub height: u64,
}

/// One leaf of the canonical packing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafDesc {
    /// Template (relation).
    pub template: Template,
    /// Index of its first unit in the stream.
    pub first_unit: u32,
    /// Number of units it carries (its active slots, ≥ 1).
    pub n_units: u32,
}

/// Packing errors.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PackingError {
    /// The epoch has no blocks.
    #[error("epoch without blocks")]
    NoBlocks,
    /// Block heights are not consecutive.
    #[error("block heights not consecutive at {0}")]
    NotConsecutive(u64),
    /// Too many units or leaves.
    #[error("epoch too large to pack")]
    TooLarge,
}

/// Most units of one epoch accepted by [`unit_stream`] (well above `MAX_EPOCH_LEAVES` worth).
pub const MAX_UNITS: usize = 1 << 26;

/// The slot-unit stream of an epoch's blocks (heights consecutive, in order), by
/// [`kd_consensus::packing::annotated_units`].
pub fn unit_stream(blocks: &[BlockDesc]) -> Result<Vec<Unit>, PackingError> {
    blocks.first().ok_or(PackingError::NoBlocks)?;
    for w in blocks.windows(2) {
        if w[0].height.checked_add(1) != Some(w[1].height) {
            return Err(PackingError::NotConsecutive(w[1].height));
        }
    }
    // Bound the stream before materialising it.
    let total: u64 = blocks
        .iter()
        .map(|b| {
            1 + b.txs.len() as u64
                + u64::from(b.n_matured.saturating_sub(2))
                + u64::from(b.n_coinbase_out.saturating_sub(2))
        })
        .sum::<u64>()
        + 1;
    if total > MAX_UNITS as u64 {
        return Err(PackingError::TooLarge);
    }
    let units: Vec<BlockUnits> = blocks
        .iter()
        .map(|b| BlockUnits {
            n_matured: u64::from(b.n_matured),
            shapes: b.txs.clone(),
            n_out: u64::from(b.n_coinbase_out),
        })
        .collect();
    Ok(annotated_units(&units)
        .into_iter()
        .map(|(kind, j)| Unit {
            kind,
            height: blocks[j].height,
        })
        .collect())
}

/// Packs a unit stream into leaves by the greedy rule ([`kd_consensus::packing::Packer`]).
pub fn pack(units: &[Unit]) -> Result<Vec<LeafDesc>, PackingError> {
    if units.len() > MAX_UNITS {
        return Err(PackingError::TooLarge);
    }
    // The consensus packer starts with the epoch's first `B` unit (`Open(s(E))`); feed the
    // stream after it, or pack a stream that does not start with `B` from an empty start.
    let mut p = Packer::recording_empty();
    for u in units {
        p.push(u.kind, 1);
    }
    let leaves = p.finish_leaves();
    if leaves.len() > MAX_LEAVES as usize {
        return Err(PackingError::TooLarge);
    }
    leaves
        .into_iter()
        .map(|l| {
            Ok(LeafDesc {
                template: l.template,
                first_unit: u32::try_from(l.first_unit).map_err(|_| PackingError::TooLarge)?,
                n_units: u32::try_from(l.n_units).map_err(|_| PackingError::TooLarge)?,
            })
        })
        .collect()
}

/// The cut points of a packing: the number of units consumed at each leaf boundary
/// (`n + 1` values, `0` first, the stream length last).
pub fn cut_points(leaves: &[LeafDesc]) -> Vec<u32> {
    let mut cuts = Vec::with_capacity(leaves.len() + 1);
    cuts.push(0);
    for l in leaves {
        cuts.push(l.first_unit + l.n_units);
    }
    cuts
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn block(height: u64, n_matured: u32, txs: &str, n_coinbase_out: u32) -> BlockDesc {
        BlockDesc {
            height,
            n_matured,
            txs: txs
                .chars()
                .map(|c| {
                    if c == '8' {
                        TxShape::EightToTwo
                    } else {
                        TxShape::TwoToTwo
                    }
                })
                .collect(),
            n_coinbase_out,
        }
    }

    #[test]
    fn empty_epoch_is_23_boundary_leaves() {
        let blocks: Vec<_> = (720..1440).map(|h| block(h, 1, "", 1)).collect();
        let units = unit_stream(&blocks).unwrap();
        assert_eq!(units.len(), 721);
        let leaves = pack(&units).unwrap();
        assert_eq!(leaves.len(), 23);
        assert!(leaves.iter().all(|l| l.template == Template::Bl));
        assert_eq!(*cut_points(&leaves).last().unwrap(), 721);
    }

    #[test]
    fn transactions_and_large_coinbases() {
        // B, T2, T2, B, B | ...
        let blocks = vec![block(10, 0, "22", 1), block(11, 5, "8", 4)];
        let units = unit_stream(&blocks).unwrap();
        let kinds: Vec<_> = units.iter().map(|u| u.kind).collect();
        use UnitKind::*;
        assert_eq!(kinds, vec![B, T2, T2, B, C, C, C, T8, C, C, B]);
        let leaves = pack(&units).unwrap();
        // L2 takes B, T2, (B slot: next is T2 -> inactive), T2, B → 4 units.
        assert_eq!(leaves[0].template, Template::L2);
        assert_eq!(leaves[0].n_units, 4);
        // Then C C C → CL takes all C units up to T8.
        assert_eq!(leaves[1].template, Template::Cl);
        assert_eq!(leaves[1].n_units, 3);
        // T8 → L8 takes T8 only (next is C).
        assert_eq!(leaves[2].template, Template::L8);
        assert_eq!(leaves[2].n_units, 1);
        assert_eq!(leaves[3].template, Template::Cl);
        assert_eq!(leaves[4].template, Template::Bl);
        let total: u32 = leaves.iter().map(|l| l.n_units).sum();
        assert_eq!(total as usize, units.len());
    }

    #[test]
    fn not_consecutive_rejected() {
        let blocks = vec![block(10, 0, "", 1), block(12, 0, "", 1)];
        assert_eq!(unit_stream(&blocks), Err(PackingError::NotConsecutive(12)));
        assert_eq!(unit_stream(&[]), Err(PackingError::NoBlocks));
    }

    #[test]
    fn every_leaf_active_and_stream_covered() {
        // Pseudo-random epochs.
        let mut x = 0x1234_5678u64;
        for _ in 0..50 {
            let mut blocks = Vec::new();
            for h in 0..40u64 {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                let ntx = (x >> 33) % 7;
                let txs: String = (0..ntx)
                    .map(|j| if (x >> (j + 3)) & 7 == 0 { '8' } else { '2' })
                    .collect();
                blocks.push(block(
                    100 + h,
                    u32::try_from((x >> 40) % 5).unwrap(),
                    &txs,
                    u32::try_from(1 + (x >> 50) % 6).unwrap(),
                ));
            }
            let units = unit_stream(&blocks).unwrap();
            let leaves = pack(&units).unwrap();
            let mut next = 0u32;
            for l in &leaves {
                assert!(l.n_units >= 1);
                assert_eq!(l.first_unit, next);
                next += l.n_units;
                // The active units match the template's kinds in order.
                let mut slots = l.template.slots().iter();
                for u in &units[l.first_unit as usize..(l.first_unit + l.n_units) as usize] {
                    assert!(slots.any(|s| *s == u.kind));
                }
            }
            assert_eq!(next as usize, units.len());
        }
    }
}
