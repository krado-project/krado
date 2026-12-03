//! Witnesses of a fully downloaded block taken from the node's own main chain (spec 06 §6.4,
//! D56), with bounded cost.
//!
//! A valid block never repeats a transaction of its own ancestors (its nullifiers are spent
//! there), so only main-chain blocks **above the fork point** of the downloaded block's branch,
//! and within the reorganisation horizon, can hold transactions it validly repeats: those are
//! the blocks a reorganisation to that branch would disconnect. Transactions found anywhere
//! else are fetched from the peer like unknown ones.
//!
//! The candidate blocks are then read **one at a time** (each read is a separate, short use of
//! the node lock), only the requested witnesses are decoded, and reading stops once the stored
//! witness bodies read reach the bytes reserved for the downloaded block's witnesses
//! (`Σ WITNESS_MAX(shape)`, 06 §6.8). Without these bounds one valid-PoW block whose body
//! copies thousands of old transactions, each from a different main-chain block, made the node
//! read and decode gigabytes of witnesses under its lock.

use std::collections::HashMap;
use std::future::Future;

use kd_core::types::Witness;
use kd_core::wire::Reader;

use crate::chain::BlockId;

/// A transaction of a downloaded block found in the main chain: its index in the downloaded
/// block (`slot`), and the main-chain block and index holding it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChainHit {
    pub(crate) slot: usize,
    pub(crate) block: BlockId,
    pub(crate) index: u32,
}

/// True if a main-chain block at `height` may hold transactions that a branch forking at
/// `fork` (height of the last common block) validly repeats: above the fork point, and within
/// `horizon` blocks of the tip at `tip`.
pub(crate) fn reusable(height: u64, fork: u64, tip: u64, horizon: u64) -> bool {
    height > fork && height <= tip && height.saturating_add(horizon) > tip
}

/// Decode only the witnesses at `indexes` (ascending, distinct) of a stored witness body.
/// Stops at the last requested index; a malformed body yields what was decoded before it.
pub(crate) fn select_witnesses(bytes: &[u8], indexes: &[u32]) -> Vec<(u32, Witness)> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::with_capacity(indexes.len().min(1 << 12));
    let mut want = indexes.iter().copied().peekable();
    let mut i: u32 = 0;
    while let Some(&next) = want.peek() {
        let Ok(w) = Witness::read(&mut r) else {
            break;
        };
        if i == next {
            out.push((i, w));
            want.next();
        }
        let Some(j) = i.checked_add(1) else {
            break;
        };
        i = j;
    }
    out
}

/// Read the witnesses of `hits` from their main-chain blocks: one block per `read` call, the
/// blocks with the most hits first, until the stored witness bodies read add up to `cap` bytes.
///
/// `read(block, indexes, budget)` returns the length of the block's stored witness body and
/// the witnesses at `indexes` (none if the body is longer than `budget`), or `None` if the
/// block's witnesses are not stored. Returns `(slot, witness)` pairs.
pub(crate) async fn load_chain_witnesses<F, Fut>(
    hits: Vec<ChainHit>,
    cap: usize,
    mut read: F,
) -> Vec<(usize, Witness)>
where
    F: FnMut(BlockId, Vec<u32>, usize) -> Fut,
    Fut: Future<Output = Option<(usize, Vec<(u32, Witness)>)>>,
{
    let mut by_block: HashMap<BlockId, Vec<(u32, usize)>> = HashMap::new();
    for h in hits {
        by_block.entry(h.block).or_default().push((h.index, h.slot));
    }
    let mut blocks: Vec<(BlockId, Vec<(u32, usize)>)> = by_block.into_iter().collect();
    blocks.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
    let mut out = Vec::new();
    let mut spent = 0usize;
    for (block, mut list) in blocks {
        let budget = cap.saturating_sub(spent);
        if budget == 0 {
            break;
        }
        list.sort_unstable();
        list.dedup_by_key(|(i, _)| *i);
        let indexes: Vec<u32> = list.iter().map(|(i, _)| *i).collect();
        let Some((len, ws)) = read(block, indexes, budget).await else {
            continue;
        };
        spent = spent.saturating_add(len);
        let slots: HashMap<u32, usize> = list.into_iter().collect();
        for (i, w) in ws {
            if let Some(&slot) = slots.get(&i) {
                out.push((slot, w));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use kd_core::types::{Proof, encode_witnesses};
    use std::cell::RefCell;

    fn w(tag: u8, len: usize) -> Witness {
        Witness {
            proofs: vec![Proof {
                system_id: 1,
                bytes: vec![tag; len],
            }],
        }
    }

    #[test]
    fn reuse_window_is_above_the_fork_and_within_the_horizon() {
        // Fork at 90, tip at 100, horizon 60: blocks 91..=100.
        assert!(!reusable(90, 90, 100, 60));
        assert!(reusable(91, 90, 100, 60));
        assert!(reusable(100, 90, 100, 60));
        assert!(!reusable(101, 90, 100, 60));
        // A branch extending the tip repeats nothing of the main chain.
        assert!(!reusable(100, 100, 100, 60));
        // A fork below the horizon: only the last `horizon - 1` blocks.
        assert!(!reusable(40, 0, 100, 60));
        assert!(reusable(41, 0, 100, 60));
    }

    #[test]
    fn only_requested_witnesses_are_decoded() {
        let ws: Vec<Witness> = (0..10u8).map(|k| w(k, 5 + usize::from(k))).collect();
        let bytes = encode_witnesses(&ws);
        let got = select_witnesses(&bytes, &[1, 4, 9]);
        assert_eq!(
            got,
            vec![(1, ws[1].clone()), (4, ws[4].clone()), (9, ws[9].clone())]
        );
        assert!(select_witnesses(&bytes, &[]).is_empty());
        // Past the end, or a truncated body: what precedes.
        assert_eq!(select_witnesses(&bytes, &[2, 10]), vec![(2, ws[2].clone())]);
        assert_eq!(
            select_witnesses(&bytes[..bytes.len() - 1], &[0, 9]),
            vec![(0, ws[0].clone())]
        );
    }

    /// Finding 1 of docs/reviews/interim-2.md: a body copying thousands of transactions, each
    /// from a different main-chain block, costs at most the reserved bytes of reads.
    #[tokio::test]
    async fn chain_reads_are_bounded_by_the_reservation() {
        const BLOCK_BYTES: usize = 1_000_000;
        let reads = RefCell::new(Vec::<(BlockId, usize)>::new());
        let hits: Vec<ChainHit> = (0..8000u32)
            .map(|k| {
                let mut block = [0u8; 32];
                block[..4].copy_from_slice(&k.to_le_bytes());
                ChainHit {
                    slot: k as usize,
                    block,
                    index: 0,
                }
            })
            .collect();
        let cap = 5 * BLOCK_BYTES / 2;
        let got = load_chain_witnesses(hits, cap, |b, idx, budget| {
            reads.borrow_mut().push((b, budget));
            let ws = if BLOCK_BYTES <= budget {
                idx.iter().map(|i| (*i, w(1, 10))).collect()
            } else {
                Vec::new()
            };
            async move { Some((BLOCK_BYTES, ws)) }
        })
        .await;
        let reads = reads.into_inner();
        // Two whole blocks fit, the third is longer than what is left (not decoded); then the
        // budget is spent.
        assert_eq!(
            reads.len(),
            3,
            "one read per block until the cap: {reads:?}"
        );
        assert_eq!(got.len(), 2);
        assert!(reads.iter().map(|_| BLOCK_BYTES).sum::<usize>() <= cap + BLOCK_BYTES);
    }

    #[tokio::test]
    async fn hits_of_one_block_are_read_together_most_hits_first() {
        let a = [1u8; 32];
        let b = [2u8; 32];
        let hits = vec![
            ChainHit {
                slot: 0,
                block: b,
                index: 3,
            },
            ChainHit {
                slot: 1,
                block: a,
                index: 7,
            },
            ChainHit {
                slot: 2,
                block: a,
                index: 2,
            },
        ];
        let reads = RefCell::new(Vec::new());
        let got = load_chain_witnesses(hits, usize::MAX, |blk, idx, _| {
            reads.borrow_mut().push((blk, idx.clone()));
            let ws = idx
                .iter()
                .map(|i| (*i, w(u8::try_from(*i).unwrap_or(0), 1)))
                .collect();
            async move { Some((10, ws)) }
        })
        .await;
        assert_eq!(reads.into_inner(), vec![(a, vec![2, 7]), (b, vec![3])]);
        let mut got: Vec<(usize, u8)> = got
            .into_iter()
            .map(|(s, w)| (s, w.proofs[0].bytes[0]))
            .collect();
        got.sort_unstable();
        assert_eq!(got, vec![(0, 3), (1, 7), (2, 2)]);
    }
}
