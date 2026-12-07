//! Transactions of the most recently connected main-chain blocks, by `wtxid`, for completing
//! compact blocks of competing branches (06 §6.4, D56 as amended 2026-10-22).
//!
//! A compact block of a branch that forks below the tip usually repeats transactions that the
//! node's own blocks above the fork point already hold: they left the mempool when those blocks
//! were connected, so matching the short ids against the pools alone requested them again
//! (`GetBlockTxs`), one full witness each. The node keeps the transactions (with witnesses) of
//! its last connected blocks in memory, bounded by [`RECENT_BLOCKS`] blocks and
//! [`RECENT_BYTES`] of witness bytes (the oldest blocks are dropped first), and matches short
//! ids against them as well. They are main-chain transactions, so using them reveals nothing
//! about the node's pools (06 §6.3).

use std::collections::VecDeque;

use kd_core::ids;
use kd_core::statement::TxStatement;
use kd_core::types::{BlockBody, Tx, Witness};

use crate::chain::BlockId;

/// Most recently connected blocks whose transactions are kept.
pub const RECENT_BLOCKS: usize = 16;
/// Most witness bytes kept in all.
pub const RECENT_BYTES: usize = 64 * 1024 * 1024;

/// A transaction of a recently connected block.
#[derive(Clone, Debug)]
pub struct RecentTx {
    /// The transaction.
    pub tx: Tx,
    /// Its witness (verified when the block was connected).
    pub witness: Witness,
    /// Transaction id.
    pub txid: [u8; kd_core::field::ID_BYTES],
    /// Witness-transaction id.
    pub wtxid: [u8; kd_core::field::ID_BYTES],
    /// The statement its proof was verified against when the block was connected (`None` if
    /// unknown): a transaction returned by a reorganisation with the same statement is not
    /// verified again (audit L4).
    pub statement: Option<TxStatement>,
}

/// The kept transactions, per block, oldest first.
#[derive(Debug, Default)]
pub struct RecentTxs {
    blocks: VecDeque<(BlockId, Vec<RecentTx>, usize)>,
    bytes: usize,
}

impl RecentTxs {
    /// Keeps the transactions of a connected block with the statements their proofs were
    /// verified against (one per transaction, or none if unknown).
    pub(crate) fn push(
        &mut self,
        id: BlockId,
        body: &BlockBody,
        witnesses: &[Witness],
        statements: &[TxStatement],
    ) {
        if body.txs.is_empty() || witnesses.len() != body.txs.len() {
            return;
        }
        let statements = (statements.len() == body.txs.len()).then_some(statements);
        let txs: Vec<RecentTx> = body
            .txs
            .iter()
            .zip(witnesses)
            .enumerate()
            .map(|(i, (tx, w))| RecentTx {
                txid: ids::txid(tx),
                wtxid: ids::wtxid(tx, w),
                tx: tx.clone(),
                witness: w.clone(),
                statement: statements.and_then(|s| s.get(i)).cloned(),
            })
            .collect();
        let bytes = witnesses
            .iter()
            .map(|w| w.proofs.iter().map(|p| p.bytes.len()).sum::<usize>())
            .sum::<usize>();
        self.blocks.push_back((id, txs, bytes));
        self.bytes = self.bytes.saturating_add(bytes);
        while self.blocks.len() > RECENT_BLOCKS
            || (self.bytes > RECENT_BYTES && self.blocks.len() > 1)
        {
            if let Some((_, _, b)) = self.blocks.pop_front() {
                self.bytes = self.bytes.saturating_sub(b);
            }
        }
        if self.bytes > RECENT_BYTES {
            // A single block above the budget is not kept.
            self.blocks.clear();
            self.bytes = 0;
        }
    }

    /// Whether a kept transaction with witness-transaction id `wtxid` was verified against
    /// `statement`.
    pub fn verified(
        &self,
        wtxid: &[u8; kd_core::field::ID_BYTES],
        statement: &TxStatement,
    ) -> bool {
        self.iter()
            .any(|r| r.wtxid == *wtxid && r.statement.as_ref() == Some(statement))
    }

    /// Every kept transaction.
    pub fn iter(&self) -> impl Iterator<Item = &RecentTx> {
        self.blocks.iter().flat_map(|(_, txs, _)| txs.iter())
    }

    /// Number of kept blocks.
    pub fn blocks(&self) -> usize {
        self.blocks.len()
    }
}
