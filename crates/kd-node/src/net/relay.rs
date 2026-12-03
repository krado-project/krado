//! Compact blocks (spec 06 §6.4, §6.7 "Short ids"): construction for announcements and
//! reconstruction from the mempool (and the stem transactions that the announcing peer
//! knows we hold, spec 06 §6.3), with `GetBlockTxs` for what is missing.
//!
//! Reconstruction is bounded (spec 06 §6.8): the manager checks the header (linkage, proof of
//! work) and the number of short ids (at most what fits into the maximum block weight)
//! before anything is matched; short ids must be pairwise distinct, so every mempool entry
//! is cloned at most once; the partially reconstructed blocks are budgeted in bytes per peer
//! and in total ([`PartialSet`]), the oldest being dropped first; and every transaction
//! filled in by `BlockTxs` must carry a witness within `WITNESS_MAX`.

use std::collections::{HashMap, HashSet};

use kd_core::ids;
use kd_core::types::{BlockBody, Coinbase, EpochProof, Header, Shape, Tx, Witness};
use kd_p2p::message::{CompactBlock, MAX_BLOCK_TXS, ShortId, TxWithWitness, short_id};
use ruint::aliases::U256;
use tokio::time::Instant;

use super::manager::PeerId;
use super::sync::witness_len;
use crate::chain::BlockId;
use crate::mempool::Entry;

/// Largest block (in bytes) that can be relayed in protocol version 1 (one frame).
pub(crate) const MAX_BLOCK_BYTES: usize = kd_p2p::MAX_FRAME_LEN as usize;
/// Budget of partially reconstructed blocks per peer.
pub(crate) const PARTIAL_PER_PEER: usize = 2 * MAX_BLOCK_BYTES;
/// Budget of partially reconstructed blocks in total.
pub(crate) const PARTIAL_TOTAL: usize = 8 * MAX_BLOCK_BYTES;

/// True if the short ids are pairwise distinct.
pub(crate) fn distinct(short_ids: &[ShortId]) -> bool {
    let mut seen = HashSet::with_capacity(short_ids.len());
    short_ids.iter().all(|s| seen.insert(*s))
}

/// The compact announcement of a block, salted with `nonce` (or the next nonce whose short
/// ids are pairwise distinct).
pub(crate) fn compact_block(
    header: &Header,
    body: &BlockBody,
    witnesses: &[Witness],
    nonce: u64,
) -> CompactBlock {
    let wtxids: Vec<[u8; 32]> = body
        .txs
        .iter()
        .zip(witnesses)
        .map(|(t, w)| ids::wtxid(t, w))
        .collect();
    let mut nonce = nonce;
    let mut short_ids: Vec<ShortId> = Vec::new();
    for _ in 0..64 {
        short_ids = wtxids.iter().map(|w| short_id(nonce, w)).collect();
        if distinct(&short_ids) {
            break;
        }
        nonce = nonce.wrapping_add(1);
    }
    CompactBlock {
        header: header.clone(),
        coinbase: body.coinbase.clone(),
        epoch_proofs: body.epoch_proofs.clone(),
        nonce,
        short_ids,
    }
}

/// For every short id of a block, the pool transaction it matches if it matches exactly
/// one (a short id shared by two candidates is treated as missing). `pool` is the mempool,
/// the stem-pool transactions that may be used for this block (see the manager: only those
/// the announcing peer knows we hold, spec 06 §6.3) and the transactions of the recent
/// main-chain blocks (D56). The short ids must be pairwise distinct
/// ([`distinct`]); each entry is cloned at most once.
pub(crate) fn match_pool<'a>(
    pool: impl IntoIterator<Item = &'a dyn PoolTx>,
    nonce: u64,
    short_ids: &[ShortId],
) -> Vec<Option<(Tx, Witness)>> {
    let mut map: HashMap<ShortId, Option<&dyn PoolTx>> = HashMap::new();
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    for e in pool {
        // The same transaction from two sources (a pool and a recent block) is one candidate.
        if !seen.insert(*e.wtxid()) {
            continue;
        }
        map.entry(short_id(nonce, e.wtxid()))
            .and_modify(|v| *v = None)
            .or_insert(Some(e));
    }
    let mut used: HashSet<[u8; 32]> = HashSet::new();
    short_ids
        .iter()
        .map(|s| {
            let e = map.get(s).copied().flatten()?;
            used.insert(*e.txid())
                .then(|| (e.tx().clone(), e.witness().clone()))
        })
        .collect()
}

/// A transaction a compact block can be completed from: a pool entry or a transaction of a
/// recent main-chain block.
pub(crate) trait PoolTx {
    fn wtxid(&self) -> &[u8; 32];
    fn txid(&self) -> &[u8; 32];
    fn tx(&self) -> &Tx;
    fn witness(&self) -> &Witness;
}

impl PoolTx for Entry {
    fn wtxid(&self) -> &[u8; 32] {
        &self.wtxid
    }
    fn txid(&self) -> &[u8; 32] {
        &self.txid
    }
    fn tx(&self) -> &Tx {
        &self.tx
    }
    fn witness(&self) -> &Witness {
        &self.witness
    }
}

impl PoolTx for crate::node::recent::RecentTx {
    fn wtxid(&self) -> &[u8; 32] {
        &self.wtxid
    }
    fn txid(&self) -> &[u8; 32] {
        &self.txid
    }
    fn tx(&self) -> &Tx {
        &self.tx
    }
    fn witness(&self) -> &Witness {
        &self.witness
    }
}

/// Why a `BlockTxs` reply cannot be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FillError {
    /// More transactions than requested.
    TooMany,
    /// A transaction does not match the short id at its index, or its witness is larger than
    /// `WITNESS_MAX`.
    Mismatch,
    /// Empty reply although transactions are missing.
    Empty,
}

fn tx_len(t: &Tx, w: &Witness) -> usize {
    t.encode().len().saturating_add(witness_len(w))
}

/// A compact block being completed.
#[derive(Debug)]
pub(crate) struct Partial {
    pub(crate) header: Header,
    coinbase: Coinbase,
    epoch_proofs: Vec<EpochProof>,
    nonce: u64,
    short_ids: Vec<ShortId>,
    txs: Vec<Option<(Tx, Witness)>>,
    /// Indexes still missing, ascending.
    missing: Vec<u32>,
    /// The peer that announced it (and is asked for the missing transactions).
    pub(crate) from: PeerId,
    pub(crate) since: Instant,
    /// Cumulative work of the chain it ends.
    pub(crate) work: U256,
    witness_max: [u64; 2],
    /// Estimated memory held.
    bytes: usize,
}

impl Partial {
    pub(crate) fn new(
        cb: CompactBlock,
        matched: Vec<Option<(Tx, Witness)>>,
        from: PeerId,
        now: Instant,
        work: U256,
        witness_max: [u64; 2],
    ) -> Self {
        let missing = matched
            .iter()
            .enumerate()
            .filter(|(_, m)| m.is_none())
            .filter_map(|(i, _)| u32::try_from(i).ok())
            .collect::<Vec<u32>>();
        let filled: usize = matched.iter().flatten().map(|(t, w)| tx_len(t, w)).sum();
        let bytes = cb
            .coinbase
            .encode()
            .len()
            .saturating_add(cb.epoch_proofs.iter().map(|e| e.encode().len()).sum())
            .saturating_add(cb.short_ids.len().saturating_mul(
                std::mem::size_of::<ShortId>() + std::mem::size_of::<Option<(Tx, Witness)>>() + 4,
            ))
            .saturating_add(filled)
            .saturating_add(512);
        Self {
            header: cb.header,
            coinbase: cb.coinbase,
            epoch_proofs: cb.epoch_proofs,
            nonce: cb.nonce,
            short_ids: cb.short_ids,
            txs: matched,
            missing,
            from,
            since: now,
            work,
            witness_max,
            bytes,
        }
    }

    pub(crate) fn complete(&self) -> bool {
        self.missing.is_empty()
    }

    /// Estimated memory held.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// The indexes to request next (at most the `GetBlockTxs` bound).
    pub(crate) fn request(&self) -> Vec<u32> {
        self.missing.iter().copied().take(MAX_BLOCK_TXS).collect()
    }

    /// Fill in a `BlockTxs` reply (a prefix of the requested indexes, in order).
    pub(crate) fn fill(&mut self, txs: Vec<TxWithWitness>, now: Instant) -> Result<(), FillError> {
        if txs.len() > self.missing.len() {
            return Err(FillError::TooMany);
        }
        if txs.is_empty() && !self.missing.is_empty() {
            return Err(FillError::Empty);
        }
        // Check everything before keeping anything.
        for (k, t) in txs.iter().enumerate() {
            let wmax = self.witness_max[match t.tx.shape {
                Shape::TwoToTwo => 0,
                Shape::EightToTwo => 1,
            }];
            if witness_len(&t.witness) as u64 > wmax {
                return Err(FillError::Mismatch);
            }
            let idx = usize::try_from(self.missing[k]).unwrap_or(usize::MAX);
            let sid = short_id(self.nonce, &ids::wtxid(&t.tx, &t.witness));
            if self.short_ids.get(idx) != Some(&sid) {
                return Err(FillError::Mismatch);
            }
        }
        let n = txs.len();
        for (k, t) in txs.into_iter().enumerate() {
            let idx = usize::try_from(self.missing[k]).unwrap_or(usize::MAX);
            self.bytes = self.bytes.saturating_add(tx_len(&t.tx, &t.witness));
            if let Some(slot) = self.txs.get_mut(idx) {
                *slot = Some((t.tx, t.witness));
            }
        }
        self.missing.drain(..n);
        self.since = now;
        Ok(())
    }

    /// The complete block (`None` while transactions are missing).
    pub(crate) fn into_block(self) -> Option<(Header, BlockBody, Vec<Witness>)> {
        let mut txs = Vec::with_capacity(self.txs.len());
        let mut witnesses = Vec::with_capacity(self.txs.len());
        for slot in self.txs {
            let (t, w) = slot?;
            txs.push(t);
            witnesses.push(w);
        }
        Some((
            self.header,
            BlockBody {
                coinbase: self.coinbase,
                txs,
                epoch_proofs: self.epoch_proofs,
            },
            witnesses,
        ))
    }
}

/// The partially reconstructed blocks, budgeted in bytes per peer and in total.
#[derive(Debug)]
pub(crate) struct PartialSet {
    map: HashMap<BlockId, (u64, Partial)>,
    seq: u64,
    total: usize,
    per_peer_max: usize,
    total_max: usize,
}

impl Default for PartialSet {
    fn default() -> Self {
        Self::with_limits(PARTIAL_PER_PEER, PARTIAL_TOTAL)
    }
}

impl PartialSet {
    pub(crate) fn with_limits(per_peer_max: usize, total_max: usize) -> Self {
        Self {
            map: HashMap::new(),
            seq: 0,
            total: 0,
            per_peer_max,
            total_max,
        }
    }

    pub(crate) fn contains(&self, id: &BlockId) -> bool {
        self.map.contains_key(id)
    }

    pub(crate) fn get_mut(&mut self, id: &BlockId) -> Option<&mut Partial> {
        self.map.get_mut(id).map(|(_, p)| p)
    }

    /// Bytes held in total.
    #[cfg(test)]
    pub(crate) fn total(&self) -> usize {
        self.total
    }

    fn peer_bytes(&self, peer: PeerId) -> usize {
        self.map
            .values()
            .filter(|(_, p)| p.from == peer)
            .map(|(_, p)| p.bytes)
            .sum()
    }

    fn oldest(&self, peer: Option<PeerId>) -> Option<BlockId> {
        self.map
            .iter()
            .filter(|(_, (_, p))| peer.is_none_or(|q| p.from == q))
            .min_by_key(|(_, (s, _))| *s)
            .map(|(id, _)| *id)
    }

    /// Insert a partial block; returns the partials dropped to stay within the budgets
    /// (oldest first; possibly the new one itself if it alone exceeds them).
    pub(crate) fn insert(&mut self, id: BlockId, p: Partial) -> Vec<(BlockId, Partial)> {
        let peer = p.from;
        self.seq += 1;
        self.total = self.total.saturating_add(p.bytes);
        if let Some((_, old)) = self.map.insert(id, (self.seq, p)) {
            self.total = self.total.saturating_sub(old.bytes);
        }
        self.enforce(peer)
    }

    /// Account for a partial that grew (after [`Partial::fill`]); returns what was dropped.
    pub(crate) fn grew(&mut self, id: &BlockId, before: usize) -> Vec<(BlockId, Partial)> {
        let Some((_, p)) = self.map.get(id) else {
            return Vec::new();
        };
        let peer = p.from;
        self.total = self.total.saturating_sub(before).saturating_add(p.bytes);
        self.enforce(peer)
    }

    fn enforce(&mut self, peer: PeerId) -> Vec<(BlockId, Partial)> {
        let mut dropped = Vec::new();
        while self.peer_bytes(peer) > self.per_peer_max {
            let Some(old) = self.oldest(Some(peer)) else {
                break;
            };
            if let Some(p) = self.remove(&old) {
                dropped.push((old, p));
            }
        }
        while self.total > self.total_max {
            let Some(old) = self.oldest(None) else {
                break;
            };
            if let Some(p) = self.remove(&old) {
                dropped.push((old, p));
            }
        }
        dropped
    }

    pub(crate) fn remove(&mut self, id: &BlockId) -> Option<Partial> {
        let (_, p) = self.map.remove(id)?;
        self.total = self.total.saturating_sub(p.bytes);
        Some(p)
    }

    /// Remove every partial announced by `peer`.
    pub(crate) fn remove_peer(&mut self, peer: PeerId) {
        let ids: Vec<BlockId> = self
            .map
            .iter()
            .filter(|(_, (_, p))| p.from == peer)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.remove(&id);
        }
    }

    /// Ids of partials older than `deadline`.
    pub(crate) fn stale(&self, now: Instant, timeout: std::time::Duration) -> Vec<BlockId> {
        self.map
            .iter()
            .filter(|(_, (_, p))| now.duration_since(p.since) > timeout)
            .map(|(id, _)| *id)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mempool::Mempool;
    use kd_core::types::{Output, Proof};

    const WMAX: [u64; 2] = [262_144, 262_144];

    fn tx(n: u8) -> (Tx, Witness) {
        tx_with(n, 1)
    }

    fn tx_with(n: u8, wlen: usize) -> (Tx, Witness) {
        let out = Output {
            cm: [n; 40],
            tag: [0; 8],
            enc_v: [0; 8],
            kem_ct: None,
        };
        (
            Tx {
                shape: Shape::TwoToTwo,
                fee_tier: 0,
                anchor: 0,
                nullifiers: vec![[n; 32], [n.wrapping_add(100); 32]],
                outputs: [out.clone(), out],
            },
            Witness {
                proofs: vec![Proof {
                    system_id: 1,
                    bytes: vec![n; wlen],
                }],
            },
        )
    }

    fn block(n: u8) -> (Header, BlockBody, Vec<Witness>) {
        let (txs, ws): (Vec<Tx>, Vec<Witness>) = (0..n).map(tx).unzip();
        let body = BlockBody {
            coinbase: Coinbase {
                height: 1,
                outputs: vec![],
                claims: vec![],
                extra_nonce: vec![],
            },
            txs,
            epoch_proofs: vec![],
        };
        let header = Header {
            height: 1,
            timestamp: 0,
            prev_id: [0; 32],
            tx_root: ids::tx_root(&body),
            witness_root: ids::witness_root(&body, &ws),
            state_root: [0; 48],
            weight: 0,
            fees: 0,
            generated: 0,
            epochs_proven: 0,
            epoch_root: ids::epoch_root(&body),
            nonce: 0,
        };
        (header, body, ws)
    }

    fn partial(cb: CompactBlock, m: Vec<Option<(Tx, Witness)>>, from: PeerId) -> Partial {
        Partial::new(cb, m, from, Instant::now(), U256::ZERO, WMAX)
    }

    #[test]
    fn reconstructs_with_missing_transactions_in_pages() {
        let (h, b, w) = block(3);
        let cb = compact_block(&h, &b, &w, 42);
        assert!(distinct(&cb.short_ids));
        // The mempool knows only transaction 1.
        let matched = vec![None, Some((b.txs[1].clone(), w[1].clone())), None];
        let now = Instant::now();
        let mut p = partial(cb, matched, 1);
        assert_eq!(p.request(), vec![0, 2]);
        let t = |i: usize| TxWithWitness {
            tx: b.txs[i].clone(),
            witness: w[i].clone(),
        };
        assert_eq!(p.fill(vec![t(2)], now), Err(FillError::Mismatch));
        assert_eq!(p.fill(vec![], now), Err(FillError::Empty));
        assert_eq!(p.fill(vec![t(0), t(2), t(1)], now), Err(FillError::TooMany));
        let before = p.bytes();
        p.fill(vec![t(0)], now).expect("prefix");
        assert!(p.bytes() > before);
        assert_eq!(p.request(), vec![2]);
        p.fill(vec![t(2)], now).expect("rest");
        assert!(p.complete());
        let (h2, b2, w2) = p.into_block().expect("complete");
        assert_eq!((h2, b2, w2), (h, b, w));
    }

    #[test]
    fn oversized_witnesses_are_refused() {
        let (big, bw) = tx_with(7, 262_144);
        let body = BlockBody {
            coinbase: Coinbase {
                height: 1,
                outputs: vec![],
                claims: vec![],
                extra_nonce: vec![],
            },
            txs: vec![big.clone()],
            epoch_proofs: vec![],
        };
        let ws = vec![bw.clone()];
        let (mut h, _, _) = block(0);
        h.tx_root = ids::tx_root(&body);
        let cb = compact_block(&h, &body, &ws, 1);
        let mut p = partial(cb, vec![None], 1);
        let r = p.fill(
            vec![TxWithWitness {
                tx: big,
                witness: bw,
            }],
            Instant::now(),
        );
        assert_eq!(r, Err(FillError::Mismatch));
        assert!(!p.complete());
    }

    fn entry(t: &(Tx, Witness)) -> Entry {
        Entry {
            tx: t.0.clone(),
            witness: t.1.clone(),
            txid: ids::txid(&t.0),
            wtxid: ids::wtxid(&t.0, &t.1),
            anchor_height: 0,
            weight: 1,
            added: 0,
            statement: kd_core::statement::TxStatement {
                pool_id: 1,
                root: [0; 40],
                nullifiers: vec![],
                cm_out: [[0; 40]; 2],
                fee: 0,
                txid: ids::txid(&t.0),
            },
        }
    }

    #[test]
    fn duplicate_short_ids_are_detected_and_entries_cloned_once() {
        let mut m = Mempool::new(1_000);
        let t = tx(5);
        m.admit(entry(&t), 0).expect("admit");
        let sid = short_id(9, &ids::wtxid(&t.0, &t.1));
        let sids = vec![sid; 1000];
        assert!(!distinct(&sids));
        // Even if called with duplicates, the entry is cloned at most once.
        let matched = match_pool(m.iter().map(|e| e as &dyn PoolTx), 9, &sids);
        assert_eq!(matched.iter().flatten().count(), 1);
        assert!(distinct(&[sid, [0; 6]]));
    }

    #[test]
    fn partial_budgets_drop_the_oldest() {
        let (h, b, w) = block(2);
        let mk = |nonce: u64, from: PeerId| {
            let mut h = h.clone();
            h.nonce = nonce;
            let cb = compact_block(&h, &b, &w, 1);
            (ids::block_id(&h), partial(cb, vec![None, None], from))
        };
        let size = mk(0, 1).1.bytes();
        // Room for two partials per peer and three in total.
        let mut s = PartialSet::with_limits(2 * size, 3 * size);
        let (a, pa) = mk(1, 1);
        let (bb, pb) = mk(2, 1);
        let (c, pc) = mk(3, 1);
        assert!(s.insert(a, pa).is_empty());
        assert!(s.insert(bb, pb).is_empty());
        let dropped = s.insert(c, pc);
        assert_eq!(dropped.len(), 1);
        assert_eq!(dropped[0].0, a, "the oldest of the peer is dropped");
        let (d, pd) = mk(4, 2);
        assert!(s.insert(d, pd).is_empty());
        let (e, pe) = mk(5, 2);
        let dropped = s.insert(e, pe);
        assert_eq!(dropped.len(), 1, "global budget");
        assert_eq!(dropped[0].0, bb);
        assert!(s.total() <= 3 * size);
        s.remove_peer(2);
        assert!(s.contains(&c) && !s.contains(&d));
    }
}
