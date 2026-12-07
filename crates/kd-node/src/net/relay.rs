//! Compact blocks (spec 06 §6.4, §6.7 "Short ids"): construction for announcements and
//! reconstruction from the mempool (and the stem transactions that the announcing peer
//! knows we hold, spec 06 §6.3), with `GetBlockTxs` for what is missing.
//!
//! Reconstruction is bounded (spec 06 §6.8): the manager checks the header (linkage, proof of
//! work) and the number of short ids (at most what fits into the maximum block weight)
//! before anything is matched; short ids must be pairwise distinct, so every pool entry is
//! matched at most once; matched pool transactions are referenced, not copied, until the
//! block is complete (D364, see [`Partial`]); the partially reconstructed blocks are budgeted
//! by the bytes the announcing peer made the node store, per peer and in total
//! ([`PartialSet`]), the oldest being dropped first; a block whose missing transactions alone
//! could exceed the per-peer budget is downloaded in full instead; and every transaction
//! filled in by `BlockTxs` must carry a witness within `WITNESS_MAX`.

use std::collections::{HashMap, HashSet};

use kd_core::field::ID_BYTES;
use kd_core::ids;
use kd_core::types::{BlockBody, Coinbase, EpochProof, Header, Shape, Tx, Witness};
use kd_p2p::message::{CompactBlock, MAX_BLOCK_TXS, ShortId, TxWithWitness, short_id};
use ruint::aliases::U256;
use tokio::time::Instant;

use super::manager::PeerId;
use super::sync::witness_len;
use crate::chain::BlockId;
use crate::mempool::Entry;

/// One frame (32 MiB): the unit of the partial-block budgets.
pub(crate) const MAX_BLOCK_BYTES: usize = kd_p2p::MAX_FRAME_LEN as usize;
/// Budget of partially reconstructed blocks per peer: bytes the peer made the node store
/// (fetched transactions and per-block overhead; pool transactions are not counted, D364).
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
    let wtxids: Vec<[u8; ID_BYTES]> = body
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

/// A pool transaction matched to a short id: only its ids are kept, the transaction itself
/// stays where it is (mempool, stem pool or recent blocks) until the block is complete
/// ([`Partial::into_block`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PoolRef {
    pub(crate) txid: [u8; ID_BYTES],
    pub(crate) wtxid: [u8; ID_BYTES],
}

/// For every short id of a block, the pool transaction it matches if it matches exactly
/// one (a short id shared by two candidates is treated as missing). `pool` is the mempool,
/// the stem-pool transactions that may be used for this block (see the manager: only those
/// the announcing peer knows we hold, spec 06 §6.3) and the transactions of the recent
/// main-chain blocks (D56). The short ids must be pairwise distinct ([`distinct`]); each
/// entry is matched at most once. Nothing is copied (D364): the result names the matched
/// transactions by `(txid, wtxid)`.
pub(crate) fn match_pool<'a>(
    pool: impl IntoIterator<Item = &'a dyn PoolTx>,
    nonce: u64,
    short_ids: &[ShortId],
) -> Vec<Option<PoolRef>> {
    let mut map: HashMap<ShortId, Option<&dyn PoolTx>> = HashMap::new();
    let mut seen: HashSet<[u8; ID_BYTES]> = HashSet::new();
    for e in pool {
        // The same transaction from two sources (a pool and a recent block) is one candidate.
        if !seen.insert(*e.wtxid()) {
            continue;
        }
        map.entry(short_id(nonce, e.wtxid()))
            .and_modify(|v| *v = None)
            .or_insert(Some(e));
    }
    let mut used: HashSet<[u8; ID_BYTES]> = HashSet::new();
    short_ids
        .iter()
        .map(|s| {
            let e = map.get(s).copied().flatten()?;
            used.insert(*e.txid()).then(|| PoolRef {
                txid: *e.txid(),
                wtxid: *e.wtxid(),
            })
        })
        .collect()
}

/// A transaction a compact block can be completed from: a pool entry or a transaction of a
/// recent main-chain block.
pub(crate) trait PoolTx {
    fn wtxid(&self) -> &[u8; ID_BYTES];
    fn txid(&self) -> &[u8; ID_BYTES];
    fn tx(&self) -> &Tx;
    fn witness(&self) -> &Witness;
}

impl PoolTx for Entry {
    fn wtxid(&self) -> &[u8; ID_BYTES] {
        &self.wtxid
    }
    fn txid(&self) -> &[u8; ID_BYTES] {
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
    fn wtxid(&self) -> &[u8; ID_BYTES] {
        &self.wtxid
    }
    fn txid(&self) -> &[u8; ID_BYTES] {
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

/// Largest memory one missing transaction can add when it is fetched: the largest encoded
/// transaction plus the largest witness of any shape.
pub(crate) fn missing_max(witness_max: [u64; 2]) -> usize {
    let w = usize::try_from(witness_max[0].max(witness_max[1])).unwrap_or(usize::MAX);
    usize::try_from(kd_p2p::message::MAX_TX_LEN)
        .unwrap_or(usize::MAX)
        .saturating_add(w)
}

/// One transaction slot of a partial block.
#[derive(Debug)]
enum Slot {
    /// Not known yet: requested with `GetBlockTxs`.
    Missing,
    /// Held by the node's pools (or recent blocks): resolved when the block is complete.
    Pool(PoolRef),
    /// Sent by the announcing peer (`BlockTxs`): counted in the budget.
    Fetched(Box<(Tx, Witness)>),
}

/// A compact block being completed.
///
/// Memory (spec 06 §6.8, D364). [`Partial::bytes`] counts only what the announcing peer made
/// the node store: the coinbase, the epoch proofs, a fixed overhead per short id and the
/// transactions fetched with `BlockTxs`. Transactions matched from the node's own pools are
/// not copied: a slot holds their `(txid, wtxid)` and they are taken from the pools (cloned)
/// only in [`Partial::into_block`], immediately before the block is submitted. They are
/// therefore held by the pools anyway, bounded by the pool capacities, whatever the peer
/// announces — so a compact block whose transactions are all in the pools reconstructs at
/// any size the consensus allows, while a peer still cannot make the node hold more than
/// [`PARTIAL_PER_PEER`] (and all peers more than [`PARTIAL_TOTAL`]) beyond what it holds
/// anyway. A matched transaction that left the pools before completion makes
/// [`Partial::into_block`] fail; the manager then downloads the block in full.
#[derive(Debug)]
pub(crate) struct Partial {
    pub(crate) header: Header,
    coinbase: Coinbase,
    epoch_proofs: Vec<EpochProof>,
    nonce: u64,
    short_ids: Vec<ShortId>,
    txs: Vec<Slot>,
    /// Indexes still missing, ascending.
    missing: Vec<u32>,
    /// The peer that announced it (and is asked for the missing transactions).
    pub(crate) from: PeerId,
    pub(crate) since: Instant,
    /// Cumulative work of the chain it ends.
    pub(crate) work: U256,
    witness_max: [u64; 2],
    /// Estimated memory held beyond the pools.
    bytes: usize,
}

impl Partial {
    pub(crate) fn new(
        cb: CompactBlock,
        matched: Vec<Option<PoolRef>>,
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
        let bytes =
            cb.coinbase
                .encode()
                .len()
                .saturating_add(cb.epoch_proofs.iter().map(|e| e.encode().len()).sum())
                .saturating_add(cb.short_ids.len().saturating_mul(
                    std::mem::size_of::<ShortId>() + std::mem::size_of::<Slot>() + 4,
                ))
                .saturating_add(512);
        let txs = matched
            .into_iter()
            .map(|m| m.map_or(Slot::Missing, Slot::Pool))
            .collect();
        Self {
            header: cb.header,
            coinbase: cb.coinbase,
            epoch_proofs: cb.epoch_proofs,
            nonce: cb.nonce,
            short_ids: cb.short_ids,
            txs,
            missing,
            from,
            since: now,
            work,
            witness_max,
            bytes,
        }
    }

    /// The most memory the missing transactions can add once fetched
    /// (`missing × (MAX_TX_LEN + max WITNESS_MAX)`). If this alone exceeds the per-peer
    /// budget the block is not completed by `GetBlockTxs` but downloaded in full
    /// (`BlockData` + paged `GetWitness`, which takes the witnesses the node holds from its
    /// pools and fetches the rest page by page; D364).
    pub(crate) fn missing_bound(&self) -> usize {
        self.missing
            .len()
            .saturating_mul(missing_max(self.witness_max))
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
                *slot = Slot::Fetched(Box::new((t.tx, t.witness)));
            }
        }
        self.missing.drain(..n);
        self.since = now;
        Ok(())
    }

    /// The complete block, the matched transactions taken from the pools by `resolve`
    /// (`txid, wtxid` → transaction with witness). `None` while transactions are missing or if
    /// a matched transaction is no longer held (the caller downloads the block in full).
    pub(crate) fn into_block(
        self,
        resolve: impl Fn(&PoolRef) -> Option<(Tx, Witness)>,
    ) -> Option<(Header, BlockBody, Vec<Witness>)> {
        let mut txs = Vec::with_capacity(self.txs.len());
        let mut witnesses = Vec::with_capacity(self.txs.len());
        for slot in self.txs {
            let (t, w) = match slot {
                Slot::Missing => return None,
                Slot::Pool(r) => resolve(&r)?,
                Slot::Fetched(b) => *b,
            };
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

/// Takes a matched transaction from the pools a compact block was matched against (mempool,
/// stem pool, recent main-chain blocks), checking the witness-transaction id.
pub(crate) fn resolve_pool(
    mempool: &crate::mempool::Mempool,
    stem: &crate::mempool::Mempool,
    recent: &crate::node::recent::RecentTxs,
    r: &PoolRef,
) -> Option<(Tx, Witness)> {
    let pick =
        |e: &dyn PoolTx| (e.wtxid() == &r.wtxid).then(|| (e.tx().clone(), e.witness().clone()));
    mempool
        .get(&r.txid)
        .and_then(|e| pick(e))
        .or_else(|| stem.get(&r.txid).and_then(|e| pick(e)))
        .or_else(|| {
            recent
                .iter()
                .find(|t| t.wtxid == r.wtxid)
                .and_then(|t| pick(t))
        })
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
            cm: [n; 52],
            tag: [0; 8],
            enc_v: [0; 8],
            kem_ct: None,
        };
        (
            Tx {
                shape: Shape::TwoToTwo,
                fee_tier: 0,
                anchor: 0,
                nullifiers: vec![[n; 36], [n.wrapping_add(100); 36]],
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
            prev_id: [0; 48],
            tx_root: ids::tx_root(&body),
            witness_root: ids::witness_root(&body, &ws),
            state_root: [0; 52],
            weight: 0,
            fees: 0,
            generated: 0,
            epochs_proven: 0,
            epoch_root: ids::epoch_root(&body),
            nonce: 0,
        };
        (header, body, ws)
    }

    fn partial(cb: CompactBlock, m: Vec<Option<PoolRef>>, from: PeerId) -> Partial {
        Partial::new(cb, m, from, Instant::now(), U256::ZERO, WMAX)
    }

    #[test]
    fn reconstructs_with_missing_transactions_in_pages() {
        let (h, b, w) = block(3);
        let cb = compact_block(&h, &b, &w, 42);
        assert!(distinct(&cb.short_ids));
        // The mempool knows only transaction 1.
        let r1 = PoolRef {
            txid: ids::txid(&b.txs[1]),
            wtxid: ids::wtxid(&b.txs[1], &w[1]),
        };
        let matched = vec![None, Some(r1), None];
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
        let held = (b.txs[1].clone(), w[1].clone());
        let (h2, b2, w2) = p
            .into_block(|r| (*r == r1).then(|| held.clone()))
            .expect("complete");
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
                root: [0; 52],
                nullifiers: vec![],
                cm_out: [[0; 52]; 2],
                fee: 0,
                txid: ids::txid(&t.0),
            },
        }
    }

    #[test]
    fn duplicate_short_ids_are_detected_and_entries_matched_once() {
        let mut m = Mempool::new(1_000);
        let t = tx(5);
        m.admit(entry(&t), 0).expect("admit");
        let sid = short_id(9, &ids::wtxid(&t.0, &t.1));
        let sids = vec![sid; 1000];
        assert!(!distinct(&sids));
        // Even if called with duplicates, the entry is matched at most once.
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

    /// D364: a compact block of 120 maximum-size transactions, all in the mempool, is
    /// complete at once and its partial costs only the per-block overhead, far below the
    /// per-peer budget (it held 120 × ~1.18 MB = ~141 MB of copies before).
    #[test]
    fn pool_matched_block_of_any_size_costs_only_overhead() {
        const N: usize = 120;
        let wmax = kd_consensus::params::WITNESS_MAX;
        let wlen = usize::try_from(wmax[0]).expect("usize") - 64;
        let mut m = Mempool::new(u64::MAX);
        let mut txs = Vec::new();
        let mut ws = Vec::new();
        for i in 0..N {
            let n = u8::try_from(i).expect("u8");
            let (mut t, _) = tx_with(n, wlen);
            // Distinct nullifiers for every transaction (tx_with repeats them above 100).
            t.nullifiers = vec![[n; 36], [n ^ 0xff; 36]];
            t.nullifiers[1][0] = 0xaa;
            let w = Witness {
                proofs: vec![Proof {
                    system_id: 1,
                    bytes: vec![n; wlen],
                }],
            };
            m.admit(entry(&(t.clone(), w.clone())), 0).expect("admit");
            txs.push(t);
            ws.push(w);
        }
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
        let (mut h, _, _) = block(0);
        h.tx_root = ids::tx_root(&body);
        h.witness_root = ids::witness_root(&body, &ws);
        let cb = compact_block(&h, &body, &ws, 7);
        let matched = match_pool(m.iter().map(|e| e as &dyn PoolTx), cb.nonce, &cb.short_ids);
        assert_eq!(matched.iter().flatten().count(), N);
        let p = Partial::new(cb, matched, 1, Instant::now(), U256::ZERO, wmax);
        assert!(p.complete());
        assert_eq!(p.missing_bound(), 0);
        assert!(p.bytes() < 64 * 1024, "overhead only: {}", p.bytes());
        let mut s = PartialSet::default();
        let id = ids::block_id(&h);
        assert!(s.insert(id, p).is_empty(), "within the budget");
        let p = s.remove(&id).expect("kept");
        let empty = Mempool::new(1);
        let recent = crate::node::recent::RecentTxs::default();
        let (h2, b2, w2) = p
            .into_block(|r| resolve_pool(&m, &empty, &recent, r))
            .expect("reconstructed from the mempool");
        assert_eq!((h2, b2, w2), (h, body, ws));
    }

    /// D364: the missing part is bounded before anything is fetched, and fetched bytes are
    /// counted: a peer feeding many partials with fetched transactions is evicted oldest
    /// first, its total staying within the per-peer budget.
    #[test]
    fn fetched_bytes_are_budgeted_and_evicted() {
        let (h, b, w) = block(2);
        // Large fetched witnesses: 200 kB each.
        let big: Vec<(Tx, Witness)> = (0..2).map(|i| tx_with(i, 200_000)).collect();
        let body = BlockBody {
            txs: big.iter().map(|t| t.0.clone()).collect(),
            ..b
        };
        let bw: Vec<Witness> = big.iter().map(|t| t.1.clone()).collect();
        let _ = w;
        let mk = |nonce: u64| {
            let mut h = h.clone();
            h.nonce = nonce;
            let cb = compact_block(&h, &body, &bw, 1);
            (ids::block_id(&h), partial(cb, vec![None, None], 1))
        };
        let empty_size = mk(0).1.bytes();
        assert_eq!(mk(0).1.missing_bound(), 2 * missing_max(WMAX));
        // Room for about three filled partials of this peer.
        let budget = 3 * (empty_size + 400_000 + 2 * 3_000);
        let mut s = PartialSet::with_limits(budget, 100 * budget);
        let mut dropped_total = 0;
        let mut ids_in = Vec::new();
        for k in 1..=8 {
            let (id, p) = mk(k);
            dropped_total += s.insert(id, p).len();
            let p = s.get_mut(&id).expect("inserted");
            let before = p.bytes();
            let fill = big
                .iter()
                .map(|(t, w)| TxWithWitness {
                    tx: t.clone(),
                    witness: w.clone(),
                })
                .collect();
            p.fill(fill, Instant::now()).expect("fill");
            assert!(p.bytes() >= before + 400_000, "fetched bytes are counted");
            let d = s.grew(&id, before);
            dropped_total += d.len();
            ids_in.push(id);
            assert!(s.total() <= budget, "per-peer budget held");
        }
        assert!(dropped_total >= 4, "evicted: {dropped_total}");
        assert!(
            s.contains(&ids_in[7]) && !s.contains(&ids_in[0]),
            "oldest first"
        );
    }
}
