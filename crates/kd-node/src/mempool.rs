//! Mempool policy (spec 06 §6.3).
//!
//! Transactions are admitted only after their proof was verified by the caller. The pool keeps
//! at most one transaction per nullifier: a conflicting transaction is rejected unless it pays a
//! strictly higher fee tier with at least the same weight (replace-by-tier), limited to one
//! replacement per nullifier set per `REPLACE_INTERVAL` seconds.
//!
//! When the pool is (nearly) full, [`Mempool::min_accept_tier`] is the lowest fee tier a new
//! transaction needs to get in; the node reports it over RPC so that wallets choose a tier the
//! pool still accepts (06 §6.3, 07 §7.2).

use std::collections::{BTreeMap, HashMap};

use kd_core::types::{Digest, Tx, Witness};

/// Minimum time between two replacements touching the same nullifier (seconds).
pub const REPLACE_INTERVAL: u64 = 600;

/// The fee floor ([`Mempool::min_accept_tier`]) treats the pool as `1 / FLOOR_MARGIN_DIV`
/// smaller than it is (10 %, two full blocks at a capacity of `20 · Z`): a raised floor drops
/// back to 0 only once that much room is free, so it does not flap with every block while a
/// spammer refills the pool, and a transaction built at the reported tier still gets in when
/// others arrive while it is being proved.
pub const FLOOR_MARGIN_DIV: u64 = 10;

/// 48-byte transaction id (SHA3-384, D340).
pub type TxId = [u8; kd_core::field::ID_BYTES];

/// An admitted transaction.
#[derive(Clone, Debug)]
pub struct Entry {
    /// The transaction.
    pub tx: Tx,
    /// Its verified witness.
    pub witness: Witness,
    /// Transaction id.
    pub txid: TxId,
    /// Witness-transaction id.
    pub wtxid: TxId,
    /// Resolved anchor height.
    pub anchor_height: u64,
    /// Nominal weight.
    pub weight: u64,
    /// Admission time (seconds).
    pub added: u64,
    /// Statement the proof was verified against (re-checked after every tip change).
    pub statement: kd_core::statement::TxStatement,
}

/// Why a transaction was not admitted.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AdmitError {
    /// Same txid already present.
    #[error("already in mempool")]
    Duplicate,
    /// Conflicts with a pool transaction and does not qualify for replacement.
    #[error("conflicts with a mempool transaction")]
    Conflict,
    /// A replacement touching these nullifiers happened too recently.
    #[error("replacement rate limit")]
    RateLimited,
    /// Pool is full and the transaction does not beat the lowest-priority entry.
    #[error("mempool full")]
    Full,
}

/// The mempool.
#[derive(Debug)]
pub struct Mempool {
    entries: HashMap<TxId, Entry>,
    by_wtxid: HashMap<TxId, TxId>,
    by_nullifier: HashMap<Digest, TxId>,
    last_replace: HashMap<Digest, u64>,
    // (tier, Reverse(added), txid) ordering for block templates and eviction.
    order: BTreeMap<(u8, std::cmp::Reverse<u64>, TxId), ()>,
    total_weight: u64,
    max_weight: u64,
}

impl Mempool {
    /// New pool holding at most `max_weight` weight units.
    pub fn new(max_weight: u64) -> Self {
        Self {
            entries: HashMap::new(),
            by_wtxid: HashMap::new(),
            by_nullifier: HashMap::new(),
            last_replace: HashMap::new(),
            order: BTreeMap::new(),
            total_weight: 0,
            max_weight,
        }
    }

    /// Number of transactions.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Lookup by txid.
    pub fn get(&self, txid: &TxId) -> Option<&Entry> {
        self.entries.get(txid)
    }

    /// Lookup by wtxid.
    pub fn get_by_wtxid(&self, wtxid: &TxId) -> Option<&Entry> {
        self.entries.get(self.by_wtxid.get(wtxid)?)
    }

    /// All entries, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }

    /// Total nominal weight of the pool's transactions.
    pub fn weight(&self) -> u64 {
        self.total_weight
    }

    /// Capacity in weight units.
    pub fn max_weight(&self) -> u64 {
        self.max_weight
    }

    /// Change the capacity (the node follows the long-term median, D366). A smaller capacity
    /// evicts the lowest-priority entries (lowest tier first, newest first within a tier, as
    /// admission does) until the pool fits; returns the evicted txids.
    pub fn set_max_weight(&mut self, max_weight: u64) -> Vec<TxId> {
        self.max_weight = max_weight;
        let mut gone = Vec::new();
        while self.total_weight > self.max_weight {
            let Some(k) = self.order.keys().next().map(|k| k.2) else {
                break;
            };
            self.remove_entry(&k);
            gone.push(k);
        }
        gone
    }

    /// Fee floor: the lowest fee tier (`< n_tiers`) at which a new, non-conflicting transaction
    /// of nominal weight `weight` is admitted, with the [`FLOOR_MARGIN_DIV`] margin: 0 while
    /// that much room is free; otherwise one above the highest tier among the lowest-priority
    /// entries it would have to evict (a newcomer never evicts an entry of its own tier, which
    /// is older). If the margin is filled with top-tier transactions, the top tier while one
    /// still fits without the margin, `None` otherwise (no tier is accepted). Cost: a walk over
    /// at most the entries filling the margin.
    pub fn min_accept_tier(&self, weight: u64, n_tiers: u8) -> Option<u8> {
        let top = n_tiers.checked_sub(1)?;
        let margin = self.max_weight / FLOOR_MARGIN_DIV;
        if let Some(t) = self.floor_with(weight, margin).filter(|t| *t <= top) {
            return Some(t);
        }
        // No tier survives the margin (or the pool is smaller than it): the exact rule decides
        // whether any tier gets in at all.
        match self.floor_with(weight, 0) {
            Some(0) => Some(0),
            Some(t) if t <= top => Some(top),
            _ => None,
        }
    }

    /// The floor with `margin` weight units kept free; `None` if the tier would exceed `u8` or
    /// the transaction does not fit even into an empty pool.
    fn floor_with(&self, weight: u64, margin: u64) -> Option<u8> {
        let mut need = self
            .total_weight
            .saturating_add(weight)
            .saturating_add(margin)
            .saturating_sub(self.max_weight);
        if need == 0 {
            return Some(0);
        }
        for (k, ()) in &self.order {
            need = need.saturating_sub(self.entries.get(&k.2).map_or(0, |e| e.weight));
            if need == 0 {
                return k.0.checked_add(1);
            }
        }
        None
    }

    /// True if a pool transaction spends this nullifier.
    pub fn spends(&self, nf: &Digest) -> bool {
        self.by_nullifier.contains_key(nf)
    }

    fn key(e: &Entry) -> (u8, std::cmp::Reverse<u64>, TxId) {
        (e.tx.fee_tier, std::cmp::Reverse(e.added), e.txid)
    }

    fn remove_entry(&mut self, txid: &TxId) -> Option<Entry> {
        let e = self.entries.remove(txid)?;
        if self.by_wtxid.get(&e.wtxid) == Some(txid) {
            self.by_wtxid.remove(&e.wtxid);
        }
        for nf in &e.tx.nullifiers {
            if self.by_nullifier.get(nf) == Some(txid) {
                self.by_nullifier.remove(nf);
            }
        }
        self.order.remove(&Self::key(&e));
        self.total_weight -= e.weight;
        Some(e)
    }

    /// Remove a transaction by txid.
    pub fn remove(&mut self, txid: &TxId) -> Option<Entry> {
        self.remove_entry(txid)
    }

    /// Check admission without mutating (call before expensive proof verification).
    /// Returns `(conflicts, victims)`. `_added` (the entry's arrival time) does not matter:
    /// only entries of a strictly lower tier are evicted.
    pub fn plan(
        &self,
        tx: &Tx,
        txid: &TxId,
        weight: u64,
        _added: u64,
        now: u64,
    ) -> Result<(Vec<TxId>, Vec<TxId>), AdmitError> {
        if self.entries.contains_key(txid) {
            return Err(AdmitError::Duplicate);
        }
        let mut conflicts: Vec<TxId> = tx
            .nullifiers
            .iter()
            .filter_map(|nf| self.by_nullifier.get(nf).copied())
            .collect();
        conflicts.sort_unstable();
        conflicts.dedup();
        if !conflicts.is_empty() {
            for c in &conflicts {
                let old = &self.entries[c];
                if tx.fee_tier <= old.tx.fee_tier || weight < old.weight {
                    return Err(AdmitError::Conflict);
                }
            }
            let recently = tx.nullifiers.iter().any(|nf| {
                self.last_replace
                    .get(nf)
                    .is_some_and(|t| now.saturating_sub(*t) < REPLACE_INTERVAL)
            });
            if recently {
                return Err(AdmitError::RateLimited);
            }
        }
        let freed: u64 = conflicts.iter().map(|c| self.entries[c].weight).sum();
        let mut need = (self.total_weight - freed + weight).saturating_sub(self.max_weight);
        let mut victims = Vec::new();
        for (k, ()) in self.order.iter() {
            if need == 0 {
                break;
            }
            if conflicts.contains(&k.2) {
                continue;
            }
            // Only entries of a strictly lower tier are evicted (06 §6.3): not one of the same
            // tier, whatever the times (a promoted stem transaction keeps its older `added`)
            // or txids (same second).
            if k.0 >= tx.fee_tier {
                return Err(AdmitError::Full);
            }
            victims.push(k.2);
            need = need.saturating_sub(self.entries[&k.2].weight);
        }
        if need > 0 {
            return Err(AdmitError::Full);
        }
        Ok((conflicts, victims))
    }

    /// Admit a verified transaction at time `now`. Returns the txids it replaced or evicted.
    pub fn admit(&mut self, e: Entry, now: u64) -> Result<Vec<TxId>, AdmitError> {
        let (conflicts, victims) = self.plan(&e.tx, &e.txid, e.weight, e.added, now)?;
        for c in &conflicts {
            self.remove_entry(c);
        }
        if !conflicts.is_empty() {
            for nf in &e.tx.nullifiers {
                self.last_replace.insert(*nf, now);
            }
        }
        for v in &victims {
            self.remove_entry(v);
        }
        for nf in &e.tx.nullifiers {
            self.by_nullifier.insert(*nf, e.txid);
        }
        self.order.insert(Self::key(&e), ());
        self.total_weight += e.weight;
        self.by_wtxid.insert(e.wtxid, e.txid);
        self.entries.insert(e.txid, e);
        let mut out = conflicts;
        out.extend(victims);
        Ok(out)
    }

    /// Remove every entry for which `keep` returns false; returns the removed txids.
    pub fn retain(&mut self, mut keep: impl FnMut(&Entry) -> bool) -> Vec<TxId> {
        let gone: Vec<TxId> = self
            .entries
            .values()
            .filter(|e| !keep(e))
            .map(|e| e.txid)
            .collect();
        for t in &gone {
            self.remove_entry(t);
        }
        gone
    }

    /// Remove transactions included in a block and any pool transaction conflicting with them
    /// (spending one of its nullifiers).
    pub fn remove_for_block(&mut self, txids: &[TxId], nullifiers: &[Digest]) {
        for t in txids {
            self.remove_entry(t);
        }
        let conflicting: Vec<TxId> = nullifiers
            .iter()
            .filter_map(|nf| self.by_nullifier.get(nf).copied())
            .collect();
        for t in conflicting {
            self.remove_entry(&t);
        }
    }

    /// Drop transactions whose anchor is older than `min_anchor_height`.
    pub fn expire_anchors(&mut self, min_anchor_height: u64) -> Vec<TxId> {
        let old: Vec<TxId> = self
            .entries
            .values()
            .filter(|e| e.anchor_height < min_anchor_height)
            .map(|e| e.txid)
            .collect();
        for t in &old {
            self.remove_entry(t);
        }
        old
    }

    /// Transactions for a block template: highest tier first, then oldest, up to `max_weight`.
    pub fn select(&self, max_weight: u64) -> Vec<&Entry> {
        let mut out = Vec::new();
        let mut used = 0u64;
        for (k, ()) in self.order.iter().rev() {
            let e = &self.entries[&k.2];
            if used + e.weight <= max_weight {
                used += e.weight;
                out.push(e);
            }
        }
        out
    }

    /// Drop replacement bookkeeping older than `REPLACE_INTERVAL`.
    pub fn gc(&mut self, now: u64) {
        self.last_replace
            .retain(|_, t| now.saturating_sub(*t) < REPLACE_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kd_core::types::{Output, Proof, Shape};

    fn entry(id: u8, nfs: &[u8], tier: u8, weight: u64, added: u64) -> Entry {
        let out = Output {
            cm: [0; 52],
            tag: [0; 8],
            enc_v: [0; 8],
            kem_ct: None,
        };
        let mut nullifiers: Vec<Digest> = nfs.iter().map(|b| [*b; 36]).collect();
        nullifiers.resize(2, [200 + id; 36]);
        Entry {
            tx: Tx {
                shape: Shape::TwoToTwo,
                fee_tier: tier,
                anchor: 0,
                nullifiers,
                outputs: [out.clone(), out],
            },
            witness: Witness {
                proofs: vec![Proof {
                    system_id: 1,
                    bytes: vec![],
                }],
            },
            txid: [id; 48],
            wtxid: [id; 48],
            anchor_height: 10,
            weight,
            added,
            statement: kd_core::statement::TxStatement {
                pool_id: 1,
                root: [0; 52],
                nullifiers: vec![],
                cm_out: [[0; 52]; 2],
                fee: 0,
                txid: [id; 48],
            },
        }
    }

    #[test]
    fn conflict_and_replace_by_tier() {
        let mut m = Mempool::new(1_000);
        assert_eq!(m.admit(entry(1, &[9], 0, 10, 0), 0), Ok(vec![]));
        assert_eq!(
            m.admit(entry(1, &[9], 0, 10, 0), 0),
            Err(AdmitError::Duplicate)
        );
        assert_eq!(
            m.admit(entry(2, &[9], 0, 10, 1), 1),
            Err(AdmitError::Conflict)
        );
        assert_eq!(m.admit(entry(3, &[9], 1, 10, 2), 2), Ok(vec![[1; 48]]));
        assert!(m.get(&[1; 48]).is_none());
        assert_eq!(
            m.admit(entry(4, &[9], 2, 10, 3), 3),
            Err(AdmitError::RateLimited)
        );
        assert_eq!(
            m.admit(
                entry(4, &[9], 2, 10, 3 + REPLACE_INTERVAL),
                3 + REPLACE_INTERVAL
            ),
            Ok(vec![[3; 48]])
        );
    }

    #[test]
    fn eviction_and_selection_order() {
        let mut m = Mempool::new(30);
        m.admit(entry(1, &[1], 0, 10, 0), 0).ok();
        m.admit(entry(2, &[2], 1, 10, 1), 1).ok();
        m.admit(entry(3, &[3], 2, 10, 2), 2).ok();
        // Full: a tier-0 newcomer cannot evict anything better.
        assert_eq!(m.admit(entry(4, &[4], 0, 10, 3), 3), Err(AdmitError::Full));
        // A tier-3 newcomer evicts the lowest (tier 0).
        assert_eq!(m.admit(entry(5, &[5], 3, 10, 4), 4), Ok(vec![[1; 48]]));
        let sel: Vec<u8> = m.select(20).iter().map(|e| e.txid[0]).collect();
        assert_eq!(sel, vec![5, 3]);
    }

    /// QA (docs/qa-network.md, N6): a newcomer evicts only entries of a strictly lower tier
    /// (06 §6.3), also when it arrives in the same second with a larger txid, or carries an
    /// older `added` (a stem transaction promoted to the mempool).
    #[test]
    fn eviction_never_takes_an_entry_of_the_same_tier() {
        let mut m = Mempool::new(10);
        assert_eq!(m.admit(entry(1, &[1], 0, 10, 5), 5), Ok(vec![]));
        assert_eq!(m.admit(entry(2, &[2], 0, 10, 5), 5), Err(AdmitError::Full));
        assert!(m.get(&[1; 48]).is_some());
        let mut m = Mempool::new(20);
        m.admit(entry(1, &[1], 0, 10, 10), 10).expect("room");
        m.admit(entry(2, &[2], 0, 10, 11), 11).expect("room");
        assert_eq!(m.admit(entry(3, &[3], 0, 10, 5), 12), Err(AdmitError::Full));
        assert_eq!(m.len(), 2);
    }

    #[test]
    fn fee_floor() {
        // Capacity 100, margin 10: the floor rises once less than 10 + weight is free.
        let mut m = Mempool::new(100);
        for i in 0..8 {
            m.admit(entry(i, &[i], 0, 10, u64::from(i)), u64::from(i))
                .ok();
        }
        assert_eq!(m.min_accept_tier(10, 4), Some(0));
        m.admit(entry(8, &[8], 1, 10, 8), 8).ok();
        // 90 used: room for the transaction itself, but not for the margin as well: the floor
        // is the tier that evicts one tier-0 entry.
        assert_eq!(m.weight(), 90);
        assert_eq!(m.min_accept_tier(10, 4), Some(1));
        m.remove(&[8; 48]);
        assert_eq!(m.min_accept_tier(10, 4), Some(0));
        // Only tier-2 entries at the bottom: tier 3 needed.
        let mut m = Mempool::new(100);
        for i in 0..10 {
            m.admit(entry(i, &[i], 2, 10, 0), 0).ok();
        }
        assert_eq!(m.min_accept_tier(10, 4), Some(3));
        // A heavier newcomer needs several victims: the highest of their tiers counts.
        let mut m = Mempool::new(100);
        m.admit(entry(1, &[1], 0, 50, 0), 0).ok();
        m.admit(entry(2, &[2], 2, 50, 0), 0).ok();
        assert_eq!(m.min_accept_tier(10, 4), Some(1));
        assert_eq!(m.min_accept_tier(60, 4), Some(3));
        // Full of top-tier transactions: none.
        let mut m = Mempool::new(100);
        for i in 0..10 {
            m.admit(entry(i, &[i], 3, 10, 0), 0).ok();
        }
        assert_eq!(m.min_accept_tier(10, 4), None);
        // The margin is top tier, but a lower entry is still evictable: the top tier.
        let mut m = Mempool::new(100);
        m.admit(entry(1, &[1], 0, 10, 0), 0).ok();
        for i in 2..11 {
            m.admit(entry(i, &[i], 3, 10, 0), 0).ok();
        }
        assert_eq!(m.min_accept_tier(10, 4), Some(3));
        assert_eq!(m.admit(entry(20, &[20], 3, 10, 1), 1), Ok(vec![[1; 48]]));
        assert_eq!(m.min_accept_tier(10, 4), None);
        // The reported tier is admitted.
        let mut m = Mempool::new(100);
        for i in 0..10 {
            m.admit(entry(i, &[i], 0, 10, u64::from(i)), u64::from(i))
                .ok();
        }
        assert_eq!(m.min_accept_tier(10, 4), Some(1));
        assert_eq!(
            m.admit(entry(20, &[20], 0, 10, 20), 20),
            Err(AdmitError::Full)
        );
        assert_eq!(m.admit(entry(21, &[21], 1, 10, 21), 21), Ok(vec![[9; 48]]));
        // A tiny pool (capacity below margin + transaction) falls back to the exact rule.
        let m = Mempool::new(10);
        assert_eq!(m.min_accept_tier(10, 4), Some(0));
        assert_eq!(m.min_accept_tier(11, 4), None);
        assert_eq!(m.min_accept_tier(10, 0), None);
    }

    #[test]
    fn block_removal_and_anchor_expiry() {
        let mut m = Mempool::new(1_000);
        m.admit(entry(1, &[1], 0, 10, 0), 0).ok();
        m.admit(entry(2, &[2], 0, 10, 0), 0).ok();
        m.remove_for_block(&[[9; 48]], &[[2; 36]]);
        assert!(m.get(&[2; 48]).is_none());
        assert_eq!(m.expire_anchors(11), vec![[1; 48]]);
        assert!(m.is_empty());
    }

    /// D366: a raised capacity admits more, a lowered one evicts the lowest priority first.
    #[test]
    fn capacity_follows_and_evicts_lowest_priority() {
        let mut m = Mempool::new(30);
        m.admit(entry(1, &[1], 2, 10, 1), 1).expect("a");
        m.admit(entry(2, &[2], 0, 10, 2), 2).expect("b");
        m.admit(entry(3, &[3], 1, 10, 3), 3).expect("c");
        assert_eq!(m.admit(entry(4, &[4], 0, 10, 4), 4), Err(AdmitError::Full));
        assert!(m.set_max_weight(40).is_empty());
        m.admit(entry(4, &[4], 0, 10, 4), 4)
            .expect("room after raising");
        assert_eq!(m.max_weight(), 40);
        let gone = m.set_max_weight(20);
        // Tier 0 goes first, the newer of the two before the older.
        assert_eq!(gone.len(), 2);
        assert_eq!(m.weight(), 20);
        assert!(m.get(&[1; 48]).is_some() && m.get(&[3; 48]).is_some());
    }
}
