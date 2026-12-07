//! Store of verified node proofs (design §5.3): content-addressed by `proof_id`, indexed by
//! `(E, manifest_id, position)`. Only verified proofs enter it. Own proofs are never evicted;
//! others' are bounded by a byte quota and by `max_alts` alternatives per position (the first
//! verified ones are kept; with positional payees competing proofs differ only in who is paid).
//!
//! This stage keeps the store in memory; resumability across restarts (atomic files, verified
//! on load) comes with the real prover backend (design stage 1).

use std::collections::HashMap;
use std::sync::Arc;

use crate::manifest::ManifestId;
use crate::position::Pos;
use crate::proof::{NodeProof, ProofId};

/// A stored proof.
#[derive(Clone, Debug)]
pub struct Stored {
    /// The proof.
    pub proof: Arc<NodeProof>,
    /// Its id.
    pub id: ProofId,
    /// Produced by this participant.
    pub own: bool,
    /// Insertion order (first verified first).
    pub seq: u64,
}

/// Why a proof was not stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The quota for others' proofs is used up, or the position has enough better alternatives.
    #[error("store full")]
    Full,
}

type Key = (u64, ManifestId, Pos);

/// The proof store.
#[derive(Debug)]
pub struct ProofStore {
    by_id: HashMap<ProofId, (Key, Stored)>,
    by_pos: HashMap<Key, Vec<ProofId>>,
    others_bytes: usize,
    cap_others_bytes: usize,
    max_alts: usize,
    seq: u64,
}

impl ProofStore {
    /// A store with a byte quota for others' proofs and `max_alts` alternatives per position.
    pub fn new(cap_others_bytes: usize, max_alts: usize) -> Self {
        Self {
            by_id: HashMap::new(),
            by_pos: HashMap::new(),
            others_bytes: 0,
            cap_others_bytes,
            max_alts: max_alts.max(1),
            seq: 0,
        }
    }

    /// Inserts a verified proof of `(epoch, manifest_id)`; returns its id.
    pub fn insert(
        &mut self,
        manifest_id: ManifestId,
        proof: Arc<NodeProof>,
        own: bool,
    ) -> Result<ProofId, StoreError> {
        let id = proof.proof_id();
        if let Some((_, s)) = self.by_id.get_mut(&id) {
            if own && !s.own {
                s.own = true;
                self.others_bytes = self.others_bytes.saturating_sub(proof.encoded_len());
            }
            return Ok(id);
        }
        let key = (proof.epoch, manifest_id, proof.pos());
        let size = proof.encoded_len();
        if !own {
            // Alternatives of others at this position.
            let others: Vec<ProofId> = self
                .by_pos
                .get(&key)
                .map(|v| {
                    v.iter()
                        .filter(|i| self.by_id.get(*i).is_some_and(|(_, s)| !s.own))
                        .copied()
                        .collect()
                })
                .unwrap_or_default();
            if others.len() >= self.max_alts {
                // Positional payees: alternatives are equivalent; the first verified are kept.
                return Err(StoreError::Full);
            }
            if self.others_bytes.saturating_add(size) > self.cap_others_bytes {
                return Err(StoreError::Full);
            }
            self.others_bytes += size;
        }
        self.seq += 1;
        let stored = Stored {
            proof,
            id,
            own,
            seq: self.seq,
        };
        self.by_pos.entry(key).or_default().push(id);
        self.by_id.insert(id, (key, stored));
        Ok(id)
    }

    fn remove(&mut self, id: &ProofId) {
        if let Some((key, s)) = self.by_id.remove(id) {
            if !s.own {
                self.others_bytes = self.others_bytes.saturating_sub(s.proof.encoded_len());
            }
            if let Some(v) = self.by_pos.get_mut(&key) {
                v.retain(|i| i != id);
                if v.is_empty() {
                    self.by_pos.remove(&key);
                }
            }
        }
    }

    /// A proof by id.
    pub fn get(&self, id: &ProofId) -> Option<&Stored> {
        self.by_id.get(id).map(|(_, s)| s)
    }

    /// `true` if stored.
    pub fn contains(&self, id: &ProofId) -> bool {
        self.by_id.contains_key(id)
    }

    /// The stored alternatives at a position, in insertion order.
    pub fn at(&self, epoch: u64, manifest_id: &ManifestId, pos: Pos) -> Vec<&Stored> {
        self.by_pos
            .get(&(epoch, *manifest_id, pos))
            .map(|v| v.iter().filter_map(|i| self.get(i)).collect())
            .unwrap_or_default()
    }

    /// Drops every proof of an epoch (claimed deep enough, or its manifest was invalidated).
    pub fn drop_epoch(&mut self, epoch: u64) {
        let ids: Vec<ProofId> = self
            .by_id
            .iter()
            .filter(|(_, (k, _))| k.0 == epoch)
            .map(|(i, _)| *i)
            .collect();
        for id in ids {
            self.remove(&id);
        }
    }

    /// Number of stored proofs.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// `true` if empty.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Bytes of others' proofs.
    pub fn others_bytes(&self) -> usize {
        self.others_bytes
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::payee::{Payees, Pd};

    fn proof(index: u32, pd: u8) -> Arc<NodeProof> {
        let mut b = [0u8; 52];
        b[0] = pd;
        Arc::new(NodeProof {
            epoch: 1,
            level: 2,
            index,
            rel: 4,
            payees: Payees::from_vec(vec![Pd::new(b).unwrap()]).unwrap(),
            artifact: vec![0; 10],
        })
    }

    #[test]
    fn alternatives_quota_and_own() {
        let mid = [1u8; 32];
        let mut s = ProofStore::new(1 << 20, 2);
        s.insert(mid, proof(0, 1), false).unwrap();
        s.insert(mid, proof(0, 2), false).unwrap();
        // A third alternative of others is refused (the first verified are kept).
        assert_eq!(s.insert(mid, proof(0, 3), false), Err(StoreError::Full));
        assert_eq!(s.at(1, &mid, Pos::node(2, 0)).len(), 2);
        // Own proofs are always kept.
        s.insert(mid, proof(0, 5), true).unwrap();
        assert_eq!(s.at(1, &mid, Pos::node(2, 0)).len(), 3);
        // Duplicate insert returns the same id.
        let id = s.insert(mid, proof(0, 5), false).unwrap();
        assert!(s.get(&id).unwrap().own);
        // Byte quota.
        let mut small = ProofStore::new(10, 4);
        assert_eq!(small.insert(mid, proof(1, 1), false), Err(StoreError::Full));
        assert!(small.insert(mid, proof(1, 1), true).is_ok());
        s.drop_epoch(1);
        assert!(s.is_empty());
        assert_eq!(s.others_bytes(), 0);
    }
}
