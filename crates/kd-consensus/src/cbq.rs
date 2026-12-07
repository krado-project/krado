//! The coinbase-maturity queue (spec 05 §5.3, D68): `CBQ_SLOTS = 64` slots, slot `j mod 64`
//! holding the digest `q_j` of the coinbase commitments of block `j`, committed by `cbq_root`,
//! the depth-6 Merkle root with nodes `S12(DS_CBQNODE, left ‖ right)` (empty slot `0^12`).
//! The commitments of the last `COINBASE_MATURITY` blocks are kept natively, so that they can
//! be appended to the note tree when they mature.

use std::collections::VecDeque;

use kd_core::types::{ProofDigest, WideDigest};
use kd_crypto::poseidon::{DS_CBQ, DS_CBQNODE, DS_CBQSTEP};

use crate::params::COINBASE_MATURITY;
use crate::sigma::{elements, limbs16_u64};
use crate::state::ConsensusCrypto;

/// `CBQ_SLOTS`.
pub const CBQ_SLOTS: usize = 64;
const DEPTH: usize = 6;
/// Stale digests in a state snapshot (slots of `b − 63 … b − 60`, 06 §6.9).
pub const STALE: usize = CBQ_SLOTS - LISTS;
/// Coinbase-commitment lists in a state snapshot (blocks `b − 59 … b`).
pub const LISTS: usize = 60;
const _: () = assert!(LISTS as u64 == COINBASE_MATURITY);
const _: () = assert!(1 << DEPTH == CBQ_SLOTS && COINBASE_MATURITY < CBQ_SLOTS as u64);

/// `q_j`: `q ← S12(DS_CBQ, limbs16_u64(j) ‖ [n])`, then `q ← S12(DS_CBQSTEP, q ‖ cm_k)` for
/// every commitment in output order.
pub fn queue_digest(c: &impl ConsensusCrypto, j: u64, cms: &[WideDigest]) -> ProofDigest {
    let mut x = limbs16_u64(j).to_vec();
    // n ≤ MAX_COINBASE_OUTPUTS < p.
    x.push(u32::try_from(cms.len()).unwrap_or(u32::MAX));
    let mut q = c.s12(DS_CBQ, &x);
    for cm in cms {
        let mut x: Vec<u32> = elements(&q).collect();
        x.extend(elements(cm));
        q = c.s12(DS_CBQSTEP, &x);
    }
    q
}

fn node(c: &impl ConsensusCrypto, l: &ProofDigest, r: &ProofDigest) -> ProofDigest {
    let mut x: Vec<u32> = elements(l).collect();
    x.extend(elements(r));
    c.s12(DS_CBQNODE, &x)
}

/// The queue: the slot tree and the pending (not yet matured) commitments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinbaseQueue {
    /// Heap layout: `nodes[1]` is the root, slot `s` is `nodes[64 + s]`.
    nodes: Vec<ProofDigest>,
    /// `(j, commitments of block j)` for the last `COINBASE_MATURITY` blocks, oldest first.
    pending: VecDeque<(u64, Vec<WideDigest>)>,
}

/// Undo record of one block's queue update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CbqUndo {
    slot: usize,
    path: [ProofDigest; DEPTH + 1],
    popped: Option<(u64, Vec<WideDigest>)>,
}

impl CoinbaseQueue {
    /// The genesis queue: slot 0 = `q_0` of the genesis coinbase (no outputs), all other
    /// slots empty.
    pub fn genesis(c: &impl ConsensusCrypto) -> Self {
        let mut q = Self {
            nodes: vec![[0; 52]; 2 * CBQ_SLOTS],
            pending: VecDeque::new(),
        };
        for i in (1..CBQ_SLOTS).rev() {
            q.nodes[i] = node(c, &q.nodes[2 * i], &q.nodes[2 * i + 1]);
        }
        q.pending.push_back((0, Vec::new()));
        let path = q.path_with(c, 0, &queue_digest(c, 0, &[]));
        q.set_path(0, &path);
        q
    }

    /// The queue of a state snapshot at boundary `b` (06 §6.9): the stale digests `q_j` of
    /// `j = b − 63 … b − 60` and the coinbase commitments of blocks `j = b − 59 … b`, each list
    /// at most `MAX_COINBASE_OUTPUTS` long. Slots of heights `j < 0` (boundaries below 63, on
    /// test networks with short epochs) are empty: their stale digest must be `0^12` and their
    /// list empty (D90). The root must still be checked against `σ_b.cbq_root`.
    pub fn from_snapshot(
        c: &impl ConsensusCrypto,
        b: u64,
        stale: &[ProofDigest; STALE],
        lists: &[Vec<WideDigest>; LISTS],
    ) -> Option<Self> {
        let mut q = Self {
            nodes: vec![[0; 52]; 2 * CBQ_SLOTS],
            pending: VecDeque::new(),
        };
        let first = i128::from(b) - (CBQ_SLOTS as i128 - 1);
        for (i, d) in stale.iter().enumerate() {
            let j = first + i as i128;
            match u64::try_from(j) {
                Ok(j) => q.nodes[CBQ_SLOTS + slot_of(j)] = *d,
                Err(_) if *d == [0; 52] => {}
                Err(_) => return None,
            }
        }
        for (i, cms) in lists.iter().enumerate() {
            if cms.len() > crate::params::MAX_COINBASE_OUTPUTS {
                return None;
            }
            let j = first + (STALE + i) as i128;
            match u64::try_from(j) {
                Ok(j) => {
                    q.nodes[CBQ_SLOTS + slot_of(j)] = queue_digest(c, j, cms);
                    q.pending.push_back((j, cms.clone()));
                }
                Err(_) if cms.is_empty() => {}
                Err(_) => return None,
            }
        }
        for i in (1..CBQ_SLOTS).rev() {
            q.nodes[i] = node(c, &q.nodes[2 * i], &q.nodes[2 * i + 1]);
        }
        Some(q)
    }

    /// The snapshot form of the queue after block `b` ([`CoinbaseQueue::from_snapshot`]).
    pub fn snapshot_parts(&self, b: u64) -> ([ProofDigest; STALE], [Vec<WideDigest>; LISTS]) {
        let first = i128::from(b) - (CBQ_SLOTS as i128 - 1);
        let stale = core::array::from_fn(|i| {
            u64::try_from(first + i as i128).map_or([0; 52], |j| self.nodes[CBQ_SLOTS + slot_of(j)])
        });
        let lists = core::array::from_fn(|i| {
            u64::try_from(first + (STALE + i) as i128)
                .ok()
                .and_then(|j| {
                    self.pending
                        .iter()
                        .find(|(k, _)| *k == j)
                        .map(|(_, v)| v.clone())
                })
                .unwrap_or_default()
        });
        (stale, lists)
    }

    /// `cbq_root`.
    pub fn root(&self) -> ProofDigest {
        self.nodes[1]
    }

    /// The digest in slot `s`.
    pub fn slot(&self, s: usize) -> Option<ProofDigest> {
        (s < CBQ_SLOTS).then(|| self.nodes[CBQ_SLOTS + s])
    }

    /// The pending commitments, `(j, cms)` oldest first.
    pub fn pending(&self) -> impl Iterator<Item = &(u64, Vec<WideDigest>)> {
        self.pending.iter()
    }

    /// The commitments maturing in block `h` (those of block `h − COINBASE_MATURITY`).
    pub fn maturing(&self, h: u64) -> &[WideDigest] {
        match self.pending.front() {
            Some((j, cms)) if h >= COINBASE_MATURITY && *j == h - COINBASE_MATURITY => cms,
            _ => &[],
        }
    }

    /// The path from slot `s` to the root when it holds `q` (leaf first).
    fn path_with(&self, c: &impl ConsensusCrypto, s: usize, q: &ProofDigest) -> [ProofDigest; 7] {
        let mut path = [[0u8; 52]; DEPTH + 1];
        let mut i = CBQ_SLOTS + s;
        let mut cur = *q;
        path[0] = cur;
        for p in path.iter_mut().skip(1) {
            let sib = self.nodes[i ^ 1];
            cur = if i & 1 == 0 {
                node(c, &cur, &sib)
            } else {
                node(c, &sib, &cur)
            };
            i >>= 1;
            *p = cur;
        }
        path
    }

    fn set_path(&mut self, s: usize, path: &[ProofDigest; DEPTH + 1]) {
        let mut i = CBQ_SLOTS + s;
        for p in path {
            self.nodes[i] = *p;
            i >>= 1;
        }
    }

    fn get_path(&self, s: usize) -> [ProofDigest; DEPTH + 1] {
        let mut i = CBQ_SLOTS + s;
        core::array::from_fn(|_| {
            let v = self.nodes[i];
            i >>= 1;
            v
        })
    }

    /// `(q_h, cbq_root)` after block `h` with these coinbase commitments (not applied).
    pub fn preview(&self, c: &impl ConsensusCrypto, h: u64, cms: &[WideDigest]) -> ProofDigest {
        let s = slot_of(h);
        self.path_with(c, s, &queue_digest(c, h, cms))[DEPTH]
    }

    /// Apply block `h`: drop the matured commitments of block `h − 60`, write `q_h` to slot
    /// `h mod 64` and keep `cms` pending.
    pub fn commit(&mut self, c: &impl ConsensusCrypto, h: u64, cms: Vec<WideDigest>) -> CbqUndo {
        let s = slot_of(h);
        let old = self.get_path(s);
        let popped = if h >= COINBASE_MATURITY
            && self
                .pending
                .front()
                .is_some_and(|(j, _)| *j == h - COINBASE_MATURITY)
        {
            self.pending.pop_front()
        } else {
            None
        };
        let path = self.path_with(c, s, &queue_digest(c, h, &cms));
        self.set_path(s, &path);
        self.pending.push_back((h, cms));
        CbqUndo {
            slot: s,
            path: old,
            popped,
        }
    }

    /// Revert the last [`CoinbaseQueue::commit`].
    pub fn undo(&mut self, u: CbqUndo) {
        self.pending.pop_back();
        if let Some(p) = u.popped {
            self.pending.push_front(p);
        }
        self.set_path(u.slot, &u.path);
    }
}

fn slot_of(h: u64) -> usize {
    usize::try_from(h % CBQ_SLOTS as u64).unwrap_or(0)
}

/// The slot index of block `h` (`h mod CBQ_SLOTS`).
pub fn slot_index(h: u64) -> usize {
    slot_of(h)
}

impl CbqUndo {
    /// The slot this block overwrote.
    pub fn slot(&self) -> usize {
        self.slot
    }

    /// The digest the slot held before the block.
    pub fn old_slot(&self) -> ProofDigest {
        self.path[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::PoseidonCrypto;

    fn naive_root(c: &PoseidonCrypto, slots: &[ProofDigest]) -> ProofDigest {
        let mut level = slots.to_vec();
        while level.len() > 1 {
            level = level.chunks(2).map(|p| node(c, &p[0], &p[1])).collect();
        }
        level[0]
    }

    #[test]
    fn genesis_and_updates_match_definition() {
        let c = PoseidonCrypto;
        let mut q = CoinbaseQueue::genesis(&c);
        let mut slots = vec![[0u8; 52]; CBQ_SLOTS];
        slots[0] = queue_digest(&c, 0, &[]);
        assert_eq!(q.root(), naive_root(&c, &slots));
        let cm = |x: u8| [x; 52];
        let mut undos = Vec::new();
        let mut states = Vec::new();
        for h in 1..=130u64 {
            let cms: Vec<WideDigest> = (0..(h % 3))
                .map(|k| cm(u8::try_from(h % 50 + k).unwrap_or(0)))
                .collect();
            let preview = q.preview(&c, h, &cms);
            states.push(q.clone());
            let mature: Vec<WideDigest> = q.maturing(h).to_vec();
            if h >= COINBASE_MATURITY {
                let j = h - COINBASE_MATURITY;
                let expect: Vec<WideDigest> = (0..(j % 3))
                    .map(|k| cm(u8::try_from(j % 50 + k).unwrap_or(0)))
                    .collect();
                assert_eq!(mature, expect, "block {h}");
            } else {
                assert!(mature.is_empty());
            }
            undos.push(q.commit(&c, h, cms.clone()));
            // The snapshot form at every height rebuilds the same queue (06 §6.9), also below
            // height 63 where some slots belong to no block (D90).
            let (stale, lists) = q.snapshot_parts(h);
            assert_eq!(
                CoinbaseQueue::from_snapshot(&c, h, &stale, &lists).as_ref(),
                Some(&q),
                "snapshot at {h}"
            );
            if h < 63 {
                let mut bad = stale;
                bad[0] = [1; 52];
                assert!(CoinbaseQueue::from_snapshot(&c, h, &bad, &lists).is_none());
            }
            let mut other = lists.clone();
            other[LISTS - 1].push(cm(99));
            assert_ne!(
                CoinbaseQueue::from_snapshot(&c, h, &stale, &other).map(|x| x.root()),
                Some(q.root())
            );
            slots[slot_of(h)] = queue_digest(&c, h, &cms);
            assert_eq!(q.root(), preview);
            assert_eq!(q.root(), naive_root(&c, &slots), "block {h}");
            assert!(q.pending().count() <= usize::try_from(COINBASE_MATURITY).unwrap_or(0));
        }
        while let Some(u) = undos.pop() {
            q.undo(u);
            assert_eq!(Some(&q), states.last());
            states.pop();
        }
    }

    #[test]
    fn queue_digest_definition() {
        let c = PoseidonCrypto;
        let cm = [7u8; 52];
        let q0 = c.s12(DS_CBQ, &[5, 0, 0, 0, 1]);
        let mut x: Vec<u32> = elements(&q0).collect();
        x.extend(elements(&cm));
        assert_eq!(x.len(), 26);
        assert_eq!(queue_digest(&c, 5, &[cm]), c.s12(DS_CBQSTEP, &x));
        assert_ne!(queue_digest(&c, 5, &[]), queue_digest(&c, 6, &[]));
    }
}
