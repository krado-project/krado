//! The nullifier tree: an indexed Merkle tree (spec 05 §5.3, D69).
//!
//! Leaves `(v, u)` form a linked list sorted by value (`u` the next larger nullifier, `0^9`
//! meaning none) and are appended in insertion order to a depth-40 tree with `H2` nodes and
//! wide digests; the sentinel `(0^9, 0^9)` sits at index 0.
//!
//! Representation: the leaves in insertion order, a sorted index `value → position` (the
//! low-leaf lookup of an insertion), and a cache of the tree levels `6 … 40`; the six lowest
//! levels of a changed path are recomputed from (at most 64) leaves. Changes of one block are
//! collected in an [`NfDelta`] overlay without touching the tree, so a block can be validated
//! without mutating the state, and are applied by [`NullifierTree::commit`], which returns
//! the undo record (05 §5.10: the appended leaves and the previous `next` of each low leaf).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use kd_core::field::{DIGEST_BYTES, WIDE_BYTES};
use kd_core::tree::Compress;
use kd_core::types::{Digest, WideDigest};

/// `NF_TREE_DEPTH`.
pub const NF_TREE_DEPTH: usize = 40;
/// Number of leaf slots, `2^NF_TREE_DEPTH`.
pub const NF_CAPACITY: u64 = 1 << NF_TREE_DEPTH;
/// Lowest cached level.
const CACHE_LEVEL: usize = 6;

/// A leaf `(v, u)` of the nullifier tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NfLeaf {
    /// The value `v` (a nullifier, or `0^9` for the sentinel).
    pub value: Digest,
    /// The next larger value in the set, `0^9` meaning none.
    pub next: Digest,
}

/// Bytes of an encoded leaf `value ‖ next`.
pub const NF_LEAF_BYTES: usize = 2 * DIGEST_BYTES;

impl NfLeaf {
    /// The sentinel leaf `(0^9, 0^9)`.
    pub const SENTINEL: Self = Self {
        value: [0; DIGEST_BYTES],
        next: [0; DIGEST_BYTES],
    };

    /// `nf_leaf(v, u) = f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` (05 §5.3, D371).
    pub fn hash(&self, c: &impl Compress) -> WideDigest {
        c.nf_leaf(&self.value, &self.next)
    }

    /// `value ‖ next`, 72 bytes (the snapshot chunk format, 06 §6.7).
    pub fn encode(&self) -> [u8; NF_LEAF_BYTES] {
        let mut out = [0u8; NF_LEAF_BYTES];
        out[..DIGEST_BYTES].copy_from_slice(&self.value);
        out[DIGEST_BYTES..].copy_from_slice(&self.next);
        out
    }

    /// Decode `value ‖ next` (both canonical digests).
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != NF_LEAF_BYTES || !kd_core::wire::is_canonical(b) {
            return None;
        }
        let mut value = [0u8; DIGEST_BYTES];
        let mut next = [0u8; DIGEST_BYTES];
        value.copy_from_slice(&b[..DIGEST_BYTES]);
        next.copy_from_slice(&b[DIGEST_BYTES..]);
        Some(Self { value, next })
    }
}

/// Elements of a digest.
const NF_ELEMS: usize = DIGEST_BYTES / 4;

/// Sort key of a digest: its elements with element 8 first, so that the derived order is the
/// digest order of 05 §5.3 (lexicographic, element 8 most significant).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NfKey([u32; NF_ELEMS]);

impl NfKey {
    /// Key of a byte-form digest.
    pub fn of(d: &Digest) -> Self {
        Self(core::array::from_fn(|i| {
            let j = NF_ELEMS - 1 - i;
            u32::from_le_bytes([d[4 * j], d[4 * j + 1], d[4 * j + 2], d[4 * j + 3]])
        }))
    }

    fn is_zero(&self) -> bool {
        self.0 == [0; NF_ELEMS]
    }
}

/// Why a nullifier cannot be inserted (05 §5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NfError {
    /// `v = 0^8` (never a nullifier).
    #[error("zero nullifier")]
    Zero,
    /// `v` is already in the set.
    #[error("nullifier already spent")]
    Spent,
    /// `v` was inserted earlier in the same block.
    #[error("duplicate nullifier in block")]
    Duplicate,
    /// The tree would exceed `2^40` leaves.
    #[error("nullifier tree full")]
    Full,
    /// The linked list is inconsistent (cannot happen; a bug).
    #[error("nullifier tree inconsistent")]
    Corrupt,
}

/// Height of a snapshot chunk: a subtree of `2^16` leaves (06 §6.9).
pub const CHUNK_HEIGHT: usize = 16;
/// Leaves of a full snapshot chunk.
pub const CHUNK_LEAVES: u64 = 1 << CHUNK_HEIGHT;

/// Number of snapshot chunks of a tree with `nf_count` leaves: `ceil(nf_count / 2^16)`.
pub fn n_chunks(nf_count: u64) -> u64 {
    nf_count.div_ceil(CHUNK_LEAVES)
}

/// Leaf count of chunk `index` of a tree with `nf_count` leaves (`None` past the last one).
pub fn chunk_len(nf_count: u64, index: u64) -> Option<u64> {
    let start = index.checked_mul(CHUNK_LEAVES)?;
    (start < nf_count).then(|| (nf_count - start).min(CHUNK_LEAVES))
}

/// Root of a snapshot chunk (06 §6.9): the height-16 subtree over `leaves` (at most `2^16`,
/// in insertion order) with `nf_leaf` per leaf and `0^11` for the empty slots after them.
pub fn chunk_root(c: &impl Compress, leaves: &[NfLeaf]) -> Option<WideDigest> {
    if leaves.len() as u64 > CHUNK_LEAVES {
        return None;
    }
    let empty = empty_roots(c);
    let mut level: Vec<WideDigest> = leaves.iter().map(|l| l.hash(c)).collect();
    for k in 0..CHUNK_HEIGHT {
        if level.is_empty() {
            return Some(empty[CHUNK_HEIGHT]);
        }
        level = level
            .chunks(2)
            .map(|p| c.h2(&p[0], p.get(1).unwrap_or(&empty[k])))
            .collect();
    }
    Some(level.first().copied().unwrap_or(empty[CHUNK_HEIGHT]))
}

/// `nf_root` from the chunk roots of a snapshot (06 §6.9): the roots at level 16, then the
/// empty subtrees `E_16 … E_39` above the last one. `None` for more than `2^24` roots.
pub fn root_from_chunk_roots(c: &impl Compress, roots: &[WideDigest]) -> Option<WideDigest> {
    if roots.len() as u64 > 1 << (NF_TREE_DEPTH - CHUNK_HEIGHT) {
        return None;
    }
    let empty = empty_roots(c);
    let mut level = roots.to_vec();
    for k in CHUNK_HEIGHT..NF_TREE_DEPTH {
        if level.is_empty() {
            return Some(empty[NF_TREE_DEPTH]);
        }
        level = level
            .chunks(2)
            .map(|p| c.h2(&p[0], p.get(1).unwrap_or(&empty[k])))
            .collect();
    }
    Some(level.first().copied().unwrap_or(empty[NF_TREE_DEPTH]))
}

/// Roots of empty subtrees `E_0 … E_40` (`E_0 = 0^11`, `E_{k+1} = H2(E_k, E_k)`).
pub fn empty_roots(c: &impl Compress) -> Vec<WideDigest> {
    let mut e = vec![[0u8; WIDE_BYTES]; NF_TREE_DEPTH + 1];
    for k in 0..NF_TREE_DEPTH {
        e[k + 1] = c.h2(&e[k], &e[k]);
    }
    e
}

/// The nullifier tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NullifierTree {
    leaves: Vec<NfLeaf>,
    order: BTreeMap<NfKey, u64>,
    /// `cache[k − CACHE_LEVEL][j]`: node `j` of level `k`, for `k = CACHE_LEVEL … DEPTH`;
    /// level `k` holds `ceil(n / 2^k)` nodes.
    cache: Vec<Vec<WideDigest>>,
    empty: Vec<WideDigest>,
}

/// The pending changes of one block (an overlay over the tree).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NfDelta {
    base: u64,
    leaves: BTreeMap<u64, NfLeaf>,
    appended: u64,
    added: BTreeMap<NfKey, u64>,
    nodes: HashMap<(usize, u64), WideDigest>,
    dirty: BTreeSet<u64>,
    root: Option<WideDigest>,
}

impl NfDelta {
    /// Leaf count after the pending changes.
    pub fn count(&self) -> u64 {
        self.base + self.appended
    }

    /// Number of nullifiers inserted so far.
    pub fn inserted(&self) -> u64 {
        self.appended
    }
}

/// Undo record of one committed delta.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NfUndo {
    base: u64,
    old: Vec<(u64, NfLeaf)>,
    added: Vec<NfKey>,
}

impl NfUndo {
    /// Indices of the leaves the delta changed or appended (for mirroring to storage).
    pub fn touched(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self.old.iter().map(|(i, _)| *i).collect();
        v.extend(self.base..self.base + self.added.len() as u64);
        v
    }

    /// The leaves after undoing the delta, for every touched index: the previous leaf of a
    /// changed index, `None` for an appended one (for mirroring to storage).
    pub fn restored(&self) -> Vec<(u64, Option<NfLeaf>)> {
        let mut v: Vec<(u64, Option<NfLeaf>)> =
            self.old.iter().map(|(i, l)| (*i, Some(*l))).collect();
        v.extend((self.base..self.base + self.added.len() as u64).map(|i| (i, None)));
        v
    }
}

fn ceil_shift(n: u64, k: usize) -> u64 {
    if k >= 64 {
        u64::from(n > 0)
    } else {
        n.div_ceil(1 << k)
    }
}

impl NullifierTree {
    /// The initial tree: the sentinel leaf at index 0 (`nf_count = 1`).
    pub fn new(c: &impl Compress) -> Self {
        let mut t = Self {
            leaves: Vec::new(),
            order: BTreeMap::new(),
            cache: vec![Vec::new(); NF_TREE_DEPTH + 1 - CACHE_LEVEL],
            empty: empty_roots(c),
        };
        let mut d = NfDelta {
            base: 0,
            ..NfDelta::default()
        };
        d.leaves.insert(0, NfLeaf::SENTINEL);
        d.added.insert(NfKey::of(&[0; DIGEST_BYTES]), 0);
        d.appended = 1;
        d.dirty.insert(0);
        let _ = t.commit(c, d);
        t
    }

    /// Rebuild from the leaves in insertion order (a snapshot); `None` if they are not a valid
    /// nullifier tree (sentinel first, values distinct, `next` pointers forming the sorted
    /// list, at most `2^40` leaves).
    pub fn from_leaves(c: &impl Compress, leaves: Vec<NfLeaf>) -> Option<Self> {
        if leaves.first().map(|l| l.value) != Some([0; DIGEST_BYTES])
            || leaves.len() as u64 > NF_CAPACITY
        {
            return None;
        }
        let mut order = BTreeMap::new();
        for (i, l) in leaves.iter().enumerate() {
            if order.insert(NfKey::of(&l.value), i as u64).is_some() {
                return None;
            }
        }
        // Each value's `next` is its successor in the sorted set.
        let keys: Vec<&NfKey> = order.keys().collect();
        for (pos, k) in keys.iter().enumerate() {
            let i = order[*k];
            let next = NfKey::of(&leaves[usize::try_from(i).ok()?].next);
            match keys.get(pos + 1) {
                Some(succ) if **succ == next => {}
                None if next.is_zero() => {}
                _ => return None,
            }
        }
        let mut t = Self {
            leaves,
            order,
            cache: vec![Vec::new(); NF_TREE_DEPTH + 1 - CACHE_LEVEL],
            empty: empty_roots(c),
        };
        let n = t.count();
        let mut d = NfDelta {
            base: n,
            ..NfDelta::default()
        };
        // Recompute every level-6 node.
        d.dirty = (0..n).step_by(1 << CACHE_LEVEL).collect();
        t.finish(c, &mut d);
        t.apply_nodes(d.nodes, n);
        Some(t)
    }

    /// Leaf count `nf_count`.
    pub fn count(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// Root `nf_root`.
    pub fn root(&self) -> WideDigest {
        self.cache
            .last()
            .and_then(|l| l.first())
            .copied()
            .unwrap_or(self.empty[NF_TREE_DEPTH])
    }

    /// True if `v` is in the nullifier set (the sentinel value `0^9` is not a nullifier).
    pub fn contains(&self, v: &Digest) -> bool {
        let k = NfKey::of(v);
        !k.is_zero() && self.order.contains_key(&k)
    }

    /// Leaf at an index.
    pub fn leaf(&self, i: u64) -> Option<NfLeaf> {
        self.leaves.get(usize::try_from(i).ok()?).copied()
    }

    /// All leaves in insertion order.
    pub fn leaves(&self) -> &[NfLeaf] {
        &self.leaves
    }

    /// The node at `level` (0 = leaf hashes, 40 = root) and index `j` of the current tree.
    pub fn node(&self, c: &impl Compress, level: usize, j: u64) -> WideDigest {
        let d = NfDelta {
            base: self.count(),
            ..NfDelta::default()
        };
        self.node_at(c, &d, level, j)
    }

    /// The snapshot chunk roots of the current tree (06 §6.9): its level-16 nodes, read from
    /// the cache.
    pub fn chunk_roots(&self, c: &impl Compress) -> Vec<WideDigest> {
        (0..n_chunks(self.count()))
            .map(|j| self.node(c, CHUNK_HEIGHT, j))
            .collect()
    }

    /// Low leaf of `v`: the index and leaf `(lv, lu)` with `lv < v` and (`lu = 0^9` or
    /// `v < lu`) — the non-membership witness of `v` (05 §5.3). `None` if `v` is in the set or
    /// `v = 0^9`.
    pub fn low_leaf(&self, v: &Digest) -> Option<(u64, NfLeaf)> {
        let d = NfDelta {
            base: self.count(),
            ..NfDelta::default()
        };
        let key = NfKey::of(v);
        if key.is_zero() || self.order.contains_key(&key) {
            return None;
        }
        let i = self.low_index(&d, &key)?;
        Some((i, self.leaf_at(&d, i)))
    }

    /// An empty overlay for the changes of one block.
    pub fn begin(&self) -> NfDelta {
        NfDelta {
            base: self.count(),
            ..NfDelta::default()
        }
    }

    fn leaf_at(&self, d: &NfDelta, i: u64) -> NfLeaf {
        d.leaves
            .get(&i)
            .copied()
            .or_else(|| self.leaf(i))
            .unwrap_or(NfLeaf::SENTINEL)
    }

    fn low_index(&self, d: &NfDelta, key: &NfKey) -> Option<u64> {
        let a = self.order.range(..*key).next_back();
        let b = d.added.range(..*key).next_back();
        match (a, b) {
            (Some(x), Some(y)) => Some(if x.0 > y.0 { *x.1 } else { *y.1 }),
            (Some(x), None) => Some(*x.1),
            (None, Some(y)) => Some(*y.1),
            (None, None) => None,
        }
    }

    /// Insert `v` into the overlay (05 §5.3): non-membership by the low leaf, which is replaced
    /// by `(lv, v)`, then `(v, lu)` is appended.
    pub fn insert(&self, d: &mut NfDelta, v: &Digest) -> Result<(), NfError> {
        let key = NfKey::of(v);
        if key.is_zero() {
            return Err(NfError::Zero);
        }
        if self.order.contains_key(&key) {
            return Err(NfError::Spent);
        }
        if d.added.contains_key(&key) {
            return Err(NfError::Duplicate);
        }
        let n = d.count();
        if n >= NF_CAPACITY {
            return Err(NfError::Full);
        }
        let i = self.low_index(d, &key).ok_or(NfError::Corrupt)?;
        let low = self.leaf_at(d, i);
        let next = NfKey::of(&low.next);
        if NfKey::of(&low.value) >= key || !(next.is_zero() || key < next) {
            return Err(NfError::Corrupt);
        }
        d.leaves.insert(
            i,
            NfLeaf {
                value: low.value,
                next: *v,
            },
        );
        d.leaves.insert(
            n,
            NfLeaf {
                value: *v,
                next: low.next,
            },
        );
        d.added.insert(key, n);
        d.appended += 1;
        d.dirty.insert(i);
        d.dirty.insert(n);
        d.root = None;
        Ok(())
    }

    fn subtree(&self, c: &impl Compress, d: &NfDelta, k: usize, j: u64, n: u64) -> WideDigest {
        if (j << k) >= n {
            return self.empty[k];
        }
        if k == 0 {
            return self.leaf_at(d, j).hash(c);
        }
        let l = self.subtree(c, d, k - 1, 2 * j, n);
        let r = self.subtree(c, d, k - 1, 2 * j + 1, n);
        c.h2(&l, &r)
    }

    fn node_at(&self, c: &impl Compress, d: &NfDelta, k: usize, j: u64) -> WideDigest {
        let n = d.count();
        if (j << k) >= n {
            return self.empty[k];
        }
        if k < CACHE_LEVEL {
            return self.subtree(c, d, k, j, n);
        }
        if let Some(x) = d.nodes.get(&(k, j)) {
            return *x;
        }
        usize::try_from(j)
            .ok()
            .and_then(|j| self.cache[k - CACHE_LEVEL].get(j))
            .copied()
            .unwrap_or_else(|| self.subtree(c, d, k, j, n))
    }

    /// Recompute the paths of the changed leaves; returns the root after the overlay.
    pub fn finish(&self, c: &impl Compress, d: &mut NfDelta) -> WideDigest {
        if let Some(r) = d.root
            && d.dirty.is_empty()
        {
            return r;
        }
        let n = d.count();
        let mut level: BTreeSet<u64> = d.dirty.iter().map(|i| i >> CACHE_LEVEL).collect();
        for j in &level {
            let node = self.subtree(c, d, CACHE_LEVEL, *j, n);
            d.nodes.insert((CACHE_LEVEL, *j), node);
        }
        for k in CACHE_LEVEL + 1..=NF_TREE_DEPTH {
            level = level.iter().map(|j| j >> 1).collect();
            for j in &level {
                let l = self.node_at(c, d, k - 1, 2 * j);
                let r = self.node_at(c, d, k - 1, 2 * j + 1);
                d.nodes.insert((k, *j), c.h2(&l, &r));
            }
        }
        d.dirty.clear();
        let root = d
            .nodes
            .get(&(NF_TREE_DEPTH, 0))
            .copied()
            .unwrap_or_else(|| self.root());
        d.root = Some(root);
        root
    }

    fn apply_nodes(&mut self, nodes: HashMap<(usize, u64), WideDigest>, n: u64) {
        for k in CACHE_LEVEL..=NF_TREE_DEPTH {
            let len = usize::try_from(ceil_shift(n, k)).unwrap_or(usize::MAX);
            self.cache[k - CACHE_LEVEL].resize(len, [0; WIDE_BYTES]);
        }
        for ((k, j), node) in nodes {
            if let Some(slot) = usize::try_from(j)
                .ok()
                .and_then(|j| self.cache[k - CACHE_LEVEL].get_mut(j))
            {
                *slot = node;
            }
        }
    }

    /// Apply an overlay; returns its undo record.
    pub fn commit(&mut self, c: &impl Compress, mut d: NfDelta) -> NfUndo {
        self.finish(c, &mut d);
        let mut undo = NfUndo {
            base: d.base,
            old: Vec::new(),
            added: d.added.keys().copied().collect(),
        };
        for (i, leaf) in &d.leaves {
            match usize::try_from(*i)
                .ok()
                .and_then(|i| self.leaves.get_mut(i))
            {
                Some(slot) => {
                    undo.old.push((*i, *slot));
                    *slot = *leaf;
                }
                None => self.leaves.push(*leaf), // appended, in ascending index order
            }
        }
        self.order.extend(d.added);
        let n = self.count();
        self.apply_nodes(d.nodes, n);
        undo
    }

    /// Revert a committed overlay (the last one committed).
    pub fn undo(&mut self, c: &impl Compress, u: NfUndo) {
        for k in &u.added {
            self.order.remove(k);
        }
        self.leaves
            .truncate(usize::try_from(u.base).unwrap_or(usize::MAX));
        let mut dirty: BTreeSet<u64> = BTreeSet::new();
        for (i, leaf) in u.old {
            if let Some(slot) = usize::try_from(i).ok().and_then(|i| self.leaves.get_mut(i)) {
                *slot = leaf;
                dirty.insert(i);
            }
        }
        if let Some(last) = u.base.checked_sub(1) {
            dirty.insert(last); // the right edge, which held removed leaves
        }
        let n = self.count();
        for k in CACHE_LEVEL..=NF_TREE_DEPTH {
            let len = usize::try_from(ceil_shift(n, k)).unwrap_or(usize::MAX);
            self.cache[k - CACHE_LEVEL].truncate(len);
        }
        let mut d = NfDelta {
            base: n,
            dirty,
            ..NfDelta::default()
        };
        self.finish(c, &mut d);
        self.apply_nodes(d.nodes, n);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Test-only compression (not cryptographic).
    struct T;
    impl Compress for T {
        fn h2(&self, a: &WideDigest, b: &WideDigest) -> WideDigest {
            let h = kd_crypto::kdf::sha3_labeled_parts(kd_crypto::kdf::Sha3Label::Node, &[a, b]);
            let g = kd_crypto::kdf::sha3_labeled_parts(kd_crypto::kdf::Sha3Label::Leaf, &[a, b]);
            let mut out = [0u8; WIDE_BYTES];
            out[..48].copy_from_slice(&h[..48]);
            out[48..].copy_from_slice(&g[..4]);
            for ch in out.chunks_exact_mut(4) {
                ch[3] &= 0x3f;
            }
            out
        }
    }

    fn nf(elems: [u32; 9]) -> Digest {
        let mut d = [0u8; DIGEST_BYTES];
        for (c, e) in d.chunks_exact_mut(4).zip(elems) {
            c.copy_from_slice(&e.to_le_bytes());
        }
        d
    }

    /// Root over the leaves in insertion order, computed level by level from scratch.
    fn naive_root(c: &T, leaves: &[NfLeaf]) -> WideDigest {
        let e = empty_roots(c);
        let mut level: Vec<WideDigest> = leaves.iter().map(|l| l.hash(c)).collect();
        for k in 0..NF_TREE_DEPTH {
            let mut next = Vec::new();
            for p in level.chunks(2) {
                next.push(c.h2(&p[0], p.get(1).unwrap_or(&e[k])));
            }
            if next.is_empty() {
                next.push(e[k + 1]);
            }
            level = next;
        }
        level[0]
    }

    /// The set semantics: a sorted set; the leaves form the sorted linked list.
    fn check_list(t: &NullifierTree) {
        let mut values: Vec<NfKey> = t.leaves.iter().map(|l| NfKey::of(&l.value)).collect();
        values.sort();
        for l in &t.leaves {
            let k = NfKey::of(&l.value);
            let pos = values.binary_search(&k).expect("present");
            match values.get(pos + 1) {
                Some(s) => assert_eq!(NfKey::of(&l.next), *s),
                None => assert!(NfKey::of(&l.next).is_zero()),
            }
        }
    }

    #[test]
    fn initial_tree_is_the_sentinel() {
        let t = NullifierTree::new(&T);
        assert_eq!(t.count(), 1);
        assert_eq!(t.leaves(), &[NfLeaf::SENTINEL]);
        assert_eq!(t.root(), naive_root(&T, &[NfLeaf::SENTINEL]));
        assert!(!t.contains(&[0; DIGEST_BYTES]));
    }

    #[test]
    fn insert_rules_and_adversarial_values() {
        let c = T;
        let mut t = NullifierTree::new(&c);
        let a = nf([5, 0, 0, 0, 0, 0, 0, 0, 1]);
        let b = nf([1, 0, 0, 0, 0, 0, 0, 0, 2]); // larger than a: element 8 decides
        let top = nf([kd_core::field::P - 1; 9]); // the largest digest
        let low = nf([1, 0, 0, 0, 0, 0, 0, 0, 0]); // the smallest nullifier
        let mut d = t.begin();
        assert_eq!(t.insert(&mut d, &[0; DIGEST_BYTES]), Err(NfError::Zero));
        t.insert(&mut d, &b).expect("b");
        assert_eq!(t.insert(&mut d, &b), Err(NfError::Duplicate));
        t.insert(&mut d, &a).expect("a"); // between the sentinel and b
        t.insert(&mut d, &top).expect("top");
        t.insert(&mut d, &low).expect("low");
        assert_eq!(d.count(), 5);
        let root = t.finish(&c, &mut d);
        let before = t.clone();
        let undo = t.commit(&c, d);
        assert_eq!(t.root(), root);
        assert_eq!(root, naive_root(&c, t.leaves()));
        check_list(&t);
        // Sentinel → low → a → b → top → ∞.
        // Insertion order: sentinel, b, a, top, low.
        assert_eq!(t.leaf(0).map(|l| l.next), Some(low));
        assert_eq!(t.leaf(1).map(|l| l.next), Some(top));
        assert_eq!(t.leaf(2).map(|l| l.next), Some(b));
        assert_eq!(t.leaf(3).map(|l| l.next), Some([0; DIGEST_BYTES]));
        assert_eq!(t.leaf(4).map(|l| l.next), Some(a));
        for v in [a, b, top, low] {
            assert!(t.contains(&v));
            assert_eq!(t.low_leaf(&v), None);
            let mut d = t.begin();
            assert_eq!(t.insert(&mut d, &v), Err(NfError::Spent));
        }
        // Non-membership witnesses.
        let mid = nf([6, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(t.low_leaf(&mid), Some((2, NfLeaf { value: a, next: b })));
        assert_eq!(
            t.low_leaf(&nf([0, 0, 0, 0, 0, 0, 0, 0, 3])).map(|x| x.0),
            Some(1)
        );
        // Undo restores exactly.
        t.undo(&c, undo.clone());
        assert_eq!(t, before);
        // The sentinel is the only pre-existing leaf changed; four leaves were appended.
        assert_eq!(undo.touched(), vec![0, 1, 2, 3, 4]);
    }

    #[test]
    fn overlay_does_not_mutate_and_spans_cache_levels() {
        let c = T;
        let mut t = NullifierTree::new(&c);
        let mut expected = t.clone();
        // 300 insertions in blocks of 7: leaves cross several level-6 and level-8 nodes.
        let mut undos = Vec::new();
        let mut x: u64 = 0x9e37_79b9;
        for blk in 0..43 {
            let mut d = t.begin();
            for _ in 0..7 {
                x = x
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let e: [u32; 9] = core::array::from_fn(|i| {
                    u32::try_from((x >> (i * 3)) % u64::from(kd_core::field::P)).unwrap_or(0)
                });
                t.insert(&mut d, &nf(e)).expect("fresh");
            }
            let snapshot = t.clone();
            let r = t.finish(&c, &mut d);
            assert_eq!(t, snapshot, "finish does not mutate");
            undos.push((t.clone(), t.commit(&c, d)));
            assert_eq!(t.root(), r);
            if blk % 10 == 0 {
                assert_eq!(r, naive_root(&c, t.leaves()), "block {blk}");
            }
            expected = t.clone();
        }
        check_list(&t);
        assert_eq!(t.count(), 1 + 43 * 7);
        assert_eq!(t.root(), naive_root(&c, t.leaves()));
        let rebuilt = NullifierTree::from_leaves(&c, t.leaves().to_vec()).expect("valid");
        assert_eq!(rebuilt, expected);
        // Snapshot chunks (06 §6.9), here with a single partial chunk.
        let roots = t.chunk_roots(&c);
        assert_eq!(roots.len(), 1);
        assert_eq!(chunk_root(&c, t.leaves()), Some(roots[0]));
        assert_eq!(root_from_chunk_roots(&c, &roots), Some(t.root()));
        assert_eq!(
            root_from_chunk_roots(&c, &[]),
            Some(empty_roots(&c)[NF_TREE_DEPTH])
        );
        assert_eq!(n_chunks(t.count()), 1);
        assert_eq!(chunk_len(t.count(), 0), Some(t.count()));
        assert_eq!(chunk_len(t.count(), 1), None);
        assert_eq!(chunk_len(CHUNK_LEAVES + 3, 0), Some(CHUNK_LEAVES));
        assert_eq!(chunk_len(CHUNK_LEAVES + 3, 1), Some(3));
        // Undo everything, block by block.
        while let Some((before, u)) = undos.pop() {
            t.undo(&c, u);
            assert_eq!(t, before);
        }
        assert_eq!(t, NullifierTree::new(&c));
    }

    #[test]
    fn snapshot_chunks_of_a_two_chunk_tree() {
        let c = T;
        let n = CHUNK_LEAVES + 1000;
        let v = |i: u64| nf([u32::try_from(i).unwrap_or(0), 0, 0, 0, 0, 0, 0, 0, 0]);
        let leaves: Vec<NfLeaf> = (0..n)
            .map(|i| NfLeaf {
                value: v(i),
                next: if i + 1 < n {
                    v(i + 1)
                } else {
                    [0; DIGEST_BYTES]
                },
            })
            .collect();
        let t = NullifierTree::from_leaves(&c, leaves.clone()).expect("valid");
        let roots = t.chunk_roots(&c);
        assert_eq!(roots.len(), 2);
        let first = usize::try_from(CHUNK_LEAVES).unwrap_or(0);
        assert_eq!(chunk_root(&c, &leaves[..first]), Some(roots[0]));
        assert_eq!(chunk_root(&c, &leaves[first..]), Some(roots[1]));
        assert_eq!(root_from_chunk_roots(&c, &roots), Some(t.root()));
        assert_ne!(chunk_root(&c, &leaves[first + 1..]), Some(roots[1]));
    }

    #[test]
    fn from_leaves_rejects_invalid_lists() {
        let c = T;
        let a = nf([1, 0, 0, 0, 0, 0, 0, 0, 0]);
        let b = nf([2, 0, 0, 0, 0, 0, 0, 0, 0]);
        let ok = vec![
            NfLeaf {
                value: [0; DIGEST_BYTES],
                next: a,
            },
            NfLeaf { value: a, next: b },
            NfLeaf {
                value: b,
                next: [0; DIGEST_BYTES],
            },
        ];
        assert!(NullifierTree::from_leaves(&c, ok.clone()).is_some());
        let mut bad = ok.clone();
        bad[1].next = [0; DIGEST_BYTES];
        assert!(NullifierTree::from_leaves(&c, bad).is_none());
        let mut dup = ok.clone();
        dup[2].value = a;
        assert!(NullifierTree::from_leaves(&c, dup).is_none());
        assert!(NullifierTree::from_leaves(&c, ok[1..].to_vec()).is_none());
        assert!(NullifierTree::from_leaves(&c, vec![]).is_none());
    }

    proptest! {
        #[test]
        fn matches_sorted_set_semantics(vals in proptest::collection::vec(0u32..6, 1..40)) {
            let c = T;
            let mut t = NullifierTree::new(&c);
            let mut set = BTreeSet::new();
            let mut d = t.begin();
            for v in vals {
                let digest = nf([v, 0, 0, 0, 0, 0, 0, 0, v % 3]);
                let r = t.insert(&mut d, &digest);
                if v == 0 {
                    prop_assert_eq!(r, Err(NfError::Zero));
                } else if !set.insert(NfKey::of(&digest)) {
                    prop_assert_eq!(r, Err(NfError::Duplicate));
                } else {
                    prop_assert_eq!(r, Ok(()));
                }
            }
            t.commit(&c, d);
            check_list(&t);
            prop_assert_eq!(t.root(), naive_root(&c, t.leaves()));
        }
    }
}
