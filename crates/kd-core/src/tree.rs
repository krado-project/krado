//! Incremental note-commitment tree (spec 05 §5.3): append-only, depth 32, wide-digest nodes,
//! empty leaf = zero wide digest, `E_{k+1} = node(E_k, E_k)`. The compression (the MD2 `node` of
//! spec 01 §1.2, D371) is injected so that this module does not depend on the field choice.

use crate::field::{DIGEST_BYTES, WIDE_BYTES};
use crate::types::{Digest, WideDigest};
use crate::wire::{DecodeError, Reader, Result, Writer};

/// Tree depth.
pub const DEPTH: usize = 32;

/// 2-to-1 compression on wide digests (the MD2 `node`, spec 01 §1.2, D371).
pub trait Compress {
    /// `node(left, right)` (MD2, two permutations; D371).
    fn h2(&self, left: &WideDigest, right: &WideDigest) -> WideDigest;

    /// The nullifier-tree leaf `f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` (05 §5.3, D371).
    ///
    /// The default is **not** the protocol hash: it feeds `v ‖ [DS_NFLEAF] ‖ 0^3` and `u ‖ 0^4`
    /// to [`Compress::h2`], which keeps non-cryptographic test compressions usable. The real
    /// implementation (`kd_consensus::crypto::PoseidonCrypto`) overrides it.
    fn nf_leaf(&self, v: &Digest, u: &Digest) -> WideDigest {
        let mut a = [0u8; WIDE_BYTES];
        a[..DIGEST_BYTES].copy_from_slice(v);
        a[DIGEST_BYTES..DIGEST_BYTES + 4]
            .copy_from_slice(&kd_crypto::poseidon::DS_NFLEAF.to_le_bytes());
        let mut b = [0u8; WIDE_BYTES];
        b[..DIGEST_BYTES].copy_from_slice(u);
        self.h2(&a, &b)
    }
}

/// Roots of empty subtrees `E_0 … E_DEPTH`.
pub fn empty_roots(c: &impl Compress) -> [WideDigest; DEPTH + 1] {
    let mut e = [[0u8; WIDE_BYTES]; DEPTH + 1];
    for k in 0..DEPTH {
        e[k + 1] = c.h2(&e[k], &e[k]);
    }
    e
}

/// The frontier: number of leaves and, per level, the left sibling waiting for its right
/// partner (the last complete left subtree of each level).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frontier {
    size: u64,
    left: Vec<Option<WideDigest>>, // DEPTH entries
    full_root: Option<WideDigest>, // root once all 2^DEPTH leaves are present
}

impl Default for Frontier {
    fn default() -> Self {
        Self {
            size: 0,
            left: vec![None; DEPTH],
            full_root: None,
        }
    }
}

/// The tree is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("note tree is full")]
pub struct TreeFull;

impl Frontier {
    /// Number of leaves.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The note frontier of a state snapshot (06 §6.9): for each level `k` with bit `k` of
    /// `size` set, ascending, the root of the complete left subtree of height `k` (one entry
    /// per set bit). A full tree (`size = 2^DEPTH`) has no frontier.
    pub fn left_siblings(&self) -> Vec<WideDigest> {
        self.left.iter().flatten().copied().collect()
    }

    /// Rebuild a frontier from `size` and its left siblings ([`Frontier::left_siblings`]);
    /// `None` if `size ≥ 2^DEPTH` or the number of siblings is not `popcount(size)`. The
    /// result's root must still be checked against the expected `note_root`.
    pub fn from_left_siblings(size: u64, siblings: &[WideDigest]) -> Option<Self> {
        if size >= 1u64 << DEPTH || siblings.len() != size.count_ones() as usize {
            return None;
        }
        let mut left = vec![None; DEPTH];
        let mut it = siblings.iter();
        for (k, slot) in left.iter_mut().enumerate() {
            if (size >> k) & 1 == 1 {
                *slot = Some(*it.next()?);
            }
        }
        Some(Self {
            size,
            left,
            full_root: None,
        })
    }

    /// Append a leaf; returns its position.
    pub fn append(
        &mut self,
        c: &impl Compress,
        leaf: WideDigest,
    ) -> core::result::Result<u64, TreeFull> {
        if self.size >= 1u64 << DEPTH {
            return Err(TreeFull);
        }
        let pos = self.size;
        let mut node = leaf;
        let mut idx = pos;
        let mut stored = false;
        for level in 0..DEPTH {
            if idx & 1 == 0 {
                self.left[level] = Some(node);
                stored = true;
                break;
            }
            let l = self.left[level].take().unwrap_or([0; WIDE_BYTES]);
            node = c.h2(&l, &node);
            idx >>= 1;
        }
        if !stored {
            self.full_root = Some(node);
        }
        self.size += 1;
        Ok(pos)
    }

    /// Current root.
    pub fn root(&self, c: &impl Compress, empty: &[WideDigest; DEPTH + 1]) -> WideDigest {
        if let Some(r) = self.full_root {
            return r;
        }
        // Walk up from the position of the next leaf, combining pending left siblings with
        // empty subtrees on the right.
        let mut node = empty[0];
        let mut idx = self.size;
        let mut have = false; // whether `node` already contains real leaves
        for level in 0..DEPTH {
            if idx & 1 == 1 {
                let l = self.left[level].unwrap_or(empty[level]);
                let r = if have { node } else { empty[level] };
                node = c.h2(&l, &r);
                have = true;
            } else if have {
                node = c.h2(&node, &empty[level]);
            } else {
                node = empty[level + 1];
            }
            idx >>= 1;
        }
        node
    }

    /// Canonical encoding (for storage and undo).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64_le(self.size);
        let mut mask = 0u32;
        for (i, l) in self.left.iter().enumerate() {
            if l.is_some() {
                mask |= 1 << i;
            }
        }
        w.bytes(&mask.to_le_bytes());
        for l in self.left.iter().flatten() {
            w.bytes(l);
        }
        if let Some(r) = &self.full_root {
            w.bytes(r);
        }
        w.into_bytes()
    }

    /// Decode.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let size = r.u64_le()?;
        if size > 1u64 << DEPTH {
            return Err(DecodeError::Invalid("frontier size"));
        }
        let mask = u32::from_le_bytes(r.array()?);
        let mut left = vec![None; DEPTH];
        for (i, slot) in left.iter_mut().enumerate() {
            if mask & (1 << i) != 0 {
                *slot = Some(r.canonical::<WIDE_BYTES>()?);
            }
        }
        let full_root = if size == 1u64 << DEPTH {
            Some(r.canonical::<WIDE_BYTES>()?)
        } else {
            None
        };
        r.finish()?;
        Ok(Self {
            size,
            left,
            full_root,
        })
    }
}

/// Merkle authentication path of the leaf at `pos`, computed from the full leaf list (wallet and
/// test helper; O(n) per call).
pub fn auth_path(c: &impl Compress, leaves: &[WideDigest], pos: u64) -> Option<Vec<WideDigest>> {
    let empty = empty_roots(c);
    let mut level: Vec<WideDigest> = leaves.to_vec();
    let mut idx = usize::try_from(pos).ok()?;
    if idx >= level.len() {
        return None;
    }
    let mut path = Vec::with_capacity(DEPTH);
    for e in empty.iter().take(DEPTH) {
        let sib = idx ^ 1;
        path.push(level.get(sib).copied().unwrap_or(*e));
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let r = pair.get(1).copied().unwrap_or(*e);
            next.push(c.h2(&pair[0], &r));
        }
        level = next;
        idx >>= 1;
    }
    Some(path)
}

/// Root from a leaf, its position and its path.
pub fn root_from_path(
    c: &impl Compress,
    leaf: &WideDigest,
    pos: u64,
    path: &[WideDigest],
) -> WideDigest {
    let mut node = *leaf;
    for (level, sib) in path.iter().enumerate() {
        node = if (pos >> level) & 1 == 0 {
            c.h2(&node, sib)
        } else {
            c.h2(sib, &node)
        };
    }
    node
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Test-only compression (NOT cryptographic): SHA3 truncated to canonical elements.
    #[derive(Debug)]
    pub struct TestCompress;
    impl Compress for TestCompress {
        fn h2(&self, a: &WideDigest, b: &WideDigest) -> WideDigest {
            let h1 = kd_crypto::kdf::sha3_labeled_parts(kd_crypto::kdf::Sha3Label::Node, &[a, b]);
            let h2 = kd_crypto::kdf::sha3_labeled_parts(kd_crypto::kdf::Sha3Label::Leaf, &[a, b]);
            let mut out = [0u8; WIDE_BYTES];
            out[..48].copy_from_slice(&h1[..48]);
            out[48..].copy_from_slice(&h2[..4]);
            for ch in out.chunks_exact_mut(4) {
                ch[3] &= 0x3f; // < 2^30 < p
            }
            out
        }
    }

    fn naive_root(c: &TestCompress, leaves: &[WideDigest]) -> WideDigest {
        if leaves.is_empty() {
            return empty_roots(c)[DEPTH];
        }
        let path = auth_path(c, leaves, 0).expect("path");
        root_from_path(c, &leaves[0], 0, &path)
    }

    #[test]
    fn frontier_root_matches_naive_and_paths_verify() {
        let c = TestCompress;
        let empty = empty_roots(&c);
        let mut f = Frontier::default();
        let mut leaves = Vec::new();
        assert_eq!(f.root(&c, &empty), empty[DEPTH]);
        for i in 0u8..37 {
            let leaf = [i + 1; WIDE_BYTES].map(|b| b & 0x3f);
            assert_eq!(f.append(&c, leaf), Ok(u64::from(i)));
            leaves.push(leaf);
            let root = f.root(&c, &empty);
            assert_eq!(root, naive_root(&c, &leaves), "after {} leaves", i + 1);
            for p in [0u64, u64::from(i) / 2, u64::from(i)] {
                let path = auth_path(&c, &leaves, p).expect("path");
                assert_eq!(
                    root_from_path(&c, &leaves[usize::try_from(p).unwrap_or(0)], p, &path),
                    root
                );
            }
            assert_eq!(Frontier::decode(&f.encode()), Ok(f.clone()));
            // The snapshot form (06 §6.9) rebuilds the same frontier.
            let sib = f.left_siblings();
            assert_eq!(sib.len(), f.size().count_ones() as usize);
            assert_eq!(
                Frontier::from_left_siblings(f.size(), &sib),
                Some(f.clone())
            );
            assert_eq!(Frontier::from_left_siblings(f.size(), &sib[1..]), None);
        }
        assert_eq!(
            Frontier::from_left_siblings(0, &[]),
            Some(Frontier::default())
        );
        assert_eq!(Frontier::from_left_siblings(1 << DEPTH, &[]), None);
    }
}

/// Builder of a complete subtree of fixed depth (used inside [`NotePath`]).
#[derive(Clone, Debug, PartialEq, Eq)]
struct SubtreeBuilder {
    depth: usize,
    size: u64,
    left: Vec<Option<WideDigest>>,
}

impl SubtreeBuilder {
    fn new(depth: usize) -> Self {
        Self {
            depth,
            size: 0,
            left: vec![None; depth.max(1)],
        }
    }

    fn is_full(&self) -> bool {
        self.size == 1u64 << self.depth
    }

    fn append(&mut self, c: &impl Compress, leaf: WideDigest) -> Option<WideDigest> {
        if self.depth == 0 {
            self.size = 1;
            return Some(leaf);
        }
        let mut node = leaf;
        let mut idx = self.size;
        self.size += 1;
        for level in 0..self.depth {
            if idx & 1 == 0 {
                self.left[level] = Some(node);
                return None;
            }
            let l = self.left[level].take().unwrap_or([0; WIDE_BYTES]);
            node = c.h2(&l, &node);
            idx >>= 1;
        }
        Some(node) // subtree complete
    }

    fn root(&self, c: &impl Compress, empty: &[WideDigest; DEPTH + 1]) -> WideDigest {
        let mut node = empty[0];
        let mut idx = self.size;
        let mut have = false;
        for level in 0..self.depth {
            if idx & 1 == 1 {
                let l = self.left[level].unwrap_or(empty[level]);
                node = c.h2(&l, if have { &node } else { &empty[level] });
                have = true;
            } else if have {
                node = c.h2(&node, &empty[level]);
            } else {
                node = empty[level + 1];
            }
            idx >>= 1;
        }
        node
    }
}

/// Incremental authentication path of one note, updated with every later commitment
/// (wallet use; spec 07 §7.1 "maintains Merkle witnesses for its own notes").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotePath {
    pos: u64,
    leaf: WideDigest,
    siblings: Vec<Option<WideDigest>>,
    cursor: Option<SubtreeBuilder>,
}

impl NotePath {
    /// Start tracking the leaf appended at `frontier_before.size()` (call *before* appending
    /// it to the frontier).
    pub fn new(frontier_before: &Frontier, leaf: WideDigest) -> Self {
        let pos = frontier_before.size;
        let mut siblings = vec![None; DEPTH];
        for (l, s) in siblings.iter_mut().enumerate() {
            if (pos >> l) & 1 == 1 {
                *s = frontier_before.left[l];
            }
        }
        let mut p = Self {
            pos,
            leaf,
            siblings,
            cursor: None,
        };
        p.advance_cursor();
        p
    }

    fn advance_cursor(&mut self) {
        self.cursor = (0..DEPTH)
            .find(|&l| (self.pos >> l) & 1 == 0 && self.siblings[l].is_none())
            .map(SubtreeBuilder::new);
    }

    /// Leaf position.
    pub fn position(&self) -> u64 {
        self.pos
    }

    /// Account for the next commitment appended to the tree after this note.
    pub fn append(&mut self, c: &impl Compress, leaf: WideDigest) {
        let Some(cur) = self.cursor.as_mut() else {
            return;
        };
        let level = cur.depth;
        if let Some(root) = cur.append(c, leaf) {
            debug_assert!(cur.is_full());
            self.siblings[level] = Some(root);
            self.advance_cursor();
        }
    }

    /// Current authentication path (siblings from the leaf level upwards).
    pub fn path(&self, c: &impl Compress, empty: &[WideDigest; DEPTH + 1]) -> Vec<WideDigest> {
        (0..DEPTH)
            .map(|l| match (&self.siblings[l], &self.cursor) {
                (Some(s), _) => *s,
                (None, Some(cur)) if cur.depth == l => cur.root(c, empty),
                _ => empty[l],
            })
            .collect()
    }

    /// Root implied by the current path.
    pub fn root(&self, c: &impl Compress, empty: &[WideDigest; DEPTH + 1]) -> WideDigest {
        root_from_path(c, &self.leaf, self.pos, &self.path(c, empty))
    }

    /// The tracked leaf.
    pub fn leaf(&self) -> &WideDigest {
        &self.leaf
    }

    /// Canonical encoding (wallet storage).
    pub fn encode(&self) -> Vec<u8> {
        fn opt_list(w: &mut Writer, list: &[Option<WideDigest>]) {
            let mut mask = 0u32;
            for (i, l) in list.iter().enumerate() {
                if l.is_some() {
                    mask |= 1 << i;
                }
            }
            w.bytes(&mask.to_le_bytes());
            for l in list.iter().flatten() {
                w.bytes(l);
            }
        }
        let mut w = Writer::new();
        w.u64_le(self.pos);
        w.bytes(&self.leaf);
        opt_list(&mut w, &self.siblings);
        match &self.cursor {
            None => w.u8(0),
            Some(c) => {
                w.u8(1);
                w.u8(u8::try_from(c.depth).unwrap_or(u8::MAX));
                w.u64_le(c.size);
                opt_list(&mut w, &c.left);
            }
        }
        w.into_bytes()
    }

    /// Decode (rejects malformed input; never panics).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        fn opt_list(r: &mut Reader<'_>, n: usize) -> Result<Vec<Option<WideDigest>>> {
            let mask = u32::from_le_bytes(r.array()?);
            if n < 32 && mask >> n != 0 {
                return Err(DecodeError::Invalid("note path mask"));
            }
            let mut out = vec![None; n];
            for (i, slot) in out.iter_mut().enumerate() {
                if mask & (1 << i) != 0 {
                    *slot = Some(r.canonical::<WIDE_BYTES>()?);
                }
            }
            Ok(out)
        }
        let mut r = Reader::new(bytes);
        let pos = r.u64_le()?;
        if pos >= 1u64 << DEPTH {
            return Err(DecodeError::Invalid("note path position"));
        }
        let leaf = r.canonical::<WIDE_BYTES>()?;
        let siblings = opt_list(&mut r, DEPTH)?;
        let cursor = match r.u8()? {
            0 => None,
            1 => {
                let depth = usize::from(r.u8()?);
                if depth >= DEPTH {
                    return Err(DecodeError::Invalid("note path cursor depth"));
                }
                let size = r.u64_le()?;
                if size >= 1u64 << depth {
                    return Err(DecodeError::Invalid("note path cursor size"));
                }
                let left = opt_list(&mut r, depth.max(1))?;
                Some(SubtreeBuilder { depth, size, left })
            }
            _ => return Err(DecodeError::Invalid("note path cursor flag")),
        };
        r.finish()?;
        Ok(Self {
            pos,
            leaf,
            siblings,
            cursor,
        })
    }
}

#[cfg(test)]
mod note_path_tests {
    use super::tests::TestCompress;
    use super::*;

    #[test]
    fn incremental_paths_match_full_recomputation() {
        let c = TestCompress;
        let empty = empty_roots(&c);
        let mut f = Frontier::default();
        let mut leaves = Vec::new();
        let mut tracked: Vec<NotePath> = Vec::new();
        for i in 0u32..70 {
            let mut leaf = [0u8; WIDE_BYTES];
            leaf[..4].copy_from_slice(&(i + 1).to_le_bytes());
            for t in &mut tracked {
                t.append(&c, leaf);
            }
            if i % 3 == 0 || i == 1 || i == 63 || i == 64 {
                tracked.push(NotePath::new(&f, leaf));
            }
            f.append(&c, leaf).expect("append");
            leaves.push(leaf);
            let root = f.root(&c, &empty);
            for t in &tracked {
                assert_eq!(
                    t.root(&c, &empty),
                    root,
                    "leaf {} after {} leaves",
                    t.position(),
                    i + 1
                );
                assert_eq!(
                    Some(t.path(&c, &empty)),
                    auth_path(&c, &leaves, t.position())
                );
                assert_eq!(NotePath::decode(&t.encode()).as_ref(), Ok(t));
            }
        }
    }
}
