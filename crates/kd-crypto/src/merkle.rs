//! SHA3-384 Merkle roots of block data (spec 05 §5.2, D340).
//!
//! ```text
//! leaf(x)    = SHA3-384("krado/v1/leaf" ‖ x)
//! node(l, r) = SHA3-384("krado/v1/node" ‖ l ‖ r)
//! tree_root  : leaves padded with 48 zero bytes to the next power of two
//!              (an empty list is one zero leaf; a single leaf is its own root), then node() pairwise
//! root(list) = SHA3-384("krado/v1/root" ‖ u64le(len(list)) ‖ tree_root)
//! ```
//!
//! [`merkle_root`] takes already-leafed values. Padding is computed implicitly with
//! the hashes of all-zero subtrees, so no padded copy of the leaves is allocated.

use crate::kdf::{ID_BYTES, Id, Sha3Label, sha3_labeled, sha3_labeled_parts};

/// A 48-byte SHA3-384 digest.
pub type Hash = Id;

/// The padding leaf (48 zero bytes).
pub const ZERO_LEAF: Hash = [0u8; ID_BYTES];

/// `leaf(x) = SHA3-384("krado/v1/leaf" ‖ x)`.
#[must_use]
pub fn leaf(x: &[u8]) -> Hash {
    sha3_labeled(Sha3Label::Leaf, x)
}

/// `node(l, r) = SHA3-384("krado/v1/node" ‖ l ‖ r)`.
#[must_use]
pub fn node(l: &Hash, r: &Hash) -> Hash {
    sha3_labeled_parts(Sha3Label::Node, &[l, r])
}

/// Root of the binary tree over `leaves` padded with [`ZERO_LEAF`] to the next power
/// of two. An empty list is a single zero leaf; a single leaf is its own root.
#[must_use]
pub fn tree_root(leaves: &[Hash]) -> Hash {
    let Some(&first) = leaves.first() else {
        return ZERO_LEAF;
    };
    if leaves.len() == 1 {
        return first;
    }
    // `zero` is the root of an all-zero subtree of the current level's height.
    let mut zero = ZERO_LEAF;
    let mut level: Vec<Hash> = pair_up(leaves, &zero);
    zero = node(&zero, &zero);
    while level.len() > 1 {
        level = pair_up(&level, &zero);
        zero = node(&zero, &zero);
    }
    level.first().copied().unwrap_or(ZERO_LEAF)
}

fn pair_up(level: &[Hash], pad: &Hash) -> Vec<Hash> {
    level
        .chunks(2)
        .map(|pair| match pair {
            [l, r] => node(l, r),
            [l] => node(l, pad),
            _ => *pad, // unreachable: chunks(2) yields 1 or 2 elements
        })
        .collect()
}

/// `root(list) = SHA3-384("krado/v1/root" ‖ u64le(len(list)) ‖ tree_root(list))`.
#[must_use]
pub fn merkle_root(leaves: &[Hash]) -> Hash {
    let len = leaves.len() as u64;
    sha3_labeled_parts(Sha3Label::Root, &[&len.to_le_bytes(), &tree_root(leaves)])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Straightforward reference: materialise the padding.
    fn naive_tree_root(leaves: &[Hash]) -> Hash {
        if leaves.is_empty() {
            return ZERO_LEAF;
        }
        let mut level = leaves.to_vec();
        level.resize(leaves.len().next_power_of_two(), ZERO_LEAF);
        while level.len() > 1 {
            level = level.chunks(2).map(|c| node(&c[0], &c[1])).collect();
        }
        level[0]
    }

    fn leaves(n: usize) -> Vec<Hash> {
        (0..n).map(|i| leaf(&(i as u64).to_le_bytes())).collect()
    }

    #[test]
    fn matches_naive() {
        for n in 0..=33 {
            let l = leaves(n);
            assert_eq!(tree_root(&l), naive_tree_root(&l), "n = {n}");
        }
    }

    #[test]
    fn small_cases() {
        let l = leaves(3);
        assert_eq!(tree_root(&[]), ZERO_LEAF);
        assert_eq!(tree_root(&l[..1]), l[0]);
        assert_eq!(tree_root(&l[..2]), node(&l[0], &l[1]));
        assert_eq!(
            tree_root(&l),
            node(&node(&l[0], &l[1]), &node(&l[2], &ZERO_LEAF))
        );
        let mut expect_empty = Vec::new();
        expect_empty.extend_from_slice(&0u64.to_le_bytes());
        expect_empty.extend_from_slice(&ZERO_LEAF);
        assert_eq!(
            merkle_root(&[]),
            sha3_labeled(Sha3Label::Root, &expect_empty)
        );
    }

    #[test]
    fn length_is_committed() {
        // [a, b, c] and [a, b, c, 0] share a tree root but not a merkle root.
        let mut l = leaves(3);
        let r3 = merkle_root(&l);
        l.push(ZERO_LEAF);
        assert_eq!(tree_root(&l[..3]), tree_root(&l));
        assert_ne!(r3, merkle_root(&l));
    }
}
