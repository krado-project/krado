//! Wide-digest Merkle commitments for the STARK itself (spec 04 §4.1: "Merkle trees over wide
//! digests (10 elements)"), built on the same Poseidon2 width-24 permutation.
//!
//! * Leaf: sponge (rate 14, capacity 10, state[14] = DS_STARK_LEAF) over the leaf's column
//!   values, padded with a single 1 followed by zeros; digest = first 10 elements (310 bits).
//! * Node: `H2(left, right)` as for the note tree.
//! * Fiat–Shamir: Stwo's Blake2s channel; roots are mixed in as their 10 field elements.
//!
//! Stwo exposes `MerkleHasherLifted` / `MerkleOpsLifted` / `MerkleChannel` as traits, so this
//! needs no change to Stwo. The SIMD-backend Merkle ops below are scalar per leaf and
//! parallelised with rayon over leaves.

use std::fmt;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use stwo::core::channel::{Blake2sChannel, Channel, MerkleChannel};
use stwo::core::fields::m31::{BaseField, M31};
use stwo::core::vcs::hash::Hash;
use stwo::core::vcs_lifted::merkle_hasher::MerkleHasherLifted;
use stwo::prover::backend::simd::SimdBackend;
use stwo::prover::backend::{BackendForChannel, Col, Column, ColumnOps, CpuBackend};
use stwo::prover::vcs_lifted::ops::MerkleOpsLifted;

use crate::hash::{h2, RATE, WIDE};
use crate::p2::{permute, WIDTH};

/// Domain separator for STARK Merkle leaves (spec 01 §1.2 reserves 18–63).
pub const DS_STARK_LEAF: u32 = 32;

#[derive(Copy, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2WideHash(pub [u32; WIDE]);

impl fmt::Debug for P2WideHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl fmt::Display for P2WideHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for x in self.0 {
            write!(f, "{x:08x}")?;
        }
        Ok(())
    }
}
impl Hash for P2WideHash {}

impl P2WideHash {
    fn from_felts(x: &[M31; WIDE]) -> Self {
        Self(x.map(|v| v.0))
    }
    fn felts(&self) -> [M31; WIDE] {
        self.0.map(M31::from_u32_unchecked)
    }
}

#[derive(Clone, Debug)]
pub struct P2WideMerkleHasher {
    state: [M31; WIDTH],
    buf: [M31; RATE],
    n: usize,
}

impl Default for P2WideMerkleHasher {
    fn default() -> Self {
        let mut state = [M31::from_u32_unchecked(0); WIDTH];
        state[RATE] = M31::from_u32_unchecked(DS_STARK_LEAF);
        Self {
            state,
            buf: [M31::from_u32_unchecked(0); RATE],
            n: 0,
        }
    }
}

impl P2WideMerkleHasher {
    fn absorb_buf(&mut self) {
        for i in 0..RATE {
            self.state[i] = self.state[i] + self.buf[i];
        }
        self.state = permute(self.state);
        self.buf = [M31::from_u32_unchecked(0); RATE];
        self.n = 0;
    }
}

impl MerkleHasherLifted for P2WideMerkleHasher {
    type Hash = P2WideHash;

    fn hash_children(children_hashes: (Self::Hash, Self::Hash)) -> Self::Hash {
        P2WideHash::from_felts(&h2(&children_hashes.0.felts(), &children_hashes.1.felts()))
    }

    fn update_leaf(&mut self, column_values: &[BaseField]) {
        for v in column_values {
            self.buf[self.n] = *v;
            self.n += 1;
            if self.n == RATE {
                self.absorb_buf();
            }
        }
    }

    fn finalize(mut self) -> Self::Hash {
        // 10* padding (always one extra element, so absorbed sequences are unambiguous).
        self.buf[self.n] = M31::from_u32_unchecked(1);
        self.absorb_buf();
        let out: [M31; WIDE] = std::array::from_fn(|i| self.state[i]);
        P2WideHash::from_felts(&out)
    }
}

// Serde for the hasher type is required by `MerkleOpsLifted` bounds on some types; the hasher
// carries no persistent state worth serialising.
impl Serialize for P2WideMerkleHasher {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_unit()
    }
}
impl<'de> Deserialize<'de> for P2WideMerkleHasher {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <()>::deserialize(d)?;
        Ok(Self::default())
    }
}

#[derive(Default)]
pub struct P2WideMerkleChannel;

impl MerkleChannel for P2WideMerkleChannel {
    type C = Blake2sChannel;
    type H = P2WideMerkleHasher;

    fn mix_root(channel: &mut Self::C, root: P2WideHash) {
        channel.mix_u32s(&root.0);
    }
}

impl ColumnOps<P2WideHash> for SimdBackend {
    type Column = Vec<P2WideHash>;
    fn bit_reverse_column(_column: &mut Self::Column) {
        unimplemented!()
    }
}

impl MerkleOpsLifted<P2WideMerkleHasher> for SimdBackend {
    fn build_leaves(columns: &[&Col<Self, BaseField>], lifting_log_size: u32) -> Vec<P2WideHash> {
        if columns.is_empty() {
            return vec![P2WideMerkleHasher::default().finalize()];
        }
        let cpu: Vec<Vec<BaseField>> = columns.iter().map(|c| c.to_cpu()).collect();
        let n = cpu[0].len();
        if cpu.iter().all(|c| c.len() == n) && n >= 2 {
            // Uniform column sizes: hash each row, then lift (same index map as the CPU impl).
            let leaves: Vec<P2WideHash> = (0..n)
                .into_par_iter()
                .map(|i| {
                    let mut h = P2WideMerkleHasher::default();
                    let row: Vec<BaseField> = cpu.iter().map(|c| c[i]).collect();
                    h.update_leaf(&row);
                    h.finalize()
                })
                .collect();
            let log_n = n.ilog2();
            if lifting_log_size == log_n {
                return leaves;
            }
            let r = lifting_log_size - log_n;
            return (0..1usize << lifting_log_size)
                .map(|idx| leaves[((idx >> (r + 1)) << 1) + (idx & 1)])
                .collect();
        }
        let refs: Vec<&Vec<BaseField>> = cpu.iter().collect();
        <CpuBackend as MerkleOpsLifted<P2WideMerkleHasher>>::build_leaves(&refs, lifting_log_size)
    }

    fn build_next_layer(prev_layer: &Vec<P2WideHash>) -> Vec<P2WideHash> {
        let half = prev_layer.len() / 2;
        (0..half)
            .into_par_iter()
            .map(|i| P2WideMerkleHasher::hash_children((prev_layer[2 * i], prev_layer[2 * i + 1])))
            .collect()
    }
}

impl BackendForChannel<P2WideMerkleChannel> for SimdBackend {}

#[cfg(test)]
mod tests {
    use rand::{Rng, SeedableRng};
    use stwo::prover::backend::simd::column::BaseColumn;

    use super::*;

    /// The parallel SIMD-backend leaf builder agrees with Stwo's generic CPU implementation.
    #[test]
    fn leaves_match_cpu() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(5);
        for (n_cols, log_n, lift) in [(5usize, 4u32, 4u32), (37, 5, 7), (16, 6, 6)] {
            let cols: Vec<Vec<M31>> = (0..n_cols)
                .map(|_| (0..1 << log_n).map(|_| M31::from_u32_unchecked(rng.gen_range(0..1 << 30))).collect())
                .collect();
            let simd: Vec<BaseColumn> = cols.iter().map(|c| BaseColumn::from_cpu(c)).collect();
            let a = <SimdBackend as MerkleOpsLifted<P2WideMerkleHasher>>::build_leaves(
                &simd.iter().collect::<Vec<_>>(),
                lift,
            );
            let b = <CpuBackend as MerkleOpsLifted<P2WideMerkleHasher>>::build_leaves(
                &cols.iter().collect::<Vec<_>>(),
                lift,
            );
            assert_eq!(a, b);
        }
    }
}
