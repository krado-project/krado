//! Fixed table heights of node relations ("profiles").
//!
//! Every relation of a family is prepared with the same table heights in strict mode, so that
//! (a) the four leaf relations have proofs of one shape and an inner circuit can accept any of
//! them, (b) all inner levels have the shape for which the soundness parameters were computed
//! (`docs/benchmarks/epoch-params.md`), and (c) a change of circuit size is an error instead of a
//! silent change of the relation.

use p3_circuit::ops::NpoTypeId;
use p3_circuit_prover::TablePacking;

use crate::geometry::PERM_CONFIG;

/// ALU operations packed per row.
pub const ALU_LANES: usize = 4;

/// `log2` heights of the tables `[CONST, PUBLIC, ALU, Poseidon1, recompose]` (the statement table
/// always has one row).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Profile {
    /// `log2` table heights; `None` lets every table take its natural height (measurements).
    pub heights: Option<[usize; 5]>,
}

impl Profile {
    /// Natural heights (no profile; used to measure circuits).
    pub const NATURAL: Self = Self { heights: None };

    /// A fixed profile.
    pub const fn fixed(heights: [usize; 5]) -> Self {
        Self {
            heights: Some(heights),
        }
    }

    /// The table packing that realises the profile.
    pub fn packing(&self) -> TablePacking {
        let base = TablePacking::new(1, ALU_LANES);
        let Some(h) = self.heights else { return base };
        base.with_const_min_height(1 << h[0])
            .with_public_min_height(1 << h[1])
            .with_alu_min_height(1 << h[2])
            .with_npo_min_height(NpoTypeId::poseidon1_perm(PERM_CONFIG), 1 << h[3])
            .with_npo_min_height(NpoTypeId::recompose_with_coeff_lookups(), 1 << h[4])
            .with_strict_heights()
    }

    /// Canonical bytes (part of the verifier-key descriptor).
    pub fn to_bytes(&self) -> Vec<u8> {
        match self.heights {
            None => vec![0],
            Some(h) => {
                let mut v = vec![1];
                v.extend(h.iter().map(|&x| u8::try_from(x).unwrap_or(u8::MAX)));
                v
            }
        }
    }
}
