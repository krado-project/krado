//! `kd-epoch` — the epoch circuits (spec 04 §4.5, 05 §5.10; D65, D70, D76, D83).
//!
//! Each epoch `E` is proven by
//!
//! * the **transition proof `T_E`**: a binary tree of node proofs — leaves `L2`, `L8`, `BL`,
//!   `CL` that apply the epoch's item stream to the running state `ρ`, inner relations
//!   `I_2 … I_24` that chain their state digests — showing that `σ` at `last(E)` results from `σ`
//!   at `last(E − 1)` by every state rule of 05 (aggregator-internal, never on chain);
//! * the **chain proof `C_E`**: a proof of `C` (or `B` for `E = 0`) that verifies `C_{E−1}` and
//!   the root of `T_E`; the on-chain `EpochProof` (`system_id = 2`).
//!
//! Node proofs are non-ZK batch-STARKs of the vendored, patched Plonky3-recursion (D47, D58).
//!
//! * [`prover`] — per-node proving and the whole-epoch prover (aggregator side);
//! * [`verifier`] — chain-proof verification against pinned keys (node side).

pub mod chain;
pub mod config;
pub mod error;
pub mod gadgets;
pub mod geometry;
pub mod inner;
pub mod keygen;
pub mod keys;
pub mod leaf;
pub mod native;
pub mod node;
pub mod profile;
pub mod prover;
pub mod slot;
pub mod statement;
pub mod system;
#[doc(hidden)]
pub mod testing;
pub mod tree;
pub mod verifier;

pub use config::NodeParams;
pub use error::EpochError;
pub use prover::{
    EpochInput, EpochOutput, EpochProofOutput, EpochProver, NoStore, Node, NodeStore, Progress,
    Prover, depth,
};
pub use system::{MAX_DEPTH, ParamSet, Relation, RelationId};
pub use verifier::{EpochVerifier, node_verifier};
