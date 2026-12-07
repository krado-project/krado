//! In-circuit gadgets of the epoch relations.
//!
//! * [`basic`] — shared helpers (equality without constant aliasing, input allocation, the
//!   protocol hashes `S12` / `H` / `H2` in-circuit). Used by every relation.
//! * [`arith`] — bits, ranges, 16-bit limb arithmetic, comparisons, one-hot vectors, LEB128
//!   lengths;
//! * [`trees`] — note tree, nullifier tree, coinbase queue and header-record tree;
//! * [`state`] — the running state `ρ` of the transition relations and `D(ρ)`;
//! * [`items`] — the items `Open`, `Matured`, `Tx`, `CoinbaseOut`, `Close` (D87);
//! * [`payee`] — the leaf's payee digest `Y`;
//! * [`inputs`] — private inputs filled by position.

pub mod arith;
pub mod basic;
pub mod hash;
pub mod inputs;
pub mod items;
pub mod payee;
pub mod state;
pub mod trees;
