//! `kd-agg-net` — the aggregator overlay (spec 06 §6.10, non-consensus; design
//! `docs/design/aggregator-overlay.md`, decision D-OVERLAY).
//!
//! Independent `kd-aggregator` processes share the proving of one epoch's transition tree
//! (04 §4.5, D65) without trusting each other: work is defined canonically from chain data,
//! claims are free hints with evidence-extended leases, node proofs are fetched on demand and
//! verified before they are served again, and credit follows D76 (each payee position pays its
//! prover).
//!
//! Layers:
//!
//! - [`packing`], [`position`], [`payee`]: packing v1, tree positions and canonical units
//!   `U(k, i)`, `k_task`, positional payees (D76 as revised: every task position and upper
//!   position binds its prover's `pd`; the chain step binds the root's again, D145). Pure and integer-only, with no overlay state;
//!   the consensus rules themselves (the greedy packing, the tree shape, `d(n)`, the task level,
//!   the units) are the single implementation in `kd_consensus::packing` / `kd_core::payee`,
//!   which these modules adapt to the overlay's wire types and navigation.
//! - [`manifest`]: the manifest and `manifest_id`, the node RPC `get_epoch_manifest` (client
//!   side, [`manifest::ManifestSource`]).
//! - [`proof`]: node proofs, `proof_id`, the stage-0 per-node prover/verifier interface
//!   ([`proof::NodeProver`], [`proof::NodeVerifier`]) and a hash-based mock backend.
//! - [`codec`]: the overlay messages (`type ‖ body`, canonical, bounded).
//! - [`limits`], [`claims`], [`store`], [`addrbook`], [`zone`]: token buckets, ban scores,
//!   claim table, proof store, learned overlay addresses per network zone (D185).
//! - [`stamp`]: the hashcash stamps of announcements (D186).
//! - [`engine`]: the participant state machine (scheduler, claims, assembly, fetch,
//!   serving, closed-group coordinator/follower modes).
//! - [`runtime`]: the tokio overlay (TLS 1.3 `X25519MLKEM768` via `kd-p2p`, ALPN
//!   `krado-agg/1`, service bit `AGGREGATOR`).
//! - [`sim`]: a deterministic in-memory simulator for tests.
//!
//! The real per-node prover (D65/D76 epoch circuits in `kd-epoch`) and the node's native
//! manifest computation ([`manifest::EpochInput`]) plug in through the traits.

pub mod addrbook;
pub mod claims;
pub mod codec;
pub mod consts;
pub mod engine;
pub mod limits;
pub mod manifest;
pub mod packing;
pub mod payee;
pub mod position;
pub mod proof;
pub mod runtime;
pub mod sim;
pub mod stamp;
pub mod store;
pub mod zone;

pub use codec::{OverlayMessage, OverlayType};
pub use engine::{Engine, EngineConfig, Mode};
/// The overlay's peer addresses (IP or onion, 06 §6.7) and onion addresses, from `kd-p2p`.
pub use kd_p2p::{AnonAddress, message::PeerAddr};
pub use manifest::{EpochInput, Manifest, ManifestSource};
pub use payee::{Payees, Pd};
pub use position::Pos;
pub use proof::{ChainSource, EpochSink, MockProver, NodeProof, NodeProver, NodeVerifier};
pub use runtime::{Backends, OverlayConfig, OverlayHandle, spawn};
pub use zone::Zone;
