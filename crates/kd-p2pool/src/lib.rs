//! `kd-p2pool` — decentralised pool mining for krado (spec 06 §6.12, 07 §7.12; D164–D171;
//! design `docs/design/p2pool.md`). Nothing here is consensus: P2Pool blocks are ordinary
//! blocks.
//!
//! Layers:
//!
//! - [`params`]: the chain parameters and `consensus_id`;
//! - [`share`]: side data, its commitment in the coinbase `extra_nonce`, the share encoding;
//! - [`math`]: uncle credit, the PPLNS window, the retarget, uncle eligibility (pure, over a
//!   graph of shares);
//! - [`chain`]: the stored share chain, share validity, fork choice, pruning, template side
//!   data and the payout split of a share (with `kd-split`);
//! - [`codec`]: the overlay messages `0x70–0x77`;
//! - [`main_rpc`]: the main-chain backend (`kradod` JSON-RPC);
//! - [`payout`]: payout destinations of own shares (fixed, per window, per share);
//! - [`mining`]: payout destinations from a wallet mining key (02 §2.7);
//! - [`pool`]: the pool service (templates, own and received shares, Stratum job source);
//! - [`net`]: the Tor-only overlay runtime on the `kd-p2p` transport (ALPN `krado-pool/1`);
//! - [`seeds`]: the release pool seed lists (06 §6.12.6, D184);
//! - [`status`]: the local status API of the binary (`get_status`);
//! - [`zone`]: network zones of the overlay and the node's unpropagated own shares (06 §6.12.6,
//!   D196).

pub mod chain;
pub mod codec;
pub mod main_rpc;
pub mod math;
pub mod mining;
pub mod net;
pub mod params;
pub mod payout;
pub mod pool;
pub mod seeds;
pub mod share;
mod share_store;
pub mod status;
pub mod zone;

pub use chain::{MainCheck, Reject, ShareChain};
pub use params::ChainParams;
pub use share::{Share, SideData};
