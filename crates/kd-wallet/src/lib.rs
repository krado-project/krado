//! `kd-wallet` — wallet library of krado v1 (spec 02, 03, 07; docs/m7-brief.md).
//!
//! * [`keystore`] — seed, account keys, viewing keys, watched subaddresses / deposit addresses.
//! * [`db`] — the `redb` store with an undo journal for reorgs; [`records`] — its records;
//!   [`crypt`] — encryption at rest (Argon2id + XChaCha20-Poly1305, 07 §7.6).
//! * [`scan`] — block scanning (07 §7.1), reorg handling, sync; `headers` — the header checks
//!   (PoW, timestamps, header rules 2–5 of 05 §5.4) and the header-chain state; [`deepscan`] —
//!   the deep scan of a channel over every counter below [`MAX_CHANNEL_COUNTER`] (07 §7.1,
//!   D190), a recovery path.
//! * [`notetree`] — note-tree frontier and authentication paths in consensus commitment order.
//! * [`build`] — spending (07 §7.2, §7.3): coin selection, counters, witness, proving.
//! * [`proofs`] — payment proofs (07 §7.5).
//! * [`node`] / [`http`] — node access over JSON-RPC (TLS beyond this host, 06 §6.11);
//!   [`nodekeys`] — the nodes' remembered keys (pins, trust on first use, 07 §7.11);
//!   [`discovery`] — public nodes, fallback and the tip cross-check (07 §7.10).
//! * [`prover`] — native witness check, prover glue, the insecure `mock-prover` stand-in.
//! * [`userdata`] — labels, transaction notes, frozen notes, attributes, coin list (front ends).

pub mod build;
pub mod crypt;
pub mod db;
pub mod deepscan;
pub mod discovery;
pub mod error;
pub(crate) mod headers;
pub mod http;
pub mod keystore;
pub mod node;
pub mod nodekeys;
pub mod notetree;
pub mod pow;
pub mod proofs;
pub mod prover;
pub mod records;
pub mod scan;
pub mod signer;
pub mod userdata;
pub mod wallet;

pub use error::{Result, WalletError};
pub use node::{ChainBlock, NodeClient, NodeStatus, RpcNode};
#[cfg(feature = "mock-prover")]
pub use prover::{MockProver, MockVerifier};
pub use wallet::{Balance, TIER_AUTO, Transfer, TransferRequest, Wallet, WalletConfig};

/// Channel look-ahead window `W` (07 §7.1).
pub const CHANNEL_WINDOW: u32 = 20;
/// Payer gap limit: never use `n ≥ highest confirmed n + W/2` (07 §7.3).
pub const COUNTER_GAP: u32 = CHANNEL_WINDOW / 2;
/// Channel counter bound (07 §7.3, D190): a wallet never builds a payment output, nor an
/// authorized account's change, with a channel counter `n ≥ 2^20`, and a signer refuses one
/// (07 §7.14). A deep scan
/// ([`deepscan`]) searches every counter below it, so no payment a signer approved can lie
/// beyond the reach of a recipient's scan. Not consensus: a payer that ignores it only hides its
/// own payment from the payee.
pub const MAX_CHANNEL_COUNTER: u32 = 1 << 20;
/// Look-ahead window of the self (change) channel, `W_self` (07 §7.1): the wallet is payer and
/// recipient, and every transaction uses one self counter.
pub const SELF_CHANNEL_WINDOW: u32 = 1000;
/// Self-channel gap limit `W_self / 2` (07 §7.3).
pub const SELF_COUNTER_GAP: u32 = SELF_CHANNEL_WINDOW / 2;
/// Unused subaddresses watched beyond the highest used/issued one (07 §7.4).
pub const SUBADDRESS_GAP: u32 = 50;
/// Mining destinations watched beyond the highest one paid (07 §7.12, D167).
pub const MINING_LOOKAHEAD: u32 = 10_000;
/// Unused deposit addresses watched beyond the highest used/issued one (07 §7.4).
pub const DEPOSIT_GAP: u32 = 50;
/// The anchor is the most recent block with at least this many confirmations (07 §7.2).
pub const ANCHOR_CONFIRMATIONS: u64 = 10;
/// Blocks kept reversible by the wallet (larger than the node's undo horizon); a deeper reorg
/// triggers a full rescan.
pub const REORG_DEPTH: u64 = 128;
/// Blocks fetched per `get_blocks` call.
pub const SYNC_BATCH: u64 = 50;
