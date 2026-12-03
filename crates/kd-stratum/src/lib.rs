//! `kd-stratum` — a solo-mining Stratum bridge between RandomX v2 miners and `kradod`
//! (spec 07 §7.8, D14).
//!
//! The bridge is a separate process that talks to the daemon's JSON-RPC
//! (`get_info`, `get_block_template`, `submit_block`) and serves miners over TCP with the
//! Monero/xmrig Stratum dialect: newline-delimited JSON-RPC 2.0 with `login`, `submit`,
//! `keepalived`, `getjob` and server-pushed `job` notifications. All rewards go to the
//! configured payment destination (`--miner-pd`); the miner's login is not a payout address.
//!
//! # Nonce layout (spec 05 §5.2, §5.5)
//!
//! The hashing blob is `serialize(Header)`; the header nonce is the **last 8 bytes** of the
//! blob (`u64` little-endian), so its offset is `len(blob) − 8` (the varint height and
//! timestamp make the length vary). The bridge splits it into
//!
//! ```text
//! blob[len−8 .. len−4]  miner nonce   (xmrig's 32-bit nonce; chosen by the miner)
//! blob[len−4 .. len]    extra-nonce   (assigned by the bridge, unique per job)
//! ```
//!
//! Every job gets a fresh 32-bit extra-nonce, so all connections share one block template and
//! still search disjoint nonce ranges (2^32 nonces per job, ~5 days for a 10 kH/s rig; jobs are
//! renewed at least every template refresh). Consensus encoding is unchanged: the split is a
//! convention between the bridge and its miners. The coinbase `extra_nonce` (05 §5.5) is only
//! used to make each template unique.
//!
//! # Shares
//!
//! The proof-of-work value of a blob is the RandomX v2 commitment
//! `Blake2b-256(blob ‖ RandomX_v2(seed, blob))` (spec 05 §5.5), as in xmrig's `rx/2`. A
//! `submit` carries it as `result`; xmrig also sends the RandomX v2 hash itself as
//! `commitment` (optional here; checked when present). Share difficulty is per connection
//! (simple vardiff, [`vardiff`]). The job `target` is the xmrig 64-bit form: 8 bytes
//! little-endian, a share is valid iff the top 64 bits of the proof-of-work value (bytes 24..32,
//! little-endian) are `< target`. Every share is re-hashed by the bridge (light-mode RandomX,
//! [`verify`]); a share whose full 256-bit value meets the network target is a block and is
//! submitted to the daemon.
//!
//! # Resource limits
//!
//! Listener on 127.0.0.1 by default; bounded number of connections (total and per IP), bounded
//! line length, login and idle timeouts, a token bucket on submits, bounded per-job duplicate
//! sets, a bounded number of jobs per connection, and disconnection after repeated invalid
//! shares. Untrusted input never panics.

pub mod job;
pub mod server;
pub mod source;
pub mod upstream;
pub mod vardiff;
pub mod verify;

pub use server::{Config, Stratum, StratumStats};
pub use source::{BoxFuture, JobSource};

/// Algorithm name sent in every job (`algo`): RandomX v2 with the krado configuration (only
/// `RANDOMX_ARGON_SALT = "kradoRX\x01"` differs from Monero's `rx/2`, including the commitment
/// as proof-of-work value; D39, D133).
pub const ALGO: &str = "rx/xkd";
