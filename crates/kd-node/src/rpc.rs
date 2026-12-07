//! Daemon JSON-RPC (spec 06 §6.8, 07 §7.8, docs/architecture.md). Binary data is
//! hex-encoded.
//!
//! Methods (those marked † are served by restricted listeners too, [`PUBLIC_METHODS`]):
//! - `get_info` † → height, tip id, next target, `G`, mempool size, note count, the largest
//!   request body the listener accepts (`max_rpc_body`: on a local listener the largest block
//!   valid now in hex, [`max_rpc_body`]; on a public one a transaction's limit), the
//!   claimed epochs and the proof lag (05 §5.10), and the sync status: `base` (the snapshot
//!   boundary the node synced from, if any), `history` (`complete`, `running` with
//!   `history_replayed`, `off` for `--state-only`, `failed` with `history_invalid`),
//!   `state_only`, `resync` (the best chain forks below the base), `target_height` (the best
//!   height the node knows of: its tip, the best header of a running header sync, the best
//!   height its ready peers of either direction announced) and `synchronized` (as monerod's: [`synchronized`]),
//!   `min_accept_tier` (see below) and the peer counts `inbound_peers`, `outbound_peers`,
//!   `own_tx_relays` (null without a networking service; with `own_tx_relays` = 0 the node
//!   holds its own transactions until a Dandelion++ stem relay connects, 06 §6.3)
//! - `get_fee_info` † → [`fee_info`]: the anchor height a wallet would use now (`tip − 9`, 07
//!   §7.2) and its `F_min`, the implied fee of a plain 2→2 and 8→2 transaction per tier,
//!   `min_accept_tier` (the lowest fee tier the mempool admits now, `null` if none: 06 §6.3,
//!   [`min_accept_tier`]) and the mempool fill (weight, capacity, per mille)
//! - `get_block_template {miner_pd}` → header/body/witnesses (hex), target, RandomX seed id
//!   (P2Pool, 07 §7.8, D164: optional `miner_split {entries: [{pd, weight (decimal)}],
//!   max_outputs, seed}` instead of `miner_pd`, `coinbase_reserve` (bytes), `max_txs`,
//!   `min_tx_age` (seconds); the result adds `miner_total` and `txids`)
//! - `check_template_header {header}` → `{miner_total, claims, d_main (decimal), target, seed}`:
//!   every header rule except the proof of work on the branch of the stored parent (P2Pool
//!   share rule 4, 06 §6.12.3); error -32010 if the parent is unknown, -32011 if its header
//!   state is no longer kept, -32012 if the timestamp is ahead of the node's clock, -32001 if a
//!   rule fails
//! - `validate_block_template {header, coinbase, txids, txs?}` → `{valid, error, missing,
//!   missing_epoch_proofs}`: a P2Pool share's candidate block checked on the node's tip, every
//!   rule except the proof of work (07 §7.8, D184), with mempool transactions (never the stem
//!   pool) and at most [`VALIDATE_MAX_TXS`] supplied `{tx, witness}` (used for this check only,
//!   their proofs verified without the node lock); `valid: null` while transactions or epoch
//!   proofs are missing; -32013 if the parent is not the tip (or it moved), -32010 if unknown,
//!   -32011/-32012 as `check_template_header`
//! - `submit_block {header, body, witnesses}` → outcome
//! - `get_blocks {from, count, epoch_proofs?}` † → main-chain permanent data (≤ 500 blocks per
//!   call; with `epoch_proofs: false` the bodies come without their epoch proofs, which light
//!   wallets do not need; public clients get that by default, at most
//!   [`PUBLIC_BLOCKS_BYTES`] of hex per call (at least one block) and their read budget,
//!   [`gate::ReadBudget`]), each with
//!   `verified` (false for a block at or below the snapshot base that the `HISTORY` replay has
//!   not checked yet: its state transition is covered by the chain proof, its bytes not) and
//!   `state` (`σ_h`, 188 bytes hex, 05 §5.3; hashes to the header's `state_root`); the list
//!   stops before the first block whose body the node does not hold (below its base)
//! - `get_witnesses {id}` → witness body of a block (if not pruned)
//! - `send_raw_transaction {tx, witness}` † → txid; a transaction that a trusted client submits
//!   is kept on disk until it is mined and submitted again after a restart (`kradod`). The
//!   answer never depends on the Dandelion++ stem pool (06 §6.3, D176): a transaction that
//!   matches a stem-pool entry (txid or nullifier) is verified and answered exactly as an
//!   unknown one, without being admitted again
//! - `get_mempool` † → raw transactions in the mempool (hex; wallets coordinate counters, 07
//!   §7.3; public clients within their read budget)
//! - `get_f_min {height}` † → `F_min` at an anchor height inside the window
//! - `submit_epoch_proof {object}`, `get_epoch_info {epoch, y?}` (claimed/complete, `state_root`
//!   and `accumulator` of the epoch, its canonical leaf count `n_leaves` (packing v1, 05 §5.10),
//!   `vk`, `agg` (current unclaimed accrual; `"0"` after claim or before the epoch starts);
//!   with `y` the 224-byte chain statement),
//!   `get_block_statements {id}` → aggregation;
//!   `get_pending_epoch_proof {epoch}` → the epoch proof kept for inclusion (hex `EpochProof`,
//!   or `null`; aggregators prove `C_{E+1}` on top of it before it is claimed, 04 §4.5.4)
//! - `get_epoch_manifest {epoch}` (also `[E]`) → the aggregator overlay's manifest of epoch
//!   `E` (06 §6.10.2): `null` while `last(E)` is less than `MANIFEST_DEPTH` (10) blocks deep,
//!   else `{epoch, packing_version, last_block_id, p_e, blocks: [{height, matured, txs,
//!   coinbase_outputs}], leaves: [{template, first_unit, units}], boundaries, manifest_id}`
//!   ([`crate::node::manifest`]: the epoch replayed natively on the state at `last(E − 1)`
//!   from the node's boundary record; an error if the node does not keep that state). Built
//!   without the node lock and cached per epoch and branch; clients re-pack `blocks` and check
//!   the id (`kd_agg_net::manifest::manifest_from_json`)
//! - `get_net_stats` → traffic counters: totals, per message type and per connected peer
//!   (`addr`, `direction`, `bytes_in`, `bytes_out`, `uptime`; per-peer transaction-relay
//!   counters are left out); see [`crate::net::stats`]
//! - `get_public_nodes {limit?}` † (also `[limit]` or no parameters) →
//!   `{nodes: ["host:port#kdn1…"]}`: at most `limit` (1..=100, default 32) public RPC endpoints
//!   of other nodes for light wallets with their key fingerprints (D162), a uniform random
//!   sample without metadata (06 §6.8, D136,
//!   [`crate::net::NetHandle::public_nodes`]); each listener answers from the table of its
//!   network zone (D176, D177): the onion listener with onion endpoints only, the restricted
//!   bind with IP endpoints only, the trusted RPC with both; an error without a networking
//!   service
//!
//! Every method runs on a blocking thread (`spawn_blocking`), never on a runtime worker, and
//! proofs of submitted transactions and epoch proofs are verified without holding the node
//! lock.
//!
//! # Security
//!
//! The RPC has **no authentication**. Trust follows the listener (D176, as monerod's
//! `--rpc-bind-port` and `--rpc-restricted-bind-port`):
//!
//! - the **trusted** RPC (`--rpc-bind`, loopback by default) serves every method with no
//!   per-client limits; a non-loopback trusted bind needs `--confirm-external-bind` (as
//!   monerod's) and then serves every method to everyone who reaches it, over TLS beyond the
//!   node's host;
//! - the **restricted** RPC (`--rpc-restricted-bind`, [`RpcOptions::public`]) and the onion
//!   listener ([`serve_onion`], D137) serve only [`PUBLIC_METHODS`], the methods a light wallet
//!   needs, to every client, also one on the node's own host. Their clients are public
//!   clients, limited per client address or Tor circuit ([`http::PublicLimits`]: connections,
//!   requests in progress, deadlines, a minimum response rate, the response bytes held) and in
//!   what they make the node do ([`gate`]: proof verifications, heavy reads). Peer statistics,
//!   mining, block and epoch-proof submission and the aggregation methods are trusted only.
//!
//! Web pages cannot use it: HTTP/1.1 only (no WebSocket, no HTTP/2), requests with an
//! `Origin` header refused, `Host` restricted to loopback names for plain HTTP to a trusted
//! listener and on loopback listeners. Request bodies are read and checked before they are
//! parsed ([`guard`]): per-method limits (only `submit_block`, `send_raw_transaction`,
//! `submit_epoch_proof` and `get_block_template` take large bodies), a bound on the JSON
//! values of a request and the batch length.
//!
//! Beyond loopback the RPC is served over TLS only (06 §6.11, D158): such listeners take a TLS
//! server configuration ([`RpcOptions::tls`], made from the node's ML-DSA-65 key with
//! `kd_tls::server::NodeKey`), tell TLS from plain HTTP by the first byte, and serve plain HTTP
//! only to loopback sources ([`http`]).

pub mod gate;
pub mod guard;
pub mod http;

use std::collections::VecDeque;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use jsonrpsee::server::middleware::http::HostFilterLayer;
use jsonrpsee::server::{
    BatchRequestConfig, HttpRequest, HttpResponse, RpcModule, Server, ServerConfig, ServerHandle,
    stop_channel,
};
use jsonrpsee::types::ErrorObjectOwned;
use kd_consensus::state::{ConsensusCrypto, ProofVerifier};
use kd_core::field::{ID_BYTES, WIDE_BYTES};
use kd_core::types::{BlockBody, Header, Tx, Witness, decode_witnesses};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::node::{HistoryStatus, MIN_TX_BYTES, NodeCore, NodeError, PowHasher, SubmitOutcome};

/// RPC requests in progress at once per listener and client kind, counted once the request
/// body has arrived (jsonrpsee answers HTTP 429 beyond).
pub const MAX_RPC_CONNECTIONS: u32 = 16;
/// The methods served to public clients (06 §6.8, D176; as monerod's `--restricted-rpc`): what
/// a light wallet needs from a remote node (kd-wallet, krado-lite). Everything else (peer
/// statistics, mining and block submission, the aggregation and P2Pool methods) is served to
/// trusted listeners only; the aggregator, P2Pool and Stratum bridge reach their own node over
/// loopback.
pub const PUBLIC_METHODS: &[&str] = &[
    "get_info",
    "get_fee_info",
    "get_f_min",
    "get_blocks",
    "get_mempool",
    "send_raw_transaction",
    "get_public_nodes",
];
/// Hex bytes of block data in one `get_blocks` answer to a public client, at most (at least one
/// block is always sent; 06 §6.8, D176).
pub const PUBLIC_BLOCKS_BYTES: u64 = 8 << 20;
/// Calls in one JSON-RPC batch.
pub const MAX_RPC_BATCH: u32 = 16;
/// How often the request body limit is recomputed from the medians (it is also recomputed by
/// `get_info` and `get_block_template`).
pub const RPC_LIMIT_REFRESH: Duration = Duration::from_secs(1);

/// Largest bytes of a block valid now, hex-encoded, plus 1 MiB of JSON framing: the request
/// body limit of the RPC (06 §6.8, D135). `m_s` is the short-term median of the next block;
/// a block may weigh `2 · M_S` (less during slow start), every unit spent on witness bytes
/// (plus the epoch proofs), see [`kd_consensus::weight::max_block_bytes`]. At most `u32::MAX`
/// (the transport's limit).
pub fn max_rpc_body(params: &kd_consensus::params::Params, m_s: u64) -> u32 {
    let weight = m_s.saturating_mul(2);
    let bytes = kd_consensus::weight::max_block_bytes(params, weight);
    u32::try_from(bytes.saturating_mul(2).saturating_add(1 << 20)).unwrap_or(u32::MAX)
}

/// Largest response body of the RPC: the hex encoding of the largest block allowed while the
/// long-term median is `m_l` (`2 · SHORT_TERM_CAP · M_L` weight units, D149), plus 1 MiB; at
/// most `u32::MAX`.
/// Responses carry stored blocks, which may be larger than what is valid now (the short-term
/// median falls), so they keep this bound; it is not a memory risk of request bodies (D135).
pub fn max_rpc_response(params: &kd_consensus::params::Params, m_l: u64) -> u32 {
    let weight = kd_consensus::weight::max_block_weight_bound(params, m_l);
    let bytes = kd_consensus::weight::max_block_bytes(params, weight);
    u32::try_from(bytes.saturating_mul(2).saturating_add(1 << 20)).unwrap_or(u32::MAX)
}

/// Store the request body limit of `n`'s current medians in `limit`; returns it.
fn refresh_body_limit<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher>(
    limit: &AtomicU32,
    n: &NodeCore<C, V, P>,
) -> u32 {
    let s = n.state();
    let l = max_rpc_body(s.params(), s.medians().1);
    limit.store(l, Ordering::Relaxed);
    l
}

/// Depth of the wallets' anchor below the tip (07 §7.2: at least 10 confirmations).
const ANCHOR_DEPTH: u64 = 9;

/// Nominal weight of a plain transaction (no first-contact output) of shape index `i`
/// (0: 2→2, 1: 8→2).
fn plain_weight(params: &kd_consensus::params::Params, i: usize) -> u64 {
    let inputs: u64 = if i == 0 { 2 } else { 8 };
    let bytes = MIN_TX_BYTES + 36 * (inputs - 2);
    kd_consensus::weight::nominal_weight(params, bytes, params.witness_max[i])
}

/// The trusted fee-floor estimate for a new plain 8→2 transaction (06 §6.3). Uses both
/// pools and the margin of [`crate::mempool::FLOOR_MARGIN_DIV`]; `None` means no tier fits.
pub fn min_accept_tier<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher>(
    n: &NodeCore<C, V, P>,
) -> Option<u8> {
    min_accept_tier_for(n, guard::Access::Trusted)
}

fn min_accept_tier_for<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher>(
    n: &NodeCore<C, V, P>,
    access: guard::Access,
) -> Option<u8> {
    let p = n.state().params();
    let w = plain_weight(p, 1);
    let tiers = u8::try_from(p.fee_tiers.len()).unwrap_or(u8::MAX);
    let mempool = n.mempool().min_accept_tier(w, tiers)?;
    match access {
        guard::Access::Trusted => Some(mempool.max(n.stem_pool().min_accept_tier(w, tiers)?)),
        guard::Access::Public(_) => Some(mempool),
    }
}

/// The trusted answer of `get_fee_info`: see the module documentation.
pub fn fee_info<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher>(
    n: &NodeCore<C, V, P>,
) -> Value {
    fee_info_for(n, guard::Access::Trusted)
}

fn fee_info_for<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher>(
    n: &NodeCore<C, V, P>,
    access: guard::Access,
) -> Value {
    let s = n.state();
    let p = s.params();
    let anchor = s.tip().height.saturating_sub(ANCHOR_DEPTH);
    let f_min = s.f_min_at(anchor).unwrap_or_else(|| s.next_f_min());
    let fee = |tier: usize, shape: usize| {
        kd_consensus::weight::implied_fee(p, tier, f_min, plain_weight(p, shape))
            .map(|f| f.to_string())
    };
    let tiers: Vec<Value> = p
        .fee_tiers
        .iter()
        .enumerate()
        .map(|(i, m)| json!({"tier": i, "multiplier": m, "fee_2x2": fee(i, 0), "fee_8x2": fee(i, 1)}))
        .collect();
    let mp = n.mempool();
    let permille = (u128::from(mp.weight()) * 1000)
        .checked_div(u128::from(mp.max_weight()))
        .map_or(1000, |x| u64::try_from(x).unwrap_or(u64::MAX));
    json!({
        "anchor_height": anchor,
        "f_min": f_min.to_string(),
        "tiers": tiers,
        "min_accept_tier": min_accept_tier_for(n, access),
        "mempool_weight": mp.weight(),
        "mempool_max_weight": mp.max_weight(),
        "mempool_fill_permille": permille,
    })
}

/// Shared node handle.
pub type Shared<C, V, P> = Arc<Mutex<NodeCore<C, V, P>>>;

/// Notifications from RPC methods that changed the node (used to relay to the network).
/// Implementations must not block.
pub trait RpcEvents: Send + Sync {
    /// True if own transactions (`send_raw_transaction`) go to the Dandelion++ stem pool
    /// (a networking service relays them) rather than straight into the mempool.
    fn own_txs_use_stem_pool(&self) -> bool {
        false
    }
    /// A transaction was admitted to the mempool by `send_raw_transaction`
    /// (an own transaction: relayed through Dandelion++).
    fn tx_submitted(&self, txid: [u8; ID_BYTES]);
    /// A block was accepted by `submit_block`.
    fn block_submitted(&self);
    /// An epoch proof for `epoch` became pending through `submit_epoch_proof`.
    fn epoch_proof_submitted(&self, epoch: u64);
    /// Traffic counters of the networking service (`get_net_stats`), if one is running.
    fn net_stats(&self) -> Option<Value> {
        None
    }
    /// Current peer counts of the networking service (`get_info`), if one is running.
    fn peer_counts(&self) -> Option<crate::net::stats::PeerCounts> {
        None
    }
    /// Up to `limit` public RPC endpoints of other nodes (`get_public_nodes`, 06 §6.8) that an
    /// RPC listener of `view` may hand out (its network zone, D177), if a networking service
    /// is running. Called on a blocking thread; may wait for the service.
    fn public_nodes(&self, _limit: usize, _view: crate::net::RpcView) -> Option<Vec<String>> {
        None
    }
    /// The best height announced by the node's ready peers of either direction (`None`
    /// without a networking service, `Some(None)` with no ready peer), for `get_info`'s
    /// `target_height` and `synchronized` (as monerod's, which counts every connection).
    /// Called on a blocking thread; may wait for the service.
    fn best_peer_height(&self) -> Option<Option<u64>> {
        None
    }
}

/// The [`RpcEvents`] of a running networking service, adding the peers' heights of
/// `get_info` ([`RpcEvents::best_peer_height`]) to [`crate::net::NetHandle`]'s.
#[derive(Clone, Debug)]
pub struct NetEvents(pub crate::net::NetHandle);

/// How long `get_info` waits for the networking service's peer list.
const PEERS_WAIT: Duration = Duration::from_secs(2);

impl RpcEvents for NetEvents {
    fn own_txs_use_stem_pool(&self) -> bool {
        RpcEvents::own_txs_use_stem_pool(&self.0)
    }
    fn tx_submitted(&self, txid: [u8; ID_BYTES]) {
        RpcEvents::tx_submitted(&self.0, txid);
    }
    fn block_submitted(&self) {
        RpcEvents::block_submitted(&self.0);
    }
    fn epoch_proof_submitted(&self, epoch: u64) {
        RpcEvents::epoch_proof_submitted(&self.0, epoch);
    }
    fn net_stats(&self) -> Option<Value> {
        RpcEvents::net_stats(&self.0)
    }
    fn peer_counts(&self) -> Option<crate::net::stats::PeerCounts> {
        RpcEvents::peer_counts(&self.0)
    }
    fn public_nodes(&self, limit: usize, view: crate::net::RpcView) -> Option<Vec<String>> {
        RpcEvents::public_nodes(&self.0, limit, view)
    }
    fn best_peer_height(&self) -> Option<Option<u64>> {
        // Called on a blocking thread of the runtime (`get_info` is a blocking method); a
        // manager that does not answer in time counts as no peer (not synchronized).
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            return Some(None);
        };
        let peers = rt
            .block_on(async { tokio::time::timeout(PEERS_WAIT, self.0.peers()).await })
            .unwrap_or_default();
        Some(best_ready_peer_height(&peers))
    }
}

/// The best height announced by the ready peers among `peers`, inbound and outbound alike
/// (06 §6.8, D176 as amended 2026-11-16; as monerod's `target_height`, which counts every
/// connection): `None` when no peer is ready. A node whose ready peers are all inbound (one
/// that cannot dial out) still learns the network's height and can be synchronized.
pub fn best_ready_peer_height(peers: &[crate::net::PeerInfo]) -> Option<u64> {
    peers
        .iter()
        .filter(|p| p.ready)
        .map(|p| p.best_height)
        .max()
}

/// `get_info`'s `synchronized` (06 §6.8, D176; as monerod's): true when the node's tip is at
/// the best height it knows of (`target`) and it is not syncing from a snapshot or re-syncing.
/// With a networking service it also needs a ready peer of either direction (`peer_height`
/// `Some(Some)`), so that a node that has not heard from the network yet is not synchronized;
/// without one
/// (`None`, an offline node) only its own chain counts, as monerod's `--offline`.
pub fn synchronized(
    tip: u64,
    target: u64,
    peer_height: Option<Option<u64>>,
    syncing: bool,
) -> bool {
    !syncing && tip >= target && !matches!(peer_height, Some(None))
}

/// Default and largest `limit` of `get_public_nodes` (06 §6.8).
pub const PUBLIC_NODES_DEFAULT: u64 = 32;
/// See [`PUBLIC_NODES_DEFAULT`].
pub const PUBLIC_NODES_MAX: u64 = 100;

/// The `limit` of `get_public_nodes`: `{limit}`, `[{limit}]`, `[limit]`, `[null]` or no
/// parameters. Read by a visitor that keeps nothing but the number (no untagged enum, no
/// `serde_json::Value`: 06 §6.8, D176).
#[derive(Debug, Default)]
struct LimitArg(Option<u64>);

impl<'de> Deserialize<'de> for LimitArg {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NumberOrField("limit")).map(LimitArg)
    }
}

/// The epoch of `get_epoch_manifest`: `[E]`, `{"epoch": E}` or `[{"epoch": E}]` (as
/// [`LimitArg`]).
#[derive(Debug)]
struct EpochArg(u64);

impl<'de> Deserialize<'de> for EpochArg {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NumberOrField("epoch"))?
            .map(EpochArg)
            .ok_or_else(|| serde::de::Error::custom("missing epoch"))
    }
}

/// A visitor of a number, `null`, or an object whose only member is the named number (or
/// `null`).
struct NumberOrField(&'static str);

impl<'de> serde::de::Visitor<'de> for NumberOrField {
    type Value = Option<u64>;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a number or {{\"{}\": number}}", self.0)
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Option<u64>, E> {
        Ok(Some(v))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Option<u64>, E> {
        Ok(None)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Option<u64>, E> {
        Ok(None)
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut m: A) -> Result<Option<u64>, A::Error> {
        let mut v = None;
        while let Some(k) = m.next_key::<std::borrow::Cow<'de, str>>()? {
            if k != self.0 {
                // Other members are ignored (as by a derived `Deserialize`), without keeping them.
                m.next_value::<serde::de::IgnoredAny>()?;
                continue;
            }
            if v.is_some() {
                return Err(serde::de::Error::custom(format!("duplicate {}", self.0)));
            }
            v = Some(m.next_value::<Option<u64>>()?);
        }
        Ok(v.flatten())
    }
}

/// No-op [`RpcEvents`].
#[derive(Clone, Copy, Debug, Default)]
pub struct NoEvents;

impl RpcEvents for NoEvents {
    fn tx_submitted(&self, _: [u8; ID_BYTES]) {}
    fn block_submitted(&self) {}
    fn epoch_proof_submitted(&self, _: u64) {}
}

/// RPC context: the node and the event sink.
pub struct Ctx<C, V, P> {
    node: Shared<C, V, P>,
    events: Arc<dyn RpcEvents>,
    /// Recently built epoch manifests: `(epoch, block_id(last(E)), result)`, newest last.
    manifests: Mutex<VecDeque<(u64, [u8; ID_BYTES], Value)>>,
    /// Held while a manifest is built: one build at a time, so concurrent requests for an
    /// epoch walk the chain under the node lock once and find the result cached.
    manifest_build: Mutex<()>,
    /// Proof verifications of public clients ([`gate`]).
    verify_gate: gate::VerifyGate,
    /// Heavy reads of public clients ([`gate::ReadBudget`]).
    reads: gate::ReadBudget,
    /// The request limits enforced by the server ([`guard::Limits`]).
    limits: Arc<guard::Limits>,
    /// The block limit of `submit_block` ([`max_rpc_body`]), kept current by `get_info` and
    /// `get_block_template`.
    body_limit: Arc<AtomicU32>,
}

/// Epoch manifests kept by the RPC (one per epoch and branch; each is built once).
const MANIFEST_CACHE: usize = 8;

impl<C, V, P> std::fmt::Debug for Ctx<C, V, P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ctx").finish_non_exhaustive()
    }
}

impl<C, V, P> Ctx<C, V, P> {
    fn cached_manifest(&self, epoch: u64, last: &[u8; ID_BYTES]) -> Option<Value> {
        let c = self.manifests.lock().ok()?;
        c.iter()
            .find(|(e, id, _)| *e == epoch && id == last)
            .map(|x| x.2.clone())
    }

    fn cache_manifest(&self, epoch: u64, last: [u8; ID_BYTES], v: Value) {
        if let Ok(mut c) = self.manifests.lock() {
            c.retain(|(e, id, _)| !(*e == epoch && *id == last));
            c.push_back((epoch, last, v));
            while c.len() > MANIFEST_CACHE {
                c.pop_front();
            }
        }
    }

    /// The node, locked; a poisoned lock ends the process ([`crate::fatal`], audit M1).
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, NodeCore<C, V, P>>, ErrorObjectOwned> {
        Ok(crate::fatal::lock(&self.node))
    }
}

/// Verifies a proof a caller sent with `verify`, under the [`gate`] limits of its client (the
/// client key the public listeners attach to the request; none on a loopback bind). `None` if
/// the client must wait after an invalid proof (nothing was verified).
fn gated_verify<C, V, P>(
    ctx: &Ctx<C, V, P>,
    ext: &jsonrpsee::types::Extensions,
    verify: impl FnOnce() -> bool,
) -> Result<bool, ErrorObjectOwned> {
    let client = ext.get::<http::ClientKey>().copied();
    let permit = ctx
        .verify_gate
        .admit(client, std::time::Instant::now())
        .map_err(|wait| {
            err(
                -32005,
                format!(
                    "an earlier proof from this client was invalid: retry in {} s",
                    wait.as_secs().max(1)
                ),
            )
        })?;
    let ok = verify();
    drop(permit);
    ctx.verify_gate
        .verified(client, ok, std::time::Instant::now());
    Ok(ok)
}

/// The kind of client of a request ([`guard::Access`]; a request that did not come through a
/// listener, e.g. a direct call of the module, is local).
fn access(ext: &jsonrpsee::types::Extensions) -> guard::Access {
    ext.get::<guard::Access>()
        .copied()
        .unwrap_or(guard::Access::Trusted)
}

/// The read budget of a public client allows `Some(bytes)` now (`None`: a trusted client), or
/// the error to answer.
fn read_budget<C, V, P>(
    ctx: &Ctx<C, V, P>,
    ext: &jsonrpsee::types::Extensions,
) -> Result<Option<u64>, ErrorObjectOwned> {
    let client = ext.get::<http::ClientKey>().copied();
    ctx.reads
        .available(client, std::time::Instant::now())
        .map_err(|wait| {
            err(
                -32006,
                format!(
                    "this client's read budget is spent: retry in {} s",
                    wait.as_secs().max(1)
                ),
            )
        })
}

/// Charges `bytes` of a heavy-read answer to the client of `ext` ([`gate::ReadBudget`]).
fn charge_read<C, V, P>(ctx: &Ctx<C, V, P>, ext: &jsonrpsee::types::Extensions, bytes: usize) {
    let client = ext.get::<http::ClientKey>().copied();
    let bytes = u64::try_from(bytes).unwrap_or(u64::MAX);
    ctx.reads.charge(client, bytes, std::time::Instant::now());
}

/// True if the Dandelion++ stem pool holds `txid` or spends one of `nullifiers` (06 §6.3).
fn touches_stem_pool<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher>(
    n: &NodeCore<C, V, P>,
    txid: &[u8; ID_BYTES],
    nullifiers: &[kd_core::types::Digest],
) -> bool {
    let sp = n.stem_pool();
    sp.get(txid).is_some() || nullifiers.iter().any(|nf| sp.spends(nf))
}

fn err(code: i32, msg: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(code, msg.into(), None::<()>)
}

fn unhex(s: &str) -> Result<Vec<u8>, ErrorObjectOwned> {
    hex::decode(s).map_err(|_| err(-32602, "invalid hex"))
}

fn hex_n<const N: usize>(s: &str) -> Result<[u8; N], ErrorObjectOwned> {
    <[u8; N]>::try_from(unhex(s)?.as_slice())
        .map_err(|_| err(-32602, format!("expected {N} bytes")))
}

fn id32(s: &str) -> Result<[u8; 32], ErrorObjectOwned> {
    hex_n::<32>(s)
}

/// A 48-byte chain id (block id, txid; D340).
fn id48(s: &str) -> Result<[u8; ID_BYTES], ErrorObjectOwned> {
    hex_n::<ID_BYTES>(s)
}

/// A 52-byte payment destination (a wide digest, D338, D369).
fn pd_wide(s: &str) -> Result<[u8; WIDE_BYTES], ErrorObjectOwned> {
    hex_n::<WIDE_BYTES>(s)
}

/// Accept parameters either as a named object or as a one-element positional array.
fn obj<T: serde::de::DeserializeOwned>(
    p: jsonrpsee::types::Params<'_>,
) -> Result<T, ErrorObjectOwned> {
    if p.is_object() { p.parse() } else { p.one() }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[derive(Deserialize)]
struct TemplateParams {
    /// Required unless `miner_split` is given.
    #[serde(default)]
    miner_pd: Option<String>,
    #[serde(default)]
    extra_nonce: Option<String>,
    /// P2Pool template options (07 §7.8, D164).
    #[serde(default)]
    miner_split: Option<SplitParams>,
    #[serde(default)]
    coinbase_reserve: Option<u64>,
    #[serde(default)]
    max_txs: Option<u64>,
    #[serde(default)]
    min_tx_age: Option<u64>,
}

#[derive(Deserialize)]
struct SplitEntry {
    pd: String,
    /// Decimal.
    weight: String,
}

#[derive(Deserialize)]
struct SplitParams {
    entries: Vec<SplitEntry>,
    max_outputs: u32,
    seed: String,
}

/// Most entries of `miner_split` (`kd_split::MAX_ENTRIES`).
const MAX_SPLIT_ENTRIES: usize = kd_split::MAX_ENTRIES;
/// Largest `max_outputs` (with 4 × 128 payee outputs a coinbase stays within 1 024 outputs).
const MAX_SPLIT_OUTPUTS: u32 = 512;

fn template_options(p: &TemplateParams) -> Result<crate::node::TemplateOptions, ErrorObjectOwned> {
    let split = match &p.miner_split {
        None => None,
        Some(s) => {
            if s.entries.is_empty() || s.entries.len() > MAX_SPLIT_ENTRIES {
                return Err(err(-32602, "miner_split: entry count out of range"));
            }
            if s.max_outputs == 0 || s.max_outputs > MAX_SPLIT_OUTPUTS {
                return Err(err(-32602, "miner_split: max_outputs out of range"));
            }
            let mut entries = Vec::with_capacity(s.entries.len());
            for e in &s.entries {
                let pd = pd_wide(&e.pd)?;
                if !kd_core::wire::is_canonical(&pd) {
                    return Err(err(-32602, "miner_split: non-canonical pd"));
                }
                if e.weight.is_empty() || e.weight.len() > 78 {
                    return Err(err(-32602, "miner_split: bad weight"));
                }
                let weight = ruint::aliases::U256::from_str_radix(&e.weight, 10)
                    .map_err(|_| err(-32602, "miner_split: bad weight"))?;
                entries.push(kd_split::Entry { pd, weight });
            }
            if entries.windows(2).any(|w| w[0].pd >= w[1].pd) {
                return Err(err(-32602, "miner_split: entries not ascending by pd"));
            }
            Some(crate::node::MinerSplit {
                entries,
                max_outputs: s.max_outputs,
                seed: id32(&s.seed)?,
            })
        }
    };
    Ok(crate::node::TemplateOptions {
        split,
        coinbase_reserve: p.coinbase_reserve.unwrap_or(0),
        max_txs: p.max_txs.map(|n| usize::try_from(n).unwrap_or(usize::MAX)),
        min_tx_age: p.min_tx_age.unwrap_or(0),
    })
}

/// Transactions a `validate_block_template` caller may supply (06 §6.12.7: the most of one
/// `ShareTxs`).
pub const VALIDATE_MAX_TXS: usize = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateParams {
    header: String,
    coinbase: String,
    txids: Vec<String>,
    #[serde(default)]
    txs: Vec<TxWitnessParams>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TxWitnessParams {
    tx: String,
    witness: String,
}

/// `validate_block_template {header, coinbase, txids, txs?}` (07 §7.8, D184): a P2Pool share's
/// candidate block on the node's tip, every rule except the proof of work. The header rules
/// as `check_template_header`; the transactions from `txs` (for this check only: never
/// admitted or relayed) or the mempool (not the stem pool); the proofs of supplied
/// transactions verified without the node lock; `{valid, error, missing,
/// missing_epoch_proofs}` with `valid: null` while something is missing; -32013 (not judged)
/// if the parent is not the tip or the tip moved meanwhile.
fn validate_block_template<C, V, P>(
    ctx: &Ctx<C, V, P>,
    p: jsonrpsee::types::Params<'_>,
) -> Result<Value, ErrorObjectOwned>
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    let p: ValidateParams = obj(p)?;
    let header = Header::decode(&unhex(&p.header)?).map_err(|e| err(-32602, e.to_string()))?;
    let coinbase = {
        let b = unhex(&p.coinbase)?;
        let mut r = kd_core::wire::Reader::new(&b);
        let c = kd_core::types::Coinbase::read(&mut r).map_err(|e| err(-32602, e.to_string()))?;
        r.finish().map_err(|e| err(-32602, e.to_string()))?;
        c
    };
    if p.txs.len() > VALIDATE_MAX_TXS {
        return Err(err(
            -32602,
            format!("at most {VALIDATE_MAX_TXS} transactions"),
        ));
    }
    let txids: Vec<[u8; ID_BYTES]> = p.txids.iter().map(|t| id48(t)).collect::<Result<_, _>>()?;
    let mut supplied = Vec::with_capacity(p.txs.len());
    for t in &p.txs {
        let tx = Tx::decode(&unhex(&t.tx)?).map_err(|e| err(-32602, e.to_string()))?;
        let w = Witness::decode(&unhex(&t.witness)?).map_err(|e| err(-32602, e.to_string()))?;
        let id = kd_core::ids::txid(&tx);
        if !txids.contains(&id)
            || supplied
                .iter()
                .any(|(s, _): &(Tx, Witness)| kd_core::ids::txid(s) == id)
        {
            return Err(err(
                -32602,
                "a supplied transaction is not in txids, or repeated",
            ));
        }
        supplied.push((tx, w));
    }
    let not_tip = || err(-32013, "parent is not the node's tip: not judged");
    let (check, verifier) = {
        let mut n = ctx.lock()?;
        if txids.len() as u64 > n.max_block_txs() {
            return Err(err(-32602, "more txids than a block holds"));
        }
        if header.prev_id != n.state().tip().id {
            return Err(
                if n.header(&header.prev_id)
                    .map_err(|error| err(-32603, error.to_string()))?
                    .is_some()
                {
                    not_tip()
                } else {
                    err(-32010, "parent block unknown")
                },
            );
        }
        // The header rules (and the node's clock) exactly as `check_template_header`.
        match n.check_template_header(&header) {
            Ok(_) => {}
            Err(NodeError::Future) => {
                return Err(err(-32012, "timestamp ahead of the node's clock"));
            }
            Err(NodeError::Orphan) => return Err(err(-32010, "parent block unknown")),
            Err(NodeError::NoHeaderState) => {
                return Err(err(-32011, "header state of the parent not kept"));
            }
            Err(e @ (NodeError::BadHeader(_) | NodeError::Chain(_) | NodeError::Invalid(_))) => {
                return Ok(json!({
                    "valid": false,
                    "error": e.to_string(),
                    "missing": [],
                    "missing_epoch_proofs": [],
                }));
            }
            Err(e) => return Err(err(-32603, e.to_string())),
        }
        (
            n.gather_template_check(header, coinbase, &txids, supplied),
            n.verifier_handle(),
        )
    };
    let missing: Vec<String> = check.missing.iter().map(hex::encode).collect();
    if !check.missing.is_empty() || !check.missing_epoch_proofs.is_empty() {
        return Ok(json!({
            "valid": Value::Null,
            "error": Value::Null,
            "missing": missing,
            "missing_epoch_proofs": check.missing_epoch_proofs,
        }));
    }
    // Supplied proofs, without the node lock.
    let mut verified = Vec::with_capacity(check.to_verify.len());
    for (txid, statement, proof) in &check.to_verify {
        if !verifier.verify_tx(statement, proof) {
            return Ok(json!({
                "valid": false,
                "error": format!("proof of transaction {} does not verify", hex::encode(txid)),
                "missing": [],
                "missing_epoch_proofs": [],
            }));
        }
        verified.push((statement.clone(), proof.clone()));
    }
    let n = ctx.lock()?;
    match n.finish_template_check(&check, &verified) {
        None => Err(not_tip()),
        Some(r) => Ok(json!({
            "valid": r.is_ok(),
            "error": r.err().map(|e| e.to_string()),
            "missing": [],
            "missing_epoch_proofs": [],
        })),
    }
}

#[derive(Deserialize)]
struct HeaderParams {
    header: String,
}

#[derive(Deserialize)]
struct BlockParams {
    header: String,
    body: String,
    witnesses: String,
}

#[derive(Deserialize)]
struct BlocksParams {
    from: u64,
    count: u64,
    /// `false`: bodies without their epoch proofs (as a node that pruned them serves them).
    /// Default: `true` for trusted clients, `false` for public ones (D176).
    #[serde(default)]
    epoch_proofs: Option<bool>,
}

#[derive(Deserialize)]
struct IdParams {
    id: String,
}

#[derive(Deserialize)]
struct TxParams {
    tx: String,
    witness: String,
}

#[derive(Deserialize)]
struct HeightParams {
    height: u64,
}

#[derive(Deserialize)]
struct EpochParams {
    epoch: u64,
    /// Optional positional payee digest `Y` (hex, 48 bytes): the reply then carries the full
    /// chain statement (with the epoch's leaf count `n(E)`).
    #[serde(default)]
    y: Option<String>,
}

#[derive(Deserialize)]
struct ObjectParams {
    object: String,
}

/// Build the RPC module over a shared node (no event sink).
pub fn module<C, V, P>(
    node: Shared<C, V, P>,
) -> Result<RpcModule<Ctx<C, V, P>>, jsonrpsee::core::RegisterMethodError>
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    module_with_events(node, Arc::new(NoEvents))
}

/// Build the RPC module over a shared node, reporting changes to `events`.
pub fn module_with_events<C, V, P>(
    node: Shared<C, V, P>,
    events: Arc<dyn RpcEvents>,
) -> Result<RpcModule<Ctx<C, V, P>>, jsonrpsee::core::RegisterMethodError>
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    let body_limit = Arc::new(AtomicU32::new(u32::MAX));
    let limits = {
        let n = node
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::new(guard::Limits::new(
            n.state().params(),
            Arc::clone(&body_limit),
        ))
    };
    module_with_limit(node, events, body_limit, limits)
}

/// The methods of public clients: those of `full` in [`PUBLIC_METHODS`] (06 §6.8, D176), with
/// `full`'s context (caches, gates, budgets).
pub fn restricted<C>(
    full: &RpcModule<C>,
) -> Result<jsonrpsee::Methods, jsonrpsee::core::RegisterMethodError> {
    let mut m = jsonrpsee::Methods::new();
    for &name in PUBLIC_METHODS {
        if let Some(cb) = full.method(name) {
            m.verify_and_insert(name, cb.clone())?;
        }
    }
    Ok(m)
}

/// [`module_with_events`] whose `get_info` and `get_block_template` keep `body_limit` current.
fn module_with_limit<C, V, P>(
    node: Shared<C, V, P>,
    events: Arc<dyn RpcEvents>,
    body_limit: Arc<AtomicU32>,
    limits: Arc<guard::Limits>,
) -> Result<RpcModule<Ctx<C, V, P>>, jsonrpsee::core::RegisterMethodError>
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    let mut m = RpcModule::new(Ctx {
        node,
        events,
        manifests: Mutex::new(VecDeque::new()),
        manifest_build: Mutex::new(()),
        verify_gate: gate::VerifyGate::default(),
        reads: gate::ReadBudget::default(),
        limits,
        body_limit,
    });

    m.register_blocking_method("get_info", |_, ctx, ext| -> Result<Value, ErrorObjectOwned> {
        let peers = ctx.events.peer_counts();
        let peer_height = ctx.events.best_peer_height();
        let n = ctx.lock()?;
        let s = n.state();
        let proof_lag =
            (s.tip().height / s.params().epoch_len.max(1)).saturating_sub(s.epochs_proven());
        let tip = s.tip().height;
        let header_sync = n.header_sync().map(|h| h.best().1);
        let target = tip
            .max(header_sync.unwrap_or(0))
            .max(peer_height.flatten().unwrap_or(0));
        let syncing = header_sync.is_some() || n.needs_resync();
        let block_limit = refresh_body_limit(&ctx.body_limit, &*n);
        let caller_access = access(&ext);
        let max_body = match caller_access {
            guard::Access::Trusted => block_limit,
            guard::Access::Public(_) => ctx.limits.tx(),
        };
        let (history, replayed, invalid) = match n.history_status() {
            HistoryStatus::Complete => ("complete", None, None),
            HistoryStatus::Running { replayed, .. } => ("running", Some(replayed), None),
            HistoryStatus::Off { .. } => ("off", None, None),
            HistoryStatus::Failed { height } => ("failed", None, Some(height)),
        };
        Ok(json!({
            "height": s.tip().height,
            "tip": hex::encode(s.tip().id),
            "target": format!("{:#066x}", n.next_target()),
            "generated": s.generated().to_string(),
            "mempool": n.mempool().len(),
            "note_count": s.note_count(),
            "max_rpc_body": max_body,
            // Claimed epochs and the proof lag (tip's epoch minus epochs_proven, 05 §5.10);
            // nodes SHOULD warn when it exceeds 3 epochs.
            "epochs_proven": s.epochs_proven(),
            "proof_lag": proof_lag,
            "proof_lag_warning": proof_lag > 3,
            // Snapshot sync (05 §5.10, 06 §6.9).
            "base": n.base().map(|b| json!({"height": b.height, "id": hex::encode(b.id), "epoch": b.epoch})),
            "history": history,
            "history_replayed": replayed,
            "history_invalid": invalid,
            "state_only": n.is_state_only(),
            "resync": n.needs_resync(),
            // The best height the node knows of and whether it is there (as monerod's
            // `target_height` and `synchronized`; krado-lite mines only on a synchronized
            // node). Peers' heights are their own claims.
            "target_height": target,
            "synchronized": synchronized(tip, target, peer_height, syncing),
            // Fee-floor estimate for this listener's view; null: none (06 §6.3, D225).
            "min_accept_tier": min_accept_tier_for(&*n, caller_access),
            // Peers (null without a networking service). While `own_tx_relays` is 0 the
            // node holds its own transactions (Dandelion++ stem, 06 §6.3): nothing a wallet
            // submits here is broadcast until a stem relay connects.
            "inbound_peers": peers.map(|c| c.inbound),
            "outbound_peers": peers.map(|c| c.outbound),
            "own_tx_relays": peers.map(|c| c.own_tx_relays),
        }))
    })?;

    m.register_blocking_method(
        "get_fee_info",
        |_, ctx, ext| -> Result<Value, ErrorObjectOwned> {
            Ok(fee_info_for(&*ctx.lock()?, access(&ext)))
        },
    )?;

    m.register_method(
        "get_net_stats",
        |_, ctx, _| -> Result<Value, ErrorObjectOwned> {
            ctx.events
                .net_stats()
                .ok_or_else(|| err(-32004, "networking is not running"))
        },
    )?;

    m.register_blocking_method(
        "get_public_nodes",
        |p, ctx, ext| -> Result<Value, ErrorObjectOwned> {
            // `{limit}`, `[{limit}]`, `[limit]` or no parameters.
            let limit = if p.is_object() {
                p.parse::<LimitArg>()?.0
            } else {
                p.sequence().optional_next::<LimitArg>()?.and_then(|l| l.0)
            }
            .unwrap_or(PUBLIC_NODES_DEFAULT);
            if !(1..=PUBLIC_NODES_MAX).contains(&limit) {
                return Err(err(-32602, format!("limit must be 1..={PUBLIC_NODES_MAX}")));
            }
            let limit = usize::try_from(limit).unwrap_or(1);
            // Each listener hands out the endpoints of its own network zone only (06 §6.8,
            // D176, D177): the networking service samples that zone's table; the trusted RPC
            // sees both.
            let view = match access(&ext) {
                guard::Access::Trusted => crate::net::RpcView::Local,
                guard::Access::Public(zone) => crate::net::RpcView::Zone(zone),
            };
            let nodes = ctx
                .events
                .public_nodes(limit, view)
                .ok_or_else(|| err(-32004, "networking is not running"))?;
            Ok(json!({ "nodes": nodes }))
        },
    )?;

    m.register_blocking_method(
        "get_block_template",
        |p, ctx, _| -> Result<Value, ErrorObjectOwned> {
            let p: TemplateParams = obj(p)?;
            let opts = template_options(&p)?;
            let pd = match (&p.miner_pd, &opts.split) {
                (Some(s), _) => pd_wide(s)?,
                (None, Some(_)) => [0; WIDE_BYTES],
                (None, None) => return Err(err(-32602, "miner_pd or miner_split required")),
            };
            let extra = p
                .extra_nonce
                .as_deref()
                .map(unhex)
                .transpose()?
                .unwrap_or_default();
            let n = ctx.lock()?;
            // The block of this template must fit the request limit of its submission.
            refresh_body_limit(&ctx.body_limit, &*n);
            let (h, b, w) = n
                .block_template_with(pd, now_secs(), extra, &opts)
                .map_err(|e| err(-32000, e.to_string()))?;
            let miner_total: u64 = b
                .coinbase
                .outputs
                .iter()
                .skip(b.coinbase.n_payees())
                .map(|o| o.value)
                .sum();
            let txids: Vec<String> = b
                .txs
                .iter()
                .map(|t| hex::encode(kd_core::ids::txid(t)))
                .collect();
            Ok(json!({
                "miner_total": miner_total,
                "txids": txids,
                "height": h.height,
                "header": hex::encode(h.encode()),
                "body": hex::encode(b.encode()),
                "witnesses": hex::encode(kd_core::types::encode_witnesses(&w)),
                "target": format!("{:#066x}", n.next_target()),
                "seed": hex::encode(kd_pow::rx_key(&n.next_seed_id())),
            }))
        },
    )?;

    m.register_blocking_method(
        "check_template_header",
        |p, ctx, _| -> Result<Value, ErrorObjectOwned> {
            let p: HeaderParams = obj(p)?;
            let header =
                Header::decode(&unhex(&p.header)?).map_err(|e| err(-32602, e.to_string()))?;
            let mut n = ctx.lock()?;
            match n.check_template_header(&header) {
                Ok(c) => Ok(json!({
                    "miner_total": c.miner_total,
                    "claims": c.claims,
                    "d_main": c.d_main.to_string(),
                    "target": format!("{:#066x}", c.target),
                    "seed": hex::encode(c.seed),
                })),
                Err(NodeError::Orphan) => Err(err(-32010, "parent block unknown")),
                Err(NodeError::NoHeaderState) => {
                    Err(err(-32011, "header state of the parent not kept"))
                }
                // Ahead of this node's clock: not (yet) the sender's fault.
                Err(NodeError::Future) => Err(err(-32012, "timestamp ahead of the node's clock")),
                Err(
                    e @ (NodeError::BadHeader(_) | NodeError::Chain(_) | NodeError::Invalid(_)),
                ) => Err(err(-32001, e.to_string())),
                Err(e) => Err(err(-32603, e.to_string())),
            }
        },
    )?;

    m.register_blocking_method(
        "validate_block_template",
        |p, ctx, _| -> Result<Value, ErrorObjectOwned> { validate_block_template(&ctx, p) },
    )?;

    m.register_blocking_method(
        "submit_block",
        |p, ctx, _| -> Result<Value, ErrorObjectOwned> {
            let p: BlockParams = obj(p)?;
            let header =
                Header::decode(&unhex(&p.header)?).map_err(|e| err(-32602, e.to_string()))?;
            let body =
                BlockBody::decode(&unhex(&p.body)?).map_err(|e| err(-32602, e.to_string()))?;
            let witnesses = decode_witnesses(&unhex(&p.witnesses)?, body.txs.len())
                .map_err(|e| err(-32602, e.to_string()))?;
            // Proof of work first, without the node lock (a public client must not be able to
            // hold block processing with RandomX hashes of garbage headers). The job is the one
            // `submit_block` checks again; any other error is left to `submit_block`.
            let (jobs, pow) = {
                let mut n = ctx.lock()?;
                (
                    n.header_jobs(&[], std::slice::from_ref(&header)),
                    n.pow_handle(),
                )
            };
            if let Ok(jobs) = jobs
                && let Some(j) = jobs.first()
            {
                match j.check(&*pow) {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(err(
                            -32001,
                            NodeError::BadHeader("insufficient proof of work").to_string(),
                        ));
                    }
                    // A local failure (audit consensus M1): the block is not judged.
                    Err(e) => return Err(err(-32603, e.to_string())),
                }
            }
            let mut n = ctx.lock()?;
            let r = n.submit_block(header, body, witnesses);
            drop(n);
            match r {
                Ok(SubmitOutcome::SideBranch) => Ok(json!({"outcome": "side-branch"})),
                Ok(SubmitOutcome::NewTip { disconnected }) => {
                    ctx.events.block_submitted();
                    Ok(json!({"outcome": "new-tip", "disconnected": disconnected}))
                }
                Err(e) => Err(err(-32001, e.to_string())),
            }
        },
    )?;

    m.register_blocking_method("get_blocks", |p, ctx, ext| -> Result<Value, ErrorObjectOwned> {
        let p: BlocksParams = obj(p)?;
        let count = p.count.min(500);
        let public = matches!(access(&ext), guard::Access::Public(_));
        let epoch_proofs = p.epoch_proofs.unwrap_or(!public);
        // Public clients: at most PUBLIC_BLOCKS_BYTES of hex per answer and within their read
        // budget, at least one block (06 §6.8, D176).
        let max_hex = read_budget(&ctx, &ext)?.map(|b| b.min(PUBLIC_BLOCKS_BYTES));
        let unavailable = |e: kd_storage::StoreError| err(-32603, e.to_string());
        // Raw bytes under the lock, hex outside it.
        let mut raw = Vec::new();
        {
            let n = ctx.lock()?;
            let r = n.store().read().map_err(unavailable)?;
            let mut hex_bytes: u64 = 0;
            for h in p.from..p.from.saturating_add(count) {
                let Some(id) = r.main_at(h).map_err(unavailable)? else { break };
                let header = r
                    .header(&id)
                    .map_err(unavailable)?
                    .ok_or_else(|| err(-32603, format!("stored header of block {h} missing")))?;
                // Below a snapshot base the body may not be held (yet): the list stops there.
                let Some(mut body) = r.block_data(&id).map_err(unavailable)? else { break };
                if !epoch_proofs {
                    // Light wallets need no epoch proofs (≈ 1.5 MB per claiming block): the body
                    // as a node that pruned them serves it (n_ep = 0, 06 §6.7).
                    let mut b = BlockBody::decode(&body).map_err(|e| err(-32603, e.to_string()))?;
                    if !b.epoch_proofs.is_empty() {
                        b.epoch_proofs.clear();
                        body = b.encode();
                    }
                }
                let size = u64::try_from(header.len().saturating_add(body.len()))
                    .unwrap_or(u64::MAX)
                    .saturating_mul(2);
                if max_hex.is_some_and(|m| !raw.is_empty() && hex_bytes.saturating_add(size) > m) {
                    break;
                }
                hex_bytes = hex_bytes.saturating_add(size);
                // `verified: false`: at or below the base and not checked by the HISTORY
                // replay yet (05 §5.10, D73); wallets check the body roots and σ themselves (07
                // §7.1).
                let verified = n.is_verified(&id);
                // σ_h (188 B, 05 §5.3): wallets check it against the header's state_root.
                let state = r.sigma(h).map_err(unavailable)?;
                raw.push((h, id, header, body, verified, state));
            }
        }
        let mut bytes = 0usize;
        let out: Vec<Value> = raw
            .into_iter()
            .map(|(h, id, header, body, verified, state)| {
                bytes = bytes.saturating_add(2 * (header.len() + body.len()));
                json!({"height": h, "id": hex::encode(id), "header": hex::encode(header), "body": hex::encode(body), "verified": verified, "state": state.map(hex::encode)})
            })
            .collect();
        charge_read(&ctx, &ext, bytes);
        Ok(Value::Array(out))
    })?;

    m.register_blocking_method(
        "get_witnesses",
        |p, ctx, _| -> Result<Value, ErrorObjectOwned> {
            let p: IdParams = obj(p)?;
            let id = id48(&p.id)?;
            let n = ctx.lock()?;
            let r = n.store().read().map_err(|e| err(-32603, e.to_string()))?;
            match r.witnesses(&id).map_err(|e| err(-32603, e.to_string()))? {
                Some(w) => Ok(json!({"witnesses": hex::encode(w)})),
                None => Err(err(-32004, "witnesses not available (unknown or pruned)")),
            }
        },
    )?;

    m.register_blocking_method(
        "send_raw_transaction",
        |p, ctx, ext| -> Result<Value, ErrorObjectOwned> {
            let p: TxParams = obj(p)?;
            let (tx_bytes, w_bytes) = (unhex(&p.tx)?, unhex(&p.witness)?);
            let tx = Tx::decode(&tx_bytes).map_err(|e| err(-32602, e.to_string()))?;
            let w = Witness::decode(&w_bytes).map_err(|e| err(-32602, e.to_string()))?;
            let nullifiers = tx.nullifiers.clone();
            let stem = ctx.events.own_txs_use_stem_pool();
            let now = now_secs();
            // Cheap checks under the lock, the proof without it, admission under it again.
            // Nothing before the proof depends on the stem pool (06 §6.3, D176): a holder of a
            // stem transaction answers a copy, or a conflicting one, as a node without it.
            let prepared = ctx
                .lock()?
                .prepare_rpc_tx(tx, w, now, stem)
                .map_err(|e| err(-32002, e.to_string()))?;
            let verifier = ctx.lock()?.verifier_handle();
            if !gated_verify(&ctx, &ext, || prepared.verify(&*verifier))? {
                return Err(err(
                    -32002,
                    NodeError::TxRejected("invalid proof").to_string(),
                ));
            }
            let txid = prepared.txid();
            {
                let mut n = ctx.lock()?;
                if touches_stem_pool(&n, &txid, &nullifiers) {
                    // Valid, and the stem pool holds it or a transaction it conflicts with: the
                    // answer of an accepted unknown transaction, without admitting it again
                    // (the stem pool keeps what it holds until it is fluffed).
                    return Ok(json!({"txid": hex::encode(txid)}));
                }
                n.commit_tx(prepared, now)
                    .map_err(|e| err(-32002, e.to_string()))?;
                // Kept across restarts only for the node's trusted clients (audit L7/L9, D176):
                // a restricted listener's clients' transactions are not this node's own (their
                // wallets broadcast them again). Decoding accepted only canonical encodings, so
                // these are the transaction's.
                if access(&ext) == guard::Access::Trusted
                    && let Err(e) = n.remember_own_tx(&txid, &tx_bytes, &w_bytes)
                {
                    tracing::warn!("keeping an own transaction: {e}");
                }
            }
            ctx.events.tx_submitted(txid);
            Ok(json!({"txid": hex::encode(txid)}))
        },
    )?;

    m.register_blocking_method(
        "get_mempool",
        |_, ctx, ext| -> Result<Value, ErrorObjectOwned> {
            read_budget(&ctx, &ext)?;
            let txs: Vec<Vec<u8>> = {
                let n = ctx.lock()?;
                n.mempool()
                    .select(u64::MAX)
                    .into_iter()
                    .map(|e| e.tx.encode())
                    .collect()
            };
            charge_read(&ctx, &ext, txs.iter().map(|t| 2 * t.len()).sum());
            Ok(Value::Array(
                txs.into_iter()
                    .map(|t| Value::String(hex::encode(t)))
                    .collect(),
            ))
        },
    )?;

    m.register_blocking_method(
        "get_f_min",
        |p, ctx, _| -> Result<Value, ErrorObjectOwned> {
            let p: HeightParams = obj(p)?;
            let n = ctx.lock()?;
            match n.state().f_min_at(p.height) {
                Some(f) => Ok(json!({"height": p.height, "f_min": f.to_string()})),
                None => Err(err(-32004, "height outside the anchor window")),
            }
        },
    )?;

    m.register_blocking_method(
        "submit_epoch_proof",
        |p, ctx, ext| -> Result<Value, ErrorObjectOwned> {
            let p: ObjectParams = obj(p)?;
            let bytes = unhex(&p.object)?;
            let mut r = kd_core::wire::Reader::new(&bytes);
            let e =
                kd_core::types::EpochProof::read(&mut r).map_err(|e| err(-32602, e.to_string()))?;
            r.finish().map_err(|e| err(-32602, e.to_string()))?;
            let epoch = e.epoch;
            let prepared = ctx
                .lock()?
                .prepare_epoch_proof(e)
                .map_err(|e| err(-32003, e.to_string()))?;
            let verifier = ctx.lock()?.verifier_handle();
            if !gated_verify(&ctx, &ext, || prepared.verify(&*verifier))? {
                return Err(err(
                    -32003,
                    NodeError::EpochRejected("invalid epoch proof").to_string(),
                ));
            }
            ctx.lock()?
                .commit_epoch_proof(prepared)
                .map_err(|e| err(-32003, e.to_string()))?;
            ctx.events.epoch_proof_submitted(epoch);
            Ok(json!({"accepted": true}))
        },
    )?;

    m.register_blocking_method(
        "get_epoch_info",
        |p, ctx, _| -> Result<Value, ErrorObjectOwned> {
            let p: EpochParams = obj(p)?;
            let n = ctx.lock()?;
            let s = n.state();
            let len = s.params().epoch_len;
            let first = p
                .epoch
                .checked_mul(len)
                .ok_or_else(|| err(-32602, "epoch out of range"))?;
            let last = first.saturating_add(len - 1);
            let tip = s.tip().height;
            // A proof is includable in the next block once the epoch is `epoch_min_depth` deep
            // (05 §5.10); claims are in epoch order.
            let deep = last.saturating_add(s.params().epoch_min_depth) <= tip.saturating_add(1);
            let claimed = s.is_proven(p.epoch);
            let commitment = s.econ().epoch_commitment(p.epoch);
            let n_leaves = s.leaf_count(p.epoch);
            let vk = kd_consensus::params::VK_C;
            let statement = match (&p.y, commitment, n_leaves) {
                (Some(y), Some(_), Some(n_leaves)) => {
                    let y: [u8; 52] = hex::decode(y)
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or_else(|| err(-32602, "y: expected 52 bytes of hex"))?;
                    s.econ()
                        .chain_statement(p.epoch, y, n_leaves)
                        .map(|st| hex::encode(st.encode()))
                }
                _ => None,
            };
            Ok(json!({
                "epoch": p.epoch,
                "first_height": first,
                "last_height": last,
                "tip": tip,
                "claimed": claimed,
                "proven": claimed,
                "epochs_proven": s.epochs_proven(),
                "complete": commitment.is_some(),
                "pending": n.pending_epoch_proof(p.epoch).is_some(),
                "eligible": deep && !claimed && commitment.is_some(),
                "agg": s.agg(p.epoch).to_string(),
                "f_min": s.next_f_min().to_string(),
                "state_root": commitment.map(|c| hex::encode(c.0)),
                "accumulator": commitment.map(|c| hex::encode(c.1)),
                "n_leaves": n_leaves,
                "vk": hex::encode(vk),
                "chain_statement": statement,
                "pruned": n.is_epoch_pruned(p.epoch),
            }))
        },
    )?;

    m.register_blocking_method(
        "get_pending_epoch_proof",
        |p, ctx, _| -> Result<Value, ErrorObjectOwned> {
            let p: EpochParams = obj(p)?;
            let n = ctx.lock()?;
            Ok(json!({
                "epoch": p.epoch,
                "proof": n.pending_epoch_proof(p.epoch).map(|e| hex::encode(e.encode())),
            }))
        },
    )?;

    m.register_blocking_method(
        "get_epoch_manifest",
        |p, ctx, _| -> Result<Value, ErrorObjectOwned> {
            let epoch = obj::<EpochArg>(p)?.0;
            let unavailable = |e: NodeError| err(-32603, e.to_string());
            let cached = || -> Result<Option<Value>, ErrorObjectOwned> {
                let n = ctx.lock()?;
                Ok(match n.manifest_last_id(epoch).map_err(unavailable)? {
                    None => Some(Value::Null),
                    Some(last) => ctx.cached_manifest(epoch, &last),
                })
            };
            if let Some(v) = cached()? {
                return Ok(v);
            }
            // One build at a time (06 §6.8): requests that missed the cache wait here and then
            // find the manifest cached, instead of each walking the chain under the node lock;
            // builds of different epochs are serialised, so the node lock is free between them.
            let _build = ctx
                .manifest_build
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let input = {
                let n = ctx.lock()?;
                let Some(last) = n.manifest_last_id(epoch).map_err(unavailable)? else {
                    return Ok(Value::Null);
                };
                if let Some(v) = ctx.cached_manifest(epoch, &last) {
                    return Ok(v);
                }
                match n.manifest_input(epoch).map_err(unavailable)? {
                    Some(i) => i,
                    None => return Ok(Value::Null),
                }
            };
            // The replay runs without the node lock.
            let last = input.last_id;
            let m = input
                .build()
                .map_err(|e| err(-32603, format!("manifest of epoch {epoch}: {e}")))?;
            let v = m.to_json();
            ctx.cache_manifest(epoch, last, v.clone());
            Ok(v)
        },
    )?;

    m.register_blocking_method("get_block_statements", |p, ctx, _| -> Result<Value, ErrorObjectOwned> {
        let p: IdParams = obj(p)?;
        let id = id48(&p.id)?;
        let n = ctx.lock()?;
        let st = n.block_statements(&id).map_err(|e| err(-32603, e.to_string()))?;
        Ok(json!({"statements": hex::encode(kd_core::statement::TxStatement::encode_list(&st))}))
    })?;

    Ok(m)
}

/// Start the RPC server on `addr` (use `127.0.0.1:0` for an ephemeral port).
pub async fn serve<C, V, P>(
    addr: SocketAddr,
    node: Shared<C, V, P>,
) -> std::io::Result<(SocketAddr, ServerHandle)>
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    serve_with_events(addr, node, Arc::new(NoEvents)).await
}

/// Start the RPC server on `addr`, reporting changes to `events`.
pub async fn serve_with_events<C, V, P>(
    addr: SocketAddr,
    node: Shared<C, V, P>,
    events: Arc<dyn RpcEvents>,
) -> std::io::Result<(SocketAddr, ServerHandle)>
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    serve_with_access(addr, node, events, &[]).await
}

/// `Host` header values accepted from browsers' point of view: the loopback names, plus
/// `extra` (e.g. an onion name that forwards to a loopback RPC). `None` (no filter) for a
/// non-loopback bind, whose clients reach it directly anyway; plain HTTP from the node's host to
/// a trusted bind beyond loopback still gets [`local_hosts`].
pub fn allowed_hosts(bind: &SocketAddr, extra: &[String]) -> Option<Vec<String>> {
    if !bind.ip().is_loopback() {
        return None;
    }
    Some(local_hosts(extra))
}

/// The loopback names (any port), plus `extra` (a bare name or bracketed IPv6 literal matches
/// any port): the `Host` values accepted by loopback listeners and from the node's host (DNS rebinding,
/// 06 §6.8).
pub fn local_hosts(extra: &[String]) -> Vec<String> {
    let mut hosts: Vec<String> = ["localhost:*", "127.0.0.1:*", "[::1]:*"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    hosts.extend(extra.iter().map(|h| {
        if h.ends_with(']') || !h.contains(':') {
            format!("{h}:*")
        } else {
            h.clone()
        }
    }));
    hosts
}

/// Start the RPC server on `addr`, reporting changes to `events`, accepting `Host` headers
/// [`allowed_hosts`]`(addr, extra_hosts)`; a non-loopback `addr` is a restricted listener with
/// the limits of [`http::PublicLimits::default`]. See [`serve_with_options`].
pub async fn serve_with_access<C, V, P>(
    addr: SocketAddr,
    node: Shared<C, V, P>,
    events: Arc<dyn RpcEvents>,
    extra_hosts: &[String],
) -> std::io::Result<(SocketAddr, ServerHandle)>
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    let opts = RpcOptions {
        extra_hosts,
        public: (!addr.ip().is_loopback()).then(http::PublicLimits::default),
        tor_circuits: false,
        tls: None,
    };
    serve_with_options(addr, node, events, opts).await
}

/// Start the RPC listener of an onion service on the loopback address `addr` (06 §6.8, D137):
/// the local Tor daemon forwards the service's connections there and exports their circuit
/// ids (`HiddenServiceExportCircuitID haproxy`); every client is a public client (the
/// restricted method set of D176) with the limits of a restricted listener
/// ([`http::PublicLimits::default`]) per Tor circuit. `Host` headers as on a loopback bind
/// ([`allowed_hosts`]`(addr, extra_hosts)`, e.g. the service's onion name). A non-loopback
/// `addr` is refused: anyone who reached it could claim any circuit. After Tor's header every
/// connection is TLS with `tls`, the node's onion key (06 §6.11).
pub async fn serve_onion<C, V, P>(
    addr: SocketAddr,
    node: Shared<C, V, P>,
    events: Arc<dyn RpcEvents>,
    extra_hosts: &[String],
    tls: Arc<tokio_rustls::rustls::ServerConfig>,
) -> std::io::Result<(SocketAddr, ServerHandle)>
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    let opts = RpcOptions {
        extra_hosts,
        public: Some(http::PublicLimits::default()),
        tor_circuits: true,
        tls: Some(tls),
    };
    serve_with_options(addr, node, events, opts).await
}

/// Options of [`serve_with_options`].
#[derive(Clone, Debug, Default)]
pub struct RpcOptions<'a> {
    /// Extra `Host` header values accepted by a trusted listener from the node's host, by a
    /// loopback restricted listener and by the onion listener ([`local_hosts`]).
    pub extra_hosts: &'a [String],
    /// `Some`: a **restricted** listener (06 §6.8, D176; `--rpc-restricted-bind`) with these
    /// limits: every client is a public client, whatever its address. `None`: a **trusted**
    /// listener (every method, no per-client limits; beyond loopback, `--confirm-external-bind`,
    /// TLS and the transport limits of [`http::PublicLimits::default`] for remote clients),
    /// unless [`RpcOptions::tor_circuits`].
    pub public: Option<http::PublicLimits>,
    /// The listener of an onion service (D137): every connection starts with Tor's PROXY
    /// header, every client is public, and the limits of [`RpcOptions::public`] (the defaults
    /// if `None`) apply per Tor circuit ([`http::spawn_onion`]). Needs a loopback address and
    /// [`RpcOptions::tls`].
    pub tor_circuits: bool,
    /// The TLS server configuration of a listener beyond loopback (06 §6.11; the node's
    /// clearnet or onion key). Without it a listener serves only plain HTTP from loopback
    /// sources; it is required with [`RpcOptions::tor_circuits`].
    pub tls: Option<Arc<tokio_rustls::rustls::ServerConfig>>,
}

/// The HTTP middleware of one service: no `Origin`, the `Host` filter, then the request
/// guard ([`guard::GuardLayer`]).
type Middleware = tower::layer::util::Stack<
    guard::GuardLayer,
    tower::layer::util::Stack<
        HostFilterLayer,
        tower::layer::util::Stack<NoOriginLayer, tower::layer::util::Identity>,
    >,
>;

fn middleware(
    hosts: Option<Vec<String>>,
    guard: guard::GuardLayer,
) -> std::io::Result<tower::ServiceBuilder<Middleware>> {
    let hosts = match hosts {
        Some(h) => HostFilterLayer::new(h).map_err(std::io::Error::other)?,
        None => HostFilterLayer::disable(),
    };
    Ok(tower::ServiceBuilder::new()
        .layer(NoOriginLayer)
        .layer(hosts)
        .layer(guard))
}

/// Start the RPC server on `addr`, reporting changes to `events`.
///
/// Browsers must not be able to use the RPC (it has no authentication): it serves HTTP/1.1
/// only (no WebSocket, no HTTP/2), refuses requests carrying an `Origin` header (sent by
/// browsers on cross-origin requests) and, on loopback listeners, the onion listener and for
/// plain HTTP to a trusted listener beyond loopback,
/// `Host` headers other than [`local_hosts`] (DNS rebinding); requests in progress and batches
/// are limited ([`MAX_RPC_CONNECTIONS`] per client kind, [`MAX_RPC_BATCH`]). Request bodies
/// are read and checked by [`guard::GuardLayer`] (per-method limits; `submit_block`'s is
/// [`max_rpc_body`] at the current short-term median, recomputed every [`RPC_LIMIT_REFRESH`]
/// and by `get_info` and `get_block_template`); responses are limited to [`max_rpc_response`]
/// at the long-term median when the server starts. With [`RpcOptions::public`] the server
/// also applies [`http::PublicLimits`] to public clients, per Tor circuit with
/// [`RpcOptions::tor_circuits`], and serves them [`PUBLIC_METHODS`] only (D176).
pub async fn serve_with_options<C, V, P>(
    addr: SocketAddr,
    node: Shared<C, V, P>,
    events: Arc<dyn RpcEvents>,
    opts: RpcOptions<'_>,
) -> std::io::Result<(SocketAddr, ServerHandle)>
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    if opts.tor_circuits && !addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the onion-service RPC listener must be a loopback address",
        ));
    }
    if opts.tor_circuits && opts.tls.is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "the onion-service RPC listener needs its TLS key",
        ));
    }
    let public = opts
        .public
        .or_else(|| opts.tor_circuits.then(http::PublicLimits::default));
    let (request_limit, response_limit, limits_of) = {
        let n = crate::fatal::lock(&node);
        let s = n.state();
        let (m_l, m_s) = s.medians();
        (
            max_rpc_body(s.params(), m_s),
            max_rpc_response(s.params(), m_l),
            s.params().clone(),
        )
    };
    let body_limit = Arc::new(AtomicU32::new(request_limit));
    let limits = Arc::new(guard::Limits::new(&limits_of, Arc::clone(&body_limit)));
    // jsonrpsee's own request limit is fixed when the server is built: the transport's
    // maximum here, the limits are enforced by the guard.
    let cfg = ServerConfig::builder()
        .http_only()
        .max_connections(MAX_RPC_CONNECTIONS)
        .set_batch_request_config(BatchRequestConfig::Limit(MAX_RPC_BATCH))
        .max_request_body_size(u32::MAX)
        .max_response_body_size(response_limit)
        .build();
    let full = module_with_limit(
        Arc::clone(&node),
        events,
        Arc::clone(&body_limit),
        Arc::clone(&limits),
    )
    .map_err(std::io::Error::other)?;
    spawn_limit_refresh(Arc::downgrade(&node), Arc::downgrade(&body_limit));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let local = listener.local_addr()?;
    let (stop, handle) = stop_channel();
    // Each listener serves one kind of client (D176, as monerod's restricted RPC port): a
    // trusted listener every method, a restricted one (and the onion listener) the restricted
    // module, whatever the client's address.
    let service = |mw: tower::ServiceBuilder<Middleware>, module: jsonrpsee::Methods| {
        Server::builder()
            .set_config(cfg.clone())
            .set_http_middleware(mw)
            .to_service_builder()
            .build(module, stop.clone())
    };
    let local_hosts = local_hosts(opts.extra_hosts);
    match public {
        // The trusted RPC on a loopback bind: plain HTTP, every method.
        None if addr.ip().is_loopback() && opts.tls.is_none() => {
            let mw = middleware(
                Some(local_hosts),
                guard::GuardLayer::new(limits, guard::Access::Trusted, None),
            )?;
            http::spawn_trusted(listener, service(mw, full.into()), stop.clone());
        }
        // The trusted RPC beyond loopback (`--confirm-external-bind`): every method for every
        // client; TLS beyond the node's host, plain HTTP from it with the loopback `Host`
        // filter (DNS rebinding of a browser on the node's host, L8).
        None => {
            let l = http::PublicLimits::default();
            let pace = Some(http::BodyPace {
                grace: l.body_grace,
                min_rate: l.body_min_rate,
            });
            let plain_mw = middleware(
                Some(local_hosts),
                guard::GuardLayer::new(Arc::clone(&limits), guard::Access::Trusted, None),
            )?;
            let tls_mw = middleware(
                None,
                guard::GuardLayer::new(limits, guard::Access::Trusted, pace),
            )?;
            let module: jsonrpsee::Methods = full.into();
            let svcs = http::Services {
                plain: Some(service(plain_mw, module.clone())),
                tls: service(tls_mw, module),
            };
            http::spawn_trusted_external(listener, svcs, stop.clone(), l, opts.tls);
        }
        Some(l) => {
            let pace = Some(http::BodyPace {
                grace: l.body_grace,
                min_rate: l.body_min_rate,
            });
            let zone = if opts.tor_circuits {
                guard::Zone::Tor
            } else {
                guard::Zone::Clearnet
            };
            let public_mw = middleware(
                allowed_hosts(&addr, opts.extra_hosts),
                guard::GuardLayer::new(limits, guard::Access::Public(zone), pace),
            )?;
            let public_svc = service(public_mw, restricted(&full).map_err(std::io::Error::other)?);
            match (opts.tor_circuits, opts.tls) {
                (true, Some(tls)) => {
                    http::spawn_onion(listener, public_svc, stop.clone(), l, tls);
                }
                (_, tls) => http::spawn_restricted(listener, public_svc, stop.clone(), l, tls),
            }
        }
    }
    Ok((local, handle))
}

/// Recompute the request body limit from the node's medians every [`RPC_LIMIT_REFRESH`] while
/// both the node and the server (which holds the limit) exist. Skips a tick while the node is
/// busy (never blocks a runtime worker on the node lock).
fn spawn_limit_refresh<C, V, P>(node: Weak<Mutex<NodeCore<C, V, P>>>, limit: Weak<AtomicU32>)
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(RPC_LIMIT_REFRESH);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let (Some(node), Some(limit)) = (node.upgrade(), limit.upgrade()) else {
                break;
            };
            if let Ok(n) = node.try_lock() {
                refresh_body_limit(&limit, &*n);
            }
        }
    });
}

/// HTTP middleware refusing every request that carries an `Origin` header: browsers send one
/// on cross-origin requests (and on WebSocket upgrades); RPC clients do not.
#[derive(Clone, Copy, Debug)]
pub struct NoOriginLayer;

impl<S> tower::Layer<S> for NoOriginLayer {
    type Service = NoOrigin<S>;

    fn layer(&self, inner: S) -> Self::Service {
        NoOrigin(inner)
    }
}

/// See [`NoOriginLayer`].
#[derive(Clone, Debug)]
pub struct NoOrigin<S>(S);

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl<S, B> tower::Service<HttpRequest<B>> for NoOrigin<S>
where
    S: tower::Service<HttpRequest<B>, Response = HttpResponse>,
    S::Error: Into<BoxError> + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.0.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, req: HttpRequest<B>) -> Self::Future {
        if req.headers().contains_key("origin") {
            return Box::pin(async { Ok(jsonrpsee::server::http::response::denied()) });
        }
        let fut = self.0.call(req);
        Box::pin(async move { fut.await.map_err(Into::into) })
    }
}
