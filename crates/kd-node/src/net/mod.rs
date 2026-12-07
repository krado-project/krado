//! Node networking service (spec 06, docs/m6-brief.md), on `tokio` over [`kd_p2p`].
//!
//! # Structure
//!
//! - A single **manager** task ([`manager`]) owns all networking state: the peer table, the
//!   address book ([`addrbook`]), bans, header-first sync and block download ([`sync`]),
//!   compact-block reconstruction ([`relay`]), transaction and epoch-proof relay and
//!   Dandelion++. It receives events from the peer tasks and commands from the
//!   [`NetHandle`].
//! - One task per **peer** ([`peer`]) performs the `Hello` handshake, reads frames, answers
//!   data requests (headers, block data, witnesses, transactions, epoch proofs, snapshot
//!   data, `Ping`) directly from the node, and forwards everything else to the manager.
//!   Its writer drains a byte-budgeted outgoing queue and sends `Ping`s; a peer that does
//!   not answer, or stays idle, is disconnected.
//!
//! The node is shared as `Arc<Mutex<_>>`; every access runs inside `spawn_blocking`
//! ([`util::with_node`]), so the lock is never held across an `.await`. Proofs and the
//! proof of work of header chains are verified **without** the lock: the node prepares the
//! cheap checks under the lock, the expensive part runs on a blocking thread under a global
//! semaphore (one permit per CPU, at most two verifications in flight per peer), and the
//! result is committed under the lock again.
//!
//! # Downloading each witness once
//!
//! A transaction's witness (its proof, ~260 KB) is the bulk of all traffic, so the node avoids
//! downloading one it already holds (spec 06 §6.3, §6.4): compact blocks are completed from
//! the mempool, and fully downloaded blocks (header-first sync) take the witnesses of mempool
//! and main-chain transactions by `txid` and fetch only the missing ones ([`sync`]); the stem pool is used
//! the same way, but only for blocks from a peer that already knows we hold the transaction
//! (the one that sent it to us on the stem, or the stem relay we sent it to) — towards
//! anyone else a stem transaction must look unknown. Announcements of transactions that are
//! mined, being verified, or in our stem pool and announced by such a peer are not
//! requested.
//!
//! # Snapshot sync
//!
//! A node that is far behind (some block above its tip may have pruned witnesses on honest
//! nodes) syncs from a chain proof and a state snapshot (05 §5.10, 06 §6.9, [`snapsync`]):
//! the header chain with every header rule, the latest chain proof verified against it, the
//! snapshot manifest and the nullifier chunks from `SNAPSHOT` peers, each verified on arrival,
//! then the blocks after the snapshot's boundary with their witnesses as usual. A node that
//! synced this way downloads and replays the permanent bodies below its base from `HISTORY`
//! peers in the background (unless it runs `--state-only`). Every node serves chain proofs and
//! the snapshots of its last claimed boundaries ([`peer`]).
//!
//! # Resource bounds and misbehaviour
//!
//! Every buffer that a peer can fill is bounded (spec 06 §6.8): headers are checked
//! (linkage, timestamps, ASERT target, proof of work) before they are queued, and bodies
//! are downloaded only for branches with more cumulative work than the best chain;
//! compact blocks are checked before anything is allocated for them; partial blocks,
//! buffered witnesses and the incoming and outgoing queues are budgeted in bytes; data
//! requests are rate-limited.
//!
//! Peers accumulate a decaying ban score ([`ban`]); at [`NetConfig::ban_threshold`] the peer
//! is disconnected and its address prefix (IPv4 /32, IPv6 /64 by default, or the host for
//! proxied peers; inbound onion connections by Tor circuit or by connection, D137) is banned for
//! [`NetConfig::ban_duration`]. Inbound connections are limited per address and per network
//! prefix; when the inbound slots are full, the least useful inbound peer is evicted.
//!
//! # Tor
//!
//! With [`NetConfig::tor_proxy`], onion peers are reached through the SOCKS5 proxy. Each zone
//! has its own outbound limit (06 §6.8, D197, as Monero's network zones): up to
//! [`NetConfig::max_tor_outbound`] connections to onion peers and up to
//! [`NetConfig::max_outbound`] to clearnet peers (directly, or through Tor exits for a
//! [`NetConfig::tor_only`] node), so that neither zone's addresses can take the other's slots.
//! Configured clearnet peers are also reached through the proxy. With
//! [`NetConfig::tx_proxy_only`], the node's own transactions are sent **only** over Tor
//! connections (spec 06 §6.3), both in the stem phase and when their embargo expires; without
//! one they are held. Relayed transactions still use every connection.
//! [`NetConfig::onion_listen`] accepts connections from the local Tor daemon (our onion
//! service); they are treated as Tor connections. With [`NetConfig::onion_circuit_ids`] each
//! starts with Tor's PROXY header (`HiddenServiceExportCircuitID haproxy`), and connections,
//! pending handshakes and bans are counted per Tor circuit (06 §6.8, D137). Tor is the only anonymity network (I2P was
//! removed by D139).
//!
//! Onion addresses are gossiped over Tor only (06 §6.8, D140): on connections to or from an
//! onion service the node sends its own [`NetConfig::onion_address`] in `Hello` and first in
//! its `Peers` reply, accepts and relays learned onion addresses, and ignores them on every
//! other connection. A learned onion address is relayed only after a connection to it
//! completed the handshake (within three days); feeler connections
//! ([`NetConfig::feeler_interval`]) verify new ones.
//!
//! # Public RPC endpoints
//!
//! With [`NetConfig::public_rpc`] the node advertises the endpoint of its public JSON-RPC to
//! its peers (`PUBLIC_RPC` and `RpcEndpoint`, only over connections of the endpoint's own
//! network), and every node relays the endpoints it learned (`PublicNodes` after `Peers`) and
//! hands a sample to light wallets ([`NetHandle::public_nodes`], RPC `get_public_nodes`;
//! spec 06 §6.8, D136; [`pubnodes`]).

pub mod addrbook;
pub mod ban;
#[cfg(test)]
mod header_io_tests;

mod manager;
mod peer;
mod prefill;
mod pubnodes;
mod relay;

mod persist;
pub mod stats;
mod sync;
mod util;
mod zone;

pub use zone::{RpcView, Zone};

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_consensus::params::Params;
use kd_consensus::sigma::StateVector;
use kd_consensus::state::{ConsensusCrypto, ProofVerifier};
use kd_core::field::ID_BYTES;
use kd_core::statement::ChainStatement;
use kd_core::types::{BlockBody, EpochProof, Header, Tx, Witness};
use kd_p2p::dandelion;
use kd_p2p::snapshot::{SnapshotChunk, SnapshotManifest};
use kd_p2p::{AnonAddress, ConnKind, Direction, FramingConfig, Services, TransportConfig};
use ruint::aliases::U256;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::chain::BlockId;
use crate::mempool::Mempool;
use crate::node::snapdl::KeptChunk;
use crate::node::{
    Base, NodeCore, NodeError, PowHasher, PowJob, PreparedEpoch, PreparedTx, SnapshotData,
    SubmitOutcome, SyncAdded, TailProofError, TailProofs,
};

/// The node operations the networking service needs. Implemented by [`NodeCore`]; every
/// call runs on a blocking thread with the node lock held.
pub trait NetNode: Send + 'static {
    /// Proof verifier (shared, used without the node lock).
    type Verifier: ProofVerifier + Send + Sync + 'static;
    /// PoW hasher (shared, used without the node lock).
    type Pow: PowHasher + Send + Sync + 'static;
    /// Consensus hashing (shared, used without the node lock to check snapshot data).
    type Crypto: ConsensusCrypto + Send + Sync + 'static;

    /// Current tip `(id, height)`.
    fn tip(&self) -> (BlockId, u64);
    /// Consensus parameters.
    fn params(&self) -> Params;
    /// True if the block is stored (any branch).
    fn has_block(&self, id: &BlockId) -> bool;
    /// Main-chain block id at `height`.
    fn main_id_at(&self, height: u64) -> Result<Option<BlockId>, NodeError>;
    /// Header of a stored block.
    fn header(&self, id: &BlockId) -> Result<Option<Header>, NodeError>;
    /// Cumulative work of a stored block.
    fn cumulative_work(&self, id: &BlockId) -> Option<U256>;
    /// Cumulative work of the best chain.
    fn best_work(&self) -> U256;
    /// Upper bound on the transactions of the next block.
    fn max_block_txs(&self) -> u64;
    /// Check a header whose parent is stored (including proof of work); its chain's work.
    fn check_header(&mut self, header: &Header) -> Result<U256, NodeError>;
    /// Header checks of a chain except proof of work ([`NodeCore::header_jobs`]).
    fn header_jobs(
        &mut self,
        attach: &[Header],
        hs: &[Header],
    ) -> Result<Vec<PowJob>, (usize, NodeError)>;
    /// The PoW hasher.
    fn pow_handle(&self) -> Arc<Self::Pow>;
    /// The proof verifier.
    fn verifier_handle(&self) -> Arc<Self::Verifier>;
    /// The consensus hashing.
    fn crypto_handle(&self) -> Arc<Self::Crypto>;
    /// Main-chain locator, newest first, at most `max` ids.
    fn locator(&self, max: usize) -> Vec<BlockId>;
    /// Main-chain headers after the locator's fork point.
    fn headers_after(
        &self,
        locator: &[BlockId],
        stop: &BlockId,
        max: usize,
    ) -> Result<Vec<Header>, NodeError>;
    /// Header and permanent body of a stored block.
    fn block_data(&self, id: &BlockId) -> Result<Option<(Header, BlockBody)>, NodeError>;
    /// Witnesses of a stored block (`None` if unknown or pruned).
    fn block_witnesses(&self, id: &BlockId) -> Option<Vec<Witness>>;
    /// For serving witnesses without the node lock (06 §6.8, D181; H7): the transactions of a
    /// stored block and, if `need(number of transactions)`, a copy of its stored witness body
    /// (not decoded); `None` if the block is unknown, or its witnesses are needed but pruned.
    fn serving_block(
        &self,
        id: &BlockId,
        need: &dyn Fn(usize) -> bool,
    ) -> Option<(Vec<Tx>, Option<Vec<u8>>)>;
    /// The witnesses at `indexes` (ascending, distinct) of a stored block, decoded in place
    /// and only if its stored witness body is at most `max_bytes` long (else none), with that
    /// body's length; `None` if unknown or pruned.
    fn block_witnesses_at(
        &self,
        id: &BlockId,
        indexes: &[u32],
        max_bytes: usize,
    ) -> Option<(usize, Vec<(u32, Witness)>)>;
    /// Submit a complete block; `branch_work`: cumulative work of the checked header chain
    /// it belongs to, if known.
    fn submit_block(
        &mut self,
        header: Header,
        body: BlockBody,
        witnesses: Vec<Witness>,
        branch_work: Option<U256>,
    ) -> Result<SubmitOutcome, NodeError>;
    /// Every check of a transaction except its proof.
    fn prepare_tx(
        &self,
        tx: Tx,
        witness: Witness,
        now: u64,
        stem: bool,
    ) -> Result<PreparedTx, NodeError>;
    /// Admit a verified prepared transaction.
    fn commit_tx(&mut self, p: PreparedTx, now: u64) -> Result<(), NodeError>;
    /// Move a stem transaction to the mempool; its wtxid.
    fn promote_stem(
        &mut self,
        txid: &[u8; ID_BYTES],
        now: u64,
    ) -> Result<Option<[u8; ID_BYTES]>, NodeError>;
    /// A transaction of the stem pool.
    fn stem_tx(&self, txid: &[u8; ID_BYTES]) -> Option<(Tx, Witness)>;
    /// Every check of an epoch proof except the proof itself.
    fn prepare_epoch_proof(&self, e: EpochProof) -> Result<PreparedEpoch, NodeError>;
    /// Keep a verified prepared epoch proof.
    fn commit_epoch_proof(&mut self, p: PreparedEpoch) -> Result<(), NodeError>;
    /// The mempool (without stem transactions).
    fn mempool(&self) -> &Mempool;
    /// The Dandelion++ stem pool (hidden: used only as spec 06 §6.3 allows).
    fn stem_pool(&self) -> &Mempool;
    /// Transactions of the last connected main-chain blocks (compact blocks of competing
    /// branches, D56).
    fn recent_txs(&self) -> &crate::node::recent::RecentTxs;
    /// Block and index of a transaction in the main chain.
    fn tx_location(&self, txid: &[u8; ID_BYTES]) -> Option<(BlockId, u32)>;
    /// Pending epoch proof of `epoch`.
    fn pending_epoch_proof(&self, epoch: u64) -> Option<EpochProof>;
    /// All pending epoch proofs.
    fn pending_epoch_proofs(&self) -> Vec<EpochProof>;
    /// The pending epoch proofs a reorganisation returned to the pool since the last call
    /// ([`NodeCore::take_returned_epoch_proofs`], N14).
    fn take_returned_epoch_proofs(&mut self) -> Vec<EpochProof>;
    /// True if `epoch` is already proven on the main chain.
    fn epoch_proven(&self, epoch: u64) -> bool;

    // ----- snapshot serving (06 §6.9) -----
    /// A manifest page of the snapshot of a claimed epoch ([`NodeCore::snapshot_manifest`]).
    fn snapshot_manifest(&self, epoch: u64, start: u32) -> SnapshotManifest;
    /// A nullifier chunk of the snapshot of a claimed epoch.
    fn snapshot_chunk(&self, epoch: u64, index: u32) -> SnapshotChunk;
    /// The chain proof of a claimed epoch, if kept.
    fn chain_proof(&self, epoch: u64) -> Option<EpochProof>;
    /// `σ_h` of consecutive main-chain blocks from `block_id` on.
    fn state_fields(&self, block_id: &BlockId, n: usize) -> Result<Vec<StateVector>, NodeError>;

    // ----- snapshot sync (05 §5.10) -----
    /// Starts a header sync ([`NodeCore::begin_header_sync`]).
    fn begin_header_sync(&mut self, from_genesis: bool) -> Result<(), NodeError>;
    /// Ends the header sync.
    fn end_header_sync(&mut self);
    /// The header sync's best header `(id, height, work)`, if one runs.
    fn header_sync_best(&self) -> Option<(BlockId, u64, U256)>;
    /// Locator of the header sync's best chain.
    fn sync_locator(&self, max: usize) -> Vec<BlockId>;
    /// Checks of a `Headers` batch for the header sync except proof of work.
    fn sync_header_jobs(&self, hs: &[Header]) -> Result<(usize, Vec<PowJob>), (usize, NodeError)>;
    /// Insert checked headers into the header sync.
    fn sync_add_headers(&mut self, hs: &[Header], works: &[U256]) -> SyncAdded;
    /// The claimed epochs to sync from, best first (empty: no snapshot sync needed).
    fn snapshot_candidates(&self) -> Vec<u64>;
    /// The header of the synced chain at a height.
    fn sync_header_at(&self, height: u64) -> Result<Option<Header>, NodeError>;
    /// The chain statement of a chain proof on the synced header chain.
    fn sync_chain_statement(&self, e: &EpochProof) -> Result<ChainStatement, NodeError>;
    /// Install a covering proof at a locally checked boundary, without a snapshot (D232).
    fn install_prefix_proof(&mut self, proof: &EpochProof) -> Result<bool, NodeError>;
    /// Install a verified snapshot as the base.
    fn install_snapshot(&mut self, d: SnapshotData) -> Result<(), NodeError>;
    /// True if the best chain forks below the base (sync again).
    fn needs_resync(&self) -> bool;
    /// The snapshot base.
    fn base(&self) -> Option<Base>;

    // ----- HISTORY replay (05 §5.10) -----
    /// Bodies at or below the base the replay needs next.
    fn history_wanted(&self, max: usize) -> Vec<BlockId>;
    /// Store a downloaded body at or below the base.
    fn put_history_body(&mut self, id: &BlockId, body: &BlockBody) -> Result<(), NodeError>;
    /// Replay up to `max` stored bodies.
    fn history_step(&mut self, max: usize) -> Result<usize, NodeError>;
    /// Whether the node may advertise `HISTORY`.
    fn serves_history(&self) -> bool;

    // ----- epoch proofs of the tail (05 §5.10 step 4, D115) -----
    /// Pending tail blocks and whether the local cache has not been tried for each.
    fn tail_proof_candidates(&mut self, max: usize) -> Result<Vec<(BlockId, bool)>, NodeError>;
    /// Prepare any local cached copy for ordinary off-lock verification.
    fn prepare_cached_tail_proofs(
        &mut self,
        id: &BlockId,
    ) -> Result<Option<TailProofs>, TailProofError>;
    /// Checks fetched epoch proofs before verification; applies a bound rule failure now.
    fn prepare_received_tail_proofs(
        &mut self,
        id: &BlockId,
        body: BlockBody,
    ) -> Result<TailProofs, TailProofError>;
    /// Applies a deferred verdict only while its checked context still matches.
    fn commit_tail_proofs(&mut self, t: TailProofs, verified: bool) -> Result<(), NodeError>;

    // ----- resumable snapshot download (06 §6.9, D117) -----
    /// Kept chunks of the snapshot of `epoch` at `block` (others are deleted).
    fn snapshot_download_begin(&mut self, epoch: u64, block: &BlockId) -> Vec<KeptChunk>;
    /// Keeps a verified chunk.
    fn snapshot_download_keep(&mut self, tree: u8, index: u32, data: &[u8]);

    // ----- sync hardening (node audit 2026-11-15, D179) -----
    /// The checkpoints and minimum chain work of the release (D179).
    fn checkpoints(&self) -> crate::checkpoints::Checkpoints;
    /// Whether the header sync's best chain has the minimum chain work (D179).
    fn header_sync_has_min_work(&self) -> bool;
    /// Locator of the header sync after `from`, if it is still held (audit H-1).
    fn sync_locator_from(&self, from: Option<BlockId>, max: usize) -> Vec<BlockId>;
}

impl<C, V, P> NetNode for NodeCore<C, V, P>
where
    C: ConsensusCrypto + Send + Sync + 'static,
    V: ProofVerifier + Send + Sync + 'static,
    P: PowHasher + Send + Sync + 'static,
{
    type Verifier = V;
    type Pow = P;
    type Crypto = C;

    fn tip(&self) -> (BlockId, u64) {
        let t = self.state().tip();
        (t.id, t.height)
    }
    fn params(&self) -> Params {
        self.state().params().clone()
    }
    fn has_block(&self, id: &BlockId) -> bool {
        NodeCore::has_block(self, id)
    }
    fn main_id_at(&self, height: u64) -> Result<Option<BlockId>, NodeError> {
        NodeCore::main_id_at(self, height)
    }
    fn header(&self, id: &BlockId) -> Result<Option<Header>, NodeError> {
        NodeCore::header(self, id)
    }
    fn cumulative_work(&self, id: &BlockId) -> Option<U256> {
        NodeCore::cumulative_work(self, id)
    }
    fn best_work(&self) -> U256 {
        NodeCore::best_work(self)
    }
    fn max_block_txs(&self) -> u64 {
        NodeCore::max_block_txs(self)
    }
    fn check_header(&mut self, header: &Header) -> Result<U256, NodeError> {
        NodeCore::check_header(self, header)
    }
    fn header_jobs(
        &mut self,
        attach: &[Header],
        hs: &[Header],
    ) -> Result<Vec<PowJob>, (usize, NodeError)> {
        NodeCore::header_jobs(self, attach, hs)
    }
    fn pow_handle(&self) -> Arc<P> {
        NodeCore::pow_handle(self)
    }
    fn verifier_handle(&self) -> Arc<V> {
        NodeCore::verifier_handle(self)
    }
    fn crypto_handle(&self) -> Arc<C> {
        NodeCore::crypto_handle(self)
    }
    fn locator(&self, max: usize) -> Vec<BlockId> {
        NodeCore::locator(self, max)
    }
    fn headers_after(
        &self,
        locator: &[BlockId],
        stop: &BlockId,
        max: usize,
    ) -> Result<Vec<Header>, NodeError> {
        NodeCore::headers_after(self, locator, stop, max)
    }
    fn block_data(&self, id: &BlockId) -> Result<Option<(Header, BlockBody)>, NodeError> {
        NodeCore::block_data(self, id)
    }
    fn block_witnesses(&self, id: &BlockId) -> Option<Vec<Witness>> {
        NodeCore::block_witnesses(self, id).ok().flatten()
    }
    fn serving_block(
        &self,
        id: &BlockId,
        need: &dyn Fn(usize) -> bool,
    ) -> Option<(Vec<Tx>, Option<Vec<u8>>)> {
        let r = self.store().read().ok()?;
        let body = BlockBody::decode(&r.block_data(id).ok()??).ok()?;
        if !need(body.txs.len()) {
            return Some((body.txs, None));
        }
        let w = r.witnesses(id).ok()??;
        Some((body.txs, Some(w)))
    }
    fn block_witnesses_at(
        &self,
        id: &BlockId,
        indexes: &[u32],
        max_bytes: usize,
    ) -> Option<(usize, Vec<(u32, Witness)>)> {
        let r = self.store().read().ok()?;
        r.with_witnesses(id, |bytes| {
            let ws = if bytes.len() <= max_bytes {
                prefill::select_witnesses(bytes, indexes)
            } else {
                Vec::new()
            };
            (bytes.len(), ws)
        })
        .ok()
        .flatten()
    }
    fn submit_block(
        &mut self,
        header: Header,
        body: BlockBody,
        witnesses: Vec<Witness>,
        branch_work: Option<U256>,
    ) -> Result<SubmitOutcome, NodeError> {
        match branch_work {
            Some(w) => NodeCore::submit_block_on_branch(self, header, body, witnesses, w),
            None => NodeCore::submit_block(self, header, body, witnesses),
        }
    }
    fn prepare_tx(
        &self,
        tx: Tx,
        witness: Witness,
        now: u64,
        stem: bool,
    ) -> Result<PreparedTx, NodeError> {
        NodeCore::prepare_tx(self, tx, witness, now, stem)
    }
    fn commit_tx(&mut self, p: PreparedTx, now: u64) -> Result<(), NodeError> {
        NodeCore::commit_tx(self, p, now).map(|_| ())
    }
    fn promote_stem(
        &mut self,
        txid: &[u8; ID_BYTES],
        now: u64,
    ) -> Result<Option<[u8; ID_BYTES]>, NodeError> {
        NodeCore::promote_stem(self, txid, now)
    }
    fn stem_tx(&self, txid: &[u8; ID_BYTES]) -> Option<(Tx, Witness)> {
        self.stem_pool()
            .get(txid)
            .map(|e| (e.tx.clone(), e.witness.clone()))
    }
    fn prepare_epoch_proof(&self, e: EpochProof) -> Result<PreparedEpoch, NodeError> {
        NodeCore::prepare_epoch_proof(self, e)
    }
    fn commit_epoch_proof(&mut self, p: PreparedEpoch) -> Result<(), NodeError> {
        NodeCore::commit_epoch_proof(self, p)
    }
    fn mempool(&self) -> &Mempool {
        NodeCore::mempool(self)
    }
    fn stem_pool(&self) -> &Mempool {
        NodeCore::stem_pool(self)
    }
    fn recent_txs(&self) -> &crate::node::recent::RecentTxs {
        NodeCore::recent_txs(self)
    }
    fn tx_location(&self, txid: &[u8; ID_BYTES]) -> Option<(BlockId, u32)> {
        self.store()
            .read()
            .ok()
            .and_then(|r| r.tx_location(txid).ok().flatten())
    }
    fn pending_epoch_proof(&self, epoch: u64) -> Option<EpochProof> {
        NodeCore::pending_epoch_proof(self, epoch).cloned()
    }
    fn pending_epoch_proofs(&self) -> Vec<EpochProof> {
        NodeCore::pending_epoch_proofs(self).cloned().collect()
    }
    fn take_returned_epoch_proofs(&mut self) -> Vec<EpochProof> {
        NodeCore::take_returned_epoch_proofs(self)
    }
    fn epoch_proven(&self, epoch: u64) -> bool {
        self.state().is_proven(epoch)
    }
    fn snapshot_manifest(&self, epoch: u64, start: u32) -> SnapshotManifest {
        NodeCore::snapshot_manifest(self, epoch, start)
    }
    fn snapshot_chunk(&self, epoch: u64, index: u32) -> SnapshotChunk {
        NodeCore::snapshot_chunk(self, epoch, index)
    }
    fn chain_proof(&self, epoch: u64) -> Option<EpochProof> {
        NodeCore::chain_proof(self, epoch)
    }
    fn state_fields(&self, block_id: &BlockId, n: usize) -> Result<Vec<StateVector>, NodeError> {
        NodeCore::state_fields(self, block_id, n)
    }
    fn begin_header_sync(&mut self, from_genesis: bool) -> Result<(), NodeError> {
        NodeCore::begin_header_sync(self, from_genesis)
    }
    fn end_header_sync(&mut self) {
        NodeCore::end_header_sync(self);
    }
    fn header_sync_best(&self) -> Option<(BlockId, u64, U256)> {
        NodeCore::header_sync(self).map(crate::node::HeaderSync::best)
    }
    fn sync_locator(&self, max: usize) -> Vec<BlockId> {
        NodeCore::sync_locator(self, max)
    }
    fn sync_header_jobs(&self, hs: &[Header]) -> Result<(usize, Vec<PowJob>), (usize, NodeError)> {
        NodeCore::sync_header_jobs(self, hs)
    }
    fn sync_add_headers(&mut self, hs: &[Header], works: &[U256]) -> SyncAdded {
        NodeCore::sync_add_headers(self, hs, works)
    }
    fn snapshot_candidates(&self) -> Vec<u64> {
        NodeCore::snapshot_candidates(self)
    }
    fn sync_header_at(&self, height: u64) -> Result<Option<Header>, NodeError> {
        NodeCore::sync_header_at(self, height)
    }
    fn sync_chain_statement(&self, e: &EpochProof) -> Result<ChainStatement, NodeError> {
        NodeCore::sync_chain_statement(self, e)
    }
    fn install_prefix_proof(&mut self, proof: &EpochProof) -> Result<bool, NodeError> {
        NodeCore::install_prefix_proof(self, proof)
    }
    fn install_snapshot(&mut self, d: SnapshotData) -> Result<(), NodeError> {
        NodeCore::install_snapshot(self, d)
    }
    fn needs_resync(&self) -> bool {
        NodeCore::needs_resync(self)
    }
    fn base(&self) -> Option<Base> {
        NodeCore::base(self)
    }
    fn history_wanted(&self, max: usize) -> Vec<BlockId> {
        NodeCore::history_wanted(self, max)
    }
    fn put_history_body(&mut self, id: &BlockId, body: &BlockBody) -> Result<(), NodeError> {
        NodeCore::put_history_body(self, id, body)
    }
    fn history_step(&mut self, max: usize) -> Result<usize, NodeError> {
        NodeCore::history_step(self, max)
    }
    fn serves_history(&self) -> bool {
        NodeCore::serves_history(self)
    }
    fn tail_proof_candidates(&mut self, max: usize) -> Result<Vec<(BlockId, bool)>, NodeError> {
        NodeCore::tail_proof_candidates(self, max)
    }
    fn prepare_cached_tail_proofs(
        &mut self,
        id: &BlockId,
    ) -> Result<Option<TailProofs>, TailProofError> {
        NodeCore::prepare_cached_tail_proofs(self, id)
    }
    fn prepare_received_tail_proofs(
        &mut self,
        id: &BlockId,
        body: BlockBody,
    ) -> Result<TailProofs, TailProofError> {
        NodeCore::prepare_received_tail_proofs(self, id, body)
    }
    fn commit_tail_proofs(&mut self, t: TailProofs, verified: bool) -> Result<(), NodeError> {
        NodeCore::commit_tail_proofs(self, t, verified)
    }
    fn snapshot_download_begin(&mut self, epoch: u64, block: &BlockId) -> Vec<KeptChunk> {
        NodeCore::snapshot_download_begin(self, epoch, block).unwrap_or_else(|e| {
            tracing::warn!("kept snapshot chunks: {e}");
            Vec::new()
        })
    }
    fn snapshot_download_keep(&mut self, tree: u8, index: u32, data: &[u8]) {
        if let Err(e) = NodeCore::snapshot_download_keep(self, tree, index, data) {
            tracing::warn!("keeping a snapshot chunk: {e}");
        }
    }

    fn checkpoints(&self) -> crate::checkpoints::Checkpoints {
        NodeCore::checkpoints(self).clone()
    }
    fn header_sync_has_min_work(&self) -> bool {
        NodeCore::header_sync_has_min_work(self)
    }
    fn sync_locator_from(&self, from: Option<BlockId>, max: usize) -> Vec<BlockId> {
        NodeCore::sync_locator_from(self, from, max)
    }
}

/// Configuration of the networking service.
#[derive(Clone, Debug)]
pub struct NetConfig {
    /// Network id sent in `Hello`.
    pub network_id: [u8; 32],
    /// Listen address (`None`: no inbound connections).
    pub listen: Option<SocketAddr>,
    /// Listen address for our onion service (connections from the local Tor daemon; they are
    /// Tor connections, keyed by their Tor circuit or by connection rather than by their
    /// loopback address).
    pub onion_listen: Option<SocketAddr>,
    /// Every connection to [`NetConfig::onion_listen`] starts with Tor's PROXY header naming
    /// its circuit (`HiddenServiceExportCircuitID haproxy`, D137); connections without it are
    /// refused.
    pub onion_circuit_ids: bool,
    /// Maximum number of inbound onion connections of one Tor circuit (with circuit ids).
    pub max_onion_inbound_per_circuit: usize,
    /// Bans of a Tor circuit last at most this long (Tor restarts its circuit ids when it
    /// restarts).
    pub circuit_ban_duration: Duration,
    /// Peers to connect to (kept connected, retried with a short back-off).
    pub peers: Vec<SocketAddr>,
    /// Onion peers (`host[:port]`), reached through [`NetConfig::tor_proxy`].
    pub onion_peers: Vec<AnonAddress>,
    /// Exclusive peers (`--exclusive-peer`, Monero's `--add-exclusive-node`, D178): when any
    /// is given, the node dials these and nothing else (no learned addresses, no seeds, no
    /// feelers); inbound connections are still accepted.
    pub exclusive_peers: Vec<kd_p2p::message::PeerAddr>,
    /// Directory of the per-zone network state (address books, bans, anchors), kept across
    /// restarts as Monero keeps its peer lists (06 §6.8, D177, D181); `None`: nothing is kept.
    pub state_dir: Option<PathBuf>,
    /// Outbound peers per zone remembered as anchors and dialled first after a restart.
    pub anchors: usize,
    /// Least time between two seed contacts of one zone (D178).
    pub seed_interval: Duration,
    /// Mean delay of the fluff-phase announcements per peer (exponentially distributed,
    /// Monero's Dandelion++ flush average; L4 of the 2026-11-15 audit). Zero: at once.
    pub fluff_delay: Duration,
    /// A transaction announced only by inbound peers is requested after this delay, so that
    /// an outbound announcer is asked first (Bitcoin Core's; M2 of the 2026-11-15 audit).
    pub inbound_tx_delay: Duration,
    /// This node's own P2P onion address (`<name>.onion:<port>`, the service whose
    /// `HiddenServicePort` forwards to [`NetConfig::onion_listen`]), advertised over Tor only:
    /// in `Hello` and first in `Peers` replies on connections to or from onion services (06
    /// §6.8, D140). Needs [`NetConfig::tor_proxy`] and [`NetConfig::onion_listen`].
    pub onion_address: Option<AnonAddress>,
    /// Interval between feeler connections: short Tor connections to a learned onion address
    /// that was never verified (or not for a day), closed after the handshake (D140).
    pub feeler_interval: Duration,
    /// SOCKS5 proxy of a Tor client: the Tor zone (onion peers), and the clearnet zone of a
    /// [`NetConfig::tor_only`] node through exits.
    pub tor_proxy: Option<SocketAddr>,
    /// Plain SOCKS5 proxy (no authentication) for the outbound clearnet-zone connections (06
    /// §6.8, D381): asked for the peer's IP address and port; the connections stay in the
    /// clearnet zone under its rules. Not with [`NetConfig::tor_only`], not equal to
    /// [`NetConfig::tor_proxy`].
    pub proxy: Option<SocketAddr>,
    /// Send own transactions only over Tor connections.
    pub tx_proxy_only: bool,
    /// Every outbound connection through [`NetConfig::tor_proxy`], none directly, and no
    /// clearnet listener (06 §6.8, D174); implies [`NetConfig::tx_proxy_only`].
    pub tor_only: bool,
    /// Port assumed for onion addresses without one.
    pub default_port: u16,
    /// Services advertised in `Hello`.
    pub services: Services,
    /// Target number of outbound connections of the clearnet zone (to IP addresses: directly,
    /// or through Tor exits for a [`NetConfig::tor_only`] node; D197).
    pub max_outbound: usize,
    /// Target number of outbound connections of the Tor zone (to onion addresses; D197).
    pub max_tor_outbound: usize,
    /// Maximum number of clearnet inbound connections.
    pub max_inbound: usize,
    /// Maximum number of inbound connections through the onion service.
    pub max_onion_inbound: usize,
    /// Maximum established inbound connections from one IP address.
    pub max_inbound_per_ip: usize,
    /// Maximum established inbound connections from one network (IPv4 /24, IPv6 /64).
    pub max_inbound_per_group: usize,
    /// Interval between `Ping`s.
    pub ping_interval: Duration,
    /// A `Ping` not answered within this time disconnects the peer.
    pub ping_timeout: Duration,
    /// Round-trip time assumed for a peer whose `Ping` was not answered yet, when a block
    /// completed from stem transactions is held back (spec 06 §6.3).
    pub stem_rtt_default: Duration,
    /// Framing timeouts (idle, frame, write).
    pub framing: FramingConfig,
    /// TLS / connect timeouts and inbound flood limits.
    pub transport: TransportConfig,
    /// A request (headers, block data, witnesses, transactions) not answered within this
    /// time is re-sent to another peer (and costs the slow peer [`ban::TIMEOUT`]).
    pub request_timeout: Duration,
    /// Ban score at which a peer is banned.
    pub ban_threshold: u32,
    /// How long a ban lasts.
    pub ban_duration: Duration,
    /// Ban scores decay by one point per this interval.
    pub ban_decay: Duration,
    /// Prefix length of IPv4 bans.
    pub ban_prefix_v4: u8,
    /// Prefix length of IPv6 bans.
    pub ban_prefix_v6: u8,
    /// Accept loopback, private and other non-routable addresses from `Peers` (devnet).
    pub allow_private_addrs: bool,
    /// Base reconnect back-off (doubles per failure, capped at 64×).
    pub reconnect_base: Duration,
    /// Period of the manager's housekeeping tick.
    pub tick: Duration,
    /// Dandelion++ parameters.
    pub dandelion: dandelion::Config,
    /// Maximum number of witnesses per `Witness` reply (the reply is also bounded by the
    /// frame size; the protocol allows any page of at least one witness).
    pub witness_page_max: usize,
    /// Maximum number of checked headers waiting for their blocks.
    pub max_pending_headers: usize,
    /// Concurrent proof / proof-of-work verifications (default: number of CPUs).
    pub verify_threads: usize,
    /// Sync from a chain proof and a state snapshot when far behind (05 §5.10; off for
    /// archival nodes, which need every witness).
    pub snapshot_sync: bool,
    /// `--state-only`: do not download and replay the bodies below the snapshot base, never
    /// advertise `HISTORY` (06 §6.9).
    pub state_only: bool,
    /// Nullifier chunks requested and not yet received, at most (06 §6.8: 64).
    pub snapshot_chunks_in_flight: usize,
    /// Bodies below the base requested at once for the `HISTORY` replay.
    pub history_in_flight: usize,
    /// A snapshot sync that found no usable chain proof or snapshot is tried again after
    /// this time (meanwhile the node syncs what it can with witnesses).
    pub snapshot_retry: Duration,
    /// The epoch proofs of tail blocks accepted without them are asked from every peer once
    /// per round; a new round starts after this time (06 §6.9, D115).
    pub tail_proof_round: Duration,
    /// Built-in seed nodes ([`crate::seeds`], already filtered by the anonymity-network
    /// rules): added as learned addresses whenever the address book is empty.
    pub seeds: Vec<kd_p2p::message::PeerAddr>,
    /// The endpoint (`host` and RPC port) of this node's public JSON-RPC, advertised to peers
    /// over connections of its own network (06 §6.8, D136); see [`check_public_rpc`].
    pub public_rpc: Option<kd_p2p::message::PeerAddr>,
    /// The fingerprint of the RPC key serving [`NetConfig::public_rpc`] (06 §6.11, D162): the
    /// onion key for an onion endpoint, the clearnet key for an IP endpoint. Sent with it.
    pub public_rpc_fp: [u8; 32],
}

/// The network of a public RPC endpoint (or any peer address): IP addresses are clearnet.
pub fn endpoint_kind(a: &kd_p2p::message::PeerAddr) -> ConnKind {
    match a {
        kd_p2p::message::PeerAddr::Anon(_) => ConnKind::Tor,
        _ => ConnKind::Clearnet,
    }
}

/// `host:port#kdn1…` of an endpoint and its key fingerprint, as `get_public_nodes` returns it
/// (06 §6.8, D162).
pub fn endpoint_url_string(a: &kd_p2p::message::PeerAddr, fp: &[u8; 32]) -> String {
    format!("{}#{}", endpoint_string(a), kd_tls::Fingerprint(*fp))
}

/// `host:port` of an endpoint (IPv6 in brackets).
pub fn endpoint_string(a: &kd_p2p::message::PeerAddr) -> String {
    match a {
        kd_p2p::message::PeerAddr::Ipv4 { ip, port } => format!("{ip}:{port}"),
        kd_p2p::message::PeerAddr::Ipv6 { ip, port } => format!("[{ip}]:{port}"),
        kd_p2p::message::PeerAddr::Anon(x) => x.as_str().to_string(),
    }
}

/// Whether the node is on clearnet (06 §6.8): it accepts clearnet connections on a
/// non-loopback address (any address on a devnet, [`NetConfig::allow_private_addrs`]) and
/// does not keep its own transactions off clearnet.
pub(crate) fn on_clearnet(cfg: &NetConfig, listen: Option<SocketAddr>) -> bool {
    !cfg.tx_proxy_only && listen.is_some_and(|a| cfg.allow_private_addrs || !a.ip().is_loopback())
}

/// Checks [`NetConfig::public_rpc`] against the anonymity rules of 06 §6.8: an onion
/// endpoint needs Tor (a proxy or an onion-service listener) and a port; an IP endpoint needs
/// the node to be on clearnet ([`on_clearnet`] of the configured listen address), so that a
/// node that runs over Tor only never advertises a clearnet address.
pub fn check_public_rpc(cfg: &NetConfig) -> Result<(), &'static str> {
    use kd_p2p::message::PeerAddr;
    let Some(a) = &cfg.public_rpc else {
        return Ok(());
    };
    match a {
        PeerAddr::Anon(x) if x.port().is_none() => {
            Err("the public RPC endpoint needs a port (host:port)")
        }
        PeerAddr::Anon(_) => {
            if cfg.tor_proxy.is_some() || cfg.onion_listen.is_some() {
                Ok(())
            } else {
                Err("an onion public RPC endpoint needs Tor (a Tor proxy or an onion listener)")
            }
        }
        _ if on_clearnet(cfg, cfg.listen) => Ok(()),
        _ => Err(
            "a clearnet public RPC endpoint needs a node on clearnet: a non-loopback P2P \
             listen address and no tx_proxy_only (a node on Tor only advertises an onion \
             endpoint)",
        ),
    }
}

/// Checks [`NetConfig::onion_address`] (06 §6.8, D140): it needs a port, the onion-service
/// listener it names ([`NetConfig::onion_listen`]) and a Tor proxy (learned onion addresses are
/// verified and dialled through it).
pub fn check_onion_address(cfg: &NetConfig) -> Result<(), &'static str> {
    let Some(a) = &cfg.onion_address else {
        return Ok(());
    };
    if a.port().is_none() {
        return Err("the own onion address needs a port (<name>.onion:<port>)");
    }
    if cfg.onion_listen.is_none() || cfg.tor_proxy.is_none() {
        return Err("an own onion address needs an onion listener and a Tor proxy");
    }
    Ok(())
}

/// Outbound connections of a Tor-only node's clearnet zone, through Tor exits (D197).
pub const TOR_ONLY_CLEARNET_OUTBOUND: usize = 4;
/// Outbound connections of a Tor-only node's Tor zone (D197).
pub const TOR_ONLY_TOR_OUTBOUND: usize = 4;

impl NetConfig {
    /// Defaults for a network id (spec 06 values).
    pub fn new(network_id: [u8; 32]) -> Self {
        Self {
            network_id,
            listen: None,
            onion_listen: None,
            onion_circuit_ids: false,
            max_onion_inbound_per_circuit: 2,
            circuit_ban_duration: Duration::from_secs(3600),
            peers: Vec::new(),
            onion_peers: Vec::new(),
            exclusive_peers: Vec::new(),
            state_dir: None,
            anchors: 2,
            seed_interval: Duration::from_secs(60),
            fluff_delay: Duration::from_secs(5),
            inbound_tx_delay: Duration::from_secs(2),
            onion_address: None,
            feeler_interval: Duration::from_secs(120),
            tor_proxy: None,
            proxy: None,
            tx_proxy_only: false,
            tor_only: false,
            default_port: 0,
            services: Services::FULL | Services::SNAPSHOT,
            max_outbound: 8,
            max_tor_outbound: 2,
            max_inbound: 64,
            max_onion_inbound: 16,
            max_inbound_per_ip: 4,
            max_inbound_per_group: 8,
            ping_interval: Duration::from_secs(60),
            ping_timeout: Duration::from_secs(30),
            stem_rtt_default: Duration::from_millis(200),
            // A started frame gets 30 s, then must keep 64 KiB/s on average (M6, D181).
            framing: FramingConfig {
                frame_timeout: Duration::from_secs(30),
                min_rate: 64 * 1024,
                ..FramingConfig::default()
            },
            transport: TransportConfig::default(),
            request_timeout: Duration::from_secs(30),
            ban_threshold: ban::BAN_THRESHOLD,
            ban_duration: Duration::from_secs(24 * 3600),
            ban_decay: Duration::from_secs(60),
            ban_prefix_v4: 32,
            ban_prefix_v6: 64,
            allow_private_addrs: false,
            reconnect_base: Duration::from_secs(5),
            tick: Duration::from_millis(250),
            dandelion: dandelion::Config::default(),
            witness_page_max: usize::MAX,
            max_pending_headers: sync::MAX_PENDING,
            verify_threads: std::thread::available_parallelism().map_or(1, usize::from),
            snapshot_sync: true,
            state_only: false,
            snapshot_chunks_in_flight: kd_p2p::snapshot::MAX_CHUNKS_IN_FLIGHT,
            history_in_flight: 64,
            snapshot_retry: Duration::from_secs(60),
            tail_proof_round: Duration::from_secs(600),
            seeds: Vec::new(),
            public_rpc: None,
            public_rpc_fp: [0; 32],
        }
    }

    /// The service configuration of the daemon.
    pub fn from_config(c: &crate::config::Config) -> Self {
        // The network id covers the genesis in effect (06 §6.7, D134).
        let mut n = Self::new(c.network_id());
        if !c.archive_outbound_only {
            n.listen = Some(c.p2p_addr());
            n.onion_listen = c.onion_bind;
            n.onion_circuit_ids = c.onion_circuit_id;
        }
        n.peers.clone_from(&c.peers);
        n.onion_peers.clone_from(&c.onion_peers);
        n.exclusive_peers.clone_from(&c.exclusive_peers);
        // The per-zone network state lives next to the node's database.
        n.state_dir = c.network_dir().ok();
        n.onion_address.clone_from(&c.onion_address);
        n.tor_proxy = c.tor_proxy;
        n.proxy = c.proxy;
        n.tx_proxy_only = c.tx_proxy_only || c.tor_only;
        n.tor_only = c.tor_only;
        if c.tor_only {
            // The 8 outbound connections split between the zones (D197).
            n.max_outbound = TOR_ONLY_CLEARNET_OUTBOUND;
            n.max_tor_outbound = TOR_ONLY_TOR_OUTBOUND;
        }
        n.public_rpc.clone_from(&c.public_rpc);
        n.seeds = c.seeds();
        n.default_port = c.network.default_p2p_port();
        n.allow_private_addrs = c.network == crate::config::Network::Devnet;
        n.ban_prefix_v4 = c.ban_prefix_v4;
        n.ban_prefix_v6 = c.ban_prefix_v6;
        // Archival nodes keep every witness and epoch proof (and every body: ARCHIVE implies
        // HISTORY); the others prune claimed epochs (D59). `HISTORY` itself is advertised once
        // the node holds and has replayed every body from genesis (06 §6.9), `SNAPSHOT` by
        // every node (it serves the snapshots of its last claimed boundaries).
        if c.archive {
            n.services = n.services | Services::ARCHIVE | Services::HISTORY;
            n.snapshot_sync = false;
        }
        n.state_only = c.state_only;
        // `ONION` is added per connection, in the Tor zone only (L1 of the 2026-11-15 audit:
        // the bit on clearnet told every clearnet peer that the node also runs Tor).
        n
    }
}

/// Errors starting the service.
#[derive(Debug, thiserror::Error)]
pub enum NetError {
    /// Transport setup or bind failed.
    #[error("transport: {0}")]
    Transport(#[from] kd_p2p::TransportError),
    /// Inconsistent configuration.
    #[error("configuration: {0}")]
    Config(&'static str),
}

/// A connected peer, as reported by [`NetHandle::peers`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    /// Local peer id.
    pub id: u64,
    /// Who opened the connection.
    pub direction: Direction,
    /// Network the connection runs over.
    pub kind: ConnKind,
    /// Remote address (or proxy target).
    pub remote: String,
    /// Handshake completed.
    pub ready: bool,
    /// Best height the peer announced.
    pub best_height: u64,
    /// Current ban score.
    pub ban_score: u32,
}

/// Commands from the handle to the manager.
#[derive(Debug)]
pub(crate) enum Command {
    OwnTx([u8; ID_BYTES]),
    EpochProof(u64),
    TipChanged,
    AddPeer(SocketAddr),
    Peers(oneshot::Sender<Vec<PeerInfo>>),
    /// At most this many public RPC endpoints for wallets (`get_public_nodes`), as the RPC
    /// listener of the given view may serve them.
    PublicNodes(usize, RpcView, oneshot::Sender<Vec<String>>),
    IsBanned(IpAddr, oneshot::Sender<bool>),
    /// Enter only the final wire-reply phase, without manufacturing a proof or installing data.
    #[cfg(test)]
    TestFieldsContext(manager::PeerId, Box<Header>, oneshot::Sender<()>),
    #[cfg(test)]
    TestFieldsStatus(oneshot::Sender<(usize, usize)>),
    Shutdown,
}

/// Handle to a running [`NetService`] (cheap to clone).
#[derive(Clone, Debug)]
pub struct NetHandle {
    cmd: mpsc::Sender<Command>,
    stats: Arc<stats::NetStats>,
    local_addr: Option<SocketAddr>,
    onion_addr: Option<SocketAddr>,
    tip: watch::Receiver<BlockId>,
}

impl NetHandle {
    /// The bound listen address.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// The bound onion-service listen address.
    pub fn onion_addr(&self) -> Option<SocketAddr> {
        self.onion_addr
    }

    fn send(&self, c: Command) {
        if let Err(e) = self.cmd.try_send(c) {
            tracing::warn!("network command dropped: {e}");
        }
    }

    /// An own transaction (already in the stem pool) is to be relayed via Dandelion++. Never
    /// dropped on a full command queue (L7 of the 2026-11-15 audit: the transaction then sat
    /// in the stem pool, neither held nor embargoed, until a restart): the command is then
    /// sent as soon as there is room.
    pub fn own_tx(&self, txid: [u8; ID_BYTES]) {
        match self.cmd.try_send(Command::OwnTx(txid)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(c)) => {
                let cmd = self.cmd.clone();
                match tokio::runtime::Handle::try_current() {
                    Ok(rt) => {
                        rt.spawn(async move {
                            let _ = cmd.send(c).await;
                        });
                    }
                    Err(_) => {
                        // A thread outside the runtime may wait.
                        let _ = cmd.blocking_send(c);
                    }
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                tracing::warn!("network stopped: own transaction not relayed");
            }
        }
    }

    /// An epoch proof became pending locally: announce it.
    pub fn epoch_proof(&self, epoch: u64) {
        self.send(Command::EpochProof(epoch));
    }

    /// The tip may have changed (block mined or submitted locally): announce it.
    pub fn tip_changed(&self) {
        self.send(Command::TipChanged);
    }

    /// Connect to an additional peer.
    pub fn add_peer(&self, addr: SocketAddr) {
        self.send(Command::AddPeer(addr));
    }

    /// Validates an own transaction (proof verified without the node lock), admits it to the
    /// stem pool and relays it through Dandelion++.
    pub async fn submit_own_tx<N: NetNode>(
        &self,
        node: &Arc<Mutex<N>>,
        tx: Tx,
        witness: Witness,
    ) -> Result<[u8; ID_BYTES], NodeError> {
        let txid = util::verify_tx(node, tx, witness, unix_now(), true, None).await?;
        self.own_tx(txid);
        Ok(txid)
    }

    /// Connected peers.
    pub async fn peers(&self) -> Vec<PeerInfo> {
        let (tx, rx) = oneshot::channel();
        if self.cmd.send(Command::Peers(tx)).await.is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Up to `limit` public RPC endpoints (`host:port`) of other nodes for light wallets, a
    /// uniform random sample (06 §6.8 `get_public_nodes`, D136): live, never this node's own
    /// endpoint nor those of its current outbound peers; onion endpoints always, IP ones only
    /// if it is on clearnet; only those of the zones an RPC listener of `view` may see (D177:
    /// the trusted RPC [`RpcView::Local`], the restricted RPC [`RpcView::Zone`]`(Clearnet)`,
    /// the onion listener [`RpcView::Zone`]`(Tor)`).
    pub async fn public_nodes(&self, limit: usize, view: RpcView) -> Vec<String> {
        let (tx, rx) = oneshot::channel();
        if self
            .cmd
            .send(Command::PublicNodes(limit, view, tx))
            .await
            .is_err()
        {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// True if `ip` (its configured prefix) is currently sanctioned in the clearnet zone:
    /// banned (an address we dialled) or discouraged (an inbound address, D181).
    pub async fn is_banned(&self, ip: IpAddr) -> bool {
        let (tx, rx) = oneshot::channel();
        if self.cmd.send(Command::IsBanned(ip, tx)).await.is_err() {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// Traffic counters (bytes and messages, in total and per connected peer).
    pub fn net_stats(&self) -> stats::NetStatsSnapshot {
        self.stats.snapshot()
    }

    /// Watch the tip id (updated by the manager when it notices a change).
    pub fn subscribe_tip(&self) -> watch::Receiver<BlockId> {
        self.tip.clone()
    }
}

impl crate::rpc::RpcEvents for NetHandle {
    fn own_txs_use_stem_pool(&self) -> bool {
        true
    }
    fn tx_submitted(&self, txid: [u8; ID_BYTES]) {
        self.own_tx(txid);
    }
    fn block_submitted(&self) {
        self.tip_changed();
    }
    fn epoch_proof_submitted(&self, epoch: u64) {
        self.epoch_proof(epoch);
    }
    fn net_stats(&self) -> Option<serde_json::Value> {
        Some(self.stats.snapshot().to_json())
    }
    fn peer_counts(&self) -> Option<stats::PeerCounts> {
        Some(self.stats.peer_counts())
    }
    fn public_nodes(&self, limit: usize, view: RpcView) -> Option<Vec<String>> {
        // Called on a blocking thread (`get_public_nodes` is a blocking RPC method).
        let (tx, rx) = oneshot::channel();
        self.cmd
            .try_send(Command::PublicNodes(limit, view, tx))
            .ok()?;
        rx.blocking_recv().ok()
    }
}

/// A running networking service.
#[derive(Debug)]
pub struct NetService {
    handle: NetHandle,
    task: JoinHandle<()>,
}

impl NetService {
    /// Binds the listeners (if configured) and starts the manager. Must be called within a
    /// Tokio runtime.
    pub async fn start<N: NetNode>(cfg: NetConfig, node: Arc<Mutex<N>>) -> Result<Self, NetError> {
        if cfg.tx_proxy_only && cfg.tor_proxy.is_none() {
            return Err(NetError::Config("tx_proxy_only requires a Tor proxy"));
        }
        if cfg.tor_only {
            if cfg.tor_proxy.is_none() {
                return Err(NetError::Config("tor_only requires a Tor proxy"));
            }
            if !cfg.tx_proxy_only {
                return Err(NetError::Config("tor_only implies tx_proxy_only"));
            }
            if cfg.listen.is_some_and(|a| !a.ip().is_loopback()) {
                return Err(NetError::Config(
                    "tor_only allows no clearnet listener (a loopback listen address or none)",
                ));
            }
        }
        if let Some(px) = cfg.proxy {
            if cfg.tor_only {
                return Err(NetError::Config(
                    "proxy contradicts tor_only (every connection goes through the Tor proxy)",
                ));
            }
            if cfg.tor_proxy == Some(px) {
                return Err(NetError::Config(
                    "proxy equals tor_proxy: clearnet connections through Tor need tor_only",
                ));
            }
        }
        check_public_rpc(&cfg).map_err(NetError::Config)?;
        check_onion_address(&cfg).map_err(NetError::Config)?;
        if cfg.tor_proxy.is_none()
            && cfg
                .exclusive_peers
                .iter()
                .any(|a| matches!(a, kd_p2p::message::PeerAddr::Anon(_)))
        {
            return Err(NetError::Config(
                "an onion exclusive peer requires a Tor proxy",
            ));
        }
        let transport = kd_p2p::Transport::with_config(cfg.transport.clone())?;
        let listener = match cfg.listen {
            Some(addr) => Some(transport.bind(addr).await?),
            None => None,
        };
        if cfg.onion_circuit_ids && cfg.onion_listen.is_none_or(|a| !a.ip().is_loopback()) {
            // Anyone who can connect could claim any circuit id.
            return Err(NetError::Config(
                "onion circuit ids need a loopback onion listen address",
            ));
        }
        let onion_listener = match cfg.onion_listen {
            Some(addr) => Some(transport.bind_onion(addr, cfg.onion_circuit_ids).await?),
            None => None,
        };
        let local_addr = listener.as_ref().map(kd_p2p::Listener::local_addr);
        let onion_addr = onion_listener.as_ref().map(kd_p2p::Listener::local_addr);
        let Some((tip, params, pow)) =
            util::with_node(&node, |n| (n.tip().0, n.params(), n.pow_handle())).await
        else {
            return Err(NetError::Config("node unavailable"));
        };
        let (tip_tx, tip_rx) = watch::channel(tip);
        let (cmd_tx, cmd_rx) = mpsc::channel(1024);
        let stats = Arc::new(stats::NetStats::default());
        let task = manager::spawn(manager::Setup {
            stats: Arc::clone(&stats),
            cfg,
            node,
            transport,
            listener,
            onion_listener,
            cmd_rx,
            tip_tx,
            params,
            pow,
        });
        Ok(Self {
            handle: NetHandle {
                cmd: cmd_tx,
                stats,
                local_addr,
                onion_addr,
                tip: tip_rx,
            },
            task,
        })
    }

    /// A handle to the service.
    pub fn handle(&self) -> NetHandle {
        self.handle.clone()
    }

    /// Stops the service: disconnects every peer and waits for the manager to exit.
    pub async fn shutdown(self) {
        let _ = self.handle.cmd.send(Command::Shutdown).await;
        let _ = self.task.await;
    }
}

/// Seconds since the Unix epoch.
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
