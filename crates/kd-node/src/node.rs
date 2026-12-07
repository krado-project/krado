//! Node core: header tree + chain state + storage + mempool (docs/architecture.md, "Data flow").
//!
//! Synchronous and single-writer; the async network/RPC layers call into it. Hashing, proof
//! verification and RandomX are injected, so the same core runs with real crypto in the daemon
//! and with mocks in tests.
//!
//! # Persistence
//!
//! Headers, permanent bodies, witnesses (until pruned), the main-chain index, `σ_h` of every
//! connected block and a mirror of the tip's nullifier tree and coinbase queue are stored; all
//! writes of one block go into one storage batch. At every epoch boundary `b = last(E)` the
//! node stores a **boundary record** (σ, note frontier, coinbase queue, nullifier chunk roots)
//! and, for each later change of the `next` field of a leaf that existed at `b`, the value it
//! had at `b` ([`boundary`]): together with the live tree this is the snapshot of `b` that the
//! node serves (06 §6.9) and the state it restarts from. At startup the in-memory
//! [`ChainState`] is rebuilt from the newest boundary at least `undo_horizon` deep (or from
//! genesis) by replaying the stored main chain above it.
//!
//! # Snapshot sync
//!
//! A node that is far behind syncs the header chain first ([`HeaderSync`]), verifies the
//! latest chain proof against it, installs a verified state snapshot as its **base**
//! ([`NodeCore::install_snapshot`]) and validates the blocks after the base with all rules
//! (05 §5.10). Blocks at or below the base are covered by the chain proof; a `HISTORY` node
//! downloads and replays their permanent bodies in the background ([`history`]).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kd_consensus::asert;
use kd_consensus::econ::{Econ, EconUndo};
use kd_consensus::params::{MTP_WINDOW, Params};
use kd_consensus::state::{
    BlockError, BlockInput, BlockUndo, ChainState, ConsensusCrypto, POW_CHECKED, ProofVerifier,
    TX_SYSTEM_ID, Validation, genesis_block,
};
use kd_core::field::ID_BYTES;
use kd_core::ids;
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::{
    BlockBody, CoinbaseOutput, Digest, EpochProof, Header, MAX_EXTRA_NONCE, Proof, Shape, Tx,
    WideDigest, Witness, decode_witnesses, encode_witnesses,
};
use kd_storage::{BlockMeta, Store, StoreError};
use ruint::aliases::U256;

use crate::chain::{BlockId, ChainError, HeaderTree};
use crate::checkpoints::Checkpoints;
use crate::mempool::{AdmitError, Entry, Mempool};

pub mod boundary;
mod header_cache;
#[cfg(test)]
mod header_cache_tests;
pub mod headersync;
mod historic_templates;
pub mod history;
pub mod manifest;
mod prefix_proof;
#[cfg(test)]
mod prefix_tests;
mod preverify;
pub mod recent;
pub mod snapdl;
mod snapshot_rebuild;
pub mod tailproofs;
mod work_index;

pub use headersync::{HeaderSync, SnapshotData, SyncAdded};
pub use history::HistoryStatus;
pub use tailproofs::{TailProofError, TailProofs};

/// The proof-of-work hasher cannot run on this machine now (e.g. the RandomX cache of a seed
/// could not be allocated): a local, retryable condition, never a property of the block
/// (audit consensus M1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("proof-of-work hasher unavailable")]
pub struct PowUnavailable;

/// Proof-of-work values for verification (light mode is enough).
pub trait PowHasher {
    /// The proof-of-work value of `blob` with the RandomX key `seed_id` (05 §5.5; the first 32
    /// bytes of the seed block id, [`kd_pow::rx_key`]): the RandomX v2
    /// commitment `Blake2b-256(blob ‖ RandomX_v2(seed_id, blob))`; [`PowUnavailable`] if it
    /// cannot be computed now (a local failure: the caller retries later and never treats the
    /// block as invalid).
    fn pow_hash(&self, seed_id: &[u8; 32], blob: &[u8]) -> Result<[u8; 32], PowUnavailable>;
}

/// Node errors.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// Block already known.
    #[error("duplicate block")]
    Duplicate,
    /// Parent unknown (caller should fetch it).
    #[error("orphan block (unknown parent)")]
    Orphan,
    /// Header-level failure (bad height, PoW, ...).
    #[error("invalid header: {0}")]
    BadHeader(&'static str),
    /// Timestamp too far in the future (try again later; not invalid).
    #[error("block timestamp too far in the future")]
    Future,
    /// The body does not match the header (bad peer data, not an invalid block).
    #[error("body does not match header")]
    BadBody,
    /// Block failed full validation.
    #[error("invalid block: {0}")]
    Invalid(#[from] BlockError),
    /// The proof of work could not be computed on this machine now (audit consensus M1):
    /// retry later; the block is not invalid.
    #[error("{0}")]
    PowUnavailable(#[from] PowUnavailable),
    /// A header that forks off the main chain below the highest checkpoint the main chain has
    /// passed (D179, as Monero's `is_alternative_block_allowed`): never part of an acceptable
    /// chain; not stored, and its sender is penalised as for an invalid block (Monero marks
    /// such a block as failing verification and drops the peer). Not recorded as invalid.
    #[error("fork below a checkpoint")]
    BelowCheckpoint,
    /// Reorg deeper than the kept undo horizon.
    #[error("reorg of {0} blocks exceeds the undo horizon")]
    DeepReorg(usize),
    /// Transaction rejected.
    #[error("transaction rejected: {0}")]
    TxRejected(&'static str),
    /// Epoch proof rejected.
    #[error("epoch proof rejected: {0}")]
    EpochRejected(&'static str),
    /// Mempool policy.
    #[error("mempool: {0}")]
    Mempool(#[from] AdmitError),
    /// Header tree.
    #[error("chain: {0}")]
    Chain(#[from] ChainError),
    /// Storage.
    #[error("storage: {0}")]
    Store(#[from] StoreError),
    /// Stored data could not be decoded.
    #[error("corrupt stored block")]
    Corrupt,
    /// Continuing to serve is unsafe: a definitive HISTORY rejection could not be published.
    #[error("could not record or discard the rejected HISTORY chain at height {height}: {source}")]
    HistoryCorrection {
        /// First block rejected by native replay or the post-replay claim check.
        height: u64,
        /// The local failure that prevented corrective publication.
        #[source]
        source: Box<NodeError>,
    },
    /// Continuing to serve is unsafe: a definitive late tail-proof rejection could not be applied.
    #[error("could not record or discard the rejected tail block at height {height}: {source}")]
    TailCorrection {
        /// First block rejected by the late proof check.
        height: u64,
        /// Local journal or rewind failure.
        #[source]
        source: Box<NodeError>,
    },
    /// A side-branch block whose branch has too little work to be worth storing (further
    /// behind the best chain than the deepest accepted reorg), or a block of a chain below the
    /// release's minimum chain work that is not known to lead to it (D179). Not invalid; not
    /// stored.
    #[error("side branch has too little work")]
    LowWork,
    /// A claiming block without its epoch proofs (a peer pruned them, 06 §6.7) that this node
    /// cannot accept without them: it claims an epoch not covered by the chain proof the node
    /// synced from (05 §5.10 step 4). Not invalid: fetch the block from another peer.
    #[error("block needs its epoch proofs")]
    EpochProofsRequired,
    /// The header-derived state at the fork point of a header chain is not kept (a fork
    /// below the undo horizon or below the snapshot base): its economic header rules cannot
    /// be checked. Not invalid; the headers are not used.
    #[error("no header state at the fork point")]
    NoHeaderState,
    /// The header sync of a node far behind has no room for these headers: they attach to a
    /// branch it evicted for room, or make a chain longer than the ASERT schedule allows
    /// (06 §6.8, audit H-1). Not the sending peer's fault; the headers are not used.
    #[error("no room for these headers in the header sync")]
    HeaderSyncFull,
    /// The best chain forks below the snapshot base (05 §5.10): the node must sync again from
    /// an older claimed boundary ([`NodeCore::needs_resync`]).
    #[error("the best chain forks below the snapshot base")]
    BaseDisconnected,
    /// A state snapshot or chain proof does not match the header chain (06 §6.9).
    #[error("snapshot: {0}")]
    Snapshot(&'static str),
    /// The manifest of an epoch cannot be built from the data this node keeps (06 §6.10.2).
    #[error("manifest unavailable: {0}")]
    Manifest(&'static str),
    /// The database was created for another network, genesis or set of consensus parameters
    /// (audit L1): it is not read with the wrong meaning.
    #[error("{0}")]
    Incompatible(String),
}

/// The reason of [`CHECKPOINT_MISMATCH`].
pub const CHECKPOINT_REASON: &str = "contradicts a checkpoint";

/// A header at a checkpoint height that is not the checkpoint's block (D179): invalid data for
/// this node, penalised as an invalid block (as Monero drops a peer whose block fails a
/// checkpoint).
pub const CHECKPOINT_MISMATCH: NodeError = NodeError::BadHeader(CHECKPOINT_REASON);

/// Stored block status: body stored, not validated yet.
const STATUS_BODY: u8 = 1;
/// Stored block status: fully validated.
const STATUS_VALID: u8 = 2;
/// Stored block status: invalid. Written only when the block leaves the main chain (in the
/// same storage batch), so a main-chain block never has it.
const STATUS_INVALID: u8 = 3;
/// Stored block status: at or below the snapshot base, covered by the chain proof the node
/// synced from (05 §5.10); its body may be held (`HISTORY` download).
const STATUS_BELOW_BASE: u8 = 5;

/// Metadata key of the snapshot base.
const META_BASE: &str = "base";
/// Metadata key of the consensus parameters the database was created with (audit L1).
const META_PARAMS: &str = "params";
/// Metadata key of the witness-pruning mark (audit L5): `epoch ‖ block id` — the witnesses of
/// every epoch up to `epoch` were deleted while `block id` was the main-chain block at
/// `last(epoch)` (which fixes the chain up to there).
const META_PRUNED_WITNESSES: &str = "pruned_witnesses";
/// Metadata key of the epoch-proof pruning mark (audit L5): `height ‖ block id` — the proofs of
/// every claim up to `height` (except those of the then highest claimed epoch) were deleted
/// while `block id` was the main-chain block at `height`.
const META_PRUNED_PROOFS: &str = "pruned_proofs";
/// Stored blocks a sweep looks at per step ([`NodeCore::sweep_side_blocks`]): bounded work
/// under the node lock at every block.
const SWEEP_STEP: usize = 256;
/// Mempool capacity per unit of the long-term median (and of `Z`, its floor; 06 §6.3, D366).
const MEMPOOL_PER_ZONE: u64 = 20;
/// Stem-pool capacity per unit of the long-term median (and of `Z`, its floor; D366).
const STEMPOOL_PER_ZONE: u64 = 4;
/// Default ceiling of the mempool capacity in units of `Z` (`--mempool-max-weight`, D366):
/// 80 · Z = 320 M units on mainnet, about 1.27 GB of Q128 transactions.
const DEFAULT_POOL_CEILING_PER_ZONE: u64 = 80;
/// Most own transactions kept across restarts ([`NodeCore::remember_own_tx`], audit L9).
pub const MAX_OWN_TXS: usize = 1024;

/// Encoded size of the smallest transaction (2→2, no first-contact outputs): the denominator of [`NodeCore::max_block_txs`].
pub const MIN_TX_BYTES: u64 = 195;

/// Header-derived states kept for checking header chains ([`NodeCore::header_jobs`]).
const ECON_CACHE: usize = 4;

/// The snapshot base of a node synced from a chain proof (05 §5.10): the boundary
/// `last(epoch)` whose verified snapshot it started from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Base {
    /// Height `last(epoch)`.
    pub height: u64,
    /// Block id at that height.
    pub id: BlockId,
    /// The claimed epoch whose chain proof the node verified.
    pub epoch: u64,
}

impl Base {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(Self::LEN);
        v.extend_from_slice(&self.height.to_le_bytes());
        v.extend_from_slice(&self.id);
        v.extend_from_slice(&self.epoch.to_le_bytes());
        v
    }

    /// Encoded length: `u64le(height) ‖ id (48 B) ‖ u64le(epoch)`.
    pub(crate) const LEN: usize = 8 + ID_BYTES + 8;

    fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != Self::LEN {
            return None;
        }
        Some(Self {
            height: u64::from_le_bytes(b[..8].try_into().ok()?),
            id: b[8..8 + ID_BYTES].try_into().ok()?,
            epoch: u64::from_le_bytes(b[8 + ID_BYTES..].try_into().ok()?),
        })
    }
}

/// A proof-of-work check prepared under the node lock and run without it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowJob {
    /// RandomX key (the first 32 bytes of the seed block id, 05 §5.5).
    pub seed: [u8; 32],
    /// Encoded header.
    pub blob: Vec<u8>,
    /// Target after the parent (ASERT).
    pub target: U256,
}

impl PowJob {
    /// True if the header meets its target; [`PowUnavailable`] if the hash cannot be computed
    /// now (not a verdict on the header).
    pub fn check(&self, pow: &impl PowHasher) -> Result<bool, PowUnavailable> {
        Ok(asert::meets_target(
            &pow.pow_hash(&self.seed, &self.blob)?,
            self.target,
        ))
    }

    /// Work of the header.
    pub fn work(&self) -> U256 {
        asert::work(self.target)
    }
}

/// A transaction that passed every check except its proof ([`NodeCore::prepare_tx`]). Verify
/// it without the node lock ([`PreparedTx::verify`]), then [`NodeCore::commit_tx`].
#[derive(Clone, Debug)]
pub struct PreparedTx {
    entry: Entry,
    stem: bool,
}

impl PreparedTx {
    /// Transaction id.
    pub fn txid(&self) -> [u8; ID_BYTES] {
        self.entry.txid
    }

    /// Witness transaction id.
    pub fn wtxid(&self) -> [u8; ID_BYTES] {
        self.entry.wtxid
    }

    /// Verify the proof (expensive; call without holding the node lock).
    pub fn verify(&self, v: &impl ProofVerifier) -> bool {
        self.entry
            .witness
            .proofs
            .first()
            .is_some_and(|p| v.verify_tx(&self.entry.statement, p))
    }
}

/// An epoch proof that passed every check except its proof ([`NodeCore::prepare_epoch_proof`]).
#[derive(Clone, Debug)]
pub struct PreparedEpoch {
    proof: EpochProof,
    statement: ChainStatement,
}

impl PreparedEpoch {
    /// Verify the proof (expensive; call without holding the node lock).
    pub fn verify(&self, v: &impl ProofVerifier) -> bool {
        v.verify_epoch(&self.statement, &self.proof.proof)
    }
}

/// Result of submitting a block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// Stored on a side branch; tip unchanged.
    SideBranch,
    /// Became the new tip; `disconnected` blocks were undone first.
    NewTip {
        /// Number of blocks disconnected (0 = simple extension).
        disconnected: usize,
    },
}

/// Accepts every proof (used only when replaying blocks this node already validated).
struct Trusted;

impl ProofVerifier for Trusted {
    fn verify_tx(&self, _: &TxStatement, _: &Proof) -> bool {
        true
    }
    fn verify_epoch(&self, _: &ChainStatement, _: &Proof) -> bool {
        true
    }
}

fn system_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn stmt_key(id: &BlockId) -> String {
    let mut s = String::from("stmts/");
    for b in id {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn shape_index(s: Shape) -> usize {
    match s {
        Shape::TwoToTwo => 0,
        Shape::EightToTwo => 1,
    }
}

/// A state rebuilt from a boundary (or genesis) plus the stored main chain above it.
struct Rebuilt {
    state: ChainState,
    undo: HashMap<BlockId, BlockUndo>,
    /// Header-state undo records of the blocks up to the boundary within the undo horizon.
    econ_undo: HashMap<BlockId, EconUndo>,
}

const RETAINED_RETRY_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug)]
struct RetainedForkRetry {
    id: BlockId,
    after: Instant,
}

/// The node core.
#[derive(Debug)]
pub struct NodeCore<C, V, P> {
    crypto: Arc<C>,
    verifier: Arc<V>,
    /// The same verifier for the parallel proof batch of `connect` (D365).
    par_verifier: preverify::SharedVerifier,
    pow: Arc<P>,
    store: Store,
    tree: HeaderTree,
    headers: HashMap<BlockId, Header>,
    /// Decoded current-main IDs only: genesis and at most the existing undo suffix.
    main_headers: BTreeMap<u64, BlockId>,
    #[cfg(test)]
    header_read_failure: Option<(bool, bool)>,
    #[cfg(test)]
    header_read_failures: std::sync::atomic::AtomicUsize,
    state: ChainState,
    undo: HashMap<BlockId, BlockUndo>,
    /// Header-state undo records of main-chain blocks without a [`BlockUndo`] (at or below
    /// the boundary the state was rebuilt from), for checking forks there.
    econ_undo: HashMap<BlockId, EconUndo>,
    mempool: Mempool,
    /// Dandelion++ stem pool: validated transactions not yet fluffed. Invisible to
    /// [`NodeCore::mempool`] users (relay, compact blocks, templates, RPC).
    stempool: Mempool,
    /// Pending epoch proofs by epoch, with the chain statement they were verified against
    /// (05 §5.10; dropped when the statement no longer matches the main chain).
    pending_epoch: BTreeMap<u64, (EpochProof, ChainStatement)>,
    /// Epochs whose proofs a reorganisation returned to `pending_epoch` since the network
    /// layer last took them ([`NodeCore::take_returned_epoch_proofs`]; N14): peers connected
    /// before the reorganisation learn of them only if they are announced again.
    returned_epochs: BTreeSet<u64>,
    /// Main-chain height of the block that claimed each epoch (from the headers).
    claim_heights: BTreeMap<u64, u64>,
    /// Epochs whose witnesses were deleted.
    pruned_epochs: BTreeSet<u64>,
    /// Main-chain heights whose epoch proofs were deleted from the stored body.
    pruned_proofs: BTreeSet<u64>,
    /// Main-chain blocks above the base accepted without their epoch proofs, by height, with
    /// whether the node's own proofs were tried for them ([`tailproofs`], D115).
    missing_proofs: BTreeMap<u64, (BlockId, bool)>,
    /// Transactions of the last connected blocks, for compact blocks of competing branches
    /// ([`recent`]).
    recent: recent::RecentTxs,
    /// Stored boundary records: height → `nf_count` at that height.
    boundaries: BTreeMap<u64, u64>,
    /// The snapshot base (05 §5.10), if the node synced from a chain proof.
    base: Option<Base>,
    /// A proof certificate for a checked prefix; never a rollback floor (D232).
    prefix_proof: Option<Base>,
    /// An exact next block that stopped at missing claim proofs (D232).
    proof_debt: Option<prefix_proof::ProofDebt>,
    /// Delete witnesses and epoch proofs of claimed epochs (05 §5.10).
    prune: bool,
    /// `--state-only`: no `HISTORY` replay; bodies at or below the base are deleted.
    state_only: bool,
    /// Ceiling of the mempool capacity in weight units (`--mempool-max-weight`, D366); the
    /// stem pool's is a fifth of it.
    pool_ceiling: u64,
    /// Header-derived states at the ends of recently checked header chains.
    econ_cache: VecDeque<(BlockId, Econ)>,
    /// Origin-checked, incremental economics cursor for old canonical P2Pool parents.
    historic_templates: Option<historic_templates::Cursor>,
    /// Header-first sync of a node that is far behind ([`HeaderSync`]).
    header_sync: Option<HeaderSync>,
    /// The `HISTORY` replay of the bodies at or below the base ([`history`]).
    history: history::History,
    /// One temporary reconstruction of a missing claimed snapshot (D200).
    snapshot_rebuild: snapshot_rebuild::SnapshotRebuild,
    /// The best chain forks below the base: sync again from a snapshot.
    resync: bool,
    /// Best retained candidate left unconnected by a transient local failure.
    retained_fork_retry: Option<RetainedForkRetry>,
    clock: fn() -> u64,
    undo_horizon: u64,
    /// Manifest inputs collected so far ([`NodeCore::manifest_input`]: walks the main chain
    /// under the node lock).
    manifest_walks: std::sync::atomic::AtomicU64,
    /// The checkpoints and the minimum chain work of this release (D179).
    checkpoints: Checkpoints,
    /// The kept own transactions ([`NodeCore::remember_own_tx`]): txid → nullifiers.
    own_txs: BTreeMap<[u8; ID_BYTES], Vec<Digest>>,
}

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    /// Open a node: create genesis, load the stored main chain and rebuild the state from the
    /// newest stored boundary at least `undo_horizon` deep (or genesis), replaying the blocks
    /// above it.
    pub fn open(
        params: Params,
        crypto: C,
        verifier: V,
        pow: P,
        store: Store,
        bitcoin_block_hash: [u8; 32],
    ) -> Result<Self, NodeError>
    where
        V: Send + Sync + 'static,
    {
        let (gh, gb) = genesis_block(&params, &crypto, bitcoin_block_hash);
        let gid = ids::block_id(&gh);
        let state = ChainState::from_genesis(params.clone(), &crypto, &gh, &gb)
            .map_err(NodeError::BadHeader)?;
        let tree = HeaderTree::new(gid, asert::work(params.initial_target));
        let mut headers = HashMap::new();
        headers.insert(gid, gh.clone());
        let fresh = store.read()?.main_at(0)?.is_none();
        if !fresh && store.read()?.main_at(0)? != Some(gid) {
            return Err(NodeError::Incompatible(
                "the database holds the chain of another network or genesis: use another \
                 data directory"
                    .into(),
            ));
        }
        // Derived records cannot establish or replace missing accepted Params. Reject stale
        // state before either the fresh-store or legacy compatibility branch can fill them.
        {
            let rows = store.read()?;
            let derived = rows.work_index()?.is_some() || rows.has_work_facts()?;
            if derived && (fresh || rows.meta_value(META_PARAMS)?.is_none()) {
                return Err(NodeError::Corrupt);
            }
        }
        // The parameters fix the meaning of everything stored (epoch boundaries, horizons,
        // weights): a database of other parameters with the same genesis (an older or newer
        // release, other devnet options) is refused, not misread (audit L1).
        let params_text = format!("{params:?}");
        match store.read()?.meta_value(META_PARAMS)?.filter(|_| !fresh) {
            Some(v) if v != params_text.as_bytes() => {
                return Err(NodeError::Incompatible(
                    "the database was created with other consensus parameters of this network \
                     (another release or other devnet options): move it away or use another \
                     data directory to sync again"
                        .into(),
                ));
            }
            Some(_) => {}
            None => {
                let b = store.batch()?;
                b.put_meta_value(META_PARAMS, params_text.as_bytes())?;
                b.commit()?;
            }
        }
        if fresh {
            let b = store.batch()?;
            b.put_header(
                &gid,
                &gh.encode(),
                &BlockMeta {
                    height: 0,
                    cumulative_work: [0; 32],
                    status: STATUS_VALID,
                },
            )?;
            b.put_block_data(&gid, &gb.encode())?;
            b.set_main(0, &gid)?;
            let work = asert::work(params.initial_target);
            b.put_work_fact(&gid, &work_index::fact(&gh, work))?;
            b.put_work_index(&work_index::fresh(params_text.as_bytes(), &gh, work))?;
            // σ_0 (genesis state, 05 §5.3), served like every other σ_h.
            b.put_sigma(0, &state.sigma().encode())?;
            b.commit()?;
        }
        // Params validation guarantees `prune_depth >= undo_horizon`: a reorg within the undo
        // horizon never disconnects the proof of a pruned epoch (D63).
        let undo_horizon = params.reorg_horizon();
        let verifier = Arc::new(verifier);
        let mempool = Mempool::new(params.full_reward_zone.saturating_mul(MEMPOOL_PER_ZONE));
        let stempool = Mempool::new(params.full_reward_zone.saturating_mul(STEMPOOL_PER_ZONE));
        let params_pool_ceiling = params
            .full_reward_zone
            .saturating_mul(DEFAULT_POOL_CEILING_PER_ZONE);
        let base = store
            .read()?
            .meta_value(META_BASE)?
            .filter(|b| !b.is_empty())
            .map(|b| Base::decode(&b).ok_or(NodeError::Corrupt))
            .transpose()?;
        let mut node = Self {
            crypto: Arc::new(crypto),
            par_verifier: preverify::SharedVerifier::new(&verifier),
            verifier,
            pow: Arc::new(pow),
            store,
            tree,
            headers,
            main_headers: BTreeMap::from([(0, gid)]),
            #[cfg(test)]
            header_read_failure: None,
            #[cfg(test)]
            header_read_failures: std::sync::atomic::AtomicUsize::new(0),
            state,
            undo: HashMap::new(),
            econ_undo: HashMap::new(),
            mempool,
            stempool,
            pending_epoch: BTreeMap::new(),
            returned_epochs: BTreeSet::new(),
            claim_heights: BTreeMap::new(),
            pruned_epochs: BTreeSet::new(),
            pruned_proofs: BTreeSet::new(),
            missing_proofs: BTreeMap::new(),
            recent: recent::RecentTxs::default(),
            boundaries: BTreeMap::new(),
            base,
            prefix_proof: None,
            proof_debt: None,
            prune: false,
            state_only: false,
            pool_ceiling: params_pool_ceiling,
            econ_cache: VecDeque::new(),
            historic_templates: None,
            header_sync: None,
            history: history::History::default(),
            snapshot_rebuild: snapshot_rebuild::SnapshotRebuild::default(),
            resync: false,
            retained_fork_retry: None,
            clock: system_now,
            undo_horizon,
            manifest_walks: std::sync::atomic::AtomicU64::new(0),
            checkpoints: Checkpoints::none(),
            own_txs: BTreeMap::new(),
        };
        node.open_work_index()?;
        node.load_main_chain()?;
        node.load_boundaries()?;
        let stored_tip = node.store.read()?.main_tip_height()?.unwrap_or(0);
        let pending = node.pending_tail_rejection(stored_tip)?;
        let native = node.pending_native_rejection(stored_tip)?;
        if pending.is_some() && native.is_some() {
            return Err(NodeError::Corrupt);
        }
        // Check the prefix we would keep before trying to reconstruct it. An earlier
        // HISTORY verdict can shorten a pending D115 rewind (D254).
        let through = pending.map_or(stored_tip, |intent| intent.height.saturating_sub(1));
        let tail = if native.is_none() {
            node.inspect_startup_tail(through)?
        } else {
            history::StartupTail::NotPending
        };
        if let Some(intent) = native {
            node.recover_native_rejection(stored_tip, intent)?;
        } else if let history::StartupTail::Rejected { height, id } = tail {
            node.recover_startup_tail(stored_tip, height, &id)?;
        } else if let Some(intent) = pending {
            tracing::error!(height = intent.height, "resuming a recorded tail rejection");
            node.mark_block_invalid(&intent.id);
            node.rebuild_to_recording_history_rejection(
                through,
                Some(&intent.id),
                Some(stored_tip),
            )?;
        } else {
            let start = node.restart_point(stored_tip);
            let r = node.rebuild(start, stored_tip)?;
            node.state = r.state;
            node.undo = r.undo;
            node.econ_undo = r.econ_undo;
        }
        node.check_state_mirror(fresh)?;
        node.open_history()?;
        node.restore_prefix_proof()?;
        node.scan_missing_proofs()?;
        node.load_own_txs()?;
        if tail != history::StartupTail::NotPending {
            node.tail_checked()?;
        }
        // Blocks off the main chain deeper than any reorganisation (audit M2), also those
        // left by an older release or a crash: deleted before the node serves anything.
        let live_tip = node.state.tip().height;
        while node.sweep_side_blocks(live_tip, SWEEP_STEP)? == SWEEP_STEP {}
        node.resize_pools();
        Ok(node)
    }

    /// Loads the stored main chain's headers into the header tree (oldest first) and the
    /// heights of the claims.
    fn load_main_chain(&mut self) -> Result<(), NodeError> {
        let r = self.store.read()?;
        let tip_h = r.main_tip_height()?.unwrap_or(0);
        let mut prev_ep = 0u64;
        let mut previous = self
            .headers
            .get(&self.tree.genesis())
            .cloned()
            .ok_or(NodeError::Corrupt)?;
        let keep_from = tip_h.saturating_sub(self.undo_horizon);
        for h in 1..=tip_h {
            let Some(id) = r.main_at(h)? else {
                break;
            };
            let header = Header::decode(&r.header(&id)?.ok_or(NodeError::Corrupt)?)
                .map_err(|_| NodeError::Corrupt)?;
            // The stored main chain must be what its index says (audit Q4).
            if ids::block_id(&header) != id || header.height != h {
                tracing::error!(
                    height = h,
                    "stored main-chain header does not match its index"
                );
                return Err(NodeError::Corrupt);
            }
            if header.prev_id != ids::block_id(&previous) {
                return Err(NodeError::Corrupt);
            }
            let target = self.target_after(&previous);
            self.tree
                .insert(id, header.prev_id, header.height, asert::work(target))?;
            for e in prev_ep..header.epochs_proven {
                self.claim_heights.insert(e, h);
            }
            prev_ep = header.epochs_proven;
            previous = header.clone();
            if h >= keep_from {
                self.headers.insert(id, header);
                self.main_headers.insert(h, id);
            }
        }
        Ok(())
    }

    /// Loads the stored boundary records' heights and leaf counts.
    fn load_boundaries(&mut self) -> Result<(), NodeError> {
        let r = self.store.read()?;
        for b in r.boundary_heights()? {
            let rec = boundary::Record::decode(&r.boundary(b)?.ok_or(NodeError::Corrupt)?)
                .ok_or(NodeError::Corrupt)?;
            self.boundaries.insert(b, rec.parts.sigma.nf_count);
        }
        Ok(())
    }

    /// The height to rebuild the state from at startup: the newest stored boundary at least
    /// `undo_horizon` below the tip (so that the undo records cover the undo horizon), else
    /// the oldest one at or above the base, else genesis (0).
    fn restart_point(&self, tip: u64) -> u64 {
        let deep = tip.saturating_sub(self.undo_horizon);
        let floor = self.base.map_or(0, |b| b.height);
        let usable = |b: &u64| *b >= floor && *b <= tip;
        self.boundaries
            .keys()
            .copied()
            .filter(|b| usable(b) && *b <= deep)
            .max()
            .or_else(|| {
                self.base
                    .and_then(|_| self.boundaries.keys().copied().find(|b| usable(b)))
            })
            .unwrap_or(0)
    }

    /// The state at main-chain height `from` (a stored boundary, or genesis for 0) with the
    /// stored main chain `from + 1 ..= to` replayed on it (proofs and proof of work of these
    /// blocks were verified when they were first connected).
    fn rebuild(&self, from: u64, to: u64) -> Result<Rebuilt, NodeError> {
        let mut econ_undo = HashMap::new();
        let mut state = if from == 0 {
            let gid = self.tree.genesis();
            let gh = self.headers.get(&gid).ok_or(NodeError::Corrupt)?;
            let gb = BlockBody::decode(
                &self
                    .store
                    .read()?
                    .block_data(&gid)?
                    .ok_or(NodeError::Corrupt)?,
            )
            .map_err(|_| NodeError::Corrupt)?;
            ChainState::from_genesis(self.state.params().clone(), &*self.crypto, gh, &gb)
                .map_err(NodeError::BadHeader)?
        } else {
            let (s, u) = self.boundary_state(from)?;
            econ_undo = u;
            s
        };
        let mut undo = HashMap::new();
        let trusted = Trusted;
        for h in from + 1..=to {
            let Some(id) = self.store.read()?.main_at(h)? else {
                break;
            };
            let (header, body, witnesses) = self.load_block(&id)?;
            let input = BlockInput {
                header: &header,
                body: &body,
                witnesses: witnesses.as_deref().unwrap_or(&[]),
                pow_hash: &POW_CHECKED,
            };
            let u = state.apply_block_with(
                &*self.crypto,
                &trusted,
                input,
                Validation::WithoutWitnesses,
            )?;
            undo.insert(id, u);
            if let Some(old) = h.checked_sub(self.undo_horizon + 1)
                && let Some(old_id) = self.store.read()?.main_at(old)?
            {
                undo.remove(&old_id);
            }
        }
        Ok(Rebuilt {
            state,
            undo,
            econ_undo,
        })
    }

    /// The stored nullifier-tree and queue mirror must be the state's (06 §6.9 serves it):
    /// else it is rewritten. A `fresh` store (genesis just written) has no mirror yet: it gets
    /// the genesis state's without a warning.
    fn check_state_mirror(&self, fresh: bool) -> Result<(), NodeError> {
        let r = self.store.read()?;
        let tree = self.state.nullifier_tree();
        let stored = r.nf_leaf_count()?;
        let mut consistent = stored == tree.count()
            && r.nf_leaf(stored.saturating_sub(1))?
                == tree.leaf(stored.saturating_sub(1)).map(|l| l.encode());
        let q = self.state.coinbase_queue();
        for s in 0..kd_consensus::params::CBQ_SLOTS {
            let mem = q.slot(s).filter(|d| *d != [0; 52]);
            let disk = r.cbq_slot(s as u64)?.filter(|d| *d != [0; 52]);
            consistent &= mem == disk;
        }
        drop(r);
        if !consistent && fresh {
            tracing::debug!("writing the state mirror of the genesis state");
            let b = self.store.batch()?;
            self.write_state_mirror(&b, stored)?;
            b.commit()?;
        } else if !consistent {
            tracing::warn!(
                "stored state mirror ({stored} nullifier leaves) does not match the rebuilt state ({}); rewriting it",
                tree.count()
            );
            let b = self.store.batch()?;
            self.write_state_mirror(&b, stored)?;
            b.commit()?;
        }
        Ok(())
    }

    /// Writes the whole storage mirror of the proven state (nullifier leaves, queue slots) from
    /// the in-memory state into `b`; `stored` is the number of nullifier leaves stored before.
    fn write_state_mirror(&self, b: &kd_storage::WriteBatch, stored: u64) -> Result<(), NodeError> {
        Self::write_state_mirror_for(b, stored, &self.state)
    }

    fn write_state_mirror_for(
        b: &kd_storage::WriteBatch,
        stored: u64,
        state: &ChainState,
    ) -> Result<(), NodeError> {
        let tree = state.nullifier_tree();
        for (i, leaf) in tree.leaves().iter().enumerate() {
            b.put_nf_leaf(i as u64, &leaf.encode())?;
        }
        for i in tree.count()..stored.max(tree.count()) {
            b.delete_nf_leaf(i)?;
        }
        let q = state.coinbase_queue();
        for s in 0..kd_consensus::params::CBQ_SLOTS {
            b.put_cbq_slot(s as u64, &q.slot(s).unwrap_or([0; 52]))?;
        }
        Ok(())
    }

    /// Replace the clock (tests, simulations).
    pub fn set_clock(&mut self, clock: fn() -> u64) {
        self.clock = clock;
    }

    /// Current chain state.
    pub fn state(&self) -> &ChainState {
        &self.state
    }

    /// The mempool (fluffed transactions only; see [`NodeCore::stem_pool`]).
    pub fn mempool(&self) -> &Mempool {
        &self.mempool
    }

    /// The Dandelion++ stem pool (transactions not yet fluffed).
    pub fn stem_pool(&self) -> &Mempool {
        &self.stempool
    }

    /// The proof verifier (to verify prepared transactions without the node lock).
    pub fn verifier_handle(&self) -> Arc<V> {
        Arc::clone(&self.verifier)
    }

    /// The PoW hasher (to check prepared headers without the node lock).
    pub fn pow_handle(&self) -> Arc<P> {
        Arc::clone(&self.pow)
    }

    /// Cumulative work of a stored block (any branch).
    pub fn cumulative_work(&self, id: &BlockId) -> Option<U256> {
        self.tree.get(id).map(|n| n.cumulative_work)
    }

    /// Cumulative work of the best chain.
    pub fn best_work(&self) -> U256 {
        self.cumulative_work(&self.tree.best())
            .unwrap_or(U256::ZERO)
    }

    /// Upper bound on the number of transactions in the next block: the maximum block
    /// weight divided by the nominal weight of the smallest transaction.
    pub fn max_block_txs(&self) -> u64 {
        let p = self.state.params();
        let h = self.state.tip().height.saturating_add(1);
        let (_, m_s) = self.state.medians();
        let max_w = kd_consensus::weight::max_block_weight(p, h, m_s);
        let wmin = p.witness_max.iter().copied().min().unwrap_or(0);
        let min_w = kd_consensus::weight::nominal_weight(p, MIN_TX_BYTES, wmin).max(1);
        max_w / min_w
    }

    /// Storage.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// Keep an own transaction (`send_raw_transaction`, canonical encodings) until it is
    /// mined: the stem pool and the mempool are in memory, so a restart would lose it.
    /// At most [`MAX_OWN_TXS`] are kept (audit L9); beyond that the transaction is only in the
    /// pools ([`NodeError::TxRejected`], nothing stored).
    pub fn remember_own_tx(
        &mut self,
        txid: &[u8; ID_BYTES],
        tx: &[u8],
        witness: &[u8],
    ) -> Result<(), NodeError> {
        let nfs = Tx::decode(tx)
            .map_err(|_| NodeError::TxRejected("non-canonical transaction"))?
            .nullifiers;
        if !self.own_txs.contains_key(txid) && self.own_txs.len() >= MAX_OWN_TXS {
            return Err(NodeError::TxRejected(
                "too many own transactions kept for restarts",
            ));
        }
        let b = self.store.batch()?;
        b.put_own_tx(txid, tx, witness)?;
        b.commit()?;
        self.own_txs.insert(*txid, nfs);
        Ok(())
    }

    /// Loads the txids and nullifiers of the kept own transactions ([`NodeCore::open`]).
    fn load_own_txs(&mut self) -> Result<(), NodeError> {
        let r = self.store.read()?;
        for (txid, tx, _) in r.own_txs()? {
            // Records that do not decode are dropped by `kept_own_txs`.
            let nfs = Tx::decode(&tx).map(|t| t.nullifiers).unwrap_or_default();
            self.own_txs.insert(txid, nfs);
        }
        Ok(())
    }

    /// Retire own transactions under the existing policy, only after fork choice settles.
    /// A trial block and an uncommitted retirement must not change the durable own queue.
    fn sweep_settled_own_txs(&mut self, height: u64) -> Result<(), NodeError> {
        if self.own_txs.is_empty() {
            return Ok(());
        }
        let r = self.store.read()?;
        let mut gone = Vec::new();
        for (t, nfs) in &self.own_txs {
            let forget = match r.tx_location(t)? {
                Some((blk, _)) => self
                    .tree
                    .get(&blk)
                    .is_none_or(|hd| hd.height.saturating_add(self.undo_horizon) < height),
                None => nfs.iter().any(|nf| self.state.is_spent(nf)),
            };
            if forget {
                gone.push(*t);
            }
        }
        drop(r);
        if gone.is_empty() {
            return Ok(());
        }
        let b = self.store.batch()?;
        for txid in &gone {
            b.remove_own_tx(txid)?;
        }
        b.commit()?;
        for t in gone {
            self.own_txs.remove(&t);
        }
        Ok(())
    }

    /// The kept own transactions that are not on the main chain, to submit again after a
    /// start. Records that no longer decode are dropped; mined ones stay kept (a reorg can
    /// return them) until settled-chain retention forgets them at depth.
    pub fn kept_own_txs(&self) -> Result<Vec<(Tx, Witness)>, NodeError> {
        let r = self.store.read()?;
        let mut keep = Vec::new();
        let mut stale = Vec::new();
        for (txid, tx, w) in r.own_txs()? {
            match (Tx::decode(&tx), Witness::decode(&w)) {
                (Ok(tx), Ok(w)) if ids::txid(&tx) == txid => {
                    if r.tx_location(&txid)?.is_none() {
                        keep.push((tx, w));
                    }
                }
                _ => stale.push(txid),
            }
        }
        drop(r);
        if !stale.is_empty() {
            let b = self.store.batch()?;
            for txid in &stale {
                b.remove_own_tx(txid)?;
            }
            b.commit()?;
        }
        Ok(keep)
    }

    /// Persists that block `id` is invalid (audit L2): after a restart a peer that offers it
    /// again is refused before the block is validated again ([`NodeCore::submit_block`]).
    /// The record goes with the block's other data when the sweep deletes it.
    fn persist_invalid(&self, id: &BlockId) {
        let Some(height) = self.tree.get(id).map(|h| h.height) else {
            return;
        };
        let written = (|| -> Result<(), NodeError> {
            let b = self.store.batch()?;
            b.put_meta(
                id,
                &BlockMeta {
                    height,
                    cumulative_work: [0; 32],
                    status: STATUS_INVALID,
                },
            )?;
            b.commit()?;
            Ok(())
        })();
        if let Err(e) = written {
            tracing::warn!("recording an invalid block: {e}");
        }
    }

    /// A live or durable verdict, including roots retained after a HISTORY rollback (D207).
    fn known_invalid(&self, rows: &kd_storage::Snapshot, id: &BlockId) -> Result<bool, NodeError> {
        if self.tree.get(id).is_some_and(|n| n.invalid)
            || rows.meta(id)?.is_some_and(|m| m.status == STATUS_INVALID)
        {
            return Ok(true);
        }
        match rows.meta_value(&history::rejected_key(id))?.as_deref() {
            None => Ok(false),
            Some([1]) => Ok(true),
            Some(_) => Err(NodeError::Corrupt),
        }
    }

    /// Forget a kept own transaction (rejected when it was submitted again).
    pub fn forget_own_tx(&mut self, txid: &[u8; ID_BYTES]) -> Result<(), NodeError> {
        let b = self.store.batch()?;
        b.remove_own_tx(txid)?;
        b.commit()?;
        self.own_txs.remove(txid);
        Ok(())
    }

    /// Crypto backend.
    pub fn crypto(&self) -> &C {
        &self.crypto
    }

    /// The crypto backend, shared (to check snapshot data without the node lock).
    pub fn crypto_handle(&self) -> Arc<C> {
        Arc::clone(&self.crypto)
    }

    /// Pending (not yet included) epoch proofs.
    pub fn pending_epoch_proofs(&self) -> impl Iterator<Item = &EpochProof> {
        self.pending_epoch.values().map(|(e, _)| e)
    }

    /// The snapshot base, if the node synced from a chain proof (05 §5.10).
    pub fn base(&self) -> Option<Base> {
        self.base
    }

    /// True if the best chain forks below the snapshot base: the node has to sync again from
    /// an older claimed boundary (05 §5.10). Re-evaluated on every call: once the branch that
    /// forked below the base no longer has the most work, no re-sync is needed (audit M-2).
    pub fn needs_resync(&self) -> bool {
        self.resync
            && self
                .base
                .is_some_and(|b| self.tree.ancestor(&self.tree.best(), b.height) != Some(b.id))
    }

    fn has_valid_tip(&self) -> bool {
        self.tree
            .get(&self.state.tip().id)
            .is_some_and(|tip| !tip.invalid)
    }

    /// The checkpoints and the minimum chain work this node enforces (D179).
    pub fn checkpoints(&self) -> &Checkpoints {
        &self.checkpoints
    }

    /// Sets the checkpoints of this release (D179). A stored main chain that contradicts one
    /// (a node that followed another chain before this release) leaves the main chain from
    /// the lowest contradicted checkpoint on: that block is invalid for this node, the state is
    /// rebuilt below it and the node follows the best chain without it (as Monero rolls its
    /// chain back below a checkpoint it contradicts); a node whose base is above that height
    /// syncs again ([`NodeCore::needs_resync`]).
    pub fn set_checkpoints(&mut self, c: Checkpoints) -> Result<(), NodeError> {
        self.checkpoints = c;
        let tip = self.state.tip().height;
        let mut wrong = None;
        for (h, id) in self.checkpoints.iter() {
            if h > tip {
                break;
            }
            match self.main_id_at(h)? {
                Some(m) if m != id => {
                    wrong = Some((h, m));
                    break;
                }
                _ => {}
            }
        }
        let Some((h, bad)) = wrong else {
            return Ok(());
        };
        tracing::error!(
            height = h,
            "the stored chain contradicts a checkpoint of this release: leaving it"
        );
        self.mark_block_invalid(&bad);
        match self.rebuild_to(h - 1) {
            Ok(()) => {}
            Err(NodeError::BaseDisconnected) => {
                self.resync = true;
                return Ok(());
            }
            Err(e) => return Err(e),
        }
        match self.reorg_to_best() {
            Ok(_) | Err(NodeError::DeepReorg(_)) => Ok(()),
            Err(e) => {
                tracing::warn!("after leaving a chain that contradicts a checkpoint: {e}");
                Ok(())
            }
        }
    }

    /// Whether a header `id` at `height` that attaches to the stored block `parent` breaks a
    /// checkpoint (D179): [`CHECKPOINT_MISMATCH`] (an invalid header for this node) if a
    /// checkpoint at `height` names another block, [`NodeError::BelowCheckpoint`] if it forks
    /// off the main chain below the highest checkpoint the main chain has passed.
    fn checkpoint_check(
        &self,
        rows: &kd_storage::Snapshot,
        parent: &BlockId,
        height: u64,
        id: &BlockId,
    ) -> Result<(), NodeError> {
        if !self.checkpoints.allows(height, id) {
            return Err(CHECKPOINT_MISMATCH);
        }
        let Some((cp, _)) = self.checkpoints.highest_at_most(self.state.tip().height) else {
            return Ok(());
        };
        // The main-chain block the header's branch forks from.
        let mut cur = *parent;
        let mut steps = 0u64;
        while !self.headers_in(rows).is_main(&cur)? {
            let Some(h) = self.tree.get(&cur) else {
                return Ok(());
            };
            cur = h.parent;
            steps += 1;
            if steps > self.undo_horizon.saturating_add(2 * 2000) {
                return Ok(());
            }
        }
        let fork = self.tree.get(&cur).map_or(0, |h| h.height);
        if fork < cp {
            return Err(NodeError::BelowCheckpoint);
        }
        Ok(())
    }

    fn target_after(&self, parent: &Header) -> U256 {
        asert::target_after(self.state.params(), parent.height, parent.timestamp)
    }

    /// RandomX key for a block at `height` whose parent is `parent`.
    pub fn seed_id(&self, height: u64, parent: &BlockId) -> Option<BlockId> {
        self.tree.ancestor(parent, kd_pow::seed_height(height))
    }

    /// Header, body and witnesses of a stored block; witnesses are `None` if they were pruned.
    fn load_block(
        &self,
        id: &BlockId,
    ) -> Result<(Header, BlockBody, Option<Vec<Witness>>), NodeError> {
        let r = self.store.read()?;
        let header = self.headers_in(&r).header(id)?.ok_or(NodeError::Corrupt)?;
        let body = BlockBody::decode(&r.block_data(id)?.ok_or(NodeError::Corrupt)?)
            .map_err(|_| NodeError::Corrupt)?;
        let witnesses = match r.witnesses(id)? {
            Some(wbytes) => {
                Some(decode_witnesses(&wbytes, body.txs.len()).map_err(|_| NodeError::Corrupt)?)
            }
            None if body.txs.is_empty() => Some(Vec::new()),
            None => None,
        };
        Ok((header, body, witnesses))
    }

    /// Enables pruning (05 §5.10): the witnesses of every block of epoch `E` and the epoch
    /// proofs of a claim of `E` are deleted once a claim of `E` or a later epoch is
    /// `prune_depth` blocks deep (the proofs of the highest claimed epoch are kept). Archival
    /// nodes leave it off.
    pub fn set_pruning(&mut self, on: bool) {
        self.prune = on;
        if on {
            self.prune_due(self.state.tip().height);
        }
    }

    /// Ceiling of the mempool capacity in weight units (`--mempool-max-weight`, D366); values
    /// below the floor `20 · Z` act as the floor. The pools are resized at once.
    pub fn set_pool_ceiling(&mut self, max_weight: u64) {
        self.pool_ceiling = max_weight;
        self.resize_pools();
    }

    /// Pool capacities follow the long-term median `M_L` of the next block (06 §6.3, D366):
    /// the mempool `clamp(20 · M_L, 20 · Z, ceiling)`, the stem pool
    /// `clamp(4 · M_L, 4 · Z, ceiling / 5)`. A lower capacity (after a reorganisation or a
    /// lower ceiling) evicts the lowest-priority entries as admission does.
    fn resize_pools(&mut self) {
        let z = self.state.params().full_reward_zone;
        let (m_l, _) = self.state.medians();
        let size = |per: u64, ceiling: u64| {
            let floor = z.saturating_mul(per);
            m_l.saturating_mul(per).min(ceiling).max(floor)
        };
        let (mp, sp) = (
            size(MEMPOOL_PER_ZONE, self.pool_ceiling),
            size(STEMPOOL_PER_ZONE, self.pool_ceiling / 5),
        );
        if self.mempool.max_weight() != mp {
            self.mempool.set_max_weight(mp);
        }
        if self.stempool.max_weight() != sp {
            self.stempool.set_max_weight(sp);
        }
    }

    /// `--state-only` (05 §5.10, 06 §6.9): no `HISTORY` replay; the base moves to newer claimed
    /// boundaries once they are `prune_depth` deep and the bodies at or below it are deleted.
    pub fn set_state_only(&mut self, on: bool) {
        self.state_only = on;
        if on {
            self.snapshot_rebuild = snapshot_rebuild::SnapshotRebuild::default();
            self.history.stop();
            if let Err(e) = self.drop_history_checkpoint() {
                tracing::warn!("deleting the HISTORY replay checkpoint: {e}");
            }
            self.prune_due(self.state.tip().height);
        }
    }

    /// Whether this node runs as `--state-only`.
    pub fn is_state_only(&self) -> bool {
        self.state_only
    }

    /// Whether the witnesses of `epoch` were pruned.
    pub fn is_epoch_pruned(&self, epoch: u64) -> bool {
        self.pruned_epochs.contains(&epoch)
    }

    /// Height of the main-chain block that claimed `epoch`.
    pub fn epoch_proof_height(&self, epoch: u64) -> Option<u64> {
        self.claim_heights.get(&epoch).copied()
    }

    /// Whether the node has checked the body of main-chain block `id` with every rule that
    /// does not concern the state (05 §5.10, D73): every block above the base was validated
    /// with all rules; those at or below it only once the `HISTORY` replay has passed them.
    pub fn is_verified(&self, id: &BlockId) -> bool {
        let Some(h) = self.tree.get(id).filter(|h| !h.invalid).map(|h| h.height) else {
            return false;
        };
        match self.base {
            Some(b) if h <= b.height && h > 0 => self.history.verified(h),
            _ => true,
        }
    }

    /// Metadata recording that `id` (at `height`) is invalid, if the header tree marks it so
    /// (written in the batch that removes it from the main chain).
    fn invalid_meta(&self, id: &BlockId, height: u64) -> Option<BlockMeta> {
        self.tree
            .get(id)
            .is_some_and(|n| n.invalid)
            .then_some(BlockMeta {
                height,
                cumulative_work: [0; 32],
                status: STATUS_INVALID,
            })
    }

    /// A disconnected block's epoch proof: pending again with the chain statement it was
    /// verified against when the block was connected (D63). `after_tip_change` keeps it only
    /// while that statement still matches the main chain: its statement depends on headers
    /// only (05 §5.10), so a proof of `E` stays valid when only its claiming block is replaced.
    /// A proof that becomes pending this way is noted for the network layer to announce
    /// (N14).
    fn return_epoch_proof(&mut self, e: &EpochProof, statement: ChainStatement) {
        if let std::collections::btree_map::Entry::Vacant(v) = self.pending_epoch.entry(e.epoch) {
            v.insert((e.clone(), statement));
            self.returned_epochs.insert(e.epoch);
        }
    }

    /// The pending epoch proofs that reorganisations returned to the pool since the last
    /// call and that are still pending (N14). The network layer announces them to its ready
    /// peers after the tip change, as it announces a proof on arrival (06 §6.3): a peer
    /// connected before the reorganisation that never held them (for example the miner of
    /// the winning branch) would otherwise never learn of them.
    pub fn take_returned_epoch_proofs(&mut self) -> Vec<EpochProof> {
        std::mem::take(&mut self.returned_epochs)
            .into_iter()
            .filter_map(|epoch| self.pending_epoch.get(&epoch).map(|(e, _)| e.clone()))
            .collect()
    }

    /// The chain statements of a block's epoch proofs on the current chain (before it is
    /// disconnected, while its claimed epochs are still complete and claimed).
    fn proof_statements(&self, body: &BlockBody) -> Vec<(EpochProof, ChainStatement)> {
        body.epoch_proofs
            .iter()
            .filter_map(|e| {
                self.state
                    .epoch_statement(&*self.crypto, e)
                    .map(|st| (e.clone(), st))
            })
            .collect()
    }

    /// Rebuilds the state at main-chain height `height` from the newest stored boundary at
    /// or below it (genesis if the node has every body) by replaying the stored main chain,
    /// and removes the blocks above it from the main chain, all in one storage batch.
    /// [`NodeError::BaseDisconnected`] if `height` is below the base and no boundary covers
    /// it.
    fn rebuild_to(&mut self, height: u64) -> Result<(), NodeError> {
        self.rebuild_to_recording_history_rejection(height, None, None)
    }

    fn rebuild_to_recording_history_rejection(
        &mut self,
        height: u64,
        rejected: Option<&BlockId>,
        startup_tip: Option<u64>,
    ) -> Result<(), NodeError> {
        // During corrective startup the state of the rejected tip was never constructed.
        let tip_h = startup_tip.unwrap_or(self.state.tip().height);
        let previous_epochs = if startup_tip.is_some() {
            let rows = self.store.read()?;
            self.headers_in(&rows)
                .main(tip_h)?
                .ok_or(NodeError::Corrupt)?
                .1
                .epochs_proven
        } else {
            self.state.epochs_proven()
        };
        self.rebuild_to_retaining_data(height, rejected, startup_tip)?;
        self.prune_settled_tip();
        self.note_rolled_back_proofs(previous_epochs);
        Ok(())
    }

    /// Publish a rebuilt prefix but keep retention cleanup for its settled caller.
    fn rebuild_to_retaining_data(
        &mut self,
        height: u64,
        rejected: Option<&BlockId>,
        startup_tip: Option<u64>,
    ) -> Result<(), NodeError> {
        let tip_h = startup_tip.unwrap_or(self.state.tip().height);
        let floor = self.base.map_or(0, |b| b.height);
        let from = self
            .boundaries
            .keys()
            .copied()
            .filter(|b| *b <= height && *b >= floor)
            .max();
        let from = match (from, self.base) {
            (Some(b), _) => b,
            (None, None) => 0,
            (None, Some(_)) => return Err(NodeError::BaseDisconnected),
        };
        let r = self.rebuild(from, height)?;
        let rows = self.store.read()?;
        let first = height.checked_add(1);
        if let Some(id) = rejected {
            let h = first.filter(|h| *h <= tip_h).ok_or(NodeError::Corrupt)?;
            if rows.main_at(h)? != Some(*id) {
                return Err(NodeError::Corrupt);
            }
        }
        let cache = self.prepare_main_cache(&rows, height)?;
        let detached = match first {
            Some(from) => self.prepare_detached_headers(&rows, from, tip_h)?,
            None => Vec::new(),
        };
        let new_tip = rows.main_at(height)?.ok_or(NodeError::Corrupt)?;
        let work_index = self.work_index_at(&rows, self.work_cursor(&rows, &new_tip)?)?;
        let stored = rows.nf_leaf_count()?;

        // Stream the removed bodies into one write transaction. Even a read error after
        // earlier detachments aborts the batch; no corrected state or proofs are live yet.
        let b = self.store.batch()?;
        let mut proofs = Vec::new();
        let mut removed = BTreeSet::new();
        if let Some(first) = first {
            let headers = self.headers_in(&rows);
            for h in (first..=tip_h).rev() {
                let id = rows.main_at(h)?.ok_or(NodeError::Corrupt)?;
                removed.insert(id);
                self.checked_work_fact(&rows, &id)?;
                let bytes = rows.block_data(&id)?.ok_or(NodeError::Corrupt)?;
                let body = if rejected.is_some() {
                    let header = headers.header(&id)?.ok_or(NodeError::Corrupt)?;
                    history::decode_bound_body(&header, &bytes)?
                } else {
                    BlockBody::decode(&bytes).map_err(|_| NodeError::Corrupt)?
                };
                b.unset_main(h)?;
                b.delete_sigma(h)?;
                if let Some(m) = self.invalid_meta(&id, h) {
                    b.put_meta(&id, &m)?;
                }
                if self.boundaries.contains_key(&h) {
                    b.delete_boundary(h)?;
                }
                for e in body.epoch_proofs.into_iter().rev() {
                    // D223 startup has no old tip state. Only return proofs compatible
                    // with the surviving prefix and its now-known replayed counts.
                    let statement = if startup_tip.is_some() {
                        r.state.chain_statement_for(&*self.crypto, &e).ok()
                    } else {
                        self.state.epoch_statement(&*self.crypto, &e)
                    };
                    if let Some(statement) = statement {
                        proofs.push((e, statement));
                    }
                }
            }
        }
        b.remove_canonical_indexes_owned_by(&removed)?;
        if let Some(id) = rejected {
            b.put_meta_value(&history::rejected_key(id), &[1])?;
            let rejected_height = first.ok_or(NodeError::Corrupt)?;
            tailproofs::clear_tail_rejection(&rows, &b, rejected_height, tip_h, id)?;
        }
        Self::write_state_mirror_for(&b, stored, &r.state)?;
        b.put_work_index(&work_index)?;
        drop(rows);
        b.commit()?;
        self.state = r.state;
        self.apply_main_cache(cache, detached);
        self.undo = r.undo;
        self.econ_undo = r.econ_undo;
        self.boundaries.retain(|b, _| *b <= height);
        self.claim_heights.retain(|_, h| *h <= height);
        self.pruned_epochs.clear();
        self.pruned_proofs.retain(|h| *h <= height);
        self.econ_cache.clear();
        // Detachments were staged from the tip down; return proofs in chain order.
        for (e, st) in proofs.into_iter().rev() {
            self.return_epoch_proof(&e, st);
        }
        Ok(())
    }

    /// Apply retention only to a checked and settled live tip, never a trial branch.
    fn prune_settled_tip(&mut self) {
        let tip = self.state.tip().height;
        let keep_from = tip.saturating_sub(self.undo_horizon);
        let tree = &self.tree;
        self.undo
            .retain(|id, _| tree.get(id).is_some_and(|node| node.height >= keep_from));
        if let Err(e) = self.sweep_settled_own_txs(tip) {
            tracing::warn!(%e, "retiring settled own transactions");
        }
        if let Err(e) = self.prune_boundaries(tip) {
            tracing::warn!("pruning boundary records: {e}");
        }
        self.prune_due(tip);
    }

    /// Prunes what is due at tip height `tip` (05 §5.10): witnesses of every claimed epoch
    /// whose claim is at least `prune_depth` deep; the epoch proofs of such claims (except
    /// those of the highest claimed epoch); for `--state-only`, the base moves and the bodies
    /// at or below it are deleted.
    fn prune_due(&mut self, tip: u64) {
        if self.prune {
            self.prune_witnesses(tip);
            self.prune_proofs(tip);
        }
        if self.state_only
            && let Err(e) = self.move_base(tip)
        {
            tracing::warn!("moving the state-only base: {e}");
        }
        if let Err(e) = self.sweep_side_blocks(tip, SWEEP_STEP) {
            tracing::warn!("deleting blocks off the main chain: {e}");
        }
    }

    /// A pruning mark ([`META_PRUNED_WITNESSES`], [`META_PRUNED_PROOFS`]): `(n, id)` if the
    /// main-chain block at `height_of(n)` is still `id` (the chain up to there is unchanged).
    fn pruning_mark(&self, key: &str, height_of: impl Fn(u64) -> Option<u64>) -> Option<u64> {
        let r = self.store.read().ok()?;
        let v = r.meta_value(key).ok()??;
        let n = u64::from_le_bytes(v.get(..8)?.try_into().ok()?);
        let id: BlockId = v.get(8..8 + ID_BYTES)?.try_into().ok()?;
        (v.len() == 8 + ID_BYTES && r.main_at(height_of(n)?).ok()?? == id).then_some(n)
    }

    /// Writes a pruning mark `(n, main-chain id at height_of(n))` into `b`.
    fn put_pruning_mark(
        &self,
        b: &kd_storage::WriteBatch,
        key: &str,
        n: u64,
        height: u64,
    ) -> Result<(), NodeError> {
        let id = self
            .store
            .read()?
            .main_at(height)?
            .ok_or(NodeError::Corrupt)?;
        let mut v = n.to_le_bytes().to_vec();
        v.extend_from_slice(&id);
        b.put_meta_value(key, &v)?;
        Ok(())
    }

    fn prune_witnesses(&mut self, tip: u64) {
        let p = self.state.params().clone();
        let (len, depth) = (p.epoch_len, p.prune_depth);
        // Every epoch up to the highest one whose claim is deep enough.
        let Some(top) = self
            .claim_heights
            .iter()
            .filter(|&(_, &c)| c.saturating_add(depth) <= tip)
            .map(|(&e, _)| e)
            .max()
        else {
            return;
        };
        // Epochs up to a valid mark were pruned before a restart (audit L5): no rewrite.
        if let Some(m) = self.pruning_mark(META_PRUNED_WITNESSES, |e| {
            kd_consensus::econ::last_of(&p, e)
        }) {
            self.pruned_epochs.extend(0..=m.min(top));
        }
        let due: Vec<u64> = (0..=top)
            .filter(|e| !self.pruned_epochs.contains(e))
            .collect();
        for e in due {
            let first = e.saturating_mul(len);
            let last = first.saturating_add(len - 1).min(tip);
            let done = (|| -> Result<(), NodeError> {
                let ids: Vec<BlockId> = {
                    let r = self.store.read()?;
                    (first..=last)
                        .map(|h| r.main_at(h))
                        .collect::<Result<Vec<_>, _>>()?
                        .into_iter()
                        .flatten()
                        .collect()
                };
                let b = self.store.batch()?;
                for id in &ids {
                    b.prune_witnesses(id)?;
                }
                // The mark covers a gap-free prefix of pruned epochs ending at a complete
                // epoch on the main chain.
                if (0..e).all(|x| self.pruned_epochs.contains(&x))
                    && let Some(l) = kd_consensus::econ::last_of(&p, e).filter(|l| *l <= tip)
                {
                    self.put_pruning_mark(&b, META_PRUNED_WITNESSES, e, l)?;
                }
                b.commit()?;
                Ok(())
            })();
            if done.is_ok() {
                self.pruned_epochs.insert(e);
            }
        }
    }

    fn prune_proofs(&mut self, tip: u64) {
        let depth = self.state.params().prune_depth;
        let highest = self.state.epochs_proven().checked_sub(1);
        // Claim heights → the epochs they claim.
        let mut by_height: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for (e, h) in &self.claim_heights {
            by_height.entry(*h).or_default().push(*e);
        }
        // Claims up to a valid mark were pruned before a restart (audit L5): no rewrite.
        let old_mark = self.pruning_mark(META_PRUNED_PROOFS, Some);
        if let Some(m) = old_mark {
            self.pruned_proofs
                .extend(by_height.keys().copied().filter(|h| *h <= m));
        }
        let heights: Vec<u64> = by_height.keys().copied().collect();
        for (h, epochs) in by_height {
            if h.saturating_add(depth) > tip
                || self.pruned_proofs.contains(&h)
                || epochs.iter().any(|e| Some(*e) == highest)
            {
                continue;
            }
            let done = (|| -> Result<(), NodeError> {
                let Some(id) = self.store.read()?.main_at(h)? else {
                    return Ok(());
                };
                let b = self.store.batch()?;
                if let Some(bytes) = self.store.read()?.block_data(&id)? {
                    let mut body = BlockBody::decode(&bytes).map_err(|_| NodeError::Corrupt)?;
                    if !body.epoch_proofs.is_empty() {
                        body.epoch_proofs.clear();
                        b.put_block_data(&id, &body.encode())?;
                    }
                }
                for e in &epochs {
                    b.remove_epoch_proof(*e)?;
                }
                b.commit()?;
                Ok(())
            })();
            if done.is_ok() {
                self.pruned_proofs.insert(h);
            }
        }
        // The mark: the highest claim height below which every claim was pruned.
        let mark = heights
            .iter()
            .take_while(|h| self.pruned_proofs.contains(h))
            .last()
            .copied();
        if let Some(m) = mark.filter(|m| old_mark.is_none_or(|o| o < *m)) {
            let written = (|| -> Result<(), NodeError> {
                let b = self.store.batch()?;
                self.put_pruning_mark(&b, META_PRUNED_PROOFS, m, m)?;
                b.commit()?;
                Ok(())
            })();
            if let Err(e) = written {
                tracing::warn!("recording the proof-pruning mark: {e}");
            }
        }
    }

    /// Deletes up to `max` stored blocks that are not on the main chain and lie deeper than
    /// any reorganisation reaches (`height + undo_horizon < tip`): side branches, orphaned and
    /// reorganised-out blocks and invalid ones keep their header, body, witnesses and
    /// statements only while the node could still switch to them (audit M2; on every node, as
    /// their witnesses would otherwise defeat pruning, 05 §5.10). Main-chain blocks below that
    /// depth only leave the height index. Remaining budget releases disposable live header
    /// leaves. Returns the combined number of disk-index entries and live nodes handled.
    fn sweep_side_blocks(&mut self, tip: u64, max: usize) -> Result<usize, NodeError> {
        let Some(limit) = tip.checked_sub(self.undo_horizon) else {
            return Ok(0);
        };
        // Reserve half the existing work budget for live headers before reading the disk
        // queue: neither backlogged phase can starve the other. Unused RAM work goes to
        // disk, and unused disk work can peel more leaves below.
        let stable = self.tree.best() == self.state.tip().id;
        let mut removed = if stable {
            self.tree
                .prune_side_leaves(limit, &self.state.tip().id, max / 2)
        } else {
            Vec::new()
        };
        for id in &removed {
            self.headers.remove(id);
        }
        let r = self.store.read()?;
        let rows = r.stored_blocks_below(limit, max.saturating_sub(removed.len()))?;
        let mut deleted = 0usize;
        if !rows.is_empty() {
            let b = self.store.batch()?;
            for (h, id) in &rows {
                if r.main_at(*h)? == Some(*id) {
                    b.forget_height(*h, id)?;
                } else {
                    b.delete_block(*h, id)?;
                    b.delete_meta_value(&stmt_key(id))?;
                    deleted += 1;
                }
            }
            drop(r);
            b.commit()?;
        } else {
            drop(r);
        }
        if deleted > 0 {
            tracing::debug!(deleted, "deleted stored blocks off the main chain");
        }
        // Do not release live headers mid-reorganization: a failed later connection can
        // still restore the old tip. The last successful connection reaches the selected
        // best and can collect leaves without breaking a restoration path.
        if stable {
            let extra = self.tree.prune_side_leaves(
                limit,
                &self.state.tip().id,
                max.saturating_sub(rows.len()).saturating_sub(removed.len()),
            );
            for id in &extra {
                self.headers.remove(id);
            }
            removed.extend(extra);
        }
        Ok(rows.len().saturating_add(removed.len()))
    }

    /// `--state-only`: move the base to the newest claimed boundary that is `prune_depth` deep
    /// and whose record is stored, then delete the bodies at or below it (05 §5.10).
    fn move_base(&mut self, tip: u64) -> Result<(), NodeError> {
        let p = self.state.params().clone();
        let proven = self.state.epochs_proven();
        let target = (0..proven).rev().find_map(|e| {
            let b = kd_consensus::econ::last_of(&p, e)?;
            (b.saturating_add(p.prune_depth) <= tip && self.boundaries.contains_key(&b))
                .then_some((e, b))
        });
        let Some((epoch, height)) = target else {
            return Ok(());
        };
        let from = self.base.map_or(1, |b| b.height + 1);
        if self.base.is_some_and(|b| b.height >= height) {
            return Ok(());
        }
        let id = self
            .store
            .read()?
            .main_at(height)?
            .ok_or(NodeError::Corrupt)?;
        let new = Base { height, id, epoch };
        let rows = self.store.read()?;
        self.ready_work_index(&rows)?;
        let b = self.store.batch()?;
        for h in from..=height {
            let bid = rows.main_at(h)?.ok_or(NodeError::Corrupt)?;
            self.checked_work_fact(&rows, &bid)?;
            // The transaction index and the statements of a deleted body go with it
            // (audit L12).
            if let Some(bytes) = rows.block_data(&bid)?
                && let Ok(body) = BlockBody::decode(&bytes)
            {
                for t in &body.txs {
                    b.unindex_tx(&ids::txid(t))?;
                }
            }
            b.delete_meta_value(&stmt_key(&bid))?;
            b.delete_block_data(&bid)?;
            b.prune_witnesses(&bid)?;
            b.put_meta(
                &bid,
                &BlockMeta {
                    height: h,
                    cumulative_work: [0; 32],
                    status: STATUS_BELOW_BASE,
                },
            )?;
        }
        b.put_meta_value(META_BASE, &new.encode())?;
        history::clear_replay(&b)?;
        drop(rows);
        b.commit()?;
        tracing::info!(height, epoch, "state-only base moved");
        self.base = Some(new);
        self.history.reset(false);
        Ok(())
    }

    /// True if the block (header and stored body) is known, on any branch.
    pub fn has_block(&self, id: &BlockId) -> bool {
        self.tree.get(id).is_some()
    }

    /// Id of the main-chain block at `height`.
    pub fn main_id_at(&self, height: u64) -> Result<Option<BlockId>, NodeError> {
        Ok(self.store.read()?.main_at(height)?)
    }

    /// True if a known header is on the main chain; storage failure stays a local error.
    pub fn is_main(&self, id: &BlockId) -> Result<bool, NodeError> {
        let rows = self.store.read()?;
        self.headers_in(&rows).is_main(id)
    }

    /// Block locator of the main chain (spec 06 §6.7 `GetHeaders`): the tip, then ids spaced
    /// exponentially further apart, ending with genesis; at most `max` ids, newest first.
    pub fn locator(&self, max: usize) -> Vec<BlockId> {
        let tip = self.state.tip();
        let mut out = Vec::new();
        let mut h = tip.height;
        let mut step = 1u64;
        while out.len() + 1 < max.max(2) {
            if let Some(id) = self.main_id_at(h).ok().flatten() {
                out.push(id);
            }
            if h == 0 {
                return out;
            }
            if out.len() >= 10 {
                step = step.saturating_mul(2);
            }
            h = h.saturating_sub(step);
        }
        let genesis = self.tree.genesis();
        if out.last() != Some(&genesis) {
            out.push(genesis);
        }
        out
    }

    /// Main-chain headers after the first locator id found on the main chain (genesis if
    /// none), up to and including `stop` (all zero = no stop), at most `max`.
    pub fn headers_after(
        &self,
        locator: &[BlockId],
        stop: &BlockId,
        max: usize,
    ) -> Result<Vec<Header>, NodeError> {
        let rows = self.store.read()?;
        let view = self.headers_in(&rows);
        let mut start = 0;
        for id in locator {
            if view.is_main(id)? {
                start = view.header(id)?.ok_or(NodeError::Corrupt)?.height;
                break;
            }
        }
        let tip = self.state.tip().height;
        let mut out = Vec::new();
        let mut height = start.saturating_add(1);
        while height <= tip && out.len() < max {
            let (id, header) = view.main(height)?.ok_or(NodeError::Corrupt)?;
            out.push(header);
            if id == *stop {
                break;
            }
            height += 1;
        }
        Ok(out)
    }

    /// Header and permanent body of a known block, observed against one storage snapshot.
    /// A missing body remains unavailable; missing/corrupt cold main headers are local errors.
    pub fn block_data(&self, id: &BlockId) -> Result<Option<(Header, BlockBody)>, NodeError> {
        let rows = self.store.read()?;
        let Some(header) = self.headers_in(&rows).header(id)? else {
            return Ok(None);
        };
        let Some(bytes) = rows.block_data(id)? else {
            return Ok(None);
        };
        let body = BlockBody::decode(&bytes).map_err(|_| NodeError::Corrupt)?;
        Ok(Some((header, body)))
    }

    /// Witnesses of a stored block (`None` if unknown or pruned).
    pub fn block_witnesses(&self, id: &BlockId) -> Result<Option<Vec<Witness>>, NodeError> {
        let r = self.store.read()?;
        let (Some(data), Some(wbytes)) = (r.block_data(id)?, r.witnesses(id)?) else {
            return Ok(None);
        };
        let body = BlockBody::decode(&data).map_err(|_| NodeError::Corrupt)?;
        let ws = decode_witnesses(&wbytes, body.txs.len()).map_err(|_| NodeError::Corrupt)?;
        Ok(Some(ws))
    }

    /// Transactions of the last connected main-chain blocks ([`recent`]).
    pub fn recent_txs(&self) -> &recent::RecentTxs {
        &self.recent
    }

    /// The pending (not yet included) epoch proof for `epoch`, if any.
    pub fn pending_epoch_proof(&self, epoch: u64) -> Option<&EpochProof> {
        self.pending_epoch.get(&epoch).map(|(e, _)| e)
    }

    /// Transaction statements of a main-chain block (for aggregators).
    pub fn block_statements(&self, id: &BlockId) -> Result<Vec<TxStatement>, NodeError> {
        let r = self.store.read()?;
        match r.meta_value(&stmt_key(id))? {
            Some(b) => TxStatement::decode_list(&b).map_err(|_| NodeError::Corrupt),
            None => Ok(Vec::new()),
        }
    }

    /// The header-derived state after the stored block `id` (main chain within the undo
    /// records, or a stored side branch forking there), from the cache or rebuilt; with
    /// `rebuild`, also below the undo records from the stored headers (`O(height)`: only for
    /// blocks of a branch whose checked headers have more work than the best chain).
    pub(crate) fn econ_at(&self, id: &BlockId, rebuild: bool) -> Result<Option<Econ>, NodeError> {
        if *id == self.state.tip().id {
            return Ok(Some(self.state.econ().clone()));
        }
        if let Some((_, econ)) = self.econ_cache.iter().find(|(x, _)| x == id) {
            return Ok(Some(econ.clone()));
        }
        let rows = self.store.read()?;
        let view = self.headers_in(&rows);
        let Some(header) = view.header(id)? else {
            return Ok(None);
        };
        let height = header.height;
        if view.is_main(id)? {
            let mut econ = self.state.econ().clone();
            for h in (height + 1..=self.state.tip().height).rev() {
                let bid = rows.main_at(h)?.ok_or(NodeError::Corrupt)?;
                let undo = match self.undo.get(&bid).map(|undo| undo.econ().clone()) {
                    Some(undo) => undo,
                    None => match self.econ_undo.get(&bid) {
                        Some(undo) => undo.clone(),
                        None if rebuild => {
                            drop(rows);
                            return self.main_header_state(height).map(|value| Some(value.0));
                        }
                        None => return Ok(None),
                    },
                };
                econ.undo(undo);
            }
            return Ok(Some(econ));
        }
        let mut branch = Vec::new();
        let mut current = *id;
        while !view.is_main(&current)? {
            let Some(header) = view.header(&current)? else {
                return Ok(None);
            };
            current = header.prev_id;
            branch.push(header);
            if branch.len() as u64 > self.undo_horizon + 2 * 2000 {
                return Ok(None);
            }
        }
        drop(rows);
        let Some(mut econ) = self.econ_at(&current, rebuild)? else {
            return Ok(None);
        };
        for header in branch.iter().rev() {
            if econ
                .advance(self.state.params(), &*self.crypto, header)
                .is_err()
            {
                return Ok(None);
            }
        }
        Ok(Some(econ))
    }

    fn cache_econ(&mut self, id: BlockId, econ: Econ) {
        self.econ_cache.retain(|(x, _)| *x != id);
        self.econ_cache.push_back((id, econ));
        while self.econ_cache.len() > ECON_CACHE {
            self.econ_cache.pop_front();
        }
    }

    /// Header checks that need no body, for a chain of headers `hs` (each extending the
    /// previous) that attaches either to a stored block or to the end of `attach`, a chain of
    /// already checked headers (oldest first) whose first parent is stored: parent known and
    /// valid, consecutive heights, timestamp rules (median time past, `2^40`, FTL), the
    /// ASERT target and the economic header rules 2–5 of 05 §5.4 (on the header-derived state
    /// of the branch, 06 §6.8). Returns the proof-of-work checks of `hs` (run them with
    /// [`PowJob::check`], possibly without the node lock). On failure, the index into `hs`
    /// of the first bad header.
    pub fn header_jobs(
        &mut self,
        attach: &[Header],
        hs: &[Header],
    ) -> Result<Vec<PowJob>, (usize, NodeError)> {
        self.header_jobs_with(attach, hs, false)
    }

    /// [`NodeCore::header_jobs`]; `rebuild`: the header state at a fork below the undo
    /// records may be rebuilt from the stored headers.
    fn header_jobs_with(
        &mut self,
        attach: &[Header],
        hs: &[Header],
        rebuild: bool,
    ) -> Result<Vec<PowJob>, (usize, NodeError)> {
        let Some(first) = attach.first().or(hs.first()) else {
            return Ok(Vec::new());
        };
        let base_id = first.prev_id;
        let rows = self
            .store
            .read()
            .map_err(|error| (0, NodeError::Store(error)))?;
        let Some(base) = self
            .headers_in(&rows)
            .header(&base_id)
            .map_err(|error| (0, error))?
        else {
            let error = crate::chain::expired_parent_depth(
                first.height,
                self.state.tip().height,
                self.undo_horizon,
            )
            .map_or(NodeError::Orphan, NodeError::DeepReorg);
            return Err((0, error));
        };
        if self.tree.get(&base_id).is_none_or(|n| n.invalid) {
            return Err((0, NodeError::Chain(ChainError::InvalidParent)));
        }
        // The header-derived state where `hs` attaches: cached at the end of `attach`, or
        // rebuilt at the stored base and advanced over `attach`.
        let attach_end = attach.last().map_or(base_id, ids::block_id);
        let cached = self
            .econ_cache
            .iter()
            .find(|(x, _)| *x == attach_end)
            .map(|(_, e)| e.clone());
        let skip_attach = cached.is_some();
        let available = match cached {
            Some(econ) => Some(econ),
            None => self
                .econ_at(&base_id, rebuild)
                .map_err(|error| (0, error))?,
        };
        let Some(mut econ) = available else {
            return Err((0, NodeError::NoHeaderState));
        };
        // Timestamps of the stored ancestors (median-time-past window), oldest first.
        let mut ts: VecDeque<u64> = VecDeque::new();
        {
            let mut cur = base.clone();
            loop {
                ts.push_front(cur.timestamp);
                if ts.len() >= MTP_WINDOW || cur.height == 0 {
                    break;
                }
                match self
                    .headers_in(&rows)
                    .header(&cur.prev_id)
                    .map_err(|error| (0, error))?
                {
                    Some(parent) => cur = parent,
                    None => break,
                }
            }
        }
        // Checkpoints (D179): a fork off the main chain below a passed checkpoint is refused.
        if let Some(h0) = attach.first().or(hs.first()) {
            match self.checkpoint_check(&rows, &base_id, h0.height, &ids::block_id(h0)) {
                // Only a checkpoint mismatch of the already-checked attach segment is
                // deferred. A local membership/read error must never bypass this check.
                Err(NodeError::BadHeader(CHECKPOINT_REASON)) if !attach.is_empty() => {}
                Err(error) => return Err((0, error)),
                Ok(()) => {}
            }
        }
        let params = self.state.params().clone();
        let ftl = u64::try_from(params.ftl).unwrap_or(0);
        let latest = (self.clock)().saturating_add(ftl);
        let mut chain_ids: Vec<BlockId> = Vec::with_capacity(attach.len() + hs.len());
        let mut parent = &base;
        let mut parent_id = base_id;
        let mut jobs = Vec::with_capacity(hs.len());
        for (i, h) in attach.iter().chain(hs).enumerate() {
            let k = i.saturating_sub(attach.len());
            if h.prev_id != parent_id {
                return Err((k, NodeError::BadHeader("headers are not a chain")));
            }
            if parent.height.checked_add(1) != Some(h.height) {
                return Err((k, NodeError::BadHeader("height")));
            }
            if i >= attach.len() {
                // A header at a checkpoint height must be the checkpoint's block (D179).
                if !self.checkpoints.allows(h.height, &ids::block_id(h)) {
                    return Err((k, CHECKPOINT_MISMATCH));
                }
                let recent: Vec<u64> = ts.iter().copied().collect();
                if kd_consensus::time::check_timestamp(h.timestamp, &recent).is_err() {
                    return Err((k, NodeError::BadHeader("timestamp")));
                }
                if h.timestamp > latest {
                    return Err((k, NodeError::Future));
                }
                let seed_h = kd_pow::seed_height(h.height);
                let seed = if seed_h <= base.height {
                    self.tree.ancestor(&base_id, seed_h)
                } else {
                    usize::try_from(seed_h - base.height - 1)
                        .ok()
                        .and_then(|j| chain_ids.get(j).copied())
                };
                let Some(seed) = seed else {
                    return Err((k, NodeError::BadHeader("seed")));
                };
                jobs.push(PowJob {
                    seed: kd_pow::rx_key(&seed),
                    blob: h.encode(),
                    target: self.target_after(parent),
                });
            }
            // The economic header rules (05 §5.4 rules 2–5) on the branch's header state.
            if (i >= attach.len() || !skip_attach)
                && let Err(e) = econ.advance(&params, &*self.crypto, h)
            {
                tracing::debug!("header {} fails a header rule: {e}", h.height);
                return Err((k, NodeError::BadHeader("economic header rule")));
            }
            ts.push_back(h.timestamp);
            if ts.len() > MTP_WINDOW {
                ts.pop_front();
            }
            parent_id = ids::block_id(h);
            chain_ids.push(parent_id);
            parent = h;
        }
        if !hs.is_empty() {
            self.cache_econ(parent_id, econ);
        }
        Ok(jobs)
    }

    /// Cheap check of a header whose parent is stored, without storing anything: parent
    /// known and valid, height, timestamp bounds, FTL, the economic header rules and proof of
    /// work against the ASERT target after the parent. Returns the cumulative work of the
    /// chain it would end.
    pub fn check_header(&mut self, header: &Header) -> Result<U256, NodeError> {
        if self.tree.get(&ids::block_id(header)).is_some() {
            return Err(NodeError::Duplicate);
        }
        let jobs = self
            .header_jobs(&[], std::slice::from_ref(header))
            .map_err(|(_, e)| e)?;
        let job = jobs.first().ok_or(NodeError::Corrupt)?;
        if !job.check(&*self.pow)? {
            return Err(NodeError::BadHeader("insufficient proof of work"));
        }
        let parent = self
            .cumulative_work(&header.prev_id)
            .ok_or(NodeError::Orphan)?;
        Ok(parent.saturating_add(job.work()))
    }

    /// Submit a block received from the network or the miner.
    ///
    /// A block that does not become the tip is stored only if its branch is within
    /// `undo_horizon` blocks of work of the best chain (otherwise [`NodeError::LowWork`]).
    pub fn submit_block(
        &mut self,
        header: Header,
        body: BlockBody,
        witnesses: Vec<Witness>,
    ) -> Result<SubmitOutcome, NodeError> {
        self.submit_block_with(header, body, witnesses, None)
    }

    /// [`NodeCore::submit_block`] for a block on a branch whose headers (already checked,
    /// including proof of work) end with cumulative work `branch_work`: if that exceeds the
    /// best chain, the block is stored whatever its own cumulative work (the branch is being
    /// downloaded block by block).
    pub fn submit_block_on_branch(
        &mut self,
        header: Header,
        body: BlockBody,
        witnesses: Vec<Witness>,
        branch_work: U256,
    ) -> Result<SubmitOutcome, NodeError> {
        self.submit_block_with(header, body, witnesses, Some(branch_work))
    }

    /// Missing proofs are allowed only for claims covered by a certificate on this branch.
    fn proofs_optional(&self, header: &Header) -> bool {
        header
            .epochs_proven
            .checked_sub(1)
            .is_some_and(|last| self.covered_epoch_for(&header.prev_id, last).is_some())
    }

    /// An exact resubmission can service a local retry, never replace stored data.
    fn retry_retained_block(
        &mut self,
        id: BlockId,
        header: &Header,
        body: &BlockBody,
        witnesses: &[Witness],
    ) -> Result<SubmitOutcome, NodeError> {
        let now = Instant::now();
        if self
            .retained_fork_retry
            .is_none_or(|retry| retry.id != id || now < retry.after)
            || self.resync
            || self.state.tip().id == id
            || self.tree.best() != id
        {
            return Err(NodeError::Duplicate);
        }
        // Bound even the stored-payload read before testing equality.
        self.retained_fork_retry = Some(RetainedForkRetry {
            id,
            after: now + RETAINED_RETRY_INTERVAL,
        });
        match self.load_block(&id) {
            Ok((h, b, w)) if h == *header && b == *body && w.as_deref() == Some(witnesses) => {}
            Ok(_) => return Err(NodeError::Duplicate),
            Err(error) => {
                tracing::debug!(%error, "retained block unavailable for local retry");
                return Err(NodeError::Duplicate);
            }
        }
        match self.reorg_to_best() {
            Ok(outcome) if self.state.tip().id == id => Ok(outcome),
            Ok(_) => Err(NodeError::Duplicate),
            Err(error) => {
                // The retry applied our earlier stored branch, not new peer data.
                tracing::debug!(%error, "local retry of retained canonical candidate failed");
                Err(NodeError::Duplicate)
            }
        }
    }

    fn submit_block_with(
        &mut self,
        header: Header,
        body: BlockBody,
        witnesses: Vec<Witness>,
        branch_work: Option<U256>,
    ) -> Result<SubmitOutcome, NodeError> {
        let id = ids::block_id(&header);
        if self.tree.get(&id).is_some() {
            return self.retry_retained_block(id, &header, &body, &witnesses);
        }
        // Found invalid before a restart (audit L2): not validated again.
        if self.known_invalid(&self.store.read()?, &id)? {
            return Err(NodeError::BadHeader("block known to be invalid"));
        }
        let Some(parent) = self.header(&header.prev_id)? else {
            return Err(crate::chain::expired_parent_depth(
                header.height,
                self.state.tip().height,
                self.undo_horizon,
            )
            .map_or(NodeError::Orphan, NodeError::DeepReorg));
        };
        let claims = header.epochs_proven.saturating_sub(parent.epochs_proven);
        let work = asert::work(self.target_after(&parent));
        // Side branches far behind the best chain are not stored (spec 06 §6.8); checked
        // before anything else (their header state may not even be kept).
        let cumulative = self
            .cumulative_work(&header.prev_id)
            .ok_or(NodeError::Orphan)?
            .saturating_add(work);
        let best = self.best_work();
        // D179: no block of a chain below the release's minimum chain work, unless its branch
        // is known to lead to it (the download passes the branch's work, which a checkpoint on
        // it raises); a compact block or a miner's block on such a chain is not stored.
        if branch_work.unwrap_or(U256::ZERO).max(cumulative) < self.checkpoints.min_work() {
            return Err(NodeError::LowWork);
        }
        let promising = branch_work.is_some_and(|w| w > best);
        if cumulative <= best && !promising {
            // Margin: the work of the deepest reorg the node accepts (`undo_horizon` blocks at
            // this block's target), so every branch it could still switch to is kept.
            let margin = work.saturating_mul(U256::from(self.undo_horizon));
            if cumulative.saturating_add(margin) < best {
                return Err(NodeError::LowWork);
            }
        }
        let jobs = self
            .header_jobs_with(&[], std::slice::from_ref(&header), promising)
            .map_err(|(_, e)| e)?;
        let job = jobs.first().ok_or(NodeError::Corrupt)?;
        if !job.check(&*self.pow)? {
            return Err(NodeError::BadHeader("insufficient proof of work"));
        }
        // The roots bind the body to the header: after this check, a failure of the block is
        // a property of the block, not of the peer that sent it. A claiming block may come
        // without its epoch proofs (a peer pruned them, 06 §6.7): accepted only where the
        // chain proof of the base covers its claims (05 §5.10 step 4). An in-memory body that
        // its canonical encoding does not round-trip to (only possible through the in-process
        // API) would be validated as something other than what the roots commit to, so it is
        // refused before its id can be marked invalid.
        let body_bytes = body.encode();
        let proofs_missing = claims > 0 && body.epoch_proofs.is_empty();
        if BlockBody::decode(&body_bytes).ok().as_ref() != Some(&body)
            || witnesses.len() != body.txs.len()
            || ids::witness_root(&body, &witnesses) != header.witness_root
            || ids::tx_root(&body) != header.tx_root
            || (!proofs_missing && ids::epoch_root(&body) != header.epoch_root)
        {
            return Err(NodeError::BadBody);
        }
        // A header that claims epochs but commits to an empty list of epoch proofs is invalid
        // (body rule 1: `epoch_root` is the root over its `k_h > 0` proofs); without this check
        // a body without proofs would match it and could never be invalidated (audit L-9).
        if proofs_missing && header.epoch_root == ids::epoch_root(&body) {
            return Err(NodeError::Invalid(BlockError::Root("epoch_root")));
        }
        if proofs_missing && !self.proofs_optional(&header) {
            self.note_proof_debt(id, &header);
            return Err(NodeError::EpochProofsRequired);
        }
        {
            let rows = self.store.read()?;
            self.ready_work_index(&rows)?;
            drop(rows);
            let b = self.store.batch()?;
            b.put_header(
                &id,
                &header.encode(),
                &BlockMeta {
                    height: header.height,
                    cumulative_work: [0; 32],
                    status: STATUS_BODY,
                },
            )?;
            b.put_block_data(&id, &body_bytes)?;
            b.put_witnesses(&id, &encode_witnesses(&witnesses))?;
            b.put_work_fact(&id, &work_index::fact(&header, cumulative))?;
            b.commit()?;
        }
        let became_best = self.tree.insert(id, header.prev_id, header.height, work)?;
        self.headers.insert(id, header);
        if !became_best {
            return Ok(SubmitOutcome::SideBranch);
        }
        self.reorg_to_best()
    }

    fn connect(&mut self, id: &BlockId) -> Result<(), NodeError> {
        let (header, body, witnesses) = self.load_block(id)?;
        let seed = self
            .seed_id(header.height, &header.prev_id)
            .ok_or(NodeError::Corrupt)?;
        // A hasher that cannot run now is a local, retryable failure (`PowUnavailable`), never
        // recorded as invalidity (audit consensus M1).
        let pow = self
            .pow
            .pow_hash(&kd_pow::rx_key(&seed), &header.encode())?;
        let h = header.height;
        let parent_ep = self.header(&header.prev_id)?.map_or(0, |p| p.epochs_proven);
        let statements: Vec<TxStatement> = body
            .txs
            .iter()
            .map(|t| self.state.tx_statement(h, t).map(|(s, _)| s))
            .collect::<Result<_, _>>()
            .unwrap_or_default();
        let input = BlockInput {
            header: &header,
            body: &body,
            witnesses: witnesses.as_deref().unwrap_or(&[]),
            pow_hash: &pow,
        };
        // Blocks are stored with their witnesses; a block without them was validated by this
        // node before and pruned (never reconnected by a reorg within the undo horizon). A block
        // connected on top of the base: the epochs up to the base's are covered by its chain
        // proof, claim by claim (05 §5.10 step 4, audit consensus H1).
        let covered = if header.epochs_proven > parent_ep {
            self.covered_epoch_for(&header.prev_id, parent_ep)
        } else {
            None
        };
        let mode = match (&witnesses, covered) {
            (None, _) => Validation::WithoutWitnesses,
            (Some(_), Some(covered)) => Validation::FullProofsOptional { covered },
            (Some(_), None) => Validation::Full,
        };
        // A claiming block stored without its epoch proofs that this node cannot accept so
        // (any more): its proofs are missing, the block is not invalid (audit consensus L2).
        if witnesses.is_some()
            && header.epochs_proven > parent_ep
            && body.epoch_proofs.is_empty()
            && covered.is_none_or(|e| header.epochs_proven > e.saturating_add(1))
        {
            return Err(NodeError::EpochProofsRequired);
        }
        // Proofs the pools verified against the same statement are not verified again under
        // the node lock (audit L4): the block's transaction must be the pool entry itself
        // (same wtxid), and the verifier still compares statement and proof.
        let mut known: Vec<(&TxStatement, &Proof)> = Vec::new();
        // The other proofs are verified in parallel when the sequential loop asks for the first
        // one (after every cheaper rule), against the statements `validate` computes with the
        // same function on the same state; only identical pairs are taken (D365, see
        // `preverify`).
        let mut unseen: Vec<(&TxStatement, &Proof)> = Vec::new();
        if let Some(ws) = &witnesses {
            for (i, (t, w)) in body.txs.iter().zip(ws).enumerate() {
                let txid = ids::txid(t);
                let pooled = self
                    .mempool
                    .get(&txid)
                    .or_else(|| self.stempool.get(&txid))
                    .filter(|e| e.wtxid == ids::wtxid(t, w))
                    .and_then(|e| e.witness.proofs.first().map(|p| (&e.statement, p)));
                match pooled {
                    Some(k) => known.push(k),
                    None => {
                        if let (Some(s), Some(p)) = (statements.get(i), w.proofs.first()) {
                            unseen.push((s, p));
                        }
                    }
                }
            }
        }
        // One unseen proof gains nothing from a batch: the loop verifies it as before.
        let batch = (unseen.len() > 1).then(|| preverify::Batch::new(&self.par_verifier, unseen));
        let verifier = preverify::Preverified {
            inner: &*self.verifier,
            known,
            batch,
        };
        let undo = self
            .state
            .apply_block_with(&*self.crypto, &verifier, input, mode)?;
        let txids: Vec<[u8; ID_BYTES]> = body.txs.iter().map(ids::txid).collect();
        let boundary_now = self.state.params().epoch_len.max(1);
        let is_boundary = (h + 1).is_multiple_of(boundary_now);
        let stored = (|| -> Result<(), NodeError> {
            let rows = self.store.read()?;
            let work_index = self.work_index_at(&rows, self.work_cursor(&rows, id)?)?;
            drop(rows);
            let b = self.store.batch()?;
            b.set_main(h, id)?;
            // Mirror of the proven state (05 §5.3): σ_h, changed nullifier leaves, queue slot.
            b.put_sigma(h, &self.state.sigma().encode())?;
            let tree = self.state.nullifier_tree();
            for i in undo.nf_touched() {
                match tree.leaf(i) {
                    Some(l) => b.put_nf_leaf(i, &l.encode())?,
                    None => b.delete_nf_leaf(i)?,
                }
            }
            // The `next` fields that boundaries before this block still need (06 §6.9).
            for (i, old) in undo.nf_restored() {
                let Some(old) = old else { continue };
                for (bh, count) in &self.boundaries {
                    if i < *count {
                        b.log_next(*bh, i, &old.next)?;
                    }
                }
            }
            let slot = undo.cbq_slot();
            if let Some(q) = self.state.coinbase_queue().slot(slot) {
                b.put_cbq_slot(slot as u64, &q)?;
            }
            for (i, t) in txids.iter().enumerate() {
                b.index_tx(t, id, u32::try_from(i).unwrap_or(u32::MAX))?;
            }
            for e in &body.epoch_proofs {
                b.put_epoch_proof(e.epoch, id, &e.encode())?;
            }
            b.put_meta_value(&stmt_key(id), &TxStatement::encode_list(&statements))?;
            b.put_meta(
                id,
                &BlockMeta {
                    height: h,
                    cumulative_work: [0; 32],
                    status: STATUS_VALID,
                },
            )?;
            b.put_work_index(&work_index)?;
            if is_boundary {
                let rec = boundary::Record::of_tip(&self.state, &*self.crypto);
                b.put_boundary(h, &rec.encode())?;
            }
            b.commit()?;
            Ok(())
        })();
        if let Err(e) = stored {
            self.state.undo_block(&*self.crypto, undo);
            return Err(e);
        }
        if is_boundary {
            self.boundaries
                .insert(h, self.state.nullifier_tree().count());
        }
        self.undo.insert(*id, undo);
        if let Some(w) = &witnesses {
            self.recent.push(*id, &body, w, &statements);
        }
        for e in parent_ep..header.epochs_proven {
            self.claim_heights.insert(e, h);
        }
        if header.epochs_proven > parent_ep && body.epoch_proofs.is_empty() {
            // Accepted without its epoch proofs (05 §5.10 step 4): fetched later (D115).
            self.note_missing_proofs(h, *id);
        }
        let nfs: Vec<Digest> = body
            .txs
            .iter()
            .flat_map(|t| t.nullifiers.iter().copied())
            .collect();
        self.mempool.remove_for_block(&txids, &nfs);
        self.stempool.remove_for_block(&txids, &nfs);
        for e in parent_ep..header.epochs_proven {
            self.pending_epoch.remove(&e);
        }
        self.cache_connected_header(*id, &header);
        Ok(())
    }

    fn disconnect(&mut self, id: &BlockId) -> Result<Vec<(Tx, Witness)>, NodeError> {
        let tip = self.state.tip();
        if tip.id != *id {
            return Err(NodeError::Corrupt);
        }
        let (header, body, witnesses) = self.load_block(id)?;
        let h = header.height;
        let rows = self.store.read()?;
        if h != tip.height || rows.main_at(h)? != Some(*id) {
            return Err(NodeError::Corrupt);
        }
        let cache = self.prepare_main_cache(&rows, h.checked_sub(1).ok_or(NodeError::Corrupt)?)?;
        let parent_ep = self
            .headers_in(&rows)
            .header(&header.prev_id)?
            .map_or(0, |p| p.epochs_proven);
        let work_index = self.work_index_at(&rows, self.work_cursor(&rows, &header.prev_id)?)?;
        drop(rows);
        let undo = self.undo.remove(id).ok_or(NodeError::Corrupt)?;
        let statements = self.proof_statements(&body);
        let committed = (|| -> Result<(), NodeError> {
            let b = self.store.batch()?;
            b.unset_main(h)?;
            b.delete_sigma(h)?;
            for (i, leaf) in undo.nf_restored() {
                match leaf {
                    Some(l) => b.put_nf_leaf(i, &l.encode())?,
                    None => b.delete_nf_leaf(i)?,
                }
            }
            let (slot, q) = undo.cbq_restored();
            b.put_cbq_slot(slot as u64, &q)?;
            if let Some(m) = self.invalid_meta(id, h) {
                b.put_meta(id, &m)?;
            }
            for t in &body.txs {
                b.unindex_tx(&ids::txid(t))?;
            }
            for e in &body.epoch_proofs {
                b.remove_epoch_proof(e.epoch)?;
            }
            if self.boundaries.contains_key(&h) {
                b.delete_boundary(h)?;
            }
            b.put_work_index(&work_index)?;
            b.commit()?;
            Ok(())
        })();
        if let Err(e) = committed {
            self.undo.insert(*id, undo);
            return Err(e);
        }
        self.state.undo_block(&*self.crypto, undo);
        self.apply_main_cache(cache, Vec::new());
        self.boundaries.remove(&h);
        for e in parent_ep..header.epochs_proven {
            self.claim_heights.remove(&e);
        }
        self.pruned_proofs.remove(&h);
        // The proofs were verified against these statements when the block was connected:
        // they are pending again (D63).
        for (e, st) in statements {
            self.return_epoch_proof(&e, st);
        }
        // The blocks of this epoch change: prune it again once a new proof is deep enough.
        let epoch = h / self.state.params().epoch_len.max(1);
        self.pruned_epochs.remove(&epoch);
        // Transactions without witnesses (pruned) cannot go back to the mempool.
        Ok(match witnesses {
            Some(w) => body.txs.into_iter().zip(w).collect(),
            None => Vec::new(),
        })
    }

    /// Deletes the boundary records that are no longer kept at tip height `tip` (06 §6.9):
    /// a node keeps the boundaries within `undo_horizon + EPOCH_LEN` of the tip (its restart
    /// and rebuild points, and the claimed boundaries it serves), every boundary from the
    /// highest claimed one on (they are claimed later; D90), its base, and for `EPOCH_LEN`
    /// blocks after a block claims a newer epoch the boundary that was the highest claimed one
    /// before it (a non-consensus grace for long snapshot downloads, audit L-8).
    fn prune_boundaries(&mut self, tip: u64) -> Result<(), NodeError> {
        let p = self.state.params();
        let window = tip.saturating_sub(self.undo_horizon.saturating_add(p.epoch_len));
        let claimed = self
            .state
            .epochs_proven()
            .checked_sub(1)
            .and_then(|e| kd_consensus::econ::last_of(p, e));
        let base = self.base.map(|b| b.height);
        let grace = self.grace_boundary(tip);
        let drop: Vec<u64> = self
            .boundaries
            .keys()
            .copied()
            .filter(|b| {
                *b < window
                    && claimed.is_some_and(|c| *b < c)
                    && Some(*b) != base
                    && Some(*b) != grace
            })
            .collect();
        if drop.is_empty() {
            return Ok(());
        }
        let b = self.store.batch()?;
        for h in &drop {
            b.delete_boundary(*h)?;
        }
        b.commit()?;
        for h in drop {
            self.boundaries.remove(&h);
        }
        Ok(())
    }

    /// The boundary kept by the serving grace at tip height `tip` (06 §6.9, audit L-8): the
    /// boundary of the highest epoch claimed before the latest claiming block, while that
    /// block is less than `EPOCH_LEN` blocks deep. A node downloading that snapshot when the
    /// newer claim appeared keeps its sources for one more epoch.
    fn grace_boundary(&self, tip: u64) -> Option<u64> {
        let p = self.state.params();
        let top = self.state.epochs_proven().checked_sub(1)?;
        let latest = *self.claim_heights.get(&top)?;
        if tip >= latest.saturating_add(p.epoch_len) {
            return None;
        }
        let (prev, _) = self
            .claim_heights
            .range(..top)
            .rev()
            .find(|(_, h)| **h < latest)?;
        kd_consensus::econ::last_of(p, *prev)
    }

    /// Regenerate the missing undo on the intact incumbent, without publishing a rewind.
    fn ensure_reorg_undo(
        &mut self,
        fork_height: u64,
        undo_ids: &[BlockId],
    ) -> Result<(), NodeError> {
        if undo_ids.iter().all(|id| self.undo.contains_key(id)) {
            return Ok(());
        }
        let floor = self.base.map_or(0, |base| base.height);
        if fork_height < floor {
            return Err(NodeError::BaseDisconnected);
        }
        let from = self
            .boundaries
            .range(floor..=fork_height)
            .next_back()
            .map(|(&height, _)| height)
            .or_else(|| self.base.is_none().then_some(0))
            .ok_or(NodeError::BaseDisconnected)?;
        let tip = self.state.tip();
        let rebuilt = self.rebuild(from, tip.height).map_err(|error| {
            // Replaying the stored incumbent is local recovery, not judging a peer's block.
            if matches!(error, NodeError::Invalid(_) | NodeError::BadHeader(_)) {
                tracing::error!(%error, "rebuilding incumbent undo failed");
                NodeError::Corrupt
            } else {
                error
            }
        })?;
        if rebuilt.state.tip().id != tip.id
            || rebuilt.state.tip().height != tip.height
            || rebuilt.state.sigma().encode() != self.state.sigma().encode()
            || undo_ids.iter().any(|id| !rebuilt.undo.contains_key(id))
        {
            return Err(NodeError::Corrupt);
        }
        self.undo.extend(rebuilt.undo);
        Ok(())
    }

    fn reorg_to_best(&mut self) -> Result<SubmitOutcome, NodeError> {
        let previous_tip = self.state.tip().id;
        let previous_epochs = self.state.epochs_proven();
        let mut restored_trial = false;
        let mut returned: Vec<(Tx, Witness)> = Vec::new();
        // A branch refused for its depth on the way (reported if nothing else changes).
        let mut refused = None;
        let result = loop {
            let best = self.tree.best();
            let current = self.state.tip().id;
            if best == current {
                break match refused.take() {
                    Some(e) => Err(e),
                    None => Ok(SubmitOutcome::NewTip { disconnected: 0 }),
                };
            }
            let Some(path) = self.tree.path(&current, &best) else {
                break Err(NodeError::Corrupt);
            };
            let fork_h = self.tree.get(&path.fork_point).map_or(0, |n| n.height);
            // Local policy (docs/architecture.md): reorgs deeper than the undo horizon are
            // refused. Nothing here depends on what this node pruned or kept undo records for:
            // honest branches are refused or accepted alike by every node on the same chain
            // (D63). The refused branch is not invalid (audit H-3): it leaves fork choice
            // without being stored as invalid, and peers that build on it are not penalised.
            if path.undo.len() as u64 > self.undo_horizon {
                let Some(first) = path.apply.first() else {
                    break Err(NodeError::DeepReorg(path.undo.len()));
                };
                tracing::error!(
                    depth = path.undo.len(),
                    horizon = self.undo_horizon,
                    fork_height = fork_h,
                    "refusing a reorganisation deeper than the undo horizon to a branch with \
                     more work: this node's chain differs from its peers' (synced from a \
                     misbehaving peer?); check the checkpoints of this release or sync again \
                     from an empty data directory"
                );
                self.tree.mark_refused(first);
                refused = Some(NodeError::DeepReorg(path.undo.len()));
                continue;
            }
            // A fork below the snapshot base cannot be followed from the stored state: sync
            // again from an older claimed boundary (05 §5.10).
            if self.base.is_some_and(|b| fork_h < b.height) {
                self.resync = true;
                break Err(NodeError::BaseDisconnected);
            }
            if let Err(e) = self.ensure_reorg_undo(fork_h, &path.undo) {
                if matches!(e, NodeError::BaseDisconnected) {
                    self.resync = true;
                }
                break Err(e);
            }
            let mut disconnected = Vec::new();
            let mut fail = None;
            for id in &path.undo {
                match self.disconnect(id) {
                    Ok(txs) => {
                        disconnected.push(*id);
                        returned.extend(txs);
                    }
                    Err(e) => {
                        fail = Some(e);
                        break;
                    }
                }
            }
            let mut applied = Vec::new();
            if fail.is_none() {
                for id in &path.apply {
                    match self.connect(id) {
                        Ok(()) => applied.push(*id),
                        Err(e) => {
                            if matches!(e, NodeError::Invalid(_)) {
                                self.mark_block_invalid(id);
                                self.persist_invalid(id);
                            }
                            fail = Some(e);
                            break;
                        }
                    }
                }
            }
            let Some(e) = fail else {
                // The tip descends from the base again: any earlier need to re-sync is moot.
                self.resync = false;
                break Ok(SubmitOutcome::NewTip {
                    disconnected: path.undo.len(),
                });
            };
            // Restore one contiguous chain step at a time. Never skip a failed disconnect
            // or reconnect: the next step would no longer describe the committed state.
            let restored = restore_trial_steps(&applied, &disconnected, |step| match step {
                RestoreStep::Disconnect(id) => self.disconnect(&id).map(|txs| returned.extend(txs)),
                RestoreStep::Connect(id) => self.connect(&id),
            });
            if let Err(restore_error) = restored {
                tracing::error!(
                    trial = %e,
                    restore = %restore_error,
                    height = self.state.tip().height,
                    "reorg restoration stopped at the last committed tip"
                );
                // Restoration of the incumbent failed locally, not validation of a peer's block.
                break Err(NodeError::Corrupt);
            }
            restored_trial |= !applied.is_empty() || !disconnected.is_empty();
            if !matches!(e, NodeError::Invalid(_)) || self.tree.best() == self.state.tip().id {
                break Err(e);
            }
        };
        if self.has_valid_tip() && (result.is_ok() || self.state.tip().id == previous_tip) {
            self.prune_settled_tip();
        }
        if restored_trial {
            if let Err(error) = self.note_latest_missing_proof() {
                tracing::warn!(
                    "checking the newest retained proof after restoring a trial: {error}"
                );
            }
        } else {
            self.note_rolled_back_proofs(previous_epochs);
        }
        self.after_tip_change(returned);
        let best = self.tree.best();
        self.retained_fork_retry = (best != self.state.tip().id
            && !self.resync
            && matches!(
                &result,
                Err(NodeError::PowUnavailable(_) | NodeError::Store(StoreError::Db(_)))
            ))
        .then(|| RetainedForkRetry {
            id: best,
            after: Instant::now() + RETAINED_RETRY_INTERVAL,
        });
        result
    }

    /// Re-check the mempool, the stem pool and pending epoch proofs against the new tip;
    /// re-admit transactions from disconnected blocks.
    fn after_tip_change(&mut self, returned: Vec<(Tx, Witness)>) {
        let h = self.state.tip().height + 1;
        let state = &self.state;
        let still_valid = |e: &Entry| {
            state
                .tx_statement(h, &e.tx)
                .is_ok_and(|(s, _)| s == e.statement)
                // A snapshot install replaces the state without connecting blocks.
                && !e.tx.nullifiers.iter().any(|nf| state.is_spent(nf))
        };
        self.mempool.retain(still_valid);
        self.stempool.retain(still_valid);
        self.resize_pools();
        let now = (self.clock)();
        self.mempool.gc(now);
        self.stempool.gc(now);
        for (tx, w) in returned {
            let _ = self.readmit_tx(tx, w, now);
        }
        // A pending proof stays while its statement (R_last(E), A_E) matches the main chain
        // and its epoch is not claimed (05 §5.10).
        let keep: Vec<u64> = self
            .pending_epoch
            .values()
            .filter(|(e, st)| {
                self.state
                    .chain_statement_for(&*self.crypto, e)
                    .is_ok_and(|s| s == *st)
            })
            .map(|(e, _)| e.epoch)
            .collect();
        self.pending_epoch.retain(|k, _| keep.contains(k));
        let pending = &self.pending_epoch;
        self.returned_epochs.retain(|e| pending.contains_key(e));
    }

    /// Every check of a transaction against the current state except its proof, cheap ones
    /// first, including the policy of the pool it is meant for (`stem`: the Dandelion++ stem
    /// pool, which holds transactions conflicting with neither pool).
    pub fn prepare_tx(
        &self,
        tx: Tx,
        witness: Witness,
        now: u64,
        stem: bool,
    ) -> Result<PreparedTx, NodeError> {
        self.prepare_tx_with(tx, witness, now, stem, true)
    }

    /// [`NodeCore::prepare_tx`] for a transaction submitted over the RPC (06 §6.3, D176): the
    /// Dandelion++ stem pool is not consulted before the proof is verified, only the chain and
    /// the mempool (which `get_mempool` shows anyway), so that the answer before verification
    /// never depends on what the stem pool holds. The stem pool's policy applies when the
    /// verified transaction is committed ([`NodeCore::commit_tx`]); a caller that must not
    /// reveal the stem pool checks it first ([`Mempool::get`], [`Mempool::spends`] of
    /// [`NodeCore::stem_pool`]).
    pub fn prepare_rpc_tx(
        &self,
        tx: Tx,
        witness: Witness,
        now: u64,
        stem: bool,
    ) -> Result<PreparedTx, NodeError> {
        self.prepare_tx_with(tx, witness, now, stem, false)
    }

    /// [`NodeCore::prepare_tx`]; `consult_stem`: apply the stem pool's policy before the proof.
    fn prepare_tx_with(
        &self,
        tx: Tx,
        witness: Witness,
        now: u64,
        stem: bool,
        consult_stem: bool,
    ) -> Result<PreparedTx, NodeError> {
        // Values that the wire format cannot express (a tier outside `FEE_TIERS`, a wrong
        // number of nullifiers, non-canonical digests) only reach this point through the
        // in-process API; they would be hashed and relayed as a different transaction.
        if Tx::decode(&tx.encode()).ok().as_ref() != Some(&tx) {
            return Err(NodeError::TxRejected("non-canonical transaction"));
        }
        let h = self.state.tip().height + 1;
        let (s, nominal) = self
            .state
            .tx_statement(h, &tx)
            .map_err(NodeError::TxRejected)?;
        let anchor_height = self
            .state
            .resolve_anchor(h, tx.anchor)
            .ok_or(NodeError::TxRejected("anchor"))?;
        if tx.nullifiers.iter().any(|nf| self.state.is_spent(nf)) {
            return Err(NodeError::TxRejected("nullifier already spent"));
        }
        let mut seen = std::collections::HashSet::new();
        if !tx.nullifiers.iter().all(|nf| seen.insert(*nf)) {
            return Err(NodeError::TxRejected("duplicate nullifier"));
        }
        if witness.proofs.len() != 1 || witness.proofs[0].system_id != TX_SYSTEM_ID {
            return Err(NodeError::TxRejected(
                "witness must contain exactly one v1 proof",
            ));
        }
        let wmax = self.state.params().witness_max[shape_index(tx.shape)];
        if witness.encode().len() as u64 > wmax {
            return Err(NodeError::TxRejected("witness too large"));
        }
        let txid = s.txid;
        let wtxid = ids::wtxid(&tx, &witness);
        let entry = Entry {
            tx,
            witness,
            txid,
            wtxid,
            anchor_height,
            weight: nominal,
            added: now,
            statement: s,
        };
        // Pool policy before the expensive proof check.
        if consult_stem {
            self.plan_with(&entry, now, stem, false)?;
        } else if stem {
            if self.mempool.get(&entry.txid).is_some() {
                return Err(AdmitError::Duplicate.into());
            }
            if entry.tx.nullifiers.iter().any(|nf| self.mempool.spends(nf)) {
                return Err(AdmitError::Conflict.into());
            }
        } else {
            self.mempool
                .plan(&entry.tx, &entry.txid, entry.weight, entry.added, now)?;
        }
        Ok(PreparedTx { entry, stem })
    }

    fn plan(&self, e: &Entry, now: u64, stem: bool) -> Result<(), NodeError> {
        self.plan_with(e, now, stem, true)
    }

    /// [`NodeCore::plan`]; `verified`: the entry's proof was verified. Before that, a copy of a
    /// stem transaction with another witness passes (the pools are checked again, after the
    /// proof, by [`NodeCore::commit_tx`]): refusing it as a duplicate without checking its
    /// proof would answer differently than for an unknown transaction and reveal the stem
    /// pool (06 §6.3, D55).
    fn plan_with(&self, e: &Entry, now: u64, stem: bool, verified: bool) -> Result<(), NodeError> {
        if !verified
            && self
                .stempool
                .get(&e.txid)
                .is_some_and(|s| s.wtxid != e.wtxid)
        {
            return Ok(());
        }
        if stem {
            if self.mempool.get(&e.txid).is_some() {
                return Err(AdmitError::Duplicate.into());
            }
            if e.tx.nullifiers.iter().any(|nf| self.mempool.spends(nf)) {
                return Err(AdmitError::Conflict.into());
            }
            self.stempool.plan(&e.tx, &e.txid, e.weight, e.added, now)?;
        } else {
            if self.stempool.get(&e.txid).is_some() {
                return Err(AdmitError::Duplicate.into());
            }
            self.mempool.plan(&e.tx, &e.txid, e.weight, e.added, now)?;
        }
        Ok(())
    }

    /// Admit a prepared transaction whose proof was verified. The cheap checks are repeated
    /// (the tip may have changed meanwhile). Returns the txids it replaced or evicted.
    pub fn commit_tx(&mut self, p: PreparedTx, now: u64) -> Result<Vec<[u8; ID_BYTES]>, NodeError> {
        let PreparedTx { mut entry, stem } = p;
        let h = self.state.tip().height + 1;
        let (s, nominal) = self
            .state
            .tx_statement(h, &entry.tx)
            .map_err(NodeError::TxRejected)?;
        if s != entry.statement || nominal != entry.weight {
            return Err(NodeError::TxRejected("state changed during verification"));
        }
        entry.anchor_height = self
            .state
            .resolve_anchor(h, entry.tx.anchor)
            .ok_or(NodeError::TxRejected("anchor"))?;
        if entry.tx.nullifiers.iter().any(|nf| self.state.is_spent(nf)) {
            return Err(NodeError::TxRejected("nullifier already spent"));
        }
        self.plan(&entry, now, stem)?;
        let pool = if stem {
            &mut self.stempool
        } else {
            &mut self.mempool
        };
        Ok(pool.admit(entry, now)?)
    }

    /// Validate a transaction against the current state and add it to the mempool. Cheap
    /// checks come first; the proof is verified last.
    pub fn submit_tx(
        &mut self,
        tx: Tx,
        witness: Witness,
        now: u64,
    ) -> Result<Vec<[u8; ID_BYTES]>, NodeError> {
        let p = self.prepare_tx(tx, witness, now, false)?;
        if !p.verify(&*self.verifier) {
            return Err(NodeError::TxRejected("invalid proof"));
        }
        self.commit_tx(p, now)
    }

    /// [`NodeCore::submit_tx`] for a transaction of a disconnected block: its proof is not
    /// verified again (under the node lock) if it was verified against the same statement when
    /// its block was connected (audit L4).
    fn readmit_tx(
        &mut self,
        tx: Tx,
        witness: Witness,
        now: u64,
    ) -> Result<Vec<[u8; ID_BYTES]>, NodeError> {
        let p = self.prepare_tx(tx, witness, now, false)?;
        if !self.recent.verified(&p.entry.wtxid, &p.entry.statement) && !p.verify(&*self.verifier) {
            return Err(NodeError::TxRejected("invalid proof"));
        }
        self.commit_tx(p, now)
    }

    /// Validate a transaction and add it to the Dandelion++ stem pool (own transactions and
    /// received stem transactions), where it stays invisible until
    /// [`NodeCore::promote_stem`].
    pub fn submit_stem_tx(
        &mut self,
        tx: Tx,
        witness: Witness,
        now: u64,
    ) -> Result<Vec<[u8; ID_BYTES]>, NodeError> {
        let p = self.prepare_tx(tx, witness, now, true)?;
        if !p.verify(&*self.verifier) {
            return Err(NodeError::TxRejected("invalid proof"));
        }
        self.commit_tx(p, now)
    }

    /// Move a stem transaction to the mempool (it is being fluffed). Returns its wtxid, or
    /// `None` if it is not in the stem pool; an error if the mempool refuses it (it is then
    /// dropped).
    pub fn promote_stem(
        &mut self,
        txid: &[u8; ID_BYTES],
        now: u64,
    ) -> Result<Option<[u8; ID_BYTES]>, NodeError> {
        let Some(e) = self.stempool.remove(txid) else {
            return Ok(None);
        };
        let wtxid = e.wtxid;
        match self.mempool.admit(e, now) {
            Ok(_) | Err(AdmitError::Duplicate) => Ok(Some(wtxid)),
            Err(err) => Err(err.into()),
        }
    }

    /// Every check of an epoch proof for inclusion except the proof itself.
    pub fn prepare_epoch_proof(&self, e: EpochProof) -> Result<PreparedEpoch, NodeError> {
        if self.pending_epoch.contains_key(&e.epoch) {
            return Err(NodeError::EpochRejected(
                "a proof for this epoch is already pending",
            ));
        }
        let statement = self
            .state
            .chain_statement_for(&*self.crypto, &e)
            .map_err(NodeError::EpochRejected)?;
        Ok(PreparedEpoch {
            proof: e,
            statement,
        })
    }

    /// Keep a prepared epoch proof whose proof was verified (the checks are repeated).
    pub fn commit_epoch_proof(&mut self, p: PreparedEpoch) -> Result<(), NodeError> {
        let PreparedEpoch {
            proof: e,
            statement,
        } = p;
        if self.pending_epoch.contains_key(&e.epoch) {
            return Err(NodeError::EpochRejected(
                "a proof for this epoch is already pending",
            ));
        }
        let now = self
            .state
            .chain_statement_for(&*self.crypto, &e)
            .map_err(NodeError::EpochRejected)?;
        if now != statement {
            return Err(NodeError::EpochRejected(
                "state changed during verification",
            ));
        }
        self.pending_epoch.insert(e.epoch, (e, statement));
        Ok(())
    }

    /// Validate an epoch proof for inclusion and keep it (first valid one per epoch).
    pub fn submit_epoch_proof(&mut self, e: EpochProof) -> Result<(), NodeError> {
        let p = self.prepare_epoch_proof(e)?;
        if !p.verify(&*self.verifier) {
            return Err(NodeError::EpochRejected("invalid epoch proof"));
        }
        self.commit_epoch_proof(p)
    }

    /// Build a block template paying the miner reward to `miner_pd`: the pending epoch proofs
    /// of the next epochs to claim, in epoch order (05 §5.10), then mempool transactions
    /// within the weight budget and the epoch's leaf limit; header and coinbase by
    /// [`ChainState::assemble_block`] (weight fixed point, payee split, `state_root`).
    pub fn block_template(
        &self,
        miner_pd: WideDigest,
        timestamp: u64,
        extra_nonce: Vec<u8>,
    ) -> Result<(Header, BlockBody, Vec<Witness>), NodeError> {
        self.block_template_with(
            miner_pd,
            timestamp,
            extra_nonce,
            &TemplateOptions::default(),
        )
    }

    /// [`NodeCore::block_template`] with the template options of 07 §7.8 (P2Pool, D164): the
    /// miner outputs from a weighted split instead of one output to `miner_pd`, a coinbase
    /// reserve in the weight budget, a transaction count bound and a minimum transaction age.
    pub fn block_template_with(
        &self,
        miner_pd: WideDigest,
        timestamp: u64,
        extra_nonce: Vec<u8>,
        opts: &TemplateOptions,
    ) -> Result<(Header, BlockBody, Vec<Witness>), NodeError> {
        if extra_nonce.len() > MAX_EXTRA_NONCE {
            return Err(NodeError::BadHeader("extra_nonce longer than 64 bytes"));
        }
        if !self.has_valid_tip() {
            return Err(NodeError::BaseDisconnected);
        }
        let st = &self.state;
        let p = st.params();
        let h = st.tip().height + 1;
        let (_, m_s) = st.medians();
        let reserve = opts
            .coinbase_reserve
            .saturating_mul(p.perm_mult)
            .max(64 * 1024);
        let mut budget = kd_consensus::weight::max_block_weight(p, h, m_s)
            .min(m_s)
            .saturating_sub(reserve);
        // Epoch proofs first, strictly in claim order (each pays the miner an inclusion fee).
        let mut epoch_proofs = Vec::new();
        for i in 0..p.max_epoch_proofs_per_block as u64 {
            let epoch = st.epochs_proven() + i;
            let Some((e, statement)) = self.pending_epoch.get(&epoch) else {
                break;
            };
            let deep = kd_consensus::econ::last_of(p, epoch)
                .is_some_and(|l| l.saturating_add(p.epoch_min_depth) <= h);
            // Verified on admission: only the statement is re-checked.
            let current = st.chain_statement_for(&*self.crypto, e).ok();
            if !deep || current.as_ref() != Some(statement) || budget < p.epoch_proof_weight {
                break;
            }
            budget -= p.epoch_proof_weight;
            epoch_proofs.push(e.clone());
        }
        let mut leaves = st.leaves_remaining();
        let now = (self.clock)();
        let mut txs: Vec<(Tx, Witness)> = Vec::new();
        let mut used = 0u64;
        for e in self.mempool.select(budget) {
            if txs.len() >= opts.max_txs.unwrap_or(usize::MAX)
                || (opts.min_tx_age > 0 && e.added.saturating_add(opts.min_tx_age) > now)
            {
                continue;
            }
            let Ok((s, nominal)) = st.tx_statement(h, &e.tx) else {
                continue;
            };
            let l = kd_consensus::state::tx_leaves(e.tx.shape);
            if s != e.statement || used + nominal > budget || l > leaves {
                continue;
            }
            used += nominal;
            leaves -= l;
            txs.push((e.tx.clone(), e.witness.clone()));
        }
        // A transaction the assembly refuses (cannot happen for admitted ones) is dropped.
        let min = p.min_coinbase_output;
        let miner = |m: u64| -> Result<Vec<CoinbaseOutput>, BlockError> {
            let Some(split) = &opts.split else {
                return Ok(if m >= min {
                    vec![CoinbaseOutput {
                        pd: miner_pd,
                        value: m,
                    }]
                } else {
                    Vec::new()
                });
            };
            match kd_split::split(m, &split.entries, &split.seed, split.max_outputs, min) {
                Ok(s) => Ok(s
                    .outputs
                    .into_iter()
                    .map(|(pd, value)| CoinbaseOutput { pd, value })
                    .collect()),
                // Below one minimum output nothing can be paid (the value is not generated).
                Err(kd_split::SplitError::NoValidSplit) => Ok(Vec::new()),
                Err(_) => Err(BlockError::Coinbase("invalid miner split")),
            }
        };
        for _ in 0..=txs.len() {
            match st.assemble_block_with(
                &*self.crypto,
                &txs,
                epoch_proofs.clone(),
                &miner,
                extra_nonce.clone(),
                timestamp,
            ) {
                Ok(b) => return Ok(b),
                Err(BlockError::Tx { index, .. }) if index < txs.len() => {
                    txs.remove(index);
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(NodeError::Corrupt)
    }

    /// Every header rule of 05 §5.4 except the proof of work for a candidate header on the
    /// branch of its stored parent (P2Pool share rule 4, 06 §6.12.3, D164), and what the share
    /// chain needs from it: the miner total `cb_total − Σ payout_i`, the claim count `k_h`, the
    /// main difficulty after the parent and the RandomX seed of the header's height. The
    /// candidate is not stored and the ordinary header-state cache is unchanged. An old
    /// canonical parent can advance the separate historical-input index (D239).
    pub fn check_template_header(
        &mut self,
        header: &Header,
    ) -> Result<TemplateHeaderCheck, NodeError> {
        if let Some(checked) = self.check_historic_template(header)? {
            return Ok(checked);
        }
        let cache = std::mem::take(&mut self.econ_cache);
        let jobs = self.header_jobs(&[], std::slice::from_ref(header));
        let econ = self.econ_at(&header.prev_id, false);
        self.econ_cache = cache;
        let jobs = jobs.map_err(|(_, e)| e)?;
        let job = jobs.first().ok_or(NodeError::Corrupt)?;
        let econ = econ?.ok_or(NodeError::NoHeaderState)?;
        let e = econ
            .state()
            .check_next(self.state.params(), header)
            .map_err(|_| NodeError::BadHeader("economic header rule"))?;
        historic_templates::template_result(&e, job.target, job.seed)
    }

    /// The first step of `validate_block_template` (07 §7.8, D184), under the node lock: the
    /// candidate block of `header` on the node's tip (the caller checked `prev_id` and the
    /// header rules) with `coinbase`, the transactions `txids` from `supplied` (the caller's,
    /// used for this check only) or the mempool (never the stem pool: the answer must not
    /// reveal a stem-phase transaction) and the epoch proofs held for inclusion. The proofs of
    /// supplied transactions that the mempool did not verify are returned in
    /// [`TemplateCheck::to_verify`], to be verified without the lock.
    pub fn gather_template_check(
        &self,
        header: Header,
        coinbase: kd_core::types::Coinbase,
        txids: &[[u8; ID_BYTES]],
        supplied: Vec<(Tx, Witness)>,
    ) -> TemplateCheck {
        let h = header.height;
        let mut given: HashMap<[u8; ID_BYTES], (Tx, Witness)> = supplied
            .into_iter()
            .map(|(t, w)| (ids::txid(&t), (t, w)))
            .collect();
        let mut c = TemplateCheck {
            tip: self.state.tip().id,
            header,
            body: BlockBody {
                coinbase,
                txs: Vec::with_capacity(txids.len()),
                epoch_proofs: Vec::new(),
            },
            witnesses: Vec::with_capacity(txids.len()),
            missing: Vec::new(),
            missing_epoch_proofs: Vec::new(),
            to_verify: Vec::new(),
            known: Vec::new(),
            known_epochs: Vec::new(),
        };
        for txid in txids {
            let pooled = self.mempool.get(txid);
            if let Some((tx, w)) = given.remove(txid) {
                let wtxid = ids::wtxid(&tx, &w);
                match (pooled, w.proofs.first()) {
                    (Some(e), Some(p)) if e.wtxid == wtxid => {
                        c.known.push((e.statement.clone(), p.clone()));
                    }
                    (_, Some(p)) => {
                        // A statement the state refuses fails the check itself.
                        if let Ok((s, _)) = self.state.tx_statement(h, &tx) {
                            c.to_verify.push((*txid, s, p.clone()));
                        }
                    }
                    (_, None) => {}
                }
                c.body.txs.push(tx);
                c.witnesses.push(w);
            } else if let Some(e) = pooled {
                if let Some(p) = e.witness.proofs.first() {
                    c.known.push((e.statement.clone(), p.clone()));
                }
                c.body.txs.push(e.tx.clone());
                c.witnesses.push(e.witness.clone());
            } else {
                c.missing.push(*txid);
            }
        }
        for epoch in self.state.epochs_proven()..c.header.epochs_proven {
            match self.pending_epoch.get(&epoch) {
                Some((e, statement)) => {
                    c.known_epochs.push((*statement, e.proof.clone()));
                    c.body.epoch_proofs.push(e.clone());
                }
                None => c.missing_epoch_proofs.push(epoch),
            }
            if c.missing_epoch_proofs.len() + c.body.epoch_proofs.len()
                >= self.state.params().max_epoch_proofs_per_block
            {
                break;
            }
        }
        c
    }

    /// The last step of `validate_block_template` (07 §7.8, D184), under the node lock: every
    /// body rule of the gathered block on the tip, with the header rules again but not the
    /// proof of work. `verified` are the proofs of [`TemplateCheck::to_verify`] that verified;
    /// no other proof is verified here (one the mempool or the caller did not verify fails).
    /// `None` if the tip moved since the block was gathered (not judged).
    pub fn finish_template_check(
        &self,
        c: &TemplateCheck,
        verified: &[(TxStatement, Proof)],
    ) -> Option<Result<(), BlockError>> {
        if self.state.tip().id != c.tip {
            return None;
        }
        let verifier = KnownProofs {
            tx: [c.known.as_slice(), verified],
            epoch: &c.known_epochs,
        };
        let parent_ep = self.state.epochs_proven();
        let covered = if c.header.epochs_proven > parent_ep {
            self.covered_epoch_for(&c.header.prev_id, parent_ep)
        } else {
            None
        };
        let mode = match covered {
            Some(covered) => Validation::FullProofsOptional { covered },
            None => Validation::Full,
        };
        let input = BlockInput {
            header: &c.header,
            body: &c.body,
            witnesses: &c.witnesses,
            // Not checked (the candidate is not mined yet); nothing is stored.
            pow_hash: &POW_CHECKED,
        };
        Some(
            self.state
                .check_block(&*self.crypto, &verifier, input, mode),
        )
    }

    /// Target for the next block.
    pub fn next_target(&self) -> U256 {
        self.state.next_target()
    }

    /// Id of the RandomX seed block for the next block (its key is [`kd_pow::rx_key`]).
    pub fn next_seed_id(&self) -> BlockId {
        self.seed_id(self.state.tip().height + 1, &self.state.tip().id)
            .unwrap_or(self.tree.genesis())
    }
}

/// A candidate block gathered for `validate_block_template` (07 §7.8, D184): see
/// [`NodeCore::gather_template_check`].
#[derive(Debug)]
pub struct TemplateCheck {
    tip: BlockId,
    header: Header,
    body: BlockBody,
    witnesses: Vec<Witness>,
    /// `txid`s neither supplied nor in the mempool.
    pub missing: Vec<[u8; ID_BYTES]>,
    /// Claimed epochs whose proofs the node does not hold.
    pub missing_epoch_proofs: Vec<u64>,
    /// `(txid, statement, proof)` of supplied transactions to verify without the node lock.
    pub to_verify: Vec<([u8; ID_BYTES], TxStatement, Proof)>,
    known: Vec<(TxStatement, Proof)>,
    known_epochs: Vec<(ChainStatement, Proof)>,
}

/// Accepts exactly the listed proofs and nothing else (`validate_block_template`: no proof is
/// verified under the node lock).
struct KnownProofs<'a> {
    tx: [&'a [(TxStatement, Proof)]; 2],
    epoch: &'a [(ChainStatement, Proof)],
}

impl ProofVerifier for KnownProofs<'_> {
    fn verify_tx(&self, s: &TxStatement, p: &Proof) -> bool {
        self.tx
            .iter()
            .any(|l| l.iter().any(|(ks, kp)| ks == s && kp == p))
    }
    fn verify_epoch(&self, s: &ChainStatement, p: &Proof) -> bool {
        self.epoch.iter().any(|(ks, kp)| ks == s && kp == p)
    }
}

/// Template options of 07 §7.8 (P2Pool, D164; non-consensus).
#[derive(Clone, Debug, Default)]
pub struct TemplateOptions {
    /// Miner outputs from this split instead of one output to `miner_pd`.
    pub split: Option<MinerSplit>,
    /// Bytes of coinbase the transaction selection leaves room for (16 weight units each; at
    /// least the default 64 KiB of weight is always reserved).
    pub coinbase_reserve: u64,
    /// At most this many transactions.
    pub max_txs: Option<usize>,
    /// Only transactions admitted at least this many seconds ago (by the node's clock).
    pub min_tx_age: u64,
}

/// The weighted split of the miner total (06 §6.12.5, `kd-split`).
#[derive(Clone, Debug)]
pub struct MinerSplit {
    /// Entries, strictly ascending by `pd`.
    pub entries: Vec<kd_split::Entry>,
    /// `Q`.
    pub max_outputs: u32,
    /// The split seed.
    pub seed: [u8; 32],
}

/// The answer of [`NodeCore::check_template_header`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TemplateHeaderCheck {
    /// `cb_total(h) − Σ payout_i`.
    pub miner_total: u64,
    /// `k_h`.
    pub claims: u64,
    /// `⌊2^256 / (target + 1)⌋` of the ASERT target after the parent.
    pub d_main: U256,
    /// That target.
    pub target: U256,
    /// RandomX key for the header's height (the first 32 bytes of the seed block id).
    pub seed: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RestoreStep {
    Disconnect(BlockId),
    Connect(BlockId),
}

/// The restoration sequence is conditional on every preceding step committing.
fn restore_trial_steps(
    applied: &[BlockId],
    disconnected: &[BlockId],
    step: impl FnMut(RestoreStep) -> Result<(), NodeError>,
) -> Result<(), NodeError> {
    applied
        .iter()
        .rev()
        .copied()
        .map(RestoreStep::Disconnect)
        .chain(disconnected.iter().rev().copied().map(RestoreStep::Connect))
        .try_for_each(step)
}
