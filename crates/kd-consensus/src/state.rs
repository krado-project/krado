//! Chain state and block validation (spec 05 §5.3–§5.11, D65).
//!
//! The state is the proven state `σ` (note tree, nullifier tree, coinbase-maturity queue,
//! committed by `state_root`) plus the header-derived economics ([`Econ`]). Validation is
//! split into **header rules** ([`ChainState::check_header`], header fields only) and
//! **body rules**, which tie a body to its header (05 §5.4).
//!
//! [`ChainState::apply_block`] first validates a block against the current tip without mutating
//! anything (producing a `Delta` with overlays of the trees), then commits it and returns a
//! [`BlockUndo`] that [`ChainState::undo_block`] uses to disconnect it again. All field-specific
//! hashing and proof verification is injected through [`ConsensusCrypto`] and
//! [`ProofVerifier`].

use std::collections::{BTreeMap, VecDeque};

use kd_core::field::{ID_BYTES, WIDE_BYTES};
use kd_core::ids::{self, Id};
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::tree::{Compress, DEPTH, Frontier, empty_roots};
use kd_core::types::{
    BlockBody, Coinbase, CoinbaseOutput, Digest, EpochProof, Header, Proof, ProofDigest, Shape, Tx,
    WideDigest, Witness,
};
use ruint::aliases::U256;

use crate::asert;
use crate::cbq::CoinbaseQueue;
use crate::econ::{Econ, EconUndo, HeaderEcon, block_weight};
use crate::imt::{NfDelta, NfError, NfUndo, NullifierTree};
use crate::packing::Packer;
use crate::params::{MTP_WINDOW, Params};
use crate::payee;
use crate::sigma::StateVector;
use crate::time::{check_timestamp, median_time_past};
use crate::weight::{implied_fee, nominal_weight};

mod snapshot;
pub use snapshot::{Boundary, SnapshotParts};

/// Pool id of v1.
pub const POOL_ID: u32 = 1;
/// Proof-system id of the v1 transaction circuit.
pub const TX_SYSTEM_ID: u8 = 1;
/// Proof-system id of the v1 chain proof (epoch proofs, 05 §5.10).
pub const EPOCH_SYSTEM_ID: u8 = 2;

/// Field-specific hashing used by consensus.
pub trait ConsensusCrypto: Compress {
    /// Commitment of coinbase output `index` of block `height` (spec 03 §3.6).
    fn coinbase_cm(&self, pd: &WideDigest, value: u64, height: u64, index: u32) -> WideDigest;
    /// `s_i = H(DS_STMT, statement)` (spec 04 §4.5, D64): the transaction statement hash
    /// (used by mock verifiers and the D57 aggregation relations).
    fn statement_hash(&self, s: &TxStatement) -> ProofDigest;
    /// `S12(ds, x)`: the protocol sponge `H` with a 12-element output (01 §1.2, 05 §5.3) over
    /// element values `< p`. The default is the real Poseidon sponge; consensus passes only
    /// canonical inputs (an impossible non-canonical input panics in debug builds and gives
    /// the non-canonical [`crate::crypto::POISON_PROOF`] in release builds, which fails every
    /// comparison with a canonical root: fail closed, audit F4/Q1).
    fn s12(&self, ds: u32, x: &[u32]) -> ProofDigest {
        kd_core::crypto::s12(ds, x).unwrap_or_else(|_| {
            if cfg!(debug_assertions) {
                panic!("s12: non-canonical input reached consensus hashing");
            }
            crate::crypto::POISON_PROOF
        })
    }
}

/// Proof verification used by consensus.
pub trait ProofVerifier {
    /// Verify a transaction proof against its statement.
    fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool;
    /// Verify an epoch (chain) proof against the chain statement of 05 §5.10, under the
    /// pinned key of `B` (`s.epoch = 0`) or `C` (otherwise), see
    /// [`ChainStatement::relation`].
    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool;
}

/// Reasons a block is invalid.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BlockError {
    /// Header does not extend the tip.
    #[error("header does not extend the tip: {0}")]
    Header(&'static str),
    /// Timestamp rule.
    #[error("timestamp: {0}")]
    Time(#[from] crate::time::TimeError),
    /// PoW hash above target.
    #[error("insufficient proof of work")]
    Pow,
    /// A header-derived economic rule (05 §5.4 header rules 3–5).
    #[error("header rule: {0}")]
    Econ(&'static str),
    /// A header root does not match the body.
    #[error("{0} mismatch")]
    Root(&'static str),
    /// Witness count differs from transaction count.
    #[error("witness count mismatch")]
    WitnessCount,
    /// Block too heavy (header rule 2).
    #[error("block weight {weight} exceeds {max}")]
    Weight {
        /// Block weight.
        weight: u64,
        /// Limit.
        max: u64,
    },
    /// The body does not match a header field (`weight`, `fees`, `state_root`; body rules 6, 7).
    #[error("body does not match the header's {0}")]
    Body(&'static str),
    /// Transaction `index` is invalid.
    #[error("transaction {index}: {reason}")]
    Tx {
        /// Position in the block.
        index: usize,
        /// Reason.
        reason: &'static str,
    },
    /// Epoch proof `index` is invalid.
    #[error("epoch proof {index}: {reason}")]
    Epoch {
        /// Position in the block.
        index: usize,
        /// Reason.
        reason: &'static str,
    },
    /// Coinbase rules.
    #[error("coinbase: {0}")]
    Coinbase(&'static str),
    /// The epoch limit `MAX_EPOCH_LEAVES` (05 §5.10).
    #[error("epoch leaf limit exceeded")]
    EpochLimit,
    /// Note tree full.
    #[error("note tree full")]
    TreeFull,
    /// Arithmetic overflow (cannot happen in a valid chain).
    #[error("arithmetic overflow")]
    Overflow,
}

/// Summary of the current tip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tip {
    /// Block id.
    pub id: Id,
    /// Height.
    pub height: u64,
    /// Timestamp.
    pub timestamp: u64,
}

/// Full consensus state (in memory).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainState {
    params: Params,
    empty: [WideDigest; DEPTH + 1],
    tip: Tip,
    timestamps: VecDeque<u64>,
    econ: Econ,
    frontier: Frontier,
    nf: NullifierTree,
    cbq: CoinbaseQueue,
    /// `σ_h` of the last `ANCHOR_WINDOW + 1` blocks.
    sigmas: VecDeque<(u64, StateVector)>,
    /// `(epoch, leaves so far)` of the tip's epoch (05 §5.10).
    epoch_leaves: (u64, u64),
    /// Packing v1 of the tip's epoch up to the tip (04 §4.5.3, 05 §5.10 "Leaf count").
    packer: Packer,
    /// The canonical leaf count `n(E)` of every epoch whose last block is connected.
    leaf_counts: BTreeMap<u64, u64>,
}

/// Everything needed to disconnect a block.
#[derive(Clone, Debug)]
pub struct BlockUndo {
    tip: Tip,
    timestamps: VecDeque<u64>,
    econ: EconUndo,
    frontier: Frontier,
    nf: NfUndo,
    cbq: crate::cbq::CbqUndo,
    sigma_evicted: Option<(u64, StateVector)>,
    epoch_leaves: (u64, u64),
    packer: Packer,
    /// The epoch whose leaf count the block completed.
    finished_epoch: Option<u64>,
}

impl BlockUndo {
    /// Indices of the nullifier-tree leaves the block changed or appended (to mirror the tree
    /// to storage after connecting or disconnecting it).
    pub fn nf_touched(&self) -> Vec<u64> {
        self.nf.touched()
    }

    /// The coinbase-queue slot the block overwrote.
    pub fn cbq_slot(&self) -> usize {
        self.cbq.slot()
    }

    /// The nullifier-tree leaves after disconnecting the block, per touched index (`None`:
    /// the leaf was appended by the block and disappears).
    pub fn nf_restored(&self) -> Vec<(u64, Option<crate::imt::NfLeaf>)> {
        self.nf.restored()
    }

    /// The undo record of the header-derived part.
    pub fn econ(&self) -> &EconUndo {
        &self.econ
    }

    /// `(slot, digest)` of the coinbase-queue slot after disconnecting the block.
    pub fn cbq_restored(&self) -> (usize, ProofDigest) {
        (self.cbq.slot(), self.cbq.old_slot())
    }
}

/// Which rules [`ChainState::apply_block_with`] checks (05 §5.4, §5.10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Validation {
    /// Every rule: witnesses and, for a claiming block, its epoch proofs.
    Full,
    /// A block after a snapshot base whose verified chain proof covers the epochs up to
    /// `covered` (`E*`, 05 §5.10 step 4, D93): every rule with its witnesses, except that per
    /// claimed epoch `E ≤ covered` whose leaf count this state does not hold (its bodies are
    /// below the base), `n_leaves = n(E)` (body rule 4) and `n_i = n(E_i)` (rule 5) are not
    /// checked; the chain statement then uses the proof's own `n_leaves`. A block whose every
    /// claimed epoch is `≤ covered` may come without its epoch proofs: `epoch_root`, the proofs
    /// and the binding of the payee section to them are then not checked (its form and split
    /// are). A claim of a later epoch is checked as by [`Validation::Full`].
    FullProofsOptional {
        /// The highest epoch covered by the verified chain proof (`E*`).
        covered: u64,
    },
    /// A block this node validated before and whose witnesses it pruned: every rule except the
    /// witness checks; the epoch proofs if present.
    WithoutWitnesses,
    /// History replay (05 §5.10, D73): every body rule except those that need witnesses or
    /// epoch proofs (witness root and proofs, epoch root and proofs, the payee binding).
    History,
}

/// Inputs of one block.
#[derive(Clone, Copy, Debug)]
pub struct BlockInput<'a> {
    /// Header.
    pub header: &'a Header,
    /// Permanent body (with the block's epoch proofs, if available).
    pub body: &'a BlockBody,
    /// Witnesses, in transaction order.
    pub witnesses: &'a [Witness],
    /// Proof-of-work value of the header (05 §5.5: the RandomX v2 commitment). Validation only
    /// compares it with the ASERT target: the caller is responsible for computing it over the
    /// encoded header with the RandomX key (seed) of the block's own branch, or for passing
    /// [`POW_CHECKED`] for a stored block whose header was checked so before.
    pub pow_hash: &'a [u8; 32],
}

/// The `pow_hash` of a block whose proof of work was checked when its header was accepted
/// (a stored block replayed at a restart, a rebuild or the history replay): the zero hash
/// meets every target. Never pass it for a header that was not checked with the correct
/// RandomX seed of its branch (audit consensus Q2).
pub const POW_CHECKED: [u8; 32] = [0; 32];

/// The state transition of a block body (05 §5.3), computed on overlays.
#[derive(Debug)]
struct Transition {
    frontier: Frontier,
    nf: NfDelta,
    cb_cms: Vec<WideDigest>,
    sigma: StateVector,
}

/// Validated changes of one block, applied by `commit`.
#[derive(Debug)]
struct Delta {
    h: u64,
    tip: Tip,
    header: Header,
    econ: HeaderEcon,
    t: Transition,
    epoch_leaves: (u64, u64),
    packer: Packer,
    /// `(E, n(E))` if the block is `last(E)`.
    finished: Option<(u64, u64)>,
}

fn shape_index(s: Shape) -> usize {
    match s {
        Shape::TwoToTwo => 0,
        Shape::EightToTwo => 1,
    }
}

/// Leaf slots of a transaction (05 §5.10): 2→2 = 1, 8→2 = 2.
pub fn tx_leaves(s: Shape) -> u64 {
    match s {
        Shape::TwoToTwo => 1,
        Shape::EightToTwo => 2,
    }
}

/// `σ_0` (05 §5.3): `(E_32, 0, nf_root_0, 1, cbq_root_0)`.
pub fn genesis_sigma(crypto: &impl ConsensusCrypto) -> StateVector {
    let empty = empty_roots(crypto);
    let nf = NullifierTree::new(crypto);
    StateVector {
        note_root: empty[DEPTH],
        note_count: 0,
        nf_root: nf.root(),
        nf_count: nf.count(),
        cbq_root: CoinbaseQueue::genesis(crypto).root(),
    }
}

/// `R_0`, the genesis state root (a protocol constant).
pub fn genesis_state_root(crypto: &impl ConsensusCrypto) -> ProofDigest {
    genesis_sigma(crypto).root(crypto, 0)
}

/// Find the fixed point `w = f(w)` of a weight function whose value depends on `w` only
/// through varint lengths (05 §5.2): iterate from `f(0)`; the sequence is non-decreasing.
fn weight_fixed_point(
    mut f: impl FnMut(u64) -> Result<u64, BlockError>,
) -> Result<u64, BlockError> {
    let mut w = 0;
    for _ in 0..16 {
        let next = f(w)?;
        if next == w {
            return Ok(w);
        }
        w = next;
    }
    Err(BlockError::Overflow)
}

/// Genesis block per spec 05 §5.11.
pub fn genesis_block(
    params: &Params,
    crypto: &impl ConsensusCrypto,
    bitcoin_block_hash: [u8; 32],
) -> (Header, BlockBody) {
    let body = BlockBody {
        coinbase: Coinbase {
            height: 0,
            outputs: vec![],
            claims: vec![],
            extra_nonce: bitcoin_block_hash.to_vec(),
        },
        txs: vec![],
        epoch_proofs: vec![],
    };
    let mut header = Header {
        height: 0,
        timestamp: u64::try_from(params.genesis_time).unwrap_or(0),
        prev_id: [0; ID_BYTES],
        tx_root: ids::tx_root(&body),
        witness_root: ids::witness_root(&body, &[]),
        state_root: genesis_state_root(crypto),
        epoch_root: ids::epoch_root(&body),
        weight: 0,
        fees: 0,
        generated: 0,
        epochs_proven: 0,
        nonce: 0,
    };
    let cb = &body.coinbase;
    header.weight = weight_fixed_point(|w| {
        let mut hd = header.clone();
        hd.weight = w;
        block_weight(
            params,
            hd.encode().len(),
            cb.encode().len(),
            cb.payee_section_len(),
            0,
            0,
        )
        .ok_or(BlockError::Overflow)
    })
    .unwrap_or(0);
    (header, body)
}

fn nf_reason(e: NfError) -> &'static str {
    match e {
        NfError::Zero => "zero nullifier",
        NfError::Spent => "nullifier already spent",
        NfError::Duplicate => "duplicate nullifier in block",
        NfError::Full => "nullifier tree full",
        NfError::Corrupt => "nullifier tree inconsistent",
    }
}

impl ChainState {
    /// State after the genesis block (genesis is not validated, it is fixed by parameters).
    pub fn from_genesis(
        params: Params,
        crypto: &impl ConsensusCrypto,
        header: &Header,
        _body: &BlockBody,
    ) -> Result<Self, &'static str> {
        params.validate()?;
        let id = ids::block_id(header);
        let econ =
            Econ::genesis(&params, crypto, header, &id).map_err(|_| "invalid genesis header")?;
        let sigma = genesis_sigma(crypto);
        Ok(Self {
            empty: empty_roots(crypto),
            tip: Tip {
                id,
                height: 0,
                timestamp: header.timestamp,
            },
            timestamps: VecDeque::from(vec![header.timestamp]),
            econ,
            frontier: Frontier::default(),
            nf: NullifierTree::new(crypto),
            cbq: CoinbaseQueue::genesis(crypto),
            sigmas: VecDeque::from(vec![(0, sigma)]),
            epoch_leaves: (0, 0),
            packer: Packer::new(),
            leaf_counts: BTreeMap::new(),
            params,
        })
    }

    /// Current tip.
    pub fn tip(&self) -> &Tip {
        &self.tip
    }

    /// Parameters.
    pub fn params(&self) -> &Params {
        &self.params
    }

    /// The header-derived part of the state.
    pub fn econ(&self) -> &Econ {
        &self.econ
    }

    /// The nullifier tree.
    pub fn nullifier_tree(&self) -> &NullifierTree {
        &self.nf
    }

    /// The coinbase-maturity queue.
    pub fn coinbase_queue(&self) -> &CoinbaseQueue {
        &self.cbq
    }

    /// The note-tree frontier.
    pub fn frontier(&self) -> &Frontier {
        &self.frontier
    }

    /// Value generated so far (`G(tip + 1)`).
    pub fn generated(&self) -> u128 {
        self.econ.generated()
    }

    /// Number of epochs claimed on this chain (`epochs_proven` of the tip).
    pub fn epochs_proven(&self) -> u64 {
        self.econ.epochs_proven()
    }

    /// Unclaimed aggregator reward `AGG[E]` of an epoch (saturated to u128).
    pub fn agg(&self, epoch: u64) -> u128 {
        u128::try_from(self.econ.agg(epoch)).unwrap_or(u128::MAX)
    }

    /// Whether an epoch is claimed on this chain (claims are in order, 05 §5.10).
    pub fn is_proven(&self, epoch: u64) -> bool {
        epoch < self.econ.epochs_proven()
    }

    /// True if the nullifier is spent.
    pub fn is_spent(&self, nf: &Digest) -> bool {
        self.nf.contains(nf)
    }

    /// `σ_h` of a block within the kept window (the last `ANCHOR_WINDOW + 1` blocks).
    pub fn sigma_at(&self, height: u64) -> Option<StateVector> {
        self.sigmas
            .iter()
            .find(|(h, _)| *h == height)
            .map(|(_, s)| *s)
    }

    /// `σ` of the tip.
    pub fn sigma(&self) -> StateVector {
        self.sigmas.back().map_or_else(
            || StateVector {
                note_root: [0; WIDE_BYTES],
                note_count: 0,
                nf_root: [0; WIDE_BYTES],
                nf_count: 0,
                cbq_root: [0; 52],
            },
            |(_, s)| *s,
        )
    }

    /// Note-tree root after the block at `height`, if within the kept window.
    pub fn note_root_at(&self, height: u64) -> Option<WideDigest> {
        self.sigma_at(height).map(|s| s.note_root)
    }

    /// Current note-tree root.
    pub fn note_root(&self, crypto: &impl Compress) -> WideDigest {
        self.frontier.root(crypto, &self.empty)
    }

    /// Number of notes in the tree.
    pub fn note_count(&self) -> u64 {
        self.frontier.size()
    }

    /// `F_min(h)` of a height up to the tip.
    pub fn f_min_at(&self, height: u64) -> Option<u128> {
        self.econ.f_min_at(height)
    }

    /// Smallest valid timestamp for the next block (median time past + 1).
    pub fn min_next_timestamp(&self) -> u64 {
        let ts: Vec<u64> = self.timestamps.iter().copied().collect();
        median_time_past(&ts).map_or(0, |m| m + 1)
    }

    /// Target for the next block.
    pub fn next_target(&self) -> U256 {
        asert::target_after(&self.params, self.tip.height, self.tip.timestamp)
    }

    fn epoch_of(&self, h: u64) -> u64 {
        h / self.params.epoch_len
    }

    /// `s(E)`: the first transition block of epoch `E` (`first(E)`, and 1 for `E = 0`: block 0
    /// is not a transition, 05 §5.10).
    fn epoch_start(&self, epoch: u64) -> u64 {
        epoch.saturating_mul(self.params.epoch_len).max(1)
    }

    /// The canonical leaf count `n(E)` (packing v1, 04 §4.5.3, 05 §5.10) of an epoch whose
    /// last block is connected on this chain; `None` otherwise.
    pub fn leaf_count(&self, epoch: u64) -> Option<u64> {
        self.leaf_counts.get(&epoch).copied()
    }

    /// Every leaf count `n(E)` this state holds (epochs whose last block it connected, or
    /// that a boundary record carried, [`Boundary::leaf_counts`]).
    pub fn leaf_counts(&self) -> &BTreeMap<u64, u64> {
        &self.leaf_counts
    }

    /// Adds the leaf counts this state lacks for epochs whose last block it has connected or
    /// started from (the history replay computed them from the bodies below a snapshot base,
    /// D93); counts it holds and later epochs are left alone.
    pub fn add_leaf_counts(&mut self, counts: &BTreeMap<u64, u64>) {
        let len = self.params.epoch_len.max(1);
        for (&e, &n) in counts {
            let done = e
                .checked_add(1)
                .and_then(|x| x.checked_mul(len))
                .is_some_and(|end| end <= self.tip.height.saturating_add(1));
            if done && payee::valid_leaf_count(n) {
                self.leaf_counts.entry(e).or_insert(n);
            }
        }
    }

    /// Medians for the next block: `(M_L, M_S)` (spec 05 §5.8).
    pub fn medians(&self) -> (u64, u64) {
        self.econ.medians(&self.params)
    }

    /// `F_min` for the next block.
    pub fn next_f_min(&self) -> u128 {
        self.econ.next_f_min(&self.params)
    }

    /// Leaf slots still available in the epoch of block `h = tip + 1` (05 §5.10).
    pub fn leaves_remaining(&self) -> u64 {
        let h = self.tip.height + 1;
        let used = if self.epoch_leaves.0 == self.epoch_of(h) {
            self.epoch_leaves.1
        } else {
            0
        };
        self.params.max_epoch_leaves.saturating_sub(used)
    }

    /// Resolve a 1-byte anchor for a transaction in block `h` (spec 03 §3.5).
    pub fn resolve_anchor(&self, h: u64, anchor: u8) -> Option<u64> {
        let top = h.checked_sub(1)?;
        let diff = top.wrapping_sub(u64::from(anchor)) % 256;
        let candidate = top.checked_sub(diff)?;
        let lowest = h.saturating_sub(self.params.anchor_window);
        (candidate >= lowest).then_some(candidate)
    }

    /// Assemble the statement of a transaction for block `h` (or for mempool admission at the
    /// next height). Returns `(statement, nominal_weight)`.
    pub fn tx_statement(&self, h: u64, tx: &Tx) -> Result<(TxStatement, u64), &'static str> {
        if usize::from(tx.fee_tier) >= self.params.fee_tiers.len() {
            return Err("fee tier outside FEE_TIERS");
        }
        let anchor_h = self
            .resolve_anchor(h, tx.anchor)
            .ok_or("anchor out of window")?;
        let root = self.note_root_at(anchor_h).ok_or("anchor root unknown")?;
        let fmin = self.f_min_at(anchor_h).ok_or("anchor fee rate unknown")?;
        let wmax = self.params.witness_max[shape_index(tx.shape)];
        let nominal = nominal_weight(&self.params, tx.encode().len() as u64, wmax);
        let fee = implied_fee(&self.params, usize::from(tx.fee_tier), fmin, nominal)
            .ok_or("fee overflow")?;
        let fee = u64::try_from(fee).map_err(|_| "fee exceeds u64")?;
        Ok((
            TxStatement {
                pool_id: POOL_ID,
                root,
                nullifiers: tx.nullifiers.clone(),
                cm_out: [tx.outputs[0].cm, tx.outputs[1].cm],
                fee,
                txid: ids::txid(tx),
            },
            nominal,
        ))
    }

    /// The chain statement of an epoch proof (05 §5.10) on this chain, for relay and the
    /// pending pool: the object is well formed (leaf count, `P(n_leaves)` canonical payees),
    /// `system_id = 2`, the proof within `MAX_EPOCH_PROOF_BYTES`, the epoch not yet claimed,
    /// its blocks connected and `n_leaves = n(E)` (06 §6.3). The proof itself is verified by
    /// the caller against the returned statement.
    pub fn chain_statement_for(
        &self,
        crypto: &impl ConsensusCrypto,
        e: &EpochProof,
    ) -> Result<ChainStatement, &'static str> {
        e.check_form()?;
        if e.proof.system_id != EPOCH_SYSTEM_ID {
            return Err("wrong proof system");
        }
        if e.epoch < self.econ.epochs_proven() {
            return Err("epoch already claimed");
        }
        let n = self
            .leaf_count(e.epoch)
            .ok_or("epoch not complete on this chain")?;
        if e.n_leaves != n {
            return Err("leaf count differs from n(E)");
        }
        self.epoch_statement(crypto, e)
            .ok_or("epoch not complete on this chain")
    }

    /// The chain statement of a well-formed epoch proof with its own leaf count and positional
    /// list (`Y` computed natively, 04 §4.5.7); `None` if the epoch is not complete on this
    /// chain or the object is malformed.
    pub fn epoch_statement(
        &self,
        crypto: &impl ConsensusCrypto,
        e: &EpochProof,
    ) -> Option<ChainStatement> {
        let y = payee::payee_digest(crypto, e.n_leaves, &e.payees)?;
        self.econ.chain_statement(e.epoch, y, e.n_leaves)
    }

    /// The checks a block accepted without its epoch proofs skipped (05 §5.10 step 4, D115),
    /// for proofs that arrived later: `body` is the block's stored body with those proofs, and
    /// `first_epoch` the parent's `epochs_proven`. Checks the number of proofs, `epoch_root`,
    /// body rule 4 except the proof verification (epoch, form, proof system, `n_leaves = n(E)`
    /// where this state knows `n(E)`, D93) and the binding part of body rule 5 (each claim's
    /// leaf count equals its proof's, every payee output's `pd` the proof's positional list).
    /// Returns the chain statements the proofs must verify against, in order. The epochs must
    /// be complete on this state's chain.
    pub fn late_epoch_proof_statements(
        &self,
        crypto: &impl ConsensusCrypto,
        first_epoch: u64,
        header: &Header,
        body: &BlockBody,
    ) -> Result<Vec<ChainStatement>, BlockError> {
        let k = header
            .epochs_proven
            .checked_sub(first_epoch)
            .and_then(|k| usize::try_from(k).ok())
            .ok_or(BlockError::Header("epochs_proven"))?;
        if body.epoch_proofs.len() != k {
            return Err(BlockError::Epoch {
                index: body.epoch_proofs.len().min(k),
                reason: "number of epoch proofs differs from k_h",
            });
        }
        if ids::epoch_root(body) != header.epoch_root {
            return Err(BlockError::Root("epoch_root"));
        }
        let cb = &body.coinbase;
        if cb.claims.len() != k {
            return Err(BlockError::Coinbase("n_claims differs from k_h"));
        }
        let mut statements = Vec::with_capacity(k);
        let mut at = 0usize;
        for (i, (e, &n_i)) in body.epoch_proofs.iter().zip(&cb.claims).enumerate() {
            let err = |reason| BlockError::Epoch { index: i, reason };
            if Some(e.epoch) != first_epoch.checked_add(i as u64) {
                return Err(err("epoch differs from the claimed epoch"));
            }
            e.check_form().map_err(err)?;
            if e.proof.system_id != EPOCH_SYSTEM_ID {
                return Err(err("wrong proof system"));
            }
            if self.leaf_count(e.epoch).is_some_and(|n| n != e.n_leaves) {
                return Err(err("n_leaves differs from n(E)"));
            }
            if e.n_leaves != n_i {
                return Err(BlockError::Coinbase(
                    "leaf count differs from the epoch proof's",
                ));
            }
            let p = kd_core::payee::payee_count(n_i);
            for j in 0..p {
                let o = cb
                    .outputs
                    .get(at + j)
                    .ok_or(BlockError::Coinbase("missing payee outputs"))?;
                if e.payees.get(j) != Some(&o.pd) {
                    return Err(BlockError::Coinbase(
                        "payee output pd differs from the positional list",
                    ));
                }
            }
            at += p;
            statements.push(
                self.epoch_statement(crypto, e)
                    .ok_or(err("epoch not complete"))?,
            );
        }
        Ok(statements)
    }

    /// Header rule 1 (height, parent, timestamps, PoW; the encoding is checked by the
    /// decoder) and rules 2–5 (05 §5.4) for a header on top of the tip, given its PoW hash;
    /// returns the header-derived quantities.
    pub fn check_header(
        &self,
        crypto: &impl ConsensusCrypto,
        header: &Header,
        pow_hash: &[u8; 32],
    ) -> Result<HeaderEcon, BlockError> {
        let h = self.tip.height.checked_add(1).ok_or(BlockError::Overflow)?;
        if header.height != h {
            return Err(BlockError::Header("height"));
        }
        if header.prev_id != self.tip.id {
            return Err(BlockError::Header("prev_id"));
        }
        let ts: Vec<u64> = self.timestamps.iter().copied().collect();
        check_timestamp(header.timestamp, &ts)?;
        if !asert::meets_target(pow_hash, self.next_target()) {
            return Err(BlockError::Pow);
        }
        self.econ
            .derive(&self.params, crypto, header, &ids::block_id(header))
    }

    /// The state transition of a body at height `h` (05 §5.3) on overlays: matured
    /// commitments, then per transaction its nullifiers and output commitments, then the
    /// coinbase digest. Errors name the failing transaction.
    fn transition(
        &self,
        crypto: &impl ConsensusCrypto,
        h: u64,
        txs: &[Tx],
        coinbase: &Coinbase,
    ) -> Result<Transition, BlockError> {
        let mut frontier = self.frontier.clone();
        for cm in self.cbq.maturing(h) {
            frontier
                .append(crypto, *cm)
                .map_err(|_| BlockError::TreeFull)?;
        }
        let mut nf = self.nf.begin();
        for (i, tx) in txs.iter().enumerate() {
            for v in &tx.nullifiers {
                self.nf.insert(&mut nf, v).map_err(|e| BlockError::Tx {
                    index: i,
                    reason: nf_reason(e),
                })?;
            }
            for o in &tx.outputs {
                frontier
                    .append(crypto, o.cm)
                    .map_err(|_| BlockError::TreeFull)?;
            }
        }
        let nf_root = self.nf.finish(crypto, &mut nf);
        let cb_cms: Vec<WideDigest> = coinbase
            .outputs
            .iter()
            .enumerate()
            .map(|(k, o)| {
                crypto.coinbase_cm(&o.pd, o.value, h, u32::try_from(k).unwrap_or(u32::MAX))
            })
            .collect();
        let sigma = StateVector {
            note_root: frontier.root(crypto, &self.empty),
            note_count: frontier.size(),
            nf_root,
            nf_count: nf.count(),
            cbq_root: self.cbq.preview(crypto, h, &cb_cms),
        };
        Ok(Transition {
            frontier,
            nf,
            cb_cms,
            sigma,
        })
    }

    /// Check the coinbase against the claims (body rule 5, 05 §5.4, §5.7; D83): `n_claims =
    /// k_h`; for every claim `i` the leaf count `n_i = n(E_i)` and the next `P(n_i)` outputs
    /// are the payee outputs, one per payee position in positional order, with the values of
    /// the split of `payout_i` by the positions' units; the miner outputs; the coinbase total.
    /// `proofs` are the block's epoch proofs if available (then `n_i` must equal the proof's
    /// `n_leaves` and every payee output's `pd` the proof's list entry). For a claimed epoch
    /// `E` with `unknown_n_ok(E)`, `n_i = n(E_i)` is not checked if this state does not hold
    /// that epoch's leaf count (its bodies are below a snapshot base, 05 §5.10 step 4, D93).
    fn check_coinbase(
        &self,
        h: u64,
        cb: &Coinbase,
        e: &HeaderEcon,
        proofs: Option<&[EpochProof]>,
        unknown_n_ok: &impl Fn(u64) -> bool,
    ) -> Result<(), BlockError> {
        let err = BlockError::Coinbase;
        if cb.height != h {
            return Err(err("height"));
        }
        if cb.claims.len() != e.claims.len() {
            return Err(err("n_claims differs from k_h"));
        }
        let mut at = 0usize;
        for (i, (&n_i, claim)) in cb.claims.iter().zip(&e.claims).enumerate() {
            if !payee::valid_leaf_count(n_i) {
                return Err(err("leaf count outside 1..=2^23"));
            }
            match self.leaf_count(claim.epoch) {
                Some(n) if n == n_i => {}
                Some(_) => return Err(err("leaf count differs from n(E)")),
                None if unknown_n_ok(claim.epoch) => {}
                None => return Err(err("leaf count of the claimed epoch unknown")),
            }
            let ep = proofs.and_then(|p| p.get(i));
            if let Some(ep) = ep
                && ep.n_leaves != n_i
            {
                return Err(err("leaf count differs from the epoch proof's"));
            }
            let values = payee::split(claim.payout, n_i).ok_or(err("invalid leaf count"))?;
            for (j, v) in values.iter().enumerate() {
                let o = cb.outputs.get(at + j).ok_or(err("missing payee outputs"))?;
                if o.value != *v {
                    return Err(err("payee output value differs from its share"));
                }
                if let Some(ep) = ep
                    && ep.payees.get(j) != Some(&o.pd)
                {
                    return Err(err("payee output pd differs from the positional list"));
                }
            }
            at += values.len();
        }
        let mut total: u128 = 0;
        for (k, o) in cb.outputs.iter().enumerate() {
            if k >= at && o.value < self.params.min_coinbase_output {
                return Err(err("miner output below minimum"));
            }
            total += u128::from(o.value);
        }
        if total != e.cb_total {
            return Err(err("total differs from cb_total(h)"));
        }
        Ok(())
    }

    /// Validate `block` on top of the current tip and apply it.
    pub fn apply_block(
        &mut self,
        crypto: &impl ConsensusCrypto,
        verifier: &impl ProofVerifier,
        block: BlockInput<'_>,
    ) -> Result<BlockUndo, BlockError> {
        self.apply_block_with(crypto, verifier, block, Validation::Full)
    }

    /// Like [`ChainState::apply_block`] for a block whose witnesses this node pruned after
    /// validating it ([`Validation::WithoutWitnesses`]): every rule except the witness checks;
    /// `block.witnesses` is ignored. If the block claims epochs but carries no epoch proofs
    /// (pruned), `epoch_root`, the proofs and the binding of the payee section to them are not
    /// checked; the section's form and split are.
    pub fn apply_block_without_witnesses(
        &mut self,
        crypto: &impl ConsensusCrypto,
        verifier: &impl ProofVerifier,
        block: BlockInput<'_>,
    ) -> Result<BlockUndo, BlockError> {
        self.apply_block_with(crypto, verifier, block, Validation::WithoutWitnesses)
    }

    /// Validate `block` with the checks of `mode` on top of the tip without applying it (the
    /// state is unchanged). For a candidate block whose proof of work is not to be checked
    /// (`validate_block_template`, 07 §7.8), pass [`POW_CHECKED`] as its `pow_hash`: nothing is
    /// stored or committed, so no unchecked header can enter the chain this way.
    pub fn check_block(
        &self,
        crypto: &impl ConsensusCrypto,
        verifier: &impl ProofVerifier,
        block: BlockInput<'_>,
        mode: Validation,
    ) -> Result<(), BlockError> {
        self.validate(crypto, verifier, block, mode).map(|_| ())
    }

    /// Validate `block` with the checks of `mode` and apply it.
    pub fn apply_block_with(
        &mut self,
        crypto: &impl ConsensusCrypto,
        verifier: &impl ProofVerifier,
        block: BlockInput<'_>,
        mode: Validation,
    ) -> Result<BlockUndo, BlockError> {
        let delta = self.validate(crypto, verifier, block, mode)?;
        Ok(self.commit(crypto, delta))
    }

    #[allow(clippy::too_many_lines)]
    fn validate(
        &self,
        crypto: &impl ConsensusCrypto,
        verifier: &impl ProofVerifier,
        b: BlockInput<'_>,
        mode: Validation,
    ) -> Result<Delta, BlockError> {
        let pruned = !matches!(
            mode,
            Validation::Full | Validation::FullProofsOptional { .. }
        );
        // `n(E)` of an epoch whose bodies lie below the snapshot base is not held: unchecked,
        // per claimed epoch, for an epoch covered by the base's chain proof, and for a block
        // validated before (05 §5.10 step 4, D93); the history replay, from genesis, checks
        // it. A claim of a later epoch is checked against `n(E)` in every mode.
        let unknown_n_ok = |epoch: u64| match mode {
            Validation::Full | Validation::History => false,
            Validation::FullProofsOptional { covered } => epoch <= covered,
            Validation::WithoutWitnesses => true,
        };
        let p = &self.params;
        let header = b.header;
        let body = b.body;
        // Header rules.
        let econ = self.check_header(crypto, header, b.pow_hash)?;
        let h = econ.height;
        let k = econ.claims.len();

        // Body rule 1: roots.
        if ids::tx_root(body) != header.tx_root {
            return Err(BlockError::Root("tx_root"));
        }
        if !pruned {
            if b.witnesses.len() != body.txs.len() {
                return Err(BlockError::WitnessCount);
            }
            if ids::witness_root(body, b.witnesses) != header.witness_root {
                return Err(BlockError::Root("witness_root"));
            }
        }
        let have_proofs = match mode {
            Validation::Full => true,
            // Without its proofs only if the chain proof covers every epoch it claims.
            Validation::FullProofsOptional { covered } => {
                !(body.epoch_proofs.is_empty()
                    && k > 0
                    && econ.claims.iter().all(|c| c.epoch <= covered))
            }
            Validation::WithoutWitnesses => !(body.epoch_proofs.is_empty() && k > 0),
            Validation::History => false,
        };
        if have_proofs {
            if body.epoch_proofs.len() != k {
                return Err(BlockError::Epoch {
                    index: body.epoch_proofs.len().min(k),
                    reason: "number of epoch proofs differs from k_h",
                });
            }
            if ids::epoch_root(body) != header.epoch_root {
                return Err(BlockError::Root("epoch_root"));
            }
        } else if k > 0
            && matches!(mode, Validation::FullProofsOptional { .. })
            && ids::epoch_root(body) == header.epoch_root
        {
            // Accepted without its proofs, but its header commits to none although it claims
            // `k > 0` epochs: no proofs can ever match it (audit L-9).
            return Err(BlockError::Root("epoch_root"));
        }

        // Transactions: statements, fees, weight, epoch limit.
        let mut statements = Vec::with_capacity(body.txs.len());
        let mut fees: u128 = 0;
        let mut nominal_sum: u64 = 0;
        let mut leaves: u64 = 0;
        for (i, tx) in body.txs.iter().enumerate() {
            let err = |reason| BlockError::Tx { index: i, reason };
            let (s, nominal) = self.tx_statement(h, tx).map_err(err)?;
            if !pruned {
                let w = &b.witnesses[i];
                if w.proofs.len() != 1 || w.proofs[0].system_id != TX_SYSTEM_ID {
                    return Err(err("witness must contain exactly one v1 proof"));
                }
                if w.encode().len() as u64 > p.witness_max[shape_index(tx.shape)] {
                    return Err(err("witness too large"));
                }
            }
            fees = fees
                .checked_add(u128::from(s.fee))
                .ok_or(BlockError::Overflow)?;
            nominal_sum = nominal_sum
                .checked_add(nominal)
                .ok_or(BlockError::Overflow)?;
            leaves += tx_leaves(tx.shape);
            statements.push(s);
        }
        // Body rule 6.
        if fees != header.fees {
            return Err(BlockError::Body("fees"));
        }
        let cb = &body.coinbase;
        let proofs = have_proofs.then_some(body.epoch_proofs.as_slice());
        // Body rule 4 (form; the proofs are verified last): epoch, form, `n_leaves = n(E)`.
        let mut chain_statements = Vec::new();
        if let Some(proofs) = proofs {
            for (i, (e, claim)) in proofs.iter().zip(&econ.claims).enumerate() {
                let err = |reason| BlockError::Epoch { index: i, reason };
                if e.epoch != claim.epoch {
                    return Err(err("epoch differs from the claimed epoch"));
                }
                e.check_form().map_err(err)?;
                if e.proof.system_id != EPOCH_SYSTEM_ID {
                    return Err(err("wrong proof system"));
                }
                match self.leaf_count(e.epoch) {
                    Some(n) if n == e.n_leaves => {}
                    None if unknown_n_ok(e.epoch) => {}
                    _ => return Err(err("n_leaves differs from n(E)")),
                }
                let st = self
                    .epoch_statement(crypto, e)
                    .ok_or(err("epoch not complete"))?;
                chain_statements.push(st);
            }
        }
        // Body rule 5 (before the weight: a malformed payee section changes it).
        self.check_coinbase(h, cb, &econ, proofs, &unknown_n_ok)?;
        let weight = block_weight(
            p,
            header.encode().len(),
            cb.encode().len(),
            cb.payee_section_len(),
            nominal_sum,
            k as u64,
        )
        .ok_or(BlockError::Overflow)?;
        if weight != header.weight {
            return Err(BlockError::Body("weight"));
        }
        // Body rule 3: epoch limit.
        let epoch = self.epoch_of(h);
        let used = if self.epoch_leaves.0 == epoch {
            self.epoch_leaves.1
        } else {
            0
        };
        let leaves_after = used.checked_add(leaves).ok_or(BlockError::Overflow)?;
        if leaves_after > p.max_epoch_leaves {
            return Err(BlockError::EpochLimit);
        }
        // Packing v1 of the epoch (05 §5.10 "Leaf count"): `m_h`, the shapes, `o_h`.
        let mut packer = if h == self.epoch_start(epoch) {
            Packer::new()
        } else {
            self.packer.clone()
        };
        packer.push_block(
            self.cbq.maturing(h).len() as u64,
            body.txs.iter().map(|t| t.shape),
            cb.outputs.len() as u64,
        );
        let last = epoch
            .checked_add(1)
            .and_then(|e1| e1.checked_mul(p.epoch_len))
            .map(|x| x - 1);
        let finished = (last == Some(h)).then(|| (epoch, packer.clone().finish()));

        // Body rule 7: the state transition and its root.
        let t = self.transition(crypto, h, &body.txs, cb)?;
        if t.sigma.root(crypto, h) != header.state_root {
            return Err(BlockError::Body("state_root"));
        }

        // Proofs last (the expensive part).
        if !pruned {
            for (i, (s, w)) in statements.iter().zip(b.witnesses).enumerate() {
                if !verifier.verify_tx(s, &w.proofs[0]) {
                    return Err(BlockError::Tx {
                        index: i,
                        reason: "invalid proof",
                    });
                }
            }
        }
        if let Some(proofs) = proofs {
            for (i, (e, st)) in proofs.iter().zip(&chain_statements).enumerate() {
                if !verifier.verify_epoch(st, &e.proof) {
                    return Err(BlockError::Epoch {
                        index: i,
                        reason: "invalid epoch proof",
                    });
                }
            }
        }

        Ok(Delta {
            h,
            tip: Tip {
                id: ids::block_id(header),
                height: h,
                timestamp: header.timestamp,
            },
            header: header.clone(),
            econ,
            t,
            epoch_leaves: (epoch, leaves_after),
            packer,
            finished,
        })
    }

    fn commit(&mut self, crypto: &impl ConsensusCrypto, d: Delta) -> BlockUndo {
        let econ = self.econ.commit(&self.params, crypto, &d.header, &d.econ);
        let frontier = std::mem::replace(&mut self.frontier, d.t.frontier);
        let nf = self.nf.commit(crypto, d.t.nf);
        let cbq = self.cbq.commit(crypto, d.h, d.t.cb_cms);
        self.sigmas.push_back((d.h, d.t.sigma));
        let keep = usize::try_from(self.params.anchor_window).unwrap_or(usize::MAX) + 1;
        let sigma_evicted = if self.sigmas.len() > keep {
            self.sigmas.pop_front()
        } else {
            None
        };
        let timestamps = self.timestamps.clone();
        self.timestamps.push_back(d.tip.timestamp);
        while self.timestamps.len() > MTP_WINDOW {
            self.timestamps.pop_front();
        }
        let undo = BlockUndo {
            tip: std::mem::replace(&mut self.tip, d.tip),
            timestamps,
            econ,
            frontier,
            nf,
            cbq,
            sigma_evicted,
            epoch_leaves: self.epoch_leaves,
            packer: std::mem::replace(&mut self.packer, d.packer),
            finished_epoch: d.finished.map(|(e, _)| e),
        };
        self.epoch_leaves = d.epoch_leaves;
        if let Some((e, n)) = d.finished {
            self.leaf_counts.insert(e, n);
        }
        undo
    }

    /// Disconnect the tip block using its undo record.
    pub fn undo_block(&mut self, crypto: &impl ConsensusCrypto, undo: BlockUndo) {
        self.econ.undo(undo.econ);
        self.frontier = undo.frontier;
        self.nf.undo(crypto, undo.nf);
        self.cbq.undo(undo.cbq);
        self.sigmas.pop_back();
        if let Some(s) = undo.sigma_evicted {
            self.sigmas.push_front(s);
        }
        self.timestamps = undo.timestamps;
        self.tip = undo.tip;
        self.epoch_leaves = undo.epoch_leaves;
        self.packer = undo.packer;
        if let Some(e) = undo.finished_epoch {
            self.leaf_counts.remove(&e);
        }
    }

    /// Assemble a valid block on top of the tip (block templates, tests): the transactions
    /// (already admitted: statements, nullifiers and leaves are checked again here), the epoch
    /// proofs of the next epochs to claim (in epoch order), a miner output of the whole
    /// `miner_cap` to `miner_pd` (if at least `MIN_COINBASE_OUTPUT`), the header with the
    /// weight fixed point, `fees`, `generated`, `epochs_proven` and `state_root`, nonce 0.
    pub fn assemble_block(
        &self,
        crypto: &impl ConsensusCrypto,
        txs: &[(Tx, Witness)],
        epoch_proofs: Vec<EpochProof>,
        miner_pd: WideDigest,
        extra_nonce: Vec<u8>,
        timestamp: u64,
    ) -> Result<(Header, BlockBody, Vec<Witness>), BlockError> {
        let min = self.params.min_coinbase_output;
        let single = move |m: u64| -> Result<Vec<CoinbaseOutput>, BlockError> {
            Ok(if m >= min {
                vec![CoinbaseOutput {
                    pd: miner_pd,
                    value: m,
                }]
            } else {
                Vec::new()
            })
        };
        self.assemble_block_with(crypto, txs, epoch_proofs, &single, extra_nonce, timestamp)
    }

    /// [`ChainState::assemble_block`] with the miner outputs given by `miner`: called with the
    /// whole `miner_cap` (saturated to `u64`), it returns the miner outputs, which must each be
    /// at least `MIN_COINBASE_OUTPUT` and sum to at most that amount (template assembly, not a
    /// consensus rule; e.g. the P2Pool split of 06 §6.12.5, D164). The coinbase total follows
    /// the outputs returned.
    pub fn assemble_block_with(
        &self,
        crypto: &impl ConsensusCrypto,
        txs: &[(Tx, Witness)],
        epoch_proofs: Vec<EpochProof>,
        miner: &dyn Fn(u64) -> Result<Vec<CoinbaseOutput>, BlockError>,
        extra_nonce: Vec<u8>,
        timestamp: u64,
    ) -> Result<(Header, BlockBody, Vec<Witness>), BlockError> {
        let p = &self.params;
        let h = self.tip.height + 1;
        let k = epoch_proofs.len() as u64;
        let epochs_proven = self
            .econ
            .epochs_proven()
            .checked_add(k)
            .ok_or(BlockError::Overflow)?;
        let mut fees: u128 = 0;
        let mut nominal_sum: u64 = 0;
        let mut leaves = 0u64;
        for (i, (tx, _)) in txs.iter().enumerate() {
            let (s, nominal) = self
                .tx_statement(h, tx)
                .map_err(|reason| BlockError::Tx { index: i, reason })?;
            fees += u128::from(s.fee);
            nominal_sum += nominal;
            leaves += tx_leaves(tx.shape);
        }
        if leaves > self.leaves_remaining() {
            return Err(BlockError::EpochLimit);
        }
        let body_txs: Vec<Tx> = txs.iter().map(|(t, _)| t.clone()).collect();
        let witnesses: Vec<Witness> = txs.iter().map(|(_, w)| w.clone()).collect();
        for (i, e) in epoch_proofs.iter().enumerate() {
            e.check_form()
                .map_err(|reason| BlockError::Epoch { index: i, reason })?;
        }
        let claims: Vec<u64> = epoch_proofs.iter().map(|e| e.n_leaves).collect();
        let mut header = Header {
            height: h,
            timestamp: timestamp.max(self.min_next_timestamp()),
            prev_id: self.tip.id,
            tx_root: [0; ID_BYTES],
            witness_root: [0; ID_BYTES],
            state_root: [0; 52],
            epoch_root: [0; ID_BYTES],
            weight: 0,
            fees,
            generated: 0,
            epochs_proven,
            nonce: 0,
        };
        let mut coinbase = Coinbase {
            height: h,
            outputs: Vec::new(),
            claims,
            extra_nonce,
        };
        // Weight fixed point; the economics (payouts, penalty) follow the weight.
        let weight = weight_fixed_point(|w| {
            let e = self.economics_for(w, fees, epochs_proven)?;
            coinbase.outputs = self.coinbase_outputs(&e, &epoch_proofs, miner)?;
            header.weight = w;
            header.generated = self.generated_after(&e, &coinbase)?;
            block_weight(
                p,
                header.encode().len(),
                coinbase.encode().len(),
                coinbase.payee_section_len(),
                nominal_sum,
                k,
            )
            .ok_or(BlockError::Overflow)
        })?;
        let e = self.economics_for(weight, fees, epochs_proven)?;
        coinbase.outputs = self.coinbase_outputs(&e, &epoch_proofs, miner)?;
        header.weight = weight;
        header.generated = self.generated_after(&e, &coinbase)?;
        let t = self.transition(crypto, h, &body_txs, &coinbase)?;
        header.state_root = t.sigma.root(crypto, h);
        let body = BlockBody {
            coinbase,
            txs: body_txs,
            epoch_proofs,
        };
        header.tx_root = ids::tx_root(&body);
        header.witness_root = ids::witness_root(&body, &witnesses);
        header.epoch_root = ids::epoch_root(&body);
        Ok((header, body, witnesses))
    }

    fn economics_for(
        &self,
        weight: u64,
        fees: u128,
        epochs_proven: u64,
    ) -> Result<HeaderEcon, BlockError> {
        self.econ
            .economics(&self.params, weight, fees, epochs_proven)
    }

    /// Payee outputs per the split (one per payee position of each claim, in positional
    /// order), then the miner outputs `miner(miner_cap)`.
    fn coinbase_outputs(
        &self,
        e: &HeaderEcon,
        proofs: &[EpochProof],
        miner: &dyn Fn(u64) -> Result<Vec<CoinbaseOutput>, BlockError>,
    ) -> Result<Vec<CoinbaseOutput>, BlockError> {
        let mut out = Vec::new();
        for (claim, ep) in e.claims.iter().zip(proofs) {
            if ep.epoch != claim.epoch {
                return Err(BlockError::Epoch {
                    index: out.len(),
                    reason: "epoch proofs not in claim order",
                });
            }
            let values = payee::split(claim.payout, ep.n_leaves)
                .ok_or(BlockError::Coinbase("invalid leaf count"))?;
            if values.len() != ep.payees.len() {
                return Err(BlockError::Coinbase("payee list length differs from P(n)"));
            }
            for (pd, v) in ep.payees.iter().zip(values) {
                out.push(CoinbaseOutput { pd: *pd, value: v });
            }
        }
        let cap = u64::try_from(e.miner_cap).unwrap_or(u64::MAX);
        let outs = miner(cap)?;
        let mut sum = 0u64;
        for o in &outs {
            if o.value < self.params.min_coinbase_output {
                return Err(BlockError::Coinbase(
                    "miner output below MIN_COINBASE_OUTPUT",
                ));
            }
            sum = sum
                .checked_add(o.value)
                .filter(|s| *s <= cap)
                .ok_or(BlockError::Coinbase("miner outputs above miner_cap"))?;
        }
        out.extend(outs);
        Ok(out)
    }

    /// `G(h + 1) = G(h) + Σ coinbase v − fees + agg − claimed` (05 §5.7).
    fn generated_after(&self, e: &HeaderEcon, cb: &Coinbase) -> Result<u128, BlockError> {
        let total: u128 = cb.outputs.iter().map(|o| u128::from(o.value)).sum();
        let plus = U256::from(e.g) + U256::from(total) + U256::from(e.agg);
        let minus = U256::from(e.fees) + e.claimed;
        let g = plus
            .checked_sub(minus)
            .ok_or(BlockError::Coinbase("supply would become negative"))?;
        u128::try_from(g).map_err(|_| BlockError::Overflow)
    }
}
