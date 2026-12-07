//! `HISTORY` replay (05 §5.10, D73): a node that synced from a snapshot downloads the
//! permanent bodies `1 … base` in the background, checks each against its header's `tx_root`
//! ([`NodeCore::put_history_body`]) and replays them natively from genesis without witnesses
//! ([`NodeCore::history_step`]): every body rule except those that need witnesses or epoch
//! proofs, and the state root of every block. A block that fails is invalid for this node: it
//! takes the replay state before it as its state and follows the best chain without it.
//!
//! Progress survives a restart (audit L6): at every epoch boundary the replay stores a
//! checkpoint — a boundary record of its state ([`META_CHECKPOINT`]) and the nullifier leaves
//! changed since the last checkpoint (`kd_storage` `history_leaves`) — and a restarted node
//! continues from it after checking it against the main chain's headers like any boundary
//! state. The check of the claims above the base that follows the replay
//! ([`NodeCore::history_check_tail`]) is recorded when it passed ([`META_TAIL_CHECKED`]) and
//! runs again at the next start until then (audit L7).

use std::collections::{BTreeMap, BTreeSet};

use kd_consensus::imt::NfLeaf;
use kd_consensus::state::{
    BlockInput, ChainState, ConsensusCrypto, POW_CHECKED, ProofVerifier, Validation,
};
use kd_core::ids;
use kd_core::types::{BlockBody, Header};
use kd_storage::{BlockMeta, Store, WriteBatch};

use super::boundary::Record;
use super::{Base, META_BASE, NodeCore, NodeError, PowHasher, STATUS_INVALID, Trusted};
use crate::chain::BlockId;

/// Metadata key: `[1]` once the replay reached the base.
pub(crate) const META_DONE: &str = "history_done";
/// Metadata key: the boundary record of the replay checkpoint (its nullifier leaves are in the
/// `history_leaves` table).
pub(crate) const META_CHECKPOINT: &str = "history_checkpoint";
/// Metadata key: `[1]` once the claims above the base were checked after the replay.
pub(crate) const META_TAIL_CHECKED: &str = "history_tail_checked";
const META_NATIVE_REJECTION: &str = "history_native_rejection";

/// A definitive native verdict, bound to the snapshot base and a main block (D247).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct NativeRejection {
    base: Base,
    height: u64,
    id: BlockId,
}

impl NativeRejection {
    fn encode(self) -> Vec<u8> {
        let mut bytes = self.base.encode();
        bytes.extend_from_slice(&self.height.to_le_bytes());
        bytes.extend_from_slice(&self.id);
        bytes
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            base: Base::decode(bytes.get(..Base::LEN)?)?,
            height: u64::from_le_bytes(bytes.get(Base::LEN..Base::LEN + 8)?.try_into().ok()?),
            id: bytes.get(Base::LEN + 8..)?.try_into().ok()?,
        })
    }

    fn check(
        self,
        rows: &kd_storage::Snapshot,
        base: Option<Base>,
        tip: u64,
    ) -> Result<(), NodeError> {
        if base != Some(self.base)
            || self.height == 0
            || self.height > self.base.height
            || self.base.height > tip
            || rows.main_at(self.height)? != Some(self.id)
            || rows.main_at(self.base.height)? != Some(self.base.id)
        {
            return Err(NodeError::Corrupt);
        }
        Ok(())
    }
}

/// A definitive bad-block root from native replay or its post-replay claim check (D207).
/// Separate from the block's swept metadata; never written for hearsay or refused depth.
pub(super) fn rejected_key(id: &BlockId) -> String {
    format!("history_rejected:{}", hex::encode(id))
}

/// Permanent body data is bound by `tx_root`; optional proofs, if present, have their
/// own commitment. A stored row failing this check is not evidence against the block.
fn body_is_bound(header: &Header, body: &BlockBody) -> bool {
    ids::tx_root(body) == header.tx_root
        && (body.epoch_proofs.is_empty() || ids::epoch_root(body) == header.epoch_root)
}

pub(super) fn decode_bound_body(header: &Header, bytes: &[u8]) -> Result<BlockBody, NodeError> {
    let body = BlockBody::decode(bytes).map_err(|_| NodeError::Corrupt)?;
    if !body_is_bound(header, &body) {
        return Err(NodeError::Corrupt);
    }
    Ok(body)
}

/// The pending post-replay check of the stored tail, before startup publishes a state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StartupTail {
    NotPending,
    Checked,
    Rejected { height: u64, id: BlockId },
}

/// Progress of the `HISTORY` replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HistoryStatus {
    /// Nothing to replay: the node has every body from genesis (it did not sync from a
    /// snapshot), or the replay finished.
    Complete,
    /// Replaying: every block up to `replayed` passed; the base is at `base`.
    Running {
        /// Highest replayed height.
        replayed: u64,
        /// The base height.
        base: u64,
    },
    /// Not replaying (`--state-only`): the blocks at or below `base` are covered only by the
    /// chain proof.
    Off {
        /// The base height.
        base: u64,
    },
    /// The block at `height` failed the replay (05 §5.10): it and its descendants are
    /// invalid for this node.
    Failed {
        /// Height of the invalid block.
        height: u64,
    },
}

/// The replay state.
#[derive(Debug, Default)]
pub(crate) struct History {
    /// Replaying (a base exists, not `--state-only`, not finished).
    running: bool,
    done: bool,
    /// Replayed counts retained until the post-replay check is acknowledged.
    tail_pending: Option<BTreeMap<u64, u64>>,
    stopped: bool,
    failed: Option<u64>,
    /// The replay state (after block `at`), created at the first step.
    state: Option<ChainState>,
    at: u64,
    /// Nullifier leaves of the replay state changed since the last checkpoint.
    touched: BTreeSet<u64>,
}

impl History {
    /// State after opening the store.
    pub(crate) fn open(&mut self, store: &Store, base: Option<Base>) -> Result<(), NodeError> {
        let rows = store.read()?;
        let mut done = rows.meta_value(META_DONE)?.as_deref() == Some(&[1u8][..]);
        let stale = match base {
            Some(base) if done => !rows.has_block_data(&base.id)?,
            _ => false,
        };
        drop(rows);
        if stale {
            // Older versions left the completion flags after state-only pruning.
            let batch = store.batch()?;
            clear_replay(&batch)?;
            batch.commit()?;
            done = false;
        }
        *self = Self {
            running: base.is_some() && !done,
            done: base.is_none() || done,
            ..Self::default()
        };
        Ok(())
    }

    /// A new base was installed: replay again from genesis (unless `run` is false).
    pub(crate) fn reset(&mut self, run: bool) {
        *self = Self {
            running: run,
            stopped: !run,
            ..Self::default()
        };
    }

    /// `--state-only`: no replay.
    pub(crate) fn stop(&mut self) {
        self.running = false;
        self.stopped = true;
        self.state = None;
        self.touched.clear();
    }

    /// Whether block `h` (at or below the base) has been checked by the replay.
    pub(crate) fn verified(&self, h: u64) -> bool {
        self.done || (self.state.is_some() && h <= self.at)
    }
}

/// Deletes the replay checkpoint in `b` (the replay finished, failed or starts over).
pub(crate) fn clear_checkpoint(b: &WriteBatch) -> Result<(), NodeError> {
    b.delete_meta_value(META_CHECKPOINT)?;
    b.clear_history_leaves(0)?;
    Ok(())
}

/// Invalidate all replay progress when the recorded main-chain bodies are no longer held.
pub(super) fn clear_replay(b: &WriteBatch) -> Result<(), NodeError> {
    b.delete_meta_value(META_DONE)?;
    b.delete_meta_value(META_TAIL_CHECKED)?;
    clear_checkpoint(b)
}

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    /// The replay state after opening the store ([`NodeCore::open`]): a running replay
    /// continues from its checkpoint if that is on the main chain below the base and checks
    /// out against the headers, else from genesis.
    pub(super) fn open_history(&mut self) -> Result<(), NodeError> {
        self.history.open(&self.store, self.base)?;
        let (true, Some(base)) = (self.history.running, self.base) else {
            return Ok(());
        };
        let Some(raw) = self.store.read()?.meta_value(META_CHECKPOINT)? else {
            return Ok(());
        };
        let restored = (|| -> Result<ChainState, NodeError> {
            let rec = Record::decode(&raw).ok_or(NodeError::Corrupt)?;
            if rec.height >= base.height || self.main_id_at(rec.height)? != Some(rec.id) {
                return Err(NodeError::Corrupt);
            }
            let n = rec.parts.sigma.nf_count;
            let leaves = self
                .store
                .read()?
                .history_leaves(n)?
                .iter()
                .map(|x| NfLeaf::decode(x))
                .collect::<Option<Vec<_>>>()
                .filter(|l| l.len() as u64 == n)
                .ok_or(NodeError::Corrupt)?;
            Ok(self.state_from_record(&rec, leaves)?.0)
        })();
        match restored {
            Ok(state) => {
                self.history.at = state.tip().height;
                tracing::info!(height = self.history.at, "HISTORY replay continues");
                self.history.state = Some(state);
            }
            Err(e) => {
                tracing::warn!("the HISTORY replay checkpoint is not usable ({e}): from genesis");
                let b = self.store.batch()?;
                clear_checkpoint(&b)?;
                b.commit()?;
            }
        }
        Ok(())
    }

    /// Deletes a stored replay checkpoint (`--state-only` does not replay: its leaves would
    /// stay on disk for nothing).
    pub(super) fn drop_history_checkpoint(&self) -> Result<(), NodeError> {
        if self.store.read()?.meta_value(META_CHECKPOINT)?.is_none() {
            return Ok(());
        }
        let b = self.store.batch()?;
        clear_checkpoint(&b)?;
        b.commit()?;
        Ok(())
    }

    /// Complete the local verdict preflight before normal startup tries to apply a tail
    /// that may no longer pass with the replayed counts (D223).
    pub(super) fn inspect_startup_tail(&self, tip: u64) -> Result<StartupTail, NodeError> {
        let Some(base) = self.base else {
            return Ok(StartupTail::NotPending);
        };
        let r = self.store.read()?;
        let done = r.meta_value(META_DONE)?.as_deref() == Some(&[1u8][..]);
        let checked = r.meta_value(META_TAIL_CHECKED)?.as_deref() == Some(&[1u8][..]);
        // An old state-only base move could leave completion flags without its body (D206).
        if !done || checked || !r.has_block_data(&base.id)? {
            return Ok(StartupTail::NotPending);
        }
        if base.height > tip || r.main_at(base.height)? != Some(base.id) {
            return Err(NodeError::Corrupt);
        }
        drop(r);
        let (state, _) = self.boundary_state(base.height)?;
        if state.tip().id != base.id || state.tip().height != base.height {
            return Err(NodeError::Corrupt);
        }
        tracing::info!("checking the stored tail before rebuilding the startup tip");
        match self.first_wrong_history_claim(base.height, tip, state.leaf_counts())? {
            Some((height, id)) => Ok(StartupTail::Rejected { height, id }),
            None => Ok(StartupTail::Checked),
        }
    }

    /// Apply a definitive startup verdict without constructing the rejected tip's state.
    pub(super) fn recover_startup_tail(
        &mut self,
        stored_tip: u64,
        height: u64,
        id: &BlockId,
    ) -> Result<(), NodeError> {
        let prefix = height.checked_sub(1).ok_or(NodeError::Corrupt)?;
        tracing::error!(height, "stored claim failed the post-HISTORY check");
        self.mark_block_invalid(id);
        self.rebuild_to_recording_history_rejection(prefix, Some(id), Some(stored_tip))
    }

    /// Progress of the `HISTORY` replay.
    pub fn history_status(&self) -> HistoryStatus {
        if let Some(height) = self.history.failed {
            return HistoryStatus::Failed { height };
        }
        match self.base {
            None => HistoryStatus::Complete,
            Some(b) if self.history.tail_pending.is_some() => HistoryStatus::Running {
                replayed: b.height,
                base: b.height,
            },
            Some(_) if self.history.done => HistoryStatus::Complete,
            Some(b) if self.history.stopped || self.state_only => {
                HistoryStatus::Off { base: b.height }
            }
            Some(b) => HistoryStatus::Running {
                replayed: if self.history.state.is_some() {
                    self.history.at
                } else {
                    0
                },
                base: b.height,
            },
        }
    }

    /// Whether the node holds every permanent body from genesis and has checked them: it may
    /// advertise `HISTORY` (06 §6.9).
    pub fn serves_history(&self) -> bool {
        // A successful native correction publishes a fully replayed prefix with no base.
        // Its old rejection is diagnostic, not a pending history check on this prefix.
        !self.state_only
            && self.has_valid_tip()
            && (self.base.is_none() || matches!(self.history_status(), HistoryStatus::Complete))
    }

    /// Main-chain blocks at or below the base whose bodies the replay needs next and the node
    /// does not hold, lowest first, at most `max`.
    pub fn history_wanted(&self, max: usize) -> Vec<BlockId> {
        let (true, Some(base)) = (self.history.running, self.base) else {
            return Vec::new();
        };
        let Ok(r) = self.store.read() else {
            return Vec::new();
        };
        let from = if self.history.state.is_some() {
            self.history.at + 1
        } else {
            1
        };
        // Bounded scan ahead of the replay: downloads never run far ahead of it.
        let to = base
            .height
            .min(from.saturating_add(4u64.saturating_mul(max as u64)));
        let mut out = Vec::new();
        for h in from..=to {
            if out.len() >= max {
                break;
            }
            let Ok(Some(id)) = r.main_at(h) else { break };
            if !r.has_block_data(&id).unwrap_or(true) {
                out.push(id);
            }
        }
        out
    }

    /// A downloaded body of a main-chain block at or below the base: checked against the
    /// header's `tx_root` (and `epoch_root` if it carries epoch proofs) and stored.
    /// [`NodeError::BadBody`] on a mismatch (wrong data from the peer).
    pub fn put_history_body(&mut self, id: &BlockId, body: &BlockBody) -> Result<(), NodeError> {
        let Some(base) = self.base else {
            return Err(NodeError::Duplicate);
        };
        let rows = self.store.read()?;
        let Some(header) = self.headers_in(&rows).header(id)? else {
            return Err(NodeError::Orphan);
        };
        if header.height == 0
            || header.height > base.height
            || !self.headers_in(&rows).is_main(id)?
        {
            return Err(NodeError::Duplicate);
        }
        if rows.block_data(id)?.is_some() {
            return Err(NodeError::Duplicate);
        }
        let bytes = body.encode();
        if BlockBody::decode(&bytes).ok().as_ref() != Some(body) || !body_is_bound(&header, body) {
            return Err(NodeError::BadBody);
        }
        drop(rows);
        let b = self.store.batch()?;
        b.put_block_data(id, &bytes)?;
        b.commit()?;
        Ok(())
    }

    /// Replays up to `max` stored bodies after the last replayed one (05 §5.10, D73). Returns
    /// the number replayed. A block that fails makes the node drop it and its descendants
    /// ([`HistoryStatus::Failed`]).
    pub fn history_step(&mut self, max: usize) -> Result<usize, NodeError> {
        if let Some(counts) = self.history.tail_pending.take() {
            let result = self
                .base
                .ok_or(NodeError::Corrupt)
                .and_then(|base| self.history_check_tail(base.height, &counts));
            if let Err(error) = result {
                self.history.tail_pending = Some(counts);
                return Err(error);
            }
        }
        // Proactive work only: snapshot requests never start a replay (D200). The local
        // time and block budgets bound the time this extra work holds the node lock.
        self.snapshot_rebuild_tick(max)?;
        self.replay_history(max, None)
    }

    /// A startup correction replays only the named prefix: no work on the rejected
    /// block, and an unexpected failure on an earlier block cannot overwrite its intent.
    fn replay_history(&mut self, max: usize, prefix_only: Option<u64>) -> Result<usize, NodeError> {
        let (true, Some(base)) = (self.history.running, self.base) else {
            return Ok(0);
        };
        if self.history.state.is_none() {
            let gid = self.tree.genesis();
            let gh = self.header(&gid)?.ok_or(NodeError::Corrupt)?;
            let gb = BlockBody::decode(
                &self
                    .store
                    .read()?
                    .block_data(&gid)?
                    .ok_or(NodeError::Corrupt)?,
            )
            .map_err(|_| NodeError::Corrupt)?;
            let state =
                ChainState::from_genesis(self.state.params().clone(), &*self.crypto, &gh, &gb)
                    .map_err(NodeError::BadHeader)?;
            // Every leaf of the genesis tree goes into the first checkpoint.
            self.history.touched = (0..state.nullifier_tree().count()).collect();
            self.history.state = Some(state);
            self.history.at = 0;
        }
        let mut n = 0;
        let through = prefix_only.unwrap_or(base.height);
        while n < max && self.history.at < through {
            let h = self.history.at + 1;
            let rows = self.store.read()?;
            let id = rows.main_at(h)?.ok_or(NodeError::Corrupt)?;
            let Some(bytes) = rows.block_data(&id)? else {
                break;
            };
            let header = self
                .headers_in(&rows)
                .header(&id)?
                .ok_or(NodeError::Corrupt)?;
            let body = decode_bound_body(&header, &bytes)?;
            drop(rows);
            let trusted = Trusted;
            let Some(state) = self.history.state.as_mut() else {
                break;
            };
            let r = state.apply_block_with(
                &*self.crypto,
                &trusted,
                BlockInput {
                    header: &header,
                    body: &body,
                    witnesses: &[],
                    pow_hash: &POW_CHECKED,
                },
                Validation::History,
            );
            let undo = match r {
                Ok(u) => u,
                Err(e) => {
                    if prefix_only.is_some() {
                        tracing::error!(height = h, "saved HISTORY prefix cannot be replayed: {e}");
                        return Err(NodeError::Corrupt);
                    }
                    tracing::error!(height = h, "HISTORY replay: block is invalid: {e}");
                    self.history_failed(h, &id)?;
                    return Ok(n);
                }
            };
            let touched = undo.nf_touched();
            let epoch_len = state.params().epoch_len.max(1);
            let checkpoint = h < base.height && (h + 1).is_multiple_of(epoch_len);
            let written = (|| -> Result<(), NodeError> {
                // The permanent indexes of the replayed block: transactions, σ_h (not stored yet
                // below the anchor window of the base).
                let sigma = state.sigma();
                let b = self.store.batch()?;
                // A checkpoint at every epoch boundary below the base (audit L6).
                if checkpoint {
                    let tree = state.nullifier_tree();
                    // Include this block's staged leaves without publishing touched RAM
                    // or cloning the accumulated set before the batch is acknowledged.
                    for i in self.history.touched.iter().chain(touched.iter()) {
                        if let Some(l) = tree.leaf(*i) {
                            b.put_history_leaf(*i, &l.encode())?;
                        }
                    }
                    b.put_meta_value(
                        META_CHECKPOINT,
                        &Record::of_tip(state, &*self.crypto).encode(),
                    )?;
                }
                for (i, t) in body.txs.iter().enumerate() {
                    b.index_tx(&ids::txid(t), &id, u32::try_from(i).unwrap_or(u32::MAX))?;
                }
                // The replay's σ_h (checked against state_root) replaces any stored one.
                b.put_sigma(h, &sigma.encode())?;
                if h == base.height {
                    b.put_meta_value(META_DONE, &[1])?;
                    b.delete_meta_value(META_TAIL_CHECKED)?;
                    clear_checkpoint(&b)?;
                    // The leaf counts `n(E)` up to the base are known now: the stored boundary
                    // records (all at or above the base) carry them from here on (D93).
                    let counts = state.leaf_counts().clone();
                    for x in self.boundaries.keys() {
                        let Some(raw) = self.store.read()?.boundary(*x)? else {
                            continue;
                        };
                        let mut rec =
                            super::boundary::Record::decode(&raw).ok_or(NodeError::Corrupt)?;
                        let mut all: std::collections::BTreeMap<u64, u64> =
                            rec.leaf_counts.iter().copied().collect();
                        for (e, c) in &counts {
                            all.entry(*e).or_insert(*c);
                        }
                        rec.leaf_counts = all.into_iter().collect();
                        b.put_boundary(*x, &rec.encode())?;
                    }
                }
                b.commit()?;
                Ok(())
            })();
            if let Err(error) = written {
                // The successful replay apply is private scratch state. Restore it
                // on ANY local publication error; this is not a DB-abort receipt.
                state.undo_block(&*self.crypto, undo);
                return Err(error);
            }
            if checkpoint {
                self.history.touched.clear();
            } else {
                self.history.touched.extend(touched);
            }
            self.history.at = h;
            n += 1;
            if h == base.height {
                tracing::info!(height = h, "HISTORY replay complete");
                self.history.done = true;
                self.history.running = false;
                self.history.touched.clear();
                if let Some(replay) = self.history.state.take()
                    && let Err(error) = self.history_check_tail(base.height, replay.leaf_counts())
                {
                    self.history.tail_pending = Some(replay.leaf_counts().clone());
                    return Err(error);
                }
            }
        }
        Ok(n)
    }

    /// The replay reached the base: the live state takes the leaf counts `n(E)` of the epochs
    /// up to the base (it synced without their bodies), and the main-chain blocks above the
    /// base that claim such an epoch — accepted without `n_i = n(E_i)` (05 §5.10 step 4,
    /// D93) — are checked now. The first that fails is invalid: the node rebuilds its state
    /// below it and follows the best chain without it.
    fn history_check_tail(
        &mut self,
        base: u64,
        counts: &BTreeMap<u64, u64>,
    ) -> Result<(), NodeError> {
        self.state.add_leaf_counts(counts);
        if let Some((height, id)) =
            self.first_wrong_history_claim(base, self.state.tip().height, counts)?
        {
            tracing::error!(
                height,
                "a claim above the base has a leaf count other than n(E): block invalid"
            );
            self.correct_live_history_tail(height, &id)?;
            if let Err(e) = self.reorg_to_best() {
                tracing::warn!("after an invalid claim above the base: {e}");
            }
        }
        self.tail_checked()
    }

    /// A failed corrective write after a conclusive verdict must not release a serving core.
    fn correct_live_history_tail(&mut self, height: u64, id: &BlockId) -> Result<(), NodeError> {
        self.mark_block_invalid(id);
        let result = height
            .checked_sub(1)
            .ok_or(NodeError::Corrupt)
            .and_then(|prefix| self.rebuild_to_recording_history_rejection(prefix, Some(id), None));
        result.map_err(|source| NodeError::HistoryCorrection {
            height,
            source: Box::new(source),
        })
    }

    /// Classify only a main-chain claim whose permanent body matches its commitments.
    fn first_wrong_history_claim(
        &self,
        base: u64,
        tip: u64,
        counts: &BTreeMap<u64, u64>,
    ) -> Result<Option<(u64, BlockId)>, NodeError> {
        if base >= tip {
            return Ok(None);
        }
        let rows = self.store.read()?;
        let headers = self.headers_in(&rows);
        for h in base + 1..=tip {
            let (id, header) = headers.main(h)?.ok_or(NodeError::Corrupt)?;
            let from = headers
                .header(&header.prev_id)?
                .ok_or(NodeError::Corrupt)?
                .epochs_proven;
            if header.epochs_proven <= from {
                continue;
            }
            let bytes = rows.block_data(&id)?.ok_or(NodeError::Corrupt)?;
            let body = decode_bound_body(&header, &bytes)?;
            if (from..header.epochs_proven)
                .zip(&body.coinbase.claims)
                .any(|(epoch, n_i)| counts.get(&epoch).is_some_and(|n| n != n_i))
            {
                return Ok(Some((h, id)));
            }
        }
        Ok(None)
    }

    /// Records that the claims above the base were checked ([`META_TAIL_CHECKED`]).
    pub(super) fn tail_checked(&self) -> Result<(), NodeError> {
        let b = self.store.batch()?;
        b.put_meta_value(META_TAIL_CHECKED, &[1])?;
        b.commit()?;
        Ok(())
    }

    pub(super) fn pending_native_rejection(
        &self,
        tip: u64,
    ) -> Result<Option<NativeRejection>, NodeError> {
        let rows = self.store.read()?;
        let Some(bytes) = rows.meta_value(META_NATIVE_REJECTION)? else {
            return Ok(None);
        };
        let intent = NativeRejection::decode(&bytes).ok_or(NodeError::Corrupt)?;
        intent.check(&rows, self.base, tip)?;
        Ok(Some(intent))
    }

    /// Recover the replay state at the rejected block's parent before serving anything.
    /// An existing epoch checkpoint can shorten this; no new snapshot format is needed.
    pub(super) fn recover_native_rejection(
        &mut self,
        stored_tip: u64,
        intent: NativeRejection,
    ) -> Result<(), NodeError> {
        tracing::error!(
            height = intent.height,
            "resuming a recorded native HISTORY rejection"
        );
        self.open_history()?;
        let prefix = intent.height.checked_sub(1).ok_or(NodeError::Corrupt)?;
        if !self.history.running || self.history.at > prefix {
            return Err(NodeError::Corrupt);
        }
        while self.history.state.is_none() || self.history.at < prefix {
            if self.replay_history(256, Some(prefix))? == 0
                && (self.history.state.is_none() || self.history.at != prefix)
            {
                return Err(NodeError::Corrupt);
            }
        }
        self.apply_native_rejection(stored_tip, intent)
    }

    /// Block `h` failed native replay. Record the exact intent before changing either tip.
    fn history_failed(&mut self, h: u64, id: &BlockId) -> Result<(), NodeError> {
        if self.history.state.is_none() {
            return Err(NodeError::Corrupt);
        }
        let tip = self.state.tip().height;
        let correction = (|| {
            let intent = NativeRejection {
                base: self.base.ok_or(NodeError::Corrupt)?,
                height: h,
                id: *id,
            };
            intent.check(&self.store.read()?, self.base, tip)?;
            match self.pending_native_rejection(tip)? {
                Some(saved) if saved == intent => {}
                Some(_) => return Err(NodeError::Corrupt),
                None => {
                    let batch = self.store.batch()?;
                    batch.put_meta_value(META_NATIVE_REJECTION, &intent.encode())?;
                    batch.commit()?;
                }
            }
            self.apply_native_rejection(tip, intent)
        })();
        correction.map_err(|source| NodeError::HistoryCorrection {
            height: h,
            source: Box::new(source),
        })?;
        if let Err(e) = self.reorg_to_best() {
            tracing::warn!("after an invalid replayed block: {e}");
        }
        Ok(())
    }

    /// Take the checked replay prefix as the live state and discharge the exact intent
    /// in the same write that detaches the old main chain and records its rejected root.
    fn apply_native_rejection(
        &mut self,
        tip_h: u64,
        intent: NativeRejection,
    ) -> Result<(), NodeError> {
        let NativeRejection { height: h, id, .. } = intent;
        let prefix = h.checked_sub(1).ok_or(NodeError::Corrupt)?;
        let rows = self.store.read()?;
        let replay = self.history.state.as_ref().ok_or(NodeError::Corrupt)?;
        if self.history.at != prefix
            || replay.tip().height != prefix
            || rows.main_at(prefix)? != Some(replay.tip().id)
            || self.pending_native_rejection(tip_h)? != Some(intent)
        {
            return Err(NodeError::Corrupt);
        }
        self.mark_block_invalid(&id);
        let previous_epochs = self
            .headers_in(&rows)
            .main(tip_h)?
            .ok_or(NodeError::Corrupt)?
            .1
            .epochs_proven;
        let cache = self.prepare_main_cache(&rows, prefix)?;
        let detached = self.prepare_detached_headers(&rows, h, tip_h)?;
        let new_tip = rows.main_at(prefix)?.ok_or(NodeError::Corrupt)?;
        let work_index = self.work_index_at(&rows, self.work_cursor(&rows, &new_tip)?)?;
        for height in h..=tip_h {
            let id = rows.main_at(height)?.ok_or(NodeError::Corrupt)?;
            self.checked_work_fact(&rows, &id)?;
        }
        let stored = rows.nf_leaf_count()?;
        let Some(replay) = self.history.state.take() else {
            return Err(NodeError::Corrupt);
        };
        let written = (|| -> Result<(), NodeError> {
            let b = self.store.batch()?;
            let headers = self.headers_in(&rows);
            let mut removed = BTreeSet::new();
            for x in (h..=tip_h).rev() {
                let bid = rows.main_at(x)?.ok_or(NodeError::Corrupt)?;
                // A present but corrupt row still stops corrective publication. A missing
                // body does not prevent index cleanup, which uses recorded ownership.
                if let Some(bytes) = rows.block_data(&bid)? {
                    let header = headers.header(&bid)?.ok_or(NodeError::Corrupt)?;
                    decode_bound_body(&header, &bytes)?;
                }
                removed.insert(bid);
                b.unset_main(x)?;
                b.delete_sigma(x)?;
                b.put_meta(
                    &bid,
                    &BlockMeta {
                        height: x,
                        cumulative_work: [0; 32],
                        status: STATUS_INVALID,
                    },
                )?;
            }
            b.remove_canonical_indexes_owned_by(&removed)?;
            for x in self.boundaries.keys() {
                b.delete_boundary(*x)?;
            }
            b.put_meta_value(META_BASE, &[])?;
            b.put_meta_value(&rejected_key(&id), &[1])?;
            b.put_meta_value(META_DONE, &[1])?;
            b.delete_meta_value(META_NATIVE_REJECTION)?;
            clear_checkpoint(&b)?;
            Self::write_state_mirror_for(&b, stored, &replay)?;
            b.put_work_index(&work_index)?;
            drop(rows);
            b.commit()?;
            Ok(())
        })();
        if let Err(e) = written {
            self.history.state = Some(replay);
            return Err(e);
        }
        self.state = replay;
        self.apply_main_cache(cache, detached);
        self.base = None;
        self.boundaries.clear();
        self.undo.clear();
        self.econ_undo.clear();
        self.econ_cache.clear();
        self.pending_epoch.clear();
        self.returned_epochs.clear();
        self.claim_heights.retain(|_, c| *c < h);
        self.pruned_epochs.clear();
        self.pruned_proofs.retain(|c| *c < h);
        self.history.failed = Some(h);
        self.history.running = false;
        self.history.done = false;
        self.history.touched.clear();
        self.note_rolled_back_proofs(previous_epochs);
        Ok(())
    }
}

#[cfg(test)]
mod publication_tests;

#[cfg(test)]
mod cold_failure_tests {
    use super::*;
    use crate::backend::DevMockVerifier;
    use crate::node::{PowHasher, PowUnavailable};
    use kd_consensus::crypto::PoseidonCrypto;
    use kd_consensus::params::Params;
    use kd_storage::Store;

    #[derive(Debug)]
    struct ZeroPow;
    impl PowHasher for ZeroPow {
        fn pow_hash(&self, _: &[u8; 32], _: &[u8]) -> Result<[u8; 32], PowUnavailable> {
            Ok([0; 32])
        }
    }

    #[test]
    fn confirmed_history_invalidity_survives_a_failed_cold_cache_preload() {
        let mut node = NodeCore::open(
            Params::devnet(),
            PoseidonCrypto,
            DevMockVerifier::new(),
            ZeroPow,
            Store::in_memory().expect("store"),
            [9; 32],
        )
        .expect("node");
        node.set_clock(|| 4_000_000_000);
        let height = node.undo_horizon + 3;
        for _ in 0..height {
            let timestamp = node.state.tip().timestamp + 120;
            let (header, body, witnesses) = node
                .block_template([1; 52], timestamp, vec![1])
                .expect("template");
            node.submit_block(header, body, witnesses).expect("block");
        }
        let id = node.main_id_at(1).expect("read").expect("main");
        let rows = node.store.read().expect("read");
        let meta = rows.meta(&id).expect("meta").expect("record");
        drop(rows);
        let batch = node.store.batch().expect("batch");
        batch
            .put_header(&id, b"bad cold header", &meta)
            .expect("corrupt only header");
        batch.commit().expect("commit");
        assert!(!node.headers.contains_key(&id));
        // Without replay state, its original preflight wins before the newly added reader.
        assert!(matches!(
            node.history_failed(1, &id),
            Err(NodeError::Corrupt)
        ));
        assert!(!node.tree.get(&id).expect("facts").invalid);
        let boundary = node.state.params().epoch_len - 1;
        node.base = Some(Base {
            height: boundary,
            id: node.main_id_at(boundary).expect("index").expect("base"),
            epoch: 0,
        });
        node.history.state = Some(node.rebuild(0, 0).expect("genesis replay state").state);
        let decoded = node.headers.clone();
        let hot = node.main_headers.clone();
        let tip = node.state.tip().id;
        assert!(matches!(
            node.history_failed(1, &id),
            Err(NodeError::HistoryCorrection { height: 1, source }) if matches!(*source, NodeError::Corrupt)
        ));
        assert_eq!(
            node.pending_native_rejection(height)
                .expect("intent")
                .map(|p| p.id),
            Some(id)
        );
        assert!(
            node.tree.get(&id).expect("facts").invalid,
            "confirmed invalidity is not undone by a later local read failure"
        );
        assert_eq!(node.tree.best(), node.tree.genesis());
        assert_eq!(
            node.state.tip().id,
            tip,
            "no uncommitted state/cache transition"
        );
        assert_eq!(node.headers, decoded);
        assert_eq!(node.main_headers, hot);
        assert!(
            node.history.state.is_some(),
            "replay state remains available for local recovery"
        );
    }
}
