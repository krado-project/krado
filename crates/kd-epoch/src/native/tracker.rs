//! [`ChainTracker`]: follows a chain block by block on top of a consensus [`ChainState`] and keeps
//! exactly the data [`EpochData`] needs (04 §4.5.1–4.5.2): the header record preimages and the
//! states `σ_h` of the recent heights, the state snapshot at every epoch boundary `s(E) − 1`,
//! and the contents (transactions with their statements and proofs, coinbase outputs) of the
//! blocks of the retained epochs.
//!
//! Every block is fully validated by [`ChainState::apply_block`] before anything is recorded;
//! a rejected block leaves the tracker unchanged. Reorganisations are not followed: a tracker
//! is rebuilt from a snapshot (see [`ChainTracker::new`]).

use std::collections::BTreeMap;

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::econ::{HeaderEcon, w_prime};
use kd_consensus::sigma::StateVector;
use kd_consensus::state::{BlockError, BlockInput, ChainState, ProofVerifier, Validation};
use kd_core::ids;
use kd_core::types::{BlockBody, Header, MAX_EXTRA_NONCE, Witness};

use crate::native::data::{BlockData, EpochData, Record, StartState, TxData};

/// Errors of starting a tracker.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TrackerError {
    /// A supplied record does not belong to the chain state (its digest differs from the
    /// state's `rec_h`, or its height is above the tip).
    #[error("record of height {0} does not match the chain state")]
    Record(u64),
    /// The genesis header is not the state's block 0.
    #[error("genesis header does not match the chain state")]
    Genesis,
}

/// Sizes of the retained data (memory accounting, tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackerStats {
    /// Header records kept.
    pub records: usize,
    /// States `σ_h` kept.
    pub sigmas: usize,
    /// Boundary snapshots kept.
    pub starts: usize,
    /// Blocks kept.
    pub blocks: usize,
}

/// Default number of complete epochs retained before the tip's epoch.
pub const DEFAULT_RETAIN: u64 = 2;

impl Record {
    /// The record of a header from its derived quantities ([`ChainState::check_header`] /
    /// `Econ::derive` on the state before it).
    pub fn from_econ(header: &Header, e: &HeaderEcon) -> Self {
        Self {
            height: e.height,
            block_id: ids::block_id(header),
            state_root: header.state_root,
            f_min: e.f_min,
            w_prime: e.w_prime,
            fees: e.fees,
            cb_total: e.cb_total,
            payouts: e.claims.iter().map(|c| c.payout).collect(),
        }
    }
}

/// Follows a chain and keeps what [`EpochData`] needs for the retained epochs.
#[derive(Clone, Debug)]
pub struct ChainTracker {
    state: ChainState,
    /// Complete epochs kept before the tip's epoch.
    retain: u64,
    /// Lowest epoch whose data is still kept.
    oldest: u64,
    records: BTreeMap<u64, Record>,
    sigmas: BTreeMap<u64, StateVector>,
    /// The state at `s(E) − 1`, by `E`.
    starts: BTreeMap<u64, StartState>,
    blocks: BTreeMap<u64, BlockData>,
}

impl ChainTracker {
    /// A tracker on top of `state` (e.g. restored from a snapshot). `records` are the record
    /// preimages of recent heights (each checked against the state's `rec_h`); the epoch data
    /// of an epoch `E` is complete once the records from `max(0, first(E) − ANCHOR_WINDOW)` on
    /// are known and the tip was at or below `s(E) − 1` when the tracker started. The states
    /// `σ_h` of the state's anchor window are taken from the state.
    pub fn new(
        state: ChainState,
        records: impl IntoIterator<Item = Record>,
    ) -> Result<Self, TrackerError> {
        let mut t = Self {
            retain: DEFAULT_RETAIN,
            oldest: 0,
            records: BTreeMap::new(),
            sigmas: BTreeMap::new(),
            starts: BTreeMap::new(),
            blocks: BTreeMap::new(),
            state,
        };
        let tip = t.state.tip().height;
        for r in records {
            if r.height > tip || t.state.econ().record(r.height) != Some(r.digest()) {
                return Err(TrackerError::Record(r.height));
            }
            t.records.insert(r.height, r);
        }
        let aw = t.state.params().anchor_window;
        for h in tip.saturating_sub(aw)..=tip {
            if let Some(s) = t.state.sigma_at(h) {
                t.sigmas.insert(h, s);
            }
        }
        t.snapshot_boundary();
        t.oldest = t.epoch_of(tip).saturating_sub(t.retain);
        t.prune();
        Ok(t)
    }

    /// A tracker on the state right after genesis (`state.tip()` must be block 0).
    pub fn from_genesis(state: ChainState, genesis: &Header) -> Result<Self, TrackerError> {
        let id = ids::block_id(genesis);
        if state.tip().height != 0 || state.tip().id != id || genesis.height != 0 {
            return Err(TrackerError::Genesis);
        }
        let wp = u64::try_from(w_prime(state.params(), genesis, 0))
            .map_err(|_| TrackerError::Genesis)?;
        let rec = Record {
            height: 0,
            block_id: id,
            state_root: genesis.state_root,
            f_min: state.f_min_at(0).ok_or(TrackerError::Genesis)?,
            w_prime: wp,
            fees: genesis.fees,
            cb_total: 0,
            payouts: Vec::new(),
        };
        if state.econ().record(0) != Some(rec.digest()) {
            return Err(TrackerError::Genesis);
        }
        Self::new(state, [rec])
    }

    /// Keep the data of `retain` complete epochs before the tip's epoch (default
    /// [`DEFAULT_RETAIN`]); older data is dropped as the chain advances. Lowering it drops data
    /// immediately.
    pub fn set_retain(&mut self, retain: u64) {
        self.retain = retain;
        let floor = self
            .epoch_of(self.state.tip().height)
            .saturating_sub(retain);
        self.oldest = self.oldest.max(floor);
        self.prune();
    }

    /// Drop the data of every epoch below `epoch` (e.g. once its transition proof is done).
    pub fn prune_before(&mut self, epoch: u64) {
        self.oldest = self.oldest.max(epoch);
        self.prune();
    }

    /// The consensus state at the tip.
    pub fn state(&self) -> &ChainState {
        &self.state
    }

    /// The lowest epoch whose data may still be complete.
    pub fn oldest_epoch(&self) -> u64 {
        self.oldest
    }

    /// The record preimage of a retained height.
    pub fn record(&self, h: u64) -> Option<&Record> {
        self.records.get(&h)
    }

    /// `σ_h` of a retained height.
    pub fn sigma_at(&self, h: u64) -> Option<&StateVector> {
        self.sigmas.get(&h)
    }

    /// Sizes of the retained data.
    pub fn stats(&self) -> TrackerStats {
        TrackerStats {
            records: self.records.len(),
            sigmas: self.sigmas.len(),
            starts: self.starts.len(),
            blocks: self.blocks.len(),
        }
    }

    /// Validate a block on top of the tip ([`ChainState::apply_block`]) and record it.
    pub fn apply(
        &mut self,
        crypto: &PoseidonCrypto,
        verifier: &impl ProofVerifier,
        header: &Header,
        body: &BlockBody,
        witnesses: &[Witness],
        pow_hash: &[u8; 32],
    ) -> Result<(), BlockError> {
        self.apply_inner(
            crypto,
            verifier,
            header,
            body,
            Some(witnesses),
            pow_hash,
            Validation::Full,
        )
    }

    /// [`ChainTracker::apply`] for a claiming block served without its epoch proofs (pruned once
    /// the claim was `PRUNE_DEPTH` deep, 05 §5.10, D93) by a source that validated it with them
    /// ([`kd_consensus::state::Validation::FullProofsOptional`], every epoch covered): every
    /// rule, the witnesses included, except `epoch_root`, the epoch proofs and the binding of
    /// the payee section to them. The block's own data is recorded as by
    /// [`ChainTracker::apply`].
    pub fn apply_proofs_optional(
        &mut self,
        crypto: &PoseidonCrypto,
        verifier: &impl ProofVerifier,
        header: &Header,
        body: &BlockBody,
        witnesses: &[Witness],
        pow_hash: &[u8; 32],
    ) -> Result<(), BlockError> {
        self.apply_inner(
            crypto,
            verifier,
            header,
            body,
            Some(witnesses),
            pow_hash,
            // Every claim may come without its proofs: the source validated them.
            Validation::FullProofsOptional { covered: u64::MAX },
        )
    }

    /// [`ChainTracker::apply`] for a block whose witnesses are no longer available (pruned
    /// after its epoch was proven): validated by every rule except the witness checks
    /// ([`kd_consensus::state::Validation::WithoutWitnesses`]). Its transactions are recorded
    /// without proofs, so the epoch's leaves cannot be proven from this tracker. A claiming
    /// block may come without its epoch proofs (pruned).
    pub fn apply_without_witnesses(
        &mut self,
        crypto: &PoseidonCrypto,
        verifier: &impl ProofVerifier,
        header: &Header,
        body: &BlockBody,
        pow_hash: &[u8; 32],
    ) -> Result<(), BlockError> {
        self.apply_inner(
            crypto,
            verifier,
            header,
            body,
            None,
            pow_hash,
            Validation::WithoutWitnesses,
        )
    }

    /// `mode` is `WithoutWitnesses` exactly when `witnesses` is `None`.
    #[allow(clippy::too_many_arguments)]
    fn apply_inner(
        &mut self,
        crypto: &PoseidonCrypto,
        verifier: &impl ProofVerifier,
        header: &Header,
        body: &BlockBody,
        witnesses: Option<&[Witness]>,
        pow_hash: &[u8; 32],
        mode: Validation,
    ) -> Result<(), BlockError> {
        // Everything is derived on the state before the block, then the block is applied.
        let econ = self.state.check_header(crypto, header, pow_hash)?;
        let h = econ.height;
        let extra_nonce_len = u8::try_from(body.coinbase.extra_nonce.len())
            .ok()
            .filter(|&l| usize::from(l) <= MAX_EXTRA_NONCE)
            .ok_or(BlockError::Coinbase("extra_nonce too long"))?;
        let mut txs = Vec::with_capacity(body.txs.len());
        for (i, tx) in body.txs.iter().enumerate() {
            let err = |reason| BlockError::Tx { index: i, reason };
            let (statement, _) = self.state.tx_statement(h, tx).map_err(err)?;
            let anchor_height = self
                .state
                .resolve_anchor(h, tx.anchor)
                .ok_or(err("anchor out of window"))?;
            let proof = match witnesses {
                Some(ws) => ws
                    .get(i)
                    .and_then(|w| w.proofs.first())
                    .map(|p| p.bytes.clone())
                    .ok_or(BlockError::WitnessCount)?,
                None => Vec::new(),
            };
            txs.push(TxData {
                statement,
                anchor_height,
                fee_tier: tx.fee_tier,
                first_contact: [
                    tx.outputs[0].kem_ct.is_some(),
                    tx.outputs[1].kem_ct.is_some(),
                ],
                proof,
            });
        }
        let payee_counts = body
            .coinbase
            .claims
            .iter()
            .map(|&n| {
                u32::try_from(kd_core::payee::payee_count(n))
                    .map_err(|_| BlockError::Coinbase("payee count"))
            })
            .collect::<Result<Vec<u32>, _>>()?;
        let block = BlockData {
            height: h,
            txs,
            coinbase: body
                .coinbase
                .outputs
                .iter()
                .map(|o| (o.pd, o.value))
                .collect(),
            payee_counts,
            extra_nonce_len,
        };
        let record = Record::from_econ(header, &econ);

        let input = BlockInput {
            header,
            body,
            witnesses: witnesses.unwrap_or(&[]),
            pow_hash,
        };
        self.state.apply_block_with(crypto, verifier, input, mode)?;

        self.records.insert(h, record);
        self.sigmas.insert(h, self.state.sigma());
        self.blocks.insert(h, block);
        self.snapshot_boundary();
        let floor = self.epoch_of(h).saturating_sub(self.retain);
        self.oldest = self.oldest.max(floor);
        self.prune();
        Ok(())
    }

    /// The data of epoch `epoch`, once `last(E)` is applied and while it is retained.
    pub fn epoch_data(&self, epoch: u64) -> Option<EpochData> {
        let p = self.state.params();
        let (len, aw) = (p.epoch_len, p.anchor_window);
        if epoch < self.oldest {
            return None;
        }
        let first = epoch.checked_mul(len)?;
        let last = first.checked_add(len)?.checked_sub(1)?;
        if last > self.state.tip().height {
            return None;
        }
        let s = first.max(1);
        let start = self.starts.get(&epoch)?.clone();
        let mut blocks = Vec::with_capacity(usize::try_from(last + 1 - s).ok()?);
        let mut anchor_sigmas = BTreeMap::new();
        for h in s..=last {
            let b = self.blocks.get(&h)?;
            for tx in &b.txs {
                let a = tx.anchor_height;
                if a < s {
                    anchor_sigmas.insert(a, *self.sigmas.get(&a)?);
                }
            }
            blocks.push(b.clone());
        }
        let mut records = BTreeMap::new();
        for h in first.saturating_sub(aw)..=last {
            records.insert(h, self.records.get(&h)?.clone());
        }
        Some(EpochData {
            epoch,
            epoch_len: len,
            anchor_window: aw,
            start,
            records,
            anchor_sigmas,
            blocks,
        })
    }

    fn epoch_of(&self, h: u64) -> u64 {
        h / self.state.params().epoch_len.max(1)
    }

    /// If the tip is `s(E) − 1` of some epoch `E`, keep the state as its start.
    fn snapshot_boundary(&mut self) {
        let tip = self.state.tip().height;
        let len = self.state.params().epoch_len.max(1);
        let epoch = if tip == 0 {
            0
        } else if (tip + 1).is_multiple_of(len) {
            (tip + 1) / len
        } else {
            return;
        };
        self.starts.insert(
            epoch,
            StartState {
                height: tip,
                sigma: self.state.sigma(),
                notes: self.state.frontier().clone(),
                nullifiers: self.state.nullifier_tree().clone(),
                queue: self.state.coinbase_queue().clone(),
            },
        );
    }

    /// Drop everything only epochs below `oldest` need.
    fn prune(&mut self) {
        let p = self.state.params();
        let first = self.oldest.saturating_mul(p.epoch_len);
        let low = first.saturating_sub(p.anchor_window);
        self.records = self.records.split_off(&low);
        self.sigmas = self.sigmas.split_off(&low);
        self.blocks = self.blocks.split_off(&first);
        self.starts = self.starts.split_off(&self.oldest);
    }
}
