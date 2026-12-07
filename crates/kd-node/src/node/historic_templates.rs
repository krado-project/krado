//! D239: compact economic inputs for trusted template checks on old canonical parents.
//! A single cursor incrementally replays locally checked headers. Facts are keyed by
//! height and bound to the parent id, so a reorg cannot use old facts on a replacement.

use kd_consensus::asert;
use kd_consensus::econ::{EconState, EconTip, EconWindows, HeaderEcon, HistoricalEconInputs};
use kd_consensus::params::{LONG_TERM_WINDOW, MTP_WINDOW, Params, SHORT_TERM_WINDOW};
use kd_consensus::state::{ConsensusCrypto, ProofVerifier};
use kd_core::ids;
use kd_core::types::Header;
use kd_core::wire::{DecodeError, Reader, Writer};
use kd_storage::Snapshot;
use ruint::aliases::U256;

use super::{CHECKPOINT_MISMATCH, NodeCore, NodeError, PowHasher, TemplateHeaderCheck};
use crate::chain::{BlockId, ChainError};

const HEADER_BATCH: u64 = 64;
// One large rolling checkpoint for each 16 checked batches, plus the first and final batch.
const CHECKPOINT_STRIDE: u64 = 16 * HEADER_BATCH;
const CURSOR: &str = "historic-template-cursor-v1";

#[derive(Debug)]
pub(super) struct Cursor {
    id: BlockId,
    econ: EconState,
    saved_through: Option<u64>,
}

impl Cursor {
    fn encode(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.u64_le(self.econ.tip().height());
        writer.bytes(&self.id);
        self.econ.tip().write(&mut writer);
        let (short, long) = self.econ.windows().ordered_values();
        for value in short.chain(long) {
            writer.varint(value);
        }
        writer.into_bytes()
    }

    fn decode_state(
        mut reader: Reader<'_>,
        params: &Params,
        parent: &Header,
    ) -> kd_core::wire::Result<EconState> {
        let tip = EconTip::read(&mut reader)?;
        if tip.height() != parent.height
            || tip.generated() != parent.generated
            || tip.epochs_proven() != parent.epochs_proven
            || !tip.is_consistent(params)
        {
            return Err(DecodeError::Invalid("historical cursor tip"));
        }
        let blocks = usize::try_from(parent.height.saturating_add(1)).unwrap_or(usize::MAX);
        let short = read_window(&mut reader, blocks.min(SHORT_TERM_WINDOW))?;
        let long = read_window(&mut reader, blocks.min(LONG_TERM_WINDOW))?;
        reader.finish()?;
        Ok(EconState::from_parts(
            tip,
            EconWindows::from_ordered_windows(short, long),
        ))
    }
}

fn read_window(reader: &mut Reader<'_>, n: usize) -> kd_core::wire::Result<Vec<u64>> {
    if n > reader.remaining() {
        return Err(DecodeError::Invalid("historical cursor window length"));
    }
    (0..n).map(|_| reader.varint()).collect()
}

const ID_BYTES: usize = kd_core::field::ID_BYTES;

fn key(height: u64) -> String {
    format!("historic-template:{height}")
}

pub(super) fn template_result(
    econ: &HeaderEcon,
    target: U256,
    seed: [u8; 32],
) -> Result<TemplateHeaderCheck, NodeError> {
    let miner_total = econ
        .cb_total
        .checked_sub(econ.payout_sum())
        .and_then(|m| u64::try_from(m).ok())
        .ok_or(NodeError::BadHeader("miner total out of range"))?;
    Ok(TemplateHeaderCheck {
        miner_total,
        claims: econ.k(),
        d_main: asert::work(target),
        target,
        seed,
    })
}

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    fn historic_inputs(
        &self,
        rows: &Snapshot,
        id: &BlockId,
        parent: &Header,
    ) -> Result<Option<HistoricalEconInputs>, NodeError> {
        let Some(raw) = rows.meta_value(&key(parent.height))? else {
            return Ok(None);
        };
        let found = raw.get(..ID_BYTES).ok_or(NodeError::Corrupt)?;
        if found != id {
            return Ok(None); // A different canonical block used to occupy this height.
        }
        let data = HistoricalEconInputs::decode(&raw[ID_BYTES..], self.state.params())
            .map_err(|_| NodeError::Corrupt)?;
        if !data.matches_parent(parent) {
            return Err(NodeError::Corrupt);
        }
        Ok(Some(data))
    }

    fn historic_checkpoint(&self, rows: &Snapshot, goal: u64) -> Result<Option<Cursor>, NodeError> {
        let Some(raw) = rows.meta_value(CURSOR)? else {
            return Ok(None);
        };
        let mut reader = Reader::new(&raw);
        let (Ok(height), Ok(id)) = (
            reader.u64_le(),
            reader.array::<{ kd_core::field::ID_BYTES }>(),
        ) else {
            return Ok(None);
        };
        if height >= goal || rows.main_at(height)? != Some(id) {
            return Ok(None);
        }
        let Some(parent) = self.headers_in(rows).header(&id)? else {
            return Ok(None);
        };
        if parent.height != height {
            return Ok(None);
        }
        let Ok(econ) = Cursor::decode_state(reader, self.state.params(), &parent) else {
            return Ok(None);
        };
        if !self
            .historic_inputs(rows, &id, &parent)?
            .is_some_and(|data| {
                data.encode() == econ.historical_inputs(self.state.params()).encode()
            })
        {
            return Ok(None);
        }
        Ok(Some(Cursor {
            id,
            econ,
            saved_through: Some(height),
        }))
    }

    fn fill_historic_inputs(&mut self, goal: u64) -> Result<(), NodeError> {
        let rows = self.store.read()?;
        let saved = self.historic_templates.take();
        let headers = self.headers_in(&rows);
        let params = self.state.params().clone();
        let mut cursor = match saved {
            Some(c)
                if c.econ.tip().height() < goal
                    && rows.main_at(c.econ.tip().height())? == Some(c.id) =>
            {
                c
            }
            _ => match self.historic_checkpoint(&rows, goal)? {
                Some(c) => c,
                None => {
                    let (id, header) = headers.main(0)?.ok_or(NodeError::Corrupt)?;
                    let (econ, _) =
                        EconState::genesis(&params, &header).map_err(|_| NodeError::Corrupt)?;
                    Cursor {
                        id,
                        econ,
                        saved_through: None,
                    }
                }
            },
        };
        let batch = self.store.batch()?;
        let stage = |cursor: &Cursor| -> Result<(), NodeError> {
            let mut raw = cursor.id.to_vec();
            raw.extend(cursor.econ.historical_inputs(&params).encode());
            batch.put_meta_value(&key(cursor.econ.tip().height()), &raw)?;
            Ok(())
        };
        stage(&cursor)?;
        let start = cursor.econ.tip().height();
        let first = start.checked_add(1).ok_or(NodeError::Corrupt)?;
        let end = start.saturating_add(HEADER_BATCH).min(goal);
        for h in first..=end {
            let (id, header) = headers.main(h)?.ok_or(NodeError::Corrupt)?;
            if header.prev_id != cursor.id {
                return Err(NodeError::Corrupt);
            }
            let checked = cursor
                .econ
                .check_next(&params, &header)
                .map_err(|_| NodeError::Corrupt)?;
            cursor.econ.apply(&params, &header, &checked);
            cursor.id = id;
            stage(&cursor)?;
        }
        if end == goal
            || cursor
                .saved_through
                .is_none_or(|h| end.saturating_sub(h) >= CHECKPOINT_STRIDE)
        {
            batch.put_meta_value(CURSOR, &cursor.encode())?;
            cursor.saved_through = Some(end);
        }
        drop(rows);
        batch.commit()?;
        self.historic_templates = Some(cursor);
        Ok(())
    }

    /// Old canonical parents only. Other requests keep the existing recent/side-branch
    /// rules. A bounded trusted call can advance the index but never validates by omission.
    pub(super) fn check_historic_template(
        &mut self,
        header: &Header,
    ) -> Result<Option<TemplateHeaderCheck>, NodeError> {
        let parent_id = header.prev_id;
        if parent_id == self.state.tip().id {
            return Ok(None);
        }
        let (parent, data, target, seed) = {
            let rows = self.store.read()?;
            let headers = self.headers_in(&rows);
            let Some(parent) = headers.header(&parent_id)? else {
                return Ok(None);
            };
            if self.state.tip().height.saturating_sub(parent.height) <= self.undo_horizon
                || rows.main_at(parent.height)? != Some(parent_id)
            {
                return Ok(None);
            }
            if self.tree.get(&parent_id).is_none_or(|n| n.invalid) {
                return Err(NodeError::Chain(ChainError::InvalidParent));
            }
            if parent.height.checked_add(1) != Some(header.height) {
                return Err(NodeError::BadHeader("height"));
            }
            let id = ids::block_id(header);
            self.checkpoint_check(&rows, &parent_id, header.height, &id)?;
            if !self.checkpoints.allows(header.height, &id) {
                return Err(CHECKPOINT_MISMATCH);
            }
            let mut timestamps = Vec::with_capacity(MTP_WINDOW);
            let from = parent.height.saturating_sub((MTP_WINDOW - 1) as u64);
            for h in from..=parent.height {
                let (_, main) = headers.main(h)?.ok_or(NodeError::Corrupt)?;
                timestamps.push(main.timestamp);
            }
            if kd_consensus::time::check_timestamp(header.timestamp, &timestamps).is_err() {
                return Err(NodeError::BadHeader("timestamp"));
            }
            let ftl = u64::try_from(self.state.params().ftl).unwrap_or(0);
            if header.timestamp > (self.clock)().saturating_add(ftl) {
                return Err(NodeError::Future);
            }
            let seed_height = kd_pow::seed_height(header.height);
            if seed_height > parent.height {
                return Err(NodeError::Corrupt);
            }
            let seed = rows.main_at(seed_height)?.ok_or(NodeError::Corrupt)?;
            let target = self.target_after(&parent);
            let data = self.historic_inputs(&rows, &parent_id, &parent)?;
            (parent, data, target, seed)
        };
        let data = match data {
            Some(data) => data,
            None => {
                self.fill_historic_inputs(parent.height)?;
                let rows = self.store.read()?;
                self.historic_inputs(&rows, &parent_id, &parent)?
                    .ok_or(NodeError::NoHeaderState)?
            }
        };
        let checked = data
            .check_next(self.state.params(), header)
            .map_err(|_| NodeError::BadHeader("economic header rule"))?;
        template_result(&checked, target, kd_pow::rx_key(&seed)).map(Some)
    }
}
