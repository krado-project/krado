//! The header-record tree `P_E` (04 §4.5.1): a Merkle tree over `REC_SLOTS = 1024` slots with
//! nodes `S12(DS_PRECNODE, left ‖ right)`; slot `j` holds `rec_{h(j)}`,
//! `h(j) = first(E) − ANCHOR_WINDOW + j`, if `0 ≤ h(j) ≤ last(E)`, else `0^12` (at the leaf level
//! only: nodes above empty slots are hashed normally). Same semantics as
//! `kd_consensus::econ::record_root`.

use std::collections::BTreeMap;

use kd_crypto::poseidon::{DS_PREC, DS_PRECNODE};
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use crate::config::F;
use crate::error::EpochError;
use crate::native::data::{EpochData, Record};
use crate::native::witness::RecordW;
use crate::statement::{Digest, ZERO, s12};

/// `REC_SLOTS`.
pub const REC_SLOTS: usize = kd_consensus::params::REC_SLOTS;
/// Depth of `P_E` (`2^10 = REC_SLOTS`).
pub const REC_DEPTH: usize = 10;
const _: () = assert!(1 << REC_DEPTH == REC_SLOTS);

/// Elements of a header record.
pub const REC_LEN: usize = 72;

fn invalid(height: u64, reason: impl Into<String>) -> EpochError {
    EpochError::Invalid {
        height,
        reason: reason.into(),
    }
}

/// The 72 elements of `rec_h` as field elements (`None` if an element is non-canonical or the
/// record has more than four payouts).
pub fn record_elements(r: &Record) -> Option<Vec<F>> {
    if r.payouts.len() > 4 {
        return None;
    }
    r.to_u32s()
        .into_iter()
        .map(|x| (x < F::ORDER_U32).then(|| F::from_u32(x)))
        .collect()
}

/// `P_E` with the openings of its slots.
#[derive(Clone, Debug)]
pub struct RecordTree {
    /// `first(E) − ANCHOR_WINDOW` (the height of slot 0; may be negative).
    base: i128,
    /// `levels[0]` are the slots, `levels[REC_DEPTH]` the root.
    levels: Vec<Vec<Digest>>,
    /// The record elements of every non-empty slot.
    recs: Vec<Option<Vec<F>>>,
}

impl RecordTree {
    /// `P_E` of an epoch from its records: every height `max(0, first(E) − ANCHOR_WINDOW) ..=
    /// last(E)` must have a canonical record of that height.
    pub fn new(data: &EpochData) -> Result<Self, EpochError> {
        Self::from_records(data.first(), data.last(), data.anchor_window, &data.records)
    }

    /// `P_E` over the records of the heights `max(0, first − anchor_window) ..= last`.
    pub fn from_records(
        first: u64,
        last: u64,
        anchor_window: u64,
        records: &BTreeMap<u64, Record>,
    ) -> Result<Self, EpochError> {
        let base = i128::from(first) - i128::from(anchor_window);
        if i128::from(last) - base >= REC_SLOTS as i128 || last < first {
            return Err(invalid(
                first,
                "ANCHOR_WINDOW + EPOCH_LEN exceeds REC_SLOTS (or the epoch is empty)",
            ));
        }
        let mut slots = vec![ZERO; REC_SLOTS];
        let mut recs = vec![None; REC_SLOTS];
        for (j, slot) in slots.iter_mut().enumerate() {
            let hj = base + j as i128;
            if hj < 0 || hj > i128::from(last) {
                continue;
            }
            let h = u64::try_from(hj).map_err(|_| invalid(first, "record height"))?;
            let r = records
                .get(&h)
                .ok_or_else(|| invalid(h, "header record missing from P_E"))?;
            if r.height != h {
                return Err(invalid(
                    h,
                    format!("record of height {} stored at height {h}", r.height),
                ));
            }
            let e = record_elements(r).ok_or_else(|| {
                invalid(h, "header record non-canonical or with more than 4 payouts")
            })?;
            *slot = s12(DS_PREC, &e);
            recs[j] = Some(e);
        }
        let mut levels = vec![slots];
        for k in 0..REC_DEPTH {
            let next: Vec<Digest> = levels[k]
                .chunks_exact(2)
                .map(|p| {
                    let mut x = p[0].to_vec();
                    x.extend_from_slice(&p[1]);
                    s12(DS_PRECNODE, &x)
                })
                .collect();
            levels.push(next);
        }
        Ok(Self { base, levels, recs })
    }

    /// `P_E`.
    pub fn root(&self) -> Digest {
        self.levels
            .get(REC_DEPTH)
            .and_then(|l| l.first())
            .copied()
            .unwrap_or(ZERO)
    }

    /// The slot of height `h` (`None` outside the tree or empty).
    pub fn slot_of(&self, h: u64) -> Option<usize> {
        let j = usize::try_from(i128::from(h) - self.base).ok()?;
        self.recs.get(j)?.as_ref().map(|_| j)
    }

    /// The boundary opening of the chain step `C_E` (04 §4.5.4 item 3, D86): the record at slot
    /// `ANCHOR_WINDOW − 1` (`chain::boundary_slot`), i.e. `rec_{first(E) − 1} = rec_{last(E − 1)}`
    /// for the consensus `ANCHOR_WINDOW` (`None` if that slot is empty, e.g. for epoch 0).
    pub fn boundary_opening(&self) -> Option<RecordW> {
        let j = i128::from(crate::chain::boundary_slot());
        self.opening(u64::try_from(self.base + j).ok()?)
    }

    /// The opening of `rec_h` (`None` if `h` has no slot of the tree).
    pub fn opening(&self, h: u64) -> Option<RecordW> {
        let j = self.slot_of(h)?;
        let rec = self.recs.get(j)?.clone()?;
        let siblings = (0..REC_DEPTH)
            .map(|k| self.levels[k][(j >> k) ^ 1])
            .collect();
        Some(RecordW {
            rec,
            slot: u32::try_from(j).ok()?,
            siblings,
        })
    }
}

impl RecordW {
    /// The root this opening implies (`S12(DS_PREC, rec)` hashed up the siblings).
    pub fn root(&self) -> Digest {
        let mut cur = s12(DS_PREC, &self.rec);
        for (k, sib) in self.siblings.iter().enumerate() {
            let mut x = Vec::with_capacity(24);
            if (self.slot >> k) & 1 == 0 {
                x.extend_from_slice(&cur);
                x.extend_from_slice(sib);
            } else {
                x.extend_from_slice(sib);
                x.extend_from_slice(&cur);
            }
            cur = s12(DS_PRECNODE, &x);
        }
        cur
    }
}
