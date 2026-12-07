//! Versioned derived work facts. These are independent of mutable block status.

use redb::{ReadableTable, ReadableTableMetadata, TableDefinition};

use super::{Id, META, Result, Snapshot, StoreError, WriteBatch};

const WORK_FACTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("work_facts");
const META_WORK_INDEX: &str = "work_index";
const FORMAT: u32 = 1;
// This bounds only a local metadata encoding, not any consensus/network parameter.
const MAX_PARAMS_BYTES: usize = 16 * 1024;

fn corrupt() -> StoreError {
    StoreError::Corrupt {
        table: "work_index",
    }
}

/// Immutable mathematical work of a checked header, not its validity or eligibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkFact {
    /// Header height.
    pub height: u64,
    /// Header's parent identifier (zero for genesis).
    pub parent: Id,
    /// Cumulative work including genesis, as a big-endian U256.
    pub cumulative_work: [u8; 32],
}

impl WorkFact {
    fn encode(&self) -> [u8; 88] {
        let mut out = [0; 88];
        out[..8].copy_from_slice(&self.height.to_le_bytes());
        out[8..56].copy_from_slice(&self.parent);
        out[56..].copy_from_slice(&self.cumulative_work);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 88 {
            return Err(StoreError::Corrupt {
                table: "work_facts",
            });
        }
        let mut r = Reader { bytes, at: 0 };
        Ok(Self {
            height: u64::from_le_bytes(r.take()?),
            parent: r.take()?,
            cumulative_work: r.take()?,
        })
    }
}

/// Exact canonical main-chain anchor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkPoint {
    /// Indexed height.
    pub height: u64,
    /// Indexed block identifier.
    pub id: Id,
}

/// Last atomically derived main-chain work fact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkCursor {
    /// Checked main-chain anchor.
    pub point: WorkPoint,
    /// Work derived through this anchor, big-endian U256.
    pub cumulative_work: [u8; 32],
}

/// Work derivation environment and resumable canonical coverage.
///
/// A table/schema number alone never implies readiness. The exact existing Params
/// bytes are used, without substituting a new parameter serialization/fingerprint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkIndexState {
    /// Expected genesis identifier.
    pub genesis: Id,
    /// Exact accepted database Params bytes.
    pub params: Vec<u8>,
    /// Selected canonical tip, fixed during unready startup migration.
    pub tip: WorkPoint,
    /// Last committed checked prefix, if any.
    pub cursor: Option<WorkCursor>,
    /// Complete coverage of the selected tip; never inferred from a work value.
    pub ready: bool,
}

impl WorkIndexState {
    fn validate(&self) -> Result<()> {
        if self.params.is_empty()
            || self.params.len() > MAX_PARAMS_BYTES
            || (self.tip.height == 0 && self.tip.id != self.genesis)
            || self.cursor.as_ref().is_some_and(|c| {
                c.point.height > self.tip.height
                    || (c.point.height == 0 && c.point.id != self.genesis)
            })
            || (self.ready && self.cursor.as_ref().is_none_or(|c| c.point != self.tip))
        {
            return Err(corrupt());
        }
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let n = u32::try_from(self.params.len()).map_err(|_| corrupt())?;
        let mut bytes = Vec::with_capacity(114 + self.params.len() + 88);
        bytes.extend_from_slice(&FORMAT.to_le_bytes());
        bytes.extend_from_slice(&n.to_le_bytes());
        bytes.extend_from_slice(&self.params);
        bytes.extend_from_slice(&self.genesis);
        bytes.extend_from_slice(&self.tip.height.to_le_bytes());
        bytes.extend_from_slice(&self.tip.id);
        bytes.push(u8::from(self.ready));
        bytes.push(u8::from(self.cursor.is_some()));
        if let Some(cursor) = &self.cursor {
            bytes.extend_from_slice(&cursor.point.height.to_le_bytes());
            bytes.extend_from_slice(&cursor.point.id);
            bytes.extend_from_slice(&cursor.cumulative_work);
        }
        Ok(bytes)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PARAMS_BYTES + 202 {
            return Err(corrupt());
        }
        let mut r = Reader { bytes, at: 0 };
        if u32::from_le_bytes(r.take()?) != FORMAT {
            return Err(corrupt());
        }
        let n = usize::try_from(u32::from_le_bytes(r.take()?)).map_err(|_| corrupt())?;
        if n == 0 || n > MAX_PARAMS_BYTES {
            return Err(corrupt());
        }
        let end = r.at.checked_add(n).ok_or_else(corrupt)?;
        let params = bytes.get(r.at..end).ok_or_else(corrupt)?.to_vec();
        r.at = end;
        let genesis = r.take()?;
        let tip = WorkPoint {
            height: u64::from_le_bytes(r.take()?),
            id: r.take()?,
        };
        let ready = match r.take::<1>()?[0] {
            0 => false,
            1 => true,
            _ => return Err(corrupt()),
        };
        let cursor = match r.take::<1>()?[0] {
            0 => None,
            1 => Some(WorkCursor {
                point: WorkPoint {
                    height: u64::from_le_bytes(r.take()?),
                    id: r.take()?,
                },
                cumulative_work: r.take()?,
            }),
            _ => return Err(corrupt()),
        };
        if r.at != bytes.len() {
            return Err(corrupt());
        }
        let state = Self {
            genesis,
            params,
            tip,
            cursor,
            ready,
        };
        state.validate()?;
        Ok(state)
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self.at.checked_add(N).ok_or_else(corrupt)?;
        let part = self.bytes.get(self.at..end).ok_or_else(corrupt)?;
        let out = part.try_into().map_err(|_| corrupt())?;
        self.at = end;
        Ok(out)
    }
}

pub(super) fn init(tx: &redb::WriteTransaction) -> Result<()> {
    tx.open_table(WORK_FACTS)?;
    Ok(())
}

impl WriteBatch {
    /// Insert a checked immutable fact, refusing a conflicting already-derived value.
    pub fn put_work_fact(&self, id: &Id, fact: &WorkFact) -> Result<()> {
        let mut table = self.transaction()?.open_table(WORK_FACTS)?;
        let value = fact.encode();
        if table
            .get(id.as_slice())?
            .is_some_and(|old| old.value() != value.as_slice())
        {
            return Err(StoreError::Corrupt {
                table: "work_facts",
            });
        }
        table.insert(id.as_slice(), value.as_slice())?;
        Ok(())
    }

    /// Update the canonical coverage in the same transaction as facts/main-chain writes.
    pub fn put_work_index(&self, state: &WorkIndexState) -> Result<()> {
        self.transaction()?
            .open_table(META)?
            .insert(META_WORK_INDEX, state.encode()?.as_slice())?;
        Ok(())
    }

    pub(super) fn delete_work_fact(&self, id: &Id) -> Result<()> {
        self.transaction()?
            .open_table(WORK_FACTS)?
            .remove(id.as_slice())?;
        Ok(())
    }
}

impl Snapshot {
    /// A mathematical fact only; absence does not imply unknown/invalid header.
    pub fn work_fact(&self, id: &Id) -> Result<Option<WorkFact>> {
        self.tx
            .open_table(WORK_FACTS)?
            .get(id.as_slice())?
            .map(|value| WorkFact::decode(value.value()))
            .transpose()
    }

    /// Exact versioned work environment and coverage, if initialized.
    pub fn work_index(&self) -> Result<Option<WorkIndexState>> {
        self.tx
            .open_table(META)?
            .get(META_WORK_INDEX)?
            .map(|value| WorkIndexState::decode(value.value()))
            .transpose()
    }

    /// Whether any derived rows exist without an initialized environment.
    pub fn has_work_facts(&self) -> Result<bool> {
        Ok(!self.tx.open_table(WORK_FACTS)?.is_empty()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BlockMeta, Store};

    fn fixture() -> (Id, WorkFact, WorkIndexState) {
        let id = [7; 48];
        let fact = WorkFact {
            height: 0,
            parent: [0; 48],
            cumulative_work: [1; 32],
        };
        let point = WorkPoint { height: 0, id };
        let state = WorkIndexState {
            genesis: id,
            params: b"accepted Params bytes".to_vec(),
            tip: point.clone(),
            cursor: Some(WorkCursor {
                point,
                cumulative_work: fact.cumulative_work,
            }),
            ready: true,
        };
        (id, fact, state)
    }

    #[test]
    fn fact_and_cursor_are_atomic_and_survive_status_and_pruning() -> Result<()> {
        let store = Store::in_memory()?;
        let (id, fact, state) = fixture();
        {
            let batch = store.batch()?;
            batch.put_work_fact(&id, &fact)?;
            batch.put_work_index(&state)?;
        }
        assert_eq!(store.read()?.work_fact(&id)?, None);
        assert_eq!(store.read()?.work_index()?, None);
        let batch = store.batch()?;
        batch.put_header(
            &id,
            b"storage is byte-oriented",
            &BlockMeta {
                height: 0,
                cumulative_work: [0; 32],
                status: 1,
            },
        )?;
        batch.put_work_fact(&id, &fact)?;
        batch.put_work_index(&state)?;
        batch.set_main(0, &id)?;
        batch.commit()?;
        for status in [2, 3, 5] {
            let batch = store.batch()?;
            batch.put_meta(
                &id,
                &BlockMeta {
                    height: 0,
                    cumulative_work: [0; 32],
                    status,
                },
            )?;
            batch.prune_witnesses(&id)?;
            batch.delete_block_data(&id)?;
            batch.forget_height(0, &id)?;
            batch.commit()?;
            assert_eq!(store.read()?.work_fact(&id)?, Some(fact.clone()));
            assert_eq!(store.read()?.work_index()?, Some(state.clone()));
        }
        let batch = store.batch()?;
        batch.unset_main(0)?;
        batch.delete_block(0, &id)?;
        batch.commit()?;
        assert_eq!(store.read()?.work_fact(&id)?, None);
        Ok(())
    }

    #[test]
    fn canonical_work_records_reject_truncation_trailing_bytes_and_wrong_tags() {
        let (_, fact, state) = fixture();
        let encoded = state.encode().expect("fixture encoding");
        assert_eq!(
            WorkIndexState::decode(&encoded).expect("fixture decoding"),
            state
        );
        for n in 0..encoded.len() {
            assert!(WorkIndexState::decode(&encoded[..n]).is_err());
        }
        let mut altered = encoded.clone();
        altered.push(0);
        assert!(WorkIndexState::decode(&altered).is_err());
        altered = encoded.clone();
        altered[..4].copy_from_slice(&2u32.to_le_bytes());
        assert!(WorkIndexState::decode(&altered).is_err());
        let flag = 112 + state.params.len();
        altered = encoded.clone();
        altered[flag] = 2;
        assert!(WorkIndexState::decode(&altered).is_err());
        let bytes = fact.encode();
        assert_eq!(WorkFact::decode(&bytes).expect("fixture fact"), fact);
        for n in 0..bytes.len() {
            assert!(WorkFact::decode(&bytes[..n]).is_err());
        }
        assert!(WorkFact::decode(&[0; 89]).is_err());
    }

    #[test]
    fn conflicting_derived_work_is_not_silently_repaired() -> Result<()> {
        let store = Store::in_memory()?;
        let (id, fact, _) = fixture();
        let batch = store.batch()?;
        batch.put_work_fact(&id, &fact)?;
        batch.commit()?;
        let batch = store.batch()?;
        let mut other = fact;
        other.cumulative_work[31] ^= 1;
        assert!(batch.put_work_fact(&id, &other).is_err());
        Ok(())
    }

    #[test]
    fn schema_one_upgrade_does_not_claim_derived_work_readiness() -> Result<()> {
        let directory = tempfile::tempdir().map_err(|error| StoreError::Db(error.to_string()))?;
        let path = directory.path().join("legacy.db");
        {
            let store = Store::open(&path)?;
            let tx = store.db.begin_write()?;
            tx.delete_table(WORK_FACTS)?;
            tx.open_table(META)?
                .insert("schema_version", 1u32.to_le_bytes().as_slice())?;
            tx.commit()?;
        }
        let store = Store::open(&path)?;
        assert_eq!(store.upgraded_from(), Some(1));
        let rows = store.read()?;
        assert_eq!(rows.work_index()?, None);
        assert!(!rows.has_work_facts()?);
        Ok(())
    }

    #[test]
    fn unready_cursor_and_ready_tip_cannot_be_confused() {
        let (_, _, mut state) = fixture();
        state.ready = false;
        state.cursor = None;
        assert_eq!(
            WorkIndexState::decode(&state.encode().expect("fixture encoding"))
                .expect("fixture decoding"),
            state
        );
        state.ready = true;
        assert!(state.encode().is_err());
        let (_, _, mut state) = fixture();
        state.tip.height = 1;
        state.tip.id = [8; 48];
        assert!(state.encode().is_err());
        state.ready = false;
        assert!(state.encode().is_ok());
        state.cursor.as_mut().expect("fixture cursor").point.height = 2;
        assert!(state.encode().is_err());
    }
}
