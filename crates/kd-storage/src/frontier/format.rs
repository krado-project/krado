//! Canonical proposed generation records; encoding data is not coverage authority.

use crate::{Id, Result, StoreError};

/// Persistent issuer requires this future schema; the foundation does not activate it.
pub const REQUIRED_SCHEMA_VERSION: u32 = 3;
/// Local record format, independent of the protocol version.
pub const FORMAT_VERSION: u32 = 1;
const MAX_PARAMS: usize = 16 * 1024;

fn corrupt() -> StoreError {
    StoreError::Corrupt {
        table: "frontier_format",
    }
}

/// Nonzero, nonreusable persistent generation ID, not a block identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct GenerationId(u64);
impl GenerationId {
    /// Validate a generation number.
    pub fn new(value: u64) -> Result<Self> {
        if value == 0 {
            Err(corrupt())
        } else {
            Ok(Self(value))
        }
    }
    /// Its fixed-width numerical value.
    pub fn get(self) -> u64 {
        self.0
    }
}

/// Logical membership, independent of validity and mathematical work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membership {
    /// Current canonical member.
    LiveMain,
    /// Current-session retained side skeleton.
    LiveSide,
    /// Logically collected; never resurrect from this row.
    Collected,
}

/// Per-ID session record. Binding bytes are duplicated in the value for key validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerNode {
    /// Block ID, not a u64 generation ID.
    pub id: Id,
    /// Parent ID.
    pub parent: Id,
    /// Absolute height.
    pub height: u64,
    /// Big-endian cumulative U256 work.
    pub cumulative_work: [u8; 32],
    /// Original current-session insertion sequence.
    pub sequence: u64,
    /// Logical current incarnation's membership.
    pub membership: Membership,
}
impl LedgerNode {
    /// Fixed 145-byte canonical record (48-byte ids).
    pub fn encode(&self) -> [u8; 145] {
        let mut out = [0; 145];
        out[..48].copy_from_slice(&self.id);
        out[48..96].copy_from_slice(&self.parent);
        out[96..104].copy_from_slice(&self.height.to_le_bytes());
        out[104..136].copy_from_slice(&self.cumulative_work);
        out[136..144].copy_from_slice(&self.sequence.to_le_bytes());
        out[144] = match self.membership {
            Membership::LiveMain => 0,
            Membership::LiveSide => 1,
            Membership::Collected => 2,
        };
        out
    }
    /// Decode with exact key/length/tag binding; no status or work implies membership.
    pub fn decode(key: &Id, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 145 {
            return Err(corrupt());
        }
        let mut r = Reader { bytes, at: 0 };
        let id = r.take()?;
        if id != *key {
            return Err(corrupt());
        }
        let parent = r.take()?;
        let height = u64::from_le_bytes(r.take()?);
        let cumulative_work = r.take()?;
        let sequence = u64::from_le_bytes(r.take()?);
        let membership = match r.take::<1>()?[0] {
            0 => Membership::LiveMain,
            1 => Membership::LiveSide,
            2 => Membership::Collected,
            _ => return Err(corrupt()),
        };
        Ok(Self {
            id,
            parent,
            height,
            cumulative_work,
            sequence,
            membership,
        })
    }
}

/// Generation publication phase. Inactive Building is not garbage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Protected unpublished generation.
    Building,
    /// Published current generation.
    Active,
    /// Explicitly retired and eligible for bounded reclamation.
    Retired,
}
/// Creation semantics; both start from ascending main only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Fresh process opening.
    Startup,
    /// Existing atomic verified-snapshot reset.
    Snapshot,
}
/// Canonical cursor, not a proof that an incomplete generation is active.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cursor {
    /// Absolute height.
    pub height: u64,
    /// Block ID.
    pub id: Id,
    /// Cumulative big-endian work.
    pub cumulative_work: [u8; 32],
    /// Current-session sequence at this anchor.
    pub sequence: u64,
}
/// Versioned local generation metadata. Constructors cannot issue a coverage seal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenerationHeader {
    /// Unique generation identifier.
    pub generation: GenerationId,
    /// Publication/reclamation phase.
    pub phase: Phase,
    /// Startup or verified-snapshot semantics.
    pub origin: Origin,
    /// Expected network/genesis identifier.
    pub genesis: Id,
    /// Exact existing accepted Params bytes.
    pub params: Vec<u8>,
    /// Selected/current canonical tip height.
    pub tip_height: u64,
    /// Selected/current canonical tip ID.
    pub tip_id: Id,
    /// Committed construction/current-tip cursor.
    pub cursor: Option<Cursor>,
    /// Next unused insertion sequence.
    pub next_sequence: u64,
    /// Committed canonical-path revision, not a RAM mark epoch.
    pub canonical_revision: u64,
    /// Committed ledger revision, not a RAM mark epoch.
    pub ledger_revision: u64,
    /// Physical row count, including Collected rows; not an absence proof.
    pub entries: u64,
    /// Logical main count.
    pub main_count: u64,
    /// Logical side count.
    pub side_count: u64,
    /// Bounded retired-row reclamation position.
    pub gc_cursor: Option<Id>,
}
impl GenerationHeader {
    /// Check phase-specific canonical shape, not whole-index integrity.
    pub fn validate(&self) -> Result<()> {
        if self.params.is_empty()
            || self.params.len() > MAX_PARAMS
            || (self.tip_height == 0 && self.tip_id != self.genesis)
        {
            return Err(corrupt());
        }
        let logical = self
            .main_count
            .checked_add(self.side_count)
            .ok_or_else(corrupt)?;
        if self.entries < logical
            || self.cursor.as_ref().is_some_and(|c| {
                c.height > self.tip_height
                    || (c.height == 0 && (c.id != self.genesis || c.sequence != 0))
                    || (c.height == self.tip_height && c.id != self.tip_id)
            })
        {
            return Err(corrupt());
        }
        match self.phase {
            Phase::Building => {
                let expected = self
                    .cursor
                    .as_ref()
                    .map_or(Some(0), |c| c.height.checked_add(1))
                    .ok_or_else(corrupt)?;
                if self.side_count != 0
                    || self.entries != expected
                    || self.main_count != expected
                    || self.next_sequence != expected
                    || self.gc_cursor.is_some()
                    || self.cursor.as_ref().is_some_and(|c| c.sequence != c.height)
                {
                    return Err(corrupt());
                }
            }
            Phase::Active => {
                let c = self.cursor.as_ref().ok_or_else(corrupt)?;
                if c.height != self.tip_height
                    || c.id != self.tip_id
                    || self.main_count != self.tip_height.checked_add(1).ok_or_else(corrupt)?
                    || c.sequence >= self.next_sequence
                    || self.gc_cursor.is_some()
                {
                    return Err(corrupt());
                }
            }
            Phase::Retired => {
                if self.main_count != 0 || self.side_count != 0 {
                    return Err(corrupt());
                }
            }
        }
        Ok(())
    }
    /// Bounded local encoding with strict enum/optional tags.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::new();
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&self.generation.get().to_le_bytes());
        out.push(match self.phase {
            Phase::Building => 0,
            Phase::Active => 1,
            Phase::Retired => 2,
        });
        out.push(match self.origin {
            Origin::Startup => 0,
            Origin::Snapshot => 1,
        });
        out.extend_from_slice(&self.genesis);
        let n = u32::try_from(self.params.len()).map_err(|_| corrupt())?;
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(&self.params);
        out.extend_from_slice(&self.tip_height.to_le_bytes());
        out.extend_from_slice(&self.tip_id);
        out.push(u8::from(self.cursor.is_some()));
        if let Some(c) = &self.cursor {
            out.extend_from_slice(&c.height.to_le_bytes());
            out.extend_from_slice(&c.id);
            out.extend_from_slice(&c.cumulative_work);
            out.extend_from_slice(&c.sequence.to_le_bytes());
        }
        for v in [
            self.next_sequence,
            self.canonical_revision,
            self.ledger_revision,
            self.entries,
            self.main_count,
            self.side_count,
        ] {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.push(u8::from(self.gc_cursor.is_some()));
        if let Some(c) = self.gc_cursor {
            out.extend_from_slice(&c);
        }
        Ok(out)
    }
    /// Decode bounded canonical bytes and reject unknown versions/trailing data.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        // Fixed fields with 48-byte ids: at most 316 bytes besides `params`.
        if bytes.len() > MAX_PARAMS + 320 {
            return Err(corrupt());
        }
        let mut r = Reader { bytes, at: 0 };
        if u32::from_le_bytes(r.take()?) != FORMAT_VERSION {
            return Err(corrupt());
        }
        let generation = GenerationId::new(u64::from_le_bytes(r.take()?))?;
        let phase = match r.take::<1>()?[0] {
            0 => Phase::Building,
            1 => Phase::Active,
            2 => Phase::Retired,
            _ => return Err(corrupt()),
        };
        let origin = match r.take::<1>()?[0] {
            0 => Origin::Startup,
            1 => Origin::Snapshot,
            _ => return Err(corrupt()),
        };
        let genesis = r.take()?;
        let n = usize::try_from(u32::from_le_bytes(r.take()?)).map_err(|_| corrupt())?;
        if n == 0 || n > MAX_PARAMS {
            return Err(corrupt());
        }
        let end = r.at.checked_add(n).ok_or_else(corrupt)?;
        let params = bytes.get(r.at..end).ok_or_else(corrupt)?.to_vec();
        r.at = end;
        let tip_height = u64::from_le_bytes(r.take()?);
        let tip_id = r.take()?;
        let cursor = match r.take::<1>()?[0] {
            0 => None,
            1 => Some(Cursor {
                height: u64::from_le_bytes(r.take()?),
                id: r.take()?,
                cumulative_work: r.take()?,
                sequence: u64::from_le_bytes(r.take()?),
            }),
            _ => return Err(corrupt()),
        };
        let next_sequence = u64::from_le_bytes(r.take()?);
        let canonical_revision = u64::from_le_bytes(r.take()?);
        let ledger_revision = u64::from_le_bytes(r.take()?);
        let entries = u64::from_le_bytes(r.take()?);
        let main_count = u64::from_le_bytes(r.take()?);
        let side_count = u64::from_le_bytes(r.take()?);
        let gc_cursor = match r.take::<1>()?[0] {
            0 => None,
            1 => Some(r.take()?),
            _ => return Err(corrupt()),
        };
        if r.at != bytes.len() {
            return Err(corrupt());
        }
        let result = Self {
            generation,
            phase,
            origin,
            genesis,
            params,
            tip_height,
            tip_id,
            cursor,
            next_sequence,
            canonical_revision,
            ledger_revision,
            entries,
            main_count,
            side_count,
            gc_cursor,
        };
        result.validate()?;
        Ok(result)
    }
}
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self.at.checked_add(N).ok_or_else(corrupt)?;
        let b = self.bytes.get(self.at..end).ok_or_else(corrupt)?;
        let out = b.try_into().map_err(|_| corrupt())?;
        self.at = end;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn codec_distinguishes_building_active_retired_without_issuing_authority() {
        let id = [7; 48];
        let mut h = GenerationHeader {
            generation: GenerationId::new(1).expect("id"),
            phase: Phase::Building,
            origin: Origin::Startup,
            genesis: id,
            params: b"accepted Params".to_vec(),
            tip_height: 0,
            tip_id: id,
            cursor: None,
            next_sequence: 0,
            canonical_revision: 0,
            ledger_revision: 0,
            entries: 0,
            main_count: 0,
            side_count: 0,
            gc_cursor: None,
        };
        assert_eq!(
            GenerationHeader::decode(&h.encode().expect("encode")).expect("decode"),
            h
        );
        h.phase = Phase::Active;
        assert!(h.encode().is_err());
        h.cursor = Some(Cursor {
            height: 0,
            id,
            cumulative_work: [1; 32],
            sequence: 0,
        });
        h.entries = 1;
        h.main_count = 1;
        h.next_sequence = 1;
        let encoded = h.encode().expect("active");
        assert_eq!(GenerationHeader::decode(&encoded).expect("decode"), h);
        for n in 0..encoded.len() {
            assert!(GenerationHeader::decode(&encoded[..n]).is_err());
        }
        let mut extra = encoded;
        extra.push(0);
        assert!(GenerationHeader::decode(&extra).is_err());
        h.phase = Phase::Retired;
        assert!(h.encode().is_err());
        h.main_count = 0;
        assert!(h.encode().is_ok());
        assert!(GenerationId::new(0).is_err());
    }
    #[test]
    fn ledger_absence_is_not_inferred_from_work_or_a_stale_incarnation() {
        let n = LedgerNode {
            id: [3; 48],
            parent: [2; 48],
            height: 4,
            cumulative_work: [0; 32],
            sequence: 9,
            membership: Membership::Collected,
        };
        assert_eq!(LedgerNode::decode(&n.id, &n.encode()).expect("decode"), n);
        assert!(LedgerNode::decode(&[4; 48], &n.encode()).is_err());
        let mut bytes = n.encode();
        bytes[144] = 3;
        assert!(LedgerNode::decode(&n.id, &bytes).is_err());
    }

    fn root_header(phase: Phase) -> GenerationHeader {
        let genesis = [7; 48];
        GenerationHeader {
            generation: GenerationId::new(1).expect("generation"),
            phase,
            origin: Origin::Startup,
            genesis,
            params: b"accepted Params".to_vec(),
            tip_height: 0,
            tip_id: genesis,
            cursor: Some(Cursor {
                height: 0,
                id: genesis,
                cumulative_work: [1; 32],
                sequence: 0,
            }),
            next_sequence: 1,
            canonical_revision: 0,
            ledger_revision: 0,
            entries: 1,
            main_count: if phase == Phase::Retired { 0 } else { 1 },
            side_count: 0,
            gc_cursor: None,
        }
    }

    fn cursor_start(params_length: usize) -> usize {
        // Documented fixed fields through the cursor-present tag, independent of
        // Reader's implementation. Cursor layout: height8, ID48, work32, seq8.
        4 + 8 + 1 + 1 + 48 + 4 + params_length + 8 + 48 + 1
    }

    #[test]
    fn root_cursor_sequence_is_zero_without_forcing_nonroot_seq_to_height() {
        for phase in [Phase::Building, Phase::Active, Phase::Retired] {
            let valid = root_header(phase);
            assert_eq!(
                GenerationHeader::decode(&valid.encode().expect("valid root")).expect("decode"),
                valid
            );
        }
        for phase in [Phase::Active, Phase::Retired] {
            let valid = root_header(phase);
            let mut bad = valid.clone();
            bad.cursor.as_mut().expect("cursor").sequence = 9;
            bad.next_sequence = 10; // Otherwise the old Active check would already reject.
            assert!(bad.validate().is_err());
            assert!(bad.encode().is_err());
            let mut bytes = valid.encode().expect("valid encoding");
            let sequence_at = cursor_start(valid.params.len()) + 8 + 48 + 32;
            bytes[sequence_at..sequence_at + 8].copy_from_slice(&9u64.to_le_bytes());
            bytes[sequence_at + 8..sequence_at + 16].copy_from_slice(&10u64.to_le_bytes());
            assert!(GenerationHeader::decode(&bytes).is_err());
        }
        let mut nonroot = root_header(Phase::Active);
        nonroot.tip_height = 1;
        nonroot.tip_id = [8; 48];
        nonroot.cursor = Some(Cursor {
            height: 1,
            id: nonroot.tip_id,
            cumulative_work: [2; 32],
            sequence: 9,
        });
        nonroot.next_sequence = 10;
        nonroot.main_count = 2;
        nonroot.entries = 2;
        assert_eq!(
            GenerationHeader::decode(&nonroot.encode().expect("interleaved sequence gap"))
                .expect("decode"),
            nonroot
        );
    }

    #[test]
    fn completed_build_cursor_matches_target_but_incomplete_prefix_remains_valid() {
        let mut partial = root_header(Phase::Building);
        partial.tip_height = 1;
        partial.tip_id = [8; 48];
        assert_eq!(
            GenerationHeader::decode(&partial.encode().expect("incomplete prefix"))
                .expect("decode"),
            partial
        );
        let mut complete = partial;
        complete.cursor = Some(Cursor {
            height: 1,
            id: complete.tip_id,
            cumulative_work: [2; 32],
            sequence: 1,
        });
        complete.next_sequence = 2;
        complete.entries = 2;
        complete.main_count = 2;
        let mut bytes = complete.encode().expect("completed build");
        let mut bad = complete.clone();
        bad.cursor.as_mut().expect("cursor").id = [9; 48];
        assert!(bad.validate().is_err());
        assert!(bad.encode().is_err());
        let id_at = cursor_start(complete.params.len()) + 8;
        bytes[id_at..id_at + 48].copy_from_slice(&[9; 48]);
        assert!(GenerationHeader::decode(&bytes).is_err());
    }
}
