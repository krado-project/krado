//! Overlay message codec (06 §6.10): `type: u8 ‖ body`, canonical, bounded, every count
//! checked before allocation, no trailing bytes. Types `0x01–0x04` (`Ping`, `Pong`, `GetPeers`,
//! `Peers`) reuse the main-network bodies (06 §6.7) through [`kd_p2p::Message`]; every other
//! main-network type is invalid on an overlay connection.
//!
//! Claims (D144): `claim_id = SHA3-256("krado/v1/agg-claim" ‖ claim_secret)[..16]` with a random
//! 16-byte `claim_secret` that only the claimant knows ([`claim_id_of`]); `AggRelease` reveals
//! the secret, so only the claimant (or whoever it gave the secret, a closed-group helper via
//! `AggAssign`) can release a claim.
//!
//! | Type | Message | Body | Bound |
//! |---|---|---|---|
//! | `0x60` | `AggStatus` | `n ‖ n × (epoch ‖ manifest_id ‖ packing_version: u8 ‖ n_leaves)` | `n ≤ 8` |
//! | `0x61` | `AggClaim` | `epoch ‖ manifest_id ‖ hops: u8 ‖ n ‖ n × (level: u8 ‖ index ‖ claim_id: 16 B ‖ lease_s: u16le)` | `n ≤ 16`, `hops ≤ 4`, `lease_s ≤ 1800` |
//! | `0x62` | `AggRelease` | `epoch ‖ n ‖ n × claim_secret` | `1 ≤ n ≤ 16` |
//! | `0x63` | `AggHave` | `epoch ‖ manifest_id ‖ n ‖ n × (flag ‖ hops ‖ level ‖ index ‖ rel ‖ proof_id ‖ claim_id ‖ payees ‖ stamp: u64le)` | `n ≤ 8`, `hops ≤ 4` |
//! | `0x64` | `AggGetNode` | `n ‖ n × proof_id` | `1 ≤ n ≤ 4` |
//! | `0x65` | `AggNode` | `epoch ‖ level ‖ index ‖ rel ‖ payees ‖ len ‖ artifact` | `len ≤ MAX_EPOCH_PROOF_BYTES` |
//! | `0x66` | `AggNotFound` | `n ‖ n × proof_id` | `1 ≤ n ≤ 4` |
//! | `0x67` | `AggAssign` | as `AggClaim` without `hops`, with `claim_secret` for `claim_id` | `1 ≤ n ≤ 16` |
//! | `0x68` | `AggAssignReq` | `epoch ‖ manifest_id ‖ free: u8` | `1 ≤ free ≤ 16` |

use kd_core::wire::{self, Reader, Writer};
use kd_p2p::framing::{FrameSizePolicy, MAX_FRAME_LEN};
use kd_p2p::message::{Message as BaseMessage, MessageType as BaseType, PeerAddr};
use sha3::{Digest, Sha3_256};

use crate::consts::{
    CHAIN_LEVEL, EPOCH_WINDOW, MAX_DEPTH, MAX_EPOCH_PROOF_BYTES, MAX_HOPS, MAX_LEAVES,
    PACKING_VERSION,
};
use crate::manifest::ManifestId;
use crate::payee::{MAX_PAYEE_LIST_LEN, Payees};
use crate::position::Pos;
use crate::proof::{NodeProof, ProofId, read_index, rel_valid};

/// 16-byte claim id, [`claim_id_of`] its secret; all zero means "no claim" in `AggHave`.
pub type ClaimId = [u8; 16];

/// 16-byte random secret of a claim, revealed by `AggRelease` (D144).
pub type ClaimSecret = [u8; 16];

/// Domain-separation tag of claim ids (06 §6.10.3, D144).
pub const CLAIM_ID_TAG: &[u8] = b"krado/v1/agg-claim";

/// `claim_id = SHA3-256("krado/v1/agg-claim" ‖ claim_secret)[..16]` (06 §6.10.3, D144).
pub fn claim_id_of(secret: &ClaimSecret) -> ClaimId {
    let mut h = Sha3_256::new();
    Digest::update(&mut h, CLAIM_ID_TAG);
    Digest::update(&mut h, secret);
    let d: [u8; 32] = h.finalize().into();
    let mut id = [0u8; 16];
    id.copy_from_slice(&d[..16]);
    id
}

/// Most entries of an `AggStatus`.
pub const MAX_STATUS: usize = EPOCH_WINDOW;
/// Most entries of an `AggClaim` / `AggAssign`.
pub const MAX_CLAIMS: usize = 16;
/// Most claim secrets of an `AggRelease`.
pub const MAX_RELEASES: usize = 16;
/// Most entries of an `AggHave`.
pub const MAX_HAVES: usize = 8;
/// Most proof ids of an `AggGetNode` / `AggNotFound`.
pub const MAX_GET_NODES: usize = 4;
/// Most free slots of an `AggAssignReq`.
pub const MAX_ASSIGN_FREE: u8 = 16;

/// Overlay message types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum OverlayType {
    /// `Ping`.
    Ping = 0x01,
    /// `Pong`.
    Pong = 0x02,
    /// `GetPeers`.
    GetPeers = 0x03,
    /// `Peers`.
    Peers = 0x04,
    /// `AggStatus`.
    Status = 0x60,
    /// `AggClaim`.
    Claim = 0x61,
    /// `AggRelease`.
    Release = 0x62,
    /// `AggHave`.
    Have = 0x63,
    /// `AggGetNode`.
    GetNode = 0x64,
    /// `AggNode`.
    Node = 0x65,
    /// `AggNotFound`.
    NotFound = 0x66,
    /// `AggAssign` (closed mode, coordinator → helper).
    Assign = 0x67,
    /// `AggAssignReq` (closed mode, helper → coordinator).
    AssignReq = 0x68,
}

const VARINT_MAX: u64 = 10;
/// Varint length of an index `< 2^23`.
const INDEX_MAX_LEN: u64 = 4;
const CLAIM_ENTRY_MAX: u64 = 1 + INDEX_MAX_LEN + 16 + 2;
const HAVE_ENTRY_MAX: u64 = 3 + INDEX_MAX_LEN + 1 + 32 + 16 + MAX_PAYEE_LIST_LEN as u64 + 8;

impl OverlayType {
    /// Every type.
    pub const ALL: [Self; 13] = [
        Self::Ping,
        Self::Pong,
        Self::GetPeers,
        Self::Peers,
        Self::Status,
        Self::Claim,
        Self::Release,
        Self::Have,
        Self::GetNode,
        Self::Node,
        Self::NotFound,
        Self::Assign,
        Self::AssignReq,
    ];

    /// The type of a type byte.
    pub const fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0x01 => Self::Ping,
            0x02 => Self::Pong,
            0x03 => Self::GetPeers,
            0x04 => Self::Peers,
            0x60 => Self::Status,
            0x61 => Self::Claim,
            0x62 => Self::Release,
            0x63 => Self::Have,
            0x64 => Self::GetNode,
            0x65 => Self::Node,
            0x66 => Self::NotFound,
            0x67 => Self::Assign,
            0x68 => Self::AssignReq,
            _ => return None,
        })
    }

    /// The type byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Largest payload of this type (type byte included).
    pub const fn max_len(self) -> u32 {
        let body: u64 = match self {
            Self::Ping => return BaseType::Ping.max_len(),
            Self::Pong => return BaseType::Pong.max_len(),
            Self::GetPeers => return BaseType::GetPeers.max_len(),
            Self::Peers => return BaseType::Peers.max_len(),
            Self::Status => 1 + MAX_STATUS as u64 * (VARINT_MAX + 32 + 1 + INDEX_MAX_LEN),
            Self::Claim => VARINT_MAX + 32 + 1 + 1 + MAX_CLAIMS as u64 * CLAIM_ENTRY_MAX,
            Self::Release => VARINT_MAX + 1 + MAX_RELEASES as u64 * 16,
            Self::Have => VARINT_MAX + 32 + 1 + MAX_HAVES as u64 * HAVE_ENTRY_MAX,
            Self::GetNode | Self::NotFound => 1 + MAX_GET_NODES as u64 * 32,
            Self::Node => {
                VARINT_MAX
                    + 1
                    + INDEX_MAX_LEN
                    + 1
                    + MAX_PAYEE_LIST_LEN as u64
                    + wire::varint_len(MAX_EPOCH_PROOF_BYTES as u64) as u64
                    + MAX_EPOCH_PROOF_BYTES as u64
            }
            Self::Assign => VARINT_MAX + 32 + 1 + MAX_CLAIMS as u64 * CLAIM_ENTRY_MAX,
            Self::AssignReq => VARINT_MAX + 32 + 1,
        };
        let total = 1 + body;
        if total > MAX_FRAME_LEN as u64 {
            MAX_FRAME_LEN
        } else {
            #[allow(clippy::cast_possible_truncation)] // total <= MAX_FRAME_LEN
            {
                total as u32
            }
        }
    }
}

/// Frame-size policy of the overlay codec (one classification byte).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OverlaySizePolicy;

impl FrameSizePolicy for OverlaySizePolicy {
    fn classify_len(&self) -> usize {
        1
    }

    fn max_len(&self, head: &[u8]) -> u32 {
        match head.first() {
            None => 0,
            Some(&b) => OverlayType::from_u8(b).map_or(1, OverlayType::max_len),
        }
    }
}

/// One entry of `AggStatus`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatusEntry {
    /// Epoch.
    pub epoch: u64,
    /// Its manifest id at the sender.
    pub manifest_id: ManifestId,
    /// Packing version.
    pub packing_version: u8,
    /// Number of leaves.
    pub n_leaves: u32,
}

/// One claimed position (`AggClaim`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClaimEntry {
    /// Position (`Pos::Chain` is level `0xFF`, index 0).
    pub pos: Pos,
    /// Claim id ([`claim_id_of`] the claimant's secret; receivers cannot check it).
    pub claim_id: ClaimId,
    /// Declared lease in seconds.
    pub lease_s: u16,
}

/// One assigned position (`AggAssign`, coordinator → helper): the claim's secret, so that the
/// helper can release the claim the coordinator floods for it (D144).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssignEntry {
    /// Task position.
    pub pos: Pos,
    /// Secret of the claim (its id is [`claim_id_of`] it).
    pub claim_secret: ClaimSecret,
    /// Declared lease in seconds.
    pub lease_s: u16,
}

impl AssignEntry {
    /// The claim this assignment stands for.
    pub fn claim(&self) -> ClaimEntry {
        ClaimEntry {
            pos: self.pos,
            claim_id: claim_id_of(&self.claim_secret),
            lease_s: self.lease_s,
        }
    }
}

/// Announcement flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum HaveFlag {
    /// "I hold it, verified, and serve it."
    Held = 1,
    /// "Someone announced it to me."
    Hint = 2,
}

/// One entry of `AggHave`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaveEntry {
    /// Flag.
    pub flag: HaveFlag,
    /// Remaining hops.
    pub hops: u8,
    /// Node position.
    pub level: u8,
    /// Node index.
    pub index: u32,
    /// Relation byte.
    pub rel: u8,
    /// `proof_id`.
    pub proof_id: ProofId,
    /// Claim the proof is evidence for (zero = none).
    pub claim_id: ClaimId,
    /// Its payee list.
    pub payees: Payees,
    /// The announcement stamp (hashcash over everything above but `flag`, `hops` and
    /// `claim_id`, [`crate::stamp`], D186).
    pub stamp: u64,
}

/// An overlay message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OverlayMessage {
    /// `Ping`.
    Ping(u64),
    /// `Pong`.
    Pong(u64),
    /// `GetPeers`.
    GetPeers,
    /// `Peers` (overlay endpoints only).
    Peers(Vec<PeerAddr>),
    /// `AggStatus`.
    Status(Vec<StatusEntry>),
    /// `AggClaim`.
    Claim {
        /// Epoch.
        epoch: u64,
        /// Manifest id.
        manifest_id: ManifestId,
        /// Remaining hops.
        hops: u8,
        /// Claimed positions.
        entries: Vec<ClaimEntry>,
    },
    /// `AggRelease`.
    Release {
        /// Epoch.
        epoch: u64,
        /// Secrets of the released claims.
        secrets: Vec<ClaimSecret>,
    },
    /// `AggHave`.
    Have {
        /// Epoch.
        epoch: u64,
        /// Manifest id.
        manifest_id: ManifestId,
        /// Announcements.
        entries: Vec<HaveEntry>,
    },
    /// `AggGetNode`.
    GetNode(Vec<ProofId>),
    /// `AggNode`.
    Node(NodeProof),
    /// `AggNotFound`.
    NotFound(Vec<ProofId>),
    /// `AggAssign`.
    Assign {
        /// Epoch.
        epoch: u64,
        /// Manifest id.
        manifest_id: ManifestId,
        /// Assigned positions.
        entries: Vec<AssignEntry>,
    },
    /// `AggAssignReq`.
    AssignReq {
        /// Epoch.
        epoch: u64,
        /// Manifest id.
        manifest_id: ManifestId,
        /// Free worker slots.
        free: u8,
    },
}

/// Why a payload is not a valid overlay message.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// Empty payload.
    #[error("empty frame")]
    Empty,
    /// Unknown (or main-network-only) type byte.
    #[error("unknown overlay message type {0:#04x}")]
    UnknownType(u8),
    /// Payload above the type's maximum.
    #[error("{0:?} message too large")]
    TooLarge(OverlayType),
    /// Malformed body.
    #[error("invalid {ty:?} message: {source}")]
    Body {
        /// Type.
        ty: OverlayType,
        /// Cause.
        source: wire::DecodeError,
    },
}

fn read_count(
    r: &mut Reader<'_>,
    what: &'static str,
    max: usize,
    min_item: usize,
) -> wire::Result<usize> {
    let n = r.varint_max(what, max as u64)?;
    let n = usize::try_from(n).map_err(|_| wire::DecodeError::Invalid(what))?;
    if n.saturating_mul(min_item) > r.remaining() {
        return Err(wire::DecodeError::Eof);
    }
    Ok(n)
}

fn read_hops(r: &mut Reader<'_>) -> wire::Result<u8> {
    let h = r.u8()?;
    if h > MAX_HOPS {
        return Err(wire::DecodeError::TooLarge {
            what: "hops",
            got: u64::from(h),
            max: u64::from(MAX_HOPS),
        });
    }
    Ok(h)
}

fn write_pos(w: &mut Writer, pos: Pos) {
    match pos {
        Pos::Node { level, index } => {
            w.u8(level);
            w.varint(u64::from(index));
        }
        Pos::Chain => {
            w.u8(CHAIN_LEVEL);
            w.varint(0);
        }
    }
}

fn read_pos(r: &mut Reader<'_>) -> wire::Result<Pos> {
    let level = r.u8()?;
    let index = read_index(r)?;
    if level == CHAIN_LEVEL {
        if index != 0 {
            return Err(wire::DecodeError::Invalid("chain step index"));
        }
        return Ok(Pos::Chain);
    }
    if !(1..=MAX_DEPTH).contains(&level) {
        return Err(wire::DecodeError::Invalid("level"));
    }
    Ok(Pos::node(level, index))
}

fn write_claims(w: &mut Writer, entries: &[ClaimEntry]) {
    w.varint(entries.len() as u64);
    for e in entries {
        write_pos(w, e.pos);
        w.bytes(&e.claim_id);
        w.bytes(&e.lease_s.to_le_bytes());
    }
}

fn write_assigns(w: &mut Writer, entries: &[AssignEntry]) {
    w.varint(entries.len() as u64);
    for e in entries {
        write_pos(w, e.pos);
        w.bytes(&e.claim_secret);
        w.bytes(&e.lease_s.to_le_bytes());
    }
}

fn read_assigns(r: &mut Reader<'_>) -> wire::Result<Vec<AssignEntry>> {
    let n = read_count(r, "assignments", MAX_CLAIMS, 20)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let pos = read_pos(r)?;
        // Any 16 bytes (a helper ignores the 2^-128 case of a zero claim id).
        let claim_secret = r.array()?;
        let lease_s = u16::from_le_bytes(r.array()?);
        v.push(AssignEntry {
            pos,
            claim_secret,
            lease_s,
        });
    }
    Ok(v)
}

fn read_claims(r: &mut Reader<'_>) -> wire::Result<Vec<ClaimEntry>> {
    let n = read_count(r, "claims", MAX_CLAIMS, 20)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let pos = read_pos(r)?;
        let claim_id: ClaimId = r.array()?;
        if claim_id == [0u8; 16] {
            return Err(wire::DecodeError::Invalid("zero claim id"));
        }
        // Any u16: receivers cap a task lease per task (design §4.2).
        let lease_s = u16::from_le_bytes(r.array()?);
        v.push(ClaimEntry {
            pos,
            claim_id,
            lease_s,
        });
    }
    Ok(v)
}

fn write_ids(w: &mut Writer, ids: &[ProofId]) {
    w.varint(ids.len() as u64);
    for id in ids {
        w.bytes(id);
    }
}

fn read_ids(r: &mut Reader<'_>) -> wire::Result<Vec<ProofId>> {
    let n = read_count(r, "proof ids", MAX_GET_NODES, 32)?;
    if n == 0 {
        return Err(wire::DecodeError::Invalid("empty proof id list"));
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(r.array()?);
    }
    Ok(v)
}

impl OverlayMessage {
    /// Its type.
    pub fn message_type(&self) -> OverlayType {
        match self {
            Self::Ping(_) => OverlayType::Ping,
            Self::Pong(_) => OverlayType::Pong,
            Self::GetPeers => OverlayType::GetPeers,
            Self::Peers(_) => OverlayType::Peers,
            Self::Status(_) => OverlayType::Status,
            Self::Claim { .. } => OverlayType::Claim,
            Self::Release { .. } => OverlayType::Release,
            Self::Have { .. } => OverlayType::Have,
            Self::GetNode(_) => OverlayType::GetNode,
            Self::Node(_) => OverlayType::Node,
            Self::NotFound(_) => OverlayType::NotFound,
            Self::Assign { .. } => OverlayType::Assign,
            Self::AssignReq { .. } => OverlayType::AssignReq,
        }
    }

    /// The frame payload. Callers keep within the bounds; a message built over a bound would be
    /// rejected by every receiver.
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Ping(n) => return BaseMessage::Ping(*n).encode(),
            Self::Pong(n) => return BaseMessage::Pong(*n).encode(),
            Self::GetPeers => return BaseMessage::GetPeers.encode(),
            Self::Peers(a) => return BaseMessage::Peers(a.clone()).encode(),
            _ => {}
        }
        let mut w = Writer::new();
        w.u8(self.message_type().as_u8());
        match self {
            Self::Ping(_) | Self::Pong(_) | Self::GetPeers | Self::Peers(_) => {}
            Self::Status(entries) => {
                w.varint(entries.len() as u64);
                for e in entries {
                    w.varint(e.epoch);
                    w.bytes(&e.manifest_id);
                    w.u8(e.packing_version);
                    w.varint(u64::from(e.n_leaves));
                }
            }
            Self::Claim {
                epoch,
                manifest_id,
                hops,
                entries,
            } => {
                w.varint(*epoch);
                w.bytes(manifest_id);
                w.u8(*hops);
                write_claims(&mut w, entries);
            }
            Self::Release { epoch, secrets } => {
                w.varint(*epoch);
                w.varint(secrets.len() as u64);
                for c in secrets {
                    w.bytes(c);
                }
            }
            Self::Have {
                epoch,
                manifest_id,
                entries,
            } => {
                w.varint(*epoch);
                w.bytes(manifest_id);
                w.varint(entries.len() as u64);
                for e in entries {
                    w.u8(e.flag as u8);
                    w.u8(e.hops);
                    w.u8(e.level);
                    w.varint(u64::from(e.index));
                    w.u8(e.rel);
                    w.bytes(&e.proof_id);
                    w.bytes(&e.claim_id);
                    e.payees.write(&mut w);
                    w.u64_le(e.stamp);
                }
            }
            Self::GetNode(ids) | Self::NotFound(ids) => write_ids(&mut w, ids),
            Self::Node(p) => p.write(&mut w),
            Self::Assign {
                epoch,
                manifest_id,
                entries,
            } => {
                w.varint(*epoch);
                w.bytes(manifest_id);
                write_assigns(&mut w, entries);
            }
            Self::AssignReq {
                epoch,
                manifest_id,
                free,
            } => {
                w.varint(*epoch);
                w.bytes(manifest_id);
                w.u8(*free);
            }
        }
        w.into_bytes()
    }

    /// Decodes a frame payload (exactly the canonical encodings of valid messages).
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let (&tag, body) = payload.split_first().ok_or(CodecError::Empty)?;
        let ty = OverlayType::from_u8(tag).ok_or(CodecError::UnknownType(tag))?;
        if u64::try_from(payload.len()).unwrap_or(u64::MAX) > u64::from(ty.max_len()) {
            return Err(CodecError::TooLarge(ty));
        }
        if matches!(
            ty,
            OverlayType::Ping | OverlayType::Pong | OverlayType::GetPeers | OverlayType::Peers
        ) {
            return match BaseMessage::decode(payload) {
                Ok(BaseMessage::Ping(n)) => Ok(Self::Ping(n)),
                Ok(BaseMessage::Pong(n)) => Ok(Self::Pong(n)),
                Ok(BaseMessage::GetPeers) => Ok(Self::GetPeers),
                Ok(BaseMessage::Peers(a)) => Ok(Self::Peers(a)),
                _ => Err(CodecError::Body {
                    ty,
                    source: wire::DecodeError::Invalid("base message"),
                }),
            };
        }
        let mut r = Reader::new(body);
        let msg = Self::read_body(ty, &mut r)
            .and_then(|m| r.finish().map(|()| m))
            .map_err(|source| CodecError::Body { ty, source })?;
        Ok(msg)
    }

    fn read_body(ty: OverlayType, r: &mut Reader<'_>) -> wire::Result<Self> {
        Ok(match ty {
            OverlayType::Ping | OverlayType::Pong | OverlayType::GetPeers | OverlayType::Peers => {
                return Err(wire::DecodeError::Invalid("base message"));
            }
            OverlayType::Status => {
                let n = read_count(r, "status entries", MAX_STATUS, 35)?;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    let epoch = r.varint()?;
                    let manifest_id = r.array()?;
                    let packing_version = r.u8()?;
                    if packing_version != PACKING_VERSION {
                        return Err(wire::DecodeError::Invalid("packing version"));
                    }
                    let n_leaves = r.varint_max("leaves", u64::from(MAX_LEAVES))?;
                    v.push(StatusEntry {
                        epoch,
                        manifest_id,
                        packing_version,
                        n_leaves: u32::try_from(n_leaves)
                            .map_err(|_| wire::DecodeError::Invalid("leaves"))?,
                    });
                }
                Self::Status(v)
            }
            OverlayType::Claim => {
                let epoch = r.varint()?;
                let manifest_id = r.array()?;
                let hops = read_hops(r)?;
                let entries = read_claims(r)?;
                if entries.is_empty() {
                    return Err(wire::DecodeError::Invalid("empty claim"));
                }
                Self::Claim {
                    epoch,
                    manifest_id,
                    hops,
                    entries,
                }
            }
            OverlayType::Release => {
                let epoch = r.varint()?;
                let n = read_count(r, "releases", MAX_RELEASES, 16)?;
                if n == 0 {
                    return Err(wire::DecodeError::Invalid("empty release"));
                }
                let mut secrets = Vec::with_capacity(n);
                for _ in 0..n {
                    secrets.push(r.array()?);
                }
                Self::Release { epoch, secrets }
            }
            OverlayType::Have => {
                let epoch = r.varint()?;
                let manifest_id = r.array()?;
                let n = read_count(r, "announcements", MAX_HAVES, 3 + 1 + 1 + 32 + 16 + 1)?;
                if n == 0 {
                    return Err(wire::DecodeError::Invalid("empty announcement"));
                }
                let mut entries = Vec::with_capacity(n);
                for _ in 0..n {
                    let flag = match r.u8()? {
                        1 => HaveFlag::Held,
                        2 => HaveFlag::Hint,
                        _ => return Err(wire::DecodeError::Invalid("announcement flag")),
                    };
                    let hops = read_hops(r)?;
                    let level = r.u8()?;
                    if !(1..=MAX_DEPTH).contains(&level) {
                        return Err(wire::DecodeError::Invalid("level"));
                    }
                    let index = read_index(r)?;
                    let rel = r.u8()?;
                    if !rel_valid(level, rel) {
                        return Err(wire::DecodeError::Invalid("relation"));
                    }
                    let proof_id = r.array()?;
                    let claim_id = r.array()?;
                    let payees = Payees::read(r)?;
                    let stamp = r.u64_le()?;
                    entries.push(HaveEntry {
                        flag,
                        hops,
                        level,
                        index,
                        rel,
                        proof_id,
                        claim_id,
                        payees,
                        stamp,
                    });
                }
                Self::Have {
                    epoch,
                    manifest_id,
                    entries,
                }
            }
            OverlayType::GetNode => Self::GetNode(read_ids(r)?),
            OverlayType::NotFound => Self::NotFound(read_ids(r)?),
            OverlayType::Node => Self::Node(NodeProof::read(r)?),
            OverlayType::Assign => {
                let epoch = r.varint()?;
                let manifest_id = r.array()?;
                let entries = read_assigns(r)?;
                if entries.is_empty() {
                    return Err(wire::DecodeError::Invalid("empty assignment"));
                }
                Self::Assign {
                    epoch,
                    manifest_id,
                    entries,
                }
            }
            OverlayType::AssignReq => {
                let epoch = r.varint()?;
                let manifest_id = r.array()?;
                let free = r.u8()?;
                if free == 0 || free > MAX_ASSIGN_FREE {
                    return Err(wire::DecodeError::Invalid("free slots"));
                }
                Self::AssignReq {
                    epoch,
                    manifest_id,
                    free,
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::payee::Pd;

    fn pd(i: u8) -> Pd {
        let mut b = [0u8; 52];
        b[0] = i;
        Pd::new(b).unwrap()
    }

    fn samples() -> Vec<OverlayMessage> {
        let list = Payees::from_vec(vec![pd(1)]).unwrap();
        let mid = [9u8; 32];
        vec![
            OverlayMessage::Ping(5),
            OverlayMessage::Pong(u64::MAX),
            OverlayMessage::GetPeers,
            OverlayMessage::Peers(vec![PeerAddr::Ipv4 {
                ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
                port: 9000,
            }]),
            OverlayMessage::Status(vec![StatusEntry {
                epoch: 3,
                manifest_id: mid,
                packing_version: 1,
                n_leaves: 15_500,
            }]),
            OverlayMessage::Claim {
                epoch: 3,
                manifest_id: mid,
                hops: 4,
                entries: vec![
                    ClaimEntry {
                        pos: Pos::node(9, 60),
                        claim_id: [1; 16],
                        lease_s: 1800,
                    },
                    ClaimEntry {
                        pos: Pos::Chain,
                        claim_id: [2; 16],
                        lease_s: 300,
                    },
                ],
            },
            OverlayMessage::Release {
                epoch: 3,
                secrets: vec![[1; 16], [0; 16]],
            },
            OverlayMessage::Have {
                epoch: 3,
                manifest_id: mid,
                entries: vec![HaveEntry {
                    flag: HaveFlag::Held,
                    hops: 4,
                    level: 6,
                    index: 77,
                    rel: 4,
                    proof_id: [3; 32],
                    claim_id: [1; 16],
                    payees: list.clone(),
                    stamp: 0x0102_0304_0506_0708,
                }],
            },
            OverlayMessage::GetNode(vec![[4; 32], [5; 32]]),
            OverlayMessage::NotFound(vec![[4; 32]]),
            OverlayMessage::Node(NodeProof {
                epoch: 3,
                level: 1,
                index: 5,
                rel: 2,
                payees: list,
                artifact: vec![7; 100],
            }),
            OverlayMessage::Assign {
                epoch: 3,
                manifest_id: mid,
                entries: vec![
                    AssignEntry {
                        pos: Pos::node(9, 1),
                        claim_secret: [6; 16],
                        lease_s: 60,
                    },
                    AssignEntry {
                        pos: Pos::node(9, 2),
                        claim_secret: [0; 16],
                        lease_s: 60,
                    },
                ],
            },
            OverlayMessage::AssignReq {
                epoch: 3,
                manifest_id: mid,
                free: 2,
            },
        ]
    }

    #[test]
    fn round_trips_and_trailing_bytes() {
        for m in samples() {
            let enc = m.encode();
            assert_eq!(OverlayMessage::decode(&enc).unwrap(), m, "{m:?}");
            assert!(enc.len() <= m.message_type().max_len() as usize);
            let mut long = enc.clone();
            long.push(0);
            assert!(OverlayMessage::decode(&long).is_err(), "{m:?}");
            // Every strict prefix is invalid.
            for cut in 0..enc.len() {
                assert!(
                    OverlayMessage::decode(&enc[..cut]).is_err(),
                    "{m:?} cut {cut}"
                );
            }
        }
    }

    #[test]
    fn rejects_main_network_types_and_unknown() {
        assert_eq!(
            OverlayMessage::decode(&[0x10]),
            Err(CodecError::UnknownType(0x10))
        );
        assert_eq!(
            OverlayMessage::decode(&[0x32]),
            Err(CodecError::UnknownType(0x32))
        );
        assert_eq!(OverlayMessage::decode(&[]), Err(CodecError::Empty));
        assert_eq!(
            OverlayMessage::decode(&[0x00]),
            Err(CodecError::UnknownType(0))
        );
    }

    #[test]
    fn bounds() {
        let mid = [9u8; 32];
        let entry = ClaimEntry {
            pos: Pos::node(2, 1),
            claim_id: [1; 16],
            lease_s: 10,
        };
        // 17 claims.
        let m = OverlayMessage::Claim {
            epoch: 1,
            manifest_id: mid,
            hops: 1,
            entries: vec![entry; 17],
        };
        assert!(OverlayMessage::decode(&m.encode()).is_err());
        // Hops 5, zero claim id, level 25, empty.
        for bad in [
            OverlayMessage::Claim {
                epoch: 1,
                manifest_id: mid,
                hops: 5,
                entries: vec![entry],
            },
            OverlayMessage::Claim {
                epoch: 1,
                manifest_id: mid,
                hops: 1,
                entries: vec![ClaimEntry {
                    claim_id: [0; 16],
                    ..entry
                }],
            },
            OverlayMessage::Claim {
                epoch: 1,
                manifest_id: mid,
                hops: 1,
                entries: vec![ClaimEntry {
                    pos: Pos::node(25, 0),
                    ..entry
                }],
            },
            OverlayMessage::Claim {
                epoch: 1,
                manifest_id: mid,
                hops: 1,
                entries: vec![],
            },
            OverlayMessage::GetNode(vec![[1; 32]; 5]),
            OverlayMessage::GetNode(vec![]),
            OverlayMessage::Release {
                epoch: 1,
                secrets: vec![],
            },
            OverlayMessage::Release {
                epoch: 1,
                secrets: vec![[1; 16]; 17],
            },
            OverlayMessage::Assign {
                epoch: 1,
                manifest_id: mid,
                entries: vec![],
            },
            OverlayMessage::Assign {
                epoch: 1,
                manifest_id: mid,
                entries: vec![
                    AssignEntry {
                        pos: Pos::node(2, 1),
                        claim_secret: [1; 16],
                        lease_s: 10,
                    };
                    17
                ],
            },
            OverlayMessage::AssignReq {
                epoch: 1,
                manifest_id: mid,
                free: 0,
            },
            OverlayMessage::AssignReq {
                epoch: 1,
                manifest_id: mid,
                free: 17,
            },
        ] {
            assert!(OverlayMessage::decode(&bad.encode()).is_err(), "{bad:?}");
        }
        // Chain step with a non-zero index.
        let mut enc = OverlayMessage::Claim {
            epoch: 1,
            manifest_id: mid,
            hops: 1,
            entries: vec![ClaimEntry {
                pos: Pos::Chain,
                ..entry
            }],
        }
        .encode();
        let at = 1 + 1 + 32 + 1 + 1 + 1; // type, epoch, id, hops, n, level
        enc[at] = 1;
        assert!(OverlayMessage::decode(&enc).is_err());
        // Non-canonical varint epoch.
        let mut enc = OverlayMessage::Release {
            epoch: 1,
            secrets: vec![[1; 16]],
        }
        .encode();
        enc.splice(1..2, [0x81, 0x00]);
        assert!(OverlayMessage::decode(&enc).is_err());
        // An over-size Node frame is refused by the size policy and the decoder.
        let max = OverlayType::Node.max_len() as usize;
        let mut big = vec![OverlayType::Node.as_u8()];
        big.resize(max + 1, 0);
        assert_eq!(
            OverlayMessage::decode(&big),
            Err(CodecError::TooLarge(OverlayType::Node))
        );
        assert_eq!(
            OverlaySizePolicy.max_len(&[OverlayType::Node.as_u8()]),
            OverlayType::Node.max_len()
        );
        assert_eq!(OverlaySizePolicy.max_len(&[0x13]), 1);
        assert_eq!(OverlayType::Node.max_len(), 3_962_596);
    }

    #[test]
    fn claim_ids_hash_their_secret() {
        // SHA3-256("krado/v1/agg-claim" ‖ secret)[..16] (06 §6.10.3, D144).
        let hex = |id: ClaimId| id.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(
            hex(claim_id_of(&[0; 16])),
            "0257f7b1d7f67e1b75b7a372de41e104"
        );
        let mut s = [0u8; 16];
        for (i, b) in s.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        assert_eq!(hex(claim_id_of(&s)), "05fd4c7e2abe44bbde26203d75bb9358");
        let a = AssignEntry {
            pos: Pos::node(3, 1),
            claim_secret: s,
            lease_s: 7,
        };
        assert_eq!(
            a.claim(),
            ClaimEntry {
                pos: Pos::node(3, 1),
                claim_id: claim_id_of(&s),
                lease_s: 7,
            }
        );
        // The sizes of the D144 messages are those of version 1 (ids and secrets are 16 B).
        assert_eq!(
            OverlayType::Release.max_len(),
            u32::try_from(1 + VARINT_MAX + 1 + 16 * 16).unwrap()
        );
        assert_eq!(
            OverlayType::Assign.max_len(),
            OverlayType::Claim.max_len() - 1
        );
    }

    #[test]
    fn leaf_and_inner_relations_checked() {
        let list = Payees::from_vec(vec![pd(1)]).unwrap();
        for (level, rel, ok) in [(1u8, 3u8, true), (1, 4, false), (2, 4, true), (2, 0, false)] {
            let m = OverlayMessage::Node(NodeProof {
                epoch: 1,
                level,
                index: 0,
                rel,
                payees: list.clone(),
                artifact: vec![],
            });
            assert_eq!(OverlayMessage::decode(&m.encode()).is_ok(), ok);
        }
    }

    proptest::proptest! {
        #[test]
        fn decode_never_panics(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..600)) {
            let _ = OverlayMessage::decode(&bytes);
        }

        #[test]
        fn decode_never_panics_typed(t in 0x60u8..0x69, bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..400)) {
            let mut p = vec![t];
            p.extend(bytes);
            if let Ok(m) = OverlayMessage::decode(&p) {
                proptest::prop_assert_eq!(m.encode(), p);
            }
        }
    }
}
