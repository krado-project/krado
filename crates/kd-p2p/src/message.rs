//! P2P message codec (spec 06 §6.2 and "Message encoding").
//!
//! Every message after the `Hello` exchange ([`crate::handshake`]) is one
//! frame ([`crate::framing`]) whose payload is
//!
//! ```text
//! type: u8 | body
//! ```
//!
//! The body is a hand-written canonical encoding built from
//! [`kd_core::wire`] (canonical varints, little-endian fixed-width integers,
//! no trailing bytes) and the canonical encoders of [`kd_core::types`] for
//! headers, transactions, witnesses, coinbases, permanent block bodies and
//! epoch proofs. Every list carries an explicit, bounded count. Decoding
//! accepts exactly one encoding per value; anything else is a
//! [`DecodeError`].
//!
//! Each message type also has a maximum payload length
//! ([`MessageType::max_len`]); [`MessageSizePolicy`] hands these limits to
//! the frame reader so that an oversized frame is rejected after reading its
//! first byte, before the body is read.

use std::net::{Ipv4Addr, Ipv6Addr};

use kd_core::field::{DIGEST_BYTES, ID_BYTES, WIDE_BYTES};
use kd_core::types::{
    BlockBody, Coinbase, EpochProof, Header, KEM_CT_BYTES, MAX_COINBASE_OUTPUTS,
    MAX_EPOCH_PROOF_BYTES, MAX_EPOCH_PROOFS_DECODE, MAX_EXTRA_NONCE, MAX_PROOF_BYTES,
    MAX_PROOFS_PER_WITNESS, MAX_TXS_PER_BLOCK, Tx, Witness,
};
use kd_core::wire::{self, Reader, Writer};
use kd_crypto::kdf::{Sha3Label, sha3_labeled_parts};

use crate::framing::{FrameSizePolicy, MAX_FRAME_LEN};
use crate::handshake::{AnonAddress, MAX_ANON_ADDRESS_LEN};
use crate::snapshot::{
    MAX_CHUNKS, MAX_STATE_FIELDS, SIGMA_BYTES, SNAPSHOT_CHUNK_MAX_BODY, SNAPSHOT_MANIFEST_MAX_BODY,
    Sigma, SnapshotChunk, SnapshotManifest, read_chunk_index,
};

/// A block id (`SHA3-384("krado/v1/block" ‖ header)`, 48 bytes, D340).
pub type BlockId = [u8; ID_BYTES];
/// A transaction id or witness transaction id (48 bytes, D340).
pub type TxId = [u8; ID_BYTES];

/// Length of a compact-block short id.
pub const SHORT_ID_LEN: usize = 6;
/// A compact-block short transaction id.
pub type ShortId = [u8; SHORT_ID_LEN];

/// Maximum block ids in a `GetHeaders` locator (the stop id is extra).
pub const MAX_LOCATOR_IDS: usize = 64;
/// Maximum headers in a `Headers` message.
pub const MAX_HEADERS: usize = 2000;
/// Maximum block ids in a `GetBlockData` request.
pub const MAX_BLOCK_DATA_IDS: usize = 128;
/// Maximum `(txid, wtxid)` pairs in an `InvTx` message.
pub const MAX_INV_TX: usize = 1000;
/// Maximum wtxids in a `GetTx` request.
pub const MAX_GET_TX: usize = 1000;
/// Maximum `(epoch, epoch_proof_id)` pairs in `InvEpochProof` / `GetEpochProof`.
pub const MAX_INV_EPOCH_PROOFS: usize = 16;
/// Maximum addresses in a `Peers` message.
pub const MAX_PEERS: usize = 1000;
/// Maximum endpoints in a `PublicNodes` message (06 §6.7, D136).
pub const MAX_PUBLIC_NODES: usize = 250;
/// Largest age (whole hours) of a `PublicNodes` entry: endpoints expire after 24 h (06 §6.8).
pub const MAX_PUBLIC_NODE_AGE: u8 = 23;
/// Maximum transaction indexes in a `GetBlockTxs` request (and transactions
/// in a `BlockTxs` reply).
pub const MAX_BLOCK_TXS: usize = 100_000;

/// Address kind byte: IPv4 address and port.
pub const ADDR_IPV4: u8 = 4;
/// Address kind byte: IPv6 address and port.
pub const ADDR_IPV6: u8 = 6;
/// Address kind byte: Tor onion service ([`AnonAddress`], ending in `.onion`).
pub const ADDR_ONION: u8 = 0x10;
// Kind 0x11 was the I2P destination, removed by D139: reserved, an invalid encoding, never
// reused.

/// Largest canonical varint (u64) in bytes.
pub const MAX_VARINT_LEN: u64 = 10;

/// Encoded length of a canonical varint.
pub const fn varint_len(v: u64) -> u64 {
    let mut n = 1;
    let mut v = v >> 7;
    while v != 0 {
        n += 1;
        v >>= 7;
    }
    n
}

const DIGEST: u64 = DIGEST_BYTES as u64;
const WIDE: u64 = WIDE_BYTES as u64;
const ID: u64 = ID_BYTES as u64;

/// Maximum encoded `Header` (05 §5.2: 331 bytes, D372).
pub const MAX_HEADER_LEN: u64 = kd_core::types::MAX_HEADER_BYTES as u64;
/// Maximum encoded `Tx` (8→2, both outputs first-contact: 2 667 bytes, 03 §3.5).
pub const MAX_TX_LEN: u64 = 3 + 8 * DIGEST + 2 * (WIDE + 8 + 8 + KEM_CT_BYTES as u64);
/// Maximum encoded `Witness` under the `kd-core` decoding bounds.
pub const MAX_WITNESS_LEN: u64 =
    1 + MAX_PROOFS_PER_WITNESS as u64 * (1 + varint_len(MAX_PROOF_BYTES) + MAX_PROOF_BYTES);
/// Maximum encoded `Coinbase` (03 §3.6: 63 583 bytes, D372).
pub const MAX_COINBASE_LEN: u64 = kd_core::types::MAX_COINBASE_BYTES as u64;
/// Maximum encoded `EpochProof` under the `kd-core` decoding bounds (3 962 540 bytes; D145, D344, D363, D395).
pub const MAX_EPOCH_PROOF_LEN: u64 = kd_core::types::MAX_EPOCH_PROOF_OBJECT_BYTES as u64;
const _: () = assert!(
    MAX_COINBASE_LEN
        == 1 + MAX_VARINT_LEN
            + varint_len(MAX_COINBASE_OUTPUTS)
            + MAX_COINBASE_OUTPUTS * (WIDE + MAX_VARINT_LEN)
            + 1
            + kd_core::types::MAX_COINBASE_CLAIMS as u64
                * varint_len(kd_core::types::MAX_LEAF_COUNT)
            + 1
            + MAX_EXTRA_NONCE as u64
);
const _: () = assert!(
    MAX_EPOCH_PROOF_LEN
        == MAX_VARINT_LEN
            + varint_len(kd_core::types::MAX_LEAF_COUNT)
            + kd_core::types::MAX_PAYEE_POSITIONS as u64 * WIDE
            + 1
            + varint_len(MAX_EPOCH_PROOF_BYTES)
            + MAX_EPOCH_PROOF_BYTES
);
/// Largest payload (type byte included) of the `CompactBlock` of a valid block: at most
/// `MAX_COINBASE_CLAIMS` (= `MAX_EPOCH_PROOFS_PER_BLOCK` = 4) epoch proofs and `MAX_TXS` short
/// ids, 21 914 087 bytes (06 §6.7; D363, D372, D395: below `MAX_FRAME_LEN` = 33 554 432). A receiver treats a larger one as oversized without reading
/// it (06 §6.8, D181): no valid block's compact block is larger.
pub const MAX_VALID_COMPACT_BLOCK_LEN: u64 = 1
    + MAX_HEADER_LEN
    + MAX_COINBASE_LEN
    + 1
    + kd_core::types::MAX_COINBASE_CLAIMS as u64 * MAX_EPOCH_PROOF_LEN
    + 8
    + varint_len(MAX_TXS_PER_BLOCK)
    + MAX_TXS_PER_BLOCK * SHORT_ID_LEN as u64;
const _: () = assert!(MAX_VALID_COMPACT_BLOCK_LEN == 21_914_087);

/// Maximum encoded permanent block body under the `kd-core` decoding bounds.
pub const MAX_BLOCK_BODY_LEN: u64 = MAX_COINBASE_LEN
    + varint_len(MAX_TXS_PER_BLOCK)
    + MAX_TXS_PER_BLOCK * MAX_TX_LEN
    + 1
    + MAX_EPOCH_PROOFS_DECODE as u64 * MAX_EPOCH_PROOF_LEN;
/// Maximum encoded peer address (kind, length, 255-byte anonymity address).
pub const MAX_PEER_ADDR_LEN: u64 = 2 + MAX_ANON_ADDRESS_LEN as u64;

/// Largest transaction index inside a block.
const MAX_TX_INDEX: u64 = MAX_TXS_PER_BLOCK - 1;

/// Upper bound on speculative `Vec` capacity while decoding (lists grow as
/// items are actually decoded).
const PREALLOC: usize = 1024;

/// `short_id = SHA3-384("krado/v1/shortid" ‖ u64le(nonce) ‖ wtxid)[0..6]` (D340: a prefix).
pub fn short_id(nonce: u64, wtxid: &TxId) -> ShortId {
    let h = sha3_labeled_parts(Sha3Label::ShortId, &[&nonce.to_le_bytes(), wtxid]);
    let mut out = [0u8; SHORT_ID_LEN];
    out.copy_from_slice(&h[..SHORT_ID_LEN]);
    out
}

/// Message type byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum MessageType {
    /// `Ping`.
    Ping = 0x01,
    /// `Pong`.
    Pong = 0x02,
    /// `GetPeers`.
    GetPeers = 0x03,
    /// `Peers`.
    Peers = 0x04,
    /// `RpcEndpoint` (protocol version 2, D136).
    RpcEndpoint = 0x05,
    /// `PublicNodes` (protocol version 2, D136).
    PublicNodes = 0x06,
    /// `GetHeaders`.
    GetHeaders = 0x10,
    /// `Headers`.
    Headers = 0x11,
    /// `GetBlockData`.
    GetBlockData = 0x12,
    /// `BlockData`.
    BlockData = 0x13,
    /// `GetWitness`.
    GetWitness = 0x14,
    /// `Witness`.
    Witness = 0x15,
    /// `CompactBlock`.
    CompactBlock = 0x16,
    /// `GetBlockTxs`.
    GetBlockTxs = 0x17,
    /// `BlockTxs`.
    BlockTxs = 0x18,
    /// `BlockNotFound`.
    BlockNotFound = 0x19,
    /// `InvTx`.
    InvTx = 0x20,
    /// `GetTx`.
    GetTx = 0x21,
    /// `Tx`.
    Tx = 0x22,
    /// `StemTx`.
    StemTx = 0x23,
    /// `InvEpochProof`.
    InvEpochProof = 0x30,
    /// `GetEpochProof`.
    GetEpochProof = 0x31,
    /// `EpochProof`.
    EpochProof = 0x32,
    /// `GetSnapshotManifest`.
    GetSnapshotManifest = 0x50,
    /// `SnapshotManifest`.
    SnapshotManifest = 0x51,
    /// `GetSnapshotChunk`.
    GetSnapshotChunk = 0x52,
    /// `SnapshotChunk`.
    SnapshotChunk = 0x53,
    /// `GetChainProof`.
    GetChainProof = 0x54,
    /// `ChainProof`.
    ChainProof = 0x55,
    /// `GetStateFields`.
    GetStateFields = 0x56,
    /// `StateFields`.
    StateFields = 0x57,
}

impl MessageType {
    /// Every message type.
    pub const ALL: [Self; 31] = [
        Self::Ping,
        Self::Pong,
        Self::GetPeers,
        Self::Peers,
        Self::RpcEndpoint,
        Self::PublicNodes,
        Self::GetHeaders,
        Self::Headers,
        Self::GetBlockData,
        Self::BlockData,
        Self::GetWitness,
        Self::Witness,
        Self::CompactBlock,
        Self::GetBlockTxs,
        Self::BlockTxs,
        Self::BlockNotFound,
        Self::InvTx,
        Self::GetTx,
        Self::Tx,
        Self::StemTx,
        Self::InvEpochProof,
        Self::GetEpochProof,
        Self::EpochProof,
        Self::GetSnapshotManifest,
        Self::SnapshotManifest,
        Self::GetSnapshotChunk,
        Self::SnapshotChunk,
        Self::GetChainProof,
        Self::ChainProof,
        Self::GetStateFields,
        Self::StateFields,
    ];

    /// The type of a type byte, if it is known.
    pub const fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0x01 => Self::Ping,
            0x02 => Self::Pong,
            0x03 => Self::GetPeers,
            0x04 => Self::Peers,
            0x05 => Self::RpcEndpoint,
            0x06 => Self::PublicNodes,
            0x10 => Self::GetHeaders,
            0x11 => Self::Headers,
            0x12 => Self::GetBlockData,
            0x13 => Self::BlockData,
            0x14 => Self::GetWitness,
            0x15 => Self::Witness,
            0x16 => Self::CompactBlock,
            0x17 => Self::GetBlockTxs,
            0x18 => Self::BlockTxs,
            0x19 => Self::BlockNotFound,
            0x20 => Self::InvTx,
            0x21 => Self::GetTx,
            0x22 => Self::Tx,
            0x23 => Self::StemTx,
            0x30 => Self::InvEpochProof,
            0x31 => Self::GetEpochProof,
            0x32 => Self::EpochProof,
            0x50 => Self::GetSnapshotManifest,
            0x51 => Self::SnapshotManifest,
            0x52 => Self::GetSnapshotChunk,
            0x53 => Self::SnapshotChunk,
            0x54 => Self::GetChainProof,
            0x55 => Self::ChainProof,
            0x56 => Self::GetStateFields,
            0x57 => Self::StateFields,
            _ => return None,
        })
    }

    /// The type byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Largest payload (type byte included) the structure of this type can
    /// encode under its count bounds and the `kd-core` decoding bounds.
    pub const fn structural_max_len(self) -> u64 {
        let body = match self {
            Self::Ping | Self::Pong => 8,
            Self::GetPeers => 0,
            Self::Peers => varint_len(MAX_PEERS as u64) + MAX_PEERS as u64 * MAX_PEER_ADDR_LEN,
            Self::RpcEndpoint => MAX_PEER_ADDR_LEN + 32,
            Self::PublicNodes => {
                varint_len(MAX_PUBLIC_NODES as u64)
                    + MAX_PUBLIC_NODES as u64 * (MAX_PEER_ADDR_LEN + 32 + 1)
            }
            Self::GetHeaders => {
                varint_len(MAX_LOCATOR_IDS as u64) + MAX_LOCATOR_IDS as u64 * ID + ID
            }
            Self::Headers => varint_len(MAX_HEADERS as u64) + MAX_HEADERS as u64 * MAX_HEADER_LEN,
            Self::GetBlockData | Self::BlockNotFound => {
                varint_len(MAX_BLOCK_DATA_IDS as u64) + MAX_BLOCK_DATA_IDS as u64 * ID
            }
            Self::BlockData => MAX_HEADER_LEN + MAX_BLOCK_BODY_LEN,
            Self::GetWitness => ID + varint_len(MAX_TX_INDEX),
            Self::Witness => {
                ID + varint_len(MAX_TX_INDEX)
                    + varint_len(MAX_TXS_PER_BLOCK)
                    + MAX_TXS_PER_BLOCK * MAX_WITNESS_LEN
            }
            Self::CompactBlock => {
                MAX_HEADER_LEN
                    + MAX_COINBASE_LEN
                    + 1
                    + MAX_EPOCH_PROOFS_DECODE as u64 * MAX_EPOCH_PROOF_LEN
                    + 8
                    + varint_len(MAX_TXS_PER_BLOCK)
                    + MAX_TXS_PER_BLOCK * SHORT_ID_LEN as u64
            }
            Self::GetBlockTxs => {
                ID + varint_len(MAX_BLOCK_TXS as u64)
                    + MAX_BLOCK_TXS as u64 * varint_len(MAX_TX_INDEX)
            }
            Self::BlockTxs => {
                ID + varint_len(MAX_BLOCK_TXS as u64)
                    + MAX_BLOCK_TXS as u64 * (MAX_TX_LEN + MAX_WITNESS_LEN)
            }
            Self::InvTx => varint_len(MAX_INV_TX as u64) + MAX_INV_TX as u64 * 2 * ID,
            Self::GetTx => varint_len(MAX_GET_TX as u64) + MAX_GET_TX as u64 * ID,
            Self::Tx | Self::StemTx => MAX_TX_LEN + MAX_WITNESS_LEN,
            Self::InvEpochProof | Self::GetEpochProof => {
                varint_len(MAX_INV_EPOCH_PROOFS as u64)
                    + MAX_INV_EPOCH_PROOFS as u64 * (MAX_VARINT_LEN + ID)
            }
            Self::EpochProof => MAX_EPOCH_PROOF_LEN,
            Self::GetSnapshotManifest | Self::GetSnapshotChunk => {
                MAX_VARINT_LEN + varint_len(MAX_CHUNKS as u64 - 1)
            }
            Self::SnapshotManifest => SNAPSHOT_MANIFEST_MAX_BODY,
            Self::SnapshotChunk => SNAPSHOT_CHUNK_MAX_BODY,
            Self::GetChainProof => MAX_VARINT_LEN,
            Self::ChainProof => MAX_VARINT_LEN + 1 + MAX_EPOCH_PROOF_LEN,
            Self::GetStateFields => ID + varint_len(MAX_STATE_FIELDS as u64),
            Self::StateFields => {
                ID + varint_len(MAX_STATE_FIELDS as u64)
                    + MAX_STATE_FIELDS as u64 * SIGMA_BYTES as u64
            }
        };
        1 + body
    }

    /// True for the types whose structural maximum exceeds
    /// [`MAX_FRAME_LEN`]; they are bounded by the frame limit only (a block,
    /// witness set or transaction batch larger than that must be split or
    /// cannot be relayed in protocol version 1).
    pub const fn is_frame_bounded(self) -> bool {
        self.structural_max_len() > MAX_FRAME_LEN as u64
    }

    /// `true` for the data requests of 06 §6.8 that a node does not serve to a peer whose
    /// outgoing queue is over budget.
    pub const fn is_data_request(self) -> bool {
        matches!(
            self,
            Self::GetHeaders
                | Self::GetBlockData
                | Self::GetWitness
                | Self::GetBlockTxs
                | Self::GetTx
                | Self::GetEpochProof
                | Self::GetChainProof
                | Self::GetSnapshotManifest
                | Self::GetSnapshotChunk
                | Self::GetStateFields
        )
    }

    /// The per-peer token bucket `(burst, per second)` of a data request (06 §6.8, reference
    /// values). Tokens count messages, except for `GetBlockData`, `GetTx` and
    /// `GetEpochProof`, which count the requested ids.
    pub const fn request_rate(self) -> Option<(u32, u32)> {
        Some(match self {
            Self::GetHeaders => (32, 8),
            Self::GetBlockData => (1024, 256),
            Self::GetWitness => (256, 64),
            Self::GetBlockTxs => (64, 16),
            Self::GetTx => (4000, 1000),
            Self::GetEpochProof => (32, 4),
            Self::GetChainProof => (8, 1),
            Self::GetSnapshotManifest => (8, 2),
            Self::GetSnapshotChunk => (16, 4),
            Self::GetStateFields => (32, 8),
            _ => return None,
        })
    }

    /// Maximum payload length (type byte included) of a frame of this type:
    /// `min(structural_max_len, MAX_FRAME_LEN)`.
    pub const fn max_len(self) -> u32 {
        let s = self.structural_max_len();
        if s > MAX_FRAME_LEN as u64 {
            MAX_FRAME_LEN
        } else {
            #[allow(clippy::cast_possible_truncation)] // s <= MAX_FRAME_LEN
            {
                s as u32
            }
        }
    }
}

/// Frame-size policy of the message codec: one classification byte (the
/// message type), limit [`MessageType::max_len`]. Frames of unknown type
/// are limited to one byte (decoding then reports the unknown type).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MessageSizePolicy;

impl FrameSizePolicy for MessageSizePolicy {
    fn classify_len(&self) -> usize {
        1
    }

    fn max_len(&self, head: &[u8]) -> u32 {
        match head.first() {
            // An empty frame: decoding rejects it.
            None => 0,
            Some(&b) => MessageType::from_u8(b).map_or(1, MessageType::max_len),
        }
    }
}

/// Why a frame payload is not a valid message.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// The payload is empty.
    #[error("empty message frame")]
    Empty,
    /// The type byte is not a known message type.
    #[error("unknown message type {0:#04x}")]
    UnknownType(u8),
    /// The payload exceeds the maximum of its type.
    #[error("{ty:?} message of {len} bytes exceeds the maximum of {max} bytes")]
    TooLarge {
        /// Message type.
        ty: MessageType,
        /// Payload length.
        len: usize,
        /// Maximum for the type.
        max: u32,
    },
    /// The body is malformed.
    #[error("invalid {ty:?} message: {source}")]
    Body {
        /// Message type.
        ty: MessageType,
        /// What was wrong.
        source: wire::DecodeError,
    },
}

/// A peer address carried by `Peers`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PeerAddr {
    /// IPv4 address and port (kind 4).
    Ipv4 {
        /// Address.
        ip: Ipv4Addr,
        /// Port (non-zero).
        port: u16,
    },
    /// IPv6 address and port (kind 6); IPv4-mapped addresses are not allowed.
    Ipv6 {
        /// Address.
        ip: Ipv6Addr,
        /// Port (non-zero).
        port: u16,
    },
    /// Tor onion address (kind 0x10).
    Anon(AnonAddress),
}

impl PeerAddr {
    /// Appends the peer-address encoding of 06 §6.7 (also used by local state files).
    pub fn write_to(&self, w: &mut Writer) {
        self.write(w);
    }

    /// Reads one peer address in the encoding of 06 §6.7, with every check of `Peers`.
    pub fn read_from(r: &mut Reader<'_>) -> wire::Result<Self> {
        Self::read(r)
    }

    fn write(&self, w: &mut Writer) {
        match self {
            Self::Ipv4 { ip, port } => {
                w.u8(ADDR_IPV4);
                w.bytes(&ip.octets());
                w.bytes(&port.to_le_bytes());
            }
            Self::Ipv6 { ip, port } => {
                w.u8(ADDR_IPV6);
                w.bytes(&ip.octets());
                w.bytes(&port.to_le_bytes());
            }
            Self::Anon(a) => {
                let s = a.as_str();
                w.u8(ADDR_ONION);
                // `AnonAddress` guarantees 1..=255 bytes.
                w.u8(u8::try_from(s.len()).unwrap_or(u8::MAX));
                w.bytes(s.as_bytes());
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> wire::Result<Self> {
        let kind = r.u8()?;
        match kind {
            ADDR_IPV4 => {
                let ip = Ipv4Addr::from(r.array::<4>()?);
                let port = read_port(r)?;
                Ok(Self::Ipv4 { ip, port })
            }
            ADDR_IPV6 => {
                let ip = Ipv6Addr::from(r.array::<16>()?);
                if ip.to_ipv4_mapped().is_some() {
                    return Err(wire::DecodeError::Invalid("IPv4-mapped IPv6 peer address"));
                }
                let port = read_port(r)?;
                Ok(Self::Ipv6 { ip, port })
            }
            ADDR_ONION => {
                let len = usize::from(r.u8()?);
                let s = std::str::from_utf8(r.bytes(len)?)
                    .map_err(|_| wire::DecodeError::Invalid("onion address"))?;
                // `AnonAddress` accepts `.onion` hosts only (a former `.i2p` one is invalid,
                // D139).
                let a =
                    AnonAddress::new(s).map_err(|_| wire::DecodeError::Invalid("onion address"))?;
                Ok(Self::Anon(a))
            }
            _ => Err(wire::DecodeError::Invalid("peer address kind")),
        }
    }
}

fn read_port(r: &mut Reader<'_>) -> wire::Result<u16> {
    match u16::from_le_bytes(r.array()?) {
        0 => Err(wire::DecodeError::Invalid("peer port 0")),
        p => Ok(p),
    }
}

/// Transaction inventory entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TxInv {
    /// `txid`.
    pub txid: TxId,
    /// `wtxid`.
    pub wtxid: TxId,
}

/// Epoch proof inventory entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EpochProofInv {
    /// Epoch number.
    pub epoch: u64,
    /// `epoch_proof_id`.
    pub id: [u8; ID_BYTES],
}

/// A transaction together with its witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxWithWitness {
    /// The transaction.
    pub tx: Tx,
    /// Its witness.
    pub witness: Witness,
}

impl TxWithWitness {
    fn write(&self, w: &mut Writer) {
        w.bytes(&self.tx.encode());
        w.bytes(&self.witness.encode());
    }

    fn read(r: &mut Reader<'_>) -> wire::Result<Self> {
        Ok(Self {
            tx: Tx::read(r)?,
            witness: Witness::read(r)?,
        })
    }
}

/// Permanent block data: header and permanent body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockData {
    /// Header.
    pub header: Header,
    /// Permanent body (coinbase, transactions, epoch proofs).
    pub body: BlockBody,
}

/// A compact block announcement (spec 06 §6.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompactBlock {
    /// Header.
    pub header: Header,
    /// Coinbase.
    pub coinbase: Coinbase,
    /// Epoch proofs of the block.
    pub epoch_proofs: Vec<EpochProof>,
    /// Short-id salt, chosen by the sender.
    pub nonce: u64,
    /// `short_id(nonce, wtxid)` of every transaction, in block order.
    pub short_ids: Vec<ShortId>,
}

/// A P2P message (spec 06 §6.2, every message except `Hello`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Liveness probe with a nonce.
    Ping(u64),
    /// Reply to `Ping`, echoing its nonce.
    Pong(u64),
    /// Request peer addresses.
    GetPeers,
    /// Peer addresses (≤ [`MAX_PEERS`]).
    Peers(Vec<PeerAddr>),
    /// The sender's own public RPC endpoint (host and RPC port) and the fingerprint of the RPC
    /// key that serves it (`SHA-256` of its `SubjectPublicKeyInfo`, 06 §6.11; protocol version
    /// 2, 06 §6.8, D136, D162).
    RpcEndpoint(PeerAddr, [u8; 32]),
    /// Public RPC endpoints with their key fingerprints and their age in whole hours
    /// (≤ [`MAX_PUBLIC_NODES`] entries, ages ≤ [`MAX_PUBLIC_NODE_AGE`]; protocol version 2,
    /// 06 §6.8, D136, D162).
    PublicNodes(Vec<(PeerAddr, [u8; 32], u8)>),
    /// Header request: locator (≤ [`MAX_LOCATOR_IDS`] ids, newest first)
    /// and a stop id (all zero = none).
    GetHeaders {
        /// Locator block ids.
        locator: Vec<BlockId>,
        /// Last block wanted (all zero = as many as allowed).
        stop: BlockId,
    },
    /// Headers in chain order (≤ [`MAX_HEADERS`]).
    Headers(Vec<Header>),
    /// Request permanent block data (≤ [`MAX_BLOCK_DATA_IDS`] ids).
    GetBlockData(Vec<BlockId>),
    /// Permanent data of one block.
    BlockData(Box<BlockData>),
    /// The requested blocks (of one `GetBlockData`, in request order) whose permanent body the
    /// sender does not hold (1 ≤ n ≤ [`MAX_BLOCK_DATA_IDS`], 06 §6.7, D116).
    BlockNotFound(Vec<BlockId>),
    /// Request the witnesses of a block, starting at transaction index `start`.
    GetWitness {
        /// Block id.
        block_id: BlockId,
        /// Index of the first wanted witness.
        start: u32,
    },
    /// Witnesses `start .. start + witnesses.len()` of a block.
    Witness {
        /// Block id.
        block_id: BlockId,
        /// Index of the first witness.
        start: u32,
        /// Consecutive witnesses in transaction order.
        witnesses: Vec<Witness>,
    },
    /// Transaction inventory (≤ [`MAX_INV_TX`]).
    InvTx(Vec<TxInv>),
    /// Request transactions by wtxid (≤ [`MAX_GET_TX`]).
    GetTx(Vec<TxId>),
    /// A transaction with its witness (fluff phase / reply to `GetTx`).
    Tx(Box<TxWithWitness>),
    /// A transaction with its witness in the Dandelion++ stem phase.
    StemTx(Box<TxWithWitness>),
    /// Epoch proof inventory (≤ [`MAX_INV_EPOCH_PROOFS`]).
    InvEpochProof(Vec<EpochProofInv>),
    /// Request epoch proofs (≤ [`MAX_INV_EPOCH_PROOFS`]).
    GetEpochProof(Vec<EpochProofInv>),
    /// An epoch proof not yet in a block.
    EpochProof(EpochProof),
    /// Compact block announcement.
    CompactBlock(Box<CompactBlock>),
    /// Request transactions of a compact block by index (strictly
    /// increasing, ≤ [`MAX_BLOCK_TXS`]).
    GetBlockTxs {
        /// Block id.
        block_id: BlockId,
        /// Transaction indexes.
        indexes: Vec<u32>,
    },
    /// Transactions (with witnesses) of a block, for a prefix of the
    /// indexes of a `GetBlockTxs`, in that order.
    BlockTxs {
        /// Block id.
        block_id: BlockId,
        /// Transactions.
        txs: Vec<TxWithWitness>,
    },
    /// Request the manifest page of the snapshot at `last(epoch)` whose chunk roots start at
    /// `start` (`< 2^24`; the state part comes with `start = 0`).
    GetSnapshotManifest {
        /// Claimed epoch.
        epoch: u64,
        /// First chunk root wanted.
        start: u32,
    },
    /// A snapshot manifest page (or the unavailable reply).
    SnapshotManifest(Box<SnapshotManifest>),
    /// Request nullifier chunk `index` (`< 2^24`) of the snapshot at `last(epoch)`.
    GetSnapshotChunk {
        /// Claimed epoch.
        epoch: u64,
        /// Chunk index.
        index: u32,
    },
    /// A nullifier chunk (no leaves if unavailable).
    SnapshotChunk(SnapshotChunk),
    /// Request the epoch proof of a claimed epoch on the server's main chain.
    GetChainProof(u64),
    /// The epoch proof of `epoch` (`None` if unavailable); its own `epoch` field equals
    /// `epoch`.
    ChainProof {
        /// Requested epoch.
        epoch: u64,
        /// The epoch proof.
        proof: Option<EpochProof>,
    },
    /// Request the state vectors `σ_h` of `n` (≤ [`MAX_STATE_FIELDS`]) consecutive blocks from
    /// `block_id` on along the server's main chain.
    GetStateFields {
        /// First block.
        block_id: BlockId,
        /// Number of blocks.
        n: u16,
    },
    /// State vectors of consecutive blocks from `block_id` on (≤ [`MAX_STATE_FIELDS`]; none if
    /// unavailable).
    StateFields {
        /// First block.
        block_id: BlockId,
        /// `σ_h` of each block.
        sigmas: Vec<Sigma>,
    },
}

impl Message {
    /// The type of this message.
    pub fn message_type(&self) -> MessageType {
        match self {
            Self::Ping(_) => MessageType::Ping,
            Self::Pong(_) => MessageType::Pong,
            Self::GetPeers => MessageType::GetPeers,
            Self::Peers(_) => MessageType::Peers,
            Self::RpcEndpoint(..) => MessageType::RpcEndpoint,
            Self::PublicNodes(_) => MessageType::PublicNodes,
            Self::GetHeaders { .. } => MessageType::GetHeaders,
            Self::Headers(_) => MessageType::Headers,
            Self::GetBlockData(_) => MessageType::GetBlockData,
            Self::BlockData(_) => MessageType::BlockData,
            Self::BlockNotFound(_) => MessageType::BlockNotFound,
            Self::GetWitness { .. } => MessageType::GetWitness,
            Self::Witness { .. } => MessageType::Witness,
            Self::InvTx(_) => MessageType::InvTx,
            Self::GetTx(_) => MessageType::GetTx,
            Self::Tx(_) => MessageType::Tx,
            Self::StemTx(_) => MessageType::StemTx,
            Self::InvEpochProof(_) => MessageType::InvEpochProof,
            Self::GetEpochProof(_) => MessageType::GetEpochProof,
            Self::EpochProof(_) => MessageType::EpochProof,
            Self::CompactBlock(_) => MessageType::CompactBlock,
            Self::GetBlockTxs { .. } => MessageType::GetBlockTxs,
            Self::BlockTxs { .. } => MessageType::BlockTxs,
            Self::GetSnapshotManifest { .. } => MessageType::GetSnapshotManifest,
            Self::SnapshotManifest(_) => MessageType::SnapshotManifest,
            Self::GetSnapshotChunk { .. } => MessageType::GetSnapshotChunk,
            Self::SnapshotChunk(_) => MessageType::SnapshotChunk,
            Self::GetChainProof(_) => MessageType::GetChainProof,
            Self::ChainProof { .. } => MessageType::ChainProof,
            Self::GetStateFields { .. } => MessageType::GetStateFields,
            Self::StateFields { .. } => MessageType::StateFields,
        }
    }

    /// Canonical frame payload: `type ‖ body`.
    ///
    /// The encoder does not check bounds: a message that violates a count
    /// bound or the size limit of its type encodes to a payload that
    /// [`Message::decode`] (and therefore the peer) rejects.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.message_type().as_u8());
        match self {
            Self::Ping(n) | Self::Pong(n) => w.u64_le(*n),
            Self::GetPeers => {}
            Self::Peers(addrs) => {
                w.varint(addrs.len() as u64);
                for a in addrs {
                    a.write(&mut w);
                }
            }
            Self::RpcEndpoint(a, fp) => {
                a.write(&mut w);
                w.bytes(fp);
            }
            Self::PublicNodes(list) => {
                w.varint(list.len() as u64);
                for (a, fp, age) in list {
                    a.write(&mut w);
                    w.bytes(fp);
                    w.u8(*age);
                }
            }
            Self::GetHeaders { locator, stop } => {
                write_ids(&mut w, locator);
                w.bytes(stop);
            }
            Self::Headers(headers) => {
                w.varint(headers.len() as u64);
                for h in headers {
                    w.bytes(&h.encode());
                }
            }
            Self::GetBlockData(ids) | Self::GetTx(ids) | Self::BlockNotFound(ids) => {
                write_ids(&mut w, ids);
            }
            Self::BlockData(b) => {
                w.bytes(&b.header.encode());
                w.bytes(&b.body.encode());
            }
            Self::GetWitness { block_id, start } => {
                w.bytes(block_id);
                w.varint(u64::from(*start));
            }
            Self::Witness {
                block_id,
                start,
                witnesses,
            } => {
                w.bytes(block_id);
                w.varint(u64::from(*start));
                w.varint(witnesses.len() as u64);
                for x in witnesses {
                    w.bytes(&x.encode());
                }
            }
            Self::InvTx(inv) => {
                w.varint(inv.len() as u64);
                for i in inv {
                    w.bytes(&i.txid);
                    w.bytes(&i.wtxid);
                }
            }
            Self::Tx(t) | Self::StemTx(t) => t.write(&mut w),
            Self::InvEpochProof(inv) | Self::GetEpochProof(inv) => {
                w.varint(inv.len() as u64);
                for i in inv {
                    w.varint(i.epoch);
                    w.bytes(&i.id);
                }
            }
            Self::EpochProof(e) => w.bytes(&e.encode()),
            Self::CompactBlock(c) => {
                w.bytes(&c.header.encode());
                w.bytes(&c.coinbase.encode());
                w.u8(u8::try_from(c.epoch_proofs.len()).unwrap_or(u8::MAX));
                for e in &c.epoch_proofs {
                    w.bytes(&e.encode());
                }
                w.u64_le(c.nonce);
                w.varint(c.short_ids.len() as u64);
                for s in &c.short_ids {
                    w.bytes(s);
                }
            }
            Self::GetBlockTxs { block_id, indexes } => {
                w.bytes(block_id);
                w.varint(indexes.len() as u64);
                for &i in indexes {
                    w.varint(u64::from(i));
                }
            }
            Self::BlockTxs { block_id, txs } => {
                w.bytes(block_id);
                w.varint(txs.len() as u64);
                for t in txs {
                    t.write(&mut w);
                }
            }
            Self::GetSnapshotManifest { epoch, start } => {
                w.varint(*epoch);
                w.varint(u64::from(*start));
            }
            Self::SnapshotManifest(m) => m.write(&mut w),
            Self::GetSnapshotChunk { epoch, index } => {
                w.varint(*epoch);
                w.varint(u64::from(*index));
            }
            Self::SnapshotChunk(c) => c.write(&mut w),
            Self::GetChainProof(epoch) => w.varint(*epoch),
            Self::ChainProof { epoch, proof } => {
                w.varint(*epoch);
                match proof {
                    Some(p) => {
                        w.u8(1);
                        w.bytes(&p.encode());
                    }
                    None => w.u8(0),
                }
            }
            Self::GetStateFields { block_id, n } => {
                w.bytes(block_id);
                w.varint(u64::from(*n));
            }
            Self::StateFields { block_id, sigmas } => {
                w.bytes(block_id);
                w.varint(sigmas.len() as u64);
                for s in sigmas {
                    w.bytes(s.as_bytes());
                }
            }
        }
        w.into_bytes()
    }

    /// Decodes a frame payload. Accepts exactly the canonical encodings of
    /// valid messages: empty payloads, unknown types, payloads above the
    /// type's maximum, over-bound counts, non-canonical embedded values and
    /// trailing bytes are errors.
    pub fn decode(payload: &[u8]) -> Result<Self, DecodeError> {
        let (&tag, body) = payload.split_first().ok_or(DecodeError::Empty)?;
        let ty = MessageType::from_u8(tag).ok_or(DecodeError::UnknownType(tag))?;
        let max = ty.max_len();
        if u64::try_from(payload.len()).unwrap_or(u64::MAX) > u64::from(max) {
            return Err(DecodeError::TooLarge {
                ty,
                len: payload.len(),
                max,
            });
        }
        let mut r = Reader::new(body);
        let msg = Self::read_body(ty, &mut r)
            .and_then(|m| r.finish().map(|()| m))
            .map_err(|source| DecodeError::Body { ty, source })?;
        Ok(msg)
    }

    fn read_body(ty: MessageType, r: &mut Reader<'_>) -> wire::Result<Self> {
        Ok(match ty {
            MessageType::Ping => Self::Ping(r.u64_le()?),
            MessageType::Pong => Self::Pong(r.u64_le()?),
            MessageType::GetPeers => Self::GetPeers,
            MessageType::Peers => {
                let n = read_count(r, "peer addresses", MAX_PEERS, 7)?;
                let mut v = Vec::with_capacity(n.min(PREALLOC));
                for _ in 0..n {
                    v.push(PeerAddr::read(r)?);
                }
                Self::Peers(v)
            }
            MessageType::RpcEndpoint => {
                let a = PeerAddr::read(r)?;
                Self::RpcEndpoint(a, r.array()?)
            }
            MessageType::PublicNodes => {
                let n = read_count(r, "public nodes", MAX_PUBLIC_NODES, 40)?;
                let mut v = Vec::with_capacity(n.min(PREALLOC));
                for _ in 0..n {
                    let a = PeerAddr::read(r)?;
                    let fp = r.array()?;
                    let age = r.u8()?;
                    if age > MAX_PUBLIC_NODE_AGE {
                        return Err(wire::DecodeError::Invalid("public node age above 23 hours"));
                    }
                    v.push((a, fp, age));
                }
                Self::PublicNodes(v)
            }
            MessageType::GetHeaders => {
                let locator = read_ids(r, "locator ids", MAX_LOCATOR_IDS)?;
                let stop = r.array()?;
                Self::GetHeaders { locator, stop }
            }
            MessageType::Headers => {
                let n = read_count(r, "headers", MAX_HEADERS, MIN_HEADER_LEN)?;
                let mut v = Vec::with_capacity(n.min(PREALLOC));
                for _ in 0..n {
                    v.push(Header::read(r)?);
                }
                Self::Headers(v)
            }
            MessageType::GetBlockData => {
                Self::GetBlockData(read_ids(r, "block ids", MAX_BLOCK_DATA_IDS)?)
            }
            MessageType::BlockNotFound => {
                let ids = read_ids(r, "block ids", MAX_BLOCK_DATA_IDS)?;
                if ids.is_empty() {
                    return Err(wire::DecodeError::Invalid("empty BlockNotFound"));
                }
                Self::BlockNotFound(ids)
            }
            MessageType::BlockData => {
                let header = Header::read(r)?;
                let body = BlockBody::decode(r.bytes(r.remaining())?)?;
                Self::BlockData(Box::new(BlockData { header, body }))
            }
            MessageType::GetWitness => {
                let block_id = r.array()?;
                let start = read_index(r, "witness start")?;
                Self::GetWitness { block_id, start }
            }
            MessageType::Witness => {
                let block_id = r.array()?;
                let start = read_index(r, "witness start")?;
                let max = MAX_TXS_PER_BLOCK - u64::from(start);
                let n = read_count(
                    r,
                    "witnesses",
                    usize::try_from(max).unwrap_or(usize::MAX),
                    MIN_WITNESS_LEN,
                )?;
                let mut witnesses = Vec::with_capacity(n.min(PREALLOC));
                for _ in 0..n {
                    witnesses.push(Witness::read(r)?);
                }
                Self::Witness {
                    block_id,
                    start,
                    witnesses,
                }
            }
            MessageType::InvTx => {
                let n = read_count(r, "tx inventory", MAX_INV_TX, 2 * ID_BYTES)?;
                let mut v = Vec::with_capacity(n);
                for _ in 0..n {
                    v.push(TxInv {
                        txid: r.array()?,
                        wtxid: r.array()?,
                    });
                }
                Self::InvTx(v)
            }
            MessageType::GetTx => Self::GetTx(read_ids(r, "wtxids", MAX_GET_TX)?),
            MessageType::Tx => Self::Tx(Box::new(TxWithWitness::read(r)?)),
            MessageType::StemTx => Self::StemTx(Box::new(TxWithWitness::read(r)?)),
            MessageType::InvEpochProof => Self::InvEpochProof(read_epoch_inv(r)?),
            MessageType::GetEpochProof => Self::GetEpochProof(read_epoch_inv(r)?),
            MessageType::EpochProof => Self::EpochProof(EpochProof::read(r)?),
            MessageType::CompactBlock => {
                let header = Header::read(r)?;
                let coinbase = Coinbase::read(r)?;
                let n_ep = r.u8()?;
                if n_ep > MAX_EPOCH_PROOFS_DECODE {
                    return Err(wire::DecodeError::TooLarge {
                        what: "epoch proofs",
                        got: u64::from(n_ep),
                        max: u64::from(MAX_EPOCH_PROOFS_DECODE),
                    });
                }
                let mut epoch_proofs = Vec::with_capacity(usize::from(n_ep));
                for _ in 0..n_ep {
                    epoch_proofs.push(EpochProof::read(r)?);
                }
                let nonce = r.u64_le()?;
                let n = read_count(
                    r,
                    "short ids",
                    usize::try_from(MAX_TXS_PER_BLOCK).unwrap_or(usize::MAX),
                    SHORT_ID_LEN,
                )?;
                let mut short_ids = Vec::with_capacity(n);
                for _ in 0..n {
                    short_ids.push(r.array()?);
                }
                Self::CompactBlock(Box::new(CompactBlock {
                    header,
                    coinbase,
                    epoch_proofs,
                    nonce,
                    short_ids,
                }))
            }
            MessageType::GetBlockTxs => {
                let block_id = r.array()?;
                let n = read_count(r, "tx indexes", MAX_BLOCK_TXS, 1)?;
                let mut indexes: Vec<u32> = Vec::with_capacity(n);
                for _ in 0..n {
                    let i = read_index(r, "tx index")?;
                    if indexes.last().is_some_and(|&prev| i <= prev) {
                        return Err(wire::DecodeError::Invalid(
                            "tx indexes not strictly increasing",
                        ));
                    }
                    indexes.push(i);
                }
                Self::GetBlockTxs { block_id, indexes }
            }
            MessageType::BlockTxs => {
                let block_id = r.array()?;
                let n = read_count(
                    r,
                    "block transactions",
                    MAX_BLOCK_TXS,
                    MIN_TX_LEN + MIN_WITNESS_LEN,
                )?;
                let mut txs = Vec::with_capacity(n.min(PREALLOC));
                for _ in 0..n {
                    txs.push(TxWithWitness::read(r)?);
                }
                Self::BlockTxs { block_id, txs }
            }
            MessageType::GetSnapshotManifest => Self::GetSnapshotManifest {
                epoch: r.varint()?,
                start: read_chunk_index(r, "manifest start")?,
            },
            MessageType::SnapshotManifest => {
                Self::SnapshotManifest(Box::new(SnapshotManifest::read(r)?))
            }
            MessageType::GetSnapshotChunk => Self::GetSnapshotChunk {
                epoch: r.varint()?,
                index: read_chunk_index(r, "chunk index")?,
            },
            MessageType::SnapshotChunk => Self::SnapshotChunk(SnapshotChunk::read(r)?),
            MessageType::GetChainProof => Self::GetChainProof(r.varint()?),
            MessageType::ChainProof => {
                let epoch = r.varint()?;
                let n = r.u8()?;
                if n > 1 {
                    return Err(wire::DecodeError::TooLarge {
                        what: "chain proofs",
                        got: u64::from(n),
                        max: 1,
                    });
                }
                let proof = if n == 1 {
                    // The epoch proof is the rest of the payload and must be exactly one.
                    let p = EpochProof::read(r)?;
                    if p.epoch != epoch {
                        return Err(wire::DecodeError::Invalid("chain proof of another epoch"));
                    }
                    Some(p)
                } else {
                    None
                };
                Self::ChainProof { epoch, proof }
            }
            MessageType::GetStateFields => {
                let block_id = r.array()?;
                let n = r.varint_max("state fields", MAX_STATE_FIELDS as u64)?;
                let n = u16::try_from(n).map_err(|_| wire::DecodeError::Invalid("state fields"))?;
                Self::GetStateFields { block_id, n }
            }
            MessageType::StateFields => {
                let block_id = r.array()?;
                let n = read_count(r, "state fields", MAX_STATE_FIELDS, SIGMA_BYTES)?;
                let mut sigmas = Vec::with_capacity(n);
                for _ in 0..n {
                    sigmas.push(Sigma::read(r)?);
                }
                Self::StateFields { block_id, sigmas }
            }
        })
    }
}

/// Smallest encoded `Header` (one-byte varints).
const MIN_HEADER_LEN: usize = kd_core::types::MIN_HEADER_BYTES;
/// Smallest encoded `Tx` (2→2, no options).
const MIN_TX_LEN: usize = 3 + 2 * DIGEST_BYTES + 2 * (WIDE_BYTES + 16);
/// Smallest encoded `Witness` (one empty proof).
const MIN_WITNESS_LEN: usize = 3;

/// Reads a list count bounded by `max`, and rejects counts whose items
/// (each at least `min_item` bytes) cannot fit in the remaining input, so
/// that nothing is allocated for absent data.
pub(crate) fn read_count(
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

/// Reads a transaction index (`< MAX_TXS_PER_BLOCK`).
fn read_index(r: &mut Reader<'_>, what: &'static str) -> wire::Result<u32> {
    let i = r.varint_max(what, MAX_TX_INDEX)?;
    u32::try_from(i).map_err(|_| wire::DecodeError::Invalid(what))
}

fn write_ids(w: &mut Writer, ids: &[[u8; ID_BYTES]]) {
    w.varint(ids.len() as u64);
    for id in ids {
        w.bytes(id);
    }
}

fn read_ids(
    r: &mut Reader<'_>,
    what: &'static str,
    max: usize,
) -> wire::Result<Vec<[u8; ID_BYTES]>> {
    let n = read_count(r, what, max, ID_BYTES)?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(r.array()?);
    }
    Ok(v)
}

fn read_epoch_inv(r: &mut Reader<'_>) -> wire::Result<Vec<EpochProofInv>> {
    let n = read_count(
        r,
        "epoch proof inventory",
        MAX_INV_EPOCH_PROOFS,
        1 + ID_BYTES,
    )?;
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        v.push(EpochProofInv {
            epoch: r.varint()?,
            id: r.array()?,
        });
    }
    Ok(v)
}
