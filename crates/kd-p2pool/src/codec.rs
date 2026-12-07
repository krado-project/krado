//! Pool overlay messages (spec 06 §6.12.7): `type: u8 ‖ body`, canonical, bounded, every count
//! checked before allocation, no trailing bytes. Types `0x01–0x04` reuse the main-network
//! bodies (06 §6.7) through [`kd_p2p::Message`]; every other main-network or aggregator type
//! is invalid on a pool connection.

use kd_core::types::{Tx, Witness};
use kd_core::wire::{self, Reader, Writer};
use kd_p2p::framing::{FrameSizePolicy, MAX_FRAME_LEN};
use kd_p2p::message::{Message as BaseMessage, MessageType as BaseType, PeerAddr};

use crate::share::{Id, MAX_SHARE_BYTES, MAX_SHARE_TXIDS, Share};

/// Most ids of `GetShares` / `NotFound`.
pub const MAX_GET_SHARES: usize = 16;
/// Most ids of a `ShareChain` (and `max` of `GetShareChain`).
pub const MAX_CHAIN_IDS: usize = 512;
/// Most transactions of `GetShareTxs` / `ShareTxs`.
pub const MAX_SHARE_TXS: usize = 64;

/// Pool message types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PoolType {
    /// `Ping`.
    Ping = 0x01,
    /// `Pong`.
    Pong = 0x02,
    /// `GetPeers`.
    GetPeers = 0x03,
    /// `Peers`.
    Peers = 0x04,
    /// `PoolTip`.
    PoolTip = 0x70,
    /// `Share`.
    Share = 0x71,
    /// `GetShares`.
    GetShares = 0x72,
    /// `GetShareChain`.
    GetShareChain = 0x73,
    /// `ShareChain`.
    ShareChain = 0x74,
    /// `GetShareTxs`.
    GetShareTxs = 0x75,
    /// `ShareTxs`.
    ShareTxs = 0x76,
    /// `NotFound`.
    NotFound = 0x77,
}

impl PoolType {
    /// Every type.
    pub const ALL: [Self; 12] = [
        Self::Ping,
        Self::Pong,
        Self::GetPeers,
        Self::Peers,
        Self::PoolTip,
        Self::Share,
        Self::GetShares,
        Self::GetShareChain,
        Self::ShareChain,
        Self::GetShareTxs,
        Self::ShareTxs,
        Self::NotFound,
    ];

    /// The type of a type byte.
    pub const fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0x01 => Self::Ping,
            0x02 => Self::Pong,
            0x03 => Self::GetPeers,
            0x04 => Self::Peers,
            0x70 => Self::PoolTip,
            0x71 => Self::Share,
            0x72 => Self::GetShares,
            0x73 => Self::GetShareChain,
            0x74 => Self::ShareChain,
            0x75 => Self::GetShareTxs,
            0x76 => Self::ShareTxs,
            0x77 => Self::NotFound,
            _ => return None,
        })
    }

    /// The type byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Largest payload of this type (type byte included).
    pub const fn max_len(self) -> u32 {
        const ID: u64 = kd_core::field::ID_BYTES as u64;
        let body: u64 = match self {
            Self::Ping => return BaseType::Ping.max_len(),
            Self::Pong => return BaseType::Pong.max_len(),
            Self::GetPeers => return BaseType::GetPeers.max_len(),
            Self::Peers => return BaseType::Peers.max_len(),
            Self::PoolTip => ID + 10 + 19,
            Self::Share => 1 + MAX_SHARE_BYTES as u64,
            Self::GetShares | Self::NotFound => 1 + MAX_GET_SHARES as u64 * ID,
            Self::GetShareChain => ID + 2,
            Self::ShareChain => 2 + MAX_CHAIN_IDS as u64 * ID,
            Self::GetShareTxs => ID + 1 + MAX_SHARE_TXS as u64 * 2,
            Self::ShareTxs => return MAX_FRAME_LEN,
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

/// Frame-size policy of the pool codec (one classification byte).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PoolSizePolicy;

impl FrameSizePolicy for PoolSizePolicy {
    fn classify_len(&self) -> usize {
        1
    }

    fn max_len(&self, head: &[u8]) -> u32 {
        match head.first() {
            None => 0,
            Some(&b) => PoolType::from_u8(b).map_or(1, PoolType::max_len),
        }
    }
}

/// A pool message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolMessage {
    /// `Ping`.
    Ping(u64),
    /// `Pong`.
    Pong(u64),
    /// `GetPeers`.
    GetPeers,
    /// `Peers` (pool endpoints only).
    Peers(Vec<PeerAddr>),
    /// `PoolTip`.
    PoolTip {
        /// Tip share id.
        tip: Id,
        /// Its height.
        side_height: u64,
        /// Its cumulative difficulty.
        cum_difficulty: u128,
    },
    /// `Share`.
    Share {
        /// The coinbase is pruned (miner outputs omitted).
        pruned: bool,
        /// The share.
        share: Box<Share>,
    },
    /// `GetShares`.
    GetShares(Vec<Id>),
    /// `GetShareChain`.
    GetShareChain {
        /// First id of the reply.
        from: Id,
        /// Most ids wanted.
        max: u16,
    },
    /// `ShareChain`.
    ShareChain(Vec<Id>),
    /// `GetShareTxs`.
    GetShareTxs {
        /// Share.
        share: Id,
        /// Transaction indexes (strictly increasing).
        indexes: Vec<u32>,
    },
    /// `ShareTxs`.
    ShareTxs {
        /// Share.
        share: Id,
        /// `(index, tx, witness)`.
        txs: Vec<(u32, Tx, Witness)>,
    },
    /// `NotFound`.
    NotFound(Vec<Id>),
}

/// Decoding errors.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// Empty payload.
    #[error("empty payload")]
    Empty,
    /// Unknown or foreign type byte.
    #[error("unknown message type {0:#04x}")]
    UnknownType(u8),
    /// Longer than the type's bound.
    #[error("{0:?} too large")]
    TooLarge(PoolType),
    /// Malformed body.
    #[error("{ty:?}: {source}")]
    Body {
        /// Type.
        ty: PoolType,
        /// Cause.
        source: wire::DecodeError,
    },
}

fn read_count(
    r: &mut Reader<'_>,
    what: &'static str,
    min: usize,
    max: usize,
) -> wire::Result<usize> {
    let n = r.varint_max(what, max as u64)?;
    let n = usize::try_from(n).map_err(|_| wire::DecodeError::Invalid(what))?;
    if n < min {
        return Err(wire::DecodeError::Invalid(what));
    }
    Ok(n)
}

fn read_ids(
    r: &mut Reader<'_>,
    what: &'static str,
    min: usize,
    max: usize,
) -> wire::Result<Vec<Id>> {
    let n = read_count(r, what, min, max)?;
    if r.remaining() < n * kd_core::field::ID_BYTES {
        return Err(wire::DecodeError::Eof);
    }
    (0..n).map(|_| r.array()).collect()
}

fn write_ids(w: &mut Writer, ids: &[Id]) {
    w.varint(ids.len() as u64);
    for i in ids {
        w.bytes(i);
    }
}

impl PoolMessage {
    /// The message type.
    pub fn message_type(&self) -> PoolType {
        match self {
            Self::Ping(_) => PoolType::Ping,
            Self::Pong(_) => PoolType::Pong,
            Self::GetPeers => PoolType::GetPeers,
            Self::Peers(_) => PoolType::Peers,
            Self::PoolTip { .. } => PoolType::PoolTip,
            Self::Share { .. } => PoolType::Share,
            Self::GetShares(_) => PoolType::GetShares,
            Self::GetShareChain { .. } => PoolType::GetShareChain,
            Self::ShareChain(_) => PoolType::ShareChain,
            Self::GetShareTxs { .. } => PoolType::GetShareTxs,
            Self::ShareTxs { .. } => PoolType::ShareTxs,
            Self::NotFound(_) => PoolType::NotFound,
        }
    }

    /// Canonical encoding (type byte included).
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
            Self::PoolTip {
                tip,
                side_height,
                cum_difficulty,
            } => {
                w.bytes(tip);
                w.varint(*side_height);
                w.varint_u128(*cum_difficulty);
            }
            Self::Share { pruned, share } => {
                w.u8(u8::from(*pruned));
                w.bytes(&share.encode());
            }
            Self::GetShares(ids) | Self::ShareChain(ids) | Self::NotFound(ids) => {
                write_ids(&mut w, ids);
            }
            Self::GetShareChain { from, max } => {
                w.bytes(from);
                w.bytes(&max.to_le_bytes());
            }
            Self::GetShareTxs { share, indexes } => {
                w.bytes(share);
                w.varint(indexes.len() as u64);
                for i in indexes {
                    w.varint(u64::from(*i));
                }
            }
            Self::ShareTxs { share, txs } => {
                w.bytes(share);
                w.varint(txs.len() as u64);
                for (i, tx, wit) in txs {
                    w.varint(u64::from(*i));
                    w.bytes(&tx.encode());
                    w.bytes(&wit.encode());
                }
            }
        }
        w.into_bytes()
    }

    /// Decodes a frame payload (exactly the canonical encodings of valid messages).
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let (&tag, body) = payload.split_first().ok_or(CodecError::Empty)?;
        let ty = PoolType::from_u8(tag).ok_or(CodecError::UnknownType(tag))?;
        if u64::try_from(payload.len()).unwrap_or(u64::MAX) > u64::from(ty.max_len()) {
            return Err(CodecError::TooLarge(ty));
        }
        if matches!(
            ty,
            PoolType::Ping | PoolType::Pong | PoolType::GetPeers | PoolType::Peers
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
        Self::read_body(ty, &mut r)
            .and_then(|m| r.finish().map(|()| m))
            .map_err(|source| CodecError::Body { ty, source })
    }

    fn read_body(ty: PoolType, r: &mut Reader<'_>) -> wire::Result<Self> {
        Ok(match ty {
            PoolType::Ping | PoolType::Pong | PoolType::GetPeers | PoolType::Peers => {
                return Err(wire::DecodeError::Invalid("base message"));
            }
            PoolType::PoolTip => Self::PoolTip {
                tip: r.array()?,
                side_height: r.varint()?,
                cum_difficulty: r.varint_u128()?,
            },
            PoolType::Share => {
                let flags = r.u8()?;
                if flags > 1 {
                    return Err(wire::DecodeError::Invalid("share flags"));
                }
                if r.remaining() > MAX_SHARE_BYTES {
                    return Err(wire::DecodeError::TooLarge {
                        what: "share",
                        got: r.remaining() as u64,
                        max: MAX_SHARE_BYTES as u64,
                    });
                }
                Self::Share {
                    pruned: flags == 1,
                    share: Box::new(Share::read(r)?),
                }
            }
            PoolType::GetShares => Self::GetShares(read_ids(r, "ids", 1, MAX_GET_SHARES)?),
            PoolType::NotFound => Self::NotFound(read_ids(r, "ids", 1, MAX_GET_SHARES)?),
            PoolType::ShareChain => Self::ShareChain(read_ids(r, "ids", 0, MAX_CHAIN_IDS)?),
            PoolType::GetShareChain => {
                let from = r.array()?;
                let max = u16::from_le_bytes(r.array()?);
                if max == 0 || usize::from(max) > MAX_CHAIN_IDS {
                    return Err(wire::DecodeError::Invalid("max"));
                }
                Self::GetShareChain { from, max }
            }
            PoolType::GetShareTxs => {
                let share = r.array()?;
                let n = read_count(r, "indexes", 1, MAX_SHARE_TXS)?;
                let mut indexes: Vec<u32> = Vec::with_capacity(n);
                for _ in 0..n {
                    let i = r.varint_max("index", MAX_SHARE_TXIDS as u64 - 1)?;
                    let i = u32::try_from(i).map_err(|_| wire::DecodeError::Invalid("index"))?;
                    if indexes.last().is_some_and(|l| *l >= i) {
                        return Err(wire::DecodeError::Invalid("indexes not increasing"));
                    }
                    indexes.push(i);
                }
                Self::GetShareTxs { share, indexes }
            }
            PoolType::ShareTxs => {
                let share = r.array()?;
                let n = read_count(r, "transactions", 0, MAX_SHARE_TXS)?;
                let mut txs = Vec::with_capacity(n);
                for _ in 0..n {
                    let i = r.varint_max("index", MAX_SHARE_TXIDS as u64 - 1)?;
                    let i = u32::try_from(i).map_err(|_| wire::DecodeError::Invalid("index"))?;
                    let tx = Tx::read(r)?;
                    let wit = Witness::read(r)?;
                    txs.push((i, tx, wit));
                }
                Self::ShareTxs { share, txs }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let msgs = vec![
            PoolMessage::Ping(5),
            PoolMessage::Pong(6),
            PoolMessage::GetPeers,
            PoolMessage::Peers(vec![PeerAddr::Ipv4 {
                ip: std::net::Ipv4Addr::new(127, 0, 0, 1),
                port: 7,
            }]),
            PoolMessage::PoolTip {
                tip: [1; 48],
                side_height: 99,
                cum_difficulty: u128::MAX,
            },
            PoolMessage::GetShares(vec![[2; 48]; 16]),
            PoolMessage::NotFound(vec![[3; 48]]),
            PoolMessage::ShareChain(vec![]),
            PoolMessage::ShareChain(vec![[4; 48]; 512]),
            PoolMessage::GetShareChain {
                from: [5; 48],
                max: 512,
            },
            PoolMessage::GetShareTxs {
                share: [6; 48],
                indexes: vec![0, 3, 6143],
            },
            PoolMessage::ShareTxs {
                share: [6; 48],
                txs: vec![],
            },
        ];
        for m in msgs {
            let b = m.encode();
            assert!(b.len() <= PoolType::from_u8(b[0]).map_or(0, PoolType::max_len) as usize);
            assert_eq!(PoolMessage::decode(&b), Ok(m.clone()), "{m:?}");
            let mut long = b.clone();
            long.push(0);
            assert!(
                PoolMessage::decode(&long).is_err(),
                "{m:?} with a trailing byte"
            );
        }
    }

    #[test]
    fn bounds_are_enforced() {
        let bad = [
            PoolMessage::GetShares(vec![]),
            PoolMessage::GetShares(vec![[0; 48]; 17]),
            PoolMessage::NotFound(vec![]),
            PoolMessage::ShareChain(vec![[0; 48]; 513]),
            PoolMessage::GetShareChain {
                from: [0; 48],
                max: 0,
            },
            PoolMessage::GetShareChain {
                from: [0; 48],
                max: 513,
            },
            PoolMessage::GetShareTxs {
                share: [0; 48],
                indexes: vec![],
            },
            PoolMessage::GetShareTxs {
                share: [0; 48],
                indexes: vec![2, 1],
            },
            PoolMessage::GetShareTxs {
                share: [0; 48],
                indexes: vec![6144],
            },
        ];
        for m in bad {
            assert!(PoolMessage::decode(&m.encode()).is_err(), "{m:?}");
        }
        // Foreign types: main network (Headers) and aggregator (AggStatus).
        assert_eq!(
            PoolMessage::decode(&[0x11, 0]),
            Err(CodecError::UnknownType(0x11))
        );
        assert_eq!(
            PoolMessage::decode(&[0x60, 0]),
            Err(CodecError::UnknownType(0x60))
        );
        assert_eq!(PoolMessage::decode(&[]), Err(CodecError::Empty));
        // Share flags other than bit 0.
        assert!(PoolMessage::decode(&[0x71, 2]).is_err());
        assert_eq!(PoolSizePolicy.max_len(&[0x99]), 1);
        assert_eq!(
            PoolSizePolicy.max_len(&[0x71]) as usize,
            2 + MAX_SHARE_BYTES
        );
    }
}
