//! Shares: side data, its commitment in the coinbase, and the share encoding (spec 06 §6.12.2).

use kd_core::ids;
use kd_core::types::{Coinbase, Header};
use kd_core::wire::{DecodeError, Reader, Result, Writer};
use kd_crypto::kdf::{Sha3Label, sha3_labeled};
use kd_crypto::merkle::{leaf, merkle_root};

use crate::params::{SIDE_TAG, tagged_hash};

/// A 48-byte id (share id = main `block_id`, D340).
pub type Id = [u8; kd_core::field::ID_BYTES];
/// A payment destination (a wide digest, 52 bytes, D338, D369).
pub type Pd = [u8; kd_core::field::WIDE_BYTES];

/// `SideData` version.
pub const SIDE_VERSION: u8 = 1;
/// Upper bound on `n_uncles` accepted by the decoder (the chain rule bound `MAX_UNCLES` is
/// checked against the chain's parameters).
pub const MAX_UNCLES_DECODE: usize = 16;
/// Largest `side_height` (06 §6.12.2): far beyond any real chain (2^48 shares of 30 s), and
/// every height arithmetic stays far from overflow.
pub const MAX_SIDE_HEIGHT: u64 = 1 << 48;
/// `MAX_SHARE_TXIDS` (06 §6.12.2).
pub const MAX_SHARE_TXIDS: usize = 6144;
/// Largest encoded share (256 KiB).
pub const MAX_SHARE_BYTES: usize = 256 * 1024;
/// The coinbase `extra_nonce` tag: `'P'`, version 1.
pub const EXTRA_TAG: [u8; 2] = [0x50, 0x01];
/// Length of the share commitment in the coinbase `extra_nonce`.
pub const EXTRA_LEN: usize = 34;

/// The side data of a share (06 §6.12.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SideData {
    /// Parent share id (`0^48` for the first share).
    pub parent: Id,
    /// Uncle ids, strictly ascending.
    pub uncles: Vec<Id>,
    /// Share height.
    pub side_height: u64,
    /// Share difficulty.
    pub difficulty: u128,
    /// Cumulative difficulty.
    pub cum_difficulty: u128,
    /// Payout destination.
    pub pd: Pd,
    /// Random salt.
    pub salt: [u8; 16],
}

impl SideData {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    fn write(&self, w: &mut Writer) {
        w.u8(SIDE_VERSION);
        w.bytes(&self.parent);
        w.u8(u8::try_from(self.uncles.len()).unwrap_or(u8::MAX));
        for u in &self.uncles {
            w.bytes(u);
        }
        w.varint(self.side_height);
        w.varint_u128(self.difficulty);
        w.varint_u128(self.cum_difficulty);
        w.bytes(&self.pd);
        w.bytes(&self.salt);
    }

    /// Decode from a reader (encoding rules of 06 §6.12.2 and rule 1).
    pub fn read(r: &mut Reader<'_>) -> Result<Self> {
        if r.u8()? != SIDE_VERSION {
            return Err(DecodeError::Invalid("side data version"));
        }
        let parent: Id = r.array()?;
        let n = usize::from(r.u8()?);
        if n > MAX_UNCLES_DECODE {
            return Err(DecodeError::TooLarge {
                what: "uncles",
                got: n as u64,
                max: MAX_UNCLES_DECODE as u64,
            });
        }
        let mut uncles: Vec<Id> = Vec::with_capacity(n);
        for _ in 0..n {
            let u: Id = r.array()?;
            if uncles.last().is_some_and(|l| *l >= u) {
                return Err(DecodeError::Invalid("uncles not strictly ascending"));
            }
            uncles.push(u);
        }
        let side_height = r.varint_max("side height", MAX_SIDE_HEIGHT)?;
        let difficulty = r.varint_u128()?;
        let cum_difficulty = r.varint_u128()?;
        let pd = r.canonical::<{ kd_core::field::WIDE_BYTES }>()?;
        let salt = r.array()?;
        if difficulty == 0 || cum_difficulty < difficulty {
            return Err(DecodeError::Invalid("side data difficulty"));
        }
        if (parent == [0; kd_core::field::ID_BYTES]) != (side_height == 0) {
            return Err(DecodeError::Invalid("first share"));
        }
        if side_height == 0 && !uncles.is_empty() {
            return Err(DecodeError::Invalid("first share with uncles"));
        }
        Ok(Self {
            parent,
            uncles,
            side_height,
            difficulty,
            cum_difficulty,
            pd,
            salt,
        })
    }

    /// Decode a complete byte string.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let s = Self::read(&mut r)?;
        r.finish()?;
        Ok(s)
    }

    /// `side_commit = SHA3-256("krado/v1/p2pool-side" ‖ consensus_id ‖ SideData)`.
    pub fn commit(&self, consensus_id: &[u8; 32]) -> [u8; 32] {
        tagged_hash(SIDE_TAG, &[consensus_id, &self.encode()])
    }

    /// The coinbase `extra_nonce`: `0x50 ‖ 0x01 ‖ side_commit`.
    pub fn extra_nonce(&self, consensus_id: &[u8; 32]) -> Vec<u8> {
        let mut v = Vec::with_capacity(EXTRA_LEN);
        v.extend_from_slice(&EXTRA_TAG);
        v.extend_from_slice(&self.commit(consensus_id));
        v
    }
}

/// A share (06 §6.12.2). The coinbase is complete unless the share was received pruned and
/// not yet completed ([`Share::pruned`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    /// The candidate block's header.
    pub header: Header,
    /// Its coinbase.
    pub coinbase: Coinbase,
    /// The ids of its transactions, in block order.
    pub txids: Vec<Id>,
    /// The side data.
    pub side: SideData,
}

impl Share {
    /// `share_id = block_id(header)`.
    pub fn id(&self) -> Id {
        ids::block_id(&self.header)
    }

    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.header.encode());
        w.bytes(&self.coinbase.encode());
        w.varint(self.txids.len() as u64);
        for t in &self.txids {
            w.bytes(t);
        }
        self.side.write(&mut w);
        w.into_bytes()
    }

    /// Decode from a reader.
    pub fn read(r: &mut Reader<'_>) -> Result<Self> {
        let header = Header::read(r)?;
        let coinbase = Coinbase::read(r)?;
        let n = r.varint_max("share txids", MAX_SHARE_TXIDS as u64)?;
        let n = usize::try_from(n).map_err(|_| DecodeError::Invalid("share txids"))?;
        let mut txids = Vec::with_capacity(n);
        for _ in 0..n {
            txids.push(r.array()?);
        }
        let side = SideData::read(r)?;
        Ok(Self {
            header,
            coinbase,
            txids,
            side,
        })
    }

    /// Decode a complete byte string (at most [`MAX_SHARE_BYTES`]).
    pub fn decode(b: &[u8]) -> Result<Self> {
        if b.len() > MAX_SHARE_BYTES {
            return Err(DecodeError::TooLarge {
                what: "share",
                got: b.len() as u64,
                max: MAX_SHARE_BYTES as u64,
            });
        }
        let mut r = Reader::new(b);
        let s = Self::read(&mut r)?;
        r.finish()?;
        Ok(s)
    }

    /// `tx_root` of the coinbase and the txids (05 §5.2).
    pub fn tx_root(&self) -> Id {
        tx_root(&self.coinbase, &self.txids)
    }

    /// The number of payee outputs `n_pay` of the coinbase's claims.
    pub fn n_payees(&self) -> usize {
        self.coinbase.n_payees()
    }

    /// The miner outputs (after the payee outputs).
    pub fn miner_outputs(&self) -> &[kd_core::types::CoinbaseOutput] {
        let n = self.n_payees().min(self.coinbase.outputs.len());
        &self.coinbase.outputs[n..]
    }

    /// The pruned form: only the payee outputs.
    pub fn pruned(&self) -> Self {
        let mut s = self.clone();
        let n = s.n_payees().min(s.coinbase.outputs.len());
        s.coinbase.outputs.truncate(n);
        s
    }
}

/// `tx_root = root([leaf(SHA3("krado/v1/coinbase" ‖ coinbase)), leaf(txid_1), …])`.
pub fn tx_root(coinbase: &Coinbase, txids: &[Id]) -> Id {
    let mut leaves = Vec::with_capacity(txids.len() + 1);
    leaves.push(leaf(&sha3_labeled(Sha3Label::Coinbase, &coinbase.encode())));
    leaves.extend(txids.iter().map(|t| leaf(t)));
    merkle_root(&leaves)
}

#[cfg(test)]
mod tests {
    use super::*;
    use kd_core::types::CoinbaseOutput;

    pub(crate) fn side() -> SideData {
        SideData {
            parent: [1; 48],
            uncles: vec![[2; 48], [3; 48]],
            side_height: 5,
            difficulty: 1000,
            cum_difficulty: 7000,
            pd: [4; 52],
            salt: [5; 16],
        }
    }

    #[test]
    fn side_data_round_trip_and_rules() {
        let s = side();
        let b = s.encode();
        assert_eq!(SideData::decode(&b), Ok(s.clone()));
        assert_eq!(b.len(), 1 + 48 + 1 + 96 + 1 + 2 + 2 + 52 + 16);
        // Uncles out of order / duplicate.
        let mut bad = s.clone();
        bad.uncles = vec![[3; 48], [2; 48]];
        assert!(SideData::decode(&bad.encode()).is_err());
        bad.uncles = vec![[2; 48], [2; 48]];
        assert!(SideData::decode(&bad.encode()).is_err());
        // Zero difficulty, cum below difficulty.
        let mut bad = s.clone();
        bad.difficulty = 0;
        assert!(SideData::decode(&bad.encode()).is_err());
        let mut bad = s.clone();
        bad.cum_difficulty = 999;
        assert!(SideData::decode(&bad.encode()).is_err());
        // Non-canonical pd.
        let mut bad = s.clone();
        bad.pd = [0xff; 52];
        assert!(SideData::decode(&bad.encode()).is_err());
        // First share rules.
        let mut first = s.clone();
        first.parent = [0; 48];
        first.side_height = 0;
        assert!(SideData::decode(&first.encode()).is_err(), "uncles");
        first.uncles.clear();
        assert!(SideData::decode(&first.encode()).is_ok());
        first.side_height = 1;
        assert!(SideData::decode(&first.encode()).is_err());
        // Trailing byte, version.
        let mut b2 = b.clone();
        b2.push(0);
        assert!(SideData::decode(&b2).is_err());
        let mut b3 = b.clone();
        b3[0] = 2;
        assert!(SideData::decode(&b3).is_err());
        // Commitment and extra nonce.
        let e = s.extra_nonce(&[9; 32]);
        assert_eq!(e.len(), EXTRA_LEN);
        assert_eq!(e[..2], EXTRA_TAG);
        assert_ne!(s.commit(&[9; 32]), s.commit(&[8; 32]));
    }

    #[test]
    fn share_round_trip() {
        let s = side();
        let header = Header {
            height: 3,
            timestamp: 1_800_000_000,
            prev_id: [7; 48],
            tx_root: [0; 48],
            witness_root: [0; 48],
            state_root: [0; 52],
            epoch_root: [0; 48],
            weight: 1,
            fees: 0,
            generated: 0,
            epochs_proven: 0,
            nonce: 9,
        };
        let coinbase = Coinbase {
            height: 3,
            outputs: vec![CoinbaseOutput {
                pd: [4; 52],
                value: 5,
            }],
            claims: vec![],
            extra_nonce: s.extra_nonce(&[0; 32]),
        };
        let share = Share {
            header,
            coinbase,
            txids: vec![[8; 48]],
            side: s,
        };
        let b = share.encode();
        assert_eq!(Share::decode(&b), Ok(share.clone()));
        assert_eq!(share.pruned().coinbase.outputs.len(), 0);
        assert_eq!(share.miner_outputs().len(), 1);
        let mut long = b.clone();
        long.push(1);
        assert!(Share::decode(&long).is_err());
    }
}
