//! Public statements of the circuits (spec 04 §4.2, §4.5), assembled from chain data only.

use crate::field::{DIGEST_BYTES, ID_BYTES, WIDE_BYTES};
use crate::types::{Digest, Id, ProofDigest, WideDigest};

/// Field elements of `pack_fixed(txid)` (48 bytes in 3-byte chunks, D340).
pub const TXID_ELEMS: usize = ID_BYTES.div_ceil(3);

/// Number of field elements of the transaction statement for `n_in` inputs (04 §4.2):
/// `1 + 13 + 9·n_in + 2·13 + 4 + 16` (78 for 2→2, 132 for 8→2; D369).
pub const fn tx_statement_len(n_in: usize) -> usize {
    1 + WIDE_BYTES / 4 + n_in * DIGEST_BYTES / 4 + 2 * WIDE_BYTES / 4 + 4 + TXID_ELEMS
}
const _: () = assert!(tx_statement_len(2) == 78 && tx_statement_len(8) == 132);

/// Transaction statement (public inputs of the transaction circuit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxStatement {
    /// Pool id (1 in v1).
    pub pool_id: u32,
    /// Note-tree root of the resolved anchor height.
    pub root: WideDigest,
    /// Nullifiers.
    pub nullifiers: Vec<Digest>,
    /// Output commitments.
    pub cm_out: [WideDigest; 2],
    /// Implied fee.
    pub fee: u64,
    /// Transaction id (SHA3-384, 48 bytes).
    pub txid: Id,
}

fn push_elements(out: &mut Vec<u32>, bytes: &[u8]) {
    out.extend(
        bytes
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])),
    );
}

impl TxStatement {
    /// Field-element sequence in the order of the table in spec 04 §4.2:
    /// `pool_id, root (13), nf[..] (9 each), cm_out[0..2] (13 each), fee (4 limbs), txid (16)`.
    /// Digests are canonical by construction (decoded from chain data).
    pub fn to_elements(&self) -> Vec<u32> {
        let mut v = Vec::with_capacity(tx_statement_len(self.nullifiers.len()));
        v.push(self.pool_id);
        push_elements(&mut v, &self.root);
        for nf in &self.nullifiers {
            push_elements(&mut v, nf);
        }
        for cm in &self.cm_out {
            push_elements(&mut v, cm);
        }
        v.extend_from_slice(&kd_crypto::encoding::u64_to_limbs(self.fee));
        v.extend_from_slice(&kd_crypto::encoding::pack_bytes_fixed(&self.txid));
        v
    }
}

/// The 58-element **chain statement** against which an on-chain epoch proof is verified
/// (05 §5.10, 04 §4.5.4): `limbs16_u64(E) ‖ R_{last(E)} ‖ A_E ‖ VK_C ‖ Y ‖ [n] ‖ [d(n)]` (13-element
/// proof digests, D370; the `0^2` tail of the 12-element layout is dropped, D372).
/// Computed by the node from headers and the proof's leaf count and positional payee list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainStatement {
    /// The claimed epoch `E`.
    pub epoch: u64,
    /// `R_{last(E)}`: the `state_root` of the header at height `last(E)` of the chain.
    pub state_root: ProofDigest,
    /// `A_E`: the header accumulator of 04 §4.5.1.
    pub accumulator: ProofDigest,
    /// `VK_C`: the pinned preprocessing commitment of the chain relation `C`.
    pub vk: ProofDigest,
    /// `Y`: the positional payee digest of the proof's list (04 §4.5.7).
    pub payees: ProofDigest,
    /// `n`: the leaf count of the epoch's transition tree (the proof's `n_leaves`, which a
    /// claim requires to equal `n(E)`; `1 ≤ n ≤ 2^23`). `d(n)` follows from it.
    pub n_leaves: u64,
}

/// Number of field elements of a chain (and node) statement (04 §4.5).
pub const CHAIN_STATEMENT_LEN: usize = 4 + 4 * crate::field::PROOF_DIGEST_BYTES / 4 + 2;
const _: () = assert!(CHAIN_STATEMENT_LEN == 58);

/// Which pinned key verifies a chain proof (04 §4.5.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainRelation {
    /// The base relation `B` (epoch 0).
    Base,
    /// The cyclic chain relation `C` (epochs ≥ 1).
    Chain,
}

impl ChainStatement {
    /// The relation whose key verifies this statement: `B` for `E = 0`, `C` otherwise.
    pub fn relation(&self) -> ChainRelation {
        if self.epoch == 0 {
            ChainRelation::Base
        } else {
            ChainRelation::Chain
        }
    }

    /// The 58 field elements in statement order (canonical by construction: the digests are
    /// canonical proof digests, the limbs are `< 2^16`, `n ≤ 2^23 < p` for a valid leaf count;
    /// an out-of-range `n` is saturated to `2^24`, which no valid proof exports).
    pub fn to_elements(&self) -> Vec<u32> {
        let mut v = Vec::with_capacity(CHAIN_STATEMENT_LEN);
        v.extend_from_slice(&kd_crypto::encoding::u64_to_limbs(self.epoch));
        for d in [&self.state_root, &self.accumulator, &self.vk, &self.payees] {
            push_elements(&mut v, d);
        }
        let n = u32::try_from(self.n_leaves.min(1 << 24)).unwrap_or(1 << 24);
        v.push(n);
        v.push(crate::payee::root_level(u64::from(n)));
        v
    }

    /// The statement as 232 bytes (the elements, 4 bytes little-endian each). Mock verifiers
    /// accept exactly these bytes as an epoch proof.
    pub fn encode(&self) -> Vec<u8> {
        self.to_elements()
            .iter()
            .flat_map(|x| x.to_le_bytes())
            .collect()
    }
}

/// Statement of the **D57 epoch aggregation relations** that `kd-epoch` still implements (an
/// aggregation of transaction proofs; superseded by D65/D70). It is not part of consensus any
/// more: the consensus verifies epoch proofs against the [`ChainStatement`]; this type remains
/// until the D70 relations replace the D57 ones in `kd-epoch`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochStatement {
    /// Epoch number.
    pub epoch: u64,
    /// Number of transactions `m` of the epoch (selects the tree depth, D57).
    pub count: u64,
    /// `S_E`, the statement-tree root (exported by the epoch proof, D57).
    pub tree_root: ProofDigest,
    /// `S_E'` (a proof digest of the protocol sponge `H`, D46, D64).
    pub statement_root: ProofDigest,
    /// Aggregator payout destination (a wide digest, D338).
    pub pd_agg: WideDigest,
    /// Input counts `[a, b]` of the epoch's first two transactions (`b = a` when `m = 1`):
    /// a depth-1 epoch proof is verified against the key of the leaf relation `L(a, b)` only
    /// (04 §4.5). Not part of the proof's public statement; ignored for `m > 2`.
    pub leaf_shapes: [u8; 2],
}

impl EpochStatement {
    /// `leaf_shapes` from the input counts of an epoch's transactions in chain order
    /// (`[0, 0]` for an empty epoch).
    pub fn leaf_shapes_of(shapes: &[u8]) -> [u8; 2] {
        match shapes {
            [] => [0, 0],
            [a] => [*a, *a],
            [a, b, ..] => [*a, *b],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_statement_layout() {
        let mut d = [0u8; 52];
        for (i, c) in d.chunks_exact_mut(4).enumerate() {
            c.copy_from_slice(&(u32::try_from(i).unwrap_or(0) + 1).to_le_bytes());
        }
        let s = ChainStatement {
            epoch: 0x0001_0002_0003_0004,
            state_root: d,
            accumulator: [0; 52],
            vk: d,
            payees: [0; 52],
            n_leaves: 1000,
        };
        let e = s.to_elements();
        assert_eq!(e.len(), CHAIN_STATEMENT_LEN);
        assert_eq!(&e[..4], &[4, 3, 2, 1]);
        assert_eq!(e[4], 1);
        assert_eq!(e[16], 13);
        assert_eq!(e[30], 1);
        // [n] ‖ [d(n)]: d(1000) = 1 + ⌈log2 1000⌉ = 11.
        assert_eq!(&e[56..], &[1000, 11]);
        let one = ChainStatement { n_leaves: 1, ..s }.to_elements();
        assert_eq!(&one[56..], &[1, 2]);
        assert_eq!(s.encode().len(), 232);
        assert_eq!(s.relation(), ChainRelation::Chain);
        assert_eq!(
            ChainStatement { epoch: 0, ..s }.relation(),
            ChainRelation::Base
        );
    }

    #[test]
    fn element_layout() {
        let s = TxStatement {
            pool_id: 1,
            root: [0; 52],
            nullifiers: vec![[0; 36]; 2],
            cm_out: [[0; 52]; 2],
            fee: 0x0001_0002_0003_0004,
            txid: [0xff; 48],
        };
        let e = s.to_elements();
        assert_eq!(e.len(), 1 + 13 + 18 + 26 + 4 + 16);
        assert_eq!(e.len(), tx_statement_len(2));
        assert_eq!(e[0], 1);
        assert_eq!(&e[58..62], &[4, 3, 2, 1]);
        assert_eq!(e[62], 0x00ff_ffff);
        assert_eq!(e[77], 0x00ff_ffff);
    }
}

impl TxStatement {
    /// Canonical byte encoding (storage and RPC for aggregators; not consensus-hashed).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = crate::wire::Writer::new();
        w.varint(u64::from(self.pool_id));
        w.bytes(&self.root);
        w.varint(self.nullifiers.len() as u64);
        for nf in &self.nullifiers {
            w.bytes(nf);
        }
        w.bytes(&self.cm_out[0]);
        w.bytes(&self.cm_out[1]);
        w.u64_le(self.fee);
        w.bytes(&self.txid);
        w.into_bytes()
    }

    /// Decode from a reader.
    pub fn read(r: &mut crate::wire::Reader<'_>) -> crate::wire::Result<Self> {
        let pool_id =
            u32::try_from(r.varint()?).map_err(|_| crate::wire::DecodeError::Invalid("pool id"))?;
        let root = r.canonical::<WIDE_BYTES>()?;
        let n = r.varint_max("nullifiers", 8)?;
        let mut nullifiers = Vec::new();
        for _ in 0..n {
            nullifiers.push(r.canonical::<DIGEST_BYTES>()?);
        }
        let cm0 = r.canonical::<WIDE_BYTES>()?;
        let cm1 = r.canonical::<WIDE_BYTES>()?;
        Ok(Self {
            pool_id,
            root,
            nullifiers,
            cm_out: [cm0, cm1],
            fee: r.u64_le()?,
            txid: r.array()?,
        })
    }

    /// Decode a list encoded as `varint count ‖ statements`.
    pub fn decode_list(bytes: &[u8]) -> crate::wire::Result<Vec<Self>> {
        let mut r = crate::wire::Reader::new(bytes);
        let n = r.varint_max("statements", 1_000_000)?;
        let mut v = Vec::new();
        for _ in 0..n {
            v.push(Self::read(&mut r)?);
        }
        r.finish()?;
        Ok(v)
    }

    /// Encode a list as `varint count ‖ statements`.
    pub fn encode_list(list: &[Self]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut w = crate::wire::Writer::new();
        w.varint(list.len() as u64);
        out.extend(w.into_bytes());
        for s in list {
            out.extend(s.encode());
        }
        out
    }
}

#[cfg(test)]
mod codec_tests {
    use super::*;

    #[test]
    fn statement_list_roundtrip() {
        let s = TxStatement {
            pool_id: 1,
            root: [1; 52],
            nullifiers: vec![[2; 36]; 8],
            cm_out: [[3; 52], [4; 52]],
            fee: 77,
            txid: [5; 48],
        };
        let l = vec![
            s.clone(),
            TxStatement {
                nullifiers: vec![[6; 36]; 2],
                ..s
            },
        ];
        assert_eq!(
            TxStatement::decode_list(&TxStatement::encode_list(&l)),
            Ok(l)
        );
    }
}
