//! Protocol data types and their canonical encodings (spec 03 §3.4–3.6, 05 §5.2, §5.10).

pub use crate::field::PROOF_DIGEST_BYTES;
use crate::field::{DIGEST_BYTES, WIDE_BYTES};
pub use crate::ids::Id;
use crate::wire::{DecodeError, Reader, Result, Writer, varint_len};

/// Digest (9 field elements, 36 bytes, canonical; D337).
pub type Digest = [u8; DIGEST_BYTES];
/// Wide digest (13 field elements, 52 bytes, canonical; D337, D369): `cm`, tree nodes, and the
/// owner key `ok` and payment destination `pd` (D338).
pub type WideDigest = [u8; WIDE_BYTES];
/// Proof digest (13 field elements, 52 bytes, canonical; D370): transaction statement hashes and
/// epoch statement roots (04 §4.5, D46).
pub type ProofDigest = [u8; PROOF_DIGEST_BYTES];

/// X-Wing ciphertext length.
pub const KEM_CT_BYTES: usize = 1120;
/// X-Wing public key length.
pub const KEM_PK_BYTES: usize = 1216;
/// Maximum proofs in one witness (v1 consensus requires exactly 1; the format allows more, D10).
pub const MAX_PROOFS_PER_WITNESS: u8 = 4;
/// Decoding bound for one transaction proof, 1 MiB (D385; 4 MiB before): consensus applies the
/// tighter `WITNESS_MAX(shape)`; only transaction proofs are decoded under it (epoch proofs have
/// [`MAX_EPOCH_PROOF_BYTES`]).
pub const MAX_PROOF_BYTES: u64 = 1024 * 1024;
/// `MAX_EPOCH_PROOF_BYTES`: decoding bound of `EpochProof.proof.bytes` (05 §5.1, D71, D126,
/// D363, D395): the largest measured Q128 node proof rounded up to 4 KiB, + 10 %.
pub const MAX_EPOCH_PROOF_BYTES: u64 = 3_955_917;
/// `MAX_EPOCH_PAYEES`: most payee positions of an epoch (05 §5.1, D79, D83);
/// `MAX_LEAF_COUNT`: the bound `2^23` of a leaf count (05 §5.10).
pub use crate::payee::{MAX_EPOCH_PAYEES, MAX_LEAF_COUNT, MAX_PAYEE_POSITIONS};
/// Decoding bound of `Coinbase.n_claims`: `MAX_EPOCH_PROOFS_PER_BLOCK` (03 §3.6, 05 §5.1); the
/// consensus parameter may not exceed it.
pub const MAX_COINBASE_CLAIMS: u8 = 4;
/// Largest encoded header (05 §5.2, D67; four 48-byte ids, D340; 52-byte `state_root`, D372).
pub const MAX_HEADER_BYTES: usize = 331;
/// Smallest encoded header.
pub const MIN_HEADER_BYTES: usize = 259;
/// Largest encoded coinbase (03 §3.6): 1 024 outputs (52-byte `pd`, D338, D372) and 4 claims.
pub const MAX_COINBASE_BYTES: usize = 63_583;
/// Largest encoded epoch proof (06 §6.7): proof bytes, a 4-byte leaf count and the longest
/// positional list, `MAX_PAYEE_POSITIONS = P(2^23) = 127` payment destinations of 52 bytes
/// (D145, D338, D372).
pub const MAX_EPOCH_PROOF_OBJECT_BYTES: usize = 3_962_540;
/// Maximum coinbase outputs.
pub const MAX_COINBASE_OUTPUTS: u64 = 1024;
/// Maximum coinbase extra-nonce length.
pub const MAX_EXTRA_NONCE: usize = 64;
/// Decoding bound for the number of transactions in a block.
pub const MAX_TXS_PER_BLOCK: u64 = 1_000_000;
/// Decoding bound for the number of epoch proofs in a block (consensus applies the parameter).
pub const MAX_EPOCH_PROOFS_DECODE: u8 = 16;

/// Transaction shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Shape {
    /// Two inputs, two outputs.
    TwoToTwo,
    /// Eight inputs, two outputs.
    EightToTwo,
}

impl Shape {
    /// Number of inputs.
    pub fn inputs(self) -> usize {
        match self {
            Shape::TwoToTwo => 2,
            Shape::EightToTwo => 8,
        }
    }
}

/// A transaction output (spec 03 §3.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    /// Note commitment.
    pub cm: WideDigest,
    /// Channel tag.
    pub tag: [u8; 8],
    /// Encrypted value.
    pub enc_v: [u8; 8],
    /// First-contact X-Wing ciphertext.
    pub kem_ct: Option<Box<[u8; KEM_CT_BYTES]>>,
}

/// A transaction (spec 03 §3.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tx {
    /// Shape.
    pub shape: Shape,
    /// Fee tier index (0..=3).
    pub fee_tier: u8,
    /// `anchor_height mod 256`.
    pub anchor: u8,
    /// Nullifiers (`shape.inputs()` of them).
    pub nullifiers: Vec<Digest>,
    /// The two outputs.
    pub outputs: [Output; 2],
}

impl Tx {
    /// Transaction version.
    pub const VERSION: u8 = 1;

    /// The `kind` byte.
    pub fn kind(&self) -> u8 {
        let mut k = 0u8;
        if self.shape == Shape::EightToTwo {
            k |= 1;
        }
        if self.outputs[0].kem_ct.is_some() {
            k |= 1 << 1;
        }
        if self.outputs[1].kem_ct.is_some() {
            k |= 1 << 2;
        }
        k | ((self.fee_tier & 0b11) << 4)
    }

    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(Self::VERSION);
        w.u8(self.kind());
        w.u8(self.anchor);
        for nf in &self.nullifiers {
            w.bytes(nf);
        }
        for o in &self.outputs {
            w.bytes(&o.cm);
            w.bytes(&o.tag);
            w.bytes(&o.enc_v);
            if let Some(ct) = &o.kem_ct {
                w.bytes(&ct[..]);
            }
        }
        w.into_bytes()
    }

    /// Decode from a reader (does not check for trailing bytes).
    pub fn read(r: &mut Reader<'_>) -> Result<Self> {
        if r.u8()? != Self::VERSION {
            return Err(DecodeError::Invalid("tx version"));
        }
        let kind = r.u8()?;
        // Bits 6–7 and bit 3 (the former registry-record flag, D132) are reserved.
        if kind & 0b1100_1000 != 0 {
            return Err(DecodeError::Invalid("tx kind"));
        }
        let shape = if kind & 1 == 0 {
            Shape::TwoToTwo
        } else {
            Shape::EightToTwo
        };
        let anchor = r.u8()?;
        let mut nullifiers = Vec::with_capacity(shape.inputs());
        for _ in 0..shape.inputs() {
            nullifiers.push(r.canonical::<DIGEST_BYTES>()?);
        }
        let mut read_output = |fc: bool| -> Result<Output> {
            let cm = r.canonical::<WIDE_BYTES>()?;
            let tag = r.array()?;
            let enc_v = r.array()?;
            let kem_ct = if fc {
                Some(Box::new(r.array::<KEM_CT_BYTES>()?))
            } else {
                None
            };
            Ok(Output {
                cm,
                tag,
                enc_v,
                kem_ct,
            })
        };
        let o0 = read_output(kind & 0b10 != 0)?;
        let o1 = read_output(kind & 0b100 != 0)?;
        Ok(Tx {
            shape,
            fee_tier: (kind >> 4) & 0b11,
            anchor,
            nullifiers,
            outputs: [o0, o1],
        })
    }

    /// Decode a complete byte string.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let tx = Self::read(&mut r)?;
        r.finish()?;
        Ok(tx)
    }
}

/// One proof inside a witness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    /// Proof system id (v1 transaction circuit = 1).
    pub system_id: u8,
    /// Proof bytes.
    pub bytes: Vec<u8>,
}

impl Proof {
    fn write(&self, w: &mut Writer) {
        w.u8(self.system_id);
        w.var_bytes(&self.bytes);
    }

    fn read(r: &mut Reader<'_>, max: u64) -> Result<Self> {
        let system_id = r.u8()?;
        let bytes = r
            .var_bytes("proof", usize::try_from(max).unwrap_or(usize::MAX))?
            .to_vec();
        Ok(Self { system_id, bytes })
    }
}

/// A transaction witness (spec 03 §3.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Witness {
    /// Proofs (v1: exactly one).
    pub proofs: Vec<Proof>,
}

impl Witness {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(u8::try_from(self.proofs.len()).unwrap_or(u8::MAX));
        for p in &self.proofs {
            p.write(&mut w);
        }
        w.into_bytes()
    }

    /// Decode from a reader.
    pub fn read(r: &mut Reader<'_>) -> Result<Self> {
        let n = r.u8()?;
        if n == 0 || n > MAX_PROOFS_PER_WITNESS {
            return Err(DecodeError::Invalid("witness proof count"));
        }
        let mut proofs = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            proofs.push(Proof::read(r, MAX_PROOF_BYTES)?);
        }
        Ok(Self { proofs })
    }

    /// Decode a complete byte string.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let w = Self::read(&mut r)?;
        r.finish()?;
        Ok(w)
    }
}

/// A public coinbase output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoinbaseOutput {
    /// Payment destination.
    pub pd: WideDigest,
    /// Value in atomic units.
    pub value: u64,
}

/// Coinbase (spec 03 §3.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coinbase {
    /// Block height.
    pub height: u64,
    /// Outputs: the payee outputs of the claims (claim by claim, one per payee position in
    /// positional order), then the miner outputs (05 §5.7).
    pub outputs: Vec<CoinbaseOutput>,
    /// The leaf counts `n_leaves` of the claimed epochs' transition trees, one per claim
    /// (`n_claims = k_h`, 03 §3.6, D83); claim `i` has `P(claims[i])` payee outputs.
    pub claims: Vec<u64>,
    /// Extra nonce (≤ 64 bytes).
    pub extra_nonce: Vec<u8>,
}

/// Reads a leaf count `n_leaves` (05 §5.10, 03 §3.6): a u64 varint with
/// `1 ≤ n ≤ MAX_LEAF_COUNT = 2^23`; anything else is malformed.
fn read_leaf_count(r: &mut Reader<'_>, what: &'static str) -> Result<u64> {
    let n = r.varint_max(what, MAX_LEAF_COUNT)?;
    if n == 0 {
        return Err(DecodeError::Invalid(what));
    }
    Ok(n)
}

impl Coinbase {
    /// Coinbase version.
    pub const VERSION: u8 = 1;

    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    fn write(&self, w: &mut Writer) {
        w.u8(Self::VERSION);
        w.varint(self.height);
        w.varint(self.outputs.len() as u64);
        for o in &self.outputs {
            w.bytes(&o.pd);
            w.varint(o.value);
        }
        w.u8(u8::try_from(self.claims.len()).unwrap_or(u8::MAX));
        for &n in &self.claims {
            w.varint(n);
        }
        w.u8(u8::try_from(self.extra_nonce.len()).unwrap_or(u8::MAX));
        w.bytes(&self.extra_nonce);
    }

    /// Number of payee outputs `Σ_i P(n_i)` (05 §5.7).
    pub fn n_payees(&self) -> usize {
        self.claims
            .iter()
            .map(|&n| crate::payee::payee_count(n))
            .sum()
    }

    /// Encoded length of the **payee section** (05 §5.8, D80, D83): the `n_claims` byte, the
    /// leaf counts and the payee outputs (the first [`Coinbase::n_payees`] outputs, as far as
    /// present).
    pub fn payee_section_len(&self) -> usize {
        let lists: usize = self.claims.iter().map(|&n| varint_len(n)).sum();
        let outs: usize = self
            .outputs
            .iter()
            .take(self.n_payees())
            .map(|o| WIDE_BYTES + varint_len(o.value))
            .sum();
        1 + lists + outs
    }

    /// Decode from a reader.
    pub fn read(r: &mut Reader<'_>) -> Result<Self> {
        if r.u8()? != Self::VERSION {
            return Err(DecodeError::Invalid("coinbase version"));
        }
        let height = r.varint()?;
        let n = r.varint_max("coinbase outputs", MAX_COINBASE_OUTPUTS)?;
        let mut outputs = Vec::with_capacity(usize::try_from(n).unwrap_or(0));
        for _ in 0..n {
            let pd = r.canonical::<WIDE_BYTES>()?;
            let value = r.varint()?;
            outputs.push(CoinbaseOutput { pd, value });
        }
        let n_claims = r.u8()?;
        if n_claims > MAX_COINBASE_CLAIMS {
            return Err(DecodeError::TooLarge {
                what: "coinbase claims",
                got: u64::from(n_claims),
                max: u64::from(MAX_COINBASE_CLAIMS),
            });
        }
        let mut claims = Vec::with_capacity(usize::from(n_claims));
        for _ in 0..n_claims {
            claims.push(read_leaf_count(r, "claim leaf count")?);
        }
        let len = usize::from(r.u8()?);
        if len > MAX_EXTRA_NONCE {
            return Err(DecodeError::TooLarge {
                what: "extra_nonce",
                got: len as u64,
                max: MAX_EXTRA_NONCE as u64,
            });
        }
        let extra_nonce = r.bytes(len)?.to_vec();
        Ok(Self {
            height,
            outputs,
            claims,
            extra_nonce,
        })
    }
}

/// Block header (spec 05 §5.2, D67).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Height.
    pub height: u64,
    /// Timestamp (seconds since Unix epoch).
    pub timestamp: u64,
    /// Parent block id.
    pub prev_id: Id,
    /// Merkle root over coinbase and txids.
    pub tx_root: Id,
    /// Merkle root over wtxids.
    pub witness_root: Id,
    /// `R_h`, the commitment to the consensus state `σ_h` after this block (05 §5.3).
    pub state_root: ProofDigest,
    /// Merkle root over epoch proof ids.
    pub epoch_root: Id,
    /// `block_weight` of this block (05 §5.8).
    pub weight: u64,
    /// `fees(h)`: sum of the implied fees of the block's transactions.
    pub fees: u128,
    /// `G(h + 1)`: value in existence after this block (05 §5.7).
    pub generated: u128,
    /// Number of epochs claimed on this chain up to and including this block (05 §5.10).
    pub epochs_proven: u64,
    /// PoW nonce (8 bytes little-endian, the last field).
    pub nonce: u64,
}

impl Header {
    /// Header version.
    pub const VERSION: u8 = 1;

    /// Canonical encoding (also the RandomX hashing blob).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(Self::VERSION);
        w.varint(self.height);
        w.varint(self.timestamp);
        w.bytes(&self.prev_id);
        w.bytes(&self.tx_root);
        w.bytes(&self.witness_root);
        w.bytes(&self.state_root);
        w.bytes(&self.epoch_root);
        w.varint(self.weight);
        w.varint_u128(self.fees);
        w.varint_u128(self.generated);
        w.varint(self.epochs_proven);
        w.u64_le(self.nonce);
        w.into_bytes()
    }

    /// Decode from a reader.
    pub fn read(r: &mut Reader<'_>) -> Result<Self> {
        if r.u8()? != Self::VERSION {
            return Err(DecodeError::Invalid("header version"));
        }
        Ok(Self {
            height: r.varint()?,
            timestamp: r.varint()?,
            prev_id: r.array()?,
            tx_root: r.array()?,
            witness_root: r.array()?,
            state_root: r.canonical::<PROOF_DIGEST_BYTES>()?,
            epoch_root: r.array()?,
            weight: r.varint()?,
            fees: r.varint_u128()?,
            generated: r.varint_u128()?,
            epochs_proven: r.varint()?,
            nonce: r.u64_le()?,
        })
    }

    /// Decode a complete byte string.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let h = Self::read(&mut r)?;
        r.finish()?;
        Ok(h)
    }
}

/// Lexicographic order of digests with element 8 most significant, each element compared as
/// an integer (the digest order of 05 §5.3, used by the nullifier tree).
pub fn digest_cmp(a: &Digest, b: &Digest) -> core::cmp::Ordering {
    let el = |d: &Digest, i: usize| {
        u32::from_le_bytes([d[4 * i], d[4 * i + 1], d[4 * i + 2], d[4 * i + 3]])
    };
    for i in (0..DIGEST_BYTES / 4).rev() {
        match el(a, i).cmp(&el(b, i)) {
            core::cmp::Ordering::Equal => {}
            o => return o,
        }
    }
    core::cmp::Ordering::Equal
}

/// Epoch proof object (spec 05 §5.10, D76 amended, D83):
/// `epoch ‖ n_leaves ‖ P(n_leaves) × pd ‖ proof`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochProof {
    /// Epoch number.
    pub epoch: u64,
    /// Leaf count `n` of the proof's transition tree (`1 ≤ n ≤ 2^23`; a claim requires
    /// `n = n(E)`).
    pub n_leaves: u64,
    /// The positional payee list: one payout destination per payee position of the canonical
    /// tree of `n_leaves` leaves, in level-major order, the root position last (no chain
    /// position, D145; `P(n_leaves)` canonical wide digests; entries may repeat; 04 §4.5.7).
    pub payees: Vec<WideDigest>,
    /// The chain proof.
    pub proof: Proof,
}

impl EpochProof {
    /// Canonical encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.write(&mut w);
        w.into_bytes()
    }

    /// Writes the object as it is. An object whose list does not have `P(n_leaves)` canonical
    /// entries (see [`EpochProof::check_form`]) encodes to bytes that do not decode.
    fn write(&self, w: &mut Writer) {
        w.varint(self.epoch);
        w.varint(self.n_leaves);
        for pd in &self.payees {
            w.bytes(pd);
        }
        self.proof.write(w);
    }

    /// The form rules of 05 §5.10 that the decoder enforces, for objects built in memory:
    /// `1 ≤ n_leaves ≤ 2^23`, exactly `P(n_leaves)` payees, every `pd` canonical, the proof
    /// within `MAX_EPOCH_PROOF_BYTES`.
    pub fn check_form(&self) -> core::result::Result<(), &'static str> {
        if !crate::payee::valid_leaf_count(self.n_leaves) {
            return Err("leaf count outside 1..=2^23");
        }
        if self.payees.len() != crate::payee::payee_count(self.n_leaves) {
            return Err("payee list length differs from P(n_leaves)");
        }
        if self.payees.iter().any(|pd| !crate::wire::is_canonical(pd)) {
            return Err("payee pd not canonical");
        }
        if self.proof.bytes.len() as u64 > MAX_EPOCH_PROOF_BYTES {
            return Err("epoch proof too large");
        }
        Ok(())
    }

    /// Decode from a reader: the leaf count within its bounds, then exactly `P(n_leaves)`
    /// canonical digests (05 §5.10; anything else is malformed).
    pub fn read(r: &mut Reader<'_>) -> Result<Self> {
        let epoch = r.varint()?;
        let n_leaves = read_leaf_count(r, "epoch proof leaf count")?;
        let p = crate::payee::payee_count(n_leaves);
        let mut payees = Vec::with_capacity(p);
        for _ in 0..p {
            payees.push(r.canonical::<WIDE_BYTES>()?);
        }
        Ok(Self {
            epoch,
            n_leaves,
            payees,
            proof: Proof::read(r, MAX_EPOCH_PROOF_BYTES)?,
        })
    }

    /// Decode a complete byte string.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let e = Self::read(&mut r)?;
        r.finish()?;
        Ok(e)
    }
}

/// Permanent block body: coinbase, transactions, epoch proofs (spec 05 §5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockBody {
    /// Coinbase.
    pub coinbase: Coinbase,
    /// Transactions.
    pub txs: Vec<Tx>,
    /// Epoch proofs.
    pub epoch_proofs: Vec<EpochProof>,
}

impl BlockBody {
    /// Canonical encoding of the permanent body.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.coinbase.write(&mut w);
        w.varint(self.txs.len() as u64);
        for tx in &self.txs {
            w.bytes(&tx.encode());
        }
        w.u8(u8::try_from(self.epoch_proofs.len()).unwrap_or(u8::MAX));
        for e in &self.epoch_proofs {
            e.write(&mut w);
        }
        w.into_bytes()
    }

    /// Decode a complete permanent body.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        let coinbase = Coinbase::read(&mut r)?;
        let n = r.varint_max("transactions", MAX_TXS_PER_BLOCK)?;
        let mut txs = Vec::new();
        for _ in 0..n {
            txs.push(Tx::read(&mut r)?);
        }
        let n_ep = r.u8()?;
        if n_ep > MAX_EPOCH_PROOFS_DECODE {
            return Err(DecodeError::TooLarge {
                what: "epoch proofs",
                got: u64::from(n_ep),
                max: u64::from(MAX_EPOCH_PROOFS_DECODE),
            });
        }
        let mut epoch_proofs = Vec::with_capacity(usize::from(n_ep));
        for _ in 0..n_ep {
            epoch_proofs.push(EpochProof::read(&mut r)?);
        }
        r.finish()?;
        Ok(Self {
            coinbase,
            txs,
            epoch_proofs,
        })
    }
}

/// Encode the witness body (all witnesses of a block, in transaction order).
pub fn encode_witnesses(ws: &[Witness]) -> Vec<u8> {
    let mut out = Vec::new();
    for w in ws {
        out.extend_from_slice(&w.encode());
    }
    out
}

/// Decode a witness body containing exactly `n` witnesses.
pub fn decode_witnesses(bytes: &[u8], n: usize) -> Result<Vec<Witness>> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::with_capacity(n.min(1 << 16));
    for _ in 0..n {
        out.push(Witness::read(&mut r)?);
    }
    r.finish()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(fc: bool, b: u8) -> Output {
        Output {
            cm: [b; WIDE_BYTES],
            tag: [b; 8],
            enc_v: [b ^ 0xff; 8],
            kem_ct: fc.then(|| Box::new([b; KEM_CT_BYTES])),
        }
    }

    fn tx(shape: Shape, fc0: bool, fc1: bool) -> Tx {
        Tx {
            shape,
            fee_tier: 2,
            anchor: 77,
            nullifiers: (0..shape.inputs())
                .map(|i| [u8::try_from(i).unwrap_or(0) + 1; DIGEST_BYTES])
                .collect(),
            outputs: [output(fc0, 3), output(fc1, 4)],
        }
    }

    #[test]
    fn tx_sizes_match_spec() {
        assert_eq!(tx(Shape::TwoToTwo, false, false).encode().len(), 211);
        assert_eq!(tx(Shape::TwoToTwo, true, false).encode().len(), 1_331);
        assert_eq!(tx(Shape::EightToTwo, false, false).encode().len(), 427);
        // The largest transaction (03 §3.5).
        assert_eq!(tx(Shape::EightToTwo, true, true).encode().len(), 2_667);
    }

    #[test]
    fn tx_roundtrip_all_kinds() {
        for shape in [Shape::TwoToTwo, Shape::EightToTwo] {
            for fc0 in [false, true] {
                for fc1 in [false, true] {
                    let t = tx(shape, fc0, fc1);
                    assert_eq!(Tx::decode(&t.encode()), Ok(t));
                }
            }
        }
    }

    #[test]
    fn tx_rejects_reserved_bits_trailing_and_noncanonical() {
        let mut b = tx(Shape::TwoToTwo, false, false).encode();
        b[1] |= 0x40;
        assert!(Tx::decode(&b).is_err());
        // Kind bit 3 (the former registry record, D132) is reserved, also with 1 248 bytes
        // (the size of a former record) appended.
        let mut b = tx(Shape::TwoToTwo, false, false).encode();
        b[1] |= 0x08;
        assert_eq!(Tx::decode(&b), Err(DecodeError::Invalid("tx kind")));
        b.extend_from_slice(&[5u8; 1248]);
        assert_eq!(Tx::decode(&b), Err(DecodeError::Invalid("tx kind")));
        let mut b = tx(Shape::TwoToTwo, false, false).encode();
        b.push(0);
        assert_eq!(Tx::decode(&b), Err(DecodeError::Trailing(1)));
        let mut b = tx(Shape::TwoToTwo, false, false).encode();
        b[3..7].copy_from_slice(&crate::field::P.to_le_bytes()); // first nullifier element = p
        assert_eq!(Tx::decode(&b), Err(DecodeError::NonCanonical));
        let b = tx(Shape::TwoToTwo, false, false).encode();
        assert_eq!(Tx::decode(&b[..b.len() - 1]), Err(DecodeError::Eof));
    }

    fn header(weight: u64, fees: u128, generated: u128) -> Header {
        Header {
            height: 12,
            timestamp: 1_800_000_000,
            prev_id: [1; 48],
            tx_root: [2; 48],
            witness_root: [3; 48],
            state_root: [4; PROOF_DIGEST_BYTES],
            epoch_root: [5; 48],
            weight,
            fees,
            generated,
            epochs_proven: 3,
            nonce: u64::MAX,
        }
    }

    fn pd(x: u8) -> WideDigest {
        let mut d = [0u8; WIDE_BYTES];
        d[40] = x; // element 10
        d
    }

    #[test]
    fn header_sizes_and_canonical_fields() {
        let typical = header(4_000_000, 1_000_000_000, 1u128 << 60);
        assert_eq!(Header::decode(&typical.encode()), Ok(typical.clone()));
        let mut max = header(u64::MAX, u128::MAX, u128::MAX);
        max.height = u64::MAX;
        max.timestamp = u64::MAX;
        max.epochs_proven = u64::MAX;
        assert_eq!(max.encode().len(), MAX_HEADER_BYTES);
        assert_eq!(Header::decode(&max.encode()), Ok(max));
        let mut min = header(0, 0, 0);
        min.height = 0;
        min.timestamp = 0;
        min.epochs_proven = 0;
        assert_eq!(min.encode().len(), MIN_HEADER_BYTES);
        // The nonce stays the last 8 bytes (07 §7.8).
        let b = typical.encode();
        assert_eq!(b[b.len() - 8..], u64::MAX.to_le_bytes());
        // state_root elements must be canonical.
        let mut bad = typical.encode();
        let off = 1 + 1 + 5 + 3 * 48;
        bad[off..off + 4].copy_from_slice(&crate::field::P.to_le_bytes());
        assert_eq!(Header::decode(&bad), Err(DecodeError::NonCanonical));
        // A u128 varint field with a non-canonical (overlong) encoding is rejected.
        let mut w = Writer::new();
        let h0 = header(5, 0, 0);
        let enc = h0.encode();
        // Re-encode `fees = 0` as the overlong `0x80 0x00`.
        let fees_at = enc.len() - 8 - 1 - 1 - 1; // epochs_proven(1) generated(1) fees(1)
        w.bytes(&enc[..fees_at]);
        w.bytes(&[0x80, 0x00]);
        w.bytes(&enc[fees_at + 1..]);
        assert_eq!(Header::decode(&w.into_bytes()), Err(DecodeError::Varint));
    }

    #[test]
    fn digest_order_is_element_8_first() {
        use core::cmp::Ordering::{Equal, Greater, Less};
        let mut a = [0u8; DIGEST_BYTES];
        let mut b = [0u8; DIGEST_BYTES];
        a[0] = 9; // element 0
        b[32] = 1; // element 8
        assert_eq!(digest_cmp(&a, &b), Less);
        assert_eq!(digest_cmp(&b, &a), Greater);
        assert_eq!(digest_cmp(&a, &a), Equal);
        // Elements compare as integers (little-endian bytes), not bytewise.
        let mut c = [0u8; DIGEST_BYTES];
        let mut d = [0u8; DIGEST_BYTES];
        c[32] = 0xff; // element 8 = 255
        d[33] = 0x01; // element 8 = 256
        assert_eq!(digest_cmp(&c, &d), Less);
    }

    fn epoch_proof(n_leaves: u64) -> EpochProof {
        EpochProof {
            epoch: 3,
            n_leaves,
            payees: (0..crate::payee::payee_count(n_leaves))
                .map(|i| pd(u8::try_from(i % 7).unwrap_or(0)))
                .collect(),
            proof: Proof {
                system_id: 2,
                bytes: vec![1, 2, 3],
            },
        }
    }

    #[test]
    fn epoch_proof_encoding() {
        // n = 2: two tasks and the root (no chain position, D145).
        let e = epoch_proof(2);
        assert_eq!(e.payees.len(), 3);
        assert_eq!(e.check_form(), Ok(()));
        let b = e.encode();
        // epoch ‖ n_leaves ‖ P(n) × pd ‖ system_id ‖ len ‖ bytes
        assert_eq!(b.len(), 1 + 1 + 3 * 52 + 1 + 1 + 3);
        assert_eq!(EpochProof::decode(&b), Ok(e.clone()));
        // Repeated payees are allowed.
        let same = EpochProof {
            payees: vec![pd(1); 3],
            ..e.clone()
        };
        assert_eq!(EpochProof::decode(&same.encode()), Ok(same));
        // Leaf count bounds: 0 and 2^23 + 1 are malformed, 2^23 is accepted.
        for bad in [0, MAX_LEAF_COUNT + 1, u64::MAX] {
            let x = EpochProof {
                n_leaves: bad,
                ..e.clone()
            };
            assert!(x.check_form().is_err());
            assert!(EpochProof::decode(&x.encode()).is_err(), "n = {bad}");
        }
        let max_n = epoch_proof(MAX_LEAF_COUNT);
        assert_eq!(max_n.payees.len(), MAX_PAYEE_POSITIONS);
        assert_eq!(EpochProof::decode(&max_n.encode()), Ok(max_n));
        // Too few or too many payees for n_leaves: the bytes do not parse.
        let short = EpochProof {
            payees: e.payees[..2].to_vec(),
            ..e.clone()
        };
        assert!(short.check_form().is_err());
        assert!(EpochProof::decode(&short.encode()).is_err());
        // One entry more (the former chain position) does not parse either.
        let mut long = e.clone();
        long.payees.push(pd(9));
        assert!(long.check_form().is_err());
        assert!(EpochProof::decode(&long.encode()).is_err());
        // A non-canonical pd makes the object malformed.
        let mut nc = e.clone();
        nc.payees[1][..4].copy_from_slice(&crate::field::P.to_le_bytes());
        assert!(nc.check_form().is_err());
        assert_eq!(
            EpochProof::decode(&nc.encode()),
            Err(DecodeError::NonCanonical)
        );
        // Proof length bound.
        let mut big = e.clone();
        big.proof.bytes = vec![0; usize::try_from(MAX_EPOCH_PROOF_BYTES).unwrap_or(0) + 1];
        assert!(big.check_form().is_err());
        assert!(matches!(
            EpochProof::decode(&big.encode()),
            Err(DecodeError::TooLarge { .. })
        ));
        // Largest object (06 §6.7): reached exactly.
        let mut max = epoch_proof(MAX_LEAF_COUNT);
        max.epoch = u64::MAX;
        max.proof.bytes = vec![0; usize::try_from(MAX_EPOCH_PROOF_BYTES).unwrap_or(0)];
        assert_eq!(max.encode().len(), MAX_EPOCH_PROOF_OBJECT_BYTES);
        assert_eq!(
            MAX_EPOCH_PROOF_OBJECT_BYTES,
            10 + 4 + MAX_PAYEE_POSITIONS * 52 + 1 + 4 + 3_955_917
        );
    }

    #[test]
    fn coinbase_claims_and_payee_section() {
        // One claim of n = 1 (P = 2 payee outputs, D145), then a miner output.
        let cb = Coinbase {
            height: 9,
            outputs: vec![
                CoinbaseOutput {
                    pd: pd(1),
                    value: 0,
                },
                CoinbaseOutput {
                    pd: pd(2),
                    value: 300,
                },
                CoinbaseOutput {
                    pd: pd(3),
                    value: 1_000_000,
                },
            ],
            claims: vec![1],
            extra_nonce: vec![1, 2],
        };
        let b = cb.encode();
        assert_eq!(Coinbase::read(&mut Reader::new(&b)), Ok(cb.clone()));
        assert_eq!(cb.n_payees(), 2);
        // n_claims (1) + n_leaves (1) + outputs (52 + 1) + (52 + 2)
        assert_eq!(cb.payee_section_len(), 1 + 1 + 53 + 54);
        // Version, height, n_out, miner output, extra nonce.
        assert_eq!(
            b.len() - cb.payee_section_len(),
            1 + 1 + 1 + (52 + 3) + 1 + 2
        );
        let none = Coinbase {
            claims: vec![],
            ..cb.clone()
        };
        assert_eq!(none.payee_section_len(), 1);
        let two = Coinbase {
            claims: vec![2, 200],
            ..cb.clone()
        };
        assert_eq!(
            two.n_payees(),
            crate::payee::payee_count(2) + crate::payee::payee_count(200)
        );
        assert_eq!(Coinbase::read(&mut Reader::new(&two.encode())), Ok(two));
        for bad in [vec![0], vec![MAX_LEAF_COUNT + 1], vec![1; 5]] {
            let c = Coinbase {
                claims: bad,
                ..cb.clone()
            };
            assert!(Coinbase::read(&mut Reader::new(&c.encode())).is_err());
        }
        let ok = Coinbase {
            claims: vec![MAX_LEAF_COUNT; 4],
            ..cb.clone()
        };
        assert_eq!(Coinbase::read(&mut Reader::new(&ok.encode())), Ok(ok));
        // Largest coinbase (03 §3.6): reached exactly.
        let max = Coinbase {
            height: u64::MAX,
            outputs: vec![
                CoinbaseOutput {
                    pd: [0; WIDE_BYTES],
                    value: u64::MAX
                };
                1024
            ],
            claims: vec![MAX_LEAF_COUNT; 4],
            extra_nonce: vec![0; 64],
        };
        assert_eq!(max.encode().len(), MAX_COINBASE_BYTES);
        assert_eq!(
            MAX_COINBASE_BYTES,
            1 + 10 + 2 + 1024 * 62 + 1 + 4 * 4 + 1 + 64
        );
    }

    #[test]
    fn header_body_witness_roundtrip() {
        let h = header(4_000_000, 7, 1u128 << 70);
        assert_eq!(Header::decode(&h.encode()), Ok(h));
        let body = BlockBody {
            coinbase: Coinbase {
                height: 12,
                outputs: vec![
                    CoinbaseOutput {
                        pd: [8; WIDE_BYTES],
                        value: 5,
                    },
                    CoinbaseOutput {
                        pd: [7; WIDE_BYTES],
                        value: 35_000_000_000_000,
                    },
                ],
                claims: vec![7],
                extra_nonce: vec![9; 64],
            },
            txs: vec![
                tx(Shape::TwoToTwo, true, false),
                tx(Shape::EightToTwo, false, true),
            ],
            epoch_proofs: vec![epoch_proof(7)],
        };
        assert_eq!(BlockBody::decode(&body.encode()), Ok(body));
        let ws = vec![
            Witness {
                proofs: vec![Proof {
                    system_id: 1,
                    bytes: vec![0; 1000]
                }]
            };
            3
        ];
        assert_eq!(decode_witnesses(&encode_witnesses(&ws), 3), Ok(ws));
    }

    #[test]
    fn coinbase_limits() {
        let mut cb = Coinbase {
            height: 1,
            outputs: vec![],
            claims: vec![],
            extra_nonce: vec![0; 65],
        };
        assert!(
            BlockBody::decode(
                &BlockBody {
                    coinbase: cb.clone(),
                    txs: vec![],
                    epoch_proofs: vec![]
                }
                .encode()
            )
            .is_err()
        );
        cb.extra_nonce.truncate(64);
        assert!(
            BlockBody::decode(
                &BlockBody {
                    coinbase: cb,
                    txs: vec![],
                    epoch_proofs: vec![]
                }
                .encode()
            )
            .is_ok()
        );
    }
}
