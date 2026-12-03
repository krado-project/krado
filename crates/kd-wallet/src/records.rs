//! Database records and their binary encodings (wallet-internal, versioned by the database).

use kd_consensus::econ::EconTip;
use kd_core::channel::ChannelKey;
use kd_core::types::{Digest, WideDigest};
use kd_core::wire::{DecodeError, Reader, Result, Writer};
use ruint::aliases::U256;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Largest variable-length field in a record.
const MAX_FIELD: usize = 16 * 1024 * 1024;

fn opt_u64(w: &mut Writer, v: Option<u64>) {
    match v {
        Some(x) => {
            w.u8(1);
            w.u64_le(x);
        }
        None => w.u8(0),
    }
}

fn read_opt_u64(r: &mut Reader<'_>) -> Result<Option<u64>> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.u64_le()?)),
        _ => Err(DecodeError::Invalid("option flag")),
    }
}

fn u32w(w: &mut Writer, v: u32) {
    w.bytes(&v.to_le_bytes());
}

fn read_u32(r: &mut Reader<'_>) -> Result<u32> {
    Ok(u32::from_le_bytes(r.array()?))
}

fn opt_u32(w: &mut Writer, v: Option<u32>) {
    opt_u64(w, v.map(u64::from));
}

fn read_opt_u32(r: &mut Reader<'_>) -> Result<Option<u32>> {
    read_opt_u64(r)?
        .map(|x| u32::try_from(x).map_err(|_| DecodeError::Invalid("u32")))
        .transpose()
}

fn read_len(r: &mut Reader<'_>) -> Result<usize> {
    usize::try_from(r.varint_max("list length", MAX_FIELD as u64)?)
        .map_err(|_| DecodeError::Invalid("length"))
}

/// The payment destination a note commits to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Dest {
    /// Subaddress `i` (`pd_{a,i}`).
    Sub(u32),
    /// Deposit address `j` (`pd'_{a,j}`).
    Deposit(u32),
    /// Internal change destination (`pd_int`).
    Internal,
    /// Mining destination `j` (`pd_{a,j}` of the mining key, 02 §2.7, D167).
    Mining(u32),
}

impl Dest {
    fn write(self, w: &mut Writer) {
        match self {
            Dest::Sub(i) => {
                w.u8(0);
                u32w(w, i);
            }
            Dest::Deposit(j) => {
                w.u8(1);
                u32w(w, j);
            }
            Dest::Internal => w.u8(2),
            Dest::Mining(j) => {
                w.u8(3);
                u32w(w, j);
            }
        }
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        match r.u8()? {
            0 => Ok(Dest::Sub(read_u32(r)?)),
            1 => Ok(Dest::Deposit(read_u32(r)?)),
            2 => Ok(Dest::Internal),
            3 => Ok(Dest::Mining(read_u32(r)?)),
            _ => Err(DecodeError::Invalid("dest")),
        }
    }
}

/// Where a note came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Coinbase output `index` of block `height`.
    Coinbase {
        /// Block height.
        height: u64,
        /// Output index.
        index: u32,
    },
    /// Output `index` of transaction `txid`, received over `(channel, n)`.
    Output {
        /// Transaction id.
        txid: [u8; 32],
        /// Output index (0 or 1).
        index: u8,
        /// Incoming channel id.
        channel: [u8; 32],
        /// Counter.
        n: u32,
    },
}

/// A received note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteRec {
    /// Value.
    pub value: u64,
    /// `pd`.
    pub pd: Digest,
    /// `rho` (also the key of the record).
    pub rho: Digest,
    /// `rcm`.
    pub rcm: Digest,
    /// `cm`.
    pub cm: WideDigest,
    /// Destination kind.
    pub dest: Dest,
    /// Origin.
    pub source: Source,
    /// Height of the block that carried the output.
    pub height: u64,
    /// Leaf position (coinbase notes get theirs at maturity).
    pub position: Option<u64>,
    /// Nullifier (needs `nk`: FVK or spending key).
    pub nf: Option<Digest>,
    /// `(height, txid)` of the spending transaction.
    pub spent: Option<(u64, [u8; 32])>,
}

impl NoteRec {
    /// Encode.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64_le(self.value);
        w.bytes(&self.pd);
        w.bytes(&self.rho);
        w.bytes(&self.rcm);
        w.bytes(&self.cm);
        self.dest.write(&mut w);
        match self.source {
            Source::Coinbase { height, index } => {
                w.u8(0);
                w.u64_le(height);
                u32w(&mut w, index);
            }
            Source::Output {
                txid,
                index,
                channel,
                n,
            } => {
                w.u8(1);
                w.bytes(&txid);
                w.u8(index);
                w.bytes(&channel);
                u32w(&mut w, n);
            }
        }
        w.u64_le(self.height);
        opt_u64(&mut w, self.position);
        match &self.nf {
            Some(nf) => {
                w.u8(1);
                w.bytes(nf);
            }
            None => w.u8(0),
        }
        match &self.spent {
            Some((h, txid)) => {
                w.u8(1);
                w.u64_le(*h);
                w.bytes(txid);
            }
            None => w.u8(0),
        }
        w.into_bytes()
    }

    /// Decode.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let value = r.u64_le()?;
        let pd = r.array()?;
        let rho = r.array()?;
        let rcm = r.array()?;
        let cm = r.array()?;
        let dest = Dest::read(&mut r)?;
        let source = match r.u8()? {
            0 => Source::Coinbase {
                height: r.u64_le()?,
                index: read_u32(&mut r)?,
            },
            1 => Source::Output {
                txid: r.array()?,
                index: r.u8()?,
                channel: r.array()?,
                n: read_u32(&mut r)?,
            },
            _ => return Err(DecodeError::Invalid("source")),
        };
        let height = r.u64_le()?;
        let position = read_opt_u64(&mut r)?;
        let nf = match r.u8()? {
            0 => None,
            1 => Some(r.array()?),
            _ => return Err(DecodeError::Invalid("nf flag")),
        };
        let spent = match r.u8()? {
            0 => None,
            1 => Some((r.u64_le()?, r.array()?)),
            _ => return Err(DecodeError::Invalid("spent flag")),
        };
        r.finish()?;
        Ok(Self {
            value,
            pd,
            rho,
            rcm,
            cm,
            dest,
            source,
            height,
            position,
            nf,
            spent,
        })
    }

    /// True for change and other self-channel notes.
    pub fn is_change(&self) -> bool {
        self.dest == Dest::Internal
    }
}

/// Kind of an incoming channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChanKind {
    /// The self (change) channel.
    SelfChannel,
    /// Deposit address `j`.
    Deposit(u32),
    /// A contact channel to subaddress `sub`, opened by a first contact in `fc_txid`.
    Contact {
        /// Subaddress index.
        sub: u32,
        /// First-contact transaction.
        fc_txid: [u8; 32],
        /// First-contact output index.
        fc_index: u8,
    },
}

/// An incoming (or self) channel in the tag index. `Debug` redacts `K`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelRec {
    /// Kind.
    pub kind: ChanKind,
    /// Channel secret `K`.
    pub key: ChannelKey,
    /// The `pd` its notes commit to.
    pub pd: Digest,
    /// Destination kind of that `pd`.
    pub dest: Dest,
    /// Tags `tag_n` for all `n < range_end` are in the tag index.
    pub range_end: u32,
    /// Highest counter with a verified output on chain.
    pub max_seen: Option<u32>,
}

impl ChannelRec {
    /// Encode.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self.kind {
            ChanKind::SelfChannel => w.u8(0),
            ChanKind::Deposit(j) => {
                w.u8(1);
                u32w(&mut w, j);
            }
            ChanKind::Contact {
                sub,
                fc_txid,
                fc_index,
            } => {
                w.u8(2);
                u32w(&mut w, sub);
                w.bytes(&fc_txid);
                w.u8(fc_index);
            }
        }
        w.bytes(self.key.as_bytes());
        w.bytes(&self.pd);
        self.dest.write(&mut w);
        u32w(&mut w, self.range_end);
        opt_u32(&mut w, self.max_seen);
        w.into_bytes()
    }

    /// Decode.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let kind = match r.u8()? {
            0 => ChanKind::SelfChannel,
            1 => ChanKind::Deposit(read_u32(&mut r)?),
            2 => ChanKind::Contact {
                sub: read_u32(&mut r)?,
                fc_txid: r.array()?,
                fc_index: r.u8()?,
            },
            _ => return Err(DecodeError::Invalid("channel kind")),
        };
        let key = ChannelKey::from_bytes(r.array()?);
        let pd = r.array()?;
        let dest = Dest::read(&mut r)?;
        let range_end = read_u32(&mut r)?;
        let max_seen = read_opt_u32(&mut r)?;
        r.finish()?;
        Ok(Self {
            kind,
            key,
            pd,
            dest,
            range_end,
            max_seen,
        })
    }
}

/// The first contact that opened an outgoing contact channel. `Debug` redacts `eseed`; it is
/// zeroised on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct FcRef {
    /// Transaction id.
    pub txid: [u8; 32],
    /// Output index.
    pub index: u8,
    /// `eseed` (payment proofs, 07 §7.5).
    pub eseed: [u8; 64],
}

impl FcRef {
    pub(crate) fn outpoint(&self) -> [u8; 33] {
        let mut bytes = [0; 33];
        bytes[..32].copy_from_slice(&self.txid);
        bytes[32] = self.index;
        bytes
    }
}

impl std::fmt::Debug for FcRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FcRef")
            .field("txid", &hex::encode(self.txid))
            .field("index", &self.index)
            .field("eseed", &"<redacted>")
            .finish()
    }
}

/// Kind of an outgoing channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutKind {
    /// Contact channel to a full address.
    Contact,
    /// Deposit address.
    Deposit,
}

/// An outgoing channel (payer side; local contact list). `Debug` redacts `K`, the address
/// payload (a deposit address is a channel secret) and the first-contact `eseed`; secrets are
/// zeroised on drop.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct OutChannelRec {
    /// Kind.
    #[zeroize(skip)]
    pub kind: OutKind,
    /// `K`.
    pub key: ChannelKey,
    /// Recipient `pd`.
    pub pd: Digest,
    /// Recipient address payload (1248-byte full address or 64-byte deposit address).
    pub address: Vec<u8>,
    /// Opening first contact (contact channels).
    pub fc: Option<FcRef>,
    /// Out-tags for all `n < tags_end` are indexed.
    pub tags_end: u32,
    /// Historical deposit-counter watermark, including observations on displaced branches.
    /// It prevents reuse but is not evidence of confirmation (07 §7.3, D327).
    pub history_max: Option<u32>,
}

impl std::fmt::Debug for OutChannelRec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutChannelRec")
            .field("kind", &self.kind)
            .field("key", &self.key)
            .field("pd", &hex::encode(self.pd))
            .field("address_len", &self.address.len())
            .field("fc", &self.fc)
            .field("tags_end", &self.tags_end)
            .field("history_max", &self.history_max)
            .finish()
    }
}

impl OutChannelRec {
    /// Encode.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(match self.kind {
            OutKind::Contact => 0,
            OutKind::Deposit => 1,
        });
        w.bytes(self.key.as_bytes());
        w.bytes(&self.pd);
        w.var_bytes(&self.address);
        match &self.fc {
            Some(fc) => {
                w.u8(1);
                w.bytes(&fc.txid);
                w.u8(fc.index);
                w.bytes(&fc.eseed);
            }
            None => w.u8(0),
        }
        u32w(&mut w, self.tags_end);
        opt_u32(&mut w, self.history_max);
        w.into_bytes()
    }

    /// Decode.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let kind = match r.u8()? {
            0 => OutKind::Contact,
            1 => OutKind::Deposit,
            _ => return Err(DecodeError::Invalid("out kind")),
        };
        let key = ChannelKey::from_bytes(r.array()?);
        let pd = r.array()?;
        let address = r.var_bytes("address", 4096)?.to_vec();
        let fc = match r.u8()? {
            0 => None,
            1 => Some(FcRef {
                txid: r.array()?,
                index: r.u8()?,
                eseed: r.array()?,
            }),
            _ => return Err(DecodeError::Invalid("fc flag")),
        };
        let tags_end = read_u32(&mut r)?;
        let history_max = read_opt_u32(&mut r)?;
        r.finish()?;
        Ok(Self {
            kind,
            key,
            pd,
            address,
            fc,
            tags_end,
            history_max,
        })
    }
}

/// A list of `(channel id, n)` (tag-index value).
pub fn encode_tag_list(list: &[([u8; 32], u32)]) -> Vec<u8> {
    let mut w = Writer::new();
    w.varint(list.len() as u64);
    for (c, n) in list {
        w.bytes(c);
        u32w(&mut w, *n);
    }
    w.into_bytes()
}

/// Decode a tag list.
pub fn decode_tag_list(b: &[u8]) -> Result<Vec<([u8; 32], u32)>> {
    let mut r = Reader::new(b);
    let n = read_len(&mut r)?;
    let mut out = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        out.push((r.array()?, read_u32(&mut r)?));
    }
    r.finish()?;
    Ok(out)
}

/// The header quantities of a processed block that the wallet's header checks need (module
/// `headers`): the inputs of the rolling windows of 05 §5.8, the compact economic state after
/// the block (05 §5.7, `kd_consensus::econ::EconTip`) and the cumulative work of 05 §5.5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderFacts {
    /// Header `weight`.
    pub weight: u64,
    /// `LTW(h)`, the long-term weight of the block (05 §5.8).
    pub ltw: u64,
    /// The economic state after the block: `G`, `epochs_proven`, `AGG` of the unclaimed
    /// epochs.
    pub econ: EconTip,
    /// Cumulative work `Σ floor(2^256 / (target + 1))` of the blocks `1 … h` (05 §5.5).
    pub work: U256,
}

/// A processed block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockRec {
    /// Block id.
    pub id: [u8; 32],
    /// Note-tree root after the block.
    pub note_root: WideDigest,
    /// Number of leaves after the block.
    pub size: u64,
    /// Header timestamp.
    pub timestamp: u64,
    /// Header quantities for the header checks.
    pub hdr: HeaderFacts,
}

impl BlockRec {
    /// Encode.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.bytes(&self.id);
        w.bytes(&self.note_root);
        w.u64_le(self.size);
        w.u64_le(self.timestamp);
        w.u64_le(self.hdr.weight);
        w.u64_le(self.hdr.ltw);
        w.bytes(&self.hdr.work.to_le_bytes::<32>());
        self.hdr.econ.write(&mut w);
        w.into_bytes()
    }

    /// Decode.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let rec = Self {
            id: r.array()?,
            note_root: r.array()?,
            size: r.u64_le()?,
            timestamp: r.u64_le()?,
            hdr: HeaderFacts {
                weight: r.u64_le()?,
                ltw: r.u64_le()?,
                work: U256::from_le_bytes(r.array::<32>()?),
                econ: EconTip::read(&mut r)?,
            },
        };
        r.finish()?;
        Ok(rec)
    }
}

/// Coinbase of one block: all commitments (inserted at maturity) and the own outputs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CbRec {
    /// Commitments in output order.
    pub cms: Vec<WideDigest>,
    /// Own outputs: `(index, rho)`.
    pub own: Vec<(u32, Digest)>,
}

impl CbRec {
    /// Encode.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.varint(self.cms.len() as u64);
        for c in &self.cms {
            w.bytes(c);
        }
        w.varint(self.own.len() as u64);
        for (k, rho) in &self.own {
            u32w(&mut w, *k);
            w.bytes(rho);
        }
        w.into_bytes()
    }

    /// Decode.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let n = read_len(&mut r)?;
        let mut cms = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            cms.push(r.array()?);
        }
        let n = read_len(&mut r)?;
        let mut own = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            own.push((read_u32(&mut r)?, r.array()?));
        }
        r.finish()?;
        Ok(Self { cms, own })
    }
}

/// Encode a list of wide digests (commitment log).
pub fn encode_wide_list(list: &[WideDigest]) -> Vec<u8> {
    let mut w = Writer::new();
    w.varint(list.len() as u64);
    for c in list {
        w.bytes(c);
    }
    w.into_bytes()
}

/// Decode a list of wide digests.
pub fn decode_wide_list(b: &[u8]) -> Result<Vec<WideDigest>> {
    let mut r = Reader::new(b);
    let n = read_len(&mut r)?;
    let mut out = Vec::with_capacity(n.min(1 << 16));
    for _ in 0..n {
        out.push(r.array()?);
    }
    r.finish()?;
    Ok(out)
}

/// Status of a sent transaction (local view; inclusion is derived from the chain).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SentStatus {
    /// Built (counters reserved), not yet handed to the node.
    Built,
    /// Accepted by the node.
    Broadcast,
    /// Rejected by the node.
    Failed,
    /// Abandoned by the user before broadcast.
    Abandoned,
}

/// Role of an output of a sent transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutRole {
    /// Payment to a recipient.
    Payment,
    /// Change (self channel).
    Change,
}

/// `Debug` form of a user-supplied address string: deposit addresses (`kdd…`) are channel
/// secrets (02 §2.5) and are not printed.
pub fn redact_address(s: &str) -> String {
    if s.trim_start().to_ascii_lowercase().starts_with("kdd") {
        "<deposit address>".to_string()
    } else {
        s.to_string()
    }
}

/// One output of a sent transaction. `Debug` redacts a deposit-address recipient.
#[derive(Clone, PartialEq, Eq)]
pub struct SentOutput {
    /// Output index in the transaction.
    pub index: u8,
    /// Role.
    pub role: OutRole,
    /// Value.
    pub value: u64,
    /// Channel id (outgoing channel for payments, self channel for change).
    pub channel: [u8; 32],
    /// Counter.
    pub n: u32,
    /// Recipient as given by the user (empty for change).
    pub recipient: String,
}

impl std::fmt::Debug for SentOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SentOutput")
            .field("index", &self.index)
            .field("role", &self.role)
            .field("value", &self.value)
            .field("channel", &hex::encode(self.channel))
            .field("n", &self.n)
            .field("recipient", &redact_address(&self.recipient))
            .finish()
    }
}

/// A transaction this wallet built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentRec {
    /// Encoded transaction.
    pub tx: Vec<u8>,
    /// Encoded witness.
    pub witness: Vec<u8>,
    /// Anchor height.
    pub anchor: u64,
    /// Note-tree root of the anchor (the transaction is dead if the chain no longer has it).
    pub anchor_root: WideDigest,
    /// `rho` of the real inputs.
    pub inputs: Vec<Digest>,
    /// Implied fee.
    pub fee: u64,
    /// Outputs.
    pub outputs: Vec<SentOutput>,
    /// Status.
    pub status: SentStatus,
    /// The transaction may have reached the network: set before its first send, never cleared
    /// by a transport error or rejection. Only a record that never attempted a send may
    /// release its counters on abandonment (07 §7.3, D219).
    pub public: bool,
    /// The transaction spends from an authorized account and its signing request went to the
    /// signer (set before the request): its counters are never released, whatever its fate,
    /// since a leaf of the signing key may have been used for it (07 §7.13, restore floor).
    pub signed: bool,
}

impl SentRec {
    /// An interrupted write-ahead build that was never available to broadcast.
    pub(crate) fn incomplete_build(&self) -> bool {
        self.status == SentStatus::Built && !self.public && self.witness.is_empty()
    }

    /// Whether this record's counters are still reserved.
    pub fn holds_reservation(&self) -> bool {
        self.public
            || self.signed
            || matches!(self.status, SentStatus::Built | SentStatus::Broadcast)
    }
}

impl SentRec {
    /// Encode.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.var_bytes(&self.tx);
        w.var_bytes(&self.witness);
        w.u64_le(self.anchor);
        w.bytes(&self.anchor_root);
        w.varint(self.inputs.len() as u64);
        for i in &self.inputs {
            w.bytes(i);
        }
        w.u64_le(self.fee);
        w.varint(self.outputs.len() as u64);
        for o in &self.outputs {
            w.u8(o.index);
            w.u8(match o.role {
                OutRole::Payment => 0,
                OutRole::Change => 1,
            });
            w.u64_le(o.value);
            w.bytes(&o.channel);
            u32w(&mut w, o.n);
            w.var_bytes(o.recipient.as_bytes());
        }
        w.u8(match self.status {
            SentStatus::Built => 0,
            SentStatus::Broadcast => 1,
            SentStatus::Failed => 2,
            SentStatus::Abandoned => 3,
        });
        // Flags: bit 0 `public`, bit 1 `signed` (records before authorized accounts: 0 or 1).
        w.u8(u8::from(self.public) | (u8::from(self.signed) << 1));
        w.into_bytes()
    }

    /// Decode.
    pub fn decode(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let tx = r.var_bytes("tx", MAX_FIELD)?.to_vec();
        let witness = r.var_bytes("witness", MAX_FIELD)?.to_vec();
        let anchor = r.u64_le()?;
        let anchor_root = r.array()?;
        let n = read_len(&mut r)?;
        let mut inputs = Vec::with_capacity(n.min(8));
        for _ in 0..n {
            inputs.push(r.array()?);
        }
        let fee = r.u64_le()?;
        let n = read_len(&mut r)?;
        let mut outputs = Vec::with_capacity(n.min(2));
        for _ in 0..n {
            let index = r.u8()?;
            let role = match r.u8()? {
                0 => OutRole::Payment,
                1 => OutRole::Change,
                _ => return Err(DecodeError::Invalid("role")),
            };
            let value = r.u64_le()?;
            let channel = r.array()?;
            let n = read_u32(&mut r)?;
            let recipient = String::from_utf8(r.var_bytes("recipient", 8192)?.to_vec())
                .map_err(|_| DecodeError::Invalid("recipient"))?;
            outputs.push(SentOutput {
                index,
                role,
                value,
                channel,
                n,
                recipient,
            });
        }
        let status = match r.u8()? {
            0 => SentStatus::Built,
            1 => SentStatus::Broadcast,
            2 => SentStatus::Failed,
            3 => SentStatus::Abandoned,
            _ => return Err(DecodeError::Invalid("status")),
        };
        let flags = r.u8()?;
        if flags > 3 {
            return Err(DecodeError::Invalid("public flag"));
        }
        let (public, signed) = (flags & 1 == 1, flags & 2 == 2);
        r.finish()?;
        Ok(Self {
            tx,
            witness,
            anchor,
            anchor_root,
            inputs,
            fee,
            outputs,
            status,
            public,
            signed,
        })
    }
}

/// `u32` value helpers for counter tables.
pub fn encode_u32(v: u32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

/// Decode a `u32`.
pub fn decode_u32(b: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(
        b.try_into().map_err(|_| DecodeError::Invalid("u32"))?,
    ))
}

/// `u64` value helper.
pub fn decode_u64(b: &[u8]) -> Result<u64> {
    Ok(u64::from_le_bytes(
        b.try_into().map_err(|_| DecodeError::Invalid("u64"))?,
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips() {
        let n = NoteRec {
            value: 5,
            pd: [1; 32],
            rho: [2; 32],
            rcm: [3; 32],
            cm: [4; 40],
            dest: Dest::Deposit(7),
            source: Source::Output {
                txid: [5; 32],
                index: 1,
                channel: [6; 32],
                n: 9,
            },
            height: 10,
            position: Some(11),
            nf: Some([7; 32]),
            spent: Some((12, [8; 32])),
        };
        assert_eq!(NoteRec::decode(&n.encode()), Ok(n));
        let c = ChannelRec {
            kind: ChanKind::Contact {
                sub: 3,
                fc_txid: [1; 32],
                fc_index: 0,
            },
            key: ChannelKey::from_bytes([0xc1; 32]),
            pd: [3; 32],
            dest: Dest::Sub(3),
            range_end: 20,
            max_seen: Some(0),
        };
        assert_eq!(ChannelRec::decode(&c.encode()), Ok(c.clone()));
        let o = OutChannelRec {
            kind: OutKind::Contact,
            key: ChannelKey::from_bytes([0xc2; 32]),
            pd: [2; 32],
            address: vec![0xa7; 1248],
            fc: Some(FcRef {
                txid: [4; 32],
                index: 1,
                eseed: [0xe5; 64],
            }),
            tags_end: 3,
            history_max: Some(4),
        };
        assert_eq!(OutChannelRec::decode(&o.encode()), Ok(o.clone()));
        // Debug output never shows K, the address payload or eseed.
        let dbg = format!("{c:?}{o:?}{:?}", o.fc);
        assert_eq!(redact_address(" KDDT1qqq"), "<deposit address>");
        assert_eq!(redact_address("kdft1qqq"), "kdft1qqq");
        let so = SentOutput {
            index: 0,
            role: OutRole::Payment,
            value: 1,
            channel: [0; 32],
            n: 0,
            recipient: "kddt1secretsecret".into(),
        };
        assert!(!format!("{so:?}").contains("secret"));
        for secret in [
            "193, 193", "194, 194", "167, 167", "229, 229", "c1c1", "c2c2", "a7a7", "e5e5",
        ] {
            assert!(!dbg.contains(secret), "{secret} in {dbg}");
        }

        let s = SentRec {
            tx: vec![1, 2],
            witness: vec![3],
            anchor: 4,
            anchor_root: [9; 40],
            inputs: vec![[5; 32]],
            fee: 6,
            outputs: vec![SentOutput {
                index: 0,
                role: OutRole::Payment,
                value: 7,
                channel: [8; 32],
                n: 9,
                recipient: "kdf1...".into(),
            }],
            status: SentStatus::Broadcast,
            public: true,
            signed: false,
        };
        assert_eq!(SentRec::decode(&s.encode()), Ok(s.clone()));
        let mut bad = s.encode();
        bad.push(2);
        assert!(SentRec::decode(&bad).is_err());
        // The `signed` flag (bit 1 of the flags byte); a record of an earlier version (flags 0
        // or 1) decodes with `signed = false`; flags above 3 are rejected.
        let mut signed = s.clone();
        signed.signed = true;
        signed.public = false;
        signed.status = SentStatus::Abandoned;
        assert!(signed.holds_reservation());
        assert_eq!(SentRec::decode(&signed.encode()), Ok(signed.clone()));
        let mut old = signed.encode();
        *old.last_mut().unwrap() = 0;
        let old = SentRec::decode(&old).unwrap();
        assert!(!old.signed && !old.public && !old.holds_reservation());
        let mut bad = signed.encode();
        *bad.last_mut().unwrap() = 4;
        assert!(SentRec::decode(&bad).is_err());
        let l = vec![([1; 32], 4), ([2; 32], 5)];
        assert_eq!(decode_tag_list(&encode_tag_list(&l)), Ok(l));
        let cb = CbRec {
            cms: vec![[1; 40]],
            own: vec![(0, [2; 32])],
        };
        assert_eq!(CbRec::decode(&cb.encode()), Ok(cb));
        assert!(NoteRec::decode(&[0; 3]).is_err());
    }
}
