//! The native model of the item stream of an epoch (spec 04 §4.5.2–4.5.3, D87): packing v1 of
//! the epoch's units into leaves, the execution of every item on the native state, and the leaf
//! witnesses with the running-state digests `D_j` at the leaf boundaries.
//!
//! The state is held in the consensus structures (`kd_core::tree::Frontier`,
//! `kd_consensus::imt::NullifierTree`, `kd_consensus::cbq::CoinbaseQueue`), so its roots agree
//! with consensus by construction; the item accumulator `acc` is kept in its circuit form
//! ([`AccW`]). Every rule the leaf circuits enforce is checked natively first and fails with
//! [`EpochError::Invalid`] naming the height, the rule and the values, so an epoch the circuits
//! would refuse is refused here. Negative tests may switch single rules off ([`Options`]) to
//! obtain witnesses that violate exactly that rule.
//!
//! Leaves are streamed to a sink in order; only the current leaf witness is held in memory
//! (besides the leaf descriptors of packing v1 and the `D_j`, a few dozen bytes per leaf).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use kd_consensus::cbq::{CBQ_SLOTS, CoinbaseQueue, queue_digest};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::imt::{NF_CAPACITY, NF_TREE_DEPTH, NullifierTree};
use kd_consensus::params::{COINBASE_MATURITY, MAX_COINBASE_OUTPUTS, MAX_EPOCH_PAYEES, Params};
use kd_consensus::sigma::StateVector;
use kd_consensus::state::{ConsensusCrypto as _, POOL_ID};
use kd_consensus::weight::{implied_fee, nominal_weight};
use kd_core::tree::{DEPTH as NOTE_DEPTH, Frontier, NotePath, empty_roots};
use kd_core::types::{Digest as Bytes32, MAX_EXTRA_NONCE, WideDigest};
use kd_core::wire::varint_len;
use kd_crypto::poseidon::{DS_CBQ, DS_CBQNODE, DS_CBQSTEP};
use p3_field::PrimeCharacteristicRing;

use crate::config::F;
use crate::error::EpochError;
use crate::leaf::Template;
use crate::native::data::{BlockData, EpochData, Record, TxData};
use crate::native::packing::{self, BlockUnits, UnitKind};
use crate::native::records::RecordTree;
use crate::native::witness::{
    AccW, BoundaryW, CbqPathW, CloseW, CoinbaseItemW, CoinbaseOutW, LeafWitness, MaturedW,
    NfInsertW, NoteAppendW, OpenW, RecordW, RhoW, SigmaW, SlotW, TxW,
};
use crate::statement::{Dig8, Digest, Wide, ZERO, digest_bytes, elements_n, limbs16_u64, s12};
use kd_core::types::Shape;

/// `COINBASE_MATURITY`.
const CM: u64 = COINBASE_MATURITY;
/// Depth of the coinbase-queue tree.
const CBQ_DEPTH: usize = 6;
const _: () = assert!(1 << CBQ_DEPTH == CBQ_SLOTS);
/// `2^32`: capacity of the note tree.
const NOTE_CAPACITY: u64 = 1 << NOTE_DEPTH;

/// One leaf of the epoch with its witness and boundary digests.
#[derive(Clone, Debug)]
pub struct LeafJob {
    /// Index of the leaf (`0 … n(E) − 1`).
    pub index: u64,
    /// The witness.
    pub witness: LeafWitness,
    /// `D_index = D(ρ)` at the start of the leaf.
    pub d_in: Digest,
    /// `D_{index + 1}` at its end.
    pub d_out: Digest,
}

/// The result of a replay.
#[derive(Clone, Debug)]
pub struct Replay {
    /// The epoch `E`.
    pub epoch: u64,
    /// `P_E`.
    pub p: Digest,
    /// `n(E)`.
    pub n: u64,
    /// `D_0 … D_n` (`D_0 = R_{s(E)−1}`, `D_n = R_{last(E)}`).
    pub boundaries: Vec<Digest>,
    /// The template of every leaf.
    pub templates: Vec<Template>,
    /// `last(E)`.
    pub final_height: u64,
    /// `σ_{last(E)}`.
    pub final_sigma: StateVector,
}

/// A native rule that negative tests may switch off ([`Options::unchecked`]); the model then
/// continues with the data as given (04 §4.5.2 item numbers).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Check {
    /// 2.1: `max(0, h − ANCHOR_WINDOW) ≤ a ≤ h − 1`.
    AnchorWindow,
    /// 2.1: `S12(DS_STATE, limbs16_u64(a) ‖ σ_a)` is the `R` of `rec_a`.
    AnchorSigma,
    /// 2.1: the statement's `root` is `σ_a.note_root`.
    AnchorRoot,
    /// 2.3: `pool_id = 1`.
    PoolId,
    /// 2.2: the fee tier exists and `fee = FEE_TIERS[tier] · F_min(a) · nominal_weight < 2^64`.
    Fee,
    /// 2.4: every nullifier is absent (not zero, not spent, not earlier in the block). When
    /// switched off, an impossible insertion yields a witness whose low leaf is the leaf
    /// holding the value (or the sentinel) and leaves the tree unchanged.
    Nullifier,
    /// 3: `n_out ≤ MAX_COINBASE_OUTPUTS`.
    CoinbaseOutputs,
    /// 3, 4: the payee groups (`payee_counts` has `k_h` entries in `1 ..= MAX_EPOCH_PAYEES`
    /// fitting the outputs; group sums equal the payouts; groups complete at `Close`).
    PayeeGroups,
    /// 3: every miner output is at least `MIN_COINBASE_OUTPUT`.
    MinCoinbaseOutput,
    /// 4: `Σ fee = fees_h`.
    Fees,
    /// 4: `Σ v = cb_total(h)`.
    CoinbaseTotal,
    /// 4: the weight equation for `W'_h`.
    Weight,
    /// 4: `|extra_nonce| ≤ 64`.
    ExtraNonce,
    /// 4: `S12(DS_STATE, limbs16_u64(h) ‖ σ_h)` is the `R` of `rec_h`.
    StateRoot,
    /// 1: the maturing commitments re-hash to queue slot `(h − COINBASE_MATURITY) mod 64`.
    Maturity,
}

/// Replay options.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Native rules not enforced (negative tests only).
    pub unchecked: Vec<Check>,
}

/// The values of one block computed from its contents (synthetic epochs fabricate the header
/// records from them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Computed {
    pub height: u64,
    pub fees: u128,
    pub cb_total: u128,
    pub w_prime: u64,
    pub state_root: [u8; kd_core::field::PROOF_DIGEST_BYTES],
}

/// `|Tx::encode()|` of a transaction kind: `3 + 36·n_in + 136 + KEM_CT_BYTES·(fc_0 + fc_1)`
/// (03 §3.5; 36-byte nullifiers, D337; 68-byte plain outputs with 52-byte `cm`, D369).
pub fn tx_len(n_in: usize, first_contact: [bool; 2]) -> u64 {
    let fc = u64::from(first_contact[0]) + u64::from(first_contact[1]);
    // The plain encoding (kd-core `Tx::encode`) plus one ciphertext per first-contact output.
    crate::gadgets::items::plain_tx_len(n_in) + kd_core::types::KEM_CT_BYTES as u64 * fc
}

/// `nominal_weight(kind)` (05 §5.8, `kd_consensus::weight::nominal_weight`) with the consensus
/// constants (`PERM_MULT`, `WITNESS_MAX(shape)`, `WITNESS_DISCOUNT`); `None` unless
/// `n_in ∈ {2, 8}`.
pub fn tx_nominal_weight(n_in: usize, first_contact: [bool; 2]) -> Option<u64> {
    let shape = match n_in {
        2 => 0,
        8 => 1,
        _ => return None,
    };
    let p = Params::mainnet();
    Some(nominal_weight(
        &p,
        tx_len(n_in, first_contact),
        p.witness_max[shape],
    ))
}

/// `FEE_TIERS[tier] · F_min · nominal` if the tier exists and the fee is `< 2^64` (04 §4.5.2
/// item 2.2).
pub fn tx_implied_fee(tier: u8, f_min: u128, nominal: u64) -> Option<u64> {
    implied_fee(&Params::mainnet(), usize::from(tier), f_min, nominal)
        .and_then(|f| u64::try_from(f).ok())
}

fn invalid(height: u64, reason: impl Into<String>) -> EpochError {
    EpochError::Invalid {
        height,
        reason: reason.into(),
    }
}

fn wide_of(height: u64, b: &WideDigest, what: &str) -> Result<Wide, EpochError> {
    elements_n(b).ok_or_else(|| invalid(height, format!("{what} is not canonical")))
}

fn dig8_of(height: u64, b: &Bytes32, what: &str) -> Result<Dig8, EpochError> {
    elements_n(b).ok_or_else(|| invalid(height, format!("{what} is not canonical")))
}

fn f_u32(x: usize) -> F {
    F::from_u32(u32::try_from(x).unwrap_or(u32::MAX))
}

/// `m_h`: the number of commitments maturing in block `h` (`n_out` of block
/// `h − COINBASE_MATURITY`: from the epoch's blocks, or from the pending list of the start
/// queue for blocks before `s(E)`; 0 below maturity).
pub fn maturing_count(data: &EpochData, h: u64) -> u64 {
    if h < CM {
        return 0;
    }
    let j = h - CM;
    let s = data.start_height();
    let n = if j >= s {
        usize::try_from(j - s)
            .ok()
            .and_then(|i| data.blocks.get(i))
            .map(|b| b.coinbase.len())
    } else {
        data.start
            .queue
            .pending()
            .find(|(x, _)| *x == j)
            .map(|(_, cms)| cms.len())
    };
    n.unwrap_or(0) as u64
}

/// The shape of a transaction with `n_in` inputs as packing sees it (8: 8→2, otherwise 2→2;
/// other input counts are refused when the transaction is executed).
fn shape_of(n_in: usize) -> Shape {
    if n_in == 8 {
        Shape::EightToTwo
    } else {
        Shape::TwoToTwo
    }
}

/// What packing v1 sees of the epoch's blocks (`m_h`, the transaction shapes, `o_h`).
pub fn block_units(data: &EpochData) -> Vec<BlockUnits> {
    data.blocks
        .iter()
        .map(|b| BlockUnits {
            n_matured: maturing_count(data, b.height),
            shapes: b
                .txs
                .iter()
                .map(|t| shape_of(t.statement.nullifiers.len()))
                .collect(),
            n_out: b.coinbase.len() as u64,
        })
        .collect()
}

/// `n(E)` from packing v1 alone (`kd_consensus::packing::leaf_count`; no item is executed).
pub fn leaf_count(data: &EpochData) -> u64 {
    packing::leaf_count(&block_units(data))
}

// ---------------------------------------------------------------------------- units

/// A unit of the epoch's item stream, by position (block index `i` in `data.blocks`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit {
    /// The boundary before block `i` (`i = blocks.len()`: after the last block).
    B(usize),
    /// Maturing commitment `j ≥ 2` of block `i`.
    Mat(usize, u64),
    /// Transaction `t` of block `i`.
    Tx(usize, usize, UnitKind),
    /// Coinbase output `k < o − 2` of block `i`.
    Out(usize, u64),
}

impl Unit {
    fn kind(self) -> UnitKind {
        match self {
            Self::B(_) => UnitKind::B,
            Self::Mat(..) | Self::Out(..) => UnitKind::C,
            Self::Tx(_, _, k) => k,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Stage {
    B(usize),
    Mat(usize, u64),
    Tx(usize, usize),
    Out(usize, u64),
    Done,
}

/// The unit sequence, generated lazily.
struct Units<'a> {
    blocks: &'a [BlockData],
    m: Vec<u64>,
    stage: Stage,
    ahead: VecDeque<Unit>,
}

impl<'a> Units<'a> {
    fn new(data: &'a EpochData) -> Self {
        Self {
            blocks: &data.blocks,
            m: data
                .blocks
                .iter()
                .map(|b| maturing_count(data, b.height))
                .collect(),
            stage: Stage::B(0),
            ahead: VecDeque::new(),
        }
    }

    fn generate(&mut self) -> Option<Unit> {
        let n = self.blocks.len();
        loop {
            match self.stage {
                Stage::Done => return None,
                Stage::B(i) => {
                    self.stage = if i < n { Stage::Mat(i, 2) } else { Stage::Done };
                    return Some(Unit::B(i));
                }
                Stage::Mat(i, j) => {
                    if j < self.m.get(i).copied().unwrap_or(0) {
                        self.stage = Stage::Mat(i, j + 1);
                        return Some(Unit::Mat(i, j));
                    }
                    self.stage = Stage::Tx(i, 0);
                }
                Stage::Tx(i, t) => {
                    if let Some(tx) = self.blocks.get(i).and_then(|b| b.txs.get(t)) {
                        self.stage = Stage::Tx(i, t + 1);
                        return Some(Unit::Tx(
                            i,
                            t,
                            UnitKind::of_shape(shape_of(tx.statement.nullifiers.len())),
                        ));
                    }
                    self.stage = Stage::Out(i, 0);
                }
                Stage::Out(i, k) => {
                    let o = self.blocks.get(i).map_or(0, |b| b.coinbase.len() as u64);
                    if k + 2 < o {
                        self.stage = Stage::Out(i, k + 1);
                        return Some(Unit::Out(i, k));
                    }
                    self.stage = Stage::B(i + 1);
                }
            }
        }
    }

    fn peek(&mut self, i: usize) -> Option<Unit> {
        while self.ahead.len() <= i {
            let u = self.generate()?;
            self.ahead.push_back(u);
        }
        self.ahead.get(i).copied()
    }

    fn pop(&mut self) -> Option<Unit> {
        self.peek(0)?;
        self.ahead.pop_front()
    }
}

// ---------------------------------------------------------------------------- the model

/// The open block.
struct Block<'a> {
    idx: usize,
    data: &'a BlockData,
    rec: &'a Record,
    /// The maturing commitments (of block `h − COINBASE_MATURITY`).
    maturing: Vec<WideDigest>,
    /// Group of every coinbase output (`k_h`: miner output), from the coinbase start on.
    groups: Vec<u32>,
    /// The coinbase commitments so far.
    cms: Vec<WideDigest>,
    /// Nullifiers inserted by the block.
    spent: BTreeSet<Bytes32>,
}

struct Model<'a> {
    data: &'a EpochData,
    params: Params,
    unchecked: &'a [Check],
    /// Synthetic epochs: the block values are computed instead of checked against `rec_h`.
    fabricate: bool,
    c: PoseidonCrypto,
    empty: [WideDigest; NOTE_DEPTH + 1],
    rt: RecordTree,
    h: u64,
    frontier: Frontier,
    nf: NullifierTree,
    queue: CoinbaseQueue,
    /// The queue tree in heap layout (`cbq[1]` the root, slot `s` at `CBQ_SLOTS + s`).
    cbq: Vec<Digest>,
    acc: Option<AccW>,
    blk: Option<Block<'a>>,
    /// `σ_h` of the closed heights of the epoch (in-epoch anchors).
    sigmas: BTreeMap<u64, SigmaW>,
    computed: Vec<Computed>,
}

fn cbq_node(l: &Digest, r: &Digest) -> Digest {
    let mut x = l.to_vec();
    x.extend_from_slice(r);
    s12(DS_CBQNODE, &x)
}

impl<'a> Model<'a> {
    fn new(data: &'a EpochData, opts: &'a Options, fabricate: bool) -> Result<Self, EpochError> {
        let s = data.start_height();
        let start_h = s - 1;
        if data.epoch_len == 0 || !(1..256).contains(&data.anchor_window) {
            return Err(invalid(
                s,
                "EPOCH_LEN must be ≥ 1 and ANCHOR_WINDOW in 1 ..= 255",
            ));
        }
        if data.start.height != start_h {
            return Err(invalid(
                data.start.height,
                format!(
                    "start state at height {}, expected s(E) − 1 = {start_h}",
                    data.start.height
                ),
            ));
        }
        let expect = data.last().saturating_add(1).saturating_sub(s);
        if data.blocks.len() as u64 != expect {
            return Err(invalid(
                s,
                format!("{} blocks, the epoch has {expect}", data.blocks.len()),
            ));
        }
        for (i, b) in data.blocks.iter().enumerate() {
            if b.height != s.saturating_add(i as u64) {
                return Err(invalid(
                    b.height,
                    format!("block {i} has height {}", b.height),
                ));
            }
        }
        let params = Params {
            epoch_len: data.epoch_len,
            anchor_window: data.anchor_window,
            ..Params::mainnet()
        };
        let c = PoseidonCrypto;
        let empty = empty_roots(&c);
        let st = &data.start;
        let structures = StateVector {
            note_root: st.notes.root(&c, &empty),
            note_count: st.notes.size(),
            nf_root: st.nullifiers.root(),
            nf_count: st.nullifiers.count(),
            cbq_root: st.queue.root(),
        };
        if structures != st.sigma {
            return Err(invalid(
                start_h,
                "start σ does not match its note and nullifier trees and queue",
            ));
        }
        let mut cbq = vec![ZERO; 2 * CBQ_SLOTS];
        for (s, slot) in cbq[CBQ_SLOTS..].iter_mut().enumerate() {
            let q = st
                .queue
                .slot(s)
                .unwrap_or([0; kd_core::field::PROOF_DIGEST_BYTES]);
            *slot = elements_n(&q)
                .ok_or_else(|| invalid(start_h, "start queue slot is not canonical"))?;
        }
        for i in (1..CBQ_SLOTS).rev() {
            cbq[i] = cbq_node(&cbq[2 * i], &cbq[2 * i + 1]);
        }
        if Some(cbq[1]) != elements_n(&st.queue.root()) {
            return Err(invalid(
                start_h,
                "start queue root does not match its slots",
            ));
        }
        Ok(Self {
            data,
            params,
            unchecked: &opts.unchecked,
            fabricate,
            c,
            empty,
            rt: RecordTree::new(data)?,
            h: start_h,
            frontier: st.notes.clone(),
            nf: st.nullifiers.clone(),
            queue: st.queue.clone(),
            cbq,
            acc: None,
            blk: None,
            sigmas: BTreeMap::new(),
            computed: Vec::new(),
        })
    }

    /// Fails with `reason` unless `ok` or the rule is switched off.
    fn ensure(
        &self,
        ok: bool,
        check: Check,
        reason: impl FnOnce() -> String,
    ) -> Result<(), EpochError> {
        if ok || self.unchecked.contains(&check) {
            Ok(())
        } else {
            Err(invalid(self.h, reason()))
        }
    }

    fn sigma(&self) -> Result<SigmaW, EpochError> {
        let h = self.h;
        Ok(SigmaW {
            note_root: wide_of(h, &self.frontier.root(&self.c, &self.empty), "note root")?,
            note_count: self.frontier.size(),
            nf_root: wide_of(h, &self.nf.root(), "nullifier root")?,
            nf_count: self.nf.count(),
            cbq_root: self.cbq[1],
        })
    }

    fn rho(&self) -> Result<RhoW, EpochError> {
        Ok(RhoW {
            h: self.h,
            sigma: self.sigma()?,
            acc: self.acc,
        })
    }

    fn opening(&self, h: u64) -> Result<RecordW, EpochError> {
        self.rt
            .opening(h)
            .ok_or_else(|| invalid(h, "header record not in P_E"))
    }

    fn record(&self, h: u64) -> Result<&'a Record, EpochError> {
        self.data
            .records
            .get(&h)
            .ok_or_else(|| invalid(h, "header record missing"))
    }

    fn acc_mut(&mut self, item: &str) -> Result<&mut AccW, EpochError> {
        let h = self.h;
        self.acc
            .as_mut()
            .ok_or_else(|| invalid(h, format!("{item} on a closed running state")))
    }

    fn block(&self, item: &str) -> Result<&Block<'a>, EpochError> {
        self.blk
            .as_ref()
            .ok_or_else(|| invalid(self.h, format!("{item} outside a block")))
    }

    fn cbq_path(&self, s: usize) -> CbqPathW {
        let mut i = CBQ_SLOTS + s;
        let siblings = (0..CBQ_DEPTH)
            .map(|_| {
                let sib = self.cbq[i ^ 1];
                i >>= 1;
                sib
            })
            .collect();
        CbqPathW { siblings }
    }

    fn cbq_set(&mut self, s: usize, q: Digest) {
        let mut i = CBQ_SLOTS + s;
        self.cbq[i] = q;
        while i > 1 {
            i >>= 1;
            self.cbq[i] = cbq_node(&self.cbq[2 * i], &self.cbq[2 * i + 1]);
        }
    }

    /// Appends `cm` to the note tree.
    fn append(&mut self, cm: &WideDigest) -> Result<NoteAppendW, EpochError> {
        let h = self.h;
        let _ = wide_of(h, cm, "note commitment")?;
        if self.frontier.size() >= NOTE_CAPACITY {
            return Err(invalid(h, "note tree full (note_count = 2^32)"));
        }
        let path = NotePath::new(&self.frontier, *cm).path(&self.c, &self.empty);
        let siblings = path
            .iter()
            .map(|s| wide_of(h, s, "note-tree node"))
            .collect::<Result<Vec<_>, _>>()?;
        self.frontier
            .append(&self.c, *cm)
            .map_err(|_| invalid(h, "note tree full"))?;
        Ok(NoteAppendW { siblings })
    }

    fn nf_path(&self, i: u64) -> Result<Vec<Wide>, EpochError> {
        (0..NF_TREE_DEPTH)
            .map(|l| {
                wide_of(
                    self.h,
                    &self.nf.node(&self.c, l, (i >> l) ^ 1),
                    "nullifier node",
                )
            })
            .collect()
    }

    /// Inserts nullifier `v` (05 §5.3).
    fn insert_nf(&mut self, v: &Bytes32) -> Result<NfInsertW, EpochError> {
        let h = self.h;
        let _ = dig8_of(h, v, "nullifier")?;
        let n = self.nf.count();
        if n >= NF_CAPACITY {
            return Err(invalid(h, "nullifier tree full (nf_count = 2^40)"));
        }
        if let Some((i, low)) = self.nf.low_leaf(v) {
            let low_siblings = self.nf_path(i)?;
            let mut d = self.nf.begin();
            self.nf
                .insert(&mut d, v)
                .map_err(|e| invalid(h, format!("nullifier insertion: {e}")))?;
            let _ = self.nf.commit(&self.c, d);
            let new_siblings = self.nf_path(n)?;
            if let Some(b) = self.blk.as_mut() {
                b.spent.insert(*v);
            }
            return Ok(NfInsertW {
                low_index: i,
                low_value: dig8_of(h, &low.value, "low leaf")?,
                low_next: dig8_of(h, &low.next, "low leaf")?,
                low_siblings,
                new_siblings,
            });
        }
        let in_block = self.blk.as_ref().is_some_and(|b| b.spent.contains(v));
        self.ensure(false, Check::Nullifier, || {
            if *v == [0; kd_core::field::DIGEST_BYTES] {
                "zero nullifier".into()
            } else if in_block {
                format!("duplicate nullifier within the block: {}", hex32(v))
            } else {
                format!("nullifier already spent: {}", hex32(v))
            }
        })?;
        // Rule switched off: the leaf holding `v` (or the sentinel) as the claimed low leaf.
        let i = self
            .nf
            .leaves()
            .iter()
            .position(|l| l.value == *v)
            .unwrap_or(0) as u64;
        let low = self
            .nf
            .leaf(i)
            .unwrap_or(kd_consensus::imt::NfLeaf::SENTINEL);
        Ok(NfInsertW {
            low_index: i,
            low_value: dig8_of(h, &low.value, "low leaf")?,
            low_next: dig8_of(h, &low.next, "low leaf")?,
            low_siblings: self.nf_path(i)?,
            new_siblings: self.nf_path(n)?,
        })
    }

    // ------------------------------------------------------------------------ items

    /// `Open(h + 1)` for block `idx`.
    fn open(&mut self, idx: usize) -> Result<OpenW, EpochError> {
        let data = self.data;
        if self.acc.is_some() {
            return Err(invalid(self.h, "Open on an open running state"));
        }
        let h = self
            .h
            .checked_add(1)
            .ok_or_else(|| invalid(self.h, "height overflow"))?;
        let b = data
            .blocks
            .get(idx)
            .filter(|b| b.height == h)
            .ok_or_else(|| invalid(h, "no block data for the opened height"))?;
        let rec = self.record(h)?;
        let maturing = self.queue.maturing(h).to_vec();
        let m = maturing.len();
        if m as u64 != maturing_count(data, h) {
            return Err(invalid(
                h,
                "the queue's pending commitments do not match the coinbase of h − COINBASE_MATURITY",
            ));
        }
        if m > MAX_COINBASE_OUTPUTS {
            return Err(invalid(
                h,
                format!("{m} maturing commitments > MAX_COINBASE_OUTPUTS"),
            ));
        }
        let q_mat = if h >= CM {
            let mut x = limbs16_u64(h - CM).to_vec();
            x.push(f_u32(m));
            s12(DS_CBQ, &x)
        } else {
            ZERO
        };
        let m32 = u32::try_from(m).map_err(|_| invalid(h, "maturing count"))?;
        self.h = h;
        self.acc = Some(AccW {
            phase: 1,
            q_mat,
            matured_left: m32,
            ..AccW::default()
        });
        self.blk = Some(Block {
            idx,
            data: b,
            rec,
            maturing,
            groups: Vec::new(),
            cms: Vec::new(),
            spent: BTreeSet::new(),
        });
        Ok(OpenW { m: m32 })
    }

    /// `Matured(cm)`: the next maturing commitment.
    fn matured(&mut self) -> Result<MaturedW, EpochError> {
        let h = self.h;
        let acc = *self
            .acc
            .as_ref()
            .ok_or_else(|| invalid(h, "Matured on a closed running state"))?;
        if acc.phase != 1 || acc.matured_left == 0 {
            return Err(invalid(h, "Matured without a maturing commitment left"));
        }
        let b = self.block("Matured")?;
        let k = b.maturing.len() - acc.matured_left as usize;
        let cm = *b
            .maturing
            .get(k)
            .ok_or_else(|| invalid(h, "maturing commitment index"))?;
        let cmf = wide_of(h, &cm, "maturing commitment")?;
        let append = self.append(&cm)?;
        let a = self.acc_mut("Matured")?;
        let mut x = a.q_mat.to_vec();
        x.extend_from_slice(&cmf);
        a.q_mat = s12(DS_CBQSTEP, &x);
        a.matured_left -= 1;
        Ok(MaturedW { cm: cmf, append })
    }

    /// The anchor state `σ_a`.
    fn sigma_at(&self, a: u64) -> Result<SigmaW, EpochError> {
        if a >= self.data.start_height() {
            return self
                .sigmas
                .get(&a)
                .copied()
                .ok_or_else(|| invalid(self.h, format!("anchor {a} is not a closed height")));
        }
        let s = match self.data.anchor_sigmas.get(&a) {
            Some(s) => *s,
            None if a == self.data.start.height => self.data.start.sigma,
            None => return Err(invalid(self.h, format!("σ_a of anchor height {a} missing"))),
        };
        SigmaW::from_state(&s).ok_or_else(|| invalid(self.h, format!("σ_a of {a} not canonical")))
    }

    /// One transaction (04 §4.5.2 item 2).
    #[allow(clippy::too_many_lines)]
    fn tx(&mut self, t: &TxData, emit: bool) -> Result<Option<Box<TxW>>, EpochError> {
        let h = self.h;
        let acc = *self
            .acc
            .as_ref()
            .ok_or_else(|| invalid(h, "Tx on a closed running state"))?;
        if !(acc.phase == 1 || acc.phase == 2) || acc.matured_left != 0 {
            return Err(invalid(h, "Tx out of phase"));
        }
        let s = &t.statement;
        let n_in = s.nullifiers.len();
        if n_in != 2 && n_in != 8 {
            return Err(invalid(h, format!("transaction with {n_in} inputs")));
        }
        // 2.1: anchor.
        let a = t.anchor_height;
        self.ensure(
            a < h && a >= h.saturating_sub(self.data.anchor_window),
            Check::AnchorWindow,
            || {
                format!(
                    "anchor {a} outside [max(0, h − ANCHOR_WINDOW), h − 1] = [{}, {}]",
                    h.saturating_sub(self.data.anchor_window),
                    h - 1
                )
            },
        )?;
        let anchor = self.opening(a)?;
        let rec_a = self.record(a)?;
        let sigma_a = self.sigma_at(a)?;
        self.ensure(
            elements_n(&rec_a.state_root) == Some(sigma_a.root(a)),
            Check::AnchorSigma,
            || format!("σ_a does not hash to the state root of rec_{a}"),
        )?;
        self.ensure(
            elements_n(&s.root) == Some(sigma_a.note_root),
            Check::AnchorRoot,
            || format!("statement root differs from σ_{a}.note_root"),
        )?;
        self.ensure(s.pool_id == POOL_ID, Check::PoolId, || {
            format!("pool_id {} ≠ {POOL_ID}", s.pool_id)
        })?;
        // 2.2: implied fee.
        let nominal = tx_nominal_weight(n_in, t.first_contact)
            .ok_or_else(|| invalid(h, "transaction shape"))?;
        let fee = tx_implied_fee(t.fee_tier, rec_a.f_min, nominal);
        self.ensure(fee == Some(s.fee), Check::Fee, || match fee {
            Some(f) => format!("fee {} ≠ implied fee {f}", s.fee),
            None => format!(
                "no implied fee < 2^64 for tier {} and F_min({a}) = {}",
                t.fee_tier, rec_a.f_min
            ),
        })?;
        let public_values = kd_circuit::witness::public_values(s)
            .ok_or_else(|| invalid(h, "transaction statement not canonical"))?;
        for cm in &s.cm_out {
            let _ = wide_of(h, cm, "output commitment")?;
        }
        // 2.4, 2.5.
        let mut nfs = Vec::with_capacity(n_in);
        for v in &s.nullifiers {
            nfs.push(self.insert_nf(v)?);
        }
        let c0 = self.append(&s.cm_out[0])?;
        let c1 = self.append(&s.cm_out[1])?;
        let a_mut = self.acc_mut("Tx")?;
        a_mut.fees = a_mut
            .fees
            .checked_add(u128::from(s.fee))
            .ok_or_else(|| invalid(h, "fees_acc ≥ 2^128"))?;
        a_mut.weight = a_mut
            .weight
            .checked_add(nominal)
            .ok_or_else(|| invalid(h, "weight_acc ≥ 2^64"))?;
        a_mut.phase = 2;
        if !emit {
            return Ok(None);
        }
        let proof = kd_circuit::codec::decode_as::<crate::leaf::TxProof>(&t.proof)
            .map_err(|e| invalid(h, format!("transaction proof does not decode: {e}")))?;
        Ok(Some(Box::new(TxW {
            proof: Arc::new(proof),
            public_values,
            anchor,
            sigma_a,
            fee_tier: t.fee_tier,
            first_contact: t.first_contact,
            nfs,
            cms: [c0, c1],
        })))
    }

    /// The coinbase start: `o = n_out`, the groups of the outputs.
    fn coinbase_start(&mut self) -> Result<(), EpochError> {
        let h = self.h;
        let b = self.block("coinbase")?;
        let (o, counts, k_h) = (
            b.data.coinbase.len(),
            b.data.payee_counts.clone(),
            b.rec.payouts.len(),
        );
        self.ensure(o <= MAX_COINBASE_OUTPUTS, Check::CoinbaseOutputs, || {
            format!("{o} coinbase outputs > MAX_COINBASE_OUTPUTS")
        })?;
        self.ensure(counts.len() == k_h, Check::PayeeGroups, || {
            format!("{} payee groups, k_h = {k_h}", counts.len())
        })?;
        let total: u64 = counts.iter().map(|&c| u64::from(c)).sum();
        self.ensure(
            counts
                .iter()
                .all(|&c| (1..=MAX_EPOCH_PAYEES as u64).contains(&u64::from(c)))
                && total <= o as u64,
            Check::PayeeGroups,
            || format!("payee group sizes {counts:?} invalid for {o} outputs"),
        )?;
        let k32 = u32::try_from(k_h).map_err(|_| invalid(h, "k_h"))?;
        let mut groups = Vec::with_capacity(o);
        for (i, &c) in counts.iter().enumerate() {
            let g = u32::try_from(i).unwrap_or(u32::MAX).min(k32);
            groups.extend(std::iter::repeat_n(g, (c as usize).min(o)));
            if groups.len() >= o {
                break;
            }
        }
        groups.truncate(o);
        groups.resize(o, k32);
        let o32 = u32::try_from(o).map_err(|_| invalid(h, "n_out"))?;
        let acc = self.acc_mut("coinbase")?;
        if !(acc.phase == 1 || acc.phase == 2) || acc.matured_left != 0 {
            return Err(invalid(h, "coinbase start out of phase"));
        }
        let mut x = limbs16_u64(h).to_vec();
        x.push(F::from_u32(o32));
        acc.q_new = s12(DS_CBQ, &x);
        acc.matured_left = o32;
        acc.phase = 3;
        if let Some(b) = self.blk.as_mut() {
            b.groups = groups;
        }
        Ok(())
    }

    /// `CoinbaseOut(k, g, pd, v)`.
    fn coinbase_out(&mut self, k: usize) -> Result<CoinbaseOutW, EpochError> {
        let h = self.h;
        if self.acc.is_some_and(|a| a.phase != 3) {
            if k != 0 {
                return Err(invalid(h, "coinbase starts at an output other than 0"));
            }
            self.coinbase_start()?;
        }
        let acc = *self
            .acc
            .as_ref()
            .ok_or_else(|| invalid(h, "CoinbaseOut on a closed running state"))?;
        if acc.matured_left == 0 || acc.out_index as usize != k {
            return Err(invalid(h, format!("CoinbaseOut {k} out of order")));
        }
        let b = self.block("CoinbaseOut")?;
        let (pd, v) = *b
            .data
            .coinbase
            .get(k)
            .ok_or_else(|| invalid(h, "coinbase output index"))?;
        let rec: &'a Record = b.rec;
        let payouts = &rec.payouts;
        let k_h = u32::try_from(payouts.len()).unwrap_or(u32::MAX);
        let g = b.groups.get(k).copied().unwrap_or(k_h);
        let o32 = u32::try_from(b.data.coinbase.len()).unwrap_or(u32::MAX);
        let advance = g > acc.grp;
        let mut a = acc;
        if advance {
            let payout = payouts.get(a.grp as usize).copied();
            self.ensure(
                a.grp_n >= 1 && Some(a.grp_acc) == payout,
                Check::PayeeGroups,
                || {
                    format!(
                        "payee group {} closed with {} outputs summing to {}, payout {payout:?}",
                        a.grp, a.grp_n, a.grp_acc
                    )
                },
            )?;
            a.grp = a.grp.saturating_add(1);
            a.grp_n = 0;
            a.grp_acc = 0;
        }
        if a.grp < k_h {
            a.grp_n += 1;
            self.ensure(
                a.grp_n as usize <= MAX_EPOCH_PAYEES,
                Check::PayeeGroups,
                || {
                    format!(
                        "payee group {} has more than MAX_EPOCH_PAYEES outputs",
                        a.grp
                    )
                },
            )?;
            let s = a.grp_acc.checked_add(v);
            self.ensure(s.is_some(), Check::PayeeGroups, || {
                "payee group sum ≥ 2^64".into()
            })?;
            a.grp_acc = s.unwrap_or(u64::MAX);
        } else {
            let min = self.params.min_coinbase_output;
            self.ensure(v >= min, Check::MinCoinbaseOutput, || {
                format!("miner output {k} of {v} < MIN_COINBASE_OUTPUT = {min}")
            })?;
            let w = self
                .params
                .perm_mult
                .checked_mul(kd_core::field::WIDE_BYTES as u64 + varint_len(v) as u64)
                .and_then(|w| a.weight.checked_add(w))
                .ok_or_else(|| invalid(h, "weight_acc ≥ 2^64"))?;
            a.weight = w;
        }
        let pdf = wide_of(h, &pd, "coinbase pd")?;
        let k32 = u32::try_from(k).map_err(|_| invalid(h, "output index"))?;
        let cm = self.c.coinbase_cm(&pd, v, h, k32);
        let mut x = a.q_new.to_vec();
        x.extend_from_slice(&wide_of(h, &cm, "coinbase commitment")?);
        a.q_new = s12(DS_CBQSTEP, &x);
        a.cb =
            a.cb.checked_add(u128::from(v))
                .ok_or_else(|| invalid(h, "cb_acc ≥ 2^128"))?;
        a.out_index += 1;
        a.matured_left -= 1;
        self.acc = Some(a);
        if let Some(b) = self.blk.as_mut() {
            b.cms.push(cm);
        }
        Ok(CoinbaseOutW {
            n_out: o32,
            advance,
            pd: pdf,
            v,
        })
    }

    /// `Close(h)`.
    #[allow(clippy::too_many_lines)]
    fn close(&mut self) -> Result<CloseW, EpochError> {
        let h = self.h;
        if self.acc.is_some_and(|a| a.phase != 3) {
            if !self.block("Close")?.data.coinbase.is_empty() {
                return Err(invalid(h, "Close before the coinbase outputs"));
            }
            self.coinbase_start()?;
        }
        let a = self
            .acc
            .ok_or_else(|| invalid(h, "Close on a closed running state"))?;
        if a.matured_left != 0 {
            return Err(invalid(h, "Close with coinbase outputs left"));
        }
        let b = self.block("Close")?;
        let rec = b.rec;
        let extra = u64::from(b.data.extra_nonce_len);
        let n_out = b.data.coinbase.len();
        let k_h = u32::try_from(rec.payouts.len()).unwrap_or(u32::MAX);
        let complete = a.grp == k_h
            || (a.grp + 1 == k_h
                && a.grp_n >= 1
                && rec.payouts.get(a.grp as usize) == Some(&a.grp_acc));
        self.ensure(complete, Check::PayeeGroups, || {
            format!(
                "payee groups incomplete at Close: group {} of k_h = {k_h} with {} outputs summing to {}",
                a.grp, a.grp_n, a.grp_acc
            )
        })?;
        self.ensure(extra <= MAX_EXTRA_NONCE as u64, Check::ExtraNonce, || {
            format!("|extra_nonce| = {extra} > 64")
        })?;
        let w_prime = self
            .params
            .perm_mult
            .checked_mul(varint_len(n_out as u64) as u64 + extra)
            .and_then(|x| a.weight.checked_add(x))
            .ok_or_else(|| invalid(h, "weight ≥ 2^64"))?;
        if !self.fabricate {
            self.ensure(a.fees == rec.fees, Check::Fees, || {
                format!("transaction fees {} ≠ fees_h {}", a.fees, rec.fees)
            })?;
            self.ensure(a.cb == rec.cb_total, Check::CoinbaseTotal, || {
                format!("coinbase total {} ≠ cb_total(h) {}", a.cb, rec.cb_total)
            })?;
            self.ensure(w_prime == rec.w_prime, Check::Weight, || {
                format!("weight {w_prime} ≠ W'_h {}", rec.w_prime)
            })?;
        }
        // Item 1: the maturing commitments re-hash to their queue slot.
        let mature_read = if h >= CM {
            let s = slot_of(h - CM);
            self.ensure(self.cbq[CBQ_SLOTS + s] == a.q_mat, Check::Maturity, || {
                format!("maturing commitments do not re-hash to queue slot {s}")
            })?;
            self.cbq_path(s)
        } else {
            self.cbq_path(slot_of(h))
        };
        let ws = slot_of(h);
        let write_old = self.cbq[CBQ_SLOTS + ws];
        let write = self.cbq_path(ws);
        let cms = self
            .blk
            .take()
            .map(|b| b.cms)
            .ok_or_else(|| invalid(h, "Close outside a block"))?;
        if elements_n(&queue_digest(&self.c, h, &cms)) != Some(a.q_new) {
            return Err(invalid(h, "internal: q_h differs from the queue digest"));
        }
        self.cbq_set(ws, a.q_new);
        let _ = self.queue.commit(&self.c, h, cms);
        if elements_n(&self.queue.root()) != Some(self.cbq[1]) {
            return Err(invalid(h, "internal: queue root differs from its slots"));
        }
        self.acc = None;
        let sigma = self.sigma()?;
        let r = sigma.root(h);
        if self.fabricate {
            self.computed.push(Computed {
                height: h,
                fees: a.fees,
                cb_total: a.cb,
                w_prime,
                state_root: digest_bytes(&r),
            });
        } else {
            self.ensure(
                elements_n(&rec.state_root) == Some(r),
                Check::StateRoot,
                || "R_h differs from the state root of rec_h".into(),
            )?;
        }
        self.sigmas.insert(h, sigma);
        Ok(CloseW {
            extra_nonce_len: u32::try_from(extra).unwrap_or(u32::MAX),
            mature_read,
            write_old,
            write,
        })
    }

    /// The boundary unit before block `i`.
    fn boundary(&mut self, i: usize, emit: bool) -> Result<BoundaryW, EpochError> {
        let mut w = BoundaryW::default();
        if i >= 1 {
            if self.blk.as_ref().map(|b| b.idx) != Some(i - 1) {
                return Err(invalid(self.h, "boundary of a block that is not open"));
            }
            if emit {
                w.rec = Some(self.opening(self.h)?);
            }
            let o = self.data.blocks.get(i - 1).map_or(0, |b| b.coinbase.len());
            for (s, k) in (o.saturating_sub(2)..o).enumerate() {
                w.outs[s] = Some(self.coinbase_out(k)?);
            }
            w.close = Some(self.close()?);
        }
        if i < self.data.blocks.len() {
            let open = self.open(i)?;
            w.open = Some(open);
            for s in 0..(open.m as usize).min(2) {
                w.matured[s] = Some(self.matured()?);
            }
        }
        Ok(w)
    }

    /// Executes one unit as the content of one slot.
    fn exec(
        &mut self,
        u: Unit,
        emit: bool,
        coinbase_rec: &mut Option<RecordW>,
    ) -> Result<SlotW, EpochError> {
        let in_block = |m: &Self, i: usize| m.blk.as_ref().map(|b| b.idx) == Some(i);
        match u {
            Unit::B(i) => Ok(SlotW::Boundary(Box::new(self.boundary(i, emit)?))),
            Unit::Mat(i, _) => {
                if !in_block(self, i) {
                    return Err(invalid(self.h, "maturing commitment outside its block"));
                }
                Ok(SlotW::Coinbase(Some(CoinbaseItemW::Matured(
                    self.matured()?,
                ))))
            }
            Unit::Out(i, k) => {
                if !in_block(self, i) {
                    return Err(invalid(self.h, "coinbase output outside its block"));
                }
                if emit && coinbase_rec.is_none() {
                    *coinbase_rec = Some(self.opening(self.h)?);
                }
                let k = usize::try_from(k).map_err(|_| invalid(self.h, "output index"))?;
                Ok(SlotW::Coinbase(Some(CoinbaseItemW::Out(
                    self.coinbase_out(k)?,
                ))))
            }
            Unit::Tx(i, t, _) => {
                let data = self.data;
                let tx = data
                    .blocks
                    .get(i)
                    .and_then(|b| b.txs.get(t))
                    .filter(|_| in_block(self, i))
                    .ok_or_else(|| invalid(self.h, "transaction outside its block"))?;
                Ok(SlotW::Tx(self.tx(tx, emit)?))
            }
        }
    }

    /// Runs the whole stream; with `sink`, emits every leaf.
    fn run(
        &mut self,
        mut sink: Option<&mut dyn FnMut(LeafJob) -> Result<(), EpochError>>,
        emit_from: u64,
    ) -> Result<Replay, EpochError> {
        let has_sink = sink.is_some();
        let data = self.data;
        let p = self.rt.root();
        let mut units = Units::new(data);
        let start = self.rho()?;
        let mut boundaries = vec![start.digest()];
        let mut templates = Vec::new();
        let mut index = 0u64;
        // The leaves of packing v1 (`kd_consensus::packing`); each takes its units first-fit
        // into the template's slots.
        let leaves = packing::pack(&block_units(data));
        for desc in &leaves {
            // Leaves before `emit_from` are executed without building witnesses.
            let emit = has_sink && index >= emit_from;
            let template = packing::template(desc.template);
            let start = if emit { Some(self.rho()?) } else { None };
            let kinds = packing::slots(template);
            let mut slots = Vec::with_capacity(if emit { kinds.len() } else { 0 });
            let mut coinbase_rec = None;
            let mut active = 0usize;
            for &kind in kinds {
                let take =
                    (active as u64) < desc.n_units && units.peek(0).map(Unit::kind) == Some(kind);
                let slot = if take {
                    let u = units
                        .pop()
                        .ok_or_else(|| invalid(self.h, "internal: unit stream"))?;
                    active += 1;
                    self.exec(u, emit, &mut coinbase_rec)?
                } else {
                    inactive(kind)
                };
                if emit {
                    slots.push(slot);
                }
            }
            if active == 0 || active as u64 != desc.n_units {
                return Err(invalid(
                    self.h,
                    "internal: the unit stream differs from packing v1",
                ));
            }
            templates.push(template);
            if self.fabricate {
                index += 1;
                continue;
            }
            let d_out = self.rho()?.digest();
            boundaries.push(d_out);
            if let (Some(sink), Some(start)) = (sink.as_deref_mut(), start) {
                let d_in = start.digest();
                sink(LeafJob {
                    index,
                    witness: LeafWitness {
                        template,
                        epoch: data.epoch,
                        p,
                        start,
                        slots,
                        coinbase_rec,
                    },
                    d_in,
                    d_out,
                })?;
            }
            index += 1;
        }
        if units.peek(0).is_some() || self.acc.is_some() || self.h != data.last() {
            return Err(invalid(self.h, "the stream does not end closed at last(E)"));
        }
        let end = self.sigma()?;
        Ok(Replay {
            epoch: data.epoch,
            p,
            n: index,
            boundaries,
            templates,
            final_height: self.h,
            final_sigma: end.to_state(),
        })
    }
}

/// The queue slot of height `x` (`x mod CBQ_SLOTS`).
fn slot_of(x: u64) -> usize {
    usize::try_from(x % CBQ_SLOTS as u64).unwrap_or(0)
}

fn hex32(v: &Bytes32) -> String {
    v.iter().map(|b| format!("{b:02x}")).collect()
}

fn inactive(kind: UnitKind) -> SlotW {
    match kind {
        UnitKind::B => SlotW::Boundary(Box::default()),
        UnitKind::C => SlotW::Coinbase(None),
        UnitKind::T2 | UnitKind::T8 => SlotW::Tx(None),
    }
}

/// Applies packing v1 to the epoch's unit stream and executes every item (D87) on the native
/// state, emitting one [`LeafJob`] per leaf in order.
pub fn replay(
    data: &EpochData,
    sink: &mut dyn FnMut(LeafJob) -> Result<(), EpochError>,
) -> Result<Replay, EpochError> {
    replay_with(data, &Options::default(), sink)
}

/// [`replay`] with options (negative tests: rules switched off). The sink receives every leaf
/// by value and may alter it before use.
pub fn replay_with(
    data: &EpochData,
    opts: &Options,
    sink: &mut dyn FnMut(LeafJob) -> Result<(), EpochError>,
) -> Result<Replay, EpochError> {
    Model::new(data, opts, false)?.run(Some(sink), 0)
}

/// [`replay`] that builds and emits only the leaves with index `≥ from` (the leaves before
/// it are executed without witnesses): random access to the leaves of an epoch (the aggregator
/// proves the leaves of one subtree at a time). The returned [`Replay`] covers the whole epoch.
pub fn replay_from(
    data: &EpochData,
    from: u64,
    sink: &mut dyn FnMut(LeafJob) -> Result<(), EpochError>,
) -> Result<Replay, EpochError> {
    Model::new(data, &Options::default(), false)?.run(Some(sink), from)
}

/// Executes the epoch without building leaf witnesses (every rule checked, transaction proofs
/// not decoded), with every `D_j`.
pub fn check(data: &EpochData) -> Result<Replay, EpochError> {
    Model::new(data, &Options::default(), false)?.run(None, 0)
}

/// Executes the epoch computing the block values instead of checking them against the records
/// (`fees`, `cb_total`, `W'`, `R_h`; synthetic epochs), with the rules of `opts` switched off.
pub(crate) fn compute(data: &EpochData, opts: &Options) -> Result<Vec<Computed>, EpochError> {
    let mut m = Model::new(data, opts, true)?;
    m.run(None, 0)?;
    Ok(m.computed)
}
