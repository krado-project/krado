//! Synthetic, consistent epochs — **test support** (not used by consensus or the prover).
//!
//! An [`EpochBuilder`] takes a start state, fabricated anchor states before the epoch and, per
//! block, the transactions (statement, proof bytes, tier, kind bits, anchor height), the
//! coinbase outputs with their payee groups and payouts, and `|extra_nonce|`. It runs the
//! native model over the contents and fabricates the header records from the result
//! (`block_id` arbitrary, `R_h` from the computed state, `F_min` as chosen, `W'_h`, `fees_h`,
//! `cb_total(h)` from the contents, the payouts as given), so the returned [`EpochData`]
//! replays without error. `P_E` then follows from the records.
//!
//! Transactions of `kd_circuit::testkit` commit to a random note tree, so they anchor before
//! the epoch at a height `a < s(E) − 1` whose fabricated `σ_a` has the transaction's root
//! ([`EpochBuilder::anchor`]); [`testkit_tx`] builds such a transaction with the implied fee and
//! a real proof. Negative tests alter the built data (one datum each) and replay it, or replay
//! with a rule switched off (`model::Options`) to obtain witnesses that violate exactly that
//! rule.

use std::collections::BTreeMap;

use kd_consensus::cbq::CoinbaseQueue;
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::imt::NullifierTree;
use kd_consensus::sigma::StateVector;
use kd_consensus::state::{ConsensusCrypto as _, genesis_sigma};
use kd_core::tree::{Frontier, empty_roots};
use kd_core::types::{Digest as Bytes32, WideDigest};
use kd_core::witness::TxWitnessData;

use crate::error::EpochError;
use crate::native::data::{BlockData, EpochData, Record, StartState, TxData};
use crate::native::model::{self, Options, tx_implied_fee, tx_nominal_weight};

/// A canonical 9-element digest from a tag (elements `< 2^24`).
pub fn digest(tag: u64) -> Bytes32 {
    let mut d = [0u8; kd_core::field::DIGEST_BYTES];
    for (i, c) in d.chunks_exact_mut(4).enumerate() {
        let x = (tag
            .wrapping_mul(0x9e37_79b9)
            .wrapping_add(i as u64 * 0x1234_5679))
            & 0xff_ffff;
        c.copy_from_slice(&u32::try_from(x).unwrap_or(0).to_le_bytes());
    }
    d
}

/// A canonical 11-element wide digest from a tag (also a payment destination, D338).
pub fn wide(tag: u64) -> WideDigest {
    let mut d = [0u8; kd_core::field::WIDE_BYTES];
    for (i, c) in d.chunks_exact_mut(4).enumerate() {
        let x = (tag
            .wrapping_mul(0x85eb_ca6b)
            .wrapping_add(i as u64 * 0x2545_f491))
            & 0xff_ffff;
        c.copy_from_slice(&u32::try_from(x).unwrap_or(0).to_le_bytes());
    }
    d
}

/// The genesis state (start of epoch 0).
pub fn genesis_start() -> StartState {
    let c = PoseidonCrypto;
    StartState {
        height: 0,
        sigma: genesis_sigma(&c),
        notes: Frontier::default(),
        nullifiers: NullifierTree::new(&c),
        queue: CoinbaseQueue::genesis(&c),
    }
}

/// A consistent state at `height`: `notes` filler commitments, `nullifiers` filler nullifiers,
/// and a queue in which every block `j = 1 … height` had `outputs(j)` coinbase outputs (real
/// coinbase commitments of value 1 000 000 to `digest(j · 4096 + k)`; the last
/// `COINBASE_MATURITY` blocks stay pending).
pub fn synthetic_start(
    height: u64,
    notes: u64,
    nullifiers: u64,
    outputs: impl Fn(u64) -> usize,
) -> Result<StartState, EpochError> {
    let c = PoseidonCrypto;
    let bad = |r: &str| EpochError::Invalid {
        height,
        reason: r.into(),
    };
    let mut queue = CoinbaseQueue::genesis(&c);
    for j in 1..=height {
        let cms: Vec<WideDigest> = (0..outputs(j))
            .map(|k| {
                let k = u32::try_from(k).unwrap_or(u32::MAX);
                c.coinbase_cm(&wide(j * 4096 + u64::from(k)), 1_000_000, j, k)
            })
            .collect();
        let _ = queue.commit(&c, j, cms);
    }
    let mut frontier = Frontier::default();
    for i in 0..notes {
        frontier
            .append(&c, wide(0x5000_0000 + i))
            .map_err(|_| bad("note tree full"))?;
    }
    let mut nf = NullifierTree::new(&c);
    let mut d = nf.begin();
    for i in 0..nullifiers {
        nf.insert(&mut d, &digest(0x7000_0000 + i))
            .map_err(|e| bad(&format!("filler nullifier: {e}")))?;
    }
    let _ = nf.commit(&c, d);
    let empty = empty_roots(&c);
    let sigma = StateVector {
        note_root: frontier.root(&c, &empty),
        note_count: frontier.size(),
        nf_root: nf.root(),
        nf_count: nf.count(),
        cbq_root: queue.root(),
    };
    Ok(StartState {
        height,
        sigma,
        notes: frontier,
        nullifiers: nf,
        queue,
    })
}

/// A fabricated anchor state with the given note root (other fields filler).
pub fn anchor_sigma(note_root: WideDigest, tag: u64) -> StateVector {
    let mut cbq_root = [0u8; kd_core::field::PROOF_DIGEST_BYTES];
    cbq_root[..kd_core::field::WIDE_BYTES].copy_from_slice(&wide(tag ^ 0xc0ff_ee00));
    StateVector {
        note_root,
        note_count: 1000 + tag,
        nf_root: wide(tag ^ 0x0bad_f00d),
        nf_count: 1 + tag,
        cbq_root,
    }
}

/// One block of a scenario.
#[derive(Clone, Debug, Default)]
pub struct SynthBlock {
    /// Transactions in block order.
    pub txs: Vec<TxData>,
    /// Coinbase outputs `(pd, v)`: the payee groups, then the miner outputs.
    pub coinbase: Vec<(WideDigest, u64)>,
    /// Sizes of the payee groups (`k_h` entries).
    pub payee_counts: Vec<u32>,
    /// `payout_0 … payout_{k_h − 1}` of the record.
    pub payouts: Vec<u64>,
    /// `|extra_nonce|`.
    pub extra_nonce_len: u8,
}

impl SynthBlock {
    /// A block with one miner output of `v` to `digest(tag)`.
    pub fn miner(tag: u64, v: u64) -> Self {
        Self {
            coinbase: vec![(wide(tag), v)],
            ..Self::default()
        }
    }

    /// Adds payee group `i` of `n` outputs splitting `payout` (the first output takes the
    /// remainder; zero shares allowed) — call in group order, before miner outputs.
    pub fn payee_group(mut self, tag: u64, n: u32, payout: u64) -> Self {
        let n64 = u64::from(n.max(1));
        let share = payout / n64;
        let first = payout - share * (n64 - 1);
        let at = self.payee_counts.iter().map(|&c| c as usize).sum::<usize>();
        let outs: Vec<(WideDigest, u64)> = (0..n64)
            .map(|j| (wide(tag * 1000 + j), if j == 0 { first } else { share }))
            .collect();
        self.coinbase.splice(at..at, outs);
        self.payee_counts.push(n);
        self.payouts.push(payout);
        self
    }
}

/// Builder of a synthetic epoch.
#[derive(Clone, Debug)]
pub struct EpochBuilder {
    epoch: u64,
    epoch_len: u64,
    anchor_window: u64,
    start: StartState,
    anchors: BTreeMap<u64, StateVector>,
    f_min: BTreeMap<u64, u128>,
    blocks: Vec<SynthBlock>,
}

impl EpochBuilder {
    /// Epoch `epoch` of a chain with these parameters, from `start` (at `s(E) − 1`).
    pub fn new(epoch: u64, epoch_len: u64, anchor_window: u64, start: StartState) -> Self {
        Self {
            epoch,
            epoch_len,
            anchor_window,
            start,
            anchors: BTreeMap::new(),
            f_min: BTreeMap::new(),
            blocks: Vec::new(),
        }
    }

    /// `s(E)`.
    pub fn start_height(&self) -> u64 {
        self.epoch.saturating_mul(self.epoch_len).max(1)
    }

    /// Number of blocks of the epoch.
    pub fn len(&self) -> u64 {
        ((self.epoch + 1) * self.epoch_len).saturating_sub(self.start_height())
    }

    /// Whether the epoch has no blocks.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Fabricates `σ_a` (note root `root`) at a height `a < s(E) − 1` with `F_min(a) = f_min`.
    pub fn anchor(&mut self, a: u64, root: WideDigest, f_min: u128) -> &mut Self {
        self.anchors.insert(a, anchor_sigma(root, a));
        self.f_min.insert(a, f_min);
        self
    }

    /// Sets `F_min(h)` of a record (default 1).
    pub fn f_min(&mut self, h: u64, f_min: u128) -> &mut Self {
        self.f_min.insert(h, f_min);
        self
    }

    /// Appends the next block.
    pub fn block(&mut self, b: SynthBlock) -> &mut Self {
        self.blocks.push(b);
        self
    }

    /// Fills the remaining blocks of the epoch with `f(height)`.
    pub fn fill(&mut self, mut f: impl FnMut(u64) -> SynthBlock) -> &mut Self {
        while (self.blocks.len() as u64) < self.len() {
            let h = self.start_height() + self.blocks.len() as u64;
            self.blocks.push(f(h));
        }
        self
    }

    /// The epoch data with fabricated records (fails if the contents violate a rule that
    /// the records cannot absorb, e.g. a double spend or a wrong implied fee).
    pub fn build(&self) -> Result<EpochData, EpochError> {
        self.build_with(&Options::default())
    }

    /// [`EpochBuilder::build`] with the rules of `opts` switched off while the records are
    /// computed (negative tests: the records are consistent with the violating contents, so
    /// only the switched-off rule is violated).
    pub fn build_with(&self, opts: &Options) -> Result<EpochData, EpochError> {
        let s = self.start_height();
        let first = self.epoch * self.epoch_len;
        let bad = |h: u64, r: String| EpochError::Invalid {
            height: h,
            reason: r,
        };
        if self.blocks.len() as u64 != self.len() {
            return Err(bad(
                s,
                format!(
                    "{} blocks for an epoch of {}",
                    self.blocks.len(),
                    self.len()
                ),
            ));
        }
        if self.anchors.contains_key(&(s - 1)) {
            return Err(bad(
                s - 1,
                "the anchor at s(E) − 1 is the start state".into(),
            ));
        }
        let mut records = BTreeMap::new();
        let block_id = |h: u64| {
            let mut id = [0u8; 48];
            id[..8].copy_from_slice(&h.to_le_bytes());
            id[8..16].copy_from_slice(&self.epoch.to_le_bytes());
            id[47] = 0xb1;
            id
        };
        let filler = anchor_sigma(wide(0xf111), 0xf111);
        for h in first.saturating_sub(self.anchor_window)..s {
            let sigma = if h == s - 1 {
                self.start.sigma
            } else {
                self.anchors.get(&h).copied().unwrap_or(filler)
            };
            records.insert(
                h,
                Record {
                    height: h,
                    block_id: block_id(h),
                    state_root: sigma.root(&PoseidonCrypto, h),
                    f_min: self.f_min.get(&h).copied().unwrap_or(1),
                    w_prime: 0,
                    fees: 0,
                    cb_total: 0,
                    payouts: Vec::new(),
                },
            );
        }
        let mut blocks = Vec::with_capacity(self.blocks.len());
        for (i, b) in self.blocks.iter().enumerate() {
            let h = s + i as u64;
            records.insert(
                h,
                Record {
                    height: h,
                    block_id: block_id(h),
                    state_root: [0; kd_core::field::PROOF_DIGEST_BYTES],
                    f_min: self.f_min.get(&h).copied().unwrap_or(1),
                    w_prime: 0,
                    fees: 0,
                    cb_total: 0,
                    payouts: b.payouts.clone(),
                },
            );
            blocks.push(BlockData {
                height: h,
                txs: b.txs.clone(),
                coinbase: b.coinbase.clone(),
                payee_counts: b.payee_counts.clone(),
                extra_nonce_len: b.extra_nonce_len,
            });
        }
        let mut data = EpochData {
            epoch: self.epoch,
            epoch_len: self.epoch_len,
            anchor_window: self.anchor_window,
            start: self.start.clone(),
            records,
            anchor_sigmas: self.anchors.clone(),
            blocks,
        };
        for v in model::compute(&data, opts)? {
            if let Some(r) = data.records.get_mut(&v.height) {
                r.fees = v.fees;
                r.cb_total = v.cb_total;
                r.w_prime = v.w_prime;
                r.state_root = v.state_root;
            }
        }
        Ok(data)
    }
}

/// A `kd_circuit::testkit` transaction of `n_in → 2` (seed `seed`) with the implied fee of
/// `tier` at `F_min(a) = f_min` (no first contact), anchored at `anchor_height`, without a
/// proof (`proof` empty), and its witness.
pub fn testkit_tx_unproven(
    seed: u64,
    n_in: usize,
    tier: u8,
    f_min: u128,
    anchor_height: u64,
) -> Result<(TxData, TxWitnessData), EpochError> {
    let err = |r: &str| EpochError::Relation(format!("synthetic transaction: {r}"));
    let nominal = tx_nominal_weight(n_in, [false; 2]).ok_or_else(|| err("shape"))?;
    let fee = tx_implied_fee(tier, f_min, nominal).ok_or_else(|| err("fee ≥ 2^64"))?;
    let value = 1u64 << 50;
    let ins: Vec<(u64, bool)> = (0..n_in as u64).map(|k| (value + k, false)).collect();
    let total: u64 = ins.iter().map(|x| x.0).sum();
    let rest = total
        .checked_sub(fee)
        .ok_or_else(|| err("fee above the inputs"))?;
    let t = kd_circuit::testkit::build_tx(seed, &ins, [rest / 3, rest - rest / 3]);
    Ok((
        TxData {
            statement: t.statement,
            anchor_height,
            fee_tier: tier,
            first_contact: [false; 2],
            proof: Vec::new(),
        },
        t.witness,
    ))
}

/// [`testkit_tx_unproven`] with a real V1 proof (insecurely seeded prover: tests only).
pub fn testkit_tx(
    seed: u64,
    n_in: usize,
    tier: u8,
    f_min: u128,
    anchor_height: u64,
) -> Result<TxData, EpochError> {
    let (mut t, w) = testkit_tx_unproven(seed, n_in, tier, f_min, anchor_height)?;
    t.proof = prove(&t, &w)?;
    Ok(t)
}

/// A real Q128 proof of `t`'s statement (insecurely seeded prover: tests only).
pub fn prove(t: &TxData, w: &TxWitnessData) -> Result<Vec<u8>, EpochError> {
    let seed = u64::from_le_bytes(core::array::from_fn(|i| t.statement.txid[i]));
    kd_circuit::StarkProver::with_params(kd_circuit::q128::PARAMS)
        .insecure_seeded(seed)
        .prove_bytes(&t.statement, w)
        .map_err(|e| EpochError::Relation(format!("synthetic transaction proof: {e}")))
}
