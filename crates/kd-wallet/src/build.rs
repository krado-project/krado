//! Spending (07 §7.2, §7.3).
//!
//! 1. Coin selection; one real note → second input is a dummy; more than two → 8→2 padded
//!    with dummies. Input order is random.
//! 2. Anchor: the most recent block with at least 10 confirmations (`tip − 9`).
//! 3. Exactly two outputs: the payment (first contact, contact channel or deposit) and change
//!    on the self channel to `pd_int` (value 0 if there is no change); random output order.
//! 4. Implied fee `FEE_TIERS[tier] · F_min(anchor) · nominal_weight(kind)` from the node's
//!    `get_f_min`. The tier is checked against the node's `min_accept_tier` (06 §6.3) before
//!    anything is reserved or proved: [`crate::TIER_AUTO`] takes
//!    `max(default_tier, min_accept_tier)`, an explicit lower tier fails with
//!    [`WalletError::TierTooLow`] (the node would refuse the transaction).
//! 5. Counters: `next n = 1 + max(seen on chain, seen in the mempool, reserved locally)`,
//!    reserved (persisted) before proving; gap limit `n < confirmed + W/2` (`W_self / 2 = 500`
//!    for the self channel) — contact channels fall back to a new first contact, deposit and
//!    self channels fail with [`WalletError::GapLimit`]; never a counter at or above
//!    [`MAX_CHANNEL_COUNTER`] (2^20, D190) on a payment or on an authorized account's change —
//!    a contact channel then makes a new first contact, a deposit or self channel fails with
//!    [`WalletError::CounterLimit`]. An authorized account
//!    pays a full address by first contact only (D183 as amended 2026-11-16). A reservation is released only for a
//!    transaction that provably never reached the network (proving/verification failed, it
//!    was abandoned before any broadcast attempt, or the node explicitly rejected the first
//!    attempt); see [`SentRec::public`]. Before a deposit channel is first used in a session,
//!    the chain and the mempool are scanned for its tags, so payments made by another wallet
//!    of the same payer (or before a restore) are not reused (07 §7.3).
//! 6. Witness, native constraint check, proof, local verification; broadcast separately.
//!    The implied fee must not exceed [`crate::WalletConfig::max_fee`].
//!
//! Every built transaction carries the [`Summary`] a signer shows (07 §7.14: payments, change,
//! fee tier, implied fee), computed by [`crate::signer::summarize`] from its signing request;
//! an authorized account's signer must return the same one. Before anything is built,
//! [`Wallet::preview_transfer`] and [`Wallet::preview_consolidation`] give the same
//! breakdown of every transaction ([`Breakdown`]) from the same planning and output functions
//! as the build, for the send confirmation.

use std::collections::{HashMap, HashSet};

use kd_consensus::state::POOL_ID;
use kd_core::channel::{
    self, ChannelKey, FIRST_CONTACT_RANDOMNESS_BYTES, channel_output, first_contact_derand,
    open_channel_output,
};
use kd_core::crypto::{digest_bytes, digest_fe, wide_bytes, wide_fe};
use kd_core::ids;
use kd_core::keys::DepositAddress;
use kd_core::note::{nullifier, output_rho};
use kd_core::statement::TxStatement;
use kd_core::tree::DEPTH;
use kd_core::types::{Digest, KEM_CT_BYTES, Output, Shape, Tx, Witness};
use kd_core::witness::{OutputNote, SpendInput, TxWitnessData};
use kd_crypto::address::{self, AddressKind, FullAddress};
use kd_crypto::authsig;
use kd_crypto::poseidon::{self, DS_NK, DigestFe, Fe, P};

use crate::db::{Db, Get, T};
use crate::error::{Result, WalletError};
use crate::notetree::paths_at;
use crate::prover::{check_witness, check_witness_unsigned};
use crate::records::{
    ChannelRec, Dest, FcRef, NoteRec, OutChannelRec, OutKind, OutRole, SentOutput, SentRec,
    SentStatus, decode_tag_list, decode_u32, encode_u32,
};
use crate::scan::{batch_len, extend_out_tags};
use crate::signer::{
    Breakdown, OutputOpening, PaymentChannel, Pays, SigningRequest, Summary, implied_tx_fee,
    summarize,
};
use crate::wallet::{TIER_AUTO, TransferRequest, Wallet, block_rec, chain_tip, chan_id};
use crate::{
    ANCHOR_CONFIRMATIONS, CHANNEL_WINDOW, COUNTER_GAP, MAX_CHANNEL_COUNTER, SELF_COUNTER_GAP,
};

/// A resolved payment destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recipient {
    /// Full address (contact channel or first contact).
    Full(Box<FullAddress>),
    /// Deposit address.
    Deposit(DepositAddress),
}

/// A built (and proven) transaction, not yet broadcast unless stated.
#[derive(Clone, Debug)]
pub struct PendingTx {
    /// Transaction id.
    pub txid: [u8; 32],
    /// The transaction.
    pub tx: Tx,
    /// Its witness.
    pub witness: Witness,
    /// The statement it was proven against.
    pub statement: TxStatement,
    /// Implied fee.
    pub fee: u64,
    /// Value of the payment output (0 for a self-payment: consolidation).
    pub amount: u64,
    /// Number of real (non-dummy) inputs.
    pub inputs: usize,
    /// Index of the payment output (the other one is change).
    pub payment_index: u8,
    /// What a signer shows for it (07 §7.14): the summary [`crate::signer::summarize`] gives
    /// for its signing request; an authorized account's signer returned the same.
    pub summary: Summary,
}

fn rand_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|_| WalletError::Randomness)?;
    Ok(b)
}

fn rand_fe() -> Result<Fe> {
    loop {
        let x = u32::from_le_bytes(rand_bytes::<4>()?) & 0x7fff_ffff;
        if let Ok(f) = Fe::new(x) {
            return Ok(f);
        }
    }
}

fn rand_digest() -> Result<DigestFe> {
    let mut d = [Fe::ZERO; 8];
    for x in &mut d {
        *x = rand_fe()?;
    }
    Ok(d)
}

fn rand_below(n: usize) -> Result<usize> {
    let n32 = u32::try_from(n).map_err(|_| WalletError::Invalid("range".into()))?;
    if n32 == 0 {
        return Ok(0);
    }
    let zone = u32::MAX - (u32::MAX % n32);
    loop {
        let x = u32::from_le_bytes(rand_bytes::<4>()?);
        if x < zone {
            return usize::try_from(x % n32).map_err(|_| WalletError::Invalid("range".into()));
        }
    }
}

fn next_counter(vals: &[Option<u32>]) -> u32 {
    vals.iter()
        .flatten()
        .max()
        .map_or(0, |m| m.saturating_add(1))
}

fn deposit_counter(confirmed: Option<u32>, watermark: Option<u32>) -> Result<u32> {
    let n = next_counter(&[confirmed, watermark]);
    if n >= MAX_CHANNEL_COUNTER {
        return Err(WalletError::CounterLimit("deposit"));
    }
    if n >= confirmed.unwrap_or(0).saturating_add(COUNTER_GAP) {
        return Err(WalletError::GapLimit("deposit"));
    }
    Ok(n)
}

/// The exact checked history and its separate non-reuse watermark.
#[derive(Clone, Copy)]
pub(crate) struct DepositHistory {
    tip: (u64, Digest),
    confirmed: Option<u32>,
    observed: Option<u32>,
}

fn get_u32(r: &impl Get, t: T, k: &[u8]) -> Result<Option<u32>> {
    r.get(t, k)?
        .map(|b| decode_u32(&b).map_err(Into::into))
        .transpose()
}

/// A contact counter is usable only with evidence of this exact opening on the checked chain.
fn confirmed_contact_counter(
    r: &impl Get,
    cid: &[u8; 32],
    fc: Option<&FcRef>,
) -> Result<Option<u32>> {
    let Some(fc) = fc else {
        return Ok(None);
    };
    if r.get(T::OutOpened, cid)?.as_deref() != Some(fc.outpoint().as_slice()) {
        return Ok(None);
    }
    get_u32(r, T::OutSeen, cid)
}

/// Serialized size of a transaction (03 §3.5).
fn tx_len(n_in: usize, first_contacts: usize) -> u64 {
    (3 + 32 * n_in + 2 * 56 + KEM_CT_BYTES * first_contacts) as u64
}

/// Highest counters per channel and spent nullifiers seen in the mempool.
type MempoolView = (HashMap<[u8; 32], u32>, HashSet<Digest>);

/// Tags `tag_n` of one channel for `n < end`, for finding its outputs in foreign transactions.
struct TagWindow<'a> {
    k: &'a ChannelKey,
    pd: &'a DigestFe,
    tags: HashMap<[u8; 8], u32>,
    end: u32,
}

impl<'a> TagWindow<'a> {
    fn new(k: &'a ChannelKey, pd: &'a DigestFe, end: u32) -> Result<Self> {
        let mut w = Self {
            k,
            pd,
            tags: HashMap::new(),
            end: 0,
        };
        w.extend_to(end)?;
        Ok(w)
    }

    fn extend_to(&mut self, end: u32) -> Result<()> {
        for n in self.end..end {
            self.tags.insert(channel::tag(self.k, n)?, n);
        }
        self.end = self.end.max(end);
        Ok(())
    }

    /// Highest counter used by an output of `txs` (tag match and verified `cm`); every hit
    /// extends the window to `n + 1 + W` (the recipient's look-ahead).
    fn scan(&mut self, txs: &[Tx]) -> Result<Option<u32>> {
        let mut best: Option<u32> = None;
        loop {
            for tx in txs {
                let Some(nf0) = tx.nullifiers.first().and_then(|nf| digest_fe(nf).ok()) else {
                    continue;
                };
                for (j, o) in tx.outputs.iter().enumerate() {
                    let Some(&n) = self.tags.get(&o.tag) else {
                        continue;
                    };
                    let Ok(cm) = wide_fe(&o.cm) else { continue };
                    let rho = output_rho(&nf0, u32::try_from(j).unwrap_or(0))?;
                    if open_channel_output(self.k, n, self.pd, &rho, &o.enc_v, &cm)?.is_some() {
                        best = Some(best.map_or(n, |b| b.max(n)));
                    }
                }
            }
            let want = best.map_or(0, |b| b.saturating_add(1 + CHANNEL_WINDOW));
            if want <= self.end {
                return Ok(best);
            }
            self.extend_to(want)?;
        }
    }
}

#[allow(clippy::large_enum_variant)]
enum Plan {
    FirstContact(Box<FullAddress>),
    Channel {
        cid: [u8; 32],
        rec: OutChannelRec,
        n: u32,
        new: bool,
    },
    SelfNote,
}

struct Spec {
    /// Recipient, amount, label. With `up_to`, the amount is a cap: the payment is
    /// `min(amount, inputs − fee)` (one transaction of a split payment, 07 §7.2).
    payment: Option<(Recipient, u64, String)>,
    up_to: bool,
    tier: u8,
    inputs: Option<Vec<Digest>>,
    /// The breakdown the user confirmed: the transaction must have exactly this one (checked
    /// before anything is reserved or signed), else [`WalletError::SummaryChanged`].
    expect: Option<Breakdown>,
}

fn dummy_input() -> Result<(SpendInput, Digest)> {
    let sk = rand_digest()?;
    let mut d = [Fe::ZERO; 4];
    for x in &mut d {
        *x = rand_fe()?;
    }
    let rho = rand_digest()?;
    let rcm = rand_digest()?;
    let nk = poseidon::sponge_digest(DS_NK, &sk).map_err(kd_core::crypto::CryptoError::from)?;
    let nf = digest_bytes(&nullifier(&nk, &rho)?);
    let d_bytes: [u8; 16] = poseidon::elements_to_bytes(&d)
        .try_into()
        .map_err(|_| WalletError::Corrupt("diversifier"))?;
    Ok((
        SpendInput {
            sk: digest_bytes(&sk),
            d: d_bytes,
            value: 0,
            rho: digest_bytes(&rho),
            rcm: digest_bytes(&rcm),
            path: vec![[0u8; 40]; DEPTH],
            position: 0,
            dummy: true,
            authorized: false,
        },
        nf,
    ))
}

/// Coin selection: smallest single note, else the largest plus the smallest partner, else up to
/// eight of the largest notes.
fn select(cands: &[NoteRec], amount: u64, fee2: u64, fee8: u64) -> Result<Vec<NoteRec>> {
    let mut sorted: Vec<&NoteRec> = cands.iter().collect();
    sorted.sort_by_key(|n| n.value);
    let need2 = u128::from(amount) + u128::from(fee2);
    if let Some(n) = sorted.iter().find(|n| u128::from(n.value) >= need2) {
        return Ok(vec![(*n).clone()]);
    }
    if let Some((big, rest)) = sorted.split_last()
        && let Some(n) = rest
            .iter()
            .find(|n| u128::from(n.value) + u128::from(big.value) >= need2)
    {
        return Ok(vec![(*big).clone(), (*n).clone()]);
    }
    let need8 = u128::from(amount) + u128::from(fee8);
    let mut acc = 0u128;
    let mut out = Vec::new();
    for n in sorted.iter().rev().take(8) {
        acc += u128::from(n.value);
        out.push((*n).clone());
        if acc >= need8 {
            return Ok(out);
        }
    }
    Err(WalletError::InsufficientFunds {
        need: need2,
        have: cands.iter().map(|n| u128::from(n.value)).sum(),
    })
}

fn div_bytes(d: &[Fe; 4]) -> Result<[u8; 16]> {
    poseidon::elements_to_bytes(d)
        .try_into()
        .map_err(|_| WalletError::Corrupt("diversifier"))
}

/// Implied fees `(2→2, 8→2)` of a transaction with `n_fc` first-contact outputs (05 §5.8).
fn shape_fees(
    params: &kd_consensus::params::Params,
    tier: u8,
    fmin: u128,
    n_fc: usize,
) -> Result<(u64, u64)> {
    if usize::from(tier) >= params.fee_tiers.len() {
        return Err(WalletError::Invalid("fee tier must be 0..=3".into()));
    }
    // The signer's fee function (07 §7.14), so the fee it shows is the one built with.
    let fee_for = |n_in: usize, shape: Shape| -> Result<u64> {
        implied_tx_fee(params, tier, fmin, tx_len(n_in, n_fc), shape)
            .ok_or(WalletError::Invalid("fee overflow".into()))
    };
    Ok((fee_for(2, Shape::TwoToTwo)?, fee_for(8, Shape::EightToTwo)?))
}

/// The payment and the change of a transaction whose inputs are worth `total_in`, with implied
/// fee `fee`, paying `amount` — with `up_to`, at most `amount`: `min(amount, total_in − fee)`
/// (one transaction of a split payment, 07 §7.2). [`Wallet::build`] and the send preview both
/// use it.
fn part_amounts(total_in: u128, amount: u64, fee: u64, up_to: bool) -> Result<(u64, u64)> {
    let amount = if up_to {
        let avail = total_in
            .saturating_sub(u128::from(fee))
            .min(u128::from(amount));
        let a = u64::try_from(avail).unwrap_or(amount);
        if a == 0 {
            return Err(WalletError::InsufficientFunds {
                need: u128::from(fee) + 1,
                have: total_in,
            });
        }
        a
    } else {
        amount
    };
    let need = u128::from(amount) + u128::from(fee);
    if total_in < need {
        return Err(WalletError::InsufficientFunds {
            need,
            have: total_in,
        });
    }
    let change = u64::try_from(total_in - need)
        .map_err(|_| WalletError::Invalid("change exceeds u64".into()))?;
    Ok((amount, change))
}

/// The `pd` a payment to `r` goes to (the address as given; 07 §7.14).
fn recipient_pd(r: &Recipient) -> Digest {
    match r {
        Recipient::Full(a) => a.pd,
        Recipient::Deposit(d) => digest_bytes(&d.pd),
    }
}

/// What the two outputs of a transaction pay, with their values, payment output first: the
/// recipient's `pd` and `amount`, or for a self-payment (`None`: a consolidation) a zero-value
/// note to the account's own change on self counter `n_self + 1`; then the change on
/// `n_self` (D173). The openings of the signing request (07 §7.14) and the send preview both
/// come from this (the preview, before counters are chosen, passes 0: the counters are not
/// part of a [`Breakdown`]).
fn tx_outputs(
    recipient: Option<&Recipient>,
    amount: u64,
    change: u64,
    n_self: u32,
) -> [(Pays, u64); 2] {
    let pay = recipient.map_or(
        Pays::Change {
            n: n_self.saturating_add(1),
        },
        |r| Pays::Recipient(recipient_pd(r)),
    );
    [(pay, amount), (Pays::Change { n: n_self }, change)]
}

/// The breakdown of one planned transaction (what its signer will show).
fn planned_breakdown(
    recipient: Option<&Recipient>,
    amount: u64,
    change: u64,
    tier: u8,
    fee: u64,
) -> Result<Breakdown> {
    Breakdown::of(&tx_outputs(recipient, amount, change, 0), tier, fee)
        .ok_or(WalletError::Invalid("change exceeds u64".into()))
}

/// JSON of one transaction's breakdown, as the wallet RPC and the CLI show it:
/// `{payments: [{address?, pd, amount}], change, tier, fee}` (amounts as decimal strings, `pd`
/// in hex, `address`: the destination as given, if known).
pub fn breakdown_json(b: &Breakdown, address: Option<&str>) -> serde_json::Value {
    let payments: Vec<serde_json::Value> = b
        .payments
        .iter()
        .map(|(pd, v)| {
            let mut p = serde_json::json!({"pd": hex::encode(pd), "amount": v.to_string()});
            if let Some(a) = address {
                p["address"] = serde_json::Value::String(a.trim().to_string());
            }
            p
        })
        .collect();
    serde_json::json!({
        "payments": payments,
        "change": b.change.to_string(),
        "tier": b.tier,
        "fee": b.fee.to_string(),
    })
}

/// JSON of the breakdowns of a batch (a payment, split or not, or a consolidation): `{txs:
/// [breakdown_json], amount, change, fee, tier}` with the totals over all transactions as
/// decimal strings (`tier`: of the first, null if there is none).
pub fn summary_json(txs: &[Breakdown], address: Option<&str>) -> serde_json::Value {
    let amount: u128 = txs.iter().map(Breakdown::amount).sum();
    let change: u128 = txs.iter().map(|b| u128::from(b.change)).sum();
    let fee: u128 = txs.iter().map(|b| u128::from(b.fee)).sum();
    serde_json::json!({
        "txs": txs.iter().map(|b| breakdown_json(b, address)).collect::<Vec<_>>(),
        "amount": amount.to_string(),
        "change": change.to_string(),
        "fee": fee.to_string(),
        "tier": txs.first().map(|b| b.tier),
    })
}

/// Shape for `n` real inputs.
fn shape_of(n: usize) -> Shape {
    if n <= 2 {
        Shape::TwoToTwo
    } else {
        Shape::EightToTwo
    }
}

/// Coin control: exactly the notes `rhos` (1 to 8, distinct, spendable). Frozen notes may be
/// chosen explicitly (freezing only excludes a note from automatic selection).
fn explicit_inputs(cands: &[NoteRec], rhos: &[Digest]) -> Result<Vec<NoteRec>> {
    if rhos.is_empty() || rhos.len() > 8 {
        return Err(WalletError::Invalid("coin control: 1 to 8 inputs".into()));
    }
    let mut v = Vec::new();
    for rho in rhos {
        let n = cands
            .iter()
            .find(|n| &n.rho == rho)
            .ok_or_else(|| WalletError::Invalid("coin control: note not spendable".into()))?;
        if v.iter().any(|x: &NoteRec| x.rho == n.rho) {
            return Err(WalletError::Invalid("coin control: duplicate note".into()));
        }
        v.push(n.clone());
    }
    Ok(v)
}

/// The candidates automatic coin selection may use: those not frozen by the user.
fn unfrozen(r: &impl Get, cands: Vec<NoteRec>) -> Result<Vec<NoteRec>> {
    let frozen = crate::userdata::frozen_set(r)?;
    Ok(cands
        .into_iter()
        .filter(|n| !frozen.contains(&n.rho))
        .collect())
}

/// Default number of transactions of a consolidation request (07 §7.2).
pub const CONSOLIDATE_DEFAULT_TXS: usize = 4;

/// A consolidation request (07 §7.2, D182; as Monero's `sweep_all` to one's own address and
/// `sweep_below`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Consolidation {
    /// At most this many transactions; `None`: as many as the notes need ("everything").
    pub max_txs: Option<usize>,
    /// Only notes worth less than this (strictly, as `sweep_below`); `None`: any value.
    pub below: Option<u64>,
}

impl Default for Consolidation {
    /// [`CONSOLIDATE_DEFAULT_TXS`] transactions of the smallest notes, any value.
    fn default() -> Self {
        Self {
            max_txs: Some(CONSOLIDATE_DEFAULT_TXS),
            below: None,
        }
    }
}

impl Consolidation {
    /// Everything: no limit on the number of transactions, any value.
    pub fn everything() -> Self {
        Self {
            max_txs: None,
            below: None,
        }
    }

    fn check(&self) -> Result<()> {
        if self.max_txs == Some(0) {
            return Err(WalletError::Invalid(
                "consolidation: at least 1 transaction".into(),
            ));
        }
        if self.below == Some(0) {
            return Err(WalletError::Invalid(
                "consolidation: the amount notes must be below is 0".into(),
            ));
        }
        Ok(())
    }

    fn limit(&self) -> usize {
        self.max_txs.unwrap_or(usize::MAX)
    }
}

/// A fee quote for a payment (07 §7.2 step 5): nothing is reserved, proved or broadcast.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeQuote {
    /// Fee tier the transaction would use (the resolved one for [`crate::TIER_AUTO`]).
    pub tier: u8,
    /// Implied fee of the (first) transaction that would be built.
    pub fee: u64,
    /// Its shape.
    pub shape: Shape,
    /// Its number of real inputs.
    pub inputs: usize,
    /// The payment output would be a first contact (no usable contact channel yet).
    pub first_contact: bool,
    /// The largest amount payable to this destination with this tier in one transaction:
    /// `inputs − fee`, maximised over the number of (unfrozen) inputs, at most 8; under coin
    /// control, for exactly the given inputs (at most 8 of them).
    pub max_amount: u64,
    /// Number of transactions of the payment (1 unless it is split, 07 §7.2).
    pub txs: usize,
    /// Total implied fee of all of them.
    pub total_fee: u128,
    /// Total number of real inputs of all of them.
    pub total_inputs: usize,
    /// The largest amount payable to this destination by a split payment ("send
    /// everything", 07 §7.2, D182): all (unfrozen, or coin-controlled) notes, the largest first,
    /// eight per transaction, without the notes that add less than the fee they cost.
    pub max_amount_total: u64,
}

/// A payment as the send confirmation shows it before anything is built
/// ([`Wallet::preview_transfer`]): the fee quote and, for every transaction in the order they
/// would be built, what its signer will show ([`Breakdown`]: the [`Summary`] without `txid`
/// and output order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendPreview {
    /// The quote ([`Wallet::estimate_fee_split`]).
    pub quote: FeeQuote,
    /// One breakdown per transaction.
    pub txs: Vec<Breakdown>,
}

/// One planned transaction of a split payment: its inputs, what it pays and its fee.
#[derive(Clone, Debug)]
struct Part {
    notes: Vec<NoteRec>,
    pay: u64,
    fee: u64,
}

fn sum_values(ns: &[NoteRec]) -> u128 {
    ns.iter().map(|n| u128::from(n.value)).sum()
}

/// Plan a split payment (07 §7.2, D182) over `pool`: `amount`, or with `None` everything, in
/// as many transactions as needed (no cap, as Monero's `create_transactions_2`). Greedy: while
/// the rest does not fit one transaction (the usual selection, or exactly the remaining
/// coin-controlled notes if `exact` and there are at most eight), a transaction spends the
/// eight largest notes left and pays all of them but its fee. Fails with
/// [`WalletError::InsufficientFunds`] if all notes together cannot pay `amount`.
fn plan_split(
    pool: &[NoteRec],
    amount: Option<u64>,
    fee2: u64,
    fee8: u64,
    exact: bool,
) -> Result<Vec<Part>> {
    let fee_of = |n: usize| if n <= 2 { fee2 } else { fee8 };
    // Zero-value notes (the change of a payment without change, consolidations) never add
    // anything but would turn a 2→2 into an 8→2 and raise the fee. Coin control (`exact`)
    // spends exactly the chosen notes.
    let mut pool: Vec<NoteRec> = pool
        .iter()
        .filter(|n| exact || n.value > 0)
        .cloned()
        .collect();
    pool.sort_by_key(|n| std::cmp::Reverse(n.value));
    let have = sum_values(&pool);
    // The number of the largest notes of `ns` (sorted, at most 8) that pays the most after
    // its fee, and that payment (0 if none pays anything); fewer on a tie, as `single_max`.
    // With `exact`, all of `ns`.
    let best_prefix = |ns: &[NoteRec]| -> (usize, u128) {
        if exact {
            let pay = sum_values(ns).saturating_sub(u128::from(fee_of(ns.len())));
            return if pay > 0 { (ns.len(), pay) } else { (0, 0) };
        }
        let mut best = (0, 0u128);
        let mut s = 0u128;
        for (i, n) in ns.iter().enumerate() {
            s += u128::from(n.value);
            let pay = s.saturating_sub(u128::from(fee_of(i + 1)));
            if pay > best.1 {
                best = (i + 1, pay);
            }
        }
        best
    };
    // The largest notes first, up to eight per transaction (as many as pay the most: small
    // notes that cost more in fee than they add are left out), as long as one pays anything.
    let mut max_parts = Vec::new();
    let mut rest: &[NoteRec] = &pool;
    while !rest.is_empty() {
        let chunk = &rest[..rest.len().min(8)];
        let (k, pay) = best_prefix(chunk);
        if k == 0 {
            break;
        }
        max_parts.push(Part {
            notes: chunk[..k].to_vec(),
            pay: u64::try_from(pay).unwrap_or(u64::MAX),
            fee: fee_of(k),
        });
        if k < chunk.len() {
            // The notes left out are worth less than the fee they add; the rest is smaller.
            break;
        }
        rest = &rest[k..];
    }
    let Some(amount) = amount else {
        if max_parts.is_empty() {
            return Err(WalletError::InsufficientFunds {
                need: u128::from(fee2) + 1,
                have,
            });
        }
        return Ok(max_parts);
    };
    let payable: u128 = max_parts.iter().map(|p| u128::from(p.pay)).sum();
    if u128::from(amount) > payable {
        let fees: u128 = max_parts.iter().map(|p| u128::from(p.fee)).sum();
        return Err(WalletError::InsufficientFunds {
            need: u128::from(amount) + fees.max(u128::from(fee2)),
            have,
        });
    }
    let mut parts = Vec::new();
    let mut rem = amount;
    while rem > 0 {
        let fits = if exact && pool.len() <= 8 {
            (sum_values(&pool) >= u128::from(rem) + u128::from(fee_of(pool.len())))
                .then(|| pool.clone())
        } else {
            select(&pool, rem, fee2, fee8).ok()
        };
        if let Some(notes) = fits {
            let fee = fee_of(notes.len());
            parts.push(Part {
                notes,
                pay: rem,
                fee,
            });
            break;
        }
        let (take, _) = best_prefix(&pool[..pool.len().min(8)]);
        if take == 0 {
            return Err(WalletError::InsufficientFunds {
                need: u128::from(rem),
                have,
            });
        }
        let notes: Vec<NoteRec> = pool.drain(..take).collect();
        let fee = fee_of(take);
        let avail = sum_values(&notes).saturating_sub(u128::from(fee));
        let pay = u64::try_from(avail.min(u128::from(rem))).unwrap_or(rem);
        if pay == 0 {
            return Err(WalletError::InsufficientFunds {
                need: u128::from(rem) + u128::from(fee),
                have,
            });
        }
        rem -= pay;
        parts.push(Part { notes, pay, fee });
    }
    Ok(parts)
}

/// The largest single-transaction payment from `pool` (07 §7.2): `inputs − fee` over the
/// number of its largest notes (fewer on a tie), at most 8; with `exact`, all of `pool`.
fn single_max(pool: &[NoteRec], fee2: u64, fee8: u64, exact: bool) -> u64 {
    let fee_of = |n: usize| if n <= 2 { fee2 } else { fee8 };
    let payable = |ns: &[NoteRec]| -> u64 {
        u64::try_from(sum_values(ns).saturating_sub(u128::from(fee_of(ns.len()))))
            .unwrap_or(u64::MAX)
    };
    if exact {
        return if pool.len() <= 8 { payable(pool) } else { 0 };
    }
    let mut sorted = pool.to_vec();
    sorted.sort_by_key(|n| std::cmp::Reverse(n.value));
    sorted.truncate(8);
    (1..=sorted.len())
        .map(|k| payable(&sorted[..k]))
        .max()
        .unwrap_or(0)
}

/// The next consolidation (07 §7.2, D182): the (up to) eight smallest non-zero notes of
/// `free` (only those worth less than `below`, if given) that are worth more than their fee
/// together, at least two. Notes too small to be merged at a gain are skipped: while more than
/// eight candidates are left and the eight smallest are not worth more than their fee, the
/// smallest is left out (the group keeps its 8→2 shape and fee).
fn consolidation_chunk(
    free: &[NoteRec],
    fee2: u64,
    fee8: u64,
    below: Option<u64>,
) -> Option<Vec<NoteRec>> {
    let mut v: Vec<&NoteRec> = free
        .iter()
        .filter(|n| n.value > 0 && below.is_none_or(|b| n.value < b))
        .collect();
    v.sort_by_key(|n| n.value);
    let mut start = 0;
    while v.len().saturating_sub(start) >= 2 {
        let group = &v[start..v.len().min(start + 8)];
        let fee = if group.len() <= 2 { fee2 } else { fee8 };
        let worth: u128 = group.iter().map(|n| u128::from(n.value)).sum();
        if worth > u128::from(fee) {
            return Some(group.iter().map(|n| (*n).clone()).collect());
        }
        if v.len() - start <= 8 {
            break;
        }
        start += 1;
    }
    None
}

/// The consolidations a request would build now over `free` (07 §7.2): each the next
/// [`consolidation_chunk`] of the notes not merged yet, up to `opts`' number of transactions.
fn plan_consolidation(
    free: &[NoteRec],
    fee2: u64,
    fee8: u64,
    opts: &Consolidation,
) -> Vec<Vec<NoteRec>> {
    let mut free = free.to_vec();
    let mut out = Vec::new();
    while out.len() < opts.limit() {
        let Some(notes) = consolidation_chunk(&free, fee2, fee8, opts.below) else {
            break;
        };
        free.retain(|n| !notes.iter().any(|m| m.rho == n.rho));
        out.push(notes);
    }
    out
}

/// What a quote or the next transaction of a split payment needs, at the current synced
/// height.
struct SpendCtx {
    /// The resolved fee tier.
    tier: u8,
    first_contact: bool,
    fee2: u64,
    fee8: u64,
    /// Spendable notes (frozen ones included).
    cands: Vec<NoteRec>,
    /// Spendable notes not frozen by the user (automatic selection).
    free: Vec<NoteRec>,
}

impl SpendCtx {
    /// The notes a split payment may use: `inputs` (coin control) or the unfrozen ones.
    /// `strict`: every coin-controlled note must be spendable now (false while building: the
    /// ones spent by transactions built already are locked).
    fn pool(&self, inputs: Option<&[Digest]>, strict: bool) -> Result<(Vec<NoteRec>, bool)> {
        let Some(rhos) = inputs else {
            return Ok((self.free.clone(), false));
        };
        if strict {
            if rhos.is_empty() {
                return Err(WalletError::Invalid(
                    "coin control: at least 1 input".into(),
                ));
            }
            let set: HashSet<&Digest> = rhos.iter().collect();
            if set.len() != rhos.len() {
                return Err(WalletError::Invalid("coin control: duplicate note".into()));
            }
            if !rhos.iter().all(|r| self.cands.iter().any(|n| &n.rho == r)) {
                return Err(WalletError::Invalid(
                    "coin control: note not spendable".into(),
                ));
            }
        }
        Ok((
            self.cands
                .iter()
                .filter(|n| rhos.contains(&n.rho))
                .cloned()
                .collect(),
            true,
        ))
    }
}

impl Wallet {
    /// Check a requested fee tier without asking the node: 0..=3 or [`TIER_AUTO`].
    fn check_tier(&self, tier: u8) -> Result<()> {
        let n = self.cfg.params.fee_tiers.len();
        if (tier != TIER_AUTO && usize::from(tier) >= n) || usize::from(self.cfg.default_tier) >= n
        {
            return Err(WalletError::Invalid(
                "fee tier must be 0..=3 or auto".into(),
            ));
        }
        Ok(())
    }

    /// The tier to build with (07 §7.2 step 5): [`TIER_AUTO`] →
    /// `max(default_tier, node's min_accept_tier)`; an explicit tier below the node's minimum
    /// fails with [`WalletError::TierTooLow`], and with [`WalletError::NoTierAccepted`] if the
    /// node accepts none, instead of building a transaction it would refuse.
    fn resolve_tier(&self, tier: u8) -> Result<u8> {
        self.check_tier(tier)?;
        let n = self.cfg.params.fee_tiers.len();
        let min = match self.node.min_accept_tier()? {
            Some(m) if usize::from(m) < n => m,
            _ => return Err(WalletError::NoTierAccepted),
        };
        if tier == TIER_AUTO {
            Ok(self.cfg.default_tier.max(min))
        } else if tier < min {
            Err(WalletError::TierTooLow { tier, min })
        } else {
            Ok(tier)
        }
    }

    /// Notes that can be spent at the current anchor: unspent, in the tree at the anchor, not
    /// spent in the mempool, not locked by a pending transaction of this wallet.
    fn spend_candidates(
        &self,
        r: &impl Get,
        tip: u64,
        anchor_size: u64,
        mp_nfs: &HashSet<Digest>,
    ) -> Result<Vec<NoteRec>> {
        let locked: HashSet<Digest> = self.locked_rhos(r, tip)?.into_iter().collect();
        let mut cands = Vec::new();
        for (_, v) in r.all(T::Notes)? {
            let n = NoteRec::decode(&v)?;
            let ok = n.spent.is_none()
                && n.position.is_some_and(|p| p < anchor_size)
                && n.nf.is_some_and(|nf| !mp_nfs.contains(&nf))
                && !locked.contains(&n.rho);
            if ok {
                cands.push(n);
            }
        }
        Ok(cands)
    }

    /// Anchor, fee rule, contact-channel choice and spendable notes at the current synced
    /// height for a payment to `recipient` (`None`: a self-payment) — as [`Wallet::build`]
    /// will see them, without reserving anything.
    fn spend_ctx(&self, recipient: Option<&Recipient>, tier: u8) -> Result<SpendCtx> {
        let params = &self.cfg.params;
        let r = self.db.read()?;
        let (tip, _) = chain_tip(&r)?.ok_or(WalletError::NoAnchor(ANCHOR_CONFIRMATIONS))?;
        let a = tip
            .checked_sub(ANCHOR_CONFIRMATIONS - 1)
            .ok_or(WalletError::NoAnchor(ANCHOR_CONFIRMATIONS))?;
        let anchor = block_rec(&r, a)?.ok_or(WalletError::Corrupt("anchor block"))?;
        let fmin = self.node.f_min(a)?;
        let tier = self.resolve_tier(tier)?;
        let mempool = self.node.mempool()?;
        let (mp_seen, mp_nfs) = self.scan_mempool(&r, &mempool)?;
        let first_contact = match recipient {
            Some(rcpt @ Recipient::Full(_)) => matches!(
                self.plan_payment(&r, rcpt, &mp_seen, &mempool)?,
                Plan::FirstContact(_)
            ),
            _ => false,
        };
        let (fee2, fee8) = shape_fees(params, tier, fmin, usize::from(first_contact))?;
        let cands = self.spend_candidates(&r, tip, anchor.size, &mp_nfs)?;
        let free = unfrozen(&r, cands.clone())?;
        Ok(SpendCtx {
            tier,
            first_contact,
            fee2,
            fee8,
            cands,
            free,
        })
    }

    /// Quote the fee of a payment in one transaction without building it (no sync, no
    /// reservation, no proof): the anchor, fee rule, contact-channel choice and coin selection
    /// of [`Wallet::build_transfer`] at the current synced height. `amount = 0` quotes sending
    /// [`FeeQuote::max_amount`]. [`Wallet::estimate_fee_split`] also quotes payments that need
    /// several transactions.
    pub fn estimate_fee(&self, req: &TransferRequest) -> Result<FeeQuote> {
        self.check_tier(req.tier)?;
        let recipient = self.resolve(&req.destination)?;
        let ctx = self.spend_ctx(Some(&recipient), req.tier)?;
        let (fee2, fee8) = (ctx.fee2, ctx.fee8);
        let fee_of = |n: usize| if n <= 2 { fee2 } else { fee8 };
        let quote = |chosen: &[NoteRec], max_amount: u64, pool: &[NoteRec], exact: bool| {
            let fee = fee_of(chosen.len());
            FeeQuote {
                tier: ctx.tier,
                fee,
                shape: shape_of(chosen.len()),
                inputs: chosen.len(),
                first_contact: ctx.first_contact,
                max_amount,
                txs: 1,
                total_fee: u128::from(fee),
                total_inputs: chosen.len(),
                max_amount_total: plan_split(pool, None, fee2, fee8, exact)
                    .map_or(0, |ps| total_pay(&ps)),
            }
        };
        if let Some(rhos) = &req.inputs {
            let chosen = explicit_inputs(&ctx.cands, rhos)?;
            if u128::from(req.amount) + u128::from(fee_of(chosen.len())) > sum_values(&chosen) {
                return Err(WalletError::InsufficientFunds {
                    need: u128::from(req.amount) + u128::from(fee_of(chosen.len())),
                    have: sum_values(&chosen),
                });
            }
            return Ok(quote(
                &chosen,
                single_max(&chosen, fee2, fee8, true),
                &chosen,
                true,
            ));
        }
        let free = &ctx.free;
        let mut sorted = free.clone();
        sorted.sort_by_key(|n| std::cmp::Reverse(n.value));
        sorted.truncate(8);
        // The largest payable amount over the number of inputs (fewer inputs on a tie).
        let payable = |ns: &[NoteRec]| -> u64 {
            u64::try_from(sum_values(ns).saturating_sub(u128::from(fee_of(ns.len()))))
                .unwrap_or(u64::MAX)
        };
        let best = (1..=sorted.len())
            .max_by_key(|&k| (payable(&sorted[..k]), std::cmp::Reverse(k)))
            .unwrap_or(0);
        let max_amount = payable(&sorted[..best]);
        if req.amount == 0 {
            if max_amount == 0 {
                return Err(WalletError::InsufficientFunds {
                    need: u128::from(fee2),
                    have: sum_values(&sorted),
                });
            }
            return Ok(quote(&sorted[..best], max_amount, free, false));
        }
        let chosen = select(free, req.amount, fee2, fee8)?;
        Ok(quote(&chosen, max_amount, free, false))
    }

    /// Quote a payment that may need several transactions (07 §7.2, split sending, D182): as
    /// [`Wallet::estimate_fee`], but an amount above what one transaction can carry is split
    /// over as many transactions as needed, as [`Wallet::build_transfer_split`] would.
    /// `fee`, `shape` and `inputs` describe the first transaction; `txs`, `total_fee` and
    /// `total_inputs` all of them. `amount = 0` quotes sending everything
    /// ([`FeeQuote::max_amount_total`]). Coin control (`inputs`) may name any number of notes.
    pub fn estimate_fee_split(&self, req: &TransferRequest) -> Result<FeeQuote> {
        Ok(self.preview_transfer(req)?.quote)
    }

    /// The send confirmation of a payment (07 §7.14): [`Wallet::estimate_fee_split`] and,
    /// for each transaction [`Wallet::build_transfer_split`] would build at the current synced
    /// height, the breakdown its signer will show — the payment, the change, the fee tier and
    /// the implied fee, from the same planning and output functions as the build. Nothing is
    /// reserved, proved or broadcast. A payment that fits one transaction previews
    /// [`Wallet::build_transfer`] as well.
    pub fn preview_transfer(&self, req: &TransferRequest) -> Result<SendPreview> {
        self.check_tier(req.tier)?;
        let recipient = self.resolve(&req.destination)?;
        let ctx = self.spend_ctx(Some(&recipient), req.tier)?;
        let (pool, exact) = ctx.pool(req.inputs.as_deref(), true)?;
        let (fee2, fee8) = (ctx.fee2, ctx.fee8);
        let max_amount_total =
            plan_split(&pool, None, fee2, fee8, exact).map_or(0, |ps| total_pay(&ps));
        let parts = plan_split(
            &pool,
            (req.amount != 0).then_some(req.amount),
            fee2,
            fee8,
            exact,
        )?;
        self.check_signing_capacity(parts.len())?;
        let first = parts.first().ok_or(WalletError::InsufficientFunds {
            need: u128::from(fee2) + 1,
            have: sum_values(&pool),
        })?;
        let quote = FeeQuote {
            tier: ctx.tier,
            fee: first.fee,
            shape: shape_of(first.notes.len()),
            inputs: first.notes.len(),
            first_contact: ctx.first_contact,
            max_amount: single_max(&pool, fee2, fee8, exact),
            txs: parts.len(),
            total_fee: parts.iter().map(|p| u128::from(p.fee)).sum(),
            total_inputs: parts.iter().map(|p| p.notes.len()).sum(),
            max_amount_total,
        };
        // As `build_split_parts`: each transaction pays at most what is left.
        let mut rem = total_pay(&parts);
        let mut txs = Vec::with_capacity(parts.len());
        for p in &parts {
            let (pay, change) = part_amounts(sum_values(&p.notes), rem, p.fee, true)?;
            rem = rem.saturating_sub(pay);
            txs.push(planned_breakdown(
                Some(&recipient),
                pay,
                change,
                ctx.tier,
                p.fee,
            )?);
        }
        Ok(SendPreview { quote, txs })
    }

    /// The send confirmation of [`Wallet::build_consolidation`] (07 §7.14): the breakdown of
    /// every consolidation it would build at the current synced height (no payment; the merged
    /// value is change), empty if there is nothing to consolidate. Nothing is built.
    pub fn preview_consolidation(&self, tier: u8, opts: &Consolidation) -> Result<Vec<Breakdown>> {
        opts.check()?;
        self.check_tier(tier)?;
        if !self.keys.material.can_spend() {
            return Err(WalletError::ViewOnly("spending"));
        }
        let ctx = self.spend_ctx(None, tier)?;
        let plan = plan_consolidation(&ctx.free, ctx.fee2, ctx.fee8, opts);
        self.check_signing_capacity(plan.len())?;
        plan.iter()
            .map(|notes| {
                let fee = if notes.len() <= 2 { ctx.fee2 } else { ctx.fee8 };
                let (pay, change) = part_amounts(sum_values(notes), 0, fee, false)?;
                planned_breakdown(None, pay, change, ctx.tier, fee)
            })
            .collect()
    }
}

/// The confirmed breakdown of the `k`-th transaction of a batch (none without a
/// confirmation); one more transaction than confirmed is [`WalletError::SummaryChanged`].
fn expected(confirmed: Option<&[Breakdown]>, k: usize) -> Result<Option<Breakdown>> {
    confirmed
        .map(|c| c.get(k).cloned().ok_or(WalletError::SummaryChanged))
        .transpose()
}

/// A confirmed batch must have exactly the confirmed number of transactions.
fn confirmed_count(confirmed: Option<&[Breakdown]>, built: usize) -> Result<()> {
    match confirmed {
        Some(c) if c.len() != built => Err(WalletError::SummaryChanged),
        _ => Ok(()),
    }
}

/// Total payment of a plan, saturated to `u64`.
fn total_pay(parts: &[Part]) -> u64 {
    u64::try_from(parts.iter().map(|p| u128::from(p.pay)).sum::<u128>()).unwrap_or(u64::MAX)
}

impl Wallet {
    /// Parse a payment destination (a full or deposit address of this wallet's network).
    pub fn resolve(&self, s: &str) -> Result<Recipient> {
        let d = address::decode(s.trim(), P)?;
        if d.network != self.cfg.network {
            return Err(WalletError::Address("address of another network".into()));
        }
        match d.kind {
            AddressKind::Full => Ok(Recipient::Full(Box::new(FullAddress::from_bytes(
                &d.payload, P,
            )?))),
            AddressKind::Deposit => Ok(Recipient::Deposit(DepositAddress::from_bytes(&d.payload)?)),
            _ => Err(WalletError::Address("not a payment address".into())),
        }
    }

    /// Tests only: record counter `n` as the highest one seen on chain on the payer's channels
    /// to `destination` (its deposit channel, or every contact channel to the full address),
    /// so that the next payment uses `n + 1` — what a compromised PC can make a payment do
    /// (D190). The payer's own tag index is taken to start at `n` (not indexed from 0).
    #[cfg(feature = "mock-prover")]
    #[doc(hidden)]
    pub fn test_set_counter_seen(&mut self, destination: &str, n: u32) -> Result<()> {
        let mut recs: Vec<([u8; 32], OutChannelRec)> = Vec::new();
        let r = self.db.read()?;
        match self.resolve(destination)? {
            Recipient::Deposit(dep) => {
                let k = dep.key();
                let cid = chan_id(1, &k);
                let rec = match r.get(T::OutChannels, &cid)? {
                    Some(b) => OutChannelRec::decode(&b)?,
                    None => OutChannelRec {
                        kind: OutKind::Deposit,
                        key: k,
                        pd: digest_bytes(&dep.pd),
                        address: dep.to_bytes().to_vec(),
                        fc: None,
                        tags_end: 0,
                        history_max: None,
                    },
                };
                recs.push((cid, rec));
            }
            Recipient::Full(addr) => {
                let bytes = addr.to_bytes();
                for (k, b) in r.all(T::OutChannels)? {
                    let rec = OutChannelRec::decode(&b)?;
                    if rec.kind == OutKind::Contact && rec.address.as_slice() == bytes.as_slice() {
                        recs.push((k.try_into().map_err(|_| WalletError::Corrupt("cid"))?, rec));
                    }
                }
            }
        }
        drop(r);
        let mut w = self.db.write()?;
        for (cid, mut rec) in recs {
            rec.tags_end = rec.tags_end.max(n);
            w.put_raw(T::OutChannels, &cid, &rec.encode())?;
            w.put_raw(T::OutSeen, &cid, &crate::records::encode_u32(n))?;
        }
        w.commit()
    }

    /// Build, prove and broadcast a payment. Returns the txid.
    pub fn transfer(&mut self, req: &TransferRequest) -> Result<[u8; 32]> {
        let p = self.build_transfer(req)?;
        self.broadcast(&p.txid)
    }

    /// Build and prove a payment without broadcasting it. Its counters are reserved and its
    /// inputs locked; use [`Wallet::broadcast`] or [`Wallet::abandon`].
    pub fn build_transfer(&mut self, req: &TransferRequest) -> Result<PendingTx> {
        if req.amount == 0 {
            return Err(WalletError::Invalid("amount must be positive".into()));
        }
        let recipient = self.resolve(&req.destination)?;
        self.build(Spec {
            payment: Some((recipient, req.amount, req.destination.trim().to_string())),
            tier: req.tier,
            inputs: req.inputs.clone(),
            up_to: false,
            expect: None,
        })
    }

    /// Build and prove a payment that may need several transactions (07 §7.2, split
    /// sending, D182), none broadcast. When the amount needs more inputs than one transaction
    /// takes (8), each transaction spends up to eight of the largest spendable notes (only the
    /// coin-controlled ones if `req.inputs` is set) and pays the recipient all of them but its
    /// own fee, until the rest fits one transaction; there is no limit on the number of
    /// transactions. `amount = 0` sends everything ([`FeeQuote::max_amount_total`], as Monero's
    /// `sweep_all`). Every transaction has its own fee at `req.tier`. All are
    /// built (inputs locked, counters reserved) before any is returned; if one fails, those
    /// built already are abandoned. Broadcast each with [`Wallet::broadcast`] (or abandon
    /// them). The transactions are linkable by their timing.
    pub fn build_transfer_split(&mut self, req: &TransferRequest) -> Result<Vec<PendingTx>> {
        self.build_split(req, None)
    }

    /// [`Wallet::build_transfer_split`] of a payment whose preview the user confirmed
    /// ([`Wallet::preview_transfer`], 07 §7.14): after the sync the preview is computed again
    /// and must equal `confirmed` before anything is built, and every transaction must have its
    /// confirmed breakdown before it is reserved or signed. On a difference (the chain, the fee
    /// rule or the spendable notes changed since the preview) nothing is signed for it, the
    /// ones built already are abandoned and the error is [`WalletError::SummaryChanged`]:
    /// preview again.
    pub fn build_transfer_split_confirmed(
        &mut self,
        req: &TransferRequest,
        confirmed: &[Breakdown],
    ) -> Result<Vec<PendingTx>> {
        self.build_split(req, Some(confirmed))
    }

    fn build_split(
        &mut self,
        req: &TransferRequest,
        confirmed: Option<&[Breakdown]>,
    ) -> Result<Vec<PendingTx>> {
        self.check_tier(req.tier)?;
        if !self.keys.material.can_spend() {
            return Err(WalletError::ViewOnly("spending"));
        }
        let recipient = self.resolve(&req.destination)?;
        self.sync()?;
        if let Recipient::Deposit(dep) = &recipient {
            self.deposit_history(dep)?;
        }
        if let Some(c) = confirmed
            && self.preview_transfer(req)?.txs != c
        {
            return Err(WalletError::SummaryChanged);
        }
        let mut built = Vec::new();
        let res = self
            .build_split_parts(&recipient, req, confirmed, &mut built)
            .and_then(|()| confirmed_count(confirmed, built.len()));
        self.finish_batch(res, built)
    }

    fn check_signing_capacity(&self, needed: usize) -> Result<()> {
        if let Some(status) = self.signer_spend_status()?
            && u64::try_from(needed).map_or(true, |n| n > status.remaining)
        {
            return Err(WalletError::SigningCapacity {
                needed,
                remaining: status.remaining,
            });
        }
        Ok(())
    }

    /// Build the transactions of a split payment one by one into `built`, re-planning the
    /// rest before each (the fee rule and the spendable notes may change while proving).
    fn build_split_parts(
        &mut self,
        recipient: &Recipient,
        req: &TransferRequest,
        confirmed: Option<&[Breakdown]>,
        built: &mut Vec<PendingTx>,
    ) -> Result<()> {
        let label = req.destination.trim().to_string();
        let inputs = req.inputs.as_deref();
        let ctx = self.spend_ctx(Some(recipient), req.tier)?;
        let (pool, exact) = ctx.pool(inputs, true)?;
        let send_max = req.amount == 0;
        let plan = plan_split(
            &pool,
            (!send_max).then_some(req.amount),
            ctx.fee2,
            ctx.fee8,
            exact,
        )?;
        let planned = plan.len();
        // Do not spend the last leaves on a prefix of a plan we cannot finish.
        // A failed build may abandon those transactions, but cannot reclaim their leaves.
        self.check_signing_capacity(planned)?;
        let mut rem = total_pay(&plan);
        let mut next = plan.into_iter().next();
        while rem > 0 && !(send_max && built.len() >= planned) {
            let part = match next.take() {
                Some(p) => p,
                None => {
                    let ctx = self.spend_ctx(Some(recipient), req.tier)?;
                    let (pool, exact) = ctx.pool(inputs, false)?;
                    let plan = if send_max {
                        match plan_split(&pool, None, ctx.fee2, ctx.fee8, exact) {
                            Ok(p) => p,
                            // Nothing payable is left (the fee rose): what was built is the
                            // maximum now.
                            Err(WalletError::InsufficientFunds { .. }) => break,
                            Err(e) => return Err(e),
                        }
                    } else {
                        plan_split(&pool, Some(rem), ctx.fee2, ctx.fee8, exact)?
                    };
                    plan.into_iter()
                        .next()
                        .ok_or(WalletError::Corrupt("empty split plan"))?
                }
            };
            let p = self.build(Spec {
                payment: Some((recipient.clone(), rem, label.clone())),
                up_to: true,
                tier: req.tier,
                inputs: Some(part.notes.iter().map(|n| n.rho).collect()),
                expect: expected(confirmed, built.len())?,
            })?;
            rem = rem.saturating_sub(p.amount);
            built.push(p);
        }
        Ok(())
    }

    /// Build and prove consolidations (07 §7.2, D182), none broadcast: each spends up to
    /// eight of the smallest spendable, unfrozen non-zero notes (with `opts.below`: only notes
    /// worth less) into one note on the self channel (`pd_int`, like change), while at least two
    /// such notes are left that are worth more than the fee together (notes too small to be
    /// merged at a gain are skipped); at most `opts.max_txs` transactions, or with `None` as
    /// many as the notes need. Empty if there is nothing to consolidate. As in
    /// [`Wallet::build_transfer_split`], a failure abandons the ones built already; broadcast
    /// each with [`Wallet::broadcast`].
    pub fn build_consolidation(
        &mut self,
        tier: u8,
        opts: &Consolidation,
    ) -> Result<Vec<PendingTx>> {
        self.consolidate(tier, opts, None)
    }

    /// [`Wallet::build_consolidation`] whose preview the user confirmed
    /// ([`Wallet::preview_consolidation`]); as [`Wallet::build_transfer_split_confirmed`].
    pub fn build_consolidation_confirmed(
        &mut self,
        tier: u8,
        opts: &Consolidation,
        confirmed: &[Breakdown],
    ) -> Result<Vec<PendingTx>> {
        self.consolidate(tier, opts, Some(confirmed))
    }

    fn consolidate(
        &mut self,
        tier: u8,
        opts: &Consolidation,
        confirmed: Option<&[Breakdown]>,
    ) -> Result<Vec<PendingTx>> {
        opts.check()?;
        self.check_tier(tier)?;
        if !self.keys.material.can_spend() {
            return Err(WalletError::ViewOnly("spending"));
        }
        self.sync()?;
        let preview = self.preview_consolidation(tier, opts)?;
        if let Some(c) = confirmed
            && preview != c
        {
            return Err(WalletError::SummaryChanged);
        }
        let mut built = Vec::new();
        let res = (|| -> Result<()> {
            while built.len() < opts.limit() {
                let ctx = self.spend_ctx(None, tier)?;
                let Some(notes) = consolidation_chunk(&ctx.free, ctx.fee2, ctx.fee8, opts.below)
                else {
                    break;
                };
                built.push(self.build(Spec {
                    payment: None,
                    up_to: false,
                    tier,
                    inputs: Some(notes.iter().map(|n| n.rho).collect()),
                    expect: expected(confirmed, built.len())?,
                })?);
            }
            confirmed_count(confirmed, built.len())
        })();
        self.finish_batch(res, built)
    }

    /// The transactions of a batch, or on failure the error after abandoning all of them (none
    /// was broadcast: their inputs are unlocked and their counters released).
    fn finish_batch(&mut self, res: Result<()>, built: Vec<PendingTx>) -> Result<Vec<PendingTx>> {
        match res {
            Ok(()) => Ok(built),
            Err(e) => {
                for p in &built {
                    // Best effort: the original error is what the caller needs.
                    let _ = self.abandon(&p.txid);
                }
                Err(e)
            }
        }
    }

    /// Submit a built transaction to the node.
    pub fn broadcast(&mut self, txid: &[u8; 32]) -> Result<[u8; 32]> {
        let r = self.db.read()?;
        let mut s = SentRec::decode(
            &r.get(T::Sent, txid)?
                .ok_or_else(|| WalletError::NotFound("transaction".into()))?,
        )?;
        drop(r);
        if !matches!(s.status, SentStatus::Built | SentStatus::Broadcast) {
            return Err(WalletError::Invalid(
                "transaction was abandoned or rejected".into(),
            ));
        }
        if s.incomplete_build() {
            return Err(WalletError::Invalid(
                "transaction build did not finish".into(),
            ));
        }
        let tx = Tx::decode(&s.tx)?;
        if ids::txid(&tx) != *txid {
            return Err(WalletError::Corrupt("sent transaction id"));
        }
        let witness = Witness::decode(&s.witness)?;
        // Write-ahead: from here on the transaction may reach the network (a crash or a
        // transport error after sending leaves its fate unknown).
        if !s.public {
            s.public = true;
            let mut w = self.db.write()?;
            w.put_raw(T::Sent, txid, &s.encode())?;
            w.commit()?;
        }
        // Even the first logical send may reconnect. A rejection neither proves
        // non-exposure nor acknowledges this transaction, even on a retry (D334).
        let unconfirmed = |cause| WalletError::SendUnconfirmed {
            txid: *txid,
            cause: Box::new(cause),
        };
        let echoed = self
            .node
            .send_raw_transaction(&tx, &witness)
            .map_err(unconfirmed)?;
        if echoed != *txid {
            return Err(unconfirmed(WalletError::Node(
                "acknowledgement named a different transaction".into(),
            )));
        }
        s.status = SentStatus::Broadcast;
        let recorded = (|| -> Result<()> {
            let mut w = self.db.write()?;
            w.put_raw(T::Sent, txid, &s.encode())?;
            w.commit()
        })();
        recorded.map_err(|cause| WalletError::SendRecordingFailed {
            txid: *txid,
            cause: Box::new(cause),
        })?;
        Ok(*txid)
    }

    /// Give up a transaction with no broadcast attempt (07 §7.3, D219). Potentially public
    /// transactions stay locked until processed on chain or their anchor expires.
    pub fn abandon(&mut self, txid: &[u8; 32]) -> Result<()> {
        let mut w = self.db.write()?;
        let mut s = SentRec::decode(
            &w.get(T::Sent, txid)?
                .ok_or_else(|| WalletError::NotFound("transaction".into()))?,
        )?;
        if s.status != SentStatus::Built || s.public {
            return Err(WalletError::Invalid(
                "only a transaction with no broadcast attempt can be abandoned".into(),
            ));
        }
        s.status = SentStatus::Abandoned;
        w.put_raw(T::Sent, txid, &s.encode())?;
        Self::release_reservations(&mut w, &s)?;
        w.commit()
    }

    /// Highest counters per channel and spent nullifiers seen in the mempool.
    fn scan_mempool(&self, r: &impl Get, txs: &[Tx]) -> Result<MempoolView> {
        let mut seen: HashMap<[u8; 32], u32> = HashMap::new();
        let mut nfs = HashSet::new();
        for tx in txs {
            nfs.extend(tx.nullifiers.iter().copied());
            let Ok(nf0) = digest_fe(&tx.nullifiers[0]) else {
                continue;
            };
            for (j, o) in tx.outputs.iter().enumerate() {
                let rho = output_rho(&nf0, u32::try_from(j).unwrap_or(0))?;
                let Ok(cm) = wide_fe(&o.cm) else { continue };
                for (table, rec_table) in [(T::Tags, T::Channels), (T::OutTags, T::OutChannels)] {
                    let Some(list) = r.get(table, &o.tag)? else {
                        continue;
                    };
                    for (cid, n) in decode_tag_list(&list)? {
                        let Some(b) = r.get(rec_table, &cid)? else {
                            continue;
                        };
                        let (key, pd) = if rec_table == T::Channels {
                            let c = ChannelRec::decode(&b)?;
                            (c.key, c.pd)
                        } else {
                            let c = OutChannelRec::decode(&b)?;
                            (c.key.clone(), c.pd)
                        };
                        let pd = digest_fe(&pd)?;
                        if open_channel_output(&key, n, &pd, &rho, &o.enc_v, &cm)?.is_some() {
                            let e = seen.entry(cid).or_insert(n);
                            *e = (*e).max(n);
                        }
                    }
                }
            }
        }
        Ok((seen, nfs))
    }

    /// Check deposit history against the current local branch, not the node's announced tip.
    /// A checked prefix can be extended in place; a displaced prefix is rescanned.
    fn deposit_history(&mut self, dep: &DepositAddress) -> Result<()> {
        let k = dep.key();
        let cid = chan_id(1, &k);
        let r = self.db.read()?;
        let tip = chain_tip(&r)?.ok_or(WalletError::NoAnchor(ANCHOR_CONFIRMATIONS))?;
        let previous = self.deposit_checked.get(&cid).copied();
        if previous.is_some_and(|h| h.tip == tip) {
            return Ok(());
        }
        let (mut from, mut best) = if let Some(h) = previous
            && h.tip.0 < tip.0
            && block_rec(&r, h.tip.0)?.is_some_and(|block| block.id == h.tip.1)
        {
            (h.tip.0 + 1, h.confirmed)
        } else {
            (0, None)
        };
        let initial_end = best.map_or(CHANNEL_WINDOW, |n| n.saturating_add(1 + CHANNEL_WINDOW));
        let mut window = TagWindow::new(&k, &dep.pd, initial_end)?;
        let incomplete =
            || WalletError::IncompleteBranch("deposit history not available at checked tip");
        'history: loop {
            let count = batch_len(from, tip.0);
            let blocks = self.node.blocks(from, count)?;
            if blocks.is_empty() || blocks.len() as u64 > count {
                return Err(incomplete());
            }
            for block in &blocks {
                if block.height != from || block_rec(&r, from)?.is_none_or(|b| b.id != block.id) {
                    return Err(incomplete());
                }
                block.check()?;
                best = best.max(window.scan(&block.body.txs)?);
                if from == tip.0 {
                    break 'history;
                }
                from += 1;
            }
        }
        drop(r);
        self.deposit_checked.insert(
            cid,
            DepositHistory {
                tip,
                confirmed: best,
                observed: previous.and_then(|h| h.observed).max(best),
            },
        );
        Ok(())
    }

    fn plan_payment(
        &self,
        r: &impl Get,
        recipient: &Recipient,
        mp: &HashMap<[u8; 32], u32>,
        mempool: &[Tx],
    ) -> Result<Plan> {
        match recipient {
            Recipient::Full(addr) => {
                // An authorized account pays a full address by first contact only, never over
                // an existing contact channel (07 §7.14, D183 as amended 2026-11-16): its signer
                // then checks the payment completely (the payee decapsulates `kem_ct` with the
                // key of the shown address).
                if matches!(
                    self.keys.material,
                    crate::keystore::KeyMaterial::Authorized { .. }
                ) {
                    return Ok(Plan::FirstContact(addr.clone()));
                }
                let bytes = addr.to_bytes();
                for (k, v) in r.all(T::OutChannels)? {
                    let rec = OutChannelRec::decode(&v)?;
                    if rec.kind != OutKind::Contact || rec.address.as_slice() != bytes.as_slice() {
                        continue;
                    }
                    let cid: [u8; 32] = k.try_into().map_err(|_| WalletError::Corrupt("cid"))?;
                    let Some(conf) = confirmed_contact_counter(r, &cid, rec.fc.as_ref())? else {
                        continue;
                    };
                    let n = next_counter(&[
                        Some(conf),
                        mp.get(&cid).copied(),
                        get_u32(r, T::Reserved, &cid)?,
                    ]);
                    // Within the gap limit and below the counter bound (07 §7.3, D190);
                    // otherwise a new first contact, as for a lost channel.
                    if n < conf.saturating_add(COUNTER_GAP) && n < MAX_CHANNEL_COUNTER {
                        return Ok(Plan::Channel {
                            cid,
                            rec,
                            n,
                            new: false,
                        });
                    }
                }
                Ok(Plan::FirstContact(addr.clone()))
            }
            Recipient::Deposit(dep) => {
                let k = dep.key();
                let cid = chan_id(1, &k);
                let tip = chain_tip(r)?;
                let history = self
                    .deposit_checked
                    .get(&cid)
                    .filter(|h| Some(h.tip) == tip)
                    .ok_or(WalletError::IncompleteBranch(
                        "deposit history not checked at tip",
                    ))?;
                let (mut rec, new) = match r.get(T::OutChannels, &cid)? {
                    Some(b) => (OutChannelRec::decode(&b)?, false),
                    None => (
                        OutChannelRec {
                            kind: OutKind::Deposit,
                            key: k.clone(),
                            pd: digest_bytes(&dep.pd),
                            address: dep.to_bytes().to_vec(),
                            fc: None,
                            tags_end: 0,
                            history_max: None,
                        },
                        true,
                    ),
                };
                rec.history_max = rec.history_max.max(history.observed);
                // Counters of this channel in the mempool (also outputs of other wallets,
                // whose tags this wallet has not indexed).
                let mp_hist =
                    TagWindow::new(&k, &dep.pd, rec.tags_end.max(CHANNEL_WINDOW))?.scan(mempool)?;
                let confirmed = get_u32(r, T::OutSeen, &cid)?.max(history.confirmed);
                let watermark = rec
                    .history_max
                    .max(mp.get(&cid).copied())
                    .max(mp_hist)
                    .max(get_u32(r, T::Reserved, &cid)?);
                // Prior observations and reservations prevent reuse, but do not widen the gap.
                let n = deposit_counter(confirmed, watermark)?;
                Ok(Plan::Channel { cid, rec, n, new })
            }
        }
    }

    /// Release the counter reservations held by the outputs of `rec` (whose record no longer
    /// holds a reservation): each touched channel's reservation becomes the highest counter of
    /// the records that still hold one.
    fn release_reservations(w: &mut crate::db::WTx, rec: &SentRec) -> Result<()> {
        Self::refresh_reservations(w, rec.outputs.iter().map(|o| o.channel).collect())
    }

    fn refresh_reservations(w: &mut crate::db::WTx, channels: HashSet<[u8; 32]>) -> Result<()> {
        if channels.is_empty() {
            return Ok(());
        }
        let mut keep: HashMap<[u8; 32], u32> = HashMap::new();
        for (_, v) in w.all(T::Sent)? {
            let s = SentRec::decode(&v)?;
            if !s.holds_reservation() {
                continue;
            }
            for o in &s.outputs {
                if channels.contains(&o.channel) {
                    let e = keep.entry(o.channel).or_insert(o.n);
                    *e = (*e).max(o.n);
                }
            }
        }
        for cid in channels {
            match keep.get(&cid) {
                Some(n) => w.put_raw(T::Reserved, &cid, &encode_u32(*n))?,
                None => w.del_raw(T::Reserved, &cid)?,
            }
        }
        Ok(())
    }

    /// On open there is no active builder, so only a private write-ahead record
    /// without a witness can be retired. A signing request might have used a leaf.
    pub(crate) fn recover_unproved_sends(db: &Db) -> Result<()> {
        let mut interrupted = Vec::new();
        db.read()?.visit(T::Sent, |id, value| {
            let sent = SentRec::decode(value)?;
            if sent.incomplete_build() {
                interrupted.push((id.to_vec(), sent));
            }
            Ok(())
        })?;
        if interrupted.is_empty() {
            return Ok(());
        }
        let mut w = db.write()?;
        let mut released = HashSet::new();
        for (id, mut sent) in interrupted {
            sent.status = SentStatus::Abandoned;
            if !sent.holds_reservation() {
                released.extend(sent.outputs.iter().map(|o| o.channel));
            }
            w.put_raw(T::Sent, &id, &sent.encode())?;
        }
        Self::refresh_reservations(&mut w, released)?;
        w.commit()
    }

    #[allow(clippy::too_many_lines)]
    fn build(&mut self, spec: Spec) -> Result<PendingTx> {
        // The input secret: `sk` of a type-0 account, `nsk` of an authorized one (02 §2.8),
        // whose transactions also need the signer's signature (07 §7.14).
        let (fvk, input_sk, authorized) = self
            .keys
            .material
            .spend_parts()
            .map(|(f, sk, a)| (f.clone(), sk, a))
            .ok_or(WalletError::ViewOnly("spending"))?;
        if self.insecure_prover && !self.cfg.mock_prover_allowed() {
            return Err(WalletError::Prover(
                "refusing to spend with the INSECURE mock prover outside devnet".into(),
            ));
        }
        let account = match &self.keys.material {
            crate::keystore::KeyMaterial::Authorized { account, .. } => *account,
            _ => 0,
        };
        let params = self.cfg.params.clone();
        self.check_tier(spec.tier)?;
        let (_, complete) = self.sync_with_completion()?;
        self.check_signer_recovery(complete.as_ref())?;
        if let Some((Recipient::Deposit(dep), _, _)) = &spec.payment {
            self.deposit_history(dep)?;
        }
        let r = self.db.read()?;
        let (tip, _) = chain_tip(&r)?.ok_or(WalletError::NoAnchor(ANCHOR_CONFIRMATIONS))?;
        let a = tip
            .checked_sub(ANCHOR_CONFIRMATIONS - 1)
            .ok_or(WalletError::NoAnchor(ANCHOR_CONFIRMATIONS))?;
        let anchor = block_rec(&r, a)?.ok_or(WalletError::Corrupt("anchor block"))?;
        let fmin = self.node.f_min(a)?;
        let tier = self.resolve_tier(spec.tier)?;
        let mempool = self.node.mempool()?;
        let (mp_seen, mp_nfs) = self.scan_mempool(&r, &mempool)?;

        // Payment plan and counters.
        let plan = match &spec.payment {
            Some((rcpt, _, _)) => self.plan_payment(&r, rcpt, &mp_seen, &mempool)?,
            None => Plan::SelfNote,
        };
        let self_k = fvk.self_secret()?;
        let self_cid = chan_id(0, &self_k);
        let self_ch = ChannelRec::decode(
            &r.get(T::Channels, &self_cid)?
                .ok_or(WalletError::Corrupt("self channel"))?,
        )?;
        let n_self = next_counter(&[
            self_ch.max_seen,
            mp_seen.get(&self_cid).copied(),
            get_u32(&r, T::Reserved, &self_cid)?,
        ]);
        // The signer signs once per self counter (07 §7.13, D173): never below its mark.
        let n_self = if authorized {
            n_self.max(self.signer_self_mark()?)
        } else {
            n_self
        };
        let self_needed: u32 = if matches!(plan, Plan::SelfNote) { 2 } else { 1 };
        let n_self_last = n_self.saturating_add(self_needed - 1);
        // The counter bound (07 §7.3, D190) on the change of an authorized account, whose
        // signer refuses it (a type-0 account's change follows the gap limit alone).
        if authorized && n_self_last >= MAX_CHANNEL_COUNTER {
            return Err(WalletError::CounterLimit("self"));
        }
        if n_self_last
            >= self_ch
                .max_seen
                .unwrap_or(0)
                .saturating_add(SELF_COUNTER_GAP)
        {
            return Err(WalletError::GapLimit("self"));
        }
        let pd_int = fvk.internal_pd()?;

        // Fee per shape.
        let n_fc = usize::from(matches!(plan, Plan::FirstContact(_)));
        let (fee2, fee8) = shape_fees(&params, tier, fmin, n_fc)?;
        let amount = spec.payment.as_ref().map_or(0, |p| p.1);

        // Candidates (automatic selection skips notes frozen by the user).
        let cands = self.spend_candidates(&r, tip, anchor.size, &mp_nfs)?;
        let chosen = match &spec.inputs {
            Some(rhos) => explicit_inputs(&cands, rhos)?,
            None => select(&unfrozen(&r, cands)?, amount, fee2, fee8)?,
        };
        let shape = shape_of(chosen.len());
        let fee = if shape == Shape::TwoToTwo { fee2 } else { fee8 };
        if let Some(max) = self.cfg.max_fee
            && fee > max
        {
            return Err(WalletError::FeeTooHigh { fee, max });
        }
        let total_in: u128 = chosen.iter().map(|n| u128::from(n.value)).sum();
        let (amount, change) = part_amounts(total_in, amount, fee, spec.up_to)?;
        // What the outputs pay, payment first (the preview uses the same function).
        let planned = tx_outputs(spec.payment.as_ref().map(|p| &p.0), amount, change, n_self);

        // Inputs (real + dummies), random order.
        let wanted: Vec<(Digest, u64)> = chosen
            .iter()
            .map(|n| (n.rho, n.position.unwrap_or(0)))
            .collect();
        let paths = paths_at(&r, &wanted, a)?;
        let ivk = fvk.ivk();
        let mut inputs: Vec<(SpendInput, Digest)> = Vec::with_capacity(shape.inputs());
        for (n, path) in chosen.iter().zip(paths) {
            let d = match n.dest {
                Dest::Sub(i) => ivk.diversifier(i)?,
                Dest::Deposit(j) => ivk.deposit_diversifier(j)?,
                Dest::Internal => fvk.internal_diversifier()?,
                Dest::Mining(j) => ivk.mining_key()?.diversifier(j)?,
            };
            inputs.push((
                SpendInput {
                    sk: *input_sk,
                    d: div_bytes(&d)?,
                    value: n.value,
                    rho: n.rho,
                    rcm: n.rcm,
                    path,
                    position: n.position.unwrap_or(0),
                    dummy: false,
                    authorized,
                },
                n.nf.ok_or(WalletError::Corrupt("nullifier"))?,
            ));
        }
        while inputs.len() < shape.inputs() {
            inputs.push(dummy_input()?);
        }
        for i in (1..inputs.len()).rev() {
            inputs.swap(i, rand_below(i + 1)?);
        }
        let nullifiers: Vec<Digest> = inputs.iter().map(|(_, nf)| *nf).collect();
        let nf0 = digest_fe(&nullifiers[0])?;

        // Outputs, random order.
        let pay_j = u8::from(rand_bytes::<1>()?[0] & 1 == 1);
        let change_j = 1 - pay_j;
        let mut outs: [Option<(Output, OutputNote)>; 2] = [None, None];
        let rho_of = |j: u8| output_rho(&nf0, u32::from(j));
        let mk = |co: channel::ChannelOutput,
                  ct: Option<Box<[u8; KEM_CT_BYTES]>>|
         -> Result<(Output, OutputNote)> {
            Ok((
                Output {
                    cm: wide_bytes(&co.note.commitment()?),
                    tag: co.tag,
                    enc_v: co.enc_v,
                    kem_ct: ct,
                },
                OutputNote {
                    pd: digest_bytes(&co.note.pd),
                    value: co.note.v,
                    rcm: digest_bytes(&co.note.rcm),
                },
            ))
        };
        let mut fc_made = None;
        // The payment's channel as the signing request carries it (07 §7.14, D183).
        let mut pay_channel = None;
        let pay_out = match &plan {
            Plan::FirstContact(addr) => {
                // Fresh randomness `r` from the OS CSPRNG (03 §3.3); the signer of an
                // authorized account recomputes the first contact from it.
                let r = zeroize::Zeroizing::new(rand_bytes::<FIRST_CONTACT_RANDOMNESS_BYTES>()?);
                let fc = first_contact_derand(fvk.out(), &nf0, u32::from(pay_j), addr, &r)?;
                let pd = digest_fe(&addr.pd)?;
                let co = channel_output(&fc.key, 0, &pd, amount, &rho_of(pay_j)?)?;
                let o = mk(co, Some(Box::new(*fc.ct.as_bytes())))?;
                fc_made = Some(fc);
                pay_channel = Some(PaymentChannel::FirstContact {
                    address: addr.clone(),
                    r,
                });
                o
            }
            Plan::Channel { rec, n, .. } => {
                let pd = digest_fe(&rec.pd)?;
                pay_channel = match rec.kind {
                    OutKind::Deposit => Some(PaymentChannel::Deposit {
                        address: DepositAddress::from_bytes(&rec.address)?,
                        n: *n,
                    }),
                    OutKind::Contact => match &rec.fc {
                        Some(fc) => Some(PaymentChannel::Contact {
                            address: Box::new(FullAddress::from_bytes(&rec.address, P)?),
                            eseed: zeroize::Zeroizing::new(fc.eseed),
                            n: *n,
                        }),
                        None => None,
                    },
                };
                mk(
                    channel_output(&rec.key, *n, &pd, amount, &rho_of(pay_j)?)?,
                    None,
                )?
            }
            Plan::SelfNote => mk(
                channel_output(
                    &self_k,
                    n_self.saturating_add(1),
                    &pd_int,
                    0,
                    &rho_of(pay_j)?,
                )?,
                None,
            )?,
        };
        outs[usize::from(pay_j)] = Some(pay_out);
        outs[usize::from(change_j)] = Some(mk(
            channel_output(&self_k, n_self, &pd_int, change, &rho_of(change_j)?)?,
            None,
        )?);
        let [Some(o0), Some(o1)] = outs else {
            return Err(WalletError::Corrupt("outputs"));
        };

        let tx = Tx {
            shape,
            fee_tier: tier,
            anchor: u8::try_from(a % 256).unwrap_or(0),
            nullifiers: nullifiers.clone(),
            outputs: [o0.0, o1.0],
        };
        let encoded = tx.encode();
        if encoded.len() as u64 != tx_len(shape.inputs(), n_fc) {
            return Err(WalletError::Corrupt("transaction size"));
        }
        // The anchor byte must resolve to `a` for the next block (03 §3.5).
        let h_next = tip + 1;
        let diff = tip.wrapping_sub(u64::from(tx.anchor)) % 256;
        if tip.checked_sub(diff) != Some(a) || a < h_next.saturating_sub(params.anchor_window) {
            return Err(WalletError::Corrupt("anchor resolution"));
        }
        let txid = ids::txid(&tx);
        let statement = TxStatement {
            pool_id: POOL_ID,
            root: anchor.note_root,
            nullifiers,
            cm_out: [tx.outputs[0].cm, tx.outputs[1].cm],
            fee,
            txid,
        };
        let mut wdata = TxWitnessData {
            inputs: inputs.into_iter().map(|(i, _)| i).collect(),
            outputs: [o0.1, o1.1],
            auth: None,
        };
        let auth_root = fvk.auth_root().copied();
        match &auth_root {
            Some(a) => check_witness_unsigned(&statement, &wdata, a),
            None => check_witness(&statement, &wdata),
        }
        .map_err(WalletError::LocalVerification)?;
        // The signing request (07 §7.14; only an authorized account sends it) and its summary:
        // what each output pays (as planned) with its opening. The summary must be the planned
        // breakdown, and every payment output must go to the recipient's `pd`.
        let req = SigningRequest {
            account,
            tx: encoded.clone(),
            f_min: u64::try_from(fmin).unwrap_or(u64::MAX),
            outputs: [0u8, 1].map(|j| {
                let o = &wdata.outputs[usize::from(j)];
                OutputOpening {
                    pd: o.pd,
                    value: o.value,
                    rcm: o.rcm,
                    pays: planned[usize::from(j != pay_j)].0.clone(),
                    channel: if j == pay_j {
                        pay_channel.clone()
                    } else {
                        None
                    },
                }
            }),
        };
        let summary =
            summarize(&req, &params).map_err(|e| WalletError::LocalVerification(e.to_string()))?;
        let consistent = summary.txid == txid
            && Some(summary.breakdown()) == Breakdown::of(&planned, tier, fee)
            && req.outputs.iter().all(|o| match &o.pays {
                Pays::Recipient(pd) => *pd == o.pd,
                Pays::Change { .. } => true,
            });
        if !consistent {
            return Err(WalletError::LocalVerification(
                "the transaction does not match its summary".into(),
            ));
        }
        if spec
            .expect
            .as_ref()
            .is_some_and(|e| *e != summary.breakdown())
        {
            return Err(WalletError::SummaryChanged);
        }
        let self_max_seen = self_ch.max_seen;
        drop(r);
        if authorized {
            // The signer (key generation on first use) and, after a restore from seed, its
            // restore floor from the scan just done (07 §7.13) — before anything is reserved.
            self.prepare_signer(complete.as_ref(), self_max_seen)?;
        }

        // Reserve counters, store the contact list entry and the sent record — before proving.
        let mut outputs_meta = Vec::new();
        let label = spec
            .payment
            .as_ref()
            .map(|p| p.2.clone())
            .unwrap_or_default();
        let mut w = self.db.write()?;
        let reserve = |w: &mut crate::db::WTx, cid: &[u8; 32], n: u32| -> Result<()> {
            let cur = get_u32(w, T::Reserved, cid)?;
            if cur.is_none_or(|c| c < n) {
                w.put_raw(T::Reserved, cid, &encode_u32(n))?;
            }
            Ok(())
        };
        match (&plan, fc_made) {
            (Plan::FirstContact(addr), Some(fc)) => {
                let cid = chan_id(1, &fc.key);
                let mut rec = OutChannelRec {
                    kind: OutKind::Contact,
                    key: fc.key.clone(),
                    pd: addr.pd,
                    address: addr.to_bytes().to_vec(),
                    fc: Some(FcRef {
                        txid,
                        index: pay_j,
                        eseed: fc.eseed,
                    }),
                    tags_end: 0,
                    history_max: None,
                };
                extend_out_tags(&mut w, &cid, &mut rec, CHANNEL_WINDOW)?;
                reserve(&mut w, &cid, 0)?;
                outputs_meta.push(SentOutput {
                    index: pay_j,
                    role: OutRole::Payment,
                    value: amount,
                    channel: cid,
                    n: 0,
                    recipient: label.clone(),
                });
            }
            (Plan::Channel { cid, rec, n, new }, _) => {
                let mut rec = rec.clone();
                if *new || rec.kind == OutKind::Deposit {
                    // New channel, or a deposit channel whose history scan may have raised
                    // `history_max`.
                    w.put_raw(T::OutChannels, cid, &rec.encode())?;
                }
                let index_to = n
                    .max(&rec.history_max.unwrap_or(0))
                    .saturating_add(1 + CHANNEL_WINDOW);
                extend_out_tags(&mut w, cid, &mut rec, index_to)?;
                reserve(&mut w, cid, *n)?;
                outputs_meta.push(SentOutput {
                    index: pay_j,
                    role: OutRole::Payment,
                    value: amount,
                    channel: *cid,
                    n: *n,
                    recipient: label.clone(),
                });
            }
            (Plan::SelfNote, _) => {
                outputs_meta.push(SentOutput {
                    index: pay_j,
                    role: OutRole::Change,
                    value: 0,
                    channel: self_cid,
                    n: n_self.saturating_add(1),
                    recipient: String::new(),
                });
            }
            (Plan::FirstContact(_), None) => return Err(WalletError::Corrupt("first contact")),
        }
        reserve(&mut w, &self_cid, n_self_last)?;
        outputs_meta.push(SentOutput {
            index: change_j,
            role: OutRole::Change,
            value: change,
            channel: self_cid,
            n: n_self,
            recipient: String::new(),
        });
        let mut sent = SentRec {
            tx: encoded,
            witness: Vec::new(),
            anchor: a,
            anchor_root: anchor.note_root,
            inputs: chosen.iter().map(|n| n.rho).collect(),
            fee,
            outputs: outputs_meta,
            status: SentStatus::Built,
            public: false,
            // Write-ahead: the signing request may use a leaf, so from here on the counters
            // are never released (07 §7.13).
            signed: authorized,
        };
        w.put_raw(T::Sent, &txid, &sent.encode())?;
        w.commit()?;

        // Authorized account: the signer checks the request and signs `txid` (07 §7.14); the
        // signature is verified against the account's auth root before it is proved with.
        if let Some(a) = auth_root {
            let signed = self
                .signer()
                .and_then(|s| s.sign(&req).map_err(WalletError::from))
                .and_then(|(shown, sig)| {
                    if shown != summary {
                        Err(WalletError::LocalVerification(
                            "the signer's summary differs from the transaction's".into(),
                        ))
                    } else if authsig::verify(&a, &txid, &sig) {
                        Ok(sig)
                    } else {
                        Err(WalletError::LocalVerification(
                            "the signer's signature does not verify".into(),
                        ))
                    }
                });
            // Never lower the wallet's copy, including after an uncertain signer response.
            if let Err(mirror) = self.mirror_signer_marks() {
                // No witness was published. Keep the write-ahead signed flag even if the
                // signer reported a refusal: this path cannot confirm the mirror is durable.
                let cleanup = self.abandon(&txid);
                let id = hex::encode(txid);
                return Err(WalletError::Db(match cleanup {
                    Ok(()) => format!(
                        "could not record signer marks; abandoned unproved transaction {id}: {mirror}"
                    ),
                    Err(error) => format!(
                        "could not record signer marks; cannot unlock unproved transaction {id} until cleanup on reopen: {error}; signer mirror: {mirror}"
                    ),
                }));
            }
            match signed {
                Ok(sig) => wdata.auth = Some(sig),
                Err(e) => {
                    // Abandoned. The counters stay reserved unless the signer provably
                    // released no signature.
                    if let WalletError::Signer(se) = &e
                        && se.released_nothing()
                    {
                        sent.signed = false;
                    }
                    sent.status = SentStatus::Abandoned;
                    let mut w = self.db.write()?;
                    w.put_raw(T::Sent, &txid, &sent.encode())?;
                    Self::release_reservations(&mut w, &sent)?;
                    w.commit()?;
                    return Err(e);
                }
            }
        }

        // Prove, check, verify locally. On failure the transaction was provably never
        // broadcast: its inputs are unlocked and its counters released.
        let proven = (|| -> Result<Witness> {
            if wdata.auth.is_some() {
                check_witness(&statement, &wdata).map_err(WalletError::LocalVerification)?;
            }
            let proof = self
                .prover
                .prove(&statement, &wdata)
                .map_err(|e| WalletError::Prover(e.0))?;
            let witness = Witness {
                proofs: vec![proof],
            };
            let wmax = params.witness_max[usize::from(shape == Shape::EightToTwo)];
            if witness.encode().len() as u64 > wmax {
                return Err(WalletError::LocalVerification(
                    "witness exceeds WITNESS_MAX".into(),
                ));
            }
            let verifier = self.verifier.as_ref().ok_or_else(|| {
                WalletError::LocalVerification("no proof verifier configured".into())
            })?;
            if !verifier.verify_tx(&statement, &witness.proofs[0]) {
                return Err(WalletError::LocalVerification(
                    "proof does not verify".into(),
                ));
            }
            Ok(witness)
        })();
        let witness = match proven {
            Ok(w) => w,
            Err(e) => {
                // Never handed to the node: the counters are released (07 §7.3), unless it
                // was signed (07 §7.13).
                sent.status = SentStatus::Abandoned;
                let mut w = self.db.write()?;
                w.put_raw(T::Sent, &txid, &sent.encode())?;
                Self::release_reservations(&mut w, &sent)?;
                w.commit()?;
                return Err(e);
            }
        };
        sent.witness = witness.encode();
        let mut w = self.db.write()?;
        w.put_raw(T::Sent, &txid, &sent.encode())?;
        w.commit()?;
        Ok(PendingTx {
            txid,
            tx,
            witness,
            statement,
            fee,
            amount,
            inputs: chosen.len(),
            payment_index: pay_j,
            summary,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::Source;

    #[test]
    fn deposit_watermark_preserves_non_reuse_without_widening_confirmed_gap() {
        let watermark = COUNTER_GAP + 3;
        assert!(matches!(
            deposit_counter(Some(3), Some(watermark)),
            Err(WalletError::GapLimit("deposit"))
        ));
        assert_eq!(
            deposit_counter(Some(watermark - 1), Some(watermark)).expect("fits the checked gap"),
            watermark + 1
        );
        assert_eq!(deposit_counter(None, None).expect("new address"), 0);
        assert!(matches!(
            deposit_counter(Some(MAX_CHANNEL_COUNTER - 1), None),
            Err(WalletError::CounterLimit("deposit"))
        ));
    }

    #[test]
    fn contact_opening_requires_exact_checked_outpoint() {
        let db = Db::in_memory().expect("wallet db");
        let cid = [1; 32];
        let fc = FcRef {
            txid: [2; 32],
            index: 1,
            eseed: [0; 64],
        };
        let checked = |fc: &FcRef| {
            confirmed_contact_counter(&db.read().expect("read wallet db"), &cid, Some(fc))
                .expect("checked contact counter")
        };

        let mut w = db.write().expect("write");
        w.set_journal(Some(1));
        w.put(T::OutSeen, &cid, &encode_u32(4)).expect("counter");
        w.commit().expect("commit counter");
        assert_eq!(checked(&fc), None, "a counter is not opening evidence");

        let mut w = db.write().expect("write");
        w.set_journal(Some(2));
        w.put(T::OutOpened, &cid, &fc.outpoint()).expect("opening");
        w.commit().expect("commit opening");
        assert_eq!(checked(&fc), Some(4));
        let mut other = fc.clone();
        other.index = 0;
        assert_eq!(checked(&other), None);
        other.index = fc.index;
        other.txid = [3; 32];
        assert_eq!(checked(&other), None);

        let mut w = db.write().expect("write");
        w.rollback_to(1).expect("rewind opening block");
        w.commit().expect("commit rewind");
        assert_eq!(checked(&fc), None, "the rewind removes opening evidence");
        let r = db.read().expect("read wallet db");
        assert_eq!(get_u32(&r, T::OutSeen, &cid).expect("counter"), Some(4));
    }

    #[test]
    fn incomplete_build_recovery_releases_only_safe_reservations() {
        let db = Db::in_memory().expect("wallet db");
        let mut w = db.write().expect("write");
        let cases = [
            // id, channel, counter, signed, public, complete, abandon on reopen
            (1, 1, 20, false, false, false, true),
            (2, 1, 10, true, false, false, true),
            (3, 2, 30, false, false, false, true),
            (4, 3, 40, false, false, true, false),
            (5, 4, 50, false, true, false, false),
        ];
        for (id, channel, n, signed, public, complete, _) in cases {
            let channel = [channel; 32];
            let record = SentRec {
                tx: vec![id],
                witness: if complete { vec![1] } else { Vec::new() },
                anchor: 0,
                anchor_root: [0; 40],
                inputs: vec![[id; 32]],
                fee: 0,
                outputs: vec![SentOutput {
                    index: 0,
                    role: OutRole::Change,
                    value: 1,
                    channel,
                    n,
                    recipient: String::new(),
                }],
                status: SentStatus::Built,
                public,
                signed,
            };
            w.put_raw(T::Sent, &[id; 32], &record.encode())
                .expect("sent");
            let top = get_u32(&w, T::Reserved, &channel)
                .expect("top")
                .unwrap_or(0);
            w.put_raw(T::Reserved, &channel, &encode_u32(top.max(n)))
                .expect("reservation");
        }
        w.commit().expect("commit interrupted writes");
        Wallet::recover_unproved_sends(&db).expect("repair on open");
        Wallet::recover_unproved_sends(&db).expect("repair again");
        let r = db.read().expect("read");
        for (id, _, _, signed, public, _, abandoned) in cases {
            let raw = r
                .get(T::Sent, &[id; 32])
                .expect("sent table")
                .expect("kept record");
            let sent = SentRec::decode(&raw).expect("record");
            assert_eq!(sent.status == SentStatus::Abandoned, abandoned);
            assert_eq!(sent.signed, signed);
            assert_eq!(sent.public, public);
        }
        for (channel, reserved) in [(1, Some(10)), (2, None), (3, Some(40)), (4, Some(50))] {
            assert_eq!(
                get_u32(&r, T::Reserved, &[channel; 32]).expect("counter"),
                reserved
            );
        }
    }

    fn note(v: u64, tag: u8) -> NoteRec {
        NoteRec {
            value: v,
            pd: [0; 32],
            rho: [tag; 32],
            rcm: [0; 32],
            cm: [0; 40],
            dest: Dest::Sub(0),
            source: Source::Coinbase {
                height: 1,
                index: 0,
            },
            height: 1,
            position: Some(u64::from(tag)),
            nf: Some([tag; 32]),
            spent: None,
        }
    }

    #[test]
    fn coin_selection_shapes() {
        let c: Vec<NoteRec> = [5u64, 10, 20, 40]
            .iter()
            .zip(1u8..)
            .map(|(v, t)| note(*v, t))
            .collect();
        // Smallest single note that covers amount + fee.
        assert_eq!(select(&c, 8, 1, 3).expect("one")[0].value, 10);
        // Largest plus the smallest partner that suffices.
        let two = select(&c, 44, 1, 3).expect("two");
        assert_eq!(two.iter().map(|n| n.value).collect::<Vec<_>>(), vec![40, 5]);
        // More than two notes: 8→2.
        assert_eq!(select(&c, 64, 1, 3).expect("eight").len(), 3);
        assert!(matches!(
            select(&c, 100, 1, 3),
            Err(WalletError::InsufficientFunds { .. })
        ));
    }

    fn notes(vals: &[u64]) -> Vec<NoteRec> {
        vals.iter()
            .enumerate()
            .map(|(i, v)| {
                let mut n = note(*v, u8::try_from(i % 256).unwrap_or(0));
                n.rho[1] = u8::try_from(i / 256).unwrap_or(0);
                n.rho[2] = 1;
                n
            })
            .collect()
    }

    #[test]
    fn split_plans() {
        // 20 notes 1..=20, fees 1 (2→2) and 3 (8→2).
        let vals: Vec<u64> = (1..=20).collect();
        let pool = notes(&vals);
        // Fits one transaction: the usual selection.
        let p = plan_split(&pool, Some(30), 1, 3, false).expect("one");
        assert_eq!(p.len(), 1);
        assert_eq!((p[0].pay, p[0].fee, p[0].notes.len()), (30, 1, 2));
        // 8 largest (20..=13: 132) pay 129; the next 8 (12..=5: 68) pay 65; the rest (1 + 3)
        // by the usual selection.
        let p = plan_split(&pool, Some(129 + 65 + 3), 1, 3, false).expect("3");
        let shape: Vec<(u64, u64, usize)> =
            p.iter().map(|x| (x.pay, x.fee, x.notes.len())).collect();
        assert_eq!(shape, vec![(129, 3, 8), (65, 3, 8), (3, 1, 1)]);
        assert_eq!(p[0].notes.iter().map(|n| n.value).min(), Some(13));
        assert_eq!(
            p[2].notes[0].value, 4,
            "smallest single note covering 3 + 1"
        );
        // The maximum: every chunk that pays anything (the last one, 4..=1: 10 − 3).
        let max = plan_split(&pool, None, 1, 3, false).expect("max");
        assert_eq!(total_pay(&max), 129 + 65 + 7);
        assert_eq!(
            plan_split(&pool, Some(201), 1, 3, false)
                .expect("all")
                .len(),
            3
        );
        assert!(matches!(
            plan_split(&pool, Some(202), 1, 3, false),
            Err(WalletError::InsufficientFunds { .. })
        ));
        // No transaction cap (D182): everything of 200 notes is 25 transactions, and any
        // amount up to it is payable (before D182: at most 16 transactions, 16 · 77).
        let many = notes(&[10; 200]);
        let max = plan_split(&many, None, 1, 3, false).expect("max");
        assert_eq!(max.len(), 25);
        assert_eq!(total_pay(&max), 25 * 77);
        assert_eq!(max.iter().map(|p| p.notes.len()).sum::<usize>(), 200);
        let p = plan_split(&many, Some(16 * 77 + 1), 1, 3, false).expect("17 transactions");
        assert_eq!(p.len(), 17);
        assert_eq!(total_pay(&p), 16 * 77 + 1);
        assert_eq!(
            plan_split(&many, Some(25 * 77), 1, 3, false)
                .expect("all")
                .len(),
            25
        );
        assert!(matches!(
            plan_split(&many, Some(25 * 77 + 1), 1, 3, false),
            Err(WalletError::InsufficientFunds { .. })
        ));
        assert!(matches!(
            plan_split(&many, Some(u64::MAX), 1, 3, false),
            Err(WalletError::InsufficientFunds { .. })
        ));
        // Dust worth less than its fee pays nothing.
        assert!(matches!(
            plan_split(&notes(&[1, 1]), None, 2, 3, false),
            Err(WalletError::InsufficientFunds { .. })
        ));
        // Coin control: exactly the remaining chosen notes once they fit one transaction.
        let chosen = notes(&[10; 10]);
        let p = plan_split(&chosen, Some(77 + 1), 1, 3, true).expect("cc");
        assert_eq!(
            p.iter().map(|x| x.notes.len()).collect::<Vec<_>>(),
            vec![8, 2]
        );
        assert_eq!(single_max(&chosen, 1, 3, true), 0, "more than 8 chosen");
        assert_eq!(single_max(&chosen[..3], 1, 3, true), 27);
        assert_eq!(single_max(&pool, 1, 3, false), 129);
        assert_eq!(single_max(&notes(&[50, 1, 1]), 1, 3, false), 50);
    }

    /// Zero-value notes (change of a payment without change, consolidations) and dust must
    /// not make a payment that one 2→2 transaction can make look unaffordable (QA finding:
    /// `send` of a payable amount failed with `InsufficientFunds`).
    #[test]
    fn split_plans_ignore_zero_notes_and_dust() {
        let pool = notes(&[1000, 0, 0]);
        assert_eq!(single_max(&pool, 10, 30, false), 990);
        let p = plan_split(&pool, Some(990), 10, 30, false).expect("payable");
        assert_eq!(p.len(), 1);
        assert_eq!((p[0].pay, p[0].fee, p[0].notes.len()), (990, 10, 1));
        let max = plan_split(&pool, None, 10, 30, false).expect("max");
        assert_eq!(total_pay(&max), 990, "send-max pays the 2→2 fee");
        assert_eq!(max[0].fee, 10);
        // Dust worth less than the extra fee of an 8→2.
        let dusty = notes(&[1000, 2, 2, 2]);
        assert!(plan_split(&dusty, Some(990), 10, 30, false).is_ok());
        assert_eq!(
            total_pay(&plan_split(&dusty, None, 10, 30, false).expect("max")),
            992,
            "1000 + 2 as a 2→2"
        );
        // A split whose second part would only add zero notes stays one transaction.
        let two = notes(&[500, 500, 500, 0, 0, 0, 0, 0, 0, 0, 0]);
        let p = plan_split(&two, None, 10, 30, false).expect("max");
        assert_eq!(total_pay(&p), 1470);
        // Coin control still spends exactly the chosen notes, zero ones included.
        let p = plan_split(&pool, Some(900), 10, 30, true).expect("cc");
        assert_eq!(p[0].notes.len(), 3);
    }

    #[test]
    fn consolidation_chunks() {
        let pool = notes(&[0, 9, 5, 7, 1, 30, 2, 3, 4, 6, 8, 20]);
        let c = consolidation_chunk(&pool, 1, 3, None).expect("chunk");
        let mut v: Vec<u64> = c.iter().map(|n| n.value).collect();
        v.sort_unstable();
        assert_eq!(
            v,
            vec![1, 2, 3, 4, 5, 6, 7, 8],
            "the 8 smallest non-zero notes"
        );
        let two = consolidation_chunk(&notes(&[0, 5, 9]), 1, 3, None).expect("two");
        assert_eq!(two.len(), 2);
        assert!(
            consolidation_chunk(&notes(&[0, 5]), 1, 3, None).is_none(),
            "one note"
        );
        assert!(
            consolidation_chunk(&notes(&[1, 1, 1]), 1, 3, None).is_none(),
            "dust"
        );
        // Only notes below an amount (strictly, as `sweep_below`; D182).
        let c = consolidation_chunk(&pool, 1, 3, Some(4)).expect("below 4");
        let mut v: Vec<u64> = c.iter().map(|n| n.value).collect();
        v.sort_unstable();
        assert_eq!(v, vec![1, 2, 3]);
        assert!(
            consolidation_chunk(&pool, 1, 3, Some(2)).is_none(),
            "one note below 2"
        );
        // Dust that cannot be merged at a gain is skipped instead of stopping the
        // consolidation (D182; before, the smallest group decided alone).
        let dusty = notes(&[1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 50, 60]);
        let c = consolidation_chunk(&dusty, 5, 30, None).expect("past the dust");
        let mut v: Vec<u64> = c.iter().map(|n| n.value).collect();
        v.sort_unstable();
        assert_eq!(
            v,
            vec![1, 1, 1, 1, 1, 1, 1, 50],
            "the smallest group worth its fee"
        );
        assert!(consolidation_chunk(&notes(&[1; 20]), 5, 30, None).is_none());
    }

    #[test]
    fn consolidation_plans() {
        // 100 notes of 10, fees 1 and 3: the default stops at 4 transactions, everything
        // (D182) merges all of them in 13 (no cap; before D182 at most 16 were allowed).
        let pool = notes(&[10; 100]);
        let fee = |n: usize| -> u128 { if n <= 2 { 1 } else { 3 } };
        let d = plan_consolidation(&pool, 1, 3, &Consolidation::default());
        assert_eq!(d.len(), CONSOLIDATE_DEFAULT_TXS);
        let all = plan_consolidation(&pool, 1, 3, &Consolidation::everything());
        assert_eq!(all.len(), 13);
        assert_eq!(all.iter().map(Vec::len).sum::<usize>(), 100);
        assert!(
            all.iter()
                .all(|g| g.len() >= 2 && sum_values(g) > fee(g.len()))
        );
        let many = notes(&[10; 8 * 40]);
        assert_eq!(
            plan_consolidation(&many, 1, 3, &Consolidation::everything()).len(),
            40,
            "more than 16 transactions"
        );
        // Each note is merged once.
        let mut rhos: Vec<Digest> = all.iter().flatten().map(|n| n.rho).collect();
        rhos.sort_unstable();
        rhos.dedup();
        assert_eq!(rhos.len(), 100);
        // Below an amount, and a chosen number of transactions.
        let mixed = notes(&[5, 5, 5, 50, 50, 50, 500, 500]);
        let below = Consolidation {
            max_txs: None,
            below: Some(51),
        };
        let p = plan_consolidation(&mixed, 1, 3, &below);
        assert_eq!(p.len(), 1);
        assert!(p[0].iter().all(|n| n.value < 51));
        assert_eq!(p[0].len(), 6);
        let one = Consolidation {
            max_txs: Some(1),
            below: None,
        };
        assert_eq!(plan_consolidation(&pool, 1, 3, &one).len(), 1);
        assert!(
            Consolidation {
                max_txs: Some(0),
                below: None
            }
            .check()
            .is_err()
        );
        assert!(
            Consolidation {
                max_txs: None,
                below: Some(0)
            }
            .check()
            .is_err()
        );
        assert!(Consolidation::everything().check().is_ok());
    }

    #[test]
    fn counters_and_sizes() {
        assert_eq!(next_counter(&[None, None, None]), 0);
        assert_eq!(next_counter(&[Some(3), None, Some(7)]), 8);
        assert_eq!(tx_len(2, 0), 179);
        assert_eq!(tx_len(2, 1), 1_299);
        assert_eq!(tx_len(8, 0), 371);
        assert_eq!(tx_len(8, 2), 2_611);
        for n in [1usize, 2, 7, 255] {
            assert!(rand_below(n).expect("rand") < n);
        }
        let (d, nf) = dummy_input().expect("dummy");
        assert!(d.dummy && d.value == 0 && d.path.len() == DEPTH);
        assert_ne!(nf, dummy_input().expect("dummy").1);
    }
}
