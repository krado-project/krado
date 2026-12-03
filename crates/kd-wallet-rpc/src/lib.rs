//! `kd-wallet-rpc` — wallet JSON-RPC modelled on `monero-wallet-rpc` (spec 07 §7.7).
//!
//! Methods (named or one-element positional object parameters; amounts in atomic units, as
//! decimal strings where they may exceed 2^53):
//! - `get_balance` → `{balance, unlocked_balance, immature, locked, height}`
//! - `get_height` → `{height}`
//! - `refresh` → sync with the node: `{height, blocks, rolled_back, rescanned, unverified_at}`
//!   (`unverified_at`: height of the first block the node has not verified yet, where the scan
//!   stopped, or null)
//! - `deep_scan {deposit} | {self: true} | {subaddress}` → `{channels, blocks, found: [{height,
//!   txid, index, n, amount}], height, rescanned}`: the deep scan of 07 §7.1 (D190, a recovery
//!   path): the chain is searched for outputs on every counter below 2^20 of deposit address
//!   `deposit`, of the self (change) channel, or of every contact channel received on
//!   subaddress `subaddress`; outputs beyond the look-ahead window are listed in `found` and
//!   credited by a rescan from the block before the first (`height`: after it; null if nothing
//!   was found). Takes a few seconds per channel and one download of the chain
//! - `get_address {index?}` → `{index, address}`
//! - `create_address` → `{index, address}`
//! - `create_deposit_address` → `{index, address, warning}`
//! - `get_deposit_address {index}` → `{index, address, warning}`
//! - `resolve_address {address}` → `{kind, address}`: validates a full or deposit address of
//!   the wallet's network (code -2 if invalid)
//! - `preview_transfer {destination, amount, tier?}` → `{summary, first_contact, max_amount,
//!   max_amount_total, confirmation}`: what the send confirmation shows before anything is built (07 §7.14;
//!   the signer of an authorized account shows the same): `summary` is `{txs: [{payments:
//!   [{address, pd, amount}], change, tier, fee}], amount, change, fee, tier}`, one entry per
//!   transaction `transfer_split` would build now, then the totals (amounts as decimal strings):
//!   the number of transactions (`txs`) and the total fee (`fee`) to show before confirming.
//!   `amount` 0 previews sending everything (`sweep_all`, `max_amount_total`); `max_amount`: the
//!   most one transaction can pay
//! - `preview_consolidate {tier?, max_txs?, all?, below?}` → `{summary, confirmation}`: the same for
//!   `consolidate` (no payments; the merged value is change; `txs` empty if there is nothing to
//!   merge)
//! - `transfer {destination, amount, tier?}` → `{txid, fee, tier, summary}`
//! - `transfer_split {destination, amount, tier?}` → `{txs: [{txid, amount, fee}], amount, fee,
//!   tier, summary}`: as `transfer`, but an amount needing more inputs than one transaction
//!   takes (8) is paid by several transactions to the same recipient, as many as needed (as
//!   Monero's; 07 §7.2, D182), all built first and then broadcast at once, one after another.
//!   If a broadcast fails, the ones not tried yet are abandoned and the error is returned.
//!   Transactions to one recipient at the same time are linkable by their timing.
//! - `sweep_all {destination, tier?}` → as `transfer_split`: sends everything (every spendable
//!   note, as Monero's `sweep_all`; the amount is `max_amount_total` of `preview_transfer` with
//!   `amount` 0)
//! - `consolidate {tier?, max_txs?, all?, below?}` → `{txs: [{txid, amount, fee, inputs}],
//!   notes, fee, summary}`: self-payments each merging up to 8 of the smallest spendable notes
//!   into one note of this wallet: at most `max_txs` transactions (default 4), or with `all`
//!   as many as needed (as `sweep_all` to one's own address); with `below` (atomic units) only
//!   notes worth less (as `sweep_below`); `txs` is empty if there is nothing to merge
//! - `relay_tx {txid}` → `{txid}`: broadcast a built transaction again
//!
//! A reviewed spend passes `confirmation` from the latest matching preview, including for
//! `sweep_all` (a transfer preview of amount 0). The token is consumed before building. A
//! pending preview or authorized account requires it; a type-0 wallet with no pending
//! preview still supports one-shot spends. `discard_preview {confirmation}` cancels the
//! pending view. The `summary` in successful sends describes what was built, not an approval
//! check the caller must do after broadcasting.
//!
//! `tier` is `0..=3` or `"auto"` (the default): the lowest tier the node's mempool accepts now
//! (06 §6.3, 07 §7.2); the answer's `tier` is the one used. An explicit tier below the node's
//! minimum is an error (code -42) before anything is built.
//! - `get_transfers` → `{in: [...], out: [...]}`
//! - `get_payment_proof {txid}` → `{proof}`
//! - `check_payment_proof {address, proof}` → `{good, received}`
//! - `export_viewkey {incoming?}` → `{key}`
//! - `get_signer_status` → `{owner_type, height, next_leaf, remaining, low}` for an authorized
//!   account (owner type 1, 02 §2.8: its signer's key height, high-water mark and leaves left;
//!   `low` below 64: sweep the account's notes to a new account, 07 §7.13), else
//!   `{owner_type, signer: null}` (`owner_type` null for an incoming-view wallet). A spend whose
//!   signer refuses or fails is error -47.
//! - `get_mining_key` → `{key}`: the account's mining key (`kdm…`, 02 §2.7) for a P2Pool node
//!   (`krado-p2pool --mining-key`); it derives only the mining destinations (07 §7.12)
//!
//! **Access control** (the API can spend): every HTTP request must carry an `Authorization`
//! header — `Bearer <token>` with the random token the daemon writes next to the wallet file
//! (mode 0600), or HTTP Basic credentials given with `--rpc-login user:pass` — and a `Host`
//! header naming a loopback host (`localhost`, `127.0.0.1`, `[::1]`; plus the bind address when
//! bound elsewhere), which defeats DNS rebinding. Other requests get HTTP 403.

pub mod private_file;

use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use base64::Engine;
use jsonrpsee::server::middleware::http::HostFilterLayer;
use jsonrpsee::server::{HttpRequest, HttpResponse, RpcModule, Server, ServerHandle};
use jsonrpsee::types::{ErrorObjectOwned, Params};
use kd_wallet::build::{Consolidation, Recipient, summary_json};
use kd_wallet::proofs::PaymentProof;
use kd_wallet::signer::Breakdown;
use kd_wallet::wallet::Direction;
use kd_wallet::{TIER_AUTO, TransferRequest, Wallet, WalletError};
use serde::Deserialize;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Deposit-address disclosure warning (02 §2.5).
pub const DEPOSIT_WARNING: &str =
    "a deposit address reveals incoming payments to whoever knows it: give it to a single payer";

/// Error code of a node whose TLS key is not the pinned or remembered one (07 §7.11, D161): the
/// message names both fingerprints, `data` carries `{node, expected, presented}`. The wallet
/// accepts a new key only through its `--node` URL (`https://host:port#kdn1…`).
pub const NODE_KEY_CHANGED: i32 = -46;

fn error_data(error: &ErrorObjectOwned) -> Value {
    error
        .data()
        .and_then(|v| serde_json::from_str::<Value>(v.get()).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| json!({}))
}

fn werr(e: &WalletError) -> ErrorObjectOwned {
    let send = match e {
        WalletError::SendUnconfirmed { txid, cause } => Some((txid, cause, "unconfirmed")),
        WalletError::SendRecordingFailed { txid, cause } => Some((txid, cause, "accepted")),
        _ => None,
    };
    if let Some((txid, cause, delivery)) = send {
        let underlying = werr(cause);
        let mut data = error_data(&underlying);
        data["txid"] = json!(hex::encode(txid));
        data["delivery"] = json!(delivery);
        data["recorded"] = json!(false);
        return ErrorObjectOwned::owned(underlying.code(), e.to_string(), Some(data));
    }
    if let WalletError::NodeKey(k) = e {
        use kd_wallet::nodekeys::NodeKeyError as K;
        let data = match k.as_ref() {
            K::UrlMismatch {
                endpoint,
                expected,
                presented,
            }
            | K::Changed {
                endpoint,
                expected,
                presented,
                ..
            } => json!({"node": endpoint, "expected": expected.to_string(),
                        "presented": presented.to_string()}),
            K::Advertised {
                endpoint,
                advertised,
                presented,
                ..
            } => json!({"node": endpoint, "expected": advertised.to_string(),
                        "presented": presented.map(|p| p.to_string())}),
            K::StoreUnavailable { .. } => {
                return ErrorObjectOwned::owned(-1, e.to_string(), None::<()>);
            }
        };
        return ErrorObjectOwned::owned(NODE_KEY_CHANGED, e.to_string(), Some(data));
    }
    let code = match e {
        WalletError::InsufficientFunds { .. } => -38,
        WalletError::Address(_) | WalletError::Invalid(_) => -2,
        WalletError::Node(_) | WalletError::Rejected(_) => -9,
        WalletError::ViewOnly(_) | WalletError::NoFullViewingKey(_) => -13,
        WalletError::ProofRejected(_) => -40,
        WalletError::GapLimit(_) | WalletError::CounterLimit(_) => -41,
        WalletError::TierTooLow { .. } | WalletError::NoTierAccepted => -42,
        WalletError::Signer(_) => -47,
        _ => -1,
    };
    ErrorObjectOwned::owned(code, e.to_string(), None::<()>)
}

fn perr(msg: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(-32602, msg.into(), None::<()>)
}

fn obj<T: serde::de::DeserializeOwned + Default>(p: &Params<'_>) -> Result<T, ErrorObjectOwned> {
    if p.as_str()
        .is_none_or(|s| s.trim().is_empty() || s.trim() == "[]")
    {
        return Ok(T::default());
    }
    if p.is_object() {
        p.parse()
    } else {
        p.clone().one()
    }
}

fn lock(w: &Mutex<Wallet>) -> Result<std::sync::MutexGuard<'_, Wallet>, ErrorObjectOwned> {
    w.lock()
        .map_err(|_| ErrorObjectOwned::owned(-32603, "wallet lock poisoned", None::<()>))
}

/// A `tier` parameter: `0..=3` or `"auto"` (missing: auto).
#[derive(Clone, Copy, Debug)]
struct Tier(u8);

impl Default for Tier {
    fn default() -> Self {
        Self(TIER_AUTO)
    }
}

impl<'de> Deserialize<'de> for Tier {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::String(s) if s == "auto" => Ok(Self(TIER_AUTO)),
            Value::Number(n) => match n.as_u64() {
                Some(t @ 0..=3) => Ok(Self(u8::try_from(t).map_err(serde::de::Error::custom)?)),
                _ => Err(serde::de::Error::custom("tier must be 0..=3 or \"auto\"")),
            },
            _ => Err(serde::de::Error::custom("tier must be 0..=3 or \"auto\"")),
        }
    }
}

#[derive(Deserialize, Default)]
struct IndexParams {
    #[serde(default)]
    index: u32,
}

#[derive(Deserialize, Default)]
struct TransferParams {
    destination: String,
    amount: u64,
    #[serde(default)]
    tier: Tier,
    confirmation: Option<String>,
}

#[derive(Deserialize, Default)]
struct SweepParams {
    destination: String,
    #[serde(default)]
    tier: Tier,
    confirmation: Option<String>,
}

#[derive(Deserialize, Default)]
struct ConsolidateParams {
    #[serde(default)]
    tier: Tier,
    max_txs: Option<usize>,
    #[serde(default)]
    all: bool,
    below: Option<u64>,
    confirmation: Option<String>,
}

#[derive(Deserialize, Default)]
struct ConfirmationParams {
    confirmation: String,
}

impl ConsolidateParams {
    fn opts(&self) -> Result<kd_wallet::build::Consolidation, ErrorObjectOwned> {
        if self.all && self.max_txs.is_some() {
            return Err(perr("give either max_txs or all"));
        }
        Ok(kd_wallet::build::Consolidation {
            max_txs: if self.all {
                None
            } else {
                Some(
                    self.max_txs
                        .unwrap_or(kd_wallet::build::CONSOLIDATE_DEFAULT_TXS),
                )
            },
            below: self.below,
        })
    }
}

#[derive(Deserialize, Default)]
struct TxidParams {
    txid: String,
}

#[derive(Deserialize, Default)]
struct AddressParams {
    address: String,
}

fn txid_param(s: &str) -> Result<[u8; 32], ErrorObjectOwned> {
    hex::decode(s.trim())
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
        .ok_or_else(|| perr("txid must be 32 bytes of hex"))
}

#[derive(Deserialize, Default)]
struct CheckParams {
    address: String,
    proof: String,
}

/// `deep_scan`: exactly one of the three.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct DeepScanParams {
    deposit: Option<u32>,
    #[serde(default, rename = "self")]
    self_channel: bool,
    subaddress: Option<u32>,
}

impl DeepScanParams {
    fn target(&self) -> Result<kd_wallet::deepscan::DeepScanTarget, ErrorObjectOwned> {
        use kd_wallet::deepscan::DeepScanTarget as D;
        match (self.deposit, self.self_channel, self.subaddress) {
            (Some(j), false, None) => Ok(D::Deposit(j)),
            (None, true, None) => Ok(D::SelfChannel),
            (None, false, Some(i)) => Ok(D::Subaddress(i)),
            _ => Err(perr("give exactly one of deposit, self or subaddress")),
        }
    }
}

#[derive(Deserialize, Default)]
struct ViewkeyParams {
    #[serde(default)]
    incoming: bool,
}

type M = RpcModule<Mutex<Wallet>>;
type R = Result<Value, ErrorObjectOwned>;

#[derive(PartialEq, Eq)]
enum ReviewedAction {
    Payment {
        destination: String,
        amount: u64,
        tier: u8,
    },
    Consolidate {
        tier: u8,
        opts: Consolidation,
    },
}

impl ReviewedAction {
    fn payment(destination: &str, amount: u64, tier: u8) -> Self {
        Self::Payment {
            destination: destination.trim().to_owned(),
            amount,
            tier,
        }
    }
}

struct SpendReview {
    token: String,
    action: ReviewedAction,
    txs: Vec<Breakdown>,
}

type ReviewCache = Arc<Mutex<Option<SpendReview>>>;

fn remember_review(
    pending: &mut Option<SpendReview>,
    action: ReviewedAction,
    txs: Vec<Breakdown>,
) -> Result<String, ErrorObjectOwned> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| werr(&WalletError::Randomness))?;
    let token = hex::encode(nonce);
    *pending = Some(SpendReview {
        token: token.clone(),
        action,
        txs,
    });
    Ok(token)
}

/// The wallet lock covers both the review check and the build. A mismatched request does
/// not consume the latest review; a matching token is consumed before any signing attempt.
fn take_review(
    pending: &mut Option<SpendReview>,
    action: ReviewedAction,
    token: Option<&str>,
    wallet: &Wallet,
) -> Result<Option<Vec<Breakdown>>, ErrorObjectOwned> {
    match token {
        Some(token) => {
            if pending
                .as_ref()
                .is_none_or(|r| r.token != token || r.action != action)
            {
                return Err(perr("confirmation does not match the latest preview"));
            }
            Ok(pending.take().map(|r| r.txs))
        }
        None if pending.is_some() || wallet.owner_type() == Some(1) => {
            Err(perr("confirmation from a matching preview is required"))
        }
        None => Ok(None),
    }
}

fn reg(
    m: &mut M,
    name: &'static str,
    f: impl Fn(&Params<'_>, &mut Wallet) -> R + Clone + Send + Sync + 'static,
) -> Result<(), jsonrpsee::core::RegisterMethodError> {
    m.register_blocking_method(name, move |p, ctx, _| -> R {
        let mut w = lock(&ctx)?;
        f(&p, &mut w)
    })?;
    Ok(())
}

fn reg_review(
    m: &mut M,
    name: &'static str,
    cache: &ReviewCache,
    f: fn(&Params<'_>, &mut Wallet, &mut Option<SpendReview>) -> R,
) -> Result<(), jsonrpsee::core::RegisterMethodError> {
    let cache = Arc::clone(cache);
    reg(m, name, move |p, w| {
        let mut pending = cache
            .lock()
            .map_err(|_| ErrorObjectOwned::owned(-32603, "preview lock poisoned", None::<()>))?;
        f(p, w, &mut pending)
    })
}

fn with_send_receipt(
    error: ErrorObjectOwned,
    accepted: Vec<Value>,
    interrupted: Option<[u8; 32]>,
    unattempted: Vec<String>,
    abandoned: Vec<String>,
) -> ErrorObjectOwned {
    // Preserve any existing structured error data, such as a node-key mismatch.
    let mut data = error_data(&error);
    data["accepted"] = Value::Array(accepted);
    data["interrupted_txid"] = json!(interrupted.map(hex::encode));
    data["unattempted_txids"] = json!(unattempted);
    data["abandoned_txids"] = json!(abandoned);
    ErrorObjectOwned::owned(error.code(), error.message(), Some(data))
}

fn interrupted_attempt(
    error: &WalletError,
    txid: [u8; 32],
    row: Value,
    accepted: &mut Vec<Value>,
) -> Option<[u8; 32]> {
    if error.accepted_txid() == Some(txid) {
        accepted.push(row);
        None
    } else {
        Some(txid)
    }
}

fn partial_send_error(
    w: &mut Wallet,
    error: &WalletError,
    accepted: Vec<Value>,
    interrupted: Option<[u8; 32]>,
    tail: &[kd_wallet::build::PendingTx],
) -> ErrorObjectOwned {
    let mut unattempted = Vec::with_capacity(tail.len());
    let mut abandoned = Vec::new();
    for q in tail {
        let id = hex::encode(q.txid);
        if w.abandon(&q.txid).is_ok() {
            abandoned.push(id.clone());
        }
        unattempted.push(id);
    }
    with_send_receipt(werr(error), accepted, interrupted, unattempted, abandoned)
}

/// `transfer_split` and `sweep_all` (`amount` 0): build every transaction of the payment, then
/// broadcast them one after another; a failed broadcast abandons the ones not tried.
fn send_split(
    w: &mut Wallet,
    destination: &str,
    amount: u64,
    tier: u8,
    confirmed: Option<&[Breakdown]>,
) -> R {
    if destination.is_empty() {
        return Err(perr("destination is required"));
    }
    let req = TransferRequest {
        destination: destination.to_string(),
        amount,
        tier,
        inputs: None,
    };
    let txs = match confirmed {
        Some(review) => w.build_transfer_split_confirmed(&req, review),
        None => w.build_transfer_split(&req),
    }
    .map_err(|e| werr(&e))?;
    let summary = built_summary(&txs, Some(destination));
    let mut list = Vec::new();
    for (i, pt) in txs.iter().enumerate() {
        let row = json!({
            "txid": hex::encode(pt.txid),
            "amount": pt.amount,
            "fee": pt.fee,
        });
        if let Err(e) = w.broadcast(&pt.txid) {
            let interrupted = interrupted_attempt(&e, pt.txid, row, &mut list);
            return Err(partial_send_error(w, &e, list, interrupted, &txs[i + 1..]));
        }
        list.push(row);
    }
    Ok(json!({
        "txs": list,
        "amount": txs.iter().map(|t| u128::from(t.amount)).sum::<u128>().to_string(),
        "fee": txs.iter().map(|t| u128::from(t.fee)).sum::<u128>().to_string(),
        "tier": txs.first().map(|t| t.tx.fee_tier),
        "summary": summary,
    }))
}

/// `summary_json` of the summaries of built transactions.
fn built_summary(txs: &[kd_wallet::build::PendingTx], address: Option<&str>) -> Value {
    let b: Vec<_> = txs.iter().map(|t| t.summary.breakdown()).collect();
    summary_json(&b, address)
}

/// The RPC module over a wallet.
pub fn module(wallet: Wallet) -> Result<M, jsonrpsee::core::RegisterMethodError> {
    let mut m = RpcModule::new(Mutex::new(wallet));
    let reviews = Arc::new(Mutex::new(None));
    reg(&mut m, "get_balance", |_, w| {
        let b = w.balance().map_err(|e| werr(&e))?;
        Ok(json!({
            "balance": b.total.to_string(),
            "unlocked_balance": b.spendable.to_string(),
            "immature": b.immature.to_string(),
            "locked": b.locked.to_string(),
            "height": w.synced_height().map_err(|e| werr(&e))?,
        }))
    })?;
    reg(&mut m, "get_height", |_, w| {
        Ok(json!({"height": w.synced_height().map_err(|e| werr(&e))?}))
    })?;
    reg(&mut m, "refresh", |_, w| {
        let r = w.sync().map_err(|e| werr(&e))?;
        Ok(
            json!({"height": r.height, "blocks": r.blocks, "rolled_back": r.rolled_back, "rescanned": r.rescanned, "unverified_at": r.unverified_at}),
        )
    })?;
    reg(&mut m, "deep_scan", |p, w| {
        let p: DeepScanParams = obj(p)?;
        let r = w.deep_scan(p.target()?).map_err(|e| werr(&e))?;
        let found: Vec<Value> = r
            .found
            .iter()
            .map(|h| {
                json!({"height": h.height, "txid": hex::encode(h.txid), "index": h.index,
                       "n": h.n, "amount": h.value.to_string()})
            })
            .collect();
        Ok(json!({
            "channels": r.channels,
            "blocks": r.blocks,
            "found": found,
            "height": r.sync.map(|s| s.height),
            "rescanned": r.sync.is_some_and(|s| s.rescanned),
        }))
    })?;
    reg(&mut m, "get_address", |p, w| {
        let p: IndexParams = obj(p)?;
        Ok(json!({
            "index": p.index,
            "address": w.address(p.index).map_err(|e| werr(&e))?,
        }))
    })?;
    reg(&mut m, "create_address", |_, w| {
        let (i, a) = w.new_address().map_err(|e| werr(&e))?;
        Ok(json!({"index": i, "address": a}))
    })?;
    reg(&mut m, "create_deposit_address", |_, w| {
        let (j, a) = w.new_deposit_address().map_err(|e| werr(&e))?;
        Ok(json!({"index": j, "address": a, "warning": DEPOSIT_WARNING}))
    })?;
    reg(&mut m, "get_deposit_address", |p, w| {
        let p: IndexParams = obj(p)?;
        Ok(
            json!({"index": p.index, "address": w.deposit_address(p.index).map_err(|e| werr(&e))?, "warning": DEPOSIT_WARNING}),
        )
    })?;
    reg(&mut m, "resolve_address", |p, w| {
        let p: AddressParams = obj(p)?;
        let kind = match w.resolve(&p.address).map_err(|e| werr(&e))? {
            Recipient::Full(_) => "full",
            Recipient::Deposit(_) => "deposit",
        };
        Ok(json!({"kind": kind, "address": p.address.trim()}))
    })?;
    reg_review(&mut m, "preview_transfer", &reviews, |p, w, pending| {
        let p: TransferParams = obj(p)?;
        if p.destination.is_empty() {
            return Err(perr("destination is required"));
        }
        let pv = w
            .preview_transfer(&TransferRequest {
                destination: p.destination.clone(),
                amount: p.amount,
                tier: p.tier.0,
                inputs: None,
            })
            .map_err(|e| werr(&e))?;
        let summary = summary_json(&pv.txs, Some(p.destination.as_str()));
        let action = ReviewedAction::payment(&p.destination, p.amount, p.tier.0);
        let confirmation = remember_review(pending, action, pv.txs)?;
        Ok(json!({
            "summary": summary,
            "confirmation": confirmation,
            "first_contact": pv.quote.first_contact,
            "max_amount": pv.quote.max_amount.to_string(),
            "max_amount_total": pv.quote.max_amount_total.to_string(),
        }))
    })?;
    reg_review(&mut m, "preview_consolidate", &reviews, |p, w, pending| {
        let p: ConsolidateParams = obj(p)?;
        let opts = p.opts()?;
        let txs = w
            .preview_consolidation(p.tier.0, &opts)
            .map_err(|e| werr(&e))?;
        let summary = summary_json(&txs, None);
        let confirmation = remember_review(
            pending,
            ReviewedAction::Consolidate {
                tier: p.tier.0,
                opts,
            },
            txs,
        )?;
        Ok(json!({"summary": summary, "confirmation": confirmation}))
    })?;
    reg_review(&mut m, "discard_preview", &reviews, |p, _, pending| {
        let p: ConfirmationParams = obj(p)?;
        if pending.as_ref().is_none_or(|r| r.token != p.confirmation) {
            return Err(perr("confirmation does not match the latest preview"));
        }
        *pending = None;
        Ok(json!({"discarded": true}))
    })?;
    reg_review(&mut m, "transfer", &reviews, |p, w, pending| {
        let p: TransferParams = obj(p)?;
        if p.destination.is_empty() {
            return Err(perr("destination is required"));
        }
        if p.amount == 0 {
            return Err(perr("amount must be positive"));
        }
        let action = ReviewedAction::payment(&p.destination, p.amount, p.tier.0);
        let confirmed = take_review(pending, action, p.confirmation.as_deref(), w)?;
        let req = TransferRequest {
            destination: p.destination.clone(),
            amount: p.amount,
            tier: p.tier.0,
            inputs: None,
        };
        let pt = match confirmed {
            Some(confirmed) => {
                if confirmed.len() != 1 {
                    return Err(perr(
                        "confirmation is for split sending; use transfer_split",
                    ));
                }
                w.build_transfer_split_confirmed(&req, &confirmed)
                    .and_then(|mut result| result.pop().ok_or(WalletError::SummaryChanged))
            }
            None => w.build_transfer(&req),
        }
        .map_err(|e| werr(&e))?;
        w.broadcast(&pt.txid).map_err(|e| werr(&e))?;
        Ok(json!({
            "txid": hex::encode(pt.txid),
            "fee": pt.fee,
            "tier": pt.tx.fee_tier,
            "summary": summary_json(&[pt.summary.breakdown()], Some(p.destination.as_str())),
        }))
    })?;
    reg_review(&mut m, "transfer_split", &reviews, |p, w, pending| {
        let p: TransferParams = obj(p)?;
        if p.amount == 0 {
            return Err(perr("amount must be positive (sweep_all sends everything)"));
        }
        let action = ReviewedAction::payment(&p.destination, p.amount, p.tier.0);
        let confirmed = take_review(pending, action, p.confirmation.as_deref(), w)?;
        send_split(w, &p.destination, p.amount, p.tier.0, confirmed.as_deref())
    })?;
    reg_review(&mut m, "sweep_all", &reviews, |p, w, pending| {
        let p: SweepParams = obj(p)?;
        let action = ReviewedAction::payment(&p.destination, 0, p.tier.0);
        let confirmed = take_review(pending, action, p.confirmation.as_deref(), w)?;
        send_split(w, &p.destination, 0, p.tier.0, confirmed.as_deref())
    })?;
    reg_review(&mut m, "consolidate", &reviews, |p, w, pending| {
        let p: ConsolidateParams = obj(p)?;
        let opts = p.opts()?;
        let action = ReviewedAction::Consolidate {
            tier: p.tier.0,
            opts,
        };
        let confirmed = take_review(pending, action, p.confirmation.as_deref(), w)?;
        let txs = match confirmed {
            Some(confirmed) => w.build_consolidation_confirmed(p.tier.0, &opts, &confirmed),
            None => w.build_consolidation(p.tier.0, &opts),
        }
        .map_err(|e| werr(&e))?;
        let summary = built_summary(&txs, None);
        let mut list = Vec::new();
        for (i, pt) in txs.iter().enumerate() {
            let merged: u128 = match w.sent(&pt.txid) {
                Ok(Some(s)) => s.outputs.iter().map(|o| u128::from(o.value)).sum(),
                Ok(None) => {
                    return Err(partial_send_error(
                        w,
                        &WalletError::Corrupt("missing built consolidation"),
                        list,
                        None,
                        &txs[i..],
                    ));
                }
                Err(e) => return Err(partial_send_error(w, &e, list, None, &txs[i..])),
            };
            let row = json!({
                "txid": hex::encode(pt.txid),
                "amount": merged.to_string(),
                "fee": pt.fee,
                "inputs": pt.inputs,
            });
            if let Err(e) = w.broadcast(&pt.txid) {
                let interrupted = interrupted_attempt(&e, pt.txid, row, &mut list);
                return Err(partial_send_error(w, &e, list, interrupted, &txs[i + 1..]));
            }
            list.push(row);
        }
        Ok(json!({
            "txs": list,
            "notes": txs.iter().map(|t| t.inputs).sum::<usize>(),
            "fee": txs.iter().map(|t| u128::from(t.fee)).sum::<u128>().to_string(),
            "summary": summary,
        }))
    })?;
    reg(&mut m, "relay_tx", |p, w| {
        let p: TxidParams = obj(p)?;
        let txid = txid_param(&p.txid)?;
        w.broadcast(&txid).map_err(|e| werr(&e))?;
        Ok(json!({"txid": hex::encode(txid)}))
    })?;
    reg(&mut m, "get_transfers", |_, w| {
        let mut inc = Vec::new();
        let mut out = Vec::new();
        for t in w.transfers().map_err(|e| werr(&e))? {
            let v = json!({
                "height": t.height,
                "txid": t.txid.map(hex::encode),
                "amount": t.amount.to_string(),
                "fee": t.fee,
                "detail": t.detail,
                "self_transfer": t.self_transfer,
            });
            if t.direction == Direction::In {
                inc.push(v);
            } else {
                out.push(v);
            }
        }
        Ok(json!({"in": inc, "out": out}))
    })?;
    reg(&mut m, "get_payment_proof", |p, w| {
        let p: TxidParams = obj(p)?;
        let txid = txid_param(&p.txid)?;
        let proof = w.payment_proof(&txid).map_err(|e| werr(&e))?;
        Ok(json!({"proof": proof.to_hex()}))
    })?;
    reg(&mut m, "check_payment_proof", |p, w| {
        let p: CheckParams = obj(p)?;
        let proof = PaymentProof::from_hex(&p.proof).map_err(|e| werr(&e))?;
        w.resolve(&p.address).map_err(|e| werr(&e))?;
        match w.verify_payment_proof(&p.address, &proof) {
            Ok(v) => Ok(json!({"good": true, "received": v})),
            Err(WalletError::ProofRejected(r)) => Ok(json!({"good": false, "reason": r})),
            Err(e) => Err(werr(&e)),
        }
    })?;
    reg(&mut m, "export_viewkey", |p, w| {
        let p: ViewkeyParams = obj(p)?;
        Ok(json!({"key": w.export_viewkey(!p.incoming).map_err(|e| werr(&e))?}))
    })?;
    reg(&mut m, "get_signer_status", |_, w| {
        Ok(match w.signer_status().map_err(|e| werr(&e))? {
            Some(s) => json!({
                "owner_type": w.owner_type(),
                "height": s.height,
                "next_leaf": s.next_leaf,
                "remaining": s.remaining,
                "low": s.low(),
            }),
            None => json!({"owner_type": w.owner_type(), "signer": null}),
        })
    })?;
    reg(&mut m, "get_mining_key", |_, w| {
        Ok(json!({"key": w.mining_key().map_err(|e| werr(&e))?}))
    })?;
    Ok(m)
}

/// Client credentials required by the server.
#[derive(Clone)]
pub enum RpcAuth {
    /// `Authorization: Bearer <token>`.
    Token(Zeroizing<String>),
    /// HTTP Basic `user:pass` (`--rpc-login`).
    Login(Zeroizing<String>),
}

impl std::fmt::Debug for RpcAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            RpcAuth::Token(_) => "RpcAuth::Token(<redacted>)",
            RpcAuth::Login(_) => "RpcAuth::Login(<redacted>)",
        })
    }
}

impl RpcAuth {
    /// A fresh random token (32 bytes, hex).
    pub fn random_token() -> std::io::Result<Self> {
        let mut b = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut b[..]).map_err(|_| std::io::Error::other("no system randomness"))?;
        Ok(RpcAuth::Token(Zeroizing::new(hex::encode(&b[..]))))
    }

    /// Parse `user:pass`.
    pub fn login(user_pass: &str) -> Result<Self, String> {
        match user_pass.split_once(':') {
            Some((u, p)) if !u.is_empty() && !p.is_empty() => {
                Ok(RpcAuth::Login(Zeroizing::new(user_pass.to_string())))
            }
            _ => Err("--rpc-login must be user:password (both non-empty)".into()),
        }
    }

    /// The exact `Authorization` header value a client must send.
    pub fn header_value(&self) -> Zeroizing<String> {
        match self {
            RpcAuth::Token(t) => Zeroizing::new(format!("Bearer {}", t.as_str())),
            RpcAuth::Login(l) => Zeroizing::new(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(l.as_bytes())
            )),
        }
    }

    /// Write a token to `path`, readable by the owner only ([`private_file`]: a new file of
    /// mode 0600 on Unix, an explicit owner-only DACL on Windows, as Monero's
    /// `private_file`).
    pub fn write_token_file(&self, path: &Path) -> std::io::Result<()> {
        let RpcAuth::Token(t) = self else {
            return Err(std::io::Error::other("not a token"));
        };
        use std::io::Write;
        let mut f = private_file::create(path)?;
        f.write_all(t.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()
    }
}

/// HTTP middleware: requires the exact `Authorization` header (constant-time comparison).
#[derive(Clone, Debug)]
pub struct AuthLayer(Arc<RpcAuth>);

impl<S> tower::Layer<S> for AuthLayer {
    type Service = AuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthService {
            inner,
            auth: self.0.clone(),
        }
    }
}

/// See [`AuthLayer`].
#[derive(Clone, Debug)]
pub struct AuthService<S> {
    inner: S,
    auth: Arc<RpcAuth>,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl<S, B> tower::Service<HttpRequest<B>> for AuthService<S>
where
    S: tower::Service<HttpRequest<B>, Response = HttpResponse>,
    S::Error: Into<BoxError> + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, req: HttpRequest<B>) -> Self::Future {
        let expected = self.auth.header_value();
        let ok = req
            .headers()
            .get("authorization")
            .is_some_and(|v| bool::from(v.as_bytes().ct_eq(expected.as_bytes())));
        if ok {
            let fut = self.inner.call(req);
            Box::pin(async move { fut.await.map_err(Into::into) })
        } else {
            Box::pin(async { Ok(jsonrpsee::server::http::response::denied()) })
        }
    }
}

/// Hosts accepted in the `Host` header: loopback names, plus `bind` if it is not loopback.
pub fn allowed_hosts(bind: &SocketAddr) -> Vec<String> {
    let mut hosts: Vec<String> = ["localhost:*", "127.0.0.1:*", "[::1]:*"]
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    if !bind.ip().is_loopback() && !bind.ip().is_unspecified() {
        hosts.push(match bind {
            SocketAddr::V4(a) => format!("{}:*", a.ip()),
            SocketAddr::V6(a) => format!("[{}]:*", a.ip()),
        });
    }
    hosts
}

/// Refuse a non-loopback bind address unless HTTP Basic credentials are configured.
pub fn check_bind(bind: &SocketAddr, auth: &RpcAuth) -> Result<(), String> {
    if bind.ip().is_loopback() || matches!(auth, RpcAuth::Login(_)) {
        Ok(())
    } else {
        Err(format!(
            "refusing to listen on non-loopback address {bind} without --rpc-login"
        ))
    }
}

/// Serve the wallet RPC on `addr` with access control (see the module documentation).
pub async fn serve(
    addr: SocketAddr,
    wallet: Wallet,
    auth: RpcAuth,
) -> std::io::Result<(SocketAddr, ServerHandle)> {
    check_bind(&addr, &auth).map_err(std::io::Error::other)?;
    let hosts = HostFilterLayer::new(allowed_hosts(&addr)).map_err(std::io::Error::other)?;
    let middleware = tower::ServiceBuilder::new()
        .layer(hosts)
        .layer(AuthLayer(Arc::new(auth)));
    let server = Server::builder()
        .set_http_middleware(middleware)
        .build(addr)
        .await?;
    let local = server.local_addr()?;
    let m = module(wallet).map_err(std::io::Error::other)?;
    Ok((local, server.start(m)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonrpsee::core::client::ClientT;
    use jsonrpsee::rpc_params;
    use jsonrpsee_http_client::{HeaderMap, HeaderValue, HttpClient, HttpClientBuilder};
    use kd_wallet::{RpcNode, WalletConfig};

    #[test]
    fn partial_send_error_keeps_the_accepted_prefix_and_original_error() {
        let accepted = vec![json!({"txid": hex::encode([1; 32]), "amount": 20})];
        let tail = hex::encode([3; 32]);
        let error = with_send_receipt(
            ErrorObjectOwned::owned(-9, "send refused", Some(json!({"marker": 42}))),
            accepted.clone(),
            Some([2; 32]),
            vec![tail.clone()],
            vec![tail.clone()],
        );
        assert_eq!(error.code(), -9);
        assert_eq!(error.message(), "send refused");
        let data: Value =
            serde_json::from_str(error.data().expect("receipt").get()).expect("JSON data");
        assert_eq!(data["accepted"], json!(accepted));
        assert_eq!(data["interrupted_txid"], hex::encode([2; 32]));
        assert_eq!(data["unattempted_txids"], json!([tail.clone()]));
        assert_eq!(data["abandoned_txids"], json!([tail]));
        assert_eq!(data["marker"], 42);
    }

    #[test]
    fn matching_acknowledgement_survives_a_local_recording_failure() {
        let txid = [2; 32];
        let failure = WalletError::SendRecordingFailed {
            txid,
            cause: Box::new(WalletError::Db("fixture: commit failed".into())),
        };
        let prior = json!({"txid": hex::encode([1; 32]), "amount": 10});
        let current = json!({"txid": hex::encode(txid), "amount": 20});
        let mut accepted = vec![prior.clone()];
        let interrupted = interrupted_attempt(&failure, txid, current.clone(), &mut accepted);
        assert_eq!(interrupted, None);
        let error = with_send_receipt(werr(&failure), accepted, interrupted, vec![], vec![]);
        let data = error_data(&error);
        assert_eq!(data["accepted"], json!([prior, current]));
        assert_eq!(data["txid"], hex::encode(txid));
        assert_eq!(data["delivery"], "accepted");
        assert_eq!(data["recorded"], false);
        assert!(data["interrupted_txid"].is_null());
    }

    #[test]
    fn unconfirmed_send_exposes_local_id_after_a_key_store_failure() {
        let txid = [2; 32];
        let failure = WalletError::SendUnconfirmed {
            txid,
            cause: Box::new(WalletError::NodeKey(Box::new(
                kd_wallet::nodekeys::NodeKeyError::StoreUnavailable {
                    endpoint: "fixture".into(),
                    detail: "fixture: cannot read store".into(),
                },
            ))),
        };
        let error = werr(&failure);
        assert!(error.message().contains("over this connection"));
        let data = error_data(&error);
        assert_eq!(data["txid"], hex::encode(txid));
        assert_eq!(data["delivery"], "unconfirmed");
        assert!(failure.accepted_txid().is_none());
    }

    fn client(url: &str, auth: Option<&str>) -> HttpClient {
        let mut h = HeaderMap::new();
        if let Some(a) = auth {
            h.insert("authorization", HeaderValue::from_str(a).expect("header"));
        }
        HttpClientBuilder::default()
            .set_headers(h)
            .build(url)
            .expect("client")
    }

    fn test_wallet() -> Wallet {
        let (cfg, _) = WalletConfig::preset("devnet").expect("preset");
        let node = Box::new(RpcNode::new("http://127.0.0.1:1").expect("url"));
        Wallet::create(None, "", cfg, node, "", Some(0))
            .expect("wallet")
            .0
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn access_control() {
        let token = RpcAuth::random_token().expect("token");
        let header = token.header_value();
        let (addr, handle) = serve(
            "127.0.0.1:0".parse().expect("addr"),
            test_wallet(),
            token.clone(),
        )
        .await
        .expect("serve");
        let url = format!("http://{addr}");
        // No, wrong or other-scheme credentials: refused.
        for bad in [None, Some("Bearer 00"), Some("Basic dXNlcjpwYXNz")] {
            let r: Result<Value, _> = client(&url, bad).request("get_height", rpc_params![]).await;
            assert!(r.is_err(), "{bad:?}");
        }
        let v: Value = client(&url, Some(&header))
            .request("get_height", rpc_params![])
            .await
            .expect("authorised");
        assert_eq!(v["height"], Value::Null);
        // DNS rebinding: a foreign Host header is refused even with the right token.
        let foreign = format!("http://evil.example:{}", addr.port());
        let mut h = HeaderMap::new();
        h.insert("authorization", HeaderValue::from_str(&header).expect("h"));
        h.insert(
            "host",
            HeaderValue::from_str(&format!("evil.example:{}", addr.port())).expect("h"),
        );
        let c = HttpClientBuilder::default()
            .set_headers(h)
            .build(&url)
            .expect("client");
        let r: Result<Value, _> = c.request("get_height", rpc_params![]).await;
        assert!(r.is_err(), "{foreign}");
        // The same request with a loopback Host name is served.
        let mut h = HeaderMap::new();
        h.insert("authorization", HeaderValue::from_str(&header).expect("h"));
        h.insert(
            "host",
            HeaderValue::from_str(&format!("localhost:{}", addr.port())).expect("h"),
        );
        let c = HttpClientBuilder::default()
            .set_headers(h)
            .build(&url)
            .expect("client");
        let r: Result<Value, _> = c.request("get_height", rpc_params![]).await;
        assert!(r.is_ok(), "{r:?}");
        handle.stop().expect("stop");
        // Basic credentials.
        let login = RpcAuth::login("alice:s3cret").expect("login");
        assert!(RpcAuth::login("alice").is_err());
        assert!(RpcAuth::login(":x").is_err());
        let (addr, handle) = serve(
            "127.0.0.1:0".parse().expect("addr"),
            test_wallet(),
            login.clone(),
        )
        .await
        .expect("serve");
        let v: Value = client(&format!("http://{addr}"), Some(&login.header_value()))
            .request("get_height", rpc_params![])
            .await
            .expect("basic");
        assert_eq!(v["height"], Value::Null);
        handle.stop().expect("stop");
        // Non-loopback binds need --rpc-login.
        let public: SocketAddr = "0.0.0.0:0".parse().expect("addr");
        assert!(check_bind(&public, &token).is_err());
        assert!(check_bind(&public, &login).is_ok());
        assert!(serve(public, test_wallet(), token.clone()).await.is_err());
        // The token file is private.
        let dir = std::env::temp_dir().join(format!("kd-rpc-token-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let f = dir.join("w.rpc-token");
        token.write_token_file(&f).expect("write");
        let RpcAuth::Token(t) = &token else {
            unreachable!()
        };
        assert_eq!(
            std::fs::read_to_string(&f).expect("read").trim(),
            t.as_str()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&f).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            // A readable file left at the path is replaced by a private one.
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            token.write_token_file(&f).expect("rewrite");
            let mode = std::fs::metadata(&f).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
        assert!(!format!("{token:?}{login:?}").contains("s3cret"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn methods_without_a_node() {
        let w = test_wallet();
        let primary = w.address(0).expect("addr");
        let token = RpcAuth::random_token().expect("token");
        let (addr, handle) = serve("127.0.0.1:0".parse().expect("addr"), w, token.clone())
            .await
            .expect("serve");
        let c = client(&format!("http://{addr}"), Some(&token.header_value()));
        let v: Value = c
            .request("get_address", rpc_params![])
            .await
            .expect("get_address");
        assert_eq!(v["address"], primary);
        assert!(v.get("short_address").is_none());
        let v: Value = c
            .request("create_address", rpc_params![])
            .await
            .expect("create");
        assert_eq!(v["index"], 1);
        let v: Value = c
            .request("create_deposit_address", rpc_params![])
            .await
            .expect("deposit");
        assert!(v["address"].as_str().expect("s").starts_with("kddt1"));
        let v: Value = c
            .request("get_balance", rpc_params![])
            .await
            .expect("balance");
        assert_eq!(v["balance"], "0");
        let v: Value = c
            .request("export_viewkey", rpc_params![json!({"incoming": true})])
            .await
            .expect("viewkey");
        assert!(v["key"].as_str().expect("s").starts_with("kdvt1"));
        let v: Value = c
            .request("get_transfers", rpc_params![])
            .await
            .expect("transfers");
        assert_eq!(v["in"], json!([]));
        // Node unreachable / bad input: errors, not crashes.
        let r: Result<Value, _> = c
            .request(
                "transfer",
                rpc_params![json!({"destination": primary, "amount": 1})],
            )
            .await;
        assert!(r.is_err());
        let r: Result<Value, _> = c
            .request("get_payment_proof", rpc_params![json!({"txid": "zz"})])
            .await;
        assert!(r.is_err());
        let v: Value = c
            .request(
                "check_payment_proof",
                rpc_params![json!({"address": primary, "proof": "00"})],
            )
            .await
            .unwrap_or(Value::Null);
        assert_ne!(v["good"], true);
        handle.stop().expect("stop");
    }
}
