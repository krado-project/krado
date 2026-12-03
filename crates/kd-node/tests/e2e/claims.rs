//! Checks every claiming block of the followed node's main chain as it appears (05 §5.7): the
//! claim's leaf count, one payee output per payee position `P(n)` in positional order, every
//! payee output to the aggregator's (one) `pd`, and the values: the split of
//! `payout = AGG[E] − min(AGG[E], F_min(h) · EPOCH_PROOF_WEIGHT)` among the positions
//! (`kd_consensus::payee::split`). `F_min(h)` is served only within the anchor window, so the
//! check runs as a background hook of every wait of the test.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::procs::{Devnet, log};

/// One checked claim.
#[derive(Clone, Debug)]
pub struct Claim {
    /// Claiming block id (hex).
    pub block: String,
    /// Its height.
    pub height: u64,
    /// The claimed epoch.
    pub epoch: u64,
    /// Its leaf count.
    pub n: u64,
    /// `AGG[E]`.
    pub agg: u128,
    /// `F_min(h)`.
    pub f_min: u128,
    /// Sum of the payee outputs.
    pub payout: u128,
    /// Payee outputs (positions).
    pub positions: usize,
    /// The one `pd` of every position.
    pub pd: [u8; 32],
}

/// Results of the checker.
#[derive(Debug, Default)]
pub struct Claims {
    /// Checked claims by block id and claim index.
    pub checked: BTreeMap<(String, usize), Claim>,
    /// Failures (the test asserts none).
    pub failures: Vec<String>,
}

/// The checker's state.
pub struct Checker {
    node: usize,
    pd: Option<[u8; 32]>,
    weight: u128,
    epoch_len: u64,
    scanned: u64,
    last: Option<Instant>,
    /// `AGG[E]` read while `E` was complete and unclaimed (the node reports it only then), by
    /// epoch and the id of `last(E)`.
    aggs: BTreeMap<(u64, String), u128>,
    out: Arc<Mutex<Claims>>,
}

impl Checker {
    /// A checker of node `node`'s chain; every position of a claim pays one `pd`, which is
    /// `pd` if given (else a fresh one per epoch, checked by the test).
    pub fn new(
        node: usize,
        pd: Option<[u8; 32]>,
        weight: u64,
        epoch_len: u64,
    ) -> (Self, Arc<Mutex<Claims>>) {
        let out = Arc::new(Mutex::new(Claims::default()));
        (
            Self {
                node,
                pd,
                weight: u128::from(weight),
                epoch_len,
                scanned: 0,
                last: None,
                aggs: BTreeMap::new(),
                out: Arc::clone(&out),
            },
            out,
        )
    }

    /// Polls (at most every 5 s): checks the claims of the blocks from 30 below the last
    /// scanned height to the tip that were not checked yet (short reorganisations included).
    pub fn poll(&mut self, d: &Devnet) {
        if self
            .last
            .is_some_and(|t| t.elapsed() < Duration::from_secs(5))
        {
            return;
        }
        self.last = Some(Instant::now());
        if !d.running(self.node) {
            return;
        }
        self.observe_aggs(d);
        let tip = d.height(self.node);
        let from = self.scanned.saturating_sub(30).max(1);
        if tip < from {
            return;
        }
        // One page of at most 100 blocks per poll, plus the parent of the first.
        let count = (tip + 1 - from).min(100);
        let Ok(v) = d.rpc(
            self.node,
            "get_blocks",
            json!({"from": from - 1, "count": count + 1}),
        ) else {
            return;
        };
        let Some(arr) = v.as_array() else { return };
        let mut prev_ep: Option<u64> = None;
        for b in arr {
            let Some((id, header, body)) = decode(b) else {
                return;
            };
            let ep = header.epochs_proven;
            let Some(pe) = prev_ep.replace(ep) else {
                continue; // the parent of the page
            };
            let k = ep.saturating_sub(pe);
            if k > 0 && !self.lock().checked.contains_key(&(id.clone(), 0)) {
                self.check(d, &id, &header, &body, pe, k);
            }
            self.scanned = self.scanned.max(header.height);
        }
    }

    /// Reads `AGG[E]` of the first complete unclaimed epochs.
    fn observe_aggs(&mut self, d: &Devnet) {
        let Some(info) = d.info(self.node) else {
            return;
        };
        let (Some(ep), Some(tip)) = (info["epochs_proven"].as_u64(), info["height"].as_u64())
        else {
            return;
        };
        for e in ep..ep + 8 {
            let last = (e + 1) * self.epoch_len - 1;
            if last > tip {
                break;
            }
            let Some(id) = d.block_id_at(self.node, last) else {
                return;
            };
            if self.aggs.contains_key(&(e, id.clone())) {
                continue;
            }
            let Some(v) = d.epoch_info(self.node, e) else {
                return;
            };
            if v["claimed"] == false
                && v["complete"] == true
                && let Some(a) = v["agg"].as_str().and_then(|s| s.parse::<u128>().ok())
            {
                self.aggs.insert((e, id), a);
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Claims> {
        self.out
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn fail(&self, msg: String) {
        log(format!("CLAIM CHECK FAILED: {msg}"));
        self.lock().failures.push(msg);
    }

    fn check(
        &self,
        d: &Devnet,
        id: &str,
        header: &kd_core::types::Header,
        body: &kd_core::types::BlockBody,
        first: u64,
        k: u64,
    ) {
        let h = header.height;
        let cb = &body.coinbase;
        if cb.claims.len() as u64 != k || body.epoch_proofs.len() as u64 > k {
            self.fail(format!(
                "block {h}: {k} claims in the header, {} leaf counts, {} proofs",
                cb.claims.len(),
                body.epoch_proofs.len()
            ));
            return;
        }
        let Some(f_min) = d
            .rpc(self.node, "get_f_min", json!({"height": h}))
            .ok()
            .and_then(|v| v["f_min"].as_str().and_then(|s| s.parse::<u128>().ok()))
        else {
            // Out of the anchor window (or a reorg in between): retried on the next poll
            // while within the window.
            return;
        };
        let mut off = 0usize;
        for (i, &n) in cb.claims.iter().enumerate() {
            let e = first + i as u64;
            let p = kd_core::payee::payee_count(n);
            let Some(outs) = cb.outputs.get(off..off + p) else {
                self.fail(format!("block {h}: claim {i} lacks payee outputs"));
                return;
            };
            off += p;
            let Some(last_id) = d.block_id_at(self.node, (e + 1) * self.epoch_len - 1) else {
                return;
            };
            let Some(&agg) = self.aggs.get(&(e, last_id)) else {
                self.fail(format!(
                    "block {h}: AGG of epoch {e} was not observed before its claim"
                ));
                return;
            };
            if let Some(ep) = body.epoch_proofs.get(i)
                && (ep.epoch != e || ep.n_leaves != n)
            {
                self.fail(format!(
                    "block {h}: proof {i} is of epoch {} with n {} (claim {e}, n {n})",
                    ep.epoch, ep.n_leaves
                ));
            }
            let incl = agg.min(f_min.saturating_mul(self.weight));
            let payout = agg - incl;
            let expect = u64::try_from(payout)
                .ok()
                .and_then(|p| kd_consensus::payee::split(p, n));
            let values: Vec<u64> = outs.iter().map(|o| o.value).collect();
            if expect.as_deref() != Some(values.as_slice()) {
                self.fail(format!(
                    "block {h} epoch {e}: payee values {values:?}, expected {expect:?} \
                     (AGG {agg}, F_min {f_min}, incl {incl})"
                ));
            }
            let pd = self
                .pd
                .unwrap_or_else(|| outs.first().map_or([0; 32], |o| o.pd));
            if let Some(o) = outs.iter().find(|o| o.pd != pd) {
                self.fail(format!(
                    "block {h} epoch {e}: payee output to {} instead of the aggregator's {}",
                    hex::encode(o.pd),
                    hex::encode(pd)
                ));
            }
            let c = Claim {
                block: id.to_owned(),
                height: h,
                epoch: e,
                n,
                agg,
                f_min,
                payout,
                positions: p,
                pd,
            };
            log(format!(
                "claim checked: block {h} claims epoch {e} (n {n}, {p} payee positions, \
                 AGG {agg}, F_min {f_min}, payout {payout})"
            ));
            self.lock().checked.insert((id.to_owned(), i), c);
        }
    }
}

/// Decodes a `get_blocks` entry.
pub fn decode(b: &Value) -> Option<(String, kd_core::types::Header, kd_core::types::BlockBody)> {
    let id = b["id"].as_str()?.to_owned();
    let header = kd_core::types::Header::decode(&hex::decode(b["header"].as_str()?).ok()?).ok()?;
    let body = kd_core::types::BlockBody::decode(&hex::decode(b["body"].as_str()?).ok()?).ok()?;
    Some((id, header, body))
}
