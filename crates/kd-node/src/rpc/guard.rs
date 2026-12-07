//! Admission of RPC requests before jsonrpsee sees them (06 §6.8, D176).
//!
//! jsonrpsee buffers a request body in full and then deserialises it, and parts of that
//! deserialisation amplify memory: the request `id` is an untagged enum (serde buffers the whole
//! value, 32 bytes per JSON value, before it tries the variants), a batch is first parsed into a
//! vector of raw values and only then checked against the batch limit. A body of tens of
//! megabytes of `0,` thus became gigabytes (node audit 2026-11-15, C1). [`GuardLayer`] reads
//! the body itself and hands jsonrpsee only bodies that are small for what they carry:
//!
//! - **Per-method body limits** ([`Limits::of`]): only the methods that carry a block, a
//!   transaction, an epoch proof or a P2Pool split get large bodies; every other method, every
//!   batch and every request whose `method` is not among the first [`SMALL_BODY`] bytes gets
//!   [`SMALL_BODY`]. The method is read from the body as it arrives ([`sniff`]), so a body over
//!   its method's limit is refused (HTTP 413) as soon as it passes it; a `Content-Length` over
//!   it is refused before the body is read.
//! - **A bound on the JSON values** of a request ([`count_values`]), checked by a streaming pass
//!   that allocates nothing per value, before jsonrpsee parses it: whatever jsonrpsee or a
//!   method then buffers is proportional to that bound. A batch has at most
//!   [`super::MAX_RPC_BATCH`] calls, checked in the same pass.
//! - **Bodies are read before the request takes one of jsonrpsee's in-progress slots** (they
//!   are taken by the service this layer wraps), so a slow body holds only its client's request
//!   slot, never a global one (node audit M1). On a public listener the body must arrive at the
//!   minimum rate of [`BodyPace`].
//!
//! The layer also tells the methods which listener served the request ([`Access`]).

use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll};

use hyper::body::{Body, Bytes};
use jsonrpsee::server::{HttpBody, HttpRequest, HttpResponse};
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use tokio::time::Instant;
use tower::Service;

use super::http::{BodyPace, BoxError};

/// Body limit of every method without a larger one of its own, of batches, and of requests
/// whose method is not known within these first bytes.
pub const SMALL_BODY: u32 = 64 * 1024;
/// JSON values of a request whose method has no larger bound of its own (and of a batch).
pub const SMALL_VALUES: u32 = 1024;
/// JSON values of a request carrying one object (a block, a transaction, an epoch proof).
pub const OBJECT_VALUES: u32 = 64;
/// JSON values of `get_block_template` (a P2Pool `miner_split` of up to `kd_split::MAX_ENTRIES`
/// = 16 384 entries of three values each).
pub const TEMPLATE_VALUES: u32 = 4 * 16_384 + 256;
/// Body limit of `get_block_template`: the `miner_split` of [`TEMPLATE_VALUES`] (an entry is a
/// 64-character `pd` and a decimal weight of at most 78 digits, under 200 bytes).
pub const TEMPLATE_BODY: u32 = 4 << 20;
/// JSON values of `validate_block_template`: a `txid` per transaction of a share (at most
/// 6 144, 06 §6.12.2), two per supplied transaction (at most 64), and a few more.
pub const VALIDATE_VALUES: u32 = 6_144 + 2 * 64 + 256;
/// JSON framing allowed around the hex of a transaction or an epoch proof.
const FRAMING: u64 = 16 * 1024;
/// Bytes of an encoded transaction at most (the fixed shapes are a few hundred bytes; the
/// bound is generous).
const TX_BYTES: u64 = 64 * 1024;
/// Hex bytes of the transactions supplied to `validate_block_template` at most: they come from
/// one `ShareTxs` frame, and a relayed block is one frame too (`MAX_FRAME_LEN`, 32 MiB). 64
/// Q128 transactions (1.30 MB `WITNESS_MAX`, D350) would be ~166 MB of hex; this is 65 MiB.
const SUPPLIED_MAX: u32 = 2 * kd_p2p::MAX_FRAME_LEN + (1 << 20);
/// The method is looked for again once this many more bytes of an unknown body arrived.
const SNIFF_STEP: usize = 1024;

/// The listener (and its kind) that received a request, inserted into the request's extensions
/// for the methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// A client of a trusted listener (`--rpc-bind`): every method, no per-client limits.
    Trusted,
    /// A client of a restricted listener (`--rpc-restricted-bind`) or of the onion listener,
    /// whatever its address: the restricted method
    /// set ([`super::PUBLIC_METHODS`]) and the per-client limits. The listener's network zone
    /// (D177; `get_public_nodes` answers from its table only, D176): [`Zone::Clearnet`] for
    /// the restricted bind (clients over clearnet, possibly through Tor exits),
    /// [`Zone::Tor`] for the onion RPC listener (D137).
    Public(Zone),
}

pub use crate::net::Zone;

/// The limits of one request: its body in bytes and its JSON values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MethodLimit {
    /// Body bytes.
    pub body: u32,
    /// JSON values (every scalar, array and object counts one).
    pub values: u32,
}

/// The small limit of [`SMALL_BODY`] and [`SMALL_VALUES`].
pub const SMALL: MethodLimit = MethodLimit {
    body: SMALL_BODY,
    values: SMALL_VALUES,
};

/// Request limits per method (06 §6.8, D176).
#[derive(Clone, Debug)]
pub struct Limits {
    /// The block limit of `submit_block` ([`super::max_rpc_body`]), recomputed as the medians
    /// change.
    block: Arc<AtomicU32>,
    /// `send_raw_transaction`: the hex of the largest transaction and witness.
    tx: u32,
    /// `submit_epoch_proof`: the hex of the largest epoch-proof object.
    epoch_proof: u32,
    /// `validate_block_template`: a header, a coinbase and the `txid`s (within
    /// [`TEMPLATE_BODY`]) plus 64 supplied transactions of the `send_raw_transaction` limit, at
    /// most one frame of them in hex ([`SUPPLIED_MAX`]).
    validate: u32,
}

impl Limits {
    /// The limits of a node with consensus parameters `params`; `block` holds the current
    /// block limit.
    pub fn new(params: &kd_consensus::params::Params, block: Arc<AtomicU32>) -> Self {
        let witness = params.witness_max.iter().copied().max().unwrap_or(0);
        let hex = |bytes: u64| {
            u32::try_from(bytes.saturating_mul(2).saturating_add(FRAMING)).unwrap_or(u32::MAX)
        };
        let tx = hex(TX_BYTES.saturating_add(witness));
        Self {
            block,
            tx,
            validate: TEMPLATE_BODY.saturating_add(tx.saturating_mul(64).min(SUPPLIED_MAX)),
            epoch_proof: hex(
                u64::try_from(kd_core::types::MAX_EPOCH_PROOF_OBJECT_BYTES).unwrap_or(u64::MAX)
            ),
        }
    }

    /// The body limit of `send_raw_transaction`.
    pub fn tx(&self) -> u32 {
        self.tx
    }

    /// The limits of a request for `method` (`None`: a batch, or a method not found in time);
    /// on a public listener only the methods it serves get more than [`SMALL`].
    pub fn of(&self, method: Option<&str>, public: bool) -> MethodLimit {
        let object = |body| MethodLimit {
            body,
            values: OBJECT_VALUES,
        };
        match method {
            Some("send_raw_transaction") => object(self.tx),
            Some(_) if public => SMALL,
            Some("submit_block") => object(self.block.load(Ordering::Relaxed)),
            Some("submit_epoch_proof") => object(self.epoch_proof),
            Some("get_block_template") => MethodLimit {
                body: TEMPLATE_BODY,
                values: TEMPLATE_VALUES,
            },
            Some("validate_block_template") => MethodLimit {
                body: self.validate,
                values: VALIDATE_VALUES,
            },
            _ => SMALL,
        }
    }

    /// The largest body of any request on a listener (`public` or trusted).
    pub fn largest(&self, public: bool) -> u32 {
        if public {
            return self.tx.max(SMALL_BODY);
        }
        [
            self.tx,
            self.block.load(Ordering::Relaxed),
            self.epoch_proof,
            TEMPLATE_BODY,
            self.validate,
            SMALL_BODY,
        ]
        .into_iter()
        .max()
        .unwrap_or(SMALL_BODY)
    }
}

/// HTTP middleware reading and checking request bodies before the RPC parses them (see the
/// module documentation); `access` tells the methods which listener this is.
#[derive(Clone, Debug)]
pub struct GuardLayer {
    limits: Arc<Limits>,
    access: Access,
    pace: Option<BodyPace>,
}

impl GuardLayer {
    /// The layer of a listener of kind `access`; `pace` the minimum body rate (public
    /// listeners).
    pub fn new(limits: Arc<Limits>, access: Access, pace: Option<BodyPace>) -> Self {
        Self {
            limits,
            access,
            pace,
        }
    }
}

impl<S> tower::Layer<S> for GuardLayer {
    type Service = Guard<S>;

    fn layer(&self, inner: S) -> Self::Service {
        Guard {
            inner,
            layer: self.clone(),
        }
    }
}

/// See [`GuardLayer`].
#[derive(Clone, Debug)]
pub struct Guard<S> {
    inner: S,
    layer: GuardLayer,
}

/// Why a body is not passed on.
#[derive(Debug)]
enum Refusal {
    /// Over its method's limit (HTTP 413).
    TooLarge(u32),
    /// Too many JSON values, or a batch too long (a JSON-RPC error).
    Shape(&'static str),
    /// The body failed or was too slow (the connection is closed).
    Stream(BoxError),
}

fn content_length<B>(req: &HttpRequest<B>) -> Option<u64> {
    req.headers()
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

/// A JSON-RPC error answer without an id (HTTP 400): the request was not parsed.
fn invalid_request(msg: &str) -> HttpResponse {
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {"code": -32600, "message": msg},
    })
    .to_string();
    hyper::Response::builder()
        .status(hyper::StatusCode::BAD_REQUEST)
        .header("content-type", "application/json; charset=utf-8")
        .body(HttpBody::from(body))
        .unwrap_or_else(|_| jsonrpsee::server::http::response::internal_error())
}

impl<S, B> Service<HttpRequest<B>> for Guard<S>
where
    S: Service<HttpRequest<HttpBody>, Response = HttpResponse> + Clone + Send + 'static,
    S::Error: Into<BoxError> + 'static,
    S::Future: Send + 'static,
    B: Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    type Response = HttpResponse;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, mut req: HttpRequest<B>) -> Self::Future {
        req.extensions_mut().insert(self.layer.access);
        let mut inner = self.inner.clone();
        let is_rpc = *req.method() == hyper::Method::POST
            && jsonrpsee::server::http::content_type_is_json(&req);
        if !is_rpc {
            // Refused by jsonrpsee (method or content type) without reading a body.
            let req = req.map(|_| HttpBody::empty());
            return Box::pin(async move { inner.call(req).await.map_err(Into::into) });
        }
        let layer = self.layer.clone();
        let declared = content_length(&req);
        let (parts, body) = req.into_parts();
        Box::pin(async move {
            match read_checked(body, declared, &layer).await {
                Ok(bytes) => {
                    let req = HttpRequest::from_parts(parts, HttpBody::from(bytes));
                    inner.call(req).await.map_err(Into::into)
                }
                Err(Refusal::TooLarge(limit)) => {
                    Ok(jsonrpsee::server::http::response::too_large(limit))
                }
                Err(Refusal::Shape(msg)) => Ok(invalid_request(msg)),
                Err(Refusal::Stream(e)) => Err(e),
            }
        })
    }
}

/// Reads `body` within the limits of its method (see the module documentation) and checks its
/// JSON values.
async fn read_checked<B>(
    mut body: B,
    declared: Option<u64>,
    layer: &GuardLayer,
) -> Result<Vec<u8>, Refusal>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    let public = matches!(layer.access, Access::Public(_));
    let largest = layer.limits.largest(public);
    if declared.is_some_and(|n| n > u64::from(largest)) {
        return Err(Refusal::TooLarge(largest));
    }
    let start = Instant::now();
    let mut buf: Vec<u8> = Vec::with_capacity(
        usize::try_from(declared.unwrap_or(0).min(u64::from(SMALL_BODY))).unwrap_or(0),
    );
    // `None` until the method is known (or known not to be found).
    let mut limit: Option<MethodLimit> = None;
    let mut sniffed = 0usize;
    loop {
        let next = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx));
        let frame = match layer.pace {
            Some(p) => {
                let deadline = pace_deadline(start, p, buf.len());
                tokio::time::timeout_at(deadline, next)
                    .await
                    .map_err(|_| Refusal::Stream("request body too slow".into()))?
            }
            None => next.await,
        };
        match frame {
            None => break,
            Some(Err(e)) => return Err(Refusal::Stream(e.into())),
            Some(Ok(f)) => {
                if let Ok(d) = f.into_data() {
                    buf.extend_from_slice(&d);
                }
            }
        }
        // The method is looked for in the first data, then again every SNIFF_STEP bytes:
        // the scans of a body cost at most SMALL_BODY / SNIFF_STEP passes over SMALL_BODY.
        if limit.is_none()
            && !buf.is_empty()
            && (sniffed == 0
                || buf.len() >= sniffed.saturating_add(SNIFF_STEP)
                || buf.len() >= SMALL_BODY as usize)
        {
            sniffed = buf.len();
            limit = decide(&buf, &layer.limits, public, false);
            if let Some(l) = limit
                && declared.is_some_and(|n| n > u64::from(l.body))
            {
                return Err(Refusal::TooLarge(l.body));
            }
        }
        // Until the method is known, the small limit.
        let cap = limit.map_or(SMALL_BODY, |l| l.body);
        if buf.len() > cap as usize {
            return Err(Refusal::TooLarge(cap));
        }
    }
    let limit = match limit {
        Some(l) => l,
        None => decide(&buf, &layer.limits, public, true).unwrap_or(SMALL),
    };
    if buf.len() > limit.body as usize {
        return Err(Refusal::TooLarge(limit.body));
    }
    count_values(&buf, limit.values, super::MAX_RPC_BATCH as usize).map_err(Refusal::Shape)?;
    Ok(buf)
}

/// The limit of a body of which `buf` arrived (`complete`: all of it), or `None` while its
/// method may still come.
fn decide(buf: &[u8], limits: &Limits, public: bool, complete: bool) -> Option<MethodLimit> {
    let head = buf.get(..buf.len().min(SMALL_BODY as usize)).unwrap_or(buf);
    match sniff(head) {
        Sniff::Method(m) => Some(limits.of(Some(m), public)),
        Sniff::Other => Some(SMALL),
        Sniff::NeedMore if complete || buf.len() >= SMALL_BODY as usize => Some(SMALL),
        Sniff::NeedMore => None,
    }
}

/// The latest time by which more than `received` bytes must have arrived.
fn pace_deadline(start: Instant, p: BodyPace, received: usize) -> Instant {
    let received = u64::try_from(received).unwrap_or(u64::MAX);
    let ms = received.saturating_mul(1000) / p.min_rate.max(1);
    // At most a day beyond the grace: keeps the arithmetic far from overflow.
    let extra = std::time::Duration::from_millis(ms).min(std::time::Duration::from_secs(86_400));
    start
        .checked_add(p.grace.saturating_add(extra))
        .unwrap_or(start)
}

/// What the start of a request body says about its method.
#[derive(Debug, PartialEq, Eq)]
pub enum Sniff<'a> {
    /// A single request naming this method (a string without escapes).
    Method(&'a str),
    /// A batch, not a JSON object, or an object without a plain `method` member: the small
    /// limit.
    Other,
    /// The method may still come.
    NeedMore,
}

/// Why [`skip_value`] stopped.
enum Stop {
    NeedMore,
    Invalid,
}

fn skip_ws(b: &[u8], mut i: usize) -> usize {
    while b
        .get(i)
        .is_some_and(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
    {
        i += 1;
    }
    i
}

/// The string starting at the quote `b[i]`: its contents (`None` if it has escapes) and the
/// index after its closing quote.
fn string_at(b: &[u8], i: usize) -> Result<(Option<&[u8]>, usize), Stop> {
    let mut j = i + 1;
    let mut escaped = false;
    loop {
        match b.get(j) {
            None => return Err(Stop::NeedMore),
            Some(b'"') => {
                let s = (!escaped).then(|| b.get(i + 1..j).unwrap_or_default());
                return Ok((s, j + 1));
            }
            Some(b'\\') => {
                escaped = true;
                j += 2;
            }
            Some(_) => j += 1,
        }
    }
}

/// The index after the JSON value starting at `b[i]` (structure is checked only as far as
/// skipping needs: brackets outside strings).
fn skip_value(b: &[u8], i: usize) -> Result<usize, Stop> {
    match b.get(i) {
        None => Err(Stop::NeedMore),
        Some(b'"') => string_at(b, i).map(|(_, j)| j),
        Some(b'{' | b'[') => {
            let mut depth = 0usize;
            let mut j = i;
            loop {
                match b.get(j) {
                    None => return Err(Stop::NeedMore),
                    Some(b'"') => j = string_at(b, j)?.1,
                    Some(b'{' | b'[') => {
                        depth += 1;
                        j += 1;
                    }
                    Some(b'}' | b']') => {
                        depth = depth.checked_sub(1).ok_or(Stop::Invalid)?;
                        j += 1;
                        if depth == 0 {
                            return Ok(j);
                        }
                    }
                    Some(_) => j += 1,
                }
            }
        }
        Some(_) => {
            let mut j = i;
            loop {
                match b.get(j) {
                    // A number or literal may go on.
                    None => return Err(Stop::NeedMore),
                    Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') => {
                        return if j == i { Err(Stop::Invalid) } else { Ok(j) };
                    }
                    Some(_) => j += 1,
                }
            }
        }
    }
}

/// The method of a single JSON-RPC request from the start of its body `b`: the first member
/// named `method` (without escapes) of the top-level object, if its value is a string without
/// escapes. Never more than a linear scan of `b`.
pub fn sniff(b: &[u8]) -> Sniff<'_> {
    let mut i = skip_ws(b, 0);
    match b.get(i) {
        None => return Sniff::NeedMore,
        Some(b'{') => i += 1,
        Some(_) => return Sniff::Other,
    }
    loop {
        i = skip_ws(b, i);
        match b.get(i) {
            None => return Sniff::NeedMore,
            Some(b'"') => {}
            Some(_) => return Sniff::Other,
        }
        let (key, after) = match string_at(b, i) {
            Ok(x) => x,
            Err(Stop::NeedMore) => return Sniff::NeedMore,
            Err(Stop::Invalid) => return Sniff::Other,
        };
        i = skip_ws(b, after);
        match b.get(i) {
            None => return Sniff::NeedMore,
            Some(b':') => i = skip_ws(b, i + 1),
            Some(_) => return Sniff::Other,
        }
        if key == Some(b"method".as_slice()) {
            return match b.get(i) {
                None => Sniff::NeedMore,
                Some(b'"') => match string_at(b, i) {
                    Ok((Some(m), _)) => std::str::from_utf8(m).map_or(Sniff::Other, Sniff::Method),
                    Ok((None, _)) | Err(Stop::Invalid) => Sniff::Other,
                    Err(Stop::NeedMore) => Sniff::NeedMore,
                },
                Some(_) => Sniff::Other,
            };
        }
        i = match skip_value(b, i) {
            Ok(j) => skip_ws(b, j),
            Err(Stop::NeedMore) => return Sniff::NeedMore,
            Err(Stop::Invalid) => return Sniff::Other,
        };
        match b.get(i) {
            None => return Sniff::NeedMore,
            Some(b',') => i += 1,
            Some(_) => return Sniff::Other,
        }
    }
}

/// Counts the JSON values of a body without keeping any (see [`count_values`]).
struct Counter<'c> {
    n: &'c Cell<u32>,
    max: u32,
    /// The top level of the body: an array there is a batch, of at most `batch` calls.
    batch: Option<usize>,
}

/// The marker error of a count over its bound.
const OVER: &str = "the request has too many JSON values";
/// The marker error of a batch over its length.
const LONG_BATCH: &str = "the batch has too many calls";

impl Counter<'_> {
    fn bump<E: serde::de::Error>(&self) -> Result<(), E> {
        let n = self.n.get().saturating_add(1);
        self.n.set(n);
        if n > self.max {
            return Err(E::custom(OVER));
        }
        Ok(())
    }

    fn inner(&self) -> Self {
        Counter {
            n: self.n,
            max: self.max,
            batch: None,
        }
    }
}

impl<'de> DeserializeSeed<'de> for Counter<'_> {
    type Value = ();

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Counter<'_> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<(), E> {
        self.bump()
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<(), E> {
        self.bump()
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<(), E> {
        self.bump()
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<(), E> {
        self.bump()
    }
    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<(), E> {
        self.bump()
    }
    fn visit_unit<E: serde::de::Error>(self) -> Result<(), E> {
        self.bump()
    }
    fn visit_none<E: serde::de::Error>(self) -> Result<(), E> {
        self.bump()
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        self.bump()?;
        let mut len = 0usize;
        while seq.next_element_seed(self.inner())?.is_some() {
            len += 1;
            if self.batch.is_some_and(|max| len > max) {
                return Err(serde::de::Error::custom(LONG_BATCH));
            }
        }
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.bump()?;
        while map.next_key_seed(self.inner())?.is_some() {
            map.next_value_seed(self.inner())?;
        }
        Ok(())
    }
}

/// Checks that `body` holds at most `max` JSON values (every scalar, array, object and object
/// key counts one) and, if it is an array (a batch), at most `batch` elements, in one
/// streaming pass that keeps nothing (serde_json's nesting limit of 128 applies). Malformed
/// JSON within the bounds passes: jsonrpsee answers it, and what it buffers before the error is
/// within the same bounds.
pub fn count_values(body: &[u8], max: u32, batch: usize) -> Result<(), &'static str> {
    let n = Cell::new(0u32);
    let counter = Counter {
        n: &n,
        max,
        batch: Some(batch),
    };
    let mut de = serde_json::Deserializer::from_slice(body);
    match counter.deserialize(&mut de) {
        Err(e) if e.to_string().starts_with(LONG_BATCH) => Err(LONG_BATCH),
        _ if n.get() > max => Err(OVER),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_method_is_read_from_the_start_of_the_body() {
        fn m(s: &str) -> Sniff<'_> {
            sniff(s.as_bytes())
        }
        assert_eq!(
            m(r#"{"jsonrpc":"2.0","id":1,"method":"submit_block","params":{"#),
            Sniff::Method("submit_block")
        );
        assert_eq!(
            m(r#" { "method" : "get_info" }"#),
            Sniff::Method("get_info")
        );
        // Members before it are skipped, whatever their values.
        assert_eq!(
            m(r#"{"id":[1,{"a":"}]"}],"x":"\"method\"","method":"get_blocks"}"#),
            Sniff::Method("get_blocks")
        );
        assert_eq!(m(r#"{"id":1,"meth"#), Sniff::NeedMore);
        assert_eq!(m(r#"{"id":[0,0,0,0"#), Sniff::NeedMore);
        assert_eq!(m(r#"{"id":12"#), Sniff::NeedMore);
        assert_eq!(m(""), Sniff::NeedMore);
        // Batches, escapes and malformed starts get the small limit.
        assert_eq!(m(r#"[{"method":"submit_block"}]"#), Sniff::Other);
        assert_eq!(m(r#"{"method":"submit\u005fblock"}"#), Sniff::Other);
        assert_eq!(m(r#"{"m\u0065thod":"x","id":1}"#), Sniff::Other);
        assert_eq!(m(r#"{"method":1}"#), Sniff::Other);
        assert_eq!(m(r#"{"id":1}"#), Sniff::Other);
        assert_eq!(m("0,0,0"), Sniff::Other);
        assert_eq!(m(r#"{"id"]"#), Sniff::Other);
    }

    #[test]
    fn values_and_batches_are_bounded_before_parsing() {
        assert_eq!(count_values(br#"{"a":[1,2,{"b":null}]}"#, 8, 16), Ok(()));
        // 1 object + 1 key + 1 array + 2 numbers + 1 object + 1 key + 1 null = 8.
        assert_eq!(count_values(br#"{"a":[1,2,{"b":null}]}"#, 7, 16), Err(OVER));
        // The amplification of the audit (C1): a huge array in an untagged position.
        let mut big = br#"{"jsonrpc":"2.0","id":["#.to_vec();
        for _ in 0..100_000 {
            big.extend_from_slice(b"0,");
        }
        big.extend_from_slice(br#"0],"method":"get_info"}"#);
        assert_eq!(count_values(&big, SMALL_VALUES, 16), Err(OVER));
        // Truncated: still refused once over the bound, otherwise left to jsonrpsee.
        assert_eq!(
            count_values(&big[..big.len() / 2], SMALL_VALUES, 16),
            Err(OVER)
        );
        assert_eq!(count_values(b"{\"a\":[1,2", SMALL_VALUES, 16), Ok(()));
        // Batches: at most `batch` calls, checked while parsing.
        let call = r#"{"jsonrpc":"2.0","id":1,"method":"get_info"}"#;
        let batch = |n: usize| format!("[{}]", vec![call; n].join(","));
        assert_eq!(count_values(batch(16).as_bytes(), SMALL_VALUES, 16), Ok(()));
        assert_eq!(
            count_values(batch(17).as_bytes(), SMALL_VALUES, 16),
            Err(LONG_BATCH)
        );
        // Nested arrays are not batches.
        assert_eq!(count_values(b"{\"p\":[1,2,3,4]}", 64, 2), Ok(()));
        // Deep nesting stops at serde_json's limit without a stack overflow.
        let deep = "[".repeat(100_000);
        assert_eq!(count_values(deep.as_bytes(), u32::MAX, usize::MAX), Ok(()));
    }

    #[test]
    fn only_the_methods_that_carry_objects_get_large_bodies() {
        let p = kd_consensus::params::Params::mainnet();
        let block = Arc::new(AtomicU32::new(81_048_576));
        let l = Limits::new(&p, Arc::clone(&block));
        let tx = l.of(Some("send_raw_transaction"), true);
        assert!(u64::from(tx.body) >= 2 * p.witness_max[1], "{tx:?}");
        // The largest witness and transaction in hex, plus the framing: no more (D350).
        let most = 2 * (TX_BYTES + p.witness_max.iter().max().copied().unwrap_or(0)) + FRAMING;
        assert!(u64::from(tx.body) <= most, "{tx:?}");
        assert_eq!(l.of(Some("send_raw_transaction"), false), tx);
        for m in ["get_info", "get_blocks", "get_mempool", "nonsense"] {
            assert_eq!(l.of(Some(m), true), SMALL, "{m}");
            assert_eq!(l.of(Some(m), false), SMALL, "{m}");
        }
        // Public listeners: no large body for the trusted methods.
        for m in [
            "submit_block",
            "submit_epoch_proof",
            "get_block_template",
            "validate_block_template",
        ] {
            assert_eq!(l.of(Some(m), true), SMALL, "{m}");
        }
        // A share's txids and 64 supplied transactions (D184), at most one frame of them.
        let v = l.of(Some("validate_block_template"), false);
        assert_eq!(
            v.body,
            TEMPLATE_BODY + (64 * tx.body).min(SUPPLIED_MAX),
            "{v:?}"
        );
        assert!(v.body - TEMPLATE_BODY >= 2 * kd_p2p::MAX_FRAME_LEN, "{v:?}");
        assert!(v.values > 6_144 + 2 * 64, "{v:?}");
        assert_eq!(l.of(Some("submit_block"), false).body, 81_048_576);
        block.store(90_000_000, Ordering::Relaxed);
        assert_eq!(l.of(Some("submit_block"), false).body, 90_000_000);
        assert_eq!(l.of(None, false), SMALL);
        assert_eq!(l.largest(true), tx.body);
        assert_eq!(l.largest(false), 90_000_000);
        let entries = u32::try_from(kd_split::MAX_ENTRIES).unwrap_or(u32::MAX);
        assert!(l.of(Some("get_block_template"), false).values > 3 * entries + 64);
    }
}
