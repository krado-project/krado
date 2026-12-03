//! HTTP transport of the daemon RPC (06 §6.8, §6.11): the accept loops of every listener,
//! HTTP/1.1 only (hyper's HTTP/1 server; no HTTP/2, no WebSocket). Trust follows the listener,
//! never the client's address (D176, as monerod's restricted RPC port):
//!
//! - [`spawn_trusted`]: the trusted RPC on a loopback bind (every method, no per-client limits).
//! - [`spawn_trusted_external`]: the trusted RPC on a non-loopback bind
//!   (`--confirm-external-bind`): every method for every client, TLS beyond the node's host,
//!   the transport limits of [`PublicLimits`] for remote clients.
//! - [`spawn_restricted`]: the restricted RPC (`--rpc-restricted-bind`): every client is a
//!   **public client** — the restricted method set ([`super::PUBLIC_METHODS`]) and every
//!   per-client limit — also one on the node's own host. Connection caps in total and per
//!   client address, a per-client cap on requests in progress, a deadline for the whole start
//!   of a connection, a header deadline (also the idle timeout of a keep-alive connection), a
//!   minimum response rate and a deadline for a response that makes no progress, and a cap on
//!   the response bytes held in memory.
//! - [`spawn_onion`]: the same for the listener of an onion service (`--rpc-onion-bind`,
//!   D137), whose clients all arrive from the local Tor daemon: each connection starts with Tor's
//!   PROXY header, and the per-client limits apply to its Tor circuit ([`kd_p2p::onion`]).
//!
//! Listeners beyond loopback serve TLS (06 §6.11, D158): the first byte of a connection (after
//! the PROXY header on the onion listener) tells a TLS handshake record (`0x16`) from plain HTTP.
//! Plain HTTP is served only to loopback sources (and never on the onion listener); any other
//! plain connection gets the fixed [`PLAIN_REFUSED_BODY`] (`403`) and is closed. The PROXY
//! header, the first byte, the TLS handshake and the head of the first request must all arrive
//! within [`PublicLimits::header_timeout`] of the connection's start (D158 (a)), and each client
//! has a budget of handshakes ([`PublicLimits::handshake_burst`],
//! [`PublicLimits::handshakes_per_sec`]); a connection over it is closed before its handshake.
//!
//! Request bodies are read and checked by [`super::guard::GuardLayer`] inside each service.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper_util::rt::{TokioIo, TokioTimer};
use jsonrpsee::server::{HttpBody, HttpRequest, HttpResponse, StopHandle};
use kd_p2p::onion::{self, CircuitId};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{Instant, Sleep};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tower::Service;

/// Boxed error of the HTTP services.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

const LOG: &str = "kd_node::rpc";

/// Limits of a public RPC listener (06 §6.8; reference values, provisional).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicLimits {
    /// Open connections in total; further connections are closed at once.
    pub max_connections: usize,
    /// Open connections per client ([`ClientKey`]: an IPv4 address, an IPv6 /64, or a Tor
    /// circuit of the onion listener).
    pub connections_per_ip: usize,
    /// Requests in progress per client (from the end of the request headers until the
    /// response is ready); further requests get HTTP 429.
    pub requests_per_ip: usize,
    /// Deadline for the start of a connection (Tor's PROXY header on the onion listener, the
    /// first byte, the TLS handshake and the head of the first request, all counted from the
    /// accept: D158 (a)), and for the head of every later request, counted from the end of the
    /// previous response: also the idle timeout of a keep-alive connection.
    pub header_timeout: Duration,
    /// Request bodies: after `body_grace`, at least `body_min_rate` bytes per second on
    /// average, counted from the end of the headers; a slower body fails the request.
    pub body_grace: Duration,
    /// See [`PublicLimits::body_grace`].
    pub body_min_rate: u64,
    /// A response write that makes no progress for this long closes the connection.
    pub write_timeout: Duration,
    /// Responses: once a write had to wait for the client, at least `response_min_rate` bytes
    /// per second on average after `response_grace`; a slower reader is disconnected.
    pub response_grace: Duration,
    /// See [`PublicLimits::response_grace`].
    pub response_min_rate: u64,
    /// Response bytes held for the clients of the listener at once, at most; a response that
    /// would exceed it is replaced by HTTP 429.
    pub response_bytes: u64,
    /// TLS handshakes per client: the bucket's size (06 §6.11).
    pub handshake_burst: u32,
    /// TLS handshakes per client: the bucket's refill per second (06 §6.11).
    pub handshakes_per_sec: u32,
}

impl Default for PublicLimits {
    fn default() -> Self {
        Self {
            // As monerod's `--rpc-max-connections` and `--rpc-max-connections-per-public-ip`
            // (D176, replacing D135's 64 and 8).
            max_connections: 100,
            connections_per_ip: 3,
            requests_per_ip: 3,
            header_timeout: Duration::from_secs(10),
            body_grace: Duration::from_secs(10),
            body_min_rate: 16 * 1024,
            write_timeout: Duration::from_secs(30),
            response_grace: Duration::from_secs(10),
            response_min_rate: 16 * 1024,
            response_bytes: 256 << 20,
            handshake_burst: 16,
            handshakes_per_sec: 2,
        }
    }
}

/// The first byte of a TLS connection: a handshake record (RFC 8446 §5.1). No HTTP request line
/// starts with it.
pub const TLS_HANDSHAKE_RECORD: u8 = 0x16;

/// The body of the answer to a plain-HTTP connection that is not served (06 §6.11).
pub const PLAIN_REFUSED_BODY: &str =
    "This krado node serves its RPC over TLS: use https://host:port#<fingerprint>.";

/// Clients whose handshake budget is remembered, at most (fully refilled budgets are forgotten
/// first when the table is full).
const MAX_HANDSHAKE_BUCKETS: usize = 4096;

/// A response body is handed to hyper in pieces of at most this many bytes, so that the rest
/// stays counted against [`PublicLimits::response_bytes`] until it is written.
const RESPONSE_PIECE: usize = 64 * 1024;

/// The client address that per-address limits apply to: the IPv4 address, or the IPv6 /64
/// (one host usually controls a whole /64); IPv4-mapped IPv6 addresses count as IPv4.
pub fn client_key(ip: IpAddr) -> IpAddr {
    let ip = crate::net::ban::canonical_ip(ip);
    crate::net::ban::mask(ip, if ip.is_ipv4() { 32 } else { 64 })
}

/// The client that the per-client limits of [`PublicLimits`] apply to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientKey {
    /// A direct client: [`client_key`] of its address.
    Addr(IpAddr),
    /// A client of our onion service: the Tor circuit its streams come on (D137).
    Circuit(CircuitId),
}

/// Minimum transfer rate of a request body (public listeners only), applied by
/// [`super::guard::GuardLayer`].
#[derive(Clone, Copy, Debug)]
pub struct BodyPace {
    /// Time before the rate applies.
    pub grace: Duration,
    /// Bytes per second.
    pub min_rate: u64,
}

/// The jsonrpsee services of a listener by transport (06 §6.8, D176).
#[derive(Clone, Debug)]
pub struct Services<S> {
    /// Plain HTTP from loopback sources (`None`: refused, as on the onion listener).
    pub plain: Option<S>,
    /// TLS clients.
    pub tls: S,
}

/// Open connections and requests in progress, in total and per client address, the TLS
/// handshake budgets per client, and the response bytes held.
#[derive(Debug)]
struct Table {
    limits: PublicLimits,
    inner: Mutex<Counts>,
    buckets: Mutex<HashMap<ClientKey, Bucket>>,
    /// Response bytes held for clients ([`PublicLimits::response_bytes`]).
    held: AtomicU64,
}

/// A client's handshake budget: thousandths of a handshake, as of `at`.
#[derive(Clone, Copy, Debug)]
struct Bucket {
    milli: u64,
    at: Instant,
}

impl Table {
    fn new(limits: PublicLimits) -> Self {
        Self {
            limits,
            inner: Mutex::new(Counts::default()),
            buckets: Mutex::new(HashMap::new()),
            held: AtomicU64::new(0),
        }
    }

    /// The budget of `b` at `now` (refilled, capped at the burst).
    fn refill(&self, b: &Bucket, now: Instant) -> u64 {
        let cap = u64::from(self.limits.handshake_burst).saturating_mul(1000);
        let ms = u64::try_from(now.saturating_duration_since(b.at).as_millis()).unwrap_or(u64::MAX);
        b.milli
            .saturating_add(ms.saturating_mul(u64::from(self.limits.handshakes_per_sec)))
            .min(cap)
    }

    /// Takes one TLS handshake from `key`'s budget; false if it is spent (06 §6.11).
    fn try_handshake(&self, key: ClientKey, now: Instant) -> bool {
        let cap = u64::from(self.limits.handshake_burst).saturating_mul(1000);
        let mut m = self.buckets.lock().unwrap_or_else(PoisonError::into_inner);
        if m.len() >= MAX_HANDSHAKE_BUCKETS && !m.contains_key(&key) {
            // A refilled budget is the same as none.
            m.retain(|_, b| self.refill(b, now) < cap);
            if m.len() >= MAX_HANDSHAKE_BUCKETS
                && let Some(k) = m
                    .iter()
                    .max_by_key(|(_, b)| self.refill(b, now))
                    .map(|(k, _)| *k)
            {
                m.remove(&k);
            }
        }
        let b = m.entry(key).or_insert(Bucket {
            milli: cap,
            at: now,
        });
        let left = self.refill(b, now);
        *b = Bucket {
            milli: left,
            at: now,
        };
        if left < 1000 {
            return false;
        }
        b.milli = left - 1000;
        true
    }

    /// Holds `bytes` of a response against [`PublicLimits::response_bytes`]; `None` if they
    /// do not fit.
    fn try_hold(self: &Arc<Self>, bytes: u64) -> Option<Held> {
        let cap = self.limits.response_bytes;
        self.held
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |h| {
                h.checked_add(bytes).filter(|n| *n <= cap)
            })
            .ok()?;
        Some(Held {
            table: Arc::clone(self),
            bytes,
        })
    }
}

/// Response bytes held against the listener's cap (released as they are handed to hyper, and
/// all on drop).
#[derive(Debug)]
struct Held {
    table: Arc<Table>,
    bytes: u64,
}

impl Held {
    fn release(&mut self, n: u64) {
        let n = n.min(self.bytes);
        self.bytes -= n;
        self.table.held.fetch_sub(n, Ordering::AcqRel);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let n = self.bytes;
        self.release(n);
    }
}

/// A response body whose bytes stay counted against the listener's cap until hyper takes them,
/// handed out in pieces of [`RESPONSE_PIECE`] bytes.
#[derive(Debug)]
struct HeldBody {
    inner: HttpBody,
    pending: Bytes,
    held: Held,
}

impl Body for HeldBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = &mut *self;
        loop {
            if !this.pending.is_empty() {
                let n = this.pending.len().min(RESPONSE_PIECE);
                let piece = this.pending.split_to(n);
                this.held.release(u64::try_from(n).unwrap_or(u64::MAX));
                return Poll::Ready(Some(Ok(Frame::data(piece))));
            }
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(f))) => match f.into_data() {
                    Ok(d) => this.pending = d,
                    Err(f) => return Poll::Ready(Some(Ok(f))),
                },
                other => return other,
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.pending.is_empty() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        let inner = self.inner.size_hint();
        let p = u64::try_from(self.pending.len()).unwrap_or(u64::MAX);
        let mut h = SizeHint::new();
        if let Some(u) = inner.upper() {
            h.set_upper(u.saturating_add(p));
        }
        h.set_lower(inner.lower().saturating_add(p));
        h
    }
}

#[derive(Debug, Default)]
struct Counts {
    connections: usize,
    /// Per client: (connections, requests in progress).
    per: HashMap<ClientKey, (usize, usize)>,
}

impl Table {
    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A connection counted against the global cap only, until its client is known
    /// ([`ConnSlot::attach`]).
    fn try_open(self: &Arc<Self>) -> Option<ConnSlot> {
        let mut c = self.counts();
        if c.connections >= self.limits.max_connections {
            return None;
        }
        c.connections += 1;
        Some(ConnSlot {
            table: Arc::clone(self),
            key: None,
        })
    }

    fn try_connect(self: &Arc<Self>, key: ClientKey) -> Option<ConnSlot> {
        let mut slot = self.try_open()?;
        slot.attach(key).then_some(slot)
    }

    fn try_request(self: &Arc<Self>, key: ClientKey) -> Option<RequestSlot> {
        let mut c = self.counts();
        let e = c.per.entry(key).or_default();
        if e.1 >= self.limits.requests_per_ip {
            if *e == (0, 0) {
                c.per.remove(&key);
            }
            return None;
        }
        e.1 += 1;
        Some(RequestSlot {
            table: Arc::clone(self),
            key,
        })
    }

    fn release(&self, key: Option<ClientKey>, connection: bool) {
        let mut g = self.counts();
        let c = &mut *g;
        if connection {
            c.connections = c.connections.saturating_sub(1);
        }
        if let Some(key) = key
            && let Some(e) = c.per.get_mut(&key)
        {
            if connection {
                e.0 = e.0.saturating_sub(1);
            } else {
                e.1 = e.1.saturating_sub(1);
            }
            if *e == (0, 0) {
                c.per.remove(&key);
            }
        }
    }
}

/// An open connection, counted against its client once known (released on drop).
#[derive(Debug)]
struct ConnSlot {
    table: Arc<Table>,
    key: Option<ClientKey>,
}

impl ConnSlot {
    /// Counts the connection against `key`; `false` if that client already holds its share.
    fn attach(&mut self, key: ClientKey) -> bool {
        if self.key.is_some() {
            return false;
        }
        let mut c = self.table.counts();
        let e = c.per.entry(key).or_default();
        if e.0 >= self.table.limits.connections_per_ip {
            if *e == (0, 0) {
                c.per.remove(&key);
            }
            return false;
        }
        e.0 += 1;
        self.key = Some(key);
        true
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        self.table.release(self.key, true);
    }
}

/// A request in progress of a client (released on drop).
#[derive(Debug)]
struct RequestSlot {
    table: Arc<Table>,
    key: ClientKey,
}

impl Drop for RequestSlot {
    fn drop(&mut self) {
        self.table.release(Some(self.key), false);
    }
}

/// The hyper service of one connection: for a public client it takes a per-client request
/// slot and holds the response against the listener's cap; it counts the requests (for the
/// first-request deadline and the response pace) and hands them to the jsonrpsee service.
#[derive(Clone, Debug)]
struct Conn<S> {
    svc: S,
    /// The public client and its listener's table; `None` for a trusted listener.
    client: Option<(ClientKey, Arc<Table>)>,
    /// Requests received on the connection.
    requests: Arc<AtomicU64>,
}

impl<S> Conn<S> {
    fn new(svc: S, client: Option<(ClientKey, Arc<Table>)>) -> Self {
        Self {
            svc,
            client,
            requests: Arc::new(AtomicU64::new(0)),
        }
    }
}

impl<S> hyper::service::Service<HttpRequest<Incoming>> for Conn<S>
where
    S: Service<HttpRequest<Incoming>, Response = HttpResponse, Error = BoxError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = HttpResponse;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<HttpResponse, BoxError>> + Send>>;

    fn call(&self, mut req: HttpRequest<Incoming>) -> Self::Future {
        self.requests.fetch_add(1, Ordering::AcqRel);
        // jsonrpsee's service is always ready (`poll_ready` does nothing).
        let mut svc = self.svc.clone();
        let Some((key, table)) = self.client.clone() else {
            return Box::pin(svc.call(req));
        };
        let Some(slot) = table.try_request(key) else {
            return Box::pin(async { Ok(jsonrpsee::server::http::response::too_many_requests()) });
        };
        // The methods see the client (jsonrpsee passes the request's extensions on): proof
        // verifications and heavy reads are limited per client ([`super::gate`]).
        req.extensions_mut().insert(key);
        let fut = svc.call(req);
        Box::pin(async move {
            let r = fut.await;
            drop(slot);
            let resp = r?;
            let size = resp.body().size_hint();
            let bytes = size.exact().unwrap_or_else(|| size.lower());
            let Some(held) = table.try_hold(bytes) else {
                tracing::debug!(target: LOG, "rpc: response bytes over the listener's cap");
                return Ok(jsonrpsee::server::http::response::too_many_requests());
            };
            Ok(resp.map(|inner| {
                HttpBody::new(HeldBody {
                    inner,
                    pending: Bytes::new(),
                    held,
                })
            }))
        })
    }
}

/// The response pace of a public connection ([`PublicLimits::response_grace`]).
#[derive(Clone, Copy, Debug)]
struct WritePace {
    grace: Duration,
    min_rate: u64,
}

/// Since the first write of the current response that had to wait: when, and the bytes
/// written since.
#[derive(Debug)]
struct Window {
    start: Instant,
    bytes: u64,
    /// The request count when the window opened (a new request closes it).
    request: u64,
    timer: Pin<Box<Sleep>>,
}

/// A socket whose writes fail once they make no progress for `timeout` (a client that does not
/// read its response) or, with a [`WritePace`], once a response that had to wait for the
/// client is read slower than its minimum rate.
#[derive(Debug)]
struct StallIo<T> {
    inner: T,
    timeout: Duration,
    stall: Option<Pin<Box<Sleep>>>,
    pace: Option<WritePace>,
    window: Option<Window>,
    /// The connection's request count ([`Conn::requests`]).
    requests: Arc<AtomicU64>,
}

impl<T> StallIo<T> {
    fn new(inner: T, timeout: Duration, pace: Option<WritePace>, requests: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            timeout,
            stall: None,
            pace,
            window: None,
            requests,
        }
    }

    /// The latest time by which the window must have written more than its bytes.
    fn pace_deadline(p: WritePace, w: &Window) -> Instant {
        let ms = w.bytes.saturating_mul(1000) / p.min_rate.max(1);
        let extra = Duration::from_millis(ms).min(Duration::from_secs(86_400));
        w.start
            .checked_add(p.grace.saturating_add(extra))
            .unwrap_or(w.start)
    }

    /// Called when a write is pending: an error once it has been pending for `timeout`, or the
    /// response is read too slowly.
    fn stalled<R>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<R>> {
        let t = self.timeout;
        let s = self
            .stall
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(t)));
        if s.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "rpc: the client does not read its response",
            )));
        }
        if let Some(p) = self.pace {
            let request = self.requests.load(Ordering::Acquire);
            if self.window.as_ref().is_none_or(|w| w.request != request) {
                let now = Instant::now();
                self.window = Some(Window {
                    start: now,
                    bytes: 0,
                    request,
                    timer: Box::pin(tokio::time::sleep_until(now)),
                });
            }
            if let Some(w) = &mut self.window {
                let d = Self::pace_deadline(p, w);
                w.timer.as_mut().reset(d);
                if w.timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "rpc: the client reads its response too slowly",
                    )));
                }
            }
        }
        Poll::Pending
    }

    fn progress<R>(&mut self, cx: &mut Context<'_>, p: Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        match p {
            Poll::Ready(r) => {
                self.stall = None;
                Poll::Ready(r)
            }
            Poll::Pending => self.stalled(cx),
        }
    }

    fn wrote(&mut self, p: &Poll<io::Result<usize>>) {
        if let (Poll::Ready(Ok(n)), Some(w)) = (p, &mut self.window) {
            w.bytes = w
                .bytes
                .saturating_add(u64::try_from(*n).unwrap_or(u64::MAX));
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for StallIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for StallIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let p = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.wrote(&p);
        self.progress(cx, p)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let p = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.wrote(&p);
        self.progress(cx, p)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let p = Pin::new(&mut self.inner).poll_flush(cx);
        self.progress(cx, p)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let p = Pin::new(&mut self.inner).poll_shutdown(cx);
        self.progress(cx, p)
    }
}

/// Serve `svc` (jsonrpsee's trusted service) on the loopback `listener` until `stop`
/// fires: HTTP/1.1 only (06 §6.8), keep-alive, no per-client limits or deadlines (local
/// clients are trusted).
pub fn spawn_trusted<S>(listener: TcpListener, svc: S, stop: StopHandle)
where
    S: Service<HttpRequest<Incoming>, Response = HttpResponse, Error = BoxError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    tokio::spawn(async move {
        let stopped = stop.clone().shutdown();
        tokio::pin!(stopped);
        loop {
            let sock = tokio::select! {
                () = &mut stopped => break,
                r = listener.accept() => match r {
                    Ok((s, _)) => s,
                    Err(e) => {
                        tracing::debug!(target: LOG, "rpc accept: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            let conn = Conn::new(svc.clone(), None);
            let stop = stop.clone();
            tokio::spawn(async move {
                if let Err(e) = sock.set_nodelay(true) {
                    tracing::debug!(target: LOG, "rpc: TCP_NODELAY: {e}");
                }
                let mut b = hyper::server::conn::http1::Builder::new();
                b.keep_alive(true).header_read_timeout(None);
                let c = b.serve_connection(TokioIo::new(sock), conn);
                tokio::pin!(c);
                let stopped = stop.shutdown();
                tokio::pin!(stopped);
                let r = tokio::select! {
                    r = c.as_mut() => r,
                    () = &mut stopped => {
                        c.as_mut().graceful_shutdown();
                        c.await
                    }
                };
                if let Err(e) = r {
                    tracing::debug!(target: LOG, "rpc connection: {e}");
                }
            });
        }
    });
}

/// Serve `svc` (the restricted service, D176) on `listener` with the limits of a public
/// listener until `stop` fires; HTTP/1.1 only. Every client is a public client, whatever its
/// address: TLS with `tls` (06 §6.11) from anywhere, plain HTTP from loopback sources only (a
/// wallet on the node's host); any other plain connection gets the `403` of 06 §6.11.
pub fn spawn_restricted<S>(
    listener: TcpListener,
    svc: S,
    stop: StopHandle,
    limits: PublicLimits,
    tls: Option<Arc<ServerConfig>>,
) where
    S: Service<HttpRequest<Incoming>, Response = HttpResponse, Error = BoxError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    let svcs = Services {
        plain: Some(svc.clone()),
        tls: svc,
    };
    spawn_limited(listener, svcs, stop, limits, tls, Mode::Restricted);
}

/// Serve a trusted RPC bind on a non-loopback address (`--confirm-external-bind`, D176):
/// every client gets every method (`svcs`), TLS with `tls` from anywhere (06 §6.11), plain
/// HTTP from loopback sources only ([`Services::plain`], with the loopback `Host` filter). The
/// transport limits of `limits` (connections, deadlines, handshake budget) protect the
/// listener from clients beyond the node's host; nothing limits what they may call.
pub fn spawn_trusted_external<S>(
    listener: TcpListener,
    svcs: Services<S>,
    stop: StopHandle,
    limits: PublicLimits,
    tls: Option<Arc<ServerConfig>>,
) where
    S: Service<HttpRequest<Incoming>, Response = HttpResponse, Error = BoxError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    spawn_limited(listener, svcs, stop, limits, tls, Mode::Trusted);
}

/// Like [`spawn_restricted`] for the listener of an onion service (D137): every connection must
/// start with Tor's PROXY header (`HiddenServiceExportCircuitID haproxy`) within
/// [`PublicLimits::header_timeout`], and the per-client limits apply to its Tor circuit. A
/// connection is counted against the global cap from its start, so connections that never
/// send the header cannot exceed it. Only the Tor daemon may be able to connect to `listener`.
/// After the header, TLS with `tls` only (06 §6.11): every client is a public client.
pub fn spawn_onion<S>(
    listener: TcpListener,
    svc: S,
    stop: StopHandle,
    limits: PublicLimits,
    tls: Arc<ServerConfig>,
) where
    S: Service<HttpRequest<Incoming>, Response = HttpResponse, Error = BoxError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    let svcs = Services {
        plain: None,
        tls: svc,
    };
    spawn_limited(listener, svcs, stop, limits, Some(tls), Mode::Onion);
}

/// Set once a connection to the onion listener arrived without Tor's PROXY header (the operator
/// is told once that torrc lacks `HiddenServiceExportCircuitID haproxy`).
static WARNED_NO_HEADER: AtomicBool = AtomicBool::new(false);

/// The kind of a listener with limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// The restricted bind: every client is public.
    Restricted,
    /// A trusted bind on a non-loopback address: every client is trusted; remote ones are
    /// counted against the connection caps.
    Trusted,
    /// The onion listener: every client is public, per Tor circuit.
    Onion,
}

/// What one connection of a listener with limits needs.
struct Accepted<S> {
    svcs: Services<S>,
    table: Arc<Table>,
    stop: StopHandle,
    limits: PublicLimits,
    tls: Option<TlsAcceptor>,
    mode: Mode,
    /// The end of the connection's start (D158 (a)).
    deadline: Instant,
}

fn spawn_limited<S>(
    listener: TcpListener,
    svcs: Services<S>,
    stop: StopHandle,
    limits: PublicLimits,
    tls: Option<Arc<ServerConfig>>,
    mode: Mode,
) where
    S: Service<HttpRequest<Incoming>, Response = HttpResponse, Error = BoxError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    let tls = tls.map(TlsAcceptor::from);
    tokio::spawn(async move {
        let table = Arc::new(Table::new(limits));
        let stopped = stop.clone().shutdown();
        tokio::pin!(stopped);
        loop {
            let (sock, peer) = tokio::select! {
                () = &mut stopped => break,
                r = listener.accept() => match r {
                    Ok(x) => x,
                    Err(e) => {
                        // E.g. out of file descriptors: do not spin.
                        tracing::debug!(target: LOG, "rpc accept: {e}");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                },
            };
            let a = Accepted {
                svcs: svcs.clone(),
                table: Arc::clone(&table),
                stop: stop.clone(),
                limits,
                tls: tls.clone(),
                mode,
                deadline: Instant::now() + limits.header_timeout,
            };
            if mode == Mode::Onion {
                let Some(slot) = table.try_open() else {
                    tracing::debug!(target: LOG, "rpc onion: connection refused (connection limit)");
                    drop(sock);
                    continue;
                };
                tokio::spawn(serve_onion_conn(sock, slot, a));
                continue;
            }
            let key = ClientKey::Addr(client_key(peer.ip()));
            let local = crate::net::ban::canonical_ip(peer.ip()).is_loopback();
            // On a trusted bind the node's own host is not counted; on the restricted bind
            // every client is.
            let slot = if local && mode == Mode::Trusted {
                None
            } else {
                let Some(slot) = table.try_connect(key) else {
                    tracing::debug!(target: LOG, "rpc: connection from {peer} refused (connection limit)");
                    drop(sock);
                    continue;
                };
                Some(slot)
            };
            tokio::spawn(serve_direct(sock, key, slot, local, a));
        }
    });
}

/// One connection of the onion listener: Tor's PROXY header, then the circuit's share, then TLS.
async fn serve_onion_conn<S>(mut sock: TcpStream, mut slot: ConnSlot, a: Accepted<S>)
where
    S: Service<HttpRequest<Incoming>, Response = HttpResponse, Error = BoxError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    let left = a.deadline.saturating_duration_since(Instant::now());
    let circuit = match onion::read_circuit_id(&mut sock, left).await {
        Ok(c) => c,
        Err(e) => {
            if !WARNED_NO_HEADER.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    target: LOG,
                    "rpc onion listener: a connection without Tor's PROXY header ({e}); the \
                     onion service needs `HiddenServiceExportCircuitID haproxy` in torrc"
                );
            }
            tracing::debug!(target: LOG, "rpc onion: {e}");
            return;
        }
    };
    let key = ClientKey::Circuit(circuit);
    if !slot.attach(key) {
        tracing::debug!(target: LOG, "rpc onion: {circuit} refused (connection limit)");
        return;
    }
    if let Err(e) = sock.set_nodelay(true) {
        tracing::debug!(target: LOG, "rpc: TCP_NODELAY: {e}");
    }
    match first_byte(&sock, a.deadline).await {
        Some(TLS_HANDSHAKE_RECORD) => serve_tls(sock, key, Some(slot), a).await,
        Some(_) => refuse_plain(sock, a.limits).await,
        None => {}
    }
}

/// One connection from `key` (`slot` if it is counted; `local`: a loopback source): TLS or
/// plain HTTP by the first byte (06 §6.11).
async fn serve_direct<S>(
    sock: TcpStream,
    key: ClientKey,
    slot: Option<ConnSlot>,
    local: bool,
    a: Accepted<S>,
) where
    S: Service<HttpRequest<Incoming>, Response = HttpResponse, Error = BoxError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    if let Err(e) = sock.set_nodelay(true) {
        tracing::debug!(target: LOG, "rpc: TCP_NODELAY: {e}");
    }
    let Some(first) = first_byte(&sock, a.deadline).await else {
        return;
    };
    if first == TLS_HANDSHAKE_RECORD {
        serve_tls(sock, key, slot, a).await;
        return;
    }
    let Some(svc) = a.svcs.plain.clone().filter(|_| local) else {
        refuse_plain(sock, a.limits).await;
        return;
    };
    match a.mode {
        // A public client on the node's host: the restricted service and every limit.
        Mode::Restricted => {
            let conn = Conn::new(svc, Some((key, Arc::clone(&a.table))));
            let deadline = a.deadline;
            serve_conn(sock, conn, a.stop, a.limits, slot, Some(deadline)).await;
        }
        // A tool on the node's host of a trusted bind.
        Mode::Trusted | Mode::Onion => {
            let conn = Conn::new(svc, None);
            serve_conn(sock, conn, a.stop, a.limits, slot, None).await;
        }
    }
}

/// The first byte of a connection, waiting until `deadline`; `None` on EOF, error or timeout.
async fn first_byte(sock: &TcpStream, deadline: Instant) -> Option<u8> {
    let mut b = [0u8; 1];
    match tokio::time::timeout_at(deadline, sock.peek(&mut b)).await {
        Ok(Ok(1)) => Some(b[0]),
        _ => None,
    }
}

/// Answers a plain-HTTP connection that is not served with the fixed `403` of 06 §6.11 and
/// closes it. The request head is read first (at most 16 KiB, at most 1 s), so that closing
/// with unread data does not reset the connection before the client reads the answer.
async fn refuse_plain(mut sock: TcpStream, limits: PublicLimits) {
    let mut head = Vec::new();
    let mut buf = [0u8; 2048];
    let until = Instant::now() + Duration::from_secs(1);
    while head.len() < 16 * 1024 && !head.windows(4).any(|w| w == b"\r\n\r\n") {
        match tokio::time::timeout_at(until, sock.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => head.extend_from_slice(buf.get(..n).unwrap_or_default()),
            _ => break,
        }
    }
    let resp = format!(
        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        PLAIN_REFUSED_BODY.len(),
        PLAIN_REFUSED_BODY
    );
    let write = async {
        sock.write_all(resp.as_bytes()).await?;
        sock.shutdown().await
    };
    if tokio::time::timeout(limits.write_timeout, write)
        .await
        .is_err()
    {
        return;
    }
    // Wait briefly for the client to close (it may still be sending a body).
    let _ = tokio::time::timeout(Duration::from_secs(1), async {
        while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {}
    })
    .await;
}

/// A TLS connection of `key`: the handshake within the client's budget and before the
/// connection's deadline, then the listener's service (as a public client unless the listener
/// is trusted).
async fn serve_tls<S>(sock: TcpStream, key: ClientKey, slot: Option<ConnSlot>, a: Accepted<S>)
where
    S: Service<HttpRequest<Incoming>, Response = HttpResponse, Error = BoxError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    let Some(acceptor) = a.tls.clone() else {
        tracing::debug!(target: LOG, "rpc: a TLS connection on a listener without a key");
        return;
    };
    if !a.table.try_handshake(key, Instant::now()) {
        tracing::debug!(target: LOG, "rpc: {key:?} over its TLS handshake budget");
        return;
    }
    let tls = match tokio::time::timeout_at(a.deadline, acceptor.accept(sock)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            tracing::debug!(target: LOG, "rpc: TLS handshake: {e}");
            return;
        }
        Err(_) => {
            tracing::debug!(target: LOG, "rpc: TLS handshake timed out");
            return;
        }
    };
    if let Err(e) = kd_tls::check_negotiated(tls.get_ref().1, kd_tls::ALPN_HTTP1, true) {
        tracing::debug!(target: LOG, "rpc: TLS parameters refused: {e}");
        return;
    }
    let client = (a.mode != Mode::Trusted).then(|| (key, Arc::clone(&a.table)));
    let conn = Conn::new(a.svcs.tls, client);
    serve_conn(tls, conn, a.stop, a.limits, slot, Some(a.deadline)).await;
}

/// Serves HTTP/1.1 on `io` with the header deadline and the write limits of `limits` until
/// `stop`; with `first_deadline` (public clients) the head of the first request must have
/// arrived by then (D158 (a)), and responses are paced ([`PublicLimits::response_min_rate`]).
async fn serve_conn<S, I>(
    io: I,
    conn: Conn<S>,
    stop: StopHandle,
    limits: PublicLimits,
    slot: Option<ConnSlot>,
    first_deadline: Option<Instant>,
) where
    S: Service<HttpRequest<Incoming>, Response = HttpResponse, Error = BoxError>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut b = hyper::server::conn::http1::Builder::new();
    b.timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .keep_alive(true);
    let pace = first_deadline.map(|_| WritePace {
        grace: limits.response_grace,
        min_rate: limits.response_min_rate,
    });
    let requests = Arc::clone(&conn.requests);
    let io = TokioIo::new(StallIo::new(
        io,
        limits.write_timeout,
        pace,
        Arc::clone(&requests),
    ));
    let c = b.serve_connection(io, conn);
    tokio::pin!(c);
    let stopped = stop.shutdown();
    tokio::pin!(stopped);
    let first = tokio::time::sleep_until(first_deadline.unwrap_or_else(Instant::now));
    tokio::pin!(first);
    let mut armed = first_deadline.is_some();
    let r = loop {
        tokio::select! {
            r = c.as_mut() => break r,
            () = &mut stopped => {
                c.as_mut().graceful_shutdown();
                break c.await;
            }
            () = &mut first, if armed => {
                armed = false;
                if requests.load(Ordering::Acquire) == 0 {
                    tracing::debug!(target: LOG, "rpc: no request within the connection deadline");
                    break Ok(());
                }
            }
        }
    };
    if let Err(e) = r {
        tracing::debug!(target: LOG, "rpc connection: {e}");
    }
    drop(slot);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_clients_are_keyed_by_their_64() {
        let a: IpAddr = "2001:db8:1:2:3:4:5:6".parse().expect("ip");
        let b: IpAddr = "2001:db8:1:2:ffff::1".parse().expect("ip");
        let c: IpAddr = "2001:db8:1:3::1".parse().expect("ip");
        assert_eq!(client_key(a), client_key(b));
        assert_ne!(client_key(a), client_key(c));
        let v4: IpAddr = "192.0.2.7".parse().expect("ip");
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().expect("ip");
        assert_eq!(client_key(mapped), v4);
        assert_ne!(client_key("192.0.2.8".parse().expect("ip")), v4);
    }

    /// D176: as monerod, 100 connections in total and 3 per client address or Tor circuit.
    #[test]
    fn the_public_connection_limits_are_monero_s() {
        let l = PublicLimits::default();
        assert_eq!((l.max_connections, l.connections_per_ip), (100, 3));
        assert!(l.requests_per_ip <= l.connections_per_ip);
    }

    #[test]
    fn the_table_caps_connections_and_requests_and_releases_them() {
        let limits = PublicLimits {
            max_connections: 3,
            connections_per_ip: 2,
            requests_per_ip: 1,
            ..PublicLimits::default()
        };
        let t = Arc::new(Table::new(limits));
        let a = ClientKey::Addr("192.0.2.1".parse().expect("ip"));
        let b = ClientKey::Circuit(CircuitId(7));
        let a1 = t.try_connect(a).expect("a1");
        let a2 = t.try_connect(a).expect("a2");
        assert!(t.try_connect(a).is_none(), "per-address cap");
        let b1 = t.try_connect(b).expect("b1");
        assert!(t.try_connect(b).is_none(), "global cap");
        let r = t.try_request(a).expect("request");
        assert!(t.try_request(a).is_none(), "per-address requests");
        assert!(t.try_request(b).is_some(), "another address is served");
        drop(r);
        assert!(t.try_request(a).is_some());
        drop((a1, a2, b1));
        assert!(t.counts().per.is_empty());
        assert_eq!(t.counts().connections, 0);
        // An onion connection holds a global slot before its circuit is known; a circuit over
        // its share is refused and gives the global slot back.
        let mut o1 = t.try_open().expect("open");
        assert!(o1.attach(b));
        let mut o2 = t.try_open().expect("open");
        assert!(o2.attach(b));
        let mut o3 = t.try_open().expect("open");
        assert!(!o3.attach(b), "per-circuit cap");
        assert!(
            t.try_open().is_none(),
            "global cap counts unattached connections"
        );
        drop(o3);
        assert!(t.try_connect(ClientKey::Circuit(CircuitId(8))).is_some());
        drop((o1, o2));
        assert!(t.counts().per.is_empty());
        assert_eq!(t.counts().connections, 0);
    }

    /// 06 §6.11: a burst of 16 TLS handshakes per client, then 2 per second.
    #[test]
    fn the_handshake_budget_refills_at_its_rate() {
        let t = Table::new(PublicLimits::default());
        let a = ClientKey::Addr("192.0.2.1".parse().expect("ip"));
        let b = ClientKey::Circuit(CircuitId(9));
        let t0 = Instant::now();
        for i in 0..16 {
            assert!(t.try_handshake(a, t0), "handshake {i}");
        }
        assert!(!t.try_handshake(a, t0), "over the burst");
        assert!(t.try_handshake(b, t0), "another client has its own budget");
        assert!(!t.try_handshake(a, t0 + Duration::from_millis(499)));
        assert!(t.try_handshake(a, t0 + Duration::from_millis(500)));
        assert!(!t.try_handshake(a, t0 + Duration::from_millis(500)));
        // A long pause refills the budget up to the burst only.
        let later = t0 + Duration::from_secs(3600);
        for i in 0..16 {
            assert!(t.try_handshake(a, later), "handshake {i} after the pause");
        }
        assert!(!t.try_handshake(a, later));
    }

    /// M4 of the node audit 2026-11-15: response bytes held for public clients are capped per
    /// listener and released as hyper takes them.
    #[tokio::test]
    async fn held_response_bytes_are_capped_and_released() {
        let t = Arc::new(Table::new(PublicLimits {
            response_bytes: 200_000,
            ..PublicLimits::default()
        }));
        let a = t.try_hold(150_000).expect("fits");
        assert!(t.try_hold(60_000).is_none(), "over the cap");
        drop(a);
        assert_eq!(t.held.load(Ordering::Acquire), 0);
        let held = t.try_hold(150_000).expect("fits again");
        let mut body = HeldBody {
            inner: HttpBody::from(vec![7u8; 150_000]),
            pending: Bytes::new(),
            held,
        };
        let mut got = 0usize;
        while let Some(f) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            let d = f.expect("frame").into_data().expect("data");
            assert!(d.len() <= RESPONSE_PIECE);
            got += d.len();
            let left = u64::try_from(150_000 - got).expect("u64");
            assert_eq!(t.held.load(Ordering::Acquire), left);
        }
        assert_eq!(got, 150_000);
        drop(body);
        assert_eq!(t.held.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn a_write_without_progress_fails_after_the_timeout() {
        let req = Arc::new(AtomicU64::new(0));
        let (a, b) = tokio::io::duplex(16);
        let mut io = StallIo::new(a, Duration::from_millis(100), None, Arc::clone(&req));
        let start = std::time::Instant::now();
        let e = tokio::io::AsyncWriteExt::write_all(&mut io, &[0u8; 1024])
            .await
            .expect_err("stalled write");
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(100));
        // Progress resets the timer: a reader that keeps reading is served.
        let (a, mut b2) = tokio::io::duplex(16);
        let mut io = StallIo::new(a, Duration::from_millis(200), None, req);
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 8];
            let mut n = 0;
            while n < 1024 {
                tokio::time::sleep(Duration::from_millis(1)).await;
                n += tokio::io::AsyncReadExt::read(&mut b2, &mut buf)
                    .await
                    .expect("read");
            }
        });
        tokio::io::AsyncWriteExt::write_all(&mut io, &[0u8; 1024])
            .await
            .expect("slow but steady reader");
        reader.await.expect("reader");
        drop(b);
    }

    /// M4 of the node audit 2026-11-15: a client that reads a byte now and then kept its
    /// response pinned in memory indefinitely (only a write without any progress for 30 s was
    /// cut). A response that has to wait for its reader must now be read at the minimum rate.
    #[tokio::test]
    async fn a_response_read_too_slowly_fails() {
        let req = Arc::new(AtomicU64::new(1));
        let pace = WritePace {
            grace: Duration::from_millis(200),
            min_rate: 1000,
        };
        let (a, mut b) = tokio::io::duplex(16);
        let mut io = StallIo::new(a, Duration::from_secs(30), Some(pace), Arc::clone(&req));
        // A reader taking 8 bytes every 50 ms: 160 B/s, never stalled for 30 s.
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 8];
            loop {
                tokio::time::sleep(Duration::from_millis(50)).await;
                match tokio::io::AsyncReadExt::read(&mut b, &mut buf).await {
                    Ok(n) if n > 0 => {}
                    _ => break,
                }
            }
        });
        let start = std::time::Instant::now();
        let e = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::io::AsyncWriteExt::write_all(&mut io, &[0u8; 4096]),
        )
        .await
        .expect("cut by the pace")
        .expect_err("too slow");
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(200));
        drop(io);
        reader.await.expect("reader");
        // A reader at the rate is served.
        let (a, mut b) = tokio::io::duplex(1024);
        let mut io = StallIo::new(a, Duration::from_secs(30), Some(pace), req);
        let reader = tokio::spawn(async move {
            let mut out = Vec::new();
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut b, &mut out).await;
            out.len()
        });
        tokio::io::AsyncWriteExt::write_all(&mut io, &[0u8; 64 * 1024])
            .await
            .expect("a fast reader");
        drop(io);
        assert_eq!(reader.await.expect("reader"), 64 * 1024);
    }
}
