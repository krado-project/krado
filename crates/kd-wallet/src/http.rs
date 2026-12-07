//! Minimal blocking HTTP/1.1 JSON-RPC client over `std::net`, with the post-quantum TLS of the
//! node RPC (spec 06 §6.11, 07 §7.11).
//!
//! URLs: `https://host[:port][/path][#kdn1…]` reaches a node over TLS 1.3 (`X25519MLKEM768`,
//! the 256-bit suites, ML-DSA-65 server keys only) and authenticates it by the URL's
//! fingerprint or by trust on first use ([`crate::nodekeys`]): a node that presents another key
//! is refused during the handshake, before any request is sent. `http://` names only a node on
//! this host (a loopback address or `localhost`) and is never sent through a proxy. A `.onion`
//! host is reached only through a SOCKS5 proxy (resolved by the proxy), with TLS inside Tor.
//!
//! One TLS connection per client is kept open (HTTP keep-alive) and reused while it has been
//! idle for less than [`KEEP_ALIVE_IDLE`]; a request that fails on a reused connection before
//! any byte of the answer arrives is sent once more on a fresh one. Every call has an overall
//! deadline ([`REQUEST_DEADLINE`]) and a response size limit that depends on the method
//! ([`response_limit`]); malformed responses are errors, never panics.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use kd_tls::Fingerprint;
use kd_tls::client::{PinningVerifier, Refusal, client_config, server_name};
use rustls::{ClientConnection, StreamOwned};
use serde_json::{Value, json};

use crate::error::{Result, WalletError};
use crate::nodekeys::{NodeKeyError, NodeKeyStore, Pin};

/// Overall deadline of one JSON-RPC call (connect, send, receive), plus [`UPLOAD_RATE`] time
/// for the request body.
pub const REQUEST_DEADLINE: Duration = Duration::from_secs(60);
/// Request bytes per second a call's deadline allows for: the pace a public node demands
/// (`body_min_rate`, 16 KiB/s). A Q128 8→2 transaction is ~2.4 MB of hex (D350): ~145 s more.
pub const UPLOAD_RATE: u64 = 16 * 1024;
/// Size limit of `get_blocks` / `get_mempool` responses.
pub const MAX_BULK_RESPONSE: usize = 64 * 1024 * 1024;
/// Size limit of all other responses.
pub const MAX_SMALL_RESPONSE: usize = 4 * 1024 * 1024;
/// Largest accepted HTTP response head.
const MAX_HEAD: usize = 64 * 1024;
/// A kept-alive TLS connection is reused only while it has been idle for less than this (07
/// §7.11; the node closes idle connections after 10 s, 06 §6.8).
pub const KEEP_ALIVE_IDLE: Duration = Duration::from_secs(5);

/// Largest accepted response body for `method`.
pub fn response_limit(method: &str) -> usize {
    match method {
        "get_blocks" | "get_mempool" => MAX_BULK_RESPONSE,
        _ => MAX_SMALL_RESPONSE,
    }
}

/// The scheme of a node URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// Plain HTTP: a node on this host only.
    Http,
    /// TLS (06 §6.11).
    Https,
}

/// A parsed node URL: `http://host[:port][/path]` (loopback hosts only) or
/// `https://host[:port][/path][#fingerprint]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint {
    scheme: Scheme,
    host: String,
    port: u16,
    path: String,
    fp: Option<Fingerprint>,
}

fn host_port(hostport: &str, default_port: u16, what: &str) -> Result<(String, u16)> {
    let (host, port) = match hostport.rfind(':') {
        Some(i) if !hostport.ends_with(']') => (
            hostport[..i].to_string(),
            hostport[i + 1..]
                .parse::<u16>()
                .map_err(|_| WalletError::Invalid(format!("bad port in {what} URL")))?,
        ),
        _ => (hostport.to_string(), default_port),
    };
    if host.is_empty() {
        return Err(WalletError::Invalid(format!("empty host in {what} URL")));
    }
    Ok((host, port))
}

/// True for a host on this machine: `localhost`, `127.0.0.0/8`, `::1` (brackets allowed).
pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost")
        || h.parse::<IpAddr>().is_ok_and(|ip| match ip {
            IpAddr::V6(v) => v.is_loopback() || v.to_ipv4_mapped().is_some_and(|m| m.is_loopback()),
            IpAddr::V4(v) => v.is_loopback(),
        })
}

impl Endpoint {
    /// Parse a node URL (06 §6.11): `https://host[:port][/path][#kdn1…]` (port 443 by default),
    /// or `http://host[:port][/path]` for a loopback host only (port 80 by default).
    pub fn parse(url: &str) -> Result<Self> {
        let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
            (Scheme::Https, r)
        } else if let Some(r) = url.strip_prefix("http://") {
            (Scheme::Http, r)
        } else {
            return Err(WalletError::Invalid(
                "node URL must start with https:// (or http:// for a node on this computer)".into(),
            ));
        };
        let (rest, fragment) = match rest.split_once('#') {
            Some((r, f)) => (r, Some(f)),
            None => (rest, None),
        };
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], rest[i..].to_string()),
            None => (rest, "/".to_string()),
        };
        // The path goes into the request line: visible ASCII only (no spaces, CR or LF).
        if !path.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(WalletError::Invalid(
                "the node URL's path may hold visible ASCII characters only".into(),
            ));
        }
        let default_port = if scheme == Scheme::Https { 443 } else { 80 };
        let (host, port) = host_port(hostport, default_port, "node")?;
        let host = host.to_ascii_lowercase();
        let fp = match (scheme, fragment) {
            (_, None) => None,
            (Scheme::Http, Some(_)) => {
                return Err(WalletError::Invalid(
                    "a fingerprint (#kdn1…) needs an https:// URL".into(),
                ));
            }
            (Scheme::Https, Some(f)) => Some(
                f.parse::<Fingerprint>()
                    .map_err(|e| WalletError::Invalid(e.to_string()))?,
            ),
        };
        if scheme == Scheme::Http && !is_loopback_host(&host) {
            return Err(WalletError::Invalid(format!(
                "remote nodes are reached over https:// (06 §6.11): use https://{host}:{port}"
            )));
        }
        Ok(Self {
            scheme,
            host,
            port,
            path,
            fp,
        })
    }

    fn bare_host(&self) -> &str {
        self.host.trim_start_matches('[').trim_end_matches(']')
    }

    /// The scheme.
    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The fingerprint in the URL, if any.
    pub fn fingerprint(&self) -> Option<Fingerprint> {
        self.fp
    }

    /// `host:port` (lowercase, IPv6 in brackets, the port explicit): the key of remembered node
    /// keys (07 §7.11).
    pub fn key(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// A SOCKS5 proxy (`socks5://host:port` or `socks5h://host:port`; both send the target host
/// name to the proxy, which resolves it — required for `.onion` addresses (Tor's SOCKS port),
/// and it keeps DNS lookups of the node off the local resolver).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socks5Proxy {
    host: String,
    port: u16,
}

impl Socks5Proxy {
    /// Parse `socks5://host:port` / `socks5h://host:port`.
    pub fn parse(url: &str) -> Result<Self> {
        let rest = url
            .strip_prefix("socks5h://")
            .or_else(|| url.strip_prefix("socks5://"))
            .ok_or_else(|| {
                WalletError::Invalid("proxy URL must start with socks5:// or socks5h://".into())
            })?;
        let (host, port) = host_port(rest.trim_end_matches('/'), 1080, "proxy")?;
        Ok(Self { host, port })
    }
}

type TlsConn = StreamOwned<ClientConnection, TcpStream>;

/// A kept-alive TLS connection.
struct Kept {
    tls: Box<TlsConn>,
    idle_since: Instant,
}

/// Blocking JSON-RPC 2.0 client.
pub struct JsonRpc {
    endpoint: Endpoint,
    proxy: Option<Socks5Proxy>,
    deadline: Duration,
    keys: Arc<NodeKeyStore>,
    advertised: bool,
    kept: Mutex<Option<Kept>>,
}

impl std::fmt::Debug for JsonRpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JsonRpc")
            .field("endpoint", &self.endpoint)
            .field("proxy", &self.proxy)
            .field("advertised", &self.advertised)
            .finish_non_exhaustive()
    }
}

impl Clone for JsonRpc {
    /// A client for the same node and keys, with a connection of its own.
    fn clone(&self) -> Self {
        Self {
            endpoint: self.endpoint.clone(),
            proxy: self.proxy.clone(),
            deadline: self.deadline,
            keys: Arc::clone(&self.keys),
            advertised: self.advertised,
            kept: Mutex::new(None),
        }
    }
}

/// Outcome of a call that reached the node: its result, or its JSON-RPC error.
pub type RpcOutcome = core::result::Result<Value, (i64, String)>;

/// True for Tor (`.onion`) host names: reachable only through Tor's SOCKS5 proxy. Without
/// one, looking them up would leak them to the system resolver (and the connection would
/// fail anyway). Tor is the only anonymity network (I2P was removed by D139).
pub fn is_anonymity_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h.ends_with(".onion")
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn dechunk(mut body: &[u8], limit: usize) -> Result<Vec<u8>> {
    let bad = || WalletError::Node("malformed chunked body".into());
    let mut out = Vec::new();
    loop {
        let eol = find(body, b"\r\n").ok_or_else(bad)?;
        let line = std::str::from_utf8(body.get(..eol).ok_or_else(bad)?).map_err(|_| bad())?;
        let size_str = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|_| bad())?;
        body = body
            .get(eol.checked_add(2).ok_or_else(bad)?..)
            .ok_or_else(bad)?;
        if size == 0 {
            // Same supported empty trailer as the streaming completion check;
            // EOF at the zero chunk's line is still a truncated response.
            return (body == b"\r\n").then_some(out).ok_or_else(bad);
        }
        let end = size.checked_add(2).ok_or_else(bad)?;
        if out.len().checked_add(size).is_none_or(|n| n > limit) {
            return Err(WalletError::Node("response too large".into()));
        }
        let chunk = body.get(..size).ok_or_else(bad)?;
        if body.get(size..end) != Some(b"\r\n".as_slice()) {
            return Err(bad());
        }
        out.extend_from_slice(chunk);
        body = body.get(end..).ok_or_else(bad)?;
    }
}

/// The value of header `name` (lowercase) in a lowercased response head.
fn head_value(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k.trim() == name).then(|| v.trim().to_string())
    })
}

/// True once `resp` holds a complete HTTP response ([`Completion`] on the whole of it).
#[cfg(test)]
fn response_complete(resp: &[u8]) -> bool {
    Completion::default().check(resp)
}

/// How the body of a response ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Framing {
    Chunked,
    Length(usize),
    /// At the end of the connection.
    Eof,
    /// Malformed: read until the end of the connection; the response is refused then.
    Bad,
}

/// Longest chunk-size line looked at (hex size and extensions).
const MAX_CHUNK_LINE: usize = 1024;

/// Tells when a response being read is complete: the head and a `Content-Length` body, or a
/// chunked body up to its last chunk. The client then stops reading instead of waiting for the
/// server to close the connection, which a VPN or transparent proxy may relay only after an
/// idle timeout (seconds per request). Without either header the body ends at EOF. The state
/// is kept between reads (where the head search stopped, the next chunk header), so that
/// checking after every read costs time linear in the response (node audit 2026-11-15, Q4:
/// the whole chunked body was copied and re-parsed after every read whose tail looked final).
#[derive(Debug, Default)]
struct Completion {
    /// Bytes searched for the end of the head.
    head_scanned: usize,
    /// The start of the body and its framing, once the head is complete.
    body: Option<(usize, Framing)>,
    /// Chunked: the offset of the next chunk-size line.
    next_chunk: usize,
}

impl Completion {
    /// True once `resp` (everything read so far; it only grows) is a complete response.
    fn check(&mut self, resp: &[u8]) -> bool {
        let (start, framing) = match self.body {
            Some(b) => b,
            None => {
                let from = self.head_scanned.saturating_sub(3);
                let tail = resp.get(from..).unwrap_or_default();
                let Some(split) = find(tail, b"\r\n\r\n").map(|i| i + from) else {
                    self.head_scanned = resp.len();
                    return false;
                };
                if split > MAX_HEAD {
                    self.body = Some((resp.len(), Framing::Bad));
                    return false;
                }
                let head = String::from_utf8_lossy(resp.get(..split).unwrap_or_default())
                    .to_ascii_lowercase();
                let framing = if head_value(&head, "transfer-encoding")
                    .is_some_and(|v| v.contains("chunked"))
                {
                    Framing::Chunked
                } else if let Some(v) = head_value(&head, "content-length") {
                    v.parse::<usize>().map_or(Framing::Bad, Framing::Length)
                } else {
                    Framing::Eof
                };
                self.body = Some((split + 4, framing));
                self.next_chunk = split + 4;
                (split + 4, framing)
            }
        };
        match framing {
            Framing::Length(len) => resp.len().saturating_sub(start) >= len,
            Framing::Eof | Framing::Bad => false,
            Framing::Chunked => self.walk_chunks(resp, start),
        }
    }

    /// Advances over the complete chunks of `resp`; true at the last chunk and its empty
    /// trailer.
    fn walk_chunks(&mut self, resp: &[u8], start: usize) -> bool {
        loop {
            let rest = resp.get(self.next_chunk..).unwrap_or_default();
            let line = rest
                .get(..rest.len().min(MAX_CHUNK_LINE))
                .unwrap_or_default();
            let Some(eol) = find(line, b"\r\n") else {
                if rest.len() >= MAX_CHUNK_LINE {
                    self.body = Some((start, Framing::Bad));
                }
                return false;
            };
            let size = std::str::from_utf8(line.get(..eol).unwrap_or_default())
                .ok()
                .and_then(|l| {
                    usize::from_str_radix(l.split(';').next().unwrap_or("").trim(), 16).ok()
                });
            let Some(size) = size else {
                self.body = Some((start, Framing::Bad));
                return false;
            };
            let data = eol + 2;
            if size == 0 {
                // The last chunk, then an empty trailer.
                return rest.get(data..data + 2) == Some(b"\r\n".as_slice());
            }
            let Some(end) = data.checked_add(size).and_then(|e| e.checked_add(2)) else {
                self.body = Some((start, Framing::Bad));
                return false;
            };
            match rest.get(end - 2..end) {
                None => return false,
                Some(b"\r\n") => self.next_chunk += end,
                Some(_) => {
                    self.body = Some((start, Framing::Bad));
                    return false;
                }
            }
        }
    }
}

fn io_err(x: std::io::Error) -> WalletError {
    match x.kind() {
        // A read or write timeout (`EAGAIN` on Unix, `ETIMEDOUT` on Windows).
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => WalletError::Node(
            "no answer in time (the node, or the proxy or Tor on the way, is slow or unreachable)"
                .into(),
        ),
        _ => WalletError::Node(format!("i/o: {x}")),
    }
}

/// Time left until `deadline`, or a timeout error.
fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or_else(|| WalletError::Node("request deadline exceeded".into()))
}

fn connect(host: &str, port: u16, deadline: Instant) -> Result<TcpStream> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|x| WalletError::Node(format!("resolve {host}: {x}")))?
        .next()
        .ok_or_else(|| WalletError::Node(format!("no address for {host}")))?;
    TcpStream::connect_timeout(&addr, remaining(deadline)?)
        .map_err(|x| WalletError::Node(format!("connect {addr}: {x}")))
}

fn read_exact_by(s: &mut TcpStream, buf: &mut [u8], deadline: Instant) -> Result<()> {
    s.set_read_timeout(Some(remaining(deadline)?))
        .map_err(io_err)?;
    s.read_exact(buf).map_err(io_err)
}

/// SOCKS5 CONNECT (RFC 1928) to `host:port` by name, without authentication.
fn socks5_connect(s: &mut TcpStream, host: &str, port: u16, deadline: Instant) -> Result<()> {
    let fail = |m: &str| WalletError::Node(format!("SOCKS5 proxy: {m}"));
    s.set_write_timeout(Some(remaining(deadline)?))
        .map_err(io_err)?;
    s.write_all(&[5, 1, 0]).map_err(io_err)?;
    let mut hello = [0u8; 2];
    read_exact_by(s, &mut hello, deadline)?;
    if hello != [5, 0] {
        return Err(fail("no acceptable authentication method"));
    }
    let name = host.as_bytes();
    let len = u8::try_from(name.len()).map_err(|_| fail("host name too long"))?;
    let mut req = vec![5, 1, 0, 3, len];
    req.extend_from_slice(name);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).map_err(io_err)?;
    let mut head = [0u8; 4];
    read_exact_by(s, &mut head, deadline)?;
    if head[0] != 5 {
        return Err(fail("bad reply"));
    }
    if head[1] != 0 {
        return Err(fail(&format!("connect failed (code {})", head[1])));
    }
    // Skip the bound address.
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            read_exact_by(s, &mut l, deadline)?;
            usize::from(l[0]) + 2
        }
        _ => return Err(fail("bad address type")),
    };
    let mut rest = vec![0u8; skip];
    read_exact_by(s, &mut rest, deadline)
}

/// A TCP stream to `host:port` for another line protocol under the wallet's proxy setting
/// (krado-lite's Stratum client and pool status): through the SOCKS5 proxy `proxy`
/// (`socks5h://host:port`, the proxy resolves the name) if given, else direct. A `.onion` host
/// is refused without a proxy (it is never looked up locally). The stream has no timeouts set.
pub fn tcp_connect(
    host: &str,
    port: u16,
    proxy: Option<&str>,
    timeout: Duration,
) -> Result<TcpStream> {
    let deadline = Instant::now() + timeout;
    let s = match proxy {
        None => {
            if is_anonymity_host(host) {
                return Err(WalletError::Invalid(format!(
                    "{host} is reachable only through Tor: choose a proxy"
                )));
            }
            connect(host, port, deadline)?
        }
        Some(p) => {
            let p = Socks5Proxy::parse(p)?;
            let mut s = connect(&p.host, p.port, deadline)?;
            socks5_connect(&mut s, host, port, deadline)?;
            s
        }
    };
    s.set_read_timeout(None).map_err(io_err)?;
    s.set_write_timeout(None).map_err(io_err)?;
    Ok(s)
}

/// A byte stream with socket timeouts: plain TCP or TLS over TCP.
trait Stream: Read + Write {
    fn tcp(&self) -> &TcpStream;
}

impl Stream for TcpStream {
    fn tcp(&self) -> &TcpStream {
        self
    }
}

impl Stream for TlsConn {
    fn tcp(&self) -> &TcpStream {
        &self.sock
    }
}

/// A failed exchange: the error, and whether any byte of the answer had arrived.
struct Failed {
    error: WalletError,
    answered: bool,
    /// The node answered "busy" (HTTP 429 or 503) with this `Retry-After`, if any: it did not
    /// take the request (06 §6.8: connection and response limits), so it may be sent again.
    busy: Option<Option<Duration>>,
}

impl From<WalletError> for Failed {
    fn from(error: WalletError) -> Self {
        Self {
            error,
            answered: false,
            busy: None,
        }
    }
}

/// Retries of a request a busy node refused (HTTP 429 "Too many connections" or 503), after
/// [`BUSY_BACKOFF`] each (or the node's `Retry-After`, at most [`BUSY_MAX_WAIT`]), within the
/// call's deadline: a busy trusted RPC is a pause, not a failed sync step.
pub const BUSY_RETRIES: usize = 4;
/// Waits before the retries of [`BUSY_RETRIES`].
pub const BUSY_BACKOFF: [Duration; BUSY_RETRIES] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
];
/// Longest wait honoured from a `Retry-After` header.
pub const BUSY_MAX_WAIT: Duration = Duration::from_secs(2);

/// Sends one request on `s` and reads its response. Returns the body and whether the
/// connection may be reused (a framed answer without `Connection: close` and nothing after
/// it).
fn exchange<S: Stream>(
    s: &mut S,
    head: &str,
    body: &[u8],
    limit: usize,
    deadline: Instant,
) -> core::result::Result<(Vec<u8>, bool), Failed> {
    s.tcp()
        .set_write_timeout(Some(remaining(deadline)?))
        .map_err(io_err)?;
    s.write_all(head.as_bytes()).map_err(io_err)?;
    s.write_all(body).map_err(io_err)?;
    s.flush().map_err(io_err)?;
    let cap = limit.saturating_add(MAX_HEAD);
    let mut resp = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut eof = false;
    let mut done = Completion::default();
    let answered = |e: WalletError, got: &[u8]| Failed {
        error: e,
        answered: !got.is_empty(),
        busy: None,
    };
    loop {
        let t = remaining(deadline).map_err(|e| answered(e, &resp))?;
        s.tcp()
            .set_read_timeout(Some(t))
            .map_err(|e| answered(io_err(e), &resp))?;
        let n = match s.read(&mut buf) {
            Ok(n) => n,
            Err(x) if x.kind() == std::io::ErrorKind::Interrupted => continue,
            // A TLS peer that closes without close_notify: the end of the answer, as for TCP.
            Err(x) if x.kind() == std::io::ErrorKind::UnexpectedEof => 0,
            Err(x) => return Err(answered(io_err(x), &resp)),
        };
        if n == 0 {
            eof = true;
            break;
        }
        if resp.len().saturating_add(n) > cap {
            return Err(answered(
                WalletError::Node("response too large".into()),
                &resp,
            ));
        }
        resp.extend_from_slice(buf.get(..n).unwrap_or_default());
        if done.check(&resp) {
            break;
        }
    }
    if resp.is_empty() {
        return Err(Failed {
            error: WalletError::Node("the node closed the connection without an answer".into()),
            answered: false,
            busy: None,
        });
    }
    let fail = |m: &str| Failed {
        error: WalletError::Node(m.into()),
        answered: true,
        busy: None,
    };
    let split = find(&resp, b"\r\n\r\n")
        .filter(|i| *i <= MAX_HEAD)
        .ok_or_else(|| fail("malformed HTTP response"))?;
    let head = String::from_utf8_lossy(&resp[..split]).to_ascii_lowercase();
    let rest = resp.get(split + 4..).unwrap_or_default();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(|| fail("malformed HTTP status line"))?;
    let (body, framed) =
        if head_value(&head, "transfer-encoding").is_some_and(|v| v.contains("chunked")) {
            let b = dechunk(rest, limit).map_err(|e| Failed {
                error: e,
                answered: true,
                busy: None,
            })?;
            (b, true)
        } else if let Some(len) = head_value(&head, "content-length") {
            let len: usize = len.parse().map_err(|_| fail("bad content-length"))?;
            if len > limit {
                return Err(fail("response too large"));
            }
            let b = rest
                .get(..len)
                .ok_or_else(|| fail("truncated HTTP body"))?
                .to_vec();
            (b, rest.len() == len)
        } else {
            if rest.len() > limit {
                return Err(fail("response too large"));
            }
            (rest.to_vec(), false)
        };
    if status != 200 {
        let busy = matches!(status, 429 | 503).then(|| {
            head_value(&head, "retry-after")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs)
        });
        return Err(Failed {
            error: WalletError::Node(format!(
                "HTTP {status}: {}",
                String::from_utf8_lossy(&body[..body.len().min(200)])
            )),
            answered: true,
            busy,
        });
    }
    let close = head_value(&head, "connection").is_some_and(|v| v.contains("close"));
    Ok((body, framed && !eof && !close))
}

impl JsonRpc {
    /// A client for `url` (keys remembered in memory only).
    pub fn new(url: &str) -> Result<Self> {
        Self::with_options(url, None, NodeKeyStore::in_memory(), false)
    }

    /// A client for `url` through a SOCKS5 proxy (e.g. Tor at `socks5://127.0.0.1:9050`).
    pub fn with_proxy(url: &str, proxy: &str) -> Result<Self> {
        Self::with_options(url, Some(proxy), NodeKeyStore::in_memory(), false)
    }

    /// A client for `url` (optionally through `proxy`) that authenticates the node with `keys`
    /// (07 §7.11). With `advertised`, the URL is a discovered or bootstrap entry: it must carry
    /// a fingerprint, which never overwrites a remembered key.
    pub fn with_options(
        url: &str,
        proxy: Option<&str>,
        keys: Arc<NodeKeyStore>,
        advertised: bool,
    ) -> Result<Self> {
        let endpoint = Endpoint::parse(url)?;
        let proxy = proxy.map(Socks5Proxy::parse).transpose()?;
        if endpoint.scheme == Scheme::Http && proxy.is_some() {
            return Err(WalletError::Invalid(
                "a plain http:// node on this computer is never reached through a proxy".into(),
            ));
        }
        if advertised && endpoint.fp.is_none() {
            return Err(WalletError::Invalid(
                "a public node entry needs its key fingerprint (#kdn1…)".into(),
            ));
        }
        Ok(Self {
            endpoint,
            proxy,
            deadline: REQUEST_DEADLINE,
            keys,
            advertised,
            kept: Mutex::new(None),
        })
    }

    /// The node's endpoint.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// The remembered keys this client uses.
    pub fn keys(&self) -> &Arc<NodeKeyStore> {
        &self.keys
    }

    fn pin(&self) -> Pin {
        match (self.advertised, self.endpoint.fp) {
            (true, Some(f)) => Pin::Advertised(f),
            (_, f) => Pin::User(f),
        }
    }

    /// A TCP connection to the node: direct, or through the SOCKS5 proxy.
    fn tcp(&self, deadline: Instant) -> Result<TcpStream> {
        let e = &self.endpoint;
        let s = match &self.proxy {
            None if is_anonymity_host(e.bare_host()) => {
                return Err(WalletError::Invalid(format!(
                    "{} is an anonymity-network address: configure its SOCKS5 proxy (--proxy)",
                    e.bare_host()
                )));
            }
            None => connect(e.bare_host(), e.port, deadline)?,
            Some(p) => {
                let mut s = connect(
                    p.host.trim_start_matches('[').trim_end_matches(']'),
                    p.port,
                    deadline,
                )?;
                socks5_connect(&mut s, e.bare_host(), e.port, deadline)?;
                s
            }
        };
        let _ = s.set_nodelay(true);
        Ok(s)
    }

    /// A new TLS connection with the node's key checked (07 §7.11): refused during the
    /// handshake if the key is not the expected one, remembered once the handshake completed.
    fn open_tls(&self, deadline: Instant) -> Result<TlsConn> {
        let key = self.endpoint.key();
        let pin = self.pin();
        let exp = self.keys.expect(&key, pin).map_err(WalletError::NodeKey)?;
        let tcp = self.tcp(deadline)?;
        let tls_err = |e: rustls::Error| WalletError::Node(format!("TLS: {e}"));
        let verifier = Arc::new(PinningVerifier::new(exp.expected).map_err(tls_err)?);
        let cfg = client_config(Arc::clone(&verifier)).map_err(tls_err)?;
        let conn = ClientConnection::new(Arc::new(cfg), server_name().map_err(tls_err)?)
            .map_err(tls_err)?;
        let mut tls = StreamOwned::new(conn, tcp);
        while tls.conn.is_handshaking() {
            let t = remaining(deadline)?;
            tls.sock.set_read_timeout(Some(t)).map_err(io_err)?;
            tls.sock.set_write_timeout(Some(t)).map_err(io_err)?;
            if let Err(x) = tls.conn.complete_io(&mut tls.sock) {
                return Err(match (verifier.refusal(), verifier.seen()) {
                    (Some(Refusal::Mismatch), Some(p)) => {
                        WalletError::NodeKey(Box::new(self.keys.mismatch(&key, pin, &exp, p)))
                    }
                    (Some(Refusal::NotMlDsa65), _) => WalletError::Node(
                        "the node's TLS key is not ML-DSA-65 (06 §6.11): refused".into(),
                    ),
                    (Some(Refusal::BadCertificate), _) => {
                        WalletError::Node("the node's TLS certificate is malformed".into())
                    }
                    _ => match x.kind() {
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => io_err(x),
                        _ => WalletError::Node(format!(
                            "TLS handshake with {key} failed: {x} (is it a krado node with \
                             TLS, 06 §6.11?)"
                        )),
                    },
                });
            }
        }
        kd_tls::check_negotiated(&tls.conn, kd_tls::ALPN_HTTP1, false)
            .map_err(|e| WalletError::Node(format!("TLS: {e}")))?;
        let presented = verifier
            .seen()
            .ok_or_else(|| WalletError::Node("TLS: no server key".into()))?;
        // A key remembered meanwhile by another connection or process wins (07 §7.11):
        // nothing is sent on this one.
        self.keys
            .confirm(&key, pin, presented)
            .map_err(WalletError::NodeKey)?;
        Ok(tls)
    }

    fn request_head(&self, body: &[u8], keep_alive: bool) -> String {
        let e = &self.endpoint;
        format!(
            "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n",
            e.path,
            e.host,
            e.port,
            body.len(),
            if keep_alive { "keep-alive" } else { "close" }
        )
    }

    /// [`Self::post_once`], sent again after a short bounded backoff while the node answers
    /// "busy" (HTTP 429 or 503: it refused the request without taking it), within the call's
    /// deadline ([`BUSY_RETRIES`]).
    fn post(&self, body: &[u8], limit: usize) -> Result<Vec<u8>> {
        let upload = Duration::from_millis(body.len() as u64 * 1000 / UPLOAD_RATE);
        let deadline = Instant::now() + self.deadline + upload;
        let mut tries = 0;
        loop {
            match self.post_once(body, limit, deadline) {
                Ok(b) => return Ok(b),
                Err(Failed {
                    busy: Some(after),
                    error,
                    ..
                }) => {
                    let Some(wait) = BUSY_BACKOFF.get(tries) else {
                        return Err(error);
                    };
                    let wait = after.map_or(*wait, |a| a.min(BUSY_MAX_WAIT));
                    if Instant::now() + wait >= deadline {
                        return Err(error);
                    }
                    std::thread::sleep(wait);
                    tries += 1;
                }
                Err(f) => return Err(f.error),
            }
        }
    }

    fn post_once(
        &self,
        body: &[u8],
        limit: usize,
        deadline: Instant,
    ) -> core::result::Result<Vec<u8>, Failed> {
        if self.endpoint.scheme == Scheme::Http {
            // A node on this host: one plain connection per call.
            let mut s = self.tcp(deadline)?;
            let head = self.request_head(body, false);
            return exchange(&mut s, &head, body, limit, deadline).map(|(b, _)| b);
        }
        let head = self.request_head(body, true);
        let mut kept = self.kept.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(mut k) = kept.take()
            && k.idle_since.elapsed() < KEEP_ALIVE_IDLE
        {
            match exchange(k.tls.as_mut(), &head, body, limit, deadline) {
                Ok((b, reusable)) => {
                    if reusable {
                        k.idle_since = Instant::now();
                        *kept = Some(k);
                    }
                    return Ok(b);
                }
                // The node closed the idle connection meanwhile: once more on a fresh one.
                Err(f) if !f.answered => {}
                Err(f) => return Err(f),
            }
        }
        let mut tls = Box::new(self.open_tls(deadline)?);
        let (b, reusable) = exchange(tls.as_mut(), &head, body, limit, deadline)?;
        if reusable {
            *kept = Some(Kept {
                tls,
                idle_since: Instant::now(),
            });
        }
        Ok(b)
    }

    /// Call `method` with named `params`. The outer error is a transport / protocol failure
    /// (the node may or may not have processed the request); the inner one is the node's
    /// JSON-RPC error answer.
    pub fn call_outcome(&self, method: &str, params: Value) -> Result<RpcOutcome> {
        let req = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let body = serde_json::to_vec(&req).map_err(|e| WalletError::Node(e.to_string()))?;
        let resp = self.post(&body, response_limit(method))?;
        let mut v: Value = serde_json::from_slice(&resp)
            .map_err(|e| WalletError::Node(format!("invalid JSON from node: {e}")))?;
        if let Some(err) = v.get("error") {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(0);
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown error")
                .to_string();
            return Ok(Err((code, msg)));
        }
        v.get_mut("result")
            .map(Value::take)
            .map(Ok)
            .ok_or_else(|| WalletError::Node(format!("{method}: no result")))
    }

    /// Call `method` with named `params`; returns `result` or the JSON-RPC error.
    pub fn call(&self, method: &str, params: Value) -> Result<Value> {
        self.call_outcome(method, params)?
            .map_err(|(code, msg)| WalletError::Node(format!("{method}: error {code}: {msg}")))
    }
}

/// [`NodeKeyError`] of a failed call, if that is why it failed.
pub fn key_error(e: &WalletError) -> Option<&NodeKeyError> {
    match e {
        WalletError::NodeKey(k) => Some(k),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn endpoint_parsing() {
        assert_eq!(
            Endpoint::parse("http://127.0.0.1:18081").expect("p"),
            Endpoint {
                scheme: Scheme::Http,
                host: "127.0.0.1".into(),
                port: 18081,
                path: "/".into(),
                fp: None,
            }
        );
        assert_eq!(Endpoint::parse("http://localhost/rpc").expect("p").port, 80);
        assert_eq!(Endpoint::parse("http://[::1]:5").expect("p").port, 5);
        assert!(Endpoint::parse("ftp://x").is_err());
        // Node audit 2026-11-15, Q3: the path goes into the request line.
        assert!(Endpoint::parse("http://127.0.0.1:5/a b").is_err());
        assert!(Endpoint::parse("http://127.0.0.1:5/a\r\nX-Evil: 1").is_err());
        assert_eq!(
            Endpoint::parse("http://127.0.0.1:5/json_rpc?x=1")
                .expect("p")
                .path,
            "/json_rpc?x=1"
        );
        assert!(Endpoint::parse("http://:5").is_err());
        assert!(Endpoint::parse("http://127.0.0.1:99999").is_err());
        // D158: plain HTTP only to this host; https to anything, with an optional pin.
        let e = Endpoint::parse("http://node.example:1").expect_err("remote http");
        assert!(e.to_string().contains("https://"), "{e}");
        assert!(Endpoint::parse("http://10.0.0.1:1").is_err());
        let fp = Fingerprint([3; 32]);
        let e = Endpoint::parse(&format!("https://Node.Example:38481/x#{fp}")).expect("https");
        assert_eq!(
            (e.scheme(), e.key(), e.fingerprint(), e.path.as_str()),
            (Scheme::Https, "node.example:38481".into(), Some(fp), "/x")
        );
        let e = Endpoint::parse("https://[2001:DB8::7]").expect("https");
        assert_eq!(e.key(), "[2001:db8::7]:443");
        assert!(Endpoint::parse(&format!("http://127.0.0.1:1#{fp}")).is_err());
        assert!(Endpoint::parse("https://h:1#kdn1notafingerprint").is_err());
        assert!(Endpoint::parse("https://h:1#").is_err());
        for h in [
            "localhost",
            "127.0.0.1",
            "127.9.9.9",
            "[::1]",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_loopback_host(h), "{h}");
        }
        for h in [
            "10.0.0.1",
            "example.com",
            "[2001:db8::1]",
            "localhost.example",
        ] {
            assert!(!is_loopback_host(h), "{h}");
        }
        assert_eq!(
            Socks5Proxy::parse("socks5://127.0.0.1:9050").expect("p"),
            Socks5Proxy {
                host: "127.0.0.1".into(),
                port: 9050
            }
        );
        assert_eq!(Socks5Proxy::parse("socks5h://tor").expect("p").port, 1080);
        assert!(Socks5Proxy::parse("http://x:1").is_err());
        // Plain HTTP never goes through a proxy; advertised entries need a fingerprint.
        assert!(JsonRpc::with_proxy("http://127.0.0.1:1", "socks5://127.0.0.1:9050").is_err());
        assert!(
            JsonRpc::with_options("https://h:1", None, NodeKeyStore::in_memory(), true).is_err()
        );
    }

    /// Finding 6 of docs/reviews/interim-2.md: onion names are never resolved through the
    /// system resolver.
    #[test]
    fn anonymity_hosts_need_a_proxy() {
        for h in ["abc.onion", "ABC.ONION", "abc.onion."] {
            assert!(is_anonymity_host(h), "{h}");
        }
        for h in ["127.0.0.1", "example.com", "onion", "::1"] {
            assert!(!is_anonymity_host(h), "{h}");
        }
        let c = JsonRpc::new("https://abcdefghijklmnop.onion:18481").expect("url");
        let e = c.call("get_info", json!([])).expect_err("refused");
        assert!(e.to_string().contains("SOCKS5"), "{e}");
    }

    /// Node audit 2026-11-15, Q4: completion is checked after every read with the state kept
    /// between reads; byte by byte it agrees with the whole-response check, and a hostile
    /// chunk line stops the search instead of being scanned again on every read.
    #[test]
    fn completion_is_incremental() {
        let resp: &[u8] =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2;x=1\r\nde\r\n0\r\n\r\n";
        let mut c = Completion::default();
        for n in 1..=resp.len() {
            assert_eq!(c.check(&resp[..n]), n == resp.len(), "at {n}");
            assert_eq!(response_complete(&resp[..n]), n == resp.len(), "at {n}");
        }
        let resp: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd";
        let mut c = Completion::default();
        for n in 1..=resp.len() {
            assert_eq!(c.check(&resp[..n]), n == resp.len(), "at {n}");
        }
        // Chunk data that looks like the end is not the end.
        assert!(!response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n0\r\n\r\n"
        ));
        // A chunk-size line that never ends: given up (read to EOF, then refused).
        let mut long = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        long.extend(std::iter::repeat_n(b'1', 2 * MAX_CHUNK_LINE));
        let mut c = Completion::default();
        assert!(!c.check(&long));
        assert!(matches!(c.body, Some((_, Framing::Bad))));
    }

    #[test]
    fn chunked_bodies() {
        assert_eq!(
            dechunk(b"3\r\nabc\r\n2;x=1\r\nde\r\n0\r\n\r\n", 100).expect("d"),
            b"abcde"
        );
        assert!(dechunk(b"zz\r\n", 100).is_err());
        assert!(dechunk(b"10\r\nabc", 100).is_err());
        // Huge chunk sizes overflow nothing and never index out of range.
        assert!(dechunk(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n", 100).is_err());
        assert!(dechunk(b"fffffffffffffffe\r\nabc\r\n", usize::MAX).is_err());
        assert!(dechunk(b"3\r\nabcXY0\r\n\r\n", 100).is_err());
        assert!(dechunk(b"5\r\nabcde\r\n0\r\n\r\n", 4).is_err());
    }

    #[test]
    fn chunked_body_requires_the_complete_empty_terminator() {
        assert!(dechunk(b"3\r\nabc\r\n0\r\n", 100).is_err());
        assert!(dechunk(b"3\r\nabc\r\n0\r\n\r", 100).is_err());
        assert!(dechunk(b"3\r\nabc\r\n0\r\n\r\nextra", 100).is_err());
        assert_eq!(
            dechunk(b"3\r\nabc\r\n0\r\n\r\n", 100).expect("body"),
            b"abc"
        );
    }

    /// Read the whole HTTP request (head and `Content-Length` body), so that closing the
    /// socket afterwards does not reset the connection.
    fn drain_request(s: &mut TcpStream) {
        let mut req = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if let Some(i) = find(&req, b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&req[..i]).to_ascii_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if req.len() >= i + 4 + len {
                    return;
                }
            }
            match s.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
    }

    fn serve_once(reply: Vec<u8>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr");
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                drain_request(&mut s);
                let _ = s.write_all(&reply);
            }
        });
        format!("http://{addr}")
    }

    /// A busy node (HTTP 429 "Too many connections", 503) is asked again after a short
    /// backoff instead of failing the call (the wallet-lite solo test's sync failed on a
    /// trusted RPC busy with a Stratum bridge's submissions); the retries are bounded.
    #[test]
    fn a_busy_node_is_asked_again() {
        let serve = |busy: usize| {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind");
            let addr = l.local_addr().expect("addr");
            let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let n = Arc::clone(&seen);
            std::thread::spawn(move || {
                for (i, s) in l.incoming().enumerate() {
                    let Ok(mut s) = s else { return };
                    drain_request(&mut s);
                    n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let reply: Vec<u8> = if i < busy {
                        let (code, extra) = if i % 2 == 0 {
                            ("429 Too Many Requests", "")
                        } else {
                            ("503 Service Unavailable", "Retry-After: 0\r\n")
                        };
                        format!(
                            "HTTP/1.1 {code}\r\n{extra}Content-Length: 20\r\n\r\nToo many connections"
                        )
                        .into_bytes()
                    } else {
                        let body = br#"{"jsonrpc":"2.0","id":1,"result":7}"#;
                        let mut r =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len())
                                .into_bytes();
                        r.extend_from_slice(body);
                        r
                    };
                    let _ = s.write_all(&reply);
                }
            });
            (format!("http://{addr}"), seen)
        };
        // Busy twice, then the answer.
        let (url, seen) = serve(2);
        let rpc = JsonRpc::new(&url).expect("client");
        assert_eq!(rpc.call("get_info", json!({})).expect("answer"), json!(7));
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 3);
        // Busy for ever: an error after the bounded retries, within a few seconds.
        let (url, seen) = serve(usize::MAX);
        let rpc = JsonRpc::new(&url).expect("client");
        let t = Instant::now();
        let e = rpc.call("get_info", json!({})).expect_err("busy");
        assert!(
            e.to_string().contains("HTTP 429") || e.to_string().contains("HTTP 503"),
            "{e}"
        );
        assert_eq!(
            seen.load(std::sync::atomic::Ordering::SeqCst),
            1 + BUSY_RETRIES
        );
        assert!(t.elapsed() < Duration::from_secs(10));
        // Other errors are not retried.
        let url = serve_once(b"HTTP/1.1 500 Internal\r\nContent-Length: 0\r\n\r\n".to_vec());
        assert!(
            JsonRpc::new(&url)
                .expect("client")
                .call("get_info", json!({}))
                .is_err()
        );
    }

    /// A server that sends a complete response and then keeps the connection open (as a VPN
    /// or transparent proxy may for seconds): the client returns as soon as the body is in.
    fn serve_and_hold(reply: Vec<u8>) -> String {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr");
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                drain_request(&mut s);
                let _ = s.write_all(&reply);
                std::thread::sleep(Duration::from_secs(20));
            }
        });
        format!("http://{addr}")
    }

    #[test]
    fn complete_responses_do_not_wait_for_the_close() {
        let body = br#"{"jsonrpc":"2.0","id":1,"result":[1,2]}"#;
        let mut cl =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        cl.extend_from_slice(body);
        let mut chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        chunked.extend_from_slice(format!("{:x}\r\n", 10).as_bytes());
        chunked.extend_from_slice(&body[..10]);
        chunked.extend_from_slice(format!("\r\n{:x}\r\n", body.len() - 10).as_bytes());
        chunked.extend_from_slice(&body[10..]);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        for reply in [cl, chunked] {
            let c = JsonRpc::new(&serve_and_hold(reply)).expect("c");
            let t = Instant::now();
            assert_eq!(c.call("get_info", json!({})).expect("ok"), json!([1, 2]));
            assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        }
        // Incomplete responses are not complete.
        assert!(!response_complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc"
        ));
        assert!(!response_complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
        ));
        assert!(!response_complete(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"
        ));
        assert!(!response_complete(
            b"HTTP/1.1 200 OK\r\n\r\nno length: until EOF"
        ));
        assert!(response_complete(
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"
        ));
    }

    #[test]
    fn hostile_responses_are_errors() {
        let c = JsonRpc::new(&serve_once(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nx".to_vec(),
        ))
        .expect("c");
        assert!(c.call("get_info", json!({})).is_err());
        let c = JsonRpc::new(&serve_once(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                MAX_SMALL_RESPONSE + 1
            )
            .into_bytes(),
        ))
        .expect("c");
        assert!(matches!(
            c.call("get_info", json!({})),
            Err(WalletError::Node(m)) if m.contains("too large")
        ));
        let body = br#"{"jsonrpc":"2.0","id":1,"result":[1,2]}"#;
        let mut ok =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        ok.extend_from_slice(body);
        let c = JsonRpc::new(&serve_once(ok)).expect("c");
        assert_eq!(c.call("get_info", json!({})).expect("ok"), json!([1, 2]));
        let err = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-5,"message":"no"}}"#;
        let mut reply =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", err.len()).into_bytes();
        reply.extend_from_slice(err);
        let c = JsonRpc::new(&serve_once(reply)).expect("c");
        assert_eq!(
            c.call_outcome("send_raw_transaction", json!({}))
                .expect("reached"),
            Err((-5, "no".to_string()))
        );
    }

    #[test]
    fn deadline_bounds_a_stalled_node() {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr");
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                // Trickle bytes forever without completing the response.
                for _ in 0..100 {
                    if s.write_all(b"H").is_err() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        });
        let mut c = JsonRpc::new(&format!("http://{addr}")).expect("c");
        c.deadline = Duration::from_millis(300);
        let t = Instant::now();
        assert!(c.call("get_info", json!({})).is_err());
        assert!(t.elapsed() < Duration::from_secs(3));
    }

    /// A TLS client through a minimal SOCKS5 server that checks that `host` is sent as a
    /// `DOMAINNAME` (resolved by the proxy) and then relays the bytes: the TLS handshake starts
    /// inside the tunnel (the relay sees a TLS record, never plain HTTP).
    fn call_through_socks5(host: &'static str) {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let proxy = l.local_addr().expect("addr");
        let t = std::thread::spawn(move || {
            let Ok((mut s, _)) = l.accept() else {
                return Vec::new();
            };
            let mut hello = [0u8; 3];
            s.read_exact(&mut hello).expect("hello");
            assert_eq!(hello, [5, 1, 0]);
            s.write_all(&[5, 0]).expect("method");
            let mut head = [0u8; 5];
            s.read_exact(&mut head).expect("req");
            assert_eq!(&head[..4], &[5, 1, 0, 3]);
            let mut name = vec![0u8; usize::from(head[4]) + 2];
            s.read_exact(&mut name).expect("name");
            assert_eq!(&name[..name.len() - 2], host.as_bytes());
            assert_eq!(&name[name.len() - 2..], &18_481u16.to_be_bytes());
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).expect("reply");
            // The first bytes in the tunnel; then the "node" closes.
            let mut first = vec![0u8; 3];
            let _ = s.read_exact(&mut first);
            first
        });
        let url = format!("https://{host}:18481");
        let proxy = format!("socks5://{proxy}");
        let c = JsonRpc::with_proxy(&url, &proxy).expect("c");
        assert!(
            c.call("get_info", json!({})).is_err(),
            "no node behind the tunnel"
        );
        let first = t.join().expect("proxy");
        assert_eq!(first.first(), Some(&0x16), "a TLS handshake record");
    }

    #[test]
    fn socks5_client_handshake() {
        call_through_socks5("abcdefghij.onion");
    }

    #[test]
    fn plain_tcp_through_the_proxy_setting() {
        let t = Duration::from_secs(5);
        // `.onion` only through a proxy.
        assert!(tcp_connect("abcdefghij.onion", 3333, None, t).is_err());
        // Direct.
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let a = l.local_addr().expect("addr");
        let mut s = tcp_connect("127.0.0.1", a.port(), None, t).expect("direct");
        s.write_all(b"x").expect("write");
        // Through a SOCKS5 proxy, by name.
        let p = TcpListener::bind("127.0.0.1:0").expect("bind");
        let pa = p.local_addr().expect("addr");
        let th = std::thread::spawn(move || {
            let (mut s, _) = p.accept().expect("accept");
            let mut hello = [0u8; 3];
            s.read_exact(&mut hello).expect("hello");
            s.write_all(&[5, 0]).expect("method");
            let mut head = [0u8; 5];
            s.read_exact(&mut head).expect("req");
            let mut name = vec![0u8; usize::from(head[4]) + 2];
            s.read_exact(&mut name).expect("name");
            s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).expect("reply");
            let mut line = [0u8; 4];
            s.read_exact(&mut line).expect("tunnel");
            (name, line)
        });
        let mut s = tcp_connect("pool.onion", 3333, Some(&format!("socks5h://{pa}")), t)
            .expect("through the proxy");
        s.write_all(b"ping").expect("write");
        let (name, line) = th.join().expect("proxy");
        assert_eq!(&name[..name.len() - 2], b"pool.onion");
        assert_eq!(&name[name.len() - 2..], &3333u16.to_be_bytes());
        assert_eq!(&line, b"ping");
    }
}
