//! The daemon RPC is not usable from web pages (finding 2 of docs/reviews/interim-2.md):
//! no WebSocket, no requests carrying an `Origin` header, no foreign `Host` on loopback listeners;
//! plain local HTTP clients work. Request bodies are limited per method, and a restricted bind
//! bounds what each client can hold (06 §6.8, D135, D176). Beyond loopback the RPC is TLS with
//! the node's ML-DSA-65 key (06 §6.11, D158): first-byte detection, the handshake budget and the
//! connection deadline, the `403` for plain HTTP. Public clients get the restricted method set
//! (D176) and never learn what the stem pool holds.

mod common;
use common::*;

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_consensus::state::ConsensusCrypto as _;
use kd_core::types::{Tx, Witness};
use kd_node::net::{RpcView, Zone};
use kd_storage::Store;
use kd_tls::Fingerprint;
use kd_tls::server::NodeKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

const BODY: &str = r#"{"jsonrpc":"2.0","id":1,"method":"get_info","params":[]}"#;

/// Send a raw HTTP/1.1 request and return the whole response (status line first).
async fn raw(addr: SocketAddr, req: String) -> String {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(req.as_bytes()).await.expect("write");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

fn post(host: &str, extra: &str) -> String {
    format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{BODY}",
        BODY.len()
    )
}

fn websocket(host: &str, extra: &str) -> String {
    format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n"
    )
}

fn status(resp: &str) -> &str {
    resp.split(' ').nth(1).unwrap_or("")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rpc_refuses_browsers_websockets_and_foreign_hosts() {
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), node)
        .await
        .expect("serve");
    let host = format!("127.0.0.1:{}", addr.port());
    // A local HTTP client works.
    let ok = raw(addr, post(&host, "")).await;
    assert_eq!(status(&ok), "200", "{ok}");
    assert!(ok.contains("\"height\":0"), "{ok}");
    assert!(ok.contains("max_rpc_body"), "{ok}");
    let ok = raw(addr, post(&format!("localhost:{}", addr.port()), "")).await;
    assert_eq!(status(&ok), "200", "{ok}");
    // A cross-origin request from a web page.
    let r = raw(addr, post(&host, "Origin: https://evil.example\r\n")).await;
    assert_ne!(status(&r), "200", "{r}");
    assert!(!r.contains("\"height\""), "{r}");
    // DNS rebinding: a foreign Host name resolving to 127.0.0.1.
    let r = raw(addr, post(&format!("evil.example:{}", addr.port()), "")).await;
    assert_ne!(status(&r), "200", "{r}");
    assert!(!r.contains("\"height\""), "{r}");
    // WebSocket upgrades, with and without an Origin.
    for extra in ["", "Origin: https://evil.example\r\n"] {
        let r = raw(addr, websocket(&host, extra)).await;
        assert_ne!(status(&r), "101", "WebSocket upgrade accepted: {r}");
    }
    handle.stop().ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn extra_hosts_are_accepted_and_public_binds_are_not_host_filtered() {
    let ex = ["abcdef.onion".to_owned()];
    let hosts =
        kd_node::rpc::allowed_hosts(&"127.0.0.1:1".parse().expect("addr"), &ex).expect("filtered");
    assert!(hosts.contains(&"abcdef.onion:*".to_owned()));
    assert!(hosts.contains(&"localhost:*".to_owned()));
    assert!(
        kd_node::rpc::allowed_hosts(&"0.0.0.0:1".parse().expect("addr"), &ex).is_none(),
        "a public bind is reachable directly: no Host filter"
    );
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let (addr, handle) = kd_node::rpc::serve_with_access(
        "127.0.0.1:0".parse().expect("addr"),
        node,
        Arc::new(kd_node::rpc::NoEvents),
        &ex,
    )
    .await
    .expect("serve");
    let r = raw(addr, post(&format!("abcdef.onion:{}", addr.port()), "")).await;
    assert_eq!(status(&r), "200", "{r}");
    handle.stop().ok();
}

/// A raw TCP connection to `addr` from the loopback source address `src`. Linux routes the
/// whole of 127.0.0.0/8 to the loopback interface, so a test can play several clients of a
/// public RPC (bound to 127.0.0.1 with [`kd_node::rpc::RpcOptions::public`]) from distinct
/// addresses: 127.0.0.2 the attacker, 127.0.0.3 the honest client.
async fn connect_from(src: [u8; 4], addr: SocketAddr) -> TcpStream {
    let s = tokio::net::TcpSocket::new_v4().expect("socket");
    s.bind(SocketAddr::from((src, 0))).expect("bind source");
    s.connect(addr).await.expect("connect")
}

/// [`raw`] from the source address `src`.
async fn raw_from(src: [u8; 4], addr: SocketAddr, req: String) -> String {
    let mut s = connect_from(src, addr).await;
    // The server may already have closed a refused connection.
    let _ = s.write_all(req.as_bytes()).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// [`serve_public`] with the TLS key `key` (06 §6.11).
async fn serve_public_tls(
    limits: kd_node::rpc::http::PublicLimits,
    key: Option<&NodeKey>,
) -> (SocketAddr, jsonrpsee::server::ServerHandle) {
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    kd_node::rpc::serve_with_options(
        "127.0.0.1:0".parse().expect("addr"),
        node,
        Arc::new(kd_node::rpc::NoEvents),
        kd_node::rpc::RpcOptions {
            extra_hosts: &[],
            public: Some(limits),
            tor_circuits: false,
            tls: key.map(|k| k.server_config().expect("tls config")),
        },
    )
    .await
    .expect("serve")
}

/// A TLS client handshake on `s` (the wallet's profile, 07 §7.11) expecting the key `fp`.
async fn tls_connect(
    s: TcpStream,
    fp: Fingerprint,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let v = Arc::new(kd_tls::client::PinningVerifier::new(Some(fp)).expect("verifier"));
    let cfg = kd_tls::client::client_config(v).expect("client config");
    let name = kd_tls::client::server_name().expect("name");
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, s)
        .await
}

/// A request over TLS (pinning `fp`) from the loopback source `src`: a public client of a
/// restricted bind (06 §6.8, D176). Empty if the connection is refused.
async fn tls_from(src: [u8; 4], addr: SocketAddr, fp: Fingerprint, req: String) -> String {
    match tls_connect(connect_from(src, addr).await, fp).await {
        Ok(t) => exchange(t, req).await,
        Err(_) => String::new(),
    }
}

/// An RPC server on 127.0.0.1 with the limits of a restricted bind and a fresh TLS key; returns
/// the key's fingerprint too.
async fn serve_public_key(
    limits: kd_node::rpc::http::PublicLimits,
) -> (SocketAddr, jsonrpsee::server::ServerHandle, Fingerprint) {
    let key = NodeKey::generate().expect("key");
    let (addr, h) = serve_public_tls(limits, Some(&key)).await;
    (addr, h, key.fingerprint())
}

/// A JSON-RPC request for `method` with `params` (raw JSON), as an HTTP/1.1 request.
fn call(host: &str, method: &str, params: &str) -> String {
    let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}","params":{params}}}"#);
    with_body(host, &body)
}

/// An HTTP/1.1 request with the JSON body `body`.
fn with_body(host: &str, body: &str) -> String {
    format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// Send `req` on `s` and read the whole answer (or what came before the close or 5 s).
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, req: String) -> String {
    let _ = s.write_all(req.as_bytes()).await;
    let _ = s.flush().await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// D158 (06 §6.11): a restricted bind serves TLS with the node's key and, by the first byte, keeps
/// plain HTTP for loopback sources; a client pinning another key fails before any request.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_public_bind_serves_tls_and_keeps_plain_loopback_clients() {
    let key = NodeKey::generate().expect("key");
    let fp = key.fingerprint();
    let (addr, handle) =
        serve_public_tls(kd_node::rpc::http::PublicLimits::default(), Some(&key)).await;
    let host = format!("127.0.0.1:{}", addr.port());
    let t = tls_connect(connect_from([127, 0, 0, 2], addr).await, fp)
        .await
        .expect("TLS handshake");
    let n = kd_tls::check_negotiated(t.get_ref().1, kd_tls::ALPN_HTTP1, false).expect("profile");
    assert!(kd_tls::CIPHER_SUITES.contains(&n.cipher_suite));
    let ok = exchange(t, post(&host, "")).await;
    assert_eq!(status(&ok), "200", "{ok}");
    assert!(ok.contains("\"height\":0"), "{ok}");
    // Plain HTTP from the node's own host (a local tool) is still served.
    let ok = raw_from([127, 0, 0, 3], addr, post(&host, "")).await;
    assert_eq!(status(&ok), "200", "{ok}");
    assert!(ok.contains("\"height\":0"), "{ok}");
    // A pin of another key: the handshake fails.
    let other = NodeKey::generate().expect("key").fingerprint();
    assert!(
        tls_connect(connect_from([127, 0, 0, 2], addr).await, other)
            .await
            .is_err()
    );
    handle.stop().ok();
}

/// 06 §6.11: each client has a budget of TLS handshakes (burst, refill per second); a
/// connection over it is closed before its handshake, other clients are served.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_handshakes_are_limited_per_client() {
    let key = NodeKey::generate().expect("key");
    let fp = key.fingerprint();
    let limits = kd_node::rpc::http::PublicLimits {
        handshake_burst: 3,
        handshakes_per_sec: 0,
        ..kd_node::rpc::http::PublicLimits::default()
    };
    let (addr, handle) = serve_public_tls(limits, Some(&key)).await;
    let host = format!("127.0.0.1:{}", addr.port());
    for i in 0..3 {
        let t = tls_connect(connect_from([127, 0, 0, 2], addr).await, fp)
            .await
            .unwrap_or_else(|e| panic!("handshake {i}: {e}"));
        let ok = exchange(t, post(&host, "")).await;
        assert_eq!(status(&ok), "200", "{ok}");
    }
    assert!(
        tls_connect(connect_from([127, 0, 0, 2], addr).await, fp)
            .await
            .is_err(),
        "a handshake over the budget"
    );
    let t = tls_connect(connect_from([127, 0, 0, 3], addr).await, fp)
        .await
        .expect("another client");
    assert_eq!(status(&exchange(t, post(&host, "")).await), "200");
    handle.stop().ok();
}

/// 06 §6.11: a connection that starts a TLS handshake and stalls is closed at the header
/// deadline counted from its start.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_tls_handshake_is_closed_at_the_deadline() {
    let key = NodeKey::generate().expect("key");
    let limits = kd_node::rpc::http::PublicLimits {
        header_timeout: Duration::from_secs(1),
        ..kd_node::rpc::http::PublicLimits::default()
    };
    let (addr, handle) = serve_public_tls(limits, Some(&key)).await;
    let start = std::time::Instant::now();
    let mut s = connect_from([127, 0, 0, 2], addr).await;
    s.write_all(&[kd_node::rpc::http::TLS_HANDSHAKE_RECORD, 3, 1])
        .await
        .expect("write");
    let mut out = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(8), s.read_to_end(&mut out)).await;
    assert!(r.is_ok(), "not closed");
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
    handle.stop().ok();
}

/// The head of a request whose body never comes.
fn stalled_head(host: &str) -> String {
    format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{{"
    )
}

/// QA (docs/qa-network.md, N7, fixed by D135): the 16 RPC slots were taken per request after
/// the headers and released only when the request was done, and the body was read without a
/// timeout: sixteen clients that sent the headers of a request and then stalled locked every
/// other client out (HTTP 429). On a restricted bind each client now holds at most its
/// share (3 connections, 3 requests in progress, D176), so an honest client from another
/// address is served at once, without waiting for any timeout; the stalled requests are cut by
/// the body deadline later (`public_rpc_closes_stalled_and_idle_connections`). A client on the
/// node's host (plain HTTP from 127.0.0.1) is just another client with its own share.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_request_bodies_do_not_lock_out_other_clients() {
    let limits = kd_node::rpc::http::PublicLimits::default();
    let (addr, handle, fp) = serve_public_key(limits).await;
    let host = format!("127.0.0.1:{}", addr.port());
    let mut stalled = Vec::new();
    for _ in 0..kd_node::rpc::MAX_RPC_CONNECTIONS {
        // Connections beyond the per-client cap are closed by the server before the handshake.
        if let Ok(mut t) = tls_connect(connect_from([127, 0, 0, 2], addr).await, fp).await {
            let _ = t.write_all(stalled_head(&host).as_bytes()).await;
            let _ = t.flush().await;
            stalled.push(t);
        }
    }
    assert!(
        stalled.len() <= limits.connections_per_ip,
        "{} connections of one client",
        stalled.len()
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    // An honest client from another address is served at once.
    let ok = tls_from([127, 0, 0, 3], addr, fp, post(&host, "")).await;
    assert_eq!(status(&ok), "200", "locked out by stalled clients: {ok}");
    // The attacker's address holds only its share.
    let mut held = 0;
    for s in &mut stalled {
        let mut b = [0u8; 64];
        if tokio::time::timeout(Duration::from_millis(300), s.read(&mut b))
            .await
            .is_err()
        {
            held += 1;
        }
    }
    assert!(
        held <= limits.requests_per_ip,
        "{held} stalled requests in progress from one address"
    );
    // Its own further requests are refused, others' are not.
    let r = tls_from([127, 0, 0, 2], addr, fp, post(&host, "")).await;
    assert_ne!(status(&r), "200", "{r}");
    let ok = raw_from([127, 0, 0, 1], addr, post(&host, "")).await;
    assert_eq!(status(&ok), "200", "{ok}");
    drop(stalled);
    handle.stop().ok();
}

/// Public bind: a request whose headers stall, a request whose body stalls and an idle
/// keep-alive connection of a public client are all closed after their deadlines (short ones
/// here); the slots are free again afterwards.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_rpc_closes_stalled_and_idle_connections() {
    let limits = kd_node::rpc::http::PublicLimits {
        connections_per_ip: 3,
        requests_per_ip: 2,
        header_timeout: Duration::from_secs(1),
        body_grace: Duration::from_secs(1),
        body_min_rate: 1024,
        write_timeout: Duration::from_secs(1),
        ..kd_node::rpc::http::PublicLimits::default()
    };
    let (addr, handle, fp) = serve_public_key(limits).await;
    let host = format!("127.0.0.1:{}", addr.port());
    let src = [127, 0, 0, 2];
    let start = std::time::Instant::now();
    let tls = || async {
        tls_connect(connect_from(src, addr).await, fp)
            .await
            .expect("tls")
    };
    // Headers that never end.
    let mut a = tls().await;
    a.write_all(format!("POST / HTTP/1.1\r\nHost: {host}\r\n").as_bytes())
        .await
        .expect("write");
    a.flush().await.expect("flush");
    // A body that never comes.
    let mut b = tls().await;
    b.write_all(stalled_head(&host).as_bytes())
        .await
        .expect("write");
    b.flush().await.expect("flush");
    // An idle keep-alive connection after a served request.
    let mut c = tls().await;
    let keep_alive = post(&host, "").replace("Connection: close\r\n", "");
    c.write_all(keep_alive.as_bytes()).await.expect("write");
    c.flush().await.expect("flush");
    let mut outs = Vec::new();
    for s in [&mut a, &mut b, &mut c] {
        let mut out = Vec::new();
        let r = tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await;
        assert!(r.is_ok(), "connection not closed after its deadline");
        outs.push(String::from_utf8_lossy(&out).into_owned());
    }
    assert!(start.elapsed() < Duration::from_secs(10));
    assert_ne!(status(&outs[1]), "200", "stalled body: {}", outs[1]);
    assert_eq!(status(&outs[2]), "200", "keep-alive: {}", outs[2]);
    assert!(outs[2].contains("\"height\":0"), "{}", outs[2]);
    // Every slot of the address is free again.
    tokio::time::sleep(Duration::from_millis(200)).await;
    for _ in 0..limits.connections_per_ip {
        let ok = tls_from(src, addr, fp, post(&host, "")).await;
        assert_eq!(status(&ok), "200", "{ok}");
    }
    handle.stop().ok();
}

/// The request body limit is the one advertised by `get_info` (the largest block valid now,
/// [`kd_node::rpc::max_rpc_body`] at the short-term median); a larger `Content-Length` is
/// refused before the body is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_body_over_the_current_limit_is_refused() {
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let expected = {
        let n = node.lock().expect("lock");
        kd_node::rpc::max_rpc_body(n.state().params(), n.state().medians().1)
    };
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), node)
        .await
        .expect("serve");
    let host = format!("127.0.0.1:{}", addr.port());
    let info = raw(addr, post(&host, "")).await;
    let advertised = info
        .split("\"max_rpc_body\":")
        .nth(1)
        .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|s| s.parse::<u64>().ok())
        .expect("max_rpc_body in get_info");
    assert_eq!(advertised, u64::from(expected));
    let over = format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{{",
        advertised + 1
    );
    let r = raw(addr, over).await;
    assert_eq!(status(&r), "413", "{r}");
    handle.stop().ok();
}

/// QA (docs/qa-network.md, N8, fixed by D135): the request body limit followed the hex of a
/// block of `2 · 50 · M_L` weight units, about 4 GB at the floor median and ~50 times the
/// largest block valid at that median (`2 · M_S`); jsonrpsee buffers a body in full before
/// parsing. The limit is now sized for the largest block valid now.
#[test]
fn rpc_body_limit_is_near_the_largest_block_valid_now() {
    let p = kd_consensus::params::Params::mainnet();
    let z = p.full_reward_zone;
    let limit = u64::from(kd_node::rpc::max_rpc_body(&p, z));
    // The largest block valid while every median is at its floor `Z`: weight 2 · M_S = 2 · Z.
    let valid_now = 2 * kd_consensus::weight::max_block_bytes(&p, 2 * z) + (1 << 20);
    assert!(
        limit <= 2 * valid_now,
        "RPC body limit {limit} B, the largest valid block needs {valid_now} B in hex"
    );
    assert!(limit >= valid_now, "{limit} < {valid_now}");
}

#[test]
fn rpc_body_limit_follows_the_consensus_block_size() {
    let p = kd_consensus::params::Params::mainnet();
    let z = p.full_reward_zone;
    // A block at M_S = 4·Z (max weight 8·Z, all of it witness bytes) in hex fits: the former
    // fixed 128 MiB limit did not.
    let limit = u64::from(kd_node::rpc::max_rpc_body(&p, 4 * z));
    let block = 8 * z * p.witness_discount;
    assert!(limit > 2 * block, "{limit}");
    assert!(limit > 128 * 1024 * 1024);
    // Saturates at the transport's limit.
    assert_eq!(kd_node::rpc::max_rpc_body(&p, 1000 * z), u32::MAX);
    // Responses keep the long-term bound (stored blocks may be larger than what is valid now).
    assert!(kd_node::rpc::max_rpc_response(&p, z) >= kd_node::rpc::max_rpc_body(&p, 10 * z));
    // ... and no more than that: `M_S ≤ SHORT_TERM_CAP · M_L` (D149).
    assert_eq!(
        kd_node::rpc::max_rpc_response(&p, z),
        kd_node::rpc::max_rpc_body(&p, p.short_term_cap * z)
    );
}

/// Tor's PROXY header for circuit `c` (`HiddenServiceExportCircuitID haproxy`).
fn tor_header(c: u32) -> String {
    format!(
        "PROXY TCP6 fc00:dead:beef:4dad::{:x}:{:x} ::1 {} 38472\r\n",
        c >> 16,
        c & 0xffff,
        c & 0xffff
    )
}

/// A connection to the onion RPC listener as the Tor daemon makes it for circuit `c`.
async fn onion_conn(addr: SocketAddr, c: u32) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(tor_header(c).as_bytes()).await.expect("header");
    s
}

/// [`raw`] over circuit `c` of the onion RPC listener.
async fn onion_raw(addr: SocketAddr, c: u32, req: String) -> String {
    let mut s = onion_conn(addr, c).await;
    let _ = s.write_all(req.as_bytes()).await;
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    String::from_utf8_lossy(&out).into_owned()
}

/// D137: every client of an onion service arrives from the local Tor daemon (127.0.0.1); on
/// the onion RPC listener the per-client limits of a public bind apply to the Tor circuit named
/// by Tor's PROXY header. Many stalled streams of one circuit hold only that circuit's share
/// (8 connections, 4 requests in progress), and a client on another circuit is served at once.
/// D158: after the header the onion listener speaks TLS only (the node's onion key); plain
/// HTTP gets the fixed `403` hint.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onion_rpc_limits_apply_per_tor_circuit() {
    let limits = kd_node::rpc::http::PublicLimits::default();
    let key = NodeKey::generate().expect("key");
    let fp = key.fingerprint();
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let (addr, handle) = kd_node::rpc::serve_with_options(
        "127.0.0.1:0".parse().expect("addr"),
        node,
        Arc::new(kd_node::rpc::NoEvents),
        kd_node::rpc::RpcOptions {
            extra_hosts: &[],
            public: Some(limits),
            tor_circuits: true,
            tls: Some(key.server_config().expect("tls")),
        },
    )
    .await
    .expect("serve");
    let host = format!("127.0.0.1:{}", addr.port());
    let mut stalled = Vec::new();
    for _ in 0..kd_node::rpc::MAX_RPC_CONNECTIONS {
        let s = onion_conn(addr, 1).await;
        // Connections beyond the circuit's cap are closed by the server before the handshake.
        if let Ok(mut t) = tls_connect(s, fp).await {
            let _ = t.write_all(stalled_head(&host).as_bytes()).await;
            let _ = t.flush().await;
            stalled.push(t);
        }
    }
    assert!(
        stalled.len() <= limits.connections_per_ip,
        "{}",
        stalled.len()
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let t = tls_connect(onion_conn(addr, 2).await, fp)
        .await
        .expect("another circuit");
    let ok = exchange(t, post(&host, "")).await;
    assert_eq!(status(&ok), "200", "locked out by another circuit: {ok}");
    assert!(ok.contains("\"height\":0"), "{ok}");
    let mut held = 0;
    for s in &mut stalled {
        let mut b = [0u8; 64];
        if tokio::time::timeout(Duration::from_millis(300), s.read(&mut b))
            .await
            .is_err()
        {
            held += 1;
        }
    }
    assert!(
        held <= limits.requests_per_ip,
        "{held} stalled requests in progress on one circuit"
    );
    if let Ok(t) = tls_connect(onion_conn(addr, 1).await, fp).await {
        let r = exchange(t, post(&host, "")).await;
        assert_ne!(status(&r), "200", "{r}");
    }
    // Plain HTTP after the header: the fixed hint, nothing served.
    let r = onion_raw(addr, 3, post(&host, "")).await;
    assert_eq!(status(&r), "403", "{r}");
    assert!(r.contains(kd_node::rpc::http::PLAIN_REFUSED_BODY), "{r}");
    assert!(!r.contains("\"height\""), "{r}");
    // Without Tor's header (a client that is not the Tor daemon, or torrc without
    // HiddenServiceExportCircuitID) nothing is served.
    let r = raw(addr, post(&host, "")).await;
    assert_ne!(status(&r), "200", "{r}");
    assert!(!r.contains("\"height\""), "{r}");
    drop(stalled);
    handle.stop().ok();
}

/// The onion RPC listener trusts Tor's PROXY header, so it must be loopback only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn onion_rpc_listener_is_loopback_only() {
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let tls = NodeKey::generate()
        .expect("key")
        .server_config()
        .expect("tls");
    let r = kd_node::rpc::serve_onion(
        "0.0.0.0:0".parse().expect("addr"),
        node,
        Arc::new(kd_node::rpc::NoEvents),
        &[],
        tls,
    )
    .await;
    assert!(r.is_err());
}

/// Counts transaction-proof verifications (`MockVerifier` otherwise).
#[derive(Debug)]
struct CountingVerifier;

static TX_VERIFICATIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

impl kd_consensus::state::ProofVerifier for CountingVerifier {
    fn verify_tx(
        &self,
        s: &kd_core::statement::TxStatement,
        proof: &kd_core::types::Proof,
    ) -> bool {
        TX_VERIFICATIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        kd_consensus::state::ProofVerifier::verify_tx(&MockVerifier, s, proof)
    }
    fn verify_epoch(
        &self,
        s: &kd_core::statement::ChainStatement,
        proof: &kd_core::types::Proof,
    ) -> bool {
        kd_consensus::state::ProofVerifier::verify_epoch(&MockVerifier, s, proof)
    }
}

/// The JSON-RPC request of `send_raw_transaction` for a transaction with nullifiers `nfs`,
/// its proof made invalid if `valid` is false.
fn send_tx_request(
    node: &Mutex<kd_node::node::NodeCore<Mock, CountingVerifier, MockPow>>,
    host: &str,
    nfs: [u8; 2],
    valid: bool,
) -> String {
    let (tx, mut w) = {
        let n = node.lock().expect("lock");
        let h = n.state().tip().height;
        make_tx(h + 1, u8::try_from(h % 256).expect("u8"), nfs, |t| {
            n.state().tx_statement(h + 1, t).expect("statement").0
        })
    };
    if !valid {
        w.proofs[0].bytes[0] ^= 1;
    }
    let body = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"send_raw_transaction","params":[{{"tx":"{}","witness":"{}"}}]}}"#,
        hex::encode(tx.encode()),
        hex::encode(w.encode())
    );
    format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// QA N18: garbage proofs in `send_raw_transaction` (and `submit_epoch_proof`) were verified for
/// a public client as often as it sent them (D135 bounded only how many at once). A client
/// whose proof was invalid now waits before its next verification (refused without work);
/// other clients are not affected.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_public_client_sending_invalid_proofs_backs_off() {
    let mut core = kd_node::node::NodeCore::open(
        params(),
        Mock,
        CountingVerifier,
        MockPow,
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("open");
    core.set_clock(|| 4_000_000_000);
    let node = Arc::new(Mutex::new(core));
    let key = NodeKey::generate().expect("key");
    let fp = key.fingerprint();
    let (addr, handle) = kd_node::rpc::serve_with_options(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&node),
        Arc::new(kd_node::rpc::NoEvents),
        kd_node::rpc::RpcOptions {
            extra_hosts: &[],
            public: Some(kd_node::rpc::http::PublicLimits::default()),
            tor_circuits: false,
            tls: Some(key.server_config().expect("tls")),
        },
    )
    .await
    .expect("serve");
    let host = format!("127.0.0.1:{}", addr.port());
    let count = || TX_VERIFICATIONS.load(std::sync::atomic::Ordering::SeqCst);
    let before = count();
    // The attacker (127.0.0.2, a public client over TLS) sends three transactions with garbage
    // proofs.
    let mut replies = Vec::new();
    for k in 0..3u8 {
        let req = send_tx_request(&node, &host, [100 + 2 * k, 101 + 2 * k], false);
        replies.push(tls_from([127, 0, 0, 2], addr, fp, req).await);
    }
    assert!(replies[0].contains("invalid proof"), "{}", replies[0]);
    assert_eq!(
        count() - before,
        1,
        "every garbage proof of one client was verified: {replies:?}"
    );
    assert!(replies[1].contains("retry in"), "{}", replies[1]);
    // An honest client (127.0.0.3) is served as before.
    let req = send_tx_request(&node, &host, [60, 61], true);
    let ok = tls_from([127, 0, 0, 3], addr, fp, req).await;
    assert!(ok.contains("txid"), "{ok}");
    assert_eq!(node.lock().expect("lock").mempool().len(), 1);
    // Audit L9: a public client's transaction is not kept as the node's own.
    let own = node
        .lock()
        .expect("lock")
        .store()
        .read()
        .expect("read")
        .own_txids()
        .expect("ids");
    assert!(own.is_empty(), "{own:?}");
    handle.stop().ok();
}

/// Events of a node with networking for the D176 tests: own transactions go to the stem pool,
/// a fixed table of public endpoints, and a ready peer's best height.
#[derive(Debug)]
struct TestEvents {
    peer_height: Option<Option<u64>>,
}

/// An IP and an onion endpoint (the fingerprint is not checked here).
const IP_NODE: &str = "203.0.113.5:28481#kdn1ip";
const ONION_NODE: &str =
    "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:28481#kdn1onion";

impl kd_node::rpc::RpcEvents for TestEvents {
    fn own_txs_use_stem_pool(&self) -> bool {
        true
    }
    fn tx_submitted(&self, _: [u8; 48]) {}
    fn block_submitted(&self) {}
    fn epoch_proof_submitted(&self, _: u64) {}
    fn net_stats(&self) -> Option<serde_json::Value> {
        Some(serde_json::json!({"peers": ["198.51.100.1:28480"]}))
    }
    fn public_nodes(&self, limit: usize, view: RpcView) -> Option<Vec<String>> {
        // As the networking service's per-zone tables (D177): the trusted RPC sees both.
        let table: &[&str] = match view {
            RpcView::Local => &[IP_NODE, ONION_NODE],
            RpcView::Zone(Zone::Clearnet) => &[IP_NODE],
            RpcView::Zone(Zone::Tor) => &[ONION_NODE],
        };
        Some(table.iter().take(limit).map(|s| (*s).to_owned()).collect())
    }
    fn best_peer_height(&self) -> Option<Option<u64>> {
        self.peer_height
    }
}

/// The listeners of `node` with [`TestEvents`] (D176): a restricted bind (TLS, key `key`), an
/// onion listener (key `onion`) and the trusted loopback bind.
struct Listeners {
    restricted: SocketAddr,
    onion: SocketAddr,
    trusted: SocketAddr,
    handles: Vec<jsonrpsee::server::ServerHandle>,
}

async fn serve_all(node: Arc<Mutex<Node>>, key: &NodeKey, onion: &NodeKey) -> Listeners {
    let events: Arc<dyn kd_node::rpc::RpcEvents> = Arc::new(TestEvents { peer_height: None });
    let (restricted, oaddr, mut handles) = serve_both(Arc::clone(&node), key, onion).await;
    let (trusted, h) =
        kd_node::rpc::serve_with_events("127.0.0.1:0".parse().expect("addr"), node, events)
            .await
            .expect("trusted");
    handles.push(h);
    Listeners {
        restricted,
        onion: oaddr,
        trusted,
        handles,
    }
}

/// A restricted bind (TLS, key `key`) and an onion listener (key `onion`) of `node` with
/// [`TestEvents`].
async fn serve_both(
    node: Arc<Mutex<Node>>,
    key: &NodeKey,
    onion: &NodeKey,
) -> (SocketAddr, SocketAddr, Vec<jsonrpsee::server::ServerHandle>) {
    let events: Arc<dyn kd_node::rpc::RpcEvents> = Arc::new(TestEvents { peer_height: None });
    let (a, h1) = kd_node::rpc::serve_with_options(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&node),
        Arc::clone(&events),
        kd_node::rpc::RpcOptions {
            extra_hosts: &[],
            public: Some(kd_node::rpc::http::PublicLimits::default()),
            tor_circuits: false,
            tls: Some(key.server_config().expect("tls")),
        },
    )
    .await
    .expect("serve");
    let (o, h2) = kd_node::rpc::serve_onion(
        "127.0.0.1:0".parse().expect("addr"),
        node,
        events,
        &[],
        onion.server_config().expect("tls"),
    )
    .await
    .expect("onion");
    (a, o, vec![h1, h2])
}

/// [`call`] over Tor circuit `c` of the onion listener, TLS pinning `fp`.
async fn onion_call(addr: SocketAddr, c: u32, fp: Fingerprint, req: String) -> String {
    match tls_connect(onion_conn(addr, c).await, fp).await {
        Ok(t) => exchange(t, req).await,
        Err(_) => String::new(),
    }
}

/// D176 (node audit 2026-11-15, H1, M3; owner decision: a restricted RPC port as monerod's
/// `--rpc-restricted-bind-port`): trust follows the listener. The restricted bind and the onion
/// listener serve the wallet subset only — also to a client on the node's own host, over plain
/// HTTP or TLS: no peer statistics, no mining or block submission, no aggregation methods. The
/// trusted bind serves every method, on loopback and (`--confirm-external-bind`) beyond it.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trust_follows_the_listener() {
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let (key, onion) = (
        NodeKey::generate().expect("key"),
        NodeKey::generate().expect("key"),
    );
    let l = serve_all(Arc::clone(&node), &key, &onion).await;
    // A trusted bind beyond loopback, with TLS (here on 127.0.0.1 with a key).
    let (external, he) = kd_node::rpc::serve_with_options(
        "127.0.0.1:0".parse().expect("addr"),
        node,
        Arc::new(TestEvents { peer_height: None }),
        kd_node::rpc::RpcOptions {
            extra_hosts: &[],
            public: None,
            tor_circuits: false,
            tls: Some(key.server_config().expect("tls")),
        },
    )
    .await
    .expect("external");
    let host = format!("127.0.0.1:{}", l.restricted.port());
    let not_found = |r: &str| r.contains("-32601");
    let served = |r: &str| !not_found(r) && r.contains("\"jsonrpc\"");
    let trusted_only = [
        ("get_net_stats", "[]"),
        ("get_block_template", r#"{"miner_pd":"00"}"#),
        ("check_template_header", r#"{"header":"00"}"#),
        (
            "validate_block_template",
            r#"{"header":"00","coinbase":"00","txids":[]}"#,
        ),
        ("submit_block", r#"{"header":"","body":"","witnesses":""}"#),
        ("get_witnesses", r#"{"id":"00"}"#),
        ("submit_epoch_proof", r#"{"object":"00"}"#),
        ("get_epoch_info", r#"{"epoch":0}"#),
        ("get_pending_epoch_proof", r#"{"epoch":0}"#),
        ("get_epoch_manifest", "[0]"),
        ("get_block_statements", r#"{"id":"00"}"#),
    ];
    for (i, (m, p)) in (1u8..).zip(trusted_only) {
        let req = call(&host, m, p);
        let r = tls_from([127, 0, 3, i], l.restricted, key.fingerprint(), req.clone()).await;
        assert!(
            not_found(&r),
            "{m} served by the restricted bind over TLS: {r}"
        );
        // From the node's own host too: the listener decides, not the address.
        let r = raw_from([127, 0, 0, 1], l.restricted, req.clone()).await;
        assert!(
            not_found(&r),
            "{m} served by the restricted bind to 127.0.0.1: {r}"
        );
        let r = onion_call(l.onion, 7, onion.fingerprint(), req.clone()).await;
        assert!(not_found(&r), "{m} served on the onion listener: {r}");
        let r = raw(l.trusted, req.clone()).await;
        assert!(served(&r), "{m} not served by the trusted bind: {r}");
        let r = tls_from([127, 0, 4, i], external, key.fingerprint(), req.clone()).await;
        assert!(
            served(&r),
            "{m} not served by the external trusted bind: {r}"
        );
    }
    let stats = raw(l.trusted, call(&host, "get_net_stats", "[]")).await;
    assert!(stats.contains("198.51.100.1"), "{stats}");
    for (m, p) in [
        ("get_info", "[]"),
        ("get_fee_info", "[]"),
        ("get_f_min", r#"{"height":0}"#),
        ("get_blocks", r#"{"from":0,"count":1}"#),
        ("get_mempool", "[]"),
        ("get_public_nodes", "[]"),
    ] {
        let req = call(&host, m, p);
        let r = tls_from([127, 0, 0, 2], l.restricted, key.fingerprint(), req.clone()).await;
        assert!(r.contains("\"result\"") && !not_found(&r), "{m}: {r}");
        let r = raw_from([127, 0, 0, 1], l.restricted, req.clone()).await;
        assert!(
            r.contains("\"result\""),
            "{m} over plain HTTP from the host: {r}"
        );
        let r = onion_call(l.onion, 8, onion.fingerprint(), req).await;
        assert!(r.contains("\"result\""), "{m} on the onion listener: {r}");
    }
    // L8: plain HTTP from the node's host to a trusted bind beyond loopback needs a loopback
    // `Host` (DNS rebinding of a browser on the node's host).
    let r = raw(external, call("evil.example:1", "get_info", "[]")).await;
    assert!(!r.contains("\"height\""), "{r}");
    let r = raw(external, call(&host, "get_info", "[]")).await;
    assert!(r.contains("\"height\""), "{r}");
    for h in l.handles {
        h.stop().ok();
    }
    he.stop().ok();
}

/// D176 (M2), D177: each restricted listener asks the networking service for the endpoints of
/// its own network zone only (the restricted bind clearnet, the onion listener Tor); the
/// trusted bind gets both zones.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_nodes_are_served_per_zone() {
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let (key, onion) = (
        NodeKey::generate().expect("key"),
        NodeKey::generate().expect("key"),
    );
    let l = serve_all(node, &key, &onion).await;
    let host = format!("127.0.0.1:{}", l.restricted.port());
    for params in ["[]", "[5]", r#"{"limit":5}"#, r#"[{"limit":5}]"#, "[null]"] {
        let req = call(&host, "get_public_nodes", params);
        let clear = tls_from([127, 0, 0, 2], l.restricted, key.fingerprint(), req.clone()).await;
        assert!(
            clear.contains(IP_NODE) && !clear.contains(".onion"),
            "{params}: {clear}"
        );
        let tor = onion_call(l.onion, 9, onion.fingerprint(), req.clone()).await;
        assert!(
            tor.contains(ONION_NODE) && !tor.contains(IP_NODE),
            "{params}: {tor}"
        );
        let all = raw(l.trusted, req).await;
        assert!(
            all.contains(IP_NODE) && all.contains(ONION_NODE),
            "{params}: {all}"
        );
    }
    let bad = raw(l.trusted, call(&host, "get_public_nodes", r#"["five"]"#)).await;
    assert!(bad.contains("\"error\""), "{bad}");
    for h in l.handles {
        h.stop().ok();
    }
}

/// Node audit 2026-11-15, C1: a body for a method with the small limit is refused as soon as it
/// passes it (a `Content-Length` over it before the body is read), and a body within the limit
/// whose JSON holds too many values — e.g. a huge array as the request `id`, which jsonrpsee
/// buffers 32 bytes per value in an untagged enum — is refused before it is parsed, even for a
/// method that carries a transaction; batches are bounded by bytes and calls.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_bodies_are_bounded_before_parsing() {
    let (addr, handle, fp) = serve_public_key(kd_node::rpc::http::PublicLimits::default()).await;
    let host = format!("127.0.0.1:{}", addr.port());
    let small = kd_node::rpc::guard::SMALL_BODY as usize;
    // A declared body over the small limit for `get_info`: 413 before any body byte.
    let head = format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"get_info\",\"params\":[",
        4 * small
    );
    let t = tls_connect(connect_from([127, 0, 0, 2], addr).await, fp)
        .await
        .expect("tls");
    let r = exchange(t, head.clone()).await;
    assert_eq!(status(&r), "413", "{r}");
    // The same without a Content-Length (chunked): refused once the body passes the limit.
    let mut chunked = format!(
        "POST / HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    let mut body = String::from(r#"{"jsonrpc":"2.0","id":1,"method":"get_info","params":["#);
    body.push_str(&"0,".repeat(small));
    body.push_str("0]}");
    chunked.push_str(&format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len()));
    let r = tls_from([127, 0, 0, 3], addr, fp, chunked).await;
    assert_eq!(status(&r), "413", "{r}");
    // Within the transaction's limit, but too many JSON values in the `id`: refused unparsed.
    let mut body = String::from(r#"{"jsonrpc":"2.0","method":"send_raw_transaction","id":["#);
    body.push_str(&"0,".repeat(100_000));
    body.push_str(r#"0],"params":{"tx":"","witness":""}}"#);
    let r = tls_from([127, 0, 0, 4], addr, fp, with_body(&host, &body)).await;
    assert_eq!(status(&r), "400", "{r}");
    assert!(r.contains("too many JSON values"), "{r}");
    // The audit's case: an untagged parameter (`get_epoch_manifest`) of a huge array: refused
    // by the bounds before any routing (trusted listeners have the same bounds).
    let mut body =
        String::from(r#"{"jsonrpc":"2.0","id":1,"method":"get_epoch_manifest","params":[["#);
    body.push_str(&"0,".repeat(20_000));
    body.push_str("0]]}");
    let r = raw_from([127, 0, 0, 1], addr, with_body(&host, &body)).await;
    assert_eq!(status(&r), "400", "{r}");
    // Batches: 16 calls are served, 17 are refused before parsing, and a batch has the small
    // byte limit whatever its methods.
    let one = r#"{"jsonrpc":"2.0","id":1,"method":"get_info","params":[]}"#;
    let batch = |n: usize| format!("[{}]", vec![one; n].join(","));
    let r = tls_from([127, 0, 0, 5], addr, fp, with_body(&host, &batch(16))).await;
    assert_eq!(r.matches("\"height\"").count(), 16, "{r}");
    let r = tls_from([127, 0, 0, 6], addr, fp, with_body(&host, &batch(17))).await;
    assert!(
        r.contains("too many calls") && !r.contains("\"height\""),
        "{r}"
    );
    let mut big = String::from(
        r#"[{"jsonrpc":"2.0","id":1,"method":"send_raw_transaction","params":{"tx":""#,
    );
    big.push_str(&"00".repeat(small));
    big.push_str(r#"","witness":""}}]"#);
    let r = tls_from([127, 0, 0, 7], addr, fp, with_body(&host, &big)).await;
    assert_eq!(status(&r), "413", "{r}");
    handle.stop().ok();
}

/// Node audit 2026-11-15, M1: jsonrpsee took one of its 16 in-progress slots before reading a
/// request body, so 16 public clients sending bodies at the minimum rate held every slot (a
/// few clients' worth with 4 requests each) and everyone else got HTTP 429. Bodies are now read
/// before a slot is taken: with more stalled bodies than slots, from as many clients, another
/// client is served at once.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_bodies_do_not_hold_the_in_progress_slots() {
    let (addr, handle, fp) = serve_public_key(kd_node::rpc::http::PublicLimits::default()).await;
    let host = format!("127.0.0.1:{}", addr.port());
    let mut stalled = Vec::new();
    let n = u8::try_from(kd_node::rpc::MAX_RPC_CONNECTIONS + 4).expect("u8");
    for i in 0..n {
        let mut t = tls_connect(connect_from([127, 0, 1, i + 1], addr).await, fp)
            .await
            .expect("tls");
        t.write_all(stalled_head(&host).as_bytes())
            .await
            .expect("write");
        t.flush().await.expect("flush");
        stalled.push(t);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let ok = tls_from([127, 0, 2, 1], addr, fp, post(&host, "")).await;
    assert_eq!(status(&ok), "200", "slots held by slow bodies: {ok}");
    drop(stalled);
    handle.stop().ok();
}

/// D158 (a), owner decision 2026-11-15 (D176): the PROXY header, the first byte, the TLS
/// handshake and the head of the first request share one deadline from the accept. Before,
/// the request head had its own deadline after the handshake (up to twice as long in all).
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_first_request_is_due_within_the_connection_deadline() {
    let limits = kd_node::rpc::http::PublicLimits {
        header_timeout: Duration::from_secs(2),
        ..kd_node::rpc::http::PublicLimits::default()
    };
    let (addr, handle, fp) = serve_public_key(limits).await;
    let start = std::time::Instant::now();
    let s = connect_from([127, 0, 0, 2], addr).await;
    // The handshake late in the deadline, then nothing.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let mut t = tls_connect(s, fp)
        .await
        .expect("handshake within the deadline");
    let mut out = Vec::new();
    let r = tokio::time::timeout(Duration::from_secs(8), t.read_to_end(&mut out)).await;
    assert!(r.is_ok(), "not closed");
    let took = start.elapsed();
    assert!(
        took < Duration::from_millis(2900),
        "closed {took:?} after the accept, not at the 2 s deadline"
    );
    handle.stop().ok();
}

/// A transaction of `node`'s next block spending `nfs`, `tweak` making another transaction
/// with the same nullifiers; its proof invalid unless `valid`.
fn tx_of(node: &Mutex<Node>, nfs: [u8; 2], tweak: u8, valid: bool) -> (Tx, Witness) {
    let n = node.lock().expect("lock");
    let h = n.state().tip().height;
    let (mut tx, _) = make_tx(h + 1, u8::try_from(h % 256).expect("u8"), nfs, |t| {
        n.state().tx_statement(h + 1, t).expect("statement").0
    });
    tx.outputs[1].tag = [tweak; 8];
    let s = n.state().tx_statement(h + 1, &tx).expect("statement").0;
    let mut w = Witness {
        proofs: vec![kd_core::types::Proof {
            system_id: kd_consensus::state::TX_SYSTEM_ID,
            bytes: Mock.statement_hash(&s).to_vec(),
        }],
    };
    if !valid {
        w.proofs[0].bytes[0] ^= 1;
    }
    (tx, w)
}

fn tx_call(host: &str, tx: &Tx, w: &Witness) -> String {
    call(
        host,
        "send_raw_transaction",
        &format!(
            r#"{{"tx":"{}","witness":"{}"}}"#,
            hex::encode(tx.encode()),
            hex::encode(w.encode())
        ),
    )
}

/// The JSON-RPC answer in an HTTP response (`result` or `error`, without the id).
fn answer(resp: &str) -> serde_json::Value {
    let body = resp.split("\r\n\r\n").nth(1).unwrap_or("");
    let v: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    v.get("result")
        .cloned()
        .or_else(|| v.get("error").and_then(|e| e.get("message")).cloned())
        .unwrap_or_default()
}

/// Public fee estimates depend on the public mempool, not on private stem pressure (D225).
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_fee_estimates_do_not_track_private_pool_pressure() {
    use serde_json::json;

    let params = kd_consensus::params::Params {
        full_reward_zone: 400_000,
        ..params()
    };
    let mut core = kd_node::node::NodeCore::open(
        params,
        Mock,
        MockVerifier,
        MockPow,
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("node");
    core.set_clock(|| 4_000_000_000);
    let node = Arc::new(Mutex::new(core));
    let key = NodeKey::generate().expect("node key");
    let onion = NodeKey::generate().expect("onion key");
    let l = serve_all(Arc::clone(&node), &key, &onion).await;
    let host = format!("127.0.0.1:{}", l.restricted.port());
    let query = async |method| {
        let request = call(&host, method, "[]");
        let restricted = tls_from(
            [127, 0, 0, 2],
            l.restricted,
            key.fingerprint(),
            request.clone(),
        )
        .await;
        let tor = onion_call(l.onion, 13, onion.fingerprint(), request.clone()).await;
        let trusted = raw(l.trusted, request).await;
        assert_eq!(status(&restricted), "200");
        assert_eq!(status(&tor), "200");
        assert_eq!(status(&trusted), "200");
        (answer(&restricted), answer(&tor), answer(&trusted))
    };
    let before_info = query("get_info").await;
    let before_fee = query("get_fee_info").await;
    for (restricted, tor, trusted) in [&before_info, &before_fee] {
        for view in [restricted, tor, trusted] {
            assert_eq!(view["min_accept_tier"], json!(0));
        }
    }

    for i in 1..64u8 {
        if kd_node::rpc::min_accept_tier(&*node.lock().expect("lock")) == Some(1) {
            break;
        }
        let (tx, witness) = tx_of(&node, [2 * i, 2 * i + 1], i, true);
        node.lock()
            .expect("lock")
            .submit_stem_tx(tx, witness, 4_000_000_000)
            .expect("private fixture transaction");
    }
    {
        let n = node.lock().expect("lock");
        assert!(n.mempool().is_empty());
        assert_eq!(kd_node::rpc::min_accept_tier(&*n), Some(1));
    }
    for (method, before) in [("get_info", before_info), ("get_fee_info", before_fee)] {
        let after = query(method).await;
        assert_eq!(after.0, before.0, "restricted {method}");
        assert_eq!(after.1, before.1, "onion {method}");
        assert_eq!(after.2["min_accept_tier"], json!(1), "trusted {method}");
    }
    for h in l.handles {
        h.stop().ok();
    }
}

/// Node audit 2026-11-15, H2 (06 §6.3, D176): a stem relay that submits a stem transaction it
/// relays (or a conflicting copy) to public RPC nodes must not learn which of them hold it.
/// Before, a holder answered "already in mempool" or "conflicts" before any proof check. Now a
/// holder answers exactly as a node without it: the txid for a valid transaction (not admitted
/// again), "invalid proof" for an invalid one. A public client's transaction is not kept across
/// restarts (L7), a trusted client's is.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_rpc_does_not_reveal_the_stem_pool() {
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let (key, onion) = (
        NodeKey::generate().expect("key"),
        NodeKey::generate().expect("key"),
    );
    let fp = key.fingerprint();
    let l = serve_all(Arc::clone(&node), &key, &onion).await;
    let addr = l.restricted;
    let host = format!("127.0.0.1:{}", addr.port());
    let txid = |t: &Tx| serde_json::json!({"txid": hex::encode(kd_core::ids::txid(t))});
    // A wallet on the trusted RPC submits T: it enters the stem pool.
    let (t, w) = tx_of(&node, [40, 41], 1, true);
    let r = raw(l.trusted, tx_call(&host, &t, &w)).await;
    assert_eq!(answer(&r), txid(&t), "{r}");
    {
        let n = node.lock().expect("lock");
        assert!(n.stem_pool().get(&kd_core::ids::txid(&t)).is_some());
        assert!(n.mempool().is_empty());
    }
    // A public client submits the same T: the answer of an unknown transaction.
    let r = tls_from([127, 0, 0, 2], addr, fp, tx_call(&host, &t, &w)).await;
    assert_eq!(answer(&r), txid(&t), "the stem pool's T was revealed: {r}");
    // A conflicting T' (same nullifiers) with a valid proof: answered as accepted, not admitted.
    let (t2, w2) = tx_of(&node, [40, 41], 2, true);
    let r = tls_from([127, 0, 0, 3], addr, fp, tx_call(&host, &t2, &w2)).await;
    assert_eq!(
        answer(&r),
        txid(&t2),
        "a conflict with the stem pool was revealed: {r}"
    );
    // A conflicting T'' with an invalid proof: the answer of an unknown invalid transaction.
    let (t3, w3) = tx_of(&node, [40, 41], 3, false);
    let r = tls_from([127, 0, 0, 4], addr, fp, tx_call(&host, &t3, &w3)).await;
    let (u, uw) = tx_of(&node, [50, 51], 4, false);
    let unknown = tls_from([127, 0, 0, 5], addr, fp, tx_call(&host, &u, &uw)).await;
    assert_eq!(answer(&r), answer(&unknown), "{r} / {unknown}");
    {
        let n = node.lock().expect("lock");
        let sp = n.stem_pool();
        assert!(
            sp.get(&kd_core::ids::txid(&t)).is_some(),
            "the stem pool keeps T"
        );
        assert!(sp.get(&kd_core::ids::txid(&t2)).is_none());
        assert_eq!(sp.len(), 1);
    }
    // L7: a public client's valid transaction is admitted but not kept as the node's own.
    let (p, pw) = tx_of(&node, [60, 61], 5, true);
    let r = tls_from([127, 0, 0, 6], addr, fp, tx_call(&host, &p, &pw)).await;
    assert_eq!(answer(&r), txid(&p), "{r}");
    let kept: Vec<_> = node
        .lock()
        .expect("lock")
        .kept_own_txs()
        .expect("kept")
        .into_iter()
        .map(|(tx, _)| kd_core::ids::txid(&tx))
        .collect();
    assert_eq!(kept, vec![kd_core::ids::txid(&t)]);
    for h in l.handles {
        h.stop().ok();
    }
}

/// D176: `get_info` reports `target_height` and `synchronized` as monerod does (krado-lite
/// mines only on a synchronized node).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_info_reports_the_sync_target() {
    let info = |peer_height| async move {
        let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
        let m = kd_node::rpc::module_with_events(node, Arc::new(TestEvents { peer_height }))
            .expect("module");
        m.call::<_, serde_json::Value>("get_info", jsonrpsee::rpc_params![])
            .await
            .expect("get_info")
    };
    // A ready peer at height 100: the target, not synchronized.
    let v = info(Some(Some(100))).await;
    assert_eq!(
        (v["target_height"].as_u64(), v["synchronized"].as_bool()),
        (Some(100), Some(false))
    );
    // At the peers' height: synchronized.
    let v = info(Some(Some(0))).await;
    assert_eq!(
        (v["target_height"].as_u64(), v["synchronized"].as_bool()),
        (Some(0), Some(true))
    );
    // Networking without a ready peer: not synchronized.
    let v = info(Some(None)).await;
    assert_eq!(v["synchronized"].as_bool(), Some(false));
    // No networking (offline, as monerod's `--offline`): its own chain.
    let v = info(None).await;
    assert_eq!(
        (v["target_height"].as_u64(), v["synchronized"].as_bool()),
        (Some(0), Some(true))
    );
    assert!(!kd_node::rpc::synchronized(5, 6, None, false));
    assert!(!kd_node::rpc::synchronized(6, 6, Some(Some(6)), true));
}

/// D176 as amended 2026-11-16 (Monero semantics): the peers' best height counts ready peers of
/// either direction, so a node whose ready peers are all inbound learns the network's height
/// and can be synchronized (before, only ready outbound peers counted and such a node reported
/// `synchronized: false` forever). Peers whose handshake is not complete never count.
#[test]
fn a_ready_inbound_peer_counts_for_the_sync_target() {
    use kd_node::net::PeerInfo;
    use kd_p2p::{ConnKind, Direction};
    let peer = |direction, ready, best_height| PeerInfo {
        id: 1,
        direction,
        kind: ConnKind::Clearnet,
        remote: "203.0.113.7:38480".into(),
        ready,
        best_height,
        ban_score: 0,
    };
    let inbound = [peer(Direction::Inbound, true, 42)];
    assert_eq!(kd_node::rpc::best_ready_peer_height(&inbound), Some(42));
    assert!(kd_node::rpc::synchronized(
        42,
        42,
        Some(kd_node::rpc::best_ready_peer_height(&inbound)),
        false
    ));
    let mixed = [
        peer(Direction::Outbound, true, 40),
        peer(Direction::Inbound, true, 50),
        peer(Direction::Inbound, false, 90),
    ];
    assert_eq!(kd_node::rpc::best_ready_peer_height(&mixed), Some(50));
    assert_eq!(
        kd_node::rpc::best_ready_peer_height(&[peer(Direction::Inbound, false, 7)]),
        None
    );
    assert_eq!(kd_node::rpc::best_ready_peer_height(&[]), None);
}

/// Node audit 2026-11-15, L5: the loopback bind speaks HTTP/1.1 only (jsonrpsee's own accept
/// loop also served HTTP/2 with prior knowledge).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_loopback_bind_speaks_http1_only() {
    let node = Arc::new(Mutex::new(node_with(Store::in_memory().expect("store"))));
    let (addr, handle) = kd_node::rpc::serve("127.0.0.1:0".parse().expect("addr"), node)
        .await
        .expect("serve");
    let mut s = TcpStream::connect(addr).await.expect("connect");
    s.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .expect("write");
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
    // An HTTP/2 server answers with a SETTINGS frame (type 4 in byte 3).
    assert!(
        out.is_empty() || out.starts_with(b"HTTP/1.1"),
        "not HTTP/1.1: {out:?}"
    );
    handle.stop().ok();
}
