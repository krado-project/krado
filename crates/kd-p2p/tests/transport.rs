//! Transport, handshake and SOCKS5 tests over real localhost sockets.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use kd_p2p::framing::{Framed, FramingConfig};
use kd_p2p::handshake::{ConnKind, HandshakeError, HandshakeOptions, Hello, Services, handshake};
use kd_p2p::onion::CircuitId;
use kd_p2p::transport::{
    ALPN_PROTOCOL, AnonymousServerVerifier, Direction, Listener, PeerStream, Remote, Transport,
    TransportConfig, TransportError,
};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{NamedGroup, ProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const NET: [u8; 32] = [0x42; 32];
const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";

fn localhost() -> SocketAddr {
    "127.0.0.1:0".parse().unwrap()
}

fn hello(network_id: [u8; 32], height: u64) -> Hello {
    Hello {
        network_id,
        protocol_version: kd_p2p::handshake::PROTOCOL_VERSION,
        best_height: height,
        services: Services::FULL | Services::SNAPSHOT,
        anon_address: None,
    }
}

async fn bind() -> (Transport, Listener) {
    let t = Transport::new().unwrap();
    let l = t.bind(localhost()).await.unwrap();
    (t, l)
}

/// Unwraps the inner error of a failed inbound handshake.
fn inbound(e: TransportError) -> TransportError {
    match e {
        TransportError::Inbound { source, .. } => *source,
        other => panic!("expected an inbound handshake error, got {other:?}"),
    }
}

/// A provider like ours but with the given key-exchange groups.
fn provider_with(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>) -> CryptoProvider {
    let mut p = aws_lc_rs::default_provider();
    p.kx_groups = groups;
    p
}

/// A rogue client: TLS 1.3, any server certificate, configurable groups and
/// ALPN.
fn rogue_client(
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    alpn: bool,
) -> TlsConnector {
    let provider = Arc::new(provider_with(groups));
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnonymousServerVerifier::new(&provider)))
        .with_no_client_auth();
    if alpn {
        c.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    }
    TlsConnector::from(Arc::new(c))
}

/// A rogue server: TLS 1.3, configurable groups and ALPN.
fn rogue_server(
    groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    alpn: bool,
) -> TlsAcceptor {
    let ck = rcgen::generate_simple_self_signed(vec!["rogue.invalid".to_owned()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let mut s = rustls::ServerConfig::builder_with_provider(Arc::new(provider_with(groups)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    if alpn {
        s.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    }
    TlsAcceptor::from(Arc::new(s))
}

/// Runs one rogue-server handshake on a fresh port; returns its address.
async fn spawn_rogue_server(acceptor: TlsAcceptor) -> SocketAddr {
    let tcp = TcpListener::bind(localhost()).await.unwrap();
    let addr = tcp.local_addr().unwrap();
    tokio::spawn(async move {
        let (sock, _) = tcp.accept().await.unwrap();
        if let Ok(mut tls) = acceptor.accept(sock).await {
            // Keep the connection open briefly so the client sees our checks,
            // not a reset.
            let mut buf = [0u8; 1];
            let _ = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf)).await;
        }
    });
    addr
}

fn server_name() -> ServerName<'static> {
    ServerName::try_from("peer.krado.invalid").unwrap()
}

#[tokio::test]
async fn pq_handshake_over_localhost() {
    let (_server_t, mut listener) = bind().await;
    let addr = listener.local_addr();
    let client_t = Transport::new().unwrap();

    let (client, server) = tokio::join!(client_t.connect(addr), listener.accept());
    let client = client.unwrap();
    let server = server.unwrap();

    for s in [&client, &server] {
        assert_eq!(
            s.negotiated_key_exchange_group(),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(s.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert_eq!(s.alpn_protocol(), Some(ALPN_PROTOCOL));
        assert_eq!(
            s.negotiated().key_exchange_group,
            NamedGroup::X25519MLKEM768
        );
    }
    assert_eq!(client.direction(), Direction::Outbound);
    assert_eq!(server.direction(), Direction::Inbound);
    assert_eq!(client.remote(), &Remote::Direct(addr));

    // Hello exchange followed by application frames.
    let mut c = Framed::new(client, FramingConfig::default());
    let mut s = Framed::new(server, FramingConfig::default());
    let mut c_hello = hello(NET, 10);
    c_hello.anon_address = Some(kd_p2p::AnonAddress::new(ONION).unwrap());
    let s_hello = hello(NET, 20);
    let opts = HandshakeOptions::default();
    let (co, so) = tokio::join!(
        handshake(&mut c, &c_hello, ConnKind::Clearnet, &opts),
        handshake(&mut s, &s_hello, ConnKind::Clearnet, &opts)
    );
    let (co, so) = (co.unwrap(), so.unwrap());
    assert_eq!(co.peer, s_hello);
    // The onion address is not sent over clearnet.
    let mut c_seen = c_hello.clone();
    c_seen.anon_address = None;
    assert_eq!(so.peer, c_seen);
    assert_eq!(co.negotiated_version, kd_p2p::handshake::PROTOCOL_VERSION);

    c.write_frame(b"ping").await.unwrap();
    assert_eq!(s.read_frame().await.unwrap(), b"ping");
    s.write_frame(b"pong").await.unwrap();
    assert_eq!(c.read_frame().await.unwrap(), b"pong");

    // Split halves work concurrently.
    let (mut cr, mut cw) = c.split();
    let (mut sr, mut sw) = s.split();
    let echo = tokio::spawn(async move {
        for _ in 0..10 {
            let f = sr.read_frame().await.unwrap();
            sw.write_frame(&f).await.unwrap();
        }
    });
    for i in 0..10u8 {
        cw.write_frame(&[i; 1000]).await.unwrap();
        assert_eq!(cr.read_frame().await.unwrap(), vec![i; 1000]);
    }
    echo.await.unwrap();
}

#[tokio::test]
async fn classical_only_client_is_refused() {
    let (_t, mut listener) = bind().await;
    let addr = listener.local_addr();
    let connector = rogue_client(vec![kx_group::X25519], true);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let client = connector.connect(server_name(), tcp).await;
    assert!(client.is_err(), "classical-only client was accepted");

    let err = inbound(listener.accept().await.unwrap_err());
    assert!(
        matches!(
            err,
            TransportError::Tls(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoKxGroupsInCommon
            ))
        ),
        "unexpected server error {err:?}"
    );
}

/// D163: only the 256-bit TLS 1.3 suites are accepted; a client offering only
/// `TLS13_AES_128_GCM_SHA256` (with the PQ group) has no suite in common with us.
#[tokio::test]
async fn aes_128_only_client_is_refused() {
    let (_t, mut listener) = bind().await;
    let addr = listener.local_addr();
    let mut p = provider_with(vec![kx_group::X25519MLKEM768]);
    p.cipher_suites
        .retain(|s| s.suite() == rustls::CipherSuite::TLS13_AES_128_GCM_SHA256);
    assert_eq!(p.cipher_suites.len(), 1);
    let provider = Arc::new(p);
    let mut c = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnonymousServerVerifier::new(&provider)))
        .with_no_client_auth();
    c.alpn_protocols = vec![ALPN_PROTOCOL.to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let client = TlsConnector::from(Arc::new(c))
        .connect(server_name(), tcp)
        .await;
    assert!(client.is_err(), "an AES-128-only client was accepted");
    let err = inbound(listener.accept().await.unwrap_err());
    assert!(
        matches!(
            err,
            TransportError::Tls(rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::NoCipherSuitesInCommon
            ))
        ),
        "unexpected server error {err:?}"
    );
}

#[tokio::test]
async fn classical_only_secp256r1_client_is_refused() {
    let (_t, mut listener) = bind().await;
    let addr = listener.local_addr();
    let connector = rogue_client(vec![kx_group::SECP256R1, kx_group::SECP384R1], true);
    let tcp = TcpStream::connect(addr).await.unwrap();
    assert!(connector.connect(server_name(), tcp).await.is_err());
    assert!(matches!(
        inbound(listener.accept().await.unwrap_err()),
        TransportError::Tls(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::NoKxGroupsInCommon
        ))
    ));
}

#[tokio::test]
async fn client_preferring_classical_still_gets_pq() {
    // A client that prefers X25519 but also supports the hybrid group ends up
    // on X25519MLKEM768: the server supports nothing else.
    let (_t, mut listener) = bind().await;
    let addr = listener.local_addr();
    let connector = rogue_client(vec![kx_group::X25519, kx_group::X25519MLKEM768], true);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (client, server) = tokio::join!(connector.connect(server_name(), tcp), listener.accept());
    let client = client.unwrap();
    let server = server.unwrap();
    assert_eq!(
        client
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|g| g.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(
        server.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
}

#[tokio::test]
async fn classical_only_server_is_refused_by_client() {
    let addr = spawn_rogue_server(rogue_server(vec![kx_group::X25519], true)).await;
    let err = Transport::new().unwrap().connect(addr).await.unwrap_err();
    assert!(matches!(err, TransportError::Tls(_)), "got {err:?}");
}

#[tokio::test]
async fn client_without_alpn_is_refused() {
    let (_t, mut listener) = bind().await;
    let addr = listener.local_addr();
    let connector = rogue_client(vec![kx_group::X25519MLKEM768], false);
    let tcp = TcpStream::connect(addr).await.unwrap();
    let _client = connector.connect(server_name(), tcp).await;
    assert!(matches!(
        inbound(listener.accept().await.unwrap_err()),
        TransportError::WrongAlpn
    ));
}

#[tokio::test]
async fn server_without_alpn_is_refused_by_client() {
    let addr = spawn_rogue_server(rogue_server(vec![kx_group::X25519MLKEM768], false)).await;
    let err = Transport::new().unwrap().connect(addr).await.unwrap_err();
    assert!(matches!(err, TransportError::WrongAlpn), "got {err:?}");
}

#[tokio::test]
async fn garbage_and_stalled_inbound_connections_do_not_break_listener() {
    let t = Transport::with_config(TransportConfig {
        tls_handshake_timeout: Duration::from_millis(300),
        ..TransportConfig::default()
    })
    .unwrap();
    let mut listener = t.bind(localhost()).await.unwrap();
    let addr = listener.local_addr();

    // Garbage instead of a ClientHello.
    let mut raw = TcpStream::connect(addr).await.unwrap();
    raw.write_all(&[0xFF; 600]).await.unwrap();
    assert!(matches!(
        inbound(listener.accept().await.unwrap_err()),
        TransportError::Tls(_) | TransportError::Io(_)
    ));

    // A truncated ClientHello record header.
    let mut raw2 = TcpStream::connect(addr).await.unwrap();
    raw2.write_all(&[0x16, 0x03, 0x01, 0x40]).await.unwrap();
    raw2.shutdown().await.unwrap();
    assert!(
        listener
            .accept()
            .await
            .unwrap_err()
            .is_inbound_recoverable()
    );

    // A connection that never speaks hits the handshake timeout.
    let _silent = TcpStream::connect(addr).await.unwrap();
    assert!(matches!(
        inbound(listener.accept().await.unwrap_err()),
        TransportError::HandshakeTimeout
    ));

    // The listener still accepts good peers.
    let client_t = Transport::new().unwrap();
    let (c, s) = tokio::join!(client_t.connect(addr), listener.accept());
    c.unwrap();
    s.unwrap();
    drop((raw, raw2));
}

#[tokio::test]
async fn clearnet_hello_never_carries_anon_address() {
    let (_t, mut listener) = bind().await;
    let addr = listener.local_addr();
    let client_t = Transport::new().unwrap();
    for own in [ONION.to_owned(), format!("{ONION}:18080")] {
        let (c, s) = tokio::join!(client_t.connect(addr), listener.accept());
        let c = c.unwrap();
        let kind = ConnKind::of_remote(c.remote());
        assert_eq!(kind, ConnKind::Clearnet);
        let mut c = Framed::new(c, FramingConfig::default());
        let mut s = Framed::new(s.unwrap(), FramingConfig::default());
        let mut local = hello(NET, 3);
        local.anon_address = Some(kd_p2p::AnonAddress::new(&own).unwrap());
        // The server reads the raw Hello frame: what actually went on the
        // wire.
        let opts = HandshakeOptions::default();
        let (out, raw) = tokio::join!(handshake(&mut c, &local, kind, &opts), async {
            let raw = s.read_frame().await.unwrap();
            // A peer that leaks its own onion address over clearnet.
            let mut leaky = hello(NET, 4);
            leaky.anon_address = Some(kd_p2p::AnonAddress::new(ONION).unwrap());
            s.write_frame(&leaky.encode()).await.unwrap();
            raw
        });
        let out = out.unwrap();
        assert_eq!(out.peer.best_height, 4);
        assert_eq!(out.peer.anon_address, None, "leaked address is dropped");
        assert_eq!(raw.len(), kd_p2p::handshake::HELLO_FIXED_LEN);
        assert_eq!(raw.last(), Some(&0), "address_len must be 0");
        assert!(!raw.windows(own.len()).any(|w| w == own.as_bytes()));
        assert_eq!(Hello::decode(&raw).unwrap().anon_address, None);
    }
}

#[tokio::test]
async fn wrong_network_id_is_rejected() {
    let (_t, mut listener) = bind().await;
    let addr = listener.local_addr();
    let client_t = Transport::new().unwrap();
    let (c, s) = tokio::join!(client_t.connect(addr), listener.accept());
    let mut c = Framed::new(c.unwrap(), FramingConfig::default());
    let mut s = Framed::new(s.unwrap(), FramingConfig::default());
    let mut other = NET;
    other[0] ^= 1;
    let opts = HandshakeOptions::default();
    let (h_other, h_net) = (hello(other, 0), hello(NET, 0));
    let (cr, sr) = tokio::join!(
        handshake(&mut c, &h_other, ConnKind::Clearnet, &opts),
        handshake(&mut s, &h_net, ConnKind::Clearnet, &opts)
    );
    assert!(matches!(cr, Err(HandshakeError::WrongNetwork { peer }) if peer == NET));
    assert!(matches!(sr, Err(HandshakeError::WrongNetwork { peer }) if peer == other));
    // The streams are poisoned after a failed handshake.
    assert!(c.write_frame(b"x").await.is_err());
}

#[tokio::test]
async fn incompatible_version_and_malformed_hello_are_rejected() {
    let (_t, mut listener) = bind().await;
    let addr = listener.local_addr();
    let client_t = Transport::new().unwrap();
    let (c, s) = tokio::join!(client_t.connect(addr), listener.accept());
    let mut c = Framed::new(c.unwrap(), FramingConfig::default());
    let mut s = Framed::new(s.unwrap(), FramingConfig::default());
    let mut old = hello(NET, 0);
    old.protocol_version = 0;
    let opts = HandshakeOptions::default();
    let current = hello(NET, 0);
    let (_cr, sr) = tokio::join!(
        handshake(&mut c, &old, ConnKind::Clearnet, &opts),
        handshake(&mut s, &current, ConnKind::Clearnet, &opts)
    );
    assert!(matches!(
        sr,
        Err(HandshakeError::IncompatibleVersion { peer: 0, min: 1 })
    ));

    // Malformed Hello frame (wrong length) and an oversize Hello frame.
    let (c, s) = tokio::join!(client_t.connect(addr), listener.accept());
    let mut c = Framed::new(c.unwrap(), FramingConfig::default());
    let mut s = Framed::new(s.unwrap(), FramingConfig::default());
    c.write_frame(&[0u8; 40]).await.unwrap();
    assert!(matches!(
        handshake(&mut s, &hello(NET, 0), ConnKind::Clearnet, &opts).await,
        Err(HandshakeError::Decode(_))
    ));
    let (c2, s2) = tokio::join!(client_t.connect(addr), listener.accept());
    let mut c2 = Framed::new(c2.unwrap(), FramingConfig::default());
    let mut s2 = Framed::new(s2.unwrap(), FramingConfig::default());
    c2.write_frame(&[0u8; 4096]).await.unwrap();
    assert!(matches!(
        handshake(&mut s2, &hello(NET, 0), ConnKind::Clearnet, &opts).await,
        Err(HandshakeError::Frame(kd_p2p::FrameError::TooLarge { .. }))
    ));
    drop(c);
}

#[tokio::test]
async fn silent_peer_hits_hello_timeout() {
    let (_t, mut listener) = bind().await;
    let addr = listener.local_addr();
    let client_t = Transport::new().unwrap();
    let (c, s) = tokio::join!(client_t.connect(addr), listener.accept());
    let _c = c.unwrap();
    let mut s = Framed::new(s.unwrap(), FramingConfig::default());
    let opts = HandshakeOptions {
        timeout: Duration::from_millis(200),
        ..HandshakeOptions::default()
    };
    assert!(matches!(
        handshake(&mut s, &hello(NET, 0), ConnKind::Clearnet, &opts).await,
        Err(HandshakeError::Timeout)
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_connections() {
    const N: usize = 32;
    // All clients share 127.0.0.1: lift the per-address limits.
    let t = Transport::with_config(TransportConfig {
        max_pending_per_ip: N,
        max_pending_per_subnet: N,
        ..TransportConfig::default()
    })
    .unwrap();
    let mut listener = t.bind(localhost()).await.unwrap();
    let addr = listener.local_addr();

    let server = tokio::spawn(async move {
        let mut tasks = Vec::new();
        for _ in 0..N {
            let stream = listener.accept().await.unwrap();
            tasks.push(tokio::spawn(async move {
                let mut f = Framed::new(stream, FramingConfig::default());
                let out = handshake(
                    &mut f,
                    &hello(NET, 7),
                    ConnKind::Clearnet,
                    &HandshakeOptions::default(),
                )
                .await
                .unwrap();
                let frame = f.read_frame().await.unwrap();
                f.write_frame(&frame).await.unwrap();
                out.peer.best_height
            }));
        }
        let mut heights = Vec::new();
        for t in tasks {
            heights.push(t.await.unwrap());
        }
        heights.sort_unstable();
        heights
    });

    let client_t = Transport::new().unwrap();
    let mut clients = Vec::new();
    for i in 0..N {
        let t = client_t.clone();
        clients.push(tokio::spawn(async move {
            let stream = t.connect(addr).await.unwrap();
            assert_eq!(
                stream.negotiated_key_exchange_group(),
                Some(NamedGroup::X25519MLKEM768)
            );
            let mut f = Framed::new(stream, FramingConfig::default());
            let height = u64::try_from(i).unwrap();
            let out = handshake(
                &mut f,
                &hello(NET, height),
                ConnKind::Clearnet,
                &HandshakeOptions::default(),
            )
            .await
            .unwrap();
            assert_eq!(out.peer.best_height, 7);
            let payload = vec![u8::try_from(i).unwrap(); 10_000 + i];
            f.write_frame(&payload).await.unwrap();
            assert_eq!(f.read_frame().await.unwrap(), payload);
        }));
    }
    for c in clients {
        c.await.unwrap();
    }
    let heights = server.await.unwrap();
    let expected: Vec<u64> = (0..u64::try_from(N).unwrap()).collect();
    assert_eq!(heights, expected);
}

/// Minimal SOCKS5 server (RFC 1928/1929) for one connection: records the
/// requested target and forwards the stream to `forward_to`.
async fn spawn_socks5(forward_to: SocketAddr) -> (SocketAddr, oneshot::Receiver<Socks5Request>) {
    let tcp = TcpListener::bind(localhost()).await.unwrap();
    let addr = tcp.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = tcp.accept().await.unwrap();
        // Greeting.
        let mut hdr = [0u8; 2];
        s.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 5);
        let mut methods = vec![0u8; usize::from(hdr[1])];
        s.read_exact(&mut methods).await.unwrap();
        let mut creds = None;
        if methods.contains(&2) {
            s.write_all(&[5, 2]).await.unwrap();
            let mut ver_ulen = [0u8; 2];
            s.read_exact(&mut ver_ulen).await.unwrap();
            assert_eq!(ver_ulen[0], 1);
            let mut user = vec![0u8; usize::from(ver_ulen[1])];
            s.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; usize::from(plen[0])];
            s.read_exact(&mut pass).await.unwrap();
            s.write_all(&[1, 0]).await.unwrap();
            creds = Some((
                String::from_utf8(user).unwrap(),
                String::from_utf8(pass).unwrap(),
            ));
        } else {
            assert!(methods.contains(&0));
            s.write_all(&[5, 0]).await.unwrap();
        }
        // CONNECT request.
        let mut req = [0u8; 4];
        s.read_exact(&mut req).await.unwrap();
        assert_eq!(&req[..3], &[5, 1, 0]);
        let atyp = req[3];
        let host = match atyp {
            3 => {
                let mut l = [0u8; 1];
                s.read_exact(&mut l).await.unwrap();
                let mut name = vec![0u8; usize::from(l[0])];
                s.read_exact(&mut name).await.unwrap();
                String::from_utf8(name).unwrap()
            }
            1 => {
                let mut ip = [0u8; 4];
                s.read_exact(&mut ip).await.unwrap();
                std::net::Ipv4Addr::from(ip).to_string()
            }
            other => panic!("unexpected ATYP {other}"),
        };
        let mut port = [0u8; 2];
        s.read_exact(&mut port).await.unwrap();
        let port = u16::from_be_bytes(port);
        tx.send(Socks5Request {
            atyp,
            host,
            port,
            creds,
        })
        .unwrap();
        let mut upstream = TcpStream::connect(forward_to).await.unwrap();
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
    });
    (addr, rx)
}

#[derive(Debug)]
struct Socks5Request {
    atyp: u8,
    host: String,
    port: u16,
    creds: Option<(String, String)>,
}

#[tokio::test]
async fn socks5_onion_target_uses_remote_dns() {
    let (_t, mut listener) = bind().await;
    let (proxy, req) = spawn_socks5(listener.local_addr()).await;
    let client_t = Transport::new().unwrap();
    let (c, s) = tokio::join!(
        client_t.connect_via_socks5(proxy, (ONION, 18080)),
        listener.accept()
    );
    let c = c.unwrap();
    let s = s.unwrap();
    let req = req.await.unwrap();
    assert_eq!(req.atyp, 3, "onion name must be sent as DOMAINNAME");
    assert_eq!(req.host, ONION);
    assert_eq!(req.port, 18080);
    assert!(req.creds.is_none());
    assert_eq!(
        c.remote(),
        &Remote::Socks5 {
            proxy,
            host: ONION.to_owned(),
            port: 18080
        }
    );
    assert_eq!(
        c.negotiated_key_exchange_group(),
        Some(NamedGroup::X25519MLKEM768)
    );

    // TLS + Hello work end to end through the proxy.
    let mut c = Framed::new(c, FramingConfig::default());
    let mut s = Framed::new(s, FramingConfig::default());
    let opts = HandshakeOptions::default();
    // Over Tor (client through the proxy, server as an onion service) the
    // onion address is carried.
    let (mut h1, h2) = (hello(NET, 1), hello(NET, 2));
    h1.anon_address = Some(kd_p2p::AnonAddress::new(ONION).unwrap());
    let kind = ConnKind::of_remote(c.get_ref().remote());
    assert_eq!(kind, ConnKind::Tor);
    let (co, so) = tokio::join!(
        handshake(&mut c, &h1, kind, &opts),
        handshake(&mut s, &h2, ConnKind::Tor, &opts)
    );
    assert_eq!(co.unwrap().peer.best_height, 2);
    let so = so.unwrap();
    assert_eq!(so.peer.best_height, 1);
    assert_eq!(so.peer.anon_address, h1.anon_address);
}

#[tokio::test]
async fn socks5_with_auth_for_stream_isolation() {
    let (_t, mut listener) = bind().await;
    let (proxy, req) = spawn_socks5(listener.local_addr()).await;
    let client_t = Transport::new().unwrap();
    let (c, s) = tokio::join!(
        client_t.connect_via_socks5_with_auth(proxy, ("127.0.0.1", 9), "circuit-1", "x"),
        listener.accept()
    );
    c.unwrap();
    s.unwrap();
    let req = req.await.unwrap();
    assert_eq!(req.atyp, 1, "IP literal is sent as an address");
    assert_eq!(req.host, "127.0.0.1");
    assert_eq!(req.creds, Some(("circuit-1".to_owned(), "x".to_owned())));
}

#[tokio::test]
async fn socks5_invalid_targets() {
    let t = Transport::new().unwrap();
    let proxy: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let long = "a".repeat(256);
    for host in ["", long.as_str(), "bad host.onion", "caf\u{e9}.onion"] {
        assert!(matches!(
            t.connect_via_socks5(proxy, (host, 1)).await,
            Err(TransportError::InvalidTarget(_))
        ));
    }
}

/// A raw TCP connection from `src` (any port) that never sends anything.
/// `None` if `src` cannot be bound (e.g. 127.0.0.2 outside Linux).
async fn silent_from(src: &str, addr: SocketAddr) -> Option<TcpStream> {
    let src: std::net::IpAddr = src.parse().unwrap();
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.bind(SocketAddr::new(src, 0)).ok()?;
    sock.connect(addr).await.ok()
}

/// Whether the server closed `s` within `wait` (EOF or reset).
async fn closed_by_server(s: &mut TcpStream, wait: Duration) -> bool {
    let mut buf = [0u8; 64];
    matches!(
        tokio::time::timeout(wait, s.read(&mut buf)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[tokio::test]
async fn silent_flood_from_one_ip_does_not_block_another_ip() {
    let (_t, mut listener) = bind().await;
    let addr = listener.local_addr();
    let mut flood = Vec::new();
    for _ in 0..100 {
        match silent_from("127.0.0.2", addr).await {
            Some(s) => flood.push(s),
            None => {
                eprintln!("skipped: cannot bind 127.0.0.2");
                return;
            }
        }
    }
    // An honest peer on 127.0.0.1 completes its handshake right away
    // (long before the 5 s ClientHello deadline of the flood).
    let client_t = Transport::new().unwrap();
    let (c, s) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(client_t.connect(addr), listener.accept())
    })
    .await
    .expect("honest peer blocked by the flood");
    c.unwrap();
    s.unwrap();
    // Only the first 4 flood connections are kept pending; the rest were
    // closed immediately.
    let mut open = 0;
    for s in &mut flood {
        if !closed_by_server(s, Duration::from_millis(20)).await {
            open += 1;
        }
    }
    assert_eq!(open, TransportConfig::default().max_pending_per_ip);
}

#[tokio::test]
async fn pending_handshakes_are_limited_per_ip_and_per_subnet() {
    let t = Transport::with_config(TransportConfig {
        max_pending_per_ip: 2,
        max_pending_per_subnet: 3,
        ..TransportConfig::default()
    })
    .unwrap();
    let listener = t.bind(localhost()).await.unwrap();
    let addr = listener.local_addr();
    let Some(mut a1) = silent_from("127.0.0.2", addr).await else {
        eprintln!("skipped: cannot bind 127.0.0.2");
        return;
    };
    let mut a2 = silent_from("127.0.0.2", addr).await.unwrap();
    let mut a3 = silent_from("127.0.0.2", addr).await.unwrap(); // over per-IP
    let mut b1 = silent_from("127.0.0.3", addr).await.unwrap(); // 3rd in /24
    let mut b2 = silent_from("127.0.0.4", addr).await.unwrap(); // over per-/24
    let mut c1 = silent_from("127.0.1.1", addr).await.unwrap(); // other /24
    let wait = Duration::from_millis(300);
    assert!(closed_by_server(&mut a3, wait).await, "per-IP limit");
    assert!(closed_by_server(&mut b2, wait).await, "per-subnet limit");
    for s in [&mut a1, &mut a2, &mut b1, &mut c1] {
        assert!(!closed_by_server(s, Duration::from_millis(50)).await);
    }
    drop(listener);
}

#[tokio::test]
async fn full_listener_evicts_a_random_pending_handshake() {
    let t = Transport::with_config(TransportConfig {
        max_pending_inbound_handshakes: 4,
        max_pending_per_ip: 100,
        max_pending_per_subnet: 100,
        ..TransportConfig::default()
    })
    .unwrap();
    let mut listener = t.bind(localhost()).await.unwrap();
    let addr = listener.local_addr();
    let mut silent = Vec::new();
    for _ in 0..3 {
        silent.push(TcpStream::connect(addr).await.unwrap());
    }
    // Each round fills the listener with silent handshakes; the new peer
    // still gets in, by evicting exactly one of them.
    let client_t = Transport::new().unwrap();
    for round in 1..=3 {
        silent.push(TcpStream::connect(addr).await.unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
        let (c, s) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(client_t.connect(addr), listener.accept())
        })
        .await
        .expect("new peer refused while the listener was full");
        c.unwrap();
        s.unwrap();
        let mut closed = 0;
        for s in &mut silent {
            if closed_by_server(s, Duration::from_millis(20)).await {
                closed += 1;
            }
        }
        assert_eq!(closed, round, "round {round}");
    }
}

#[tokio::test]
async fn client_hello_has_its_own_short_deadline() {
    let t = Transport::with_config(TransportConfig {
        client_hello_timeout: Duration::from_millis(200),
        tls_handshake_timeout: Duration::from_secs(30),
        ..TransportConfig::default()
    })
    .unwrap();
    let mut listener = t.bind(localhost()).await.unwrap();
    let addr = listener.local_addr();

    // Silent, and trickling a partial ClientHello record: both are dropped
    // after the ClientHello deadline, not the 30 s handshake timeout.
    let _silent = TcpStream::connect(addr).await.unwrap();
    let mut trickle = TcpStream::connect(addr).await.unwrap();
    trickle
        .write_all(&[0x16, 0x03, 0x01, 0x02, 0x00])
        .await
        .unwrap();
    for _ in 0..2 {
        let err = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("ClientHello deadline not enforced")
            .unwrap_err();
        assert!(
            matches!(inbound(err), TransportError::ClientHelloTimeout),
            "expected ClientHelloTimeout"
        );
    }
    // A real peer is unaffected.
    let client_t = Transport::new().unwrap();
    let (c, s) = tokio::join!(client_t.connect(addr), listener.accept());
    c.unwrap();
    s.unwrap();
}

#[tokio::test]
async fn listener_drop_closes_port() {
    let (t, listener) = bind().await;
    let addr = listener.local_addr();
    drop(listener);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(t.connect(addr).await.is_err());
}

/// A hand-built TLS 1.2-only ClientHello (no `supported_versions`, classical
/// X25519, ECDHE-RSA-AES128-GCM-SHA256).
fn tls12_client_hello() -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x5A; 32]); // random
    body.push(0); // session id
    body.extend_from_slice(&[0x00, 0x02, 0xC0, 0x2F]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    let ext: [u8; 22] = [
        0x00, 0x0A, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1D, // supported_groups: x25519
        0x00, 0x0D, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03, // signature_algorithms
        0x00, 0x0B, 0x00, 0x02, 0x01, 0x00, // ec_point_formats
    ];
    body.extend_from_slice(&[0x00, 0x16]);
    body.extend_from_slice(&ext);
    let blen = u8::try_from(body.len()).unwrap();
    let mut hs = vec![0x01, 0x00, 0x00, blen];
    hs.extend_from_slice(&body);
    let hlen = u8::try_from(hs.len()).unwrap();
    let mut rec = vec![0x16, 0x03, 0x01, 0x00, hlen];
    rec.extend_from_slice(&hs);
    rec
}

#[tokio::test]
async fn tls12_client_is_refused() {
    let (_t, mut listener) = bind().await;
    let mut raw = TcpStream::connect(listener.local_addr()).await.unwrap();
    raw.write_all(&tls12_client_hello()).await.unwrap();
    let err = inbound(listener.accept().await.unwrap_err());
    assert!(
        matches!(err, TransportError::Tls(rustls::Error::PeerIncompatible(_))),
        "got {err:?}"
    );
    // The server answers with an alert, never a ServerHello.
    let mut reply = [0u8; 1];
    if raw.read_exact(&mut reply).await.is_ok() {
        assert_eq!(reply[0], 0x15, "expected an alert record");
    }
}

/// Tor's PROXY header for circuit `c` (`HiddenServiceExportCircuitID haproxy`).
fn tor_header(c: u32) -> String {
    format!(
        "PROXY TCP6 fc00:dead:beef:4dad::{:x}:{:x} ::1 {} 38470\r\n",
        c >> 16,
        c & 0xffff,
        c & 0xffff
    )
}

/// Plays the local Tor daemon of an onion service with `HiddenServiceExportCircuitID haproxy`:
/// every connection to the returned address is forwarded to `target`, preceded by Tor's PROXY
/// header for circuit `circuit`.
async fn fake_tor(target: SocketAddr, circuit: u32) -> SocketAddr {
    let l = TcpListener::bind(localhost()).await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut up = TcpStream::connect(target).await.ok()?;
                up.write_all(tor_header(circuit).as_bytes()).await.ok()?;
                tokio::io::copy_bidirectional(&mut s, &mut up).await.ok()?;
                Some(())
            });
        }
    });
    addr
}

/// The next connection that completed its handshake (failed inbound handshakes are skipped).
async fn accept_ok(l: &mut Listener) -> PeerStream {
    loop {
        match l.accept().await {
            Ok(s) => return s,
            Err(e) if e.is_inbound_recoverable() => {}
            Err(e) => panic!("listener: {e}"),
        }
    }
}

/// D137: connections of our onion service are `Remote::Onion` (Tor connections); with circuit
/// ids each must start with Tor's PROXY header, whose circuit id it carries.
#[tokio::test]
async fn onion_listener_marks_connections_and_reads_circuit_ids() {
    let t = Transport::new().unwrap();
    let client_t = Transport::new().unwrap();
    let mut plain = t.bind_onion(localhost(), false).await.unwrap();
    let (c, s) = tokio::join!(client_t.connect(plain.local_addr()), plain.accept());
    c.unwrap();
    let s = s.unwrap();
    assert_eq!(s.remote(), &Remote::Onion { circuit: None });
    assert_eq!(ConnKind::of_remote(s.remote()), ConnKind::Tor);
    assert_eq!(s.direction(), Direction::Inbound);

    let mut l = t.bind_onion(localhost(), true).await.unwrap();
    let tor = fake_tor(l.local_addr(), 0x0102_0304).await;
    let (c, s) = tokio::join!(client_t.connect(tor), accept_ok(&mut l));
    c.unwrap();
    assert_eq!(
        s.remote(),
        &Remote::Onion {
            circuit: Some(CircuitId(0x0102_0304))
        }
    );
    // A connection without Tor's header (a TLS ClientHello first) is refused.
    let (c, s) = tokio::join!(client_t.connect(l.local_addr()), l.accept());
    assert!(c.is_err());
    assert!(matches!(
        inbound(s.unwrap_err()),
        TransportError::ProxyHeader(_)
    ));
    // So is a malformed header.
    let mut raw = TcpStream::connect(l.local_addr()).await.unwrap();
    raw.write_all(b"PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n")
        .await
        .unwrap();
    assert!(closed_by_server(&mut raw, Duration::from_secs(3)).await);
}

/// D137: every onion-service connection comes from the Tor daemon's loopback address, so the
/// per-address limit on pending handshakes does not apply to it; with circuit ids it applies
/// per circuit: silent streams of one circuit cannot keep another circuit out.
#[tokio::test]
async fn onion_pending_handshakes_are_limited_per_circuit_not_per_address() {
    let t = Transport::with_config(TransportConfig {
        max_pending_per_ip: 2,
        ..TransportConfig::default()
    })
    .unwrap();
    let plain = t.bind_onion(localhost(), false).await.unwrap();
    let mut silent = Vec::new();
    for _ in 0..6 {
        silent.push(TcpStream::connect(plain.local_addr()).await.unwrap());
    }
    for s in &mut silent {
        assert!(!closed_by_server(s, Duration::from_millis(50)).await);
    }
    drop(plain);

    let mut l = t.bind_onion(localhost(), true).await.unwrap();
    let addr = l.local_addr();
    let mut held = Vec::new();
    for _ in 0..3 {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(tor_header(1).as_bytes()).await.unwrap();
        held.push(s);
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut closed = 0;
    for s in &mut held {
        if closed_by_server(s, Duration::from_millis(100)).await {
            closed += 1;
        }
    }
    assert_eq!(closed, 1, "circuit 1 holds two pending handshakes");
    let tor2 = fake_tor(addr, 2).await;
    let client_t = Transport::new().unwrap();
    let (c, s) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(client_t.connect(tor2), accept_ok(&mut l))
    })
    .await
    .expect("circuit 2 kept out by circuit 1");
    c.unwrap();
    assert_eq!(
        s.remote(),
        &Remote::Onion {
            circuit: Some(CircuitId(2))
        }
    );
}

/// C1 of the 2026-11-15 node audit (D177): a node's clearnet listener and its onion-service
/// listener, bound from one `Transport`, present different certificates (different keys), so
/// that one TLS handshake with each cannot link the onion service to the node's IP address.
/// Before the fix both listeners shared the transport's single ephemeral certificate.
#[tokio::test]
async fn every_listener_presents_its_own_certificate() {
    let t = Transport::new().unwrap();
    let mut clearnet = t.bind(localhost()).await.unwrap();
    let mut onion = t.bind_onion(localhost(), false).await.unwrap();
    let (a, b) = (clearnet.local_addr(), onion.local_addr());
    let accept = tokio::spawn(async move {
        let x = clearnet.accept().await.unwrap();
        let y = onion.accept().await.unwrap();
        (x, y, clearnet, onion)
    });
    let client = Transport::new().unwrap();
    let ca = client.connect(a).await.unwrap();
    let cb = client.connect(b).await.unwrap();
    let cert = |s: &PeerStream| s.peer_certificates().unwrap()[0].as_ref().to_vec();
    assert_ne!(cert(&ca), cert(&cb), "one key on both listeners links them");
    // The same listener keeps its certificate (an ephemeral key per listener, not per
    // connection), and an inbound connection sees no client certificate.
    let ca2 = client.connect(a).await.unwrap();
    assert_eq!(cert(&ca), cert(&ca2));
    let (x, _y, mut clearnet, _onion) = accept.await.unwrap();
    assert!(x.peer_certificates().is_none_or(<[_]>::is_empty));
    drop(clearnet.accept().await.unwrap());
}
