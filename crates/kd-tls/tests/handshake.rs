//! RPC TLS handshakes between the client and server configurations of `kd-tls` over loopback
//! TCP (06 §6.11, 07 §7.11): a pinned key and trust on first use connect with the PQ-only
//! profile; a wrong pin and a classical server key fail before any application data.

#![allow(clippy::unwrap_used)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread::JoinHandle;

use kd_tls::client::{PinningVerifier, Refusal, client_config, server_name};
use kd_tls::server::NodeKey;
use kd_tls::{ALPN_HTTP1, CIPHER_SUITES, Fingerprint, KEY_EXCHANGE_GROUP, check_negotiated};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

/// Serves one connection: reads 4 bytes and answers `pong`. Returns what it read (empty if the
/// handshake failed).
fn serve_one(config: Arc<ServerConfig>) -> (u16, JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let h = std::thread::spawn(move || {
        let (sock, _) = l.accept().unwrap();
        let conn = ServerConnection::new(config).unwrap();
        let mut s = StreamOwned::new(conn, sock);
        let mut buf = [0u8; 4];
        if s.read_exact(&mut buf).is_err() {
            return Vec::new();
        }
        assert!(check_negotiated(&s.conn, ALPN_HTTP1, true).is_ok());
        let _ = s.write_all(b"pong");
        let _ = s.flush();
        buf.to_vec()
    });
    (port, h)
}

/// Connects with `expected`, sends `ping` and reads the answer.
fn call(port: u16, expected: Option<Fingerprint>) -> (Arc<PinningVerifier>, std::io::Result<()>) {
    let v = Arc::new(PinningVerifier::new(expected).unwrap());
    let cfg = Arc::new(client_config(Arc::clone(&v)).unwrap());
    let conn = rustls::ClientConnection::new(cfg, server_name().unwrap()).unwrap();
    let sock = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let mut s = StreamOwned::new(conn, sock);
    let r = (|| {
        s.write_all(b"ping")?;
        s.flush()?;
        let mut b = [0u8; 4];
        s.read_exact(&mut b)?;
        assert_eq!(&b, b"pong");
        let n = check_negotiated(&s.conn, ALPN_HTTP1, false).map_err(std::io::Error::other)?;
        assert_eq!(n.key_exchange_group, KEY_EXCHANGE_GROUP);
        assert!(CIPHER_SUITES.contains(&n.cipher_suite));
        Ok(())
    })();
    (v, r)
}

#[test]
fn pinned_and_first_use_connect() {
    let key = NodeKey::generate().unwrap();
    let fp = key.fingerprint();
    for expected in [Some(fp), None] {
        let (port, h) = serve_one(key.server_config().unwrap());
        let (v, r) = call(port, expected);
        r.unwrap();
        assert_eq!(v.seen(), Some(fp));
        assert_eq!(v.refusal(), None);
        assert_eq!(h.join().unwrap(), b"ping");
    }
}

#[test]
fn a_wrong_pin_fails_before_any_request() {
    let key = NodeKey::generate().unwrap();
    let other = NodeKey::generate().unwrap().fingerprint();
    let (port, h) = serve_one(key.server_config().unwrap());
    let (v, r) = call(port, Some(other));
    assert!(r.is_err());
    assert_eq!(v.refusal(), Some(Refusal::Mismatch));
    assert_eq!(v.seen(), Some(key.fingerprint()));
    assert!(
        h.join().unwrap().is_empty(),
        "the server received a request"
    );
}

/// A server with a classical (ECDSA P-256) certificate has no signature scheme in common with
/// the client, which offers ML-DSA-65 only.
#[test]
fn a_classical_server_key_fails() {
    let kp = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![kd_tls::PLACEHOLDER_NAME.to_owned()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
        kp.serialize_der(),
    ));
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(kd_tls::crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    cfg.alpn_protocols = vec![ALPN_HTTP1.to_vec()];
    let (port, h) = serve_one(Arc::new(cfg));
    let (v, r) = call(port, None);
    assert!(r.is_err());
    assert_eq!(v.seen(), None);
    assert!(h.join().unwrap().is_empty());
}
