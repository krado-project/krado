//! TLS 1.3 transport over TCP (spec 06 §6.1, 08 §8.3).
//!
//! Every peer connection is a TCP stream wrapped in TLS 1.3 with the hybrid
//! post-quantum key exchange **`X25519MLKEM768` and nothing else**. There is
//! no classical fallback: a peer that cannot negotiate `X25519MLKEM768`
//! fails the TLS handshake.
//!
//! # PQ-only enforcement
//!
//! The policy is enforced in three independent layers:
//!
//! 1. **Compile time:** `rustls` is built without its `tls12` feature, so
//!    TLS 1.2 (and every TLS 1.2 cipher suite) is not even linked in.
//! 2. **Configuration:** both the client and the server configuration use the
//!    [`CryptoProvider`] of [`kd_tls::crypto_provider`] (shared with the node
//!    RPC): `kx_groups` contains only `X25519MLKEM768`, the cipher suites only
//!    the two 256-bit TLS 1.3 suites (D163), the protocol versions only TLS 1.3.
//!    A peer that offers anything else has nothing in common with us and the
//!    handshake aborts with a `handshake_failure` alert.
//! 3. **Post-handshake check:** after every handshake (inbound and outbound)
//!    the negotiated protocol version, key-exchange group, cipher suite and
//!    ALPN protocol are checked again ([`check_negotiated`]); a mismatch closes
//!    the connection. This is defence in depth against a misconfiguration or a
//!    library regression.
//!
//! # Anonymous peers (by design)
//!
//! Peers are **not authenticated** (spec 06 §6.1): each listener presents an
//! ephemeral self-signed certificate generated when it is bound with `rcgen`
//! (one per listener, so that a node's clearnet and onion listeners never share
//! a key, D177), and
//! clients accept any certificate ([`AnonymousServerVerifier`]). As in
//! Bitcoin or Monero, an active man-in-the-middle remains possible; the goal
//! of the TLS layer is that a *passive* recorder — including one with a
//! future quantum computer — learns nothing from recorded traffic.
//!
//! The verifier still checks the server's `CertificateVerify` signature with
//! the public key of the presented certificate. That proves the server holds
//! the private key of the certificate it sent, which keeps the TLS 1.3 state
//! machine sound (the transcript is signed by *some* key the server
//! controls); it does not, and is not meant to, identify the peer.
//!
//! Further anonymity hardening: SNI is disabled (no host name is sent in the
//! clear), session resumption and tickets are disabled on both sides (no
//! linkable resumption state across connections), and 0-RTT early data is
//! off.
//!
//! # Inbound handshake flooding
//!
//! Inbound TLS handshakes run in the background of a [`Listener`]. A peer
//! that opens many connections and stays silent must not lock others out:
//!
//! - at most [`TransportConfig::max_pending_per_ip`] (default 4) pending
//!   handshakes per IP address and [`TransportConfig::max_pending_per_subnet`]
//!   (default 8) per IPv4 /24 or IPv6 /48; further connections are closed
//!   at once;
//! - the complete `ClientHello` must arrive within
//!   [`TransportConfig::client_hello_timeout`] (default 5 s), separately from
//!   the overall handshake timeout;
//! - when the global limit is reached, a random pending handshake is
//!   dropped to make room instead of refusing the new connection.
//!
//! The listener of our onion service ([`Transport::bind_onion`]) receives every
//! connection from the local Tor daemon, so the per-address limits would treat
//! all onion clients as one: they do not apply there. With Tor's circuit ids
//! (`HiddenServiceExportCircuitID haproxy`, [`crate::onion`]) the connection
//! first sends Tor's PROXY header (within the `ClientHello` timeout), and the
//! per-address limit applies to its circuit instead (D137).
//!
//! # Anonymity networks
//!
//! Outbound connections over Tor go through a SOCKS5 proxy with **remote**
//! name resolution ([`Transport::connect_via_socks5`]); `.onion` names are
//! never resolved locally. The TLS layer is kept inside Tor. Inbound onion-service
//! connections are [`Remote::Onion`].

use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::NoServerSessionStorage;
use rustls::{
    CipherSuite, ClientConfig, CommonState, DigitallySignedStruct, NamedGroup, ProtocolVersion,
    ServerConfig, SignatureScheme,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};
use tokio::time::Instant;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector, TlsStream};

use crate::onion::{self, CircuitId, ProxyHeaderError};

/// ALPN protocol identifier of the main network (spec 06 §6.1). The aggregator overlay uses
/// the same transport with its own ALPN ([`TransportConfig::alpn`], 06 §6.10).
pub const ALPN_PROTOCOL: &[u8] = b"krado/1";

/// The only key-exchange group ever negotiated (spec 06 §6.1).
pub const KEY_EXCHANGE_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// Name put into the ephemeral certificate and used as the (never sent,
/// never checked) client-side server name. `.invalid` is reserved (RFC 2606).
const PLACEHOLDER_NAME: &str = kd_tls::PLACEHOLDER_NAME;

/// Maximum length of a SOCKS5 domain name (one length byte, RFC 1928).
const MAX_SOCKS5_HOST_LEN: usize = 255;

/// Back-off after a failed `accept(2)` (for example `EMFILE`), so that a
/// persistent error does not turn the accept loop into a busy loop.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);

/// Capacity of the queue of completed inbound handshakes waiting for
/// [`Listener::accept`].
const ACCEPTED_QUEUE: usize = 16;

/// Errors of the transport layer.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// Socket-level I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] io::Error),
    /// TLS protocol error (includes "no common key-exchange group").
    #[error("TLS error: {0}")]
    Tls(#[from] rustls::Error),
    /// TCP connect or SOCKS5 negotiation did not finish in time.
    #[error("connect timed out")]
    ConnectTimeout,
    /// TLS handshake did not finish in time.
    #[error("TLS handshake timed out")]
    HandshakeTimeout,
    /// Inbound: the peer did not send its complete `ClientHello` within
    /// [`TransportConfig::client_hello_timeout`].
    #[error("no ClientHello in time")]
    ClientHelloTimeout,
    /// The handshake completed with a protocol version other than TLS 1.3.
    #[error("negotiated protocol version {0:?} is not TLS 1.3")]
    WrongProtocolVersion(Option<ProtocolVersion>),
    /// The handshake completed with a key-exchange group other than
    /// `X25519MLKEM768`.
    #[error("negotiated key-exchange group {0:?} is not X25519MLKEM768")]
    WrongKeyExchangeGroup(Option<NamedGroup>),
    /// The handshake completed with a cipher suite other than the 256-bit
    /// TLS 1.3 suites (D163).
    #[error("negotiated cipher suite {0:?} is not a 256-bit TLS 1.3 suite")]
    WrongCipherSuite(Option<CipherSuite>),
    /// The peer did not agree on the configured ALPN (`krado/1` by default).
    #[error("the expected ALPN protocol was not negotiated")]
    WrongAlpn,
    /// Building the TLS configuration or the ephemeral certificate failed.
    #[error("TLS setup failed: {0}")]
    Setup(String),
    /// SOCKS5 proxy error.
    #[error("SOCKS5 error: {0}")]
    Socks5(#[from] tokio_socks::Error),
    /// The SOCKS5 target is not acceptable.
    #[error("invalid proxy target: {0}")]
    InvalidTarget(&'static str),
    /// `accept(2)` on the listening socket failed (usually transient; the
    /// listener keeps running).
    #[error("accept failed: {0}")]
    Accept(io::Error),
    /// An inbound connection failed its TLS handshake. The listener keeps
    /// running; the caller may log this and call [`Listener::accept`] again.
    #[error("inbound handshake from {peer} failed: {source}")]
    Inbound {
        /// TCP address of the remote side.
        peer: SocketAddr,
        /// What went wrong.
        source: Box<TransportError>,
    },
    /// The listener's background task has stopped.
    #[error("listener closed")]
    ListenerClosed,
    /// Inbound on an onion-service listener that expects Tor's circuit ids: no valid PROXY
    /// header ([`crate::onion`]).
    #[error("Tor circuit id: {0}")]
    ProxyHeader(#[from] ProxyHeaderError),
    /// Inbound on an onion-service listener: the connection's circuit already has the most
    /// pending handshakes allowed ([`TransportConfig::max_pending_per_ip`]).
    #[error("too many pending handshakes on {0}")]
    CircuitBusy(CircuitId),
}

impl TransportError {
    /// Maps an I/O error from `tokio-rustls`, unwrapping a TLS error inside.
    fn from_tls_io(e: io::Error) -> Self {
        if let Some(tls) = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
            return Self::Tls(tls.clone());
        }
        Self::Io(e)
    }

    /// `true` when the error refers to a single inbound connection or a
    /// transient accept failure and the [`Listener`] is still usable.
    pub fn is_inbound_recoverable(&self) -> bool {
        matches!(self, Self::Inbound { .. } | Self::Accept(_))
    }
}

/// Tunables of the transport.
#[derive(Clone, Debug)]
pub struct TransportConfig {
    /// Timeout for TCP connect and, for proxied connections, SOCKS5
    /// negotiation.
    pub connect_timeout: Duration,
    /// Timeout for the whole TLS handshake.
    pub tls_handshake_timeout: Duration,
    /// Inbound only: the complete `ClientHello` must arrive within this
    /// time after the TCP connection was accepted (also bounded by
    /// `tls_handshake_timeout`). Silent or trickling connections are dropped
    /// early.
    pub client_hello_timeout: Duration,
    /// Maximum number of inbound connections in flight at once: pending
    /// handshakes (TLS not yet complete) plus completed connections waiting
    /// for [`Listener::accept`]. When it is reached and a handshake is still
    /// pending, a **random** pending handshake is dropped to make room for
    /// the new connection (so a flood of silent connections cannot lock
    /// honest peers out). Only when every slot holds a completed connection
    /// does the listener stop accepting until [`Listener::accept`] is
    /// called.
    pub max_pending_inbound_handshakes: usize,
    /// Maximum number of pending inbound handshakes from one IP address
    /// (IPv4-mapped IPv6 addresses count as IPv4). Further connections from
    /// that address are closed immediately. On an onion-service listener with
    /// circuit ids the same limit applies per Tor circuit
    /// ([`Transport::bind_onion`]).
    pub max_pending_per_ip: usize,
    /// Maximum number of pending inbound handshakes from one IPv4 /24 or
    /// IPv6 /48 network.
    pub max_pending_per_subnet: usize,
    /// The only ALPN protocol offered and accepted: `krado/1` (main network) or
    /// `krado-agg/1` (aggregator overlay, 06 §6.10). A peer speaking the other one fails
    /// the handshake.
    pub alpn: &'static [u8],
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(30),
            tls_handshake_timeout: Duration::from_secs(20),
            client_hello_timeout: Duration::from_secs(5),
            max_pending_inbound_handshakes: 64,
            max_pending_per_ip: 4,
            max_pending_per_subnet: 8,
            alpn: ALPN_PROTOCOL,
        }
    }
}

/// Direction of a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// We accepted it.
    Inbound,
    /// We initiated it.
    Outbound,
}

/// Where the other end of a connection is, as far as we know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Remote {
    /// Direct TCP peer.
    Direct(SocketAddr),
    /// Outbound connection through a SOCKS5 proxy (Tor).
    Socks5 {
        /// The proxy's address.
        proxy: SocketAddr,
        /// Host name (for example a `.onion` name) or IP literal requested
        /// from the proxy.
        host: String,
        /// Target port.
        port: u16,
    },
    /// Inbound through our onion service ([`Transport::bind_onion`]): the
    /// connection came from the local Tor daemon, its TCP source address says
    /// nothing about the client.
    Onion {
        /// The Tor circuit the stream came on, if the listener expects Tor's
        /// circuit ids (`HiddenServiceExportCircuitID haproxy`).
        circuit: Option<CircuitId>,
    },
}

/// Security parameters negotiated for a connection; always TLS 1.3 with
/// `X25519MLKEM768` and the configured ALPN (checked before a [`PeerStream`]
/// is handed out).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Negotiated {
    /// TLS protocol version.
    pub protocol_version: ProtocolVersion,
    /// Key-exchange group.
    pub key_exchange_group: NamedGroup,
    /// TLS 1.3 cipher suite (one of [`kd_tls::CIPHER_SUITES`]).
    pub cipher_suite: CipherSuite,
}

/// An established, checked TLS 1.3 connection to a peer.
///
/// Implements [`AsyncRead`] and [`AsyncWrite`]; wrap it in
/// [`crate::framing::Framed`] to exchange frames.
pub struct PeerStream {
    tls: TlsStream<TcpStream>,
    direction: Direction,
    remote: Remote,
    negotiated: Negotiated,
}

impl fmt::Debug for PeerStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerStream")
            .field("direction", &self.direction)
            .field("remote", &self.remote)
            .field("negotiated", &self.negotiated)
            .finish_non_exhaustive()
    }
}

impl PeerStream {
    /// The key-exchange group of the live TLS session, read from `rustls`.
    /// Always `Some(NamedGroup::X25519MLKEM768)` for a `PeerStream`.
    pub fn negotiated_key_exchange_group(&self) -> Option<NamedGroup> {
        self.common_state()
            .negotiated_key_exchange_group()
            .map(|g| g.name())
    }

    /// The protocol version of the live TLS session, read from `rustls`.
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.common_state().protocol_version()
    }

    /// The ALPN protocol of the live TLS session, read from `rustls`.
    pub fn alpn_protocol(&self) -> Option<&[u8]> {
        self.common_state().alpn_protocol()
    }

    /// Parameters checked at handshake time.
    pub fn negotiated(&self) -> &Negotiated {
        &self.negotiated
    }

    /// The certificate chain the other side presented (outbound connections: the server's
    /// ephemeral certificate; inbound: none, there is no client authentication). Not
    /// verified: peers are anonymous.
    pub fn peer_certificates(&self) -> Option<&[CertificateDer<'static>]> {
        self.common_state().peer_certificates()
    }

    /// Whether we accepted or initiated the connection.
    pub fn direction(&self) -> Direction {
        self.direction
    }

    /// The other end of the connection.
    pub fn remote(&self) -> &Remote {
        &self.remote
    }

    /// Local socket address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.tls.get_ref().0.local_addr()
    }

    fn common_state(&self) -> &CommonState {
        self.tls.get_ref().1
    }
}

impl AsyncRead for PeerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_read(cx, buf)
    }
}

impl AsyncWrite for PeerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().tls).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tls).poll_shutdown(cx)
    }
}

/// Checks the negotiated parameters of a completed TLS session: TLS 1.3,
/// `X25519MLKEM768`, a 256-bit suite, ALPN `krado/1`.
pub fn check_negotiated(state: &CommonState) -> Result<Negotiated, TransportError> {
    check_negotiated_alpn(state, ALPN_PROTOCOL)
}

/// [`check_negotiated`] with another expected ALPN protocol.
pub fn check_negotiated_alpn(
    state: &CommonState,
    alpn: &[u8],
) -> Result<Negotiated, TransportError> {
    use kd_tls::NegotiationError as N;
    let n = kd_tls::check_negotiated(state, alpn, false).map_err(|e| match e {
        N::WrongProtocolVersion(v) => TransportError::WrongProtocolVersion(v),
        N::WrongKeyExchangeGroup(g) => TransportError::WrongKeyExchangeGroup(g),
        N::WrongCipherSuite(s) => TransportError::WrongCipherSuite(s),
        N::WrongAlpn => TransportError::WrongAlpn,
    })?;
    Ok(Negotiated {
        protocol_version: n.protocol_version,
        key_exchange_group: n.key_exchange_group,
        cipher_suite: n.cipher_suite,
    })
}

/// The `rustls` crypto provider used for every connection: aws-lc-rs with
/// the key-exchange groups restricted to `X25519MLKEM768` and the cipher
/// suites to the two 256-bit TLS 1.3 suites (D163); see
/// [`kd_tls::crypto_provider`], shared with the node RPC.
pub fn crypto_provider() -> CryptoProvider {
    kd_tls::crypto_provider()
}

/// Server-certificate verifier for anonymous peers.
///
/// Accepts **any** certificate: peers are anonymous by design (spec 06
/// §6.1), so there is no identity to check. It still verifies the TLS 1.3
/// `CertificateVerify` signature with the public key of the presented
/// certificate, so that the server must hold the matching private key and
/// the handshake transcript stays signed. TLS 1.2 signatures are always
/// rejected (TLS 1.2 is never negotiated).
#[derive(Debug)]
pub struct AnonymousServerVerifier {
    algorithms: WebPkiSupportedAlgorithms,
}

impl AnonymousServerVerifier {
    /// A verifier using the signature algorithms of `provider`.
    pub fn new(provider: &CryptoProvider) -> Self {
        Self {
            algorithms: provider.signature_verification_algorithms,
        }
    }
}

impl ServerCertVerifier for AnonymousServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Anonymous peers: no identity, no chain, no name, no expiry check.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General(
            "TLS 1.2 is not supported (TLS 1.3 only)".into(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Builds the client configuration (PQ-only, anonymous, no SNI, no
/// resumption).
fn client_config(
    provider: Arc<CryptoProvider>,
    alpn: &[u8],
) -> Result<ClientConfig, TransportError> {
    let verifier = Arc::new(AnonymousServerVerifier::new(&provider));
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    config.enable_sni = false;
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

/// Builds a server configuration with a fresh ephemeral self-signed certificate
/// (PQ-only, no client auth, no resumption, no tickets); one per listener.
fn server_config(
    provider: Arc<CryptoProvider>,
    alpn: &[u8],
) -> Result<ServerConfig, TransportError> {
    let (cert, key) = ephemeral_certificate()?;
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    config.alpn_protocols = vec![alpn.to_vec()];
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(config)
}

/// Generates an ephemeral self-signed certificate (ECDSA P-256, a fresh key per
/// listener, empty distinguished name). The signature algorithm
/// is irrelevant to confidentiality, which comes from the key exchange alone.
fn ephemeral_certificate()
-> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), TransportError> {
    let setup = |e: rcgen::Error| TransportError::Setup(e.to_string());
    let key = rcgen::KeyPair::generate().map_err(setup)?;
    let mut params =
        rcgen::CertificateParams::new(vec![PLACEHOLDER_NAME.to_owned()]).map_err(setup)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let cert = params.self_signed(&key).map_err(setup)?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    Ok((cert.der().clone(), key_der))
}

/// Entry point of the transport: holds the client TLS configuration shared by every outbound
/// connection of this node. Every listener ([`Transport::bind`], [`Transport::bind_onion`])
/// gets its **own** ephemeral certificate when it is bound, so that a node's listeners on
/// different networks (its clearnet address and its onion service, 06 §6.8 network zones,
/// D177) never present the same key: one TLS handshake with each would otherwise link the
/// onion service to the IP address. Outbound connections present no certificate (no client
/// authentication).
#[derive(Clone)]
pub struct Transport {
    connector: TlsConnector,
    provider: Arc<CryptoProvider>,
    config: TransportConfig,
}

impl fmt::Debug for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Transport")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl Transport {
    /// A transport with default settings.
    pub fn new() -> Result<Self, TransportError> {
        Self::with_config(TransportConfig::default())
    }

    /// A transport with the given settings. Listeners get their certificates when they are
    /// bound (one fresh ephemeral certificate per listener).
    pub fn with_config(config: TransportConfig) -> Result<Self, TransportError> {
        let provider = Arc::new(crypto_provider());
        let client = client_config(Arc::clone(&provider), config.alpn)?;
        // Fail early (as before) if the server side cannot be configured at all.
        server_config(Arc::clone(&provider), config.alpn)?;
        Ok(Self {
            connector: TlsConnector::from(Arc::new(client)),
            provider,
            config,
        })
    }

    /// The settings of this transport.
    pub fn config(&self) -> &TransportConfig {
        &self.config
    }

    /// Binds a TCP listener; inbound TLS handshakes run in the background
    /// and completed connections are returned by [`Listener::accept`].
    ///
    /// Must be called within a Tokio runtime.
    pub async fn bind(&self, addr: SocketAddr) -> Result<Listener, TransportError> {
        self.bind_mode(addr, Inbound::Direct).await
    }

    /// Binds the listener of our onion service: the local Tor daemon forwards
    /// the service's connections to `addr` (a `HiddenServicePort` target).
    /// Accepted connections are [`Remote::Onion`]; the per-address limits on
    /// pending handshakes do not apply (every connection comes from the Tor
    /// daemon). With `circuit_ids`, every connection must start with Tor's
    /// PROXY header (`HiddenServiceExportCircuitID haproxy`, [`crate::onion`])
    /// within [`TransportConfig::client_hello_timeout`], and
    /// [`TransportConfig::max_pending_per_ip`] applies per circuit; a
    /// connection without a valid header is closed. Only Tor may be able to
    /// connect to `addr` (anyone else could claim any circuit id).
    pub async fn bind_onion(
        &self,
        addr: SocketAddr,
        circuit_ids: bool,
    ) -> Result<Listener, TransportError> {
        self.bind_mode(addr, Inbound::Onion { circuit_ids }).await
    }

    async fn bind_mode(&self, addr: SocketAddr, mode: Inbound) -> Result<Listener, TransportError> {
        // A fresh certificate for this listener alone (C1 of the 2026-11-15 audit, D177).
        let server = Arc::new(server_config(Arc::clone(&self.provider), self.config.alpn)?);
        let tcp = TcpListener::bind(addr).await?;
        let local_addr = tcp.local_addr()?;
        let (tx, rx) = mpsc::channel(ACCEPTED_QUEUE);
        let task = tokio::spawn(accept_loop(tcp, server, self.config.clone(), mode, tx));
        Ok(Listener {
            local_addr,
            rx,
            task,
        })
    }

    /// Opens a direct TCP connection and performs the TLS handshake.
    pub async fn connect(&self, addr: SocketAddr) -> Result<PeerStream, TransportError> {
        let tcp = tokio::time::timeout(self.config.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| TransportError::ConnectTimeout)??;
        self.client_handshake(tcp, Remote::Direct(addr)).await
    }

    /// Connects to `target = (host, port)` through a SOCKS5 proxy (Tor) and
    /// performs the TLS handshake inside the tunnel.
    ///
    /// A host name — in particular a `.onion` name — is sent to the proxy as
    /// a SOCKS5 `DOMAINNAME` and resolved **by the proxy**; it is never
    /// resolved locally. An IP literal is sent as an address.
    pub async fn connect_via_socks5(
        &self,
        proxy: SocketAddr,
        target: (&str, u16),
    ) -> Result<PeerStream, TransportError> {
        self.socks5(proxy, target, None).await
    }

    /// Like [`Transport::connect_via_socks5`], with SOCKS5 username/password
    /// authentication. With Tor's `IsolateSOCKSAuth` (the default) distinct
    /// credentials give distinct circuits (stream isolation).
    pub async fn connect_via_socks5_with_auth(
        &self,
        proxy: SocketAddr,
        target: (&str, u16),
        username: &str,
        password: &str,
    ) -> Result<PeerStream, TransportError> {
        self.socks5(proxy, target, Some((username, password))).await
    }

    async fn socks5(
        &self,
        proxy: SocketAddr,
        (host, port): (&str, u16),
        auth: Option<(&str, &str)>,
    ) -> Result<PeerStream, TransportError> {
        validate_socks5_host(host)?;
        let negotiate = async {
            match auth {
                None => tokio_socks::tcp::Socks5Stream::connect(proxy, (host, port)).await,
                Some((user, pass)) => {
                    tokio_socks::tcp::Socks5Stream::connect_with_password(
                        proxy,
                        (host, port),
                        user,
                        pass,
                    )
                    .await
                }
            }
        };
        let stream = tokio::time::timeout(self.config.connect_timeout, negotiate)
            .await
            .map_err(|_| TransportError::ConnectTimeout)??;
        // After a successful CONNECT the SOCKS5 stream is a plain byte pipe.
        let tcp = stream.into_inner();
        let remote = Remote::Socks5 {
            proxy,
            host: host.to_owned(),
            port,
        };
        self.client_handshake(tcp, remote).await
    }

    async fn client_handshake(
        &self,
        tcp: TcpStream,
        remote: Remote,
    ) -> Result<PeerStream, TransportError> {
        tcp.set_nodelay(true)?;
        // The server name is a fixed placeholder: SNI is disabled and the
        // certificate is not checked against it.
        let name = ServerName::try_from(PLACEHOLDER_NAME)
            .map_err(|e| TransportError::Setup(e.to_string()))?;
        let tls = tokio::time::timeout(
            self.config.tls_handshake_timeout,
            self.connector.connect(name, tcp),
        )
        .await
        .map_err(|_| TransportError::HandshakeTimeout)?
        .map_err(TransportError::from_tls_io)?;
        let negotiated = check_negotiated_alpn(tls.get_ref().1, self.config.alpn)?;
        Ok(PeerStream {
            tls: TlsStream::Client(tls),
            direction: Direction::Outbound,
            remote,
            negotiated,
        })
    }
}

/// Rejects SOCKS5 targets that cannot be sent as a `DOMAINNAME` safely.
fn validate_socks5_host(host: &str) -> Result<(), TransportError> {
    if host.is_empty() {
        return Err(TransportError::InvalidTarget("empty host"));
    }
    if host.len() > MAX_SOCKS5_HOST_LEN {
        return Err(TransportError::InvalidTarget("host longer than 255 bytes"));
    }
    if !host.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(TransportError::InvalidTarget(
            "host contains non-printable or non-ASCII bytes",
        ));
    }
    Ok(())
}

/// Inbound TLS handshake: the complete `ClientHello` must arrive before the
/// `ClientHello` deadline, the whole handshake before the overall one.
async fn server_handshake(
    server: Arc<ServerConfig>,
    tcp: TcpStream,
    remote: Remote,
    config: &TransportConfig,
) -> Result<PeerStream, TransportError> {
    tcp.set_nodelay(true)?;
    let start = Instant::now();
    let overall = start + config.tls_handshake_timeout;
    let hello = start + config.client_hello_timeout;
    let (hello_deadline, hello_error): (_, fn() -> TransportError) = if hello < overall {
        (hello, || TransportError::ClientHelloTimeout)
    } else {
        (overall, || TransportError::HandshakeTimeout)
    };
    let started = tokio::time::timeout_at(
        hello_deadline,
        LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp),
    )
    .await
    .map_err(|_| hello_error())?
    .map_err(TransportError::from_tls_io)?;
    let tls = tokio::time::timeout_at(overall, started.into_stream(server))
        .await
        .map_err(|_| TransportError::HandshakeTimeout)?
        .map_err(TransportError::from_tls_io)?;
    let negotiated = check_negotiated_alpn(tls.get_ref().1, config.alpn)?;
    Ok(PeerStream {
        tls: TlsStream::Server(tls),
        direction: Direction::Inbound,
        remote,
        negotiated,
    })
}

type Accepted = Result<PeerStream, TransportError>;

/// The network an inbound address is counted in for
/// [`TransportConfig::max_pending_per_subnet`]: IPv4 /24, IPv6 /48.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Subnet {
    V4([u8; 3]),
    V6([u16; 3]),
}

impl Subnet {
    fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                Self::V4([o[0], o[1], o[2]])
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                Self::V6([s[0], s[1], s[2]])
            }
        }
    }
}

/// What a listener accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Inbound {
    /// Direct TCP peers: per-address limits.
    Direct,
    /// Our onion service (connections from the local Tor daemon).
    Onion {
        /// Each connection starts with Tor's PROXY header naming its circuit.
        circuit_ids: bool,
    },
}

/// Who a pending handshake is counted against.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Origin {
    /// A direct peer's address (and its subnet).
    Ip(IpAddr),
    /// A Tor circuit of our onion service.
    Circuit(CircuitId),
}

/// A pending (TLS not yet complete) inbound handshake.
#[derive(Debug)]
struct PendingEntry {
    /// `None` until known (an onion-service connection before or without its circuit id).
    origin: Option<Origin>,
    abort: Option<AbortHandle>,
}

/// Book-keeping of inbound connections in flight, shared by the accept loop
/// and the handshake tasks.
#[derive(Debug, Default)]
struct InFlight {
    next_id: u64,
    pending: HashMap<u64, PendingEntry>,
    per_origin: HashMap<Origin, usize>,
    per_subnet: HashMap<Subnet, usize>,
    /// Completed handshakes (successful or not) waiting to be handed to
    /// [`Listener::accept`].
    handoff: usize,
}

fn decrement<K: Eq + std::hash::Hash>(map: &mut HashMap<K, usize>, key: &K) {
    if let Some(n) = map.get_mut(key) {
        *n = n.saturating_sub(1);
        if *n == 0 {
            map.remove(key);
        }
    }
}

impl InFlight {
    fn total(&self) -> usize {
        self.pending.len() + self.handoff
    }

    /// `true` if one more pending handshake from `ip` is within the per-IP
    /// and per-subnet limits.
    fn admits(&self, ip: IpAddr, config: &TransportConfig) -> bool {
        self.per_origin.get(&Origin::Ip(ip)).copied().unwrap_or(0)
            < config.max_pending_per_ip.max(1)
            && self.per_subnet.get(&Subnet::of(ip)).copied().unwrap_or(0)
                < config.max_pending_per_subnet.max(1)
    }

    fn count(&mut self, origin: Origin) {
        *self.per_origin.entry(origin).or_insert(0) += 1;
        if let Origin::Ip(ip) = origin {
            *self.per_subnet.entry(Subnet::of(ip)).or_insert(0) += 1;
        }
    }

    fn register(&mut self, origin: Option<Origin>) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.pending.insert(
            id,
            PendingEntry {
                origin,
                abort: None,
            },
        );
        if let Some(o) = origin {
            self.count(o);
        }
        id
    }

    /// Counts the pending handshake `id` against `circuit`; `false` if it is no longer pending
    /// or the circuit already has `max` pending handshakes.
    fn assign_circuit(&mut self, id: u64, circuit: CircuitId, max: usize) -> bool {
        let origin = Origin::Circuit(circuit);
        if self.per_origin.get(&origin).copied().unwrap_or(0) >= max.max(1) {
            return false;
        }
        match self.pending.get_mut(&id) {
            Some(e) if e.origin.is_none() => e.origin = Some(origin),
            _ => return false,
        }
        self.count(origin);
        true
    }

    /// Removes a pending entry; `false` if it was not pending (any more).
    fn remove(&mut self, id: u64) -> bool {
        match self.pending.remove(&id) {
            Some(e) => {
                if let Some(o) = e.origin {
                    decrement(&mut self.per_origin, &o);
                    if let Origin::Ip(ip) = o {
                        decrement(&mut self.per_subnet, &Subnet::of(ip));
                    }
                }
                true
            }
            None => false,
        }
    }

    /// Drops the pending handshake at position `pick % pending.len()`.
    fn evict(&mut self, pick: u64) {
        let n = u64::try_from(self.pending.len()).unwrap_or(u64::MAX);
        if n == 0 {
            return;
        }
        let index = usize::try_from(pick % n).unwrap_or(0);
        let Some(id) = self.pending.keys().nth(index).copied() else {
            return;
        };
        if let Some(abort) = self.pending.get_mut(&id).and_then(|e| e.abort.take()) {
            abort.abort();
        }
        self.remove(id);
    }
}

/// State shared between the accept loop and its handshake tasks.
#[derive(Debug, Default)]
struct Shared {
    state: std::sync::Mutex<InFlight>,
    /// Signalled whenever an in-flight slot is released.
    released: Notify,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, InFlight> {
        // A panic while holding the lock cannot leave the counters in a
        // state worse than slightly off; keep going.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Releases a pending slot when the handshake task ends or is aborted.
struct PendingGuard {
    shared: Arc<Shared>,
    id: u64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.shared.lock().remove(self.id) {
            self.shared.released.notify_one();
        }
    }
}

/// Releases a hand-off slot once the result was handed over (or dropped).
struct HandoffGuard(Arc<Shared>);

impl Drop for HandoffGuard {
    fn drop(&mut self) {
        let mut state = self.0.lock();
        state.handoff = state.handoff.saturating_sub(1);
        drop(state);
        self.0.released.notify_one();
    }
}

/// The inbound side of one connection: Tor's circuit id first on an onion-service listener
/// that expects it, then the TLS handshake.
async fn accept_one(
    shared: &Shared,
    id: u64,
    server: Arc<ServerConfig>,
    mut sock: TcpStream,
    peer: SocketAddr,
    config: &TransportConfig,
    mode: Inbound,
) -> Result<PeerStream, TransportError> {
    let remote = match mode {
        Inbound::Direct => Remote::Direct(peer),
        Inbound::Onion { circuit_ids: false } => Remote::Onion { circuit: None },
        Inbound::Onion { circuit_ids: true } => {
            let c = onion::read_circuit_id(&mut sock, config.client_hello_timeout).await?;
            if !shared
                .lock()
                .assign_circuit(id, c, config.max_pending_per_ip)
            {
                return Err(TransportError::CircuitBusy(c));
            }
            Remote::Onion { circuit: Some(c) }
        }
    };
    server_handshake(server, sock, remote, config).await
}

#[allow(clippy::too_many_arguments)]
async fn inbound_task(
    shared: Arc<Shared>,
    id: u64,
    server: Arc<ServerConfig>,
    sock: TcpStream,
    peer: SocketAddr,
    config: TransportConfig,
    mode: Inbound,
    tx: mpsc::Sender<Accepted>,
) {
    let pending = PendingGuard {
        shared: Arc::clone(&shared),
        id,
    };
    let result = accept_one(&shared, id, server, sock, peer, &config, mode)
        .await
        .map_err(|e| TransportError::Inbound {
            peer,
            source: Box::new(e),
        });
    // Pending -> hand-off, unless the accept loop evicted us meanwhile.
    let handoff = {
        let mut state = shared.lock();
        if !state.remove(id) {
            return;
        }
        state.handoff += 1;
        HandoffGuard(Arc::clone(&shared))
    };
    drop(pending); // No longer pending: its drop is a no-op now.
    // The hand-off slot is held until the result is taken, so a slow
    // consumer applies back-pressure to `accept(2)`.
    let _ = tx.send(result).await;
    drop(handoff);
}

async fn accept_loop(
    tcp: TcpListener,
    server: Arc<ServerConfig>,
    config: TransportConfig,
    mode: Inbound,
    tx: mpsc::Sender<Accepted>,
) {
    let max_in_flight = config.max_pending_inbound_handshakes.max(1);
    let shared = Arc::new(Shared::default());
    // Randomness for picking the pending handshake to drop: a randomly keyed
    // hash of a counter (unpredictable to peers; no RNG dependency needed).
    let eviction_keys = RandomState::new();
    let mut evictions: u64 = 0;
    // Dropping the set (when this task ends or is aborted) aborts every
    // handshake still in progress.
    let mut handshakes = JoinSet::new();
    loop {
        while handshakes.try_join_next().is_some() {}
        // Stop accepting only while every slot holds a completed connection
        // that the consumer has not taken yet.
        loop {
            let released = shared.released.notified();
            if shared.lock().handoff < max_in_flight {
                break;
            }
            tokio::select! {
                () = released => {}
                () = tx.closed() => return,
            }
        }
        let accepted = tokio::select! {
            r = tcp.accept() => r,
            () = tx.closed() => return,
        };
        let (sock, peer) = match accepted {
            Ok(a) => a,
            Err(e) => {
                if tx.send(Err(TransportError::Accept(e))).await.is_err() {
                    return;
                }
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        let ip = peer.ip().to_canonical();
        let id = {
            let mut state = shared.lock();
            // Onion-service connections all come from the Tor daemon: counted by circuit
            // (once its id is read), never by address.
            let origin = (mode == Inbound::Direct).then_some(Origin::Ip(ip));
            if origin.is_some() && !state.admits(ip, &config) {
                // Over the per-address limit: close right away.
                drop(state);
                drop(sock);
                continue;
            }
            if state.total() >= max_in_flight {
                if state.pending.is_empty() {
                    // Every slot holds a completed connection (they moved
                    // there while we waited in accept): no room.
                    drop(state);
                    drop(sock);
                    continue;
                }
                evictions = evictions.wrapping_add(1);
                state.evict(eviction_keys.hash_one(evictions));
            }
            state.register(origin)
        };
        let abort = handshakes.spawn(inbound_task(
            Arc::clone(&shared),
            id,
            Arc::clone(&server),
            sock,
            peer,
            config.clone(),
            mode,
            tx.clone(),
        ));
        if let Some(entry) = shared.lock().pending.get_mut(&id) {
            entry.abort = Some(abort);
        }
    }
}

/// A bound listener. Dropping it stops accepting and aborts inbound
/// handshakes in progress.
#[derive(Debug)]
pub struct Listener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<Accepted>,
    task: JoinHandle<()>,
}

impl Listener {
    /// The bound address (useful after binding port 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Waits for the next inbound connection that completed its TLS
    /// handshake.
    ///
    /// Errors for which [`TransportError::is_inbound_recoverable`] is `true`
    /// (a failed inbound handshake, a transient `accept(2)` error) leave the
    /// listener usable: log them and call `accept` again.
    /// [`TransportError::ListenerClosed`] is final.
    pub async fn accept(&mut self) -> Result<PeerStream, TransportError> {
        match self.rx.recv().await {
            Some(result) => result,
            None => Err(TransportError::ListenerClosed),
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.task.abort();
    }
}
