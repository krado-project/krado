//! `kd-tls` — the post-quantum TLS profile of krado, in one place (spec 06 §6.1, §6.11).
//!
//! - [`profile`]: the `rustls` crypto provider (TLS 1.3 only, key exchange `X25519MLKEM768`
//!   only, the 256-bit cipher suites of D163) and the post-handshake check of the negotiated
//!   parameters. Used by the P2P transport (anonymous peers), the node RPC server and the
//!   wallet's RPC client.
//! - [`fingerprint`]: a node's RPC key fingerprint, `SHA-256` of its certificate's
//!   `SubjectPublicKeyInfo`, and its bech32m text form `kdn1…` (D160).
//! - [`client`]: the wallet side of the RPC: a verifier that accepts exactly one ML-DSA-65 key
//!   (a pinned fingerprint) or any ML-DSA-65 key whose fingerprint it reports (trust on first
//!   use, decided by the caller), and the client configuration (D161).
//! - [`server`] (feature `server`): the node side: ML-DSA-65 key files, the self-signed
//!   certificate and the server configuration (D159).
//!
//! The crate is synchronous (no async runtime): the wallet library uses it over
//! blocking sockets; the node wraps the server configuration in `tokio-rustls`.

pub mod client;
pub mod fingerprint;
pub mod profile;
#[cfg(feature = "server")]
pub mod server;

pub use fingerprint::{Fingerprint, FingerprintError};
pub use profile::{
    ALPN_HTTP1, CIPHER_SUITES, KEY_EXCHANGE_GROUP, Negotiated, NegotiationError, check_negotiated,
    crypto_provider,
};

/// Name put into the self-signed certificates (P2P and RPC) and used as the client-side server
/// name, which is never sent (no SNI) and never checked. `.invalid` is reserved (RFC 2606).
pub const PLACEHOLDER_NAME: &str = "peer.krado.invalid";
