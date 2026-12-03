//! The TLS profile shared by P2P and the RPC (spec 06 §6.1, §6.11).
//!
//! Enforced in three independent layers:
//!
//! 1. **Compile time:** `rustls` is built without its `tls12` feature (checked for the whole
//!    workspace by `scripts/check-no-tls12.sh`), so TLS 1.2 is not linked in.
//! 2. **Configuration:** [`crypto_provider`] offers only `X25519MLKEM768` and the two 256-bit
//!    TLS 1.3 cipher suites ([`CIPHER_SUITES`], D163); a peer without them has nothing in
//!    common with us and the handshake fails.
//! 3. **Post-handshake check:** [`check_negotiated`] checks the negotiated version, group,
//!    cipher suite and ALPN again (defence in depth against a misconfiguration or a library
//!    regression).

use rustls::crypto::CryptoProvider;
use rustls::{CipherSuite, CommonState, NamedGroup, ProtocolVersion};

/// The only key-exchange group ever negotiated (06 §6.1).
pub const KEY_EXCHANGE_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// The only cipher suites offered and accepted: 256-bit keys, so that Grover search leaves about
/// 128 bits (D163). Every TLS 1.3 implementation supports both.
pub const CIPHER_SUITES: [CipherSuite; 2] = [
    CipherSuite::TLS13_AES_256_GCM_SHA384,
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
];

/// ALPN protocol of the node RPC (06 §6.11).
pub const ALPN_HTTP1: &[u8] = b"http/1.1";

/// The `rustls` crypto provider of every krado TLS connection: aws-lc-rs, the key exchange
/// restricted to `X25519MLKEM768`, the cipher suites to [`CIPHER_SUITES`]. Its signature
/// verification algorithms are the library's (P2P accepts any certificate key; the RPC client
/// narrows them to ML-DSA-65, [`crate::client`]).
pub fn crypto_provider() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    provider
        .cipher_suites
        .retain(|s| s.tls13().is_some() && CIPHER_SUITES.contains(&s.suite()));
    provider
}

/// Why the parameters of a completed handshake are refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NegotiationError {
    /// A protocol version other than TLS 1.3.
    #[error("negotiated protocol version {0:?} is not TLS 1.3")]
    WrongProtocolVersion(Option<ProtocolVersion>),
    /// A key-exchange group other than `X25519MLKEM768`.
    #[error("negotiated key-exchange group {0:?} is not X25519MLKEM768")]
    WrongKeyExchangeGroup(Option<NamedGroup>),
    /// A cipher suite outside [`CIPHER_SUITES`].
    #[error("negotiated cipher suite {0:?} is not a 256-bit TLS 1.3 suite")]
    WrongCipherSuite(Option<CipherSuite>),
    /// Not the expected ALPN protocol.
    #[error("the expected ALPN protocol was not negotiated")]
    WrongAlpn,
}

/// Parameters of a completed, checked handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Negotiated {
    /// Always TLS 1.3.
    pub protocol_version: ProtocolVersion,
    /// Always `X25519MLKEM768`.
    pub key_exchange_group: NamedGroup,
    /// One of [`CIPHER_SUITES`].
    pub cipher_suite: CipherSuite,
}

/// Checks the parameters of a completed handshake: TLS 1.3, `X25519MLKEM768`, a suite of
/// [`CIPHER_SUITES`] and the ALPN protocol `alpn` — or no ALPN at all if `alpn_optional` (the
/// RPC server serves clients that offer none, 06 §6.11).
pub fn check_negotiated(
    state: &CommonState,
    alpn: &[u8],
    alpn_optional: bool,
) -> Result<Negotiated, NegotiationError> {
    let version = state.protocol_version();
    if version != Some(ProtocolVersion::TLSv1_3) {
        return Err(NegotiationError::WrongProtocolVersion(version));
    }
    let group = state.negotiated_key_exchange_group().map(|g| g.name());
    if group != Some(KEY_EXCHANGE_GROUP) {
        return Err(NegotiationError::WrongKeyExchangeGroup(group));
    }
    let suite = state.negotiated_cipher_suite().map(|s| s.suite());
    let Some(suite) = suite.filter(|s| CIPHER_SUITES.contains(s)) else {
        return Err(NegotiationError::WrongCipherSuite(suite));
    };
    match state.alpn_protocol() {
        Some(p) if p == alpn => {}
        None if alpn_optional => {}
        _ => return Err(NegotiationError::WrongAlpn),
    }
    Ok(Negotiated {
        protocol_version: ProtocolVersion::TLSv1_3,
        key_exchange_group: KEY_EXCHANGE_GROUP,
        cipher_suite: suite,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_provider_offers_only_the_pq_group_and_256_bit_suites() {
        let p = crypto_provider();
        let groups: Vec<NamedGroup> = p.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(groups, vec![KEY_EXCHANGE_GROUP]);
        let suites: Vec<CipherSuite> = p.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(suites.len(), CIPHER_SUITES.len());
        assert!(CIPHER_SUITES.iter().all(|s| suites.contains(s)));
        assert!(p.cipher_suites.iter().all(|s| s.tls13().is_some()));
    }
}
