//! The client side of the node RPC's TLS (spec 06 §6.11, 07 §7.11).
//!
//! [`PinningVerifier`] accepts a server only with an ML-DSA-65 key: exactly the pinned one if a
//! fingerprint is expected, otherwise any (the caller then decides on trust on first use with
//! the fingerprint it reports, [`PinningVerifier::seen`], and remembers it only after the
//! handshake has completed). It offers the signature scheme `mldsa65` only, so a server with a
//! classical key fails the handshake, and it refuses a key before the client sends any
//! application data.

use std::sync::{Arc, Mutex, PoisonError};

use rustls::client::Resumption;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::ParsedCertificate;
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, SignatureScheme};

use crate::fingerprint::Fingerprint;
use crate::profile::{ALPN_HTTP1, crypto_provider};

/// The DER prefix of an ML-DSA-65 `SubjectPublicKeyInfo` (RFC 9881): `SEQUENCE` (1 970 bytes)
/// { `SEQUENCE` { OID 2.16.840.1.101.3.4.3.18 } `BIT STRING` (1 953 bytes, no unused bits) }; the
/// 1 952-byte public key follows.
pub const ML_DSA_65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
/// Length of an ML-DSA-65 `SubjectPublicKeyInfo`: the prefix and the 1 952-byte key.
pub const ML_DSA_65_SPKI_LEN: usize = 1974;

/// True if `spki` is an ML-DSA-65 `SubjectPublicKeyInfo`.
pub fn is_ml_dsa_65_spki(spki: &[u8]) -> bool {
    spki.len() == ML_DSA_65_SPKI_LEN && spki.starts_with(&ML_DSA_65_SPKI_PREFIX)
}

/// Why the verifier refused the server's certificate (read with [`PinningVerifier::refusal`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The certificate does not parse.
    BadCertificate,
    /// The key is not ML-DSA-65.
    NotMlDsa65,
    /// The key's fingerprint is not the expected one.
    Mismatch,
}

/// Server-certificate verifier of the RPC client (07 §7.11).
#[derive(Debug)]
pub struct PinningVerifier {
    expected: Option<Fingerprint>,
    seen: Mutex<Option<Fingerprint>>,
    refusal: Mutex<Option<Refusal>>,
    algorithms: WebPkiSupportedAlgorithms,
}

/// The provider's signature algorithms narrowed to ML-DSA-65 (a subslice of the library's
/// static table, so no allocation is leaked).
fn ml_dsa_65_only() -> Result<WebPkiSupportedAlgorithms, rustls::Error> {
    let all = crypto_provider().signature_verification_algorithms;
    let i = all
        .mapping
        .iter()
        .position(|(s, _)| *s == SignatureScheme::ML_DSA_65)
        .ok_or_else(|| {
            rustls::Error::General("ML-DSA-65 is not supported by the provider".into())
        })?;
    let mapping = all
        .mapping
        .get(i..=i)
        .ok_or_else(|| rustls::Error::General("ML-DSA-65 mapping".into()))?;
    let algs = mapping
        .first()
        .map(|(_, a)| *a)
        .ok_or_else(|| rustls::Error::General("ML-DSA-65 mapping".into()))?;
    Ok(WebPkiSupportedAlgorithms { all: algs, mapping })
}

impl PinningVerifier {
    /// A verifier accepting exactly the key `expected`, or any ML-DSA-65 key if `None`.
    pub fn new(expected: Option<Fingerprint>) -> Result<Self, rustls::Error> {
        Ok(Self {
            expected,
            seen: Mutex::new(None),
            refusal: Mutex::new(None),
            algorithms: ml_dsa_65_only()?,
        })
    }

    /// The fingerprint expected, if any.
    pub fn expected(&self) -> Option<Fingerprint> {
        self.expected
    }

    /// The fingerprint of the ML-DSA-65 key the server presented (also when it was refused).
    /// Only after a completed handshake has the server proved that it holds the key.
    pub fn seen(&self) -> Option<Fingerprint> {
        *self.seen.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Why the certificate was refused, if it was.
    pub fn refusal(&self) -> Option<Refusal> {
        *self.refusal.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn refuse(&self, r: Refusal) -> rustls::Error {
        *self.refusal.lock().unwrap_or_else(PoisonError::into_inner) = Some(r);
        match r {
            Refusal::BadCertificate => {
                rustls::Error::InvalidCertificate(CertificateError::BadEncoding)
            }
            Refusal::NotMlDsa65 | Refusal::Mismatch => {
                rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            }
        }
    }
}

impl ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // The key is pinned: no name, chain or date is checked (06 §6.11).
        let Ok(cert) = ParsedCertificate::try_from(end_entity) else {
            return Err(self.refuse(Refusal::BadCertificate));
        };
        let spki = cert.subject_public_key_info();
        if !is_ml_dsa_65_spki(spki.as_ref()) {
            return Err(self.refuse(Refusal::NotMlDsa65));
        }
        let fp = Fingerprint::of_spki(spki.as_ref());
        *self.seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(fp);
        if self.expected.is_some_and(|e| e != fp) {
            return Err(self.refuse(Refusal::Mismatch));
        }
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
        vec![SignatureScheme::ML_DSA_65]
    }
}

/// The client configuration of one RPC connection: the PQ-only profile, `verifier`, ALPN
/// `http/1.1`, no SNI, no resumption, no early data, no client certificate.
pub fn client_config(verifier: Arc<PinningVerifier>) -> Result<ClientConfig, rustls::Error> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN_HTTP1.to_vec()];
    config.enable_sni = false;
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

/// The server name given to `rustls` (never sent, never checked).
pub fn server_name() -> Result<ServerName<'static>, rustls::Error> {
    ServerName::try_from(crate::PLACEHOLDER_NAME)
        .map_err(|_| rustls::Error::General("server name".into()))
}
