//! The node side of the RPC's TLS (spec 06 §6.11, D159): ML-DSA-65 key files, the self-signed
//! certificate and the server configuration.
//!
//! A key file holds the PKCS#8 encoding of the ML-DSA-65 key in its seed form (as written by
//! aws-lc-rs). It is created once (mode `0600` on Unix, written to a temporary file and renamed),
//! never replaced silently, and replaced only by an explicit rotation ([`NodeKey::rotate`]).
//! The certificate is generated at every start: rcgen builds and encodes it, the signature is
//! made by the aws-lc-rs key through rcgen's [`rcgen::SigningKey`] trait (rcgen 0.14.10 cannot
//! load an ML-DSA key from PKCS#8, it only generates one).

use std::path::Path;
use std::sync::Arc;

use aws_lc_rs::signature::{KeyPair as _, ML_DSA_65_SIGNING, PqdsaKeyPair};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{NoServerSessionStorage, ParsedCertificate};

use crate::client::is_ml_dsa_65_spki;
use crate::fingerprint::Fingerprint;
use crate::profile::{ALPN_HTTP1, crypto_provider};

/// Errors of the node key and its certificate.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Reading or writing the key file.
    #[error("{path}: {source}")]
    Io {
        /// The key file.
        path: String,
        /// The error.
        source: std::io::Error,
    },
    /// The key file holds no valid ML-DSA-65 key.
    #[error(
        "{0}: not a valid ML-DSA-65 key (it is never replaced automatically: restore it, or \
         rotate the key with --rotate-rpc-key)"
    )]
    Malformed(String),
    /// Key generation, certificate generation or the TLS configuration failed.
    #[error("RPC TLS setup: {0}")]
    Setup(String),
}

/// The node's RPC key with its current self-signed certificate.
pub struct NodeKey {
    pkcs8: Vec<u8>,
    cert: CertificateDer<'static>,
    fingerprint: Fingerprint,
}

impl std::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeKey")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl Drop for NodeKey {
    fn drop(&mut self) {
        // Best effort: the seed does not outlive the key in this buffer.
        self.pkcs8.iter_mut().for_each(|b| *b = 0);
        std::hint::black_box(&self.pkcs8);
    }
}

/// rcgen's view of the aws-lc-rs key: the public key and the signing function.
struct Signer<'a>(&'a PqdsaKeyPair);

impl rcgen::PublicKeyData for Signer<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ML_DSA_65
    }
}

impl rcgen::SigningKey for Signer<'_> {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        let mut sig = vec![0u8; self.0.algorithm().signature_len()];
        let n = self
            .0
            .sign(msg, &mut sig)
            .map_err(|_| rcgen::Error::RemoteKeyError)?;
        sig.truncate(n);
        Ok(sig)
    }
}

/// The self-signed certificate of `key` (06 §6.11): X.509 v3, empty subject, the placeholder
/// subject alternative name, valid from 1975-01-01 to 9999-12-31 23:59:59 UTC.
fn certificate(key: &PqdsaKeyPair) -> Result<CertificateDer<'static>, KeyError> {
    let setup = |e: rcgen::Error| KeyError::Setup(e.to_string());
    let mut params =
        rcgen::CertificateParams::new(vec![crate::PLACEHOLDER_NAME.to_owned()]).map_err(setup)?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.not_before = rcgen::date_time_ymd(1975, 1, 1);
    params.not_after =
        rcgen::date_time_ymd(9999, 12, 31) + std::time::Duration::from_secs(86_400 - 1);
    let cert = params.self_signed(&Signer(key)).map_err(setup)?;
    Ok(cert.der().clone())
}

impl NodeKey {
    /// A fresh key.
    pub fn generate() -> Result<Self, KeyError> {
        let kp = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
            .map_err(|_| KeyError::Setup("ML-DSA-65 key generation failed".into()))?;
        let pkcs8 = kp
            .to_pkcs8v1()
            .map_err(|_| KeyError::Setup("ML-DSA-65 key encoding failed".into()))?;
        Self::from_key(&kp, pkcs8.as_ref().to_vec())
    }

    /// The key of a PKCS#8 encoding; `None` if it is not an ML-DSA-65 key in the seed form
    /// that [`NodeKey::generate`] writes (06 §6.11: canonical encodings only; the expanded
    /// private-key form is refused).
    pub fn from_pkcs8(der: &[u8]) -> Result<Option<Self>, KeyError> {
        let Ok(kp) = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, der) else {
            return Ok(None);
        };
        if kp.to_pkcs8v1().ok().as_ref().map(AsRef::as_ref) != Some(der) {
            return Ok(None);
        }
        Self::from_key(&kp, der.to_vec()).map(Some)
    }

    fn from_key(kp: &PqdsaKeyPair, pkcs8: Vec<u8>) -> Result<Self, KeyError> {
        let cert = certificate(kp)?;
        let parsed = ParsedCertificate::try_from(&cert)
            .map_err(|e| KeyError::Setup(format!("own certificate: {e}")))?;
        let spki = parsed.subject_public_key_info();
        if !is_ml_dsa_65_spki(spki.as_ref()) {
            return Err(KeyError::Setup(
                "own certificate: not an ML-DSA-65 key".into(),
            ));
        }
        let fingerprint = Fingerprint::of_spki(spki.as_ref());
        Ok(Self {
            pkcs8,
            cert,
            fingerprint,
        })
    }

    /// The key's fingerprint (06 §6.11).
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    /// The current certificate (DER).
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.cert
    }

    /// Loads the key file at `path`, creating it with a fresh key if it does not exist. The
    /// second value is true if the key was created now. A file that holds no valid key is an
    /// error, never replaced.
    pub fn load_or_create(path: &Path) -> Result<(Self, bool), KeyError> {
        match std::fs::read(path) {
            Ok(der) => {
                let key = Self::from_pkcs8(&der)?
                    .ok_or_else(|| KeyError::Malformed(path.display().to_string()))?;
                Ok((key, false))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let key = Self::generate()?;
                match write_key_file(path, &key.pkcs8, false) {
                    Ok(()) => Ok((key, true)),
                    // Another process created it first: use its key, never replace it.
                    Err(KeyError::Io { source, .. })
                        if source.kind() == std::io::ErrorKind::AlreadyExists =>
                    {
                        let der = std::fs::read(path).map_err(|source| KeyError::Io {
                            path: path.display().to_string(),
                            source,
                        })?;
                        let key = Self::from_pkcs8(&der)?
                            .ok_or_else(|| KeyError::Malformed(path.display().to_string()))?;
                        Ok((key, false))
                    }
                    Err(e) => Err(e),
                }
            }
            Err(source) => Err(KeyError::Io {
                path: path.display().to_string(),
                source,
            }),
        }
    }

    /// Replaces the key file at `path` with a fresh key (rotation; `kradod --rotate-rpc-key`
    /// refuses while the node runs).
    pub fn rotate(path: &Path) -> Result<Self, KeyError> {
        let key = Self::generate()?;
        write_key_file(path, &key.pkcs8, true)?;
        Ok(key)
    }

    /// The TLS server configuration of this key (06 §6.11): TLS 1.3, `X25519MLKEM768`, the
    /// 256-bit suites, this certificate only, ALPN `http/1.1`, no client authentication, no
    /// session storage, tickets or early data.
    pub fn server_config(&self) -> Result<Arc<ServerConfig>, KeyError> {
        let setup = |e: rustls::Error| KeyError::Setup(e.to_string());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8.clone()));
        let mut config = ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(setup)?
            .with_no_client_auth()
            .with_single_cert(vec![self.cert.clone()], key)
            .map_err(setup)?;
        config.alpn_protocols = vec![ALPN_HTTP1.to_vec()];
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
        Ok(Arc::new(config))
    }
}

/// A warning if the key file at `path` can be read by others than its owner (Unix: any group
/// or other permission bit); the node does not change the file itself.
pub fn key_file_warning(path: &Path) -> Option<String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path).ok()?.permissions().mode();
        if mode & 0o077 != 0 {
            return Some(format!(
                "the RPC key file {} has mode {:o}: others than its owner may read the node's \
                 key (chmod 600 it)",
                path.display(),
                mode & 0o777
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    None
}

/// Writes a key file atomically (a temporary file next to it, then a rename, or a hard link
/// that fails if the file exists), mode `0600` on Unix, and syncs the directory so that the
/// new name survives a power loss. Without `replace`, an existing file is never overwritten,
/// also not by a concurrent writer (the error is `AlreadyExists`).
fn write_key_file(path: &Path, der: &[u8], replace: bool) -> Result<(), KeyError> {
    use std::io::Write as _;
    let io = |source| KeyError::Io {
        path: path.display().to_string(),
        source,
    };
    if !replace && path.exists() {
        return Err(io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "the key file exists",
        )));
    }
    // A name of this writer (process and call): concurrent writers never share a temporary
    // file.
    static WRITES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = WRITES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".{}-{n}.tmp", std::process::id()));
    let tmp = std::path::PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(io)?;
    f.write_all(der).map_err(io)?;
    f.sync_all().map_err(io)?;
    drop(f);
    let placed = if replace {
        std::fs::rename(&tmp, path)
    } else {
        // `link` fails if the name exists: a key created meanwhile is never overwritten.
        let r = std::fs::hard_link(&tmp, path);
        let _ = std::fs::remove_file(&tmp);
        r
    };
    if let Err(e) = placed {
        let _ = std::fs::remove_file(&tmp);
        return Err(io(e));
    }
    sync_dir(path).map_err(io)?;
    Ok(())
}

/// Syncs the directory of `path` (Unix; the rename or link is then durable).
fn sync_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        std::fs::File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_files_are_created_once_kept_and_rotated() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rpc-key-clearnet.p8");
        let (a, created) = NodeKey::load_or_create(&path).expect("create");
        assert!(created);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let (b, created) = NodeKey::load_or_create(&path).expect("load");
        assert!(!created);
        assert_eq!(a.fingerprint(), b.fingerprint());
        let c = NodeKey::rotate(&path).expect("rotate");
        assert_ne!(c.fingerprint(), a.fingerprint());
        let (d, _) = NodeKey::load_or_create(&path).expect("load");
        assert_eq!(d.fingerprint(), c.fingerprint());
        // A malformed file is an error and stays as it is.
        std::fs::write(&path, b"garbage").expect("write");
        assert!(matches!(
            NodeKey::load_or_create(&path),
            Err(KeyError::Malformed(_))
        ));
        assert_eq!(std::fs::read(&path).expect("read"), b"garbage");
        assert!(a.server_config().is_ok());
    }

    /// Node audit 2026-11-15, L6 and Q6: only the seed form is a key file, and a key file
    /// readable by others is reported.
    #[test]
    fn key_files_are_canonical_and_private() {
        use aws_lc_rs::encoding::AsRawBytes as _;
        let k = NodeKey::generate().expect("key");
        assert!(NodeKey::from_pkcs8(&k.pkcs8).expect("parse").is_some());
        // The same key in the expanded form (PKCS#8 v1 with `expandedKey`, 4 032 bytes), which
        // aws-lc also accepts, is not a key file.
        let kp = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &k.pkcs8).expect("key pair");
        let raw = kp.private_key().as_raw_bytes().expect("expanded");
        let raw = raw.as_ref();
        assert_eq!(raw.len(), 4032);
        let mut der = vec![0x30, 0x82, 0x0f, 0xd8, 0x02, 0x01, 0x00];
        der.extend_from_slice(&[
            0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
        ]);
        der.extend_from_slice(&[0x04, 0x82, 0x0f, 0xc4, 0x04, 0x82, 0x0f, 0xc0]);
        der.extend_from_slice(raw);
        let expanded = PqdsaKeyPair::from_pkcs8(&ML_DSA_65_SIGNING, &der).expect("expanded form");
        assert_eq!(expanded.public_key().as_ref(), kp.public_key().as_ref());
        assert!(NodeKey::from_pkcs8(&der).expect("parse").is_none());
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rpc-key-onion.p8");
        NodeKey::load_or_create(&path).expect("create");
        assert_eq!(key_file_warning(&path), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            assert!(key_file_warning(&path).is_some_and(|w| w.contains("644")));
        }
    }

    /// Concurrent first starts never overwrite each other's new key (audit L11): exactly one
    /// creates the file, every other one loads that key; no temporary file is left.
    #[test]
    fn concurrent_creation_yields_one_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rpc-key-onion.p8");
        let n = 8;
        let barrier = std::sync::Barrier::new(n);
        let results: Vec<(Fingerprint, bool)> = std::thread::scope(|sc| {
            let hs: Vec<_> = (0..n)
                .map(|_| {
                    sc.spawn(|| {
                        barrier.wait();
                        let (k, created) = NodeKey::load_or_create(&path).expect("key");
                        (k.fingerprint(), created)
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().expect("join")).collect()
        });
        assert_eq!(results.iter().filter(|r| r.1).count(), 1, "{results:?}");
        let (on_disk, _) = NodeKey::load_or_create(&path).expect("load");
        assert!(results.iter().all(|r| r.0 == on_disk.fingerprint()));
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .expect("dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .collect();
        assert_eq!(left, vec![std::ffi::OsString::from("rpc-key-onion.p8")]);
    }
}
