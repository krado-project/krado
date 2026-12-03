//! Node authentication (spec 07 §7.11, D161): pinned fingerprints and trust on first use.
//!
//! A wallet reaches a node beyond its own host over TLS with the node's ML-DSA-65 key (06
//! §6.11). Before each TLS connection the wallet decides which key it expects
//! ([`NodeKeyStore::expect`]); during the handshake the key is checked and nothing is sent to a
//! node that presents another one; after a completed handshake the key is remembered
//! ([`NodeKeyStore::confirm`]). The rules, with `E` the endpoint, `F` the URL's fingerprint and
//! `R` the remembered record:
//!
//! - `F` given (a **pin**): the key must be `F`; a different `R` is replaced (the user's pin
//!   wins) and a notice says so ([`KeyNotice::Replaced`]).
//! - no `F`, `R` exists: the key must be `R`'s; another key **blocks**
//!   ([`NodeKeyError::Changed`]) until the user gives the new fingerprint.
//! - no `F`, no `R`: **first use**: any ML-DSA-65 key; it is remembered and announced
//!   ([`KeyNotice::FirstUse`]).
//! - a discovered or bootstrap entry ([`Pin::Advertised`]): as a pin, but `R` is never
//!   overwritten: if `R` holds another key the entry is refused without connecting.
//!
//! Records ([`NodeKeys`]) live in the plaintext settings file next to the node list (07
//! §7.10): krado-lite's `settings.json` per network, the CLI's and wallet-rpc's
//! `<wallet>.nodes.json`. [`NodeKeyStore::open`] reads them from a JSON object file at a path
//! of keys. Every change re-reads the records from the file and applies only itself, under a
//! lock shared by all processes ([`update_json_file`], which every writer of such a file uses),
//! so that two processes using one file (kd-wallet-cli and kd-wallet-rpc, two krado-lite
//! instances) never drop each other's records; the decision of [`NodeKeyStore::confirm`] is
//! taken on those records too. Files are replaced atomically (a freshly synchronized temporary
//! file, mode `0600` on Unix, and a rename). On Unix, also synchronize the containing directory
//! and its ancestors before using the pin (D328).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

pub use kd_tls::Fingerprint;
use serde_json::{Map, Value, json};

/// Records kept per network, at most.
pub const MAX_RECORDS: usize = 1024;
/// `last_used` is written back only when it moved by at least this much (seconds), so that a
/// wallet that reconnects often does not rewrite its settings file each time.
const LAST_USED_GRANULARITY: u64 = 3600;

/// Where a remembered key came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySource {
    /// The fingerprint in a URL the user gave.
    Url,
    /// Trust on first use.
    Tofu,
    /// Advertised with a discovered or bootstrap entry (07 §7.10).
    Advertised,
}

impl KeySource {
    /// The stored name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Url => "url",
            Self::Tofu => "tofu",
            Self::Advertised => "advertised",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "url" => Some(Self::Url),
            "tofu" => Some(Self::Tofu),
            "advertised" => Some(Self::Advertised),
            _ => None,
        }
    }
}

/// A remembered key of an endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRecord {
    /// The key's fingerprint.
    pub fp: Fingerprint,
    /// Unix time the key was first seen (or pinned).
    pub first_seen: u64,
    /// Unix time it was last used (coarse).
    pub last_used: u64,
    /// Where it came from.
    pub source: KeySource,
}

/// The remembered keys of one network: endpoint (`host:port`, lowercase, IPv6 in brackets) →
/// record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeKeys {
    records: BTreeMap<String, KeyRecord>,
}

impl NodeKeys {
    /// The records stored in `v` ([`NodeKeys::to_json`]); malformed entries are skipped, at
    /// most [`MAX_RECORDS`] are kept.
    pub fn from_json(v: &Value) -> Self {
        let mut k = Self::default();
        let Some(m) = v.as_object() else {
            return k;
        };
        for (e, r) in m {
            let fp = r
                .get("fp")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<Fingerprint>().ok());
            let source = r
                .get("source")
                .and_then(Value::as_str)
                .and_then(KeySource::parse);
            let (Some(fp), Some(source)) = (fp, source) else {
                continue;
            };
            if e.len() > 300 || k.records.len() >= MAX_RECORDS {
                continue;
            }
            let t = |key: &str| r.get(key).and_then(Value::as_u64).unwrap_or(0);
            k.records.insert(
                e.to_ascii_lowercase(),
                KeyRecord {
                    fp,
                    first_seen: t("first_seen"),
                    last_used: t("last_used"),
                    source,
                },
            );
        }
        k
    }

    /// The records for storing.
    pub fn to_json(&self) -> Value {
        let m: Map<String, Value> = self
            .records
            .iter()
            .map(|(e, r)| {
                (
                    e.clone(),
                    json!({
                        "fp": r.fp.to_string(),
                        "first_seen": r.first_seen,
                        "last_used": r.last_used,
                        "source": r.source.as_str(),
                    }),
                )
            })
            .collect();
        Value::Object(m)
    }

    /// The record of `endpoint`.
    pub fn get(&self, endpoint: &str) -> Option<&KeyRecord> {
        self.records.get(&endpoint.to_ascii_lowercase())
    }

    /// Every record, by endpoint.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &KeyRecord)> {
        self.records.iter().map(|(e, r)| (e.as_str(), r))
    }

    /// Number of records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// True without records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Forgets `endpoint`; true if it was remembered.
    pub fn forget(&mut self, endpoint: &str) -> bool {
        self.records
            .remove(&endpoint.to_ascii_lowercase())
            .is_some()
    }

    /// Remembers `r` for `endpoint`, making room if full: the least recently used advertised
    /// record first, then the least recently used of the rest.
    pub fn insert(&mut self, endpoint: &str, r: KeyRecord) {
        let e = endpoint.to_ascii_lowercase();
        if !self.records.contains_key(&e) && self.records.len() >= MAX_RECORDS {
            let victim = self
                .records
                .iter()
                .min_by_key(|(_, r)| (r.source != KeySource::Advertised, r.last_used))
                .map(|(e, _)| e.clone());
            if let Some(v) = victim {
                self.records.remove(&v);
            }
        }
        self.records.insert(e, r);
    }
}

/// How the wallet came by a node's URL: it decides how the key is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pin {
    /// A URL the user gave, with its fingerprint if it has one.
    User(Option<Fingerprint>),
    /// A discovered or bootstrap entry with its advertised fingerprint (07 §7.10).
    Advertised(Fingerprint),
}

/// Why a node's key is refused (07 §7.11).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum NodeKeyError {
    /// The wallet could not verify or update its local persistent key records.
    #[error(
        "cannot confirm the key of {endpoint}: local node key store: {detail}. No RPC request was sent over this connection"
    )]
    StoreUnavailable {
        /// The endpoint whose connection was refused.
        endpoint: String,
        /// The local storage error, not evidence of a peer fault.
        detail: String,
    },
    /// The key is not the fingerprint in the URL.
    #[error(
        "the node's key does not match the fingerprint in the URL\n node      {endpoint}\n \
         expected  {expected}\n presented {presented}\nNo RPC request was sent over this connection. Check \
         the URL; only a corrected fingerprint in the URL connects to it."
    )]
    UrlMismatch {
        /// The endpoint.
        endpoint: String,
        /// The URL's fingerprint.
        expected: Fingerprint,
        /// The node's key.
        presented: Fingerprint,
    },
    /// The key differs from the one remembered for this node: blocked.
    #[error(
        "WARNING: THE NODE'S KEY HAS CHANGED — CONNECTION REFUSED\n node      {endpoint}\n \
         expected  {expected} (first seen {})\n presented {presented}\nEither the operator \
         replaced the key, or someone is intercepting the connection. No RPC request was sent \
         over this connection. If the operator confirms the new key, give it in the URL: \
         https://{endpoint}#{presented}",
        format_day(*first_seen)
    )]
    Changed {
        /// The endpoint.
        endpoint: String,
        /// The remembered fingerprint.
        expected: Fingerprint,
        /// When it was first seen (Unix seconds).
        first_seen: u64,
        /// The node's key now.
        presented: Fingerprint,
    },
    /// A discovered or bootstrap entry whose advertised key is not the node's, or not the
    /// remembered one: the entry is skipped.
    #[error(
        "public node {endpoint}: the advertised key {advertised} {}; the node is skipped",
        match (presented, remembered) {
            (Some(p), _) => format!("is not the node's key {p}"),
            (None, Some((r, t))) => format!(
                "differs from the key remembered for it since {} ({r})",
                format_day(*t)
            ),
            (None, None) => "was refused".to_string(),
        }
    )]
    Advertised {
        /// The endpoint.
        endpoint: String,
        /// The entry's fingerprint.
        advertised: Fingerprint,
        /// The node's key, if the handshake got that far.
        presented: Option<Fingerprint>,
        /// The remembered key and its first-seen time, if that is the conflict.
        remembered: Option<(Fingerprint, u64)>,
    },
}

/// Something the user should be told about a node key (not an error).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyNotice {
    /// A node used for the first time without a fingerprint: its key is remembered from now
    /// on; verify it with the operator if possible.
    FirstUse {
        /// The endpoint.
        endpoint: String,
        /// Its key.
        fp: Fingerprint,
    },
    /// The URL's fingerprint replaced another remembered key.
    Replaced {
        /// The endpoint.
        endpoint: String,
        /// The key remembered before.
        old: Fingerprint,
        /// When that key was first seen.
        old_first_seen: u64,
        /// The pinned key now remembered.
        new: Fingerprint,
    },
}

impl std::fmt::Display for KeyNotice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FirstUse { endpoint, fp } => write!(
                f,
                "first connection to {endpoint}: its key {fp} is remembered from now on \
                 (verify it with the operator if you can)"
            ),
            Self::Replaced {
                endpoint,
                old,
                old_first_seen,
                new,
            } => write!(
                f,
                "the key of {endpoint} differs from the one first seen on {} ({old}); it \
                 matches the fingerprint you gave ({new}) and replaces it",
                format_day(*old_first_seen)
            ),
        }
    }
}

/// `YYYY-MM-DD` (UTC) of a Unix time.
pub fn format_day(t: u64) -> String {
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm), integers only.
    let days = i64::try_from(t / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The key a connection expects, decided before it opens ([`NodeKeyStore::expect`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expectation {
    /// The key the server must present (`None`: first use, any ML-DSA-65 key).
    pub expected: Option<Fingerprint>,
    /// The record remembered for the endpoint when the connection opened.
    pub remembered: Option<KeyRecord>,
}

#[derive(Debug)]
struct State {
    keys: NodeKeys,
    file: Option<(PathBuf, Vec<String>)>,
    notices: Vec<KeyNotice>,
    clock: fn() -> u64,
}

/// The remembered keys of a wallet, shared by its node connections, with the file they are
/// stored in (if any) and the notices for the user.
#[derive(Debug)]
pub struct NodeKeyStore {
    state: Mutex<State>,
}

impl NodeKeyStore {
    /// A store kept in memory only (a wallet without a settings file: keys are remembered for
    /// the life of the process).
    pub fn in_memory() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                keys: NodeKeys::default(),
                file: None,
                notices: Vec::new(),
                clock: unix_now,
            }),
        })
    }

    /// The records stored in the JSON object file `path` under the keys `at` (e.g.
    /// `["node_keys"]`, or `["mainnet", "node_keys"]`). Initial records are a display cache;
    /// connection confirmation always performs its own checked read under the file lock.
    pub fn open(path: &Path, at: &[&str]) -> Arc<Self> {
        let mut v = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .unwrap_or(Value::Null);
        for k in at {
            v = v.get(*k).cloned().unwrap_or(Value::Null);
        }
        Arc::new(Self {
            state: Mutex::new(State {
                keys: NodeKeys::from_json(&v),
                file: Some((
                    path.to_path_buf(),
                    at.iter().map(|s| (*s).to_string()).collect(),
                )),
                notices: Vec::new(),
                clock: unix_now,
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replace the clock (tests).
    pub fn set_clock(&self, clock: fn() -> u64) {
        self.lock().clock = clock;
    }

    /// A copy of the records.
    pub fn keys(&self) -> NodeKeys {
        self.lock().keys.clone()
    }

    /// The record of `endpoint`.
    pub fn get(&self, endpoint: &str) -> Option<KeyRecord> {
        self.lock().keys.get(endpoint).copied()
    }

    /// The notices since the last call (first uses, replaced keys), for the user.
    pub fn take_notices(&self) -> Vec<KeyNotice> {
        std::mem::take(&mut self.lock().notices)
    }

    /// Forgets the key of `endpoint` (the next connection is a first use); true if one was
    /// remembered.
    pub fn forget(&self, endpoint: &str) -> std::io::Result<bool> {
        let mut s = self.lock();
        with_records(&mut s, |k| {
            let gone = k.forget(endpoint);
            (gone, gone)
        })
    }

    /// Forgets the key of `endpoint` if it was remembered from the advertisement of the
    /// discovered entry `(endpoint, fp)`, which was dropped after its failures (07 §7.11): a
    /// record of another fingerprint (the genuine one, when a wrong one was gossiped) or of
    /// another source stays.
    pub fn forget_advertised(&self, endpoint: &str, fp: Fingerprint) {
        let mut s = self.lock();
        let _ = with_records(&mut s, |k| {
            let ours = k
                .get(endpoint)
                .is_some_and(|r| r.source == KeySource::Advertised && r.fp == fp);
            if ours {
                k.forget(endpoint);
            }
            ((), ours)
        });
    }

    /// The user accepts `fp` for `endpoint` (e.g. after a key change, confirmed with the
    /// operator): it replaces any remembered key, as a pin in a URL would.
    pub fn trust(&self, endpoint: &str, fp: Fingerprint) -> std::io::Result<()> {
        let mut s = self.lock();
        let now = (s.clock)();
        with_records(&mut s, |k| {
            k.insert(
                endpoint,
                KeyRecord {
                    fp,
                    first_seen: now,
                    last_used: now,
                    source: KeySource::Url,
                },
            );
            ((), true)
        })
    }

    /// The key a connection to `endpoint` must present, or the refusal of an advertised entry
    /// that conflicts with the remembered key (no connection is made then).
    pub fn expect(&self, endpoint: &str, pin: Pin) -> Result<Expectation, Box<NodeKeyError>> {
        let remembered = with_records(&mut self.lock(), |keys| {
            (keys.get(endpoint).copied(), false)
        })
        .map_err(|error| store_unavailable(endpoint, error))?;
        let expected = match pin {
            Pin::User(Some(f)) => Some(f),
            Pin::User(None) => remembered.map(|r| r.fp),
            Pin::Advertised(f) => {
                if let Some(r) = remembered.filter(|r| r.fp != f) {
                    return Err(Box::new(NodeKeyError::Advertised {
                        endpoint: endpoint.to_string(),
                        advertised: f,
                        presented: None,
                        remembered: Some((r.fp, r.first_seen)),
                    }));
                }
                Some(f)
            }
        };
        Ok(Expectation {
            expected,
            remembered,
        })
    }

    /// The refusal of a key `presented` that is not the expected one (the handshake failed).
    pub fn mismatch(
        &self,
        endpoint: &str,
        pin: Pin,
        exp: &Expectation,
        presented: Fingerprint,
    ) -> NodeKeyError {
        let endpoint = endpoint.to_string();
        match (pin, exp.remembered) {
            (Pin::User(Some(expected)), _) => NodeKeyError::UrlMismatch {
                endpoint,
                expected,
                presented,
            },
            (Pin::User(None), Some(r)) => NodeKeyError::Changed {
                endpoint,
                expected: r.fp,
                first_seen: r.first_seen,
                presented,
            },
            (Pin::Advertised(advertised), _) => NodeKeyError::Advertised {
                endpoint,
                advertised,
                presented: Some(presented),
                remembered: None,
            },
            // First use expects nothing, so nothing can mismatch; report it as a change.
            (Pin::User(None), None) => NodeKeyError::Changed {
                endpoint,
                expected: presented,
                first_seen: 0,
                presented,
            },
        }
    }

    /// A handshake with `endpoint` completed with the key `presented` (the expected one, or any
    /// on first use): remember it as the rules say, against the records as they are now (on
    /// disk, under the file lock). Another connection, or another process, may have remembered
    /// a key for `endpoint` since this connection's [`NodeKeyStore::expect`]: a different key
    /// is then refused like any key change (node audit 2026-11-15, L1), and only a URL pin
    /// replaces it. On refusal or failure to read or write the configured store, nothing
    /// may be sent on the connection.
    pub fn confirm(
        &self,
        endpoint: &str,
        pin: Pin,
        presented: Fingerprint,
    ) -> Result<(), Box<NodeKeyError>> {
        self.confirm_with_namespace(endpoint, pin, presented, sync_settings_namespace)
    }

    fn confirm_with_namespace(
        &self,
        endpoint: &str,
        pin: Pin,
        presented: Fingerprint,
        sync_namespace: impl FnOnce(&Path) -> std::io::Result<()>,
    ) -> Result<(), Box<NodeKeyError>> {
        let mut s = self.lock();
        let now = (s.clock)();
        let fresh = |source| KeyRecord {
            fp: presented,
            first_seen: now,
            last_used: now,
            source,
        };
        let out = with_records_namespace(&mut s, true, sync_namespace, |k| {
            let (rec, notice) = match (k.get(endpoint).copied(), pin) {
                (Some(r), _) if r.fp == presented => {
                    if now.saturating_sub(r.last_used) < LAST_USED_GRANULARITY {
                        return (Ok(None), false);
                    }
                    (
                        KeyRecord {
                            last_used: now,
                            ..r
                        },
                        None,
                    )
                }
                // The user's pin (the handshake checked `presented` against it) replaces
                // another remembered key.
                (Some(r), Pin::User(Some(_))) => (
                    fresh(KeySource::Url),
                    Some(KeyNotice::Replaced {
                        endpoint: endpoint.to_string(),
                        old: r.fp,
                        old_first_seen: r.first_seen,
                        new: presented,
                    }),
                ),
                // A key remembered meanwhile: this connection's key changed it.
                (Some(r), Pin::User(None)) => {
                    return (
                        Err(Box::new(NodeKeyError::Changed {
                            endpoint: endpoint.to_string(),
                            expected: r.fp,
                            first_seen: r.first_seen,
                            presented,
                        })),
                        false,
                    );
                }
                // Gossip never overwrites a remembered key.
                (Some(r), Pin::Advertised(advertised)) => {
                    return (
                        Err(Box::new(NodeKeyError::Advertised {
                            endpoint: endpoint.to_string(),
                            advertised,
                            presented: None,
                            remembered: Some((r.fp, r.first_seen)),
                        })),
                        false,
                    );
                }
                (None, Pin::User(Some(_))) => (fresh(KeySource::Url), None),
                (None, Pin::User(None)) => (
                    fresh(KeySource::Tofu),
                    Some(KeyNotice::FirstUse {
                        endpoint: endpoint.to_string(),
                        fp: presented,
                    }),
                ),
                (None, Pin::Advertised(_)) => (fresh(KeySource::Advertised), None),
            };
            k.insert(endpoint, rec);
            (Ok(notice), true)
        })
        .map_err(|e| store_unavailable(endpoint, e))??;
        if let Some(n) = out {
            s.notices.push(n);
        }
        Ok(())
    }
}

/// Applies `f` to the records of `s` and stores them. With a file, `f` sees the records as
/// they are on disk, re-read under the file lock ([`FileLock`]), and they are written back if
/// it returns true, so that records other processes wrote meanwhile are kept. A configured
/// file is authoritative; an I/O or decoding failure does not fall back to the memory cache.
fn with_records<R>(
    s: &mut State,
    f: impl FnOnce(&mut NodeKeys) -> (R, bool),
) -> std::io::Result<R> {
    with_records_namespace(s, false, sync_settings_namespace, f)
}

fn with_records_namespace<R>(
    s: &mut State,
    check_existing: bool,
    sync_namespace: impl FnOnce(&Path) -> std::io::Result<()>,
    f: impl FnOnce(&mut NodeKeys) -> (R, bool),
) -> std::io::Result<R> {
    let Some((path, at)) = s.file.clone() else {
        let (r, _) = f(&mut s.keys);
        return Ok(r);
    };
    let _lock = FileLock::acquire(&path)?;
    let mut root = read_json_object(&path, s.keys.is_empty())?;
    let mut k = read_key_records(&root, &at)?;
    let (r, changed) = f(&mut k);
    if changed {
        set_value_at(&mut root, &at, k.to_json());
        replace_json_file(&path, &root)?;
    }
    if changed || check_existing {
        // A visible replacement after a failed directory sync is not yet a durable pin.
        sync_namespace(&path)?;
    }
    s.keys = k;
    Ok(r)
}

fn store_unavailable(endpoint: &str, error: std::io::Error) -> Box<NodeKeyError> {
    Box::new(NodeKeyError::StoreUnavailable {
        endpoint: endpoint.to_string(),
        detail: error.to_string(),
    })
}

fn invalid_store(detail: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, detail)
}

fn read_key_records(root: &Value, at: &[String]) -> std::io::Result<NodeKeys> {
    let mut cur = root;
    for key in at {
        let map = cur
            .as_object()
            .ok_or_else(|| invalid_store("node key path is not an object"))?;
        let Some(value) = map.get(key) else {
            return Ok(NodeKeys::default());
        };
        cur = value;
    }
    let map = cur
        .as_object()
        .ok_or_else(|| invalid_store("node key records are not an object"))?;
    let records = NodeKeys::from_json(cur);
    if records.len() != map.len() {
        return Err(invalid_store(
            "invalid, duplicate or excess node key records",
        ));
    }
    Ok(records)
}

/// Sets the value under the keys `at` of `root`, creating objects on the way.
fn set_value_at(root: &mut Value, at: &[String], value: Value) {
    let mut cur: &mut Value = root;
    for k in at {
        if !cur.is_object() {
            *cur = Value::Object(Map::new());
        }
        let Some(m) = cur.as_object_mut() else {
            return;
        };
        cur = m.entry(k.clone()).or_insert(Value::Null);
    }
    *cur = value;
}

/// How long a caller waits for another owner's lock on a settings file.
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// Stable sibling lock, released by closing the handle, never by unlinking the path (D267).
struct FileLock {
    _owner: redb::Database,
}

impl FileLock {
    fn acquire(file: &Path) -> std::io::Result<Self> {
        if let Some(dir) = file.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let mut path = file.as_os_str().to_owned();
        path.push(".lock");
        let path = PathBuf::from(path);
        let start = Instant::now();
        loop {
            match crate::db::try_file_owner(&path) {
                Ok(owner) => return Ok(Self { _owner: owner }),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if start.elapsed() >= LOCK_WAIT {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("{} is held by another process", path.display()),
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// A missing file may initialize a new store; malformed or unreadable is never empty.
fn read_json_object(path: &Path, missing_ok: bool) -> std::io::Result<Value> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if missing_ok && e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Value::Object(Map::new()));
        }
        Err(e) => return Err(e),
    };
    let root: Value = serde_json::from_str(&text)
        .map_err(|_| invalid_store("the settings file is not valid JSON"))?;
    if !root.is_object() {
        return Err(invalid_store("the settings file is not a JSON object"));
    }
    Ok(root)
}

/// Synchronize the directory entry for the settings file and for any directories created
/// while acquiring the store lock. Sync leaf to root so that the child update comes first.
#[cfg(unix)]
fn sync_settings_namespace(path: &Path) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent = std::fs::canonicalize(parent)?;
    for directory in parent.ancestors() {
        std::fs::File::open(directory)?.sync_all()?;
    }
    Ok(())
}

/// The existing atomic replacement remains on other platforms. This adds no durability
/// guarantee for the directory entries there; native Windows validation is pending.
#[cfg(not(unix))]
fn sync_settings_namespace(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

/// Replaces `path` with `root` atomically: a fresh temporary file next to it (created
/// exclusively, so that it never keeps the mode of a leftover one; `0600` on Unix), synced,
/// then a rename. The caller follows with the settings namespace barrier under the lock.
fn replace_json_file(path: &Path, root: &Value) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(root.to_string().as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

/// Read-modify-write of a JSON settings file: reads `path` (a missing new file initializes `{}`),
/// applies `f` to the value, and replaces the file ([`replace_json_file`]) with the same
/// namespace barrier, all under the file's lock. Writers of a file that also holds node
/// keys (the node list, krado-lite's settings) use it too, so that no writer drops another's
/// part.
pub fn update_json_file(path: &Path, f: impl FnOnce(&mut Value)) -> std::io::Result<()> {
    let _lock = FileLock::acquire(path)?;
    let mut root = read_json_object(path, true)?;
    f(&mut root);
    replace_json_file(path, &root)?;
    sync_settings_namespace(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fp(b: u8) -> Fingerprint {
        Fingerprint([b; 32])
    }

    #[test]
    fn the_rules_of_07_7_11() {
        let s = NodeKeyStore::in_memory();
        s.set_clock(|| 1_800_000_000);
        let e = "203.0.113.7:18481";
        // First use: anything, remembered as tofu, announced.
        let x = s.expect(e, Pin::User(None)).expect("first use");
        assert_eq!(x.expected, None);
        s.confirm(e, Pin::User(None), fp(1)).expect("confirm");
        assert_eq!(
            s.get(e).map(|r| (r.fp, r.source)),
            Some((fp(1), KeySource::Tofu))
        );
        assert!(matches!(
            &s.take_notices()[..],
            [KeyNotice::FirstUse { .. }]
        ));
        // Remembered: exactly that key; another one is a change that blocks.
        let x = s.expect(e, Pin::User(None)).expect("known");
        assert_eq!(x.expected, Some(fp(1)));
        assert!(matches!(
            s.mismatch(e, Pin::User(None), &x, fp(2)),
            NodeKeyError::Changed { expected, presented, .. } if expected == fp(1) && presented == fp(2)
        ));
        // A URL pin wins and replaces the record, with a notice.
        let x = s.expect(e, Pin::User(Some(fp(2)))).expect("pin");
        assert_eq!(x.expected, Some(fp(2)));
        s.confirm(e, Pin::User(Some(fp(2))), fp(2))
            .expect("confirm");
        assert_eq!(
            s.get(e).map(|r| (r.fp, r.source)),
            Some((fp(2), KeySource::Url))
        );
        assert!(
            matches!(&s.take_notices()[..], [KeyNotice::Replaced { old, new, .. }] if *old == fp(1) && *new == fp(2))
        );
        assert!(matches!(
            s.mismatch(e, Pin::User(Some(fp(2))), &x, fp(3)),
            NodeKeyError::UrlMismatch { .. }
        ));
        // An advertised entry never overwrites a remembered key: refused without connecting.
        let refused = s.expect(e, Pin::Advertised(fp(3))).expect_err("conflict");
        assert!(matches!(
            *refused,
            NodeKeyError::Advertised {
                remembered: Some(_),
                ..
            }
        ));
        let x = s.expect(e, Pin::Advertised(fp(2))).expect("same key");
        assert_eq!(x.expected, Some(fp(2)));
        // A new advertised entry is remembered as advertised and forgotten with its entry.
        let d = "198.51.100.1:18481";
        s.confirm(d, Pin::Advertised(fp(4)), fp(4))
            .expect("confirm");
        assert_eq!(s.get(d).map(|r| r.source), Some(KeySource::Advertised));
        s.forget_advertised(e, fp(2));
        assert!(
            s.get(e).is_some(),
            "a pinned key is not forgotten with gossip"
        );
        // Node audit 2026-11-15, L2: a failing entry with another fingerprint does not forget
        // the record of the genuine one.
        s.forget_advertised(d, fp(5));
        assert_eq!(s.get(d).map(|r| r.fp), Some(fp(4)));
        s.forget_advertised(d, fp(4));
        assert!(s.get(d).is_none());
        assert!(s.take_notices().is_empty());
    }

    /// Node audit 2026-11-15, L1: two connections to one endpoint both start as a first use;
    /// the second completes with another key after the first remembered its own. Before, the
    /// second replaced the record and labelled it a user pin; now it is a key change, refused.
    #[test]
    fn a_first_use_race_does_not_replace_the_remembered_key() {
        let s = NodeKeyStore::in_memory();
        let e = "203.0.113.9:18481";
        let a = s.expect(e, Pin::User(None)).expect("first use");
        let b = s.expect(e, Pin::User(None)).expect("first use");
        assert_eq!((a.expected, b.expected), (None, None));
        s.confirm(e, Pin::User(None), fp(1)).expect("first");
        let err = s
            .confirm(e, Pin::User(None), fp(2))
            .expect_err("second key");
        assert!(matches!(
            *err,
            NodeKeyError::Changed { expected, presented, .. } if expected == fp(1) && presented == fp(2)
        ));
        assert_eq!(
            s.get(e).map(|r| (r.fp, r.source)),
            Some((fp(1), KeySource::Tofu))
        );
        // The same race for an advertised entry: refused, the record stays.
        let d = "198.51.100.9:18481";
        s.confirm(d, Pin::User(None), fp(3)).expect("first");
        assert!(matches!(
            *s.confirm(d, Pin::Advertised(fp(4)), fp(4))
                .expect_err("advertised"),
            NodeKeyError::Advertised {
                remembered: Some(_),
                ..
            }
        ));
        assert_eq!(s.get(d).map(|r| r.fp), Some(fp(3)));
        // A URL pin still replaces it.
        s.confirm(e, Pin::User(Some(fp(2))), fp(2)).expect("pin");
        assert_eq!(s.get(e).map(|r| r.source), Some(KeySource::Url));
    }

    /// Node audit 2026-11-15, L3: two processes (two stores) on one file each wrote their whole
    /// in-memory map, dropping the other's records; and a leftover `.tmp` file kept its mode.
    #[test]
    fn stores_sharing_a_file_keep_each_others_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("w.nodes.json");
        let a = NodeKeyStore::open(&path, &["node_keys"]);
        let b = NodeKeyStore::open(&path, &["node_keys"]);
        a.confirm("10.0.0.1:1", Pin::User(None), fp(1)).expect("a");
        b.confirm("10.0.0.2:1", Pin::User(None), fp(2)).expect("b");
        // `b` decided on the file: a's key for 10.0.0.1 is a change for it too.
        assert!(b.confirm("10.0.0.1:1", Pin::User(None), fp(9)).is_err());
        a.forget("10.0.0.9:1").expect("forget nothing");
        let c = NodeKeyStore::open(&path, &["node_keys"]);
        assert_eq!(c.get("10.0.0.1:1").map(|r| r.fp), Some(fp(1)));
        assert_eq!(c.get("10.0.0.2:1").map(|r| r.fp), Some(fp(2)));
        assert!(dir.path().join("w.nodes.json.lock").is_file());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let tmp = dir.path().join("w.nodes.json.tmp");
            std::fs::write(&tmp, b"x").expect("leftover");
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            a.trust("10.0.0.3:1", fp(3)).expect("trust");
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        a.trust("10.0.0.4:1", fp(4))
            .expect("same lock can be reacquired");
    }

    #[cfg(unix)]
    #[test]
    fn old_mtime_does_not_transfer_a_live_pin_store_lock() {
        let dir = tempfile::tempdir().expect("lock directory");
        let path = dir.path().join("nodes.json");
        let lock = dir.path().join("nodes.json.lock");
        let held = FileLock::acquire(&path).expect("first owner");
        let f = std::fs::File::options()
            .write(true)
            .open(&lock)
            .expect("metadata handle");
        f.set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .expect("old mtime");
        drop(f);
        assert!(matches!(crate::db::try_file_owner(&lock), Err(error)
            if error.kind() == std::io::ErrorKind::WouldBlock));
        drop(held);
        assert!(lock.is_file());
        let _next = FileLock::acquire(&path).expect("lock released by closing");
    }

    #[test]
    fn tls_expectation_uses_a_pin_changed_by_another_store() {
        let dir = tempfile::tempdir().expect("settings directory");
        let path = dir.path().join("nodes.json");
        let endpoint = "10.0.0.1:1";
        let stale = NodeKeyStore::open(&path, &["node_keys"]);
        stale.trust(endpoint, fp(1)).expect("initial pin");
        let fresh = NodeKeyStore::open(&path, &["node_keys"]);
        fresh.trust(endpoint, fp(2)).expect("changed pin");
        assert_eq!(stale.get(endpoint).expect("old cache").fp, fp(1));
        assert_eq!(
            stale
                .expect(endpoint, Pin::User(None))
                .expect("fresh pin")
                .expected,
            Some(fp(2))
        );
        assert_eq!(
            stale
                .expect(endpoint, Pin::Advertised(fp(2)))
                .expect("current advertisement")
                .expected,
            Some(fp(2))
        );
        assert!(stale.expect(endpoint, Pin::Advertised(fp(1))).is_err());
        std::fs::write(&path, b"{").expect("test: malformed settings");
        assert!(matches!(
            *stale
                .expect(endpoint, Pin::User(None))
                .expect_err("no cached fallback"),
            NodeKeyError::StoreUnavailable { .. }
        ));
    }

    #[test]
    fn a_persistent_lock_or_write_failure_does_not_publish_first_use() {
        let dir = tempfile::tempdir().expect("settings dir");
        let bad_parent = dir.path().join("not-a-directory");
        std::fs::write(&bad_parent, b"fixture").expect("regular file");
        let path = dir.path().join("settings.json");
        let temp_path = dir.path().join("settings.json.tmp");
        std::fs::create_dir(&temp_path).expect("block the write");
        let e = "192.0.2.1:12000";
        for path in [bad_parent.join("settings.json"), path.clone()] {
            let keys = NodeKeyStore::open(&path, &["node_keys"]);
            assert!(matches!(
                *keys
                    .confirm(e, Pin::User(None), fp(1))
                    .expect_err("local failure"),
                NodeKeyError::StoreUnavailable { .. }
            ));
            assert!(keys.keys().is_empty());
            assert!(keys.take_notices().is_empty());
            assert!(!path.is_file());
        }
        std::fs::remove_dir(&temp_path).expect("restore the write path");
        let keys = NodeKeyStore::open(&path, &["node_keys"]);
        keys.confirm(e, Pin::User(None), fp(1)).expect("first use");
        assert_eq!(keys.get(e).expect("record").fp, fp(1));
        assert_eq!(keys.take_notices().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn an_uncertain_pin_commit_requires_the_namespace_barrier_again() {
        let dir = tempfile::tempdir().expect("settings root");
        let parent = dir.path().join("created").join("by-lock-open");
        let path = parent.join("nodes.json");
        let endpoint = "192.0.2.1:12000";
        let keys = NodeKeyStore::open(&path, &["node_keys"]);
        keys.set_clock(|| 1_800_000_000);
        assert!(!parent.exists());
        assert_eq!(
            keys.expect(endpoint, Pin::User(None))
                .expect("open lock")
                .expected,
            None
        );
        assert!(parent.is_dir());

        for _ in 0..2 {
            let error = keys
                .confirm_with_namespace(endpoint, Pin::User(None), fp(1), |visible| {
                    assert_eq!(visible, path.as_path());
                    assert!(visible.is_file());
                    Err(std::io::Error::other("fixture: namespace sync failed"))
                })
                .expect_err("a visible pin is not yet a durable pin");
            assert!(matches!(*error, NodeKeyError::StoreUnavailable { .. }));
            assert!(keys.get(endpoint).is_none());
            assert!(keys.take_notices().is_empty());
        }
        keys.confirm(endpoint, Pin::User(None), fp(1))
            .expect("durable retry");
        let reopened = NodeKeyStore::open(&path, &["node_keys"]);
        assert_eq!(
            reopened
                .expect(endpoint, Pin::User(None))
                .expect("pin")
                .expected,
            Some(fp(1))
        );
    }

    #[test]
    fn an_invalid_persistent_record_is_not_replaced_with_first_use() {
        let dir = tempfile::tempdir().expect("settings dir");
        let path = dir.path().join("settings.json");
        let e = "192.0.2.1:12000";
        let keys = NodeKeyStore::open(&path, &["node_keys"]);
        keys.trust(e, fp(1)).expect("valid settings");
        let valid = std::fs::read(&path).expect("settings");
        let invalid = json!({"node_keys": {(e): {"fp": "invalid", "source": "url"}}}).to_string();
        std::fs::write(&path, &invalid).expect("local malformed record fixture");
        assert!(matches!(
            *keys
                .confirm(e, Pin::User(None), fp(1))
                .expect_err("local failure"),
            NodeKeyError::StoreUnavailable { .. }
        ));
        assert_eq!(keys.get(e).expect("last known").fp, fp(1));
        assert!(keys.take_notices().is_empty());
        assert_eq!(std::fs::read_to_string(&path).expect("read"), invalid);
        std::fs::write(&path, b"{").expect("local damaged settings fixture");
        assert!(update_json_file(&path, |_| panic!("do not update corrupt settings")).is_err());
        assert_eq!(std::fs::read(&path).expect("read"), b"{");
        std::fs::write(&path, valid).expect("repair input");
        keys.confirm(e, Pin::User(None), fp(1))
            .expect("valid retry");
    }

    #[test]
    fn records_are_bounded_and_stored_next_to_other_settings() {
        let mut k = NodeKeys::default();
        for i in 0..MAX_RECORDS {
            let src = if i == 5 {
                KeySource::Advertised
            } else {
                KeySource::Url
            };
            k.insert(
                &format!("10.0.{}.{}:1", i / 256, i % 256),
                KeyRecord {
                    fp: fp(1),
                    first_seen: 0,
                    last_used: 100 + i as u64,
                    source: src,
                },
            );
        }
        k.insert(
            "new.onion:1",
            KeyRecord {
                fp: fp(2),
                first_seen: 0,
                last_used: 0,
                source: KeySource::Tofu,
            },
        );
        assert_eq!(k.len(), MAX_RECORDS);
        assert!(
            k.get("10.0.0.5:1").is_none(),
            "the advertised record makes room first"
        );
        assert_eq!(NodeKeys::from_json(&k.to_json()), k);
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("settings.json");
        std::fs::write(&path, r#"{"devnet":{"node":"x","node_keys":{}},"other":1}"#)
            .expect("write");
        let s = NodeKeyStore::open(&path, &["devnet", "node_keys"]);
        s.confirm("[2001:db8::1]:5", Pin::User(None), fp(9))
            .expect("confirm");
        let v: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("read")).expect("json");
        assert_eq!(v["other"], json!(1));
        assert_eq!(v["devnet"]["node"], json!("x"));
        assert_eq!(
            v["devnet"]["node_keys"]["[2001:db8::1]:5"]["fp"],
            json!(fp(9).to_string())
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let again = NodeKeyStore::open(&path, &["devnet", "node_keys"]);
        assert_eq!(again.get("[2001:DB8::1]:5").map(|r| r.fp), Some(fp(9)));
        assert_eq!(format_day(0), "1970-01-01");
        assert_eq!(format_day(1_800_000_000), "2027-01-15");
    }
}
