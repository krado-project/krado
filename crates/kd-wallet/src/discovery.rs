//! Finding public nodes and cross-checking the tip (spec 07 §7.10, D136).
//!
//! A light wallet either uses a node the user pins (a URL and maybe a proxy; nothing here
//! applies then) or, by default, public nodes:
//!
//! * [`bootstrap`]: the compiled-in per-network list of public RPC endpoints ([`BOOTSTRAP_MAINNET`],
//!   [`BOOTSTRAP_TESTNET`], [`BOOTSTRAP_DEVNET`]; empty until the launch of that network);
//! * [`NodeList`]: the bootstrap entries and the endpoints learned from nodes
//!   (`get_public_nodes`, 06 §6.8), stored by the front end with its settings
//!   ([`NodeList::to_json`]); discovered entries are dropped after [`MAX_FAILS`] consecutive
//!   failures. Every entry carries the fingerprint of the node's RPC key (`host:port#kdn1…`,
//!   D162) and is used only with it: the URL is `https://host:port#kdn1…` and the key is
//!   checked as an advertised pin (07 §7.11, [`crate::nodekeys::Pin::Advertised`]);
//! * [`Discovery`]: picks a node at random, falls back to others when it fails, asks for more
//!   endpoints when few are left, and before syncing (every [`CROSS_CHECK_SECS`] and whenever
//!   it changes node) compares the tips of [`CROSS_CHECK_NODES`] nodes ([`CrossCheck`]).
//!
//! **The cross-check.** If the nodes report different tips, the wallet syncs from each of
//! them. Its sync checks every header (proof of work, header rules) and moves to another branch
//! only if that branch has strictly more cumulative work (07 §7.1, 05 §5.5), so it ends on the
//! chain with the most work among those offered. Nodes whose tip is not on that chain, or that
//! are more than [`MAX_LAG`] blocks behind it, are reported and not used.
//!
//! **Proxy rule.** Onion endpoints are reached only through a SOCKS5 proxy, never directly
//! (the HTTP client refuses an onion host without one, [`crate::http::is_anonymity_host`]).
//! Without a configured proxy the front end may look for a local Tor ([`detect_tor`]: port
//! 9050, then 9150); without any, onion endpoints are unusable.
//!
//! **Trust model** (07 §7.10): the cross-check makes a stale or minority branch, or hidden
//! newer blocks, visible as long as one of the nodes asked is honest and up to date. It does not
//! protect against nodes that are all controlled by one adversary, a hash-rate majority, a node
//! that withholds mempool transactions or lies about the fee floor (bounded by the fee cap), or
//! the metadata every node learns. With proof-of-work checking off, the work comparison trusts
//! the nodes' headers.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use serde_json::{Value, json};

use crate::error::{Result, WalletError};
use crate::node::NodeClient;
use crate::nodekeys::{NodeKeyError, NodeKeyStore};
use crate::scan::SyncReport;
use crate::wallet::Wallet;

/// Public RPC endpoints of mainnet built into every release (`host:port#kdn1…`: an onion host
/// or an IP literal, no DNS names, and the fingerprint of the node's RPC key, D162). Empty
/// until the launch: the operators' onion addresses and fingerprints go here.
pub const BOOTSTRAP_MAINNET: &[&str] = &[];
/// Public RPC endpoints of the testnet built into every release (see [`BOOTSTRAP_MAINNET`]).
/// Empty until the testnet launches.
pub const BOOTSTRAP_TESTNET: &[&str] = &[];
/// Public RPC endpoints of the public devnet (see [`BOOTSTRAP_MAINNET`]); empty.
pub const BOOTSTRAP_DEVNET: &[&str] = &[];

/// Discovered entries kept, at most.
pub const MAX_DISCOVERED: usize = 64;
/// Consecutive failures after which a discovered entry is forgotten.
pub const MAX_FAILS: u32 = 3;
/// Below this many usable entries the wallet asks a node for more.
pub const MIN_USABLE: usize = 8;
/// Otherwise it asks at most this often (seconds).
pub const REFRESH_SECS: u64 = 6 * 3600;
/// Nodes tried per connection attempt, at most.
pub const MAX_TRIES: usize = 8;
/// Nodes whose tips are compared (the current one included).
pub const CROSS_CHECK_NODES: usize = 3;
/// Interval of the cross-check (seconds); it also runs whenever the node changes.
pub const CROSS_CHECK_SECS: u64 = 600;
/// A node more than this many blocks behind the best chain is stale.
pub const MAX_LAG: u64 = 2;
/// Endpoints asked for per `get_public_nodes` call.
pub const DISCOVERY_LIMIT: usize = 32;
/// Local Tor SOCKS ports probed when no proxy is configured: the Tor daemon, Tor Browser.
pub const TOR_PORTS: [&str; 2] = ["127.0.0.1:9050", "127.0.0.1:9150"];

/// The bootstrap list of a network (`mainnet`, `testnet`, `devnet`).
pub fn bootstrap(network: &str) -> &'static [&'static str] {
    match network {
        "mainnet" => BOOTSTRAP_MAINNET,
        "testnet" => BOOTSTRAP_TESTNET,
        "devnet" => BOOTSTRAP_DEVNET,
        _ => &[],
    }
}

/// True for a publicly routable IP address (no loopback, private, link-local, shared,
/// documentation, multicast, broadcast, unspecified or reserved address).
fn routable_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_loopback()
                || v.is_private()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_documentation()
                || v.is_unspecified()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || v.to_ipv4_mapped()
                    .is_some_and(|m| !routable_ip(IpAddr::V4(m))))
        }
    }
}

/// The node URL (`https://host:port#kdn1…`) of an entry `host:port#kdn1…` received from a node
/// or listed in the bootstrap list, if the wallet may use it: an onion host (`[a-z0-9.-]`,
/// ending in `.onion`) or an IP literal (routable unless `allow_private`, i.e. on a devnet),
/// with a port, and a valid fingerprint (D162). DNS names (a lookup would leak outside the
/// proxy), entries without a fingerprint and anything else are refused.
pub fn endpoint_url(s: &str, allow_private: bool) -> Option<String> {
    let s = s.trim();
    if s.len() > 300 {
        return None;
    }
    let (s, fp) = s.split_once('#')?;
    let fp = fp.parse::<kd_tls::Fingerprint>().ok()?;
    if let Ok(sa) = s.parse::<SocketAddr>() {
        if sa.port() == 0 || !(allow_private || routable_ip(sa.ip())) {
            return None;
        }
        return Some(format!("https://{sa}#{fp}"));
    }
    let (host, port) = s.rsplit_once(':')?;
    let host = host.to_ascii_lowercase();
    let port: u16 = port
        .parse()
        .ok()
        .filter(|p| *p != 0 && !port.starts_with('0'))?;
    let ok = host.len() > ".onion".len()
        && host.ends_with(".onion")
        && host
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.');
    ok.then(|| format!("https://{host}:{port}#{fp}"))
}

/// The host of a node URL `https://host:port#…` or `http://host:port` (for display; IPv6
/// keeps its brackets).
pub fn url_host(url: &str) -> &str {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .unwrap_or(url);
    let rest = rest.split('#').next().unwrap_or(rest);
    let hostport = rest.split('/').next().unwrap_or(rest);
    match hostport.rfind(':') {
        Some(i) if !hostport.ends_with(']') => &hostport[..i],
        _ => hostport,
    }
}

/// True for an onion node URL (reachable only through a SOCKS5 proxy).
pub fn is_onion_url(url: &str) -> bool {
    crate::http::is_anonymity_host(url_host(url))
}

/// One known node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownNode {
    /// `https://host:port#kdn1…`.
    pub url: String,
    /// Consecutive failures.
    pub fails: u32,
    /// From the compiled-in bootstrap list (never forgotten, not stored).
    pub bootstrap: bool,
}

/// The wallet's list of public nodes (07 §7.10): the bootstrap entries and up to
/// [`MAX_DISCOVERED`] discovered ones.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeList {
    nodes: Vec<KnownNode>,
    /// Unix time of the last successful discovery request.
    refreshed: u64,
    allow_private: bool,
}

impl NodeList {
    /// The bootstrap entries of `network`.
    pub fn new(network: &str) -> Self {
        let allow_private = network == "devnet";
        let mut l = Self {
            nodes: Vec::new(),
            refreshed: 0,
            allow_private,
        };
        for e in bootstrap(network) {
            if let Some(url) = endpoint_url(e, allow_private)
                && !l.contains(&url)
            {
                l.nodes.push(KnownNode {
                    url,
                    fails: 0,
                    bootstrap: true,
                });
            }
        }
        l
    }

    /// The bootstrap entries of `network` and the discovered entries stored in `v`
    /// ([`NodeList::to_json`]); malformed entries are skipped.
    pub fn from_json(network: &str, v: &Value) -> Self {
        let mut l = Self::new(network);
        l.refreshed = v.get("refreshed").and_then(Value::as_u64).unwrap_or(0);
        for e in v
            .get("nodes")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
        {
            let Some(url) = e
                .get("url")
                .and_then(Value::as_str)
                .and_then(|u| u.strip_prefix("https://"))
                .and_then(|hp| endpoint_url(hp, l.allow_private))
            else {
                continue;
            };
            let fails = e
                .get("fails")
                .and_then(Value::as_u64)
                .and_then(|f| u32::try_from(f).ok())
                .unwrap_or(0)
                .min(MAX_FAILS - 1);
            if !l.contains(&url) && l.discovered() < MAX_DISCOVERED {
                l.nodes.push(KnownNode {
                    url,
                    fails,
                    bootstrap: false,
                });
            }
        }
        l
    }

    /// The discovered entries (the bootstrap list is compiled in), for storing.
    pub fn to_json(&self) -> Value {
        json!({
            "refreshed": self.refreshed,
            "nodes": self.nodes.iter().filter(|n| !n.bootstrap)
                .map(|n| json!({"url": n.url, "fails": n.fails}))
                .collect::<Vec<_>>(),
        })
    }

    /// Every entry.
    pub fn nodes(&self) -> &[KnownNode] {
        &self.nodes
    }

    fn contains(&self, url: &str) -> bool {
        self.nodes.iter().any(|n| n.url == url)
    }

    fn discovered(&self) -> usize {
        self.nodes.iter().filter(|n| !n.bootstrap).count()
    }

    /// Adds a discovered entry by URL or `host:port#kdn1…` (tests and manual additions).
    pub fn add(&mut self, endpoint: &str) -> bool {
        let hp = endpoint.strip_prefix("https://").unwrap_or(endpoint);
        let Some(url) = endpoint_url(hp, self.allow_private) else {
            return false;
        };
        if self.contains(&url) || self.discovered() >= MAX_DISCOVERED {
            return false;
        }
        self.nodes.push(KnownNode {
            url,
            fails: 0,
            bootstrap: false,
        });
        true
    }

    /// Merges endpoints from `get_public_nodes` (untrusted strings); returns how many were
    /// new. When the list is full, a new entry replaces a discovered entry that has failed.
    pub fn merge(&mut self, endpoints: &[String]) -> usize {
        let mut added = 0;
        for e in endpoints.iter().take(crate::node::MAX_PUBLIC_NODES_REPLY) {
            let Some(url) = endpoint_url(e, self.allow_private) else {
                continue;
            };
            if self.contains(&url) {
                continue;
            }
            if self.discovered() >= MAX_DISCOVERED {
                let Some(i) = self
                    .nodes
                    .iter()
                    .enumerate()
                    .filter(|(_, n)| !n.bootstrap && n.fails > 0)
                    .max_by_key(|(_, n)| n.fails)
                    .map(|(i, _)| i)
                else {
                    continue;
                };
                self.nodes.remove(i);
            }
            self.nodes.push(KnownNode {
                url,
                fails: 0,
                bootstrap: false,
            });
            added += 1;
        }
        added
    }

    /// A request to `url` worked.
    pub fn mark_ok(&mut self, url: &str) -> bool {
        self.nodes
            .iter_mut()
            .find(|n| n.url == url)
            .is_some_and(|n| std::mem::take(&mut n.fails) != 0)
    }

    /// A request to `url` failed; a discovered entry is forgotten after [`MAX_FAILS`]
    /// consecutive failures. Returns true if it was forgotten now.
    pub fn mark_failed(&mut self, url: &str) -> bool {
        if let Some(n) = self.nodes.iter_mut().find(|n| n.url == url) {
            n.fails = n.fails.saturating_add(1);
        }
        let before = self.nodes.len();
        self.nodes.retain(|n| n.bootstrap || n.fails < MAX_FAILS);
        self.nodes.len() < before
    }

    /// The entries the wallet can reach: onion entries only through a proxy.
    pub fn usable(&self, have_proxy: bool) -> Vec<&KnownNode> {
        self.nodes
            .iter()
            .filter(|n| have_proxy || !is_onion_url(&n.url))
            .collect()
    }
}

/// `true` if a SOCKS5 server (without authentication) answers at `addr` within `timeout`.
pub fn probe_socks5(addr: &str, timeout: Duration) -> bool {
    let Some(sa) = addr.to_socket_addrs().ok().and_then(|mut a| a.next()) else {
        return false;
    };
    let Ok(mut s) = TcpStream::connect_timeout(&sa, timeout) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let mut reply = [0u8; 2];
    s.write_all(&[5, 1, 0]).is_ok() && s.read_exact(&mut reply).is_ok() && reply == [5, 0]
}

/// A local Tor client's SOCKS proxy (`socks5h://127.0.0.1:9050`, else `…:9150` of Tor
/// Browser), if one answers a SOCKS5 greeting (07 §7.10).
pub fn detect_tor() -> Option<String> {
    TOR_PORTS
        .iter()
        .find(|a| probe_socks5(a, Duration::from_secs(2)))
        .map(|a| format!("socks5h://{a}"))
}

/// What a cross-check found about one node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Its tip is on the best chain, at most [`MAX_LAG`] blocks behind.
    Agrees,
    /// Its tip is on the best chain but this many blocks behind it (stale).
    Behind(u64),
    /// Its tip conflicts with the wallet's verified chain selection.
    Conflicting,
    /// It answered, but the scan did not reach a verified comparison for its reported tip.
    Incomplete,
    /// No usable answer.
    Unreachable,
}

/// One node of a cross-check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeView {
    /// `http://host:port`.
    pub url: String,
    /// The tip it reported, if it answered.
    pub tip: Option<(u64, kd_core::ids::Id)>,
    /// The verdict.
    pub verdict: Verdict,
}

/// The result of a tip cross-check (07 §7.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossCheck {
    /// The wallet's tip height afterwards.
    pub height: u64,
    /// The nodes asked (the one in use first).
    pub nodes: Vec<NodeView>,
    /// The node used from now on.
    pub chosen: String,
    /// Unix time of the check.
    pub at: u64,
}

impl CrossCheck {
    /// Nodes that agree on the best chain.
    pub fn agreeing(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| n.verdict == Verdict::Agrees)
            .count()
    }

    /// Nodes that answered.
    pub fn answered(&self) -> usize {
        self.nodes
            .iter()
            .filter(|n| n.verdict != Verdict::Unreachable)
            .count()
    }

    /// One line for a status bar: `3 nodes agree`, `2 of 3 nodes agree`, `no other node to
    /// compare with`.
    pub fn summary(&self) -> String {
        let (a, n) = (self.agreeing(), self.answered());
        if a == 0
            && self
                .nodes
                .iter()
                .any(|node| node.verdict == Verdict::Incomplete)
        {
            "waiting for verified data to compare tips".into()
        } else if n <= 1 {
            "no other node answered to compare with".into()
        } else if a == n {
            format!("{n} nodes agree")
        } else {
            format!("{a} of {n} nodes agree")
        }
    }

    /// The warnings about nodes that serve a stale or a different chain (none: no warning).
    pub fn warnings(&self) -> Vec<String> {
        self.nodes
            .iter()
            .filter_map(|n| match n.verdict {
                Verdict::Conflicting => Some(format!(
                    "{} serves a different chain than the one with the most work; it is not \
                     used",
                    url_host(&n.url)
                )),
                Verdict::Behind(k) => Some(format!(
                    "{} is {k} blocks behind the best chain; it is not used",
                    url_host(&n.url)
                )),
                _ => None,
            })
            .collect()
    }
}

/// Opens a node client for a URL (through the proxy if one is given).
pub type Connector =
    Box<dyn FnMut(&str, Option<&str>) -> Result<Box<dyn NodeClient + Send>> + Send>;

/// The default [`Connector`]: [`crate::RpcNode`] over TLS, directly or through the SOCKS5
/// proxy, checking each entry's advertised key (07 §7.11) with the wallet's remembered keys
/// `keys`.
pub fn rpc_connector_with(keys: std::sync::Arc<NodeKeyStore>) -> Connector {
    Box::new(move |url, proxy| {
        let n = crate::RpcNode::connect_with(url, proxy, std::sync::Arc::clone(&keys), true)?;
        Ok(Box::new(n) as Box<dyn NodeClient + Send>)
    })
}

/// The outcome of [`Discovery::sync`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncOutcome {
    /// The sync's report (the last sync of a cross-check).
    pub report: SyncReport,
    /// The node in use.
    pub node: String,
    /// A cross-check that ran now.
    pub check: Option<CrossCheck>,
}

fn tip_checked(wallet: &Wallet, report: &SyncReport, tip: (u64, kd_core::ids::Id)) -> Result<bool> {
    let (height, id) = tip;
    Ok(report.unverified_at.is_none()
        && report.height >= height
        && wallet.block_id(height)? == Some(id))
}

/// An error a node is to blame for: try another one.
fn node_fault(e: &WalletError) -> bool {
    match e {
        WalletError::Node(_) | WalletError::InconsistentChain(_) => true,
        WalletError::NodeKey(key) => !matches!(**key, NodeKeyError::StoreUnavailable { .. }),
        _ => false,
    }
}

fn random_below(n: usize) -> usize {
    let mut b = [0u8; 8];
    if n <= 1 || getrandom::fill(&mut b).is_err() {
        return 0;
    }
    usize::try_from(u64::from_le_bytes(b) % u64::try_from(n).unwrap_or(u64::MAX)).unwrap_or(0)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Automatic node choice with fallback, discovery and the tip cross-check (07 §7.10).
pub struct Discovery {
    list: NodeList,
    proxy: Option<String>,
    connect: Connector,
    current: Option<String>,
    checked: Option<(u64, String)>,
    clock: fn() -> u64,
    changed: bool,
    keys: Option<std::sync::Arc<NodeKeyStore>>,
    key_warnings: Vec<String>,
}

impl std::fmt::Debug for Discovery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Discovery")
            .field("list", &self.list)
            .field("proxy", &self.proxy)
            .field("current", &self.current)
            .finish_non_exhaustive()
    }
}

impl Discovery {
    /// Automatic mode over `list`, reaching nodes through `proxy` (onion nodes only with one)
    /// with `connect`.
    pub fn new(list: NodeList, proxy: Option<String>, connect: Connector) -> Self {
        Self {
            list,
            proxy,
            connect,
            current: None,
            checked: None,
            clock: unix_now,
            changed: false,
            keys: None,
            key_warnings: Vec::new(),
        }
    }

    /// The wallet's remembered keys: the advertised key of an entry is forgotten with the
    /// entry (07 §7.11).
    pub fn set_keys(&mut self, keys: std::sync::Arc<NodeKeyStore>) {
        self.keys = Some(keys);
    }

    /// Warnings about entries whose key did not match (07 §7.11) since the last call; the
    /// entries were skipped.
    pub fn take_key_warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.key_warnings)
    }

    /// Records a key warning for the user if `e` is a key refusal.
    fn note(&mut self, e: &WalletError) {
        if let WalletError::NodeKey(k) = e {
            self.key_warnings.push(k.to_string());
        }
    }

    /// Replace the clock (tests).
    pub fn set_clock(&mut self, clock: fn() -> u64) {
        self.clock = clock;
    }

    /// The node list.
    pub fn list(&self) -> &NodeList {
        &self.list
    }

    /// True once since the list changed (the front end stores it then).
    pub fn take_changed(&mut self) -> bool {
        std::mem::take(&mut self.changed)
    }

    /// The proxy in use.
    pub fn proxy(&self) -> Option<&str> {
        self.proxy.as_deref()
    }

    /// The node in use.
    pub fn current(&self) -> Option<&str> {
        self.current.as_deref()
    }

    fn usable_urls(&self, exclude: &[&str]) -> Vec<String> {
        self.list
            .usable(self.proxy.is_some())
            .into_iter()
            .map(|n| n.url.clone())
            .filter(|u| !exclude.contains(&u.as_str()))
            .collect()
    }

    /// Up to `n` distinct usable nodes other than `exclude`, chosen uniformly at random.
    fn pick(&self, n: usize, exclude: &[&str]) -> Vec<String> {
        let mut pool = self.usable_urls(exclude);
        let mut out = Vec::new();
        while out.len() < n && !pool.is_empty() {
            out.push(pool.swap_remove(random_below(pool.len())));
        }
        out
    }

    fn pick_untried(&self, tried: &HashSet<String>) -> Vec<String> {
        let mut exclude: Vec<_> = tried.iter().map(String::as_str).collect();
        exclude.extend(self.current.as_deref());
        self.pick(MAX_TRIES.saturating_sub(tried.len()), &exclude)
    }

    fn mark_failed(&mut self, url: &str) {
        if self.list.mark_failed(url)
            && let Some(k) = &self.keys
            && let Ok(e) = crate::http::Endpoint::parse(url)
            && let Some(fp) = e.fingerprint()
        {
            // Only the record this entry's advertisement made (07 §7.11): a failing entry with
            // a wrong fingerprint does not forget the genuine one of the same endpoint.
            k.forget_advertised(&e.key(), fp);
        }
        self.changed = true;
    }

    fn open(&mut self, url: &str) -> Result<Box<dyn NodeClient + Send>> {
        let proxy = self.proxy.clone();
        (self.connect)(url, proxy.as_deref())
    }

    /// Chooses a node that answers (random order, at most [`MAX_TRIES`]) and returns it with
    /// its client; failures are counted. The wallet is created or opened with this client.
    pub fn choose(&mut self) -> Result<(String, Box<dyn NodeClient + Send>)> {
        self.choose_untried(&mut HashSet::new())
    }

    fn choose_untried(
        &mut self,
        tried: &mut HashSet<String>,
    ) -> Result<(String, Box<dyn NodeClient + Send>)> {
        let mut last = None;
        for url in self.pick_untried(tried) {
            tried.insert(url.clone());
            match self.open(&url).and_then(|c| c.tip().map(|_| c)) {
                Ok(c) => {
                    // A tip reply proves reachability, not that the source has a usable chain.
                    self.current = Some(url.clone());
                    return Ok((url, c));
                }
                Err(e) if node_fault(&e) => {
                    self.note(&e);
                    self.mark_failed(&url);
                    last = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| {
            WalletError::Node(if self.list.nodes().is_empty() {
                "no public node is known yet (the bootstrap list of this network is empty): \
                 choose your own node"
                    .into()
            } else if self.proxy.is_none() && self.list.usable(false).is_empty() {
                "the public nodes are onion services: start Tor (or Tor Browser), or choose \
                 your own node"
                    .into()
            } else {
                "no public node answered".into()
            })
        }))
    }

    /// A further client for the node in use (e.g. for a second wallet file), or for a newly
    /// chosen node if none is in use.
    pub fn client(&mut self) -> Result<Box<dyn NodeClient + Send>> {
        match self.current.clone() {
            Some(u) => self.open(&u),
            None => self.choose().map(|(_, c)| c),
        }
    }

    /// Use `url` (already connected by the front end, e.g. through [`Discovery::choose`]).
    pub fn set_current(&mut self, url: &str) {
        self.current = Some(url.to_string());
    }

    /// Asks the node in use for more endpoints when few are usable or the last request is
    /// [`REFRESH_SECS`] old. Errors are ignored (discovery is best effort).
    fn maybe_refresh(&mut self, wallet: &Wallet) {
        let now = (self.clock)();
        let few = self.list.usable(self.proxy.is_some()).len() < MIN_USABLE;
        if !few && now.saturating_sub(self.list.refreshed) < REFRESH_SECS {
            return;
        }
        if let Ok(eps) = wallet.node().public_nodes() {
            self.list.merge(&eps);
            self.list.refreshed = now;
            self.changed = true;
        }
    }

    /// Syncs `wallet` from a public node (07 §7.10): chooses one if none is in use, asks it for
    /// more endpoints when needed, cross-checks the tip when due, and falls back to another
    /// node when one fails (at most [`MAX_TRIES`] times).
    pub fn sync(&mut self, wallet: &mut Wallet) -> Result<SyncOutcome> {
        let mut last = None;
        let mut tried = HashSet::new();
        for _ in 0..MAX_TRIES {
            if self.current.is_none() {
                let (_, c) = match self.choose_untried(&mut tried) {
                    Err(e) if node_fault(&e) => return Err(last.unwrap_or(e)),
                    result => result?,
                };
                wallet.set_node(c);
            }
            let Some(url) = self.current.clone() else {
                continue;
            };
            tried.insert(url.clone());
            self.maybe_refresh(wallet);
            let now = (self.clock)();
            let due = self
                .checked
                .as_ref()
                .is_none_or(|(t, u)| *u != url || now.saturating_sub(*t) >= CROSS_CHECK_SECS);
            let r = if due {
                self.cross_check(wallet, &url, &mut tried)
                    .map(|(r, c)| (r, Some(c)))
            } else {
                let mut observed = None;
                match wallet.sync_observing(&mut observed) {
                    Err(WalletError::IncompleteBranch(_)) => self
                        .cross_check(wallet, &url, &mut tried)
                        .map(|(r, c)| (r, Some(c))),
                    Ok(report) => {
                        if let Some(tip) = observed
                            && report.height.saturating_sub(tip.0) <= MAX_LAG
                            && tip_checked(wallet, &report, tip)?
                        {
                            self.changed |= self.list.mark_ok(&url);
                        }
                        Ok((report, None))
                    }
                    Err(e) => Err(e),
                }
            };
            match r {
                Ok((report, check)) => {
                    let node = self.current.clone().unwrap_or(url);
                    return Ok(SyncOutcome {
                        report,
                        node,
                        check,
                    });
                }
                Err(e) if node_fault(&e) => {
                    self.mark_failed(&url);
                    self.current = None;
                    last = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| WalletError::Node("no public node answered".into())))
    }

    /// The tip cross-check, with `primary` in use by `wallet`. An error only if the primary
    /// fails and no other node can stand in.
    fn cross_check(
        &mut self,
        wallet: &mut Wallet,
        primary: &str,
        tried: &mut HashSet<String>,
    ) -> Result<(SyncReport, CrossCheck)> {
        let primary_tip = wallet.node().tip()?;
        let mut views = vec![NodeView {
            url: primary.to_string(),
            tip: Some(primary_tip),
            verdict: Verdict::Agrees,
        }];
        let mut answered = 1;
        for url in self.pick_untried(tried) {
            tried.insert(url.clone());
            let tip = self.open(&url).and_then(|c| c.tip());
            match tip {
                Ok(t) => {
                    views.push(NodeView {
                        url,
                        tip: Some(t),
                        verdict: Verdict::Agrees,
                    });
                    answered += 1;
                    if answered == CROSS_CHECK_NODES {
                        break;
                    }
                }
                Err(e) if node_fault(&e) => {
                    self.note(&e);
                    self.mark_failed(&url);
                    views.push(NodeView {
                        url,
                        tip: None,
                        verdict: Verdict::Unreachable,
                    });
                }
                Err(e) => return Err(e),
            }
        }
        // Sync from the node in use, then from every node with another tip: the wallet's fork
        // choice (strictly more verified work) leaves it on the heaviest chain offered.
        let mut report = None;
        let mut failed: HashSet<String> = HashSet::new();
        let mut incomplete: HashSet<String> = HashSet::new();
        let mut conflicting: HashSet<String> = HashSet::new();
        let mut synced = HashSet::new();
        for v in &mut views {
            let Some(sample) = v.tip else { continue };
            if synced.contains(&sample) {
                continue;
            }
            if v.url != primary {
                match self.open(&v.url) {
                    Ok(c) => wallet.set_node(c),
                    Err(e) if node_fault(&e) => {
                        failed.insert(v.url.clone());
                        continue;
                    }
                    Err(e) => {
                        if let Ok(c) = self.open(primary) {
                            wallet.set_node(c);
                        }
                        return Err(e);
                    }
                }
            }
            let mut observed = None;
            let result = wallet.sync_observing(&mut observed);
            if let Some(tip) = observed {
                v.tip = Some(tip);
            }
            match result {
                Ok(r) => {
                    // A successful scan may only have processed a prefix. Deduplicate
                    // other sources only when the exact observed block was checked.
                    if let Some(tip) = observed
                        && tip_checked(wallet, &r, tip)?
                    {
                        synced.insert(tip);
                    } else {
                        incomplete.insert(v.url.clone());
                    }
                    report = Some(r);
                }
                Err(WalletError::IncompleteBranch(_)) => {
                    incomplete.insert(v.url.clone());
                }
                Err(WalletError::InconsistentChain(_)) => match wallet.node().tip() {
                    Ok(tip) if Some(tip) == observed => {
                        conflicting.insert(v.url.clone());
                    }
                    Ok(tip) => {
                        v.tip = Some(tip);
                        incomplete.insert(v.url.clone());
                    }
                    Err(e) if node_fault(&e) => {
                        incomplete.insert(v.url.clone());
                    }
                    Err(e) => {
                        if let Ok(c) = self.open(primary) {
                            wallet.set_node(c);
                        }
                        return Err(e);
                    }
                },
                Err(e) if node_fault(&e) => {
                    failed.insert(v.url.clone());
                }
                Err(e) => {
                    // Back to the node in use before giving up.
                    if let Ok(c) = self.open(primary) {
                        wallet.set_node(c);
                    }
                    return Err(e);
                }
            }
        }
        let height = wallet.synced_height()?.unwrap_or(0);
        for v in &mut views {
            let Some((h, id)) = v.tip else { continue };
            v.verdict = if failed.contains(&v.url) {
                Verdict::Unreachable
            } else if incomplete.contains(&v.url) {
                Verdict::Incomplete
            } else if conflicting.contains(&v.url) {
                Verdict::Conflicting
            } else if h <= height && wallet.block_id(h)? == Some(id) {
                match height - h {
                    0..=MAX_LAG => Verdict::Agrees,
                    k => Verdict::Behind(k),
                }
            } else {
                Verdict::Conflicting
            };
        }
        // The node in use from now on: the current one if it serves the best tip, else
        // another one that does, else the closest one on the best chain (all may lag behind a
        // tip the wallet synced earlier from a node that is gone now).
        let on_chain = |v: &&NodeView| matches!(v.verdict, Verdict::Agrees | Verdict::Behind(_));
        let chosen = views
            .iter()
            .filter(on_chain)
            .min_by_key(|v| {
                (
                    height.saturating_sub(v.tip.map_or(0, |t| t.0)),
                    v.url != primary,
                )
            })
            .or_else(|| {
                // No verified comparison yet: keep a responding source for the verified
                // prefix, without treating its unavailable suffix as a competing chain.
                views
                    .iter()
                    .filter(|v| v.verdict == Verdict::Incomplete)
                    .min_by_key(|v| v.url != primary)
            })
            .map(|v| v.url.clone());
        let Some(chosen) = chosen else {
            if let Ok(c) = self.open(primary) {
                wallet.set_node(c);
            }
            return Err(if views.iter().any(|v| v.verdict == Verdict::Conflicting) {
                WalletError::InconsistentChain(
                    "the nodes asked disagree and none serves the chain with the most work",
                )
            } else {
                WalletError::Node("no public node could supply a usable scan".into())
            });
        };
        let c = self.open(&chosen)?;
        wallet.set_node(c);
        for v in &views {
            if v.verdict == Verdict::Agrees {
                self.changed |= self.list.mark_ok(&v.url);
            } else if v.url != chosen
                && v.tip.is_some()
                && matches!(
                    v.verdict,
                    Verdict::Conflicting | Verdict::Behind(_) | Verdict::Unreachable
                )
            {
                self.mark_failed(&v.url);
            }
        }
        self.current = Some(chosen.clone());
        let now = (self.clock)();
        self.checked = Some((now, chosen.clone()));
        let check = CrossCheck {
            height,
            nodes: views,
            chosen,
            at: now,
        };
        // If every replacement was incomplete, no scan report was produced. Do not retry
        // the same known incomplete branch here; report the checked state we retained.
        let mut report = report.unwrap_or_default();
        report.height = height;
        Ok((report, check))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";

    #[test]
    fn bootstrap_lists_are_placeholders_until_launch() {
        for net in ["mainnet", "testnet", "devnet"] {
            for e in bootstrap(net) {
                assert!(endpoint_url(e, false).is_some(), "{e}");
            }
        }
        assert!(bootstrap("moon").is_empty());
    }

    /// The text form of a test fingerprint (D162).
    fn f(b: u8) -> String {
        kd_tls::Fingerprint([b; 32]).to_string()
    }

    #[test]
    fn endpoints_are_onion_or_ip_with_a_port_and_a_fingerprint() {
        let fp = f(1);
        assert_eq!(
            endpoint_url(&format!("{ONION}:18481#{fp}"), false),
            Some(format!("https://{ONION}:18481#{fp}"))
        );
        assert_eq!(
            endpoint_url(
                &format!(
                    "{}:18481#{}",
                    ONION.to_ascii_uppercase(),
                    fp.to_ascii_uppercase()
                ),
                false
            ),
            Some(format!("https://{ONION}:18481#{fp}"))
        );
        assert_eq!(
            endpoint_url(&format!("203.0.113.9:18481#{fp}"), true),
            Some(format!("https://203.0.113.9:18481#{fp}"))
        );
        // IPv6 (a documentation address: accepted on a devnet only).
        assert_eq!(
            endpoint_url(&format!("[2001:db8::5]:18481#{fp}"), true),
            Some(format!("https://[2001:db8::5]:18481#{fp}"))
        );
        assert_eq!(
            endpoint_url(&format!("[2001:db8::5]:18481#{fp}"), false),
            None
        );
        for bad in [
            format!("node.example.com:18481#{fp}"),
            format!("{ONION}#{fp}"),
            format!("{ONION}:0#{fp}"),
            format!("{ONION}:018481#{fp}"),
            format!("{ONION}:99999#{fp}"),
            format!(".onion:1#{fp}"),
            format!("a_b.onion:1#{fp}"),
            format!("127.0.0.1:18481#{fp}"),
            format!("10.0.0.1:18481#{fp}"),
            format!("[::1]:18481#{fp}"),
            // D162: no fingerprint, or not a valid one.
            format!("{ONION}:18481"),
            format!("{ONION}:18481#"),
            format!("{ONION}:18481#kdn1abc"),
            format!("{ONION}:18481#{fp}#{fp}"),
            String::new(),
        ] {
            assert_eq!(endpoint_url(&bad, false), None, "{bad}");
        }
        // A devnet may use private and loopback addresses.
        assert!(endpoint_url(&format!("127.0.0.1:38481#{fp}"), true).is_some());
        assert_eq!(url_host("http://[::1]:5"), "[::1]");
        assert_eq!(url_host(&format!("https://{ONION}:1#{fp}")), ONION);
        assert_eq!(
            url_host(&format!("https://203.0.113.9:1#{fp}")),
            "203.0.113.9"
        );
        assert!(is_onion_url(&format!("https://{ONION}:1#{fp}")));
        assert!(!is_onion_url(&format!("https://203.0.113.9:1#{fp}")));
    }

    #[test]
    fn list_merge_bounds_failures_and_storage() {
        // A devnet list: the IP placeholders below are documentation addresses, which only a
        // devnet accepts (the routability rule is covered above).
        let mut l = NodeList::new("devnet");
        let mut eps: Vec<String> = (0..100)
            .map(|i| format!("{i:0>56}.onion:28481#{}", f(1)))
            .collect();
        eps.push(format!("evil.example.com:1#{}", f(1)));
        eps.push(format!("192.168.1.1:1#{}", f(1)));
        assert_eq!(l.merge(&eps), MAX_DISCOVERED);
        assert_eq!(l.nodes().len(), MAX_DISCOVERED);
        // Onion entries need a proxy.
        assert!(l.usable(false).is_empty());
        assert_eq!(l.usable(true).len(), MAX_DISCOVERED);
        // A full list takes a newcomer only in place of an entry that failed.
        let first = l.nodes()[0].url.clone();
        let newcomer = format!("203.0.113.1:28481#{}", f(2));
        assert_eq!(l.merge(std::slice::from_ref(&newcomer)), 0);
        l.mark_failed(&first);
        assert_eq!(l.merge(std::slice::from_ref(&newcomer)), 1);
        assert!(!l.nodes().iter().any(|n| n.url == first));
        // The same endpoint with another fingerprint is another entry (D162).
        let second = l.nodes()[1].url.clone();
        l.mark_failed(&second);
        assert_eq!(l.merge(&[format!("203.0.113.1:28481#{}", f(3))]), 1);
        // Three consecutive failures forget an entry; a success resets the count.
        let u = format!("https://203.0.113.1:28481#{}", f(2));
        assert!(!l.mark_failed(&u));
        assert!(!l.mark_failed(&u));
        l.mark_ok(&u);
        assert!(!l.mark_failed(&u));
        assert!(!l.mark_failed(&u));
        assert!(l.nodes().iter().any(|n| n.url == u));
        assert!(l.mark_failed(&u), "forgotten now");
        assert!(!l.nodes().iter().any(|n| n.url == u));
        // Storage round trip; malformed stored entries (also the plain-HTTP entries of D136
        // before D162) are skipped.
        let j = l.to_json();
        assert_eq!(NodeList::from_json("devnet", &j), l);
        let bad = json!({"nodes": [{"url": format!("https://evil.example.com:1#{}", f(1))},
                                   {"url": "http://203.0.113.5:1"}, {"x": 1}, 5]});
        assert!(NodeList::from_json("testnet", &bad).nodes().is_empty());
        assert!(
            NodeList::from_json("testnet", &json!(null))
                .nodes()
                .is_empty()
        );
    }

    #[test]
    fn socks5_probe() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr").to_string();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut b = [0u8; 3];
                if s.read_exact(&mut b).is_ok() && b == [5, 1, 0] {
                    let _ = s.write_all(&[5, 0]);
                }
            }
        });
        assert!(probe_socks5(&addr, Duration::from_secs(2)));
        // Something that is not a SOCKS5 server.
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr").to_string();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            }
        });
        assert!(!probe_socks5(&addr, Duration::from_secs(2)));
        let free = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("addr")
            .to_string();
        assert!(!probe_socks5(&free, Duration::from_millis(500)));
    }

    #[test]
    fn summaries_and_warnings() {
        let v = |url: &str, verdict| NodeView {
            url: url.into(),
            tip: Some((5, [0; 48])),
            verdict,
        };
        let mut c = CrossCheck {
            height: 5,
            nodes: vec![
                v("http://203.0.113.1:1", Verdict::Agrees),
                v("http://203.0.113.2:1", Verdict::Agrees),
                v("http://203.0.113.3:1", Verdict::Agrees),
            ],
            chosen: "http://203.0.113.1:1".into(),
            at: 0,
        };
        assert_eq!(c.summary(), "3 nodes agree");
        assert!(c.warnings().is_empty());
        c.nodes[1].verdict = Verdict::Behind(7);
        c.nodes[2].verdict = Verdict::Conflicting;
        assert_eq!(c.summary(), "1 of 3 nodes agree");
        let w = c.warnings();
        assert_eq!(w.len(), 2);
        assert!(w[0].contains("203.0.113.2") && w[0].contains("7 blocks behind"));
        assert!(w[1].contains("203.0.113.3") && w[1].contains("different chain"));
        c.nodes.truncate(1);
        assert_eq!(c.summary(), "no other node answered to compare with");
    }
}
