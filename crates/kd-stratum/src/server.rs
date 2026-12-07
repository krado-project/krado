//! Stratum server: listener, connection limits and the per-connection protocol.
//!
//! Messages (newline-delimited JSON-RPC 2.0, Monero/xmrig dialect):
//!
//! | Direction | Method | Params | Result |
//! |---|---|---|---|
//! | → | `login` | `{login, pass, agent, algo: [..]}` | `{id, job, extensions, status: "OK"}` |
//! | ← | `job` (notification) | `{blob, job_id, target, height, seed_hash, algo}` | — |
//! | → | `submit` | `{id, job_id, nonce, result, commitment?}` | `{status: "OK"}` |
//! | → | `keepalived` | `{id}` | `{status: "KEEPALIVED"}` |
//! | → | `getjob` | `{id}` | job |
//!
//! `result` is the proof-of-work value (the RandomX v2 commitment, spec 05 §5.5); the optional
//! `commitment` is xmrig's name for the RandomX v2 hash it was computed from (`rx/2` dialect).
//!
//! Errors are `{"code": -1, "message": ..}` (`-32700` parse error, `-32600` invalid request,
//! `-32601` unknown method). A malformed JSON line or an over-long line closes the connection.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinHandle;

use crate::ALGO;
use crate::job::{self, Template};
use crate::source::JobSource;
use crate::upstream::{TemplateRx, Upstream};
use crate::vardiff::{Vardiff, VardiffConfig};
use crate::verify::ShareVerifier;

/// Longest accepted request line in bytes (without the newline).
pub const MAX_LINE: usize = 4096;
/// Upper bound on `max_connections` (and on verification threads).
const MAX_CONNECTIONS_LIMIT: usize = 1 << 20;
/// Jobs remembered per connection (older job ids are answered as unknown).
const MAX_JOBS: usize = 8;
/// Distinct templates kept alive per connection (older jobs become stale).
const MAX_TEMPLATES_PER_CONN: usize = 2;
/// Nonces remembered per job for duplicate detection.
const MAX_SHARES_PER_JOB: usize = 4096;
/// Invalid requests or shares (net of accepted shares) after which a miner is disconnected.
const MAX_BAD: u32 = 32;
/// Shares failing verification (or wrong passwords) an address group may produce before its
/// verifications are throttled (net of valid shares).
const FREE_STRIKES: u32 = 3;
/// Throttle after the first strike beyond [`FREE_STRIKES`]; doubles with every further one.
const STRIKE_BASE: Duration = Duration::from_millis(250);
/// Longest throttle.
const STRIKE_MAX: Duration = Duration::from_secs(30);
/// Address groups whose strikes are remembered.
const MAX_STRIKE_ENTRIES: usize = 65_536;
/// Strikes of a group that stayed quiet this long are forgotten.
const STRIKE_FORGET: Duration = Duration::from_secs(600);
/// Timeout for writing one message to a miner.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Bridge settings.
#[derive(Clone, Debug)]
pub struct Config {
    /// Stratum listen address.
    pub bind: SocketAddr,
    /// Further listen addresses (each must bind; an IPv6 one listens on IPv6 only).
    pub also_bind: Vec<SocketAddr>,
    /// Listen addresses that may fail to bind (logged), e.g. `[::]` on a host without IPv6.
    pub try_bind: Vec<SocketAddr>,
    /// Daemon JSON-RPC URL (`http://127.0.0.1:18481`).
    pub daemon: String,
    /// Payment destination of every found block (solo mining).
    pub miner_pd: [u8; kd_core::field::WIDE_BYTES],
    /// Maximum simultaneous miner connections.
    pub max_connections: usize,
    /// Maximum simultaneous connections from one IP address.
    pub max_connections_per_ip: usize,
    /// Per-connection difficulty.
    pub vardiff: VardiffConfig,
    /// Sustained submits per second and connection (bursts of twice that).
    pub max_submits_per_sec: u32,
    /// Daemon poll interval (tip changes).
    pub poll: Duration,
    /// Template refresh interval (new transactions, timestamp).
    pub refresh: Duration,
    /// Daemon RPC request timeout.
    pub rpc_timeout: Duration,
    /// Blocking threads for share verification.
    pub verify_threads: usize,
    /// Time allowed between connecting and `login`.
    pub login_timeout: Duration,
    /// Password required in `login` (`pass`), if any (for a non-loopback `bind`).
    pub password: Option<String>,
    /// A connection without any request for this long is closed.
    pub idle_timeout: Duration,
}

impl Config {
    /// Defaults (mainnet daemon port, loopback listener) for the given payment destination.
    pub fn new(miner_pd: [u8; kd_core::field::WIDE_BYTES]) -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 18_484)),
            also_bind: Vec::new(),
            try_bind: Vec::new(),
            daemon: "http://127.0.0.1:18481".into(),
            miner_pd,
            max_connections: 256,
            max_connections_per_ip: 32,
            vardiff: VardiffConfig::default(),
            max_submits_per_sec: 10,
            poll: Duration::from_millis(500),
            refresh: Duration::from_secs(30),
            rpc_timeout: Duration::from_secs(60),
            verify_threads: std::thread::available_parallelism()
                .map_or(1, |n| n.get())
                .min(4),
            login_timeout: Duration::from_secs(30),
            password: None,
            idle_timeout: Duration::from_secs(900),
        }
    }
}

/// Counters.
#[derive(Debug, Default)]
pub struct StratumStats {
    /// Currently connected miners.
    pub connections: AtomicU64,
    /// Accepted shares.
    pub accepted: AtomicU64,
    /// Summed difficulty of the accepted shares (the work behind them, in hashes; wraps):
    /// the miners' hash rate is its growth per second.
    pub accepted_difficulty: AtomicU64,
    /// Rejected shares (including stale ones).
    pub rejected: AtomicU64,
    /// Shares that met the network target.
    pub blocks_found: AtomicU64,
    /// Found blocks the daemon accepted (`new-tip` or `side-branch`).
    pub blocks_accepted: AtomicU64,
    /// Shares hashed for verification.
    pub verified: AtomicU64,
    /// Shares or logins refused because their address group is throttled.
    pub throttled: AtomicU64,
}

impl StratumStats {
    fn bump(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }
    /// Value of a counter.
    pub fn get(c: &AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }
}

struct Shared {
    cfg: Config,
    source: Arc<dyn JobSource>,
    verifier: ShareVerifier,
    stats: Arc<StratumStats>,
    /// Connections per address group ([`ip_group`]).
    per_ip: Mutex<HashMap<IpAddr, usize>>,
    /// Shares failing verification and wrong passwords per address group.
    strikes: Mutex<HashMap<IpAddr, Strikes>>,
    next_job: AtomicU64,
    shutdown: watch::Receiver<bool>,
}

/// The address group limits and throttles apply to: the IPv4 address, or the IPv6 /64 (one
/// subscriber usually holds a whole /64). IPv4-mapped IPv6 addresses count as IPv4.
pub fn ip_group(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(std::net::Ipv6Addr::from(
                u128::from(v6) & !((1u128 << 64) - 1),
            )),
        },
    }
}

/// Failed verifications of an address group: beyond [`FREE_STRIKES`], its shares are not
/// verified (and its logins refused) until `until`, with exponential backoff.
#[derive(Clone, Copy, Debug)]
struct Strikes {
    count: u32,
    until: Instant,
    last: Instant,
}

impl Shared {
    /// True if `group` may use a verification (or a password check) now.
    fn may_verify(&self, group: IpAddr, now: Instant) -> bool {
        self.strikes
            .lock()
            .map_or(true, |m| m.get(&group).is_none_or(|s| s.until <= now))
    }

    /// `group` failed a verification (or gave a wrong password).
    fn strike(&self, group: IpAddr, now: Instant) {
        let Ok(mut m) = self.strikes.lock() else {
            return;
        };
        if m.len() >= MAX_STRIKE_ENTRIES && !m.contains_key(&group) {
            m.retain(|_, s| now.saturating_duration_since(s.last) < STRIKE_FORGET);
            if m.len() >= MAX_STRIKE_ENTRIES {
                return;
            }
        }
        let s = m.entry(group).or_insert(Strikes {
            count: 0,
            until: now,
            last: now,
        });
        if now.saturating_duration_since(s.last) >= STRIKE_FORGET {
            s.count = 0;
        }
        s.count = s.count.saturating_add(1);
        s.last = now;
        if let Some(k) = s.count.checked_sub(FREE_STRIKES + 1) {
            let d = STRIKE_BASE
                .checked_mul(1u32 << k.min(16))
                .unwrap_or(STRIKE_MAX)
                .min(STRIKE_MAX);
            s.until = now + d;
        }
    }

    /// `group` delivered a valid share.
    fn forgive(&self, group: IpAddr) {
        if let Ok(mut m) = self.strikes.lock()
            && let Some(s) = m.get_mut(&group)
        {
            s.count = s.count.saturating_sub(1);
            if s.count == 0 {
                m.remove(&group);
            }
        }
    }
}

/// Constant-time equality of two byte strings (length is not hidden).
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A running bridge. Dropping it stops the listener and every connection.
pub struct Stratum {
    local: SocketAddr,
    locals: Vec<SocketAddr>,
    shared: Arc<Shared>,
    slots: Arc<Semaphore>,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for Stratum {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Stratum")
            .field("listeners", &self.locals)
            .finish_non_exhaustive()
    }
}

impl Stratum {
    /// Bind the listener and start the daemon poller. Must be called within a Tokio runtime.
    pub async fn start(cfg: Config) -> std::io::Result<Self> {
        let upstream = Upstream::new(&cfg.daemon, cfg.miner_pd, cfg.rpc_timeout)
            .map_err(std::io::Error::other)?
            .shared();
        let verifier = ShareVerifier::new(cfg.verify_threads.clamp(1, 1024));
        let (poll, refresh) = (cfg.poll, cfg.refresh);
        let source: Arc<dyn JobSource> = Arc::clone(&upstream) as Arc<dyn JobSource>;
        let mut s = Self::start_with_source(cfg, source, verifier.clone()).await?;
        s.tasks
            .push(tokio::spawn(upstream.run(poll, refresh, verifier)));
        Ok(s)
    }

    /// Bind the listener and serve jobs from `source` (e.g. a P2Pool node), verifying shares
    /// with `verifier`. `cfg.daemon`, `cfg.miner_pd`, `cfg.poll` and `cfg.refresh` are not
    /// used: the source keeps its own templates. Must be called within a Tokio runtime.
    pub async fn start_with_source(
        cfg: Config,
        source: Arc<dyn JobSource>,
        verifier: ShareVerifier,
    ) -> std::io::Result<Self> {
        let mut listeners = Vec::new();
        for a in std::iter::once(cfg.bind).chain(cfg.also_bind.iter().copied()) {
            listeners.push(bind_listener(a)?);
        }
        for &a in &cfg.try_bind {
            match bind_listener(a) {
                Ok(l) => listeners.push(l),
                Err(e) => tracing::warn!("stratum: not listening on {a}: {e}"),
            }
        }
        let locals = listeners
            .iter()
            .map(TcpListener::local_addr)
            .collect::<std::io::Result<Vec<_>>>()?;
        let local = locals[0];
        let (stop, shutdown) = watch::channel(false);
        let shared = Arc::new(Shared {
            cfg,
            source,
            verifier,
            stats: Arc::new(StratumStats::default()),
            per_ip: Mutex::new(HashMap::new()),
            strikes: Mutex::new(HashMap::new()),
            next_job: AtomicU64::new(1),
            shutdown,
        });
        let slots = Arc::new(Semaphore::new(
            shared.cfg.max_connections.clamp(1, MAX_CONNECTIONS_LIMIT),
        ));
        let tasks = listeners
            .into_iter()
            .map(|l| tokio::spawn(accept_loop(l, Arc::clone(&shared), Arc::clone(&slots))))
            .collect();
        Ok(Self {
            local,
            locals,
            shared,
            slots,
            stop,
            tasks,
        })
    }

    /// Listening address (of `bind`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Every listening address: `bind`, `also_bind`, then the `try_bind` that bound.
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.locals
    }

    /// Serve one private Stratum stream inherited from a supervising process. Called only
    /// on a bound bridge; it uses the same limits and authentication as a local TCP miner.
    pub async fn serve_owned_stream(
        &self,
        rd: impl AsyncRead + Unpin,
        wr: impl AsyncWrite + Unpin,
    ) -> std::io::Result<()> {
        let group = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let _permit = self
            .slots
            .try_acquire()
            .map_err(|_| std::io::Error::other("Stratum connection limit reached"))?;
        let _slot = IpSlot::take(&self.shared, group)
            .ok_or_else(|| std::io::Error::other("local Stratum connection limit reached"))?;
        StratumStats::bump(&self.shared.stats.connections);
        let mut conn = Conn::new(&self.shared, group);
        conn.wait_for_job = true;
        conn.run(rd, wr).await;
        Ok(())
    }

    /// Counters.
    pub fn stats(&self) -> &StratumStats {
        &self.shared.stats
    }

    /// The counters, shared (they outlive the bridge).
    pub fn stats_handle(&self) -> Arc<StratumStats> {
        Arc::clone(&self.shared.stats)
    }

    /// Stop everything.
    pub fn shutdown(self) {
        drop(self);
    }
}

impl Drop for Stratum {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Releases a per-IP connection slot on drop.
struct IpSlot {
    shared: Arc<Shared>,
    ip: IpAddr,
}

impl IpSlot {
    fn take(shared: &Arc<Shared>, ip: IpAddr) -> Option<Self> {
        let mut m = shared.per_ip.lock().ok()?;
        let n = m.entry(ip).or_insert(0);
        if *n >= shared.cfg.max_connections_per_ip {
            return None;
        }
        *n += 1;
        Some(Self {
            shared: Arc::clone(shared),
            ip,
        })
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        if let Ok(mut m) = self.shared.per_ip.lock()
            && let Some(n) = m.get_mut(&self.ip)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
        self.shared
            .stats
            .connections
            .fetch_sub(1, Ordering::Relaxed);
    }
}

/// A listener on `addr`; an IPv6 address listens on IPv6 only (`IPV6_V6ONLY`, as P2Pool), so
/// that `[::]` and `0.0.0.0` on one port can be bound side by side on every platform.
fn bind_listener(addr: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    // As tokio's `TcpListener::bind` (a restart rebinds while old connections linger).
    #[cfg(not(windows))]
    s.set_reuse_address(true)?;
    s.set_nonblocking(true)?;
    s.bind(&addr.into())?;
    s.listen(1024)?;
    TcpListener::from_std(s.into())
}

/// Accepts miners on one listener; `slots` bounds the connections of all listeners.
async fn accept_loop(listener: TcpListener, shared: Arc<Shared>, slots: Arc<Semaphore>) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(x) => x,
            Err(e) => {
                tracing::debug!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            tracing::debug!(%peer, "connection limit reached");
            continue;
        };
        let Some(slot) = IpSlot::take(&shared, ip_group(peer.ip())) else {
            tracing::debug!(%peer, "per-IP connection limit reached");
            continue;
        };
        StratumStats::bump(&shared.stats.connections);
        let shared = Arc::clone(&shared);
        tokio::spawn(async move {
            let _permit = permit;
            let _slot = slot;
            let _ = stream.set_nodelay(true);
            tracing::debug!(%peer, "miner connected");
            let (rd, wr) = stream.into_split();
            Conn::new(&shared, ip_group(peer.ip())).run(rd, wr).await;
            tracing::debug!(%peer, "miner disconnected");
        });
    }
}

/// Outcome of reading one line.
enum Line {
    /// A complete line (in the buffer, with its newline).
    Complete,
    /// End of stream.
    Eof,
    /// Longer than [`MAX_LINE`].
    TooLong,
}

/// Reads up to and including `\n` into `buf`, never buffering more than `MAX_LINE + 1` bytes.
/// Cancel-safe: bytes read before cancellation stay in `buf`.
async fn read_line<R: AsyncBufRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> std::io::Result<Line> {
    let limit = (MAX_LINE + 1).saturating_sub(buf.len()) as u64;
    let n = (&mut *r).take(limit).read_until(b'\n', buf).await?;
    if buf.last() == Some(&b'\n') {
        Ok(Line::Complete)
    } else if buf.len() > MAX_LINE {
        Ok(Line::TooLong)
    } else if n == 0 {
        Ok(Line::Eof)
    } else {
        // Partial line at end of stream.
        Ok(Line::Eof)
    }
}

/// Token bucket on submits (integer milli-tokens).
#[derive(Debug)]
struct Bucket {
    rate: u64,
    tokens: u64,
    last: Instant,
}

impl Bucket {
    fn new(rate: u32, now: Instant) -> Self {
        let rate = u64::from(rate.max(1));
        Self {
            rate,
            tokens: rate * 2 * 1000,
            last: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let ms =
            u64::try_from(now.saturating_duration_since(self.last).as_millis()).unwrap_or(u64::MAX);
        self.last = now;
        // `rate` tokens per second = `rate` milli-tokens per millisecond.
        self.tokens = self
            .tokens
            .saturating_add(ms.saturating_mul(self.rate))
            .min(self.rate * 2 * 1000);
        if self.tokens >= 1000 {
            self.tokens -= 1000;
            true
        } else {
            false
        }
    }
}

struct Job {
    id: String,
    /// `None` once the job is stale (its template was replaced by one on another tip, or
    /// dropped by [`MAX_TEMPLATES_PER_CONN`]).
    template: Option<Arc<Template>>,
    extra_nonce: u32,
    target64: u64,
    /// The share target was raised to the network target (a trivial network target): every
    /// share is a block candidate, so rate-limited submits are not the miner's fault.
    forced: bool,
    seen: HashSet<[u8; job::MINER_NONCE_LEN]>,
}

/// Reply to a request: response or error, and whether to close afterwards.
struct Reply {
    msg: Value,
    close: bool,
}

fn ok(id: &Value, result: Value) -> Reply {
    Reply {
        msg: json!({"id": id, "jsonrpc": "2.0", "error": null, "result": result}),
        close: false,
    }
}

fn error(id: &Value, code: i32, message: &str) -> Reply {
    Reply {
        msg: json!({"id": id, "jsonrpc": "2.0", "error": {"code": code, "message": message}, "result": null}),
        close: false,
    }
}

fn fatal(id: &Value, code: i32, message: &str) -> Reply {
    Reply {
        close: true,
        ..error(id, code, message)
    }
}

struct Conn<'a> {
    shared: &'a Arc<Shared>,
    /// Address group of the miner ([`ip_group`]).
    group: IpAddr,
    session: Option<String>,
    /// A process-owned connection cannot be replaced by dialing again during warmup.
    wait_for_job: bool,
    jobs: VecDeque<Job>,
    vardiff: Vardiff,
    bucket: Bucket,
    bad: u32,
    templates: TemplateRx,
}

impl<'a> Conn<'a> {
    fn new(shared: &'a Arc<Shared>, group: IpAddr) -> Self {
        let now = Instant::now();
        Self {
            shared,
            group,
            session: None,
            wait_for_job: false,
            jobs: VecDeque::new(),
            vardiff: Vardiff::new(shared.cfg.vardiff, now),
            bucket: Bucket::new(shared.cfg.max_submits_per_sec, now),
            bad: 0,
            templates: shared.source.subscribe(),
        }
    }

    async fn run(mut self, rd: impl AsyncRead + Unpin, mut wr: impl AsyncWrite + Unpin) {
        let mut rd = BufReader::with_capacity(MAX_LINE, rd);
        let mut buf = Vec::with_capacity(256);
        let mut shutdown = self.shared.shutdown.clone();
        let login_deadline = tokio::time::Instant::now() + self.shared.cfg.login_timeout;
        let mut idle_deadline = tokio::time::Instant::now() + self.shared.cfg.idle_timeout;
        let mut retarget = tokio::time::interval(
            self.shared
                .cfg
                .vardiff
                .retarget
                .max(Duration::from_millis(100)),
        );
        retarget.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let logged_in = self.session.is_some();
            tokio::select! {
                r = read_line(&mut rd, &mut buf) => {
                    match r {
                        Ok(Line::Complete) => {}
                        Ok(Line::TooLong) => {
                            let r = fatal(&Value::Null, -32700, "line too long");
                            let _ = send(&mut wr, &r.msg).await;
                            return;
                        }
                        Ok(Line::Eof) | Err(_) => return,
                    }
                    idle_deadline = tokio::time::Instant::now() + self.shared.cfg.idle_timeout;
                    let line = std::mem::take(&mut buf);
                    let (reply, job) = self.handle(&line).await;
                    if let Some(r) = reply
                        && (send(&mut wr, &r.msg).await.is_err() || r.close)
                    {
                        return;
                    }
                    if let Some(j) = job
                        && self.can_notify_job(&j)
                        && send(&mut wr, &notify_job(&j)).await.is_err()
                    {
                        return;
                    }
                    if self.bad >= MAX_BAD {
                        tracing::debug!("too many invalid requests: disconnecting");
                        return;
                    }
                }
                r = self.templates.changed(), if logged_in => {
                    if r.is_err() {
                        return;
                    }
                    if let Some(j) = self.on_template()
                        && send(&mut wr, &notify_job(&j)).await.is_err()
                    {
                        return;
                    }
                }
                _ = retarget.tick(), if logged_in => {
                    if self.vardiff.tick(Instant::now()).is_some()
                        && let Some(j) = self.new_job(None)
                        && send(&mut wr, &notify_job(&j)).await.is_err()
                    {
                        return;
                    }
                }
                () = tokio::time::sleep_until(login_deadline), if !logged_in => return,
                () = tokio::time::sleep_until(idle_deadline) => return,
                _ = shutdown.changed() => return,
            }
        }
    }

    /// Handle one request line: the reply and possibly a new job to push after it.
    async fn handle(&mut self, line: &[u8]) -> (Option<Reply>, Option<Value>) {
        let text = line.trim_ascii();
        if text.is_empty() {
            return (None, None);
        }
        let Ok(req) = serde_json::from_slice::<Value>(text) else {
            return (Some(fatal(&Value::Null, -32700, "Parse error")), None);
        };
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let (Some(method), Some(params)) = (
            req.get("method").and_then(Value::as_str),
            req.get("params").filter(|p| p.is_object()),
        ) else {
            self.bad += 1;
            return (Some(error(&id, -32600, "Invalid request")), None);
        };
        match method {
            "login" => (Some(self.login(&id, params)), None),
            "submit" => self.submit(&id, params).await,
            "keepalived" => (
                Some(match self.check_session(&id, params) {
                    Ok(()) => ok(&id, json!({"status": "KEEPALIVED"})),
                    Err(r) => r,
                }),
                None,
            ),
            "getjob" => (
                Some(match self.check_session(&id, params) {
                    Ok(()) => match self.new_job(None) {
                        Some(j) => ok(&id, j),
                        None => error(&id, -1, "No job available"),
                    },
                    Err(r) => r,
                }),
                None,
            ),
            _ => {
                self.bad += 1;
                (Some(error(&id, -32601, "Method not found")), None)
            }
        }
    }

    fn check_session(&mut self, id: &Value, params: &Value) -> Result<(), Reply> {
        let given = params.get("id").and_then(Value::as_str);
        match (&self.session, given) {
            (Some(s), Some(g)) if s == g => Ok(()),
            _ => {
                self.bad += 1;
                Err(error(id, -1, "Unauthenticated"))
            }
        }
    }

    fn login(&mut self, id: &Value, params: &Value) -> Reply {
        if self.session.is_some() {
            self.bad += 1;
            return error(id, -1, "Already logged in");
        }
        if let Some(algos) = params.get("algo").and_then(Value::as_array)
            && !algos.iter().any(|a| a.as_str() == Some(ALGO))
        {
            return fatal(
                id,
                -1,
                "Unsupported algorithm: this pool mines rx/xkd (RandomX, krado configuration)",
            );
        }
        if let Some(pw) = &self.shared.cfg.password {
            let now = Instant::now();
            if !self.shared.may_verify(self.group, now) {
                StratumStats::bump(&self.shared.stats.throttled);
                return fatal(id, -1, "Too many failures: retry later");
            }
            let given = params.get("pass").and_then(Value::as_str).unwrap_or("");
            if !same_secret(given.as_bytes(), pw.as_bytes()) {
                self.shared.strike(self.group, now);
                return fatal(id, -1, "Unauthenticated: wrong password");
            }
        }
        let mut sid = [0u8; 16];
        if getrandom::fill(&mut sid).is_err() {
            return fatal(id, -1, "Internal error");
        }
        self.session = Some(hex::encode(sid));
        self.templates.borrow_and_update();
        let job = self.new_job(None);
        if job.is_none() && !self.wait_for_job {
            return fatal(id, -1, "No job available: the daemon is not ready");
        }
        ok(
            id,
            json!({
                "id": self.session,
                "job": job,
                "extensions": ["algo", "keepalive"],
                "status": "OK",
            }),
        )
    }

    /// A new job on `template` (default: the current one) at the current difficulty.
    fn new_job(&mut self, template: Option<Arc<Template>>) -> Option<Value> {
        let t = template.or_else(|| self.shared.source.current())?;
        // A watch snapshot can outlive the template it originally pointed to.
        if self.shared.source.is_stale(&t) {
            return None;
        }
        // Unique per job of this template; when exhausted, wait for a new template (its
        // coinbase extra nonce is fresh).
        let Some(extra_nonce) = t.next_extra() else {
            self.shared.source.refresh();
            return None;
        };
        let id = format!("{:x}", self.shared.next_job.fetch_add(1, Ordering::Relaxed));
        let (target64, forced) = job::share_target(self.vardiff.diff(), t.target_top64());
        let msg = json!({
            "blob": hex::encode(t.blob(extra_nonce, [0; job::MINER_NONCE_LEN])),
            "job_id": id,
            "target": job::target_hex(target64),
            "height": t.height,
            "seed_hash": hex::encode(t.seed),
            "algo": ALGO,
        });
        // Stale jobs: other tip. Then keep at most MAX_TEMPLATES_PER_CONN live templates.
        let mut live: Vec<u64> = vec![t.id];
        for j in self.jobs.iter_mut().rev() {
            let Some(jt) = &j.template else { continue };
            if jt.prev_id != t.prev_id {
                j.template = None;
            } else if !live.contains(&jt.id) {
                if live.len() < MAX_TEMPLATES_PER_CONN {
                    live.push(jt.id);
                } else {
                    j.template = None;
                }
            }
        }
        self.jobs.push_back(Job {
            id,
            template: Some(t),
            extra_nonce,
            target64,
            forced,
            seen: HashSet::new(),
        });
        while self.jobs.len() > MAX_JOBS {
            self.jobs.pop_front();
        }
        Some(msg)
    }

    /// A vardiff job may have waited while the preceding submit reply was written.
    fn can_notify_job(&self, announcement: &Value) -> bool {
        let Some(id) = announcement["job_id"].as_str() else {
            return false;
        };
        self.jobs
            .iter()
            .rev()
            .find(|job| job.id == id)
            .and_then(|job| job.template.as_deref())
            .is_some_and(|template| !self.shared.source.is_stale(template))
    }

    fn on_template(&mut self) -> Option<Value> {
        let t = self.templates.borrow_and_update().clone()?;
        self.new_job(Some(t))
    }

    async fn submit(&mut self, id: &Value, params: &Value) -> (Option<Reply>, Option<Value>) {
        if let Err(r) = self.check_session(id, params) {
            return (Some(r), None);
        }
        let stats = Arc::clone(&self.shared.stats);
        let reject = |s: &mut Self, msg: &str, bad: bool| {
            StratumStats::bump(&s.shared.stats.rejected);
            if bad {
                s.bad += 1;
            }
            (Some(error(id, -1, msg)), None)
        };
        let job_id = params.get("job_id").and_then(Value::as_str).unwrap_or("");
        let Some(j) = self.jobs.iter().position(|j| j.id == job_id) else {
            return reject(self, "Invalid job id", true);
        };
        if !self.bucket.take(Instant::now()) {
            // On a trivial network target every share is a block candidate and an honest
            // miner submits at its hash rate: dropped, but not held against it.
            let forced = self.jobs[j].forced;
            return reject(self, "Too many submits", !forced);
        }
        let Some(template) = self.jobs[j].template.clone() else {
            return reject(self, "Block expired", false);
        };
        if self.shared.source.is_stale(&template) {
            self.jobs[j].template = None;
            return reject(self, "Block expired", false);
        }
        let Some(nonce) = params
            .get("nonce")
            .and_then(Value::as_str)
            .and_then(job::parse_nonce)
        else {
            return reject(self, "Invalid nonce", true);
        };
        let Some(claimed) = params
            .get("result")
            .and_then(Value::as_str)
            .and_then(job::parse_hash)
        else {
            return reject(self, "Invalid result", true);
        };
        // xmrig `rx/2` dialect: the RandomX v2 hash behind `result`; optional, checked if sent.
        let claimed_hash = match params.get("commitment") {
            None | Some(Value::Null) => None,
            Some(v) => match v.as_str().and_then(job::parse_hash) {
                Some(h) => Some(h),
                None => return reject(self, "Invalid commitment", true),
            },
        };
        if self.jobs[j].seen.len() >= MAX_SHARES_PER_JOB {
            return reject(self, "Too many shares for this job", true);
        }
        if self.jobs[j].seen.contains(&nonce) {
            return reject(self, "Duplicate share", true);
        }
        let (extra_nonce, target64) = (self.jobs[j].extra_nonce, self.jobs[j].target64);
        let now = Instant::now();
        if !self.shared.may_verify(self.group, now) {
            // Too many shares failing verification from this address group lately. The share
            // was not verified: a retry later is not a duplicate.
            StratumStats::bump(&stats.throttled);
            return reject(self, "Too many invalid shares: retry later", true);
        }
        self.jobs[j].seen.insert(nonce);
        let blob = template.blob(extra_nonce, nonce);
        StratumStats::bump(&stats.verified);
        let Some(share) = self.shared.verifier.hash(template.seed, blob.clone()).await else {
            tracing::error!("RandomX unavailable: cannot verify shares");
            return (Some(error(id, -1, "Internal error")), None);
        };
        if share.pow != claimed || claimed_hash.is_some_and(|h| h != share.hash) {
            self.shared.strike(self.group, now);
            return reject(self, "Bad hash", true);
        }
        let block = job::meets_network(&share.pow, template.target);
        if !block && !job::meets_share(&share.pow, target64) {
            self.shared.strike(self.group, now);
            return reject(self, "Low difficulty share", true);
        }
        StratumStats::bump(&stats.accepted);
        stats
            .accepted_difficulty
            .fetch_add(u64::MAX / target64.max(1), Ordering::Relaxed);
        self.shared.forgive(self.group);
        self.bad = self.bad.saturating_sub(1);
        if block {
            StratumStats::bump(&stats.blocks_found);
            tracing::info!(height = template.height, "block found");
            let shared = Arc::clone(self.shared);
            tokio::spawn(async move {
                let height = template.height;
                match shared.source.found(template, blob, share.pow).await {
                    Ok(outcome) => {
                        StratumStats::bump(&shared.stats.blocks_accepted);
                        tracing::info!(height, outcome, "block submitted");
                    }
                    Err(e) => tracing::warn!(height, "block rejected: {e}"),
                }
            });
        }
        let job = match self.vardiff.on_share(Instant::now()) {
            Some(_) => self.new_job(None),
            None => None,
        };
        (Some(ok(id, json!({"status": "OK"}))), job)
    }
}

fn notify_job(job: &Value) -> Value {
    json!({"jsonrpc": "2.0", "method": "job", "params": job})
}

async fn send(wr: &mut (impl AsyncWrite + Unpin), msg: &Value) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(msg).map_err(std::io::Error::other)?;
    bytes.push(b'\n');
    tokio::time::timeout(WRITE_TIMEOUT, async {
        wr.write_all(&bytes).await?;
        wr.flush().await
    })
    .await
    .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;

    /// IPv6 listeners are IPv6-only (D184, as P2Pool): `0.0.0.0:p` and `[::]:p` bind side by
    /// side (a dual-stack `[::]` would take the IPv4 port too and fail here on Linux).
    #[tokio::test]
    async fn ipv4_and_ipv6_listen_on_one_port() {
        let v4 = bind_listener("0.0.0.0:0".parse().expect("addr")).expect("ipv4");
        let port = v4.local_addr().expect("addr").port();
        match bind_listener(SocketAddr::from(([0u16; 8], port))) {
            Ok(v6) => assert_eq!(v6.local_addr().expect("addr").port(), port),
            // A host without IPv6 (the default listener is optional there).
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
                ) || e.raw_os_error() == Some(97) => {}
            Err(e) => panic!("[::]:{port} next to 0.0.0.0:{port}: {e}"),
        }
    }

    /// Several listeners serve one bridge; an optional one that cannot bind is skipped.
    #[tokio::test]
    async fn optional_listeners_may_fail() {
        let taken = bind_listener("127.0.0.1:0".parse().expect("addr")).expect("bind");
        let busy = taken.local_addr().expect("addr");
        let mut cfg = Config::new([0; 52]);
        cfg.bind = "127.0.0.1:0".parse().expect("addr");
        cfg.also_bind = vec!["127.0.0.1:0".parse().expect("addr")];
        cfg.try_bind = vec![busy];
        let (_tx, rx) = watch::channel(None);
        let source = Arc::new(Fixed(rx));
        let s = Stratum::start_with_source(cfg.clone(), source.clone(), ShareVerifier::new(1))
            .await
            .expect("start");
        assert_eq!(
            s.local_addrs().len(),
            2,
            "the busy optional address is skipped"
        );
        assert!(
            tokio::net::TcpStream::connect(s.local_addrs()[1])
                .await
                .is_ok()
        );
        // A required address that cannot bind fails the start.
        cfg.also_bind = vec![busy];
        cfg.try_bind = Vec::new();
        assert!(
            Stratum::start_with_source(cfg, source, ShareVerifier::new(1))
                .await
                .is_err()
        );
    }

    /// A fixture job source controlled by its watch sender.
    #[derive(Debug)]
    struct Fixed(TemplateRx);

    impl JobSource for Fixed {
        fn subscribe(&self) -> TemplateRx {
            self.0.clone()
        }
        fn current(&self) -> Option<Arc<Template>> {
            self.0.borrow().clone()
        }
        fn refresh(&self) {}
        fn found(
            &self,
            _: Arc<Template>,
            _: Vec<u8>,
            _: [u8; 32],
        ) -> crate::source::BoxFuture<Result<String, String>> {
            Box::pin(async { Err("no".into()) })
        }
    }

    #[tokio::test]
    async fn owned_stratum_waits_for_work_on_one_stream_and_ends_on_eof() {
        let mut cfg = Config::new([0; 52]);
        cfg.bind = "127.0.0.1:0".parse().expect("loopback");
        let (_templates, rx) = watch::channel(None);
        let bridge = Stratum::start_with_source(cfg, Arc::new(Fixed(rx)), ShareVerifier::new(1))
            .await
            .expect("bound bridge");
        let (client, server) = tokio::io::duplex(8192);
        let (rd, wr) = tokio::io::split(server);
        let client = async move {
            let (rd, mut wr) = tokio::io::split(client);
            let mut rd = BufReader::new(rd);
            let login = json!({"id": 1, "jsonrpc": "2.0", "method": "login", "params": {
                "algo": ["rx/xkd"],
            }});
            send(&mut wr, &login).await.expect("write login");
            let mut line = Vec::new();
            assert!(matches!(
                read_line(&mut rd, &mut line).await,
                Ok(Line::Complete)
            ));
            let result: Value = serde_json::from_slice(&line).expect("login reply");
            assert_eq!(result["result"]["status"], "OK");
            assert!(result["result"]["id"].is_string());
            assert!(result["result"]["job"].is_null());
            wr.shutdown().await.expect("close the input");
        };
        tokio::time::timeout(Duration::from_secs(3), async {
            let (served, ()) = tokio::join!(bridge.serve_owned_stream(rd, wr), client);
            served.expect("EOF completes the owned session");
        })
        .await
        .expect("owned stream fixture");
        assert_eq!(StratumStats::get(&bridge.stats().connections), 0);
    }

    #[tokio::test]
    async fn queued_job_is_not_notified_after_its_source_withdraws_it() {
        let header = kd_core::types::Header {
            height: 1,
            timestamp: 1_800_000_000,
            prev_id: [1; 48],
            tx_root: [2; 48],
            witness_root: [3; 48],
            state_root: [0; 52],
            weight: 0,
            fees: 0,
            generated: 0,
            epochs_proven: 0,
            epoch_root: [4; 48],
            nonce: 0,
        };
        let template = Template::from_rpc(
            1,
            &json!({
                "height": header.height,
                "header": hex::encode(header.encode()),
                "body": "",
                "witnesses": "",
                "target": format!("{:#066x}", ruint::aliases::U256::MAX),
                "seed": "00".repeat(32),
            }),
        )
        .expect("job template");
        let (templates, rx) = watch::channel(Some(Arc::new(template)));
        let (_stop, shutdown) = watch::channel(false);
        let shared = Arc::new(Shared {
            cfg: Config::new([0; 52]),
            source: Arc::new(Fixed(rx)),
            verifier: ShareVerifier::new(1),
            stats: Arc::new(StratumStats::default()),
            per_ip: Mutex::new(HashMap::new()),
            strikes: Mutex::new(HashMap::new()),
            next_job: AtomicU64::new(1),
            shutdown,
        });
        let mut conn = Conn::new(&shared, IpAddr::from([127, 0, 0, 1]));
        let queued = conn.new_job(None).expect("queued job");
        assert!(conn.can_notify_job(&queued));
        templates.send_replace(None);
        assert!(!conn.can_notify_job(&queued));
    }

    #[tokio::test]
    async fn line_reader_is_bounded() {
        let mut data: &[u8] = b"{\"a\":1}\n{\"b\":2}\r\npartial";
        let mut r = BufReader::new(&mut data);
        let mut buf = Vec::new();
        assert!(matches!(
            read_line(&mut r, &mut buf).await,
            Ok(Line::Complete)
        ));
        assert_eq!(buf, b"{\"a\":1}\n");
        buf.clear();
        assert!(matches!(
            read_line(&mut r, &mut buf).await,
            Ok(Line::Complete)
        ));
        buf.clear();
        assert!(matches!(read_line(&mut r, &mut buf).await, Ok(Line::Eof)));

        let long = vec![b'x'; MAX_LINE * 3];
        let mut data: &[u8] = &long;
        let mut r = BufReader::new(&mut data);
        let mut buf = Vec::new();
        assert!(matches!(
            read_line(&mut r, &mut buf).await,
            Ok(Line::TooLong)
        ));
        assert_eq!(buf.len(), MAX_LINE + 1);

        let mut exact = vec![b'x'; MAX_LINE];
        exact.push(b'\n');
        let mut data: &[u8] = &exact;
        let mut r = BufReader::new(&mut data);
        let mut buf = Vec::new();
        assert!(matches!(
            read_line(&mut r, &mut buf).await,
            Ok(Line::Complete)
        ));
    }

    #[test]
    fn ipv6_is_grouped_by_64() {
        let a: IpAddr = "2001:db8:1:2:aaaa::1".parse().expect("ip");
        let b: IpAddr = "2001:db8:1:2:ffff:1:2:3".parse().expect("ip");
        let c: IpAddr = "2001:db8:1:3::1".parse().expect("ip");
        assert_eq!(ip_group(a), ip_group(b));
        assert_ne!(ip_group(a), ip_group(c));
        assert_eq!(ip_group(a), "2001:db8:1:2::".parse::<IpAddr>().expect("ip"));
        let v4: IpAddr = "10.1.2.3".parse().expect("ip");
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().expect("ip");
        assert_eq!(ip_group(v4), v4);
        assert_eq!(ip_group(mapped), v4);
        assert_ne!(ip_group("10.1.2.4".parse().expect("ip")), ip_group(v4));
    }

    #[test]
    fn secrets_compare_exactly() {
        assert!(same_secret(b"hunter2", b"hunter2"));
        assert!(!same_secret(b"hunter2", b"hunter3"));
        assert!(!same_secret(b"hunter2", b"hunter"));
        assert!(same_secret(b"", b""));
    }

    #[test]
    fn bucket_limits_rate() {
        let t0 = Instant::now();
        let mut b = Bucket::new(5, t0);
        let burst = (0..100).filter(|_| b.take(t0)).count();
        assert_eq!(burst, 10);
        assert!(!b.take(t0));
        assert!(b.take(t0 + Duration::from_millis(200)));
        assert!(!b.take(t0 + Duration::from_millis(200)));
    }
}
