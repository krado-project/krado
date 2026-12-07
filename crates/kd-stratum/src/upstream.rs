//! Daemon side: polls `get_info`, fetches block templates and submits found blocks over the
//! daemon's JSON-RPC (HTTP).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsonrpsee::core::client::ClientT;
use jsonrpsee::rpc_params;
use jsonrpsee_http_client::{HttpClient, HttpClientBuilder};
use serde_json::{Value, json};
use tokio::sync::{Notify, oneshot, watch};

use crate::job::Template;
use crate::verify::ShareVerifier;

/// Largest template response or block submission before the daemon reported its limit (or
/// for a daemon that does not report one).
const DEFAULT_RPC_BODY: u32 = 128 * 1024 * 1024;
/// Largest `get_info` response.
const INFO_BODY: u32 = 1 << 20;

/// The body limit for templates and submissions: the daemon's `max_rpc_body` (derived from
/// the consensus maximum block size, `kd_node::rpc::max_rpc_body`), at least the default.
fn data_limit(info: &Value) -> u32 {
    info.get("max_rpc_body")
        .and_then(Value::as_u64)
        .map_or(DEFAULT_RPC_BODY, |l| {
            u32::try_from(l).unwrap_or(u32::MAX).max(DEFAULT_RPC_BODY)
        })
}

fn client(url: &str, timeout: Duration, limit: u32) -> Result<HttpClient, String> {
    HttpClientBuilder::default()
        .request_timeout(timeout)
        .max_request_size(limit)
        .max_response_size(limit)
        .build(url)
        .map_err(|e| format!("daemon rpc {url}: {e}"))
}

/// A found block waiting for its submission, and where its outcome goes.
type Queued = (
    Arc<Template>,
    Vec<u8>,
    oneshot::Sender<Result<String, String>>,
);

/// Found blocks: at most one `submit_block` in flight, at most one waiting (the newest).
#[derive(Debug, Default)]
struct SubmitQueue {
    busy: bool,
    waiting: Option<Queued>,
}

/// The outcome of a found block that a newer one replaced before its submission.
pub const SUPERSEDED: &str = "superseded by a newer block";

/// Current template, shared with every connection.
pub type TemplateRx = watch::Receiver<Option<Arc<Template>>>;

/// Connection to the daemon and the current template.
#[derive(Debug)]
pub struct Upstream {
    /// A handle to this upstream (set by [`Upstream::shared`], for `JobSource::found`).
    me: std::sync::OnceLock<std::sync::Weak<Upstream>>,
    url: String,
    timeout: Duration,
    /// `get_info` polls.
    client: HttpClient,
    /// Templates and submissions, with the body limit it was built for.
    data: Mutex<(u32, HttpClient)>,
    miner_pd: String,
    tx: watch::Sender<Option<Arc<Template>>>,
    refresh_now: Notify,
    next_id: AtomicU64,
    /// Found blocks: the trusted RPC serves a bounded number of requests at a time (16), so
    /// the bridge never has more than one `submit_block` in progress.
    submits: Mutex<SubmitQueue>,
}

impl Upstream {
    /// New upstream for the daemon RPC at `url` (`http://host:port`), paying `miner_pd`.
    pub fn new(
        url: &str,
        miner_pd: [u8; kd_core::field::WIDE_BYTES],
        timeout: Duration,
    ) -> Result<Self, String> {
        Ok(Self {
            me: std::sync::OnceLock::new(),
            url: url.to_owned(),
            timeout,
            client: client(url, timeout, INFO_BODY)?,
            data: Mutex::new((DEFAULT_RPC_BODY, client(url, timeout, DEFAULT_RPC_BODY)?)),
            miner_pd: hex::encode(miner_pd),
            tx: watch::channel(None).0,
            refresh_now: Notify::new(),
            next_id: AtomicU64::new(1),
            submits: Mutex::new(SubmitQueue::default()),
        })
    }

    /// Share `self` (the [`JobSource`] needs a handle to submit from a spawned future).
    pub fn shared(self) -> Arc<Self> {
        let a = Arc::new(self);
        let _ = a.me.set(Arc::downgrade(&a));
        a
    }

    fn clone_handle(&self) -> Option<Arc<Self>> {
        self.me.get().and_then(std::sync::Weak::upgrade)
    }

    /// Receiver of template changes.
    pub fn subscribe(&self) -> TemplateRx {
        self.tx.subscribe()
    }

    /// The current template, if any.
    pub fn current(&self) -> Option<Arc<Template>> {
        self.tx.borrow().clone()
    }

    /// Ask for a new template now (e.g. after a found block).
    pub fn refresh(&self) {
        self.refresh_now.notify_one();
    }

    async fn tip(&self) -> Result<[u8; kd_core::field::ID_BYTES], String> {
        let v: Value = self
            .client
            .request("get_info", rpc_params![])
            .await
            .map_err(|e| format!("get_info: {e}"))?;
        self.set_limit(data_limit(&v));
        let tip = v
            .get("tip")
            .and_then(Value::as_str)
            .and_then(|s| hex::decode(s).ok())
            .ok_or_else(|| "get_info: missing tip".to_owned())?;
        <[u8; kd_core::field::ID_BYTES]>::try_from(tip.as_slice())
            .map_err(|_| "get_info: bad tip".to_owned())
    }

    /// Rebuild the template client if the daemon's limit changed.
    fn set_limit(&self, limit: u32) {
        let Ok(mut g) = self.data.lock() else {
            return;
        };
        if g.0 != limit
            && let Ok(c) = client(&self.url, self.timeout, limit)
        {
            *g = (limit, c);
        }
    }

    /// The body limit of template and submission requests.
    pub fn data_limit(&self) -> u32 {
        self.data.lock().map_or(DEFAULT_RPC_BODY, |g| g.0)
    }

    fn data_client(&self) -> Result<HttpClient, String> {
        self.data
            .lock()
            .map(|g| g.1.clone())
            .map_err(|_| "daemon client lock poisoned".to_owned())
    }

    async fn fetch(&self) -> Result<Template, String> {
        // A random coinbase extra-nonce makes every template (and so every job) unique, also
        // across restarts of the bridge.
        let extra = getrandom::u64()
            .map_err(|e| format!("getrandom: {e}"))?
            .to_le_bytes();
        let v: Value = self
            .data_client()?
            .request(
                "get_block_template",
                rpc_params![json!({"miner_pd": self.miner_pd, "extra_nonce": hex::encode(extra)})],
            )
            .await
            .map_err(|e| format!("get_block_template: {e}"))?;
        Template::from_rpc(self.next_id.fetch_add(1, Ordering::Relaxed), &v)
    }

    /// Submit a solved block: `header` is the solved hashing blob of `template`. Returns the
    /// daemon's outcome (`new-tip`, `side-branch`) or its error.
    pub async fn submit(&self, template: &Template, header: &[u8]) -> Result<String, String> {
        let v: Value = self
            .data_client()?
            .request(
                "submit_block",
                rpc_params![json!({
                    "header": hex::encode(header),
                    "body": template.body,
                    "witnesses": template.witnesses,
                })],
            )
            .await
            .map_err(|e| format!("submit_block: {e}"))?;
        Ok(v.get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned())
    }

    /// Submits a found block with at most one `submit_block` in flight: while one is in
    /// progress, a found block waits, and a newer one replaces the waiting one (whose outcome is
    /// [`SUPERSEDED`]: on the same tip only one block can win, and a block on an older tip is
    /// stale). The block in flight is never cancelled.
    pub async fn submit_coalesced(
        self: &Arc<Self>,
        template: Arc<Template>,
        header: Vec<u8>,
    ) -> Result<String, String> {
        let (tx, rx) = oneshot::channel();
        let start = {
            let mut q = self
                .submits
                .lock()
                .map_err(|_| "submit queue lock poisoned".to_owned())?;
            if q.busy {
                if let Some((_, _, old)) = q.waiting.replace((template, header, tx)) {
                    let _ = old.send(Err(SUPERSEDED.into()));
                }
                None
            } else {
                q.busy = true;
                Some((template, header, tx))
            }
        };
        if let Some(first) = start {
            // The submissions run in their own task: a caller that goes away does not stall
            // the queue.
            let me = Arc::clone(self);
            tokio::spawn(async move {
                let mut next = Some(first);
                while let Some((t, h, tx)) = next {
                    let r = me.submit(&t, &h).await;
                    me.refresh();
                    let _ = tx.send(r);
                    next = match me.submits.lock() {
                        Ok(mut q) => {
                            let n = q.waiting.take();
                            if n.is_none() {
                                q.busy = false;
                            }
                            n
                        }
                        Err(_) => None,
                    };
                }
            });
        }
        rx.await
            .unwrap_or_else(|_| Err("submission task ended".into()))
    }

    fn withdraw_obsolete(&self, tip: [u8; kd_core::field::ID_BYTES]) {
        self.tx.send_if_modified(|current| {
            if current.as_ref().is_some_and(|t| t.prev_id != tip) {
                *current = None;
                return true;
            }
            false
        });
    }

    /// Poll loop: a new template when the tip changes, every `refresh`, and on [`Self::refresh`].
    pub async fn run(self: Arc<Self>, poll: Duration, refresh: Duration, verifier: ShareVerifier) {
        let mut last_fetch: Option<Instant> = None;
        let mut first = true;
        let mut failing = false;
        loop {
            let forced = if first {
                first = false;
                true
            } else {
                tokio::select! {
                    () = tokio::time::sleep(poll) => false,
                    () = self.refresh_now.notified() => true,
                }
            };
            let cur = self.current();
            let tip = match self.tip().await {
                Ok(t) => t,
                Err(e) => {
                    if !failing {
                        tracing::warn!("daemon unreachable: {e}");
                        failing = true;
                    }
                    continue;
                }
            };
            self.withdraw_obsolete(tip);
            let tip_changed = cur.as_ref().is_none_or(|c| c.prev_id != tip);
            let old = last_fetch.is_none_or(|t| t.elapsed() >= refresh);
            if !(forced || tip_changed || old) {
                continue;
            }
            match self.fetch().await {
                Ok(t) => {
                    if t.prev_id != tip {
                        // Conflicting observations: no template is known current until a
                        // consistent refresh. This is the only publisher of new templates.
                        self.tx.send_if_modified(|current| current.take().is_some());
                        continue;
                    }
                    if cur.as_ref().is_none_or(|c| c.seed != t.seed)
                        && !verifier.prepare(t.seed).await
                    {
                        tracing::error!("RandomX cache allocation failed");
                    }
                    // Both fetching the template and preparing its seed may take time.
                    let latest = match self.tip().await {
                        Ok(tip) => tip,
                        Err(e) => {
                            if !failing {
                                tracing::warn!("cannot confirm template parent: {e}");
                                failing = true;
                            }
                            continue;
                        }
                    };
                    self.withdraw_obsolete(latest);
                    if t.prev_id != latest {
                        continue;
                    }
                    failing = false;
                    tracing::debug!(height = t.height, id = t.id, "new block template");
                    last_fetch = Some(Instant::now());
                    self.tx.send_replace(Some(Arc::new(t)));
                }
                Err(e) => {
                    if !failing {
                        tracing::warn!("no block template: {e}");
                        failing = true;
                    }
                }
            }
        }
    }
}

impl crate::source::JobSource for Upstream {
    fn subscribe(&self) -> TemplateRx {
        Upstream::subscribe(self)
    }

    fn current(&self) -> Option<Arc<Template>> {
        Upstream::current(self)
    }

    fn refresh(&self) {
        Upstream::refresh(self);
    }

    fn found(
        &self,
        template: Arc<Template>,
        blob: Vec<u8>,
        _pow: [u8; 32],
    ) -> crate::source::BoxFuture<Result<String, String>> {
        let me = self.clone_handle();
        Box::pin(async move {
            let me = me.ok_or("upstream not shared (Upstream::shared)")?;
            me.submit_coalesced(template, blob).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fixture_template(parent: u8) -> Value {
        let header = hex::encode(
            kd_core::types::Header {
                height: 1,
                timestamp: 1_800_000_000,
                prev_id: [parent; 48],
                tx_root: [2; 48],
                witness_root: [3; 48],
                state_root: [0; 52],
                weight: 0,
                fees: 0,
                generated: 0,
                epochs_proven: 0,
                epoch_root: [4; 48],
                nonce: 0,
            }
            .encode(),
        );
        json!({"height": 1, "header": header, "body": "", "witnesses": "",
               "target": format!("{:#066x}", ruint::aliases::U256::MAX),
               "seed": "00".repeat(32)})
    }

    #[tokio::test]
    async fn mismatched_refresh_parent_withdraws_previously_current_template() {
        let mut rpc = jsonrpsee::server::RpcModule::new(());
        rpc.register_method("get_info", |_, _, _| json!({"tip": hex::encode([2; 48])}))
            .expect("register tip");
        rpc.register_method("get_block_template", |_, _, _| fixture_template(3))
            .expect("register template");
        let server = jsonrpsee::server::Server::builder()
            .build("127.0.0.1:0")
            .await
            .expect("server");
        let url = format!("http://{}", server.local_addr().expect("address"));
        let handle = server.start(rpc);
        let upstream = Upstream::new(&url, [0; 52], Duration::from_secs(10))
            .expect("upstream")
            .shared();
        let current = Arc::new(Template::from_rpc(0, &fixture_template(2)).expect("template"));
        upstream.tx.send_replace(Some(Arc::clone(&current)));
        let mut publications = upstream.subscribe();
        let runner = tokio::spawn(Arc::clone(&upstream).run(
            Duration::from_secs(60),
            Duration::from_secs(60),
            ShareVerifier::new(1),
        ));
        tokio::time::timeout(Duration::from_secs(10), publications.changed())
            .await
            .expect("withdrawal deadline")
            .expect("subscription");
        assert!(publications.borrow_and_update().is_none());
        assert!(crate::source::JobSource::is_stale(&*upstream, &current));
        runner.abort();
        handle.stop().ok();
    }

    #[tokio::test]
    async fn solo_template_withdrawn_until_parent_is_reconfirmed() {
        use std::sync::atomic::AtomicU8;

        #[derive(Default)]
        struct Fixture {
            tip: AtomicU8,
            calls: AtomicU8,
            first_fetch: Notify,
            allow_first: Notify,
            second_fetch: Notify,
            allow_second: Notify,
        }
        let fixture = Arc::new(Fixture::default());
        fixture.tip.store(2, Ordering::SeqCst);
        let mut rpc = jsonrpsee::server::RpcModule::new(Arc::clone(&fixture));
        rpc.register_method(
            "get_info",
            |_, f, _| json!({"tip": hex::encode([f.tip.load(Ordering::SeqCst); 48])}),
        )
        .expect("register tip");
        rpc.register_async_method("get_block_template", |_, f, _| async move {
            let parent = f.tip.load(Ordering::SeqCst);
            match f.calls.fetch_add(1, Ordering::SeqCst) {
                0 => {
                    f.first_fetch.notify_one();
                    f.allow_first.notified().await;
                    f.tip.store(3, Ordering::SeqCst);
                }
                1 => {
                    f.second_fetch.notify_one();
                    f.allow_second.notified().await;
                }
                _ => {}
            }
            fixture_template(parent)
        })
        .expect("register template");
        let server = jsonrpsee::server::Server::builder()
            .build("127.0.0.1:0")
            .await
            .expect("server");
        let url = format!("http://{}", server.local_addr().expect("address"));
        let handle = server.start(rpc);
        let upstream = Upstream::new(&url, [0; 52], Duration::from_secs(10))
            .expect("upstream")
            .shared();
        let old = Arc::new(Template::from_rpc(0, &fixture_template(1)).expect("old template"));
        upstream.tx.send_replace(Some(Arc::clone(&old)));
        let mut publications = upstream.subscribe();
        let runner = tokio::spawn(Arc::clone(&upstream).run(
            Duration::from_millis(20),
            Duration::from_secs(3600),
            ShareVerifier::new(1),
        ));
        tokio::time::timeout(Duration::from_secs(10), fixture.first_fetch.notified())
            .await
            .expect("first fetch");
        assert!(upstream.current().is_none());
        assert!(crate::source::JobSource::is_stale(&*upstream, &old));
        assert_eq!(publications.has_changed().ok(), Some(true));
        assert!(publications.borrow_and_update().is_none());

        fixture.allow_first.notify_one();
        tokio::time::timeout(Duration::from_secs(10), fixture.second_fetch.notified())
            .await
            .expect("second fetch after the tip advanced during the first");
        assert!(upstream.current().is_none());
        assert_eq!(publications.has_changed().ok(), Some(false));
        fixture.allow_second.notify_one();
        tokio::time::timeout(Duration::from_secs(15), publications.changed())
            .await
            .expect("publication deadline")
            .expect("subscription");
        assert_eq!(upstream.current().map(|t| t.prev_id), Some([3; 48]));
        runner.abort();
        handle.stop().ok();
    }

    /// At most one `submit_block` in flight (the trusted RPC answers HTTP 429 beyond its 16
    /// requests in progress): blocks found meanwhile wait, the newest replacing older ones.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_submit_block_in_flight() {
        use std::sync::atomic::AtomicUsize;
        #[derive(Default)]
        struct Counts {
            now: AtomicUsize,
            max: AtomicUsize,
            calls: AtomicUsize,
        }
        let counts = Arc::new(Counts::default());
        let mut m = jsonrpsee::server::RpcModule::new(Arc::clone(&counts));
        m.register_async_method("submit_block", |_, c, _| async move {
            let n = c.now.fetch_add(1, Ordering::SeqCst) + 1;
            c.max.fetch_max(n, Ordering::SeqCst);
            c.calls.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(300)).await;
            c.now.fetch_sub(1, Ordering::SeqCst);
            Ok::<_, jsonrpsee::types::ErrorObjectOwned>(json!({"outcome": "new-tip"}))
        })
        .expect("register");
        let server = jsonrpsee::server::Server::builder()
            .build("127.0.0.1:0")
            .await
            .expect("server");
        let url = format!("http://{}", server.local_addr().expect("addr"));
        let handle = server.start(m);
        let u = Upstream::new(&url, [0; 52], Duration::from_secs(10))
            .expect("url")
            .shared();
        let t = Arc::new(Template::from_rpc(1, &fixture_template(1)).expect("template"));
        let mut tasks = Vec::new();
        for i in 0..20u8 {
            let u = Arc::clone(&u);
            let t = Arc::clone(&t);
            tasks.push(tokio::spawn(
                async move { u.submit_coalesced(t, vec![i]).await },
            ));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut ok = Vec::new();
        for (i, task) in tasks.into_iter().enumerate() {
            match task.await.expect("task") {
                Ok(o) => ok.push((i, o)),
                Err(e) => assert_eq!(e, SUPERSEDED, "{i}"),
            }
        }
        assert_eq!(counts.max.load(Ordering::SeqCst), 1, "never two at once");
        // The first went out at once, the last one (newest) after it; the rest were replaced.
        assert_eq!(ok.iter().map(|x| x.0).collect::<Vec<_>>(), vec![0, 19]);
        assert_eq!(counts.calls.load(Ordering::SeqCst), 2);
        // The queue is idle again: the next block goes out at once.
        assert!(u.submit_coalesced(t, vec![0]).await.is_ok());
        assert_eq!(counts.calls.load(Ordering::SeqCst), 3);
        handle.stop().ok();
    }

    #[test]
    fn template_limit_follows_the_daemon() {
        assert_eq!(data_limit(&json!({})), DEFAULT_RPC_BODY);
        assert_eq!(data_limit(&json!({"max_rpc_body": 5})), DEFAULT_RPC_BODY);
        assert_eq!(
            data_limit(&json!({"max_rpc_body": 4_000_000_000u64})),
            4_000_000_000
        );
        assert_eq!(data_limit(&json!({"max_rpc_body": u64::MAX})), u32::MAX);
        let u = Upstream::new("http://127.0.0.1:1", [0; 52], Duration::from_secs(1)).expect("url");
        assert_eq!(u.data_limit(), DEFAULT_RPC_BODY);
        u.set_limit(u32::MAX);
        assert_eq!(u.data_limit(), u32::MAX);
    }
}
