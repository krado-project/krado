//! The pool service (06 §6.12, 07 §7.12): the share chain next to the operator's `kradod`,
//! templates whose coinbase pays the PPLNS window, the Stratum job source, own and received
//! shares, persistence of shares and of the payout index.
//!
//! Every received share goes through [`Pool::accept`]: rules 1–3 against the stored chain,
//! rule 4 by `kradod` (`check_template_header`), rule 5 (split, `tx_root`), the anti-spam
//! rule, and only then the proof of work of rule 6 (RandomX light mode, or a mock in tests).

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_core::types::{Header, Tx, Witness};
use kd_stratum::job::Template;
use kd_stratum::source::{BoxFuture, JobSource};
use kd_stratum::upstream::TemplateRx;
use ruint::aliases::U256;
use serde_json::{Value, json};
use tokio::sync::{Notify, broadcast, watch};

use crate::chain::{Inserted, MainCheck, Prepared, Reject, ShareChain};
use crate::main_rpc::{BodyVerdict, CheckError, MainInfo, MainRpc, TemplateRequest, work};
use crate::math;
use crate::params::{ChainParams, split_seed};
use crate::payout::Payout;
use crate::share::{Id, MAX_SHARE_TXIDS, Share};
use crate::zone::OwnShares;

/// Proof-of-work hashing for shares (RandomX v2 light mode in production).
pub trait SharePow: Send + Sync + std::fmt::Debug + 'static {
    /// The proof-of-work value of `blob` under `seed`; `None` if hashing is unavailable.
    fn pow(&self, seed: [u8; 32], blob: Vec<u8>) -> BoxFuture<Option<[u8; 32]>>;
}

/// RandomX v2 light mode on a bounded number of blocking threads (kd-stratum's verifier).
#[derive(Clone, Debug)]
pub struct RandomxPow(pub kd_stratum::verify::ShareVerifier);

impl SharePow for RandomxPow {
    fn pow(&self, seed: [u8; 32], blob: Vec<u8>) -> BoxFuture<Option<[u8; 32]>> {
        let v = self.0.clone();
        Box::pin(async move { v.hash(seed, blob).await.map(|h| h.pow) })
    }
}

/// Pool settings.
#[derive(Clone, Debug)]
pub struct PoolConfig {
    /// Chain parameters.
    pub params: ChainParams,
    /// The main network's id (06 §6.7).
    pub network_id: [u8; 32],
    /// `MIN_COINBASE_OUTPUT` of the main chain.
    pub min_coinbase_output: u64,
    /// Data directory (shares, payout index); `None`: memory only.
    pub data_dir: Option<PathBuf>,
    /// Daemon poll interval.
    pub poll: Duration,
    /// Template refresh interval (new transactions).
    pub refresh: Duration,
    /// Coinbase bytes reserved in templates.
    pub coinbase_reserve: u64,
    /// Template option `min_tx_age` (06 §6.12.7).
    pub min_tx_age: u64,
}

/// A transaction and its witness the node holds from a template (served with `GetShareTxs`).
pub type HeldTx = Arc<(Tx, Witness)>;

/// The result of checking a stored share's body with `kradod` (`validate_block_template`,
/// 06 §6.12.3, D184).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyCheck {
    /// Every body rule holds.
    Valid,
    /// A rule fails.
    Invalid(String),
    /// Transactions neither the node's `kradod` nor the caller holds: their indexes.
    Missing(Vec<u32>),
    /// Not judged (the share is not on the daemon's tip, the share is gone, the daemon failed).
    NotJudged(String),
}

impl PoolConfig {
    /// Defaults for `params` on the network `network_id`.
    pub fn new(params: ChainParams, network_id: [u8; 32]) -> Self {
        Self {
            params,
            network_id,
            min_coinbase_output: 1_000_000,
            data_dir: None,
            poll: Duration::from_millis(500),
            refresh: Duration::from_secs(30),
            coinbase_reserve: 12_000,
            min_tx_age: 10,
        }
    }
}

/// Something the overlay should do after the pool changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolEvent {
    /// A share was stored: relay it (not back to `from`).
    Stored {
        /// Its id.
        id: Id,
        /// The peer it came from (`None`: our own).
        from: Option<u64>,
        /// It became the tip.
        new_tip: bool,
        /// Own shares it names (as a validated share of another node) that stopped being
        /// unpropagated with it, oldest first (06 §6.12.6, D196 as amended): relay them
        /// outside the home zone before it.
        propagated: Vec<Id>,
    },
    /// Resolve a retried orphan through the same overlay handling as a direct reply.
    Retry {
        /// Original peer, still scoped to its connection.
        from: u64,
        /// Share being retried.
        id: Id,
        /// Whether a full copy may be needed.
        pruned: bool,
        /// The validation result, including any newly discovered dependency.
        result: Result<Accepted, Reject>,
    },
}

/// Counters.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PoolStats {
    /// Own shares stored.
    pub own_shares: u64,
    /// Own shares that met the main target.
    pub blocks_found: u64,
    /// Found blocks the daemon accepted.
    pub blocks_accepted: u64,
    /// Received shares stored.
    pub received: u64,
    /// Received shares refused as invalid.
    pub invalid: u64,
    /// Templates built.
    pub templates: u64,
    /// Stored shares (own or received) that met the main target: pool blocks.
    pub pool_blocks: u64,
    /// Received live shares whose body `kradod` found valid (`--check-live-shares`).
    pub bodies_valid: u64,
    /// Received live shares whose body broke a rule.
    pub bodies_invalid: u64,
}

/// A pool block seen since the start: a stored share that met the main target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolBlock {
    /// Main-chain height.
    pub height: u64,
    /// Header timestamp.
    pub timestamp: u64,
    /// Share-chain height.
    pub side_height: u64,
    /// Found by this node's miners.
    pub own: bool,
}

/// What a received share became.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// Stored.
    Stored(Inserted),
    /// Kept as an orphan: the parent or an uncle is missing (fetch it).
    Orphan(Id),
    /// `kradod` does not know the main parent yet (retried after the next main tip).
    MainUnknown,
}

/// A template we handed out, kept to complete found hashes.
#[derive(Debug)]
struct Built {
    share: Share,
    main: MainCheck,
    main_target: U256,
    body_hex: String,
    witnesses_hex: String,
}

/// Most templates kept for found hashes.
const KEEP_TEMPLATES: usize = 16;
/// Most orphans kept.
const MAX_ORPHANS: usize = 1024;
/// Most bytes of orphans kept.
const MAX_ORPHAN_BYTES: usize = 64 << 20;
/// Most orphans kept per peer.
const MAX_ORPHANS_PER_PEER: usize = 64;
/// Orphans are kept this long.
const ORPHAN_TTL: Duration = Duration::from_secs(60);
/// Pace replay batches while trusted main-header context is warming up.
const HEADER_STATE_RETRY_DELAY: Duration = Duration::from_millis(250);

/// The validation path to resume once a missing dependency arrives (D210).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OrphanMode {
    Ordinary { pruned: bool, from: Option<u64> },
    SyncBase { from: Option<u64> },
}

impl OrphanMode {
    fn peer(self) -> Option<u64> {
        match self {
            Self::Ordinary { from, .. } | Self::SyncBase { from } => from,
        }
    }
}

#[derive(Debug, Default)]
struct OrphanUsage {
    ids: HashSet<Id>,
    bytes: usize,
    per_peer: HashMap<u64, usize>,
}

/// A reservation belongs to the share throughout storage, waiting and validation.
#[derive(Debug)]
struct OrphanHold {
    usage: Arc<Mutex<OrphanUsage>>,
    id: Id,
    from: Option<u64>,
    size: usize,
    deadline: tokio::time::Instant,
}

impl OrphanHold {
    fn reserve(
        usage: &Arc<Mutex<OrphanUsage>>,
        id: Id,
        from: Option<u64>,
        size: usize,
    ) -> Option<Self> {
        let mut u = usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if u.ids.len() >= MAX_ORPHANS
            || u.bytes.saturating_add(size) > MAX_ORPHAN_BYTES
            || from
                .is_some_and(|p| u.per_peer.get(&p).copied().unwrap_or(0) >= MAX_ORPHANS_PER_PEER)
            || !u.ids.insert(id)
        {
            return None;
        }
        u.bytes += size;
        if let Some(p) = from {
            *u.per_peer.entry(p).or_default() += 1;
        }
        Some(Self {
            usage: Arc::clone(usage),
            id,
            from,
            size,
            deadline: tokio::time::Instant::now() + ORPHAN_TTL,
        })
    }

    fn expired(&self) -> bool {
        tokio::time::Instant::now() >= self.deadline
    }

    async fn before_expiry<T>(&self, task: impl std::future::Future<Output = T>) -> Option<T> {
        if self.expired() {
            return None;
        }
        let result = tokio::time::timeout_at(self.deadline, task).await.ok()?;
        (!self.expired()).then_some(result)
    }

    async fn retry_slot(
        &self,
        sem: Arc<tokio::sync::Semaphore>,
    ) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.before_expiry(sem.acquire_owned()).await?.ok()
    }
}

impl Drop for OrphanHold {
    fn drop(&mut self) {
        let mut u = self
            .usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        u.ids.remove(&self.id);
        u.bytes = u.bytes.saturating_sub(self.size);
        if let Some(peer) = self.from
            && let Some(n) = u.per_peer.get_mut(&peer)
        {
            *n = n.saturating_sub(1);
            if *n == 0 {
                u.per_peer.remove(&peer);
            }
        }
    }
}

#[derive(Debug)]
struct Orphan {
    share: Share,
    mode: OrphanMode,
    other_zone: bool,
    hold: OrphanHold,
}

#[derive(Debug)]
struct State {
    chain: ShareChain,
    main: Option<MainInfo>,
    built: VecDeque<(u64, Built)>,
    next_template: u64,
    payout: Payout,
    stats: PoolStats,
    /// The last pool block seen.
    last_block: Option<PoolBlock>,
    /// Orphans by the id they wait for.
    orphans: HashMap<Id, Vec<Orphan>>,
    /// Pending rows and jobs that already left the map share this accounting.
    orphan_usage: Arc<Mutex<OrphanUsage>>,
    /// Main blocks that orphans wait for (retried on every main tip change).
    main_waiting: std::collections::HashSet<Id>,
    /// Main tip changes seen (a share found waiting for its main parent is kept only if no
    /// change was seen since its check began).
    main_seq: u64,
    /// Last share-chain tip a template was built on.
    built_on: Option<(Id, Id)>,
    /// Transactions of the kept templates by `txid` (with the newest template holding them),
    /// served to peers (`GetShareTxs`, 06 §6.12.7).
    txs: HashMap<Id, (u64, HeldTx)>,
    /// Own shares not yet propagated by other nodes (06 §6.12.6, D196).
    own: OwnShares,
}

impl State {
    fn new(chain: ShareChain, payout: Payout, own: OwnShares) -> Self {
        Self {
            chain,
            main: None,
            built: VecDeque::new(),
            next_template: 1,
            payout,
            stats: PoolStats::default(),
            last_block: None,
            orphans: HashMap::new(),
            orphan_usage: Arc::new(Mutex::new(OrphanUsage::default())),
            main_waiting: std::collections::HashSet::new(),
            main_seq: 0,
            built_on: None,
            txs: HashMap::new(),
            own,
        }
    }

    /// Keeps `share`, which waits for `missing` (a share, or a main block), within the bounds
    /// on orphans. `other_zone`: it came from a peer outside the home zone (its retry judges
    /// the anti-spam rule at that zone's tip, 06 §6.12.6, D196).
    fn keep_orphan(
        &mut self,
        missing: Id,
        share: Share,
        mode: OrphanMode,
        other_zone: bool,
        retry: Option<OrphanHold>,
    ) {
        let Some(hold) = self.reserve_orphan(&share, mode.peer(), retry) else {
            return;
        };
        self.orphans.entry(missing).or_default().push(Orphan {
            share,
            mode,
            other_zone,
            hold,
        });
    }

    fn reserve_orphan(
        &mut self,
        share: &Share,
        from: Option<u64>,
        retry: Option<OrphanHold>,
    ) -> Option<OrphanHold> {
        let id = share.id();
        if let Some(hold) = retry {
            return (!hold.expired() && hold.id == id && hold.from == from).then_some(hold);
        }
        let size = 512usize
            .saturating_add(32usize.saturating_mul(share.txids.len()))
            .saturating_add(48usize.saturating_mul(share.coinbase.outputs.len()));
        OrphanHold::reserve(&self.orphan_usage, id, from, size).or_else(|| {
            self.expire_orphans();
            OrphanHold::reserve(&self.orphan_usage, id, from, size)
        })
    }

    fn prepare_share(&self, share: &Share, other_zone: bool) -> Result<Prepared, Reject> {
        if self.chain.contains(&share.id()) {
            return Err(Reject::Duplicate);
        }
        let tip = if other_zone {
            self.own.public_tip(&self.chain)
        } else {
            self.chain.tip()
        };
        if !self.chain.passes_anti_spam_at(share.side.difficulty, tip) {
            return Err(Reject::LowDifficulty);
        }
        self.chain.prepare(share)
    }

    fn expire_orphans(&mut self) {
        self.orphans.retain(|_, waiting| {
            waiting.retain(|orphan| !orphan.hold.expired());
            !waiting.is_empty()
        });
        self.main_waiting.retain(|id| self.orphans.contains_key(id));
    }

    fn take_orphans(&mut self, id: &Id) -> Vec<Orphan> {
        self.main_waiting.remove(id);
        self.orphans.remove(id).unwrap_or_default()
    }

    fn orphan_totals(&self) -> (usize, usize) {
        let u = self
            .orphan_usage
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        (u.ids.len(), u.bytes)
    }

    /// Keeps at most [`KEEP_TEMPLATES`] templates and the transactions of the kept ones.
    fn trim_built(&mut self) {
        while self.built.len() > KEEP_TEMPLATES {
            self.built.pop_front();
        }
        let oldest = self.built.iter().map(|(i, _)| *i).min().unwrap_or(u64::MAX);
        self.txs.retain(|_, (id, _)| *id >= oldest);
    }
}

/// The pool service.
#[derive(Debug)]
pub struct Pool {
    cfg: PoolConfig,
    consensus_id: [u8; 32],
    rpc: MainRpc,
    pow: Arc<dyn SharePow>,
    state: Mutex<State>,
    templates: watch::Sender<Option<Arc<Template>>>,
    events: broadcast::Sender<PoolEvent>,
    rebuild: Notify,
    /// A peer sync is running (no first share is mined meanwhile).
    syncing: std::sync::atomic::AtomicBool,
    /// Orphan retries run at most this many at a time.
    retries: Arc<tokio::sync::Semaphore>,
    /// Serialises paced retries against the daemon's historical state index.
    header_state_retry: tokio::sync::Semaphore,
    /// Persistent journal, with a bounded live offset index for archived dependencies.
    share_store: Mutex<Option<crate::share_store::ShareStore>>,
    /// Serialises the rewrites of the own-share record.
    own_file: Mutex<()>,
    /// A peer of the home zone is ready (the overlay tells; status only).
    home_ready: std::sync::atomic::AtomicBool,
}

/// The main target of a header whose `D_main` is `d_main` (inverse of [`work`] up to rounding).
fn main_target(d_main: U256) -> U256 {
    U256::MAX / d_main.max(U256::from(1u8))
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The record of the unpropagated own shares, next to the share store (06 §6.12.6, D196).
fn own_path(dir: &std::path::Path) -> PathBuf {
    dir.join("own-shares")
}

impl Pool {
    /// A pool over the daemon `rpc`, hashing with `pow`, paying per `payout`. Restores the
    /// journal's fork table and compact uncle dependencies before exposing the pool.
    pub fn new(
        cfg: PoolConfig,
        rpc: MainRpc,
        pow: Arc<dyn SharePow>,
        payout: Payout,
    ) -> Result<Arc<Self>, String> {
        cfg.params.check().map_err(|e| e.to_string())?;
        let consensus_id = cfg.params.consensus_id(&cfg.network_id);
        let mut chain = ShareChain::new(cfg.params.clone(), consensus_id, cfg.min_coinbase_output);
        let share_store = if let Some(dir) = &cfg.data_dir {
            std::fs::create_dir_all(dir).map_err(|e| format!("data dir: {e}"))?;
            let store = crate::share_store::restore(dir, &mut chain)
                .map_err(|e| format!("share store: {e}"))?;
            if !chain.is_empty() {
                tracing::info!(shares = chain.len(), "share chain loaded");
            }
            Some(store)
        } else {
            None
        };
        // The unpropagated own shares (06 §6.12.6, D196): from their record; a store without
        // one (written by an older version, or the record lost) gets a guess that hides rather
        // than shows.
        let own = match &cfg.data_dir {
            Some(dir) => match std::fs::read_to_string(own_path(dir)) {
                Ok(text) => OwnShares::decode(&text, &chain),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && !chain.is_empty() => {
                    tracing::warn!(
                        "no record of the unpropagated own shares: hiding the own shares \
                         nothing of another node builds on"
                    );
                    OwnShares::guess_from_chain(&chain, |pd| payout.is_own(pd))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => OwnShares::new(),
                Err(e) => return Err(format!("{}: {e}", own_path(dir).display())),
            },
            None => OwnShares::new(),
        };
        Ok(Arc::new(Self {
            consensus_id,
            rpc,
            pow,
            state: Mutex::new(State::new(chain, payout, own)),
            templates: watch::channel(None).0,
            events: broadcast::channel(1024).0,
            rebuild: Notify::new(),
            syncing: std::sync::atomic::AtomicBool::new(false),
            retries: Arc::new(tokio::sync::Semaphore::new(4)),
            header_state_retry: tokio::sync::Semaphore::new(1),
            share_store: Mutex::new(share_store),
            own_file: Mutex::new(()),
            home_ready: std::sync::atomic::AtomicBool::new(true),
            cfg,
        }))
    }

    /// The chain identity.
    pub fn consensus_id(&self) -> [u8; 32] {
        self.consensus_id
    }

    /// The chain parameters.
    pub fn params(&self) -> &ChainParams {
        &self.cfg.params
    }

    /// Events for the overlay.
    pub fn subscribe_events(&self) -> broadcast::Receiver<PoolEvent> {
        self.events.subscribe()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Runs `f` on the share chain.
    pub fn with_chain<T>(&self, f: impl FnOnce(&ShareChain) -> T) -> T {
        f(&self.lock().chain)
    }

    /// Counters.
    pub fn stats(&self) -> PoolStats {
        self.lock().stats.clone()
    }

    /// The tip: `(id, side_height, cum_difficulty)`.
    pub fn tip(&self) -> Option<(Id, u64, u128)> {
        self.with_chain(|c| c.tip().map(|t| (t.id, t.side_height, t.cum_difficulty)))
    }

    /// A stored share.
    pub fn share(&self, id: &Id) -> Option<Arc<Share>> {
        self.with_chain(|c| c.share(id).cloned())
    }

    /// `true` if `id` is an own share that other nodes are not yet known to hold (06 §6.12.6,
    /// D196): it is shown in the home zone only.
    pub fn is_unpropagated_own(&self, id: &Id) -> bool {
        self.lock().own.contains(id)
    }

    /// Number of own shares not yet propagated (status, tests).
    pub fn unpropagated_own(&self) -> usize {
        self.lock().own.len()
    }

    /// The overlay tells whether a peer of the home zone is ready (status: own shares waiting
    /// for one, 06 §6.12.6).
    pub fn set_home_zone_ready(&self, ready: bool) {
        self.home_ready
            .store(ready, std::sync::atomic::Ordering::Relaxed);
    }

    /// A peer outside the home zone sent `share` itself, unpruned: if it is an unpropagated own
    /// share byte-equal to the stored one (a duplicate), it and the own shares it names are
    /// propagated (06 §6.12.6, D196 as amended). Returns those ids, oldest first.
    pub fn echo_from_other_zone(&self, share: &Share) -> Vec<Id> {
        let id = share.id();
        let out = {
            let mut st = self.lock();
            let State { chain, own, .. } = &mut *st;
            if !own.contains(&id)
                || chain
                    .share(&id)
                    .is_none_or(|s| s.encode() != share.encode())
            {
                return Vec::new();
            }
            own.echoed(chain, id)
        };
        self.persist_own(None);
        out
    }

    /// The tip announced in a zone: `(id, side_height, cum_difficulty)` of the chain's tip in
    /// the home zone (`home`), else of the best share that is not an unpropagated own share
    /// (06 §6.12.6, D196).
    pub fn zone_tip(&self, home: bool) -> Option<(Id, u64, u128)> {
        let st = self.lock();
        let t = if home {
            st.chain.tip()
        } else {
            st.own.public_tip(&st.chain)
        };
        t.map(|t| (t.id, t.side_height, t.cum_difficulty))
    }

    /// The tip announced outside the home zone ([`Pool::zone_tip`]).
    pub fn public_tip(&self) -> Option<(Id, u64, u128)> {
        self.zone_tip(false)
    }

    /// `true` if `id` is stored and visible in the zone (`home`: the home zone).
    pub fn known_in_zone(&self, id: &Id, home: bool) -> bool {
        let st = self.lock();
        st.chain.contains(id) && (home || !st.own.contains(id))
    }

    /// A stored share as the zone sees it. An off-table payload needs a positive
    /// publication record for off-home visibility; its archive role alone is not evidence.
    pub fn share_for_zone(&self, id: &Id, home: bool) -> Option<Arc<Share>> {
        {
            let st = self.lock();
            if !home && st.own.contains(id) {
                return None;
            }
            if let Some(share) = st.chain.share(id) {
                return Some(Arc::clone(share));
            }
            if !st.chain.retains_uncle(id) {
                return None;
            }
        }
        // One indexed read, outside the pool state lock. The dependency may retire
        // while the disk read runs; recheck its retention and binding before serving.
        let share = {
            let mut archive = self
                .share_store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let archive = archive.as_mut()?;
            if !home && !archive.is_public(id) {
                return None;
            }
            match archive.lookup(id) {
                Ok(share) => share?,
                Err(error) => {
                    tracing::debug!(%error, "could not read local uncle payload");
                    return None;
                }
            }
        };
        let st = self.lock();
        ((home || !st.own.contains(id)) && st.chain.matches_retained_uncle(id, &share))
            .then(|| Arc::new(share))
    }

    /// A foreign-zone peer supplied this full copy (D238). Only a byte-equal already
    /// retained archive payload can gain off-home visibility here.
    pub(super) fn observe_archived_echo(&self, share: &Share) {
        let id = share.id();
        if !self.lock().chain.retains_uncle(&id) {
            return;
        }
        let Some(local) = self.share_for_zone(&id, true) else {
            return;
        };
        if local.encode() != share.encode()
            || !self.lock().chain.matches_retained_uncle(&id, &local)
        {
            return;
        }
        let mut archive = self
            .share_store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(archive) = archive.as_mut()
            && let Err(error) = archive.record_public(&id)
        {
            tracing::warn!(%error, "local uncle publication record not saved");
        }
    }

    /// [`ShareChain::ancestry`] as the zone sees it (an unknown `from` gives nothing; hidden
    /// shares are only at the top, so no other ancestry holds one).
    pub fn ancestry_for_zone(&self, from: &Id, max: usize, home: bool) -> Vec<Id> {
        let st = self.lock();
        if !home && st.own.contains(from) {
            return Vec::new();
        }
        st.chain.ancestry(from, max)
    }

    /// Synchronize the visibility record and, for new own work, then append the share
    /// under the same file lock. A failed record write must never expose an unmarked share
    /// at a later restart (06 §6.12.6, D306).
    fn persist_own(&self, share: Option<&Share>) {
        use std::io::Write as _;

        let Some(dir) = &self.cfg.data_dir else {
            return;
        };
        let _file = self
            .own_file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let text = {
            let state = self.lock();
            // Do not append a share already evicted while waiting for the marker lock.
            if share.is_some_and(|s| !state.chain.contains(&s.id())) {
                return;
            }
            state.own.encode()
        };
        let path = own_path(dir);
        let result =
            crate::share_store::stage_file(dir, "own-shares").and_then(|(tmp, mut file)| {
                let written = (|| {
                    file.write_all(text.as_bytes())?;
                    file.sync_all()?;
                    drop(file);
                    std::fs::rename(&tmp, &path)?;
                    #[cfg(unix)]
                    std::fs::File::open(dir)?.sync_all()?;
                    Ok(())
                })();
                if written.is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
                written
            });
        if let Err(e) = result {
            tracing::warn!(
                "could not record own-share visibility at {}: {e}",
                path.display()
            );
        } else if let Some(share) = share {
            self.persist(share);
        }
    }

    fn persist(&self, s: &Share) {
        let record = {
            let mut archive = self
                .share_store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let Some(archive) = archive.as_mut() else {
                return;
            };
            match archive.append(s) {
                Ok(record) => record,
                Err(e) => {
                    tracing::warn!(
                        "share journal append failed; further appends suspended until restart: {e}"
                    );
                    None
                }
            }
        };
        // Publish only offsets still referenced by the current state; no disk I/O
        // under the pool state lock. Failures must not prevent reclaiming old offsets.
        let state = self.lock();
        let mut archive = self
            .share_store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(archive) = archive.as_mut() {
            archive.retain(&state.chain, s.id(), record);
        }
    }

    /// Validates and stores a share (06 §6.12.3). `pruned`: the coinbase came without its
    /// miner outputs. `from`: the peer it came from (for relay and orphans).
    pub fn accept(
        self: &Arc<Self>,
        share: Share,
        pruned: bool,
        from: Option<u64>,
    ) -> BoxFuture<Result<Accepted, Reject>> {
        self.accept_from_zone(share, pruned, from, false)
    }

    /// [`Pool::accept`] for a share from a peer outside the home zone (`other_zone`): the
    /// anti-spam rule is judged at the tip of that zone, so that its verdict does not depend
    /// on unpropagated own shares (06 §6.12.6, D196). A stored share is a duplicate before any
    /// other check.
    pub fn accept_from_zone(
        self: &Arc<Self>,
        share: Share,
        pruned: bool,
        from: Option<u64>,
        other_zone: bool,
    ) -> BoxFuture<Result<Accepted, Reject>> {
        self.accept_share_with_hold(share, pruned, from, other_zone, None)
    }

    /// Keep the original verification future pending: the overlay must not turn a local
    /// index wait into a missing reply or a request for a full payload.
    async fn check_peer_header(
        &self,
        share: &Share,
        from: Option<u64>,
        hold: &mut Option<OrphanHold>,
    ) -> Result<MainCheck, CheckError> {
        let check = self.rpc.check_header(&share.header);
        let first = match hold.as_ref() {
            Some(hold) => hold.before_expiry(check).await.ok_or(CheckError::NoState)?,
            None => check.await,
        };
        if !matches!(first, Err(CheckError::NoState)) {
            return first;
        }
        let reservation = self
            .lock()
            .reserve_orphan(share, from, hold.take())
            .ok_or(CheckError::NoState)?;
        let hold = hold.insert(reservation);
        loop {
            let check = hold
                .before_expiry(async {
                    let _slot = self
                        .header_state_retry
                        .acquire()
                        .await
                        .map_err(|_| CheckError::NoState)?;
                    tokio::time::sleep(HEADER_STATE_RETRY_DELAY).await;
                    if hold.expired() {
                        return Err(CheckError::NoState);
                    }
                    self.rpc.check_header(&share.header).await
                })
                .await
                .ok_or(CheckError::NoState)?;
            if !matches!(check, Err(CheckError::NoState)) {
                return check;
            }
        }
    }

    fn accept_share_with_hold(
        self: &Arc<Self>,
        mut share: Share,
        pruned: bool,
        from: Option<u64>,
        other_zone: bool,
        mut retry: Option<OrphanHold>,
    ) -> BoxFuture<Result<Accepted, Reject>> {
        let me = Arc::clone(self);
        Box::pin(async move {
            if retry.as_ref().is_some_and(OrphanHold::expired) {
                return Err(Reject::MainStateUnavailable);
            }
            let mode = OrphanMode::Ordinary { pruned, from };
            let prep = {
                let mut st = me.lock();
                match st.prepare_share(&share, other_zone) {
                    Ok(p) => p,
                    Err(Reject::Orphan(missing)) => {
                        // Kept under the lock that found the share missing: a share storing
                        // `missing` meanwhile retries its orphans only after it is stored, so it
                        // finds this one (with the lock released in between, the retry could run
                        // first and the orphan would wait for a share that never comes again).
                        st.keep_orphan(missing, share, mode, other_zone, retry.take());
                        return Ok(Accepted::Orphan(missing));
                    }
                    Err(e) => return Err(e),
                }
            };
            let seq = me.lock().main_seq;
            let main = match me.check_peer_header(&share, from, &mut retry).await {
                Ok(m) => m,
                Err(CheckError::UnknownParent) => {
                    if !me.keep_main_orphan(share.clone(), mode, other_zone, seq, &mut retry) {
                        return me
                            .accept_share_with_hold(share, pruned, from, other_zone, retry)
                            .await;
                    }
                    return Ok(Accepted::MainUnknown);
                }
                Err(CheckError::NoState) => return Err(Reject::MainStateUnavailable),
                Err(CheckError::Invalid(e)) => {
                    tracing::debug!("share header invalid: {e}");
                    return Err(Reject::Invalid("main header rule"));
                }
                Err(CheckError::Daemon(e)) => {
                    tracing::debug!("local share header check failed: {e}");
                    return Err(Reject::MainStateUnavailable);
                }
            };
            // The side view (including the zone's anti-spam tip) can change while waiting.
            let prep = if retry.is_some() {
                me.lock().prepare_share(&share, other_zone)?
            } else {
                prep
            };
            me.finish_and_store(&mut share, pruned, from, prep, main, false)
                .await
        })
    }

    /// Stores the oldest share of a sync range, whose parent is not stored, as the sync base
    /// (06 §6.12.3): rule 1, rule 4 by `kradod`, and the proof of work. If its parent is stored
    /// meanwhile, it is checked in full instead.
    /// `other_zone`: the peer is outside the home zone ([`Pool::accept_from_zone`]).
    pub fn accept_base(
        self: &Arc<Self>,
        share: Share,
        other_zone: bool,
    ) -> BoxFuture<Result<Accepted, Reject>> {
        self.accept_base_from_peer(share, None, other_zone)
    }

    /// As above, retaining the supplying peer for retry limits and live body checks.
    pub(crate) fn accept_base_from_peer(
        self: &Arc<Self>,
        share: Share,
        from: Option<u64>,
        other_zone: bool,
    ) -> BoxFuture<Result<Accepted, Reject>> {
        self.accept_base_with_hold(share, from, other_zone, None)
    }

    fn accept_base_with_hold(
        self: &Arc<Self>,
        share: Share,
        from: Option<u64>,
        other_zone: bool,
        mut retry: Option<OrphanHold>,
    ) -> BoxFuture<Result<Accepted, Reject>> {
        let me = Arc::clone(self);
        Box::pin(async move {
            if retry.as_ref().is_some_and(OrphanHold::expired) {
                return Err(Reject::MainStateUnavailable);
            }
            let parent_known = {
                let st = me.lock();
                let known = share.side.side_height == 0 || st.chain.contains(&share.side.parent);
                if !known {
                    st.chain.check_sync_base_uncles(&share)?;
                }
                known
            };
            if parent_known {
                return me
                    .accept_share_with_hold(share, false, from, other_zone, retry)
                    .await;
            }
            let seq = me.lock().main_seq;
            let main = match me.check_peer_header(&share, from, &mut retry).await {
                Ok(m) => m,
                Err(CheckError::UnknownParent) => {
                    let mode = OrphanMode::SyncBase { from };
                    if !me.keep_main_orphan(share.clone(), mode, other_zone, seq, &mut retry) {
                        return me
                            .accept_base_with_hold(share, from, other_zone, retry)
                            .await;
                    }
                    return Ok(Accepted::MainUnknown);
                }
                Err(CheckError::NoState) => return Err(Reject::MainStateUnavailable),
                Err(CheckError::Invalid(_)) => return Err(Reject::Invalid("main header rule")),
                Err(CheckError::Daemon(e)) => {
                    tracing::debug!("local sync-base header check failed: {e}");
                    return Err(Reject::MainStateUnavailable);
                }
            };
            if share.coinbase.claims.len() as u64 != main.claims {
                return Err(Reject::Invalid("claim count"));
            }
            let pow = me
                .pow
                .pow(main.seed, share.header.encode())
                .await
                .ok_or(Reject::Unverifiable)?;
            if U256::from_le_bytes(pow) > math::share_target(share.side.difficulty) {
                return Err(Reject::Invalid("insufficient proof of work"));
            }
            let id = share.id();
            let result = {
                let mut st = me.lock();
                if st.chain.contains(&share.side.parent) {
                    None
                } else {
                    let inserted = st.chain.insert_base(share.clone())?;
                    let State { chain, own, .. } = &mut *st;
                    own.retain_stored(chain);
                    Some((inserted, own.named_by(chain, &share)))
                }
            };
            let Some((inserted, propagated)) = result else {
                return me
                    .accept_share_with_hold(share, false, from, other_zone, retry)
                    .await;
            };
            if !propagated.is_empty() {
                me.persist_own(None);
            }
            me.persist(&share);
            let _ = me.events.send(PoolEvent::Stored {
                id,
                from,
                new_tip: inserted.new_tip,
                propagated,
            });
            me.retry_orphans(&id);
            Ok(Accepted::Stored(inserted))
        })
    }

    async fn finish_and_store(
        self: &Arc<Self>,
        share: &mut Share,
        pruned: bool,
        from: Option<u64>,
        mut prep: Prepared,
        main: MainCheck,
        own: bool,
    ) -> Result<Accepted, Reject> {
        {
            let st = self.lock();
            st.chain.finish(share, &prep, &main, pruned)?;
            st.chain.note_live_uncle_facts(&mut prep);
        }
        // Rule 6.
        let target = math::share_target(share.side.difficulty);
        let pow = self
            .pow
            .pow(main.seed, share.header.encode())
            .await
            .ok_or(Reject::Unverifiable)?;
        if U256::from_le_bytes(pow) > target {
            return Err(Reject::Invalid("insufficient proof of work"));
        }
        let id = prep.node.id;
        let (inserted, propagated) = {
            let mut st = self.lock();
            let r = st.chain.insert(share.clone(), prep)?;
            let State { chain, own: o, .. } = &mut *st;
            o.retain_stored(chain);
            // 06 §6.12.6, D196 as amended: an own share is unpropagated until other nodes are
            // known to hold it, recorded with the insertion so that the overlay never sees it
            // stored but not own; a validated share of another node propagates the own shares
            // it names.
            let propagated = if own {
                o.insert(id);
                Vec::new()
            } else {
                o.named_by(chain, share)
            };
            if own {
                st.stats.own_shares += 1;
                st.payout.on_own_share(share.side.side_height);
            } else {
                st.stats.received += 1;
                // Own blocks are counted when they are found (`found_hash`).
                if U256::from_le_bytes(pow) <= main_target(main.d_main) {
                    st.stats.pool_blocks += 1;
                    st.last_block = Some(PoolBlock {
                        height: share.header.height,
                        timestamp: share.header.timestamp,
                        side_height: share.side.side_height,
                        own: false,
                    });
                }
            }
            (r, propagated)
        };
        if own {
            // Do not append an own share if its visibility record could not be saved.
            self.persist_own(Some(share));
        } else {
            if !propagated.is_empty() {
                self.persist_own(None);
            }
            self.persist(share);
        }
        let _ = self.events.send(PoolEvent::Stored {
            id,
            from,
            new_tip: inserted.new_tip,
            propagated,
        });
        if inserted.new_tip {
            self.rebuild.notify_one();
        }
        self.retry_orphans(&id);
        Ok(Accepted::Stored(inserted))
    }

    /// Keeps a share whose main parent `kradod` did not know when the check began, at main tip
    /// change `seq` (retried after the next main tip change, 06 §6.12.8). False, and not kept,
    /// if the main tip changed since: the retries of that change may have run already, so the
    /// caller checks the share again at once.
    fn keep_main_orphan(
        &self,
        share: Share,
        mode: OrphanMode,
        other_zone: bool,
        seq: u64,
        retry: &mut Option<OrphanHold>,
    ) -> bool {
        let mut st = self.lock();
        if st.main_seq != seq {
            return false;
        }
        let prev = share.header.prev_id;
        st.keep_orphan(prev, share, mode, other_zone, retry.take());
        if st.orphans.contains_key(&prev) && st.main_waiting.len() < MAX_ORPHANS {
            st.main_waiting.insert(prev);
        }
        true
    }

    /// A peer sync started or ended (the overlay tells).
    pub fn set_syncing(&self, on: bool) {
        self.syncing.store(on, std::sync::atomic::Ordering::Relaxed);
    }

    /// The number of admitted orphans, including work waiting for or running a retry.
    pub fn orphans(&self) -> usize {
        self.lock().orphan_totals().0
    }

    /// Retry the orphans that waited for `id` (a share, or a main block).
    pub fn retry_orphans(self: &Arc<Self>, id: &Id) {
        let waiting = self.lock().take_orphans(id);
        for Orphan {
            share,
            mode,
            other_zone,
            hold,
        } in waiting
        {
            if hold.expired() {
                continue;
            }
            let pool = Arc::clone(self);
            let id = hold.id;
            let from = mode.peer();
            let pruned = matches!(mode, OrphanMode::Ordinary { pruned: true, .. });
            tokio::spawn(async move {
                let Some(_slot) = hold.retry_slot(Arc::clone(&pool.retries)).await else {
                    return;
                };
                let result = match mode {
                    OrphanMode::Ordinary { pruned, from } => {
                        pool.accept_share_with_hold(share, pruned, from, other_zone, Some(hold))
                            .await
                    }
                    OrphanMode::SyncBase { from } => {
                        pool.accept_base_with_hold(share, from, other_zone, Some(hold))
                            .await
                    }
                };
                if let Some(from) = from {
                    let _ = pool.events.send(PoolEvent::Retry {
                        from,
                        id,
                        pruned,
                        result,
                    });
                } else if let Err(e) = result {
                    tracing::debug!("orphan refused: {e}");
                }
            });
        }
    }

    fn withdraw_template(&self, st: &mut State) {
        st.built_on = None;
        self.templates
            .send_if_modified(|current| current.take().is_some());
    }

    fn observe_main(self: &Arc<Self>, info: MainInfo) -> bool {
        let waiting: Vec<Id> = {
            let mut st = self.lock();
            if st.main == Some(info) {
                return false;
            }
            st.main = Some(info);
            st.main_seq = st.main_seq.wrapping_add(1);
            self.withdraw_template(&mut st);
            st.main_waiting.drain().collect()
        };
        for id in waiting {
            self.retry_orphans(&id);
        }
        true
    }

    fn invalidate_build(&self, main_seq: u64) {
        let mut st = self.lock();
        if st.main_seq == main_seq {
            self.withdraw_template(&mut st);
        }
    }

    /// The template loop: rebuilds on a new share tip, a new main tip and every `refresh`.
    pub async fn run(self: Arc<Self>) {
        let mut last_build = tokio::time::Instant::now();
        let mut failing = false;
        let mut first = true;
        loop {
            let forced = if first {
                first = false;
                true
            } else {
                tokio::select! {
                    () = tokio::time::sleep(self.cfg.poll) => false,
                    () = self.rebuild.notified() => true,
                }
            };
            let info = match self.rpc.info().await {
                Ok(i) => i,
                Err(e) => {
                    if !failing {
                        tracing::warn!("daemon unreachable: {e}");
                        failing = true;
                    }
                    continue;
                }
            };
            failing = false;
            let main_changed = self.observe_main(info);
            let stale = last_build.elapsed() >= self.cfg.refresh;
            let tip_moved = {
                let st = self.lock();
                let tip = st
                    .chain
                    .tip()
                    .map_or([0; kd_core::field::ID_BYTES], |t| t.id);
                st.built_on != Some((tip, info.tip))
            };
            if !(forced || main_changed || stale || tip_moved) {
                continue;
            }
            match self.build_template(info).await {
                Ok(true) => last_build = tokio::time::Instant::now(),
                Ok(false) => {}
                Err(e) => tracing::warn!("no template: {e}"),
            }
        }
    }

    /// The daemon's tip as last polled.
    pub fn main_info(&self) -> Option<MainInfo> {
        self.lock().main
    }

    /// Builds a template on the current share tip and main tip `info`: `Ok(false)` while the
    /// share chain is syncing or the daemon moved meanwhile.
    pub async fn build_template(self: &Arc<Self>, info: MainInfo) -> Result<bool, String> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).map_err(|e| format!("getrandom: {e}"))?;
        let d_main = work(info.target);
        let (side, entries, tip_id, main_seq) = {
            let mut st = self.lock();
            if st.main.is_some_and(|observed| observed != info) {
                return Ok(false);
            }
            let tip = st.chain.tip().map(|t| (t.id, t.side_height));
            let window = st.chain.window_shares(d_main);
            let pd = st.payout.current(tip.map(|t| t.1), window);
            if st.chain.is_empty() && self.syncing.load(std::sync::atomic::Ordering::Relaxed) {
                // A peer has a chain: sync it rather than start a new one.
                return Ok(false);
            }
            let Some(side) = st.chain.next_side(pd, salt) else {
                return Ok(false);
            };
            let node = ShareChain::virtual_node(&side, now_secs(), info.height + 1);
            let entries = st
                .chain
                .split_entries(&node, d_main)
                .map_err(|e| format!("window: {e}"))?;
            (
                side,
                entries,
                tip.map_or([0; kd_core::field::ID_BYTES], |t| t.0),
                st.main_seq,
            )
        };
        let req = TemplateRequest {
            seed: split_seed(&self.consensus_id, &info.tip, &side.parent),
            entries,
            max_outputs: self.cfg.params.q,
            extra_nonce: side.extra_nonce(&self.consensus_id),
            coinbase_reserve: self.cfg.coinbase_reserve,
            max_txs: MAX_SHARE_TXIDS as u64,
            min_tx_age: self.cfg.min_tx_age,
        };
        let t = self.rpc.template(&req).await?;
        if t.header.prev_id != info.tip || t.target != info.target {
            // Conflicting views of the main tip: the next poll rebuilds.
            self.invalidate_build(main_seq);
            return Ok(false);
        }
        let share = Share {
            header: t.header.clone(),
            coinbase: t.body.coinbase.clone(),
            txids: t.txids.clone(),
            side,
        };
        // Check the own template as a received share would be checked (rules 1–5).
        let main = self
            .rpc
            .check_header(&share.header)
            .await
            .map_err(|e| format!("own template: {e}"))?;
        {
            let st = self.lock();
            let prep = st
                .chain
                .prepare(&share)
                .map_err(|e| format!("own template: {e}"))?;
            let mut copy = share.clone();
            st.chain
                .finish(&mut copy, &prep, &main, false)
                .map_err(|e| format!("own template: {e}"))?;
        }
        // Its transactions, for peers checking the share's body (06 §6.12.7).
        let witnesses = hex::decode(&t.witnesses_hex)
            .ok()
            .and_then(|b| kd_core::types::decode_witnesses(&b, t.body.txs.len()).ok())
            .ok_or("template: bad witnesses")?;
        let job_target = math::share_target(share.side.difficulty).max(t.target);
        let v = json!({
            "height": share.header.height,
            "header": hex::encode(share.header.encode()),
            "body": "",
            "witnesses": "",
            "target": format!("{job_target:#066x}"),
            "seed": hex::encode(main.seed),
        });
        if self.rpc.info().await? != info {
            self.invalidate_build(main_seq);
            return Ok(false);
        }
        {
            // Serialize publication with observe_main; a late build cannot republish
            // a parent that was withdrawn while it was awaiting the daemon.
            let mut st = self.lock();
            if st.main_seq != main_seq {
                return Ok(false);
            }
            let id = st.next_template;
            let tmpl = Arc::new(Template::from_rpc(id, &v)?);
            st.next_template += 1;
            for (tx, w) in t.body.txs.iter().zip(witnesses) {
                let txid = kd_core::ids::txid(tx);
                let entry = st
                    .txs
                    .entry(txid)
                    .or_insert_with(|| (id, Arc::new((tx.clone(), w))));
                entry.0 = id;
            }
            st.built.push_back((
                id,
                Built {
                    share: share.clone(),
                    main,
                    main_target: t.target,
                    body_hex: t.body_hex.clone(),
                    witnesses_hex: t.witnesses_hex.clone(),
                },
            ));
            st.trim_built();
            st.stats.templates += 1;
            st.built_on = Some((tip_id, info.tip));
            self.templates.send_replace(Some(tmpl));
        }
        tracing::debug!(
            side_height = share.side.side_height,
            height = share.header.height,
            outputs = share.miner_outputs().len(),
            "new template"
        );
        Ok(true)
    }

    /// The transactions at `indexes` of the stored share `id` that the node holds (from the
    /// templates its `kradod` gave it, 06 §6.12.7), in index order; `None` for an unknown share.
    pub fn share_txs(&self, id: &Id, indexes: &[u32]) -> Option<Vec<(u32, HeldTx)>> {
        self.share_txs_for_zone(id, indexes, true)
    }

    /// [`Pool::share_txs`] as the zone sees it (`home`: the home zone): `None` for an
    /// unpropagated own share outside the home zone (06 §6.12.6, D196), under one lock.
    pub fn share_txs_for_zone(
        &self,
        id: &Id,
        indexes: &[u32],
        home: bool,
    ) -> Option<Vec<(u32, HeldTx)>> {
        let st = self.lock();
        if !home && st.own.contains(id) {
            return None;
        }
        let share = st.chain.share(id)?;
        let mut out = Vec::new();
        for &i in indexes {
            let Some(txid) = usize::try_from(i).ok().and_then(|i| share.txids.get(i)) else {
                continue;
            };
            if let Some((_, t)) = st.txs.get(txid) {
                out.push((i, Arc::clone(t)));
            }
        }
        out.sort_by_key(|x| x.0);
        out.dedup_by_key(|x| x.0);
        Some(out)
    }

    /// Checks the body of the stored share `id` with `kradod` (`validate_block_template`,
    /// 06 §6.12.3, D184) using `supplied` transactions (fetched from a peer) besides the
    /// daemon's mempool, and counts the verdict. Only logged: the share stays.
    pub async fn check_body(&self, id: &Id, supplied: Vec<(Tx, Witness)>) -> BodyCheck {
        let Some(share) = self.share(id) else {
            return BodyCheck::NotJudged("share not stored".into());
        };
        let r = match self.rpc.validate(&share, &supplied).await {
            Ok(BodyVerdict::Valid) => BodyCheck::Valid,
            Ok(BodyVerdict::Invalid(e)) => BodyCheck::Invalid(e),
            Ok(BodyVerdict::Missing(txids)) => {
                let idx = share
                    .txids
                    .iter()
                    .enumerate()
                    .filter(|(_, t)| txids.contains(t))
                    .filter_map(|(i, _)| u32::try_from(i).ok())
                    .collect();
                BodyCheck::Missing(idx)
            }
            Ok(BodyVerdict::NotJudged(e)) | Err(e) => BodyCheck::NotJudged(e),
        };
        let mut st = self.lock();
        match &r {
            BodyCheck::Valid => st.stats.bodies_valid += 1,
            BodyCheck::Invalid(_) => st.stats.bodies_invalid += 1,
            _ => {}
        }
        r
    }

    /// The current Stratum template.
    pub fn current_template(&self) -> Option<Arc<Template>> {
        self.templates.borrow().clone()
    }

    /// A hash meeting a job's target (`template.target`, the easier of the share and main
    /// targets): store and relay the share, and submit the block if it meets the main target.
    pub async fn found_hash(
        self: &Arc<Self>,
        template_id: u64,
        blob: Vec<u8>,
        pow: [u8; 32],
    ) -> Result<String, String> {
        let header = Header::decode(&blob).map_err(|e| format!("blob: {e}"))?;
        let (mut share, main, main_target, body_hex, witnesses_hex) = {
            let st = self.lock();
            let (_, b) = st
                .built
                .iter()
                .find(|(i, _)| *i == template_id)
                .ok_or("template expired")?;
            (
                b.share.clone(),
                b.main,
                b.main_target,
                b.body_hex.clone(),
                b.witnesses_hex.clone(),
            )
        };
        share.header = header;
        let value = U256::from_le_bytes(pow);
        let mut outcome = Vec::new();
        if value <= main_target {
            {
                let mut st = self.lock();
                st.stats.blocks_found += 1;
                st.stats.pool_blocks += 1;
                st.last_block = Some(PoolBlock {
                    height: share.header.height,
                    timestamp: share.header.timestamp,
                    side_height: share.side.side_height,
                    own: true,
                });
            }
            match self
                .rpc
                .submit_block(&share.header, &body_hex, &witnesses_hex)
                .await
            {
                Ok(o) => {
                    self.lock().stats.blocks_accepted += 1;
                    tracing::info!(height = share.header.height, outcome = o, "block found");
                    outcome.push(format!("block {o}"));
                }
                Err(e) => {
                    tracing::warn!(height = share.header.height, "block rejected: {e}");
                    outcome.push(format!("block rejected: {e}"));
                }
            }
        }
        if value <= math::share_target(share.side.difficulty) {
            let prep = self
                .lock()
                .chain
                .prepare(&share)
                .map_err(|e| format!("own share: {e}"))?;
            match self
                .finish_and_store(&mut share, false, None, prep, main, true)
                .await
            {
                Ok(_) => {
                    tracing::info!(side_height = share.side.side_height, "share found");
                    outcome.push("share".into());
                }
                Err(e) => outcome.push(format!("share refused: {e}")),
            }
        }
        Ok(outcome.join(", "))
    }

    /// A status snapshot (the local status API, design §8.3). Besides the chain and the
    /// counters: the daemon's height, the PPLNS window of a share on the tip with this node's
    /// part of it (`window`), the miner total `M` of the current template (atomic units), the
    /// expected payout of this node in the next pool block (`own_weight · M / weight`), an
    /// estimate of the pool's hash rate (window weight over its time span, else the tip's
    /// difficulty over `T_S`), and the last pool block seen since the start.
    pub fn status_json(&self) -> Value {
        let st = self.lock();
        let tip = st.chain.tip();
        let d_main = st.main.map(|m| work(m.target));
        let window = d_main.and_then(|d| st.chain.window_summary(d, |pd| st.payout.is_own(pd)));
        let miner_total = st.built.back().map(|(_, b)| b.main.miner_total);
        let expected = match (&window, miner_total) {
            (Some(w), Some(m)) if w.weight > U256::ZERO => {
                Some((w.own_weight.saturating_mul(U256::from(m)) / w.weight).saturating_to::<u64>())
            }
            _ => None,
        };
        let hashrate = match (&window, tip) {
            (Some(w), _) if w.shares >= 2 && w.span_secs > 0 => {
                Some((w.weight / U256::from(w.span_secs)).saturating_to::<u64>())
            }
            (_, Some(t)) => Some(
                u64::try_from(t.difficulty / u128::from(self.cfg.params.t_s.max(1)))
                    .unwrap_or(u64::MAX),
            ),
            _ => None,
        };
        let window_json = window.as_ref().map(|w| {
            json!({
                "shares": w.shares,
                "entries": w.entries,
                "own_entries": w.own_entries,
                "weight": w.weight.to_string(),
                "own_weight": w.own_weight.to_string(),
                "span_secs": w.span_secs,
            })
        });
        let last_block = st.last_block.map(|b| {
            json!({
                "height": b.height,
                "timestamp": b.timestamp,
                "side_height": b.side_height,
                "own": b.own,
            })
        });
        let mut v = json!({
            "consensus_id": hex::encode(self.consensus_id),
            "tip": tip.map(|t| hex::encode(t.id)),
            "side_height": tip.map(|t| t.side_height),
            "difficulty": tip.map(|t| t.difficulty.to_string()),
            "shares": st.chain.len(),
            "synced": st.chain.is_empty() || st.chain.tip_complete(),
            "payout_index": st.payout.index(),
            "own_shares": st.stats.own_shares,
            // 06 §6.12.6, D196: own shares shown in the home zone only so far, and whether
            // they wait for a peer of the home zone (none is ready).
            "own_shares_unpropagated": st.own.len(),
            "own_shares_waiting": !st.own.is_empty()
                && !self.home_ready.load(std::sync::atomic::Ordering::Relaxed),
            "blocks_found": st.stats.blocks_found,
            "blocks_accepted": st.stats.blocks_accepted,
            "received": st.stats.received,
            "templates": st.stats.templates,
            "orphans": st.orphan_totals().0,
        });
        if let Some(m) = v.as_object_mut() {
            m.insert("main_height".into(), json!(st.main.map(|m| m.height)));
            m.insert("window".into(), json!(window_json));
            m.insert("miner_total".into(), json!(miner_total));
            m.insert("expected_payout".into(), json!(expected));
            m.insert("pool_hashrate".into(), json!(hashrate));
            m.insert("pool_blocks".into(), json!(st.stats.pool_blocks));
            m.insert("last_block".into(), json!(last_block));
            m.insert("invalid".into(), json!(st.stats.invalid));
            m.insert("bodies_valid".into(), json!(st.stats.bodies_valid));
            m.insert("bodies_invalid".into(), json!(st.stats.bodies_invalid));
        }
        v
    }
}

/// The pool as a Stratum job source.
#[derive(Debug, Clone)]
pub struct PoolSource(pub Arc<Pool>);

impl JobSource for PoolSource {
    fn subscribe(&self) -> TemplateRx {
        self.0.templates.subscribe()
    }

    fn current(&self) -> Option<Arc<Template>> {
        self.0.current_template()
    }

    fn refresh(&self) {
        self.0.rebuild.notify_one();
    }

    fn found(
        &self,
        template: Arc<Template>,
        blob: Vec<u8>,
        pow: [u8; 32],
    ) -> BoxFuture<Result<String, String>> {
        let pool = Arc::clone(&self.0);
        Box::pin(async move { pool.found_hash(template.id, blob, pow).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share::SideData;
    use kd_core::types::Coinbase;

    fn share(h: u64) -> Share {
        Share {
            header: Header {
                height: h,
                timestamp: 1_800_000_000 + h,
                prev_id: [1; 48],
                tx_root: [2; 48],
                witness_root: [0; 48],
                state_root: [0; 52],
                epoch_root: [0; 48],
                weight: 1,
                fees: 0,
                generated: 0,
                epochs_proven: 0,
                nonce: h,
            },
            coinbase: Coinbase {
                height: h,
                outputs: vec![],
                claims: vec![],
                extra_nonce: vec![],
            },
            txids: vec![[3; 48]],
            side: SideData {
                parent: [4; 48],
                uncles: vec![],
                side_height: h + 1,
                difficulty: 5,
                cum_difficulty: 5,
                pd: [6; 52],
                salt: [7; 16],
            },
        }
    }

    fn orphan_test_state() -> State {
        State::new(
            ShareChain::new(ChainParams::devnet(), [0; 32], 1),
            Payout::fixed([0; 52]),
            OwnShares::new(),
        )
    }

    #[test]
    fn waiting_for_main_parent_preserves_sync_base_context() {
        let mut state = orphan_test_state();
        let s = share(1);
        let waiting_on = s.header.prev_id;
        let base = OrphanMode::SyncBase { from: Some(17) };
        state.keep_orphan(waiting_on, s.clone(), base, true, None);
        let ordinary = OrphanMode::Ordinary {
            pruned: true,
            from: Some(42),
        };
        state.keep_orphan(waiting_on, share(2), ordinary, false, None);
        state.main_waiting.insert(waiting_on);
        let waiting = state.take_orphans(&waiting_on);
        assert_eq!(waiting.len(), 2);
        assert_eq!(waiting[0].share, s);
        assert_eq!(waiting[0].mode, base);
        assert_eq!(waiting[0].mode.peer(), Some(17));
        assert!(waiting[0].other_zone);
        assert_eq!(waiting[1].mode, ordinary);
        assert!(!waiting[1].other_zone);
        assert!(state.main_waiting.is_empty());
        assert_eq!(state.orphan_totals().0, 2);
        drop(waiting);
        assert_eq!(state.orphan_totals(), (0, 0));
    }

    #[test]
    fn expired_orphans_do_not_hold_peer_capacity() {
        let mut state = orphan_test_state();
        let mode = OrphanMode::Ordinary {
            pruned: false,
            from: Some(42),
        };
        let expired = [10; 48];
        let fresh = [11; 48];
        for h in 0..MAX_ORPHANS_PER_PEER {
            state.keep_orphan(expired, share(h as u64), mode, false, None);
        }
        state.main_waiting.insert(expired);
        assert_eq!(state.orphan_totals().0, MAX_ORPHANS_PER_PEER);
        let candidate = share(MAX_ORPHANS_PER_PEER as u64);
        state.keep_orphan(fresh, candidate.clone(), mode, false, None);
        assert!(
            !state.orphans.contains_key(&fresh),
            "live per-peer cap still applies"
        );

        let past = tokio::time::Instant::now();
        for o in state.orphans.values_mut().flatten() {
            o.hold.deadline = past;
        }
        state.keep_orphan(fresh, candidate.clone(), mode, false, None);
        assert!(!state.orphans.contains_key(&expired));
        assert!(!state.main_waiting.contains(&expired));
        assert_eq!(state.orphan_totals().0, 1);
        let waiting = state.take_orphans(&fresh);
        assert_eq!(waiting.len(), 1);
        assert_eq!(waiting[0].share, candidate);
        drop(waiting);
        assert_eq!(state.orphan_totals(), (0, 0));
    }

    #[tokio::test]
    async fn detached_orphan_retry_preserves_budget_and_deadline() {
        let mut state = orphan_test_state();
        let mode = OrphanMode::Ordinary {
            pruned: false,
            from: Some(42),
        };
        let first = [10; 48];
        let second = [11; 48];
        for h in 0..MAX_ORPHANS_PER_PEER {
            state.keep_orphan(first, share(h as u64), mode, false, None);
        }
        let totals = state.orphan_totals();
        let mut jobs = state.take_orphans(&first);
        assert_eq!(state.orphan_totals(), totals);
        let candidate = share(MAX_ORPHANS_PER_PEER as u64);
        state.keep_orphan(second, candidate, mode, false, None);
        assert!(!state.orphans.contains_key(&second));

        let Orphan {
            share, mut hold, ..
        } = jobs.pop().expect("retry reservation");
        let deadline = hold.deadline;
        state.keep_orphan(second, share.clone(), mode, false, Some(hold));
        let resumed = state.take_orphans(&second).pop().expect("same retry");
        assert_eq!(resumed.hold.deadline, deadline);
        assert_eq!(state.orphan_totals(), totals);
        hold = resumed.hold;
        hold.deadline = tokio::time::Instant::now();
        // Even an already free verification slot cannot authorize an expired retry.
        let sem = Arc::new(tokio::sync::Semaphore::new(1));
        assert!(hold.retry_slot(Arc::clone(&sem)).await.is_none());
        assert_eq!(sem.available_permits(), 1);
        state.keep_orphan(second, share, mode, false, Some(hold));
        assert!(!state.orphans.contains_key(&second));
        assert_eq!(state.orphan_totals().0, MAX_ORPHANS_PER_PEER - 1);
        drop(jobs);
        assert_eq!(state.orphan_totals(), (0, 0));
    }

    #[tokio::test]
    async fn poll_withdraws_stale_stratum_template_without_replacement() {
        let mut rpc = jsonrpsee::server::RpcModule::new(());
        rpc.register_method("get_info", |_, _, _| {
            json!({"tip": hex::encode([9; 48]), "height": 2, "target": format!("{:#066x}", U256::MAX)})
        })
        .expect("register tip");
        let server = jsonrpsee::server::Server::builder()
            .build("127.0.0.1:0")
            .await
            .expect("server");
        let url = format!("http://{}", server.local_addr().expect("address"));
        let handle = server.start(rpc);
        let pool = Pool::new(
            PoolConfig::new(ChainParams::devnet(), [0; 32]),
            MainRpc::new(&url, Duration::from_secs(5)).expect("local RPC"),
            Arc::new(RandomxPow(kd_stratum::verify::ShareVerifier::new(1))),
            Payout::fixed([0; 52]),
        )
        .expect("pool");
        let header = share(2).header;
        let old_info = MainInfo {
            tip: header.prev_id,
            height: 1,
            target: U256::MAX,
        };
        assert!(pool.observe_main(old_info));
        let old = Arc::new(
            Template::from_rpc(
                0,
                &json!({
                    "height": header.height,
                    "header": hex::encode(header.encode()),
                    "body": "",
                    "witnesses": "",
                    "target": format!("{:#066x}", U256::MAX),
                    "seed": "00".repeat(32),
                }),
            )
            .expect("old job"),
        );
        pool.templates.send_replace(Some(Arc::clone(&old)));
        let source = PoolSource(Arc::clone(&pool));
        let mut jobs = source.subscribe();
        assert!(!source.is_stale(&old));
        let runner = tokio::spawn(Arc::clone(&pool).run());
        tokio::time::timeout(Duration::from_secs(10), jobs.changed())
            .await
            .expect("withdrawal deadline")
            .expect("job source live");
        assert!(jobs.borrow_and_update().is_none());
        assert_eq!(pool.main_info().map(|m| m.tip), Some([9; 48]));
        assert!(source.is_stale(&old));
        assert!(!pool.build_template(old_info).await.expect("stale build"));
        runner.abort();
        handle.stop().ok();
    }

    #[tokio::test]
    async fn orphan_deadline_covers_running_header_check() {
        let usage = Arc::new(Mutex::new(OrphanUsage::default()));
        let mut hold = OrphanHold::reserve(&usage, [1; 48], Some(7), 64).expect("reservation");
        assert_eq!(hold.before_expiry(async { 7 }).await, Some(7));
        hold.deadline = tokio::time::Instant::now() + Duration::from_millis(20);
        assert_eq!(hold.before_expiry(std::future::pending::<()>()).await, None);
        assert!(hold.expired());
        assert_eq!(hold.before_expiry(async { 7 }).await, None);
    }

    #[tokio::test]
    async fn local_header_retry_failure_stays_unavailable() {
        use jsonrpsee::types::ErrorObjectOwned;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let calls = Arc::new(AtomicUsize::new(0));
        let mut rpc = jsonrpsee::server::RpcModule::new(Arc::clone(&calls));
        rpc.register_method("check_template_header", |_, calls, _| {
            let error = if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                ErrorObjectOwned::owned(-32011, "warming up", None::<()>)
            } else {
                ErrorObjectOwned::owned(-32603, "temporary local error", None::<()>)
            };
            Err::<serde_json::Value, _>(error)
        })
        .expect("register mock header check");
        let server = jsonrpsee::server::Server::builder()
            .build("127.0.0.1:0")
            .await
            .expect("server");
        let url = format!("http://{}", server.local_addr().expect("address"));
        let handle = server.start(rpc);
        let pool = Pool::new(
            PoolConfig::new(ChainParams::devnet(), [0; 32]),
            MainRpc::new(&url, Duration::from_secs(5)).expect("local RPC"),
            Arc::new(RandomxPow(kd_stratum::verify::ShareVerifier::new(1))),
            Payout::fixed([0; 52]),
        )
        .expect("pool");
        let outcome = pool.accept_base_from_peer(share(1), Some(7), false).await;
        assert!(matches!(outcome, Err(Reject::MainStateUnavailable)));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(pool.lock().orphan_totals(), (0, 0));
        handle.stop().ok();
    }

    fn legacy_record(s: &Share) -> Vec<u8> {
        let body = s.encode();
        let size = u32::try_from(body.len()).expect("fixture length");
        let mut bytes = size.to_le_bytes().to_vec();
        bytes.extend(body);
        bytes
    }

    #[test]
    fn own_share_append_requires_a_successful_visibility_commit() {
        let dir = tempfile::tempdir().expect("directory");
        let mut cfg = PoolConfig::new(ChainParams::devnet(), [0; 32]);
        cfg.data_dir = Some(dir.path().to_path_buf());
        let pool = Pool::new(
            cfg,
            MainRpc::new("http://127.0.0.1:1", Duration::from_secs(5)).expect("unused RPC"),
            Arc::new(RandomxPow(kd_stratum::verify::ShareVerifier::new(1))),
            Payout::fixed([0; 52]),
        )
        .expect("local pool");
        let mut share = share(1);
        share.coinbase.extra_nonce = share.side.extra_nonce(&pool.consensus_id());
        share.header.tx_root = share.tx_root();
        let id = share.id();
        {
            let mut st = pool.lock();
            st.chain.insert_trusted(share.clone()).expect("local share");
            st.own.insert(id);
        }
        let marker = own_path(dir.path());
        let journal = dir.path().join("shares-v2.dat");
        let original_len = std::fs::metadata(&journal).expect("journal").len();
        std::fs::create_dir(&marker).expect("fixture blocks the marker replacement");
        pool.persist_own(Some(&share));
        assert_eq!(
            std::fs::metadata(&journal).expect("journal").len(),
            original_len
        );
        assert!(pool.lock().own.contains(&id));
        std::fs::remove_dir(&marker).expect("restore local fixture path");
        pool.persist_own(Some(&share));
        assert!(std::fs::metadata(&journal).expect("appended journal").len() > original_len);
        let text = std::fs::read_to_string(marker).expect("marker saved first");
        assert!(OwnShares::decode(&text, &pool.lock().chain).contains(&id));
    }

    #[test]
    fn journal_refuses_unbound_local_fork_payload_before_compaction() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("shares.dat");
        let bytes = legacy_record(&share(1)); // This fixture has no side/header binding.
        std::fs::write(&path, &bytes).expect("legacy journal");
        let mut chain = ShareChain::new(ChainParams::devnet(), [1; 32], 1);
        let err = crate::share_store::restore(dir.path(), &mut chain).expect_err("unbound payload");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        assert!(chain.is_empty());
        assert!(!dir.path().join("shares-v2.dat").exists());
        assert_eq!(std::fs::read(path).expect("legacy retained"), bytes);
    }

    #[test]
    fn share_store_survives_a_torn_record() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("shares.dat");
        let bound = |h| {
            let mut s = share(h);
            s.coinbase.extra_nonce = s.side.extra_nonce(&[1; 32]);
            s.header.tx_root = s.tx_root();
            s
        };
        let mut bytes = legacy_record(&bound(1));
        bytes.extend(legacy_record(&bound(2)));
        let third = legacy_record(&bound(3));
        bytes.extend(&third[..third.len() - 5]);
        std::fs::write(&path, &bytes).expect("legacy journal");
        let chain = || ShareChain::new(ChainParams::devnet(), [1; 32], 1);
        let mut loaded = chain();
        crate::share_store::restore(dir.path(), &mut loaded).expect("recover complete prefix");
        assert_eq!(loaded.ids_by_height(), vec![bound(1).id(), bound(2).id()]);
        assert_eq!(std::fs::read(&path).expect("legacy kept"), bytes);
        let mut reopened = chain();
        crate::share_store::restore(dir.path(), &mut reopened).expect("reopen versioned journal");
        assert_eq!(reopened.ids_by_height(), loaded.ids_by_height());
        std::fs::write(dir.path().join("shares-v2.dat"), b"bad journal").expect("local fault");
        assert!(crate::share_store::restore(dir.path(), &mut chain()).is_err());
        assert_eq!(std::fs::read(&path).expect("legacy untouched"), bytes);
    }
}
