//! Share verification: light-mode RandomX v2 and its commitment (kd-pow, project configuration;
//! spec 05 §5.5) on a bounded number of blocking threads.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use kd_pow::{Cache, Vm};

/// What the bridge recomputes for a share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareHash {
    /// The RandomX v2 hash of the blob (xmrig's optional `commitment` field of `submit`).
    pub hash: [u8; 32],
    /// The proof-of-work value: the commitment `Blake2b-256(blob ‖ hash)` (xmrig's `result`).
    pub pow: [u8; 32],
}
use tokio::sync::Semaphore;

/// A RandomX key: the first 32 bytes of the seed block id (05 §5.2, D344).
type Seed = [u8; 32];

/// RandomX caches kept (one per seed, ~256 MiB each): the current and the previous seed.
const CACHE_SLOTS: usize = 2;

#[derive(Debug, Default)]
struct Inner {
    caches: Mutex<VecDeque<(Seed, Arc<Cache>)>>,
    vms: Mutex<Vec<(Seed, Vm)>>,
    max_vms: usize,
}

impl Inner {
    fn cache(&self, seed: &Seed) -> Option<Arc<Cache>> {
        // Held while a new cache is built, so concurrent requests for a new seed build it once.
        let mut g = self.caches.lock().ok()?;
        if let Some((_, c)) = g.iter().find(|(s, _)| s == seed) {
            return Some(Arc::clone(c));
        }
        let c = Arc::new(Cache::new(seed).ok()?);
        g.push_back((*seed, Arc::clone(&c)));
        while g.len() > CACHE_SLOTS {
            g.pop_front();
        }
        Some(c)
    }

    fn hash(&self, seed: &Seed, blob: &[u8]) -> Option<ShareHash> {
        let pooled = self.vms.lock().ok().and_then(|mut v| {
            let i = v.iter().position(|(s, _)| s == seed)?;
            Some(v.swap_remove(i).1)
        });
        let vm = match pooled {
            Some(vm) => vm,
            None => Vm::light(self.cache(seed)?).ok()?,
        };
        let hash = vm.hash(blob);
        let h = ShareHash {
            hash,
            pow: kd_pow::commitment(blob, &hash),
        };
        if let Ok(mut v) = self.vms.lock() {
            v.retain(|(s, _)| s == seed);
            if v.len() < self.max_vms {
                v.push((*seed, vm));
            }
        }
        Some(h)
    }
}

/// Light-mode RandomX v2 hasher for shares, shared by all connections.
#[derive(Clone, Debug)]
pub struct ShareVerifier {
    inner: Arc<Inner>,
    permits: Arc<Semaphore>,
}

impl ShareVerifier {
    /// A verifier hashing on at most `threads` blocking threads at a time.
    pub fn new(threads: usize) -> Self {
        let threads = threads.max(1);
        Self {
            inner: Arc::new(Inner {
                max_vms: threads,
                ..Inner::default()
            }),
            permits: Arc::new(Semaphore::new(threads)),
        }
    }

    /// RandomX v2 hash and proof-of-work value of `blob` under `seed`; `None` if RandomX could
    /// not be initialised.
    pub async fn hash(&self, seed: Seed, blob: Vec<u8>) -> Option<ShareHash> {
        let _permit = self.permits.acquire().await.ok()?;
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.hash(&seed, &blob))
            .await
            .ok()
            .flatten()
    }

    /// Builds the cache for `seed` ahead of the first share (~256 MiB, about a second).
    pub async fn prepare(&self, seed: Seed) -> bool {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || inner.cache(&seed).is_some())
            .await
            .unwrap_or(false)
    }
}
