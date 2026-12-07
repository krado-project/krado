//! The proof-of-work hasher of the header checks against the node (review item D, done in
//! `headers.rs`): every ingested header must carry the ASERT target computed from its parent
//! (05 §5.6) and a RandomX proof of work meeting it, keyed by the seed block of 05 §5.5. A
//! lying node can then only feed the wallet blocks it actually mined.
//!
//! RandomX verification uses light mode (~256 MiB per seed cache); it can be turned off with
//! [`crate::WalletConfig::verify_pow`] on memory-constrained devices that trust their node.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use kd_pow::{Cache, Vm};

/// The proof-of-work value of header blobs (05 §5.5).
pub trait PowHasher {
    /// The RandomX v2 commitment `Blake2b-256(blob ‖ RandomX_v2(seed_id, blob))`; `seed_id` is the
    /// RandomX key of the seed block ([`kd_pow::rx_key`]: the first 32 bytes of its 48-byte id).
    fn pow_hash(&self, seed_id: &[u8; 32], blob: &[u8]) -> [u8; 32];
}

/// Light-mode RandomX v2 with a small cache of seed keys (two caches of ~256 MiB).
#[derive(Debug, Default)]
pub struct RandomxPow {
    caches: Mutex<VecDeque<([u8; 32], Arc<Cache>)>>,
}

const CACHE_SLOTS: usize = 2;

impl RandomxPow {
    /// New hasher (caches are created lazily).
    pub fn new() -> Self {
        Self::default()
    }

    fn cache(&self, seed: &[u8; 32]) -> Option<Arc<Cache>> {
        let mut g = self.caches.lock().ok()?;
        if let Some((_, c)) = g.iter().find(|(s, _)| s == seed) {
            return Some(c.clone());
        }
        let c = Arc::new(Cache::new(seed).ok()?);
        g.push_back((*seed, c.clone()));
        while g.len() > CACHE_SLOTS {
            g.pop_front();
        }
        Some(c)
    }
}

impl PowHasher for RandomxPow {
    fn pow_hash(&self, seed: &[u8; 32], blob: &[u8]) -> [u8; 32] {
        // Allocation failure: the maximum hash, which meets no target below 2^256 − 1.
        self.cache(seed)
            .and_then(|c| Vm::light(c).ok())
            .map_or([0xff; 32], |vm| vm.pow(blob))
    }
}
