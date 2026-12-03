//! RandomX v2 proof of work for the node (spec 05 §5.5): header verification (light mode) and
//! mining. The proof-of-work value is the RandomX v2 commitment ([`Vm::pow`]).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use kd_core::types::Header;
use kd_pow::{Cache, Dataset, Vm};
use ruint::aliases::U256;

use crate::node::{PowHasher, PowUnavailable};

mod cache;
use cache::{KeyedCache, PowResults};

/// How many RandomX caches (one per seed, 256 MiB each) are kept.
const CACHE_SLOTS: usize = 2;

/// Light-mode RandomX verifier with a small cache of keys.
#[derive(Debug, Default)]
pub struct RandomxVerifier {
    caches: KeyedCache<Cache>,
    hashes: PowResults,
}

impl RandomxVerifier {
    /// New verifier.
    pub fn new() -> Self {
        Self::default()
    }

    fn cache(&self, seed: &[u8; 32]) -> Result<Arc<Cache>, PowUnavailable> {
        self.caches
            .get_or_try_init(seed, || Cache::new(seed).map_err(|_| PowUnavailable))
    }
}

impl PowHasher for RandomxVerifier {
    fn pow_hash(&self, seed: &[u8; 32], blob: &[u8]) -> Result<[u8; 32], PowUnavailable> {
        // A cache or VM that cannot be allocated now is a local failure, reported as such
        // (never as an insufficient proof of work, audit consensus M1).
        self.hashes.get_or_compute(seed, blob, || {
            let vm = Vm::light(self.cache(seed)?).map_err(|_| PowUnavailable)?;
            Ok(vm.pow(blob))
        })
    }
}

/// Mining mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MiningMode {
    /// Full ~2 GiB dataset (production speed).
    Fast,
    /// Cache only (devnets, low-memory machines).
    Light,
}

/// Multi-threaded RandomX miner.
#[derive(Debug)]
pub struct Miner {
    mode: MiningMode,
    threads: usize,
    datasets: Mutex<HashMap<[u8; 32], Arc<Dataset>>>,
    verifier: RandomxVerifier,
}

impl Miner {
    /// New miner.
    pub fn new(mode: MiningMode, threads: usize) -> Self {
        Self {
            mode,
            threads: threads.max(1),
            datasets: Mutex::new(HashMap::new()),
            verifier: RandomxVerifier::new(),
        }
    }

    fn vm(&self, seed: &[u8; 32]) -> Option<Vm> {
        let cache = self.verifier.cache(seed).ok()?;
        match self.mode {
            MiningMode::Light => Vm::light(cache).ok(),
            MiningMode::Fast => {
                let mut g = self.datasets.lock().ok()?;
                let ds = match g.get(seed) {
                    Some(d) => d.clone(),
                    None => {
                        let d = Arc::new(Dataset::new(&cache, self.threads).ok()?);
                        g.clear(); // keep only the current seed's dataset
                        g.insert(*seed, d.clone());
                        d
                    }
                };
                Vm::fast(ds).ok()
            }
        }
    }

    /// Search nonces until a header meets `target`, `stop` is set, or `max_tries` per thread are
    /// exhausted. Returns the solved header.
    pub fn solve(
        &self,
        header: &Header,
        seed: &[u8; 32],
        target: U256,
        stop: &AtomicBool,
        max_tries: u64,
    ) -> Option<Header> {
        let found: Mutex<Option<Header>> = Mutex::new(None);
        let local_stop = AtomicBool::new(false);
        std::thread::scope(|s| {
            for t in 0..self.threads {
                let found = &found;
                let local_stop = &local_stop;
                s.spawn(move || {
                    let Some(vm) = self.vm(seed) else { return };
                    let mut h = header.clone();
                    h.nonce = header.nonce.wrapping_add(t as u64);
                    for _ in 0..max_tries {
                        if stop.load(Ordering::Relaxed) || local_stop.load(Ordering::Relaxed) {
                            return;
                        }
                        let pow = vm.pow(&h.encode());
                        if kd_consensus::asert::meets_target(&pow, target) {
                            local_stop.store(true, Ordering::Relaxed);
                            if let Ok(mut f) = found.lock() {
                                f.get_or_insert(h);
                            }
                            return;
                        }
                        h.nonce = h.nonce.wrapping_add(self.threads as u64);
                    }
                });
            }
        });
        found.into_inner().ok().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn light_miner_solution_verifies() {
        let header = Header {
            height: 1,
            timestamp: 1,
            prev_id: [1; 32],
            tx_root: [2; 32],
            witness_root: [3; 32],
            state_root: [4; 48],
            weight: 0,
            fees: 0,
            generated: 0,
            epochs_proven: 0,
            epoch_root: [5; 32],
            nonce: 0,
        };
        let seed = [7u8; 32];
        let target = U256::MAX >> 3; // ~1 in 8
        let miner = Miner::new(MiningMode::Light, 2);
        let stop = AtomicBool::new(false);
        let solved = miner
            .solve(&header, &seed, target, &stop, 1_000)
            .expect("solution");
        let v = RandomxVerifier::new();
        let blob = solved.encode();
        let hash = v.pow_hash(&seed, &blob).expect("hasher");
        assert!(kd_consensus::asert::meets_target(&hash, target));
        assert_eq!(v.pow_hash(&seed, &blob).expect("memoized hash"), hash);
    }
}
