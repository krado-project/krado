//! Bounded local caches for RandomX verification. They contain computed values only;
//! target and header validation always remain the callers' responsibility.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use super::CACHE_SLOTS;

/// Keep cold cache builds serialized without blocking an already initialized key's readers.
#[derive(Debug)]
pub(super) struct KeyedCache<T> {
    entries: Mutex<VecDeque<([u8; 32], Arc<T>)>>,
    build: Mutex<()>,
}

impl<T> Default for KeyedCache<T> {
    fn default() -> Self {
        Self {
            entries: Mutex::new(VecDeque::new()),
            build: Mutex::new(()),
        }
    }
}

impl<T> KeyedCache<T> {
    fn get(&self, seed: &[u8; 32]) -> Option<Arc<T>> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|(key, _)| key == seed)
            .map(|(_, value)| Arc::clone(value))
    }

    pub(super) fn get_or_try_init<E>(
        &self,
        seed: &[u8; 32],
        init: impl FnOnce() -> Result<T, E>,
    ) -> Result<Arc<T>, E> {
        if let Some(value) = self.get(seed) {
            return Ok(value);
        }
        // Never wait for this mutex with the entries mutex held. A cold build can be slow;
        // all existing-seed checks must retain access to their complete immutable cache.
        let _building = self.build.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(value) = self.get(seed) {
            return Ok(value);
        }
        let value = Arc::new(init()?);
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let evicted = if entries.len() == CACHE_SLOTS {
            entries.pop_front()
        } else {
            None
        };
        entries.push_back((*seed, Arc::clone(&value)));
        drop(entries);
        // Releasing the last Arc can free a full RandomX cache; keep that work outside
        // the hot-reader mutex too. Cold construction remains serialized until it ends.
        drop(evicted);
        Ok(value)
    }
}

/// Local optimization bounds, not protocol limits. Larger inputs are still computed.
const POW_RESULTS: usize = 64;
const MAX_MEMO_BLOB: usize = 1024;

#[derive(Debug)]
struct PowResult {
    seed: [u8; 32],
    blob: Vec<u8>,
    hash: [u8; 32],
}

/// Memoize actual successful RandomX results, never validity or a peer's assertion.
#[derive(Debug, Default)]
pub(super) struct PowResults {
    entries: Mutex<VecDeque<PowResult>>,
}

impl PowResults {
    pub(super) fn get_or_compute<E>(
        &self,
        seed: &[u8; 32],
        blob: &[u8],
        compute: impl FnOnce() -> Result<[u8; 32], E>,
    ) -> Result<[u8; 32], E> {
        if blob.len() > MAX_MEMO_BLOB {
            return compute();
        }
        {
            let entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(entry) = entries.iter().find(|e| &e.seed == seed && e.blob == blob) {
                return Ok(entry.hash);
            }
        }
        // No cache mutex is held during RandomX cache/VM creation or hashing. Concurrent
        // misses may duplicate this computation; they cannot publish duplicate entries.
        let hash = compute()?;
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if !entries.iter().any(|e| &e.seed == seed && e.blob == blob) {
            if entries.len() == POW_RESULTS {
                entries.pop_front();
            }
            entries.push_back(PowResult {
                seed: *seed,
                blob: blob.to_vec(),
                hash,
            });
        }
        Ok(hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    fn ok(value: u8) -> Result<u8, ()> {
        Ok(value)
    }

    #[test]
    fn hot_cache_is_available_during_a_serialized_cold_build() {
        let cache = KeyedCache::default();
        let hot = cache
            .get_or_try_init(&[1; 32], || ok(1))
            .expect("hot cache");
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (hot_tx, hot_rx) = mpsc::channel();
        let cache_ref = &cache;
        std::thread::scope(move |scope| {
            let cache = cache_ref;
            scope.spawn(move || {
                cache
                    .get_or_try_init(&[2; 32], || {
                        started_tx.send(()).expect("start");
                        release_rx.recv().expect("release");
                        ok(2)
                    })
                    .expect("cold cache")
            });
            started_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("cold build started");
            // Cold construction holds its own mutex, not the hot entries mutex.
            let builder_serialized = cache.build.try_lock().is_err();
            scope.spawn(move || {
                let value = cache
                    .get_or_try_init(&[1; 32], || -> Result<u8, ()> { panic!("hot key rebuilt") });
                hot_tx.send(value.map(|value| *value)).expect("hot result");
            });
            let hot_result = hot_rx.recv_timeout(Duration::from_secs(5));
            release_tx.send(()).expect("finish cold build");
            assert!(builder_serialized);
            assert_eq!(
                hot_result.expect("hot key did not wait for cold build"),
                Ok(1)
            );
        });
        assert_eq!(*hot, 1);
    }

    #[test]
    fn simultaneous_misses_build_once_and_keep_only_two_fifo_keys() {
        let cache = KeyedCache::default();
        let starts = Barrier::new(9);
        let builds = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let cache = &cache;
                let starts = &starts;
                let builds = &builds;
                scope.spawn(move || {
                    starts.wait();
                    assert_eq!(
                        *cache
                            .get_or_try_init(&[1; 32], || {
                                builds.fetch_add(1, Ordering::SeqCst);
                                ok(7)
                            })
                            .expect("cache"),
                        7
                    );
                });
            }
            starts.wait();
        });
        assert_eq!(builds.load(Ordering::SeqCst), 1);
        cache.get_or_try_init(&[2; 32], || ok(2)).expect("second");
        cache
            .get_or_try_init(&[1; 32], || ok(9))
            .expect("hit does not reorder");
        cache.get_or_try_init(&[3; 32], || ok(3)).expect("third");
        assert!(cache.get(&[1; 32]).is_none());
        assert!(cache.get(&[2; 32]).is_some());
        assert_eq!(cache.entries.lock().expect("entries").len(), CACHE_SLOTS);
    }

    #[test]
    fn failed_cache_build_is_retryable_and_poisoned_locks_are_recovered() {
        let cache = KeyedCache::default();
        cache.get_or_try_init(&[1; 32], || ok(1)).expect("first");
        assert_eq!(
            cache.get_or_try_init(&[2; 32], || Err::<u8, _>(())),
            Err(())
        );
        assert_eq!(*cache.get(&[1; 32]).expect("old cache"), 1);
        assert_eq!(
            *cache.get_or_try_init(&[2; 32], || ok(2)).expect("retry"),
            2
        );
        std::thread::scope(|scope| {
            let cache = &cache;
            assert!(
                scope
                    .spawn(move || {
                        let _entries = cache.entries.lock().expect("entries");
                        panic!("poison complete entries");
                    })
                    .join()
                    .is_err()
            );
            assert!(
                scope
                    .spawn(move || {
                        let _build = cache.build.lock().expect("build");
                        panic!("poison idle builder");
                    })
                    .join()
                    .is_err()
            );
        });
        assert_eq!(*cache.get(&[1; 32]).expect("poison recovered"), 1);
        assert_eq!(
            *cache
                .get_or_try_init(&[3; 32], || ok(3))
                .expect("build recovered"),
            3
        );
    }

    #[test]
    fn pow_results_bind_the_exact_seed_and_blob_and_never_cache_failure() {
        let memo = PowResults::default();
        let compute = || Ok::<_, ()>([8; 32]);
        assert_eq!(
            memo.get_or_compute(&[1; 32], b"header", compute),
            Ok([8; 32])
        );
        assert_eq!(
            memo.get_or_compute(&[1; 32], b"header", || Err(())),
            Ok([8; 32])
        );
        assert_eq!(
            memo.get_or_compute(&[2; 32], b"header", || Err(())),
            Err(())
        );
        assert_eq!(
            memo.get_or_compute(&[1; 32], b"header2", || Err(())),
            Err(())
        );
        assert_eq!(
            memo.get_or_compute(&[2; 32], b"header", || Ok::<_, ()>([9; 32])),
            Ok([9; 32])
        );
        assert_eq!(
            memo.get_or_compute(&[1; 32], b"header2", || Ok::<_, ()>([10; 32])),
            Ok([10; 32])
        );
    }

    #[test]
    fn pow_results_are_fifo_bounded_and_oversize_inputs_bypass_memoization() {
        let memo = PowResults::default();
        for index in 0..POW_RESULTS {
            let blob = index.to_le_bytes();
            memo.get_or_compute(&[1; 32], &blob, || Ok::<_, ()>([3; 32]))
                .expect("compute");
        }
        // Hits do not refresh FIFO position.
        memo.get_or_compute(&[1; 32], &0usize.to_le_bytes(), || Err(()))
            .expect("hit");
        memo.get_or_compute(&[1; 32], &POW_RESULTS.to_le_bytes(), || {
            Ok::<_, ()>([4; 32])
        })
        .expect("evict oldest");
        assert_eq!(memo.entries.lock().expect("entries").len(), POW_RESULTS);
        assert_eq!(
            memo.get_or_compute(&[1; 32], &0usize.to_le_bytes(), || Err(())),
            Err(())
        );
        let oversize = vec![0; MAX_MEMO_BLOB + 1];
        assert_eq!(
            memo.get_or_compute(&[1; 32], &oversize, || Ok::<_, ()>([5; 32])),
            Ok([5; 32])
        );
        assert_eq!(
            memo.get_or_compute(&[1; 32], &oversize, || Err(())),
            Err(())
        );
        assert!(
            memo.entries
                .lock()
                .expect("entries")
                .iter()
                .all(|e| e.blob.len() <= MAX_MEMO_BLOB)
        );
    }

    #[test]
    fn result_memo_does_not_hold_its_mutex_during_computation() {
        let memo = PowResults::default();
        let result = memo.get_or_compute(&[1; 32], b"header", || {
            assert!(memo.entries.try_lock().is_ok());
            Ok::<_, ()>([3; 32])
        });
        assert_eq!(result, Ok([3; 32]));
    }
}
