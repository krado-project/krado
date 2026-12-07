//! Small helpers of the networking service.

use std::collections::{HashSet, VecDeque};
use std::hash::Hash;
use std::sync::{Arc, Mutex};

use kd_core::types::{EpochProof, Tx, Witness};
use tokio::sync::Semaphore;

use super::NetNode;
use crate::node::{NodeError, PowHasher, PowJob};

/// Runs `f` on the node inside `spawn_blocking` (the node lock is never held across an
/// `.await`, and proof verification never blocks a runtime worker). `None` only while the
/// runtime shuts down (the task was cancelled). A poisoned lock or a panic of `f` ends the
/// process ([`crate::fatal`], audit M1): the node must not live on without its core.
pub(crate) async fn with_node<N, R, F>(node: &Arc<Mutex<N>>, f: F) -> Option<R>
where
    N: Send + 'static,
    R: Send + 'static,
    F: FnOnce(&mut N) -> R + Send + 'static,
{
    let node = Arc::clone(node);
    match tokio::task::spawn_blocking(move || f(&mut crate::fatal::lock(&node))).await {
        Ok(r) => Some(r),
        Err(e) if e.is_panic() => crate::fatal::exit("a task panicked while holding the node lock"),
        Err(_) => None,
    }
}

/// Validates a transaction for the mempool (or, with `stem`, the stem pool): cheap checks
/// under the node lock, the proof on a blocking thread **without** the lock (holding a
/// permit of `sem`, if given), then admission under the lock. Returns the txid.
pub(crate) async fn verify_tx<N: NetNode>(
    node: &Arc<Mutex<N>>,
    tx: Tx,
    witness: Witness,
    now: u64,
    stem: bool,
    sem: Option<Arc<Semaphore>>,
) -> Result<[u8; kd_core::field::ID_BYTES], NodeError> {
    let (prep, verifier) = with_node(node, move |n| {
        n.prepare_tx(tx, witness, now, stem)
            .map(|p| (p, n.verifier_handle()))
    })
    .await
    .ok_or(NodeError::Corrupt)??;
    let txid = prep.txid();
    let permit = match sem {
        Some(s) => Some(s.acquire_owned().await.map_err(|_| NodeError::Corrupt)?),
        None => None,
    };
    let (ok, prep) = tokio::task::spawn_blocking(move || (prep.verify(&*verifier), prep))
        .await
        .map_err(|_| NodeError::Corrupt)?;
    drop(permit);
    if !ok {
        return Err(NodeError::TxRejected("invalid proof"));
    }
    with_node(node, move |n| n.commit_tx(prep, now))
        .await
        .ok_or(NodeError::Corrupt)??;
    Ok(txid)
}

/// Validates an epoch proof like [`verify_tx`] and keeps it pending.
pub(crate) async fn verify_epoch<N: NetNode>(
    node: &Arc<Mutex<N>>,
    e: EpochProof,
    sem: Option<Arc<Semaphore>>,
) -> Result<(), NodeError> {
    let (prep, verifier) = with_node(node, move |n| {
        n.prepare_epoch_proof(e).map(|p| (p, n.verifier_handle()))
    })
    .await
    .ok_or(NodeError::Corrupt)??;
    let permit = match sem {
        Some(s) => Some(s.acquire_owned().await.map_err(|_| NodeError::Corrupt)?),
        None => None,
    };
    let (ok, prep) = tokio::task::spawn_blocking(move || (prep.verify(&*verifier), prep))
        .await
        .map_err(|_| NodeError::Corrupt)?;
    drop(permit);
    if !ok {
        return Err(NodeError::EpochRejected("invalid epoch proof"));
    }
    with_node(node, move |n| n.commit_epoch_proof(prep))
        .await
        .ok_or(NodeError::Corrupt)?
}

/// Runs proof-of-work checks on a blocking thread without the node lock. `Err((i, e))`: the
/// first job `i` that fails, with `NodeError::BadHeader` for a header without valid proof of
/// work (invalid data) or `NodeError::PowUnavailable` if the hash could not be computed on
/// this machine (a local failure, not the peer's: audit consensus M1).
pub(crate) async fn check_pow<P: PowHasher + Send + Sync + 'static>(
    jobs: Vec<PowJob>,
    pow: Arc<P>,
    sem: Arc<Semaphore>,
) -> Result<(), (usize, NodeError)> {
    let unavailable = || NodeError::PowUnavailable(crate::node::PowUnavailable);
    let Ok(_permit) = sem.acquire_owned().await else {
        return Err((0, unavailable()));
    };
    tokio::task::spawn_blocking(move || {
        for (i, j) in jobs.iter().enumerate() {
            match j.check(&*pow) {
                Ok(true) => {}
                Ok(false) => {
                    return Err((i, NodeError::BadHeader("insufficient proof of work")));
                }
                Err(e) => return Err((i, NodeError::PowUnavailable(e))),
            }
        }
        Ok(())
    })
    .await
    .unwrap_or_else(|_| Err((0, unavailable())))
}

/// Uniform random `u64` from the OS CSPRNG (0 if the OS RNG fails, which only weakens
/// salts and nonces, never consensus).
pub(crate) fn random_u64() -> u64 {
    getrandom::u64().unwrap_or(0)
}

/// Uniform value in `[0, bound)` (`bound > 0`) by rejection sampling.
pub(crate) fn random_below(bound: u64) -> u64 {
    if bound <= 1 {
        return 0;
    }
    let zone = u64::MAX - (u64::MAX % bound);
    for _ in 0..64 {
        let v = random_u64();
        if v < zone {
            return v % bound;
        }
    }
    random_u64() % bound
}

/// Dandelion++ randomness from the OS RNG.
#[derive(Debug, Default)]
pub(crate) struct OsRng;

impl kd_p2p::dandelion::Rng for OsRng {
    fn below(&mut self, bound: u64) -> u64 {
        random_below(bound)
    }
}

/// A set that forgets its oldest entries beyond a capacity.
#[derive(Clone, Debug)]
pub(crate) struct BoundedSet<T> {
    set: HashSet<T>,
    order: VecDeque<T>,
    cap: usize,
}

impl<T: Eq + Hash + Clone> BoundedSet<T> {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    pub(crate) fn insert(&mut self, v: T) -> bool {
        if !self.set.insert(v.clone()) {
            return false;
        }
        self.order.push_back(v);
        while self.order.len() > self.cap {
            if let Some(old) = self.order.pop_front() {
                self.set.remove(&old);
            }
        }
        true
    }

    pub(crate) fn contains(&self, v: &T) -> bool {
        self.set.contains(v)
    }

    pub(crate) fn remove(&mut self, v: &T) -> bool {
        if self.set.remove(v) {
            self.order.retain(|x| x != v);
            true
        } else {
            false
        }
    }

    pub(crate) fn clear(&mut self) {
        self.set.clear();
        self.order.clear();
    }
}

#[cfg(test)]
mod tests {
    /// Audit M1: a panic under the node lock (here in a `with_node` task, or in another thread
    /// that held the lock) ends the process with `EXIT_FATAL` instead of leaving a node that
    /// silently does nothing. Each case runs in a child process (this test binary, filtered to
    /// this test, with `KD_M1_CHILD` naming the case).
    #[test]
    fn a_panic_under_the_node_lock_ends_the_process() {
        if let Some(case) = std::env::var_os("KD_M1_CHILD") {
            let node = std::sync::Arc::new(std::sync::Mutex::new(0u32));
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("runtime");
            if case == "poisoned" {
                let n = std::sync::Arc::clone(&node);
                let _ = std::thread::spawn(move || {
                    let _g = n.lock();
                    panic!("panic while holding the node lock");
                })
                .join();
                assert!(node.is_poisoned());
                let _ = rt.block_on(super::with_node(&node, |n| *n += 1));
            } else {
                let _ = rt.block_on(super::with_node(&node, |_| -> u32 {
                    panic!("panic inside with_node")
                }));
            }
            // Not reached with the fix: the process has ended.
            std::process::exit(0);
        }
        for case in ["poisoned", "panic"] {
            let out = std::process::Command::new(std::env::current_exe().expect("exe"))
                .args([
                    "--exact",
                    "net::util::tests::a_panic_under_the_node_lock_ends_the_process",
                    "--test-threads=1",
                ])
                .env("KD_M1_CHILD", case)
                .output()
                .expect("child");
            assert_eq!(
                out.status.code(),
                Some(crate::fatal::EXIT_FATAL),
                "{case}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }

    use super::*;

    #[test]
    fn bounded_set_forgets_oldest() {
        let mut s = BoundedSet::new(2);
        assert!(s.insert(1));
        assert!(!s.insert(1));
        s.insert(2);
        s.insert(3);
        assert!(!s.contains(&1));
        assert!(s.contains(&2) && s.contains(&3));
        s.clear();
        assert!(!s.contains(&2) && !s.contains(&3));
        assert!(s.insert(2));
    }

    #[test]
    fn random_below_is_in_range() {
        for b in [1u64, 2, 3, 1000, u64::MAX] {
            for _ in 0..100 {
                assert!(random_below(b) < b.max(1));
            }
        }
    }
}
