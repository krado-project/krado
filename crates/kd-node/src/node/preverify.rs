//! Parallel verification of a block's transaction proofs before the sequential apply (spec 06
//! §6.4 "Connecting blocks", D365; node policy, not consensus).
//!
//! `ChainState::validate` checks the proofs of a block last, one after another, through a
//! [`ProofVerifier`] (kd-consensus state.rs, "Proofs last"). Proofs the pools verified are
//! accepted without verification ([`Preverified`], audit L4). For the others — a block whose
//! transactions the node has not seen — the sequential loop took `N × ~121 ms` on one core with
//! the node lock held (173 unseen Q128 transactions ≈ 21 s, docs/design/pq128-propagation.md
//! §1). [`Preverified`] therefore verifies all of them **in parallel** the first time the loop
//! asks for a transaction proof:
//!
//! - **When:** at the first `verify_tx` call, i.e. after every cheaper rule of the block
//!   (header, state transition, roots, weight, fees) has passed — an invalid block is still
//!   rejected before any proof work, exactly as before.
//! - **What:** the pairs (statement, proof) of the block's transactions that are not covered by
//!   the pools. The statements are computed by `ChainState::tx_statement(h, tx)` on the same
//!   state that `validate` uses (it computes them with the same function), and a pre-verified
//!   result is used only when the loop asks for the *identical* pair (statement and proof
//!   compared by value): a pre-verification can never stand in for another statement.
//! - **Failures:** only successes are remembered. A pair that failed (or was not reached
//!   because an earlier failure stopped the batch) goes to the inner verifier again, so the
//!   loop stops at the lowest failing index with the same `BlockError::Tx { index, .. }` as
//!   before; the error is produced by kd-consensus, not here.
//! - **Where:** on `std::thread::scope` threads spawned from the thread that connects the block.
//!   That thread is never an async-runtime worker (the network service reaches the node only
//!   through `spawn_blocking`, RPC methods likewise), so the runtime stays free as with mempool
//!   admission. The node lock is still held while the batch runs (connect is one step of
//!   `submit_block`); it is held for `⌈N / threads⌉` verifications instead of `N`.

use std::cell::OnceCell;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use kd_consensus::state::ProofVerifier;
use kd_core::field::ID_BYTES;
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::Proof;

/// The node's verifier as a shareable trait object, for the parallel batch.
#[derive(Clone)]
pub(crate) struct SharedVerifier {
    pub(crate) verifier: Arc<dyn ProofVerifier + Send + Sync>,
    /// Threads of a batch (the machine's parallelism).
    pub(crate) threads: usize,
}

impl std::fmt::Debug for SharedVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedVerifier")
            .field("threads", &self.threads)
            .finish_non_exhaustive()
    }
}

impl SharedVerifier {
    pub(crate) fn new<V: ProofVerifier + Send + Sync + 'static>(v: &Arc<V>) -> Self {
        Self {
            verifier: Arc::clone(v) as Arc<dyn ProofVerifier + Send + Sync>,
            threads: std::thread::available_parallelism().map_or(1, usize::from),
        }
    }
}

/// The block's pairs that are verified in parallel on first use.
pub(crate) struct Batch<'a> {
    shared: &'a SharedVerifier,
    pairs: Vec<(&'a TxStatement, &'a Proof)>,
    by_txid: HashMap<[u8; ID_BYTES], usize>,
    ok: OnceCell<Vec<bool>>,
}

impl<'a> Batch<'a> {
    pub(crate) fn new(
        shared: &'a SharedVerifier,
        pairs: Vec<(&'a TxStatement, &'a Proof)>,
    ) -> Self {
        let mut by_txid = HashMap::with_capacity(pairs.len());
        for (i, (s, _)) in pairs.iter().enumerate() {
            by_txid.entry(s.txid).or_insert(i);
        }
        Self {
            shared,
            pairs,
            by_txid,
            ok: OnceCell::new(),
        }
    }

    /// Number of pairs in the batch.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.pairs.len()
    }

    /// True if the identical pair was verified successfully by the batch (running it first).
    fn verified(&self, s: &TxStatement, p: &Proof) -> bool {
        let Some(&i) = self.by_txid.get(&s.txid) else {
            return false;
        };
        let (ks, kp) = self.pairs[i];
        if ks != s || kp != p {
            return false;
        }
        self.ok.get_or_init(|| verify_all(self.shared, &self.pairs))[i]
    }
}

/// Verifies `pairs` on up to `shared.threads` scoped threads; `true` = verified. After the
/// first failure no new pair is started (the rest stays `false` and is re-checked by the
/// sequential loop, which stops at the lowest failing index anyway).
pub(crate) fn verify_all(shared: &SharedVerifier, pairs: &[(&TxStatement, &Proof)]) -> Vec<bool> {
    let n = pairs.len();
    let threads = shared.threads.clamp(1, n.max(1));
    if threads <= 1 {
        let mut ok = vec![false; n];
        for (i, (s, p)) in pairs.iter().enumerate() {
            ok[i] = shared.verifier.verify_tx(s, p);
            if !ok[i] {
                break;
            }
        }
        return ok;
    }
    let next = AtomicUsize::new(0);
    let failed = AtomicBool::new(false);
    let results: Vec<AtomicBool> = (0..n).map(|_| AtomicBool::new(false)).collect();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while !failed.load(Ordering::Relaxed) {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some((s, p)) = pairs.get(i) else { break };
                    if shared.verifier.verify_tx(s, p) {
                        results[i].store(true, Ordering::Relaxed);
                    } else {
                        failed.store(true, Ordering::Relaxed);
                    }
                }
            });
        }
    });
    results.into_iter().map(AtomicBool::into_inner).collect()
}

/// A verifier that accepts the (statement, proof) pairs the pools already verified (audit L4)
/// and the pairs its [`Batch`] verified in parallel, and asks `inner` for every other one
/// ([`super::NodeCore`]'s `connect`).
pub(crate) struct Preverified<'a, V> {
    pub(crate) inner: &'a V,
    pub(crate) known: Vec<(&'a TxStatement, &'a Proof)>,
    pub(crate) batch: Option<Batch<'a>>,
}

impl<V: ProofVerifier> ProofVerifier for Preverified<'_, V> {
    fn verify_tx(&self, s: &TxStatement, p: &Proof) -> bool {
        self.known.iter().any(|(ks, kp)| *ks == s && *kp == p)
            || self.batch.as_ref().is_some_and(|b| b.verified(s, p))
            || self.inner.verify_tx(s, p)
    }
    fn verify_epoch(&self, s: &ChainStatement, p: &Proof) -> bool {
        self.inner.verify_epoch(s, p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Valid iff the proof bytes are the statement's fee as bytes; counts calls.
    #[derive(Debug, Default)]
    struct Mock {
        calls: AtomicUsize,
    }
    impl ProofVerifier for Mock {
        fn verify_tx(&self, s: &TxStatement, p: &Proof) -> bool {
            self.calls.fetch_add(1, Ordering::SeqCst);
            p.bytes == s.fee.to_le_bytes()
        }
        fn verify_epoch(&self, _: &ChainStatement, _: &Proof) -> bool {
            false
        }
    }

    fn st(i: u8) -> TxStatement {
        TxStatement {
            pool_id: 1,
            root: [0; 52],
            nullifiers: vec![[i; 36]],
            cm_out: [[i; 52]; 2],
            fee: u64::from(i),
            txid: [i; ID_BYTES],
        }
    }

    fn proof(fee: u64) -> Proof {
        Proof {
            system_id: 1,
            bytes: fee.to_le_bytes().to_vec(),
        }
    }

    /// What `validate` does: the lowest failing index, or none.
    fn apply_loop(v: &impl ProofVerifier, pairs: &[(TxStatement, Proof)]) -> Option<usize> {
        pairs.iter().position(|(s, p)| !v.verify_tx(s, p))
    }

    fn shared(threads: usize) -> (Arc<Mock>, SharedVerifier) {
        let m = Arc::new(Mock::default());
        let mut s = SharedVerifier::new(&m);
        s.threads = threads;
        (m, s)
    }

    #[test]
    fn valid_proofs_are_verified_once_in_parallel() {
        let pairs: Vec<(TxStatement, Proof)> =
            (0..40).map(|i| (st(i), proof(u64::from(i)))).collect();
        let (m, sh) = shared(8);
        let refs: Vec<(&TxStatement, &Proof)> = pairs.iter().map(|(s, p)| (s, p)).collect();
        let batch = Batch::new(&sh, refs);
        assert_eq!(batch.len(), 40);
        let v = Preverified {
            inner: &*m,
            known: Vec::new(),
            batch: Some(batch),
        };
        assert_eq!(apply_loop(&v, &pairs), None);
        assert_eq!(
            m.calls.load(Ordering::SeqCst),
            40,
            "each proof verified exactly once"
        );
    }

    #[test]
    fn the_lowest_failing_index_is_reported_as_before() {
        for threads in [1, 2, 8, 64] {
            for bad in [vec![0], vec![7], vec![39], vec![5, 30], vec![30, 5, 6]] {
                let pairs: Vec<(TxStatement, Proof)> = (0..40u8)
                    .map(|i| {
                        let fee = if bad.contains(&usize::from(i)) {
                            999
                        } else {
                            u64::from(i)
                        };
                        (st(i), proof(fee))
                    })
                    .collect();
                let before = apply_loop(&Mock::default(), &pairs);
                let (m, sh) = shared(threads);
                let refs = pairs.iter().map(|(s, p)| (s, p)).collect();
                let v = Preverified {
                    inner: &*m,
                    known: Vec::new(),
                    batch: Some(Batch::new(&sh, refs)),
                };
                assert_eq!(
                    apply_loop(&v, &pairs),
                    before,
                    "threads {threads}, bad {bad:?}"
                );
                assert_eq!(before, bad.iter().min().copied());
            }
        }
    }

    #[test]
    fn only_the_identical_pair_is_taken() {
        let pairs: Vec<(TxStatement, Proof)> =
            (0..4).map(|i| (st(i), proof(u64::from(i)))).collect();
        let (m, sh) = shared(4);
        let refs = pairs.iter().map(|(s, p)| (s, p)).collect();
        let v = Preverified {
            inner: &*m,
            known: Vec::new(),
            batch: Some(Batch::new(&sh, refs)),
        };
        // The first identical pair runs the batch (4 verifications); later pairs reuse it.
        assert!(v.verify_tx(&st(2), &proof(2)));
        assert_eq!(m.calls.load(Ordering::SeqCst), 4);
        assert!(v.verify_tx(&st(0), &proof(0)));
        assert_eq!(m.calls.load(Ordering::SeqCst), 4, "batch result reused");
        // Same txid, another statement (e.g. another anchor root): the inner verifier decides.
        let mut other = st(2);
        other.root = [1; 52];
        assert!(
            v.verify_tx(&other, &proof(2)),
            "inner verifier asked (valid for the mock)"
        );
        assert_eq!(m.calls.load(Ordering::SeqCst), 5);
        // Same statement, another proof: not taken from the batch.
        assert!(!v.verify_tx(&st(3), &proof(4)));
        assert_eq!(m.calls.load(Ordering::SeqCst), 6);
    }

    /// Timing on real Q128 2→2 proofs (D365 evidence): the sequential loop as before vs. the
    /// batch. Run on a many-core box: `cargo test --release -p kd-node --lib preverify -- --ignored
    /// --nocapture`.
    #[test]
    #[ignore = "proves real Q128 transactions (minutes in debug builds)"]
    fn timing_real_q128_proofs() {
        use kd_circuit::{StarkProver, StarkVerifier};
        let n = 24u64;
        let prover = StarkProver::new();
        let t0 = std::time::Instant::now();
        let pairs: Vec<(TxStatement, Proof)> = (1..=n)
            .map(|seed| {
                let tx = kd_circuit::testkit::honest(2, seed);
                let bytes = prover
                    .prove_bytes(&tx.statement, &tx.witness)
                    .expect("prove");
                (
                    tx.statement,
                    Proof {
                        system_id: kd_consensus::state::TX_SYSTEM_ID,
                        bytes,
                    },
                )
            })
            .collect();
        eprintln!("proved {n} in {:?}", t0.elapsed());
        let v = Arc::new(StarkVerifier::new());
        let t = std::time::Instant::now();
        assert_eq!(apply_loop(&*v, &pairs), None);
        let seq = t.elapsed();
        let sh = SharedVerifier::new(&v);
        let refs = pairs.iter().map(|(s, p)| (s, p)).collect();
        let pv = Preverified {
            inner: &*v,
            known: Vec::new(),
            batch: Some(Batch::new(&sh, refs)),
        };
        let t = std::time::Instant::now();
        assert_eq!(apply_loop(&pv, &pairs), None);
        let par = t.elapsed();
        eprintln!(
            "{n} unseen 2->2 proofs: sequential {seq:?}, parallel ({} threads) {par:?}",
            sh.threads
        );
    }
}
