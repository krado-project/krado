//! Closed-writer coordination foundation. No persistent coverage issuer is enabled yet.
//!
//! NodeCore still uses its full HeaderTree. Opaque coverage cannot be constructed from
//! a count, a caller boolean, a raw callback or these metadata-format constructors.

use std::sync::{Arc, Mutex, MutexGuard};

use super::{Result, Snapshot, StoreError};

pub mod format;

/// Local availability, independent of block validity or peer behaviour.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    /// The unique owner has not published a verified first seal.
    NoIssuer,
    /// A generic writer invalidated coverage before exposing its transaction.
    UntrackedWrite,
    /// Destruction is not an acknowledged abort.
    UnacknowledgedDrop,
    /// Commit outcome or handoff is uncertain.
    CommitUncertain,
    /// Abort failed or another storage error revoked the attempt.
    StorageFailure,
    /// A protected pre-activation build owns writer authority.
    Building,
    /// Owner authority ended.
    OwnerEnded,
}

/// Observation only; this enum is not a coverage capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// No frontier owner exists; existing full-tree consumers are unchanged.
    Dormant,
    /// No current graph view may infer absence from disk.
    Uncertified(Unavailable),
    /// A registered writer owns this attempt. Ordinary graph views are unavailable.
    Pending(u64),
}

/// Description of a future verified certificate, not its constructor/authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoverageBinding {
    /// Active generation identifier.
    pub generation: format::GenerationId,
    /// Committed canonical path revision.
    pub canonical_revision: u64,
    /// Committed ledger revision; never the RAM invalidity epoch.
    pub ledger_revision: u64,
    /// Visible index serial.
    pub index_serial: u64,
}

/// Opaque authority. The persistent verified-build issuer is deliberately absent from
/// this foundation; there is no production path which creates this certificate.
#[derive(Debug)]
pub struct CoverageCertificate {
    binding: CoverageBinding,
    owner: u64,
}

/// Opaque future result of the persistent full-stream verifier. No issuer/constructor
/// exists in the foundation; metadata decoding cannot manufacture this authority.
#[derive(Debug)]
pub struct VerifiedBuildCoverage {
    binding: CoverageBinding,
    target: crate::WorkPoint,
}
impl VerifiedBuildCoverage {
    /// Verified metadata binding, once a real issuer exists.
    pub fn binding(&self) -> &CoverageBinding {
        &self.binding
    }
    /// Verified construction target, not arbitrary callback input.
    pub fn target(&self) -> &crate::WorkPoint {
        &self.target
    }
}

/// Opaque future checked commit/handoff receipt. Generic commit returns no such token.
#[derive(Debug)]
pub struct CheckedCommitReceipt {
    binding: CoverageBinding,
}
impl CheckedCommitReceipt {
    /// Exact after-binding for a future owned infallible handoff.
    pub fn binding(&self) -> &CoverageBinding {
        &self.binding
    }
}

impl CoverageCertificate {
    /// Inspect the binding without gaining authority to construct or replace it.
    pub fn binding(&self) -> &CoverageBinding {
        &self.binding
    }
}

/// Exact snapshot/visibility observation. It cannot mint covered state.
#[derive(Clone, Debug)]
pub(crate) struct ReadStamp {
    owner: Option<u64>,
    serial: u64,
    status: Status,
    coverage: Option<Arc<CoverageCertificate>>,
}

#[derive(Debug)]
struct State {
    next_owner: u64,
    next_attempt: u64,
    next_build: u64,
    serial: u64,
    fault_epoch: u64,
    faulted: bool,
    owner: Option<u64>,
    builder: Option<(u64, u64)>,
    pending: Option<u64>,
    status: Status,
    coverage: Option<Arc<CoverageCertificate>>,
}

impl State {
    fn invalidate(&mut self, why: Unavailable) {
        self.coverage = None;
        self.status = if self.owner.is_some() {
            Status::Uncertified(why)
        } else {
            Status::Dormant
        };
    }

    fn failure(&mut self, why: Unavailable) {
        self.faulted = true;
        self.fault_epoch = self.fault_epoch.saturating_add(1);
        self.invalidate(why);
    }

    fn stamp(&self) -> ReadStamp {
        ReadStamp {
            owner: self.owner,
            serial: self.serial,
            status: self.status,
            coverage: self.coverage.clone(),
        }
    }
}

/// One shared object for a Store and all its Arc aliases. Never attach an independent
/// coordinator to an alias of the same database handle.
#[derive(Debug)]
pub(crate) struct Coordination {
    state: Mutex<State>,
}

fn unavailable(reason: &'static str) -> StoreError {
    StoreError::FrontierUnavailable(reason)
}

impl Coordination {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                next_owner: 1,
                next_attempt: 1,
                next_build: 1,
                serial: 0,
                fault_epoch: 0,
                faulted: false,
                owner: None,
                builder: None,
                pending: None,
                status: Status::Dormant,
                coverage: None,
            }),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| unavailable("frontier visibility lock poisoned"))
    }

    pub(crate) fn read(
        &self,
        begin: impl FnOnce() -> Result<redb::ReadTransaction>,
    ) -> Result<(redb::ReadTransaction, ReadStamp)> {
        // Snapshot creation takes visibility -> begin_read, never writer ownership.
        let mut state = self.lock()?;
        match begin() {
            Ok(tx) => Ok((tx, state.stamp())),
            Err(error) => {
                state.failure(Unavailable::StorageFailure);
                Err(error)
            }
        }
    }

    pub(crate) fn writer_failed(&self) {
        if let Ok(mut state) = self.lock() {
            state.failure(Unavailable::StorageFailure);
        }
    }

    pub(crate) fn register_untracked(self: &Arc<Self>) -> Result<WritePermit> {
        // Caller ALREADY owns redb's owned WriteTransaction. A waiting writer cannot
        // register/invalidate its predecessor. Never wait for a builder while owning it.
        let mut state = self.lock()?;
        if state.builder.is_some() {
            return Err(unavailable("protected build owns relevant writers"));
        }
        if state.pending.is_some() {
            return Err(unavailable("writer registration is inconsistent"));
        }
        let attempt = state.next_attempt;
        let next_attempt = attempt
            .checked_add(1)
            .ok_or_else(|| unavailable("attempt counter exhausted"))?;
        let after_serial = state
            .serial
            .checked_add(1)
            .ok_or_else(|| unavailable("visibility counter exhausted"))?;
        state.next_attempt = next_attempt;
        let before_serial = state.serial;
        let fault_epoch = state.fault_epoch;
        state.coverage = None;
        state.pending = Some(attempt);
        state.status = Status::Pending(attempt);
        Ok(WritePermit {
            coordination: Arc::clone(self),
            attempt,
            before_serial,
            after_serial,
            fault_epoch,
            completed: false,
        })
    }

    pub(crate) fn claim(self: &Arc<Self>) -> Result<FrontierOwner> {
        let mut state = self.lock()?;
        if state.owner.is_some() || state.pending.is_some() {
            return Err(unavailable("frontier owner or writer already exists"));
        }
        let id = state.next_owner;
        state.next_owner = id
            .checked_add(1)
            .ok_or_else(|| unavailable("owner counter exhausted"))?;
        state.owner = Some(id);
        state.invalidate(Unavailable::NoIssuer);
        Ok(FrontierOwner {
            coordination: Arc::clone(self),
            id,
        })
    }
}

/// Unique owner guard. Claiming it is NOT a first-seal issuer.
#[derive(Debug)]
pub struct FrontierOwner {
    coordination: Arc<Coordination>,
    id: u64,
}

impl FrontierOwner {
    /// Start protected pre-activation exclusion across build chunks. No thread waits
    /// for this lease while holding a database writer: foreign attempts reject/abort.
    pub fn begin_build(&mut self) -> Result<BuildLease> {
        let mut state = self.coordination.lock()?;
        if state.owner != Some(self.id)
            || state.builder.is_some()
            || state.pending.is_some()
            || state.coverage.is_some()
            || state.faulted
        {
            return Err(unavailable("build ownership is unavailable"));
        }
        let id = state.next_build;
        state.next_build = id
            .checked_add(1)
            .ok_or_else(|| unavailable("build counter exhausted"))?;
        state.builder = Some((self.id, id));
        state.invalidate(Unavailable::Building);
        Ok(BuildLease {
            coordination: Arc::clone(&self.coordination),
            owner: self.id,
            id,
        })
    }

    /// Require genuine issued coverage. This stays unavailable until the separately
    /// reviewed persistent issuer/native bridge is implemented; no caller bypass exists.
    pub fn covered<'a>(&self, snapshot: &'a Snapshot) -> Result<CoveredSnapshot<'a>> {
        if !Arc::ptr_eq(&self.coordination, &snapshot.coordination) {
            return Err(unavailable("snapshot belongs to another Store"));
        }
        let state = self.coordination.lock()?;
        if state.owner != Some(self.id) || snapshot.frontier.owner != Some(self.id) {
            return Err(unavailable("owner is stale"));
        }
        let certificate = snapshot
            .frontier
            .coverage
            .as_ref()
            .ok_or_else(|| unavailable("verified first-seal issuer is not enabled"))?;
        if certificate.owner != self.id
            || certificate.binding.index_serial != snapshot.frontier.serial
            || snapshot.frontier.serial != state.serial
            || state
                .coverage
                .as_ref()
                .is_none_or(|current| !Arc::ptr_eq(current, certificate))
        {
            return Err(unavailable("snapshot coverage is not current"));
        }
        Ok(CoveredSnapshot {
            snapshot,
            certificate: Arc::clone(certificate),
        })
    }
}

impl Drop for FrontierOwner {
    fn drop(&mut self) {
        if let Ok(mut state) = self.coordination.lock()
            && state.owner == Some(self.id)
        {
            state.invalidate(Unavailable::OwnerEnded);
            state.builder = None;
            state.owner = None;
        }
    }
}

/// Owned exclusion token, not a self-referential mutex guard or a coverage proof.
#[derive(Debug)]
pub struct BuildLease {
    coordination: Arc<Coordination>,
    owner: u64,
    id: u64,
}

impl Drop for BuildLease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.coordination.lock()
            && state.builder == Some((self.owner, self.id))
        {
            state.builder = None;
            state.invalidate(Unavailable::NoIssuer);
        }
    }
}

/// Genuine covered read wrapper. No public constructor or raw callback can issue it.
#[derive(Debug)]
pub struct CoveredSnapshot<'a> {
    snapshot: &'a Snapshot,
    certificate: Arc<CoverageCertificate>,
}

impl CoveredSnapshot<'_> {
    /// Binding only; not authority to construct another covered view.
    pub fn binding(&self) -> &CoverageBinding {
        self.certificate.binding()
    }

    /// The observed visibility status. A later caller must still respect graph epochs.
    pub fn status(&self) -> Status {
        self.snapshot.frontier.status
    }
}

/// Explicit abort acknowledgement. It cannot restore coverage or clear RAM marks/GC.
#[derive(Debug)]
pub struct AbortReceipt {
    attempt: u64,
    before_serial: u64,
    healthy_observation: bool,
}

impl AbortReceipt {
    /// Acknowledged attempt identifier.
    pub fn attempt(&self) -> u64 {
        self.attempt
    }
    /// Unchanged committed index serial.
    pub fn before_serial(&self) -> u64 {
        self.before_serial
    }
    /// Whether no coordination-visible storage failure occurred during this attempt.
    /// This is not physical integrity proof and grants no coverage restoration.
    pub fn healthy_observation(&self) -> bool {
        self.healthy_observation
    }
}

#[derive(Debug)]
pub(crate) struct WritePermit {
    coordination: Arc<Coordination>,
    attempt: u64,
    before_serial: u64,
    after_serial: u64,
    fault_epoch: u64,
    completed: bool,
}

impl WritePermit {
    pub(crate) fn commit(&mut self, transaction: redb::WriteTransaction) -> Result<()> {
        let mut state = self.coordination.lock()?;
        if state.pending != Some(self.attempt) {
            state.failure(Unavailable::CommitUncertain);
            return Err(unavailable("writer receipt is stale"));
        }
        // Read snapshot creation is excluded across actual database publication.
        let result = transaction.commit();
        state.pending = None;
        self.completed = true;
        match result {
            Ok(()) => {
                state.serial = self.after_serial;
                state.invalidate(Unavailable::UntrackedWrite);
                Ok(())
            }
            Err(error) => {
                state.failure(Unavailable::CommitUncertain);
                Err(error.into())
            }
        }
    }

    pub(crate) fn abort(&mut self, transaction: redb::WriteTransaction) -> Result<AbortReceipt> {
        let mut state = self.coordination.lock()?;
        let result = transaction.abort();
        if state.pending == Some(self.attempt) {
            state.pending = None;
        }
        self.completed = true;
        match result {
            Ok(()) => {
                let healthy_observation = !state.faulted
                    && state.fault_epoch == self.fault_epoch
                    && state.serial == self.before_serial;
                // No restore primitive exists in this foundation. In particular, an
                // acknowledged abort does not mint an absent first seal.
                state.invalidate(Unavailable::NoIssuer);
                Ok(AbortReceipt {
                    attempt: self.attempt,
                    before_serial: self.before_serial,
                    healthy_observation,
                })
            }
            Err(error) => {
                state.failure(Unavailable::StorageFailure);
                Err(error.into())
            }
        }
    }

    pub(crate) fn abandon(&mut self) {
        if self.completed {
            return;
        }
        if let Ok(mut state) = self.coordination.lock()
            && state.pending == Some(self.attempt)
        {
            state.pending = None;
            state.failure(Unavailable::UnacknowledgedDrop);
        }
        self.completed = true;
    }
}

impl Snapshot {
    /// Visibility observation, not an arbitrary-ID membership/absence proof.
    pub fn frontier_status(&self) -> Status {
        self.frontier.status
    }
    /// Committed visibility serial captured atomically with this read transaction.
    pub fn frontier_serial(&self) -> u64 {
        self.frontier.serial
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Store;

    #[test]
    fn owner_and_ack_or_decoded_metadata_cannot_issue_fake_coverage() -> Result<()> {
        let mut store = Store::in_memory()?;
        let mut owner = store.claim_frontier_owner()?;
        assert!(store.claim_frontier_owner().is_err());
        assert!(owner.covered(&store.read()?).is_err());
        let lease = owner.begin_build()?;
        assert!(
            store.batch().is_err(),
            "foreign owned writer rejects and ACK-aborts, not waits on builder"
        );
        drop(lease);
        let batch = store.batch()?;
        batch.put_meta_value("foundation-fixture", b"not committed")?;
        assert!(matches!(
            store.read()?.frontier_status(),
            Status::Pending(_)
        ));
        let ack = batch.abort()?;
        assert!(ack.healthy_observation());
        assert_eq!(store.read()?.meta_value("foundation-fixture")?, None);
        assert!(
            owner.covered(&store.read()?).is_err(),
            "abort ACK is not first seal"
        );
        Ok(())
    }

    #[test]
    fn destructor_never_acknowledges_or_restores_coverage() -> Result<()> {
        let mut store = Store::in_memory()?;
        let owner = store.claim_frontier_owner()?;
        {
            let batch = store.batch()?;
            batch.put_meta_value("drop-fixture", b"not committed")?;
        }
        assert_eq!(
            store.read()?.frontier_status(),
            Status::Uncertified(Unavailable::UnacknowledgedDrop)
        );
        assert!(owner.covered(&store.read()?).is_err());
        assert_eq!(store.read()?.meta_value("drop-fixture")?, None);
        Ok(())
    }

    #[test]
    fn a_waiting_writer_cannot_invalidate_the_registered_predecessor() -> Result<()> {
        use std::sync::mpsc;
        use std::time::Duration;
        let mut store = Store::in_memory()?;
        let _owner = store.claim_frontier_owner()?;
        let store = Arc::new(store);
        let first = store.batch()?;
        first.put_meta_value("first", b"one")?;
        let first_status = store.read()?.frontier_status();
        let (started_tx, started_rx) = mpsc::channel();
        let (registered_tx, registered_rx) = mpsc::channel();
        let (finish_tx, finish_rx) = mpsc::channel();
        let alias = Arc::clone(&store);
        let worker = std::thread::spawn(move || {
            started_tx.send(()).expect("started");
            let second = alias.batch().expect("second writer");
            registered_tx.send(()).expect("registered");
            finish_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("finish");
            second
                .put_meta_value("second", b"two")
                .expect("second value");
            second.commit().expect("second commit");
        });
        started_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("writer started");
        assert_eq!(store.read()?.frontier_status(), first_status);
        first.commit()?;
        registered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("second registered");
        assert_ne!(store.read()?.frontier_status(), first_status);
        finish_tx.send(()).expect("finish");
        worker.join().expect("worker");
        assert_eq!(store.read()?.meta_value("first")?, Some(b"one".to_vec()));
        assert_eq!(store.read()?.meta_value("second")?, Some(b"two".to_vec()));
        Ok(())
    }

    #[test]
    fn snapshot_serial_and_committed_rows_are_captured_under_one_gate() -> Result<()> {
        let store = Arc::new(Store::in_memory()?);
        let alias = Arc::clone(&store);
        let worker = std::thread::spawn(move || {
            for serial in 1u64..=40 {
                let batch = alias.batch().expect("batch");
                batch
                    .put_meta_value("serial-fixture", &serial.to_le_bytes())
                    .expect("serial");
                batch.commit().expect("commit");
            }
        });
        for _ in 0..80 {
            let rows = store.read()?;
            let value = rows
                .meta_value("serial-fixture")?
                .map(|bytes| u64::from_le_bytes(bytes.try_into().expect("fixture u64")))
                .unwrap_or(0);
            assert_eq!(
                rows.frontier_serial(),
                value,
                "new rows must not carry the old serial"
            );
        }
        worker.join().expect("worker");
        Ok(())
    }
}
