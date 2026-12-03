//! Owned historical-main-header reads and the decoded main suffix. Fork facts remain in the
//! complete HeaderTree; side headers stay resident even when their old disk row was swept.

use std::collections::{BTreeMap, HashMap};

use kd_consensus::state::{ConsensusCrypto, ProofVerifier};
use kd_core::ids;
use kd_core::types::Header;
use kd_storage::Snapshot;

use super::{NodeCore, NodeError, PowHasher};
use crate::chain::{BlockId, HeaderTree};

/// Read-only storage boundary; the production implementation uses one coherent snapshot.
/// Separate methods make actual storage failures testable without translating them to absence.
pub(super) trait HeaderRows {
    fn main_at(&self, height: u64) -> kd_storage::Result<Option<BlockId>>;
    fn header(&self, id: &BlockId) -> kd_storage::Result<Option<Vec<u8>>>;
}

impl HeaderRows for Snapshot {
    fn main_at(&self, height: u64) -> kd_storage::Result<Option<BlockId>> {
        Snapshot::main_at(self, height)
    }

    fn header(&self, id: &BlockId) -> kd_storage::Result<Option<Vec<u8>>> {
        Snapshot::header(self, id)
    }
}

/// A full fork graph plus decoded side/recent-main values, observed against one disk branch.
/// Unknown graph IDs remain unknown: disk-only old side records are not resurrected.
#[derive(Debug)]
pub(super) struct HeaderReadView<'a, R = Snapshot> {
    rows: &'a R,
    tree: &'a HeaderTree,
    decoded: &'a HashMap<BlockId, Header>,
    #[cfg(test)]
    failure: Option<(bool, bool)>,
    #[cfg(test)]
    failure_count: Option<&'a std::sync::atomic::AtomicUsize>,
}

impl<'a, R: HeaderRows> HeaderReadView<'a, R> {
    pub(super) fn new(
        rows: &'a R,
        tree: &'a HeaderTree,
        decoded: &'a HashMap<BlockId, Header>,
    ) -> Self {
        Self {
            rows,
            tree,
            decoded,
            #[cfg(test)]
            failure: None,
            #[cfg(test)]
            failure_count: None,
        }
    }

    #[cfg(test)]
    fn check_injected_failure(&self, membership: bool) -> Result<(), NodeError> {
        if self
            .failure
            .is_some_and(|(_, only_membership)| only_membership && !membership)
        {
            return Ok(());
        }
        if self.failure.is_some()
            && let Some(count) = self.failure_count
        {
            count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        match self.failure {
            Some((true, _)) => Err(NodeError::Corrupt),
            Some((false, _)) => Err(NodeError::Store(kd_storage::StoreError::Db(
                "injected local header I/O".into(),
            ))),
            None => Ok(()),
        }
    }

    pub(super) fn header(&self, id: &BlockId) -> Result<Option<Header>, NodeError> {
        #[cfg(test)]
        self.check_injected_failure(false)?;
        let Some(facts) = self.tree.get(id) else {
            return Ok(None);
        };
        if let Some(header) = self.decoded.get(id) {
            if ids::block_id(header) != *id
                || header.height != facts.height
                || header.prev_id != facts.parent
            {
                return Err(NodeError::Corrupt);
            }
            return Ok(Some(header.clone()));
        }
        // Missing side payload is an internal inconsistency, not an unknown parent. Its
        // canonical disk row may legitimately have been collected while live ancestry stayed.
        if self.rows.main_at(facts.height)? != Some(*id) {
            return Err(NodeError::Corrupt);
        }
        let header = Header::decode(&self.rows.header(id)?.ok_or(NodeError::Corrupt)?)
            .map_err(|_| NodeError::Corrupt)?;
        if ids::block_id(&header) != *id
            || header.height != facts.height
            || header.prev_id != facts.parent
        {
            return Err(NodeError::Corrupt);
        }
        Ok(Some(header))
    }

    pub(super) fn main(&self, height: u64) -> Result<Option<(BlockId, Header)>, NodeError> {
        #[cfg(test)]
        self.check_injected_failure(false)?;
        let Some(id) = self.rows.main_at(height)? else {
            return Ok(None);
        };
        let header = self.header(&id)?.ok_or(NodeError::Corrupt)?;
        if header.height != height {
            return Err(NodeError::Corrupt);
        }
        Ok(Some((id, header)))
    }

    pub(super) fn is_main(&self, id: &BlockId) -> Result<bool, NodeError> {
        #[cfg(test)]
        self.check_injected_failure(true)?;
        match self.tree.get(id) {
            Some(facts) => Ok(self.rows.main_at(facts.height)? == Some(*id)),
            None => Ok(false),
        }
    }
}

/// Prepared before changing the main index/state; applying it after commit performs no I/O.
#[derive(Debug)]
pub(super) struct MainCache {
    entries: Vec<(BlockId, Header)>,
    tip: u64,
}

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    pub(super) fn headers_in<'a>(&'a self, rows: &'a Snapshot) -> HeaderReadView<'a> {
        let view = HeaderReadView::new(rows, &self.tree, &self.headers);
        #[cfg(test)]
        let view = HeaderReadView {
            failure: self.header_read_failure,
            failure_count: Some(&self.header_read_failures),
            ..view
        };
        view
    }

    /// Unit-test-only failed NetNode read boundary; no production storage fault knob.
    #[cfg(test)]
    pub(crate) fn test_header_read_failure(&mut self, corrupt: bool) {
        self.header_read_failures
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.header_read_failure = Some((corrupt, false));
    }

    /// Selective membership-only fault: earlier hot payload/cache reads still succeed.
    #[cfg(test)]
    pub(crate) fn test_main_membership_failure(&mut self, corrupt: bool) {
        self.header_read_failures
            .store(0, std::sync::atomic::Ordering::Relaxed);
        self.header_read_failure = Some((corrupt, true));
    }

    #[cfg(test)]
    pub(crate) fn test_clear_header_read_failure(&mut self) {
        self.header_read_failure = None;
    }

    #[cfg(test)]
    pub(crate) fn test_header_read_failures(&self) -> usize {
        self.header_read_failures
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Owned known header. A cold value is loaded only for a current main ID; missing or
    /// corrupt local data is an error, never an absent/invalid header verdict against a peer.
    pub fn header(&self, id: &BlockId) -> Result<Option<Header>, NodeError> {
        let rows = self.store.read()?;
        self.headers_in(&rows).header(id)
    }

    pub(super) fn prepare_main_cache(
        &self,
        rows: &Snapshot,
        tip: u64,
    ) -> Result<MainCache, NodeError> {
        let view = self.headers_in(rows);
        let mut entries = Vec::new();
        let from = tip.saturating_sub(self.undo_horizon);
        if from > 0 {
            entries.push(view.main(0)?.ok_or(NodeError::Corrupt)?);
        }
        for height in from..=tip {
            entries.push(view.main(height)?.ok_or(NodeError::Corrupt)?);
        }
        Ok(MainCache { entries, tip })
    }

    /// Capture only missing decoded main values before they become retained side headers.
    /// Deep corrective rollback may still need O(H) temporary/side RAM, as before this change.
    pub(super) fn prepare_detached_headers(
        &self,
        rows: &Snapshot,
        from: u64,
        tip: u64,
    ) -> Result<Vec<(BlockId, Header)>, NodeError> {
        let view = self.headers_in(rows);
        let mut detached = Vec::new();
        for height in from..=tip {
            let id = rows.main_at(height)?.ok_or(NodeError::Corrupt)?;
            if !self.headers.contains_key(&id) {
                detached.push((id, view.header(&id)?.ok_or(NodeError::Corrupt)?));
            }
        }
        Ok(detached)
    }

    pub(super) fn apply_main_cache(&mut self, cache: MainCache, detached: Vec<(BlockId, Header)>) {
        let next: BTreeMap<_, _> = cache
            .entries
            .iter()
            .map(|(id, header)| (header.height, *id))
            .collect();
        for (height, id) in &self.main_headers {
            // Higher old-main values became side headers; retain them. Values still on the
            // common prefix but outside the new hot suffix may safely become cold main.
            if *height <= cache.tip && next.get(height) != Some(id) {
                self.headers.remove(id);
            }
        }
        self.headers.extend(detached);
        self.headers.extend(cache.entries);
        self.main_headers = next;
    }

    /// Commit a simple extension without a disk lookup or scan of retained side headers.
    pub(super) fn cache_connected_header(&mut self, id: BlockId, header: &Header) {
        self.main_headers.insert(header.height, id);
        self.headers.insert(id, header.clone());
        let from = header.height.saturating_sub(self.undo_horizon);
        while let Some((&height, &old)) = self.main_headers.range(1..from.max(1)).next() {
            self.main_headers.remove(&height);
            self.headers.remove(&old);
        }
    }
}
