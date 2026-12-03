//! Resumable snapshot download (06 §6.9, D117): the nullifier chunks verified during a
//! snapshot sync are kept in the store with the boundary block they belong to, so that a
//! restart resumes the download instead of starting again. After the restart the network side
//! checks the chain proof and the manifest again and re-verifies every kept chunk against the
//! new manifest's chunk roots before it uses it; chunks of another boundary are discarded, and
//! all of them once a snapshot is installed ([`NodeCore::install_snapshot`]).

use kd_consensus::state::{ConsensusCrypto, ProofVerifier};

use super::{NodeCore, NodeError, PowHasher};
use crate::chain::BlockId;

/// Metadata key: `epoch: u64le ‖ block_id` of the snapshot whose chunks are kept.
const META_SNAP_DOWNLOAD: &str = "snap_download";
/// Tree number of the nullifier chunks in the chunk table (1 was the registry tree, D132).
pub const TREE_NF: u8 = 0;

/// A kept chunk: `(tree, index, encoded chunk)` (the encoding is the network side's).
pub type KeptChunk = (u8, u32, Vec<u8>);

fn download_key(epoch: u64, block: &BlockId) -> Vec<u8> {
    let mut v = epoch.to_le_bytes().to_vec();
    v.extend_from_slice(block);
    v
}

impl<C: ConsensusCrypto, V: ProofVerifier, P: PowHasher> NodeCore<C, V, P> {
    /// Starts or resumes the chunk download of the snapshot of `epoch` at boundary block
    /// `block`: returns the kept chunks of that snapshot (not verified: the caller checks each
    /// against the chunk roots it verified). Kept chunks of any other snapshot are deleted.
    pub fn snapshot_download_begin(
        &mut self,
        epoch: u64,
        block: &BlockId,
    ) -> Result<Vec<KeptChunk>, NodeError> {
        let key = download_key(epoch, block);
        let r = self.store.read()?;
        if r.meta_value(META_SNAP_DOWNLOAD)?.as_deref() == Some(key.as_slice()) {
            let mut out = Vec::new();
            for tree in [TREE_NF] {
                for (i, b) in r.snap_chunks(tree)? {
                    if let Ok(i) = u32::try_from(i) {
                        out.push((tree, i, b));
                    }
                }
            }
            return Ok(out);
        }
        drop(r);
        let b = self.store.batch()?;
        b.clear_snap_chunks()?;
        b.put_meta_value(META_SNAP_DOWNLOAD, &key)?;
        b.commit()?;
        Ok(Vec::new())
    }

    /// Keeps a verified chunk of the snapshot being downloaded (the one named by the last
    /// [`NodeCore::snapshot_download_begin`]).
    pub fn snapshot_download_keep(
        &mut self,
        tree: u8,
        index: u32,
        data: &[u8],
    ) -> Result<(), NodeError> {
        let b = self.store.batch()?;
        b.put_snap_chunk(tree, u64::from(index), data)?;
        b.commit()?;
        Ok(())
    }

    /// Deletes the kept chunks (in `batch`, e.g. the one installing the snapshot).
    pub(super) fn snapshot_download_clear(b: &kd_storage::WriteBatch) -> Result<(), NodeError> {
        b.clear_snap_chunks()?;
        b.put_meta_value(META_SNAP_DOWNLOAD, &[])?;
        Ok(())
    }

    /// The indexes of the kept chunks of `tree` (tests, diagnostics).
    pub fn snapshot_download_kept(&self, tree: u8) -> Result<Vec<u32>, NodeError> {
        Ok(self
            .store
            .read()?
            .snap_chunks(tree)?
            .into_iter()
            .filter_map(|(i, _)| u32::try_from(i).ok())
            .collect())
    }
}
