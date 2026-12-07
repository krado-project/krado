//! The resumable on-disk store of the aggregator's work directory.
//!
//! ```text
//! <work>/epochs/<E>-<manifest_id[..8] hex>/L<level>-<index>.node   node proof (AggNode body)
//! <work>/epochs/<E>-<manifest_id[..8] hex>/chain.proof             the epoch proof (EpochProof)
//! <work>/pd/<E>                                                     the payout pd of epoch E
//! ```
//!
//! Proofs are keyed by the epoch's `manifest_id`, which binds the branch (`block_id(last(E))`,
//! `P_E`) and the canonical packing: after a reorganisation that replaces a block of `E` the
//! stored subtree is never looked at again and is removed by [`DiskStore::gc`]. Writes are
//! atomic (temporary file and rename). Nothing read back is trusted: node proofs are verified
//! against the statement of their position before use, the epoch proof by the node.

use std::path::{Path, PathBuf};

use kd_agg_net::manifest::ManifestId;
use kd_agg_net::proof::NodeProof;
use kd_core::types::EpochProof;
use kd_core::wire::Reader;

/// The on-disk store.
#[derive(Clone, Debug)]
pub struct DiskStore {
    root: PathBuf,
}

fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

/// The directory name of an epoch's work under one manifest.
fn epoch_dir_name(epoch: u64, mid: &ManifestId) -> String {
    format!("{epoch}-{}", hex::encode(&mid[..8]))
}

/// Upper bound on a stored file (a node proof or an epoch proof with its payee list).
const MAX_FILE: u64 = 4 << 20;

fn read_bounded(path: &Path) -> Option<Vec<u8>> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_FILE {
        return None;
    }
    std::fs::read(path).ok()
}

impl DiskStore {
    /// A store under `root` (created on first write).
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    /// The root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn epoch_dir(&self, epoch: u64, mid: &ManifestId) -> PathBuf {
        self.root.join("epochs").join(epoch_dir_name(epoch, mid))
    }

    fn node_path(&self, epoch: u64, mid: &ManifestId, level: u8, index: u32) -> PathBuf {
        self.epoch_dir(epoch, mid)
            .join(format!("L{level}-{index}.node"))
    }

    /// Stores a node proof of the epoch with manifest `mid`.
    pub fn save_node(&self, mid: &ManifestId, p: &NodeProof) -> std::io::Result<()> {
        write_atomic(&self.node_path(p.epoch, mid, p.level, p.index), &p.encode())
    }

    /// The stored node proof at `(level, index)` (structure decoded, not verified).
    pub fn load_node(
        &self,
        epoch: u64,
        mid: &ManifestId,
        level: u8,
        index: u32,
    ) -> Option<NodeProof> {
        let bytes = read_bounded(&self.node_path(epoch, mid, level, index))?;
        let mut r = Reader::new(&bytes);
        let p = NodeProof::read(&mut r).ok()?;
        r.finish().ok()?;
        (p.epoch == epoch && p.level == level && p.index == index).then_some(p)
    }

    /// Removes a stored node proof.
    pub fn remove_node(&self, epoch: u64, mid: &ManifestId, level: u8, index: u32) {
        let _ = std::fs::remove_file(self.node_path(epoch, mid, level, index));
    }

    /// The positions with a stored node proof file.
    pub fn stored_positions(&self, epoch: u64, mid: &ManifestId) -> Vec<(u8, u32)> {
        let Ok(rd) = std::fs::read_dir(self.epoch_dir(epoch, mid)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for e in rd.flatten() {
            let name = e.file_name();
            let Some(s) = name.to_str() else { continue };
            let Some(rest) = s.strip_prefix('L').and_then(|r| r.strip_suffix(".node")) else {
                continue;
            };
            let Some((l, i)) = rest.split_once('-') else {
                continue;
            };
            if let (Ok(l), Ok(i)) = (l.parse::<u8>(), i.parse::<u32>()) {
                out.push((l, i));
            }
        }
        out.sort_unstable();
        out
    }

    fn chain_path(&self, epoch: u64, mid: &ManifestId) -> PathBuf {
        self.epoch_dir(epoch, mid).join("chain.proof")
    }

    /// Stores the finished epoch proof.
    pub fn save_chain(&self, mid: &ManifestId, e: &EpochProof) -> std::io::Result<()> {
        write_atomic(&self.chain_path(e.epoch, mid), &e.encode())
    }

    /// The stored epoch proof (canonically decoded, not verified).
    pub fn load_chain(&self, epoch: u64, mid: &ManifestId) -> Option<EpochProof> {
        let bytes = read_bounded(&self.chain_path(epoch, mid))?;
        let mut r = Reader::new(&bytes);
        let e = EpochProof::read(&mut r).ok()?;
        r.finish().ok()?;
        (e.epoch == epoch).then_some(e)
    }

    /// Removes the stored epoch proof (after the node refused it).
    pub fn remove_chain(&self, epoch: u64, mid: &ManifestId) {
        let _ = std::fs::remove_file(self.chain_path(epoch, mid));
    }

    /// The payout `pd` used for `epoch` (kept so that a restart proves under the same one).
    pub fn pd(&self, epoch: u64) -> Option<[u8; kd_core::field::WIDE_BYTES]> {
        let b = read_bounded(&self.root.join("pd").join(epoch.to_string()))?;
        <[u8; kd_core::field::WIDE_BYTES]>::try_from(b.as_slice()).ok()
    }

    /// Records the payout `pd` of `epoch`.
    pub fn set_pd(&self, epoch: u64, pd: &[u8; kd_core::field::WIDE_BYTES]) -> std::io::Result<()> {
        write_atomic(&self.root.join("pd").join(epoch.to_string()), pd)
    }

    /// Removes the work of every epoch below `below`, and of the epochs in `current` under
    /// any other manifest than the current one (stale branches). Returns the number of
    /// directories removed.
    pub fn gc(&self, below: u64, current: &[(u64, ManifestId)]) -> usize {
        let mut removed = 0;
        let Ok(rd) = std::fs::read_dir(self.root.join("epochs")) else {
            return 0;
        };
        for e in rd.flatten() {
            let name = e.file_name();
            let Some(s) = name.to_str() else { continue };
            let Some((ep, _)) = s.split_once('-') else {
                continue;
            };
            let Ok(ep) = ep.parse::<u64>() else { continue };
            let stale = current
                .iter()
                .any(|(c, mid)| *c == ep && epoch_dir_name(ep, mid) != s);
            if (ep < below || stale) && std::fs::remove_dir_all(e.path()).is_ok() {
                removed += 1;
            }
        }
        if let Ok(rd) = std::fs::read_dir(self.root.join("pd")) {
            for e in rd.flatten() {
                let ep = e.file_name().to_str().and_then(|s| s.parse::<u64>().ok());
                if ep.is_some_and(|ep| ep < below) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        removed
    }

    /// Whether any work of `epoch` is stored (under any manifest).
    pub fn has_epoch(&self, epoch: u64) -> bool {
        let Ok(rd) = std::fs::read_dir(self.root.join("epochs")) else {
            return false;
        };
        let prefix = format!("{epoch}-");
        rd.flatten().any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|s| s.starts_with(&prefix))
        })
    }

    /// Whether any work of `epoch` under another manifest than `mid` is stored.
    pub fn has_other_manifest(&self, epoch: u64, mid: &ManifestId) -> bool {
        let Ok(rd) = std::fs::read_dir(self.root.join("epochs")) else {
            return false;
        };
        let own = epoch_dir_name(epoch, mid);
        let prefix = format!("{epoch}-");
        rd.flatten().any(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|s| s.starts_with(&prefix) && s != own)
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use kd_agg_net::payee::Payees;

    fn node(epoch: u64, level: u8, index: u32) -> NodeProof {
        NodeProof {
            epoch,
            level,
            index,
            rel: if level == 1 { 2 } else { 4 },
            payees: Payees::none(),
            artifact: vec![7; 100],
        }
    }

    #[test]
    fn nodes_round_trip_and_gc_drops_old_and_stale_work() {
        let dir = tempfile::tempdir().unwrap();
        let s = DiskStore::new(dir.path());
        let (a, b) = ([1u8; 32], [2u8; 32]);
        s.save_node(&a, &node(3, 1, 5)).unwrap();
        s.save_node(&a, &node(3, 2, 2)).unwrap();
        s.save_node(&b, &node(3, 1, 0)).unwrap();
        s.save_node(&a, &node(1, 1, 0)).unwrap();
        assert_eq!(s.load_node(3, &a, 1, 5), Some(node(3, 1, 5)));
        assert_eq!(s.load_node(3, &a, 1, 4), None);
        assert_eq!(s.load_node(3, &b, 1, 5), None);
        assert_eq!(s.stored_positions(3, &a), vec![(1, 5), (2, 2)]);
        assert!(s.has_other_manifest(3, &a));
        // A truncated file is not a proof.
        let p = s.node_path(3, &a, 2, 2);
        let bytes = std::fs::read(&p).unwrap();
        std::fs::write(&p, &bytes[..bytes.len() - 1]).unwrap();
        assert_eq!(s.load_node(3, &a, 2, 2), None);
        s.set_pd(1, &[9; 52]).unwrap();
        s.set_pd(3, &[8; 52]).unwrap();
        assert_eq!(s.gc(2, &[(3, a)]), 2);
        assert_eq!(s.stored_positions(3, &b), vec![]);
        assert_eq!(s.stored_positions(1, &a), vec![]);
        assert_eq!(s.stored_positions(3, &a), vec![(1, 5), (2, 2)]);
        assert!(!s.has_other_manifest(3, &a));
        assert_eq!(s.pd(1), None);
        assert_eq!(s.pd(3), Some([8; 52]));
    }
}
