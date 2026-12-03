//! The prover's relations: deterministic key generation of `kd-epoch` (minutes under the
//! consensus parameters) once, then a key cache in the work directory
//! (`<work>/keys-<set>-<descriptor hash>/relations.bin`: every verifier key and the sample proofs
//! that shape the in-circuit verifiers), so that a restart does not generate them again.
//!
//! The cache is the aggregator's own file. On load every key and sample is decoded canonically
//! and, for a parameter set with pinned keys, checked against the pins; a cache that fails is
//! regenerated. For a set without pins (tests) a cache written by another build of the circuits
//! is only detected when a relation is built (`KeyMismatch`): delete the cache directory after
//! changing the circuits.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use kd_core::wire::{Reader, Writer};
use kd_epoch::ParamSet;
use kd_epoch::RelationId;
use kd_epoch::prover::{CachedRelation, Prover};

use crate::AggError;

const MAGIC: &[u8; 8] = b"bcaggkc1";
const MAX_KEY: usize = 1 << 20;
const MAX_SAMPLE: usize = 4 << 20;

/// The cache directory of `set` under `work_dir`.
pub fn cache_dir(work_dir: &Path, set: &ParamSet) -> PathBuf {
    let h = kd_crypto::kdf::sha3_256(&set.descriptor());
    work_dir.join(format!("keys-{}-{}", set.name, hex::encode(&h[..8])))
}

fn encode(rels: &[CachedRelation]) -> Vec<u8> {
    let all = RelationId::all();
    let mut w = Writer::new();
    w.bytes(MAGIC);
    w.varint(rels.len() as u64);
    for r in rels {
        let i = all.iter().position(|x| *x == r.id).unwrap_or(usize::MAX);
        w.varint(i as u64);
        w.var_bytes(&r.key);
        match &r.sample {
            Some((bytes, st)) => {
                w.u8(1);
                w.var_bytes(bytes);
                w.varint(st.len() as u64);
                for x in st {
                    w.bytes(&x.to_le_bytes());
                }
            }
            None => w.u8(0),
        }
    }
    w.into_bytes()
}

fn decode(bytes: &[u8]) -> Option<Vec<CachedRelation>> {
    let all = RelationId::all();
    let mut r = Reader::new(bytes);
    if r.array::<8>().ok()? != *MAGIC {
        return None;
    }
    let n = r.varint_max("relations", all.len() as u64).ok()?;
    let mut out = Vec::new();
    for _ in 0..n {
        let i = usize::try_from(r.varint().ok()?).ok()?;
        let id = *all.get(i)?;
        let key = r.var_bytes("key", MAX_KEY).ok()?.to_vec();
        let sample = match r.u8().ok()? {
            0 => None,
            1 => {
                let b = r.var_bytes("sample", MAX_SAMPLE).ok()?.to_vec();
                let len = r.varint_max("statement", 1024).ok()?;
                let mut st = Vec::new();
                for _ in 0..len {
                    st.push(u32::from_le_bytes(r.array::<4>().ok()?));
                }
                Some((b, st))
            }
            _ => return None,
        };
        out.push(CachedRelation { id, key, sample });
    }
    r.finish().ok()?;
    Some(out)
}

/// The prover of `set` keeping `inner_cache` prepared inner relations: from the key cache under
/// `work_dir` if it loads, else by key generation (then cached).
pub fn load_prover(
    set: ParamSet,
    work_dir: &Path,
    inner_cache: usize,
) -> Result<Arc<Prover>, AggError> {
    let dir = cache_dir(work_dir, &set);
    let file = dir.join("relations.bin");
    if let Ok(bytes) = std::fs::read(&file) {
        match decode(&bytes).map(|c| Prover::from_cache(set, &c)) {
            Some(Ok(p)) => {
                tracing::info!("loaded {} relations from {}", set.name, file.display());
                return Ok(Arc::new(p.with_inner_cache(inner_cache)));
            }
            Some(Err(e)) => tracing::warn!("key cache {}: {e}; regenerating", file.display()),
            None => tracing::warn!("key cache {} is malformed; regenerating", file.display()),
        }
    }
    let t = Instant::now();
    tracing::info!(
        "generating the {} relations (deterministic key generation)",
        set.name
    );
    let p = Prover::new(set, &mut |g| tracing::debug!("keygen {}", g.id.name()))?;
    tracing::info!("key generation took {:.0} s", t.elapsed().as_secs_f64());
    save(&p, &dir)?;
    Ok(Arc::new(p.with_inner_cache(inner_cache)))
}

/// Writes the key cache of `p` into `dir`.
pub fn save(p: &Prover, dir: &Path) -> Result<(), AggError> {
    std::fs::create_dir_all(dir)?;
    let file = dir.join("relations.bin");
    let tmp = file.with_extension("tmp");
    std::fs::write(&tmp, encode(&p.cached_relations()))?;
    std::fs::rename(&tmp, &file)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn cache_encoding_round_trips_and_rejects_garbage() {
        let rels = vec![
            CachedRelation {
                id: RelationId::Inner(5),
                key: vec![1, 2, 3],
                sample: Some((vec![9; 10], vec![0, 7, 0x7f00_0000])),
            },
            CachedRelation {
                id: RelationId::Chain,
                key: vec![4],
                sample: None,
            },
        ];
        let b = encode(&rels);
        assert_eq!(decode(&b), Some(rels));
        assert_eq!(decode(&b[..b.len() - 1]), None);
        let mut extra = b.clone();
        extra.push(0);
        assert_eq!(decode(&extra), None);
        assert_eq!(decode(b"garbage!"), None);
    }
}
