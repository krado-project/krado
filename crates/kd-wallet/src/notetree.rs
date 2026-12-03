//! Note-tree tracking in exact consensus commitment order (05 §5.3).
//!
//! The wallet keeps
//! * the frontier at its tip (`Chain/"frontier"`, journaled) — every processed block's root is
//!   checked against the header's `note_root`;
//! * a **base**: the frontier and the authentication paths ([`NotePath`]) of own notes after
//!   block `base_next − 1`, which is at least [`REORG_DEPTH`] blocks deep;
//! * the commitment log of every block above the base (`CmLog`).
//!
//! The path of a note at an anchor height `a ≥ base_next − 1` is the base path advanced by the
//! logged commitments up to `a`. Reorgs above the base only drop log entries.

use std::collections::BTreeMap;

use kd_consensus::crypto::PoseidonCrypto;
use kd_core::tree::{DEPTH, Frontier, NotePath, empty_roots};
use kd_core::types::{Digest, WideDigest};

use crate::REORG_DEPTH;
use crate::db::{Get, T, WTx};
use crate::error::{Result, WalletError};
use crate::records::{NoteRec, decode_u64, decode_wide_list};
use crate::wallet::block_rec;

pub(crate) fn empty() -> [WideDigest; DEPTH + 1] {
    empty_roots(&PoseidonCrypto)
}

/// First height not yet folded into the base.
pub(crate) fn base_next(r: &impl Get) -> Result<u64> {
    r.get(T::Base, b"next")?
        .map_or(Ok(0), |b| decode_u64(&b).map_err(Into::into))
}

fn frontier_at(r: &impl Get, t: T, key: &[u8]) -> Result<Frontier> {
    match r.get(t, key)? {
        Some(b) => Frontier::decode(&b).map_err(|_| WalletError::Corrupt("frontier")),
        None => Ok(Frontier::default()),
    }
}

/// The frontier at the wallet tip.
pub(crate) fn tip_frontier(r: &impl Get) -> Result<Frontier> {
    frontier_at(r, T::Chain, b"frontier")
}

fn log_at(r: &impl Get, h: u64) -> Result<Vec<WideDigest>> {
    let b = r
        .get(T::CmLog, &h.to_be_bytes())?
        .ok_or(WalletError::Corrupt("commitment log missing"))?;
    Ok(decode_wide_list(&b)?)
}

fn own_positions(r: &impl Get, from: u64, to: u64) -> Result<BTreeMap<u64, Digest>> {
    let mut out = BTreeMap::new();
    for (k, v) in r.range(T::PosIndex, &from.to_be_bytes(), Some(&to.to_be_bytes()))? {
        let pos = u64::from_be_bytes(k.try_into().map_err(|_| WalletError::Corrupt("pos"))?);
        out.insert(
            pos,
            v.try_into().map_err(|_| WalletError::Corrupt("pos rho"))?,
        );
    }
    Ok(out)
}

/// Fold every block deeper than [`REORG_DEPTH`] below `tip` into the base. With `track`, the
/// authentication paths of own notes are maintained (spending wallets).
pub(crate) fn advance_base(w: &mut WTx, tip: u64, track: bool) -> Result<()> {
    let next = base_next(w)?;
    let Some(target) = tip.checked_add(1).and_then(|x| x.checked_sub(REORG_DEPTH)) else {
        return Ok(());
    };
    if target <= next {
        return Ok(());
    }
    let c = PoseidonCrypto;
    let mut frontier = frontier_at(w, T::Base, b"frontier")?;
    let mut paths: BTreeMap<Digest, NotePath> = BTreeMap::new();
    if track {
        for (k, v) in w.all(T::Paths)? {
            let rho: Digest = k.try_into().map_err(|_| WalletError::Corrupt("path key"))?;
            paths.insert(
                rho,
                NotePath::decode(&v).map_err(|_| WalletError::Corrupt("path"))?,
            );
        }
    }
    for h in next..target {
        let log = log_at(w, h)?;
        let start = frontier.size();
        let own = if track {
            own_positions(w, start, start + log.len() as u64)?
        } else {
            BTreeMap::new()
        };
        for cm in log {
            let pos = frontier.size();
            for p in paths.values_mut() {
                p.append(&c, cm);
            }
            if let Some(rho) = own.get(&pos) {
                paths.insert(*rho, NotePath::new(&frontier, cm));
            }
            frontier
                .append(&c, cm)
                .map_err(|_| WalletError::InconsistentChain("note tree full"))?;
        }
        w.del_raw(T::CmLog, &h.to_be_bytes())?;
        if let Some(x) = h.checked_sub(kd_consensus::params::COINBASE_MATURITY) {
            w.del_raw(T::Cb, &x.to_be_bytes())?;
        }
        w.prune_journal(h)?;
    }
    for (rho, p) in paths {
        let spent_deep = match w.get(T::Notes, &rho)? {
            Some(b) => NoteRec::decode(&b)?
                .spent
                .is_some_and(|(sh, _)| sh < target),
            None => true,
        };
        if spent_deep {
            w.del_raw(T::Paths, &rho)?;
        } else {
            w.put_raw(T::Paths, &rho, &p.encode())?;
        }
    }
    w.put_raw(T::Base, b"frontier", &frontier.encode())?;
    w.put_raw(T::Base, b"next", &target.to_le_bytes())?;
    Ok(())
}

/// Authentication paths of the notes `(rho, position)` at anchor height `a`; each is checked
/// against the stored `note_root` of `a`.
pub(crate) fn paths_at(
    r: &impl Get,
    wanted: &[(Digest, u64)],
    a: u64,
) -> Result<Vec<Vec<WideDigest>>> {
    let c = PoseidonCrypto;
    let e = empty();
    let next = base_next(r)?;
    if a.saturating_add(1) < next {
        return Err(WalletError::Invalid(
            "anchor below the wallet's note-tree base".into(),
        ));
    }
    let mut frontier = frontier_at(r, T::Base, b"frontier")?;
    let mut tracked: Vec<Option<NotePath>> = Vec::with_capacity(wanted.len());
    for (rho, pos) in wanted {
        if *pos < frontier.size() {
            let b = r
                .get(T::Paths, rho)?
                .ok_or(WalletError::Corrupt("base path missing"))?;
            tracked.push(Some(
                NotePath::decode(&b).map_err(|_| WalletError::Corrupt("path"))?,
            ));
        } else {
            tracked.push(None);
        }
    }
    for h in next..=a {
        for cm in log_at(r, h)? {
            let pos = frontier.size();
            for t in tracked.iter_mut().flatten() {
                t.append(&c, cm);
            }
            for (i, (_, p)) in wanted.iter().enumerate() {
                if *p == pos && tracked[i].is_none() {
                    tracked[i] = Some(NotePath::new(&frontier, cm));
                }
            }
            frontier
                .append(&c, cm)
                .map_err(|_| WalletError::InconsistentChain("note tree full"))?;
        }
    }
    let root = block_rec(r, a)?
        .ok_or(WalletError::Corrupt("anchor block missing"))?
        .note_root;
    if frontier.root(&c, &e) != root {
        return Err(WalletError::Corrupt("note tree at the anchor"));
    }
    let mut out = Vec::with_capacity(wanted.len());
    for t in tracked {
        let t = t.ok_or(WalletError::Invalid(
            "note not in the tree at the anchor".into(),
        ))?;
        if t.root(&c, &e) != root {
            return Err(WalletError::Corrupt("note path"));
        }
        out.push(t.path(&c, &e));
    }
    Ok(out)
}
