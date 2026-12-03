//! Deep scan (07 §7.1, D190): a recovery path, not consensus.
//!
//! The normal scan indexes the tags of a channel's look-ahead window only (`n` below the
//! highest counter seen plus `W`, `W_self` for the self channel), so a payment on a counter far ahead — chosen by a
//! compromised payer's PC, which a signer cannot rule out for a deposit address — is invisible
//! to it. Wallets never build a payment (nor an authorized account's change) on a counter
//! `n ≥ 2^20` and signers refuse one ([`crate::MAX_CHANNEL_COUNTER`], 07 §7.3, §7.14), so a
//! scan of every counter below the bound finds every output a signer approved.
//!
//! [`Wallet::deep_scan`] computes the tags of all `2^20` counters of the chosen channels —
//! a deposit address, the account's self (change) channel, or every contact channel received
//! on a subaddress — and searches every block the wallet has scanned (fetched again from the
//! node, checked against the stored block ids and the header roots) for outputs on them whose
//! commitment verifies. Each one the wallet has not credited is recorded in the local table
//! `T::DeepScan` and its tag is indexed; the wallet then rescans from the block before the
//! first one, which credits the notes exactly as the normal scan would (positions, spends,
//! reorg journal). The recorded counters are indexed again after every rewind and full rescan;
//! a restore from seed forgets them (run the deep scan again).
//!
//! Cost: `2^20` tag derivations per channel (spread over all cores; a few seconds), a table of
//! 16 MiB per channel (at most [`GROUP`] channels per pass over the chain), and one pass over
//! the wallet's chain per group, as many blocks as a full rescan downloads.

use std::collections::BTreeMap;

use kd_core::channel::{self, open_channel_output};
use kd_core::crypto::{digest_bytes, digest_fe, wide_fe};
use kd_core::note::output_rho;

use crate::MAX_CHANNEL_COUNTER;
use crate::db::{Get, T, WTx};
use crate::error::{Result, WalletError};
use crate::records::{ChanKind, ChannelRec};
use crate::scan::{SyncReport, batch_len};
use crate::wallet::{Wallet, add_tag, block_rec, chain_tip, chan_id};

/// What a deep scan searches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeepScanTarget {
    /// Deposit address `j` (it must have been issued or be watched).
    Deposit(u32),
    /// The account's self (change) channel (needs the full viewing key).
    SelfChannel,
    /// Every contact channel received on subaddress `i`.
    Subaddress(u32),
}

/// An output a deep scan found beyond the tag index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeepHit {
    /// Height of its block.
    pub height: u64,
    /// Its transaction.
    pub txid: [u8; 32],
    /// Its output index.
    pub index: u8,
    /// Its channel counter.
    pub n: u32,
    /// Its value.
    pub value: u64,
}

/// The result of [`Wallet::deep_scan`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeepScanReport {
    /// Channels searched.
    pub channels: usize,
    /// Blocks searched per channel.
    pub blocks: u64,
    /// Outputs found that the tag index did not cover, in chain order (credited by the rescan
    /// unless their `rho` was already seen, 07 §7.6).
    pub found: Vec<DeepHit>,
    /// The rescan that credited them (`None` if nothing was found).
    pub sync: Option<SyncReport>,
}

/// Channels searched in one pass over the chain: each needs a table of `2^20` tags (16 MiB).
pub const GROUP: usize = 4;

/// One entry of the tag table: `(tag, n, channel index in the group)`.
type TagEntry = ([u8; 8], u32, u8);

/// Outputs found with the id of their channel.
type Hits = Vec<([u8; 32], DeepHit)>;

/// Gates a contact's lookups until the scanner passes its exact opening output.
#[derive(Clone, Copy)]
struct OpeningGate(Option<([u8; 32], u8)>);

impl OpeningGate {
    fn observe(&mut self, outpoint: ([u8; 32], u8)) {
        if self.0 == Some(outpoint) {
            self.0 = None;
        }
    }

    fn allows_lookup(&self) -> bool {
        self.0.is_none()
    }
}

impl Wallet {
    /// Deep scan of `target` (07 §7.1, D190; module docs): sync, search every block the
    /// wallet has scanned for outputs on any counter below `2^20` of the target's channels,
    /// and credit those the normal scan missed by a rescan from the block before the first.
    /// A recovery path; it changes nothing on chain.
    pub fn deep_scan(&mut self, target: DeepScanTarget) -> Result<DeepScanReport> {
        self.sync()?;
        let channels = self.deep_scan_channels(target)?;
        let mut report = DeepScanReport {
            channels: channels.len(),
            ..DeepScanReport::default()
        };
        let Some((tip, tip_id)) = chain_tip(&self.db.read()?)? else {
            return Ok(report);
        };
        let mut found: Hits = Vec::new();
        for group in channels.chunks(GROUP) {
            let table = tag_table(group)?;
            let (blocks, hits) = self.deep_scan_chain(group, &table, tip)?;
            report.blocks = blocks;
            found.extend(hits);
        }
        found.sort_by_key(|(_, h)| (h.height, h.txid, h.index));
        let Some(first) = found.first().map(|(_, h)| h.height) else {
            return Ok(report);
        };
        // Record the counters (local data: kept across rescans) and index their tags.
        let mut per_channel: BTreeMap<[u8; 32], Vec<u32>> = BTreeMap::new();
        for (cid, h) in &found {
            per_channel.entry(*cid).or_default().push(h.n);
        }
        let sync = self.rescan_verified_tip(first.saturating_sub(1), (tip, tip_id), move |w| {
            for (cid, mut ns) in per_channel {
                if let Some(old) = w.get(T::DeepScan, &cid)? {
                    ns.extend(decode_counters(&old)?);
                }
                ns.sort_unstable();
                ns.dedup();
                w.put_raw(T::DeepScan, &cid, &encode_counters(&ns))?;
            }
            Ok(())
        })?;
        report.found = found.into_iter().map(|(_, h)| h).collect();
        report.sync = Some(sync);
        Ok(report)
    }

    /// The incoming channels of `target` with their ids.
    fn deep_scan_channels(&self, target: DeepScanTarget) -> Result<Vec<([u8; 32], ChannelRec)>> {
        let r = self.db.read()?;
        let one = |key: &kd_core::channel::ChannelKey,
                   what: String|
         -> Result<Vec<([u8; 32], ChannelRec)>> {
            let cid = chan_id(0, key);
            match r.get(T::Channels, &cid)? {
                Some(b) => Ok(vec![(cid, ChannelRec::decode(&b)?)]),
                None => Err(WalletError::Invalid(what)),
            }
        };
        match target {
            DeepScanTarget::Deposit(j) => one(
                &self.keys.deposit(j)?.key(),
                format!("deposit address {j} is not watched by this wallet"),
            ),
            DeepScanTarget::SelfChannel => {
                let fvk = self
                    .keys
                    .material
                    .fvk()
                    .ok_or(WalletError::NoFullViewingKey(
                        "a deep scan of the self channel",
                    ))?;
                one(&fvk.self_secret()?, "no self channel".into())
            }
            DeepScanTarget::Subaddress(i) => {
                let mut out = Vec::new();
                for (k, v) in r.all(T::Channels)? {
                    let ch = ChannelRec::decode(&v)?;
                    if matches!(ch.kind, ChanKind::Contact { sub, .. } if sub == i) {
                        let cid = k
                            .try_into()
                            .map_err(|_| WalletError::Corrupt("channel id"))?;
                        out.push((cid, ch));
                    }
                }
                Ok(out)
            }
        }
    }

    /// One pass over the stored chain up to `tip`: the outputs on `group`'s channels at any
    /// counter of `table` that verify and that the wallet has not credited (no note with their
    /// `rho`, none flagged with their `cm`) — whether or not their tag is indexed now: a tag
    /// indexed only after its block was scanned (a later hit extended the window over it)
    /// was missed all the same. An output on a received contact channel counts only after the
    /// channel's first contact in chain order: a rescan learns the channel there. Returns the
    /// number of blocks searched and the hits with their channel ids.
    fn deep_scan_chain(
        &self,
        group: &[([u8; 32], ChannelRec)],
        table: &[TagEntry],
        tip: u64,
    ) -> Result<(u64, Hits)> {
        let r = self.db.read()?;
        let changed =
            || WalletError::Node("the chain changed during the deep scan: run it again".into());
        let mut hits = Vec::new();
        let mut searched = 0u64;
        // The first contact of each received contact channel, until it is passed.
        let mut first_contact: Vec<OpeningGate> = group
            .iter()
            .map(|(_, ch)| {
                OpeningGate(match ch.kind {
                    ChanKind::Contact {
                        fc_txid, fc_index, ..
                    } => Some((fc_txid, fc_index)),
                    _ => None,
                })
            })
            .collect();
        let mut from = 0u64;
        while from <= tip {
            let blocks = self.node.blocks(from, batch_len(from, tip))?;
            if blocks.is_empty() {
                return Err(changed());
            }
            for b in &blocks {
                if b.height != from {
                    return Err(changed());
                }
                b.check()?;
                if block_rec(&r, b.height)?.map(|x| x.id) != Some(b.id) {
                    return Err(changed());
                }
                from = from.saturating_add(1);
                if !self.detects(b.header.timestamp) {
                    continue;
                }
                searched = searched.saturating_add(1);
                for tx in &b.body.txs {
                    let Some(nf0) = tx.nullifiers.first() else {
                        continue;
                    };
                    let nf0 =
                        digest_fe(nf0).map_err(|_| WalletError::InconsistentChain("nullifier"))?;
                    let txid = kd_core::ids::txid(tx);
                    for (j, o) in (0u8..).zip(tx.outputs.iter()) {
                        for fc in &mut first_contact {
                            // The first contact itself is found by the normal scan.
                            fc.observe((txid, j));
                        }
                        let start = table.partition_point(|e| e.0 < o.tag);
                        for &(_, n, idx) in table[start..].iter().take_while(|e| e.0 == o.tag) {
                            let Some((cid, ch)) = group.get(usize::from(idx)) else {
                                continue;
                            };
                            if !first_contact
                                .get(usize::from(idx))
                                .is_some_and(OpeningGate::allows_lookup)
                            {
                                continue;
                            }
                            let rho = output_rho(&nf0, u32::from(j))?;
                            let cm =
                                wide_fe(&o.cm).map_err(|_| WalletError::InconsistentChain("cm"))?;
                            let pd = digest_fe(&ch.pd)?;
                            let Some(note) =
                                open_channel_output(&ch.key, n, &pd, &rho, &o.enc_v, &cm)?
                            else {
                                continue;
                            };
                            let credited = r.get(T::Notes, &digest_bytes(&rho))?.is_some()
                                || r.get(T::Flagged, &o.cm)?.is_some();
                            if !credited {
                                hits.push((
                                    *cid,
                                    DeepHit {
                                        height: b.height,
                                        txid,
                                        index: j,
                                        n,
                                        value: note.v,
                                    },
                                ));
                            }
                        }
                    }
                }
            }
        }
        Ok((searched, hits))
    }
}

/// The tags of every counter below [`MAX_CHANNEL_COUNTER`] of the channels of `group`, sorted
/// by tag; computed on all cores.
fn tag_table(group: &[([u8; 32], ChannelRec)]) -> Result<Vec<TagEntry>> {
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .clamp(1, 64);
    let threads = u32::try_from(threads).unwrap_or(1);
    let chunk = MAX_CHANNEL_COUNTER.div_ceil(threads);
    let parts: Vec<Result<Vec<TagEntry>>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                s.spawn(move || -> Result<Vec<TagEntry>> {
                    let lo = t.saturating_mul(chunk).min(MAX_CHANNEL_COUNTER);
                    let hi = lo.saturating_add(chunk).min(MAX_CHANNEL_COUNTER);
                    let mut v = Vec::with_capacity(group.len() * (hi - lo) as usize);
                    for (idx, (_, ch)) in (0u8..).zip(group) {
                        for n in lo..hi {
                            v.push((channel::tag(&ch.key, n)?, n, idx));
                        }
                    }
                    Ok(v)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or(Err(WalletError::Corrupt("deep scan worker")))
            })
            .collect()
    });
    let mut table = Vec::with_capacity(group.len() * MAX_CHANNEL_COUNTER as usize);
    for p in parts {
        table.extend(p?);
    }
    table.sort_unstable_by_key(|e| e.0);
    Ok(table)
}

/// Index the tags of the counters recorded by deep scans (07 §7.1, D190) for the incoming
/// channels that exist (`only`: one channel). Raw (unjournaled) writes, like the static
/// windows: a rewind keeps them; called again after every rewind, full rescan and new
/// contact channel.
pub(crate) fn apply_deep_counters(w: &mut WTx, only: Option<&[u8; 32]>) -> Result<()> {
    for (k, v) in w.all(T::DeepScan)? {
        let cid: [u8; 32] = k
            .try_into()
            .map_err(|_| WalletError::Corrupt("deep scan record"))?;
        if only.is_some_and(|c| *c != cid) {
            continue;
        }
        let Some(cb) = w.get(T::Channels, &cid)? else {
            continue;
        };
        let ch = ChannelRec::decode(&cb)?;
        for n in decode_counters(&v)? {
            add_tag(w, T::Tags, &channel::tag(&ch.key, n)?, &cid, n, false)?;
        }
    }
    Ok(())
}

/// Counters as consecutive 4-byte little-endian words.
fn encode_counters(ns: &[u32]) -> Vec<u8> {
    ns.iter().flat_map(|n| n.to_le_bytes()).collect()
}

fn decode_counters(b: &[u8]) -> Result<Vec<u32>> {
    if !b.len().is_multiple_of(4) {
        return Err(WalletError::Corrupt("deep scan record"));
    }
    Ok(b.chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn lookup_waits_for_the_exact_contact_opening() {
        let opening = ([1; 32], 1);
        let mut contact = OpeningGate(Some(opening));
        let mut unrelated = OpeningGate(Some(([2; 32], 0)));
        let deposit = OpeningGate(None);
        assert!(!contact.allows_lookup());
        contact.observe(([1; 32], 0));
        contact.observe(([2; 32], 1));
        assert!(!contact.allows_lookup());
        contact.observe(opening);
        unrelated.observe(opening);
        assert!(contact.allows_lookup());
        assert!(!unrelated.allows_lookup());
        assert!(deposit.allows_lookup());
    }

    #[test]
    fn counter_records_round_trip() {
        let ns = [0, 7, MAX_CHANNEL_COUNTER - 1];
        assert_eq!(decode_counters(&encode_counters(&ns)).unwrap(), ns);
        assert!(decode_counters(&[1, 2, 3]).is_err());
    }
}
