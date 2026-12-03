//! Block scanning and sync (07 §7.1, §7.4; reorgs).
//!
//! Per block, in consensus order:
//! 1. matured coinbase commitments of block `h − 60` get their leaf positions (05 §5.3);
//! 2. coinbase outputs of `h`: `pd` match against the watched subaddresses;
//! 3. per transaction: own spends by nullifier, then for each output: tag lookup with `cm`
//!    verification for **every** matching `(channel, n)`, first-contact trial decapsulation over
//!    all watched subaddress keys (requires `tag_0` and `cm`), and own outgoing outputs (to
//!    learn the highest confirmed counter of outgoing channels);
//! 4. if the node serves `σ_h` (which must hash to the header's `state_root`), the note-tree
//!    root and size after the block must equal its `note_root` and `note_count` (07 §7.1).
//!
//! Every body is checked against the header's SHA3 roots before it is used (07 §7.1, D73;
//! [`ChainBlock::check`]).
//!
//! Scanning stops at the first block the node reports as not verified (synced without
//! witnesses and not yet covered by an epoch proof, 05 §5.10): nothing from it is credited
//! until the node has verified it.
//!
//! Before any of this, the header is checked (module `headers`, 07 §7.1): the block at height 0
//! must be the configured genesis ([`crate::WalletConfig::genesis_id`]); every later header must
//! link to the stored tip, meet the timestamp rules (median time past, `< 2^40`, FTL against
//! the local clock), carry a RandomX proof of work for the ASERT target computed from its
//! parent (PoW hashing can be disabled by configuration) and pass header rules 2–5 of 05 §5.4.
//!
//! All chain-derived writes are journaled under the block height. Reorgs stage the rewind and
//! a checked heavier replacement in one write transaction (D215). A header-only precheck
//! keeps weaker branches from starting that work; it cannot publish a rewind.

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::COINBASE_MATURITY;
use kd_core::channel::{self, open_channel_output, scan_first_contact_expanded};
use kd_core::crypto::{digest_bytes, digest_fe, wide_bytes, wide_fe};
use kd_core::note::{coinbase_note, output_rho};
use kd_core::types::{Digest, Tx};
use kd_crypto::kem::XWingCiphertext;
use ruint::aliases::U256;

use crate::db::{CHAIN_TABLES, Get, T, WTx};
use crate::deepscan::apply_deep_counters;
use crate::error::{Result, WalletError};
use crate::headers::{Branch, HeaderState, Stored};
use crate::keystore::KeyMaterial;
use crate::node::ChainBlock;
use crate::notetree::{advance_base, base_next, empty, tip_frontier};
use crate::pow::PowHasher;
use crate::records::{
    BlockRec, CbRec, ChanKind, ChannelRec, Dest, HeaderFacts, NoteRec, OutChannelRec, OutKind,
    Source, decode_tag_list, decode_u32, encode_u32, encode_wide_list,
};
use crate::wallet::{Wallet, add_tag, block_rec, chain_tip, chan_id, window_of};
use crate::{CHANNEL_WINDOW, SYNC_BATCH};

/// Result of a sync.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Blocks processed.
    pub blocks: u64,
    /// Blocks rolled back by reorgs.
    pub rolled_back: u64,
    /// Whether a full rescan was needed.
    pub rescanned: bool,
    /// Height after the sync.
    pub height: u64,
    /// Height of the first block the node has not checked yet and serves without `σ_h`
    /// (at or below its snapshot base, before its `HISTORY` replay, 05 §5.10), if the sync
    /// stopped there: the wallet scans it once the node has checked it or serves `σ_h`.
    pub unverified_at: Option<u64>,
}

/// Evidence that a scan reached its exact captured tip, not merely a verified prefix.
/// It is local to this operation; it cannot authorize a different stored branch.
pub(crate) struct VerifiedScan((u64, [u8; 32]));

impl VerifiedScan {
    pub(crate) fn matches(&self, rows: &impl Get) -> Result<bool> {
        Ok(chain_tip(rows)? == Some(self.0))
    }
}

enum Step {
    Done,
    Fork,
}

/// A staged scan may publish at a strictly heavier tip, or at the exact old tip when
/// reprocessing an existing branch. Only the former permits changing branches.
#[derive(Clone, Copy)]
enum ScanGoal {
    MoreWork { through: u64, old_work: U256 },
    SameTip(u64, [u8; 32]),
}

/// Seconds of slack before the birthday month in which blocks are still scanned.
const BIRTHDAY_SLACK: u64 = 86_400;

/// Number of blocks `from ..= to` to request in one batch (`from ≤ to`; no overflow on node
/// data such as `to = u64::MAX`).
pub(crate) fn batch_len(from: u64, to: u64) -> u64 {
    to.saturating_sub(from).saturating_add(1).min(SYNC_BATCH)
}

impl Wallet {
    /// Synchronise with the node: rewind reorganised blocks, then scan up to the node's tip.
    pub fn sync(&mut self) -> Result<SyncReport> {
        self.sync_with_completion().map(|(report, _)| report)
    }

    pub(crate) fn sync_with_completion(&mut self) -> Result<(SyncReport, Option<VerifiedScan>)> {
        self.sync_observing(&mut None)
    }

    /// Records the tip driving the last scan attempt, including one that returned an error.
    /// A failed tip request clears previous observations rather than reusing them.
    pub(crate) fn sync_observing(
        &mut self,
        observed: &mut Option<(u64, [u8; 32])>,
    ) -> Result<(SyncReport, Option<VerifiedScan>)> {
        let mut report = SyncReport::default();
        for _ in 0..64 {
            *observed = None;
            let target = self.node.tip()?;
            *observed = Some(target);
            if self.check_fork(target.0, &mut report)? {
                continue;
            }
            match self.scan_to(target.0, &mut report)? {
                Step::Done => {
                    let scanned = chain_tip(&self.db.read()?)?;
                    report.height = scanned.map_or(0, |(height, _)| height);
                    let complete = (report.unverified_at.is_none() && scanned == Some(target))
                        .then_some(VerifiedScan(target));
                    return Ok((report, complete));
                }
                Step::Fork => continue,
            }
        }
        Err(WalletError::Node(
            "chain keeps reorganising; sync aborted".into(),
        ))
    }

    /// Compare the stored tip with the node's chain; rewind if needed. Returns `true` if a
    /// rewind happened.
    fn check_fork(&mut self, node_tip: u64, report: &mut SyncReport) -> Result<bool> {
        let r = self.db.read()?;
        let Some((our_h, our_id)) = chain_tip(&r)? else {
            return Ok(false);
        };
        if our_h <= node_tip {
            drop(r);
            let b = self.node.blocks(our_h, 1)?;
            if b.first().is_some_and(|b| b.id == our_id) {
                return Ok(false);
            }
        } else {
            // A lagging node (behind our tip): if its tip block is on our chain, it simply has
            // not caught up yet; wait instead of rewinding (or rescanning) to its height.
            let ours = block_rec(&r, node_tip)?;
            drop(r);
            let theirs = self.node.blocks(node_tip, 1)?;
            if let (Some(o), Some(t)) = (ours, theirs.first())
                && o.id == t.id
            {
                return Ok(false);
            }
        }
        self.reorg(our_h.min(node_tip), node_tip, report)?;
        Ok(true)
    }

    /// Replace the old wallet view only once the applied replacement is heavier (D215).
    fn reorg(&mut self, from: u64, node_tip: u64, report: &mut SyncReport) -> Result<()> {
        let fork = self.find_fork(from)?.ok_or(WalletError::InconsistentChain(
            "the node's chain does not contain the wallet's genesis block",
        ))?;
        self.check_branch(fork, node_tip)?;
        let (headers, staged) = self.with_watch_rollback(|w| w.stage_reorg(fork, node_tip))?;
        self.headers = Some(headers);
        report.blocks = report.blocks.saturating_add(staged.blocks);
        report.rolled_back = report.rolled_back.saturating_add(staged.rolled_back);
        report.rescanned |= staged.rescanned;
        Ok(())
    }

    /// Revert deterministic lookahead extensions if the staged scan did not publish.
    fn with_watch_rollback<T>(&mut self, scan: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let old_subs = self.keys.subs.len();
        let old_deposits = self.keys.deposits_watched;
        let old_mining = self.keys.mining_watched;
        let result = scan(self);
        if result.is_err() {
            self.keys.subs.truncate(old_subs);
            self.keys
                .sub_map
                .retain(|_, index| (*index as usize) < old_subs);
            self.keys.deposits_watched = old_deposits;
            self.keys.mining_watched = old_mining;
            self.keys.mining_map.retain(|_, index| *index < old_mining);
        }
        result
    }

    fn stage_reorg(&mut self, fork: u64, node_tip: u64) -> Result<(HeaderState, SyncReport)> {
        let batch = self.db.write()?;
        let (old_height, _) = chain_tip(&batch)?.ok_or(WalletError::Corrupt("tip"))?;
        let old_work = block_rec(&batch, old_height)?
            .ok_or(WalletError::Corrupt("old tip record"))?
            .hdr
            .work;
        self.stage_branch(
            batch,
            fork,
            old_height,
            ScanGoal::MoreWork {
                through: node_tip,
                old_work,
            },
        )
    }

    /// Add deep-scan counters and reprocess the retained branch in one write transaction.
    pub(crate) fn rescan_verified_tip(
        &mut self,
        fork: u64,
        tip: (u64, [u8; 32]),
        record: impl FnOnce(&mut WTx) -> Result<()>,
    ) -> Result<SyncReport> {
        let (headers, report) = self.with_watch_rollback(|wallet| {
            let mut batch = wallet.db.write()?;
            if chain_tip(&batch)? != Some(tip) {
                return Err(WalletError::InconsistentChain(
                    "retained tip changed during deep scan",
                ));
            }
            record(&mut batch)?;
            wallet.stage_branch(batch, fork, tip.0, ScanGoal::SameTip(tip.0, tip.1))
        })?;
        self.headers = Some(headers);
        Ok(report)
    }

    fn stage_branch(
        &mut self,
        mut batch: WTx,
        fork: u64,
        old_height: u64,
        goal: ScanGoal,
    ) -> Result<(HeaderState, SyncReport)> {
        let through = match goal {
            ScanGoal::MoreWork { through, .. } | ScanGoal::SameTip(through, _) => through,
        };
        let fork_id = block_rec(&batch, fork)?
            .ok_or(WalletError::Corrupt("fork record"))?
            .id;
        let (rolled_back, rescanned) = self.stage_rewind(&mut batch, fork, old_height)?;
        let mut hstate = if rescanned {
            None
        } else {
            Some(HeaderState::load(&self.cfg.params, &batch, fork)?)
        };
        let mut processed = 0u64;
        loop {
            let next = hstate.as_ref().map_or(0, |s| s.height().saturating_add(1));
            if next > through {
                break;
            }
            let blocks = self.node.blocks(next, batch_len(next, through))?;
            if blocks.is_empty() {
                break;
            }
            for b in &blocks {
                b.check()?;
                if b.height > through
                    || (b.height == fork && b.id != fork_id)
                    || matches!(goal, ScanGoal::SameTip(h, id) if b.height == h && b.id != id)
                {
                    return Err(WalletError::InconsistentChain("replacement branch changed"));
                }
                if !b.verified && b.sigma.is_none() {
                    return Err(WalletError::IncompleteBranch("awaiting verified state"));
                }
                let checked = self
                    .check_header(&batch, b, hstate.as_ref())?
                    .ok_or(WalletError::InconsistentChain("replacement branch changed"))?;
                let publish = match goal {
                    ScanGoal::MoreWork { old_work, .. } => checked.0.work > old_work,
                    ScanGoal::SameTip(height, id) => (b.height, b.id) == (height, id),
                };
                self.process_block(&mut batch, b, &mut hstate, checked)?;
                processed += 1;
                if publish {
                    let headers = hstate.ok_or(WalletError::Corrupt("replacement header state"))?;
                    batch.commit()?;
                    return Ok((
                        headers,
                        SyncReport {
                            blocks: processed,
                            rolled_back,
                            rescanned,
                            height: b.height,
                            ..SyncReport::default()
                        },
                    ));
                }
            }
        }
        Err(match goal {
            ScanGoal::MoreWork { .. } => WalletError::IncompleteBranch("heavier data unavailable"),
            ScanGoal::SameTip(..) => WalletError::Node(
                "deep scan could not replay the exact retained tip; previous wallet state kept"
                    .into(),
            ),
        })
    }

    /// Highest stored block at or below `from` that is on the node's main chain.
    fn find_fork(&self, from: u64) -> Result<Option<u64>> {
        let mut top = from;
        loop {
            let lo = top.saturating_sub(SYNC_BATCH - 1);
            let blocks = self.node.blocks(lo, batch_len(lo, top))?;
            let r = self.db.read()?;
            for b in blocks.iter().rev() {
                if b.height <= top && block_rec(&r, b.height)?.is_some_and(|rec| rec.id == b.id) {
                    return Ok(Some(b.height));
                }
            }
            if lo == 0 {
                return if blocks.iter().any(|b| b.height == 0) {
                    Ok(None)
                } else {
                    Err(WalletError::IncompleteBranch("genesis data unavailable"))
                };
            }
            top = lo - 1;
        }
    }

    /// Check the node's branch above the stored block `fork` (header checks as for any block,
    /// 07 §7.1) until its cumulative work exceeds the stored tip's (05 §5.5); an error if the
    /// node's branch up to `node_tip` never does.
    fn check_branch(&self, fork: u64, node_tip: u64) -> Result<()> {
        let r = self.db.read()?;
        let (our_h, _) = chain_tip(&r)?.ok_or(WalletError::Corrupt("tip"))?;
        let ours = block_rec(&r, our_h)?
            .ok_or(WalletError::Corrupt("block record"))?
            .hdr
            .work;
        let mut st = HeaderState::load(&self.cfg.params, &r, fork)?;
        let now = (self.clock)();
        let pow = self.pow.as_ref().map(|p| p.as_ref() as &dyn PowHasher);
        let mut branch: Vec<[u8; 32]> = Vec::new();
        while st.height() < node_tip {
            let next = st.height() + 1;
            let blocks = self.node.blocks(next, batch_len(next, node_tip))?;
            if blocks.is_empty() {
                return Err(WalletError::IncompleteBranch("more headers needed"));
            }
            for b in &blocks {
                b.check()?;
                let lookup = Branch {
                    db: &r,
                    fork,
                    branch: &branch,
                };
                let facts = st.check(&self.cfg.params, &b.header, now, pow, &lookup)?;
                if facts.work > ours {
                    return Ok(());
                }
                st.advance(b.id, b.header.timestamp, &facts);
                branch.push(b.id);
            }
        }
        Err(WalletError::InconsistentChain(
            "the node's branch does not have more work than the wallet's chain",
        ))
    }

    fn stage_rewind(&mut self, w: &mut WTx, fork: u64, tip: u64) -> Result<(u64, bool)> {
        if fork.saturating_add(1) >= base_next(w)? {
            w.rollback_to(fork)?;
            for h in fork.saturating_add(1)..=tip {
                w.del_raw(T::CmLog, &h.to_be_bytes())?;
            }
            apply_deep_counters(w, None)?;
            Ok((tip.saturating_sub(fork), false))
        } else {
            self.clear_chain_in(w)?;
            Ok((tip, true))
        }
    }

    fn clear_chain_in(&mut self, w: &mut WTx) -> Result<()> {
        for t in CHAIN_TABLES {
            w.clear(t)?;
        }
        self.ensure_static_channels(w)?;
        apply_deep_counters(w, None)
    }

    /// Drop all chain-derived state (local data — keys, reservations, contact list, sent
    /// transactions — is kept) and start again from genesis.
    pub fn full_rescan_reset(&mut self) -> Result<()> {
        let mut w = self.db.write()?;
        self.clear_chain_in(&mut w)?;
        w.commit()?;
        self.headers = None;
        Ok(())
    }

    /// The header-chain state at the stored tip (`None`: nothing stored yet), from the cache
    /// if it belongs to the stored tip.
    fn take_header_state(&mut self) -> Result<Option<HeaderState>> {
        let cached = self.headers.take();
        let r = self.db.read()?;
        let Some((h, id)) = chain_tip(&r)? else {
            return Ok(None);
        };
        match cached {
            Some(s) if s.height() == h && *s.id() == id => Ok(Some(s)),
            _ => Ok(Some(HeaderState::load(&self.cfg.params, &r, h)?)),
        }
    }

    fn scan_to(&mut self, node_tip: u64, report: &mut SyncReport) -> Result<Step> {
        report.unverified_at = None;
        // Taken out of the cache: an error below drops it (it may be ahead of the database).
        let mut hs = self.take_header_state()?;
        loop {
            let next = hs.as_ref().map_or(0, |s| s.height().saturating_add(1));
            if next > node_tip {
                self.headers = hs;
                return Ok(Step::Done);
            }
            let blocks = self.node.blocks(next, batch_len(next, node_tip))?;
            if blocks.is_empty() {
                self.headers = hs;
                return Ok(Step::Done);
            }
            let (forked, refused, processed) = self.with_watch_rollback(|wallet| {
                let mut w = wallet.db.write()?;
                let mut forked = false;
                let mut processed = 0;
                // A block refused before writing any of it: keep the blocks before it.
                let mut refused = None;
                for b in &blocks {
                    if let Err(e) = b.check() {
                        refused = Some(e);
                        break;
                    }
                    if !b.verified && b.sigma.is_none() {
                        // A block the node has not checked byte for byte can be scanned only
                        // against the proven state (07 §7.1, 06 §6.6). Without σ_h do not credit it.
                        report.unverified_at = Some(b.height);
                        break;
                    }
                    let checked = match wallet.check_header(&w, b, hs.as_ref()) {
                        Ok(Some(c)) => c,
                        Ok(None) => {
                            forked = true;
                            break;
                        }
                        Err(e) => {
                            refused = Some(e);
                            break;
                        }
                    };
                    wallet.process_block(&mut w, b, &mut hs, checked)?;
                    processed += 1;
                }
                w.commit()?;
                Ok((forked, refused, processed))
            })?;
            report.blocks = report.blocks.saturating_add(processed);
            self.headers = hs.take();
            if let Some(e) = refused {
                return Err(e);
            }
            if report.unverified_at.is_some() && !forked {
                return Ok(Step::Done);
            }
            if forked {
                let r = self.db.read()?;
                let h = chain_tip(&r)?.map_or(0, |(h, _)| h);
                drop(r);
                self.reorg(h, node_tip, report)?;
                return Ok(Step::Fork);
            }
            hs = self.headers.take();
        }
    }

    /// The header checks of block `b` on top of the stored tip, whose header-chain state is
    /// `hs` (`None`: nothing stored, `b` must be the pinned genesis). `Ok(None)` if `b` does
    /// not extend the tip (a reorg); otherwise its facts and, for genesis, the initial state.
    fn check_header(
        &self,
        w: &WTx,
        b: &ChainBlock,
        hs: Option<&HeaderState>,
    ) -> Result<Option<(HeaderFacts, Option<HeaderState>)>> {
        let h = b.height;
        match hs {
            Some(s) => {
                if s.height().checked_add(1) != Some(h) || *s.id() != b.header.prev_id {
                    return Ok(None);
                }
                let pow = self.pow.as_ref().map(|p| p.as_ref() as &dyn PowHasher);
                let facts =
                    s.check(&self.cfg.params, &b.header, (self.clock)(), pow, &Stored(w))?;
                Ok(Some((facts, None)))
            }
            None => {
                if h != 0 {
                    return Err(WalletError::Corrupt("first processed block is not genesis"));
                }
                // The genesis block is pinned (05 §5.11): exempt from PoW and the header
                // rules, so nothing else of it is checked.
                if b.id != self.genesis_id {
                    return Err(WalletError::InconsistentChain(
                        "genesis block is not the configured network's",
                    ));
                }
                let (s, facts) = HeaderState::genesis(&self.cfg.params, &b.header, b.id)?;
                Ok(Some((facts, Some(s))))
            }
        }
    }

    /// Process block `b`, whose header passed [`Self::check_header`] with `checked`, on top of
    /// the stored tip; `hs` is advanced.
    fn process_block(
        &mut self,
        w: &mut WTx,
        b: &ChainBlock,
        hs: &mut Option<HeaderState>,
        checked: (HeaderFacts, Option<HeaderState>),
    ) -> Result<()> {
        let h = b.height;
        let (facts, genesis) = checked;
        let detect = self.detects(b.header.timestamp);
        let c = PoseidonCrypto;
        w.set_journal(Some(h));
        let mut frontier = tip_frontier(w)?;
        let start = frontier.size();
        let mut log = Vec::new();

        // 1. Matured coinbase of h − 60.
        if let Some(x) = h.checked_sub(COINBASE_MATURITY)
            && let Some(cb) = w.get(T::Cb, &x.to_be_bytes())?
        {
            let cb = CbRec::decode(&cb)?;
            for (k, rho) in &cb.own {
                let pos = start + u64::from(*k);
                if let Some(nb) = w.get(T::Notes, rho)? {
                    let mut n = NoteRec::decode(&nb)?;
                    n.position = Some(pos);
                    w.put(T::Notes, rho, &n.encode())?;
                    w.put(T::PosIndex, &pos.to_be_bytes(), rho)?;
                }
            }
            log.extend(cb.cms);
        }

        // 2. Coinbase of h.
        let cbo = &b.body.coinbase.outputs;
        if !cbo.is_empty() {
            let mut cms = Vec::with_capacity(cbo.len());
            let mut own = Vec::new();
            for (k, o) in cbo.iter().enumerate() {
                let k = u32::try_from(k).map_err(|_| WalletError::InconsistentChain("coinbase"))?;
                let pd = digest_fe(&o.pd).map_err(|_| WalletError::InconsistentChain("pd"))?;
                let note = coinbase_note(&pd, o.value, h, k)?;
                cms.push(wide_bytes(&note.commitment()?));
                let dest = match (
                    self.keys.sub_map.get(&o.pd),
                    self.keys.mining_map.get(&o.pd),
                ) {
                    (Some(&i), _) => Some(Dest::Sub(i)),
                    (None, Some(&j)) => Some(Dest::Mining(j)),
                    (None, None) => None,
                };
                if detect && let Some(dest) = dest {
                    let rho = digest_bytes(&note.rho);
                    let rec = NoteRec {
                        value: o.value,
                        pd: o.pd,
                        rho,
                        rcm: digest_bytes(&note.rcm),
                        cm: wide_bytes(&note.commitment()?),
                        dest,
                        source: Source::Coinbase {
                            height: h,
                            index: k,
                        },
                        height: h,
                        position: None,
                        nf: self.nullifier(&note.rho)?,
                        spent: None,
                    };
                    if self.credit(w, rec)? {
                        own.push((k, rho));
                    }
                    self.mark_used(w, dest)?;
                }
            }
            w.put(T::Cb, &h.to_be_bytes(), &CbRec { cms, own }.encode())?;
        }

        // 3. Transactions.
        for tx in &b.body.txs {
            let txid = kd_core::ids::txid(tx);
            let mut relevant = false;
            for nf in &tx.nullifiers {
                if let Some(rho) = w.get(T::NfIndex, nf)? {
                    if let Some(nb) = w.get(T::Notes, &rho)? {
                        let mut n = NoteRec::decode(&nb)?;
                        n.spent = Some((h, txid));
                        w.put(T::Notes, &rho, &n.encode())?;
                    }
                    relevant = true;
                }
            }
            let nf0 = digest_fe(&tx.nullifiers[0])
                .map_err(|_| WalletError::InconsistentChain("nullifier"))?;
            for j in 0..2u8 {
                let pos = start + log.len() as u64;
                log.push(tx.outputs[usize::from(j)].cm);
                if detect {
                    relevant |= self.detect_output(w, tx, &txid, &nf0, j, pos, h)?;
                }
            }
            if relevant {
                w.put(T::TxHeights, &txid, &h.to_le_bytes())?;
            }
        }

        // 4. Note tree.
        for cm in &log {
            frontier
                .append(&c, *cm)
                .map_err(|_| WalletError::InconsistentChain("note tree full"))?;
        }
        let note_root = frontier.root(&c, &empty());
        // The proven state (07 §7.1): σ_h already hashes to the header's state_root
        // (`ChainBlock::check`); the note tree computed here must be the one it commits to.
        if let Some(s) = &b.sigma
            && (s.note_root != note_root || s.note_count != frontier.size())
        {
            return Err(WalletError::InconsistentChain("note_root"));
        }
        let mut tip = h.to_le_bytes().to_vec();
        tip.extend_from_slice(&b.id);
        w.put(T::Chain, b"tip", &tip)?;
        w.put(T::Chain, b"frontier", &frontier.encode())?;
        w.put(
            T::Blocks,
            &h.to_be_bytes(),
            &BlockRec {
                id: b.id,
                note_root,
                size: frontier.size(),
                timestamp: b.header.timestamp,
                hdr: facts.clone(),
            }
            .encode(),
        )?;
        w.set_journal(None);
        w.put_raw(T::CmLog, &h.to_be_bytes(), &encode_wide_list(&log))?;
        advance_base(w, h, self.keys.material.can_spend())?;
        if let Some(g) = genesis {
            *hs = Some(g);
        } else if let Some(s) = hs.as_mut() {
            s.advance(b.id, b.header.timestamp, &facts);
        }
        Ok(())
    }

    /// Whether outputs of a block with this timestamp are detected: from the birthday month
    /// on, with [`BIRTHDAY_SLACK`] before it (07 §7.4).
    pub(crate) fn detects(&self, timestamp: u64) -> bool {
        let birthday_time = u64::try_from(self.cfg.params.genesis_time)
            .unwrap_or(0)
            .saturating_add(u64::from(self.birthday) * kd_crypto::seed::BIRTHDAY_MONTH_SECONDS);
        timestamp.saturating_add(BIRTHDAY_SLACK) >= birthday_time
    }

    /// Nullifier of a note with `rho` (needs `nk`).
    pub(crate) fn nullifier(&self, rho: &kd_crypto::poseidon::DigestFe) -> Result<Option<Digest>> {
        match self.keys.material.fvk() {
            Some(f) => Ok(Some(digest_bytes(&f.nullifier(rho)?))),
            None => Ok(None),
        }
    }

    /// Store a received note. A second note with an already-seen `rho` is flagged and not
    /// credited (07 §7.6). Returns whether the note was credited.
    fn credit(&mut self, w: &mut WTx, rec: NoteRec) -> Result<bool> {
        if w.get(T::Notes, &rec.rho)?.is_some() {
            w.put(T::Flagged, &rec.cm, &rec.encode())?;
            return Ok(false);
        }
        if let Some(nf) = &rec.nf {
            w.put(T::NfIndex, nf, &rec.rho)?;
        }
        if let Some(p) = rec.position {
            w.put(T::PosIndex, &p.to_be_bytes(), &rec.rho)?;
        }
        w.put(T::Notes, &rec.rho, &rec.encode())?;
        Ok(true)
    }

    /// A verified hit on `(channel, n)`: extend the channel's range to `n + W` (`n + W_self`
    /// for the self channel, 07 §7.1). A hit beyond the indexed range — on a counter a deep
    /// scan found (07 §7.1, D190) — indexes the window above it only: the counters between
    /// stay unindexed.
    fn channel_hit(
        &mut self,
        w: &mut WTx,
        cid: &[u8; 32],
        mut ch: ChannelRec,
        n: u32,
    ) -> Result<()> {
        ch.max_seen = Some(ch.max_seen.map_or(n, |m| m.max(n)));
        let end = n.saturating_add(window_of(ch.kind));
        let from = if n > ch.range_end {
            n.saturating_add(1)
        } else {
            ch.range_end
        };
        for m in from..end {
            add_tag(w, T::Tags, &channel::tag(&ch.key, m)?, cid, m, true)?;
        }
        if n <= ch.range_end {
            ch.range_end = ch.range_end.max(end);
        }
        w.put(T::Channels, cid, &ch.encode())?;
        self.mark_used(w, ch.dest)
    }

    #[allow(clippy::too_many_arguments)]
    fn detect_output(
        &mut self,
        w: &mut WTx,
        tx: &Tx,
        txid: &[u8; 32],
        nf0: &kd_crypto::poseidon::DigestFe,
        j: u8,
        pos: u64,
        h: u64,
    ) -> Result<bool> {
        let o = &tx.outputs[usize::from(j)];
        let rho = output_rho(nf0, u32::from(j))?;
        let cm = wide_fe(&o.cm).map_err(|_| WalletError::InconsistentChain("cm"))?;
        let mut hit = false;
        let mut credited = false;

        // Incoming channels: every matching (channel, n) is verified.
        if let Some(list) = w.get(T::Tags, &o.tag)? {
            for (cid, n) in decode_tag_list(&list)? {
                let Some(cb) = w.get(T::Channels, &cid)? else {
                    continue;
                };
                let ch = ChannelRec::decode(&cb)?;
                let pd = digest_fe(&ch.pd)?;
                if let Some(note) = open_channel_output(&ch.key, n, &pd, &rho, &o.enc_v, &cm)? {
                    let rec = NoteRec {
                        value: note.v,
                        pd: ch.pd,
                        rho: digest_bytes(&rho),
                        rcm: digest_bytes(&note.rcm),
                        cm: o.cm,
                        dest: ch.dest,
                        source: Source::Output {
                            txid: *txid,
                            index: j,
                            channel: cid,
                            n,
                        },
                        height: h,
                        position: Some(pos),
                        nf: self.nullifier(&rho)?,
                        spent: None,
                    };
                    if !credited {
                        credited = self.credit(w, rec)?;
                    }
                    self.channel_hit(w, &cid, ch, n)?;
                    hit = true;
                }
            }
        }

        // First contact: trial decapsulation with every watched subaddress key (expanded once
        // per subaddress, never per trial).
        if !credited
            && let Some(ct) = &o.kem_ct
            && let Ok(ct) = XWingCiphertext::from_bytes(&ct[..])
        {
            let mut found = None;
            for (i, sub) in self.keys.subs.iter().enumerate() {
                if let Some((k, note)) = scan_first_contact_expanded(
                    &sub.dk, &ct, &o.tag, &sub.pd_fe, &rho, &o.enc_v, &cm,
                )? {
                    found = Some((u32::try_from(i).unwrap_or(u32::MAX), sub.pd, k, note));
                    break;
                }
            }
            if let Some((i, pd, k, note)) = found {
                let cid = chan_id(0, &k);
                let ch = match w.get(T::Channels, &cid)? {
                    Some(b) => ChannelRec::decode(&b)?,
                    None => ChannelRec {
                        kind: ChanKind::Contact {
                            sub: i,
                            fc_txid: *txid,
                            fc_index: j,
                        },
                        key: k,
                        pd,
                        dest: Dest::Sub(i),
                        range_end: 0,
                        max_seen: None,
                    },
                };
                let rec = NoteRec {
                    value: note.v,
                    pd,
                    rho: digest_bytes(&rho),
                    rcm: digest_bytes(&note.rcm),
                    cm: o.cm,
                    dest: Dest::Sub(i),
                    source: Source::Output {
                        txid: *txid,
                        index: j,
                        channel: cid,
                        n: 0,
                    },
                    height: h,
                    position: Some(pos),
                    nf: self.nullifier(&rho)?,
                    spent: None,
                };
                self.credit(w, rec)?;
                self.channel_hit(w, &cid, ch, 0)?;
                // Counters a deep scan found on this channel before a rescan (D190).
                apply_deep_counters(w, Some(&cid))?;
                hit = true;
            }
        }

        // Own outgoing payments (payer side): highest confirmed counter per channel,
        // and separate evidence of the exact opening of a contact channel.
        if let Some(list) = w.get(T::OutTags, &o.tag)? {
            for (cid, n) in decode_tag_list(&list)? {
                let Some(ob) = w.get(T::OutChannels, &cid)? else {
                    continue;
                };
                let mut oc = OutChannelRec::decode(&ob)?;
                let pd = digest_fe(&oc.pd)?;
                if open_channel_output(&oc.key, n, &pd, &rho, &o.enc_v, &cm)?.is_some() {
                    if oc.kind == OutKind::Contact
                        && n == 0
                        && o.kem_ct.is_some()
                        && !matches!(&self.keys.material, KeyMaterial::Authorized { .. })
                        && let Some(fc) = &oc.fc
                        && fc.txid == *txid
                        && fc.index == j
                    {
                        w.put(T::OutOpened, &cid, &fc.outpoint())?;
                    }
                    let seen = match w.get(T::OutSeen, &cid)? {
                        Some(b) => Some(decode_u32(&b)?),
                        None => None,
                    };
                    let m = seen.map_or(n, |s| s.max(n));
                    w.put(T::OutSeen, &cid, &encode_u32(m))?;
                    extend_out_tags(w, &cid, &mut oc, m.saturating_add(1 + CHANNEL_WINDOW))?;
                    hit = true;
                }
            }
        }
        Ok(hit)
    }
}

/// Index out-tags of an outgoing channel for all `n < to` (local, unjournaled).
pub(crate) fn extend_out_tags(
    w: &mut WTx,
    cid: &[u8; 32],
    oc: &mut OutChannelRec,
    to: u32,
) -> Result<()> {
    if to <= oc.tags_end {
        return Ok(());
    }
    for n in oc.tags_end..to {
        add_tag(w, T::OutTags, &channel::tag(&oc.key, n)?, cid, n, false)?;
    }
    oc.tags_end = to;
    w.put_raw(T::OutChannels, cid, &oc.encode())
}
