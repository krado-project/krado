//! Header-chain checks of the wallet (07 §7.1: a wallet MUST check the proof of work and the
//! header rules of 05 §5.4 itself, unless it trusts the node).
//!
//! Every header is checked against its parent before its block is used:
//!
//! * rule 1: `height` and `prev_id`; the timestamp rules of 05 §5.6 — `timestamp > MTP` over
//!   the last `min(h, MTP_WINDOW)` timestamps (genesis included), `timestamp < 2^40`, and
//!   `timestamp ≤ local_time + FTL`; and the proof of work against the ASERT target computed
//!   from the parent (05 §5.5–5.6), keyed by the seed block (RandomX hashing can be turned off
//!   with [`crate::WalletConfig::verify_pow`]; the target and the work are always computed);
//! * rules 2–5: the header-derived economics of 05 §5.7–5.8, evaluated by the node's own
//!   implementation, [`EconState::check_next`] of `kd_consensus::econ`, on the compact rolling
//!   state (the wallet does not compute the header records the epoch proofs need).
//!
//! The genesis block is not checked here: it is exempt from the header rules and pinned by the
//! configuration ([`crate::WalletConfig::genesis_id`]).
//!
//! The rolling state ([`HeaderState`]: the MTP timestamps, the economic state and the
//! cumulative work) is persisted per block in the block records ([`HeaderFacts`] in
//! [`BlockRec`]: the block's `weight` and `LTW(h)`, the encoded `kd_consensus::econ::EconTip`
//! after the block and the cumulative work), which are journaled with their block, so
//! rewinding the database rewinds it too. Loading reads the tip's `EconTip` and rebuilds the
//! weight windows from the `(weight, LTW)` pairs of the last `LONG_TERM_WINDOW` records.

use std::collections::VecDeque;

use kd_consensus::asert;
use kd_consensus::econ::{EconState, EconWindows};
use kd_consensus::params::{LONG_TERM_WINDOW, MTP_WINDOW, Params};
use kd_consensus::state::BlockError;
use kd_consensus::time::{TimeError, check_future, check_timestamp};
use kd_core::ids::Id;
use kd_core::types::Header;
use ruint::aliases::U256;

use crate::db::{Get, T};
use crate::error::{Result, WalletError};
use crate::pow::PowHasher;
use crate::records::{BlockRec, HeaderFacts};

/// Block ids by height, for heights at or below a state's tip (the proof-of-work seeds).
pub(crate) trait Records {
    /// Block id of height `h`.
    fn id_at(&self, h: u64) -> Result<Id>;
}

/// The wallet's stored block records.
pub(crate) struct Stored<'a, G>(pub &'a G);

impl<G: Get> Records for Stored<'_, G> {
    fn id_at(&self, h: u64) -> Result<Id> {
        let r = crate::wallet::block_rec(self.0, h)?.ok_or(WalletError::Corrupt("block record"))?;
        Ok(r.id)
    }
}

/// Stored records up to `fork`, then the blocks of a competing branch held in memory
/// (`branch[i]` is the id of height `fork + 1 + i`).
pub(crate) struct Branch<'a, G> {
    pub db: &'a G,
    pub fork: u64,
    pub branch: &'a [Id],
}

impl<G: Get> Records for Branch<'_, G> {
    fn id_at(&self, h: u64) -> Result<Id> {
        if h <= self.fork {
            return Stored(self.db).id_at(h);
        }
        usize::try_from(h - self.fork - 1)
            .ok()
            .and_then(|i| self.branch.get(i).copied())
            .ok_or(WalletError::Corrupt("branch record"))
    }
}

/// The header-chain state at a tip: everything the checks of the next header need.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeaderState {
    id: Id,
    /// The last `MTP_WINDOW` timestamps, oldest first (the last one is the tip's).
    timestamps: VecDeque<u64>,
    /// Header rules 2–5 state (05 §5.7–5.8).
    econ: EconState,
    /// Cumulative work of the tip.
    work: U256,
}

fn rule(reason: &'static str) -> WalletError {
    WalletError::InconsistentChain(reason)
}

fn time_rule(e: TimeError) -> WalletError {
    rule(match e {
        TimeError::TooOld { .. } => "timestamp not after the median time past",
        TimeError::OutOfRange => "timestamp at or beyond 2^40",
        TimeError::Future { .. } => "timestamp more than FTL ahead of the local clock",
    })
}

/// A failed header rule 2–5, with the reason string of `kd_consensus::econ`.
fn econ_rule(e: &BlockError) -> WalletError {
    rule(match e {
        BlockError::Econ(r) => r,
        BlockError::Weight { .. } => "block weight above the limit",
        _ => "header rule",
    })
}

impl HeaderState {
    /// The state after the genesis header and the genesis block's facts.
    pub fn genesis(params: &Params, header: &Header, id: Id) -> Result<(Self, HeaderFacts)> {
        let (econ, e) = EconState::genesis(params, header).map_err(|e| econ_rule(&e))?;
        let facts = HeaderFacts {
            weight: header.weight,
            ltw: e.ltw,
            econ: econ.tip().clone(),
            work: U256::ZERO,
        };
        let s = Self {
            id,
            timestamps: VecDeque::from([header.timestamp]),
            econ,
            work: U256::ZERO,
        };
        Ok((s, facts))
    }

    /// The state at the last of `recs` — `(id, timestamp, facts)` of consecutive heights in
    /// height order, at least the last `LONG_TERM_WINDOW` heights up to the tip, or all from
    /// genesis — or `None` if `recs` is empty or the tip's economic state does not fit.
    fn from_records(params: &Params, recs: &[(Id, u64, HeaderFacts)]) -> Option<Self> {
        let (id, _, last) = recs.last()?;
        if !last.econ.is_consistent(params) {
            return None;
        }
        let skip = recs.len().saturating_sub(MTP_WINDOW);
        let windows = EconWindows::from_values(recs.iter().map(|r| (r.2.weight, r.2.ltw)));
        Some(Self {
            id: *id,
            timestamps: recs[skip..].iter().map(|r| r.1).collect(),
            econ: EconState::from_parts(last.econ.clone(), windows),
            work: last.work,
        })
    }

    /// Rebuild the state at the stored block `tip` from the database.
    pub fn load(params: &Params, r: &impl Get, tip: u64) -> Result<Self> {
        let lo = tip.saturating_sub(LONG_TERM_WINDOW as u64 - 1);
        let hi = tip.checked_add(1).map(u64::to_be_bytes);
        let rows = r.range(T::Blocks, &lo.to_be_bytes(), hi.as_ref().map(|b| &b[..]))?;
        if rows.len() as u64 != tip - lo + 1 {
            return Err(WalletError::Corrupt("block records"));
        }
        let mut recs = Vec::with_capacity(rows.len());
        for (i, (k, v)) in rows.iter().enumerate() {
            if k.as_slice() != (lo + i as u64).to_be_bytes() {
                return Err(WalletError::Corrupt("block records"));
            }
            let b = BlockRec::decode(v)?;
            recs.push((b.id, b.timestamp, b.hdr));
        }
        match Self::from_records(params, &recs) {
            Some(s) if s.height() == tip => Ok(s),
            _ => Err(WalletError::Corrupt("block records")),
        }
    }

    /// Height of the tip.
    pub fn height(&self) -> u64 {
        self.econ.tip().height()
    }

    /// Block id of the tip.
    pub fn id(&self) -> &Id {
        &self.id
    }

    /// Check `header` as the next block: rule 1 (the canonical encoding is enforced by
    /// decoding) and rules 2–5 of 05 §5.4, with the local time `now` for the FTL rule and
    /// `pow` for the proof of work (`None`: not hashed). Returns the block's facts.
    pub fn check(
        &self,
        params: &Params,
        header: &Header,
        now: u64,
        pow: Option<&dyn PowHasher>,
        recs: &impl Records,
    ) -> Result<HeaderFacts> {
        let h = self.height().checked_add(1).ok_or(rule("height"))?;
        if header.height != h {
            return Err(rule("height"));
        }
        if header.prev_id != self.id {
            return Err(rule("prev_id"));
        }
        // Rule 1: timestamps (05 §5.6).
        let recent: Vec<u64> = self.timestamps.iter().copied().collect();
        check_timestamp(header.timestamp, &recent).map_err(time_rule)?;
        let ftl = u64::try_from(params.ftl).unwrap_or(0);
        check_future(header.timestamp, now, ftl).map_err(time_rule)?;
        // Rule 1: proof of work against the ASERT target from the parent (05 §5.5–5.6).
        let parent_time = self.timestamps.back().copied().unwrap_or(0);
        let target = asert::target_after(params, self.height(), parent_time);
        if let Some(p) = pow {
            let seed = recs.id_at(kd_pow::seed_height(h))?;
            let key = kd_pow::rx_key(&seed);
            if !asert::meets_target(&p.pow_hash(&key, &header.encode()), target) {
                return Err(rule("block header does not meet its proof-of-work target"));
            }
        }
        // Rules 2–5.
        let e = self
            .econ
            .check_next(params, header)
            .map_err(|e| econ_rule(&e))?;
        Ok(HeaderFacts {
            weight: header.weight,
            ltw: e.ltw,
            econ: self.econ.tip().next(params, header, &e),
            work: self.work.saturating_add(asert::work(target)),
        })
    }

    /// Advance to the checked block `id` with `timestamp` and `facts` (from [`Self::check`]).
    pub fn advance(&mut self, id: Id, timestamp: u64, facts: &HeaderFacts) {
        self.id = id;
        self.timestamps.push_back(timestamp);
        while self.timestamps.len() > MTP_WINDOW {
            self.timestamps.pop_front();
        }
        self.econ.push(facts.econ.clone(), facts.weight, facts.ltw);
        self.work = facts.work;
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::cast_possible_truncation)]
mod tests {
    use super::*;
    use kd_consensus::crypto::PoseidonCrypto;
    use kd_consensus::econ::{Econ, EconTip, EconUndo};
    use kd_consensus::state::genesis_block;
    use kd_core::ids::block_id;

    struct Ids(Vec<Id>);

    impl Records for Ids {
        fn id_at(&self, h: u64) -> Result<Id> {
            Ok(self.0[h as usize])
        }
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            // splitmix64
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n.max(1)
        }
    }

    fn reason(e: &BlockError) -> &'static str {
        match econ_rule(e) {
            WalletError::InconsistentChain(r) => r,
            _ => "other",
        }
    }

    /// A random next header on `econ`: boundary and invalid values of every rule.
    fn random_header(params: &Params, econ: &Econ, prev: &Header, rng: &mut Rng) -> Header {
        let h = prev.height + 1;
        let (_, m_s) = econ.medians(params);
        let z = params.full_reward_zone;
        let g = econ.generated();
        let weight = match rng.below(10) {
            0 => 2 * m_s,
            1 => 2 * m_s + 1,
            2 => z + 1,
            3 => 100,
            4 => rng.below(3 * m_s),
            _ => 5_000 + rng.below(m_s),
        };
        let fees = match rng.below(6) {
            0 => g,
            1 => g + 1,
            2 => 0,
            _ => u128::from(rng.next()) % (g + 1),
        };
        let ep = econ.epochs_proven()
            + match rng.below(12) {
                0..=5 => 0,
                6..=8 => 1,
                9 => 2,
                10 => 4,
                _ => 5,
            };
        let generated = match econ.economics(params, weight, fees, ep) {
            Ok(e) => {
                // cb_total = generated − G + fees − agg + claimed ∈ [Σ payout, Σ payout +
                // miner_cap].
                let lo = U256::from(e.g) + U256::from(e.agg) + U256::from(e.payout_sum());
                let lo = lo.saturating_sub(U256::from(fees) + e.claimed);
                let hi = lo + e.miner_cap;
                let pick = match rng.below(8) {
                    0 => lo,
                    1 => hi,
                    2 => lo.saturating_sub(U256::from(1u8)),
                    3 => hi + U256::from(1u8),
                    _ => lo + U256::from(rng.next()) % (e.miner_cap + U256::from(1u8)),
                };
                u128::try_from(pick).unwrap_or(u128::MAX)
            }
            Err(_) => u128::from(rng.next()),
        };
        Header {
            height: h,
            timestamp: prev.timestamp + 120,
            prev_id: block_id(prev),
            tx_root: [0; 48],
            witness_root: [0; 48],
            state_root: [0; 52],
            epoch_root: [0; 48],
            weight,
            fees,
            generated,
            epochs_proven: ep,
            nonce: rng.next(),
        }
    }

    /// Regression test of the single implementation of header rules 2–5 on the node's path
    /// (`Econ`, in memory, with header records and undo) and the wallet's path (the compact
    /// state persisted per block in `BlockRec`, decoded again, rebuilt from the records):
    /// on a random header chain with claims, boundary values, invalid headers and reorgs, both
    /// accept and reject the same headers with the same reason and hold the same state.
    #[test]
    fn wallet_and_node_paths_agree() {
        let params = Params {
            slow_start: 30,
            ..Params::devnet()
        };
        let c = PoseidonCrypto;
        let (gh, _) = genesis_block(&params, &c, [7; 32]);
        let gid = block_id(&gh);
        let mut econ = Econ::genesis(&params, &c, &gh, &gid).unwrap();
        let (mut st, f0) = HeaderState::genesis(&params, &gh, gid).unwrap();
        assert_eq!(&st.econ, econ.state());
        // The wallet's records (through their database encoding) and the node's undo records.
        let mut recs = vec![(gid, gh.timestamp, f0)];
        let mut undos: Vec<EconUndo> = Vec::new();
        let mut headers = vec![gh];
        let mut rng = Rng(1);
        let (mut valid, mut claims, mut reorgs) = (0u32, 0u64, 0u32);
        let mut reasons = std::collections::BTreeSet::new();
        for step in 0..5000u64 {
            let prev = headers.last().unwrap().clone();
            let header = random_header(&params, &econ, &prev, &mut rng);
            let id = block_id(&header);
            // No proof of work is hashed here, so no seed id is looked up.
            let ids = Ids(Vec::new());
            let want = econ.derive(&params, &c, &header, &id);
            let got = st.check(&params, &header, u64::MAX, None, &ids);
            match (&want, &got) {
                (Ok(d), Ok(f)) => assert_eq!(d.ltw, f.ltw, "step {step}"),
                (Err(e), Err(WalletError::InconsistentChain(r))) => {
                    assert_eq!(reason(e), *r, "step {step}");
                    reasons.insert(*r);
                }
                _ => panic!("step {step}: consensus {want:?}, wallet {got:?}"),
            }
            let (Ok(d), Ok(facts)) = (want, got) else {
                continue;
            };
            // Through the database encoding of the block record.
            let rec = BlockRec {
                id,
                note_root: [0; kd_core::field::WIDE_BYTES],
                size: 0,
                timestamp: header.timestamp,
                hdr: facts,
            };
            let rec = BlockRec::decode(&rec.encode()).unwrap();
            undos.push(econ.commit(&params, &c, &header, &d));
            st.advance(id, header.timestamp, &rec.hdr);
            assert_eq!(&st.econ, econ.state(), "step {step}");
            recs.push((id, header.timestamp, rec.hdr));
            headers.push(header);
            valid += 1;
            claims += d.k();
            if valid.is_multiple_of(97) {
                let lo = recs.len().saturating_sub(LONG_TERM_WINDOW);
                let rebuilt = HeaderState::from_records(&params, &recs[lo..]).unwrap();
                assert_eq!(rebuilt, st, "rebuilt at {}", st.height());
            }
            // A reorg: the node undoes its last blocks, the wallet rewinds its records and
            // rebuilds; both continue on another branch.
            if valid.is_multiple_of(151) {
                let depth = 1 + rng.below(40) as usize;
                for _ in 0..depth {
                    econ.undo(undos.pop().unwrap());
                    recs.pop();
                    headers.pop();
                }
                st = HeaderState::from_records(&params, &recs).unwrap();
                assert_eq!(&st.econ, econ.state(), "reorg at {}", st.height());
                reorgs += 1;
            }
        }
        assert!(valid > 600, "valid headers: {valid}");
        assert!(claims > 20, "claims: {claims}");
        assert!(reorgs > 3, "reorgs: {reorgs}");
        for r in [
            "block weight above the limit",
            "too many claims",
            "epoch claimed before EPOCH_MIN_DEPTH",
            "fees above G(h)",
            "coinbase total below the payouts",
            "coinbase total above the payouts plus miner_cap",
            "W' negative",
        ] {
            assert!(reasons.contains(r), "never exercised: {r}");
        }
        // A stored tip that does not fit the parameters is refused on load.
        let mut bad = recs.clone();
        let t = bad.last().unwrap().2.econ.clone();
        let mut w = kd_core::wire::Writer::new();
        w.varint(t.height());
        w.varint_u128(t.generated());
        w.varint(t.height() / params.epoch_len + 1);
        w.varint(1);
        w.bytes(&[0; 32]);
        let ahead = EconTip::read(&mut kd_core::wire::Reader::new(&w.into_bytes())).unwrap();
        bad.last_mut().unwrap().2.econ = ahead;
        assert!(HeaderState::from_records(&params, &bad).is_none());
    }

    #[test]
    fn timestamp_rules() {
        let params = Params::devnet();
        let c = PoseidonCrypto;
        let (gh, _) = genesis_block(&params, &c, [7; 32]);
        let gid = block_id(&gh);
        let (st, _) = HeaderState::genesis(&params, &gh, gid).unwrap();
        let recs = Ids(vec![gid]);
        let econ = Econ::genesis(&params, &c, &gh, &gid).unwrap();
        let e = econ.economics(&params, 5_000, 0, 0).unwrap();
        let generated = u128::try_from(U256::from(e.agg) + e.miner_cap).unwrap();
        let at = |timestamp: u64| Header {
            height: 1,
            timestamp,
            prev_id: gid,
            tx_root: [0; 48],
            witness_root: [0; 48],
            state_root: [0; 52],
            epoch_root: [0; 48],
            weight: 5_000,
            fees: 0,
            generated,
            epochs_proven: 0,
            nonce: 0,
        };
        let t0 = gh.timestamp;
        let check = |t: u64, now: u64| {
            let hd = at(t);
            st.check(&params, &hd, now, None, &recs)
        };
        assert!(check(t0 + 120, t0).is_ok());
        // Not after the median time past (here: genesis).
        assert!(matches!(
            check(t0, u64::MAX),
            Err(WalletError::InconsistentChain(
                "timestamp not after the median time past"
            ))
        ));
        // FTL against the local clock.
        let ftl = u64::try_from(params.ftl).unwrap();
        assert!(check(t0 + 1000 + ftl, t0 + 1000).is_ok());
        assert!(matches!(
            check(t0 + 1001 + ftl, t0 + 1000),
            Err(WalletError::InconsistentChain(
                "timestamp more than FTL ahead of the local clock"
            ))
        ));
        // 2^40.
        assert!(matches!(
            check(1 << 40, u64::MAX),
            Err(WalletError::InconsistentChain(
                "timestamp at or beyond 2^40"
            ))
        ));
    }
}
