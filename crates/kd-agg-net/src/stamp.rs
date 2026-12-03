//! Announcement stamps (spec 06 §6.10.3, D186): a hashcash stamp on every `AggHave` entry, so
//! that announcing a proof id costs work proportional to the credit of its position.
//!
//! ```text
//! stamp_hash = SHA3-256("krado/v1/agg-stamp" ‖ varint(E) ‖ manifest_id ‖ u8(level)
//!                       ‖ varint(index) ‖ u8(rel) ‖ proof_id ‖ payees ‖ u64le(stamp))
//! work       = STAMP_WORK_PER_UNIT · min(max(units, 1), STAMP_MAX_UNITS)
//! valid     ⇔ u64le(stamp_hash[0..8]) ≤ ⌊(2^64 − 1) / work⌋
//! ```
//!
//! `units` is the position's credit (`position_units`: a task's subtree units, `U_INNER` above
//! it, `U_INNER + U_CHAIN` at the root), so a stamp costs about `work` hashes, a fixed small
//! fraction of proving the position. The stamp binds everything an announcement says about
//! the proof except the relay fields (`flag`, `hops`) and the claim it names: relays forward
//! it unchanged, and it is valid for one proof id at one position of one manifest only.
//! Checking it is one SHA3-256 over at most ≈ 4.2 KB.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use kd_core::wire::Writer;
use sha3::{Digest, Sha3_256};

use crate::manifest::ManifestId;
use crate::payee::Payees;
use crate::proof::ProofId;

/// Domain-separation tag of announcement stamps.
pub const STAMP_TAG: &[u8] = b"krado/v1/agg-stamp";

/// Expected hashes per credited unit of a position (protocol constant, D186).
pub const STAMP_WORK_PER_UNIT: u64 = 1 << 16;

/// Units beyond which the price of a stamp no longer grows (protocol constant, D186): bounds
/// an honest announcer's delay on the largest tasks.
pub const STAMP_MAX_UNITS: u64 = 1 << 12;

/// The stamp-relevant fields of an announcement.
#[derive(Clone, Copy, Debug)]
pub struct StampInput<'a> {
    /// Epoch.
    pub epoch: u64,
    /// Manifest id.
    pub manifest_id: &'a ManifestId,
    /// Level.
    pub level: u8,
    /// Index.
    pub index: u32,
    /// Relation byte.
    pub rel: u8,
    /// `proof_id`.
    pub proof_id: &'a ProofId,
    /// Positional payee list.
    pub payees: &'a Payees,
}

/// Expected hashes of a stamp at a position of `units` credited units, with `per_unit`
/// hashes per unit ([`STAMP_WORK_PER_UNIT`] on every network; tests may lower it).
pub fn work(units: u64, per_unit: u64) -> u64 {
    units
        .clamp(1, STAMP_MAX_UNITS)
        .saturating_mul(per_unit)
        .max(1)
}

/// The largest valid leading `u64` of a stamp hash for `work`.
pub fn target(work: u64) -> u64 {
    u64::MAX / work.max(1)
}

/// The hasher state after the fixed part of the preimage.
fn prefix(i: &StampInput<'_>) -> Sha3_256 {
    let mut w = Writer::new();
    w.bytes(STAMP_TAG);
    w.varint(i.epoch);
    w.bytes(i.manifest_id);
    w.u8(i.level);
    w.varint(u64::from(i.index));
    w.u8(i.rel);
    w.bytes(i.proof_id);
    i.payees.write(&mut w);
    let mut h = Sha3_256::new();
    Digest::update(&mut h, w.into_bytes());
    h
}

fn lead(prefix: &Sha3_256, stamp: u64) -> u64 {
    let mut h = prefix.clone();
    Digest::update(&mut h, stamp.to_le_bytes());
    let d: [u8; 32] = h.finalize().into();
    let mut b = [0u8; 8];
    b.copy_from_slice(&d[..8]);
    u64::from_le_bytes(b)
}

/// `true` if `stamp` is valid for `input` at `work` expected hashes.
pub fn verify(input: &StampInput<'_>, stamp: u64, work: u64) -> bool {
    lead(&prefix(input), stamp) <= target(work)
}

/// Searches a valid stamp for `input` at `work` with `threads` threads (at least one); `None`
/// only if the whole `u64` range has none (probability negligible for any `work < 2^60`).
pub fn solve(input: &StampInput<'_>, work: u64, threads: usize) -> Option<u64> {
    let pre = prefix(input);
    let t = target(work);
    let threads = threads.max(1);
    if threads == 1 {
        return (0..=u64::MAX).find(|&s| lead(&pre, s) <= t);
    }
    let found = Arc::new(AtomicBool::new(false));
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads as u64)
            .map(|k| {
                let pre = pre.clone();
                let found = Arc::clone(&found);
                scope.spawn(move || {
                    let mut s = k;
                    loop {
                        if lead(&pre, s) <= t {
                            found.store(true, Ordering::Relaxed);
                            return Some(s);
                        }
                        // Poll the flag every 1024 attempts.
                        if s % 1024 < threads as u64 && found.load(Ordering::Relaxed) {
                            return None;
                        }
                        s = s.checked_add(threads as u64)?;
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .min()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payee::Pd;

    fn input<'a>(mid: &'a ManifestId, pid: &'a ProofId, payees: &'a Payees) -> StampInput<'a> {
        StampInput {
            epoch: 7,
            manifest_id: mid,
            level: 3,
            index: 5,
            rel: 4,
            proof_id: pid,
            payees,
        }
    }

    #[test]
    fn work_is_bounded_and_proportional() {
        assert_eq!(work(0, 16), 16);
        assert_eq!(work(5, 16), 80);
        assert_eq!(work(STAMP_MAX_UNITS + 1, 16), STAMP_MAX_UNITS * 16);
        assert_eq!(work(u64::MAX, u64::MAX), u64::MAX);
        assert_eq!(target(1), u64::MAX);
        assert_eq!(target(0), u64::MAX);
        // The largest protocol work fits without saturation.
        assert_eq!(
            work(u64::MAX, STAMP_WORK_PER_UNIT),
            STAMP_MAX_UNITS * STAMP_WORK_PER_UNIT
        );
    }

    #[test]
    fn a_solved_stamp_verifies_only_for_its_announcement() {
        let mid = [1u8; 32];
        let pid = [2u8; 32];
        let payees = Payees::from_vec(vec![Pd::new([3; 32]).expect("pd")]).expect("payees");
        let i = input(&mid, &pid, &payees);
        let w = 1 << 10;
        for threads in [1, 4] {
            let s = solve(&i, w, threads).expect("stamp");
            assert!(verify(&i, s, w));
        }
        // Every bound field changes the hash (a stamp at 2^-10 survives a change rarely; use
        // a work at which the chance is 2^-20 per field).
        let w = 1 << 20;
        let s20 = solve(&i, w, 4).expect("stamp");
        assert!(verify(&i, s20, w));
        let other_pid = [9u8; 32];
        let other_mid = [9u8; 32];
        let other_payees = Payees::from_vec(vec![Pd::new([4; 32]).expect("pd")]).expect("p");
        for j in [
            StampInput { epoch: 8, ..i },
            StampInput {
                manifest_id: &other_mid,
                ..i
            },
            StampInput { level: 4, ..i },
            StampInput { index: 6, ..i },
            StampInput { rel: 3, ..i },
            StampInput {
                proof_id: &other_pid,
                ..i
            },
            StampInput {
                payees: &other_payees,
                ..i
            },
        ] {
            assert!(!verify(&j, s20, w), "{j:?}");
        }
        // Without work almost nothing verifies: of 4096 consecutive stamps at work 2^20, none.
        assert!((0..4096u64).filter(|x| verify(&i, *x, w)).count() <= 1);
    }

    /// Measures the stamp cost (run on the build server: `cargo test --release -p kd-agg-net
    /// stamp::tests::measure -- --ignored --nocapture`).
    #[test]
    #[ignore = "measurement"]
    fn measure() {
        let mid = [1u8; 32];
        let pid = [2u8; 32];
        let pds: Vec<Pd> = (0..127u8)
            .map(|k| {
                let mut b = [0u8; 32];
                b[0] = k;
                Pd::new(b).expect("pd")
            })
            .collect();
        for n in [1usize, 127] {
            let payees = Payees::from_vec(pds[..n].to_vec()).expect("payees");
            let i = input(&mid, &pid, &payees);
            let t = std::time::Instant::now();
            let reps = 200_000u64;
            let pre = prefix(&i);
            let mut acc = 0u64;
            for s in 0..reps {
                acc ^= lead(&pre, s);
            }
            let per = t.elapsed().as_secs_f64() / reps as f64;
            let t = std::time::Instant::now();
            for s in 0..20_000u64 {
                acc ^= u64::from(verify(&i, s, 1 << 30));
            }
            let ver = t.elapsed().as_secs_f64() / 20_000.0;
            println!(
                "payees {n}: {:.0} ns/attempt ({:.2} M/s), verify {:.1} µs ({acc})",
                per * 1e9,
                1e-6 / per,
                ver * 1e6
            );
        }
        let payees = Payees::from_vec(vec![pds[0]]).expect("payees");
        for units in [2u64, 5, 10, 64, 512, 1850, STAMP_MAX_UNITS] {
            let w = work(units, STAMP_WORK_PER_UNIT);
            // One thread only up to 512 units (beyond, the time is linear in the work).
            let threads: &[usize] = if units <= 512 { &[1, 8] } else { &[8] };
            for &threads in threads {
                let mut total = 0.0;
                let runs: u8 = if units >= 512 { 3 } else { 8 };
                for r in 0..runs {
                    let p = [r; 32];
                    let i = input(&mid, &p, &payees);
                    let t = std::time::Instant::now();
                    assert!(solve(&i, w, threads).is_some());
                    total += t.elapsed().as_secs_f64();
                }
                println!(
                    "units {units}: work 2^{:.1}, {threads} thread(s): mean {:.3} s",
                    (w as f64).log2(),
                    total / f64::from(runs)
                );
            }
        }
    }
}
