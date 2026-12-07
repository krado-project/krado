//! Share-chain rules (spec 06 §6.12.3–6.12.5): a negative test for every rule, uncles, fork
//! choice, retarget, the sync base, anti-spam and pruning.

mod common;

use common::{Builder, fix_root, pd, small_params};
use kd_core::types::CoinbaseOutput;
use kd_p2pool::chain::Reject;
use kd_p2pool::share::SideData;
use ruint::aliases::U256;

#[test]
fn a_chain_grows_and_pays_its_window() {
    let mut b = Builder::new(small_params());
    let shares = b.extend(12, 1, 30);
    assert_eq!(b.tip().side_height, 11);
    assert_eq!(b.chain.len(), 12);
    // Every share pays exactly M to pd 1 (one entry: exact mode).
    let last = shares.last().expect("share");
    assert_eq!(
        last.miner_outputs(),
        &[CoinbaseOutput {
            pd: pd(1),
            value: b.main.miner_total
        }]
    );
    // Two miners: the split follows the weights (exact mode, sorted by pd).
    b.extend(12, 2, 30);
    let s = b.next(3);
    let outs = s.miner_outputs();
    assert_eq!(
        outs.iter().map(|o| o.value).sum::<u64>(),
        b.main.miner_total
    );
    let pds: Vec<_> = outs.iter().map(|o| o.pd).collect();
    let mut sorted = pds.clone();
    sorted.sort_unstable();
    assert_eq!(pds, sorted);
    b.accept(s).expect("valid");
}

#[test]
fn rule_1_commitment() {
    let mut b = Builder::new(small_params());
    b.extend(3, 1, 30);
    let mut s = b.next(1);
    s.coinbase.extra_nonce[5] ^= 1;
    fix_root(&mut s);
    assert_eq!(
        b.accept(s),
        Err(Reject::Invalid("extra_nonce is not the side commitment"))
    );
    // Side data changed after the commitment was made.
    let mut s = b.next(1);
    s.side.salt[0] ^= 1;
    assert!(matches!(b.accept(s), Err(Reject::Invalid(_))));
}

/// A share with modified side data, committed correctly (so that the rule under test is the
/// first one to fail).
fn with_side(b: &mut Builder, f: impl FnOnce(&mut SideData)) -> Result<(), Reject> {
    let mut side = b.next_side(1);
    f(&mut side);
    let cid = *b.chain.consensus_id();
    let mut s = b.share_with_unchecked(side, &cid);
    fix_root(&mut s);
    b.accept(s).map(|_| ())
}

trait Unchecked {
    fn share_with_unchecked(&self, side: SideData, cid: &[u8; 32]) -> kd_p2pool::Share;
}

impl Unchecked for Builder {
    /// A share whose miner outputs are the split of the unmodified template (the window may
    /// not even be computable for the modified side data).
    fn share_with_unchecked(&self, side: SideData, cid: &[u8; 32]) -> kd_p2pool::Share {
        let template = self.chain.next_side(side.pd, side.salt).expect("side");
        let mut s = self.share_with(template);
        s.coinbase.extra_nonce = side.extra_nonce(cid);
        s.side = side;
        s
    }
}

#[test]
fn rule_2_linkage() {
    let mut b = Builder::new(small_params());
    b.extend(6, 1, 30);
    assert_eq!(
        with_side(&mut b, |s| s.parent = [0x33; 48]),
        Err(Reject::Orphan([0x33; 48]))
    );
    assert_eq!(
        with_side(&mut b, |s| s.side_height += 1),
        Err(Reject::Invalid("side height"))
    );
    // Uncles: unknown, an ancestor, too many.
    assert_eq!(
        with_side(&mut b, |s| s.uncles = vec![[0x34; 48]]),
        Err(Reject::Orphan([0x34; 48]))
    );
    let parent = b.tip().parent;
    assert_eq!(
        with_side(&mut b, |s| s.uncles = vec![parent]),
        Err(Reject::Invalid("uncle is an ancestor"))
    );
    assert_eq!(
        with_side(&mut b, |s| s.uncles = (0..5).map(|i| [i; 48]).collect()),
        Err(Reject::Invalid("too many uncles"))
    );
}

#[test]
fn rule_3_difficulty() {
    let mut b = Builder::new(small_params());
    b.extend(15, 1, 30);
    assert_eq!(
        with_side(&mut b, |s| s.difficulty += 1),
        Err(Reject::Invalid("difficulty is not the retarget"))
    );
    assert_eq!(
        with_side(&mut b, |s| s.cum_difficulty += 1),
        Err(Reject::Invalid("cumulative difficulty"))
    );
}

#[test]
fn rule_4_no_step_back() {
    let mut b = Builder::new(small_params());
    b.extend(3, 1, 30);
    b.main_height -= 1;
    let s = b.next(1);
    assert_eq!(
        b.accept(s),
        Err(Reject::Invalid("main height below the parent's"))
    );
}

#[test]
fn rule_5_coinbase() {
    let mut b = Builder::new(small_params());
    b.extend(3, 1, 30);
    // tx_root.
    let mut s = b.next(1);
    s.txids.push([1; 48]);
    assert_eq!(b.accept(s), Err(Reject::Invalid("tx_root")));
    // Coinbase height.
    let mut s = b.next(1);
    s.coinbase.height += 1;
    fix_root(&mut s);
    assert_eq!(b.accept(s), Err(Reject::Invalid("coinbase height")));
    // Claim count differs from k_h.
    let mut s = b.next(1);
    b.main.claims = 1;
    assert_eq!(b.accept(s.clone()), Err(Reject::Invalid("claim count")));
    b.main.claims = 0;
    // Miner outputs: wrong amount, extra output, missing output.
    s.coinbase.outputs[0].value -= 1;
    fix_root(&mut s);
    assert_eq!(
        b.accept(s),
        Err(Reject::Invalid("miner outputs are not the split"))
    );
    let mut s = b.next(1);
    s.coinbase.outputs.push(CoinbaseOutput {
        pd: pd(9),
        value: 1_000_000,
    });
    fix_root(&mut s);
    assert_eq!(
        b.accept(s),
        Err(Reject::Invalid("miner outputs are not the split"))
    );
    let mut s = b.next(1);
    s.coinbase.outputs.clear();
    fix_root(&mut s);
    assert_eq!(
        b.accept(s),
        Err(Reject::Invalid("miner outputs are not the split"))
    );
    // A miner total that cannot be split.
    let s = b.next(1);
    b.main.miner_total = 999_999;
    assert_eq!(b.accept(s), Err(Reject::Invalid("no valid split")));
}

#[test]
fn pruned_shares_are_completed() {
    let mut b = Builder::new(small_params());
    b.extend(5, 1, 30);
    let s = b.next(2);
    let mut pruned = s.pruned();
    assert!(pruned.coinbase.outputs.is_empty());
    let prep = b.chain.prepare(&pruned).expect("prepare");
    b.chain
        .finish(&mut pruned, &prep, &b.main, true)
        .expect("completed");
    assert_eq!(pruned, s);
    // A pruned share that still has miner outputs is malformed.
    let mut bad = s.clone();
    let prep = b.chain.prepare(&bad).expect("prepare");
    assert_eq!(
        b.chain.finish(&mut bad, &prep, &b.main, true),
        Err(Reject::Invalid("pruned coinbase with miner outputs"))
    );
    // A pruned share whose header committed to other outputs fails tx_root.
    let mut other = b.next(2);
    other.coinbase.outputs[0].value -= 1;
    fix_root(&mut other);
    let mut p = other.pruned();
    let prep = b.chain.prepare(&p).expect("prepare");
    assert_eq!(
        b.chain.finish(&mut p, &prep, &b.main, true),
        Err(Reject::Invalid("tx_root"))
    );
}

#[test]
fn uncles_are_included_and_credited() {
    let mut b = Builder::new(small_params());
    b.extend(5, 1, 30);
    // Two competing shares on the same parent; the first stored is the tip.
    let a = b.next(2);
    let c = b.next(3);
    let ida = a.id();
    let idc = c.id();
    assert!(b.accept(a).expect("a").new_tip);
    assert!(!b.accept(c).expect("c").new_tip, "equal cum: first stays");
    assert_eq!(b.tip().id, ida);
    b.ts += 30;
    // The next share includes the loser as an uncle.
    let side = b.next_side(4);
    assert_eq!(side.uncles, vec![idc]);
    let s = b.share_with(side.clone());
    let outs = s.miner_outputs().to_vec();
    b.accept(s).expect("with uncle");
    // pd 3 (the uncle) is paid.
    assert!(outs.iter().any(|o| o.pd == pd(3)));
    // Cumulative difficulty counts the uncle fully.
    let tip = b.tip();
    assert_eq!(side.cum_difficulty, tip.cum_difficulty);
    // The uncle cannot be included twice.
    b.ts += 30;
    let side = b.next_side(4);
    assert!(side.uncles.is_empty());
    let err = with_side(&mut b, |s| s.uncles = vec![idc]);
    assert_eq!(err, Err(Reject::Invalid("uncle already included")));
}

#[test]
fn retarget_follows_the_share_rate() {
    let mut b = Builder::new(small_params());
    b.extend(40, 1, 15);
    // Shares every 15 s at T_S = 30: difficulty about doubles over the window.
    let d = b.tip().difficulty;
    assert!(d > 100, "difficulty rose: {d}");
}

#[test]
fn sync_base_accepts_partial_context() {
    let mut src = Builder::new(small_params());
    let shares = src.extend(120, 1, 30);
    let mut dst = Builder::new(small_params());
    // Start at height 50: the base, then everything above.
    dst.chain.insert_base(shares[50].clone()).expect("base");
    for s in &shares[51..] {
        let mut s = s.clone();
        let prep = dst.chain.prepare(&s).expect("prepare");
        let h = s.side.side_height;
        // Complete from base + W_MAX + UNCLE_DEPTH + 2 on.
        assert_eq!(prep.complete, h >= 50 + 40 + 3 + 2, "height {h}");
        dst.chain
            .finish(&mut s, &prep, &dst.main, false)
            .expect("finish");
        dst.chain.insert(s, prep).expect("insert");
    }
    assert_eq!(dst.tip().id, src.tip().id);
    assert!(dst.chain.tip_complete());
    // A forged share below the reach still needs its proof of work (the caller's) and the
    // commitment.
    let mut forged = shares[60].clone();
    forged.side.salt[0] ^= 1;
    assert!(dst.chain.insert_base(forged).is_err());
}

#[test]
fn anti_spam_and_pruning() {
    let mut b = Builder::new(small_params());
    b.extend(30, 1, 10);
    let d = b.tip().difficulty;
    assert!(d > 200);
    assert!(b.chain.passes_anti_spam(d));
    assert!(b.chain.passes_anti_spam(d / 2 + 1));
    // Below half of every recent difficulty (the window still has the early 100s).
    assert!(b.chain.passes_anti_spam(50));
    assert!(!b.chain.passes_anti_spam(49));
    // Pruning keeps PRUNE_DEPTH + 1 shares of the main branch.
    b.extend(150, 1, 30);
    let depth = b.chain.params().prune_depth();
    assert_eq!(b.chain.len() as u64, depth + 1);
}

#[test]
fn window_limit_bounds_the_payees() {
    let mut b = Builder::new(small_params());
    for i in 0..30u8 {
        b.extend(1, i + 1, 30);
    }
    // With D_main = 1000 and K = 2 the window stops after ~20 shares of 100.
    b.main.d_main = U256::from(1000u64);
    let s = b.next(60);
    assert_eq!(s.miner_outputs().len(), 20);
    b.accept(s).expect("valid");
}

#[test]
fn window_summary_counts_own_contributions() {
    let d_main = U256::from(1_000_000_000_000u64);
    assert!(
        Builder::new(small_params())
            .chain
            .window_summary(d_main, |_| true)
            .is_none()
    );
    let mut b = Builder::new(small_params());
    b.extend(10, 1, 30);
    b.extend(10, 2, 30);
    // A window larger than the chain: every share, back to the first one.
    let s = b
        .chain
        .window_summary(d_main, |p| *p == pd(2))
        .expect("window");
    assert_eq!((s.shares, s.entries, s.own_entries), (20, 20, 10));
    assert!(s.own_weight > U256::ZERO && s.own_weight < s.weight);
    assert_eq!(s.span_secs, 19 * 30);
    // A window of one share (K · D_main is below one share's weight).
    let s = b
        .chain
        .window_summary(U256::from(1u8), |p| *p == pd(2))
        .expect("window");
    assert_eq!((s.shares, s.entries, s.own_entries), (1, 1, 1));
    assert_eq!((s.own_weight, s.span_secs), (s.weight, 0));
}

/// A branch of `n` shares on `fork`, `dt` seconds apart from `t0`, paying `pdb`; whether each
/// became the tip.
fn branch(b: &mut Builder, fork: [u8; 48], n: u64, t0: u64, dt: u64, pdb: u8) -> Vec<bool> {
    let mut parent = fork;
    let mut tips = Vec::new();
    for i in 0..n {
        b.salt = b.salt.wrapping_add(1);
        let side = b
            .chain
            .side_on(&parent, pd(pdb), [b.salt; 16])
            .expect("side on the branch");
        b.ts = t0 + dt * (i + 1);
        let s = b.share_with(side);
        parent = s.id();
        tips.push(b.accept(s).expect("valid branch share").new_tip);
    }
    tips
}

#[test]
fn deep_branches_need_plausible_timestamps() {
    let mut b = Builder::new(small_params());
    let shares = b.extend(20, 1, 30);
    let main_tip = b.tip().id;
    let fork = shares[9].id();
    let t_fork = shares[9].header.timestamp;
    // 12 shares forked 10 deep, 1 s apart: more cumulative difficulty, implausible timing.
    let tips = branch(&mut b, fork, 12, t_fork, 1, 5);
    assert!(
        tips.iter().all(|t| !t),
        "the compressed branch never becomes the tip"
    );
    assert_eq!(b.tip().id, main_tip);
    // The same depth with timestamps 30 s apart becomes the tip once it has more work.
    let tips = branch(&mut b, fork, 12, t_fork, 30, 6);
    assert!(tips.iter().any(|t| *t), "a plausible branch wins");
    assert_ne!(b.tip().id, main_tip);
}

#[test]
fn a_forged_sync_base_gains_only_its_own_work() {
    let mut b = Builder::new(small_params());
    b.extend(20, 1, 30);
    let tip = b.tip();
    // A share claiming an enormous cumulative difficulty on an unknown parent.
    let side = b.next_side(9);
    let mut forged = b.share_with(side);
    forged.side.parent = [0x55; 48];
    forged.side.side_height = 1_000_000;
    forged.side.cum_difficulty = u128::MAX / 2;
    forged.coinbase.extra_nonce = forged.side.extra_nonce(b.chain.consensus_id());
    common::fix_root(&mut forged);
    let r = b
        .chain
        .insert_base(forged.clone())
        .expect("stored as a base");
    assert!(
        !r.new_tip,
        "claimed cumulative difficulty is not checked work"
    );
    assert_eq!(b.tip().id, tip.id);
    assert_eq!(b.chain.len(), 21, "nothing pruned");
    // Below the minimum difficulty a base is refused outright.
    let mut weak = forged.clone();
    weak.side.difficulty = 1;
    weak.side.salt[0] ^= 1;
    weak.coinbase.extra_nonce = weak.side.extra_nonce(b.chain.consensus_id());
    common::fix_root(&mut weak);
    assert_eq!(
        b.chain.insert_base(weak),
        Err(Reject::Invalid("difficulty below the minimum"))
    );
}
