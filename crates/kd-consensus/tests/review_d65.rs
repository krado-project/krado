//! Adversarial tests from the review of the D65 native code: the nullifier IMT under random
//! insertions and reorgs (against a naive root and `from_leaves`, with exact undo), a
//! maximum-economics header chain claiming every epoch as early as possible (D82 bounds, exact
//! undo), and `Econ::derive` on arbitrary header field values (no panic with overflow checks
//! on).
#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::econ::Econ;
use kd_consensus::imt::{NfError, NfLeaf, NullifierTree, empty_roots};
use kd_consensus::params::Params;
use kd_consensus::state::genesis_block;
use kd_core::field::P;
use kd_core::tree::Compress;
use kd_core::types::{Digest, Header, WideDigest};
use proptest::prelude::*;
use ruint::aliases::U256;

fn nf(elems: [u32; 8]) -> Digest {
    let mut d = [0u8; 32];
    for (c, e) in d.chunks_exact_mut(4).zip(elems) {
        c.copy_from_slice(&e.to_le_bytes());
    }
    d
}

fn naive_root(c: &PoseidonCrypto, leaves: &[NfLeaf]) -> WideDigest {
    let e = empty_roots(c);
    let mut level: Vec<WideDigest> = leaves.iter().map(|l| l.hash(c)).collect();
    for k in 0..40 {
        let mut next = Vec::new();
        for p in level.chunks(2) {
            next.push(c.h2(&p[0], p.get(1).unwrap_or(&e[k])));
        }
        if next.is_empty() {
            next.push(e[k + 1]);
        }
        level = next;
    }
    level[0]
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 11
    }
    fn elem(&mut self) -> u32 {
        // Bias towards edge values.
        match self.next() % 8 {
            0 => 0,
            1 => P - 1,
            2 => 1,
            _ => (self.next() % u64::from(P)) as u32,
        }
    }
}

#[test]
fn imt_stress_with_reorgs() {
    let c = PoseidonCrypto;
    let mut t = NullifierTree::new(&c);
    let mut rng = Rng(42);
    let mut history: Vec<(NullifierTree, kd_consensus::imt::NfUndo)> = Vec::new();
    let mut steps = 0u32;
    while t.count() < 9000 && steps < 3000 {
        steps += 1;
        let r = rng.next() % 10;
        if r == 0 && !history.is_empty() {
            // Reorg: undo 1..8 blocks.
            let depth = 1 + (rng.next() % 8) as usize;
            for _ in 0..depth {
                if let Some((before, u)) = history.pop() {
                    t.undo(&c, u);
                    assert_eq!(t, before, "undo exact at step {steps}");
                }
            }
            continue;
        }
        let n = match rng.next() % 5 {
            0 => 0,
            1 => 1,
            2 => 64,
            _ => (rng.next() % 40) as usize,
        };
        let mut d = t.begin();
        let mut inserted = 0;
        for _ in 0..n {
            let mut e = [0u32; 8];
            for x in &mut e {
                *x = rng.elem();
            }
            if rng.next().is_multiple_of(7) && t.count() > 2 {
                // Re-insert an existing value: must fail as spent.
                let i = rng.next() % t.count();
                let v = t.leaf(i).expect("leaf").value;
                let r = t.insert(&mut d, &v);
                if v == [0; 32] {
                    assert_eq!(r, Err(NfError::Zero));
                } else {
                    assert_eq!(r, Err(NfError::Spent));
                }
                continue;
            }
            let v = nf(e);
            match t.insert(&mut d, &v) {
                Ok(()) => inserted += 1,
                Err(NfError::Zero) => assert_eq!(v, [0; 32]),
                Err(NfError::Spent) => assert!(t.contains(&v)),
                Err(NfError::Duplicate) => {}
                Err(e) => panic!("{e:?}"),
            }
        }
        let root = t.finish(&c, &mut d);
        let before = t.clone();
        let u = t.commit(&c, d);
        assert_eq!(t.root(), root);
        assert_eq!(t.count(), before.count() + inserted);
        if steps.is_multiple_of(25) {
            assert_eq!(
                root,
                naive_root(&c, t.leaves()),
                "naive root at step {steps}"
            );
            let rebuilt = NullifierTree::from_leaves(&c, t.leaves().to_vec()).expect("valid");
            assert_eq!(rebuilt, t, "from_leaves equals incremental at step {steps}");
        }
        history.push((before, u));
    }
    assert_eq!(t.root(), naive_root(&c, t.leaves()));
    let rebuilt = NullifierTree::from_leaves(&c, t.leaves().to_vec()).expect("valid");
    assert_eq!(rebuilt, t);
    while let Some((before, u)) = history.pop() {
        t.undo(&c, u);
        assert_eq!(t, before);
    }
    eprintln!("imt stress: {steps} steps");
}

fn genesis(params: &Params) -> (Econ, Header) {
    let c = PoseidonCrypto;
    let (h, _) = genesis_block(params, &c, [0; 32]);
    let id = kd_core::ids::block_id(&h);
    (Econ::genesis(params, &c, &h, &id).expect("genesis"), h)
}

fn header_at(prev: &Header, weight: u64, fees: u128, generated: u128, ep: u64) -> Header {
    Header {
        height: prev.height + 1,
        timestamp: prev.timestamp + 120,
        prev_id: kd_core::ids::block_id(prev),
        tx_root: [0; 32],
        witness_root: [0; 32],
        state_root: [0; 48],
        epoch_root: [0; 32],
        weight,
        fees,
        generated,
        epochs_proven: ep,
        nonce: 0,
    }
}

/// A maximum-fee, maximum-generated chain that claims every epoch as early as possible; every
/// header must pass derive, the D82 bounds must hold, and undo must be exact.
#[test]
fn econ_max_chain_bounds_and_undo() {
    let params = Params::devnet();
    let c = PoseidonCrypto;
    let (mut econ, g) = genesis(&params);
    let mut prev = g;
    let mut stack = Vec::new();
    let mut max_cb: u128 = 0;
    for _ in 0..600 {
        let h = prev.height + 1;
        let (_, m_s) = econ.medians(&params);
        let g_now = econ.generated();
        // Claim as many epochs as allowed.
        let mut ep = econ.epochs_proven();
        let mut weight_cap = 2 * m_s;
        if h < params.slow_start {
            weight_cap = weight_cap.min(params.full_reward_zone);
        }
        loop {
            let next = ep + 1;
            let k = next - econ.epochs_proven();
            if k as usize > params.max_epoch_proofs_per_block {
                break;
            }
            let last = (ep + 1) * params.epoch_len - 1;
            if last + params.epoch_min_depth > h {
                break;
            }
            if k * params.epoch_proof_weight + 16 * 300 > weight_cap {
                break;
            }
            ep = next;
        }
        let k = ep - econ.epochs_proven();
        let weight = (k * params.epoch_proof_weight + 16 * 300)
            .max(m_s + 1)
            .min(weight_cap);
        let fees = g_now;
        let e = econ
            .economics(&params, weight, fees, ep)
            .expect("economics");
        // generated = g + agg + payouts + miner_cap − fees − claimed (the maximum).
        let gmax = U256::from(e.g) + U256::from(e.agg) + U256::from(e.payout_sum()) + e.miner_cap
            - U256::from(fees)
            - e.claimed;
        let generated = u128::try_from(gmax).expect("G fits");
        let hd = header_at(&prev, weight, fees, generated, ep);
        let id = kd_core::ids::block_id(&hd);
        let d = econ.derive(&params, &c, &hd, &id).expect("derive max");
        max_cb = max_cb.max(d.cb_total);
        // One more than the maximum must fail.
        let bad = header_at(&prev, weight, fees, generated + 1, ep);
        assert!(
            econ.derive(&params, &c, &bad, &kd_core::ids::block_id(&bad))
                .is_err()
        );
        let before = econ.clone();
        let u = econ.commit(&params, &c, &hd, &d);
        stack.push((before, u));
        prev = hd;
    }
    eprintln!(
        "econ max chain: G = {} (2^{}), max cb_total 2^{}, epochs_proven {}",
        econ.generated(),
        128 - econ.generated().leading_zeros(),
        128 - max_cb.leading_zeros(),
        econ.epochs_proven()
    );
    assert!(econ.epochs_proven() > 20);
    while let Some((before, u)) = stack.pop() {
        econ.undo(u);
        assert_eq!(econ, before, "econ undo exact");
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4000, .. ProptestConfig::default() })]
    /// Arbitrary header field values never panic (debug build: overflow checks on).
    #[test]
    fn econ_derive_never_panics(
        n in 0usize..40,
        weight in prop_oneof![any::<u64>(), 0u64..9_000_000, Just(u64::MAX)],
        fees in prop_oneof![any::<u128>(), Just(0u128), Just(u128::MAX)],
        generated in prop_oneof![any::<u128>(), Just(u128::MAX), 0u128..(1u128 << 70)],
        ep in prop_oneof![any::<u64>(), 0u64..8, Just(u64::MAX)],
    ) {
        let params = Params::devnet();
        let c = PoseidonCrypto;
        let (mut econ, g) = genesis(&params);
        let mut prev = g;
        // n honest empty blocks first.
        for _ in 0..n {
            let e = econ.economics(&params, 5000, 0, econ.epochs_proven()).expect("e");
            let gmax = U256::from(e.g) + U256::from(e.agg) + e.miner_cap - e.claimed;
            let hd = header_at(&prev, 5000, 0, u128::try_from(gmax).unwrap(), econ.epochs_proven());
            let d = econ.derive(&params, &c, &hd, &kd_core::ids::block_id(&hd)).expect("honest");
            econ.commit(&params, &c, &hd, &d);
            prev = hd;
        }
        let hd = header_at(&prev, weight, fees, generated, ep);
        let _ = econ.derive(&params, &c, &hd, &kd_core::ids::block_id(&hd));
    }
}
