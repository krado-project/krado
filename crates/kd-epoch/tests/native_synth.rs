//! Synthetic epochs of every shape replay without errors, and the native model refuses each
//! violated transition rule (04 §4.5.2, D87; one invalid datum each). Transactions here carry
//! no proof (the witness-free check does not decode proofs; `native_txs.rs` replays real
//! ones).

mod native_util;

use kd_consensus::crypto::PoseidonCrypto;
use kd_epoch::native::model::{Check, Options, check, replay_with};
use kd_epoch::native::synth::{
    EpochBuilder, SynthBlock, digest, genesis_start, synthetic_start, testkit_tx_unproven, wide,
};
use kd_epoch::native::{EpochData, StartState};
use native_util::{check_replay, reject};

const MINER: u64 = 2_000_000;

/// Epoch 0 of 64 blocks from genesis: coinbases of 0, 1, 2, 3, 70 and 130 outputs, payee
/// groups `k_h = 1 … 4` (zero shares, groups without miner outputs), `|extra_nonce| = 64`, and
/// the 70-output coinbase of block 1 maturing in block 61.
fn genesis_epoch() -> EpochData {
    let mut e = EpochBuilder::new(0, 64, 100, genesis_start());
    e.fill(|h| match h {
        1 => {
            let mut b = SynthBlock::miner(h, MINER)
                .payee_group(10, 1, 7)
                .payee_group(11, 2, 0)
                .payee_group(12, 3, 100)
                .payee_group(13, 60, 6000);
            b.coinbase
                .extend((0..3).map(|k| (digest(500 + k), 1_000_000 + k)));
            assert_eq!(b.coinbase.len(), 70);
            b
        }
        2 => SynthBlock::default(),
        3 => SynthBlock::miner(h, MINER),
        4 => {
            let mut b = SynthBlock::miner(h, MINER);
            b.coinbase.push((digest(44), 1_000_000));
            b
        }
        5 => {
            let mut b = SynthBlock::miner(h, MINER);
            b.coinbase.push((digest(45), 1_000_000));
            b.coinbase.push((digest(46), u64::MAX / 2));
            b
        }
        6 => SynthBlock::default().payee_group(16, 2, 9),
        7 => SynthBlock::miner(h, MINER)
            .payee_group(17, 3, 0)
            .payee_group(18, 1, 0),
        8 => SynthBlock::default()
            .payee_group(19, 1, 1)
            .payee_group(20, 2, 2)
            .payee_group(21, 3, 3),
        9 => SynthBlock {
            coinbase: (0..130).map(|k| (digest(900 + k), 1_000_000 + k)).collect(),
            ..SynthBlock::default()
        },
        10 => SynthBlock {
            extra_nonce_len: 64,
            ..SynthBlock::miner(h, MINER)
        },
        _ => SynthBlock::miner(h, MINER + h),
    });
    e.build().expect("genesis epoch")
}

/// Epoch 4 of 20 blocks after a synthetic start at 79 whose queue holds the pending outputs of
/// blocks 20 … 79 (`j mod 4` outputs, 70 for block 25).
fn start_79() -> StartState {
    synthetic_start(79, 10, 5, |j| {
        if j == 25 {
            70
        } else {
            usize::try_from(j % 4).expect("small")
        }
    })
    .expect("start")
}

fn pending_epoch() -> EpochData {
    let mut e = EpochBuilder::new(4, 20, 100, start_79());
    e.fill(|h| {
        if h == 90 {
            SynthBlock::miner(h, MINER).payee_group(30, 4, 1000)
        } else {
            SynthBlock::miner(h, MINER)
        }
    });
    e.build().expect("pending epoch")
}

#[test]
fn genesis_epoch_of_every_coinbase_shape_replays() {
    let data = genesis_epoch();
    let (r, stats) = check_replay(&data);
    assert_eq!(stats.matured, 70 + 1); // blocks 1 (70) and 3 (1) mature in 61 and 63
    let outs: usize = data.blocks.iter().map(|b| b.coinbase.len()).sum();
    assert_eq!(stats.outs, outs as u64);
    assert!(stats.templates[3] >= 4, "CL leaves: {:?}", stats.templates);
    // Block 1: groups 1, 2, 3 and its miner outputs; block 7: group 1 and the miner; block 8:
    // groups 1, 2.
    assert_eq!(stats.advances, 4 + 2 + 2);
    assert_eq!(r.final_height, 63);
}

#[test]
fn epoch_with_a_pending_queue_replays() {
    let data = pending_epoch();
    let (_, stats) = check_replay(&data);
    let want: u64 = (20..40u64).map(|j| if j == 25 { 70 } else { j % 4 }).sum();
    assert_eq!(stats.matured, want);
    assert!(stats.templates[3] >= 1);
}

#[test]
fn rules_switched_off_give_the_violating_witnesses() {
    let mut data = pending_epoch();
    data.records.get_mut(&85).expect("rec").fees += 1;
    reject(&data, "fees_h");
    let opts = Options {
        unchecked: vec![Check::Fees],
    };
    let mut leaves = 0;
    replay_with(&data, &opts, &mut |_| {
        leaves += 1;
        Ok(())
    })
    .expect("unchecked replay");
    assert!(leaves > 0);
}

fn with(data: &EpochData, f: impl FnOnce(&mut EpochData)) -> EpochData {
    let mut d = data.clone();
    f(&mut d);
    d
}

#[test]
fn coinbase_and_close_rules_are_enforced() {
    let g = genesis_epoch();
    check(&g).expect("valid");
    let idx = |h: u64| usize::try_from(h - 1).expect("index");
    // n_out > MAX_COINBASE_OUTPUTS.
    reject(
        &with(&g, |d| {
            let b = &mut d.blocks[idx(9)];
            b.coinbase = (0..1025).map(|k| (digest(k), 1_000_000)).collect();
        }),
        "coinbase outputs > MAX_COINBASE_OUTPUTS",
    );
    // Payee groups: a group fewer than k_h (skipped group), an empty group, a group of 129,
    // sizes beyond the outputs (g > k_h), a payout mismatch (with and without miner outputs).
    reject(
        &with(&g, |d| {
            d.blocks[idx(8)].payee_counts.pop();
        }),
        "payee groups, k_h = 3",
    );
    reject(
        &with(&g, |d| d.blocks[idx(7)].payee_counts[1] = 0),
        "payee group sizes",
    );
    reject(
        &with(&g, |d| {
            d.blocks[idx(9)].payee_counts = vec![129];
            let s = d.blocks[idx(9)].coinbase[..129].iter().map(|o| o.1).sum();
            d.records.get_mut(&9).expect("rec").payouts = vec![s];
        }),
        "payee group sizes",
    );
    reject(
        &with(&g, |d| d.blocks[idx(6)].payee_counts = vec![3]),
        "payee group sizes",
    );
    reject(
        &with(&g, |d| d.records.get_mut(&7).expect("rec").payouts[0] = 1),
        "payee group 0 closed",
    );
    reject(
        &with(&g, |d| d.records.get_mut(&6).expect("rec").payouts[0] += 1),
        "payee groups incomplete at Close",
    );
    reject(
        &with(&g, |d| {
            d.blocks[idx(6)].coinbase.clear();
        }),
        "payee group sizes [2] invalid for 0 outputs",
    );
    // A miner output below MIN_COINBASE_OUTPUT.
    reject(
        &with(&g, |d| d.blocks[idx(3)].coinbase[0].1 = 999_999),
        "MIN_COINBASE_OUTPUT",
    );
    // Close against the record: fees, cb_total, W', |extra_nonce|, R_h.
    reject(
        &with(&g, |d| d.records.get_mut(&3).expect("rec").fees = 1),
        "fees_h",
    );
    reject(
        &with(&g, |d| d.records.get_mut(&3).expect("rec").cb_total += 1),
        "cb_total(h)",
    );
    reject(
        &with(&g, |d| d.records.get_mut(&3).expect("rec").w_prime += 1),
        "W'_h",
    );
    reject(
        &with(&g, |d| d.blocks[idx(10)].extra_nonce_len = 65),
        "|extra_nonce| = 65 > 64",
    );
    reject(
        &with(&g, |d| {
            let other = d.records[&4].state_root;
            d.records.get_mut(&3).expect("rec").state_root = other;
        }),
        "R_h differs",
    );
    // Data shape: a missing record, a wrong height, an inconsistent start state.
    reject(
        &with(&g, |d| {
            d.records.remove(&30);
        }),
        "header record missing",
    );
    reject(&with(&g, |d| d.blocks[idx(5)].height = 99), "has height 99");
    reject(
        &with(&g, |d| d.start.sigma.note_count += 1),
        "start σ does not match",
    );
}

/// Epoch 4 (`s = 80`) with `ANCHOR_WINDOW = 10` from `start`: a 2→2 transaction in block 81
/// anchored at 72 (tier 0, `F_min = 2`) and an 8→2 one in block 83 anchored at 74 (tier 1,
/// `F_min = 1`).
fn tx_builder(start: StartState) -> EpochBuilder {
    let (t1, _) = testkit_tx_unproven(1, 2, 0, 2, 72).expect("tx");
    let (t2, _) = testkit_tx_unproven(2, 8, 1, 1, 74).expect("tx");
    let mut e = EpochBuilder::new(4, 20, 10, start);
    e.anchor(72, t1.statement.root, 2);
    e.anchor(74, t2.statement.root, 1);
    e.fill(|h| {
        let mut b = SynthBlock::miner(h, MINER);
        match h {
            81 => b.txs.push(t1.clone()),
            83 => b.txs.push(t2.clone()),
            _ => {}
        }
        b
    });
    e
}

fn tx_epoch() -> EpochData {
    tx_builder(start_79()).build().expect("tx epoch")
}

#[test]
fn transaction_rules_are_enforced() {
    let d = tx_epoch();
    let (n, count) = check_replay_unproven(&d);
    assert_eq!(n, count);
    // 2.1: the anchor window at both ends (72 < 83 − 10; a = h), σ_a, root.
    reject(
        &with(&d, |d| {
            // A copy of the transaction of block 81 in block 83 (window [73, 82]).
            let t = d.blocks[1].txs[0].clone();
            d.blocks[3].txs.insert(0, t);
        }),
        "anchor 72 outside",
    );
    reject(
        &with(&d, |d| d.blocks[1].txs[0].anchor_height = 81),
        "anchor 81 outside",
    );
    reject(
        &with(&d, |d| {
            d.anchor_sigmas.get_mut(&72).expect("σ").nf_count += 1
        }),
        "σ_a does not hash",
    );
    reject(
        &with(&d, |d| d.blocks[1].txs[0].statement.root = wide(1)),
        "statement root differs",
    );
    // 2.3: pool id.
    reject(
        &with(&d, |d| d.blocks[1].txs[0].statement.pool_id = 2),
        "pool_id 2",
    );
    // 2.2: tier, kind bits, F_min (also beyond 2^64 / the upper limbs).
    reject(
        &with(&d, |d| d.blocks[1].txs[0].fee_tier = 1),
        "implied fee",
    );
    reject(
        &with(&d, |d| d.blocks[1].txs[0].fee_tier = 4),
        "no implied fee < 2^64 for tier 4",
    );
    reject(
        &with(&d, |d| d.blocks[1].txs[0].first_contact[1] = true),
        "implied fee",
    );
    reject(
        &with(&d, |d| d.records.get_mut(&72).expect("rec").f_min = 3),
        "implied fee",
    );
    reject(
        &with(&d, |d| {
            d.records.get_mut(&72).expect("rec").f_min = 1 << 100
        }),
        "no implied fee < 2^64",
    );
    // 2.4: a nullifier spent before the epoch, in an earlier block, twice in the block, zero;
    // shapes.
    let mut start = start_79();
    let c = PoseidonCrypto;
    let nf = d.blocks[3].txs[0].statement.nullifiers[5];
    let mut delta = start.nullifiers.begin();
    start.nullifiers.insert(&mut delta, &nf).expect("fresh");
    let _ = start.nullifiers.commit(&c, delta);
    start.sigma.nf_root = start.nullifiers.root();
    start.sigma.nf_count = start.nullifiers.count();
    let e = tx_builder(start).build().expect_err("double spend");
    assert!(e.to_string().contains("nullifier already spent"), "{e}");
    reject(
        &with(&d, |d| {
            let t = d.blocks[1].txs[0].clone();
            d.blocks[2].txs.push(t);
        }),
        "nullifier already spent",
    );
    reject(
        &with(&d, |d| {
            let t = d.blocks[1].txs[0].clone();
            d.blocks[1].txs.push(t);
        }),
        "duplicate nullifier within the block",
    );
    reject(
        &with(&d, |d| d.blocks[1].txs[0].statement.nullifiers[1] = [0; 32]),
        "zero nullifier",
    );
    reject(
        &with(&d, |d| {
            d.blocks[1].txs[0].statement.nullifiers.pop();
        }),
        "transaction with 1 inputs",
    );
    // Fees enter the record: moving a transaction's fee changes fees_h.
    reject(
        &with(&d, |d| d.records.get_mut(&81).expect("rec").fees -= 1),
        "fees_h",
    );
}

/// `check` of an epoch with unproven transactions: `(n, n)` from `check` and `leaf_count`.
fn check_replay_unproven(d: &EpochData) -> (u64, u64) {
    let r = check(d).expect("valid");
    (r.n, kd_epoch::native::leaf_count(d))
}

/// The aggregator overlay's manifest (`kd_agg_net::Manifest`) built from the model: same
/// leaves, and the model's `D_j` at the overlay's cut points.
#[test]
fn overlay_manifest_from_the_model() {
    use kd_agg_net::manifest::Digest12;
    use kd_agg_net::packing::{self as agg, BlockDesc, TxShape, Unit};
    use kd_epoch::native::model::block_units;
    use kd_epoch::statement::digest_bytes;

    struct Input {
        data: EpochData,
        descs: Vec<BlockDesc>,
        boundaries: Vec<Digest12>,
        cuts: Vec<u32>,
    }
    impl kd_agg_net::EpochInput for Input {
        fn epoch(&self) -> u64 {
            self.data.epoch
        }
        fn last_block_id(&self) -> [u8; 32] {
            self.data.records[&self.data.last()].block_id
        }
        fn p_e(&self) -> Digest12 {
            let p = kd_epoch::native::RecordTree::new(&self.data)
                .expect("P_E")
                .root();
            Digest12::new(digest_bytes(&p)).expect("canonical")
        }
        fn blocks(&self) -> &[BlockDesc] {
            &self.descs
        }
        fn boundary_digests(&self, _: &[Unit], cuts: &[u32]) -> Result<Vec<Digest12>, String> {
            if cuts != self.cuts.as_slice() {
                return Err("cut points differ from packing v1 of the model".into());
            }
            Ok(self.boundaries.clone())
        }
    }
    for data in [genesis_epoch(), pending_epoch(), tx_epoch()] {
        let r = check(&data).expect("valid");
        let units = block_units(&data);
        let descs: Vec<BlockDesc> = data
            .blocks
            .iter()
            .zip(&units)
            .map(|(b, u)| BlockDesc {
                height: b.height,
                n_matured: u32::try_from(u.n_matured).expect("small"),
                txs: b
                    .txs
                    .iter()
                    .map(|t| {
                        if t.statement.nullifiers.len() == 8 {
                            TxShape::EightToTwo
                        } else {
                            TxShape::TwoToTwo
                        }
                    })
                    .collect(),
                n_coinbase_out: u32::try_from(b.coinbase.len()).expect("small"),
            })
            .collect();
        let leaves = kd_epoch::native::packing::pack(&units);
        let mut cuts = vec![0u32];
        cuts.extend(
            leaves
                .iter()
                .map(|l| u32::try_from(l.first_unit + l.n_units).expect("small")),
        );
        let input = Input {
            boundaries: r
                .boundaries
                .iter()
                .map(|d| Digest12::new(digest_bytes(d)).expect("canonical"))
                .collect(),
            data,
            descs,
            cuts,
        };
        let m = kd_agg_net::Manifest::build(&input).expect("manifest");
        assert_eq!(m.leaves().len() as u64, r.n);
        assert_eq!(m.boundaries(), input.boundaries.as_slice());
        for (l, t) in m.leaves().iter().zip(&r.templates) {
            assert_eq!(l.template.as_u8(), u8::try_from(t.index()).expect("small"));
        }
        let _ = agg::cut_points(m.leaves());
    }
}
