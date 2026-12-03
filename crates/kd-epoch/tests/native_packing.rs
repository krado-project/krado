//! Packing v1 (04 §4.5.3) as the native model uses it (`kd_consensus::packing`, re-exported by
//! `kd_epoch::native::packing`): the greedy template rule on hand-made unit sequences, the
//! streaming packer against the rule applied literally, and `n(E)`; and a differential test
//! against the aggregator overlay's packing (`kd_agg_net::packing`, which derives the
//! manifest's leaf boundaries) on random and edge-case streams.

use kd_core::types::Shape;
use kd_epoch::native::packing::{
    BlockUnits, LeafDesc, PackTemplate as Template, Packer, UnitKind, leaf_count, pack, unit_stream,
};

use Template::{Bl, Cl, L2, L8};
use UnitKind::{B, C, T2, T8};

/// The packing the consensus code computes.
fn consensus_pack(blocks: &[BlockUnits]) -> Vec<LeafDesc> {
    pack(blocks)
}

/// The greedy rule applied literally to a materialised unit sequence (test reference).
fn pack_units(units: &[UnitKind]) -> Vec<LeafDesc> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < units.len() {
        let r = units[pos..].iter().take_while(|u| **u == B).count();
        let v = units.get(pos + r).copied();
        let template = if r >= 3 {
            Bl
        } else if v == Some(T2) {
            L2
        } else if v == Some(T8) {
            L8
        } else if r >= 1 {
            Bl
        } else {
            Cl
        };
        let start = pos;
        for s in template.slots() {
            if units.get(pos) == Some(s) {
                pos += 1;
            }
        }
        assert!(pos > start, "every leaf receives a unit");
        out.push(LeafDesc {
            template,
            first_unit: start as u64,
            n_units: (pos - start) as u64,
        });
    }
    out
}

/// A unit sequence and its expected leaves `(template, units)`.
type Case = (Vec<UnitKind>, Vec<(Template, u64)>);

fn shape(leaves: &[LeafDesc]) -> Vec<(Template, u64)> {
    leaves.iter().map(|l| (l.template, l.n_units)).collect()
}

fn units(s: &[(UnitKind, usize)]) -> Vec<UnitKind> {
    s.iter()
        .flat_map(|&(k, n)| std::iter::repeat_n(k, n))
        .collect()
}

fn blk(n_matured: u64, txs: &[UnitKind], n_out: u64) -> BlockUnits {
    BlockUnits {
        n_matured,
        shapes: txs
            .iter()
            .map(|k| {
                if *k == T8 {
                    Shape::EightToTwo
                } else {
                    Shape::TwoToTwo
                }
            })
            .collect(),
        n_out,
    }
}

#[test]
fn greedy_rule_on_hand_made_sequences() {
    let cases: Vec<Case> = vec![
        // L2 pairing: B, (B inactive), T2, (B inactive), T2, B.
        (vec![B, T2, T2, B], vec![(L2, 4)]),
        // L2 with one T2 before a T8: the L2 stops at the T8, which gets an L8.
        (vec![B, T2, T8, B], vec![(L2, 2), (L8, 2)]),
        // L2 with one T2 before a B: B, T2, B, (T2 inactive), B.
        (vec![B, T2, B, B, B], vec![(L2, 4), (Bl, 1)]),
        // L2 with one T2 before C units: the coinbase units go to a CL.
        (vec![B, T2, C, C, B], vec![(L2, 2), (Cl, 2), (Bl, 1)]),
        // L2 from a transaction at the head (r = 0).
        (vec![T2, T2, B], vec![(L2, 3)]),
        // L8: B, (B inactive), T8, B.
        (vec![B, T8, B], vec![(L8, 3)]),
        (vec![B, B, T8, B, B], vec![(L8, 5)]),
        (vec![T8, T8, B], vec![(L8, 1), (L8, 2)]),
        // BL with r ≥ 3 takes the B run (≤ 32), even before a transaction.
        (vec![B, B, B, T2, B], vec![(Bl, 3), (L2, 2)]),
        (units(&[(B, 40)]), vec![(Bl, 32), (Bl, 8)]),
        // BL with r ∈ {1, 2} and no transaction after the run.
        (vec![B, C, B], vec![(Bl, 1), (Cl, 1), (Bl, 1)]),
        (vec![B, B, C, B], vec![(Bl, 2), (Cl, 1), (Bl, 1)]),
        (vec![B, B], vec![(Bl, 2)]),
        (vec![B], vec![(Bl, 1)]),
        // CL runs longer than 64.
        (
            units(&[(B, 1), (C, 130), (B, 1)]),
            vec![(Bl, 1), (Cl, 64), (Cl, 64), (Cl, 2), (Bl, 1)],
        ),
        // L2 then L2 with r = 2 heads.
        (
            vec![B, B, T2, B, T2, B, B, T2, T2, B],
            vec![(L2, 6), (L2, 4)],
        ),
    ];
    for (seq, want) in cases {
        let got = pack_units(&seq);
        assert_eq!(shape(&got), want, "sequence {seq:?}");
        // Consecutive, non-empty, covering.
        let mut at = 0;
        for l in &got {
            assert_eq!(l.first_unit, at);
            assert!(l.n_units >= 1);
            at += l.n_units;
        }
        assert_eq!(at, seq.len() as u64);
        // The streaming packer agrees when fed unit by unit.
        let mut p = Packer::recording();
        // `Packer` starts with the opening B; feed the rest.
        if seq.first() == Some(&B) {
            for &k in &seq[1..] {
                p.push(k, 1);
            }
            assert_eq!(p.finish_leaves(), got, "streaming {seq:?}");
        }
    }
}

#[test]
fn blocks_to_units_first_and_last_b() {
    // The stream starts with the B of Open(s(E)) and ends with the B of Close(last(E)).
    let blocks = vec![blk(0, &[T2, T2], 1), blk(5, &[T8], 4)];
    assert_eq!(
        unit_stream(&blocks),
        vec![B, T2, T2, B, C, C, C, T8, C, C, B]
    );
    let leaves = consensus_pack(&blocks);
    assert_eq!(
        shape(&leaves),
        vec![(L2, 4), (Cl, 3), (L8, 1), (Cl, 2), (Bl, 1)]
    );
    assert_eq!(leaf_count(&blocks), 5);
    // An epoch of empty blocks: EPOCH_LEN + 1 B units in BL leaves of 32.
    let empty: Vec<_> = (0..720).map(|_| blk(1, &[], 1)).collect();
    assert_eq!(unit_stream(&empty).len(), 721);
    assert_eq!(leaf_count(&empty), 23);
    assert!(consensus_pack(&empty).iter().all(|l| l.template == Bl));
    // Coinbases of 0, 1, 2 outputs and maturity lists of ≤ 2 stay inline.
    let small = vec![blk(2, &[], 0), blk(1, &[], 2), blk(0, &[], 1)];
    assert_eq!(unit_stream(&small), vec![B, B, B, B]);
    assert_eq!(shape(&consensus_pack(&small)), vec![(Bl, 4)]);
}

/// P2Pool blocks (`docs/design/p2pool.md` §5.2, §12.2): a coinbase of 257 miner outputs puts
/// 255 `C` units in its block and 255 more in the block `COINBASE_MATURITY` later, i.e. 4 `CL`
/// leaves each (64 + 64 + 64 + 63), 8 per P2Pool block; each `C` run also cuts the `B` run
/// around it, which costs up to one extra `BL` leaf per run.
#[test]
fn p2pool_blocks_of_257_outputs() {
    const CM: usize = 60;
    // An epoch of 720 blocks with one output each (maturing one each), and P2Pool blocks at
    // the given offsets.
    let epoch = |pool: &[usize]| -> Vec<BlockUnits> {
        let out = |j: usize| if pool.contains(&j) { 257 } else { 1 };
        (0..720)
            .map(|j| {
                let matured = if j >= CM { out(j - CM) } else { 1 };
                blk(matured, &[], out(j))
            })
            .collect()
    };
    let count = |blocks: &[BlockUnits], t: Template| {
        consensus_pack(blocks)
            .iter()
            .filter(|l| l.template == t)
            .count()
    };
    let base = epoch(&[]);
    assert_eq!(leaf_count(&base), 23);
    // `B` runs of 1 + p, 60 and 660 − p units.
    for (p, bl) in [(0usize, 1 + 2 + 21), (31, 1 + 2 + 20), (100, 4 + 2 + 18)] {
        let e = epoch(&[p]);
        assert_eq!(count(&e, Cl), 8, "P2Pool block at {p}");
        assert_eq!(count(&e, Bl), bl, "P2Pool block at {p}");
        assert_eq!(leaf_count(&e), 8 + bl as u64);
        let cl: Vec<u64> = consensus_pack(&e)
            .iter()
            .filter(|l| l.template == Cl)
            .map(|l| l.n_units)
            .collect();
        assert_eq!(cl, vec![64, 64, 64, 63, 64, 64, 64, 63]);
    }
    // The design's per-day bound (§5.3: ≈ 5 760 outputs/day ≈ 22.4 full P2Pool blocks): 22
    // P2Pool blocks in one epoch, every 30 blocks from block 0. From block 60 on a block's
    // maturing and own outputs form one run of 510 `C` units (8 `CL` leaves as well).
    let pool: Vec<usize> = (0..22).map(|j| 30 * j).collect();
    let e = epoch(&pool);
    assert_eq!(count(&e, Cl), 22 * 8);
    let bl = count(&e, Bl);
    assert_eq!(leaf_count(&e), (22 * 8 + bl) as u64);
    // 24 `C` runs: at most one extra `BL` leaf each over the 23 of the plain epoch.
    assert!(bl <= 23 + 24, "{bl} BL leaves");
}

#[test]
fn streaming_packer_matches_the_literal_rule() {
    let mut x = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..400u32 {
        let n_blocks = 1 + next() % 30;
        let blocks: Vec<_> = (0..n_blocks)
            .map(|_| {
                let r = next();
                let ntx = if round % 3 == 0 { r % 3 } else { r % 9 };
                let txs: Vec<UnitKind> = (0..ntx)
                    .map(|j| if (r >> (8 + j)) & 3 == 0 { T8 } else { T2 })
                    .collect();
                let big = (r >> 40) % 11 == 0;
                let m = if big { (r >> 20) % 200 } else { (r >> 20) % 5 };
                let o = if big { (r >> 30) % 300 } else { (r >> 30) % 5 };
                blk(m, &txs, o)
            })
            .collect();
        let want = pack_units(&unit_stream(&blocks));
        assert_eq!(consensus_pack(&blocks), want, "round {round}");
        assert_eq!(leaf_count(&blocks), want.len() as u64, "round {round}");
    }
}

fn agg_pack(blocks: &[BlockUnits]) -> Vec<LeafDesc> {
    use kd_agg_net::packing as agg;
    let descs: Vec<agg::BlockDesc> = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| agg::BlockDesc {
            height: 1000 + i as u64,
            n_matured: u32::try_from(b.n_matured).expect("small"),
            txs: b
                .shapes
                .iter()
                .map(|k| match k {
                    Shape::EightToTwo => agg::TxShape::EightToTwo,
                    Shape::TwoToTwo => agg::TxShape::TwoToTwo,
                })
                .collect(),
            n_coinbase_out: u32::try_from(b.n_out).expect("small"),
        })
        .collect();
    let units = agg::unit_stream(&descs).expect("units");
    let ours = unit_stream(blocks);
    assert_eq!(units.len(), ours.len());
    for (u, k) in units.iter().zip(&ours) {
        let same = matches!(
            (u.kind, k),
            (agg::UnitKind::B, B)
                | (agg::UnitKind::C, C)
                | (agg::UnitKind::T2, T2)
                | (agg::UnitKind::T8, T8)
        );
        assert!(same, "unit kinds differ");
    }
    let leaves = agg::pack(&units).expect("pack");
    let cuts = agg::cut_points(&leaves);
    assert_eq!(cuts.len(), leaves.len() + 1);
    leaves
        .iter()
        .map(|l| LeafDesc {
            template: match l.template {
                agg::Template::L2 => L2,
                agg::Template::L8 => L8,
                agg::Template::Bl => Bl,
                agg::Template::Cl => Cl,
            },
            first_unit: u64::from(l.first_unit),
            n_units: u64::from(l.n_units),
        })
        .collect()
}

#[test]
fn packing_agrees_with_the_aggregator_overlay() {
    // Edge streams: empty blocks, long CL runs, alternating shapes, maturity lists.
    let edge: Vec<Vec<BlockUnits>> = vec![
        vec![blk(0, &[], 0)],
        vec![blk(0, &[], 1); 100],
        vec![
            blk(2, &[T2], 2),
            blk(3, &[T8], 3),
            blk(0, &[T2, T8, T2, T8], 0),
        ],
        vec![blk(1024, &[], 1024), blk(70, &[T2; 9], 66)],
        vec![blk(0, &[T8; 5], 1), blk(0, &[T2; 5], 1)],
        vec![blk(5, &[T2, T2, T2], 130); 3],
    ];
    for blocks in &edge {
        assert_eq!(pack(blocks), agg_pack(blocks), "{blocks:?}");
    }
    let mut x = 0x0bad_5eed_1234_5678u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for round in 0..300u32 {
        let n_blocks = 1 + next() % 40;
        let blocks: Vec<_> = (0..n_blocks)
            .map(|_| {
                let r = next();
                let ntx = r % 7;
                let txs: Vec<UnitKind> = (0..ntx)
                    .map(|j| if (r >> (8 + j)) & 1 == 0 { T8 } else { T2 })
                    .collect();
                let big = (r >> 40) % 9 == 0;
                let m = if big { (r >> 20) % 1025 } else { (r >> 20) % 4 };
                let o = if big { (r >> 30) % 1025 } else { (r >> 30) % 4 };
                blk(m, &txs, o)
            })
            .collect();
        assert_eq!(pack(&blocks), agg_pack(&blocks), "round {round}");
    }
}
