//! A synthetic epoch with real transaction proofs of both shapes (`kd_circuit::testkit`,
//! V1 parameters, insecurely seeded prover) replays into leaf witnesses: `L2` pairing, an `L2`
//! with one 2→2 transaction before an 8→2 one, `L8`, transactions in phase 1 after inline
//! maturing commitments, anchors in the previous epoch with different `F_min` and tiers.

mod native_util;

use kd_epoch::leaf::Template;
use kd_epoch::native::synth::{EpochBuilder, SynthBlock, synthetic_start, testkit_tx};
use kd_epoch::native::witness::SlotW;
use kd_epoch::native::{LeafJob, replay};

#[test]
fn real_transactions_replay_into_leaf_witnesses() {
    // Four proofs: 2→2 at 70 (tier 0, F_min 1), 2→2 at 71 (tier 1, F_min 3), 2→2 at 72
    // (tier 2, F_min 1), 8→2 at 73 (tier 0, F_min 2).
    let spec: [(usize, u8, u128, u64); 4] =
        [(2, 0, 1, 70), (2, 1, 3, 71), (2, 2, 1, 72), (8, 0, 2, 73)];
    let txs: Vec<_> = spec
        .iter()
        .enumerate()
        .map(|(i, &(n, tier, f, a))| testkit_tx(100 + i as u64, n, tier, f, a).expect("tx"))
        .collect();
    let start = synthetic_start(79, 3, 2, |_| 1).expect("start");
    let mut e = EpochBuilder::new(4, 20, 100, start);
    for (t, &(_, _, f, a)) in txs.iter().zip(&spec) {
        e.anchor(a, t.statement.root, f);
    }
    e.fill(|h| {
        let mut b = SynthBlock::miner(h, 2_000_000);
        match h {
            // L2 pairing.
            81 => b.txs = vec![txs[0].clone(), txs[1].clone()],
            // One 2→2 before an 8→2: an L2 with one transaction, then an L8.
            83 => b.txs = vec![txs[2].clone(), txs[3].clone()],
            _ => {}
        }
        b
    });
    let data = e.build().expect("epoch");
    let (r, stats) = native_util::check_replay(&data);
    assert_eq!(stats.txs, [3, 1]);
    assert!(r.templates.contains(&Template::L2));
    assert!(r.templates.contains(&Template::L8));
    // The transaction slots carry the decoded proofs and statements.
    let mut seen = 0;
    replay(&data, &mut |job: LeafJob| {
        for s in &job.witness.slots {
            if let SlotW::Tx(Some(t)) = s {
                let n = t.nfs.len();
                assert_eq!(t.public_values.len(), kd_circuit::layout::pv::len(n));
                assert_eq!(t.cms[0].siblings.len(), 32);
                assert!(
                    t.nfs
                        .iter()
                        .all(|x| x.low_siblings.len() == 40 && x.new_siblings.len() == 40)
                );
                seen += 1;
            }
        }
        Ok(())
    })
    .expect("replay");
    assert_eq!(seen, 4);
}
