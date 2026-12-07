//! Every leaf of synthetic epochs (`native::synth`) replayed by the native item model
//! (`native::model::replay`) runs through `LeafCircuit::run`, and the statement it exports is
//! the model's: `D_in = job.d_in`, `D_out = job.d_out`, `P = P_E`, `E`, `c = 1`, `d`, `Y` by
//! class. Epochs: genesis epoch 0 with coinbases of every shape (70 and 130 outputs, `k_h =
//! 1 … 4`, zero shares, maturity of the 70-output coinbase), an epoch with a pending queue,
//! and an epoch with real transaction proofs of both shapes.

use std::collections::HashMap;

use kd_epoch::config::F;
use kd_epoch::leaf::{self, LeafCircuit, Template, TxContext};
use kd_epoch::native::synth::{
    EpochBuilder, SynthBlock, genesis_start, synthetic_start, testkit_tx, wide,
};
use kd_epoch::native::{EpochData, LeafJob, replay};
use kd_epoch::statement::{PAYEE_DEPTH, ZERO, root_level, y_task};
use kd_epoch::system::ParamSet;
use p3_field::PrimeCharacteristicRing;

const MINER: u64 = 2_000_000;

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
                .extend((0..3).map(|k| (wide(500 + k), 1_000_000 + k)));
            b
        }
        2 => SynthBlock::default(),
        5 => {
            let mut b = SynthBlock::miner(h, MINER);
            b.coinbase.push((wide(45), 1_000_000));
            b.coinbase.push((wide(46), u64::MAX / 2));
            b
        }
        6 => SynthBlock::default().payee_group(16, 2, 9),
        7 => SynthBlock::miner(h, MINER)
            .payee_group(17, 3, 0)
            .payee_group(18, 1, 0),
        9 => SynthBlock {
            coinbase: (0..130).map(|k| (wide(900 + k), 1_000_000 + k)).collect(),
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

fn pending_epoch() -> EpochData {
    let start = synthetic_start(79, 10, 5, |j| {
        if j == 25 {
            70
        } else {
            usize::try_from(j % 4).expect("small")
        }
    })
    .expect("start");
    let mut e = EpochBuilder::new(4, 20, 100, start);
    e.fill(|h| {
        if h == 90 {
            SynthBlock::miner(h, MINER).payee_group(30, 4, 1000)
        } else {
            SynthBlock::miner(h, MINER)
        }
    });
    e.build().expect("pending epoch")
}

fn tx_epoch() -> EpochData {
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
            81 => b.txs = vec![txs[0].clone(), txs[1].clone()],
            83 => b.txs = vec![txs[2].clone(), txs[3].clone()],
            _ => {}
        }
        b
    });
    e.build().expect("tx epoch")
}

fn check_epoch(
    name: &str,
    data: &EpochData,
    tx: &TxContext,
    circuits: &mut HashMap<Template, LeafCircuit>,
) {
    let mut jobs = Vec::new();
    let r = replay(data, &mut |job: LeafJob| {
        jobs.push(job);
        Ok(())
    })
    .expect("replay");
    let d = root_level(r.n);
    let payee: [F; kd_epoch::statement::PD] = core::array::from_fn(|i| F::from_usize(31 + i));
    let pd = if d <= PAYEE_DEPTH + 1 {
        payee
    } else {
        [F::ZERO; kd_epoch::statement::PD]
    };
    eprintln!(
        "{name}: {} leaves, d = {d}, templates {:?}",
        jobs.len(),
        r.templates
    );
    for job in &jobs {
        let t = job.witness.template;
        let c = circuits
            .entry(t)
            .or_insert_with(|| leaf::build_circuit(tx, t).expect("leaf circuit"));
        let st = c
            .run_statement(tx, &job.witness, d, &pd)
            .unwrap_or_else(|e| panic!("{name}: leaf {} ({}) rejected: {e}", job.index, t.name()));
        assert_eq!(st.d_in, job.d_in, "{name}: D_in of leaf {}", job.index);
        assert_eq!(st.d_out, job.d_out, "{name}: D_out of leaf {}", job.index);
        assert_eq!(st.p, r.p, "{name}: P");
        assert_eq!(st.epoch, data.epoch);
        assert_eq!((st.c, st.d), (1, d));
        let y = if d <= PAYEE_DEPTH + 1 {
            y_task(&pd)
        } else {
            ZERO
        };
        assert_eq!(st.y, y);
    }
    assert_eq!(jobs.first().map(|j| j.d_in), r.boundaries.first().copied());
    assert_eq!(jobs.last().map(|j| j.d_out), r.boundaries.last().copied());
}

#[test]
fn synthetic_epochs_run_through_the_leaf_circuits() {
    let tx = TxContext::new(ParamSet::TEST.tx).expect("tx context");
    let mut circuits = HashMap::new();
    check_epoch("genesis epoch", &genesis_epoch(), &tx, &mut circuits);
    check_epoch("pending queue", &pending_epoch(), &tx, &mut circuits);
    check_epoch("transactions", &tx_epoch(), &tx, &mut circuits);
}
