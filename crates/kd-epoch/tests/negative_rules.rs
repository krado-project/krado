//! The systematic negative suite of the leaf relations (04 §4.5.2–4.5.3, D87): for every
//! transition rule, a witness that violates exactly that rule (as far as the rule can be
//! violated alone) makes `LeafCircuit::run` fail, while the unmodified witness runs.
//!
//! Witnesses come from synthetic epochs (`native::synth`) replayed by the native model:
//!
//! * **data cases** change one datum of the epoch, rebuild the header records with that one
//!   native rule switched off (`EpochBuilder::build_with`, so the records agree with the
//!   violating contents) or change one record field, and replay with the rule switched off
//!   (`replay_with`); the epoch must then be unprovable: running its leaves in order, one
//!   fails;
//! * **witness cases** change one field of one leaf witness of an honest epoch (item order,
//!   tree openings, items the native data cannot express) and run that leaf.
//!
//! Every honest epoch is first run leaf by leaf (all pass, with the model's `D_in`, `D_out`).
//! Run-only (no proving).

use std::collections::HashMap;

use kd_epoch::config::F;
use kd_epoch::leaf::{self, LeafCircuit, Template, TxContext};
use kd_epoch::native::StartState;
use kd_epoch::native::model::{Check, Options, replay_with};
use kd_epoch::native::synth::{
    EpochBuilder, SynthBlock, digest, genesis_start, synthetic_start, testkit_tx,
    testkit_tx_unproven, wide,
};
use kd_epoch::native::witness::{BoundaryW, CoinbaseItemW, LeafWitness, RecordW, SlotW, TxW};
use kd_epoch::native::{EpochData, LeafJob, TxData};
use kd_epoch::statement::{Dig8, NodeStatement, ZERO, u64_of_limbs, y_task};
use kd_epoch::system::ParamSet;
use p3_field::PrimeCharacteristicRing;

/// Root level used for the runs (task level: `pd` is bound by `Y`).
const D: u32 = 3;
const MINER: u64 = 2_000_000;

fn payee() -> Dig8 {
    core::array::from_fn(|i| F::from_usize(70 + i))
}

struct Env {
    tx: TxContext,
    circuits: HashMap<Template, LeafCircuit>,
    /// Cases that were accepted although they violate their rule.
    accepted: Vec<String>,
}

impl Env {
    fn new() -> Self {
        Self {
            tx: TxContext::new(ParamSet::TEST.tx).expect("tx context"),
            circuits: HashMap::new(),
            accepted: Vec::new(),
        }
    }

    fn run_with(&mut self, w: &LeafWitness, d: u32, pd: &Dig8) -> Result<NodeStatement, String> {
        let t = w.template;
        if !self.circuits.contains_key(&t) {
            let c = leaf::build_circuit(&self.tx, t).expect("leaf circuit");
            self.circuits.insert(t, c);
        }
        let c = &self.circuits[&t];
        c.run_statement(&self.tx, w, d, pd).map_err(|e| {
            let s = e.to_string();
            s.chars().take(160).collect()
        })
    }

    fn run(&mut self, w: &LeafWitness) -> Result<NodeStatement, String> {
        self.run_with(w, D, &payee())
    }

    /// Every leaf of an honest epoch runs and exports the model's digests; returns the jobs.
    fn honest(&mut self, name: &str, data: &EpochData) -> Vec<LeafJob> {
        let jobs = jobs(data, &[]);
        for j in &jobs {
            let st = self
                .run(&j.witness)
                .unwrap_or_else(|e| panic!("{name}: honest leaf {} rejected: {e}", j.index));
            assert_eq!(
                (st.d_in, st.d_out),
                (j.d_in, j.d_out),
                "{name}: leaf {}",
                j.index
            );
        }
        eprintln!("{name}: {} honest leaves run", jobs.len());
        jobs
    }

    /// A data case: the epoch's leaves (replayed with `unchecked` switched off) are run in
    /// order; one must fail.
    fn refuse_epoch(&mut self, rule: &str, data: &EpochData, unchecked: &[Check]) {
        for j in jobs(data, unchecked) {
            if let Err(e) = self.run(&j.witness) {
                eprintln!(
                    "{rule}: leaf {} ({}) fails: {e}",
                    j.index,
                    j.witness.template.name()
                );
                return;
            }
        }
        eprintln!("{rule}: ACCEPTED");
        self.accepted.push(rule.into());
    }

    /// A witness case: leaf `i` of `jobs` changed by `f` must fail (the unmodified leaf ran
    /// in [`Env::honest`]).
    fn refuse_leaf(
        &mut self,
        rule: &str,
        jobs: &[LeafJob],
        i: usize,
        f: impl FnOnce(&mut LeafWitness),
    ) {
        let mut w = jobs[i].witness.clone();
        f(&mut w);
        match self.run(&w) {
            Err(e) => eprintln!("{rule}: leaf {i} fails: {e}"),
            Ok(_) => {
                eprintln!("{rule}: ACCEPTED");
                self.accepted.push(rule.into());
            }
        }
    }

    fn finish(self, suite: &str) {
        assert!(
            self.accepted.is_empty(),
            "{suite}: violating witnesses accepted: {:?}",
            self.accepted
        );
    }
}

fn jobs(data: &EpochData, unchecked: &[Check]) -> Vec<LeafJob> {
    let opts = Options {
        unchecked: unchecked.to_vec(),
    };
    let mut out = Vec::new();
    replay_with(data, &opts, &mut |j| {
        out.push(j);
        Ok(())
    })
    .expect("replay");
    out
}

fn opts(c: &[Check]) -> Options {
    Options {
        unchecked: c.to_vec(),
    }
}

fn rec_height(r: &RecordW) -> u64 {
    u64_of_limbs(&r.rec[..4]).expect("height limbs")
}

/// `(leaf, slot)` of the boundary slot that closes block `h`.
fn closing(jobs: &[LeafJob], h: u64) -> (usize, usize) {
    for (i, j) in jobs.iter().enumerate() {
        for (s, slot) in j.witness.slots.iter().enumerate() {
            if let SlotW::Boundary(b) = slot
                && b.close.is_some()
                && b.rec.as_ref().map(rec_height) == Some(h)
            {
                return (i, s);
            }
        }
    }
    panic!("no boundary slot closes block {h}");
}

fn bslot(w: &mut LeafWitness, s: usize) -> &mut BoundaryW {
    match &mut w.slots[s] {
        SlotW::Boundary(b) => b,
        _ => panic!("slot {s} is not a boundary slot"),
    }
}

fn txslot(w: &mut LeafWitness, s: usize) -> &mut TxW {
    match &mut w.slots[s] {
        SlotW::Tx(Some(t)) => t,
        _ => panic!("slot {s} is not an active transaction slot"),
    }
}

// ---------------------------------------------------------------------------- coinbase epoch

/// Epoch 0 of 10 blocks from genesis: block 1 two payee groups and a miner output, 2 and 3
/// empty coinbases, 4 one miner output, 5 130 miner outputs (CL), 6 one payee group without
/// miner outputs, 7 `|extra_nonce| = 64`, 9 two miner outputs.
fn cb_blocks() -> Vec<SynthBlock> {
    (1..10u64)
        .map(|h| match h {
            1 => SynthBlock::miner(h, MINER)
                .payee_group(10, 2, 9)
                .payee_group(11, 1, 5),
            2 | 3 => SynthBlock::default(),
            5 => SynthBlock {
                coinbase: (0..130).map(|k| (digest(900 + k), 1_000_000 + k)).collect(),
                ..SynthBlock::default()
            },
            6 => SynthBlock::default().payee_group(16, 2, 9),
            7 => SynthBlock {
                extra_nonce_len: 64,
                ..SynthBlock::miner(h, MINER)
            },
            9 => {
                let mut b = SynthBlock::miner(h, MINER);
                b.coinbase.push((digest(99), 1_500_000));
                b
            }
            _ => SynthBlock::miner(h, MINER + h),
        })
        .collect()
}

fn cb_epoch(blocks: Vec<SynthBlock>, unchecked: &[Check]) -> EpochData {
    let mut e = EpochBuilder::new(0, 10, 100, genesis_start());
    for b in blocks {
        e.block(b);
    }
    e.build_with(&opts(unchecked)).expect("coinbase epoch")
}

fn with(data: &EpochData, f: impl FnOnce(&mut EpochData)) -> EpochData {
    let mut d = data.clone();
    f(&mut d);
    d
}

#[test]
fn coinbase_close_and_order_rules() {
    let mut env = Env::new();
    let honest = cb_epoch(cb_blocks(), &[]);
    let jobs = env.honest("coinbase epoch", &honest);

    // 3: n_out ≤ MAX_COINBASE_OUTPUTS.
    let mut b = cb_blocks();
    b[4].coinbase = (0..1025).map(|k| (digest(2000 + k), 1_000_000)).collect();
    env.refuse_epoch(
        "n_out > 1024",
        &cb_epoch(b, &[Check::CoinbaseOutputs]),
        &[Check::CoinbaseOutputs],
    );
    // 3: payee groups.
    let mut b = cb_blocks();
    b[0].payee_counts = vec![0, 3];
    env.refuse_epoch(
        "empty payee group (group 0 skipped)",
        &cb_epoch(b, &[Check::PayeeGroups]),
        &[Check::PayeeGroups],
    );
    env.refuse_epoch(
        "payout mismatch at the group change",
        &with(&honest, |d| {
            d.records.get_mut(&1).expect("rec").payouts[0] += 1
        }),
        &[Check::PayeeGroups],
    );
    env.refuse_epoch(
        "payout mismatch of the last group at Close",
        &with(&honest, |d| {
            d.records.get_mut(&6).expect("rec").payouts[0] += 1
        }),
        &[Check::PayeeGroups],
    );
    let mut b = cb_blocks();
    let s: u64 = b[4].coinbase[..129].iter().map(|o| o.1).sum();
    b[4].payee_counts = vec![129];
    b[4].payouts = vec![s];
    env.refuse_epoch(
        "grp_n > MAX_EPOCH_PAYEES",
        &cb_epoch(b, &[Check::PayeeGroups]),
        &[Check::PayeeGroups],
    );
    let (li, si) = closing(&jobs, 9);
    env.refuse_leaf("g > k_h (advance past the miner group)", &jobs, li, |w| {
        bslot(w, si).outs[1].as_mut().expect("out").advance = true;
    });
    let (li, si) = closing(&jobs, 1);
    env.refuse_leaf(
        "group not advanced (payee output counted as miner)",
        &jobs,
        li,
        |w| {
            let b = bslot(w, si);
            // The last two outputs of block 1: group 1's output and the miner output.
            b.outs[0].as_mut().expect("out").advance = false;
        },
    );
    // 3: miner outputs ≥ MIN_COINBASE_OUTPUT.
    let mut b = cb_blocks();
    b[3].coinbase[0].1 = 999_999;
    env.refuse_epoch(
        "miner v < MIN_COINBASE_OUTPUT",
        &cb_epoch(b, &[Check::MinCoinbaseOutput]),
        &[Check::MinCoinbaseOutput],
    );
    // 4: Close against rec_h.
    env.refuse_epoch(
        "fees_h mismatch",
        &with(&honest, |d| d.records.get_mut(&4).expect("rec").fees = 1),
        &[Check::Fees],
    );
    env.refuse_epoch(
        "cb_total mismatch",
        &with(&honest, |d| {
            d.records.get_mut(&4).expect("rec").cb_total += 1
        }),
        &[Check::CoinbaseTotal],
    );
    env.refuse_epoch(
        "W' mismatch",
        &with(&honest, |d| {
            d.records.get_mut(&4).expect("rec").w_prime += 1
        }),
        &[Check::Weight],
    );
    let mut b = cb_blocks();
    b[6].extra_nonce_len = 65;
    env.refuse_epoch(
        "|extra_nonce| > 64 (W' consistent)",
        &cb_epoch(b, &[Check::ExtraNonce]),
        &[Check::ExtraNonce],
    );
    env.refuse_epoch(
        "R_h mismatch",
        &with(&honest, |d| {
            let other = d.records[&3].state_root;
            d.records.get_mut(&4).expect("rec").state_root = other;
        }),
        &[Check::StateRoot],
    );
    // Item order.
    let (li, si) = closing(&jobs, 2);
    env.refuse_leaf("Close when closed", &jobs, li, |w| {
        // Close(2) without Open(3): the next slot closes block 3 on a closed state.
        bslot(w, si).open = None;
    });
    env.refuse_leaf("Open when open", &jobs, li, |w| {
        // Open(3) without Close(2).
        let b = bslot(w, si);
        b.close = None;
        b.rec = None;
    });
    let (li, si) = closing(&jobs, 3);
    env.refuse_leaf("CoinbaseOut when closed", &jobs, li, |w| {
        // Close(3) without Open(4): the next slot starts with the output of block 4.
        bslot(w, si).open = None;
    });
    // Open at h = 2^64 − 1 (h + 1 overflows), m ≠ 0 below maturity (leaf 0 opens block 1).
    env.refuse_leaf("h overflow (Open at 2^64 − 1)", &jobs, 0, |w| {
        w.start.h = u64::MAX;
    });
    env.refuse_leaf("m ≠ 0 below COINBASE_MATURITY", &jobs, 0, |w| {
        bslot(w, 0).open.as_mut().expect("open").m = 1;
    });
    // The leaf's P differs from the tree its records are opened in.
    let (li, _) = closing(&jobs, 4);
    env.refuse_leaf("record not in P_E (other P)", &jobs, li, |w| {
        w.p[0] += F::ONE;
    });
    let (li, si) = closing(&jobs, 4);
    env.refuse_leaf("record not in P_E (wrong sibling)", &jobs, li, |w| {
        bslot(w, si).rec.as_mut().expect("rec").siblings[4][1] += F::ONE;
    });

    // Payee inputs: d ∈ [2, 24], pd = 0 below the task level, Y = S12(DS_PAYEE, pd).
    let w0 = jobs[0].witness.clone();
    let pd = payee();
    for (rule, d, p) in [
        ("d = 1", 1u32, pd),
        ("d = 25", 25, pd),
        ("d = 0", 0, pd),
        ("pd ≠ 0 below the task level (d = 8)", 8, pd),
    ] {
        match env.run_with(&w0, d, &p) {
            Err(e) => eprintln!("{rule}: fails: {e}"),
            Ok(_) => env.accepted.push(rule.into()),
        }
    }
    let st = env
        .run_with(&w0, 8, &[F::ZERO; 8])
        .expect("below the task level, pd = 0");
    assert_eq!(st.y, ZERO);
    let st = env.run_with(&w0, 24, &[F::ZERO; 8]).expect("d = 24");
    assert_eq!(st.d, 24);
    let st = env.run_with(&w0, 2, &pd).expect("d = 2");
    assert_eq!(st.y, y_task(&pd));
    let other: Dig8 = core::array::from_fn(|i| F::from_usize(900 + i));
    let st2 = env.run_with(&w0, 7, &other).expect("d = 7 (task level)");
    assert_eq!(st2.y, y_task(&other), "Y binds pd");
    assert_ne!(st2.y, st.y, "Y wrong for another pd");
    env.finish("coinbase epoch");
}

// ---------------------------------------------------------------------------- maturity epoch

/// Epoch 20 of 4 blocks (`s = 80`) after a start at 79 whose queue holds `j mod 4` outputs of
/// every block `j`: blocks 80 … 83 mature 0, 1, 2, 3 commitments.
fn mat_epoch() -> EpochData {
    let start =
        synthetic_start(79, 10, 5, |j| usize::try_from(j % 4).expect("small")).expect("start");
    let mut e = EpochBuilder::new(20, 4, 100, start);
    e.fill(|h| SynthBlock::miner(h, MINER));
    e.build().expect("maturity epoch")
}

#[test]
fn maturity_rules() {
    let mut env = Env::new();
    let jobs = env.honest("maturity epoch", &mat_epoch());
    // The slot closing 81 opens 82 with two inline Matured items; Close(82) is in the same
    // leaf.
    let (li, si) = closing(&jobs, 81);
    env.refuse_leaf(
        "maturity re-hash (wrong maturing commitment)",
        &jobs,
        li,
        |w| {
            bslot(w, si).matured[0].as_mut().expect("mat").cm[0] += F::ONE;
        },
    );
    env.refuse_leaf("matured count m + 1", &jobs, li, |w| {
        bslot(w, si).open.as_mut().expect("open").m += 1;
    });
    env.refuse_leaf(
        "matured count m − 1 (one Matured too many)",
        &jobs,
        li,
        |w| {
            bslot(w, si).open.as_mut().expect("open").m -= 1;
        },
    );
    env.refuse_leaf("Matured missing before Close", &jobs, li, |w| {
        bslot(w, si).matured[1] = None;
    });
    env.refuse_leaf("Matured order swapped", &jobs, li, |w| {
        let b = bslot(w, si);
        b.matured.swap(0, 1);
    });
    // The first append of leaf 0 is the Matured of block 81: slot note_count − 1 is occupied.
    env.refuse_leaf("occupied note slot", &jobs, 0, |w| {
        w.start.sigma.note_count -= 1;
    });
    env.refuse_leaf("note append sibling", &jobs, li, |w| {
        bslot(w, si).matured[0]
            .as_mut()
            .expect("mat")
            .append
            .siblings[0][0] += F::ONE;
    });
    // The CL leaf holds the third Matured of block 83.
    let cl = jobs
        .iter()
        .position(|j| j.witness.template == Template::Cl)
        .expect("CL leaf");
    // A wrong commitment in a leaf without the block's Close is not a leaf-local violation:
    // the leaf runs but exports another D_out, which no honest continuation chains to (the
    // re-hash fails at Close(83), as in the cases above).
    let mut w = jobs[cl].witness.clone();
    match &mut w.slots[0] {
        SlotW::Coinbase(Some(CoinbaseItemW::Matured(m))) => m.cm[1] += F::ONE,
        _ => panic!("CL slot 0 is not a Matured item"),
    }
    let st = env.run(&w).expect("a CL leaf without Close runs");
    assert_ne!(
        st.d_out, jobs[cl].d_out,
        "Matured in CL: D_out binds the commitment"
    );
    env.finish("maturity epoch");
}

// ---------------------------------------------------------------------------- transactions

/// Two 2→2 transactions with real proofs: `t1` (tier 0, `F_min(30) = 1`, anchored at 30) and
/// `t2` (tier 1, `F_min(35) = 2`, anchored at 35).
fn txs() -> (TxData, TxData) {
    (
        testkit_tx(501, 2, 0, 1, 30).expect("t1"),
        testkit_tx(502, 2, 1, 2, 35).expect("t2"),
    )
}

/// Epoch 6 of 20 blocks (`s = 120`, `ANCHOR_WINDOW = 100`) after a start at 119 with two
/// pending outputs per block: `t1` in block 121, `t2` in block 122, unless `place` puts other
/// transactions in the blocks; `anchors` are the fabricated anchor states.
fn tx_epoch(
    place: &[(u64, Vec<TxData>)],
    anchors: &[(u64, kd_core::types::WideDigest, u128)],
    unchecked: &[Check],
) -> EpochData {
    tx_epoch_from(tx_start(), place, anchors, unchecked)
}

fn tx_start() -> StartState {
    synthetic_start(119, 10, 5, |_| 2).expect("start")
}

fn tx_epoch_from(
    start: StartState,
    place: &[(u64, Vec<TxData>)],
    anchors: &[(u64, kd_core::types::WideDigest, u128)],
    unchecked: &[Check],
) -> EpochData {
    let mut e = EpochBuilder::new(6, 20, 100, start);
    for &(a, root, f) in anchors {
        e.anchor(a, root, f);
    }
    e.fill(|h| {
        let mut b = SynthBlock::miner(h, MINER);
        if let Some((_, t)) = place.iter().find(|(x, _)| *x == h) {
            b.txs = t.clone();
        }
        b
    });
    e.build_with(&opts(unchecked)).expect("transaction epoch")
}

#[test]
fn transaction_rules() {
    let mut env = Env::new();
    let (t1, t2) = txs();
    let anchors = [(30, t1.statement.root, 1u128), (35, t2.statement.root, 2)];
    let place = [(121, vec![t1.clone()]), (122, vec![t2.clone()])];
    let honest = tx_epoch(&place, &anchors, &[]);
    let jobs = env.honest("transaction epoch", &honest);
    assert_eq!(jobs[0].witness.template, Template::L2);
    // Leaf 0: L2 = [Open(120)+2 Matured, Close(120)+Open(121)+2 Matured, t1,
    //               Close(121)+Open(122)+2 Matured, t2, Close(122)+Open(123)+2 Matured].

    // 2.1 anchors.
    let early = TxData {
        anchor_height: 24,
        ..t1.clone()
    };
    env.refuse_epoch(
        "anchor a = h − 101 (record and σ_a valid)",
        &tx_epoch(
            &[(125, vec![early])],
            &[(24, t1.statement.root, 1)],
            &[Check::AnchorWindow],
        ),
        &[Check::AnchorWindow],
    );
    env.refuse_leaf("anchor a = h (rec_h of the block itself)", &jobs, 0, |w| {
        let r = bslot(w, 3).rec.clone().expect("rec_121");
        txslot(w, 2).anchor = r;
    });
    env.refuse_leaf("anchor record not in P_E", &jobs, 0, |w| {
        txslot(w, 2).anchor.siblings[0][0] += F::ONE;
    });
    env.refuse_leaf("σ_a mismatch", &jobs, 0, |w| {
        txslot(w, 2).sigma_a.nf_count += 1;
    });
    env.refuse_epoch(
        "root ≠ σ_a.note_root (σ_a matches rec_a)",
        &tx_epoch(
            &place,
            &[(30, wide(5), 1), anchors[1]],
            &[Check::AnchorRoot],
        ),
        &[Check::AnchorRoot],
    );
    // 2.3 statement: pool id, with a valid proof of the pool-2 statement.
    let p1 = {
        let (mut t, w) = testkit_tx_unproven(503, 2, 0, 1, 30).expect("t");
        t.statement.pool_id = 2;
        t.proof = kd_circuit::StarkProver::with_params(kd_circuit::ProofParams::V1)
            .insecure_seeded(503)
            .prove_bytes(&t.statement, &w)
            .expect("proof of a pool-2 statement");
        t
    };
    let anchors_p = [(30, p1.statement.root, 1u128), anchors[1]];
    env.refuse_epoch(
        "pool_id ≠ 1",
        &tx_epoch(&[(121, vec![p1])], &anchors_p, &[Check::PoolId]),
        &[Check::PoolId],
    );
    // 2.2 implied fee: tier, kind bits, F_min beyond the fee bound (upper limbs).
    for (rule, f) in [
        (
            "fee tier",
            (|t: &mut TxData| t.fee_tier = 1) as fn(&mut TxData),
        ),
        ("kind bit: first contact 0", |t| t.first_contact[0] = true),
        ("kind bit: first contact 1", |t| t.first_contact[1] = true),
    ] {
        let mut t = t1.clone();
        f(&mut t);
        env.refuse_epoch(
            rule,
            &tx_epoch(&[(121, vec![t])], &anchors, &[Check::Fee]),
            &[Check::Fee],
        );
    }
    env.refuse_epoch(
        "F_min upper limbs (fee ≥ 2^64)",
        &tx_epoch(
            &place,
            &[(30, t1.statement.root, 1 << 70), anchors[1]],
            &[Check::Fee],
        ),
        &[Check::Fee],
    );
    env.refuse_epoch(
        "F_min(a) off by one",
        &tx_epoch(
            &place,
            &[(30, t1.statement.root, 2), anchors[1]],
            &[Check::Fee],
        ),
        &[Check::Fee],
    );
    // 2.4 nullifiers.
    env.refuse_epoch(
        "double spend: nullifier in the set",
        &tx_epoch(
            &[(121, vec![t1.clone()]), (123, vec![t1.clone()])],
            &anchors,
            &[Check::Nullifier],
        ),
        &[Check::Nullifier],
    );
    env.refuse_epoch(
        "double spend within the block",
        &tx_epoch(
            &[(121, vec![t1.clone(), t1.clone()])],
            &anchors,
            &[Check::Nullifier],
        ),
        &[Check::Nullifier],
    );
    env.refuse_leaf("wrong low leaf (index)", &jobs, 0, |w| {
        let n = &mut txslot(w, 2).nfs[0];
        n.low_index ^= 1;
    });
    env.refuse_leaf("wrong low leaf (value)", &jobs, 0, |w| {
        txslot(w, 2).nfs[1].low_value[0] += F::ONE;
    });
    env.refuse_leaf("low leaf next not above v", &jobs, 0, |w| {
        let n = &mut txslot(w, 2).nfs[0];
        n.low_next = n.low_value;
    });
    env.refuse_leaf("occupied nullifier slot", &jobs, 0, |w| {
        w.start.sigma.nf_count -= 1;
    });
    env.refuse_leaf("nullifier new-slot sibling", &jobs, 0, |w| {
        txslot(w, 2).nfs[0].new_siblings[0][0] += F::ONE;
    });
    // 2.5 output appends.
    env.refuse_leaf("output append sibling", &jobs, 0, |w| {
        txslot(w, 2).cms[1].siblings[1][0] += F::ONE;
    });
    // Item order (D87).
    env.refuse_leaf("Tx after CoinbaseOut", &jobs, 0, |w| {
        // Slot 3 keeps the outputs of block 121 only: t2 runs in phase 3.
        let b = bslot(w, 3);
        b.close = None;
        b.open = None;
        b.matured = [None, None];
    });
    env.refuse_leaf("Matured after Tx", &jobs, 0, |w| {
        // Slot 3 performs only a Matured item right after t1.
        let m = bslot(w, 1).matured[0].clone();
        *bslot(w, 3) = BoundaryW {
            matured: [m, None],
            ..BoundaryW::default()
        };
    });
    env.refuse_leaf("Tx before the maturing commitments", &jobs, 0, |w| {
        // Block 121's maturing commitments dropped: t1 runs with matured_left = 2.
        bslot(w, 1).matured = [None, None];
    });
    env.refuse_leaf("Tx with another statement (public values)", &jobs, 0, |w| {
        let t = txslot(w, 2);
        t.public_values[1] += F::ONE;
    });
    env.finish("transaction epoch");
}
