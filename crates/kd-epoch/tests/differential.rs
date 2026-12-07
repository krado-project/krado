//! Differential test native ⇄ consensus ⇄ circuit on real chains (`support::chain`: real V1
//! transaction proofs, coinbases up to 140 outputs, claims `k_h = 1 … 4`): for every complete
//! epoch, the `EpochData` of `native::ChainTracker` replayed by `native::model::replay` ends in
//! kd-consensus' `σ_{last(E)}` with `D_0 = R_{s(E)−1}`, `D_n = R_{last(E)}` and
//! `n = model::leaf_count` = kd-consensus' `n(E)` (its packing v1 giving the same templates, and
//! the `n_leaves` of the epoch's claim), and every leaf job runs through its leaf circuit (run only, no
//! proving) exporting the native statement `tree::leaf_statement(D_in, D_out, P_E, E, d(n), pd)`.
//! Run with `--release`.

mod support;

use std::collections::{BTreeMap, HashMap};

use kd_circuit::q128;
use kd_consensus::packing::{self, BlockUnits};
use kd_consensus::params::COINBASE_MATURITY;
use kd_epoch::config::F;
use kd_epoch::leaf::{self, LeafCircuit, Template, TxContext};
use kd_epoch::native::{LeafJob, leaf_count, replay};
use kd_epoch::statement::{Digest, PAYEE_DEPTH, PD, Pd, elements_n, root_level};
use kd_epoch::tree::leaf_statement;
use p3_field::PrimeCharacteristicRing;
use support::chain::{Builder, Chain, Scenario};

fn digest(bytes: &[u8; kd_core::field::PROOF_DIGEST_BYTES]) -> Digest {
    elements_n(bytes).expect("canonical digest")
}

/// kd-consensus' packing input of the blocks `s ..= last`, from the chain's bodies.
fn consensus_units(c: &Chain, s: u64, last: u64) -> Vec<BlockUnits> {
    let n_out = |h: u64| {
        if h == 0 {
            c.genesis_body.coinbase.outputs.len() as u64
        } else {
            c.block(h).body.coinbase.outputs.len() as u64
        }
    };
    (s..=last)
        .map(|h| BlockUnits {
            n_matured: h.checked_sub(COINBASE_MATURITY).map_or(0, n_out),
            shapes: c.block(h).body.txs.iter().map(|t| t.shape).collect(),
            n_out: n_out(h),
        })
        .collect()
}

/// Leaves per template over the checked epochs.
type Counts = BTreeMap<&'static str, usize>;

fn check_chain(
    name: &str,
    c: &Chain,
    tx: &TxContext,
    circuits: &mut HashMap<Template, LeafCircuit>,
    counts: &mut Counts,
) {
    let len = c.params.epoch_len;
    let epochs: Vec<u64> = (0..).take_while(|e| (e + 1) * len - 1 <= c.tip()).collect();
    // `n_leaves` of every claim on the chain, by epoch.
    let mut claimed = BTreeMap::new();
    for h in 1..=c.tip() {
        let base = c.header(h - 1).epochs_proven;
        for (i, &n) in c.block(h).body.coinbase.claims.iter().enumerate() {
            claimed.insert(base + i as u64, n);
        }
    }
    assert!(!claimed.is_empty());
    for e in epochs {
        let data = c.tracker.epoch_data(e).expect("complete epoch");
        let (s, last) = (data.start_height(), data.last());
        let mut jobs = Vec::new();
        let r = replay(&data, &mut |job: LeafJob| {
            jobs.push(job);
            Ok(())
        })
        .unwrap_or_else(|err| panic!("{name}: replay of epoch {e} failed: {err}"));

        // Native ⇄ consensus.
        assert_eq!(r.epoch, e);
        assert_eq!(r.final_height, last);
        assert_eq!(r.final_sigma, c.sigma(last), "{name}: σ at last({e})");
        assert_eq!(r.n, leaf_count(&data), "{name}: n({e})");
        assert_eq!(r.n, jobs.len() as u64);
        assert_eq!(r.templates.len(), jobs.len());
        assert_eq!(r.boundaries.len() as u64, r.n + 1);
        assert_eq!(
            r.boundaries.first(),
            Some(&digest(&c.header(s - 1).state_root)),
            "{name}: D_0 of {e}"
        );
        assert_eq!(
            r.boundaries.last(),
            Some(&digest(&c.header(last).state_root)),
            "{name}: D_n of {e}"
        );
        // The model's packing ⇄ kd-consensus' packing v1 and its n(E) (and the claims' n).
        let leaves = packing::pack(&consensus_units(c, s, last));
        let names: Vec<&str> = leaves.iter().map(|l| l.template.name()).collect();
        let model: Vec<&str> = r.templates.iter().map(|t| t.name()).collect();
        assert_eq!(model, names, "{name}: packing of epoch {e}");
        assert_eq!(c.tracker.state().leaf_count(e), Some(r.n), "{name}: n({e})");
        if let Some(&n) = claimed.get(&e) {
            assert_eq!(n, r.n, "{name}: n_leaves of the claim of {e}");
        }

        // Native ⇄ circuit.
        let d = root_level(r.n);
        let task: Pd = core::array::from_fn(|i| F::from_u64(1000 + e * 8 + i as u64));
        let pd = if d <= PAYEE_DEPTH + 1 {
            task
        } else {
            [F::ZERO; PD]
        };
        eprintln!(
            "{name}: epoch {e}: {} leaves, d = {d}, templates {:?}",
            r.n,
            r.templates.iter().map(|t| t.name()).collect::<Vec<_>>()
        );
        for (j, job) in jobs.iter().enumerate() {
            let t = job.witness.template;
            assert_eq!(job.index, j as u64);
            assert_eq!(t, r.templates[j]);
            assert_eq!(job.d_in, r.boundaries[j], "{name}: D_{j} of {e}");
            assert_eq!(job.d_out, r.boundaries[j + 1], "{name}: D_{} of {e}", j + 1);
            assert_eq!(job.witness.p, r.p);
            assert_eq!(job.witness.epoch, e);
            let circuit = circuits
                .entry(t)
                .or_insert_with(|| leaf::build_circuit(tx, t).expect("leaf circuit"));
            let got = circuit
                .run_statement(tx, &job.witness, d, &pd)
                .unwrap_or_else(|err| {
                    panic!("{name}: epoch {e} leaf {j} ({}) rejected: {err}", t.name())
                });
            let want = leaf_statement(&job.d_in, &job.d_out, &job.witness.p, e, d, &pd)
                .expect("native statement");
            assert_eq!(
                got,
                want,
                "{name}: statement of epoch {e} leaf {j} ({})",
                t.name()
            );
            *counts.entry(t.name()).or_default() += 1;
        }
    }
}

#[test]
fn real_chain_epochs_native_equals_circuit() {
    let c = Builder::build(&Scenario::standard(1, 0));
    let tx = TxContext::new(q128::PARAMS).expect("tx context");
    let mut circuits = HashMap::new();
    let mut counts = Counts::new();
    check_chain("seed 1", &c, &tx, &mut circuits, &mut counts);
    eprintln!("leaves per template: {counts:?}");
    for t in Template::ALL {
        assert!(
            counts.get(t.name()).is_some_and(|&n| n > 0),
            "no {} leaf",
            t.name()
        );
    }
}

#[test]
#[ignore = "slow: two more chains with real proofs"]
fn other_seeds_native_equals_circuit() {
    let tx = TxContext::new(q128::PARAMS).expect("tx context");
    let mut circuits = HashMap::new();
    let mut counts = Counts::new();
    for seed in [2, 3] {
        let c = Builder::build(&Scenario::standard(seed, 16));
        check_chain(&format!("seed {seed}"), &c, &tx, &mut circuits, &mut counts);
    }
    eprintln!("leaves per template: {counts:?}");
}
