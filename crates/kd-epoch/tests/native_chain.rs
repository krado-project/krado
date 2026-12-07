//! The native model against `kd-consensus`: epochs of a chain built and validated by
//! `ChainState` (devnet parameters, real Poseidon1 (`π`) hashing, a verifier accepting every proof)
//! replay to exactly the consensus state, with `D_0 = R_{s(E)−1}`, `D_n = R_{last(E)}` and
//! `n(E)` as consensus counts it: coinbase-only blocks with epoch claims (payee groups, zero
//! shares, maturing commitments), and blocks with transactions of every kind (the
//! transactions carry mock proofs, so these epochs are checked without building witnesses).

mod native_util;

use std::collections::BTreeMap;

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_consensus::sigma::StateVector;
use kd_consensus::state::{
    BlockInput, ChainState, EPOCH_SYSTEM_ID, ProofVerifier, TX_SYSTEM_ID, genesis_block,
};
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::types::{BlockBody, EpochProof, KEM_CT_BYTES, Output, Proof, Shape, Tx, Witness};
use kd_epoch::native::synth::{digest, wide};
use kd_epoch::native::{BlockData, EpochData, Record, StartState, TxData};

struct AcceptAll;

impl ProofVerifier for AcceptAll {
    fn verify_tx(&self, _: &TxStatement, _: &Proof) -> bool {
        true
    }
    fn verify_epoch(&self, _: &ChainStatement, _: &Proof) -> bool {
        true
    }
}

fn pd(x: u32) -> kd_core::types::WideDigest {
    let mut d = [0u8; kd_core::field::WIDE_BYTES];
    d[48..].copy_from_slice(&x.to_le_bytes()); // element 12
    d[0] = 1;
    d
}

struct Built {
    params: Params,
    records: BTreeMap<u64, Record>,
    sigmas: BTreeMap<u64, StateVector>,
    bodies: BTreeMap<u64, BlockBody>,
    starts: BTreeMap<u64, StartState>,
    /// `n(E)` of every complete epoch, as consensus counts it.
    leaf_counts: BTreeMap<u64, u64>,
    /// The transactions of every block as the transition relation sees them.
    txs: BTreeMap<u64, Vec<TxData>>,
}

/// A transaction of `shape` for block `h` anchored at `h − 1` (canonical filler nullifiers and
/// commitments from `tag`), with first-contact ciphertexts `fc`.
fn tx(h: u64, tag: u64, shape: Shape, fc: [bool; 2]) -> Tx {
    let out = |j: u64, fc: bool| Output {
        cm: wide(tag * 10 + j),
        tag: [3; 8],
        enc_v: [4; 8],
        kem_ct: fc.then(|| Box::new([5u8; KEM_CT_BYTES])),
    };
    Tx {
        shape,
        fee_tier: u8::try_from(tag % 4).expect("tier"),
        anchor: u8::try_from((h - 1) % 256).expect("u8"),
        nullifiers: (0..shape.inputs() as u64)
            .map(|i| digest(tag * 100 + i + 1))
            .collect(),
        outputs: [out(0, fc[0]), out(1, fc[1])],
    }
}

/// A chain of `blocks` blocks on devnet parameters; `claims(h)` gives, per epoch block `h`
/// claims (in epoch order), the tag of its payee list (`P(n(E))` destinations from the tag on).
fn build(blocks: u64, claims: impl Fn(u64) -> Vec<u32>, txs: impl Fn(u64) -> Vec<Tx>) -> Built {
    let c = PoseidonCrypto;
    let params = Params {
        genesis_time: 1_800_000_000,
        ..Params::devnet()
    };
    let (gh, gb) = genesis_block(&params, &c, [9; 32]);
    let mut st = ChainState::from_genesis(params.clone(), &c, &gh, &gb).expect("genesis");
    let mut records = BTreeMap::new();
    let ge = st.econ();
    let rec0 = Record {
        height: 0,
        block_id: st.tip().id,
        state_root: gh.state_root,
        f_min: ge.f_min_at(0).expect("F_min(0)"),
        w_prime: u64::try_from(kd_consensus::econ::w_prime(&params, &gh, 0)).expect("W'"),
        fees: 0,
        cb_total: 0,
        payouts: vec![],
    };
    assert_eq!(Some(rec0.digest()), ge.record(0));
    records.insert(0, rec0);
    let mut sigmas = BTreeMap::from([(0, st.sigma())]);
    let mut bodies = BTreeMap::from([(0, gb)]);
    let mut starts = BTreeMap::new();
    let mut leaf_counts = BTreeMap::new();
    let mut txdata = BTreeMap::new();
    let mut time = gh.timestamp;
    for h in 1..=blocks {
        if h % params.epoch_len == 0 {
            starts.insert(
                h / params.epoch_len,
                StartState {
                    height: h - 1,
                    sigma: st.sigma(),
                    notes: st.frontier().clone(),
                    nullifiers: st.nullifier_tree().clone(),
                    queue: st.coinbase_queue().clone(),
                },
            );
        }
        let proven = st.epochs_proven();
        let eps: Vec<EpochProof> = claims(h)
            .into_iter()
            .enumerate()
            .map(|(i, tag)| {
                let epoch = proven + i as u64;
                let n = st.leaf_count(epoch).expect("n(E) of a complete epoch");
                let count = u32::try_from(kd_core::payee::payee_count(n)).expect("≤ 128");
                EpochProof {
                    epoch,
                    n_leaves: n,
                    payees: (0..count).map(|j| pd(tag + j)).collect(),
                    proof: Proof {
                        system_id: EPOCH_SYSTEM_ID,
                        bytes: vec![0; 4],
                    },
                }
            })
            .collect();
        let extra = vec![0x5a; usize::try_from(h % 7).expect("small")];
        let block_txs = txs(h);
        let pairs: Vec<(Tx, Witness)> = block_txs
            .iter()
            .map(|t| {
                let w = Witness {
                    proofs: vec![Proof {
                        system_id: TX_SYSTEM_ID,
                        bytes: vec![1; 8],
                    }],
                };
                (t.clone(), w)
            })
            .collect();
        let data: Vec<TxData> = block_txs
            .iter()
            .map(|t| {
                let (statement, _) = st.tx_statement(h, t).expect("statement");
                TxData {
                    statement,
                    anchor_height: st.resolve_anchor(h, t.anchor).expect("anchor"),
                    fee_tier: t.fee_tier,
                    first_contact: [t.outputs[0].kem_ct.is_some(), t.outputs[1].kem_ct.is_some()],
                    proof: vec![],
                }
            })
            .collect();
        txdata.insert(h, data);
        let (header, body, wits) = st
            .assemble_block(&c, &pairs, eps, pd(200), extra, time + 120)
            .expect("assemble");
        time = header.timestamp;
        let e = st.check_header(&c, &header, &[0; 32]).expect("header");
        let rec = Record {
            height: h,
            block_id: kd_core::ids::block_id(&header),
            state_root: header.state_root,
            f_min: e.f_min,
            w_prime: e.w_prime,
            fees: e.fees,
            cb_total: e.cb_total,
            payouts: e.claims.iter().map(|cl| cl.payout).collect(),
        };
        assert_eq!(rec.digest(), e.rec);
        st.apply_block(
            &c,
            &AcceptAll,
            BlockInput {
                header: &header,
                body: &body,
                witnesses: &wits,
                pow_hash: &[0; 32],
            },
        )
        .expect("valid block");
        records.insert(h, rec);
        sigmas.insert(h, st.sigma());
        if (h + 1) % params.epoch_len == 0 {
            let e = h / params.epoch_len;
            leaf_counts.insert(e, st.leaf_count(e).expect("n(E)"));
        }
        bodies.insert(h, body);
    }
    Built {
        params,
        records,
        sigmas,
        bodies,
        starts,
        leaf_counts,
        txs: txdata,
    }
}

fn epoch_data(b: &Built, epoch: u64) -> EpochData {
    let len = b.params.epoch_len;
    let aw = b.params.anchor_window;
    let first = epoch * len;
    let last = first + len - 1;
    let s = first.max(1);
    let start = if epoch == 0 {
        kd_epoch::native::synth::genesis_start()
    } else {
        b.starts[&epoch].clone()
    };
    let lo = first.saturating_sub(aw);
    let records = b
        .records
        .range(lo..=last)
        .map(|(h, r)| (*h, r.clone()))
        .collect();
    let anchor_sigmas = b.sigmas.range(lo..s).map(|(h, x)| (*h, *x)).collect();
    let blocks = (s..=last)
        .map(|h| {
            let body = &b.bodies[&h];
            let cb = &body.coinbase;
            BlockData {
                height: h,
                txs: b.txs.get(&h).cloned().unwrap_or_default(),
                coinbase: cb.outputs.iter().map(|o| (o.pd, o.value)).collect(),
                payee_counts: cb
                    .claims
                    .iter()
                    .map(|&n| u32::try_from(kd_core::payee::payee_count(n)).expect("small"))
                    .collect(),
                extra_nonce_len: u8::try_from(cb.extra_nonce.len()).expect("≤ 64"),
            }
        })
        .collect();
    EpochData {
        epoch,
        epoch_len: len,
        anchor_window: aw,
        start,
        records,
        anchor_sigmas,
        blocks,
    }
}

#[test]
fn consensus_chain_epochs_replay_to_the_consensus_state() {
    // Epochs of 20 blocks; claims: epoch 0 at 23, epoch 1 at 45, epochs 2 and 3 at 85,
    // epoch 4 at 105 (positional payee lists of P(n(E)) entries).
    let b = build(
        119,
        |h| match h {
            23 => vec![1000],
            45 => vec![2000],
            85 => vec![3000, 4000],
            105 => vec![5000],
            _ => vec![],
        },
        |_| vec![],
    );
    let c = PoseidonCrypto;
    for epoch in 0..6 {
        let data = epoch_data(&b, epoch);
        let (r, stats) = native_util::check_replay(&data);
        assert_eq!(
            r.n, b.leaf_counts[&epoch],
            "epoch {epoch}: n(E) of consensus"
        );
        let last = data.last();
        assert_eq!(r.final_sigma, b.sigmas[&last], "epoch {epoch}: final σ");
        assert_eq!(
            kd_epoch::statement::digest_bytes(r.boundaries.last().expect("D_n")),
            b.sigmas[&last].root(&c, last),
            "epoch {epoch}: D_n"
        );
        // Every block has a miner output; claims add payee outputs; maturity from h = 60.
        assert!(stats.outs >= data.blocks.len() as u64);
        if epoch >= 3 {
            // Block 0 (genesis) has no output; every later block has one at least.
            assert!(
                stats.matured >= data.blocks.len() as u64 - 1,
                "epoch {epoch}"
            );
        }
        if matches!(epoch, 1 | 2 | 4 | 5) {
            assert!(stats.advances >= 1, "epoch {epoch}: payee groups");
        }
    }
}

#[test]
fn consensus_chain_with_transactions_replays_to_the_consensus_state() {
    use Shape::{EightToTwo, TwoToTwo};
    // Epoch 1: two transactions in block 25 (both shapes), one with first-contact ciphertexts
    // in 27; epoch 2: two transactions in block 45 and one in 52; epoch 2 also claims epoch 0.
    let b = build(
        59,
        |h| if h == 47 { vec![7000] } else { vec![] },
        |h| match h {
            25 => vec![
                tx(h, 1, TwoToTwo, [false; 2]),
                tx(h, 2, EightToTwo, [true, false]),
            ],
            27 => vec![tx(h, 3, TwoToTwo, [true, true])],
            45 => vec![
                tx(h, 4, TwoToTwo, [false; 2]),
                tx(h, 5, EightToTwo, [false; 2]),
            ],
            52 => vec![tx(h, 6, TwoToTwo, [false, true])],
            _ => vec![],
        },
    );
    let c = PoseidonCrypto;
    for epoch in 0..3 {
        let data = epoch_data(&b, epoch);
        let r = kd_epoch::native::model::check(&data).expect("valid epoch");
        let last = data.last();
        assert_eq!(r.n, b.leaf_counts[&epoch], "epoch {epoch}: n(E)");
        assert_eq!(r.final_sigma, b.sigmas[&last], "epoch {epoch}: final σ");
        assert_eq!(
            kd_epoch::statement::digest_bytes(r.boundaries.last().expect("D_n")),
            b.sigmas[&last].root(&c, last),
            "epoch {epoch}: D_n"
        );
        assert_eq!(r.boundaries.len() as u64, r.n + 1);
    }
    // A nullifier spent earlier (block 52 repeats a nullifier of block 25) is refused.
    let mut data = epoch_data(&b, 2);
    let i = usize::try_from(52 - 40).expect("index");
    let first = b.txs[&25][0].statement.nullifiers[0];
    data.blocks[i].txs[0].statement.nullifiers[0] = first;
    let e = kd_epoch::native::model::check(&data).expect_err("spent nullifier");
    assert!(e.to_string().contains("nullifier already spent"), "{e}");
}
