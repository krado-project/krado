//! Consistency checks of [`EpochData`] against a built [`Chain`].

use kd_consensus::econ::{accumulate, record_root};
use kd_consensus::state::{BlockInput, ChainState};
use kd_consensus::weight::{implied_fee, nominal_weight};
use kd_core::field::DIGEST_BYTES;
use kd_core::ids;
use kd_core::tree::empty_roots;
use kd_core::types::{KEM_CT_BYTES, Shape};
use kd_core::wire::varint_len;
use kd_epoch::native::{ChainTracker, EpochData, Record};

use super::chain::{C, Chain, POW};

/// `|Tx(kind)|` (03 §3.5): version, kind, anchor, nullifiers, two outputs (cm, tag, enc_v)
/// and the first-contact ciphertexts.
pub fn tx_len(shape: Shape, fc: [bool; 2]) -> usize {
    3 + DIGEST_BYTES * shape.inputs()
        + 2 * (kd_core::field::WIDE_BYTES + 8 + 8)
        + KEM_CT_BYTES * fc.iter().filter(|&&b| b).count()
}

fn shape_of(n_in: usize) -> Shape {
    if n_in == 8 {
        Shape::EightToTwo
    } else {
        Shape::TwoToTwo
    }
}

/// Check the epoch data of `data.epoch` against the chain (records, `P_E`/`A_E`, start state,
/// anchor states, block contents, implied fees and the record sums of 04 §4.5.2 items 3–4).
#[allow(clippy::too_many_lines)]
pub fn check_epoch(chain: &Chain, data: &EpochData) {
    let p = &chain.params;
    let st = chain.tracker.state();
    let econ = st.econ();
    let e = data.epoch;
    assert_eq!(data.epoch_len, p.epoch_len);
    assert_eq!(data.anchor_window, p.anchor_window);
    let (first, last, s) = (data.first(), data.last(), data.start_height());
    let lo = first.saturating_sub(p.anchor_window);

    // Records.
    let heights: Vec<u64> = data.records.keys().copied().collect();
    assert_eq!(
        heights,
        (lo..=last).collect::<Vec<_>>(),
        "record heights of {e}"
    );
    for (&h, r) in &data.records {
        let hd = chain.header(h);
        assert_eq!(r.height, h);
        assert_eq!(Some(r.digest()), econ.record(h), "record {h}");
        assert_eq!(r.block_id, ids::block_id(hd));
        assert_eq!(r.state_root, hd.state_root);
        assert_eq!(r.fees, hd.fees);
        assert_eq!(Some(r.f_min), st.f_min_at(h));
        let k = if h == 0 {
            0
        } else {
            hd.epochs_proven - chain.header(h - 1).epochs_proven
        };
        assert_eq!(r.payouts.len() as u64, k);
    }
    // P_E against A_E of the chain.
    let p_e = record_root(&C, p, e, |h| data.records.get(&h).map(Record::digest)).expect("P_E");
    let prev = if e == 0 {
        [0; kd_core::field::PROOF_DIGEST_BYTES]
    } else {
        econ.epoch_commitment(e - 1).expect("A_{E-1}").1
    };
    let (r_last, a_e) = econ.epoch_commitment(e).expect("complete epoch");
    assert_eq!(accumulate(&C, &prev, &p_e, e), a_e, "A_E of {e}");
    assert_eq!(r_last, data.records[&last].state_root);

    // Start state.
    let start = &data.start;
    assert_eq!(start.height, s - 1);
    assert_eq!(start.sigma, chain.sigma(s - 1));
    assert_eq!(start.sigma.root(&C, s - 1), chain.header(s - 1).state_root);
    assert_eq!(
        start.notes.root(&C, &empty_roots(&C)),
        start.sigma.note_root
    );
    assert_eq!(start.notes.size(), start.sigma.note_count);
    assert_eq!(start.nullifiers.root(), start.sigma.nf_root);
    assert_eq!(start.nullifiers.count(), start.sigma.nf_count);
    assert_eq!(start.queue.root(), start.sigma.cbq_root);

    // Anchor states before the epoch.
    for (&a, sigma) in &data.anchor_sigmas {
        assert!(lo <= a && a < s, "anchor {a} outside the window before {e}");
        assert_eq!(*sigma, chain.sigma(a));
        assert_eq!(sigma.root(&C, a), data.records[&a].state_root);
    }

    // Blocks.
    assert_eq!(data.blocks.len() as u64, last + 1 - s);
    for (b, h) in data.blocks.iter().zip(s..=last) {
        let blk = chain.block(h);
        let body = &blk.body;
        let rec = &data.records[&h];
        assert_eq!(b.height, h);
        assert_eq!(b.txs.len(), body.txs.len());
        let outs: Vec<_> = body
            .coinbase
            .outputs
            .iter()
            .map(|o| (o.pd, o.value))
            .collect();
        assert_eq!(b.coinbase, outs);
        let counts: Vec<u32> = body
            .coinbase
            .claims
            .iter()
            .map(|&n| u32::try_from(kd_core::payee::payee_count(n)).expect("count"))
            .collect();
        assert_eq!(b.payee_counts, counts);
        assert_eq!(
            usize::from(b.extra_nonce_len),
            body.coinbase.extra_nonce.len()
        );
        let mut fees: u128 = 0;
        let mut weight: u64 = 0;
        for ((t, tx), w) in b.txs.iter().zip(&body.txs).zip(&blk.witnesses) {
            let a = t.anchor_height;
            assert!(
                a + p.anchor_window >= h && a < h,
                "anchor {a} of a tx at {h}"
            );
            assert_eq!(a % 256, u64::from(tx.anchor));
            if a < s {
                assert!(data.anchor_sigmas.contains_key(&a));
            }
            assert_eq!(t.statement.pool_id, 1);
            assert_eq!(t.statement.root, chain.sigma(a).note_root);
            assert_eq!(t.statement.nullifiers, tx.nullifiers);
            assert_eq!(t.statement.cm_out, [tx.outputs[0].cm, tx.outputs[1].cm]);
            assert_eq!(t.statement.txid, ids::txid(tx));
            assert_eq!(t.fee_tier, tx.fee_tier);
            assert_eq!(
                t.first_contact,
                [
                    tx.outputs[0].kem_ct.is_some(),
                    tx.outputs[1].kem_ct.is_some()
                ]
            );
            assert_eq!(t.proof, w.proofs[0].bytes);
            // The implied fee from the kind alone (as the circuit computes it).
            let shape = shape_of(t.statement.nullifiers.len());
            assert_eq!(shape, tx.shape);
            let len = tx_len(shape, t.first_contact);
            assert_eq!(len, tx.encode().len());
            let wmax = p.witness_max[usize::from(shape == Shape::EightToTwo)];
            let nominal = nominal_weight(p, len as u64, wmax);
            let fee = implied_fee(p, usize::from(t.fee_tier), data.records[&a].f_min, nominal)
                .expect("fee");
            assert_eq!(fee, u128::from(t.statement.fee), "implied fee at {h}");
            fees += fee;
            weight += nominal;
        }
        assert_eq!(fees, rec.fees);
        // Coinbase: group sums, total, W'.
        let n_pay: usize = b.payee_counts.iter().map(|&n| n as usize).sum();
        let mut at = 0usize;
        for (i, &n) in b.payee_counts.iter().enumerate() {
            let n = n as usize;
            let sum: u64 = b.coinbase[at..at + n].iter().map(|o| o.1).sum();
            assert_eq!(sum, rec.payouts[i], "payee group {i} at {h}");
            at += n;
        }
        let total: u128 = b.coinbase.iter().map(|o| u128::from(o.1)).sum();
        assert_eq!(total, rec.cb_total);
        let miner: u64 = b.coinbase[n_pay..]
            .iter()
            .map(|o| {
                assert!(o.1 >= p.min_coinbase_output);
                kd_core::field::WIDE_BYTES as u64 + varint_len(o.1) as u64
            })
            .sum();
        let perm =
            varint_len(b.coinbase.len() as u64) as u64 + miner + u64::from(b.extra_nonce_len);
        assert_eq!(weight + p.perm_mult * perm, rec.w_prime, "W' at {h}");
    }
}

/// Compare two epoch data of the same epoch field by field.
pub fn assert_same(a: &EpochData, b: &EpochData) {
    assert_eq!(a.epoch, b.epoch);
    assert_eq!(a.epoch_len, b.epoch_len);
    assert_eq!(a.anchor_window, b.anchor_window);
    assert_eq!(a.start.height, b.start.height);
    assert_eq!(a.start.sigma, b.start.sigma);
    assert_eq!(a.start.notes, b.start.notes);
    assert_eq!(a.start.nullifiers, b.start.nullifiers);
    assert_eq!(a.start.queue, b.start.queue);
    assert_eq!(a.records, b.records);
    assert_eq!(a.anchor_sigmas, b.anchor_sigmas);
    assert_eq!(a.blocks, b.blocks);
}

/// Apply blocks `from ..= to` of the chain to a tracker.
pub fn follow(chain: &Chain, t: &mut ChainTracker, from: u64, to: u64) {
    for h in from..=to {
        let b = chain.block(h);
        t.apply(&C, &chain.verifier, &b.header, &b.body, &b.witnesses, &POW)
            .unwrap_or_else(|e| panic!("block {h}: {e}"));
    }
}

/// Apply every block to a fresh consensus state (independent of the tracker); returns it.
pub fn replay_consensus(chain: &Chain) -> ChainState {
    let mut st = genesis_state(chain);
    for h in 1..=chain.tip() {
        let b = chain.block(h);
        st.apply_block(
            &C,
            &chain.verifier,
            BlockInput {
                header: &b.header,
                body: &b.body,
                witnesses: &b.witnesses,
                pow_hash: &POW,
            },
        )
        .unwrap_or_else(|e| panic!("block {h}: {e}"));
        assert_eq!(st.sigma(), chain.sigma(h));
    }
    st
}

/// The consensus state after the chain's genesis block.
pub fn genesis_state(chain: &Chain) -> ChainState {
    ChainState::from_genesis(
        chain.params.clone(),
        &C,
        &chain.genesis,
        &chain.genesis_body,
    )
    .expect("genesis")
}
