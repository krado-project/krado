//! D65 / D76 (positional payees, D83) conformance vectors (`tests/vectors/d65.json`), checked by
//! the independent Python
//! reference `refimpl/independent/check_d65_vectors.py` (schema: docs/testing.md, "d65.json").
//!
//! Real hashing (`PoseidonCrypto`); proofs are mocks (a transaction proof is its statement
//! hash, an epoch proof the encoded chain statement), which does not affect any vector.
//!
//! `cargo test -p kd-consensus --test d65_vectors -- --ignored generate` rewrites the file; the
//! normal test checks that the committed file still matches.

use kd_consensus::cbq::{CoinbaseQueue, queue_digest};
use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::econ::{accumulate, header_record, last_of, record_root, split_payout, w_prime};
use kd_consensus::imt::NullifierTree;
use kd_consensus::packing::{BlockUnits, leaf_count, pack, unit_stream};
use kd_consensus::params::{EMISSION_SPEED_FACTOR, MONEY_SUPPLY, Params, VK_C};
use kd_consensus::payee::{
    MAX_LEAF_COUNT, Position, level_width, payee_count, payee_digest, position_digests, positions,
    root_level, split, task_level, total_units, units,
};
use kd_consensus::sigma::{StateVector, elements, limbs16_u64, limbs16_u128};
use kd_consensus::state::{
    BlockInput, ChainState, ConsensusCrypto, EPOCH_SYSTEM_ID, ProofVerifier, TX_SYSTEM_ID,
    genesis_block, genesis_sigma, tx_leaves,
};
use kd_core::ids;
use kd_core::statement::{ChainStatement, TxStatement};
use kd_core::tree::{Frontier, empty_roots};
use kd_core::types::{
    BlockBody, Coinbase, CoinbaseOutput, Digest, EpochProof, Header, Output, Proof, ProofDigest,
    Shape, Tx, WideDigest, Witness,
};
use kd_crypto::poseidon::DS_RUNSTATE;
use serde_json::{Value, json};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/d65.json");
const C: PoseidonCrypto = PoseidonCrypto;

/// A header modification (invalid economics cases).
type Tamper = Box<dyn Fn(&mut Header)>;

struct MockVerifier;

impl ProofVerifier for MockVerifier {
    fn verify_tx(&self, s: &TxStatement, proof: &Proof) -> bool {
        proof.bytes == C.statement_hash(s).to_vec()
    }
    fn verify_epoch(&self, s: &ChainStatement, proof: &Proof) -> bool {
        proof.bytes == s.encode()
    }
}

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

/// A canonical digest of `n` bytes from element values.
fn elems<const N: usize>(e: &[u32]) -> [u8; N] {
    let mut out = [0u8; N];
    for (c, v) in out.chunks_exact_mut(4).zip(e) {
        c.copy_from_slice(&v.to_le_bytes());
    }
    out
}

fn digest(tag: u32, x: u32) -> Digest {
    elems(&[x, tag, 7, 0, 0, 0, 0, 0, tag ^ x])
}

/// A payment destination (a wide digest, D338).
fn pd(tag: u32, x: u32) -> WideDigest {
    elems(&[x, tag, 7, 0, 0, 0, 0, 0, 0, 0, tag ^ x])
}

fn wide(tag: u32, x: u32) -> WideDigest {
    elems(&[
        x,
        tag,
        9,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        tag.wrapping_mul(31) % 1_000_000,
    ])
}

fn s(x: impl ToString) -> Value {
    Value::String(x.to_string())
}

fn devnet() -> Params {
    Params {
        genesis_time: 1_800_000_000,
        ..Params::devnet()
    }
}

/// Parameter overrides of the Python reference (lower-case 05 §5.1 names).
fn params_json(p: &Params) -> Value {
    json!({
        "slow_start": p.slow_start, "epoch_len": p.epoch_len, "epoch_min_depth": p.epoch_min_depth,
        "prune_depth": p.prune_depth, "max_epoch_leaves": p.max_epoch_leaves,
    })
}

fn header_json(name: &str, hd: &Header) -> Value {
    json!({
        "name": name, "hex": h(&hd.encode()), "block_id": h(&ids::block_id(hd)),
        "size": hd.encode().len(), "version": 1, "height": s(hd.height),
        "timestamp": s(hd.timestamp), "prev_id": h(&hd.prev_id), "tx_root": h(&hd.tx_root),
        "witness_root": h(&hd.witness_root), "state_root": h(&hd.state_root),
        "epoch_root": h(&hd.epoch_root), "weight": s(hd.weight), "fees": s(hd.fees),
        "generated": s(hd.generated), "epochs_proven": s(hd.epochs_proven), "nonce": s(hd.nonce),
    })
}

fn outputs_json(o: &[CoinbaseOutput]) -> Value {
    Value::Array(
        o.iter()
            .map(|o| json!({"pd": h(&o.pd), "v": s(o.value)}))
            .collect(),
    )
}

fn payees_json(p: &[WideDigest]) -> Value {
    Value::Array(p.iter().map(|pd| Value::String(h(pd))).collect())
}

fn coinbase_json(name: &str, cb: &Coinbase, p: &Params) -> Value {
    let b = cb.encode();
    let fixed = 2 + kd_core::wire::varint_len(cb.height);
    json!({
        "name": name, "hex": h(&b), "height": s(cb.height), "outputs": outputs_json(&cb.outputs),
        "claims": cb.claims,
        "extra_nonce": h(&cb.extra_nonce), "payee_section_size": cb.payee_section_len(),
        "weight_part": p.perm_mult * (b.len() - cb.payee_section_len() - fixed) as u64,
        "hash": h(&kd_crypto::kdf::sha3_labeled(kd_crypto::kdf::Sha3Label::Coinbase, &b)),
    })
}

fn epoch_proof_json(name: &str, e: &EpochProof) -> Value {
    json!({
        "name": name, "hex": h(&e.encode()), "epoch": s(e.epoch), "n_leaves": e.n_leaves,
        "payees": payees_json(&e.payees), "system_id": e.proof.system_id,
        "proof": h(&e.proof.bytes), "id": h(&ids::epoch_proof_id(e)),
        "y": h(&payee_digest(&C, e.n_leaves, &e.payees).expect("well formed")),
    })
}

fn invalid(name: &str, b: &[u8]) -> Value {
    json!({"name": name, "hex": h(b)})
}

// ------------------------------------------------------------------ a devnet chain

struct Built {
    params: Params,
    headers: Vec<Header>,
    bodies: Vec<BlockBody>,
    rows: Vec<Value>,
    sigmas: Vec<(u64, kd_consensus::sigma::StateVector)>,
    state: ChainState,
    claims: Vec<(EpochProof, ChainStatement)>,
}

fn tx(state: &ChainState, tag: u32, shape: Shape) -> (Tx, Witness) {
    let n_in = shape.inputs();
    let out = |j: u32| Output {
        cm: wide(tag, j),
        tag: [u8::try_from(tag % 256).unwrap_or(0); 8],
        enc_v: [3; 8],
        kem_ct: None,
    };
    let t = Tx {
        shape,
        fee_tier: u8::try_from(tag % 2).unwrap_or(0),
        anchor: u8::try_from(state.tip().height % 256).unwrap_or(0),
        nullifiers: (0..n_in)
            .map(|i| digest(tag, 100 + u32::try_from(i).unwrap_or(0)))
            .collect(),
        outputs: [out(1), out(2)],
    };
    let (st, _) = state
        .tx_statement(state.tip().height + 1, &t)
        .expect("statement");
    let w = Witness {
        proofs: vec![Proof {
            system_id: TX_SYSTEM_ID,
            bytes: C.statement_hash(&st).to_vec(),
        }],
    };
    (t, w)
}

fn raw(g: u128) -> u128 {
    (MONEY_SUPPLY - g.min(MONEY_SUPPLY)) >> EMISSION_SPEED_FACTOR
}

fn genesis_row(p: &Params, st: &ChainState, hd: &Header) -> Value {
    let z = p.full_reward_zone;
    json!({
        "height": 0, "G": s(0), "raw": s(raw(0)), "base_full": s(kd_consensus::reward::base_full(0)),
        "base": s(0), "M_L": s(z), "M_S": s(z), "base_p": s(0), "fees": s(0), "agg": s(0),
        "F_min": s(st.f_min_at(0).unwrap_or(0)), "k_h": 0, "claimed": s(0), "miner_cap": s(0),
        "cb_total": s(0), "W_prime": s(w_prime(p, hd, 0)), "header_size": hd.encode().len(),
        "block_id": h(&ids::block_id(hd)), "state_root": h(&hd.state_root), "claims": [],
        "valid": true,
    })
}

fn econ_row(e: &kd_consensus::econ::HeaderEcon, hd: &Header) -> Value {
    json!({
        "height": e.height, "G": s(e.g), "raw": s(raw(e.g)), "base_full": s(e.base_full),
        "base": s(e.base), "M_L": s(e.m_l), "M_S": s(e.m_s), "base_p": s(e.base_pen),
        "fees": s(e.fees), "agg": s(e.agg), "F_min": s(e.f_min), "k_h": e.claims.len(),
        "claimed": s(e.claimed), "miner_cap": s(e.miner_cap), "cb_total": s(e.cb_total),
        "W_prime": s(e.w_prime), "header_size": hd.encode().len(),
        "block_id": h(&ids::block_id(hd)), "state_root": h(&hd.state_root),
        "claims": e.claims.iter().map(|c| json!({
            "epoch": s(c.epoch), "AGG": s(c.agg), "incl": s(c.incl), "payout": s(c.payout)
        })).collect::<Vec<_>>(),
        "valid": true,
    })
}

/// 46 blocks on devnet parameters: transactions of both shapes, a block above `M_S`
/// (penalty), the claims of epochs 0 (a distinct payout destination per payee position) and
/// 1 (one destination at every position).
fn build_chain() -> Built {
    let p = devnet();
    let (gh, gb) = genesis_block(&p, &C, [0x42; 32]);
    let mut st = ChainState::from_genesis(p.clone(), &C, &gh, &gb).expect("genesis");
    let mut b = Built {
        rows: vec![genesis_row(&p, &st, &gh)],
        headers: vec![gh],
        bodies: vec![gb],
        sigmas: vec![(0, st.sigma())],
        params: p.clone(),
        state: st.clone(),
        claims: Vec::new(),
    };
    let mut tag = 1u32;
    let mut time = p.genesis_time.unsigned_abs() + 120;
    let miner = pd(999, 1);
    for height in 1..=46u64 {
        let mut txs = Vec::new();
        let n_tx = match height {
            3 => 2,
            7 => 1,
            // Above M_S = Z: penalised base reward. 22 transactions 2→2 (167 831 units each)
            // and 7 of 8→2 (187 056, every fourth) weigh W' = 5 002 650 ≈ 1.25 · Z with the
            // nominal weights of D385, below the block limit 2 · M_S (60 transactions with V1's).
            15 => 29,
            25 | 33 => 3,
            _ => 0,
        };
        for i in 0..n_tx {
            let shape = if i % 4 == 3 || height == 7 {
                Shape::EightToTwo
            } else {
                Shape::TwoToTwo
            };
            txs.push(tx(&st, tag, shape));
            tag += 1;
        }
        let mut eps = Vec::new();
        let mut want: Vec<u64> = Vec::new();
        if height == 22 {
            want.push(0);
        }
        if height == 43 {
            want.push(1);
        }
        if height == 45 {
            want.push(2); // not complete: epoch 2 ends at 59 (skipped below)
        }
        for e in want {
            if last_of(&p, e).is_some_and(|l| l + p.epoch_min_depth <= height) {
                let n_leaves = st.leaf_count(e).expect("n(E)");
                let payees = (0..payee_count(n_leaves))
                    .map(|p| {
                        if e == 0 {
                            pd(500, u32::try_from(p).unwrap_or(0))
                        } else {
                            pd(600, 0)
                        }
                    })
                    .collect();
                let mut ep = EpochProof {
                    epoch: e,
                    n_leaves,
                    payees,
                    proof: Proof {
                        system_id: EPOCH_SYSTEM_ID,
                        bytes: vec![],
                    },
                };
                let cs = st.chain_statement_for(&C, &ep).expect("statement");
                ep.proof.bytes = cs.encode();
                b.claims.push((ep.clone(), cs));
                eps.push(ep);
            }
        }
        let (hd, body, w) = st
            .assemble_block(
                &C,
                &txs,
                eps,
                miner,
                vec![u8::try_from(height).unwrap_or(0)],
                time,
            )
            .expect("assemble");
        let e = st
            .econ()
            .derive(&p, &C, &hd, &ids::block_id(&hd))
            .expect("header rules");
        b.rows.push(econ_row(&e, &hd));
        st.apply_block(
            &C,
            &MockVerifier,
            BlockInput {
                header: &hd,
                body: &body,
                witnesses: &w,
                pow_hash: &[0; 32],
            },
        )
        .expect("valid block");
        b.sigmas.push((height, st.sigma()));
        b.headers.push(hd);
        b.bodies.push(body);
        time += 120;
    }
    b.state = st;
    b
}

fn gen_economics(b: &Built) -> Value {
    let p = &b.params;
    let econ = b.state.econ();
    let tip = b.state.tip().height;
    let records: Vec<Value> = (0..=tip)
        .map(|hh| Value::String(h(&econ.record(hh).unwrap_or([0; 52]))))
        .collect();
    let mut p_e = Vec::new();
    let mut a_e = Vec::new();
    let mut e = 0u64;
    while let Some((_, acc)) = econ.epoch_commitment(e) {
        let root = record_root(&C, p, e, |x| econ.record(x)).unwrap_or([0; 52]);
        p_e.push(json!({"epoch": e, "root": h(&root)}));
        a_e.push(json!({"epoch": e, "root": h(&acc)}));
        e += 1;
    }
    // The chain must keep a penalised block (W' > M_S): without one the vectors no longer
    // cross-check penalty(), `agg` on a penalised base or miner_cap after a penalty.
    assert!(
        b.rows.iter().any(|r| r["base_p"] != r["base"]),
        "no penalised block in the vector chain"
    );
    let main = json!({
        "name": "devnet chain (txs, penalty, maturity, claims of epochs 0 and 1)",
        "params": params_json(p),
        "headers": b.headers.iter().map(|x| h(&x.encode())).collect::<Vec<_>>(),
        "rows": b.rows, "records": records, "p_e": p_e, "a_e": a_e,
    });
    // Invalid headers on top of the chain: each tampered header is the last one.
    let mut cases = vec![main];
    let base_headers: Vec<String> = b.headers.iter().map(|x| h(&x.encode())).collect();
    let pairs: Vec<(Tx, Witness)> = vec![];
    let (good, _, _) = b
        .state
        .assemble_block(&C, &pairs, vec![], pd(999, 1), vec![], u64::MAX >> 30)
        .expect("assemble");
    let tamper: Vec<(&str, Tamper)> = vec![
        (
            "generated one unit above the cap",
            Box::new(|x: &mut Header| x.generated += 1),
        ),
        (
            "generated below the payouts",
            Box::new(|x: &mut Header| x.generated = 0),
        ),
        (
            "weight above 2·M_S",
            Box::new(|x: &mut Header| x.weight = 8_000_001),
        ),
        ("W' negative", Box::new(|x: &mut Header| x.weight = 100)),
        (
            "claim of an incomplete epoch",
            Box::new(|x: &mut Header| x.epochs_proven += 1),
        ),
        (
            "five claims",
            Box::new(|x: &mut Header| x.epochs_proven += 5),
        ),
    ];
    for (name, f) in tamper {
        let mut x = good.clone();
        f(&mut x);
        let mut headers = base_headers.clone();
        headers.push(h(&x.encode()));
        cases.push(json!({
            "name": name, "params": params_json(p), "headers": headers,
            "rows": [{"height": b.headers.len(), "valid": false}],
        }));
    }
    // Header rule 4, `fees_h ≤ G(h)` (D82): the edge case is valid, one unit more is not.
    let g = b.headers.last().expect("chain").generated;
    let mut edge = good.clone();
    edge.fees = g;
    let e_edge = b
        .state
        .econ()
        .derive(p, &C, &edge, &ids::block_id(&edge))
        .expect("fees = G(h) is valid");
    let mut headers = base_headers.clone();
    headers.push(h(&edge.encode()));
    cases.push(json!({
        "name": "fees = G(h) (valid)", "params": params_json(p), "headers": headers,
        "rows": [econ_row(&e_edge, &edge)],
    }));
    let mut over = good.clone();
    over.fees = g + 1;
    assert!(
        b.state
            .econ()
            .derive(p, &C, &over, &ids::block_id(&over))
            .is_err(),
        "fees = G(h) + 1 must fail header rule 4"
    );
    let mut headers = base_headers.clone();
    headers.push(h(&over.encode()));
    cases.push(json!({
        "name": "fees = G(h) + 1", "params": params_json(p), "headers": headers,
        "rows": [{"height": b.headers.len(), "valid": false}],
    }));
    let mut headers = base_headers;
    headers.push(h(&good.encode()));
    let e = b
        .state
        .econ()
        .derive(p, &C, &good, &ids::block_id(&good))
        .expect("good header");
    cases.push(json!({
        "name": "next header (valid)", "params": params_json(p), "headers": headers,
        "rows": [econ_row(&e, &good)],
    }));
    Value::Array(cases)
}

// ------------------------------------------------------------------ running state D(ρ)

/// The accumulator `acc` of an open running state (04 §4.5.3).
struct Acc {
    fees: u128,
    weight: u64,
    cb: u128,
    out_index: u32,
    phase: u32,
    q_new: ProofDigest,
    q_mat: ProofDigest,
    matured_left: u32,
    grp: u32,
    grp_n: u32,
    grp_acc: u64,
}

/// `D(ρ)` (04 §4.5.3): `R_h` when closed, else `S12(DS_RUNSTATE, limbs16_u64(h) ‖ σ ‖ acc)`.
fn running_state_digest(hh: u64, sg: &StateVector, acc: Option<&Acc>) -> ProofDigest {
    let Some(a) = acc else {
        return sg.root(&C, hh);
    };
    let mut x = limbs16_u64(hh).to_vec();
    x.extend(sg.to_elements());
    x.extend(limbs16_u128(a.fees));
    x.extend(limbs16_u64(a.weight));
    x.extend(limbs16_u128(a.cb));
    x.extend([a.out_index, a.phase]);
    x.extend(elements(&a.q_new));
    x.extend(elements(&a.q_mat));
    x.extend([a.matured_left, a.grp, a.grp_n]);
    x.extend(limbs16_u64(a.grp_acc));
    assert_eq!(
        x.len(),
        106,
        "D(ρ) absorbs 106 elements (47-element σ, 13-element q)"
    );
    C.s12(DS_RUNSTATE, &x)
}

fn acc_json(a: &Acc) -> Value {
    json!({
        "fees_acc": s(a.fees), "weight_acc": s(a.weight), "cb_acc": s(a.cb),
        "out_index": a.out_index, "phase": a.phase, "q_new": h(&a.q_new), "q_mat": h(&a.q_mat),
        "matured_left": a.matured_left, "grp": a.grp, "grp_n": a.grp_n, "grp_acc": s(a.grp_acc),
    })
}

fn gen_running_state(b: &Built) -> Value {
    let sigma_of = |hh: u64| {
        b.sigmas
            .iter()
            .find(|(k, _)| *k == hh)
            .map(|(_, sg)| *sg)
            .expect("σ of the chain")
    };
    let (s22, s43) = (sigma_of(22), sigma_of(43));
    let q = |j: u64, n: u32| {
        let cms: Vec<WideDigest> = (0..n).map(|k| wide(77, k)).collect();
        queue_digest(&C, j, &cms)
    };
    let cases: Vec<(&str, u64, StateVector, Option<Acc>)> = vec![
        ("closed after block 22 (R_22)", 22, s22, None),
        (
            "open, maturing (phase 1)",
            23,
            s22,
            Some(Acc {
                fees: 0,
                weight: 0,
                cb: 0,
                out_index: 0,
                phase: 1,
                q_new: q(23, 0),
                q_mat: q(3, 1),
                matured_left: 2,
                grp: 0,
                grp_n: 0,
                grp_acc: 0,
            }),
        ),
        (
            "open, transactions (phase 2)",
            23,
            s22,
            Some(Acc {
                fees: 3_000_000_123,
                weight: 41_234,
                cb: 0,
                out_index: 0,
                phase: 2,
                q_new: q(23, 0),
                q_mat: q(3, 3),
                matured_left: 0,
                grp: 0,
                grp_n: 0,
                grp_acc: 0,
            }),
        ),
        (
            "open, coinbase payee group (phase 3, wide values)",
            44,
            s43,
            Some(Acc {
                fees: (1 << 100) + 5,
                weight: 7_999_999,
                cb: (1 << 120) + 77,
                out_index: 3,
                phase: 3,
                q_new: q(44, 3),
                q_mat: q(24, 2),
                matured_left: 0,
                grp: 1,
                grp_n: 2,
                grp_acc: u64::MAX - 1,
            }),
        ),
    ];
    Value::Array(
        cases
            .iter()
            .map(|(name, hh, sg, acc)| {
                let mut v = json!({
                    "name": name, "height": hh, "sigma": h(&sg.encode()),
                    "digest": h(&running_state_digest(*hh, sg, acc.as_ref())),
                });
                if let Some(a) = acc {
                    v["acc"] = acc_json(a);
                }
                v
            })
            .collect(),
    )
}

fn gen_genesis() -> Value {
    let sg = genesis_sigma(&C);
    json!({
        "note_root": h(&sg.note_root), "nf_root": h(&sg.nf_root),
        "q_0": h(&queue_digest(&C, 0, &[])),
        "cbq_root": h(&sg.cbq_root), "sigma": h(&sg.encode()), "state_root": h(&sg.root(&C, 0)),
    })
}

fn gen_headers(b: &Built) -> Value {
    let mut v: Vec<Value> = [0usize, 1, 15, 22, 43]
        .iter()
        .map(|&i| header_json(&format!("chain block {i}"), &b.headers[i]))
        .collect();
    let mut max = b.headers[1].clone();
    max.height = u64::MAX;
    max.timestamp = u64::MAX;
    max.weight = u64::MAX;
    max.fees = u128::MAX;
    max.generated = u128::MAX;
    max.epochs_proven = u64::MAX;
    max.nonce = u64::MAX;
    v.push(header_json(
        "all integer fields at their maximum (263 bytes)",
        &max,
    ));
    let mut min = b.headers[1].clone();
    min.height = 0;
    min.timestamp = 0;
    min.weight = 0;
    min.fees = 0;
    min.generated = 0;
    min.epochs_proven = 0;
    v.push(header_json("all integer fields zero (195 bytes)", &min));
    let mut p = min.clone();
    p.state_root = elems::<52>(&[kd_core::field::P - 1; 13]);
    v.push(header_json("state_root elements p − 1", &p));
    Value::Array(v)
}

fn gen_header_invalid(b: &Built) -> Value {
    let base = b.headers[1].clone();
    let enc = base.encode();
    let mut v = Vec::new();
    let mut x = enc.clone();
    x[0] = 2;
    v.push(invalid("version 2", &x));
    let mut x = enc.clone();
    x.push(0);
    v.push(invalid("trailing byte", &x));
    v.push(invalid(
        "truncated (no nonce byte 8)",
        &enc[..enc.len() - 1],
    ));
    // state_root starts after version, height, timestamp and three 48-byte roots.
    let off = 1
        + kd_core::wire::varint_len(base.height)
        + kd_core::wire::varint_len(base.timestamp)
        + 144;
    let mut x = enc.clone();
    x[off..off + 4].copy_from_slice(&kd_core::field::P.to_le_bytes());
    v.push(invalid("state_root element 0 = p", &x));
    let mut x = enc.clone();
    x[off + 48..off + 52].copy_from_slice(&u32::MAX.to_le_bytes());
    v.push(invalid("state_root element 12 = 2^32 − 1", &x));
    // The integer fields: re-encode with a bad `fees` varint.
    let mut prefix = Vec::new();
    let mut zero = base.clone();
    zero.fees = 0;
    zero.generated = 0;
    zero.epochs_proven = 0;
    let ze = zero.encode();
    // ze ends with fees(1) generated(1) epochs_proven(1) nonce(8).
    prefix.extend_from_slice(&ze[..ze.len() - 11]);
    let tail = &ze[ze.len() - 10..]; // generated, epochs_proven, nonce
    let mut x = prefix.clone();
    x.extend_from_slice(&[0x80, 0x00]);
    x.extend_from_slice(tail);
    v.push(invalid("fees: overlong varint", &x));
    let mut x = prefix.clone();
    x.extend_from_slice(&[0xff; 18]);
    x.push(0x04);
    x.extend_from_slice(tail);
    v.push(invalid("fees: varint value 2^128 + …", &x));
    let mut x = prefix.clone();
    x.extend_from_slice(&[0xff; 19]);
    x.push(0x01);
    x.extend_from_slice(tail);
    v.push(invalid("fees: 20-byte varint", &x));
    // weight (u64): 11-byte varint.
    let mut w = base.clone();
    w.weight = 0;
    let we = w.encode();
    let woff = off + 52 + 48;
    let mut x = we[..woff].to_vec();
    x.extend_from_slice(&[0xff; 9]);
    x.push(0x02);
    x.extend_from_slice(&we[woff + 1..]);
    v.push(invalid("weight: varint above u64", &x));
    Value::Array(v)
}

fn gen_state_root(b: &Built) -> Value {
    Value::Array(
        b.sigmas
            .iter()
            .filter(|(hh, _)| [0u64, 1, 3, 7, 15, 22, 43, 46].contains(hh))
            .map(|(hh, sg)| {
                json!({"name": format!("block {hh}"), "height": hh, "sigma": h(&sg.encode()),
                       "state_root": h(&sg.root(&C, *hh))})
            })
            .collect(),
    )
}

fn gen_note_tree() -> Value {
    let empty = empty_roots(&C);
    let mut v = Vec::new();
    for n in [0u32, 1, 2, 3, 5, 8, 17] {
        let mut f = Frontier::default();
        let cms: Vec<WideDigest> = (0..n).map(|i| wide(77, i)).collect();
        for cm in &cms {
            f.append(&C, *cm).expect("append");
        }
        v.push(json!({"name": format!("{n} leaves"), "cms": cms.iter().map(|c| h(c)).collect::<Vec<_>>(),
                      "root": h(&f.root(&C, &empty)), "count": n}));
    }
    Value::Array(v)
}

fn gen_nullifier_tree() -> Value {
    let mut v = Vec::new();
    let p1 = kd_core::field::P - 1;
    let sets: Vec<(&str, Vec<Digest>)> = vec![
        ("single", vec![digest(1, 1)]),
        (
            "ascending, descending, equal high elements",
            vec![
                elems(&[5, 0, 0, 0, 0, 0, 0, 0, 1]),
                elems(&[1, 0, 0, 0, 0, 0, 0, 0, 2]),
                elems(&[0, 0, 0, 0, 0, 0, 0, 0, 1]), // equal element 8, smaller element 0
                elems(&[6, 0, 0, 0, 0, 0, 0, 0, 1]),
                elems(&[1, 0, 0, 0, 0, 0, 0, 0, 0]), // the smallest nonzero digest
                elems(&[p1; 9]),                     // the largest digest
                elems(&[0x100, 0, 0, 0, 0, 0, 0, 0, 0]), // byte order would put it first
                elems(&[0xff, 0, 0, 0, 0, 0, 0, 0, 0]),
            ],
        ),
        (
            "70 pseudo-random (crosses level-6 nodes)",
            (0..70).map(|i| digest(31 + i * 7, i * i + 3)).collect(),
        ),
    ];
    for (name, inserts) in sets {
        let mut t = NullifierTree::new(&C);
        let initial = t.root();
        let mut roots = Vec::new();
        for x in &inserts {
            let mut d = t.begin();
            t.insert(&mut d, x).expect("fresh");
            t.commit(&C, d);
            roots.push(h(&t.root()));
        }
        let mut rejects = vec![h(&[0u8; 36])];
        rejects.push(h(&inserts[0]));
        rejects.push(h(&inserts[inserts.len() - 1]));
        v.push(json!({
            "name": name, "inserts": inserts.iter().map(|x| h(x)).collect::<Vec<_>>(),
            "roots": roots, "root": h(&t.root()), "count": t.count(), "initial_root": h(&initial),
            "rejects": rejects,
        }));
    }
    Value::Array(v)
}

fn gen_cbq(b: &Built) -> Value {
    let mut v = Vec::new();
    for (hh, body) in b
        .bodies
        .iter()
        .enumerate()
        .filter(|(i, _)| [0usize, 1, 22, 43].contains(i))
    {
        let hh = hh as u64;
        let cms: Vec<WideDigest> = body
            .coinbase
            .outputs
            .iter()
            .enumerate()
            .map(|(k, o)| C.coinbase_cm(&o.pd, o.value, hh, u32::try_from(k).unwrap_or(0)))
            .collect();
        v.push(json!({
            "name": format!("coinbase of block {hh}"), "height": hh,
            "outputs": outputs_json(&body.coinbase.outputs),
            "cms": cms.iter().map(|c| h(c)).collect::<Vec<_>>(), "q": h(&queue_digest(&C, hh, &cms)),
        }));
    }
    Value::Array(v)
}

fn gen_cbq_root() -> Value {
    let mut v = Vec::new();
    let mut q = CoinbaseQueue::genesis(&C);
    let snap = |q: &CoinbaseQueue, name: &str, v: &mut Vec<Value>| {
        let slots: Vec<Value> = (0..64)
            .filter_map(|i| {
                q.slot(i)
                    .filter(|x| *x != [0; 52])
                    .map(|x| json!({"slot": i, "q": h(&x)}))
            })
            .collect();
        v.push(json!({"name": name, "slots": slots, "root": h(&q.root())}));
    };
    snap(&q, "genesis", &mut v);
    for hh in 1..=70u64 {
        let cms: Vec<WideDigest> = (0..(hh % 3))
            .map(|k| wide(55, u32::try_from(hh * 3 + k).unwrap_or(0)))
            .collect();
        q.commit(&C, hh, cms);
        if [1u64, 2, 63, 64, 70].contains(&hh) {
            snap(&q, &format!("after block {hh}"), &mut v);
        }
    }
    Value::Array(v)
}

fn gen_coinbase(b: &Built) -> Value {
    let p = &b.params;
    let mut v: Vec<Value> = [0usize, 1, 22, 43]
        .iter()
        .map(|&i| coinbase_json(&format!("chain block {i}"), &b.bodies[i].coinbase, p))
        .collect();
    // Two claims of n = 1 (P(1) = 2 payee outputs each, D145), then two miner outputs.
    let out = |i: u32, value: u64| CoinbaseOutput {
        pd: pd(1, i),
        value,
    };
    let synthetic = Coinbase {
        height: 300,
        outputs: vec![
            out(1, 0),
            out(2, 127),
            out(1, 128),
            out(3, 5),
            out(4, u64::MAX),
            out(5, 1_000_000),
        ],
        claims: vec![1, 1],
        extra_nonce: vec![0xab; 64],
    };
    v.push(coinbase_json(
        "two claims of n = 1, zero payee output, max miner output",
        &synthetic,
        p,
    ));
    // One claim of the largest leaf count: 127 payee outputs, one miner output.
    let max = Coinbase {
        height: 301,
        outputs: (0..=127u32)
            .map(|i| out(10 + i % 7, u64::from(i) << 40))
            .collect(),
        claims: vec![MAX_LEAF_COUNT],
        extra_nonce: vec![],
    };
    v.push(coinbase_json("one claim of n = 2^23", &max, p));
    Value::Array(v)
}

fn gen_coinbase_invalid() -> Value {
    let base = Coinbase {
        height: 5,
        outputs: vec![CoinbaseOutput {
            pd: pd(2, 1),
            value: 7,
        }],
        claims: vec![],
        extra_nonce: vec![],
    };
    let mut v = Vec::new();
    let with = |claims: Vec<u64>| {
        Coinbase {
            claims,
            ..base.clone()
        }
        .encode()
    };
    v.push(invalid("claim with leaf count 0", &with(vec![0])));
    v.push(invalid(
        "claim with leaf count 2^23 + 1",
        &with(vec![MAX_LEAF_COUNT + 1]),
    ));
    v.push(invalid(
        "claim with leaf count u64::MAX",
        &with(vec![u64::MAX]),
    ));
    v.push(invalid("five claims", &with(vec![1; 5])));
    // n_claims = 1 with the leaf count 1 as the overlong varint 0x81 0x00.
    let mut x = base.encode();
    let n = x.len();
    x.truncate(n - 2); // n_claims = 0, extra_nonce length 0
    x.extend_from_slice(&[1, 0x81, 0x00, 0]);
    v.push(invalid("claim leaf count overlong varint", &x));
    // n_claims = 1 and nothing else.
    let mut x = base.encode();
    let n = x.len();
    x.truncate(n - 2);
    x.push(1);
    v.push(invalid("claims section truncated", &x));
    let mut x = with(vec![2]);
    x.push(0);
    v.push(invalid("trailing byte", &x));
    let mut x = base.encode();
    x[0] = 2;
    v.push(invalid("version 2", &x));
    let mut x = Coinbase {
        extra_nonce: vec![1; 64],
        ..base.clone()
    }
    .encode();
    let n = x.len();
    x[n - 65] = 65;
    x.push(1);
    v.push(invalid("extra_nonce 65 bytes", &x));
    let mut x = base.encode();
    // version, height, n_out, then pd element 0.
    x[3..7].copy_from_slice(&kd_core::field::P.to_le_bytes());
    v.push(invalid("output pd element 0 = p", &x));
    Value::Array(v)
}

/// A positional epoch proof of `n` leaves with `pick(p)` at position `p`.
fn positional(
    epoch: u64,
    n: u64,
    pick: impl Fn(usize) -> WideDigest,
    proof: Vec<u8>,
) -> EpochProof {
    EpochProof {
        epoch,
        n_leaves: n,
        payees: (0..payee_count(n)).map(pick).collect(),
        proof: Proof {
            system_id: 2,
            bytes: proof,
        },
    }
}

fn gen_epoch_proof(b: &Built) -> Value {
    let mut v: Vec<Value> = b
        .claims
        .iter()
        .map(|(e, _)| epoch_proof_json(&format!("claim of epoch {}", e.epoch), e))
        .collect();
    let cases = [
        (
            "n = 1, one pd at every position, empty proof",
            positional(7, 1, |_| pd(3, 3), vec![]),
        ),
        (
            "n = 65 (task level 2), distinct pd",
            positional(8, 65, |p| pd(4, u32::try_from(p).unwrap_or(0)), vec![9; 5]),
        ),
        (
            "n = 2^23 (127 payees), epoch u64::MAX",
            positional(
                u64::MAX,
                MAX_LEAF_COUNT,
                |p| pd(5, u32::try_from(p % 3).unwrap_or(0)),
                vec![1, 2],
            ),
        ),
    ];
    for (name, e) in &cases {
        assert_eq!(e.check_form(), Ok(()));
        v.push(epoch_proof_json(name, e));
    }
    Value::Array(v)
}

fn gen_epoch_proof_invalid() -> Value {
    let a: WideDigest = elems(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let ep = |n_leaves: u64, payees: Vec<WideDigest>| {
        EpochProof {
            epoch: 4,
            n_leaves,
            payees,
            proof: Proof {
                system_id: 2,
                bytes: vec![1, 2, 3],
            },
        }
        .encode()
    };
    // n = 2: P(2) = 3 (two tasks and the root; the chain step is not a position, D145).
    let mut v = vec![
        invalid("leaf count 0", &ep(0, vec![])),
        invalid("leaf count 2^23 + 1", &ep(MAX_LEAF_COUNT + 1, vec![a; 127])),
        invalid("2 payees for n = 2", &ep(2, vec![a; 2])),
        // The fourth pd (the removed chain position) is read as `system_id = 1`,
        // `len = 0`, then 55 bytes trail (50 of that pd, 5 of the proof).
        invalid(
            "4 payees for n = 2 (the removed chain position, D145)",
            &ep(2, vec![a; 4]),
        ),
    ];
    let mut x = ep(2, vec![a; 3]);
    x.push(0);
    v.push(invalid("trailing byte", &x));
    let mut x = ep(2, vec![a; 3]);
    // epoch (1), n_leaves (1), then pd element 0.
    x[2..6].copy_from_slice(&kd_core::field::P.to_le_bytes());
    v.push(invalid("payee pd element 0 = p", &x));
    let mut x = ep(2, vec![a; 3]);
    x[1] = 0x82;
    x.insert(2, 0x00);
    v.push(invalid("leaf count overlong varint", &x));
    // proof length 2 000 001 (no bytes follow).
    let mut x = ep(2, vec![a; 3]);
    x.truncate(x.len() - 4);
    x.extend_from_slice(&[0x81, 0x89, 0x7a]);
    v.push(invalid("proof length above MAX_EPOCH_PROOF_BYTES", &x));
    Value::Array(v)
}

const SHAPE_NS: [u64; 27] = [
    1,
    2,
    3,
    4,
    5,
    7,
    8,
    9,
    23,
    63,
    64,
    65,
    66,
    127,
    128,
    129,
    1000,
    4095,
    4096,
    4097,
    8_024_482,
    (1 << 20) + 3,
    (1 << 22) + 1,
    (1 << 23) - 1,
    1 << 23,
    1 << 21,
    (1 << 21) - 1,
];

fn gen_payee_positions() -> Value {
    Value::Array(
        SHAPE_NS
            .iter()
            .map(|&n| {
                let ps = positions(n);
                assert_eq!(ps.len(), payee_count(n));
                // The root is last; the chain step is not a payee position (D145).
                let tree: Vec<Value> = ps
                    .iter()
                    .map(|p| match p {
                        Position::Node { level, index } => json!([level, index]),
                    })
                    .collect();
                let u = units(n);
                assert_eq!(u.iter().sum::<u64>(), total_units(n));
                json!({
                    "name": format!("n = {n}"), "n": n, "d": root_level(n), "k_task": task_level(n),
                    "task_count": level_width(n, task_level(n)), "count": payee_count(n),
                    "positions": tree, "units": u, "total_units": total_units(n),
                })
            })
            .collect(),
    )
}

fn gen_payee_digest() -> Value {
    let mut v = Vec::new();
    let mut cases: Vec<(String, u64, Vec<WideDigest>)> = [1u64, 2, 3, 5, 64, 65, 130, 4097]
        .iter()
        .map(|&n| {
            let tag = 800 + u32::try_from(n).unwrap_or(0);
            let l = (0..payee_count(n))
                .map(|p| pd(tag, u32::try_from(p).unwrap_or(0)))
                .collect();
            (format!("n = {n}, distinct pd"), n, l)
        })
        .collect();
    cases.push(("n = 3, one pd".into(), 3, vec![pd(900, 0); payee_count(3)]));
    cases.push((
        "n = 2^23, two pd".into(),
        MAX_LEAF_COUNT,
        (0..payee_count(MAX_LEAF_COUNT))
            .map(|p| pd(901, u32::try_from(p % 2).unwrap_or(0)))
            .collect(),
    ));
    for (name, n, l) in cases {
        let all = position_digests(&C, n, &l).expect("well formed");
        assert_eq!(all.len(), l.len() + 1);
        let nodes: Vec<Value> = positions(n)
            .iter()
            .zip(&all)
            .map(|(p, y)| match p {
                Position::Node { level, index } => json!({"k": level, "i": index, "y": h(y)}),
            })
            .collect();
        let y = payee_digest(&C, n, &l).expect("well formed");
        assert_eq!(all.last(), Some(&y));
        v.push(json!({
            "name": name, "n": n, "payees": payees_json(&l), "y": h(&y), "nodes": nodes,
        }));
    }
    Value::Array(v)
}

fn gen_split() -> Value {
    let cases: Vec<(&str, u64, u64)> = vec![
        ("n = 1", 100, 1),
        ("n = 1, zero payout", 0, 1),
        ("n = 2", 101, 2),
        ("n = 3", 999_999, 3),
        ("n = 64 (K = 1, 127 positions)", 1_234_567_891_011, 64),
        ("n = 65 (K = 2)", 1_234_567_891_011, 65),
        ("n = 1000, u64::MAX", u64::MAX, 1000),
        ("n = 4097 (partial right task)", 77_777_777, 4097),
        ("n = 2^23 − 1", 12_345, (1 << 23) - 1),
        ("n = 2^23, u64::MAX", u64::MAX, 1 << 23),
    ];
    Value::Array(
        cases
            .into_iter()
            .map(|(name, payout, n)| {
                let values = split(payout, n).expect("split");
                assert_eq!(
                    values.iter().map(|&x| u128::from(x)).sum::<u128>(),
                    u128::from(payout)
                );
                assert_eq!(split_payout(payout, &units(n)).as_ref(), Some(&values));
                json!({"name": name, "payout": s(payout), "n": n, "units": units(n),
                       "values": values.iter().map(s).collect::<Vec<_>>()})
            })
            .collect(),
    )
}

fn packing_json(name: &str, first_height: u64, blocks: &[BlockUnits]) -> Value {
    let leaves = pack(blocks);
    assert_eq!(leaves.len() as u64, leaf_count(blocks));
    json!({
        "name": name,
        "blocks": blocks.iter().enumerate().map(|(j, b)| json!({
            "height": first_height + j as u64, "n_matured": b.n_matured,
            "shapes": b.shapes.iter().map(|s| s.inputs()).collect::<Vec<_>>(), "n_out": b.n_out,
        })).collect::<Vec<_>>(),
        "units": unit_stream(blocks).iter().map(|u| u.name()).collect::<Vec<_>>(),
        "leaves": leaves.iter().map(|l| json!({
            "template": l.template.name(), "first_unit": l.first_unit, "n_units": l.n_units,
        })).collect::<Vec<_>>(),
        "n_leaves": leaves.len(),
    })
}

fn units_of(m: u64, txs: &str, o: u64) -> BlockUnits {
    BlockUnits {
        n_matured: m,
        shapes: txs
            .chars()
            .map(|c| {
                if c == '8' {
                    Shape::EightToTwo
                } else {
                    Shape::TwoToTwo
                }
            })
            .collect(),
        n_out: o,
    }
}

fn gen_packing(b: &Built) -> Value {
    let mut v = Vec::new();
    // The epochs of the devnet chain, from its bodies (m_h = n_out(h − COINBASE_MATURITY)).
    for e in 0..2u64 {
        let p = &b.params;
        let first = (e * p.epoch_len).max(1);
        let last = (e + 1) * p.epoch_len - 1;
        let blocks: Vec<BlockUnits> = (first..=last)
            .map(|h| {
                let body = &b.bodies[usize::try_from(h).unwrap_or(0)];
                let m = h
                    .checked_sub(kd_consensus::params::COINBASE_MATURITY)
                    .map_or(0, |j| {
                        b.bodies[usize::try_from(j).unwrap_or(0)]
                            .coinbase
                            .outputs
                            .len() as u64
                    });
                BlockUnits {
                    n_matured: m,
                    shapes: body.txs.iter().map(|t| t.shape).collect(),
                    n_out: body.coinbase.outputs.len() as u64,
                }
            })
            .collect();
        assert_eq!(Some(leaf_count(&blocks)), b.state.leaf_count(e));
        v.push(packing_json(
            &format!("devnet chain epoch {e}"),
            first,
            &blocks,
        ));
    }
    let synthetic: Vec<(&str, Vec<BlockUnits>)> = vec![
        (
            "720 empty blocks",
            (0..720).map(|_| units_of(1, "", 1)).collect(),
        ),
        (
            "B, T2, T2, B, C × 3, T8, C × 2, B",
            vec![units_of(0, "22", 1), units_of(5, "8", 4)],
        ),
        (
            "2→2 and 8→2 alternating",
            vec![units_of(2, "2828282", 2), units_of(0, "8822", 1)],
        ),
        (
            "maturity and coinbase runs longer than a CL leaf",
            vec![
                units_of(150, "2", 1022),
                units_of(1024, "", 3),
                units_of(3, "8", 0),
            ],
        ),
        (
            "boundary runs: empty blocks between transactions",
            vec![
                units_of(0, "", 0),
                units_of(0, "", 0),
                units_of(0, "2", 0),
                units_of(0, "", 0),
                units_of(0, "8", 0),
                units_of(0, "", 0),
                units_of(0, "", 0),
                units_of(0, "", 0),
                units_of(0, "22222", 0),
            ],
        ),
        ("one block, no outputs", vec![units_of(0, "", 0)]),
    ];
    for (name, blocks) in &synthetic {
        v.push(packing_json(name, 100, blocks));
    }
    // Pseudo-random epochs.
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for r in 0..4 {
        let mut blocks = Vec::new();
        for _ in 0..(10 + 7 * r) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let txs: String = (0..(x % 7))
                .map(|j| if (x >> (10 + j)) & 3 == 0 { '8' } else { '2' })
                .collect();
            let big = (x >> 40).is_multiple_of(5);
            let m = if big { (x >> 20) % 140 } else { (x >> 20) % 4 };
            let o = if big { (x >> 30) % 200 } else { (x >> 30) % 4 };
            blocks.push(units_of(m, &txs, o));
        }
        v.push(packing_json(&format!("pseudo-random {r}"), 1000, &blocks));
    }
    Value::Array(v)
}

fn gen_header_record(b: &Built) -> Value {
    let econ = b.state.econ();
    let mut v = Vec::new();
    for i in [0usize, 15, 22, 43] {
        let hd = &b.headers[i];
        let row = &b.rows[i];
        let num = |k: &str| -> u128 { row[k].as_str().and_then(|x| x.parse().ok()).unwrap_or(0) };
        let payouts: Vec<u64> = row["claims"]
            .as_array()
            .map(|c| {
                c.iter()
                    .filter_map(|x| x["payout"].as_str()?.parse().ok())
                    .collect()
            })
            .unwrap_or_default();
        let id = ids::block_id(hd);
        let rec = header_record(
            &C,
            hd.height,
            &id,
            &hd.state_root,
            num("F_min"),
            u64::try_from(num("W_prime")).unwrap_or(0),
            hd.fees,
            num("cb_total"),
            &payouts,
        );
        assert_eq!(Some(rec), econ.record(hd.height));
        v.push(json!({
            "name": format!("block {i}"), "height": hd.height, "block_id": h(&id),
            "state_root": h(&hd.state_root), "f_min": s(num("F_min")), "w_prime": s(num("W_prime")),
            "fees": s(hd.fees), "cb_total": s(num("cb_total")), "k_h": payouts.len(),
            "payouts": payouts.iter().map(s).collect::<Vec<_>>(), "rec": h(&rec),
        }));
    }
    Value::Array(v)
}

fn gen_chain_statement(b: &Built) -> Value {
    let mut v: Vec<Value> = b
        .claims
        .iter()
        .map(|(e, cs)| {
            json!({
                "name": format!("claim of epoch {}", e.epoch), "epoch": s(e.epoch),
                "state_root": h(&cs.state_root), "a_e": h(&cs.accumulator), "vk": h(&cs.vk),
                "n_leaves": e.n_leaves, "payees": payees_json(&e.payees), "y": h(&cs.payees),
                "statement": cs.to_elements(),
            })
        })
        .collect();
    // A_E chaining from the records: A_1 = S12(DS_HIST, A_0 ‖ P_1 ‖ limbs(1)).
    let econ = b.state.econ();
    let (_, a0) = econ.epoch_commitment(0).expect("epoch 0");
    let p1 = record_root(&C, &b.params, 1, |x| econ.record(x)).expect("P_1");
    assert_eq!(
        econ.epoch_commitment(1).map(|x| x.1),
        Some(accumulate(&C, &a0, &p1, 1))
    );
    let fake = ChainStatement {
        epoch: 0x0001_0002_0003_0004,
        state_root: elems(&[1; 13]),
        accumulator: elems(&[2; 13]),
        vk: VK_C,
        payees: elems(&[kd_core::field::P - 1; 13]),
        n_leaves: 1_000_000,
    };
    for f in [
        fake,
        ChainStatement {
            n_leaves: 1,
            ..fake
        },
        ChainStatement {
            n_leaves: MAX_LEAF_COUNT,
            ..fake
        },
    ] {
        v.push(json!({
            "name": format!("layout, n = {}", f.n_leaves), "epoch": s(f.epoch),
            "state_root": h(&f.state_root), "a_e": h(&f.accumulator), "vk": h(&f.vk),
            "n_leaves": f.n_leaves, "y": h(&f.payees), "statement": f.to_elements(),
        }));
    }
    Value::Array(v)
}

fn gen_leaves() -> Value {
    let p = Params {
        max_epoch_leaves: 3,
        ..devnet()
    };
    let blocks: Vec<(u64, Vec<Shape>)> = vec![
        (1, vec![Shape::TwoToTwo]),
        (2, vec![Shape::EightToTwo]),
        (3, vec![Shape::TwoToTwo]),
        (4, vec![]),
        (19, vec![Shape::TwoToTwo, Shape::TwoToTwo]),
        (20, vec![Shape::EightToTwo, Shape::TwoToTwo]),
        (21, vec![Shape::TwoToTwo]),
        (39, vec![Shape::EightToTwo, Shape::EightToTwo]),
    ];
    let mut used: (u64, u64) = (0, 0);
    let mut valid = Vec::new();
    for (hh, shapes) in &blocks {
        let e = hh / p.epoch_len;
        let base = if used.0 == e { used.1 } else { 0 };
        let n = base + shapes.iter().map(|s| tx_leaves(*s)).sum::<u64>();
        let ok = n <= p.max_epoch_leaves;
        if ok {
            used = (e, n);
        }
        valid.push(ok);
    }
    json!([{
        "name": "MAX_EPOCH_LEAVES = 3, epochs of 20 blocks", "params": params_json(&p),
        "blocks": blocks.iter().map(|(hh, sh)| json!({"height": hh, "shapes": sh.iter().map(|s| s.inputs()).collect::<Vec<_>>()})).collect::<Vec<_>>(),
        "valid": valid,
    }])
}

fn generate() -> Value {
    let b = build_chain();
    json!({
        "description": "D65/D76/D83 native vectors (05 §5.2–5.10, 04 §4.5.1, §4.5.3, §4.5.7); schema in docs/testing.md",
        "p": kd_core::field::P,
        "genesis": gen_genesis(),
        "header": gen_headers(&b),
        "header_invalid": gen_header_invalid(&b),
        "state_root": gen_state_root(&b),
        "running_state": gen_running_state(&b),
        "note_tree": gen_note_tree(),
        "nullifier_tree": gen_nullifier_tree(),
        "cbq": gen_cbq(&b),
        "cbq_root": gen_cbq_root(),
        "coinbase": gen_coinbase(&b),
        "coinbase_invalid": gen_coinbase_invalid(),
        "epoch_proof": gen_epoch_proof(&b),
        "epoch_proof_invalid": gen_epoch_proof_invalid(),
        "payee_positions": gen_payee_positions(),
        "payee_digest": gen_payee_digest(),
        "split": gen_split(),
        "packing": gen_packing(&b),
        "economics": gen_economics(&b),
        "header_record": gen_header_record(&b),
        "chain_statement": gen_chain_statement(&b),
        "leaves": gen_leaves(),
    })
}

#[test]
#[ignore = "regenerates tests/vectors/d65.json"]
fn generate_vectors() {
    let mut s = serde_json::to_string_pretty(&generate()).expect("json");
    s.push('\n');
    std::fs::write(PATH, s).expect("write");
}

#[test]
fn committed_vectors_match() {
    let committed: Value = serde_json::from_str(
        &std::fs::read_to_string(PATH).expect("d65.json exists; run the ignored `generate` test"),
    )
    .expect("json");
    assert!(
        committed == generate(),
        "d65.json is stale: run `cargo test -p kd-consensus --test d65_vectors -- --ignored generate`"
    );
}

#[test]
fn genesis_state_root_matches_the_independent_reference() {
    // R_0 as printed by `python3 -I refimpl/independent/d65_ref.py --constants` (the Poseidon1
    // reference instance, D191, with the BHT widths and rate-11 `H`, D368–D372; before:
    // `8839c548…2b1a5102` with 9/11/12-element digests, `f4e91713…3efb2d08` with 8/10-element
    // digests, `9a8e5260…dfefb335` with Poseidon2). Re-checked against the Python reference in
    // the refimpl step of `docs/design/pq128-bht-plan.md`.
    assert_eq!(
        h(&genesis_sigma(&C).root(&C, 0)),
        "de92d7315f1f3b3fed38f13c5e3c685b2ba8d9430b12095714c46102dce2a21c8bd6b07c2a0d923149e5ed16472121214eec4c33"
    );
}
