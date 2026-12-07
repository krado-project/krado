//! P2Pool conformance vectors (spec 06 §6.12), checked by the independent Python reference
//! `refimpl/independent/check_p2pool_vectors.py`.
//!
//! `cargo test -p kd-p2pool --test vectors -- --ignored generate_vectors` rewrites the file;
//! `committed_vectors_match` regenerates it in memory and compares.

use std::collections::HashMap;

use kd_core::types::{Coinbase, CoinbaseOutput, Header};
use kd_p2pool::math::{self, Node};
use kd_p2pool::params::{ChainParams, split_seed};
use kd_p2pool::share::{Share, SideData, tx_root};
use ruint::aliases::U256;
use serde_json::{Value, json};

const PATH: &str = "tests/vectors/p2pool.json";

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

/// Deterministic bytes.
fn bytes32(tag: u8, i: u64) -> [u8; 32] {
    kd_p2pool::params::tagged_hash(b"vector", &[&[tag], &i.to_le_bytes()])
}

/// Deterministic 48-byte id: `bytes32(tag, i) ‖ tagged_hash("vector-ext", tag ‖ i)[..16]`.
fn id48(tag: u8, i: u64) -> [u8; 48] {
    let mut out = [0u8; 48];
    out[..32].copy_from_slice(&bytes32(tag, i));
    let ext = kd_p2pool::params::tagged_hash(b"vector-ext", &[&[tag], &i.to_le_bytes()]);
    out[32..].copy_from_slice(&ext[..16]);
    out
}

/// A canonical wide digest (52 bytes, every 4-byte element below p): `id48(tag, i) ‖ id48(tag, !i)[..4]`.
fn canon(tag: u8, i: u64) -> [u8; 52] {
    let mut b = [0u8; 52];
    b[..48].copy_from_slice(&id48(tag, i));
    b[48..].copy_from_slice(&id48(tag, !i)[..4]);
    for c in b.chunks_exact_mut(4) {
        c[3] &= 0x3f;
    }
    b
}

fn chain_json(p: &ChainParams) -> Value {
    json!({
        "name": p.name, "t_s": p.t_s, "k": p.k, "w_max": p.w_max,
        "uncle_depth": p.uncle_depth, "max_uncles": p.max_uncles,
        "uncle_penalty": p.uncle_penalty,
        "min_share_difficulty": p.min_share_difficulty.to_string(),
        "q": p.q, "split_version": p.split_version,
    })
}

fn gen_consensus_id() -> Value {
    let mut out = Vec::new();
    let mini = ChainParams {
        name: "mini".into(),
        t_s: 10,
        uncle_penalty: 20,
        min_share_difficulty: u128::MAX,
        q: 128,
        ..ChainParams::main()
    };
    for (name, p, net) in [
        ("main", ChainParams::main(), bytes32(1, 0)),
        ("devnet", ChainParams::devnet(), bytes32(1, 1)),
        ("mini-extreme", mini, bytes32(1, 2)),
    ] {
        out.push(json!({
            "name": name,
            "network_id": h(&net),
            "chain": chain_json(&p),
            "chain_params": h(&p.encode()),
            "consensus_id": h(&p.consensus_id(&net)),
        }));
    }
    Value::Array(out)
}

fn sides() -> Vec<(&'static str, SideData)> {
    vec![
        (
            "first",
            SideData {
                parent: [0; 48],
                uncles: vec![],
                side_height: 0,
                difficulty: 16,
                cum_difficulty: 16,
                pd: canon(2, 0),
                salt: [7; 16],
            },
        ),
        (
            "two-uncles",
            SideData {
                parent: id48(3, 0),
                uncles: vec![id48(3, 1).min(id48(3, 2)), id48(3, 1).max(id48(3, 2))],
                side_height: 1_000_000,
                difficulty: 123_456_789,
                cum_difficulty: 987_654_321_000,
                pd: canon(2, 1),
                salt: [0xff; 16],
            },
        ),
        (
            "u128-max",
            SideData {
                parent: id48(3, 3),
                uncles: (0..4u64)
                    .map(|i| [u8::try_from(i).unwrap_or(0); 48])
                    .collect(),
                side_height: kd_p2pool::share::MAX_SIDE_HEIGHT,
                difficulty: u128::MAX,
                cum_difficulty: u128::MAX,
                pd: canon(2, 2),
                salt: [0; 16],
            },
        ),
    ]
}

fn gen_side_data() -> Value {
    let cid = ChainParams::main().consensus_id(&bytes32(1, 0));
    Value::Array(
        sides()
            .into_iter()
            .map(|(name, s)| {
                json!({
                    "name": name,
                    "consensus_id": h(&cid),
                    "parent": h(&s.parent),
                    "uncles": s.uncles.iter().map(|u| h(u)).collect::<Vec<_>>(),
                    "side_height": s.side_height,
                    "difficulty": s.difficulty.to_string(),
                    "cum_difficulty": s.cum_difficulty.to_string(),
                    "pd": h(&s.pd),
                    "salt": h(&s.salt),
                    "hex": h(&s.encode()),
                    "side_commit": h(&s.commit(&cid)),
                    "extra_nonce": h(&s.extra_nonce(&cid)),
                })
            })
            .collect(),
    )
}

fn gen_side_data_invalid() -> Value {
    let base = sides()[1].1.clone();
    let enc = base.encode();
    let mut out = Vec::new();
    let mut push = |name: &str, b: Vec<u8>| {
        assert!(SideData::decode(&b).is_err(), "{name} decodes");
        out.push(json!({"name": name, "hex": h(&b)}));
    };
    let mut v = enc.clone();
    v[0] = 2;
    push("version", v);
    let mut v = enc.clone();
    v.push(0);
    push("trailing", v);
    push("truncated", enc[..enc.len() - 1].to_vec());
    let mut s = base.clone();
    s.uncles.reverse();
    push("uncles-descending", s.encode());
    let mut s = base.clone();
    s.uncles = vec![s.uncles[0]; 2];
    push("uncles-duplicate", s.encode());
    let mut s = base.clone();
    s.uncles = (0..17u8).map(|i| [i; 48]).collect();
    push("uncles-17", s.encode());
    let mut s = base.clone();
    s.difficulty = 0;
    s.cum_difficulty = 0;
    push("difficulty-zero", s.encode());
    let mut s = base.clone();
    s.side_height = kd_p2pool::share::MAX_SIDE_HEIGHT + 1;
    push("side-height-above-2^48", s.encode());
    let mut s = base.clone();
    s.cum_difficulty = s.difficulty - 1;
    push("cum-below-difficulty", s.encode());
    let mut s = base.clone();
    s.pd[3] = 0x7f;
    s.pd[0] = 0xff;
    push("pd-non-canonical", s.encode());
    let mut s = base.clone();
    s.parent = [0; 48];
    push("zero-parent-nonzero-height", s.encode());
    let mut s = sides()[0].1.clone();
    s.side_height = 1;
    push("nonzero-parent-height-zero", {
        let mut t = s.clone();
        t.side_height = 0;
        t.parent = [1; 48];
        t.encode()
    });
    let mut s0 = sides()[0].1.clone();
    s0.uncles = vec![[1; 48]];
    push("first-with-uncle", s0.encode());
    // Non-canonical varint: side_height 0 written as 0x80 0x00 (two bytes).
    let first = sides()[0].1.encode();
    let pos = 1 + 48 + 1;
    let mut v = first[..pos].to_vec();
    v.extend_from_slice(&[0x80, 0x00]);
    v.extend_from_slice(&first[pos + 1..]);
    push("varint-non-canonical", v);
    // A u128 varint of 20 bytes.
    let mut v = first[..pos + 1].to_vec();
    v.extend_from_slice(&[0xff; 19]);
    v.push(0x01);
    v.extend_from_slice(&first[pos + 2..]);
    push("varint-u128-too-long", v);
    let _ = s;
    Value::Array(out)
}

fn gen_share() -> Value {
    let cid = ChainParams::devnet().consensus_id(&bytes32(1, 1));
    let mut out = Vec::new();
    for (name, n_tx) in [("no-tx", 0u64), ("three-tx", 3)] {
        let side = sides()[1].1.clone();
        let coinbase = Coinbase {
            height: 77,
            outputs: vec![
                CoinbaseOutput {
                    pd: canon(4, 0),
                    value: 1_000_000,
                },
                CoinbaseOutput {
                    pd: canon(4, 1),
                    value: 35_000_000_000_000,
                },
            ],
            claims: vec![],
            extra_nonce: side.extra_nonce(&cid),
        };
        let txids: Vec<[u8; 48]> = (0..n_tx).map(|i| id48(5, i)).collect();
        let header = Header {
            height: 77,
            timestamp: 1_800_000_123,
            prev_id: id48(6, 0),
            tx_root: tx_root(&coinbase, &txids),
            witness_root: id48(6, 1),
            state_root: [0x11; 52],
            epoch_root: id48(6, 2),
            weight: 4321,
            fees: 9,
            generated: 1 << 70,
            epochs_proven: 2,
            nonce: 0x0102_0304_0506_0708,
        };
        let s = Share {
            header,
            coinbase,
            txids,
            side,
        };
        out.push(json!({
            "name": name,
            "consensus_id": h(&cid),
            "header": h(&s.header.encode()),
            "coinbase": h(&s.coinbase.encode()),
            "txids": s.txids.iter().map(|t| h(t)).collect::<Vec<_>>(),
            "side": h(&s.side.encode()),
            "hex": h(&s.encode()),
            "share_id": h(&s.id()),
            "tx_root": h(&s.tx_root()),
        }));
    }
    Value::Array(out)
}

fn gen_split_seed() -> Value {
    Value::Array(
        (0..3u64)
            .map(|i| {
                let (c, p, q) = (bytes32(7, i), id48(8, i), id48(9, i));
                let q = if i == 2 { [0; 48] } else { q };
                json!({
                    "name": format!("seed-{i}"),
                    "consensus_id": h(&c), "prev_id": h(&p), "parent": h(&q),
                    "seed": h(&split_seed(&c, &p, &q)),
                })
            })
            .collect(),
    )
}

fn split_case(
    name: &str,
    m: u64,
    q: u32,
    seed: [u8; 32],
    contributions: Vec<([u8; 52], U256)>,
) -> Value {
    let entries = kd_split::aggregate(contributions.clone()).expect("aggregate");
    let (mode, outputs) = match kd_split::split(m, &entries, &seed, q, 1_000_000) {
        Ok(s) => (
            match s.mode {
                kd_split::Mode::None => "none",
                kd_split::Mode::Exact => "exact",
                kd_split::Mode::Sampled => "sampled",
            },
            s.outputs,
        ),
        Err(kd_split::SplitError::NoValidSplit) => ("invalid", vec![]),
        Err(e) => panic!("{name}: {e}"),
    };
    json!({
        "name": name, "m": m.to_string(), "q": q, "min_coinbase_output": 1_000_000u64,
        "seed": h(&seed),
        "contributions": contributions.iter().map(|(p, w)| json!({"pd": h(p), "weight": w.to_string()})).collect::<Vec<_>>(),
        "mode": mode,
        "outputs": outputs.iter().map(|(p, v)| json!({"pd": h(p), "v": v.to_string()})).collect::<Vec<_>>(),
    })
}

fn gen_split() -> Value {
    let w = |x: u64| U256::from(x);
    let mut out = vec![
        split_case(
            "exact-three",
            35_184_372_088_832,
            256,
            bytes32(10, 0),
            vec![
                (canon(11, 2), w(300)),
                (canon(11, 1), w(500)),
                (canon(11, 2), w(200)),
            ],
        ),
        split_case(
            "dust-entry-sampled",
            35_184_372_088_832,
            256,
            bytes32(10, 1),
            vec![(canon(11, 1), w(1)), (canon(11, 2), w(10_000_000_000))],
        ),
        split_case("m-zero", 0, 256, bytes32(10, 2), vec![(canon(11, 1), w(5))]),
        split_case(
            "m-below-min",
            999_999,
            256,
            bytes32(10, 3),
            vec![(canon(11, 1), w(5))],
        ),
        split_case(
            "q-eff-fallback",
            2_500_000,
            256,
            bytes32(10, 4),
            vec![
                (canon(11, 1), w(1)),
                (canon(11, 2), w(1)),
                (canon(11, 3), w(1)),
            ],
        ),
        split_case(
            "zero-weight-entry",
            100_000_000,
            256,
            bytes32(10, 5),
            vec![(canon(11, 1), w(0)), (canon(11, 2), w(7))],
        ),
        split_case(
            "huge-weights",
            u64::MAX,
            256,
            [0xff; 32],
            vec![
                (canon(11, 1), U256::from(u128::MAX)),
                (canon(11, 2), U256::from(u128::MAX) * w(1000)),
            ],
        ),
    ];
    // Many entries: sampled with Q = 256 and Q = 16, several seeds.
    let many: Vec<([u8; 52], U256)> = (0..700u64)
        .map(|i| (canon(12, i % 400), w(1 + (i * 7919) % 100_000)))
        .collect();
    for (k, q) in [(0u64, 256u32), (1, 256), (2, 16), (3, 512)] {
        out.push(split_case(
            &format!("many-{k}-q{q}"),
            600_000_000_000 + k,
            q,
            bytes32(13, k),
            many.clone(),
        ));
    }
    Value::Array(out)
}

fn node(id: [u8; 48], parent: [u8; 48], hgt: u64, d: u128, cum: u128, pd: [u8; 52]) -> Node {
    Node {
        id,
        parent,
        side_height: hgt,
        difficulty: d,
        cum_difficulty: cum,
        pd,
        uncles: vec![],
        timestamp: 1_800_000_000 + 30 * hgt,
        main_height: hgt / 4,
    }
}

/// A chain of `n` shares with some uncles: uncle `k` sits beside height `5k + 2` and is
/// included two shares later.
fn graph(n: u64, seed: u8) -> (HashMap<[u8; 48], Node>, [u8; 48]) {
    let mut g = HashMap::new();
    let mut prev = [0u8; 48];
    let mut cum = 0u128;
    let mut pending: Vec<[u8; 48]> = Vec::new();
    for hgt in 0..n {
        let d = 100 + u128::from((hgt * 37 + u64::from(seed)) % 50);
        let id = id48(20 + seed, hgt);
        let mut x = node(id, prev, hgt, d, 0, canon(30 + seed, hgt % 5));
        x.timestamp = 1_800_000_000 + 30 * hgt + (hgt * 13 % 17);
        // Uncles waiting two heights.
        let mut inc: Vec<[u8; 48]> = pending
            .iter()
            .copied()
            .filter(|u| g.get(u).is_some_and(|un: &Node| un.side_height + 2 == hgt))
            .collect();
        inc.sort_unstable();
        let ud: u128 = inc
            .iter()
            .map(|u| g.get(u).map_or(0, |un: &Node| un.difficulty))
            .sum();
        cum += d + ud;
        x.cum_difficulty = cum;
        x.uncles = inc;
        if hgt % 5 == 2 {
            let uid = id48(40 + seed, hgt);
            let mut u = node(uid, prev, hgt, d + 3, cum, canon(50 + seed, hgt));
            u.timestamp = x.timestamp + 1;
            g.insert(uid, u);
            pending.push(uid);
        }
        g.insert(id, x);
        prev = id;
    }
    (g, prev)
}

fn shares_json(g: &HashMap<[u8; 48], Node>, with_time: bool) -> Vec<Value> {
    let mut v: Vec<&Node> = g.values().collect();
    v.sort_by_key(|n| (n.side_height, n.id));
    v.iter()
        .map(|n| {
            let mut o = json!({
                "id": h(&n.id), "parent": h(&n.parent), "side_height": n.side_height,
                "uncles": n.uncles.iter().map(|u| h(u)).collect::<Vec<_>>(),
            });
            if with_time {
                o["timestamp"] = json!(n.timestamp);
                o["cum_difficulty"] = json!(n.cum_difficulty.to_string());
            } else {
                o["difficulty"] = json!(n.difficulty.to_string());
                o["pd"] = json!(h(&n.pd));
            }
            o
        })
        .collect()
}

fn gen_window() -> Value {
    let mut out = Vec::new();
    for (name, n, limit, w_max, pen) in [
        ("whole-chain", 30u64, U256::MAX, 2160u64, 10u64),
        ("limit-crossing", 30, U256::from(1_234u64), 2160, 10),
        ("uncle-skipped-by-limit", 30, U256::from(355u64), 2160, 10),
        ("w-max", 30, U256::MAX, 7, 10),
        ("uncle-outside-w-max", 30, U256::MAX, 9, 10),
        ("penalty-100", 30, U256::MAX, 2160, 100),
        ("penalty-0", 23, U256::from(1_000u64), 2160, 0),
    ] {
        let (g, tip) = graph(n, 1);
        let p = ChainParams {
            w_max,
            uncle_penalty: pen,
            ..ChainParams::main()
        };
        let s = g.get(&tip).expect("tip").clone();
        let c = math::window(&g, &s, limit, &p).expect("window");
        out.push(json!({
            "name": name, "l": limit.to_string(), "w_max": w_max, "uncle_penalty": pen,
            "s": h(&tip), "shares": shares_json(&g, false),
            "contributions": c.iter().map(|(pd, w)| json!({"pd": h(pd), "weight": w.to_string()})).collect::<Vec<_>>(),
        }));
    }
    Value::Array(out)
}

fn gen_retarget() -> Value {
    let mut out = Vec::new();
    for (name, n, w_max, t_s) in [
        ("short-chain", 9u64, 2160u64, 30u64),
        ("ten", 10, 2160, 30),
        ("full", 60, 2160, 30),
        ("w-max-20", 60, 20, 30),
        ("t-s-10", 60, 2160, 10),
    ] {
        let (g, tip) = graph(n, 2);
        let p = ChainParams {
            w_max,
            t_s,
            min_share_difficulty: 50,
            ..ChainParams::main()
        };
        let d = math::retarget(&g, g.get(&tip), &p).expect("retarget");
        out.push(json!({
            "name": name, "t_s": t_s, "w_max": w_max, "min_share_difficulty": "50",
            "p": h(&tip), "shares": shares_json(&g, true), "difficulty": d.to_string(),
        }));
    }
    // Equal timestamps and a jump: the trimming and the Δt floor.
    let (mut g, tip) = graph(40, 3);
    let mut ids: Vec<([u8; 48], u64)> = g.values().map(|n| (n.id, n.side_height)).collect();
    ids.sort_by_key(|x| (x.1, x.0));
    for (i, (id, _)) in ids.iter().enumerate() {
        if let Some(x) = g.get_mut(id) {
            x.timestamp = if i % 3 == 0 {
                1_900_000_000
            } else {
                1_800_000_000
            };
        }
    }
    let p = ChainParams {
        min_share_difficulty: 50,
        ..ChainParams::main()
    };
    let d = math::retarget(&g, g.get(&tip), &p).expect("retarget");
    out.push(json!({
        "name": "clustered-timestamps", "t_s": 30, "w_max": 2160, "min_share_difficulty": "50",
        "p": h(&tip), "shares": shares_json(&g, true), "difficulty": d.to_string(),
    }));
    // Point counts divisible by 10, where P2Pool's trimming (`cut = ⌈n/10⌉`, indices `cut − 1`
    // and `n − cut`, D184) differs from the former `⌊n/10⌋` form: 10 points keep both
    // outliers, 20 points drop one on each side.
    for (name, n) in [("ten-outliers", 10u64), ("twenty-outliers", 20)] {
        let mut g = HashMap::new();
        let (mut prev, mut cum) = ([0u8; 48], 0u128);
        for hgt in 0..n {
            let d = 100 + u128::from(hgt * 7 % 11);
            cum += d;
            let id = id48(90, n * 100 + hgt);
            let mut x = node(id, prev, hgt, d, cum, canon(91, hgt % 3));
            x.timestamp = 1_800_000_000 + 30 * hgt;
            if hgt == 0 {
                x.timestamp -= 900;
            }
            if hgt == n - 1 {
                x.timestamp += 1_500;
            }
            g.insert(id, x);
            prev = id;
        }
        let p = ChainParams {
            min_share_difficulty: 50,
            ..ChainParams::main()
        };
        let d = math::retarget(&g, g.get(&prev), &p).expect("retarget");
        out.push(json!({
            "name": name, "t_s": 30, "w_max": 2160, "min_share_difficulty": "50",
            "p": h(&prev), "shares": shares_json(&g, true), "difficulty": d.to_string(),
        }));
    }
    // Equal timestamps: Δt is P2Pool's floor `index2 − index1` (17 for 20 points), not the
    // former `|kept| − 1` (19) (D184, owner decision 2026-11-16).
    {
        let mut g = HashMap::new();
        let (mut prev, mut cum) = ([0u8; 48], 0u128);
        for hgt in 0..20u64 {
            let d = 1000 + u128::from(hgt * 7 % 11);
            cum += d;
            let id = id48(92, hgt);
            let mut x = node(id, prev, hgt, d, cum, canon(93, hgt % 3));
            x.timestamp = 1_800_000_000;
            g.insert(id, x);
            prev = id;
        }
        let p = ChainParams {
            min_share_difficulty: 50,
            ..ChainParams::main()
        };
        let d = math::retarget(&g, g.get(&prev), &p).expect("retarget");
        out.push(json!({
            "name": "equal-timestamps", "t_s": 30, "w_max": 2160, "min_share_difficulty": "50",
            "p": h(&prev), "shares": shares_json(&g, true), "difficulty": d.to_string(),
        }));
    }
    out.push(json!({
        "name": "absent", "t_s": 30, "w_max": 2160, "min_share_difficulty": "50",
        "p": Value::Null, "shares": [], "difficulty": "50",
    }));
    Value::Array(out)
}

fn gen_uncles() -> Value {
    let (g, tip) = graph(19, 4);
    let p = ChainParams::main();
    let tipn = g.get(&tip).expect("tip").clone();
    let s_h = tipn.side_height + 1;
    let mut out = Vec::new();
    let mut ids: Vec<&Node> = g.values().filter(|n| n.side_height + 5 >= s_h).collect();
    ids.sort_by_key(|n| (n.side_height, n.id));
    for (i, u) in ids.iter().enumerate() {
        let ok = math::check_uncles(&g, Some(&tipn), s_h, &[u.id], &p).is_ok();
        out.push(json!({
            "name": format!("candidate-{i}-h{}", u.side_height),
            "uncle_depth": p.uncle_depth, "s_parent": h(&tip), "s_side_height": s_h,
            "uncle": h(&u.id), "shares": shares_json(&g, false), "eligible": ok,
        }));
    }
    Value::Array(out)
}

fn gen_mining_key() -> Value {
    use kd_core::keys::SpendingKey;
    use kd_crypto::address::Network;
    let mut out = Vec::new();
    for (tag, net, name) in [
        (1u8, Network::Mainnet, "mainnet"),
        (2u8, Network::Testnet, "testnet"),
    ] {
        let master: [u8; 64] = core::array::from_fn(|i| u8::try_from(i).unwrap_or(0) ^ tag);
        let sk = SpendingKey::from_master(&master, u32::from(tag) - 1).expect("keys");
        let ivk = sk.ivk();
        let mk = ivk.mining_key().expect("mining key");
        let dests: Vec<Value> = [0u32, 1, 2, 1000, u32::MAX]
            .into_iter()
            .map(|j| {
                let mdiv = kd_crypto::kdf::kdf_field(
                    "mining-div",
                    &[mk.mine(), &j.to_le_bytes()],
                    4,
                    kd_crypto::encoding::KOALABEAR_P,
                )
                .expect("kdf_f");
                json!({"j": j, "mdiv": mdiv, "pd": h(&mk.pd_bytes(j).expect("pd"))})
            })
            .collect();
        out.push(json!({
            "name": name,
            "view": h(ivk.view()),
            "ok": h(&kd_core::crypto::wide_bytes(ivk.ok())),
            "mine": h(mk.mine()),
            "network": name,
            "encoded": mk.encode(net).expect("encode"),
            "destinations": dests,
        }));
    }
    Value::Array(out)
}

fn generate() -> Value {
    json!({
        "consensus_id": gen_consensus_id(),
        "side_data": gen_side_data(),
        "side_data_invalid": gen_side_data_invalid(),
        "share": gen_share(),
        "split_seed": gen_split_seed(),
        "split": gen_split(),
        "window": gen_window(),
        "retarget": gen_retarget(),
        "uncles": gen_uncles(),
        "mining_key": gen_mining_key(),
    })
}

fn render() -> String {
    let mut s = serde_json::to_string_pretty(&generate()).expect("json");
    s.push('\n');
    s
}

#[test]
#[ignore = "rewrites the committed vector file"]
fn generate_vectors() {
    std::fs::create_dir_all("tests/vectors").expect("dir");
    std::fs::write(PATH, render()).expect("write");
}

#[test]
fn committed_vectors_match() {
    let committed =
        std::fs::read_to_string(PATH).expect("committed vectors (run generate_vectors)");
    assert!(
        committed == render(),
        "vectors changed: run generate_vectors and the checker"
    );
}

#[test]
fn uncle_vectors_have_both_outcomes() {
    let v = gen_uncles();
    let arr = v.as_array().expect("array");
    assert!(arr.iter().any(|e| e["eligible"] == json!(true)));
    assert!(arr.iter().any(|e| e["eligible"] == json!(false)));
}
