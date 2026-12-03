//! Test vectors for the consensus integer math, cross-checked by `refimpl/` (Python).
//!
//! `cargo test -p kd-consensus --test vectors -- --ignored generate` rewrites
//! `tests/vectors/math.json`; the normal test checks that the committed file still matches.

use kd_consensus::params::{DEVNET_POW_LIMIT, MAX_TARGET, Params};
use kd_consensus::{asert, reward, weight};
use ruint::aliases::U256;
use serde_json::{Value, json};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/math.json");

fn hex(x: U256) -> String {
    format!("{x:#066x}")
}

fn build() -> Value {
    let mut asert_v = Vec::new();
    let anchors = [
        U256::MAX >> 20,
        U256::MAX >> 4,
        U256::from(1u8) << 200,
        U256::from(12_345_678u64),
    ];
    let genesis = 1_800_000_000i64;
    for anchor in anchors {
        for half_life in [17_280i64, 3_600, 172_800] {
            for height in [0u64, 1, 2, 143, 144, 10_000, 1_000_000] {
                for dt in [
                    -1_000_000i64,
                    -172_800,
                    -17_281,
                    -17_280,
                    -1,
                    0,
                    1,
                    119,
                    120,
                    17_279,
                    17_280,
                    17_281,
                    86_400,
                    4_000_000,
                    60 * 86_400,
                    400 * 86_400,
                ] {
                    let parent_time = genesis + 120 * height as i64 + dt;
                    let t = asert::next_target(anchor, genesis, half_life, height, parent_time);
                    asert_v.push(json!({
                        "anchor_target": hex(anchor), "genesis_time": genesis, "half_life": half_life,
                        "parent_height": height, "parent_time": parent_time, "target": hex(t)
                    }));
                }
            }
        }
    }
    let work_v: Vec<Value> = [
        U256::MAX,
        U256::MAX >> 1,
        U256::MAX >> 20,
        U256::from(1u8),
        U256::from(255u8),
    ]
    .iter()
    .map(|t| json!({"target": hex(*t), "work": hex(asert::work(*t))}))
    .collect();

    let p = Params::mainnet();
    let gs: [u128; 8] = [
        0,
        1,
        1 << 40,
        1 << 60,
        (1 << 64) - 1,
        1 << 64,
        18_000_000_000_000_000_000,
        u128::MAX,
    ];
    let base_v: Vec<Value> = gs
        .iter()
        .flat_map(|g| {
            [0u64, 1, 5_039, 5_040, 10_079, 10_080, 2_000_000].map(|h| {
                json!({"generated": g.to_string(), "height": h, "slow_start": p.slow_start,
                       "base_full": reward::base_full(*g).to_string(),
                       "base": reward::base(&p, h, *g).to_string()})
            })
        })
        .collect();

    let mut pen_v = Vec::new();
    for r in [0u128, 1, 1_000, 35_184_372_088_831, 600_000_000_000] {
        for (w, m) in [
            (0u64, 1u64),
            (100, 100),
            (101, 100),
            (150, 100),
            (199, 100),
            (200, 100),
            (4_000_001, 4_000_000),
            (7_999_999, 4_000_000),
            (u64::MAX, u64::MAX / 2 + 1),
        ] {
            pen_v.push(json!({"reward": r.to_string(), "weight": w, "median": m, "result": weight::penalty(r, w, m).to_string()}));
        }
    }

    let lists: Vec<Vec<u64>> = vec![
        vec![7],
        vec![1, 2],
        vec![3, 1, 2],
        vec![u64::MAX, u64::MAX],
        vec![u64::MAX, u64::MAX - 1],
        vec![5, 5, 5, 9],
        (0..100).collect(),
        (0..101).rev().collect(),
    ];
    let median_v: Vec<Value> = lists
        .iter()
        .map(|l| json!({"values": l, "median": weight::median(l)}))
        .collect();

    let z = p.full_reward_zone;
    let padded_v: Vec<Value> = [(vec![z * 40; 49], 100usize), (vec![z * 40; 51], 100), (vec![], 100), (vec![1, 2, 3], 4), ((0..150).collect::<Vec<u64>>(), 100)]
        .into_iter()
        .map(|(l, w)| json!({"recent": l, "window": w, "fill": z, "median": weight::padded_window_median(&l, w, z)}))
        .collect();

    let fmin_v: Vec<Value> = gs
        .iter()
        .flat_map(|g| {
            [z, z + 1, 2 * z, 50 * z, u64::MAX].map(|ml| {
                json!({"generated": g.to_string(), "m_l": ml, "z": z, "fee_num": p.fee_num, "fee_den": p.fee_den,
                       "f_min": weight::f_min(&p, *g, ml).to_string()})
            })
        })
        .collect();

    let ltw_v: Vec<Value> = [
        (0u64, z),
        (z, z),
        (6_000_000, z),
        (5_600_000, z),
        (5_600_001, z),
        (u64::MAX, u64::MAX),
    ]
    .iter()
    .map(|(w, ml)| json!({"block_weight": w, "m_l": ml, "ltw": weight::long_term_weight(*w, *ml)}))
    .collect();

    let nominal_v: Vec<Value> = [(179u64, 250_000u64), (1_299, 250_000), (371, 250_001), (0, 0)]
        .iter()
        .map(|(b, wm)| json!({"tx_bytes": b, "witness_max": wm, "perm_mult": p.perm_mult, "witness_discount": p.witness_discount,
                               "nominal_weight": weight::nominal_weight(&p, *b, *wm)}))
        .collect();

    // The capped target of 05 §5.6 (D118): `min(ASERT, POW_LIMIT)` for the devnet limit, the
    // testnet's (D146, D147) and mainnet's `POW_LIMIT = MAX_TARGET`, on, ahead of and far
    // behind the schedule.
    let testnet = Params::testnet();
    let mut capped_v = Vec::new();
    for (anchor, limit) in [
        (DEVNET_POW_LIMIT, DEVNET_POW_LIMIT),
        (testnet.initial_target, testnet.pow_limit),
        (U256::MAX >> 20, MAX_TARGET),
        (U256::MAX >> 20, U256::MAX >> 12),
    ] {
        let p = Params {
            genesis_time: genesis,
            initial_target: anchor,
            pow_limit: limit,
            ..Params::devnet()
        };
        for height in [0u64, 1, 144, 10_000] {
            for dt in [
                -172_800i64,
                -17_280,
                -1,
                0,
                1,
                17_280,
                172_800,
                400 * 86_400,
            ] {
                let parent_time = genesis + 120 * height as i64 + dt;
                let t = asert::target_after(&p, height, parent_time.unsigned_abs());
                capped_v.push(json!({
                    "anchor_target": hex(anchor), "pow_limit": hex(limit), "genesis_time": genesis,
                    "half_life": p.asert_half_life, "parent_height": height,
                    "parent_time": parent_time, "target": hex(t)
                }));
            }
        }
    }

    // `M_S = min(max(Z, padded median), SHORT_TERM_CAP · M_L)` (05 §5.8, D149): below, at and
    // above the cap, for several long-term medians.
    let mut short_v = Vec::new();
    for (recent, m_l) in [
        (vec![z * 8; 51], z),
        (vec![z * 40; 49], z),
        (vec![z * 40; 51], z),
        (vec![10 * z; 100], z),
        (vec![10 * z + 1; 100], z),
        (vec![z * 40; 100], 3 * z),
        (vec![z * 40; 100], 5 * z),
        ((0..150).map(|i| i * z).collect::<Vec<u64>>(), 2 * z),
        (vec![u64::MAX; 100], u64::MAX),
    ] {
        short_v.push(json!({
            "recent": recent, "m_l": m_l, "z": z, "cap": p.short_term_cap,
            "m_s": weight::short_term_median(&p, &recent, m_l)
        }));
    }

    json!({
        "asert": asert_v, "asert_capped": capped_v, "short_term_median": short_v, "work": work_v, "base": base_v, "penalty": pen_v, "median": median_v,
        "padded_median": padded_v, "f_min": fmin_v, "long_term_weight": ltw_v, "nominal_weight": nominal_v
    })
}

#[test]
#[ignore = "regenerates the committed vector file"]
fn generate() {
    let s = serde_json::to_string_pretty(&build()).expect("serialize");
    std::fs::write(PATH, s + "\n").expect("write vectors");
}

#[test]
fn committed_vectors_match() {
    let committed: Value = serde_json::from_str(
        &std::fs::read_to_string(PATH).expect("vectors exist; run the ignored `generate` test"),
    )
    .expect("valid json");
    assert_eq!(committed, build());
}
