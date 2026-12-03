//! M9 conformance vectors for the RandomX seed schedule (`tests/vectors/m9_pow.json`,
//! spec 05 §5.5), checked independently by `refimpl/check_m9_vectors.py`.
//!
//! `cargo test -p kd-pow --test m9_vectors -- --ignored generate_vectors` rewrites the file;
//! `committed_vectors_match` checks it.

use kd_pow::{RX_EPOCH, RX_LAG, seed_height};
use serde_json::{Value, json};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/m9_pow.json");

fn generate() -> Value {
    let mut hs: Vec<u64> = vec![
        0,
        1,
        2,
        63,
        64,
        65,
        2047,
        2048,
        2049,
        u64::MAX - 1,
        u64::MAX,
    ];
    for k in 1..=4u64 {
        let b = k * RX_EPOCH + RX_LAG;
        hs.extend_from_slice(&[b - 1, b, b + 1, b + 2]);
    }
    hs.extend_from_slice(&[1_000_000, 1 << 40, (1 << 40) + RX_LAG + 1]);
    hs.sort_unstable();
    hs.dedup();
    json!({
        "description": "krado M9 PoW vectors (spec 05 §5.5): RandomX seed height schedule",
        "seed_height": hs.iter().map(|&h| json!({"height": h, "seed_height": seed_height(h)})).collect::<Vec<_>>(),
    })
}

#[test]
#[ignore = "regenerates tests/vectors/m9_pow.json"]
fn generate_vectors() {
    let s = serde_json::to_string_pretty(&generate()).expect("json");
    std::fs::write(PATH, s + "\n").expect("write");
}

#[test]
fn committed_vectors_match() {
    let committed: Value =
        serde_json::from_str(&std::fs::read_to_string(PATH).expect("m9_pow.json exists"))
            .expect("json");
    assert_eq!(
        committed,
        generate(),
        "m9_pow.json is stale: run the ignored generator"
    );
}
