//! Mechanical current-span trace. To execute against the production library, copy this
//! file to crates/kd-p2pool/tests/payout_current_span_trace.rs and run that test target.
//! The graph checks window/uncle math and the real Payout API, not PoW/header/retarget rules.

use std::collections::{BTreeSet, HashMap};

use kd_p2pool::math::{self, Node};
use kd_p2pool::params::ChainParams;
use kd_p2pool::payout::{Payout, PdSource, Policy};
use ruint::aliases::U256;
use serde_json::Value;

fn uint(value: &Value) -> u64 {
    value.as_u64().expect("fixture integer")
}

/// A fixture value (32-byte hex) zero-extended to `N` bytes (48-byte ids, 44-byte pds).
fn padded<const N: usize>(value: &Value) -> [u8; N] {
    let b = hex::decode(value.as_str().expect("fixture hex")).expect("hex");
    assert!(b.len() <= N, "fixture value too long");
    let mut out = [0u8; N];
    out[..b.len()].copy_from_slice(&b);
    out
}

fn digest(value: &Value) -> [u8; 48] {
    padded::<48>(value)
}

#[derive(Debug)]
struct Sequence {
    owner: u32,
}

impl PdSource for Sequence {
    fn pd(&self, index: u32) -> Option<[u8; 52]> {
        let mut pd = [0; 52];
        pd[..4].copy_from_slice(&index.to_le_bytes());
        pd[4..8].copy_from_slice(&self.owner.to_le_bytes());
        Some(pd)
    }
}

#[test]
fn current_span_policy_can_credit_three_destinations() {
    let fixture: Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/sim/fixtures/window_rotation_three_destinations.json"
    )))
    .expect("fixture");
    let graph: HashMap<[u8; 48], Node> = fixture["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .map(|v| {
            let id = digest(&v["id"]);
            (
                id,
                Node {
                    id,
                    parent: digest(&v["parent"]),
                    side_height: uint(&v["height"]),
                    difficulty: u128::from(uint(&v["difficulty"])),
                    cum_difficulty: u128::from(uint(&v["cum_difficulty"])),
                    timestamp: uint(&v["timestamp"]),
                    main_height: 1,
                    pd: padded::<52>(&v["pd"]),
                    uncles: v["uncles"]
                        .as_array()
                        .expect("uncles")
                        .iter()
                        .map(digest)
                        .collect(),
                },
            )
        })
        .collect();
    let params = ChainParams::main();
    let limit = math::window_limit(
        params.k,
        U256::from(uint(&fixture["config"]["main_difficulty"])),
    );
    for node in graph.values() {
        math::check_uncles(
            &graph,
            graph.get(&node.parent),
            node.side_height,
            &node.uncles,
            &params,
        )
        .expect("valid uncle linkage");
    }
    let owner = u32::try_from(uint(&fixture["target_owner"])).expect("small owner");
    let dir = tempfile::tempdir().expect("tempdir");
    let index_path = dir.path().join("index");
    std::fs::write(&index_path, "10").expect("initial next index");
    let mut payout = Payout::rotating(
        Box::new(Sequence { owner }),
        Policy::Window,
        Some(index_path),
    )
    .expect("payout");
    let mut indices = Vec::new();
    for job in fixture["job_inputs"].as_array().expect("jobs") {
        let parent = graph.get(&digest(&job["tip_id"])).expect("parent");
        let span = math::window_span(&graph, parent, limit, &params).expect("parent span");
        assert_eq!(span, uint(&job["parent_window_span"]));
        assert_eq!(parent.side_height, uint(&job["parent_height"]));
        let _ = payout.current(Some(parent.side_height), Some(span));
        assert_eq!(u64::from(payout.index()), uint(&job["expected_pd_index"]));
        indices.push(payout.index());
    }
    let candidate = graph
        .get(&digest(&fixture["candidate_id"]))
        .expect("candidate");
    assert_eq!(
        candidate.pd,
        payout.current(Some(candidate.side_height - 1), Some(13))
    );
    let span = math::window_span(&graph, candidate, limit, &params).expect("candidate span");
    assert_eq!(span, uint(&fixture["candidate_window_span"]));
    let contributions = math::window(&graph, candidate, limit, &params).expect("window");
    let live: BTreeSet<u32> = contributions
        .iter()
        .filter(|(pd, _)| u32::from_le_bytes(pd[4..8].try_into().expect("owner limb")) == owner)
        .map(|(pd, _)| u32::from_le_bytes(pd[..4].try_into().expect("index limb")))
        .collect();
    assert_eq!(live, BTreeSet::from([10, 11, 12]));
    println!("indices {indices:?}, candidate span {span}, live destinations {live:?}");
}
