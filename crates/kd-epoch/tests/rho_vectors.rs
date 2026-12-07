//! `D(ρ)` of the native model equals the conformance vectors of `kd-consensus`
//! (`tests/vectors/d65.json`, section `running_state`; 04 §4.5.3).

use kd_consensus::sigma::StateVector;
use kd_epoch::native::witness::{AccW, RhoW, SigmaW};
use kd_epoch::statement::{digest_bytes, elements_n};
use serde_json::Value;

fn digest(v: &Value) -> [kd_epoch::config::F; kd_epoch::config::DIGEST] {
    let b = hex::decode(v.as_str().expect("hex")).expect("hex");
    elements_n(&b).expect("canonical digest")
}

fn num<T: std::str::FromStr>(v: &Value) -> T {
    let s = match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    s.parse().ok().expect("number")
}

#[test]
fn running_state_digests_match_vectors() {
    let all: Value =
        serde_json::from_str(include_str!("../../kd-consensus/tests/vectors/d65.json"))
            .expect("json");
    let cases = all["running_state"].as_array().expect("cases");
    assert!(cases.len() >= 4);
    for c in cases {
        let sigma = hex::decode(c["sigma"].as_str().expect("sigma")).expect("hex");
        let sigma = SigmaW::from_state(&StateVector::decode(&sigma).expect("σ")).expect("σ");
        let acc = c.get("acc").filter(|a| !a.is_null()).map(|a| AccW {
            fees: num(&a["fees_acc"]),
            weight: num(&a["weight_acc"]),
            cb: num(&a["cb_acc"]),
            out_index: num(&a["out_index"]),
            phase: num(&a["phase"]),
            q_new: digest(&a["q_new"]),
            q_mat: digest(&a["q_mat"]),
            matured_left: num(&a["matured_left"]),
            grp: num(&a["grp"]),
            grp_n: num(&a["grp_n"]),
            grp_acc: num(&a["grp_acc"]),
        });
        let rho = RhoW {
            h: num(&c["height"]),
            sigma,
            acc,
        };
        assert_eq!(
            hex::encode(digest_bytes(&rho.digest())),
            c["digest"].as_str().expect("digest"),
            "{}",
            c["name"]
        );
    }
}
