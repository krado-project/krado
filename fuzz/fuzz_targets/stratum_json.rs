//! The JSON parsing of `kd-stratum`: daemon block templates (`Template::from_rpc`) and the
//! fields of miner requests (`parse_nonce`, `parse_hash`, `parse_target`, share targets). No
//! panics; a template's job blob is a decodable header of the template's length.
//!
//! The session loop itself (`server::Conn`) is private and needs a daemon and RandomX; its
//! request handling uses exactly these parsers on `serde_json::Value`s.
#![no_main]

use kd_core::types::Header;
use kd_stratum::job::{
    MINER_NONCE_LEN, Template, meets_network, meets_share, parse_hash, parse_nonce, parse_target,
    share_target, target_hex,
};
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn strings(v: &Value, out: &mut Vec<String>, depth: usize) {
    if depth > 4 || out.len() > 64 {
        return;
    }
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out, depth + 1)),
        Value::Object(o) => o.values().for_each(|x| strings(x, out, depth + 1)),
        _ => {}
    }
}

fn check_str(s: &str) {
    if let Some(n) = parse_nonce(s) {
        assert_eq!(hex::encode(n), s.to_ascii_lowercase());
    }
    if let Some(h) = parse_hash(s) {
        assert_eq!(hex::encode(h), s.to_ascii_lowercase());
        let _ = meets_share(&h, u64::MAX / 3);
    }
    if let Some(t) = parse_target(s) {
        let _ = meets_network(&[0x55; 32], t);
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        check_str(s.trim());
    }
    let Ok(v) = serde_json::from_slice::<Value>(data.trim_ascii()) else {
        return;
    };
    // A daemon `get_block_template` result, bare or inside a JSON-RPC envelope.
    for t in [Some(&v), v.get("result")].into_iter().flatten() {
        if let Ok(t) = Template::from_rpc(0, t) {
            let nonce = [1u8; MINER_NONCE_LEN];
            let blob = t.blob(7, nonce);
            assert_eq!(blob.len(), t.header.len());
            let h = Header::decode(&blob).expect("job blob is a header");
            assert_eq!(h.height, t.height);
            let top = t.target_top64();
            for diff in [0, 1, 1000, u64::MAX] {
                let (t64, _) = share_target(diff, top);
                let _ = target_hex(t64);
            }
            let _ = t.next_extra();
        }
    }
    // A miner request: every string field goes through the field parsers.
    let mut all = Vec::new();
    strings(&v, &mut all, 0);
    for s in &all {
        check_str(s);
    }
});
