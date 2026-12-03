//! The JSON scanners of the node's RPC admission (`kd_node::rpc::guard`, 06 §6.8, D176) on
//! arbitrary request bodies:
//!
//! - `sniff` (the method from the start of a body, which picks the body limit): no panics; its
//!   answer on a prefix of a body is either "need more" or its answer on the whole body (so the
//!   limit does not depend on how the body is chunked); on a body that jsonrpsee accepts as a
//!   call or notification it names jsonrpsee's method, and finds it whenever the body has no
//!   escapes; a complete JSON value never leaves it waiting for more.
//! - `count_values` (the bound on JSON values and batch calls before jsonrpsee parses): never
//!   rejects for malformedness; on every body serde_json parses, it accepts exactly the bounds
//!   at or above the body's own count of values (every scalar, array, object and object key)
//!   and, for a top-level array, its length of batch calls.
#![no_main]

use std::fmt;
use std::sync::OnceLock;

use jsonrpsee::types::{Notification, Request};
use kd_node::rpc::guard::{OBJECT_VALUES, SMALL_VALUES, Sniff, count_values, sniff};
use libfuzzer_sys::fuzz_target;
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};

/// The JSON values of a parsed body (independent of the streaming counter under test).
struct Tree {
    /// Values of the whole tree, keys included.
    count: u64,
    /// Elements, if the tree is an array.
    array_len: Option<usize>,
}

impl<'de> Deserialize<'de> for Tree {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(TreeVisitor)
    }
}

struct TreeVisitor;

fn leaf<E>() -> Result<Tree, E> {
    Ok(Tree {
        count: 1,
        array_len: None,
    })
}

impl<'de> Visitor<'de> for TreeVisitor {
    type Value = Tree;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("JSON")
    }
    fn visit_bool<E>(self, _: bool) -> Result<Tree, E> {
        leaf()
    }
    fn visit_i64<E>(self, _: i64) -> Result<Tree, E> {
        leaf()
    }
    fn visit_u64<E>(self, _: u64) -> Result<Tree, E> {
        leaf()
    }
    fn visit_f64<E>(self, _: f64) -> Result<Tree, E> {
        leaf()
    }
    fn visit_str<E>(self, _: &str) -> Result<Tree, E> {
        leaf()
    }
    fn visit_unit<E>(self) -> Result<Tree, E> {
        leaf()
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Tree, A::Error> {
        let (mut count, mut len) = (1, 0);
        while let Some(t) = seq.next_element::<Tree>()? {
            count += t.count;
            len += 1;
        }
        Ok(Tree {
            count,
            array_len: Some(len),
        })
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Tree, A::Error> {
        let mut count = 1;
        while let Some(k) = map.next_key::<Tree>()? {
            count += k.count + map.next_value::<Tree>()?.count;
        }
        Ok(Tree {
            count,
            array_len: None,
        })
    }
}

/// The two refusals of `count_values` (its markers are private).
fn refusals() -> &'static (&'static str, &'static str) {
    static R: OnceLock<(&'static str, &'static str)> = OnceLock::new();
    R.get_or_init(|| {
        (
            count_values(b"[1]", 1, 16).expect_err("over the value bound"),
            count_values(b"[1,2]", 16, 1).expect_err("over the batch bound"),
        )
    })
}

/// The method jsonrpsee dispatches the body to, if it accepts it as a single call or
/// notification. jsonrpsee takes a body for a single request only if its first non-whitespace
/// byte is `{` (`jsonrpsee_core::http_helpers::read_body`); otherwise it is a batch (or
/// refused), whose calls the guard gives the small limit anyway. The check matters: serde's
/// derived `Request` and `Notification` also accept a positional array
/// (`["2.0", "get_info", 6]`).
fn jsonrpsee_method(data: &[u8]) -> Option<String> {
    if data.trim_ascii_start().first() != Some(&b'{') {
        return None;
    }
    if let Ok(r) = serde_json::from_slice::<Request<'_>>(data) {
        return Some(r.method.into_owned());
    }
    serde_json::from_slice::<Notification<'_, Option<serde_json::Value>>>(data)
        .ok()
        .map(|n| n.method.into_owned())
}

fn check_sniff(data: &[u8]) {
    let full = sniff(data);
    // Prefix stability: every prefix when short, a sample of them otherwise.
    let n = data.len();
    let cuts: Vec<usize> = if n <= 512 {
        (0..n).collect()
    } else {
        (0..64).map(|i| i * n / 64).chain(n - 16..n).collect()
    };
    for k in cuts {
        let p = sniff(&data[..k]);
        assert!(
            p == Sniff::NeedMore || p == full,
            "prefix of {k} bytes: {p:?}, whole body: {full:?}"
        );
    }
    if let Some(m) = jsonrpsee_method(data) {
        match full {
            Sniff::Method(s) => assert_eq!(s, m, "sniffed method differs from jsonrpsee's"),
            Sniff::Other => assert!(
                data.contains(&b'\\'),
                "method {m:?} not found in a body without escapes"
            ),
            Sniff::NeedMore => panic!("a complete request left the sniffer waiting"),
        }
    }
    if full == Sniff::NeedMore {
        assert!(
            serde_json::from_slice::<serde::de::IgnoredAny>(data).is_err(),
            "a complete JSON value left the sniffer waiting"
        );
    }
}

fn check_count(data: &[u8]) {
    let (over, long) = *refusals();
    // Malformed or not, unbounded counts never refuse.
    assert_eq!(count_values(data, u32::MAX, usize::MAX), Ok(()));
    // The bounds of the node: a refusal is one of the two, and a larger bound accepts what a
    // smaller one did.
    let small = count_values(data, SMALL_VALUES, 16);
    let object = count_values(data, OBJECT_VALUES, 16);
    for r in [small, object] {
        assert!(r.is_ok() || r == Err(over) || r == Err(long), "{r:?}");
    }
    if object.is_ok() {
        assert_eq!(small, Ok(()));
    }
    let Ok(tree) = serde_json::from_slice::<Tree>(data) else {
        return;
    };
    // Exact bounds on a well-formed body.
    let count = u32::try_from(tree.count).unwrap_or(u32::MAX);
    assert_eq!(count_values(data, count, usize::MAX), Ok(()));
    assert_eq!(count_values(data, count - 1, usize::MAX), Err(over));
    match tree.array_len {
        Some(len) => {
            assert_eq!(count_values(data, u32::MAX, len), Ok(()));
            if len > 0 {
                assert_eq!(count_values(data, u32::MAX, len - 1), Err(long));
            }
        }
        None => assert_eq!(count_values(data, u32::MAX, 0), Ok(())),
    }
}

fuzz_target!(init: { refusals(); }, |data: &[u8]| {
    check_sniff(data);
    check_count(data);
});
