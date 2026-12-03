//! Shared test helpers: hex coding and the official upstream test vectors.

#![allow(dead_code)]

/// Lower-case hex encoding.
pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Strict lower/upper-case hex decoding (panics on bad input; tests only).
pub fn from_hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// One official RandomX v2 test vector (key, input, expected hash).
pub struct UpstreamVector {
    pub name: &'static str,
    pub key: Vec<u8>,
    pub input: Vec<u8>,
    pub hash: &'static str,
}

/// The official RandomX v2 commitment test of upstream `src/tests/tests.cpp`
/// ("Commitment test"): `randomx_calculate_commitment` of vector "a".
pub const UPSTREAM_COMMITMENT_A: &str =
    "133be717399046b03ae82ce8ddd9d1ee4d3ea7fca03a50dec09b6848cbb98e18";

/// The RandomX **v2** hash test vectors 1a–1e / 2a–2e of upstream
/// `src/tests/tests.cpp` (master a901d5b; the `RANDOMX_FLAG_V2` branch of each
/// test). Upstream has no v2 value for its v1-only ISUB_R edge case 1f.
pub fn upstream_vectors() -> Vec<UpstreamVector> {
    let lorem = b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua";
    vec![
        UpstreamVector {
            name: "a",
            key: b"test key 000".to_vec(),
            input: b"This is a test".to_vec(),
            hash: "22ec6b861b3eb23686b2efbad69513c967ecfce80983df66c9c5b4fbfb4cdb6f",
        },
        UpstreamVector {
            name: "b",
            key: b"test key 000".to_vec(),
            input: b"Lorem ipsum dolor sit amet".to_vec(),
            hash: "9e2c772c12fd48f93c14c97fdc89d556264d9100597023f44d9163e279012ecf",
        },
        UpstreamVector {
            name: "c",
            key: b"test key 000".to_vec(),
            input: lorem.to_vec(),
            hash: "4d6b063a1a603751d525f18a171336a4002f2f06df6c17e4b25fe17e17796e42",
        },
        UpstreamVector {
            name: "d",
            key: b"test key 001".to_vec(),
            input: lorem.to_vec(),
            hash: "97024134686ce27d362ea8d86d8ef16483ac272abdabd46ef13359400777fe5e",
        },
        UpstreamVector {
            name: "e",
            key: b"test key 001".to_vec(),
            input: from_hex(
                "0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416",
            ),
            hash: "c8e92c5f7c1946fecf06bc382b92e3111da38ee3e6a5ad90704e1a9d8aaf6e76",
        },
    ]
}
