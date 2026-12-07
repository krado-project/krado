//! Block templates from the daemon, job blobs, nonce layout and share targets.

use std::sync::atomic::{AtomicU64, Ordering};

use kd_core::field::ID_BYTES;
use kd_core::types::Header;
use ruint::aliases::U256;
use serde_json::Value;

/// Bytes of the header nonce (the last field of the hashing blob, spec 05 §5.2).
pub const HEADER_NONCE_LEN: usize = 8;
/// Bytes of the nonce chosen by the miner (the low half of the header nonce).
pub const MINER_NONCE_LEN: usize = 4;

/// A block template fetched from the daemon (`get_block_template`).
#[derive(Debug)]
pub struct Template {
    /// Local sequence number.
    pub id: u64,
    /// Height of the block being mined.
    pub height: u64,
    /// Parent block id (the tip the template builds on).
    pub prev_id: [u8; ID_BYTES],
    /// Canonical header encoding (the hashing blob).
    pub header: Vec<u8>,
    /// Permanent body (hex, passed back to `submit_block` unchanged).
    pub body: String,
    /// Witness body (hex, passed back to `submit_block` unchanged).
    pub witnesses: String,
    /// RandomX key: the first 32 bytes of the seed block id (05 §5.2, D344).
    pub seed: [u8; 32],
    /// Network target.
    pub target: U256,
    /// Extra nonces handed out for jobs on this template ([`Template::next_extra`]).
    pub(crate) extras: AtomicU64,
}

fn field<'a>(v: &'a Value, name: &str) -> Result<&'a str, String> {
    v.get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("template: missing string field `{name}`"))
}

fn hex32(s: &str, name: &str) -> Result<[u8; 32], String> {
    let b = hex::decode(s).map_err(|_| format!("template: `{name}` is not hex"))?;
    <[u8; 32]>::try_from(b.as_slice()).map_err(|_| format!("template: `{name}` is not 32 bytes"))
}

/// Parse a 256-bit target written as `0x`-prefixed (or bare) hex.
pub fn parse_target(s: &str) -> Option<U256> {
    let digits = s.strip_prefix("0x").unwrap_or(s);
    if digits.is_empty() || digits.len() > 64 {
        return None;
    }
    U256::from_str_radix(digits, 16).ok()
}

impl Template {
    /// Validate and parse the result of `get_block_template`.
    pub fn from_rpc(id: u64, v: &Value) -> Result<Self, String> {
        let header = hex::decode(field(v, "header")?)
            .map_err(|_| "template: `header` is not hex".to_owned())?;
        let decoded = Header::decode(&header).map_err(|e| format!("template: bad header: {e}"))?;
        if decoded.encode() != header {
            return Err("template: header is not canonical".into());
        }
        let height = v
            .get("height")
            .and_then(Value::as_u64)
            .ok_or_else(|| "template: missing `height`".to_owned())?;
        if height != decoded.height {
            return Err("template: height does not match the header".into());
        }
        let body = field(v, "body")?.to_owned();
        let witnesses = field(v, "witnesses")?.to_owned();
        let seed = hex32(field(v, "seed")?, "seed")?;
        let target =
            parse_target(field(v, "target")?).ok_or_else(|| "template: bad `target`".to_owned())?;
        Ok(Self {
            id,
            height,
            prev_id: decoded.prev_id,
            header,
            body,
            witnesses,
            seed,
            target,
            extras: AtomicU64::new(0),
        })
    }

    /// A fresh extra nonce for a job on this template: unique per template, never reused
    /// (`None` once all 2^32 are used; then a new template is needed).
    pub fn next_extra(&self) -> Option<u32> {
        let n = self.extras.fetch_add(1, Ordering::Relaxed);
        if n > u64::from(u32::MAX) {
            // Keep it saturated (no wrap of the counter itself either).
            self.extras
                .store(u64::from(u32::MAX) + 1, Ordering::Relaxed);
            return None;
        }
        u32::try_from(n).ok()
    }

    /// Offset of the header nonce in the blob (`len − 8`).
    pub fn nonce_offset(&self) -> usize {
        self.header.len().saturating_sub(HEADER_NONCE_LEN)
    }

    /// Top 64 bits of the network target.
    pub fn target_top64(&self) -> u64 {
        self.target.as_limbs()[3]
    }

    /// The hashing blob with the header nonce `miner_nonce ‖ u32le(extra_nonce)`.
    pub fn blob(&self, extra_nonce: u32, miner_nonce: [u8; MINER_NONCE_LEN]) -> Vec<u8> {
        let mut b = self.header.clone();
        let off = self.nonce_offset();
        if let Some(n) = b.get_mut(off..off + HEADER_NONCE_LEN) {
            n[..MINER_NONCE_LEN].copy_from_slice(&miner_nonce);
            n[MINER_NONCE_LEN..].copy_from_slice(&extra_nonce.to_le_bytes());
        }
        b
    }
}

/// xmrig 64-bit share target for difficulty `diff`, never harder than the network target (so
/// that every hash meeting the network target is also submitted as a share).
pub fn share_target64(diff: u64, network_top64: u64) -> u64 {
    share_target(diff, network_top64).0
}

/// [`share_target64`], and whether it was raised to the network target (`forced`): then the
/// network target is so easy that every share is a block candidate. On a trivial network
/// target (`network_top64 = 2^64 − 1`) the share target saturates at `2^64 − 1`; a hash whose
/// top 64 bits are all ones (probability 2^-64) cannot be asked for and is not submitted by
/// the miner.
pub fn share_target(diff: u64, network_top64: u64) -> (u64, bool) {
    let wanted = u64::MAX / diff.max(1);
    let floor = network_top64.saturating_add(1);
    if floor > wanted {
        (floor, true)
    } else {
        (wanted, false)
    }
}

/// Job `target` field: the 64-bit target as 8 bytes little-endian, hex.
pub fn target_hex(target64: u64) -> String {
    hex::encode(target64.to_le_bytes())
}

/// Top 64 bits of a proof-of-work value (the RandomX v2 commitment) read as a 256-bit
/// little-endian integer.
pub fn hash_top64(hash: &[u8; 32]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&hash[24..]);
    u64::from_le_bytes(b)
}

/// The share condition of xmrig: `top64(hash) < target64`.
pub fn meets_share(hash: &[u8; 32], target64: u64) -> bool {
    hash_top64(hash) < target64
}

/// The consensus PoW condition (spec 05 §5.5): the proof-of-work value `hash` (256-bit LE)
/// `≤ target`.
pub fn meets_network(hash: &[u8; 32], target: U256) -> bool {
    U256::from_le_bytes(*hash) <= target
}

/// Parse the miner nonce of a `submit`: exactly 8 hex digits (4 bytes in blob order).
pub fn parse_nonce(s: &str) -> Option<[u8; MINER_NONCE_LEN]> {
    if s.len() != 2 * MINER_NONCE_LEN {
        return None;
    }
    let b = hex::decode(s).ok()?;
    <[u8; MINER_NONCE_LEN]>::try_from(b.as_slice()).ok()
}

/// Parse a 32-byte hash written as 64 hex digits.
pub fn parse_hash(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let b = hex::decode(s).ok()?;
    <[u8; 32]>::try_from(b.as_slice()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn header() -> Header {
        Header {
            height: 7,
            timestamp: 1_800_000_000,
            prev_id: [1; 48],
            tx_root: [2; 48],
            witness_root: [3; 48],
            state_root: [0; 52],
            weight: 0,
            fees: 0,
            generated: 0,
            epochs_proven: 0,
            epoch_root: [5; 48],
            nonce: 0,
        }
    }

    fn template_json(h: &Header) -> Value {
        json!({
            "height": h.height,
            "header": hex::encode(h.encode()),
            "body": "00",
            "witnesses": "",
            "target": format!("{:#066x}", U256::MAX >> 4),
            "seed": hex::encode([9u8; 32]),
        })
    }

    #[test]
    fn nonce_is_the_last_eight_bytes() {
        let h = header();
        let t = Template::from_rpc(1, &template_json(&h)).expect("template");
        assert_eq!(t.nonce_offset(), t.header.len() - 8);
        let blob = t.blob(0x0403_0201, [0xaa, 0xbb, 0xcc, 0xdd]);
        let d = Header::decode(&blob).expect("decode");
        assert_eq!(d.nonce, 0x0403_0201_ddcc_bbaa);
        assert_eq!(Header { nonce: 0, ..d }, h);
        assert_eq!(t.target_top64(), u64::MAX >> 4);
    }

    #[test]
    fn extra_nonces_never_wrap() {
        let t = Template::from_rpc(1, &template_json(&header())).expect("template");
        assert_eq!(t.next_extra(), Some(0));
        assert_eq!(t.next_extra(), Some(1));
        t.extras.store(u64::from(u32::MAX), Ordering::Relaxed);
        assert_eq!(t.next_extra(), Some(u32::MAX));
        for _ in 0..3 {
            assert_eq!(t.next_extra(), None, "exhausted, not wrapped");
        }
    }

    #[test]
    fn bad_templates_are_rejected() {
        let h = header();
        let mut v = template_json(&h);
        v["height"] = json!(8);
        assert!(Template::from_rpc(1, &v).is_err());
        let mut v = template_json(&h);
        v["header"] = json!(format!("{}00", hex::encode(h.encode())));
        assert!(Template::from_rpc(1, &v).is_err());
        let mut v = template_json(&h);
        v["seed"] = json!("00");
        assert!(Template::from_rpc(1, &v).is_err());
        let mut v = template_json(&h);
        v["target"] = json!(format!("0x1{}", "0".repeat(64)));
        assert!(Template::from_rpc(1, &v).is_err());
    }

    #[test]
    fn share_target_is_capped_by_the_network_target() {
        assert_eq!(share_target64(1, 0), u64::MAX);
        assert_eq!(share_target64(0, 0), u64::MAX);
        assert_eq!(share_target64(1 << 32, 0), u64::MAX >> 32);
        // Network target easier than the share target: the network target wins.
        assert_eq!(share_target64(1 << 32, 1 << 40), (1 << 40) + 1);
        assert_eq!(share_target64(5, u64::MAX), u64::MAX);
        // Forced to the network target, also when it saturates.
        assert_eq!(share_target(1 << 32, 1 << 40), ((1 << 40) + 1, true));
        assert_eq!(share_target(1 << 32, 0), (u64::MAX >> 32, false));
        assert_eq!(share_target(1, u64::MAX), (u64::MAX, false));
        assert_eq!(share_target(u64::MAX, u64::MAX), (u64::MAX, true));
        assert_eq!(target_hex(0x0102_0304_0506_0708), "0807060504030201");
    }

    #[test]
    fn share_and_network_conditions() {
        let mut h = [0u8; 32];
        h[31] = 0x10; // top64 = 0x10 << 56
        assert!(meets_share(&h, (0x10 << 56) + 1));
        assert!(!meets_share(&h, 0x10 << 56));
        assert!(meets_network(&h, U256::from_le_bytes(h)));
        assert!(!meets_network(&h, U256::from_le_bytes(h) - U256::from(1u8)));
    }

    #[test]
    fn nonce_and_hash_parsing() {
        assert_eq!(parse_nonce("a1B2c3d4"), Some([0xa1, 0xb2, 0xc3, 0xd4]));
        assert_eq!(parse_nonce("a1b2c3"), None);
        assert_eq!(parse_nonce("a1b2c3d4e5"), None);
        assert_eq!(parse_nonce("zzzzzzzz"), None);
        assert_eq!(parse_nonce("ü1b2c3"), None);
        assert!(parse_hash(&"ab".repeat(32)).is_some());
        assert!(parse_hash(&"ab".repeat(31)).is_none());
        assert!(parse_target("0x").is_none());
        assert_eq!(parse_target("0x10"), Some(U256::from(16u8)));
    }
}
