//! `kd_p2pool::codec::PoolMessage::decode` (P2Pool overlay, 06 §6.12.7, every type) and the
//! share and side-data decoders (06 §6.12.2): no panics; a successful decode re-encodes to the
//! input and respects the type's size limit.
#![no_main]

use kd_p2p::framing::FrameSizePolicy;
use kd_p2pool::codec::{PoolMessage, PoolSizePolicy};
use kd_p2pool::share::{Share, SideData};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = PoolMessage::decode(data) {
        kd_fuzz::assert_roundtrip("PoolMessage", data, &m.encode());
        assert_eq!(data.first().copied(), Some(m.message_type().as_u8()));
        assert!(data.len() <= PoolSizePolicy.max_len(&data[..1]) as usize);
    }
    if let Ok(s) = SideData::decode(data) {
        kd_fuzz::assert_roundtrip("SideData", data, &s.encode());
    }
    if let Ok(s) = Share::decode(data) {
        kd_fuzz::assert_roundtrip("Share", data, &s.encode());
        let _ = s.tx_root();
        let _ = s.pruned();
    }
});
