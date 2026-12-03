//! `kd_agg_net::OverlayMessage::decode` (aggregator overlay, 06 §6.10, every type): no panics;
//! a successful decode re-encodes to the input and respects the type's size limit.
#![no_main]

use kd_agg_net::OverlayMessage;
use kd_agg_net::codec::OverlaySizePolicy;
use kd_p2p::framing::FrameSizePolicy;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = OverlayMessage::decode(data) {
        kd_fuzz::assert_roundtrip("OverlayMessage", data, &m.encode());
        assert_eq!(data.first().copied(), Some(m.message_type().as_u8()));
        assert!(data.len() <= OverlaySizePolicy.max_len(&data[..1]) as usize);
    }
});
