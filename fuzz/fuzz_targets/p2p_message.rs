//! `Message::decode` (every message type): no panics; a successful decode re-encodes to the
//! input and respects the type's size limit.
#![no_main]

use kd_p2p::Message;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = Message::decode(data) {
        kd_fuzz::assert_roundtrip("Message", data, &m.encode());
        let ty = m.message_type();
        assert_eq!(data.first().copied(), Some(ty.as_u8()));
        assert!(data.len() <= ty.max_len() as usize);
    }
});
