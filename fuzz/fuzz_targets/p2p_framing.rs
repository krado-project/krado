//! The frame reader over an arbitrary byte stream with the message size policy, then
//! `Message::decode` of every frame: no panics, no frame above its limit, successful decodes
//! re-encode to the frame. The first byte selects the configured maximum frame length.
#![no_main]

use std::sync::OnceLock;

use kd_p2p::framing::FrameSizePolicy;
use kd_p2p::{FrameReader, FramingConfig, MAX_FRAME_LEN, Message, MessageSizePolicy};
use libfuzzer_sys::fuzz_target;
use tokio::runtime::Runtime;

fn rt() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&sel, stream)) = data.split_first() else {
        return;
    };
    let max_frame_len = match sel % 4 {
        0 => MAX_FRAME_LEN,
        1 => 0,
        2 => 64,
        _ => 4096,
    };
    let config = FramingConfig {
        max_frame_len,
        ..FramingConfig::default()
    };
    rt().block_on(async {
        let mut reader = FrameReader::new(stream, config.clone());
        for _ in 0..256 {
            let Ok(frame) = reader.read_frame_with(&MessageSizePolicy).await else {
                break;
            };
            assert!(frame.len() <= config.effective_max() as usize);
            let head = &frame[..frame.len().min(1)];
            assert!(frame.len() <= MessageSizePolicy.max_len(head) as usize);
            if let Ok(m) = Message::decode(&frame) {
                kd_fuzz::assert_roundtrip("framed Message", &frame, &m.encode());
            }
        }
    });
});
