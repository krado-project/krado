//! `Hello::decode` (no panics, canonical round trip) and the whole `handshake` against a peer
//! that sends the input as its byte stream (no panics; a successful handshake returns a peer
//! `Hello` of our network that re-encodes canonically). The first byte selects the connection
//! kind.
#![no_main]

use std::sync::OnceLock;
use std::time::Duration;

use kd_p2p::{ConnKind, Framed, FramingConfig, HandshakeOptions, Hello, Services, handshake};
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

/// Our own `Hello` on network `network_id`.
fn local(network_id: [u8; 32]) -> Hello {
    Hello {
        network_id,
        protocol_version: 1,
        best_height: 5,
        services: Services::FULL,
        anon_address: None,
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(h) = Hello::decode(data) {
        kd_fuzz::assert_roundtrip("Hello", data, &h.encode());
    }
    let Some((&sel, stream)) = data.split_first() else {
        return;
    };
    let kind = match sel % 2 {
        0 => ConnKind::Clearnet,
        _ => ConnKind::Tor,
    };
    // The peer's network id is taken from its own frame (bytes 4..36), so that the network
    // check passes for well-formed inputs and the later checks are reached.
    let mut nid = [0u8; 32];
    if let Some(b) = stream.get(4..36) {
        nid.copy_from_slice(b);
    }
    let me = local(nid);
    let options = HandshakeOptions {
        min_protocol_version: 1,
        timeout: Duration::from_secs(10),
    };
    rt().block_on(async {
        let io = tokio::io::join(stream, tokio::io::sink());
        let mut framed = Framed::new(io, FramingConfig::default());
        if let Ok(out) = handshake(&mut framed, &me, kind, &options).await {
            assert_eq!(out.peer.network_id, nid);
            assert!(out.negotiated_version >= 1);
            let enc = out.peer.encode();
            assert_eq!(Hello::decode(&enc).ok(), Some(out.peer));
        }
    });
});
