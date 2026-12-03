//! Tor's PROXY protocol v1 header in front of a stream to our onion service (06 §6.8, D137):
//! `kd_p2p::onion::parse_circuit_id` on the input as one line, and `read_circuit_id` on the input
//! as the stream. No panics; an accepted line is at most `MAX_HEADER_LEN` bytes of
//! `PROXY TCP6 <src> <dst> <port> <port>\r\n` whose source address is the circuit-id prefix
//! followed by the returned id; the stream reader consumes the bytes up to the first LF (at
//! most `MAX_HEADER_LEN`) and nothing after them, and agrees with the parser on that line.
#![no_main]

use std::net::Ipv6Addr;
use std::sync::OnceLock;
use std::time::Duration;

use kd_p2p::onion::{
    MAX_HEADER_LEN, ProxyHeaderError, TOR_CIRCUIT_PREFIX, parse_circuit_id, read_circuit_id,
};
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
    if let Ok(id) = parse_circuit_id(data) {
        assert!(data.len() <= MAX_HEADER_LEN);
        let line = std::str::from_utf8(data).expect("an accepted header is ASCII");
        let body = line.strip_suffix("\r\n").expect("CRLF");
        let f: Vec<&str> = body.split(' ').collect();
        assert_eq!(f.len(), 6, "{line:?}");
        assert_eq!((f[0], f[1]), ("PROXY", "TCP6"));
        let src: Ipv6Addr = f[2].parse().expect("source address");
        let seg = src.segments();
        assert_eq!(seg[..6], TOR_CIRCUIT_PREFIX);
        assert_eq!(id.0, u32::from(seg[6]) << 16 | u32::from(seg[7]));
        f[3].parse::<Ipv6Addr>().expect("destination address");
        for p in &f[4..] {
            assert_eq!(p.parse::<u16>().expect("port").to_string(), *p);
        }
    }

    // The stream: the reader stops after the first LF within MAX_HEADER_LEN bytes.
    let mut stream = data;
    let got = rt().block_on(read_circuit_id(&mut stream, Duration::from_secs(60)));
    match data.iter().position(|&c| c == b'\n') {
        Some(p) if p < MAX_HEADER_LEN => {
            assert_eq!(got, parse_circuit_id(&data[..=p]));
            assert_eq!(stream.len(), data.len() - (p + 1), "read past the header");
        }
        _ if data.len() >= MAX_HEADER_LEN => {
            assert_eq!(got, Err(ProxyHeaderError::TooLong));
            assert_eq!(stream.len(), data.len() - MAX_HEADER_LEN);
        }
        _ => {
            assert_eq!(got, Err(ProxyHeaderError::Eof));
            assert!(stream.is_empty());
        }
    }
});
