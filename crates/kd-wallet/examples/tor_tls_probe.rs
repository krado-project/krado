//! RPC TLS measurement helper: the wallet's real SOCKS5 connector and pinned PQ TLS profile.
//! Prints one JSON record per fresh handshake, excluding SOCKS bytes and application traffic.

use std::error::Error;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kd_tls::client::{PinningVerifier, client_config, server_name};
use kd_wallet::http::tcp_connect;
use rustls::ClientConnection;
use serde_json::json;

struct Meter {
    stream: TcpStream,
    received: u64,
    sent: u64,
}

impl Read for Meter {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let n = self.stream.read(bytes)?;
        self.received = self
            .received
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
}

impl Write for Meter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let n = self.stream.write(bytes)?;
        self.sent = self
            .sent
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

fn micros(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX)
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 5 {
        return Err("usage: tor_tls_probe HOST PORT FINGERPRINT PROXY-URL-OR-- SAMPLES".into());
    }
    let port = args[1].parse()?;
    let fingerprint = args[2].parse()?;
    let proxy = (args[3] != "-").then_some(args[3].as_str());
    let samples: usize = args[4].parse()?;
    if !(1..=256).contains(&samples) {
        return Err("SAMPLES must be in 1..=256".into());
    }
    for sample in 0..samples {
        let connect_started = Instant::now();
        let stream = tcp_connect(&args[0], port, proxy, Duration::from_secs(30))?;
        let connect_us = micros(connect_started);
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        let verifier = Arc::new(PinningVerifier::new(Some(fingerprint))?);
        let config = Arc::new(client_config(Arc::clone(&verifier))?);
        let mut conn = ClientConnection::new(config, server_name()?)?;
        let mut io = Meter {
            stream,
            received: 0,
            sent: 0,
        };
        let handshake_started = Instant::now();
        while conn.is_handshaking() || conn.wants_write() {
            conn.complete_io(&mut io)?;
        }
        let handshake_us = micros(handshake_started);
        let negotiated = kd_tls::check_negotiated(&conn, kd_tls::ALPN_HTTP1, true)?;
        if verifier.seen() != Some(fingerprint) {
            return Err("the pinned node key was not observed".into());
        }
        println!(
            "{}",
            json!({
                "sample": sample, "connect_us": connect_us, "handshake_us": handshake_us,
                "tls_client_bytes": io.sent, "tls_server_bytes": io.received,
                "protocol": format!("{:?}", negotiated.protocol_version),
                "group": format!("{:?}", negotiated.key_exchange_group),
                "suite": format!("{:?}", negotiated.cipher_suite),
                "fingerprint": fingerprint.to_string(), "proxy": proxy.is_some(),
            })
        );
        std::io::stdout().flush()?;
        conn.send_close_notify();
        while conn.wants_write() {
            conn.write_tls(&mut io)?;
        }
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("tor_tls_probe: {error}");
        std::process::exit(1);
    }
}
