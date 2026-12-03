//! Per-client identity of connections that arrive through our own onion service (spec 06 §6.8,
//! D137).
//!
//! Every connection of an onion service reaches the node from the local Tor daemon, so its
//! TCP source address (`127.0.0.1`) says nothing about the client. With
//! `HiddenServiceExportCircuitID haproxy` in torrc, Tor starts every stream it forwards with a
//! [PROXY protocol] version 1 header whose source address encodes the *global identifier* of
//! the rendezvous circuit the stream came on, which is about one per client:
//!
//! ```text
//! PROXY TCP6 fc00:dead:beef:4dad::AABB:CCDD ::1 <source port> <virtual port>\r\n
//! ```
//!
//! The circuit id is the last 32 bits of the source address, `0xAABBCCDD` (Tor's manual,
//! `HiddenServiceExportCircuitID`). [`read_circuit_id`] reads exactly that line, and nothing
//! after it, from a freshly accepted stream; [`parse_circuit_id`] checks it strictly: at most
//! [`MAX_HEADER_LEN`] bytes ending in CRLF, exactly six fields separated by single spaces,
//! `PROXY`, `TCP6`, two IPv6 addresses in lowercase hexadecimal notation, two decimal ports
//! without leading zeros, and a source address inside `fc00:dead:beef:4dad::/96`. Anything else
//! (including the `TCP4` and `UNKNOWN` forms Tor never sends) is rejected and the connection
//! closed. Only the local Tor daemon can be trusted to send it: a listener that expects the
//! header must not be reachable by anyone else (the reference node refuses a non-loopback
//! address for it).
//!
//! The circuit id is a client identity only in the sense of "the streams of one circuit": a
//! client can open new circuits (at a cost that Tor's onion-service proof-of-work defence
//! raises under attack), and Tor restarts its counter when it restarts. It lets the node bound
//! what one circuit holds (connections, requests in progress, pending handshakes) and refuse a
//! circuit that misbehaved, instead of treating every onion client as one loopback client.
//!
//! [PROXY protocol]: https://www.haproxy.org/download/1.8/doc/proxy-protocol.txt

use std::fmt;
use std::net::Ipv6Addr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

/// Longest PROXY protocol v1 header, CRLF included (the limit of the protocol specification).
pub const MAX_HEADER_LEN: usize = 107;

/// The first 96 bits of the source address of Tor's header (`fc00:dead:beef:4dad::/96`).
pub const TOR_CIRCUIT_PREFIX: [u16; 6] = [0xfc00, 0xdead, 0xbeef, 0x4dad, 0, 0];

/// Longest IPv6 address in the textual form accepted here (eight groups of four digits).
const MAX_ADDR_LEN: usize = 39;

/// The global identifier of the Tor rendezvous circuit a stream to our onion service came on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CircuitId(pub u32);

impl fmt::Display for CircuitId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "circuit {}", self.0)
    }
}

/// Why no circuit id was obtained.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProxyHeaderError {
    /// The header did not arrive in time.
    #[error("no PROXY header in time")]
    Timeout,
    /// The stream ended before the header did.
    #[error("the stream ended inside the PROXY header")]
    Eof,
    /// No CRLF within [`MAX_HEADER_LEN`] bytes.
    #[error("PROXY header longer than {MAX_HEADER_LEN} bytes")]
    TooLong,
    /// The header is not Tor's PROXY v1 line.
    #[error("malformed PROXY header: {0}")]
    Malformed(&'static str),
    /// Reading failed.
    #[error("reading the PROXY header: {0:?}")]
    Io(std::io::ErrorKind),
}

/// Parses one complete header line (CRLF included) as sent by Tor and returns its circuit id.
pub fn parse_circuit_id(line: &[u8]) -> Result<CircuitId, ProxyHeaderError> {
    use ProxyHeaderError::Malformed as M;
    if line.len() > MAX_HEADER_LEN {
        return Err(ProxyHeaderError::TooLong);
    }
    let body = line.strip_suffix(b"\r\n").ok_or(M("no CRLF at the end"))?;
    if !body.iter().all(|&c| (0x20..0x7f).contains(&c)) {
        return Err(M("not printable ASCII"));
    }
    let mut fields = body.split(|&c| c == b' ');
    let mut next = || fields.next().ok_or(M("too few fields"));
    if next()? != b"PROXY" {
        return Err(M("does not start with PROXY"));
    }
    if next()? != b"TCP6" {
        return Err(M("protocol is not TCP6"));
    }
    let src = address(next()?)?;
    address(next()?)?;
    port(next()?)?;
    port(next()?)?;
    if fields.next().is_some() {
        return Err(M("too many fields"));
    }
    let seg = src.segments();
    if seg[..6] != TOR_CIRCUIT_PREFIX {
        return Err(M("source is not a Tor circuit id"));
    }
    Ok(CircuitId(u32::from(seg[6]) << 16 | u32::from(seg[7])))
}

/// An IPv6 address of lowercase hexadecimal groups and colons (the form Tor prints).
fn address(f: &[u8]) -> Result<Ipv6Addr, ProxyHeaderError> {
    use ProxyHeaderError::Malformed as M;
    if f.is_empty() || f.len() > MAX_ADDR_LEN {
        return Err(M("address length"));
    }
    if !f
        .iter()
        .all(|&c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c) || c == b':')
    {
        return Err(M("address characters"));
    }
    // Only ASCII was accepted above.
    let s = std::str::from_utf8(f).map_err(|_| M("address characters"))?;
    s.parse().map_err(|_| M("not an IPv6 address"))
}

/// A decimal port `0..=65535` without leading zeros.
fn port(f: &[u8]) -> Result<u16, ProxyHeaderError> {
    use ProxyHeaderError::Malformed as M;
    if f.is_empty() || f.len() > 5 || !f.iter().all(u8::is_ascii_digit) {
        return Err(M("port is not 1-5 decimal digits"));
    }
    if f.len() > 1 && f[0] == b'0' {
        return Err(M("port has a leading zero"));
    }
    let v = f
        .iter()
        .fold(0u32, |acc, &d| acc * 10 + u32::from(d - b'0'));
    u16::try_from(v).map_err(|_| M("port above 65535"))
}

/// Reads Tor's PROXY header from the start of `r` within `timeout` and returns the circuit
/// id. Reads one byte at a time, so nothing after the header (the TLS `ClientHello`, the HTTP
/// request) is consumed; at most [`MAX_HEADER_LEN`] bytes are read.
pub async fn read_circuit_id<R: AsyncRead + Unpin>(
    r: &mut R,
    timeout: Duration,
) -> Result<CircuitId, ProxyHeaderError> {
    let read = async {
        let mut line = Vec::with_capacity(MAX_HEADER_LEN);
        loop {
            if line.len() == MAX_HEADER_LEN {
                return Err(ProxyHeaderError::TooLong);
            }
            let b = match r.read_u8().await {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    return Err(ProxyHeaderError::Eof);
                }
                Err(e) => return Err(ProxyHeaderError::Io(e.kind())),
            };
            line.push(b);
            if b == b'\n' {
                return parse_circuit_id(&line);
            }
        }
    };
    tokio::time::timeout(timeout, read)
        .await
        .map_err(|_| ProxyHeaderError::Timeout)?
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use tokio::io::AsyncWriteExt;

    /// Tor's header for circuit `id` and virtual port `vport` (the format of
    /// `export_hs_client_circuit_id`: `%x:%x` of the two halves after the prefix).
    fn tor_line(id: u32, vport: u16) -> String {
        format!(
            "PROXY TCP6 fc00:dead:beef:4dad::{:x}:{:x} ::1 {} {vport}\r\n",
            id >> 16,
            id & 0xffff,
            id & 0xffff
        )
    }

    #[test]
    fn tor_headers_parse() {
        // The example of Tor's manual.
        assert_eq!(
            parse_circuit_id(b"PROXY TCP6 fc00:dead:beef:4dad::ffff:ffff ::1 65535 42\r\n"),
            Ok(CircuitId(u32::MAX))
        );
        for id in [0, 1, 0x2a, 0xffff, 0x1_0000, 0x0102_0304, u32::MAX - 1] {
            let line = tor_line(id, 38_470);
            assert_eq!(
                parse_circuit_id(line.as_bytes()),
                Ok(CircuitId(id)),
                "{line}"
            );
            assert!(line.len() <= MAX_HEADER_LEN);
        }
        // Other spellings of an address in the prefix are fine.
        assert_eq!(
            parse_circuit_id(b"PROXY TCP6 fc00:dead:beef:4dad:0:0:1:2 ::1 0 1\r\n"),
            Ok(CircuitId(0x0001_0002))
        );
        assert_eq!(
            parse_circuit_id(b"PROXY TCP6 fc00:dead:beef:4dad::2a 0:0:0:0:0:0:0:1 1 1\r\n"),
            Ok(CircuitId(0x2a))
        );
    }

    #[test]
    fn malformed_headers_are_rejected() {
        let ok = "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2\r\n";
        assert!(parse_circuit_id(ok.as_bytes()).is_ok());
        let bad = [
            "",
            "\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2\r",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2 \r\n",
            " PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2\r\n",
            "PROXY  TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2  ::1 1 2\r\n",
            "PROXY\tTCP6 fc00:dead:beef:4dad::1:2 ::1 1 2\r\n",
            "proxy TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2\r\n",
            "PROXY TCP4 192.0.2.1 192.0.2.2 1 2\r\n",
            "PROXY UNKNOWN\r\n",
            "PROXY UNKNOWN fc00:dead:beef:4dad::1:2 ::1 1 2\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2 3\r\n",
            "PROXY TCP6 FC00:DEAD:BEEF:4DAD::1:2 ::1 1 2\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2:3:4 ::1 1 2\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad:::1:2 ::1 1 2\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:10000 ::1 1 2\r\n",
            "PROXY TCP6 ::ffff:1.2.3.4 ::1 1 2\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1.2.3.4 1 2\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 01 2\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 65536\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 100000\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 -1 2\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 +1 2\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1  2\r\n",
            // Outside the circuit-id prefix.
            "PROXY TCP6 fc00:dead:beef:4dae::1:2 ::1 1 2\r\n",
            "PROXY TCP6 fc00:dead:beef:4dad:0:1:1:2 ::1 1 2\r\n",
            "PROXY TCP6 2001:db8::1 ::1 1 2\r\n",
            "PROXY TCP6 ::1 ::1 1 2\r\n",
            // A TLS ClientHello or an HTTP request instead of the header.
            "\u{16}\u{3}\u{1}\u{2}\u{0}\u{1}\r\n",
            "POST / HTTP/1.1\r\n",
        ];
        for b in bad {
            assert!(parse_circuit_id(b.as_bytes()).is_err(), "{b:?} accepted");
        }
        assert!(parse_circuit_id(b"PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2\0\r\n").is_err());
        assert!(
            parse_circuit_id("PROXY TCP6 fc00:dead:beef:4dad::1:2 ::1 1 2é\r\n".as_bytes())
                .is_err()
        );
        let long = format!("PROXY TCP6 {} ::1 1 2\r\n", "0".repeat(120));
        assert_eq!(
            parse_circuit_id(long.as_bytes()),
            Err(ProxyHeaderError::TooLong)
        );
    }

    #[test]
    fn garbage_never_panics() {
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let alphabet = b"PROXYTCP6 fcdeab:0123456789\r\n\x00\xff";
        for len in 0..=MAX_HEADER_LEN + 4 {
            for _ in 0..64 {
                let buf: Vec<u8> = (0..len)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        alphabet[usize::try_from(state % alphabet.len() as u64).unwrap()]
                    })
                    .collect();
                let _ = parse_circuit_id(&buf);
            }
        }
    }

    #[tokio::test]
    async fn reads_only_the_header() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        let line = tor_line(7, 80);
        a.write_all(line.as_bytes()).await.unwrap();
        a.write_all(b"GET / HTTP/1.1\r\n").await.unwrap();
        let id = read_circuit_id(&mut b, Duration::from_secs(5)).await;
        assert_eq!(id, Ok(CircuitId(7)));
        let mut rest = [0u8; 16];
        b.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"GET / HTTP/1.1\r\n");
    }

    #[tokio::test]
    async fn oversized_stalled_and_truncated_headers_fail() {
        // No CRLF within the limit: refused after MAX_HEADER_LEN bytes, without waiting.
        let (mut a, mut b) = tokio::io::duplex(4096);
        a.write_all(&[b'A'; 4000]).await.unwrap();
        assert_eq!(
            read_circuit_id(&mut b, Duration::from_secs(5)).await,
            Err(ProxyHeaderError::TooLong)
        );
        let mut next = [0u8; 1];
        b.read_exact(&mut next).await.unwrap();
        // The limit was reached exactly: no byte beyond it was consumed.
        let (mut a, mut b) = tokio::io::duplex(4096);
        a.write_all(&[b'A'; MAX_HEADER_LEN + 1]).await.unwrap();
        let _ = read_circuit_id(&mut b, Duration::from_secs(5)).await;
        b.read_exact(&mut next).await.unwrap();
        assert_eq!(next, [b'A']);
        // A stalled sender times out.
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(b"PROXY TCP6 ").await.unwrap();
        let start = std::time::Instant::now();
        assert_eq!(
            read_circuit_id(&mut b, Duration::from_millis(100)).await,
            Err(ProxyHeaderError::Timeout)
        );
        assert!(start.elapsed() < Duration::from_secs(5));
        // A stream that ends inside the header.
        a.write_all(b"fc00").await.unwrap();
        drop(a);
        assert_eq!(
            read_circuit_id(&mut b, Duration::from_secs(5)).await,
            Err(ProxyHeaderError::Eof)
        );
    }
}
