//! Application-level handshake: the `Hello` exchange (spec 06 §6.2).
//!
//! Right after the TLS handshake each side sends exactly one frame
//! containing its encoded [`Hello`] and then reads the peer's. The message
//! codec of 06 §6.2 applies only after this exchange, so the `Hello` frame
//! carries no message-type tag.
//!
//! The own onion address is sent only on a connection over Tor ([`ConnKind`],
//! decision D42): [`handshake`] strips it from `Hello` on every other
//! connection.
//!
//! # Encoding (canonical, hand-written, all integers little-endian)
//!
//! ```text
//! network_id        32 bytes
//! protocol_version  u32
//! best_height       u64
//! services          u64   (bit field, see `Services`)
//! address_len       u8    (0 = no anonymity-network address)
//! address           address_len bytes, ASCII (see `AnonAddress`: `.onion` only)
//! ```
//!
//! Decoding accepts exactly one encoding per value: the frame length must
//! equal `53 + address_len`, and the address must satisfy the
//! [`AnonAddress`] rules. Unknown `services` bits are accepted and ignored
//! (they are reserved for future services and need no version bump).

use std::fmt;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::framing::{FrameError, Framed};
use crate::transport::Remote;

/// Length of the network identifier.
pub const NETWORK_ID_LEN: usize = 32;

/// The network id of 06 §6.7 (D134): `KDF("network", name, genesis_id, 32)`, two KDF inputs
/// (each length-prefixed, 01 §1.3): the network's ASCII name (`mainnet`, `testnet`, `devnet`)
/// and the `block_id` of the genesis block in effect (05 §5.11, devnet overrides included),
/// so that networks of different genesis refuse each other at the handshake.
pub fn network_id(name: &str, genesis_id: &[u8; kd_core::field::ID_BYTES]) -> [u8; NETWORK_ID_LEN] {
    // Fails only for inputs longer than 4 GiB.
    kd_crypto::kdf::kdf_array::<NETWORK_ID_LEN>("network", &[name.as_bytes(), genesis_id])
        .unwrap_or([0; NETWORK_ID_LEN])
}

/// Protocol version implemented by this crate: 2 since D136 (`RpcEndpoint`, `PublicNodes`).
pub const PROTOCOL_VERSION: u32 = 2;

/// First protocol version with `RpcEndpoint` and `PublicNodes` (06 §6.7, D136): they are sent
/// only to peers whose `Hello` announced at least this version.
pub const PUBLIC_NODES_VERSION: u32 = 2;

/// Oldest peer protocol version accepted by default.
pub const MIN_PROTOCOL_VERSION: u32 = 1;

/// Maximum length of an [`AnonAddress`] in bytes.
pub const MAX_ANON_ADDRESS_LEN: usize = 255;

/// The host suffix of every [`AnonAddress`].
const ONION_SUFFIX: &[u8] = b".onion";

/// Length of the fixed part of an encoded `Hello`.
pub const HELLO_FIXED_LEN: usize = NETWORK_ID_LEN + 4 + 8 + 8 + 1;

/// Maximum length of an encoded `Hello` (the frame limit used while reading
/// it).
pub const HELLO_MAX_LEN: usize = HELLO_FIXED_LEN + MAX_ANON_ADDRESS_LEN;

/// Default timeout for the whole `Hello` exchange.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

/// Service bits advertised in `Hello` (spec 06 §6.2).
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Services(pub u64);

impl Services {
    /// Validates every block above its base with witnesses.
    pub const FULL: Self = Self(1 << 0);
    /// Keeps all witnesses and epoch proofs (implies [`Services::HISTORY`]).
    pub const ARCHIVE: Self = Self(1 << 1);
    /// Keeps and serves every permanent body from genesis and replays them (05 §5.10,
    /// D72; bit 2, formerly `PRUNED`).
    pub const HISTORY: Self = Self(1 << 2);
    // Bit 3 was `REGISTRY` (registry buckets), removed by D132; reserved, never set.
    /// Reachable as / connects to Tor onion services.
    pub const ONION: Self = Self(1 << 4);
    // Bit 5 was `I2P`, removed by D139; reserved, never set and never reused.
    /// Serves chain proofs and state snapshots of the last claimed boundaries (06 §6.9).
    pub const SNAPSHOT: Self = Self(1 << 6);
    /// Aggregator-overlay endpoint (bit 7, 06 §6.7/§6.10; non-consensus): set by every overlay
    /// `Hello`; a main-network node may set it when the same host also accepts overlay
    /// connections. Not part of [`Services::KNOWN`] (the main-network protocol ignores it).
    pub const AGGREGATOR: Self = Self(1 << 7);
    /// Serves its JSON-RPC to light wallets at the endpoint it sends in `RpcEndpoint` (bit 8,
    /// 06 §6.7/§6.8, D136; non-consensus). Set only on a connection over the endpoint's own
    /// network; version-1 receivers ignore it as a reserved bit.
    pub const PUBLIC_RPC: Self = Self(1 << 8);
    /// P2Pool overlay endpoint (bit 9, 06 §6.7/§6.12, D164; non-consensus): set by every pool
    /// `Hello`; main-network nodes never set it. Not part of [`Services::KNOWN`].
    pub const P2POOL: Self = Self(1 << 9);
    /// All bits defined by this protocol version (bits 3 and 5 are reserved, D132, D139; bit 7
    /// belongs to the aggregator overlay, bit 9 to the P2Pool overlay).
    pub const KNOWN: Self = Self(0b1_0101_0111);

    /// No services.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// The raw bit field.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// `true` if every bit of `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Bitwise union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// The bits not defined by this protocol version.
    pub const fn unknown_bits(self) -> u64 {
        self.0 & !Self::KNOWN.0
    }
}

impl std::ops::BitOr for Services {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        self.union(rhs)
    }
}

impl fmt::Debug for Services {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const NAMES: [(Services, &str); 7] = [
            (Services::FULL, "FULL"),
            (Services::ARCHIVE, "ARCHIVE"),
            (Services::HISTORY, "HISTORY"),
            (Services::ONION, "ONION"),
            (Services::SNAPSHOT, "SNAPSHOT"),
            (Services::AGGREGATOR, "AGGREGATOR"),
            (Services::PUBLIC_RPC, "PUBLIC_RPC"),
        ];
        let mut list = f.debug_set();
        for (bit, name) in NAMES {
            if self.contains(bit) {
                list.entry(&format_args!("{name}"));
            }
        }
        let unknown = self.unknown_bits() & !Services::AGGREGATOR.0;
        if unknown != 0 {
            list.entry(&format_args!("{unknown:#x}"));
        }
        list.finish()
    }
}

/// Why an [`AnonAddress`] or an encoded [`Hello`] was rejected.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum HelloDecodeError {
    /// The frame is shorter than the fixed part.
    #[error("hello too short: {0} bytes")]
    TooShort(usize),
    /// The frame length does not match the declared address length.
    #[error("hello length {got} does not match the expected {expected}")]
    LengthMismatch {
        /// Expected total length.
        expected: usize,
        /// Actual total length.
        got: usize,
    },
    /// The address is not a valid [`AnonAddress`].
    #[error("invalid anonymity-network address: {0}")]
    InvalidAddress(&'static str),
}

/// A Tor onion address, `host[:port]` (the only anonymity network since D139, which removed
/// I2P).
///
/// Rules (so that the encoding is canonical and the value is safe to log
/// and to pass to a proxy):
///
/// - 1 to [`MAX_ANON_ADDRESS_LEN`] bytes;
/// - `host` consists of lowercase ASCII letters, digits, `-` and `.`, and
///   ends with `.onion` (and is longer than the suffix); an `.i2p` host is
///   invalid (D139);
/// - the optional `port` is decimal `1..=65535` without leading zeros.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AnonAddress(String);

impl AnonAddress {
    /// Validates and wraps an address.
    pub fn new(s: &str) -> Result<Self, HelloDecodeError> {
        Self::validate(s.as_bytes())?;
        Ok(Self(s.to_owned()))
    }

    fn validate(b: &[u8]) -> Result<(), HelloDecodeError> {
        use HelloDecodeError::InvalidAddress as E;
        if b.is_empty() {
            return Err(E("empty"));
        }
        if b.len() > MAX_ANON_ADDRESS_LEN {
            return Err(E("too long"));
        }
        let (host, port) = match b.iter().position(|&c| c == b':') {
            Some(i) => (&b[..i], Some(&b[i + 1..])),
            None => (b, None),
        };
        if !host
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
        {
            return Err(E("host has characters outside [a-z0-9.-]"));
        }
        if !(host.len() > ONION_SUFFIX.len() && host.ends_with(ONION_SUFFIX)) {
            return Err(E("host does not end with .onion"));
        }
        if let Some(port) = port {
            if port.is_empty() || port.len() > 5 || !port.iter().all(u8::is_ascii_digit) {
                return Err(E("port is not 1-5 decimal digits"));
            }
            if port[0] == b'0' {
                return Err(E("port is zero or has a leading zero"));
            }
            let value = port
                .iter()
                .fold(0u32, |acc, &d| acc * 10 + u32::from(d - b'0'));
            if value > u32::from(u16::MAX) {
                return Err(E("port above 65535"));
            }
        }
        Ok(())
    }

    /// The address as a string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The host part (without the port).
    pub fn host(&self) -> &str {
        self.0.split(':').next().unwrap_or_default()
    }

    /// The port, if the address has one.
    pub fn port(&self) -> Option<u16> {
        self.0.split_once(':').and_then(|(_, p)| p.parse().ok())
    }
}

/// The network a connection runs over, as far as this node knows.
///
/// It decides whether the node's own [`AnonAddress`] may be sent in `Hello`:
/// only over a connection that itself runs over Tor. Announcing an onion
/// address over clearnet would let the peer link the hidden service to this
/// node's IP address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnKind {
    /// Plain TCP (inbound or outbound). Also any connection whose path is
    /// unknown.
    Clearnet,
    /// Over Tor: outbound through the SOCKS5 proxy, or inbound through our
    /// onion service.
    Tor,
}

impl ConnKind {
    /// The kind of a connection: [`Remote::Direct`] is clearnet, [`Remote::Socks5`] (the Tor
    /// proxy) and [`Remote::Onion`] (our onion service's listener) are Tor.
    pub fn of_remote(remote: &Remote) -> Self {
        match remote {
            Remote::Direct(_) => Self::Clearnet,
            Remote::Socks5 { .. } | Remote::Onion { .. } => Self::Tor,
        }
    }

    /// `true` if an [`AnonAddress`] (an onion address) may be sent to / accepted from a peer
    /// over a connection of this kind: only over Tor.
    pub fn may_carry(self, _address: &AnonAddress) -> bool {
        self == Self::Tor
    }
}

impl fmt::Debug for AnonAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AnonAddress({})", self.0)
    }
}

impl fmt::Display for AnonAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The `Hello` message (spec 06 §6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hello {
    /// Identifies the network (mainnet, testnet, devnet, …).
    pub network_id: [u8; NETWORK_ID_LEN],
    /// Highest protocol version the sender implements.
    pub protocol_version: u32,
    /// Height of the sender's best chain.
    pub best_height: u64,
    /// Services offered by the sender.
    pub services: Services,
    /// The sender's own onion address, if it has one.
    pub anon_address: Option<AnonAddress>,
}

impl Hello {
    /// This `Hello` as it may be sent over a connection of kind `kind`: the
    /// anonymity-network address is kept only if `kind` runs over the same
    /// network (see [`ConnKind`]).
    #[must_use]
    pub fn for_connection(&self, kind: ConnKind) -> Self {
        let mut h = self.clone();
        h.anon_address = h.anon_address.filter(|a| kind.may_carry(a));
        h
    }

    /// Canonical encoding (see the module documentation).
    pub fn encode(&self) -> Vec<u8> {
        let addr = self
            .anon_address
            .as_ref()
            .map_or(&[][..], |a| a.0.as_bytes());
        let mut out = Vec::with_capacity(HELLO_FIXED_LEN + addr.len());
        out.extend_from_slice(&self.network_id);
        out.extend_from_slice(&self.protocol_version.to_le_bytes());
        out.extend_from_slice(&self.best_height.to_le_bytes());
        out.extend_from_slice(&self.services.0.to_le_bytes());
        // `AnonAddress` guarantees `addr.len() <= 255`.
        out.push(u8::try_from(addr.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(addr);
        out
    }

    /// Decodes a canonical encoding; any other input is an error.
    pub fn decode(b: &[u8]) -> Result<Self, HelloDecodeError> {
        if b.len() < HELLO_FIXED_LEN {
            return Err(HelloDecodeError::TooShort(b.len()));
        }
        let (network_id, rest) = b.split_at(NETWORK_ID_LEN);
        let (version, rest) = rest.split_at(4);
        let (height, rest) = rest.split_at(8);
        let (services, rest) = rest.split_at(8);
        let (addr_len, addr) = rest.split_at(1);
        let addr_len = usize::from(addr_len[0]);
        let expected = HELLO_FIXED_LEN + addr_len;
        if b.len() != expected {
            return Err(HelloDecodeError::LengthMismatch {
                expected,
                got: b.len(),
            });
        }
        let anon_address = if addr_len == 0 {
            None
        } else {
            AnonAddress::validate(addr)?;
            // `validate` guarantees ASCII.
            let s = std::str::from_utf8(addr)
                .map_err(|_| HelloDecodeError::InvalidAddress("not ASCII"))?;
            Some(AnonAddress(s.to_owned()))
        };
        Ok(Self {
            network_id: array(network_id),
            protocol_version: u32::from_le_bytes(array(version)),
            best_height: u64::from_le_bytes(array(height)),
            services: Services(u64::from_le_bytes(array(services))),
            anon_address,
        })
    }
}

/// Copies a slice whose length was established by `split_at`.
fn array<const N: usize>(s: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(s);
    a
}

/// Options for [`handshake`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeOptions {
    /// Oldest acceptable peer protocol version.
    pub min_protocol_version: u32,
    /// Timeout for the whole exchange (send own `Hello`, receive peer's).
    pub timeout: Duration,
}

impl Default for HandshakeOptions {
    fn default() -> Self {
        Self {
            min_protocol_version: MIN_PROTOCOL_VERSION,
            timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

/// Result of a successful handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandshakeOutcome {
    /// The peer's `Hello`.
    pub peer: Hello,
    /// Protocol version to speak: `min(ours, peer's)`.
    pub negotiated_version: u32,
}

/// Handshake failures. Every failure means the connection must be dropped.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    /// Framing or I/O error while exchanging `Hello`.
    #[error("framing error: {0}")]
    Frame(#[from] FrameError),
    /// The peer's `Hello` is malformed.
    #[error("malformed hello: {0}")]
    Decode(#[from] HelloDecodeError),
    /// The peer is on a different network.
    #[error("peer is on a different network")]
    WrongNetwork {
        /// The network id the peer sent.
        peer: [u8; NETWORK_ID_LEN],
    },
    /// The peer's protocol version is too old.
    #[error("peer protocol version {peer} is older than the minimum {min}")]
    IncompatibleVersion {
        /// Version the peer sent.
        peer: u32,
        /// Our minimum.
        min: u32,
    },
    /// The exchange did not complete in time.
    #[error("hello exchange timed out")]
    Timeout,
}

/// Exchanges `Hello` messages over a freshly established connection of kind
/// `kind` (see [`ConnKind::of_remote`]).
///
/// Sends `local` first — with its `anon_address` removed unless the
/// connection runs over the same anonymity network ([`Hello::for_connection`])
/// — then reads exactly one `Hello` frame (bounded by [`HELLO_MAX_LEN`]).
/// Likewise, a peer address that does not match `kind` is dropped from the
/// returned peer `Hello` (the peer leaked it; we neither use nor relay it).
/// Rejects a peer with a different network id or a protocol version below
/// `options.min_protocol_version`. On any error the stream is poisoned and
/// must be dropped.
pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    framed: &mut Framed<S>,
    local: &Hello,
    kind: ConnKind,
    options: &HandshakeOptions,
) -> Result<HandshakeOutcome, HandshakeError> {
    let sent = local.for_connection(kind);
    let exchange = async {
        framed.write_frame(&sent.encode()).await?;
        let max = u32::try_from(HELLO_MAX_LEN).unwrap_or(u32::MAX);
        let frame = framed.read_frame_max(max).await?;
        Ok::<_, HandshakeError>(Hello::decode(&frame)?)
    };
    let result = match tokio::time::timeout(options.timeout, exchange).await {
        Err(_) => Err(HandshakeError::Timeout),
        Ok(Err(e)) => Err(e),
        Ok(Ok(peer)) => check_peer(&sent, peer.for_connection(kind), options),
    };
    if result.is_err() {
        framed.poison();
    }
    result
}

fn check_peer(
    local: &Hello,
    peer: Hello,
    options: &HandshakeOptions,
) -> Result<HandshakeOutcome, HandshakeError> {
    if peer.network_id != local.network_id {
        return Err(HandshakeError::WrongNetwork {
            peer: peer.network_id,
        });
    }
    if peer.protocol_version < options.min_protocol_version {
        return Err(HandshakeError::IncompatibleVersion {
            peer: peer.protocol_version,
            min: options.min_protocol_version,
        });
    }
    let negotiated_version = local.protocol_version.min(peer.protocol_version);
    Ok(HandshakeOutcome {
        peer,
        negotiated_version,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    const ONION: &str = "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion";
    /// A former I2P destination: invalid since D139.
    const I2P: &str = "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p";

    fn sample(addr: Option<&str>) -> Hello {
        Hello {
            network_id: [7u8; 32],
            protocol_version: 1,
            best_height: 0x0102_0304_0506_0708,
            services: Services::FULL | Services::ONION,
            anon_address: addr.map(|a| AnonAddress::new(a).unwrap()),
        }
    }

    /// `KDF("network", name, genesis_id, 32)`: two inputs, not their concatenation (01 §1.3;
    /// the bytes are checked independently by the M9 vectors and the Python reference).
    #[test]
    fn network_id_covers_name_and_genesis() {
        let g = [5u8; 48];
        let two =
            kd_crypto::kdf::kdf("network", &[b"testnet".as_slice(), g.as_slice()], 32).unwrap();
        let one = kd_crypto::kdf::kdf("network", &[&[b"testnet".as_slice(), &g].concat()], 32);
        assert_eq!(network_id("testnet", &g).to_vec(), two);
        assert_ne!(Some(two), one.ok());
        assert_ne!(network_id("testnet", &g), network_id("devnet", &g));
        assert_ne!(network_id("devnet", &g), network_id("devnet", &[6; 48]));
    }

    #[test]
    fn encoding_layout_is_fixed() {
        let enc = sample(None).encode();
        let mut expected = vec![7u8; 32];
        expected.extend_from_slice(&[1, 0, 0, 0]);
        expected.extend_from_slice(&[8, 7, 6, 5, 4, 3, 2, 1]);
        expected.extend_from_slice(&[0x11, 0, 0, 0, 0, 0, 0, 0]);
        expected.push(0);
        assert_eq!(enc, expected);
        assert_eq!(enc.len(), HELLO_FIXED_LEN);
    }

    #[test]
    fn round_trip() {
        for h in [
            sample(None),
            sample(Some(ONION)),
            sample(Some(&format!("{ONION}:18080"))),
        ] {
            assert_eq!(Hello::decode(&h.encode()).unwrap(), h);
        }
    }

    #[test]
    fn rejects_non_canonical_and_malformed() {
        let good = sample(Some(ONION)).encode();
        // Every strict prefix and every extension is rejected.
        for n in 0..good.len() {
            assert!(Hello::decode(&good[..n]).is_err(), "prefix {n}");
        }
        let mut long = good.clone();
        long.push(b'x');
        assert!(Hello::decode(&long).is_err());
        // Trailing bytes after an empty address.
        let mut trailing = sample(None).encode();
        trailing.push(0);
        assert!(matches!(
            Hello::decode(&trailing),
            Err(HelloDecodeError::LengthMismatch { .. })
        ));
    }

    #[test]
    fn address_rules() {
        let bad = [
            "",
            ".onion",
            "UPPER.onion",
            "example.com",
            "a b.onion",
            "x.onion:",
            "x.onion:0",
            "x.onion:080",
            "x.onion:65536",
            "x.onion:123456",
            "x.onion:1:2",
            "x.onion:-1",
            "x.onion\0",
            // I2P was removed by D139: `.i2p` hosts are invalid.
            "x.i2p",
            "x.i2p:1",
            I2P,
            "x.onion.i2p",
        ];
        for b in bad {
            assert!(AnonAddress::new(b).is_err(), "{b:?} accepted");
        }
        let too_long = format!("{}.onion", "a".repeat(250));
        assert!(AnonAddress::new(&too_long).is_err());
        let max = format!("{}.onion", "a".repeat(249));
        assert_eq!(max.len(), MAX_ANON_ADDRESS_LEN);
        assert!(AnonAddress::new(&max).is_ok());
        assert!(AnonAddress::new("x.onion:65535").is_ok());
        assert!(AnonAddress::new("x.i2p.onion:1").is_ok());
    }

    #[test]
    fn invalid_address_bytes_on_the_wire_are_rejected() {
        let mut enc = sample(Some(ONION)).encode();
        let last = enc.len() - 1;
        enc[last] = 0xFF; // non-ASCII
        assert!(matches!(
            Hello::decode(&enc),
            Err(HelloDecodeError::InvalidAddress(_))
        ));
        // A `Hello` carrying a former I2P address is an invalid encoding (D139).
        let mut enc = sample(None).encode();
        let last = enc.len() - 1;
        enc[last] = u8::try_from(I2P.len()).unwrap();
        enc.extend_from_slice(I2P.as_bytes());
        assert!(matches!(
            Hello::decode(&enc),
            Err(HelloDecodeError::InvalidAddress(_))
        ));
    }

    #[test]
    fn garbage_never_panics() {
        // Deterministic pseudo-random inputs of every length up to the max.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        for len in 0..=HELLO_MAX_LEN + 8 {
            for _ in 0..8 {
                let buf: Vec<u8> = (0..len)
                    .map(|_| {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        state.to_le_bytes()[0]
                    })
                    .collect();
                let _ = Hello::decode(&buf);
            }
        }
    }

    #[test]
    fn anon_address_only_over_the_same_network() {
        let onion = sample(Some(ONION));
        let onion_port = sample(Some(&format!("{ONION}:18080")));

        // Clearnet never carries any address; the encoding has address_len 0.
        for h in [&onion, &onion_port] {
            let stripped = h.for_connection(ConnKind::Clearnet);
            assert_eq!(stripped.anon_address, None);
            let enc = stripped.encode();
            assert_eq!(enc.len(), HELLO_FIXED_LEN);
            assert_eq!(enc[HELLO_FIXED_LEN - 1], 0);
            assert!(!enc.windows(6).any(|w| w == b".onion"));
        }
        // Tor carries it.
        assert_eq!(onion.for_connection(ConnKind::Tor), onion);
        assert_eq!(onion_port.for_connection(ConnKind::Tor), onion_port);
        // Everything else is unchanged.
        let mut expected = onion.clone();
        expected.anon_address = None;
        assert_eq!(onion.for_connection(ConnKind::Clearnet), expected);
    }

    #[test]
    fn conn_kind_of_remote() {
        let addr = "127.0.0.1:1".parse().unwrap();
        assert_eq!(
            ConnKind::of_remote(&Remote::Direct(addr)),
            ConnKind::Clearnet
        );
        let socks = Remote::Socks5 {
            proxy: addr,
            host: ONION.to_owned(),
            port: 1,
        };
        assert_eq!(ConnKind::of_remote(&socks), ConnKind::Tor);
        for circuit in [None, Some(crate::CircuitId(7))] {
            assert_eq!(
                ConnKind::of_remote(&Remote::Onion { circuit }),
                ConnKind::Tor
            );
        }
    }

    #[test]
    fn host_and_port() {
        let a = AnonAddress::new(&format!("{ONION}:18480")).unwrap();
        assert_eq!(a.host(), ONION);
        assert_eq!(a.port(), Some(18480));
        assert_eq!(AnonAddress::new(ONION).unwrap().port(), None);
    }

    #[test]
    fn unknown_service_bits_are_preserved() {
        let mut h = sample(None);
        h.services = Services(1 << 63 | Services::FULL.0);
        let d = Hello::decode(&h.encode()).unwrap();
        assert_eq!(d.services.unknown_bits(), 1 << 63);
        assert!(d.services.contains(Services::FULL));
    }

    #[test]
    fn service_bits_follow_the_spec() {
        // 06 §6.7: FULL 0, ARCHIVE 1, HISTORY 2 (formerly PRUNED), ONION 4, SNAPSHOT 6,
        // PUBLIC_RPC 8 (D136); bit 3 (formerly REGISTRY, D132), bit 5 (formerly I2P, D139) and
        // the other bits reserved (bit 7 is the aggregator overlay's).
        let bits = [
            (Services::FULL, 0),
            (Services::ARCHIVE, 1),
            (Services::HISTORY, 2),
            (Services::ONION, 4),
            (Services::SNAPSHOT, 6),
            (Services::PUBLIC_RPC, 8),
        ];
        let mut all = Services::empty();
        for (s, bit) in bits {
            assert_eq!(s.bits(), 1 << bit);
            all = all | s;
        }
        assert_eq!(all, Services::KNOWN);
        assert_eq!(Services(1 << 7).unknown_bits(), 1 << 7);
        assert_eq!(Services(1 << 3).unknown_bits(), 1 << 3);
        assert_eq!(Services(1 << 5).unknown_bits(), 1 << 5);
        assert_eq!(Services::KNOWN.unknown_bits(), 0);
        // The reference node's default role, in the wire encoding (services is u64 LE at
        // offset 44).
        let mut h = sample(None);
        h.services = Services::FULL | Services::HISTORY | Services::SNAPSHOT;
        let enc = h.encode();
        assert_eq!(&enc[44..52], &0b100_0101u64.to_le_bytes());
        let d = Hello::decode(&enc).unwrap();
        assert!(d.services.contains(Services::SNAPSHOT | Services::HISTORY));
        assert_eq!(format!("{:?}", d.services), "{FULL, HISTORY, SNAPSHOT}");
    }

    #[test]
    fn version_and_network_checks() {
        let local = sample(None);
        let opts = HandshakeOptions::default();
        let mut peer = sample(None);
        peer.protocol_version = 5;
        assert_eq!(
            check_peer(&local, peer.clone(), &opts)
                .unwrap()
                .negotiated_version,
            1
        );
        peer.protocol_version = 0;
        assert!(matches!(
            check_peer(&local, peer.clone(), &opts),
            Err(HandshakeError::IncompatibleVersion { peer: 0, min: 1 })
        ));
        peer.protocol_version = 1;
        peer.network_id[31] ^= 1;
        assert!(matches!(
            check_peer(&local, peer, &opts),
            Err(HandshakeError::WrongNetwork { .. })
        ));
    }
}
