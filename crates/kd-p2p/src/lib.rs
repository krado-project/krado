//! `kd-p2p` — peer-to-peer networking (spec 06).
//!
//! Layers, bottom up:
//!
//! - [`transport`]: TCP + TLS 1.3 with the hybrid post-quantum key exchange
//!   `X25519MLKEM768` only, anonymous peers with ephemeral self-signed
//!   certificates, ALPN `krado/1`, Tor via SOCKS5 (06 §6.1).
//! - [`framing`]: length-delimited frames with hard size bounds and
//!   timeouts.
//! - [`handshake`]: the `Hello` exchange (network id, protocol version,
//!   height, services, own onion address).
//! - [`message`]: the codec of every other message of 06 §6.2 (`type ‖
//!   body`, canonical, bounded) and its per-type frame-size policy.
//! - [`onion`]: the Tor circuit id of connections to our onion service (Tor's
//!   PROXY protocol header, D137).
//! - [`snapshot`]: the bodies of the chain-proof, snapshot and state-field
//!   messages, the snapshot checks that need
//!   only `kd-crypto` hashes, and the snapshot budgets of 06 §6.8.
//!
//! - [`dandelion`]: the Dandelion++ routing state machine (06 §6.3, D41).
//!
//! The crate is the protocol layer only: it holds no peer table and runs no
//! event loop. Peer management, the address book, ban scores, block and
//! transaction relay and sync live in the node's networking service
//! (`kd-node`, module `net`); the aggregator overlay (`kd-agg-net`) and
//! P2Pool (`kd-p2pool`) reuse the transport, the framing and the message
//! codec for their own networks.

pub mod dandelion;
pub mod framing;
pub mod handshake;
pub mod message;
pub mod onion;
pub mod snapshot;
pub mod transport;

pub use framing::{
    FrameAction, FrameBudget, FrameError, FramePermit, FrameReader, FrameWriter, Framed,
    FramingConfig, MAX_FRAME_LEN, Received,
};
pub use handshake::{
    AnonAddress, ConnKind, HandshakeError, HandshakeOptions, HandshakeOutcome, Hello, Services,
    handshake, network_id,
};
pub use message::{Message, MessageSizePolicy, MessageType};
pub use onion::CircuitId;
pub use transport::{
    Direction, Listener, PeerStream, Remote, Transport, TransportConfig, TransportError,
};
