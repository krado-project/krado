//! Traffic accounting: bytes and messages per peer and in total (RPC `get_net_stats`).
//!
//! # What is counted
//!
//! - **Bytes** are counted at the boundary between the framing layer and the TLS stream
//!   ([`Counted`] wraps the [`kd_p2p::PeerStream`]): every frame header (4-byte length
//!   prefix) and payload, including the `Hello` handshake. TLS record overhead (5-byte
//!   header, content-type byte and 16-byte AEAD tag per record of at most 16 KiB) and the
//!   TLS handshake itself are **not** included; neither are TCP/IP headers.
//! - **Messages** are counted by type when a frame is decoded (incoming) or written
//!   (outgoing), with their size including the 4-byte frame header. The `Hello` exchange is
//!   not a [`MessageType`]; it shows up only in the byte totals.
//!
//! Everything is a relaxed atomic counter, updated per read/write call; totals keep counting
//! after a peer disconnects, per-peer entries disappear with the peer.
//!
//! The service also publishes its current peer counts here ([`PeerCounts`], RPC `get_info`),
//! so that wallets can warn when the node has no stem relay for their transactions.

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Instant;

use kd_p2p::{ConnKind, Direction, MessageType, Remote};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Size of the frame header (length prefix) added to every message.
pub const FRAME_HEADER: u64 = 4;

const N_TYPES: usize = MessageType::ALL.len();

fn type_index(t: MessageType) -> Option<usize> {
    MessageType::ALL.iter().position(|x| *x == t)
}

fn add(c: &AtomicU64, n: u64) {
    c.fetch_add(n, Ordering::Relaxed);
}

fn get(c: &AtomicU64) -> u64 {
    c.load(Ordering::Relaxed)
}

/// Per-type message counters: `[in_count, in_bytes, out_count, out_bytes]`.
#[derive(Debug)]
struct Counters {
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    msgs: [[AtomicU64; 4]; N_TYPES],
}

impl Default for Counters {
    fn default() -> Self {
        Self {
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            msgs: core::array::from_fn(|_| Default::default()),
        }
    }
}

impl Counters {
    fn msg(&self, t: MessageType, outgoing: bool, bytes: u64) {
        if let Some(c) = type_index(t).and_then(|i| self.msgs.get(i)) {
            let k = if outgoing { 2 } else { 0 };
            add(&c[k], 1);
            add(&c[k + 1], bytes);
        }
    }

    fn messages(&self) -> Vec<MessageStats> {
        MessageType::ALL
            .iter()
            .zip(self.msgs.iter())
            .map(|(t, c)| MessageStats {
                ty: *t,
                in_count: get(&c[0]),
                in_bytes: get(&c[1]),
                out_count: get(&c[2]),
                out_bytes: get(&c[3]),
            })
            .collect()
    }
}

/// Connected peers that completed the handshake, by role (RPC `get_info`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerCounts {
    /// Inbound connections.
    pub inbound: u64,
    /// Outbound connections.
    pub outbound: u64,
    /// Peers the node may send its own transactions to on the Dandelion++ stem (06 §6.3):
    /// the outbound ones, only those over Tor with `tx_proxy_only`. While it is 0 the
    /// node holds its own transactions: they are not broadcast at all.
    pub own_tx_relays: u64,
}

/// Counters of the whole networking service.
#[derive(Debug)]
pub struct NetStats {
    started: Instant,
    connections: AtomicU64,
    totals: Counters,
    peers: Mutex<BTreeMap<u64, Arc<PeerTraffic>>>,
    /// [`PeerCounts`] as last published by the manager: inbound, outbound, own-tx relays.
    counts: [AtomicU64; 3],
}

impl Default for NetStats {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            connections: AtomicU64::new(0),
            totals: Counters::default(),
            peers: Mutex::new(BTreeMap::new()),
            counts: Default::default(),
        }
    }
}

impl NetStats {
    /// Registers a new connection; its counters also feed the totals.
    pub(crate) fn register(
        self: &Arc<Self>,
        id: u64,
        remote: &Remote,
        direction: Direction,
        kind: ConnKind,
    ) -> Arc<PeerTraffic> {
        add(&self.connections, 1);
        let t = Arc::new(PeerTraffic {
            id,
            remote: remote_string(remote),
            direction,
            kind,
            since: Instant::now(),
            counters: Counters::default(),
            total: Arc::clone(self),
            rtt_us: AtomicU64::new(0),
        });
        if let Ok(mut p) = self.peers.lock() {
            p.insert(id, Arc::clone(&t));
        }
        t
    }

    /// Last measured `Ping` round-trip time of a connected peer.
    pub(crate) fn rtt(&self, id: u64) -> Option<std::time::Duration> {
        let p = self.peers.lock().ok()?;
        let us = get(&p.get(&id)?.rtt_us);
        (us > 0).then(|| std::time::Duration::from_micros(us))
    }

    /// Forgets a disconnected peer (its traffic stays in the totals).
    pub(crate) fn unregister(&self, id: u64) {
        if let Ok(mut p) = self.peers.lock() {
            p.remove(&id);
        }
    }

    /// Publishes the current peer counts (called by the manager after every event).
    pub(crate) fn set_peer_counts(&self, c: PeerCounts) {
        for (slot, v) in self
            .counts
            .iter()
            .zip([c.inbound, c.outbound, c.own_tx_relays])
        {
            slot.store(v, Ordering::Relaxed);
        }
    }

    /// The peer counts as last published.
    pub fn peer_counts(&self) -> PeerCounts {
        let [inbound, outbound, own_tx_relays] = &self.counts;
        PeerCounts {
            inbound: get(inbound),
            outbound: get(outbound),
            own_tx_relays: get(own_tx_relays),
        }
    }

    /// A consistent-enough copy of every counter (each counter is read atomically).
    pub fn snapshot(&self) -> NetStatsSnapshot {
        let peers: Vec<Arc<PeerTraffic>> = self
            .peers
            .lock()
            .map(|p| p.values().cloned().collect())
            .unwrap_or_default();
        NetStatsSnapshot {
            uptime_secs: self.started.elapsed().as_secs(),
            connections_total: get(&self.connections),
            bytes_in: get(&self.totals.bytes_in),
            bytes_out: get(&self.totals.bytes_out),
            messages: self.totals.messages(),
            peers: peers.iter().map(|p| p.snapshot()).collect(),
        }
    }
}

fn remote_string(r: &Remote) -> String {
    match r {
        Remote::Direct(sa) => sa.to_string(),
        Remote::Onion { circuit: Some(c) } => format!("onion service, {c}"),
        Remote::Onion { circuit: None } => "onion service".to_owned(),
        other => format!("{other:?}"),
    }
}

/// Counters of one connection.
#[derive(Debug)]
pub(crate) struct PeerTraffic {
    id: u64,
    remote: String,
    direction: Direction,
    kind: ConnKind,
    since: Instant,
    counters: Counters,
    total: Arc<NetStats>,
    /// Last `Ping` round-trip time in microseconds (0: not measured yet).
    rtt_us: AtomicU64,
}

impl PeerTraffic {
    fn read(&self, n: u64) {
        add(&self.counters.bytes_in, n);
        add(&self.total.totals.bytes_in, n);
    }

    fn wrote(&self, n: u64) {
        add(&self.counters.bytes_out, n);
        add(&self.total.totals.bytes_out, n);
    }

    /// A message of `payload` bytes was received.
    pub(crate) fn msg_in(&self, t: MessageType, payload: usize) {
        let n = (payload as u64).saturating_add(FRAME_HEADER);
        self.counters.msg(t, false, n);
        self.total.totals.msg(t, false, n);
    }

    /// A message of `payload` bytes was sent.
    pub(crate) fn msg_out(&self, t: MessageType, payload: usize) {
        let n = (payload as u64).saturating_add(FRAME_HEADER);
        self.counters.msg(t, true, n);
        self.total.totals.msg(t, true, n);
    }

    /// Bytes received on the connection so far (liveness: a peer that is sending is alive,
    /// D181).
    pub(crate) fn bytes_in(&self) -> u64 {
        get(&self.counters.bytes_in)
    }

    /// A `Pong` arrived `rtt` after its `Ping`.
    pub(crate) fn set_rtt(&self, rtt: std::time::Duration) {
        let us = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX).max(1);
        self.rtt_us.store(us, Ordering::Relaxed);
    }

    fn snapshot(&self) -> PeerStats {
        PeerStats {
            id: self.id,
            remote: self.remote.clone(),
            direction: self.direction,
            kind: self.kind,
            uptime_secs: self.since.elapsed().as_secs(),
            bytes_in: get(&self.counters.bytes_in),
            bytes_out: get(&self.counters.bytes_out),
            messages: self.counters.messages(),
        }
    }
}

/// Message counters of one type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MessageStats {
    /// Message type.
    pub ty: MessageType,
    /// Messages received.
    pub in_count: u64,
    /// Bytes received in these messages (frame header included).
    pub in_bytes: u64,
    /// Messages sent.
    pub out_count: u64,
    /// Bytes sent in these messages (frame header included).
    pub out_bytes: u64,
}

/// Traffic of one connected peer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerStats {
    /// Local peer id.
    pub id: u64,
    /// Remote address (or proxy target).
    pub remote: String,
    /// Who opened the connection.
    pub direction: Direction,
    /// Network the connection runs over.
    pub kind: ConnKind,
    /// Seconds since the connection was established.
    pub uptime_secs: u64,
    /// Bytes received (frames, including the handshake; TLS overhead excluded).
    pub bytes_in: u64,
    /// Bytes sent (frames, including the handshake; TLS overhead excluded).
    pub bytes_out: u64,
    /// Per-type message counters.
    pub messages: Vec<MessageStats>,
}

/// Snapshot of [`NetStats`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetStatsSnapshot {
    /// Seconds since the service started.
    pub uptime_secs: u64,
    /// Connections established since start (any direction).
    pub connections_total: u64,
    /// Bytes received over all connections since start.
    pub bytes_in: u64,
    /// Bytes sent over all connections since start.
    pub bytes_out: u64,
    /// Per-type message counters over all connections since start.
    pub messages: Vec<MessageStats>,
    /// Currently connected peers.
    pub peers: Vec<PeerStats>,
}

/// Message types whose per-peer counters are not exposed: which peer sent or received stem
/// transactions and announcements tells who originated a transaction (Dandelion++, 06 §6.3).
/// Only their totals over all peers are shown.
pub const PRIVATE_PER_PEER: [MessageType; 4] = [
    MessageType::StemTx,
    MessageType::InvTx,
    MessageType::GetTx,
    MessageType::Tx,
];

fn messages_json(ms: &[MessageStats], hide: &[MessageType]) -> Value {
    let mut o = serde_json::Map::new();
    for m in ms
        .iter()
        .filter(|m| m.in_count > 0 || m.out_count > 0)
        .filter(|m| !hide.contains(&m.ty))
    {
        o.insert(
            format!("{:?}", m.ty),
            json!({
                "in_count": m.in_count,
                "in_bytes": m.in_bytes,
                "out_count": m.out_count,
                "out_bytes": m.out_bytes,
            }),
        );
    }
    Value::Object(o)
}

impl NetStatsSnapshot {
    /// The JSON form returned by the `get_net_stats` RPC (message types without traffic are
    /// omitted; per peer, the transaction-relay types [`PRIVATE_PER_PEER`] are omitted too).
    pub fn to_json(&self) -> Value {
        let peers: Vec<Value> = self
            .peers
            .iter()
            .map(|p| {
                json!({
                    "id": p.id,
                    "addr": p.remote,
                    "direction": match p.direction {
                        Direction::Inbound => "inbound",
                        Direction::Outbound => "outbound",
                    },
                    "kind": format!("{:?}", p.kind).to_lowercase(),
                    "uptime": p.uptime_secs,
                    "bytes_in": p.bytes_in,
                    "bytes_out": p.bytes_out,
                    "messages": messages_json(&p.messages, &PRIVATE_PER_PEER),
                })
            })
            .collect();
        json!({
            "uptime": self.uptime_secs,
            "connections_total": self.connections_total,
            "bytes_in": self.bytes_in,
            "bytes_out": self.bytes_out,
            "messages": messages_json(&self.messages, &[]),
            "peers": peers,
            "counted": "frame headers and payloads incl. Hello; TLS and TCP overhead excluded",
        })
    }
}

/// A stream that counts the bytes read and written through it.
#[derive(Debug)]
pub(crate) struct Counted<S> {
    inner: S,
    traffic: Arc<PeerTraffic>,
}

impl<S> Counted<S> {
    pub(crate) fn new(inner: S, traffic: Arc<PeerTraffic>) -> Self {
        Self { inner, traffic }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let r = Pin::new(&mut this.inner).poll_read(cx, buf);
        let n = buf.filled().len().saturating_sub(before);
        if n > 0 {
            this.traffic.read(n as u64);
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let r = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            this.traffic.wrote(*n as u64);
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kd_p2p::framing::{Framed, FramingConfig};
    use tokio::io::duplex;

    #[tokio::test]
    async fn counts_frames_and_messages() {
        let stats = Arc::new(NetStats::default());
        let remote = Remote::Direct("127.0.0.1:1".parse().expect("addr"));
        let ta = stats.register(1, &remote, Direction::Outbound, ConnKind::Clearnet);
        let tb = stats.register(2, &remote, Direction::Inbound, ConnKind::Clearnet);
        let (a, b) = duplex(1 << 16);
        let mut fa = Framed::new(Counted::new(a, Arc::clone(&ta)), FramingConfig::default());
        let mut fb = Framed::new(Counted::new(b, Arc::clone(&tb)), FramingConfig::default());
        let ping = kd_p2p::Message::Ping(7).encode();
        fa.write_frame(&ping).await.expect("write");
        ta.msg_out(MessageType::Ping, ping.len());
        let got = fb.read_frame().await.expect("read");
        tb.msg_in(MessageType::Ping, got.len());
        let framed = ping.len() as u64 + FRAME_HEADER;
        let s = stats.snapshot();
        assert_eq!(s.connections_total, 2);
        assert_eq!(s.bytes_out, framed);
        assert_eq!(s.bytes_in, framed);
        let p = s
            .messages
            .iter()
            .find(|m| m.ty == MessageType::Ping)
            .expect("ping");
        assert_eq!((p.in_count, p.in_bytes), (1, framed));
        assert_eq!((p.out_count, p.out_bytes), (1, framed));
        assert_eq!(s.peers.len(), 2);
        assert_eq!(s.peers[0].bytes_out, framed);
        assert_eq!(s.peers[0].bytes_in, 0);
        assert_eq!(s.peers[1].bytes_in, framed);
        let j = s.to_json();
        assert_eq!(j["peers"][0]["direction"], "outbound");
        assert_eq!(j["peers"][0]["addr"], "127.0.0.1:1");
        assert_eq!(j["messages"]["Ping"]["out_count"], 1);
        assert!(j["messages"].get("Pong").is_none());
        // Per-peer transaction relay counters are not exposed; their totals are.
        ta.msg_out(MessageType::StemTx, 10);
        let j = stats.snapshot().to_json();
        assert_eq!(j["messages"]["StemTx"]["out_count"], 1);
        assert!(j["peers"][0]["messages"].get("StemTx").is_none());
        assert_eq!(j["peers"][0]["messages"]["Ping"]["out_count"], 1);
        // Disconnected peers leave the list but stay in the totals.
        stats.unregister(1);
        let s = stats.snapshot();
        assert_eq!(s.peers.len(), 1);
        assert_eq!(s.bytes_out, framed);
    }
}
