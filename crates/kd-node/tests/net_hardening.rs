//! Regression tests of the P2P fixes after the 2026-11-15 node audit
//! (`docs/reviews/node-audit-2026-11-15/p2p.md`, `dynamic.md`; spec 06 §6.8, D177, D178, D181):
//! network zones, seeds, sanctions, eviction, persistence, Tor circuits, request bounds,
//! memory, privacy, and the ban paths of the manager (F2). In-process nodes over localhost TLS
//! with the mocks of `common` (mock hashing, proofs and PoW).

mod common;
use common::*;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_core::ids;
use kd_node::net::{NetConfig, NetHandle, NetService, RpcView, Zone, ban};
use kd_p2p::message::{Message, MessageSizePolicy, PeerAddr};
use kd_p2p::{
    ConnKind, Framed, FramingConfig, HandshakeOptions, Hello, MessageType, Services, Transport,
};
use kd_storage::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

const NETWORK_ID: [u8; 32] = [7; 32];
const WAIT: Duration = Duration::from_secs(40);

type Raw = Framed<kd_p2p::PeerStream>;

struct TestNode {
    node: Arc<Mutex<Node>>,
    net: NetService,
    handle: NetHandle,
    addr: SocketAddr,
}

fn config(peers: Vec<SocketAddr>) -> NetConfig {
    let mut cfg = NetConfig::new(NETWORK_ID);
    cfg.snapshot_sync = false;
    cfg.listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.peers = peers;
    cfg.tick = Duration::from_millis(50);
    cfg.request_timeout = Duration::from_secs(3);
    cfg.reconnect_base = Duration::from_millis(100);
    cfg.dandelion.embargo_min_secs = 1;
    cfg.dandelion.embargo_jitter_secs = 1;
    cfg.allow_private_addrs = true;
    cfg.fluff_delay = Duration::ZERO;
    cfg.inbound_tx_delay = Duration::ZERO;
    cfg
}

async fn start_with(cfg: NetConfig) -> TestNode {
    start_on(node_with(Store::in_memory().expect("store")), cfg).await
}

async fn start_on(node: Node, cfg: NetConfig) -> TestNode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let node = Arc::new(Mutex::new(node));
    let net = NetService::start(cfg, Arc::clone(&node))
        .await
        .expect("start network");
    let handle = net.handle();
    let addr = handle.local_addr().expect("listening");
    TestNode {
        node,
        net,
        handle,
        addr,
    }
}

impl TestNode {
    fn tip(&self) -> [u8; 32] {
        self.node.lock().expect("lock").state().tip().id
    }

    fn mine(&self, miner: u8) {
        {
            let mut n = self.node.lock().expect("lock");
            let t = n.state().tip().timestamp + 120;
            let (h, b, w) = n
                .block_template([miner; 32], t, vec![miner])
                .expect("template");
            let h = solve_with(n.next_seed_id(), n.next_target(), h);
            n.submit_block(h, b, w).expect("submit");
        }
        self.handle.tip_changed();
    }

    /// A transaction valid on top of the current tip, spending nullifiers `nfs`.
    fn tx(&self, nfs: [u8; 2]) -> (kd_core::types::Tx, kd_core::types::Witness) {
        let n = self.node.lock().expect("lock");
        let h = n.state().tip().height;
        make_tx(h + 1, u8::try_from(h % 256).expect("u8"), nfs, |t| {
            n.state().tx_statement(h + 1, t).expect("statement").0
        })
    }

    async fn ready_peers(&self) -> usize {
        self.handle.peers().await.iter().filter(|p| p.ready).count()
    }
}

async fn wait_until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn wait_async<F, Fut>(what: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + WAIT;
    while !cond().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn hello(version: u32, services: Services, anon: Option<kd_p2p::AnonAddress>) -> Hello {
    Hello {
        network_id: NETWORK_ID,
        protocol_version: version,
        best_height: 0,
        services,
        anon_address: anon,
    }
}

fn opts() -> HandshakeOptions {
    HandshakeOptions {
        timeout: Duration::from_secs(3),
        ..HandshakeOptions::default()
    }
}

async fn handshake(stream: kd_p2p::PeerStream, h: &Hello, kind: ConnKind) -> Option<(Raw, Hello)> {
    let mut f = Framed::new(stream, FramingConfig::default());
    let out = kd_p2p::handshake(&mut f, h, kind, &opts()).await.ok()?;
    Some((f, out.peer))
}

/// A raw clearnet peer of `addr` (protocol version 2).
async fn raw_peer(addr: SocketAddr) -> Option<Raw> {
    let stream = Transport::new().expect("t").connect(addr).await.ok()?;
    handshake(stream, &hello(2, Services::FULL, None), ConnKind::Clearnet)
        .await
        .map(|x| x.0)
}

async fn raw_listener() -> (kd_p2p::Listener, SocketAddr) {
    let l = Transport::new()
        .expect("t")
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind");
    let a = l.local_addr();
    (l, a)
}

async fn raw_accept(l: &mut kd_p2p::Listener, h: &Hello) -> Option<Raw> {
    let stream = tokio::time::timeout(WAIT, l.accept()).await.ok()?.ok()?;
    handshake(stream, h, ConnKind::Clearnet).await.map(|x| x.0)
}

async fn send(f: &mut Raw, m: Message) {
    f.write_frame(&m.encode()).await.expect("send");
}

async fn read_until(f: &mut Raw, mut want: impl FnMut(&Message) -> bool) -> Option<Message> {
    loop {
        let frame = tokio::time::timeout(WAIT, f.read_frame_with(&MessageSizePolicy))
            .await
            .ok()?
            .ok()?;
        let m = Message::decode(&frame).ok()?;
        if want(&m) {
            return Some(m);
        }
    }
}

/// True once the connection is closed by the other side.
async fn closed(f: &mut Raw) -> bool {
    tokio::time::timeout(WAIT, async {
        loop {
            if f.read_frame().await.is_err() {
                return true;
            }
        }
    })
    .await
    .unwrap_or(false)
}

/// Every message received within `dur`.
async fn collect(f: &mut Raw, dur: Duration) -> Vec<Message> {
    let mut out = Vec::new();
    let deadline = tokio::time::Instant::now() + dur;
    while let Ok(Ok(frame)) =
        tokio::time::timeout_at(deadline, f.read_frame_with(&MessageSizePolicy)).await
    {
        match Message::decode(&frame) {
            Ok(m) => out.push(m),
            Err(_) => break,
        }
    }
    out
}

fn peer_addr_of(sa: SocketAddr) -> PeerAddr {
    match sa.ip() {
        IpAddr::V4(ip) => PeerAddr::Ipv4 {
            ip,
            port: sa.port(),
        },
        IpAddr::V6(ip) => PeerAddr::Ipv6 {
            ip,
            port: sa.port(),
        },
    }
}

fn ip_addr(a: [u8; 4], port: u16) -> PeerAddr {
    PeerAddr::Ipv4 { ip: a.into(), port }
}

async fn banned(n: &TestNode, ip: IpAddr) -> bool {
    tokio::time::timeout(WAIT, async {
        while !n.handle.is_banned(ip).await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .is_ok()
}

// ----- a SOCKS5 proxy whose connections leave from a chosen loopback address ---------------

/// Credentials offered to a [`socks_proxy`], in connection order.
type Creds = Arc<Mutex<Vec<(String, String)>>>;

/// A SOCKS5 proxy (`CONNECT` to an IPv4 address or a domain name) whose upstream connections
/// leave from `from` (another loopback address stands for another host). It accepts the
/// username/password method when offered and records the credentials.
async fn socks_proxy(from: IpAddr) -> (SocketAddr, Creds) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let creds: Creds = Arc::default();
    let log = Arc::clone(&creds);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                s.read_exact(&mut head).await.ok()?;
                let mut methods = vec![0u8; usize::from(head[1])];
                s.read_exact(&mut methods).await.ok()?;
                if methods.contains(&2) {
                    s.write_all(&[5, 2]).await.ok()?;
                    let mut v = [0u8; 2];
                    s.read_exact(&mut v).await.ok()?;
                    let mut user = vec![0u8; usize::from(v[1])];
                    s.read_exact(&mut user).await.ok()?;
                    let mut pl = [0u8; 1];
                    s.read_exact(&mut pl).await.ok()?;
                    let mut pass = vec![0u8; usize::from(pl[0])];
                    s.read_exact(&mut pass).await.ok()?;
                    log.lock().expect("log").push((
                        String::from_utf8_lossy(&user).into_owned(),
                        String::from_utf8_lossy(&pass).into_owned(),
                    ));
                    s.write_all(&[1, 0]).await.ok()?;
                } else {
                    s.write_all(&[5, 0]).await.ok()?;
                }
                let mut req = [0u8; 4];
                s.read_exact(&mut req).await.ok()?;
                let host = match req[3] {
                    1 => {
                        let mut ip = [0u8; 4];
                        s.read_exact(&mut ip).await.ok()?;
                        IpAddr::from(ip).to_string()
                    }
                    3 => {
                        let mut len = [0u8; 1];
                        s.read_exact(&mut len).await.ok()?;
                        let mut host = vec![0u8; usize::from(len[0])];
                        s.read_exact(&mut host).await.ok()?;
                        String::from_utf8(host).ok()?
                    }
                    _ => return None,
                };
                let mut port = [0u8; 2];
                s.read_exact(&mut port).await.ok()?;
                let target: SocketAddr = format!("{host}:{}", u16::from_be_bytes(port))
                    .parse()
                    .ok()?;
                let sock = TcpSocket::new_v4().ok()?;
                sock.bind(SocketAddr::new(from, 0)).ok()?;
                let mut up = sock.connect(target).await.ok()?;
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                tokio::io::copy_bidirectional(&mut s, &mut up).await.ok()?;
                Some(())
            });
        }
    });
    (addr, creds)
}

/// A raw clearnet peer of `addr` connecting from loopback address `from`.
async fn raw_peer_from(addr: SocketAddr, from: [u8; 4]) -> Option<Raw> {
    let (proxy, _) = socks_proxy(IpAddr::from(from)).await;
    let stream = Transport::new()
        .expect("t")
        .connect_via_socks5(proxy, (&addr.ip().to_string(), addr.port()))
        .await
        .ok()?;
    handshake(stream, &hello(2, Services::FULL, None), ConnKind::Clearnet)
        .await
        .map(|x| x.0)
}

// ----- a fake Tor with onion services ------------------------------------------------------

type OnionServices = Arc<Mutex<HashMap<String, SocketAddr>>>;

/// A SOCKS5 proxy standing in for Tor with onion services (see `tests/net.rs`): a connection
/// to a host of `services` reaches the service's listener preceded by Tor's PROXY header, each
/// connection on a new circuit; every requested host is logged.
async fn fake_tor() -> (SocketAddr, OnionServices, Arc<Mutex<Vec<String>>>) {
    fake_tor_with_exit(None).await
}

/// [`fake_tor`] that also connects to IPv4 addresses, leaving from the exit address `exit`.
async fn fake_tor_with_exit(
    exit: Option<IpAddr>,
) -> (SocketAddr, OnionServices, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = l.local_addr().expect("addr");
    let services: OnionServices = Arc::default();
    let log: Arc<Mutex<Vec<String>>> = Arc::default();
    let circuits = Arc::new(AtomicUsize::new(1));
    let (svc, lg) = (Arc::clone(&services), Arc::clone(&log));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let (svc, lg, circuits) = (Arc::clone(&svc), Arc::clone(&lg), Arc::clone(&circuits));
            let exit = exit;
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                s.read_exact(&mut head).await.ok()?;
                let mut methods = vec![0u8; usize::from(head[1])];
                s.read_exact(&mut methods).await.ok()?;
                s.write_all(&[5, 0]).await.ok()?;
                let mut req = [0u8; 4];
                s.read_exact(&mut req).await.ok()?;
                if let (Some(from), [5, 1, 0, 1]) = (exit, req) {
                    // An IPv4 target: through the exit.
                    let mut ip = [0u8; 4];
                    s.read_exact(&mut ip).await.ok()?;
                    let mut port = [0u8; 2];
                    s.read_exact(&mut port).await.ok()?;
                    let target = SocketAddr::new(IpAddr::from(ip), u16::from_be_bytes(port));
                    lg.lock().expect("log").push(target.to_string());
                    let sock = TcpSocket::new_v4().ok()?;
                    sock.bind(SocketAddr::new(from, 0)).ok()?;
                    let mut up = sock.connect(target).await.ok()?;
                    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                    tokio::io::copy_bidirectional(&mut s, &mut up).await.ok()?;
                    return Some(());
                }
                if req != [5, 1, 0, 3] {
                    s.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                    return None;
                }
                let mut len = [0u8; 1];
                s.read_exact(&mut len).await.ok()?;
                let mut host = vec![0u8; usize::from(len[0]) + 2];
                s.read_exact(&mut host).await.ok()?;
                let host = String::from_utf8(host[..host.len() - 2].to_vec()).ok()?;
                lg.lock().expect("log").push(host.clone());
                let target = svc.lock().expect("services").get(&host).copied();
                let Some(target) = target else {
                    s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                    return None;
                };
                let mut up = TcpStream::connect(target).await.ok()?;
                let c = circuits.fetch_add(1, Ordering::SeqCst);
                let header = format!(
                    "PROXY TCP6 fc00:dead:beef:4dad::{:x}:{:x} ::1 {} 28480\r\n",
                    (c >> 16) & 0xffff,
                    c & 0xffff,
                    c & 0xffff
                );
                up.write_all(header.as_bytes()).await.ok()?;
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                tokio::io::copy_bidirectional(&mut s, &mut up).await.ok()?;
                Some(())
            });
        }
    });
    (addr, services, log)
}

fn onion_name(c: char) -> String {
    format!("{}.onion", c.to_string().repeat(56))
}

fn onion_addr(c: char) -> kd_p2p::AnonAddress {
    kd_p2p::AnonAddress::new(&format!("{}:28480", onion_name(c))).expect("onion")
}

/// A raw onion service `name` behind the fake Tor (its listener expects Tor's circuit ids).
async fn raw_onion_service(name: char, services: &OnionServices) -> kd_p2p::Listener {
    let l = Transport::new()
        .expect("t")
        .bind_onion(SocketAddr::from(([127, 0, 0, 1], 0)), true)
        .await
        .expect("bind");
    services
        .lock()
        .expect("services")
        .insert(onion_name(name), l.local_addr());
    l
}

/// A raw peer reaching onion service `name` through the fake Tor.
async fn raw_onion_peer(proxy: SocketAddr, name: char, h: &Hello) -> Option<(Raw, Hello)> {
    let stream = Transport::new()
        .expect("t")
        .connect_via_socks5(proxy, (&onion_name(name), 28480))
        .await
        .ok()?;
    handshake(stream, h, ConnKind::Tor).await
}

/// The `Peers` and `PublicNodes` replies to our `GetPeers`.
async fn lists_of(f: &mut Raw) -> (Vec<PeerAddr>, Vec<(PeerAddr, [u8; 32], u8)>) {
    send(f, Message::GetPeers).await;
    let Some(Message::Peers(peers)) = read_until(f, |m| matches!(m, Message::Peers(_))).await
    else {
        panic!("no Peers reply");
    };
    let Some(Message::PublicNodes(nodes)) =
        read_until(f, |m| matches!(m, Message::PublicNodes(_))).await
    else {
        panic!("no PublicNodes reply");
    };
    (peers, nodes)
}

// ===== D177: network zones (C1, C2, L1, L2) ==================================================

/// C2 of the audit (D177): what a node learns in one zone is never served in the other. A
/// marker endpoint planted through the node's onion service (`RpcEndpoint` of an inbound onion
/// peer) and a marker IP address and endpoint taught over Tor (an onion peer's `Peers` and
/// `PublicNodes`) never come back over clearnet — neither in `Peers`/`PublicNodes` nor from a
/// clearnet RPC listener's `get_public_nodes` — and what clearnet peers teach never comes back
/// over Tor. Before the fix the node kept one address book and one endpoint table: the marker
/// read back over clearnet named the IP address of the onion service. Also L1 (`ONION` only in
/// the Tor zone) and the zone's own onion address only over Tor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zones_never_serve_what_they_learned_in_the_other_zone() {
    let (proxy, services, _log) = fake_tor().await;
    // R: an onion peer B dials; Q: a clearnet peer B dials.
    let mut r_listener = raw_onion_service('r', &services).await;
    let (mut q_listener, q_addr) = raw_listener().await;
    let mut cfg = config(vec![q_addr]);
    cfg.onion_peers = vec![onion_addr('r')];
    cfg.onion_listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.onion_circuit_ids = true;
    cfg.tor_proxy = Some(proxy);
    cfg.onion_address = Some(onion_addr('b'));
    cfg.max_outbound = 1;
    cfg.max_tor_outbound = 1;
    let b = start_with(cfg).await;
    services
        .lock()
        .expect("services")
        .insert(onion_name('b'), b.handle.onion_addr().expect("onion"));

    let fp_tor = [0x11; 32];
    let fp_clear = [0x22; 32];
    let ip_marker_tor = ip_addr([10, 66, 0, 1], 4001);
    let ep_marker_tor = PeerAddr::Anon(onion_addr('t'));
    let ip_marker_clear = ip_addr([10, 77, 0, 1], 4002);
    let ep_marker_clear = ip_addr([10, 77, 0, 2], 4003);
    let plant = PeerAddr::Anon(onion_addr('p'));

    // Over Tor, R teaches an IP address (ignored: another zone) and an onion endpoint.
    let stream = tokio::time::timeout(WAIT, r_listener.accept())
        .await
        .expect("B dials R")
        .expect("accept");
    let (mut r, b_hello_tor) = handshake(stream, &hello(2, Services::FULL, None), ConnKind::Tor)
        .await
        .expect("hello");
    assert!(
        b_hello_tor.services.contains(Services::ONION),
        "ONION over Tor"
    );
    assert_eq!(b_hello_tor.anon_address, Some(onion_addr('b')));
    read_until(&mut r, |m| matches!(m, Message::GetPeers))
        .await
        .expect("GetPeers");
    send(&mut r, Message::Peers(vec![ip_marker_tor.clone()])).await;
    send(
        &mut r,
        Message::PublicNodes(vec![
            (ep_marker_tor.clone(), fp_tor, 0),
            (ip_addr([10, 66, 0, 2], 4004), fp_tor, 0),
        ]),
    )
    .await;
    // Over clearnet, Q teaches an IP address, an IP endpoint and an onion endpoint (ignored).
    let (mut q, b_hello_clear) = {
        let stream = tokio::time::timeout(WAIT, q_listener.accept())
            .await
            .expect("B dials Q")
            .expect("accept");
        handshake(stream, &hello(2, Services::FULL, None), ConnKind::Clearnet)
            .await
            .expect("hello")
    };
    assert!(
        !b_hello_clear.services.contains(Services::ONION),
        "ONION never on clearnet (L1)"
    );
    assert_eq!(b_hello_clear.anon_address, None);
    read_until(&mut q, |m| matches!(m, Message::GetPeers))
        .await
        .expect("GetPeers");
    send(&mut q, Message::Peers(vec![ip_marker_clear.clone()])).await;
    send(
        &mut q,
        Message::PublicNodes(vec![
            (ep_marker_clear.clone(), fp_clear, 0),
            (PeerAddr::Anon(onion_addr('u')), fp_clear, 0),
        ]),
    )
    .await;
    // An inbound onion peer plants its "own" endpoint through B's onion service.
    let (mut planter, _) = raw_onion_peer(
        proxy,
        'b',
        &hello(2, Services::FULL | Services::PUBLIC_RPC, None),
    )
    .await
    .expect("over Tor");
    send(&mut planter, Message::RpcEndpoint(plant.clone(), fp_tor)).await;

    // Over Tor: the Tor zone's endpoints, no IP address and no clearnet endpoint.
    let mut seen_tor = (Vec::new(), Vec::new());
    for _ in 0..100 {
        let (mut f, _) = raw_onion_peer(proxy, 'b', &hello(2, Services::FULL, None))
            .await
            .expect("over Tor");
        seen_tor = lists_of(&mut f).await;
        let eps: Vec<&PeerAddr> = seen_tor.1.iter().map(|(a, _, _)| a).collect();
        if eps.contains(&&ep_marker_tor) && eps.contains(&&plant) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let eps_tor: Vec<&PeerAddr> = seen_tor.1.iter().map(|(a, _, _)| a).collect();
    assert!(
        eps_tor.contains(&&ep_marker_tor) && eps_tor.contains(&&plant),
        "{seen_tor:?}"
    );
    assert!(
        seen_tor.0.iter().all(|a| matches!(a, PeerAddr::Anon(_))),
        "an IP address over Tor: {seen_tor:?}"
    );
    assert!(!eps_tor.contains(&&ep_marker_clear), "{seen_tor:?}");
    // Over clearnet: the clearnet zone's address and endpoint, nothing learned over Tor.
    let mut seen_clear = (Vec::new(), Vec::new());
    for _ in 0..100 {
        let mut f = raw_peer(b.addr).await.expect("clearnet");
        seen_clear = lists_of(&mut f).await;
        if seen_clear.0.contains(&ip_marker_clear)
            && seen_clear.1.iter().any(|(a, _, _)| *a == ep_marker_clear)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(seen_clear.0.contains(&ip_marker_clear), "{seen_clear:?}");
    assert!(
        !seen_clear.0.contains(&ip_marker_tor),
        "Tor-learned IP on clearnet"
    );
    let eps_clear: Vec<&PeerAddr> = seen_clear.1.iter().map(|(a, _, _)| a).collect();
    assert!(eps_clear.contains(&&ep_marker_clear));
    for marker in [&ep_marker_tor, &plant] {
        assert!(
            !eps_clear.contains(&marker),
            "{marker:?} served on clearnet"
        );
    }
    assert!(eps_clear.iter().all(|a| !matches!(a, PeerAddr::Anon(_))));
    // RPC listeners: the clearnet one never serves the Tor zone's endpoints, the onion one
    // never the clearnet zone's.
    let clear_rpc = b
        .handle
        .public_nodes(100, RpcView::Zone(Zone::Clearnet))
        .await;
    assert!(
        clear_rpc.iter().all(|e| !e.contains(".onion")),
        "{clear_rpc:?}"
    );
    let onion_rpc = b.handle.public_nodes(100, RpcView::Zone(Zone::Tor)).await;
    assert!(!onion_rpc.is_empty() && onion_rpc.iter().all(|e| e.contains(".onion")));
    drop((r, q, planter));
    b.net.shutdown().await;
}

// ===== D178: seeds as Monero's =============================================================

/// A raw seed: answers the node's `GetPeers` with `peers` (and an empty `PublicNodes`), then
/// reports whether the node closed the connection without asking for anything else.
async fn serve_as_seed(l: &mut kd_p2p::Listener, peers: Vec<PeerAddr>) -> (bool, Vec<Message>) {
    let mut f = raw_accept(l, &hello(2, Services::FULL, None))
        .await
        .expect("the node contacts the seed");
    read_until(&mut f, |m| matches!(m, Message::GetPeers))
        .await
        .expect("the node asks the seed for addresses");
    send(&mut f, Message::Peers(peers)).await;
    send(&mut f, Message::PublicNodes(Vec::new())).await;
    let mut other = Vec::new();
    let closed = tokio::time::timeout(WAIT, async {
        loop {
            match f.read_frame_with(&MessageSizePolicy).await {
                Ok(frame) => {
                    if let Ok(m) = Message::decode(&frame) {
                        other.push(m);
                    }
                }
                Err(_) => return true,
            }
        }
    })
    .await
    .unwrap_or(false);
    (closed, other)
}

/// D178: a node without a verified address asks a seed for addresses only — `GetPeers`, the
/// replies, then it closes the connection — and connects to the peers it learned, not to the
/// seed. Before, seeds became ordinary address-book entries and long-lived peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seeds_are_only_asked_for_addresses() {
    let a = start_with(config(vec![])).await;
    a.mine(1);
    let (mut seed, seed_addr) = raw_listener().await;
    let mut cfg = config(vec![]);
    cfg.seeds = vec![peer_addr_of(seed_addr)];
    let b = start_with(cfg).await;
    let (closed, other) = serve_as_seed(&mut seed, vec![peer_addr_of(a.addr)]).await;
    assert!(closed, "the seed connection is closed");
    assert!(
        other
            .iter()
            .all(|m| matches!(m, Message::Ping(_) | Message::Pong(_))),
        "nothing but addresses asked from a seed: {other:?}"
    );
    wait_until("B syncs from A", || b.tip() == a.tip()).await;
    let peers = b.handle.peers().await;
    assert!(
        peers
            .iter()
            .all(|p| !p.remote.contains(&seed_addr.to_string())),
        "{peers:?}"
    );
    // A verified address now: the seed is not contacted again.
    let again = tokio::time::timeout(Duration::from_secs(2), seed.accept()).await;
    assert!(again.is_err(), "seed contacted again");
    for n in [a, b] {
        n.net.shutdown().await;
    }
}

/// D178: a configured peer that is unreachable does not disable the seeds (Monero's priority
/// nodes); exclusive peers do, and nothing but them is dialled. Before, any configured peer
/// turned the seeds off, so a node with a dead `--peer` never found the network.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_peer_falls_back_to_seeds_exclusive_peers_do_not() {
    // Bound but not listening: refused, and the port stays ours (T10).
    let dead = TcpSocket::new_v4().expect("socket");
    dead.bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .expect("bind");
    let dead_addr = dead.local_addr().expect("addr");
    let (mut seed, seed_addr) = raw_listener().await;
    let mut cfg = config(vec![dead_addr]);
    cfg.seeds = vec![peer_addr_of(seed_addr)];
    let b = start_with(cfg).await;
    let (closed, _) = serve_as_seed(&mut seed, vec![]).await;
    assert!(closed);
    b.net.shutdown().await;

    // Exclusive: only the exclusive peer, never the seed nor a learned address.
    let (mut x, x_addr) = raw_listener().await;
    let (mut other, other_addr) = raw_listener().await;
    let mut cfg = config(vec![]);
    cfg.exclusive_peers = vec![peer_addr_of(x_addr)];
    cfg.seeds = vec![peer_addr_of(seed_addr)];
    let c = start_with(cfg).await;
    let mut f = raw_accept(&mut x, &hello(2, Services::FULL, None))
        .await
        .expect("C dials its exclusive peer");
    read_until(&mut f, |m| matches!(m, Message::GetPeers))
        .await
        .expect("GetPeers");
    send(&mut f, Message::Peers(vec![peer_addr_of(other_addr)])).await;
    let seed_contact = tokio::time::timeout(Duration::from_secs(3), seed.accept()).await;
    assert!(seed_contact.is_err(), "an exclusive node contacted a seed");
    let learned = tokio::time::timeout(Duration::from_secs(1), other.accept()).await;
    assert!(
        learned.is_err(),
        "an exclusive node dialled a learned address"
    );
    drop(f);
    c.net.shutdown().await;
}

// ===== D181: sanctions (H3, H5), eviction (H4), persistence and anchors (H8) ==================

/// H5 (D181): an inbound address that misbehaves is discouraged, not banned for a day: it may
/// connect again while inbound slots are free (it may be a Tor exit or a NAT shared with
/// honest users), it is the first to be evicted when they are full, and while they are full it
/// is refused. Before, one malformed frame banned the address for 24 h, so an attacker could
/// ban every Tor exit on every clearnet node and cut Tor-only nodes off.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_misbehaving_inbound_address_is_discouraged_not_banned() {
    let mut cfg = config(vec![]);
    cfg.max_inbound = 6;
    let a = start_with(cfg).await;
    let exit = [127, 0, 0, 2];
    let mut bad = raw_peer_from(a.addr, exit).await.expect("connect");
    bad.write_frame(&[0x01, 0xaa]).await.expect("send");
    assert!(closed(&mut bad).await);
    assert!(
        banned(&a, IpAddr::from(exit)).await,
        "the exit is discouraged"
    );
    // Four honest peers (the longest connected are protected from eviction).
    let mut keep = Vec::new();
    for i in 10..14u8 {
        keep.push(raw_peer_from(a.addr, [127, 0, 0, i]).await.expect("honest"));
    }
    // Slots free: an honest user behind the exit still gets in.
    let mut via_exit = raw_peer_from(a.addr, exit)
        .await
        .expect("a discouraged address may connect");
    send(&mut via_exit, Message::Ping(5)).await;
    assert_eq!(
        read_until(&mut via_exit, |m| matches!(m, Message::Pong(_))).await,
        Some(Message::Pong(5))
    );
    keep.push(raw_peer_from(a.addr, [127, 0, 0, 20]).await.expect("sixth"));
    wait_async("6 inbound peers", || async { a.ready_peers().await == 6 }).await;
    // Slots full: a newcomer evicts the discouraged peer first.
    let newcomer = raw_peer_from(a.addr, [127, 0, 0, 21])
        .await
        .expect("newcomer");
    assert!(
        closed(&mut via_exit).await,
        "the discouraged peer is evicted first"
    );
    // While the slots are full, the discouraged address is refused (it never evicts).
    let refused = raw_peer_from(a.addr, exit).await;
    if let Some(mut f) = refused {
        assert!(
            closed(&mut f).await,
            "a discouraged address evicted someone"
        );
    }
    drop((keep, newcomer));
    a.net.shutdown().await;
}

/// H4 (D181): when the onion inbound slots are full, a newcomer evicts an unprotected onion
/// peer instead of being refused. Before, one Tor client that opened `max_onion_inbound`
/// connections held every onion slot for as long as it answered pings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_set_of_onion_slots_evicts_for_a_newcomer() {
    let (proxy, services, _log) = fake_tor().await;
    let mut cfg = config(vec![]);
    cfg.onion_listen = Some(SocketAddr::from(([127, 0, 0, 1], 0)));
    cfg.onion_circuit_ids = true;
    cfg.max_onion_inbound = 6;
    cfg.max_onion_inbound_per_circuit = 2;
    let a = start_with(cfg).await;
    services
        .lock()
        .expect("services")
        .insert(onion_name('a'), a.handle.onion_addr().expect("onion"));
    // The fake Tor puts every connection on a new circuit: six "clients" fill the slots.
    let mut squatters = Vec::new();
    for _ in 0..6 {
        let (f, _) = raw_onion_peer(proxy, 'a', &hello(2, Services::FULL, None))
            .await
            .expect("onion");
        squatters.push(f);
    }
    wait_async("6 onion peers", || async { a.ready_peers().await == 6 }).await;
    let (mut newcomer, _) = raw_onion_peer(proxy, 'a', &hello(2, Services::FULL, None))
        .await
        .expect("a newcomer gets in");
    send(&mut newcomer, Message::Ping(9)).await;
    assert_eq!(
        read_until(&mut newcomer, |m| matches!(m, Message::Pong(_))).await,
        Some(Message::Pong(9)),
        "the newcomer is served"
    );
    assert_eq!(a.ready_peers().await, 6, "one squatter was evicted");
    drop(squatters);
    a.net.shutdown().await;
}

/// H3 (D181): a peer that sends an invalid proof and closes the connection before the
/// verification ends is still sanctioned (its key is remembered after it left). Before, the
/// ban key lived only in the removed peer, so the result was dropped and nothing was banned:
/// free saturation of the verification threads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_leaves_before_its_invalid_proof_is_checked_is_sanctioned() {
    let a = start_with(config(vec![])).await;
    a.mine(1);
    let (tx, mut w) = a.tx([41, 42]);
    w.proofs[0].bytes[0] ^= 1;
    let from = [127, 0, 0, 3];
    let mut bad = raw_peer_from(a.addr, from).await.expect("connect");
    // Hold the node lock (on another thread) so that the verification cannot finish before
    // the close is seen.
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let node = Arc::clone(&a.node);
    let holder = std::thread::spawn(move || {
        let _guard = node.lock().expect("lock");
        let _ = locked_tx.send(());
        std::thread::sleep(Duration::from_millis(800));
    });
    locked_rx.recv().expect("lock held");
    send(
        &mut bad,
        Message::StemTx(Box::new(kd_p2p::message::TxWithWitness { tx, witness: w })),
    )
    .await;
    drop(bad);
    tokio::task::spawn_blocking(move || holder.join().expect("join"))
        .await
        .expect("holder");
    assert!(
        banned(&a, IpAddr::from(from)).await,
        "the key of a peer that left is sanctioned"
    );
    a.net.shutdown().await;
}

/// H3 (D181) with the checkpoints of D179 (integration of `fix-p2p` and `fix-sync`): a peer
/// that sends headers contradicting a checkpoint and closes the connection before they are
/// checked is still sanctioned by its key. Before, the header check's result was dropped once
/// the peer had left, so the 100-point penalty of D179 never reached it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_leaves_before_its_headers_are_checked_is_sanctioned() {
    // Another chain: its block 1 is not A's checkpoint at height 1.
    let mut x = node_with(Store::in_memory().expect("store"));
    let mut hs = Vec::new();
    for _ in 0..4 {
        let t = x.state().tip().timestamp + 120;
        let (h, b, w) = x.block_template([3; 32], t, vec![3]).expect("template");
        let h = solve_with(x.next_seed_id(), x.next_target(), h);
        x.submit_block(h.clone(), b, w).expect("x block");
        hs.push(h);
    }
    let a = start_with(config(vec![])).await;
    a.mine(1);
    let c1 = a.tip();
    a.node
        .lock()
        .expect("lock")
        .set_checkpoints(kd_node::checkpoints::Checkpoints::new(
            [(1, c1)],
            ruint::aliases::U256::ZERO,
        ))
        .expect("checkpoints");
    let (mut p, _) = quiet_peer(&a, 4).await;
    read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("A asks for headers");
    // Hold the node lock (on another thread) so that the headers cannot be checked before
    // the close is seen.
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let node = Arc::clone(&a.node);
    let holder = std::thread::spawn(move || {
        let _guard = node.lock().expect("lock");
        let _ = locked_tx.send(());
        std::thread::sleep(Duration::from_millis(800));
    });
    locked_rx.recv().expect("lock held");
    send(&mut p, Message::Headers(hs)).await;
    drop(p);
    tokio::task::spawn_blocking(move || holder.join().expect("join"))
        .await
        .expect("holder");
    assert!(
        banned(&a, IpAddr::from([127, 0, 0, 1])).await,
        "the key of a peer that left with headers contradicting a checkpoint is sanctioned"
    );
    assert_eq!(a.tip(), c1);
    a.net.shutdown().await;
}

/// H8 (D181): the zones' address books, sanctions and anchors survive a restart. A node that
/// restarts dials its anchors (its outbound peers of the last run) first, without any
/// configured peer and before anything else, and a discouraged address stays discouraged.
/// Before, the book and the bans started empty after every restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zone_state_and_anchors_survive_a_restart() {
    let dir = tempfile::tempdir().expect("dir");
    let b = start_with(config(vec![])).await;
    b.mine(1);
    let mut cfg = config(vec![b.addr]);
    cfg.state_dir = Some(dir.path().to_path_buf());
    let a = start_with(cfg).await;
    wait_until("A syncs from B", || a.tip() == b.tip()).await;
    let bad_ip = [127, 0, 0, 4];
    let mut bad = raw_peer_from(a.addr, bad_ip).await.expect("connect");
    bad.write_frame(&[0x01, 0xaa]).await.expect("send");
    assert!(closed(&mut bad).await);
    assert!(banned(&a, IpAddr::from(bad_ip)).await);
    a.net.shutdown().await;
    assert!(dir.path().join("p2p-clearnet.dat").exists());

    // The same node restarts without configured peers: B is dialled first (an anchor).
    let mut cfg = config(vec![]);
    cfg.state_dir = Some(dir.path().to_path_buf());
    let a2 = start_with(cfg).await;
    wait_async("A dials its anchor", || async {
        a2.handle
            .peers()
            .await
            .iter()
            .any(|p| p.ready && p.remote == b.addr.to_string())
    })
    .await;
    assert!(
        a2.handle.is_banned(IpAddr::from(bad_ip)).await,
        "sanction kept"
    );
    for n in [a2, b] {
        n.net.shutdown().await;
    }
}

// ===== M5: Tor stream isolation ============================================================

/// M5 (D181): every connection through the Tor proxy offers its own random SOCKS credentials,
/// so that Tor (`IsolateSOCKSAuth`) puts it on its own circuit. Before, all connections shared
/// circuits and exits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_tor_connection_has_its_own_socks_credentials() {
    let x = start_with(config(vec![])).await;
    let y = start_with(config(vec![])).await;
    let (proxy, creds) = socks_proxy(IpAddr::from([127, 0, 0, 1])).await;
    let mut cfg = config(vec![x.addr, y.addr]);
    cfg.tor_proxy = Some(proxy);
    cfg.tor_only = true;
    cfg.tx_proxy_only = true;
    cfg.max_tor_outbound = 2;
    let t = start_with(cfg).await;
    wait_until("two connections through Tor", || {
        creds.lock().expect("creds").len() >= 2
    })
    .await;
    let c = creds.lock().expect("creds").clone();
    assert!(c.iter().all(|(u, p)| !u.is_empty() && !p.is_empty()));
    assert_ne!(c[0], c[1], "two connections share SOCKS credentials");
    for n in [t, x, y] {
        n.net.shutdown().await;
    }
}

// ===== F1/M4: frames are budgeted, unsolicited large replies discarded unread ===============

/// A frame of type `ty` declaring `len` payload bytes (`len - 1` bytes of garbage after the type
/// byte), written in full.
async fn send_raw_frame(f: &mut Raw, ty: u8, len: usize) {
    let mut p = vec![0x5a; len];
    p[0] = ty;
    let _ = f.write_frame(&p).await;
}

/// F1, M4 of the audit (D181): a large reply nobody asked for is consumed without being read
/// into memory or decoded (it costs the unsolicited-reply penalty, the connection stays); a
/// stem transaction larger than any valid one is discarded as wrong data; a compact block
/// larger than that of the largest valid block is oversized. Before, every such frame was read
/// whole (up to 32 MiB per connection, ≈ 6 GiB at full slots) and decoded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsolicited_large_frames_are_discarded_unread() {
    let a = start_with(config(vec![])).await;
    let mut p = raw_peer(a.addr).await.expect("connect");
    // 1 MiB of garbage claiming to be `BlockData`: before the fix, read, decoded and banned as
    // malformed; now discarded unread, 5 points.
    send_raw_frame(&mut p, MessageType::BlockData.as_u8(), 1 << 20).await;
    send(&mut p, Message::Ping(3)).await;
    assert_eq!(
        read_until(&mut p, |m| matches!(m, Message::Pong(_))).await,
        Some(Message::Pong(3)),
        "the connection survives an unsolicited reply"
    );
    wait_async("the unsolicited-reply penalty", || async {
        a.handle.peers().await.iter().any(|x| x.ban_score == 5)
    })
    .await;
    // A stem transaction above the largest valid one: discarded, wrong data (50).
    send_raw_frame(&mut p, MessageType::StemTx.as_u8(), 2 << 20).await;
    wait_async("the wrong-data penalty", || async {
        a.handle.peers().await.iter().any(|x| x.ban_score == 55)
    })
    .await;
    // A compact block above the largest valid one: oversized, the connection is closed.
    let len = u32::try_from(kd_p2p::message::MAX_VALID_COMPACT_BLOCK_LEN + 1).expect("u32");
    let q = raw_peer(a.addr).await.expect("connect");
    let mut head = len.to_le_bytes().to_vec();
    head.push(MessageType::CompactBlock.as_u8());
    let mut s = q.into_inner();
    let _ = s.write_all(&head).await;
    let _ = s.flush().await;
    let mut buf = [0u8; 1024];
    let gone = tokio::time::timeout(WAIT, async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => {}
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(gone, "an oversized compact block closes the connection");
    a.net.shutdown().await;
}

// ===== H2, M1: transactions =================================================================

/// The `Tx` replies among `msgs`, by wtxid.
fn txs_in(msgs: &[Message]) -> Vec<[u8; 32]> {
    msgs.iter()
        .filter_map(|m| match m {
            Message::Tx(t) => Some(ids::wtxid(&t.tx, &t.witness)),
            _ => None,
        })
        .collect()
}

/// H2 of the audit (D181): a node answers `GetTx` only for transactions it announced to that
/// peer. A peer that saw the announcement gets the transaction; one that connected later and
/// probes for it gets nothing. Before, any peer could fetch any mempool transaction at once,
/// which found the first node holding it — the originator.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_tx_serves_only_transactions_announced_to_the_peer() {
    let a = start_with(config(vec![])).await;
    a.mine(1);
    let b = start_with(config(vec![a.addr])).await;
    wait_until("B syncs", || b.tip() == a.tip()).await;
    let mut seen = raw_peer(a.addr).await.expect("connect");
    wait_async("3 peers at A", || async { a.ready_peers().await == 2 }).await;
    let (tx, w) = b.tx([61, 62]);
    let wtxid = ids::wtxid(&tx, &w);
    b.handle
        .submit_own_tx(&b.node, tx, w)
        .await
        .expect("own tx");
    // A fluffs it (no outbound peer to stem it to): the raw peer gets the announcement.
    read_until(
        &mut seen,
        |m| matches!(m, Message::InvTx(l) if l.iter().any(|i| i.wtxid == wtxid)),
    )
    .await
    .expect("announced");
    send(&mut seen, Message::GetTx(vec![wtxid])).await;
    let got = read_until(&mut seen, |m| matches!(m, Message::Tx(_))).await;
    assert!(got.is_some(), "an announced transaction is served");
    // A prober that connected afterwards was never told about it.
    let mut prober = raw_peer(a.addr).await.expect("connect");
    for _ in 0..5 {
        send(&mut prober, Message::GetTx(vec![wtxid])).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let replies = collect(&mut prober, Duration::from_secs(2)).await;
    assert!(
        txs_in(&replies).is_empty(),
        "served to a prober: {replies:?}"
    );
    for n in [a, b] {
        n.net.shutdown().await;
    }
}

// ===== M2, M3, M6, L5: requests and liveness ===============================================

/// M2 of the audit (D181): inbound peers that announce a transaction first and never answer do
/// not keep it away: it is requested from an outbound announcer as soon as one announces it
/// (inbound announcements wait 2 s), and every announcer is remembered. Before, the first four
/// announcers were asked in turn, 30 s each, and later announcers were forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_inbound_announcers_do_not_delay_a_transaction() {
    let src = start_with(config(vec![])).await;
    src.mine(1);
    let (tx, w) = src.tx([71, 72]);
    let inv = kd_p2p::message::TxInv {
        txid: ids::txid(&tx),
        wtxid: ids::wtxid(&tx, &w),
    };
    // A: syncs from SRC, then dials the honest raw peer H.
    let (mut hl, h_addr) = raw_listener().await;
    let mut cfg = config(vec![src.addr, h_addr]);
    cfg.inbound_tx_delay = Duration::from_secs(2);
    cfg.request_timeout = Duration::from_secs(20);
    let a = start_with(cfg).await;
    wait_until("A syncs", || a.tip() == src.tip()).await;
    let mut h = raw_accept(&mut hl, &hello(2, Services::FULL, None))
        .await
        .expect("A dials H");
    // Five inbound squatters (from different addresses) announce first and never answer.
    let mut squatters = Vec::new();
    for i in 0..5u8 {
        let mut s = raw_peer_from(a.addr, [127, 0, 0, 30 + i])
            .await
            .expect("connect");
        send(&mut s, Message::InvTx(vec![inv])).await;
        squatters.push(s);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let t0 = tokio::time::Instant::now();
    send(&mut h, Message::InvTx(vec![inv])).await;
    let req = read_until(&mut h, |m| matches!(m, Message::GetTx(_))).await;
    assert!(
        matches!(req, Some(Message::GetTx(ref l)) if l.contains(&inv.wtxid)),
        "{req:?}"
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "the outbound announcer is asked at once"
    );
    send(
        &mut h,
        Message::Tx(Box::new(kd_p2p::message::TxWithWitness { tx, witness: w })),
    )
    .await;
    wait_until("the transaction reaches A's mempool", || {
        a.node
            .lock()
            .expect("lock")
            .mempool()
            .get(&inv.txid)
            .is_some()
    })
    .await;
    // No squatter was asked.
    for s in &mut squatters {
        let got = collect(s, Duration::from_millis(200)).await;
        assert!(
            !got.iter().any(|m| matches!(m, Message::GetTx(_))),
            "an inbound squatter was asked: {got:?}"
        );
    }
    for n in [a, src] {
        n.net.shutdown().await;
    }
}

/// M3 of the audit (D181): epoch-proof announcements are requested only for epochs whose last
/// block the node has connected, and at most 16 per peer are outstanding. Before, any epoch
/// number qualified and one peer could fill the whole request table.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn epoch_proof_requests_are_bounded_per_peer() {
    let a = start_with(config(vec![])).await;
    // Devnet epochs are 20 blocks: epoch 0 is complete after block 19.
    for _ in 0..20 {
        a.mine(1);
    }
    let mut p = raw_peer(a.addr).await.expect("connect");
    let inv = |epoch: u64, i: u8| kd_p2p::message::EpochProofInv { epoch, id: [i; 32] };
    // A future epoch: not requested.
    send(&mut p, Message::InvEpochProof(vec![inv(1_000_000, 1)])).await;
    let got = collect(&mut p, Duration::from_secs(1)).await;
    assert!(
        !got.iter().any(|m| matches!(m, Message::GetEpochProof(_))),
        "a future epoch was requested: {got:?}"
    );
    // Sixteen candidates of epoch 0 are requested, the next sixteen are not.
    send(
        &mut p,
        Message::InvEpochProof((0..16).map(|i| inv(0, i)).collect()),
    )
    .await;
    let first = read_until(&mut p, |m| matches!(m, Message::GetEpochProof(_))).await;
    assert!(matches!(first, Some(Message::GetEpochProof(ref l)) if l.len() == 16));
    send(
        &mut p,
        Message::InvEpochProof((16..32).map(|i| inv(0, i)).collect()),
    )
    .await;
    let more = collect(&mut p, Duration::from_secs(1)).await;
    assert!(
        !more.iter().any(|m| matches!(m, Message::GetEpochProof(_))),
        "more than 16 outstanding: {more:?}"
    );
    a.net.shutdown().await;
}

/// M6 of the audit (D181): a peer that does not answer a `Ping` in time but keeps sending
/// (its `Pong` is stuck behind a large reply over Tor) stays connected; a silent one does not.
/// Before, the 30 s `Pong` deadline dropped honest slow peers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_peer_is_alive_without_its_pong() {
    let mut cfg = config(vec![]);
    cfg.ping_interval = Duration::from_millis(300);
    cfg.ping_timeout = Duration::from_millis(400);
    let a = start_with(cfg).await;
    let mut busy = raw_peer(a.addr).await.expect("connect");
    let mut silent = raw_peer(a.addr).await.expect("connect");
    let feeder = tokio::spawn(async move {
        for i in 0..30u64 {
            // Data, never a `Pong`.
            send(&mut busy, Message::Ping(i)).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        busy
    });
    assert!(closed(&mut silent).await, "a silent peer is dropped");
    let mut busy = feeder.await.expect("feeder");
    send(&mut busy, Message::Ping(99)).await;
    assert_eq!(
        read_until(&mut busy, |m| matches!(m, Message::Pong(99))).await,
        Some(Message::Pong(99)),
        "the busy peer is still connected"
    );
    a.net.shutdown().await;
}

/// L5 of the audit (D181): a peer whose `Hello` claims a far better chain and whose header
/// reply brings nothing new is not asked for headers again (before: every 5 s, each request
/// computing a locator under the node lock).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_empty_header_reply_ends_the_resync_with_a_lying_peer() {
    let a = start_with(config(vec![])).await;
    let stream = Transport::new()
        .expect("t")
        .connect(a.addr)
        .await
        .expect("connect");
    let mut h = hello(2, Services::FULL, None);
    h.best_height = 1_000_000;
    let (mut p, _) = handshake(stream, &h, ConnKind::Clearnet)
        .await
        .expect("hello");
    read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("first header request");
    send(&mut p, Message::Headers(Vec::new())).await;
    let later = collect(&mut p, Duration::from_secs(7)).await;
    assert!(
        !later
            .iter()
            .any(|m| matches!(m, Message::GetHeaders { .. })),
        "asked again: {later:?}"
    );
    a.net.shutdown().await;
}

// ===== compound attacks of the audit ========================================================

/// Compound attack 2 of the audit (H2 + M1 + H8): the origin IP of a `--tx-proxy-only`
/// transaction. The node's own transaction goes on the stem over Tor to a relay that drops
/// it; when its embargo expires the node fluffs it over Tor only, and a clearnet spy polls
/// every node with `GetTx`: before the fix the originator answered first and was found. Now it
/// serves the transaction only to peers it announced it to, so the clearnet spy gets nothing;
/// and the relay also receives relayed stem transactions on the same connection (one
/// Dandelion++ state over the Tor relays), so it cannot tell own transactions apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_origin_of_a_tx_proxy_only_transaction_stays_hidden() {
    let (proxy, services, _log) = fake_tor().await;
    let mut relay_listener = raw_onion_service('r', &services).await;
    let (mut cl, c_addr) = raw_listener().await;
    let o = {
        let mut cfg = config(vec![c_addr]);
        cfg.onion_peers = vec![onion_addr('r')];
        cfg.tor_proxy = Some(proxy);
        cfg.tx_proxy_only = true;
        cfg.max_outbound = 1;
        cfg.max_tor_outbound = 1;
        cfg.dandelion.fluff_permille = 0;
        start_with(cfg).await
    };
    o.mine(1);
    // The stem relay R (over Tor) and a clearnet outbound peer C.
    let stream = tokio::time::timeout(WAIT, relay_listener.accept())
        .await
        .expect("O dials R")
        .expect("accept");
    let (mut r, _) = handshake(stream, &hello(2, Services::FULL, None), ConnKind::Tor)
        .await
        .expect("hello");
    let mut c = raw_accept(&mut cl, &hello(2, Services::FULL, None))
        .await
        .expect("O dials C");
    wait_async("2 outbound peers", || async { o.ready_peers().await == 2 }).await;
    // The spy is an inbound clearnet peer.
    let mut spy = raw_peer(o.addr).await.expect("spy");
    // O's own transaction goes to R, which drops it.
    let (tx, w) = o.tx([81, 82]);
    let own = ids::wtxid(&tx, &w);
    o.handle
        .submit_own_tx(&o.node, tx, w)
        .await
        .expect("own tx");
    read_until(&mut r, |m| matches!(m, Message::StemTx(_)))
        .await
        .expect("the own transaction reaches the Tor relay");
    // A relayed stem transaction from an inbound peer goes to the same Tor relay (M1).
    let (tx2, w2) = o.tx([83, 84]);
    let relayed = ids::wtxid(&tx2, &w2);
    let mut s = raw_peer(o.addr).await.expect("inbound");
    send(
        &mut s,
        Message::StemTx(Box::new(kd_p2p::message::TxWithWitness {
            tx: tx2,
            witness: w2,
        })),
    )
    .await;
    let got = read_until(
        &mut r,
        |m| matches!(m, Message::StemTx(t) if ids::wtxid(&t.tx, &t.witness) == relayed),
    )
    .await;
    assert!(
        got.is_some(),
        "a relayed stem transaction goes to the Tor relay too"
    );
    // The embargo (1–2 s here) expires: O fluffs its own transaction over Tor only. The
    // clearnet spy polls meanwhile and afterwards.
    let mut replies = Vec::new();
    for _ in 0..30 {
        send(&mut spy, Message::GetTx(vec![own])).await;
        replies.extend(collect(&mut spy, Duration::from_millis(150)).await);
    }
    assert!(
        !txs_in(&replies).contains(&own),
        "the originator served its own transaction to a clearnet spy"
    );
    assert!(
        !replies
            .iter()
            .any(|m| matches!(m, Message::InvTx(l) if l.iter().any(|i| i.wtxid == own))),
        "the own transaction was announced over clearnet"
    );
    // No stem transaction ever went to the clearnet peer.
    let to_c = collect(&mut c, Duration::from_millis(300)).await;
    assert!(
        !to_c.iter().any(|m| matches!(m, Message::StemTx(_))),
        "a stem transaction went to clearnet: {to_c:?}"
    );
    drop((r, s));
    o.net.shutdown().await;
}

/// Compound attack 1 of the audit (H4 + H5 + H8): the eclipse of a Tor-only node. The attacker
/// gets the Tor exit's address sanctioned on the honest clearnet node (one malformed frame
/// through the exit), and floods the Tor-only node with onion services of its own (a seed's
/// list). Before the fixes the exit was banned for 24 h and the Tor-only node dialled onion
/// addresses first, filling every slot with attacker onions: it never reached the honest
/// chain. Now the exit is only discouraged (accepted while slots are free) and each zone has
/// its own outbound slots (D197), so the node reaches the honest node through the exit and
/// syncs its chain. The attacker's onion list arrives first, the order that defeated the
/// shared Tor slots of D181 (N13): the onions can take only the Tor zone's slots.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_tor_only_node_is_not_eclipsed_by_the_audit_chain() {
    let exit = [127, 0, 0, 9];
    let (proxy, services, _log) = fake_tor_with_exit(Some(IpAddr::from(exit))).await;
    // The honest clearnet node H.
    let h = start_with(config(vec![])).await;
    for _ in 0..3 {
        h.mine(5);
    }
    // H5: the attacker misbehaves on H through the exit.
    let mut bad = raw_peer_from(h.addr, exit).await.expect("via exit");
    bad.write_frame(&[0x01, 0xaa]).await.expect("send");
    assert!(closed(&mut bad).await);
    assert!(banned(&h, IpAddr::from(exit)).await);
    // H8: eight attacker onion services that accept connections and never serve anything.
    let mut onions = Vec::new();
    for c in ['m', 'n', 'o', 'p', 'q', 's', 't', 'u'] {
        let mut l = raw_onion_service(c, &services).await;
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok(st) = l.accept().await {
                if let Some(x) = handshake(st, &hello(2, Services::FULL, None), ConnKind::Tor).await
                {
                    held.push(x);
                }
            }
        });
        onions.push(PeerAddr::Anon(onion_addr(c)));
    }
    // Seeds: an attacker onion seed listing them, a clearnet seed listing H. The attacker
    // answers first: the clearnet seed answers only once the node holds a full Tor zone of
    // attacker onions.
    let tor_slots = kd_node::net::TOR_ONLY_TOR_OUTBOUND;
    let (zone_full_tx, zone_full) = tokio::sync::watch::channel(false);
    let mut onion_seed = raw_onion_service('z', &services).await;
    let attacker_list = onions.clone();
    tokio::spawn(async move {
        while let Ok(st) = onion_seed.accept().await {
            if let Some((mut f, _)) =
                handshake(st, &hello(2, Services::FULL, None), ConnKind::Tor).await
                && read_until(&mut f, |m| matches!(m, Message::GetPeers))
                    .await
                    .is_some()
            {
                send(&mut f, Message::Peers(attacker_list.clone())).await;
                send(&mut f, Message::PublicNodes(Vec::new())).await;
            }
        }
    });
    let (mut ip_seed, ip_seed_addr) = raw_listener().await;
    let h_addr = peer_addr_of(h.addr);
    tokio::spawn(async move {
        while let Some(mut f) = raw_accept(&mut ip_seed, &hello(2, Services::FULL, None)).await {
            let mut zone_full = zone_full.clone();
            if read_until(&mut f, |m| matches!(m, Message::GetPeers))
                .await
                .is_some()
                && zone_full.wait_for(|f| *f).await.is_ok()
            {
                send(&mut f, Message::Peers(vec![h_addr.clone()])).await;
                send(&mut f, Message::PublicNodes(Vec::new())).await;
            }
        }
    });
    let mut cfg = config(vec![]);
    cfg.tor_proxy = Some(proxy);
    cfg.tor_only = true;
    cfg.tx_proxy_only = true;
    // The reference limits of a Tor-only node (D197).
    cfg.max_outbound = kd_node::net::TOR_ONLY_CLEARNET_OUTBOUND;
    cfg.max_tor_outbound = tor_slots;
    cfg.seeds = vec![PeerAddr::Anon(onion_addr('z')), peer_addr_of(ip_seed_addr)];
    // A seed connection still waiting for its list is closed after 6 s; contacted again a
    // second later.
    cfg.seed_interval = Duration::from_secs(1);
    let t = start_with(cfg).await;
    let onion_peers = |t: &TestNode| {
        let handle = t.handle.clone();
        async move {
            handle
                .peers()
                .await
                .iter()
                .filter(|p| p.ready && p.remote.contains(".onion"))
                .count()
        }
    };
    wait_async("a Tor zone full of attacker onions", || async {
        onion_peers(&t).await >= tor_slots
    })
    .await;
    zone_full_tx.send_replace(true);
    wait_until("the Tor-only node syncs the honest chain", || {
        t.tip() == h.tip()
    })
    .await;
    // The onions hold the Tor zone's slots and no more.
    assert!(onion_peers(&t).await <= tor_slots);
    for n in [t, h] {
        n.net.shutdown().await;
    }
}

// ===== F2: the manager's misbehaviour paths, each once =====================================

/// The ban score of the peer at `n` connected from `from` (by its remote address).
async fn score_of(n: &TestNode, ready_before: &[u64]) -> u32 {
    n.handle
        .peers()
        .await
        .iter()
        .filter(|p| !ready_before.contains(&p.id))
        .map(|p| p.ban_score)
        .max()
        .unwrap_or(0)
}

/// Waits until the newest peer's score is `want`.
async fn wait_score(n: &TestNode, others: &[u64], want: u32, what: &str) {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let s = score_of(n, others).await;
        if s == want {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: score {s}, want {want}"
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

async fn peer_ids(n: &TestNode) -> Vec<u64> {
    n.handle.peers().await.iter().map(|p| p.id).collect()
}

/// A raw peer of `n` that claims `height` and has answered `n`'s first `GetHeaders` with
/// nothing (so that later `Headers` are unsolicited).
async fn quiet_peer(n: &TestNode, height: u64) -> (Raw, Vec<u64>) {
    let before = peer_ids(n).await;
    let stream = Transport::new()
        .expect("t")
        .connect(n.addr)
        .await
        .expect("connect");
    let mut h = hello(2, Services::FULL, None);
    h.best_height = height;
    let (f, _) = handshake(stream, &h, ConnKind::Clearnet)
        .await
        .expect("hello");
    (f, before)
}

/// [`quiet_peer`] that has answered the node's first `GetHeaders` with nothing, so that no
/// header request of it is pending (and times out) during a test.
async fn answered_peer(n: &TestNode) -> (Raw, Vec<u64>) {
    let (mut f, before) = quiet_peer(n, 0).await;
    read_until(&mut f, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("GetHeaders");
    send(&mut f, Message::Headers(Vec::new())).await;
    (f, before)
}

/// The blocks of `x` above height `from`, with their headers.
fn blocks_of(x: &TestNode, from: u64) -> Vec<(kd_core::types::Header, kd_core::types::BlockBody)> {
    let n = x.node.lock().expect("lock");
    let tip = n.state().tip().height;
    ((from + 1)..=tip)
        .filter_map(|h| {
            let id = n.main_id_at(h).ok().flatten()?;
            n.block_data(&id).ok().flatten()
        })
        .collect()
}

/// F2 of the audit: every unsolicited reply and misdirected message the manager scores costs
/// 5 points (`unsolicited headers`, `block data`, `witnesses`, `block not found`, `block
/// transactions`, `RPC endpoint`, `public nodes`, `epoch proof`, `peers`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unsolicited_replies_cost_five_points_each() {
    let a = start_with(config(vec![])).await;
    a.mine(1);
    let tip = a.tip();
    let (header, body) = a
        .node
        .lock()
        .expect("lock")
        .block_data(&tip)
        .expect("read")
        .expect("block");
    let (mut p, before) = quiet_peer(&a, 0).await;
    read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("A asks for headers");
    send(&mut p, Message::Headers(Vec::new())).await;
    let ep = kd_core::types::EpochProof {
        epoch: 3,
        n_leaves: 1,
        payees: payees(1, 1),
        proof: kd_core::types::Proof {
            system_id: kd_consensus::state::EPOCH_SYSTEM_ID,
            bytes: vec![1],
        },
    };
    let msgs = vec![
        ("headers", Message::Headers(Vec::new())),
        (
            "block data",
            Message::BlockData(Box::new(kd_p2p::message::BlockData { header, body })),
        ),
        (
            "witnesses",
            Message::Witness {
                block_id: tip,
                start: 0,
                witnesses: Vec::new(),
            },
        ),
        ("block not found", Message::BlockNotFound(vec![[0xab; 32]])),
        (
            "block transactions",
            Message::BlockTxs {
                block_id: [0xcd; 32],
                txs: Vec::new(),
            },
        ),
        (
            "RPC endpoint",
            Message::RpcEndpoint(ip_addr([10, 1, 1, 1], 1), [0; 32]),
        ),
        ("public nodes", Message::PublicNodes(Vec::new())),
        ("epoch proof", Message::EpochProof(ep)),
        ("peers", Message::Peers(Vec::new())),
    ];
    for (k, (what, m)) in msgs.into_iter().enumerate() {
        send(&mut p, m).await;
        let want = 5 * (u32::try_from(k).expect("small") + 1);
        wait_score(&a, &before, want, what).await;
    }
    a.net.shutdown().await;
}

/// F2: header faults — not a chain (20), not connecting (20), an invalid header (20).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn header_faults_cost_their_scores() {
    let a = start_with(config(vec![])).await;
    let x = start_with(config(vec![])).await;
    for _ in 0..3 {
        x.mine(2);
    }
    let hs: Vec<kd_core::types::Header> = blocks_of(&x, 0).into_iter().map(|(h, _)| h).collect();
    // Not a chain.
    let (mut p, before) = quiet_peer(&a, 3).await;
    read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. })).await;
    send(&mut p, Message::Headers(vec![hs[0].clone(), hs[2].clone()])).await;
    wait_score(&a, &before, ban::BAD_HEADERS, "headers are not a chain").await;
    drop(p);
    // Not connecting: the parent of the first header is unknown.
    let (mut p, before) = quiet_peer(&a, 3).await;
    read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. })).await;
    send(&mut p, Message::Headers(vec![hs[1].clone()])).await;
    wait_score(&a, &before, ban::BAD_HEADERS, "headers do not connect").await;
    drop(p);
    // Invalid: the first header with a timestamp before its parent's median time past.
    let mut bad = hs[0].clone();
    bad.timestamp = 0;
    let (mut p, before) = quiet_peer(&a, 3).await;
    read_until(&mut p, |m| matches!(m, Message::GetHeaders { .. })).await;
    send(&mut p, Message::Headers(vec![bad])).await;
    wait_score(&a, &before, ban::BAD_HEADERS, "invalid header").await;
    for n in [a, x] {
        n.net.shutdown().await;
    }
}

/// A raw peer that A dials, serving `x`'s headers above A's tip and answering `GetBlockData`
/// with `body_for` (or not at all).
async fn serve_chain(
    l: &mut kd_p2p::Listener,
    x: &TestNode,
    body_for: impl Fn(usize) -> Option<kd_core::types::BlockBody>,
) -> Raw {
    let blocks = blocks_of(x, 0);
    let mut h = hello(2, Services::FULL, None);
    h.best_height = blocks.len() as u64;
    let mut f = raw_accept(l, &h).await.expect("A dials R");
    read_until(&mut f, |m| matches!(m, Message::GetHeaders { .. }))
        .await
        .expect("GetHeaders");
    send(
        &mut f,
        Message::Headers(blocks.iter().map(|(h, _)| h.clone()).collect()),
    )
    .await;
    if let Some(Message::GetBlockData(ids)) =
        read_until(&mut f, |m| matches!(m, Message::GetBlockData(_))).await
    {
        for (i, (header, _)) in blocks.iter().enumerate() {
            if !ids.contains(&ids::block_id(header)) {
                continue;
            }
            if let Some(body) = body_for(i) {
                send(
                    &mut f,
                    Message::BlockData(Box::new(kd_p2p::message::BlockData {
                        header: header.clone(),
                        body,
                    })),
                )
                .await;
            }
        }
    }
    f
}

/// F2: block download faults — a block request not answered in time (10), a body that does
/// not match its header (100).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn block_download_faults_cost_their_scores() {
    let x = start_with(config(vec![])).await;
    x.mine(1);
    x.mine(2);
    // Silent: the download times out.
    let (mut l, r_addr) = raw_listener().await;
    let a = start_with(config(vec![r_addr])).await;
    let _r = serve_chain(&mut l, &x, |_| None).await;
    // R is A's only peer.
    wait_score(&a, &[], ban::TIMEOUT, "block download timed out").await;
    a.net.shutdown().await;
    // A body of another block.
    let other = blocks_of(&x, 0)[1].1.clone();
    let (mut l, r_addr) = raw_listener().await;
    let a = start_with(config(vec![r_addr])).await;
    let mut r = serve_chain(&mut l, &x, move |_| Some(other.clone())).await;
    assert!(
        closed(&mut r).await,
        "a body that does not match its header"
    );
    a.net.shutdown().await;
    x.net.shutdown().await;
}

/// F2: compact-block faults — block transactions not delivered in time (10), and delivered
/// but not matching their short ids (50).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compact_block_faults_cost_their_scores() {
    let a = start_with(config(vec![])).await;
    a.mine(1);
    let compact = |extra: u8| {
        let n = a.node.lock().expect("lock");
        let t = n.state().tip().timestamp + 120;
        let (h, body, _) = n.block_template([9; 32], t, vec![extra]).expect("template");
        let h = solve_with(n.next_seed_id(), n.next_target(), h);
        kd_p2p::message::CompactBlock {
            header: h,
            coinbase: body.coinbase,
            epoch_proofs: vec![],
            nonce: 1,
            short_ids: vec![[0xee; 6]],
        }
    };
    // Never answering the `GetBlockTxs`.
    let (mut p, before) = answered_peer(&a).await;
    send(&mut p, Message::CompactBlock(Box::new(compact(1)))).await;
    read_until(&mut p, |m| matches!(m, Message::GetBlockTxs { .. }))
        .await
        .expect("A asks for the missing transaction");
    wait_score(&a, &before, ban::TIMEOUT, "block transactions timed out").await;
    drop(p);
    // Answering with a transaction that does not match the short id.
    let (tx, w) = a.tx([91, 92]);
    let (mut p, before) = answered_peer(&a).await;
    send(&mut p, Message::CompactBlock(Box::new(compact(2)))).await;
    let Some(Message::GetBlockTxs { block_id, .. }) =
        read_until(&mut p, |m| matches!(m, Message::GetBlockTxs { .. })).await
    else {
        panic!("no GetBlockTxs");
    };
    send(
        &mut p,
        Message::BlockTxs {
            block_id,
            txs: vec![kd_p2p::message::TxWithWitness { tx, witness: w }],
        },
    )
    .await;
    wait_score(&a, &before, ban::WRONG_DATA, "wrong block transactions").await;
    a.net.shutdown().await;
}

/// F2: transaction faults — a witness above `WITNESS_MAX` (50), an invalid proof (100).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transaction_faults_cost_their_scores() {
    let a = start_with(config(vec![])).await;
    a.mine(1);
    let wmax = a.node.lock().expect("lock").state().params().witness_max;
    let (tx, mut w) = a.tx([93, 94]);
    w.proofs[0].bytes =
        vec![7; usize::try_from(wmax.iter().copied().max().unwrap_or(0)).expect("usize") + 1];
    let (mut p, before) = quiet_peer(&a, 0).await;
    send(
        &mut p,
        Message::StemTx(Box::new(kd_p2p::message::TxWithWitness { tx, witness: w })),
    )
    .await;
    wait_score(
        &a,
        &before,
        ban::WRONG_DATA,
        "transaction witness above WITNESS_MAX",
    )
    .await;
    drop(p);
    let (tx, mut w) = a.tx([95, 96]);
    w.proofs[0].bytes[0] ^= 1;
    let mut p = raw_peer_from(a.addr, [127, 0, 0, 5])
        .await
        .expect("connect");
    send(
        &mut p,
        Message::StemTx(Box::new(kd_p2p::message::TxWithWitness { tx, witness: w })),
    )
    .await;
    assert!(closed(&mut p).await, "an invalid transaction proof");
    assert!(banned(&a, IpAddr::from([127, 0, 0, 5])).await);
    a.net.shutdown().await;
}

/// F2: an epoch proof that fails verification (100).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_invalid_epoch_proof_costs_its_score() {
    let a = start_with(config(vec![])).await;
    let p = a.node.lock().expect("lock").state().params().clone();
    while a.node.lock().expect("lock").state().tip().height < p.epoch_len - 1 + p.epoch_min_depth {
        a.mine(1);
    }
    let mut ep = {
        let n = a.node.lock().expect("lock");
        mock_epoch_proof(&*n, 0, 4)
    };
    ep.proof.bytes[0] ^= 1;
    let inv = kd_p2p::message::EpochProofInv {
        epoch: 0,
        id: ids::epoch_proof_id(&ep),
    };
    let mut r = raw_peer_from(a.addr, [127, 0, 0, 6])
        .await
        .expect("connect");
    send(&mut r, Message::InvEpochProof(vec![inv])).await;
    read_until(&mut r, |m| matches!(m, Message::GetEpochProof(_)))
        .await
        .expect("A requests it");
    send(&mut r, Message::EpochProof(ep)).await;
    assert!(closed(&mut r).await, "an invalid epoch proof");
    assert!(banned(&a, IpAddr::from([127, 0, 0, 6])).await);
    a.net.shutdown().await;
}

// ===== L2, L4 ===============================================================================

/// L2 of the audit (D177): an onion public RPC endpoint is advertised only to or from onion
/// services, never on a connection to an IP address through a Tor exit (a clearnet-zone
/// connection). Before, `PUBLIC_RPC` and the onion endpoint (with its fingerprint) went to
/// arbitrary clearnet peers reached through exits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_onion_endpoint_is_not_sent_through_a_tor_exit() {
    let (proxy, _creds) = socks_proxy(IpAddr::from([127, 0, 0, 1])).await;
    let (mut rl, r_addr) = raw_listener().await;
    let mut cfg = config(vec![r_addr]);
    cfg.tor_proxy = Some(proxy);
    // Tor only: the clearnet zone's connection to R goes through a Tor exit (D197: it counts
    // in the clearnet zone's outbound slots).
    cfg.tor_only = true;
    cfg.tx_proxy_only = true;
    cfg.max_outbound = 1;
    cfg.max_tor_outbound = 0;
    cfg.public_rpc = Some(PeerAddr::Anon(onion_addr('e')));
    cfg.public_rpc_fp = [0x33; 32];
    let a = start_with(cfg).await;
    let stream = tokio::time::timeout(WAIT, rl.accept())
        .await
        .expect("A dials R through Tor")
        .expect("accept");
    let (mut r, a_hello) = handshake(stream, &hello(2, Services::FULL, None), ConnKind::Clearnet)
        .await
        .expect("hello");
    assert!(!a_hello.services.contains(Services::PUBLIC_RPC));
    let got = collect(&mut r, Duration::from_secs(2)).await;
    assert!(
        !got.iter().any(|m| matches!(m, Message::RpcEndpoint(..))),
        "{got:?}"
    );
    a.net.shutdown().await;
}

/// L4 of the audit (D181): fluffed transactions are announced to each peer after a random
/// delay (exponential, mean `fluff_delay`), not at once to everyone. With a mean of an hour,
/// nothing is announced within seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fluff_announcements_wait_for_their_delay() {
    let mut cfg = config(vec![]);
    cfg.fluff_delay = Duration::from_secs(3600);
    let a = start_with(cfg).await;
    a.mine(1);
    let b = start_with(config(vec![a.addr])).await;
    wait_until("B syncs", || b.tip() == a.tip()).await;
    let mut p = raw_peer(a.addr).await.expect("connect");
    let (tx, w) = b.tx([97, 98]);
    let txid = ids::txid(&tx);
    b.handle
        .submit_own_tx(&b.node, tx, w)
        .await
        .expect("own tx");
    wait_until("A has it", || {
        a.node.lock().expect("lock").mempool().get(&txid).is_some()
    })
    .await;
    let got = collect(&mut p, Duration::from_secs(2)).await;
    assert!(
        !got.iter()
            .any(|m| matches!(m, Message::InvTx(l) if l.iter().any(|i| i.txid == txid))),
        "announced at once"
    );
    for n in [a, b] {
        n.net.shutdown().await;
    }
}

/// F2: witness faults of a fully downloaded block — a transaction delivered for the wrong index
/// of a `GetBlockTxs` (50, "wrong block transactions"), and witnesses that do not match the
/// block's `witness_root` (100, "block body does not match its header" when it is submitted).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_block_witness_faults_cost_their_scores() {
    // X: block 1, then block 2 with two transactions.
    let x = start_with(config(vec![])).await;
    x.mine(1);
    let (t0, w0) = x.tx([111, 112]);
    let (t1, w1) = x.tx([113, 114]);
    {
        let mut n = x.node.lock().expect("lock");
        n.submit_tx(t0.clone(), w0.clone(), 0).expect("tx0");
        n.submit_tx(t1.clone(), w1.clone(), 0).expect("tx1");
    }
    x.mine(2);
    let blocks = blocks_of(&x, 0);
    assert_eq!(blocks[1].1.txs.len(), 2);
    let b2 = ids::block_id(&blocks[1].0);
    // Serves X's chain to A (A dials R) and answers A's witness request with `answer`.
    async fn run(
        x: &TestNode,
        blocks: &[(kd_core::types::Header, kd_core::types::BlockBody)],
        preload: Option<(kd_core::types::Tx, kd_core::types::Witness)>,
        answer: impl Fn(&Message) -> Option<Message>,
    ) -> (TestNode, Raw) {
        let (mut l, r_addr) = raw_listener().await;
        let a = start_with(config(vec![r_addr])).await;
        if let Some((t, w)) = preload {
            // A has block 1 and holds this transaction already (it takes its witness from the
            // mempool).
            let mut n = a.node.lock().expect("lock");
            n.submit_block(blocks[0].0.clone(), blocks[0].1.clone(), Vec::new())
                .expect("block 1");
            n.submit_tx(t, w, 0).expect("preload");
        }
        let _ = x;
        let mut h = hello(2, Services::FULL, None);
        h.best_height = 2;
        let mut f = raw_accept(&mut l, &h).await.expect("A dials R");
        read_until(&mut f, |m| matches!(m, Message::GetHeaders { .. }))
            .await
            .expect("GetHeaders");
        send(
            &mut f,
            Message::Headers(blocks.iter().map(|(h, _)| h.clone()).collect()),
        )
        .await;
        loop {
            let Some(m) = read_until(&mut f, |m| {
                matches!(
                    m,
                    Message::GetBlockData(_)
                        | Message::GetWitness { .. }
                        | Message::GetBlockTxs { .. }
                )
            })
            .await
            else {
                break;
            };
            match &m {
                Message::GetBlockData(ids) => {
                    for (header, body) in blocks {
                        if ids.contains(&ids::block_id(header)) {
                            send(
                                &mut f,
                                Message::BlockData(Box::new(kd_p2p::message::BlockData {
                                    header: header.clone(),
                                    body: body.clone(),
                                })),
                            )
                            .await;
                        }
                    }
                }
                other => {
                    if let Some(reply) = answer(other) {
                        send(&mut f, reply).await;
                    }
                    break;
                }
            }
        }
        (a, f)
    }
    // The block's order of the two transactions.
    let (first, second) = if ids::txid(&blocks[1].1.txs[0]) == ids::txid(&t0) {
        ((t0, w0), (t1, w1))
    } else {
        ((t1, w1), (t0, w0))
    };
    // A holds the second but not the first: the first's witness is requested by index (not a
    // suffix); R sends the second instead.
    let pair = kd_p2p::message::TxWithWitness {
        tx: second.0.clone(),
        witness: second.1.clone(),
    };
    let (a, _f) = run(&x, &blocks, Some(second.clone()), move |m| match m {
        Message::GetBlockTxs { block_id, .. } => Some(Message::BlockTxs {
            block_id: *block_id,
            txs: vec![pair.clone()],
        }),
        _ => None,
    })
    .await;
    wait_score(&a, &[], ban::WRONG_DATA, "wrong block transactions").await;
    a.net.shutdown().await;
    // A holds neither: the witnesses are paged; R sends them swapped (sizes fine, contents
    // not matching `witness_root`).
    let swapped = vec![second.1.clone(), first.1.clone()];
    let (a, mut f) = run(&x, &blocks, None, move |m| match m {
        Message::GetWitness { block_id, start } if *block_id == b2 => Some(Message::Witness {
            block_id: *block_id,
            start: *start,
            witnesses: swapped.clone(),
        }),
        _ => None,
    })
    .await;
    assert!(
        closed(&mut f).await,
        "witnesses that do not match the header"
    );
    a.net.shutdown().await;
    x.net.shutdown().await;
}
