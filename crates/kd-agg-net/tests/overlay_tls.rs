//! Real overlay processes in one test process: TLS 1.3 `X25519MLKEM768` on 127.0.0.1 with ALPN
//! `krado-agg/1`, discovery from one configured peer, eight participants sharing one epoch
//! with the mock prover; transport-level refusals and DoS limits.

#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_agg_net::codec::{OverlayMessage, OverlayType};
use kd_agg_net::consts::{ALPN, OVERLAY_PROTOCOL_VERSION};
use kd_agg_net::engine::{Credit, EngineConfig};
use kd_agg_net::limits::ConnLimits;
use kd_agg_net::manifest::{Manifest, SyntheticEpoch};
use kd_agg_net::payee::{Pd, credit_by_pd};
use kd_agg_net::position::Pos;
use kd_agg_net::proof::{ChainProof, ChainSource, EpochSink, MockProver, PrevChain};
use kd_agg_net::runtime::{Backends, OverlayConfig, OverlayHandle, peer_addr, spawn};
use kd_p2p::framing::{Framed, FramingConfig};
use kd_p2p::handshake::{AnonAddress, ConnKind, HandshakeOptions, Hello, Services, handshake};
use kd_p2p::message::PeerAddr;
use kd_p2p::transport::{PeerStream, Transport, TransportConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const NET: [u8; 32] = [7; 32];

#[derive(Debug, Default)]
struct Node {
    subs: Mutex<Vec<ChainProof>>,
}

#[derive(Debug, Clone)]
struct Shared(Arc<Node>);

impl EpochSink for Shared {
    fn submit(&self, proof: &ChainProof) -> Result<(), String> {
        self.0.subs.lock().unwrap().push(proof.clone());
        Ok(())
    }
}

impl ChainSource for Shared {
    fn prev_chain(&self, epoch: u64) -> Option<PrevChain> {
        Some(PrevChain {
            epoch: epoch.checked_sub(1),
            artifact: vec![1; 4],
        })
    }

    fn has_chain(&self, epoch: u64) -> bool {
        self.0.subs.lock().unwrap().iter().any(|c| c.epoch == epoch)
    }
}

fn pd(i: usize) -> Pd {
    let mut b = [0u8; 52];
    b[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
    Pd::new(b).unwrap()
}

fn localhost() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

fn backends(shared: &Shared) -> Backends {
    let mut mock = MockProver::new([5; 32]);
    mock.leaf_delay = Duration::from_millis(5);
    mock.inner_delay = Duration::from_millis(10);
    let mock = Arc::new(mock);
    Backends {
        prover: mock.clone(),
        verifier: mock,
        chain: Arc::new(shared.clone()),
        sink: Arc::new(shared.clone()),
    }
}

fn config(i: usize, peers: Vec<SocketAddr>) -> OverlayConfig {
    let mut seed = [0u8; 32];
    seed[0] = u8::try_from(i).unwrap();
    seed[1] = 0x5A;
    OverlayConfig {
        network_id: NET,
        listen: Some(localhost()),
        peers: peers.into_iter().map(peer_addr).collect(),
        // Every participant is on 127.0.0.1: lift the per-address inbound limits.
        limits: ConnLimits {
            per_ip: 64,
            per_group: 64,
            ..ConnLimits::default()
        },
        tick: Duration::from_millis(50),
        dial_interval: Duration::from_millis(300),
        chain_poll: Duration::from_millis(100),
        engine: EngineConfig {
            seed,
            workers: 2,
            max_tasks: 2,
            claim_settle_ms: 300,
            asm_grace_ms: 5_000,
            // Mock proving takes a few ms per unit; a loaded build server is much slower.
            ref_unit_ms: 500,
            steal_refs: 2,
            fetch_timeout_ms: 30_000,
            allow_local_addrs: true,
            ping_interval_ms: 10_000,
            // Eight participants share the test machine; the protocol value of the stamps
            // (D186) is measured in `stamp::tests::measure` and used by `kd-aggregator`'s
            // real-overlay tests.
            stamp_work_per_unit: 256,
            ..EngineConfig::default()
        },
        ..OverlayConfig::default()
    }
}

fn proven(m: &Manifest, credits: &[Credit]) -> BTreeMap<Pos, u32> {
    let mut out = BTreeMap::new();
    for c in credits {
        match (c.pos, c.subtree) {
            (Pos::Node { level, index }, true) => {
                for l in 1..=level {
                    for p in m.tree().descendants_at(level, index, l) {
                        *out.entry(p).or_insert(0) += 1;
                    }
                }
            }
            (p, _) => *out.entry(p).or_insert(0) += 1,
        }
    }
    out
}

async fn wait_for<F: Fn() -> bool>(f: F, timeout: Duration) -> bool {
    let start = tokio::time::Instant::now();
    while start.elapsed() < timeout {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    f()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn eight_participants_share_one_epoch_over_tls() {
    let shared = Shared(Arc::new(Node::default()));
    // All participants share 127.0.0.1: ban connections, not the address.
    let config = |i: usize, peers: Vec<SocketAddr>| OverlayConfig {
        ban_by_address: false,
        ..config(i, peers)
    };
    let first = spawn(config(0, vec![]), backends(&shared)).await.unwrap();
    let seed_addr = first.local_addr().unwrap();
    let mut nodes: Vec<OverlayHandle> = vec![first];
    for i in 1..8 {
        nodes.push(
            spawn(config(i, vec![seed_addr]), backends(&shared))
                .await
                .unwrap(),
        );
        // Staggered joins: the seed learns each newcomer's address before the next one asks
        // it for peers (as in a real overlay, where participants do not start in lockstep).
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    // Discovery inside the overlay: everyone finds more than the one configured peer.
    let mut connected = false;
    for _ in 0..600 {
        let mut ok = true;
        for n in &nodes {
            ok &= n.status().await.unwrap().peers >= 4;
        }
        if ok {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    if !connected {
        for (i, n) in nodes.iter().enumerate() {
            let st = n.status().await.unwrap();
            eprintln!(
                "participant {i}: peers {} book {} {:?}",
                st.peers, st.book, st.counters
            );
        }
        panic!("overlay did not form a mesh");
    }

    let m = Arc::new(Manifest::build(&SyntheticEpoch::uniform(5, 1, 3600, 200, 1, 0)).unwrap());
    assert!(m.n_tasks() >= 16);
    for (i, n) in nodes.iter().enumerate() {
        n.add_epoch(Arc::clone(&m), pd(i)).await;
    }
    let s2 = shared.clone();
    if !wait_for(
        || !s2.0.subs.lock().unwrap().is_empty(),
        Duration::from_secs(90),
    )
    .await
    {
        for (i, n) in nodes.iter().enumerate() {
            let st = n.status().await.unwrap();
            eprintln!(
                "participant {i}: peers {} jobs {} stored {} credits {} {:?} {:?} epochs {:?}",
                st.peers,
                st.running_jobs,
                st.stored,
                st.credits.len(),
                st.counters,
                st.penalty_reasons,
                st.epochs
            );
        }
        panic!("no epoch proof");
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let subs = shared.0.subs.lock().unwrap().clone();
    assert_eq!(subs.len(), 1, "exactly one chain proof");
    let credit = credit_by_pd(m.tree(), m.task_level(), Pos::Chain, &subs[0].payees).unwrap();
    let mut counts: BTreeMap<Pos, u32> = BTreeMap::new();
    for (i, n) in nodes.iter().enumerate() {
        let st = n.status().await.unwrap();
        for (p, c) in proven(&m, &st.credits) {
            *counts.entry(p).or_insert(0) += c;
        }
        let units: u64 = st.credits.iter().map(|c| c.units).sum();
        assert!(units > 0, "participant {i} did no paid work");
        assert_eq!(credit.get(&pd(i)).copied(), Some(units), "participant {i}");
    }
    let t = m.tree();
    for l in 1..=t.depth() {
        for i in 0..t.count_at(l) {
            assert_eq!(counts.get(&Pos::node(l, i)).copied(), Some(1), "({l}, {i})");
        }
    }
    assert_eq!(counts.get(&Pos::Chain).copied(), Some(1));
    for n in nodes {
        n.shutdown().await;
    }
}

fn overlay_hello(services: Services) -> Hello {
    Hello {
        network_id: NET,
        protocol_version: OVERLAY_PROTOCOL_VERSION,
        best_height: 0,
        services,
        anon_address: None,
    }
}

fn overlay_transport() -> Transport {
    Transport::with_config(TransportConfig {
        alpn: ALPN,
        ..TransportConfig::default()
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn alpn_service_bit_and_oversize_frames() {
    let shared = Shared(Arc::new(Node::default()));
    let node = spawn(config(0, vec![]), backends(&shared)).await.unwrap();
    let addr = node.local_addr().unwrap();

    // A main-network client (ALPN krado/1) cannot connect to the overlay.
    assert!(Transport::new().unwrap().connect(addr).await.is_err());

    // A Hello without the AGGREGATOR bit is refused.
    let s = overlay_transport().connect(addr).await.unwrap();
    let mut f = Framed::new(s, FramingConfig::default());
    let _ = handshake(
        &mut f,
        &overlay_hello(Services::FULL),
        ConnKind::Clearnet,
        &HandshakeOptions::default(),
    )
    .await;
    let r = tokio::time::timeout(Duration::from_secs(5), f.read_frame()).await;
    assert!(matches!(r, Ok(Err(_))), "connection kept: {r:?}");

    // A version-1 overlay peer (releases by claim id, D144) is refused, without a ban.
    let s = overlay_transport().connect(addr).await.unwrap();
    let mut f = Framed::new(s, FramingConfig::default());
    let _ = handshake(
        &mut f,
        &Hello {
            protocol_version: 1,
            ..overlay_hello(Services::AGGREGATOR)
        },
        ConnKind::Clearnet,
        &HandshakeOptions::default(),
    )
    .await;
    let r = tokio::time::timeout(Duration::from_secs(5), f.read_frame()).await;
    assert!(matches!(r, Ok(Err(_))), "version-1 peer kept: {r:?}");

    // An oversize AggNode frame: disconnected and banned.
    let s = overlay_transport().connect(addr).await.unwrap();
    let mut f = Framed::new(s, FramingConfig::default());
    handshake(
        &mut f,
        &overlay_hello(Services::AGGREGATOR),
        ConnKind::Clearnet,
        &HandshakeOptions::default(),
    )
    .await
    .unwrap();
    let mut raw = f.into_inner();
    let len = OverlayType::Node.max_len() + 1;
    let mut head = len.to_le_bytes().to_vec();
    head.push(OverlayType::Node.as_u8());
    raw.write_all(&head).await.unwrap();
    raw.flush().await.unwrap();
    let mut f = Framed::new(raw, FramingConfig::default());
    let r = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match f.read_frame().await {
                // Status / GetPeers sent on connect may arrive first.
                Ok(p) => assert!(OverlayMessage::decode(&p).is_ok()),
                Err(e) => return e,
            }
        }
    })
    .await;
    assert!(r.is_ok(), "oversize frame did not close the connection");
    // Banned: the next connection is dropped before the Hello exchange completes.
    let s = overlay_transport().connect(addr).await;
    if let Ok(s) = s {
        let mut f = Framed::new(s, FramingConfig::default());
        let h = handshake(
            &mut f,
            &overlay_hello(Services::AGGREGATOR),
            ConnKind::Clearnet,
            &HandshakeOptions {
                timeout: Duration::from_secs(5),
                ..HandshakeOptions::default()
            },
        )
        .await;
        assert!(h.is_err(), "banned peer completed the handshake");
    }
    node.shutdown().await;
}

/// A SOCKS5 proxy (no authentication, `CONNECT` to a domain name only) standing in for Tor:
/// `onion` is an onion service whose local Tor daemon forwards to `service` with Tor's PROXY
/// header (`HiddenServiceExportCircuitID haproxy`), each connection on a new circuit; any other
/// target is refused.
async fn fake_tor_proxy(onion: &'static str, service: SocketAddr) -> SocketAddr {
    let l = tokio::net::TcpListener::bind(localhost()).await.unwrap();
    let addr = l.local_addr().unwrap();
    let circuits = Arc::new(std::sync::atomic::AtomicU32::new(1));
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let circuits = Arc::clone(&circuits);
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                s.read_exact(&mut head).await.ok()?;
                let mut methods = vec![0u8; usize::from(head[1])];
                s.read_exact(&mut methods).await.ok()?;
                s.write_all(&[5, 0]).await.ok()?;
                let mut req = [0u8; 5];
                s.read_exact(&mut req).await.ok()?;
                if req[..4] != [5, 1, 0, 3] {
                    return None;
                }
                let mut host = vec![0u8; usize::from(req[4]) + 2];
                s.read_exact(&mut host).await.ok()?;
                if &host[..host.len() - 2] != onion.as_bytes() {
                    s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                    return None;
                }
                let mut up = tokio::net::TcpStream::connect(service).await.ok()?;
                let c = circuits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let header = format!(
                    "PROXY TCP6 fc00:dead:beef:4dad::{:x}:{:x} ::1 {} 1234\r\n",
                    c >> 16,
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
    addr
}

/// A raw overlay peer on `stream` (a connection of kind `kind`), after the `Hello` exchange.
async fn raw_overlay(stream: PeerStream, kind: ConnKind) -> Framed<PeerStream> {
    let mut f = Framed::new(stream, FramingConfig::default());
    handshake(
        &mut f,
        &overlay_hello(Services::AGGREGATOR),
        kind,
        &HandshakeOptions::default(),
    )
    .await
    .unwrap();
    f
}

/// Sends `GetPeers` and returns the `Peers` reply (skipping other messages).
async fn peers_reply(f: &mut Framed<PeerStream>) -> Vec<PeerAddr> {
    f.write_frame(&OverlayMessage::GetPeers.encode())
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            let p = f.read_frame().await.unwrap();
            if let Ok(OverlayMessage::Peers(a)) = OverlayMessage::decode(&p) {
                return a;
            }
        }
    })
    .await
    .expect("no Peers reply")
}

async fn book_len(n: &OverlayHandle) -> usize {
    n.status().await.unwrap().book
}

/// D138: an overlay participant reaches another one by its onion address through the Tor
/// proxy, and the other accepts it on its onion service's listener (per Tor circuit, D137).
/// Onion addresses travel only over Tor: over Tor a participant advertises its onion address
/// (first) and never its clearnet one; over clearnet it advertises its clearnet address and no
/// onion address at all, and an onion address received over clearnet is ignored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn onion_peers_through_tor_and_onion_address_rules() {
    const ONION_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
    const ONION_X: &str = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx.onion:5";
    let onion_a = PeerAddr::Anon(AnonAddress::new(&format!("{ONION_A}:1234")).unwrap());
    let shared = Shared(Arc::new(Node::default()));
    let mut a_cfg = config(0, vec![]);
    a_cfg.onion_listen = Some(localhost());
    a_cfg.onion_circuit_ids = true;
    a_cfg.onion_address = Some(AnonAddress::new(&format!("{ONION_A}:1234")).unwrap());
    let a = spawn(a_cfg, backends(&shared)).await.unwrap();
    let a_clear = peer_addr(a.local_addr().unwrap());
    let proxy = fake_tor_proxy(ONION_A, a.onion_addr().unwrap()).await;

    // B has no listener and knows A only by its onion address.
    let mut b_cfg = config(1, vec![]);
    b_cfg.listen = None;
    b_cfg.peers = vec![onion_a.clone()];
    b_cfg.socks5 = Some(proxy);
    let b = spawn(b_cfg, backends(&shared)).await.unwrap();
    let mut connected = false;
    for _ in 0..200 {
        if a.status().await.unwrap().peers >= 1 && b.status().await.unwrap().peers >= 1 {
            connected = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(connected, "B did not reach A through the Tor proxy");

    // Over Tor: A's onion address first, never its clearnet address.
    let s = overlay_transport()
        .connect_via_socks5(proxy, (ONION_A, 1234))
        .await
        .unwrap();
    let mut tor = raw_overlay(s, ConnKind::Tor).await;
    let got = peers_reply(&mut tor).await;
    assert_eq!(got.first(), Some(&onion_a), "{got:?}");
    assert!(!got.contains(&a_clear), "{got:?}");

    // Over clearnet: A's clearnet address, no onion address.
    let s = overlay_transport()
        .connect(a.local_addr().unwrap())
        .await
        .unwrap();
    let mut clear = raw_overlay(s, ConnKind::Clearnet).await;
    let got = peers_reply(&mut clear).await;
    assert_eq!(got.first(), Some(&a_clear), "{got:?}");
    assert!(
        got.iter().all(|x| !matches!(x, PeerAddr::Anon(_))),
        "{got:?}"
    );

    // A asked us for peers when we connected: over clearnet, the onion address of our reply is
    // ignored and the IP address learned.
    let before = book_len(&a).await;
    let ip = peer_addr(SocketAddr::from(([127, 0, 0, 1], 9)));
    let reply = OverlayMessage::Peers(vec![PeerAddr::Anon(AnonAddress::new(ONION_X).unwrap()), ip]);
    clear.write_frame(&reply.encode()).await.unwrap();
    let mut learned = false;
    for _ in 0..100 {
        if book_len(&a).await > before {
            learned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(learned, "the IP address was not learned");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        book_len(&a).await,
        before + 1,
        "the onion address was learned"
    );
    drop((tor, clear));
    b.shutdown().await;
    a.shutdown().await;
}

/// D137 for the overlay: the onion listener trusts Tor's PROXY header, so circuit ids need a
/// loopback address, and a connection without the header is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlay_onion_listener_needs_tor_header() {
    let shared = Shared(Arc::new(Node::default()));
    let mut cfg = config(0, vec![]);
    cfg.onion_listen = Some(SocketAddr::from(([0, 0, 0, 0], 0)));
    cfg.onion_circuit_ids = true;
    assert!(spawn(cfg, backends(&shared)).await.is_err());
    let mut cfg = config(0, vec![]);
    cfg.onion_listen = Some(localhost());
    cfg.onion_circuit_ids = true;
    let node = spawn(cfg, backends(&shared)).await.unwrap();
    let r = tokio::time::timeout(
        Duration::from_secs(10),
        overlay_transport().connect(node.onion_addr().unwrap()),
    )
    .await
    .expect("refused in time");
    assert!(r.is_err(), "a connection without Tor's header was accepted");
    node.shutdown().await;
}

/// Owner decision 2026-11-15 (06 §6.10.1, as kradod's `--onion-address`): an own overlay onion
/// address needs Tor's circuit ids on the onion listener; a participant refuses to start
/// without them, and starts with them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_own_onion_address_needs_circuit_ids() {
    const ONION: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccc.onion:1234";
    let shared = Shared(Arc::new(Node::default()));
    let mut cfg = config(0, vec![]);
    cfg.onion_listen = Some(localhost());
    cfg.onion_address = Some(AnonAddress::new(ONION).unwrap());
    assert!(
        spawn(cfg.clone(), backends(&shared)).await.is_err(),
        "an own onion address without circuit ids was accepted"
    );
    cfg.onion_circuit_ids = true;
    let node = spawn(cfg, backends(&shared)).await.unwrap();
    node.shutdown().await;
}

/// D185 (regression): an IP address planted through a participant's onion service is never
/// served over clearnet. Before, the overlay kept one address book: an attacker connected over
/// Tor answered the participant's `GetPeers` with a marker IP address and then saw it in the
/// participant's `Peers` reply over clearnet, linking the onion service to the IP address.
/// Addresses of the connection's zone are still learned and served in that zone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_address_planted_over_tor_is_not_served_over_clearnet() {
    const ONION_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion";
    const ONION_M: &str = "mmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmmm.onion:7";
    let shared = Shared(Arc::new(Node::default()));
    let mut a_cfg = config(0, vec![]);
    a_cfg.onion_listen = Some(localhost());
    a_cfg.onion_circuit_ids = true;
    a_cfg.onion_address = Some(AnonAddress::new(&format!("{ONION_A}:1234")).unwrap());
    let a = spawn(a_cfg, backends(&shared)).await.unwrap();
    let proxy = fake_tor_proxy(ONION_A, a.onion_addr().unwrap()).await;

    // The attacker, over Tor: A asks it for peers on connect; it answers with an IP marker and
    // an onion address.
    let ip_marker = peer_addr(SocketAddr::from(([127, 0, 0, 77], 7777)));
    let onion_marker = PeerAddr::Anon(AnonAddress::new(ONION_M).unwrap());
    let before = book_len(&a).await;
    let s = overlay_transport()
        .connect_via_socks5(proxy, (ONION_A, 1234))
        .await
        .unwrap();
    let mut tor = raw_overlay(s, ConnKind::Tor).await;
    let plant = OverlayMessage::Peers(vec![ip_marker.clone(), onion_marker.clone()]);
    tor.write_frame(&plant.encode()).await.unwrap();
    let mut learned = false;
    for _ in 0..100 {
        if book_len(&a).await > before {
            learned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(learned, "nothing was learned over Tor");
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Over clearnet the marker never comes back.
    let s = overlay_transport()
        .connect(a.local_addr().unwrap())
        .await
        .unwrap();
    let mut clear = raw_overlay(s, ConnKind::Clearnet).await;
    let got = peers_reply(&mut clear).await;
    assert!(
        !got.contains(&ip_marker),
        "marker served over clearnet: {got:?}"
    );
    assert!(
        got.iter().all(|x| !matches!(x, PeerAddr::Anon(_))),
        "{got:?}"
    );
    assert_eq!(
        book_len(&a).await,
        before + 1,
        "the IP marker was learned over Tor"
    );
    // Over Tor the onion address learned there is served (in its zone).
    let s = overlay_transport()
        .connect_via_socks5(proxy, (ONION_A, 1234))
        .await
        .unwrap();
    let mut tor2 = raw_overlay(s, ConnKind::Tor).await;
    let got = peers_reply(&mut tor2).await;
    assert!(got.contains(&onion_marker), "{got:?}");
    assert!(!got.contains(&ip_marker), "{got:?}");
    drop((tor, tor2, clear));
    a.shutdown().await;
}

/// D185 (seeds, as the node's D178): a participant without peers asks a seed for addresses and
/// disconnects; it then connects to the learned participant, never keeps the seed as a peer and
/// never enters it in its address book.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_seed_is_asked_for_addresses_and_left() {
    let shared = Shared(Arc::new(Node::default()));
    let config = |i: usize, peers: Vec<SocketAddr>| OverlayConfig {
        ban_by_address: false,
        ..config(i, peers)
    };
    // The seed learns C when C connects to it (C lists its own address first in its reply; a
    // participant never hands out its outbound peers, so C must be inbound to the seed).
    let seed = spawn(config(1, vec![]), backends(&shared)).await.unwrap();
    let seed_addr = peer_addr(seed.local_addr().unwrap());
    let c = spawn(
        config(0, vec![seed.local_addr().unwrap()]),
        backends(&shared),
    )
    .await
    .unwrap();
    let mut known = false;
    for _ in 0..200 {
        if book_len(&seed).await >= 1 {
            known = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(known, "the seed did not learn C");

    let mut b_cfg = config(2, vec![]);
    b_cfg.seeds = vec![seed_addr.clone()];
    b_cfg.seed_interval = Duration::from_millis(200);
    let b = spawn(b_cfg, backends(&shared)).await.unwrap();
    // B learns C from the seed and connects to it.
    let mut joined = false;
    for _ in 0..300 {
        if c.status().await.unwrap().peers >= 2 && b.status().await.unwrap().peers >= 1 {
            joined = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(joined, "B did not reach C through the seed");
    // The seed connection is closed and the seed never became B's peer or book entry.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        b.status().await.unwrap().peers,
        1,
        "B kept the seed as a peer"
    );
    assert_eq!(seed.status().await.unwrap().peers, 1, "the seed kept B");
    assert_eq!(book_len(&b).await, 1, "the seed entered B's book");
    for n in [b, seed, c] {
        n.shutdown().await;
    }
}
