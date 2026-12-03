//! Network zones on the pool overlay (06 §6.12.6 **Network zones**, D196; as the aggregator
//! overlay's D185 tests): a node on clearnet and on Tor at once (a devnet) keeps one TLS key,
//! address book and advertised address per zone, never serves an address learned in one zone in
//! the other, and shows its own shares in its home zone (Tor) only until another node has
//! built on them. Onion services are simulated by a fake Tor SOCKS5 proxy that forwards
//! `.onion` names to local onion listeners (bound to port 0, read back).

mod devnet;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use devnet::*;
use kd_p2p::AnonAddress;
use kd_p2p::framing::{FrameWriter, Framed, FramingConfig};
use kd_p2p::handshake::{ConnKind, HandshakeOptions, Hello, Services, handshake};
use kd_p2p::message::PeerAddr;
use kd_p2p::transport::{PeerStream, Transport, TransportConfig};
use kd_p2pool::codec::{PoolMessage, PoolSizePolicy};
use kd_p2pool::main_rpc::MainRpc;
use kd_p2pool::net::peer_addr;
use kd_p2pool::share::Id;
use kd_p2pool::zone::Zone;
use ruint::aliases::U256;
use tokio::io::{AsyncReadExt, AsyncWriteExt, WriteHalf};

/// Onion port of the simulated services.
const ONION_PORT: u16 = 18_485;

fn pd(b: u8) -> [u8; 32] {
    [b & 0x3f; 32]
}

/// A 56-character onion host of letter `c`.
fn onion_host(c: char) -> String {
    format!("{}.onion", c.to_string().repeat(56))
}

fn onion(c: char, port: u16) -> AnonAddress {
    AnonAddress::new(&format!("{}:{port}", onion_host(c))).expect("onion address")
}

/// Onion host → local onion listener.
type OnionMap = Arc<Mutex<HashMap<String, SocketAddr>>>;

/// A fake Tor SOCKS5 proxy (with or without RFC 1929 authentication, as `kd-p2p` isolates
/// circuits by credentials) that connects `.onion` names found in `map` to their listener,
/// IPv4 literals directly (a Tor exit), and refuses everything else.
async fn fake_tor_proxy(map: OnionMap) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = l.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let map = Arc::clone(&map);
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
                    s.write_all(&[1, 0]).await.ok()?;
                } else {
                    s.write_all(&[5, 0]).await.ok()?;
                }
                let mut req = [0u8; 4];
                s.read_exact(&mut req).await.ok()?;
                let target = match req {
                    [5, 1, 0, 3] => {
                        let mut len = [0u8; 1];
                        s.read_exact(&mut len).await.ok()?;
                        let mut host = vec![0u8; usize::from(len[0]) + 2];
                        s.read_exact(&mut host).await.ok()?;
                        let name = String::from_utf8(host[..host.len() - 2].to_vec()).ok()?;
                        map.lock().expect("map").get(&name).copied()
                    }
                    [5, 1, 0, 1] => {
                        // An IP address: the exit connects to it.
                        let mut a = [0u8; 6];
                        s.read_exact(&mut a).await.ok()?;
                        let ip = std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3]);
                        Some(SocketAddr::from((ip, u16::from_be_bytes([a[4], a[5]]))))
                    }
                    _ => return None,
                };
                let Some(target) = target else {
                    s.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                    return None;
                };
                let mut up = tokio::net::TcpStream::connect(target).await.ok()?;
                s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.ok()?;
                tokio::io::copy_bidirectional(&mut s, &mut up).await.ok()?;
                Some(())
            });
        }
    });
    addr
}

fn transport() -> Transport {
    Transport::with_config(TransportConfig {
        alpn: kd_p2pool::net::ALPN,
        ..TransportConfig::default()
    })
    .expect("transport")
}

/// A raw pool peer on `stream`, after the `Hello` exchange.
async fn raw_peer(stream: PeerStream, consensus_id: [u8; 32]) -> Framed<PeerStream> {
    raw_peer_hello(stream, consensus_id).await.0
}

/// [`raw_peer`], also returning the height in the node's `Hello`.
async fn raw_peer_hello(stream: PeerStream, consensus_id: [u8; 32]) -> (Framed<PeerStream>, u64) {
    let kind = ConnKind::of_remote(stream.remote());
    let mut framed = Framed::new(stream, FramingConfig::default());
    let hello = Hello {
        network_id: consensus_id,
        protocol_version: kd_p2pool::net::PROTOCOL_VERSION,
        best_height: 0,
        services: Services::P2POOL,
        anon_address: None,
    };
    let options = HandshakeOptions {
        min_protocol_version: kd_p2pool::net::PROTOCOL_VERSION,
        ..HandshakeOptions::default()
    };
    let o = handshake(&mut framed, &hello, kind, &options)
        .await
        .expect("handshake");
    (framed, o.peer.best_height)
}

/// A raw peer over clearnet (directly to `addr`).
async fn clearnet_peer(addr: SocketAddr, cid: [u8; 32]) -> Framed<PeerStream> {
    raw_peer(transport().connect(addr).await.expect("connect"), cid).await
}

/// A raw peer over Tor (through `proxy` to `host`).
async fn tor_peer(proxy: SocketAddr, host: &str, cid: [u8; 32]) -> Framed<PeerStream> {
    let s = transport()
        .connect_via_socks5(proxy, (host, ONION_PORT))
        .await
        .expect("connect through the proxy");
    raw_peer(s, cid).await
}

/// The next message matching `want` (others skipped); `None` on close or after 10 s.
async fn next_of(
    f: &mut Framed<PeerStream>,
    want: fn(&PoolMessage) -> bool,
) -> Option<PoolMessage> {
    let end = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let r = tokio::time::timeout_at(end, f.read_frame_with(&PoolSizePolicy))
            .await
            .ok()?;
        let m = PoolMessage::decode(&r.ok()?).expect("valid message");
        if want(&m) {
            return Some(m);
        }
    }
}

/// Sends `GetPeers` and returns the `Peers` reply.
async fn peers_reply(f: &mut Framed<PeerStream>) -> Vec<PeerAddr> {
    f.write_frame(&PoolMessage::GetPeers.encode())
        .await
        .expect("send");
    match next_of(f, |m| matches!(m, PoolMessage::Peers(_))).await {
        Some(PoolMessage::Peers(a)) => a,
        other => panic!("expected Peers, got {other:?}"),
    }
}

/// Waits for the node's `GetPeers` and answers it with `addrs` (planting them).
async fn plant(f: &mut Framed<PeerStream>, addrs: Vec<PeerAddr>) {
    assert!(
        next_of(f, |m| matches!(m, PoolMessage::GetPeers))
            .await
            .is_some(),
        "the node asks for peers"
    );
    f.write_frame(&PoolMessage::Peers(addrs).encode())
        .await
        .expect("send");
}

async fn wait_book(n: &PoolNode, zone: Zone, len: usize) -> bool {
    for _ in 0..200 {
        if n.net.book_len(zone).await == len {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// D196 (as D185): an address planted over Tor is never served over clearnet and vice versa;
/// each zone's `Peers` reply names only that zone's own address; the clearnet and onion
/// listeners present different TLS keys. Before, the pool overlay kept one address book (and
/// on a devnet learned IP addresses over Tor), so that a marker planted through the onion
/// service came back over clearnet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn an_address_planted_over_tor_is_not_served_over_clearnet() {
    let (url, _node, _rpc) = daemon(U256::MAX >> 24).await;
    let a = pool_node_with(&url, test_chain(), pd(1), vec![], None, |_, n| {
        n.onion_listen = Some("127.0.0.1:0".parse().expect("addr"));
        n.onion_address = Some(onion('a', ONION_PORT));
    })
    .await;
    let map: OnionMap = Arc::default();
    map.lock()
        .expect("map")
        .insert(onion_host('a'), a.net.onion_addr().expect("onion listener"));
    let proxy = fake_tor_proxy(Arc::clone(&map)).await;
    let cid = a.pool.consensus_id();
    let a_clear = a.net.local_addr().expect("clearnet listener");
    let own_ip = peer_addr(a_clear);
    let own_onion = PeerAddr::Anon(onion('a', ONION_PORT));

    // One TLS key per listener: the two identities present different certificates.
    let s1 = transport().connect(a_clear).await.expect("connect");
    let s2 = transport()
        .connect_via_socks5(proxy, (onion_host('a').as_str(), ONION_PORT))
        .await
        .expect("connect");
    let c1 = s1.peer_certificates().expect("certificate").to_vec();
    let c2 = s2.peer_certificates().expect("certificate").to_vec();
    assert_ne!(c1, c2, "the clearnet and onion listeners share a key");
    drop((s1, s2));

    // Plant over Tor an IP marker and an onion marker.
    let ip_marker = peer_addr(SocketAddr::from(([127, 0, 0, 77], 1)));
    let onion_marker = PeerAddr::Anon(onion('m', 7));
    let mut tor = tor_peer(proxy, &onion_host('a'), cid).await;
    plant(&mut tor, vec![ip_marker.clone(), onion_marker.clone()]).await;
    assert!(wait_book(&a, Zone::Tor, 1).await, "onion marker learned");
    // Plant over clearnet another IP marker and onion marker.
    let ip_marker2 = peer_addr(SocketAddr::from(([127, 0, 0, 78], 1)));
    let onion_marker2 = PeerAddr::Anon(onion('n', 7));
    let mut clear = clearnet_peer(a_clear, cid).await;
    plant(&mut clear, vec![ip_marker2.clone(), onion_marker2.clone()]).await;
    assert!(wait_book(&a, Zone::Clearnet, 1).await, "IP marker learned");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(a.net.book_len(Zone::Tor).await, 1, "IP over Tor ignored");
    assert_eq!(
        a.net.book_len(Zone::Clearnet).await,
        1,
        "onion over clearnet ignored"
    );

    // Over clearnet: the own clearnet address first, the clearnet marker; nothing of Tor.
    let mut clear2 = clearnet_peer(a_clear, cid).await;
    let got = peers_reply(&mut clear2).await;
    assert_eq!(got.first(), Some(&own_ip), "{got:?}");
    assert!(got.contains(&ip_marker2), "{got:?}");
    assert!(
        !got.contains(&ip_marker),
        "Tor marker over clearnet: {got:?}"
    );
    assert!(
        got.iter().all(|x| !matches!(x, PeerAddr::Anon(_))),
        "{got:?}"
    );
    // Over Tor: the own onion address first, the onion marker; nothing of clearnet.
    let mut tor2 = tor_peer(proxy, &onion_host('a'), cid).await;
    let got = peers_reply(&mut tor2).await;
    assert_eq!(got.first(), Some(&own_onion), "{got:?}");
    assert!(got.contains(&onion_marker), "{got:?}");
    assert!(!got.contains(&onion_marker2), "{got:?}");
    assert!(
        got.iter().all(|x| matches!(x, PeerAddr::Anon(_))),
        "clearnet address over Tor: {got:?}"
    );
    drop((tor, tor2, clear, clear2));
    a.net.shutdown().await;
    a.runner.abort();
}

/// Messages a raw peer received, collected in the background.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<PoolMessage>>>);

impl Log {
    /// `true` if any message so far names `id` (a pushed share, a tip, a chain or a reply).
    fn names(&self, id: &Id) -> bool {
        self.0.lock().expect("log").iter().any(|m| match m {
            PoolMessage::Share { share, .. } => share.id() == *id,
            PoolMessage::PoolTip { tip, .. } => tip == id,
            PoolMessage::ShareChain(ids) => ids.contains(id),
            PoolMessage::ShareTxs { share, .. } => share == id,
            _ => false,
        })
    }

    /// Waits for a message matching `f` that arrived after the first `from` messages.
    async fn wait(&self, from: usize, f: impl Fn(&PoolMessage) -> bool) -> Option<PoolMessage> {
        for _ in 0..200 {
            if let Some(m) = self.0.lock().expect("log").iter().skip(from).find(|m| f(m)) {
                return Some(m.clone());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        None
    }

    fn len(&self) -> usize {
        self.0.lock().expect("log").len()
    }
}

/// A raw peer whose received messages go to a [`Log`]; returns the writer.
fn observe(f: Framed<PeerStream>) -> (FrameWriter<WriteHalf<PeerStream>>, Log) {
    let (mut reader, writer) = f.split();
    let log = Log::default();
    let l = log.clone();
    tokio::spawn(async move {
        while let Ok(p) = reader.read_frame_with(&PoolSizePolicy).await {
            let m = PoolMessage::decode(&p).expect("valid message");
            l.0.lock().expect("log").push(m);
        }
    });
    (writer, log)
}

/// Builds a template on the pool's current tip and mines one share on it.
async fn mine_on_tip(n: &PoolNode, url: &str, nonce: u64) -> Id {
    let info = MainRpc::new(url, Duration::from_secs(30))
        .expect("rpc")
        .info()
        .await
        .expect("info");
    n.pool.build_template(info).await.expect("template");
    let o = mine_one(&n.pool, nonce).await.expect("mined");
    assert!(o.contains("share"), "{o}");
    n.pool.tip().expect("tip").0
}

/// A share push does not substitute for the separate tip announcement (06 §6.12.7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pushed_share_does_not_suppress_pool_tip() {
    let (url, _node, _rpc) = daemon(U256::MAX >> 24).await;
    let a = pool_node(&url, test_chain(), pd(3), vec![], None).await;
    let listen = a.net.local_addr().expect("clearnet listener");
    let (_writer, log) = observe(clearnet_peer(listen, a.pool.consensus_id()).await);
    tokio::time::timeout(Duration::from_secs(10), async {
        while a.net.peer_count().await == 0 {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("observer ready");
    let id = mine_on_tip(&a, &url, 0).await;
    assert!(
        log.wait(
            0,
            |m| matches!(m, PoolMessage::Share { share, .. } if share.id() == id)
        )
        .await
        .is_some(),
        "ordinary live share push"
    );
    assert!(
        log.wait(
            0,
            |m| matches!(m, PoolMessage::PoolTip { tip, .. } if *tip == id)
        )
        .await
        .is_some(),
        "tip announcement is independent of the push"
    );
    a.net.shutdown().await;
    a.runner.abort();
}

/// D196: a node whose home zone is Tor pushes its own share to its onion peers only; over
/// clearnet it neither pushes nor announces it and answers `GetShares`, `GetShareTxs` and
/// `GetShareChain` for it as for an unknown share, while shares of others flow between the
/// zones. Once an onion peer builds on it (the share has been propagated by others) it is an
/// ordinary share: the clearnet peers get the chain and it is served there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn own_shares_are_originated_in_the_home_zone_only() {
    let (url, _node, _rpc) = daemon(U256::MAX >> 24).await;
    let params = test_chain();
    // A: on clearnet and on Tor (an onion service: home zone Tor).
    let a = pool_node_with(&url, params.clone(), pd(1), vec![], None, |_, n| {
        n.onion_listen = Some("127.0.0.1:0".parse().expect("addr"));
        n.onion_address = Some(onion('a', ONION_PORT));
    })
    .await;
    let map: OnionMap = Arc::default();
    map.lock()
        .expect("map")
        .insert(onion_host('a'), a.net.onion_addr().expect("onion listener"));
    let proxy = fake_tor_proxy(Arc::clone(&map)).await;
    let a_clear = a.net.local_addr().expect("clearnet listener");
    // T: Tor only, dials A's onion service through the proxy.
    let t = pool_node_with(&url, params.clone(), pd(2), vec![], None, |_, n| {
        n.listen = None;
        n.socks5 = Some(proxy);
        n.peers = vec![PeerAddr::Anon(onion('a', ONION_PORT))];
    })
    .await;
    // B: clearnet only.
    let b = pool_node(&url, params.clone(), pd(3), vec![a_clear], None).await;
    let nodes = [&a, &t, &b];
    assert!(
        wait_for(30, || nodes
            .iter()
            .all(|p| p.pool.current_template().is_some()))
        .await,
        "templates"
    );
    for p in [&t, &b] {
        let mut ok = false;
        for _ in 0..200 {
            if p.net.peer_count().await >= 1 {
                ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ok, "overlay connected");
    }
    // C: a raw clearnet peer of A that records what A tells it.
    let (mut c, log) = observe(clearnet_peer(a_clear, a.pool.consensus_id()).await);

    // T's share reaches A over Tor and flows on to the clearnet zone (one share chain).
    let s0 = mine_on_tip(&t, &url, 0).await;
    assert!(
        wait_for(30, || a.pool.tip().map(|x| x.0) == Some(s0)
            && b.pool.tip().map(|x| x.0) == Some(s0))
        .await,
        "a share of another node crosses the zones"
    );
    assert!(!a.pool.is_unpropagated_own(&s0));
    assert!(
        log.wait(
            0,
            |m| matches!(m, PoolMessage::Share { share, .. } if share.id() == s0)
        )
        .await
        .is_some(),
        "pushed to the clearnet zone"
    );

    // A's own share: to T (home zone) only.
    let s1 = mine_on_tip(&a, &url, 1_000_003).await;
    assert_eq!(a.pool.share(&s1).expect("stored").side.parent, s0);
    assert!(a.pool.is_unpropagated_own(&s1));
    assert!(
        wait_for(30, || t.pool.tip().map(|x| x.0) == Some(s1)).await,
        "the own share reaches the home zone"
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        b.pool.tip().map(|x| x.0),
        Some(s0),
        "pushed or announced in the clearnet zone"
    );
    assert!(b.pool.share(&s1).is_none());
    assert!(!log.names(&s1), "named to a clearnet peer");
    // Asked for over clearnet: as an unknown share.
    let n = log.len();
    c.write_frame(&PoolMessage::GetShares(vec![s1, s0]).encode())
        .await
        .expect("send");
    assert_eq!(
        log.wait(n, |m| matches!(m, PoolMessage::NotFound(_))).await,
        Some(PoolMessage::NotFound(vec![s1]))
    );
    assert!(
        log.wait(
            n,
            |m| matches!(m, PoolMessage::Share { share, .. } if share.id() == s0)
        )
        .await
        .is_some(),
        "a share of another node is served"
    );
    let n = log.len();
    c.write_frame(
        &PoolMessage::GetShareTxs {
            share: s1,
            indexes: vec![0],
        }
        .encode(),
    )
    .await
    .expect("send");
    assert_eq!(
        log.wait(n, |m| matches!(m, PoolMessage::NotFound(_))).await,
        Some(PoolMessage::NotFound(vec![s1]))
    );
    let n = log.len();
    c.write_frame(&PoolMessage::GetShareChain { from: s1, max: 16 }.encode())
        .await
        .expect("send");
    assert_eq!(
        log.wait(n, |m| matches!(m, PoolMessage::ShareChain(_)))
            .await,
        Some(PoolMessage::ShareChain(Vec::new()))
    );
    assert!(!log.names(&s1), "named to a clearnet peer");

    // H1 of the review: a tip announced over clearnet with more work than the visible tip but
    // less than the hidden one still makes A sync (it is judged against the zone's tip).
    let cum = |id: &Id| a.pool.share(id).expect("stored").side.cum_difficulty;
    let (cum0, cum1) = (cum(&s0), cum(&s1));
    assert!(cum0 + 1 < cum1);
    let probe = [0x5a; 32];
    let n = log.len();
    c.write_frame(
        &PoolMessage::PoolTip {
            tip: probe,
            side_height: 1,
            cum_difficulty: cum0 + 1,
        }
        .encode(),
    )
    .await
    .expect("send");
    assert!(
        log.wait(
            n,
            |m| matches!(m, PoolMessage::GetShareChain { from, .. } if *from == [0x5a; 32])
        )
        .await
        .is_some(),
        "the probe was answered differently from a node without hidden shares"
    );
    c.write_frame(&PoolMessage::ShareChain(Vec::new()).encode())
        .await
        .expect("send");
    assert!(!log.names(&s1), "named to a clearnet peer");

    // T builds on the own share: a validated share of another node names it, so it is
    // ordinary now and pushed to the clearnet zone as a newly stored share (H2).
    let n = log.len();
    let s2 = mine_on_tip(&t, &url, 2_000_003).await;
    assert_eq!(t.pool.share(&s2).expect("stored").side.parent, s1);
    assert!(
        wait_for(30, || a.pool.tip().map(|x| x.0) == Some(s2)).await,
        "A stores T's share"
    );
    assert!(!a.pool.is_unpropagated_own(&s1));
    assert_eq!(a.pool.unpropagated_own(), 0);
    assert!(
        log.wait(
            n,
            |m| matches!(m, PoolMessage::Share { share, .. } if share.id() == s1)
        )
        .await
        .is_some(),
        "the former own share is pushed, not only announced"
    );
    assert!(
        wait_for(30, || b.pool.tip().map(|x| x.0) == Some(s2)).await,
        "the clearnet zone syncs the chain through the former own share"
    );
    assert!(b.pool.share(&s1).is_some());
    let n = log.len();
    c.write_frame(&PoolMessage::GetShares(vec![s1]).encode())
        .await
        .expect("send");
    assert!(
        log.wait(
            n,
            |m| matches!(m, PoolMessage::Share { share, .. } if share.id() == s1)
        )
        .await
        .is_some(),
        "served over clearnet once propagated"
    );
    drop(c);
    for p in [a, t, b] {
        p.net.shutdown().await;
        p.runner.abort();
    }
}

/// The node `A` of the following tests: on clearnet and on Tor (an onion service at
/// `onion('a')`: home zone Tor), with `tweak` applied.
async fn zoned_node(
    url: &str,
    map: &OnionMap,
    data_dir: Option<std::path::PathBuf>,
    tweak: impl FnOnce(&mut kd_p2pool::net::NetConfig),
) -> PoolNode {
    let a = pool_node_with(url, test_chain(), pd(1), vec![], data_dir, |_, n| {
        n.onion_listen = Some("127.0.0.1:0".parse().expect("addr"));
        n.onion_address = Some(onion('a', ONION_PORT));
        tweak(n);
    })
    .await;
    map.lock()
        .expect("map")
        .insert(onion_host('a'), a.net.onion_addr().expect("onion listener"));
    a
}

/// D196 as amended (M2): an own share sent back by a home-zone peer stays hidden (the node sent
/// it there itself); a byte-equal copy from a peer outside the home zone propagates it, and it
/// is then pushed to the other peers of that zone (H2). The record of the unpropagated own
/// shares survives a restart (L1): the echoed share stays visible, a newer own share stays
/// hidden (the guess from the chain would hide both). `Hello` carries height 0 in both zones
/// (H3).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn echoes_and_restarts() {
    let (url, _node, _rpc) = daemon(U256::MAX >> 24).await;
    let dir = tempfile::tempdir().expect("dir");
    let map: OnionMap = Arc::default();
    let proxy = fake_tor_proxy(Arc::clone(&map)).await;
    let a = zoned_node(&url, &map, Some(dir.path().to_path_buf()), |_| {}).await;
    let cid = a.pool.consensus_id();
    let a_clear = a.net.local_addr().expect("clearnet listener");
    assert!(
        wait_for(30, || a.pool.current_template().is_some()).await,
        "template"
    );
    // R: a raw onion peer (home zone); C1 sends the echo, C2 observes (clearnet).
    let s = transport()
        .connect_via_socks5(proxy, (onion_host('a').as_str(), ONION_PORT))
        .await
        .expect("connect");
    let (r, h_tor) = raw_peer_hello(s, cid).await;
    let (mut r, r_log) = observe(r);
    let (c1, _) = raw_peer_hello(transport().connect(a_clear).await.expect("c"), cid).await;
    let (mut c1, _c1_log) = observe(c1);
    let (c2, h_clear) = raw_peer_hello(transport().connect(a_clear).await.expect("c"), cid).await;
    let (_c2w, c2_log) = observe(c2);

    let s1 = mine_on_tip(&a, &url, 0).await;
    assert!(a.pool.is_unpropagated_own(&s1));
    let pushed = r_log
        .wait(
            0,
            |m| matches!(m, PoolMessage::Share { share, .. } if share.id() == s1),
        )
        .await
        .expect("pushed to the home zone");
    let PoolMessage::Share { share: full, .. } = pushed else {
        unreachable!()
    };
    // H3: the same height (0) in both zones, also once the chain has shares.
    let (_, h_late) = raw_peer_hello(transport().connect(a_clear).await.expect("c"), cid).await;
    assert_eq!((h_tor, h_clear, h_late), (0, 0, 0));

    // The echo from the home zone does not count.
    r.write_frame(
        &PoolMessage::Share {
            pruned: false,
            share: full.clone(),
        }
        .encode(),
    )
    .await
    .expect("send");
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(a.pool.is_unpropagated_own(&s1), "a home-zone echo counted");
    assert!(!c2_log.names(&s1));

    // The echo from outside the home zone: propagated, pushed to C2 (not back to C1).
    c1.write_frame(
        &PoolMessage::Share {
            pruned: false,
            share: full.clone(),
        }
        .encode(),
    )
    .await
    .expect("send");
    assert!(
        wait_for(10, || !a.pool.is_unpropagated_own(&s1)).await,
        "an echo from the other zone did not count"
    );
    assert!(
        c2_log
            .wait(
                0,
                |m| matches!(m, PoolMessage::Share { share, .. } if share.id() == s1)
            )
            .await
            .is_some(),
        "pushed to the clearnet zone"
    );

    // A newer own share, hidden; then a restart from the same data directory.
    let s2 = mine_on_tip(&a, &url, 1_000_003).await;
    assert!(a.pool.is_unpropagated_own(&s2));
    drop((r, c1, _c2w));
    a.net.shutdown().await;
    a.runner.abort();
    drop(a.pool);
    let a = zoned_node(&url, &map, Some(dir.path().to_path_buf()), |_| {}).await;
    assert_eq!(a.pool.tip().map(|t| t.0), Some(s2), "chain reloaded");
    assert!(
        !a.pool.is_unpropagated_own(&s1),
        "propagated before the restart"
    );
    assert!(a.pool.is_unpropagated_own(&s2), "hidden before the restart");
    let (c3, _) = raw_peer_hello(
        transport()
            .connect(a.net.local_addr().expect("clearnet listener"))
            .await
            .expect("c"),
        cid,
    )
    .await;
    let (mut c3, c3_log) = observe(c3);
    c3.write_frame(&PoolMessage::GetShares(vec![s1, s2]).encode())
        .await
        .expect("send");
    assert_eq!(
        c3_log
            .wait(0, |m| matches!(m, PoolMessage::NotFound(_)))
            .await,
        Some(PoolMessage::NotFound(vec![s2]))
    );
    assert!(
        c3_log
            .wait(
                0,
                |m| matches!(m, PoolMessage::Share { share, .. } if share.id() == s1)
            )
            .await
            .is_some()
    );
    drop(c3);
    a.net.shutdown().await;
    a.runner.abort();
}

/// D196: with no ready peer in the home zone an own share is sent nowhere (the status says it
/// waits); an onion peer that connects later gets it through the tip announcement and sync.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn own_shares_wait_for_the_home_zone() {
    let (url, _node, _rpc) = daemon(U256::MAX >> 24).await;
    let map: OnionMap = Arc::default();
    let proxy = fake_tor_proxy(Arc::clone(&map)).await;
    let a = zoned_node(&url, &map, None, |_| {}).await;
    let a_clear = a.net.local_addr().expect("clearnet listener");
    let b = pool_node(&url, test_chain(), pd(3), vec![a_clear], None).await;
    assert!(
        wait_for(30, || a.pool.current_template().is_some()
            && b.pool.current_template().is_some())
        .await,
        "templates"
    );
    let mut ok = false;
    for _ in 0..200 {
        if b.net.peer_count().await >= 1 {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(ok, "B connected");
    let s1 = mine_on_tip(&a, &url, 0).await;
    assert!(
        wait_for(10, || a.pool.status_json()["own_shares_waiting"]
            == serde_json::json!(true))
        .await,
        "{}",
        a.pool.status_json()
    );
    assert_eq!(
        a.pool.status_json()["own_shares_unpropagated"],
        serde_json::json!(1)
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(b.pool.tip().is_none(), "sent to the clearnet zone");
    // T connects over Tor later and syncs the own share.
    let t = pool_node_with(&url, test_chain(), pd(2), vec![], None, |_, n| {
        n.listen = None;
        n.socks5 = Some(proxy);
        n.peers = vec![PeerAddr::Anon(onion('a', ONION_PORT))];
    })
    .await;
    assert!(
        wait_for(30, || t.pool.tip().map(|x| x.0) == Some(s1)).await,
        "the later home-zone peer got the own share"
    );
    assert!(
        wait_for(10, || a.pool.status_json()["own_shares_waiting"]
            == serde_json::json!(false))
        .await
    );
    assert!(
        b.pool.tip().is_none(),
        "still hidden from the clearnet zone"
    );
    for p in [a, b, t] {
        p.net.shutdown().await;
        p.runner.abort();
    }
}

/// D196: an IP address reached through the Tor proxy (a Tor exit) is a clearnet-zone peer, not
/// a direct one: the node names neither its own clearnet address nor its onion address to it,
/// and learns only IP addresses from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ip_peer_through_a_tor_exit_is_clearnet_but_not_direct() {
    let (url, _node, _rpc) = daemon(U256::MAX >> 24).await;
    let map: OnionMap = Arc::default();
    let proxy = fake_tor_proxy(Arc::clone(&map)).await;
    // L: a raw pool peer listening on an IP address.
    let mut l = transport()
        .bind("127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("bind");
    let l_addr = peer_addr(l.local_addr());
    let a = zoned_node(&url, &map, None, |n| {
        n.socks5 = Some(proxy);
        n.peers = vec![l_addr.clone()];
    })
    .await;
    let own_ip = peer_addr(a.net.local_addr().expect("clearnet listener"));
    let stream = tokio::time::timeout(Duration::from_secs(20), l.accept())
        .await
        .expect("A dials L through the proxy")
        .expect("accept");
    let mut f = raw_peer(stream, a.pool.consensus_id()).await;
    plant(
        &mut f,
        vec![
            peer_addr(SocketAddr::from(([127, 0, 0, 79], 1))),
            PeerAddr::Anon(onion('m', 7)),
        ],
    )
    .await;
    let got = peers_reply(&mut f).await;
    assert!(!got.contains(&own_ip), "own IP through a Tor exit: {got:?}");
    assert!(
        got.iter().all(|x| !matches!(x, PeerAddr::Anon(_))),
        "{got:?}"
    );
    assert!(wait_book(&a, Zone::Clearnet, 1).await, "IP learned");
    assert_eq!(a.net.book_len(Zone::Tor).await, 0, "onion over clearnet");
    drop(f);
    a.net.shutdown().await;
    a.runner.abort();
}
