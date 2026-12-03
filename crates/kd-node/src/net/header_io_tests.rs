//! Wire-boundary regressions with a mock local read failure. An available connection must
//! keep working without fabricated empty/NotFound data or a score against its honest peer.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_consensus::state::TX_SYSTEM_ID;
use kd_core::ids;
use kd_core::types::{Header, Output, Proof, Shape, Tx, Witness};
use kd_p2p::message::{Message, MessageSizePolicy};
use kd_p2p::{ConnKind, Framed, FramingConfig, HandshakeOptions, Hello, Services, Transport};
use kd_storage::Store;

use super::{Command, NetConfig, NetHandle, NetService};
use crate::backend::DevMockVerifier;
use crate::node::{NodeCore, PowHasher, PowUnavailable};

#[derive(Debug)]
struct ZeroPow;
impl PowHasher for ZeroPow {
    fn pow_hash(&self, _: &[u8; 32], _: &[u8]) -> Result<[u8; 32], PowUnavailable> {
        Ok([0; 32])
    }
}

async fn failed_read_has_no_wire_verdict(corrupt: bool) {
    let network = [0x31; 32];
    let core = NodeCore::open(
        Params::devnet(),
        PoseidonCrypto,
        DevMockVerifier::new(),
        ZeroPow,
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("node");
    let genesis = core.state().tip().id;
    let node = Arc::new(Mutex::new(core));
    let mut config = NetConfig::new(network);
    config.listen = Some(([127, 0, 0, 1], 0).into());
    config.snapshot_sync = false;
    config.allow_private_addrs = true;
    config.tick = Duration::from_millis(50);
    let service = NetService::start(config, Arc::clone(&node))
        .await
        .expect("service");
    let handle = service.handle();
    let address = handle.local_addr().expect("listener");
    let transport = Transport::new().expect("transport");
    let stream = transport.connect(address).await.expect("connect");
    let mut peer = Framed::new(stream, FramingConfig::default());
    let hello = Hello {
        network_id: network,
        protocol_version: 1,
        best_height: 0,
        services: Services::FULL,
        anon_address: None,
    };
    kd_p2p::handshake(
        &mut peer,
        &hello,
        ConnKind::Clearnet,
        &HandshakeOptions::default(),
    )
    .await
    .expect("handshake");
    node.lock().expect("lock").test_header_read_failure(corrupt);
    for request in [
        Message::GetHeaders {
            locator: vec![genesis],
            stop: [0; 32],
        },
        Message::GetBlockData(vec![genesis]),
        Message::GetStateFields {
            block_id: genesis,
            n: 1,
        },
        Message::Ping(777),
    ] {
        peer.write_frame(&request.encode()).await.expect("request");
    }
    tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            let bytes = peer
                .read_frame_with(&MessageSizePolicy)
                .await
                .expect("live connection");
            match Message::decode(&bytes).expect("message") {
                Message::Pong(777) => break,
                Message::Headers(_)
                | Message::BlockData(_)
                | Message::BlockNotFound(_)
                | Message::StateFields { .. } => panic!(
                    "a local read failure must not fabricate a data/not-found/mismatch reply"
                ),
                Message::Ping(value) => peer
                    .write_frame(&Message::Pong(value).encode())
                    .await
                    .expect("pong"),
                Message::GetHeaders { .. } => peer
                    .write_frame(&Message::Headers(Vec::<Header>::new()).encode())
                    .await
                    .expect("our empty chain"),
                _ => {}
            }
        }
    })
    .await
    .expect("serving failures must not close or stall ping");
    let peers = handle.peers().await;
    assert_eq!(peers.len(), 1);
    assert_eq!(
        peers[0].ban_score, 0,
        "local failure is not peer misbehaviour"
    );
    drop(peer);
    service.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_header_io_failure_does_not_send_false_not_found_or_score_peer() {
    failed_read_has_no_wire_verdict(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_header_corruption_does_not_send_false_empty_fields_or_score_peer() {
    failed_read_has_no_wire_verdict(true).await;
}

type Core = NodeCore<PoseidonCrypto, DevMockVerifier, ZeroPow>;
fn fixture_core() -> Core {
    let mut node = NodeCore::open(
        Params::devnet(),
        PoseidonCrypto,
        DevMockVerifier::new(),
        ZeroPow,
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("node");
    node.set_clock(|| 4_000_000_000);
    node
}

#[derive(Clone, Copy, Debug)]
enum FieldsCase {
    MissingMainIndex,
    IoFailure,
    InactiveSync,
    WrongRoot,
    WrongBlockId,
    ShortReply,
}

async fn fields_status(handle: &NetHandle) -> (usize, usize) {
    let (tx, rx) = tokio::sync::oneshot::channel();
    handle
        .cmd
        .send(Command::TestFieldsStatus(tx))
        .await
        .expect("status command");
    rx.await.expect("status reply")
}

async fn fields_reply_verdict(case: FieldsCase) {
    use kd_p2p::snapshot::Sigma;

    let mut core = fixture_core();
    let height = core.state().params().reorg_horizon() + 5;
    while core.state().tip().height < height {
        let block = core
            .block_template([1; 32], core.state().tip().timestamp + 120, vec![1])
            .expect("template");
        core.submit_block(block.0, block.1, block.2).expect("block");
    }
    core.begin_header_sync(false).expect("sync");
    let root = core.header_sync().expect("sync").root_height();
    assert!(
        root >= 2,
        "index 1 must be inside the mandatory main prefix"
    );
    let boundary = core.sync_header_at(root).expect("read").expect("boundary");
    let count = core.state().params().anchor_window.min(root);
    assert_eq!(
        root - count,
        0,
        "the first header remains intact when index 1 is missing"
    );
    let first = core.main_id_at(root - count).expect("read").expect("first");
    let states = core
        .state_fields(&first, usize::try_from(count).expect("small fixture"))
        .expect("fields");
    assert_eq!(states.len() as u64, count, "right-length, valid fixture");
    for (offset, state) in states.iter().enumerate() {
        let header = core
            .sync_header_at(root - count + offset as u64)
            .expect("read")
            .expect("header");
        assert_eq!(state.root(core.crypto(), header.height), header.state_root);
    }
    let mut sigmas: Vec<_> = states
        .iter()
        .map(|state| Sigma::from_bytes(state.encode()).expect("canonical sigma"))
        .collect();
    let mut reply_id = first;
    match case {
        FieldsCase::MissingMainIndex => {
            let batch = core.store().batch().expect("batch");
            batch.unset_main(1).expect("mandatory index hole");
            batch.commit().expect("commit");
        }
        FieldsCase::IoFailure => core.test_header_read_failure(false),
        FieldsCase::InactiveSync => core.end_header_sync(),
        FieldsCase::WrongRoot => sigmas[1] = sigmas[0],
        FieldsCase::WrongBlockId => reply_id = [0x55; 32],
        FieldsCase::ShortReply => {
            sigmas.pop();
        }
    }
    let expected_score = match case {
        FieldsCase::WrongRoot | FieldsCase::WrongBlockId => super::ban::INVALID_BLOCK,
        _ => 0,
    };
    let tip = core.state().tip().clone();
    let node = Arc::new(Mutex::new(core));
    let network = [0x53; 32];
    let mut config = NetConfig::new(network);
    config.listen = Some(([127, 0, 0, 1], 0).into());
    config.snapshot_sync = false;
    config.allow_private_addrs = true;
    config.ban_threshold = 1000;
    // Keep the explicit Fields context stable while the real asynchronous reply is checked.
    config.tick = Duration::from_secs(3600);
    config.request_timeout = Duration::from_secs(120);
    let service = NetService::start(config, Arc::clone(&node))
        .await
        .expect("service");
    let handle = service.handle();
    let transport = Transport::new().expect("transport");
    let stream = transport
        .connect(handle.local_addr().expect("listener"))
        .await
        .expect("connect");
    let mut peer = Framed::new(stream, FramingConfig::default());
    kd_p2p::handshake(
        &mut peer,
        &Hello {
            network_id: network,
            protocol_version: 1,
            best_height: height,
            services: Services::FULL,
            anon_address: None,
        },
        ConnKind::Clearnet,
        &HandshakeOptions::default(),
    )
    .await
    .expect("handshake");
    let peer_id = tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            if let Some(peer) = handle.peers().await.into_iter().find(|peer| peer.ready) {
                break peer.id;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ready");
    let (tx, rx) = tokio::sync::oneshot::channel();
    handle
        .cmd
        .send(Command::TestFieldsContext(peer_id, Box::new(boundary), tx))
        .await
        .expect("context command");
    rx.await.expect("context established");
    peer.write_frame(
        &Message::StateFields {
            block_id: reply_id,
            sigmas,
        }
        .encode(),
    )
    .await
    .expect("actual wire reply");
    let (checked, installs) = tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            let counts = fields_status(&handle).await;
            if counts.0 != 0 {
                break counts;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("actual async Fields verdict");
    assert_eq!(checked, 1, "{case:?}");
    assert_eq!(installs, 0, "no snapshot installation attempt for {case:?}");
    let peers = handle.peers().await;
    assert_eq!(peers.len(), 1, "connection survives {case:?}");
    assert_eq!(peers[0].ban_score, expected_score, "{case:?}");
    assert_eq!(
        node.lock().expect("lock").state().tip().id,
        tip.id,
        "no state installation for {case:?}"
    );
    drop(peer);
    service.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_fields_local_prefix_failures_never_score_or_attempt_installation() {
    for case in [
        FieldsCase::MissingMainIndex,
        FieldsCase::IoFailure,
        FieldsCase::InactiveSync,
    ] {
        fields_reply_verdict(case).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_fields_genuine_mismatch_and_short_reply_keep_their_verdicts() {
    for case in [
        FieldsCase::WrongRoot,
        FieldsCase::WrongBlockId,
        FieldsCase::ShortReply,
    ] {
        fields_reply_verdict(case).await;
    }
}

fn fixture_tx(node: &Core, salt: u8) -> (Tx, Witness) {
    let output = Output {
        cm: [salt; 40],
        tag: [1; 8],
        enc_v: [2; 8],
        kem_ct: None,
    };
    let tx = Tx {
        shape: Shape::TwoToTwo,
        fee_tier: 0,
        anchor: 0,
        nullifiers: vec![[salt; 32], [salt + 1; 32]],
        outputs: [
            output.clone(),
            Output {
                cm: [salt + 1; 40],
                ..output
            },
        ],
    };
    let next_height = node
        .state()
        .tip()
        .height
        .checked_add(1)
        .expect("next height");
    let statement = node
        .state()
        .tx_statement(next_height, &tx)
        .expect("mock statement")
        .0;
    let witness = Witness {
        proofs: vec![Proof {
            system_id: TX_SYSTEM_ID,
            bytes: DevMockVerifier::new().tx_proof_bytes(&statement),
        }],
    };
    (tx, witness)
}

async fn optional_prefill_failure_preserves_copies_and_timing(all_local: bool) {
    let mut source = fixture_core();
    let mut client = fixture_core();
    // Positive mock-transaction fees still obey the native supply bound. Give both
    // nodes the same valid empty prefix before constructing the next-height proofs.
    let funding = source
        .block_template([1; 32], source.state().tip().timestamp + 120, vec![1])
        .expect("empty funding template");
    assert!(funding.1.txs.is_empty());
    source
        .submit_block(funding.0.clone(), funding.1.clone(), funding.2.clone())
        .expect("source funding block");
    client
        .submit_block(funding.0, funding.1, funding.2)
        .expect("shared client funding block");
    let baseline = client.state().tip().clone();
    assert_eq!(source.state().tip().id, baseline.id);
    assert_eq!(source.state().generated(), client.state().generated());
    let next_height = baseline.height.checked_add(1).expect("candidate height");
    let tx_count = if all_local { 2 } else { 3 };
    let mut fees = 0u128;
    for salt in [2, 4, 6].into_iter().take(tx_count) {
        let (tx, witness) = fixture_tx(&source, salt);
        let statement = source
            .state()
            .tx_statement(next_height, &tx)
            .expect("actual next-height fee")
            .0;
        assert!(statement.fee > 0);
        fees += u128::from(statement.fee);
        source
            .submit_tx(tx, witness, 4_000_000_000)
            .expect("source pool");
    }
    assert!(
        source.state().generated() >= fees,
        "funding covers chosen fees"
    );
    let block = source
        .block_template([1; 32], source.state().tip().timestamp + 120, vec![1])
        .expect("block");
    let id = ids::block_id(&block.0);
    let candidate_height = block.0.height;
    assert_eq!(candidate_height, next_height);
    assert_eq!(block.0.prev_id, baseline.id);
    assert_eq!(block.0.fees, fees);
    assert_eq!(
        block.1.txs.len(),
        tx_count,
        "keep every intended mock transaction"
    );
    client
        .submit_tx(block.1.txs[0].clone(), block.2[0].clone(), 4_000_000_000)
        .expect("fluff local copy");
    client
        .submit_stem_tx(block.1.txs[1].clone(), block.2[1].clone(), 4_000_000_000)
        .expect("stem local copy");
    let stem = ids::txid(&block.1.txs[1]);
    let node = Arc::new(Mutex::new(client));
    let transport = Transport::new().expect("transport");
    let mut listener = transport
        .bind(([127, 0, 0, 1], 0).into())
        .await
        .expect("source listener");
    let network = [0x42; 32];
    let mut config = NetConfig::new(network);
    config.peers = vec![listener.local_addr()];
    config.snapshot_sync = false;
    config.allow_private_addrs = true;
    config.tick = Duration::from_millis(20);
    config.request_timeout = Duration::from_secs(30);
    config.ping_interval = Duration::from_secs(3600);
    config.stem_rtt_default = Duration::from_secs(4);
    config.dandelion.embargo_min_secs = 60;
    config.dandelion.embargo_jitter_secs = 0;
    let service = NetService::start(config, Arc::clone(&node))
        .await
        .expect("service");
    let handle = service.handle();
    let stream = tokio::time::timeout(Duration::from_secs(40), listener.accept())
        .await
        .expect("dial deadline")
        .expect("outbound source");
    let mut peer = Framed::new(stream, FramingConfig::default());
    let hello = Hello {
        network_id: network,
        protocol_version: 1,
        best_height: candidate_height,
        services: Services::FULL,
        anon_address: None,
    };
    kd_p2p::handshake(
        &mut peer,
        &hello,
        ConnKind::Clearnet,
        &HandshakeOptions::default(),
    )
    .await
    .expect("handshake");
    tokio::time::timeout(Duration::from_secs(40), async {
        while !handle.peers().await.iter().any(|peer| peer.ready) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ready peer");
    handle.own_tx(stem);
    let mut request = false;
    let mut knows_stem = false;
    tokio::time::timeout(Duration::from_secs(40), async {
        while !request || !knows_stem {
            let bytes = peer
                .read_frame_with(&MessageSizePolicy)
                .await
                .expect("frame");
            match Message::decode(&bytes).expect("message") {
                Message::GetHeaders { .. } => request = true,
                Message::StemTx(tx) if ids::txid(&tx.tx) == stem => knows_stem = true,
                Message::GetPeers => peer
                    .write_frame(&Message::Peers(Vec::new()).encode())
                    .await
                    .expect("peers"),
                Message::Ping(value) => peer
                    .write_frame(&Message::Pong(value).encode())
                    .await
                    .expect("pong"),
                _ => {}
            }
        }
    })
    .await
    .expect("relay and header request");
    peer.write_frame(&Message::Headers(vec![block.0.clone()]).encode())
        .await
        .expect("headers");
    tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            let bytes = peer
                .read_frame_with(&MessageSizePolicy)
                .await
                .expect("frame");
            match Message::decode(&bytes).expect("message") {
                Message::GetBlockData(ids) if ids.contains(&id) => break,
                Message::Ping(value) => peer
                    .write_frame(&Message::Pong(value).encode())
                    .await
                    .expect("pong"),
                _ => {}
            }
        }
    })
    .await
    .expect("actual body request");
    node.lock().expect("lock").test_header_read_failure(false);
    peer.write_frame(
        &Message::BlockData(Box::new(kd_p2p::message::BlockData {
            header: block.0.clone(),
            body: block.1.clone(),
        }))
        .encode(),
    )
    .await
    .expect("body");
    if !all_local {
        tokio::time::timeout(Duration::from_secs(40), async {
            loop {
                let bytes = peer
                    .read_frame_with(&MessageSizePolicy)
                    .await
                    .expect("frame");
                match Message::decode(&bytes).expect("message") {
                    Message::GetWitness { block_id, start } => {
                        assert_eq!(block_id, id);
                        assert_eq!(
                            start, 2,
                            "pool and peer-known stem copies survive the local fork read error"
                        );
                        break;
                    }
                    Message::GetBlockTxs { .. } => {
                        panic!("both local prefix witnesses must be kept")
                    }
                    Message::Ping(value) => peer
                        .write_frame(&Message::Pong(value).encode())
                        .await
                        .expect("pong"),
                    _ => {}
                }
            }
        })
        .await
        .expect("GetWitness really emitted, not stale fresh Witnessing");
        assert!(node.lock().expect("lock").test_header_read_failures() > 0);
    } else {
        tokio::time::timeout(Duration::from_secs(40), async {
            while node.lock().expect("lock").test_header_read_failures() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("prefill fault observed");
    }
    node.lock().expect("lock").test_clear_header_read_failure();
    if all_local {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let tip = node.lock().expect("lock").state().tip().clone();
        assert_eq!(
            (tip.height, tip.id),
            (baseline.height, baseline.id),
            "complete stem-prefilled block retains its round-trip-like hold after a local chain lookup error"
        );
    } else {
        peer.write_frame(
            &Message::Witness {
                block_id: id,
                start: 2,
                witnesses: vec![block.2[2].clone()],
            }
            .encode(),
        )
        .await
        .expect("missing witness");
    }
    tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            let tip = node.lock().expect("lock").state().tip().clone();
            if (tip.height, tip.id) == (candidate_height, id) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("block still verifies normally after local read recovery");
    assert!(handle.peers().await.iter().all(|peer| peer.ban_score == 0));
    drop(peer);
    service.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn optional_prefill_io_failure_still_requests_missing_witnesses_and_keeps_pool_copies() {
    optional_prefill_failure_preserves_copies_and_timing(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn optional_prefill_io_failure_preserves_completed_stem_block_timing() {
    optional_prefill_failure_preserves_copies_and_timing(true).await;
}
