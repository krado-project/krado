//! M9 conformance vectors for the P2P layer (`tests/vectors/m9_p2p.json`, spec 06 §6.7):
//! message encodings of every type (and non-canonical encodings that must be rejected),
//! compact-block short ids, `Hello` and network ids (with the genesis ids they cover), the snapshot checks of 06 §6.9 (chunk
//! roots, `nf_root` from chunk roots, note frontier, `σ` / `state_root` and the coinbase
//! queue). Checked independently by `refimpl/check_m9_vectors.py`.
//!
//! * `cargo test -p kd-p2p --test m9_vectors -- --ignored generate_vectors` rewrites the file.
//! * `committed_vectors_match` checks the committed file against the current code.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::cast_possible_truncation
)]

use std::net::{Ipv4Addr, Ipv6Addr};

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::params::Params;
use kd_consensus::state::genesis_block;
use kd_core::field::P;
use kd_core::types::{
    BlockBody, Coinbase, CoinbaseOutput, EpochProof, Header, KEM_CT_BYTES, MAX_EPOCH_PROOF_BYTES,
    Output, Proof, Shape, Tx, Witness, digest_cmp,
};
use kd_core::wire;
use kd_crypto::kdf;
use kd_p2p::handshake::{AnonAddress, Hello, PROTOCOL_VERSION, Services};
use kd_p2p::message::{
    BlockData, CompactBlock, DecodeError, EpochProofInv, Message, PeerAddr, TxInv, TxWithWitness,
    short_id,
};
use kd_p2p::snapshot::{
    ChunkRootAccumulator, NfLeaf, QUEUE_LISTS, Sigma, SnapshotChunk, SnapshotManifest,
    SnapshotState, check_sorted_leaves, chunk_root, empty_root, frontier_root,
    nf_root_from_chunk_roots, queue_root,
};
use serde_json::{Value, json};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/m9_p2p.json");

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn rand_bytes(label: &str, tag: u32, n: usize) -> Vec<u8> {
    kdf::kdf("test-vector", &[label.as_bytes(), &tag.to_le_bytes()], n).unwrap()
}

fn arr32(label: &str, tag: u32) -> [u8; 32] {
    rand_bytes(label, tag, 32).try_into().unwrap()
}

/// A 48-byte chain id (D340).
fn id48(label: &str, tag: u32) -> [u8; 48] {
    rand_bytes(label, tag, 48).try_into().unwrap()
}

fn canon<const N: usize>(label: &str, tag: u32) -> [u8; N] {
    let v: Vec<u8> = kdf::kdf_field(
        "test-vector",
        &[label.as_bytes(), &tag.to_le_bytes()],
        N / 4,
        P,
    )
    .unwrap()
    .into_iter()
    .flat_map(u32::to_le_bytes)
    .collect();
    v.try_into().unwrap()
}

fn header(tag: u32) -> Header {
    Header {
        height: 1000 + u64::from(tag),
        timestamp: 1_800_000_000 + u64::from(tag) * 120,
        prev_id: id48("p2p-prev", tag),
        tx_root: id48("p2p-txr", tag),
        witness_root: id48("p2p-wr", tag),
        state_root: canon("p2p-sr", tag),
        epoch_root: id48("p2p-er", tag),
        weight: 4_000_000 + u64::from(tag),
        fees: 1_000_000 * u128::from(tag),
        generated: (1u128 << 60) + u128::from(tag),
        epochs_proven: u64::from(tag),
        nonce: u64::from(tag) * 0x1_0000_0001,
    }
}

fn tx(tag: u32, shape: Shape, fc: bool) -> Tx {
    let out = |t: u32, fc: bool| Output {
        cm: canon("p2p-cm", t),
        tag: rand_bytes("p2p-tag", t, 8).try_into().unwrap(),
        enc_v: rand_bytes("p2p-encv", t, 8).try_into().unwrap(),
        kem_ct: fc.then(|| Box::new(rand_bytes("p2p-ct", t, KEM_CT_BYTES).try_into().unwrap())),
    };
    Tx {
        shape,
        fee_tier: (tag % 4) as u8,
        anchor: tag as u8,
        nullifiers: (0..shape.inputs())
            .map(|i| canon("p2p-nf", tag * 16 + i as u32))
            .collect(),
        outputs: [out(tag * 2, fc), out(tag * 2 + 1, false)],
    }
}

fn witness(tag: u32, len: usize) -> Witness {
    Witness {
        proofs: vec![Proof {
            system_id: 1,
            bytes: rand_bytes("p2p-proof", tag, len),
        }],
    }
}

fn coinbase(tag: u32) -> Coinbase {
    Coinbase {
        height: 1000 + u64::from(tag),
        outputs: vec![CoinbaseOutput {
            pd: canon("p2p-cbpd", tag),
            value: 35_000_000_000_000 + u64::from(tag),
        }],
        claims: vec![],
        extra_nonce: rand_bytes("p2p-extra", tag, 4),
    }
}

/// A positional epoch proof (05 §5.10, D83) for a tree of `n_leaves` leaves.
fn positional_proof(epoch: u64, n_leaves: u64, label: &str, tag: u32, len: usize) -> EpochProof {
    EpochProof {
        epoch,
        n_leaves,
        payees: (0..kd_core::payee::payee_count(n_leaves))
            .map(|i| canon(label, tag * 1000 + i as u32 % 3))
            .collect(),
        proof: Proof {
            system_id: 2,
            bytes: rand_bytes("p2p-ep", tag, len),
        },
    }
}

fn epoch_proof(tag: u32) -> EpochProof {
    positional_proof(u64::from(tag), u64::from(tag) + 1, "p2p-agg", tag, 7)
}

// ----- snapshot sync (06 §6.7, §6.9)

fn sigma(tag: u32, note_count: u64, nf_count: u64) -> Sigma {
    Sigma::new(
        &canon("snap-nr", tag),
        note_count,
        &canon("snap-nfr", tag),
        nf_count,
        &canon("snap-cbq", tag),
    )
    .unwrap()
}

fn queue(tag: u32) -> [Vec<[u8; 52]>; QUEUE_LISTS] {
    std::array::from_fn(|i| {
        (0..(i as u32 + tag) % 3)
            .map(|k| canon("snap-cm", tag * 1000 + i as u32 * 10 + k))
            .collect()
    })
}

fn snapshot_state(tag: u32) -> SnapshotState {
    SnapshotState {
        sigma: sigma(tag, 3, 70_000),
        frontier: vec![canon("snap-f", tag), canon("snap-f", tag + 1)],
        stale: std::array::from_fn(|i| canon("snap-stale", tag * 4 + i as u32)),
        queue: queue(tag),
    }
}

/// A 05 §5.10 epoch proof for `ChainProof` (`n_leaves` leaves, positional payees).
fn chain_epoch_proof(epoch: u64, tag: u32, n_leaves: u64) -> EpochProof {
    positional_proof(epoch, n_leaves, "snap-pd", tag, 9)
}

fn leaf_json(l: &NfLeaf) -> Value {
    json!({"value": h(&l.value), "next": h(&l.next)})
}

fn state_json(s: &SnapshotState) -> Value {
    json!({
        "sigma": h(s.sigma.as_bytes()),
        "frontier": s.frontier.iter().map(|x| h(x)).collect::<Vec<_>>(),
        "stale": s.stale.iter().map(|x| h(x)).collect::<Vec<_>>(),
        "queue": s.queue.iter().map(|l| l.iter().map(|x| h(x)).collect::<Vec<_>>()).collect::<Vec<_>>(),
    })
}

fn addr_json(a: &PeerAddr) -> Value {
    match a {
        PeerAddr::Ipv4 { ip, port } => json!({"kind": 4, "ip": ip.to_string(), "port": port}),
        PeerAddr::Ipv6 { ip, port } => json!({"kind": 6, "ip": h(&ip.octets()), "port": port}),
        PeerAddr::Anon(s) => json!({"kind": 16, "address": s.as_str()}),
    }
}

fn twj(t: &TxWithWitness) -> Value {
    json!({"tx": h(&t.tx.encode()), "witness": h(&t.witness.encode())})
}

fn fields(m: &Message) -> (&'static str, Value) {
    match m {
        Message::Ping(n) => ("Ping", json!({"nonce": n})),
        Message::Pong(n) => ("Pong", json!({"nonce": n})),
        Message::GetPeers => ("GetPeers", json!({})),
        Message::Peers(v) => (
            "Peers",
            json!({"addrs": v.iter().map(addr_json).collect::<Vec<_>>()}),
        ),
        Message::RpcEndpoint(a, fp) => ("RpcEndpoint", json!({"addr": addr_json(a), "fp": h(fp)})),
        Message::PublicNodes(v) => (
            "PublicNodes",
            json!({"nodes": v
                .iter()
                .map(|(a, fp, age)| json!({"addr": addr_json(a), "fp": h(fp), "age": age}))
                .collect::<Vec<_>>()}),
        ),
        Message::GetHeaders { locator, stop } => (
            "GetHeaders",
            json!({"locator": locator.iter().map(|x| h(x)).collect::<Vec<_>>(), "stop": h(stop)}),
        ),
        Message::Headers(v) => (
            "Headers",
            json!({"headers": v.iter().map(|x| h(&x.encode())).collect::<Vec<_>>()}),
        ),
        Message::GetBlockData(v) => (
            "GetBlockData",
            json!({"ids": v.iter().map(|x| h(x)).collect::<Vec<_>>()}),
        ),
        Message::BlockData(b) => (
            "BlockData",
            json!({"header": h(&b.header.encode()), "body": h(&b.body.encode())}),
        ),
        Message::BlockNotFound(v) => (
            "BlockNotFound",
            json!({"ids": v.iter().map(|x| h(x)).collect::<Vec<_>>()}),
        ),
        Message::GetWitness { block_id, start } => (
            "GetWitness",
            json!({"block_id": h(block_id), "start": start}),
        ),
        Message::Witness {
            block_id,
            start,
            witnesses,
        } => (
            "Witness",
            json!({"block_id": h(block_id), "start": start,
                   "witnesses": witnesses.iter().map(|w| h(&w.encode())).collect::<Vec<_>>()}),
        ),
        Message::InvTx(v) => (
            "InvTx",
            json!({"items": v.iter().map(|i| json!({"txid": h(&i.txid), "wtxid": h(&i.wtxid)})).collect::<Vec<_>>()}),
        ),
        Message::GetTx(v) => (
            "GetTx",
            json!({"wtxids": v.iter().map(|x| h(x)).collect::<Vec<_>>()}),
        ),
        Message::Tx(t) => ("Tx", twj(t)),
        Message::StemTx(t) => ("StemTx", twj(t)),
        Message::InvEpochProof(v) | Message::GetEpochProof(v) => (
            if matches!(m, Message::InvEpochProof(_)) {
                "InvEpochProof"
            } else {
                "GetEpochProof"
            },
            json!({"items": v.iter().map(|i| json!({"epoch": i.epoch, "id": h(&i.id)})).collect::<Vec<_>>()}),
        ),
        Message::EpochProof(e) => ("EpochProof", json!({"epoch_proof": h(&e.encode())})),
        Message::CompactBlock(c) => (
            "CompactBlock",
            json!({"header": h(&c.header.encode()), "coinbase": h(&c.coinbase.encode()),
                   "epoch_proofs": c.epoch_proofs.iter().map(|e| h(&e.encode())).collect::<Vec<_>>(),
                   "nonce": c.nonce, "short_ids": c.short_ids.iter().map(|s| h(s)).collect::<Vec<_>>()}),
        ),
        Message::GetBlockTxs { block_id, indexes } => (
            "GetBlockTxs",
            json!({"block_id": h(block_id), "indexes": indexes}),
        ),
        Message::BlockTxs { block_id, txs } => (
            "BlockTxs",
            json!({"block_id": h(block_id), "txs": txs.iter().map(twj).collect::<Vec<_>>()}),
        ),
        Message::GetSnapshotManifest { epoch, start } => (
            "GetSnapshotManifest",
            json!({"epoch": epoch, "start": start}),
        ),
        Message::SnapshotManifest(m) => (
            "SnapshotManifest",
            json!({"epoch": m.epoch, "block_id": h(&m.block_id), "start": m.start,
                   "n_chunks": m.n_chunks, "state": m.state.as_deref().map(state_json),
                   "chunk_roots": m.chunk_roots.iter().map(|x| h(x)).collect::<Vec<_>>()}),
        ),
        Message::GetSnapshotChunk { epoch, index } => {
            ("GetSnapshotChunk", json!({"epoch": epoch, "index": index}))
        }
        Message::SnapshotChunk(c) => (
            "SnapshotChunk",
            json!({"epoch": c.epoch, "index": c.index,
                   "leaves": c.leaves.iter().map(leaf_json).collect::<Vec<_>>()}),
        ),
        Message::GetChainProof(epoch) => ("GetChainProof", json!({"epoch": epoch})),
        Message::ChainProof { epoch, proof } => (
            "ChainProof",
            json!({"epoch": epoch,
                   "epoch_proofs": proof.iter().map(|p| h(&p.encode())).collect::<Vec<_>>()}),
        ),
        Message::GetStateFields { block_id, n } => {
            ("GetStateFields", json!({"block_id": h(block_id), "n": n}))
        }
        Message::StateFields { block_id, sigmas } => (
            "StateFields",
            json!({"block_id": h(block_id),
                   "sigmas": sigmas.iter().map(|x| h(x.as_bytes())).collect::<Vec<_>>()}),
        ),
    }
}

fn anon(s: &str) -> PeerAddr {
    PeerAddr::Anon(AnonAddress::new(s).unwrap())
}

fn messages() -> Vec<(&'static str, Message)> {
    let tw = |t: u32, shape, fc, len| TxWithWitness {
        tx: tx(t, shape, fc),
        witness: witness(t, len),
    };
    let body = BlockBody {
        coinbase: coinbase(1),
        txs: vec![
            tx(1, Shape::TwoToTwo, false),
            tx(2, Shape::EightToTwo, true),
        ],
        epoch_proofs: vec![epoch_proof(3)],
    };
    let onion = format!("{}.onion", "a".repeat(56));
    vec![
        ("Ping", Message::Ping(0x0102_0304_0506_0708)),
        ("Pong max nonce", Message::Pong(u64::MAX)),
        ("GetPeers", Message::GetPeers),
        ("Peers empty", Message::Peers(vec![])),
        (
            "Peers of every kind",
            Message::Peers(vec![
                PeerAddr::Ipv4 {
                    ip: Ipv4Addr::new(203, 0, 113, 7),
                    port: 18_480,
                },
                PeerAddr::Ipv6 {
                    ip: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                    port: 1,
                },
                anon(&format!("{onion}:18480")),
                anon(&onion),
                anon("abcdefgh.onion:65535"),
                anon("x.onion"),
            ]),
        ),
        (
            "RpcEndpoint onion",
            Message::RpcEndpoint(anon(&format!("{onion}:18481")), arr32("rpc-fp", 0)),
        ),
        (
            "RpcEndpoint IPv4",
            Message::RpcEndpoint(
                PeerAddr::Ipv4 {
                    ip: Ipv4Addr::new(203, 0, 113, 7),
                    port: 18_481,
                },
                arr32("rpc-fp", 1),
            ),
        ),
        ("PublicNodes empty", Message::PublicNodes(vec![])),
        (
            "PublicNodes of every kind",
            Message::PublicNodes(vec![
                (anon(&format!("{onion}:18481")), arr32("rpc-fp", 2), 0),
                (
                    anon(&format!("{}.onion:28481", "c".repeat(56))),
                    arr32("rpc-fp", 3),
                    23,
                ),
                (
                    PeerAddr::Ipv6 {
                        ip: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
                        port: 38_481,
                    },
                    [0; 32],
                    5,
                ),
            ]),
        ),
        (
            "GetHeaders",
            Message::GetHeaders {
                locator: vec![id48("loc", 0), id48("loc", 1), id48("loc", 2)],
                stop: [0; 48],
            },
        ),
        (
            "GetHeaders empty locator",
            Message::GetHeaders {
                locator: vec![],
                stop: id48("stop", 0),
            },
        ),
        ("Headers", Message::Headers(vec![header(0), header(1)])),
        ("GetBlockData", Message::GetBlockData(vec![id48("gbd", 0)])),
        (
            "BlockNotFound",
            Message::BlockNotFound(vec![id48("bnf", 0), id48("bnf", 1)]),
        ),
        (
            "BlockData",
            Message::BlockData(Box::new(BlockData {
                header: header(5),
                body: body.clone(),
            })),
        ),
        (
            "GetWitness start 300",
            Message::GetWitness {
                block_id: id48("gw", 0),
                start: 300,
            },
        ),
        (
            "Witness",
            Message::Witness {
                block_id: id48("w", 0),
                start: 2,
                witnesses: vec![witness(7, 10), witness(8, 0)],
            },
        ),
        (
            "Witness empty list at start 999999",
            Message::Witness {
                block_id: id48("w", 1),
                start: 999_999,
                witnesses: vec![],
            },
        ),
        (
            "CompactBlock",
            Message::CompactBlock(Box::new(CompactBlock {
                header: header(9),
                coinbase: coinbase(9),
                epoch_proofs: vec![epoch_proof(1), epoch_proof(2)],
                nonce: 0xdead_beef,
                short_ids: vec![[1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1]],
            })),
        ),
        (
            "GetBlockTxs",
            Message::GetBlockTxs {
                block_id: id48("gbt", 0),
                indexes: vec![0, 1, 127, 128, 999_999],
            },
        ),
        (
            "BlockTxs",
            Message::BlockTxs {
                block_id: id48("bt", 0),
                txs: vec![
                    tw(20, Shape::TwoToTwo, true, 30),
                    tw(21, Shape::EightToTwo, false, 31),
                ],
            },
        ),
        (
            "InvTx",
            Message::InvTx(vec![TxInv {
                txid: id48("inv-t", 0),
                wtxid: id48("inv-w", 0),
            }]),
        ),
        (
            "GetTx",
            Message::GetTx(vec![id48("gtx", 0), id48("gtx", 1)]),
        ),
        (
            "Tx",
            Message::Tx(Box::new(tw(30, Shape::TwoToTwo, false, 100))),
        ),
        (
            "StemTx",
            Message::StemTx(Box::new(tw(31, Shape::EightToTwo, true, 5))),
        ),
        (
            "InvEpochProof",
            Message::InvEpochProof(vec![
                EpochProofInv {
                    epoch: 0,
                    id: id48("iep", 0),
                },
                EpochProofInv {
                    epoch: 300,
                    id: id48("iep", 1),
                },
            ]),
        ),
        (
            "GetEpochProof",
            Message::GetEpochProof(vec![EpochProofInv {
                epoch: 7,
                id: id48("gep", 0),
            }]),
        ),
        ("EpochProof", Message::EpochProof(epoch_proof(4))),
        (
            "GetSnapshotManifest",
            Message::GetSnapshotManifest { epoch: 5, start: 0 },
        ),
        (
            "GetSnapshotManifest last start",
            Message::GetSnapshotManifest {
                epoch: u64::MAX,
                start: (1 << 24) - 1,
            },
        ),
        (
            "SnapshotManifest first page",
            Message::SnapshotManifest(Box::new(SnapshotManifest {
                epoch: 5,
                block_id: id48("snap-bid", 0),
                start: 0,
                n_chunks: 2,
                state: Some(Box::new(snapshot_state(1))),
                chunk_roots: vec![canon("snap-root", 0), canon("snap-root", 1)],
            })),
        ),
        (
            "SnapshotManifest later page",
            Message::SnapshotManifest(Box::new(SnapshotManifest {
                epoch: 6,
                block_id: id48("snap-bid", 1),
                start: 70_000,
                n_chunks: 70_002,
                state: None,
                chunk_roots: vec![canon("snap-root", 2)],
            })),
        ),
        (
            "SnapshotManifest page past the last root",
            Message::SnapshotManifest(Box::new(SnapshotManifest {
                epoch: 6,
                block_id: id48("snap-bid", 1),
                start: 3,
                n_chunks: 3,
                state: None,
                chunk_roots: vec![],
            })),
        ),
        (
            "SnapshotManifest unavailable",
            Message::SnapshotManifest(Box::new(SnapshotManifest::unavailable(7, 0))),
        ),
        (
            "SnapshotManifest unavailable at start 300",
            Message::SnapshotManifest(Box::new(SnapshotManifest::unavailable(7, 300))),
        ),
        (
            "GetSnapshotChunk",
            Message::GetSnapshotChunk { epoch: 5, index: 1 },
        ),
        (
            "SnapshotChunk",
            Message::SnapshotChunk(SnapshotChunk {
                epoch: 5,
                index: 1,
                leaves: vec![
                    NfLeaf {
                        value: canon("snap-v", 0),
                        next: canon("snap-v", 1),
                    },
                    NfLeaf {
                        value: canon("snap-v", 2),
                        next: [0; 36],
                    },
                ],
            }),
        ),
        (
            "SnapshotChunk unavailable",
            Message::SnapshotChunk(SnapshotChunk {
                epoch: 5,
                index: 16_777_215,
                leaves: vec![],
            }),
        ),
        ("GetChainProof", Message::GetChainProof(300)),
        (
            "ChainProof",
            Message::ChainProof {
                epoch: 300,
                proof: Some(chain_epoch_proof(300, 1, 3)),
            },
        ),
        (
            "ChainProof unavailable",
            Message::ChainProof {
                epoch: 301,
                proof: None,
            },
        ),
        (
            "GetStateFields",
            Message::GetStateFields {
                block_id: id48("snap-sf", 0),
                n: 2000,
            },
        ),
        (
            "StateFields",
            Message::StateFields {
                block_id: id48("snap-sf", 1),
                sigmas: vec![sigma(2, 0, 1), sigma(3, u64::MAX, (1 << 40) - 1)],
            },
        ),
        (
            "StateFields empty",
            Message::StateFields {
                block_id: id48("snap-sf", 2),
                sigmas: vec![],
            },
        ),
    ]
}

fn gen_messages() -> Value {
    Value::Array(
        messages()
            .iter()
            .map(|(name, m)| {
                let b = m.encode();
                assert_eq!(Message::decode(&b).as_ref(), Ok(m), "{name}");
                let (ty, f) = fields(m);
                json!({"name": name, "type": ty, "hex": h(&b), "fields": f})
            })
            .collect(),
    )
}

fn gen_message_invalid() -> Value {
    let enc = |name: &str| {
        messages()
            .into_iter()
            .find(|(n, _)| *n == name)
            .unwrap()
            .1
            .encode()
    };
    let addr = |a: &[u8]| [vec![0x04, 1], a.to_vec()].concat();
    let anon_raw = |kind: u8, s: &str| {
        let mut v = vec![kind, s.len() as u8];
        v.extend_from_slice(s.as_bytes());
        addr(&v)
    };
    let onion = format!("{}.onion", "a".repeat(56));
    let mut v: Vec<(String, Vec<u8>)> = vec![
        ("empty payload".into(), vec![]),
        ("unknown type 0x00".into(), vec![0x00]),
        ("unknown type 0x07".into(), vec![0x07]),
        ("unknown type 0xff".into(), vec![0xff, 1, 2]),
        ("Ping with 7 bytes".into(), vec![0x01, 1, 2, 3, 4, 5, 6, 7]),
        (
            "Ping with 9 bytes".into(),
            vec![0x01, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        ),
        ("GetPeers with a body".into(), vec![0x03, 0]),
        ("RpcEndpoint without an address".into(), vec![0x05]),
        (
            "RpcEndpoint: unknown address kind 5".into(),
            vec![0x05, 5, 1, 2, 3, 4, 1, 0],
        ),
        (
            "RpcEndpoint: a trailing byte".into(),
            [vec![0x05, 4, 1, 2, 3, 4, 1, 0], vec![7; 32], vec![0]].concat(),
        ),
        (
            "RpcEndpoint: no fingerprint (D162)".into(),
            vec![0x05, 4, 1, 2, 3, 4, 1, 0],
        ),
        (
            "RpcEndpoint: a 31-byte fingerprint".into(),
            [vec![0x05, 4, 1, 2, 3, 4, 1, 0], vec![7; 31]].concat(),
        ),
        ("PublicNodes count 251".into(), vec![0x06, 0xfb, 0x01]),
        (
            "PublicNodes: age 24".into(),
            [vec![0x06, 1, 4, 1, 2, 3, 4, 1, 0], vec![7; 32], vec![24]].concat(),
        ),
        (
            "PublicNodes: missing age".into(),
            [vec![0x06, 1, 4, 1, 2, 3, 4, 1, 0], vec![7; 32]].concat(),
        ),
        (
            "PublicNodes: no fingerprint (D162)".into(),
            vec![0x06, 1, 4, 1, 2, 3, 4, 1, 0, 0],
        ),
        ("Peers count 1001".into(), vec![0x04, 0xe9, 0x07]),
        ("Peers count overlong varint".into(), vec![0x04, 0x80, 0x00]),
        (
            "Peers: unknown address kind 5".into(),
            addr(&[5, 1, 2, 3, 4, 1, 0]),
        ),
        ("Peers: IPv4 port 0".into(), addr(&[4, 10, 0, 0, 1, 0, 0])),
        (
            "Peers: IPv6 port 0".into(),
            addr(
                &[
                    [6u8].as_slice(),
                    &[0x20, 1, 0x0d, 0xb8],
                    &[0; 11],
                    &[1, 0, 0],
                ]
                .concat(),
            ),
        ),
        (
            "Peers: IPv4-mapped IPv6".into(),
            addr(
                &[
                    [6u8].as_slice(),
                    &[0; 10],
                    &[0xff, 0xff, 10, 0, 0, 1],
                    &[0x50, 0],
                ]
                .concat(),
            ),
        ),
        (
            "Peers: onion kind with a former .i2p host (D139)".into(),
            anon_raw(0x10, "abc.i2p"),
        ),
        (
            "Peers: former i2p kind 0x11 (D139) with .onion host".into(),
            anon_raw(0x11, &onion),
        ),
        (
            "Peers: former i2p kind 0x11 (D139)".into(),
            anon_raw(
                0x11,
                "ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p",
            ),
        ),
        (
            "Peers: upper-case onion host".into(),
            anon_raw(0x10, "ABC.onion"),
        ),
        ("Peers: bare suffix".into(), anon_raw(0x10, ".onion")),
        ("Peers: port 0".into(), anon_raw(0x10, "abc.onion:0")),
        (
            "Peers: port with leading zero".into(),
            anon_raw(0x10, "abc.onion:080"),
        ),
        (
            "Peers: port 65536".into(),
            anon_raw(0x10, "abc.onion:65536"),
        ),
        ("Peers: empty port".into(), anon_raw(0x10, "abc.onion:")),
        ("Peers: empty address".into(), anon_raw(0x10, "")),
        (
            "Peers: underscore in host".into(),
            anon_raw(0x10, "a_b.onion"),
        ),
        (
            "Peers: address length beyond input".into(),
            addr(&[0x10, 20, b'a', b'.']),
        ),
        (
            "GetHeaders: 65 locator ids (count only)".into(),
            vec![0x10, 65],
        ),
        (
            "GetHeaders: missing stop id".into(),
            [vec![0x10, 0], vec![0; 31]].concat(),
        ),
        ("Headers: count 2001".into(), vec![0x11, 0xd1, 0x0f]),
        ("GetBlockData: 129 ids".into(), vec![0x12, 0x81, 0x01]),
        ("BlockNotFound: no ids".into(), vec![0x19, 0x00]),
        ("BlockNotFound: 129 ids".into(), vec![0x19, 0x81, 0x01]),
        (
            "BlockNotFound: truncated id".into(),
            [vec![0x19, 1], vec![0; 47]].concat(),
        ),
        (
            "GetWitness start 10^6".into(),
            [vec![0x14], vec![0; 48], vec![0xc0, 0x84, 0x3d]].concat(),
        ),
        ("InvTx 1001".into(), vec![0x20, 0xe9, 0x07]),
        (
            "GetTx truncated id".into(),
            [vec![0x21, 1], vec![0; 47]].concat(),
        ),
        ("InvEpochProof 17".into(), vec![0x30, 17]),
        (
            "GetEpochProof epoch overlong varint".into(),
            [vec![0x31, 1, 0x80, 0x00], vec![0; 48]].concat(),
        ),
    ];
    // Body-level mutations of valid messages.
    let mut b = enc("GetBlockTxs");
    let n = b.len();
    b.truncate(n - 3); // drop 999_999
    b.push(127); // 0,1,127,128,127: not increasing
    v.push(("GetBlockTxs: indexes not strictly increasing".into(), b));
    v.push((
        "GetBlockTxs: repeated index".into(),
        [vec![0x17], vec![0; 48], vec![2, 5, 5]].concat(),
    ));
    v.push((
        "GetBlockTxs: index 10^6".into(),
        [vec![0x17], vec![0; 48], vec![1, 0xc0, 0x84, 0x3d]].concat(),
    ));
    for name in [
        "Ping",
        "Peers of every kind",
        "Headers",
        "BlockData",
        "Witness",
        "CompactBlock",
        "BlockTxs",
        "Tx",
        "StemTx",
        "EpochProof",
        "InvEpochProof",
        "GetSnapshotManifest",
        "SnapshotManifest first page",
        "SnapshotManifest later page",
        "SnapshotManifest unavailable",
        "SnapshotChunk",
        "GetChainProof",
        "ChainProof",
        "ChainProof unavailable",
        "GetStateFields",
        "StateFields",
    ] {
        let b = enc(name);
        v.push((
            format!("{name}: trailing byte"),
            [b.clone(), vec![0]].concat(),
        ));
        v.push((format!("{name}: truncated"), b[..b.len() - 1].to_vec()));
    }
    let mut b = enc("Tx");
    b[1] = 2; // tx version 2
    v.push(("Tx: transaction version 2".into(), b));
    let mut b = enc("Tx");
    b[1 + 3 + 4..1 + 3 + 8].copy_from_slice(&P.to_le_bytes());
    v.push(("Tx: nullifier not canonical".into(), b));
    let mut b = enc("Headers");
    b[2] = 2; // first header version
    v.push(("Headers: header version 2".into(), b));
    let w = enc("Witness");
    // 0x15 | block_id | start=2 | n=2 | ...: witness count claims 3.
    let mut b = w.clone();
    b[50] = 3;
    v.push(("Witness: count larger than the list".into(), b));
    let mut b = vec![0x15];
    b.extend_from_slice(&[0; 48]);
    b.extend_from_slice(&[0xbf, 0x84, 0x3d]); // start = 999_999
    b.push(2); // start + n = 10^6 + 1 > MAX_TXS
    b.extend_from_slice(&witness(1, 0).encode());
    b.extend_from_slice(&witness(2, 0).encode());
    v.push(("Witness: start + n > MAX_TXS".into(), b));
    let ep = epoch_proof(1).encode();
    let mut b = vec![0x16];
    b.extend_from_slice(&header(1).encode());
    b.extend_from_slice(&coinbase(1).encode());
    b.push(17);
    for _ in 0..17 {
        b.extend_from_slice(&ep);
    }
    b.extend_from_slice(&[0; 8]);
    b.push(0);
    v.push(("CompactBlock: 17 epoch proofs".into(), b));
    let mut b = enc("BlockData");
    let hl = header(5).encode().len();
    b[1 + hl] = 2; // coinbase version
    v.push(("BlockData: coinbase version 2".into(), b));
    snapshot_invalid(&mut v, &enc);
    Value::Array(
        v.into_iter()
            .map(|(name, b)| {
                let e = Message::decode(&b);
                assert!(e.is_err(), "{name}");
                // A "(count only)" / "(length only)" case carries a count or length one above
                // its bound and nothing after it: the bound itself must reject it, not the end
                // of the input or a later check.
                if name.ends_with("(count only)") || name.ends_with("(length only)") {
                    assert!(
                        matches!(
                            &e,
                            Err(DecodeError::Body {
                                source: wire::DecodeError::TooLarge { got, max, .. },
                                ..
                            }) if *got == *max + 1
                        ),
                        "{name}: {e:?}"
                    );
                }
                json!({"name": name, "hex": h(&b)})
            })
            .collect(),
    )
}

fn varint(v: u64) -> Vec<u8> {
    kd_crypto::encoding::encode_varint(v)
}

/// Invalid encodings of the snapshot-sync messages (06 §6.7).
fn snapshot_invalid(v: &mut Vec<(String, Vec<u8>)>, enc: &dyn Fn(&str) -> Vec<u8>) {
    let bad = P.to_le_bytes();
    let m24 = 1u64 << 24;
    let mut add = |name: &str, b: Vec<u8>| v.push((name.into(), b));
    add(
        "GetSnapshotManifest: start 2^24",
        [vec![0x50, 5], varint(m24)].concat(),
    );
    add(
        "GetSnapshotChunk: index 2^24",
        [vec![0x52, 5], varint(m24)].concat(),
    );
    add(
        "GetChainProof: epoch overlong varint",
        vec![0x54, 0x80, 0x00],
    );
    add(
        "GetStateFields: n 2001",
        [vec![0x56], vec![0; 48], varint(2001)].concat(),
    );
    let head = |start: u64, n_chunks: u64| {
        [
            vec![0x51, 5],
            vec![0xAA; 48],
            varint(start),
            varint(n_chunks),
        ]
        .concat()
    };
    add(
        "SnapshotManifest: unavailable with a block id",
        [vec![0x51, 5], vec![0xAA; 48], vec![0, 0]].concat(),
    );
    add(
        "SnapshotManifest: n_chunks 2^24 + 1",
        [head(1, m24 + 1), vec![0]].concat(),
    );
    add(
        "SnapshotManifest: start > n_chunks",
        [head(4, 3), vec![0]].concat(),
    );
    add(
        "SnapshotManifest: start + n > n_chunks",
        [
            head(2, 3),
            vec![2],
            canon::<52>("x", 0).to_vec(),
            canon::<52>("x", 1).to_vec(),
        ]
        .concat(),
    );
    add(
        "SnapshotManifest: 65 537 chunk roots (count only)",
        [head(1, m24), varint(65_537)].concat(),
    );
    add(
        "SnapshotManifest: first page without the state part",
        [head(0, 1), vec![1], canon::<52>("x", 0).to_vec()].concat(),
    );
    add(
        "SnapshotManifest: later page with a state part",
        [head(1, 3), snapshot_state_bytes(0, 0), vec![0]].concat(),
    );
    add(
        "SnapshotManifest: n_f 33",
        [head(0, 1), snapshot_state_bytes(33, 0), vec![0]].concat(),
    );
    add(
        "SnapshotManifest: queue list of 1025 (count only)",
        [head(0, 1), snapshot_state_bytes(0, 1025)].concat(),
    );
    let mut st = snapshot_state_bytes(1, 1);
    st[52..56].copy_from_slice(&0x1_0000u32.to_le_bytes());
    add(
        "SnapshotManifest: sigma limb >= 2^16",
        [head(0, 1), st, vec![0]].concat(),
    );
    let mut st = snapshot_state_bytes(1, 1);
    st[0..4].copy_from_slice(&bad);
    add(
        "SnapshotManifest: sigma element not canonical",
        [head(0, 1), st, vec![0]].concat(),
    );
    let mut st = snapshot_state_bytes(1, 1);
    st[189..193].copy_from_slice(&bad);
    add(
        "SnapshotManifest: frontier not canonical",
        [head(0, 1), st, vec![0]].concat(),
    );
    let mut st = snapshot_state_bytes(1, 1);
    st[241..245].copy_from_slice(&bad);
    add(
        "SnapshotManifest: stale digest not canonical",
        [head(0, 1), st, vec![0]].concat(),
    );
    let mut b = enc("SnapshotManifest later page");
    let n = b.len();
    b[n - 4..].copy_from_slice(&bad);
    add("SnapshotManifest: chunk root not canonical", b);
    add(
        "SnapshotChunk: index 2^24",
        [vec![0x53, 5], varint(m24), vec![0]].concat(),
    );
    add(
        "SnapshotChunk: 65 537 leaves (count only)",
        [vec![0x53, 5, 1], varint(65_537)].concat(),
    );
    let mut b = enc("SnapshotChunk");
    b[1 + 1 + 1 + 1 + 36..1 + 1 + 1 + 1 + 40].copy_from_slice(&bad);
    add("SnapshotChunk: next not canonical", b);
    let ep = chain_epoch_proof(300, 1, 3).encode();
    let cp = |epoch: u64, n: u8, body: &[u8]| {
        [vec![0x55], varint(epoch), vec![n], body.to_vec()].concat()
    };
    add(
        "ChainProof: two proofs",
        cp(300, 2, &[ep.clone(), ep.clone()].concat()),
    );
    add("ChainProof: proof of another epoch", cp(299, 1, &ep));
    add(
        "ChainProof: proof with a trailing byte",
        cp(300, 1, &[ep.clone(), vec![0]].concat()),
    );
    // epoch ‖ n_leaves ‖ `n_pd` digests ‖ system_id ‖ tail (the proof length and bytes).
    let parts = |n_leaves: u64, n_pd: usize, tail: &[u8]| {
        let mut b = varint(300);
        b.extend(varint(n_leaves));
        for i in 0..n_pd {
            b.extend_from_slice(&canon::<52>("snap-pd", i as u32));
        }
        b.push(2);
        b.extend_from_slice(tail);
        cp(300, 1, &b)
    };
    add("ChainProof: leaf count 0", parts(0, 0, &[0]));
    add(
        "ChainProof: leaf count 2^23 + 1",
        parts((1 << 23) + 1, 128, &[0]),
    );
    add(
        "ChainProof: leaf count overlong varint",
        cp(300, 1, &[varint(300), vec![0x81, 0x00]].concat()),
    );
    // n = 3: P(3) = 6 payees (D145).
    add("ChainProof: 5 payees for n = 3", parts(3, 5, &[0]));
    add(
        "ChainProof: 7 payees for n = 3 (the removed chain position, D145)",
        parts(3, 7, &[0]),
    );
    let mut b = parts(3, 6, &[0]);
    let at = 1 + 2 + 1 + 2 + 1 + 4 * 52; // type, epoch, n, epoch, n_leaves, 4 wide digests
    b[at..at + 4].copy_from_slice(&bad);
    add("ChainProof: payee pd not canonical", b);
    add(
        "ChainProof: proof length MAX_EPOCH_PROOF_BYTES + 1 (length only)",
        parts(3, 6, &varint(MAX_EPOCH_PROOF_BYTES + 1)),
    );
    add(
        "StateFields: 2001 sigmas (count only)",
        [vec![0x57], vec![0; 48], varint(2001)].concat(),
    );
    let mut b = enc("StateFields");
    b[1 + 48 + 1 + 136..1 + 48 + 1 + 140].copy_from_slice(&bad);
    add("StateFields: cbq_root element not canonical", b);
    let mut b = enc("StateFields");
    b[1 + 48 + 1 + 120 + 12..1 + 48 + 1 + 120 + 16].copy_from_slice(&0x1_0000u32.to_le_bytes());
    add("StateFields: nf_count limb >= 2^16", b);
}

fn snapshot_state_bytes(n_f: u8, list0: u64) -> Vec<u8> {
    let mut b = vec![0u8; 188];
    b.push(n_f);
    b.extend(std::iter::repeat_n(0u8, 52 * usize::from(n_f)));
    b.extend(std::iter::repeat_n(0u8, 4 * 52));
    b.extend_from_slice(&varint(list0));
    if list0 <= 1024 {
        b.extend(std::iter::repeat_n(0u8, 52 * list0 as usize));
        b.extend(std::iter::repeat_n(0u8, 59));
    }
    b
}

/// A naive left-packed Merkle root (items at level `base`, `height` levels above them).
fn naive_root(items: &[[u8; 52]], height: usize, base: usize) -> [u8; 52] {
    if items.is_empty() {
        return empty_root(base + height);
    }
    if height == 0 {
        return items[0];
    }
    let m = (1usize << (height - 1)).min(items.len());
    kd_core::crypto::h2(
        &naive_root(&items[..m], height - 1, base),
        &naive_root(&items[m..], height - 1, base),
    )
    .unwrap()
}

/// An indexed Merkle tree built by insertion (05 §5.3).
fn imt(nullifiers: &[[u8; 36]]) -> Vec<NfLeaf> {
    let mut leaves = vec![NfLeaf {
        value: [0; 36],
        next: [0; 36],
    }];
    for v in nullifiers {
        let lt = |a: &[u8; 36], b: &[u8; 36]| digest_cmp(a, b).is_lt();
        let i = leaves
            .iter()
            .position(|l| lt(&l.value, v) && (l.next == [0; 36] || lt(v, &l.next)))
            .unwrap();
        let lu = leaves[i].next;
        leaves[i].next = *v;
        leaves.push(NfLeaf {
            value: *v,
            next: lu,
        });
    }
    leaves
}

fn gen_snapshot_chunk() -> Value {
    let mut out = Vec::new();
    let mut push = |name: &str, leaves: &[NfLeaf], complete: bool| {
        let root = chunk_root(leaves).unwrap();
        let nf_root = complete.then(|| h(&nf_root_from_chunk_roots(&[root]).unwrap()));
        out.push(json!({
            "name": name,
            "leaves": leaves.iter().map(leaf_json).collect::<Vec<_>>(),
            "chunk_root": h(&root),
            "sorted": check_sorted_leaves(leaves).is_ok(),
            "complete": complete,
            "nf_root": nf_root,
        }));
    };
    let nfs: Vec<[u8; 36]> = (0..9).map(|i| canon("snap-nf", i)).collect();
    push("genesis tree (sentinel only)", &imt(&[]), true);
    push("one nullifier", &imt(&nfs[..1]), true);
    push("nine nullifiers", &imt(&nfs), true);
    let mut broken = imt(&nfs[..4]);
    broken[2].next = canon("snap-nf", 99);
    push("not a sorted list", &broken, false);
    let arbitrary: Vec<NfLeaf> = (0..5)
        .map(|i| NfLeaf {
            value: canon("snap-av", i),
            next: canon("snap-an", i),
        })
        .collect();
    push("arbitrary leaves (a later chunk)", &arbitrary, false);
    Value::Array(out)
}

fn gen_snapshot_nf_root() -> Value {
    Value::Array(
        [0u32, 1, 2, 3, 5, 8]
            .iter()
            .map(|&m| {
                let roots: Vec<[u8; 52]> = (0..m).map(|i| canon("snap-cr", i)).collect();
                let mut acc = ChunkRootAccumulator::new();
                for r in &roots {
                    acc.push(r).unwrap();
                }
                assert_eq!(acc.root(), naive_root(&roots, 24, 16));
                json!({"name": format!("{m} chunk roots"),
                       "chunk_roots": roots.iter().map(|x| h(x)).collect::<Vec<_>>(),
                       "nf_root": h(&acc.root())})
            })
            .collect(),
    )
}

fn gen_snapshot_frontier() -> Value {
    Value::Array(
        [0usize, 1, 2, 5, 8, 13]
            .iter()
            .map(|&n| {
                let cms: Vec<[u8; 52]> = (0..n as u32).map(|i| canon("snap-ncm", i)).collect();
                let frontier: Vec<[u8; 52]> = (0..32)
                    .filter(|k| (n >> k) & 1 == 1)
                    .map(|k| {
                        let from = (n >> (k + 1)) << (k + 1);
                        naive_root(&cms[from..from + (1 << k)], k, 0)
                    })
                    .collect();
                let root = naive_root(&cms, 32, 0);
                assert_eq!(frontier_root(n as u64, &frontier).unwrap(), root);
                json!({"name": format!("{n} notes"), "note_count": n,
                       "leaves": cms.iter().map(|x| h(x)).collect::<Vec<_>>(),
                       "frontier": frontier.iter().map(|x| h(x)).collect::<Vec<_>>(),
                       "note_root": h(&root)})
            })
            .collect(),
    )
}

fn gen_snapshot_state() -> Value {
    Value::Array(
        [(719u64, 1u32), (783, 2), (63, 3)]
            .iter()
            .map(|&(b, tag)| {
                let stale: [[u8; 52]; 4] =
                    std::array::from_fn(|i| canon("snap-st", tag * 4 + i as u32));
                let lists = queue(tag);
                let cbq = queue_root(b, &stale, &lists).unwrap();
                let s = Sigma::new(
                    &canon("snap-nr", tag),
                    1000 + u64::from(tag),
                    &canon("snap-nfr", tag),
                    3 * 65_536 + u64::from(tag),
                    &cbq,
                )
                .unwrap();
                json!({"name": format!("boundary {b}"), "height": b, "sigma": h(s.as_bytes()),
                       "note_root": h(&s.note_root()), "note_count": s.note_count(),
                       "nf_root": h(&s.nf_root()), "nf_count": s.nf_count(),
                       "cbq_root": h(&s.cbq_root()), "state_root": h(&s.state_root(b)),
                       "stale": stale.iter().map(|x| h(x)).collect::<Vec<_>>(),
                       "queue": lists.iter().map(|l| l.iter().map(|x| h(x)).collect::<Vec<_>>()).collect::<Vec<_>>()})
            })
            .collect(),
    )
}

fn gen_short_id() -> Value {
    let mut out = Vec::new();
    let mut seq = [0u8; 48];
    for (i, b) in seq.iter_mut().enumerate() {
        *b = i as u8;
    }
    for (nonce, wtxid) in [
        (0x0123_4567_89ab_cdefu64, seq),
        (0, [0; 48]),
        (1, [0; 48]),
        (u64::MAX, [0xff; 48]),
        (42, id48("sid", 0)),
        (1 << 63, id48("sid", 1)),
    ] {
        out.push(
            json!({"nonce": nonce, "wtxid": h(&wtxid), "short_id": h(&short_id(nonce, &wtxid))}),
        );
    }
    Value::Array(out)
}

/// A private devnet's genesis Bitcoin hash (`--genesis-btc-hash`, D128).
const PRIVATE_BTC_HASH: &str = "00000000000000000001a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7";

/// `(case name, network name, genesis parameters, genesis Bitcoin hash)`: the presets of the
/// reference daemon (`kd-node` `Network::params` / `genesis_bitcoin_hash`, which its test
/// `network_ids_match_m9_vectors` checks against these entries) and a private devnet with
/// `--genesis-time` and `--genesis-btc-hash` (D128).
fn genesis_cases() -> Vec<(&'static str, &'static str, Params, [u8; 32])> {
    let preset = |n: u8| {
        let mut b = [0u8; 32];
        b[0] = n;
        b
    };
    let devnet = Params {
        genesis_time: 1_700_000_000,
        ..Params::devnet()
    };
    vec![
        ("mainnet", "mainnet", Params::mainnet(), preset(1)),
        (
            "testnet",
            "testnet",
            Params {
                genesis_time: 1_800_000_000,
                ..Params::testnet()
            },
            preset(2),
        ),
        ("devnet", "devnet", devnet.clone(), preset(3)),
        (
            "private devnet (--genesis-time, --genesis-btc-hash)",
            "devnet",
            Params {
                genesis_time: 1_760_000_000,
                ..devnet
            },
            hex::decode(PRIVATE_BTC_HASH).unwrap().try_into().unwrap(),
        ),
    ]
}

fn genesis_id(params: &Params, btc_hash: [u8; 32]) -> [u8; 48] {
    kd_core::ids::block_id(&genesis_block(params, &PoseidonCrypto, btc_hash).0)
}

/// The network id of a preset network (06 §6.7, D134).
fn network_id(name: &str) -> [u8; 32] {
    let (_, net, p, btc) = genesis_cases().into_iter().find(|c| c.0 == name).unwrap();
    kd_p2p::network_id(net, &genesis_id(&p, btc))
}

fn gen_network_id() -> Value {
    Value::Array(
        genesis_cases()
            .into_iter()
            .map(|(name, net, p, btc)| {
                let g = genesis_id(&p, btc);
                let id = kd_p2p::network_id(net, &g);
                // Two KDF inputs (01 §1.3).
                assert_eq!(
                    id,
                    kdf::kdf_array::<32>("network", &[net.as_bytes(), &g]).unwrap()
                );
                json!({
                    "name": name, "network": net, "genesis_time": p.genesis_time,
                    "bitcoin_hash": h(&btc), "genesis_id": h(&g), "id": h(&id),
                })
            })
            .collect(),
    )
}

fn hellos() -> Vec<(&'static str, Hello)> {
    let onion = format!("{}.onion:18480", "b".repeat(56));
    vec![
        (
            "mainnet, no address",
            Hello {
                network_id: network_id("mainnet"),
                protocol_version: PROTOCOL_VERSION,
                best_height: 0,
                services: Services::FULL,
                anon_address: None,
            },
        ),
        (
            "testnet, onion address, all known services",
            Hello {
                network_id: network_id("testnet"),
                protocol_version: 1,
                best_height: 123_456,
                services: Services::KNOWN,
                anon_address: Some(AnonAddress::new(&onion).unwrap()),
            },
        ),
        (
            "devnet, short onion address, unknown service bits 63, 3 (retired REGISTRY) and 5 \
             (retired I2P)",
            Hello {
                network_id: network_id("devnet"),
                protocol_version: 7,
                best_height: u64::MAX,
                services: Services(1 << 63 | 1 << 5 | 1 << 3),
                anon_address: Some(AnonAddress::new("abc.onion").unwrap()),
            },
        ),
    ]
}

fn gen_hello() -> Value {
    Value::Array(
        hellos()
            .iter()
            .map(|(name, m)| {
                let b = m.encode();
                assert_eq!(Hello::decode(&b).as_ref(), Ok(m));
                json!({
                    "name": name, "hex": h(&b), "network_id": h(&m.network_id),
                    "protocol_version": m.protocol_version, "best_height": m.best_height,
                    "services": m.services.0, "address": m.anon_address.as_ref().map(AnonAddress::as_str),
                })
            })
            .collect(),
    )
}

fn gen_hello_invalid() -> Value {
    let plain = hellos()[0].1.encode();
    let with = hellos()[2].1.encode();
    let mut v: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("52 bytes", plain[..52].to_vec()),
        ("trailing byte", [plain.clone(), vec![0]].concat()),
        ("address truncated", with[..with.len() - 1].to_vec()),
        (
            "address with trailing byte",
            [with.clone(), vec![b'x']].concat(),
        ),
    ];
    let mut b = plain[..53].to_vec();
    b[52] = 7;
    b.extend_from_slice(b"abc.com");
    v.push(("address not .onion", b));
    let mut b = plain[..53].to_vec();
    b[52] = 9;
    b.extend_from_slice(b"ABC.onion");
    v.push(("upper-case address", b));
    let mut b = plain[..53].to_vec();
    b[52] = 11;
    b.extend_from_slice(b"abc.onion:0");
    v.push(("address with port 0", b));
    let mut b = plain[..53].to_vec();
    b[52] = 7;
    b.extend_from_slice(b"abc.i2p");
    v.push(("former I2P address (D139)", b));
    Value::Array(
        v.into_iter()
            .map(|(name, b)| {
                assert!(Hello::decode(&b).is_err(), "{name}");
                json!({"name": name, "hex": h(&b)})
            })
            .collect(),
    )
}

fn generate() -> Value {
    json!({
        "description": "krado M9 P2P conformance vectors (spec 06 §6.7); schema in docs/testing.md; checked by refimpl/check_m9_vectors.py",
        "short_id": gen_short_id(),
        "network_id": gen_network_id(),
        "hello": gen_hello(),
        "hello_invalid": gen_hello_invalid(),
        "message": gen_messages(),
        "message_invalid": gen_message_invalid(),
        "snapshot_chunk": gen_snapshot_chunk(),
        "snapshot_nf_root": gen_snapshot_nf_root(),
        "snapshot_frontier": gen_snapshot_frontier(),
        "snapshot_state": gen_snapshot_state(),
    })
}

#[test]
#[ignore = "regenerates tests/vectors/m9_p2p.json"]
fn generate_vectors() {
    let mut s = serde_json::to_string_pretty(&generate()).unwrap();
    s.push('\n');
    std::fs::write(PATH, s).unwrap();
}

#[test]
fn committed_vectors_match() {
    let committed: Value = serde_json::from_str(
        &std::fs::read_to_string(PATH).expect("m9_p2p.json exists; run the ignored generator"),
    )
    .unwrap();
    assert!(
        committed == generate(),
        "m9_p2p.json is stale: run `cargo test -p kd-p2p --test m9_vectors -- --ignored generate_vectors`"
    );
}
