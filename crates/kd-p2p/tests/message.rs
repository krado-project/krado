//! Message codec tests: round trips, canonicality, bounds, size policy.

#![allow(clippy::unwrap_used)]

use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use kd_core::field::P;
use kd_core::payee::payee_count;
use kd_core::types::{
    BlockBody, Coinbase, CoinbaseOutput, EpochProof, Header, KEM_CT_BYTES, MAX_COINBASE_CLAIMS,
    MAX_COINBASE_OUTPUTS, MAX_EPOCH_PAYEES, MAX_EPOCH_PROOF_BYTES, MAX_EPOCH_PROOFS_DECODE,
    MAX_EXTRA_NONCE, MAX_LEAF_COUNT, MAX_PROOF_BYTES, MAX_PROOFS_PER_WITNESS, MAX_TXS_PER_BLOCK,
    Output, Proof, Shape, Tx, Witness,
};
use kd_core::wire::DecodeError as WireError;
use kd_p2p::framing::{FrameError, FrameReader, FrameSizePolicy, FrameWriter, FramingConfig};
use kd_p2p::handshake::{AnonAddress, MAX_ANON_ADDRESS_LEN};
use kd_p2p::message::*;
use kd_p2p::snapshot::{
    CHUNK_LEAVES, MAX_CHUNK_ROOTS_PER_PAGE, MAX_CHUNKS, MAX_FRONTIER, MAX_QUEUE_LIST,
    MAX_STATE_FIELDS, NfLeaf, QUEUE_LISTS, QUEUE_STALE, Sigma, SnapshotChunk, SnapshotManifest,
    SnapshotState,
};
use proptest::prelude::*;
use proptest::strategy::Union;

// ---------------------------------------------------------------------------
// Strategies
// ---------------------------------------------------------------------------

fn elems_to_bytes<const N: usize>(e: &[u32]) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, x) in e.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
    }
    out
}

fn digest() -> impl Strategy<Value = [u8; 36]> {
    proptest::array::uniform9(0..P).prop_map(|a| elems_to_bytes(&a))
}

fn wide() -> impl Strategy<Value = [u8; 52]> {
    proptest::array::uniform13(0..P).prop_map(|a| elems_to_bytes(&a))
}

fn id() -> impl Strategy<Value = [u8; 48]> {
    any::<[u8; 48]>()
}

fn proof_digest() -> impl Strategy<Value = [u8; 52]> {
    proptest::array::uniform13(0..P).prop_map(|a| elems_to_bytes(&a))
}

fn header() -> impl Strategy<Value = Header> {
    (
        (any::<u64>(), any::<u64>(), id(), id(), id()),
        (proof_digest(), id(), any::<u64>()),
        (any::<u128>(), any::<u128>(), any::<u64>(), any::<u64>()),
    )
        .prop_map(
            |(
                (height, timestamp, prev_id, tx_root, witness_root),
                (state_root, epoch_root, weight),
                (fees, generated, epochs_proven, nonce),
            )| Header {
                height,
                timestamp,
                prev_id,
                tx_root,
                witness_root,
                state_root,
                epoch_root,
                weight,
                fees,
                generated,
                epochs_proven,
                nonce,
            },
        )
}

fn output() -> impl Strategy<Value = Output> {
    (
        wide(),
        any::<[u8; 8]>(),
        any::<[u8; 8]>(),
        proptest::option::of(any::<u8>()),
    )
        .prop_map(|(cm, tag, enc_v, ct)| Output {
            cm,
            tag,
            enc_v,
            kem_ct: ct.map(|b| Box::new([b; KEM_CT_BYTES])),
        })
}

fn tx() -> impl Strategy<Value = Tx> {
    any::<bool>().prop_flat_map(|eight| {
        let shape = if eight {
            Shape::EightToTwo
        } else {
            Shape::TwoToTwo
        };
        (
            0u8..4,
            any::<u8>(),
            proptest::collection::vec(digest(), shape.inputs()),
            output(),
            output(),
        )
            .prop_map(move |(fee_tier, anchor, nullifiers, o0, o1)| Tx {
                shape,
                fee_tier,
                anchor,
                nullifiers,
                outputs: [o0, o1],
            })
    })
}

fn proof() -> impl Strategy<Value = Proof> {
    (any::<u8>(), proptest::collection::vec(any::<u8>(), 0..48))
        .prop_map(|(system_id, bytes)| Proof { system_id, bytes })
}

fn witness() -> impl Strategy<Value = Witness> {
    proptest::collection::vec(proof(), 1..=usize::from(MAX_PROOFS_PER_WITNESS))
        .prop_map(|proofs| Witness { proofs })
}

fn tx_with_witness() -> impl Strategy<Value = TxWithWitness> {
    (tx(), witness()).prop_map(|(tx, witness)| TxWithWitness { tx, witness })
}

fn coinbase() -> impl Strategy<Value = Coinbase> {
    (
        any::<u64>(),
        proptest::collection::vec(
            (wide(), any::<u64>()).prop_map(|(pd, value)| CoinbaseOutput { pd, value }),
            0..4,
        ),
        proptest::collection::vec(any::<u8>(), 0..=MAX_EXTRA_NONCE),
        proptest::collection::vec(
            prop_oneof![1u64..1000, Just(MAX_LEAF_COUNT)],
            0..=usize::from(MAX_COINBASE_CLAIMS),
        ),
    )
        .prop_map(|(height, outputs, extra_nonce, claims)| Coinbase {
            height,
            outputs,
            claims,
            extra_nonce,
        })
}

/// Well-formed epoch proofs (05 §5.10): a leaf count and `P(n)` canonical payees (repeats
/// allowed).
fn epoch_proof() -> impl Strategy<Value = EpochProof> {
    (
        any::<u64>(),
        prop_oneof![1u64..=300, Just(MAX_LEAF_COUNT)],
        proof(),
    )
        .prop_flat_map(|(epoch, n_leaves, proof)| {
            proptest::collection::vec(wide(), payee_count(n_leaves)).prop_map(move |payees| {
                EpochProof {
                    epoch,
                    n_leaves,
                    payees,
                    proof: proof.clone(),
                }
            })
        })
}

fn block_body() -> impl Strategy<Value = BlockBody> {
    (
        coinbase(),
        proptest::collection::vec(tx(), 0..4),
        proptest::collection::vec(epoch_proof(), 0..3),
    )
        .prop_map(|(coinbase, txs, epoch_proofs)| BlockBody {
            coinbase,
            txs,
            epoch_proofs,
        })
}

fn port() -> impl Strategy<Value = u16> {
    1..=u16::MAX
}

fn peer_addr() -> impl Strategy<Value = PeerAddr> {
    prop_oneof![
        (any::<[u8; 4]>(), port()).prop_map(|(ip, port)| PeerAddr::Ipv4 {
            ip: Ipv4Addr::from(ip),
            port
        }),
        (any::<[u8; 16]>(), port())
            .prop_filter("not IPv4-mapped", |(ip, _)| Ipv6Addr::from(*ip)
                .to_ipv4_mapped()
                .is_none())
            .prop_map(|(ip, port)| PeerAddr::Ipv6 {
                ip: Ipv6Addr::from(ip),
                port
            }),
        ("[a-z2-7]{56}\\.onion(:[1-9][0-9]{0,3})?")
            .prop_map(|s| PeerAddr::Anon(AnonAddress::new(&s).unwrap())),
    ]
}

fn epoch_inv() -> impl Strategy<Value = Vec<EpochProofInv>> {
    proptest::collection::vec(
        (any::<u64>(), id()).prop_map(|(epoch, id)| EpochProofInv { epoch, id }),
        0..=MAX_INV_EPOCH_PROOFS,
    )
}

fn sigma() -> impl Strategy<Value = Sigma> {
    ((wide(), any::<u64>(), wide(), any::<u64>()), proof_digest()).prop_map(
        |((note_root, note_count, nf_root, nf_count), cbq_root)| {
            Sigma::new(&note_root, note_count, &nf_root, nf_count, &cbq_root).unwrap()
        },
    )
}

fn snapshot_state() -> impl Strategy<Value = SnapshotState> {
    (
        sigma(),
        proptest::collection::vec(wide(), 0..=MAX_FRONTIER),
        proptest::array::uniform4(proof_digest()),
        proptest::collection::vec(proptest::collection::vec(wide(), 0..3), QUEUE_LISTS),
    )
        .prop_map(|(sigma, frontier, stale, queue)| SnapshotState {
            sigma,
            frontier,
            stale,
            queue: queue.try_into().unwrap(),
        })
}

fn snapshot_manifest() -> impl Strategy<Value = SnapshotManifest> {
    let available = (any::<u64>(), id(), 1u32..=MAX_CHUNKS)
        .prop_flat_map(|(epoch, block_id, n_chunks)| {
            (
                Just((epoch, block_id, n_chunks)),
                prop_oneof![Just(0u32), 0..=n_chunks],
            )
        })
        .prop_flat_map(|((epoch, block_id, n_chunks), start)| {
            let room = usize::try_from(n_chunks - start).unwrap().min(5);
            (
                Just((epoch, block_id, n_chunks, start)),
                proptest::option::of(snapshot_state()),
                proptest::collection::vec(wide(), 0..=room),
            )
        })
        .prop_map(
            |((epoch, block_id, n_chunks, start), state, chunk_roots)| SnapshotManifest {
                epoch,
                block_id,
                start,
                n_chunks,
                // The state part travels exactly on the first page.
                state: if start == 0 {
                    Some(Box::new(state.unwrap_or_else(|| SnapshotState {
                        sigma: Sigma::from_bytes([0; 188]).unwrap(),
                        frontier: vec![],
                        stale: [[0; 52]; QUEUE_STALE],
                        queue: std::array::from_fn(|_| vec![]),
                    })))
                } else {
                    None
                },
                chunk_roots,
            },
        );
    prop_oneof![
        (any::<u64>(), 0..MAX_CHUNKS)
            .prop_map(|(epoch, start)| SnapshotManifest::unavailable(epoch, start)),
        available,
    ]
}

fn nf_leaf() -> impl Strategy<Value = NfLeaf> {
    (digest(), digest()).prop_map(|(value, next)| NfLeaf { value, next })
}

/// A structurally valid 05 §5.10 epoch proof of `epoch`.
fn epoch_proof_of(epoch: u64) -> impl Strategy<Value = EpochProof> {
    epoch_proof().prop_map(move |e| EpochProof { epoch, ..e })
}

fn message() -> impl Strategy<Value = Message> {
    use proptest::collection::vec;
    let arms: Vec<BoxedStrategy<Message>> = vec![
        any::<u64>().prop_map(Message::Ping).boxed(),
        any::<u64>().prop_map(Message::Pong).boxed(),
        Just(Message::GetPeers).boxed(),
        vec(peer_addr(), 0..20).prop_map(Message::Peers).boxed(),
        (peer_addr(), any::<[u8; 32]>())
            .prop_map(|(a, fp)| Message::RpcEndpoint(a, fp))
            .boxed(),
        vec(
            (peer_addr(), any::<[u8; 32]>(), 0..=MAX_PUBLIC_NODE_AGE),
            0..20,
        )
        .prop_map(Message::PublicNodes)
        .boxed(),
        (vec(id(), 0..=MAX_LOCATOR_IDS), id())
            .prop_map(|(locator, stop)| Message::GetHeaders { locator, stop })
            .boxed(),
        vec(header(), 0..8).prop_map(Message::Headers).boxed(),
        vec(id(), 0..=MAX_BLOCK_DATA_IDS)
            .prop_map(Message::GetBlockData)
            .boxed(),
        vec(id(), 1..=MAX_BLOCK_DATA_IDS)
            .prop_map(Message::BlockNotFound)
            .boxed(),
        (header(), block_body())
            .prop_map(|(header, body)| Message::BlockData(Box::new(BlockData { header, body })))
            .boxed(),
        (id(), 0u32..1_000_000)
            .prop_map(|(block_id, start)| Message::GetWitness { block_id, start })
            .boxed(),
        (id(), 0u32..1_000_000, vec(witness(), 0..5))
            .prop_map(|(block_id, start, witnesses)| Message::Witness {
                block_id,
                start,
                witnesses,
            })
            .boxed(),
        vec(
            (id(), id()).prop_map(|(txid, wtxid)| TxInv { txid, wtxid }),
            0..50,
        )
        .prop_map(Message::InvTx)
        .boxed(),
        vec(id(), 0..50).prop_map(Message::GetTx).boxed(),
        tx_with_witness()
            .prop_map(|t| Message::Tx(Box::new(t)))
            .boxed(),
        tx_with_witness()
            .prop_map(|t| Message::StemTx(Box::new(t)))
            .boxed(),
        epoch_inv().prop_map(Message::InvEpochProof).boxed(),
        epoch_inv().prop_map(Message::GetEpochProof).boxed(),
        epoch_proof().prop_map(Message::EpochProof).boxed(),
        (
            header(),
            coinbase(),
            vec(epoch_proof(), 0..3),
            any::<u64>(),
            vec(any::<[u8; SHORT_ID_LEN]>(), 0..100),
        )
            .prop_map(|(header, coinbase, epoch_proofs, nonce, short_ids)| {
                Message::CompactBlock(Box::new(CompactBlock {
                    header,
                    coinbase,
                    epoch_proofs,
                    nonce,
                    short_ids,
                }))
            })
            .boxed(),
        (
            id(),
            proptest::collection::btree_set(0u32..1_000_000, 0..200),
        )
            .prop_map(|(block_id, set)| Message::GetBlockTxs {
                block_id,
                indexes: set.into_iter().collect(),
            })
            .boxed(),
        (id(), vec(tx_with_witness(), 0..4))
            .prop_map(|(block_id, txs)| Message::BlockTxs { block_id, txs })
            .boxed(),
        (any::<u64>(), 0..MAX_CHUNKS)
            .prop_map(|(epoch, start)| Message::GetSnapshotManifest { epoch, start })
            .boxed(),
        snapshot_manifest()
            .prop_map(|m| Message::SnapshotManifest(Box::new(m)))
            .boxed(),
        (any::<u64>(), 0..MAX_CHUNKS)
            .prop_map(|(epoch, index)| Message::GetSnapshotChunk { epoch, index })
            .boxed(),
        (any::<u64>(), 0..MAX_CHUNKS, vec(nf_leaf(), 0..6))
            .prop_map(|(epoch, index, leaves)| {
                Message::SnapshotChunk(SnapshotChunk {
                    epoch,
                    index,
                    leaves,
                })
            })
            .boxed(),
        any::<u64>().prop_map(Message::GetChainProof).boxed(),
        any::<u64>()
            .prop_flat_map(|epoch| (Just(epoch), proptest::option::of(epoch_proof_of(epoch))))
            .prop_map(|(epoch, proof)| Message::ChainProof { epoch, proof })
            .boxed(),
        (id(), 0..=u16::try_from(MAX_STATE_FIELDS).unwrap())
            .prop_map(|(block_id, n)| Message::GetStateFields { block_id, n })
            .boxed(),
        (id(), vec(sigma(), 0..4))
            .prop_map(|(block_id, sigmas)| Message::StateFields { block_id, sigmas })
            .boxed(),
    ];
    assert_eq!(arms.len(), MessageType::ALL.len());
    Union::new(arms)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn round_trip(m in message()) {
        let enc = m.encode();
        prop_assert_eq!(enc[0], m.message_type().as_u8());
        prop_assert!(enc.len() as u64 <= u64::from(m.message_type().max_len()));
        prop_assert_eq!(Message::decode(&enc), Ok(m));
    }

    #[test]
    fn trailing_byte_rejected(m in message(), extra in any::<u8>()) {
        let mut enc = m.encode();
        enc.push(extra);
        prop_assert!(Message::decode(&enc).is_err());
    }

    #[test]
    fn truncation_rejected(m in message(), cut in any::<proptest::sample::Index>()) {
        let enc = m.encode();
        let cut = cut.index(enc.len());
        prop_assert!(Message::decode(&enc[..cut]).is_err());
    }

    #[test]
    fn arbitrary_bytes_never_panic(b in proptest::collection::vec(any::<u8>(), 0..300)) {
        // Whatever decodes must re-encode to the same bytes (canonicality).
        if let Ok(m) = Message::decode(&b) {
            prop_assert_eq!(m.encode(), b);
        }
    }

    #[test]
    fn mutated_encodings_are_canonical(m in message(), pos in any::<proptest::sample::Index>(), x in 1u8..) {
        let mut enc = m.encode();
        let i = pos.index(enc.len());
        enc[i] ^= x;
        if let Ok(d) = Message::decode(&enc) {
            prop_assert_eq!(d.encode(), enc);
        }
    }
}

// ---------------------------------------------------------------------------
// Specific rejections
// ---------------------------------------------------------------------------

fn body_err(payload: &[u8]) -> WireError {
    match Message::decode(payload) {
        Err(DecodeError::Body { source, .. }) => source,
        other => panic!("expected a body error, got {other:?}"),
    }
}

fn sample_header() -> Header {
    Header {
        height: 5,
        timestamp: 1_800_000_000,
        prev_id: [1; 48],
        tx_root: [2; 48],
        witness_root: [3; 48],
        state_root: [4; 52],
        epoch_root: [5; 48],
        weight: 4_000,
        fees: 7,
        generated: 1 << 50,
        epochs_proven: 1,
        nonce: 6,
    }
}

fn sample_tx() -> TxWithWitness {
    TxWithWitness {
        tx: Tx {
            shape: Shape::TwoToTwo,
            fee_tier: 1,
            anchor: 9,
            nullifiers: vec![[7; 36], [8; 36]],
            outputs: [
                Output {
                    cm: [9; 52],
                    tag: [1; 8],
                    enc_v: [2; 8],
                    kem_ct: None,
                },
                Output {
                    cm: [10; 52],
                    tag: [3; 8],
                    enc_v: [4; 8],
                    kem_ct: None,
                },
            ],
        },
        witness: Witness {
            proofs: vec![Proof {
                system_id: 1,
                bytes: vec![0xAB; 10],
            }],
        },
    }
}

fn sample_coinbase() -> Coinbase {
    Coinbase {
        height: 5,
        outputs: vec![CoinbaseOutput {
            pd: [11; 52],
            value: 1000,
        }],
        claims: vec![2],
        extra_nonce: vec![],
    }
}

fn sample_epoch_proof() -> EpochProof {
    EpochProof {
        epoch: 2,
        n_leaves: 1,
        payees: vec![[12; 52]; payee_count(1)],
        proof: Proof {
            system_id: 2,
            bytes: vec![1, 2, 3],
        },
    }
}

#[test]
fn empty_and_unknown_types_rejected() {
    assert_eq!(Message::decode(&[]), Err(DecodeError::Empty));
    for b in 0..=u8::MAX {
        match MessageType::from_u8(b) {
            Some(t) => assert_eq!(t.as_u8(), b),
            None => {
                assert_eq!(Message::decode(&[b]), Err(DecodeError::UnknownType(b)));
                assert_eq!(
                    Message::decode(&[b, 0, 0]),
                    Err(DecodeError::UnknownType(b))
                );
            }
        }
    }
    let known = (0..=u8::MAX)
        .filter(|&b| MessageType::from_u8(b).is_some())
        .count();
    assert_eq!(known, MessageType::ALL.len());
}

#[test]
fn trailing_bytes_rejected() {
    let samples = [
        Message::GetPeers,
        Message::Pong(1),
        Message::Headers(vec![sample_header()]),
        Message::Tx(Box::new(sample_tx())),
        Message::EpochProof(sample_epoch_proof()),
        Message::BlockData(Box::new(BlockData {
            header: sample_header(),
            body: BlockBody {
                coinbase: sample_coinbase(),
                txs: vec![sample_tx().tx],
                epoch_proofs: vec![],
            },
        })),
        Message::GetBlockTxs {
            block_id: [0; 48],
            indexes: vec![1, 5],
        },
    ];
    for m in samples {
        let mut enc = m.encode();
        assert_eq!(Message::decode(&enc).as_ref(), Ok(&m));
        enc.push(0);
        if matches!(m.message_type(), MessageType::GetPeers | MessageType::Pong) {
            // Fixed-size types: the extra byte already exceeds the type's maximum.
            assert!(matches!(
                Message::decode(&enc),
                Err(DecodeError::TooLarge { .. })
            ));
        } else {
            assert_eq!(body_err(&enc), WireError::Trailing(1), "{m:?}");
        }
    }
}

fn is_over_bound(r: Result<Message, DecodeError>) -> bool {
    matches!(
        r,
        Err(DecodeError::TooLarge { .. })
            | Err(DecodeError::Body {
                source: WireError::TooLarge { .. },
                ..
            })
    )
}

#[test]
fn over_bound_counts_rejected() {
    let ipv4 = PeerAddr::Ipv4 {
        ip: Ipv4Addr::new(1, 2, 3, 4),
        port: 8,
    };
    let over: Vec<Message> = vec![
        Message::Peers(vec![ipv4.clone(); MAX_PEERS + 1]),
        Message::PublicNodes(vec![(ipv4.clone(), [0; 32], 0); MAX_PUBLIC_NODES + 1]),
        Message::GetHeaders {
            locator: vec![[0; 48]; MAX_LOCATOR_IDS + 1],
            stop: [0; 48],
        },
        Message::Headers(vec![sample_header(); MAX_HEADERS + 1]),
        Message::GetBlockData(vec![[0; 48]; MAX_BLOCK_DATA_IDS + 1]),
        Message::BlockNotFound(vec![[0; 48]; MAX_BLOCK_DATA_IDS + 1]),
        Message::InvTx(vec![
            TxInv {
                txid: [0; 48],
                wtxid: [0; 48]
            };
            MAX_INV_TX + 1
        ]),
        Message::GetTx(vec![[0; 48]; MAX_GET_TX + 1]),
        Message::InvEpochProof(vec![
            EpochProofInv {
                epoch: 0,
                id: [0; 48]
            };
            MAX_INV_EPOCH_PROOFS + 1
        ]),
        Message::GetEpochProof(vec![
            EpochProofInv {
                epoch: 0,
                id: [0; 48]
            };
            MAX_INV_EPOCH_PROOFS + 1
        ]),
        Message::GetBlockTxs {
            block_id: [0; 48],
            indexes: (0..=u32::try_from(MAX_BLOCK_TXS).unwrap()).collect(),
        },
        Message::BlockTxs {
            block_id: [0; 48],
            txs: vec![sample_tx(); MAX_BLOCK_TXS + 1],
        },
        Message::CompactBlock(Box::new(CompactBlock {
            header: sample_header(),
            coinbase: sample_coinbase(),
            epoch_proofs: vec![sample_epoch_proof(); usize::from(MAX_EPOCH_PROOFS_DECODE) + 1],
            nonce: 0,
            short_ids: vec![],
        })),
        Message::GetWitness {
            block_id: [0; 48],
            start: u32::try_from(MAX_TXS_PER_BLOCK).unwrap(),
        },
        Message::Witness {
            block_id: [0; 48],
            start: u32::try_from(MAX_TXS_PER_BLOCK).unwrap(),
            witnesses: vec![],
        },
        Message::GetBlockTxs {
            block_id: [0; 48],
            indexes: vec![u32::try_from(MAX_TXS_PER_BLOCK).unwrap()],
        },
    ];
    for m in over {
        let t = m.message_type();
        assert!(is_over_bound(Message::decode(&m.encode())), "{t:?}");
    }

    // At the bound itself the same lists are accepted.
    let at = Message::GetHeaders {
        locator: vec![[0; 48]; MAX_LOCATOR_IDS],
        stop: [0; 48],
    };
    assert_eq!(Message::decode(&at.encode()).as_ref(), Ok(&at));

    // Witness: start + count must stay within a block.
    let mut b = vec![MessageType::Witness.as_u8()];
    b.extend_from_slice(&[0; 48]);
    b.extend_from_slice(&[0x01]); // start = 1
    b.extend_from_slice(&[0xC0, 0x84, 0x3D]); // count = 1_000_000
    assert!(matches!(body_err(&b), WireError::TooLarge { .. }));

    // Short ids: a count above the bound is refused before any allocation.
    let mut c = Message::CompactBlock(Box::new(CompactBlock {
        header: sample_header(),
        coinbase: sample_coinbase(),
        epoch_proofs: vec![],
        nonce: 0,
        short_ids: vec![],
    }))
    .encode();
    c.pop(); // count 0
    c.extend_from_slice(&[0xC1, 0x84, 0x3D]); // 1_000_001
    assert!(matches!(body_err(&c), WireError::TooLarge { .. }));

    // A count within bound but larger than the remaining data: Eof, no allocation.
    let mut h = vec![MessageType::Headers.as_u8()];
    h.extend_from_slice(&[0xD0, 0x0F]); // 2000 headers, none present
    assert_eq!(body_err(&h), WireError::Eof);
}

#[test]
fn block_tx_indexes_strictly_increasing() {
    for bad in [vec![3u32, 3], vec![5, 4], vec![0, 2, 1]] {
        let m = Message::GetBlockTxs {
            block_id: [0; 48],
            indexes: bad,
        };
        assert!(matches!(body_err(&m.encode()), WireError::Invalid(_)));
    }
    // Non-canonical varint index.
    let mut b = vec![MessageType::GetBlockTxs.as_u8()];
    b.extend_from_slice(&[0; 48]);
    b.extend_from_slice(&[1, 0x80, 0x00]);
    assert_eq!(body_err(&b), WireError::Varint);
}

#[test]
fn non_canonical_embedded_values_rejected() {
    let p = P.to_le_bytes();
    let mut bad_digest = [0u8; 36];
    bad_digest[..4].copy_from_slice(&p);
    let mut bad_wide = [0u8; 52];
    bad_wide[48..].copy_from_slice(&p);

    let mut h = sample_header();
    let mut bad_pdg = [0u8; 52];
    bad_pdg[48..].copy_from_slice(&p);
    h.state_root = bad_pdg;
    let mut t = sample_tx();
    t.tx.nullifiers[1] = bad_digest;
    let mut t_cm = sample_tx();
    t_cm.tx.outputs[1].cm = bad_wide;
    let mut cb = sample_coinbase();
    cb.outputs[0].pd = bad_wide;
    let mut ep = sample_epoch_proof();
    ep.payees[0] = bad_wide;

    let compact = |header: Header, coinbase: Coinbase, eps: Vec<EpochProof>| {
        Message::CompactBlock(Box::new(CompactBlock {
            header,
            coinbase,
            epoch_proofs: eps,
            nonce: 1,
            short_ids: vec![[1; 6]],
        }))
    };
    let block =
        |header: Header, body: BlockBody| Message::BlockData(Box::new(BlockData { header, body }));
    let body = |coinbase: Coinbase, txs: Vec<Tx>, eps: Vec<EpochProof>| BlockBody {
        coinbase,
        txs,
        epoch_proofs: eps,
    };
    let cases = vec![
        Message::Headers(vec![sample_header(), h.clone()]),
        Message::Tx(Box::new(t.clone())),
        Message::StemTx(Box::new(t_cm.clone())),
        Message::BlockTxs {
            block_id: [0; 48],
            txs: vec![sample_tx(), t.clone()],
        },
        Message::EpochProof(ep.clone()),
        compact(h.clone(), sample_coinbase(), vec![]),
        compact(sample_header(), cb.clone(), vec![]),
        compact(sample_header(), sample_coinbase(), vec![ep.clone()]),
        block(h, body(sample_coinbase(), vec![], vec![])),
        block(sample_header(), body(cb, vec![], vec![])),
        block(sample_header(), body(sample_coinbase(), vec![t.tx], vec![])),
        block(sample_header(), body(sample_coinbase(), vec![], vec![ep])),
    ];
    for m in cases {
        assert_eq!(
            body_err(&m.encode()),
            WireError::NonCanonical,
            "{:?}",
            m.message_type()
        );
    }
}

#[test]
fn peer_address_rules() {
    let enc = |kind: u8, data: &[u8]| {
        let mut b = vec![MessageType::Peers.as_u8(), 1, kind];
        b.extend_from_slice(data);
        b
    };
    // IPv4 with port 0.
    assert!(matches!(
        body_err(&enc(4, &[1, 2, 3, 4, 0, 0])),
        WireError::Invalid(_)
    ));
    // IPv4-mapped IPv6 (a second encoding of an IPv4 address).
    let mut mapped = Ipv4Addr::new(1, 2, 3, 4).to_ipv6_mapped().octets().to_vec();
    mapped.extend_from_slice(&[1, 0]);
    assert!(matches!(body_err(&enc(6, &mapped)), WireError::Invalid(_)));
    // Unknown kind.
    assert!(matches!(body_err(&enc(5, &[0; 6])), WireError::Invalid(_)));
    // The former I2P kind 0x11 (removed by D139) and invalid strings.
    let onion = format!("{}.onion", "a".repeat(56));
    let mut s = vec![u8::try_from(onion.len()).unwrap()];
    s.extend_from_slice(onion.as_bytes());
    assert!(Message::decode(&enc(ADDR_ONION, &s)).is_ok());
    assert!(matches!(body_err(&enc(0x11, &s)), WireError::Invalid(_)));
    let i2p = b"ukeu3k5oycgaauneqgtnvselmt4yemvoilkln7jpvamvfx7dnkdq.b32.i2p";
    let mut s = vec![u8::try_from(i2p.len()).unwrap()];
    s.extend_from_slice(i2p);
    assert!(matches!(body_err(&enc(0x11, &s)), WireError::Invalid(_)));
    for bad in [
        &b"UPPER.onion"[..],
        b"x.onion:0",
        b"x.onion:65536",
        b"",
        b"a b.onion",
        b"x.i2p",
        &i2p[..],
    ] {
        let mut s = vec![u8::try_from(bad.len()).unwrap()];
        s.extend_from_slice(bad);
        assert!(Message::decode(&enc(ADDR_ONION, &s)).is_err(), "{bad:?}");
    }
    // Port is little-endian.
    let m = Message::Peers(vec![PeerAddr::Ipv4 {
        ip: Ipv4Addr::new(10, 0, 0, 1),
        port: 0x1234,
    }]);
    assert_eq!(m.encode(), vec![0x04, 1, 4, 10, 0, 0, 1, 0x34, 0x12]);
}

#[test]
fn short_id_vectors() {
    // Independently computed with Python hashlib.sha3_384 (D340: a 6-byte prefix).
    let mut wtxid = [0u8; 48];
    for (i, b) in wtxid.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap();
    }
    assert_eq!(
        short_id(0x0123_4567_89ab_cdef, &wtxid),
        [0xb7, 0xb3, 0x7d, 0xd4, 0x65, 0xcb]
    );
    assert_eq!(short_id(0, &[0; 48]), [0x98, 0xf5, 0xaf, 0x2e, 0xc6, 0xaa]);
    assert_ne!(short_id(1, &[0; 48]), short_id(0, &[0; 48]));
}

#[test]
fn wire_format_examples() {
    assert_eq!(
        Message::Ping(0x0102_0304_0506_0708).encode(),
        vec![0x01, 8, 7, 6, 5, 4, 3, 2, 1]
    );
    assert_eq!(Message::GetPeers.encode(), vec![0x03]);
    // The retired registry type bytes (D132) are unknown types.
    for t in [0x40u8, 0x41, 0x58, 0x59, 0x5A, 0x5B] {
        assert_eq!(MessageType::from_u8(t), None);
        assert!(Message::decode(&[t, 0]).is_err());
    }
    let gw = Message::GetWitness {
        block_id: [0xEE; 48],
        start: 300,
    }
    .encode();
    assert_eq!(gw[0], 0x14);
    assert_eq!(&gw[49..], &[0xAC, 0x02]);
}

// ---------------------------------------------------------------------------
// Size policy
// ---------------------------------------------------------------------------

fn max_header() -> Header {
    Header {
        height: u64::MAX,
        timestamp: u64::MAX,
        weight: u64::MAX,
        fees: u128::MAX,
        generated: u128::MAX,
        epochs_proven: u64::MAX,
        ..sample_header()
    }
}

fn max_tx() -> Tx {
    Tx {
        shape: Shape::EightToTwo,
        fee_tier: 3,
        anchor: 255,
        nullifiers: vec![[0; 36]; 8],
        outputs: [
            Output {
                cm: [0; 52],
                tag: [0; 8],
                enc_v: [0; 8],
                kem_ct: Some(Box::new([0; KEM_CT_BYTES])),
            },
            Output {
                cm: [0; 52],
                tag: [0; 8],
                enc_v: [0; 8],
                kem_ct: Some(Box::new([0; KEM_CT_BYTES])),
            },
        ],
    }
}

fn max_witness() -> Witness {
    Witness {
        proofs: vec![
            Proof {
                system_id: 1,
                bytes: vec![0; usize::try_from(MAX_PROOF_BYTES).unwrap()],
            };
            usize::from(MAX_PROOFS_PER_WITNESS)
        ],
    }
}

fn max_epoch_proof() -> EpochProof {
    EpochProof {
        epoch: u64::MAX,
        n_leaves: MAX_LEAF_COUNT,
        payees: (0..payee_count(MAX_LEAF_COUNT))
            .map(|i| {
                let mut pd = [0u8; 52];
                pd[..4].copy_from_slice(&u32::try_from(i).unwrap().to_le_bytes());
                pd
            })
            .collect(),
        proof: Proof {
            system_id: 2,
            bytes: vec![0; usize::try_from(MAX_EPOCH_PROOF_BYTES).unwrap()],
        },
    }
}

fn max_coinbase() -> Coinbase {
    Coinbase {
        height: u64::MAX,
        outputs: vec![
            CoinbaseOutput {
                pd: [0; 52],
                value: u64::MAX
            };
            usize::try_from(MAX_COINBASE_OUTPUTS).unwrap()
        ],
        claims: vec![MAX_LEAF_COUNT; usize::from(MAX_COINBASE_CLAIMS)],
        extra_nonce: vec![0; MAX_EXTRA_NONCE],
    }
}

#[test]
fn embedded_size_bounds_are_exact() {
    assert_eq!(max_header().encode().len() as u64, MAX_HEADER_LEN);
    assert_eq!(max_tx().encode().len() as u64, MAX_TX_LEN);
    assert_eq!(max_witness().encode().len() as u64, MAX_WITNESS_LEN);
    // With positional payees (D83) the coinbase and epoch-proof bounds are reached exactly:
    // leaf counts of 2^23 (4-byte varints) and P(2^23) = MAX_PAYEE_POSITIONS = 127 payees
    // (D145: the chain step is not a payee position).
    assert_eq!(max_coinbase().encode().len() as u64, MAX_COINBASE_LEN);
    assert_eq!(max_epoch_proof().encode().len() as u64, MAX_EPOCH_PROOF_LEN);
    assert_eq!(payee_count(MAX_LEAF_COUNT), MAX_EPOCH_PAYEES - 1);
    assert_eq!(MAX_TX_LEN, 2667);
    assert_eq!(MAX_HEADER_LEN, 331);
    assert_eq!(MAX_COINBASE_LEN, 63_583);
    assert_eq!(MAX_EPOCH_PROOF_LEN, 3_962_540);
}

/// The largest instance of every type that is not frame-bounded.
fn maximal(t: MessageType) -> Option<Message> {
    let onion_host = format!("{}.onion", "a".repeat(MAX_ANON_ADDRESS_LEN - 6 - 6));
    let longest = AnonAddress::new(&format!("{onion_host}:65535")).unwrap();
    assert_eq!(longest.as_str().len(), MAX_ANON_ADDRESS_LEN);
    let big_index = |i: usize| {
        u32::try_from(MAX_TXS_PER_BLOCK - 1).unwrap()
            - u32::try_from(MAX_BLOCK_TXS - 1 - i).unwrap()
    };
    let epoch_inv = vec![
        EpochProofInv {
            epoch: u64::MAX,
            id: [0; 48]
        };
        MAX_INV_EPOCH_PROOFS
    ];
    Some(match t {
        MessageType::Ping => Message::Ping(u64::MAX),
        MessageType::Pong => Message::Pong(u64::MAX),
        MessageType::GetPeers => Message::GetPeers,
        MessageType::Peers => Message::Peers(vec![PeerAddr::Anon(longest); MAX_PEERS]),
        MessageType::RpcEndpoint => Message::RpcEndpoint(PeerAddr::Anon(longest), [0xff; 32]),
        MessageType::PublicNodes => Message::PublicNodes(vec![
            (
                PeerAddr::Anon(longest),
                [0xff; 32],
                MAX_PUBLIC_NODE_AGE
            );
            MAX_PUBLIC_NODES
        ]),
        MessageType::GetHeaders => Message::GetHeaders {
            locator: vec![[0; 48]; MAX_LOCATOR_IDS],
            stop: [0; 48],
        },
        MessageType::Headers => Message::Headers(vec![max_header(); MAX_HEADERS]),
        MessageType::GetBlockData => Message::GetBlockData(vec![[0; 48]; MAX_BLOCK_DATA_IDS]),
        MessageType::BlockNotFound => Message::BlockNotFound(vec![[0; 48]; MAX_BLOCK_DATA_IDS]),
        MessageType::GetWitness => Message::GetWitness {
            block_id: [0; 48],
            start: u32::try_from(MAX_TXS_PER_BLOCK - 1).unwrap(),
        },
        MessageType::InvTx => Message::InvTx(vec![
            TxInv {
                txid: [0; 48],
                wtxid: [0; 48]
            };
            MAX_INV_TX
        ]),
        MessageType::GetTx => Message::GetTx(vec![[0; 48]; MAX_GET_TX]),
        MessageType::Tx => Message::Tx(Box::new(TxWithWitness {
            tx: max_tx(),
            witness: max_witness(),
        })),
        MessageType::StemTx => Message::StemTx(Box::new(TxWithWitness {
            tx: max_tx(),
            witness: max_witness(),
        })),
        MessageType::InvEpochProof => Message::InvEpochProof(epoch_inv),
        MessageType::GetEpochProof => Message::GetEpochProof(epoch_inv),
        MessageType::EpochProof => Message::EpochProof(max_epoch_proof()),
        MessageType::GetBlockTxs => Message::GetBlockTxs {
            block_id: [0; 48],
            indexes: (0..MAX_BLOCK_TXS).map(big_index).collect(),
        },
        MessageType::GetSnapshotManifest => Message::GetSnapshotManifest {
            epoch: u64::MAX,
            start: MAX_CHUNKS - 1,
        },
        MessageType::SnapshotManifest => {
            // The first page (start = 0) carries the state part and is the largest.
            Message::SnapshotManifest(Box::new(SnapshotManifest {
                epoch: u64::MAX,
                block_id: [0xff; 48],
                start: 0,
                n_chunks: MAX_CHUNKS,
                state: Some(Box::new(SnapshotState {
                    sigma: Sigma::from_bytes([0; 188]).unwrap(),
                    frontier: vec![[0; 52]; MAX_FRONTIER],
                    stale: [[0; 52]; QUEUE_STALE],
                    queue: std::array::from_fn(|_| vec![[0; 52]; MAX_QUEUE_LIST]),
                })),
                chunk_roots: vec![[0; 52]; MAX_CHUNK_ROOTS_PER_PAGE],
            }))
        }
        MessageType::GetSnapshotChunk => Message::GetSnapshotChunk {
            epoch: u64::MAX,
            index: MAX_CHUNKS - 1,
        },
        MessageType::SnapshotChunk => Message::SnapshotChunk(SnapshotChunk {
            epoch: u64::MAX,
            index: MAX_CHUNKS - 1,
            leaves: vec![
                NfLeaf {
                    value: [0; 36],
                    next: [0; 36]
                };
                CHUNK_LEAVES
            ],
        }),
        MessageType::GetChainProof => Message::GetChainProof(u64::MAX),
        MessageType::ChainProof => Message::ChainProof {
            epoch: u64::MAX,
            proof: Some(max_epoch_proof()),
        },
        MessageType::GetStateFields => Message::GetStateFields {
            block_id: [0; 48],
            n: u16::try_from(MAX_STATE_FIELDS).unwrap(),
        },
        MessageType::StateFields => Message::StateFields {
            block_id: [0; 48],
            sigmas: vec![Sigma::from_bytes([0; 188]).unwrap(); MAX_STATE_FIELDS],
        },
        // Since D126 (MAX_EPOCH_PROOF_BYTES = 2 000 000; 3 955 917 since D395) a compact block with 16 maximal epoch
        // proofs exceeds a frame: see `compact_block_is_frame_bounded`.
        MessageType::BlockData
        | MessageType::CompactBlock
        | MessageType::Witness
        | MessageType::BlockTxs => return None,
    })
}

#[test]
fn policy_limits_cover_maximal_messages() {
    let policy = MessageSizePolicy;
    assert_eq!(policy.classify_len(), 1);
    assert_eq!(policy.max_len(&[]), 0);
    for t in MessageType::ALL {
        let limit = policy.max_len(&[t.as_u8()]);
        assert_eq!(limit, t.max_len());
        assert!(limit <= kd_p2p::MAX_FRAME_LEN, "{t:?}");
        if t.is_frame_bounded() {
            assert_eq!(limit, kd_p2p::MAX_FRAME_LEN, "{t:?}");
            assert!(maximal(t).is_none(), "{t:?}");
        } else {
            assert!(u64::from(limit) >= t.structural_max_len(), "{t:?}");
            let m = maximal(t).unwrap();
            let enc = m.encode();
            // The maximal instance reaches the structural bound exactly ...
            assert_eq!(enc.len() as u64, t.structural_max_len(), "{t:?}");
            // ... and is accepted.
            assert_eq!(Message::decode(&enc).as_ref(), Ok(&m), "{t:?}");
        }
    }
    // Only the block-sized messages are bounded by the frame limit.
    let frame_bounded: Vec<_> = MessageType::ALL
        .into_iter()
        .filter(|t| t.is_frame_bounded())
        .collect();
    assert_eq!(
        frame_bounded,
        vec![
            MessageType::BlockData,
            MessageType::Witness,
            MessageType::CompactBlock,
            MessageType::BlockTxs
        ]
    );
    assert_eq!(MessageType::Ping.max_len(), 9);
    assert_eq!(MessageType::GetPeers.max_len(), 1);
    // The snapshot-sync sizes of 06 §6.7 (D85).
    for (t, max) in [
        (MessageType::GetSnapshotManifest, 15),
        (MessageType::SnapshotManifest, 6_605_000),
        (MessageType::GetSnapshotChunk, 15),
        (MessageType::SnapshotChunk, 4_718_610),
        (MessageType::GetChainProof, 11),
        (MessageType::ChainProof, 3_962_552),
        (MessageType::EpochProof, 3_962_541),
        (MessageType::GetStateFields, 51),
        (MessageType::StateFields, 376_051),
        // A transaction plus 4 proofs of MAX_PROOF_BYTES = 1 MiB (D385; 16 779 905 with 4 MiB).
        (MessageType::Tx, 4_196_989),
        (MessageType::StemTx, 4_196_989),
    ] {
        assert_eq!(t.max_len(), max, "{t:?}");
    }
    // Unknown types: a one-byte frame, so that decoding reports the type.
    assert_eq!(policy.max_len(&[0x00]), 1);
    assert_eq!(policy.max_len(&[0xFF]), 1);
}

#[test]
fn compact_block_is_frame_bounded() {
    // 06 §6.7 (D126): 16 maximal epoch proofs and `MAX_TXS` short ids exceed `MAX_FRAME_LEN`,
    // so `CompactBlock` is bounded by the frame limit alone ...
    assert_eq!(
        MessageType::CompactBlock.structural_max_len(),
        1 + 331 + 63_583 + 1 + 16 * 3_962_540 + 8 + 3 + 6 * 1_000_000
    );
    assert_eq!(MessageType::CompactBlock.structural_max_len(), 69_464_567);
    assert!(MessageType::CompactBlock.is_frame_bounded());
    assert_eq!(MessageType::CompactBlock.max_len(), kd_p2p::MAX_FRAME_LEN);
    // ... while the compact block of a valid block (at most MAX_EPOCH_PROOFS_PER_BLOCK = 4
    // epoch proofs) fits a frame: 21 914 086 B of body (D363, D395).
    let m = Message::CompactBlock(Box::new(CompactBlock {
        header: max_header(),
        coinbase: max_coinbase(),
        epoch_proofs: vec![max_epoch_proof(); 4],
        nonce: u64::MAX,
        short_ids: (0..MAX_TXS_PER_BLOCK)
            .map(|i| {
                let b = i.to_le_bytes();
                [b[0], b[1], b[2], b[3], b[4], b[5]]
            })
            .collect(),
    }));
    let enc = m.encode();
    assert_eq!(enc.len(), 1 + 21_914_086);
    assert!(enc.len() as u64 <= u64::from(kd_p2p::MAX_FRAME_LEN));
    assert_eq!(Message::decode(&enc).as_ref(), Ok(&m));
}

/// 06 §6.7 (D136, D162): `RpcEndpoint` (0x05) and `PublicNodes` (0x06) with the 32-byte key
/// fingerprints, their bounds (290 B and 72 503 B) and the age limit of 23 hours.
#[test]
fn public_node_messages() {
    assert_eq!(MessageType::RpcEndpoint.as_u8(), 0x05);
    assert_eq!(MessageType::PublicNodes.as_u8(), 0x06);
    assert_eq!(MessageType::RpcEndpoint.max_len(), 290);
    assert_eq!(MessageType::PublicNodes.max_len(), 72_503);
    let onion = AnonAddress::new(&format!("{}.onion:18481", "a".repeat(56))).unwrap();
    let m = Message::RpcEndpoint(PeerAddr::Anon(onion.clone()), [7; 32]);
    let enc = m.encode();
    assert_eq!(&enc[..3], &[0x05, 0x10, 68]);
    assert_eq!(&enc[enc.len() - 32..], &[7; 32]);
    assert_eq!(Message::decode(&enc), Ok(m));
    let v4 = PeerAddr::Ipv4 {
        ip: Ipv4Addr::new(203, 0, 113, 9),
        port: 18_481,
    };
    let m = Message::PublicNodes(vec![
        (v4.clone(), [1; 32], 0),
        (PeerAddr::Anon(onion), [2; 32], 23),
    ]);
    let enc = m.encode();
    assert_eq!(&enc[..2], &[0x06, 2]);
    assert_eq!(&enc[2..10], &[4, 203, 0, 113, 9, 0x31, 0x48, 1]);
    assert_eq!(&enc[9..41], &[1; 32]);
    assert_eq!(enc[41], 0);
    assert_eq!(Message::decode(&enc), Ok(m));
    // An age of 24 hours or more is invalid, as is an empty `RpcEndpoint`, one without its
    // fingerprint (the encoding of D136 before D162), or trailing bytes.
    let bad = Message::PublicNodes(vec![(v4.clone(), [0; 32], 24)]).encode();
    assert!(Message::decode(&bad).is_err());
    assert!(Message::decode(&[0x05]).is_err());
    assert!(Message::decode(&[0x05, 4, 203, 0, 113, 9, 0x31, 0x48]).is_err());
    assert!(Message::decode(&[0x06, 1, 4, 203, 0, 113, 9, 0x31, 0x48, 0]).is_err());
    let mut t = Message::RpcEndpoint(v4, [0; 32]).encode();
    t.push(0);
    assert!(Message::decode(&t).is_err());
    assert_eq!(
        Message::decode(&[0x06, 0]),
        Ok(Message::PublicNodes(vec![]))
    );
    assert!(!MessageType::PublicNodes.is_data_request());
    assert_eq!(MessageType::RpcEndpoint.request_rate(), None);
}

#[test]
fn block_not_found_lists_at_least_one_id() {
    // 06 §6.7 (D116): `BlockNotFound` carries 1 … 128 block ids; an empty list is invalid.
    assert_eq!(MessageType::BlockNotFound.as_u8(), 0x19);
    assert_eq!(MessageType::BlockNotFound.max_len(), 6_147);
    assert!(Message::decode(&[0x19, 0x00]).is_err());
    let m = Message::BlockNotFound(vec![[7; 48]]);
    let enc = m.encode();
    assert_eq!(enc.len(), 50);
    assert_eq!(&enc[..2], &[0x19, 0x01]);
    assert_eq!(Message::decode(&enc), Ok(m));
    assert!(!MessageType::BlockNotFound.is_data_request());
    assert_eq!(MessageType::BlockNotFound.request_rate(), None);
}

#[test]
fn decode_enforces_type_limit() {
    // A Witness frame one byte over the frame limit.
    let mut b = vec![0u8; usize::try_from(kd_p2p::MAX_FRAME_LEN).unwrap() + 1];
    b[0] = MessageType::Witness.as_u8();
    assert!(matches!(
        Message::decode(&b),
        Err(DecodeError::TooLarge {
            ty: MessageType::Witness,
            ..
        })
    ));
    let mut p = Message::Ping(1).encode();
    p.push(0);
    assert_eq!(
        Message::decode(&p),
        Err(DecodeError::TooLarge {
            ty: MessageType::Ping,
            len: 10,
            max: 9
        })
    );
}

fn cfg() -> FramingConfig {
    FramingConfig {
        idle_timeout: Duration::from_millis(500),
        frame_timeout: Duration::from_millis(500),
        write_timeout: Duration::from_millis(500),
        ..FramingConfig::default()
    }
}

#[tokio::test]
async fn messages_over_frames_with_policy() {
    let (a, b) = tokio::io::duplex(1 << 16);
    let mut w = FrameWriter::new(a, cfg());
    let mut r = FrameReader::new(b, cfg());
    let msgs = vec![
        Message::Ping(42),
        Message::Tx(Box::new(sample_tx())),
        Message::GetPeers,
    ];
    let sent = msgs.clone();
    let writer = tokio::spawn(async move {
        for m in &sent {
            w.write_frame(&m.encode()).await.unwrap();
        }
        w
    });
    for m in msgs {
        let frame = r.read_frame_with(&MessageSizePolicy).await.unwrap();
        assert_eq!(Message::decode(&frame).unwrap(), m);
    }
    drop(writer.await.unwrap());
}

#[tokio::test]
async fn oversized_frame_rejected_before_body() {
    // A Ping frame declaring 10 bytes: rejected after the type byte, the
    // rest of the body is never read.
    let (mut a, b) = tokio::io::duplex(64);
    let mut r = FrameReader::new(b, cfg());
    use tokio::io::AsyncWriteExt;
    a.write_all(&10u32.to_le_bytes()).await.unwrap();
    a.write_all(&[MessageType::Ping.as_u8()]).await.unwrap();
    assert!(matches!(
        r.read_frame_with(&MessageSizePolicy).await,
        Err(FrameError::TooLarge { len: 10, max: 9 })
    ));
    // Unknown type byte with a long frame.
    let (mut a, b) = tokio::io::duplex(64);
    let mut r = FrameReader::new(b, cfg());
    a.write_all(&1000u32.to_le_bytes()).await.unwrap();
    a.write_all(&[0x7F]).await.unwrap();
    assert!(matches!(
        r.read_frame_with(&MessageSizePolicy).await,
        Err(FrameError::TooLarge { len: 1000, max: 1 })
    ));
}
