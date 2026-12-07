//! Snapshot-sync wire layer (spec 06 §6.7 types 0x50–0x57, §6.8, §6.9): exact decoding
//! bounds, non-canonical encodings, and the snapshot checks against independent in-test
//! reference computations (naive Merkle trees, an indexed Merkle tree built by insertion).
//! Round trips and generic mutations of the new messages are in `tests/message.rs`.

#![allow(clippy::unwrap_used, clippy::cast_possible_truncation)]

use std::time::{Duration, Instant};

use kd_core::field::P;
use kd_core::wire::DecodeError as WireError;
use kd_crypto::encoding::encode_varint as varint;
use kd_crypto::poseidon::{self, Fe};
use kd_p2p::message::{DecodeError, Message, MessageType};
use kd_p2p::snapshot::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn body_err(payload: &[u8]) -> WireError {
    match Message::decode(payload) {
        Err(DecodeError::Body { source, .. }) => source,
        other => panic!("expected a body error, got {other:?}"),
    }
}

fn too_large(payload: &[u8]) -> bool {
    matches!(body_err(payload), WireError::TooLarge { .. })
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

/// Deterministic canonical elements.
fn elems<const N: usize>(seed: u32) -> [u8; N] {
    let mut out = [0u8; N];
    for (i, c) in out.chunks_exact_mut(4).enumerate() {
        let x = seed
            .wrapping_mul(0x9E37_79B9)
            .wrapping_add((i as u32).wrapping_mul(0x85EB_CA6B))
            % P;
        c.copy_from_slice(&x.to_le_bytes());
    }
    out
}

fn wide(seed: u32) -> [u8; 52] {
    elems(seed)
}

fn digest(seed: u32) -> [u8; 36] {
    elems(seed)
}

fn h2(a: &[u8; 52], b: &[u8; 52]) -> [u8; 52] {
    kd_core::crypto::h2(a, b).unwrap()
}

/// `E_k`, computed here independently of the crate.
fn e(k: usize) -> [u8; 52] {
    let mut x = [0u8; 52];
    for _ in 0..k {
        x = h2(&x, &x);
    }
    x
}

/// Root of a left-packed subtree of height `height` whose items are at level `base`.
fn naive_root(items: &[[u8; 52]], height: usize, base: usize) -> [u8; 52] {
    if items.is_empty() {
        return e(base + height);
    }
    if height == 0 {
        return items[0];
    }
    let half = 1usize << (height - 1);
    let m = half.min(items.len());
    h2(
        &naive_root(&items[..m], height - 1, base),
        &naive_root(&items[m..], height - 1, base),
    )
}

/// `nf_leaf(v, u) = f(v ‖ [DS_NFLEAF] ‖ u ‖ 0^5)` over byte digests (05 §5.3, D371), written
/// out with the compression `f`.
fn leaf_hash(l: &NfLeaf) -> [u8; 52] {
    let mut x = [Fe::ZERO; 24];
    x[..9].copy_from_slice(&fes::<9>(&l.value));
    x[9] = Fe::new(20).unwrap();
    x[10..19].copy_from_slice(&fes::<9>(&l.next));
    poseidon::wide_to_bytes(&poseidon::compress(&x))
}

/// The digest order: element 8 most significant.
fn key(d: &[u8; 36]) -> Vec<u32> {
    (0..9)
        .rev()
        .map(|i| u32::from_le_bytes(d[4 * i..4 * i + 4].try_into().unwrap()))
        .collect()
}

/// An indexed Merkle tree built by the insertion rule of 05 §5.3.
fn imt(nullifiers: &[[u8; 36]]) -> Vec<NfLeaf> {
    let mut leaves = vec![NfLeaf {
        value: [0; 36],
        next: [0; 36],
    }];
    for v in nullifiers {
        let i = leaves
            .iter()
            .position(|l| key(&l.value) < key(v) && (l.next == [0; 36] || key(v) < key(&l.next)))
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

fn limbs(v: u64) -> [Fe; 4] {
    kd_crypto::encoding::u64_to_limbs(v).map(|x| Fe::new(x).unwrap())
}

fn s12(ds: u32, x: &[Fe]) -> [u8; 52] {
    poseidon::proof_digest_to_bytes(&poseidon::sponge_proof(ds, x).unwrap())
}

fn fes<const N: usize>(b: &[u8]) -> [Fe; N] {
    poseidon::elements_from_bytes::<N>(b).unwrap()
}

// ---------------------------------------------------------------------------
// Decoding bounds
// ---------------------------------------------------------------------------

const MAXC: u64 = 1 << 24;

#[test]
fn get_requests_bounds() {
    for (ty, name) in [(0x50u8, "manifest"), (0x52, "chunk")] {
        let ok = cat(&[&[ty], &varint(u64::MAX), &varint(MAXC - 1)]);
        assert_eq!(ok.len(), 15, "{name}");
        assert!(Message::decode(&ok).is_ok(), "{name}");
        assert!(too_large(&cat(&[&[ty], &[0], &varint(MAXC)])), "{name}");
        // Overlong varints.
        assert_eq!(body_err(&[ty, 0x80, 0x00, 0]), WireError::Varint, "{name}");
        assert_eq!(body_err(&[ty, 0, 0x80, 0x00]), WireError::Varint, "{name}");
        assert_eq!(body_err(&[ty, 0]), WireError::Eof, "{name}");
        assert_eq!(body_err(&[ty, 0, 0, 0]), WireError::Trailing(1), "{name}");
    }
    assert_eq!(
        Message::decode(&cat(&[&[0x54], &varint(u64::MAX)])),
        Ok(Message::GetChainProof(u64::MAX))
    );
    assert_eq!(body_err(&[0x54, 0x80, 0x00]), WireError::Varint);
    assert!(matches!(
        Message::decode(&cat(&[&[0x54], &varint(u64::MAX), &[0]])),
        Err(DecodeError::TooLarge { .. })
    ));
    let gsf = |n: u64| cat(&[&[0x56], &[7; 48], &varint(n)]);
    assert_eq!(
        Message::decode(&gsf(2000)),
        Ok(Message::GetStateFields {
            block_id: [7; 48],
            n: 2000
        })
    );
    assert!(too_large(&gsf(2001)));
}

#[test]
fn snapshot_chunk_bounds() {
    let chunk = |index: u64, n: u64, leaves: &[u8]| {
        cat(&[&[0x53], &varint(3), &varint(index), &varint(n), leaves])
    };
    let leaf = cat(&[&digest(1), &digest(2)]);
    assert!(Message::decode(&chunk(MAXC - 1, 1, &leaf)).is_ok());
    assert!(too_large(&chunk(MAXC, 1, &leaf)));
    assert!(too_large(&chunk(0, 65_537, &[])));
    // A count larger than the data is rejected before anything is allocated.
    assert_eq!(body_err(&chunk(0, 65_536, &leaf)), WireError::Eof);
    // Empty reply (unavailable chunk).
    assert_eq!(
        Message::decode(&chunk(9, 0, &[])),
        Ok(Message::SnapshotChunk(SnapshotChunk {
            epoch: 3,
            index: 9,
            leaves: vec![]
        }))
    );
    // Non-canonical value / next.
    for at in [0, 32, 36, 68] {
        let mut l = leaf.clone();
        l[at..at + 4].copy_from_slice(&P.to_le_bytes());
        assert_eq!(body_err(&chunk(0, 1, &l)), WireError::NonCanonical, "{at}");
    }
    assert_eq!(
        body_err(&cat(&[&chunk(0, 1, &leaf), &[0]])),
        WireError::Trailing(1)
    );
}

fn zero_state() -> SnapshotState {
    SnapshotState {
        sigma: Sigma::from_bytes([0; 188]).unwrap(),
        frontier: vec![],
        stale: [[0; 52]; QUEUE_STALE],
        queue: std::array::from_fn(|_| vec![]),
    }
}

/// Raw manifest bytes: header, optional state part bytes, optional roots part.
fn manifest(start: u64, n_chunks: u64, state: &[u8], roots: Option<(u64, &[u8])>) -> Vec<u8> {
    let mut b = cat(&[
        &[0x51],
        &varint(5),
        &[0xAA; 48],
        &varint(start),
        &varint(n_chunks),
    ]);
    b.extend_from_slice(state);
    if let Some((n, r)) = roots {
        b.extend_from_slice(&varint(n));
        b.extend_from_slice(r);
    }
    b
}

/// Encoded state part with the given frontier count and first queue-list count.
fn state_bytes(n_f: u8, list0: u64) -> Vec<u8> {
    let mut b = vec![0u8; 188];
    b.push(n_f);
    b.extend(std::iter::repeat_n(0u8, 52 * usize::from(n_f)));
    b.extend(std::iter::repeat_n(0u8, 4 * 52));
    b.extend_from_slice(&varint(list0));
    b.extend(std::iter::repeat_n(0u8, 52 * list0 as usize));
    b.extend(std::iter::repeat_n(0u8, 59));
    b
}

#[test]
fn snapshot_manifest_bounds() {
    let st = state_bytes(0, 0);
    // Unavailable reply: n_chunks = 0, block_id = 0, nothing else; it echoes epoch and start.
    let un = cat(&[&[0x51], &varint(5), &[0; 48], &varint(17), &[0]]);
    assert_eq!(
        Message::decode(&un),
        Ok(Message::SnapshotManifest(Box::new(
            SnapshotManifest::unavailable(5, 17)
        )))
    );
    assert!(matches!(
        body_err(&cat(&[&[0x51], &varint(5), &[1; 48], &[0], &[0]])),
        WireError::Invalid(_)
    ));
    assert_eq!(body_err(&cat(&[&un, &[0]])), WireError::Trailing(1));
    // First page with the state part and two roots.
    let roots2 = cat(&[&wide(1), &wide(2)]);
    let first = manifest(0, 2, &st, Some((2, &roots2)));
    let m = Message::decode(&first).unwrap();
    let Message::SnapshotManifest(m) = m else {
        panic!()
    };
    assert_eq!(m.state.as_deref(), Some(&zero_state()));
    assert_eq!(m.chunk_roots, vec![wide(1), wide(2)]);
    // start + n ≤ n_chunks.
    assert!(too_large(&manifest(0, 1, &st, Some((2, &roots2)))));
    assert!(Message::decode(&manifest(1, 3, &[], Some((2, &roots2)))).is_ok());
    assert!(too_large(&manifest(2, 3, &[], Some((2, &roots2)))));
    assert!(Message::decode(&manifest(3, 3, &[], Some((0, &[])))).is_ok());
    assert!(too_large(&manifest(4, 3, &[], Some((0, &[])))));
    // n_chunks ≤ 2^24, start < 2^24.
    assert!(Message::decode(&manifest(1, MAXC, &[], Some((0, &[])))).is_ok());
    assert!(too_large(&manifest(1, MAXC + 1, &[], Some((0, &[])))));
    assert!(too_large(&manifest(MAXC, MAXC, &[], Some((0, &[])))));
    // At most 65 536 roots per page (count checked before the data).
    assert!(too_large(&manifest(1, MAXC, &[], Some((65_537, &[])))));
    assert_eq!(
        body_err(&manifest(1, MAXC, &[], Some((65_536, &[])))),
        WireError::Eof
    );
    // The state part is mandatory on the first page and absent on later ones.
    assert!(Message::decode(&manifest(0, 2, &[], Some((2, &roots2)))).is_err());
    assert!(Message::decode(&manifest(1, 3, &st, Some((2, &roots2)))).is_err());
    // A page without its roots count.
    assert_eq!(body_err(&manifest(1, 3, &[], None)), WireError::Eof);
    // Frontier n_f ≤ 32, queue lists ≤ 1024.
    assert!(Message::decode(&manifest(0, 1, &state_bytes(32, 0), Some((0, &[])))).is_ok());
    assert!(too_large(&manifest(
        0,
        1,
        &state_bytes(33, 0),
        Some((0, &[]))
    )));
    assert!(Message::decode(&manifest(0, 1, &state_bytes(0, 1024), Some((0, &[])))).is_ok());
    assert!(too_large(&manifest(
        0,
        1,
        &state_bytes(0, 1025),
        Some((0, &[]))
    )));
    // Non-canonical σ element, σ limb, frontier, stale digest, queue entry, chunk root.
    let bad = P.to_le_bytes();
    let mut s = state_bytes(1, 1);
    s[0..4].copy_from_slice(&bad);
    assert_eq!(
        body_err(&manifest(0, 1, &s, Some((0, &[])))),
        WireError::NonCanonical
    );
    let mut s = state_bytes(1, 1);
    s[52..56].copy_from_slice(&0x1_0000u32.to_le_bytes()); // note_count limb 0
    assert!(matches!(
        body_err(&manifest(0, 1, &s, Some((0, &[])))),
        WireError::Invalid(_)
    ));
    for at in [189, 241, 241 + 4 * 52 + 1] {
        let mut s = state_bytes(1, 1);
        s[at..at + 4].copy_from_slice(&bad);
        assert_eq!(
            body_err(&manifest(0, 1, &s, Some((0, &[])))),
            WireError::NonCanonical,
            "{at}"
        );
    }
    let mut r = roots2.clone();
    r[84..88].copy_from_slice(&bad);
    assert_eq!(
        body_err(&manifest(1, 3, &[], Some((2, &r)))),
        WireError::NonCanonical
    );
}

/// `epoch ‖ n_leaves ‖ n_pd wide digests ‖ system_id 2 ‖ len ‖ len bytes` (05 §5.10); not
/// necessarily well formed.
fn enc_ep(epoch: u64, n_leaves: u64, n_pd: usize, len: usize) -> Vec<u8> {
    let mut b = varint(epoch);
    b.extend(varint(n_leaves));
    for i in 0..n_pd {
        b.extend_from_slice(&wide(u32::try_from(i).unwrap() % 5));
    }
    b.push(2);
    b.extend(varint(len as u64));
    b.extend(std::iter::repeat_n(0xAB, len));
    b
}

fn chain_proof(epoch: u64, ep: &[u8]) -> Vec<u8> {
    cat(&[&[0x55], &varint(epoch), &[1], ep])
}

#[test]
fn chain_proof_bounds() {
    use kd_core::payee::payee_count;
    // n = 3: P(3) = 6 positional payees (no chain position, D145).
    let ok = enc_ep(9, 3, payee_count(3), 10);
    let m = Message::decode(&chain_proof(9, &ok)).unwrap();
    let Message::ChainProof {
        epoch: 9,
        proof: Some(p),
    } = m
    else {
        panic!("{m:?}")
    };
    assert_eq!(p.epoch, 9);
    assert_eq!(p.n_leaves, 3);
    assert_eq!(p.payees.len(), 6);
    assert_eq!(p.encode(), ok);
    // Unavailable: n = 0.
    assert_eq!(
        Message::decode(&[0x55, 9, 0]),
        Ok(Message::ChainProof {
            epoch: 9,
            proof: None
        })
    );
    assert_eq!(body_err(&[0x55, 9, 0, 0]), WireError::Trailing(1));
    // n ≤ 1.
    assert!(too_large(&cat(&[&[0x55, 9, 2], &ok, &ok])));
    // The proof's own epoch must be the requested one.
    assert!(matches!(
        body_err(&chain_proof(8, &ok)),
        WireError::Invalid(_)
    ));
    // Exactly one epoch proof.
    assert_eq!(
        body_err(&chain_proof(9, &cat(&[&ok, &[0]]))),
        WireError::Trailing(1)
    );
    assert_eq!(
        body_err(&chain_proof(9, &ok[..ok.len() - 1])),
        WireError::Eof
    );
    // Leaf count: 1 ≤ n ≤ 2^23; the list has exactly P(n) entries (repeats allowed).
    assert!(matches!(
        body_err(&chain_proof(9, &enc_ep(9, 0, 0, 0))),
        WireError::Invalid(_)
    ));
    assert!(Message::decode(&chain_proof(9, &enc_ep(9, 1, payee_count(1), 0))).is_ok());
    assert!(Message::decode(&chain_proof(9, &enc_ep(9, 1 << 23, 127, 0))).is_ok());
    assert!(too_large(&chain_proof(
        9,
        &enc_ep(9, (1 << 23) + 1, 128, 0)
    )));
    assert!(Message::decode(&chain_proof(9, &enc_ep(9, 3, 5, 0))).is_err());
    // One entry more (the former chain position, D145) is not a list of n = 3 either.
    assert!(Message::decode(&chain_proof(9, &enc_ep(9, 3, 7, 0))).is_err());
    let mut nc = enc_ep(9, 3, 6, 0);
    nc[2..6].copy_from_slice(&P.to_le_bytes());
    assert_eq!(body_err(&chain_proof(9, &nc)), WireError::NonCanonical);
    // Proof bytes ≤ MAX_EPOCH_PROOF_BYTES = 3 955 917 (D126, D363, D395).
    assert!(Message::decode(&chain_proof(9, &enc_ep(9, 1, 2, 3_955_917))).is_ok());
    assert!(too_large(&chain_proof(9, &enc_ep(9, 1, 2, 3_955_918))));
    // Overlong epoch varint inside the proof.
    let mut o = vec![0x89, 0x00];
    o.extend_from_slice(&ok[1..]);
    assert_eq!(body_err(&chain_proof(9, &o)), WireError::Varint);
}

#[test]
fn state_fields_bounds() {
    let sf = |n: u64, body: &[u8]| cat(&[&[0x57], &[1; 48], &varint(n), body]);
    let s = Sigma::new(&wide(1), 12, &wide(2), 34, &elems::<52>(3)).unwrap();
    let m = Message::decode(&sf(1, s.as_bytes())).unwrap();
    assert_eq!(
        m,
        Message::StateFields {
            block_id: [1; 48],
            sigmas: vec![s]
        }
    );
    assert!(too_large(&sf(2001, &[])));
    assert_eq!(body_err(&sf(2000, s.as_bytes())), WireError::Eof);
    assert_eq!(body_err(&sf(1, &s.as_bytes()[..187])), WireError::Eof);
    // Every element canonical, every limb < 2^16.
    for (at, v, want_nc) in [
        (0, P, true),
        (184, P, true),
        (52, 1 << 16, false),
        (64, 1 << 16, false),
        (120, 0xFFFF_FFFF, true),
        (132, 1 << 16, false),
        (136, P, true),
    ] {
        let mut b = *s.as_bytes();
        b[at..at + 4].copy_from_slice(&u32::to_le_bytes(v));
        let err = body_err(&sf(1, &b));
        if want_nc {
            assert_eq!(err, WireError::NonCanonical, "{at}");
        } else {
            assert!(matches!(err, WireError::Invalid(_)), "{at}");
        }
    }
}

#[test]
fn sigma_accessors_and_state_root() {
    let s = Sigma::new(
        &wide(1),
        0x0123_4567_89AB_CDEF,
        &wide(2),
        (1 << 40) - 1,
        &elems::<52>(3),
    )
    .unwrap();
    assert_eq!(s.as_bytes().len(), 188);
    assert_eq!(s.note_root(), wide(1));
    assert_eq!(s.note_count(), 0x0123_4567_89AB_CDEF);
    assert_eq!(s.nf_root(), wide(2));
    assert_eq!(s.nf_count(), (1 << 40) - 1);
    assert_eq!(s.cbq_root(), elems::<52>(3));
    // Limb layout: 16-bit limbs, least significant first.
    assert_eq!(&s.as_bytes()[52..56], &0xCDEFu32.to_le_bytes());
    assert_eq!(&s.as_bytes()[64..68], &0x0123u32.to_le_bytes());
    assert_eq!(&s.as_bytes()[136..188], &elems::<52>(3));
    // R_h = S12(DS_STATE, limbs16_u64(h) ‖ σ_h) over 4 + 47 elements.
    let mut x = limbs(719).to_vec();
    x.extend_from_slice(&fes::<47>(s.as_bytes()));
    assert_eq!(x.len(), 51);
    assert_eq!(s.state_root(719), s12(19, &x));
    assert_ne!(s.state_root(719), s.state_root(720));
    let mut bad = wide(1);
    bad[0..4].copy_from_slice(&P.to_le_bytes());
    assert!(Sigma::new(&bad, 0, &wide(2), 0, &elems::<52>(3)).is_err());
    assert!(Sigma::new(&wide(1), 0, &bad, 0, &elems::<52>(3)).is_err());
}

#[test]
fn snapshot_request_types_are_rate_limited_data_requests() {
    for t in MessageType::ALL {
        let req = t.is_data_request();
        assert_eq!(req, t.request_rate().is_some(), "{t:?}");
    }
    assert_eq!(MessageType::GetChainProof.request_rate(), Some((8, 1)));
    assert_eq!(
        MessageType::GetSnapshotManifest.request_rate(),
        Some((8, 2))
    );
    assert_eq!(MessageType::GetSnapshotChunk.request_rate(), Some((16, 4)));
    assert_eq!(MessageType::GetStateFields.request_rate(), Some((32, 8)));
    for t in [
        MessageType::SnapshotManifest,
        MessageType::SnapshotChunk,
        MessageType::ChainProof,
        MessageType::StateFields,
    ] {
        assert!(!t.is_data_request());
    }
}

// ---------------------------------------------------------------------------
// Snapshot checks
// ---------------------------------------------------------------------------

fn nullifiers(n: u32) -> Vec<[u8; 36]> {
    (1..=n).map(|i| digest(1000 + i)).collect()
}

#[test]
fn chunk_root_matches_naive_tree() {
    let leaves = imt(&nullifiers(10));
    assert_eq!(leaves.len(), 11);
    check_sorted_leaves(&leaves).unwrap();
    let hashes: Vec<[u8; 52]> = leaves.iter().map(leaf_hash).collect();
    for (l, h) in leaves.iter().zip(&hashes) {
        assert_eq!(&l.hash().unwrap(), h);
    }
    let root = chunk_root(&leaves).unwrap();
    assert_eq!(root, naive_root(&hashes, 16, 0));
    // A one-chunk tree: E_16 … E_39 above the chunk give the depth-40 root.
    assert_eq!(
        nf_root_from_chunk_roots(&[root]).unwrap(),
        naive_root(&hashes, 40, 0)
    );
    // The genesis tree (sentinel only).
    let genesis = imt(&[]);
    assert_eq!(
        nf_root_from_chunk_roots(&[chunk_root(&genesis).unwrap()]).unwrap(),
        naive_root(&[leaf_hash(&genesis[0])], 40, 0)
    );
    assert_eq!(chunk_root(&[]).unwrap(), e(16));
    assert!(chunk_root(&vec![genesis[0]; CHUNK_LEAVES + 1]).is_err());
}

#[test]
fn multi_chunk_tree() {
    // One full chunk and a partial one, against the naive depth-40 tree.
    let leaves: Vec<NfLeaf> = (0..CHUNK_LEAVES as u32 + 5)
        .map(|i| NfLeaf {
            value: digest(i),
            next: digest(i + 1),
        })
        .collect();
    let (c0, c1) = leaves.split_at(CHUNK_LEAVES);
    let roots = [chunk_root(c0).unwrap(), chunk_root(c1).unwrap()];
    let hashes: Vec<[u8; 52]> = leaves.iter().map(leaf_hash).collect();
    let mut acc = ChunkRootAccumulator::new();
    acc.push(&roots[0]).unwrap();
    acc.push(&roots[1]).unwrap();
    assert_eq!(acc.count(), 2);
    assert_eq!(acc.root(), naive_root(&hashes, 40, 0));
    let n = leaves.len() as u64;
    assert_eq!(n_chunks_for(n), 2);
    assert_eq!(expected_chunk_len(n, 0), Some(CHUNK_LEAVES));
    assert_eq!(expected_chunk_len(n, 1), Some(5));
    assert_eq!(expected_chunk_len(n, 2), None);
    let chunk = SnapshotChunk {
        epoch: 1,
        index: 1,
        leaves: c1.to_vec(),
    };
    chunk.verify(n, &roots[1]).unwrap();
    assert_eq!(chunk.verify(n, &roots[0]), Err(SnapshotError::ChunkRoot));
}

#[test]
fn chunk_root_accumulator_matches_naive_top_tree() {
    for m in 0..=9u32 {
        let roots: Vec<[u8; 52]> = (0..m).map(wide).collect();
        assert_eq!(
            nf_root_from_chunk_roots(&roots).unwrap(),
            naive_root(&roots, 24, 16),
            "{m}"
        );
    }
    let mut bad = wide(1);
    bad[40..44].copy_from_slice(&P.to_le_bytes());
    assert_eq!(
        nf_root_from_chunk_roots(&[bad]),
        Err(SnapshotError::NonCanonical)
    );
    assert_eq!(ChunkRootAccumulator::new().root(), e(40));
}

#[test]
fn chunk_verify_errors() {
    let leaves = imt(&nullifiers(4));
    let root = chunk_root(&leaves).unwrap();
    let c = SnapshotChunk {
        epoch: 0,
        index: 0,
        leaves: leaves.clone(),
    };
    c.verify(5, &root).unwrap();
    assert_eq!(
        c.verify(6, &root),
        Err(SnapshotError::ChunkLen { got: 5, want: 6 })
    );
    let far = SnapshotChunk {
        index: 1,
        ..c.clone()
    };
    assert!(matches!(
        far.verify(5, &root),
        Err(SnapshotError::ChunkIndex { index: 1, .. })
    ));
    let mut swapped = c.clone();
    swapped.leaves.swap(1, 2);
    assert_eq!(swapped.verify(5, &root), Err(SnapshotError::ChunkRoot));
}

#[test]
fn sorted_list_check() {
    let leaves = imt(&nullifiers(20));
    check_sorted_leaves(&leaves).unwrap();
    // Insertion order is not value order; the check sorts.
    let mut rev = leaves.clone();
    rev.reverse();
    check_sorted_leaves(&rev).unwrap();
    let mut bad = leaves.clone();
    bad[3].next = digest(7);
    assert!(matches!(
        check_sorted_leaves(&bad),
        Err(SnapshotError::NotSorted(_))
    ));
    let mut dup = leaves.clone();
    dup.push(dup[5]);
    assert!(check_sorted_leaves(&dup).is_err());
    let mut tail = leaves.clone();
    let last = tail.iter().position(|l| l.next == [0; 36]).unwrap();
    tail[last].next = digest(1);
    assert!(check_sorted_leaves(&tail).is_err());
    assert!(check_sorted_leaves(&[]).is_err());
}

/// The frontier of a note tree with the given leaves (06 §6.9), from naive subtree roots.
fn frontier_of(cms: &[[u8; 52]]) -> Vec<[u8; 52]> {
    let n = cms.len();
    (0..32)
        .filter(|k| (n >> k) & 1 == 1)
        .map(|k| {
            let from = (n >> (k + 1)) << (k + 1);
            naive_root(&cms[from..from + (1 << k)], k, 0)
        })
        .collect()
}

#[test]
fn frontier_matches_naive_note_tree() {
    for n in [0usize, 1, 2, 3, 4, 5, 6, 7, 8, 9, 16, 31, 33] {
        let cms: Vec<[u8; 52]> = (0..n as u32).map(|i| wide(500 + i)).collect();
        let f = frontier_of(&cms);
        assert_eq!(f.len(), n.count_ones() as usize);
        assert_eq!(
            frontier_root(n as u64, &f).unwrap(),
            naive_root(&cms, 32, 0),
            "{n}"
        );
    }
    let cms: Vec<[u8; 52]> = (0..5).map(wide).collect();
    let f = frontier_of(&cms);
    assert_eq!(
        frontier_root(5, &f[..1]),
        Err(SnapshotError::FrontierLen { got: 1, want: 2 })
    );
    assert_ne!(
        frontier_root(5, &[f[1], f[0]]).unwrap(),
        naive_root(&cms, 32, 0)
    );
    assert!(matches!(
        frontier_root((1 << 32) + 1, &[]),
        Err(SnapshotError::NoteCount(_))
    ));
    assert_eq!(frontier_root(0, &[]).unwrap(), e(32));
}

fn queue_lists(b: u64) -> [Vec<[u8; 52]>; QUEUE_LISTS] {
    std::array::from_fn(|i| {
        (0..(i + b as usize) % 3)
            .map(|k| wide((i * 7 + k) as u32))
            .collect()
    })
}

/// `cbq_root` computed here from 05 §5.3.
fn naive_queue_root(b: u64, stale: &[[u8; 52]; 4], lists: &[Vec<[u8; 52]>; 60]) -> [u8; 52] {
    let mut slots = vec![[0u8; 52]; 64];
    for (i, q) in stale.iter().enumerate() {
        slots[((b - 63 + i as u64) % 64) as usize] = *q;
    }
    for (i, cms) in lists.iter().enumerate() {
        let j = b - 59 + i as u64;
        let mut x = limbs(j).to_vec();
        x.push(Fe::new(cms.len() as u32).unwrap());
        let mut q = s12(21, &x);
        for cm in cms {
            let mut y = fes::<13>(&q).to_vec();
            y.extend_from_slice(&fes::<13>(cm));
            q = s12(26, &y);
        }
        slots[(j % 64) as usize] = q;
    }
    while slots.len() > 1 {
        slots = slots
            .chunks(2)
            .map(|p| {
                let mut y = fes::<13>(&p[0]).to_vec();
                y.extend_from_slice(&fes::<13>(&p[1]));
                s12(27, &y)
            })
            .collect();
    }
    slots[0]
}

#[test]
fn queue_root_matches_naive() {
    for b in [63u64, 719, 720, 1000] {
        let stale: [[u8; 52]; 4] = std::array::from_fn(|i| elems(90 + i as u32));
        let lists = queue_lists(b);
        assert_eq!(
            queue_root(b, &stale, &lists).unwrap(),
            naive_queue_root(b, &stale, &lists),
            "{b}"
        );
    }
    let lists = queue_lists(0);
    assert_eq!(
        queue_root(62, &[[0; 52]; 4], &lists),
        Err(SnapshotError::Boundary(62))
    );
    let mut long = queue_lists(0);
    long[0] = vec![wide(0); MAX_QUEUE_LIST + 1];
    assert!(matches!(
        queue_root(100, &[[0; 52]; 4], &long),
        Err(SnapshotError::QueueList(_))
    ));
    // The digest of a block without coinbase outputs.
    let mut x = limbs(5).to_vec();
    x.push(Fe::ZERO);
    assert_eq!(queue_digest(5, &[]).unwrap(), s12(21, &x));
}

#[test]
fn manifest_state_verification() {
    let b = 719u64;
    let cms: Vec<[u8; 52]> = (0..13).map(|i| wide(300 + i)).collect();
    let leaves = imt(&nullifiers(6));
    let nf_root = nf_root_from_chunk_roots(&[chunk_root(&leaves).unwrap()]).unwrap();
    let stale: [[u8; 52]; 4] = std::array::from_fn(|i| elems(70 + i as u32));
    let queue = queue_lists(b);
    let cbq = naive_queue_root(b, &stale, &queue);
    let sigma = Sigma::new(&naive_root(&cms, 32, 0), 13, &nf_root, 7, &cbq).unwrap();
    let state = SnapshotState {
        sigma,
        frontier: frontier_of(&cms),
        stale,
        queue,
    };
    let root = sigma.state_root(b);
    state.verify(b, &root, 1).unwrap();
    assert_eq!(state.verify(b + 1, &root, 1), Err(SnapshotError::StateRoot));
    assert_eq!(
        state.verify(b, &root, 2),
        Err(SnapshotError::ChunkCount { got: 2, want: 1 })
    );
    let mut f = state.clone();
    f.frontier[0] = wide(1);
    assert_eq!(f.verify(b, &root, 1), Err(SnapshotError::Frontier));
    let mut q = state.clone();
    q.queue[59].push(wide(1));
    assert_eq!(q.verify(b, &root, 1), Err(SnapshotError::Queue));
    let mut s = state.clone();
    s.stale[0] = elems(1);
    assert_eq!(s.verify(b, &root, 1), Err(SnapshotError::Queue));
    // The manifest's message form carries the same state.
    let m = Message::SnapshotManifest(Box::new(SnapshotManifest {
        epoch: 0,
        block_id: [3; 48],
        start: 0,
        n_chunks: 1,
        state: Some(Box::new(state.clone())),
        chunk_roots: vec![chunk_root(&leaves).unwrap()],
    }));
    let Message::SnapshotManifest(d) = Message::decode(&m.encode()).unwrap() else {
        panic!()
    };
    d.state.unwrap().verify(b, &root, d.n_chunks).unwrap();
    assert_eq!(nf_root_from_chunk_roots(&d.chunk_roots).unwrap(), nf_root);
}

// ---------------------------------------------------------------------------
// Budgets
// ---------------------------------------------------------------------------

#[test]
fn chunk_window() {
    let t0 = Instant::now();
    let mut w: ChunkWindow<u32> = ChunkWindow::new(MAX_CHUNKS_IN_FLIGHT);
    for i in 0..64 {
        assert!(w.reserve(i, i % 3, t0));
    }
    assert!(!w.has_room());
    assert!(!w.reserve(64, 0, t0));
    assert_eq!(w.len(), 64);
    assert!(w.bytes_in_flight_max() <= 64 * 4_718_610);
    // Replies only from the peer asked.
    assert!(!w.complete(0, 1));
    assert!(w.complete(0, 0));
    assert!(!w.complete(0, 0));
    assert!(w.reserve(64, 1, t0 + Duration::from_secs(10)));
    assert!(!w.reserve(64, 2, t0), "already in flight");
    let gone = w.release_peer(2);
    assert_eq!(gone.len(), 21);
    let old = w.expire(t0 + Duration::from_secs(5), Duration::from_secs(5));
    assert_eq!(old.len(), 64 - 1 - 21);
    assert_eq!(w.len(), 1);
    assert!(w.complete(64, 1));
    assert!(w.is_empty());
}

/// Audit M-3: a delivery restarts the timeout of the peer's other pipelined chunks; a peer
/// that delivers nothing for the timeout loses them all.
#[test]
fn chunk_window_times_out_silence_not_slowness() {
    let t0 = Instant::now();
    let timeout = Duration::from_secs(30);
    let mut w: ChunkWindow<u32> = ChunkWindow::new(MAX_CHUNKS_IN_FLIGHT);
    for i in 0..8 {
        assert!(w.reserve(i, 1, t0));
    }
    assert!(w.reserve(8, 2, t0));
    // Peer 1 delivers one chunk every 20 s: none of its chunks expires.
    for i in 0..7u32 {
        let t = t0 + Duration::from_secs(20 * u64::from(i + 1));
        let gone = w.expire(t, timeout);
        assert!(gone.iter().all(|(_, p)| *p != 1), "chunk {i}: {gone:?}");
        assert!(w.delivered(i, 1, t));
    }
    // Peer 2 delivered nothing: its chunk expired long ago.
    assert!(!w.delivered(8, 2, t0));
    // Peer 1 goes silent.
    let t = t0 + Duration::from_secs(140 + 31);
    assert_eq!(w.expire(t, timeout), vec![(7, 1)]);
    assert!(!w.delivered(5, 1, t), "already delivered");
}

#[test]
fn serve_slots() {
    let t0 = Instant::now();
    let idle = Duration::from_secs(30);
    let mut s: ServeSlots<u32> = ServeSlots::new(MAX_SNAPSHOT_SERVED_PEERS, idle);
    for p in 0..4 {
        assert!(s.try_serve(p, t0));
    }
    assert!(!s.try_serve(4, t0));
    assert!(
        s.try_serve(2, t0 + Duration::from_secs(20)),
        "holder refreshed"
    );
    // Idle slots are freed; the refreshed one is kept.
    assert!(s.try_serve(4, t0 + Duration::from_secs(31)));
    assert!(s.try_serve(5, t0 + Duration::from_secs(31)));
    assert_eq!(s.len(), 3);
    s.release(4);
    assert_eq!(s.len(), 2);
    assert!(!s.is_empty());
}

/// H6 of the 2026-11-15 audit (D181): only chunk replies keep a slot (a peer that only asks for
/// manifests loses it after the idle time), a slot ends after `max_hold` however busy it is,
/// and a key whose slot ended gets no new one while others were refused: four cheap requests a
/// minute no longer hold every slot.
#[test]
fn serve_slots_rotate_and_are_not_held_by_cheap_requests() {
    let t0 = Instant::now();
    let s = |secs: u64| t0 + Duration::from_secs(secs);
    let idle = Duration::from_secs(60);
    let mut slots: ServeSlots<u32> =
        ServeSlots::with_limits(2, idle, Duration::from_secs(600), Duration::from_secs(600));
    // Two squatters take the slots with manifest replies and keep asking for manifests.
    assert!(slots.may_serve(1, Some(11), t0) && slots.serve(1, Some(11), t0, false));
    assert!(slots.serve(2, Some(22), t0, false));
    assert!(!slots.may_serve(3, Some(33), s(10)));
    slots.refused(s(10));
    assert!(
        slots.serve(1, Some(11), s(59), false),
        "still within the idle time"
    );
    // Manifests do not refresh: at 60 s both slots are free again, and the squatters' keys
    // must wait while the honest peer, refused before, takes one.
    assert!(!slots.may_serve(1, Some(11), s(61)));
    assert!(!slots.serve(2, Some(22), s(61), false));
    assert!(slots.serve(3, Some(33), s(61), false));
    // A busy downloader (chunk replies refresh) still loses its slot after `max_hold`.
    for t in (61..661).step_by(30) {
        assert!(slots.serve(3, Some(33), s(t), true), "{t}");
    }
    // Another peer was refused meanwhile: after `max_hold` the downloader must wait.
    assert!(slots.serve(4, Some(44), s(640), false));
    assert!(
        !slots.serve(5, Some(55), s(641), false),
        "both slots busy: refused"
    );
    assert!(!slots.may_serve(3, Some(33), s(662)));
    assert!(
        !slots.serve(3, Some(33), s(662), true),
        "max hold, others waiting"
    );
    assert!(
        slots.serve(5, Some(55), s(663), false),
        "the refused peer gets the slot"
    );
    // Without contention a key may take a slot again at once.
    let mut free: ServeSlots<u32> = ServeSlots::new(1, idle);
    assert!(free.serve(1, Some(1), t0, false));
    free.release(1);
    assert!(free.serve(2, Some(1), t0, false), "no one was refused");
}
