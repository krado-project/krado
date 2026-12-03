//! Streaming prefix regression tests. The eager helpers below preserve the pre-refactor
//! slice-based algorithms as an independent oracle for the rolling stream's outputs.

use std::collections::HashMap;

use kd_consensus::crypto::PoseidonCrypto;
use kd_consensus::econ::{Econ, EconState, EconUndo};
use kd_consensus::params::{MTP_WINDOW, Params, SHORT_TERM_WINDOW};
use kd_core::ids;
use kd_core::types::Header;
use kd_epoch::native::Record;
use kd_storage::{Store, StoreError};

use super::boundary::{header_state, indexed_header_state};
use super::manifest::header_records;
use super::{NodeCore, NodeError, PowHasher, PowUnavailable};
use crate::backend::DevMockVerifier;
use crate::chain::BlockId;

#[derive(Debug)]
struct ZeroPow;

impl PowHasher for ZeroPow {
    fn pow_hash(&self, _: &[u8; 32], _: &[u8]) -> Result<[u8; 32], PowUnavailable> {
        Ok([0; 32])
    }
}

type Core = NodeCore<PoseidonCrypto, DevMockVerifier, ZeroPow>;
type HeaderState = (Econ, Vec<u64>, HashMap<BlockId, EconUndo>);

fn fixture(height: u64) -> (Core, Vec<Header>) {
    let params = Params {
        genesis_time: 1_800_000_000,
        ..Params::devnet()
    };
    let mut node = NodeCore::open(
        params,
        PoseidonCrypto,
        DevMockVerifier::new(),
        ZeroPow,
        Store::in_memory().expect("store"),
        [9; 32],
    )
    .expect("node");
    node.set_clock(|| 4_000_000_000);
    for _ in 0..height {
        let timestamp = node.state().tip().timestamp + 120;
        let (header, body, witnesses) = node
            .block_template([1; 32], timestamp, vec![1])
            .expect("template");
        node.submit_block(header, body, witnesses)
            .expect("empty block");
    }
    let headers = (0..=height)
        .map(|h| {
            let id = node.main_id_at(h).expect("read").expect("main");
            node.header(&id).expect("read").expect("header")
        })
        .collect();
    (node, headers)
}

fn eager_header_state(
    params: &Params,
    headers: &[Header],
    horizon: u64,
) -> Result<HeaderState, NodeError> {
    let first = headers.first().ok_or(NodeError::Corrupt)?;
    let keep = usize::try_from(horizon).unwrap_or(usize::MAX);
    let split = headers.len().saturating_sub(keep).max(1);
    let mut econ = Econ::from_headers(params, &PoseidonCrypto, first, &headers[1..split])
        .map_err(|_| NodeError::Corrupt)?;
    let mut undo = HashMap::new();
    for header in &headers[split..] {
        let record = econ
            .advance(params, &PoseidonCrypto, header)
            .map_err(|_| NodeError::Corrupt)?;
        undo.insert(ids::block_id(header), record);
    }
    let timestamps = headers[headers.len().saturating_sub(MTP_WINDOW)..]
        .iter()
        .map(|h| h.timestamp)
        .collect();
    Ok((econ, timestamps, undo))
}

fn eager_records(params: &Params, headers: &[Header], lo: u64) -> Result<Vec<Record>, NodeError> {
    let genesis = headers.first().ok_or(NodeError::Corrupt)?;
    let gid = ids::block_id(genesis);
    let mut econ =
        Econ::genesis(params, &PoseidonCrypto, genesis, &gid).map_err(|_| NodeError::Corrupt)?;
    let mut records = Vec::new();
    if lo == 0 {
        let (_, derived) = EconState::genesis(params, genesis).map_err(|_| NodeError::Corrupt)?;
        records.push(Record {
            height: 0,
            block_id: gid,
            state_root: genesis.state_root,
            f_min: derived.f_min,
            w_prime: derived.w_prime,
            fees: 0,
            cb_total: 0,
            payouts: Vec::new(),
        });
    }
    for header in &headers[1..] {
        let derived = econ
            .derive(params, &PoseidonCrypto, header, &ids::block_id(header))
            .map_err(|_| NodeError::Corrupt)?;
        if header.height >= lo {
            records.push(Record::from_econ(header, &derived));
        }
        econ.commit(params, &PoseidonCrypto, header, &derived);
    }
    Ok(records)
}

#[test]
fn streamed_header_state_matches_eager_windows_and_undo() {
    // Cross the short economic window as well as the MTP and devnet undo windows.
    let height = u64::try_from(SHORT_TERM_WINDOW + 5).expect("fixture height");
    let (node, headers) = fixture(height);
    let params = node.state().params();
    for len in [1, 2, 10, 11, 12, 20, 46, headers.len()] {
        for horizon in [0, 1, 7, 64, u64::MAX] {
            let expected =
                eager_header_state(params, &headers[..len], horizon).expect("eager state");
            // from_fn is one-shot, not an exact-size or cloneable iterator.
            let mut input = headers[..len].iter();
            let stream = std::iter::from_fn(|| input.next().map(Ok));
            let actual =
                header_state(params, &PoseidonCrypto, stream, horizon).expect("streamed state");
            assert_eq!(actual, expected, "length {len}, horizon {horizon}");
        }
    }
    assert_eq!(
        node.main_header_state(height).expect("stored stream"),
        eager_header_state(params, &headers, params.reorg_horizon()).expect("eager stored state")
    );
}

#[test]
fn streamed_records_match_eager_genesis_anchor_and_empty_ranges() {
    let (node, headers) = fixture(45);
    let params = node.state().params();
    for len in [1, 2, 20, 46] {
        for lo in [0, 1, 11, 20, 44, 45, 1000] {
            let expected = eager_records(params, &headers[..len], lo).expect("eager records");
            let actual = header_records(params, &PoseidonCrypto, headers[..len].iter().map(Ok), lo)
                .expect("streamed records");
            assert_eq!(actual, expected, "length {len}, first output {lo}");
        }
    }
}

#[test]
fn streamed_prefixes_reject_empty_and_corrupt_headers() {
    let (node, headers) = fixture(8);
    let params = node.state().params();
    assert!(matches!(
        header_state(
            params,
            &PoseidonCrypto,
            std::iter::empty::<Result<&Header, NodeError>>(),
            0
        ),
        Err(NodeError::Corrupt)
    ));
    assert!(matches!(
        header_records(
            params,
            &PoseidonCrypto,
            std::iter::empty::<Result<&Header, NodeError>>(),
            0
        ),
        Err(NodeError::Corrupt)
    ));
    let mut corrupt = headers.clone();
    corrupt[3].fees = u128::MAX;
    assert!(matches!(
        eager_header_state(params, &corrupt, 2),
        Err(NodeError::Corrupt)
    ));
    assert!(matches!(
        header_state(params, &PoseidonCrypto, corrupt.iter().map(Ok), 2),
        Err(NodeError::Corrupt)
    ));
    assert!(matches!(
        eager_records(params, &corrupt, 1000),
        Err(NodeError::Corrupt)
    ));
    assert!(
        matches!(
            header_records(params, &PoseidonCrypto, corrupt.iter().map(Ok), 1000),
            Err(NodeError::Corrupt)
        ),
        "an empty requested range still validates its prefix"
    );
    let mut corrupt_genesis = headers.clone();
    corrupt_genesis[0].generated = 1;
    assert!(matches!(
        header_state(params, &PoseidonCrypto, corrupt_genesis.iter().map(Ok), 7),
        Err(NodeError::Corrupt)
    ));
    assert!(matches!(
        header_records(params, &PoseidonCrypto, corrupt_genesis.iter().map(Ok), 0),
        Err(NodeError::Corrupt)
    ));
}

#[test]
fn streamed_prefixes_propagate_storage_errors_without_reading_past_them() {
    let (node, headers) = fixture(3);
    for records in [false, true] {
        let mut at = 0;
        let input = std::iter::from_fn(|| {
            let index = at;
            at += 1;
            match index {
                0 | 1 => Some(Ok(&headers[index])),
                2 => Some(Err(NodeError::Store(StoreError::Db(
                    "injected read failure".to_owned(),
                )))),
                _ => panic!("read past the first error"),
            }
        });
        let error = if records {
            header_records(node.state().params(), &PoseidonCrypto, input, 0)
                .expect_err("storage failure")
        } else {
            header_state(node.state().params(), &PoseidonCrypto, input, 2)
                .expect_err("storage failure")
        };
        assert!(
            matches!(error, NodeError::Store(StoreError::Db(ref message)) if message == "injected read failure")
        );
        assert_eq!(at, 3);
    }
}

#[test]
fn indexed_preflight_preserves_lookup_errors_before_invalid_economics() {
    let (node, headers) = fixture(3);
    for bad_height in [0, 1] {
        let mut corrupt = headers.clone();
        if bad_height == 0 {
            corrupt[0].generated = 1;
        } else {
            corrupt[1].fees = u128::MAX;
        }
        for corrupt_index in [false, true] {
            let mut lookups = Vec::new();
            let result =
                indexed_header_state(node.state().params(), &PoseidonCrypto, 3, 2, |height| {
                    lookups.push(height);
                    if height == 3 {
                        return Err(NodeError::Store(if corrupt_index {
                            StoreError::Corrupt {
                                table: "main_chain",
                            }
                        } else {
                            StoreError::Db("later indexed read failed".to_owned())
                        }));
                    }
                    Ok(&corrupt[usize::try_from(height).expect("fixture index")])
                });
            assert!(
                matches!(result, Err(NodeError::Store(_))),
                "lookup failure precedes invalid header {bad_height}"
            );
            assert_eq!(lookups, vec![0, 1, 2, 3]);
        }
    }
    let mut lookups = Vec::new();
    let result = indexed_header_state(node.state().params(), &PoseidonCrypto, 3, 2, |height| {
        lookups.push(height);
        match height {
            1 => Err(NodeError::Corrupt), // Missing resident header at this indexed height.
            3 => Err(NodeError::Store(StoreError::Db(
                "must not be reached".to_owned(),
            ))),
            _ => Ok(&headers[usize::try_from(height).expect("fixture index")]),
        }
    });
    assert!(matches!(result, Err(NodeError::Corrupt)));
    assert_eq!(lookups, vec![0, 1], "the first lookup failure still wins");
}

#[test]
fn manifest_preflight_keeps_missing_index_ahead_of_missing_epoch_body() {
    // Epoch 1 ends at 39; the manifest's existing depth is 10.
    let (node, _) = fixture(52);
    assert!(node.manifest_input(1).expect("valid epoch").is_some());
    let prefix_id = node.main_id_at(5).expect("read").expect("prefix");
    let body_id = node.main_id_at(20).expect("read").expect("epoch");
    let body = node
        .store()
        .read()
        .expect("read")
        .block_data(&body_id)
        .expect("body read")
        .expect("body");
    let batch = node.store().batch().expect("batch");
    batch.unset_main(5).expect("missing index");
    batch.delete_block_data(&body_id).expect("missing body");
    batch.commit().expect("commit");
    assert!(matches!(
        node.main_header_state(45),
        Err(NodeError::Corrupt)
    ));
    assert!(
        matches!(node.manifest_input(1), Err(NodeError::Corrupt)),
        "index preflight fails before the epoch-body lookup"
    );
    let batch = node.store().batch().expect("batch");
    batch.set_main(5, &prefix_id).expect("restore index");
    batch.commit().expect("commit");
    assert!(matches!(
        node.manifest_input(1),
        Err(NodeError::Manifest("a body of the epoch is not held"))
    ));
    let batch = node.store().batch().expect("batch");
    batch.put_block_data(&body_id, &body).expect("restore body");
    batch.set_main(5, &[0xfe; 32]).expect("unknown prefix id");
    batch.commit().expect("commit");
    assert!(matches!(
        node.main_header_state(45),
        Err(NodeError::Corrupt)
    ));
    assert!(matches!(node.manifest_input(1), Err(NodeError::Corrupt)));
}

#[test]
fn cold_historical_header_errors_stay_after_the_manifest_epoch_body_reads() {
    let (mut node, _) = fixture(52);
    let prefix = node.main_id_at(5).expect("read").expect("prefix");
    let body_id = node.main_id_at(20).expect("read").expect("epoch");
    node.headers.remove(&prefix);
    node.main_headers.remove(&5);
    assert!(node.header(&prefix).expect("valid cold fallback").is_some());
    let rows = node.store.read().expect("read");
    let meta = rows.meta(&prefix).expect("meta").expect("stored");
    let body = rows.block_data(&body_id).expect("body").expect("held");
    drop(rows);
    let batch = node.store.batch().expect("batch");
    batch
        .put_header(&prefix, b"corrupt cold prefix", &meta)
        .expect("corrupt header");
    batch
        .delete_block_data(&body_id)
        .expect("missing epoch body");
    batch.commit().expect("commit");
    assert!(
        matches!(
            node.manifest_input(1),
            Err(NodeError::Manifest("a body of the epoch is not held"))
        ),
        "an added cold historical lookup must not jump ahead of the original body error"
    );
    let batch = node.store.batch().expect("batch");
    batch.put_block_data(&body_id, &body).expect("restore body");
    batch.commit().expect("commit");
    assert!(matches!(node.manifest_input(1), Err(NodeError::Corrupt)));
}
