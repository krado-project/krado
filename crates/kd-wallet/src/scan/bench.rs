//! Scan throughput of first-contact outputs (docs/benchmarks/wallet-scan.md): `BLOCKS` blocks
//! of `OUTPUTS` first-contact outputs each (to a key of nobody watched), scanned by a wallet
//! watching `SUBS` subaddresses with `THREADS` scan threads, through the block's transaction
//! step ([`Wallet::scan_txs`]: tag lookups, trial decapsulations, prefetch).
//!
//! ```text
//! KD_SCAN_BENCH="BLOCKS,OUTPUTS,SUBS,THREADS;…" \
//!     cargo test --release -p kd-wallet --lib scan::bench -- --ignored --nocapture
//! ```
//!
//! Without `KD_SCAN_BENCH`: 20×64 outputs with 50 subaddresses and 4×64 with 1 000, each at
//! 1, 4, 8 and 16 threads.
#![allow(clippy::unwrap_used)]

use std::time::Instant;

use kd_core::types::{Output, Shape, Witness};
use kd_crypto::kem::XWingSecretKey;

use super::*;
use crate::WalletConfig;
use crate::node::{ChainBlock, NodeClient};

#[derive(Debug)]
struct Offline;

impl NodeClient for Offline {
    fn tip(&self) -> Result<(u64, Id)> {
        Err(WalletError::Node("offline".into()))
    }
    fn blocks(&self, _: u64, _: u64) -> Result<Vec<ChainBlock>> {
        Err(WalletError::Node("offline".into()))
    }
    fn f_min(&self, _: u64) -> Result<u128> {
        Err(WalletError::Node("offline".into()))
    }
    fn send_raw_transaction(&self, _: &Tx, _: &Witness) -> Result<Id> {
        Err(WalletError::Node("offline".into()))
    }
    fn mempool(&self) -> Result<Vec<Tx>> {
        Err(WalletError::Node("offline".into()))
    }
}

/// `outputs` first-contact outputs (two per transaction) to an unwatched key.
fn block_txs(outputs: usize, block: usize) -> Vec<Tx> {
    let (_, pk) = XWingSecretKey::from_seed([9; 32]).expand().unwrap();
    (0..outputs / 2)
        .map(|i| {
            let out = |j: usize| {
                let mut eseed = [0u8; 64];
                eseed[..8].copy_from_slice(&(block as u64).to_le_bytes());
                eseed[8..16].copy_from_slice(&(2 * i as u64 + j as u64).to_le_bytes());
                let (ct, _) = pk.encapsulate_derand(&eseed).unwrap();
                let mut tag = [0u8; 8];
                tag.copy_from_slice(&eseed[..8]);
                tag[7] ^= eseed[8];
                tag[6] ^= eseed[9];
                Output {
                    cm: [0; std::mem::size_of::<kd_core::types::WideDigest>()],
                    tag,
                    enc_v: [0; 8],
                    kem_ct: Some(Box::new(*ct.as_bytes())),
                }
            };
            Tx {
                shape: Shape::TwoToTwo,
                fee_tier: 0,
                anchor: 0,
                nullifiers: vec![[0; 36], [0; 36]],
                outputs: [out(0), out(1)],
            }
        })
        .collect()
}

fn run(blocks: usize, outputs: usize, subs: u32, threads: usize) {
    let (mut cfg, _) = WalletConfig::preset("devnet").unwrap();
    cfg.verify_pow = false;
    cfg.scan_threads = threads;
    let (mut wallet, _) = Wallet::create(None, "", cfg, Box::new(Offline), "", Some(0)).unwrap();
    wallet.keys.watch_subaddresses(subs).unwrap();
    let chain: Vec<Vec<Tx>> = (0..blocks).map(|b| block_txs(outputs, b)).collect();
    let _ = wallet.scan_pool();
    let mut w = wallet.db.write().unwrap();
    let start = Instant::now();
    for (h, txs) in chain.iter().enumerate() {
        w.set_journal(Some(h as u64));
        let mut log = Vec::new();
        wallet
            .scan_txs(&mut w, txs, h as u64, true, 0, &mut log)
            .unwrap();
    }
    let micros = start.elapsed().as_micros().max(1);
    let total = (blocks * (outputs / 2) * 2) as u128;
    println!(
        "scan-bench blocks={blocks} outputs/block={} subs={subs} threads={threads}: {} outputs/s ({total} in {} ms)",
        outputs / 2 * 2,
        total * 1_000_000 / micros,
        micros / 1000
    );
}

#[test]
#[ignore = "benchmark: run with --release --ignored --nocapture"]
fn scan_bench() {
    let spec = std::env::var("KD_SCAN_BENCH").unwrap_or_else(|_| {
        let mut s = Vec::new();
        for (b, subs) in [(20, 50), (4, 1000)] {
            for t in [1, 4, 8, 16] {
                s.push(format!("{b},64,{subs},{t}"));
            }
        }
        s.join(";")
    });
    for run_spec in spec.split(';').filter(|s| !s.is_empty()) {
        let v: Vec<usize> = run_spec
            .split(',')
            .map(|x| x.trim().parse().unwrap())
            .collect();
        run(v[0], v[1], u32::try_from(v[2]).unwrap(), v[3]);
    }
}
