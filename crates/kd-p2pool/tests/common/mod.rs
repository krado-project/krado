//! Helpers for share-chain tests: build valid shares on a chain without proof of work.
#![allow(dead_code)]

use kd_core::types::{Coinbase, Header};
use kd_p2pool::chain::{Inserted, MainCheck, Reject, ShareChain};
use kd_p2pool::share::{Share, SideData, tx_root};
use kd_p2pool::{ChainParams, math::Node};
use ruint::aliases::U256;

pub const MIN_OUT: u64 = 1_000_000;

/// A chain with a fixed main context.
pub struct Builder {
    pub chain: ShareChain,
    pub main: MainCheck,
    /// Timestamp of the next share.
    pub ts: u64,
    /// Main height of the next share.
    pub main_height: u64,
    pub salt: u8,
}

pub fn cid() -> [u8; 32] {
    ChainParams::devnet().consensus_id(&[0x42; 32])
}

pub fn small_params() -> ChainParams {
    ChainParams {
        w_max: 40,
        min_share_difficulty: 100,
        ..ChainParams::devnet()
    }
}

pub fn pd(b: u8) -> [u8; 52] {
    [b & 0x3f; 52]
}

pub fn prev_id(main_height: u64) -> [u8; 48] {
    let mut p = [0xaa; 48];
    p[..8].copy_from_slice(&main_height.to_le_bytes());
    p
}

impl Builder {
    pub fn new(params: ChainParams) -> Self {
        let cid = params.consensus_id(&[0x42; 32]);
        Self {
            chain: ShareChain::new(params, cid, MIN_OUT),
            main: MainCheck {
                miner_total: 600_000_000_000,
                claims: 0,
                d_main: U256::from(100_000u64),
                seed: [0; 32],
            },
            ts: 1_800_000_000,
            main_height: 10,
            salt: 0,
        }
    }

    /// The side data the chain proposes for the next share.
    pub fn next_side(&mut self, pdb: u8) -> SideData {
        self.salt = self.salt.wrapping_add(1);
        self.chain
            .next_side(pd(pdb), [self.salt; 16])
            .expect("template side data")
    }

    /// A complete, valid share with side data `side`.
    pub fn share_with(&self, side: SideData) -> Share {
        let node = ShareChain::virtual_node(&side, self.ts, self.main_height);
        let prev = prev_id(self.main_height);
        let outputs = self
            .chain
            .split_for(&node, &prev, &self.main)
            .expect("split")
            .expect("window held");
        let coinbase = Coinbase {
            height: self.main_height,
            outputs,
            claims: vec![],
            extra_nonce: side.extra_nonce(self.chain.consensus_id()),
        };
        let header = Header {
            height: self.main_height,
            timestamp: self.ts,
            prev_id: prev,
            tx_root: tx_root(&coinbase, &[]),
            witness_root: [0; 48],
            state_root: [0; 52],
            epoch_root: [0; 48],
            weight: 1000,
            fees: 0,
            generated: 0,
            epochs_proven: 0,
            nonce: 0,
        };
        Share {
            header,
            coinbase,
            txids: vec![],
            side,
        }
    }

    /// The next valid share paying `pdb`.
    pub fn next(&mut self, pdb: u8) -> Share {
        let side = self.next_side(pdb);
        self.share_with(side)
    }

    /// Validate (rules 1–5) and store.
    pub fn accept(&mut self, mut s: Share) -> Result<Inserted, Reject> {
        let prep = self.chain.prepare(&s)?;
        self.chain.finish(&mut s, &prep, &self.main, false)?;
        self.chain.insert(s, prep)
    }

    /// Mine `n` shares paying `pdb`, `dt` seconds apart.
    pub fn extend(&mut self, n: usize, pdb: u8, dt: u64) -> Vec<Share> {
        let mut out = Vec::new();
        for _ in 0..n {
            let s = self.next(pdb);
            self.accept(s.clone()).expect("valid share");
            out.push(s);
            self.ts += dt;
        }
        out
    }

    pub fn tip(&self) -> Node {
        self.chain.tip().cloned().expect("tip")
    }
}

/// Re-encode a header with the tx_root of the (modified) coinbase.
pub fn fix_root(s: &mut Share) {
    s.header.tx_root = tx_root(&s.coinbase, &s.txids);
}
