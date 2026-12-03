//! `kd-node` library: chain manager, mempool, mining, RPC (docs/architecture.md).

pub mod backend;
pub mod chain;
pub mod checkpoints;
pub mod config;
pub mod fatal;
pub mod frontier;
pub mod mempool;
pub mod miner;
pub mod net;
pub mod node;
pub mod pow;
pub mod rpc;
pub mod seeds;
