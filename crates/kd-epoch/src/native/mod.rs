//! Native side of the transition relations: the chain data an epoch is proven from
//! ([`EpochData`], filled from a node's chain state and the epoch's blocks and witnesses), the
//! leaf witnesses ([`witness`]) and the running-state encodings ([`rho`]). The native model of the
//! item stream (packing v1, item execution, `D(ρ)` at leaf boundaries) turns an [`EpochData`]
//! into leaf witnesses (spec 04 §4.5.2–4.5.3, D87): [`model`], with [`packing`] v1 and the
//! header-record tree [`records`]; [`synth`] builds consistent synthetic epochs (test support).

pub mod data;
pub mod model;
pub mod packing;
pub mod records;
pub mod rho;
pub mod synth;
pub mod tracker;
pub mod witness;

pub use data::{BlockData, EpochData, Record, StartState, TxData};
pub use model::{Check, LeafJob, Options, Replay, leaf_count, replay, replay_from, replay_with};
pub use records::RecordTree;
pub use tracker::{ChainTracker, TrackerError};
pub use witness::{LeafWitness, RhoW, SigmaW};
