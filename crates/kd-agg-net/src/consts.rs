//! Constants of the aggregator overlay (spec 06 §6.10). The consensus constants are repeated in
//! the overlay's wire types and checked at compile time against the consensus crates
//! (`kd_core::payee`, 04 §4.5.7, 05 §5.1).

/// ALPN of overlay connections (06 §6.10). A full node refuses it, an overlay endpoint refuses
/// `krado/1`.
pub const ALPN: &[u8] = b"krado-agg/1";

/// Service bit `AGGREGATOR` (bit 7, 06 §6.7): every overlay `Hello` sets it.
pub const SERVICE_AGGREGATOR: u64 = 1 << 7;

/// Overlay protocol version carried in `Hello`: 3 since D186 (`AggHave` entries carry a stamp);
/// version 2 (D144) had none, version 1 released claims by their id.
pub const OVERLAY_PROTOCOL_VERSION: u32 = 3;

/// Oldest overlay protocol version accepted from a peer (D186): a version-2 peer encodes
/// announcements without stamps (and a version-1 peer would read our claim secrets as claim
/// ids, D144), so it is disconnected after the `Hello` exchange, without a penalty.
pub const OVERLAY_MIN_PROTOCOL_VERSION: u32 = 3;

/// Packing convention implemented by [`crate::packing`].
pub const PACKING_VERSION: u8 = 1;

/// Bound of a positional list (`MAX_EPOCH_PAYEES`, 05 §5.1): an epoch has at most `64` tasks +
/// `63` positions above them = 127 payee positions (the chain step is not one, D145).
pub const MAX_EPOCH_PAYEES: usize = 128;

/// `U_LEAF` (05 §5.1, D78).
pub const U_LEAF: u32 = 2;
/// `U_INNER` (05 §5.1, D78).
pub const U_INNER: u32 = 5;
/// `U_CHAIN` (05 §5.1, D78): the chain step, credited to the root position (D145).
pub const U_CHAIN: u32 = 5;

/// `MAX_DEPTH` of the transition tree (04 §4.5.3): the root is a proof of some `I_d`, `d ≤ 24`.
pub const MAX_DEPTH: u8 = 24;

/// Most leaves of one packing: with leaves at level 1 the root level is `1 + ⌈log2 n⌉ ≤ 24`.
pub const MAX_LEAVES: u32 = 1 << 23;

const _: () = {
    assert!(MAX_EPOCH_PAYEES == kd_core::payee::MAX_EPOCH_PAYEES);
    assert!(U_LEAF as u64 == kd_core::payee::U_LEAF);
    assert!(U_INNER as u64 == kd_core::payee::U_INNER);
    assert!(U_CHAIN as u64 == kd_core::payee::U_CHAIN);
    assert!(MAX_DEPTH as u32 == kd_core::payee::MAX_DEPTH);
    assert!(MAX_LEAVES as u64 == kd_core::payee::MAX_LEAF_COUNT);
    assert!(S_MAX as u64 == 1 << kd_core::payee::PAYEE_DEPTH);
    assert!(MAX_EPOCH_PROOF_BYTES as u64 == kd_core::types::MAX_EPOCH_PROOF_BYTES);
};

/// `MAX_EPOCH_PROOF_BYTES` (05 §5.1, D126, D363, D395): bound of a node-proof artifact.
pub const MAX_EPOCH_PROOF_BYTES: usize = 3_955_917;

/// Most task positions per epoch (`S_MAX`): `k_task` is the smallest level with at most 64
/// positions, so an epoch has at most `64 + 63 = 127` payee positions.
pub const S_MAX: u32 = 64;

/// Largest lease a claim can declare (seconds; the `u16` wire field). Receivers cap a task
/// claim at `lease_refs · t_ref` of its task (design §4.2) and an assembly claim at `ASM_LEASE`.
pub const LEASE_MAX_S: u16 = u16::MAX;

/// Lease of a claim on an upper position or the chain step after its inputs exist (seconds).
pub const ASM_LEASE_S: u64 = 300;

/// Grace period before a participant that is not the default assembler claims a parent (seconds).
pub const ASM_GRACE_S: u64 = 120;

/// Depth of `last(E)` at which the manifest of `E` is published (blocks).
pub const MANIFEST_DEPTH: u64 = 10;

/// Most hops of a flooded claim or announcement.
pub const MAX_HOPS: u8 = 4;

/// Most epochs worked on at once (the epoch window, design §8).
pub const EPOCH_WINDOW: usize = 8;

/// Level byte of the chain step in claims.
pub const CHAIN_LEVEL: u8 = 0xFF;

/// Relation byte of an inner node `I_k` (leaves use their template byte 0–3).
pub const REL_INNER: u8 = 4;

/// Relation byte of the chain step (only used in mock artifacts and status output).
pub const REL_CHAIN: u8 = 5;

/// Unverified alternatives one peer may announce `HELD` per position (06 §6.10.5): the `HELD`
/// bound is per announcer, so that the peers that announced first cannot crowd out a later
/// holder (an honest holder announces `HELD` only for proofs it verified).
pub const MAX_HELD_PER_PEER: usize = 2;

/// Unverified alternatives known only as `HINT` per position (06 §6.10.5; failed ones do not
/// count).
pub const MAX_HINTS: usize = 4;

/// Failed alternatives remembered per position (beyond it the oldest is forgotten).
pub const MAX_FAILED_ALTS: usize = 8;

/// Failures of a live claimant's alternative at a position after which the position no longer
/// prefers claimants' proofs (claim ids are public, so a fake announcement can name one).
pub const MAX_CLAIMANT_MISSES: u8 = 1;
