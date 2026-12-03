//! Snapshot sync on the wire (spec 06 §6.7 types `0x50`–`0x57`, §6.8 budgets, §6.9).
//!
//! This module holds
//!
//! - the bodies of the snapshot and state-field messages ([`Sigma`], [`SnapshotManifest`],
//!   [`SnapshotState`], [`SnapshotChunk`], [`NfLeaf`]) with their canonical decoders (called from [`crate::message::Message::decode`]; `ChainProof` carries a
//!   `kd-core` `EpochProof`);
//! - the checks a receiver makes on a snapshot that need no consensus code, only the
//!   `kd-crypto` hashes (05 §5.3, 06 §6.9): `σ` against `state_root`
//!   ([`Sigma::state_root`]), the note frontier ([`frontier_root`]), the coinbase-maturity
//!   queue ([`queue_root`]), every nullifier chunk against its chunk root ([`chunk_root`],
//!   [`SnapshotChunk::verify`]), the chunk roots against `nf_root` ([`ChunkRootAccumulator`])
//!   and the final sorted-list check ([`check_sorted_leaves`]);
//! - the per-node snapshot budgets of 06 §6.8 ([`ChunkWindow`], [`ServeSlots`]).
//!
//! The hashing here uses only `kd-crypto`, independently of `kd-consensus`, so that it is a
//! cross-check of the consensus implementation.
//!
//! All decoders reject non-canonical encodings and check every count before anything is
//! allocated; nothing here panics on untrusted input.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use kd_core::field::{DIGEST_BYTES, PROOF_DIGEST_BYTES, WIDE_BYTES};
use kd_core::types::MAX_COINBASE_OUTPUTS;
use kd_core::wire::{self, Reader, Writer};
use kd_crypto::poseidon::{self, Fe, PROOF_DIGEST_LEN, ProofDigestFe, WIDE_LEN, WideFe};

use crate::message::{BlockId, MAX_VARINT_LEN, read_count, varint_len};

/// A digest (8 field elements, 32 bytes).
pub type DigestBytes = [u8; DIGEST_BYTES];
/// A wide digest (10 field elements, 40 bytes): note-tree and nullifier-tree nodes.
pub type WideDigestBytes = [u8; WIDE_BYTES];
/// A proof digest (12 field elements, 48 bytes): `state_root`, queue digests.
pub type ProofDigestBytes = [u8; PROOF_DIGEST_BYTES];

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

/// Elements of the state vector `σ` (05 §5.3).
pub const SIGMA_ELEMS: usize = 40;
/// Encoded `σ`: 40 elements of 4 bytes (160 bytes).
pub const SIGMA_BYTES: usize = 4 * SIGMA_ELEMS;
/// Depth of the note tree (`NOTE_TREE_DEPTH`).
pub const NOTE_TREE_DEPTH: usize = 32;
/// Depth of the nullifier tree (`NF_TREE_DEPTH`).
pub const NF_TREE_DEPTH: usize = 40;
/// Height of a nullifier chunk (a subtree of `2^16` leaves).
pub const CHUNK_HEIGHT: usize = 16;
/// Leaves of a full nullifier chunk.
pub const CHUNK_LEAVES: usize = 1 << CHUNK_HEIGHT;
/// Bound on `n_chunks` (`2^40 / 2^16`); `start` and `index` are `< MAX_CHUNKS`.
pub const MAX_CHUNKS: u32 = 1 << (NF_TREE_DEPTH - CHUNK_HEIGHT);
/// Chunk roots in one `SnapshotManifest` page.
pub const MAX_CHUNK_ROOTS_PER_PAGE: usize = 65_536;
/// Note-frontier entries (`n_f ≤ 32`).
pub const MAX_FRONTIER: usize = NOTE_TREE_DEPTH;
/// Stale queue digests in a manifest (slots of blocks `b − 63 … b − 60`).
pub const QUEUE_STALE: usize = 4;
/// Coinbase-commitment lists in a manifest (blocks `b − 59 … b`).
pub const QUEUE_LISTS: usize = 60;
/// Slots of the coinbase-maturity queue (`CBQ_SLOTS`).
pub const CBQ_SLOTS: usize = QUEUE_STALE + QUEUE_LISTS;
/// Commitments in one queue list (`MAX_COINBASE_OUTPUTS`).
pub const MAX_QUEUE_LIST: usize = 1024;
const _: () = assert!(MAX_QUEUE_LIST as u64 == MAX_COINBASE_OUTPUTS);
/// Encoded nullifier leaf `value ‖ next`.
pub const NF_LEAF_BYTES: usize = 2 * DIGEST_BYTES;
/// State vectors in one `StateFields` reply (and requested by `GetStateFields`).
pub const MAX_STATE_FIELDS: usize = 2000;
/// Peers served snapshot data at once (06 §6.8).
pub const MAX_SNAPSHOT_SERVED_PEERS: usize = 4;
/// Nullifier chunks a receiver keeps in flight (06 §6.8, ≈ 256 MiB).
pub const MAX_CHUNKS_IN_FLIGHT: usize = 64;

// Domain constants of 01 §1.2 used here.
/// `DS_STATE` (state root `R_h`).
pub const DS_STATE: u32 = poseidon::DS_STATE;
/// `DS_NFLEAF` (nullifier-leaf tag inside `H2`).
pub const DS_NFLEAF: u32 = poseidon::DS_NFLEAF;
/// `DS_CBQ` (queue digest `q_j`, first step).
pub const DS_CBQ: u32 = poseidon::DS_CBQ;
/// `DS_CBQSTEP` (queue digest chaining step).
pub const DS_CBQSTEP: u32 = poseidon::DS_CBQSTEP;
/// `DS_CBQNODE` (node of the queue tree `cbq_root`).
pub const DS_CBQNODE: u32 = poseidon::DS_CBQNODE;
// The values of 01 §1.2.
const _: () = assert!(
    DS_STATE == 19 && DS_NFLEAF == 20 && DS_CBQ == 21 && DS_CBQSTEP == 26 && DS_CBQNODE == 27
);

/// Upper bound on speculative `Vec` capacity while decoding.
const PREALLOC: usize = 1024;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a snapshot part does not match the state it claims (06 §6.8, §6.9).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    /// A digest given to a check is not canonical.
    #[error("non-canonical digest")]
    NonCanonical,
    /// `S12(DS_STATE, limbs16_u64(b) ‖ σ) ≠ state_root(b)`.
    #[error("σ does not hash to the state root")]
    StateRoot,
    /// `note_count` above `2^32`.
    #[error("note count {0} exceeds the note tree")]
    NoteCount(u64),
    /// `n_f ≠ popcount(note_count)`.
    #[error("frontier has {got} entries, note count needs {want}")]
    FrontierLen {
        /// Entries received.
        got: usize,
        /// `popcount(note_count)`.
        want: usize,
    },
    /// The frontier does not give `note_root`.
    #[error("note frontier does not give the note root")]
    Frontier,
    /// The boundary is too low for a full queue (`b < 63`).
    #[error("boundary {0} below the first full queue")]
    Boundary(u64),
    /// A queue list exceeds `MAX_COINBASE_OUTPUTS`.
    #[error("queue list of {0} commitments")]
    QueueList(usize),
    /// The queue does not give `cbq_root`.
    #[error("coinbase queue does not give the queue root")]
    Queue,
    /// `n_chunks ≠ ceil(nf_count / 2^16)`.
    #[error("{got} chunks, nullifier count needs {want}")]
    ChunkCount {
        /// `n_chunks` of the manifest.
        got: u64,
        /// `ceil(nf_count / 2^16)`.
        want: u64,
    },
    /// More chunk roots than `n_chunks` (or than the tree holds).
    #[error("too many chunk roots")]
    TooManyChunkRoots,
    /// The chunk roots do not give `nf_root`.
    #[error("chunk roots do not give the nullifier root")]
    NfRoot,
    /// A chunk index outside the snapshot.
    #[error("chunk {index} outside the snapshot of {n_chunks} chunks")]
    ChunkIndex {
        /// Index.
        index: u32,
        /// `n_chunks`.
        n_chunks: u64,
    },
    /// A chunk with the wrong number of leaves.
    #[error("chunk has {got} leaves, expected {want}")]
    ChunkLen {
        /// Leaves received.
        got: usize,
        /// Leaves expected from `nf_count`.
        want: usize,
    },
    /// A chunk not matching its chunk root.
    #[error("chunk does not match its chunk root")]
    ChunkRoot,
    /// The complete leaf set is not one list sorted by value.
    #[error("nullifier leaves are not a sorted list: {0}")]
    NotSorted(&'static str),
}

fn wide_fe(b: &WideDigestBytes) -> Result<WideFe, SnapshotError> {
    poseidon::wide_from_bytes(b).map_err(|_| SnapshotError::NonCanonical)
}

fn proof_fe(b: &ProofDigestBytes) -> Result<ProofDigestFe, SnapshotError> {
    poseidon::proof_digest_from_bytes(b).map_err(|_| SnapshotError::NonCanonical)
}

// ---------------------------------------------------------------------------
// Shared decoding helpers
// ---------------------------------------------------------------------------

/// Reads a chunk index or page start (`< 2^24`).
pub(crate) fn read_chunk_index(r: &mut Reader<'_>, what: &'static str) -> wire::Result<u32> {
    let i = r.varint_max(what, u64::from(MAX_CHUNKS - 1))?;
    u32::try_from(i).map_err(|_| wire::DecodeError::Invalid(what))
}

fn read_canonical_list<const N: usize>(
    r: &mut Reader<'_>,
    what: &'static str,
    max: usize,
) -> wire::Result<Vec<[u8; N]>> {
    let n = read_count(r, what, max, N)?;
    let mut v = Vec::with_capacity(n.min(PREALLOC));
    for _ in 0..n {
        v.push(r.canonical::<N>()?);
    }
    Ok(v)
}

fn write_list<const N: usize>(w: &mut Writer, items: &[[u8; N]]) {
    w.varint(items.len() as u64);
    for x in items {
        w.bytes(x);
    }
}

// ---------------------------------------------------------------------------
// σ
// ---------------------------------------------------------------------------

const NOTE_ROOT_AT: usize = 0;
const NOTE_COUNT_AT: usize = NOTE_ROOT_AT + WIDE_BYTES;
const NF_ROOT_AT: usize = NOTE_COUNT_AT + 16;
const NF_COUNT_AT: usize = NF_ROOT_AT + WIDE_BYTES;
const CBQ_ROOT_AT: usize = NF_COUNT_AT + 16;
const _: () = assert!(CBQ_ROOT_AT + PROOF_DIGEST_BYTES == SIGMA_BYTES && SIGMA_BYTES == 160);

/// The state vector `σ_h` (05 §5.3) in its 160-byte P2P encoding:
/// `note_root (10) ‖ limbs16_u64(note_count) (4) ‖ nf_root (10) ‖ limbs16_u64(nf_count) (4) ‖
/// cbq_root (12)`, every element a canonical
/// 4-byte little-endian field element and every limb `< 2^16`. A `Sigma` value always
/// satisfies these rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sigma([u8; SIGMA_BYTES]);

fn limbs_bytes(v: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (chunk, limb) in out
        .chunks_exact_mut(4)
        .zip(kd_crypto::encoding::u64_to_limbs(v))
    {
        chunk.copy_from_slice(&limb.to_le_bytes());
    }
    out
}

fn limbs_value(b: &[u8]) -> u64 {
    b.chunks_exact(4)
        .enumerate()
        .map(|(i, c)| u64::from(u32::from_le_bytes([c[0], c[1], c[2], c[3]])) << (16 * i))
        .fold(0, |acc, x| acc | x)
}

impl Sigma {
    /// Checks the encoding rules (canonical elements, limbs `< 2^16`).
    pub fn from_bytes(b: [u8; SIGMA_BYTES]) -> wire::Result<Self> {
        if !wire::is_canonical(&b) {
            return Err(wire::DecodeError::NonCanonical);
        }
        for at in [NOTE_COUNT_AT, NF_COUNT_AT] {
            for c in b[at..at + 16].chunks_exact(4) {
                if u32::from_le_bytes([c[0], c[1], c[2], c[3]]) >= 1 << 16 {
                    return Err(wire::DecodeError::Invalid("σ limb ≥ 2^16"));
                }
            }
        }
        Ok(Self(b))
    }

    /// Builds `σ` from its components; the roots must be canonical digests.
    pub fn new(
        note_root: &WideDigestBytes,
        note_count: u64,
        nf_root: &WideDigestBytes,
        nf_count: u64,
        cbq_root: &ProofDigestBytes,
    ) -> wire::Result<Self> {
        let mut b = [0u8; SIGMA_BYTES];
        b[NOTE_ROOT_AT..NOTE_COUNT_AT].copy_from_slice(note_root);
        b[NOTE_COUNT_AT..NF_ROOT_AT].copy_from_slice(&limbs_bytes(note_count));
        b[NF_ROOT_AT..NF_COUNT_AT].copy_from_slice(nf_root);
        b[NF_COUNT_AT..CBQ_ROOT_AT].copy_from_slice(&limbs_bytes(nf_count));
        b[CBQ_ROOT_AT..].copy_from_slice(cbq_root);
        Self::from_bytes(b)
    }

    /// The 160-byte encoding.
    pub const fn as_bytes(&self) -> &[u8; SIGMA_BYTES] {
        &self.0
    }

    fn part<const N: usize>(&self, at: usize) -> [u8; N] {
        let mut out = [0u8; N];
        out.copy_from_slice(&self.0[at..at + N]);
        out
    }

    /// `note_root`.
    pub fn note_root(&self) -> WideDigestBytes {
        self.part(NOTE_ROOT_AT)
    }

    /// `note_count`.
    pub fn note_count(&self) -> u64 {
        limbs_value(&self.0[NOTE_COUNT_AT..NF_ROOT_AT])
    }

    /// `nf_root`.
    pub fn nf_root(&self) -> WideDigestBytes {
        self.part(NF_ROOT_AT)
    }

    /// `nf_count`.
    pub fn nf_count(&self) -> u64 {
        limbs_value(&self.0[NF_COUNT_AT..CBQ_ROOT_AT])
    }

    /// `cbq_root`.
    pub fn cbq_root(&self) -> ProofDigestBytes {
        self.part(CBQ_ROOT_AT)
    }

    /// The 40 field elements.
    pub fn elements(&self) -> [Fe; SIGMA_ELEMS] {
        // Every element was checked to be canonical on construction.
        core::array::from_fn(|i| {
            Fe::reduce_u32(u32::from_le_bytes([
                self.0[4 * i],
                self.0[4 * i + 1],
                self.0[4 * i + 2],
                self.0[4 * i + 3],
            ]))
        })
    }

    /// `R_h = S12(DS_STATE, limbs16_u64(h) ‖ σ_h)`, the header's `state_root` of block `h`.
    pub fn state_root(&self, height: u64) -> ProofDigestBytes {
        let mut input = [Fe::ZERO; 4 + SIGMA_ELEMS];
        for (slot, limb) in input
            .iter_mut()
            .zip(kd_crypto::encoding::u64_to_limbs(height))
        {
            *slot = Fe::reduce_u32(limb); // < 2^16 < p
        }
        input[4..].copy_from_slice(&self.elements());
        // 44 elements and a constant domain: the sponge cannot fail.
        let d = poseidon::sponge_proof(DS_STATE, &input).unwrap_or([Fe::ZERO; PROOF_DIGEST_LEN]);
        poseidon::proof_digest_to_bytes(&d)
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> wire::Result<Self> {
        Self::from_bytes(r.array()?)
    }
}

// ---------------------------------------------------------------------------
// Empty subtrees and incremental Merkle roots (H2 trees of 05 §5.3)
// ---------------------------------------------------------------------------

/// `E_0 = 0^10`, `E_{k+1} = H2(E_k, E_k)` for `k ≤ 40`.
fn empty(k: usize) -> WideFe {
    static TABLE: OnceLock<[WideFe; NF_TREE_DEPTH + 1]> = OnceLock::new();
    let t = TABLE.get_or_init(|| {
        let mut t = [[Fe::ZERO; WIDE_LEN]; NF_TREE_DEPTH + 1];
        for i in 1..=NF_TREE_DEPTH {
            t[i] = poseidon::h2(&t[i - 1], &t[i - 1]);
        }
        t
    });
    t[k.min(NF_TREE_DEPTH)]
}

/// The empty-subtree root `E_k` (`k ≤ 40`) as bytes.
pub fn empty_root(k: usize) -> WideDigestBytes {
    poseidon::wide_to_bytes(&empty(k))
}

/// Merkle root of a left-packed subtree of height `height` whose items sit at level `base`
/// (empty positions are `E_base`), fed one item at a time with `O(height)` memory.
#[derive(Clone, Debug)]
struct Frontier {
    base: usize,
    levels: Vec<Option<WideFe>>,
    full: Option<WideFe>,
    count: u64,
}

impl Frontier {
    fn new(base: usize, height: usize) -> Self {
        Self {
            base,
            levels: vec![None; height],
            full: None,
            count: 0,
        }
    }

    fn capacity(&self) -> u64 {
        1u64 << self.levels.len()
    }

    /// Appends an item; `false` if the subtree is full.
    fn push(&mut self, item: WideFe) -> bool {
        if self.count >= self.capacity() {
            return false;
        }
        let mut cur = item;
        let mut l = 0;
        while l < self.levels.len() {
            let Some(left) = self.levels[l].take() else {
                break;
            };
            cur = poseidon::h2(&left, &cur);
            l += 1;
        }
        if l == self.levels.len() {
            self.full = Some(cur);
        } else {
            self.levels[l] = Some(cur);
        }
        self.count += 1;
        true
    }

    fn root(&self) -> WideFe {
        if let Some(r) = self.full {
            return r;
        }
        let mut cur: Option<WideFe> = None;
        for (l, left) in self.levels.iter().enumerate() {
            let e = empty(self.base + l);
            cur = match (left, cur) {
                (Some(left), Some(c)) => Some(poseidon::h2(left, &c)),
                (Some(left), None) => Some(poseidon::h2(left, &e)),
                (None, Some(c)) => Some(poseidon::h2(&c, &e)),
                (None, None) => None,
            };
        }
        cur.unwrap_or_else(|| empty(self.base + self.levels.len()))
    }
}

// ---------------------------------------------------------------------------
// Nullifier leaves and chunks
// ---------------------------------------------------------------------------

/// An indexed-Merkle-tree leaf `(value, next)` (05 §5.3): `value` a nullifier (or the sentinel
/// `0^8`), `next` the next larger value in the set (`0^8` = none). Both canonical digests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NfLeaf {
    /// `v`.
    pub value: DigestBytes,
    /// `u`.
    pub next: DigestBytes,
}

impl NfLeaf {
    /// `nf_leaf(v, u) = H2(v ‖ [DS_NFLEAF, 0], u ‖ [0, 0])`.
    pub fn hash(&self) -> Result<WideDigestBytes, SnapshotError> {
        Ok(poseidon::wide_to_bytes(&self.hash_fe()?))
    }

    fn hash_fe(&self) -> Result<WideFe, SnapshotError> {
        let v =
            poseidon::digest_from_bytes(&self.value).map_err(|_| SnapshotError::NonCanonical)?;
        let u = poseidon::digest_from_bytes(&self.next).map_err(|_| SnapshotError::NonCanonical)?;
        let mut a = [Fe::ZERO; WIDE_LEN];
        let mut b = [Fe::ZERO; WIDE_LEN];
        a[..8].copy_from_slice(&v);
        a[8] = Fe::reduce_u32(DS_NFLEAF); // 20 < p
        b[..8].copy_from_slice(&u);
        Ok(poseidon::h2(&a, &b))
    }

    fn write(&self, w: &mut Writer) {
        w.bytes(&self.value);
        w.bytes(&self.next);
    }

    fn read(r: &mut Reader<'_>) -> wire::Result<Self> {
        Ok(Self {
            value: r.canonical()?,
            next: r.canonical()?,
        })
    }
}

/// Root of a nullifier chunk: the height-16 subtree with the leaves `nf_leaf` in insertion
/// order from its first slot and `0^10` in the empty slots (06 §6.9). At most `2^16` leaves.
pub fn chunk_root(leaves: &[NfLeaf]) -> Result<WideDigestBytes, SnapshotError> {
    if leaves.len() > CHUNK_LEAVES {
        return Err(SnapshotError::ChunkLen {
            got: leaves.len(),
            want: CHUNK_LEAVES,
        });
    }
    let mut f = Frontier::new(0, CHUNK_HEIGHT);
    for leaf in leaves {
        f.push(leaf.hash_fe()?);
    }
    Ok(poseidon::wide_to_bytes(&f.root()))
}

/// `n_chunks = ceil(nf_count / 2^16)`.
pub const fn n_chunks_for(nf_count: u64) -> u64 {
    nf_count.div_ceil(CHUNK_LEAVES as u64)
}

/// Leaves of chunk `index` of a tree with `nf_count` leaves (`2^16` except for the last
/// chunk), or `None` if the chunk is outside the tree.
pub fn expected_chunk_len(nf_count: u64, index: u32) -> Option<usize> {
    let first = u64::from(index) * CHUNK_LEAVES as u64;
    if first >= nf_count {
        return None;
    }
    usize::try_from((nf_count - first).min(CHUNK_LEAVES as u64)).ok()
}

/// Incremental check of the chunk roots against `nf_root` (06 §6.9): the chunk roots, in
/// order, with the empty subtrees `E_16 … E_39` above the last one, give the depth-40 root.
/// Pages of a manifest are pushed as they arrive; memory is `O(24)` digests.
#[derive(Clone, Debug)]
pub struct ChunkRootAccumulator(Frontier);

impl Default for ChunkRootAccumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkRootAccumulator {
    /// No chunk roots yet.
    pub fn new() -> Self {
        Self(Frontier::new(CHUNK_HEIGHT, NF_TREE_DEPTH - CHUNK_HEIGHT))
    }

    /// Chunk roots pushed so far.
    pub fn count(&self) -> u64 {
        self.0.count
    }

    /// Appends the next chunk root.
    pub fn push(&mut self, root: &WideDigestBytes) -> Result<(), SnapshotError> {
        let fe = wide_fe(root)?;
        if self.0.push(fe) {
            Ok(())
        } else {
            Err(SnapshotError::TooManyChunkRoots)
        }
    }

    /// The depth-40 root over the roots pushed so far.
    pub fn root(&self) -> WideDigestBytes {
        poseidon::wide_to_bytes(&self.0.root())
    }
}

/// `nf_root` of a complete list of chunk roots.
pub fn nf_root_from_chunk_roots(
    roots: &[WideDigestBytes],
) -> Result<WideDigestBytes, SnapshotError> {
    let mut acc = ChunkRootAccumulator::new();
    for r in roots {
        acc.push(r)?;
    }
    Ok(acc.root())
}

/// The final check of 06 §6.9 step 3 over the complete leaf set (all chunks, in order): the
/// leaves form a single list sorted by value — every `next` is the next larger value present
/// and the largest value has `next = 0^8`. Values compare in the digest order of 05 §5.3
/// (element 7 most significant).
pub fn check_sorted_leaves(leaves: &[NfLeaf]) -> Result<(), SnapshotError> {
    let mut order: Vec<&NfLeaf> = leaves.iter().collect();
    order.sort_by(|a, b| digest_cmp(&a.value, &b.value));
    let Some(last) = order.last() else {
        return Err(SnapshotError::NotSorted("no leaves"));
    };
    for pair in order.windows(2) {
        if digest_cmp(&pair[0].value, &pair[1].value) != Ordering::Less {
            return Err(SnapshotError::NotSorted("duplicate value"));
        }
        if pair[0].next != pair[1].value {
            return Err(SnapshotError::NotSorted(
                "next is not the next larger value",
            ));
        }
    }
    if last.next != [0; DIGEST_BYTES] {
        return Err(SnapshotError::NotSorted("largest value has a successor"));
    }
    Ok(())
}

/// The digest order of 05 §5.3 (D82), shared with the consensus code.
pub use kd_core::types::digest_cmp;

/// A nullifier chunk (`SnapshotChunk`, 06 §6.7): leaves `index · 2^16 …` of the snapshot of
/// `epoch`, in insertion order. `leaves` is empty in the reply for an unavailable chunk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotChunk {
    /// Claimed epoch whose boundary the snapshot is at.
    pub epoch: u64,
    /// Chunk index (`< 2^24`).
    pub index: u32,
    /// Leaves (`≤ 2^16`).
    pub leaves: Vec<NfLeaf>,
}

impl SnapshotChunk {
    /// Checks the chunk against the verified manifest: leaf count from `nf_count` (of `σ`) and
    /// root equal to `chunk_roots[index]`.
    pub fn verify(
        &self,
        nf_count: u64,
        chunk_root_expected: &WideDigestBytes,
    ) -> Result<(), SnapshotError> {
        let want = expected_chunk_len(nf_count, self.index).ok_or(SnapshotError::ChunkIndex {
            index: self.index,
            n_chunks: n_chunks_for(nf_count),
        })?;
        if self.leaves.len() != want {
            return Err(SnapshotError::ChunkLen {
                got: self.leaves.len(),
                want,
            });
        }
        if &chunk_root(&self.leaves)? != chunk_root_expected {
            return Err(SnapshotError::ChunkRoot);
        }
        Ok(())
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        w.varint(self.epoch);
        w.varint(u64::from(self.index));
        w.varint(self.leaves.len() as u64);
        for l in &self.leaves {
            l.write(w);
        }
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> wire::Result<Self> {
        let epoch = r.varint()?;
        let index = read_chunk_index(r, "chunk index")?;
        let n = read_count(r, "chunk leaves", CHUNK_LEAVES, NF_LEAF_BYTES)?;
        let mut leaves = Vec::with_capacity(n.min(PREALLOC));
        for _ in 0..n {
            leaves.push(NfLeaf::read(r)?);
        }
        Ok(Self {
            epoch,
            index,
            leaves,
        })
    }
}

// ---------------------------------------------------------------------------
// Note frontier and coinbase queue
// ---------------------------------------------------------------------------

/// The note root implied by a frontier (06 §6.9): `cur = E_0`; for `k = 0 … 31`:
/// `cur = H2(frontier_k, cur)` if bit `k` of `note_count` is set, else `cur = H2(cur, E_k)`.
/// The frontier holds one entry per set bit, ascending; `note_count ≤ 2^32`.
pub fn frontier_root(
    note_count: u64,
    frontier: &[WideDigestBytes],
) -> Result<WideDigestBytes, SnapshotError> {
    if note_count > 1 << NOTE_TREE_DEPTH {
        return Err(SnapshotError::NoteCount(note_count));
    }
    let low = note_count & ((1 << NOTE_TREE_DEPTH) - 1);
    let want = low.count_ones() as usize;
    if frontier.len() != want {
        return Err(SnapshotError::FrontierLen {
            got: frontier.len(),
            want,
        });
    }
    let mut cur = empty(0);
    let mut next = frontier.iter();
    for k in 0..NOTE_TREE_DEPTH {
        if (low >> k) & 1 == 1 {
            // `frontier.len() == popcount(low)`, so an entry is always left here.
            let f = next.next().ok_or(SnapshotError::Frontier)?;
            cur = poseidon::h2(&wide_fe(f)?, &cur);
        } else {
            cur = poseidon::h2(&cur, &empty(k));
        }
    }
    Ok(poseidon::wide_to_bytes(&cur))
}

/// The queue digest `q_j` of block `j` with coinbase commitments `cms` (05 §5.3):
/// `q ← S12(DS_CBQ, limbs16_u64(j) ‖ [n])`, then `q ← S12(DS_CBQSTEP, q ‖ cm_k)` per commitment.
pub fn queue_digest(j: u64, cms: &[WideDigestBytes]) -> Result<ProofDigestBytes, SnapshotError> {
    if cms.len() > MAX_QUEUE_LIST {
        return Err(SnapshotError::QueueList(cms.len()));
    }
    let mut head = [Fe::ZERO; 5];
    for (slot, limb) in head.iter_mut().zip(kd_crypto::encoding::u64_to_limbs(j)) {
        *slot = Fe::reduce_u32(limb);
    }
    // n ≤ 1024 < p.
    head[4] = Fe::reduce_u32(u32::try_from(cms.len()).unwrap_or(0));
    let mut q = poseidon::sponge_proof(DS_CBQ, &head).map_err(|_| SnapshotError::Queue)?;
    for cm in cms {
        let mut step = [Fe::ZERO; PROOF_DIGEST_LEN + WIDE_LEN];
        step[..PROOF_DIGEST_LEN].copy_from_slice(&q);
        step[PROOF_DIGEST_LEN..].copy_from_slice(&wide_fe(cm)?);
        q = poseidon::sponge_proof(DS_CBQSTEP, &step).map_err(|_| SnapshotError::Queue)?;
    }
    Ok(poseidon::proof_digest_to_bytes(&q))
}

/// Slot `j mod 64` of the queue.
fn slot_of(j: u64) -> usize {
    usize::try_from(j % CBQ_SLOTS as u64).unwrap_or(0)
}

/// `cbq_root` at boundary `b` from a manifest's queue (06 §6.9): the stale digests `q_j` of
/// `j = b − 63 … b − 60` and the recomputed digests of `j = b − 59 … b`, each in slot
/// `j mod 64`, under the depth-6 tree with nodes `S12(DS_CBQNODE, left ‖ right)`.
pub fn queue_root(
    b: u64,
    stale: &[ProofDigestBytes; QUEUE_STALE],
    lists: &[Vec<WideDigestBytes>; QUEUE_LISTS],
) -> Result<ProofDigestBytes, SnapshotError> {
    let first = b
        .checked_sub(CBQ_SLOTS as u64 - 1)
        .ok_or(SnapshotError::Boundary(b))?;
    let mut slots = [[Fe::ZERO; PROOF_DIGEST_LEN]; CBQ_SLOTS];
    for (i, q) in stale.iter().enumerate() {
        slots[slot_of(first + i as u64)] = proof_fe(q)?;
    }
    for (i, cms) in lists.iter().enumerate() {
        let j = first + (QUEUE_STALE + i) as u64;
        slots[slot_of(j)] = proof_fe(&queue_digest(j, cms)?)?;
    }
    let mut level: Vec<ProofDigestFe> = slots.to_vec();
    while level.len() > 1 {
        let mut up = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            let mut input = [Fe::ZERO; 2 * PROOF_DIGEST_LEN];
            input[..PROOF_DIGEST_LEN].copy_from_slice(&pair[0]);
            input[PROOF_DIGEST_LEN..].copy_from_slice(&pair[1]);
            up.push(poseidon::sponge_proof(DS_CBQNODE, &input).map_err(|_| SnapshotError::Queue)?);
        }
        level = up;
    }
    Ok(poseidon::proof_digest_to_bytes(&level[0]))
}

// ---------------------------------------------------------------------------
// Manifest
// ---------------------------------------------------------------------------

/// The state part of the first manifest page (`start = 0`, 06 §6.7): `σ`, the note frontier,
/// the stale queue digests and the coinbase-commitment lists of the last 60 blocks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotState {
    /// `σ_b`.
    pub sigma: Sigma,
    /// Note frontier, `n_f ≤ 32` entries (`popcount(note_count)` in a valid snapshot).
    pub frontier: Vec<WideDigestBytes>,
    /// `q_j` for `j = b − 63 … b − 60`.
    pub stale: [ProofDigestBytes; QUEUE_STALE],
    /// Coinbase commitments of blocks `j = b − 59 … b`, `≤ MAX_COINBASE_OUTPUTS` each.
    pub queue: [Vec<WideDigestBytes>; QUEUE_LISTS],
}

impl SnapshotState {
    /// Checks the state part against the PoW-covered `state_root` of block `b = last(epoch)`
    /// and the manifest's `n_chunks` (06 §6.9): `σ` hashes to `state_root`, the frontier gives
    /// `note_root`, the queue gives `cbq_root`, and `n_chunks = ceil(nf_count / 2^16)`.
    /// The chunk roots are checked against `nf_root` separately ([`ChunkRootAccumulator`]).
    pub fn verify(
        &self,
        b: u64,
        state_root: &ProofDigestBytes,
        n_chunks: u32,
    ) -> Result<(), SnapshotError> {
        if &self.sigma.state_root(b) != state_root {
            return Err(SnapshotError::StateRoot);
        }
        if frontier_root(self.sigma.note_count(), &self.frontier)? != self.sigma.note_root() {
            return Err(SnapshotError::Frontier);
        }
        if queue_root(b, &self.stale, &self.queue)? != self.sigma.cbq_root() {
            return Err(SnapshotError::Queue);
        }
        let want = n_chunks_for(self.sigma.nf_count());
        if u64::from(n_chunks) != want {
            return Err(SnapshotError::ChunkCount {
                got: u64::from(n_chunks),
                want,
            });
        }
        Ok(())
    }

    fn write(&self, w: &mut Writer) {
        w.bytes(self.sigma.as_bytes());
        w.u8(u8::try_from(self.frontier.len()).unwrap_or(u8::MAX));
        for f in &self.frontier {
            w.bytes(f);
        }
        for q in &self.stale {
            w.bytes(q);
        }
        for list in &self.queue {
            write_list(w, list);
        }
    }

    fn read(r: &mut Reader<'_>) -> wire::Result<Self> {
        let sigma = Sigma::read(r)?;
        let n_f = usize::from(r.u8()?);
        if n_f > MAX_FRONTIER {
            return Err(wire::DecodeError::TooLarge {
                what: "note frontier",
                got: n_f as u64,
                max: MAX_FRONTIER as u64,
            });
        }
        let mut frontier = Vec::with_capacity(n_f);
        for _ in 0..n_f {
            frontier.push(r.canonical()?);
        }
        let mut stale = [[0u8; PROOF_DIGEST_BYTES]; QUEUE_STALE];
        for q in &mut stale {
            *q = r.canonical()?;
        }
        let mut queue: [Vec<WideDigestBytes>; QUEUE_LISTS] = core::array::from_fn(|_| Vec::new());
        for list in &mut queue {
            *list = read_canonical_list(r, "queue list", MAX_QUEUE_LIST)?;
        }
        Ok(Self {
            sigma,
            frontier,
            stale,
            queue,
        })
    }
}

/// A page of a snapshot manifest (`SnapshotManifest`, 06 §6.7).
///
/// Layout: `epoch ‖ block_id ‖ start ‖ n_chunks`; if `n_chunks > 0` and `start = 0` the
/// [`SnapshotState`]; then, if `n_chunks > 0`, the chunk roots `start … start + n − 1`.
/// An unavailable snapshot is `n_chunks = 0` with `block_id = 0^32` and nothing else
/// ([`SnapshotManifest::unavailable`]).
///
/// The encoder writes the fields as given: a value with `state` present exactly when
/// `n_chunks > 0 && start == 0`, empty `chunk_roots` when `n_chunks = 0`, and the bounds of
/// 06 §6.7 encodes to a payload that decodes back to it; anything else is rejected by the
/// decoder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotManifest {
    /// Claimed epoch `E`.
    pub epoch: u64,
    /// Id of block `last(E)` (zero in the unavailable reply).
    pub block_id: BlockId,
    /// Index of the first chunk root of this page (`< 2^24`).
    pub start: u32,
    /// Number of nullifier chunks (`≤ 2^24`; 0 = unavailable).
    pub n_chunks: u32,
    /// State part (first page only).
    pub state: Option<Box<SnapshotState>>,
    /// Chunk roots `start … start + n − 1` (`n ≤ 65 536`, `start + n ≤ n_chunks`).
    pub chunk_roots: Vec<WideDigestBytes>,
}

impl SnapshotManifest {
    /// The reply for an unavailable snapshot, echoing the request.
    pub fn unavailable(epoch: u64, start: u32) -> Self {
        Self {
            epoch,
            block_id: [0; 32],
            start,
            n_chunks: 0,
            state: None,
            chunk_roots: Vec::new(),
        }
    }

    /// `true` for the unavailable reply.
    pub fn is_unavailable(&self) -> bool {
        self.n_chunks == 0
    }

    pub(crate) fn write(&self, w: &mut Writer) {
        w.varint(self.epoch);
        w.bytes(&self.block_id);
        w.varint(u64::from(self.start));
        w.varint(u64::from(self.n_chunks));
        if self.n_chunks == 0 {
            return;
        }
        if let Some(s) = &self.state {
            s.write(w);
        }
        write_list(w, &self.chunk_roots);
    }

    pub(crate) fn read(r: &mut Reader<'_>) -> wire::Result<Self> {
        let epoch = r.varint()?;
        let block_id: BlockId = r.array()?;
        let start = read_chunk_index(r, "manifest start")?;
        let n_chunks = r.varint_max("n_chunks", u64::from(MAX_CHUNKS))?;
        let n_chunks =
            u32::try_from(n_chunks).map_err(|_| wire::DecodeError::Invalid("n_chunks"))?;
        if n_chunks == 0 {
            if block_id != [0; 32] {
                return Err(wire::DecodeError::Invalid(
                    "unavailable manifest with a block id",
                ));
            }
            return Ok(Self::unavailable(epoch, start));
        }
        if start > n_chunks {
            return Err(wire::DecodeError::TooLarge {
                what: "manifest start",
                got: u64::from(start),
                max: u64::from(n_chunks),
            });
        }
        let state = if start == 0 {
            Some(Box::new(SnapshotState::read(r)?))
        } else {
            None
        };
        let max = MAX_CHUNK_ROOTS_PER_PAGE.min((n_chunks - start) as usize);
        let chunk_roots = read_canonical_list(r, "chunk roots", max)?;
        Ok(Self {
            epoch,
            block_id,
            start,
            n_chunks,
            state,
            chunk_roots,
        })
    }
}

/// Largest `SnapshotManifest` body (5 080 899 bytes; 06 §6.7, D85): a first page
/// (`start = 0`, one byte) with a full frontier, 60 full queue lists and 65 536 chunk roots.
/// A later page lacks the state part and is far smaller.
pub const SNAPSHOT_MANIFEST_MAX_BODY: u64 = MAX_VARINT_LEN
    + 32
    + 1
    + varint_len(MAX_CHUNKS as u64)
    + SIGMA_BYTES as u64
    + 1
    + MAX_FRONTIER as u64 * WIDE_BYTES as u64
    + QUEUE_STALE as u64 * PROOF_DIGEST_BYTES as u64
    + QUEUE_LISTS as u64
        * (varint_len(MAX_QUEUE_LIST as u64) + MAX_QUEUE_LIST as u64 * WIDE_BYTES as u64)
    + varint_len(MAX_CHUNK_ROOTS_PER_PAGE as u64)
    + MAX_CHUNK_ROOTS_PER_PAGE as u64 * WIDE_BYTES as u64;

/// Largest `SnapshotChunk` body.
pub const SNAPSHOT_CHUNK_MAX_BODY: u64 = MAX_VARINT_LEN
    + varint_len(MAX_CHUNKS as u64 - 1)
    + varint_len(CHUNK_LEAVES as u64)
    + CHUNK_LEAVES as u64 * NF_LEAF_BYTES as u64;

// ---------------------------------------------------------------------------
// Budgets (06 §6.8)
// ---------------------------------------------------------------------------

/// The receiver's window of requested nullifier chunks (06 §6.8): at most
/// [`MAX_CHUNKS_IN_FLIGHT`] chunks (≈ 256 MiB) are requested and not yet received, each from
/// one peer. A reply is accepted only from the peer it was requested from.
#[derive(Clone, Debug)]
pub struct ChunkWindow<P> {
    max: usize,
    in_flight: BTreeMap<u32, (P, Instant)>,
}

impl<P: Copy + Eq> ChunkWindow<P> {
    /// A window of `max` chunks (the reference node uses [`MAX_CHUNKS_IN_FLIGHT`]).
    pub fn new(max: usize) -> Self {
        Self {
            max,
            in_flight: BTreeMap::new(),
        }
    }

    /// Chunks in flight.
    pub fn len(&self) -> usize {
        self.in_flight.len()
    }

    /// `true` if nothing is in flight.
    pub fn is_empty(&self) -> bool {
        self.in_flight.is_empty()
    }

    /// `true` if another chunk may be requested.
    pub fn has_room(&self) -> bool {
        self.in_flight.len() < self.max
    }

    /// Upper bound on the bytes the chunks in flight can occupy when they arrive.
    pub fn bytes_in_flight_max(&self) -> u64 {
        self.in_flight.len() as u64 * (1 + SNAPSHOT_CHUNK_MAX_BODY)
    }

    /// Records a request of chunk `index` from `peer`; `false` (nothing recorded) if the
    /// window is full or the chunk is already in flight.
    pub fn reserve(&mut self, index: u32, peer: P, now: Instant) -> bool {
        if !self.has_room() || self.in_flight.contains_key(&index) {
            return false;
        }
        self.in_flight.insert(index, (peer, now));
        true
    }

    /// A chunk arrived: `true` if it was requested from this peer (the slot is then free);
    /// `false` for an unsolicited or misdirected reply (nothing changes).
    pub fn complete(&mut self, index: u32, peer: P) -> bool {
        match self.in_flight.get(&index) {
            Some((p, _)) if *p == peer => {
                self.in_flight.remove(&index);
                true
            }
            _ => false,
        }
    }

    /// A chunk arrived at `now`: as [`ChunkWindow::complete`], and the other chunks in flight
    /// from the same peer count their timeout from now. A peer that keeps delivering is slow,
    /// not unresponsive: its pipelined requests do not expire while it works through them
    /// (06 §6.8, audit M-3); one that delivers nothing for the timeout loses them all.
    pub fn delivered(&mut self, index: u32, peer: P, now: Instant) -> bool {
        if !self.complete(index, peer) {
            return false;
        }
        for (p, t) in self.in_flight.values_mut() {
            if *p == peer && *t < now {
                *t = now;
            }
        }
        true
    }

    /// Unanswered request routes (in chunk index order), for retiring the window.
    pub fn outstanding(&self) -> impl Iterator<Item = (u32, P)> + '_ {
        self.in_flight
            .iter()
            .map(|(index, (peer, _))| (*index, *peer))
    }

    /// Removes and returns the requests older than `timeout` (to be re-requested elsewhere).
    pub fn expire(&mut self, now: Instant, timeout: Duration) -> Vec<(u32, P)> {
        let old: Vec<(u32, P)> = self
            .in_flight
            .iter()
            .filter(|(_, (_, t))| now.saturating_duration_since(*t) >= timeout)
            .map(|(i, (p, _))| (*i, *p))
            .collect();
        for (i, _) in &old {
            self.in_flight.remove(i);
        }
        old
    }

    /// Removes and returns the chunks requested from a peer (it disconnected).
    pub fn release_peer(&mut self, peer: P) -> Vec<u32> {
        let mine: Vec<u32> = self
            .in_flight
            .iter()
            .filter(|(_, (p, _))| *p == peer)
            .map(|(i, _)| *i)
            .collect();
        for i in &mine {
            self.in_flight.remove(i);
        }
        mine
    }
}

/// The server side (06 §6.8): snapshot data (`SnapshotManifest`, `SnapshotChunk`) is served to
/// at most [`MAX_SNAPSHOT_SERVED_PEERS`] peers at once; the others get empty replies.
///
/// Slots (D181; H6 of the 2026-11-15 audit, where four cheap requests per minute held every
/// slot of every node): a slot is taken only by a reply with data ([`ServeSlots::serve`] after
/// [`ServeSlots::may_serve`]); it is kept while the peer receives chunks (`refresh`; manifest
/// requests do not keep it) at least every `idle`, and for at most `max_hold`; a key (the
/// caller's identity of the peer, e.g. its ban key) whose slot ended gets no new one for
/// `cooldown` while other peers were refused one in that time, so the slots rotate.
#[derive(Clone, Debug)]
pub struct ServeSlots<P> {
    max: usize,
    idle: Duration,
    max_hold: Duration,
    cooldown: Duration,
    slots: Vec<Slot<P>>,
    /// Keys whose slot ended, and when.
    ended: Vec<(u64, Instant)>,
    /// Last time a peer was refused a slot.
    refused_at: Option<Instant>,
}

#[derive(Clone, Debug)]
struct Slot<P> {
    peer: P,
    key: Option<u64>,
    since: Instant,
    last: Instant,
}

/// Default longest time a slot is held (D181).
pub const SNAPSHOT_SLOT_MAX_HOLD: Duration = Duration::from_secs(600);
/// Default time a key whose slot ended waits while others were refused (D181).
pub const SNAPSHOT_SLOT_COOLDOWN: Duration = Duration::from_secs(600);
/// Keys of ended slots remembered at most.
const MAX_ENDED: usize = 256;

impl<P: Copy + Eq> ServeSlots<P> {
    /// `max` slots, freed after `idle` without a refreshing request, held at most
    /// [`SNAPSHOT_SLOT_MAX_HOLD`], cooldown [`SNAPSHOT_SLOT_COOLDOWN`].
    pub fn new(max: usize, idle: Duration) -> Self {
        Self::with_limits(max, idle, SNAPSHOT_SLOT_MAX_HOLD, SNAPSHOT_SLOT_COOLDOWN)
    }

    /// `max` slots, freed after `idle` without a refreshing request or `max_hold` after they
    /// were taken; a key whose slot ended waits `cooldown` while others were refused.
    pub fn with_limits(max: usize, idle: Duration, max_hold: Duration, cooldown: Duration) -> Self {
        Self {
            max,
            idle,
            max_hold,
            cooldown,
            slots: Vec::new(),
            ended: Vec::new(),
            refused_at: None,
        }
    }

    fn expire(&mut self, now: Instant) {
        let (idle, hold) = (self.idle, self.max_hold);
        let mut gone = Vec::new();
        self.slots.retain(|s| {
            let keep = now.saturating_duration_since(s.last) < idle
                && now.saturating_duration_since(s.since) < hold;
            if !keep && let Some(k) = s.key {
                gone.push(k);
            }
            keep
        });
        for k in gone {
            self.ended_now(k, now);
        }
        let cooldown = self.cooldown;
        self.ended
            .retain(|(_, t)| now.saturating_duration_since(*t) < cooldown);
    }

    fn ended_now(&mut self, key: u64, now: Instant) {
        self.ended.retain(|(k, _)| *k != key);
        self.ended.push((key, now));
        if self.ended.len() > MAX_ENDED {
            self.ended.remove(0);
        }
    }

    /// `key` must wait: its slot ended within `cooldown` and someone was refused since.
    fn cooling(&self, key: Option<u64>, now: Instant) -> bool {
        let Some(k) = key else {
            return false;
        };
        let contended = self
            .refused_at
            .is_some_and(|t| now.saturating_duration_since(t) < self.cooldown);
        contended && self.ended.iter().any(|(e, _)| *e == k)
    }

    /// `true` if `peer` holds a slot or could take one now (nothing is taken).
    pub fn may_serve(&mut self, peer: P, key: Option<u64>, now: Instant) -> bool {
        self.expire(now);
        self.slots.iter().any(|s| s.peer == peer)
            || (self.slots.len() < self.max && !self.cooling(key, now))
    }

    /// `peer` is sent a reply with data now: it keeps its slot (its idle time restarts with
    /// `refresh`) or takes a free one. `false` (and the reply must be the empty one) if it
    /// holds none and none is free to it; that counts as a refusal.
    pub fn serve(&mut self, peer: P, key: Option<u64>, now: Instant, refresh: bool) -> bool {
        self.expire(now);
        if let Some(s) = self.slots.iter_mut().find(|s| s.peer == peer) {
            if refresh {
                s.last = now;
            }
            return true;
        }
        if self.slots.len() < self.max && !self.cooling(key, now) {
            self.slots.push(Slot {
                peer,
                key,
                since: now,
                last: now,
            });
            return true;
        }
        self.refused(now);
        false
    }

    /// A peer was refused a slot (it gets the empty reply).
    pub fn refused(&mut self, now: Instant) {
        self.refused_at = Some(now);
    }

    /// `true` if `peer` may be served now (it holds or obtains a slot); refreshes its slot.
    /// (Without a key: no cooldown.)
    pub fn try_serve(&mut self, peer: P, now: Instant) -> bool {
        self.serve(peer, None, now, true)
    }

    /// Frees the slot of `peer` (done or disconnected). A slot held at least `idle` counts as
    /// ended for its key's cooldown (a peer cannot dodge the rotation by reconnecting); a slot
    /// given back sooner does not (another peer behind the same address may sync at once).
    pub fn release(&mut self, peer: P) {
        let now = Instant::now();
        let idle = self.idle;
        let mut gone = Vec::new();
        self.slots.retain(|s| {
            let keep = s.peer != peer;
            if !keep
                && now.saturating_duration_since(s.since) >= idle
                && let Some(k) = s.key
            {
                gone.push(k);
            }
            keep
        });
        for k in gone {
            self.ended_now(k, now);
        }
    }

    /// Peers holding a slot.
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// `true` if no peer holds a slot.
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }
}
