//! `kd-storage` — persistent node storage on `redb` (docs/architecture.md).
//!
//! The store is byte-oriented: values are canonical encodings produced by `kd-core` /
//! `kd-consensus`. All writes of one block happen in one [`WriteBatch`] (one redb write
//! transaction), so a crash never leaves a half-applied block.
//!
//! # Schema version
//!
//! The database records the version of its layout ([`SCHEMA_VERSION`]) in the `meta` table.
//! [`Store::open`] upgrades an older layout in one write transaction (as monerod migrates its
//! LMDB database) and refuses a newer one with [`StoreError::NewerSchema`], so that an
//! incompatible database is never read with the wrong meaning. Version history:
//!
//! - 0: the layout before the version was recorded.
//! - 1: the `block_heights` index of stored blocks (garbage collection of blocks that are not
//!   on the main chain, [`Snapshot::stored_blocks_below`]); the unused tables `undo`,
//!   `nullifiers`, `note_roots` and `frontiers` are dropped; the `history_leaves` table of the
//!   `HISTORY` replay checkpoint.
//! - 2: independent derived `work_facts` and versioned resumable canonical coverage.
//!   Structural upgrade creates the table atomically; the node backfills bounded batches
//!   after checking genesis/Params, before serving peers. Schema readiness is not work
//!   readiness. See `docs/design/durable-work-index.md`.

// Floating point is banned from consensus code (spec 05 §5.1, GOAL §2 item 11; also
// `clippy::float_arithmetic` in the workspace lints and `kd-consensus/tests/no_float.rs`).
#![deny(
    clippy::cast_precision_loss,
    clippy::float_cmp,
    clippy::float_cmp_const,
    clippy::lossy_float_literal
)]

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

pub mod frontier;
mod inspection;
mod work;
pub use work::{WorkCursor, WorkFact, WorkIndexState, WorkPoint};

/// Errors of the storage layer.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Underlying database error.
    #[error("database: {0}")]
    Db(String),
    /// A stored value has an unexpected length or encoding.
    #[error("corrupt record in table {table}")]
    Corrupt {
        /// Table name.
        table: &'static str,
    },
    /// The database was written by a newer release with a layout this one does not know.
    #[error(
        "the database has schema version {found}, this release supports up to {supported}: \
         run a newer release, or use another data directory"
    )]
    NewerSchema {
        /// Version recorded in the database.
        found: u32,
        /// [`SCHEMA_VERSION`].
        supported: u32,
    },
    /// Local frontier coordination/readiness failure, never block or peer invalidity.
    #[error("frontier unavailable: {0}")]
    FrontierUnavailable(&'static str),
}

macro_rules! from_redb {
    ($($t:ty),*) => {$(
        impl From<$t> for StoreError {
            fn from(e: $t) -> Self { StoreError::Db(e.to_string()) }
        }
    )*};
}
from_redb!(
    redb::Error,
    redb::DatabaseError,
    redb::TransactionError,
    redb::TableError,
    redb::StorageError,
    redb::CommitError
);

/// Result alias.
pub type Result<T> = std::result::Result<T, StoreError>;

/// 48-byte chain identifier (block id, txid; SHA3-384, D340).
pub type Id = [u8; ID_BYTES];
/// Bytes of an [`Id`].
pub const ID_BYTES: usize = 48;
/// Bytes of a nullifier (a digest, 9 field elements, D337).
pub const NF_BYTES: usize = 36;
/// Bytes of an encoded nullifier-tree leaf `value ‖ next` (72 B).
pub const NF_LEAF_BYTES: usize = 2 * NF_BYTES;
/// Bytes of an encoded `σ_h` (47 field elements, 06 §6.7). Equals
/// `kd_consensus::sigma::SIGMA_BYTES`: the node stores `StateVector::encode()`, an array of
/// that length, so a mismatch does not compile.
pub const SIGMA_BYTES: usize = 188;
/// A kept own transaction: `(txid, tx, witness)` encodings ([`WriteBatch::put_own_tx`]).
pub type OwnTx = (Id, Vec<u8>, Vec<u8>);

/// Version of the database layout written by this release (see the crate documentation).
pub const SCHEMA_VERSION: u32 = 2;
/// `meta` key of the schema version (`u32` little-endian).
const META_SCHEMA: &str = "schema_version";

// Tables. Keys of byte tables are 48-byte ids; u64 keys are heights or epochs.
const HEADERS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("headers"); // block_id -> header
const BLOCK_META: TableDefinition<&[u8], &[u8]> = TableDefinition::new("block_meta"); // block_id -> meta
const BLOCK_DATA: TableDefinition<&[u8], &[u8]> = TableDefinition::new("block_data"); // block_id -> permanent data
const WITNESSES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("witnesses"); // block_id -> witnesses (prunable)
const MAIN_CHAIN: TableDefinition<u64, &[u8]> = TableDefinition::new("main_chain"); // height -> block_id
// (height, block_id) of every stored block that is not known to be on the main chain below
// the sweep point (schema 1): written with every header and for every block that leaves the
// main chain; [`Snapshot::stored_blocks_below`] / [`WriteBatch::delete_block`] collect them.
const BLOCK_HEIGHTS: TableDefinition<(u64, &[u8]), ()> = TableDefinition::new("block_heights");
// The `HISTORY` replay checkpoint's nullifier leaves (schema 1): index -> value ‖ next.
const HISTORY_LEAVES: TableDefinition<u64, &[u8]> = TableDefinition::new("history_leaves");
// Tables of schema 0 that no release used; dropped by the upgrade to schema 1.
const LEGACY_UNDO: TableDefinition<&[u8], &[u8]> = TableDefinition::new("undo");
const LEGACY_NULLIFIERS: TableDefinition<&[u8], u64> = TableDefinition::new("nullifiers");
const LEGACY_NOTE_ROOTS: TableDefinition<u64, &[u8]> = TableDefinition::new("note_roots");
const LEGACY_FRONTIERS: TableDefinition<u64, &[u8]> = TableDefinition::new("frontiers");
const TX_INDEX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("tx_index"); // txid -> block_id ‖ u32 index
const EPOCH_PROOFS: TableDefinition<u64, &[u8]> = TableDefinition::new("epoch_proofs"); // epoch -> block_id ‖ object
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta"); // name -> value
// txid -> u32le(len(tx)) ‖ tx ‖ witness of an own transaction (`send_raw_transaction`) until it
// is mined: the stem pool and the mempool live in memory only (not consensus data).
const OWN_TXS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("own_txs");
// D65 proven state of the main chain's tip (05 §5.3), mirrored from the consensus state.
const NF_LEAVES: TableDefinition<u64, &[u8]> = TableDefinition::new("nf_leaves"); // index -> value ‖ next (72 B)
const CBQ: TableDefinition<u64, &[u8]> = TableDefinition::new("cbq"); // slot -> q_j (52 B)
const SIGMAS: TableDefinition<u64, &[u8]> = TableDefinition::new("sigmas"); // height -> σ_h (SIGMA_BYTES)
// Boundary snapshots (06 §6.9): height b = last(E) -> record; and per boundary the `next` field
// of every leaf with index < nf_count(b) as it was at b, for the leaves changed since.
const BOUNDARIES: TableDefinition<u64, &[u8]> = TableDefinition::new("boundaries"); // b -> record
const NF_NEXT_LOG: TableDefinition<(u64, u64), &[u8]> = TableDefinition::new("nf_next_log"); // (b, index) -> next at b (36 B)
// Verified chunks of a snapshot being downloaded (06 §6.9, D117): (tree, index) -> chunk.
const SNAP_CHUNKS: TableDefinition<(u8, u64), &[u8]> = TableDefinition::new("snap_chunks");

/// Metadata of a known block (main chain or side branch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockMeta {
    /// Height of the block.
    pub height: u64,
    /// Legacy, non-authoritative work bytes (big-endian). Node writers historically stored
    /// zero here. Derived work lives in the independently versioned [`WorkFact`] table.
    pub cumulative_work: [u8; 32],
    /// Validation status (0 = header only, 1 = body stored, 2 = fully validated, 3 = invalid,
    /// 5 = below the snapshot base, whose body may be absent).
    pub status: u8,
}

impl BlockMeta {
    fn encode(&self) -> [u8; 41] {
        let mut out = [0u8; 41];
        out[..8].copy_from_slice(&self.height.to_le_bytes());
        out[8..40].copy_from_slice(&self.cumulative_work);
        out[40] = self.status;
        out
    }

    fn decode(b: &[u8]) -> Result<Self> {
        if b.len() != 41 {
            return Err(StoreError::Corrupt {
                table: "block_meta",
            });
        }
        let mut h = [0u8; 8];
        h.copy_from_slice(&b[..8]);
        let mut w = [0u8; 32];
        w.copy_from_slice(&b[8..40]);
        Ok(Self {
            height: u64::from_le_bytes(h),
            cumulative_work: w,
            status: b[40],
        })
    }
}

/// The node database.
#[derive(Debug)]
pub struct Store {
    db: Database,
    coordination: Arc<frontier::Coordination>,
    /// The schema version the database had before [`Store::open`] upgraded it.
    upgraded_from: Option<u32>,
}

impl Store {
    /// Open or create a database file. A new file is created readable by its owner only
    /// (`0600` on Unix): it holds the node's own transactions. Another process holding the
    /// file fails with a database error (redb locks it exclusively). An older layout is
    /// upgraded ([`Store::upgraded_from`]); a newer one is refused
    /// ([`StoreError::NewerSchema`]).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            // Create the file with owner-only permissions before redb opens it (redb would
            // create it with the process umask). An existing file is left as it is.
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
            {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(StoreError::Db(format!("{}: {e}", path.display()))),
            }
        }
        Self::from_database(Database::create(path)?)
    }

    fn from_database(db: Database) -> Result<Self> {
        let mut store = Self {
            db,
            coordination: frontier::Coordination::new(),
            upgraded_from: None,
        };
        store.init_tables()?;
        Ok(store)
    }

    /// In-memory database (tests, devnet).
    pub fn in_memory() -> Result<Self> {
        Self::from_database(
            Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?,
        )
    }

    /// The schema version the database had if [`Store::open`] upgraded it to
    /// [`SCHEMA_VERSION`] (`Some(0)`: written before the version was recorded).
    pub fn upgraded_from(&self) -> Option<u32> {
        self.upgraded_from
    }

    /// Creates the tables, checks the schema version and upgrades an older layout, all in one
    /// write transaction.
    fn init_tables(&mut self) -> Result<()> {
        let w = self.db.begin_write()?;
        let found = {
            let meta = w.open_table(META)?;
            let v = meta.get(META_SCHEMA)?.map(|v| v.value().to_vec());
            match v {
                Some(b) => Some(u32::from_le_bytes(
                    <[u8; 4]>::try_from(b.as_slice())
                        .map_err(|_| StoreError::Corrupt { table: "meta" })?,
                )),
                None => None,
            }
        };
        // A database without a version is new (no main chain) or of schema 0.
        let found = match found {
            Some(v) => v,
            None if w.open_table(MAIN_CHAIN)?.is_empty()? => SCHEMA_VERSION,
            None => 0,
        };
        if found > SCHEMA_VERSION {
            return Err(StoreError::NewerSchema {
                found,
                supported: SCHEMA_VERSION,
            });
        }
        w.open_table(HEADERS)?;
        w.open_table(BLOCK_META)?;
        w.open_table(BLOCK_DATA)?;
        w.open_table(WITNESSES)?;
        w.open_table(MAIN_CHAIN)?;
        w.open_table(BLOCK_HEIGHTS)?;
        w.open_table(HISTORY_LEAVES)?;
        w.open_table(TX_INDEX)?;
        w.open_table(EPOCH_PROOFS)?;
        w.open_table(META)?;
        w.open_table(NF_LEAVES)?;
        w.open_table(CBQ)?;
        w.open_table(SIGMAS)?;
        w.open_table(BOUNDARIES)?;
        w.open_table(NF_NEXT_LOG)?;
        w.open_table(SNAP_CHUNKS)?;
        w.open_table(OWN_TXS)?;
        work::init(&w)?;
        if found < 1 {
            upgrade_0_to_1(&w)?;
        }
        if found < SCHEMA_VERSION {
            self.upgraded_from = Some(found);
        }
        w.open_table(META)?
            .insert(META_SCHEMA, SCHEMA_VERSION.to_le_bytes().as_slice())?;
        w.commit()?;
        Ok(())
    }

    /// Start an atomic batch of writes.
    pub fn batch(&self) -> Result<WriteBatch> {
        // redb's OWNED transaction acquires writer ownership before visibility
        // registration. Never invalidate a predecessor while waiting for its writer.
        let transaction = match self.db.begin_write() {
            Ok(transaction) => transaction,
            Err(error) => {
                self.coordination.writer_failed();
                return Err(error.into());
            }
        };
        let permit = match self.coordination.register_untracked() {
            Ok(permit) => permit,
            Err(error) => {
                // A foreign protected builder is rejected, not waited on while this
                // transaction holds the writer it would need. Drop is not an ACK.
                if let Err(abort_error) = transaction.abort() {
                    self.coordination.writer_failed();
                    return Err(abort_error.into());
                }
                return Err(error);
            }
        };
        Ok(WriteBatch {
            tx: Some(transaction),
            permit,
        })
    }

    /// Consistent read snapshot.
    pub fn read(&self) -> Result<Snapshot> {
        let (tx, frontier) = self.coordination.read(|| Ok(self.db.begin_read()?))?;
        Ok(Snapshot {
            tx,
            coordination: Arc::clone(&self.coordination),
            frontier,
        })
    }

    /// Claim a unique opaque frontier owner. This does not activate a graph or issue
    /// coverage; the complete persistent verifier/native bridge is not enabled yet.
    pub fn claim_frontier_owner(&mut self) -> Result<frontier::FrontierOwner> {
        self.coordination.claim()
    }

    /// Restricted payload writer: no headers, main/work/Params/session or arbitrary
    /// metadata keys. Foundation writes remain conservatively untracked; this does
    /// not preserve/issue coverage until the complete bridge is reviewed.
    pub fn data_batch(&self) -> Result<DataBatch> {
        Ok(DataBatch {
            inner: self.batch()?,
        })
    }
}

/// Schema 0 → 1: index every stored block by height (from its metadata), so that the blocks
/// that are not on the main chain can be collected; drop the tables no release used.
fn upgrade_0_to_1(w: &redb::WriteTransaction) -> Result<()> {
    let meta = w.open_table(BLOCK_META)?;
    let mut idx = w.open_table(BLOCK_HEIGHTS)?;
    for item in meta.iter()? {
        let (k, v) = item?;
        let m = BlockMeta::decode(v.value())?;
        idx.insert((m.height, k.value()), ())?;
    }
    drop((meta, idx));
    w.delete_table(LEGACY_UNDO)?;
    w.delete_table(LEGACY_NULLIFIERS)?;
    w.delete_table(LEGACY_NOTE_ROOTS)?;
    w.delete_table(LEGACY_FRONTIERS)?;
    Ok(())
}

/// An atomic set of writes; nothing is visible until [`WriteBatch::commit`].
pub struct WriteBatch {
    tx: Option<redb::WriteTransaction>,
    permit: frontier::WritePermit,
}

impl std::fmt::Debug for WriteBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WriteBatch")
    }
}

impl WriteBatch {
    fn transaction(&self) -> Result<&redb::WriteTransaction> {
        self.tx
            .as_ref()
            .ok_or(StoreError::FrontierUnavailable("writer already consumed"))
    }
    fn put(&self, def: TableDefinition<&[u8], &[u8]>, k: &[u8], v: &[u8]) -> Result<()> {
        self.transaction()?.open_table(def)?.insert(k, v)?;
        Ok(())
    }

    fn del(&self, def: TableDefinition<&[u8], &[u8]>, k: &[u8]) -> Result<()> {
        self.transaction()?.open_table(def)?.remove(k)?;
        Ok(())
    }

    /// Store a header and its metadata; the block is indexed by height until a sweep finds
    /// it on the main chain ([`Snapshot::stored_blocks_below`]).
    pub fn put_header(&self, id: &Id, header: &[u8], meta: &BlockMeta) -> Result<()> {
        self.put(HEADERS, id, header)?;
        self.put(BLOCK_META, id, &meta.encode())?;
        self.index_height(meta.height, id)
    }

    fn index_height(&self, height: u64, id: &Id) -> Result<()> {
        self.transaction()?
            .open_table(BLOCK_HEIGHTS)?
            .insert((height, id.as_slice()), ())?;
        Ok(())
    }

    /// Delete everything stored for block `id` at `height` (header, metadata, body,
    /// witnesses, its height index entry): a block that is not on the main chain, deeper than
    /// any reorganisation reaches.
    pub fn delete_block(&self, height: u64, id: &Id) -> Result<()> {
        self.del(HEADERS, id)?;
        self.del(BLOCK_META, id)?;
        self.delete_work_fact(id)?;
        self.del(BLOCK_DATA, id)?;
        self.del(WITNESSES, id)?;
        self.forget_height(height, id)
    }

    /// Remove the height index entry of a block (it is on the main chain below the sweep
    /// point; its data stays).
    pub fn forget_height(&self, height: u64, id: &Id) -> Result<()> {
        self.transaction()?
            .open_table(BLOCK_HEIGHTS)?
            .remove((height, id.as_slice()))?;
        Ok(())
    }

    /// Update block metadata (e.g. status).
    pub fn put_meta(&self, id: &Id, meta: &BlockMeta) -> Result<()> {
        self.put(BLOCK_META, id, &meta.encode())
    }

    /// Store permanent block data.
    pub fn put_block_data(&self, id: &Id, data: &[u8]) -> Result<()> {
        self.put(BLOCK_DATA, id, data)
    }

    /// Store the witnesses of a block.
    pub fn put_witnesses(&self, id: &Id, data: &[u8]) -> Result<()> {
        self.put(WITNESSES, id, data)
    }

    /// Delete the witnesses of a block (pruning).
    pub fn prune_witnesses(&self, id: &Id) -> Result<()> {
        self.del(WITNESSES, id)
    }

    /// Set the main-chain block at a height. A different block that was there leaves the main
    /// chain: it is indexed by height again, for the sweep.
    pub fn set_main(&self, height: u64, id: &Id) -> Result<()> {
        let old = self
            .transaction()?
            .open_table(MAIN_CHAIN)?
            .insert(height, id.as_slice())?
            .map(|v| v.value().to_vec());
        if let Some(old) = old
            && old != id.as_slice()
        {
            let old = Id::try_from(old.as_slice()).map_err(|_| StoreError::Corrupt {
                table: "main_chain",
            })?;
            self.index_height(height, &old)?;
        }
        Ok(())
    }

    /// Remove the main-chain entry at a height (reorg). The block is indexed by height again,
    /// for the sweep.
    pub fn unset_main(&self, height: u64) -> Result<()> {
        let old = self
            .transaction()?
            .open_table(MAIN_CHAIN)?
            .remove(height)?
            .map(|v| v.value().to_vec());
        if let Some(old) = old {
            let old = Id::try_from(old.as_slice()).map_err(|_| StoreError::Corrupt {
                table: "main_chain",
            })?;
            self.index_height(height, &old)?;
        }
        Ok(())
    }

    /// Index a transaction location. A kept own transaction ([`WriteBatch::put_own_tx`]) stays
    /// kept: a reorganisation can return it to the mempool; the node forgets it once its block
    /// is deeper than a reorganisation can reach.
    pub fn index_tx(&self, txid: &Id, block: &Id, index: u32) -> Result<()> {
        let mut v = [0u8; ID_BYTES + 4];
        v[..ID_BYTES].copy_from_slice(block);
        v[ID_BYTES..].copy_from_slice(&index.to_le_bytes());
        self.put(TX_INDEX, txid, &v)
    }

    /// Keep an own transaction (`send_raw_transaction`) until it is mined deep enough, so that
    /// a restart, which empties the in-memory pools, does not lose it.
    pub fn put_own_tx(&self, txid: &Id, tx: &[u8], witness: &[u8]) -> Result<()> {
        let len = u32::try_from(tx.len()).map_err(|_| StoreError::Corrupt { table: "own_txs" })?;
        let mut v = Vec::with_capacity(4 + tx.len() + witness.len());
        v.extend_from_slice(&len.to_le_bytes());
        v.extend_from_slice(tx);
        v.extend_from_slice(witness);
        self.put(OWN_TXS, txid, &v)
    }

    /// Forget an own transaction (rejected after a restart).
    pub fn remove_own_tx(&self, txid: &Id) -> Result<()> {
        self.del(OWN_TXS, txid)
    }

    /// Remove a transaction location (undo).
    pub fn unindex_tx(&self, txid: &Id) -> Result<()> {
        self.del(TX_INDEX, txid)
    }

    /// Reconcile both canonical indexes after a bulk change, using their recorded block
    /// owners even when a removed body is unavailable. This scans the indexes once per bulk
    /// correction, not per block or per normal disconnect. A caller must abort on error.
    pub fn remove_canonical_indexes_owned_by(&self, removed: &BTreeSet<Id>) -> Result<()> {
        if removed.is_empty() {
            return Ok(());
        }
        let mut malformed = false;
        let tx = self.transaction()?;
        tx.open_table(TX_INDEX)?.retain(|_, value| {
            if value.len() != ID_BYTES + 4 {
                malformed = true;
                return true;
            }
            let Ok(owner) = Id::try_from(&value[..ID_BYTES]) else {
                malformed = true;
                return true;
            };
            !removed.contains(&owner)
        })?;
        if malformed {
            return Err(StoreError::Corrupt { table: "tx_index" });
        }
        tx.open_table(EPOCH_PROOFS)?.retain(|_, value| {
            let Some(owner) = value
                .get(..ID_BYTES)
                .and_then(|bytes| Id::try_from(bytes).ok())
            else {
                malformed = true;
                return true;
            };
            !removed.contains(&owner)
        })?;
        if malformed {
            return Err(StoreError::Corrupt {
                table: "epoch_proofs",
            });
        }
        Ok(())
    }

    /// Store an included epoch proof object.
    pub fn put_epoch_proof(&self, epoch: u64, block: &Id, object: &[u8]) -> Result<()> {
        let mut v = Vec::with_capacity(ID_BYTES + object.len());
        v.extend_from_slice(block);
        v.extend_from_slice(object);
        self.transaction()?
            .open_table(EPOCH_PROOFS)?
            .insert(epoch, v.as_slice())?;
        Ok(())
    }

    /// Remove an epoch proof (undo).
    pub fn remove_epoch_proof(&self, epoch: u64) -> Result<()> {
        self.transaction()?
            .open_table(EPOCH_PROOFS)?
            .remove(epoch)?;
        Ok(())
    }

    /// Store nullifier-tree leaf `index` (`value ‖ next`, [`NF_LEAF_BYTES`]; 05 §5.3).
    pub fn put_nf_leaf(&self, index: u64, leaf: &[u8; NF_LEAF_BYTES]) -> Result<()> {
        self.transaction()?
            .open_table(NF_LEAVES)?
            .insert(index, leaf.as_slice())?;
        Ok(())
    }

    /// Delete nullifier-tree leaf `index` (undo of its append).
    pub fn delete_nf_leaf(&self, index: u64) -> Result<()> {
        self.transaction()?.open_table(NF_LEAVES)?.remove(index)?;
        Ok(())
    }

    /// Store coinbase-queue slot `slot` (`q_j`, 52 bytes).
    pub fn put_cbq_slot(&self, slot: u64, q: &[u8; 52]) -> Result<()> {
        self.transaction()?
            .open_table(CBQ)?
            .insert(slot, q.as_slice())?;
        Ok(())
    }

    /// Store `σ_h` ([`SIGMA_BYTES`], 06 §6.7) of the main-chain block at `height`.
    pub fn put_sigma(&self, height: u64, sigma: &[u8; SIGMA_BYTES]) -> Result<()> {
        self.transaction()?
            .open_table(SIGMAS)?
            .insert(height, sigma.as_slice())?;
        Ok(())
    }

    /// Delete `σ_h` (the block left the main chain).
    pub fn delete_sigma(&self, height: u64) -> Result<()> {
        self.transaction()?.open_table(SIGMAS)?.remove(height)?;
        Ok(())
    }

    /// Delete the permanent data of a block (`--state-only` below its base, 05 §5.10).
    pub fn delete_block_data(&self, id: &Id) -> Result<()> {
        self.del(BLOCK_DATA, id)
    }

    /// Store the boundary record of height `b` (06 §6.9; encoded by the node).
    pub fn put_boundary(&self, b: u64, record: &[u8]) -> Result<()> {
        self.transaction()?
            .open_table(BOUNDARIES)?
            .insert(b, record)?;
        Ok(())
    }

    /// Delete the boundary record of `b` and its log of `next` fields.
    pub fn delete_boundary(&self, b: u64) -> Result<()> {
        self.transaction()?.open_table(BOUNDARIES)?.remove(b)?;
        let mut t = self.transaction()?.open_table(NF_NEXT_LOG)?;
        t.retain_in((b, 0)..=(b, u64::MAX), |_, _| false)?;
        Ok(())
    }

    /// Record the `next` field that leaf `index` had at boundary `b`, unless one is already
    /// recorded (the first change after `b` is the one that counts).
    pub fn log_next(&self, b: u64, index: u64, next: &[u8; NF_BYTES]) -> Result<()> {
        let mut t = self.transaction()?.open_table(NF_NEXT_LOG)?;
        if t.get((b, index))?.is_none() {
            t.insert((b, index), next.as_slice())?;
        }
        Ok(())
    }

    /// Keep a verified chunk of a snapshot being downloaded (06 §6.9, D117); `tree` names the
    /// tree (the node's numbering), `data` is encoded by the node.
    pub fn put_snap_chunk(&self, tree: u8, index: u64, data: &[u8]) -> Result<()> {
        self.transaction()?
            .open_table(SNAP_CHUNKS)?
            .insert((tree, index), data)?;
        Ok(())
    }

    /// Delete every kept snapshot chunk.
    pub fn clear_snap_chunks(&self) -> Result<()> {
        self.transaction()?
            .open_table(SNAP_CHUNKS)?
            .retain(|_, _| false)?;
        Ok(())
    }

    /// Set a named metadata value (chain tip, supply counters, ...).
    pub fn put_meta_value(&self, name: &str, value: &[u8]) -> Result<()> {
        self.transaction()?.open_table(META)?.insert(name, value)?;
        Ok(())
    }

    /// Delete a named metadata value.
    pub fn delete_meta_value(&self, name: &str) -> Result<()> {
        self.transaction()?.open_table(META)?.remove(name)?;
        Ok(())
    }

    /// Store nullifier leaf `index` of the `HISTORY` replay checkpoint.
    pub fn put_history_leaf(&self, index: u64, leaf: &[u8; NF_LEAF_BYTES]) -> Result<()> {
        self.transaction()?
            .open_table(HISTORY_LEAVES)?
            .insert(index, leaf.as_slice())?;
        Ok(())
    }

    /// Delete the leaves of the `HISTORY` replay checkpoint with index `from` and above
    /// (every leaf with `from = 0`).
    pub fn clear_history_leaves(&self, from: u64) -> Result<()> {
        self.transaction()?
            .open_table(HISTORY_LEAVES)?
            .retain_in(from.., |_, _| false)?;
        Ok(())
    }

    /// Atomically commit all writes.
    pub fn commit(mut self) -> Result<()> {
        let transaction = self
            .tx
            .take()
            .ok_or(StoreError::FrontierUnavailable("writer already consumed"))?;
        self.permit.commit(transaction)
    }

    /// Explicit abort acknowledgement. It grants no coverage restoration and never
    /// rolls back RAM marks or pending GC; an ordinary destructor is not this receipt.
    pub fn abort(mut self) -> Result<frontier::AbortReceipt> {
        let transaction = self
            .tx
            .take()
            .ok_or(StoreError::FrontierUnavailable("writer already consumed"))?;
        self.permit.abort(transaction)
    }
}

impl Drop for WriteBatch {
    fn drop(&mut self) {
        // Revoke before redb's destructor attempts its unacknowledged abort.
        self.permit.abandon();
    }
}

/// Restricted body/witness/own-transaction writes, with no graph-key escape hatch.
#[derive(Debug)]
pub struct DataBatch {
    inner: WriteBatch,
}
impl DataBatch {
    /// Store permanent body bytes; caller's existing validation rules still apply.
    pub fn put_block_data(&self, id: &Id, bytes: &[u8]) -> Result<()> {
        self.inner.put_block_data(id, bytes)
    }
    /// Store committed witness bytes.
    pub fn put_witnesses(&self, id: &Id, bytes: &[u8]) -> Result<()> {
        self.inner.put_witnesses(id, bytes)
    }
    /// Delete prunable witness bytes.
    pub fn prune_witnesses(&self, id: &Id) -> Result<()> {
        self.inner.prune_witnesses(id)
    }
    /// Keep an own transaction for the existing restart mechanism.
    pub fn put_own_tx(&self, id: &Id, tx: &[u8], witness: &[u8]) -> Result<()> {
        self.inner.put_own_tx(id, tx, witness)
    }
    /// Remove an own transaction; does not alter graph membership.
    pub fn remove_own_tx(&self, id: &Id) -> Result<()> {
        self.inner.remove_own_tx(id)
    }
    /// Commit without minting a coverage or checked-handoff token.
    pub fn commit(self) -> Result<()> {
        self.inner.commit()
    }
    /// Explicit noncommit acknowledgement, not a destructor success claim.
    pub fn abort(self) -> Result<frontier::AbortReceipt> {
        self.inner.abort()
    }
}

/// A consistent read-only view.
pub struct Snapshot {
    tx: redb::ReadTransaction,
    coordination: Arc<frontier::Coordination>,
    frontier: frontier::ReadStamp,
}

impl std::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Snapshot")
    }
}

impl Snapshot {
    fn get(&self, def: TableDefinition<&[u8], &[u8]>, k: &[u8]) -> Result<Option<Vec<u8>>> {
        let t = self.tx.open_table(def)?;
        Ok(t.get(k)?.map(|v| v.value().to_vec()))
    }

    /// Header bytes by block id.
    pub fn header(&self, id: &Id) -> Result<Option<Vec<u8>>> {
        self.get(HEADERS, id)
    }

    /// Block metadata.
    pub fn meta(&self, id: &Id) -> Result<Option<BlockMeta>> {
        self.get(BLOCK_META, id)?
            .map(|b| BlockMeta::decode(&b))
            .transpose()
    }

    /// Permanent block data.
    pub fn block_data(&self, id: &Id) -> Result<Option<Vec<u8>>> {
        self.get(BLOCK_DATA, id)
    }

    /// Whether the permanent data of a block is stored (without reading it).
    pub fn has_block_data(&self, id: &Id) -> Result<bool> {
        let t = self.tx.open_table(BLOCK_DATA)?;
        Ok(t.get(id.as_slice())?.is_some())
    }

    /// Witnesses of a block, if not pruned.
    pub fn witnesses(&self, id: &Id) -> Result<Option<Vec<u8>>> {
        self.get(WITNESSES, id)
    }

    /// Run `f` on the stored witness body of a block in place, without copying it (`None` if
    /// unknown or pruned).
    pub fn with_witnesses<R>(&self, id: &Id, f: impl FnOnce(&[u8]) -> R) -> Result<Option<R>> {
        let t = self.tx.open_table(WITNESSES)?;
        Ok(t.get(id.as_slice())?.map(|v| f(v.value())))
    }

    /// Main-chain block id at a height.
    pub fn main_at(&self, height: u64) -> Result<Option<Id>> {
        let t = self.tx.open_table(MAIN_CHAIN)?;
        match t.get(height)? {
            None => Ok(None),
            Some(v) => {
                let b = v.value();
                Id::try_from(b).map(Some).map_err(|_| StoreError::Corrupt {
                    table: "main_chain",
                })
            }
        }
    }

    /// Highest main-chain height, if any block is stored.
    pub fn main_tip_height(&self) -> Result<Option<u64>> {
        let t = self.tx.open_table(MAIN_CHAIN)?;
        Ok(t.last()?.map(|(k, _)| k.value()))
    }

    /// The kept own transactions: `(txid, tx, witness)` (encodings as given to
    /// [`WriteBatch::put_own_tx`]). A record that does not parse comes back with empty
    /// encodings (which no transaction has), so that the caller can drop it instead of every
    /// record being unreadable; records with a malformed key are skipped.
    pub fn own_txs(&self) -> Result<Vec<OwnTx>> {
        let t = self.tx.open_table(OWN_TXS)?;
        let mut out = Vec::new();
        for item in t.iter()? {
            let (k, v) = item?;
            let Ok(txid) = Id::try_from(k.value()) else {
                continue;
            };
            let v = v.value();
            let parsed = (|| {
                let len = v.get(..4)?;
                let len =
                    usize::try_from(u32::from_le_bytes([len[0], len[1], len[2], len[3]])).ok()?;
                let tx = v.get(4..4usize.checked_add(len)?)?;
                let witness = v.get(4 + len..)?;
                Some((tx.to_vec(), witness.to_vec()))
            })();
            let (tx, witness) = parsed.unwrap_or_default();
            out.push((txid, tx, witness));
        }
        Ok(out)
    }

    /// The txids of the kept own transactions ([`Snapshot::own_txs`] without the encodings).
    pub fn own_txids(&self) -> Result<Vec<Id>> {
        let t = self.tx.open_table(OWN_TXS)?;
        let mut out = Vec::new();
        for item in t.iter()? {
            let (k, _) = item?;
            if let Ok(txid) = Id::try_from(k.value()) {
                out.push(txid);
            }
        }
        Ok(out)
    }

    /// Location of a transaction.
    pub fn tx_location(&self, txid: &Id) -> Result<Option<(Id, u32)>> {
        match self.get(TX_INDEX, txid)? {
            None => Ok(None),
            Some(v) if v.len() == ID_BYTES + 4 => {
                let mut b = [0u8; ID_BYTES];
                b.copy_from_slice(&v[..ID_BYTES]);
                let mut i = [0u8; 4];
                i.copy_from_slice(&v[ID_BYTES..]);
                Ok(Some((b, u32::from_le_bytes(i))))
            }
            Some(_) => Err(StoreError::Corrupt { table: "tx_index" }),
        }
    }

    /// Included epoch proof: (block id, object bytes).
    pub fn epoch_proof(&self, epoch: u64) -> Result<Option<(Id, Vec<u8>)>> {
        let t = self.tx.open_table(EPOCH_PROOFS)?;
        match t.get(epoch)? {
            None => Ok(None),
            Some(v) => {
                let v = v.value();
                if v.len() < ID_BYTES {
                    return Err(StoreError::Corrupt {
                        table: "epoch_proofs",
                    });
                }
                let mut b = [0u8; ID_BYTES];
                b.copy_from_slice(&v[..ID_BYTES]);
                Ok(Some((b, v[ID_BYTES..].to_vec())))
            }
        }
    }

    /// Nullifier-tree leaf `index` (`value ‖ next`).
    pub fn nf_leaf(&self, index: u64) -> Result<Option<[u8; NF_LEAF_BYTES]>> {
        let t = self.tx.open_table(NF_LEAVES)?;
        match t.get(index)? {
            None => Ok(None),
            Some(v) => <[u8; NF_LEAF_BYTES]>::try_from(v.value())
                .map(Some)
                .map_err(|_| StoreError::Corrupt { table: "nf_leaves" }),
        }
    }

    /// Number of stored nullifier-tree leaves (`nf_count` of the stored tip).
    pub fn nf_leaf_count(&self) -> Result<u64> {
        Ok(self.tx.open_table(NF_LEAVES)?.len()?)
    }

    /// Nullifier-tree leaves `start .. start + n` in index order (stops at the first gap).
    pub fn nf_leaves(&self, start: u64, n: u64) -> Result<Vec<[u8; NF_LEAF_BYTES]>> {
        let t = self.tx.open_table(NF_LEAVES)?;
        let mut out = Vec::new();
        for item in t.range(start..start.saturating_add(n))? {
            let (_, v) = item?;
            out.push(
                <[u8; NF_LEAF_BYTES]>::try_from(v.value())
                    .map_err(|_| StoreError::Corrupt { table: "nf_leaves" })?,
            );
        }
        Ok(out)
    }

    /// Coinbase-queue slot `slot`.
    pub fn cbq_slot(&self, slot: u64) -> Result<Option<[u8; 52]>> {
        let t = self.tx.open_table(CBQ)?;
        match t.get(slot)? {
            None => Ok(None),
            Some(v) => <[u8; 52]>::try_from(v.value())
                .map(Some)
                .map_err(|_| StoreError::Corrupt { table: "cbq" }),
        }
    }

    /// `σ_h` of the main-chain block at `height` ([`SIGMA_BYTES`]); a stored row of another
    /// length is [`StoreError::Corrupt`].
    pub fn sigma(&self, height: u64) -> Result<Option<[u8; SIGMA_BYTES]>> {
        let t = self.tx.open_table(SIGMAS)?;
        match t.get(height)? {
            None => Ok(None),
            Some(v) => <[u8; SIGMA_BYTES]>::try_from(v.value())
                .map(Some)
                .map_err(|_| StoreError::Corrupt { table: "sigmas" }),
        }
    }

    /// A boundary record (06 §6.9).
    pub fn boundary(&self, b: u64) -> Result<Option<Vec<u8>>> {
        let t = self.tx.open_table(BOUNDARIES)?;
        Ok(t.get(b)?.map(|v| v.value().to_vec()))
    }

    /// Heights of the stored boundary records, ascending.
    pub fn boundary_heights(&self) -> Result<Vec<u64>> {
        let t = self.tx.open_table(BOUNDARIES)?;
        let mut out = Vec::new();
        for item in t.iter()? {
            out.push(item?.0.value());
        }
        Ok(out)
    }

    /// The logged `next` fields of boundary `b` for leaf indices `lo .. hi`, ascending.
    pub fn logged_next(&self, b: u64, lo: u64, hi: u64) -> Result<Vec<(u64, [u8; NF_BYTES])>> {
        let t = self.tx.open_table(NF_NEXT_LOG)?;
        let mut out = Vec::new();
        if lo >= hi {
            return Ok(out);
        }
        for item in t.range((b, lo)..(b, hi))? {
            let (k, v) = item?;
            let next = <[u8; NF_BYTES]>::try_from(v.value()).map_err(|_| StoreError::Corrupt {
                table: "nf_next_log",
            })?;
            out.push((k.value().1, next));
        }
        Ok(out)
    }

    /// The kept snapshot chunks of `tree` ([`WriteBatch::put_snap_chunk`]), by index.
    pub fn snap_chunks(&self, tree: u8) -> Result<Vec<(u64, Vec<u8>)>> {
        let t = self.tx.open_table(SNAP_CHUNKS)?;
        let mut out = Vec::new();
        for item in t.range((tree, 0)..=(tree, u64::MAX))? {
            let (k, v) = item?;
            out.push((k.value().1, v.value().to_vec()));
        }
        Ok(out)
    }

    /// Named metadata value.
    pub fn meta_value(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let t = self.tx.open_table(META)?;
        Ok(t.get(name)?.map(|v| v.value().to_vec()))
    }

    /// Up to `max` height index entries `(height, block id)` with a height below `height`,
    /// lowest first: the stored blocks a sweep has not yet found on the main chain.
    pub fn stored_blocks_below(&self, height: u64, max: usize) -> Result<Vec<(u64, Id)>> {
        let t = self.tx.open_table(BLOCK_HEIGHTS)?;
        let mut out = Vec::new();
        for item in t.iter()? {
            let (k, _) = item?;
            let (h, id) = k.value();
            if h >= height || out.len() >= max {
                break;
            }
            let id = Id::try_from(id).map_err(|_| StoreError::Corrupt {
                table: "block_heights",
            })?;
            out.push((h, id));
        }
        Ok(out)
    }

    /// The nullifier leaves `0 .. n` of the `HISTORY` replay checkpoint (fewer if missing).
    pub fn history_leaves(&self, n: u64) -> Result<Vec<[u8; NF_LEAF_BYTES]>> {
        let t = self.tx.open_table(HISTORY_LEAVES)?;
        let mut out = Vec::new();
        for item in t.range(0..n)? {
            let (k, v) = item?;
            if k.value() != out.len() as u64 {
                break;
            }
            out.push(<[u8; NF_LEAF_BYTES]>::try_from(v.value()).map_err(|_| {
                StoreError::Corrupt {
                    table: "history_leaves",
                }
            })?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(b: u8) -> Id {
        [b; 48]
    }

    #[test]
    fn own_txs_are_kept_until_mined() -> Result<()> {
        let path = std::env::temp_dir().join(format!("kd-storage-own-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let s = Store::open(&path)?;
            let b = s.batch()?;
            b.put_own_tx(&id(1), b"tx one", b"w1")?;
            b.put_own_tx(&id(2), b"tx two", b"")?;
            b.put_own_tx(&id(3), b"", b"w3")?;
            b.commit()?;
        }
        let s = Store::open(&path)?;
        assert_eq!(
            s.read()?.own_txs()?,
            vec![
                (id(1), b"tx one".to_vec(), b"w1".to_vec()),
                (id(2), b"tx two".to_vec(), Vec::new()),
                (id(3), Vec::new(), b"w3".to_vec()),
            ]
        );
        let b = s.batch()?;
        b.index_tx(&id(1), &id(9), 0)?; // mined: kept until deep (a reorg may return it)
        b.remove_own_tx(&id(3))?; // rejected
        b.commit()?;
        assert_eq!(
            s.read()?.own_txs()?,
            vec![
                (id(1), b"tx one".to_vec(), b"w1".to_vec()),
                (id(2), b"tx two".to_vec(), Vec::new())
            ]
        );
        assert_eq!(s.read()?.own_txids()?, vec![id(1), id(2)]);
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    /// One record that does not parse must not make every kept own transaction unreadable.
    #[test]
    fn a_malformed_own_tx_record_does_not_hide_the_others() -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("kd-storage-own-bad-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let s = Store::open(&path)?;
        let b = s.batch()?;
        b.put_own_tx(&id(1), b"tx one", b"w1")?;
        b.put(OWN_TXS, &id(2), &[7, 0])?; // shorter than its length prefix
        b.put(OWN_TXS, &id(3), &[9, 0, 0, 0, 1])?; // length past the end
        b.commit()?;
        assert_eq!(
            s.read()?.own_txs()?,
            vec![
                (id(1), b"tx one".to_vec(), b"w1".to_vec()),
                (id(2), Vec::new(), Vec::new()),
                (id(3), Vec::new(), Vec::new()),
            ]
        );
        drop(s);
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    #[test]
    fn snapshot_chunks_are_kept_until_cleared() -> Result<()> {
        let path = std::env::temp_dir().join(format!("kd-storage-snap-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let s = Store::open(&path)?;
            let b = s.batch()?;
            b.put_snap_chunk(0, 2, b"two")?;
            b.put_snap_chunk(0, 0, b"zero")?;
            b.put_snap_chunk(1, 0, b"other tree")?;
            b.commit()?;
        }
        let s = Store::open(&path)?;
        assert_eq!(
            s.read()?.snap_chunks(0)?,
            vec![(0, b"zero".to_vec()), (2, b"two".to_vec())]
        );
        assert_eq!(s.read()?.snap_chunks(1)?, vec![(0, b"other tree".to_vec())]);
        let b = s.batch()?;
        b.clear_snap_chunks()?;
        b.commit()?;
        assert!(s.read()?.snap_chunks(0)?.is_empty());
        assert!(s.read()?.snap_chunks(1)?.is_empty());
        drop(s);
        let _ = std::fs::remove_file(&path);
        Ok(())
    }

    #[test]
    fn batch_is_atomic() -> Result<()> {
        let s = Store::in_memory()?;
        {
            let b = s.batch()?;
            b.put_block_data(&id(1), b"data")?;
            // dropped without commit
        }
        assert_eq!(s.read()?.block_data(&id(1))?, None);
        let b = s.batch()?;
        b.put_block_data(&id(1), b"data")?;
        b.commit()?;
        assert_eq!(s.read()?.block_data(&id(1))?, Some(b"data".to_vec()));
        Ok(())
    }

    #[test]
    fn main_chain_and_meta() -> Result<()> {
        let s = Store::in_memory()?;
        let b = s.batch()?;
        let m = BlockMeta {
            height: 7,
            cumulative_work: [9; 32],
            status: 2,
        };
        b.put_header(&id(3), b"hdr", &m)?;
        b.set_main(0, &id(1))?;
        b.set_main(7, &id(3))?;
        b.commit()?;
        let r = s.read()?;
        assert_eq!(r.meta(&id(3))?, Some(m));
        assert_eq!(r.main_at(7)?, Some(id(3)));
        assert_eq!(r.main_tip_height()?, Some(7));
        assert_eq!(r.header(&id(3))?, Some(b"hdr".to_vec()));
        Ok(())
    }

    /// Schema 0 (no version recorded) is upgraded in place: every stored block is indexed by
    /// height and the unused tables are dropped; the data stays.
    #[test]
    fn schema_0_is_upgraded() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|e| StoreError::Db(e.to_string()))?;
        let path = dir.path().join("node.db");
        {
            let db = Database::create(&path)?;
            let w = db.begin_write()?;
            let m = |h| BlockMeta {
                height: h,
                cumulative_work: [0; 32],
                status: 2,
            };
            w.open_table(HEADERS)?
                .insert(id(1).as_slice(), b"h1".as_slice())?;
            w.open_table(BLOCK_META)?
                .insert(id(1).as_slice(), m(0).encode().as_slice())?;
            w.open_table(BLOCK_META)?
                .insert(id(2).as_slice(), m(5).encode().as_slice())?;
            w.open_table(MAIN_CHAIN)?.insert(0, id(1).as_slice())?;
            w.open_table(LEGACY_UNDO)?
                .insert(id(1).as_slice(), b"u".as_slice())?;
            w.open_table(LEGACY_NULLIFIERS)?
                .insert(id(3).as_slice(), 7)?;
            w.commit()?;
        }
        let s = Store::open(&path)?;
        assert_eq!(s.upgraded_from(), Some(0));
        let r = s.read()?;
        assert_eq!(
            r.stored_blocks_below(u64::MAX, 10)?,
            vec![(0, id(1)), (5, id(2))]
        );
        assert_eq!(r.header(&id(1))?, Some(b"h1".to_vec()));
        assert_eq!(
            r.meta_value(META_SCHEMA)?,
            Some(SCHEMA_VERSION.to_le_bytes().to_vec())
        );
        drop(r);
        let names: Vec<String> = {
            use redb::TableHandle as _;
            s.db.begin_read()?
                .list_tables()?
                .map(|t| t.name().to_string())
                .collect()
        };
        for gone in ["undo", "nullifiers", "note_roots", "frontiers"] {
            assert!(!names.iter().any(|n| n == gone), "{gone}");
        }
        drop(s);
        // Opened again: nothing to upgrade.
        assert_eq!(Store::open(&path)?.upgraded_from(), None);
        Ok(())
    }

    /// A new database records the current version; a newer version is refused.
    #[test]
    fn newer_schema_is_refused() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|e| StoreError::Db(e.to_string()))?;
        let path = dir.path().join("node.db");
        {
            let s = Store::open(&path)?;
            assert_eq!(s.upgraded_from(), None);
            let b = s.batch()?;
            b.put_meta_value(META_SCHEMA, &(SCHEMA_VERSION + 1).to_le_bytes())?;
            b.commit()?;
        }
        assert!(matches!(
            Store::open(&path),
            Err(StoreError::NewerSchema { found, supported })
                if found == SCHEMA_VERSION + 1 && supported == SCHEMA_VERSION
        ));
        Ok(())
    }

    /// The database file is created readable by its owner only (it holds own transactions).
    #[cfg(unix)]
    #[test]
    fn database_file_is_owner_only() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().map_err(|e| StoreError::Db(e.to_string()))?;
        let path = dir.path().join("node.db");
        drop(Store::open(&path)?);
        let mode = std::fs::metadata(&path)
            .map_err(|e| StoreError::Db(e.to_string()))?
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        Ok(())
    }

    /// Every stored block is indexed by height; a block that leaves the main chain (unset or
    /// replaced) is indexed again; `delete_block` removes all of its data.
    #[test]
    fn canonical_index_cleanup_follows_row_ownership_and_publication() -> Result<()> {
        let store = Store::in_memory()?;
        let (kept, removed, tx_kept, tx_removed) = (id(1), id(2), id(3), id(4));
        let b = store.batch()?;
        b.set_main(1, &kept)?;
        b.set_main(2, &removed)?;
        b.index_tx(&tx_kept, &kept, 0)?;
        b.index_tx(&tx_removed, &removed, 0)?;
        b.put_epoch_proof(0, &kept, b"kept")?;
        b.put_epoch_proof(1, &removed, b"removed")?;
        b.commit()?;
        let owners = BTreeSet::from([removed]);
        // Record ownership is sufficient; neither block body is needed for the cleanup.
        for commit in [false, true] {
            let b = store.batch()?;
            b.unset_main(2)?;
            b.remove_canonical_indexes_owned_by(&owners)?;
            if commit {
                b.commit()?;
            } else {
                drop(b);
            }
            let r = store.read()?;
            assert_eq!(r.main_at(1)?, Some(kept));
            assert_eq!(r.tx_location(&tx_kept)?, Some((kept, 0)));
            assert_eq!(r.epoch_proof(0)?, Some((kept, b"kept".to_vec())));
            assert_eq!(r.main_at(2)?, (!commit).then_some(removed));
            assert_eq!(
                r.tx_location(&tx_removed)?,
                (!commit).then_some((removed, 0))
            );
            assert_eq!(
                r.epoch_proof(1)?,
                (!commit).then_some((removed, b"removed".to_vec()))
            );
        }
        Ok(())
    }

    #[test]
    fn blocks_off_the_main_chain_are_indexed_and_deleted() -> Result<()> {
        let s = Store::in_memory()?;
        let m = |h| BlockMeta {
            height: h,
            cumulative_work: [0; 32],
            status: 1,
        };
        let b = s.batch()?;
        for (i, h) in [(1u8, 1u64), (2, 1), (3, 2), (4, 9)] {
            b.put_header(&id(i), b"h", &m(h))?;
            b.put_block_data(&id(i), b"d")?;
            b.put_witnesses(&id(i), b"w")?;
        }
        b.set_main(1, &id(1))?;
        b.set_main(2, &id(3))?;
        b.commit()?;
        let r = s.read()?;
        assert_eq!(
            r.stored_blocks_below(9, 10)?,
            vec![(1, id(1)), (1, id(2)), (2, id(3))]
        );
        assert_eq!(r.stored_blocks_below(9, 2)?.len(), 2);
        drop(r);
        // The sweep: main-chain blocks lose their entry only, the others everything.
        let b = s.batch()?;
        b.forget_height(1, &id(1))?;
        b.forget_height(2, &id(3))?;
        b.delete_block(1, &id(2))?;
        b.commit()?;
        let r = s.read()?;
        assert_eq!(r.stored_blocks_below(9, 10)?, vec![]);
        assert_eq!(r.header(&id(2))?, None);
        assert_eq!(r.meta(&id(2))?, None);
        assert_eq!(r.block_data(&id(2))?, None);
        assert_eq!(r.witnesses(&id(2))?, None);
        assert_eq!(r.block_data(&id(1))?, Some(b"d".to_vec()));
        drop(r);
        // Leaving the main chain (a reorg, or another block at the height) indexes it again.
        let b = s.batch()?;
        b.unset_main(2)?;
        b.set_main(1, &id(5))?;
        b.set_main(1, &id(5))?; // the same block again: nothing leaves
        b.commit()?;
        assert_eq!(
            s.read()?.stored_blocks_below(9, 10)?,
            vec![(1, id(1)), (2, id(3))]
        );
        Ok(())
    }

    #[test]
    fn history_checkpoint_leaves() -> Result<()> {
        let s = Store::in_memory()?;
        let b = s.batch()?;
        for i in 0..5u8 {
            b.put_history_leaf(u64::from(i), &[i; 72])?;
        }
        b.commit()?;
        assert_eq!(
            s.read()?.history_leaves(3)?,
            vec![[0; 72], [1; 72], [2; 72]]
        );
        let b = s.batch()?;
        b.clear_history_leaves(2)?;
        b.commit()?;
        assert_eq!(s.read()?.history_leaves(5)?, vec![[0; 72], [1; 72]]);
        let b = s.batch()?;
        b.clear_history_leaves(0)?;
        b.delete_meta_value("x")?;
        b.commit()?;
        assert!(s.read()?.history_leaves(5)?.is_empty());
        Ok(())
    }

    #[test]
    fn d65_state_tables() -> Result<()> {
        let s = Store::in_memory()?;
        let b = s.batch()?;
        b.put_nf_leaf(0, &[0; 72])?;
        b.put_nf_leaf(1, &[1; 72])?;
        b.put_nf_leaf(2, &[2; 72])?;
        b.put_cbq_slot(5, &[5; 52])?;
        b.put_sigma(7, &[7; SIGMA_BYTES])?;
        // A row of another length (as an old 168-byte σ was) must not read back as σ.
        b.transaction()?
            .open_table(SIGMAS)?
            .insert(8, [8u8; SIGMA_BYTES - 1].as_slice())?;
        b.commit()?;
        let r = s.read()?;
        assert_eq!(r.nf_leaf_count()?, 3);
        assert_eq!(r.nf_leaf(1)?, Some([1; 72]));
        assert_eq!(r.nf_leaves(1, 5)?, vec![[1; 72], [2; 72]]);
        assert_eq!(r.cbq_slot(5)?, Some([5; 52]));
        assert_eq!(r.cbq_slot(6)?, None);
        assert_eq!(SIGMA_BYTES, 4 * 47);
        assert_eq!(r.sigma(7)?, Some([7; SIGMA_BYTES]));
        assert!(matches!(
            r.sigma(8),
            Err(StoreError::Corrupt { table: "sigmas" })
        ));
        drop(r);
        let b = s.batch()?;
        b.delete_nf_leaf(2)?;
        b.delete_sigma(7)?;
        b.commit()?;
        let r = s.read()?;
        assert_eq!(r.nf_leaf_count()?, 2);
        assert_eq!(r.sigma(7)?, None);
        Ok(())
    }

    #[test]
    fn boundary_records_and_next_logs() -> Result<()> {
        let s = Store::in_memory()?;
        let b = s.batch()?;
        b.put_boundary(19, b"r19")?;
        b.put_boundary(39, b"r39")?;
        b.log_next(19, 5, &[1; 36])?;
        b.log_next(19, 5, &[2; 36])?; // the first value is kept
        b.log_next(19, 7, &[3; 36])?;
        b.log_next(39, 5, &[4; 36])?;
        b.commit()?;
        let r = s.read()?;
        assert_eq!(r.boundary_heights()?, vec![19, 39]);
        assert_eq!(r.boundary(39)?, Some(b"r39".to_vec()));
        assert_eq!(r.logged_next(19, 0, 10)?, vec![(5, [1; 36]), (7, [3; 36])]);
        assert_eq!(r.logged_next(19, 6, 7)?, vec![]);
        assert_eq!(r.logged_next(39, 0, u64::MAX)?, vec![(5, [4; 36])]);
        drop(r);
        let b = s.batch()?;
        b.delete_boundary(19)?;
        b.commit()?;
        let r = s.read()?;
        assert_eq!(r.boundary_heights()?, vec![39]);
        assert_eq!(r.logged_next(19, 0, u64::MAX)?, vec![]);
        assert_eq!(r.logged_next(39, 0, u64::MAX)?, vec![(5, [4; 36])]);
        Ok(())
    }

    #[test]
    fn persists_across_reopen() -> Result<()> {
        let dir = tempfile::tempdir().map_err(|e| StoreError::Db(e.to_string()))?;
        let path = dir.path().join("db");
        {
            let s = Store::open(&path)?;
            let b = s.batch()?;
            b.put_meta_value("tip", b"x")?;
            b.put_epoch_proof(3, &id(2), b"proof")?;
            b.commit()?;
        }
        let s = Store::open(&path)?;
        let r = s.read()?;
        assert_eq!(r.meta_value("tip")?, Some(b"x".to_vec()));
        assert_eq!(r.epoch_proof(3)?, Some((id(2), b"proof".to_vec())));
        Ok(())
    }
}
