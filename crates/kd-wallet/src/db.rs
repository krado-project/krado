//! The wallet's `redb` store.
//!
//! Every table maps bytes to bytes; records use the hand-written encodings of [`crate::records`].
//! Tables fall into three groups:
//!
//! * **local** — facts only this wallet knows and that a reorg must never undo: key material,
//!   counter reservations, outgoing channels (contact list), stored `eseed`s, sent transactions;
//! * **chain-derived, journaled** — the result of scanning blocks (notes, tag index, incoming
//!   channels, block ids, ...). Every write made while processing block `h` records the previous
//!   value in the journal under `h`, so a reorg rewinds exactly to the fork point
//!   ([`WTx::rollback_to`]);
//! * **note-tree base** — the note-tree frontier and the authentication paths of own notes at
//!   the base height, plus the per-block commitment log above it (see [`crate::notetree`]).
//!   These are only ever advanced past blocks that are deeper than [`crate::REORG_DEPTH`].
//!
//! **Encryption at rest (07 §7.6):** the values of every table that holds key material or note
//! secrets ([`T::encrypted`]: keys and wallet metadata, incoming channel secrets, the contact
//! list with its `eseed`s and deposit secrets, sent transactions, notes) are sealed with
//! XChaCha20-Poly1305 under the Argon2id file key ([`crate::crypt`]); the KDF parameters and
//! salt live in the plaintext [`T::Header`] table. Table keys are never secret (tags, `rho`,
//! nullifiers, channel ids = hashes of channel secrets, heights). Encryption is transparent to
//! the rest of the crate: [`Get::get`] decrypts, [`WTx::put`] encrypts. Journal entries copy
//! the stored (sealed) bytes, so they never hold plaintext secrets either.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Arc;

use redb::{
    Database, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction,
};

use zeroize::Zeroizing;

use crate::crypt::{self, Cipher, KdfParams};
use crate::error::{Result, WalletError};

/// Open a small auxiliary DB as an exclusive, OS-owned lock on a stable sibling file.
/// Do not place application data here or replace/unlink the path when releasing a handle.
pub(crate) fn try_file_owner(path: &Path) -> io::Result<Database> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(io::Error::other("lock path is not a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("lock path is not a regular file"));
    }
    Database::builder()
        .set_cache_size(1 << 20)
        .create_file(file)
        .map_err(|e| match e {
            redb::DatabaseError::DatabaseAlreadyOpen => {
                io::Error::new(io::ErrorKind::WouldBlock, "lock is held by another owner")
            }
            e => io::Error::other(e.to_string()),
        })
}

/// Tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum T {
    /// Local metadata (keys, network, counters of issued addresses).
    Meta,
    /// Local: channel id → highest reserved counter.
    Reserved,
    /// Local: outgoing channel id → record (contact list, deposit addresses paid).
    OutChannels,
    /// Local: tag → outgoing (channel, n) list.
    OutTags,
    /// Local: txid → sent transaction record.
    Sent,
    /// Note-tree base: frontier and height.
    Base,
    /// Note-tree base: rho → authentication path at the base height.
    Paths,
    /// Note-tree log: height → commitments appended by that block.
    CmLog,
    /// Undo journal of the chain-derived tables.
    Journal,
    /// Chain: tip height / id / frontier.
    Chain,
    /// Chain: height → block record.
    Blocks,
    /// Chain: rho → note.
    Notes,
    /// Chain: rho → second note with an already-seen rho (07 §7.6, never credited).
    Flagged,
    /// Chain: nullifier → rho.
    NfIndex,
    /// Chain: leaf position → rho.
    PosIndex,
    /// Chain: tag → incoming (channel, n) list.
    Tags,
    /// Chain: incoming channel id → record.
    Channels,
    /// Chain: height → coinbase commitments and own coinbase outputs.
    Cb,
    /// Chain: outgoing channel id → highest counter seen on chain.
    OutSeen,
    /// Chain: txid → height, for transactions that touch the wallet.
    TxHeights,
    /// Plaintext file header: KDF parameters, salt and the password check value.
    Header,
    /// Local: user data — address labels, transaction notes, frozen notes, GUI attributes.
    User,
    /// Local: incoming channel id → the counters a deep scan found beyond the look-ahead window
    /// (07 §7.1, D190), indexed again after every rescan.
    DeepScan,
    /// Chain: outgoing contact channel id → exact checked opening (txid, output index).
    OutOpened,
}

/// Chain-derived tables (cleared by a full rescan).
pub const CHAIN_TABLES: [T; 16] = [
    T::Base,
    T::Paths,
    T::CmLog,
    T::Journal,
    T::Chain,
    T::Blocks,
    T::Notes,
    T::Flagged,
    T::NfIndex,
    T::PosIndex,
    T::Tags,
    T::Channels,
    T::Cb,
    T::OutSeen,
    T::TxHeights,
    T::OutOpened,
];

/// Every table. The position is the table id bound into each sealed record, so new tables are
/// appended at the end.
const ALL: [T; 24] = [
    T::Meta,
    T::Reserved,
    T::OutChannels,
    T::OutTags,
    T::Sent,
    T::Base,
    T::Paths,
    T::CmLog,
    T::Journal,
    T::Chain,
    T::Blocks,
    T::Notes,
    T::Flagged,
    T::NfIndex,
    T::PosIndex,
    T::Tags,
    T::Channels,
    T::Cb,
    T::OutSeen,
    T::TxHeights,
    T::Header,
    T::User,
    T::DeepScan,
    T::OutOpened,
];

const HEADER_KEY: &[u8] = b"kdf";

type Def = TableDefinition<'static, &'static [u8], &'static [u8]>;

impl T {
    fn def(self) -> Def {
        TableDefinition::new(match self {
            T::Meta => "meta",
            T::Reserved => "reserved",
            T::OutChannels => "out_channels",
            T::OutTags => "out_tags",
            T::Sent => "sent",
            T::Base => "base",
            T::Paths => "paths",
            T::CmLog => "cm_log",
            T::Journal => "journal",
            T::Chain => "chain",
            T::Blocks => "blocks",
            T::Notes => "notes",
            T::Flagged => "flagged",
            T::NfIndex => "nf_index",
            T::PosIndex => "pos_index",
            T::Tags => "tags",
            T::Channels => "channels",
            T::Cb => "coinbase",
            T::OutSeen => "out_seen",
            T::TxHeights => "tx_heights",
            T::Header => "header",
            T::User => "user",
            T::DeepScan => "deep_scan",
            T::OutOpened => "out_opened",
        })
    }

    /// Tables whose values are encrypted at rest.
    pub fn encrypted(self) -> bool {
        matches!(
            self,
            T::Meta
                | T::OutChannels
                | T::Sent
                | T::Channels
                | T::Notes
                | T::Flagged
                | T::User
                | T::DeepScan
                | T::OutOpened
        )
    }

    fn journaled(self) -> bool {
        matches!(
            self,
            T::Chain
                | T::Blocks
                | T::Notes
                | T::Flagged
                | T::NfIndex
                | T::PosIndex
                | T::Tags
                | T::Channels
                | T::Cb
                | T::OutSeen
                | T::TxHeights
                | T::OutOpened
        )
    }

    fn id(self) -> u8 {
        u8::try_from(ALL.iter().position(|t| *t == self).unwrap_or(0)).unwrap_or(0)
    }

    fn from_id(id: u8) -> Option<Self> {
        ALL.get(usize::from(id)).copied()
    }
}

/// The database.
#[derive(Debug)]
pub struct Db {
    db: Database,
    cipher: Arc<Cipher>,
}

impl Db {
    /// Create a new, encrypted wallet file (fails if the file already holds a wallet). The file
    /// key is derived from `password` with Argon2id and fresh salt.
    pub fn create(path: impl AsRef<Path>, password: &str) -> Result<Self> {
        let db = open_file(path.as_ref(), true)?;
        let existing = {
            let r = db.begin_read()?;
            match r.open_table(T::Header.def()) {
                Ok(t) => t.get(HEADER_KEY)?.is_some(),
                Err(redb::TableError::TableDoesNotExist(_)) => false,
                Err(e) => return Err(e.into()),
            }
        };
        if existing {
            return Err(WalletError::Invalid(
                "a wallet already exists at this path".into(),
            ));
        }
        let params = KdfParams::generate()?;
        let cipher = params.derive(password.as_bytes())?;
        let header = crypt::encode_header(&params, &cipher)?;
        let s = Self {
            db,
            cipher: Arc::new(cipher),
        };
        s.init()?;
        let w = s.db.begin_write()?;
        w.open_table(T::Header.def())?
            .insert(HEADER_KEY, header.as_slice())?;
        w.commit()?;
        Ok(s)
    }

    /// Open an existing wallet file with its password. A wrong password is
    /// [`WalletError::WrongPassword`].
    pub fn open(path: impl AsRef<Path>, password: &str) -> Result<Self> {
        let path = path.as_ref();
        if !path.is_file() {
            return Err(WalletError::NotFound("no wallet at this path".into()));
        }
        let db = open_file(path, false)?;
        let header = {
            let r = db.begin_read()?;
            match r.open_table(T::Header.def()) {
                Ok(t) => t.get(HEADER_KEY)?.map(|v| v.value().to_vec()),
                Err(redb::TableError::TableDoesNotExist(_)) => None,
                Err(e) => return Err(e.into()),
            }
        }
        .ok_or_else(|| WalletError::NotFound("no wallet at this path".into()))?;
        let cipher = crypt::unlock(&header, password.as_bytes())?;
        let s = Self {
            db,
            cipher: Arc::new(cipher),
        };
        s.init()?;
        Ok(s)
    }

    /// In-memory database (tests, ephemeral wallets), encrypted under a random key.
    pub fn in_memory() -> Result<Self> {
        let db = Database::builder().create_with_backend(redb::backends::InMemoryBackend::new())?;
        let s = Self {
            db,
            cipher: Arc::new(Cipher::random()?),
        };
        s.init()?;
        Ok(s)
    }

    fn init(&self) -> Result<()> {
        let w = self.db.begin_write()?;
        for t in ALL {
            w.open_table(t.def())?;
        }
        w.commit()?;
        Ok(())
    }

    /// The plaintext file header; `None` for an in-memory database.
    fn header(&self) -> Result<Option<Vec<u8>>> {
        let r = self.db.begin_read()?;
        let t = r.open_table(T::Header.def())?;
        let v = t.get(HEADER_KEY)?.map(|v| v.value().to_vec());
        Ok(v)
    }

    /// Whether `password` is the file password: the Argon2id key derived from it opens the
    /// header's check value (07 §7.6). Read-only (nothing is written, no state changes); the
    /// work does not depend on how the password differs (the KDF always runs in full and the
    /// Poly1305 tag is compared in constant time). In-memory databases have no password
    /// ([`WalletError::Invalid`]).
    pub fn check_password(&self, password: &str) -> Result<bool> {
        let header = self
            .header()?
            .ok_or_else(|| WalletError::Invalid("an in-memory wallet has no password".into()))?;
        match crypt::unlock(&header, password.as_bytes()) {
            Ok(_) => Ok(true),
            Err(WalletError::WrongPassword) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Re-encrypt the file under `new` (fresh salt, current KDF parameters) after checking
    /// `old` ([`WalletError::WrongPassword`]). Every sealed record — the encrypted tables and
    /// the sealed values kept in the undo journal — is re-sealed and the header replaced in
    /// **one** write transaction, so a crash or an error leaves the file entirely under the
    /// old password or entirely under the new one; this handle switches keys only after the
    /// commit.
    pub fn change_password(&mut self, old: &str, new: &str) -> Result<()> {
        if new.is_empty() {
            return Err(WalletError::Invalid(
                "a wallet file needs a non-empty password (07 §7.6)".into(),
            ));
        }
        if !self.check_password(old)? {
            return Err(WalletError::WrongPassword);
        }
        let params = KdfParams::generate()?;
        let cipher = params.derive(new.as_bytes())?;
        let header = crypt::encode_header(&params, &cipher)?;
        let w = self.db.begin_write()?;
        for t in ALL.into_iter().filter(|t| t.encrypted()) {
            let rows = collect(&w.open_table(t.def())?, &[], None)?;
            let mut table = w.open_table(t.def())?;
            for (k, sealed) in rows {
                let plain = Zeroizing::new(self.cipher.open_record(t.id(), &k, &sealed)?);
                table.insert(
                    k.as_slice(),
                    cipher.seal_record(t.id(), &k, &plain)?.as_slice(),
                )?;
            }
        }
        let journal = collect(&w.open_table(T::Journal.def())?, &[], None)?;
        let mut table = w.open_table(T::Journal.def())?;
        for (key, rec) in journal {
            let e = JournalEntry::parse(&rec)?;
            if let (true, Some(sealed)) = (e.table.encrypted(), e.old) {
                let plain = Zeroizing::new(self.cipher.open_record(e.table.id(), e.key, sealed)?);
                let resealed = cipher.seal_record(e.table.id(), e.key, &plain)?;
                table.insert(
                    key.as_slice(),
                    JournalEntry::encode(e.table, e.key, Some(&resealed)).as_slice(),
                )?;
            }
        }
        drop(table);
        w.open_table(T::Header.def())?
            .insert(HEADER_KEY, header.as_slice())?;
        w.commit()?;
        self.cipher = Arc::new(cipher);
        Ok(())
    }

    /// Start a write transaction.
    pub fn write(&self) -> Result<WTx> {
        Ok(WTx {
            tx: self.db.begin_write()?,
            cipher: self.cipher.clone(),
            journal: None,
            seq: 0,
        })
    }

    /// Start a read transaction.
    pub fn read(&self) -> Result<RTx> {
        Ok(RTx {
            tx: self.db.begin_read()?,
            cipher: self.cipher.clone(),
        })
    }
}

const CORRUPT_FILE: &str = "wallet file is corrupt";

/// Opens (`create`: opens or creates) the redb file and verifies it with
/// `Database::check_integrity` (page checksums; the allocator state rebuilt from the trees)
/// before anything else touches it. redb 4.3 loads its persisted allocator state without
/// validating it and panics on an inconsistent one (an out-of-range slice when it is hashed or
/// written back on close: `fuzz/` target `wallet_file`), so a panic of redb while opening or
/// checking is a corrupt file, not a crash, and a rejected file is dropped under the same guard.
fn open_file(path: &Path, create: bool) -> Result<Database> {
    let opened = catch_unwind(AssertUnwindSafe(|| {
        if create {
            Database::create(path)
        } else {
            Database::open(path)
        }
    }))
    .map_err(|_| WalletError::Corrupt(CORRUPT_FILE))?;
    let mut db = opened?;
    match catch_unwind(AssertUnwindSafe(|| db.check_integrity())) {
        Ok(Ok(_)) => Ok(db),
        Ok(Err(e)) => {
            discard(db);
            Err(e.into())
        }
        Err(_) => {
            discard(db);
            Err(WalletError::Corrupt(CORRUPT_FILE))
        }
    }
}

/// Drops a database that failed its checks; its close may panic on the corrupt state.
fn discard(db: Database) {
    let _ = catch_unwind(AssertUnwindSafe(move || drop(db)));
}

fn unseal(cipher: &Cipher, t: T, k: &[u8], stored: Vec<u8>) -> Result<Vec<u8>> {
    if t.encrypted() {
        cipher.open_record(t.id(), k, &stored)
    } else {
        Ok(stored)
    }
}

fn unseal_all(
    cipher: &Cipher,
    t: T,
    rows: Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    if !t.encrypted() {
        return Ok(rows);
    }
    rows.into_iter()
        .map(|(k, v)| {
            let v = cipher.open_record(t.id(), &k, &v)?;
            Ok((k, v))
        })
        .collect()
}

/// Read access shared by read and write transactions.
pub trait Get {
    /// Value of `k` in `t`.
    fn get(&self, t: T, k: &[u8]) -> Result<Option<Vec<u8>>>;
    /// All entries of `t` with `lo ≤ key < hi` (`hi = None`: unbounded), in key order.
    fn range(&self, t: T, lo: &[u8], hi: Option<&[u8]>) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;

    /// All entries of `t`.
    fn all(&self, t: T) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.range(t, &[], None)
    }
}

fn collect<R: ReadableTable<&'static [u8], &'static [u8]>>(
    table: &R,
    lo: &[u8],
    hi: Option<&[u8]>,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    let iter = match hi {
        Some(hi) => table.range::<&[u8]>(lo..hi)?,
        None => table.range::<&[u8]>(lo..)?,
    };
    for item in iter {
        let (k, v) = item?;
        out.push((k.value().to_vec(), v.value().to_vec()));
    }
    Ok(out)
}

/// A read transaction.
pub struct RTx {
    tx: ReadTransaction,
    cipher: Arc<Cipher>,
}

impl std::fmt::Debug for RTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RTx")
    }
}

impl RTx {
    /// Visit decrypted rows without retaining all values in memory.
    pub(crate) fn visit(&self, t: T, mut f: impl FnMut(&[u8], &[u8]) -> Result<()>) -> Result<()> {
        let table = self.tx.open_table(t.def())?;
        for entry in table.iter()? {
            let (key, value) = entry?;
            let key = key.value();
            let plain = unseal(&self.cipher, t, key, value.value().to_vec())?;
            f(key, &plain)?;
        }
        Ok(())
    }
}

/// A row of `RTx::plain_image` (`Wallet::plain_image`): table id, key, decrypted value.
pub type ImageRow = (u8, Vec<u8>, Vec<u8>);

impl RTx {
    /// Every table, decrypted, with the sealed old values in the journal opened too: an image
    /// of the wallet's contents that does not depend on the file key or on nonces (tests).
    pub(crate) fn plain_image(&self) -> Result<Vec<ImageRow>> {
        let mut out = Vec::new();
        for t in ALL {
            for (k, v) in self.all(t)? {
                let v = if t == T::Journal {
                    let e = JournalEntry::parse(&v)?;
                    let old = e
                        .old
                        .map(|o| unseal(&self.cipher, e.table, e.key, o.to_vec()))
                        .transpose()?;
                    JournalEntry::encode(e.table, e.key, old.as_deref())
                } else {
                    v
                };
                out.push((t.id(), k, v));
            }
        }
        Ok(out)
    }
}

impl Get for RTx {
    fn get(&self, t: T, k: &[u8]) -> Result<Option<Vec<u8>>> {
        let table = self.tx.open_table(t.def())?;
        let v = table.get(k)?.map(|v| v.value().to_vec());
        v.map(|v| unseal(&self.cipher, t, k, v)).transpose()
    }

    fn range(&self, t: T, lo: &[u8], hi: Option<&[u8]>) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        unseal_all(
            &self.cipher,
            t,
            collect(&self.tx.open_table(t.def())?, lo, hi)?,
        )
    }
}

/// A write transaction with optional journaling.
pub struct WTx {
    tx: WriteTransaction,
    cipher: Arc<Cipher>,
    journal: Option<u64>,
    seq: u32,
}

impl std::fmt::Debug for WTx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WTx")
            .field("journal", &self.journal)
            .finish_non_exhaustive()
    }
}

impl Get for WTx {
    fn get(&self, t: T, k: &[u8]) -> Result<Option<Vec<u8>>> {
        self.get_stored(t, k)?
            .map(|v| unseal(&self.cipher, t, k, v))
            .transpose()
    }

    fn range(&self, t: T, lo: &[u8], hi: Option<&[u8]>) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        unseal_all(
            &self.cipher,
            t,
            collect(&self.tx.open_table(t.def())?, lo, hi)?,
        )
    }
}

/// One undo-journal record: `table id ‖ key length (u32 le) ‖ key ‖ 0` (the key was absent)
/// or `… ‖ 1 ‖ previous stored value` (sealed for encrypted tables).
struct JournalEntry<'a> {
    table: T,
    key: &'a [u8],
    old: Option<&'a [u8]>,
}

impl<'a> JournalEntry<'a> {
    fn parse(rec: &'a [u8]) -> Result<Self> {
        let bad = || WalletError::Corrupt("journal");
        let (&id, rest) = rec.split_first().ok_or_else(bad)?;
        let table = T::from_id(id).ok_or(WalletError::Corrupt("journal table"))?;
        let len_bytes: [u8; 4] = rest
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(bad)?;
        let klen = usize::try_from(u32::from_le_bytes(len_bytes)).map_err(|_| bad())?;
        let end = klen.checked_add(4).ok_or_else(bad)?;
        let key = rest.get(4..end).ok_or_else(bad)?;
        let old = match *rest.get(end).ok_or_else(bad)? {
            0 => None,
            1 => Some(rest.get(end + 1..).ok_or_else(bad)?),
            _ => return Err(bad()),
        };
        Ok(Self { table, key, old })
    }

    fn encode(table: T, key: &[u8], old: Option<&[u8]>) -> Vec<u8> {
        let mut rec = Vec::with_capacity(key.len() + 6 + old.map_or(0, <[u8]>::len));
        rec.push(table.id());
        rec.extend_from_slice(&u32::try_from(key.len()).unwrap_or(u32::MAX).to_le_bytes());
        rec.extend_from_slice(key);
        match old {
            Some(old) => {
                rec.push(1);
                rec.extend_from_slice(old);
            }
            None => rec.push(0),
        }
        rec
    }
}

fn journal_key(h: u64, seq: u32) -> [u8; 12] {
    let mut k = [0u8; 12];
    k[..8].copy_from_slice(&h.to_be_bytes());
    k[8..].copy_from_slice(&seq.to_be_bytes());
    k
}

impl WTx {
    /// Journal subsequent writes of chain-derived tables under block height `h` (`None`: no
    /// journaling).
    pub fn set_journal(&mut self, h: Option<u64>) {
        self.journal = h;
        self.seq = 0;
    }

    /// The stored (for encrypted tables: sealed) bytes of `k`.
    fn get_stored(&self, t: T, k: &[u8]) -> Result<Option<Vec<u8>>> {
        let table = self.tx.open_table(t.def())?;
        let v = table.get(k)?.map(|v| v.value().to_vec());
        Ok(v)
    }

    /// The bytes to store for value `v` of `k` in `t` (sealed for encrypted tables).
    fn seal(&self, t: T, k: &[u8], v: &[u8]) -> Result<Vec<u8>> {
        if t.encrypted() {
            self.cipher.seal_record(t.id(), k, v)
        } else {
            Ok(v.to_vec())
        }
    }

    fn record(&mut self, t: T, k: &[u8]) -> Result<()> {
        let Some(h) = self.journal else {
            return Ok(());
        };
        if !t.journaled() {
            return Ok(());
        }
        // The stored bytes: sealed values stay sealed in the journal.
        let old = self.get_stored(t, k)?;
        let rec = JournalEntry::encode(t, k, old.as_deref());
        let key = journal_key(h, self.seq);
        self.seq = self
            .seq
            .checked_add(1)
            .ok_or(WalletError::Corrupt("journal"))?;
        self.tx
            .open_table(T::Journal.def())?
            .insert(key.as_slice(), rec.as_slice())?;
        Ok(())
    }

    /// Insert or replace.
    pub fn put(&mut self, t: T, k: &[u8], v: &[u8]) -> Result<()> {
        self.record(t, k)?;
        let stored = self.seal(t, k, v)?;
        self.tx.open_table(t.def())?.insert(k, stored.as_slice())?;
        Ok(())
    }

    /// Delete.
    pub fn del(&mut self, t: T, k: &[u8]) -> Result<()> {
        self.record(t, k)?;
        self.tx.open_table(t.def())?.remove(k)?;
        Ok(())
    }

    /// Insert or replace without journaling (deterministic data that survives reorgs).
    pub fn put_raw(&mut self, t: T, k: &[u8], v: &[u8]) -> Result<()> {
        let stored = self.seal(t, k, v)?;
        self.tx.open_table(t.def())?.insert(k, stored.as_slice())?;
        Ok(())
    }

    /// Delete without journaling.
    pub fn del_raw(&mut self, t: T, k: &[u8]) -> Result<()> {
        self.tx.open_table(t.def())?.remove(k)?;
        Ok(())
    }

    /// Remove every entry of `t`.
    pub fn clear(&mut self, t: T) -> Result<()> {
        let keys: Vec<Vec<u8>> = collect(&self.tx.open_table(t.def())?, &[], None)?
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let mut table = self.tx.open_table(t.def())?;
        for k in keys {
            table.remove(k.as_slice())?;
        }
        Ok(())
    }

    /// Undo every journaled write of blocks above `f`, newest first.
    pub fn rollback_to(&mut self, f: u64) -> Result<()> {
        let lo = journal_key(f.saturating_add(1), 0);
        let entries = self.range(T::Journal, &lo, None)?;
        for (key, rec) in entries.into_iter().rev() {
            let e = JournalEntry::parse(&rec)?;
            {
                let mut table = self.tx.open_table(e.table.def())?;
                if let Some(old) = e.old {
                    table.insert(e.key, old)?;
                } else {
                    table.remove(e.key)?;
                }
            }
            self.tx
                .open_table(T::Journal.def())?
                .remove(key.as_slice())?;
        }
        Ok(())
    }

    /// Drop journal entries of blocks `≤ h` (they can no longer be reorganised away).
    pub fn prune_journal(&mut self, h: u64) -> Result<()> {
        let hi = journal_key(h.saturating_add(1), 0);
        let keys: Vec<Vec<u8>> = self
            .range(T::Journal, &[], Some(&hi))?
            .into_iter()
            .map(|(k, _)| k)
            .collect();
        let mut table = self.tx.open_table(T::Journal.def())?;
        for k in keys {
            table.remove(k.as_slice())?;
        }
        Ok(())
    }

    /// Commit.
    pub fn commit(self) -> Result<()> {
        self.tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_tables_are_sealed_and_journaled_sealed() {
        let db = Db::in_memory().expect("db");
        let mut w = db.write().expect("w");
        w.put(T::Channels, b"c", b"channel secret K").expect("put");
        w.set_journal(Some(1));
        w.put(T::Channels, b"c", b"updated secret").expect("put");
        w.put(T::Tags, b"t", b"public").expect("put");
        w.set_journal(None);
        assert_eq!(
            w.get(T::Channels, b"c").expect("g"),
            Some(b"updated secret".to_vec())
        );
        let stored = w.get_stored(T::Channels, b"c").expect("g").expect("v");
        assert!(!stored.windows(6).any(|x| x == b"secret"));
        assert_eq!(
            w.get_stored(T::Tags, b"t").expect("g"),
            Some(b"public".to_vec())
        );
        for (_, rec) in
            collect(&w.tx.open_table(T::Journal.def()).expect("t"), &[], None).expect("j")
        {
            assert!(!rec.windows(6).any(|x| x == b"secret"));
        }
        w.rollback_to(0).expect("rb");
        assert_eq!(
            w.get(T::Channels, b"c").expect("g"),
            Some(b"channel secret K".to_vec())
        );
        // A sealed value moved to another key does not authenticate.
        let moved = w.get_stored(T::Channels, b"c").expect("g").expect("v");
        w.tx.open_table(T::Channels.def())
            .expect("t")
            .insert(b"d".as_slice(), moved.as_slice())
            .expect("insert");
        assert!(matches!(
            w.get(T::Channels, b"d"),
            Err(WalletError::Corrupt(_))
        ));
        w.commit().expect("commit");
    }

    #[test]
    fn journal_rollback_restores_previous_values() {
        let db = Db::in_memory().expect("db");
        let mut w = db.write().expect("w");
        w.put(T::Notes, b"a", b"1").expect("put");
        w.set_journal(Some(5));
        w.put(T::Notes, b"a", b"2").expect("put");
        w.put(T::Notes, b"b", b"3").expect("put");
        w.put(T::Meta, b"m", b"local").expect("put");
        w.set_journal(Some(6));
        w.del(T::Notes, b"a").expect("del");
        w.set_journal(None);
        w.rollback_to(5).expect("rb");
        assert_eq!(w.get(T::Notes, b"a").expect("g"), Some(b"2".to_vec()));
        w.rollback_to(4).expect("rb");
        assert_eq!(w.get(T::Notes, b"a").expect("g"), Some(b"1".to_vec()));
        assert_eq!(w.get(T::Notes, b"b").expect("g"), None);
        assert_eq!(w.get(T::Meta, b"m").expect("g"), Some(b"local".to_vec()));
        assert!(w.all(T::Journal).expect("j").is_empty());
        w.commit().expect("commit");
    }

    #[test]
    fn password_change_reseals_every_record_atomically() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("w.redb");
        let mut db = Db::create(&path, "old").expect("create");
        let mut w = db.write().expect("w");
        w.put(T::Meta, b"keys", b"key material").expect("put");
        w.put(T::Notes, b"n", b"note v1").expect("put");
        w.set_journal(Some(3));
        w.put(T::Notes, b"n", b"note v2").expect("put");
        w.put(T::Tags, b"t", b"public").expect("put");
        w.set_journal(None);
        w.commit().expect("commit");
        let header = db.header().expect("h").expect("file header");

        assert!(db.check_password("old").expect("check"));
        assert!(!db.check_password("Old").expect("check"));
        assert!(!db.check_password("").expect("check"));
        // Checking writes nothing.
        assert_eq!(db.header().expect("h"), Some(header.clone()));
        assert!(matches!(
            db.change_password("wrong", "new"),
            Err(WalletError::WrongPassword)
        ));
        assert!(matches!(
            db.change_password("old", ""),
            Err(WalletError::Invalid(_))
        ));
        assert_eq!(db.header().expect("h"), Some(header.clone()));

        db.change_password("old", "new").expect("change");
        assert_ne!(db.header().expect("h"), Some(header));
        assert!(db.check_password("new").expect("check"));
        assert!(!db.check_password("old").expect("check"));
        // The open handle keeps working under the new key.
        let r = db.read().expect("r");
        assert_eq!(r.get(T::Notes, b"n").expect("g"), Some(b"note v2".to_vec()));
        drop(r);
        drop(db);

        assert!(matches!(
            Db::open(&path, "old"),
            Err(WalletError::WrongPassword)
        ));
        let mut db = Db::open(&path, "new").expect("open with the new password");
        let mut w = db.write().expect("w");
        assert_eq!(
            w.get(T::Meta, b"keys").expect("g"),
            Some(b"key material".to_vec())
        );
        assert_eq!(w.get(T::Tags, b"t").expect("g"), Some(b"public".to_vec()));
        // The sealed value in the undo journal was re-sealed too.
        w.rollback_to(2).expect("rollback");
        assert_eq!(w.get(T::Notes, b"n").expect("g"), Some(b"note v1".to_vec()));
        // A record that fails authentication aborts the change: nothing is written.
        w.tx.open_table(T::Channels.def())
            .expect("t")
            .insert(b"c".as_slice(), [0u8; 64].as_slice())
            .expect("insert");
        w.commit().expect("commit");
        let header = db.header().expect("h");
        assert!(matches!(
            db.change_password("new", "newer"),
            Err(WalletError::Corrupt(_))
        ));
        assert_eq!(db.header().expect("h"), header);
        assert!(db.check_password("new").expect("check"));
        drop(db);
        assert!(matches!(
            Db::open(&path, "newer"),
            Err(WalletError::WrongPassword)
        ));
        let db = Db::open(&path, "new").expect("still the old password");
        assert_eq!(
            db.read().expect("r").get(T::Meta, b"keys").expect("g"),
            Some(b"key material".to_vec())
        );
        // In-memory databases have no password.
        let mut mem = Db::in_memory().expect("mem");
        assert!(matches!(
            mem.check_password("x"),
            Err(WalletError::Invalid(_))
        ));
        assert!(matches!(
            mem.change_password("x", "y"),
            Err(WalletError::Invalid(_))
        ));
    }

    #[test]
    fn journal_entries_roundtrip_and_reject_garbage() {
        for old in [None, Some(&b"sealed"[..])] {
            let rec = JournalEntry::encode(T::Notes, b"key", old);
            let e = JournalEntry::parse(&rec).expect("parse");
            assert_eq!((e.table, e.key, e.old), (T::Notes, &b"key"[..], old));
        }
        let rec = JournalEntry::encode(T::Notes, b"key", None);
        assert!(JournalEntry::parse(&rec[..rec.len() - 1]).is_err());
        let mut bad_flag = rec.clone();
        *bad_flag.last_mut().expect("flag") = 2;
        assert!(JournalEntry::parse(&bad_flag).is_err());
        let mut huge = rec;
        huge[1..5].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(JournalEntry::parse(&huge).is_err());
        assert!(JournalEntry::parse(&[200]).is_err());
        assert!(JournalEntry::parse(&[]).is_err());
    }

    /// Fuzz regression (`fuzz/` target `wallet_file`, crash-a29e21a8): a wallet file whose
    /// persisted redb allocator state claims a region bitmap of `u32::MAX` entries made redb
    /// panic (slice index out of range in `bitmap.rs`) when the wallet was closed. Opening it
    /// must fail cleanly instead.
    #[test]
    fn corrupt_allocator_state_is_an_error_not_a_panic() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("w.redb");
        drop(Db::create(&path, "pw").expect("create"));
        let mut bytes = std::fs::read(&path).expect("read");
        // The serialized region allocator of a small file: a four-level `BtreeBitmap` (height 4,
        // level end offsets 0x20, 0x2c, 0x38, 0xbc); the last level's element count is at 0x38.
        let pattern: [u8; 20] = [
            4, 0, 0, 0, 0x20, 0, 0, 0, 0x2c, 0, 0, 0, 0x38, 0, 0, 0, 0xbc, 0, 0, 0,
        ];
        let at = bytes
            .windows(pattern.len())
            .position(|w| w == pattern)
            .expect("allocator state of redb 4.3 not found: re-check this regression after a redb upgrade");
        bytes[at + 0x38..at + 0x3c].copy_from_slice(&u32::MAX.to_le_bytes());
        std::fs::write(&path, &bytes).expect("write");
        // Precondition: plain redb panics on this file (on a copy: the close writes to it).
        let copy = dir.path().join("copy.redb");
        std::fs::write(&copy, &bytes).expect("write");
        let raw = catch_unwind(AssertUnwindSafe(|| drop(Database::open(&copy))));
        assert!(
            raw.is_err(),
            "redb no longer panics on this file: the guard in open_file may be obsolete"
        );
        let r = catch_unwind(AssertUnwindSafe(|| Db::open(&path, "pw").map(drop)));
        // Either an error or a repaired file, and no panic (neither in open nor on close).
        assert!(
            r.is_ok(),
            "Db::open or its close panicked on a corrupt file"
        );
    }
}
