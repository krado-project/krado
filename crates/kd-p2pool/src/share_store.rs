//! Local P2Pool journal (D236). Compact dependency records carry payloads but are not
//! replayed into the fork table. Startup indexes offsets, not decoded share bodies.

use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::chain::ShareChain;
use crate::share::{Id, MAX_SHARE_BYTES, Share};

const V2_MAGIC: &[u8; 8] = b"XKDPS02\n";
const MAGIC: &[u8; 8] = b"XKDPS03\n";
const PUBLIC_MAGIC: &[u8; 8] = b"XKDPUB1\n";
const FORK: u8 = 0;
const UNCLE: u8 = 1;

#[derive(Clone, Copy, Debug)]
pub(super) struct Record {
    offset: u64,
    bytes: usize,
}

#[derive(Clone, Copy)]
struct CompactPrefix {
    fork_count: usize,
    incumbent: Option<Id>,
}

struct Journal {
    file: File,
    fork: Vec<Record>,
    by_id: HashMap<Id, Record>,
    compact: Option<CompactPrefix>,
}

/// Live offsets for retained full shares and their direct uncle dependencies only.
#[derive(Debug)]
pub(super) struct ShareStore {
    file: File,
    by_id: HashMap<Id, Record>,
    write_failed: bool,
    publication: Option<Publication>,
}

#[derive(Debug)]
struct Publication {
    file: File,
    ids: HashSet<Id>,
    write_failed: bool,
}

impl ShareStore {
    /// A write failure is latched until reopening: no later record may follow a torn one.
    pub(super) fn append(&mut self, share: &Share) -> io::Result<Option<Record>> {
        if self.write_failed {
            return Ok(None);
        }
        let result = (|| -> io::Result<Record> {
            self.file.seek(SeekFrom::End(0))?;
            let record = write_record(&mut self.file, FORK, share)?;
            self.file.sync_data()?;
            Ok(record)
        })();
        if result.is_err() {
            self.write_failed = true;
        }
        result.map(Some)
    }

    /// After the append, activate its offset only if the live graph still retains it.
    pub(super) fn retain(&mut self, chain: &ShareChain, id: Id, record: Option<Record>) {
        if let Some(record) = record
            && chain.has_uncle_facts(&id)
        {
            self.by_id.insert(id, record);
        }
        self.by_id.retain(|id, _| chain.has_uncle_facts(id));
        if let Some(publication) = self.publication.as_mut() {
            publication.ids.retain(|id| self.by_id.contains_key(id));
        }
    }

    pub(super) fn is_public(&self, id: &Id) -> bool {
        self.publication
            .as_ref()
            .is_some_and(|p| p.ids.contains(id))
    }

    /// Called only after a byte-equal foreign-zone echo of a retained dependency.
    pub(super) fn record_public(&mut self, id: &Id) -> io::Result<()> {
        let Some(publication) = self.publication.as_mut() else {
            return Ok(());
        };
        if publication.write_failed || !self.by_id.contains_key(id) || publication.ids.contains(id)
        {
            return Ok(());
        }
        let result = publication
            .file
            .write_all(id)
            .and_then(|()| publication.file.sync_data());
        if result.is_ok() {
            publication.ids.insert(*id);
        } else {
            publication.write_failed = true;
        }
        result
    }

    pub(super) fn lookup(&mut self, id: &Id) -> io::Result<Option<Share>> {
        lookup_record(&mut self.file, &self.by_id, id)
    }
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn current_path(dir: &Path) -> PathBuf {
    dir.join("shares-v2.dat")
}

fn read_part(file: &mut File, output: &mut [u8]) -> io::Result<bool> {
    match file.read_exact(output) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(e),
    }
}

fn decode(bytes: &[u8]) -> io::Result<Share> {
    Share::decode(bytes).map_err(|e| invalid(format!("share record: {e}")))
}

fn share_at(file: &mut File, record: Record) -> io::Result<Share> {
    file.seek(SeekFrom::Start(record.offset))?;
    let mut body = vec![0; record.bytes];
    file.read_exact(&mut body)?;
    decode(&body)
}

fn lookup_record(
    file: &mut File,
    index: &HashMap<Id, Record>,
    id: &Id,
) -> io::Result<Option<Share>> {
    let Some(record) = index.get(id).copied() else {
        return Ok(None);
    };
    let share = share_at(file, record)?;
    if share.id() != *id {
        return Err(invalid("share record does not match its index"));
    }
    Ok(Some(share))
}

impl Journal {
    fn read(mut file: File, versioned: bool) -> io::Result<Self> {
        let mut compact = None;
        if versioned {
            let mut magic = [0; MAGIC.len()];
            file.read_exact(&mut magic)?;
            if &magic == MAGIC {
                let mut count = [0; 8];
                file.read_exact(&mut count)?;
                let fork_count = usize::try_from(u64::from_le_bytes(count))
                    .map_err(|_| invalid("invalid compact fork count"))?;
                let mut flag = [0; 1];
                file.read_exact(&mut flag)?;
                let incumbent = match flag[0] {
                    0 => None,
                    1 => {
                        let mut id = [0; kd_core::field::ID_BYTES];
                        file.read_exact(&mut id)?;
                        Some(id)
                    }
                    _ => return Err(invalid("invalid compact incumbent flag")),
                };
                compact = Some(CompactPrefix {
                    fork_count,
                    incumbent,
                });
            } else if &magic != V2_MAGIC {
                return Err(invalid("unknown share journal version"));
            }
        }
        let mut fork = Vec::new();
        let mut by_id = HashMap::new();
        loop {
            let mut kind = [FORK];
            if versioned && !read_part(&mut file, &mut kind)? {
                break;
            }
            let mut length = [0; 4];
            if !read_part(&mut file, &mut length)? {
                break;
            }
            let bytes = u32::from_le_bytes(length) as usize;
            if !matches!(kind[0], FORK | UNCLE) || !(1..=MAX_SHARE_BYTES).contains(&bytes) {
                return Err(invalid("invalid share record kind or size"));
            }
            let offset = file.stream_position()?;
            let mut body = vec![0; bytes];
            if !read_part(&mut file, &mut body)? {
                break; // A torn final append never supplied a full retained share.
            }
            let id = decode(&body)?.id();
            let record = Record { offset, bytes };
            by_id.entry(id).or_insert(record);
            if kind[0] == FORK {
                fork.push(record);
            }
        }
        if compact.is_some_and(|p| p.fork_count > fork.len()) {
            return Err(invalid("truncated compacted share prefix"));
        }
        Ok(Self {
            file,
            fork,
            by_id,
            compact,
        })
    }

    fn lookup(&mut self, id: &Id) -> io::Result<Option<Share>> {
        lookup_record(&mut self.file, &self.by_id, id)
    }

    fn replay(&mut self, chain: &mut ShareChain) -> io::Result<()> {
        let count = self.compact.map_or(0, |p| p.fork_count);
        let (prefix, later) = self.fork.split_at(count);
        Self::replay_part(&mut self.file, &self.by_id, prefix, chain)?;
        if let Some(id) = self.compact.and_then(|p| p.incumbent) {
            chain.keep_compacted_incumbent(id);
        }
        Self::replay_part(&mut self.file, &self.by_id, later, chain)
    }

    fn replay_part(
        file: &mut File,
        by_id: &HashMap<Id, Record>,
        records: &[Record],
        chain: &mut ShareChain,
    ) -> io::Result<()> {
        for record in records {
            let share = share_at(file, *record)?;
            chain
                .check_journal_payload(&share)
                .map_err(|e| invalid(e.to_string()))?;
            if chain.contains(&share.id()) {
                continue;
            }
            // Injection comes only from the local, previously accepted journal. It
            // supplies/checks a direct dependency, never a parent or fork candidate.
            for id in &share.side.uncles {
                if !chain.has_uncle_facts(id)
                    && let Some(uncle) = lookup_record(file, by_id, id)?
                {
                    chain
                        .restore_uncle_facts(*id, &uncle)
                        .map_err(|e| invalid(e.to_string()))?;
                }
            }
            chain
                .insert_trusted(share)
                .map_err(|e| invalid(e.to_string()))?;
        }
        Ok(())
    }
}

fn open_local(path: &Path) -> io::Result<Option<File>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => File::open(path).map(Some),
        Ok(_) => Err(invalid("share journal is not a regular file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn source(dir: &Path) -> io::Result<Option<Journal>> {
    if let Some(file) = open_local(&current_path(dir))? {
        return Journal::read(file, true).map(Some);
    }
    open_local(&dir.join("shares.dat"))?
        .map(|file| Journal::read(file, false))
        .transpose()
}

pub(super) fn stage_file(dir: &Path, label: &str) -> io::Result<(PathBuf, File)> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce)
        .map_err(|_| io::Error::other("share journal staging randomness"))?;
    let path = dir.join(format!(".{label}-{}.tmp", hex::encode(nonce)));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(&path)?;
    Ok((path, file))
}

fn restore_publication(dir: &Path, by_id: &HashMap<Id, Record>) -> io::Result<Publication> {
    let path = dir.join("shares-public-v1.dat");
    let mut ids = HashSet::new();
    if let Some(mut old) = open_local(&path)? {
        let mut magic = [0; PUBLIC_MAGIC.len()];
        old.read_exact(&mut magic)?;
        if &magic != PUBLIC_MAGIC {
            return Err(invalid("unknown share publication record version"));
        }
        let mut id = [0; kd_core::field::ID_BYTES];
        while read_part(&mut old, &mut id)? {
            if by_id.contains_key(&id) {
                ids.insert(id);
            }
        }
    }
    // Compact away retired evidence and any torn final entry before the next append.
    let (temp, mut file) = stage_file(dir, "shares-public-v1")?;
    let written = (|| -> io::Result<()> {
        let mut sorted: Vec<_> = ids.iter().collect();
        sorted.sort_unstable();
        file.write_all(PUBLIC_MAGIC)?;
        for id in sorted {
            file.write_all(id)?;
        }
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, &path)
    })();
    if let Err(error) = written {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    let file = OpenOptions::new().append(true).open(path)?;
    Ok(Publication {
        file,
        ids,
        write_failed: false,
    })
}

fn write_record(file: &mut File, kind: u8, share: &Share) -> io::Result<Record> {
    let encoded = share.encode();
    let size = u32::try_from(encoded.len()).map_err(|_| invalid("oversized share record"))?;
    if !(1..=MAX_SHARE_BYTES).contains(&encoded.len()) {
        return Err(invalid("invalid share record size"));
    }
    file.write_all(&[kind])?;
    file.write_all(&size.to_le_bytes())?;
    let offset = file.stream_position()?;
    file.write_all(&encoded)?;
    Ok(Record {
        offset,
        bytes: encoded.len(),
    })
}

/// Replay checked local data and replace one complete generation. The legacy file is never
/// written, and an invalid versioned file is not a request to fall back to stale legacy data.
pub(super) fn restore(dir: &Path, chain: &mut ShareChain) -> io::Result<ShareStore> {
    let mut source = source(dir)?;
    if let Some(old) = source.as_mut() {
        old.replay(chain)?;
    }
    let (temp, mut file) = stage_file(dir, "shares-v2")?;
    let replaced = (|| -> io::Result<HashMap<Id, Record>> {
        let mut index = HashMap::new();
        let fork = chain.ids_by_height();
        let count = u64::try_from(fork.len()).map_err(|_| invalid("invalid compact fork count"))?;
        file.write_all(MAGIC)?;
        file.write_all(&count.to_le_bytes())?;
        match chain.tip() {
            Some(incumbent) => {
                file.write_all(&[1])?;
                file.write_all(&incumbent.id)?;
            }
            None => file.write_all(&[0])?,
        }
        for id in fork {
            let share = chain
                .share(&id)
                .ok_or_else(|| invalid("missing retained full share"))?;
            index.insert(id, write_record(&mut file, FORK, share)?);
        }
        for id in chain.retained_uncle_ids() {
            let old = source
                .as_mut()
                .ok_or_else(|| invalid("missing dependency journal"))?;
            let share = old
                .lookup(&id)?
                .ok_or_else(|| invalid("missing retained uncle payload"))?;
            if !chain.matches_retained_uncle(&id, &share) {
                return Err(invalid("uncle payload differs from the retained facts"));
            }
            index.insert(id, write_record(&mut file, UNCLE, &share)?);
        }
        file.sync_all()?;
        drop(file);
        drop(source);
        std::fs::rename(&temp, current_path(dir))?;
        Ok(index)
    })();
    let by_id = match replaced {
        Ok(index) => index,
        Err(error) => {
            let _ = std::fs::remove_file(&temp);
            return Err(error);
        }
    };
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    let file = OpenOptions::new()
        .read(true)
        .append(true)
        .open(current_path(dir))?;
    let publication = match restore_publication(dir, &by_id) {
        Ok(publication) => Some(publication),
        Err(error) => {
            tracing::warn!(%error, "uncle publication record unavailable; archive is home-zone only");
            None
        }
    };
    Ok(ShareStore {
        file,
        by_id,
        write_failed: false,
        publication,
    })
}
