//! File-backed offline inspection. The finalizer sees the same file after redb's
//! shutdown writes, but before its backend releases the exclusive lock.

use std::fmt;
use std::fs::File;
use std::io;
use std::ops::Bound;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use redb::backends::FileBackend;
use redb::{BackendError, Database, StorageBackend};

use super::{Result, Store, StoreError};

type Finalizer = Box<dyn FnOnce(&mut dyn io::Read, io::Result<()>) + Send>;

struct LockedReader<'a> {
    backend: &'a FileBackend,
    offset: u64,
    len: u64,
}

impl io::Read for LockedReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let len = usize::try_from(self.len.saturating_sub(self.offset)).unwrap_or(usize::MAX);
        let n = len.min(out.len());
        if n != 0 {
            self.backend.read(self.offset, &mut out[..n])?;
            self.offset += n as u64;
        }
        Ok(n)
    }
}

struct InspectFile {
    backend: FileBackend,
    finish: Mutex<Option<Finalizer>>,
    failed: AtomicBool,
    owned: AtomicBool,
}

impl fmt::Debug for InspectFile {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str("InspectFile")
    }
}

impl InspectFile {
    fn note<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if result.is_err() {
            self.failed.store(true, Ordering::Relaxed);
        }
        result
    }
}

impl StorageBackend for InspectFile {
    fn len(&self) -> io::Result<u64> {
        self.note(self.backend.len())
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.note(self.backend.read(offset, out))
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.note(self.backend.set_len(len))
    }

    fn sync_data(&self) -> io::Result<()> {
        self.note(self.backend.sync_data())
    }

    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.note(self.backend.write(offset, data))
    }

    fn try_lock_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> std::result::Result<bool, BackendError> {
        // The inspector uses redb's default exclusive writer, never an unlocked or
        // shared/multiprocess open. Fail closed if this filesystem cannot lock it.
        if !matches!(start, Bound::Unbounded | Bound::Included(0)) || end != Bound::Unbounded {
            return Err(BackendError::Unsupported);
        }
        match self.backend.try_lock_range(start, end) {
            Ok(acquired) => {
                self.owned.store(acquired, Ordering::Relaxed);
                Ok(acquired)
            }
            Err(BackendError::Unsupported) => {
                Err(io::Error::other("archive inspection needs an exclusive database lock").into())
            }
            Err(error) => Err(error),
        }
    }

    fn close(&self) -> io::Result<()> {
        if let Ok(mut finish) = self.finish.lock()
            && let Some(finish) = finish.take()
        {
            let mut reader = LockedReader {
                backend: &self.backend,
                offset: 0,
                len: 0,
            };
            let flushed =
                if !self.owned.load(Ordering::Relaxed) || self.failed.load(Ordering::Relaxed) {
                    Err(io::Error::other(
                        "archive file was not held and written successfully",
                    ))
                } else {
                    self.backend.sync_data().and_then(|()| {
                        reader.len = self.backend.len()?;
                        Ok(())
                    })
                };
            finish(&mut reader, flushed);
        }
        self.backend.close()
    }
}

impl Store {
    /// Open an existing nonempty file for offline checking. The finalizer receives
    /// that file and the flush outcome under the exclusive lock at close. Only
    /// publish an inspection result if the caller's independent checks succeeded.
    pub fn open_existing_for_inspection(
        file: File,
        finish: impl FnOnce(&mut dyn io::Read, io::Result<()>) + Send + 'static,
    ) -> Result<Self> {
        let meta = file.metadata().map_err(|e| StoreError::Db(e.to_string()))?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(StoreError::Db(
                "archive inspection needs an existing nonempty regular file".into(),
            ));
        }
        let db = Database::builder().create_with_backend(InspectFile {
            backend: FileBackend::new(file)?,
            finish: Mutex::new(Some(Box::new(finish))),
            failed: AtomicBool::new(false),
            owned: AtomicBool::new(false),
        })?;
        Self::from_database(db)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_finalizer_sees_stopped_bytes_under_the_exclusive_lock() {
        use std::fs::OpenOptions;
        use std::sync::mpsc;

        let dir = tempfile::tempdir().expect("directory");
        let path = dir.path().join("node.db");
        drop(Store::open(&path).expect("initial DB"));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("stopped DB");
        let competing = path.clone();
        let (finished, receipt) = mpsc::channel();
        let store = Store::open_existing_for_inspection(file, move |reader, flushed| {
            flushed.expect("flushed close");
            assert!(matches!(
                Database::open(&competing),
                Err(redb::DatabaseError::DatabaseAlreadyOpen)
            ));
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).expect("read stopped bytes");
            finished.send(bytes).expect("receipt reader");
        })
        .expect("open inspector");
        let batch = store.batch().expect("batch");
        batch
            .put_meta_value("inspection-test", b"final contents")
            .expect("stage");
        batch.commit().expect("commit");
        drop(store);
        assert_eq!(
            receipt.recv().expect("bytes at close"),
            std::fs::read(path).expect("stopped bytes")
        );
    }
}
