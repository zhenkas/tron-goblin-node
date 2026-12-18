//! A [`KvSource`](tron_chainbase::KvSource) backed by a java-tron LevelDB
//! store, read with the pure-Rust `rusty-leveldb`.
//!
//! java-tron writes its LevelDB stores with the native Google LevelDB C++
//! library (leveldbjni) — the standard on-disk LevelDB format — so any
//! conforming reader works. `rusty-leveldb` is used because it is pure
//! Rust (no C/JNI), reads that format directly, and lets us register a
//! comparator under an arbitrary *name* so the one store java writes with
//! a custom key comparator (`market_pair_price_to_order`) opens and
//! iterates correctly.
//!
//! ## Comparator handling
//!
//! LevelDB records the comparator name in its MANIFEST and (in the
//! reference implementation) refuses to open a store whose configured
//! comparator name differs. For a key-by-key *copy* the iteration ORDER is
//! irrelevant — the destination RocksDB re-sorts on insert — but the
//! reader still has to (a) satisfy the name check and (b) order its
//! internal multi-SST merge with a comparator that agrees with how the
//! on-disk keys are sorted, or the merge could surface keys out of order /
//! incompletely. So for `market_pair_price_to_order` we register a
//! comparator whose `id()` is java's `"MarketOrderPriceComparator"` and
//! whose `cmp()` reproduces java's price ordering byte-for-byte (reusing
//! `tron_chainbase::market_order_price_comparator`). Every other store
//! uses the default bytewise comparator, matching java.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use rusty_leveldb::env::{Env, FileLock, Logger, RandomAccess};
use rusty_leveldb::{Cmp, DefaultCmp, LdbIterator, Options, PosixDiskEnv, Status, DB};
use tron_chainbase::{KvSource, VisitError};

/// A `rusty_leveldb::Cmp` that delegates ordering to a plain
/// `fn(&[u8], &[u8]) -> Ordering` and reports a fixed comparator name.
/// Used to mirror java-tron's custom market-order comparator (name +
/// ordering) so the LevelDB store opens and its multi-SST merge is exact.
struct NamedCmp {
    name: &'static str,
    cmp: fn(&[u8], &[u8]) -> Ordering,
}

impl Cmp for NamedCmp {
    fn cmp(&self, a: &[u8], b: &[u8]) -> Ordering {
        (self.cmp)(a, b)
    }

    fn id(&self) -> &'static str {
        self.name
    }

    // `find_shortest_sep` / `find_short_succ` are used only when *writing*
    // SSTs (table building / compaction). This reader never writes, so the
    // exact java semantics don't matter — but we mirror java-tron's custom
    // comparator, which returns an empty separator/successor, to be safe.
    fn find_shortest_sep(&self, _from: &[u8], _to: &[u8]) -> Vec<u8> {
        Vec::new()
    }

    fn find_short_succ(&self, _key: &[u8]) -> Vec<u8> {
        Vec::new()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LevelDbError {
    #[error("open leveldb store {store} at {path}: {source}")]
    Open {
        store: String,
        path: String,
        #[source]
        source: rusty_leveldb::Status,
    },
    #[error("leveldb iterate store {store}: {source}")]
    Iterate {
        store: String,
        #[source]
        source: rusty_leveldb::Status,
    },
    #[error("leveldb store {store} was not read in full: {detail}")]
    Incomplete { store: String, detail: String },
}

/// Build read-only `rusty-leveldb` options for `store_name`, registering
/// the custom market comparator (matching java's name + ordering) for the
/// one store that needs it.
///
/// `create_if_missing = false` so a missing/​non-LevelDB directory errors
/// rather than being silently (re)created as an empty LevelDB. `reuse_logs`
/// is left at its default — we only read, and the open replays the WAL
/// into a fresh in-memory memtable, which is what we want (the snapshot's
/// last writes that never reached an SST are included in the copy).
fn options_for(store_name: &str) -> Options {
    let mut opt = Options::default();
    opt.create_if_missing = false;
    opt.paranoid_checks = true;
    if let Some((cmp_name, cmp_fn)) = tron_chainbase::comparator_for_store(store_name) {
        opt.cmp = Rc::new(Box::new(NamedCmp {
            name: cmp_name,
            cmp: cmp_fn,
        }));
    } else {
        // Explicit default — bytewise, name "leveldb.BytewiseComparator",
        // which is what java writes for every other store.
        opt.cmp = Rc::new(Box::new(DefaultCmp));
    }
    opt
}

/// A LevelDB store opened for reading, exposed as a [`KvSource`] so the
/// shared chainbase streaming helper can copy it into RocksDB.
pub struct LevelDbSource {
    store_name: String,
    db: DB,
    /// The first table file the reader failed to open, size or read.
    table_failure: TableFailure,
}

/// Where [`WatchedEnv`] leaves the first failure on a table file.
type TableFailure = Rc<RefCell<Option<String>>>;

/// How many tables the reader keeps open at once. A java-tron store can hold
/// well over a thousand table files (the Nile `proposal` store of 2026-12-16
/// has about 1200) while a process usually may open 1024 files, so the reader
/// must not try to keep them all open.
const MAX_OPEN_TABLES: usize = 128;

fn is_table(path: &Path) -> bool {
    matches!(path.extension().and_then(|e| e.to_str()), Some("ldb" | "sst"))
}

/// The file access layer handed to `rusty-leveldb`. It does two things the
/// plain disk layer does not.
///
/// It finds java's tables: java-tron's LevelDB (leveldbjni, LevelDB 1.8) names
/// its table files `NNNNNN.sst`; later LevelDB writes `NNNNNN.ldb` and still
/// reads `.sst`, while `rusty-leveldb` asks for `.ldb` only. A request for a
/// missing `.ldb` is answered from the `.sst` of the same number.
///
/// It remembers failures: `rusty-leveldb`'s iterators end a level quietly when
/// a table cannot be opened, so a store would convert "successfully" with rows
/// missing. Every failed open, size or read of a table file is recorded here
/// and [`LevelDbSource`] refuses to report such a copy as complete.
struct WatchedEnv {
    disk: PosixDiskEnv,
    failure: TableFailure,
}

fn note_failure(failure: &TableFailure, what: &str, path: &Path, status: &Status) {
    let mut slot = failure.borrow_mut();
    if slot.is_none() {
        *slot = Some(format!("{what} {}: {status}", path.display()));
    }
}

impl WatchedEnv {
    fn table_path(&self, path: &Path) -> PathBuf {
        if path.extension().and_then(|e| e.to_str()) == Some("ldb") && !path.exists() {
            let java_name = path.with_extension("sst");
            if java_name.exists() {
                return java_name;
            }
        }
        path.to_path_buf()
    }
}

struct WatchedFile {
    file: Box<dyn RandomAccess>,
    path: PathBuf,
    failure: TableFailure,
}

impl RandomAccess for WatchedFile {
    fn read_at(&self, off: usize, dst: &mut [u8]) -> rusty_leveldb::Result<usize> {
        let read = self.file.read_at(off, dst);
        if let Err(status) = &read {
            note_failure(&self.failure, "read", &self.path, status);
        }
        read
    }
}

impl Env for WatchedEnv {
    fn open_sequential_file(&self, p: &Path) -> rusty_leveldb::Result<Box<dyn Read>> {
        self.disk.open_sequential_file(p)
    }

    fn open_random_access_file(&self, p: &Path) -> rusty_leveldb::Result<Box<dyn RandomAccess>> {
        let path = self.table_path(p);
        match self.disk.open_random_access_file(&path) {
            Ok(file) => Ok(Box::new(WatchedFile {
                file,
                path,
                failure: self.failure.clone(),
            })),
            Err(status) => {
                note_failure(&self.failure, "open", &path, &status);
                Err(status)
            }
        }
    }

    fn open_writable_file(&self, p: &Path) -> rusty_leveldb::Result<Box<dyn Write>> {
        self.disk.open_writable_file(p)
    }

    fn open_appendable_file(&self, p: &Path) -> rusty_leveldb::Result<Box<dyn Write>> {
        self.disk.open_appendable_file(p)
    }

    fn exists(&self, p: &Path) -> rusty_leveldb::Result<bool> {
        self.disk.exists(&self.table_path(p))
    }

    fn children(&self, p: &Path) -> rusty_leveldb::Result<Vec<PathBuf>> {
        self.disk.children(p)
    }

    fn size_of(&self, p: &Path) -> rusty_leveldb::Result<usize> {
        let path = self.table_path(p);
        let size = self.disk.size_of(&path);
        if let Err(status) = &size {
            if is_table(&path) {
                note_failure(&self.failure, "size", &path, status);
            }
        }
        size
    }

    fn delete(&self, p: &Path) -> rusty_leveldb::Result<()> {
        self.disk.delete(p)
    }

    fn mkdir(&self, p: &Path) -> rusty_leveldb::Result<()> {
        self.disk.mkdir(p)
    }

    fn rmdir(&self, p: &Path) -> rusty_leveldb::Result<()> {
        self.disk.rmdir(p)
    }

    fn rename(&self, from: &Path, to: &Path) -> rusty_leveldb::Result<()> {
        self.disk.rename(from, to)
    }

    fn lock(&self, p: &Path) -> rusty_leveldb::Result<FileLock> {
        self.disk.lock(p)
    }

    fn unlock(&self, l: FileLock) -> rusty_leveldb::Result<()> {
        self.disk.unlock(l)
    }

    fn new_logger(&self, p: &Path) -> rusty_leveldb::Result<Logger> {
        self.disk.new_logger(p)
    }

    fn micros(&self) -> u64 {
        self.disk.micros()
    }

    fn sleep_for(&self, micros: u32) {
        self.disk.sleep_for(micros)
    }
}

impl LevelDbSource {
    /// Open the LevelDB store directory at `path` read-only.
    pub fn open(path: &Path, store_name: &str) -> Result<Self, LevelDbError> {
        let table_failure: TableFailure = Rc::new(RefCell::new(None));
        let mut options = options_for(store_name);
        options.max_open_files = MAX_OPEN_TABLES;
        options.env = Rc::new(Box::new(WatchedEnv {
            disk: PosixDiskEnv::new(),
            failure: table_failure.clone(),
        }));
        let db = DB::open(path, options).map_err(|source| LevelDbError::Open {
            store: store_name.to_string(),
            path: path.display().to_string(),
            source,
        })?;
        Ok(Self {
            store_name: store_name.to_string(),
            db,
            table_failure,
        })
    }

    fn check_tables_read(&self) -> Result<(), LevelDbError> {
        match self.table_failure.borrow().as_ref() {
            Some(detail) => Err(LevelDbError::Incomplete {
                store: self.store_name.clone(),
                detail: detail.clone(),
            }),
            None => Ok(()),
        }
    }
}

impl KvSource for LevelDbSource {
    fn for_each_kv(
        &mut self,
        f: &mut dyn FnMut(&[u8], &[u8]) -> Result<(), VisitError>,
    ) -> Result<(), VisitError> {
        let mut iter = self.db.new_iter().map_err(|source| LevelDbError::Iterate {
            store: self.store_name.clone(),
            source,
        })?;
        // A fresh iterator is positioned *before* the first element.
        // `LdbIterator::next` advances then reads, so it yields the first
        // element on the first call — do NOT `seek_to_first()` first, which
        // would advance onto the first element and then `next()` would skip
        // it (rusty-leveldb's `next` = advance-then-current).
        //
        // `next` yields owned `(Vec<u8>, Vec<u8>)`; we hand the borrowed
        // slices to `f`, which copies what it needs into the write batch, so
        // each per-entry Vec lives only across one call.
        while let Some((k, v)) = iter.next() {
            f(&k, &v)?;
        }
        // The iterator ends the same way on the last row and on a table it
        // could not read; only the file layer knows which it was.
        self.check_tables_read()?;
        Ok(())
    }
}

/// Best-effort detection of whether `dir` is a LevelDB store directory.
///
/// A LevelDB store always has a `CURRENT` file pointing at its MANIFEST.
/// RocksDB stores have `CURRENT` too, so this is not a LevelDB-vs-RocksDB
/// discriminator on its own — that is what java-tron's `engine.properties`
/// marker is for (see [`crate::manifest`]). What this rules out is a plain
/// data directory (no `CURRENT`) that happens to sit alongside the stores.
pub fn looks_like_leveldb_store(dir: &Path) -> bool {
    dir.join("CURRENT").is_file()
}
