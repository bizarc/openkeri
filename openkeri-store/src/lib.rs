//! A database behind the storage trait of `openkeri`: every table of a
//! party's state in one file, written in transactions.
//!
//! [`File`] is an `openkeri::store::Store`. A batch of changes is one
//! transaction: all of it is in the file, or none of it. The file is a
//! [redb](https://docs.rs/redb) database.
//!
//! ```no_run
//! use openkeri::kel::Log;
//! use openkeri::store::Stored;
//! use openkeri_store::File;
//!
//! # fn main() -> openkeri::Result<()> {
//! let file = File::open("party.redb")?;
//! // Every stored event is verified again as the log opens.
//! let mut log = Stored::open(file, |store| Log::open(store))?;
//! // log.update(|log| log.process(message))? writes what the message changed.
//! # Ok(())
//! # }
//! ```
//!
//! Several state holders share one file through clones of the [`File`],
//! each under a scope of its own (`openkeri::store::Scoped`) where their
//! tables would otherwise meet.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use openkeri::store::{Change, Store};
use openkeri::{Error, Result};
use redb::{Builder, Database, ReadableDatabase, ReadableTable, TableDefinition, TableError};

fn failed(what: &str, error: impl std::fmt::Display) -> Error {
    Error(format!("the store could not {what}: {error}"))
}

fn table(name: &str) -> TableDefinition<'_, &'static [u8], &'static [u8]> {
    TableDefinition::new(name)
}

/// The table where the file keeps its own record: its identifier and its count of commits.
const OWN: &str = "openkeri-store";

/// How many bytes of its file a store keeps in memory: the pages read or written last. The
/// operating system keeps the file's pages too, so a page not here is seldom read from the disk.
const PAGES: usize = 8 * 1024 * 1024;

/// A store in one file. A clone is the same file.
#[derive(Clone)]
pub struct File {
    path: PathBuf,
    database: Arc<Database>,
    /// The seal beside the file, held while a write commits and seals.
    seal: Arc<Mutex<Held>>,
}

/// The seal of an open store, with its file held open: each commit writes the count over the one
/// before, in place.
struct Held {
    seal: Seal,
    file: std::fs::File,
    /// How long the seal in the file is.
    length: usize,
}

impl Held {
    fn open(seal: Seal) -> Result<Self> {
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&seal.path)
            .map_err(|e| failed("open its seal", e))?;
        let length = seal.text().len();
        Ok(Self { seal, file, length })
    }

    /// Writes the seal in place, in one sector of the disk. It is not synced: the count is kept
    /// when the process is killed, and a power cut can only leave the count behind the store's,
    /// which the next open takes and brings up. Where the count has one digit more, the file
    /// would grow, and a power cut could keep the digits and lose the length: the seal is then
    /// made again whole.
    fn write(&mut self) -> Result<()> {
        use std::io::{Seek, SeekFrom, Write};
        if self.seal.text().len() != self.length {
            self.seal.make()?;
            *self = Self::open(self.seal.clone())?;
            return Ok(());
        }
        self.file
            .seek(SeekFrom::Start(0))
            .and_then(|_| self.file.write_all(self.seal.text().as_bytes()))
            .map_err(|e| failed("write its seal", e))
    }
}

impl Drop for Held {
    /// A store that is closed leaves its seal synced.
    fn drop(&mut self) {
        let _ = self.file.sync_all();
    }
}

impl std::fmt::Debug for File {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("File")
    }
}

/// What the seal beside a store holds: the store's identifier, and how many commits it had
/// when it was last sealed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seal {
    path: PathBuf,
    id: String,
    commits: u64,
}

const SEAL_HEADING: &str = "openkeri-store seal 1";

/// A path beside `path`, its name with `suffix` added.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(suffix);
    path.with_file_name(name)
}

/// The seal of the store at `path`: the name with `.seal` added.
pub fn seal_path(path: impl AsRef<Path>) -> PathBuf {
    beside(path.as_ref(), ".seal")
}

/// Syncs the directory that holds `path`, so that a file moved into it is kept.
fn sync_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(directory) = path.parent() {
        let directory = match directory.as_os_str().is_empty() {
            true => Path::new("."),
            false => directory,
        };
        std::fs::File::open(directory)
            .and_then(|d| d.sync_all())
            .map_err(|e| failed("keep a file it moved", e))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// A new identifier for a store: not a secret, only different from every other store's.
fn new_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    (0..2u8)
        .map(|part| {
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            hasher.write_u128(now);
            hasher.write_u32(std::process::id());
            hasher.write_u8(part);
            format!("{:016x}", hasher.finish())
        })
        .collect()
}

impl Seal {
    /// Reads the seal at `path`: `None` where there is no file there.
    fn read(path: &Path) -> Result<Option<Self>> {
        let text = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(failed("read its seal", e)),
        };
        let malformed = || {
            Error(format!(
                "the seal {} is not one this crate wrote: the store is not opened",
                path.display()
            ))
        };
        let text = String::from_utf8(text).map_err(|_| malformed())?;
        let lines: Vec<&str> = text.split('\n').collect();
        let [SEAL_HEADING, id, commits, ""] = lines.as_slice() else {
            return Err(malformed());
        };
        let id = id.strip_prefix("id ").ok_or_else(malformed)?;
        let commits = commits.strip_prefix("commits ").ok_or_else(malformed)?;
        let well_formed = id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit());
        let commits = match commits.parse::<u64>() {
            Ok(n) if well_formed && commits == n.to_string() => n,
            _ => return Err(malformed()),
        };
        Ok(Some(Self {
            path: path.to_path_buf(),
            id: id.to_string(),
            commits,
        }))
    }

    /// The seal as its file holds it, as openkeri-store 0.10.0 writes it too.
    fn text(&self) -> String {
        format!("{SEAL_HEADING}\nid {}\ncommits {}\n", self.id, self.commits)
    }

    /// Makes the seal's file whole: to a file beside it, synced, then moved into its place, and the
    /// directory synced. A crash leaves the seal before or the seal after, never a torn one; and
    /// once this returns, the seal is kept.
    fn make(&self) -> Result<()> {
        let new = beside(&self.path, ".new");
        let mut file = std::fs::File::create(&new).map_err(|e| failed("write its seal", e))?;
        std::io::Write::write_all(&mut file, self.text().as_bytes())
            .and_then(|()| file.sync_all())
            .map_err(|e| failed("write its seal", e))?;
        drop(file);
        std::fs::rename(&new, &self.path).map_err(|e| failed("move its seal into place", e))?;
        sync_directory(&self.path)
    }
}

/// The store's own record, as the file holds it: its identifier and its count of commits.
/// `None` for a file made before stores were sealed.
fn own_record(database: &Database) -> Result<Option<(String, u64)>> {
    let read = database
        .begin_read()
        .map_err(|e| failed("begin a read", e))?;
    let held = match read.open_table(table(OWN)) {
        Ok(held) => held,
        Err(TableError::TableDoesNotExist(_)) => return Ok(None),
        Err(e) => return Err(failed("open a table", e)),
    };
    let get = |key: &[u8]| -> Result<Option<Vec<u8>>> {
        Ok(held
            .get(key)
            .map_err(|e| failed("read a key", e))?
            .map(|v| v.value().to_vec()))
    };
    let (Some(id), Some(commits)) = (get(b"id")?, get(b"commits")?) else {
        return Err(Error("the store's own record is incomplete".into()));
    };
    let id =
        String::from_utf8(id).map_err(|_| Error("the store's identifier is not text".into()))?;
    let commits: [u8; 8] = commits
        .try_into()
        .map_err(|_| Error("the store's count of commits is not 8 bytes".into()))?;
    Ok(Some((id, u64::from_be_bytes(commits))))
}

/// Writes the store's own record in a commit of its own.
fn write_own_record(database: &Database, id: &str, commits: u64) -> Result<()> {
    let write = database
        .begin_write()
        .map_err(|e| failed("begin a write", e))?;
    {
        let mut held = write
            .open_table(table(OWN))
            .map_err(|e| failed("open a table", e))?;
        held.insert(b"id".as_slice(), id.as_bytes())
            .map_err(|e| failed("write a key", e))?;
        held.insert(b"commits".as_slice(), commits.to_be_bytes().as_slice())
            .map_err(|e| failed("write a key", e))?;
    }
    write.commit().map_err(|e| failed("commit a write", e))
}

/// Makes a new store at `path`: made under another name, with its own record and its seal at
/// no commits, then moved into place whole. redb makes a new database in an empty file, and a
/// store that was cut to nothing would otherwise open as a new one, with everything it held
/// forgotten.
fn make(path: &Path) -> Result<()> {
    let new = beside(path, ".new");
    // What a process that stopped while it made the store left: never a store yet.
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(failed("remove an unfinished new file", e))
        }
        _ => {}
    }
    let id = new_id();
    {
        let database = Builder::new()
            .set_cache_size(PAGES)
            .create(&new)
            .map_err(|e| failed("make its file", e))?;
        write_own_record(&database, &id, 0)?;
    }
    Seal {
        path: seal_path(path),
        id,
        commits: 0,
    }
    .make()?;
    std::fs::rename(&new, path).map_err(|e| failed("move its new file into place", e))?;
    sync_directory(path)
}

fn open_database(path: &Path) -> Result<Database> {
    Builder::new()
        .set_cache_size(PAGES)
        .set_check_integrity_on_open(true)
        .open(path)
        .map_err(|e| failed("open its file", e))
}

impl File {
    /// Opens the file at `path`, and makes it where there is none. One process holds a file at
    /// a time: a second open of the same file fails while the first is held.
    ///
    /// A new store is made beside the path, under the name with `.new` added, and moved to the
    /// path once it is whole. A file at the path is so always a store that was made whole, and
    /// an empty one, or one cut short, is refused rather than made again.
    ///
    /// Every open checks the whole file: the checksum of every page, and the allocator state. A
    /// file altered since it was last written here is refused with an error; without the check,
    /// redb may panic on such a file. The check reads the whole file, so a large store opens
    /// more slowly.
    ///
    /// **The seal.** An older state of the file is a sound file, and nothing inside it tells it
    /// from the latest: a whole older copy put in its place, or a file its writer did not close
    /// whose latest commit was damaged since, which redb takes for one a crash tore, and opens at
    /// the commit before. So the store counts its
    /// commits, in the file, in the transaction of each commit, and keeps the count in a seal
    /// beside it ([`seal_path`]: the name with `.seal` added), written after each commit and
    /// before the write returns. On open:
    ///
    /// - the file's count equal to the seal's: it opens;
    /// - more than the seal's: a crash came between a commit and its seal, or a power cut lost
    ///   the seal's last writes; it opens, and the seal is brought up to it. Nothing the seal
    ///   counted is missing;
    /// - fewer than the seal's: the file was rolled back, and it is refused;
    /// - no seal, a seal of another store, or one this crate did not write: refused;
    /// - a file made before stores were sealed: refused, until it is sealed once ([`File::seal`]).
    ///
    /// Where there is no file but a seal past its first commit, the store was removed, and it is
    /// not made again: that would forget all it held. Remove the seal to start a new store.
    ///
    /// What stays out of reach: an older copy of both the file and its seal, put back together,
    /// is a sound store and seal of an earlier state, and it opens. That takes a record kept
    /// somewhere else again, such as another host. And the seal is synced when the store is made,
    /// opened and closed, not at each commit: after a power cut, and not after a killed process,
    /// it may be behind, and a rollback of the commits it lost is not seen.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let sealed = Seal::read(&seal_path(path))?;
        if !path.exists() {
            if let Some(seal) = sealed.as_ref().filter(|seal| seal.commits > 0) {
                return Err(Error(format!(
                    "there is no store at {}, but its seal is there, after {} commits: the \
                     store was removed. It is not made again, which would forget what it held; \
                     remove the seal to start a new one",
                    path.display(),
                    seal.commits
                )));
            }
            make(path)?;
            return Self::open(path);
        }
        let database = open_database(path)?;
        let Some((id, commits)) = own_record(&database)? else {
            return Err(Error(format!(
                "the store {} was made before stores were sealed. Seal it once, while it is the \
                 latest copy: `openkeri-serve seal <configuration>`, `openkeri seal`, or \
                 openkeri_store::File::seal",
                path.display()
            )));
        };
        let Some(seal) = sealed else {
            return Err(Error(format!(
                "the store {} has no seal beside it ({}), so it cannot be shown to be the \
                 latest copy. Where it is, seal it again: `openkeri-serve seal <configuration>`, \
                 `openkeri seal`, or openkeri_store::File::seal",
                path.display(),
                seal_path(path).display()
            )));
        };
        if seal.id != id {
            return Err(Error(format!(
                "the seal {} is another store's: the store is not opened",
                seal.path.display()
            )));
        }
        if commits < seal.commits {
            return Err(Error(format!(
                "the store {} was rolled back: it holds {commits} commits and its seal says {}. \
                 It is an older copy, and serving it would forget what was taken since",
                path.display(),
                seal.commits
            )));
        }
        let mut held = Held::open(seal)?;
        if commits > held.seal.commits {
            held.seal.commits = commits;
            held.write()?;
            held.file
                .sync_all()
                .map_err(|e| failed("sync its seal", e))?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            database: Arc::new(database),
            seal: Arc::new(Mutex::new(held)),
        })
    }

    /// Seals the store at `path` as it is, and gives its count of commits. For a store made
    /// before stores were sealed, which gets its own record first, and for a copy put back on
    /// purpose, whose seal it replaces. It takes the file as the latest: seal only a copy known
    /// to be the latest, never one that a seal refused without a known reason. The store must
    /// not be open elsewhere.
    pub fn seal(path: impl AsRef<Path>) -> Result<u64> {
        let path = path.as_ref();
        let database = open_database(path)?;
        let (id, commits) = match own_record(&database)? {
            Some(record) => record,
            None => {
                let id = new_id();
                write_own_record(&database, &id, 0)?;
                (id, 0)
            }
        };
        Seal {
            path: seal_path(path),
            id,
            commits,
        }
        .make()?;
        Ok(commits)
    }

    /// Whether the store still reads and is still in its place: its own record reads back and
    /// says as many commits as its seal, and the file and the seal are where they were opened.
    /// It is what a health check asks: a few pages are read, however large the store is, so it
    /// says nothing of the records, each of which is checked when it is read. It waits for a
    /// write that is being made.
    pub fn check(&self) -> Result<()> {
        let held = self.seal.lock().map_err(|_| {
            Error("the store's seal was left broken by a writer that failed".into())
        })?;
        let Some((id, commits)) = own_record(&self.database)? else {
            return Err(Error("the store's own record is gone".into()));
        };
        if (&id, commits) != (&held.seal.id, held.seal.commits) {
            return Err(Error(format!(
                "the store holds {commits} commits and its seal says {}",
                held.seal.commits
            )));
        }
        // A file removed while it is open goes on being written, and is lost when it is closed.
        for path in [&self.path, &held.seal.path] {
            std::fs::metadata(path).map_err(|e| failed(&format!("find {}", path.display()), e))?;
        }
        Ok(())
    }

    /// The names of the tables the file holds, apart from its own record.
    pub fn tables(&self) -> Result<Vec<String>> {
        let read = self
            .database
            .begin_read()
            .map_err(|e| failed("begin a read", e))?;
        let mut names: Vec<String> = read
            .list_tables()
            .map_err(|e| failed("list its tables", e))?
            .map(|handle| {
                use redb::TableHandle;
                handle.name().to_string()
            })
            .filter(|name| name != OWN)
            .collect();
        names.sort();
        Ok(names)
    }
}

impl Store for File {
    fn get(&self, name: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let read = self
            .database
            .begin_read()
            .map_err(|e| failed("begin a read", e))?;
        let held = match read.open_table(table(name)) {
            Ok(held) => held,
            Err(TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(e) => return Err(failed("open a table", e)),
        };
        let found = held.get(key).map_err(|e| failed("read a key", e))?;
        Ok(found.map(|value| value.value().to_vec()))
    }

    fn range(&self, name: &str, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let read = self
            .database
            .begin_read()
            .map_err(|e| failed("begin a read", e))?;
        let held = match read.open_table(table(name)) {
            Ok(held) => held,
            Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(failed("open a table", e)),
        };
        let mut out = Vec::new();
        for entry in held
            .range(prefix..)
            .map_err(|e| failed("read a range", e))?
        {
            let (key, value) = entry.map_err(|e| failed("read a range", e))?;
            if !key.value().starts_with(prefix) {
                break;
            }
            out.push((key.value().to_vec(), value.value().to_vec()));
        }
        Ok(out)
    }

    fn page(&self, name: &str, from: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let read = self
            .database
            .begin_read()
            .map_err(|e| failed("begin a read", e))?;
        let held = match read.open_table(table(name)) {
            Ok(held) => held,
            Err(TableError::TableDoesNotExist(_)) => return Ok(Vec::new()),
            Err(e) => return Err(failed("open a table", e)),
        };
        let mut out = Vec::new();
        for entry in held
            .range(from..)
            .map_err(|e| failed("read a range", e))?
            .take(limit)
        {
            let (key, value) = entry.map_err(|e| failed("read a range", e))?;
            out.push((key.value().to_vec(), value.value().to_vec()));
        }
        Ok(out)
    }

    fn apply(&mut self, changes: &[Change]) -> Result<()> {
        // One write at a time commits and seals, so that the seal only moves forward.
        let mut held = self.seal.lock().map_err(|_| {
            Error("the store's seal was left broken by a writer that failed".into())
        })?;
        let write = self
            .database
            .begin_write()
            .map_err(|e| failed("begin a write", e))?;
        // A transaction dropped before its commit leaves the file as it was.
        for change in changes {
            let (name, key) = match change {
                Change::Put { table, key, .. } | Change::Delete { table, key } => (table, key),
            };
            let mut held = write
                .open_table(table(name))
                .map_err(|e| failed("open a table", e))?;
            match change {
                Change::Put { value, .. } => held
                    .insert(key.as_slice(), value.as_slice())
                    .map(|_| ())
                    .map_err(|e| failed("write a key", e))?,
                Change::Delete { .. } => held
                    .remove(key.as_slice())
                    .map(|_| ())
                    .map_err(|e| failed("remove a key", e))?,
            }
        }
        // The count of commits, in the same transaction: the file's own word on how far it is.
        let commits = held.seal.commits + 1;
        {
            let mut own = write
                .open_table(table(OWN))
                .map_err(|e| failed("open a table", e))?;
            own.insert(b"commits".as_slice(), commits.to_be_bytes().as_slice())
                .map_err(|e| failed("count a commit", e))?;
        }
        write.commit().map_err(|e| failed("commit a write", e))?;
        // Sealed before the write returns, so that a store damaged or put back after its process
        // was killed is found to be behind. Where the seal cannot be written, the error goes back
        // and the store is ahead of its seal, which the next open takes.
        held.seal.commits = commits;
        held.write()
    }
}
