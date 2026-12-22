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

use std::path::Path;
use std::sync::Arc;

use openkeri::store::{Change, Store};
use openkeri::{Error, Result};
use redb::{Builder, Database, ReadableDatabase, ReadableTable, TableDefinition, TableError};

fn failed(what: &str, error: impl std::fmt::Display) -> Error {
    Error(format!("the store could not {what}: {error}"))
}

fn table(name: &str) -> TableDefinition<'_, &'static [u8], &'static [u8]> {
    TableDefinition::new(name)
}

/// A store in one file. A clone is the same file.
#[derive(Clone)]
pub struct File {
    database: Arc<Database>,
}

impl std::fmt::Debug for File {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("File")
    }
}

/// Makes a new store at `path`: made under another name, then moved into place whole. redb
/// makes a new database in an empty file, and a store that was cut to nothing would otherwise
/// open as a new one, with everything it held forgotten.
fn make(path: &Path) -> Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".new");
    let new = path.with_file_name(name);
    // What a process that stopped while it made the store left: never a store yet.
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(failed("remove an unfinished new file", e))
        }
        _ => {}
    }
    drop(
        Builder::new()
            .create(&new)
            .map_err(|e| failed("make its file", e))?,
    );
    std::fs::rename(&new, path).map_err(|e| failed("move its new file into place", e))?;
    // The move is kept once the directory is.
    #[cfg(unix)]
    if let Some(directory) = path.parent() {
        let directory = match directory.as_os_str().is_empty() {
            true => Path::new("."),
            false => directory,
        };
        std::fs::File::open(directory)
            .and_then(|d| d.sync_all())
            .map_err(|e| failed("keep its new file", e))?;
    }
    Ok(())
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
    /// A whole older copy of the file is not told from the latest: it opens, with the state it
    /// held. Nor is a file its writer did not close whose header bit naming the latest commit
    /// was flipped back: that is how a crash just before a commit's last step leaves it, and it
    /// opens at the commit before. Nothing inside one file tells these apart; that needs a
    /// record kept outside it.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            make(path)?;
        }
        let database = Builder::new()
            .set_check_integrity_on_open(true)
            .open(path)
            .map_err(|e| failed("open its file", e))?;
        Ok(Self {
            database: Arc::new(database),
        })
    }

    /// The names of the tables the file holds.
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
        let mut write = self
            .database
            .begin_write()
            .map_err(|e| failed("begin a write", e))?;
        // Each commit is written in two phases: its commit slot is on disk before the file names
        // it the latest. With one phase, redb takes a latest commit that fails its checks, in a
        // file a writer did not close, for one a crash tore before it was answered, and opens
        // the commit before it: a store damaged on disk after a kill came back without the last
        // events it had answered for. With two, the latest commit is known to have been whole,
        // and a damaged one is refused. Test plan 5.3.
        write.set_two_phase_commit(true);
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
        write.commit().map_err(|e| failed("commit a write", e))
    }
}
