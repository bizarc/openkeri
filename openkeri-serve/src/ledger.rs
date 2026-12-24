//! A ledger in one file: an append-only record of the events a registrar
//! anchored, each line chained to the one before by its digest.
//!
//! It is the reference implementation of [`openkeri::ledger`]: a ledger a
//! registrar can run and be tested against whole, and an example for
//! whoever puts another ledger behind the same traits. It has one writer,
//! and an entry is final once its line is on the disk.
//!
//! It is not a public ledger. Whoever holds the file can rewrite it from
//! any line on, and the chain only shows that they did to someone who kept
//! an earlier reference ([`FileLedger::holds`]).

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use openkeri::digest;
use openkeri::ledger::{Entry, Found, Ledger, Read};
use openkeri::{Error, Result};
use serde_json::{json, Value};

/// The digest code of a line's link to the line before: Blake3-256.
const LINK: &str = "E";

fn failed(what: &str, error: impl std::fmt::Display) -> Error {
    Error(format!("the ledger file could not be {what}: {error}"))
}

/// The ledger file. Each line is one entry as JSON: its place `n`, the event's identifier `i`,
/// sequence number `s` in hex and digest `d`, and `p`, the digest of the line before. An
/// entry's reference is its place and the digest of its line, as `n:digest`.
///
/// What is held in memory is the count of the lines and the digest of the last one, which the
/// chain makes a digest of them all. Each question reads the file, and its answer counts only
/// where the lines read still lead to that digest: a file changed since is an error. The time
/// that takes grows with the file: about 3 milliseconds for every 1,000 entries.
pub struct FileLedger {
    path: PathBuf,
    /// How many lines were read or written.
    count: usize,
    /// The digest of the last of them, or of nothing.
    last: String,
}

impl FileLedger {
    /// Opens the ledger at `path`, and starts one where there is none. Every line is read and
    /// its link to the line before checked; a line that does not follow is an error.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut ledger = Self {
            path: path.as_ref().to_path_buf(),
            count: 0,
            last: link(None)?,
        };
        ledger.refresh()?;
        Ok(ledger)
    }

    /// Reads the file again, for a reader of a ledger that another process writes, and gives
    /// how many lines were added. The lines read before must still be the file's first lines,
    /// and each line added must follow the one before it. Where either fails, that is an error
    /// and the ledger stays as it was read last.
    pub fn refresh(&mut self) -> Result<usize> {
        let (count, last) = self.scan(usize::MAX, |place, line, _| {
            let entry: Value = serde_json::from_str(line).map_err(|e| failed("read", e))?;
            match entry["n"].as_u64() == Some(place as u64) {
                true => Ok(()),
                false => Err(misplaced(place)),
            }
        })?;
        let added = count - self.count;
        (self.count, self.last) = (count, last);
        Ok(added)
    }

    /// Reads at most `most` lines of the file and hands each to `visit`, with its place and its
    /// digest. Each line must follow the one before it, and the lines held must be the first.
    /// Gives how many lines there were and the digest of the last.
    fn scan(
        &self,
        most: usize,
        mut visit: impl FnMut(usize, &str, &str) -> Result<()>,
    ) -> Result<(usize, String)> {
        let changed =
            || Error("the ledger file no longer begins with the lines read from it before".into());
        let (mut count, mut last) = (0, link(None)?);
        let file = match File::open(&self.path) {
            Ok(file) => Some(BufReader::new(file)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(failed("opened", e)),
        };
        for line in file.into_iter().flat_map(BufRead::lines) {
            if count == most {
                break;
            }
            let line = line.map_err(|e| failed("read", e))?;
            if line.is_empty() {
                continue;
            }
            if !line.contains(&format!("\"p\":\"{last}\"")) {
                return Err(misplaced(count));
            }
            last = link(Some(&line))?;
            visit(count, &line, &last)?;
            count += 1;
            if count == self.count && last != self.last {
                return Err(changed());
            }
        }
        match count < self.count {
            true => Err(changed()),
            false => Ok((count, last)),
        }
    }

    /// Whether the file can be read and added to, and is not shorter than its lines were: what a
    /// health check asks, in a time that does not grow with the file. It does not read the lines,
    /// which each question of the ledger does. A ledger with no entry needs no file yet.
    pub fn check(&self) -> Result<()> {
        let mut options = OpenOptions::new();
        let file = match options.read(true).append(true).open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && self.count == 0 => return Ok(()),
            Err(e) => return Err(failed("opened", e)),
        };
        let size = file.metadata().map_err(|e| failed("read", e))?.len();
        // A line is never shorter than the digest it holds.
        match size < self.count as u64 * self.last.len() as u64 {
            true => Err(Error("the ledger file is shorter than it was".into())),
            false => Ok(()),
        }
    }

    /// Whether the ledger still holds the line a reference names: the reference an earlier
    /// answer gave for an entry. A file rewritten from that line or before it does not.
    pub fn holds(&self, reference: &str) -> bool {
        let mut held = false;
        let read = self.scan(self.count, |place, _, digest| {
            held |= reference == format!("{place}:{digest}");
            Ok(())
        });
        read.is_ok() && held
    }

    /// How many entries the ledger holds.
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The reference of an entry the ledger holds.
    fn reference(&self, entry: &Entry) -> Result<Option<String>> {
        let s = format!("{:x}", entry.sn);
        let mut found = None;
        self.scan(self.count, |place, line, digest| {
            // Most lines do not name the event, and need not be parsed to tell.
            if found.is_none() && line.contains(&entry.said) {
                let held: Value = serde_json::from_str(line).map_err(|e| failed("read", e))?;
                if held["i"] == *entry.pre && held["d"] == *entry.said && held["s"] == *s {
                    found = Some(format!("{place}:{digest}"));
                }
            }
            Ok(())
        })?;
        Ok(found)
    }
}

/// One ledger file for the registrar that writes it and the health check that looks at it.
#[derive(Clone)]
pub(crate) struct Shared(Arc<Mutex<FileLedger>>);

impl Shared {
    pub(crate) fn new(ledger: FileLedger) -> Self {
        Self(Arc::new(Mutex::new(ledger)))
    }

    /// The ledger. A panic elsewhere does not close it: each question checks the file again.
    fn held(&self) -> MutexGuard<'_, FileLedger> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn check(&self) -> Result<()> {
        self.held().check()
    }
}

impl Read for Shared {
    fn find(&self, entry: &Entry) -> Result<Found> {
        self.held().find(entry)
    }
}

impl Ledger for Shared {
    fn anchor(&mut self, entry: &Entry) -> Result<Found> {
        self.held().anchor(entry)
    }
}

fn misplaced(place: usize) -> Error {
    Error(format!(
        "line {} of the ledger file does not follow the line before it",
        place + 1
    ))
}

/// The digest of a line, or of nothing for the first line's link.
fn link(line: Option<&str>) -> Result<String> {
    digest::digest(LINK, line.unwrap_or_default().as_bytes())
}

impl Read for FileLedger {
    /// An entry the file holds is final: its line reached the disk before it was answered.
    fn find(&self, entry: &Entry) -> Result<Found> {
        Ok(match self.reference(entry)? {
            Some(reference) => Found::Final(reference),
            None => Found::Absent,
        })
    }
}

impl Ledger for FileLedger {
    /// Appends the entry and waits for the file to reach the disk. An entry already on the
    /// ledger is not written twice: its reference is given again.
    fn anchor(&mut self, entry: &Entry) -> Result<Found> {
        if let Some(reference) = self.reference(entry)? {
            return Ok(Found::Final(reference));
        }
        let line = json!({
            "n": self.count,
            "i": entry.pre,
            "s": format!("{:x}", entry.sn),
            "d": entry.said,
            "p": self.last,
        })
        .to_string();
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| failed("opened", e))?;
        file.write_all(format!("{line}\n").as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|e| failed("written", e))?;
        self.last = link(Some(&line))?;
        self.count += 1;
        Ok(Found::Final(format!("{}:{}", self.count - 1, self.last)))
    }
}
