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
pub struct FileLedger {
    path: PathBuf,
    lines: Vec<String>,
}

impl FileLedger {
    /// Opens the ledger at `path`, and starts one where there is none. Every line is read and
    /// its link to the line before checked; a line that does not follow is an error.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let mut ledger = Self {
            path: path.as_ref().to_path_buf(),
            lines: Vec::new(),
        };
        ledger.refresh()?;
        Ok(ledger)
    }

    /// Reads the file again, for a reader of a ledger that another process writes, and gives
    /// how many lines were added. The lines held must still be the file's first lines, and
    /// each line added must follow the one before it. Where either fails, that is an error
    /// and the ledger stays as it was read last.
    pub fn refresh(&mut self) -> Result<usize> {
        let mut lines: Vec<String> = Vec::new();
        if self.path.exists() {
            let file = File::open(&self.path).map_err(|e| failed("opened", e))?;
            for line in BufReader::new(file).lines() {
                let line = line.map_err(|e| failed("read", e))?;
                if line.is_empty() {
                    continue;
                }
                let entry: Value = serde_json::from_str(&line).map_err(|e| failed("read", e))?;
                let follows = entry["n"].as_u64() == Some(lines.len() as u64)
                    && entry["p"].as_str() == Some(link(lines.last())?.as_str());
                if !follows {
                    return Err(Error(format!(
                        "line {} of the ledger file does not follow the line before it",
                        lines.len() + 1
                    )));
                }
                lines.push(line);
            }
        }
        if lines.len() < self.lines.len() || lines[..self.lines.len()] != self.lines[..] {
            return Err(Error(
                "the ledger file no longer begins with the lines read from it before".into(),
            ));
        }
        let added = lines.len() - self.lines.len();
        self.lines = lines;
        Ok(added)
    }

    /// Whether the ledger still holds the line a reference names: the reference an earlier
    /// answer gave for an entry. A file rewritten from that line or before it does not.
    pub fn holds(&self, reference: &str) -> bool {
        reference
            .split_once(':')
            .and_then(|(place, _)| place.parse::<usize>().ok())
            .filter(|place| *place < self.lines.len())
            .is_some_and(|place| self.reference(place).is_ok_and(|held| held == reference))
    }

    /// How many entries the ledger holds.
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    fn place(&self, pre: &str, sn: u128, said: &str) -> Option<usize> {
        let s = format!("{sn:x}");
        self.lines.iter().position(|line| {
            serde_json::from_str::<Value>(line).is_ok_and(|entry| {
                entry["i"] == pre && entry["d"] == said && entry["s"] == s.as_str()
            })
        })
    }

    fn reference(&self, place: usize) -> Result<String> {
        Ok(format!("{place}:{}", link(Some(&self.lines[place]))?))
    }
}

/// The digest of a line, or of nothing for the first line's link.
fn link(line: Option<&String>) -> Result<String> {
    digest::digest(LINK, line.map_or(&[][..], |line| line.as_bytes()))
}

impl Read for FileLedger {
    /// An entry the file holds is final: its line reached the disk before it was answered.
    fn find(&self, entry: &Entry) -> Result<Found> {
        match self.place(&entry.pre, entry.sn, &entry.said) {
            Some(place) => Ok(Found::Final(self.reference(place)?)),
            None => Ok(Found::Absent),
        }
    }
}

impl Ledger for FileLedger {
    /// Appends the entry and waits for the file to reach the disk. An entry already on the
    /// ledger is not written twice: its reference is given again.
    fn anchor(&mut self, entry: &Entry) -> Result<Found> {
        if self.place(&entry.pre, entry.sn, &entry.said).is_some() {
            return self.find(entry);
        }
        let line = json!({
            "n": self.lines.len(),
            "i": entry.pre,
            "s": format!("{:x}", entry.sn),
            "d": entry.said,
            "p": link(self.lines.last())?,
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
        self.lines.push(line);
        self.find(entry)
    }
}
