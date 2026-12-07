//! A ledger in one file: an append-only record of the events a registrar
//! anchored, each line chained to the one before by its digest.
//!
//! It is a ledger a registrar can run and be tested against whole. It is
//! not a public ledger: whoever holds the file can rewrite it from any line
//! on, and the chain only shows that they did to someone who kept an
//! earlier reference. A chain with many writers is another [`Ledger`]
//! behind the same trait.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use openkeri::digest;
use openkeri::registrar::Entry;
use openkeri::{Error, Result};
use openkeri_net::Ledger;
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
        let path = path.as_ref().to_path_buf();
        let mut lines = Vec::new();
        if path.exists() {
            let file = File::open(&path).map_err(|e| failed("opened", e))?;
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
        Ok(Self { path, lines })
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

impl Ledger for FileLedger {
    /// Appends the entry and waits for the file to reach the disk. An entry already on the
    /// ledger is not written twice: its reference is given again.
    fn anchor(&mut self, entry: &Entry) -> Result<String> {
        if let Some(place) = self.place(&entry.pre, entry.sn, &entry.said) {
            return self.reference(place);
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
        self.reference(self.lines.len() - 1)
    }

    fn find(&self, pre: &str, sn: u128, said: &str) -> Result<Option<String>> {
        self.place(pre, sn, said)
            .map(|place| self.reference(place))
            .transpose()
    }
}
