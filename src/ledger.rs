//! The ledger a registrar backer anchors events on: what this crate asks
//! of one, and nothing about which one.
//!
//! The KERI specification lets a key event log name ledger registrars as
//! its backers and leaves the ledger to whoever deploys them. This crate
//! chooses none. It gives the two traits a ledger is reached through, the
//! rules an implementation keeps, and [`check`], which tries an
//! implementation against those rules.
//!
//! - [`Read`] is the reading side: a validator asks whether a ledger holds
//!   the [`Entry`] for an event.
//! - [`Ledger`] adds the writing side: a registrar anchors an entry.
//!
//! # What an implementation keeps
//!
//! 1. **An entry is found by all three of its parts.** Two events of one
//!    identifier at one sequence number with different digests are two
//!    entries, and a ledger may hold both: a rotation that recovers a log
//!    replaces events at places already anchored. Which one counts is the
//!    key event log's to say, not the ledger's.
//! 2. **Absent means read and not there.** [`Read::find`] answers
//!    [`Found::Absent`] only when the ledger was read and holds no such
//!    entry. A ledger that could not be read is an error.
//! 3. **Final stays final.** An entry answered as [`Found::Final`] is
//!    answered so from then on, with the same reference. Until a ledger can
//!    promise that, it answers [`Found::Pending`].
//! 4. **Pending promises nothing.** A pending entry may become final, and
//!    it may be dropped and found absent again. A validator counts only a
//!    final entry, and a registrar anchors a pending or dropped entry again.
//! 5. **Anchoring twice writes once.** [`Ledger::anchor`] of an entry the
//!    ledger holds writes nothing more and answers as [`Read::find`] does.
//! 6. **Anchored is found.** After [`Ledger::anchor`] answers, the same
//!    ledger finds the entry: pending or final, never absent, with the
//!    reference the anchoring gave.
//!
//! A reference is the ledger's own: a line, a transaction, a block and an
//! index. This crate compares references and reads nothing in them.
//!
//! How writers contend, what makes an entry final and who may read are the
//! ledger's own matters. Neither trait is asynchronous: a ledger reached
//! over a network is read by the caller in its own way, and the caller
//! tells the log what it found ([`Log::wanted`](crate::kel::Log::wanted),
//! [`Log::anchored_on_ledger`](crate::kel::Log::anchored_on_ledger)).

use crate::digest;
use crate::error::{err, Result};

/// What a registrar writes on its ledger for one event: the event's identifier, sequence number
/// and digest.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry {
    pub pre: String,
    pub sn: u128,
    pub said: String,
}

/// What a ledger answers for an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// The ledger holds the entry for good, under this reference.
    Final(String),
    /// The entry is written, under this reference, and the ledger may yet drop it.
    Pending(String),
    /// The ledger was read and holds no such entry.
    Absent,
}

impl Found {
    /// The reference, where the ledger holds the entry.
    pub fn reference(&self) -> Option<&str> {
        match self {
            Self::Final(reference) | Self::Pending(reference) => Some(reference),
            Self::Absent => None,
        }
    }

    /// Whether the ledger holds the entry for good: the only answer a validator counts.
    pub fn is_final(&self) -> bool {
        matches!(self, Self::Final(_))
    }
}

/// The reading side of a ledger.
pub trait Read {
    /// What the ledger holds for the entry. An error means the ledger could not be read.
    fn find(&self, entry: &Entry) -> Result<Found>;
}

/// A ledger a registrar writes to.
pub trait Ledger: Read {
    /// Writes the entry, or leaves the one already there, and answers as [`Read::find`] does
    /// afterwards. An error means the entry is not known to be written; the registrar still
    /// owes it and anchors it again.
    fn anchor(&mut self, entry: &Entry) -> Result<Found>;
}

impl<T: Read + ?Sized> Read for &T {
    fn find(&self, entry: &Entry) -> Result<Found> {
        (**self).find(entry)
    }
}

impl<T: Read + ?Sized> Read for Box<T> {
    fn find(&self, entry: &Entry) -> Result<Found> {
        (**self).find(entry)
    }
}

impl<T: Ledger + ?Sized> Ledger for Box<T> {
    fn anchor(&mut self, entry: &Entry) -> Result<Found> {
        (**self).anchor(entry)
    }
}

/// A ledger in memory, for tests and as the smallest example of the traits. An entry is final
/// when it is written, unless the ledger was made with [`Memory::held`]: then it is pending
/// until [`Memory::settle`], as on a ledger that confirms what it takes some time later.
#[derive(Debug, Clone, Default)]
pub struct Memory {
    entries: Vec<Entry>,
    /// How many of the entries, from the first, are final.
    settled: usize,
    held: bool,
}

impl Memory {
    /// A ledger whose entries are final when written.
    pub fn new() -> Self {
        Self::default()
    }

    /// A ledger whose entries are pending until [`Memory::settle`].
    pub fn held() -> Self {
        Self {
            held: true,
            ..Self::default()
        }
    }

    /// Makes every entry written so far final.
    pub fn settle(&mut self) {
        self.settled = self.entries.len();
    }

    /// Drops the entries that are still pending, as a ledger does that reorders its tail.
    pub fn drop_pending(&mut self) {
        self.entries.truncate(self.settled);
    }

    /// How many entries the ledger holds.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl Read for Memory {
    fn find(&self, entry: &Entry) -> Result<Found> {
        Ok(match self.entries.iter().position(|held| held == entry) {
            Some(place) if place < self.settled => Found::Final(place.to_string()),
            Some(place) => Found::Pending(place.to_string()),
            None => Found::Absent,
        })
    }
}

impl Ledger for Memory {
    fn anchor(&mut self, entry: &Entry) -> Result<Found> {
        if !self.entries.contains(entry) {
            self.entries.push(entry.clone());
            if !self.held {
                self.settled = self.entries.len();
            }
        }
        self.find(entry)
    }
}

/// What [`check`] saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The entries it anchored.
    pub anchored: Vec<Entry>,
    /// How many of them the ledger answered as final by the end.
    pub finals: usize,
    /// How many were still pending. A ledger that confirms later leaves some: run [`recheck`]
    /// over them once the ledger has had its time.
    pub pending: usize,
}

fn made_up(tag: &str, part: &str) -> Result<String> {
    digest::digest(
        "E",
        format!("openkeri ledger check/{tag}/{part}").as_bytes(),
    )
}

fn same(what: &str, first: &Found, second: &Found) -> Result<()> {
    if second == &Found::Absent {
        return err(format!("{what}: the entry is absent after it was anchored"));
    }
    if first.reference() != second.reference() {
        return err(format!(
            "{what}: the reference changed from {:?} to {:?}",
            first.reference(),
            second.reference()
        ));
    }
    if first.is_final() && !second.is_final() {
        return err(format!("{what}: an entry that was final is final no more"));
    }
    Ok(())
}

/// Tries a ledger against the rules of this module, and says which rule it breaks where it
/// breaks one. It writes three entries with made-up identifiers and digests that follow from
/// `tag`, so a tag is used once for a ledger: the check begins by finding them absent.
///
/// It tries what can be tried at once. A ledger that answers [`Found::Pending`] passes, and
/// the count in [`Checked::pending`] says how many entries [`recheck`] has yet to see final.
pub fn check(ledger: &mut dyn Ledger, tag: &str) -> Result<Checked> {
    let pre = made_up(tag, "identifier")?;
    let entry = |sn: u128, part: &str| -> Result<Entry> {
        Ok(Entry {
            pre: pre.clone(),
            sn,
            said: made_up(tag, part)?,
        })
    };
    let (first, fork, next) = (entry(0, "first")?, entry(0, "fork")?, entry(1, "next")?);
    for one in [&first, &fork, &next] {
        if ledger.find(one)? != Found::Absent {
            return err(format!(
                "the ledger holds an entry of the tag '{tag}' before the check wrote one: a tag is used once, and an entry never anchored is absent"
            ));
        }
    }

    let anchored = ledger.anchor(&first)?;
    if anchored == Found::Absent {
        return err("anchoring answered that the entry is absent");
    }
    same("found after anchoring", &anchored, &ledger.find(&first)?)?;
    let before = ledger.find(&first)?;
    same("anchored a second time", &before, &ledger.anchor(&first)?)?;

    // An entry is found by all three of its parts.
    let elsewhere = Entry {
        sn: 7,
        ..first.clone()
    };
    let other = Entry {
        pre: made_up(tag, "another identifier")?,
        ..first.clone()
    };
    for (what, one) in [
        ("another digest at the same place", &fork),
        ("the same digest at another sequence number", &elsewhere),
        ("the same digest under another identifier", &other),
    ] {
        if ledger.find(one)? != Found::Absent {
            return err(format!(
                "the ledger finds an entry it was not given: {what}"
            ));
        }
    }

    // Two events at one place are two entries, and the ledger holds both.
    let forked = ledger.anchor(&fork)?;
    if forked == Found::Absent {
        return err("anchoring a second entry at the same place answered that it is absent");
    }
    same(
        "the first entry, after another was anchored at its place",
        &before,
        &ledger.find(&first)?,
    )?;
    same(
        "the second entry at the same place",
        &forked,
        &ledger.find(&fork)?,
    )?;

    let later = ledger.anchor(&next)?;
    same(
        "the entry at the next sequence number",
        &later,
        &ledger.find(&next)?,
    )?;

    let anchored = vec![first, fork, next];
    let (finals, pending) = recheck(ledger, &anchored)?;
    Ok(Checked {
        anchored,
        finals,
        pending,
    })
}

/// Reads entries a check anchored again, and gives how many are final and how many pending. An
/// entry may be absent only if it was never final, which this cannot know across calls; within
/// the call, every entry is read twice and must answer the same.
pub fn recheck(ledger: &dyn Read, entries: &[Entry]) -> Result<(usize, usize)> {
    let (mut finals, mut pending) = (0, 0);
    for entry in entries {
        let found = ledger.find(entry)?;
        match &found {
            Found::Final(_) => {
                finals += 1;
                same("a final entry read twice", &found, &ledger.find(entry)?)?;
            }
            Found::Pending(_) => pending += 1,
            Found::Absent => {}
        }
    }
    Ok((finals, pending))
}
