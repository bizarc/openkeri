//! Ledger registrar backers of a key event log.
//!
//! A log's backers are witnesses unless an establishment event states the
//! trait `RB`: from then on they are ledger registrars, until an event
//! states `NRB`. A registrar supports an event by anchoring it on its
//! ledger, where a witness signs it. The event that names a registrar
//! carries a registrar backer seal for it (`bi`, `d`): the registrar, and
//! the digest of a block of metadata about it, such as the address its
//! entries come from and where its ledger is read. The block travels in a
//! bare (`bar`) message, under `sd`.
//!
//! This crate chooses no ledger. A [`Registrar`] verifies an event as a
//! witness does and owes its ledger the [`Entry`] for it;
//! [`Registrar::settle`] writes what is owed on any
//! [`Ledger`]. A validator reads the ledger through
//! [`Read`](crate::ledger::Read) with
//! [`Log::read_ledger`](crate::kel::Log::read_ledger): each registrar whose
//! ledger holds an event for good counts toward that event's backer
//! threshold. [`crate::ledger`] states what a ledger keeps.

use serde_json::Value;

use crate::error::{err, Result};
use crate::event::{Event, Format, Message};
use crate::kel::{Escrow, Log, Outcome, Source};
use crate::keys;
pub use crate::ledger::Entry;
use crate::ledger::{Found, Ledger};
use crate::routed::{self, Heading};
use crate::said::{self, Sad};
use crate::seal::Seal;
use crate::store::{Change, Persist, Saved};

/// The digest of a registrar's metadata, as this event seals it. Where the event has more than
/// one registrar backer seal for the registrar, the first is the one that counts.
pub fn seal(event: &Event, registrar: &str) -> Option<String> {
    event.anchors().iter().find_map(|a| match Seal::of(a) {
        Some(Seal::Backer { bi, d }) if bi == registrar => Some(d),
        _ => None,
    })
}

/// Where a log names `registrar` as a backer now, the sequence number of the establishment
/// event that sealed its metadata last, and the digest sealed. Nothing where the log's backers
/// are witnesses or `registrar` is not one of them.
pub fn designation(log: &Log, pre: &str, registrar: &str) -> Result<Option<(u128, String)>> {
    let Some(kel) = log.read(pre)? else {
        return Ok(None);
    };
    let Some(state) = kel.state() else {
        return Ok(None);
    };
    if !state.registrar_backers || !state.witnesses.iter().any(|w| w == registrar) {
        return Ok(None);
    }
    // From one establishment event to the one before it.
    let mut at = Some(state.last_establishment);
    while let Some(sn) = at {
        if let Some(digest) = kel.event_at(sn)?.and_then(|e| seal(&e, registrar)) {
            return Ok(Some((sn, digest)));
        }
        at = match sn.checked_sub(1) {
            Some(before) => kel.state_at(before)?.map(|s| s.last_establishment),
            None => None,
        };
    }
    Ok(None)
}

/// A block of metadata about a registrar, with its digest in `d`. The digest is what the
/// registrar backer seal holds.
pub fn describe(fields: Vec<(&str, Value)>) -> Result<Sad> {
    let mut block = Sad::new();
    block.insert("d".into(), Value::String(String::new()));
    for (label, value) in fields {
        if label == "d" {
            return err("'d' is the block's own digest");
        }
        block.insert(label.to_string(), value);
    }
    said::saidify(&block, &["d"])
}

/// The bare message that carries a registrar's metadata: the block under `sd`.
pub fn announce(heading: Heading, metadata: &Sad, format: Format) -> Result<Event> {
    let mut a = Sad::new();
    a.insert("sd".into(), Value::Object(metadata.clone()));
    routed::bare(heading, a, format)
}

/// The metadata a bare message carries, checked against the digest a registrar backer seal
/// holds: the block's `d` is the digest of the block, and is the digest sealed.
pub fn metadata(bare: &Event, sealed: &str) -> Result<Sad> {
    if bare.ilk() != "bar" {
        return err("a registrar's metadata comes in a 'bar' message");
    }
    let block = bare
        .ked
        .get("a")
        .and_then(|a| a.get("sd"))
        .and_then(Value::as_object);
    let Some(block) = block else {
        return err("the message carries no seal data 'sd'");
    };
    if !said::verify(block, &["d"]) {
        return err("the digest of the metadata is not the digest of the block");
    }
    if said::text(block, "d")? != sealed {
        return err("the metadata is not the block the registrar backer seal names");
    }
    Ok(block.clone())
}

/// What a registrar did with an event.
#[derive(Debug, Clone, PartialEq)]
pub enum Registered {
    /// It holds the event, and this is the entry to anchor on its ledger.
    Anchor(Entry),
    /// It holds the event as any validator does. The event does not name it as a registrar.
    NotRegistrar,
    /// It holds another version first seen at that place. This one is not anchored.
    Discarded,
    /// The event waits: it is out of order, short of signatures, or came from a remote source.
    Waits(Escrow),
}

/// One ledger registrar: its identifier, and the logs it holds.
pub struct Registrar {
    pre: String,
    pub log: Log,
    /// The entries given for anchoring that are not yet reported as written.
    due: Vec<Entry>,
}

impl Registrar {
    /// A registrar with this identifier, which must be a key that cannot rotate.
    pub fn new(pre: &str) -> Result<Self> {
        if keys::is_transferable(pre)? {
            return err("a registrar backer is named by a key that cannot rotate");
        }
        let mut log = Log::new();
        log.own(pre);
        Ok(Self {
            pre: pre.to_string(),
            log,
            due: Vec::new(),
        })
    }

    pub fn pre(&self) -> &str {
        &self.pre
    }

    /// Takes a key event. A local event that verifies is stored where it is the first version
    /// seen, or a rotation that supersedes, and the entry to anchor is given; it is given again
    /// for an event already held. A remote event the registrar backs waits for a local copy. A
    /// delegated event that lacks only its delegator's seal is anchored while it waits, as a
    /// witness receipts one.
    pub fn register(&mut self, message: Message, source: Source) -> Result<Registered> {
        let event = message.event.clone();
        if !matches!(event.ilk(), "icp" | "rot" | "ixn" | "dip" | "drt") {
            return err(format!("'{}' is not a key event", event.ilk()));
        }
        let (pre, sn) = (event.pre().to_string(), event.sn()?);
        let (state, said) = match self.log.receive(message.clone(), source)? {
            Outcome::Escrowed(Escrow::Delegation) => {
                (self.log.state_after(&message)?, event.said().to_string())
            }
            Outcome::Escrowed(reason) => return Ok(Registered::Waits(reason)),
            Outcome::Duplicitous => return Ok(Registered::Discarded),
            _ => {
                let Some(kel) = self.log.read(&pre)? else {
                    return err("the log does not hold the event");
                };
                let (Some(state), Some(held)) = (kel.state_at(sn)?, kel.event_at(sn)?) else {
                    return err("the log does not hold the event");
                };
                (state.into_owned(), held.said().to_string())
            }
        };
        if !state.registrar_backers || !state.witnesses.contains(&self.pre) {
            return Ok(Registered::NotRegistrar);
        }
        let entry = Entry { pre, sn, said };
        if !self.due.contains(&entry) && !self.log.on_ledger(&entry.pre, &entry.said, &self.pre)? {
            self.due.push(entry.clone());
        }
        Ok(Registered::Anchor(entry))
    }

    /// The entries given for anchoring that the ledger does not yet hold for good, oldest
    /// first. [`Registrar::settle`] writes them; a service that writes its ledger outside the
    /// registrar's lock writes each itself and reports the final ones with
    /// [`Registrar::anchored`].
    pub fn due(&self) -> &[Entry] {
        &self.due
    }

    /// Writes every entry owed on the ledger, and gives how many the ledger now holds for
    /// good. An entry the ledger holds as pending stays owed and is anchored again at the next
    /// call, which writes nothing more where the ledger still holds it. An entry the ledger
    /// refuses stays owed too; the first refusal is the error, after every entry was tried.
    pub fn settle(&mut self, ledger: &mut dyn Ledger) -> Result<usize> {
        let (mut written, mut refused) = (0, None);
        for entry in self.due.clone() {
            match ledger.anchor(&entry) {
                Ok(Found::Final(_)) => {
                    self.anchored(&entry)?;
                    written += 1;
                }
                Ok(_) => {}
                Err(e) => refused = refused.or(Some(e)),
            }
        }
        match refused {
            Some(e) => Err(e),
            None => Ok(written),
        }
    }

    /// Records that the registrar's ledger holds this entry for good.
    pub fn anchored(&mut self, entry: &Entry) -> Result<()> {
        self.log
            .anchored_on_ledger(&entry.pre, &entry.said, &self.pre)?;
        self.due.retain(|due| due != entry);
        Ok(())
    }
}

// ---- the store ----

impl Persist for Registrar {
    /// A registrar's records are its log's.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        self.log.changes(saved)
    }
}
