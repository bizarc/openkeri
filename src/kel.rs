//! Key event logs. A log accepts an event only when it follows from the key
//! state before it:
//!
//! - **inception**: the identifier is derived from the event (its digest, or
//!   its one key); the signatures meet the event's own threshold;
//! - **rotation**: the keys revealed are the ones the prior establishment
//!   event committed to by digest, enough of them to meet that event's next
//!   threshold, and the signatures also meet the new threshold;
//! - **interaction**: the signatures meet the current threshold;
//! - **every event**: the sequence number and prior digest continue the log,
//!   and enough of the identifier's witnesses signed it;
//! - **delegated events**: the delegator's log anchors the event in a seal.
//!
//! A second, validly signed event at a sequence number the log already holds
//! is a fork. The log records it and reports itself duplicitous, with one
//! exception the specification makes for recovery: a rotation supersedes an
//! interaction, and every event after it, when no rotation has been accepted
//! at or after that sequence number. An interaction offered where the log
//! holds a rotation is refused as superseded, and is no fork.
//!
//! A delegated rotation may also supersede the latest delegated rotation the
//! log holds at its sequence number, when the delegator's log says so: the
//! delegator anchored it later, or anchored it in an event that itself
//! superseded the one that anchored the other. That is how a delegator
//! recovers a delegated identifier whose rotation keys were taken.
//!
//! Each accepted event gets a first-seen number, rising by one, apart from
//! its sequence number. Superseded events stay, and [`Kel::replay`] gives
//! every event in the order the log first saw it.
//!
//! [`Log::process`] refuses what it cannot accept now. [`Log::receive`] holds
//! in escrow what a later arrival may cure, and tries it again after each
//! acceptance. An event is local (from a source the validator protects) or
//! remote; a validator does not take a remote event for an identifier in
//! which it has a part of its own ([`Log::own`]).

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use serde_json::{json, Value};

use crate::cesr::{self, IndexedSignature};
use crate::digest;
use crate::error::{err, Error, Result};
use crate::event::{self, Endorsement, Event, Message};
use crate::keys::{self, verify};
use crate::ledger;
use crate::said;
use crate::seal::Seal;
use crate::store::{self, paged, Change, Persist, Reader, Saved, Shared, Store, BATCH};
use crate::threshold::Threshold;
use crate::tree::Book;

/// The state an identifier's log has reached at one event.
#[derive(Debug, Clone, PartialEq)]
pub struct KeyState {
    pub pre: String,
    pub sn: u128,
    /// The digest of the event at `sn`.
    pub said: String,
    pub keys: Vec<String>,
    pub threshold: Threshold,
    /// Digests of the keys the next rotation must reveal. Empty when the identifier is abandoned.
    pub next: Vec<String>,
    pub next_threshold: Threshold,
    pub witnesses: Vec<String>,
    pub witness_threshold: u64,
    /// The sequence number of the latest inception or rotation.
    pub last_establishment: u128,
    pub delegator: Option<String>,
    /// The configuration traits stated so far, in order.
    pub config: Vec<String>,
    /// Whether the backers are ledger registrars and not witnesses: the later of `RB` and `NRB`.
    pub registrar_backers: bool,
}

impl KeyState {
    /// Whether the identifier can still issue events: its keys can rotate.
    pub fn transferable(&self) -> bool {
        !self.next.is_empty() && !matches!(keys::is_transferable(&self.pre), Ok(false))
    }

    fn has(&self, trait_: &str) -> bool {
        self.config.iter().any(|c| c == trait_)
    }
}

/// Where an event came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    /// A source the validator protects: its own device, or a channel it authenticates.
    Local,
    /// Anywhere else. The event may come from an attacker.
    Remote,
}

/// Why a message waits in escrow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escrow {
    /// The log does not yet hold the event before this one.
    OutOfOrder,
    /// Some signatures verify and they do not yet meet a threshold.
    PartlySigned,
    /// The witness receipts do not yet meet the witness threshold.
    PartlyWitnessed,
    /// The delegator's log does not yet anchor this delegated event.
    Delegation,
    /// A receipt for an event the log does not yet hold.
    Receipt,
    /// A signature or seal by an identifier whose log is not yet held as far as it names.
    Endorsement,
    /// A remote event for an identifier in which the validator has a part of its own. It waits for
    /// the same event from a local source, or until the validator gives that part up
    /// ([`Log::disown`]).
    Misfit,
}

/// A message held in escrow.
#[derive(Debug, Clone, PartialEq)]
pub struct Escrowed {
    pub reason: Escrow,
    pub message: Message,
    pub source: Source,
}

/// The messages a log holds in escrow, in the order they came, with an index by identifier and
/// digest: an arrival finds the escrowed copy of its event, and a copy already held, without
/// reading every message held.
#[derive(Debug, Clone, Default)]
struct Escrows {
    held: Vec<Escrowed>,
    /// How many held messages have each key.
    keys: BTreeMap<EscrowKey, usize>,
}

/// Whether a message is a receipt, its identifier and its digest.
type EscrowKey = (bool, String, String);

fn escrow_key(message: &Message) -> EscrowKey {
    let event = &message.event;
    (
        event.ilk() == "rct",
        event.pre().to_string(),
        event.said().to_string(),
    )
}

impl Escrows {
    fn push(&mut self, held: Escrowed) {
        *self.keys.entry(escrow_key(&held.message)).or_default() += 1;
        self.held.push(held);
    }

    fn forget(&mut self, message: &Message) {
        let key = escrow_key(message);
        if let Some(count) = self.keys.get_mut(&key) {
            *count -= 1;
            if *count == 0 {
                self.keys.remove(&key);
            }
        }
    }

    fn remove(&mut self, at: usize) -> Escrowed {
        let held = self.held.remove(at);
        self.forget(&held.message);
        held
    }

    fn replace(&mut self, at: usize, held: Escrowed) {
        let old = std::mem::replace(&mut self.held[at], held);
        self.forget(&old.message);
        *self
            .keys
            .entry(escrow_key(&self.held[at].message))
            .or_default() += 1;
    }

    fn take(&mut self) -> Vec<Escrowed> {
        self.keys.clear();
        std::mem::take(&mut self.held)
    }

    fn retain(&mut self, keep: impl FnMut(&Escrowed) -> bool) {
        self.held.retain(keep);
        self.keys.clear();
        for held in &self.held {
            *self.keys.entry(escrow_key(&held.message)).or_default() += 1;
        }
    }

    /// Where a held message has this key: none is held when the index has none.
    fn position(&self, key: &EscrowKey, matches: impl Fn(&Escrowed) -> bool) -> Option<usize> {
        if !self.keys.contains_key(key) {
            return None;
        }
        self.held.iter().position(matches)
    }

    fn contains(&self, held: &Escrowed) -> bool {
        self.position(&escrow_key(&held.message), |e| e == held)
            .is_some()
    }
}

impl std::ops::Deref for Escrows {
    type Target = [Escrowed];

    fn deref(&self) -> &[Escrowed] {
        &self.held
    }
}

/// What a log did with a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The event continues the log.
    Accepted,
    /// The log already holds this event. Signatures and receipts it brought that the log lacked
    /// were added.
    Duplicate,
    /// A rotation superseded this many events.
    Recovered(usize),
    /// A second valid event at a sequence number the log holds: a fork.
    Duplicitous,
    /// A receipt message added this many signatures and seals to the event it names.
    Receipted(usize),
    /// The message waits in escrow.
    Escrowed(Escrow),
}

/// Why a message was not taken: an error, and the escrow it may wait in where a later arrival may cure it.
struct Fail {
    wait: Option<Escrow>,
    /// The store did not give what it holds. That says nothing of the message.
    unread: bool,
    error: Error,
}

impl From<Error> for Fail {
    fn from(error: Error) -> Self {
        Self {
            wait: None,
            unread: false,
            error,
        }
    }
}

/// A failure to read the store, as against one of the message.
fn unread(error: Error) -> Fail {
    Fail {
        unread: true,
        ..Fail::from(error)
    }
}

type Taken<T> = std::result::Result<T, Fail>;

fn wait<T>(reason: Escrow, message: impl Into<String>) -> Taken<T> {
    Err(Fail {
        wait: Some(reason),
        ..Fail::from(Error(message.into()))
    })
}

/// What validation found: the state the event produces, the place of its delegating seal, its
/// endorsements, each that verifies named by the event whose keys signed, and with each whether it
/// waits for its signer's log.
struct Valid {
    state: KeyState,
    delegation: Option<Anchor>,
    endorsements: Vec<(Endorsement, bool)>,
}

/// The place of a delegating seal: the delegator's event and the seal's position in its list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Anchor {
    sn: u128,
    said: String,
    place: usize,
}

#[derive(Debug, Clone)]
struct Entry {
    message: Message,
    state: KeyState,
    first_seen: u128,
    seen_at: Option<String>,
    delegation: Option<Anchor>,
    /// The place of this acceptance among all the log's acceptances, over every identifier.
    order: u64,
    source: Source,
}

/// One identifier's accepted events, each with the state it produced.
///
/// In a log that reads through its store ([`Log::open_through`]) the latest events are in
/// memory, and an earlier one is read from the store each time it is asked for. What is read
/// is held to a digest of all the log's records that is in memory, so each reader here gives
/// what this process verified, or an error where the store no longer holds that.
#[derive(Debug, Clone, Default)]
pub struct Kel {
    /// The accepted events, in order: all of them, or the latest where `past` holds the rest.
    entries: Vec<Entry>,
    /// The sequence number of the first of `entries`.
    from: u128,
    /// The first-seen number the next accepted event gets.
    seen: u128,
    /// Valid events that contradict the log, and the order and source of each. Empty where
    /// `past` holds them.
    forks: Vec<Message>,
    forks_from: Vec<(u64, Source)>,
    /// Events a recovery rotation replaced, the first-seen number and time of each, and its
    /// order and source. Empty where `past` holds them.
    superseded: Vec<Message>,
    superseded_seen: Vec<(u128, Option<String>)>,
    superseded_from: Vec<(u64, Source)>,
    /// Where each seal is first anchored, in a log held whole in memory: by the seal's digest,
    /// the place of its event in `entries` and the seal's place in that event's list. Empty
    /// where `past` holds the index.
    sealed: HashMap<[u8; 32], (usize, usize)>,
    /// The rest of the log, where it is read through its store.
    past: Option<Past>,
}

impl Kel {
    pub fn state(&self) -> Option<&KeyState> {
        self.entries.last().map(|e| &e.state)
    }

    /// How many events the log holds: one more than the sequence number of the latest.
    fn length(&self) -> u128 {
        self.from + self.entries.len() as u128
    }

    fn entry(&self, sn: u128) -> Result<Option<Cow<'_, Entry>>> {
        if sn >= self.length() {
            return Ok(None);
        }
        let resident = sn
            .checked_sub(self.from)
            .and_then(|at| self.entries.get(at as usize));
        match (resident, &self.past) {
            (Some(entry), _) => Ok(Some(Cow::Borrowed(entry))),
            (None, Some(past)) => past.entry(sn).map(|e| Some(Cow::Owned(e))),
            (None, None) => Ok(None),
        }
    }

    /// The key state as of the event at `sn`.
    pub fn state_at(&self, sn: u128) -> Result<Option<Cow<'_, KeyState>>> {
        Ok(self.entry(sn)?.map(|entry| match entry {
            Cow::Borrowed(entry) => Cow::Borrowed(&entry.state),
            Cow::Owned(entry) => Cow::Owned(entry.state),
        }))
    }

    /// The accepted events, from the first. The first event that does not read back from the
    /// store is given as an error, and ends them.
    pub fn messages(&self) -> impl Iterator<Item = Result<Cow<'_, Message>>> {
        let mut at = 0;
        std::iter::from_fn(move || {
            let message = self.message_at(at).transpose()?;
            at = match message.is_ok() {
                true => at + 1,
                false => u128::MAX,
            };
            Some(message)
        })
    }

    pub fn message_at(&self, sn: u128) -> Result<Option<Cow<'_, Message>>> {
        if let (Some(past), true) = (&self.past, sn < self.from) {
            return Ok(Some(Cow::Owned(past.accepted(sn)?.message)));
        }
        Ok(self.entry(sn)?.map(|entry| match entry {
            Cow::Borrowed(entry) => Cow::Borrowed(&entry.message),
            Cow::Owned(entry) => Cow::Owned(entry.message),
        }))
    }

    pub fn event_at(&self, sn: u128) -> Result<Option<Cow<'_, Event>>> {
        Ok(self.message_at(sn)?.map(|message| match message {
            Cow::Borrowed(message) => Cow::Borrowed(&message.event),
            Cow::Owned(message) => Cow::Owned(message.event),
        }))
    }

    /// The latest inception or rotation.
    pub fn last_establishment(&self) -> Result<Option<Cow<'_, Event>>> {
        match self.state() {
            Some(state) => self.event_at(state.last_establishment),
            None => Ok(None),
        }
    }

    /// The valid events that contradict one the log holds: each is a second version at a
    /// sequence number, first seen after the one held.
    pub fn forks(&self) -> Result<Cow<'_, [Message]>> {
        match &self.past {
            Some(past) => past.forks().map(Cow::Owned),
            None => Ok(Cow::Borrowed(&self.forks)),
        }
    }

    /// How many forks the log holds.
    pub(crate) fn fork_count(&self) -> Result<u128> {
        match &self.past {
            Some(past) if past.forked => past.fork_count(),
            Some(_) => Ok(0),
            None => Ok(self.forks.len() as u128),
        }
    }

    /// The forks in the order the log took them, from the one after the first `after`.
    pub(crate) fn forks_from(&self, after: u128) -> Result<Vec<Message>> {
        match &self.past {
            Some(past) => past.forks_from(after),
            None => {
                let after = usize::try_from(after).unwrap_or(usize::MAX);
                Ok(self.forks.iter().skip(after).cloned().collect())
            }
        }
    }

    /// The fork with this digest, where the log holds one.
    pub(crate) fn fork(&self, said: &str) -> Result<Option<Message>> {
        match &self.past {
            Some(past) => past.fork(said),
            None => Ok(self.forks.iter().find(|f| f.event.said() == said).cloned()),
        }
    }

    /// The events a recovery rotation superseded: the disputed branches.
    pub fn superseded(&self) -> Result<Cow<'_, [Message]>> {
        match &self.past {
            Some(past) => past.superseded().map(Cow::Owned),
            None => Ok(Cow::Borrowed(&self.superseded)),
        }
    }

    /// How many events recovery rotations superseded.
    pub fn superseded_count(&self) -> u128 {
        self.seen - self.length()
    }

    /// Whether a recovery rotation superseded the event with this digest.
    fn is_superseded(&self, said: &str) -> Result<bool> {
        match &self.past {
            Some(past) => match past.seen(said)? {
                Some(first_seen) => past.is_superseded(first_seen),
                None => Ok(false),
            },
            None => Ok(self.superseded.iter().any(|m| m.event.said() == said)),
        }
    }

    pub fn is_duplicitous(&self) -> bool {
        !self.forks.is_empty() || self.past.as_ref().is_some_and(|p| p.forked)
    }

    /// The sequence number of the accepted event that anchors a seal naming this event.
    pub fn anchor_of(&self, pre: &str, sn: u128, said: &str) -> Result<Option<u128>> {
        Ok(self.anchor_place(pre, sn, said)?.map(|a| a.sn))
    }

    fn anchor_place(&self, pre: &str, sn: u128, said: &str) -> Result<Option<Anchor>> {
        // A key event seal: the labels `i`, `s` and `d` and no others. A field map with more is
        // data, and anchors nothing.
        self.place_of(&Seal::Event {
            i: pre.to_string(),
            s: sn,
            d: said.to_string(),
        })
    }

    /// The first accepted event that anchors a seal, and the seal's place in its list.
    fn place_of(&self, seal: &Seal) -> Result<Option<Anchor>> {
        if let Some(past) = &self.past {
            let found = past.sealed(&seal.to_json())?.and_then(|s| s.first);
            return Ok(found.filter(|at| at.sn < self.length()));
        }
        let Some(&(at, place)) = self.sealed.get(seal_digest(&seal.to_json()).as_bytes()) else {
            return Ok(None);
        };
        // The index is a way to the place and no more: what is found there is read as a search
        // reads it. Two seals with one digest would share a place, and the search then decides.
        let found = self.entries.get(at).filter(|e| {
            let anchor = e.message.event.anchors().get(place);
            anchor.and_then(Seal::of).as_ref() == Some(seal)
        });
        Ok(match found {
            Some(e) => Some(Anchor {
                sn: e.state.sn,
                said: e.state.said.clone(),
                place,
            }),
            None => self.searched(seal),
        })
    }

    /// The same, of the events in memory, by reading each from the first.
    fn searched(&self, seal: &Seal) -> Option<Anchor> {
        self.entries.iter().find_map(|e| {
            let place = e
                .message
                .event
                .anchors()
                .iter()
                .position(|a| Seal::of(a).as_ref() == Some(seal))?;
            Some(Anchor {
                sn: e.state.sn,
                said: e.state.said.clone(),
                place,
            })
        })
    }

    /// Every seal the accepted events anchor, with the sequence number of its event. The
    /// first event that does not read back from the store is given as an error, and ends them.
    pub fn seals(&self) -> impl Iterator<Item = Result<(u128, Seal)>> + '_ {
        self.messages().enumerate().flat_map(|(sn, message)| {
            let seals: Vec<Result<(u128, Seal)>> = match message {
                Ok(message) => message
                    .event
                    .anchors()
                    .iter()
                    .filter_map(Seal::of)
                    .map(|seal| Ok((sn as u128, seal)))
                    .collect(),
                Err(e) => vec![Err(e)],
            };
            seals
        })
    }

    /// The sequence number of the first accepted event that anchors this seal.
    pub fn find_seal(&self, seal: &Seal) -> Result<Option<u128>> {
        Ok(self.place_of(seal)?.map(|a| a.sn))
    }

    /// Whether an event a recovery rotation superseded anchored this seal. This tells a registry
    /// event orphaned by a recovery, which is itself superseded, from one the log never anchored,
    /// which is an error. A later event may anchor the same registry event afresh (the owner
    /// stores it again), so an accepted anchor does not rule a superseded one out: the stored copy
    /// anchored only by the superseded event is still rolled back.
    pub fn superseded_anchor(&self, seal: &Seal) -> Result<bool> {
        Ok(self.superseded()?.iter().any(|m| {
            m.event
                .anchors()
                .iter()
                .any(|a| Seal::of(a).as_ref() == Some(seal))
        }))
    }

    /// The first-seen number of the first event, accepted or since superseded, whose list of
    /// anchors holds this value, a seal or any other data.
    pub fn first_anchoring(&self, data: &Value) -> Result<Option<u128>> {
        if let Some(past) = &self.past {
            let found = past.sealed(data)?.map(|s| s.seen);
            return Ok(found.filter(|first_seen| *first_seen < self.seen));
        }
        for replayed in self.replay() {
            let (first_seen, message) = replayed?;
            if message.event.anchors().contains(data) {
                return Ok(Some(first_seen));
            }
        }
        Ok(None)
    }

    /// The first-seen number of the event with this digest, accepted or since superseded.
    pub fn first_seen(&self, said: &str) -> Result<Option<u128>> {
        if let Some(past) = &self.past {
            return Ok(past.seen(said)?.filter(|at| *at < self.seen));
        }
        let accepted = self.entries.iter().map(|e| (e.first_seen, &e.message));
        let superseded = self.superseded_seen.iter().map(|(n, _)| *n);
        Ok(accepted
            .chain(superseded.zip(&self.superseded))
            .find(|(_, m)| m.event.said() == said)
            .map(|(number, _)| number))
    }

    /// The sequence number of the accepted event with this digest.
    pub(crate) fn sn_of(&self, said: &str) -> Result<Option<u128>> {
        let Some(past) = &self.past else {
            let at = self
                .entries
                .iter()
                .position(|e| e.message.event.said() == said);
            return Ok(at.map(|at| at as u128));
        };
        let Some(first_seen) = self.first_seen(said)? else {
            return Ok(None);
        };
        let sn = past.record(first_seen)?.message.event.sn()?;
        let accepted = self.event_at(sn)?.is_some_and(|e| e.said() == said);
        Ok(accepted.then_some(sn))
    }

    /// Every event the log accepted, in the order it first saw them, each with its first-seen
    /// number. Superseded events are among them. The first event that does not read back from
    /// the store is given as an error, and ends them.
    pub fn replay(&self) -> impl Iterator<Item = Result<(u128, Cow<'_, Message>)>> {
        self.replayed(0)
            .map(|seen| seen.map(|(number, _, message)| (number, message)))
    }

    /// The replay as messages to send, from the first-seen number `from` on: each carries its
    /// first-seen number and time as an attachment, where the log was told the time
    /// ([`Log::set_time`]). An error ends them, as it ends [`Kel::replay`].
    pub fn replay_messages(&self, from: u128) -> impl Iterator<Item = Result<Message>> + '_ {
        self.replayed(from).map(|seen| {
            let (number, at, message) = seen?;
            let mut message = message.into_owned();
            message.first_seen = at.map(|when| (number, when));
            Ok(message)
        })
    }

    /// Each event with its first-seen number and time, from the number `from` on.
    fn replayed(&self, from: u128) -> impl Iterator<Item = Result<Seen<'_>>> {
        let mut all: Vec<Seen<'_>> = Vec::new();
        if self.past.is_none() {
            all.extend(
                self.entries
                    .iter()
                    .map(|e| (e.first_seen, e.seen_at.clone(), Cow::Borrowed(&e.message)))
                    .chain(
                        self.superseded
                            .iter()
                            .zip(&self.superseded_seen)
                            .map(|(m, (number, at))| (*number, at.clone(), Cow::Borrowed(m))),
                    )
                    .filter(|(number, ..)| *number >= from),
            );
            all.sort_by_key(|(number, ..)| *number);
        }
        let mut next = from;
        let stored = std::iter::from_fn(move || {
            let past = self.past.as_ref().filter(|_| next < self.seen)?;
            let number = next;
            Some(match past.record(number) {
                Ok(record) => {
                    next += 1;
                    Ok((number, record.at, Cow::Owned(record.message)))
                }
                Err(e) => {
                    next = u128::MAX;
                    Err(e)
                }
            })
        });
        all.into_iter().map(Ok).chain(stored)
    }

    /// The identifiers whose endorsements of the event at `sn` verify, with the indices of their
    /// keys that signed.
    pub fn endorsements_at(&self, sn: u128) -> Result<Vec<Endorsement>> {
        Ok(self
            .message_at(sn)?
            .map(|m| m.into_owned().endorsements)
            .unwrap_or_default())
    }

    // ---- changes: each is made whole or, on an error, not at all ----

    /// Adds an event. `superseded` is whether the store already has it as since superseded,
    /// which a log that opens finds out when it comes to the rotation that did it.
    fn push(&mut self, entry: Entry, superseded: bool) -> Result<()> {
        if let Some(past) = &self.past {
            past.push(&entry, superseded)?;
        }
        self.seen += 1;
        if self.past.is_none() {
            // The first place of each seal stays: an event that anchors one again adds nothing.
            let at = self.entries.len();
            for (place, anchor) in entry.message.event.anchors().iter().enumerate() {
                if let Some(seal) = Seal::of(anchor) {
                    let digest = seal_digest(&seal.to_json());
                    self.sealed.entry(*digest.as_bytes()).or_insert((at, place));
                }
            }
        }
        self.entries.push(entry);
        if self.past.is_some() && self.entries.len() > RECENT {
            self.entries.remove(0);
            self.from += 1;
        }
        Ok(())
    }

    /// Takes the events from `sn` on out of the log, as superseded. Gives their first-seen
    /// numbers, each with whether the store already had it so.
    fn supersede(&mut self, sn: u128) -> Result<Vec<(u128, bool)>> {
        let resident = usize::try_from(sn.saturating_sub(self.from))
            .map_err(|_| Error("a sequence number is too large".into()))?;
        if let Some(past) = &mut self.past {
            let replaced = past.supersede(sn, self.from + self.entries.len() as u128)?;
            self.entries.truncate(resident);
            self.from = self.from.min(sn);
            return Ok(replaced);
        }
        let mut seen = Vec::new();
        for entry in self.entries.drain(resident..) {
            seen.push((entry.first_seen, false));
            self.superseded.push(entry.message);
            self.superseded_seen.push((entry.first_seen, entry.seen_at));
            self.superseded_from.push((entry.order, entry.source));
        }
        // The first event that anchors a seal stays where it is before those taken out, and any
        // other is among them.
        self.sealed.retain(|_, (at, _)| *at < resident);
        Ok(seen)
    }

    fn add_fork(&mut self, message: Message, order: u64, source: Source) -> Result<()> {
        match &mut self.past {
            Some(past) => past.add_fork(&message, order, source),
            None => {
                self.forks.push(message);
                self.forks_from.push((order, source));
                Ok(())
            }
        }
    }

    /// Changes what is attached to the event at `sn`. `join` gives how many attachments it
    /// added. Gives that, and the event's first-seen number.
    fn attach(
        &mut self,
        sn: u128,
        join: impl FnOnce(&mut Message) -> usize,
    ) -> Result<(usize, u128)> {
        let mut entry = match self.entry(sn)? {
            Some(entry) => entry.into_owned(),
            None => return err(format!("the log holds no event at sequence number {sn}")),
        };
        let added = join(&mut entry.message);
        let first_seen = entry.first_seen;
        if added > 0 {
            if let Some(past) = &self.past {
                past.put(&entry, false)?;
            }
            let at = sn.checked_sub(self.from).map(|at| at as usize);
            if let Some(held) = at.and_then(|at| self.entries.get_mut(at)) {
                *held = entry;
            }
        }
        Ok((added, first_seen))
    }
}

/// An event of a replay: its first-seen number, the time it was first seen, and its message.
type Seen<'a> = (u128, Option<String>, Cow<'a, Message>);

/// How many of the latest events of a log stay in memory where the log is read through its
/// store: the one the next event is checked against. An event and the state after it take
/// about 5 KB, and an older one is read back in well under a millisecond.
const RECENT: usize = 1;

// ---- a log's past, in its store ----

/// The events of one log that are not in memory. Each is read from the log's [`Book`], which
/// holds it to a digest in memory: what is read is what was verified and written, with its
/// signatures and receipts, its first-seen place, the key state it made and whether it was
/// superseded, or it is an error.
#[derive(Debug, Clone)]
struct Past {
    book: Book,
    pre: String,
    /// Whether the log holds a fork.
    forked: bool,
    /// The first-seen number of the last event superseded. Another one in the store means the
    /// log was recovered after this copy of it was read.
    replaced: Option<u128>,
}

/// A stored event without the state it made.
struct Record {
    first_seen: u128,
    order: u64,
    source: Source,
    at: Option<String>,
    superseded: bool,
    message: Message,
}

/// What the index holds of a value anchored in a log.
struct Sealed {
    /// The first-seen number of the first event that anchors it, superseded or not.
    seen: u128,
    /// The first accepted event that anchors it as a seal.
    first: Option<Anchor>,
}

impl Sealed {
    fn write(&self) -> Vec<u8> {
        let first = self.first.as_ref();
        let first = first.map(|a| json!([format!("{:x}", a.sn), a.place, a.said]));
        json!([format!("{:x}", self.seen), first])
            .to_string()
            .into_bytes()
    }

    fn read(value: &[u8]) -> Option<Self> {
        let value: Value = serde_json::from_slice(value).ok()?;
        let hex = |v: &Value| u128::from_str_radix(v.as_str()?, 16).ok();
        Some(Self {
            seen: hex(&value[0])?,
            first: match &value[1] {
                Value::Null => None,
                at => Some(Anchor {
                    sn: hex(&at[0])?,
                    place: usize::try_from(at[1].as_u64()?).ok()?,
                    said: at[2].as_str()?.to_string(),
                }),
            },
        })
    }
}

/// The digest a value anchored in an event is found by. Two values that are equal have one,
/// whatever the order of their fields.
fn seal_key(value: &Value) -> String {
    seal_digest(value).to_hex().to_string()
}

/// That digest, as its bytes.
fn seal_digest(value: &Value) -> blake3::Hash {
    fn write(value: &Value, out: &mut String) {
        match value {
            Value::Object(map) => {
                let mut fields: Vec<_> = map.iter().collect();
                fields.sort_by_key(|(label, _)| *label);
                out.push('{');
                for (label, value) in fields {
                    out.push_str(&Value::String(label.clone()).to_string());
                    out.push(':');
                    write(value, out);
                    out.push(',');
                }
                out.push('}');
            }
            Value::Array(items) => {
                out.push('[');
                for item in items {
                    write(item, out);
                    out.push(',');
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut text = String::new();
    write(value, &mut text);
    blake3::hash(text.as_bytes())
}

/// The records of the index, by their second key part, after the identifier.
mod index {
    /// The digest of an event: its first-seen number.
    pub(super) const SAID: &str = "d";
    /// The first-seen number of a superseded event.
    pub(super) const REPLACED: &str = "x";
    /// A sequence number whose event has another first-seen number: that number.
    pub(super) const PLACE: &str = "p";
    /// The digest of an anchored value: where it is anchored.
    pub(super) const SEAL: &str = "s";
    /// The place of a fork among the forks of the log: its digest.
    pub(super) const FORK: &str = "f";
}

fn malformed(what: &str, pre: &str) -> Error {
    Error(format!("the store holds {what} of {pre} not in its form"))
}

fn number_in(value: &[u8], pre: &str) -> Result<u128> {
    std::str::from_utf8(value)
        .ok()
        .and_then(|text| u128::from_str_radix(text, 16).ok())
        .ok_or_else(|| malformed("a number", pre))
}

/// The stored form of an accepted event.
fn event_record(entry: &Entry, superseded: bool) -> Result<Vec<u8>> {
    let Entry {
        message,
        order,
        source,
        seen_at,
        ..
    } = entry;
    seen_record(message, *order, *source, seen_at, superseded)
}

fn seen_record(
    message: &Message,
    order: u64,
    source: Source,
    at: &Option<String>,
    superseded: bool,
) -> Result<Vec<u8>> {
    let fields = json!({
        "order": order,
        "from": source_name(source),
        "at": at,
        "superseded": superseded,
    });
    Ok(store::pack(&fields, &message.encode_bytes()?))
}

fn fork_record(message: &Message, order: u64, source: Source) -> Result<Vec<u8>> {
    let fields = json!({ "order": order, "from": source_name(source) });
    Ok(store::pack(&fields, &message.encode_bytes()?))
}

/// The key state an establishment event made and the place of its delegating seal, as stored.
/// Its identifier and sequence number are in the record's key.
fn state_record(entry: &Entry) -> Vec<u8> {
    let state = &entry.state;
    let anchor = entry.delegation.as_ref();
    json!({
        "k": state.keys,
        "kt": state.threshold.to_json(),
        "n": state.next,
        "nt": state.next_threshold.to_json(),
        "b": state.witnesses,
        "bt": state.witness_threshold,
        "di": state.delegator,
        "c": state.config,
        "rb": state.registrar_backers,
        "a": anchor.map(|a| json!([format!("{:x}", a.sn), a.place, a.said])),
    })
    .to_string()
    .into_bytes()
}

fn state_of(value: &[u8], pre: &str, sn: u128, said: &str) -> Result<(KeyState, Option<Anchor>)> {
    let fields: said::Sad =
        serde_json::from_slice(value).map_err(|_| malformed("a key state", pre))?;
    let anchor = match &fields["a"] {
        Value::Null => None,
        at => {
            let read = || {
                Some(Anchor {
                    sn: u128::from_str_radix(at[0].as_str()?, 16).ok()?,
                    place: usize::try_from(at[1].as_u64()?).ok()?,
                    said: at[2].as_str()?.to_string(),
                })
            };
            Some(read().ok_or_else(|| malformed("a delegation", pre))?)
        }
    };
    let state = KeyState {
        pre: pre.to_string(),
        sn,
        said: said.to_string(),
        keys: said::texts(&fields, "k")?,
        threshold: Threshold::from_json(&fields["kt"])?,
        next: said::texts(&fields, "n")?,
        next_threshold: Threshold::from_json(&fields["nt"])?,
        witnesses: said::texts(&fields, "b")?,
        witness_threshold: fields["bt"].as_u64().unwrap_or(u64::MAX),
        last_establishment: sn,
        delegator: fields["di"].as_str().map(String::from),
        config: said::texts(&fields, "c")?,
        registrar_backers: fields["rb"] == Value::Bool(true),
    };
    Ok((state, anchor))
}

impl Past {
    fn key(&self, second: &str) -> Vec<u8> {
        store::key(&[&self.pre, second])
    }

    fn index(&self, kind: &str, of: &str) -> Vec<u8> {
        store::key(&[&self.pre, kind, of])
    }

    /// The log of `pre` as the book holds it, its latest event in memory. Nothing where the
    /// book holds no event of it.
    fn load(book: &Book, pre: &str) -> Result<Option<Kel>> {
        let mut past = Self {
            book: book.clone(),
            pre: pre.to_string(),
            forked: false,
            replaced: None,
        };
        let Some((key, _)) = book.last(EVENTS, &past.key(""), None)? else {
            return Ok(None);
        };
        // The event first seen last is the latest accepted: nothing supersedes it without
        // taking its place.
        let first_seen = second_number(&key, pre)?;
        past.replaced = past.last_replaced()?;
        past.forked = !book.page(FORKS, &past.key(""), &[], 1)?.is_empty();
        let latest = past.made(past.record(first_seen)?)?;
        Ok(Some(Kel {
            from: latest.state.sn,
            seen: first_seen + 1,
            entries: vec![latest],
            past: Some(past),
            ..Kel::default()
        }))
    }

    fn last_replaced(&self) -> Result<Option<u128>> {
        let last = self
            .book
            .last(INDEX, &self.index(index::REPLACED, ""), None)?;
        last.map(|(key, _)| third_number(&key, &self.pre))
            .transpose()
    }

    /// The accepted or superseded event with a first-seen number.
    fn record(&self, first_seen: u128) -> Result<Record> {
        let key = self.key(&store::number(first_seen));
        match self.book.get(EVENTS, &key)? {
            Some(value) => record_of(&value, &self.pre, first_seen),
            None => err(format!(
                "the store holds no event of {} with the first-seen number {first_seen}",
                self.pre
            )),
        }
    }

    /// The accepted event at a sequence number, which the log is known to hold.
    fn accepted(&self, sn: u128) -> Result<Record> {
        if self.last_replaced()? != self.replaced {
            return err(format!(
                "the log of {} was recovered after it was read: read it again",
                self.pre
            ));
        }
        // The two numbers are one until a recovery.
        let mut first_seen = sn;
        if self.replaced.is_some() {
            let place = self.index(index::PLACE, &store::number(sn));
            if let Some(at) = self.book.get(INDEX, &place)? {
                first_seen = number_in(&at, &self.pre)?;
            }
        }
        let record = self.record(first_seen)?;
        if record.message.event.sn()? != sn {
            return Err(malformed("the place of an event", &self.pre));
        }
        Ok(record)
    }

    fn entry(&self, sn: u128) -> Result<Entry> {
        self.made(self.accepted(sn)?)
    }

    /// An accepted event with the state it made: that of the establishment event it is, or of
    /// the last before it.
    fn made(&self, record: Record) -> Result<Entry> {
        let event = &record.message.event;
        let sn = event.sn()?;
        let mut before = self.key(&store::number(sn));
        before.push(0);
        let Some((key, value)) = self.book.last(STATES, &self.key(""), Some(&before))? else {
            return Err(malformed("no key state", &self.pre));
        };
        let established = second_number(&key, &self.pre)?;
        let (mut state, delegation) = state_of(&value, &self.pre, established, event.said())?;
        state.sn = sn;
        Ok(Entry {
            state,
            delegation: delegation.filter(|_| established == sn),
            first_seen: record.first_seen,
            seen_at: record.at,
            order: record.order,
            source: record.source,
            message: record.message,
        })
    }

    fn seen(&self, said: &str) -> Result<Option<u128>> {
        match self.book.get(INDEX, &self.index(index::SAID, said))? {
            Some(value) => number_in(&value, &self.pre).map(Some),
            None => Ok(None),
        }
    }

    fn is_superseded(&self, first_seen: u128) -> Result<bool> {
        let key = self.index(index::REPLACED, &store::number(first_seen));
        self.book.has(INDEX, &key)
    }

    /// The superseded events, in the order they were first seen, which is the order they were
    /// superseded in: a recovery takes the place of the latest events.
    fn superseded(&self) -> Result<Vec<Message>> {
        self.book
            .scan(INDEX, self.index(index::REPLACED, ""), Vec::new())
            .map(|found| {
                let first_seen = third_number(&found?.0, &self.pre)?;
                Ok(self.record(first_seen)?.message)
            })
            .collect()
    }

    fn fork(&self, said: &str) -> Result<Option<Message>> {
        match self.book.get(FORKS, &self.key(said))? {
            Some(value) => Ok(Some(record_of(&value, &self.pre, 0)?.message)),
            None => Ok(None),
        }
    }

    fn forks(&self) -> Result<Vec<Message>> {
        let mut forks = self
            .book
            .scan(FORKS, self.key(""), Vec::new())
            .map(|found| record_of(&found?.1, &self.pre, 0))
            .collect::<Result<Vec<Record>>>()?;
        forks.sort_by_key(|f| f.order);
        Ok(forks.into_iter().map(|f| f.message).collect())
    }

    fn fork_count(&self) -> Result<u128> {
        let last = self.book.last(INDEX, &self.index(index::FORK, ""), None)?;
        Ok(match last {
            Some((key, _)) => third_number(&key, &self.pre)? + 1,
            None => 0,
        })
    }

    fn forks_from(&self, after: u128) -> Result<Vec<Message>> {
        let mut from = self.index(index::FORK, &store::number(after));
        let mut forks = Vec::new();
        for found in self.book.scan(
            INDEX,
            self.index(index::FORK, ""),
            std::mem::take(&mut from),
        ) {
            let said = String::from_utf8(found?.1).map_err(|_| malformed("a fork", &self.pre))?;
            let fork = self.fork(&said)?;
            forks.push(fork.ok_or_else(|| malformed("a fork", &self.pre))?);
        }
        Ok(forks)
    }

    fn sealed(&self, value: &Value) -> Result<Option<Sealed>> {
        self.sealed_by(&seal_key(value))
    }

    fn sealed_by(&self, digest: &str) -> Result<Option<Sealed>> {
        match self.book.get(INDEX, &self.index(index::SEAL, digest))? {
            Some(value) => Sealed::read(&value)
                .map(Some)
                .ok_or_else(|| malformed("the place of a seal", &self.pre)),
            None => Ok(None),
        }
    }

    // Each change reads what it needs first and then puts it all, so that one that fails
    // changes nothing.

    fn put(&self, entry: &Entry, superseded: bool) -> Result<()> {
        let key = self.key(&store::number(entry.first_seen));
        self.book
            .put(EVENTS, &key, event_record(entry, superseded)?);
        Ok(())
    }

    fn push(&self, entry: &Entry, superseded: bool) -> Result<()> {
        let event = &entry.message.event;
        let (sn, first_seen) = (entry.state.sn, entry.first_seen);
        let mut seals: BTreeMap<String, Sealed> = BTreeMap::new();
        for (place, anchor) in event.anchors().iter().enumerate() {
            let mut note = |key: String, seal: bool| -> Result<()> {
                let mut held = match seals.remove(&key) {
                    Some(held) => held,
                    None => self.sealed_by(&key)?.unwrap_or(Sealed {
                        seen: u128::MAX,
                        first: None,
                    }),
                };
                match seal {
                    true if held.first.is_none() => {
                        held.first = Some(Anchor {
                            sn,
                            said: event.said().to_string(),
                            place,
                        });
                    }
                    true => {}
                    false => held.seen = held.seen.min(first_seen),
                }
                seals.insert(key, held);
                Ok(())
            };
            note(seal_key(anchor), false)?;
            if let Some(seal) = Seal::of(anchor) {
                note(seal_key(&seal.to_json()), true)?;
            }
        }
        let record = event_record(entry, superseded)?;
        let number = store::number(first_seen);
        let first_seen = format!("{first_seen:x}").into_bytes();
        self.book.put(EVENTS, &self.key(&number), record);
        self.book.put(
            INDEX,
            &self.index(index::SAID, event.said()),
            first_seen.clone(),
        );
        if entry.first_seen != sn {
            let place = self.index(index::PLACE, &store::number(sn));
            self.book.put(INDEX, &place, first_seen);
        }
        if entry.state.last_establishment == sn {
            let key = self.key(&store::number(sn));
            self.book.put(STATES, &key, state_record(entry));
        }
        for (key, sealed) in seals {
            let key = self.index(index::SEAL, &key);
            self.book.put(INDEX, &key, sealed.write());
        }
        Ok(())
    }

    /// Marks the events from `sn` to before `end` superseded, and takes them out of the index
    /// of what is accepted. Gives their first-seen numbers, each with whether it was marked so
    /// already.
    fn supersede(&mut self, sn: u128, end: u128) -> Result<Vec<(u128, bool)>> {
        let mut replaced = Vec::new();
        let mut seals: BTreeMap<String, Sealed> = BTreeMap::new();
        for at in sn..end {
            let record = self.accepted(at)?;
            let marked = record.superseded;
            let entry = self.made(record)?;
            for anchor in entry.message.event.anchors() {
                let Some(seal) = Seal::of(anchor) else {
                    continue;
                };
                let key = seal_key(&seal.to_json());
                if seals.contains_key(&key) {
                    continue;
                }
                if let Some(mut held) = self.sealed_by(&key)? {
                    // The first event that anchors it stays where it is before those taken out,
                    // and any other is among them.
                    held.first = held.first.filter(|a| a.sn < sn);
                    seals.insert(key, held);
                }
            }
            let record = event_record(&entry, true)?;
            replaced.push((at, (entry.first_seen, marked), record));
        }
        for (at, (first_seen, _), record) in &replaced {
            let number = store::number(*first_seen);
            self.book.put(EVENTS, &self.key(&number), record.clone());
            self.book
                .put(INDEX, &self.index(index::REPLACED, &number), Vec::new());
            let place = store::number(*at);
            self.book.delete(INDEX, &self.index(index::PLACE, &place));
            self.book.delete(STATES, &self.key(&place));
        }
        for (key, sealed) in seals {
            let key = self.index(index::SEAL, &key);
            self.book.put(INDEX, &key, sealed.write());
        }
        let replaced: Vec<_> = replaced.into_iter().map(|(_, seen, _)| seen).collect();
        self.replaced = replaced.last().map(|(seen, _)| *seen).or(self.replaced);
        Ok(replaced)
    }

    fn add_fork(&mut self, message: &Message, order: u64, source: Source) -> Result<()> {
        let (said, record) = (message.event.said(), fork_record(message, order, source)?);
        let place = self.index(index::FORK, &store::number(self.fork_count()?));
        self.book.put(FORKS, &self.key(said), record);
        self.book.put(INDEX, &place, said.as_bytes().to_vec());
        self.forked = true;
        Ok(())
    }
}

/// The number that is the second, or the third, part of a key under an identifier.
fn part_number(key: &[u8], pre: &str, part: usize) -> Result<u128> {
    let parts = store::parts(key)?;
    match parts.get(part) {
        Some(number) => store::number_of(number),
        None => Err(malformed("a record", pre)),
    }
}

fn second_number(key: &[u8], pre: &str) -> Result<u128> {
    part_number(key, pre, 1)
}

fn third_number(key: &[u8], pre: &str) -> Result<u128> {
    part_number(key, pre, 2)
}

/// The event or fork of `pre` a stored value holds.
fn record_of(value: &[u8], pre: &str, first_seen: u128) -> Result<Record> {
    let (fields, body) = store::unpack(value)?;
    let Some(order) = fields["order"].as_u64() else {
        return Err(malformed("an event", pre));
    };
    let message = stored_message(body)?;
    if message.event.pre() != pre {
        return err(format!(
            "the store holds an event of {} among the records of {pre}",
            message.event.pre()
        ));
    }
    Ok(Record {
        first_seen,
        order,
        source: source_of(&fields),
        at: fields["at"].as_str().map(String::from),
        superseded: fields["superseded"].as_bool().unwrap_or(false),
        message,
    })
}

/// The logs a [`Log`] holds, by identifier: all of them in memory, or, where the log reads
/// through its store ([`Log::open_through`]), as many as its limit, and each of the rest read
/// back from the store when it is asked for.
#[derive(Default)]
struct Kels {
    held: BTreeMap<String, Arc<Kel>>,
    /// Every identifier whose log is held, in memory or in the store.
    known: BTreeSet<String>,
    /// When each log in memory was last changed, for the choice of which to drop.
    used: BTreeMap<String, u64>,
    tick: u64,
    through: Option<Through>,
}

/// The store a log reads through, and how many logs it keeps in memory.
struct Through {
    book: Book,
    limit: usize,
    /// Logs read back for a call that only reads, at most `limit` of them. They are dropped
    /// when the log next takes an event.
    read: Mutex<BTreeMap<String, Arc<Kel>>>,
}

impl Through {
    /// A log the book is known to hold.
    fn load(&self, pre: &str) -> Result<Kel> {
        match Past::load(&self.book, pre)? {
            Some(kel) => Ok(kel),
            None => err(format!(
                "the store holds no record of {pre}, whose log it held"
            )),
        }
    }
}

impl Clone for Kels {
    /// A copy of a log read through its store has a book of its own, with what the first had
    /// not yet written, and reads the same store. It keeps no log in memory: each would
    /// write to the book it came from.
    fn clone(&self) -> Self {
        let through = self.through.as_ref().map(|through| Through {
            book: through.book.detach(),
            limit: through.limit,
            read: Mutex::default(),
        });
        let (held, used) = match &through {
            Some(_) => Default::default(),
            None => (self.held.clone(), self.used.clone()),
        };
        Self {
            held,
            known: self.known.clone(),
            used,
            tick: self.tick,
            through,
        }
    }
}

impl std::fmt::Debug for Kels {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Kels")
            .field("held", &self.held)
            .field("known", &self.known.len())
            .field("limit", &self.through.as_ref().map(|t| t.limit))
            .finish()
    }
}

/// A log being opened through its store.
#[derive(Debug, Clone, Default)]
struct Opening {
    /// Whether the event being replayed is stored as since superseded.
    superseded: bool,
    /// How many events replayed so far were stored so, less those the replay superseded.
    unborne: u128,
    /// The identifiers with an event whose endorser's log was not yet replayed that far.
    endorsed: BTreeSet<String>,
}

/// The logs a verifier holds, by identifier. A delegated event is checked against its delegator's log here.
#[derive(Debug, Clone)]
pub struct Log {
    kels: Kels,
    escrows: Escrows,
    own: BTreeSet<String>,
    /// For each identifier of the validator's own: how many acceptances came before it was named.
    own_from: BTreeMap<String, u64>,
    /// Events a registrar backer anchored on its ledger, as this validator read the ledger:
    /// the event's identifier and digest, and the registrar.
    ledger: BTreeSet<(String, String, String)>,
    now: Option<String>,
    /// The order the next acceptance gets.
    order: u64,
    /// What changed since the store was last told: events by identifier and first-seen number,
    /// forks by identifier and digest, and whether the identifiers of the validator's own or
    /// the ledger records did.
    touched: BTreeSet<(String, u128)>,
    touched_forks: BTreeSet<(String, String)>,
    touched_own: bool,
    touched_ledger: bool,
    /// While the log opens through its store: what the stored records say that the replay has
    /// yet to bear out.
    opening: Option<Opening>,
    /// The most messages the escrows hold. A message past it is refused: an escrow fills on
    /// references anyone can make up.
    pub escrow_limit: usize,
}

impl Default for Log {
    fn default() -> Self {
        Self {
            kels: Kels::default(),
            escrows: Escrows::default(),
            own: BTreeSet::new(),
            own_from: BTreeMap::new(),
            ledger: BTreeSet::new(),
            now: None,
            order: 0,
            touched: BTreeSet::new(),
            touched_forks: BTreeSet::new(),
            touched_own: false,
            touched_ledger: false,
            opening: None,
            escrow_limit: 10_000,
        }
    }
}

impl Log {
    pub fn new() -> Self {
        Self::default()
    }

    /// The log of `pre`, where the log holds one. Where the log reads through its store and the
    /// store no longer gives that log as it was written, nothing is given either: [`Log::read`]
    /// says which of the two it is.
    pub fn kel(&self, pre: &str) -> Option<Arc<Kel>> {
        self.read(pre).ok().flatten()
    }

    /// The log of `pre`, nothing where the log holds none, and an error where it is in the
    /// store and does not read back: the store was altered, or could not be read.
    pub fn read(&self, pre: &str) -> Result<Option<Arc<Kel>>> {
        if let Some(held) = self.kels.held.get(pre) {
            return Ok(Some(Arc::clone(held)));
        }
        let Some(through) = &self.kels.through else {
            return Ok(None);
        };
        if !self.kels.known.contains(pre) {
            return Ok(None);
        }
        let mut read = through.read.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(kel) = read.get(pre) {
            return Ok(Some(Arc::clone(kel)));
        }
        let kel = Arc::new(through.load(pre)?);
        if read.len() >= through.limit {
            read.clear();
        }
        read.insert(pre.to_string(), Arc::clone(&kel));
        Ok(Some(kel))
    }

    /// Every identifier whose log the log holds, in memory or in its store.
    pub fn identifiers(&self) -> impl Iterator<Item = &String> {
        self.kels.known.iter()
    }

    /// How many events the log has taken in since it was first made, those a recovery superseded
    /// and the forks it kept among them. A log opened from its store goes on from the count it
    /// had.
    pub fn accepted(&self) -> u64 {
        self.order
    }

    /// How many logs are in memory now. A log that does not read through its store holds every
    /// log in memory, whole; one that does holds the latest few events of each.
    pub fn in_memory(&self) -> usize {
        self.kels.held.len()
    }

    /// The log of `pre` in memory, to change, made empty where the log holds none; an error
    /// where the store holds it and does not give it.
    fn kel_mut(&mut self, pre: &str) -> Result<&mut Kel> {
        let kels = &mut self.kels;
        if !kels.held.contains_key(pre) {
            let kel = match &kels.through {
                Some(through) if kels.known.contains(pre) => {
                    let mut read = through.read.lock().unwrap_or_else(PoisonError::into_inner);
                    match read.remove(pre) {
                        Some(kel) => kel,
                        None => Arc::new(through.load(pre)?),
                    }
                }
                Some(through) => Arc::new(Kel {
                    past: Some(Past {
                        book: through.book.clone(),
                        pre: pre.to_string(),
                        forked: false,
                        replaced: None,
                    }),
                    ..Kel::default()
                }),
                None => Arc::default(),
            };
            kels.held.insert(pre.to_string(), kel);
        }
        kels.tick += 1;
        kels.used.insert(pre.to_string(), kels.tick);
        match kels.held.get_mut(pre) {
            Some(kel) => Ok(Arc::make_mut(kel)),
            None => err(format!("the log of {pre} is not in memory to change")),
        }
    }

    /// Drops from memory the logs past the limit, the least recently changed first, and the
    /// logs read back for calls that only read. What a log dropped had yet to write waits in
    /// the book.
    fn trim(&mut self) {
        let kels = &mut self.kels;
        let Some(through) = &mut kels.through else {
            return;
        };
        let read = through.read.get_mut();
        read.unwrap_or_else(PoisonError::into_inner).clear();
        let excess = kels.held.len().saturating_sub(through.limit);
        if excess == 0 {
            return;
        }
        let mut by_use: Vec<(u64, &String)> = kels.used.iter().map(|(p, at)| (*at, p)).collect();
        by_use.sort();
        let drop: Vec<String> = by_use
            .into_iter()
            .take(excess)
            .map(|(_, pre)| pre.clone())
            .collect();
        for pre in drop {
            kels.held.remove(&pre);
            kels.used.remove(&pre);
        }
    }

    /// Names an identifier in which this validator has a part of its own: one it controls, one it
    /// witnesses under, or one that delegates. An event of that identifier, an event it witnesses
    /// or an event it delegates is then taken from a local source only.
    pub fn own(&mut self, pre: &str) {
        if self.own.insert(pre.to_string()) {
            self.own_from.insert(pre.to_string(), self.order);
            self.touched_own = true;
        }
    }

    /// Names an identifier in which this validator has no part of its own any longer: one whose
    /// keys it gave up, as when its controller rotated it to a wallet elsewhere. An event of that
    /// identifier is then taken from any source, on the checks every event passes, and the remote
    /// events that waited for a local copy ([`Escrow::Misfit`]) are tried again now. The events
    /// held stay as they are.
    ///
    /// A non-transferable identifier is refused: it cannot be handed on, and where it is the
    /// validator's own as a witness, the events it took before their receipts came hold only
    /// while it is.
    pub fn disown(&mut self, pre: &str) -> Result<()> {
        if !keys::is_transferable(pre).unwrap_or(true) {
            return err(format!(
                "{pre} is non-transferable: it stays the validator's own"
            ));
        }
        if self.own.remove(pre) {
            self.own_from.remove(pre);
            self.touched_own = true;
            self.sweep();
        }
        Ok(())
    }

    /// Records that the ledger of the registrar backer `registrar` holds, for good, the entry
    /// for the event of `pre` with the digest `said`. That is the registrar's support for the
    /// event, and it counts toward the backer threshold as a witness's receipt does, while the
    /// event's key state names its backers as registrars and `registrar` is one of them.
    ///
    /// [`Log::read_ledger`] finds this out from a ledger and records it. This is for a caller
    /// that read the ledger in its own way, over a network for one: it asks [`Log::wanted`]
    /// what to read, and records here only what the ledger answered as final. Nothing here
    /// checks what the caller says. Escrowed events are tried again.
    pub fn anchored_on_ledger(&mut self, pre: &str, said: &str, registrar: &str) -> Result<()> {
        if self.on_ledger(pre, said, registrar)? {
            return Ok(());
        }
        match &self.kels.through {
            Some(through) => {
                let key = store::key(&[pre, said, registrar]);
                through.book.put(LEDGER, &key, Vec::new());
            }
            None => {
                let entry = (pre.to_string(), said.to_string(), registrar.to_string());
                self.ledger.insert(entry);
                self.touched_ledger = true;
            }
        }
        self.sweep();
        Ok(())
    }

    /// The ledger entries the log waits on: for each event held back for its backers' support
    /// whose backers are registrars, each registrar not yet recorded as holding it, with the
    /// entry to look for on that registrar's ledger.
    pub fn wanted(&self) -> Result<Vec<(String, ledger::Entry)>> {
        let mut wanted = Vec::new();
        for held in self.escrows.iter() {
            if held.reason != Escrow::PartlyWitnessed {
                continue;
            }
            let event = &held.message.event;
            // The event was held for its backers alone, so the one before it is held.
            let state = self.state_after(&held.message)?;
            let Ok(sn) = event.sn() else {
                continue;
            };
            if !state.registrar_backers {
                continue;
            }
            for registrar in &state.witnesses {
                if !self.on_ledger(event.pre(), event.said(), registrar)? {
                    let entry = ledger::Entry {
                        pre: event.pre().to_string(),
                        sn,
                        said: event.said().to_string(),
                    };
                    wanted.push((registrar.clone(), entry));
                }
            }
        }
        wanted.sort();
        wanted.dedup();
        Ok(wanted)
    }

    /// Reads the ledger of `registrar` for every entry the log waits on from it
    /// ([`Log::wanted`]), records each the ledger holds for good, and gives their count. A
    /// pending entry is not counted: the caller reads again later. Where the ledger cannot be
    /// read, what was found before the error stays recorded.
    pub fn read_ledger(&mut self, registrar: &str, ledger: &dyn ledger::Read) -> Result<usize> {
        let mut found = 0;
        for (named, entry) in self.wanted()? {
            if named == registrar && ledger.find(&entry)?.is_final() {
                self.anchored_on_ledger(&entry.pre, &entry.said, registrar)?;
                found += 1;
            }
        }
        Ok(found)
    }

    /// Whether the validator recorded that `registrar` anchored this event on its ledger.
    pub fn on_ledger(&self, pre: &str, said: &str, registrar: &str) -> Result<bool> {
        match &self.kels.through {
            Some(through) => through
                .book
                .has(LEDGER, &store::key(&[pre, said, registrar])),
            None => Ok(self.ledger.contains(&(
                pre.to_string(),
                said.to_string(),
                registrar.to_string(),
            ))),
        }
    }

    /// Whether this validator has a part of its own in the identifier (see [`Log::own`]).
    pub fn owns(&self, pre: &str) -> bool {
        self.own.contains(pre)
    }

    /// The key state `message` would produce as the next event of its log, as the log is held.
    /// Nothing is verified but the event's own terms: its place, its keys and its witness list.
    pub fn state_after(&self, message: &Message) -> Result<KeyState> {
        let event = &message.event;
        let sn = event.sn()?;
        match event.ilk() {
            "icp" | "dip" => inception_state(event),
            "rot" | "drt" | "ixn" => {
                let prior = self.prior(event.pre(), sn)?.ok_or_else(|| {
                    Error(format!(
                        "the log of {} has no event before sequence number {sn}",
                        event.pre()
                    ))
                })?;
                match event.ilk() {
                    "ixn" => Ok(KeyState {
                        sn,
                        said: event.said().to_string(),
                        ..prior.clone()
                    }),
                    _ => Ok(rotation_state(&prior, message)?.0),
                }
            }
            other => err(format!("'{other}' is not a key event")),
        }
    }

    /// The key state before the event of `pre` at `sn`, where the log holds it.
    pub(crate) fn prior(&self, pre: &str, sn: u128) -> Result<Option<KeyState>> {
        match (sn.checked_sub(1), self.read(pre)?) {
            (Some(at), Some(kel)) => Ok(kel.state_at(at)?.map(Cow::into_owned)),
            _ => Ok(None),
        }
    }

    /// Checks a delegated event as its delegator must before approving it: the delegate's
    /// signatures meet their threshold and the witness receipts meet theirs. That the delegator
    /// has not yet anchored the event is no fault here. Nothing is accepted.
    pub fn check_delegated(&self, message: &Message) -> Result<()> {
        let event = &message.event;
        if !matches!(event.ilk(), "dip" | "drt") {
            return err("only a delegated inception or rotation is approved by a delegator");
        }
        let sn = event.sn()?;
        let prior = self.prior(event.pre(), sn)?;
        match self.validate(prior.as_ref(), message, Source::Local) {
            Ok(_) => Ok(()),
            Err(Fail {
                wait: Some(Escrow::Delegation),
                ..
            }) => Ok(()),
            Err(fail) => Err(fail.error),
        }
    }

    /// The time the log stores beside each event it accepts from now on, for example
    /// `2026-12-06T10:00:00.000000+00:00`. The crate reads no clock.
    pub fn set_time(&mut self, iso: &str) -> Result<()> {
        cesr::datetime(iso)?;
        self.now = Some(iso.to_string());
        Ok(())
    }

    /// The messages in escrow.
    pub fn escrowed(&self) -> &[Escrowed] {
        &self.escrows
    }

    /// Drops the escrowed messages `keep` does not keep: the caller's timeout.
    pub fn retain_escrowed(&mut self, keep: impl FnMut(&Escrowed) -> bool) {
        self.escrows.retain(keep);
    }

    /// The event a seal names: for a key event seal, the event with that identifier, sequence
    /// number and digest; for a latest establishment event seal, the latest inception or rotation
    /// of its identifier as the log holds it now.
    pub fn resolve(&self, seal: &Seal) -> Result<Option<Event>> {
        match seal {
            Seal::Event { i, s, d } => self.resolve_for(
                i,
                &Seal::Source {
                    s: *s,
                    d: d.clone(),
                },
            ),
            Seal::Last { i } => match self.read(i)? {
                Some(kel) => Ok(kel.last_establishment()?.map(Cow::into_owned)),
                None => Ok(None),
            },
            _ => Ok(None),
        }
    }

    /// The event a source event seal names in the log of `pre`, the identifier its context gives.
    pub fn resolve_for(&self, pre: &str, seal: &Seal) -> Result<Option<Event>> {
        match seal {
            Seal::Source { s, d } => Ok(self.event(pre, *s)?.filter(|e| e.said() == d)),
            other => self.resolve(other),
        }
    }

    /// The event of `pre` at `sn`, where the log holds it.
    pub(crate) fn event(&self, pre: &str, sn: u128) -> Result<Option<Event>> {
        match self.read(pre)? {
            Some(kel) => Ok(kel.event_at(sn)?.map(Cow::into_owned)),
            None => Ok(None),
        }
    }

    /// The latest key state of `pre`, where the log holds one.
    pub(crate) fn latest(&self, pre: &str) -> Result<Option<KeyState>> {
        Ok(self.read(pre)?.and_then(|kel| kel.state().cloned()))
    }

    /// The identifier a validator may treat `pre` as: its delegator, and so on up, for as long as
    /// each delegator states the trait `DID` (delegate is delegator).
    pub fn principal(&self, pre: &str) -> Result<String> {
        let mut at = pre.to_string();
        loop {
            let delegator = self.latest(&at)?.and_then(|s| s.delegator);
            match delegator {
                Some(d) if d != at && self.latest(&d)?.is_some_and(|s| s.has("DID")) => at = d,
                _ => return Ok(at),
            }
        }
    }

    /// Every message of a stream, in order; stops at the first that is refused.
    pub fn process_stream(&mut self, text: &str) -> Result<Vec<Outcome>> {
        Message::parse_stream(text)?
            .into_iter()
            .map(|m| self.process(m))
            .collect()
    }

    /// Every message of a stream of bytes: events in JSON, CBOR or MessagePack with attachments in
    /// text or binary. Stops at the first that is refused.
    pub fn process_bytes(&mut self, bytes: &[u8]) -> Result<Vec<Outcome>> {
        Message::parse_bytes(bytes)?
            .into_iter()
            .map(|m| self.process(m))
            .collect()
    }

    /// Every message of a stream of bytes, holding in escrow what may yet be cured.
    pub fn receive_bytes(&mut self, bytes: &[u8], source: Source) -> Result<Vec<Outcome>> {
        Message::parse_bytes(bytes)?
            .into_iter()
            .map(|m| self.receive(m, source))
            .collect()
    }

    /// Checks one remote message against the log of its identifier and, where it holds, takes it
    /// in. What cannot be accepted now is refused.
    pub fn process(&mut self, message: Message) -> Result<Outcome> {
        self.strict(message, Source::Remote)
    }

    /// The same for a message from a local source: the validator's own event, or one that reached
    /// it over a channel it protects.
    pub fn process_local(&mut self, message: Message) -> Result<Outcome> {
        self.strict(message, Source::Local)
    }

    fn strict(&mut self, message: Message, source: Source) -> Result<Outcome> {
        let outcome = self.take(message, source).map_err(|f| f.error)?;
        self.sweep();
        Ok(outcome)
    }

    /// Takes a message in, or holds it in escrow when a later arrival may cure what it lacks: the
    /// event before it, more signatures, more witness receipts, the delegator's seal, the event a
    /// receipt names, the log of an endorser, or the same event from a local source. Each
    /// acceptance tries the escrowed messages again. A message nothing can cure is refused.
    pub fn receive(&mut self, message: Message, source: Source) -> Result<Outcome> {
        if let Some(result) = self.join_escrowed(&message, source) {
            return result;
        }
        // A key event gathers any receipts that reached the log before it, so a receipt that
        // came before its event is not left stranded while the event then waits for its witnesses.
        let (message, borrowed) = self.gather_escrowed_receipts(message);
        match self.take(message.clone(), source) {
            Ok(outcome) => {
                self.sweep();
                Ok(outcome)
            }
            Err(Fail {
                wait: Some(reason),
                error,
                ..
            }) => {
                if self.escrows.len() >= self.escrow_limit {
                    // The event cannot wait: put the gathered receipts back so none is lost.
                    for held in borrowed {
                        self.escrows.push(held);
                    }
                    return err(format!("{}; and the escrow is full", error.0));
                }
                // The gathered receipts now ride with the event; they are not escrowed apart.
                let held = Escrowed {
                    reason,
                    message,
                    source,
                };
                if !self.escrows.contains(&held) {
                    self.escrows.push(held);
                }
                Ok(Outcome::Escrowed(reason))
            }
            Err(fail) => {
                // The event does not hold: restore the receipts gathered for it.
                for held in borrowed {
                    self.escrows.push(held);
                }
                Err(fail.error)
            }
        }
    }

    /// Takes out of escrow every receipt that waited for this key event, merging each into it,
    /// and returns them so they can be restored if the event turns out not to hold. A receipt
    /// message gathers nothing: [`Log::join_escrowed`] joins it to an escrowed event instead.
    fn gather_escrowed_receipts(&mut self, mut message: Message) -> (Message, Vec<Escrowed>) {
        if message.event.ilk() == "rct" {
            return (message, Vec::new());
        }
        let pre = message.event.pre().to_string();
        let said = message.event.said().to_string();
        let key = (true, pre.clone(), said.clone());
        if self
            .escrows
            .position(&key, |e| {
                e.message.event.ilk() == "rct"
                    && e.message.event.pre() == pre
                    && e.message.event.said() == said
            })
            .is_none()
        {
            return (message, Vec::new());
        }
        let ats: Vec<usize> = self
            .escrows
            .held
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                e.message.event.ilk() == "rct"
                    && e.message.event.pre() == pre
                    && e.message.event.said() == said
            })
            .map(|(at, _)| at)
            .collect();
        let mut borrowed = Vec::new();
        for at in ats.into_iter().rev() {
            let held = self.escrows.remove(at);
            merge(&mut message, &held.message);
            borrowed.push(held);
        }
        (message, borrowed)
    }

    /// Where an escrowed key event has this message's digest, the two are joined: the signatures,
    /// receipts and seals of both are tried together. A receipt message joins the event it names.
    fn join_escrowed(&mut self, message: &Message, source: Source) -> Option<Result<Outcome>> {
        let key = (
            false,
            message.event.pre().to_string(),
            message.event.said().to_string(),
        );
        let at = self.escrows.position(&key, |e| {
            e.message.event.ilk() != "rct"
                && e.message.event.pre() == message.event.pre()
                && e.message.event.said() == message.event.said()
        })?;
        let held = &self.escrows[at];
        let mut joined = held.message.clone();
        let added = merge(&mut joined, message);
        // A local copy of either makes the joined event local.
        let source = match (held.source, source) {
            (Source::Remote, Source::Remote) => Source::Remote,
            _ => Source::Local,
        };
        if added == 0 && source == held.source {
            return Some(Ok(Outcome::Escrowed(held.reason)));
        }
        Some(match self.take(joined.clone(), source) {
            Ok(outcome) => {
                self.escrows.remove(at);
                self.sweep();
                Ok(outcome)
            }
            Err(Fail {
                wait: Some(reason), ..
            }) => {
                self.escrows.replace(
                    at,
                    Escrowed {
                        reason,
                        message: joined,
                        source,
                    },
                );
                Ok(Outcome::Escrowed(reason))
            }
            // What was added does not hold: the escrowed event stays as it was.
            Err(fail) => Err(fail.error),
        })
    }

    /// Tries every escrowed message again, until a pass takes none. A pass tries them by
    /// identifier and sequence number, so a run of events that waited for the one before each
    /// is taken in one pass; those still waiting keep the order they came in.
    fn sweep(&mut self) {
        loop {
            let mut progress = false;
            let mut order: Vec<(String, u128, usize, Escrowed)> = self
                .escrows
                .take()
                .into_iter()
                .enumerate()
                .map(|(at, held)| {
                    let event = &held.message.event;
                    let sn = event.sn().unwrap_or(u128::MAX);
                    (event.pre().to_string(), sn, at, held)
                })
                .collect();
            order.sort_by(|a, b| (&a.0, a.1, a.2).cmp(&(&b.0, b.1, b.2)));
            let mut waiting = Vec::new();
            for (_, _, at, held) in order {
                if self.still_out_of_order(&held) {
                    waiting.push((at, held));
                    continue;
                }
                match self.take(held.message.clone(), held.source) {
                    Ok(_) => progress = true,
                    // What the store does not give says nothing of the message: it stays.
                    Err(Fail { unread: true, .. }) => waiting.push((at, held)),
                    Err(Fail {
                        wait: Some(reason), ..
                    }) => waiting.push((at, Escrowed { reason, ..held })),
                    // An escrowed message that can no longer hold is dropped.
                    Err(_) => progress = true,
                }
            }
            // A message a take escrowed during the pass comes after those that waited before it.
            let added = self.escrows.take();
            waiting.sort_by_key(|(at, _)| *at);
            for (_, held) in waiting {
                self.escrows.push(held);
            }
            for held in added {
                self.escrows.push(held);
            }
            if !progress || self.escrows.is_empty() {
                return;
            }
        }
    }

    /// Whether an event that waits for the one before it would wait again, read without the
    /// full check: its log is in memory, and holds fewer events than its sequence number. A
    /// log that may be in the store, or an event the check could hold for another reason, is
    /// left to the full check.
    fn still_out_of_order(&self, held: &Escrowed) -> bool {
        let event = &held.message.event;
        if held.reason != Escrow::OutOfOrder
            || !matches!(event.ilk(), "icp" | "rot" | "ixn" | "dip" | "drt")
        {
            return false;
        }
        let pre = event.pre();
        if held.source == Source::Remote && self.own.contains(pre) {
            return false;
        }
        let Ok(sn) = event.sn() else {
            return false;
        };
        let length = match self.kels.held.get(pre) {
            Some(kel) => kel.length(),
            None if self.kels.through.is_none() => 0,
            None => return false,
        };
        sn > length
    }

    fn take(&mut self, mut message: Message, source: Source) -> Taken<Outcome> {
        let pre = message.event.pre().to_string();
        let sn = message.event.sn()?;
        let ilk = message.event.ilk().to_string();
        if ilk == "rct" {
            return self.attach(&message).map(Outcome::Receipted);
        }
        if !matches!(ilk.as_str(), "icp" | "rot" | "ixn" | "dip" | "drt") {
            return Err(Error(format!("'{ilk}' is not a key event")).into());
        }
        // The sender's first-seen number is the sender's; this log gives its own.
        message.first_seen = None;
        // Where the log reads through its store, other logs make room for this one. A log the
        // store no longer gives refuses the event, which would otherwise start that log again.
        self.trim();
        let kel = self.read(&pre).map_err(unread)?;
        let length = kel.as_ref().map_or(0, |k| k.length());
        let at = match &kel {
            Some(kel) => kel.entry(sn).map_err(unread)?.map(Cow::into_owned),
            None => None,
        };
        // A remote copy of an event the log already holds brings only signatures and receipts,
        // each verified as it joins; only a new event of the validator's own waits for a local copy.
        let held_already = at
            .as_ref()
            .is_some_and(|e| e.message.event.said() == message.event.said());
        if source == Source::Remote && self.own.contains(&pre) && !held_already {
            return wait(
                Escrow::Misfit,
                format!("the event is remote, and this validator controls {pre}: it takes that identifier's events from a local source"),
            );
        }
        if sn > length {
            return wait(
                Escrow::OutOfOrder,
                format!("the event at sequence number {sn} is out of order: the log of {pre} holds {length} events"),
            );
        }
        if held_already {
            // Signatures and receipts that arrive late join the event; any that do not hold are left out.
            drop(kel);
            if let Err(fail @ Fail { unread: true, .. }) = self.attach(&message) {
                return Err(fail);
            }
            return Ok(Outcome::Duplicate);
        }
        let prior = self.prior(&pre, sn).map_err(unread)?;
        if let (Some(kel), Some(at)) = (kel, at) {
            // First seen, never unseen: an event the log superseded does not come back, and is no fork.
            if kel.is_superseded(message.event.said()).map_err(unread)? {
                return Err(Error("the log holds an event that supersedes this one".into()).into());
            }
            // A contradicting event counts only when it is itself valid: anyone can write an unsigned one.
            let valid = self.validate(prior.as_ref(), &message, source)?;
            let rotation = matches!(ilk.as_str(), "rot" | "drt");
            let over = at.message.event.ilk();
            let latest = kel.state().expect("held events").last_establishment;
            // An interaction where the log holds a rotation is stale: the rotation superseded it, or
            // would have. Taking it as a fork would let a compromised signing key spoil a recovered log.
            // A second inception is no such case: nothing supersedes an inception, so it is a fork.
            if ilk == "ixn" && over != "ixn" {
                return Err(Error(
                    "the log holds a rotation at this sequence number, which supersedes an interaction".into(),
                )
                .into());
            }
            // Rule A0: a rotation over an interaction that no rotation follows.
            let over_interaction = rotation && over == "ixn" && latest < sn;
            // Rules B and C: a delegated rotation over the latest delegated rotation, as the delegator's log orders the two.
            let over_delegated = ilk == "drt"
                && over == "drt"
                && latest == sn
                && match (&valid.delegation, &at.delegation, &valid.state.delegator) {
                    (Some(new), Some(old), Some(delegator)) => {
                        match self.read(delegator).map_err(unread)? {
                            Some(d) => later(&d, new, old).map_err(unread)?,
                            None => false,
                        }
                    }
                    _ => false,
                };
            let forked = kel.fork(message.event.said()).map_err(unread)?.is_some();
            // What was read of the log goes before it is changed: a log someone reads is
            // copied to change it.
            drop(kel);
            if over_interaction || over_delegated {
                let count = self.recover(message, valid, source)?;
                return Ok(Outcome::Recovered(count));
            }
            if !forked {
                let said = message.event.said().to_string();
                let order = self.order;
                self.kel_mut(&pre)
                    .and_then(|kel| kel.add_fork(message, order, source))
                    .map_err(unread)?;
                if self.kels.through.is_none() {
                    self.touched_forks.insert((pre.clone(), said));
                }
                self.order += 1;
            }
            return Ok(Outcome::Duplicitous);
        }
        let valid = self.validate(prior.as_ref(), &message, source)?;
        self.accept(message, valid, source)?;
        Ok(Outcome::Accepted)
    }

    /// Takes a rotation in the place of the events from its sequence number on. Gives how many
    /// it superseded. Where the store fails, the log is as it was.
    fn recover(&mut self, message: Message, valid: Valid, source: Source) -> Taken<usize> {
        let (pre, sn) = (valid.state.pre.clone(), valid.state.sn);
        let before = match &self.kels.through {
            Some(through) => {
                let kel = self.read(&pre).map_err(unread)?;
                Some((through.book.waiting(), kel))
            }
            None => None,
        };
        let recovered = self
            .kel_mut(&pre)
            .and_then(|kel| kel.supersede(sn))
            .map_err(unread)
            .and_then(|replaced| {
                self.accept(message, valid, source)?;
                Ok(replaced)
            });
        match (recovered, before) {
            (Ok(replaced), _) => {
                if self.kels.through.is_none() {
                    let touched = replaced.iter().map(|(seen, _)| (pre.clone(), *seen));
                    self.touched.extend(touched);
                }
                if let Some(opening) = &mut self.opening {
                    if replaced.iter().any(|(_, marked)| !marked) {
                        return Err(Error(format!(
                            "the store holds an event of {pre} as accepted, and the events of the store supersede it"
                        ))
                        .into());
                    }
                    opening.unborne -= replaced.len() as u128;
                }
                Ok(replaced.len())
            }
            (Err(fail), Some((waiting, Some(kel)))) => {
                if let Some(through) = &self.kels.through {
                    through.book.restore(waiting);
                }
                self.kels.held.insert(pre, kel);
                Err(fail)
            }
            (Err(fail), _) => Err(fail),
        }
    }

    /// Adds an event to the end of its log, with the next first-seen number. Endorsements whose
    /// signer's log is not yet held wait in escrow as a receipt of the event.
    fn accept(&mut self, mut message: Message, valid: Valid, source: Source) -> Taken<()> {
        let Valid {
            state,
            delegation,
            endorsements,
        } = valid;
        // A delegated event is kept with the place of the first event of the delegator's log that
        // anchors it, as a seal source couple, so that whoever takes the log from here can find
        // its anchor. A couple the event came with that points at a later anchor gives way to it.
        if let Some(anchor) = &delegation {
            message.seal_source = Some((anchor.sn, anchor.said.clone()));
        }
        let pre = state.pre.clone();
        message.endorsements.clear();
        let mut pending = Vec::new();
        for (e, waits) in endorsements {
            match (waits, &mut self.opening) {
                (true, None) => pending.push(e),
                // A log that opens has yet to come to the endorser's events: the endorsement is
                // checked at the end.
                (true, Some(opening)) => {
                    opening.endorsed.insert(pre.clone());
                    message.endorse(e.pre, e.at, e.signatures);
                }
                (false, _) => message.endorse(e.pre, e.at, e.signatures),
            }
        }
        let superseded = self.opening.as_ref().is_some_and(|o| o.superseded);
        let waiting = match pending.is_empty() {
            true => None,
            false => Some(waiting_endorsements(&message.event, state.sn, pending)),
        };
        let seen_at = self.now.clone();
        let order = self.order;
        let kel = self.kel_mut(&pre).map_err(unread)?;
        let first_seen = kel.seen;
        kel.push(
            Entry {
                message,
                state,
                first_seen,
                seen_at,
                delegation,
                order,
                source,
            },
            superseded,
        )
        .map_err(unread)?;
        self.kels.known.insert(pre.clone());
        if self.kels.through.is_none() {
            self.touched.insert((pre, first_seen));
        }
        if let Some(Ok(waiting)) = waiting {
            if self.escrows.len() < self.escrow_limit {
                self.escrows.push(waiting);
            }
        }
        self.order += 1;
        Ok(())
    }

    /// An endorsement checked against the endorser's log, and named by the establishment event
    /// whose keys signed it. One that names no event is checked against the latest the log holds,
    /// and waits when it does not verify there: the endorser may have rotated since.
    fn endorsed(&self, endorsement: &Endorsement, raw: &[u8]) -> Taken<Endorsement> {
        let pre = &endorsement.pre;
        let Some(kel) = self.read(pre).map_err(unread)? else {
            return wait(
                Escrow::Endorsement,
                format!("the log of the endorser {pre} is not held"),
            );
        };
        let state = match &endorsement.at {
            None => {
                let latest = kel.state().map_or(0, |s| s.last_establishment);
                kel.state_at(latest)
                    .map_err(unread)?
                    .ok_or_else(|| Error(format!("the log of the endorser {pre} is empty")))?
            }
            Some((sn, said)) => match kel.state_at(*sn).map_err(unread)? {
                None => {
                    return wait(
                        Escrow::Endorsement,
                        format!("the log of the endorser {pre} does not reach sequence number {sn}"),
                    )
                }
                Some(state) if state.said != *said || state.last_establishment != *sn => {
                    return Err(Error(format!(
                        "the endorsement names an event of {pre} that is not the establishment event its log holds at sequence number {sn}"
                    ))
                    .into())
                }
                Some(state) => state,
            },
        };
        for signature in &endorsement.signatures {
            let Some(key) = state.keys.get(signature.index as usize) else {
                return Err(Error(format!(
                    "an endorsement names key {} and {pre} has {} keys",
                    signature.index,
                    state.keys.len()
                ))
                .into());
            };
            if !verify(key, raw, &signature.raw)? {
                let message = format!(
                    "the endorsement by key {} of {pre} does not verify",
                    signature.index
                );
                return match endorsement.at {
                    Some(_) => Err(Error(message).into()),
                    None => wait(Escrow::Endorsement, message),
                };
            }
        }
        Ok(Endorsement {
            at: Some((state.sn, state.said.clone())),
            ..endorsement.clone()
        })
    }

    /// Whether the endorsements of the event at `sn` by `endorser` meet the signing threshold of
    /// the endorser's keys that signed.
    pub fn endorsed_by(&self, pre: &str, sn: u128, endorser: &str) -> Result<bool> {
        let (Some(kel), Some(by)) = (self.read(pre)?, self.read(endorser)?) else {
            return Ok(false);
        };
        for e in kel.endorsements_at(sn)? {
            if e.pre != endorser {
                continue;
            }
            let state = match &e.at {
                Some((at, _)) => by.state_at(*at)?,
                None => by.state().map(Cow::Borrowed),
            };
            let signed: Vec<u32> = e.signatures.iter().map(|s| s.index).collect();
            if state.is_some_and(|s| s.threshold.satisfied_by(&signed)) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The sealing event a receipt's attached seal points to, checked: the sealer's log holds that
    /// event and it anchors the receipted event.
    fn sealed(&self, sealer: &str, at: u128, said: &str, of: &Event) -> Taken<()> {
        let Some(event) = self.event(sealer, at).map_err(unread)? else {
            return wait(
                Escrow::Endorsement,
                format!("the log of the sealer {sealer} does not reach sequence number {at}"),
            );
        };
        let names = Seal::Event {
            i: of.pre().to_string(),
            s: of.sn()?,
            d: of.said().to_string(),
        };
        if event.said() != said
            || !event
                .anchors()
                .iter()
                .any(|a| Seal::of(a).as_ref() == Some(&names))
        {
            return Err(Error(format!(
                "the event of {sealer} at sequence number {at} does not seal the receipted event"
            ))
            .into());
        }
        Ok(())
    }

    /// The attachments of `message` (a receipt message, or a second copy of an event) joined to
    /// the event it names, each verified first as if it had arrived with that event. Gives how many
    /// were new. A receipt for an event the log does not hold waits.
    fn attach(&mut self, message: &Message) -> Taken<usize> {
        let (pre, sn, said) = (
            message.event.pre(),
            message.event.sn()?,
            message.event.said(),
        );
        let kel = self.read(pre).map_err(unread)?;
        let held = match &kel {
            Some(kel) => kel.entry(sn).map_err(unread)?.map(Cow::into_owned),
            None => None,
        };
        if let (Some(other), Some(kel)) = (&held, kel) {
            // A receipt of another event at a place the log holds waits only where that other
            // event may yet supersede the one held. Where nothing can, nothing cures the receipt.
            let latest = kel.state().map_or(0, |s| s.last_establishment);
            let supersedable = match other.message.event.ilk() {
                "ixn" => latest < sn,
                "drt" => latest == sn,
                _ => false,
            };
            if other.message.event.said() != said && !supersedable {
                return Err(Error(format!(
                    "the receipt names an event that the log of {pre} does not hold at sequence number {sn}, and nothing can supersede the event it holds there"
                ))
                .into());
            }
        }
        let Some(entry) = held.filter(|e| e.message.event.said() == said) else {
            return wait(
                Escrow::Receipt,
                format!("the receipt names an event that the log of {pre} does not hold at sequence number {sn}"),
            );
        };
        let state = &entry.state;
        let held = &entry.message;
        let raw = &held.event.raw;
        let mut verified = Message::new(held.event.clone(), vec![]);
        for signature in &message.signatures {
            let Some(key) = state.keys.get(signature.index as usize) else {
                return Err(Error(format!(
                    "a signature names key {} and the event has {} keys",
                    signature.index,
                    state.keys.len()
                ))
                .into());
            };
            if !verify(key, raw, &signature.raw)? {
                return Err(Error(format!(
                    "the signature of key {} does not verify",
                    signature.index
                ))
                .into());
            }
            verified.signatures.push(signature.clone());
        }
        for signature in &message.witness_signatures {
            let Some(witness) = state.witnesses.get(signature.index as usize) else {
                return Err(Error(format!(
                    "a receipt names witness {} and the event has {} witnesses",
                    signature.index,
                    state.witnesses.len()
                ))
                .into());
            };
            if !verify(witness, raw, &signature.raw)? {
                return Err(Error(format!(
                    "the receipt of witness {} does not verify",
                    signature.index
                ))
                .into());
            }
            verified.witness_signatures.push(signature.clone());
        }
        for (key, signature) in &message.receipts {
            if !verify(key, raw, signature)? {
                return Err(Error(format!("the receipt by {key} does not verify")).into());
            }
            verified.receipts.push((key.clone(), signature.clone()));
        }
        let mut waiting = None;
        for endorsement in &message.endorsements {
            match self.endorsed(endorsement, raw) {
                Ok(pinned) => verified.endorse(pinned.pre, pinned.at, pinned.signatures),
                Err(fail) if fail.wait.is_some() => waiting = Some(fail),
                Err(fail) => return Err(fail),
            }
        }
        // A seal source on a receipt points to the event that seals the receipted one: in the
        // delegator's log for a couple, in the log the seal names for a triple.
        if let Some((at, digest)) = &message.seal_source {
            if held.seal_source.as_ref() != Some(&(*at, digest.clone())) {
                let Some(delegator) = &state.delegator else {
                    return Err(Error(
                        "the receipt carries a seal source couple, and the event it names is not delegated: nothing says whose log the couple points into".into(),
                    )
                    .into());
                };
                match self.sealed(delegator, *at, digest, &held.event) {
                    Ok(()) => verified.seal_source = Some((*at, digest.clone())),
                    Err(fail) if fail.wait.is_some() => waiting = Some(fail),
                    Err(fail) => return Err(fail),
                }
            }
        }
        for seal in &message.seals {
            let Seal::Event { i, s, d } = seal else {
                return Err(Error(
                    "a seal attached to a receipt is a seal source: a couple, or a triple that names the sealer".into(),
                )
                .into());
            };
            match self.sealed(i, *s, d, &held.event) {
                Ok(()) => verified.seals.push(seal.clone()),
                Err(fail) if fail.wait.is_some() => waiting = Some(fail),
                Err(fail) => return Err(fail),
            }
        }
        let witnesses = state.witnesses.clone();
        let (added, first_seen) = self
            .kel_mut(pre)
            .and_then(|kel| kel.attach(sn, |held| merge_witnessed(held, &verified, &witnesses)))
            .map_err(unread)?;
        if added > 0 && self.kels.through.is_none() {
            self.touched.insert((pre.to_string(), first_seen));
        }
        match waiting {
            // What verified is kept; the message waits for the rest.
            Some(fail) => Err(fail),
            None => Ok(added),
        }
    }

    /// What `message` produces from `prior`, or why it does not follow.
    fn validate(
        &self,
        prior: Option<&KeyState>,
        message: &Message,
        source: Source,
    ) -> Taken<Valid> {
        let event = &message.event;
        let ked = &event.ked;
        let ilk = event.ilk();
        let sn = event.sn()?;
        let establishment = ilk != "ixn";
        let prior = match (ilk, prior) {
            ("icp" | "dip", None) => None,
            ("icp" | "dip", Some(_)) => {
                return Err(Error("an inception is the first event of a log".into()).into())
            }
            (_, None) => {
                return Err(Error(format!(
                    "the log of {} has no event before sequence number {sn}",
                    event.pre()
                ))
                .into())
            }
            (_, Some(prior)) => {
                if !prior.transferable() {
                    return Err(Error("the identifier is abandoned or non-transferable and takes no further events".into()).into());
                }
                if said::text(ked, "p")? != prior.said {
                    return Err(Error(
                        "the event's prior digest is not the digest of the event before it".into(),
                    )
                    .into());
                }
                if ilk == "ixn" && prior.has("EO") {
                    return Err(
                        Error("the identifier accepts establishment events only".into()).into(),
                    );
                }
                Some(prior)
            }
        };
        // A seal's fields come in the order of its kind.
        for anchor in event.anchors() {
            if Seal::misordered(anchor) {
                Seal::read(anchor)?;
            }
        }

        // The controller's signatures, against the keys in force for this event.
        let keys = match prior {
            Some(prior) if !establishment => prior.keys.clone(),
            _ => said::texts(ked, "k")?,
        };
        let mut signed = Vec::new();
        for signature in &message.signatures {
            let Some(key) = keys.get(signature.index as usize) else {
                return Err(Error(format!(
                    "a signature names key {} and the event has {} keys",
                    signature.index,
                    keys.len()
                ))
                .into());
            };
            if !verify(key, &event.raw, &signature.raw)? {
                return Err(Error(format!(
                    "the signature of key {} does not verify",
                    signature.index
                ))
                .into());
            }
            signed.push(signature.index);
        }
        // With no signature that verifies there is nothing to hold: anyone can write an unsigned event.
        let short = |what: &str| -> Taken<()> {
            match signed.is_empty() {
                true => Err(Error(what.into()).into()),
                false => wait(Escrow::PartlySigned, what),
            }
        };
        let state = match prior {
            None => inception_state(event)?,
            Some(prior) if !establishment => KeyState {
                sn,
                said: event.said().to_string(),
                ..prior.clone()
            },
            Some(prior) => {
                let (state, revealed) = rotation_state(prior, message)?;
                if !prior.next_threshold.satisfied_by(&revealed) {
                    short("the keys revealed do not meet the next threshold of the prior establishment event")?;
                }
                state
            }
        };
        if !state.threshold.satisfied_by(&signed) {
            short("the signatures do not meet the signing threshold")?;
        }

        // Witness receipts, against the witnesses in force after this event.
        let mut receipted = Vec::new();
        for signature in &message.witness_signatures {
            let Some(witness) = state.witnesses.get(signature.index as usize) else {
                return Err(Error(format!(
                    "a receipt names witness {} and the event has {} witnesses",
                    signature.index,
                    state.witnesses.len()
                ))
                .into());
            };
            if !verify(witness, &event.raw, &signature.raw)? {
                return Err(Error(format!(
                    "the receipt of witness {} does not verify",
                    signature.index
                ))
                .into());
            }
            receipted.push(signature.index);
        }
        for (key, signature) in &message.receipts {
            let index = state.witnesses.iter().position(|w| w == key);
            if !verify(key, &event.raw, signature)? {
                return Err(Error(match index {
                    Some(index) => format!("the receipt of witness {index} does not verify"),
                    None => format!("the receipt by {key} does not verify"),
                })
                .into());
            }
            if let Some(index) = index {
                receipted.push(index as u32);
            }
        }
        // A registrar backer supports an event by anchoring it on its ledger.
        if state.registrar_backers {
            for (index, registrar) in state.witnesses.iter().enumerate() {
                let anchored = self.on_ledger(event.pre(), event.said(), registrar);
                if anchored.map_err(unread)? {
                    receipted.push(index as u32);
                }
            }
        }
        receipted.sort_unstable();
        receipted.dedup();
        let witness_here = state.witnesses.iter().any(|w| self.own.contains(w));
        if witness_here && source == Source::Remote {
            return wait(
                Escrow::Misfit,
                "the event is remote, and this validator is one of its witnesses: a witness takes the events it witnesses from a local source",
            );
        }
        // A witness takes a local event on the controller's signatures: its own receipt is one of those still to come.
        if (receipted.len() as u64) < state.witness_threshold && !witness_here {
            return wait(
                Escrow::PartlyWitnessed,
                format!(
                    "the event needs {} witness receipts and has {}",
                    state.witness_threshold,
                    receipted.len()
                ),
            );
        }

        // A delegated event holds only when its delegator anchored it.
        let mut delegation = None;
        if matches!(ilk, "dip" | "drt") {
            let delegator = state
                .delegator
                .as_deref()
                .ok_or_else(|| Error("a delegated event names no delegator".into()))?;
            if self.own.contains(delegator) && source == Source::Remote {
                return wait(
                    Escrow::Misfit,
                    "the event is remote, and this validator is its delegator: a delegator approves delegated events from a local source",
                );
            }
            let Some(kel) = self.read(delegator).map_err(unread)? else {
                return wait(
                    Escrow::Delegation,
                    format!("the log of the delegator {delegator} is not held"),
                );
            };
            if kel.state().is_some_and(|s| s.has("DND")) {
                return Err(Error("the delegator does not delegate".into()).into());
            }
            let found = kel
                .anchor_place(event.pre(), sn, event.said())
                .map_err(unread)?;
            // A seal source couple may point at any accepted event of the delegator's log that
            // anchors the seal. The delegation is placed at the first such event either way, so
            // the order of two delegations (rule B) does not hang on the couple a sender chose.
            let claimed = match &message.seal_source {
                Some((at, digest)) => match self.sealed(delegator, *at, digest, event) {
                    Err(fail) if fail.unread => return Err(fail),
                    sealed => sealed.is_ok(),
                },
                None => true,
            };
            delegation = match (claimed, found) {
                (_, None) => None,
                (true, found) => found,
                (false, Some(_)) => {
                    return Err(Error(
                        "the seal source attached to the event is not the event of the delegator's log that anchors it".into(),
                    )
                    .into())
                }
            };
            if delegation.is_none() {
                return wait(
                    Escrow::Delegation,
                    "the delegator's log does not anchor this event",
                );
            }
        }

        // Endorsements: each verifies against its signer's log, or waits for that log.
        let mut endorsements = Vec::new();
        for endorsement in &message.endorsements {
            match self.endorsed(endorsement, &event.raw) {
                Ok(pinned) => endorsements.push((pinned, false)),
                Err(fail) if fail.wait.is_some() => endorsements.push((endorsement.clone(), true)),
                Err(fail) => return Err(fail),
            }
        }
        Ok(Valid {
            state,
            delegation,
            endorsements,
        })
    }
}

/// Endorsements of an event that wait for their signers' logs, as a receipt of it in escrow.
fn waiting_endorsements(event: &Event, sn: u128, pending: Vec<Endorsement>) -> Result<Escrowed> {
    let receipt = event::receipt_as(event.pre(), sn, event.said(), event.format())?;
    let mut message = Message::new(receipt, vec![]);
    message.endorsements = pending;
    Ok(Escrowed {
        reason: Escrow::Endorsement,
        message,
        source: Source::Remote,
    })
}

/// Whether the delegation at `new` supersedes the one at `old`, as the delegator's log orders
/// them. Rule B1: `new` is in a later event. Rule B2: both are in one event and the seal of `new`
/// comes later in its list. Rules B3 and C: the event of `old` is no longer in the delegator's
/// log, because a rotation there superseded it (by rule A, or by these rules applied to the
/// delegator's own delegator, and so on up), and the event of `new` is one of those that took
/// its place: the delegator's log first saw it after the event of `old`. An event of `new` the
/// log held before the event of `old` came is earlier than it, and no rule makes it later.
fn later(delegator: &Kel, new: &Anchor, old: &Anchor) -> Result<bool> {
    if new.said == old.said {
        return Ok(new.place > old.place);
    }
    if new.sn > old.sn {
        return Ok(true);
    }
    if !delegator.is_superseded(&old.said)? {
        return Ok(false);
    }
    let seen = (
        delegator.first_seen(&new.said)?,
        delegator.first_seen(&old.said)?,
    );
    Ok(matches!(seen, (Some(new), Some(old)) if new > old))
}

/// Adds to `held` what `from` has that it lacks. Gives how many were added. Nothing is verified here.
fn merge(held: &mut Message, from: &Message) -> usize {
    merge_witnessed(held, from, &[])
}

/// The same, where a witness has receipted once whether by its place in the list or by its key.
fn merge_witnessed(held: &mut Message, from: &Message, witnesses: &[String]) -> usize {
    let mut added = 0;
    let mut join = |held: &mut Vec<IndexedSignature>, from: &[IndexedSignature]| {
        for signature in from {
            if !held.iter().any(|s| s.index == signature.index) {
                held.push(signature.clone());
                added += 1;
            }
        }
    };
    join(&mut held.signatures, &from.signatures);
    let by_key = |held: &Message, index: u32| {
        witnesses
            .get(index as usize)
            .is_some_and(|w| held.receipts.iter().any(|(k, _)| k == w))
    };
    let fresh: Vec<IndexedSignature> = from
        .witness_signatures
        .iter()
        .filter(|s| !by_key(held, s.index))
        .cloned()
        .collect();
    join(&mut held.witness_signatures, &fresh);
    for (key, signature) in &from.receipts {
        let by_place = witnesses.iter().position(|w| w == key).is_some_and(|i| {
            held.witness_signatures
                .iter()
                .any(|s| s.index as usize == i)
        });
        if !by_place && !held.receipts.iter().any(|(k, _)| k == key) {
            held.receipts.push((key.clone(), signature.clone()));
            added += 1;
        }
    }
    for endorsement in &from.endorsements {
        let before: usize = held.endorsements.iter().map(|e| e.signatures.len()).sum();
        held.endorse(
            endorsement.pre.clone(),
            endorsement.at.clone(),
            endorsement.signatures.clone(),
        );
        let after: usize = held.endorsements.iter().map(|e| e.signatures.len()).sum();
        added += after - before;
    }
    if held.seal_source.is_none() && from.seal_source.is_some() {
        held.seal_source = from.seal_source.clone();
        added += 1;
    }
    for seal in &from.seals {
        if !held.seals.contains(seal) {
            held.seals.push(seal.clone());
            added += 1;
        }
    }
    added
}

fn witness_terms(witnesses: &[String], threshold: u64) -> Result<()> {
    for (i, w) in witnesses.iter().enumerate() {
        if witnesses[..i].contains(w) {
            return err(format!("the witness {w} is listed twice"));
        }
        // A witness is named by a key that cannot rotate: its receipts are checked against that key alone.
        if !matches!(keys::is_transferable(w), Ok(false)) {
            return err(format!(
                "the witness {w} is not named by a non-transferable key: a witness's key cannot rotate"
            ));
        }
    }
    let n = witnesses.len() as u64;
    if threshold > n || (n > 0 && threshold == 0) {
        return err(format!(
            "a witness threshold of {threshold} does not fit {n} witnesses"
        ));
    }
    Ok(())
}

fn key_terms(ked: &said::Sad) -> Result<(Vec<String>, Threshold, Vec<String>, Threshold)> {
    let keys = said::texts(ked, "k")?;
    let threshold = Threshold::from_json(ked.get("kt").unwrap_or(&Value::Null))?;
    let next = said::texts(ked, "n")?;
    let next_threshold = Threshold::from_json(ked.get("nt").unwrap_or(&Value::Null))?;
    if keys.is_empty() || threshold == Threshold::Simple(0) || !threshold.fits(keys.len()) {
        return err("the signing threshold does not fit the keys");
    }
    if !next_threshold.fits(next.len())
        || (next.is_empty() != (next_threshold == Threshold::Simple(0)))
    {
        return err("the next threshold does not fit the next keys");
    }
    for commitment in &next {
        cesr::decode(commitment)?;
        if digest::code_of(commitment).is_none() {
            return err(format!(
                "the next key commitment {commitment} is not a digest"
            ));
        }
    }
    Ok((keys, threshold, next, next_threshold))
}

fn inception_state(event: &Event) -> Result<KeyState> {
    let ked = &event.ked;
    let pre = event.pre();
    let (keys, threshold, next, next_threshold) = key_terms(ked)?;
    let witnesses = said::texts(ked, "b")?;
    let witness_threshold = backer_threshold(ked)?;
    witness_terms(&witnesses, witness_threshold)?;
    let config = said::texts(ked, "c")?;
    let registrar_backers = registrar(&config, false);
    if registrar_backers {
        registrar_seals(event, &witnesses)?;
    }
    let delegator = match event.ilk() {
        "dip" => Some(said::text(ked, "di")?.to_string()),
        _ => None,
    };
    // The identifier is bound to the event: its digest, or its one key.
    let (code, _) = cesr::decode(pre)?;
    match (digest::code_of(pre), keys::is_transferable(pre)) {
        (Some(_), _) if pre == event.said() => {}
        (Some(_), _) => {
            return err("the identifier is a digest and is not the digest of its inception")
        }
        (None, Ok(_)) if delegator.is_some() => {
            return err("a delegated identifier is the digest of its inception")
        }
        (None, Ok(_)) if keys != [pre.to_string()] => {
            return err("the identifier is a key and is not the event's one key")
        }
        (None, Ok(true)) => {}
        (None, Ok(false))
            if !next.is_empty() || !witnesses.is_empty() || !event.anchors().is_empty() =>
        {
            return err(
                "a non-transferable identifier has no next keys, witnesses or anchored data",
            );
        }
        (None, Ok(false)) => {}
        (None, Err(_)) => return err(format!("'{code}' is not an identifier code")),
    }
    Ok(KeyState {
        pre: pre.to_string(),
        sn: 0,
        said: event.said().to_string(),
        keys,
        threshold,
        next,
        next_threshold,
        witnesses,
        witness_threshold,
        last_establishment: 0,
        delegator,
        config,
        registrar_backers,
    })
}

/// The state a rotation produces, and the places in the prior next-key list its signatures reveal.
fn rotation_state(prior: &KeyState, message: &Message) -> Result<(KeyState, Vec<u32>)> {
    let event = &message.event;
    let ked = &event.ked;
    if (event.ilk() == "drt") != prior.delegator.is_some() {
        return err("a delegated identifier rotates with a delegated rotation, and no other identifier does");
    }
    let (keys, threshold, next, next_threshold) = key_terms(ked)?;

    // Pre-rotation: each signing key that claims a place in the prior next-key list must be the key
    // committed to there, and the keys so revealed must meet the prior next threshold.
    let mut revealed = Vec::new();
    for signature in &message.signatures {
        let Some(place) = signature.ondex else {
            continue;
        };
        let key = keys.get(signature.index as usize);
        let commitment = prior.next.get(place as usize);
        match (key, commitment) {
            (Some(key), Some(commitment)) if digest::holds(commitment, key.as_bytes())? => {
                revealed.push(place)
            }
            _ => {
                return err(format!(
                    "key {} is not the key the prior event committed to at place {place}",
                    signature.index
                ))
            }
        }
    }
    let cuts = said::texts(ked, "br")?;
    let adds = said::texts(ked, "ba")?;
    for (list, label) in [(&cuts, "br"), (&adds, "ba")] {
        for (i, entry) in list.iter().enumerate() {
            if list[..i].contains(entry) {
                return err(format!("the rotation lists {entry} twice in '{label}'"));
            }
        }
    }
    for cut in &cuts {
        if !prior.witnesses.contains(cut) {
            return err(format!(
                "the rotation removes {cut}, which is not a witness"
            ));
        }
    }
    // Removals first; then each addition in order, but for one the list already holds.
    let mut witnesses: Vec<String> = prior
        .witnesses
        .iter()
        .filter(|w| !cuts.contains(w))
        .cloned()
        .collect();
    for add in &adds {
        if !witnesses.contains(add) {
            witnesses.push(add.clone());
        }
    }
    let witness_threshold = backer_threshold(ked)?;
    witness_terms(&witnesses, witness_threshold)?;

    // A version 2 rotation holds configuration traits. The ones that say what kind of log this is
    // belong to the inception alone.
    let mut config = prior.config.clone();
    let mut stated = Vec::new();
    if ked.contains_key("c") {
        stated = said::texts(ked, "c")?;
        for trait_ in &stated {
            if matches!(trait_.as_str(), "EO" | "DND" | "DID") {
                return err(format!(
                    "the configuration trait {trait_} is set at inception only, and a rotation states it"
                ));
            }
            config.push(trait_.clone());
        }
    }
    let registrar_backers = registrar(&stated, prior.registrar_backers);
    if registrar(&stated, false) {
        registrar_seals(event, &witnesses)?;
    } else if registrar_backers {
        registrar_seals(event, &adds)?;
    }

    let sn = event.sn()?;
    Ok((
        KeyState {
            sn,
            said: event.said().to_string(),
            keys,
            threshold,
            next,
            next_threshold,
            witnesses,
            witness_threshold,
            last_establishment: sn,
            config,
            registrar_backers,
            ..prior.clone()
        },
        revealed,
    ))
}

/// The backer threshold of an establishment event: a count that fits 64 bits.
fn backer_threshold(ked: &said::Sad) -> Result<u64> {
    u64::try_from(said::count(ked, "bt")?).or_else(|_| err("the backer threshold is too large"))
}

/// Whether the backers are registrars after these traits: the later of `RB` and `NRB` holds, and
/// with neither the mode stays as it was.
fn registrar(traits: &[String], before: bool) -> bool {
    match traits
        .iter()
        .rev()
        .find(|t| matches!(t.as_str(), "RB" | "NRB"))
    {
        Some(last) => last == "RB",
        None => before,
    }
}

/// An event that names registrar backers anchors a registrar backer seal for each.
fn registrar_seals(event: &Event, backers: &[String]) -> Result<()> {
    for backer in backers {
        let sealed = event
            .anchors()
            .iter()
            .any(|a| matches!(Seal::of(a), Some(Seal::Backer { bi, .. }) if bi == *backer));
        if !sealed {
            return err(format!(
                "the event names {backer} as a registrar backer and anchors no registrar backer seal for it"
            ));
        }
    }
    Ok(())
}

// ---- the store ----

const EVENTS: &str = "kel.event";
const FORKS: &str = "kel.fork";
const ESCROWS: &str = "kel.escrow";
const OWN: &str = "kel.own";
const LEDGER: &str = "kel.ledger";
/// Of a log read through its store, and built again each time it opens: the index of its
/// events, the key state each establishment event made, and the nodes of its book.
const INDEX: &str = "kel.index";
const STATES: &str = "kel.state";
const NODES: &str = "kel.tree";

fn source_name(source: Source) -> &'static str {
    match source {
        Source::Local => "local",
        Source::Remote => "remote",
    }
}

fn source_of(fields: &Value) -> Source {
    match fields["from"].as_str() {
        Some("local") => Source::Local,
        _ => Source::Remote,
    }
}

/// One message from the bytes a record holds.
pub(crate) fn stored_message(body: &[u8]) -> Result<Message> {
    let mut messages = Message::parse_bytes(body)?;
    match (messages.pop(), messages.is_empty()) {
        (Some(message), true) => Ok(message),
        _ => err("a stored record holds one message"),
    }
}

impl Persist for Log {
    /// An accepted event is one record under its identifier and first-seen number, with every
    /// signature and receipt the log holds for it, its place among all acceptances, its source,
    /// the time it was first seen, and whether it was since superseded. A fork is a record under
    /// its identifier and digest. The escrowed messages, the identifiers of the validator's own
    /// and the ledger records are each a table.
    ///
    /// A log that reads through its store also writes the index it finds its events by, and the
    /// digests it holds them to.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let mut changes = match &self.kels.through {
            Some(through) => through.book.flush()?,
            None => Vec::new(),
        };
        for (pre, first_seen) in std::mem::take(&mut self.touched) {
            let Some(kel) = self.kels.held.get(&pre) else {
                continue;
            };
            let held = kel
                .entries
                .binary_search_by_key(&first_seen, |e| e.first_seen);
            let numbers = kel.superseded_seen.iter();
            let superseded = numbers
                .map(|(number, _)| *number)
                .position(|n| n == first_seen);
            let value = match (held, superseded) {
                (Ok(at), _) => event_record(&kel.entries[at], false)?,
                (_, Some(at)) => {
                    let (order, source) = kel.superseded_from[at];
                    let at_time = &kel.superseded_seen[at].1;
                    seen_record(&kel.superseded[at], order, source, at_time, true)?
                }
                _ => continue,
            };
            let key = store::key(&[&pre, &store::number(first_seen)]);
            changes.push(Change::put(EVENTS, key, value));
        }
        for (pre, said) in std::mem::take(&mut self.touched_forks) {
            let Some(kel) = self.kels.held.get(&pre) else {
                continue;
            };
            let Some(at) = kel.forks.iter().position(|f| f.event.said() == said) else {
                continue;
            };
            let (order, source) = kel.forks_from[at];
            let value = fork_record(&kel.forks[at], order, source)?;
            changes.push(Change::put(FORKS, store::key(&[&pre, &said]), value));
        }
        if std::mem::take(&mut self.touched_own) {
            let records = self
                .own
                .iter()
                .map(|pre| {
                    let from = self.own_from.get(pre).copied().unwrap_or(0);
                    (store::key(&[pre]), from.to_string().into_bytes())
                })
                .collect();
            changes.extend(saved.diff(OWN, records));
        }
        if std::mem::take(&mut self.touched_ledger) {
            let records = self
                .ledger
                .iter()
                .map(|(pre, said, registrar)| (store::key(&[pre, said, registrar]), Vec::new()))
                .collect();
            changes.extend(saved.diff(LEDGER, records));
        }
        let mut escrows = Vec::new();
        for held in self.escrows.iter() {
            let fields = json!({
                "why": format!("{:?}", held.reason),
                "from": source_name(held.source),
            });
            let value = store::pack(&fields, &held.message.encode_bytes()?);
            escrows.push((blake3::hash(&value).to_hex().as_bytes().to_vec(), value));
        }
        changes.extend(saved.diff(ESCROWS, escrows));
        Ok(changes)
    }
}

/// The stored events and forks, in the order the log took them, each with its identifier and
/// whether it is an accepted event.
fn records(store: &dyn Store) -> Result<Vec<(String, bool, Record)>> {
    let mut records = Vec::new();
    for (table, accepted) in [(EVENTS, true), (FORKS, false)] {
        for (key, value) in store.range(table, &[])? {
            let (pre, first_seen) = place_of(&key, accepted)?;
            let record = record_of(&value, &pre, first_seen)?;
            records.push((pre, accepted, record));
        }
    }
    records.sort_by_key(|(.., r)| r.order);
    Ok(records)
}

/// The identifier a record's key names, and the first-seen number where it is an accepted
/// event's.
fn place_of(key: &[u8], accepted: bool) -> Result<(String, u128)> {
    let Ok([pre, second]) = <[String; 2]>::try_from(store::parts(key)?) else {
        return err("a record of the store's key events is not in its form");
    };
    let first_seen = match accepted {
        true => store::number_of(&second)?,
        false => 0,
    };
    Ok((pre, first_seen))
}

/// The identifiers of the validator's own, each with the place it was named at, in that order.
fn owned(store: &dyn Store) -> Result<Vec<(u64, String)>> {
    let mut own = Vec::new();
    for (key, value) in store.range(OWN, &[])? {
        let from = std::str::from_utf8(&value)
            .ok()
            .and_then(|text| text.parse().ok())
            .unwrap_or(0);
        own.push((from, store::parts(&key)?.remove(0)));
    }
    own.sort();
    Ok(own)
}

impl Log {
    /// A log from what a store holds. See [`Log::load`].
    pub fn open(store: &dyn Store) -> Result<Self> {
        Self::open_owning(store, &[])
    }

    /// The same, for a validator with a part of its own in each of `own` from the start, as a
    /// witness has in its own identifier ([`Log::own`]). The store is replayed with them known,
    /// as the log took its events: an event a witness took on its controller's signatures,
    /// before its receipts came, holds again. They need not be in the store: those it lacks
    /// are written with the log's next changes, so that it opens again without them given.
    pub fn open_owning(store: &dyn Store, own: &[&str]) -> Result<Self> {
        let mut log = Self::new();
        for pre in own {
            log.own(pre);
        }
        log.load(store)?;
        // A name the store did not hold is written with the log's next changes, so that the
        // store opens again without it being given.
        let stored: BTreeSet<String> = owned(store)?.into_iter().map(|(_, pre)| pre).collect();
        log.touched_own = own.iter().any(|pre| !stored.contains(*pre));
        Ok(log)
    }

    /// A log that reads through a store: it holds at most `limit` logs in memory, and reads each
    /// of the others back from the store when it is asked for. Every log the store holds is
    /// verified as the log opens: each stored event goes through the
    /// checks of an arriving event again, in the order the log took them, and is out of memory
    /// again before the next few are read.
    ///
    /// Of each log in memory only the latest events are held. An earlier event is read from the
    /// store when it is asked for, and held to a digest, in memory, of every record the log
    /// verified and wrote: with its signatures and receipts, its place, the key state it made
    /// and whether it was superseded. A record that was altered, removed or put back as it was
    /// earlier is an error, so a store altered while the log runs is found when what was
    /// altered is next read. The escrowed messages are held in memory, as many as
    /// [`Log::escrow_limit`].
    ///
    /// The digests, and the index events are found by, are records of the store as well. They
    /// are made again from the events each time the log opens, and written then: a store
    /// written by a log that did not read through it opens as any other.
    ///
    /// The store is another handle on the store the log's changes are written to: a clone of an
    /// `openkeri_store::File`, or of a [`store::Shared`].
    ///
    /// The log is the store's one writer. It knows the identifiers the store held when it
    /// opened and those it has taken since; a log another writer puts in the same store is not
    /// read back, and an event of that identifier arriving here is taken as new.
    pub fn open_through<S>(store: &S, limit: usize) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        Self::open_through_owning(store, limit, &[])
    }

    /// The same, for a validator with a part of its own in each of `own` from the start, as
    /// [`Log::open_owning`] is.
    pub fn open_through_owning<S>(store: &S, limit: usize, own: &[&str]) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        // What the log writes as it opens is what it reads: one handle, for both.
        let mut store = Shared::new(store.clone());
        let mut log = Self::new();
        let book = Book::new(Reader::of(&store), NODES);
        log.kels.through = Some(Through {
            book: book.clone(),
            limit: limit.max(1),
            read: Mutex::default(),
        });
        for pre in own {
            log.own(pre);
        }
        for record in paged(&store.clone(), LEDGER) {
            let (key, _) = record?;
            if store::parts(&key)?.len() != 3 {
                return err("a ledger record of the store has three parts");
            }
            book.put(LEDGER, &key, Vec::new());
            if book.owed() >= BATCH {
                book.settle(&mut store)?;
            }
        }
        let stored = owned(&store)?;
        let unstored = own.iter().any(|pre| !stored.iter().any(|(_, s)| s == pre));
        log.replay_through(&mut store, &book, stored)?;
        for record in paged(&store, ESCROWS) {
            let (_, value) = record?;
            let (fields, body) = store::unpack(&value)?;
            // An escrowed message nothing can cure any longer is dropped, as a sweep drops it.
            let _ = log.receive(stored_message(body)?, source_of(&fields));
        }
        // A name the store did not hold is written with the log's next changes.
        log.touched_own = unstored;
        log.trim();
        Ok(log)
    }

    /// Replays a store's events and forks into a log that reads through it, as
    /// [`Log::replay_within`] does, with no more of them in memory than one batch.
    fn replay_through(
        &mut self,
        store: &mut (dyn Store + Send + Sync),
        book: &Book,
        own: Vec<(u64, String)>,
    ) -> Result<()> {
        let mut own = own.into_iter().peekable();
        // The next event of each identifier, by its place among all of them, first the least.
        let mut next = BinaryHeap::new();
        let mut from: Vec<u8> = Vec::new();
        while let Some((key, value)) = store.page(EVENTS, &from, 1)?.pop() {
            let (pre, first_seen) = place_of(&key, true)?;
            let order = record_of(&value, &pre, first_seen)?.order;
            next.push(Reverse((order, pre.clone(), first_seen)));
            // The next identifier's keys sort after every key of this one.
            from = store::key(&[&pre]);
            from.push(1);
        }
        let mut forks = Forks::default();
        self.opening = Some(Opening::default());
        loop {
            let event_order = next.peek().map(|Reverse((order, ..))| *order);
            let fork = forks.next(store, event_order)?;
            let (pre, accepted, record) = match (fork, next.pop()) {
                (Some((pre, record)), event) => {
                    next.extend(event);
                    (pre, false, record)
                }
                (None, Some(Reverse((order, pre, first_seen)))) => {
                    let key = store::key(&[&pre, &store::number(first_seen)]);
                    // The record and the one after it in the table.
                    let mut found = store.page(EVENTS, &key, 2)?.into_iter();
                    let record = match found.next() {
                        Some((at, value)) if at == key => record_of(&value, &pre, first_seen)?,
                        _ => return err(format!("the store changed as the log of {pre} was read")),
                    };
                    if let Some((key, value)) = found.next() {
                        let (after, number) = place_of(&key, true)?;
                        if after == pre {
                            let later = record_of(&value, &pre, number)?.order;
                            if later <= order {
                                return err(format!(
                                    "the store holds the events of {pre} in another order than the log took them in"
                                ));
                            }
                            next.push(Reverse((later, after, number)));
                        }
                    }
                    (pre, true, record)
                }
                (None, None) => break,
            };
            while let Some((from, pre)) = own.next_if(|(from, _)| *from <= record.order) {
                self.own_from.insert(pre.clone(), from);
                self.own.insert(pre);
            }
            let superseded = record.superseded && accepted;
            let opening = self.opening.get_or_insert_default();
            opening.superseded = superseded;
            opening.unborne += u128::from(superseded);
            let (order, first_seen) = (record.order, record.first_seen);
            let said = self.replay_one(&pre, accepted, record)?;
            self.order = order + 1;
            if accepted && self.kel_mut(&pre)?.seen != first_seen + 1 {
                return Err(misplaced(&said, &pre, first_seen));
            }
            if book.owed() >= BATCH {
                book.settle(store)?;
            }
        }
        self.now = None;
        for (from, pre) in own {
            self.own_from.insert(pre.clone(), from);
            self.own.insert(pre);
        }
        let opening = self.opening.take().unwrap_or_default();
        if opening.unborne > 0 {
            return err(format!(
                "the store holds {} events as superseded that no rotation it holds supersedes",
                opening.unborne
            ));
        }
        for pre in opening.endorsed {
            self.endorsements_replayed(&pre, store, book)?;
        }
        book.settle(store)
    }

    /// Checks the endorsements of the events of `pre` that came before their endorser's log
    /// did, now that every log is replayed. One that still waits for its endorser goes to the
    /// escrow, as it does when it arrives.
    fn endorsements_replayed(
        &mut self,
        pre: &str,
        store: &mut dyn Store,
        book: &Book,
    ) -> Result<()> {
        let mut at = 0;
        while let Some(message) = self
            .read(pre)?
            .and_then(|kel| {
                kel.message_at(at)
                    .map(|m| m.map(Cow::into_owned))
                    .transpose()
            })
            .transpose()?
        {
            let raw = &message.event.raw;
            let (mut held, mut pending) = (Vec::new(), Vec::new());
            for endorsement in &message.endorsements {
                match self.endorsed(endorsement, raw) {
                    Ok(pinned) => held.push(pinned),
                    Err(fail) if fail.wait.is_some() => pending.push(endorsement.clone()),
                    // The endorser's log may have replaced the event whose keys signed.
                    Err(_) if self.once_endorsed(endorsement, raw)? => {
                        held.push(endorsement.clone())
                    }
                    Err(fail) => {
                        return err(format!(
                            "the store holds the event {} of {pre}, which does not hold: {}",
                            message.event.said(),
                            fail.error.0
                        ))
                    }
                }
            }
            if held != message.endorsements {
                self.kel_mut(pre)?.attach(at, |message| {
                    message.endorsements = held;
                    1
                })?;
                if !pending.is_empty() {
                    let waiting = waiting_endorsements(&message.event, at, pending)?;
                    self.escrows.push(waiting);
                }
                if book.owed() >= BATCH {
                    book.settle(store)?;
                }
            }
            at += 1;
        }
        Ok(())
    }

    /// Whether the keys of an event the endorser's log holds, or held before a recovery, made an
    /// endorsement.
    fn once_endorsed(&self, endorsement: &Endorsement, raw: &[u8]) -> Result<bool> {
        let (Some((sn, said)), Some(kel)) = (&endorsement.at, self.read(&endorsement.pre)?) else {
            return Ok(false);
        };
        let superseded = kel.superseded()?;
        let Some(event) = superseded.iter().find(|m| m.event.said() == said) else {
            return Ok(false);
        };
        if event.event.sn()? != *sn || !event.event.ked.contains_key("k") {
            return Ok(false);
        }
        let keys = said::texts(&event.event.ked, "k")?;
        for signature in &endorsement.signatures {
            match keys.get(signature.index as usize) {
                Some(key) if verify(key, raw, &signature.raw)? => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Takes in what a store holds, into a log that holds nothing yet. Every stored event goes
    /// through the checks of an arriving event again, in the order the log first accepted them
    /// and from the source it came from, with the first-seen number and time the store gives.
    /// A stored event that does not verify, or that lands at another first-seen number than
    /// the store says, is an error: the store was altered, or is not this log's. The escrowed
    /// messages are offered again last.
    ///
    /// The log is the store's one writer from then on: what another writer adds to the store
    /// later is not seen. The escrow limit does not apply while the store is replayed.
    pub fn load(&mut self, store: &dyn Store) -> Result<()> {
        if !self.kels.held.is_empty() || !self.escrows.is_empty() {
            return err("a log that holds events is not loaded from a store");
        }
        for (key, _) in store.range(LEDGER, &[])? {
            let [pre, said, registrar]: [String; 3] = store::parts(&key)?
                .try_into()
                .map_err(|_| Error("a ledger record of the store has three parts".into()))?;
            self.ledger.insert((pre, said, registrar));
        }
        let records = records(store)?;
        let own = owned(store)?;
        let last = records.last().map(|(.., r)| r.order);
        let left = self.replay(records, own)?;
        self.order = last.map_or(0, |order| order + 1);
        for (from, pre) in left {
            self.own_from.insert(pre.clone(), from);
            self.own.insert(pre);
        }
        // So far the log is what the store holds. An escrowed message taken in from here on is
        // new to the store, and is written with the log's next changes.
        self.touched.clear();
        self.touched_forks.clear();
        self.touched_own = false;
        self.touched_ledger = false;
        for (_, value) in store.range(ESCROWS, &[])? {
            let (fields, body) = store::unpack(&value)?;
            // An escrowed message nothing can cure any longer is dropped, as a sweep drops it.
            let _ = self.receive(stored_message(body)?, source_of(&fields));
        }
        Ok(())
    }

    /// Replays stored records, each checked as when it arrived and held to the first-seen
    /// number the store gives it. An identifier of the validator's own counts from the place it
    /// was named at: events taken before that came as they came. Gives the identifiers of the
    /// validator's own named after the last record.
    ///
    /// The escrow limit does not apply while the store is replayed: an endorsement it holds was
    /// verified when it was taken, and one whose endorser's log comes later in the replay, or is
    /// the log being replayed, waits for it however full the escrow is.
    fn replay(
        &mut self,
        records: Vec<(String, bool, Record)>,
        own: Vec<(u64, String)>,
    ) -> Result<Vec<(u64, String)>> {
        let limit = std::mem::replace(&mut self.escrow_limit, usize::MAX);
        let replayed = self.replay_within(records, own);
        self.escrow_limit = limit;
        replayed
    }

    fn replay_within(
        &mut self,
        records: Vec<(String, bool, Record)>,
        own: Vec<(u64, String)>,
    ) -> Result<Vec<(u64, String)>> {
        let mut own = own.into_iter().peekable();
        let now = self.now.take();
        let mut seen = Vec::new();
        for (pre, accepted, record) in records {
            while let Some((_, pre)) = own.next_if(|(from, _)| *from <= record.order) {
                self.own_from.insert(pre.clone(), record.order);
                self.own.insert(pre);
            }
            let (first_seen, superseded) = (record.first_seen, record.superseded);
            let said = self.replay_one(&pre, accepted, record)?;
            if accepted {
                seen.push((pre, said, first_seen, superseded));
            }
        }
        for (pre, said, first_seen, superseded) in seen {
            let kel = self.kels.held.get(&pre);
            let placed = match superseded {
                false => kel.is_some_and(|k| {
                    k.entries
                        .binary_search_by_key(&first_seen, |e| e.first_seen)
                        .is_ok_and(|at| k.entries[at].message.event.said() == said)
                }),
                true => kel.is_some_and(|k| {
                    k.superseded
                        .iter()
                        .zip(&k.superseded_seen)
                        .any(|(m, (number, _))| *number == first_seen && m.event.said() == said)
                }),
            };
            if !placed {
                return Err(misplaced(&said, &pre, first_seen));
            }
        }
        self.now = now;
        Ok(own.collect())
    }

    /// Takes a stored event or fork in, checked as when it arrived. Gives its digest.
    fn replay_one(&mut self, pre: &str, accepted: bool, record: Record) -> Result<String> {
        self.order = record.order;
        self.now = record.at;
        let said = record.message.event.said().to_string();
        let refused = |why: &str| {
            Error(format!(
                "the store holds the event {said} of {pre}, which does not hold: {why}"
            ))
        };
        let outcome = self
            .strict(record.message, record.source)
            .map_err(|e| refused(&e.0))?;
        let expected = match accepted {
            true => matches!(outcome, Outcome::Accepted | Outcome::Recovered(_)),
            false => outcome == Outcome::Duplicitous,
        };
        if !expected {
            return Err(refused(&format!(
                "the log made of it {outcome:?}, which is not what the store records"
            )));
        }
        Ok(said)
    }
}

fn misplaced(said: &str, pre: &str, first_seen: u128) -> Error {
    Error(format!(
        "the store holds the event {said} of {pre} at the first-seen number {first_seen}, and the events of the store do not put it there"
    ))
}

/// The stored forks in the order the log took them. They are stored by digest, and anyone whose
/// events a log takes can make many, so a few are held at a time: each pass over the table
/// gives the next few in order.
#[derive(Default)]
struct Forks {
    ready: VecDeque<(u64, Vec<u8>)>,
    /// The last fork a pass gave, and whether the passes are done.
    after: Option<(u64, Vec<u8>)>,
    done: bool,
}

impl Forks {
    const PASS: usize = 1_000;

    /// The next fork, where it was taken before the event with the order `before`.
    fn next(&mut self, store: &dyn Store, before: Option<u64>) -> Result<Option<(String, Record)>> {
        if self.ready.is_empty() && !self.done {
            let mut least: BTreeSet<(u64, Vec<u8>)> = BTreeSet::new();
            self.done = true;
            for found in paged(store, FORKS) {
                let (key, value) = found?;
                let (fields, _) = store::unpack(&value)?;
                let Some(order) = fields["order"].as_u64() else {
                    return err("a record of the store's forks is not in its form");
                };
                let place = Some((order, key));
                if place > self.after {
                    least.extend(place);
                }
                if least.len() > Self::PASS {
                    least.pop_last();
                    self.done = false;
                }
            }
            self.after = least.last().cloned();
            self.ready = least.into_iter().collect();
        }
        let due = |order: u64| before.is_none_or(|before| order < before);
        let Some((_, key)) = self.ready.pop_front_if(|(order, _)| due(*order)) else {
            return Ok(None);
        };
        let (pre, _) = place_of(&key, false)?;
        let Some(value) = store.get(FORKS, &key)? else {
            return err(format!("the store changed as the forks of {pre} were read"));
        };
        let record = record_of(&value, &pre, 0)?;
        Ok(Some((pre, record)))
    }
}

#[cfg(test)]
mod seal_index {
    //! The index of the seals of a log held in memory gives what a search from the first event
    //! gives: the same event, and the same place in its list.

    use super::*;
    use crate::event::{incept, interact, rotate, seal, Inception, Rotation};
    use crate::keys::{key_digest, Signer};

    fn signer(n: u8) -> Signer {
        Signer::from_seed(&[n; 32], true)
    }

    fn take(log: &mut Log, event: Event, key: u8) -> Outcome {
        let signature = signer(key).sign_indexed(&event.raw, 0);
        log.process(Message::new(event, vec![signature])).unwrap()
    }

    fn start() -> (Log, String) {
        let key = signer(1).public_key();
        let icp = incept(&Inception::single(
            &key,
            &key_digest(&signer(2).public_key()),
        ))
        .unwrap();
        let (mut log, pre) = (Log::new(), icp.pre().to_string());
        assert_eq!(take(&mut log, icp, 1), Outcome::Accepted);
        (log, pre)
    }

    fn anchor(log: &mut Log, pre: &str, key: u8, data: Vec<Value>) {
        let kel = log.kel(pre).unwrap();
        let state = kel.state().unwrap();
        let ixn = interact(pre, state.sn + 1, &state.said, data).unwrap();
        assert_eq!(take(log, ixn, key), Outcome::Accepted);
    }

    /// A rotation to the second key in place of the event at `sn` and all after it.
    fn recover(log: &mut Log, pre: &str, sn: u128) -> Outcome {
        let kel = log.kel(pre).unwrap();
        let prior = kel.state_at(sn - 1).unwrap().unwrap();
        let rot = rotate(&Rotation {
            pre: pre.into(),
            sn,
            prior: prior.said.clone(),
            keys: vec![signer(2).public_key()],
            threshold: Threshold::Simple(1),
            next: vec![key_digest(&signer(3).public_key())],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 0,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        })
        .unwrap();
        take(log, rot, 2)
    }

    fn digest(n: usize) -> String {
        format!("EDigest{n:037}")
    }

    fn a_digest(n: usize) -> Value {
        json!({ "d": digest(n) })
    }

    /// Every seal the log anchors or once anchored, and some it never did, is found by the index
    /// where the search finds it. The index holds each seal the log anchors once, and nothing of
    /// an event that is gone.
    fn agrees(log: &Log, pre: &str, absent: &[Seal]) {
        let kel = log.kel(pre).unwrap();
        let events = kel
            .entries
            .iter()
            .map(|e| &e.message)
            .chain(&kel.superseded);
        let anchored: Vec<Seal> = events
            .flat_map(|m| m.event.anchors().iter().filter_map(Seal::of))
            .collect();
        for seal in anchored.iter().chain(absent) {
            assert_eq!(kel.place_of(seal).unwrap(), kel.searched(seal), "{seal:?}");
        }
        let held: BTreeSet<String> = kel
            .seals()
            .map(|s| seal_key(&s.unwrap().1.to_json()))
            .collect();
        assert_eq!(kel.sealed.len(), held.len());
        assert!(kel.sealed.values().all(|(at, _)| *at < kel.entries.len()));
    }

    #[test]
    fn the_index_gives_the_place_a_search_gives() {
        let (mut log, pre) = start();
        let twice = seal(&pre, 0, &digest(900));
        let seal_twice = Seal::of(&twice).unwrap();
        // Field maps that are data: the labels of a seal and one more, and those of no kind.
        let more = json!({"i": pre, "s": "0", "d": digest(901), "x": "more"});
        let other = json!({"name": digest(902)});
        let absent = [
            Seal::Digest { d: digest(999) },
            Seal::Digest { d: digest(902) },
            Seal::Event {
                i: pre.clone(),
                s: 0,
                d: digest(901),
            },
            Seal::Source {
                s: 0,
                d: digest(900),
            },
            Seal::Root { rd: digest(1) },
        ];
        anchor(&mut log, &pre, 1, vec![a_digest(1), twice.clone()]);
        anchor(&mut log, &pre, 1, vec![more, a_digest(2), other]);
        anchor(
            &mut log,
            &pre,
            1,
            vec![twice.clone(), a_digest(3), twice.clone(), a_digest(3)],
        );
        anchor(&mut log, &pre, 1, vec![a_digest(4)]);
        anchor(&mut log, &pre, 1, vec![a_digest(5), a_digest(1)]);
        agrees(&log, &pre, &absent);
        let place = |log: &Log, seal: &Seal| {
            let found = log.kel(&pre).unwrap().place_of(seal).unwrap();
            found.map(|a| (a.sn, a.place))
        };
        // The first event that anchors it, and the first place in that event's list.
        assert_eq!(place(&log, &seal_twice), Some((1, 1)));
        assert_eq!(place(&log, &Seal::Digest { d: digest(1) }), Some((1, 0)));
        assert_eq!(place(&log, &Seal::Digest { d: digest(2) }), Some((2, 1)));
        assert_eq!(place(&log, &Seal::Digest { d: digest(3) }), Some((3, 1)));
        for seal in &absent {
            assert_eq!(place(&log, seal), None, "{seal:?}");
        }

        // A recovery takes the events from 3 on out: the seals only they anchored are gone, and
        // the one anchored before them too stays where it was.
        assert_eq!(recover(&mut log, &pre, 3), Outcome::Recovered(3));
        agrees(&log, &pre, &absent);
        assert_eq!(place(&log, &seal_twice), Some((1, 1)));
        assert_eq!(place(&log, &Seal::Digest { d: digest(1) }), Some((1, 0)));
        for gone in [3, 4, 5] {
            let seal = Seal::Digest { d: digest(gone) };
            assert_eq!(place(&log, &seal), None);
            assert!(log.kel(&pre).unwrap().superseded_anchor(&seal).unwrap());
        }
        let kel = log.kel(&pre).unwrap();
        assert!(kel.superseded_anchor(&seal_twice).unwrap());
        assert!(!kel
            .superseded_anchor(&Seal::Digest { d: digest(2) })
            .unwrap());

        // What the recovery took out is anchored afresh, and found at its new place.
        anchor(&mut log, &pre, 2, vec![a_digest(6), a_digest(3), twice]);
        agrees(&log, &pre, &absent);
        assert_eq!(place(&log, &Seal::Digest { d: digest(3) }), Some((4, 1)));
        assert_eq!(place(&log, &seal_twice), Some((1, 1)));
        let kel = log.kel(&pre).unwrap();
        assert!(kel
            .superseded_anchor(&Seal::Digest { d: digest(3) })
            .unwrap());
    }

    /// A recovery that takes out the first event that anchors a seal takes the seal out, though
    /// a later event anchored it again: that one is gone too.
    #[test]
    fn a_recovery_takes_out_every_anchoring_after_it() {
        let (mut log, pre) = start();
        let twice = seal(&pre, 0, &digest(900));
        anchor(&mut log, &pre, 1, vec![a_digest(1)]);
        anchor(&mut log, &pre, 1, vec![twice.clone()]);
        anchor(&mut log, &pre, 1, vec![twice.clone()]);
        assert_eq!(recover(&mut log, &pre, 2), Outcome::Recovered(2));
        agrees(&log, &pre, &[]);
        let kel = log.kel(&pre).unwrap();
        assert_eq!(kel.place_of(&Seal::of(&twice).unwrap()).unwrap(), None);
        assert_eq!(kel.anchor_of(&pre, 0, &digest(900)).unwrap(), None);
        assert_eq!(kel.sealed.len(), 1);
    }

    /// Two seals that the index holds under one digest are told apart by the search: the index
    /// is read as a way to a place, and what is there decides.
    #[test]
    fn a_place_that_holds_another_seal_falls_back_to_the_search() {
        let (mut log, pre) = start();
        anchor(&mut log, &pre, 1, vec![a_digest(1)]);
        anchor(&mut log, &pre, 1, vec![a_digest(2)]);
        let (one, two) = (Seal::Digest { d: digest(1) }, Seal::Digest { d: digest(2) });
        let mut kel = (*log.kel(&pre).unwrap()).clone();
        // As if the second seal had the digest of the first, and came after it.
        let first = kel.sealed[seal_digest(&one.to_json()).as_bytes()];
        kel.sealed
            .insert(*seal_digest(&two.to_json()).as_bytes(), first);
        assert_eq!(kel.place_of(&two).unwrap(), kel.searched(&two));
        assert_eq!(kel.place_of(&two).unwrap().map(|a| a.sn), Some(2));
        assert_eq!(kel.place_of(&one).unwrap().map(|a| a.sn), Some(1));
    }
}
