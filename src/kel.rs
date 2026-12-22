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

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use crate::cesr::{self, IndexedSignature};
use crate::digest;
use crate::error::{err, Error, Result};
use crate::event::{self, Endorsement, Event, Message};
use crate::keys::{self, verify};
use crate::ledger;
use crate::said;
use crate::seal::Seal;
use crate::store::{self, Change, Persist, Saved, Store};
use crate::threshold::Threshold;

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
    /// the same event from a local source.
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
    error: Error,
}

impl From<Error> for Fail {
    fn from(error: Error) -> Self {
        Self { wait: None, error }
    }
}

type Taken<T> = std::result::Result<T, Fail>;

fn wait<T>(reason: Escrow, message: impl Into<String>) -> Taken<T> {
    Err(Fail {
        wait: Some(reason),
        error: Error(message.into()),
    })
}

/// What validation found: the state the event produces, the place of its delegating seal, its
/// endorsements that verify (each named by the event whose keys signed), and those that wait for
/// their signer's log.
struct Valid {
    state: KeyState,
    delegation: Option<Anchor>,
    endorsements: Vec<Endorsement>,
    pending: Vec<Endorsement>,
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
#[derive(Debug, Clone, Default)]
pub struct Kel {
    entries: Vec<Entry>,
    /// Valid events that contradict the log.
    pub forks: Vec<Message>,
    /// Events a recovery rotation replaced: the disputed branches.
    pub superseded: Vec<Message>,
    /// The first-seen number and time of each superseded event, in step with `superseded`.
    superseded_seen: Vec<(u128, Option<String>)>,
    /// The first-seen number the next accepted event gets.
    seen: u128,
    /// The order and source of each superseded event, in step with `superseded`.
    superseded_from: Vec<(u64, Source)>,
    /// The order and source of each fork, in step with `forks`.
    forks_from: Vec<(u64, Source)>,
}

impl Kel {
    pub fn state(&self) -> Option<&KeyState> {
        self.entries.last().map(|e| &e.state)
    }

    fn entry(&self, sn: u128) -> Option<&Entry> {
        self.entries.get(usize::try_from(sn).ok()?)
    }

    /// The key state as of the event at `sn`.
    pub fn state_at(&self, sn: u128) -> Option<&KeyState> {
        self.entry(sn).map(|e| &e.state)
    }

    pub fn messages(&self) -> impl Iterator<Item = &Message> {
        self.entries.iter().map(|e| &e.message)
    }

    pub fn message_at(&self, sn: u128) -> Option<&Message> {
        self.entry(sn).map(|e| &e.message)
    }

    pub fn event_at(&self, sn: u128) -> Option<&Event> {
        self.entry(sn).map(|e| &e.message.event)
    }

    /// The latest inception or rotation.
    pub fn last_establishment(&self) -> Option<&Event> {
        self.event_at(self.state()?.last_establishment)
    }

    /// The valid events that contradict one the log holds: each is a second version at a
    /// sequence number, first seen after the one held.
    pub fn forks(&self) -> &[Message] {
        &self.forks
    }

    /// The events a recovery rotation superseded.
    pub fn superseded(&self) -> &[Message] {
        &self.superseded
    }

    pub fn is_duplicitous(&self) -> bool {
        !self.forks.is_empty()
    }

    /// The sequence number of the accepted event that anchors a seal naming this event.
    pub fn anchor_of(&self, pre: &str, sn: u128, said: &str) -> Option<u128> {
        self.anchor_place(pre, sn, said).map(|a| a.sn)
    }

    fn anchor_place(&self, pre: &str, sn: u128, said: &str) -> Option<Anchor> {
        // A key event seal: the labels `i`, `s` and `d` and no others. A field map with more is
        // data, and anchors nothing.
        let names = Seal::Event {
            i: pre.to_string(),
            s: sn,
            d: said.to_string(),
        };
        self.entries.iter().find_map(|e| {
            let place = e
                .message
                .event
                .anchors()
                .iter()
                .position(|a| Seal::of(a).as_ref() == Some(&names))?;
            Some(Anchor {
                sn: e.state.sn,
                said: e.state.said.clone(),
                place,
            })
        })
    }

    /// Every seal the accepted events anchor, with the sequence number of its event.
    pub fn seals(&self) -> impl Iterator<Item = (u128, Seal)> + '_ {
        self.entries.iter().flat_map(|e| {
            let sn = e.state.sn;
            e.message
                .event
                .anchors()
                .iter()
                .filter_map(Seal::of)
                .map(move |seal| (sn, seal))
        })
    }

    /// The sequence number of the first accepted event that anchors this seal.
    pub fn find_seal(&self, seal: &Seal) -> Option<u128> {
        self.seals().find(|(_, s)| s == seal).map(|(sn, _)| sn)
    }

    /// Whether an event a recovery superseded holds an anchor `picks` takes.
    pub(crate) fn superseded_anchor(&self, picks: impl Fn(&Seal) -> bool) -> bool {
        self.superseded
            .iter()
            .flat_map(|m| m.event.anchors())
            .any(|a| Seal::of(a).is_some_and(|seal| picks(&seal)))
    }

    /// The first-seen number of the event with this digest, accepted or since superseded.
    pub fn first_seen(&self, said: &str) -> Option<u128> {
        self.replay()
            .into_iter()
            .find(|(_, m)| m.event.said() == said)
            .map(|(number, _)| number)
    }

    /// Every event the log accepted, in the order it first saw them, each with its first-seen
    /// number. Superseded events are among them.
    pub fn replay(&self) -> Vec<(u128, &Message)> {
        let mut all: Vec<(u128, &Message)> = self
            .entries
            .iter()
            .map(|e| (e.first_seen, &e.message))
            .chain(
                self.superseded
                    .iter()
                    .zip(&self.superseded_seen)
                    .map(|(m, (number, _))| (*number, m)),
            )
            .collect();
        all.sort_by_key(|(number, _)| *number);
        all
    }

    /// The replay as messages to send: each carries its first-seen number and time as an
    /// attachment, where the log was told the time ([`Log::set_time`]).
    pub fn replay_messages(&self) -> Vec<Message> {
        let times: BTreeMap<u128, &Option<String>> = self
            .entries
            .iter()
            .map(|e| (e.first_seen, &e.seen_at))
            .chain(self.superseded_seen.iter().map(|(n, t)| (*n, t)))
            .collect();
        self.replay()
            .into_iter()
            .map(|(number, message)| {
                let mut message = message.clone();
                message.first_seen = times[&number].clone().map(|when| (number, when));
                message
            })
            .collect()
    }

    /// The identifiers whose endorsements of the event at `sn` verify, with the indices of their
    /// keys that signed.
    pub fn endorsements_at(&self, sn: u128) -> &[Endorsement] {
        self.entry(sn)
            .map(|e| e.message.endorsements.as_slice())
            .unwrap_or(&[])
    }
}

/// The logs a [`Log`] holds, by identifier: all of them in memory, or, where the log reads
/// through its store ([`Log::open_through`]), as many as its limit, and each of the rest read
/// back from the store and verified again when it is asked for.
#[derive(Default, Clone)]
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
    store: Arc<dyn Store + Send + Sync>,
    limit: usize,
    /// Logs read back for a call that only reads. They are dropped when the log next takes an
    /// event.
    read: Mutex<BTreeMap<String, Arc<Kel>>>,
    /// How deep a log being read back is inside another being read back: the log of a
    /// delegator is read back to verify its delegate's.
    depth: usize,
    /// The identifier a log read back inside another replays. Its log is built from the
    /// records given, and never read from the store.
    replays: Option<String>,
    /// For a log read back inside another: the logs of its delegators, read back already and
    /// handed to it. Unlike `read`, they stay while it takes events.
    given: BTreeMap<String, Arc<Kel>>,
}

impl Clone for Through {
    fn clone(&self) -> Self {
        let read = self.read.lock().map(|r| r.clone()).unwrap_or_default();
        Self {
            store: Arc::clone(&self.store),
            limit: self.limit,
            read: Mutex::new(read),
            depth: self.depth,
            replays: self.replays.clone(),
            given: self.given.clone(),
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

/// The deepest a log is read back inside another being read back.
const DEPTH: usize = 16;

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
            escrow_limit: 10_000,
        }
    }
}

impl Log {
    pub fn new() -> Self {
        Self::default()
    }

    /// The log of `pre`. Where the log reads through its store and does not hold this one in
    /// memory, it is read back from the store and verified again; a log the store holds that
    /// does not verify is not given.
    pub fn kel(&self, pre: &str) -> Option<Arc<Kel>> {
        if let Some(held) = self.kels.held.get(pre) {
            return Some(Arc::clone(held));
        }
        let through = self.kels.through.as_ref()?;
        // A log that reads through its store knows every identifier the store holds. A log
        // read back inside another knows none, and asks the store.
        if through.depth == 0 && !self.kels.known.contains(pre) {
            return None;
        }
        if through.replays.as_deref() == Some(pre) {
            return None;
        }
        if let Some(given) = through.given.get(pre) {
            return Some(Arc::clone(given));
        }
        if let Some(read) = through.read.lock().ok()?.get(pre) {
            return Some(Arc::clone(read));
        }
        let kel = Arc::new(self.read_back(pre).ok()??);
        if let Ok(mut read) = through.read.lock() {
            read.insert(pre.to_string(), Arc::clone(&kel));
        }
        Some(kel)
    }

    /// Every identifier whose log the log holds, in memory or in its store.
    pub fn identifiers(&self) -> impl Iterator<Item = &String> {
        self.kels.known.iter()
    }

    /// How many logs are in memory now. A log that does not read through its store holds every
    /// log in memory.
    pub fn in_memory(&self) -> usize {
        self.kels.held.len()
    }

    /// Brings the log of `pre` into memory to change it, reading it back from the store where it
    /// is there; an error where the stored log does not verify.
    fn bring(&mut self, pre: &str) -> Result<()> {
        if self.kels.held.contains_key(pre) {
            return Ok(());
        }
        let Some(through) = &self.kels.through else {
            return Ok(());
        };
        // A log read back inside another changes only the log it replays, which it builds
        // from the records it was given; and an identifier the store does not hold has no log
        // to bring.
        if through.depth > 0 || !self.kels.known.contains(pre) {
            return Ok(());
        }
        let read = through.read.lock().ok().and_then(|mut r| r.remove(pre));
        let kel = match read {
            Some(kel) => Some(kel),
            None => self.read_back(pre)?.map(Arc::new),
        };
        if let Some(kel) = kel {
            self.kels.held.insert(pre.to_string(), kel);
        }
        Ok(())
    }

    /// The log of `pre` in memory, to change, where the log holds one.
    fn kel_mut(&mut self, pre: &str) -> Option<&mut Kel> {
        self.bring(pre).ok()?;
        self.kels.tick += 1;
        let held = self.kels.held.get_mut(pre)?;
        self.kels.used.insert(pre.to_string(), self.kels.tick);
        Some(Arc::make_mut(held))
    }

    /// The log of `pre` in memory, to change, made empty where the log holds none.
    fn kel_entry(&mut self, pre: &str) -> &mut Kel {
        let _ = self.bring(pre);
        self.kels.tick += 1;
        self.kels.used.insert(pre.to_string(), self.kels.tick);
        self.kels.known.insert(pre.to_string());
        Arc::make_mut(self.kels.held.entry(pre.to_string()).or_default())
    }

    /// Drops from memory the logs past the limit that owe the store nothing, the least recently
    /// changed first, and the logs read back for calls that only read.
    fn trim(&mut self) {
        let Some(through) = &self.kels.through else {
            return;
        };
        if let Ok(mut read) = through.read.lock() {
            read.clear();
        }
        let excess = self.kels.held.len().saturating_sub(through.limit);
        if excess == 0 {
            return;
        }
        let owed: BTreeSet<&String> = self
            .touched
            .iter()
            .map(|(pre, _)| pre)
            .chain(self.touched_forks.iter().map(|(pre, _)| pre))
            .collect();
        let mut by_use: Vec<(u64, String)> = self
            .kels
            .held
            .keys()
            .filter(|pre| !owed.contains(pre))
            .map(|pre| (self.kels.used.get(pre).copied().unwrap_or(0), pre.clone()))
            .collect();
        by_use.sort();
        for (_, pre) in by_use.into_iter().take(excess) {
            self.kels.held.remove(&pre);
            self.kels.used.remove(&pre);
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

    /// Records that the ledger of the registrar backer `registrar` holds, for good, the entry
    /// for the event of `pre` with the digest `said`. That is the registrar's support for the
    /// event, and it counts toward the backer threshold as a witness's receipt does, while the
    /// event's key state names its backers as registrars and `registrar` is one of them.
    ///
    /// [`Log::read_ledger`] finds this out from a ledger and records it. This is for a caller
    /// that read the ledger in its own way, over a network for one: it asks [`Log::wanted`]
    /// what to read, and records here only what the ledger answered as final. Nothing here
    /// checks what the caller says. Escrowed events are tried again.
    pub fn anchored_on_ledger(&mut self, pre: &str, said: &str, registrar: &str) {
        let entry = (pre.to_string(), said.to_string(), registrar.to_string());
        if self.ledger.insert(entry) {
            self.touched_ledger = true;
            self.sweep();
        }
    }

    /// The ledger entries the log waits on: for each event held back for its backers' support
    /// whose backers are registrars, each registrar not yet recorded as holding it, with the
    /// entry to look for on that registrar's ledger.
    pub fn wanted(&self) -> Vec<(String, ledger::Entry)> {
        let mut wanted = Vec::new();
        for held in self.escrows.iter() {
            if held.reason != Escrow::PartlyWitnessed {
                continue;
            }
            let (event, Ok(state)) = (&held.message.event, self.state_after(&held.message)) else {
                continue;
            };
            let Ok(sn) = event.sn() else {
                continue;
            };
            if !state.registrar_backers {
                continue;
            }
            for registrar in &state.witnesses {
                if !self.on_ledger(event.pre(), event.said(), registrar) {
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
        wanted
    }

    /// Reads the ledger of `registrar` for every entry the log waits on from it
    /// ([`Log::wanted`]), records each the ledger holds for good, and gives their count. A
    /// pending entry is not counted: the caller reads again later. Where the ledger cannot be
    /// read, what was found before the error stays recorded.
    pub fn read_ledger(&mut self, registrar: &str, ledger: &dyn ledger::Read) -> Result<usize> {
        let mut found = 0;
        for (named, entry) in self.wanted() {
            if named == registrar && ledger.find(&entry)?.is_final() {
                self.anchored_on_ledger(&entry.pre, &entry.said, registrar);
                found += 1;
            }
        }
        Ok(found)
    }

    /// Whether the validator recorded that `registrar` anchored this event on its ledger.
    pub fn on_ledger(&self, pre: &str, said: &str, registrar: &str) -> bool {
        self.ledger
            .contains(&(pre.to_string(), said.to_string(), registrar.to_string()))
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
                let prior = sn
                    .checked_sub(1)
                    .and_then(|at| self.kel(event.pre())?.state_at(at).cloned())
                    .ok_or_else(|| {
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

    /// Checks a delegated event as its delegator must before approving it: the delegate's
    /// signatures meet their threshold and the witness receipts meet theirs. That the delegator
    /// has not yet anchored the event is no fault here. Nothing is accepted.
    pub fn check_delegated(&self, message: &Message) -> Result<()> {
        let event = &message.event;
        if !matches!(event.ilk(), "dip" | "drt") {
            return err("only a delegated inception or rotation is approved by a delegator");
        }
        let sn = event.sn()?;
        let prior = sn
            .checked_sub(1)
            .and_then(|at| self.kel(event.pre())?.state_at(at).cloned());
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
    pub fn resolve(&self, seal: &Seal) -> Option<Event> {
        match seal {
            Seal::Event { i, s, d } => self.resolve_for(
                i,
                &Seal::Source {
                    s: *s,
                    d: d.clone(),
                },
            ),
            Seal::Last { i } => self.kel(i)?.last_establishment().cloned(),
            _ => None,
        }
    }

    /// The event a source event seal names in the log of `pre`, the identifier its context gives.
    pub fn resolve_for(&self, pre: &str, seal: &Seal) -> Option<Event> {
        match seal {
            Seal::Source { s, d } => self
                .kel(pre)?
                .event_at(*s)
                .filter(|e| e.said() == d)
                .cloned(),
            other => self.resolve(other),
        }
    }

    /// The identifier a validator may treat `pre` as: its delegator, and so on up, for as long as
    /// each delegator states the trait `DID` (delegate is delegator).
    pub fn principal(&self, pre: &str) -> String {
        let mut at = pre.to_string();
        loop {
            let delegator = self
                .kel(&at)
                .and_then(|k| k.state().cloned())
                .and_then(|s| s.delegator.clone());
            match delegator {
                Some(d)
                    if d != at
                        && self
                            .kel(&d)
                            .and_then(|k| k.state().cloned())
                            .is_some_and(|s| s.has("DID")) =>
                {
                    at = d
                }
                _ => return at,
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
        match self.take(message.clone(), source) {
            Ok(outcome) => {
                self.sweep();
                Ok(outcome)
            }
            Err(Fail {
                wait: Some(reason),
                error,
            }) => {
                if self.escrows.len() >= self.escrow_limit {
                    return err(format!("{}; and the escrow is full", error.0));
                }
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
            Err(fail) => Err(fail.error),
        }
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
            Some(kel) => kel.entries.len() as u128,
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
        // Where the log reads through its store, the logs that owe it nothing make room, and the
        // log of this identifier is brought into memory: a stored log that no longer verifies
        // refuses the event, which would otherwise start that log again.
        self.trim();
        self.bring(&pre)?;
        // A remote copy of an event the log already holds brings only signatures and receipts,
        // each verified as it joins; only a new event of the validator's own waits for a local copy.
        if source == Source::Remote && self.own.contains(&pre) {
            let held_already = self
                .kel(&pre)
                .and_then(|k| k.event_at(sn).map(|e| e.said() == message.event.said()))
                .unwrap_or(false);
            if !held_already {
                return wait(
                    Escrow::Misfit,
                    format!("the event is remote, and this validator controls {pre}: it takes that identifier's events from a local source"),
                );
            }
        }
        let held = self.kel(&pre).map(|k| k.entries.len() as u128).unwrap_or(0);
        if sn > held {
            return wait(
                Escrow::OutOfOrder,
                format!("the event at sequence number {sn} is out of order: the log of {pre} holds {held} events"),
            );
        }
        let prior = match sn {
            0 => None,
            _ => self.kel(&pre).and_then(|k| k.state_at(sn - 1).cloned()),
        };
        if sn < held {
            let kel = self.kel(&pre).expect("held events");
            let at = kel.entry(sn).expect("held events");
            if at.message.event.said() == message.event.said() {
                // Signatures and receipts that arrive late join the event; any that do not hold are left out.
                let _ = self.attach(&message);
                return Ok(Outcome::Duplicate);
            }
            // First seen, never unseen: an event the log superseded does not come back, and is no fork.
            if kel
                .superseded
                .iter()
                .any(|m| m.event.said() == message.event.said())
            {
                return Err(Error("the log holds an event that supersedes this one".into()).into());
            }
            // A contradicting event counts only when it is itself valid: anyone can write an unsigned one.
            let valid = self.validate(prior.as_ref(), &message, source)?;
            let kel = self.kel(&pre).expect("held events");
            let at = kel.entry(sn).expect("held events");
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
                        self.kel(delegator).is_some_and(|d| later(&d, new, old))
                    }
                    _ => false,
                };
            let order = self.order;
            let kel = self
                .kel_mut(&pre)
                .ok_or_else(|| Error(format!("the log of {pre} is not in memory to change")))?;
            if over_interaction || over_delegated {
                let from = usize::try_from(sn).expect("a held sequence number");
                let replaced: Vec<Entry> = kel.entries.drain(from..).collect();
                let count = replaced.len();
                let mut seen = Vec::with_capacity(count);
                for entry in replaced {
                    seen.push(entry.first_seen);
                    kel.superseded.push(entry.message);
                    kel.superseded_seen.push((entry.first_seen, entry.seen_at));
                    kel.superseded_from.push((entry.order, entry.source));
                }
                for first_seen in seen {
                    self.touched.insert((pre.clone(), first_seen));
                }
                self.accept(message, valid, source);
                return Ok(Outcome::Recovered(count));
            }
            if !kel
                .forks
                .iter()
                .any(|f| f.event.said() == message.event.said())
            {
                let said = message.event.said().to_string();
                kel.forks.push(message);
                kel.forks_from.push((order, source));
                self.touched_forks.insert((pre.clone(), said));
                self.order += 1;
            }
            return Ok(Outcome::Duplicitous);
        }
        let valid = self.validate(prior.as_ref(), &message, source)?;
        self.accept(message, valid, source);
        Ok(Outcome::Accepted)
    }

    /// Adds an event to the end of its log, with the next first-seen number. Endorsements whose
    /// signer's log is not yet held wait in escrow as a receipt of the event.
    fn accept(&mut self, mut message: Message, valid: Valid, source: Source) {
        let Valid {
            state,
            delegation,
            endorsements,
            pending,
        } = valid;
        // A delegated event is kept with the place of the first event of the delegator's log that
        // anchors it, as a seal source couple, so that whoever takes the log from here can find
        // its anchor. A couple the event came with that points at a later anchor gives way to it.
        if let Some(anchor) = &delegation {
            message.seal_source = Some((anchor.sn, anchor.said.clone()));
        }
        message.endorsements.clear();
        for e in endorsements {
            message.endorse(e.pre, e.at, e.signatures);
        }
        if !pending.is_empty() && self.escrows.len() < self.escrow_limit {
            let event = &message.event;
            if let Ok(receipt) =
                event::receipt_as(event.pre(), state.sn, event.said(), event.format())
            {
                let mut waiting = Message::new(receipt, vec![]);
                waiting.endorsements = pending;
                self.escrows.push(Escrowed {
                    reason: Escrow::Endorsement,
                    message: waiting,
                    source: Source::Remote,
                });
            }
        }
        let pre = state.pre.clone();
        let seen_at = self.now.clone();
        let order = self.order;
        let kel = self.kel_entry(&pre);
        let first_seen = kel.seen;
        kel.seen += 1;
        kel.entries.push(Entry {
            message,
            state,
            first_seen,
            seen_at,
            delegation,
            order,
            source,
        });
        self.touched.insert((pre, first_seen));
        self.order += 1;
    }

    /// An endorsement checked against the endorser's log, and named by the establishment event
    /// whose keys signed it. One that names no event is checked against the latest the log holds,
    /// and waits when it does not verify there: the endorser may have rotated since.
    fn endorsed(&self, endorsement: &Endorsement, raw: &[u8]) -> Taken<Endorsement> {
        let pre = &endorsement.pre;
        let Some(kel) = self.kel(pre) else {
            return wait(
                Escrow::Endorsement,
                format!("the log of the endorser {pre} is not held"),
            );
        };
        let state = match &endorsement.at {
            None => kel
                .state()
                .and_then(|s| kel.state_at(s.last_establishment))
                .expect("a held log has an establishment event"),
            Some((sn, said)) => match kel.state_at(*sn) {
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
    pub fn endorsed_by(&self, pre: &str, sn: u128, endorser: &str) -> bool {
        let Some(kel) = self.kel(pre) else {
            return false;
        };
        kel.endorsements_at(sn)
            .iter()
            .filter(|e| e.pre == endorser)
            .any(|e| {
                let state = self.kel(endorser).and_then(|k| match &e.at {
                    Some((at, _)) => k.state_at(*at).cloned(),
                    None => k.state().cloned(),
                });
                let signed: Vec<u32> = e.signatures.iter().map(|s| s.index).collect();
                state.is_some_and(|s| s.threshold.satisfied_by(&signed))
            })
    }

    /// The sealing event a receipt's attached seal points to, checked: the sealer's log holds that
    /// event and it anchors the receipted event.
    fn sealed(&self, sealer: &str, at: u128, said: &str, of: &Event) -> Taken<()> {
        let held = self.kel(sealer).and_then(|k| k.event_at(at).cloned());
        let Some(event) = held else {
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
        let held = self.kel(pre).and_then(|k| k.entry(sn).cloned());
        if let (Some(other), Some(kel)) = (&held, self.kel(pre)) {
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
        let entry = self
            .kel_mut(pre)
            .and_then(|k| k.entries.get_mut(sn as usize))
            .ok_or_else(|| Error(format!("the log of {pre} is not in memory to change")))?;
        let added = merge_witnessed(&mut entry.message, &verified, &witnesses);
        let first_seen = entry.first_seen;
        if added > 0 {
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
                if self.on_ledger(event.pre(), event.said(), registrar) {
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
            let Some(kel) = self.kel(delegator) else {
                return wait(
                    Escrow::Delegation,
                    format!("the log of the delegator {delegator} is not held"),
                );
            };
            if kel.state().is_some_and(|s| s.has("DND")) {
                return Err(Error("the delegator does not delegate".into()).into());
            }
            let found = kel.anchor_place(event.pre(), sn, event.said());
            // A seal source couple may point at any accepted event of the delegator's log that
            // anchors the seal. The delegation is placed at the first such event either way, so
            // the order of two delegations (rule B) does not hang on the couple a sender chose.
            delegation = match (&message.seal_source, found) {
                (_, None) => None,
                (None, found) => found,
                (Some((at, digest)), Some(found))
                    if self.sealed(delegator, *at, digest, event).is_ok() =>
                {
                    Some(found)
                }
                (Some(_), Some(_)) => {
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
        let (mut endorsements, mut pending) = (Vec::new(), Vec::new());
        for endorsement in &message.endorsements {
            match self.endorsed(endorsement, &event.raw) {
                Ok(pinned) => endorsements.push(pinned),
                Err(fail) if fail.wait.is_some() => pending.push(endorsement.clone()),
                Err(fail) => return Err(fail),
            }
        }
        Ok(Valid {
            state,
            delegation,
            endorsements,
            pending,
        })
    }
}

/// Whether the delegation at `new` supersedes the one at `old`, as the delegator's log orders
/// them. Rule B1: `new` is in a later event. Rule B2: both are in one event and the seal of `new`
/// comes later in its list. Rules B3 and C: the event of `old` is no longer in the delegator's
/// log, because a rotation there superseded it (by rule A, or by these rules applied to the
/// delegator's own delegator, and so on up), and the event of `new` is one of those that took
/// its place: the delegator's log first saw it after the event of `old`. An event of `new` the
/// log held before the event of `old` came is earlier than it, and no rule makes it later.
fn later(delegator: &Kel, new: &Anchor, old: &Anchor) -> bool {
    if new.said == old.said {
        return new.place > old.place;
    }
    if new.sn > old.sn {
        return true;
    }
    let disputed = delegator
        .superseded
        .iter()
        .any(|m| m.event.said() == old.said);
    disputed
        && match (
            delegator.first_seen(&new.said),
            delegator.first_seen(&old.said),
        ) {
            (Some(new), Some(old)) => new > old,
            _ => false,
        }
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
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let mut changes = Vec::new();
        for (pre, first_seen) in std::mem::take(&mut self.touched) {
            let Some(kel) = self.kels.held.get(&pre) else {
                continue;
            };
            let held = kel
                .entries
                .binary_search_by_key(&first_seen, |e| e.first_seen)
                .ok()
                .map(|at| &kel.entries[at])
                .map(|e| (&e.message, e.order, e.source, &e.seen_at, false));
            let superseded = || {
                let at = kel
                    .superseded_seen
                    .iter()
                    .position(|(number, _)| *number == first_seen)?;
                let (order, source) = kel.superseded_from[at];
                Some((
                    &kel.superseded[at],
                    order,
                    source,
                    &kel.superseded_seen[at].1,
                    true,
                ))
            };
            let Some((message, order, source, at, superseded)) = held.or_else(superseded) else {
                continue;
            };
            let fields = json!({
                "order": order,
                "from": source_name(source),
                "at": at,
                "superseded": superseded,
            });
            changes.push(Change::put(
                EVENTS,
                store::key(&[&pre, &store::number(first_seen)]),
                store::pack(&fields, &message.encode_bytes()?),
            ));
        }
        for (pre, said) in std::mem::take(&mut self.touched_forks) {
            let Some(kel) = self.kels.held.get(&pre) else {
                continue;
            };
            let Some(at) = kel.forks.iter().position(|f| f.event.said() == said) else {
                continue;
            };
            // A caller may have put a fork in the list itself: it has no order of its own.
            let (order, source) = kel
                .forks_from
                .get(at)
                .copied()
                .unwrap_or((self.order, Source::Remote));
            let fields = json!({ "order": order, "from": source_name(source) });
            changes.push(Change::put(
                FORKS,
                store::key(&[&pre, &said]),
                store::pack(&fields, &kel.forks[at].encode_bytes()?),
            ));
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

/// A stored event or fork, as [`Log::load`] and [`Log::read_back`] replay it.
struct Record {
    order: u64,
    pre: String,
    /// For an accepted event, its first-seen number and whether it was since superseded.
    seen: Option<(u128, bool)>,
    source: Source,
    at: Option<String>,
    message: Message,
}

/// The delegator a stored log names in its inception, where it is delegated.
fn delegator_stored(store: &dyn Store, pre: &str) -> Result<Option<String>> {
    let mut prefix = store::key(&[pre]);
    prefix.push(0);
    Ok(records(store, &prefix)?
        .iter()
        .find(|r| r.message.event.ilk() == "dip")
        .and_then(|r| said::text(&r.message.event.ked, "di").ok())
        .map(String::from))
}

/// The stored events and forks whose keys start with `prefix`, in the order the log took them.
fn records(store: &dyn Store, prefix: &[u8]) -> Result<Vec<Record>> {
    let mut records = Vec::new();
    for (table, event) in [(EVENTS, true), (FORKS, false)] {
        for (key, value) in store.range(table, prefix)? {
            let parts = store::parts(&key)?;
            let (fields, body) = store::unpack(&value)?;
            let (Some(order), [pre, second]) = (fields["order"].as_u64(), parts.as_slice()) else {
                return err(format!("a record of the table {table} is not in its form"));
            };
            let message = stored_message(body)?;
            if message.event.pre() != pre {
                return err(format!(
                    "the store holds an event of {} among the records of {pre}",
                    message.event.pre()
                ));
            }
            let seen = match event {
                true => Some((
                    store::number_of(second)?,
                    fields["superseded"].as_bool().unwrap_or(false),
                )),
                false => None,
            };
            records.push(Record {
                order,
                pre: pre.clone(),
                seen,
                source: source_of(&fields),
                at: fields["at"].as_str().map(String::from),
                message,
            });
        }
    }
    records.sort_by_key(|r| r.order);
    Ok(records)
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
    /// verified as the log opens, identifier by identifier: each stored event goes through the
    /// checks of an arriving event again, in the order its identifier's log took it, with the
    /// logs of its delegator and its endorsers read back as they are needed. A log that is read
    /// back later is verified again in the same way, so a store altered while the log runs is
    /// found when it is next read. The escrowed messages are held in memory, as many as
    /// [`Log::escrow_limit`].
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
        let mut log = Self::new();
        log.kels.through = Some(Through {
            store: Arc::new(store.clone()),
            limit: limit.max(1),
            read: Mutex::new(BTreeMap::new()),
            depth: 0,
            replays: None,
            given: BTreeMap::new(),
        });
        for (key, _) in store.range(LEDGER, &[])? {
            let [pre, said, registrar]: [String; 3] = store::parts(&key)?
                .try_into()
                .map_err(|_| Error("a ledger record of the store has three parts".into()))?;
            log.ledger.insert((pre, said, registrar));
        }
        for (from, pre) in owned(store)? {
            log.own_from.insert(pre.clone(), from);
            log.own.insert(pre);
        }
        // A name the store did not hold is written with the log's next changes.
        let unstored = own.iter().any(|pre| !log.own.contains(*pre));
        for pre in own {
            log.own(pre);
        }
        // Each identifier the store holds a log of, a page at a time: its log is read back,
        // which verifies it, and kept in memory while there is room.
        let mut last = 0u64;
        for table in [EVENTS, FORKS] {
            let mut from: Vec<u8> = Vec::new();
            loop {
                let page = store.page(table, &from, 1)?;
                let Some((key, _)) = page.first() else {
                    break;
                };
                let pre = store::parts(key)?.remove(0);
                if !log.kels.known.contains(&pre) {
                    let Some((kel, order)) = log.read_back_with_order(&pre)? else {
                        return err(format!("the store holds a record of {pre} and no log"));
                    };
                    last = last.max(order);
                    log.kels.known.insert(pre.clone());
                    log.kels.tick += 1;
                    log.kels.used.insert(pre.clone(), log.kels.tick);
                    log.kels.held.insert(pre.clone(), Arc::new(kel));
                    log.trim();
                }
                // The next identifier's keys sort after every key of this one.
                from = store::key(&[&pre]);
                from.push(1);
            }
        }
        log.order = if log.kels.known.is_empty() {
            0
        } else {
            last + 1
        };
        for (_, value) in store.range(ESCROWS, &[])? {
            let (fields, body) = store::unpack(&value)?;
            // An escrowed message nothing can cure any longer is dropped, as a sweep drops it.
            let _ = log.receive(stored_message(body)?, source_of(&fields));
        }
        log.touched.clear();
        log.touched_forks.clear();
        log.touched_own = unstored;
        log.touched_ledger = false;
        Ok(log)
    }

    /// The log of `pre` as the store holds it, verified again. Nothing where the store holds no
    /// event of `pre`.
    fn read_back(&self, pre: &str) -> Result<Option<Kel>> {
        Ok(self.read_back_with_order(pre)?.map(|(kel, _)| kel))
    }

    /// The same, with the place of the last of its records among all the log's acceptances.
    ///
    /// A delegated log is verified against its delegator's, which may itself be delegated, to
    /// any depth. The delegators no log in memory holds are found first, walking up the chain
    /// without recursion, and read back from the root down, each handed to the next; so a
    /// delegator's read-back never nests inside its delegate's however long the chain.
    fn read_back_with_order(&self, pre: &str) -> Result<Option<(Kel, u64)>> {
        let Some(through) = &self.kels.through else {
            return Ok(None);
        };
        let mut given: BTreeMap<String, Arc<Kel>> = BTreeMap::new();
        let mut chain: Vec<String> = Vec::new();
        // Only the outermost read-back walks the chain: one nested inside it finds every
        // delegator already given.
        let mut next = match through.depth {
            0 => delegator_stored(&*through.store, pre)?,
            _ => None,
        };
        while let Some(delegator) = next {
            if delegator == pre || chain.contains(&delegator) {
                break;
            }
            let in_memory = self.kels.held.get(&delegator).cloned().or_else(|| {
                through
                    .read
                    .lock()
                    .ok()
                    .and_then(|r| r.get(&delegator).cloned())
            });
            if let Some(kel) = in_memory {
                given.insert(delegator, kel);
                break;
            }
            next = delegator_stored(&*through.store, &delegator)?;
            chain.push(delegator);
        }
        for delegator in chain.iter().rev() {
            if let Some((kel, _)) = self.replay_alone(delegator, &given)? {
                given.insert(delegator.clone(), Arc::new(kel));
            }
        }
        self.replay_alone(pre, &given)
    }

    /// The log of `pre` replayed alone from the store's records, in a log of its own that holds
    /// the logs `given` and reads any other it needs through the same store.
    fn replay_alone(
        &self,
        pre: &str,
        given: &BTreeMap<String, Arc<Kel>>,
    ) -> Result<Option<(Kel, u64)>> {
        let Some(through) = &self.kels.through else {
            return Ok(None);
        };
        if through.depth >= DEPTH {
            return err(format!(
                "the log of {pre} is read back inside {DEPTH} others: its delegators go too deep"
            ));
        }
        let mut prefix = store::key(&[pre]);
        prefix.push(0);
        let records = records(&*through.store, &prefix)?;
        let Some(last) = records.last().map(|r| r.order) else {
            return Ok(None);
        };
        // The log is replayed alone, in a log of its own that reads the others through the
        // same store as it needs them.
        let mut alone = Self {
            kels: Kels {
                through: Some(Through {
                    store: Arc::clone(&through.store),
                    limit: usize::MAX,
                    read: Mutex::new(BTreeMap::new()),
                    depth: through.depth + 1,
                    replays: Some(pre.to_string()),
                    given: given.clone(),
                }),
                ..Kels::default()
            },
            ledger: self.ledger.clone(),
            ..Self::default()
        };
        let own: Vec<(u64, String)> = self
            .own_from
            .iter()
            .filter(|(owned, _)| self.own.contains(*owned))
            .map(|(owned, from)| (*from, owned.clone()))
            .collect();
        alone.replay(&records, own)?;
        let kel = alone
            .kels
            .held
            .remove(pre)
            .map(|kel| Arc::try_unwrap(kel).unwrap_or_else(|shared| (*shared).clone()));
        Ok(kel.map(|kel| (kel, last)))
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
        let records = records(store, &[])?;
        let own = owned(store)?;
        let left = self.replay(&records, own)?;
        self.order = records.last().map_or(0, |r| r.order + 1);
        for (from, pre) in left {
            self.own_from.insert(pre.clone(), from);
            self.own.insert(pre);
        }
        for (_, value) in store.range(ESCROWS, &[])? {
            let (fields, body) = store::unpack(&value)?;
            // An escrowed message nothing can cure any longer is dropped, as a sweep drops it.
            let _ = self.receive(stored_message(body)?, source_of(&fields));
        }
        self.touched.clear();
        self.touched_forks.clear();
        self.touched_own = false;
        self.touched_ledger = false;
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
        records: &[Record],
        own: Vec<(u64, String)>,
    ) -> Result<Vec<(u64, String)>> {
        let limit = std::mem::replace(&mut self.escrow_limit, usize::MAX);
        let replayed = self.replay_within(records, own);
        self.escrow_limit = limit;
        replayed
    }

    fn replay_within(
        &mut self,
        records: &[Record],
        own: Vec<(u64, String)>,
    ) -> Result<Vec<(u64, String)>> {
        let mut own = own.into_iter().peekable();
        let now = self.now.take();
        for record in records {
            while let Some((_, pre)) = own.next_if(|(from, _)| *from <= record.order) {
                self.own_from.insert(pre.clone(), record.order);
                self.own.insert(pre);
            }
            self.order = record.order;
            self.now = record.at.clone();
            let said = record.message.event.said().to_string();
            let refused = |why: &str| {
                Error(format!(
                    "the store holds the event {said} of {}, which does not hold: {why}",
                    record.pre
                ))
            };
            let outcome = self
                .strict(record.message.clone(), record.source)
                .map_err(|e| refused(&e.0))?;
            let expected = match record.seen {
                Some(_) => matches!(outcome, Outcome::Accepted | Outcome::Recovered(_)),
                None => outcome == Outcome::Duplicitous,
            };
            if !expected {
                return Err(refused(&format!(
                    "the log made of it {outcome:?}, which is not what the store records"
                )));
            }
        }
        for record in records {
            let Some((first_seen, superseded)) = record.seen else {
                continue;
            };
            let said = record.message.event.said();
            let kel = self.kels.held.get(&record.pre);
            let placed = match superseded {
                false => kel.is_some_and(|k| {
                    k.entries
                        .iter()
                        .any(|e| e.first_seen == first_seen && e.message.event.said() == said)
                }),
                true => kel.is_some_and(|k| {
                    k.superseded
                        .iter()
                        .zip(&k.superseded_seen)
                        .any(|(m, (number, _))| *number == first_seen && m.event.said() == said)
                }),
            };
            if !placed {
                return err(format!(
                    "the store holds the event {said} of {} at the first-seen number {first_seen}, and the events of the store do not put it there",
                    record.pre
                ));
            }
        }
        self.now = now;
        Ok(own.collect())
    }
}
