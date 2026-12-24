//! Watchers, jurors and judges: the observers a validator runs to protect
//! itself.
//!
//! No key event names them. A watcher keeps a copy of the logs it sees, first
//! seen: the first version of an event it receives is the only one it holds.
//! A validator that asks several watchers and gets one answer knows it was
//! not shown a log made for it alone. A juror keeps evidence of duplicity: a
//! second valid version of an event, or a witness's receipt of one, and gives
//! it to others. A judge weighs evidence given to it, by checking it against
//! logs of its own, and says whether an identifier's controller is
//! duplicitous.
//!
//! Evidence here proves itself: it is a pair of events, both validly signed
//! and witnessed, at one place in one log. Anyone who processes the two finds
//! the fork without trusting the juror.

use std::collections::BTreeMap;

use crate::error::{err, Result};
use crate::event::{self, Message};
use crate::kel::{Kel, Log, Outcome, Source};
use crate::keys::{self, Fault, OwnKey, Sign, Signer};
use crate::notice::Notice;
use crate::store::{self, paged, Change, Persist, Reader, Saved, Shared, Store, BATCH};
use crate::tree::{Book, Own};

/// A watcher: the logs it has seen, first seen, and a key where it signs receipts.
#[derive(Default)]
pub struct Watcher {
    pub log: Log,
    /// The watcher's juror: the forks its log has shown, kept as evidence to give to others.
    pub juror: Juror,
    key: Option<OwnKey>,
    /// How many forks of each identifier that has any the juror was shown.
    shown: BTreeMap<String, u128>,
}

impl Watcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// A watcher that signs receipts of what it holds, with a key that cannot rotate.
    pub fn with_key(signer: impl Sign + 'static) -> Result<Self> {
        Self::new().keyed(signer)
    }

    /// The same watcher with this key, wherever the key is held: for one opened from its store
    /// with none ([`Watcher::open`], [`Watcher::open_through`]).
    pub fn keyed(mut self, signer: impl Sign + 'static) -> Result<Self> {
        let rule = "a watcher signs receipts with a key that cannot rotate";
        self.key = Some(OwnKey::new(Box::new(signer), rule)?);
        Ok(self)
    }

    /// The watcher a store holds: its logs and its juror's evidence as stored, and its key,
    /// which a store does not hold.
    pub fn open(signer: Option<Signer>, store: &dyn Store) -> Result<Self> {
        Self::opened(signer, Log::open(store)?, Juror::open(store)?)
    }

    /// The same, read through the store: the latest events of at most `limit` logs in memory,
    /// and the rest, with the evidence, read from the store when it is asked for
    /// ([`Log::open_through`]).
    pub fn open_through<S>(signer: Option<Signer>, store: &S, limit: usize) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        let log = Log::open_through(store, limit)?;
        Self::opened(signer, log, Juror::open_through(store)?)
    }

    fn opened(signer: Option<Signer>, log: Log, juror: Juror) -> Result<Self> {
        let mut watcher = match signer {
            Some(signer) => Self::with_key(signer)?,
            None => Self::new(),
        };
        watcher.log = log;
        watcher.juror = juror;
        Ok(watcher)
    }

    /// The watcher's identifier: its public key, where it has one.
    pub fn pre(&self) -> Option<String> {
        self.key.as_ref().map(|key| key.pre.clone())
    }

    /// The watcher's signature over these bytes, as it signs its own replies, where it has a key.
    /// An error where the key does not sign.
    pub fn sign(&self, bytes: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self.signed(bytes)?)
    }

    pub(crate) fn signed(&self, bytes: &[u8]) -> std::result::Result<Option<Vec<u8>>, Fault> {
        self.key.as_ref().map(|key| key.sign(bytes)).transpose()
    }

    /// Takes a message as any validator does. The first valid version of an event is the one
    /// held; a later one is a fork, kept as evidence. Receipts by other watchers of the version
    /// held are kept with it.
    pub fn see(&mut self, message: Message) -> Result<Outcome> {
        let pre = message.event.pre().to_string();
        let outcome = self.log.receive(message, Source::Remote)?;
        self.show(&pre)?;
        Ok(outcome)
    }

    /// Shows the juror the forks of an identifier it has not been shown.
    fn show(&mut self, pre: &str) -> Result<()> {
        let Some(kel) = self.log.read(pre)? else {
            return Ok(());
        };
        let count = kel.fork_count()?;
        let shown = self.shown.get(pre).copied().unwrap_or(0);
        if count == shown {
            return Ok(());
        }
        // With fewer than it was shown, the log is another one.
        let after = if count < shown { 0 } else { shown };
        self.juror.keep(&kel, pre, &kel.forks_from(after)?)?;
        self.shown.insert(pre.to_string(), count);
        Ok(())
    }

    /// The watcher's own receipt of the event it holds at a place: the version it saw first.
    /// It keeps the receipt and gives it, to exchange with the other watchers of a pool.
    pub fn receipt(&mut self, pre: &str, sn: u128) -> Result<Message> {
        let Some(key) = &self.key else {
            return err("this watcher has no key to sign receipts with");
        };
        let Some(event) = self.log.event(pre, sn)? else {
            return err(format!(
                "the watcher holds no event of {pre} at sequence number {sn}"
            ));
        };
        let mut receipt = Message::new(
            event::receipt_as(pre, sn, event.said(), event.format())?,
            vec![],
        );
        receipt
            .receipts
            .push((key.pre.clone(), key.sign(&event.raw)?));
        self.log.receive(receipt.clone(), Source::Remote)?;
        Ok(receipt)
    }

    /// What the watcher holds of an identifier, as a key state notice stamped `dt`.
    pub fn state(&self, pre: &str, dt: &str) -> Result<Option<Notice>> {
        match self.log.read(pre)? {
            Some(kel) if kel.state().is_some() => Notice::of(&kel, dt).map(Some),
            _ => Ok(None),
        }
    }
}

/// How many watchers of `pool` have a receipt held for the event of `pre` at `sn`: the witness
/// agreement count, run among watchers. A validator sets the tally it asks of its own pool
/// ([`crate::witness::immune`]).
pub fn tally(log: &Log, pre: &str, sn: u128, pool: &[String]) -> Result<u64> {
    let Some(kel) = log.read(pre)? else {
        return Ok(0);
    };
    let Some(held) = kel.message_at(sn)? else {
        return Ok(0);
    };
    let given = |w: &&String| held.receipts.iter().any(|(key, _)| key == *w);
    Ok(pool.iter().filter(given).count() as u64)
}

/// What several watchers say of one identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Agreement {
    /// No watcher holds its log.
    Unknown,
    /// Every watcher that holds the log reports this event as its latest, and at least
    /// `quorum` do.
    Agreed { sn: u128, said: String },
    /// The watchers that hold the log agree, and they are fewer than the quorum asked for.
    Short { have: usize, need: usize },
    /// Watchers hold different events at one sequence number: the controller, or its
    /// witnesses, showed different logs to different observers.
    Conflict { sn: u128 },
    /// The watchers hold the one log to different lengths. None contradicts another.
    Lagging { least: u128, most: u128 },
}

/// Compares what a pool of watchers holds of one identifier. Each watcher's log is read, not
/// trusted: a difference at one sequence number is a conflict whoever is right.
pub fn poll(watchers: &[&Watcher], pre: &str, quorum: usize) -> Result<Agreement> {
    let mut kels = Vec::new();
    for watcher in watchers {
        kels.extend(watcher.log.read(pre)?);
    }
    let Some(first) = kels.first() else {
        return Ok(Agreement::Unknown);
    };
    let latest = |kel: &crate::kel::Kel| kel.state().map(|s| (s.sn, s.said.clone()));
    let mut least = u128::MAX;
    let mut most = 0;
    for kel in &kels {
        let Some((sn, _)) = latest(kel) else {
            continue;
        };
        least = least.min(sn);
        most = most.max(sn);
        for other in &kels {
            // Each event holds the digest of the one before it, so two logs with one event at
            // a place have the same events before it.
            let same = |at: u128| -> Result<bool> {
                Ok(match (kel.event_at(at)?, other.event_at(at)?) {
                    (Some(a), Some(b)) => a.said() == b.said(),
                    _ => true,
                })
            };
            let last = latest(other).map_or(0, |(other, _)| sn.min(other));
            if same(last)? {
                continue;
            }
            for at in 0..=last {
                if !same(at)? {
                    return Ok(Agreement::Conflict { sn: at });
                }
            }
        }
    }
    if least != most {
        return Ok(Agreement::Lagging { least, most });
    }
    if kels.len() < quorum {
        return Ok(Agreement::Short {
            have: kels.len(),
            need: quorum,
        });
    }
    Ok(match latest(first) {
        Some((sn, said)) => Agreement::Agreed { sn, said },
        None => Agreement::Unknown,
    })
}

/// Evidence of duplicity at one place in one log: the version first seen and another, both with
/// their signatures and receipts.
#[derive(Debug, Clone, PartialEq)]
pub struct Evidence {
    pub pre: String,
    pub sn: u128,
    pub held: Message,
    pub other: Message,
}

/// A juror: its log of duplicitous events. Where it is read through a store
/// ([`Juror::open_through`]), a piece of evidence is read when it is asked for, and held to a
/// digest of what was kept.
#[derive(Debug, Clone, Default)]
pub struct Juror {
    found: BTreeMap<(String, u128, String), Evidence>,
    /// The evidence, where the juror reads through its store.
    book: Own,
}

fn evidence_key(pre: &str, sn: u128, said: &str) -> Vec<u8> {
    store::key(&[pre, &store::number(sn), said])
}

impl Juror {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records every fork a log holds. Gives how many were new. A juror beside a witness or a
    /// watcher runs this on that party's log.
    pub fn examine(&mut self, log: &Log) -> Result<usize> {
        let mut added = 0;
        for pre in log.identifiers() {
            added += self.examine_one(log, pre)?;
        }
        Ok(added)
    }

    /// Records every fork a log holds of one identifier. Gives how many were new.
    pub fn examine_one(&mut self, log: &Log, pre: &str) -> Result<usize> {
        match log.read(pre)? {
            Some(kel) if kel.is_duplicitous() => self.keep(&kel, pre, &kel.forks()?),
            _ => Ok(0),
        }
    }

    /// Records these forks of a log as evidence, less those it has.
    fn keep(&mut self, kel: &Kel, pre: &str, forks: &[Message]) -> Result<usize> {
        let mut added = 0;
        for other in forks {
            let sn = other.event.sn()?;
            if self.holds(pre, sn, other.event.said())? {
                continue;
            }
            if let Some(held) = kel.message_at(sn)? {
                self.put(Evidence {
                    pre: pre.to_string(),
                    sn,
                    held: held.into_owned(),
                    other: other.clone(),
                })?;
                added += 1;
            }
        }
        Ok(added)
    }

    fn holds(&self, pre: &str, sn: u128, said: &str) -> Result<bool> {
        match &self.book.0 {
            Some(book) => book.has(EVIDENCE, &evidence_key(pre, sn, said)),
            None => Ok(self
                .found
                .contains_key(&(pre.to_string(), sn, said.to_string()))),
        }
    }

    fn put(&mut self, evidence: Evidence) -> Result<()> {
        let said = evidence.other.event.said().to_string();
        match &self.book.0 {
            Some(book) => {
                let key = evidence_key(&evidence.pre, evidence.sn, &said);
                book.put(EVIDENCE, &key, evidence_bytes(&evidence)?);
            }
            None => {
                let key = (evidence.pre.clone(), evidence.sn, said);
                self.found.insert(key, evidence);
            }
        }
        Ok(())
    }

    fn piece(&self, pre: &str, sn: u128, said: &str) -> Result<Option<Evidence>> {
        match &self.book.0 {
            Some(book) => {
                let key = evidence_key(pre, sn, said);
                let found = book.get(EVIDENCE, &key)?;
                found.map(|value| evidence_of(&key, &value)).transpose()
            }
            None => {
                let key = (pre.to_string(), sn, said.to_string());
                Ok(self.found.get(&key).cloned())
            }
        }
    }

    /// Records a receipt of a version other than the one first seen. The receipt is kept only
    /// where the juror holds that version as evidence and each of its signatures verifies: an
    /// unverified receipt proves nothing. A signature indexed to a witness verifies against the
    /// witness at that place in the list that version names (a rotation may name other
    /// witnesses than the version first seen). A couple verifies against the key it names,
    /// whether or not that key is a witness's: a watcher's receipt is kept too, and [`judge`]
    /// counts only the witnesses' receipts toward the threshold. Gives how many signatures were
    /// new.
    pub fn receipt(&mut self, receipt: &Message, log: &Log) -> Result<usize> {
        let event = &receipt.event;
        if event.ilk() != "rct" {
            return err("a receipt is a 'rct' message");
        }
        let (pre, sn) = (event.pre().to_string(), event.sn()?);
        let Some(mut evidence) = self.piece(&pre, sn, event.said())? else {
            return err("the juror holds no duplicitous event that this receipt names");
        };
        // The witnesses the other version names, from the state before it: for a rotation, its
        // own cuts and additions, not those of the version the log holds.
        let witnesses = log
            .state_after(&evidence.other)
            .map(|s| s.witnesses)
            .unwrap_or_default();
        let raw = evidence.other.event.raw.clone();
        let mut added = 0;
        for signature in &receipt.witness_signatures {
            let Some(witness) = witnesses.get(signature.index as usize) else {
                return err(format!(
                    "a receipt names witness {} and the event has {} witnesses",
                    signature.index,
                    witnesses.len()
                ));
            };
            if !keys::verify(witness, &raw, &signature.raw)? {
                return err(format!(
                    "the receipt of witness {} does not verify",
                    signature.index
                ));
            }
            let held = &mut evidence.other.witness_signatures;
            if !held.iter().any(|s| s.index == signature.index) {
                held.push(signature.clone());
                added += 1;
            }
        }
        for (witness, signature) in &receipt.receipts {
            if !keys::verify(witness, &raw, signature)? {
                return err(format!("the receipt by {witness} does not verify"));
            }
            let held = &mut evidence.other.receipts;
            if !held.iter().any(|(k, _)| k == witness) {
                held.push((witness.clone(), signature.clone()));
                added += 1;
            }
        }
        if added > 0 {
            self.put(evidence)?;
        }
        Ok(added)
    }

    /// The evidence held about one identifier, to give to others.
    pub fn evidence(&self, pre: &str) -> Result<Vec<Evidence>> {
        match &self.book.0 {
            Some(book) => book
                .scan(EVIDENCE, store::key(&[pre, ""]), Vec::new())
                .map(|found| {
                    let (key, value) = found?;
                    evidence_of(&key, &value)
                })
                .collect(),
            None => Ok(self
                .found
                .range((pre.to_string(), 0, String::new())..)
                .take_while(|((held, ..), _)| held == pre)
                .map(|(_, evidence)| evidence.clone())
                .collect()),
        }
    }

    /// Takes evidence another juror gives. It is kept as given; a judge checks it.
    pub fn take(&mut self, evidence: Evidence) -> Result<()> {
        if evidence.pre.contains('\0') || evidence.other.event.said().contains('\0') {
            return err("evidence names an identifier and an event, and neither holds a zero byte");
        }
        match self.holds(&evidence.pre, evidence.sn, evidence.other.event.said())? {
            true => Ok(()),
            false => self.put(evidence),
        }
    }
}

/// What a judge finds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The evidence holds: two valid versions of the event at this sequence number.
    Duplicitous { sn: u128 },
    /// The evidence does not hold against the logs the judge has.
    Unproven(String),
}

/// A judge weighs one piece of evidence against logs of its own. The two events are processed
/// in a copy of the judge's logs, as from any remote source; the evidence holds where the copy
/// then shows a fork. The judge's logs are not changed, and nothing the juror says is taken on
/// trust. A superseding rotation is recovery, not duplicity, and proves nothing.
pub fn judge(log: &Log, evidence: &Evidence) -> Verdict {
    if evidence.held.event.pre() != evidence.pre
        || evidence.other.event.pre() != evidence.pre
        || evidence.held.event.sn().ok() != Some(evidence.sn)
        || evidence.other.event.sn().ok() != Some(evidence.sn)
    {
        return Verdict::Unproven("the two events are not at the place the evidence names".into());
    }
    if evidence.held.event.said() == evidence.other.event.said() {
        return Verdict::Unproven("the two events are one event".into());
    }
    let mut copy = log.clone();
    for message in [&evidence.held, &evidence.other] {
        match copy.receive(message.clone(), Source::Remote) {
            Ok(Outcome::Escrowed(reason)) => {
                return Verdict::Unproven(format!(
                    "an event of the evidence cannot be checked against the logs held: it waits ({reason:?})"
                ))
            }
            Ok(_) => {}
            Err(error) => return Verdict::Unproven(error.0),
        }
    }
    let forked = || -> Result<bool> {
        let Some(kel) = copy.read(&evidence.pre)? else {
            return Ok(false);
        };
        let versions = [evidence.held.event.said(), evidence.other.event.said()];
        let in_log = kel.event_at(evidence.sn)?;
        let mut in_forks = false;
        for said in versions {
            in_forks |= kel.fork(said)?.is_some();
        }
        Ok(in_forks && in_log.is_some_and(|e| versions.contains(&e.said())))
    };
    let forked = match forked() {
        Ok(forked) => forked,
        Err(error) => return Verdict::Unproven(error.0),
    };
    match forked {
        true => Verdict::Duplicitous { sn: evidence.sn },
        false => Verdict::Unproven(
            "the logs held take one of the two events and not the other as valid".into(),
        ),
    }
}

// ---- the store ----

const EVIDENCE: &str = "juror.evidence";
/// The nodes of the book of evidence that is read through its store.
const NODES: &str = "juror.tree";

/// The stored form of a piece of evidence: the two versions, one after the other.
fn evidence_bytes(evidence: &Evidence) -> Result<Vec<u8>> {
    let mut both = evidence.held.encode_bytes()?;
    both.extend(evidence.other.encode_bytes()?);
    Ok(both)
}

fn evidence_of(key: &[u8], value: &[u8]) -> Result<Evidence> {
    let parts = store::parts(key)?;
    let mut messages = Message::parse_bytes(value)?;
    let (Some(other), Some(held), [pre, sn, _]) =
        (messages.pop(), messages.pop(), parts.as_slice())
    else {
        return err("a piece of stored evidence is two versions of one event");
    };
    Ok(Evidence {
        pre: pre.clone(),
        sn: store::number_of(sn)?,
        held,
        other,
    })
}

impl Persist for Watcher {
    /// A watcher's records are its log's and its juror's.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let mut changes = self.log.changes(saved)?;
        changes.extend(self.juror.changes(saved)?);
        Ok(changes)
    }
}

impl Persist for Juror {
    /// Each piece of evidence is one record under its identifier, sequence number and the
    /// digest of the other version: the two versions, one after the other.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        if let Some(book) = &self.book.0 {
            return book.flush();
        }
        let mut records = Vec::new();
        for ((pre, sn, said), evidence) in &self.found {
            records.push((evidence_key(pre, *sn, said), evidence_bytes(evidence)?));
        }
        Ok(saved.diff(EVIDENCE, records))
    }
}

impl Juror {
    /// The evidence a store holds, kept as stored: a judge checks evidence against logs of its
    /// own, whoever gives it.
    pub fn open(store: &dyn Store) -> Result<Self> {
        let mut juror = Self::new();
        for found in paged(store, EVIDENCE) {
            let (key, value) = found?;
            juror.take(evidence_of(&key, &value)?)?;
        }
        Ok(juror)
    }

    /// The same, read through the store: no evidence stays in memory, and each piece is read
    /// from the store when it is asked for.
    pub fn open_through<S>(store: &S) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        // What the state writes as it opens is what it reads: one handle, for both.
        let store = &Shared::new(store.clone());
        let mut writer = store.clone();
        let book = Book::new(Reader::of(store), NODES);
        for found in paged(store, EVIDENCE) {
            let (key, value) = found?;
            evidence_of(&key, &value)?;
            book.put(EVIDENCE, &key, value);
            if book.owed() >= BATCH {
                book.settle(&mut writer)?;
            }
        }
        book.settle(&mut writer)?;
        Ok(Self {
            book: Own(Some(book)),
            ..Self::new()
        })
    }
}
