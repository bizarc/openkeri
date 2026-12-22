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
use crate::kel::{Log, Outcome, Source};
use crate::keys::{self, Signer};
use crate::notice::Notice;
use crate::store::{self, Change, Persist, Saved, Store};

/// A watcher: the logs it has seen, first seen, and a key where it signs receipts.
#[derive(Default)]
pub struct Watcher {
    pub log: Log,
    /// The watcher's juror: the forks its log has shown, kept as evidence to give to others.
    pub juror: Juror,
    signer: Option<Signer>,
}

impl Watcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// A watcher that signs receipts of what it holds, with a key that cannot rotate.
    pub fn with_key(signer: Signer) -> Result<Self> {
        if keys::is_transferable(&signer.public_key())? {
            return err("a watcher signs receipts with a key that cannot rotate");
        }
        Ok(Self {
            log: Log::new(),
            juror: Juror::new(),
            signer: Some(signer),
        })
    }

    /// The watcher a store holds: its logs and its juror's evidence as stored, and its key,
    /// which a store does not hold.
    pub fn open(signer: Option<Signer>, store: &dyn Store) -> Result<Self> {
        Self::opened(signer, store, Log::open(store)?)
    }

    /// The same, with its logs read through the store: at most `limit` of them in memory, and
    /// each of the rest read back and verified again when it is asked for
    /// ([`Log::open_through`]).
    pub fn open_through<S>(signer: Option<Signer>, store: &S, limit: usize) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        Self::opened(signer, store, Log::open_through(store, limit)?)
    }

    fn opened(signer: Option<Signer>, store: &dyn Store, log: Log) -> Result<Self> {
        let mut watcher = match signer {
            Some(signer) => Self::with_key(signer)?,
            None => Self::new(),
        };
        watcher.log = log;
        watcher.juror = Juror::open(store)?;
        Ok(watcher)
    }

    /// The watcher's identifier: its public key, where it has one.
    pub fn pre(&self) -> Option<String> {
        self.signer.as_ref().map(Signer::public_key)
    }

    /// The watcher's signature over these bytes, as it signs its own replies, where it has a key.
    pub fn sign(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        self.signer.as_ref().map(|signer| signer.sign(bytes))
    }

    /// Takes a message as any validator does. The first valid version of an event is the one
    /// held; a later one is a fork, kept as evidence. Receipts by other watchers of the version
    /// held are kept with it.
    pub fn see(&mut self, message: Message) -> Result<Outcome> {
        let pre = message.event.pre().to_string();
        let outcome = self.log.receive(message, Source::Remote)?;
        self.juror.examine_one(&self.log, &pre);
        Ok(outcome)
    }

    /// The watcher's own receipt of the event it holds at a place: the version it saw first.
    /// It keeps the receipt and gives it, to exchange with the other watchers of a pool.
    pub fn receipt(&mut self, pre: &str, sn: u128) -> Result<Message> {
        let Some(signer) = &self.signer else {
            return err("this watcher has no key to sign receipts with");
        };
        let Some(event) = self.log.kel(pre).and_then(|kel| kel.event_at(sn).cloned()) else {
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
            .push((signer.public_key(), signer.sign(&event.raw)));
        self.log.receive(receipt.clone(), Source::Remote)?;
        Ok(receipt)
    }

    /// What the watcher holds of an identifier, as a key state notice stamped `dt`.
    pub fn state(&self, pre: &str, dt: &str) -> Option<Notice> {
        Notice::of(&*self.log.kel(pre)?, dt).ok()
    }
}

/// How many watchers of `pool` have a receipt held for the event of `pre` at `sn`: the witness
/// agreement count, run among watchers. A validator sets the tally it asks of its own pool
/// ([`crate::witness::immune`]).
pub fn tally(log: &Log, pre: &str, sn: u128, pool: &[String]) -> u64 {
    log.kel(pre)
        .and_then(|kel| kel.message_at(sn).cloned())
        .map_or(0, |held| {
            pool.iter()
                .filter(|w| held.receipts.iter().any(|(key, _)| key == *w))
                .count() as u64
        })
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
pub fn poll(watchers: &[&Watcher], pre: &str, quorum: usize) -> Agreement {
    let kels: Vec<_> = watchers.iter().filter_map(|w| w.log.kel(pre)).collect();
    let Some(first) = kels.first() else {
        return Agreement::Unknown;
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
            for at in 0..=sn {
                if let (Some(a), Some(b)) = (kel.event_at(at), other.event_at(at)) {
                    if a.said() != b.said() {
                        return Agreement::Conflict { sn: at };
                    }
                }
            }
        }
    }
    if least != most {
        return Agreement::Lagging { least, most };
    }
    if kels.len() < quorum {
        return Agreement::Short {
            have: kels.len(),
            need: quorum,
        };
    }
    match latest(first) {
        Some((sn, said)) => Agreement::Agreed { sn, said },
        None => Agreement::Unknown,
    }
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

/// A juror: its log of duplicitous events.
#[derive(Debug, Clone, Default)]
pub struct Juror {
    found: BTreeMap<(String, u128, String), Evidence>,
}

impl Juror {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records every fork a log holds. Gives how many were new. A juror beside a witness or a
    /// watcher runs this on that party's log.
    pub fn examine(&mut self, log: &Log) -> usize {
        let identifiers: Vec<String> = log.identifiers().cloned().collect();
        identifiers
            .iter()
            .map(|pre| self.examine_one(log, pre))
            .sum()
    }

    /// Records every fork a log holds of one identifier. Gives how many were new.
    pub fn examine_one(&mut self, log: &Log, pre: &str) -> usize {
        let Some(kel) = log.kel(pre) else { return 0 };
        let mut added = 0;
        for other in kel.forks() {
            let Ok(sn) = other.event.sn() else { continue };
            let Some(held) = kel.message_at(sn) else {
                continue;
            };
            let key = (pre.to_string(), sn, other.event.said().to_string());
            if let std::collections::btree_map::Entry::Vacant(slot) = self.found.entry(key) {
                slot.insert(Evidence {
                    pre: pre.to_string(),
                    sn,
                    held: held.clone(),
                    other: other.clone(),
                });
                added += 1;
            }
        }
        added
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
        let key = (pre.clone(), sn, event.said().to_string());
        let Some(evidence) = self.found.get_mut(&key) else {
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
        Ok(added)
    }

    /// The evidence held about one identifier, to give to others.
    pub fn evidence(&self, pre: &str) -> Vec<&Evidence> {
        self.found.values().filter(|e| e.pre == pre).collect()
    }

    /// Takes evidence another juror gives. It is kept as given; a judge checks it.
    pub fn take(&mut self, evidence: Evidence) {
        let key = (
            evidence.pre.clone(),
            evidence.sn,
            evidence.other.event.said().to_string(),
        );
        self.found.entry(key).or_insert(evidence);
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
    let forked = copy.kel(&evidence.pre).is_some_and(|kel| {
        let said = |m: &Message| m.event.said().to_string();
        let versions = [said(&evidence.held), said(&evidence.other)];
        let in_log = kel
            .event_at(evidence.sn)
            .is_some_and(|e| versions.contains(&e.said().to_string()));
        let in_forks = kel
            .forks()
            .iter()
            .any(|f| versions.contains(&f.event.said().to_string()));
        in_log && in_forks
    });
    match forked {
        true => Verdict::Duplicitous { sn: evidence.sn },
        false => Verdict::Unproven(
            "the logs held take one of the two events and not the other as valid".into(),
        ),
    }
}

// ---- the store ----

const EVIDENCE: &str = "juror.evidence";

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
        let mut records = Vec::new();
        for ((pre, sn, said), evidence) in &self.found {
            let mut both = evidence.held.encode_bytes()?;
            both.extend(evidence.other.encode_bytes()?);
            records.push((store::key(&[pre, &store::number(*sn), said]), both));
        }
        Ok(saved.diff(EVIDENCE, records))
    }
}

impl Juror {
    /// The evidence a store holds, kept as stored: a judge checks evidence against logs of its
    /// own, whoever gives it.
    pub fn open(store: &dyn Store) -> Result<Self> {
        let mut juror = Self::new();
        for (key, value) in store.range(EVIDENCE, &[])? {
            let parts = store::parts(&key)?;
            let mut messages = Message::parse_bytes(&value)?;
            let (Some(other), Some(held), [pre, sn, _]) =
                (messages.pop(), messages.pop(), parts.as_slice())
            else {
                return err("a piece of stored evidence is two versions of one event");
            };
            juror.take(Evidence {
                pre: pre.clone(),
                sn: store::number_of(sn)?,
                held,
                other,
            });
        }
        Ok(juror)
    }
}
