//! The issuance and revocation log of credentials of keripy's version 1 (a
//! registry, or TEL), with the events of the PTEL draft. A registry belongs
//! to one issuer, and each of its events counts only when the issuer's key
//! event log anchors it in a seal.
//!
//! A registry has two kinds of log. The management log holds the registry's
//! inception and its rotations, which keep the list of the registry's
//! backers and their threshold. Each credential has a log of its own: its
//! issuance, then its revocation.
//!
//! | `t` | event |
//! |---|---|
//! | `vcp` | the registry's inception: its issuer, a nonce, its backers |
//! | `vrt` | a rotation of the backers: some cut, some added |
//! | `iss`, `rev` | a credential is issued, revoked, in a registry with no backers |
//! | `bis`, `brv` | the same in a registry with backers; `ra` names the management event in force |
//! | `iis`, `irv`, `ibs`, `ibr` | the same four for a credential whose identifier is not its digest; `vi` holds the digest |
//!
//! A registry whose inception states the trait `NB` never has backers: it is
//! exactly as trustworthy as the issuer's key event log and its witnesses.
//! Otherwise the backers sign each event of the registry and of its
//! credentials. A signature carries the backer's place in the list in force:
//! for a management event the list that event makes, and for a credential
//! event the list of the management event its `ra` names. An event holds
//! when the signatures reach the threshold of that list.
//!
//! The ACDC specification has none of the events with backers. Their fields
//! and rules are keripy's, and where keripy has none (the four events with
//! `vi`) the fields are the PTEL draft's, with `vi` placed after `i`.
//!
//! [`Registries::process`] is strict: an event that cannot hold now is
//! refused. [`Registries::receive`] holds an event that lacks its anchor,
//! its backers' signatures, its registry or the event before it, and tries
//! it again when something else is accepted.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::Arc;

use serde_json::{json, Value};

use crate::cesr::IndexedSignature;
use crate::digest;
use crate::error::Error;
use crate::error::{err, Result};
use crate::event::{Event, Message};
use crate::kel::Log;
use crate::keys;
use crate::said::{self, Sad};
use crate::seal::Seal;
use crate::store::{self, paged, Cache, Persist, Reader, Saved, Shared, Store, BATCH};
use crate::tree::Book;

fn finish(fields: Vec<(&str, Value)>, labels: &[&str]) -> Result<Event> {
    let sad: Sad = fields
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    Event::from_sad(said::saidify(&sad, labels)?)
}

fn text(s: &str) -> Value {
    Value::String(s.to_string())
}

/// The inception of a registry with no backers. The nonce (an `A...` or `0A...` primitive) makes the registry's identifier unique to it.
pub fn registry_incept(issuer: &str, nonce: &str) -> Result<Event> {
    finish(
        vec![
            ("v", text(&said::version_string("KERI", 0))),
            ("t", text("vcp")),
            ("d", text("")),
            ("i", text("")),
            ("ii", text(issuer)),
            ("s", text("0")),
            ("c", Value::Array(vec![text("NB")])),
            ("bt", text("0")),
            ("b", Value::Array(vec![])),
            ("n", text(nonce)),
        ],
        &["d", "i"],
    )
}

/// The issuance of the credential with this digest in a registry.
pub fn issue(credential: &str, registry: &str, dt: &str) -> Result<Event> {
    finish(
        vec![
            ("v", text(&said::version_string("KERI", 0))),
            ("t", text("iss")),
            ("d", text("")),
            ("i", text(credential)),
            ("s", text("0")),
            ("ri", text(registry)),
            ("dt", text(dt)),
        ],
        &["d"],
    )
}

/// The revocation of a credential; `prior` is the digest of its issuance event.
pub fn revoke(credential: &str, registry: &str, prior: &str, dt: &str) -> Result<Event> {
    finish(
        vec![
            ("v", text(&said::version_string("KERI", 0))),
            ("t", text("rev")),
            ("d", text("")),
            ("i", text(credential)),
            ("s", text("1")),
            ("ri", text(registry)),
            ("p", text(prior)),
            ("dt", text(dt)),
        ],
        &["d"],
    )
}

/// The terms a list of backers must meet, and its threshold: the one given, or keripy's default
/// for the size of the list.
fn backer_terms(backers: &[String], threshold: Option<u64>) -> Result<u64> {
    let distinct: BTreeSet<&String> = backers.iter().collect();
    if distinct.len() != backers.len() {
        return err("a backer is listed twice");
    }
    let n = backers.len() as u64;
    let threshold = threshold.unwrap_or_else(|| crate::witness::ample(n));
    let fits = if n == 0 {
        threshold == 0
    } else {
        (1..=n).contains(&threshold)
    };
    if !fits {
        return err(format!(
            "a threshold of {threshold} does not fit {n} backers"
        ));
    }
    Ok(threshold)
}

fn list(items: &[String]) -> Value {
    Value::Array(items.iter().map(|b| text(b)).collect())
}

/// The inception of a registry that may have backers. With no threshold given it is keripy's
/// default for the number of backers. A registry made with an empty list can be given backers
/// by a rotation; one made by [`registry_incept`] cannot.
pub fn registry_incept_backed(
    issuer: &str,
    nonce: &str,
    backers: &[String],
    threshold: Option<u64>,
) -> Result<Event> {
    let threshold = backer_terms(backers, threshold)?;
    finish(
        vec![
            ("v", text(&said::version_string("KERI", 0))),
            ("t", text("vcp")),
            ("d", text("")),
            ("i", text("")),
            ("ii", text(issuer)),
            ("s", text("0")),
            ("c", Value::Array(vec![])),
            ("bt", text(&format!("{threshold:x}"))),
            ("b", list(backers)),
            ("n", text(nonce)),
        ],
        &["d", "i"],
    )
}

/// The backers after a rotation that cuts and adds these: a cut is in the list, an add is not,
/// and nothing is named twice. Those kept stay in order and those added follow.
fn rotated(backers: &[String], cuts: &[String], adds: &[String]) -> Result<Vec<String>> {
    let distinct = |items: &[String]| items.iter().collect::<BTreeSet<_>>().len() == items.len();
    if !distinct(cuts) || !distinct(adds) {
        return err("a backer is cut or added twice");
    }
    if let Some(cut) = cuts.iter().find(|c| !backers.contains(c)) {
        return err(format!("{cut} is cut and is not a backer"));
    }
    if let Some(add) = adds
        .iter()
        .find(|a| cuts.contains(a) || backers.contains(a))
    {
        return err(format!("{add} is added and is a backer already, or is cut"));
    }
    Ok(backers
        .iter()
        .filter(|b| !cuts.contains(b))
        .chain(adds)
        .cloned()
        .collect())
}

/// A rotation of a registry's backers: the event at `sn`, after the management event with the
/// digest `prior`. `backers` is the list in force before it.
pub fn registry_rotate(
    registry: &str,
    prior: &str,
    sn: u128,
    backers: &[String],
    cuts: &[String],
    adds: &[String],
    threshold: Option<u64>,
) -> Result<Event> {
    if sn < 1 {
        return err("a registry rotation follows the inception");
    }
    let threshold = backer_terms(&rotated(backers, cuts, adds)?, threshold)?;
    finish(
        vec![
            ("v", text(&said::version_string("KERI", 0))),
            ("t", text("vrt")),
            ("d", text("")),
            ("i", text(registry)),
            ("p", text(prior)),
            ("s", text(&format!("{sn:x}"))),
            ("bt", text(&format!("{threshold:x}"))),
            ("br", list(cuts)),
            ("ba", list(adds)),
        ],
        &["d"],
    )
}

/// The place of a management event, as `ra` holds it. keripy writes the number as a number.
fn registry_anchor(registry: &str, sn: u128, said: &str) -> Value {
    let mut ra = Sad::new();
    ra.insert("i".into(), text(registry));
    ra.insert("s".into(), Value::from(sn as u64));
    ra.insert("d".into(), text(said));
    Value::Object(ra)
}

/// The issuance of a credential in a registry with backers. `sn` and `said` name the
/// management event in force: its backers are the ones that sign this event.
pub fn backed_issue(
    credential: &str,
    registry: &str,
    sn: u128,
    said: &str,
    dt: &str,
) -> Result<Event> {
    finish(
        vec![
            ("v", text(&said::version_string("KERI", 0))),
            ("t", text("bis")),
            ("d", text("")),
            ("i", text(credential)),
            ("ii", text(registry)),
            ("s", text("0")),
            ("ra", registry_anchor(registry, sn, said)),
            ("dt", text(dt)),
        ],
        &["d"],
    )
}

/// The revocation of a credential in a registry with backers; `prior` is the digest of its
/// issuance event.
pub fn backed_revoke(
    credential: &str,
    registry: &str,
    sn: u128,
    said: &str,
    prior: &str,
    dt: &str,
) -> Result<Event> {
    finish(
        vec![
            ("v", text(&said::version_string("KERI", 0))),
            ("t", text("brv")),
            ("d", text("")),
            ("i", text(credential)),
            ("s", text("1")),
            ("p", text(prior)),
            ("ra", registry_anchor(registry, sn, said)),
            ("dt", text(dt)),
        ],
        &["d"],
    )
}

/// The same event for a credential whose identifier is not its digest: `iss`, `rev`, `bis` or
/// `brv` becomes `iis`, `irv`, `ibs` or `ibr`, with the digest of the credential in `vi`.
pub fn with_digest(event: &Event, vi: &str) -> Result<Event> {
    let ilk = match event.ilk() {
        "iss" => "iis",
        "rev" => "irv",
        "bis" => "ibs",
        "brv" => "ibr",
        other => {
            return err(format!(
                "a '{other}' event has no form that carries a digest"
            ))
        }
    };
    if digest::code_of(vi).is_none() {
        return err(format!("{vi} is not a digest"));
    }
    let mut fields = Vec::new();
    for (label, value) in &event.ked {
        let value = match label.as_str() {
            "v" => text(&said::version_string("KERI", 0)),
            "t" => text(ilk),
            "d" => text(""),
            _ => value.clone(),
        };
        fields.push((label.as_str(), value));
        if label == "i" {
            fields.push(("vi", text(vi)));
        }
    }
    finish(fields, &["d"])
}

/// Where a credential stands in its registry. Each number is the sequence number, in the issuer's key event log, of the event that anchors the change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    NotIssued,
    Issued { anchored_at: u128 },
    Revoked { issued_at: u128, revoked_at: u128 },
}

/// One event of a registry's management log, with what it made.
#[derive(Debug, Clone, PartialEq)]
pub struct Managed {
    pub event: Event,
    /// The sequence number of the issuer's key event that anchors it.
    pub anchored_at: u128,
    /// The backers in force from this event on, and their threshold.
    pub backers: Vec<String>,
    pub threshold: u64,
    /// The backers' signatures held for the event, each with its backer's place in the list.
    pub signatures: Vec<IndexedSignature>,
}

/// One credential event, as held.
#[derive(Debug, Clone, PartialEq)]
struct Change {
    event: Event,
    anchored_at: u128,
    signatures: Vec<IndexedSignature>,
}

/// One registry. Read through a store ([`Registries::open_through`]), it holds its inception and
/// its latest management event in memory, and reads the rest from the store, held to a digest
/// of what was verified and written; each reader here is an error where the store no longer
/// holds that.
#[derive(Debug, Clone)]
pub struct Registry {
    pub issuer: String,
    pub inception: Event,
    no_backers: bool,
    /// The management events in order: all of them, or the latest where `past` holds the rest.
    management: Vec<Managed>,
    /// How many management events there are.
    managed: u128,
    /// Per credential: its issuance, then its revocation. Empty where `past` holds them.
    credentials: BTreeMap<String, Vec<Change>>,
    past: Option<Past>,
}

impl Registry {
    /// Whether the registry states `NB`: it has no backers and never will.
    pub fn no_backers(&self) -> bool {
        self.no_backers
    }

    /// The management log: the inception, then each rotation.
    pub fn management(&self) -> Result<Cow<'_, [Managed]>> {
        match &self.past {
            Some(past) => (0..self.managed)
                .map(|sn| past.managed(sn))
                .collect::<Result<Vec<_>>>()
                .map(Cow::Owned),
            None => Ok(Cow::Borrowed(&self.management)),
        }
    }

    /// The management event at a sequence number.
    fn managed_at(&self, sn: u128) -> Result<Option<Cow<'_, Managed>>> {
        if sn >= self.managed {
            return Ok(None);
        }
        match &self.past {
            Some(_) if sn + 1 == self.managed => Ok(Some(Cow::Borrowed(self.latest()))),
            Some(past) => past.managed(sn).map(|m| Some(Cow::Owned(m))),
            None => Ok(self.management.get(sn as usize).map(Cow::Borrowed)),
        }
    }

    /// The backers in force now.
    pub fn backers(&self) -> &[String] {
        &self.latest().backers
    }

    /// The threshold in force now.
    pub fn threshold(&self) -> u64 {
        self.latest().threshold
    }

    fn latest(&self) -> &Managed {
        self.management
            .last()
            .expect("a registry has its inception")
    }

    /// The events of a credential: its issuance, then its revocation.
    fn changes(&self, credential: &str) -> Result<Cow<'_, [Change]>> {
        match &self.past {
            Some(past) => past.changes(credential).map(Cow::Owned),
            None => Ok(Cow::Borrowed(
                self.credentials.get(credential).map_or(&[], Vec::as_slice),
            )),
        }
    }

    /// The identifier of each credential the registry holds an event of, in order, from the
    /// first after `after` where one is given. The first that does not read back from the store
    /// is given as an error, and ends them.
    fn credentials<'a>(
        &'a self,
        after: Option<&'a str>,
    ) -> impl Iterator<Item = Result<String>> + 'a {
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        let held = self.credentials.range::<str, _>((from, Bound::Unbounded));
        let stored = self.past.iter().flat_map(move |p| p.credentials(after));
        held.map(|(id, _)| Ok(id.clone())).chain(stored)
    }

    /// A credential's events as held, its issuance and then its revocation, each with the
    /// sequence number of the issuer's key event that anchors it. Empty where it is not issued.
    pub fn history(&self, credential: &str) -> Result<Vec<(Event, u128)>> {
        Ok(self
            .changes(credential)?
            .iter()
            .map(|c| (c.event.clone(), c.anchored_at))
            .collect())
    }

    /// The backers' signatures held for a credential's issuance and, where it is revoked, its
    /// revocation.
    pub fn signatures(&self, credential: &str) -> Result<Vec<Vec<IndexedSignature>>> {
        Ok(self
            .changes(credential)?
            .iter()
            .map(|c| c.signatures.clone())
            .collect())
    }
}

impl Registry {
    /// The events of the credentials named as messages to send, after the management events
    /// where `management` is set, each with the place of its anchor in the issuer's log.
    fn replayed(
        &self,
        management: bool,
        credentials: impl Iterator<Item = Result<String>>,
        log: &Log,
    ) -> Result<Vec<Message>> {
        let kel = log.read(&self.issuer)?;
        let message =
            |event: &Event, at: u128, signatures: &[IndexedSignature]| -> Result<Message> {
                let mut message = Message::new(event.clone(), vec![]);
                let anchor = match &kel {
                    Some(kel) => kel.event_at(at)?,
                    None => None,
                };
                message.seal_source = anchor.map(|anchor| (at, anchor.said().to_string()));
                message.witness_signatures = signatures.to_vec();
                Ok(message)
            };
        let mut out = Vec::new();
        if management {
            for m in self.management()?.iter() {
                out.push(message(&m.event, m.anchored_at, &m.signatures)?);
            }
        }
        for id in credentials {
            for c in self.changes(&id?)?.iter() {
                out.push(message(&c.event, c.anchored_at, &c.signatures)?);
            }
        }
        Ok(out)
    }
}

/// The events of one registry that are not in memory, as the [`Book`] of the registries holds
/// them: under each management event's number, and each credential event's credential and
/// number, the place its record has among all those accepted.
#[derive(Debug, Clone)]
struct Past {
    book: Book,
    id: String,
}

/// The parts of the index under a registry: its management events and those of credentials.
const MANAGED: &str = "m";
const CREDENTIAL: &str = "c";

impl Past {
    fn malformed(&self) -> Error {
        Error(format!(
            "the store holds the registry {} not in its form",
            self.id
        ))
    }

    fn key(&self, kind: &str, rest: &[&str]) -> Vec<u8> {
        store::key(&[&[self.id.as_str(), kind], rest].concat())
    }

    /// The registry `id` as the book holds it. Nothing where the book holds none.
    fn load(book: &Book, id: &str) -> Result<Option<Registry>> {
        let past = Self {
            book: book.clone(),
            id: id.to_string(),
        };
        let Some((key, _)) = book.last(INDEX, &past.key(MANAGED, &[""]), None)? else {
            return Ok(None);
        };
        let latest = match store::parts(&key)?.as_slice() {
            [_, _, sn] => store::number_of(sn)?,
            _ => return Err(past.malformed()),
        };
        let inception = past.managed(0)?.event;
        Ok(Some(Registry {
            issuer: said::text(&inception.ked, "ii")?.to_string(),
            no_backers: said::texts(&inception.ked, "c")?.iter().any(|c| c == "NB"),
            inception,
            management: vec![past.managed(latest)?],
            managed: latest + 1,
            credentials: BTreeMap::new(),
            past: Some(past),
        }))
    }

    /// The message a record of the index points to, and the record's fields.
    fn message(&self, key: &[u8]) -> Result<Option<(Message, Value)>> {
        let Some(value) = self.book.get(INDEX, key)? else {
            return Ok(None);
        };
        let fields: Value = serde_json::from_slice(&value).map_err(|_| self.malformed())?;
        let order = fields[0].as_u64().ok_or_else(|| self.malformed())?;
        let place = store::key(&[&self.id, &store::number(u128::from(order))]);
        match self.book.get(EVENTS, &place)? {
            Some(value) => Ok(Some((crate::kel::stored_message(&value)?, fields))),
            None => Err(self.malformed()),
        }
    }

    fn anchored_at(&self, fields: &Value) -> Result<u128> {
        let at = fields[1].as_str();
        at.and_then(|at| u128::from_str_radix(at, 16).ok())
            .ok_or_else(|| self.malformed())
    }

    fn managed(&self, sn: u128) -> Result<Managed> {
        let key = self.key(MANAGED, &[&store::number(sn)]);
        let Some((message, fields)) = self.message(&key)? else {
            return Err(self.malformed());
        };
        let backers = fields[2].as_array().ok_or_else(|| self.malformed())?;
        Ok(Managed {
            anchored_at: self.anchored_at(&fields)?,
            backers: backers
                .iter()
                .filter_map(|b| b.as_str().map(String::from))
                .collect(),
            threshold: fields[3].as_u64().ok_or_else(|| self.malformed())?,
            signatures: distinct(&message),
            event: message.event,
        })
    }

    fn changes(&self, credential: &str) -> Result<Vec<Change>> {
        let mut changes = Vec::new();
        for number in ["0", "1"] {
            let key = self.key(CREDENTIAL, &[credential, number]);
            let Some((message, fields)) = self.message(&key)? else {
                break;
            };
            changes.push(Change {
                anchored_at: self.anchored_at(&fields)?,
                signatures: distinct(&message),
                event: message.event,
            });
        }
        Ok(changes)
    }

    fn credentials(&self, after: Option<&str>) -> impl Iterator<Item = Result<String>> + '_ {
        let prefix = self.key(CREDENTIAL, &[""]);
        // The key right after that of the credential's second and last event.
        let from = after.map_or(Vec::new(), |id| {
            let mut key = self.key(CREDENTIAL, &[id, "1"]);
            key.push(0);
            key
        });
        self.book.scan(INDEX, prefix, from).filter_map(|found| {
            let parts = found.and_then(|(key, _)| store::parts(&key));
            match parts.as_deref() {
                // One of its two events stands for a credential.
                Ok([_, _, _, number]) if number != "0" => None,
                Ok([_, _, credential, _]) => Some(Ok(credential.clone())),
                Ok(_) => Some(Err(self.malformed())),
                Err(e) => Some(Err(e.clone())),
            }
        })
    }

    fn put_managed(&self, sn: u128, order: u64, managed: &Managed) {
        let fields = json!([
            order,
            format!("{:x}", managed.anchored_at),
            managed.backers,
            managed.threshold
        ]);
        let key = self.key(MANAGED, &[&store::number(sn)]);
        self.book.put(INDEX, &key, fields.to_string().into_bytes());
    }

    fn put_change(&self, credential: &str, number: usize, order: u64, anchored_at: u128) {
        let fields = json!([order, format!("{anchored_at:x}")]);
        let key = self.key(CREDENTIAL, &[credential, &number.to_string()]);
        self.book.put(INDEX, &key, fields.to_string().into_bytes());
    }
}

/// The backers' signatures of an accepted message, each verified when it was accepted: one for
/// each backer.
fn distinct(message: &Message) -> Vec<IndexedSignature> {
    let mut held: Vec<IndexedSignature> = Vec::new();
    for signature in &message.witness_signatures {
        if !held.iter().any(|s| s.index == signature.index) {
            held.push(signature.clone());
        }
    }
    held
}

/// What a registry event waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// The issuer's key event log does not yet anchor the event, or is not held that far.
    Anchor,
    /// The backers' signatures do not yet reach the threshold.
    Backers,
    /// The registry, or the management event `ra` names, is not yet held.
    Registry,
    /// The event before this one is not yet held.
    Prior,
}

/// What the registries did with an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    Waits(Wait),
}

/// Why a registry event was not taken in. The specification's registry ([`crate::registry`])
/// uses it too.
pub(crate) struct Fail {
    /// What the event waits for, where it may still be taken in later.
    pub(crate) wait: Option<Wait>,
    /// A store did not give what it holds. That says nothing of the event.
    pub(crate) unread: bool,
    pub(crate) error: Error,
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

pub(crate) fn unread(error: Error) -> Fail {
    Fail {
        unread: true,
        ..Fail::from(error)
    }
}

pub(crate) type Taken<T> = std::result::Result<T, Fail>;

pub(crate) fn wait<T>(reason: Wait, what: impl Into<String>) -> Taken<T> {
    Err(Fail {
        wait: Some(reason),
        ..Fail::from(Error(what.into()))
    })
}

/// The registries a verifier holds, by identifier.
#[derive(Debug, Clone)]
pub struct Registries {
    registries: Cache<Registry>,
    escrows: Vec<(Wait, Message)>,
    /// The most events held waiting. One past it is refused.
    pub escrow_limit: usize,
    /// Whether the event being taken in changed what is held.
    grew: bool,
    /// The place the next accepted event gets among all those accepted.
    order: u64,
    /// The events accepted since the store was last told, each with its place and its
    /// registry.
    fresh: Vec<(u64, String, Message)>,
    /// Registries a recovery orphaned while the store was opening: an event of theirs was
    /// anchored only by a key event the issuer's log has since superseded, so the registry is
    /// rolled back at that event, and the events the store holds after it are skipped.
    truncated: BTreeSet<String>,
}

impl Default for Registries {
    fn default() -> Self {
        Self {
            registries: Cache::default(),
            escrows: Vec::new(),
            escrow_limit: 10_000,
            grew: false,
            order: 0,
            fresh: Vec::new(),
            truncated: BTreeSet::new(),
        }
    }
}

/// The sequence number of the issuer's key event that anchors a registry event. Where the
/// message carries the place of that event (`seal_source`), the event at that place is the one
/// checked; otherwise the issuer's log is searched.
fn anchored(log: &Log, issuer: &str, message: &Message) -> Taken<u128> {
    let event = &message.event;
    let sn = event.sn()?;
    let Some(kel) = log.read(issuer).map_err(unread)? else {
        return wait(
            Wait::Anchor,
            format!("the key event log of the issuer {issuer} is not held"),
        );
    };
    let Some((at, said)) = &message.seal_source else {
        let found = kel.anchor_of(event.pre(), sn, event.said());
        return match found.map_err(unread)? {
            Some(at) => Ok(at),
            None => wait(
                Wait::Anchor,
                "the issuer's key event log does not anchor this registry event",
            ),
        };
    };
    let Some(anchoring) = kel.event_at(*at).map_err(unread)? else {
        return wait(
            Wait::Anchor,
            format!("the issuer's key event log is not held as far as event {at:x}"),
        );
    };
    if anchoring.said() != said {
        return Err(Error(format!(
            "the registry event names {said} as its anchoring event, and the issuer's event {at:x} is {}",
            anchoring.said()
        ))
        .into());
    }
    let names = Seal::Event {
        i: event.pre().to_string(),
        s: sn,
        d: event.said().to_string(),
    };
    let sealed = anchoring
        .anchors()
        .iter()
        .any(|a| Seal::of(a).as_ref() == Some(&names));
    if !sealed {
        return Err(Error(format!(
            "the issuer's event {at:x} does not anchor this registry event"
        ))
        .into());
    }
    Ok(*at)
}

/// Whether a recovery in the issuer's key event log superseded the event that anchored this
/// registry event. A recovery that rolls back the issuer's log can leave a registry event
/// anchored only by a key event the log no longer accepts: the registry event is then itself
/// superseded, which this tells from one the log simply never anchored.
fn anchor_superseded(message: &Message, log: &Log, issuer: &str) -> Result<bool> {
    let event = &message.event;
    let Some(kel) = log.read(issuer)? else {
        return Ok(false);
    };
    let seal = Seal::Event {
        i: event.pre().to_string(),
        s: event.sn()?,
        d: event.said().to_string(),
    };
    kel.superseded_anchor(&seal)
}

/// The backers' signatures on an event that verify, against this list. Short of the threshold
/// the event waits.
fn backed(message: &Message, backers: &[String], threshold: u64) -> Taken<Vec<IndexedSignature>> {
    let raw = &message.event.raw;
    let mut held: Vec<IndexedSignature> = Vec::new();
    let mut by: BTreeSet<usize> = BTreeSet::new();
    for signature in &message.witness_signatures {
        let Some(backer) = backers.get(signature.index as usize) else {
            return Err(Error(format!(
                "a signature names backer {} and the list in force has {}",
                signature.index,
                backers.len()
            ))
            .into());
        };
        if !keys::verify(backer, raw, &signature.raw)? {
            return Err(Error(format!(
                "the signature of backer {} does not verify",
                signature.index
            ))
            .into());
        }
        if by.insert(signature.index as usize) {
            held.push(signature.clone());
        }
    }
    for (key, signature) in &message.receipts {
        if !keys::verify(key, raw, signature)? {
            return Err(Error(format!("the signature by {key} does not verify")).into());
        }
        if let Some(index) = backers.iter().position(|b| b == key) {
            by.insert(index);
        }
    }
    if (by.len() as u64) < threshold {
        return wait(
            Wait::Backers,
            format!(
                "the event needs the signatures of {threshold} backers and has {}",
                by.len()
            ),
        );
    }
    Ok(held)
}

/// The management event a credential event names in `ra`: the registry and the event's number.
fn registry_anchor_of(event: &Event) -> Result<(String, u128, String)> {
    let Some(ra) = event.ked.get("ra").and_then(Value::as_object) else {
        return err("the event has no registry anchor 'ra'");
    };
    let sn = match ra.get("s") {
        Some(Value::Number(n)) => n.as_u64().map(u128::from),
        Some(Value::String(s)) => u128::from_str_radix(s, 16).ok(),
        _ => None,
    };
    match (said::text(ra, "i"), sn, said::text(ra, "d")) {
        (Ok(i), Some(sn), Ok(d)) => Ok((i.to_string(), sn, d.to_string())),
        _ => err("a registry anchor names a registry, a sequence number and a digest"),
    }
}

impl Registries {
    pub fn new() -> Self {
        Self::default()
    }

    /// The identifier of each registry held, in memory or in the store. The first that does
    /// not read back from the store is given as an error, and ends them.
    pub fn identifiers(&self) -> impl Iterator<Item = Result<String>> + '_ {
        let stored = self.registries.book().map(|book| book.names(INDEX));
        let held = self.registries.held().filter(|_| stored.is_none());
        let held: Vec<String> = held.cloned().collect();
        held.into_iter().map(Ok).chain(stored.into_iter().flatten())
    }

    /// The registry `id`, nothing where it is not held, and an error where it is in the store
    /// and does not read back: the store was altered, or could not be read.
    pub fn registry(&self, id: &str) -> Result<Option<Arc<Registry>>> {
        self.registries.get(id, Past::load)
    }

    /// How many registries are in memory now.
    pub fn in_memory(&self) -> usize {
        self.registries.in_memory()
    }

    /// The registry `id` in memory, to change.
    fn held_mut(&mut self, id: &str) -> Taken<&mut Registry> {
        match self.registries.get_mut(id, Past::load).map_err(unread)? {
            Some(registry) => Ok(registry),
            None => wait(Wait::Registry, format!("the registry {id} is not held")),
        }
    }

    /// Keeps an accepted message for the store, and gives its place among all those accepted.
    fn keep(&mut self, id: &str, message: &Message) -> Result<u64> {
        let order = self.order;
        match self.registries.book() {
            Some(book) => {
                let key = store::key(&[id, &store::number(u128::from(order))]);
                book.put(EVENTS, &key, message.encode_bytes()?);
            }
            None => self.fresh.push((order, id.to_string(), message.clone())),
        }
        self.order += 1;
        self.grew = true;
        Ok(order)
    }

    fn past(&self, id: &str) -> Option<Past> {
        self.registries.book().map(|book| Past {
            book: book.clone(),
            id: id.to_string(),
        })
    }

    /// The issuer of an event's registry and the backers whose signatures the event is
    /// checked against: for an inception the list it makes, for a rotation the list after it,
    /// and for an event of a credential the list of the management event its `ra` names.
    /// Nothing for an event of a registry with no backers, or one whose registry or named
    /// management event is not held.
    pub fn backers_of(&self, event: &Event) -> Result<Option<(String, Vec<String>)>> {
        let ked = &event.ked;
        match event.ilk() {
            "vcp" => Ok(match (said::text(ked, "ii"), said::texts(ked, "b")) {
                (Ok(issuer), Ok(backers)) => Some((issuer.to_string(), backers)),
                _ => None,
            }),
            "vrt" => {
                let (Some(registry), Ok(sn)) = (self.registry(event.pre())?, event.sn()) else {
                    return Ok(None);
                };
                let backers = match registry.managed_at(sn)? {
                    Some(held) if held.event.said() == event.said() => held.backers.clone(),
                    None if sn == registry.managed => {
                        let (Ok(cuts), Ok(adds)) = (said::texts(ked, "br"), said::texts(ked, "ba"))
                        else {
                            return Ok(None);
                        };
                        match rotated(registry.backers(), &cuts, &adds) {
                            Ok(backers) => backers,
                            Err(_) => return Ok(None),
                        }
                    }
                    _ => return Ok(None),
                };
                Ok(Some((registry.issuer.clone(), backers)))
            }
            "bis" | "ibs" | "brv" | "ibr" => {
                let Ok((id, at, said)) = registry_anchor_of(event) else {
                    return Ok(None);
                };
                let Some(registry) = self.registry(&id)? else {
                    return Ok(None);
                };
                Ok(registry
                    .managed_at(at)?
                    .filter(|managed| managed.event.said() == said)
                    .map(|managed| (registry.issuer.clone(), managed.backers.clone())))
            }
            _ => Ok(None),
        }
    }

    /// How many events the registries have taken in since they were first made. Registries opened
    /// from their store go on from the count they had.
    pub fn accepted(&self) -> u64 {
        self.order
    }

    /// The events held waiting, each with what it waits for.
    pub fn escrowed(&self) -> impl Iterator<Item = (Wait, &Message)> {
        self.escrows.iter().map(|(w, m)| (*w, m))
    }

    /// Drops the waiting events `keep` does not keep: the caller's timeout. Nothing that was
    /// accepted goes.
    pub fn retain_escrowed(&mut self, mut keep: impl FnMut(Wait, &Message) -> bool) {
        self.escrows.retain(|(why, message)| keep(*why, message));
    }

    /// Takes in one registry event, when the issuer's key event log in `log` anchors it. An event already held is accepted again.
    pub fn process(&mut self, event: Event, log: &Log) -> Result<()> {
        self.process_message(&Message::new(event, vec![]), log)
    }

    /// Takes in one registry event with what is attached to it: the place of the issuer's
    /// anchoring event (`seal_source`) and the backers' signatures (`witness_signatures`, each
    /// with its backer's place in the list in force, and `receipts`, each with its backer's
    /// key). What cannot be accepted now is refused.
    pub fn process_message(&mut self, message: &Message, log: &Log) -> Result<()> {
        self.registries.trim();
        self.take(message, log).map_err(|f| f.error)?;
        self.sweep(log);
        Ok(())
    }

    /// The same, but an event that waits for its anchor, its backers' signatures, its registry
    /// or the event before it is held and tried again after each acceptance and each call of
    /// [`Registries::retry`]. A copy of a held event adds its signatures to it.
    pub fn receive(&mut self, message: Message, log: &Log) -> Result<Outcome> {
        self.registries.trim();
        let at = self
            .escrows
            .iter()
            .position(|(_, m)| m.event.said() == message.event.said());
        let message = match at {
            Some(at) => {
                let (_, mut joined) = self.escrows.remove(at);
                for signature in message.witness_signatures {
                    if !joined
                        .witness_signatures
                        .iter()
                        .any(|s| s.index == signature.index)
                    {
                        joined.witness_signatures.push(signature);
                    }
                }
                for receipt in message.receipts {
                    if !joined.receipts.iter().any(|(k, _)| *k == receipt.0) {
                        joined.receipts.push(receipt);
                    }
                }
                joined.seal_source = joined.seal_source.or(message.seal_source);
                joined
            }
            None => message,
        };
        match self.take(&message, log) {
            Ok(()) => {
                self.sweep(log);
                Ok(Outcome::Accepted)
            }
            Err(Fail {
                wait: Some(reason),
                error,
                ..
            }) => {
                if self.escrows.len() >= self.escrow_limit {
                    return err(format!("{}; and the escrow is full", error.0));
                }
                self.escrows.push((reason, message));
                Ok(Outcome::Waits(reason))
            }
            Err(fail) => Err(fail.error),
        }
    }

    /// Tries the held events again: call it when the issuer's key event log has grown.
    pub fn retry(&mut self, log: &Log) {
        self.sweep(log);
    }

    fn sweep(&mut self, log: &Log) {
        loop {
            let mut progress = false;
            for (why, message) in std::mem::take(&mut self.escrows) {
                match self.take(&message, log) {
                    Ok(()) => progress = true,
                    Err(Fail {
                        wait: Some(reason), ..
                    }) => self.escrows.push((reason, message)),
                    // What a store does not give says nothing of the event: it stays.
                    Err(Fail { unread: true, .. }) => self.escrows.push((why, message)),
                    // A held event that can no longer hold is dropped.
                    Err(_) => progress = true,
                }
            }
            if !progress || self.escrows.is_empty() {
                return;
            }
        }
    }

    fn take(&mut self, message: &Message, log: &Log) -> Taken<()> {
        self.grew = false;
        match message.event.ilk() {
            "vcp" => self.incept(message, log),
            "vrt" => self.rotate(message, log),
            "iss" | "iis" | "bis" | "ibs" | "rev" | "irv" | "brv" | "ibr" => {
                self.change(message, log)
            }
            other => Err(Error(format!(
                "'{other}' is not a registry event this crate reads"
            ))
            .into()),
        }
    }

    fn incept(&mut self, message: &Message, log: &Log) -> Taken<()> {
        let event = &message.event;
        let ked = &event.ked;
        if event.sn()? != 0 || event.pre() != event.said() {
            return Err(Error(
                "a registry inception is its own digest at sequence number 0".into(),
            )
            .into());
        }
        let issuer = said::text(ked, "ii")?.to_string();
        let no_backers = said::texts(ked, "c")?.iter().any(|c| c == "NB");
        let backers = said::texts(ked, "b")?;
        let threshold = u64::try_from(said::count(ked, "bt")?)
            .map_err(|_| Error("the backer threshold is too large".into()))?;
        if no_backers && !backers.is_empty() {
            return Err(Error("a registry that states 'NB' lists no backers".into()).into());
        }
        backer_terms(&backers, Some(threshold))?;
        match self.registry(event.pre()).map_err(unread)? {
            Some(held) if held.inception == *event => return Ok(()),
            Some(_) => {
                return Err(Error("another inception of this registry is held".into()).into())
            }
            None => {}
        }
        let anchored_at = anchored(log, &issuer, message)?;
        let signatures = backed(message, &backers, threshold)?;
        let managed = Managed {
            event: event.clone(),
            anchored_at,
            backers,
            threshold,
            signatures,
        };
        let order = self.keep(event.pre(), message)?;
        let past = self.past(event.pre());
        if let Some(past) = &past {
            past.put_managed(0, order, &managed);
        }
        let registry = Registry {
            issuer,
            inception: event.clone(),
            no_backers,
            management: vec![managed],
            managed: 1,
            credentials: BTreeMap::new(),
            past,
        };
        self.registries.insert(event.pre(), registry);
        Ok(())
    }

    fn rotate(&mut self, message: &Message, log: &Log) -> Taken<()> {
        let event = &message.event;
        let ked = &event.ked;
        let Some(registry) = self.registry(event.pre()).map_err(unread)? else {
            return wait(
                Wait::Registry,
                format!("the registry {} is not held", event.pre()),
            );
        };
        if registry.no_backers {
            return Err(
                Error("a registry that states 'NB' has no backers to rotate".into()).into(),
            );
        }
        let sn = event.sn()?;
        let held = registry.managed;
        if let Some(managed) = registry.managed_at(sn).map_err(unread)? {
            return if managed.event == *event {
                Ok(())
            } else {
                Err(Error(format!(
                    "the registry holds another management event at sequence number {sn:x}"
                ))
                .into())
            };
        }
        if sn > held {
            return wait(
                Wait::Prior,
                format!("the registry's management event {:x} is not held", sn - 1),
            );
        }
        let last = registry.latest();
        if said::text(ked, "p")? != last.event.said() {
            return Err(Error(
                "a registry rotation names the management event before it as prior".into(),
            )
            .into());
        }
        let backers = rotated(
            &last.backers,
            &said::texts(ked, "br")?,
            &said::texts(ked, "ba")?,
        )?;
        let threshold = u64::try_from(said::count(ked, "bt")?)
            .map_err(|_| Error("the backer threshold is too large".into()))?;
        backer_terms(&backers, Some(threshold))?;
        let anchored_at = anchored(log, &registry.issuer, message)?;
        let signatures = backed(message, &backers, threshold)?;
        drop(registry);
        let managed = Managed {
            event: event.clone(),
            anchored_at,
            backers,
            threshold,
            signatures,
        };
        self.held_mut(event.pre())?;
        let order = self.keep(event.pre(), message)?;
        let registry = self.held_mut(event.pre())?;
        if let Some(past) = &registry.past {
            past.put_managed(sn, order, &managed);
            registry.management.clear();
        }
        registry.management.push(managed);
        registry.managed += 1;
        Ok(())
    }

    fn change(&mut self, message: &Message, log: &Log) -> Taken<()> {
        let event = &message.event;
        let ked = &event.ked;
        let ilk = event.ilk();
        let issuance = matches!(ilk, "iss" | "iis" | "bis" | "ibs");
        let with_backers = matches!(ilk, "bis" | "ibs" | "brv" | "ibr");
        let with_digest = matches!(ilk, "iis" | "irv" | "ibs" | "ibr");
        if with_digest && digest::code_of(said::text(ked, "vi")?).is_none() {
            return Err(Error("'vi' holds the digest of the credential".into()).into());
        }
        if event.pre().contains('\0') {
            return Err(Error("the identifier of a credential holds no zero byte".into()).into());
        }
        let (id, named) = if with_backers {
            let (id, sn, said) = registry_anchor_of(event)?;
            if ilk_names_registry(ilk) && said::text(ked, "ii")? != id {
                return Err(Error(
                    "the issuance names one registry in 'ii' and another in 'ra'".into(),
                )
                .into());
            }
            (id, Some((sn, said)))
        } else {
            (said::text(ked, "ri")?.to_string(), None)
        };
        let Some(registry) = self.registry(&id).map_err(unread)? else {
            return wait(Wait::Registry, format!("the registry {id} is not held"));
        };
        if with_backers == registry.no_backers {
            return Err(Error(match registry.no_backers {
                true => format!("a '{ilk}' event belongs to a registry with backers, and this registry states 'NB'"),
                false => format!("a '{ilk}' event belongs to a registry that states 'NB', and this registry may have backers"),
            })
            .into());
        }
        let held = registry.changes(event.pre()).map_err(unread)?;
        if held.iter().any(|c| c.event == *event) {
            return Ok(());
        }
        let sn = event.sn()?;
        match (issuance, held.len()) {
            (true, 0) if sn == 0 => {}
            (true, _) => {
                return Err(Error(
                    "the credential is already issued, or the issuance is not at sequence number 0"
                        .into(),
                )
                .into())
            }
            (false, 0) => {
                return wait(Wait::Prior, "the credential's issuance is not held");
            }
            (false, 1) if sn == 1 && ked.get("p").and_then(Value::as_str) == Some(held[0].event.said()) => {
                let twin = matches!(held[0].event.ilk(), "iis" | "ibs");
                if twin != with_digest {
                    return Err(Error(
                        "a revocation is of the same kind as the issuance it follows".into(),
                    )
                    .into());
                }
                if with_digest && ked.get("vi") != held[0].event.ked.get("vi") {
                    return Err(Error(
                        "the revocation holds another credential digest than the issuance".into(),
                    )
                    .into());
                }
            }
            (false, _) => {
                return Err(Error(
                    "a revocation follows the credential's issuance, names it as prior, and happens once"
                        .into(),
                )
                .into())
            }
        }
        let (backers, threshold): (Vec<String>, u64) = match &named {
            None => (Vec::new(), 0),
            Some((at, said)) => {
                let Some(managed) = registry.managed_at(*at).map_err(unread)? else {
                    return wait(
                        Wait::Registry,
                        format!("the registry's management event {at:x} is not held"),
                    );
                };
                if managed.event.said() != said {
                    return Err(Error(format!(
                        "'ra' names {said} and the registry's management event {at:x} is {}",
                        managed.event.said()
                    ))
                    .into());
                }
                (managed.backers.clone(), managed.threshold)
            }
        };
        let anchored_at = anchored(log, &registry.issuer, message)?;
        let signatures = backed(message, &backers, threshold)?;
        let number = held.len();
        drop(held);
        drop(registry);
        self.held_mut(&id)?;
        let order = self.keep(&id, message)?;
        let registry = self.held_mut(&id)?;
        match &registry.past {
            Some(past) => past.put_change(event.pre(), number, order, anchored_at),
            None => {
                let changes = registry.credentials.entry(event.pre().to_string());
                changes.or_default().push(Change {
                    event: event.clone(),
                    anchored_at,
                    signatures,
                });
            }
        }
        Ok(())
    }

    /// The events of a registry as messages to send, in the order a verifier takes them: its
    /// management events, then the events of one credential, or of every credential where none
    /// is named. Each carries the place of its anchor in the issuer's log, taken from `log`,
    /// and the backers' signatures held for it. Empty where the registry is not held.
    pub fn replay(
        &self,
        registry: &str,
        credential: Option<&str>,
        log: &Log,
    ) -> Result<Vec<Message>> {
        let Some(held) = self.registry(registry)? else {
            return Ok(Vec::new());
        };
        match credential {
            Some(named) => held.replayed(true, std::iter::once(Ok(named.to_string())), log),
            None => held.replayed(true, held.credentials(None), log),
        }
    }

    /// A part of what [`Registries::replay`] gives for a whole registry, which grows with the
    /// registry: the events of at most `limit` credentials, in the order of their identifiers,
    /// from the first after `after`. The management events come first where `after` is left out.
    /// Nothing where the registry is not held, and no messages where no credential is left.
    pub fn replay_page(
        &self,
        registry: &str,
        after: Option<&str>,
        limit: usize,
        log: &Log,
    ) -> Result<Option<Vec<Message>>> {
        let Some(held) = self.registry(registry)? else {
            return Ok(None);
        };
        let page = held.credentials(after).take(limit);
        held.replayed(after.is_none(), page, log).map(Some)
    }

    /// Where a credential stands in a registry. An error where the store does not give what it
    /// holds: that is never a credential that was not issued, or not revoked.
    pub fn status(&self, registry: &str, credential: &str) -> Result<Status> {
        let Some(held) = self.registry(registry)? else {
            return Ok(Status::NotIssued);
        };
        let changes = held.changes(credential)?;
        Ok(match &*changes {
            [issued] => Status::Issued {
                anchored_at: issued.anchored_at,
            },
            [issued, revoked] => Status::Revoked {
                issued_at: issued.anchored_at,
                revoked_at: revoked.anchored_at,
            },
            _ => Status::NotIssued,
        })
    }

    /// The digest of a credential whose identifier is not its digest: the `vi` of its issuance.
    pub fn digest_of(&self, registry: &str, credential: &str) -> Result<Option<String>> {
        let Some(held) = self.registry(registry)? else {
            return Ok(None);
        };
        let changes = held.changes(credential)?;
        let digest = changes
            .first()
            .and_then(|c| c.event.ked.get("vi")?.as_str());
        Ok(digest.map(String::from))
    }
}

/// Whether an event of this type names its registry in `ii` as well as in `ra`.
fn ilk_names_registry(ilk: &str) -> bool {
    matches!(ilk, "bis" | "ibs")
}

// ---- the store ----

const EVENTS: &str = "tel.event";
const ESCROWS: &str = "tel.escrow";
/// Of registries read through their store, and built again each time they open: the index of
/// their events, and the nodes of their book.
const INDEX: &str = "tel.index";
const NODES: &str = "tel.tree";

impl Persist for Registries {
    /// An accepted registry event is one record under its registry and its place among all
    /// those accepted, as the message that was accepted: the event, the place of its anchor
    /// where it carried one, and its backers' signatures. The events held waiting are a table.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<store::Change>> {
        let mut changes = match self.registries.book() {
            Some(book) => book.flush()?,
            None => Vec::new(),
        };
        for (order, id, message) in std::mem::take(&mut self.fresh) {
            changes.push(store::Change::put(
                EVENTS,
                store::key(&[&id, &store::number(u128::from(order))]),
                message.encode_bytes()?,
            ));
        }
        let mut waiting = Vec::new();
        for (_, message) in &self.escrows {
            let value = message.encode_bytes()?;
            waiting.push((blake3::hash(&value).to_hex().as_bytes().to_vec(), value));
        }
        changes.extend(saved.diff(ESCROWS, waiting));
        Ok(changes)
    }
}

/// A stored event, with its registry and its place.
fn stored(key: &[u8], value: &[u8]) -> Result<(String, u64, Message)> {
    let Ok([id, order]) = <[String; 2]>::try_from(store::parts(key)?) else {
        return err("a stored registry event is under its registry and its place");
    };
    let order = u64::try_from(store::number_of(&order)?)
        .map_err(|_| Error("the place of a stored registry event is too large".into()))?;
    Ok((id, order, crate::kel::stored_message(value)?))
}

impl Registries {
    /// The registries a store holds. Every stored event is taken in again in the order it was
    /// accepted, as when it arrived: the issuer's key event log in `log` must anchor it, and
    /// its backers' signatures must reach the threshold. A stored event that does not hold is
    /// an error, except one whose anchor a recovery of the issuer superseded: it is left out. The events held waiting are offered again last.
    pub fn open(store: &dyn Store, log: &Log) -> Result<Self> {
        let mut held = Self::new();
        let mut events = store
            .range(EVENTS, &[])?
            .iter()
            .map(|(key, value)| stored(key, value))
            .collect::<Result<Vec<_>>>()?;
        events.sort_by_key(|(_, order, _)| *order);
        for (id, order, message) in events {
            held.take_stored(&id, order, &message, log)?;
        }
        held.offer_stored(store, log)?;
        Ok(held)
    }

    /// The same, read through the store: each stored event is taken in again as
    /// [`Registries::open`] does, one registry at a time, and is out of memory again before the
    /// next few are read. At most `limit` registries stay in memory, and of each only its
    /// inception and its latest management event. The rest is read from the store when it is
    /// asked for, and held to a digest, in memory, of every record taken in: a record that was
    /// altered or removed is an error.
    pub fn open_through<S>(store: &S, log: &Log, limit: usize) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        // What the state writes as it opens is what it reads: one handle, for both.
        let store = &Shared::new(store.clone());
        let mut writer = store.clone();
        let book = Book::new(Reader::of(store), NODES);
        let mut held = Self {
            registries: Cache::through(book.clone(), limit),
            ..Self::new()
        };
        let mut next = 0;
        for found in paged(store, EVENTS) {
            let (key, value) = found?;
            let (id, order, message) = stored(&key, &value)?;
            held.registries.trim();
            held.take_stored(&id, order, &message, log)?;
            next = next.max(held.order);
            if book.owed() >= BATCH {
                book.settle(&mut writer)?;
            }
        }
        held.order = next;
        book.settle(&mut writer)?;
        held.offer_stored(store, log)?;
        held.registries.trim();
        Ok(held)
    }

    /// Takes in a stored event at the place the store gives it.
    fn take_stored(&mut self, id: &str, order: u64, message: &Message, log: &Log) -> Result<()> {
        self.order = order;
        let said = message.event.said().to_string();
        let pre = message.event.pre().to_string();
        // The issuer whose log must anchor this event, to tell an anchor a recovery superseded
        // from one the log never held. A management event names it; another event's registry
        // holds it, where the registry is still held.
        let issuer = match self.registry(id)? {
            Some(registry) => Some(registry.issuer.clone()),
            None => said::text(&message.event.ked, "ii")
                .ok()
                .map(str::to_string),
        };
        let superseded = || -> Result<bool> {
            match &issuer {
                Some(issuer) => anchor_superseded(message, log, issuer),
                None => Ok(false),
            }
        };
        match self.take(message, log) {
            Ok(()) if self.grew => {
                if registry_of(&message.event)? != id {
                    return err(format!(
                        "the store holds events of another registry under {id}"
                    ));
                }
                self.fresh.clear();
                Ok(())
            }
            // Taken, but nothing changed. A plain duplicate is an error; but the owner may have
            // anchored the event again after a recovery superseded its first anchor, and then the
            // store holds it beside the record it undid, which is not.
            Ok(()) if superseded()? => {
                self.fresh.clear();
                Ok(())
            }
            Ok(()) => err(format!("the store holds the registry event {said} twice")),
            // A recovery rolled this event's registry or credential back, or superseded the only
            // key event that anchored it. Then it is itself superseded: it is skipped, with the
            // events of the same registry or credential that follow it, rather than the store
            // refused.
            Err(fail) => {
                if self.truncated.contains(id) || self.truncated.contains(&pre) || superseded()? {
                    self.truncated.insert(pre);
                    self.fresh.clear();
                    Ok(())
                } else {
                    Err(Error(format!(
                        "the store holds the registry event {said}, which does not hold: {}",
                        fail.error.0
                    )))
                }
            }
        }
    }

    /// Offers the stored events held waiting again.
    fn offer_stored(&mut self, store: &dyn Store, log: &Log) -> Result<()> {
        for found in paged(store, ESCROWS) {
            // One that is taken in now is new to the store, and is written with the next changes.
            let _ = self.receive(crate::kel::stored_message(&found?.1)?, log);
        }
        Ok(())
    }
}

/// The registry an event belongs to: its own identifier for a management event, and the
/// registry it names for an issuance or a revocation.
fn registry_of(event: &Event) -> Result<String> {
    match event.ilk() {
        "vcp" | "vrt" => Ok(event.pre().to_string()),
        "bis" | "ibs" | "brv" | "ibr" => Ok(registry_anchor_of(event)?.0),
        _ => Ok(said::text(&event.ked, "ri")?.to_string()),
    }
}
