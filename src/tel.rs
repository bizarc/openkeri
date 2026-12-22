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

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::Value;

use crate::cesr::IndexedSignature;
use crate::digest;
use crate::error::Error;
use crate::error::{err, Result};
use crate::event::{Event, Message};
use crate::kel::Log;
use crate::keys;
use crate::said::{self, Sad};
use crate::seal::Seal;
use crate::store::{self, Cache, Persist, Reader, Saved, Store};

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

#[derive(Debug, Clone)]
pub struct Registry {
    pub issuer: String,
    pub inception: Event,
    no_backers: bool,
    management: Vec<Managed>,
    /// Per credential: its issuance, then its revocation.
    credentials: BTreeMap<String, Vec<Change>>,
}

impl Registry {
    /// Whether the registry states `NB`: it has no backers and never will.
    pub fn no_backers(&self) -> bool {
        self.no_backers
    }

    /// The management log: the inception, then each rotation.
    pub fn management(&self) -> &[Managed] {
        &self.management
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

    /// A credential's events as held, its issuance and then its revocation, each with the
    /// sequence number of the issuer's key event that anchors it. Empty where it is not issued.
    pub fn history(&self, credential: &str) -> Vec<(&Event, u128)> {
        self.credentials
            .get(credential)
            .map(|h| h.iter().map(|c| (&c.event, c.anchored_at)).collect())
            .unwrap_or_default()
    }

    /// The backers' signatures held for a credential's issuance and, where it is revoked, its
    /// revocation.
    pub fn signatures(&self, credential: &str) -> Vec<&[IndexedSignature]> {
        self.credentials
            .get(credential)
            .map(|h| h.iter().map(|c| c.signatures.as_slice()).collect())
            .unwrap_or_default()
    }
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

struct Fail {
    wait: Option<Wait>,
    error: Error,
}

impl From<Error> for Fail {
    fn from(error: Error) -> Self {
        Self { wait: None, error }
    }
}

type Taken<T> = std::result::Result<T, Fail>;

fn wait<T>(reason: Wait, what: impl Into<String>) -> Taken<T> {
    Err(Fail {
        wait: Some(reason),
        error: Error(what.into()),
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
        }
    }
}

/// The sequence number of the issuer's key event that anchors a registry event. Where the
/// message carries the place of that event (`seal_source`), the event at that place is the one
/// checked; otherwise the issuer's log is searched.
fn anchored(log: &Log, issuer: &str, message: &Message) -> Taken<u128> {
    let event = &message.event;
    let sn = event.sn()?;
    let Some(kel) = log.kel(issuer) else {
        return wait(
            Wait::Anchor,
            format!("the key event log of the issuer {issuer} is not held"),
        );
    };
    let Some((at, said)) = &message.seal_source else {
        return match kel.anchor_of(event.pre(), sn, event.said()) {
            Some(at) => Ok(at),
            None => wait(
                Wait::Anchor,
                "the issuer's key event log does not anchor this registry event",
            ),
        };
    };
    let Some(anchoring) = kel.event_at(*at) else {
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

/// Whether the issuer's log superseded the key event that anchored this registry event.
fn superseded(log: &Log, issuer: &str, message: &Message) -> bool {
    let event = &message.event;
    let Ok(sn) = event.sn() else { return false };
    let names = Seal::Event {
        i: event.pre().to_string(),
        s: sn,
        d: event.said().to_string(),
    };
    log.kel(issuer)
        .is_some_and(|kel| kel.superseded_anchor(|seal| *seal == names))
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

    /// The identifier of each registry held, in memory or in the store.
    pub fn identifiers(&self) -> impl Iterator<Item = &String> {
        self.registries.names()
    }

    /// The registry `id`. Where the registries read through their store and this one is not
    /// in memory, it is read back and taken in again against `log`; a stored registry that
    /// does not hold is not given.
    pub fn registry(&self, id: &str, log: &Log) -> Option<Arc<Registry>> {
        self.registries.get(id, |store| read_back(store, id, log))
    }

    /// How many registries are in memory now.
    pub fn in_memory(&self) -> usize {
        self.registries.in_memory()
    }

    /// The registry `id` in memory, to change.
    fn held_mut(&mut self, id: &str, log: &Log) -> Taken<&mut Registry> {
        self.registries
            .bring(id, |store| read_back(store, id, log))?;
        match self.registries.get_mut(id) {
            Some(registry) => Ok(registry),
            None => wait(Wait::Registry, format!("the registry {id} is not held")),
        }
    }

    /// Drops from memory the registries that owe their store nothing, past the limit.
    fn trim(&mut self) {
        let owed: BTreeSet<&str> = self.fresh.iter().map(|(_, id, _)| id.as_str()).collect();
        self.registries.trim(|id| owed.contains(id));
    }

    /// The issuer of an event's registry and the backers whose signatures the event is
    /// checked against: for an inception the list it makes, for a rotation the list after it,
    /// and for an event of a credential the list of the management event its `ra` names.
    /// Nothing for an event of a registry with no backers, or one whose registry or named
    /// management event is not held.
    pub fn backers_of(&self, event: &Event, log: &Log) -> Option<(String, Vec<String>)> {
        let ked = &event.ked;
        match event.ilk() {
            "vcp" => Some((
                said::text(ked, "ii").ok()?.to_string(),
                said::texts(ked, "b").ok()?,
            )),
            "vrt" => {
                let registry = self.registry(event.pre(), log)?;
                let sn = usize::try_from(event.sn().ok()?).ok()?;
                let backers = match registry.management.get(sn) {
                    Some(held) if held.event.said() == event.said() => held.backers.clone(),
                    Some(_) => return None,
                    None if sn == registry.management.len() => rotated(
                        &registry.latest().backers,
                        &said::texts(ked, "br").ok()?,
                        &said::texts(ked, "ba").ok()?,
                    )
                    .ok()?,
                    None => return None,
                };
                Some((registry.issuer.clone(), backers))
            }
            "bis" | "ibs" | "brv" | "ibr" => {
                let (id, at, said) = registry_anchor_of(event).ok()?;
                let registry = self.registry(&id, log)?;
                let managed = registry.management.get(usize::try_from(at).ok()?)?;
                (managed.event.said() == said)
                    .then(|| (registry.issuer.clone(), managed.backers.clone()))
            }
            _ => None,
        }
    }

    /// The events held waiting, each with what it waits for.
    pub fn escrowed(&self) -> impl Iterator<Item = (Wait, &Message)> {
        self.escrows.iter().map(|(w, m)| (*w, m))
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
        self.trim();
        self.take(message, log).map_err(|f| f.error)?;
        self.sweep(log);
        Ok(())
    }

    /// The same, but an event that waits for its anchor, its backers' signatures, its registry
    /// or the event before it is held and tried again after each acceptance and each call of
    /// [`Registries::retry`]. A copy of a held event adds its signatures to it.
    pub fn receive(&mut self, message: Message, log: &Log) -> Result<Outcome> {
        self.trim();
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
            for (_, message) in std::mem::take(&mut self.escrows) {
                match self.take(&message, log) {
                    Ok(()) => progress = true,
                    Err(Fail {
                        wait: Some(reason), ..
                    }) => self.escrows.push((reason, message)),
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
        self.take_in(message, log)?;
        if self.grew {
            let id = registry_of(&message.event)?;
            self.fresh.push((self.order, id, message.clone()));
            self.order += 1;
        }
        Ok(())
    }

    fn take_in(&mut self, message: &Message, log: &Log) -> Taken<()> {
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
        match self.registry(event.pre(), log) {
            Some(held) if held.inception == *event => return Ok(()),
            Some(_) => {
                return Err(Error("another inception of this registry is held".into()).into())
            }
            None => {}
        }
        let anchored_at = anchored(log, &issuer, message)?;
        let signatures = backed(message, &backers, threshold)?;
        self.grew = true;
        self.registries.insert(
            event.pre(),
            Registry {
                issuer,
                inception: event.clone(),
                no_backers,
                management: vec![Managed {
                    event: event.clone(),
                    anchored_at,
                    backers,
                    threshold,
                    signatures,
                }],
                credentials: BTreeMap::new(),
            },
        );
        Ok(())
    }

    fn rotate(&mut self, message: &Message, log: &Log) -> Taken<()> {
        let event = &message.event;
        let ked = &event.ked;
        let Some(registry) = self.registry(event.pre(), log) else {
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
        let held = registry.management.len() as u128;
        if sn < held {
            return if registry.management[sn as usize].event == *event {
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
        let registry = self.held_mut(event.pre(), log)?;
        registry.management.push(Managed {
            event: event.clone(),
            anchored_at,
            backers,
            threshold,
            signatures,
        });
        self.grew = true;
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
        let Some(registry) = self.registry(&id, log) else {
            return wait(Wait::Registry, format!("the registry {id} is not held"));
        };
        if with_backers == registry.no_backers {
            return Err(Error(match registry.no_backers {
                true => format!("a '{ilk}' event belongs to a registry with backers, and this registry states 'NB'"),
                false => format!("a '{ilk}' event belongs to a registry that states 'NB', and this registry may have backers"),
            })
            .into());
        }
        let history = registry.credentials.get(event.pre());
        let held = history.map(Vec::as_slice).unwrap_or(&[]);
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
        let (backers, threshold): (&[String], u64) = match &named {
            None => (&[], 0),
            Some((at, said)) => {
                let Some(managed) = registry.management.get(*at as usize) else {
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
                (&managed.backers, managed.threshold)
            }
        };
        let anchored_at = anchored(log, &registry.issuer, message)?;
        let signatures = backed(message, backers, threshold)?;
        let registry = self.held_mut(&id, log)?;
        registry
            .credentials
            .entry(event.pre().to_string())
            .or_default()
            .push(Change {
                event: event.clone(),
                anchored_at,
                signatures,
            });
        self.grew = true;
        Ok(())
    }

    /// The events of a registry as messages to send, in the order a verifier takes them: its
    /// management events, then the events of one credential, or of every credential where none
    /// is named. Each carries the place of its anchor in the issuer's log, taken from `log`,
    /// and the backers' signatures held for it. Empty where the registry is not held.
    pub fn replay(&self, registry: &str, credential: Option<&str>, log: &Log) -> Vec<Message> {
        let Some(held) = self.registry(registry, log) else {
            return Vec::new();
        };
        let kel = log.kel(&held.issuer);
        let message = |event: &Event, at: u128, signatures: &[IndexedSignature]| {
            let mut message = Message::new(event.clone(), vec![]);
            message.seal_source = kel
                .as_ref()
                .and_then(|kel| kel.event_at(at).cloned())
                .map(|anchor| (at, anchor.said().to_string()));
            message.witness_signatures = signatures.to_vec();
            message
        };
        let mut out: Vec<Message> = held
            .management
            .iter()
            .map(|m| message(&m.event, m.anchored_at, &m.signatures))
            .collect();
        for (id, changes) in &held.credentials {
            if credential.is_none_or(|named| named == id) {
                out.extend(
                    changes
                        .iter()
                        .map(|c| message(&c.event, c.anchored_at, &c.signatures)),
                );
            }
        }
        out
    }

    pub fn status(&self, registry: &str, credential: &str, log: &Log) -> Status {
        let held = self.registry(registry, log);
        let history = held.as_ref().and_then(|r| r.credentials.get(credential));
        match history.map(Vec::as_slice) {
            Some([issued]) => Status::Issued {
                anchored_at: issued.anchored_at,
            },
            Some([issued, revoked]) => Status::Revoked {
                issued_at: issued.anchored_at,
                revoked_at: revoked.anchored_at,
            },
            _ => Status::NotIssued,
        }
    }

    /// The digest of a credential whose identifier is not its digest: the `vi` of its issuance.
    pub fn digest_of(&self, registry: &str, credential: &str, log: &Log) -> Option<String> {
        self.registry(registry, log)?
            .credentials
            .get(credential)?
            .first()?
            .event
            .ked
            .get("vi")?
            .as_str()
            .map(String::from)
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

/// Whether an event of this type names its registry in `ii` as well as in `ra`.
fn ilk_names_registry(ilk: &str) -> bool {
    matches!(ilk, "bis" | "ibs")
}

// ---- the store ----

const EVENTS: &str = "tel.event";
const ESCROWS: &str = "tel.escrow";

impl Persist for Registries {
    /// An accepted registry event is one record under its registry and its place among all
    /// those accepted, as the message that was accepted: the event, the place of its anchor
    /// where it carried one, and its backers' signatures. The events held waiting are a table.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<store::Change>> {
        let mut changes = Vec::new();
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

/// The stored events whose keys start with `prefix`, each with its place, in the order they
/// were accepted.
fn stored(store: &dyn Store, prefix: &[u8]) -> Result<Vec<(u64, Message)>> {
    let mut events = Vec::new();
    for (key, value) in store.range(EVENTS, prefix)? {
        let message = crate::kel::stored_message(&value)?;
        let order = match store::parts(&key)?.as_slice() {
            [_, order] => u64::try_from(store::number_of(order)?)
                .map_err(|_| Error("the place of a stored registry event is too large".into()))?,
            _ => return err("a stored registry event is under its registry and its place"),
        };
        events.push((order, message));
    }
    events.sort_by_key(|(order, _)| *order);
    Ok(events)
}

/// The registry `id` as the store holds it, taken in again against `log`. Nothing where the
/// store holds no event of it.
fn read_back(store: &dyn Store, id: &str, log: &Log) -> Result<Option<Registry>> {
    Ok(read_back_with_order(store, id, log)?.and_then(|(registry, _)| registry))
}

/// The same, with the place of its last event among all those accepted. The place comes without
/// a registry where a recovery of the issuer undid the registry's inception.
fn read_back_with_order(
    store: &dyn Store,
    id: &str,
    log: &Log,
) -> Result<Option<(Option<Registry>, u64)>> {
    let mut prefix = store::key(&[id]);
    prefix.push(0);
    let events = stored(store, &prefix)?;
    let undone = events
        .iter()
        .find(|(_, m)| m.event.ilk() == "vcp" && m.event.pre() == id)
        .is_some_and(|(_, m)| {
            said::text(&m.event.ked, "ii").is_ok_and(|issuer| superseded(log, issuer, m))
        });
    let Some(last) = events.last().map(|(order, _)| *order) else {
        return Ok(None);
    };
    let mut alone = Registries::new();
    alone.take_stored(events, log)?;
    if alone.registries.in_memory() > 1 {
        return err(format!(
            "the store holds events of another registry under {id}"
        ));
    }
    let registry = alone.registries.get_mut(id).map(|r| r.clone());
    if registry.is_none() && !undone {
        return err(format!("the store holds no inception of the registry {id}"));
    }
    Ok(Some((registry, last)))
}

impl Registries {
    /// The registries a store holds. Every stored event is taken in again in the order it was
    /// accepted, as when it arrived: the issuer's key event log in `log` must anchor it, and
    /// its backers' signatures must reach the threshold. A stored event that does not hold is
    /// an error, except one whose anchor a recovery of the issuer superseded: it is left out. The events held waiting are offered again last.
    pub fn open(store: &dyn Store, log: &Log) -> Result<Self> {
        let mut held = Self::new();
        held.take_stored(stored(store, &[])?, log)?;
        held.offer_stored(store, log)?;
        Ok(held)
    }

    /// The same, read through the store: each registry is taken in again as [`Registries::open`]
    /// does, one at a time, and at most `limit` of them stay in memory. A registry not in
    /// memory is read back from the store and taken in again when it is asked for.
    pub fn open_through<S>(store: &S, log: &Log, limit: usize) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        let mut held = Self {
            registries: Cache::through(Reader::of(store), limit),
            ..Self::new()
        };
        let mut last = None;
        for id in store::names(store, EVENTS)? {
            let Some((registry, order)) = read_back_with_order(store, &id, log)? else {
                // A key whose first part names no record beneath it is not in its form: the store
                // was altered, as `open` finds.
                return err(format!("a stored registry event is under its registry and its place, and the one of {id} is not"));
            };
            last = last.max(Some(order));
            if let Some(registry) = registry {
                held.registries.insert(&id, registry);
                held.registries.trim(|_| false);
            }
        }
        held.order = last.map_or(0, |last| last + 1);
        held.offer_stored(store, log)?;
        Ok(held)
    }

    /// Takes in stored events, each at the place the store gives it. An event whose anchor the
    /// issuer's log has since superseded is left out, and so are those that follow from it: it
    /// held when it was stored, and a recovery undid it.
    fn take_stored(&mut self, events: Vec<(u64, Message)>, log: &Log) -> Result<()> {
        // The registries and credentials with an event left out.
        let mut undone = BTreeSet::new();
        // The issuer of each registry seen, held or left out.
        let mut issuers = BTreeMap::new();
        for (order, message) in events {
            let id = registry_of(&message.event)?;
            if message.event.ilk() == "vcp" {
                issuers.insert(
                    id.clone(),
                    said::text(&message.event.ked, "ii")?.to_string(),
                );
            }
            self.order = order;
            let said = message.event.said().to_string();
            let taken = self.take(&message, log).map_err(|f| f.error);
            match taken {
                Ok(()) if self.grew => {}
                // Anchored again after a recovery superseded its first anchor, it was stored again.
                Ok(())
                    if issuers
                        .get(&id)
                        .is_some_and(|issuer| superseded(log, issuer, &message)) => {}
                Ok(()) => return err(format!("the store holds the registry event {said} twice")),
                Err(_)
                    if undone.contains(&id)
                        || undone.contains(message.event.pre())
                        || issuers
                            .get(&id)
                            .is_some_and(|issuer| superseded(log, issuer, &message)) =>
                {
                    undone.insert(message.event.pre().to_string());
                }
                Err(e) => {
                    return err(format!(
                        "the store holds the registry event {said}, which does not hold: {}",
                        e.0
                    ))
                }
            }
        }
        self.fresh.clear();
        Ok(())
    }

    /// Offers the stored events held waiting again.
    fn offer_stored(&mut self, store: &dyn Store, log: &Log) -> Result<()> {
        for (_, value) in store.range(ESCROWS, &[])? {
            let _ = self.receive(crate::kel::stored_message(&value)?, log);
        }
        self.fresh.clear();
        Ok(())
    }
}
