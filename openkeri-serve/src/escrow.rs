//! What a service holds waiting, listed and dropped on the operator's word.
//!
//! A message that cannot be accepted yet waits in escrow: an event that came before the one
//! it follows, one with too few signatures or receipts so far, a registry event whose anchor
//! is not held. Nothing in escrow was accepted, so dropping it undoes no event: the sender
//! sends it again, and it is checked again as it was the first time.

use openkeri::event::Message;
use openkeri::kel::{Escrow, Log, Source};
use openkeri::observer::Observer;
use openkeri::registrar::Registrar;
use openkeri::store::{Change, Persist, Saved, Stored};
use openkeri::watch::Watcher;
use openkeri::witness::Witness;
use openkeri::{registry, tel, Error, Result};
use openkeri_store::File;
use serde_json::{json, Value};

use crate::Config;

/// One message a service holds waiting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// Which escrow holds it: `key` for a key event or a receipt, `registry` for an event of
    /// a credential registry.
    pub escrow: String,
    /// What it waits for.
    pub why: String,
    /// The identifier of the event (`i`); for an event of a registry of the specification,
    /// its registry.
    pub identifier: String,
    /// The event's sequence number.
    pub number: u128,
    /// The event's type (`t`).
    pub kind: String,
    /// The event's digest (`d`).
    pub digest: String,
    /// For a key event: `local` or `remote`, where it came from.
    pub from: Option<String>,
}

fn key_why(reason: Escrow) -> &'static str {
    match reason {
        Escrow::OutOfOrder => "the event before it",
        Escrow::PartlySigned => "signatures",
        Escrow::PartlyWitnessed => "witness receipts",
        Escrow::Delegation => "the delegator's anchor",
        Escrow::Receipt => "the event it receipts",
        Escrow::Endorsement => "the endorser's log",
        Escrow::Misfit => "the same event from a local source",
    }
}

fn registry_why(wait: tel::Wait) -> &'static str {
    match wait {
        tel::Wait::Anchor => "the issuer's anchor",
        tel::Wait::Backers => "backers' signatures",
        tel::Wait::Registry => "its registry",
        tel::Wait::Prior => "the event before it",
    }
}

fn of_message(escrow: &str, why: &str, message: &Message, from: Option<Source>) -> Waiting {
    Waiting {
        escrow: escrow.into(),
        why: why.into(),
        identifier: message.event.pre().into(),
        number: message.event.sn().unwrap_or(0),
        kind: message.event.ilk().into(),
        digest: message.event.said().into(),
        from: from.map(|source| match source {
            Source::Local => "local".to_string(),
            Source::Remote => "remote".to_string(),
        }),
    }
}

fn of_transaction(wait: tel::Wait, event: &registry::Transaction) -> Waiting {
    Waiting {
        escrow: "registry".into(),
        why: registry_why(wait).into(),
        identifier: event.registry().into(),
        number: event.sn(),
        kind: event.ilk().into(),
        digest: event.said().into(),
        from: None,
    }
}

/// A party of a service, as far as it holds messages waiting.
pub(crate) trait Holds {
    fn key(&mut self) -> &mut Log;
    /// Its registries of keripy's kind.
    fn tel(&mut self) -> Option<&mut tel::Registries> {
        None
    }
    /// Its registries of the specification.
    fn registries(&mut self) -> Option<&mut registry::Registries> {
        None
    }
}

impl Holds for Witness {
    fn key(&mut self) -> &mut Log {
        &mut self.log
    }
    fn tel(&mut self) -> Option<&mut tel::Registries> {
        Some(&mut self.tel)
    }
}

impl Holds for Watcher {
    fn key(&mut self) -> &mut Log {
        &mut self.log
    }
}

impl Holds for Registrar {
    fn key(&mut self) -> &mut Log {
        &mut self.log
    }
}

impl Holds for Observer {
    fn key(&mut self) -> &mut Log {
        &mut self.log
    }
    fn tel(&mut self) -> Option<&mut tel::Registries> {
        Some(&mut self.tel)
    }
    fn registries(&mut self) -> Option<&mut registry::Registries> {
        Some(&mut self.registries)
    }
}

/// What every kind of service holds in a store, where no service runs on it: the logs, and
/// the registries taken in again against them.
struct Parts {
    log: Log,
    tel: tel::Registries,
    registries: registry::Registries,
}

impl Parts {
    fn open(file: &File, cache: Option<usize>) -> Result<Self> {
        let (log, tel, registries);
        match cache {
            Some(limit) => {
                log = Log::open_through(file, limit)?;
                tel = tel::Registries::open_through(file, &log, limit)?;
                registries = registry::Registries::open_through(file, &log, limit)?;
            }
            None => {
                log = Log::open(file)?;
                tel = tel::Registries::open(file, &log)?;
                registries = registry::Registries::open(file, &log)?;
            }
        }
        Ok(Self {
            log,
            tel,
            registries,
        })
    }
}

impl Persist for Parts {
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let mut changes = self.log.changes(saved)?;
        changes.extend(self.tel.changes(saved)?);
        changes.extend(self.registries.changes(saved)?);
        Ok(changes)
    }
}

impl Holds for Parts {
    fn key(&mut self) -> &mut Log {
        &mut self.log
    }
    fn tel(&mut self) -> Option<&mut tel::Registries> {
        Some(&mut self.tel)
    }
    fn registries(&mut self) -> Option<&mut registry::Registries> {
        Some(&mut self.registries)
    }
}

/// Whether a message is one the operator asked about: every one, or those of one identifier.
fn asked(of: Option<&str>, waiting: &Waiting) -> bool {
    of.is_none_or(|of| waiting.identifier == of)
}

fn held(party: &mut impl Holds, of: Option<&str>) -> Vec<Waiting> {
    let mut all: Vec<Waiting> = party
        .key()
        .escrowed()
        .iter()
        .map(|held| {
            of_message(
                "key",
                key_why(held.reason),
                &held.message,
                Some(held.source),
            )
        })
        .collect();
    if let Some(tel) = party.tel() {
        all.extend(
            tel.escrowed()
                .map(|(wait, message)| of_message("registry", registry_why(wait), message, None)),
        );
    }
    if let Some(registries) = party.registries() {
        all.extend(
            registries
                .escrowed()
                .map(|(wait, event)| of_transaction(wait, event)),
        );
    }
    all.retain(|waiting| asked(of, waiting));
    all
}

fn dropped(party: &mut impl Holds, of: Option<&str>) -> usize {
    let mut gone = 0;
    let mut keep = |waiting: Waiting| {
        let goes = asked(of, &waiting);
        gone += usize::from(goes);
        !goes
    };
    party.key().retain_escrowed(|held| {
        keep(of_message(
            "key",
            key_why(held.reason),
            &held.message,
            Some(held.source),
        ))
    });
    if let Some(tel) = party.tel() {
        tel.retain_escrowed(|wait, message| {
            keep(of_message("registry", registry_why(wait), message, None))
        });
    }
    if let Some(registries) = party.registries() {
        registries.retain_escrowed(|wait, event| keep(of_transaction(wait, event)));
    }
    gone
}

/// Whether a request of the operator's is about the escrow.
pub(crate) fn is_asked(request: &Value) -> bool {
    !request["escrow"].is_null()
}

/// What a party answers to a request about its escrow: `{"escrow": "list"}` or
/// `{"escrow": "clear"}`, each with `of` for the messages of one identifier.
pub(crate) fn answer(party: &mut impl Holds, request: &Value) -> Result<Value> {
    let of = match &request["of"] {
        Value::Null => None,
        Value::String(of) => Some(of.as_str()),
        _ => return Err(Error("'of' is an identifier".into())),
    };
    match request["escrow"].as_str() {
        Some("list") => {
            let waiting: Vec<Value> = held(party, of)
                .into_iter()
                .map(|w| {
                    json!({
                        "escrow": w.escrow, "why": w.why, "identifier": w.identifier,
                        "number": w.number.to_string(), "type": w.kind, "digest": w.digest,
                        "from": w.from,
                    })
                })
                .collect();
            Ok(json!({ "waiting": waiting }))
        }
        Some("clear") => Ok(json!({ "cleared": dropped(party, of) })),
        _ => Err(Error("the request is not one this version knows".into())),
    }
}

/// Answers a request about the escrow of a store no service runs on. The store is taken up
/// as a service takes it up at its start, which offers each waiting message again first.
pub(crate) fn stopped(config: &Config, request: &Value) -> Result<Value> {
    let file = match &config.known {
        Some(known) => File::open_at(&config.store, known)?,
        None => File::open(&config.store)?,
    };
    let cache = config.cache;
    let mut stored = Stored::open(file, |file| Parts::open(file, cache))?;
    let answer = answer(stored.held_mut(), request)?;
    stored.flush()?;
    Ok(answer)
}

fn unread() -> Error {
    Error("the service's answer was not read".into())
}

/// The messages the service of `config` holds waiting, in the order they came in each escrow:
/// every one, or with `of` those of one identifier. The service that runs on the store gives
/// them; where none runs, the store is opened here.
pub fn escrowed(config: &Config, of: Option<&str>) -> Result<Vec<Waiting>> {
    let answer = crate::control::asked(config, &json!({"escrow": "list", "of": of}))?;
    let text = |value: &Value| Ok::<_, Error>(value.as_str().ok_or_else(unread)?.to_string());
    answer["waiting"]
        .as_array()
        .ok_or_else(unread)?
        .iter()
        .map(|w| {
            Ok(Waiting {
                escrow: text(&w["escrow"])?,
                why: text(&w["why"])?,
                identifier: text(&w["identifier"])?,
                number: text(&w["number"])?.parse().map_err(|_| unread())?,
                kind: text(&w["type"])?,
                digest: text(&w["digest"])?,
                from: w["from"].as_str().map(String::from),
            })
        })
        .collect()
}

/// Drops the messages the service of `config` holds waiting, every one or with `of` those of
/// one identifier, and gives how many went. Nothing that was accepted goes. The service that
/// runs on the store drops them, without stopping; where none runs, the store is opened here.
pub fn clear_escrow(config: &Config, of: Option<&str>) -> Result<usize> {
    let answer = crate::control::asked(config, &json!({"escrow": "clear", "of": of}))?;
    answer["cleared"]
        .as_u64()
        .map(|n| n as usize)
        .ok_or_else(unread)
}
