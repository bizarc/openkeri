//! Routed messages: query, reply, prod, bare, exchange transaction inception
//! and exchange (`qry`, `rpy`, `pro`, `bar`, `xip`, `exn`). Each has a route,
//! a date and time, and a block of query parameters or of attributes. None
//! is a key event: it changes no key state, and it is believed only as far
//! as its signatures, checked against the key state of its signer.
//!
//! | version | type | fields, in order |
//! |---|---|---|
//! | 2 | `qry`, `pro` | `v t d i dt r rr q` |
//! | 2 | `rpy`, `bar` | `v t d i dt r a` |
//! | 2 | `xip` | `v t d u i ri dt r q a` |
//! | 2 | `exn` | `v t d i ri x p dt r q a` |
//! | 1 | `qry`, `pro` | `v t d dt r rr q` |
//! | 1 | `rpy`, `bar` | `v t d dt r a` |
//! | 1 | `exn` | `v t d i rp p dt r q a e` |
//!
//! The version 2 fields are those of the KERI specification's examples,
//! which carry the sender in `i`; the field lists in its text leave `i` out
//! of the first four. The version 1 fields are keripy's.
//!
//! Query, reply and exchange carry data that is public to a log. Prod and
//! bare carry data that a log seals, so a stream parser can send the two
//! classes to different routers by type alone ([`class`]).
//!
//! A message is built here as an [`Event`] and carries its signatures as a
//! [`Message`], so one stream reader serves every message type.

use std::borrow::Cow;
use std::collections::BTreeMap;

use serde_json::Value;

use crate::cesr::{self, IndexedSignature};
use crate::error::{err, Result};
use crate::event::{Endorsement, Event, Format, Message, Pathed};
use crate::kel::{KeyState, Log};
use crate::keys;
use crate::said::{self, Sad};
use crate::salt;
use crate::seal::Seal;
use crate::store::{self, Change, Persist, Saved, Store};

/// The two classes of routed message, which a parser keeps apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// Query, reply and exchange: data public to a log.
    Public,
    /// Prod and bare: data sealed in a log and otherwise confidential.
    Sealed,
}

/// The class of a message type, or nothing where the type is not a routed one.
pub fn class(ilk: &str) -> Option<Class> {
    match ilk {
        "qry" | "rpy" | "xip" | "exn" => Some(Class::Public),
        "pro" | "bar" => Some(Class::Sealed),
        _ => None,
    }
}

fn whole_primitive(text: &str) -> bool {
    matches!(cesr::Primitive::parse_text(text), Ok((_, used)) if used == text.len())
}

/// Holds the fields of a routed message to their forms. The field set and order are checked where
/// the message is read as an event.
pub(crate) fn well_formed(sad: &Sad, version: u8) -> Result<()> {
    let ilk = said::text(sad, "t")?;
    cesr::datetime(said::text(sad, "dt")?)?;
    for label in ["r", "rr"] {
        match sad.get(label) {
            None => {}
            Some(Value::String(route)) if !route.contains(char::is_whitespace) => {
                if version == 2 && label == "r" && route.is_empty() {
                    return err(format!("a '{ilk}' message has a route"));
                }
            }
            Some(_) => {
                return err(format!(
                    "the field '{label}' is a path, with '/' between its parts"
                ))
            }
        }
    }
    if let Some(q) = sad.get("q") {
        if !q.is_object() {
            return err(format!("the field 'q' of a '{ilk}' message is a field map"));
        }
    }
    match sad.get("a") {
        None | Some(Value::Object(_)) => {}
        Some(Value::Array(_)) if version == 1 => {}
        Some(_) => return err(format!("the field 'a' of a '{ilk}' message is a field map")),
    }
    for label in ["i", "ri"] {
        match sad.get(label) {
            None => {}
            Some(Value::String(aid)) if whole_primitive(aid) => {}
            // keripy's version 1 exchange may leave its sender empty.
            Some(Value::String(aid)) if version == 1 && aid.is_empty() => {}
            Some(_) => {
                return err(format!(
                    "the field '{label}' of a '{ilk}' message is an identifier"
                ))
            }
        }
    }
    if ilk == "xip" && !salt::is_nonce(said::text(sad, "u")?) {
        return err("the 'u' of an exchange inception is a nonce of 128 bits or more");
    }
    if ilk == "exn" && version == 2 {
        let (x, p) = (said::text(sad, "x")?, said::text(sad, "p")?);
        if x.is_empty() != p.is_empty() {
            return err(
                "an exchange message names its transaction and the message before it, or neither",
            );
        }
        if !x.is_empty() && !(whole_primitive(x) && whole_primitive(p)) {
            return err("the 'x' and 'p' of an exchange message are digests");
        }
    }
    Ok(())
}

fn text(value: &str) -> Value {
    Value::String(value.into())
}

fn build(format: Format, ilk: &str, fields: Vec<(&str, Value)>) -> Result<Event> {
    let mut all = vec![
        ("v", text(&format.version_string("KERI")?)),
        ("t", text(ilk)),
        ("d", text("")),
    ];
    all.extend(fields);
    crate::event::finish(all, &["d"])
}

/// What every routed message states: who sends it, when, and to which route. Version 1 writes no
/// sender in a query, reply, prod or bare.
#[derive(Debug, Clone, Copy)]
pub struct Heading<'a> {
    pub sender: &'a str,
    pub dt: &'a str,
    pub route: &'a str,
}

fn asking(
    ilk: &str,
    heading: Heading,
    return_route: &str,
    q: Sad,
    format: Format,
) -> Result<Event> {
    let mut fields = Vec::new();
    if format.version == 2 {
        fields.push(("i", text(heading.sender)));
    }
    fields.extend([
        ("dt", text(heading.dt)),
        ("r", text(heading.route)),
        ("rr", text(return_route)),
        ("q", Value::Object(q)),
    ]);
    build(format, ilk, fields)
}

fn telling(ilk: &str, heading: Heading, a: Sad, format: Format) -> Result<Event> {
    let mut fields = Vec::new();
    if format.version == 2 {
        fields.push(("i", text(heading.sender)));
    }
    fields.extend([
        ("dt", text(heading.dt)),
        ("r", text(heading.route)),
        ("a", Value::Object(a)),
    ]);
    build(format, ilk, fields)
}

/// A query: a request for data, answered by a reply sent to the return route.
pub fn query(heading: Heading, return_route: &str, q: Sad, format: Format) -> Result<Event> {
    asking("qry", heading, return_route, q, format)
}

/// A prod: a query for data that the source's log seals.
pub fn prod(heading: Heading, return_route: &str, q: Sad, format: Format) -> Result<Event> {
    asking("pro", heading, return_route, q, format)
}

/// A reply: data, unasked or in answer to a query.
pub fn reply(heading: Heading, a: Sad, format: Format) -> Result<Event> {
    telling("rpy", heading, a, format)
}

/// A bare: a reply whose data the source's log seals.
pub fn bare(heading: Heading, a: Sad, format: Format) -> Result<Event> {
    telling("bar", heading, a, format)
}

/// The message that opens an exchange transaction. `nonce` makes its digest, which names the
/// transaction, unique.
pub fn exchange_incept(
    heading: Heading,
    receiver: &str,
    nonce: &str,
    q: Sad,
    a: Sad,
    format: Format,
) -> Result<Event> {
    if format.version != 2 {
        return err("an exchange inception belongs to version 2 of the protocol");
    }
    build(
        format,
        "xip",
        vec![
            ("u", text(nonce)),
            ("i", text(heading.sender)),
            ("ri", text(receiver)),
            ("dt", text(heading.dt)),
            ("r", text(heading.route)),
            ("q", Value::Object(q)),
            ("a", Value::Object(a)),
        ],
    )
}

/// An exchange message. `within` names its transaction and the message before it in that
/// transaction; a message that belongs to none gives nothing. Version 1 has no transaction
/// identifier: the first of the two is not written, and `e` is written empty (see
/// [`exchange_with`]).
pub fn exchange(
    heading: Heading,
    receiver: &str,
    within: Option<(&str, &str)>,
    q: Sad,
    a: Sad,
    format: Format,
) -> Result<Event> {
    exchange_with(heading, receiver, within, q, a, Sad::new(), format)
}

/// An exchange message with keripy's version 1 block of embedded messages, `e`. Version 2 has no
/// such field, and an embedded message goes among the attributes.
pub fn exchange_with(
    heading: Heading,
    receiver: &str,
    within: Option<(&str, &str)>,
    q: Sad,
    a: Sad,
    e: Sad,
    format: Format,
) -> Result<Event> {
    let (x, p) = within.unwrap_or(("", ""));
    let mut fields = vec![("i", text(heading.sender))];
    if format.version == 2 {
        if !e.is_empty() {
            return err("a version 2 exchange message has no 'e' field");
        }
        fields.extend([("ri", text(receiver)), ("x", text(x)), ("p", text(p))]);
    } else {
        fields.extend([("rp", text(receiver)), ("p", text(p))]);
    }
    fields.extend([
        ("dt", text(heading.dt)),
        ("r", text(heading.route)),
        ("q", Value::Object(q)),
        ("a", Value::Object(a)),
    ]);
    if format.version != 2 {
        fields.push(("e", Value::Object(e)));
    }
    build(format, "exn", fields)
}

/// One identifier whose signatures on a message verify and meet its threshold, or whose log
/// seals the message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Author {
    pub pre: String,
    /// The establishment event whose keys signed: its sequence number and digest. Nothing for an
    /// identifier whose one key never rotates and which has no log.
    pub at: Option<(u128, String)>,
    /// Where the signer's log seals the message, in place of signatures: the sequence number of
    /// the sealing event and the place of the seal in it.
    pub anchored: Option<(u128, usize)>,
}

/// What came of checking a message's attachments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Checked {
    /// Who signed or sealed it. Never empty.
    By(Vec<Author>),
    /// It cannot be checked yet, for the reason given: a log it needs is not held, or does not
    /// reach the event named. The caller keeps the message and tries again.
    Waits(String),
}

fn at_establishment(
    log: &Log,
    pre: &str,
    at: &Option<(u128, String)>,
) -> Result<std::result::Result<KeyState, String>> {
    let Some(kel) = log.read(pre)? else {
        return Ok(Err(format!("the log of {pre} is not held")));
    };
    match at {
        None => {
            let latest = kel.state().map_or(0, |s| s.last_establishment);
            let state = kel.state_at(latest)?.map(Cow::into_owned);
            Ok(state.ok_or_else(|| format!("the log of {pre} is empty")))
        }
        Some((sn, said)) => match kel.state_at(*sn)? {
            None => Ok(Err(format!(
                "the log of {pre} does not reach sequence number {sn}"
            ))),
            Some(state) if state.said != *said || state.last_establishment != *sn => err(format!(
                "the signatures name an event of {pre} that is not the establishment event its log holds at sequence number {sn}"
            )),
            Some(state) => Ok(Ok(state.into_owned())),
        },
    }
}

/// The signatures in `signatures`, by the keys of `pre` at the establishment event named, over
/// `raw`: each must verify, and together they must meet the threshold of that event.
fn by_threshold(
    log: &Log,
    pre: &str,
    at: &Option<(u128, String)>,
    signatures: &[IndexedSignature],
    raw: &[u8],
) -> Result<std::result::Result<Author, String>> {
    let state = match at_establishment(log, pre, at)? {
        Ok(state) => state,
        Err(reason) => return Ok(Err(reason)),
    };
    let mut signed = Vec::new();
    for signature in signatures {
        let Some(key) = state.keys.get(signature.index as usize) else {
            return err(format!(
                "a signature names key {} and {pre} has {} keys",
                signature.index,
                state.keys.len()
            ));
        };
        if !keys::verify(key, raw, &signature.raw)? {
            return err(format!(
                "the signature by key {} of {pre} does not verify",
                signature.index
            ));
        }
        signed.push(signature.index);
    }
    if !state.threshold.satisfied_by(&signed) {
        return err(format!(
            "the signatures of {pre} do not meet the threshold of its establishment event at sequence number {}",
            state.sn
        ));
    }
    Ok(Ok(Author {
        pre: pre.into(),
        at: Some((state.sn, state.said.clone())),
        anchored: None,
    }))
}

fn check(
    raw: &[u8],
    sender: &str,
    signatures: &[IndexedSignature],
    receipts: &[(String, Vec<u8>)],
    endorsements: &[Endorsement],
    log: &Log,
) -> Result<Checked> {
    let mut authors = Vec::new();
    let mut waits = None;
    let mut take = |found: std::result::Result<Author, String>| match found {
        Ok(author) => authors.push(author),
        Err(reason) => waits = Some(reason),
    };
    if !signatures.is_empty() {
        if sender.is_empty() {
            return err(
                "signatures that name no signer are the sender's, and this message names no sender",
            );
        }
        take(by_threshold(log, sender, &None, signatures, raw)?);
    }
    for endorsement in endorsements {
        take(by_threshold(
            log,
            &endorsement.pre,
            &endorsement.at,
            &endorsement.signatures,
            raw,
        )?);
    }
    for (key, signature) in receipts {
        if keys::is_transferable(key)? {
            return err(format!(
                "the key {key} can rotate, so its signature needs a reference to its key state"
            ));
        }
        if !keys::verify(key, raw, signature)? {
            return err(format!("the signature by {key} does not verify"));
        }
        authors.push(Author {
            pre: key.clone(),
            at: None,
            anchored: None,
        });
    }
    match (authors.is_empty(), waits) {
        (_, Some(reason)) => Ok(Checked::Waits(reason)),
        (true, None) => err("the message has no signature that verifies, so it is dropped"),
        (false, None) => Ok(Checked::By(authors)),
    }
}

/// The sender of a message: its `i`, where it has one.
pub fn sender(event: &Event) -> &str {
    event.pre()
}

/// Checks the attachments of a message that is not a key event. Every signature must verify.
/// Signatures that come with a reference to an establishment event are held to the keys and the
/// threshold of that event; those that name only their signer, to its latest establishment
/// event; those with no reference at all are the sender's. A signature by a key that cannot
/// rotate stands alone. A seal source couple names the event of the sender's log that seals the
/// message's digest, and so does a seal source triple that names the sender's log. The event
/// seals the message where it anchors its digest, or an event of a log the digest names, as
/// the issuance of a credential in a registry of keripy's is. A message that names a sender
/// must be signed or sealed by it.
pub fn authenticate(message: &Message, log: &Log) -> Result<Checked> {
    let event = &message.event;
    let from = sender(event);
    let mut sealed = None;
    // The place may come as a couple, or, as keripy attaches it to a credential, as a triple
    // that also names the log, which is then the sender's.
    // With a registry, keripy's triple names the registry's record of the credential instead:
    // an event whose `i` is the message's digest. The place is then the event of the sender's
    // log that seals that record.
    let mut triple = None;
    for seal in &message.seals {
        triple = match seal {
            Seal::Event { i, s, d } if !from.is_empty() && i == from => Some((*s, d.clone())),
            Seal::Event { i, .. } if !from.is_empty() && i == event.said() => {
                let sn = match log.read(from)? {
                    Some(kel) => kel.find_seal(seal)?,
                    None => None,
                };
                match sn {
                    Some(sn) => log.event(from, sn)?.map(|e| (sn, e.said().to_string())),
                    None => None,
                }
            }
            _ => None,
        };
        if triple.is_some() {
            break;
        }
    }
    let names_record = |seal: &Seal| matches!(seal, Seal::Event { i, .. } if i == event.said());
    if triple.is_none() && message.seal_source.is_none() && !from.is_empty() {
        if let Some(Seal::Event { d, .. }) = message.seals.iter().find(|s| names_record(s)) {
            return Ok(Checked::Waits(format!(
                "the log of {from} does not seal the record {d} of the message yet"
            )));
        }
    }
    if let Some((sn, said)) = message.seal_source.clone().or(triple) {
        let (sn, said) = (&sn, &said);
        if from.is_empty() {
            return err(
                "a seal names an event of the sender's log, and this message names no sender",
            );
        }
        let Some(sealing) = log.event(from, *sn)? else {
            return Ok(Checked::Waits(format!(
                "the log of {from} does not reach sequence number {sn}"
            )));
        };
        // The event seals the message where it anchors the message's digest, or an event of
        // a log that the digest names: a registry's record of a credential is such a log.
        let digest = Seal::digest(event.said()).ok();
        let place = sealing.anchors().iter().position(|a| {
            let seal = Seal::of(a);
            seal == digest || matches!(&seal, Some(Seal::Event { i, .. }) if i == event.said())
        });
        match place {
            Some(place) if sealing.said() == said => {
                let kel = log.read(from)?;
                let state = match &kel {
                    Some(kel) => kel.state_at(*sn)?,
                    None => None,
                };
                let est = state.map_or(0, |s| s.last_establishment);
                let est_said = log
                    .event(from, est)?
                    .map(|e| e.said().to_string())
                    .unwrap_or_default();
                sealed = Some(Author {
                    pre: from.into(),
                    at: Some((est, est_said)),
                    anchored: Some((*sn, place)),
                });
            }
            _ => {
                return err(format!(
                    "the event of {from} at sequence number {sn} does not seal the message"
                ))
            }
        }
    }
    let signed = message.signatures.len() + message.receipts.len() + message.endorsements.len();
    let mut authors = match (signed, &sealed) {
        (0, Some(_)) => vec![],
        _ => match check(
            &event.raw,
            from,
            &message.signatures,
            &message.receipts,
            &message.endorsements,
            log,
        )? {
            Checked::By(authors) => authors,
            waits => return Ok(waits),
        },
    };
    authors.extend(sealed);
    if !from.is_empty() && !authors.iter().any(|a| a.pre == from) {
        return err(format!(
            "the message names {from} as its sender and is not signed or sealed by it"
        ));
    }
    Ok(Checked::By(authors))
}

/// Checks the signatures on one part of a message: what `pathed.path` points to.
pub fn authenticate_part(event: &Event, pathed: &Pathed, log: &Log) -> Result<Checked> {
    let part = pathed.part(event)?;
    let whole = Value::Object(event.ked.clone());
    // Signatures with no reference are by the sender the part itself names.
    let from = crate::path::resolve(&whole, &pathed.path)?
        .get("i")
        .and_then(Value::as_str)
        .unwrap_or("");
    check(
        &part,
        from,
        &pathed.signatures,
        &pathed.receipts,
        &pathed.endorsements,
        log,
    )
}

/// The sequence number of the event of `source`'s log that seals this data: the data holds its
/// own digest in `d`, and the log anchors a digest seal of it. Prod and bare messages are for
/// data of this kind.
pub fn sealed(data: &Sad, source: &str, log: &Log) -> Result<Option<u128>> {
    if !said::verify(data, &["d"]) {
        return err("the data does not hold its own digest in 'd'");
    }
    let seal = Seal::digest(said::text(data, "d")?)?;
    match log.read(source)? {
        Some(kel) => kel.find_seal(&seal),
        None => Ok(None),
    }
}

/// A block with each nested block that holds its own digest replaced by that digest. The digest
/// of each is checked first. A message built over the result commits to the nested blocks
/// without carrying them.
pub fn compact(block: &Sad) -> Result<Sad> {
    fn inner(value: &Value) -> Result<Value> {
        Ok(match value {
            Value::Object(map) => {
                let map: Sad = map
                    .iter()
                    .map(|(k, v)| Ok((k.clone(), inner(v)?)))
                    .collect::<Result<_>>()?;
                match map.get("d") {
                    Some(Value::String(d)) => {
                        if !said::verify(&map, &["d"]) {
                            return err(format!(
                                "a nested block holds the digest {d}, which is not its own"
                            ));
                        }
                        Value::String(d.clone())
                    }
                    _ => Value::Object(map),
                }
            }
            Value::Array(items) => Value::Array(items.iter().map(inner).collect::<Result<_>>()?),
            other => other.clone(),
        })
    }
    block
        .iter()
        .map(|(k, v)| Ok((k.clone(), inner(v)?)))
        .collect()
}

/// Whether `block` is the one a compact message names by `said`.
pub fn holds(block: &Sad, said: &str) -> bool {
    block.get("d").and_then(Value::as_str) == Some(said) && said::verify(block, &["d"])
}

/// The exchange transactions a party holds: each opened by an inception, each message after it
/// naming the transaction and the message before it.
#[derive(Debug, Default)]
pub struct Exchanges {
    held: BTreeMap<String, Vec<Event>>,
    /// The transaction each latest message belongs to, for version 1, which names only the
    /// message before.
    last: BTreeMap<String, String>,
    /// How many messages were kept, and those kept since the store was last told, each with its
    /// place among them.
    kept: u64,
    fresh: Vec<(u64, Vec<u8>)>,
}

impl Exchanges {
    pub fn new() -> Self {
        Self::default()
    }

    /// The messages of a transaction, in order.
    pub fn transaction(&self, x: &str) -> &[Event] {
        self.held.get(x).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Takes an exchange message. Its signatures are checked first. An inception opens a
    /// transaction named by its digest. A message that names a transaction must follow the
    /// latest message of it, and pass between the two parties of its inception. A message that
    /// names none stands alone and is not kept.
    pub fn accept(&mut self, message: &Message, log: &Log) -> Result<Checked> {
        let held: usize = self.held.values().map(Vec::len).sum();
        let checked = self.accept_in(message, log)?;
        if self.held.values().map(Vec::len).sum::<usize>() > held {
            self.fresh.push((self.kept, message.encode_bytes()?));
            self.kept += 1;
        }
        Ok(checked)
    }

    fn accept_in(&mut self, message: &Message, log: &Log) -> Result<Checked> {
        let event = &message.event;
        let checked = authenticate(message, log)?;
        if matches!(checked, Checked::Waits(_)) {
            return Ok(checked);
        }
        let field = |label: &str| event.ked.get(label).and_then(Value::as_str).unwrap_or("");
        let said = event.said().to_string();
        let v2 = event.format().version == 2;
        match event.ilk() {
            "xip" => {
                if self.held.contains_key(&said) {
                    return err("the transaction is already open");
                }
                self.last.insert(said.clone(), said.clone());
                self.held.insert(said, vec![event.clone()]);
            }
            "exn" => {
                let prior = field("p");
                let x = match (v2, prior) {
                    (true, _) => field("x").to_string(),
                    (false, "") => {
                        // keripy's version 1: a message with no prior may open a chain, once. The
                        // same message again would start its chain over, and each message of it
                        // could then be taken again.
                        if self.held.contains_key(&said) {
                            return err("the transaction is already open");
                        }
                        self.last.insert(said.clone(), said.clone());
                        self.held.insert(said, vec![event.clone()]);
                        return Ok(checked);
                    }
                    (false, prior) => match self.last.get(prior) {
                        Some(x) => x.clone(),
                        None => {
                            return err(format!(
                                "no transaction held ends with the message {prior}"
                            ))
                        }
                    },
                };
                if x.is_empty() {
                    return Ok(checked);
                }
                let Some(messages) = self.held.get_mut(&x) else {
                    return err(format!("the transaction {x} is not held"));
                };
                let latest = messages
                    .last()
                    .expect("a transaction has its first message");
                if latest.said() != prior {
                    return err(format!(
                        "the message follows {prior}, and the transaction's latest message is {}",
                        latest.said()
                    ));
                }
                if v2 {
                    let first = &messages[0];
                    let party = |label: &str| {
                        first
                            .ked
                            .get(label)
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string()
                    };
                    let parties = [party("i"), party("ri")];
                    let (from, to) = (field("i"), field("ri"));
                    if !(parties.iter().any(|p| p == from) && parties.iter().any(|p| p == to))
                        || from == to
                    {
                        return err(
                            "the message does not pass between the two parties of the transaction",
                        );
                    }
                }
                self.last.remove(prior);
                self.last.insert(said, x);
                messages.push(event.clone());
            }
            other => return err(format!("'{other}' is not an exchange message")),
        }
        Ok(checked)
    }
}

/// A block of embedded messages, as keripy's version 1 exchange carries in `e`: each message
/// under its label, then the block's own digest in `d`.
pub fn embed(parts: Vec<(&str, Value)>) -> Result<Sad> {
    let mut block: Sad = parts
        .into_iter()
        .map(|(label, value)| (label.to_string(), value))
        .collect();
    if block.is_empty() {
        return Ok(block);
    }
    block.insert("d".into(), Value::String(String::new()));
    said::saidify(&block, &["d"])
}

/// A message embedded in an exchange message under `label`, with the path to it: in `e` for
/// version 1, among the attributes for version 2.
pub fn embedded<'a>(event: &'a Event, label: &str) -> Option<(&'a Value, String)> {
    ["e", "a"].iter().find_map(|field| {
        let value = event.ked.get(*field)?.get(label)?;
        Some((value, format!("-{field}-{label}")))
    })
}

// ---- the store ----

/// The messages of a table of messages kept in the order they were accepted, each with its
/// place.
pub(crate) fn journal(store: &dyn Store, table: &str) -> Result<Vec<(u64, Message)>> {
    let mut out = Vec::new();
    for (key, value) in store.range(table, &[])? {
        let place = u64::try_from(store::number_of(&store::parts(&key)?[0])?)
            .map_err(|_| crate::Error("the place of a stored message is too large".into()))?;
        out.push((place, crate::kel::stored_message(&value)?));
    }
    Ok(out)
}

pub(crate) fn journal_changes(table: &str, fresh: Vec<(u64, Vec<u8>)>) -> Vec<Change> {
    fresh
        .into_iter()
        .map(|(place, bytes)| {
            Change::put(
                table,
                store::key(&[&store::number(u128::from(place))]),
                bytes,
            )
        })
        .collect()
}

const EXCHANGES: &str = "exchange.message";

impl Persist for Exchanges {
    /// Each message kept is one record under its place among those kept, as it arrived, with
    /// its signatures.
    fn changes(&mut self, _saved: &mut Saved) -> Result<Vec<Change>> {
        Ok(journal_changes(EXCHANGES, std::mem::take(&mut self.fresh)))
    }
}

impl Exchanges {
    /// The transactions a store holds. Each stored message is taken in again in the order it
    /// was kept: its signatures must verify against `log`, and it must follow its transaction
    /// as before. A message that does not is an error.
    pub fn open(store: &dyn Store, log: &Log) -> Result<Self> {
        let mut held = Self::new();
        for (place, message) in journal(store, EXCHANGES)? {
            let said = message.event.said().to_string();
            held.kept = place;
            let checked = held.accept(&message, log).map_err(|e| {
                crate::Error(format!(
                    "the store holds the exchange message {said}, which does not hold: {}",
                    e.0
                ))
            })?;
            if held.kept != place + 1 {
                return err(format!(
                    "the store holds the exchange message {said}, which is not kept again: {checked:?}"
                ));
            }
        }
        held.fresh.clear();
        Ok(held)
    }
}

const ESCROW: &str = "routed.escrow";

/// What became of a message that waited in an [`Escrow`].
#[derive(Debug, Clone, PartialEq)]
pub enum Released {
    /// Its attachments now check out: the message, and who signed or sealed it.
    Checked(Message, Vec<Author>),
    /// It can now be checked, and does not hold. It is dropped, with the reason.
    Refused(Message, String),
}

/// Messages that are not key events and cannot be checked yet: a reply, a query or an exchange
/// whose signer's log is not held, or does not reach the event the message names. A message
/// waits here, in the order it came, until the log catches up; then it is checked as it would
/// have been on arrival. The escrow has a limit, so a party cannot fill it with messages that
/// name logs that never come: at the limit the oldest message is dropped.
#[derive(Debug, Clone)]
pub struct Escrow {
    held: Vec<(u128, Message)>,
    next: u128,
    /// The most messages held. The oldest is dropped to make room.
    pub limit: usize,
}

impl Default for Escrow {
    fn default() -> Self {
        Self {
            held: Vec::new(),
            next: 0,
            limit: 10_000,
        }
    }
}

impl Escrow {
    pub fn new() -> Self {
        Self::default()
    }

    /// Checks a message's attachments, and keeps the message where they cannot be checked yet.
    /// A message that is already waiting is not kept twice. A message that does not hold is
    /// an error, and is not kept.
    pub fn offer(&mut self, message: Message, log: &Log) -> Result<Checked> {
        let checked = authenticate(&message, log)?;
        if matches!(checked, Checked::Waits(_)) && !self.held.iter().any(|(_, m)| *m == message) {
            if self.limit == 0 {
                return Ok(checked);
            }
            while self.held.len() >= self.limit {
                self.held.remove(0);
            }
            self.held.push((self.next, message));
            self.next += 1;
        }
        Ok(checked)
    }

    /// Checks every waiting message again, and gives those that no longer wait, in the order
    /// they came: checked, or refused. A message that still waits stays.
    pub fn retry(&mut self, log: &Log) -> Vec<Released> {
        let mut out = Vec::new();
        let mut still = Vec::new();
        for (place, message) in std::mem::take(&mut self.held) {
            match authenticate(&message, log) {
                Ok(Checked::Waits(_)) => still.push((place, message)),
                Ok(Checked::By(authors)) => out.push(Released::Checked(message, authors)),
                Err(e) => out.push(Released::Refused(message, e.0)),
            }
        }
        self.held = still;
        out
    }

    /// The messages that wait, in the order they came.
    pub fn waiting(&self) -> impl Iterator<Item = &Message> {
        self.held.iter().map(|(_, message)| message)
    }

    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// The escrow a store holds. Each message is read again, and nothing is believed: a
    /// message is checked when it is retried.
    pub fn open(store: &dyn Store) -> Result<Self> {
        let mut escrow = Self::new();
        for (key, value) in store.range(ESCROW, &[])? {
            let parts = store::parts(&key)?;
            let [place] = parts.as_slice() else {
                return err("a stored waiting message is not under its place");
            };
            let place = store::number_of(place)?;
            let [message] = <[Message; 1]>::try_from(Message::parse_bytes(&value)?)
                .or_else(|_| err("a stored waiting message is not one message"))?;
            escrow.next = escrow.next.max(place + 1);
            escrow.held.push((place, message));
        }
        Ok(escrow)
    }
}

impl Persist for Escrow {
    /// Each waiting message is one record under its place in the order of arrival.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let records = self
            .held
            .iter()
            .map(|(place, message)| {
                Ok((
                    store::key(&[&store::number(*place)]),
                    message.encode_bytes()?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(saved.diff(ESCROW, records))
    }
}
