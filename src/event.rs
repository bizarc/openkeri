//! Key events and the messages that carry them. An event is a field map in a
//! fixed field order, identified by its own digest (`d`). It is written in
//! version 1 of the protocol (`KERI10JSON...`) or version 2
//! (`KERICAACAAJSON...`), and in JSON, CBOR, MessagePack or, for version 2,
//! the CESR-native form. A version 2 rotation carries configuration traits
//! (`c`); nothing else differs in the fields. A message is the
//! event's bytes followed by its attachments: the controller's indexed
//! signatures, witness signatures, receipts from non-transferable
//! identifiers, and, for a delegated event, where the delegator anchored it.
//!
//! | `t` | event |
//! |---|---|
//! | `icp` | inception: the first keys, and a commitment to the next |
//! | `rot` | rotation: the committed keys take over, and commit to the next |
//! | `ixn` | interaction: anchors data, changes no keys |
//! | `dip`, `drt` | inception and rotation of a delegated identifier |
//! | `rct` | a receipt: names an event, carries no state |

use serde_json::{json, Value};

use crate::cesr::{self, IndexedSignature, Table};
use crate::error::{err, Result};
use crate::keys::Algorithm;
use crate::said::{self, Kind, Sad, Version};
use crate::seal::Seal;
use crate::stream::{Element, Frame, Group, Reader};
use crate::threshold::Threshold;

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub ked: Sad,
    /// The serialized event: what digests and signatures cover. JSON, or CBOR or MessagePack
    /// where the version string says so.
    pub raw: Vec<u8>,
}

/// The fields that hold an event's own digest: `d`, and `i` too where the identifier is that digest.
fn said_labels(ked: &Sad) -> &'static [&'static str] {
    let own = matches!(
        ked.get("t").and_then(Value::as_str),
        Some("icp" | "dip" | "vcp")
    );
    if own && ked.get("i").is_some() && ked.get("i") == ked.get("d") {
        &["d", "i"]
    } else {
        &["d"]
    }
}

/// The protocol version and the serialization a message is written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Format {
    /// 1 or 2.
    pub version: u8,
    pub kind: Kind,
}

impl Format {
    /// Version 1 in JSON: what keripy 1.x writes, and what this crate writes unless asked.
    pub const V1: Format = Format {
        version: 1,
        kind: Kind::Json,
    };

    /// Version 2 of the protocol, under version 2 of the code table, in the given kind.
    pub fn v2(kind: Kind) -> Self {
        Self { version: 2, kind }
    }

    /// The version string of a message in this format, before its size is known.
    pub fn version_string(self, protocol: &str) -> Result<String> {
        match self.version {
            1 if self.kind == Kind::Cesr => {
                err("the CESR-native form belongs to version 2 of the protocol")
            }
            1 => Version::v1(protocol, self.kind, 0).text(),
            2 => Version {
                protocol: protocol.into(),
                major: 2,
                minor: 0,
                genus: Some((2, 0)),
                kind: self.kind,
                size: 0,
            }
            .text(),
            other => err(format!(
                "version {other} of the protocol is not one this crate writes"
            )),
        }
    }

    /// The format a version string states.
    pub fn of(version: &Version) -> Result<Self> {
        match (version.major, version.genus) {
            (1, None) if version.kind != Kind::Cesr => Ok(Self {
                version: 1,
                kind: version.kind,
            }),
            (2, Some((2, _))) => Ok(Self::v2(version.kind)),
            _ => err(format!(
                "version {}.{} of the protocol in that form of version string is not one this crate reads: version 1 has the 17-character string, version 2 the 19-character one under code table version 2",
                version.major, version.minor
            )),
        }
    }
}

/// The fields of each kind of event this crate reads, in the order they are written. An event with
/// another field, without one of these, or with them in another order is not that kind of event.
fn fields_of(version: u8, ilk: &str) -> Option<&'static [&'static str]> {
    if version == 2 {
        return crate::native::keri_fields(ilk);
    }
    Some(match ilk {
        "icp" => &[
            "v", "t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a",
        ],
        "dip" => &[
            "v", "t", "d", "i", "s", "kt", "k", "nt", "n", "bt", "b", "c", "a", "di",
        ],
        "rot" | "drt" => &[
            "v", "t", "d", "i", "s", "p", "kt", "k", "nt", "n", "bt", "br", "ba", "a",
        ],
        "ixn" => &["v", "t", "d", "i", "s", "p", "a"],
        "rct" => &["v", "t", "d", "i", "s"],
        "qry" | "pro" => &["v", "t", "d", "dt", "r", "rr", "q"],
        "rpy" | "bar" => &["v", "t", "d", "dt", "r", "a"],
        "exn" => &["v", "t", "d", "i", "rp", "p", "dt", "r", "q", "a", "e"],
        "vcp" => &["v", "t", "d", "i", "ii", "s", "c", "bt", "b", "n"],
        "iss" => &["v", "t", "d", "i", "s", "ri", "dt"],
        "rev" => &["v", "t", "d", "i", "s", "ri", "p", "dt"],
        "vrt" => &["v", "t", "d", "i", "p", "s", "bt", "br", "ba"],
        "bis" => &["v", "t", "d", "i", "ii", "s", "ra", "dt"],
        "brv" => &["v", "t", "d", "i", "s", "p", "ra", "dt"],
        "iis" => &["v", "t", "d", "i", "vi", "s", "ri", "dt"],
        "irv" => &["v", "t", "d", "i", "vi", "s", "ri", "p", "dt"],
        "ibs" => &["v", "t", "d", "i", "vi", "ii", "s", "ra", "dt"],
        "ibr" => &["v", "t", "d", "i", "vi", "s", "p", "ra", "dt"],
        _ => return None,
    })
}

impl Event {
    /// An event from its fields, which must already hold its size and digest.
    pub fn from_sad(ked: Sad) -> Result<Self> {
        let ilk = ked.get("t").and_then(Value::as_str).unwrap_or("");
        let version = Version::parse(said::text(&ked, "v")?)?;
        let format = Format::of(&version)?;
        match fields_of(format.version, ilk) {
            Some(fields) => {
                if !ked.keys().map(String::as_str).eq(fields.iter().copied()) {
                    return err(format!(
                        "the fields of a version {} '{ilk}' event are {}, in that order, and this event has {}",
                        format.version,
                        fields.join(" "),
                        ked.keys().map(String::as_str).collect::<Vec<_>>().join(" ")
                    ));
                }
                // A sequence number has one form: lowercase hex without leading zeros, which is
                // what every other serialization of the event reads back as.
                if fields.contains(&"s") {
                    said::hex(&ked, "s")?;
                }
            }
            None if format.version == 2 => {
                return err(format!(
                    "a version 2 '{ilk}' message is not one this crate reads as an event"
                ))
            }
            None => {}
        }
        if !matches!(version.protocol.as_str(), "KERI" | "ACDC") {
            return err(format!(
                "'{}' is not the KERI or ACDC protocol",
                version.protocol
            ));
        }
        let raw = said::serialize_as(version.kind, &ked)?;
        if raw.len() != version.size {
            return err(format!(
                "the version string says {} bytes and the event is {}",
                version.size,
                raw.len()
            ));
        }
        if crate::native::is_routed(ilk) {
            crate::routed::well_formed(&ked, format.version)?;
        }
        let is_receipt = ked.get("t").and_then(Value::as_str) == Some("rct");
        if !is_receipt && !said::verify(&ked, said_labels(&ked)) {
            return err("the event's digest is not the digest of the event");
        }
        Ok(Self { ked, raw })
    }

    /// A message body lifted off a stream. A credential, a section message or an event of a
    /// registry of the specification is carried as it came, unread: it is not an event of a
    /// log, and [`crate::acdc`] or [`crate::registry`] reads and verifies it. Anything else is
    /// an event, held to its fields and its digest.
    pub fn body(kind: Kind, raw: &[u8]) -> Result<Self> {
        let ked = said::deserialize(kind, raw)?;
        if crate::acdc::is_credential_body(&ked) || crate::acdc::is_registry_body(&ked) {
            return Ok(Self {
                ked,
                raw: raw.to_vec(),
            });
        }
        Self::from_bytes(kind, raw)
    }

    /// An event from its serialized JSON. The text must be the compact form in which the digest was made.
    pub fn parse(raw: &str) -> Result<Self> {
        Self::from_bytes(Kind::Json, raw.as_bytes())
    }

    /// An event from its serialized bytes in the given kind. The bytes must be the ones the digest was made over.
    pub fn from_bytes(kind: Kind, raw: &[u8]) -> Result<Self> {
        let event = Self::from_sad(said::deserialize(kind, raw)?)?;
        if event.raw != raw {
            return err("the event's bytes are not its compact serialization");
        }
        if said::kind_of(&event.ked)? != kind {
            return err("the event's version string names another serialization kind");
        }
        Ok(event)
    }

    /// The protocol version and serialization the event is written in.
    pub fn format(&self) -> Format {
        Version::parse(said::text(&self.ked, "v").unwrap_or(""))
            .and_then(|v| Format::of(&v))
            .unwrap_or(Format::V1)
    }

    /// The same event serialized in another kind. Its digest changes with its bytes, and so does
    /// the identifier of an inception whose identifier is that digest.
    pub fn recast(&self, kind: Kind) -> Result<Self> {
        self.reformat(Format {
            version: self.format().version,
            kind,
        })
    }

    /// The same event in another protocol version or kind. A rotation gains an empty list of
    /// configuration traits on its way to version 2, and gives up an empty one on its way back; one
    /// that holds traits has no version 1 form. The digest changes with the bytes.
    pub fn reformat(&self, format: Format) -> Result<Self> {
        let ilk = self.ilk().to_string();
        let protocol = Version::parse(said::text(&self.ked, "v")?)?.protocol;
        let Some(fields) = fields_of(format.version, &ilk) else {
            return err(format!(
                "a '{ilk}' message has no version {} form in this crate",
                format.version
            ));
        };
        let mut ked = Sad::new();
        for field in fields {
            let value = match (*field, self.ked.get(*field)) {
                ("v", _) => Value::String(format.version_string(&protocol)?),
                (_, Some(held)) => held.clone(),
                ("c", None) => Value::Array(vec![]),
                (other, None) => return err(format!("the event has no '{other}' field")),
            };
            ked.insert((*field).to_string(), value);
        }
        if self
            .ked
            .get("c")
            .is_some_and(|c| !fields.contains(&"c") && c.as_array().is_some_and(|c| !c.is_empty()))
        {
            return err("a version 1 rotation holds no configuration traits");
        }
        if ilk == "rct" {
            let mut version = Version::parse(said::text(&ked, "v")?)?;
            version.size = said::bytes_of(&ked)?.len();
            ked.insert("v".into(), Value::String(version.text()?));
            return Self::from_sad(ked);
        }
        let labels = said_labels(&self.ked);
        let code = crate::digest::code_of(self.said()).unwrap_or(cesr::DIGEST);
        Self::from_sad(said::saidify_as(&ked, labels, code)?)
    }

    /// The event's bytes as text, which is the event itself when it is JSON.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.raw).into_owned()
    }

    pub fn ilk(&self) -> &str {
        self.ked.get("t").and_then(Value::as_str).unwrap_or("")
    }

    pub fn pre(&self) -> &str {
        self.ked.get("i").and_then(Value::as_str).unwrap_or("")
    }

    pub fn said(&self) -> &str {
        self.ked.get("d").and_then(Value::as_str).unwrap_or("")
    }

    pub fn sn(&self) -> Result<u128> {
        said::hex(&self.ked, "s")
    }

    /// The seals and other data the event anchors.
    pub fn anchors(&self) -> &[Value] {
        self.ked
            .get("a")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

/// A seal naming an event: its identifier, sequence number and digest.
pub fn seal(pre: &str, sn: u128, said: &str) -> Value {
    json!({ "i": pre, "s": format!("{sn:x}"), "d": said })
}

pub(crate) fn finish(fields: Vec<(&str, Value)>, labels: &[&str]) -> Result<Event> {
    let sad: Sad = fields
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    Event::from_sad(said::saidify(&sad, labels)?)
}

/// The terms of an inception event.
#[derive(Debug, Clone)]
pub struct Inception {
    /// The signing keys, as public key primitives.
    pub keys: Vec<String>,
    pub threshold: Threshold,
    /// Digests of the keys the first rotation will reveal. Empty abandons the identifier at once.
    pub next: Vec<String>,
    pub next_threshold: Threshold,
    pub witnesses: Vec<String>,
    /// How many witness receipts an event needs.
    pub witness_threshold: u64,
    /// Configuration traits, for example `EO` (establishment events only).
    pub config: Vec<String>,
    pub data: Vec<Value>,
    /// Whether the identifier is the event's digest. Otherwise it is the single key.
    pub self_addressing: bool,
    /// The delegator's identifier, for a delegated inception.
    pub delegator: Option<String>,
}

impl Inception {
    /// One key, one next key, no witnesses: the identifier is the event's digest.
    pub fn single(key: &str, next_digest: &str) -> Self {
        Self {
            keys: vec![key.to_string()],
            threshold: Threshold::Simple(1),
            next: vec![next_digest.to_string()],
            next_threshold: Threshold::Simple(1),
            witnesses: vec![],
            witness_threshold: 0,
            config: vec![],
            data: vec![],
            self_addressing: true,
            delegator: None,
        }
    }
}

pub fn incept(terms: &Inception) -> Result<Event> {
    incept_as(terms, Format::V1)
}

/// An inception in the given protocol version and kind.
pub fn incept_as(terms: &Inception, format: Format) -> Result<Event> {
    let delegated = terms.delegator.is_some();
    if terms.keys.is_empty() {
        return err("an inception needs at least one key");
    }
    let own_digest = terms.self_addressing || delegated;
    if !own_digest && terms.keys.len() != 1 {
        return err("an identifier that is its key has exactly one key");
    }
    let strings =
        |items: &[String]| -> Value { items.iter().cloned().map(Value::String).collect() };
    let mut fields = vec![
        ("v", Value::String(format.version_string("KERI")?)),
        (
            "t",
            Value::String(if delegated { "dip" } else { "icp" }.into()),
        ),
        ("d", Value::String(String::new())),
        (
            "i",
            Value::String(if own_digest {
                String::new()
            } else {
                terms.keys[0].clone()
            }),
        ),
        ("s", Value::String("0".into())),
        ("kt", terms.threshold.to_json()),
        ("k", strings(&terms.keys)),
        ("nt", terms.next_threshold.to_json()),
        ("n", strings(&terms.next)),
        (
            "bt",
            Value::String(format!("{:x}", terms.witness_threshold)),
        ),
        ("b", strings(&terms.witnesses)),
        ("c", strings(&terms.config)),
        ("a", Value::Array(terms.data.clone())),
    ];
    if let Some(delegator) = &terms.delegator {
        fields.push(("di", Value::String(delegator.clone())));
    }
    finish(fields, if own_digest { &["d", "i"] } else { &["d"] })
}

/// The terms of a rotation event.
#[derive(Debug, Clone)]
pub struct Rotation {
    pub pre: String,
    pub sn: u128,
    /// The digest of the event before this one.
    pub prior: String,
    /// The keys now revealed, which the prior establishment event committed to.
    pub keys: Vec<String>,
    pub threshold: Threshold,
    pub next: Vec<String>,
    pub next_threshold: Threshold,
    pub witness_threshold: u64,
    /// Witnesses removed and added.
    pub cuts: Vec<String>,
    pub adds: Vec<String>,
    pub data: Vec<Value>,
    pub delegated: bool,
    /// Configuration traits, which only a version 2 rotation holds.
    pub config: Vec<String>,
}

pub fn rotate(terms: &Rotation) -> Result<Event> {
    rotate_as(terms, Format::V1)
}

/// A rotation in the given protocol version and kind.
pub fn rotate_as(terms: &Rotation, format: Format) -> Result<Event> {
    if terms.sn == 0 {
        return err("a rotation is not the first event");
    }
    if format.version == 1 && !terms.config.is_empty() {
        return err("a version 1 rotation holds no configuration traits");
    }
    let strings =
        |items: &[String]| -> Value { items.iter().cloned().map(Value::String).collect() };
    let mut fields = vec![
        ("v", Value::String(format.version_string("KERI")?)),
        (
            "t",
            Value::String(if terms.delegated { "drt" } else { "rot" }.into()),
        ),
        ("d", Value::String(String::new())),
        ("i", Value::String(terms.pre.clone())),
        ("s", Value::String(format!("{:x}", terms.sn))),
        ("p", Value::String(terms.prior.clone())),
        ("kt", terms.threshold.to_json()),
        ("k", strings(&terms.keys)),
        ("nt", terms.next_threshold.to_json()),
        ("n", strings(&terms.next)),
        (
            "bt",
            Value::String(format!("{:x}", terms.witness_threshold)),
        ),
        ("br", strings(&terms.cuts)),
        ("ba", strings(&terms.adds)),
    ];
    if format.version == 2 {
        fields.push(("c", strings(&terms.config)));
    }
    fields.push(("a", Value::Array(terms.data.clone())));
    finish(fields, &["d"])
}

pub fn interact(pre: &str, sn: u128, prior: &str, data: Vec<Value>) -> Result<Event> {
    interact_as(pre, sn, prior, data, Format::V1)
}

/// An interaction in the given protocol version and kind.
pub fn interact_as(
    pre: &str,
    sn: u128,
    prior: &str,
    data: Vec<Value>,
    format: Format,
) -> Result<Event> {
    if sn == 0 {
        return err("an interaction is not the first event");
    }
    finish(
        vec![
            ("v", Value::String(format.version_string("KERI")?)),
            ("t", Value::String("ixn".into())),
            ("d", Value::String(String::new())),
            ("i", Value::String(pre.into())),
            ("s", Value::String(format!("{sn:x}"))),
            ("p", Value::String(prior.into())),
            ("a", Value::Array(data)),
        ],
        &["d"],
    )
}

/// A receipt of the event with this identifier, sequence number and digest.
pub fn receipt(pre: &str, sn: u128, said: &str) -> Result<Event> {
    receipt_as(pre, sn, said, Format::V1)
}

/// A receipt in the given protocol version and kind.
pub fn receipt_as(pre: &str, sn: u128, said: &str, format: Format) -> Result<Event> {
    let mut sad = Sad::new();
    for (k, v) in [
        ("v", format.version_string("KERI")?),
        ("t", "rct".into()),
        ("d", said.into()),
        ("i", pre.into()),
        ("s", format!("{sn:x}")),
    ] {
        sad.insert(k.into(), Value::String(v));
    }
    let mut version = Version::parse(said::text(&sad, "v")?)?;
    version.size = said::bytes_of(&sad)?.len();
    sad.insert("v".into(), Value::String(version.text()?));
    Event::from_sad(sad)
}

/// An event with its attachments.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub event: Event,
    /// The controller's signatures, each with its key's index.
    pub signatures: Vec<IndexedSignature>,
    /// Witness signatures, each with the witness's index in the witness list.
    pub witness_signatures: Vec<IndexedSignature>,
    /// Receipts by non-transferable identifiers: the key and its signature.
    pub receipts: Vec<(String, Vec<u8>)>,
    /// For a delegated event: the sequence number and digest of the delegator's anchoring event.
    /// On a receipt: the same, for the event the receipt names.
    pub seal_source: Option<(u128, String)>,
    /// Other seals attached, each under its count code.
    pub seals: Vec<Seal>,
    /// Signatures by identifiers that are neither the controller nor a witness, whose keys rotate.
    pub endorsements: Vec<Endorsement>,
    /// On a replayed event: the first-seen number the sender's log gave it, and when.
    pub first_seen: Option<(u128, String)>,
    /// Signatures on a part of the message, each set with the path to its part.
    pub pathed: Vec<Pathed>,
    /// Blinded blocks, and bound blinded blocks, that open blinded updates of the specification's
    /// registry: version 2's `-a` and `-b` groups. Whoever is given one reads the state it hides.
    pub blinded: Vec<crate::registry::Blinded>,
}

/// Signatures on the part of a message that a SAD path points to (`-P` pathed material). What is
/// signed is that part alone, serialized in the kind of the message that holds it, so the set
/// moves with its part: into an enclosing message by putting the part's new place before the
/// path ([`Pathed::under`]), and out again by taking it off.
#[derive(Debug, Clone, PartialEq)]
pub struct Pathed {
    pub path: String,
    pub signatures: Vec<IndexedSignature>,
    pub receipts: Vec<(String, Vec<u8>)>,
    pub endorsements: Vec<Endorsement>,
    /// What a part that is itself a message brings besides signatures, as a message forwarded
    /// inside another does: its witness signatures, its seal source, its other seals and its
    /// first-seen couple.
    pub witness_signatures: Vec<IndexedSignature>,
    pub seal_source: Option<(u128, String)>,
    pub seals: Vec<Seal>,
    pub first_seen: Option<(u128, String)>,
    /// What the part itself carries on its own parts, as a forwarded message that holds
    /// another does. Each path here starts at the part, not at the message that holds it.
    pub pathed: Vec<Pathed>,
}

impl Pathed {
    pub fn new(path: &str) -> Self {
        Self {
            path: path.into(),
            signatures: vec![],
            receipts: vec![],
            endorsements: vec![],
            witness_signatures: vec![],
            seal_source: None,
            seals: vec![],
            first_seen: None,
            pathed: vec![],
        }
    }

    /// The attachments of `message`, for the place `path` where its event sits in another.
    pub fn of(path: &str, message: &Message) -> Self {
        Self {
            path: path.into(),
            signatures: message.signatures.clone(),
            receipts: message.receipts.clone(),
            endorsements: message.endorsements.clone(),
            witness_signatures: message.witness_signatures.clone(),
            seal_source: message.seal_source.clone(),
            seals: message.seals.clone(),
            first_seen: message.first_seen.clone(),
            pathed: message.pathed.clone(),
        }
    }

    /// The part of `event` at the path as a message of its own, with these attachments. A part
    /// is read as a body lifted off a stream is ([`Event::body`]), so a credential or an event
    /// of a registry of the specification is carried in either version, as on its own.
    pub fn message(&self, event: &Event) -> Result<Message> {
        let mut message = Message::new(
            Event::body(said::kind_of(&event.ked)?, &self.part(event)?)?,
            vec![],
        );
        self.attach_to(&mut message);
        Ok(message)
    }

    fn attach_to(&self, message: &mut Message) {
        message.signatures = self.signatures.clone();
        message.receipts = self.receipts.clone();
        message.endorsements = self.endorsements.clone();
        message.witness_signatures = self.witness_signatures.clone();
        message.seal_source = self.seal_source.clone();
        message.seals = self.seals.clone();
        message.first_seen = self.first_seen.clone();
        message.pathed = self.pathed.clone();
    }

    /// The same signatures for a message that holds the signed one at `root`: only the path
    /// changes. `root` is itself a path, such as `-a-offer`.
    pub fn under(&self, root: &str) -> Self {
        let tail = self.path.trim_start_matches('-');
        let root = root.trim_end_matches('-');
        Self {
            path: match tail {
                "" if root.is_empty() => "-".into(),
                "" => root.into(),
                tail => format!("{root}-{tail}"),
            },
            ..self.clone()
        }
    }

    /// The bytes the signatures cover: the part of `event` at the path, in the event's kind.
    pub fn part(&self, event: &Event) -> Result<Vec<u8>> {
        let whole = Value::Object(event.ked.clone());
        let part = crate::path::resolve(&whole, &self.path)?;
        if self.path.trim_matches('-').is_empty() {
            return Ok(event.raw.clone());
        }
        said::serialize_value(said::kind_of(&event.ked)?, part)
    }
}

/// Signatures on an event by an identifier whose keys rotate: a validator, a watcher, or the
/// controller of another log. `at` names the establishment event of the signer whose keys signed;
/// without it they are the keys of the signer's latest establishment event.
#[derive(Debug, Clone, PartialEq)]
pub struct Endorsement {
    pub pre: String,
    pub at: Option<(u128, String)>,
    pub signatures: Vec<IndexedSignature>,
}

/// Keeps the first of each signature, receipt and endorsing signature, in order.
fn drop_repeats(
    signatures: &mut Vec<IndexedSignature>,
    witness_signatures: &mut Vec<IndexedSignature>,
    receipts: &mut Vec<(String, Vec<u8>)>,
    endorsements: &mut [Endorsement],
) {
    fn first_of_each(signatures: &mut Vec<IndexedSignature>) {
        let mut seen = std::collections::BTreeSet::new();
        signatures.retain(|s| seen.insert((s.index, s.ondex, s.algorithm as u8, s.raw.clone())));
    }
    first_of_each(signatures);
    first_of_each(witness_signatures);
    let mut seen = std::collections::BTreeSet::new();
    receipts.retain(|receipt| seen.insert(receipt.clone()));
    for endorsement in endorsements {
        first_of_each(&mut endorsement.signatures);
    }
}

impl Pathed {
    fn drop_repeats(&mut self) {
        drop_repeats(
            &mut self.signatures,
            &mut self.witness_signatures,
            &mut self.receipts,
            &mut self.endorsements,
        );
        for pathed in &mut self.pathed {
            pathed.drop_repeats();
        }
    }
}

impl Message {
    pub fn new(event: Event, signatures: Vec<IndexedSignature>) -> Self {
        Self {
            event,
            signatures,
            witness_signatures: vec![],
            receipts: vec![],
            seal_source: None,
            seals: vec![],
            endorsements: vec![],
            first_seen: None,
            pathed: vec![],
            blinded: vec![],
        }
    }

    /// The message as text: the event, then each group of attachments under its count code, from
    /// the version 1.00 table. The event must be JSON; [`Message::encode_bytes`] writes any kind.
    pub fn encode(&self) -> Result<String> {
        String::from_utf8(self.encode_bytes()?)
            .or_else(|_| err("the event is not JSON, so the message is bytes and not text"))
    }

    /// The message as bytes: the event, then its attachments in the text domain. The attachments
    /// of a version 1 event are under the version 1.00 count code table, where a count is of
    /// items; those of a version 2 event are under the version 2.00 table, where it is of quadlets.
    pub fn encode_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = self.event.raw.clone();
        bytes.extend_from_slice(self.attachments()?.as_bytes());
        Ok(bytes)
    }

    /// The message as one group of the version 2.00 table: a native message as it stands, any
    /// other enclosed as a primitive under `-H`, then its attachments. This is how a message
    /// sits inside a count code group.
    pub fn enclosed(&self) -> Result<String> {
        let body = match said::kind_of(&self.event.ked)? {
            Kind::Cesr => String::from_utf8_lossy(&self.event.raw).into_owned(),
            _ => {
                let held = cesr::Primitive::variable('B', &self.event.raw)?.text()?;
                format!("{}{held}", cesr::counter('H', held.len() / 4)?)
            }
        };
        Ok(format!("{body}{}", self.attachments()?))
    }

    /// The attachments alone, in the text domain.
    pub fn attachments(&self) -> Result<String> {
        let v2 = self.event.format().version == 2;
        let mut out = String::new();
        let mut group = |v1: char, v2_letter: char, items: usize, body: String| -> Result<()> {
            if items > 0 {
                out += &if v2 {
                    cesr::counter(v2_letter, body.len() / 4)?
                } else {
                    cesr::counter(v1, items)?
                };
                out += &body;
            }
            Ok(())
        };
        let signed = |signatures: &[IndexedSignature]| -> Result<String> {
            signatures.iter().map(IndexedSignature::encode).collect()
        };
        group('A', 'K', self.signatures.len(), signed(&self.signatures)?)?;
        if let Some((sn, said)) = &self.seal_source {
            group('G', 'S', 1, format!("{}{said}", cesr::number(*sn)))?;
        }
        group(
            'B',
            'L',
            self.witness_signatures.len(),
            signed(&self.witness_signatures)?,
        )?;
        let mut couples = String::new();
        for (key, signature) in &self.receipts {
            couples += key;
            let (algorithm, _) = Algorithm::of_key(key)?;
            couples += &cesr::encode(algorithm.signature_code(), signature)?;
        }
        group('C', 'M', self.receipts.len(), couples)?;
        // Endorsements: a group for each signer, its signatures in a group of their own inside.
        for last in [false, true] {
            let mut body = String::new();
            let mut count = 0;
            for endorsement in self.endorsements.iter().filter(|e| e.at.is_none() == last) {
                let signatures = signed(&endorsement.signatures)?;
                body += &endorsement.pre;
                if let Some((sn, said)) = &endorsement.at {
                    body += &cesr::number(*sn);
                    body += said;
                }
                body += &if v2 {
                    cesr::counter('K', signatures.len() / 4)?
                } else {
                    cesr::counter('A', endorsement.signatures.len())?
                };
                body += &signatures;
                count += 1;
            }
            if last {
                group('H', 'Y', count, body)?;
            } else {
                group('F', 'X', count, body)?;
            }
        }
        // Seals, a group for each kind. The version 1.00 table has a code for event seals alone.
        for letter in ['Q', 'R', 'S', 'T', 'U', 'V', 'W'] {
            let of_kind: Vec<&Seal> = self.seals.iter().filter(|s| s.letter() == letter).collect();
            if of_kind.is_empty() {
                continue;
            }
            let v1 = match letter {
                'S' => 'G',
                'T' => 'I',
                _ if v2 => letter,
                _ => {
                    return err(format!(
                        "the version 1.00 count code table has no code for the seal '-{letter}'"
                    ))
                }
            };
            let body: String = of_kind.iter().map(|s| s.primitives()).collect();
            group(v1, letter, of_kind.len(), body)?;
        }
        if let Some((number, when)) = &self.first_seen {
            let body = format!("{}{}", cesr::number(*number), cesr::datetime(when)?);
            group('E', 'O', 1, body)?;
        }
        for pathed in &self.pathed {
            let mut inner = Message::new(self.event.clone(), vec![]);
            pathed.attach_to(&mut inner);
            let body = format!(
                "{}{}",
                crate::path::encode(&pathed.path)?,
                inner.attachments()?
            );
            // Both tables count this group in quadlets.
            group('L', 'P', body.len() / 4, body)?;
        }
        if !self.blinded.is_empty() && !v2 {
            return err("the version 1.00 count code table has no code for blinded blocks");
        }
        for bound in [false, true] {
            let of_kind: Vec<crate::registry::Blinded> = self
                .blinded
                .iter()
                .filter(|b| b.bound.is_some() == bound)
                .cloned()
                .collect();
            if !of_kind.is_empty() {
                out += &crate::registry::Blinded::attach(&of_kind)?;
            }
        }
        Ok(out)
    }

    /// Every message in a stream of JSON events and attachments.
    pub fn parse_stream(text: &str) -> Result<Vec<Message>> {
        Self::parse_bytes(text.as_bytes())
    }

    /// Every message in a stream: events in JSON, CBOR, MessagePack or the CESR-native form, each
    /// followed by its attachments in text or in binary, under either count code table.
    pub fn parse_bytes(bytes: &[u8]) -> Result<Vec<Message>> {
        let mut out: Vec<Message> = Vec::new();
        let mut reader = Reader::new(bytes);
        while let Some(frame) = reader.next_frame()? {
            match frame {
                Frame::Message(body) => out.push(Message::new(
                    Event::body(body.version.kind, &body.bytes)?,
                    vec![],
                )),
                Frame::GenusVersion(_) => {}
                Frame::Group(group)
                    if group.table == Table::V2 && matches!(group.counter.letter(), 'F' | 'G') =>
                {
                    out.push(Message::new(
                        Event::body(Kind::Cesr, group.to_text()?.as_bytes())?,
                        vec![],
                    ))
                }
                Frame::Group(group)
                    if matches!(
                        (group.table, group.counter.letter()),
                        (Table::V2, 'H') | (Table::V1, 'W')
                    ) =>
                {
                    let [Element::Primitive(held)] = &group.elements()?[..] else {
                        return err("an enclosed message is one primitive that holds its bytes");
                    };
                    match Reader::new(&held.raw).next_frame()? {
                        Some(Frame::Message(body)) if body.bytes.len() == held.raw.len() => out
                            .push(Message::new(
                                Event::body(body.version.kind, &body.bytes)?,
                                vec![],
                            )),
                        _ => return err("the enclosed primitive does not hold one whole message"),
                    }
                }
                Frame::Group(group) => match out.last_mut() {
                    Some(message) => message.attach(&group)?,
                    None => {
                        return err("the stream starts with attachments and no event before them")
                    }
                },
            }
        }
        for message in &mut out {
            message.drop_repeats();
        }
        Ok(out)
    }

    /// Drops each signature, receipt and endorsing signature that repeats one the message
    /// already holds. A repeat adds nothing to what is signed, and every one would be verified
    /// again: a stream of one signature copied to its end would cost a verification for each
    /// copy.
    fn drop_repeats(&mut self) {
        drop_repeats(
            &mut self.signatures,
            &mut self.witness_signatures,
            &mut self.receipts,
            &mut self.endorsements,
        );
        for pathed in &mut self.pathed {
            pathed.drop_repeats();
        }
    }

    /// Adds signatures by an endorser, beside any it already has under the same event of its log.
    pub fn endorse(
        &mut self,
        pre: String,
        at: Option<(u128, String)>,
        signatures: Vec<IndexedSignature>,
    ) {
        match self
            .endorsements
            .iter_mut()
            .find(|e| e.pre == pre && e.at == at)
        {
            Some(held) => {
                for signature in signatures {
                    if !held.signatures.iter().any(|s| s.index == signature.index) {
                        held.signatures.push(signature);
                    }
                }
            }
            None => self.endorsements.push(Endorsement {
                pre,
                at,
                signatures,
            }),
        }
    }

    /// Takes in one group of attachments. The same four kinds are read under the letters of either
    /// table, and a group of attachments is read through to the groups inside it.
    fn attach(&mut self, group: &Group) -> Result<()> {
        let letter = group.counter.letter();
        let primitives = |per: usize| -> Result<Vec<Vec<cesr::Primitive>>> {
            let flat: Vec<cesr::Primitive> = group
                .elements()?
                .into_iter()
                .map(|e| match e {
                    Element::Primitive(p) => Ok(p),
                    _ => err(format!(
                        "the group '{}' holds something that is not a primitive",
                        group.counter.code
                    )),
                })
                .collect::<Result<_>>()?;
            if !flat.len().is_multiple_of(per) {
                return err(format!(
                    "the group '{}' does not hold whole items",
                    group.counter.code
                ));
            }
            Ok(flat.chunks(per).map(<[_]>::to_vec).collect())
        };
        match (group.table, letter) {
            (Table::V1, 'A' | 'B') | (Table::V2, 'K' | 'L') => {
                for element in group.elements()? {
                    let Element::Indexed(indexed) = element else {
                        unreachable!("a group of indexed signatures holds nothing else")
                    };
                    let signature = IndexedSignature::from_indexed(indexed)?;
                    if matches!(letter, 'A' | 'K') {
                        self.signatures.push(signature)
                    } else {
                        self.witness_signatures.push(signature)
                    }
                }
            }
            (Table::V1, 'C') | (Table::V2, 'M') => {
                for item in primitives(2)? {
                    let key = item[0].text()?;
                    let code = Algorithm::of_key(&key)?.0.signature_code();
                    if item[1].code != code {
                        return err(format!(
                            "expected a '{code}' primitive, found '{}'",
                            item[1].code
                        ));
                    }
                    self.receipts.push((key, item[1].raw.clone()));
                }
            }
            (Table::V1, 'G') | (Table::V2, 'S') => {
                for seal in Seal::from_primitives('S', &primitives(2)?.concat())? {
                    let Seal::Source { s, d } = seal else {
                        unreachable!("a source couple reads as a source seal")
                    };
                    // The first couple is the source of the event; any more are seals beside it.
                    if self.seal_source.is_none() {
                        self.seal_source = Some((s, d));
                    } else {
                        self.seals.push(Seal::Source { s, d });
                    }
                }
            }
            (Table::V1, 'I') | (Table::V2, 'T') => {
                self.seals
                    .extend(Seal::from_primitives('T', &primitives(3)?.concat())?);
            }
            (Table::V2, 'Q' | 'R' | 'U' | 'V' | 'W') => {
                self.seals
                    .extend(Seal::from_primitives(letter, &primitives(1)?.concat())?);
            }
            (Table::V1, 'E') | (Table::V2, 'O') => {
                for item in primitives(2)? {
                    let number = cesr::number_of(&item[0].text()?)?;
                    self.first_seen = Some((number, cesr::datetime_of(&item[1].text()?)?));
                }
            }
            (Table::V1, 'D') | (Table::V2, 'N') => {
                let elements = group.elements()?;
                if !elements.len().is_multiple_of(4) {
                    return err("the receipt quadruples are not whole");
                }
                for item in elements.chunks(4) {
                    let (
                        Element::Primitive(pre),
                        Element::Primitive(sn),
                        Element::Primitive(said),
                        Element::Indexed(signature),
                    ) = (&item[0], &item[1], &item[2], &item[3])
                    else {
                        return err("a receipt quadruple is an identifier, a sequence number, a digest and an indexed signature");
                    };
                    let at = (cesr::number_of(&sn.text()?)?, said.text()?);
                    self.endorse(
                        pre.text()?,
                        Some(at),
                        vec![IndexedSignature::from_indexed(signature.clone())?],
                    );
                }
            }
            (Table::V1, 'F' | 'H') | (Table::V2, 'X' | 'Y') => {
                let last = matches!(letter, 'H' | 'Y');
                let lead = if last { 1 } else { 3 };
                let elements = group.elements()?;
                if !elements.len().is_multiple_of(lead + 1) {
                    return err("the signature groups are not whole");
                }
                for item in elements.chunks(lead + 1) {
                    let text = |e: &Element| match e {
                        Element::Primitive(p) => p.text(),
                        _ => err("a signature group starts with primitives"),
                    };
                    let at = match last {
                        true => None,
                        false => Some((cesr::number_of(&text(&item[1])?)?, text(&item[2])?)),
                    };
                    let Element::Group(inner) = &item[lead] else {
                        return err("a signature group ends with a group of indexed signatures");
                    };
                    if !matches!(
                        (inner.table, inner.counter.letter()),
                        (Table::V1, 'A') | (Table::V2, 'K')
                    ) {
                        return err(
                            "a signature group ends with a group of controller indexed signatures",
                        );
                    }
                    let mut signatures = Vec::new();
                    for element in inner.elements()? {
                        let Element::Indexed(indexed) = element else {
                            unreachable!("a group of indexed signatures holds nothing else")
                        };
                        signatures.push(IndexedSignature::from_indexed(indexed)?);
                    }
                    self.endorse(text(&item[0])?, at, signatures);
                }
            }
            (Table::V1, 'L') | (Table::V2, 'P') => {
                let mut elements = group.elements()?.into_iter();
                let Some(Element::Primitive(path)) = elements.next() else {
                    return err("pathed material starts with its path");
                };
                let path = path.as_base64_text()?;
                crate::path::resolve(&Value::Object(self.event.ked.clone()), &path)?;
                // A part that is a message of its own may bring pathed material for its own
                // parts; those paths start at the part.
                let part = Pathed::new(&path).message(&self.event).ok();
                let whole = part.is_some();
                let mut inner =
                    Message::new(part.map_or_else(|| self.event.clone(), |m| m.event), vec![]);
                for element in elements {
                    match element {
                        Element::Group(held) => inner.attach(&held)?,
                        _ => {
                            return err("pathed material holds groups of signatures after its path")
                        }
                    }
                }
                if !whole && !inner.pathed.is_empty() {
                    return err(
                        "pathed material holds pathed material only for a part that is a message",
                    );
                }
                self.pathed.push(Pathed {
                    path,
                    signatures: inner.signatures,
                    receipts: inner.receipts,
                    endorsements: inner.endorsements,
                    witness_signatures: inner.witness_signatures,
                    seal_source: inner.seal_source,
                    seals: inner.seals,
                    first_seen: inner.first_seen,
                    pathed: inner.pathed,
                });
            }
            (Table::V2, 'a' | 'b') => {
                self.blinded
                    .extend(crate::registry::Blinded::read(&group.to_text()?)?);
            }
            (Table::V1, 'V') | (Table::V2, 'C') => {
                for element in group.elements()? {
                    match element {
                        Element::Group(inner) => self.attach(&inner)?,
                        Element::GenusVersion(_) => {}
                        _ => {
                            return err(format!(
                                "the attachments group '{}' holds something that is not a group",
                                group.counter.code
                            ))
                        }
                    }
                }
            }
            _ => {
                return err(format!(
                    "the attachment group '{}' ({}) is framed, and this crate does not act on it",
                    group.counter.code,
                    group.name().unwrap_or("not in the table")
                ))
            }
        }
        Ok(())
    }
}
