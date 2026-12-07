//! Key events and the messages that carry them. An event is a JSON map in a
//! fixed field order, identified by its own digest (`d`). A message is the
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

use crate::cesr::{self, IndexedSignature};
use crate::error::{err, Result};
use crate::said::{self, Sad};
use crate::threshold::Threshold;

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub ked: Sad,
    /// The serialized event: what digests and signatures cover.
    pub raw: String,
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

/// The fields of each kind of event this crate reads, in the order they are written. An event with
/// another field, without one of these, or with them in another order is not that kind of event.
fn fields_of(ilk: &str) -> Option<&'static [&'static str]> {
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
        "vcp" => &["v", "t", "d", "i", "ii", "s", "c", "bt", "b", "n"],
        "iss" => &["v", "t", "d", "i", "s", "ri", "dt"],
        "rev" => &["v", "t", "d", "i", "s", "ri", "p", "dt"],
        _ => return None,
    })
}

impl Event {
    /// An event from its fields, which must already hold its size and digest.
    pub fn from_sad(ked: Sad) -> Result<Self> {
        let ilk = ked.get("t").and_then(Value::as_str).unwrap_or("");
        if let Some(fields) = fields_of(ilk) {
            if !ked.keys().map(String::as_str).eq(fields.iter().copied()) {
                return err(format!(
                    "the fields of a '{ilk}' event are {}, in that order, and this event has {}",
                    fields.join(" "),
                    ked.keys().map(String::as_str).collect::<Vec<_>>().join(" ")
                ));
            }
        }
        let (_, size) = said::parse_version(said::text(&ked, "v")?)?;
        let raw = said::serialize(&ked);
        if raw.len() != size {
            return err(format!(
                "the version string says {size} bytes and the event is {}",
                raw.len()
            ));
        }
        let is_receipt = ked.get("t").and_then(Value::as_str) == Some("rct");
        if !is_receipt && !said::verify(&ked, said_labels(&ked)) {
            return err("the event's digest is not the digest of the event");
        }
        Ok(Self { ked, raw })
    }

    /// An event from its serialized bytes. The bytes must be the compact form in which the digest was made.
    pub fn parse(raw: &str) -> Result<Self> {
        let ked: Sad = serde_json::from_str(raw)
            .or_else(|e| err(format!("the event is not a JSON map: {e}")))?;
        let event = Self::from_sad(ked)?;
        if event.raw != raw {
            return err("the event's bytes are not its compact serialization");
        }
        Ok(event)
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

    pub fn sn(&self) -> Result<u64> {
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
pub fn seal(pre: &str, sn: u64, said: &str) -> Value {
    json!({ "i": pre, "s": format!("{sn:x}"), "d": said })
}

fn finish(fields: Vec<(&str, Value)>, labels: &[&str]) -> Result<Event> {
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
        ("v", Value::String(said::version_string("KERI", 0))),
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
    pub sn: u64,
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
}

pub fn rotate(terms: &Rotation) -> Result<Event> {
    if terms.sn == 0 {
        return err("a rotation is not the first event");
    }
    let strings =
        |items: &[String]| -> Value { items.iter().cloned().map(Value::String).collect() };
    finish(
        vec![
            ("v", Value::String(said::version_string("KERI", 0))),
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
            ("a", Value::Array(terms.data.clone())),
        ],
        &["d"],
    )
}

pub fn interact(pre: &str, sn: u64, prior: &str, data: Vec<Value>) -> Result<Event> {
    if sn == 0 {
        return err("an interaction is not the first event");
    }
    finish(
        vec![
            ("v", Value::String(said::version_string("KERI", 0))),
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
pub fn receipt(pre: &str, sn: u64, said: &str) -> Result<Event> {
    let mut sad = Sad::new();
    for (k, v) in [
        ("v", said::version_string("KERI", 0)),
        ("t", "rct".into()),
        ("d", said.into()),
        ("i", pre.into()),
        ("s", format!("{sn:x}")),
    ] {
        sad.insert(k.into(), Value::String(v));
    }
    let size = said::serialize(&sad).len();
    sad.insert(
        "v".into(),
        Value::String(said::version_string("KERI", size)),
    );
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
    pub seal_source: Option<(u64, String)>,
}

impl Message {
    pub fn new(event: Event, signatures: Vec<IndexedSignature>) -> Self {
        Self {
            event,
            signatures,
            witness_signatures: vec![],
            receipts: vec![],
            seal_source: None,
        }
    }

    /// The message as text: the event, then each group of attachments under its counter.
    pub fn encode(&self) -> Result<String> {
        let mut out = self.event.raw.clone();
        if !self.signatures.is_empty() {
            out += &cesr::counter('A', self.signatures.len())?;
            for s in &self.signatures {
                out += &s.encode()?;
            }
        }
        if let Some((sn, said)) = &self.seal_source {
            out += &cesr::counter('G', 1)?;
            out += &cesr::number(*sn);
            out += said;
        }
        if !self.witness_signatures.is_empty() {
            out += &cesr::counter('B', self.witness_signatures.len())?;
            for s in &self.witness_signatures {
                out += &s.encode()?;
            }
        }
        if !self.receipts.is_empty() {
            out += &cesr::counter('C', self.receipts.len())?;
            for (key, signature) in &self.receipts {
                out += key;
                out += &cesr::encode(cesr::SIGNATURE, signature)?;
            }
        }
        Ok(out)
    }

    /// Every message in a stream of events and attachments.
    pub fn parse_stream(text: &str) -> Result<Vec<Message>> {
        let mut out = Vec::new();
        let mut rest = text.trim_end();
        while !rest.is_empty() {
            let (message, used) = Self::parse_one(rest)?;
            out.push(message);
            rest = &rest[used..];
        }
        Ok(out)
    }

    fn parse_one(text: &str) -> Result<(Message, usize)> {
        // The version string sits at a fixed place and states the event's size.
        let version = text
            .get(6..23)
            .filter(|_| text.starts_with("{\"v\":\""))
            .ok_or_else(|| crate::Error("the stream does not start with an event".into()))?;
        let (_, size) = said::parse_version(version)?;
        let raw = text
            .get(..size)
            .ok_or_else(|| crate::Error("the stream ends inside an event".into()))?;
        let mut message = Message::new(Event::parse(raw)?, vec![]);
        let mut at = size;
        let take = |at: &mut usize, n: usize| -> Result<&str> {
            let piece = text
                .get(*at..*at + n)
                .ok_or_else(|| crate::Error("the stream ends inside an attachment".into()))?;
            *at += n;
            Ok(piece)
        };
        while text[at..].starts_with('-') {
            let (letter, count) = cesr::parse_counter(&text[at..])?;
            at += 4;
            match letter {
                // A count of the four-character groups that follow: the groups themselves are read below.
                'V' => {}
                'A' | 'B' => {
                    for _ in 0..count {
                        let (signature, used) = IndexedSignature::parse(&text[at..])?;
                        at += used;
                        if letter == 'A' {
                            message.signatures.push(signature)
                        } else {
                            message.witness_signatures.push(signature)
                        }
                    }
                }
                'C' => {
                    for _ in 0..count {
                        let key = take(&mut at, 44)?.to_string();
                        cesr::decode(&key)?;
                        let signature = cesr::decode_as(cesr::SIGNATURE, take(&mut at, 88)?)?;
                        message.receipts.push((key, signature));
                    }
                }
                'G' => {
                    for _ in 0..count {
                        let sn = cesr::number_of(take(&mut at, 24)?)?;
                        let said = take(&mut at, 44)?.to_string();
                        cesr::decode_as(cesr::DIGEST, &said)?;
                        message.seal_source = Some((sn, said));
                    }
                }
                other => {
                    return err(format!(
                        "the attachment group '-{other}' is not one this crate reads"
                    ))
                }
            }
        }
        Ok((message, at))
    }
}
