//! The registry of the ACDC specification: a log of the state of a
//! credential, owned by its issuer. Each event counts only when the issuer's
//! key event log anchors it in a seal `{"s", "d"}`: the event's sequence
//! number and digest. (`tel` holds keripy's version 1 registry, with other
//! events and another seal.)
//!
//! | `t` | event | fields |
//! |---|---|---|
//! | `rip` | the registry's inception | `v t d u i n dt` |
//! | `upd` | the state of a credential, in the open | `v t d rd n p dt td ts` |
//! | `bup` | the state of a credential, blinded | `v t d rd n p dt b` |
//!
//! A `bup` event holds only `b`, the digest of a blinded block: the nonce
//! `u`, the credential's digest `td` and its state `ts`, written as CESR
//! primitives one after another. Whoever is given the block, or the salt its
//! nonce is derived from, can check the state; nobody else learns the
//! credential or the state from the registry. A bound block adds `bn` and
//! `bd`, the sequence number and digest of the recipient's latest key event
//! when the update was made.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use serde_json::{json, Value};

use crate::cesr::{self, Primitive};
use crate::digest;
use crate::error::{err, Result};
use crate::event::{Event, Format, Message};
use crate::kel::Log;
use crate::merkle;
use crate::native;
use crate::said::{self, Kind, Sad, Version};
use crate::salt::{self, Tier};
use crate::seal::Seal;
use crate::store::{self, Cache, Change, Persist, Reader, Saved, Store};

/// The primitive that stands for an empty value.
const EMPTY: &str = "1AAP";

/// One registry event.
#[derive(Debug, Clone, PartialEq)]
pub struct Transaction {
    pub sad: Sad,
    pub raw: Vec<u8>,
}

fn text(s: &str) -> Value {
    Value::String(s.to_string())
}

fn finish(format: Format, fields: Vec<(&str, Value)>) -> Result<Transaction> {
    if format.version != 2 {
        return err("the registry of the specification is written in version 2 of the protocol");
    }
    let mut sad = Sad::new();
    sad.insert("v".into(), text(&format.version_string("ACDC")?));
    for (label, value) in fields {
        sad.insert(label.to_string(), value);
    }
    let sad = said::saidify_in(format.kind, &sad, &["d"], cesr::DIGEST)?;
    Transaction::from_sad(sad)
}

/// The inception of a registry. `nonce` is a `0A` or `a` primitive that makes the registry's
/// digest unique; `dt` is the issuer's date and time, with microseconds and a numeric offset.
pub fn incept(issuer: &str, nonce: &str, dt: &str, format: Format) -> Result<Transaction> {
    finish(
        format,
        vec![
            ("t", text("rip")),
            ("d", text("")),
            ("u", text(nonce)),
            ("i", text(issuer)),
            ("n", text("0")),
            ("dt", text(dt)),
        ],
    )
}

/// An update in the open: the credential with digest `td` is in the state `ts`.
pub fn update(
    registry: &str,
    sn: u128,
    prior: &str,
    dt: &str,
    td: &str,
    ts: &str,
    format: Format,
) -> Result<Transaction> {
    finish(
        format,
        vec![
            ("t", text("upd")),
            ("d", text("")),
            ("rd", text(registry)),
            ("n", text(&format!("{sn:x}"))),
            ("p", text(prior)),
            ("dt", text(dt)),
            ("td", text(td)),
            ("ts", text(ts)),
        ],
    )
}

/// A blinded update: `b` is the digest of a blinded block.
pub fn blind_update(
    registry: &str,
    sn: u128,
    prior: &str,
    dt: &str,
    b: &str,
    format: Format,
) -> Result<Transaction> {
    finish(
        format,
        vec![
            ("t", text("bup")),
            ("d", text("")),
            ("rd", text(registry)),
            ("n", text(&format!("{sn:x}"))),
            ("p", text(prior)),
            ("dt", text(dt)),
            ("b", text(b)),
        ],
    )
}

impl Transaction {
    /// An event from its fields, held to the field set and order of its type, its size, its
    /// digest, and the form of its sequence number and date.
    pub fn from_sad(sad: Sad) -> Result<Self> {
        let version = Version::parse(said::text(&sad, "v")?)?;
        if version.protocol != "ACDC" || Format::of(&version)?.version != 2 {
            return err("a registry event states the ACDC protocol, version 2");
        }
        let ilk = said::text(&sad, "t")?;
        let fields = match ilk {
            "rip" | "upd" | "bup" => native::acdc_message_fields(ilk).expect("a registry type"),
            other => {
                return err(format!(
                    "'{other}' is not a registry event: rip, upd or bup"
                ))
            }
        };
        if !sad.keys().map(String::as_str).eq(fields.iter().copied()) {
            return err(format!(
                "the fields of a '{ilk}' event are {}, in that order, and this event has {}",
                fields.join(" "),
                sad.keys().map(String::as_str).collect::<Vec<_>>().join(" ")
            ));
        }
        for field in &fields[2..] {
            said::text(&sad, field)?;
        }
        let raw = said::serialize_as(version.kind, &sad)?;
        if raw.len() != version.size {
            return err(format!(
                "the version string says {} bytes and the event is {}",
                version.size,
                raw.len()
            ));
        }
        if !said::verify_in(version.kind, &sad, &["d"]) {
            return err("the registry event's digest is not the digest of the event");
        }
        let n = said::hex(&sad, "n")?;
        cesr::datetime(said::text(&sad, "dt")?)?;
        if ilk == "rip" {
            if n != 0 {
                return err("a registry inception has the sequence number 0");
            }
            if !salt::is_nonce(said::text(&sad, "u")?) {
                return err("the 'u' of a registry inception is a nonce: a '0A' or 'a' primitive");
            }
        } else if n == 0 {
            return err("only the inception of a registry has the sequence number 0");
        }
        Ok(Self { sad, raw })
    }

    /// An event from its bytes in the given kind. The bytes must be the ones the digest covers.
    pub fn from_bytes(kind: Kind, raw: &[u8]) -> Result<Self> {
        let event = Self::from_sad(said::deserialize(kind, raw)?)?;
        if event.raw != raw {
            return err("the registry event's bytes are not its serialization in field order");
        }
        Ok(event)
    }

    /// An event from text: JSON, or the CESR-native form.
    pub fn parse(raw: &str) -> Result<Self> {
        let kind = if raw.starts_with('-') {
            Kind::Cesr
        } else {
            Kind::Json
        };
        Self::from_bytes(kind, raw.as_bytes())
    }

    fn field(&self, label: &str) -> &str {
        self.sad.get(label).and_then(Value::as_str).unwrap_or("")
    }

    pub fn ilk(&self) -> &str {
        self.field("t")
    }

    pub fn said(&self) -> &str {
        self.field("d")
    }

    /// The registry the event belongs to: its own digest for an inception, `rd` for an update.
    pub fn registry(&self) -> &str {
        match self.ilk() {
            "rip" => self.said(),
            _ => self.field("rd"),
        }
    }

    pub fn sn(&self) -> u128 {
        said::hex(&self.sad, "n").unwrap_or(0)
    }

    /// The seal the issuer's key event log anchors this event with.
    pub fn seal(&self) -> Result<Seal> {
        Seal::source(self.sn(), self.said())
    }

    /// The seal as it is written in the `a` list of a key event.
    pub fn anchor(&self) -> Result<Value> {
        Ok(self.seal()?.to_json())
    }
}

/// A blinded block, or a bound blinded block, with its digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blinded {
    /// The digest of the block: the `b` of the event that publishes it.
    pub d: String,
    /// The nonce that blinds it. Empty in a registry that hides nothing.
    pub u: String,
    /// The digest of the credential; empty in a placeholder.
    pub td: String,
    /// The state, such as `issued` or `revoked`; empty in a placeholder.
    pub ts: String,
    /// In a bound block: the sequence number and digest of the recipient's latest key event. The
    /// digest is empty in a placeholder.
    pub bound: Option<(u128, String)>,
}

fn or_empty(value: &str) -> Result<String> {
    if value.is_empty() {
        return Ok(EMPTY.to_string());
    }
    match Primitive::parse_text(value) {
        Ok((_, used)) if used == value.len() => Ok(value.to_string()),
        _ => err(format!("'{value}' is not one whole primitive")),
    }
}

impl Blinded {
    /// A blinded block with its digest made.
    pub fn new(u: &str, td: &str, ts: &str) -> Result<Self> {
        Self::make(u, td, ts, None)
    }

    /// A bound blinded block with its digest made.
    pub fn bound(u: &str, td: &str, ts: &str, bn: u128, bd: &str) -> Result<Self> {
        Self::make(u, td, ts, Some((bn, bd.to_string())))
    }

    fn make(u: &str, td: &str, ts: &str, bound: Option<(u128, String)>) -> Result<Self> {
        let mut block = Self {
            d: String::new(),
            u: u.to_string(),
            td: td.to_string(),
            ts: ts.to_string(),
            bound,
        };
        block.d = block.digest(cesr::DIGEST)?;
        Ok(block)
    }

    /// The primitives of the block after its digest, one after another.
    fn tail(&self) -> Result<String> {
        let mut out = or_empty(&self.u)? + &or_empty(&self.td)? + &native::text_value(&self.ts)?;
        if let Some((bn, bd)) = &self.bound {
            out += &native::number(&format!("{bn:x}"))?;
            out += &or_empty(bd)?;
        }
        Ok(out)
    }

    fn digest(&self, code: &str) -> Result<String> {
        let filled = "#".repeat(cesr::full_size(code)?) + &self.tail()?;
        digest::digest(code, filled.as_bytes())
    }

    /// Whether the block's digest is the digest of the block.
    pub fn holds(&self) -> bool {
        digest::code_of(&self.d)
            .and_then(|code| self.digest(code).ok())
            .is_some_and(|made| made == self.d)
    }

    /// The block as text: its primitives one after another, with no labels.
    pub fn text(&self) -> Result<String> {
        Ok(or_empty(&self.d)? + &self.tail()?)
    }

    /// The block as an attachment: under `-a`, or `-b` for a bound block.
    pub fn attachment(&self) -> Result<String> {
        Self::attach(std::slice::from_ref(self))
    }

    /// Several blocks of one kind in one group.
    pub fn attach(blocks: &[Blinded]) -> Result<String> {
        let Some(first) = blocks.first() else {
            return err("a group of blinded blocks holds at least one");
        };
        if blocks
            .iter()
            .any(|b| b.bound.is_some() != first.bound.is_some())
        {
            return err("one group holds blinded blocks or bound blinded blocks, not both");
        }
        let body = blocks
            .iter()
            .map(Blinded::text)
            .collect::<Result<String>>()?;
        let letter = if first.bound.is_some() { 'b' } else { 'a' };
        Ok(cesr::counter(letter, body.len() / 4)? + &body)
    }

    /// The blocks in an attachment group `-a` or `-b`. The digest of each must hold.
    pub fn read(attachment: &str) -> Result<Vec<Self>> {
        let (letter, quadlets) = cesr::parse_counter(attachment)?;
        if !matches!(letter, 'a' | 'b') {
            return err("blinded blocks are attached under '-a', and bound ones under '-b'");
        }
        let (_, head) = cesr::Counter::parse_text(attachment)?;
        let Some(mut rest) = attachment.get(head..head + quadlets * 4) else {
            return err("the group of blinded blocks runs past the end of the text");
        };
        if attachment.len() != head + quadlets * 4 {
            return err("there is text after the group of blinded blocks");
        }
        let next = |rest: &mut &str| -> Result<(Primitive, String)> {
            let (p, used) = Primitive::parse_text(rest)?;
            let held = rest[..used].to_string();
            *rest = &rest[used..];
            Ok((p, held))
        };
        let plain = |held: String| if held == EMPTY { String::new() } else { held };
        let mut out = Vec::new();
        while !rest.is_empty() {
            let d = next(&mut rest)?.1;
            let u = plain(next(&mut rest)?.1);
            let td = plain(next(&mut rest)?.1);
            let (state, _) = next(&mut rest)?;
            let Some(ts) = native::text_of(&state)? else {
                return err("the state in a blinded block is text");
            };
            let bound = if letter == 'b' {
                let bn = u128::from_str_radix(&native::number_hex(&next(&mut rest)?.0)?, 16)
                    .or_else(|_| err("the sequence number in a bound block is over 128 bits"))?;
                Some((bn, plain(next(&mut rest)?.1)))
            } else {
                None
            };
            let block = Self {
                d,
                u,
                td,
                ts,
                bound,
            };
            if !block.holds() {
                return err("the digest of a blinded block is not the digest of the block");
            }
            out.push(block);
        }
        Ok(out)
    }
}

/// A typed and blinded media value: a value of a stated media type, behind a nonce, with the
/// digest of the block. The code table gives it the group `-c`, as quadruples of the digest, the
/// nonce, the media type and the value. Neither the KERI nor the ACDC specification says more,
/// so the block is made as a blinded state block is: its primitives one after another with no
/// labels, and its digest over that text with the digest's own place filled with `#`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypedMedia {
    /// The digest of the block.
    pub d: String,
    /// The nonce that blinds it. Empty where nothing is hidden.
    pub u: String,
    /// The media type, such as `application/json`.
    pub media_type: String,
    /// The value, as text.
    pub value: String,
}

impl TypedMedia {
    /// A block with its digest made.
    pub fn new(u: &str, media_type: &str, value: &str) -> Result<Self> {
        if media_type.is_empty() {
            return err("a typed media value states its media type");
        }
        let mut block = Self {
            d: String::new(),
            u: u.to_string(),
            media_type: media_type.to_string(),
            value: value.to_string(),
        };
        block.d = block.digest(cesr::DIGEST)?;
        Ok(block)
    }

    fn tail(&self) -> Result<String> {
        Ok(or_empty(&self.u)?
            + &native::text_value(&self.media_type)?
            + &native::text_value(&self.value)?)
    }

    fn digest(&self, code: &str) -> Result<String> {
        let filled = "#".repeat(cesr::full_size(code)?) + &self.tail()?;
        digest::digest(code, filled.as_bytes())
    }

    /// Whether the block's digest is the digest of the block.
    pub fn holds(&self) -> bool {
        digest::code_of(&self.d)
            .and_then(|code| self.digest(code).ok())
            .is_some_and(|made| made == self.d)
    }

    /// The block as text: its four primitives one after another, with no labels.
    pub fn text(&self) -> Result<String> {
        Ok(or_empty(&self.d)? + &self.tail()?)
    }

    /// Blocks as an attachment, under `-c`.
    pub fn attach(blocks: &[TypedMedia]) -> Result<String> {
        if blocks.is_empty() {
            return err("a group of typed media values holds at least one");
        }
        let body = blocks
            .iter()
            .map(TypedMedia::text)
            .collect::<Result<String>>()?;
        Ok(cesr::counter('c', body.len() / 4)? + &body)
    }

    /// The blocks in an attachment group `-c`. The digest of each must hold.
    pub fn read(attachment: &str) -> Result<Vec<Self>> {
        let (letter, quadlets) = cesr::parse_counter(attachment)?;
        if letter != 'c' {
            return err("typed media values are attached under '-c'");
        }
        let (_, head) = cesr::Counter::parse_text(attachment)?;
        if attachment.len() != head + quadlets * 4 {
            return err("the group of typed media values is not the whole of the text");
        }
        let mut rest = &attachment[head..];
        let mut next = || -> Result<(Primitive, String)> {
            let (p, used) = Primitive::parse_text(rest)?;
            let held = rest[..used].to_string();
            rest = &rest[used..];
            Ok((p, held))
        };
        let plain = |held: String| if held == EMPTY { String::new() } else { held };
        let mut out = Vec::new();
        loop {
            let d = next()?.1;
            let u = plain(next()?.1);
            let (Some(media_type), Some(value)) =
                (native::text_of(&next()?.0)?, native::text_of(&next()?.0)?)
            else {
                return err("the media type and the value of a typed media value are text");
            };
            let block = Self {
                d,
                u,
                media_type,
                value,
            };
            if !block.holds() {
                return err("the digest of a typed media value is not the digest of the block");
            }
            out.push(block);
            if out
                .iter()
                .map(|b| b.text().map(|t| t.len()))
                .sum::<Result<usize>>()?
                >= quadlets * 4
            {
                return Ok(out);
            }
        }
    }
}

/// The blind of the registry event at a sequence number, derived from the salt the issuer shares
/// with the holder.
pub fn blind(salt: &[u8], sn: u128, tier: Tier) -> Result<String> {
    salt::nonce(salt, &salt::index(sn), tier)
}

/// The block behind the digest `b`, found by trying each credential and each state with the nonce
/// `u`; the empty placeholder is tried too. With `bound`, the bound block with that key event is
/// tried as well, and the placeholder of a bound block.
pub fn unblind(
    b: &str,
    u: &str,
    credentials: &[&str],
    states: &[&str],
    bound: Option<(u128, &str)>,
) -> Option<Blinded> {
    let mut tds = vec![""];
    tds.extend_from_slice(credentials);
    let mut tss = vec![""];
    tss.extend_from_slice(states);
    let mut bounds = vec![None, Some((0, String::new()))];
    if let Some((bn, bd)) = bound {
        bounds.push(Some((bn, bd.to_string())));
    }
    for td in &tds {
        for ts in &tss {
            for bound in &bounds {
                let mut block = Blinded {
                    d: b.to_string(),
                    u: u.to_string(),
                    td: (*td).to_string(),
                    ts: (*ts).to_string(),
                    bound: bound.clone(),
                };
                if block.holds() {
                    block.d = b.to_string();
                    return Some(block);
                }
            }
        }
    }
    None
}

/// What a registry says about one credential.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Standing {
    /// The state, as the registry words it.
    pub state: String,
    /// The sequence number of the registry event that states it.
    pub at: u128,
    /// The sequence number, in the issuer's key event log, of the event that anchors it.
    pub anchored_at: u128,
    /// The anchor of the first registry event that named the credential.
    pub first_anchored_at: u128,
    /// The recipient's key event the update is bound to, where it is.
    pub bound: Option<(u128, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// No event of the registry names the credential, and none is blinded and undisclosed.
    Unstated,
    /// The latest event that can name the credential states this.
    Stated(Standing),
    /// A blinded event later than what is known is not disclosed, so the state now is not known.
    /// It holds what the last disclosed event said, where one named the credential.
    Hidden(Option<Standing>),
}

#[derive(Debug, Clone)]
pub struct Registry {
    pub issuer: String,
    /// The events in order, the inception first, each with the sequence number of its anchor.
    events: Vec<(Transaction, u128)>,
    /// The blinded blocks disclosed so far, by digest.
    disclosed: BTreeMap<String, Blinded>,
    /// For an event taken in under a Merkle root: its proof, by sequence number.
    proofs: BTreeMap<u128, merkle::Proof>,
}

impl Registry {
    pub fn events(&self) -> impl Iterator<Item = &Transaction> {
        self.events.iter().map(|(event, _)| event)
    }

    pub fn inception(&self) -> &Transaction {
        &self.events[0].0
    }

    /// The disclosed block behind a blinded event, where it was disclosed.
    pub fn disclosed(&self, b: &str) -> Option<&Blinded> {
        self.disclosed.get(b)
    }

    /// The proof the event at `sn` was taken in under, where it was taken in under a Merkle
    /// root.
    pub fn proof(&self, sn: u128) -> Option<&merkle::Proof> {
        self.proofs.get(&sn)
    }

    /// The proofs of the registry's events as a field map to send beside its stream: each
    /// under its event's sequence number in hex. Empty where every event is anchored by a
    /// seal of its own. The form is this crate's: CESR has no code for a proof.
    pub fn proofs(&self) -> Value {
        let map: serde_json::Map<String, Value> = self
            .proofs
            .iter()
            .map(|(sn, proof)| (format!("{sn:x}"), proof.to_json()))
            .collect();
        Value::Object(map)
    }
}

/// The most proofs that wait for their events ([`Registries::offer_proofs`]). A proof past it
/// is refused: anyone can hand over proofs for events that never come.
pub const WAITING_PROOFS: usize = 4096;

/// The registries a verifier holds, by digest of their inception.
#[derive(Debug, Clone, Default)]
pub struct Registries {
    registries: Cache<Registry>,
    /// What changed since the store was last told: events by registry and sequence number, and
    /// disclosed blocks by registry and digest.
    touched: BTreeSet<(String, u128)>,
    touched_blocks: BTreeSet<(String, String)>,
    /// Proofs handed over ahead of their events, by registry and sequence number. They are
    /// claims until an event uses one, and they are not stored.
    waiting: BTreeMap<(String, u128), merkle::Proof>,
}

impl Registries {
    pub fn new() -> Self {
        Self::default()
    }

    /// The digest of the inception of each registry held, in memory or in the store.
    pub fn identifiers(&self) -> impl Iterator<Item = &String> {
        self.registries.names()
    }

    /// The registry `rd`. Where the registries read through their store and this one is not
    /// in memory, it is read back and taken in again against `log`; a stored registry that
    /// does not hold is not given.
    pub fn registry(&self, rd: &str, log: &Log) -> Option<Arc<Registry>> {
        self.registries.get(rd, |store| read_back(store, rd, log))
    }

    /// How many registries are in memory now.
    pub fn in_memory(&self) -> usize {
        self.registries.in_memory()
    }

    /// The registry `rd` in memory, to change.
    fn held_mut(&mut self, rd: &str, log: &Log) -> Result<&mut Registry> {
        self.registries
            .bring(rd, |store| read_back(store, rd, log))?;
        match self.registries.get_mut(rd) {
            Some(registry) => Ok(registry),
            None => err(format!("the registry {rd} is not held")),
        }
    }

    /// Drops from memory the registries that owe their store nothing, past the limit.
    fn trim(&mut self) {
        let owed: BTreeSet<&str> = self
            .touched
            .iter()
            .map(|(rd, _)| rd.as_str())
            .chain(self.touched_blocks.iter().map(|(rd, _)| rd.as_str()))
            .collect();
        self.registries.trim(|rd| owed.contains(rd));
    }

    /// Holds the proofs of a registry's events for when the events come: a field map as
    /// [`Registry::proofs`] gives, each proof under its event's sequence number in hex. It
    /// gives how many it holds of them. A proof for an event already held is not kept, and a
    /// proof shows nothing until its event is taken in under it.
    pub fn offer_proofs(&mut self, rd: &str, proofs: &Value, log: &Log) -> Result<usize> {
        let Some(map) = proofs.as_object() else {
            return err("the proofs of a registry are a map by sequence number");
        };
        let held = self.registry(rd, log).map_or(0, |r| r.events.len() as u128);
        let mut kept = 0;
        for (label, proof) in map {
            let sn = u128::from_str_radix(label, 16)
                .map_err(|_| crate::Error(format!("'{label}' is not a sequence number in hex")))?;
            let proof = merkle::Proof::read(proof)?;
            if sn < held {
                continue;
            }
            let place = (rd.to_string(), sn);
            if self.waiting.len() >= WAITING_PROOFS && !self.waiting.contains_key(&place) {
                return err(format!(
                    "{WAITING_PROOFS} proofs already wait for their events"
                ));
            }
            self.waiting.insert(place, proof);
            kept += 1;
        }
        Ok(kept)
    }

    /// Takes in one registry event, when the issuer's key event log in `log` anchors it with a
    /// seal of its sequence number and digest, or anchors the Merkle root that a proof handed
    /// over for it ([`Registries::offer_proofs`]) gives. Events come in order; an event
    /// already held is accepted again, and another event at a number already held is refused.
    pub fn process(&mut self, event: Transaction, log: &Log) -> Result<()> {
        self.trim();
        self.take(event, log, None)
    }

    /// As [`Registries::process`], for an event the issuer anchors with many others under one
    /// seal: the root of a Merkle tree ([`crate::merkle`]) whose leaves are the digests of
    /// registry events. The proof shows this event's digest in the tree, and the issuer's key
    /// event log must anchor the root the proof gives, in a Merkle tree root seal or a typed seal.
    pub fn process_in_tree(
        &mut self,
        event: Transaction,
        proof: &merkle::Proof,
        log: &Log,
    ) -> Result<()> {
        self.trim();
        self.take(event, log, Some(proof))
    }

    fn take(&mut self, event: Transaction, log: &Log, proof: Option<&merkle::Proof>) -> Result<()> {
        let rd = event.registry().to_string();
        let sn = match event.ilk() {
            "rip" => 0,
            _ => event.sn(),
        };
        // An event already held was anchored when it was taken in.
        if let Some(registry) = self.registry(&rd, log) {
            if let Some((held, _)) = usize::try_from(sn)
                .ok()
                .and_then(|n| registry.events.get(n))
            {
                return if held == &event {
                    Ok(())
                } else {
                    err(format!(
                        "the registry holds another event at sequence number {sn:x}"
                    ))
                };
            }
        }
        let waiting = self.waiting.get(&(rd.clone(), sn)).cloned();
        // Where the issuer's log anchors the event, and the proof that showed it where one did.
        let anchor = |issuer: &str| -> Result<(u128, Option<merkle::Proof>)> {
            let Some(kel) = log.kel(issuer) else {
                return err(format!(
                    "the key event log of the issuer {issuer} is not held"
                ));
            };
            let in_tree = |proof: &merkle::Proof| {
                merkle::anchored(&kel, &proof.root_of(event.said())?)
                    .map(|at| (at, Some(proof.clone())))
                    .ok_or_else(|| {
                        crate::Error(
                            "the issuer's key event log anchors no Merkle root that holds this registry event".into(),
                        )
                    })
            };
            match (proof, kel.find_seal(&event.seal()?), &waiting) {
                (Some(proof), _, _) => in_tree(proof),
                (None, Some(at), _) => Ok((at, None)),
                (None, None, Some(proof)) => in_tree(proof),
                (None, None, None) => {
                    err("the issuer's key event log does not anchor this registry event")
                }
            }
        };
        if event.ilk() == "rip" {
            let issuer = event.field("i").to_string();
            let (at, proof) = anchor(&issuer)?;
            self.touched.insert((rd.clone(), 0));
            self.waiting.remove(&(rd.clone(), 0));
            self.registries.insert(
                &rd,
                Registry {
                    issuer,
                    events: vec![(event, at)],
                    disclosed: BTreeMap::new(),
                    proofs: proof.map(|p| (0, p)).into_iter().collect(),
                },
            );
            return Ok(());
        }
        let Some(registry) = self.registry(&rd, log) else {
            return err(format!("the registry {rd} is not held"));
        };
        let (at, proof) = anchor(&registry.issuer)?;
        let held = registry.events.len() as u128;
        let last = &registry.events[registry.events.len() - 1].0;
        if sn != held || event.field("p") != last.said() {
            return err(
                "a registry event follows the one before it: the next sequence number, and its digest as prior",
            );
        }
        let registry = self.held_mut(&rd, log)?;
        if let Some(proof) = proof {
            registry.proofs.insert(sn, proof);
        }
        registry.events.push((event, at));
        self.waiting.remove(&(rd.clone(), sn));
        self.touched.insert((rd, sn));
        Ok(())
    }

    /// Takes in a disclosed blinded block. Its digest must hold and be the `b` of a blinded event
    /// of the registry.
    pub fn disclose(&mut self, rd: &str, block: Blinded, log: &Log) -> Result<()> {
        self.trim();
        let registry = self.held_mut(rd, log)?;
        if !block.holds() {
            return err("the digest of the blinded block is not the digest of the block");
        }
        if !registry
            .events()
            .any(|e| e.ilk() == "bup" && e.field("b") == block.d)
        {
            return err("no blinded event of the registry holds the digest of this block");
        }
        let d = block.d.clone();
        registry.disclosed.insert(d.clone(), block);
        self.touched_blocks.insert((rd.to_string(), d));
        Ok(())
    }

    /// Unblinds every blinded event of the registry that the salt opens, given the credentials
    /// and states it may name, and holds the blocks found. It returns how many it found.
    #[allow(clippy::too_many_arguments)]
    pub fn disclose_with_salt(
        &mut self,
        rd: &str,
        salt: &[u8],
        tier: Tier,
        credentials: &[&str],
        states: &[&str],
        bound: Option<(u128, &str)>,
        log: &Log,
    ) -> Result<usize> {
        let Some(registry) = self.registry(rd, log) else {
            return err(format!("the registry {rd} is not held"));
        };
        let mut found = Vec::new();
        for event in registry.events().filter(|e| e.ilk() == "bup") {
            let u = blind(salt, event.sn(), tier)?;
            if let Some(block) = unblind(event.field("b"), &u, credentials, states, bound) {
                found.push(block);
            }
        }
        let count = found.len();
        for block in found {
            self.disclose(rd, block, log)?;
        }
        Ok(count)
    }

    /// The registry's events in order, as messages to send: each with the place of the key
    /// event of its issuer that anchors it, and each blinded update with the block disclosed
    /// for it, where one was. With `credential`, a block goes with its update only where it
    /// names that credential or is a placeholder, so the state of any other credential stays
    /// hidden. Nothing where the registry is not held.
    pub fn replay(&self, rd: &str, credential: Option<&str>, log: &Log) -> Result<Vec<Message>> {
        let Some(registry) = self.registry(rd, log) else {
            return Ok(Vec::new());
        };
        let kel = log.kel(&registry.issuer);
        let mut out = Vec::new();
        for (event, at) in &registry.events {
            let mut message =
                Message::new(Event::body(said::kind_of(&event.sad)?, &event.raw)?, vec![]);
            message.seal_source = kel
                .as_ref()
                .and_then(|kel| kel.event_at(*at).cloned())
                .map(|anchor| (*at, anchor.said().to_string()));
            if event.ilk() == "bup" {
                let block = registry
                    .disclosed
                    .get(event.field("b"))
                    .filter(|b| credential.is_none_or(|named| b.td.is_empty() || b.td == named));
                message.blinded.extend(block.cloned());
            }
            out.push(message);
        }
        Ok(out)
    }

    /// What the registry says about the credential (or the aggregate of a bulk-issued set) with
    /// this digest.
    pub fn state(&self, rd: &str, td: &str, log: &Log) -> State {
        let Some(registry) = self.registry(rd, log) else {
            return State::Unstated;
        };
        let mut known: Option<Standing> = None;
        let mut hidden = false;
        for (event, anchored_at) in &registry.events[1..] {
            let (named, ts, bound) = match event.ilk() {
                "upd" => (event.field("td"), event.field("ts"), None),
                _ => match registry.disclosed.get(event.field("b")) {
                    Some(block) => (block.td.as_str(), block.ts.as_str(), block.bound.clone()),
                    None => {
                        hidden = true;
                        continue;
                    }
                },
            };
            if named != td {
                continue;
            }
            hidden = false;
            let first_anchored_at = known
                .as_ref()
                .map_or(*anchored_at, |earlier| earlier.first_anchored_at);
            known = Some(Standing {
                state: ts.to_string(),
                at: event.sn(),
                anchored_at: *anchored_at,
                first_anchored_at,
                bound,
            });
        }
        match (hidden, known) {
            (true, known) => State::Hidden(known),
            (false, Some(known)) => State::Stated(known),
            (false, None) => State::Unstated,
        }
    }
}

// ---- the store ----

const EVENTS: &str = "registry.event";
const BLOCKS: &str = "registry.block";

impl Persist for Registries {
    /// A registry event is one record under its registry and sequence number, with the proof it
    /// was taken in under where there was one. A disclosed block is a record under its registry
    /// and digest.
    fn changes(&mut self, _saved: &mut Saved) -> Result<Vec<Change>> {
        let mut changes = Vec::new();
        for (rd, sn) in std::mem::take(&mut self.touched) {
            let Some(registry) = self.registries.resident(&rd) else {
                continue;
            };
            let Some((event, _)) = usize::try_from(sn)
                .ok()
                .and_then(|n| registry.events.get(n))
            else {
                continue;
            };
            let fields = json!({ "proof": registry.proofs.get(&sn).map(merkle::Proof::to_json) });
            changes.push(Change::put(
                EVENTS,
                store::key(&[&rd, &store::number(sn)]),
                store::pack(&fields, &event.raw),
            ));
        }
        for (rd, d) in std::mem::take(&mut self.touched_blocks) {
            let Some(block) = self
                .registries
                .resident(&rd)
                .and_then(|r| r.disclosed.get(&d))
            else {
                continue;
            };
            changes.push(Change::put(
                BLOCKS,
                store::key(&[&rd, &d]),
                Blinded::attach(std::slice::from_ref(block))?.into_bytes(),
            ));
        }
        Ok(changes)
    }
}

/// Whether the issuer's log superseded the key event that anchored this registry event, by its
/// own seal or by the root of the tree `proof` places it in.
fn superseded(log: &Log, issuer: &str, event: &Transaction, proof: Option<&merkle::Proof>) -> bool {
    let seal = event.seal().ok();
    let root = proof.and_then(|p| p.root_of(event.said()).ok());
    log.kel(issuer).is_some_and(|kel| {
        kel.superseded_anchor(|held| {
            seal.as_ref() == Some(held) || root.as_ref().is_some_and(|r| merkle::names(held, r))
        })
    })
}

/// The stored events whose keys start with `prefix`, each with its key and its proof, and the
/// disclosed blocks under the same prefix. An event whose anchor the issuer's log has since
/// superseded is left out, with the events and blocks that follow from it.
fn take_stored(held: &mut Registries, store: &dyn Store, prefix: &[u8], log: &Log) -> Result<()> {
    // The registries with an event left out, and the issuer of each registry seen.
    let mut undone = BTreeSet::new();
    let mut issuers = BTreeMap::new();
    for (key, value) in store.range(EVENTS, prefix)? {
        let (fields, body) = store::unpack(&value)?;
        let kind = match body.first() {
            Some(b'-') => Kind::Cesr,
            _ => Kind::Json,
        };
        let event = Transaction::from_bytes(kind, body)?;
        let proof = match &fields["proof"] {
            Value::Null => None,
            proof => Some(merkle::Proof::read(proof)?),
        };
        let said = event.said().to_string();
        let parts = store::parts(&key)?;
        let place = match parts.as_slice() {
            [rd, sn] => (rd.clone(), store::number_of(sn)?),
            _ => return err("a registry event of the store has a key of two parts"),
        };
        let rd = event.registry().to_string();
        if event.ilk() == "rip" {
            issuers.insert(rd.clone(), event.field("i").to_string());
        }
        if let Err(e) = held.take(event.clone(), log, proof.as_ref()) {
            let gone = undone.contains(&rd)
                || issuers
                    .get(&rd)
                    .is_some_and(|issuer| superseded(log, issuer, &event, proof.as_ref()));
            if !gone {
                return err(format!(
                    "the store holds the registry event {said}, which does not hold: {}",
                    e.0
                ));
            }
            undone.insert(rd);
            continue;
        }
        if !held.touched.contains(&place) {
            return err(format!(
                "the store holds the registry event {said} under a key that is not its place"
            ));
        }
    }
    for (key, value) in store.range(BLOCKS, prefix)? {
        let rd = store::parts(&key)?.remove(0);
        let text = String::from_utf8(value)
            .map_err(|_| crate::Error("a stored blinded block is not text".into()))?;
        for block in Blinded::read(&text)? {
            // A block of an event left out has no event. Its record stays when a later event
            // takes that event's place, so any recovery of the issuer accounts for it.
            let holds = block.holds();
            if let Err(e) = held.disclose(&rd, block, log) {
                let recovered = issuers
                    .get(&rd)
                    .and_then(|issuer| log.kel(issuer))
                    .is_some_and(|kel| !kel.superseded().is_empty());
                if !(holds && recovered) {
                    return Err(e);
                }
            }
        }
    }
    held.touched.clear();
    held.touched_blocks.clear();
    Ok(())
}

/// Whether a recovery of the issuer undid the stored inception of the registry `rd`.
fn undone(store: &dyn Store, rd: &str, log: &Log) -> Result<bool> {
    let Some(value) = store.get(EVENTS, &store::key(&[rd, &store::number(0)]))? else {
        return Ok(false);
    };
    let (fields, body) = store::unpack(&value)?;
    let kind = match body.first() {
        Some(b'-') => Kind::Cesr,
        _ => Kind::Json,
    };
    let event = Transaction::from_bytes(kind, body)?;
    let proof = match &fields["proof"] {
        Value::Null => None,
        proof => Some(merkle::Proof::read(proof)?),
    };
    Ok(superseded(log, event.field("i"), &event, proof.as_ref()))
}

/// The registry `rd` as the store holds it, taken in again against `log`. Nothing where the
/// store holds no event of it.
fn read_back(store: &dyn Store, rd: &str, log: &Log) -> Result<Option<Registry>> {
    let mut prefix = store::key(&[rd]);
    prefix.push(0);
    let mut alone = Registries::new();
    take_stored(&mut alone, store, &prefix, log)?;
    if alone.registries.in_memory() > 1 {
        return err(format!(
            "the store holds events of another registry under {rd}"
        ));
    }
    Ok(alone.registries.get_mut(rd).map(|r| r.clone()))
}

impl Registries {
    /// The registries a store holds. Every stored event is taken in again as when it arrived,
    /// so the issuer's key event log in `log` must anchor each, and every disclosed block is
    /// held to its digest and its event again. A stored event that does not hold is an error,
    /// except one whose anchor a recovery of the issuer superseded: it is left out.
    pub fn open(store: &dyn Store, log: &Log) -> Result<Self> {
        let mut held = Self::new();
        take_stored(&mut held, store, &[], log)?;
        Ok(held)
    }

    /// The same, read through the store: each registry is taken in again as
    /// [`Registries::open`] does, one at a time, and at most `limit` of them stay in memory. A
    /// registry not in memory is read back from the store and taken in again when it is asked
    /// for.
    pub fn open_through<S>(store: &S, log: &Log, limit: usize) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        let mut held = Self {
            registries: Cache::through(Reader::of(store), limit),
            ..Self::new()
        };
        for rd in store::names(store, EVENTS)? {
            let Some(registry) = read_back(store, &rd, log)? else {
                if undone(store, &rd, log)? {
                    continue;
                }
                // A key whose first part names no record beneath it is not in its form: the store
                // was altered, as `open` finds.
                return err(format!("a registry event of the store has a key of two parts, and the one of {rd} is not"));
            };
            held.registries.insert(&rd, registry);
            held.registries.trim(|_| false);
        }
        Ok(held)
    }
}
