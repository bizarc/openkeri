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
//!
//! `Registries::process` refuses an event that lacks its anchor, its registry
//! or the event before it. `Registries::receive` holds such an event, stored
//! with the rest, until what it lacks has come.

use std::borrow::Cow;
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
use crate::store::{self, paged, Cache, Change, Persist, Reader, Saved, Shared, Store, BATCH};
use crate::tel::{unread, wait, Fail, Outcome, Taken, Wait};
use crate::tree::Book;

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

/// One registry. Read through a store ([`Registries::open_through`]), it holds its first and
/// its latest event in memory, and reads the rest from the store, held to a digest of what was
/// verified and written; each reader here is an error where the store no longer holds that.
#[derive(Debug, Clone)]
pub struct Registry {
    pub issuer: String,
    inception: Transaction,
    /// The latest event, and how many there are.
    latest: Transaction,
    length: u128,
    /// Where all of the registry is in memory: its events in order, the inception first, each
    /// with the sequence number of its anchor.
    events: Vec<(Transaction, u128)>,
    /// The blinded blocks disclosed so far, by digest.
    disclosed: BTreeMap<String, Blinded>,
    /// For an event taken in under a Merkle root: its proof, by sequence number.
    proofs: BTreeMap<u128, merkle::Proof>,
    /// Where the registry is read through a store: the rest of it.
    past: Option<Past>,
}

/// An event of a registry, the sequence number of its anchor, and its proof.
type Held<'a> = (Cow<'a, Transaction>, u128, Option<Cow<'a, merkle::Proof>>);

impl Registry {
    fn new(issuer: String, inception: Transaction, past: Option<Past>) -> Self {
        Self {
            issuer,
            latest: inception.clone(),
            inception,
            length: 0,
            events: Vec::new(),
            disclosed: BTreeMap::new(),
            proofs: BTreeMap::new(),
            past,
        }
    }

    /// The events in order. The first that does not read back from the store is given as an
    /// error, and ends them.
    pub fn events(&self) -> impl Iterator<Item = Result<Cow<'_, Transaction>>> {
        self.held().map(|held| held.map(|(event, ..)| event))
    }

    fn held(&self) -> impl Iterator<Item = Result<Held<'_>>> {
        let mut at = 0;
        std::iter::from_fn(move || {
            let held = self.held_at(at).transpose()?;
            at = match held.is_ok() {
                true => at + 1,
                false => u128::MAX,
            };
            Some(held)
        })
    }

    fn held_at(&self, sn: u128) -> Result<Option<Held<'_>>> {
        if sn >= self.length {
            return Ok(None);
        }
        match &self.past {
            Some(past) => past.held(sn).map(Some),
            None => Ok(self.events.get(sn as usize).map(|(event, at)| {
                let proof = self.proofs.get(&sn).map(Cow::Borrowed);
                (Cow::Borrowed(event), *at, proof)
            })),
        }
    }

    pub fn inception(&self) -> &Transaction {
        &self.inception
    }

    /// The disclosed block behind a blinded event, where it was disclosed.
    pub fn disclosed(&self, b: &str) -> Result<Option<Cow<'_, Blinded>>> {
        match &self.past {
            Some(past) => Ok(past.disclosed(b)?.map(Cow::Owned)),
            None => Ok(self.disclosed.get(b).map(Cow::Borrowed)),
        }
    }

    /// The proof the event at `sn` was taken in under, where it was taken in under a Merkle
    /// root.
    pub fn proof(&self, sn: u128) -> Result<Option<Cow<'_, merkle::Proof>>> {
        Ok(self.held_at(sn)?.and_then(|(.., proof)| proof))
    }

    /// The proofs of the registry's events as a field map to send beside its stream: each
    /// under its event's sequence number in hex. Empty where every event is anchored by a
    /// seal of its own. The form is this crate's: CESR has no code for a proof.
    pub fn proofs(&self) -> Result<Value> {
        let mut map = serde_json::Map::new();
        for (sn, held) in self.held().enumerate() {
            if let (.., Some(proof)) = held? {
                map.insert(format!("{sn:x}"), proof.to_json());
            }
        }
        Ok(Value::Object(map))
    }

    /// Whether a blinded event of the registry holds this digest.
    fn is_blinded(&self, b: &str) -> Result<bool> {
        match &self.past {
            Some(past) => Ok(!past.blinded(b)?.is_empty()),
            None => Ok(self
                .events
                .iter()
                .any(|(e, _)| e.ilk() == "bup" && e.field("b") == b)),
        }
    }

    /// What an event says of a credential, where it names one: the credential, its state and
    /// the recipient's event it is bound to. Nothing for a blinded event that is not disclosed.
    fn statement(&self, event: &Transaction) -> Result<Option<Statement>> {
        if event.ilk() == "upd" {
            let (td, ts) = (event.field("td"), event.field("ts"));
            return Ok(Some((td.to_string(), ts.to_string(), None)));
        }
        Ok(self
            .disclosed(event.field("b"))?
            .map(|block| (block.td.clone(), block.ts.clone(), block.bound.clone())))
    }

    /// What the registry says about the credential with this digest.
    fn state(&self, td: &str) -> Result<State> {
        // The first and the last event that name the credential, and whether a blinded event
        // that is not disclosed comes after them.
        let (named, hidden) = match &self.past {
            Some(past) => {
                let named = past.named(td)?;
                let hidden = past.last_hidden()?;
                let after = named.as_ref().map_or(0, |(_, last)| *last);
                (named, hidden.is_some_and(|sn| sn > after))
            }
            None => {
                let (mut named, mut hidden) = (None, false);
                for (event, _) in &self.events[1..] {
                    match self.statement(event)? {
                        None => hidden = true,
                        Some((of, ..)) if of == td => {
                            let first = named.map_or(event.sn(), |(first, _)| first);
                            named = Some((first, event.sn()));
                            hidden = false;
                        }
                        Some(_) => {}
                    }
                }
                (named, hidden)
            }
        };
        let known = match named {
            None => None,
            Some((first, last)) => {
                let missing = || crate::Error("the registry names an event it lacks".into());
                let (_, first_anchored_at, _) = self.held_at(first)?.ok_or_else(missing)?;
                let (event, anchored_at, _) = self.held_at(last)?.ok_or_else(missing)?;
                let (_, state, bound) = self.statement(&event)?.ok_or_else(missing)?;
                Some(Standing {
                    state,
                    at: last,
                    anchored_at,
                    first_anchored_at,
                    bound,
                })
            }
        };
        Ok(match (hidden, known) {
            (true, known) => State::Hidden(known),
            (false, Some(known)) => State::Stated(known),
            (false, None) => State::Unstated,
        })
    }

    /// Adds the next event.
    fn push(
        &mut self,
        event: Transaction,
        at: u128,
        proof: Option<merkle::Proof>,
        disclosed: Option<Blinded>,
    ) -> Result<()> {
        let sn = self.length;
        match &self.past {
            Some(past) => past.push(sn, &event, at, proof.as_ref(), disclosed)?,
            None => {
                self.proofs.extend(proof.map(|proof| (sn, proof)));
                self.events.push((event.clone(), at));
            }
        }
        self.latest = event;
        self.length += 1;
        Ok(())
    }
}

/// A credential, its state, and the recipient's event the statement is bound to.
type Statement = (String, String, Option<(u128, String)>);

/// The events and the disclosed blocks of one registry, as the [`Book`] of the registries holds
/// them, with an index of what each says.
#[derive(Debug, Clone)]
struct Past {
    book: Book,
    rd: String,
}

/// The parts of the index under a registry. By sequence number, the place of each event's
/// anchor, and each blinded event not disclosed; by the digest it holds and its number, each
/// blinded event; and by credential, the first and the last event that name it.
const ANCHOR: &str = "a";
const HIDDEN: &str = "h";
const BLINDED: &str = "b";
const NAMED: &str = "t";

impl Past {
    fn malformed(&self) -> crate::Error {
        crate::Error(format!(
            "the store holds the registry {} not in its form",
            self.rd
        ))
    }

    fn key(&self, kind: &str, rest: &[&str]) -> Vec<u8> {
        store::key(&[&[self.rd.as_str(), kind], rest].concat())
    }

    fn numbers(&self, value: &[u8]) -> Result<Vec<u128>> {
        std::str::from_utf8(value)
            .ok()
            .and_then(|text| {
                text.split(' ')
                    .map(|n| u128::from_str_radix(n, 16).ok())
                    .collect()
            })
            .ok_or_else(|| self.malformed())
    }

    /// The number a key of the index ends with.
    fn number(&self, key: &[u8]) -> Result<u128> {
        match store::parts(key)?.last() {
            Some(number) => store::number_of(number),
            None => Err(self.malformed()),
        }
    }

    /// The registry `rd` as the book holds it. Nothing where the book holds none.
    fn load(book: &Book, rd: &str) -> Result<Option<Registry>> {
        let past = Self {
            book: book.clone(),
            rd: rd.to_string(),
        };
        let Some((key, _)) = book.last(INDEX, &past.key(ANCHOR, &[""]), None)? else {
            return Ok(None);
        };
        let last = past.number(&key)?;
        let inception = past.held(0)?.0.into_owned();
        let latest = past.held(last)?.0.into_owned();
        Ok(Some(Registry {
            latest,
            length: last + 1,
            ..Registry::new(inception.field("i").to_string(), inception, Some(past))
        }))
    }

    fn held(&self, sn: u128) -> Result<Held<'static>> {
        let number = store::number(sn);
        let at = self.book.get(INDEX, &self.key(ANCHOR, &[&number]))?;
        let value = self.book.get(EVENTS, &store::key(&[&self.rd, &number]))?;
        let (Some(at), Some(value)) = (at, value) else {
            return Err(self.malformed());
        };
        let (event, proof) = stored_event(&value)?;
        let at = *self.numbers(&at)?.first().ok_or_else(|| self.malformed())?;
        Ok((Cow::Owned(event), at, proof.map(Cow::Owned)))
    }

    fn disclosed(&self, b: &str) -> Result<Option<Blinded>> {
        let Some(value) = self.book.get(BLOCKS, &store::key(&[&self.rd, b]))? else {
            return Ok(None);
        };
        Ok(stored_blocks(value)?.pop())
    }

    /// The sequence numbers of the blinded events that hold this digest.
    fn blinded(&self, b: &str) -> Result<Vec<u128>> {
        if b.contains('\0') {
            return Ok(Vec::new());
        }
        self.book
            .scan(INDEX, self.key(BLINDED, &[b, ""]), Vec::new())
            .map(|found| self.number(&found?.0))
            .collect()
    }

    /// The first and the last event that name a credential.
    fn named(&self, td: &str) -> Result<Option<(u128, u128)>> {
        let Some(value) = self.book.get(INDEX, &self.key(NAMED, &[td]))? else {
            return Ok(None);
        };
        match self.numbers(&value)?.as_slice() {
            [first, last] => Ok(Some((*first, *last))),
            _ => Err(self.malformed()),
        }
    }

    fn last_hidden(&self) -> Result<Option<u128>> {
        let last = self.book.last(INDEX, &self.key(HIDDEN, &[""]), None)?;
        last.map(|(key, _)| self.number(&key)).transpose()
    }

    // Each change reads what it needs first and then puts it all, so that one that fails
    // changes nothing.

    /// What the index holds of a credential once these events name it too.
    fn naming(&self, td: &str, events: &[u128]) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let held = self.named(td)?;
        let all = || {
            events
                .iter()
                .copied()
                .chain(held.iter().flat_map(|(a, b)| [*a, *b]))
        };
        let (Some(first), Some(last)) = (all().min(), all().max()) else {
            return Ok(None);
        };
        let value = format!("{first:x} {last:x}").into_bytes();
        Ok(Some((self.key(NAMED, &[td]), value)))
    }

    fn push(
        &self,
        sn: u128,
        event: &Transaction,
        at: u128,
        proof: Option<&merkle::Proof>,
        disclosed: Option<Blinded>,
    ) -> Result<()> {
        let td = match event.ilk() {
            "upd" => Some(event.field("td").to_string()),
            _ => disclosed.map(|block| block.td),
        };
        let named = match &td {
            Some(td) => self.naming(td, &[sn])?,
            None => None,
        };
        let number = store::number(sn);
        let record = event_record(event, proof);
        self.book
            .put(EVENTS, &store::key(&[&self.rd, &number]), record);
        let anchor = format!("{at:x}").into_bytes();
        self.book.put(INDEX, &self.key(ANCHOR, &[&number]), anchor);
        if event.ilk() == "bup" {
            let blinded = self.key(BLINDED, &[event.field("b"), &number]);
            self.book.put(INDEX, &blinded, Vec::new());
            if td.is_none() {
                self.book
                    .put(INDEX, &self.key(HIDDEN, &[&number]), Vec::new());
            }
        }
        if let Some((key, value)) = named {
            self.book.put(INDEX, &key, value);
        }
        Ok(())
    }

    fn disclose(&self, block: &Blinded) -> Result<()> {
        let events = self.blinded(&block.d)?;
        let named = self.naming(&block.td, &events)?;
        let record = block_record(block)?;
        self.book
            .put(BLOCKS, &store::key(&[&self.rd, &block.d]), record);
        for sn in events {
            self.book
                .delete(INDEX, &self.key(HIDDEN, &[&store::number(sn)]));
        }
        if let Some((key, value)) = named {
            self.book.put(INDEX, &key, value);
        }
        Ok(())
    }
}

/// The most proofs that wait for their events ([`Registries::offer_proofs`]). A proof past it
/// is refused: anyone can hand over proofs for events that never come.
pub const WAITING_PROOFS: usize = 4096;

/// The most events that wait ([`Registries::receive`]). An event past it is refused: anyone can
/// send events whose anchor never comes.
pub const WAITING_EVENTS: usize = 10_000;

/// An event that waits, with the blinded blocks that came with it.
#[derive(Debug, Clone)]
struct Waiting {
    why: Wait,
    event: Transaction,
    blocks: Vec<Blinded>,
}

/// The registries a verifier holds, by digest of their inception.
#[derive(Debug, Clone, Default)]
pub struct Registries {
    registries: Cache<Registry>,
    /// What changed since the store was last told: events by registry and sequence number, and
    /// disclosed blocks by registry and digest.
    touched: BTreeSet<(String, u128)>,
    touched_blocks: BTreeSet<(String, String)>,
    /// Proofs handed over ahead of their events, by registry and sequence number. They are
    /// claims until an event uses one, and one is stored only beside an event that waits.
    waiting: BTreeMap<(String, u128), merkle::Proof>,
    /// Events that wait for their anchor, their registry or the event before them.
    escrows: Vec<Waiting>,
    /// While opening a store: registries whose anchor a recovery has superseded, so the rest of
    /// each is rolled back and not taken in again. Empty except during an open.
    truncated: BTreeSet<String>,
}

/// What taking a registry event in did.
enum Took {
    /// A new event, now held.
    New,
    /// An event the registry already held; nothing changed.
    Already,
    /// The issuer's key event log superseded the event that anchored it: a recovery rolled it
    /// back, so it is itself superseded and is not held.
    Superseded,
}

/// The issuer's key event log superseded the event that anchored a registry event.
const SUPERSEDED_ANCHOR: &str =
    "the issuer's key event log superseded the event that anchors this registry event";

/// Whether a recovery superseded the key event that anchored this registry event: its seal, or
/// a Merkle root a proof says holds it, was anchored only by an event the log has since
/// superseded. Then the registry event is itself superseded, not corrupt.
fn anchor_superseded(
    kel: &crate::kel::Kel,
    event: &Transaction,
    proof: Option<&merkle::Proof>,
) -> Result<bool> {
    if kel.superseded_anchor(&event.seal()?)? {
        return Ok(true);
    }
    let Some(proof) = proof else {
        return Ok(false);
    };
    let root = proof.root_of(event.said())?;
    for seal in [
        Seal::Root { rd: root.clone() },
        Seal::Typed {
            t: merkle::TYPE.into(),
            d: root,
        },
    ] {
        if kel.superseded_anchor(&seal)? {
            return Ok(true);
        }
    }
    Ok(false)
}

impl Registries {
    pub fn new() -> Self {
        Self::default()
    }

    /// The digest of the inception of each registry held, in memory or in the store. The first
    /// that does not read back from the store is given as an error, and ends them.
    pub fn identifiers(&self) -> impl Iterator<Item = Result<String>> + '_ {
        let stored = self.registries.book().map(|book| book.names(EVENTS));
        let held = self.registries.held().filter(|_| stored.is_none());
        let held: Vec<String> = held.cloned().collect();
        held.into_iter().map(Ok).chain(stored.into_iter().flatten())
    }

    /// The registry `rd`, nothing where it is not held, and an error where it is in the store
    /// and does not read back: the store was altered, or could not be read.
    pub fn registry(&self, rd: &str) -> Result<Option<Arc<Registry>>> {
        self.registries.get(rd, Past::load)
    }

    /// How many registries are in memory now.
    pub fn in_memory(&self) -> usize {
        self.registries.in_memory()
    }

    /// The registry `rd` in memory, to change.
    fn held_mut(&mut self, rd: &str) -> Result<&mut Registry> {
        match self.registries.get_mut(rd, Past::load)? {
            Some(registry) => Ok(registry),
            None => err(format!("the registry {rd} is not held")),
        }
    }

    /// Holds the proofs of a registry's events for when the events come: a field map as
    /// [`Registry::proofs`] gives, each proof under its event's sequence number in hex. It
    /// gives how many it holds of them. A proof for an event already held is not kept, and a
    /// proof shows nothing until its event is taken in under it.
    pub fn offer_proofs(&mut self, rd: &str, proofs: &Value) -> Result<usize> {
        let Some(map) = proofs.as_object() else {
            return err("the proofs of a registry are a map by sequence number");
        };
        let held = self.registry(rd)?.map_or(0, |r| r.length);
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
        self.registries.trim();
        self.enter(event, log, None).map_err(|f| f.error)?;
        self.sweep(log);
        Ok(())
    }

    /// As [`Registries::process`], with the blinded blocks attached to the event, which are
    /// disclosed once it is taken in. An event that waits for its anchor, its registry or the
    /// event before it is held with its blocks, and tried again after each acceptance and each
    /// call of [`Registries::retry`]. At most [`WAITING_EVENTS`] wait.
    pub fn receive(
        &mut self,
        event: Transaction,
        blocks: Vec<Blinded>,
        log: &Log,
    ) -> Result<Outcome> {
        self.registries.trim();
        let mut waiting = Waiting {
            why: Wait::Anchor,
            event,
            blocks,
        };
        // A copy of an event that waits adds its blocks to it.
        if let Some(at) = self.escrows.iter().position(|w| w.event == waiting.event) {
            for block in self.escrows.remove(at).blocks {
                if !waiting.blocks.contains(&block) {
                    waiting.blocks.push(block);
                }
            }
        }
        match self.enter(waiting.event.clone(), log, None) {
            Ok(()) => {
                let rd = waiting.event.registry();
                for block in waiting.blocks {
                    self.disclose(rd, block)?;
                }
                self.sweep(log);
                Ok(Outcome::Accepted)
            }
            Err(Fail {
                wait: Some(why),
                error,
                ..
            }) => {
                if self.escrows.len() >= WAITING_EVENTS {
                    return err(format!(
                        "{}; and {WAITING_EVENTS} events already wait",
                        error.0
                    ));
                }
                self.escrows.push(Waiting { why, ..waiting });
                Ok(Outcome::Waits(why))
            }
            Err(fail) => Err(fail.error),
        }
    }

    /// The events that wait, each with what it waits for.
    pub fn escrowed(&self) -> impl Iterator<Item = (Wait, &Transaction)> {
        self.escrows.iter().map(|w| (w.why, &w.event))
    }

    /// Drops the waiting events `keep` does not keep: the caller's timeout. Nothing that was
    /// accepted goes.
    pub fn retain_escrowed(&mut self, mut keep: impl FnMut(Wait, &Transaction) -> bool) {
        self.escrows.retain(|w| keep(w.why, &w.event));
    }

    /// Tries the waiting events again: call it when the issuer's key event log has grown, or
    /// proofs were handed over.
    pub fn retry(&mut self, log: &Log) {
        self.sweep(log);
    }

    fn sweep(&mut self, log: &Log) {
        loop {
            let mut progress = false;
            for waiting in std::mem::take(&mut self.escrows) {
                match self.enter(waiting.event.clone(), log, None) {
                    Ok(()) => {
                        progress = true;
                        let rd = waiting.event.registry();
                        for block in waiting.blocks {
                            // A block that opens nothing is dropped. The event stands without it.
                            let _ = self.disclose(rd, block);
                        }
                    }
                    Err(Fail {
                        wait: Some(why), ..
                    }) => self.escrows.push(Waiting { why, ..waiting }),
                    // What a store does not give says nothing of the event: it stays.
                    Err(Fail { unread: true, .. }) => self.escrows.push(waiting),
                    // An event that can no longer hold is dropped.
                    Err(_) => {}
                }
            }
            if !progress || self.escrows.is_empty() {
                return;
            }
        }
    }

    /// Takes an event in, where one a recovery superseded is an error.
    fn enter(&mut self, event: Transaction, log: &Log, proof: Option<&merkle::Proof>) -> Taken<()> {
        match self.take(event, log, proof)? {
            Took::Superseded => Err(crate::Error(SUPERSEDED_ANCHOR.into()).into()),
            _ => Ok(()),
        }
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
        self.registries.trim();
        self.enter(event, log, Some(proof)).map_err(|f| f.error)?;
        self.sweep(log);
        Ok(())
    }

    /// Takes an event in. Gives whether it is new, already held, or superseded by a recovery
    /// that rolled back the key event that anchored it.
    fn take(
        &mut self,
        event: Transaction,
        log: &Log,
        proof: Option<&merkle::Proof>,
    ) -> Taken<Took> {
        let rd = event.registry().to_string();
        let sn = match event.ilk() {
            "rip" => 0,
            _ => event.sn(),
        };
        if [event.field("td"), event.field("b")]
            .iter()
            .any(|digest| digest.contains('\0'))
        {
            return Err(
                crate::Error("a digest in a registry event holds no zero byte".into()).into(),
            );
        }
        // An event already held was anchored when it was taken in.
        let registry = self.registry(&rd).map_err(unread)?;
        if let Some(registry) = &registry {
            if let Some((held, ..)) = registry.held_at(sn).map_err(unread)? {
                return if *held == event {
                    Ok(Took::Already)
                } else {
                    Err(crate::Error(format!(
                        "the registry holds another event at sequence number {sn:x}"
                    ))
                    .into())
                };
            }
        }
        let waiting = self.waiting.get(&(rd.clone(), sn)).cloned();
        // Where the issuer's log anchors the event, and the proof that showed it where one did.
        // `None` means a recovery superseded the key event that anchored it, so the event is
        // itself superseded rather than an error.
        let anchor = |issuer: &str| -> Taken<Option<(u128, Option<merkle::Proof>)>> {
            let Some(kel) = log.read(issuer).map_err(unread)? else {
                return wait(
                    Wait::Anchor,
                    format!("the key event log of the issuer {issuer} is not held"),
                );
            };
            let in_tree = |proof: &merkle::Proof| -> Taken<Option<(u128, Option<merkle::Proof>)>> {
                match merkle::anchored(&kel, &proof.root_of(event.said())?).map_err(unread)? {
                    Some(at) => Ok(Some((at, Some(proof.clone())))),
                    None if anchor_superseded(&kel, &event, Some(proof)).map_err(unread)? => Ok(None),
                    None => wait(
                        Wait::Anchor,
                        "the issuer's key event log anchors no Merkle root that holds this registry event",
                    ),
                }
            };
            match (
                proof,
                kel.find_seal(&event.seal()?).map_err(unread)?,
                &waiting,
            ) {
                (Some(proof), _, _) => in_tree(proof),
                (None, Some(at), _) => Ok(Some((at, None))),
                (None, None, Some(proof)) => in_tree(proof),
                (None, None, None) if anchor_superseded(&kel, &event, None).map_err(unread)? => {
                    Ok(None)
                }
                (None, None, None) => wait(
                    Wait::Anchor,
                    "the issuer's key event log does not anchor this registry event",
                ),
            }
        };
        if event.ilk() == "rip" {
            let issuer = event.field("i").to_string();
            let Some((at, proof)) = anchor(&issuer)? else {
                return Ok(Took::Superseded);
            };
            let past = self.registries.book().map(|book| Past {
                book: book.clone(),
                rd: rd.clone(),
            });
            let mut registry = Registry::new(issuer, event.clone(), past);
            registry.push(event, at, proof, None)?;
            self.waiting.remove(&(rd.clone(), 0));
            self.registries.insert(&rd, registry);
            self.touch(&rd, 0);
            return Ok(Took::New);
        }
        let Some(registry) = registry else {
            return wait(Wait::Registry, format!("the registry {rd} is not held"));
        };
        let Some((at, proof)) = anchor(&registry.issuer)? else {
            return Ok(Took::Superseded);
        };
        if sn != registry.length || event.field("p") != registry.latest.said() {
            let follows = "a registry event follows the one before it: the next sequence number, and its digest as prior";
            // One further on waits for those between. One in the next place names another prior.
            return match sn > registry.length {
                true => wait(Wait::Prior, follows),
                false => Err(crate::Error(follows.into()).into()),
            };
        }
        let disclosed = match event.ilk() {
            "bup" => registry
                .disclosed(event.field("b"))
                .map_err(unread)?
                .map(Cow::into_owned),
            _ => None,
        };
        drop(registry);
        self.held_mut(&rd)?.push(event, at, proof, disclosed)?;
        self.waiting.remove(&(rd.clone(), sn));
        self.touch(&rd, sn);
        Ok(Took::New)
    }

    /// Notes an event the store is to be told of, where the book does not hold it.
    fn touch(&mut self, rd: &str, sn: u128) {
        if self.registries.book().is_none() {
            self.touched.insert((rd.to_string(), sn));
        }
    }

    /// Takes in a disclosed blinded block. Its digest must hold and be the `b` of a blinded event
    /// of the registry.
    pub fn disclose(&mut self, rd: &str, block: Blinded) -> Result<()> {
        self.registries.trim();
        let registry = self.held_mut(rd)?;
        if !block.holds() {
            return err("the digest of the blinded block is not the digest of the block");
        }
        if !registry.is_blinded(&block.d)? {
            return err("no blinded event of the registry holds the digest of this block");
        }
        match &registry.past {
            Some(past) => past.disclose(&block)?,
            None => {
                let d = block.d.clone();
                registry.disclosed.insert(d.clone(), block);
                self.touched_blocks.insert((rd.to_string(), d));
            }
        }
        Ok(())
    }

    /// Unblinds every blinded event of the registry that the salt opens, given the credentials
    /// and states it may name, and holds the blocks found. It returns how many it found.
    pub fn disclose_with_salt(
        &mut self,
        rd: &str,
        salt: &[u8],
        tier: Tier,
        credentials: &[&str],
        states: &[&str],
        bound: Option<(u128, &str)>,
    ) -> Result<usize> {
        let Some(registry) = self.registry(rd)? else {
            return err(format!("the registry {rd} is not held"));
        };
        let mut found = Vec::new();
        for event in registry.events() {
            let event = event?;
            if event.ilk() != "bup" {
                continue;
            }
            let u = blind(salt, event.sn(), tier)?;
            if let Some(block) = unblind(event.field("b"), &u, credentials, states, bound) {
                found.push(block);
            }
        }
        let count = found.len();
        for block in found {
            self.disclose(rd, block)?;
        }
        Ok(count)
    }

    /// The registry's events in order, as messages to send: each with the place of the key
    /// event of its issuer that anchors it, and each blinded update with the block disclosed
    /// for it, where one was. With `credential`, a block goes with its update only where it
    /// names that credential or is a placeholder, so the state of any other credential stays
    /// hidden. Nothing where the registry is not held.
    pub fn replay(&self, rd: &str, credential: Option<&str>, log: &Log) -> Result<Vec<Message>> {
        let Some(registry) = self.registry(rd)? else {
            return Ok(Vec::new());
        };
        let kel = log.read(&registry.issuer)?;
        let mut out = Vec::new();
        for held in registry.held() {
            let (event, at, _) = held?;
            let mut message =
                Message::new(Event::body(said::kind_of(&event.sad)?, &event.raw)?, vec![]);
            let anchor = match &kel {
                Some(kel) => kel.event_at(at)?,
                None => None,
            };
            message.seal_source = anchor.map(|anchor| (at, anchor.said().to_string()));
            if event.ilk() == "bup" {
                let block = registry
                    .disclosed(event.field("b"))?
                    .filter(|b| credential.is_none_or(|named| b.td.is_empty() || b.td == named));
                message.blinded.extend(block.map(Cow::into_owned));
            }
            out.push(message);
        }
        Ok(out)
    }

    /// What the registry says about the credential (or the aggregate of a bulk-issued set) with
    /// this digest. An error where the store does not give what it holds: that is never a
    /// credential the registry does not name.
    pub fn state(&self, rd: &str, td: &str) -> Result<State> {
        match self.registry(rd)? {
            Some(registry) => registry.state(td),
            None => Ok(State::Unstated),
        }
    }
}

// ---- the store ----

const EVENTS: &str = "registry.event";
const BLOCKS: &str = "registry.block";
const ESCROWS: &str = "registry.escrow";
/// Of registries read through their store, and built again each time they open: the index of
/// their events, and the nodes of their book.
const INDEX: &str = "registry.index";
const NODES: &str = "registry.tree";

impl Persist for Registries {
    /// A registry event is one record under its registry and sequence number, with the proof it
    /// was taken in under where there was one. A disclosed block is a record under its registry
    /// and digest. The events that wait are a table, each with its blocks, and with the proof
    /// that was handed over for it where there was one.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let mut changes = match self.registries.book() {
            Some(book) => book.flush()?,
            None => Vec::new(),
        };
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
            changes.push(Change::put(
                EVENTS,
                store::key(&[&rd, &store::number(sn)]),
                event_record(event, registry.proofs.get(&sn)),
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
                block_record(block)?,
            ));
        }
        let mut waiting = Vec::new();
        for held in &self.escrows {
            let place = (held.event.registry().to_string(), held.event.sn());
            let blocks = held.blocks.iter().map(Blinded::attachment);
            let fields = json!({
                "proof": self.waiting.get(&place).map(merkle::Proof::to_json),
                "blocks": blocks.collect::<Result<Vec<String>>>()?,
            });
            waiting.push((
                held.event.said().as_bytes().to_vec(),
                store::pack(&fields, &held.event.raw),
            ));
        }
        changes.extend(saved.diff(ESCROWS, waiting));
        Ok(changes)
    }
}

fn event_record(event: &Transaction, proof: Option<&merkle::Proof>) -> Vec<u8> {
    let fields = json!({ "proof": proof.map(merkle::Proof::to_json) });
    store::pack(&fields, &event.raw)
}

fn block_record(block: &Blinded) -> Result<Vec<u8>> {
    Ok(Blinded::attach(std::slice::from_ref(block))?.into_bytes())
}

fn stored_event(value: &[u8]) -> Result<(Transaction, Option<merkle::Proof>)> {
    let (fields, body) = store::unpack(value)?;
    let kind = match body.first() {
        Some(b'-') => Kind::Cesr,
        _ => Kind::Json,
    };
    let event = Transaction::from_bytes(kind, body)?;
    let proof = match &fields["proof"] {
        Value::Null => None,
        proof => Some(merkle::Proof::read(proof)?),
    };
    Ok((event, proof))
}

fn stored_blocks(value: Vec<u8>) -> Result<Vec<Blinded>> {
    let text = String::from_utf8(value)
        .map_err(|_| crate::Error("a stored blinded block is not text".into()))?;
    Blinded::read(&text)
}

impl Registries {
    /// The registries a store holds. Every stored event is taken in again as when it arrived,
    /// so the issuer's key event log in `log` must anchor each, and every disclosed block is
    /// held to its digest and its event again. A stored event that does not hold is an error,
    /// except one whose anchor a recovery of the issuer superseded: it is left out.
    pub fn open(store: &dyn Store, log: &Log) -> Result<Self> {
        let mut held = Self::new();
        for found in paged(store, EVENTS) {
            let (key, value) = found?;
            held.take_stored(&key, &value, log)?;
        }
        for found in paged(store, BLOCKS) {
            let (key, value) = found?;
            held.disclose_stored(&key, value)?;
        }
        held.touched.clear();
        held.touched_blocks.clear();
        held.truncated.clear();
        held.offer_stored(store, log)?;
        Ok(held)
    }

    /// The same, read through the store: each stored event is taken in again as
    /// [`Registries::open`] does, one registry at a time, and is out of memory again before the
    /// next few are read. At most `limit` registries stay in memory, and of each only its
    /// first and its latest event. The rest is read from the store when it is asked for, and
    /// held to a digest, in memory, of every record taken in: a record that was altered or
    /// removed is an error.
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
        for found in paged(store, EVENTS) {
            let (key, value) = found?;
            held.registries.trim();
            held.take_stored(&key, &value, log)?;
            if book.owed() >= BATCH {
                book.settle(&mut writer)?;
            }
        }
        for found in paged(store, BLOCKS) {
            let (key, value) = found?;
            held.disclose_stored(&key, value)?;
            if book.owed() >= BATCH {
                book.settle(&mut writer)?;
            }
        }
        book.settle(&mut writer)?;
        held.offer_stored(store, log)?;
        held.registries.trim();
        Ok(held)
    }

    /// Offers the stored events that wait again, now that every event taken in is held.
    fn offer_stored(&mut self, store: &dyn Store, log: &Log) -> Result<()> {
        for found in paged(store, ESCROWS) {
            let value = found?.1;
            let (event, proof) = stored_event(&value)?;
            let (fields, _) = store::unpack(&value)?;
            let mut blocks = Vec::new();
            for attached in fields["blocks"].as_array().into_iter().flatten() {
                blocks.extend(Blinded::read(attached.as_str().unwrap_or_default())?);
            }
            if let Some(proof) = proof {
                let place = (event.registry().to_string(), event.sn());
                self.waiting.insert(place, proof);
            }
            // One that is taken in now is new to the store, and is written with the next changes.
            let _ = self.receive(event, blocks, log);
        }
        Ok(())
    }

    fn take_stored(&mut self, key: &[u8], value: &[u8], log: &Log) -> Result<()> {
        if store::parts(key)?.len() != 2 {
            return err("a registry event of the store has a key of two parts");
        }
        let (event, proof) = stored_event(value)?;
        let said = event.said().to_string();
        let rd = event.registry().to_string();
        let place = store::key(&[&rd, &store::number(event.sn())]);
        // A recovery superseded the anchor of an earlier event of this registry, so the rest of
        // it is rolled back: skip this one too, rather than take it onto a broken chain.
        if self.truncated.contains(&rd) {
            return Ok(());
        }
        let took = self.take(event, log, proof.as_ref()).map_err(|e| {
            crate::Error(format!(
                "the store holds the registry event {said}, which does not hold: {}",
                e.error.0
            ))
        })?;
        match took {
            // The recovery orphaned this event: roll the registry back from here and keep opening.
            Took::Superseded => {
                self.truncated.insert(rd);
                Ok(())
            }
            Took::New if place == key => Ok(()),
            _ => err(format!(
                "the store holds the registry event {said} under a key that is not its place"
            )),
        }
    }

    fn disclose_stored(&mut self, key: &[u8], value: Vec<u8>) -> Result<()> {
        let rd = store::parts(key)?.remove(0);
        for block in stored_blocks(value)? {
            if key != store::key(&[&rd, &block.d]) {
                return err(format!(
                    "the store holds the blinded block {} under a key that is not its place",
                    block.d
                ));
            }
            // A block of an event a recovery rolled back has no event to hold it. It is skipped,
            // not an error: its record stays in the store until a later event takes the orphaned
            // event's place, so any recovery of the issuer accounts for it.
            if let Err(e) = self.disclose(&rd, block) {
                if self.truncated.contains(&rd) {
                    continue;
                }
                return Err(e);
            }
        }
        Ok(())
    }
}
