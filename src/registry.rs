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

use std::collections::BTreeMap;

use serde_json::Value;

use crate::cesr::{self, Primitive};
use crate::digest;
use crate::error::{err, Result};
use crate::event::Format;
use crate::kel::Log;
use crate::merkle;
use crate::native;
use crate::said::{self, Kind, Sad, Version};
use crate::salt::{self, Tier};
use crate::seal::Seal;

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
}

/// The registries a verifier holds, by digest of their inception.
#[derive(Debug, Clone, Default)]
pub struct Registries {
    registries: BTreeMap<String, Registry>,
}

impl Registries {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn registry(&self, rd: &str) -> Option<&Registry> {
        self.registries.get(rd)
    }

    /// Takes in one registry event, when the issuer's key event log in `log` anchors it with a
    /// seal of its sequence number and digest. Events come in order; an event already held is
    /// accepted again, and another event at a number already held is refused.
    pub fn process(&mut self, event: Transaction, log: &Log) -> Result<()> {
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
        self.take(event, log, Some(proof))
    }

    fn take(&mut self, event: Transaction, log: &Log, proof: Option<&merkle::Proof>) -> Result<()> {
        let anchor = |issuer: &str| -> Result<u128> {
            let Some(kel) = log.kel(issuer) else {
                return err(format!(
                    "the key event log of the issuer {issuer} is not held"
                ));
            };
            match proof {
                None => kel.find_seal(&event.seal()?).ok_or_else(|| {
                    crate::Error(
                        "the issuer's key event log does not anchor this registry event".into(),
                    )
                }),
                Some(proof) => merkle::anchored(kel, &proof.root_of(event.said())?).ok_or_else(|| {
                    crate::Error(
                        "the issuer's key event log anchors no Merkle root that holds this registry event".into(),
                    )
                }),
            }
        };
        let rd = event.registry().to_string();
        if event.ilk() == "rip" {
            let issuer = event.field("i").to_string();
            let at = anchor(&issuer)?;
            self.registries.entry(rd).or_insert(Registry {
                issuer,
                events: vec![(event, at)],
                disclosed: BTreeMap::new(),
            });
            return Ok(());
        }
        let Some(registry) = self.registries.get(&rd) else {
            return err(format!("the registry {rd} is not held"));
        };
        let at = anchor(&registry.issuer)?;
        let sn = event.sn();
        let held = registry.events.len() as u128;
        if sn < held {
            return if registry.events[sn as usize].0 == event {
                Ok(())
            } else {
                err(format!(
                    "the registry holds another event at sequence number {sn:x}"
                ))
            };
        }
        let last = &registry.events[registry.events.len() - 1].0;
        if sn != held || event.field("p") != last.said() {
            return err(
                "a registry event follows the one before it: the next sequence number, and its digest as prior",
            );
        }
        let registry = self.registries.get_mut(&rd).expect("held");
        registry.events.push((event, at));
        Ok(())
    }

    /// Takes in a disclosed blinded block. Its digest must hold and be the `b` of a blinded event
    /// of the registry.
    pub fn disclose(&mut self, rd: &str, block: Blinded) -> Result<()> {
        let Some(registry) = self.registries.get_mut(rd) else {
            return err(format!("the registry {rd} is not held"));
        };
        if !block.holds() {
            return err("the digest of the blinded block is not the digest of the block");
        }
        if !registry
            .events()
            .any(|e| e.ilk() == "bup" && e.field("b") == block.d)
        {
            return err("no blinded event of the registry holds the digest of this block");
        }
        registry.disclosed.insert(block.d.clone(), block);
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
        let Some(registry) = self.registries.get(rd) else {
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
            self.disclose(rd, block)?;
        }
        Ok(count)
    }

    /// What the registry says about the credential (or the aggregate of a bulk-issued set) with
    /// this digest.
    pub fn state(&self, rd: &str, td: &str) -> State {
        let Some(registry) = self.registries.get(rd) else {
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
