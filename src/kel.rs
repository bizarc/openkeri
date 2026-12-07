//! Key event logs. A log accepts an event only when it follows from the key
//! state before it:
//!
//! - **inception**: the identifier is derived from the event (its digest, or
//!   its one key); the signatures meet the event's own threshold;
//! - **rotation**: the keys revealed are the ones the prior establishment
//!   event committed to by digest, enough of them to meet that event's next
//!   threshold, and the signatures also meet the new threshold;
//! - **interaction**: the signatures meet the current threshold;
//! - **every event**: the sequence number and prior digest continue the log,
//!   and enough of the identifier's witnesses signed it;
//! - **delegated events**: the delegator's log anchors the event in a seal.
//!
//! A second, validly signed event at a sequence number the log already holds
//! is a fork. The log records it and reports itself duplicitous, with one
//! exception the specification makes for recovery: a rotation supersedes an
//! interaction, and every event after it, when no rotation has been accepted
//! at or after that sequence number. An interaction offered where the log
//! holds a rotation is refused as superseded, and is no fork.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::cesr;
use crate::digest;
use crate::error::{err, Result};
use crate::event::{Event, Message};
use crate::keys::{self, verify};
use crate::said;
use crate::threshold::Threshold;

/// The state an identifier's log has reached at one event.
#[derive(Debug, Clone, PartialEq)]
pub struct KeyState {
    pub pre: String,
    pub sn: u64,
    /// The digest of the event at `sn`.
    pub said: String,
    pub keys: Vec<String>,
    pub threshold: Threshold,
    /// Digests of the keys the next rotation must reveal. Empty when the identifier is abandoned.
    pub next: Vec<String>,
    pub next_threshold: Threshold,
    pub witnesses: Vec<String>,
    pub witness_threshold: u64,
    /// The sequence number of the latest inception or rotation.
    pub last_establishment: u64,
    pub delegator: Option<String>,
    /// The inception's configuration traits.
    pub config: Vec<String>,
}

impl KeyState {
    /// Whether the identifier can still issue events: its keys can rotate.
    pub fn transferable(&self) -> bool {
        !self.next.is_empty() && !matches!(keys::is_transferable(&self.pre), Ok(false))
    }
}

/// What a log did with a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The event continues the log.
    Accepted,
    /// The log already holds this event.
    Duplicate,
    /// A rotation superseded this many events, from an interaction on.
    Recovered(usize),
    /// A second valid event at a sequence number the log holds: a fork.
    Duplicitous,
    /// A receipt message added this many receipts to the event it names.
    Receipted(usize),
}

/// One identifier's accepted events, each with the state it produced.
#[derive(Debug, Clone, Default)]
pub struct Kel {
    entries: Vec<(Message, KeyState)>,
    /// Valid events that contradict the log.
    pub forks: Vec<Message>,
    /// Events a recovery rotation replaced.
    pub superseded: Vec<Message>,
}

impl Kel {
    pub fn state(&self) -> Option<&KeyState> {
        self.entries.last().map(|(_, s)| s)
    }

    /// The key state as of the event at `sn`.
    pub fn state_at(&self, sn: u64) -> Option<&KeyState> {
        self.entries.get(sn as usize).map(|(_, s)| s)
    }

    pub fn messages(&self) -> impl Iterator<Item = &Message> {
        self.entries.iter().map(|(m, _)| m)
    }

    pub fn event_at(&self, sn: u64) -> Option<&Event> {
        self.entries.get(sn as usize).map(|(m, _)| &m.event)
    }

    pub fn is_duplicitous(&self) -> bool {
        !self.forks.is_empty()
    }

    /// The sequence number of the accepted event that anchors a seal naming this event.
    pub fn anchor_of(&self, pre: &str, sn: u64, said: &str) -> Option<u64> {
        let s = format!("{sn:x}");
        let names = |a: &Value| {
            a.get("i").and_then(Value::as_str) == Some(pre)
                && a.get("s").and_then(Value::as_str) == Some(&s)
                && a.get("d").and_then(Value::as_str) == Some(said)
        };
        self.entries
            .iter()
            .position(|(m, _)| m.event.anchors().iter().any(names))
            .map(|i| i as u64)
    }
}

/// The logs a verifier holds, by identifier. A delegated event is checked against its delegator's log here.
#[derive(Debug, Clone, Default)]
pub struct Log {
    kels: BTreeMap<String, Kel>,
}

impl Log {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn kel(&self, pre: &str) -> Option<&Kel> {
        self.kels.get(pre)
    }

    pub fn identifiers(&self) -> impl Iterator<Item = &String> {
        self.kels.keys()
    }

    /// Every message of a stream, in order; stops at the first that is refused.
    pub fn process_stream(&mut self, text: &str) -> Result<Vec<Outcome>> {
        Message::parse_stream(text)?
            .into_iter()
            .map(|m| self.process(m))
            .collect()
    }

    /// Every message of a stream of bytes: events in JSON, CBOR or MessagePack with attachments in
    /// text or binary. Stops at the first that is refused.
    pub fn process_bytes(&mut self, bytes: &[u8]) -> Result<Vec<Outcome>> {
        Message::parse_bytes(bytes)?
            .into_iter()
            .map(|m| self.process(m))
            .collect()
    }

    /// Checks one message against the log of its identifier and, where it holds, takes it in.
    pub fn process(&mut self, message: Message) -> Result<Outcome> {
        let event = &message.event;
        let pre = event.pre().to_string();
        let sn = event.sn()?;
        if event.ilk() == "rct" {
            return self.receipt(&message);
        }
        if !matches!(event.ilk(), "icp" | "rot" | "ixn" | "dip" | "drt") {
            return err(format!("'{}' is not a key event", event.ilk()));
        }
        let held = self
            .kels
            .get(&pre)
            .map(|k| k.entries.len() as u64)
            .unwrap_or(0);
        if sn > held {
            return err(format!("the event at sequence number {sn} is out of order: the log of {pre} holds {held} events"));
        }
        let kel = self.kels.get(&pre);
        let prior = match sn {
            0 => None,
            _ => kel.and_then(|k| k.state_at(sn - 1)),
        };
        if sn < held {
            let kel = kel.expect("held events");
            if kel.entries[sn as usize].0.event.said() == event.said() {
                return Ok(Outcome::Duplicate);
            }
            // A contradicting event counts only when it is itself valid: anyone can write an unsigned one.
            let state = self.validate(prior, &message)?;
            let rotation = matches!(event.ilk(), "rot" | "drt");
            let over_interaction = kel.entries[sn as usize].0.event.ilk() == "ixn";
            // An interaction where the log holds a rotation is stale: the rotation superseded it, or
            // would have. Taking it as a fork would let a compromised signing key spoil a recovered log.
            if !rotation && !over_interaction {
                return err("the log holds a rotation at this sequence number, which supersedes an interaction");
            }
            let recovers = rotation
                && over_interaction
                && kel.state().expect("held events").last_establishment < sn;
            let kel = self.kels.get_mut(&pre).expect("held events");
            if recovers {
                let replaced: Vec<Message> =
                    kel.entries.drain(sn as usize..).map(|(m, _)| m).collect();
                let count = replaced.len();
                kel.superseded.extend(replaced);
                kel.entries.push((message, state));
                return Ok(Outcome::Recovered(count));
            }
            if !kel
                .forks
                .iter()
                .any(|f| f.event.said() == message.event.said())
            {
                kel.forks.push(message);
            }
            return Ok(Outcome::Duplicitous);
        }
        let state = self.validate(prior, &message)?;
        self.kels
            .entry(pre)
            .or_default()
            .entries
            .push((message, state));
        Ok(Outcome::Accepted)
    }

    /// A receipt message: each receipt it carries is checked against the witnesses in force at the
    /// event it names, and those that are new are added to that event. A receipt for an event the log
    /// does not hold is refused; nothing here waits for an event to arrive.
    fn receipt(&mut self, message: &Message) -> Result<Outcome> {
        let (pre, sn, said) = (
            message.event.pre(),
            message.event.sn()?,
            message.event.said(),
        );
        let Some((held, state)) = self
            .kels
            .get_mut(pre)
            .and_then(|k| k.entries.get_mut(sn as usize))
            .filter(|(m, _)| m.event.said() == said)
        else {
            return err(format!(
                "the receipt names an event that the log of {pre} does not hold at sequence number {sn}"
            ));
        };
        let raw = held.event.raw.clone();
        let mut added = 0;
        for signature in &message.witness_signatures {
            let Some(witness) = state.witnesses.get(signature.index as usize) else {
                return err(format!(
                    "a receipt names witness {} and the event has {} witnesses",
                    signature.index,
                    state.witnesses.len()
                ));
            };
            if !verify(witness, &raw, &signature.raw)? {
                return err(format!(
                    "the receipt of witness {} does not verify",
                    signature.index
                ));
            }
        }
        for (key, signature) in &message.receipts {
            if !verify(key, &raw, signature)? {
                return err(format!("the receipt by {key} does not verify"));
            }
        }
        // A witness has receipted once, whether by its place in the list or by its key.
        let has = |held: &Message, index: usize, key: &str| {
            held.witness_signatures
                .iter()
                .any(|s| s.index as usize == index)
                || held.receipts.iter().any(|(k, _)| k == key)
        };
        for signature in &message.witness_signatures {
            let key = &state.witnesses[signature.index as usize];
            if !has(held, signature.index as usize, key) {
                held.witness_signatures.push(signature.clone());
                added += 1;
            }
        }
        for (key, signature) in &message.receipts {
            let index = state.witnesses.iter().position(|w| w == key);
            let known = match index {
                Some(index) => has(held, index, key),
                None => held.receipts.iter().any(|(k, _)| k == key),
            };
            if !known {
                held.receipts.push((key.clone(), signature.clone()));
                added += 1;
            }
        }
        Ok(Outcome::Receipted(added))
    }

    /// The state `message` produces from `prior`, or why it does not follow.
    fn validate(&self, prior: Option<&KeyState>, message: &Message) -> Result<KeyState> {
        let event = &message.event;
        let ked = &event.ked;
        let ilk = event.ilk();
        let sn = event.sn()?;
        let state = match (ilk, prior) {
            ("icp" | "dip", None) => inception_state(event)?,
            ("icp" | "dip", Some(_)) => return err("an inception is the first event of a log"),
            (_, None) => {
                return err(format!(
                    "the log of {} has no event before sequence number {sn}",
                    event.pre()
                ))
            }
            (_, Some(prior)) => {
                if !prior.transferable() {
                    return err("the identifier is abandoned or non-transferable and takes no further events");
                }
                if said::text(ked, "p")? != prior.said {
                    return err(
                        "the event's prior digest is not the digest of the event before it",
                    );
                }
                match ilk {
                    "ixn" if prior.config.iter().any(|c| c == "EO") => {
                        return err("the identifier accepts establishment events only")
                    }
                    "ixn" => KeyState {
                        sn,
                        said: event.said().to_string(),
                        ..prior.clone()
                    },
                    _ => rotation_state(prior, message)?,
                }
            }
        };

        // The controller's signatures, against the keys in force for this event.
        let mut signed = Vec::new();
        for signature in &message.signatures {
            let Some(key) = state.keys.get(signature.index as usize) else {
                return err(format!(
                    "a signature names key {} and the event has {} keys",
                    signature.index,
                    state.keys.len()
                ));
            };
            if !verify(key, &event.raw, &signature.raw)? {
                return err(format!(
                    "the signature of key {} does not verify",
                    signature.index
                ));
            }
            signed.push(signature.index);
        }
        if !state.threshold.satisfied_by(&signed) {
            return err("the signatures do not meet the signing threshold");
        }

        // Witness receipts, against the witnesses in force after this event.
        let mut receipted = Vec::new();
        for signature in &message.witness_signatures {
            let Some(witness) = state.witnesses.get(signature.index as usize) else {
                return err(format!(
                    "a receipt names witness {} and the event has {} witnesses",
                    signature.index,
                    state.witnesses.len()
                ));
            };
            if !verify(witness, &event.raw, &signature.raw)? {
                return err(format!(
                    "the receipt of witness {} does not verify",
                    signature.index
                ));
            }
            receipted.push(signature.index);
        }
        for (key, signature) in &message.receipts {
            if let Some(index) = state.witnesses.iter().position(|w| w == key) {
                if !verify(key, &event.raw, signature)? {
                    return err(format!("the receipt of witness {index} does not verify"));
                }
                receipted.push(index as u32);
            }
        }
        receipted.sort_unstable();
        receipted.dedup();
        if (receipted.len() as u64) < state.witness_threshold {
            return err(format!(
                "the event needs {} witness receipts and has {}",
                state.witness_threshold,
                receipted.len()
            ));
        }

        // A delegated event holds only when its delegator anchored it.
        if matches!(ilk, "dip" | "drt") {
            let delegator = state
                .delegator
                .as_deref()
                .ok_or_else(|| crate::Error("a delegated event names no delegator".into()))?;
            let Some(kel) = self.kels.get(delegator) else {
                return err(format!("the log of the delegator {delegator} is not held"));
            };
            if kel
                .state()
                .is_some_and(|s| s.config.iter().any(|c| c == "DND"))
            {
                return err("the delegator does not delegate");
            }
            let anchored = match &message.seal_source {
                Some((at, digest)) => {
                    kel.event_at(*at).is_some_and(|e| e.said() == digest)
                        && kel.anchor_of(event.pre(), sn, event.said()) == Some(*at)
                }
                None => kel.anchor_of(event.pre(), sn, event.said()).is_some(),
            };
            if !anchored {
                return err("the delegator's log does not anchor this event");
            }
        }
        Ok(state)
    }
}

fn witness_terms(witnesses: &[String], threshold: u64) -> Result<()> {
    for (i, w) in witnesses.iter().enumerate() {
        if witnesses[..i].contains(w) {
            return err(format!("the witness {w} is listed twice"));
        }
        // A witness is named by a key that cannot rotate: its receipts are checked against that key alone.
        if !matches!(keys::is_transferable(w), Ok(false)) {
            return err(format!(
                "the witness {w} is not named by a non-transferable key: a witness's key cannot rotate"
            ));
        }
    }
    let n = witnesses.len() as u64;
    if threshold > n || (n > 0 && threshold == 0) {
        return err(format!(
            "a witness threshold of {threshold} does not fit {n} witnesses"
        ));
    }
    Ok(())
}

fn key_terms(ked: &said::Sad) -> Result<(Vec<String>, Threshold, Vec<String>, Threshold)> {
    let keys = said::texts(ked, "k")?;
    let threshold = Threshold::from_json(ked.get("kt").unwrap_or(&Value::Null))?;
    let next = said::texts(ked, "n")?;
    let next_threshold = Threshold::from_json(ked.get("nt").unwrap_or(&Value::Null))?;
    if keys.is_empty() || threshold == Threshold::Simple(0) || !threshold.fits(keys.len()) {
        return err("the signing threshold does not fit the keys");
    }
    if !next_threshold.fits(next.len())
        || (next.is_empty() != (next_threshold == Threshold::Simple(0)))
    {
        return err("the next threshold does not fit the next keys");
    }
    for commitment in &next {
        cesr::decode(commitment)?;
        if digest::code_of(commitment).is_none() {
            return err(format!(
                "the next key commitment {commitment} is not a digest"
            ));
        }
    }
    Ok((keys, threshold, next, next_threshold))
}

fn inception_state(event: &Event) -> Result<KeyState> {
    let ked = &event.ked;
    let pre = event.pre();
    let (keys, threshold, next, next_threshold) = key_terms(ked)?;
    let witnesses = said::texts(ked, "b")?;
    let witness_threshold = said::hex(ked, "bt")?;
    witness_terms(&witnesses, witness_threshold)?;
    let delegator = match event.ilk() {
        "dip" => Some(said::text(ked, "di")?.to_string()),
        _ => None,
    };
    // The identifier is bound to the event: its digest, or its one key.
    let (code, _) = cesr::decode(pre)?;
    match (digest::code_of(pre), keys::is_transferable(pre)) {
        (Some(_), _) if pre == event.said() => {}
        (Some(_), _) => {
            return err("the identifier is a digest and is not the digest of its inception")
        }
        (None, Ok(_)) if delegator.is_some() => {
            return err("a delegated identifier is the digest of its inception")
        }
        (None, Ok(_)) if keys != [pre.to_string()] => {
            return err("the identifier is a key and is not the event's one key")
        }
        (None, Ok(true)) => {}
        (None, Ok(false))
            if !next.is_empty() || !witnesses.is_empty() || !event.anchors().is_empty() =>
        {
            return err(
                "a non-transferable identifier has no next keys, witnesses or anchored data",
            );
        }
        (None, Ok(false)) => {}
        (None, Err(_)) => return err(format!("'{code}' is not an identifier code")),
    }
    Ok(KeyState {
        pre: pre.to_string(),
        sn: 0,
        said: event.said().to_string(),
        keys,
        threshold,
        next,
        next_threshold,
        witnesses,
        witness_threshold,
        last_establishment: 0,
        delegator,
        config: said::texts(ked, "c")?,
    })
}

fn rotation_state(prior: &KeyState, message: &Message) -> Result<KeyState> {
    let event = &message.event;
    let ked = &event.ked;
    if (event.ilk() == "drt") != prior.delegator.is_some() {
        return err("a delegated identifier rotates with a delegated rotation, and no other identifier does");
    }
    let (keys, threshold, next, next_threshold) = key_terms(ked)?;

    // Pre-rotation: each signing key that claims a place in the prior next-key list must be the key
    // committed to there, and the keys so revealed must meet the prior next threshold.
    let mut revealed = Vec::new();
    for signature in &message.signatures {
        let Some(place) = signature.ondex else {
            continue;
        };
        let key = keys.get(signature.index as usize);
        let commitment = prior.next.get(place as usize);
        match (key, commitment) {
            (Some(key), Some(commitment)) if digest::holds(commitment, key.as_bytes())? => {
                revealed.push(place)
            }
            _ => {
                return err(format!(
                    "key {} is not the key the prior event committed to at place {place}",
                    signature.index
                ))
            }
        }
    }
    if !prior.next_threshold.satisfied_by(&revealed) {
        return err(
            "the keys revealed do not meet the next threshold of the prior establishment event",
        );
    }

    let cuts = said::texts(ked, "br")?;
    let adds = said::texts(ked, "ba")?;
    for cut in &cuts {
        if !prior.witnesses.contains(cut) {
            return err(format!(
                "the rotation removes {cut}, which is not a witness"
            ));
        }
    }
    for add in &adds {
        if prior.witnesses.contains(add) {
            return err(format!(
                "the rotation adds {add}, which is already a witness"
            ));
        }
    }
    let mut witnesses: Vec<String> = prior
        .witnesses
        .iter()
        .filter(|w| !cuts.contains(w))
        .cloned()
        .collect();
    witnesses.extend(adds);
    let witness_threshold = said::hex(ked, "bt")?;
    witness_terms(&witnesses, witness_threshold)?;

    // A version 2 rotation holds configuration traits. The ones that say what kind of log this is
    // belong to the inception alone.
    let mut config = prior.config.clone();
    if ked.contains_key("c") {
        for trait_ in said::texts(ked, "c")? {
            if matches!(trait_.as_str(), "EO" | "DND" | "DID") {
                return err(format!(
                    "the configuration trait {trait_} is set at inception only, and a rotation states it"
                ));
            }
            config.push(trait_);
        }
    }

    let sn = event.sn()?;
    Ok(KeyState {
        sn,
        said: event.said().to_string(),
        keys,
        threshold,
        next,
        next_threshold,
        witnesses,
        witness_threshold,
        last_establishment: sn,
        config,
        ..prior.clone()
    })
}
