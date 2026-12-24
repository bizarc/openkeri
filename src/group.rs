//! Coordination of a multi-signature group, after keripy.
//!
//! A group identifier has several members, each with one key in the group's
//! key list. An event of the group needs signatures from members enough to
//! meet its threshold, and the members are in different places. One member
//! proposes the event to the others in an exchange message; each member that
//! agrees signs the same event and sends its own message; each gathers the
//! signatures until the threshold is met, and the event is then complete.
//!
//! Neither specification defines this. The routes and the payload are
//! keripy's: an `exn` with the route `/multisig/icp`, `/multisig/rot` or
//! `/multisig/ixn`, the attributes `gid` (the group), `smids` (the members
//! that sign) and `rmids` (the members that rotate), and the proposed event
//! embedded under its type. The member's signature on the proposed event
//! rides as a signature on that part of the message.
//!
//! An exchange message the group sends, such as a grant or an admit of the
//! credential exchange, is proposed the same way under `/multisig/exn`. It is
//! signed by the group as a routed message is, under the group's latest
//! establishment event, so a member's signature on it rides as an endorsement
//! by the group on that part, as keripy's does, and the message complete
//! carries the signatures gathered as one endorsement.

use std::collections::BTreeMap;

use serde_json::{json, Value};

use crate::cesr::IndexedSignature;
use crate::error::{err, Result};
use crate::event::{Endorsement, Event, Format, Message, Pathed};
use crate::kel::Log;
use crate::keys::{self, Algorithm, Sign};
use crate::routed::{self, Checked, Heading};
use crate::said::{self, Sad};
use crate::store::{self, Change, Persist, Saved, Store};
use crate::threshold::Threshold;

/// keripy's routes for group coordination. This module builds and reads the first three; the
/// others carry registry events, replies and exchange messages for a group to sign, in the same
/// envelope ([`propose_other`]).
pub const ROUTES: [&str; 8] = [
    "/multisig/icp",
    "/multisig/rot",
    "/multisig/ixn",
    "/multisig/vcp",
    "/multisig/iss",
    "/multisig/rev",
    "/multisig/rpy",
    "/multisig/exn",
];

/// The label a group event is embedded under, which also ends its route.
fn label(event: &Event) -> Result<&'static str> {
    Ok(match event.ilk() {
        "icp" | "dip" => "icp",
        "rot" | "drt" => "rot",
        "ixn" => "ixn",
        "exn" | "xip" => "exn",
        other => {
            return err(format!(
                "'{other}' is not an event a group signs as a key event"
            ))
        }
    })
}

/// A member's proposal of a group event, or its agreement to one: the same message either way.
#[derive(Debug, Clone, Copy)]
pub struct Proposal<'a> {
    /// The member that sends it.
    pub member: &'a str,
    pub dt: &'a str,
    /// The members with a signing key in the group, in the order of the group's keys.
    pub signing: &'a [String],
    /// The members with a rotation key. keripy leaves this out for an interaction.
    pub rotating: &'a [String],
    pub event: &'a Event,
}

/// The exchange message for a proposal. `receiver` may be empty: keripy sends one copy to each
/// other member.
pub fn propose(proposal: &Proposal, receiver: &str, format: Format) -> Result<Event> {
    let event = proposal.event;
    let label = label(event)?;
    let mut a = Sad::new();
    a.insert("gid".into(), json!(event.pre()));
    a.insert("smids".into(), json!(proposal.signing));
    if label != "ixn" {
        a.insert("rmids".into(), json!(proposal.rotating));
    }
    propose_other(
        proposal.member,
        proposal.dt,
        &format!("/multisig/{label}"),
        a,
        vec![(label, Value::Object(event.ked.clone()))],
        receiver,
        format,
    )
}

/// The same envelope for anything else a group signs together: one of [`ROUTES`], attributes
/// that begin with `gid`, and the messages to sign, each under its label.
pub fn propose_other(
    member: &str,
    dt: &str,
    route: &str,
    mut a: Sad,
    embeds: Vec<(&str, Value)>,
    receiver: &str,
    format: Format,
) -> Result<Event> {
    if !ROUTES.contains(&route) {
        return err(format!("'{route}' is not a group coordination route"));
    }
    if !a.contains_key("gid") {
        return err("a group coordination message names its group in 'gid'");
    }
    let heading = Heading {
        sender: member,
        dt,
        route,
    };
    if format.version == 2 {
        a.extend(embeds.into_iter().map(|(k, v)| (k.to_string(), v)));
        return routed::exchange(heading, receiver, None, Sad::new(), a, format);
    }
    routed::exchange_with(
        heading,
        receiver,
        None,
        Sad::new(),
        a,
        routed::embed(embeds)?,
        format,
    )
}

/// The group event a coordination message proposes, and the path to it in the message.
pub fn proposed(exn: &Event) -> Result<(Event, String)> {
    let route = said::text(&exn.ked, "r")?;
    let Some(label) = route.strip_prefix("/multisig/") else {
        return err(format!("'{route}' is not a group coordination route"));
    };
    let Some((Value::Object(ked), path)) = routed::embedded(exn, label) else {
        return err(format!("the message embeds no '{label}' event"));
    };
    Ok((Event::from_sad(ked.clone())?, path))
}

/// The signatures of a group's members on one event of the group, gathered until they meet the
/// threshold.
#[derive(Debug, Clone)]
pub struct Gathering {
    event: Event,
    keys: Vec<String>,
    threshold: Threshold,
    /// For a rotation: the next key digests the prior establishment event committed to, and
    /// their threshold, which the keys that sign it must also meet.
    prior_next: Option<(Vec<String>, Threshold)>,
    /// For an exchange message: the group's establishment event its signatures are made under.
    endorsed_at: Option<(u128, String)>,
    signatures: Vec<IndexedSignature>,
}

impl Gathering {
    /// Starts gathering for an event. The keys that sign it are its own for an establishment
    /// event, and the group's keys as the log holds them for an interaction.
    pub fn new(event: Event, log: &Log) -> Result<Self> {
        if label(&event)? == "exn" {
            // An exchange message is signed with the group's keys as the log holds them.
            let group = routed::sender(&event).to_string();
            let Some(kel) = log.read(&group)? else {
                return err(format!("the log of the group {group} is not held"));
            };
            let (Some(state), Some(established)) = (kel.state(), kel.last_establishment()?) else {
                return err(format!("the log of the group {group} holds no events"));
            };
            return Ok(Self {
                keys: state.keys.clone(),
                threshold: state.threshold.clone(),
                prior_next: None,
                endorsed_at: Some((state.last_establishment, established.said().to_string())),
                signatures: vec![],
                event,
            });
        }
        let state = log.state_after(&Message::new(event.clone(), vec![]))?;
        let prior_next = match event.ilk() {
            "rot" | "drt" => log
                .prior(event.pre(), event.sn()?)?
                .map(|prior| (prior.next, prior.next_threshold)),
            _ => None,
        };
        Ok(Self {
            event,
            keys: state.keys,
            threshold: state.threshold,
            prior_next,
            endorsed_at: None,
            signatures: vec![],
        })
    }

    pub fn event(&self) -> &Event {
        &self.event
    }

    /// A member's own signature, at the place of its key among the group's keys. For a
    /// rotation it also names the place of the key's digest among the prior event's next key
    /// digests, or none where the prior event did not commit to the key: a member the rotation
    /// brings in, say. It is added to those gathered and given back, to send to the other
    /// members. An error where the key does not sign.
    pub fn sign(&mut self, signer: &dyn Sign) -> Result<IndexedSignature> {
        let key = signer.public_key();
        let Some(index) = self.keys.iter().position(|k| *k == key) else {
            return err("the key is not one of the group's keys for this event");
        };
        let signed = keys::signature_by(signer, &key, &self.event.raw)?;
        let mut signature = IndexedSignature {
            algorithm: Algorithm::of_key(&key)?.0,
            ..IndexedSignature::both(index as u32, signed)
        };
        if let Some((next, _)) = &self.prior_next {
            let mut ondex = None;
            for (place, digest) in next.iter().enumerate() {
                if crate::digest::holds(digest, key.as_bytes())? {
                    ondex = Some(place as u32);
                    break;
                }
            }
            signature.ondex = ondex;
        }
        self.add(signature.clone())?;
        Ok(signature)
    }

    /// Adds a member's signature once it verifies against the group key it names. Gives whether
    /// it was new.
    pub fn add(&mut self, signature: IndexedSignature) -> Result<bool> {
        let Some(key) = self.keys.get(signature.index as usize) else {
            return err(format!(
                "a signature names key {} and the group has {} keys",
                signature.index,
                self.keys.len()
            ));
        };
        if !keys::verify(key, &self.event.raw, &signature.raw)? {
            return err(format!(
                "the signature of group key {} does not verify",
                signature.index
            ));
        }
        if self.signatures.iter().any(|s| s.index == signature.index) {
            return Ok(false);
        }
        self.signatures.push(signature);
        Ok(true)
    }

    /// A member's coordination message, to send: the exchange message signed with the member's
    /// own identifier's key, and its signature on the group event as a signature on that part.
    pub fn message(
        &self,
        exn: Event,
        member_signature: IndexedSignature,
        group_signature: IndexedSignature,
    ) -> Result<Message> {
        let (event, path) = proposed(&exn)?;
        if event.said() != self.event.said() {
            return err("the message proposes another event than the one gathered for");
        }
        let mut message = Message::new(exn, vec![member_signature]);
        let mut part = Pathed::new(&path);
        match &self.endorsed_at {
            Some(at) => part.endorsements.push(Endorsement {
                pre: self.event.pre().to_string(),
                at: Some(at.clone()),
                signatures: vec![group_signature],
            }),
            None => part.signatures.push(group_signature),
        }
        message.pathed.push(part);
        Ok(message)
    }

    /// Takes another member's coordination message. The message must be signed by its sender,
    /// the sender must be one of the members it lists, and it must propose the event gathered
    /// for. The signatures it carries on that event are then added.
    pub fn accept(&mut self, message: &Message, log: &Log) -> Result<Checked> {
        let exn = &message.event;
        let checked = routed::authenticate(message, log)?;
        if matches!(checked, Checked::Waits(_)) {
            return Ok(checked);
        }
        let (event, path) = proposed(exn)?;
        if event.said() != self.event.said() {
            return err("the message proposes another event than the one gathered for");
        }
        let a = exn.ked.get("a").and_then(Value::as_object);
        let listed = |field: &str| {
            a.and_then(|a| said::texts(a, field).ok())
                .unwrap_or_default()
        };
        let sender = routed::sender(exn);
        // keripy's `/multisig/exn` names only the group: there a member is one whose current
        // key is among the group's keys.
        let member = match self.endorsed_at.is_some() && listed("smids").is_empty() {
            true => log
                .latest(sender)?
                .is_some_and(|state| state.keys.iter().any(|k| self.keys.contains(k))),
            false => listed("smids")
                .iter()
                .chain(&listed("rmids"))
                .any(|m| m == sender),
        };
        if !member {
            return err(format!(
                "{sender} sent the message and is not one of the members it lists"
            ));
        }
        if a.and_then(|a| a.get("gid")).and_then(Value::as_str) != Some(self.event.pre()) {
            return err("the message names another group than the event's");
        }
        let group = self.event.pre().to_string();
        for part in message.pathed.iter().filter(|p| p.path == path) {
            let endorsed = part
                .endorsements
                .iter()
                .filter(|e| e.pre == group)
                .flat_map(|e| &e.signatures);
            for signature in part.signatures.iter().chain(endorsed) {
                self.add(signature.clone())?;
            }
        }
        Ok(checked)
    }

    /// Whether the signatures gathered meet the event's signing threshold and, for a rotation,
    /// the prior event's next threshold with the keys it committed to.
    pub fn ready(&self) -> bool {
        let signed: Vec<u32> = self.signatures.iter().map(|s| s.index).collect();
        let revealed: Vec<u32> = self.signatures.iter().filter_map(|s| s.ondex).collect();
        self.threshold.satisfied_by(&signed)
            && self
                .prior_next
                .as_ref()
                .is_none_or(|(_, threshold)| threshold.satisfied_by(&revealed))
    }

    /// The group event with the signatures gathered, to give to a log once [`Gathering::ready`];
    /// an exchange message with them as the group's endorsement, to send.
    pub fn complete(&self) -> Message {
        match &self.endorsed_at {
            Some(at) => {
                let mut message = Message::new(self.event.clone(), vec![]);
                message.endorsements.push(Endorsement {
                    pre: self.event.pre().to_string(),
                    at: Some(at.clone()),
                    signatures: self.signatures.clone(),
                });
                message
            }
            None => Message::new(self.event.clone(), self.signatures.clone()),
        }
    }
}

// ---- the store ----

const GATHERINGS: &str = "group.gathering";

impl Gathering {
    /// The gathering's record: under the digest of its event, the event with the signatures
    /// gathered so far.
    fn record(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        let held = Message::new(self.event.clone(), self.signatures.clone());
        Ok((store::key(&[self.event.said()]), held.encode_bytes()?))
    }
}

impl Persist for Gathering {
    /// One gathering, in a store of its own. Gatherings that share a store are saved together
    /// (the next impl).
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        Ok(saved.diff(GATHERINGS, vec![self.record()?]))
    }
}

/// The gatherings of a party, by the digest of each one's event. They are saved together, as
/// one table: each is one record under the digest of its event, the event with the signatures
/// gathered so far, and a gathering no longer held is deleted.
impl Persist for BTreeMap<String, Gathering> {
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let records = self
            .values()
            .map(Gathering::record)
            .collect::<Result<_>>()?;
        Ok(saved.diff(GATHERINGS, records))
    }
}

impl Gathering {
    /// The gathering a store holds for the event with this digest, where it holds one. The
    /// keys that sign are read from `log` again, and each stored signature is verified again.
    pub fn open(store: &dyn Store, said: &str, log: &Log) -> Result<Option<Self>> {
        let Some(value) = store.get(GATHERINGS, &store::key(&[said]))? else {
            return Ok(None);
        };
        let message = crate::kel::stored_message(&value)?;
        let mut gathering = Self::new(message.event, log)?;
        for signature in message.signatures {
            gathering.add(signature)?;
        }
        Ok(Some(gathering))
    }
}
