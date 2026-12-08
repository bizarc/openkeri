//! Transaction state notices: the state a registry of keripy's kind
//! ([`crate::tel`]) has reached, and the state of one credential in it, each
//! as one record that a party can send in place of the events. These are
//! keripy's records, at its routes `/tsn/registry/{signer}` and
//! `/tsn/credential/{signer}`; no specification defines them.
//!
//! The registry record's fields, in order: `vn i s d ii dt et bt b c`. `s`
//! and `d` are the sequence number and digest of the latest management
//! event, `ii` the issuer, `dt` the sender's time when it made the record,
//! `et` the type of the latest management event, `bt` and `b` the backers'
//! threshold and the backers in force, and `c` holds `NB` where the
//! registry has no backers.
//!
//! The credential record's fields, in order: `vn i s d ri ra a dt et`. `s`
//! and `d` are the sequence number and digest of the credential's latest
//! event, `ri` its registry, `ra` the management event that event names (an
//! empty map in a registry with no backers), `a` the place and digest of the
//! issuer's key event that anchors it, `dt` the time the event states, and
//! `et` its type.
//!
//! A notice is a claim. It is believed as far as its signer is, and it is
//! checked against the registries the receiver holds with [`compare`].

use serde_json::{json, Map, Value};

use crate::error::{err, Result};
use crate::event::{Event, Format};
use crate::kel::Log;
use crate::notice::Standing;
use crate::routed::{self, Heading};
use crate::said::{self, Sad};
use crate::tel::{Registries, Registry};

/// The route of a registry's state, before the signer.
pub const REGISTRY: &str = "/tsn/registry";
/// The route of a credential's state, before the signer.
pub const CREDENTIAL: &str = "/tsn/credential";

/// The state of a registry.
#[derive(Debug, Clone, PartialEq)]
pub struct RegistryState {
    pub registry: String,
    /// The sequence number of the latest management event.
    pub sn: u128,
    /// The digest of the latest management event.
    pub said: String,
    pub issuer: String,
    pub dt: String,
    /// The type of the latest management event: `vcp` or `vrt`.
    pub ilk: String,
    pub backer_threshold: u64,
    pub backers: Vec<String>,
    /// `NB` where the registry has no backers.
    pub config: Vec<String>,
}

/// The state of one credential in a registry.
#[derive(Debug, Clone, PartialEq)]
pub struct CredentialState {
    pub credential: String,
    /// The sequence number of the credential's latest event.
    pub sn: u128,
    /// The digest of the credential's latest event.
    pub said: String,
    pub registry: String,
    /// The management event the latest event names, as its `ra` holds it; empty in a registry
    /// with no backers.
    pub management: Sad,
    /// The sequence number and digest of the issuer's key event that anchors the latest event.
    pub anchor: (u128, String),
    /// The time the latest event states.
    pub dt: String,
    /// The type of the latest event: `iss`, `rev`, `bis` or `brv`, or one of the four with `vi`.
    pub ilk: String,
}

/// A notice of either kind.
#[derive(Debug, Clone, PartialEq)]
pub enum State {
    Registry(RegistryState),
    Credential(CredentialState),
}

fn object(value: Value) -> Sad {
    match value {
        Value::Object(sad) => sad,
        _ => unreachable!("the record is built as a map"),
    }
}

fn fields_are(sad: &Sad, fields: &[&str], what: &str) -> Result<()> {
    let mut labels = sad.keys().map(String::as_str);
    let versioned = labels.next() == Some("vn")
        && sad["vn"]
            .as_array()
            .is_some_and(|vn| vn.len() == 2 && vn.iter().all(Value::is_u64));
    if !versioned || !labels.eq(fields.iter().copied()) {
        return err(format!(
            "the fields of a {what} are vn {}, in that order",
            fields.join(" ")
        ));
    }
    Ok(())
}

fn hex_of(event: &Event) -> Result<u128> {
    said::hex(&event.ked, "s")
}

impl RegistryState {
    /// The state of a held registry, dated `dt` by the sender's clock.
    pub fn of(registry: &Registry, dt: &str) -> Result<Self> {
        crate::cesr::datetime(dt)?;
        let latest = registry
            .management()
            .last()
            .expect("a registry has its inception");
        Ok(Self {
            registry: registry.inception.pre().to_string(),
            sn: hex_of(&latest.event)?,
            said: latest.event.said().to_string(),
            issuer: registry.issuer.clone(),
            dt: dt.into(),
            ilk: latest.event.ilk().into(),
            backer_threshold: latest.threshold,
            backers: latest.backers.clone(),
            config: match registry.no_backers() {
                true => vec!["NB".into()],
                false => vec![],
            },
        })
    }

    /// The record as a field map, as keripy writes it in JSON.
    pub fn to_sad(&self) -> Sad {
        object(json!({
            "vn": [1, 0],
            "i": self.registry,
            "s": format!("{:x}", self.sn),
            "d": self.said,
            "ii": self.issuer,
            "dt": self.dt,
            "et": self.ilk,
            "bt": format!("{:x}", self.backer_threshold),
            "b": self.backers,
            "c": self.config,
        }))
    }

    /// Reads a record. Its fields must be the record's, in order.
    pub fn from_sad(sad: &Sad) -> Result<Self> {
        const FIELDS: [&str; 9] = ["i", "s", "d", "ii", "dt", "et", "bt", "b", "c"];
        fields_are(sad, &FIELDS, "registry state record")?;
        let dt = said::text(sad, "dt")?;
        crate::cesr::datetime(dt)?;
        Ok(Self {
            registry: said::text(sad, "i")?.into(),
            sn: said::hex(sad, "s")?,
            said: said::text(sad, "d")?.into(),
            issuer: said::text(sad, "ii")?.into(),
            dt: dt.into(),
            ilk: said::text(sad, "et")?.into(),
            backer_threshold: said::hex(sad, "bt")? as u64,
            backers: said::texts(sad, "b")?,
            config: said::texts(sad, "c")?,
        })
    }

    /// A reply that carries the record, at keripy's route `/tsn/registry/{signer}`.
    pub fn reply(&self, heading: Heading, format: Format) -> Result<Event> {
        let route = format!("{REGISTRY}/{}", heading.sender);
        routed::reply(
            Heading {
                route: &route,
                ..heading
            },
            self.to_sad(),
            format,
        )
    }
}

impl CredentialState {
    /// The state of a credential in a held registry, or nothing where the registry does not
    /// hold it as issued. `log` gives the digest of the issuer's key event that anchors it.
    pub fn of(registry: &Registry, credential: &str, log: &Log) -> Option<Result<Self>> {
        let (event, anchored_at) = registry.history(credential).last().copied()?;
        Some(Self::from_event(event, anchored_at, registry, log))
    }

    fn from_event(
        event: &Event,
        anchored_at: u128,
        registry: &Registry,
        log: &Log,
    ) -> Result<Self> {
        let Some(anchor) = log
            .kel(&registry.issuer)
            .and_then(|kel| kel.event_at(anchored_at).map(|e| e.said().to_string()))
        else {
            return err(format!(
                "the log of {} is not held to sequence number {anchored_at}",
                registry.issuer
            ));
        };
        let management = match event.ked.get("ra") {
            Some(Value::Object(ra)) => ra.clone(),
            _ => Map::new(),
        };
        Ok(Self {
            credential: event.pre().to_string(),
            sn: hex_of(event)?,
            said: event.said().to_string(),
            registry: registry.inception.pre().to_string(),
            management,
            anchor: (anchored_at, anchor),
            dt: said::text(&event.ked, "dt").unwrap_or("").to_string(),
            ilk: event.ilk().into(),
        })
    }

    /// The record as a field map, as keripy writes it in JSON. The anchor's sequence number is
    /// a number, as keripy writes it, and not hex text.
    pub fn to_sad(&self) -> Sad {
        object(json!({
            "vn": [1, 0],
            "i": self.credential,
            "s": format!("{:x}", self.sn),
            "d": self.said,
            "ri": self.registry,
            "ra": self.management,
            "a": { "s": self.anchor.0 as u64, "d": self.anchor.1 },
            "dt": self.dt,
            "et": self.ilk,
        }))
    }

    /// Reads a record. Its fields must be the record's, in order.
    pub fn from_sad(sad: &Sad) -> Result<Self> {
        const FIELDS: [&str; 8] = ["i", "s", "d", "ri", "ra", "a", "dt", "et"];
        fields_are(sad, &FIELDS, "credential state record")?;
        let Some(Value::Object(management)) = sad.get("ra") else {
            return err("the 'ra' of a credential state record is a field map");
        };
        let Some(Value::Object(a)) = sad.get("a") else {
            return err("the 'a' of a credential state record is a field map");
        };
        if !a.keys().map(String::as_str).eq(["s", "d"]) {
            return err("the 'a' of a credential state record has the fields s d, in that order");
        }
        // keripy writes the anchor's place as a number; hex text is read too.
        let at = match &a["s"] {
            Value::Number(n) => n.as_u64().map(u128::from),
            Value::String(_) => said::hex(a, "s").ok(),
            _ => None,
        };
        let Some(at) = at else {
            return err("the 's' of a credential state record's 'a' is a sequence number");
        };
        Ok(Self {
            credential: said::text(sad, "i")?.into(),
            sn: said::hex(sad, "s")?,
            said: said::text(sad, "d")?.into(),
            registry: said::text(sad, "ri")?.into(),
            management: management.clone(),
            anchor: (at, said::text(a, "d")?.into()),
            dt: said::text(sad, "dt")?.into(),
            ilk: said::text(sad, "et")?.into(),
        })
    }

    /// A reply that carries the record, at keripy's route `/tsn/credential/{signer}`.
    pub fn reply(&self, heading: Heading, format: Format) -> Result<Event> {
        let route = format!("{CREDENTIAL}/{}", heading.sender);
        routed::reply(
            Heading {
                route: &route,
                ..heading
            },
            self.to_sad(),
            format,
        )
    }
}

impl State {
    /// The record a reply carries, by its route.
    pub fn in_reply(reply: &Event) -> Result<Self> {
        let route = reply.ked.get("r").and_then(Value::as_str).unwrap_or("");
        let Some(Value::Object(a)) = reply.ked.get("a").filter(|_| reply.ilk() == "rpy") else {
            return err("a transaction state notice is a reply with a field map under 'a'");
        };
        if route == REGISTRY || route.starts_with(&format!("{REGISTRY}/")) {
            RegistryState::from_sad(a).map(Self::Registry)
        } else if route == CREDENTIAL || route.starts_with(&format!("{CREDENTIAL}/")) {
            CredentialState::from_sad(a).map(Self::Credential)
        } else {
            err("a transaction state notice is a reply whose route starts with '/tsn/registry' or '/tsn/credential'")
        }
    }

    /// The signer the reply's route names: what follows the record's kind.
    pub fn signer_in(reply: &Event) -> Option<&str> {
        let route = reply.ked.get("r").and_then(Value::as_str)?;
        [REGISTRY, CREDENTIAL]
            .iter()
            .find_map(|kind| route.strip_prefix(kind)?.strip_prefix('/'))
            .filter(|signer| !signer.is_empty())
    }
}

/// Where a place stands against the events held: the same, past it, short of it, or apart.
fn standing(held: &[(&Event, u128)], sn: u128, said: &str) -> Standing {
    let at = held
        .iter()
        .find(|(event, _)| hex_of(event).ok() == Some(sn));
    match at {
        None if held
            .iter()
            .any(|(event, _)| hex_of(event).is_ok_and(|s| s > sn)) =>
        {
            Standing::Conflicts
        }
        None => Standing::Ahead,
        Some((event, _)) if event.said() != said => Standing::Conflicts,
        Some(_) => match held.last().is_some_and(|(event, _)| event.said() == said) {
            true => Standing::Same,
            false => Standing::Behind,
        },
    }
}

/// Compares a notice with the registries held. A registry or credential not held, or held to
/// an earlier event, is `Ahead`; a notice whose event differs from the one held at its place,
/// or whose issuer, registry or anchor differs, `Conflicts`.
pub fn compare(state: &State, registries: &Registries, log: &Log) -> Standing {
    match state {
        State::Registry(notice) => {
            let Some(held) = registries.registry(&notice.registry, log) else {
                return Standing::Ahead;
            };
            if held.issuer != notice.issuer {
                return Standing::Conflicts;
            }
            let events: Vec<(&Event, u128)> = held
                .management()
                .iter()
                .map(|m| (&m.event, m.anchored_at))
                .collect();
            standing(&events, notice.sn, &notice.said)
        }
        State::Credential(notice) => {
            let Some(held) = registries.registry(&notice.registry, log) else {
                return Standing::Ahead;
            };
            let events = held.history(&notice.credential);
            let result = standing(&events, notice.sn, &notice.said);
            let anchored_apart = events.iter().any(|(event, at)| {
                event.said() == notice.said
                    && (*at != notice.anchor.0
                        || log
                            .kel(&held.issuer)
                            .and_then(|kel| kel.event_at(*at).map(|e| e.said() != notice.anchor.1))
                            .unwrap_or(false))
            });
            match anchored_apart {
                true => Standing::Conflicts,
                false => result,
            }
        }
    }
}
