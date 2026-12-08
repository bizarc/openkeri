//! Key state notices: the state an identifier's log has reached, as one
//! record that a party can send in place of the log. This is keripy's
//! record, not the KERI specification's, which names key state as a proof
//! for an introduced witness and defines no format for it.
//!
//! The record's fields, in order: `vn i s p d f dt et kt k nt n bt b c ee
//! di`. `vn` is the protocol version as two numbers, major and minor, as
//! keripy 1.3.6 writes it; a record that opens with a version string under
//! `v`, as earlier keripy wrote it, is read too. `d` is the digest of the
//! latest event, not of the record; `f` is the first-seen number of that
//! event in the sender's log; `ee` names the latest establishment event and
//! the backers it cut and added.
//!
//! A notice is a claim. It is believed as far as its signer is, and it is
//! checked against a log the receiver holds with [`compare`].

use serde_json::{json, Value};

use crate::error::{err, Result};
use crate::event::{Event, Format};
use crate::kel::{Kel, Log};
use crate::routed::{self, Heading};
use crate::said::{self, Sad};

/// A key state record.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    pub pre: String,
    pub sn: u128,
    /// The digest of the event before the latest, or empty at inception.
    pub prior: String,
    /// The digest of the latest event.
    pub said: String,
    pub first_seen: u128,
    pub dt: String,
    /// The type of the latest event.
    pub ilk: String,
    pub threshold: Value,
    pub keys: Vec<String>,
    pub next_threshold: Value,
    pub next: Vec<String>,
    pub backer_threshold: u64,
    pub backers: Vec<String>,
    pub config: Vec<String>,
    /// The latest establishment event: its sequence number and digest, and the backers it cut
    /// and added.
    pub establishment: (u128, String, Vec<String>, Vec<String>),
    pub delegator: Option<String>,
}

fn texts(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

impl Notice {
    /// The state of a log, dated `dt` by the sender's clock.
    pub fn of(kel: &Kel, dt: &str) -> Result<Self> {
        crate::cesr::datetime(dt)?;
        let Some(state) = kel.state() else {
            return err("the log is empty");
        };
        let latest = kel
            .event_at(state.sn)
            .expect("the log holds its latest event");
        let est = kel
            .event_at(state.last_establishment)
            .expect("the log holds its establishment event");
        let field = |event: &Event, label: &str| {
            event
                .ked
                .get(label)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        Ok(Self {
            pre: state.pre.clone(),
            sn: state.sn,
            prior: field(latest, "p"),
            said: state.said.clone(),
            first_seen: kel.first_seen(&state.said).unwrap_or(state.sn),
            dt: dt.into(),
            ilk: latest.ilk().into(),
            threshold: state.threshold.to_json(),
            keys: state.keys.clone(),
            next_threshold: state.next_threshold.to_json(),
            next: state.next.clone(),
            backer_threshold: state.witness_threshold,
            backers: state.witnesses.clone(),
            config: state.config.clone(),
            establishment: (
                state.last_establishment,
                est.said().into(),
                texts(est.ked.get("br")),
                texts(est.ked.get("ba")),
            ),
            delegator: state.delegator.clone(),
        })
    }

    /// The record as a field map, as keripy writes it in JSON.
    pub fn to_sad(&self) -> Result<Sad> {
        let (s, d, br, ba) = &self.establishment;
        let Value::Object(sad) = json!({
            "vn": [1, 0],
            "i": self.pre,
            "s": format!("{:x}", self.sn),
            "p": self.prior,
            "d": self.said,
            "f": format!("{:x}", self.first_seen),
            "dt": self.dt,
            "et": self.ilk,
            "kt": self.threshold,
            "k": self.keys,
            "nt": self.next_threshold,
            "n": self.next,
            "bt": format!("{:x}", self.backer_threshold),
            "b": self.backers,
            "c": self.config,
            "ee": { "s": format!("{s:x}"), "d": d, "br": br, "ba": ba },
            "di": self.delegator.clone().unwrap_or_default(),
        }) else {
            unreachable!()
        };
        Ok(sad)
    }

    /// Reads a record. Its fields must be the record's, in order.
    pub fn from_sad(sad: &Sad) -> Result<Self> {
        const FIELDS: [&str; 16] = [
            "i", "s", "p", "d", "f", "dt", "et", "kt", "k", "nt", "n", "bt", "b", "c", "ee", "di",
        ];
        let mut labels = sad.keys().map(String::as_str);
        // The version: two numbers under `vn`, or a version string under `v`.
        let versioned = match labels.next() {
            Some("vn") => sad["vn"]
                .as_array()
                .is_some_and(|vn| vn.len() == 2 && vn.iter().all(Value::is_u64)),
            Some("v") => sad["v"].is_string(),
            _ => false,
        };
        if !versioned || !labels.eq(FIELDS) {
            return err(format!(
                "the fields of a key state record are vn {}, in that order",
                FIELDS.join(" ")
            ));
        }
        let Some(Value::Object(ee)) = sad.get("ee") else {
            return err("the 'ee' of a key state record is a field map");
        };
        if !ee.keys().map(String::as_str).eq(["s", "d", "br", "ba"]) {
            return err("the 'ee' of a key state record has the fields s d br ba, in that order");
        }
        let dt = said::text(sad, "dt")?;
        crate::cesr::datetime(dt)?;
        let delegator = said::text(sad, "di")?;
        Ok(Self {
            pre: said::text(sad, "i")?.into(),
            sn: said::hex(sad, "s")?,
            prior: said::text(sad, "p")?.into(),
            said: said::text(sad, "d")?.into(),
            first_seen: said::hex(sad, "f")?,
            dt: dt.into(),
            ilk: said::text(sad, "et")?.into(),
            threshold: sad["kt"].clone(),
            keys: said::texts(sad, "k")?,
            next_threshold: sad["nt"].clone(),
            next: said::texts(sad, "n")?,
            backer_threshold: said::hex(sad, "bt")? as u64,
            backers: said::texts(sad, "b")?,
            config: said::texts(sad, "c")?,
            establishment: (
                said::hex(ee, "s")?,
                said::text(ee, "d")?.into(),
                said::texts(ee, "br")?,
                said::texts(ee, "ba")?,
            ),
            delegator: (!delegator.is_empty()).then(|| delegator.into()),
        })
    }

    /// A reply that carries the record, at keripy's route `/ksn/{signer}`.
    pub fn reply(&self, heading: Heading, format: Format) -> Result<Event> {
        let route = format!("/ksn/{}", heading.sender);
        routed::reply(
            Heading {
                route: &route,
                ..heading
            },
            self.to_sad()?,
            format,
        )
    }

    /// The record a reply carries.
    pub fn in_reply(reply: &Event) -> Result<Self> {
        let route = reply.ked.get("r").and_then(Value::as_str).unwrap_or("");
        match reply.ked.get("a") {
            Some(Value::Object(a)) if reply.ilk() == "rpy" && route.starts_with("/ksn") => {
                Self::from_sad(a)
            }
            _ => err("a key state notice is a reply whose route starts with '/ksn'"),
        }
    }
}

/// How a notice stands against the log the receiver holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The log is at the state the notice gives.
    Same,
    /// The log has gone past the notice, and holds the event the notice names.
    Behind,
    /// The notice names an event the log has not reached, or the log is not held.
    Ahead,
    /// The notice and the log disagree about an event both have.
    Conflicts,
}

/// Compares a notice with the log held for its identifier.
pub fn compare(notice: &Notice, log: &Log) -> Standing {
    let Some(kel) = log.kel(&notice.pre) else {
        return Standing::Ahead;
    };
    let Some(state) = kel.state() else {
        return Standing::Ahead;
    };
    if notice.sn > state.sn {
        return Standing::Ahead;
    }
    match kel.event_at(notice.sn) {
        Some(event) if event.said() == notice.said => {}
        _ => return Standing::Conflicts,
    }
    if notice.sn < state.sn {
        return Standing::Behind;
    }
    match Notice::of(&kel, &notice.dt) {
        Ok(own) => {
            let same = Notice {
                first_seen: notice.first_seen,
                ..own
            } == *notice;
            if same {
                Standing::Same
            } else {
                Standing::Conflicts
            }
        }
        Err(_) => Standing::Conflicts,
    }
}
