//! Service endpoints and how they are found: introductions (OOBIs) as data,
//! and the signed replies that authorize an endpoint.
//!
//! An introduction pairs a URL with an identifier, or with the digest of
//! some data. It is not signed and proves nothing: it says where to ask.
//! What comes back is believed only once it is verified, a URL as an
//! endpoint only once signed replies authorize it ([`Endpoints`]), and data
//! named by a digest only once the digest is computed again ([`fetched`]).
//! This module reads and writes introductions and holds the authorizations.
//! It fetches nothing: the crate has no network code. [`crate::http`] takes
//! in what a fetch brought back.
//!
//! Two replies authorize an endpoint, each a record under the BADA rules of
//! [`crate::bada`]:
//!
//! | route | signed by | says |
//! |---|---|---|
//! | `/end/role/add`, `/end/role/cut` | the controller `cid` | `eid` may, or may no longer, act in `role` for it |
//! | `/loc/scheme` | the endpoint provider `eid` | its URL for a scheme; an empty URL withdraws it |
//!
//! A witness named in the controller's log needs no reply for its role, and
//! neither does a registrar backer. Each still signs for its own URL.

use serde_json::{json, Value};

use std::borrow::Cow;

use crate::bada::{Basis, Record, Records, Taken};
use crate::cesr;
use crate::error::{err, Result};
use crate::event::{Event, Format, Message};
use crate::kel::Log;
use crate::routed::{self, Checked, Heading};
use crate::said::{self, Sad};
use crate::schema;
use crate::store::{Change, Persist, Reader, Saved, Shared, Store, BATCH};

fn is_id(text: &str) -> bool {
    matches!(cesr::Primitive::parse_text(text), Ok((_, used)) if used == text.len())
}

/// An introduction: a URL, and what it introduces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Oobi {
    pub url: String,
    /// The identifier, or the digest of the data, that the URL is for. Nothing in a blind
    /// introduction, which introduces whatever the endpoint answers with.
    pub id: Option<String>,
    /// A hint of the role the endpoint plays for the identifier.
    pub role: Option<String>,
    /// The endpoint provider's own identifier, where the introduction gives it.
    pub eid: Option<String>,
    /// A hint of a name for the identifier.
    pub name: Option<String>,
}

impl Oobi {
    /// The simplest form: a URL and an identifier, as a pair.
    pub fn pair(url: &str, id: &str) -> Result<Self> {
        if !is_id(id) {
            return err(format!("'{id}' is not an identifier or a digest"));
        }
        Ok(Self {
            id: Some(id.into()),
            ..Self::parse(url)?.blind()
        })
    }

    fn blind(self) -> Self {
        Self {
            id: None,
            role: self.role,
            eid: None,
            ..self
        }
    }

    /// Reads a URL as an introduction. An identifier in its path after `oobi` is the one
    /// introduced (`/oobi/{id}`, `/oobi/{id}/{role}`, `/oobi/{id}/{role}/{eid}`, or the
    /// well-known `/.well-known/oobi/{id}`); `role` and `name` in its query are hints. A URL
    /// with no identifier is a blind introduction.
    pub fn parse(url: &str) -> Result<Self> {
        let Some((scheme, rest)) = url.split_once("://") else {
            return err(format!("'{url}' is not a URL with a scheme and a host"));
        };
        if scheme.is_empty()
            || !scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
            || rest.is_empty()
            || rest.starts_with('/')
            || url.contains(char::is_whitespace)
        {
            return err(format!("'{url}' is not a URL with a scheme and a host"));
        }
        let rest = rest.split('#').next().unwrap_or(rest);
        let (location, query) = rest.split_once('?').unwrap_or((rest, ""));
        let segments: Vec<&str> = location.split('/').skip(1).collect();
        let mut out = Self {
            url: url.into(),
            id: None,
            role: None,
            eid: None,
            name: None,
        };
        if let Some(at) = segments.iter().position(|s| *s == "oobi") {
            let mut after = segments[at + 1..].iter().filter(|s| !s.is_empty());
            if let Some(id) = after.next() {
                if !is_id(id) {
                    return err(format!(
                        "'{id}' in the introduction is not an identifier or a digest"
                    ));
                }
                out.id = Some((*id).into());
                out.role = after.next().map(|r| (*r).into());
                if let Some(eid) = after.next() {
                    if !is_id(eid) {
                        return err(format!("'{eid}' in the introduction is not an identifier"));
                    }
                    out.eid = Some((*eid).into());
                }
            }
        }
        for pair in query.split('&') {
            match pair.split_once('=') {
                Some(("role", role)) if out.role.is_none() => out.role = Some(role.into()),
                Some(("name", name)) => out.name = Some(name.into()),
                _ => {}
            }
        }
        Ok(out)
    }

    /// Whether the URL names no identifier.
    pub fn is_blind(&self) -> bool {
        self.id.is_none()
    }

    /// Whether the URL is a well-known form: `/.well-known/oobi/{id}` of the specification,
    /// or `/.well-known/keri/oobi/{id}` of keripy.
    pub fn is_well_known(&self) -> bool {
        self.url.contains("/.well-known/") && self.url.contains("/oobi/")
    }

    /// The introductions an unsigned reply makes. Its route starts with `/oobi`. Its attributes
    /// are `cid` and a list `urls`, one introduction for each; or `eid`, `scheme` and `url`,
    /// with the identifier and the role in the route (`/oobi/{cid}/{role}`).
    pub fn from_reply(reply: &Event) -> Result<Vec<Self>> {
        let route = reply.ked.get("r").and_then(Value::as_str).unwrap_or("");
        let mut parts = route.split('/').skip(1);
        if reply.ilk() != "rpy" || parts.next() != Some("oobi") {
            return err("an introduction is a reply whose route starts with '/oobi'");
        }
        let parts: Vec<&str> = parts.collect();
        let field = |label: &str| reply.ked.get("a").and_then(|a| a.get(label));
        let text = |label: &str| match field(label) {
            Some(Value::String(s)) => Ok(s.as_str()),
            _ => err(format!("the introduction has no '{label}'")),
        };
        if let Some(Value::Array(urls)) = field("urls") {
            let cid = text("cid")?;
            return urls
                .iter()
                .map(|url| match url {
                    Value::String(url) => Ok(Self {
                        role: parts.first().map(|r| (*r).into()),
                        ..Self::pair(url, cid)?
                    }),
                    _ => err("a URL in the introduction is not text"),
                })
                .collect();
        }
        let (Some(cid), eid) = (parts.first(), text("eid")?) else {
            return err("the introduction names no identifier in its route");
        };
        if !is_id(eid) {
            return err(format!("'{eid}' in the introduction is not an identifier"));
        }
        Ok(vec![Self {
            role: parts.get(1).map(|r| (*r).into()),
            eid: Some(eid.into()),
            ..Self::pair(text("url")?, cid)?
        }])
    }

    /// An unsigned reply that introduces `cid` at each of the URLs: route `/oobi/{role}`.
    pub fn reply(
        heading: Heading,
        cid: &str,
        role: &str,
        urls: &[&str],
        format: Format,
    ) -> Result<Event> {
        for url in urls {
            Self::parse(url)?;
        }
        let route = format!("/oobi/{role}");
        let Value::Object(a) = json!({ "cid": cid, "urls": urls }) else {
            unreachable!()
        };
        routed::reply(
            Heading {
                route: &route,
                ..heading
            },
            a,
            format,
        )
    }

    /// The endpoints that signed replies authorize for what this introduction names, in the role
    /// it hints at or in any role. Empty until the proofs have arrived and verified. The URL of
    /// the introduction itself need not be among them: the proof may be for another URL, and it
    /// is the proof that counts.
    pub fn proven(&self, endpoints: &Endpoints, log: &Log) -> Result<Vec<Endpoint>> {
        let Some(id) = &self.id else {
            return Ok(vec![]);
        };
        let mut found = match &self.role {
            Some(role) => endpoints.endpoints(id, role, log)?,
            None => {
                let mut found = Vec::new();
                for role in endpoints.roles(id, log)? {
                    found.extend(endpoints.endpoints(id, &role, log)?);
                }
                found
            }
        };
        // The identifier may itself be the endpoint provider.
        found.extend(endpoints.locations(id)?);
        if let Some(eid) = &self.eid {
            found.retain(|e| &e.eid == eid);
        }
        found.dedup();
        Ok(found)
    }
}

/// The one target that at least `threshold` of the answers agree on. This is the check a
/// recipient may add before it takes an introduction: the same identifier published at
/// well-known URLs in namespaces under separate control, each reached by its own channel.
pub fn agreed<'a>(answers: &[&'a str], threshold: usize) -> Option<&'a str> {
    answers
        .iter()
        .find(|a| threshold > 0 && answers.iter().filter(|b| b == a).count() >= threshold)
        .copied()
}

/// The `sad:` URI of data with this digest.
pub fn sad_uri(said: &str) -> Result<String> {
    if !is_id(said) {
        return err(format!("'{said}' is not a digest"));
    }
    Ok(format!("sad:{said}"))
}

/// The digest a `sad:` URI, a bare digest or a data introduction's URL names.
pub fn said_of(reference: &str) -> Option<&str> {
    schema::said_in(reference)
}

/// Data fetched by its digest, verified: the digest is computed again over the data and must be
/// the one asked for. A schema holds its digest in `$id`, any other data in `d`.
pub fn fetched(reference: &str, data: &Sad) -> Result<()> {
    let Some(said) = said_of(reference) else {
        return err(format!("'{reference}' names no digest"));
    };
    let (label, held) = match data.get("$id") {
        Some(Value::String(id)) => ("$id", schema::said_in(id)),
        _ => ("d", data.get("d").and_then(Value::as_str)),
    };
    if held != Some(said) {
        return err(format!(
            "the data does not hold the digest {said} in '{label}'"
        ));
    }
    let own = match label {
        "$id" => schema::check(data).is_ok(),
        _ => said::verify(data, &["d"]),
    };
    if !own {
        return err(format!("the digest {said} is not the digest of the data"));
    }
    Ok(())
}

/// One authorized endpoint: who provides it, and its URL for a scheme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub eid: String,
    pub scheme: String,
    pub url: String,
}

/// What came of offering a reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Accepted,
    /// Not later than the record held. Nothing changed.
    Stale(String),
    /// Its signatures cannot be checked yet. The caller keeps it and tries again.
    Waits(String),
}

/// The endpoint authorizations a party holds. Where they are read through a store
/// ([`Endpoints::open_through`]), each reader here is an error where the store no longer gives
/// what was accepted.
#[derive(Debug, Default)]
pub struct Endpoints {
    records: Records,
}

/// An operator's signed admission at a witness ([`Endpoints::admissions`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admission {
    /// The operator that signed it.
    pub cid: String,
    /// The controller admitted or withdrawn.
    pub oid: String,
    /// Whether it admits (`/add`) or withdraws (`/cut`).
    pub admit: bool,
    /// The digest of the reply.
    pub said: String,
}

/// An identifier a watcher was asked to watch: by `cid`, the identifier `oid`, introduced at
/// `oobi` where the request gave one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watched {
    pub cid: String,
    pub oid: String,
    pub oobi: Option<String>,
}

/// A registry an observer was asked to follow: by `cid`, the registry `oid` of `issuer`, at
/// the registrar `url`, of the `kind` "acdc" (the ACDC specification's) or "keripy".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Followed {
    pub cid: String,
    pub oid: String,
    pub url: String,
    pub issuer: String,
    pub kind: String,
}

fn role_name(role: &str, eid: &str) -> String {
    format!("end/{role}/{eid}")
}

impl Endpoints {
    pub fn new() -> Self {
        Self::default()
    }

    /// The records behind the authorizations.
    pub fn records(&self) -> &Records {
        &self.records
    }

    /// A reply by which `cid` lets `eid` act in `role` for it, or with `allow` false withdraws
    /// that. To be signed by `cid`.
    pub fn role_reply(
        heading: Heading,
        cid: &str,
        role: &str,
        eid: &str,
        allow: bool,
        format: Format,
    ) -> Result<Event> {
        let Value::Object(a) = json!({ "cid": cid, "role": role, "eid": eid }) else {
            unreachable!()
        };
        routed::reply(
            Heading {
                route: if allow {
                    "/end/role/add"
                } else {
                    "/end/role/cut"
                },
                ..heading
            },
            a,
            format,
        )
    }

    /// A reply by which `eid` gives its URL for a scheme. An empty URL withdraws it. To be
    /// signed by `eid`.
    pub fn location_reply(
        heading: Heading,
        eid: &str,
        scheme: &str,
        url: &str,
        format: Format,
    ) -> Result<Event> {
        let Value::Object(a) = json!({ "eid": eid, "scheme": scheme, "url": url }) else {
            unreachable!()
        };
        routed::reply(
            Heading {
                route: "/loc/scheme",
                ..heading
            },
            a,
            format,
        )
    }

    /// Takes a signed reply at `/end/role/add`, `/end/role/cut` or `/loc/scheme`; at keripy's
    /// `/watcher/{watcher}/add` or `/cut`, which asks a watcher to watch `oid` for `cid`; at
    /// openkeri's `/witness/{witness}/add` or `/cut`, by which `cid`, an operator of a witness
    /// that requires codes, admits `oid` there or withdraws it ([`Endpoints::admissions`]); or at
    /// openkeri's `/observer/add` or `/cut`, which asks an observer to follow a registry
    /// ([`Endpoints::watched`], [`Endpoints::followed`]). Its signatures are checked against
    /// the log; the identifier the record belongs to must be among the signers; and the update
    /// is taken only when it is later than the record held.
    pub fn process(&mut self, message: &Message, log: &Log) -> Result<Outcome> {
        let event = &message.event;
        if event.ilk() != "rpy" {
            return err("an endpoint authorization is a reply message");
        }
        let authors = match routed::authenticate(message, log)? {
            Checked::By(authors) => authors,
            Checked::Waits(reason) => return Ok(Outcome::Waits(reason)),
        };
        let field = |label: &str| match event.ked.get("a").and_then(|a| a.get(label)) {
            Some(Value::String(s)) => Ok(s.as_str()),
            _ => err(format!("the reply has no '{label}' among its attributes")),
        };
        let route = said::text(&event.ked, "r")?;
        let (by, name, value) = match route {
            "/end/role/add" | "/end/role/cut" => {
                let (cid, role, eid) = (field("cid")?, field("role")?, field("eid")?);
                if !is_id(eid) || role.is_empty() || role.contains('/') {
                    return err("the reply names a role and an endpoint provider's identifier");
                }
                let value = (route == "/end/role/add").then_some(Value::Bool(true));
                (cid, role_name(role, eid), value)
            }
            "/loc/scheme" => {
                let (eid, scheme, url) = (field("eid")?, field("scheme")?, field("url")?);
                if scheme.is_empty() || scheme.contains('/') {
                    return err("the reply names a scheme");
                }
                if !url.is_empty() {
                    Oobi::parse(url)?;
                    // The record is the location for this scheme: a URL of another scheme
                    // would send a client that asked for one, `https` say, to another.
                    let named = url.split_once("://").map_or("", |(s, _)| s);
                    if !named.eq_ignore_ascii_case(scheme) {
                        return err(format!(
                            "the URL '{url}' is not of the scheme '{scheme}' the reply names"
                        ));
                    }
                }
                let value = (!url.is_empty()).then(|| Value::String(url.into()));
                (eid, format!("loc/{scheme}"), value)
            }
            route if route.starts_with("/watcher/") => {
                let rest = &route["/watcher/".len()..];
                let (aid, action) = rest.rsplit_once('/').unwrap_or((rest, ""));
                if !is_id(aid) || !matches!(action, "add" | "cut") {
                    return err(format!("'{route}' is not /watcher/{{watcher}}/add or /cut"));
                }
                let (cid, oid) = (field("cid")?, field("oid")?);
                if !is_id(oid) {
                    return err("the reply names the identifier to watch in 'oid'");
                }
                let oobi = match event.ked.get("a").and_then(|a| a.get("oobi")) {
                    Some(Value::String(url)) if !url.is_empty() => {
                        Oobi::parse(url)?;
                        Value::String(url.clone())
                    }
                    _ => Value::Null,
                };
                let value = (action == "add").then(|| serde_json::json!({ "oobi": oobi }));
                (cid, format!("watch/{aid}/{oid}"), value)
            }
            route if route.starts_with("/witness/") => {
                let rest = &route["/witness/".len()..];
                let (aid, action) = rest.rsplit_once('/').unwrap_or((rest, ""));
                if !is_id(aid) || !matches!(action, "add" | "cut") {
                    return err(format!("'{route}' is not /witness/{{witness}}/add or /cut"));
                }
                let (cid, oid) = (field("cid")?, field("oid")?);
                if !is_id(oid) {
                    return err("the reply names the identifier to admit in 'oid'");
                }
                let value = (action == "add").then(|| Value::Bool(true));
                (cid, format!("admit/{aid}/{oid}"), value)
            }
            "/observer/add" | "/observer/cut" => {
                let (cid, oid) = (field("cid")?, field("oid")?);
                if !is_id(oid) {
                    return err("the reply names a registry in 'oid'");
                }
                // A cut names only the registry; an add says where it is and whose it is.
                let value = match route {
                    "/observer/add" => {
                        let (url, issuer) = (field("url")?, field("issuer")?);
                        let kind = match event.ked.get("a").and_then(|a| a.get("kind")) {
                            None => "acdc",
                            Some(Value::String(k)) if matches!(k.as_str(), "acdc" | "keripy") => k,
                            Some(_) => return err("'kind' is \"acdc\" or \"keripy\""),
                        };
                        if !is_id(issuer) {
                            return err("the reply names the registry's issuer in 'issuer'");
                        }
                        Oobi::parse(url)?;
                        Some(serde_json::json!({ "url": url, "issuer": issuer, "kind": kind }))
                    }
                    _ => None,
                };
                (cid, format!("observe/{oid}"), value)
            }
            other => {
                return err(format!(
                    "'{other}' is not a route for an endpoint authorization"
                ))
            }
        };
        let Some(author) = authors.iter().find(|a| a.pre == by) else {
            return err(format!("the reply is about {by} and is not signed by it"));
        };
        let update = Record {
            value,
            said: event.said().into(),
            basis: Basis::of(author, said::text(&event.ked, "dt")?)?,
            proof: message.encode_bytes()?,
        };
        Ok(match self.records.update(by, &name, update)? {
            Taken::Accepted => Outcome::Accepted,
            Taken::Stale(reason) => Outcome::Stale(reason),
        })
    }

    /// What `watcher` was asked to watch, and not since asked to stop, by the controllers in
    /// `by`: keripy's `/watcher/{watcher}/add` replies, latest first by the rule of best
    /// available data.
    pub fn watched(&self, watcher: &str, by: &[String]) -> Result<Vec<Watched>> {
        let prefix = format!("watch/{watcher}/");
        let mut out = Vec::new();
        for cid in by {
            for found in self.records.under(cid, &prefix) {
                let (name, record) = found?;
                if let Some(value) = &record.value {
                    out.push(Watched {
                        cid: cid.clone(),
                        oid: name[prefix.len()..].to_string(),
                        oobi: value.get("oobi").and_then(Value::as_str).map(String::from),
                    });
                }
            }
        }
        Ok(out)
    }

    /// A reply by which `cid`, an operator of `witness`, admits `oid` there, or with `admit`
    /// false withdraws it: openkeri's `/witness/{witness}/add` or `/cut`. To be signed by
    /// `cid`, and posted to the witness with `cid`'s log, as a watcher's requests are. It does
    /// over the public network what the witness's admission port does on a private one, so an
    /// operator can admit controllers at a witness it reaches only over the internet.
    pub fn admission_reply(
        heading: Heading,
        cid: &str,
        witness: &str,
        oid: &str,
        admit: bool,
        format: Format,
    ) -> Result<Event> {
        let Value::Object(a) = json!({ "cid": cid, "oid": oid }) else {
            unreachable!()
        };
        let route = format!("/witness/{witness}/{}", if admit { "add" } else { "cut" });
        routed::reply(
            Heading {
                route: &route,
                ..heading
            },
            a,
            format,
        )
    }

    /// The admissions at `witness` signed by the operators in `by`, latest by the rule of best
    /// available data: each controller named, whether it is admitted or withdrawn, and the
    /// digest of the reply that said so, by which a witness knows a reply it has acted on.
    pub fn admissions(&self, witness: &str, by: &[String]) -> Result<Vec<Admission>> {
        let prefix = format!("admit/{witness}/");
        let mut out = Vec::new();
        for cid in by {
            for found in self.records.under(cid, &prefix) {
                let (name, record) = found?;
                out.push(Admission {
                    cid: cid.clone(),
                    oid: name[prefix.len()..].to_string(),
                    admit: record.value.is_some(),
                    said: record.said.clone(),
                });
            }
        }
        Ok(out)
    }

    /// The registries an observer was asked to follow, and not since asked to stop, by the
    /// controllers in `by`: openkeri's `/observer/add` replies.
    pub fn followed(&self, by: &[String]) -> Result<Vec<Followed>> {
        let mut out = Vec::new();
        for cid in by {
            for found in self.records.under(cid, "observe/") {
                let (name, record) = found?;
                let text = |label: &str| {
                    let value = record.value.as_ref()?.get(label)?;
                    value.as_str().map(String::from)
                };
                if let (Some(url), Some(issuer), Some(kind)) =
                    (text("url"), text("issuer"), text("kind"))
                {
                    out.push(Followed {
                        cid: cid.clone(),
                        oid: name["observe/".len()..].to_string(),
                        url,
                        issuer,
                        kind,
                    });
                }
            }
        }
        Ok(out)
    }

    /// The records of `by` under `prefix` that are not nullified.
    fn standing<'a>(
        &'a self,
        by: &'a str,
        prefix: &'a str,
    ) -> impl Iterator<Item = Result<(String, Cow<'a, Record>)>> + 'a {
        self.records
            .under(by, prefix)
            .filter(|found| !matches!(found, Ok((_, record)) if record.value.is_none()))
    }

    /// The signed replies behind the URLs of `eid`, each as it arrived.
    pub fn location_proofs(&self, eid: &str) -> Result<Vec<Vec<u8>>> {
        self.standing(eid, "loc/")
            .map(|found| Ok(found?.1.proof.clone()))
            .collect()
    }

    /// The roles in which anyone acts for `cid`.
    pub fn roles(&self, cid: &str, log: &Log) -> Result<Vec<String>> {
        let mut roles = Vec::new();
        for found in self.standing(cid, "end/") {
            roles.extend(found?.0.split('/').nth(1).map(String::from));
        }
        if let Some(state) = log.latest(cid)? {
            if !state.witnesses.is_empty() {
                roles.push(
                    if state.registrar_backers {
                        "registrar"
                    } else {
                        "witness"
                    }
                    .into(),
                );
            }
        }
        roles.sort();
        roles.dedup();
        Ok(roles)
    }

    /// The identifiers that may act in `role` for `cid`: those a signed reply names and has not
    /// cut, and, for the roles `witness` and `registrar`, the backers its key state names.
    pub fn authorized(&self, cid: &str, role: &str, log: &Log) -> Result<Vec<String>> {
        let prefix = format!("end/{role}/");
        let mut eids = self
            .standing(cid, &prefix)
            .map(|found| Ok(found?.0[prefix.len()..].to_string()))
            .collect::<Result<Vec<String>>>()?;
        if let Some(state) = log.latest(cid)? {
            let named = match (role, state.registrar_backers) {
                ("witness", false) | ("registrar", true) => state.witnesses,
                _ => vec![],
            };
            for eid in named {
                if !eids.contains(&eid) {
                    eids.push(eid);
                }
            }
        }
        Ok(eids)
    }

    /// The URLs `eid` has signed for, one for each scheme, less any it withdrew.
    pub fn locations(&self, eid: &str) -> Result<Vec<Endpoint>> {
        let mut out = Vec::new();
        for found in self.standing(eid, "loc/") {
            let (name, record) = found?;
            if let Some(Value::String(url)) = &record.value {
                out.push(Endpoint {
                    eid: eid.into(),
                    scheme: name["loc/".len()..].into(),
                    url: url.clone(),
                });
            }
        }
        Ok(out)
    }

    /// The endpoints for `cid` in `role`: each identifier authorized in the role, with each URL
    /// that identifier signed for.
    pub fn endpoints(&self, cid: &str, role: &str, log: &Log) -> Result<Vec<Endpoint>> {
        let mut out = Vec::new();
        for eid in self.authorized(cid, role, log)? {
            out.extend(self.locations(&eid)?);
        }
        Ok(out)
    }

    /// The signed replies that prove the endpoints for `cid` in `role`, each as it arrived, to
    /// hand on with what they prove. The logs of the signers go with them (`Kel::replay_messages`).
    pub fn proofs(&self, cid: &str, role: &str, log: &Log) -> Result<Vec<Vec<u8>>> {
        let prefix = format!("end/{role}/");
        let mut out = self
            .standing(cid, &prefix)
            .map(|found| Ok(found?.1.proof.clone()))
            .collect::<Result<Vec<_>>>()?;
        for eid in self.authorized(cid, role, log)? {
            out.extend(self.location_proofs(&eid)?);
        }
        Ok(out)
    }
}

// ---- the store ----

impl Persist for Endpoints {
    /// The records behind the authorizations, as `Records` stores them.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        self.records.changes(saved)
    }
}

impl Endpoints {
    /// The authorizations a store holds. Each record's reply, kept as it arrived, is taken in
    /// again against `log`: its signatures must verify and it must give the record the store
    /// holds. A reply that does not is an error.
    pub fn open(store: &dyn Store, log: &Log) -> Result<Self> {
        let mut held = Self::new();
        for found in Records::stored(store) {
            held.take_stored(found?, log)?;
        }
        held.records.changes(&mut Saved::default())?;
        Ok(held)
    }

    /// The same, read through the store: each reply is taken in again as [`Endpoints::open`]
    /// does, and is then out of memory. A record is read from the store when it is asked for,
    /// and held to a digest, in memory, of every record taken in.
    pub fn open_through<S>(store: &S, log: &Log) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        // What the state writes as it opens is what it reads: one handle, for both.
        let store = &Shared::new(store.clone());
        let mut writer = store.clone();
        let mut held = Self {
            records: Records::through(Reader::of(store)),
        };
        for found in Records::stored(store) {
            held.take_stored(found?, log)?;
            held.records.settle(&mut writer, BATCH)?;
        }
        held.records.settle(&mut writer, 0)?;
        Ok(held)
    }

    fn take_stored(
        &mut self,
        (by, name, record): (String, String, Record),
        log: &Log,
    ) -> Result<()> {
        let refused = |why: &str| {
            crate::Error(format!(
                "the store holds the record {name} of {by}, which does not hold: {why}"
            ))
        };
        let message = crate::kel::stored_message(&record.proof)?;
        match self.process(&message, log).map_err(|e| refused(&e.0))? {
            Outcome::Accepted => {}
            Outcome::Stale(why) | Outcome::Waits(why) => return Err(refused(&why)),
        }
        if self.records.record(&by, &name)?.as_deref() != Some(&record) {
            return Err(refused("its reply gives another record"));
        }
        Ok(())
    }
}
