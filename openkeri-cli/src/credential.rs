//! `openkeri schema`, `openkeri registry` and `openkeri credential`: schemas held, registries
//! of keripy's kind (`vcp`, `iss`, `rev`), and the credentials (ACDCs) issued from them or
//! taken in.
//!
//! Each registry event is anchored by a seal in an interaction event of its issuer, and goes
//! out with the place of that event, a seal source couple. Where the issuer has witnesses the
//! registry event waits until the anchoring event is witnessed; `receipts gather` lets it
//! through, and the issuer's log and the registry's events then go to each witness, as
//! keripy's issuer sends them.
//!
//! A registry made with backers (`vcp` without `NB`, and `vrt`, `bis`, `brv`) has each event
//! signed by its backers, witnesses that sign as backers. Once its anchor holds, an event goes
//! to each backer with the issuer's log and the registry's events, and counts when the
//! signatures that come back reach the threshold; until then it waits, and `receipts gather`
//! asks the backers again.
//!
//! A registry of the ACDC specification (`rip`, `upd`, `bup`) is written in version 2, and so
//! are the credentials issued from it. Its events are anchored by a seal of their sequence
//! number and digest, and they do not go to the issuer's witnesses. A blindable one belongs to
//! one credential: a placeholder update follows its inception, and every update after hides
//! the state in a block whose nonce comes from a salt kept with the registry. Whoever is given
//! the block reads the state; a credential's export carries the blocks of its registry.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use openkeri::acdc::{credential_as, Signed, Terms};
use openkeri::event::{Event, Format, Message};
use openkeri::registry::Blinded;
use openkeri::said::Kind;
use openkeri::seal::Seal;
use openkeri::store::Store;
use openkeri::wipe;
use serde_json::{json, Map, Value};

use crate::codes;
use crate::delegation::{read_in, write_out};
use crate::id::{alias_of, anchor, own_pre, resolve, state, Spreading};
use crate::keeper::{open_to_read, open_with_keys};
use crate::log::{bytes_of, given, taken_lines};
use crate::out::{lines, plain, print};
use crate::party::{self, Answer, Session, CREDENTIAL, REGISTRY, SCHEMA, TEL};
use crate::witness::place;
use crate::{fail, net, Global, Result};
use zeroize::Zeroizing;

/// Schemas: the shapes credentials take, each held under its digest.
#[derive(Subcommand)]
pub enum Schema {
    /// Hold a schema, checked, so that credentials of it are issued and verified against it.
    Add(SchemaFile),
    /// Check a schema and give its digest, holding nothing.
    Check(SchemaFile),
    /// The schemas held.
    List,
}

#[derive(Args)]
pub struct SchemaFile {
    /// The schema, a JSON file whose `$id` is its digest. `-` reads standard input.
    file: PathBuf,
}

/// Registries of keripy's kind: where an issuer states, for each credential, that it issued
/// it and whether it revoked it.
#[derive(Subcommand)]
pub enum Registry {
    /// Make a registry for one of the controller's identifiers, anchored in its log.
    New(RegistryNew),
    /// The registries the controller's identifiers issue from.
    List,
    /// One registry: its issuer, its events and the credentials it states.
    Show(RegistryShow),
    /// Change the backers of a registry made with backers: cut some, add others.
    Rotate(RegistryRotate),
    /// Publish a blindable registry's state again under a new blind, so that its use and its
    /// disuse are not seen.
    Refresh(RegistryRefresh),
    /// Write a blindable registry's salt, to give to its credential's holder, who reads every
    /// later state with it (`credential salts`). It is a secret.
    Salt(RegistrySalt),
}

#[derive(Args)]
pub struct RegistryNew {
    /// The issuer: one of the controller's identifiers.
    issuer: String,
    /// The local name of the registry, used in later commands.
    name: String,
    /// A backer of the registry: a witness, by its alias or prefix, whose introduction is held.
    /// Repeat it for each backer. Without it the registry states `NB`: it has no backers, ever.
    #[arg(long = "backer", value_name = "PREFIX")]
    backers: Vec<String>,
    /// How many backers sign each event before it counts. Without it, keripy's default for
    /// the number of backers.
    #[arg(long, requires = "backers")]
    backer_threshold: Option<u64>,
    /// A registry of the ACDC specification (`rip`, `upd`): each update states a credential's
    /// state in the open. Its credentials are written in version 2.
    #[arg(long, conflicts_with_all = ["backers", "blindable"])]
    spec: bool,
    /// A blindable registry of the ACDC specification (`rip`, `bup`) for one credential: each
    /// update hides the state, and only whoever is given its block reads it.
    #[arg(long, conflicts_with = "backers")]
    blindable: bool,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct RegistryRefresh {
    /// The registry's name, or its prefix.
    name: String,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct RegistrySalt {
    /// The registry's name, or its prefix.
    name: String,
    /// The file to write it to; without it, standard output.
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Args)]
pub struct RegistryRotate {
    /// The registry's name, or its prefix.
    name: String,
    /// A backer to add: a witness, by its alias or prefix, whose introduction is held.
    /// Repeatable.
    #[arg(long = "add", value_name = "PREFIX")]
    adds: Vec<String>,
    /// A backer to cut. Repeatable.
    #[arg(long = "cut", value_name = "PREFIX")]
    cuts: Vec<String>,
    /// How many of the backers after the rotation sign each event. Without it, keripy's
    /// default for their number.
    #[arg(long)]
    backer_threshold: Option<u64>,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct RegistryShow {
    /// The registry's name, or its prefix.
    name: String,
}

/// Credentials (ACDCs): issued from a registry, revoked, verified, and passed on as streams.
#[derive(Subcommand)]
pub enum Cred {
    /// Issue a credential from a registry: make it, anchor its issuance, and hold it.
    Issue(Issue),
    /// Revoke a credential the identifier issued.
    Revoke(Revoke),
    /// Verify a credential held, or the credential in a stream, against its issuer's log, its
    /// registry and its schema. Holds nothing new.
    Verify(Verify),
    /// The credentials held: issued here or taken in.
    List,
    /// One credential: its terms, its state in its registry, and whether it verifies.
    Show(Show),
    /// Give out a credential as one stream: its issuer's log, its registry's events, and the
    /// credential with the place of the event that anchors its issuance.
    Export(Export),
    /// Take in a stream that holds credentials, with their issuers' logs and registries.
    Import(Import),
    /// Take in the salts of credentials' blindable registries, as their issuers gave them, and
    /// read with them every update held. Run again after later updates are taken in.
    Salts(Salts),
}

#[derive(Args)]
pub struct Issue {
    /// The issuer: one of the controller's identifiers.
    issuer: String,
    /// The registry to issue from, by name or prefix. With `--copies` it may be left out: the
    /// set is then sealed in the issuer's log, and cannot be revoked.
    #[arg(long, required_unless_present = "copies")]
    registry: Option<String>,
    /// The schema's digest. The schema is held first with `schema add`.
    #[arg(long)]
    schema: String,
    /// The credential's attributes, a JSON object.
    #[arg(long, value_name = "JSON")]
    data: String,
    /// Who the credential is issued to: an alias, a contact or a prefix.
    #[arg(long)]
    recipient: Option<String>,
    /// The credential's edges, a JSON object, as the ACDC specification gives them.
    #[arg(long, value_name = "JSON")]
    edges: Option<String>,
    /// The credential's rules, a JSON object.
    #[arg(long, value_name = "JSON")]
    rules: Option<String>,
    /// A private credential: a nonce at its top and another in its attributes, so that neither
    /// digest gives away what it covers.
    #[arg(long)]
    private: bool,
    /// Issue a set of this many copies at once, each private and with digests of its own, so
    /// that showing one copy in each place links none of them. One value anchors the whole
    /// set: in a registry of the specification, or sealed in the issuer's log.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=1000))]
    copies: Option<u32>,
    #[command(flatten)]
    spreading: Spreading,
}

impl Issue {
    /// The terms of a credential with no recipient, edges or nonces: as the command line
    /// would be given them.
    pub(crate) fn of(
        issuer: &str,
        registry: &str,
        schema: &str,
        data: &Value,
        rules: &Value,
        wait: u64,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            registry: Some(registry.into()),
            schema: schema.into(),
            data: data.to_string(),
            recipient: None,
            edges: None,
            rules: Some(rules.to_string()),
            private: false,
            copies: None,
            spreading: Spreading { wait },
        }
    }
}

/// Holds a schema under its digest, as `schema add` does, where it is not held yet.
pub(crate) fn hold_schema(session: &mut Session, schema: &Value) -> Result<String> {
    let checked = party::call("schema.check", json!({ "schema": schema }))?;
    let said = plain(&checked["said"]);
    if record(session, SCHEMA, &said)?.is_none() {
        session.call(
            "party.hold",
            json!({ "credentials": [], "schemas": [schema] }),
        )?;
        session.put(SCHEMA, &said, &schema.to_string());
    }
    Ok(said)
}

#[derive(Args)]
pub struct Revoke {
    /// The issuer: the identifier that issued the credential.
    issuer: String,
    /// The credential's digest.
    said: String,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct Verify {
    /// A credential's digest, held; or a file with a stream, `-` for standard input.
    credential: String,
    /// An issuer you trust: its identifier, or its alias or contact name. The credential must
    /// lead back to it. Repeat it to trust several. Without it, no trusted root is checked.
    #[arg(long, value_name = "ISSUER")]
    trust: Vec<String>,
}

#[derive(Args)]
pub struct Show {
    /// The credential's digest.
    said: String,
}

#[derive(Args)]
pub struct Export {
    /// The credential's digest.
    said: String,
    /// The file to write. Without it, standard output.
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Args)]
pub struct Salts {
    /// A JSON map whose `registrySalts` lists maps of `registry`, `credential` and `salt`, as
    /// `registry salt` writes it. `-` reads standard input.
    file: PathBuf,
}

#[derive(Args)]
pub struct Import {
    /// The stream, as `credential export` or `kli vc export --full` writes it. `-` reads
    /// standard input.
    file: PathBuf,
}

pub fn run_schema(command: Schema, global: &Global) -> Result<()> {
    match command {
        Schema::Add(c) => schema_add(c, global),
        Schema::Check(c) => schema_check(c, global),
        Schema::List => schema_list(global),
    }
}

pub fn run_registry(command: Registry, global: &Global) -> Result<()> {
    match command {
        Registry::New(c) => registry_new(c, global),
        Registry::List => registry_list(global),
        Registry::Show(c) => registry_show(c, global),
        Registry::Rotate(c) => registry_rotate(c, global),
        Registry::Refresh(c) => registry_refresh(c, global),
        Registry::Salt(c) => registry_salt(c, global),
    }
}

pub fn run(command: Cred, global: &Global) -> Result<()> {
    match command {
        Cred::Issue(c) => issue(c, global),
        Cred::Revoke(c) => revoke(c, global),
        Cred::Verify(c) => verify(c, global),
        Cred::List => list(global),
        Cred::Show(c) => show(c, global),
        Cred::Export(c) => export(c, global),
        Cred::Import(c) => import(c, global),
        Cred::Salts(c) => salts(c, global),
    }
}

// ---- schemas ----

fn schema_of(file: &PathBuf) -> Result<Value> {
    let text = read_in(file)?;
    match serde_json::from_slice::<Value>(&text) {
        Ok(schema @ Value::Object(_)) => Ok(schema),
        Ok(_) => fail(format!("{} holds no JSON object", file.display())),
        Err(e) => fail(format!("{} is not JSON: {e}", file.display())),
    }
}

fn schema_lines(a: &Map<String, Value>) -> String {
    lines(&[("schema", plain(&a["said"])), ("title", plain(&a["title"]))])
}

fn schema_check(c: SchemaFile, global: &Global) -> Result<()> {
    let schema = schema_of(&c.file)?;
    let checked = party::call("schema.check", json!({ "schema": schema }))?;
    let mut answer = Map::new();
    answer.insert("said".into(), checked["said"].clone());
    answer.insert("title".into(), schema["title"].clone());
    print(global.json, answer, schema_lines);
    Ok(())
}

fn schema_add(c: SchemaFile, global: &Global) -> Result<()> {
    let mut session = open_to_read(global)?;
    let schema = schema_of(&c.file)?;
    let checked = party::call("schema.check", json!({ "schema": schema }))?;
    let said = plain(&checked["said"]);
    session.call(
        "party.hold",
        json!({ "credentials": [], "schemas": [schema] }),
    )?;
    session.put(SCHEMA, &said, &schema.to_string());
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("said".into(), json!(said));
    answer.insert("title".into(), schema["title"].clone());
    print(global.json, answer, schema_lines);
    Ok(())
}

fn schema_list(global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let schemas: Vec<Value> = records(&session, SCHEMA)?
        .into_iter()
        .map(|(said, schema)| json!({ "said": said, "title": schema["title"] }))
        .collect();
    let mut answer = Map::new();
    answer.insert("schemas".into(), Value::Array(schemas));
    print(global.json, answer, |a| {
        let all = a["schemas"].as_array().cloned().unwrap_or_default();
        if all.is_empty() {
            return "no schema is held\n".into();
        }
        all.iter()
            .map(|s| format!("{}  {}\n", plain(&s["said"]), plain(&s["title"])))
            .collect()
    });
    Ok(())
}

/// The records of one of the command line's tables, each a JSON value under its key.
pub(crate) fn records(session: &Session, table: &str) -> Result<Vec<(String, Value)>> {
    Ok(session
        .file()
        .range(table, &[])?
        .into_iter()
        .filter_map(|(k, v)| {
            let value = serde_json::from_slice::<Value>(&v).ok()?;
            Some((String::from_utf8_lossy(&k).into_owned(), value))
        })
        .collect())
}

pub(crate) fn record(session: &Session, table: &str, key: &str) -> Result<Option<Value>> {
    Ok(session
        .get(table, key)?
        .and_then(|v| serde_json::from_slice(&v).ok()))
}

/// Keeps a registry's record. The salt of a blindable registry goes into it sealed under the
/// keeper: a new one, and one that an earlier version kept in the clear.
fn keep_registry(session: &mut Session, name: &str, registry: &Value) -> Result<()> {
    let mut kept = wipe::Json(Value::clone(registry));
    if let Some(salt) = registry["salt"].as_str() {
        wipe::value(&mut kept["salt"]);
        kept["salt"] = json!({ "cipher": codes::seal(session, salt)? });
    }
    session.put(REGISTRY, name, &wipe::json(&kept));
    Ok(())
}

/// The salt of a blindable registry the controller keeps, opened with the keeper. A record of
/// an earlier version holds it in the clear, until a command writes the record again.
pub(crate) fn salt_of(session: &Session, registry: &Value) -> Result<Zeroizing<String>> {
    match (&registry["salt"], registry["salt"]["cipher"].as_str()) {
        (Value::String(salt), _) => Ok(Zeroizing::new(salt.clone())),
        (_, Some(cipher)) => codes::unseal(session, cipher),
        _ => fail(format!(
            "the registry {} is kept without its salt",
            plain(&registry["pre"])
        )),
    }
}

/// The registries kept, by name. Each is wiped when dropped, since an earlier version kept the
/// salt of a blindable registry in the clear.
pub(crate) fn registries(session: &Session) -> Result<Vec<(String, wipe::Json)>> {
    Ok(session
        .file()
        .range(REGISTRY, &[])?
        .into_iter()
        .filter_map(|(k, v)| {
            let value = serde_json::from_slice(&Zeroizing::new(v)).ok()?;
            Some((String::from_utf8_lossy(&k).into_owned(), wipe::Json(value)))
        })
        .collect())
}

// ---- registry events, anchored and released ----

/// A registry event as made: the operation's answer, the prefix and sequence number its seal
/// names (the registry's own, or a credential's), and the registry.
struct TelEvent<'a> {
    made: &'a Map<String, Value>,
    pre: &'a str,
    sn: u64,
    registry: &'a str,
    /// The backers that sign the event, and how many must, in a registry with backers.
    backing: Option<Backing>,
    /// For a blinded update of a registry of the specification: its block, as an attachment.
    blocks: Option<String>,
}

impl<'a> TelEvent<'a> {
    fn of(made: &'a Map<String, Value>, pre: &'a str, sn: u64, registry: &'a str) -> Self {
        Self {
            made,
            pre,
            sn,
            registry,
            backing: None,
            blocks: None,
        }
    }

    /// Whether the event is one of a registry of the specification, whose answer gives its
    /// own seal.
    fn spec(&self) -> bool {
        self.made.contains_key("seal")
    }
}

/// The backers that sign a registry event, and how many must.
#[derive(Clone)]
struct Backing {
    backers: Vec<String>,
    threshold: u64,
}

impl Backing {
    /// The backing a registry's record states for its events now, if it has backers.
    fn of(registry: &Value) -> Option<Self> {
        let backers = registry["backers"].as_array()?;
        Some(Self {
            backers: backers.iter().map(plain).collect(),
            threshold: registry["threshold"].as_u64().unwrap_or(0),
        })
    }
}

/// A registry event made for one of the controller's identifiers: anchors a seal of it in the
/// issuer's log, and keeps it until the anchoring event holds. Gives what the anchoring
/// reported, with the registry event's outcome.
fn anchored(
    session: &mut Session,
    issuer: &str,
    name: &str,
    event: TelEvent,
    wait: u64,
) -> Result<Map<String, Value>> {
    let (mut answer, outcomes) = anchored_all(session, issuer, name, vec![event], wait)?;
    let this = &outcomes[0];
    for key in ["event", "outcome", "witnesses", "backers"] {
        if !this[key].is_null() {
            answer.insert(key.into(), this[key].clone());
        }
    }
    Ok(answer)
}

/// Registry events anchored together, in one interaction event of the issuer and in the order
/// given. Gives what the anchoring reported, and each event's digest and outcome.
fn anchored_all(
    session: &mut Session,
    issuer: &str,
    name: &str,
    events: Vec<TelEvent>,
    wait: u64,
) -> Result<(Map<String, Value>, Vec<Value>)> {
    let mut seals = Vec::new();
    for event in &events {
        seals.push(match event.made.get("seal") {
            Some(seal) => seal.clone(),
            None => party::call(
                "seal",
                json!({ "pre": event.pre, "sn": event.sn, "said": event.made["said"] }),
            )?["seal"]
                .clone(),
        });
    }
    let mut answer = anchor(session, issuer, name, Value::Array(seals), wait)?;
    for event in &events {
        let said = plain(&event.made["said"]);
        let message = match event.spec() {
            true => spec_message(event, &answer)?,
            false => party::call(
                "message",
                json!({
                    "event": event.made["event"],
                    "signatures": [],
                    "source_sn": answer["sn"],
                    "source_said": answer["said"],
                }),
            )?["message"]
                .clone(),
        };
        let mut waiting = json!({
            "said": said, "pre": event.pre, "sn": event.sn, "registry": event.registry,
            "issuer": issuer, "anchor_sn": answer["sn"], "anchor_said": answer["said"],
            "message": message,
        });
        if event.spec() {
            waiting["spec"] = json!(true);
        }
        if let Some(Backing { backers, threshold }) = &event.backing {
            waiting["backers"] = json!(backers);
            waiting["threshold"] = json!(threshold);
        }
        session.put(TEL, &said, &waiting.to_string());
    }
    let released = release(session)?;
    let outcomes = events
        .iter()
        .map(|event| {
            let said = plain(&event.made["said"]);
            let this = released.iter().find(|r| r["said"] == said.as_str());
            let outcome = match this {
                Some(r) if r["accepted"] == true => "accepted",
                Some(_) => "waits for its backers' signatures",
                None => "waits for witness receipts on its anchor",
            };
            let mut out = json!({ "event": said, "outcome": outcome });
            if let Some(r) = this {
                out["witnesses"] = r["witnesses"].clone();
                out["backers"] = r["backers"].clone();
            }
            out
        })
        .collect();
    answer.insert(
        "anchor".into(),
        json!({ "sn": answer["sn"], "said": answer["said"] }),
    );
    Ok((answer, outcomes))
}

/// An event of a registry of the specification as a message: with the place of the key event
/// that anchors it and, for a blinded update, its block.
fn spec_message(event: &TelEvent, anchor: &Map<String, Value>) -> Result<Value> {
    let raw = bytes_of(&event.made["event"])?;
    let mut message = Message::new(Event::body(Kind::Json, &raw)?, vec![]);
    message.seal_source = Some((
        anchor["sn"].as_u64().unwrap_or(0).into(),
        plain(&anchor["said"]),
    ));
    if let Some(blocks) = &event.blocks {
        message.blinded = Blinded::read(blocks)?;
    }
    Ok(given(&message.encode_bytes()?))
}

/// Whether the log holds an event of an identifier.
pub fn holds(session: &Session, pre: &str, said: &str) -> bool {
    state(session, pre).is_ok_and(|s| {
        s["events"]
            .as_array()
            .is_some_and(|events| events.iter().any(|e| e["said"] == said))
    })
}

/// Takes in each registry event whose anchoring event the log now holds, once its backers,
/// where it has any, have signed it; and gives the issuer's log and the registry's events to
/// each of the issuer's witnesses. Gives each event whose anchor holds: whether it was let
/// through (`accepted`), the witnesses given it, and what each backer did. Events go in the
/// order they were anchored, and in a registry's order where one interaction anchors several.
/// An event of a registry of the specification goes to no witness: witnesses keep no such
/// registry. The caller commits.
pub fn release(session: &mut Session) -> Result<Vec<Value>> {
    let mut released = Vec::new();
    let mut all = session_records(session, TEL)?;
    all.sort_by_key(|(_, w)| (w["anchor_sn"].as_u64(), w["sn"].as_u64()));
    for (said, mut waiting) in all {
        let issuer = plain(&waiting["issuer"]);
        if !holds(session, &issuer, &plain(&waiting["anchor_said"])) {
            continue;
        }
        let mut backed = Value::Null;
        if waiting["backers"].is_array() {
            let (message, asked, enough) = ask_backers(session, &waiting)?;
            waiting["message"] = given(&message);
            session.put(TEL, &said, &waiting.to_string());
            backed = asked;
            if !enough {
                released.push(json!({
                    "said": said, "accepted": false, "witnesses": [], "backers": backed,
                }));
                continue;
            }
        }
        let taken = session.call(
            "party.take",
            json!({ "stream": waiting["message"], "local": true }),
        )?;
        // An event the party holds back, or refuses, is not issued.
        let accepted = taken["taken"]
            .as_array()
            .is_some_and(|t| !t.is_empty() && t.iter().all(|m| m["outcome"] == "accepted"));
        if !accepted || taken["refused"].as_array().is_some_and(|r| !r.is_empty()) {
            return fail(format!(
                "the registry event {said} was not accepted: {}",
                Value::Object(taken.take())
            ));
        }
        session.remove(TEL, &said);
        let registry = plain(&waiting["registry"]);
        let credential = (waiting["pre"] != waiting["registry"]).then(|| plain(&waiting["pre"]));
        let witnesses = match waiting["spec"] == true {
            true => Vec::new(),
            false => publish(session, &issuer, &registry, credential.as_deref())?,
        };
        released.push(json!({
            "said": said, "accepted": true, "witnesses": witnesses, "backers": backed,
        }));
    }
    Ok(released)
}

/// Gives a registry event that waits for its backers to each backer, with the issuer's log and
/// the registry's events held, and joins the signatures that come back to the event. Gives
/// the event with every signature it has, what each backer did, and whether the signatures
/// reach the threshold.
fn ask_backers(session: &Session, waiting: &Value) -> Result<(Vec<u8>, Value, bool)> {
    let said = plain(&waiting["said"]);
    let mut message = Message::parse_bytes(&bytes_of(&waiting["message"])?)?
        .into_iter()
        .next()
        .ok_or_else(|| crate::Error("a waiting registry event holds no message".into()))?;
    let issuer = plain(&waiting["issuer"]);
    let registry = plain(&waiting["registry"]);
    let credential = (waiting["pre"] != waiting["registry"]).then(|| plain(&waiting["pre"]));
    let backers: Vec<String> = waiting["backers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(plain)
        .collect();
    let threshold = waiting["threshold"].as_u64().unwrap_or(0);
    let mut stream = bytes_of(&session.call("party.log", json!({ "pre": issuer }))?["stream"])?;
    // The registry's events held: an event after the inception is checked against them.
    if let Ok(held) = registry_stream(session, &registry, credential.as_deref()) {
        stream.extend(held);
    }
    stream.extend(message.encode_bytes()?);
    let mut asked = Vec::new();
    for (index, backer) in backers.iter().enumerate() {
        let signed_before = message
            .witness_signatures
            .iter()
            .any(|s| s.index as usize == index);
        let what = match (signed_before, place(session, backer)?) {
            (true, _) => "signed",
            (false, None) => "no place is known for it",
            (false, Some(url)) => match net::submit(
                &url,
                &stream,
                crate::codes::authorization(session, &issuer, backer)?,
            ) {
                Err(_) => "not reached",
                Ok(answers) => {
                    let signatures: Vec<_> = answers
                        .into_iter()
                        .filter(|m| m.event.said() == said)
                        .flat_map(|m| m.witness_signatures)
                        .filter(|s| s.index as usize == index)
                        .collect();
                    match signatures.is_empty() {
                        true => "reached, and gave no signature",
                        false => {
                            message.witness_signatures.extend(signatures);
                            "signed"
                        }
                    }
                }
            },
        };
        asked.push(json!({ "backer": backer, "outcome": what }));
    }
    message.witness_signatures.sort_by_key(|s| s.index);
    message.witness_signatures.dedup_by_key(|s| s.index);
    let enough = message.witness_signatures.len() as u64 >= threshold;
    Ok((message.encode_bytes()?, Value::Array(asked), enough))
}

/// The registry events that wait for their anchoring event to hold.
pub fn waiting(session: &Session) -> Result<Vec<(String, Value)>> {
    session_records(session, TEL)
}

/// The registry events waiting, including those this session wrote.
fn session_records(session: &Session, table: &str) -> Result<Vec<(String, Value)>> {
    let mut out = Vec::new();
    for (key, _) in records(session, table)? {
        if let Some(value) = record(session, table, &key)? {
            out.push((key, value));
        }
    }
    // Written in this session and not yet in the file.
    for key in session.written(table) {
        if out.iter().all(|(k, _)| *k != key) {
            if let Some(value) = record(session, table, &key)? {
                out.push((key, value));
            }
        }
    }
    Ok(out)
}

/// Gives the issuer's log and a registry's events to each of the issuer's witnesses.
fn publish(
    session: &Session,
    issuer: &str,
    registry: &str,
    credential: Option<&str>,
) -> Result<Vec<Value>> {
    let witnesses = state(session, issuer)?["witnesses"].clone();
    let Some(witnesses) = witnesses.as_array().filter(|w| !w.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut stream = bytes_of(&session.call("party.log", json!({ "pre": issuer }))?["stream"])?;
    stream.extend(registry_stream(session, registry, credential)?);
    let mut given_to = Vec::new();
    for witness in witnesses {
        let witness = plain(witness);
        let reached = match place(session, &witness)? {
            Some(url) => net::publish(&url, &stream).is_ok(),
            None => false,
        };
        given_to.push(json!({ "witness": witness, "given": reached }));
    }
    Ok(given_to)
}

pub(crate) fn registry_stream(
    session: &Session,
    registry: &str,
    credential: Option<&str>,
) -> Result<Vec<u8>> {
    let mut args = json!({ "registry": registry });
    if let Some(credential) = credential {
        args["credential"] = json!(credential);
    }
    bytes_of(&session.call("party.log", args)?["stream"])
}

fn anchored_lines(a: &Map<String, Value>) -> Vec<(&'static str, String)> {
    let mut rows = vec![
        (
            "anchored in",
            format!(
                "sn {} {}",
                plain(&a["anchor"]["sn"]),
                plain(&a["anchor"]["said"])
            ),
        ),
        ("outcome", plain(&a["outcome"])),
    ];
    for b in a
        .get("backers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        rows.push((
            "backer",
            format!("{}  {}", plain(&b["backer"]), plain(&b["outcome"])),
        ));
    }
    for w in a
        .get("witnesses")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        rows.push((
            "witness",
            format!(
                "{}  {}",
                plain(&w["witness"]),
                match w["given"] == true {
                    true => "given the registry's events",
                    false => "not reached",
                }
            ),
        ));
    }
    rows
}

// ---- registries ----

/// A registry of the controller's, by name or prefix: its name and record.
fn registry_named(session: &Session, name: &str) -> Result<(String, wipe::Json)> {
    let mut held = registries(session)?;
    let named = held.iter().position(|(n, _)| n == name);
    named
        .or_else(|| held.iter().position(|(_, r)| r["pre"] == name))
        .map(|at| held.swap_remove(at))
        .map_or_else(|| fail(format!("no registry is named '{name}'")), Ok)
}

/// Backers named by alias or prefix, by prefix. A name that is neither is refused: it would
/// be anchored as a backer that can never sign.
fn backer_prefixes(session: &Session, names: &[String]) -> Result<Vec<String>> {
    names
        .iter()
        .map(|name| {
            let pre = resolve(session.file(), name)?;
            match openkeri::cesr::decode(&pre) {
                Ok(_) => Ok(pre),
                Err(_) => fail(format!("'{name}' is neither an alias nor a prefix")),
            }
        })
        .collect()
}

fn registry_new(mut c: RegistryNew, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    c.backers = backer_prefixes(&session, &c.backers)?;
    let issuer = own_pre(&session, &c.issuer)?;
    if session.get(REGISTRY, &c.name)?.is_some() {
        return fail(format!("a registry is already named '{}'", c.name));
    }
    if c.spec || c.blindable {
        return spec_registry_new(session, c, issuer, global);
    }
    let nonce = party::call("salt.new", json!({}))?["salt"].clone();
    let mut terms = json!({ "issuer": issuer, "nonce": nonce });
    if !c.backers.is_empty() {
        terms["backers"] = json!(c.backers);
        if let Some(threshold) = c.backer_threshold {
            terms["threshold"] = json!(threshold);
        }
    }
    let made = party::call("registry", terms)?;
    let pre = plain(&made["pre"]);
    let backing = (!c.backers.is_empty())
        .then(|| -> Result<Backing> {
            Ok(Backing {
                backers: c.backers.clone(),
                threshold: threshold_of(&made)?,
            })
        })
        .transpose()?;
    let mut answer = anchored(
        &mut session,
        &issuer,
        &c.issuer,
        TelEvent {
            made: &made,
            pre: &pre,
            sn: 0,
            registry: &pre,
            backing: backing.clone(),
            blocks: None,
        },
        c.spreading.wait,
    )?;
    let mut kept = json!({
        "name": c.name, "pre": pre, "issuer": issuer, "said": made["said"], "nonce": nonce,
    });
    if let Some(Backing { backers, threshold }) = backing {
        kept["backers"] = json!(backers);
        kept["threshold"] = json!(threshold);
        kept["management"] = json!({ "sn": 0, "said": made["said"] });
    }
    keep_registry(&mut session, &c.name, &kept)?;
    session.commit()?;
    answer.insert("name".into(), json!(c.name));
    answer.insert("registry".into(), json!(pre));
    answer.insert("issuer".into(), json!(issuer));
    print(global.json, answer, |a| {
        let mut rows = vec![
            ("registry", plain(&a["registry"])),
            ("name", plain(&a["name"])),
            ("issuer", plain(&a["issuer"])),
        ];
        rows.extend(anchored_lines(a));
        lines(&rows)
    });
    Ok(())
}

/// The backer threshold `bt` of a registry event made.
fn threshold_of(made: &Map<String, Value>) -> Result<u64> {
    let event: Value = serde_json::from_slice(&bytes_of(&made["event"])?)
        .map_err(|e| crate::Error(format!("the registry event is not JSON: {e}")))?;
    let bt = plain(&event["bt"]);
    u64::from_str_radix(&bt, 16).map_or_else(
        |_| fail(format!("the backer threshold '{bt}' is not a number")),
        Ok,
    )
}

/// Refuses a new event of a registry while one of its management events waits, since a new
/// event names the management event in force.
fn no_management_waits(session: &Session, registry: &str) -> Result<()> {
    for (said, waiting) in waiting(session)? {
        if waiting["registry"] == registry && waiting["pre"] == registry {
            let what = match waiting["spec"] == true {
                true => "event",
                false => "management event",
            };
            return fail(format!(
                "the registry's {what} {said} waits; let it through first with 'openkeri receipts gather {}'",
                plain(&waiting["issuer"])
            ));
        }
    }
    Ok(())
}

/// The arguments that make an event of a credential name the registry's management event in
/// force, in a registry with backers.
fn management_terms(registry: &Value, terms: &mut Value) {
    if registry["management"].is_object() {
        terms["management"] = registry["management"]["said"].clone();
        terms["management_sn"] = registry["management"]["sn"].clone();
    }
}

fn registry_rotate(mut c: RegistryRotate, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    c.adds = backer_prefixes(&session, &c.adds)?;
    c.cuts = backer_prefixes(&session, &c.cuts)?;
    let (name, mut kept) = registry_named(&session, &c.name)?;
    let Some(before) = Backing::of(&kept) else {
        return fail(format!(
            "the registry '{name}' states 'NB': it has no backers to change"
        ));
    };
    let issuer = plain(&kept["issuer"]);
    let rd = plain(&kept["pre"]);
    no_management_waits(&session, &rd)?;
    if session
        .call("party.log", json!({ "registry": rd }))
        .is_err()
    {
        return fail(format!(
            "the registry '{name}' is not held yet: its inception waits"
        ));
    }
    let sn = kept["management"]["sn"].as_u64().unwrap_or(0) + 1;
    let mut terms = json!({
        "registry": rd, "prior": kept["management"]["said"], "sn": sn,
        "backers": before.backers, "cuts": c.cuts, "adds": c.adds,
    });
    if let Some(threshold) = c.backer_threshold {
        terms["threshold"] = json!(threshold);
    }
    let made = party::call("registry.rotate", terms)?;
    let mut after: Vec<String> = before
        .backers
        .iter()
        .filter(|b| !c.cuts.contains(b))
        .cloned()
        .collect();
    after.extend(c.adds.iter().cloned());
    let backing = Backing {
        backers: after,
        threshold: threshold_of(&made)?,
    };
    let alias = alias_of(session.file(), &issuer)?.unwrap_or(issuer.clone());
    let mut answer = anchored(
        &mut session,
        &issuer,
        &alias,
        TelEvent {
            made: &made,
            pre: &rd,
            sn,
            registry: &rd,
            backing: Some(backing.clone()),
            blocks: None,
        },
        c.spreading.wait,
    )?;
    kept["backers"] = json!(backing.backers);
    kept["threshold"] = json!(backing.threshold);
    kept["management"] = json!({ "sn": sn, "said": made["said"] });
    keep_registry(&mut session, &name, &kept)?;
    session.commit()?;
    answer.insert("name".into(), json!(name));
    answer.insert("registry".into(), json!(rd));
    answer.insert("event".into(), made["said"].clone());
    print(global.json, answer, |a| {
        let mut rows = vec![
            ("registry", plain(&a["registry"])),
            ("name", plain(&a["name"])),
            ("rotation", plain(&a["event"])),
        ];
        rows.extend(anchored_lines(a));
        lines(&rows)
    });
    Ok(())
}

// ---- registries of the specification ----

/// The next update of a registry of the specification, stating `ts` for the credential `td`
/// (both empty for a placeholder): in the open, or in a blindable registry behind a block
/// whose nonce the registry's salt gives at the update's sequence number, bound to the
/// recipient's key event where one is given. Gives the update made, its sequence number, and
/// the block as an attachment.
fn spec_update(
    session: &Session,
    registry: &Value,
    td: &str,
    ts: &str,
    bound: Option<(u64, String)>,
) -> Result<(Answer, u64, Option<String>)> {
    let sn = registry["last"]["sn"].as_u64().unwrap_or(0) + 1;
    let mut terms = json!({
        "registry": registry["pre"], "sn": sn, "prior": registry["last"]["said"],
        "dt": openkeri_net::now(), "version": 2,
    });
    let mut blocks = None;
    match registry["kind"] == "blindable" {
        true => {
            let nonce = party::call(
                "registry.blind",
                json!({ "salt": salt_of(session, registry)?.as_str(), "sn": sn }),
            )?["nonce"]
                .clone();
            let mut block = json!({ "nonce": nonce, "credential": td, "state": ts });
            if let Some((bn, bd)) = bound {
                block["bound_sn"] = json!(bn);
                block["bound_said"] = json!(bd);
            }
            let block = party::call("registry.block", block)?;
            terms["block"] = block["said"].clone();
            blocks = Some(plain(&block["attachment"]));
        }
        false => {
            terms["credential"] = json!(td);
            terms["state"] = json!(ts);
        }
    }
    Ok((party::call("registry.update", terms)?, sn, blocks))
}

/// The key event a blinded update of a credential is bound to: the recipient's latest, where
/// the credential names a recipient whose log is held.
fn bound_to(session: &Session, recipient: &Value) -> Option<(u64, String)> {
    let held = state(session, recipient.as_str()?).ok()?;
    let latest = held["events"].as_array()?.last()?;
    Some((held["sn"].as_u64()?, plain(&latest["said"])))
}

/// Notes in a registry's record the update it made last and the state that update states.
fn stated(registry: &mut Value, made: &Map<String, Value>, sn: u64, td: &str, ts: &str) {
    registry["last"] = json!({ "sn": sn, "said": made["said"] });
    registry["state"] = json!({ "credential": td, "state": ts });
}

/// The state a registry of either kind gives a credential, in words; nothing where the
/// registry is not held.
fn state_in(session: &Session, registry: &Value, said: &str) -> Value {
    let Ok(answer) = session.call(
        "party.registry",
        json!({ "registry": registry, "credential": said }),
    ) else {
        return Value::Null;
    };
    let stated = &answer["stated"];
    match (stated["known"] == false, stated["state"].as_str()) {
        (true, _) => json!("not known: a blinded update is not disclosed"),
        (false, Some(state)) => json!(state),
        (false, None) => answer["status"]["state"].clone(),
    }
}

fn spec_registry_new(
    mut session: Session,
    c: RegistryNew,
    issuer: String,
    global: &Global,
) -> Result<()> {
    let kind = match c.blindable {
        true => "blindable",
        false => "spec",
    };
    let nonce = party::call("salt.new", json!({}))?["salt"].clone();
    let rip = party::call(
        "registry.incept",
        json!({ "issuer": issuer, "nonce": nonce, "dt": openkeri_net::now(), "version": 2 }),
    )?;
    let pre = plain(&rip["registry"]);
    let mut kept = wipe::Json(json!({
        "name": c.name, "pre": pre, "issuer": issuer, "said": rip["said"], "nonce": nonce,
        "kind": kind, "last": { "sn": 0, "said": rip["said"] },
    }));
    // A blindable registry is in use before its credential is: a placeholder update follows
    // its inception, under the same anchor.
    let placeholder = match c.blindable {
        true => {
            kept["salt"] = party::call("salt.new", json!({}))?["salt"].clone();
            Some(spec_update(&session, &kept, "", "", None)?)
        }
        false => None,
    };
    let mut events = vec![TelEvent::of(&rip, &pre, 0, &pre)];
    if let Some((made, sn, blocks)) = &placeholder {
        events.push(TelEvent {
            blocks: blocks.clone(),
            ..TelEvent::of(made, &pre, *sn, &pre)
        });
    }
    let (mut answer, outcomes) =
        anchored_all(&mut session, &issuer, &c.issuer, events, c.spreading.wait)?;
    if let Some((made, sn, _)) = &placeholder {
        stated(&mut kept, made, *sn, "", "");
    }
    keep_registry(&mut session, &c.name, &kept)?;
    session.commit()?;
    answer.insert("name".into(), json!(c.name));
    answer.insert("registry".into(), json!(pre));
    answer.insert("issuer".into(), json!(issuer));
    answer.insert("kind".into(), json!(kind));
    answer.insert("outcome".into(), outcomes[0]["outcome"].clone());
    if outcomes.len() > 1 {
        answer.insert("placeholder".into(), outcomes[1].clone());
    }
    print(global.json, answer, |a| {
        let mut rows = vec![
            ("registry", plain(&a["registry"])),
            ("name", plain(&a["name"])),
            ("issuer", plain(&a["issuer"])),
            ("kind", kind_words(&a["kind"]).into()),
        ];
        rows.extend(anchored_lines(a));
        if let Some(p) = a.get("placeholder") {
            rows.push((
                "placeholder",
                format!("{}  {}", plain(&p["event"]), plain(&p["outcome"])),
            ));
        }
        lines(&rows)
    });
    Ok(())
}

/// A registry's kind, in words.
fn kind_words(kind: &Value) -> &'static str {
    match kind.as_str() {
        Some("blindable") => "of the ACDC specification, blindable, for one credential",
        Some("spec") => "of the ACDC specification, its updates in the open",
        _ => "as keripy keeps it",
    }
}

fn registry_salt(c: RegistrySalt, global: &Global) -> Result<()> {
    let session = open_with_keys(global)?;
    let (name, kept) = registry_named(&session, &c.name)?;
    if kept["kind"] != "blindable" {
        return fail(format!(
            "the registry '{name}' is not blindable, so it has no salt: anyone reads its state"
        ));
    }
    let credential = plain(&kept["state"]["credential"]);
    if credential.is_empty() {
        return fail(format!(
            "the registry '{name}' states no credential yet, so its salt has no holder to go to"
        ));
    }
    let salt = salt_of(&session, &kept)?;
    let given = wipe::Json(json!({ "registrySalts": [
        { "registry": kept["pre"], "credential": credential, "salt": salt.as_str() }
    ] }));
    let mut text = Zeroizing::new(wipe::json(&given).to_string());
    text.push('\n');
    write_out(c.out.as_ref(), text.as_bytes(), false)
}

fn registry_refresh(c: RegistryRefresh, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let (name, mut kept) = registry_named(&session, &c.name)?;
    if kept["kind"] != "blindable" {
        return fail(format!(
            "the registry '{name}' is not blindable: only a blindable registry's state is published again under a new blind"
        ));
    }
    let issuer = plain(&kept["issuer"]);
    let rd = plain(&kept["pre"]);
    no_management_waits(&session, &rd)?;
    let td = plain(&kept["state"]["credential"]);
    let ts = plain(&kept["state"]["state"]);
    let bound = match record(&session, CREDENTIAL, &td)? {
        Some(credential) => bound_to(&session, &credential["recipient"]),
        None => None,
    };
    let (made, sn, blocks) = spec_update(&session, &kept, &td, &ts, bound)?;
    let alias = alias_of(session.file(), &issuer)?.unwrap_or(issuer.clone());
    let mut answer = anchored(
        &mut session,
        &issuer,
        &alias,
        TelEvent {
            blocks,
            ..TelEvent::of(&made, &rd, sn, &rd)
        },
        c.spreading.wait,
    )?;
    stated(&mut kept, &made, sn, &td, &ts);
    keep_registry(&mut session, &name, &kept)?;
    session.commit()?;
    answer.insert("name".into(), json!(name));
    answer.insert("registry".into(), json!(rd));
    answer.insert(
        "state".into(),
        match ts.is_empty() {
            true => json!("placeholder"),
            false => json!(ts),
        },
    );
    print(global.json, answer, |a| {
        let mut rows = vec![
            ("registry", plain(&a["registry"])),
            ("name", plain(&a["name"])),
            ("update", plain(&a["event"])),
            ("state", plain(&a["state"])),
        ];
        rows.extend(anchored_lines(a));
        lines(&rows)
    });
    Ok(())
}

fn registry_list(global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let mut all = Vec::new();
    for (name, r) in registries(&session)? {
        let issuer = plain(&r["issuer"]);
        let by = alias_of(session.file(), &issuer)?.unwrap_or(issuer.clone());
        all.push(json!({ "name": name, "pre": r["pre"], "issuer": issuer, "issuer_alias": by }));
    }
    let mut answer = Map::new();
    answer.insert("registries".into(), Value::Array(all));
    print(global.json, answer, |a| {
        let all = a["registries"].as_array().cloned().unwrap_or_default();
        if all.is_empty() {
            return "no registry is held\n".into();
        }
        all.iter()
            .map(|r| {
                format!(
                    "{}  {}  issued by {}\n",
                    plain(&r["name"]),
                    plain(&r["pre"]),
                    plain(&r["issuer_alias"])
                )
            })
            .collect()
    });
    Ok(())
}

fn registry_show(c: RegistryShow, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let (name, r) = registry_named(&session, &c.name)?;
    let pre = plain(&r["pre"]);
    let held = session
        .call("party.log", json!({ "registry": pre }))
        .is_ok();
    let credentials: Vec<Value> = records(&session, CREDENTIAL)?
        .into_iter()
        .filter(|(_, cr)| cr["registry"] == pre.as_str())
        .map(|(said, _)| {
            let state = state_in(&session, &json!(pre), &said);
            json!({ "said": said, "state": state })
        })
        .collect();
    let mut answer = Map::new();
    answer.insert("name".into(), json!(name));
    answer.insert("pre".into(), json!(pre));
    answer.insert("issuer".into(), r["issuer"].clone());
    answer.insert("held".into(), json!(held));
    answer.insert("backers".into(), r["backers"].clone());
    answer.insert("threshold".into(), r["threshold"].clone());
    answer.insert("kind".into(), r["kind"].clone());
    answer.insert("last".into(), r["last"].clone());
    answer.insert("credentials".into(), Value::Array(credentials));
    print(global.json, answer, |a| {
        let mut out = lines(&[
            ("registry", plain(&a["pre"])),
            ("name", plain(&a["name"])),
            ("issuer", plain(&a["issuer"])),
            (
                "held",
                match a["held"] == true {
                    true => "yes".into(),
                    false => "no: its inception waits (openkeri pending)".into(),
                },
            ),
        ]);
        out.push_str(&format!("kind      {}\n", kind_words(&a["kind"])));
        if a["kind"].is_string() {
            out.push_str(&format!(
                "updates   {}, the last {}\n",
                plain(&a["last"]["sn"]),
                plain(&a["last"]["said"])
            ));
        }
        match a["backers"].as_array() {
            None if a["kind"].is_string() => {}
            None => out.push_str("backers   none: the registry states NB\n"),
            Some(backers) => {
                out.push_str(&format!(
                    "backers   {} of {} sign each event\n",
                    plain(&a["threshold"]),
                    backers.len()
                ));
                for b in backers {
                    out.push_str(&format!("backer    {}\n", plain(b)));
                }
            }
        }
        for cr in a["credentials"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "credential {}  {}\n",
                plain(&cr["said"]),
                plain(&cr["state"])
            ));
        }
        out
    });
    Ok(())
}

// ---- credentials ----

fn json_arg(given: Option<&str>, what: &str) -> Result<Option<Value>> {
    match given {
        None => Ok(None),
        Some(text) => match serde_json::from_str::<Value>(text) {
            Ok(v @ Value::Object(_)) => Ok(Some(v)),
            _ => fail(format!("the {what} is not a JSON object")),
        },
    }
}

/// The registry a credential is issued from, checked: the issuer's, not given to a credential
/// already where it is blindable, and held.
fn issuing_registry(session: &Session, c: &Issue, issuer: &str) -> Result<(String, wipe::Json)> {
    let name = c.registry.clone().unwrap_or_default();
    let (registry_name, registry) = registry_named(session, &name)?;
    if registry["issuer"] != issuer {
        return fail(format!(
            "the registry '{name}' is not {}'s: its issuer is {}",
            c.issuer,
            plain(&registry["issuer"])
        ));
    }
    if registry["kind"] == "blindable" && registry["credential"].is_string() {
        return fail(format!(
            "the blindable registry '{name}' already states the credential {}: a blindable registry is for one credential, so make another",
            plain(&registry["credential"])
        ));
    }
    if session
        .call("party.log", json!({ "registry": registry["pre"] }))
        .is_err()
    {
        return fail(format!(
            "the registry '{name}' is not held yet: its inception waits for its anchor (openkeri receipts gather {})",
            c.issuer
        ));
    }
    Ok((registry_name, registry))
}

fn held_schema(session: &Session, said: &str) -> Result<Value> {
    match record(session, SCHEMA, said)? {
        Some(schema) => Ok(schema),
        None => fail(format!(
            "the schema {said} is not held: add it with 'openkeri schema add'"
        )),
    }
}

/// Holds a credential made to its schema, or says where it does not follow it.
fn follows(schema: &Value, credential: &Value) -> Result<()> {
    let checked = party::call(
        "schema.validate",
        json!({ "schema": schema, "credential": credential }),
    )?;
    match checked["valid"] == true {
        true => Ok(()),
        false => fail(format!(
            "the credential does not follow its schema: {}",
            checked["errors"]
        )),
    }
}

pub(crate) fn issue(c: Issue, global: &Global) -> Result<()> {
    if let Some(copies) = c.copies {
        return issue_copies(c, copies, global);
    }
    let mut session = open_with_keys(global)?;
    let issuer = own_pre(&session, &c.issuer)?;
    let (registry_name, mut registry) = issuing_registry(&session, &c, &issuer)?;
    let rd = plain(&registry["pre"]);
    let spec = registry["kind"].is_string();
    let schema = held_schema(&session, &c.schema)?;
    let data = match json_arg(Some(&c.data), "data")? {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    };
    let nonce = || -> Result<Option<String>> {
        match c.private {
            true => Ok(Some(plain(&party::call("salt.new", json!({}))?["salt"]))),
            false => Ok(None),
        }
    };
    let recipient = match &c.recipient {
        Some(recipient) => Some(resolve(session.file(), recipient)?),
        None => None,
    };
    let terms = Terms {
        issuer: issuer.clone(),
        schema: c.schema.clone(),
        registry: Some(rd.clone()),
        recipient,
        nonce: nonce()?,
        attribute_nonce: nonce()?,
        dt: openkeri_net::now(),
        data,
        edges: json_arg(c.edges.as_deref(), "edges")?,
        rules: json_arg(c.rules.as_deref(), "rules")?,
        ..Default::default()
    };
    let credential = credential_as(
        &terms,
        match spec {
            true => Format::v2(Kind::Json),
            false => Format::V1,
        },
    )?;
    follows(&schema, &given(&credential.raw))?;
    let said = credential.said().to_string();
    no_management_waits(&session, &rd)?;
    let recipient = json!(credential.recipient());
    let mut answer;
    let mut kept = json!({
        "said": said, "issuer": issuer, "registry": rd, "schema": c.schema,
        "recipient": recipient, "issued": true, "private": c.private,
    });
    if spec {
        let (made, sn, blocks) = spec_update(
            &session,
            &registry,
            &said,
            "issued",
            bound_to(&session, &recipient),
        )?;
        answer = anchored(
            &mut session,
            &issuer,
            &c.issuer,
            TelEvent {
                blocks,
                ..TelEvent::of(&made, &rd, sn, &rd)
            },
            c.spreading.wait,
        )?;
        stated(&mut registry, &made, sn, &said, "issued");
        if registry["kind"] == "blindable" {
            registry["credential"] = json!(said);
        }
        keep_registry(&mut session, &registry_name, &registry)?;
        kept["kind"] = registry["kind"].clone();
        kept["signed"] = given(&Signed::new(credential.clone()).encode()?);
    } else {
        let mut iss_terms =
            json!({ "credential": said, "registry": rd, "dt": openkeri_net::now() });
        management_terms(&registry, &mut iss_terms);
        let iss = party::call("issue", iss_terms)?;
        answer = anchored(
            &mut session,
            &issuer,
            &c.issuer,
            TelEvent {
                backing: Backing::of(&registry),
                ..TelEvent::of(&iss, &said, 0, &rd)
            },
            c.spreading.wait,
        )?;
        let mut signed = Signed::new(credential.clone());
        signed.message.seals.push(Seal::Event {
            i: issuer.clone(),
            s: answer["anchor"]["sn"].as_u64().unwrap_or(0).into(),
            d: plain(&answer["anchor"]["said"]),
        });
        kept["iss"] = iss["said"].clone();
        kept["signed"] = given(&signed.encode()?);
    }
    session.call(
        "party.hold",
        json!({ "credentials": [given(&credential.raw)], "schemas": [] }),
    )?;
    session.put(CREDENTIAL, &said, &kept.to_string());
    session.commit()?;
    answer.insert("credential".into(), json!(said));
    answer.insert("registry".into(), json!(rd));
    answer.insert("schema".into(), json!(c.schema));
    answer.insert("private".into(), json!(c.private));
    print(global.json, answer, |a| {
        let mut rows = vec![
            ("credential", plain(&a["credential"])),
            ("registry", plain(&a["registry"])),
            ("schema", plain(&a["schema"])),
        ];
        if a["private"] == true {
            rows.push(("private", "yes: its digests are blinded by nonces".into()));
        }
        rows.extend(anchored_lines(a));
        lines(&rows)
    });
    Ok(())
}

// ---- sets issued in bulk ----

/// Issues a set of copies from one template and one salt. The set's aggregate is anchored once:
/// as the credential a registry of the specification states, or in a digest seal in the
/// issuer's log where no registry is given. Each copy is kept with what shows it is one of the
/// set: its blinding factor and the blinded digest of every copy.
fn issue_copies(c: Issue, copies: u32, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let issuer = own_pre(&session, &c.issuer)?;
    let mut registry = match &c.registry {
        None => None,
        Some(_) => {
            let (name, registry) = issuing_registry(&session, &c, &issuer)?;
            if !registry["kind"].is_string() {
                return fail(format!(
                    "the registry '{name}' is kept as keripy keeps it, and such a registry states each credential by its own digest, not a set's: issue the set from a registry of the specification (--spec or --blindable), or from none"
                ));
            }
            Some((name, registry))
        }
    };
    let schema = held_schema(&session, &c.schema)?;
    let mut terms = wipe::Json(json!({
        "issuer": issuer, "schema": c.schema, "dt": openkeri_net::now(),
        "data": json_arg(Some(&c.data), "data")?.unwrap_or_else(|| json!({})),
        "copies": copies, "salt": party::call("salt.new", json!({}))?["salt"], "version": 2,
    }));
    if let Some((_, r)) = &registry {
        terms["registry"] = r["pre"].clone();
    }
    if let Some(recipient) = &c.recipient {
        terms["recipient"] = json!(resolve(session.file(), recipient)?);
    }
    for (name, given) in [("edges", &c.edges), ("rules", &c.rules)] {
        if let Some(value) = json_arg(given.as_deref(), name)? {
            terms[name] = value;
        }
    }
    let set = party::call("bulk.issue", Value::clone(&terms))?;
    let made: Vec<Value> = set["copies"].as_array().cloned().unwrap_or_default();
    for copy in &made {
        follows(&schema, &copy["credential"])?;
    }
    let aggregate = plain(&set["aggregate"]);
    let mut answer = match &mut registry {
        Some((name, r)) => {
            let rd = plain(&r["pre"]);
            no_management_waits(&session, &rd)?;
            let bound = bound_to(&session, &terms["recipient"]);
            let (update, sn, blocks) = spec_update(&session, r, &aggregate, "issued", bound)?;
            let answer = anchored(
                &mut session,
                &issuer,
                &c.issuer,
                TelEvent {
                    blocks,
                    ..TelEvent::of(&update, &rd, sn, &rd)
                },
                c.spreading.wait,
            )?;
            stated(r, &update, sn, &aggregate, "issued");
            if r["kind"] == "blindable" {
                r["credential"] = json!(aggregate);
            }
            keep_registry(&mut session, name, r)?;
            answer
        }
        None => {
            let mut answer = anchor(
                &mut session,
                &issuer,
                &c.issuer,
                json!([set["seal"]]),
                c.spreading.wait,
            )?;
            answer.insert(
                "anchor".into(),
                json!({ "sn": answer["sn"], "said": answer["said"] }),
            );
            answer
        }
    };
    let credentials: Vec<Value> = made.iter().map(|m| m["credential"].clone()).collect();
    session.call(
        "party.hold",
        json!({ "credentials": credentials, "schemas": [] }),
    )?;
    let mut saids = Vec::new();
    for (k, copy) in made.iter().enumerate() {
        let credential = openkeri::acdc::Credential::from_bytes(&bytes_of(&copy["credential"])?)?;
        let said = credential.said().to_string();
        let kept = json!({
            "said": said, "issuer": issuer, "registry": terms["registry"], "schema": c.schema,
            "recipient": credential.recipient(), "issued": true, "private": true,
            "set": { "aggregate": aggregate, "copy": k, "factor": copy["factor"], "blinded": set["blinded"] },
            "signed": given(&Signed::new(credential).encode()?),
        });
        session.put(CREDENTIAL, &said, &kept.to_string());
        saids.push(json!(said));
    }
    session.commit()?;
    answer.insert("copies".into(), Value::Array(saids));
    answer.insert("aggregate".into(), json!(aggregate));
    answer.insert("registry".into(), terms["registry"].clone());
    answer.insert("schema".into(), json!(c.schema));
    print(global.json, answer, |a| {
        let mut rows = vec![
            ("set", plain(&a["aggregate"])),
            (
                "registry",
                match a["registry"].is_string() {
                    true => plain(&a["registry"]),
                    false => "none: the set is sealed in the issuer's log".into(),
                },
            ),
            ("schema", plain(&a["schema"])),
        ];
        rows.extend(anchored_lines(a));
        for copy in a["copies"].as_array().into_iter().flatten() {
            rows.push(("copy", plain(copy)));
        }
        lines(&rows)
    });
    Ok(())
}

/// What a set's copy is in its anchor: the state its registry states for the set, or issued
/// where the issuer's log seals the set. Checked each time against the copy's proof.
fn copy_state(session: &Session, said: &str, set: &Value) -> Value {
    let proof = json!({ "credential": said, "factor": set["factor"], "blinded": set["blinded"] });
    match session.call("party.bulk", proof) {
        Ok(answer) => match answer.get("state") {
            Some(state @ Value::String(_)) => state.clone(),
            _ => json!("issued"),
        },
        Err(e) if e.0.contains("not disclosed") => {
            json!("not known: a blinded update is not disclosed")
        }
        Err(_) => json!("not issued"),
    }
}

/// A copy verified: the same shape as `verified` gives, from the copy's proof. The proof says
/// nothing of the copy's schema or edges, so a copy is trusted only where its issuer is.
fn verified_copy(
    session: &Session,
    said: &str,
    set: &Value,
    issuer: &str,
    trusted: Option<&[String]>,
) -> Map<String, Value> {
    let state = copy_state(session, said, set);
    let mut problems: Vec<String> = match state.as_str() {
        Some("issued") => vec![],
        Some("revoked") => vec!["The set the copy belongs to is revoked.".into()],
        _ => vec![format!(
            "Nothing shows the copy's set issued: its state is {}.",
            plain(&state)
        )],
    };
    let mut unchecked =
        vec!["The schema and the edges of a copy of a set are not checked.".to_string()];
    let root = trusted.and_then(|trusted| trusted.iter().find(|t| *t == issuer));
    match trusted {
        None => unchecked.insert(0, NO_ROOT.into()),
        Some(_) if root.is_none() => {
            problems.push("The credential does not lead back to a trusted issuer.".into())
        }
        Some(_) => {}
    }
    let ok = problems.is_empty();
    let mut answer = Map::new();
    answer.insert("said".into(), json!(said));
    answer.insert("ok".into(), json!(ok));
    answer.insert(
        "report".into(),
        json!({ "said": said, "status": { "state": state }, "problems": problems, "trusted": root, "unchecked": unchecked, "ok": ok, "copy": true }),
    );
    answer
}

/// A credential held, verified: through its proof where it is a copy of a set.
pub(crate) fn verified_held(
    session: &Session,
    said: &str,
    kept: &Value,
    trusted: Option<&[String]>,
) -> Result<Map<String, Value>> {
    match kept["set"].is_object() {
        true => Ok(verified_copy(
            session,
            said,
            &kept["set"],
            kept["issuer"].as_str().unwrap_or_default(),
            trusted,
        )),
        false => verified(session, said, trusted),
    }
}

/// The state of a credential held, in words.
pub(crate) fn held_state(session: &Session, said: &str, kept: &Value) -> Value {
    match kept["set"].is_object() {
        true => copy_state(session, said, &kept["set"]),
        false => state_in(session, &kept["registry"], said),
    }
}

/// A file as `credential export` writes it: a stream, or, for a copy of a set issued in bulk, a
/// JSON map of the stream and the copy's proof, which CESR has no code for.
pub(crate) fn read_export(file: &PathBuf) -> Result<(Vec<u8>, Option<Value>)> {
    let raw = read_in(file)?;
    if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&raw) {
        if let (Some(stream), Some(copy)) = (map.get("stream"), map.get("copy")) {
            let mut set = copy.clone();
            let blinded: Vec<String> = set["blinded"]
                .as_array()
                .into_iter()
                .flatten()
                .map(plain)
                .collect();
            set["aggregate"] = json!(openkeri::bulk::aggregate(&blinded));
            return Ok((bytes_of(stream)?, Some(set)));
        }
    }
    Ok((raw, None))
}

/// Keeps the salts of credentials held, each sealed to the key the keeper holds for the secrets
/// of this store, once it opens an update of its credential's registry.
fn salts(c: Salts, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let raw = Zeroizing::new(read_in(&c.file)?);
    let given = serde_json::from_slice(&raw)
        .map(wipe::Json)
        .or_else(|e| fail(format!("{} is not JSON: {e}", c.file.display())))?;
    let Some(entries) = given["registrySalts"].as_array() else {
        return fail(format!("{} has no list 'registrySalts'", c.file.display()));
    };
    let mut kept_salts = Vec::new();
    for entry in entries {
        let (rd, said) = (plain(&entry["registry"]), plain(&entry["credential"]));
        let Some(salt) = entry["salt"].as_str() else {
            return fail(format!("the entry for the registry {rd} has no salt"));
        };
        let (mut kept, signed) = crate::exchange::held(&session, &said)?;
        if kept["registry"] != rd.as_str() {
            return fail(format!(
                "the credential {said} is not of the registry {rd}, so the salt is not its"
            ));
        }
        let opened = crate::exchange::disclose(&session, &rd, salt, &signed.credential)?;
        if opened == 0 {
            return fail(format!(
                "the salt given for the registry {rd} opens none of its updates"
            ));
        }
        kept["salt"] = json!({ "cipher": codes::seal(&mut session, salt)? });
        session.put(CREDENTIAL, &said, &kept.to_string());
        let state = held_state(&session, &said, &kept);
        kept_salts.push(
            json!({ "credential": said, "registry": rd, "disclosed": opened, "state": state }),
        );
    }
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("salts".into(), Value::Array(kept_salts));
    print(global.json, answer, |a| {
        let mut out = String::new();
        for s in a["salts"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "credential {}: {}\n",
                plain(&s["credential"]),
                plain(&s["state"])
            ));
        }
        out
    });
    Ok(())
}

fn revoke(c: Revoke, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let issuer = own_pre(&session, &c.issuer)?;
    let Some(mut kept) = record(&session, CREDENTIAL, &c.said)? else {
        return fail(format!("no credential {} is held", c.said));
    };
    if kept["issuer"] != issuer.as_str() || kept["issued"] != true {
        return fail(format!(
            "{} did not issue the credential {}",
            c.issuer, c.said
        ));
    }
    if kept["set"].is_object() && !kept["registry"].is_string() {
        return fail(format!(
            "the credential {} is a copy of a set sealed in the issuer's log, which names no registry: nothing can revoke it",
            c.said
        ));
    }
    let rd = plain(&kept["registry"]);
    let (registry_name, mut registry) = registry_named(&session, &rd)?;
    let state = held_state(&session, &c.said, &kept);
    if state != "issued" {
        return fail(format!(
            "the credential {} is not issued in its registry: {state}",
            c.said
        ));
    }
    no_management_waits(&session, &rd)?;
    if registry["kind"].is_string() {
        let bound = bound_to(&session, &kept["recipient"]);
        // A copy of a set: the registry states the set, so revoking one revokes every copy.
        let td = match kept["set"]["aggregate"].as_str() {
            Some(aggregate) => aggregate.to_string(),
            None => c.said.clone(),
        };
        let (made, sn, blocks) = spec_update(&session, &registry, &td, "revoked", bound)?;
        let answer = anchored(
            &mut session,
            &issuer,
            &c.issuer,
            TelEvent {
                blocks,
                ..TelEvent::of(&made, &rd, sn, &rd)
            },
            c.spreading.wait,
        )?;
        stated(&mut registry, &made, sn, &td, "revoked");
        keep_registry(&mut session, &registry_name, &registry)?;
        kept["rev"] = made["said"].clone();
        return revoked(session, kept, answer, &c.said, &rd, global);
    }
    let mut rev_terms = json!({
        "credential": c.said, "registry": rd, "prior": kept["iss"],
        "dt": openkeri_net::now(),
    });
    management_terms(&registry, &mut rev_terms);
    let rev = party::call("revoke", rev_terms)?;
    let answer = anchored(
        &mut session,
        &issuer,
        &c.issuer,
        TelEvent {
            made: &rev,
            pre: &c.said,
            sn: 1,
            registry: &rd,
            backing: Backing::of(&registry),
            blocks: None,
        },
        c.spreading.wait,
    )?;
    kept["rev"] = rev["said"].clone();
    revoked(session, kept, answer, &c.said, &rd, global)
}

/// Keeps a credential revoked and says so.
fn revoked(
    mut session: Session,
    kept: Value,
    mut answer: Map<String, Value>,
    said: &str,
    rd: &str,
    global: &Global,
) -> Result<()> {
    session.put(CREDENTIAL, said, &kept.to_string());
    session.commit()?;
    answer.insert("credential".into(), json!(said));
    answer.insert("registry".into(), json!(rd));
    print(global.json, answer, |a| {
        let mut rows = vec![
            ("revoked", plain(&a["credential"])),
            ("registry", plain(&a["registry"])),
        ];
        rows.extend(anchored_lines(a));
        lines(&rows)
    });
    Ok(())
}

/// The credentials a stream holds, each with the place of its anchor where it names one.
pub(crate) fn credentials_in(stream: &[u8]) -> Result<Vec<Signed>> {
    let mut found = Vec::new();
    for message in Message::parse_bytes(stream)? {
        if let Some(signed) = Signed::of(message)? {
            found.push(signed);
        }
    }
    Ok(found)
}

/// What a report says where no issuer was named as trusted.
const NO_ROOT: &str = "No trusted root was checked: the report does not say whose chain this is.";

/// The registries of this controller's own identifiers, each with the time now: it makes their
/// events, so what it holds of them is current. Nothing here asks after any other's registry.
pub(crate) fn own_registries(session: &Session) -> Result<Map<String, Value>> {
    let now = openkeri_net::now();
    Ok(records(session, REGISTRY)?
        .into_iter()
        .filter_map(|(_, kept)| Some((kept["pre"].as_str()?.to_string(), json!(now))))
        .collect())
}

/// What a credential held is, verified: the report, and its state in its registry.
fn verified(
    session: &Session,
    said: &str,
    trusted: Option<&[String]>,
) -> Result<Map<String, Value>> {
    let terms =
        json!({ "credential": said, "trusted": trusted, "asked": own_registries(session)? });
    let report = session.call("party.verify", terms)?["report"].clone();
    let mut answer = Map::new();
    answer.insert("said".into(), json!(said));
    answer.insert("ok".into(), report["ok"].clone());
    answer.insert("report".into(), report);
    Ok(answer)
}

fn verified_lines(a: &Map<String, Value>) -> String {
    let r = &a["report"];
    let mut out = lines(&[
        ("credential", plain(&a["said"])),
        (
            "verifies",
            match (a["ok"] == true, r["trusted"].as_str()) {
                (true, Some(root)) => format!("yes, trusted through {root}"),
                (true, None) => "yes, but no trusted root was checked".into(),
                (false, _) => "no".into(),
            },
        ),
    ]);
    if !r["status"].is_null() {
        out.push_str(&format!("state      {}\n", plain(&r["status"]["state"])));
    }
    if let Some(at) = r["state_as_of"].as_str() {
        out.push_str(&format!("as of      {at}\n"));
    }
    for problem in r["problems"].as_array().into_iter().flatten() {
        out.push_str(&format!("problem    {}\n", plain(problem)));
    }
    for what in r["unchecked"].as_array().into_iter().flatten() {
        out.push_str(&format!("unchecked  {}\n", plain(what)));
    }
    out
}

/// The issuers `--trust` names, by identifier: none where the option is not given.
pub(crate) fn trusted(session: &Session, names: &[String]) -> Result<Option<Vec<String>>> {
    let trusted = names
        .iter()
        .map(|name| {
            let pre = crate::id::resolve(session.file(), name)?;
            match openkeri::cesr::decode(&pre) {
                Ok(_) => Ok(pre),
                Err(_) => fail(format!(
                    "'{name}' is neither an alias, a contact nor an identifier"
                )),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    Ok((!trusted.is_empty()).then_some(trusted))
}

fn verify(c: Verify, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let trusted = trusted(&session, &c.trust)?;
    let path = PathBuf::from(&c.credential);
    let (said, kept) = match record(&session, CREDENTIAL, &c.credential)? {
        Some(kept) => (c.credential.clone(), kept),
        None if c.credential == "-" || path.exists() => {
            // Taken into this session only: nothing is written.
            let (stream, set) = read_export(&path)?;
            let found = credentials_in(&stream)?;
            let [one] = found.as_slice() else {
                return fail(format!(
                    "the stream holds {} credentials: verify one at a time",
                    found.len()
                ));
            };
            session.call("party.take", json!({ "stream": given(&stream) }))?;
            let kept = match set {
                Some(set) => json!({ "set": set, "issuer": one.credential.issuer() }),
                None => json!({}),
            };
            (one.credential.said().to_string(), kept)
        }
        None => {
            return fail(format!(
                "no credential {} is held, and no such file",
                c.credential
            ))
        }
    };
    let answer = verified_held(&session, &said, &kept, trusted.as_deref())?;
    let ok = answer["ok"] == true;
    print(global.json, answer, verified_lines);
    match ok {
        true => Ok(()),
        false => fail(format!("the credential {said} does not verify")),
    }
}

fn list(global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let mut all = Vec::new();
    for (said, kept) in records(&session, CREDENTIAL)? {
        let state = held_state(&session, &said, &kept);
        all.push(json!({
            "said": said, "issuer": kept["issuer"], "schema": kept["schema"],
            "recipient": kept["recipient"], "issued": kept["issued"], "state": state,
        }));
    }
    let mut answer = Map::new();
    answer.insert("credentials".into(), Value::Array(all));
    print(global.json, answer, |a| {
        let all = a["credentials"].as_array().cloned().unwrap_or_default();
        if all.is_empty() {
            return "no credential is held\n".into();
        }
        all.iter()
            .map(|c| {
                format!(
                    "{}  {}  {} by {}\n",
                    plain(&c["said"]),
                    plain(&c["state"]),
                    match c["issued"] == true {
                        true => "issued",
                        false => "taken in, issued",
                    },
                    plain(&c["issuer"])
                )
            })
            .collect()
    });
    Ok(())
}

fn show(c: Show, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let Some(kept) = record(&session, CREDENTIAL, &c.said)? else {
        return fail(format!("no credential {} is held", c.said));
    };
    let mut answer = verified_held(&session, &c.said, &kept, None)?;
    let signed = credentials_in(&bytes_of(&kept["signed"])?)?;
    let credential = signed
        .first()
        .map(|s| serde_json::from_slice::<Value>(&s.credential.raw).unwrap_or(Value::Null))
        .unwrap_or(Value::Null);
    for name in ["issuer", "registry", "schema", "recipient", "issued"] {
        answer.insert(name.into(), kept[name].clone());
    }
    answer.insert("credential".into(), credential);
    print(global.json, answer, |a| {
        let mut out = lines(&[
            ("issuer", plain(&a["issuer"])),
            ("registry", plain(&a["registry"])),
            ("schema", plain(&a["schema"])),
            ("recipient", plain(&a["recipient"])),
        ]);
        out.push_str(&verified_lines(a));
        if let Some(attributes) = a["credential"]["a"].as_object() {
            for (k, v) in attributes {
                if k != "d" && k != "i" && k != "dt" && k != "u" {
                    out.push_str(&format!("attribute  {k}: {v}\n"));
                }
            }
        }
        out
    });
    Ok(())
}

fn export(c: Export, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let Some(kept) = record(&session, CREDENTIAL, &c.said)? else {
        return fail(format!("no credential {} is held", c.said));
    };
    let issuer = plain(&kept["issuer"]);
    let mut stream = bytes_of(&session.call("party.log", json!({ "pre": issuer }))?["stream"])?;
    if kept["registry"].is_string() {
        // A copy's registry states its set, by the set's aggregate.
        let named = kept["set"]["aggregate"].as_str().unwrap_or(&c.said);
        stream.extend(registry_stream(
            &session,
            &plain(&kept["registry"]),
            Some(named),
        )?);
    }
    stream.extend(bytes_of(&kept["signed"])?);
    if kept["set"].is_object() {
        let copy = json!({
            "stream": given(&stream),
            "copy": { "factor": kept["set"]["factor"], "blinded": kept["set"]["blinded"] },
        });
        stream = copy.to_string().into_bytes();
    }
    write_out(c.out.as_ref(), &stream, global.json)?;
    if global.json || c.out.is_some() {
        let mut answer = Map::new();
        answer.insert("said".into(), json!(c.said));
        answer.insert("bytes".into(), json!(stream.len()));
        answer.insert(
            "out".into(),
            json!(c.out.as_ref().map(|p| p.display().to_string())),
        );
        print(global.json, answer, |a| {
            lines(&[
                ("credential", plain(&a["said"])),
                ("written to", plain(&a["out"])),
            ])
        });
    }
    Ok(())
}

fn import(c: Import, global: &Global) -> Result<()> {
    let mut session = open_to_read(global)?;
    let (stream, set) = read_export(&c.file)?;
    let found = credentials_in(&stream)?;
    if set.is_some() && found.len() != 1 {
        return fail(format!(
            "a copy's export holds one credential, and this one holds {}",
            found.len()
        ));
    }
    let mut answer = session.call("party.take", json!({ "stream": given(&stream) }))?;
    let mut held = Vec::new();
    for signed in found {
        let credential = &signed.credential;
        let said = credential.said().to_string();
        let checked = match &set {
            Some(set) => copy_state(&session, &said, set) != "not issued",
            None => session
                .call("party.verify", json!({ "credential": said }))
                .is_ok(),
        };
        if !checked {
            continue;
        }
        if record(&session, CREDENTIAL, &said)?.is_none() {
            let mut kept = json!({
                "said": said, "issuer": credential.issuer(), "registry": credential.registry(),
                "schema": credential.schema(), "recipient": credential.recipient(),
                "issued": false, "signed": given(&signed.encode()?),
            });
            if let Some(set) = &set {
                kept["set"] = set.clone();
            }
            session.put(CREDENTIAL, &said, &kept.to_string());
        }
        held.push(json!(said));
    }
    session.commit()?;
    answer.insert("credentials".into(), Value::Array(held));
    print(global.json, answer.take(), |a| {
        let mut out = taken_lines(a);
        for said in a["credentials"].as_array().into_iter().flatten() {
            out.push_str(&format!("credential {}\n", plain(said)));
        }
        out
    });
    Ok(())
}
