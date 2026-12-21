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

use std::path::PathBuf;

use clap::{Args, Subcommand};
use openkeri::acdc::{Credential, Signed};
use openkeri::event::Message;
use openkeri::seal::Seal;
use openkeri::store::Store;
use serde_json::{json, Map, Value};

use crate::delegation::{read_in, write_out};
use crate::id::{alias_of, anchor, own_pre, resolve, state, Spreading};
use crate::keeper::{open_to_read, open_with_keys};
use crate::log::{bytes_of, given, taken_lines};
use crate::out::{lines, plain, print};
use crate::party::{self, Session, CREDENTIAL, REGISTRY, SCHEMA, TEL};
use crate::witness::place;
use crate::{fail, net, Global, Result};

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
}

#[derive(Args)]
pub struct RegistryNew {
    /// The issuer: one of the controller's identifiers.
    issuer: String,
    /// The local name of the registry, used in later commands.
    name: String,
    /// A backer of the registry: a witness, by its prefix, whose introduction is held. Repeat
    /// it for each backer. Without it the registry states `NB`: it has no backers, ever.
    #[arg(long = "backer", value_name = "PREFIX")]
    backers: Vec<String>,
    /// How many backers sign each event before it counts. Without it, keripy's default for
    /// the number of backers.
    #[arg(long, requires = "backers")]
    backer_threshold: Option<u64>,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct RegistryRotate {
    /// The registry's name, or its prefix.
    name: String,
    /// A backer to add: a witness, by its prefix, whose introduction is held. Repeatable.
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
}

#[derive(Args)]
pub struct Issue {
    /// The issuer: one of the controller's identifiers.
    issuer: String,
    /// The registry to issue from, by name or prefix.
    #[arg(long)]
    registry: String,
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
    #[command(flatten)]
    spreading: Spreading,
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
fn records(session: &Session, table: &str) -> Result<Vec<(String, Value)>> {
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

fn record(session: &Session, table: &str, key: &str) -> Result<Option<Value>> {
    Ok(session
        .get(table, key)?
        .and_then(|v| serde_json::from_slice(&v).ok()))
}

// ---- registry events, anchored and released ----

/// A registry event made for one of the controller's identifiers: anchors a seal of it in the
/// issuer's log, and keeps it until the anchoring event holds. Gives what the anchoring
/// reported, with the registry event's outcome.
/// A registry event as made: the operation's answer, the prefix and sequence number its seal
/// names (the registry's own, or a credential's), and the registry.
struct TelEvent<'a> {
    made: &'a Map<String, Value>,
    pre: &'a str,
    sn: u64,
    registry: &'a str,
    /// The backers that sign the event, and how many must, in a registry with backers.
    backing: Option<Backing>,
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

fn anchored(
    session: &mut Session,
    issuer: &str,
    name: &str,
    event: TelEvent,
    wait: u64,
) -> Result<Map<String, Value>> {
    let TelEvent {
        made,
        pre,
        sn,
        registry,
        backing,
    } = event;
    let said = plain(&made["said"]);
    let seal = party::call("seal", json!({ "pre": pre, "sn": sn, "said": said }))?;
    let mut answer = anchor(session, issuer, name, json!([seal["seal"]]), wait)?;
    let message = party::call(
        "message",
        json!({
            "event": made["event"],
            "signatures": [],
            "source_sn": answer["sn"],
            "source_said": answer["said"],
        }),
    )?;
    let mut waiting = json!({
        "said": said, "pre": pre, "sn": sn, "registry": registry, "issuer": issuer,
        "anchor_sn": answer["sn"], "anchor_said": answer["said"],
        "message": message["message"],
    });
    if let Some(Backing { backers, threshold }) = backing {
        waiting["backers"] = json!(backers);
        waiting["threshold"] = json!(threshold);
    }
    session.put(TEL, &said, &waiting.to_string());
    let released = release(session)?;
    let this = released.iter().find(|r| r["said"] == said.as_str());
    let outcome = match this {
        Some(r) if r["accepted"] == true => "accepted",
        Some(_) => "waits for its backers' signatures",
        None => "waits for witness receipts on its anchor",
    };
    answer.insert(
        "anchor".into(),
        json!({ "sn": answer["sn"], "said": answer["said"] }),
    );
    answer.insert("event".into(), json!(said));
    answer.insert("outcome".into(), json!(outcome));
    if let Some(r) = this {
        answer.insert("witnesses".into(), r["witnesses"].clone());
        if !r["backers"].is_null() {
            answer.insert("backers".into(), r["backers"].clone());
        }
    }
    Ok(answer)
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
/// through (`accepted`), the witnesses given it, and what each backer did. The caller commits.
pub fn release(session: &mut Session) -> Result<Vec<Value>> {
    let mut released = Vec::new();
    for (said, mut waiting) in session_records(session, TEL)? {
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
        if taken["refused"].as_array().is_some_and(|r| !r.is_empty()) {
            return fail(format!(
                "the registry event {said} was refused: {}",
                Value::Array(taken["refused"].as_array().cloned().unwrap_or_default())
            ));
        }
        session.remove(TEL, &said);
        let registry = plain(&waiting["registry"]);
        let credential = (waiting["pre"] != waiting["registry"]).then(|| plain(&waiting["pre"]));
        let witnesses = publish(session, &issuer, &registry, credential.as_deref())?;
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
            (false, Some(url)) => match net::submit(&url, &stream) {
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

fn registry_stream(session: &Session, registry: &str, credential: Option<&str>) -> Result<Vec<u8>> {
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
fn registry_named(session: &Session, name: &str) -> Result<(String, Value)> {
    if let Some(found) = record(session, REGISTRY, name)? {
        return Ok((name.to_string(), found));
    }
    records(session, REGISTRY)?
        .into_iter()
        .find(|(_, r)| r["pre"] == name)
        .map_or_else(|| fail(format!("no registry is named '{name}'")), Ok)
}

fn registry_new(c: RegistryNew, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let issuer = own_pre(&session, &c.issuer)?;
    if record(&session, REGISTRY, &c.name)?.is_some() {
        return fail(format!("a registry is already named '{}'", c.name));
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
    session.put(REGISTRY, &c.name, &kept.to_string());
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
            return fail(format!(
                "the registry's management event {said} waits; let it through first with 'openkeri receipts gather {}'",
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

fn registry_rotate(c: RegistryRotate, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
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
        },
        c.spreading.wait,
    )?;
    kept["backers"] = json!(backing.backers);
    kept["threshold"] = json!(backing.threshold);
    kept["management"] = json!({ "sn": sn, "said": made["said"] });
    session.put(REGISTRY, &name, &kept.to_string());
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

fn registry_list(global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let mut all = Vec::new();
    for (name, r) in records(&session, REGISTRY)? {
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
            let status = session
                .call(
                    "party.registry",
                    json!({ "registry": pre, "credential": said }),
                )
                .map(|s| s["status"]["state"].clone())
                .unwrap_or(Value::Null);
            json!({ "said": said, "state": status })
        })
        .collect();
    let mut answer = Map::new();
    answer.insert("name".into(), json!(name));
    answer.insert("pre".into(), json!(pre));
    answer.insert("issuer".into(), r["issuer"].clone());
    answer.insert("held".into(), json!(held));
    answer.insert("backers".into(), r["backers"].clone());
    answer.insert("threshold".into(), r["threshold"].clone());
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
        match a["backers"].as_array() {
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

fn issue(c: Issue, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let issuer = own_pre(&session, &c.issuer)?;
    let (_, registry) = registry_named(&session, &c.registry)?;
    if registry["issuer"] != issuer.as_str() {
        return fail(format!(
            "the registry '{}' is not {}'s: its issuer is {}",
            c.registry,
            c.issuer,
            plain(&registry["issuer"])
        ));
    }
    let rd = plain(&registry["pre"]);
    if session
        .call("party.log", json!({ "registry": rd }))
        .is_err()
    {
        return fail(format!(
            "the registry '{}' is not held yet: its inception waits for its anchor (openkeri receipts gather {})",
            c.registry, c.issuer
        ));
    }
    let Some(schema) = record(&session, SCHEMA, &c.schema)? else {
        return fail(format!(
            "the schema {} is not held: add it with 'openkeri schema add'",
            c.schema
        ));
    };
    let data = json_arg(Some(&c.data), "data")?.unwrap_or_default();
    let mut terms = json!({
        "issuer": issuer, "schema": c.schema, "registry": rd,
        "dt": openkeri_net::now(), "data": data,
    });
    if let Some(recipient) = &c.recipient {
        terms["recipient"] = json!(resolve(session.file(), recipient)?);
    }
    if let Some(edges) = json_arg(c.edges.as_deref(), "edges")? {
        terms["edges"] = edges;
    }
    if let Some(rules) = json_arg(c.rules.as_deref(), "rules")? {
        terms["rules"] = rules;
    }
    let made = party::call("credential", terms)?;
    let checked = party::call(
        "schema.validate",
        json!({ "schema": schema, "credential": made["credential"] }),
    )?;
    if checked["valid"] != true {
        return fail(format!(
            "the credential does not follow its schema: {}",
            checked["errors"]
        ));
    }
    let said = plain(&made["said"]);
    no_management_waits(&session, &rd)?;
    let mut iss_terms = json!({ "credential": said, "registry": rd, "dt": openkeri_net::now() });
    management_terms(&registry, &mut iss_terms);
    let iss = party::call("issue", iss_terms)?;
    let mut answer = anchored(
        &mut session,
        &issuer,
        &c.issuer,
        TelEvent {
            made: &iss,
            pre: &said,
            sn: 0,
            registry: &rd,
            backing: Backing::of(&registry),
        },
        c.spreading.wait,
    )?;
    let raw = bytes_of(&made["credential"])?;
    session.call(
        "party.hold",
        json!({ "credentials": [made["credential"]], "schemas": [] }),
    )?;
    let mut signed = Signed::new(Credential::from_bytes(&raw)?);
    signed.message.seals.push(Seal::Event {
        i: issuer.clone(),
        s: answer["anchor"]["sn"].as_u64().unwrap_or(0).into(),
        d: plain(&answer["anchor"]["said"]),
    });
    let kept = json!({
        "said": said, "issuer": issuer, "registry": rd, "schema": c.schema,
        "recipient": terms_recipient(&made)?, "issued": true, "iss": iss["said"],
        "signed": given(&signed.encode()?),
    });
    session.put(CREDENTIAL, &said, &kept.to_string());
    session.commit()?;
    answer.insert("credential".into(), json!(said));
    answer.insert("registry".into(), json!(rd));
    answer.insert("schema".into(), json!(c.schema));
    print(global.json, answer, |a| {
        let mut rows = vec![
            ("credential", plain(&a["credential"])),
            ("registry", plain(&a["registry"])),
            ("schema", plain(&a["schema"])),
        ];
        rows.extend(anchored_lines(a));
        lines(&rows)
    });
    Ok(())
}

/// The recipient a credential names in its attributes, if it names one.
fn terms_recipient(made: &Map<String, Value>) -> Result<Value> {
    let credential = Credential::from_bytes(&bytes_of(&made["credential"])?)?;
    Ok(json!(credential.recipient()))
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
    let rd = plain(&kept["registry"]);
    let status = session.call(
        "party.registry",
        json!({ "registry": rd, "credential": c.said }),
    )?;
    if status["status"]["state"] != "issued" {
        return fail(format!(
            "the credential {} is not issued in its registry: {}",
            c.said, status["status"]["state"]
        ));
    }
    let (_, registry) = registry_named(&session, &rd)?;
    no_management_waits(&session, &rd)?;
    let mut rev_terms = json!({
        "credential": c.said, "registry": rd, "prior": kept["iss"],
        "dt": openkeri_net::now(),
    });
    management_terms(&registry, &mut rev_terms);
    let rev = party::call("revoke", rev_terms)?;
    let mut answer = anchored(
        &mut session,
        &issuer,
        &c.issuer,
        TelEvent {
            made: &rev,
            pre: &c.said,
            sn: 1,
            registry: &rd,
            backing: Backing::of(&registry),
        },
        c.spreading.wait,
    )?;
    kept["rev"] = rev["said"].clone();
    session.put(CREDENTIAL, &c.said, &kept.to_string());
    session.commit()?;
    answer.insert("credential".into(), json!(c.said));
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
fn credentials_in(stream: &[u8]) -> Result<Vec<Signed>> {
    let mut found = Vec::new();
    for message in Message::parse_bytes(stream)? {
        if let Some(signed) = Signed::of(message)? {
            found.push(signed);
        }
    }
    Ok(found)
}

/// What a credential held is, verified: the report, and its state in its registry.
fn verified(session: &Session, said: &str) -> Result<Map<String, Value>> {
    let report = session.call("party.verify", json!({ "credential": said }))?["report"].clone();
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
            match a["ok"] == true {
                true => "yes".into(),
                false => "no".into(),
            },
        ),
    ]);
    if !r["status"].is_null() {
        out.push_str(&format!("state      {}\n", plain(&r["status"]["state"])));
    }
    for problem in r["problems"].as_array().into_iter().flatten() {
        out.push_str(&format!("problem    {}\n", plain(problem)));
    }
    out
}

fn verify(c: Verify, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let path = PathBuf::from(&c.credential);
    let said = match record(&session, CREDENTIAL, &c.credential)?.is_some() {
        true => c.credential.clone(),
        false if c.credential == "-" || path.exists() => {
            // Taken into this session only: nothing is written.
            let stream = read_in(&path)?;
            let found = credentials_in(&stream)?;
            let [one] = found.as_slice() else {
                return fail(format!(
                    "the stream holds {} credentials: verify one at a time",
                    found.len()
                ));
            };
            session.call("party.take", json!({ "stream": given(&stream) }))?;
            one.credential.said().to_string()
        }
        false => {
            return fail(format!(
                "no credential {} is held, and no such file",
                c.credential
            ))
        }
    };
    let answer = verified(&session, &said)?;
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
        let state = session
            .call(
                "party.registry",
                json!({ "registry": kept["registry"], "credential": said }),
            )
            .map(|s| s["status"]["state"].clone())
            .unwrap_or(Value::Null);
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
    let mut answer = verified(&session, &c.said)?;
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
    stream.extend(registry_stream(
        &session,
        &plain(&kept["registry"]),
        Some(&c.said),
    )?);
    stream.extend(bytes_of(&kept["signed"])?);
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
    let stream = read_in(&c.file)?;
    let found = credentials_in(&stream)?;
    let mut answer = session.call("party.take", json!({ "stream": given(&stream) }))?;
    let mut held = Vec::new();
    for signed in found {
        let credential = &signed.credential;
        let said = credential.said().to_string();
        if session
            .call("party.verify", json!({ "credential": said }))
            .is_err()
        {
            continue;
        }
        if record(&session, CREDENTIAL, &said)?.is_none() {
            let kept = json!({
                "said": said, "issuer": credential.issuer(), "registry": credential.registry(),
                "schema": credential.schema(), "recipient": credential.recipient(),
                "issued": false, "signed": given(&signed.encode()?),
            });
            session.put(CREDENTIAL, &said, &kept.to_string());
        }
        held.push(json!(said));
    }
    session.commit()?;
    answer.insert("credentials".into(), Value::Array(held));
    print(global.json, answer, |a| {
        let mut out = taken_lines(a);
        for said in a["credentials"].as_array().into_iter().flatten() {
            out.push_str(&format!("credential {}\n", plain(said)));
        }
        out
    });
    Ok(())
}
