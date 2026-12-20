//! `openkeri id`: identifiers. Each event is made, signed by the keeper, and taken into the
//! controller's own log as a local event, in one transaction.

use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};

use crate::keeper::{open_to_read, open_with_keys};
use crate::out::{lines, plain, print};
use crate::party::{self, Session, ALIAS, FORMAT};
use crate::{fail, Global, Result};

#[derive(Subcommand)]
pub enum Identifier {
    /// Make an identifier: the keeper makes its keys and its next keys, and signs its
    /// inception, which goes into the controller's log.
    New(New),
    /// Rotate an identifier's keys: the next keys it committed to come into use, and new next
    /// keys are made and committed to.
    Rotate(Rotate),
    /// Anchor data in an identifier's log with an interaction event: seals of other events,
    /// or any list of maps.
    Interact(Interact),
    /// Show what the controller's log holds of an identifier: its sequence number, keys,
    /// witnesses, delegator and events. Needs no passcode.
    Show(Show),
    /// List the identifiers the controller's log holds, with the alias of each of its own.
    /// Needs no passcode.
    List,
}

#[derive(Args)]
pub struct Format {
    /// The version of the protocol the events are written in: 1, as keripy writes them, or 2.
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u64).range(1..=2))]
    version: u64,
    /// The serialization of the events: json, cbor, mgpk, or cesr (version 2 only).
    #[arg(long, default_value = "json", value_parser = ["json", "cbor", "mgpk", "cesr"])]
    kind: String,
}

#[derive(Args)]
pub struct New {
    /// The local name of the identifier, used in place of its prefix in later commands.
    alias: String,
    /// How many signing keys.
    #[arg(long, default_value_t = 1)]
    keys: u64,
    /// How many next keys to commit to.
    #[arg(long, default_value_t = 1)]
    next: u64,
    /// The signing threshold: a number, or weights such as "1/2,1/2,1/2" or JSON for nested
    /// weights. Without it, a majority of the keys.
    #[arg(long)]
    threshold: Option<String>,
    /// The next threshold, in the same form. Without it, a majority of the next keys.
    #[arg(long)]
    next_threshold: Option<String>,
    /// A configuration trait: EO (establishment events only), DND (do not delegate), NB (no
    /// registrar backers), RB (registrar backers), NRB, DID. Repeat for more than one.
    #[arg(long = "config", value_name = "TRAIT")]
    config: Vec<String>,
    /// Data to anchor in the inception: a JSON map or a JSON list of maps.
    #[arg(long)]
    data: Option<String>,
    /// Make the keys at random, not from the keeper's salt. Only the keeper's record then
    /// makes them again.
    #[arg(long)]
    random: bool,
    /// Make a non-transferable identifier: one key, no next keys, the prefix is the key.
    /// It can never rotate.
    #[arg(long)]
    non_transferable: bool,
    /// The stem of the key derivation path. Without it, the alias, as keripy does: one salt
    /// and one alias make the same keys here and in keripy.
    #[arg(long)]
    stem: Option<String>,
    #[command(flatten)]
    format: Format,
}

#[derive(Args)]
pub struct Rotate {
    /// The identifier's alias or prefix.
    name: String,
    /// How many new next keys to commit to.
    #[arg(long, default_value_t = 1)]
    next: u64,
    /// The signing threshold of the keys now in use. Without it, a majority of them.
    #[arg(long)]
    threshold: Option<String>,
    /// The next threshold. Without it, a majority of the new next keys.
    #[arg(long)]
    next_threshold: Option<String>,
    /// Data to anchor in the rotation: a JSON map or a JSON list of maps.
    #[arg(long)]
    data: Option<String>,
}

#[derive(Args)]
pub struct Interact {
    /// The identifier's alias or prefix.
    name: String,
    /// The data to anchor: a JSON map or a JSON list of maps, such as the seal
    /// {"i": prefix, "s": "0", "d": digest}.
    #[arg(long)]
    data: String,
}

#[derive(Args)]
pub struct Show {
    /// The identifier's alias or prefix.
    name: String,
}

pub fn run(command: Identifier, global: &Global) -> Result<()> {
    match command {
        Identifier::New(c) => new(c, global),
        Identifier::Rotate(c) => rotate(c, global),
        Identifier::Interact(c) => interact(c, global),
        Identifier::Show(c) => show(c, global),
        Identifier::List => list(global),
    }
}

/// A threshold as the interface takes it.
fn threshold(given: Option<&str>, keys: u64) -> Result<Value> {
    let Some(given) = given else {
        return Ok(json!(keys.div_ceil(2)));
    };
    let given = given.trim();
    if let Ok(n) = given.parse::<u64>() {
        return Ok(json!(n));
    }
    if given.starts_with('[') {
        return serde_json::from_str(given)
            .or_else(|e| fail(format!("the threshold is not JSON: {e}")));
    }
    Ok(json!(given.split(',').map(str::trim).collect::<Vec<_>>()))
}

/// Anchored data as the interface takes it: a list of maps.
fn data(given: Option<&str>) -> Result<Value> {
    let Some(given) = given else {
        return Ok(json!([]));
    };
    match serde_json::from_str(given) {
        Ok(Value::Array(items)) => Ok(Value::Array(items)),
        Ok(map @ Value::Object(_)) => Ok(json!([map])),
        Ok(_) => fail("the data is neither a JSON map nor a JSON list"),
        Err(e) => fail(format!("the data is not JSON: {e}")),
    }
}

/// The prefix an alias names, or the text itself where it is no alias.
pub fn resolve(file: &openkeri_store::File, name: &str) -> Result<String> {
    use openkeri::store::Store;
    Ok(match file.get(ALIAS, name.as_bytes())? {
        Some(pre) => String::from_utf8_lossy(&pre).into_owned(),
        None => name.to_string(),
    })
}

/// The prefix of one of the controller's own identifiers.
fn own(session: &Session, name: &str) -> Result<String> {
    let pre = resolve(session.file(), name)?;
    if !party::aliases(session.file())?
        .iter()
        .any(|(_, p)| *p == pre)
    {
        return fail(format!(
            "'{name}' is not an alias of an identifier of this controller"
        ));
    }
    Ok(pre)
}

fn text(map: &Map<String, Value>, name: &str) -> String {
    map.get(name)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

/// The state the controller's log holds of an identifier.
fn state(session: &Session, pre: &str) -> Result<Map<String, Value>> {
    match session
        .call("party.state", json!({ "pre": pre }))?
        .remove("identifier")
    {
        Some(Value::Object(state)) => Ok(state),
        _ => fail(format!("the controller's log holds no events of {pre}")),
    }
}

/// The format an identifier's events are written in, as the interface's arguments.
fn format_of(session: &Session, pre: &str) -> Result<(u64, String)> {
    use openkeri::store::Store;
    let held = session.file().get(FORMAT, pre.as_bytes())?;
    let held = held.map(|v| String::from_utf8_lossy(&v).into_owned());
    let mut parts = held.as_deref().unwrap_or("1 json").split(' ');
    let version = parts.next().and_then(|v| v.parse().ok()).unwrap_or(1);
    Ok((version, parts.next().unwrap_or("json").to_string()))
}

/// Signs an event with the identifier's keys in use, and takes it into the log as a local
/// event. Gives the message and the log's outcome.
fn sign_and_take(session: &Session, pre: &str, event: &Value) -> Result<(Value, String)> {
    let signed = session.call("party.keeper.sign", json!({ "pre": pre, "text": event }))?;
    let message = party::call(
        "message",
        json!({ "event": event, "signatures": signed["signatures"] }),
    )?;
    let taken = session.call(
        "party.take",
        json!({ "stream": message["message"], "local": true }),
    )?;
    if let Some(refused) = taken["refused"].as_array().and_then(|r| r.first()) {
        return fail(format!(
            "the log refused the event: {}",
            plain(&refused["reason"])
        ));
    }
    let outcome = taken["taken"][0]["outcome"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();
    Ok((message["message"].clone(), outcome))
}

fn new(c: New, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    if party::aliases(session.file())?
        .iter()
        .any(|(a, _)| *a == c.alias)
    {
        return fail(format!("the alias '{}' is taken", c.alias));
    }
    if c.format.kind == "cesr" && c.format.version == 1 {
        return fail("the CESR-native serialization is version 2 only: give --version 2");
    }
    let (count, next) = match c.non_transferable {
        true if c.keys != 1 => return fail("a non-transferable identifier has one key"),
        true => (1, 0),
        false if c.next == 0 => {
            return fail("an identifier with no next keys can never rotate: use --non-transferable")
        }
        false => (c.keys, c.next),
    };
    let mut terms = json!({
        "count": count,
        "next_count": next,
        "random": c.random,
        "transferable": !c.non_transferable,
    });
    if !c.random {
        terms["stem"] = json!(c.stem.as_deref().unwrap_or(&c.alias));
    }
    let keys = session.call("party.keeper.incept", terms)?;
    let made = party::call(
        "incept",
        json!({
            "keys": keys["keys"],
            "next": keys["next"],
            "threshold": threshold(c.threshold.as_deref(), count)?,
            "next_threshold": threshold(c.next_threshold.as_deref(), next)?,
            "config": c.config,
            "data": data(c.data.as_deref())?,
            "self_addressing": !c.non_transferable,
            "version": c.format.version,
            "kind": c.format.kind,
        }),
    )?;
    let pre = text(&made, "pre");
    let first = keys["keys"][0].as_str().unwrap_or_default();
    session.call("party.keeper.rename", json!({ "old": first, "new": pre }))?;
    session.call("party.own", json!({ "pre": pre }))?;
    let (message, outcome) = sign_and_take(&session, &pre, &made["event"])?;
    session.put(ALIAS, &c.alias, &pre);
    session.put(
        FORMAT,
        &pre,
        &format!("{} {}", c.format.version, c.format.kind),
    );
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("alias".into(), json!(c.alias));
    answer.insert("pre".into(), json!(pre));
    answer.insert("said".into(), made["said"].clone());
    answer.insert("sn".into(), json!(0));
    answer.insert("keys".into(), keys["keys"].clone());
    answer.insert("next".into(), keys["next"].clone());
    answer.insert("outcome".into(), json!(outcome));
    answer.insert("message".into(), message);
    print(global.json, answer, event_lines);
    Ok(())
}

fn event_lines(a: &Map<String, Value>) -> String {
    lines(&[
        ("alias", plain(&a["alias"])),
        ("identifier", plain(&a["pre"])),
        ("sn", plain(&a["sn"])),
        ("event", plain(&a["said"])),
        ("keys", plain(&a["keys"])),
        ("next", plain(&a["next"])),
        ("outcome", plain(&a["outcome"])),
    ])
}

fn last_said(state: &Map<String, Value>) -> String {
    state["events"]
        .as_array()
        .and_then(|e| e.last())
        .map(|e| text(e.as_object().unwrap_or(&Map::new()), "said"))
        .unwrap_or_default()
}

fn sn_of(state: &Map<String, Value>) -> Result<u64> {
    state["sn"]
        .as_u64()
        .ok_or_else(|| crate::Error("the sequence number is past 64 bits".into()))
}

fn rotate(c: Rotate, global: &Global) -> Result<()> {
    let session = open_with_keys(global)?;
    let pre = own(&session, &c.name)?;
    let held = state(&session, &pre)?;
    let sn = sn_of(&held)? + 1;
    let (version, kind) = format_of(&session, &pre)?;
    let keys = session.call(
        "party.keeper.rotate",
        json!({ "pre": pre, "next_count": c.next }),
    )?;
    let count = keys["keys"].as_array().map_or(0, Vec::len) as u64;
    let made = party::call(
        "rotate",
        json!({
            "pre": pre,
            "sn": sn,
            "prior": last_said(&held),
            "keys": keys["keys"],
            "next": keys["next"],
            "threshold": threshold(c.threshold.as_deref(), count)?,
            "next_threshold": threshold(c.next_threshold.as_deref(), c.next)?,
            "witness_threshold": held["witness_threshold"].as_u64().unwrap_or(0),
            "data": data(c.data.as_deref())?,
            "delegated": !held["delegator"].is_null(),
            "version": version,
            "kind": kind,
        }),
    )?;
    let (message, outcome) = sign_and_take(&session, &pre, &made["event"])?;
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("alias".into(), json!(c.name));
    answer.insert("pre".into(), json!(pre));
    answer.insert("said".into(), made["said"].clone());
    answer.insert("sn".into(), json!(sn));
    answer.insert("keys".into(), keys["keys"].clone());
    answer.insert("next".into(), keys["next"].clone());
    answer.insert("outcome".into(), json!(outcome));
    answer.insert("message".into(), message);
    print(global.json, answer, event_lines);
    Ok(())
}

fn interact(c: Interact, global: &Global) -> Result<()> {
    let session = open_with_keys(global)?;
    let pre = own(&session, &c.name)?;
    let held = state(&session, &pre)?;
    let sn = sn_of(&held)? + 1;
    let (version, kind) = format_of(&session, &pre)?;
    let made = party::call(
        "interact",
        json!({
            "pre": pre,
            "sn": sn,
            "prior": last_said(&held),
            "data": data(Some(&c.data))?,
            "version": version,
            "kind": kind,
        }),
    )?;
    let (message, outcome) = sign_and_take(&session, &pre, &made["event"])?;
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("alias".into(), json!(c.name));
    answer.insert("pre".into(), json!(pre));
    answer.insert("said".into(), made["said"].clone());
    answer.insert("sn".into(), json!(sn));
    answer.insert("keys".into(), held["keys"].clone());
    answer.insert("next".into(), Value::Null);
    answer.insert("outcome".into(), json!(outcome));
    answer.insert("message".into(), message);
    print(global.json, answer, |a| {
        lines(&[
            ("alias", plain(&a["alias"])),
            ("identifier", plain(&a["pre"])),
            ("sn", plain(&a["sn"])),
            ("event", plain(&a["said"])),
            ("outcome", plain(&a["outcome"])),
        ])
    });
    Ok(())
}

fn alias_of(file: &openkeri_store::File, pre: &str) -> Result<Option<String>> {
    Ok(party::aliases(file)?
        .into_iter()
        .find(|(_, p)| p == pre)
        .map(|(a, _)| a))
}

fn show(c: Show, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let pre = resolve(session.file(), &c.name)?;
    let mut held = state(&session, &pre)?;
    held.insert("alias".into(), json!(alias_of(session.file(), &pre)?));
    print(global.json, held, |s| {
        let mut out = lines(&[
            ("identifier", plain(&s["pre"])),
            ("alias", plain(&s["alias"])),
            ("sn", plain(&s["sn"])),
            ("keys", plain(&s["keys"])),
            ("witnesses", plain(&s["witnesses"])),
            ("witness threshold", plain(&s["witness_threshold"])),
            ("delegator", plain(&s["delegator"])),
            ("duplicitous", plain(&s["duplicitous"])),
        ]);
        out.push_str("events\n");
        for event in s["events"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "  {:>4}  {}  {}\n",
                plain(&event["sn"]),
                plain(&event["type"]),
                plain(&event["said"])
            ));
        }
        out
    });
    Ok(())
}

fn list(global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let all = session.call("party.state", json!({}))?;
    let aliases = party::aliases(session.file())?;
    let mut listed = Vec::new();
    for state in all["identifiers"].as_array().into_iter().flatten() {
        let pre = state["pre"].as_str().unwrap_or_default();
        let alias = aliases
            .iter()
            .find(|(_, p)| p == pre)
            .map(|(a, _)| a.clone());
        listed
            .push(json!({ "pre": pre, "alias": alias, "sn": state["sn"], "own": alias.is_some() }));
    }
    let mut answer = Map::new();
    answer.insert("identifiers".into(), Value::Array(listed));
    print(global.json, answer, |a| {
        a["identifiers"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|i| {
                format!(
                    "{}  sn {:<4} {}\n",
                    plain(&i["pre"]),
                    plain(&i["sn"]),
                    i["alias"].as_str().unwrap_or("")
                )
            })
            .collect()
    });
    Ok(())
}
