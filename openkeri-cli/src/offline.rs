//! `openkeri offline`: next keys kept on another machine. The online machine signs from day to
//! day; only the offline machine can rotate. Each rotation is the KERI specification's custodial
//! rotation: it names a new online key, which alone meets the signing threshold, and the
//! offline key the last establishment event committed to, revealed with the weight 0. It
//! commits to the following offline key, and carries the signatures of both.
//!
//! Three steps, each one command, and two files carried between the machines: the online
//! machine asks (`offline request`), the offline one signs (`offline sign`), and the online one
//! sends the rotation (`offline finish`). The online machine may be the one a thief holds, so
//! the offline side takes nothing on its word: it reads the log as a validator does, and
//! builds the event it signs itself. Both sides build the event from the same terms, so an
//! answer to anything else does not verify.

use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};
use openkeri::cesr::IndexedSignature;
use openkeri::event::{Event, Message};
use openkeri::keep::{Derived, RECOVERY_STEM};
use openkeri::store::Store;
use openkeri::threshold::Threshold;
use serde_json::{json, Map, Value};

use crate::delegation::{read_in, write_out};
use crate::id::{
    alias_of, event_lines, last_said, own_pre, resolve, send, settled, sn_of, state, witness_change,
};
use crate::keeper::{open_to_read, open_with_keys};
use crate::log::{bytes_of, given};
use crate::out::{lines, plain, print};
use crate::party::{self, Session, ALIAS, FORMAT, OFFLINE, OFFLINE_SIGNED, REQUESTED};
use crate::{fail, Global, Result};

const REQUEST: &str = "openkeri offline request";
const ANSWER: &str = "openkeri offline answer";

#[derive(Subcommand)]
pub enum Offline {
    /// On the offline machine: make the first key of a sequence of next keys, and print its
    /// digest. An identifier commits to it with 'openkeri id new --next-digest' or 'openkeri id
    /// rotate --next-digest' on the online machine.
    New(New),
    /// On the offline machine: list the offline keys it holds. Needs no passcode.
    List,
    /// On the online machine: ask for a rotation of an identifier whose next key is offline.
    /// Makes the new online key and writes the request, for 'openkeri offline sign'. Until the
    /// rotation is finished, or the request cancelled, the identifier makes no other event.
    Request(Request),
    /// On the offline machine: check a request, show the rotation it asks for, and sign it once
    /// it is confirmed. Writes the answer, for 'openkeri offline finish'.
    Sign(Sign),
    /// On the online machine: check the answer, add the new online key's signature, and send
    /// the rotation to the witnesses.
    Finish(Finish),
    /// On the online machine: drop a request, and erase the online key made for it. An answer to
    /// it can then never be finished.
    Cancel(Cancel),
}

#[derive(Args)]
pub struct New {
    /// A local name for the keys. With one salt, one name makes the same keys again.
    name: String,
}

#[derive(Args)]
pub struct Request {
    /// The identifier's alias or prefix.
    name: String,
    /// Take over an identifier whose log this store holds and whose online keys are lost: the
    /// alias it is to have here.
    #[arg(long)]
    alias: Option<String>,
    /// Recover: put the rotation at this sequence number, so that it supersedes the interaction
    /// events from there on. Give the first event the owner did not make. It is after the
    /// latest establishment event.
    #[arg(long, value_name = "SN")]
    recover_from: Option<u64>,
    /// A witness to add. Repeat for more than one.
    #[arg(long = "add-witness", value_name = "W")]
    adds: Vec<String>,
    /// A witness to remove. Repeat for more than one.
    #[arg(long = "cut-witness", value_name = "W")]
    cuts: Vec<String>,
    /// The witness threshold after the rotation. Without it, as for 'openkeri id rotate'.
    #[arg(long)]
    toad: Option<u64>,
    /// Write the request to this file. Without it, to standard output.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

#[derive(Args)]
pub struct Sign {
    /// The request, as 'openkeri offline request' writes it; - for standard input, with --yes.
    request: PathBuf,
    /// The offline key to sign with, by the name 'openkeri offline new' gave it. Without it, the
    /// one the identifier commits to is found.
    #[arg(long, value_name = "NAME")]
    key: Option<String>,
    /// Sign with a recovery code in place of a key of this store: the file that holds the code,
    /// as URL-safe Base64. Needs no passcode.
    #[arg(
        long,
        value_name = "F",
        requires = "next_digest",
        conflicts_with = "key"
    )]
    code_file: Option<PathBuf>,
    /// Commit to this digest of a next key, in place of the following key of this store: a new
    /// recovery code's, or one held by another offline machine.
    #[arg(long, value_name = "D")]
    next_digest: Option<String>,
    /// Sign though this key has signed a different rotation. Only where that one was never sent
    /// and never will be: two signed rotations at one place make the identifier duplicitous.
    #[arg(long)]
    replace: bool,
    /// Sign without asking for confirmation.
    #[arg(long)]
    yes: bool,
    /// Write the answer to this file. Without it, to standard output.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

#[derive(Args)]
pub struct Finish {
    /// The identifier's alias or prefix, or the alias the request gave it.
    name: String,
    /// The answer, as 'openkeri offline sign' writes it; - for standard input.
    answer: PathBuf,
    #[command(flatten)]
    spreading: crate::id::Spreading,
}

#[derive(Args)]
pub struct Cancel {
    /// The identifier's alias or prefix, or the alias the request gave it.
    name: String,
}

pub fn run(command: Offline, global: &Global) -> Result<()> {
    match command {
        Offline::New(c) => new(c, global),
        Offline::List => list(global),
        Offline::Request(c) => request(c, global),
        Offline::Sign(c) => sign(c, global),
        Offline::Finish(c) => finish(c, global),
        Offline::Cancel(c) => cancel(c, global),
    }
}

/// The terms of the rotation a request asks for. Both machines build the event from them.
struct Terms {
    pre: String,
    sn: u64,
    prior: String,
    key: String,
    cuts: Vec<String>,
    adds: Vec<String>,
    toad: u64,
    delegated: bool,
    version: u64,
    kind: String,
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().map(plain).collect()
}

impl Terms {
    fn read(v: &Value) -> Result<Self> {
        let text = |name: &str| match v[name].as_str() {
            Some(text) => Ok(text.to_string()),
            None => fail(format!("the request has no '{name}'")),
        };
        let number = |name: &str| match v[name].as_u64() {
            Some(n) => Ok(n),
            None => fail(format!("the request has no number '{name}'")),
        };
        Ok(Self {
            pre: text("pre")?,
            sn: number("sn")?,
            prior: text("prior")?,
            key: text("key")?,
            cuts: texts(&v["cuts"]),
            adds: texts(&v["adds"]),
            toad: number("toad")?,
            delegated: v["delegated"] == true,
            version: number("version")?,
            kind: text("kind")?,
        })
    }

    fn write(&self) -> Value {
        json!({
            "type": REQUEST, "pre": self.pre, "sn": self.sn, "prior": self.prior,
            "key": self.key, "cuts": self.cuts, "adds": self.adds, "toad": self.toad,
            "delegated": self.delegated, "version": self.version, "kind": self.kind,
        })
    }

    /// The rotation: the online key signs alone, and the offline key is revealed at weight 0.
    fn rotation(&self, offline: &str, next: &str) -> Result<crate::party::Answer> {
        party::call(
            "rotate",
            json!({
                "pre": self.pre, "sn": self.sn, "prior": self.prior,
                "keys": [self.key, offline], "threshold": ["1", "0"],
                "next": [next], "next_threshold": 1,
                "witness_threshold": self.toad, "cuts": self.cuts, "adds": self.adds,
                "data": [], "delegated": self.delegated,
                "version": self.version, "kind": self.kind,
            }),
        )
    }
}

/// A file one of these commands wrote, as the JSON map it holds.
fn read_file(path: &PathBuf, expected: &str) -> Result<Value> {
    let raw = read_in(path)?;
    let value: Value = serde_json::from_slice(&raw)
        .or_else(|_| fail(format!("{} is not JSON", path.display())))?;
    match value["type"] == expected {
        true => Ok(value),
        false => fail(format!("{} is not an {expected}", path.display())),
    }
}

/// The latest establishment event the controller's log holds of an identifier.
pub fn established(session: &Session, pre: &str) -> Result<Event> {
    let log = session.call("party.log", json!({ "pre": pre }))?;
    let messages = Message::parse_bytes(&bytes_of(&log["stream"])?)?;
    match messages
        .into_iter()
        .rev()
        .find(|m| matches!(m.event.ilk(), "icp" | "rot" | "dip" | "drt"))
    {
        Some(found) => Ok(found.event),
        None => fail(format!("the log of {pre} has no establishment event")),
    }
}

/// The digests of the next keys an establishment event commits to.
pub fn commitments(event: &Event) -> Vec<String> {
    event.ked.get("n").map(texts).unwrap_or_default()
}

/// The place, among the next keys an establishment event commits to, of a key that alone can
/// rotate the identifier.
fn place_of(event: &Event, key: &str) -> Result<Option<u32>> {
    let threshold = Threshold::from_json(event.ked.get("nt").unwrap_or(&Value::Null))?;
    for (i, digest) in commitments(event).iter().enumerate() {
        if openkeri::digest::holds(digest, key.as_bytes())? {
            return match threshold.satisfied_by(&[i as u32]) {
                true => Ok(Some(i as u32)),
                false => fail("the key alone does not meet the identifier's next threshold"),
            };
        }
    }
    Ok(None)
}

/// Whether this store's keeper holds a next key the identifier commits to.
pub fn holds_next(session: &Session, pre: &str) -> Result<bool> {
    let held = party::stored_keeper(session.file())?
        .map(|k| texts(&k["prefixes"][pre]["nxt"]["keys"]))
        .unwrap_or_default();
    let event = established(session, pre)?;
    let next = commitments(&event);
    for key in &held {
        for digest in &next {
            if openkeri::digest::holds(digest, key.as_bytes())? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

/// The log of an identifier, after those of its delegators, the root's first: what a store that
/// holds none of them takes in.
fn whole_log(session: &Session, pre: &str) -> Result<Vec<u8>> {
    let mut chain = vec![pre.to_string()];
    while let Some(delegator) = state(session, &chain[chain.len() - 1])?["delegator"].as_str() {
        if chain.iter().any(|p| p == delegator) {
            break;
        }
        chain.push(delegator.to_string());
    }
    let mut stream = Vec::new();
    for pre in chain.iter().rev() {
        let log = session.call("party.log", json!({ "pre": pre }))?;
        stream.extend(bytes_of(&log["stream"])?);
    }
    Ok(stream)
}

/// Where a rotation can go ('recovery.places'), and the one asked for, checked: the end of the
/// log, or an earlier place after the latest establishment event. Gives the sequence number, the
/// digest of the event before it, and the events it supersedes.
fn point(
    session: &Session,
    pre: &str,
    held: &Map<String, Value>,
    at: Option<u64>,
) -> Result<(u64, String, Vec<Value>)> {
    let places = party::call(
        "recovery.places",
        json!({ "kel": given(&whole_log(session, pre)?), "pre": pre }),
    )?;
    let number = |name: &str| places[name].as_u64().unwrap_or(0);
    let (from, to, end) = (number("from"), number("to"), number("end"));
    let sn = at.unwrap_or(end);
    if sn < from || sn > to {
        return fail(match at {
            None => format!(
                "the log holds two versions of the event at sequence number {to}: put the \
                 rotation there or before, with --recover-from"
            ),
            Some(_) => format!("a rotation can be at sequence number {from} to {to}, not at {sn}"),
        });
    }
    let events = held["events"].as_array().cloned().unwrap_or_default();
    let Some(prior) = events.iter().find(|e| e["sn"] == sn - 1) else {
        return fail(format!("the log holds no event at {}", sn - 1));
    };
    let superseded = events
        .iter()
        .filter(|e| e["sn"].as_u64().is_some_and(|n| n >= sn))
        .cloned()
        .collect();
    Ok((sn, plain(&prior["said"]), superseded))
}

/// The offline keys a store holds, by name: the keeper's record, the key that signs next, the
/// digest of the one after it, and the identifier it last signed for.
fn sequences(session: &Session) -> Result<Vec<(String, Value)>> {
    records(session, OFFLINE)
}

fn records(session: &Session, table: &str) -> Result<Vec<(String, Value)>> {
    Ok(session
        .file()
        .range(table, &[])?
        .into_iter()
        .filter_map(|(k, v)| {
            Some((
                String::from_utf8_lossy(&k).into_owned(),
                serde_json::from_slice(&v).ok()?,
            ))
        })
        .collect())
}

fn new(c: New, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    if session.get(OFFLINE, &c.name)?.is_some() {
        return fail(format!("the name '{}' is taken", c.name));
    }
    let keys = session.call(
        "party.keeper.incept",
        json!({ "count": 1, "next_count": 1, "stem": format!("offline/{}", c.name) }),
    )?;
    let key = plain(&keys["keys"][0]);
    let digest = openkeri::keys::key_digest(&key);
    let record = json!({ "record": key, "key": key, "next": keys["next"][0], "pre": null });
    session.put(OFFLINE, &c.name, &record.to_string());
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("name".into(), json!(c.name));
    answer.insert("digest".into(), json!(digest));
    print(global.json, answer, |a| {
        lines(&[
            ("name", plain(&a["name"])),
            ("digest", plain(&a["digest"])),
            (
                "next",
                format!(
                    "openkeri id new <alias> --next-digest {}, on the online machine",
                    plain(&a["digest"])
                ),
            ),
        ])
    });
    Ok(())
}

fn list(global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let held: Vec<Value> = sequences(&session)?
        .into_iter()
        .map(|(name, r)| {
            // A key that has signed waits to see its rotation in the log; its commitment is in
            // the answer it gave.
            json!({
                "name": name, "pre": r["pre"],
                "digest": openkeri::keys::key_digest(&plain(&r["key"])),
            })
        })
        .collect();
    let mut answer = Map::new();
    answer.insert("offline".into(), Value::Array(held));
    print(global.json, answer, |a| {
        a["offline"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| {
                format!(
                    "{}  {}  {}\n",
                    plain(&r["name"]),
                    plain(&r["digest"]),
                    match r["pre"].is_null() {
                        true => "no identifier yet".to_string(),
                        false => plain(&r["pre"]),
                    }
                )
            })
            .collect()
    });
    Ok(())
}

fn event_rows(events: &Value) -> String {
    let told: Vec<String> = events
        .as_array()
        .into_iter()
        .flatten()
        .map(|e| {
            format!(
                "{} {} {}",
                plain(&e["sn"]),
                plain(&e["type"]),
                plain(&e["said"])
            )
        })
        .collect();
    match told.is_empty() {
        true => "none".into(),
        false => told.join(", "),
    }
}

/// What a rotation does, for the person who asks for it and the one who signs it.
fn terms_lines(a: &Map<String, Value>) -> Vec<(&'static str, String)> {
    let mut rows = vec![
        ("identifier", plain(&a["pre"])),
        ("rotation at", format!("sn {}", plain(&a["sn"]))),
        ("new online key", plain(&a["key"])),
    ];
    if a["cuts"].as_array().is_some_and(|c| !c.is_empty()) {
        rows.push(("witnesses out", plain(&a["cuts"])));
    }
    if a["adds"].as_array().is_some_and(|c| !c.is_empty()) {
        rows.push(("witnesses in", plain(&a["adds"])));
    }
    rows.push(("toad", plain(&a["toad"])));
    if let Some(since) = a.get("since") {
        rows.push(("since the last", event_rows(since)));
    }
    rows.push(("superseded", event_rows(&a["superseded"])));
    rows
}

fn request(c: Request, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let own = own_pre(&session, &c.name);
    let (pre, alias) = match (own, &c.alias) {
        (Ok(_), Some(_)) => {
            return fail(format!(
                "'{}' is an identifier of this controller already: leave out --alias",
                c.name
            ))
        }
        (Ok(pre), None) => (pre, None),
        (Err(e), None) => return Err(e),
        (Err(_), Some(alias)) => {
            if party::aliases(session.file())?
                .iter()
                .any(|(a, _)| a == alias)
            {
                return fail(format!("the alias '{alias}' is taken"));
            }
            (resolve(session.file(), &c.name)?, Some(alias.clone()))
        }
    };
    if session.get(REQUESTED, &pre)?.is_some() {
        return fail(format!(
            "a request for '{}' is open already: finish it, or drop it with 'openkeri offline \
             cancel {}'",
            c.name, c.name
        ));
    }
    let held = settled(&session, &pre, &c.name)?;
    let event = established(&session, &pre)?;
    if commitments(&event).is_empty() {
        return fail(format!("'{}' has no next keys: it cannot rotate", c.name));
    }
    if holds_next(&session, &pre)? {
        return fail(format!(
            "this keeper holds the next keys of '{}': use 'openkeri id rotate', with \
             --next-digest to move them offline",
            c.name
        ));
    }
    let (sn, prior, superseded) = point(&session, &pre, &held, c.recover_from)?;
    let (cuts, adds, toad) = witness_change(&session, &held, &c.name, &c.cuts, &c.adds, c.toad)?;
    // At random: whoever copied the store and its passcode can make every key its salt gives.
    let made = session.call(
        "party.keeper.incept",
        json!({ "count": 1, "next_count": 0, "random": true }),
    )?;
    let format = event.format();
    let terms = Terms {
        pre: pre.clone(),
        sn,
        prior,
        key: plain(&made["keys"][0]),
        cuts,
        adds,
        toad,
        delegated: !held["delegator"].is_null(),
        version: format.version.into(),
        kind: format.kind.name().to_lowercase(),
    };
    let mut record = terms.write();
    record["alias"] = json!(alias);
    session.put(REQUESTED, &pre, &record.to_string());
    let mut file = terms.write();
    file["log"] = given(&whole_log(&session, &pre)?);
    session.commit()?;
    let raw = file.to_string().into_bytes();
    write_out(c.out.as_ref(), &raw, global.json)?;
    let mut answer = terms.write().as_object().cloned().unwrap_or_default();
    answer.remove("type");
    answer.insert("superseded".into(), Value::Array(superseded));
    if c.out.is_none() {
        answer.insert("request".into(), file);
    }
    let name = alias.unwrap_or(c.name);
    tell(global, c.out.is_some(), answer, |a| {
        let mut rows = terms_lines(a);
        rows.push((
            "next",
            format!(
                "openkeri offline sign <the request>, on the offline machine; then openkeri \
                 offline finish {name} <the answer>"
            ),
        ));
        lines(&rows)
    });
    Ok(())
}

/// Prints an answer; in text beside a file that went to standard output, to standard error.
fn tell(
    global: &Global,
    to_file: bool,
    answer: Map<String, Value>,
    text: impl Fn(&Map<String, Value>) -> String,
) {
    match global.json || to_file {
        true => print(global.json, answer, text),
        false => eprint!("\n{}", text(&answer)),
    }
}

/// The key that signs offline, from the store's keeper or from a recovery code.
enum Holder {
    Keeper(String, Value),
    Code(Box<openkeri::keep::Made>),
}

/// Finds the offline key an identifier commits to. The log may be ahead of the key the store
/// signs with next: by one rotation where the last answer was finished, by more where the store
/// is an older copy, or is made again from its salt. The sequence then goes forward, at most
/// one step for each establishment event of the log.
fn find(session: &Session, pre: &str, named: Option<&str>) -> Result<(String, Value)> {
    let event = established(session, pre)?;
    let digests = commitments(&event);
    let mut held = sequences(session)?;
    if let Some(named) = named {
        held.retain(|(name, _)| name == named);
        if held.is_empty() {
            return fail(format!("the store holds no offline key '{named}'"));
        }
    }
    let commits = |digest: &str| digests.iter().any(|d| d == digest);
    // Digests are compared as this command line writes them, and a key by any digest code.
    for (name, r) in &held {
        if place_of(&event, &plain(&r["key"]))?.is_some() {
            return Ok((name.clone(), r.clone()));
        }
    }
    let ahead: Vec<_> = held
        .iter()
        .filter(|(_, r)| commits(&plain(&r["next"])))
        .collect();
    let (name, record) = match (ahead.as_slice(), held.as_slice()) {
        ([one], _) => (*one).clone(),
        (_, [one]) => one.clone(),
        (_, []) => {
            return fail("the store holds no offline keys: make one with 'openkeri offline new'")
        }
        _ => {
            return fail(format!(
                "none of the offline keys at hand is the one {pre} commits to: name the one it \
                 began with, with --key"
            ))
        }
    };
    let log = session.call("party.log", json!({ "pre": pre }))?;
    let steps = Message::parse_bytes(&bytes_of(&log["stream"])?)?
        .iter()
        .filter(|m| matches!(m.event.ilk(), "icp" | "rot" | "dip" | "drt"))
        .count();
    let mut record = record;
    for _ in 0..steps {
        let keys = session.call(
            "party.keeper.rotate",
            json!({ "pre": record["record"], "next_count": 1 }),
        )?;
        record["key"] = keys["keys"][0].clone();
        record["next"] = keys["next"][0].clone();
        if place_of(&event, &plain(&record["key"]))?.is_some() {
            return Ok((name, record));
        }
    }
    fail(format!(
        "{pre} does not commit to a key of '{name}': its next keys are held elsewhere"
    ))
}

/// Takes the request's log in as a validator does, and checks that it is the whole of what this
/// store knows: a log that conflicts with the copy held, or stops short of it, is refused.
fn take_log(session: &Session, pre: &str, stream: &Value) -> Result<Map<String, Value>> {
    let raw = bytes_of(stream)?;
    let last = Message::parse_bytes(&raw)?
        .iter()
        .rev()
        .find(|m| m.event.pre() == pre)
        .map(|m| m.event.said().to_string());
    let Some(last) = last else {
        return fail(format!("the request holds no log of {pre}"));
    };
    let taken = session.call("party.take", json!({ "stream": stream }))?;
    let why = taken["refused"]
        .as_array()
        .and_then(|r| r.first())
        .map_or("an event of it waits for what the log lacks".into(), |r| {
            plain(&r["reason"])
        });
    let held = state(session, pre).or_else(|_| {
        fail(format!(
            "the log in the request does not hold up, so nothing is signed: {why}"
        ))
    })?;
    if last_said(&held) != last {
        return fail(format!(
            "the log in the request does not agree with the one this machine holds of {pre}, \
             which ends at sequence number {} with {}: nothing is signed ({why})",
            plain(&held["sn"]),
            last_said(&held)
        ));
    }
    Ok(held)
}

fn sign(c: Sign, global: &Global) -> Result<()> {
    let file = read_file(&c.request, REQUEST)?;
    let terms = Terms::read(&file)?;
    let next = crate::keys::digests(c.next_digest.as_slice())?;
    let mut session = match &c.code_file {
        Some(_) => open_to_read(global)?,
        None => open_with_keys(global)?,
    };
    let held = take_log(&session, &terms.pre, &file["log"])?;
    let event = established(&session, &terms.pre)?;

    // The terms, held to the log rather than to the request.
    let end = sn_of(&held)? + 1;
    let at = (terms.sn != end).then_some(terms.sn);
    let (_, prior, superseded) = point(&session, &terms.pre, &held, at)?;
    if prior != terms.prior || terms.delegated == held["delegator"].is_null() {
        return fail("the request does not agree with the log in it: nothing is signed");
    }
    if openkeri::keys::Algorithm::of_key(&terms.key).map_or(true, |(_, transferable)| !transferable)
    {
        return fail("the new online key is not a key an identifier can rotate from");
    }
    let (_, _, toad) = witness_change(
        &session,
        &held,
        &terms.pre,
        &terms.cuts,
        &terms.adds,
        Some(terms.toad),
    )?;
    if toad == 0 && held["witness_threshold"].as_u64().is_some_and(|t| t > 0) {
        eprintln!("openkeri: after this rotation no witness needs to receipt an event");
    }

    let holder = match &c.code_file {
        Some(path) => {
            let code = crate::keys::secret(path)?;
            let raw = zeroize::Zeroizing::new(openkeri::cesr::b64_decode(&code)?);
            Holder::Code(Box::new(
                Derived::new(&raw, RECOVERY_STEM)?.key(0, 0, true)?,
            ))
        }
        None => {
            let (name, record) = find(&session, &terms.pre, c.key.as_deref())?;
            Holder::Keeper(name, record)
        }
    };
    let (key, following) = match &holder {
        Holder::Keeper(_, record) => (plain(&record["key"]), plain(&record["next"])),
        Holder::Code(made) => (made.signer.public_key(), String::new()),
    };
    let next = next.first().map_or(following, plain);
    let Some(place) = place_of(&event, &key)? else {
        return fail(format!(
            "the recovery code's key is not one {} commits to",
            terms.pre
        ));
    };
    if key == terms.key {
        return fail("the new online key is the offline key itself: nothing is signed");
    }
    let made = terms.rotation(&key, &next)?;
    let said = plain(&made["said"]);
    if let Some(before) = session.get(OFFLINE_SIGNED, &key)? {
        let before = String::from_utf8_lossy(&before).into_owned();
        if before != said && !c.replace {
            return fail(format!(
                "this key has signed another rotation, {before}, and two at one place make the \
                 identifier duplicitous. If that one was never sent and its request was \
                 cancelled, sign this one with --replace"
            ));
        }
    }

    let mut answer = terms.write().as_object().cloned().unwrap_or_default();
    answer.remove("type");
    let since = held["events"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| e["sn"].as_u64() > event.sn().ok().and_then(|n| u64::try_from(n).ok()))
        .cloned()
        .collect();
    answer.insert("since".into(), Value::Array(since));
    answer.insert("superseded".into(), Value::Array(superseded));
    answer.insert("said".into(), json!(said));
    answer.insert("next".into(), json!(next));
    if !c.yes {
        confirm(&answer)?;
    }

    let signature = match &holder {
        Holder::Keeper(_, record) => plain(
            &session.call(
                "party.keeper.sign",
                json!({
                    "pre": record["record"], "text": made["event"],
                    "places": [{ "index": 1, "ondex": place }],
                }),
            )?["signatures"][0],
        ),
        Holder::Code(code) => {
            let mut signature = code.signer.sign_indexed(&bytes_of(&made["event"])?, 1);
            signature.ondex = Some(place);
            signature.encode()?
        }
    };
    session.put(OFFLINE_SIGNED, &key, &said);
    if let Holder::Keeper(name, mut record) = holder {
        record["pre"] = json!(terms.pre);
        session.put(OFFLINE, &name, &record.to_string());
        answer.insert("name".into(), json!(name));
    }
    session.commit()?;
    let file = json!({
        "type": ANSWER, "pre": terms.pre, "said": said, "key": key, "next": next,
        "signature": signature,
    });
    write_out(c.out.as_ref(), file.to_string().as_bytes(), global.json)?;
    if c.out.is_none() {
        answer.insert("answer".into(), file);
    }
    tell(global, c.out.is_some(), answer, |a| {
        let mut rows = terms_lines(a);
        rows.push(("signed", plain(&a["said"])));
        rows.push(("next key", plain(&a["next"])));
        rows.push((
            "next",
            "openkeri offline finish <alias> <the answer>, on the online machine".into(),
        ));
        lines(&rows)
    });
    Ok(())
}

/// Shows the rotation and asks for a yes at the terminal.
fn confirm(answer: &Map<String, Value>) -> Result<()> {
    if !std::io::stdin().is_terminal() {
        return fail("there is no terminal to ask for a confirmation at: give --yes");
    }
    let mut out = std::io::stderr();
    let _ = write!(
        out,
        "{}\nCompare the new online key with the one 'openkeri offline request' showed.\nSign this rotation? [y/N] ",
        lines(&terms_lines(answer))
    );
    let _ = out.flush();
    let mut told = String::new();
    std::io::stdin()
        .read_line(&mut told)
        .or_else(|e| fail(format!("could not read the answer: {e}")))?;
    match matches!(told.trim(), "y" | "Y" | "yes") {
        true => Ok(()),
        false => fail("nothing is signed"),
    }
}

/// The open request of an identifier, by its alias or prefix, or the alias the request gives it.
fn requested(session: &Session, name: &str) -> Result<(String, Value)> {
    let pre = resolve(session.file(), name)?;
    match records(session, REQUESTED)?
        .into_iter()
        .find(|(p, r)| *p == pre || r["alias"] == name)
    {
        Some(found) => Ok(found),
        None => fail(format!(
            "no request for '{name}' is open: ask with 'openkeri offline request {name}'"
        )),
    }
}

/// The open requests, for 'openkeri pending': the identifier, its name, and the sequence number.
pub fn open_requests(session: &Session) -> Result<Vec<(String, String, Value)>> {
    records(session, REQUESTED)?
        .into_iter()
        .map(|(pre, r)| {
            let name = match r["alias"].as_str() {
                Some(alias) => alias.to_string(),
                None => alias_of(session.file(), &pre)?.unwrap_or(pre.clone()),
            };
            Ok((pre, name, r["sn"].clone()))
        })
        .collect()
}

/// The keys the keeper holds for this alone, which are no identifiers of the controller's: the
/// online keys of open requests, and the offline keys.
pub fn apart(session_file: &openkeri_store::File) -> Result<Vec<String>> {
    let mut found = Vec::new();
    for (table, field) in [(REQUESTED, "key"), (OFFLINE, "record")] {
        for (_, raw) in session_file.range(table, &[])? {
            if let Ok(v) = serde_json::from_slice::<Value>(&raw) {
                found.push(plain(&v[field]));
            }
        }
    }
    Ok(found)
}

fn finish(c: Finish, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let (pre, record) = requested(&session, &c.name)?;
    let terms = Terms::read(&record)?;
    let answer = read_file(&c.answer, ANSWER)?;
    let field = |name: &str| match answer[name].as_str() {
        Some(text) => Ok(text.to_string()),
        None => fail(format!("the answer has no '{name}'")),
    };
    let (key, next) = (field("key")?, field("next")?);
    let next = crate::keys::digests(&[next]).map(|d| plain(&d[0]))?;
    if field("pre")? != pre {
        return fail(format!(
            "the answer is for {}, not for {pre}",
            field("pre")?
        ));
    }
    let held = settled(&session, &pre, &c.name)?;
    let (_, prior, _) = point(&session, &pre, &held, Some(terms.sn))?;
    if prior != terms.prior {
        return fail(format!(
            "the log of '{}' has changed since the request: drop it with 'openkeri offline \
             cancel {}', and ask again",
            c.name, c.name
        ));
    }
    let event = established(&session, &pre)?;
    let Some(place) = place_of(&event, &key)? else {
        return fail(format!(
            "the answer is signed by a key '{}' does not commit to",
            c.name
        ));
    };
    let made = terms.rotation(&key, &next)?;
    let other = || {
        crate::Error(format!(
            "the answer is not for the open request of '{}'",
            c.name
        ))
    };
    if field("said")? != plain(&made["said"]) {
        return Err(other());
    }
    let signature = field("signature")?;
    let (parsed, used) = IndexedSignature::parse(&signature)?;
    let raw = bytes_of(&made["event"])?;
    if used != signature.len()
        || (parsed.index, parsed.ondex) != (1, Some(place))
        || !openkeri::keys::verify(&key, &raw, &parsed.raw)?
    {
        return fail("the offline signature in the answer does not verify");
    }

    // The new key comes into use: in place of the keys of an identifier this keeper holds, or
    // as the first it holds of one it takes over.
    let holds = session.call("party.keeper.identifiers", json!({}))?["identifiers"]
        .as_array()
        .is_some_and(|all| all.iter().any(|p| *p == pre.as_str()));
    match holds {
        true => session.call(
            "party.keeper.replace",
            json!({ "pre": pre, "with": terms.key }),
        )?,
        false => session.call(
            "party.keeper.rename",
            json!({ "old": terms.key, "new": pre }),
        )?,
    };
    if let Some(alias) = record["alias"].as_str() {
        session.call("party.own", json!({ "pre": pre }))?;
        session.put(ALIAS, alias, &pre);
        session.put(FORMAT, &pre, &format!("{} {}", terms.version, terms.kind));
    }
    let online = session.call(
        "party.keeper.sign",
        json!({
            "pre": pre, "text": made["event"], "places": [{ "index": 0, "ondex": null }],
        }),
    )?;
    let message = party::call(
        "message",
        json!({ "event": made["event"], "signatures": [online["signatures"][0], signature] }),
    )?;
    let after: Vec<String> = texts(&held["witnesses"])
        .into_iter()
        .filter(|w| !terms.cuts.contains(w))
        .chain(terms.adds.iter().cloned())
        .collect();
    let sent = send(
        &mut session,
        &message["message"],
        !after.is_empty(),
        Duration::from_secs(c.spreading.wait),
    )?;
    session.remove(REQUESTED, &pre);
    session.commit()?;
    let mut told = Map::new();
    told.insert(
        "alias".into(),
        match record["alias"].is_null() {
            true => json!(c.name),
            false => record["alias"].clone(),
        },
    );
    told.insert("pre".into(), json!(pre));
    told.insert("said".into(), made["said"].clone());
    told.insert("sn".into(), json!(terms.sn));
    told.insert("keys".into(), json!([terms.key, key]));
    told.insert("next".into(), json!([next]));
    told.insert("witnesses".into(), json!(after));
    told.insert("toad".into(), json!(terms.toad));
    told.extend(sent);
    print(global.json, told, event_lines);
    Ok(())
}

fn cancel(c: Cancel, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let (pre, record) = requested(&session, &c.name)?;
    session.call("party.keeper.forget", json!({ "pre": record["key"] }))?;
    session.remove(REQUESTED, &pre);
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert("sn".into(), record["sn"].clone());
    answer.insert("erased".into(), record["key"].clone());
    print(global.json, answer, |a| {
        lines(&[
            ("identifier", plain(&a["pre"])),
            (
                "cancelled",
                format!("the rotation at sn {}", plain(&a["sn"])),
            ),
            ("erased key", plain(&a["erased"])),
        ])
    });
    Ok(())
}
