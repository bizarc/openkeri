//! `openkeri id`: identifiers. Each event is made, signed by the keeper, and taken into the
//! controller's own log as a local event, in one transaction. An event of an identifier with
//! witnesses goes to them in the same command, and holds once their receipts meet its witness
//! threshold.

use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};

use crate::keeper::{open_to_read, open_with_keys};
use crate::out::{lines, plain, print};
use crate::party::{self, Session, ALIAS, CONTACT, FORMAT};
use crate::witness::{self, awaiting, spread_lines, unwitnessed};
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
pub struct Spreading {
    /// Where the identifier has witnesses: keep sending the event to them for this many
    /// seconds, until every witness has receipted it. Without it, one round.
    #[arg(long, value_name = "SECONDS", default_value_t = 0)]
    pub wait: u64,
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
    /// Commit to this digest of a next key held elsewhere, in place of next keys of this
    /// keeper: a recovery key ('recovery key'), a passkey's ('key derive') or another
    /// keeper's. Repeat for more than one. The rotation is then signed where those keys are,
    /// as with 'recovery rotate'.
    #[arg(
        long = "next-digest",
        value_name = "D",
        conflicts_with = "non_transferable"
    )]
    next_digests: Vec<String>,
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
    /// A witness: its prefix, or the alias given when its introduction was resolved. Repeat
    /// for more than one. Its URL must be known: resolve its introduction first.
    #[arg(long = "witness", value_name = "W")]
    witnesses: Vec<String>,
    /// The witness threshold (toad): how many witness receipts make an event hold. Without it,
    /// keripy's default for the number of witnesses.
    #[arg(long)]
    toad: Option<u64>,
    /// Make a delegated identifier: its delegator, by alias or prefix. Each of its
    /// establishment events then holds only once the delegator approves it: give the delegator
    /// 'openkeri delegation request', and finish with 'openkeri delegation finish'.
    #[arg(long, value_name = "D")]
    delegator: Option<String>,
    /// With --delegator: once the witnesses have receipted the inception, send the request to
    /// the delegator's mailbox, signed by this identifier of the controller's own, as keripy
    /// does. Without it, give the request with 'openkeri delegation request'.
    #[arg(long, value_name = "P", requires = "delegator")]
    proxy: Option<String>,
    #[command(flatten)]
    format: Format,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct Rotate {
    /// The identifier's alias or prefix.
    name: String,
    /// How many new next keys to commit to.
    #[arg(long, default_value_t = 1)]
    next: u64,
    /// Commit to this digest of a next key held elsewhere, in place of new next keys of this
    /// keeper. Repeat for more than one. The next rotation is then signed where those keys
    /// are, as with 'recovery rotate'.
    #[arg(long = "next-digest", value_name = "D")]
    next_digests: Vec<String>,
    /// The signing threshold of the keys now in use. Without it, a majority of them.
    #[arg(long)]
    threshold: Option<String>,
    /// The next threshold. Without it, a majority of the new next keys.
    #[arg(long)]
    next_threshold: Option<String>,
    /// Data to anchor in the rotation: a JSON map or a JSON list of maps.
    #[arg(long)]
    data: Option<String>,
    /// A witness to add. Repeat for more than one.
    #[arg(long = "add-witness", value_name = "W")]
    adds: Vec<String>,
    /// A witness to remove. Repeat for more than one.
    #[arg(long = "cut-witness", value_name = "W")]
    cuts: Vec<String>,
    /// The witness threshold after the rotation. Without it, the same as before where the
    /// witnesses do not change, and keripy's default for their number where they do.
    #[arg(long)]
    toad: Option<u64>,
    /// Recover: put the rotation at the sequence number after the latest establishment event,
    /// so that it supersedes every interaction event since, as a controller does when a key in
    /// use may have signed what it did not mean to. The next keys come into use as in any
    /// rotation.
    #[arg(long)]
    recover: bool,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct Interact {
    /// The identifier's alias or prefix.
    name: String,
    /// The data to anchor: a JSON map or a JSON list of maps, such as the seal
    /// {"i": prefix, "s": "0", "d": digest}.
    #[arg(long)]
    data: String,
    #[command(flatten)]
    spreading: Spreading,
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
pub fn threshold(given: Option<&str>, keys: u64) -> Result<Value> {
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
pub fn data(given: Option<&str>) -> Result<Value> {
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

/// The prefix an alias names, of the controller's own or of a contact, or the text itself
/// where it is no alias.
pub fn resolve(file: &openkeri_store::File, name: &str) -> Result<String> {
    use openkeri::store::Store;
    for table in [ALIAS, CONTACT] {
        if let Some(pre) = file.get(table, name.as_bytes())? {
            return Ok(String::from_utf8_lossy(&pre).into_owned());
        }
    }
    if let Some(group) = file.get(crate::party::GROUP, name.as_bytes())? {
        if let Some(pre) = serde_json::from_slice::<Value>(&group)
            .ok()
            .and_then(|g| g["pre"].as_str().map(str::to_string))
        {
            return Ok(pre);
        }
    }
    Ok(name.to_string())
}

/// The prefixes of witnesses named by alias or prefix.
/// A rotation's change of witnesses: the witnesses cut and added, by prefix, and the witness
/// threshold after it. Without a threshold given, it stays where the witnesses do not change,
/// and is keripy's default for their number where they do.
pub fn witness_change(
    session: &Session,
    held: &Map<String, Value>,
    name: &str,
    cuts: &[String],
    adds: &[String],
    toad: Option<u64>,
) -> Result<(Vec<String>, Vec<String>, u64)> {
    let current: Vec<String> = held["witnesses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|w| w.as_str().map(str::to_string))
        .collect();
    let cuts = witness_prefixes(session.file(), cuts)?;
    let adds = witness_prefixes(session.file(), adds)?;
    if let Some(cut) = cuts.iter().find(|w| !current.contains(w)) {
        return fail(format!("{cut} is not a witness of '{name}'"));
    }
    if let Some(add) = adds.iter().find(|w| current.contains(w)) {
        return fail(format!("{add} is already a witness of '{name}'"));
    }
    let n = current
        .iter()
        .filter(|w| !cuts.contains(w))
        .chain(adds.iter())
        .count() as u64;
    let toad = match toad {
        Some(toad) if toad > n => {
            return fail(format!(
                "the witness threshold {toad} is more than the {n} witnesses"
            ))
        }
        Some(toad) => toad,
        None if cuts.is_empty() && adds.is_empty() => {
            held["witness_threshold"].as_u64().unwrap_or(0)
        }
        None => openkeri::witness::ample(n).min(n),
    };
    Ok((cuts, adds, toad))
}

fn witness_prefixes(file: &openkeri_store::File, names: &[String]) -> Result<Vec<String>> {
    names.iter().map(|name| resolve(file, name)).collect()
}

/// The prefix of one of the controller's own identifiers.
pub fn own_pre(session: &Session, name: &str) -> Result<String> {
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

/// The state an identifier of the controller's own is in, to make its next event: refused
/// while its last event still waits for witness receipts.
pub fn ready(session: &Session, pre: &str, name: &str) -> Result<Map<String, Value>> {
    if session.get(crate::party::REQUESTED, pre)?.is_some() {
        return fail(format!(
            "a rotation of '{name}' is asked of its offline key, and an event made now would be \
             lost to it: run 'openkeri offline finish {name}' with the answer, or 'openkeri \
             offline cancel {name}'"
        ));
    }
    settled(session, pre, name)
}

/// The state of an identifier no event of which still waits for receipts or approval.
pub fn settled(session: &Session, pre: &str, name: &str) -> Result<Map<String, Value>> {
    if let Some(waiting) = awaiting(session.file(), Some(pre))?.first() {
        return fail(format!(
            "the event at sequence number {} waits for its delegator's approval: give the \
             delegator 'openkeri delegation request {name}', then run \
             'openkeri delegation finish {name}'",
            plain(&waiting["sn"])
        ));
    }
    if let Some(sent) = unwitnessed(session.file(), pre)? {
        return fail(format!(
            "the event at sequence number {} waits for witness receipts ({} of {} needed): \
             run 'openkeri receipts gather {name}' first",
            sent.sn, sent.receipts, sent.threshold
        ));
    }
    state(session, pre)
}

/// The state the controller's log holds of an identifier.
pub fn state(session: &Session, pre: &str) -> Result<Map<String, Value>> {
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

/// An event signed with the identifier's keys in use, as one message.
fn sign(session: &Session, pre: &str, event: &Value) -> Result<Value> {
    let signed = session.call("party.keeper.sign", json!({ "pre": pre, "text": event }))?;
    let message = party::call(
        "message",
        json!({ "event": event, "signatures": signed["signatures"] }),
    )?;
    Ok(message["message"].clone())
}

/// A query signed by one of the controller's own identifiers with its latest keys, named by
/// the identifier alone, as keripy signs a query and as it reads one.
pub fn endorse_query(session: &Session, pre: &str, event: &Value) -> Result<Value> {
    let signed = session.call("party.keeper.sign", json!({ "pre": pre, "text": event }))?;
    let message = party::call(
        "message",
        json!({ "event": event, "signatures": signed["signatures"], "signer": pre }),
    )?;
    Ok(message["message"].clone())
}

/// A routed message (a reply, an exchange) signed by one of the controller's own identifiers
/// under its latest establishment event, named by its sequence number and digest, as keripy
/// signs one.
pub fn endorse(session: &Session, pre: &str, event: &Value) -> Result<Value> {
    let held = state(session, pre)?;
    let established = held["events"]
        .as_array()
        .into_iter()
        .flatten()
        .rev()
        .find(|e| matches!(e["type"].as_str(), Some("icp" | "rot" | "dip" | "drt")))
        .cloned()
        .ok_or_else(|| crate::Error(format!("the log of {pre} has no establishment event")))?;
    let signed = session.call("party.keeper.sign", json!({ "pre": pre, "text": event }))?;
    let message = party::call(
        "message",
        json!({
            "event": event, "signatures": signed["signatures"], "signer": pre,
            "signer_sn": established["sn"], "signer_said": established["said"],
        }),
    )?;
    Ok(message["message"].clone())
}

/// Signs an event and takes it into the log as a local event; where the identifier has
/// witnesses, sends it to them. Gives what to report: the message, the log's outcome, and how
/// the witnesses answered.
fn sign_and_send(
    session: &mut Session,
    pre: &str,
    event: &Value,
    witnessed: bool,
    wait: u64,
) -> Result<Map<String, Value>> {
    let message = sign(session, pre, event)?;
    send(
        session,
        &message,
        witnessed,
        std::time::Duration::from_secs(wait),
    )
}

/// Sends a signed establishment or interaction event: to the identifier's witnesses where it
/// has some, otherwise into the log. The caller commits.
pub fn send(
    session: &mut Session,
    message: &Value,
    witnessed: bool,
    wait: std::time::Duration,
) -> Result<Map<String, Value>> {
    let message = message.clone();
    let mut answer = Map::new();
    let delegated = openkeri::event::Message::parse_bytes(&crate::log::bytes_of(&message)?)?
        .first()
        .is_some_and(witness::delegated);
    if witnessed {
        let spread = witness::spread(session, &message, wait)?;
        let outcome = match (spread.sent.witnessed, delegated) {
            (false, _) => "waits for witness receipts",
            (true, true) => "waits for its delegator's approval",
            (true, false) => "accepted",
        };
        answer.insert("outcome".into(), json!(outcome));
        answer.insert("receipts".into(), spread.sent.summary());
        answer.insert("unreached".into(), json!(spread.unreached));
        answer.insert("message".into(), spread.sent.message);
        return Ok(answer);
    }
    let (message, mut outcome) = take(session, &message)?;
    if delegated && outcome != "accepted" {
        witness::wait_for_delegator(session, &message)?;
        outcome = "waits for its delegator's approval".into();
    }
    answer.insert("outcome".into(), json!(outcome));
    answer.insert("receipts".into(), Value::Null);
    answer.insert("message".into(), message);
    Ok(answer)
}

/// Whether the identifier's latest establishment event commits to next keys.
fn commits_to_next(session: &Session, pre: &str) -> bool {
    let Ok(log) = session.call("party.log", json!({ "pre": pre })) else {
        return false;
    };
    let Ok(messages) = crate::log::bytes_of(&log["stream"])
        .and_then(|b| openkeri::event::Message::parse_bytes(&b))
    else {
        return false;
    };
    messages
        .iter()
        .rev()
        .find(|m| matches!(m.event.ilk(), "icp" | "rot" | "dip" | "drt"))
        .and_then(|m| m.event.ked["n"].as_array().map(|n| !n.is_empty()))
        .unwrap_or(false)
}

/// Takes a signed event into the log as a local event. Gives the message and the outcome.
pub fn take(session: &Session, message: &Value) -> Result<(Value, String)> {
    let taken = session.call("party.take", json!({ "stream": message, "local": true }))?;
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
    Ok((message.clone(), outcome))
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
        false if !c.next_digests.is_empty() => (c.keys, c.next_digests.len() as u64),
        false if c.next == 0 => {
            return fail("an identifier with no next keys can never rotate: use --non-transferable")
        }
        false => (c.keys, c.next),
    };
    let given = crate::keys::digests(&c.next_digests)?;
    let mut terms = json!({
        "count": count,
        "next_count": if given.is_empty() { next } else { 0 },
        "random": c.random,
        "transferable": !c.non_transferable,
    });
    if !c.random {
        terms["stem"] = json!(c.stem.as_deref().unwrap_or(&c.alias));
    }
    let witnesses = witness_prefixes(session.file(), &c.witnesses)?;
    let delegator = match &c.delegator {
        Some(name) => Some(resolve(session.file(), name)?),
        None => None,
    };
    let toad = match (c.toad, witnesses.len() as u64) {
        (Some(toad), n) if toad > n => {
            return fail(format!(
                "the witness threshold {toad} is more than the {n} witnesses"
            ))
        }
        (Some(toad), _) => toad,
        (None, n) => openkeri::witness::ample(n).min(n),
    };
    let mut keys = session.call("party.keeper.incept", terms)?;
    if !given.is_empty() {
        keys["next"] = json!(given);
    }
    let made = party::call(
        "incept",
        json!({
            "keys": keys["keys"],
            "next": keys["next"],
            "witnesses": witnesses,
            "witness_threshold": toad,
            "threshold": threshold(c.threshold.as_deref(), count)?,
            "next_threshold": threshold(c.next_threshold.as_deref(), next)?,
            "config": c.config,
            "data": data(c.data.as_deref())?,
            "self_addressing": !c.non_transferable,
            "delegator": delegator,
            "version": c.format.version,
            "kind": c.format.kind,
        }),
    )?;
    let pre = text(&made, "pre");
    let first = keys["keys"][0].as_str().unwrap_or_default();
    session.call("party.keeper.rename", json!({ "old": first, "new": pre }))?;
    session.call("party.own", json!({ "pre": pre }))?;
    let sent = sign_and_send(
        &mut session,
        &pre,
        &made["event"],
        !witnesses.is_empty(),
        c.spreading.wait,
    )?;
    session.put(ALIAS, &c.alias, &pre);
    // The request goes to the delegator once the witnesses' receipts meet their threshold.
    let mut requested = Value::Null;
    if let Some(proxy) = &c.proxy {
        let proxy = own_pre(&session, proxy)?;
        let ready = sent["receipts"].is_null() || sent["receipts"]["witnessed"] == true;
        if ready && sent["outcome"] == "waits for its delegator's approval" {
            let record = json!({
                "pre": pre, "sn": 0, "said": made["said"], "delegator": delegator,
                "message": sent["message"],
            });
            requested = match crate::delegation::send_request(&mut session, &record, &proxy) {
                Ok(took) => json!({ "proxy": proxy, "sent": took }),
                Err(e) => json!({ "proxy": proxy, "error": e.0 }),
            };
        }
    }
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
    answer.insert("witnesses".into(), json!(witnesses));
    answer.insert("toad".into(), json!(toad));
    answer.insert("delegator".into(), json!(delegator));
    answer.insert("request".into(), requested);
    answer.extend(sent);
    print(global.json, answer, event_lines);
    Ok(())
}

pub fn event_lines(a: &Map<String, Value>) -> String {
    let mut rows = vec![
        ("alias", plain(&a["alias"])),
        ("identifier", plain(&a["pre"])),
        ("sn", plain(&a["sn"])),
        ("event", plain(&a["said"])),
    ];
    if a.contains_key("keys") {
        rows.push(("keys", plain(&a["keys"])));
        rows.push(("next", plain(&a["next"])));
    }
    if !a.get("witnesses").is_none_or(|w| plain(w) == "none") {
        rows.push(("witnesses", plain(&a["witnesses"])));
        rows.push(("toad", plain(&a["toad"])));
    }
    if !a.get("delegator").is_none_or(Value::is_null) {
        rows.push(("delegator", plain(&a["delegator"])));
    }
    rows.push(("outcome", plain(&a["outcome"])));
    rows.extend(spread_lines(a));
    let request = a.get("request").cloned().unwrap_or(Value::Null);
    if let Some(sent) = request.get("sent") {
        rows.push((
            "request",
            format!("sent to the delegator by way of {}", plain(sent)),
        ));
    }
    if let Some(error) = request.get("error") {
        rows.push(("request", format!("not sent: {}", plain(error))));
    }
    if a["outcome"] == "waits for its delegator's approval" && request.get("sent").is_some() {
        let name = plain(&a["alias"]);
        rows.push((
            "next",
            format!("openkeri delegation finish {name}, once the delegator approves"),
        ));
    } else if a["outcome"] == "waits for its delegator's approval" {
        let name = plain(&a["alias"]);
        rows.push((
            "next",
            format!(
                "openkeri delegation request {name}, for the delegator; then openkeri delegation finish {name}"
            ),
        ));
    }
    lines(&rows)
}

pub fn last_said(state: &Map<String, Value>) -> String {
    state["events"]
        .as_array()
        .and_then(|e| e.last())
        .map(|e| text(e.as_object().unwrap_or(&Map::new()), "said"))
        .unwrap_or_default()
}

pub fn sn_of(state: &Map<String, Value>) -> Result<u64> {
    state["sn"]
        .as_u64()
        .ok_or_else(|| crate::Error("the sequence number is past 64 bits".into()))
}

/// Where a recovery rotation goes: the sequence number after the latest establishment event,
/// and that event's digest. Refused where no interaction event follows it.
fn recovery_point(state: &Map<String, Value>, name: &str) -> Result<(u64, String)> {
    let events = state["events"].as_array().cloned().unwrap_or_default();
    let Some(at) = events
        .iter()
        .rposition(|e| matches!(e["type"].as_str(), Some("icp" | "rot" | "dip" | "drt")))
    else {
        return fail(format!("the log of '{name}' has no establishment event"));
    };
    if at + 1 == events.len() {
        return fail(format!(
            "no interaction event follows the latest establishment event of '{name}': there is \
             nothing to recover from, so rotate without --recover"
        ));
    }
    let established = &events[at];
    let sn = established["sn"]
        .as_u64()
        .ok_or_else(|| crate::Error("the sequence number is past 64 bits".into()))?;
    Ok((
        sn + 1,
        text(established.as_object().unwrap_or(&Map::new()), "said"),
    ))
}

fn rotate(c: Rotate, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = own_pre(&session, &c.name)?;
    let held = ready(&session, &pre, &c.name)?;
    let (sn, prior) = match c.recover {
        true => recovery_point(&held, &c.name)?,
        false => (sn_of(&held)? + 1, last_said(&held)),
    };
    let (version, kind) = format_of(&session, &pre)?;
    let (cuts, adds, toad) = witness_change(&session, &held, &c.name, &c.cuts, &c.adds, c.toad)?;
    let after: Vec<Value> = held["witnesses"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|w| !w.as_str().is_some_and(|w| cuts.iter().any(|c| c == w)))
        .cloned()
        .chain(adds.iter().map(|a| json!(a)))
        .collect();
    let given = crate::keys::digests(&c.next_digests)?;
    let next = match given.is_empty() {
        true => c.next,
        false => given.len() as u64,
    };
    let mut keys = session
        .call(
            "party.keeper.rotate",
            json!({ "pre": pre, "next_count": if given.is_empty() { next } else { 0 } }),
        )
        .map_err(
            |e| match e.0.contains("has no next keys") && commits_to_next(&session, &pre) {
                true => crate::Error(format!(
                "this keeper holds no next keys of '{}': the identifier committed to keys held \
                 elsewhere, which sign its rotation ('openkeri offline request {}', or 'openkeri \
                 recovery rotate' to move it to a wallet)",
                c.name, c.name
            )),
                false => e,
            },
        )?;
    if !given.is_empty() {
        keys["next"] = json!(given);
    }
    let count = keys["keys"].as_array().map_or(0, Vec::len) as u64;
    let made = party::call(
        "rotate",
        json!({
            "pre": pre,
            "sn": sn,
            "prior": prior,
            "keys": keys["keys"],
            "next": keys["next"],
            "threshold": threshold(c.threshold.as_deref(), count)?,
            "next_threshold": threshold(c.next_threshold.as_deref(), next)?,
            "witness_threshold": toad,
            "cuts": cuts,
            "adds": adds,
            "data": data(c.data.as_deref())?,
            "delegated": !held["delegator"].is_null(),
            "version": version,
            "kind": kind,
        }),
    )?;
    let sent = sign_and_send(
        &mut session,
        &pre,
        &made["event"],
        !after.is_empty(),
        c.spreading.wait,
    )?;
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("alias".into(), json!(c.name));
    answer.insert("pre".into(), json!(pre));
    answer.insert("said".into(), made["said"].clone());
    answer.insert("sn".into(), json!(sn));
    answer.insert("keys".into(), keys["keys"].clone());
    answer.insert("next".into(), keys["next"].clone());
    answer.insert("witnesses".into(), json!(after));
    answer.insert("toad".into(), json!(toad));
    answer.extend(sent);
    print(global.json, answer, event_lines);
    Ok(())
}

fn interact(c: Interact, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = own_pre(&session, &c.name)?;
    let answer = anchor(
        &mut session,
        &pre,
        &c.name,
        data(Some(&c.data))?,
        c.spreading.wait,
    )?;
    session.commit()?;
    print(global.json, answer, event_lines);
    Ok(())
}

/// Anchors data in an interaction event of one of the controller's own identifiers, signs it,
/// and takes it or sends it to the witnesses. Gives what to report. The caller commits.
pub fn anchor(
    session: &mut Session,
    pre: &str,
    name: &str,
    anchored: Value,
    wait: u64,
) -> Result<Map<String, Value>> {
    let held = ready(session, pre, name)?;
    let sn = sn_of(&held)? + 1;
    let (version, kind) = format_of(session, pre)?;
    let made = party::call(
        "interact",
        json!({
            "pre": pre,
            "sn": sn,
            "prior": last_said(&held),
            "data": anchored,
            "version": version,
            "kind": kind,
        }),
    )?;
    let witnessed = !held["witnesses"].as_array().is_none_or(Vec::is_empty);
    let sent = sign_and_send(session, pre, &made["event"], witnessed, wait)?;
    let mut answer = Map::new();
    answer.insert("alias".into(), json!(name));
    answer.insert("pre".into(), json!(pre));
    answer.insert("said".into(), made["said"].clone());
    answer.insert("sn".into(), json!(sn));
    answer.extend(sent);
    Ok(answer)
}

pub fn alias_of(file: &openkeri_store::File, pre: &str) -> Result<Option<String>> {
    Ok(party::aliases(file)?
        .into_iter()
        .find(|(_, p)| p == pre)
        .map(|(a, _)| a))
}

fn show(c: Show, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let pre = resolve(session.file(), &c.name)?;
    let waiting = unwitnessed(session.file(), &pre)?;
    let approval = awaiting(session.file(), Some(&pre))?.into_iter().next();
    let unheld_inception = waiting.as_ref().is_some_and(|s| s.sn == 0)
        || approval.as_ref().is_some_and(|a| a["sn"] == 0);
    let mut held = match state(&session, &pre) {
        Ok(held) => held,
        // An inception that waits for receipts or approval: the log holds nothing of it yet.
        Err(_) if unheld_inception => {
            let mut held = Map::new();
            held.insert("pre".into(), json!(pre));
            held.insert("sn".into(), Value::Null);
            held.insert("events".into(), json!([]));
            held
        }
        Err(e) => return Err(e),
    };
    held.insert("alias".into(), json!(alias_of(session.file(), &pre)?));
    held.insert(
        "waiting".into(),
        waiting.map_or(Value::Null, |sent| sent.summary()),
    );
    held.insert(
        "approval".into(),
        approval.map_or(
            Value::Null,
            |a| json!({ "sn": a["sn"], "said": a["said"], "delegator": a["delegator"] }),
        ),
    );
    print(global.json, held, |s| {
        let mut rows = vec![
            ("identifier", plain(&s["pre"])),
            ("alias", plain(&s["alias"])),
            ("sn", plain(&s["sn"])),
        ];
        if s.contains_key("keys") {
            rows.extend([
                ("keys", plain(&s["keys"])),
                ("witnesses", plain(&s["witnesses"])),
                ("witness threshold", plain(&s["witness_threshold"])),
                ("delegator", plain(&s["delegator"])),
                ("duplicitous", plain(&s["duplicitous"])),
            ]);
        }
        let w = &s["waiting"];
        if !w.is_null() {
            rows.push((
                "waiting",
                format!(
                    "sn {} for witness receipts: {} of {} needed",
                    plain(&w["sn"]),
                    plain(&w["receipts"]),
                    plain(&w["threshold"])
                ),
            ));
        }
        let a = &s["approval"];
        if !a.is_null() {
            rows.push((
                "waiting",
                format!(
                    "sn {} for approval by its delegator {}",
                    plain(&a["sn"]),
                    plain(&a["delegator"])
                ),
            ));
        }
        let mut out = lines(&rows);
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
    // Identifiers of the controller's own whose inception still waits for receipts.
    for (alias, pre) in &aliases {
        if !listed.iter().any(|i| i["pre"] == pre.as_str()) {
            listed.push(json!({ "pre": pre, "alias": alias, "sn": null, "own": true }));
        }
    }
    let mut answer = Map::new();
    answer.insert("identifiers".into(), Value::Array(listed));
    print(global.json, answer, |a| {
        a["identifiers"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|i| {
                let sn = match i["sn"].is_null() {
                    true => "-".to_string(),
                    false => plain(&i["sn"]),
                };
                format!(
                    "{}  sn {:<4} {}\n",
                    plain(&i["pre"]),
                    sn,
                    i["alias"].as_str().unwrap_or("")
                )
            })
            .collect()
    });
    Ok(())
}
