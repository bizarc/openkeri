//! Witnesses: an event of an identifier with witnesses goes to each of them, round-robin, and
//! each answers with its receipt. The event holds in the controller's log once the receipts
//! meet its witness threshold; until then it waits in escrow.
//!
//! The command line keeps each event it sent, with the receipts gathered so far, in its outbox
//! until every witness has receipted it. `openkeri receipts gather` sends it again, and
//! `openkeri pending` lists it.

use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
use openkeri::event::Message;
use openkeri::store::Store;
use serde_json::{json, Map, Value};

use crate::id::alias_of;
use crate::keeper::{open_to_read, open_with_keys};
use crate::log::bytes_of;
use crate::out::{lines, plain, print};
use crate::party::{Session, DELEGATED, OUTBOX};
use crate::{fail, net, Global, Result};

#[derive(Subcommand)]
pub enum Receipts {
    /// Send an identifier's events that lack receipts to their witnesses again, round-robin,
    /// and gather the receipts that come back.
    Gather(Gather),
    /// Show the receipts held for an event against its witness threshold. Needs no passcode.
    Show(Show),
}

#[derive(Args)]
pub struct Gather {
    /// The identifier's alias or prefix, or a group's.
    name: String,
    /// Keep trying for this many seconds, until every witness has receipted.
    #[arg(long, value_name = "SECONDS", default_value_t = 0)]
    wait: u64,
    /// The code an authenticator app shows for a witness that asks for one, as W=123456, where
    /// W is the witness's alias or prefix. Repeat for more than one. A witness whose secret
    /// 'witness authenticate' kept needs none.
    #[arg(long = "code", value_name = "W=CODE")]
    codes: Vec<String>,
}

#[derive(Args)]
pub struct Show {
    /// The identifier's alias or prefix.
    name: String,
    /// The sequence number of the event. Without it, the latest.
    #[arg(long)]
    sn: Option<u64>,
}

pub fn run(command: Receipts, global: &Global) -> Result<()> {
    match command {
        Receipts::Gather(c) => gather(c, global),
        Receipts::Show(c) => show(c, global),
    }
}

/// An event the command line sent to its witnesses, as its outbox keeps it.
pub struct Sent {
    pub pre: String,
    pub sn: u64,
    pub said: String,
    /// The signed event, with the receipts gathered so far, as the interface gives it.
    pub message: Value,
    /// Whether its receipts meet its witness threshold, so that the log holds it.
    pub witnessed: bool,
    pub receipts: u64,
    pub threshold: u64,
    pub witnesses: u64,
    /// The witnesses that refused the event for want of a valid code.
    pub needs_code: Vec<String>,
}

impl Sent {
    fn to_value(&self) -> Value {
        json!({
            "pre": self.pre, "sn": self.sn, "said": self.said, "message": self.message,
            "witnessed": self.witnessed, "receipts": self.receipts,
            "threshold": self.threshold, "witnesses": self.witnesses,
            "needs_code": self.needs_code,
        })
    }

    fn from_value(value: &Value) -> Self {
        let text = |name: &str| value[name].as_str().unwrap_or_default().to_string();
        let number = |name: &str| value[name].as_u64().unwrap_or(0);
        Self {
            pre: text("pre"),
            sn: number("sn"),
            said: text("said"),
            message: value["message"].clone(),
            witnessed: value["witnessed"].as_bool().unwrap_or(false),
            receipts: number("receipts"),
            threshold: number("threshold"),
            witnesses: number("witnesses"),
            needs_code: value["needs_code"]
                .as_array()
                .into_iter()
                .flatten()
                .map(plain)
                .collect(),
        }
    }

    /// Whether every witness has receipted it, so that nothing is left to gather.
    pub fn done(&self) -> bool {
        self.witnessed && self.receipts >= self.witnesses
    }

    pub fn summary(&self) -> Value {
        json!({
            "sn": self.sn, "said": self.said, "witnessed": self.witnessed,
            "receipts": self.receipts, "threshold": self.threshold, "witnesses": self.witnesses,
            "needs_code": self.needs_code,
        })
    }
}

/// The events the outbox holds, of one identifier or of all, in the order of their sequence
/// numbers.
pub fn outbox(file: &openkeri_store::File, pre: Option<&str>) -> Result<Vec<Sent>> {
    let mut sent: Vec<Sent> = file
        .range(OUTBOX, &[])?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<Value>(&v).ok())
        .map(|v| Sent::from_value(&v))
        .filter(|s| pre.is_none_or(|p| s.pre == p))
        .collect();
    sent.sort_by(|a, b| (&a.pre, a.sn).cmp(&(&b.pre, b.sn)));
    Ok(sent)
}

/// The event of an identifier that still waits for enough receipts, where there is one. No
/// later event can be made until it holds.
pub fn unwitnessed(file: &openkeri_store::File, pre: &str) -> Result<Option<Sent>> {
    Ok(outbox(file, Some(pre))?.into_iter().find(|s| !s.witnessed))
}

/// The URL a witness, or any endpoint provider, is reached at, from the introductions the controller took in: HTTPS
/// before HTTP.
pub fn place(session: &Session, witness: &str) -> Result<Option<String>> {
    let reach = session.call("party.reach", json!({ "pre": witness }))?;
    let hosts = reach
        .get("each")
        .or_else(|| reach.get("one_of"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let urls: Vec<String> = hosts
        .iter()
        .filter(|h| h["eid"] == witness)
        .flat_map(|h| h["urls"].as_array().cloned().unwrap_or_default())
        .filter_map(|u| u.as_str().map(str::to_string))
        .collect();
    Ok(["https://", "http://"]
        .iter()
        .find_map(|scheme| urls.iter().find(|u| u.starts_with(scheme)).cloned()))
}

/// The witnesses of a spreading that no URL is known for.
pub struct Spread {
    pub sent: Sent,
    pub unreached: Vec<String>,
}

/// What one round-robin gave: the event with the receipts gathered, and the witnesses that no
/// URL is known for or that asked for a code.
struct Round {
    message: Value,
    witnessed: bool,
    unreached: Vec<String>,
    needs_code: Vec<String>,
}

/// One round-robin: the event goes to each witness, and a second pass gives each the receipts
/// gathered after its turn. A witness with no known URL, or that does not answer, is silent.
/// A witness that asks for codes gets one with the request, where the controller has its secret.
fn round(session: &Session, pre: &str, message: &Value) -> Result<Round> {
    let mut state = session.call("party.promulgate", json!({ "message": message }))?;
    let mut unreached = Vec::new();
    let mut needs_code = Vec::new();
    while let Some(visit) = state.get("visit").filter(|v| !v.is_null()).cloned() {
        let witness = visit["witness"].as_str().unwrap_or_default().to_string();
        let answer = match place(session, &witness)? {
            Some(url) => {
                let mut visit = visit.clone();
                if let Some(header) = crate::codes::authorization(session, pre, &witness)? {
                    visit["headers"]["Authorization"] = json!(header);
                }
                let answer = net::send(&url, &visit)?;
                // openkeri's witness refuses an event with no valid code with 401; the KERI
                // Foundation's refuses one with 412 where the identifier has no secret yet.
                // A command that did not open the keeper could not use the secret it has: the
                // next gather does.
                if answer
                    .as_ref()
                    .is_some_and(|a| a["status"] == 401 || a["status"] == 412)
                    && !crate::codes::shut(session, pre, &witness)?
                    && !needs_code.contains(&witness)
                {
                    needs_code.push(witness);
                }
                answer
            }
            None => {
                if !unreached.contains(&witness) {
                    unreached.push(witness);
                }
                None
            }
        };
        let mut args = json!({ "said": state["said"] });
        if let Some(answer) = answer {
            for (name, value) in answer {
                args[name] = value;
            }
        }
        state = session.call("party.visited", args)?;
    }
    let witnessed = state["witnessed"].as_bool().unwrap_or(false);
    Ok(Round {
        message: state["message"].clone(),
        witnessed,
        unreached,
        needs_code,
    })
}

/// Sends a signed event of one of the controller's own identifiers to its witnesses, and keeps
/// it in the outbox until every witness has receipted it. With `wait`, rounds go on until
/// then or until the time is up. The caller commits.
pub fn spread(session: &mut Session, message: &Value, wait: Duration) -> Result<Spread> {
    let parsed = Message::parse_bytes(&bytes_of(message)?)?;
    let Some(event) = parsed.first().map(|m| &m.event) else {
        return fail("the message holds no event");
    };
    let (pre, said) = (event.pre().to_string(), event.said().to_string());
    let sn = u64::try_from(event.sn()?).or_else(|_| fail("the sequence number is past 64 bits"))?;
    let added = added_witnesses(&parsed[0]);
    if !added.is_empty() {
        catch_up(session, &pre, &added)?;
    }
    let until = Instant::now() + wait;
    let mut message = message.clone();
    loop {
        let Round {
            message: gathered,
            witnessed,
            unreached,
            needs_code,
        } = round(session, &pre, &message)?;
        message = gathered;
        let witness_signatures = Message::parse_bytes(&bytes_of(&message)?)?
            .first()
            .map_or(0, |m| m.witness_signatures.len() as u64);
        let tally = match witnessed {
            true => session
                .call("party.tally", json!({ "pre": pre, "sn": sn }))?
                .take(),
            false => Map::new(),
        };
        // A delegated event the log does not hold yet waits for its delegator, not its
        // witnesses: the receipts gathered are counted from the message.
        let (receipts, threshold, witnesses) = match tally.get("held") == Some(&json!(true)) {
            true => {
                let n = |name: &str| tally[name].as_u64().unwrap_or(0);
                (n("receipts"), n("threshold"), n("witnesses"))
            }
            false => {
                let (threshold, witnesses) = terms(session, &message)?;
                (witness_signatures, threshold, witnesses)
            }
        };
        if delegated(&parsed[0]) && tally.get("held") != Some(&json!(true)) {
            wait_for_delegator(session, &message)?;
        }
        let sent = Sent {
            pre: pre.clone(),
            sn,
            said: said.clone(),
            message: message.clone(),
            witnessed,
            receipts,
            threshold,
            witnesses,
            needs_code,
        };
        if sent.done() || Instant::now() >= until {
            match sent.done() {
                true => session.remove(OUTBOX, &said),
                false => session.put(OUTBOX, &said, &sent.to_value().to_string()),
            }
            return Ok(Spread { sent, unreached });
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// Whether an event is a delegated inception or rotation.
pub fn delegated(message: &Message) -> bool {
    matches!(message.event.ilk(), "dip" | "drt")
}

/// Keeps a delegated event of the controller's own, as signed and with the receipts gathered,
/// until its delegator approves it. The caller commits.
pub fn wait_for_delegator(session: &mut Session, message: &Value) -> Result<()> {
    let parsed = Message::parse_bytes(&bytes_of(message)?)?;
    let Some(event) = parsed.first().map(|m| &m.event) else {
        return fail("the message holds no event");
    };
    let delegator = match event.ilk() {
        "dip" => event
            .ked
            .get("di")
            .and_then(Value::as_str)
            .map(str::to_string),
        _ => session
            .call("party.state", json!({ "pre": event.pre() }))?
            .get("identifier")
            .and_then(|i| i["delegator"].as_str().map(str::to_string)),
    };
    let Some(delegator) = delegator else {
        return fail("the delegated event names no delegator");
    };
    let sn = u64::try_from(event.sn()?).or_else(|_| fail("the sequence number is past 64 bits"))?;
    let record = json!({
        "pre": event.pre(), "sn": sn, "said": event.said(),
        "delegator": delegator, "message": message,
    });
    session.put(DELEGATED, event.said(), &record.to_string());
    Ok(())
}

/// The delegated events of the controller's own that wait for approval, of one identifier or
/// of all.
pub fn awaiting(file: &openkeri_store::File, pre: Option<&str>) -> Result<Vec<Value>> {
    Ok(file
        .range(DELEGATED, &[])?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<Value>(&v).ok())
        .filter(|v| pre.is_none_or(|p| v["pre"] == p))
        .collect())
}

/// The witnesses a rotation adds.
fn added_witnesses(message: &Message) -> Vec<String> {
    match message.event.ilk() {
        "rot" | "drt" => message
            .event
            .ked
            .get("ba")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|w| w.as_str().map(str::to_string))
            .collect(),
        _ => vec![],
    }
}

/// Hands the log as the controller holds it, with its receipts, to witnesses a rotation adds:
/// a witness receipts an event only where it holds the events before it. One that cannot be
/// reached is left to the round, where it is silent.
fn catch_up(session: &Session, pre: &str, witnesses: &[String]) -> Result<()> {
    let log = session.call("party.log", json!({ "pre": pre }))?;
    let stream = bytes_of(&log["stream"])?;
    for witness in witnesses {
        if let Some(url) = place(session, witness)? {
            let _ = net::publish(&url, &stream);
        }
    }
    Ok(())
}

/// An event's witness threshold and the number of its witnesses, from the key state it would
/// give.
fn terms(session: &Session, message: &Value) -> Result<(u64, u64)> {
    let parsed = Message::parse_bytes(&bytes_of(message)?)?;
    let Some(event) = parsed.first().map(|m| &m.event) else {
        return fail("the message holds no event");
    };
    let ked = &event.ked;
    let threshold = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .and_then(|t| u64::from_str_radix(t, 16).ok())
            .unwrap_or(0)
    };
    let count = |v: Option<&Value>| v.and_then(Value::as_array).map_or(0, Vec::len) as u64;
    let bt = threshold(ked.get("bt"));
    match event.ilk() {
        "icp" | "dip" => Ok((bt, count(ked.get("b")))),
        "rot" | "drt" => {
            let held = session.call("party.state", json!({ "pre": event.pre() }))?;
            let before = count(held["identifier"].get("witnesses"));
            let (cuts, adds) = (count(ked.get("br")), count(ked.get("ba")));
            Ok((bt, (before + adds).saturating_sub(cuts)))
        }
        _ => {
            let held = session.call("party.state", json!({ "pre": event.pre() }))?;
            let identifier = &held["identifier"];
            Ok((
                identifier["witness_threshold"].as_u64().unwrap_or(0),
                count(identifier.get("witnesses")),
            ))
        }
    }
}

/// The lines that tell how a spreading went.
pub fn spread_lines(a: &Map<String, Value>) -> Vec<(&'static str, String)> {
    let Some(receipts) = a.get("receipts").filter(|r| !r.is_null()) else {
        return vec![];
    };
    // A group's event is told without the group's alias.
    let name = plain(
        a.get("alias")
            .or_else(|| a.get("pre"))
            .unwrap_or(&Value::Null),
    );
    let mut rows = vec![(
        "receipts",
        format!(
            "{} of {} (threshold {})",
            plain(&receipts["receipts"]),
            plain(&receipts["witnesses"]),
            plain(&receipts["threshold"])
        ),
    )];
    if let Some(unreached) = a.get("unreached").filter(|u| !plain(u).eq("none")) {
        rows.push(("no URL for", plain(unreached)));
    }
    if let Some(asks) = receipts["needs_code"].as_array().filter(|w| !w.is_empty()) {
        rows.push((
            "needs a code",
            asks.iter().map(plain).collect::<Vec<_>>().join(" "),
        ));
        rows.push((
            "next",
            format!(
                "openkeri witness authenticate {} --witness {}",
                name,
                plain(&asks[0])
            ),
        ));
    }
    if receipts["witnessed"] != true {
        rows.push(("next", format!("openkeri receipts gather {}", name)));
    }
    rows
}

fn gather(c: Gather, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = crate::exchange::party_pre(&session, &c.name)?;
    crate::codes::typed(&mut session, &c.codes)?;
    let waiting: Vec<Sent> = outbox(session.file(), Some(&pre))?
        .into_iter()
        .filter(|s| !s.done())
        .collect();
    if waiting.is_empty() && crate::credential::waiting(&session)?.is_empty() {
        return fail(format!(
            "every event of '{}' has a receipt from each of its witnesses",
            c.name
        ));
    }
    let mut gathered = Vec::new();
    let mut unreached = Vec::new();
    for sent in waiting {
        let spread = spread(&mut session, &sent.message, Duration::from_secs(c.wait))?;
        gathered.push(spread.sent.summary());
        for witness in spread.unreached {
            if !unreached.contains(&witness) {
                unreached.push(witness);
            }
        }
    }
    // Registry events anchored by events now witnessed go in, and out to the witnesses.
    let released = crate::credential::release(&mut session)?;
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert("events".into(), Value::Array(gathered));
    answer.insert("registry_events".into(), Value::Array(released));
    answer.insert("unreached".into(), json!(unreached));
    print(global.json, answer, |a| {
        let mut out = String::new();
        for event in a["events"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "sn {}  {}  {} of {} receipts (threshold {}){}\n",
                plain(&event["sn"]),
                plain(&event["said"]),
                plain(&event["receipts"]),
                plain(&event["witnesses"]),
                plain(&event["threshold"]),
                match event["witnessed"] == true {
                    true => "",
                    false => ", still waiting",
                }
            ));
        }
        for event in a["events"].as_array().into_iter().flatten() {
            for witness in event["needs_code"].as_array().into_iter().flatten() {
                out.push_str(&format!(
                    "{} asks for a code: openkeri witness authenticate {} --witness {}\n",
                    plain(witness),
                    c.name,
                    plain(witness)
                ));
            }
        }
        for event in a["registry_events"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "registry event {}  {}\n",
                plain(&event["said"]),
                match (
                    event["accepted"] == true,
                    event["witnesses"].as_array().is_some_and(|w| !w.is_empty()),
                ) {
                    (true, true) => "let through, and given to the witnesses",
                    (true, false) => "let through",
                    (false, _) => "waits for its backers' signatures",
                }
            ));
        }
        if !a["unreached"].as_array().is_none_or(Vec::is_empty) {
            out.push_str(&format!("no URL for {}\n", plain(&a["unreached"])));
        }
        out
    });
    Ok(())
}

fn show(c: Show, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let pre = crate::id::resolve(session.file(), &c.name)?;
    let held = session.call("party.state", json!({ "pre": pre }))?;
    let latest = held["identifier"]["sn"].as_u64();
    let waiting = unwitnessed(session.file(), &pre)?;
    let sn = match (c.sn, &waiting) {
        (Some(sn), _) => sn,
        (None, Some(sent)) => sent.sn,
        (None, None) => match latest {
            Some(sn) => sn,
            None => return fail(format!("the controller's log holds no events of {pre}")),
        },
    };
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert("alias".into(), json!(alias_of(session.file(), &pre)?));
    answer.insert("sn".into(), json!(sn));
    match waiting.filter(|s| s.sn == sn) {
        Some(sent) => {
            answer.insert("said".into(), json!(sent.said));
            answer.insert("witnessed".into(), json!(false));
            answer.insert("receipts".into(), json!(sent.receipts));
            answer.insert("threshold".into(), json!(sent.threshold));
            answer.insert("witnesses".into(), json!(sent.witnesses));
        }
        None => {
            let tally = session.call("party.tally", json!({ "pre": pre, "sn": sn }))?;
            if tally["held"] != true {
                return fail(format!(
                    "the controller's log holds no event of {pre} at {sn}"
                ));
            }
            let said = held["identifier"]["events"]
                .as_array()
                .and_then(|e| e.iter().find(|e| e["sn"] == sn))
                .map(|e| e["said"].clone())
                .unwrap_or(Value::Null);
            answer.insert("said".into(), said);
            answer.insert("witnessed".into(), json!(true));
            for name in ["receipts", "threshold", "witnesses"] {
                answer.insert(name.into(), tally[name].clone());
            }
            answer.insert("agreed".into(), tally["agreed"].clone());
        }
    }
    print(global.json, answer, |a| {
        lines(&[
            ("identifier", plain(&a["pre"])),
            ("sn", plain(&a["sn"])),
            ("event", plain(&a["said"])),
            (
                "receipts",
                format!(
                    "{} of {} (threshold {})",
                    plain(&a["receipts"]),
                    plain(&a["witnesses"]),
                    plain(&a["threshold"])
                ),
            ),
            (
                "holds",
                match a["witnessed"] == true {
                    true => "yes".into(),
                    false => "no: it waits for receipts".into(),
                },
            ),
        ])
    });
    Ok(())
}
