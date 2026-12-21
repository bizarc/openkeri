//! `openkeri delegation`: delegated identifiers. A delegated inception or rotation holds only
//! once its delegator anchors a seal of it in the delegator's own log. The delegate's witnesses
//! receipt the event while it waits; the delegator checks the delegate's signatures and those
//! receipts before it approves, and approves only an event its operator handed it, never one
//! that merely arrived.
//!
//! Three steps, each one command: the delegate gives the request (`delegation request`), the
//! delegator approves it (`delegation approve`), and the delegate takes in the delegator's log
//! that anchors it (`delegation finish`). `openkeri pending` lists an event between the first
//! and the last.
//!
//! The request is a file, or it goes to the delegator's mailbox as keripy sends it: a
//! `/delegate/request` exchange message and the event itself, each wrapped in a forwarding
//! message that a proxy signs, since the delegate cannot sign for itself until its event
//! holds. The delegator's `mailbox read` keeps what came, `delegation list` shows it, and
//! `delegation approve` takes it by its digest.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::{Args, Subcommand};
use openkeri::event::Message;
use openkeri::store::Store;
use serde_json::{json, Map, Value};

use crate::id::{alias_of, anchor, event_lines, own_pre, resolve, state};
use crate::keeper::{open_to_read, open_with_keys};
use crate::log::{bytes_of, given};
use crate::out::{lines, plain, print};
use crate::party::{self, Session, DELEGATED, OOBI, REQUESTS};
use crate::witness::{awaiting, delegated, place};
use crate::{fail, net, oobi, Global, Result};

#[derive(Subcommand)]
pub enum Delegation {
    /// Give the request for a delegated event that waits for approval: the delegate's log and
    /// the event, with its witnesses' receipts, for the delegator to approve. Needs no
    /// passcode.
    Request(Request),
    /// Approve a delegated event as its delegator: check the request, anchor a seal of the
    /// event in an interaction event of the delegator's own, and take the delegate's events
    /// in.
    Approve(Approve),
    /// Finish a delegated event once its delegator has approved it: take in the delegator's
    /// log, from its introduction or from a file, and give it to the delegate's witnesses.
    /// Needs no passcode.
    Finish(Finish),
    /// List the requests for approval that reached a delegator's mailbox, as 'openkeri mailbox
    /// read' kept them. Needs no passcode.
    List(List),
}

#[derive(Args)]
pub struct List {
    /// The delegator: one of the controller's own identifiers, by alias or prefix. Without
    /// it, every delegator's.
    name: Option<String>,
}

#[derive(Args)]
pub struct Request {
    /// The delegated identifier: its alias or prefix.
    name: String,
    /// Write the request to this file. Without it, to standard output.
    #[arg(long, value_name = "FILE", conflicts_with = "proxy")]
    out: Option<PathBuf>,
    /// Send the request to the delegator's mailbox instead, signed by this identifier of the
    /// controller's own: its alias or prefix. Needs the passcode.
    #[arg(long, value_name = "P")]
    proxy: Option<String>,
}

#[derive(Args)]
pub struct Approve {
    /// The delegator: one of the controller's own identifiers, by alias or prefix.
    name: String,
    /// The request: the digest of one that reached the mailbox, as 'openkeri delegation
    /// list' shows it, or a file as 'openkeri delegation request' writes it; - for standard
    /// input.
    request: String,
    /// Approve a rotation that changes as many of the delegate's witnesses as its prior
    /// witness threshold, or more. Check the change by other means first: someone holding the
    /// delegate's next keys could otherwise move it to witnesses of their own.
    #[arg(long)]
    any_witness_change: bool,
    /// Write the delegator's log, with the approval, to this file, for a delegate that cannot
    /// fetch it from the delegator's witnesses.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
    /// Where the delegator has witnesses: keep sending the anchoring event to them for this
    /// many seconds, until every witness has receipted it.
    #[arg(long, value_name = "SECONDS", default_value_t = 0)]
    wait: u64,
}

#[derive(Args)]
pub struct Finish {
    /// The delegated identifier: its alias or prefix.
    name: String,
    /// The delegator's log, as 'openkeri delegation approve --out' writes it. Without it, it
    /// is fetched from the delegator's introduction.
    #[arg(long, value_name = "FILE")]
    from: Option<PathBuf>,
    /// Keep fetching the delegator's log for this many seconds, until it anchors the event.
    #[arg(long, value_name = "SECONDS", default_value_t = 0)]
    wait: u64,
}

pub fn run(command: Delegation, global: &Global) -> Result<()> {
    match command {
        Delegation::Request(c) => request(c, global),
        Delegation::Approve(c) => approve(c, global),
        Delegation::Finish(c) => finish(c, global),
        Delegation::List(c) => list(c, global),
    }
}

/// The delegated event of an identifier that waits for approval.
fn waiting(session: &Session, pre: &str, name: &str) -> Result<Value> {
    match awaiting(session.file(), Some(pre))?.into_iter().next() {
        Some(record) => Ok(record),
        None => fail(format!(
            "no delegated event of '{name}' waits for its delegator's approval"
        )),
    }
}

/// An identifier's log as the controller holds it, or nothing where it holds none.
fn held_log(session: &Session, pre: &str) -> Result<Vec<u8>> {
    match state(session, pre) {
        Ok(_) => bytes_of(&session.call("party.log", json!({ "pre": pre }))?["stream"]),
        Err(_) => Ok(Vec::new()),
    }
}

fn write_out(path: Option<&PathBuf>, stream: &[u8], json: bool) -> Result<()> {
    match (path, json) {
        (Some(path), _) => std::fs::write(path, stream)
            .or_else(|e| fail(format!("could not write {}: {e}", path.display()))),
        (None, false) => std::io::stdout()
            .write_all(stream)
            .or_else(|e| fail(format!("could not write the stream: {e}"))),
        (None, true) => Ok(()),
    }
}

fn read_in(path: &PathBuf) -> Result<Vec<u8>> {
    let mut stream = Vec::new();
    let read = match path.as_os_str() == "-" {
        true => std::io::stdin().read_to_end(&mut stream),
        false => std::fs::File::open(path).and_then(|mut f| f.read_to_end(&mut stream)),
    };
    read.or_else(|e| fail(format!("could not read {}: {e}", path.display())))?;
    Ok(stream)
}

fn request(c: Request, global: &Global) -> Result<()> {
    if let Some(proxy) = &c.proxy {
        let mut session = open_with_keys(global)?;
        let pre = resolve(session.file(), &c.name)?;
        let record = waiting(&session, &pre, &c.name)?;
        let proxy = own_pre(&session, proxy)?;
        let sent = send_request(&mut session, &record, &proxy)?;
        session.commit()?;
        let mut answer = Map::new();
        answer.insert("pre".into(), json!(pre));
        answer.insert("sn".into(), record["sn"].clone());
        answer.insert("said".into(), record["said"].clone());
        answer.insert("delegator".into(), record["delegator"].clone());
        answer.insert("proxy".into(), json!(proxy));
        answer.insert("sent".into(), sent);
        print(global.json, answer, |a| {
            lines(&[
                ("request", plain(&a["said"])),
                ("delegator", plain(&a["delegator"])),
                ("signed by", plain(&a["proxy"])),
                ("taken by", plain(&a["sent"])),
            ])
        });
        return Ok(());
    }
    let session = open_to_read(global)?;
    let pre = resolve(session.file(), &c.name)?;
    let record = waiting(&session, &pre, &c.name)?;
    let mut stream = held_log(&session, &pre)?;
    stream.extend(bytes_of(&record["message"])?);
    write_out(c.out.as_ref(), &stream, global.json)?;
    if global.json || c.out.is_some() {
        let mut answer = Map::new();
        answer.insert("pre".into(), json!(pre));
        answer.insert("sn".into(), record["sn"].clone());
        answer.insert("said".into(), record["said"].clone());
        answer.insert("delegator".into(), record["delegator"].clone());
        answer.insert(
            "out".into(),
            json!(c.out.as_ref().map(|p| p.display().to_string())),
        );
        if global.json && c.out.is_none() {
            answer.insert("stream".into(), given(&stream));
        }
        print(global.json, answer, |a| {
            lines(&[
                ("request", plain(&a["said"])),
                ("sn", plain(&a["sn"])),
                ("delegator", plain(&a["delegator"])),
                ("written to", plain(&a["out"])),
            ])
        });
    }
    Ok(())
}

/// Takes messages in as handed over by the operator: a local source.
fn take_local(session: &Session, messages: &[Message]) -> Result<Map<String, Value>> {
    let mut stream = Vec::new();
    for message in messages {
        stream.extend(message.encode_bytes()?);
    }
    session.call(
        "party.take",
        json!({ "stream": given(&stream), "local": true }),
    )
}

fn approve(c: Approve, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let delegator = own_pre(&session, &c.name)?;
    let kept = session.file().get(REQUESTS, c.request.as_bytes())?;
    let stream = match &kept {
        Some(record) => {
            let record: Value = serde_json::from_slice(record)
                .or_else(|e| fail(format!("the request kept is unreadable: {e}")))?;
            if record["delegator"] != delegator.as_str() {
                return fail(format!(
                    "the request {} is for the delegator {}",
                    c.request,
                    plain(&record["delegator"])
                ));
            }
            bytes_of(&record["message"])?
        }
        None => read_in(&PathBuf::from(&c.request))?,
    };
    let mut messages = Message::parse_bytes(&stream)?;
    let Some(request) = messages.pop() else {
        return fail("the request holds no event");
    };
    if !delegated(&request) {
        return fail("the request's last event is not a delegated inception or rotation");
    }
    let (pre, said) = (
        request.event.pre().to_string(),
        request.event.said().to_string(),
    );
    // The delegate's events before the one to approve: the delegator needs them to check it.
    if !messages.is_empty() {
        let taken = take_local(&session, &messages)?;
        if let Some(refused) = taken["refused"].as_array().and_then(|r| r.first()) {
            return fail(format!(
                "the delegate's log in the request is refused: {}",
                plain(&refused["reason"])
            ));
        }
    }
    let message = given(&request.encode_bytes()?);
    let approved = session.call(
        "party.approve",
        json!({
            "message": message, "local": true,
            "any_witness_change": c.any_witness_change,
        }),
    )?;
    let seal = approved["seal"].clone();
    let anchored = anchor(&mut session, &delegator, &c.name, json!([seal]), c.wait)?;
    // The delegate's event, now anchored, enters the delegator's log.
    take_local(&session, std::slice::from_ref(&request))?;
    let approval = session.call(
        "party.approval",
        json!({ "delegator": delegator, "event": given(request.event.raw.as_slice()) }),
    )?;
    let held = approval["approved"] == true;
    if kept.is_some() {
        session.remove(REQUESTS, &c.request);
    }
    if let Some(path) = &c.out {
        if !held {
            return fail(
                "the anchoring event waits for its witnesses' receipts, so there is no approval \
                 to write yet: run 'openkeri receipts gather' and approve again",
            );
        }
        let mut stream = held_log(&session, &delegator)?;
        stream.extend(bytes_of(&approval["message"])?);
        write_out(Some(path), &stream, true)?;
    }
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("delegator".into(), json!(delegator));
    answer.insert("delegate".into(), json!(pre));
    answer.insert("said".into(), json!(said));
    answer.insert("seal".into(), seal);
    answer.insert("approved".into(), json!(held));
    answer.insert("anchor".into(), Value::Object(anchored));
    answer.insert(
        "out".into(),
        json!(c.out.as_ref().map(|p| p.display().to_string())),
    );
    print(global.json, answer, |a| {
        let mut out = lines(&[
            ("delegate", plain(&a["delegate"])),
            ("event", plain(&a["said"])),
            (
                "approval",
                match a["approved"] == true {
                    true => "anchored and held".into(),
                    false => "anchored; the anchoring event waits for receipts".into(),
                },
            ),
            ("written to", plain(&a["out"])),
        ]);
        out.push_str("anchored by\n");
        if let Some(anchored) = a["anchor"].as_object() {
            for line in event_lines(anchored).lines() {
                out.push_str(&format!("  {line}\n"));
            }
        }
        out
    });
    Ok(())
}

/// Takes in the delegator's log: from the file given, from its introduction, or nothing where
/// the delegator is the controller's own.
fn fetch_delegator(session: &Session, delegator: &str, from: Option<&PathBuf>) -> Result<()> {
    if let Some(path) = from {
        session.call("party.take", json!({ "stream": given(&read_in(path)?) }))?;
        return Ok(());
    }
    if crate::party::aliases(session.file())?
        .iter()
        .any(|(_, p)| p == delegator)
    {
        return Ok(());
    }
    let Some(url) = session.file().get(OOBI, delegator.as_bytes())? else {
        return fail(format!(
            "no introduction of the delegator {delegator} is known: resolve one, or give \
             the delegator's log with --from"
        ));
    };
    oobi::follow(session, &String::from_utf8_lossy(&url))?;
    Ok(())
}

/// Whether the controller's log holds an identifier's event.
fn holds(session: &Session, pre: &str, said: &str) -> bool {
    state(session, pre).is_ok_and(|s| {
        s["events"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|e| e["said"] == said)
    })
}

fn finish(c: Finish, global: &Global) -> Result<()> {
    let mut session = open_to_read(global)?;
    let pre = resolve(session.file(), &c.name)?;
    let record = waiting(&session, &pre, &c.name)?;
    let said = plain(&record["said"]);
    let delegator = plain(&record["delegator"]);
    let until = Instant::now() + Duration::from_secs(c.wait);
    let mut fetch_error: Option<String>;
    loop {
        // A fetch that fails is tried again while there is time: the delegator's witness may
        // not answer yet.
        match fetch_delegator(&session, &delegator, c.from.as_ref()) {
            Ok(()) => fetch_error = None,
            Err(e) if Instant::now() < until => fetch_error = Some(e.0),
            Err(e) => return Err(e),
        }
        // The event waits in the log's escrow; given again, it is checked against the
        // delegator's log as it now stands.
        session.call(
            "party.take",
            json!({ "stream": record["message"], "local": true }),
        )?;
        if holds(&session, &pre, &said) || Instant::now() >= until {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let done = holds(&session, &pre, &said);
    let mut given_to = Vec::new();
    if done {
        session.remove(DELEGATED, &said);
        // The delegate's witnesses hold the event in escrow until they see the anchor too.
        let mut stream = held_log(&session, &delegator)?;
        stream.extend(held_log(&session, &pre)?);
        let witnesses = state(&session, &pre)?["witnesses"].clone();
        for witness in witnesses.as_array().into_iter().flatten() {
            let witness = plain(witness);
            let reached = match place(&session, &witness)? {
                Some(url) => net::publish(&url, &stream).is_ok(),
                None => false,
            };
            given_to.push(json!({ "witness": witness, "given": reached }));
        }
    }
    let alias = alias_of(session.file(), &pre)?;
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("alias".into(), json!(alias));
    answer.insert("pre".into(), json!(pre));
    answer.insert("sn".into(), record["sn"].clone());
    answer.insert("said".into(), json!(said));
    answer.insert("delegator".into(), json!(delegator));
    answer.insert(
        "outcome".into(),
        json!(match done {
            true => "accepted",
            false => "waits for its delegator's approval",
        }),
    );
    answer.insert("witnesses".into(), Value::Array(given_to));
    if let (false, Some(why)) = (done, fetch_error) {
        answer.insert("fetch_error".into(), json!(why));
    }
    print(global.json, answer, |a| {
        let mut out = lines(&[
            ("identifier", plain(&a["pre"])),
            ("sn", plain(&a["sn"])),
            ("event", plain(&a["said"])),
            ("delegator", plain(&a["delegator"])),
            ("outcome", plain(&a["outcome"])),
        ]);
        for w in a["witnesses"].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "witness    {}  {}\n",
                plain(&w["witness"]),
                match w["given"] == true {
                    true => "given the delegator's log",
                    false => "not reached",
                }
            ));
        }
        if let Some(why) = a.get("fetch_error") {
            out.push_str(&format!(
                "the delegator's log was not fetched: {}\n",
                plain(why)
            ));
        }
        if a["outcome"] != "accepted" {
            out.push_str("the delegator's log does not anchor the event yet: run this again once it has approved\n");
        }
        out
    });
    Ok(())
}

/// Keeps a request for approval that came through a delegator's mailbox, where the delegator
/// is the controller's own: the delegated event itself, or keripy's `/delegate/request`
/// notice of it, which names who sent it. Gives whether the message was a request.
pub fn note_request(session: &mut Session, stream: &[u8], host: &str) -> Result<bool> {
    let Some(message) = Message::parse_bytes(stream)?.into_iter().next() else {
        return Ok(false);
    };
    let event = &message.event;
    let own = |pre: &str| -> Result<bool> {
        Ok(party::aliases(session.file())?
            .iter()
            .any(|(_, p)| p == pre))
    };
    let (said, mut fields) = match event.ilk() {
        "dip" | "drt" => {
            let delegator = match event.ilk() {
                "dip" => event
                    .ked
                    .get("di")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                _ => state(session, event.pre())
                    .ok()
                    .and_then(|s| s["delegator"].as_str().map(str::to_string)),
            };
            let Some(delegator) = delegator.filter(|d| own(d).unwrap_or(false)) else {
                return Ok(false);
            };
            let sn = u64::try_from(event.sn()?).unwrap_or(u64::MAX);
            let fields = json!({
                "pre": event.pre(), "sn": sn, "said": event.said(), "type": event.ilk(),
                "delegator": delegator, "message": given(stream), "host": host,
            });
            (event.said().to_string(), fields)
        }
        "exn" if event.ked.get("r").and_then(Value::as_str) == Some("/delegate/request") => {
            let delegator = event.ked["a"]["delpre"].as_str().unwrap_or_default();
            let said = event.ked["e"]["evt"]["d"].as_str().unwrap_or_default();
            if said.is_empty() || !own(delegator)? {
                return Ok(false);
            }
            (said.to_string(), json!({ "notice_from": event.pre() }))
        }
        _ => return Ok(false),
    };
    if let Some(held) = session.get(REQUESTS, &said)? {
        if let Ok(Value::Object(held)) = serde_json::from_slice::<Value>(&held) {
            for (name, value) in held {
                fields
                    .as_object_mut()
                    .map(|f| f.entry(name).or_insert(value));
            }
        }
    }
    session.put(REQUESTS, &said, &fields.to_string());
    Ok(true)
}

/// Signs a forwarding message as the proxy, under its latest establishment event.
fn sign_forward(session: &Session, proxy: &str, mut forward: Message) -> Result<Message> {
    let signed = crate::id::endorse(session, proxy, &given(&forward.event.raw))?;
    let Some(signed) = Message::parse_bytes(&bytes_of(&signed)?)?
        .into_iter()
        .next()
    else {
        return fail("the signed forwarding message holds no message");
    };
    forward.endorsements = signed.endorsements;
    Ok(forward)
}

/// Sends a request for approval to the delegator as keripy does: a `/delegate/request` notice
/// and the event with its witnesses' receipts, signed by the proxy and wrapped for each host
/// that keeps the delegator's mailbox, or for one of its witnesses; as they are to an endpoint
/// of the delegator's own. The proxy's log goes first to a host that forwards, which checks
/// the proxy's signature. Gives the hosts that took both.
pub fn send_request(session: &mut Session, record: &Value, proxy: &str) -> Result<Value> {
    let delegator = plain(&record["delegator"]);
    let event_stream = bytes_of(&record["message"])?;
    let Some(event) = Message::parse_bytes(&event_stream)?.into_iter().next() else {
        return fail("the delegated event kept is unreadable");
    };
    let now = openkeri_net::now();
    let exn = party::call(
        "routed.exchange",
        json!({
            "sender": proxy, "dt": now, "route": "/delegate/request",
            "a": { "delpre": delegator },
            "embeds": { "evt": Value::Object(event.event.ked.clone()) },
        }),
    )?;
    let signed = crate::id::endorse(session, proxy, &exn["message"])?;
    let Some(notice) = Message::parse_bytes(&bytes_of(&signed)?)?
        .into_iter()
        .next()
    else {
        return fail("the signed request holds no message");
    };
    let reach = session.call("party.reach", json!({ "pre": delegator }))?;
    let (hosts, one_is_enough) = match (reach.get("each"), reach.get("one_of")) {
        (Some(Value::Array(each)), _) => (each.clone(), false),
        (_, Some(Value::Array(witnesses))) => (witnesses.clone(), true),
        _ => {
            return fail(format!(
                "no endpoint, mailbox or witness of the delegator {delegator} is known: \
                 resolve its introduction first"
            ))
        }
    };
    let proxy_log = held_log(session, proxy)?;
    let mut took = Vec::new();
    let mut why = None;
    for host in hosts {
        let eid = plain(&host["eid"]);
        let urls: Vec<String> = host["urls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|u| u.as_str().map(str::to_string))
            .collect();
        let Some(url) = ["https://", "http://"]
            .iter()
            .find_map(|s| urls.iter().find(|u| u.starts_with(s)).cloned())
        else {
            continue;
        };
        let forward = host["forward"] == true || one_is_enough;
        let messages = match forward {
            true => {
                let _ = net::publish(&url, &proxy_log);
                let mut wrapped = Vec::new();
                for message in [&notice, &event] {
                    let forwarding = openkeri::mailbox::forwarding(
                        proxy, &now, &delegator, "delegate", message,
                    )?;
                    wrapped.push(sign_forward(session, proxy, forwarding)?);
                }
                wrapped
            }
            false => vec![notice.clone(), event.clone()],
        };
        let mut all = true;
        for message in &messages {
            match net::post(&url, message, &eid) {
                Ok(status) if status < 300 => {}
                Ok(status) => {
                    all = false;
                    why = Some(format!("{eid} answered {status}"));
                }
                Err(e) => {
                    all = false;
                    why = Some(format!("{eid}: {}", e.0));
                }
            }
        }
        if all {
            took.push(eid);
            if one_is_enough {
                break;
            }
        }
    }
    if took.is_empty() {
        return fail(format!(
            "no host took the request: {}",
            why.unwrap_or_else(|| "no URL over http is known".into())
        ));
    }
    Ok(json!(took))
}

fn list(c: List, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let delegator = match &c.name {
        Some(name) => Some(own_pre(&session, name)?),
        None => None,
    };
    let requests: Vec<Value> = session
        .file()
        .range(REQUESTS, &[])?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<Value>(&v).ok())
        .filter(|r| r.get("message").is_some())
        .filter(|r| {
            delegator
                .as_ref()
                .is_none_or(|d| r["delegator"] == d.as_str())
        })
        .map(|r| {
            json!({
                "said": r["said"], "pre": r["pre"], "sn": r["sn"], "type": r["type"],
                "delegator": r["delegator"], "host": r["host"],
                "notice_from": r.get("notice_from").cloned().unwrap_or(Value::Null),
            })
        })
        .collect();
    let mut answer = Map::new();
    answer.insert("requests".into(), Value::Array(requests));
    print(global.json, answer, |a| {
        let requests = a["requests"].as_array().cloned().unwrap_or_default();
        if requests.is_empty() {
            return "no request for approval has come\n".into();
        }
        requests
            .iter()
            .map(|r| {
                format!(
                    "{}  {} sn {} of {}\n  for {}{}\n  next: openkeri delegation approve <delegator> {}\n",
                    plain(&r["said"]),
                    plain(&r["type"]),
                    plain(&r["sn"]),
                    plain(&r["pre"]),
                    plain(&r["delegator"]),
                    match r["notice_from"].is_null() {
                        true => String::new(),
                        false => format!(", sent by {}", plain(&r["notice_from"])),
                    },
                    plain(&r["said"]),
                )
            })
            .collect()
    });
    Ok(())
}
