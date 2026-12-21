//! `openkeri exchange`: the credential exchange (IPEX). Each command makes one message of it,
//! signs it as one of the controller's identifiers, and sends it to the other party's mailbox;
//! what the other party sends back arrives with `openkeri mailbox read`.
//!
//! | step | from | answers |
//! |---|---|---|
//! | `apply` | the one who wants a credential | - |
//! | `offer` | the one who holds it | `apply`, or nothing |
//! | `agree` | the one who wants it | `offer` |
//! | `grant` | the one who holds it | `agree`, or nothing |
//! | `admit` | the one who wants it | `grant` |
//! | `spurn` | either | `apply`, `offer`, `agree`, `grant` |
//!
//! The messages are keripy's, version 1 by default. A grant embeds the credential with its
//! attachments, and, for a credential of a registry as keripy keeps it, the registry event that
//! issued it and the key event that anchors that, each with its attachments, as `kli ipex
//! grant` does. Before the grant go the issuer's log and the credential's registry, so that
//! the other party can verify what it is given.
//!
//! The library takes the message of a grant, not the parts it embeds; `mailbox read` takes
//! each part as well, with the attachments the grant carries for it.
//!
//! Two kinds of credential are not granted, as the exchange would show more than it should:
//! a copy of a set, whose proof the exchange has no place for, and a credential of a
//! blindable registry, whose blocks would pass through the other party's mailbox host.

use clap::{Args, Subcommand};
use openkeri::acdc::{Credential, Signed};
use openkeri::event::{Event, Format, Message, Pathed};
use openkeri::ipex::{self, Envelope, Issuance};
use openkeri::said::Kind;
use serde_json::{json, Map, Value};

use crate::credential::{credentials_in, record, records};
use crate::deliver::deliver;
use crate::id::{alias_of, endorse, own_pre, resolve};
use crate::keeper::{open_to_read, open_with_keys};
use crate::log::{bytes_of, given};
use crate::out::{lines, plain, print};
use crate::party::{Session, CREDENTIAL, EXCHANGE};
use crate::{fail, Global, Result};

/// The topic keripy sends the exchange under.
const TOPIC: &str = "credential";

#[derive(Subcommand)]
pub enum Exchange {
    /// Ask another party for a credential of a schema, from one of the controller's
    /// identifiers.
    Apply(Apply),
    /// Offer a credential held, answering an apply or starting an exchange.
    Offer(Offer),
    /// Agree to an offer that arrived. Signing it commits the identifier to the offer's rules.
    Agree(Answer),
    /// Give a credential held, with proof of its issuance, answering an agree or starting an
    /// exchange.
    Grant(Grant),
    /// Admit a grant that arrived, once the credential in it verifies, and hold the credential.
    Admit(Answer),
    /// Refuse a message that arrived. It ends the exchange.
    Spurn(Answer),
    /// The messages of the exchange sent and received, and whose turn each leaves.
    List,
    /// One message, and the thread it belongs to.
    Show(Show),
}

#[derive(Args)]
pub struct Common {
    /// A note for the other party (keripy's `m`).
    #[arg(long, default_value = "")]
    note: String,
    /// The version of the messages: 1, as keripy sends them, or 2. An answer takes the version
    /// of what it answers.
    #[arg(long, value_parser = ["1", "2"], default_value = "1")]
    version: String,
}

#[derive(Args)]
pub struct Apply {
    /// The controller's identifier that asks.
    id: String,
    /// Who is asked, by alias or prefix.
    #[arg(long)]
    to: String,
    /// The schema of the credential wanted, by its digest.
    #[arg(long)]
    schema: String,
    /// The attributes wanted, as JSON: values to match, or lists of labels.
    #[arg(long)]
    attributes: Option<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
pub struct Offer {
    /// The controller's identifier that offers.
    id: String,
    /// The credential offered, by its digest.
    credential: String,
    /// Who it is offered to; the credential's recipient where it is left out.
    #[arg(long)]
    to: Option<String>,
    /// The apply this answers, by its digest.
    #[arg(long)]
    answers: Option<String>,
    /// Offer the credential's metadata form: its schema, edges and rules, no attributes, and a
    /// digest of its own, so that the offer is no point of correlation with the credential.
    #[arg(long)]
    metadata: bool,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
pub struct Grant {
    /// The controller's identifier that gives the credential.
    id: String,
    /// The credential given, by its digest.
    credential: String,
    /// Who it is given to; the credential's recipient where it is left out.
    #[arg(long)]
    to: Option<String>,
    /// The agree this answers, by its digest.
    #[arg(long)]
    answers: Option<String>,
    #[command(flatten)]
    common: Common,
}

#[derive(Args)]
pub struct Answer {
    /// The controller's identifier that answers.
    id: String,
    /// The message answered, by its digest.
    said: String,
    /// A note for the other party (keripy's `m`).
    #[arg(long, default_value = "")]
    note: String,
}

#[derive(Args)]
pub struct Show {
    /// The message, by its digest.
    said: String,
}

pub fn run(command: Exchange, global: &Global) -> Result<()> {
    match command {
        Exchange::Apply(c) => apply(c, global),
        Exchange::Offer(c) => offer(c, global),
        Exchange::Agree(c) => answer(c, "agree", global),
        Exchange::Grant(c) => grant(c, global),
        Exchange::Admit(c) => admit(c, global),
        Exchange::Spurn(c) => answer(c, "spurn", global),
        Exchange::List => list(global),
        Exchange::Show(c) => show(c, global),
    }
}

// ---- the messages ----

/// The step a message is, from its route.
fn step_of(event: &Event) -> Option<&'static str> {
    let route = event.ked.get("r").and_then(Value::as_str)?;
    ipex::Step::of_route(route).map(|s| s.route().trim_start_matches("/ipex/"))
}

/// Who a message of the exchange goes to: its recipient (`rp` in version 1, `ri` in version
/// 2), or, as keripy 1.3.6 leaves `rp` empty, the identifier its attributes name.
fn recipient_of(event: &Event) -> String {
    [
        event.ked.get("rp"),
        event.ked.get("ri"),
        event.ked.get("a").and_then(|a| a.get("i")),
    ]
    .into_iter()
    .flatten()
    .filter_map(Value::as_str)
    .find(|s| !s.is_empty())
    .unwrap_or_default()
    .to_string()
}

fn version_of(event: &Event) -> u8 {
    match event.ked.get("v").and_then(Value::as_str) {
        Some(v) if v.starts_with("KERI10") => 1,
        _ => 2,
    }
}

fn format(version: &str) -> Format {
    match version {
        "2" => Format::v2(Kind::Json),
        _ => Format::V1,
    }
}

/// What the controller keeps of a message of the exchange, sent or received.
fn kept(event: &Event, sent: bool) -> Value {
    let credential = ipex::credential(event)
        .ok()
        .map(|(c, _)| c.said().to_string());
    json!({
        "said": event.said(), "step": step_of(event), "from": event.ked.get("i"),
        "to": recipient_of(event), "answers": event.ked.get("p"),
        "dt": event.ked.get("dt"), "credential": credential, "sent": sent,
        "event": given(&event.raw),
    })
}

fn event_of(kept: &Value) -> Result<Event> {
    Event::from_bytes(Kind::Json, &bytes_of(&kept["event"])?)
}

/// Notes the messages of the exchange in a delivery from a mailbox, and takes each part a
/// grant embeds, with the attachments the grant carries for it: the key event, the registry
/// event, then the credential. The messages themselves are taken by the caller.
pub fn note(session: &mut Session, stream: &[u8]) -> Result<()> {
    let Ok(messages) = Message::parse_bytes(stream) else {
        return Ok(());
    };
    for message in messages {
        if !matches!(message.event.ilk(), "exn" | "xip") || step_of(&message.event).is_none() {
            continue;
        }
        if step_of(&message.event) == Some("grant") {
            take_parts(session, &message)?;
        }
        let said = message.event.said().to_string();
        if record(session, EXCHANGE, &said)?.is_none() {
            session.put(EXCHANGE, &said, &kept(&message.event, false).to_string());
        }
    }
    Ok(())
}

fn take_parts(session: &Session, grant: &Message) -> Result<()> {
    for label in ["anc", "iss", "acdc"] {
        let Some((_, path)) = openkeri::routed::embedded(&grant.event, label) else {
            continue;
        };
        let Some(pathed) = grant.pathed.iter().find(|p| p.path == path) else {
            continue;
        };
        let part = pathed.message(&grant.event)?;
        // A part the controller holds already, or cannot check yet, is no reason to refuse
        // the delivery: `exchange admit` verifies the credential before it admits.
        let _ = session.call(
            "party.take",
            json!({ "stream": given(&part.encode_bytes()?) }),
        );
    }
    Ok(())
}

/// The message answered, held and addressed to `pre`, and not answered yet.
fn answered_message(session: &Session, pre: &str, said: &str) -> Result<(Value, Event)> {
    let Some(prior) = record(session, EXCHANGE, said)? else {
        return fail(format!(
            "no message {said} of the exchange is held: read the mailbox first (openkeri mailbox read)"
        ));
    };
    if prior["to"] != pre && prior["from"] != pre {
        return fail(format!(
            "the message {said} is not to or from this identifier"
        ));
    }
    let state = session.call("party.ipex", json!({ "said": said }))?;
    if state["answered"] == true {
        return fail(format!("the message {said} is answered already"));
    }
    Ok((prior.clone(), event_of(&prior)?))
}

/// Signs a message of the exchange as `pre`, takes it into the controller's own exchange, and
/// sends it to `to`, after `before`. Gives the hosts that took it.
fn send(
    session: &mut Session,
    pre: &str,
    to: &str,
    event: &Event,
    pathed: Vec<Pathed>,
    before: Vec<Message>,
) -> Result<(Vec<String>, Vec<u8>)> {
    let signed = endorse(session, pre, &given(&event.raw))?;
    let Some(mut message) = Message::parse_bytes(&bytes_of(&signed)?)?
        .into_iter()
        .next()
    else {
        return fail("the signed message holds no message");
    };
    message.pathed = pathed;
    let bytes = message.encode_bytes()?;
    let taken = session.call(
        "party.take",
        json!({ "stream": given(&bytes), "local": true }),
    )?;
    if let Some(refused) = taken["refused"].as_array().and_then(|r| r.first()) {
        return fail(format!(
            "the message is not one of the exchange: {}",
            plain(&refused["reason"])
        ));
    }
    let mut all = before;
    all.push(message);
    let hosts = deliver(session, pre, to, TOPIC, &all)?;
    session.put(EXCHANGE, event.said(), &kept(event, true).to_string());
    Ok((hosts, bytes))
}

fn sent(
    session: Session,
    global: &Global,
    step: &str,
    event: &Event,
    to: &str,
    hosts: Vec<String>,
    mut extra: Map<String, Value>,
) -> Result<()> {
    let to_name = alias_of(session.file(), to)?.unwrap_or(to.to_string());
    session.commit()?;
    extra.insert("step".into(), json!(step));
    extra.insert("said".into(), json!(event.said()));
    extra.insert("to".into(), json!(to));
    extra.insert("hosts".into(), json!(hosts));
    print(global.json, extra, |a| {
        let mut rows = vec![
            (
                "sent",
                format!("{} {}", plain(&a["step"]), plain(&a["said"])),
            ),
            ("to", to_name.clone()),
        ];
        if a.get("credential").is_some_and(Value::is_string) {
            rows.push(("credential", plain(&a["credential"])));
        }
        if let Some(ok) = a.get("verified") {
            rows.push(("verified", plain(ok)));
        }
        for host in a["hosts"].as_array().into_iter().flatten() {
            rows.push(("given to", plain(host)));
        }
        lines(&rows)
    });
    Ok(())
}

fn envelope<'a>(
    from: &'a str,
    to: &'a str,
    dt: &'a str,
    note: &'a str,
    format: Format,
) -> Envelope<'a> {
    Envelope {
        from,
        to,
        dt,
        note,
        format,
        nonce: "",
    }
}

fn nonce() -> Result<String> {
    Ok(plain(&crate::party::call("salt.new", json!({}))?["salt"]))
}

/// An envelope that starts an exchange: in version 2, its exchange inception takes a nonce.
fn starting<'a>(
    from: &'a str,
    to: &'a str,
    dt: &'a str,
    common: &'a Common,
    nonce: &'a str,
) -> Envelope<'a> {
    Envelope {
        nonce,
        ..envelope(from, to, dt, &common.note, format(&common.version))
    }
}

fn apply(c: Apply, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = own_pre(&session, &c.id)?;
    let to = resolve(session.file(), &c.to)?;
    let attributes = match &c.attributes {
        Some(text) => serde_json::from_str(text)
            .map_err(|e| crate::Error(format!("--attributes is not JSON: {e}")))?,
        None => json!({}),
    };
    let (dt, nonce) = (openkeri_net::now(), nonce()?);
    let event = ipex::apply(
        &starting(&pre, &to, &dt, &c.common, &nonce),
        json!(c.schema),
        attributes,
    )?;
    let (hosts, _) = send(&mut session, &pre, &to, &event, vec![], vec![])?;
    let mut extra = Map::new();
    extra.insert("schema".into(), json!(c.schema));
    sent(session, global, "apply", &event, &to, hosts, extra)
}

/// A credential the controller holds, as it was signed or taken, with its record.
fn held(session: &Session, said: &str) -> Result<(Value, Signed)> {
    let Some(kept) = record(session, CREDENTIAL, said)? else {
        return fail(format!("no credential {said} is held"));
    };
    if kept["set"].is_object() {
        return fail(format!(
            "the credential {said} is a copy of a set, and is shown with its proof, which the exchange has no place for: give it with 'openkeri credential export'"
        ));
    }
    let Some(signed) = credentials_in(&bytes_of(&kept["signed"])?)?
        .into_iter()
        .next()
    else {
        return fail(format!("the credential {said} is kept with no message"));
    };
    Ok((kept, signed))
}

/// Who a credential goes to: the one named, or its recipient.
fn going_to(session: &Session, to: Option<&str>, credential: &Credential) -> Result<String> {
    match (to, credential.recipient()) {
        (Some(to), _) => resolve(session.file(), to),
        (None, Some(recipient)) => Ok(recipient.to_string()),
        (None, None) => fail("the credential names no recipient: say who it goes to with --to"),
    }
}

fn offer(c: Offer, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = own_pre(&session, &c.id)?;
    let (_, signed) = held(&session, &c.credential)?;
    let shown = match c.metadata {
        true => signed.credential.metadata(true)?,
        false => signed.credential.clone(),
    };
    let dt = openkeri_net::now();
    let nonce = nonce()?;
    let (event, to) = match &c.answers {
        Some(said) => {
            let (prior, apply) = answered_message(&session, &pre, said)?;
            let to = plain(&prior["from"]);
            let format = format(&version_of(&apply).to_string());
            let envelope = envelope(&pre, &to, &dt, &c.common.note, format);
            (ipex::offer(&envelope, &shown, Some(&apply))?, to)
        }
        None => {
            let to = going_to(&session, c.to.as_deref(), &signed.credential)?;
            let envelope = starting(&pre, &to, &dt, &c.common, &nonce);
            (ipex::offer(&envelope, &shown, None)?, to)
        }
    };
    let (hosts, _) = send(&mut session, &pre, &to, &event, vec![], vec![])?;
    let mut extra = Map::new();
    extra.insert("credential".into(), json!(shown.said()));
    extra.insert("metadata".into(), json!(c.metadata));
    sent(session, global, "offer", &event, &to, hosts, extra)
}

/// The messages of a stream, as the controller holds them.
fn messages(session: &Session, args: Value) -> Result<Vec<Message>> {
    Message::parse_bytes(&bytes_of(&session.call("party.log", args)?["stream"])?)
}

fn grant(c: Grant, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = own_pre(&session, &c.id)?;
    let (kept, signed) = held(&session, &c.credential)?;
    let credential = &signed.credential;
    let issuer = credential.issuer().to_string();
    // What the other party needs to verify the credential: the issuer's log and the
    // credential's registry, sent first.
    let mut before = messages(&session, json!({ "pre": issuer }))?;
    let mut issuance = Issuance::default();
    let mut pathed = vec![Pathed::of("-e-acdc", &signed.message)];
    if let Some(rd) = kept["registry"].as_str() {
        let registry = messages(
            &session,
            json!({ "registry": rd, "credential": c.credential }),
        )?;
        if registry.iter().any(|m| !m.blinded.is_empty()) {
            return fail(format!(
                "the credential {} is stated in a blindable registry, and the blocks that open its state would pass through the other party's mailbox host, which would learn the state: give it with 'openkeri credential export'",
                c.credential
            ));
        }
        // A registry as keripy keeps it: the grant embeds the event that issued the
        // credential and the key event that anchors it, as `kli ipex grant` does.
        let iss = registry.iter().rev().find(|m| {
            matches!(m.event.ilk(), "iss" | "bis")
                && m.event.ked.get("i").and_then(Value::as_str) == Some(c.credential.as_str())
        });
        if let Some(iss) = iss {
            if let Some((at, _)) = &iss.seal_source {
                let anc = before
                    .iter()
                    .find(|m| m.event.sn().is_ok_and(|sn| sn == *at));
                if let Some(anc) = anc {
                    issuance.anc = Some(anc.event.ked.clone());
                    pathed.push(Pathed::of("-e-anc", anc));
                }
            }
            issuance.iss = Some(iss.event.ked.clone());
            pathed.insert(1, Pathed::of("-e-iss", iss));
        }
        before.extend(registry);
    }
    let dt = openkeri_net::now();
    let nonce = nonce()?;
    let (event, to) = match &c.answers {
        Some(said) => {
            let (prior, agree) = answered_message(&session, &pre, said)?;
            let to = plain(&prior["from"]);
            let format = format(&version_of(&agree).to_string());
            let envelope = envelope(&pre, &to, &dt, &c.common.note, format);
            (
                ipex::grant(&envelope, credential, &issuance, Some(&agree))?,
                to,
            )
        }
        None => {
            let to = going_to(&session, c.to.as_deref(), credential)?;
            let envelope = starting(&pre, &to, &dt, &c.common, &nonce);
            (ipex::grant(&envelope, credential, &issuance, None)?, to)
        }
    };
    if version_of(&event) != 1 {
        // Version 2 has no block `e`: the parts go among the attributes.
        for p in &mut pathed {
            p.path = p.path.replace("-e-", "-a-");
        }
    }
    let (hosts, _) = send(&mut session, &pre, &to, &event, pathed, before)?;
    let mut extra = Map::new();
    extra.insert("credential".into(), json!(c.credential));
    sent(session, global, "grant", &event, &to, hosts, extra)
}

fn answer(c: Answer, step: &str, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = own_pre(&session, &c.id)?;
    let (prior, event) = answered_message(&session, &pre, &c.said)?;
    let to = match prior["from"] == pre.as_str() {
        true => plain(&prior["to"]),
        false => plain(&prior["from"]),
    };
    let dt = openkeri_net::now();
    let format = format(&version_of(&event).to_string());
    let envelope = envelope(&pre, &to, &dt, &c.note, format);
    let made = match step {
        "agree" => ipex::agree(&envelope, &event)?,
        "admit" => ipex::admit(&envelope, &event)?,
        _ => ipex::spurn(&envelope, &event)?,
    };
    let (hosts, _) = send(&mut session, &pre, &to, &made, vec![], vec![])?;
    let mut extra = Map::new();
    extra.insert("answers".into(), json!(c.said));
    sent(session, global, step, &made, &to, hosts, extra)
}

fn admit(c: Answer, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = own_pre(&session, &c.id)?;
    let (prior, grant) = answered_message(&session, &pre, &c.said)?;
    if prior["step"] != "grant" {
        return fail(format!("the message {} is not a grant", c.said));
    }
    let report = session.call("party.admit", json!({ "grant": c.said }))?["report"].clone();
    if report["ok"] != true {
        let problems: Vec<String> = report["problems"]
            .as_array()
            .into_iter()
            .flatten()
            .map(plain)
            .collect();
        return fail(format!(
            "the credential granted does not verify, so it is not admitted: {}; refuse it with 'openkeri exchange spurn {} {}'",
            problems.join("; "),
            c.id,
            c.said
        ));
    }
    // Hold the credential, as `credential import` does.
    let (credential, _) = ipex::credential(&grant)?;
    let said = credential.said().to_string();
    if record(&session, CREDENTIAL, &said)?.is_none() {
        let kept = json!({
            "said": said, "issuer": credential.issuer(), "registry": credential.registry(),
            "schema": credential.schema(), "recipient": credential.recipient(),
            "issued": false, "signed": given(&Signed::new(credential.clone()).encode()?),
        });
        session.put(CREDENTIAL, &said, &kept.to_string());
    }
    let to = plain(&prior["from"]);
    let dt = openkeri_net::now();
    let format = format(&version_of(&grant).to_string());
    let made = ipex::admit(&envelope(&pre, &to, &dt, &c.note, format), &grant)?;
    let (hosts, _) = send(&mut session, &pre, &to, &made, vec![], vec![])?;
    let mut extra = Map::new();
    extra.insert("answers".into(), json!(c.said));
    extra.insert("credential".into(), json!(said));
    extra.insert("verified".into(), json!(true));
    sent(session, global, "admit", &made, &to, hosts, extra)
}

// ---- what is held ----

/// What each step may be answered with.
fn answers_to(step: &str) -> &'static [&'static str] {
    match step {
        "apply" => &["offer", "spurn"],
        "offer" => &["agree", "spurn"],
        "agree" => &["grant", "spurn"],
        "grant" => &["admit", "spurn"],
        _ => &[],
    }
}

/// Whose turn a message leaves: done, answered, the controller's (with the commands that
/// answer it), or the other party's.
fn turn(session: &Session, m: &Value) -> Result<(String, Vec<String>)> {
    let said = plain(&m["said"]);
    let step = plain(&m["step"]);
    let answers = answers_to(&step);
    if answers.is_empty() {
        return Ok(("done".into(), vec![]));
    }
    let state = session.call("party.ipex", json!({ "said": said }))?;
    if state["step"].is_null() {
        return Ok(("not taken: its sender's log is not held".into(), vec![]));
    }
    if state["answered"] == true {
        return Ok(("answered".into(), vec![]));
    }
    let to = plain(&m["to"]);
    let own: Vec<String> = crate::party::aliases(session.file())?
        .into_iter()
        .map(|(_, pre)| pre)
        .collect();
    if m["sent"] != true && own.contains(&to) {
        let name = alias_of(session.file(), &to)?.unwrap_or(to);
        let next = answers
            .iter()
            .map(|a| match *a {
                "offer" | "grant" => {
                    format!("openkeri exchange {a} {name} <credential> --answers {said}")
                }
                _ => format!("openkeri exchange {a} {name} {said}"),
            })
            .collect();
        return Ok(("yours".into(), next));
    }
    Ok(("theirs".into(), vec![]))
}

/// The messages of the exchange held, oldest first, each with whose turn it leaves.
pub fn held_messages(session: &Session) -> Result<Vec<Value>> {
    let mut all: Vec<Value> = records(session, EXCHANGE)?
        .into_iter()
        .map(|(_, m)| m)
        .collect();
    all.sort_by_key(|m| plain(&m["dt"]));
    for m in &mut all {
        let (turn, next) = turn(session, m)?;
        m["turn"] = json!(turn);
        m["next"] = json!(next);
        if let Some(map) = m.as_object_mut() {
            map.remove("event");
        }
    }
    Ok(all)
}

fn name(session: &Session, pre: &Value) -> String {
    let pre = plain(pre);
    alias_of(session.file(), &pre).ok().flatten().unwrap_or(pre)
}

fn list(global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let all = held_messages(&session)?;
    let rows: Vec<String> = all
        .iter()
        .map(|m| {
            format!(
                "{}  {:<5}  {} -> {}  {}\n",
                plain(&m["said"]),
                plain(&m["step"]),
                name(&session, &m["from"]),
                name(&session, &m["to"]),
                plain(&m["turn"])
            )
        })
        .collect();
    let mut answer = Map::new();
    answer.insert("messages".into(), Value::Array(all));
    print(global.json, answer, |_| match rows.is_empty() {
        true => "no messages of the exchange are held\n".into(),
        false => rows.concat(),
    });
    Ok(())
}

fn show(c: Show, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let Some(mut m) = held_messages(&session)?
        .into_iter()
        .find(|m| m["said"] == c.said.as_str())
    else {
        return fail(format!("no message {} of the exchange is held", c.said));
    };
    let state = session.call("party.ipex", json!({ "said": c.said }))?;
    m["thread"] = state["thread"].clone();
    let from = name(&session, &m["from"]);
    let to = name(&session, &m["to"]);
    let mut answer = Map::new();
    answer.insert("message".into(), m);
    print(global.json, answer, |a| {
        let m = &a["message"];
        let mut rows = vec![
            ("message", plain(&m["said"])),
            ("step", plain(&m["step"])),
            ("from", from.clone()),
            ("to", to.clone()),
            ("sent", plain(&m["dt"])),
        ];
        if m["answers"].as_str().is_some_and(|p| !p.is_empty()) {
            rows.push(("answers", plain(&m["answers"])));
        }
        if m["credential"].is_string() {
            rows.push(("credential", plain(&m["credential"])));
        }
        rows.push(("turn", plain(&m["turn"])));
        for next in m["next"].as_array().into_iter().flatten() {
            rows.push(("next", plain(next)));
        }
        for t in m["thread"].as_array().into_iter().flatten() {
            rows.push((
                "thread",
                format!("{} {}", plain(&t["type"]), plain(&t["said"])),
            ));
        }
        lines(&rows)
    });
    Ok(())
}
