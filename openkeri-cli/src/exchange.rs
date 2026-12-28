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
//! A credential of a blindable registry is granted without the blocks that open its state, as
//! they would pass through the other party's mailbox host. The grant carries instead the
//! registry's salt, sealed to the other party's current key, in its attribute `salt` (an
//! addition of openkeri's to keripy's grant): `admit` opens it with the keeper and reads the
//! state with it. With `--state-only`, or where no salt is held, the grant carries in `blind`
//! the nonce of the registry's latest update alone, sealed the same way: the other party reads
//! the state now and no later one. A copy of a set is not granted, as the exchange has no place
//! for its proof.
//!
//! A group of the controller's takes part as any identifier does. Its member signs each
//! message and proposes it to the other members, as keripy's `/multisig/exn`; they sign it
//! with `exchange join`. Once enough have signed, the member keripy elects sends it: the one
//! whose key signed at the lowest place.

use clap::{Args, Subcommand};
use openkeri::acdc::{Credential, Signed};
use openkeri::event::{Event, Format, Message, Pathed};
use openkeri::ipex::{self, Envelope, Issuance};
use openkeri::said::{Kind, Sad};
use openkeri::wipe;
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::credential::{credentials_in, record, records, registries, salt_of, trusted};
use crate::deliver::deliver;
use crate::id::{alias_of, endorse, own_pre, resolve};
use crate::keeper::{open_to_read, open_with_keys};
use crate::log::{bytes_of, given};
use crate::out::{lines, plain, print};
use crate::party::{Session, CREDENTIAL, EXCHANGE, GROUP_EXCHANGE};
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
    Admit(Admit),
    /// Refuse a message that arrived. It ends the exchange.
    Spurn(Answer),
    /// Sign, as the controller's member, a message another member of a group proposed; the
    /// signature that makes enough sends it.
    Join(Join),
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
    /// For a credential of a blindable registry, let the other party read its state now and no
    /// later one: the registry's salt, which opens every state to come, is not sent. A grant is
    /// made this way too where the salt is not held.
    #[arg(long)]
    state_only: bool,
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
pub struct Admit {
    #[command(flatten)]
    answer: Answer,
    /// An issuer you trust: its identifier, or its alias or contact name. The credential must
    /// lead back to it. Repeat it to trust several. Without it, no trusted root is checked.
    #[arg(long, value_name = "ISSUER")]
    trust: Vec<String>,
}

#[derive(Args)]
pub struct Join {
    /// The group, by alias or prefix.
    group: String,
    /// The message proposed, by its digest.
    said: String,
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
        Exchange::Join(c) => join(c, global),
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
        if message.event.ked.get("r").and_then(Value::as_str) == Some("/multisig/exn") {
            note_proposal(session, &message)?;
            continue;
        }
        if !matches!(message.event.ilk(), "exn" | "xip") || step_of(&message.event).is_none() {
            continue;
        }
        let said = message.event.said().to_string();
        if record(session, EXCHANGE, &said)?.is_none() {
            session.put(EXCHANGE, &said, &kept(&message.event, false).to_string());
        }
    }
    Ok(())
}

/// Keeps a message of the exchange another member proposes to a group, for `exchange join`.
fn note_proposal(session: &mut Session, message: &Message) -> Result<()> {
    let Ok((event, _)) = openkeri::group::proposed(&message.event) else {
        return Ok(());
    };
    let said = event.said().to_string();
    if step_of(&event).is_none() {
        return Ok(());
    }
    if let Some(mut kept) = record(session, GROUP_EXCHANGE, &said)? {
        // A group the controller has not joined: there is nothing to gather or send for it.
        if group_of(session, event.pre())?.is_none() {
            return Ok(());
        }
        // Another member's signature: where it makes enough, the message goes out.
        send_when_complete(session, &mut kept)?;
        session.put(GROUP_EXCHANGE, &said, &kept.to_string());
        return Ok(());
    }
    let mut kept = kept(&event, false);
    kept["gid"] = json!(event.pre());
    kept["member"] = json!(message.event.pre());
    kept["proposal"] = given(&message.encode_bytes()?);
    kept["joined"] = json!(false);
    session.put(GROUP_EXCHANGE, &said, &kept.to_string());
    Ok(())
}

/// The group of the controller's that `pre` is, where it is one.
fn group_of(session: &Session, pre: &str) -> Result<Option<Value>> {
    Ok(crate::party::groups(session.file())?
        .into_iter()
        .map(|(_, g)| g)
        .find(|g| g["pre"] == pre))
}

/// One of the controller's identifiers, or a group of theirs, by alias or prefix.
pub fn party_pre(session: &Session, name: &str) -> Result<String> {
    let pre = resolve(session.file(), name)?;
    match group_of(session, &pre)? {
        Some(_) => Ok(pre),
        None => own_pre(session, name),
    }
}

/// The identifier whose keys sign for `pre`: itself, or the member of a group.
pub fn signer_for(session: &Session, pre: &str) -> Result<String> {
    Ok(match group_of(session, pre)? {
        Some(group) => plain(&group["member"]),
        None => pre.to_string(),
    })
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
/// sends it to `to`, after `before`. A group's member proposes it to the other members
/// instead, and it goes out once enough have signed. Gives what to report: the hosts that
/// took it, and for a group, the members told and whether it waits for them.
fn send(
    session: &mut Session,
    pre: &str,
    to: &str,
    event: &Event,
    pathed: Vec<Pathed>,
    before: Vec<Message>,
) -> Result<Map<String, Value>> {
    if let Some(group) = group_of(session, pre)? {
        return propose(session, &group, event, pathed, before);
    }
    let signed = endorse(session, pre, &given(&event.raw))?;
    let Some(message) = Message::parse_bytes(&bytes_of(&signed)?)?
        .into_iter()
        .next()
    else {
        return fail("the signed message holds no message");
    };
    let hosts = send_signed(session, pre, to, message, pathed, before)?;
    session.put(EXCHANGE, event.said(), &kept(event, true).to_string());
    let mut answer = Map::new();
    answer.insert("hosts".into(), json!(hosts));
    Ok(answer)
}

/// Takes a signed message of the exchange into the controller's own exchange, and sends it to
/// `to` from `sender`, after `before`. Gives the hosts that took it.
fn send_signed(
    session: &mut Session,
    sender: &str,
    to: &str,
    mut message: Message,
    pathed: Vec<Pathed>,
    before: Vec<Message>,
) -> Result<Vec<String>> {
    message.pathed = pathed;
    let bytes = message.encode_bytes()?;
    let taken = session.call(
        "party.take",
        json!({ "stream": given(&bytes), "local": true }),
    )?;
    // The message itself must be taken. A part it embeds may not be: a grant that a keripy
    // member of a group started comes without the credential's registry, and the controller may
    // not hold it. The party it goes to verifies the credential, as in every grant.
    let refused = taken["refused"].as_array().into_iter().flatten();
    if let Some(refused) = refused.into_iter().find(|r| r["part_of"].is_null()) {
        return fail(format!(
            "the message is not one of the exchange: {}",
            plain(&refused["reason"])
        ));
    }
    let mut all = before;
    all.push(message);
    deliver(session, sender, to, TOPIC, &all)
}

/// Signs a message of a group's as its member, and proposes it to the other members, with
/// `before`, what verifies it. Once enough have signed, it goes out from the member that keripy
/// elects (see `send_when_complete`).
fn propose(
    session: &mut Session,
    group: &Value,
    event: &Event,
    parts: Vec<Pathed>,
    before: Vec<Message>,
) -> Result<Map<String, Value>> {
    let (gid, member) = (plain(&group["pre"]), plain(&group["member"]));
    let mut members = texts(&group["smids"]);
    for m in texts(&group["rmids"]) {
        if !members.contains(&m) {
            members.push(m);
        }
    }
    let (proposal, _) = crate::group::propose_exchange(session, &member, &gid, event, &parts)?;
    // The other members get what verifies the message before it, as the other party will.
    let mut coordination = before;
    coordination.push(proposal.clone());
    let told = crate::group::send_to_members(session, &member, &members, &coordination);
    let mut kept_proposal = match record(session, GROUP_EXCHANGE, event.said())? {
        Some(held) => held,
        None => {
            let mut fresh = kept(event, false);
            fresh["gid"] = json!(gid);
            fresh["member"] = json!(member);
            fresh["proposal"] = given(&proposal.encode_bytes()?);
            fresh
        }
    };
    kept_proposal["joined"] = json!(true);
    let hosts = send_when_complete(session, &mut kept_proposal)?;
    session.put(GROUP_EXCHANGE, event.said(), &kept_proposal.to_string());
    let mut answer = Map::new();
    answer.insert("group".into(), json!(gid));
    answer.insert("members".into(), told);
    answer.insert("waiting".into(), json!(kept_proposal["complete"] != true));
    answer.insert("lead".into(), json!(hosts.is_some()));
    answer.insert("hosts".into(), json!(hosts.unwrap_or_default()));
    Ok(answer)
}

/// The parts a group's message embeds, with their attachments, from the coordination message
/// kept: within the place the message sits.
fn parts_of(proposed: &Value) -> Result<Vec<Pathed>> {
    let Some(proposal) = Message::parse_bytes(&bytes_of(&proposed["proposal"])?)?
        .into_iter()
        .next()
    else {
        return fail("the proposal kept holds no message");
    };
    let (_, root) = openkeri::group::proposed(&proposal.event)?;
    Ok(proposal
        .pathed
        .iter()
        .find(|p| p.path == root)
        .map(|p| p.pathed.clone())
        .unwrap_or_default())
}

/// Sends a group's message once enough members have signed it, where the controller's member
/// is the one to send it: as keripy elects it, the member whose key signed at the lowest place.
/// The member's next `mailbox read` sends it where the last signature comes from another.
/// Notes in the record that the message is complete, and gives the hosts that took it where
/// it went out from here.
fn send_when_complete(session: &mut Session, proposed: &mut Value) -> Result<Option<Vec<String>>> {
    if proposed["sent"] == true {
        return Ok(None);
    }
    let event = event_of(proposed)?;
    let gathered = session.call("party.gather", json!({ "event": given(&event.raw) }))?;
    if gathered["ready"] != true {
        return Ok(None);
    }
    proposed["complete"] = json!(true);
    let Some(complete) = Message::parse_bytes(&bytes_of(&gathered["complete"])?)?
        .into_iter()
        .next()
    else {
        return fail("the interface gave no message complete");
    };
    let gid = plain(&proposed["gid"]);
    let Some(group) = group_of(session, &gid)? else {
        return Ok(None);
    };
    let member = plain(&group["member"]);
    let lowest = complete
        .endorsements
        .iter()
        .flat_map(|e| &e.signatures)
        .map(|s| s.index as usize)
        .min();
    let keys = texts(&crate::id::state(session, &gid)?["keys"]);
    let own = texts(&crate::id::state(session, &member)?["keys"]);
    if !lowest
        .and_then(|i| keys.get(i))
        .is_some_and(|key| own.contains(key))
    {
        return Ok(None);
    }
    let mut before = messages(session, json!({ "pre": gid }))?;
    if step_of(&event) == Some("grant") {
        if let Ok((credential, _)) = ipex::credential(&event) {
            before.extend(backing(session, &credential)?);
        }
    }
    let to = plain(&proposed["to"]);
    let hosts = send_signed(session, &member, &to, complete, parts_of(proposed)?, before)?;
    proposed["sent"] = json!(true);
    session.put(EXCHANGE, event.said(), &kept(&event, true).to_string());
    Ok(Some(hosts))
}

fn texts(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

fn sent(
    session: Session,
    global: &Global,
    step: &str,
    event: &Event,
    to: &str,
    mut extra: Map<String, Value>,
) -> Result<()> {
    let to_name = alias_of(session.file(), to)?.unwrap_or(to.to_string());
    session.commit()?;
    extra.insert("step".into(), json!(step));
    extra.insert("said".into(), json!(event.said()));
    extra.insert("to".into(), json!(to));
    print(global.json, extra, |a| {
        // What a step leaves out reads as nothing.
        let a = &Value::Object(a.clone());
        let mut rows = vec![
            (
                match (a["waiting"] == true, a["lead"] == false) {
                    (true, _) => "proposed",
                    (false, true) => "signed",
                    (false, false) => "sent",
                },
                format!("{} {}", plain(&a["step"]), plain(&a["said"])),
            ),
            ("to", to_name.clone()),
        ];
        if a["waiting"] == true {
            rows.push((
                "waits for",
                "the other members' signatures: openkeri exchange join".into(),
            ));
        } else if a["lead"] == false {
            rows.push((
                "goes out",
                "from the member whose key signed first, at its next mailbox read".into(),
            ));
        }
        for (member, took) in a["members"].as_object().into_iter().flatten() {
            let said = match took.get("error") {
                Some(e) => format!("{member}: not reached: {}", plain(e)),
                None => format!("{member}: told"),
            };
            rows.push(("member", said));
        }
        if a["sealed_salt"] == true {
            rows.push((
                "registry",
                "blindable: its salt goes sealed to the recipient's key".into(),
            ));
        }
        if let Some(n) = a.get("disclosed") {
            rows.push(("disclosed", format!("{} blinded update(s)", plain(n))));
        }
        if a.get("credential").is_some_and(Value::is_string) {
            rows.push(("credential", plain(&a["credential"])));
        }
        if let Some(ok) = a.get("verified") {
            rows.push(("verified", plain(ok)));
        }
        if let Some(root) = a.get("trusted") {
            let through = match root.as_str() {
                Some(root) => root.to_string(),
                None => "no trusted root was checked".into(),
            };
            rows.push(("trusted", through));
        }
        if a["registry_held"] == false {
            rows.push((
                "not verified",
                "the credential's registry is not held here; the recipient verifies it".into(),
            ));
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
    let pre = party_pre(&session, &c.id)?;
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
    let mut extra = send(&mut session, &pre, &to, &event, vec![], vec![])?;
    extra.insert("schema".into(), json!(c.schema));
    sent(session, global, "apply", &event, &to, extra)
}

/// A credential the controller holds, as it was signed or taken, with its record.
pub(crate) fn held(session: &Session, said: &str) -> Result<(Value, Signed)> {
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
    let pre = party_pre(&session, &c.id)?;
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
    let mut extra = send(&mut session, &pre, &to, &event, vec![], vec![])?;
    extra.insert("credential".into(), json!(shown.said()));
    extra.insert("metadata".into(), json!(c.metadata));
    sent(session, global, "offer", &event, &to, extra)
}

/// The messages of a stream, as the controller holds them.
fn messages(session: &Session, args: Value) -> Result<Vec<Message>> {
    Message::parse_bytes(&bytes_of(&session.call("party.log", args)?["stream"])?)
}

fn grant(c: Grant, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = party_pre(&session, &c.id)?;
    let (kept, signed) = held(&session, &c.credential)?;
    let credential = &signed.credential;
    let issuer = credential.issuer().to_string();
    // What the other party needs to verify the credential: the issuer's log and the
    // credential's registry, sent first.
    let mut before = messages(&session, json!({ "pre": issuer }))?;
    let mut issuance = Issuance::default();
    let mut pathed = vec![Pathed::of("-e-acdc", &signed.message)];
    let dt = openkeri_net::now();
    let nonce = nonce()?;
    let (to, agree) = match &c.answers {
        Some(said) => {
            let (prior, agree) = answered_message(&session, &pre, said)?;
            (plain(&prior["from"]), Some(agree))
        }
        None => (going_to(&session, c.to.as_deref(), credential)?, None),
    };
    let mut attributes = Sad::new();
    let mut state_only = false;
    if let Some(rd) = kept["registry"].as_str() {
        let mut registry = messages(
            &session,
            json!({ "registry": rd, "credential": c.credential }),
        )?;
        if registry.iter().any(|m| !m.blinded.is_empty()) {
            // The blocks would show the state to the other party's mailbox host: they stay
            // here, and what opens them goes sealed to the other party's key: the salt, or the
            // nonce of the latest update alone.
            let latest = registry.iter().rev().find(|m| m.event.ilk() == "bup");
            let now = latest
                .and_then(|m| m.blinded.first())
                .map(|b| Zeroizing::new(b.u.clone()));
            for m in &mut registry {
                m.blinded.clear();
            }
            let salt = match c.state_only {
                true => None,
                false => registry_salt(&session, rd, &kept)?,
            };
            match (salt, now) {
                (Some(salt), _) => {
                    attributes.insert("salt".into(), json!(seal_to(&session, &to, &salt)?));
                }
                (None, Some(now)) => {
                    attributes.insert("blind".into(), json!(seal_to(&session, &to, &now)?));
                    state_only = true;
                }
                (None, None) => {
                    return fail(format!(
                        "the latest update of the registry {rd} is not opened here, so there is no state to show: take in the salt its issuer gave with 'openkeri credential salts', or a newer export"
                    ))
                }
            }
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
    let sealed = attributes.contains_key("salt");
    let event = match &agree {
        Some(agree) => {
            let format = format(&version_of(agree).to_string());
            let envelope = envelope(&pre, &to, &dt, &c.common.note, format);
            ipex::grant_with(&envelope, credential, &issuance, Some(agree), attributes)?
        }
        None => {
            let envelope = starting(&pre, &to, &dt, &c.common, &nonce);
            ipex::grant_with(&envelope, credential, &issuance, None, attributes)?
        }
    };
    if version_of(&event) != 1 {
        // Version 2 has no block `e`: the parts go among the attributes.
        for p in &mut pathed {
            p.path = p.path.replace("-e-", "-a-");
        }
    }
    let mut extra = send(&mut session, &pre, &to, &event, pathed, before)?;
    extra.insert("credential".into(), json!(c.credential));
    extra.insert("sealed_salt".into(), json!(sealed));
    extra.insert("state_only".into(), json!(state_only));
    sent(session, global, "grant", &event, &to, extra)
}

fn answer(c: Answer, step: &str, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let pre = party_pre(&session, &c.id)?;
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
    let mut extra = send(&mut session, &pre, &to, &made, vec![], vec![])?;
    extra.insert("answers".into(), json!(c.said));
    sent(session, global, step, &made, &to, extra)
}

fn admit(c: Admit, global: &Global) -> Result<()> {
    let Admit { answer: c, trust } = c;
    let mut session = open_with_keys(global)?;
    let trusted = trusted(&session, &trust)?;
    let pre = party_pre(&session, &c.id)?;
    let (prior, grant) = answered_message(&session, &pre, &c.said)?;
    if prior["step"] != "grant" {
        return fail(format!("the message {} is not a grant", c.said));
    }
    // A credential of a blindable registry comes with the registry's salt sealed to this
    // identifier's key: it opens the updates taken without their blocks.
    let (credential, _) = ipex::credential(&grant)?;
    let sealed = |label: &str| {
        let held = grant.ked.get("a").and_then(|a| a.get(label));
        held.and_then(Value::as_str).map(str::to_string)
    };
    let cipher = sealed("salt");
    let mut disclosed = None;
    if let (Some(cipher), Some(rd)) = (&cipher, credential.registry()) {
        let salt = open_sealed(&session, &pre, cipher)?;
        disclosed = Some(disclose(&session, rd, &salt, &credential)?);
    } else if let (Some(blind), Some(rd)) = (sealed("blind"), credential.registry()) {
        // Or with the nonce of the registry's latest update alone.
        let blind = open_sealed(&session, &pre, &blind)?;
        disclosed = Some(disclose_latest(&session, rd, &blind, &credential)?);
    }
    let report = session.call(
        "party.admit",
        json!({ "grant": c.said, "trusted": trusted }),
    )?["report"]
        .clone();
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
    // Hold the credential, as `credential import` does, with the salt as it came, sealed.
    let said = credential.said().to_string();
    if record(&session, CREDENTIAL, &said)?.is_none() {
        let mut kept = json!({
            "said": said, "issuer": credential.issuer(), "registry": credential.registry(),
            "schema": credential.schema(), "recipient": credential.recipient(),
            "issued": false, "signed": given(&Signed::new(credential.clone()).encode()?),
        });
        if let Some(cipher) = &cipher {
            kept["salt"] = json!({ "cipher": cipher, "to": pre });
        }
        session.put(CREDENTIAL, &said, &kept.to_string());
    }
    let to = plain(&prior["from"]);
    let dt = openkeri_net::now();
    let format = format(&version_of(&grant).to_string());
    let made = ipex::admit(&envelope(&pre, &to, &dt, &c.note, format), &grant)?;
    let mut extra = send(&mut session, &pre, &to, &made, vec![], vec![])?;
    extra.insert("answers".into(), json!(c.said));
    extra.insert("credential".into(), json!(said));
    extra.insert("verified".into(), json!(true));
    extra.insert("trusted".into(), report["trusted"].clone());
    extra.insert("unchecked".into(), report["unchecked"].clone());
    if let Some(n) = disclosed {
        extra.insert("disclosed".into(), json!(n));
    }
    sent(session, global, "admit", &made, &to, extra)
}

// ---- the salt of a blindable registry ----

/// The salt of a blindable registry: the controller's own, where it keeps the registry; the one
/// a grant sealed to one of its identifiers; or the one the issuer gave apart (`credential
/// salts`). Each is opened with the keeper. None where no salt is held.
fn registry_salt(
    session: &Session,
    rd: &str,
    credential: &Value,
) -> Result<Option<Zeroizing<String>>> {
    if let Some((_, registry)) = registries(session)?
        .into_iter()
        .find(|(_, r)| r["pre"] == rd && !r["salt"].is_null())
    {
        return salt_of(session, &registry).map(Some);
    }
    match (
        credential["salt"]["cipher"].as_str(),
        credential["salt"]["to"].as_str(),
    ) {
        (Some(cipher), Some(to)) => open_sealed(session, to, cipher).map(Some),
        (Some(cipher), None) => crate::codes::unseal(session, cipher).map(Some),
        _ => Ok(None),
    }
}

/// A secret sealed to the current key of `to` that signs alone: as only one key can open it, an
/// identifier whose signatures take several keys is refused. A key at weight 0, as an offline
/// key is once revealed, does not count.
fn seal_to(session: &Session, to: &str, secret: &str) -> Result<String> {
    let event = crate::offline::established(session, to).map_err(|_| {
        crate::Error(format!(
            "the log of {to} is not held, so the salt of the registry cannot be sealed to its key: resolve its OOBI first"
        ))
    })?;
    let keys = texts(event.ked.get("k").unwrap_or(&Value::Null));
    let threshold =
        openkeri::threshold::Threshold::from_json(event.ked.get("kt").unwrap_or(&Value::Null))?;
    let alone: Vec<&String> = keys
        .iter()
        .enumerate()
        .filter(|(i, _)| keys.len() == 1 || threshold.satisfied_by(&[*i as u32]))
        .map(|(_, key)| key)
        .collect();
    let [key] = alone.as_slice() else {
        return fail(format!(
            "{to} signs with {} keys, and the salt of a blindable registry is sealed to one: grant it to one of its members",
            keys.len()
        ));
    };
    Ok(plain(
        &crate::party::call("cipher.encrypt", json!({ "key": key, "secret": secret }))?["cipher"],
    ))
}

/// Opens a secret sealed to `pre`, or to the member that signs for it, with the keeper.
fn open_sealed(session: &Session, pre: &str, cipher: &str) -> Result<Zeroizing<String>> {
    let signer = signer_for(session, pre)?;
    match session.call(
        "party.keeper.decrypt",
        json!({ "pre": signer, "cipher": cipher }),
    ) {
        Ok(answer) => Ok(Zeroizing::new(plain(&answer["plain"]))),
        Err(e) => fail(format!(
            "what opens the credential's state does not open with the keys of {signer}: {}",
            e.0
        )),
    }
}

/// Opens with the salt the blinded updates of a registry that state the credential: unbound,
/// or bound to one of the key events of its recipient. Gives how many opened.
pub(crate) fn disclose(
    session: &Session,
    rd: &str,
    salt: &str,
    credential: &Credential,
) -> Result<u64> {
    let mut args =
        wipe::Json(json!({ "registry": rd, "salt": salt, "credentials": [credential.said()] }));
    let mut opened = session.call("party.disclose", Value::clone(&args))?["disclosed"]
        .as_u64()
        .unwrap_or(0);
    for event in recipient_events(session, credential) {
        args["bound_sn"] = event["sn"].clone();
        args["bound_said"] = event["said"].clone();
        opened += session.call("party.disclose", Value::clone(&args))?["disclosed"]
            .as_u64()
            .unwrap_or(0);
    }
    Ok(opened)
}

/// The key events of a credential's recipient that are held: a blinded update may be bound to one.
fn recipient_events(session: &Session, credential: &Credential) -> Vec<Value> {
    credential
        .recipient()
        .and_then(|recipient| crate::id::state(session, recipient).ok())
        .and_then(|s| s["events"].as_array().cloned())
        .unwrap_or_default()
}

/// Opens the latest blinded update of a registry with its nonce. Gives how many opened: one or
/// none.
fn disclose_latest(
    session: &Session,
    rd: &str,
    blind: &str,
    credential: &Credential,
) -> Result<u64> {
    let registry = messages(
        session,
        json!({ "registry": rd, "credential": credential.said() }),
    )?;
    let Some(latest) = registry.iter().rev().find(|m| m.event.ilk() == "bup") else {
        return Ok(0);
    };
    let mut args = wipe::Json(json!({
        "block": latest.event.ked.get("b"), "nonce": blind,
        "credentials": [credential.said()], "states": ["issued", "revoked"],
    }));
    let mut bounds = vec![Value::Null];
    bounds.extend(recipient_events(session, credential));
    for event in bounds {
        if !event.is_null() {
            args["bound_sn"] = event["sn"].clone();
            args["bound_said"] = event["said"].clone();
        }
        let found = crate::party::call("registry.unblind", Value::clone(&args))?;
        if found["found"] == true {
            let block = json!({ "registry": rd, "attachment": found["attachment"] });
            return Ok(session.call("party.disclose", block)?["disclosed"]
                .as_u64()
                .unwrap_or(0));
        }
    }
    Ok(0)
}

// ---- a group's messages ----

fn join(c: Join, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let gid = resolve(session.file(), &c.group)?;
    let Some(group) = group_of(&session, &gid)? else {
        return fail(format!("'{}' is not a group of this controller", c.group));
    };
    let Some(proposed) = record(&session, GROUP_EXCHANGE, &c.said)? else {
        return fail(format!(
            "no message {} is proposed to the group: read the mailbox first (openkeri mailbox read {})",
            c.said, c.group
        ));
    };
    if proposed["gid"] != gid.as_str() {
        return fail(format!(
            "the message {} is proposed to another group",
            c.said
        ));
    }
    if proposed["sent"] == true {
        return fail(format!("the message {} went out already", c.said));
    }
    if proposed["joined"] == true {
        return fail(format!(
            "the controller's member has signed the message {} already",
            c.said
        ));
    }
    let event = event_of(&proposed)?;
    let parts = parts_of(&proposed)?;
    let to = plain(&proposed["to"]);
    let step = step_of(&event).unwrap_or_default();
    let mut extra = propose(&mut session, &group, &event, parts, vec![])?;
    extra.insert("joined".into(), json!(true));
    if step == "grant" {
        extra.insert(
            "registry_held".into(),
            json!(registry_held(&session, &event)),
        );
    }
    sent(session, global, step, &event, &to, extra)
}

/// Whether the controller holds the registry of the credential a grant gives, and so could
/// verify what its member signs. True for a credential that names no registry.
fn registry_held(session: &Session, grant: &Event) -> bool {
    match ipex::credential(grant) {
        Ok((credential, _)) => credential.registry().is_none_or(|rd| {
            messages(session, json!({ "registry": rd })).is_ok_and(|log| !log.is_empty())
        }),
        Err(_) => false,
    }
}

/// What the other party needs to verify a credential that the controller holds: the issuer's
/// log and the credential's registry, without blocks; nothing of what is not held.
fn backing(session: &Session, credential: &Credential) -> Result<Vec<Message>> {
    let mut all = messages(session, json!({ "pre": credential.issuer() })).unwrap_or_default();
    if let Some(rd) = credential.registry() {
        let mut registry = messages(
            session,
            json!({ "registry": rd, "credential": credential.said() }),
        )
        .unwrap_or_default();
        for m in &mut registry {
            m.blinded.clear();
        }
        all.extend(registry);
    }
    Ok(all)
}

/// The messages of the exchange proposed to the controller's groups and not sent yet.
pub fn proposals(session: &Session) -> Result<Vec<Value>> {
    let mut all = vec![];
    for (_, mut m) in records(session, GROUP_EXCHANGE)? {
        if m["sent"] == true || m["complete"] == true {
            continue;
        }
        let group = crate::party::groups(session.file())?
            .into_iter()
            .find(|(_, g)| g["pre"] == m["gid"])
            .map_or(plain(&m["gid"]), |(alias, _)| alias);
        m["next"] = match m["joined"] == true {
            true => json!(null),
            false => json!(format!(
                "openkeri exchange join {group} {}",
                plain(&m["said"])
            )),
        };
        if let Some(map) = m.as_object_mut() {
            map.remove("event");
            map.remove("proposal");
        }
        all.push(m);
    }
    Ok(all)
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
    let mut own: Vec<String> = crate::party::aliases(session.file())?
        .into_iter()
        .map(|(_, pre)| pre)
        .collect();
    own.extend(
        crate::party::groups(session.file())?
            .into_iter()
            .map(|(_, g)| plain(&g["pre"])),
    );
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
        let event = event_of(m)?;
        m["note"] = json!(event.ked.get("a").and_then(|a| a.get("m")));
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
        // The other party wrote the note: nothing in it may act on the terminal.
        let note = plain(&m["note"]).replace(char::is_control, " ");
        if m["note"].is_string() && !note.trim().is_empty() {
            rows.push(("note", note));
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
