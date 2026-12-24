//! `openkeri group`: multi-signature groups, coordinated as keripy coordinates them. A group's
//! keys are one current key of each member, and its next keys the digests each member committed
//! to. A member proposes a group event in an exchange message (`/multisig/icp`, `/rot` or
//! `/ixn`) with its own signature on the event, sent to each other member's mailbox under the
//! topic `multisig`; each member that agrees sends the same message with its signature. The
//! event is complete once the signatures gathered meet its threshold.
//!
//! One step per command: `group new` (or `group rotate`, `group interact`) proposes and
//! signs; `group join` signs a proposal that arrived; `mailbox read` takes in the other
//! members' signatures; `group finish` takes the complete event into the log and sends it to
//! the group's witnesses. `openkeri pending` lists each event between the first and the last.

use clap::{Args, Subcommand};
use openkeri::event::{Event, Format, Message, Pathed};
use serde_json::{json, Map, Value};

use crate::id::{data, last_said, own_pre, resolve, sn_of, state, threshold, Spreading};
use crate::keeper::{open_to_read, open_with_keys};
use crate::log::{bytes_of, given};
use crate::out::{lines, plain, print};
use crate::party::{self, Session, ALIAS, CONTACT, GROUP, PROPOSALS};
use crate::witness::spread_lines;
use crate::{fail, Global, Result};

#[derive(Subcommand)]
pub enum Group {
    /// Propose a group's inception to its members, signed by the controller's own member.
    New(New),
    /// Sign a group event that another member proposed, and send the signature to the other
    /// members.
    Join(Join),
    /// Propose a rotation of a group: its keys become each member's current key, and its next
    /// keys the digests each member has now committed to. Each member rotates its own
    /// identifier first.
    Rotate(Rotate),
    /// Propose an interaction event of a group, anchoring data.
    Interact(Interact),
    /// Take a group event whose signatures meet its threshold into the log, and send it to
    /// the group's witnesses. Read the member's mailbox first.
    Finish(Finish),
    /// List the group events proposed to or by the controller's members. Needs no passcode.
    List,
    /// Show a group: its members and its state. Needs no passcode.
    Show(Show),
}

#[derive(Args)]
pub struct New {
    /// A local name for the group.
    alias: String,
    /// The controller's own identifier that is a member and signs for it here.
    #[arg(long, value_name = "M")]
    member: String,
    /// A member, by alias or prefix, in the order of the group's keys. Name every member,
    /// the controller's own included. Each one's log must be held: resolve its introduction.
    #[arg(long = "participant", value_name = "P", required = true)]
    participants: Vec<String>,
    /// The signing threshold, as for 'openkeri id new'. Without it, every member.
    #[arg(long)]
    threshold: Option<String>,
    /// The next threshold. Without it, every member.
    #[arg(long)]
    next_threshold: Option<String>,
    /// A witness of the group, by alias or prefix. Repeat for more than one.
    #[arg(long = "witness", value_name = "W")]
    witnesses: Vec<String>,
    /// The witness threshold. Without it, keripy's default for the number of witnesses.
    #[arg(long)]
    toad: Option<u64>,
    /// A delegator of the group, by alias or prefix. Once complete, the inception waits for
    /// its approval: 'openkeri delegation request' and 'openkeri delegation finish' go on.
    #[arg(long, value_name = "D")]
    delegator: Option<String>,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct Join {
    /// The digest of the group event, as 'openkeri group list' shows it.
    said: String,
    /// The controller's own identifier that is a member and signs.
    #[arg(long, value_name = "M")]
    member: String,
    /// For a group's inception, or a rotation that brings the member in: a local name for the
    /// group.
    #[arg(long)]
    alias: Option<String>,
    /// The group's log, as another member's 'openkeri log export' writes it, for a member whose
    /// log of the group is behind: one a rotation brings back, say. The group is one of the
    /// controller's own identifiers, so its events are taken only from a file handed over here,
    /// not from the network.
    #[arg(long, value_name = "FILE")]
    log: Option<std::path::PathBuf>,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct Rotate {
    /// The group: its alias or prefix.
    name: String,
    /// The signing threshold after the rotation. Without it, every member.
    #[arg(long)]
    threshold: Option<String>,
    /// The next threshold. Without it, every member.
    #[arg(long)]
    next_threshold: Option<String>,
    /// A member that signs after the rotation, by alias or prefix, in the order of the group's
    /// keys; repeat for each. Without it, the members that sign now. The new keys must still
    /// meet the next threshold the group committed to.
    #[arg(long = "signing", value_name = "M")]
    signing: Vec<String>,
    /// A member whose next key the group commits to, by alias or prefix; repeat for each.
    /// Without it, the members that rotate now.
    #[arg(long = "rotating", value_name = "M")]
    rotating: Vec<String>,
    /// A witness to add, by alias or prefix. Repeat for more than one.
    #[arg(long = "add-witness", value_name = "W")]
    adds: Vec<String>,
    /// A witness to cut, by alias or prefix. Repeat for more than one.
    #[arg(long = "cut-witness", value_name = "W")]
    cuts: Vec<String>,
    /// The witness threshold after the rotation. Without it, it stays where the witnesses do
    /// not change, and is keripy's default for their number where they do.
    #[arg(long)]
    toad: Option<u64>,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct Interact {
    /// The group: its alias or prefix.
    name: String,
    /// The data to anchor: a JSON map or a JSON list of maps.
    #[arg(long)]
    data: String,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct Finish {
    /// The digest of the group event.
    said: String,
    #[command(flatten)]
    spreading: Spreading,
}

#[derive(Args)]
pub struct Show {
    /// The group: its alias or prefix.
    name: String,
}

pub fn run(command: Group, global: &Global) -> Result<()> {
    match command {
        Group::New(c) => new(c, global),
        Group::Join(c) => join(c, global),
        Group::Rotate(c) => rotate(c, global),
        Group::Interact(c) => interact(c, global),
        Group::Finish(c) => finish(c, global),
        Group::List => list(global),
        Group::Show(c) => show(c, global),
    }
}

/// The digests of the next keys a member committed to in its latest establishment event.
fn next_digests(session: &Session, pre: &str) -> Result<Vec<Value>> {
    let log = session.call("party.log", json!({ "pre": pre }))?;
    let messages = Message::parse_bytes(&bytes_of(&log["stream"])?)?;
    let Some(established) = messages
        .iter()
        .rev()
        .find(|m| matches!(m.event.ilk(), "icp" | "rot" | "dip" | "drt"))
    else {
        return fail(format!("the log of {pre} has no establishment event"));
    };
    Ok(established.event.ked["n"]
        .as_array()
        .cloned()
        .unwrap_or_default())
}

/// A member's current signing key and next digest, as the group takes one of each.
fn member_keys(session: &Session, pre: &str) -> Result<(Value, Value)> {
    let held = state(session, pre).or_else(|_| {
        fail(format!(
            "the log of the member {pre} is not held: resolve its introduction"
        ))
    })?;
    let key = held["keys"][0].clone();
    let next = next_digests(session, pre)?.into_iter().next();
    match (key.is_null(), next) {
        (false, Some(next)) => Ok((key, next)),
        _ => fail(format!(
            "the member {pre} has no key or no next key to give the group"
        )),
    }
}

/// The group record of a group, by its alias or prefix.
fn group_record(session: &Session, name: &str) -> Result<(String, Value)> {
    let pre = resolve(session.file(), name)?;
    match party::groups(session.file())?
        .into_iter()
        .find(|(alias, g)| alias == name || g["pre"] == pre.as_str())
    {
        Some(found) => Ok(found),
        None => fail(format!("'{name}' is not a group of this controller")),
    }
}

/// Signs a group event as the member, and makes the member's coordination message: the
/// exchange message proposing the event, signed as keripy signs it, under the member's
/// latest establishment event, with the member's signature on the event. Gives the message
/// and what the gathering then holds.
fn sign_group_event(
    session: &Session,
    member: &str,
    event: &Value,
    smids: &[String],
    rmids: &[String],
) -> Result<(Message, Map<String, Value>)> {
    let proposal = party::call(
        "group.propose",
        json!({
            "member": member, "dt": openkeri_net::now(), "signing": smids,
            "rotating": rmids, "event": event,
        }),
    )?;
    sign_as_member(session, member, event, &proposal["message"])
}

/// Signs `event` as the member, and the coordination message `proposal` that proposes it.
fn sign_as_member(
    session: &Session,
    member: &str,
    event: &Value,
    proposal: &Value,
) -> Result<(Message, Map<String, Value>)> {
    let member_signature = session.call(
        "party.keeper.sign",
        json!({ "pre": member, "text": proposal }),
    )?["signatures"][0]
        .clone();
    let gathered = session.call(
        "party.gather",
        json!({
            "event": event, "member": member, "proposal": proposal,
            "member_signature": member_signature,
        }),
    )?;
    let Some(mut message) = Message::parse_bytes(&bytes_of(&gathered["message"])?)?
        .into_iter()
        .next()
    else {
        return fail("the interface gave no coordination message");
    };
    // keripy signs the exchange message under the member's latest establishment event.
    let endorsed = crate::id::endorse(session, member, proposal)?;
    let Some(endorsed) = Message::parse_bytes(&bytes_of(&endorsed)?)?
        .into_iter()
        .next()
    else {
        return fail("the signed coordination message holds no message");
    };
    message.signatures.clear();
    message.endorsements = endorsed.endorsements;
    Ok((message, gathered.take()))
}

/// Signs an exchange message of a group as the member, and makes the member's coordination
/// message, as keripy's `/multisig/exn`: the message embedded under `exn`, the member's
/// signature on it as the group's endorsement, and, within the same place, the attachments of
/// the parts it embeds, as keripy nests them. Gives the coordination message and what the gathering then holds.
pub(crate) fn propose_exchange(
    session: &Session,
    member: &str,
    gid: &str,
    event: &Event,
    parts: &[Pathed],
) -> Result<(Message, Map<String, Value>)> {
    let format = match event.ked.get("v").and_then(Value::as_str) {
        Some(v) if v.starts_with("KERI10") => Format::V1,
        _ => Format::v2(openkeri::said::Kind::Json),
    };
    let mut a = openkeri::said::Sad::new();
    a.insert("gid".into(), json!(gid));
    let proposal = openkeri::group::propose_other(
        member,
        &openkeri_net::now(),
        "/multisig/exn",
        a,
        vec![("exn", Value::Object(event.ked.clone()))],
        "",
        format,
    )?;
    let (_, root) = openkeri::group::proposed(&proposal)?;
    let (mut message, gathered) =
        sign_as_member(session, member, &given(&event.raw), &given(&proposal.raw))?;
    if let Some(place) = message.pathed.iter_mut().find(|p| p.path == root) {
        place.pathed = parts.to_vec();
    }
    Ok((message, gathered))
}

/// Sends a member's coordination messages to every other member. Gives, for each, the hosts
/// that took them, or why none did.
pub(crate) fn send_to_members(
    session: &Session,
    member: &str,
    members: &[String],
    messages: &[Message],
) -> Value {
    let mut sent = Map::new();
    for other in members.iter().filter(|m| *m != member) {
        let answer = match crate::deliver::deliver(session, member, other, "multisig", messages) {
            Ok(took) => json!(took),
            Err(e) => json!({ "error": e.0 }),
        };
        sent.insert(other.clone(), answer);
    }
    Value::Object(sent)
}

/// A group event proposed: the event, its group, its route, and the members that sign and
/// that rotate.
struct Proposed {
    event: Value,
    said: String,
    gid: String,
    route: &'static str,
    smids: Vec<String>,
    rmids: Vec<String>,
}

impl Proposed {
    /// An event the interface made for the group, under its route.
    fn made(
        made: &Map<String, Value>,
        gid: &str,
        route: &'static str,
        smids: &[String],
        rmids: &[String],
    ) -> Self {
        Self {
            event: made["event"].clone(),
            said: plain(&made["said"]),
            gid: gid.to_string(),
            route,
            smids: smids.to_vec(),
            rmids: rmids.to_vec(),
        }
    }

    /// The proposal a record keeps.
    fn kept(record: &Value) -> Result<Self> {
        let route = match record["route"].as_str() {
            Some("/multisig/icp") => "/multisig/icp",
            Some("/multisig/rot") => "/multisig/rot",
            Some("/multisig/ixn") => "/multisig/ixn",
            _ => return fail("the proposal kept has no route of a group event"),
        };
        Ok(Self {
            event: record["event"].clone(),
            said: plain(&record["said"]),
            gid: plain(&record["gid"]),
            route,
            smids: texts(&record["smids"]),
            rmids: texts(&record["rmids"]),
        })
    }

    /// The members, each once: those that sign, then those that rotate.
    fn everyone(&self) -> Vec<String> {
        let mut all = self.smids.clone();
        for m in &self.rmids {
            if !all.contains(m) {
                all.push(m.clone());
            }
        }
        all
    }
}

/// Keeps a proposal of a group event, with who has signed it, and the coordination message
/// where it came from another member. The caller commits.
fn keep_proposal(
    session: &mut Session,
    p: &Proposed,
    signer: &str,
    message: Option<&[u8]>,
) -> Result<()> {
    let mut record = match session.get(PROPOSALS, &p.said)? {
        Some(held) => serde_json::from_slice(&held).unwrap_or_else(|_| json!({})),
        None => json!({}),
    };
    record["said"] = json!(p.said);
    record["gid"] = json!(p.gid);
    record["route"] = json!(p.route);
    record["event"] = p.event.clone();
    record["smids"] = json!(p.smids);
    record["rmids"] = json!(p.rmids);
    let mut signed: Vec<Value> = record["signed"].as_array().cloned().unwrap_or_default();
    if !signed.contains(&json!(signer)) {
        signed.push(json!(signer));
    }
    record["signed"] = Value::Array(signed);
    if let Some(message) = message {
        let mut kept: Vec<Value> = record["messages"].as_array().cloned().unwrap_or_default();
        let message = given(message);
        if !kept.contains(&message) {
            kept.push(message);
        }
        record["messages"] = Value::Array(kept);
    }
    session.put(PROPOSALS, &p.said, &record.to_string());
    Ok(())
}

/// Keeps a group coordination message that came through a mailbox: the event it proposes and
/// who sent it. The message itself goes on to the log, which gathers its signatures.
pub fn note_proposal(session: &mut Session, stream: &[u8]) -> Result<()> {
    let Some(message) = Message::parse_bytes(stream)?.into_iter().next() else {
        return Ok(());
    };
    let exn = &message.event;
    let route = match exn.ked.get("r").and_then(Value::as_str) {
        Some("/multisig/icp") => "/multisig/icp",
        Some("/multisig/rot") => "/multisig/rot",
        Some("/multisig/ixn") => "/multisig/ixn",
        _ => return Ok(()),
    };
    if exn.ilk() != "exn" {
        return Ok(());
    }
    let Ok((event, _)) = openkeri::group::proposed(exn) else {
        return Ok(());
    };
    let listed = |field: &str| -> Vec<String> {
        exn.ked["a"][field]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|m| m.as_str().map(str::to_string))
            .collect()
    };
    let (smids, mut rmids) = (listed("smids"), listed("rmids"));
    if rmids.is_empty() {
        rmids = smids.clone();
    }
    let proposed = Proposed {
        event: given(&event.raw),
        said: event.said().to_string(),
        gid: event.pre().to_string(),
        route,
        smids,
        rmids,
    };
    keep_proposal(session, &proposed, exn.pre(), Some(stream))
}

/// Takes a complete group event into the log, or sends it to the group's witnesses. Gives
/// what to report.
/// A rotation names the group's members from then on, so the group's record takes them once
/// its event is complete.
fn complete(
    session: &mut Session,
    p: &Proposed,
    complete: &Value,
    wait: u64,
) -> Result<Map<String, Value>> {
    let message = Message::parse_bytes(&bytes_of(complete)?)?;
    let Some(event) = message.first().map(|m| &m.event) else {
        return fail("the complete event holds no event");
    };
    if p.route == "/multisig/rot" {
        if let Some((alias, mut group)) = party::groups(session.file())?
            .into_iter()
            .find(|(_, g)| g["pre"] == p.gid.as_str())
        {
            group["smids"] = json!(p.smids);
            group["rmids"] = json!(p.rmids);
            session.put(GROUP, &alias, &group.to_string());
        }
    }
    let witnessed = match event.ilk() {
        "icp" | "dip" => !event.ked["b"].as_array().is_none_or(Vec::is_empty),
        _ => !state(session, event.pre())?["witnesses"]
            .as_array()
            .is_none_or(Vec::is_empty),
    };
    let delegated = message.first().is_some_and(crate::witness::delegated);
    let mut answer = Map::new();
    if witnessed {
        let spread =
            crate::witness::spread(session, complete, std::time::Duration::from_secs(wait))?;
        // A delegated event holds already where the delegator's anchor is in the log.
        let held = crate::delegation::holds(session, &p.gid, &p.said);
        let outcome = match (spread.sent.witnessed, delegated && !held) {
            (false, _) => "waits for witness receipts",
            (true, true) => "waits for its delegator's approval",
            (true, false) => "accepted",
        };
        answer.insert("outcome".into(), json!(outcome));
        answer.insert("receipts".into(), spread.sent.summary());
        answer.insert("unreached".into(), json!(spread.unreached));
    } else {
        let (message, mut outcome) = crate::id::take(session, complete)?;
        if delegated && outcome != "accepted" {
            crate::witness::wait_for_delegator(session, &message)?;
            outcome = "waits for its delegator's approval".into();
        }
        answer.insert("outcome".into(), json!(outcome));
        answer.insert("receipts".into(), Value::Null);
    }
    Ok(answer)
}

/// What a member's signing step leaves: the event signed and sent; complete where the
/// signatures already meet the threshold.
fn sign_and_send(
    session: &mut Session,
    member: &str,
    p: &Proposed,
    wait: u64,
) -> Result<Map<String, Value>> {
    let (message, gathered) = sign_group_event(session, member, &p.event, &p.smids, &p.rmids)?;
    keep_proposal(session, p, member, None)?;
    let sent = send_to_members(
        session,
        member,
        &p.everyone(),
        std::slice::from_ref(&message),
    );
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(p.gid));
    answer.insert("said".into(), json!(p.said));
    answer.insert("member".into(), json!(member));
    answer.insert("sent".into(), sent);
    answer.insert("ready".into(), gathered["ready"].clone());
    if gathered["ready"] == true {
        answer.extend(complete(session, p, &gathered["complete"], wait)?);
        session.remove(PROPOSALS, &p.said);
    } else {
        answer.insert(
            "outcome".into(),
            json!("waits for the other members' signatures"),
        );
    }
    Ok(answer)
}

fn member_list(session: &Session, names: &[String]) -> Result<Vec<String>> {
    names.iter().map(|n| resolve(session.file(), n)).collect()
}

/// Takes in a group's events from a file the operator handed over, as a local source: the
/// group's own events and their receipts; anything else in the file, as from the network.
fn take_group_log(session: &Session, gid: &str, file: &std::path::Path) -> Result<()> {
    let raw =
        std::fs::read(file).or_else(|e| fail(format!("cannot read {}: {e}", file.display())))?;
    let (mut own, mut other) = (Vec::new(), Vec::new());
    for message in Message::parse_bytes(&raw)? {
        let to = match message.event.pre() == gid {
            true => &mut own,
            false => &mut other,
        };
        to.extend(message.encode_bytes()?);
    }
    if own.is_empty() {
        return fail(format!(
            "{} holds no event of the group {gid}",
            file.display()
        ));
    }
    if !other.is_empty() {
        session.call("party.take", json!({ "stream": given(&other) }))?;
    }
    let taken = session.call(
        "party.take",
        json!({ "stream": given(&own), "local": true }),
    )?;
    if let Some(refused) = taken["refused"].as_array().and_then(|r| r.first()) {
        return fail(format!(
            "the log refused an event of the group: {}",
            plain(&refused["reason"])
        ));
    }
    Ok(())
}

fn alias_free(session: &Session, alias: &str) -> Result<()> {
    use openkeri::store::Store;
    for table in [ALIAS, CONTACT, GROUP] {
        if session.file().get(table, alias.as_bytes())?.is_some() {
            return fail(format!("the alias '{alias}' is taken"));
        }
    }
    Ok(())
}

/// Refuses a member whose next keys are held elsewhere: a group's rotation is signed by the key
/// its member committed to, which this keeper then cannot do.
fn holds_its_next(session: &Session, member: &str) -> Result<()> {
    match crate::offline::holds_next(session, member)? {
        true => Ok(()),
        false => fail(format!(
            "this keeper does not hold the next keys of the member {member}, and a group's \
             rotation needs its member's: make a member whose next keys are held here"
        )),
    }
}

/// Refuses a group whose identifier the controller holds already, as an identifier of its own
/// or as another group: an inception with the same keys, next keys, witnesses and thresholds
/// has the same identifier. A group of one member that takes its member's settings is the
/// member itself.
fn own_already(session: &Session, gid: &str) -> Result<()> {
    if let Some((alias, _)) = party::aliases(session.file())?
        .into_iter()
        .find(|(_, pre)| pre == gid)
    {
        return fail(format!(
            "this group would be the controller's own identifier '{alias}' again: a group needs \
             another participant, or witnesses or a threshold that '{alias}' did not begin with"
        ));
    }
    if let Some((alias, _)) = party::groups(session.file())?
        .into_iter()
        .find(|(_, group)| group["pre"] == gid)
    {
        return fail(format!(
            "the group '{alias}' is this group already: the same members with the same settings"
        ));
    }
    Ok(())
}

fn new(c: New, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    alias_free(&session, &c.alias)?;
    let member = own_pre(&session, &c.member)?;
    holds_its_next(&session, &member)?;
    let members = member_list(&session, &c.participants)?;
    if !members.contains(&member) {
        return fail("the member of the controller's own is not among the participants: name it with --participant too");
    }
    let (mut keys, mut next) = (Vec::new(), Vec::new());
    for m in &members {
        let (key, digest) = member_keys(&session, m)?;
        keys.push(key);
        next.push(digest);
    }
    let n = members.len() as u64;
    let witnesses = member_list(&session, &c.witnesses)?;
    let toad = match (c.toad, witnesses.len() as u64) {
        (Some(toad), w) if toad > w => {
            return fail(format!(
                "the witness threshold {toad} is more than the {w} witnesses"
            ))
        }
        (Some(toad), _) => toad,
        (None, w) => openkeri::witness::ample(w).min(w),
    };
    let delegator = match &c.delegator {
        Some(d) => Some(resolve(session.file(), d)?),
        None => None,
    };
    let made = party::call(
        "incept",
        json!({
            "keys": keys, "next": next,
            "threshold": threshold(Some(c.threshold.as_deref().unwrap_or(&n.to_string())), n)?,
            "next_threshold": threshold(Some(c.next_threshold.as_deref().unwrap_or(&n.to_string())), n)?,
            "witnesses": witnesses, "witness_threshold": toad, "delegator": delegator,
        }),
    )?;
    let gid = plain(&made["pre"]);
    own_already(&session, &gid)?;
    session.call("party.own", json!({ "pre": gid }))?;
    let record = json!({ "pre": gid, "member": member, "smids": members, "rmids": members });
    session.put(GROUP, &c.alias, &record.to_string());
    let proposed = Proposed::made(&made, &gid, "/multisig/icp", &members, &members);
    let mut answer = sign_and_send(&mut session, &member, &proposed, c.spreading.wait)?;
    session.commit()?;
    answer.insert("alias".into(), json!(c.alias));
    answer.insert("members".into(), json!(members));
    answer.insert("witnesses".into(), json!(witnesses));
    answer.insert("toad".into(), json!(toad));
    print(global.json, answer, group_lines);
    Ok(())
}

fn group_lines(a: &Map<String, Value>) -> String {
    let mut rows = vec![
        ("group", plain(&a["pre"])),
        ("alias", plain(a.get("alias").unwrap_or(&Value::Null))),
        ("event", plain(&a["said"])),
        ("signed by", plain(&a["member"])),
    ];
    if let Some(sent) = a["sent"].as_object() {
        for (other, took) in sent {
            let line = match took.get("error") {
                Some(e) => format!("{other}: not sent: {}", plain(e)),
                None => format!("{other}: by way of {}", plain(took)),
            };
            rows.push(("sent to", line));
        }
    }
    rows.push(("outcome", plain(&a["outcome"])));
    rows.extend(spread_lines(a));
    if a["ready"] != true {
        rows.push((
            "next",
            format!(
                "openkeri mailbox read {}, then openkeri group finish {}",
                plain(&a["member"]),
                plain(&a["said"])
            ),
        ));
    }
    if a["outcome"] == "waits for its delegator's approval" {
        let group = a.get("alias").map_or_else(|| plain(&a["pre"]), plain);
        rows.push((
            "next",
            format!(
                "openkeri delegation request {group} --proxy <own identifier>, then openkeri \
                 delegation finish {group}"
            ),
        ));
    }
    lines(&rows)
}

fn proposal(session: &Session, said: &str) -> Result<Value> {
    match session.get(PROPOSALS, said)? {
        Some(held) => serde_json::from_slice(&held)
            .or_else(|e| fail(format!("the proposal kept is unreadable: {e}"))),
        None => fail(format!(
            "no group event {said} was proposed here: read the member's mailbox first"
        )),
    }
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m.as_str().map(str::to_string))
        .collect()
}

fn join(c: Join, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let member = own_pre(&session, &c.member)?;
    let record = proposal(&session, &c.said)?;
    let proposed = Proposed::kept(&record)?;
    if !proposed.everyone().contains(&member) {
        return fail(format!(
            "{member} is not a member of the group event {}",
            c.said
        ));
    }
    if matches!(proposed.route, "/multisig/icp" | "/multisig/rot") {
        holds_its_next(&session, &member)?;
    }
    if let Some(file) = &c.log {
        take_group_log(&session, &proposed.gid, file)?;
        // The log refused the other members' messages while it was behind; they are offered
        // again, so their signatures are gathered.
        for message in record["messages"].as_array().into_iter().flatten() {
            session.call("party.take", json!({ "stream": message }))?;
        }
    }
    let group = json!({
        "pre": proposed.gid, "member": member, "smids": proposed.smids, "rmids": proposed.rmids,
    });
    let alias = match party::groups(session.file())?
        .into_iter()
        .find(|(_, g)| g["pre"] == proposed.gid.as_str())
    {
        Some((alias, _)) => alias,
        None if proposed.route == "/multisig/icp" => {
            let Some(alias) = c.alias.clone() else {
                return fail("a group's inception needs a local name: give --alias");
            };
            own_already(&session, &proposed.gid)?;
            alias_free(&session, &alias)?;
            session.put(GROUP, &alias, &group.to_string());
            session.call("party.own", json!({ "pre": proposed.gid }))?;
            alias
        }
        // A member the rotation brings in: it holds the group's log already.
        None if proposed.route == "/multisig/rot" && state(&session, &proposed.gid).is_ok() => {
            let Some(alias) = c.alias.clone() else {
                return fail("a member a rotation brings in names the group: give --alias");
            };
            alias_free(&session, &alias)?;
            session.put(GROUP, &alias, &group.to_string());
            session.call("party.own", json!({ "pre": proposed.gid }))?;
            alias
        }
        None => {
            return fail(format!(
                "{} is not a group of this controller: join its inception, or take in its log \
                 first",
                proposed.gid
            ))
        }
    };
    let mut answer = sign_and_send(&mut session, &member, &proposed, c.spreading.wait)?;
    session.commit()?;
    answer.insert("alias".into(), json!(alias));
    print(global.json, answer, group_lines);
    Ok(())
}

fn rotate(c: Rotate, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let (alias, group) = group_record(&session, &c.name)?;
    let gid = plain(&group["pre"]);
    let member = plain(&group["member"]);
    let smids = match c.signing.is_empty() {
        true => texts(&group["smids"]),
        false => member_list(&session, &c.signing)?,
    };
    let rmids = match c.rotating.is_empty() {
        true => texts(&group["rmids"]),
        false => member_list(&session, &c.rotating)?,
    };
    if !smids.contains(&member) {
        return fail(format!(
            "the controller's member {member} does not sign after this rotation, so it cannot \
             propose it: another member proposes it"
        ));
    }
    holds_its_next(&session, &member)?;
    let held = crate::id::ready(&session, &gid, &alias)?;
    let (cuts, adds, toad) =
        crate::id::witness_change(&session, &held, &alias, &c.cuts, &c.adds, c.toad)?;
    let (mut keys, mut next) = (Vec::new(), Vec::new());
    for m in &smids {
        keys.push(member_keys(&session, m)?.0);
    }
    for m in &rmids {
        next.push(member_keys(&session, m)?.1);
    }
    let (s, r) = (smids.len() as u64, rmids.len() as u64);
    let made = party::call(
        "rotate",
        json!({
            "pre": gid, "sn": sn_of(&held)? + 1, "prior": last_said(&held),
            "keys": keys, "next": next,
            "threshold": threshold(Some(c.threshold.as_deref().unwrap_or(&s.to_string())), s)?,
            "next_threshold": threshold(Some(c.next_threshold.as_deref().unwrap_or(&r.to_string())), r)?,
            "witness_threshold": toad, "cuts": cuts, "adds": adds, "data": [],
            "delegated": !held["delegator"].is_null(),
        }),
    )?;
    let proposed = Proposed::made(&made, &gid, "/multisig/rot", &smids, &rmids);
    let mut answer = sign_and_send(&mut session, &member, &proposed, c.spreading.wait)?;
    session.commit()?;
    answer.insert("alias".into(), json!(alias));
    print(global.json, answer, group_lines);
    Ok(())
}

fn interact(c: Interact, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let (alias, group) = group_record(&session, &c.name)?;
    let gid = plain(&group["pre"]);
    let member = plain(&group["member"]);
    let held = crate::id::ready(&session, &gid, &alias)?;
    let made = party::call(
        "interact",
        json!({
            "pre": gid, "sn": sn_of(&held)? + 1, "prior": last_said(&held),
            "data": data(Some(&c.data))?,
        }),
    )?;
    let proposed = Proposed::made(
        &made,
        &gid,
        "/multisig/ixn",
        &texts(&group["smids"]),
        &texts(&group["rmids"]),
    );
    let mut answer = sign_and_send(&mut session, &member, &proposed, c.spreading.wait)?;
    session.commit()?;
    answer.insert("alias".into(), json!(alias));
    print(global.json, answer, group_lines);
    Ok(())
}

fn finish(c: Finish, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    let record = proposal(&session, &c.said)?;
    let proposed = Proposed::kept(&record)?;
    let gid = plain(&record["gid"]);
    if !party::groups(session.file())?
        .iter()
        .any(|(_, g)| g["pre"] == gid.as_str())
    {
        return fail(format!(
            "{gid} is not a group of this controller: join it first"
        ));
    }
    let gathered = session.call("party.gather", json!({ "event": record["event"] }))?;
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(gid));
    answer.insert("said".into(), json!(c.said));
    answer.insert("ready".into(), gathered["ready"].clone());
    answer.insert("signed".into(), record["signed"].clone());
    if gathered["ready"] == true {
        answer.extend(complete(
            &mut session,
            &proposed,
            &gathered["complete"],
            c.spreading.wait,
        )?);
        session.remove(PROPOSALS, &c.said);
    } else {
        answer.insert(
            "outcome".into(),
            json!("waits for the other members' signatures"),
        );
    }
    session.commit()?;
    print(global.json, answer, |a| {
        let mut rows = vec![
            ("group", plain(&a["pre"])),
            ("event", plain(&a["said"])),
            ("signed by", plain(&a["signed"])),
            ("outcome", plain(&a["outcome"])),
        ];
        rows.extend(spread_lines(a));
        lines(&rows)
    });
    Ok(())
}

/// The group events proposed to or by the controller's members, with whether its member has
/// signed each.
pub fn proposals(session: &Session) -> Result<Vec<Value>> {
    use openkeri::store::Store;
    let groups = party::groups(session.file())?;
    Ok(session
        .file()
        .range(PROPOSALS, &[])?
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<Value>(&v).ok())
        .map(|p| {
            let mine = groups
                .iter()
                .find(|(_, g)| g["pre"] == p["gid"])
                .map(|(alias, g)| (alias.clone(), g["member"].clone()));
            let joined = mine
                .as_ref()
                .is_some_and(|(_, m)| p["signed"].as_array().is_some_and(|s| s.contains(m)));
            json!({
                "said": p["said"], "gid": p["gid"], "route": p["route"],
                "signed": p["signed"], "smids": p["smids"],
                "group": mine.map(|(alias, _)| alias), "joined": joined,
            })
        })
        .collect())
}

fn list(global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let proposals = proposals(&session)?;
    let mut answer = Map::new();
    answer.insert("proposals".into(), Value::Array(proposals));
    print(global.json, answer, |a| {
        let items = a["proposals"].as_array().cloned().unwrap_or_default();
        if items.is_empty() {
            return "no group event is proposed\n".into();
        }
        items
            .iter()
            .map(|p| {
                let next = match p["joined"] == true {
                    true => format!("openkeri group finish {}", plain(&p["said"])),
                    false => format!(
                        "openkeri group join {} --member <own member>",
                        plain(&p["said"])
                    ),
                };
                format!(
                    "{}  {} of {}\n  signed by {}\n  next: {next}\n",
                    plain(&p["said"]),
                    plain(&p["route"]),
                    plain(&p["gid"]),
                    plain(&p["signed"]),
                )
            })
            .collect()
    });
    Ok(())
}

fn show(c: Show, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let (alias, group) = group_record(&session, &c.name)?;
    let gid = plain(&group["pre"]);
    let mut answer = Map::new();
    answer.insert("alias".into(), json!(alias));
    answer.insert("pre".into(), json!(gid));
    answer.insert("member".into(), group["member"].clone());
    answer.insert("smids".into(), group["smids"].clone());
    answer.insert("rmids".into(), group["rmids"].clone());
    answer.insert(
        "state".into(),
        state(&session, &gid).map_or(Value::Null, Value::Object),
    );
    print(global.json, answer, |a| {
        let s = &a["state"];
        let mut rows = vec![
            ("group", plain(&a["pre"])),
            ("alias", plain(&a["alias"])),
            ("member here", plain(&a["member"])),
            ("signing", plain(&a["smids"])),
            ("rotating", plain(&a["rmids"])),
        ];
        match s.is_null() {
            true => rows.push(("sn", "none held yet: its inception is not complete".into())),
            false => {
                rows.push(("sn", plain(&s["sn"])));
                rows.push(("keys", plain(&s["keys"])));
                rows.push(("witnesses", plain(&s["witnesses"])));
            }
        }
        lines(&rows)
    });
    Ok(())
}
