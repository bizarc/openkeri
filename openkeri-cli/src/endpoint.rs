//! `openkeri endpoint` and `openkeri location`: signed records of who plays a role for an
//! identifier (an endpoint role), and of where an identifier is reached (a location). Each is a
//! reply the identifier signs; a later one replaces an earlier one.

use clap::{Args, Subcommand};
use serde_json::{json, Map, Value};

use crate::id::{endorse, own_pre, resolve};
use crate::keeper::{open_to_read, open_with_keys};
use crate::log::bytes_of;
use crate::out::{lines, plain, print};
use crate::party::{self, Session};
use crate::witness::place;
use crate::{fail, net, Global, Result};

/// The roles shown where none is named.
const ROLES: [&str; 5] = ["controller", "witness", "mailbox", "watcher", "agent"];

#[derive(Subcommand)]
pub enum Endpoint {
    /// Sign a record that an endpoint provider plays a role for one of the controller's own
    /// identifiers, such as mailbox, and give it to the provider where its URL is known.
    Add(Add),
    /// Show the endpoints that play a role for an identifier, and their URLs. Needs no
    /// passcode.
    Show(Show),
}

#[derive(Args)]
pub struct Add {
    /// The identifier's alias or prefix.
    name: String,
    /// The role: mailbox, watcher, agent, controller, or another.
    #[arg(long)]
    role: String,
    /// The endpoint provider: its alias or prefix.
    #[arg(long)]
    eid: String,
    /// Withdraw the role instead.
    #[arg(long)]
    remove: bool,
}

#[derive(Args)]
pub struct Show {
    /// The identifier's alias or prefix.
    name: String,
    /// Only this role.
    #[arg(long)]
    role: Option<String>,
}

#[derive(Subcommand)]
pub enum Location {
    /// Sign a record of a URL one of the controller's own identifiers is reached at.
    Add(LocationAdd),
}

#[derive(Args)]
pub struct LocationAdd {
    /// The identifier's alias or prefix.
    name: String,
    /// The URL, such as https://example.com/keri. Its scheme names the record.
    #[arg(long)]
    url: String,
}

pub fn run(command: Endpoint, global: &Global) -> Result<()> {
    match command {
        Endpoint::Add(c) => add(c, global),
        Endpoint::Show(c) => show(c, global),
    }
}

pub fn run_location(command: Location, global: &Global) -> Result<()> {
    match command {
        Location::Add(c) => location(c, global),
    }
}

/// Signs a reply as the identifier and takes it into the controller's own records.
fn sign_reply(session: &Session, pre: &str, reply: &Value) -> Result<Value> {
    let message = endorse(session, pre, reply)?;
    let taken = session.call("party.take", json!({ "stream": message, "local": true }))?;
    if let Some(refused) = taken["refused"].as_array().and_then(|r| r.first()) {
        return fail(format!(
            "the record was refused: {}",
            plain(&refused["reason"])
        ));
    }
    Ok(message)
}

/// Gives a signed record to an endpoint, with the signer's log ahead of it so that the
/// endpoint can check the signature. Whether it was given.
pub fn hand_to(session: &Session, eid: &str, pre: &str, message: &Value) -> Result<bool> {
    let Some(url) = place(session, eid)? else {
        return Ok(false);
    };
    let log = session.call("party.log", json!({ "pre": pre }))?;
    let mut stream = bytes_of(&log["stream"])?;
    stream.extend(bytes_of(message)?);
    Ok(net::publish(&url, &stream).is_ok())
}

fn add(c: Add, global: &Global) -> Result<()> {
    let session = open_with_keys(global)?;
    let pre = own_pre(&session, &c.name)?;
    let eid = resolve(session.file(), &c.eid)?;
    let reply = party::call(
        "endpoint.role",
        json!({
            "cid": pre, "role": c.role, "eid": eid, "dt": openkeri_net::now(),
            "allow": !c.remove,
        }),
    )?;
    let message = sign_reply(&session, &pre, &reply["message"])?;
    let given = hand_to(&session, &eid, &pre, &message)?;
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert("role".into(), json!(c.role));
    answer.insert("eid".into(), json!(eid));
    answer.insert("allowed".into(), json!(!c.remove));
    answer.insert("given".into(), json!(given));
    answer.insert("message".into(), message);
    print(global.json, answer, |a| {
        lines(&[
            ("identifier", plain(&a["pre"])),
            ("role", plain(&a["role"])),
            (
                "endpoint",
                format!(
                    "{} {}",
                    plain(&a["eid"]),
                    match a["allowed"] == true {
                        true => "added",
                        false => "removed",
                    }
                ),
            ),
            (
                "given to it",
                match a["given"] == true {
                    true => "yes".into(),
                    false => "no: its URL is not known, or it did not answer".into(),
                },
            ),
        ])
    });
    Ok(())
}

fn location(c: LocationAdd, global: &Global) -> Result<()> {
    let session = open_with_keys(global)?;
    let pre = own_pre(&session, &c.name)?;
    let Some((scheme, _)) = c.url.split_once("://") else {
        return fail(format!("'{}' is not a URL with a scheme", c.url));
    };
    let reply = party::call(
        "endpoint.location",
        json!({ "eid": pre, "scheme": scheme, "url": c.url, "dt": openkeri_net::now() }),
    )?;
    let message = sign_reply(&session, &pre, &reply["message"])?;
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert("scheme".into(), json!(scheme));
    answer.insert("url".into(), json!(c.url));
    answer.insert("message".into(), message);
    print(global.json, answer, |a| {
        lines(&[
            ("identifier", plain(&a["pre"])),
            ("location", plain(&a["url"])),
        ])
    });
    Ok(())
}

fn show(c: Show, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let pre = resolve(session.file(), &c.name)?;
    let roles: Vec<String> = match c.role {
        Some(role) => vec![role],
        None => ROLES.iter().map(|r| r.to_string()).collect(),
    };
    let mut listed = Vec::new();
    for role in &roles {
        let found = session.call("party.endpoints", json!({ "cid": pre, "role": role }))?;
        for eid in found["authorized"].as_array().into_iter().flatten() {
            let urls: Vec<Value> = found["endpoints"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|e| e["eid"] == *eid)
                .map(|e| e["url"].clone())
                .collect();
            listed.push(json!({ "role": role, "eid": eid, "urls": urls }));
        }
    }
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert("endpoints".into(), Value::Array(listed));
    print(global.json, answer, |a| {
        let items = a["endpoints"].as_array().cloned().unwrap_or_default();
        if items.is_empty() {
            return "no endpoint is known\n".into();
        }
        items
            .iter()
            .map(|e| {
                format!(
                    "{:<10} {}  {}\n",
                    plain(&e["role"]),
                    plain(&e["eid"]),
                    plain(&e["urls"])
                )
            })
            .collect()
    });
    Ok(())
}
