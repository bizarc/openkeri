//! `openkeri mailbox`: what others left for the controller's identifiers at the hosts that keep
//! their mailboxes: receipts, replies, and the messages of exchanges, groups, delegation and
//! credentials. Each message is taken in as any other is, verified: a mailbox is not trusted for
//! what it holds.

use std::collections::BTreeMap;
use std::time::Duration;

use clap::{Args, Subcommand};
use openkeri::event::Message;
use openkeri::store::Store;
use serde_json::{json, Map, Value};

use crate::id::{endorse_query, own_pre};
use crate::keeper::open_with_keys;
use crate::log::{bytes_of, given};
use crate::out::{plain, print};
use crate::party::{self, Session, MAILBOX};
use crate::{fail, net, Global, Result};

/// The topics read: keripy's.
const TOPICS: [&str; 8] = [
    "/receipt",
    "/replay",
    "/reply",
    "/multisig",
    "/credential",
    "/delegate",
    "/challenge",
    "/oobi",
];

#[derive(Subcommand)]
pub enum Mailbox {
    /// Read what waits for an identifier at each host that keeps its mailbox, or at its
    /// witnesses where none is named, and take it in.
    Read(Read),
}

#[derive(Args)]
pub struct Read {
    /// The identifier's alias or prefix, or a group's: the controller's member reads the
    /// group's mailbox, signing for it.
    name: String,
    /// How long to wait for a host that has nothing yet, in seconds.
    #[arg(long, value_name = "SECONDS", default_value_t = 3)]
    wait: u64,
}

pub fn run(command: Mailbox, global: &Global) -> Result<()> {
    match command {
        Mailbox::Read(c) => read(c, global),
    }
}

/// The hosts that keep an identifier's mailbox, with a URL for each: its mailbox endpoints, or
/// else its witnesses.
fn hosts(session: &Session, pre: &str) -> Result<Vec<(String, Option<String>)>> {
    let reach = session.call("party.reach", json!({ "pre": pre }))?;
    let mut hosts = Vec::new();
    let listed = match (reach.get("each"), reach.get("one_of")) {
        (Some(Value::Array(each)), _) => each
            .iter()
            .filter(|h| h["forward"] == true)
            .cloned()
            .collect(),
        (_, Some(Value::Array(witnesses))) => witnesses.clone(),
        _ => vec![],
    };
    for host in listed {
        let eid = host["eid"].as_str().unwrap_or_default().to_string();
        let urls: Vec<String> = host["urls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|u| u.as_str().map(str::to_string))
            .collect();
        let url = ["https://", "http://"]
            .iter()
            .find_map(|s| urls.iter().find(|u| u.starts_with(s)).cloned());
        hosts.push((eid, url));
    }
    Ok(hosts)
}

fn read(c: Read, global: &Global) -> Result<()> {
    let mut session = open_with_keys(global)?;
    // A group's mailbox is read by the controller's member, whose key is one of the group's.
    let group = party::groups(session.file())?
        .into_iter()
        .map(|(_, g)| g)
        .find(|g| g["pre"] == crate::id::resolve(session.file(), &c.name).unwrap_or_default());
    let (pre, reader) = match &group {
        Some(g) => (plain(&g["pre"]), plain(&g["member"])),
        None => {
            let pre = own_pre(&session, &c.name)?;
            (pre.clone(), pre)
        }
    };
    let hosts = hosts(&session, &pre)?;
    if hosts.is_empty() {
        return fail(format!(
            "no host keeps the mailbox of '{}': it has no witnesses and no mailbox endpoint",
            c.name
        ));
    }
    let mut read = Vec::new();
    for (host, url) in hosts {
        let Some(url) = url else {
            read.push(json!({ "host": host, "reached": false, "messages": 0 }));
            continue;
        };
        let key = format!("{host} {pre}");
        let mut places: BTreeMap<String, u64> = session
            .file()
            .get(MAILBOX, key.as_bytes())?
            .and_then(|v| serde_json::from_slice(&v).ok())
            .unwrap_or_default();
        for topic in TOPICS {
            places.entry(topic.to_string()).or_insert(0);
        }
        let query = party::call(
            "routed.query",
            json!({
                "sender": reader, "dt": openkeri_net::now(), "route": "mbx",
                "q": { "pre": pre, "topics": places, "i": pre, "src": host },
            }),
        )?;
        let signed = endorse_query(&session, &reader, &query["message"])?;
        let Some(query) = Message::parse_bytes(&bytes_of(&signed)?)?
            .into_iter()
            .next()
        else {
            return fail("the signed query holds no message");
        };
        let deliveries = match net::mailbox(&url, &query, Duration::from_secs(c.wait)) {
            Ok(deliveries) => deliveries,
            Err(_) => {
                read.push(json!({ "host": host, "reached": false, "messages": 0 }));
                continue;
            }
        };
        let (mut taken, mut refused) = (0, Vec::new());
        let mut topics: BTreeMap<String, u64> = BTreeMap::new();
        for delivery in &deliveries {
            *topics.entry(delivery.topic.clone()).or_default() += 1;
            // Anyone may send to a mailbox: what is no message at all is refused, and the read
            // goes on past it, or it would stop every read after this one.
            if let Err(e) = Message::parse_bytes(&delivery.message) {
                refused.push(json!(e.0));
                continue;
            }
            // A request for approval waits for the delegator's operator, who approves it with
            // 'openkeri delegation approve': it is kept, not taken into the log.
            if delivery.topic == "/delegate"
                && crate::delegation::note_request(&mut session, &delivery.message, &host)?
            {
                taken += 1;
                continue;
            }
            // A group event proposed to a member is kept for 'openkeri group join', and the
            // message goes on to the log, which gathers the signatures it carries.
            if delivery.topic == "/multisig" {
                crate::group::note_proposal(&mut session, &delivery.message)?;
            }
            let answer =
                session.call("party.take", json!({ "stream": given(&delivery.message) }))?;
            // A message of the credential exchange is kept for 'openkeri exchange', after the
            // log takes it: a grant with the parts it embeds, a group's with the signatures.
            crate::exchange::note(&mut session, &delivery.message)?;
            taken += answer["taken"].as_array().map_or(0, Vec::len);
            for r in answer["refused"].as_array().into_iter().flatten() {
                refused.push(r["reason"].clone());
            }
        }
        openkeri::mailbox::read(&mut places, &deliveries);
        session.put(MAILBOX, &key, &json!(places).to_string());
        read.push(json!({
            "host": host, "reached": true, "messages": deliveries.len(), "topics": topics,
            "taken": taken, "refused": refused,
        }));
    }
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert("hosts".into(), Value::Array(read));
    print(global.json, answer, |a| {
        a["hosts"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|h| match h["reached"] == true {
                true => format!(
                    "{}  {} messages, {} taken{}\n",
                    plain(&h["host"]),
                    plain(&h["messages"]),
                    plain(&h["taken"]),
                    match h["refused"].as_array().is_none_or(Vec::is_empty) {
                        true => String::new(),
                        false => format!(", refused: {}", plain(&h["refused"])),
                    }
                ),
                false => format!("{}  not reached\n", plain(&h["host"])),
            })
            .collect()
    });
    Ok(())
}
