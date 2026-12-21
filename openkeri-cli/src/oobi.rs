//! `openkeri oobi`: introductions. An introduction is a URL; what its endpoint answers with is
//! taken in only as far as it verifies: key event logs by the log, and signed endpoint and
//! location records by the endpoint records.

use clap::{Args, Subcommand};
use openkeri::store::Store;
use serde_json::{json, Map, Value};

use crate::keeper::open_to_read;
use crate::out::{lines, plain, print};
use crate::party::{self, Session, ALIAS, CONTACT, OOBI};
use crate::{fail, net, Global, Result};

/// The introductions followed from one: an answer that is itself introductions is followed,
/// this many times at most.
const HOPS: usize = 4;

#[derive(Subcommand)]
pub enum Oobi {
    /// Fetch an introduction and take in what it gives, verified: the identifier's log, and the
    /// endpoints and URLs it signed for. Needs no passcode.
    Resolve(Resolve),
    /// Give the introduction URLs of an identifier: one for each endpoint that plays the role
    /// for it, at each URL the endpoint signed for. Needs no passcode.
    Make(Make),
}

#[derive(Args)]
pub struct Make {
    /// The identifier's alias or prefix.
    name: String,
    /// The role of the endpoints: witness (its witnesses), controller, mailbox, watcher, or
    /// another role an endpoint record names.
    #[arg(long, default_value = "witness")]
    role: String,
}

#[derive(Args)]
pub struct Resolve {
    /// The introduction's URL, such as http://host:5642/oobi/{prefix}/controller.
    url: String,
    /// A local name for the identifier introduced, used in place of its prefix in later
    /// commands, such as --witness.
    #[arg(long)]
    alias: Option<String>,
}

pub fn run(command: Oobi, global: &Global) -> Result<()> {
    match command {
        Oobi::Resolve(c) => resolve(c, global),
        Oobi::Make(c) => make(c, global),
    }
}

fn resolve(c: Resolve, global: &Global) -> Result<()> {
    let parsed = party::call("oobi.parse", json!({ "url": c.url }))?;
    let id = parsed.get("id").and_then(Value::as_str).map(str::to_string);
    let mut session = open_to_read(global)?;
    if let Some(alias) = &c.alias {
        let Some(id) = &id else {
            return fail("a blind introduction names no identifier to give an alias to");
        };
        for table in [ALIAS, CONTACT] {
            if let Some(held) = session.file().get(table, alias.as_bytes())? {
                if held != id.as_bytes() || table == ALIAS {
                    return fail(format!("the alias '{alias}' is taken"));
                }
            }
        }
    }
    let (endpoints, data) = follow(&session, &c.url)?;
    if let (Some(alias), Some(id)) = (&c.alias, &id) {
        session.put(CONTACT, alias, id);
    }
    if let Some(id) = &id {
        session.put(OOBI, id, &c.url);
    }
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("url".into(), json!(c.url));
    answer.insert("pre".into(), json!(id));
    answer.insert("alias".into(), json!(c.alias));
    answer.insert(
        "role".into(),
        parsed.get("role").cloned().unwrap_or(Value::Null),
    );
    answer.insert("endpoints".into(), Value::Array(endpoints));
    if let Some(data) = data {
        answer.insert("data".into(), data);
    }
    print(global.json, answer, resolved_lines);
    Ok(())
}

/// Fetches an introduction and takes in what it gives, following introductions it leads to:
/// gives the endpoints found, and the data a URL named by its digest gave. The caller commits.
pub fn follow(session: &Session, url: &str) -> Result<(Vec<Value>, Option<Value>)> {
    let (mut due, mut endpoints, mut data) = (vec![url.to_string()], Vec::new(), None);
    let mut hops = 0;
    while !due.is_empty() {
        hops += 1;
        if hops > HOPS {
            return fail(format!(
                "the introduction leads to more introductions than the {HOPS} followed"
            ));
        }
        let mut next = Vec::new();
        for url in due {
            let mut args = json!({ "url": url });
            for (name, value) in net::get(&url)? {
                args[name] = value;
            }
            let introduced = session.call("party.introduced", args)?;
            if let Some(more) = introduced.get("more").and_then(Value::as_array) {
                next.extend(more.iter().filter_map(|u| u.as_str().map(str::to_string)));
            }
            if let Some(found) = introduced.get("endpoints").and_then(Value::as_array) {
                for endpoint in found {
                    if !endpoints.contains(endpoint) {
                        endpoints.push(endpoint.clone());
                    }
                }
            }
            if let Some(found) = introduced.get("data") {
                data = Some(found.clone());
            }
        }
        due = next;
    }
    Ok((endpoints, data))
}

fn resolved_lines(a: &Map<String, Value>) -> String {
    let mut out = lines(&[
        ("introduced", plain(&a["pre"])),
        ("alias", plain(&a["alias"])),
        ("role", plain(&a["role"])),
    ]);
    let found = a["endpoints"].as_array().cloned().unwrap_or_default();
    if found.is_empty() && !a.contains_key("data") {
        out.push_str("endpoints  none proven\n");
    }
    for endpoint in found {
        out.push_str(&format!(
            "endpoint   {}  {}\n",
            plain(&endpoint["eid"]),
            plain(&endpoint["url"])
        ));
    }
    if a.contains_key("data") {
        out.push_str("data       taken, its digest checked\n");
    }
    out
}

fn make(c: Make, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let pre = crate::id::resolve(session.file(), &c.name)?;
    let found = session.call("party.endpoints", json!({ "cid": pre, "role": c.role }))?;
    let urls: Vec<Value> = found["endpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|e| matches!(e["scheme"].as_str(), Some("http" | "https")))
        .map(|e| {
            let base = e["url"].as_str().unwrap_or_default().trim_end_matches('/');
            let eid = e["eid"].as_str().unwrap_or_default();
            json!(format!("{base}/oobi/{pre}/{}/{eid}", c.role))
        })
        .collect();
    if urls.is_empty() {
        return fail(format!(
            "no endpoint with a known URL plays the role {} for {}",
            c.role, c.name
        ));
    }
    let mut answer = Map::new();
    answer.insert("pre".into(), json!(pre));
    answer.insert("role".into(), json!(c.role));
    answer.insert("urls".into(), Value::Array(urls));
    print(global.json, answer, |a| {
        a["urls"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|u| format!("{}\n", plain(u)))
            .collect()
    });
    Ok(())
}
