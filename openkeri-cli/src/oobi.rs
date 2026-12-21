//! `openkeri oobi`: introductions. An introduction is a URL; what its endpoint answers with is
//! taken in only as far as it verifies: key event logs by the log, and signed endpoint and
//! location records by the endpoint records.

use clap::{Args, Subcommand};
use openkeri::store::Store;
use serde_json::{json, Map, Value};

use crate::keeper::open_to_read;
use crate::out::{lines, plain, print};
use crate::party::{self, ALIAS, CONTACT};
use crate::{fail, net, Global, Result};

/// The introductions followed from one: an answer that is itself introductions is followed,
/// this many times at most.
const HOPS: usize = 4;

#[derive(Subcommand)]
pub enum Oobi {
    /// Fetch an introduction and take in what it gives, verified: the identifier's log, and the
    /// endpoints and URLs it signed for. Needs no passcode.
    Resolve(Resolve),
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
    let (mut due, mut endpoints, mut data) = (vec![c.url.clone()], Vec::new(), None);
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
                endpoints.extend(found.iter().cloned());
            }
            if let Some(found) = introduced.get("data") {
                data = Some(found.clone());
            }
        }
        due = next;
    }
    if let (Some(alias), Some(id)) = (&c.alias, &id) {
        session.put(CONTACT, alias, id);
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
    print(global.json, answer, |a| {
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
    });
    Ok(())
}
