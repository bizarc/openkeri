//! `openkeri contact`: the aliases of identifiers that are not the controller's own, given when
//! their introductions were resolved.

use clap::{Args, Subcommand};
use openkeri::store::Store;
use serde_json::{json, Map, Value};

use crate::keeper::open_to_read;
use crate::out::{plain, print};
use crate::party::{ALIAS, CONTACT, OOBI};
use crate::{fail, Global, Result};

#[derive(Subcommand)]
pub enum Contact {
    /// List the contacts: each alias, its identifier, how far its log is held, and the
    /// introduction it came from. Needs no passcode.
    List,
    /// Give a contact another alias. Needs no passcode.
    Rename(Rename),
}

#[derive(Args)]
pub struct Rename {
    /// The alias it has.
    old: String,
    /// The alias to give it.
    new: String,
}

pub fn run(command: Contact, global: &Global) -> Result<()> {
    match command {
        Contact::List => list(global),
        Contact::Rename(c) => rename(c, global),
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn list(global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let mut listed = Vec::new();
    for (alias, pre) in session.file().range(CONTACT, &[])? {
        let pre = text(&pre);
        let held = session.call("party.state", json!({ "pre": pre }))?;
        let oobi = session.file().get(OOBI, pre.as_bytes())?.map(|u| text(&u));
        listed.push(json!({
            "alias": text(&alias), "pre": pre, "sn": held["identifier"]["sn"], "oobi": oobi,
        }));
    }
    let mut answer = Map::new();
    answer.insert("contacts".into(), Value::Array(listed));
    print(global.json, answer, |a| {
        let items = a["contacts"].as_array().cloned().unwrap_or_default();
        if items.is_empty() {
            return "no contacts\n".into();
        }
        items
            .iter()
            .map(|c| {
                format!(
                    "{:<12} {}  sn {}\n",
                    plain(&c["alias"]),
                    plain(&c["pre"]),
                    plain(&c["sn"])
                )
            })
            .collect()
    });
    Ok(())
}

fn rename(c: Rename, global: &Global) -> Result<()> {
    let mut session = open_to_read(global)?;
    let Some(pre) = session.file().get(CONTACT, c.old.as_bytes())? else {
        return fail(format!("'{}' is not the alias of a contact", c.old));
    };
    for table in [ALIAS, CONTACT] {
        if session.file().get(table, c.new.as_bytes())?.is_some() {
            return fail(format!("the alias '{}' is taken", c.new));
        }
    }
    let pre = text(&pre);
    session.remove(CONTACT, &c.old);
    session.put(CONTACT, &c.new, &pre);
    session.commit()?;
    let mut answer = Map::new();
    answer.insert("alias".into(), json!(c.new));
    answer.insert("pre".into(), json!(pre));
    print(global.json, answer, |a| {
        format!("{}  {}\n", plain(&a["alias"]), plain(&a["pre"]))
    });
    Ok(())
}
