//! `openkeri pending`: what waits on others. Each command is one step; what it leaves waiting
//! is listed here, with the command that goes on with it.

use clap::Args;
use serde_json::{json, Map, Value};

use crate::keeper::open_to_read;
use crate::out::{plain, print};
use crate::{Global, Result};

#[derive(Args)]
pub struct Pending {}

pub fn run(_: Pending, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let waiting = session.call("party.waiting", json!({}))?;
    let mut items = Vec::new();
    for message in waiting["waiting"].as_array().into_iter().flatten() {
        items.push(json!({
            "kind": "message",
            "type": message["type"],
            "said": message["said"],
            "waits_for": "the log of its signer",
            "next": "openkeri log import <the signer's log>",
        }));
    }
    let mut answer = Map::new();
    answer.insert("pending".into(), Value::Array(items));
    print(global.json, answer, |a| {
        let items = a["pending"].as_array().cloned().unwrap_or_default();
        if items.is_empty() {
            return "nothing is pending\n".into();
        }
        items
            .iter()
            .map(|i| {
                format!(
                    "{} {}  waits for {}\n  next: {}\n",
                    plain(&i["type"]),
                    plain(&i["said"]),
                    plain(&i["waits_for"]),
                    plain(&i["next"])
                )
            })
            .collect()
    });
    Ok(())
}
