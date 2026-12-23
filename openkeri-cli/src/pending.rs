//! `openkeri pending`: what waits on others. Each command is one step; what it leaves waiting
//! is listed here, with the command that goes on with it.

use clap::Args;
use serde_json::{json, Map, Value};

use crate::id::alias_of;
use crate::keeper::open_to_read;
use crate::out::{plain, print};
use crate::witness::{awaiting, outbox};
use crate::{Global, Result};

#[derive(Args)]
pub struct Pending {}

pub fn run(_: Pending, global: &Global) -> Result<()> {
    let session = open_to_read(global)?;
    let waiting = session.call("party.waiting", json!({}))?;
    let mut items = Vec::new();
    for sent in outbox(session.file(), None)? {
        if sent.done() {
            continue;
        }
        let name = alias_of(session.file(), &sent.pre)?.unwrap_or(sent.pre.clone());
        let waits_for = match sent.witnessed {
            false => format!(
                "witness receipts: {} of {} needed",
                sent.receipts, sent.threshold
            ),
            true => format!(
                "the rest of its witnesses: {} of {} receipted",
                sent.receipts, sent.witnesses
            ),
        };
        items.push(json!({
            "kind": "receipts",
            "type": format!("sn {} of {name}", sent.sn),
            "pre": sent.pre,
            "sn": sent.sn,
            "said": sent.said,
            "witnessed": sent.witnessed,
            "waits_for": waits_for,
            "needs_code": sent.needs_code,
            "next": match sent.needs_code.first() {
                Some(witness) => format!(
                    "openkeri witness authenticate {name} --witness {witness}, then openkeri receipts gather {name}"
                ),
                None => format!("openkeri receipts gather {name}"),
            },
        }));
    }
    for record in awaiting(session.file(), None)? {
        let pre = plain(&record["pre"]);
        let name = alias_of(session.file(), &pre)?.unwrap_or(pre.clone());
        let delegator = plain(&record["delegator"]);
        let by = alias_of(session.file(), &delegator)?.unwrap_or(delegator.clone());
        items.push(json!({
            "kind": "approval",
            "type": format!("sn {} of {name}", plain(&record["sn"])),
            "pre": pre,
            "sn": record["sn"],
            "said": record["said"],
            "delegator": delegator,
            "waits_for": format!("approval by its delegator {by}"),
            "next": format!(
                "openkeri delegation request {name}, for the delegator; then openkeri delegation finish {name}"
            ),
        }));
    }
    for (pre, name, sn) in crate::offline::open_requests(&session)? {
        items.push(json!({
            "kind": "offline",
            "type": format!("sn {sn} of {name}"),
            "pre": pre,
            "sn": sn,
            "waits_for": "its offline key's signature",
            "next": format!(
                "openkeri offline sign <the request>, on the offline machine; then openkeri offline finish {name} <the answer>"
            ),
        }));
    }
    for p in crate::group::proposals(&session)? {
        let said = plain(&p["said"]);
        let next = match p["joined"] == true {
            true => {
                format!("openkeri mailbox read <own member>, then openkeri group finish {said}")
            }
            false => format!("openkeri group join {said} --member <own member>"),
        };
        items.push(json!({
            "kind": "group",
            "type": format!("{} of {}", plain(&p["route"]), plain(&p["gid"])),
            "said": said,
            "pre": p["gid"],
            "signed": p["signed"],
            "waits_for": match p["joined"] == true {
                true => "the other members' signatures",
                false => "a signature of the controller's own member",
            },
            "next": next,
        }));
    }
    for (said, event) in crate::credential::waiting(&session)? {
        let issuer = plain(&event["issuer"]);
        let name = alias_of(session.file(), &issuer)?.unwrap_or(issuer.clone());
        items.push(json!({
            "kind": "registry",
            "type": format!("registry event of {}", plain(&event["registry"])),
            "said": said,
            "pre": event["registry"],
            "waits_for": match crate::credential::holds(&session, &issuer, &plain(&event["anchor_said"])) {
                true => format!("its backers' signatures: {} of its backers must sign", plain(&event["threshold"])),
                false => format!("witness receipts on its anchor, sn {} of {name}", plain(&event["anchor_sn"])),
            },
            "next": format!("openkeri receipts gather {name}"),
        }));
    }
    for m in crate::exchange::held_messages(&session)? {
        if m["turn"] != "yours" {
            continue;
        }
        items.push(json!({
            "kind": "exchange",
            "type": format!("{} {}", plain(&m["step"]), plain(&m["said"])),
            "said": m["said"],
            "pre": m["to"],
            "waits_for": "an answer of the controller's own",
            "next": m["next"].as_array().into_iter().flatten().map(plain).collect::<Vec<_>>().join(", or "),
        }));
    }
    for m in crate::exchange::proposals(&session)? {
        let joined = m["joined"] == true;
        items.push(json!({
            "kind": "group exchange",
            "type": format!("{} {}", plain(&m["step"]), plain(&m["said"])),
            "said": m["said"],
            "pre": m["gid"],
            "waits_for": match joined {
                true => "the signatures of the group's other members",
                false => "the signature of the controller's member",
            },
            "next": match joined {
                true => "openkeri mailbox read <the group>, then the other members join".to_string(),
                false => plain(&m["next"]),
            },
        }));
    }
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
