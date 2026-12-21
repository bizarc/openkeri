//! Sending messages to another identifier the way its records say it is reached, as keripy
//! sends them: as they are to each endpoint of its own in the controller or agent role, and
//! wrapped in a forwarding message (`/fwd`, under a topic) for each host that keeps its
//! mailbox; or, where it has neither, wrapped for one of its witnesses. The sender signs each
//! forwarding message, and its log goes first to a host that forwards, which checks the
//! signature.

use openkeri::event::Message;
use serde_json::{json, Value};

use crate::log::{bytes_of, given};
use crate::out::plain;
use crate::party::Session;
use crate::{fail, net, Result};

/// Signs a forwarding message as the sender, under its latest establishment event.
fn sign_forward(session: &Session, sender: &str, mut forward: Message) -> Result<Message> {
    let signed = crate::id::endorse(session, sender, &given(&forward.event.raw))?;
    let Some(signed) = Message::parse_bytes(&bytes_of(&signed)?)?
        .into_iter()
        .next()
    else {
        return fail("the signed forwarding message holds no message");
    };
    forward.endorsements = signed.endorsements;
    Ok(forward)
}

/// The log the controller holds of an identifier, or nothing.
fn log_of(session: &Session, pre: &str) -> Result<Vec<u8>> {
    match session.call("party.log", json!({ "pre": pre })) {
        Ok(log) => bytes_of(&log["stream"]),
        Err(_) => Ok(Vec::new()),
    }
}

/// Sends messages from `sender`, one of the controller's own identifiers, to `recipient`
/// under `topic`. Gives the hosts that took every message, and fails where none did.
pub fn deliver(
    session: &Session,
    sender: &str,
    recipient: &str,
    topic: &str,
    messages: &[Message],
) -> Result<Vec<String>> {
    let reach = session.call("party.reach", json!({ "pre": recipient }))?;
    let (hosts, one_is_enough) = match (reach.get("each"), reach.get("one_of")) {
        (Some(Value::Array(each)), _) => (each.clone(), false),
        (_, Some(Value::Array(witnesses))) => (witnesses.clone(), true),
        _ => {
            return fail(format!(
                "no endpoint, mailbox or witness of {recipient} is known: resolve its \
                 introduction first"
            ))
        }
    };
    let now = openkeri_net::now();
    let sender_log = log_of(session, sender)?;
    let mut took = Vec::new();
    let mut why = None;
    for host in hosts {
        let eid = plain(&host["eid"]);
        let urls: Vec<String> = host["urls"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|u| u.as_str().map(str::to_string))
            .collect();
        let Some(url) = ["https://", "http://"]
            .iter()
            .find_map(|s| urls.iter().find(|u| u.starts_with(s)).cloned())
        else {
            continue;
        };
        let forward = host["forward"] == true || one_is_enough;
        let sent = match forward {
            true => {
                let _ = net::publish(&url, &sender_log);
                let mut wrapped = Vec::new();
                for message in messages {
                    let forwarding =
                        openkeri::mailbox::forwarding(sender, &now, recipient, topic, message)?;
                    wrapped.push(sign_forward(session, sender, forwarding)?);
                }
                wrapped
            }
            false => messages.to_vec(),
        };
        let mut all = true;
        for message in &sent {
            match net::post(&url, message, &eid) {
                Ok((status, _)) if status < 300 => {}
                Ok((status, reason)) => {
                    all = false;
                    why = Some(match reason.is_empty() {
                        true => format!("{eid} answered {status}"),
                        false => format!("{eid} answered {status}: {reason}"),
                    });
                }
                Err(e) => {
                    all = false;
                    why = Some(format!("{eid}: {}", e.0));
                }
            }
        }
        if all {
            took.push(eid);
            if one_is_enough {
                break;
            }
        }
    }
    if took.is_empty() {
        return fail(format!(
            "no host took the messages for {recipient}: {}",
            why.unwrap_or_else(|| "no URL over http is known".into())
        ));
    }
    Ok(took)
}
