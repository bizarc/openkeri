//! A mailbox: messages held for a party that has no server of its own, and
//! given to it when it asks.
//!
//! A controller that is offline, or that never listens, names a witness or
//! another host as the place its messages go. A sender wraps a message in a
//! forwarding message (an `exn` with route `/fwd`) addressed to that host,
//! which keeps the wrapped message under the recipient and a topic. The
//! recipient asks with a signed query on route `mbx`, naming for each topic
//! the first place it has not read, and is sent what is held from there on.
//!
//! This is keripy's form, on every point a peer can see:
//!
//! - a topic is a name such as `/receipt`, `/replay`, `/reply`, `/delegate`,
//!   `/multisig`, `/credential` or `/challenge`; a forwarding message names
//!   it without the slash;
//! - the forwarding message carries the recipient and topic in `q`, the
//!   wrapped event in `e` under `evt`, and the wrapped message's attachments
//!   as pathed material at `-e-evt`;
//! - the query carries `pre`, `topics`, `i` and `src` in `q`;
//! - the answer is a stream of server-sent events, each with the message's
//!   place as `id`, its topic as `event` and the message as `data`.
//!
//! Nothing here opens a connection or reads a clock. A host answers the
//! query with [`Mailbox::events`], and may keep the connection open and send
//! what arrives later with the same call.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::error::{err, Result};
use crate::event::{Event, Format, Message, Pathed};
use crate::kel::Log;
use crate::routed::{self, Checked, Heading};
use crate::said::{self, Sad};
use crate::store::{self, Change, Persist, Saved, Store};

/// The route of the message that forwards another.
pub const FORWARD: &str = "/fwd";

/// The route of the query that reads a mailbox.
pub const QUERY: &str = "mbx";

/// The content type of the answer to a mailbox query.
pub const EVENT_STREAM: &str = "text/event-stream";

/// How long, in milliseconds, a reader is told to wait before it asks again.
pub const RETRY: u64 = 5000;

const TABLE: &str = "mailbox.message";

/// A topic as it is kept and queried: with its leading slash.
fn topic_name(topic: &str) -> String {
    format!("/{}", topic.trim_start_matches('/'))
}

/// The messages held for each recipient, by topic, in the order they came.
#[derive(Debug, Clone, Default)]
pub struct Mailbox {
    held: BTreeMap<(String, String), Vec<Vec<u8>>>,
    fresh: Vec<(String, String, u64)>,
}

impl Mailbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// Keeps a message for `pre` under a topic, and gives its place there.
    pub fn put(&mut self, pre: &str, topic: &str, message: &[u8]) -> u64 {
        let topic = topic_name(topic);
        let held = self
            .held
            .entry((pre.to_string(), topic.clone()))
            .or_default();
        held.push(message.to_vec());
        let place = held.len() as u64 - 1;
        self.fresh.push((pre.to_string(), topic, place));
        place
    }

    /// The messages held for `pre` under a topic from a place on, each with its place.
    pub fn from(&self, pre: &str, topic: &str, from: u64) -> Vec<(u64, &[u8])> {
        let held = self.held.get(&(pre.to_string(), topic_name(topic)));
        held.into_iter()
            .flat_map(|held| held.iter().enumerate())
            .skip(usize::try_from(from).unwrap_or(usize::MAX))
            .map(|(place, message)| (place as u64, message.as_slice()))
            .collect()
    }

    /// How many messages are held for `pre` under a topic.
    pub fn count(&self, pre: &str, topic: &str) -> u64 {
        let held = self.held.get(&(pre.to_string(), topic_name(topic)));
        held.map_or(0, |held| held.len() as u64)
    }

    /// What a reader is sent: each message held for `pre` under the topics it asked for, from
    /// the place it named, as server-sent events. Each topic's place moves past what was sent,
    /// so the next call gives only what came since. Empty when nothing new is held.
    pub fn events(&self, pre: &str, topics: &mut BTreeMap<String, u64>) -> Vec<u8> {
        let mut out = Vec::new();
        for (topic, next) in topics.iter_mut() {
            for (place, message) in self.from(pre, topic, *next) {
                out.extend(format!("id: {place}\nevent: {topic}\nretry: {RETRY}\ndata: ").bytes());
                out.extend(message);
                out.extend(b"\n\n");
                *next = place + 1;
            }
        }
        out
    }

    /// Takes a forwarding message: checks who sent it, and keeps the message it wraps for the
    /// recipient it names. A sender whose log is not held cannot be checked yet, and nothing
    /// is kept. The wrapped message is kept as it is, unread: its recipient judges it.
    pub fn forward(&mut self, message: &Message, log: &Log) -> Result<Checked> {
        let checked = routed::authenticate(message, log)?;
        if matches!(checked, Checked::Waits(_)) {
            return Ok(checked);
        }
        let (pre, topic, wrapped) = forwarded(message)?;
        self.put(&pre, &topic, &wrapped.encode_bytes()?);
        Ok(checked)
    }

    /// The mailbox a store holds.
    pub fn open(store: &dyn Store) -> Result<Self> {
        let mut mailbox = Self::new();
        for (key, value) in store.range(TABLE, &[])? {
            let parts = store::parts(&key)?;
            let [pre, topic, place] = parts.as_slice() else {
                return err(
                    "a stored mailbox message is not under a recipient, a topic and a place",
                );
            };
            let held = mailbox
                .held
                .entry((pre.clone(), topic.clone()))
                .or_default();
            if store::number_of(place)? != held.len() as u128 {
                return err(format!(
                    "the store's mailbox for {pre} under {topic} skips a place"
                ));
            }
            held.push(value);
        }
        Ok(mailbox)
    }
}

impl Persist for Mailbox {
    /// Each message is one record under its recipient, its topic and its place.
    fn changes(&mut self, _saved: &mut Saved) -> Result<Vec<Change>> {
        let fresh = std::mem::take(&mut self.fresh);
        Ok(fresh
            .into_iter()
            .map(|(pre, topic, place)| {
                let message = self.held[&(pre.clone(), topic.clone())][place as usize].clone();
                let key = store::key(&[&pre, &topic, &store::number(u128::from(place))]);
                Change::put(TABLE, key, message)
            })
            .collect())
    }
}

/// The first bytes of an answer to a mailbox query: how long the reader waits before it asks
/// again.
pub fn opening() -> Vec<u8> {
    format!("retry: {RETRY}\n\n").into_bytes()
}

/// A message wrapped for forwarding to `recipient` under a topic: the `exn` to be signed by
/// its sender, with the wrapped message's attachments in place. The caller adds the sender's
/// signatures and sends it to the host that keeps the recipient's mailbox.
pub fn forwarding(
    sender: &str,
    dt: &str,
    recipient: &str,
    topic: &str,
    wrapped: &Message,
) -> Result<Message> {
    let mut q = Sad::new();
    q.insert("pre".into(), Value::String(recipient.into()));
    q.insert(
        "topic".into(),
        Value::String(topic.trim_start_matches('/').into()),
    );
    let e = routed::embed(vec![("evt", Value::Object(wrapped.event.ked.clone()))])?;
    let heading = Heading {
        sender,
        dt,
        route: FORWARD,
    };
    let event = routed::exchange_with(heading, "", None, q, Sad::new(), e, Format::V1)?;
    let mut message = Message::new(event, vec![]);
    message.pathed.push(Pathed::of("-e-evt", wrapped));
    Ok(message)
}

/// The recipient, the topic and the wrapped message of a forwarding message.
pub fn forwarded(message: &Message) -> Result<(String, String, Message)> {
    let event = &message.event;
    if event.ilk() != "exn" || said::text(&event.ked, "r")? != FORWARD {
        return err("the message is not a forwarding message");
    }
    let q = event.ked.get("q").and_then(Value::as_object);
    let named = |label: &str| q.and_then(|q| q.get(label)).and_then(Value::as_str);
    let (Some(pre), Some(topic)) = (named("pre"), named("topic")) else {
        return err("a forwarding message names its recipient and its topic in 'q'");
    };
    let Some((_, path)) = routed::embedded(event, "evt") else {
        return err("a forwarding message holds no message to forward");
    };
    let wrapped = match message.pathed.iter().find(|p| p.path == path) {
        Some(pathed) => pathed.message(event)?,
        None => Pathed::new(&path).message(event)?,
    };
    Ok((pre.into(), topic_name(topic), wrapped))
}

/// The query that reads `pre`'s mailbox at the host `src`, from the place given for each
/// topic. It is signed by `pre`, or by a member of the group `pre` names.
pub fn query(
    sender: &str,
    dt: &str,
    pre: &str,
    src: &str,
    topics: &BTreeMap<String, u64>,
) -> Result<Event> {
    let mut q = Sad::new();
    q.insert("pre".into(), Value::String(pre.into()));
    let topics: Sad = topics
        .iter()
        .map(|(topic, next)| (topic_name(topic), Value::from(*next)))
        .collect();
    q.insert("topics".into(), Value::Object(topics));
    q.insert("i".into(), Value::String(pre.into()));
    q.insert("src".into(), Value::String(src.into()));
    let heading = Heading {
        sender,
        dt,
        route: QUERY,
    };
    routed::query(heading, "", q, Format::V1)
}

/// Whose mailbox a query reads and from where: the recipient, and the next place for each
/// topic. Nothing where the message is not a mailbox query.
pub fn asked(event: &Event) -> Option<(String, BTreeMap<String, u64>)> {
    if event.ilk() != "qry" || said::text(&event.ked, "r").ok()?.trim_start_matches('/') != QUERY {
        return None;
    }
    let q = event.ked.get("q")?.as_object()?;
    let pre = q.get("i").or_else(|| q.get("pre"))?.as_str()?;
    let topics = q
        .get("topics")?
        .as_object()?
        .iter()
        .map(|(topic, next)| (topic_name(topic), next.as_u64().unwrap_or(0)))
        .collect();
    Some((pre.to_string(), topics))
}

/// Whether the one who signed a query may read `pre`'s mailbox: `pre` itself, or an identifier
/// one of whose current keys is among `pre`'s, as a member of a group signs for the group.
pub fn may_read(checked: &Checked, pre: &str, log: &Log) -> bool {
    let Checked::By(authors) = checked else {
        return false;
    };
    let keys = |of: &str| {
        log.kel(of)
            .and_then(|kel| kel.state())
            .map(|s| s.keys.clone())
    };
    let own = keys(pre).unwrap_or_default();
    authors.iter().any(|author| {
        author.pre == pre
            || keys(&author.pre).is_some_and(|theirs| theirs.iter().any(|key| own.contains(key)))
    })
}

/// One message a mailbox gave: its place under its topic, and the message's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub place: u64,
    pub topic: String,
    pub message: Vec<u8>,
}

/// The messages in the answer to a mailbox query, as far as it has arrived whole. An event
/// that is cut short, or lacks its place, its topic or its message, is left out.
pub fn deliveries(stream: &[u8]) -> Vec<Delivery> {
    let text = String::from_utf8_lossy(stream);
    let mut out = Vec::new();
    // An event ends at a blank line; what follows the last one is still arriving.
    let whole = text.rfind("\n\n").map_or("", |end| &text[..end]);
    for event in whole.split("\n\n") {
        let (mut place, mut topic, mut message) = (None, None, None);
        for line in event.lines() {
            match line.split_once(": ") {
                Some(("id", value)) => place = value.trim().parse::<u64>().ok(),
                Some(("event", value)) => topic = Some(value.trim().to_string()),
                Some(("data", value)) => message = Some(value.as_bytes().to_vec()),
                _ => {}
            }
        }
        if let (Some(place), Some(topic), Some(message)) = (place, topic, message) {
            out.push(Delivery {
                place,
                topic,
                message,
            });
        }
    }
    out
}

/// Moves each topic's place past what was delivered, so the next query asks for what is new.
pub fn read(topics: &mut BTreeMap<String, u64>, deliveries: &[Delivery]) {
    for delivery in deliveries {
        let next = topics.entry(topic_name(&delivery.topic)).or_insert(0);
        *next = (*next).max(delivery.place + 1);
    }
}
