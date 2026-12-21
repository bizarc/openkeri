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

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde_json::Value;

use crate::endpoint::Endpoints;
use crate::error::{err, Result};
use crate::event::{Event, Format, Message, Pathed};
use crate::kel::Log;
use crate::routed::{self, Checked, Heading};
use crate::said::{self, Sad};
use crate::store::{self, Change, Persist, Reader, Saved, Store};

/// The route of the message that forwards another.
pub const FORWARD: &str = "/fwd";

/// The route of the query that reads a mailbox.
pub const QUERY: &str = "mbx";

/// The content type of the answer to a mailbox query.
pub const EVENT_STREAM: &str = "text/event-stream";

/// How long, in milliseconds, a reader is told to wait before it asks again.
pub const RETRY: u64 = 5000;

const TABLE: &str = "mailbox.message";
const ARRIVED: &str = "mailbox.arrived";
const FIRST: &str = "mailbox.first";
const WAITED: &str = "mailbox.waiting";

/// How many stored messages a mailbox reads at once when it opens.
const PAGE: usize = 256;

/// A topic as it is kept and queried: with its leading slash.
fn topic_name(topic: &str) -> String {
    format!("/{}", topic.trim_start_matches('/'))
}

/// The request header by which a reader asks for the answer as a plain stream of messages:
/// one that accepts a CESR content type, such as [`crate::http::CESR_STREAM`].
pub const ACCEPT: &str = "Accept";

/// The header of a plain answer that gives, for each topic, the place after the last message
/// sent: `/receipt=3,/reply=1`.
pub const NEXT: &str = "Keri-Mailbox-Next";

/// One message held, and when it came by the host's clock, where that is known. Where the
/// mailbox reads through its store, a message written to the store is not kept in memory: its
/// length is, and its bytes are read back when it is sent.
#[derive(Debug, Clone)]
struct Kept {
    bytes: Option<Vec<u8>>,
    len: usize,
    arrived: String,
}

/// The messages of one recipient under one topic. A place is never given twice: `first` is the
/// place of the oldest message still held, and moves up as messages are removed.
#[derive(Debug, Clone, Default)]
struct Shelf {
    first: u64,
    messages: VecDeque<Kept>,
}

impl Shelf {
    fn next(&self) -> u64 {
        self.first + self.messages.len() as u64
    }
}

type Place = (String, String, u64);

/// The messages held for each recipient, by topic, in the order they came.
#[derive(Debug, Clone, Default)]
pub struct Mailbox {
    held: BTreeMap<(String, String), Shelf>,
    fresh: Vec<Place>,
    /// Places whose time of arrival was set after the message was stored.
    stamped: Vec<Place>,
    /// Places removed since the last write.
    gone: Vec<Place>,
    /// Shelves whose first place moved since the last write.
    moved: BTreeSet<(String, String)>,
    /// Queries for a log that wait for an event of it to anchor a seal: the place each came
    /// in, who asked, whose log, and the seal. The oldest goes first past [`WAITING`]. Each is
    /// a record in the store, so that a host that starts again still answers it.
    waiting: VecDeque<(u64, String, String, Value)>,
    /// The place the next query that waits gets.
    next_wait: u64,
    /// The store the messages are read back from, where the mailbox reads through it.
    through: Option<Reader>,
}

/// How many queries a mailbox holds that wait for a seal to be anchored.
pub const WAITING: usize = 1024;

/// Whether a message can travel as the data of a server-sent event: text on one line.
fn is_text(message: &[u8]) -> bool {
    std::str::from_utf8(message).is_ok_and(|text| !text.contains(['\n', '\r']))
}

impl Mailbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// Holds a query by `asker` for the log of `pre` until an event of that log anchors
    /// `seal`, as keripy's witness holds a `logs` query that names an anchor.
    pub fn wait(&mut self, asker: &str, pre: &str, seal: &Value) {
        let held = self
            .waiting
            .iter()
            .any(|(_, a, p, s)| a == asker && p == pre && s == seal);
        if !held {
            self.waiting.push_back((
                self.next_wait,
                asker.to_string(),
                pre.to_string(),
                seal.clone(),
            ));
            self.next_wait += 1;
        }
        while self.waiting.len() > WAITING {
            self.waiting.pop_front();
        }
    }

    /// Answers the queries that waited for a seal the log of `pre` now anchors: each asker
    /// gets the log under `/replay`. It gives how many were answered.
    pub fn answer(&mut self, log: &Log, pre: &str, now: &str) -> Result<usize> {
        let Some(kel) = log.kel(pre) else {
            return Ok(0);
        };
        let messages = kel.replay_messages();
        let anchors = |seal: &Value| messages.iter().any(|m| m.event.anchors().contains(seal));
        let (ready, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.waiting)
            .into_iter()
            .partition(|(_, _, of, seal)| of == pre && anchors(seal));
        self.waiting = rest.into();
        for (_, asker, _, _) in &ready {
            for message in &messages {
                self.put_at(asker, "/replay", &message.encode_bytes()?, now);
            }
        }
        Ok(ready.len())
    }

    /// Keeps a message for `pre` under a topic, and gives its place there. When it came is not
    /// recorded: [`Mailbox::trim`] counts it from the first trim that finds it.
    pub fn put(&mut self, pre: &str, topic: &str, message: &[u8]) -> u64 {
        self.put_at(pre, topic, message, "")
    }

    /// Keeps a message for `pre` under a topic, with the time it came by the host's clock, and
    /// gives its place there.
    pub fn put_at(&mut self, pre: &str, topic: &str, message: &[u8], now: &str) -> u64 {
        let topic = topic_name(topic);
        let shelf = self
            .held
            .entry((pre.to_string(), topic.clone()))
            .or_default();
        let place = shelf.next();
        shelf.messages.push_back(Kept {
            bytes: Some(message.to_vec()),
            len: message.len(),
            arrived: now.to_string(),
        });
        self.fresh.push((pre.to_string(), topic, place));
        place
    }

    /// The messages held for `pre` under a topic from a place on, each with its place. A
    /// message the store no longer gives back is passed over.
    pub fn from(&self, pre: &str, topic: &str, from: u64) -> Vec<(u64, Vec<u8>)> {
        let topic = topic_name(topic);
        let Some(shelf) = self.held.get(&(pre.to_string(), topic.clone())) else {
            return Vec::new();
        };
        let skip = usize::try_from(from.saturating_sub(shelf.first)).unwrap_or(usize::MAX);
        shelf
            .messages
            .iter()
            .enumerate()
            .skip(skip)
            .filter_map(|(at, kept)| {
                let place = shelf.first + at as u64;
                let bytes = match &kept.bytes {
                    Some(bytes) => bytes.clone(),
                    None => self.read_back(pre, &topic, place)?,
                };
                Some((place, bytes))
            })
            .collect()
    }

    /// A message the store holds, where the mailbox reads through it.
    fn read_back(&self, pre: &str, topic: &str, place: u64) -> Option<Vec<u8>> {
        let key = store::key(&[pre, topic, &store::number(u128::from(place))]);
        self.through.as_ref()?.get(TABLE, &key).ok()?
    }

    /// How many messages are held for `pre` under a topic.
    pub fn count(&self, pre: &str, topic: &str) -> u64 {
        let shelf = self.held.get(&(pre.to_string(), topic_name(topic)));
        shelf.map_or(0, |shelf| shelf.messages.len() as u64)
    }

    /// The place the next message for `pre` under a topic is given: one past the last, whether
    /// or not the earlier ones are still held.
    pub fn next(&self, pre: &str, topic: &str) -> u64 {
        let shelf = self.held.get(&(pre.to_string(), topic_name(topic)));
        shelf.map_or(0, Shelf::next)
    }

    /// How many bytes of messages are held for `pre`, over every topic.
    pub fn size(&self, pre: &str) -> usize {
        self.held
            .iter()
            .filter(|((held, _), _)| held == pre)
            .flat_map(|(_, shelf)| shelf.messages.iter())
            .map(|kept| kept.len)
            .sum()
    }

    /// What a reader is sent: each message held for `pre` under the topics it asked for, from
    /// the place it named, as server-sent events. Each topic's place moves past what was sent,
    /// so the next call gives only what came since. Empty when nothing new is held. A message
    /// that is not one line of text, such as an event in CBOR, cannot be the data of an event
    /// and is passed over: a reader that asks for a plain stream ([`Mailbox::stream`]) gets it.
    pub fn events(&self, pre: &str, topics: &mut BTreeMap<String, u64>) -> Vec<u8> {
        let mut out = Vec::new();
        for (topic, next) in topics.iter_mut() {
            for (place, message) in self.from(pre, topic, *next) {
                if is_text(&message) {
                    out.extend(
                        format!("id: {place}\nevent: {topic}\nretry: {RETRY}\ndata: ").bytes(),
                    );
                    out.extend(message);
                    out.extend(b"\n\n");
                }
                *next = place + 1;
            }
        }
        out
    }

    /// What a reader that asked for a plain stream is sent: each message held for `pre` under
    /// the topics it asked for, from the place it named, one after the other as they are, text
    /// or not. Each topic's place moves past what was sent; [`places`] writes the places for
    /// the answer's [`NEXT`] header.
    pub fn stream(&self, pre: &str, topics: &mut BTreeMap<String, u64>) -> Vec<u8> {
        let mut out = Vec::new();
        for (topic, next) in topics.iter_mut() {
            for (place, message) in self.from(pre, topic, *next) {
                out.extend(message);
                *next = place + 1;
            }
            // A reader that named a place before the oldest message held is moved up to it.
            *next = (*next).max(
                self.held
                    .get(&(pre.to_string(), topic.clone()))
                    .map_or(0, |s| s.first),
            );
        }
        out
    }

    /// Takes a forwarding message: checks who sent it, and keeps the message it wraps for the
    /// recipient it names. A sender whose log is not held cannot be checked yet, and nothing
    /// is kept. The wrapped message is kept as it is, unread: its recipient judges it.
    pub fn forward(&mut self, message: &Message, log: &Log) -> Result<Checked> {
        self.forward_at(message, log, "")
    }

    /// As [`Mailbox::forward`], with the time the message came by the host's clock.
    pub fn forward_at(&mut self, message: &Message, log: &Log, now: &str) -> Result<Checked> {
        let checked = routed::authenticate(message, log)?;
        if matches!(checked, Checked::Waits(_)) {
            return Ok(checked);
        }
        let (pre, topic, wrapped) = forwarded(message)?;
        self.put_at(&pre, &topic, &wrapped.encode_bytes()?, now);
        Ok(checked)
    }

    fn remove_first(&mut self, key: &(String, String)) -> usize {
        let Some(shelf) = self.held.get_mut(key) else {
            return 0;
        };
        let Some(kept) = shelf.messages.pop_front() else {
            return 0;
        };
        self.gone.push((key.0.clone(), key.1.clone(), shelf.first));
        shelf.first += 1;
        self.moved.insert(key.clone());
        kept.len
    }

    /// Removes what the host no longer keeps, oldest first, and gives how many messages went:
    /// every message that came before `before`, and then, for each recipient that holds more
    /// than `bytes` over all its topics, its oldest messages until it holds no more than that.
    /// With neither limit nothing is removed. `now` is the time by the host's clock: a message
    /// whose time of arrival is not known is taken to have come now.
    ///
    /// A place is never given again, so a reader's place still means what it did: it is sent
    /// what is held from there on.
    pub fn trim(&mut self, now: &str, before: Option<&str>, bytes: Option<usize>) -> usize {
        for ((pre, topic), shelf) in self.held.iter_mut() {
            for (at, kept) in shelf.messages.iter_mut().enumerate() {
                if kept.arrived.is_empty() {
                    kept.arrived = now.to_string();
                    self.stamped
                        .push((pre.clone(), topic.clone(), shelf.first + at as u64));
                }
            }
        }
        let keys: Vec<(String, String)> = self.held.keys().cloned().collect();
        let mut removed = 0;
        if let Some(before) = before {
            for key in &keys {
                while self.held[key]
                    .messages
                    .front()
                    .is_some_and(|kept| kept.arrived.as_str() < before)
                {
                    self.remove_first(key);
                    removed += 1;
                }
            }
        }
        if let Some(limit) = bytes {
            let mut recipients: Vec<&String> = keys.iter().map(|(pre, _)| pre).collect();
            recipients.dedup();
            for pre in recipients {
                let mut size = self.size(pre);
                while size > limit {
                    // The oldest message of the recipient is the oldest of its shelves' firsts.
                    let oldest = keys
                        .iter()
                        .filter(|(held, _)| held == pre)
                        .filter_map(|key| {
                            let kept = self.held[key].messages.front()?;
                            Some((kept.arrived.clone(), key))
                        })
                        .min();
                    let Some((_, key)) = oldest else { break };
                    size -= self.remove_first(key);
                    removed += 1;
                }
            }
        }
        removed
    }

    /// The mailbox a store holds.
    pub fn open(store: &dyn Store) -> Result<Self> {
        Self::opened(store, None)
    }

    /// The mailbox a store holds, read through the store: each message's place, length and
    /// time of arrival are held in memory, and its bytes are read back from the store when it
    /// is sent.
    pub fn open_through<S>(store: &S) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        Self::opened(store, Some(Reader::of(store)))
    }

    fn opened(store: &dyn Store, through: Option<Reader>) -> Result<Self> {
        let mut mailbox = Self::new();
        for (key, value) in store.range(FIRST, &[])? {
            let parts = store::parts(&key)?;
            let [pre, topic] = parts.as_slice() else {
                return err("a stored mailbox's first place is not under a recipient and a topic");
            };
            let first = std::str::from_utf8(&value)
                .ok()
                .and_then(|text| store::number_of(text).ok())
                .and_then(|n| u64::try_from(n).ok());
            let Some(first) = first else {
                return err("a stored mailbox's first place is not a number");
            };
            mailbox
                .held
                .entry((pre.clone(), topic.clone()))
                .or_default()
                .first = first;
        }
        let placed = |key: &[u8]| -> Result<(String, String, u128)> {
            let parts = store::parts(key)?;
            let [pre, topic, place] = parts.as_slice() else {
                return err(
                    "a stored mailbox message is not under a recipient, a topic and a place",
                );
            };
            Ok((pre.clone(), topic.clone(), store::number_of(place)?))
        };
        // The messages a page at a time, so that a mailbox that reads through its store never
        // holds more than a page of their bytes.
        let mut from: Vec<u8> = Vec::new();
        loop {
            let page = store.page(TABLE, &from, PAGE)?;
            let Some((last, _)) = page.last() else {
                break;
            };
            from = last.clone();
            from.push(0);
            for (key, value) in page {
                let (pre, topic, place) = placed(&key)?;
                let shelf = mailbox
                    .held
                    .entry((pre.clone(), topic.clone()))
                    .or_default();
                if place != u128::from(shelf.next()) {
                    return err(format!(
                        "the store's mailbox for {pre} under {topic} skips a place"
                    ));
                }
                shelf.messages.push_back(Kept {
                    len: value.len(),
                    bytes: through.is_none().then_some(value),
                    arrived: String::new(),
                });
            }
        }
        for (key, value) in store.range(ARRIVED, &[])? {
            let (pre, topic, place) = placed(&key)?;
            let kept = mailbox.held.get_mut(&(pre, topic)).and_then(|shelf| {
                let at = usize::try_from(place.checked_sub(u128::from(shelf.first))?).ok()?;
                shelf.messages.get_mut(at)
            });
            if let Some(kept) = kept {
                kept.arrived = String::from_utf8_lossy(&value).into_owned();
            }
        }
        for (key, value) in store.range(WAITED, &[])? {
            let place = std::str::from_utf8(&key)
                .ok()
                .and_then(|text| store::number_of(text).ok())
                .and_then(|n| u64::try_from(n).ok());
            let Some(place) = place else {
                return err("a stored query that waits is not under its place");
            };
            let Ok(Value::Array(fields)) = serde_json::from_slice::<Value>(&value) else {
                return err("a stored query that waits is not a list");
            };
            let [Value::String(asker), Value::String(pre), seal] = fields.as_slice() else {
                return err("a stored query that waits is its asker, a log and a seal");
            };
            mailbox
                .waiting
                .push_back((place, asker.clone(), pre.clone(), seal.clone()));
            mailbox.next_wait = place + 1;
        }
        mailbox.through = through;
        Ok(mailbox)
    }
}

impl Persist for Mailbox {
    /// Each message is one record under its recipient, its topic and its place, with the time
    /// it came as a second record where that is known. A shelf that lost its oldest messages
    /// has its first place as a record too, so that a place is not given again. A query that
    /// waits for a seal is a record under its place: its asker, the log and the seal.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let waiting = self
            .waiting
            .iter()
            .map(|(place, asker, pre, seal)| {
                let key = store::number(u128::from(*place)).into_bytes();
                let value = serde_json::json!([asker, pre, seal])
                    .to_string()
                    .into_bytes();
                (key, value)
            })
            .collect();
        let mut changes = saved.diff(WAITED, waiting);
        let key_of = |(pre, topic, place): &Place| {
            store::key(&[pre, topic, &store::number(u128::from(*place))])
        };
        let held = &self.held;
        let kept = |(pre, topic, place): &Place| {
            let shelf = held.get(&(pre.clone(), topic.clone()))?;
            let at = usize::try_from(place.checked_sub(shelf.first)?).ok()?;
            shelf.messages.get(at)
        };
        let fresh = std::mem::take(&mut self.fresh);
        for place in &fresh {
            // A message removed before it was written leaves nothing to write.
            if let Some(kept) = kept(place) {
                let Some(bytes) = &kept.bytes else { continue };
                changes.push(Change::put(TABLE, key_of(place), bytes.clone()));
                if !kept.arrived.is_empty() {
                    let arrived = kept.arrived.clone().into_bytes();
                    changes.push(Change::put(ARRIVED, key_of(place), arrived));
                }
            }
        }
        for place in std::mem::take(&mut self.stamped) {
            if let Some(kept) = kept(&place) {
                let arrived = kept.arrived.clone().into_bytes();
                changes.push(Change::put(ARRIVED, key_of(&place), arrived));
            }
        }
        for place in std::mem::take(&mut self.gone) {
            changes.push(Change::delete(TABLE, key_of(&place)));
            changes.push(Change::delete(ARRIVED, key_of(&place)));
        }
        for (pre, topic) in std::mem::take(&mut self.moved) {
            let first = self.held[&(pre.clone(), topic.clone())].first;
            let value = store::number(u128::from(first)).into_bytes();
            changes.push(Change::put(FIRST, store::key(&[&pre, &topic]), value));
        }
        // Where the mailbox reads through its store, a message written there leaves memory.
        if self.through.is_some() {
            for (pre, topic, place) in &fresh {
                let shelf = self.held.get_mut(&(pre.clone(), topic.clone()));
                let kept = shelf.and_then(|shelf| {
                    let at = usize::try_from(place.checked_sub(shelf.first)?).ok()?;
                    shelf.messages.get_mut(at)
                });
                if let Some(kept) = kept {
                    kept.bytes = None;
                }
            }
        }
        Ok(changes)
    }
}

/// The places of a plain answer as its [`NEXT`] header gives them: `/receipt=3,/reply=1`.
pub fn places(topics: &BTreeMap<String, u64>) -> String {
    let each: Vec<String> = topics
        .iter()
        .map(|(topic, next)| format!("{topic}={next}"))
        .collect();
    each.join(",")
}

/// Moves each topic's place to the one a plain answer's [`NEXT`] header gives. A topic the
/// header does not name stays where it is.
pub fn placed(topics: &mut BTreeMap<String, u64>, header: &str) {
    for each in header.split(',') {
        if let Some((topic, next)) = each.trim().rsplit_once('=') {
            if let Some(next) = crate::decimal::<u64>(next) {
                topics.insert(topic_name(topic), next);
            }
        }
    }
}

/// How a message reaches a recipient.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Way {
    /// Sent as it is to an endpoint of the recipient's own.
    Direct,
    /// Wrapped in a forwarding message ([`forwarding`]) for a host that keeps its mailbox.
    Forward,
}

/// Where a message for a recipient goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    /// To each of these: the identifiers that act for the recipient as its controller, its
    /// agent or its mailbox, each with the way it takes the message.
    Each(Vec<(Way, String)>),
    /// To one of these, whichever the sender picks: the recipient's witnesses, each of which
    /// takes a forwarding message.
    OneOf(Vec<String>),
    /// Nowhere that is known.
    Unknown,
}

/// Where a message for `pre` goes, from what the recipient has signed for and what its log
/// names, as keripy decides it: to every endpoint in the `controller` and `agent` roles as it
/// is and to every host in the `mailbox` role as a forwarding message, where there is any of
/// the three; otherwise to one of its witnesses as a forwarding message. Only identifiers with
/// a URL on record count; [`Endpoints::locations`] gives the URLs.
pub fn reach(endpoints: &Endpoints, log: &Log, pre: &str) -> Reach {
    let acting = |role: &str| -> Vec<String> {
        endpoints
            .authorized(pre, role, log)
            .into_iter()
            .filter(|eid| !endpoints.locations(eid).is_empty())
            .collect()
    };
    let mut each = Vec::new();
    for (role, way) in [
        ("controller", Way::Direct),
        ("agent", Way::Direct),
        ("mailbox", Way::Forward),
    ] {
        each.extend(acting(role).into_iter().map(|eid| (way, eid)));
    }
    if !each.is_empty() {
        return Reach::Each(each);
    }
    match acting("witness") {
        witnesses if witnesses.is_empty() => Reach::Unknown,
        witnesses => Reach::OneOf(witnesses),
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
            .and_then(|kel| kel.state().cloned())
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
                Some(("id", value)) => place = crate::decimal::<u64>(value.trim()),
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
