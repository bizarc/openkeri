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
use crate::store::{self, paged, Change, Persist, Reader, Saved, Shared, Store, BATCH};
use crate::tree::{Book, Own};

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

/// Of a mailbox read through its store, and built again each time it opens: what each shelf
/// holds, and the nodes of its book.
const SHELF: &str = "mailbox.shelf";
const NODES: &str = "mailbox.tree";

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

/// One message held, and when it came by the host's clock, where that is known.
#[derive(Debug, Clone)]
struct Kept {
    bytes: Vec<u8>,
    arrived: String,
}

/// The messages of one recipient under one topic. A place is never given twice: `first` is the
/// place of the oldest message still held, and moves up as messages are removed.
#[derive(Debug, Clone, Default)]
struct Shelf {
    first: u64,
    messages: VecDeque<Kept>,
}

/// What a shelf holds, counted: the place of the oldest message, the place the next gets, the
/// bytes of them all, and how many came at a time that is not known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Counts {
    first: u64,
    next: u64,
    bytes: u64,
    undated: u64,
}

impl Counts {
    fn write(self) -> Vec<u8> {
        let Self {
            first,
            next,
            bytes,
            undated,
        } = self;
        format!("{first:x} {next:x} {bytes:x} {undated:x}").into_bytes()
    }

    fn read(value: &[u8]) -> Result<Self> {
        let numbers: Option<Vec<u64>> = std::str::from_utf8(value).ok().and_then(|text| {
            text.split(' ')
                .map(|n| u64::from_str_radix(n, 16).ok())
                .collect()
        });
        match numbers.as_deref() {
            Some([first, next, bytes, undated]) => Ok(Self {
                first: *first,
                next: *next,
                bytes: *bytes,
                undated: *undated,
            }),
            _ => err("the count of a mailbox in the store is not in its form"),
        }
    }
}

/// A recipient and a topic.
type Name = (String, String);
type Place = (String, String, u64);

fn shelf_key((pre, topic): &Name) -> Vec<u8> {
    store::key(&[pre, topic])
}

fn place_key((pre, topic): &Name, place: u64) -> Vec<u8> {
    store::key(&[pre, topic, &store::number(u128::from(place))])
}

/// The messages held for each recipient, by topic, in the order they came.
///
/// A mailbox read through its store ([`Mailbox::open_through`]) holds no message in memory:
/// each is read back when it is sent, and held to a digest of what was put. A message the
/// store no longer gives back is an error, and is never passed over.
#[derive(Debug, Clone, Default)]
pub struct Mailbox {
    held: BTreeMap<Name, Shelf>,
    fresh: Vec<Place>,
    /// Places whose time of arrival was set after the message was stored.
    stamped: Vec<Place>,
    /// Places removed since the last write.
    gone: Vec<Place>,
    /// Shelves whose first place moved since the last write.
    moved: BTreeSet<Name>,
    /// Queries for a log that wait for an event of it to anchor a seal: the place each came
    /// in, who asked, whose log, and the seal. The oldest goes first past [`WAITING`]. Each is
    /// a record in the store, so that a host that starts again still answers it.
    waiting: VecDeque<(u64, String, String, Value)>,
    /// The place the next query that waits gets.
    next_wait: u64,
    /// The messages, where the mailbox reads through its store.
    book: Own,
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
        let mut ready = BTreeMap::new();
        for (place, asker, of, seal) in &self.waiting {
            if of == pre {
                if let Some(kel) = log.read(pre)? {
                    if kel.first_anchoring(seal)?.is_some() {
                        ready.insert(*place, asker.clone());
                    }
                }
            }
        }
        if ready.is_empty() {
            return Ok(0);
        }
        let mut messages = Vec::new();
        if let Some(kel) = log.read(pre)? {
            for message in kel.replay_messages(0) {
                messages.push(message?.encode_bytes()?);
            }
        }
        // A query leaves the queue once its asker has the whole answer.
        for (place, asker) in &ready {
            for message in &messages {
                self.put_at(asker, "/replay", message, now)?;
            }
            self.waiting.retain(|(at, ..)| at != place);
        }
        Ok(ready.len())
    }

    /// Keeps a message for `pre` under a topic, and gives its place there. When it came is not
    /// recorded: [`Mailbox::trim`] counts it from the first trim that finds it.
    pub fn put(&mut self, pre: &str, topic: &str, message: &[u8]) -> Result<u64> {
        self.put_at(pre, topic, message, "")
    }

    /// Keeps a message for `pre` under a topic, with the time it came by the host's clock, and
    /// gives its place there.
    pub fn put_at(&mut self, pre: &str, topic: &str, message: &[u8], now: &str) -> Result<u64> {
        // The store keeps a recipient, a topic and a place as one key, with a zero byte
        // between each two.
        if pre.contains('\0') || topic.contains('\0') {
            return err("the name of a mailbox or a topic holds no zero byte");
        }
        let name = (pre.to_string(), topic_name(topic));
        let Some(book) = &self.book.0 else {
            let shelf = self.held.entry(name.clone()).or_default();
            let place = shelf.first + shelf.messages.len() as u64;
            shelf.messages.push_back(Kept {
                bytes: message.to_vec(),
                arrived: now.to_string(),
            });
            self.fresh.push((name.0, name.1, place));
            return Ok(place);
        };
        let mut counts = self.counts(&name)?;
        let place = counts.next;
        counts.next += 1;
        counts.bytes += message.len() as u64;
        counts.undated += u64::from(now.is_empty());
        let key = place_key(&name, place);
        book.put(TABLE, &key, message.to_vec());
        if !now.is_empty() {
            book.put(ARRIVED, &key, now.as_bytes().to_vec());
        }
        book.put(SHELF, &shelf_key(&name), counts.write());
        Ok(place)
    }

    fn counts(&self, name: &Name) -> Result<Counts> {
        match &self.book.0 {
            Some(book) => match book.get(SHELF, &shelf_key(name))? {
                Some(value) => Counts::read(&value),
                None => Ok(Counts::default()),
            },
            None => Ok(self.held.get(name).map_or(Counts::default(), |shelf| {
                let undated = shelf.messages.iter().filter(|m| m.arrived.is_empty());
                Counts {
                    first: shelf.first,
                    next: shelf.first + shelf.messages.len() as u64,
                    bytes: shelf.messages.iter().map(|m| m.bytes.len() as u64).sum(),
                    undated: undated.count() as u64,
                }
            })),
        }
    }

    /// The message at a place the shelf is known to hold.
    fn message(&self, name: &Name, place: u64) -> Result<Vec<u8>> {
        let found = match &self.book.0 {
            Some(book) => book.get(TABLE, &place_key(name, place))?,
            None => self.kept(name, place).map(|kept| kept.bytes.clone()),
        };
        found.ok_or_else(|| {
            crate::Error(format!(
                "the mailbox of {} under {} does not hold the message at {place}",
                name.0, name.1
            ))
        })
    }

    /// When the message at a place came. Empty where that is not known.
    fn arrived(&self, name: &Name, place: u64) -> Result<String> {
        Ok(match &self.book.0 {
            Some(book) => book
                .get(ARRIVED, &place_key(name, place))?
                .map_or(String::new(), |v| String::from_utf8_lossy(&v).into_owned()),
            None => self
                .kept(name, place)
                .map_or(String::new(), |kept| kept.arrived.clone()),
        })
    }

    fn kept(&self, name: &Name, place: u64) -> Option<&Kept> {
        let shelf = self.held.get(name)?;
        let at = usize::try_from(place.checked_sub(shelf.first)?).ok()?;
        shelf.messages.get(at)
    }

    /// The messages held for `pre` under a topic from a place on, each with its place.
    pub fn from(&self, pre: &str, topic: &str, from: u64) -> Result<Vec<(u64, Vec<u8>)>> {
        let name = (pre.to_string(), topic_name(topic));
        let counts = self.counts(&name)?;
        (from.max(counts.first)..counts.next)
            .map(|place| Ok((place, self.message(&name, place)?)))
            .collect()
    }

    /// How many messages are held for `pre` under a topic.
    pub fn count(&self, pre: &str, topic: &str) -> Result<u64> {
        let counts = self.counts(&(pre.to_string(), topic_name(topic)))?;
        Ok(counts.next - counts.first)
    }

    /// The place the next message for `pre` under a topic is given: one past the last, whether
    /// or not the earlier ones are still held.
    pub fn next(&self, pre: &str, topic: &str) -> Result<u64> {
        Ok(self.counts(&(pre.to_string(), topic_name(topic)))?.next)
    }

    /// Every recipient and topic with a shelf, in order.
    fn shelves(&self) -> impl Iterator<Item = Result<Name>> + '_ {
        let held = self.held.keys().map(|name| Ok(name.clone()));
        let stored = self.book.0.iter().flat_map(|book| {
            book.scan(SHELF, Vec::new(), Vec::new())
                .map(|found| shelf_name(&found?.0))
        });
        held.chain(stored)
    }

    /// The topics `pre` has a shelf under.
    fn topics(&self, pre: &str) -> Result<Vec<Name>> {
        match &self.book.0 {
            Some(book) => book
                .scan(SHELF, store::key(&[pre, ""]), Vec::new())
                .map(|found| shelf_name(&found?.0))
                .collect(),
            None => Ok(self
                .held
                .range((pre.to_string(), String::new())..)
                .take_while(|((held, _), _)| held == pre)
                .map(|(name, _)| name.clone())
                .collect()),
        }
    }

    /// How many bytes of messages are held for `pre`, over every topic.
    pub fn size(&self, pre: &str) -> Result<usize> {
        let mut size = 0;
        for name in self.topics(pre)? {
            size += self.counts(&name)?.bytes;
        }
        Ok(usize::try_from(size).unwrap_or(usize::MAX))
    }

    /// What a reader is sent: each message held for `pre` under the topics it asked for, from
    /// the place it named, as server-sent events. Each topic's place moves past what was sent,
    /// so the next call gives only what came since. Empty when nothing new is held. A message
    /// that is not one line of text, such as an event in CBOR, cannot be the data of an event
    /// and is passed over: a reader that asks for a plain stream ([`Mailbox::stream`]) gets it.
    /// Where a message does not read back from the store, that is an error, and no place moves.
    pub fn events(&self, pre: &str, topics: &mut BTreeMap<String, u64>) -> Result<Vec<u8>> {
        let (mut out, mut moved) = (Vec::new(), topics.clone());
        for (topic, next) in moved.iter_mut() {
            for (place, message) in self.from(pre, topic, *next)? {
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
        *topics = moved;
        Ok(out)
    }

    /// What a reader that asked for a plain stream is sent: each message held for `pre` under
    /// the topics it asked for, from the place it named, one after the other as they are, text
    /// or not. Each topic's place moves past what was sent; [`places`] writes the places for
    /// the answer's [`NEXT`] header. An error is as for [`Mailbox::events`].
    pub fn stream(&self, pre: &str, topics: &mut BTreeMap<String, u64>) -> Result<Vec<u8>> {
        let (mut out, mut moved) = (Vec::new(), topics.clone());
        for (topic, next) in moved.iter_mut() {
            for (place, message) in self.from(pre, topic, *next)? {
                out.extend(message);
                *next = place + 1;
            }
            // A reader that named a place before the oldest message held is moved up to it.
            let counts = self.counts(&(pre.to_string(), topic_name(topic)))?;
            *next = (*next).max(counts.first);
        }
        *topics = moved;
        Ok(out)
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
        self.put_at(&pre, &topic, &wrapped.encode_bytes()?, now)?;
        Ok(checked)
    }

    /// Removes the oldest message of a shelf that holds one, and gives its length.
    fn remove_first(&mut self, name: &Name) -> Result<u64> {
        let Some(book) = &self.book.0 else {
            let shelf = self.held.entry(name.clone()).or_default();
            let Some(kept) = shelf.messages.pop_front() else {
                return Ok(0);
            };
            self.gone
                .push((name.0.clone(), name.1.clone(), shelf.first));
            shelf.first += 1;
            self.moved.insert(name.clone());
            return Ok(kept.bytes.len() as u64);
        };
        let mut counts = self.counts(name)?;
        let len = self.message(name, counts.first)?.len() as u64;
        let key = place_key(name, counts.first);
        counts.undated -= u64::from(!book.has(ARRIVED, &key)?);
        counts.first += 1;
        counts.bytes -= len;
        book.delete(TABLE, &key);
        book.delete(ARRIVED, &key);
        book.put(SHELF, &shelf_key(name), counts.write());
        let first = store::number(u128::from(counts.first)).into_bytes();
        book.put(FIRST, &shelf_key(name), first);
        Ok(len)
    }

    /// Sets the time of each message of a shelf that has none.
    fn stamp(&mut self, name: &Name, now: &str) -> Result<()> {
        let Some(book) = &self.book.0 else {
            if let Some(shelf) = self.held.get_mut(name) {
                for (at, kept) in shelf.messages.iter_mut().enumerate() {
                    if kept.arrived.is_empty() {
                        kept.arrived = now.to_string();
                        self.stamped.push((
                            name.0.clone(),
                            name.1.clone(),
                            shelf.first + at as u64,
                        ));
                    }
                }
            }
            return Ok(());
        };
        let mut counts = self.counts(name)?;
        if counts.undated == 0 {
            return Ok(());
        }
        for place in counts.first..counts.next {
            let key = place_key(name, place);
            if !book.has(ARRIVED, &key)? {
                book.put(ARRIVED, &key, now.as_bytes().to_vec());
            }
        }
        counts.undated = 0;
        book.put(SHELF, &shelf_key(name), counts.write());
        Ok(())
    }

    /// Removes what the host no longer keeps, oldest first, and gives how many messages went:
    /// every message that came before `before`, and then, for each recipient that holds more
    /// than `bytes` over all its topics, its oldest messages until it holds no more than that.
    /// With neither limit nothing is removed. `now` is the time by the host's clock: a message
    /// whose time of arrival is not known is taken to have come now.
    ///
    /// A place is never given again, so a reader's place still means what it did: it is sent
    /// what is held from there on.
    pub fn trim(&mut self, now: &str, before: Option<&str>, bytes: Option<usize>) -> Result<usize> {
        let names: Vec<Name> = self.shelves().collect::<Result<_>>()?;
        let mut removed = 0;
        for name in &names {
            self.stamp(name, now)?;
            let counts = self.counts(name)?;
            let Some(before) = before else { continue };
            for place in counts.first..counts.next {
                if self.arrived(name, place)?.as_str() >= before {
                    break;
                }
                self.remove_first(name)?;
                removed += 1;
            }
        }
        let Some(limit) = bytes else {
            return Ok(removed);
        };
        let limit = limit as u64;
        for shelves in names.chunk_by(|a, b| a.0 == b.0) {
            // Of each shelf that holds a message, when its oldest came.
            let (mut size, mut oldest) = (0, BTreeSet::new());
            for name in shelves {
                let counts = self.counts(name)?;
                size += counts.bytes;
                if counts.first < counts.next {
                    oldest.insert((self.arrived(name, counts.first)?, name));
                }
            }
            while size > limit {
                // The oldest message of the recipient is the oldest of its shelves' firsts.
                let Some((_, name)) = oldest.pop_first() else {
                    break;
                };
                size -= self.remove_first(name)?;
                removed += 1;
                let counts = self.counts(name)?;
                if counts.first < counts.next {
                    oldest.insert((self.arrived(name, counts.first)?, name));
                }
            }
        }
        Ok(removed)
    }

    /// The mailbox a store holds.
    pub fn open(store: &dyn Store) -> Result<Self> {
        let mut mailbox = Self::new();
        for found in paged(store, FIRST) {
            let (key, value) = found?;
            let shelf = mailbox.held.entry(shelf_name(&key)?).or_default();
            shelf.first = first_of(&value)?;
        }
        for found in paged(store, TABLE) {
            let (key, value) = found?;
            let (name, place) = placed_at(&key)?;
            let shelf = mailbox.held.entry(name.clone()).or_default();
            next_place(&name, place, shelf.first + shelf.messages.len() as u64)?;
            shelf.messages.push_back(Kept {
                bytes: value,
                arrived: String::new(),
            });
        }
        for found in paged(store, ARRIVED) {
            let (key, value) = found?;
            let (name, place) = placed_at(&key)?;
            let kept = mailbox.held.get_mut(&name).and_then(|shelf| {
                let at = usize::try_from(place.checked_sub(shelf.first)?).ok()?;
                shelf.messages.get_mut(at)
            });
            if let Some(kept) = kept {
                kept.arrived = String::from_utf8_lossy(&value).into_owned();
            }
        }
        mailbox.open_waiting(store)?;
        Ok(mailbox)
    }

    /// The mailbox a store holds, read through the store: no message of it stays in memory.
    /// Each is read back when it is sent, and held to a digest, in memory, of everything the
    /// mailbox holds.
    pub fn open_through<S>(store: &S) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        // What the state writes as it opens is what it reads: one handle, for both.
        let store = &Shared::new(store.clone());
        let mut writer = store.clone();
        let book = Book::new(Reader::of(store), NODES);
        let mut mailbox = Self::new();
        mailbox.book = Own(Some(book.clone()));
        for found in paged(store, FIRST) {
            let (key, value) = found?;
            let first = first_of(&value)?;
            let name = shelf_name(&key)?;
            let counts = Counts {
                first,
                next: first,
                ..Counts::default()
            };
            book.put(FIRST, &key, value);
            book.put(SHELF, &shelf_key(&name), counts.write());
        }
        for found in paged(store, TABLE) {
            let (key, value) = found?;
            let (name, place) = placed_at(&key)?;
            next_place(&name, place, mailbox.next(&name.0, &name.1)?)?;
            mailbox.put(&name.0, &name.1, &value)?;
            if book.owed() >= BATCH {
                book.settle(&mut writer)?;
            }
        }
        for found in paged(store, ARRIVED) {
            let (key, value) = found?;
            let (name, place) = placed_at(&key)?;
            let mut counts = mailbox.counts(&name)?;
            if (counts.first..counts.next).contains(&place) && !value.is_empty() {
                counts.undated -= 1;
                book.put(ARRIVED, &key, value);
                book.put(SHELF, &shelf_key(&name), counts.write());
            }
            if book.owed() >= BATCH {
                book.settle(&mut writer)?;
            }
        }
        book.settle(&mut writer)?;
        mailbox.open_waiting(store)?;
        Ok(mailbox)
    }

    fn open_waiting(&mut self, store: &dyn Store) -> Result<()> {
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
            self.waiting
                .push_back((place, asker.clone(), pre.clone(), seal.clone()));
            self.next_wait = place + 1;
        }
        Ok(())
    }
}

/// The recipient and the topic of a shelf, from its key.
fn shelf_name(key: &[u8]) -> Result<Name> {
    match <[String; 2]>::try_from(store::parts(key)?) {
        Ok([pre, topic]) => Ok((pre, topic)),
        Err(_) => err("a stored mailbox's first place is not under a recipient and a topic"),
    }
}

fn first_of(value: &[u8]) -> Result<u64> {
    let first = std::str::from_utf8(value)
        .ok()
        .and_then(|text| store::number_of(text).ok())
        .and_then(|n| u64::try_from(n).ok());
    first.ok_or_else(|| crate::Error("a stored mailbox's first place is not a number".into()))
}

/// The recipient, the topic and the place of a message, from its key.
fn placed_at(key: &[u8]) -> Result<(Name, u64)> {
    let Ok([pre, topic, place]) = <[String; 3]>::try_from(store::parts(key)?) else {
        return err("a stored mailbox message is not under a recipient, a topic and a place");
    };
    match u64::try_from(store::number_of(&place)?) {
        Ok(place) => Ok(((pre, topic), place)),
        Err(_) => err("the place of a stored mailbox message is too large"),
    }
}

/// Holds a stored message to the place the one before it leaves next.
fn next_place((pre, topic): &Name, place: u64, next: u64) -> Result<()> {
    match place == next {
        true => Ok(()),
        false => err(format!(
            "the store's mailbox for {pre} under {topic} skips a place"
        )),
    }
}

impl Persist for Mailbox {
    /// Each message is one record under its recipient, its topic and its place, with the time
    /// it came as a second record where that is known. A shelf that lost its oldest messages
    /// has its first place as a record too, so that a place is not given again. A query that
    /// waits for a seal is a record under its place: its asker, the log and the seal.
    fn changes(&mut self, saved: &mut Saved) -> Result<Vec<Change>> {
        let stored = match &self.book.0 {
            Some(book) => book.flush()?,
            None => Vec::new(),
        };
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
        if self.book.0.is_some() {
            changes.extend(stored);
            return Ok(changes);
        }
        let key_of = |(pre, topic, place): &Place| {
            store::key(&[pre, topic, &store::number(u128::from(*place))])
        };
        for place in std::mem::take(&mut self.fresh) {
            let name = (place.0.clone(), place.1.clone());
            // A message removed before it was written leaves nothing to write.
            if let Some(kept) = self.kept(&name, place.2) {
                changes.push(Change::put(TABLE, key_of(&place), kept.bytes.clone()));
                if !kept.arrived.is_empty() {
                    let arrived = kept.arrived.clone().into_bytes();
                    changes.push(Change::put(ARRIVED, key_of(&place), arrived));
                }
            }
        }
        for place in std::mem::take(&mut self.stamped) {
            let name = (place.0.clone(), place.1.clone());
            if let Some(kept) = self.kept(&name, place.2) {
                let arrived = kept.arrived.clone().into_bytes();
                changes.push(Change::put(ARRIVED, key_of(&place), arrived));
            }
        }
        for place in std::mem::take(&mut self.gone) {
            changes.push(Change::delete(TABLE, key_of(&place)));
            changes.push(Change::delete(ARRIVED, key_of(&place)));
        }
        for name in std::mem::take(&mut self.moved) {
            let first = self.held.get(&name).map_or(0, |shelf| shelf.first);
            let value = store::number(u128::from(first)).into_bytes();
            changes.push(Change::put(FIRST, shelf_key(&name), value));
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
pub fn reach(endpoints: &Endpoints, log: &Log, pre: &str) -> Result<Reach> {
    let acting = |role: &str| -> Result<Vec<String>> {
        let mut acting = Vec::new();
        for eid in endpoints.authorized(pre, role, log)? {
            if !endpoints.locations(&eid)?.is_empty() {
                acting.push(eid);
            }
        }
        Ok(acting)
    };
    let mut each = Vec::new();
    for (role, way) in [
        ("controller", Way::Direct),
        ("agent", Way::Direct),
        ("mailbox", Way::Forward),
    ] {
        each.extend(acting(role)?.into_iter().map(|eid| (way, eid)));
    }
    if !each.is_empty() {
        return Ok(Reach::Each(each));
    }
    Ok(match acting("witness")? {
        witnesses if witnesses.is_empty() => Reach::Unknown,
        witnesses => Reach::OneOf(witnesses),
    })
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
pub fn may_read(checked: &Checked, pre: &str, log: &Log) -> Result<bool> {
    let Checked::By(authors) = checked else {
        return Ok(false);
    };
    let keys = |of: &str| -> Result<Vec<String>> {
        Ok(log.latest(of)?.map(|state| state.keys).unwrap_or_default())
    };
    let own = keys(pre)?;
    for author in authors {
        if author.pre == pre || keys(&author.pre)?.iter().any(|key| own.contains(key)) {
            return Ok(true);
        }
    }
    Ok(false)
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
