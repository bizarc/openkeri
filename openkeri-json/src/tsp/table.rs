//! A table of relationships, kept behind a number from `tsp.table.open` to `tsp.table.close`
//! as a party is, on the thread that opened it.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use openkeri::{cesr, Result};
use openkeri_tsp::{
    Event, Forward, Introduction, Message, Nested, Path, Pending, Referral, Relationships, State,
    Table, Vid,
};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use super::{binary, keys, message_bytes, names, nonce, ours, sealing, sent, vid, vids};
use crate::{bytes, err, given, optional_text, text, texts, Args};

/// The relationships of one table: what `tsp.table.export` writes and `tsp.table.open` reads.
#[derive(Default)]
struct Records {
    states: BTreeMap<(String, String), State>,
    waiting: BTreeMap<String, Pending>,
    paths: BTreeMap<(String, String), Path>,
}

fn pair(local: &Vid, remote: &Vid) -> (String, String) {
    (local.as_str().into(), remote.as_str().into())
}

impl Relationships for Records {
    fn state(&self, local: &Vid, remote: &Vid) -> Result<Option<State>> {
        Ok(self.states.get(&pair(local, remote)).cloned())
    }

    fn set_state(&mut self, local: &Vid, remote: &Vid, state: Option<State>) -> Result<()> {
        match state {
            Some(state) => self.states.insert(pair(local, remote), state),
            None => self.states.remove(&pair(local, remote)),
        };
        Ok(())
    }

    fn referral(&self, digest: &str) -> Result<Option<Pending>> {
        Ok(self.waiting.get(digest).cloned())
    }

    fn set_referral(&mut self, digest: &str, pending: Option<Pending>) -> Result<()> {
        match pending {
            Some(pending) => self.waiting.insert(digest.into(), pending),
            None => self.waiting.remove(digest),
        };
        Ok(())
    }

    fn path(&self, local: &Vid, remote: &Vid) -> Result<Option<Path>> {
        Ok(self.paths.get(&pair(local, remote)).cloned())
    }

    fn set_path(&mut self, local: &Vid, remote: &Vid, path: Option<Path>) -> Result<()> {
        match path {
            Some(path) => self.paths.insert(pair(local, remote), path),
            None => self.paths.remove(&pair(local, remote)),
        };
        Ok(())
    }
}

/// How a pair stands, as the entries of a map: `state`, and the digests it holds.
fn state_into(map: &mut Map<String, Value>, state: Option<&State>) {
    let (name, digest, reply) = match state {
        None => ("none", None, None),
        Some(State::Invited { digest }) => ("invited", Some(digest), None),
        Some(State::Received { digest }) => ("received", Some(digest), None),
        Some(State::Both {
            digest,
            reply_digest,
        }) => ("both", Some(digest), Some(reply_digest)),
    };
    map.insert("state".into(), name.into());
    if let Some(digest) = digest {
        map.insert("digest".into(), digest.as_str().into());
    }
    if let Some(reply) = reply {
        map.insert("reply_digest".into(), reply.as_str().into());
    }
}

fn path_map(path: &Path) -> Value {
    match path {
        Path::Nested { local, remote } => {
            json!({ "path": "nested", "inside_local": local.as_str(), "inside_remote": remote.as_str() })
        }
        Path::Routed { via, hops } => {
            json!({ "path": "routed", "via": via.as_str(), "hops": names(hops) })
        }
        Path::Reply { hops } => json!({ "path": "reply", "hops": names(hops) }),
    }
}

/// The digest of an invite, as a record holds it: an `I` or an `F` primitive.
fn digest(map: &Args, name: &str) -> Result<String> {
    let digest = text(map, name)?;
    match cesr::decode(&digest)?.0 {
        "I" | "F" => Ok(digest),
        _ => err(format!(
            "'{name}' of a record is not the digest of an invite"
        )),
    }
}

fn entries<'a>(records: &'a Args, name: &str) -> Result<Vec<&'a Args>> {
    match records.get(name) {
        None | Some(Value::Null) => Ok(vec![]),
        Some(Value::Array(list)) => list
            .iter()
            .map(|entry| match entry {
                Value::Object(map) => Ok(map),
                _ => err(format!("an entry of '{name}' in the records is not a map")),
            })
            .collect(),
        Some(_) => err(format!("'{name}' in the records is not a list")),
    }
}

impl Records {
    fn to_json(&self) -> Value {
        let states: Vec<Value> = self
            .states
            .iter()
            .map(|((local, remote), state)| {
                let mut map = Map::new();
                map.insert("local".into(), local.as_str().into());
                map.insert("remote".into(), remote.as_str().into());
                state_into(&mut map, Some(state));
                Value::Object(map)
            })
            .collect();
        let waiting: Vec<Value> = self
            .waiting
            .iter()
            .map(|(digest, pending)| {
                let (kind, local, remote, new) = match pending {
                    Pending::Sent { local, remote, new } => ("sent", local, remote, new),
                    Pending::Received {
                        local,
                        remote,
                        referral,
                        ..
                    } => ("received", local, remote, &referral.vid),
                    Pending::NestedSent { local, remote, new } => {
                        ("nested_sent", local, remote, new)
                    }
                    Pending::NestedReceived { local, remote, new } => {
                        ("nested_received", local, remote, new)
                    }
                };
                let mut map = json!({
                    "digest": digest, "kind": kind, "local": local.as_str(),
                    "remote": remote.as_str(), "new": new.as_str(),
                });
                if let Pending::Received {
                    referral,
                    reply_path,
                    ..
                } = pending
                {
                    let (signed, signatures) = referral.signed();
                    let signatures: Vec<Value> = signatures
                        .iter()
                        .map(|(index, signature)| {
                            json!({ "index": index, "signature": cesr::b64_encode(signature) })
                        })
                        .collect();
                    map["signed"] = cesr::b64_encode(signed).into();
                    map["signatures"] = signatures.into();
                    map["reply_path"] = json!(names(reply_path));
                }
                map
            })
            .collect();
        let paths: Vec<Value> = self
            .paths
            .iter()
            .map(|((local, remote), path)| {
                let mut map = path_map(path);
                map["local"] = local.as_str().into();
                map["remote"] = remote.as_str().into();
                map
            })
            .collect();
        json!({ "states": states, "waiting": waiting, "paths": paths })
    }

    fn from_json(value: &Value) -> Result<Self> {
        let Value::Object(records) = value else {
            return err("the argument 'records' is not a map");
        };
        let mut read = Self::default();
        for entry in entries(records, "states")? {
            let state = match text(entry, "state")?.as_str() {
                "invited" => State::Invited {
                    digest: digest(entry, "digest")?,
                },
                "received" => State::Received {
                    digest: digest(entry, "digest")?,
                },
                "both" => State::Both {
                    digest: digest(entry, "digest")?,
                    reply_digest: digest(entry, "reply_digest")?,
                },
                _ => return err("'state' of a record is 'invited', 'received' or 'both'"),
            };
            let at = pair(&vid(entry, "local")?, &vid(entry, "remote")?);
            if read.states.insert(at, state).is_some() {
                return err("the records hold two states for one pair");
            }
        }
        for entry in entries(records, "waiting")? {
            let (local, remote) = (vid(entry, "local")?, vid(entry, "remote")?);
            let new = vid(entry, "new")?;
            let pending = match text(entry, "kind")?.as_str() {
                "sent" => Pending::Sent { local, remote, new },
                "nested_sent" => Pending::NestedSent { local, remote, new },
                "nested_received" => Pending::NestedReceived { local, remote, new },
                "received" => {
                    let mut signatures = Vec::new();
                    for signature in entries(entry, "signatures")? {
                        let index = signature.get("index").and_then(Value::as_u64);
                        let Some(Ok(index)) = index.map(u32::try_from) else {
                            return err("a signature of a record has no index of a key");
                        };
                        let raw = cesr::b64_decode(&text(signature, "signature")?)?;
                        signatures.push((index, raw));
                    }
                    let signed = cesr::b64_decode(&text(entry, "signed")?)?;
                    Pending::Received {
                        local,
                        remote,
                        referral: Referral::kept(new, signed, signatures),
                        reply_path: vids(entry, "reply_path")?,
                    }
                }
                _ => {
                    return err(
                        "'kind' of a record that waits is 'sent', 'received', 'nested_sent' or 'nested_received'",
                    )
                }
            };
            if read
                .waiting
                .insert(digest(entry, "digest")?, pending)
                .is_some()
            {
                return err("the records hold two entries that wait under one digest");
            }
        }
        for entry in entries(records, "paths")? {
            let path = match text(entry, "path")?.as_str() {
                "nested" => Path::Nested {
                    local: vid(entry, "inside_local")?,
                    remote: vid(entry, "inside_remote")?,
                },
                "routed" => Path::Routed {
                    via: vid(entry, "via")?,
                    hops: vids(entry, "hops")?,
                },
                "reply" => Path::Reply {
                    hops: vids(entry, "hops")?,
                },
                _ => return err("'path' of a record is 'nested', 'routed' or 'reply'"),
            };
            let at = pair(&vid(entry, "local")?, &vid(entry, "remote")?);
            if read.paths.insert(at, path).is_some() {
                return err("the records hold two paths for one pair");
            }
        }
        Ok(read)
    }
}

/// The most nested messages one table holds for `tsp.table.receive_nested`. The limit is
/// this interface's own: the oldest is forgotten when one more arrives.
const MAX_NESTED: usize = 1024;

/// A table, and the inner messages of nested messages that it took and that wait for their
/// senders' keys.
struct Held {
    table: Table<Records>,
    nested: BTreeMap<u64, Nested>,
    last: u64,
}

thread_local! {
    static TABLES: RefCell<BTreeMap<u64, Held>> = const { RefCell::new(BTreeMap::new()) };
}

/// The number of the table opened last, on any thread: no two tables have one number.
static LAST: AtomicU64 = AtomicU64::new(0);

fn number(args: &Args, name: &str) -> Result<u64> {
    match args.get(name).and_then(Value::as_u64) {
        Some(number) => Ok(number),
        None => err(format!(
            "the argument '{name}' is missing or is not a number"
        )),
    }
}

fn done() -> Result<Value> {
    Ok(json!({}))
}

impl Held {
    /// What a message that was taken is, as the answer gives it.
    fn event(&mut self, event: Event) -> Result<Value> {
        let mut map = Map::new();
        let mut name = |name: &str| map.insert("event".into(), name.into());
        match event {
            // A body goes into the answer as it is, with no copy left behind.
            Event::Application(body) => {
                name("application");
                map.insert("body".into(), given(&body));
            }
            Event::Control(body) => {
                name("control");
                map.insert("body".into(), given(&body));
            }
            Event::Invited { digest, reply_path } => {
                name("invited");
                map.insert("digest".into(), digest.into());
                map.insert("reply_path".into(), json!(names(&reply_path)));
            }
            Event::InviteIgnored { digest } => {
                name("invite_ignored");
                map.insert("digest".into(), digest.into());
            }
            Event::Referred {
                digest,
                new,
                reply_path,
            } => {
                name("referred");
                map.insert("digest".into(), digest.into());
                map.insert("new".into(), new.as_str().into());
                // The form the referral writes the new identifier in, which its keys are read from.
                if let Some(Pending::Received { referral, .. }) = self
                    .table
                    .records
                    .waiting
                    .get(map["digest"].as_str().unwrap_or_default())
                {
                    map.insert("written".into(), referral.vid.as_str().into());
                }
                map.insert("reply_path".into(), json!(names(&reply_path)));
            }
            Event::NestedInvited { digest, new } => {
                name("nested_invited");
                map.insert("digest".into(), digest.into());
                map.insert("new".into(), new.as_str().into());
            }
            Event::Nested(nested) => {
                name("nested");
                let inner = nested.message()?;
                map.insert("sender".into(), inner.sender().as_str().into());
                if let Some(receiver) = inner.receiver() {
                    map.insert("receiver".into(), receiver.as_str().into());
                }
                let (local, remote) = nested.outer();
                map.insert("inside_local".into(), local.as_str().into());
                map.insert("inside_remote".into(), remote.as_str().into());
                while self.nested.len() >= MAX_NESTED {
                    self.nested.pop_first();
                }
                self.last += 1;
                map.insert("nested".into(), self.last.into());
                self.nested.insert(self.last, nested);
            }
            Event::Forward(forward) => {
                name("forward");
                map.insert("next".into(), forward.next.as_str().into());
                map.insert("hops".into(), json!(names(&forward.hops)));
                map.insert("inner".into(), binary(&forward.bytes));
            }
            Event::Accepted {
                digest,
                reply_digest,
            } => {
                name("accepted");
                map.insert("digest".into(), digest.into());
                map.insert("reply_digest".into(), reply_digest.into());
            }
            Event::Ended { answer } => {
                name("ended");
                if let Some(digest) = answer {
                    map.insert("answer".into(), digest.into());
                }
            }
            Event::Padding => {
                name("padding");
            }
        }
        Ok(Value::Object(map))
    }

    fn run(&mut self, operation: &str, args: &Args) -> Result<Value> {
        let table = &mut self.table;
        match operation {
            "export" => Ok(json!({ "records": table.records.to_json() })),
            "state" => {
                let (local, remote) = (vid(args, "local")?, vid(args, "remote")?);
                let mut map = Map::new();
                state_into(&mut map, table.records.state(&local, &remote)?.as_ref());
                map.insert("sends".into(), table.sends_to(&local, &remote)?.into());
                if let Some(path) = table.records.path(&local, &remote)? {
                    map.insert("path".into(), path_map(&path));
                }
                Ok(Value::Object(map))
            }
            "invite" => {
                let (sender, receiver) = (ours(args, "sender")?, keys(args, "receiver")?);
                let path = vids(args, "reply_path")?;
                let (how, nonce) = (sealing(args)?, nonce()?);
                sender
                    .send(|from| {
                        table.invite_routed(
                            from, &receiver, &path, &nonce, how.pad, how.suite, &how.once,
                        )
                    })
                    .map(sent)
            }
            "refer" => {
                let (sender, receiver) = (ours(args, "sender")?, keys(args, "receiver")?);
                let new = ours(args, "new")?;
                let written = match optional_text(args, "written")? {
                    Some(written) => Vid::new(&written)?,
                    None => new.keys.vid.clone(),
                };
                let path = vids(args, "reply_path")?;
                let (how, nonce) = (sealing(args)?, nonce()?);
                sender
                    .send(|from| {
                        new.send(|signer| {
                            let introduction = Introduction {
                                signer,
                                written: &written,
                            };
                            table.refer_routed(
                                from,
                                &introduction,
                                &receiver,
                                &path,
                                &nonce,
                                how.pad,
                                how.suite,
                                &how.once,
                            )
                        })
                    })
                    .map(sent)
            }
            "accept" | "decline" => {
                let (sender, receiver) = (ours(args, "sender")?, keys(args, "receiver")?);
                let how = sealing(args)?;
                sender
                    .send(|from| match operation {
                        "accept" => table.accept(from, &receiver, how.pad, how.suite, &how.once),
                        _ => table.decline(from, &receiver, how.pad, how.suite, &how.once),
                    })
                    .map(sent)
            }
            "accept_referral" | "decline_referral" => {
                let (sender, receiver) = (ours(args, "sender")?, keys(args, "receiver")?);
                let digest = text(args, "digest")?;
                let how = sealing(args)?;
                sender
                    .send(|from| match operation {
                        "accept_referral" => table.accept_referral(
                            &digest, from, &receiver, how.pad, how.suite, &how.once,
                        ),
                        _ => table.decline_referral(
                            &digest, from, &receiver, how.pad, how.suite, &how.once,
                        ),
                    })
                    .map(sent)
            }
            "seal" | "control" => {
                let (sender, receiver) = (ours(args, "sender")?, keys(args, "receiver")?);
                let body = Zeroizing::new(bytes(args, "body")?);
                let how = sealing(args)?;
                sender
                    .send(|from| match operation {
                        "seal" => table.seal(from, &receiver, &body, how.pad, how.suite, &how.once),
                        _ => table
                            .seal_control(from, &receiver, &body, how.pad, how.suite, &how.once),
                    })
                    .map(sent)
            }
            "invite_nested" => {
                let (new, outer) = (ours(args, "new")?, ours(args, "outer")?);
                let receiver = keys(args, "receiver")?;
                let (how, nonce) = (sealing(args)?, nonce()?);
                new.send(|new| {
                    outer.send(|outer| {
                        table.invite_nested(
                            new, outer, &receiver, &nonce, how.pad, how.suite, &how.once,
                        )
                    })
                })
                .map(sent)
            }
            "accept_nested" => {
                let (new, outer) = (ours(args, "new")?, ours(args, "outer")?);
                let (receiver, theirs) = (keys(args, "receiver")?, vid(args, "their_new")?);
                let digest = text(args, "digest")?;
                let how = sealing(args)?;
                new.send(|new| {
                    outer.send(|outer| {
                        table.accept_nested(
                            &digest, new, &theirs, outer, &receiver, how.pad, how.suite, &how.once,
                        )
                    })
                })
                .map(sent)
            }
            "nest" => {
                let (outer, receiver) = (ours(args, "outer")?, keys(args, "receiver")?);
                let inner = message_bytes(args, "inner")?;
                let how = sealing(args)?;
                outer
                    .send(|outer| {
                        table.nest(&inner, outer, &receiver, how.pad, how.suite, &how.once)
                    })
                    .map(sent)
            }
            "route" => {
                let (via, first) = (ours(args, "via")?, keys(args, "first")?);
                let inner = message_bytes(args, "inner")?;
                let how = sealing(args)?;
                via.send(|via| table.route(&inner, via, &first, how.pad, how.suite, &how.once))
                    .map(sent)
            }
            "forward" => {
                let (sender, receiver) = (ours(args, "sender")?, keys(args, "receiver")?);
                let forward = Forward {
                    next: vid(args, "next")?,
                    hops: vids(args, "hops")?,
                    bytes: message_bytes(args, "inner")?,
                };
                let how = sealing(args)?;
                sender
                    .send(|from| {
                        table.forward(&forward, from, &receiver, how.pad, how.suite, &how.once)
                    })
                    .map(sent)
            }
            "receive" => {
                let message = Message::parse(&message_bytes(args, "message")?)?;
                let (sender, local) = (keys(args, "sender")?, ours(args, "local")?);
                let event = table.receive(&message, &sender, &local.receiver()?)?;
                self.event(event)
            }
            "receive_nested" => {
                let at = number(args, "nested")?;
                let Some(nested) = self.nested.get(&at) else {
                    return err(format!("no nested message {at} waits in this table"));
                };
                let sender = keys(args, "sender")?;
                let event = match args.get("local") {
                    None | Some(Value::Null) => table.receive_nested(nested, &sender, None)?,
                    Some(_) => {
                        let local = ours(args, "local")?;
                        table.receive_nested(nested, &sender, Some(&local.receiver()?))?
                    }
                };
                // It was taken, and is taken once: a refusal above leaves it waiting.
                self.nested.remove(&at);
                self.event(event)
            }
            "forget" => {
                let at = number(args, "nested")?;
                Ok(json!({ "forgotten": self.nested.remove(&at).is_some() }))
            }
            "set_route" => {
                let (local, remote) = (vid(args, "local")?, vid(args, "remote")?);
                table.set_route(&local, &remote, &vid(args, "via")?, &vids(args, "hops")?)?;
                done()
            }
            "set_route_back" => {
                let (local, remote) = (vid(args, "local")?, vid(args, "remote")?);
                // At least one hop of ours: the table refuses an empty list.
                let hops = texts(args, "ours")?
                    .iter()
                    .map(|hop| Vid::new(hop))
                    .collect::<Result<Vec<_>>>()?;
                table.set_route_back(&local, &remote, &vid(args, "via")?, &hops)?;
                done()
            }
            other => err(format!(
                "'tsp.table.{other}' is not an operation of this crate"
            )),
        }
    }
}

pub(super) fn run(operation: &str, args: &Args) -> Result<Value> {
    match operation {
        "open" => {
            let records = match args.get("records") {
                None | Some(Value::Null) => Records::default(),
                Some(records) => Records::from_json(records)?,
            };
            let held = Held {
                table: Table::new(records),
                nested: BTreeMap::new(),
                last: 0,
            };
            let number = LAST.fetch_add(1, Ordering::Relaxed) + 1;
            TABLES.with(|tables| tables.borrow_mut().insert(number, held));
            Ok(json!({ "table": number }))
        }
        "close" => {
            let number = number(args, "table")?;
            let closed = TABLES.with(|tables| tables.borrow_mut().remove(&number).is_some());
            Ok(json!({ "closed": closed }))
        }
        _ => {
            let number = number(args, "table")?;
            TABLES.with(|tables| match tables.borrow_mut().get_mut(&number) {
                Some(held) => held.run(operation, args),
                None => err(format!("no table {number} is open")),
            })
        }
    }
}
