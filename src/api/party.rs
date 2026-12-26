//! Parties behind handles. `party.open` makes a party inside this module and gives back a
//! number; later calls name it. A party's records go to a store in memory after every call,
//! and `party.export` gives that store as JSON for the host to keep; `party.open` takes it
//! back under `records`. A party opened with `changes` also keeps each write until
//! `party.changes` gives it. Handles belong to the thread that opened them.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

use super::{
    asked, bytes, bytes_list, count, encoded, err, event_arg, flag, given, identifier, number,
    optional_bytes, optional_secret, optional_text, outcome, report, secret, status, text, texts,
    tier, trusted, Args,
};
use crate::acdc::{self, Credential};
use crate::cesr::{self, IndexedSignature};
use crate::endpoint::{self, Endpoints};
use crate::error::Result;
use crate::event::{Event, Message};
use crate::group::{self, Gathering};
use crate::http::{self, Request, Response};
use crate::ipex::{self, Ipex};
use crate::kel::{Log, Source};
use crate::keys::Signer;
use crate::mailbox::{self, Mailbox, Reach, Way};
use crate::notice::{self, Notice};
use crate::observer::{self, Observer};
use crate::registrar::Registrar;
use crate::routed::{self, Checked, Exchanges, Released};
use crate::store::{Change, Memory, Persist, Saved, Store};
use crate::verify::{self, Held, Policy};
use crate::watch::{self, Evidence, Juror, Watcher};
use crate::wipe;
use crate::witness::{self, Witness};
use crate::{bulk, delegation, keep, merkle, registry, said, tel};

/// A party with keys of its own or none: a controller, a holder, a verifier.
#[derive(Default)]
struct Controller {
    log: Log,
    registries: tel::Registries,
    states: registry::Registries,
    endpoints: Endpoints,
    ipex: Ipex,
    exchanges: Exchanges,
    escrow: routed::Escrow,
    juror: Juror,
    keeper: Option<keep::Keeper>,
    credentials: BTreeMap<String, Credential>,
    schemas: BTreeMap<String, Value>,
    gatherings: BTreeMap<String, Gathering>,
    /// The spreading of an event to its witnesses, by the event's digest. A host that opens the
    /// party again goes on with the visits.
    promulgations: witness::Promulgations,
}

/// What a handle names.
enum Kind {
    Controller(Box<Controller>),
    Witness(Box<Witness>),
    Watcher(Box<Watcher>),
    Registrar(Box<Registrar>),
    Observer(Box<Observer>),
}

struct Party {
    kind: Kind,
    /// A service's endpoints and mailbox. A controller keeps its endpoints with its own state.
    endpoints: Endpoints,
    mailbox: Mailbox,
    store: Memory,
    saved: BTreeMap<&'static str, Saved>,
    /// The writes not yet given to the host by `party.changes`, where the party was opened to
    /// give them; otherwise none are kept.
    pending: Option<Vec<Change>>,
}

/// The keeper wipes its own secrets, and the store its records; the writes the host never took
/// may hold them too.
impl Drop for Party {
    fn drop(&mut self) {
        self.pending.iter_mut().flatten().for_each(Change::wipe);
    }
}

/// The number of the last party opened, on any thread. One count for all of them, so that a number
/// used on another thread names no party, and never one that thread opened.
static LAST: AtomicU64 = AtomicU64::new(0);

thread_local! {
    static PARTIES: RefCell<BTreeMap<u64, Party>> = const { RefCell::new(BTreeMap::new()) };
}

const CREDENTIALS: &str = "api/credential";
const SCHEMAS: &str = "api/schema";
const GATHERINGS: &str = "api/gathering";

/// The tables of one state machine, under its scope.
fn scoped(store: &Memory, scope: &str) -> Result<Memory> {
    let mut sub = Memory::new();
    let prefix = format!("{scope}/");
    for table in store.tables() {
        if let Some(name) = table.strip_prefix(&prefix) {
            let mut puts: Vec<Change> = store
                .range(table, &[])?
                .into_iter()
                .map(|(key, value)| Change::put(name, key, value))
                .collect();
            let placed = sub.apply(&puts);
            puts.iter_mut().for_each(Change::wipe);
            placed?;
        }
    }
    Ok(sub)
}

/// The tables a store keeps of a party, and the writes owed to the host.
struct Sink<'a> {
    store: &'a mut Memory,
    pending: &'a mut Option<Vec<Change>>,
}

impl Sink<'_> {
    fn apply(&mut self, mut changes: Vec<Change>) -> Result<()> {
        let written = self.store.apply(&changes);
        match self.pending.as_mut() {
            Some(pending) if written.is_ok() => pending.extend(changes),
            _ => changes.iter_mut().for_each(Change::wipe),
        }
        written
    }
}

fn write(
    sink: &mut Sink,
    saved: &mut BTreeMap<&'static str, Saved>,
    scope: &'static str,
    machine: &mut dyn Persist,
) -> Result<()> {
    let changes = machine.changes(saved.entry(scope).or_default())?;
    let scoped: Vec<Change> = changes
        .into_iter()
        .map(|change| match change {
            Change::Put { table, key, value } => Change::Put {
                table: format!("{scope}/{table}"),
                key,
                value,
            },
            Change::Delete { table, key } => Change::Delete {
                table: format!("{scope}/{table}"),
                key,
            },
        })
        .collect();
    sink.apply(scoped)
}

impl Party {
    /// Writes what the last call changed.
    fn save(&mut self) -> Result<()> {
        let saved = &mut self.saved;
        let mut sink = Sink {
            store: &mut self.store,
            pending: &mut self.pending,
        };
        let sink = &mut sink;
        match &mut self.kind {
            Kind::Controller(c) => {
                write(sink, saved, "log", &mut c.log)?;
                write(sink, saved, "tel", &mut c.registries)?;
                write(sink, saved, "registry", &mut c.states)?;
                write(sink, saved, "endpoint", &mut c.endpoints)?;
                write(sink, saved, "ipex", &mut c.ipex)?;
                write(sink, saved, "exchange", &mut c.exchanges)?;
                write(sink, saved, "escrow", &mut c.escrow)?;
                write(sink, saved, "juror", &mut c.juror)?;
                write(sink, saved, "promulgation", &mut c.promulgations)?;
                if let Some(keeper) = &mut c.keeper {
                    write(sink, saved, "keeper", keeper)?;
                }
                write(sink, saved, "gathering", &mut c.gatherings)?;
                // The interface's own tables are given whole and written where they differ.
                let own = saved.entry("api").or_default();
                let mut changes = own.diff(
                    CREDENTIALS,
                    c.credentials
                        .iter()
                        .map(|(said, held)| (said.as_bytes().to_vec(), held.raw.clone()))
                        .collect(),
                );
                changes.extend(
                    own.diff(
                        SCHEMAS,
                        c.schemas
                            .iter()
                            .map(|(said, schema)| {
                                (said.as_bytes().to_vec(), schema.to_string().into_bytes())
                            })
                            .collect(),
                    ),
                );
                changes.extend(
                    own.diff(
                        GATHERINGS,
                        c.gatherings
                            .keys()
                            .map(|said| (said.as_bytes().to_vec(), vec![]))
                            .collect(),
                    ),
                );
                sink.apply(changes)
            }
            Kind::Witness(w) => write(sink, saved, "log", w.as_mut()),
            Kind::Watcher(w) => write(sink, saved, "log", w.as_mut()),
            Kind::Registrar(r) => write(sink, saved, "log", r.as_mut()),
            Kind::Observer(o) => write(sink, saved, "log", o.as_mut()),
        }?;
        if !matches!(self.kind, Kind::Controller(_)) {
            write(sink, saved, "endpoint", &mut self.endpoints)?;
            write(sink, saved, "mailbox", &mut self.mailbox)?;
        }
        Ok(())
    }

    fn controller(&mut self) -> Result<&mut Controller> {
        match &mut self.kind {
            Kind::Controller(c) => Ok(c),
            _ => err("the party is a service, and this operation is a controller's"),
        }
    }

    fn log(&self) -> &Log {
        match &self.kind {
            Kind::Controller(c) => &c.log,
            Kind::Witness(w) => &w.log,
            Kind::Watcher(w) => &w.log,
            Kind::Registrar(r) => &r.log,
            Kind::Observer(o) => &o.log,
        }
    }

    /// The registries of keripy's kind the party holds, where it holds any.
    fn tel(&self) -> Option<&tel::Registries> {
        match &self.kind {
            Kind::Controller(c) => Some(&c.registries),
            Kind::Witness(w) => Some(&w.tel),
            Kind::Observer(o) => Some(&o.tel),
            Kind::Watcher(_) | Kind::Registrar(_) => None,
        }
    }

    /// The registries of the specification the party holds, where it holds any.
    fn states(&self) -> Option<&registry::Registries> {
        match &self.kind {
            Kind::Controller(c) => Some(&c.states),
            Kind::Observer(o) => Some(&o.registries),
            Kind::Witness(_) | Kind::Watcher(_) | Kind::Registrar(_) => None,
        }
    }
}

/// The store a host kept, from the JSON `party.export` gave: each table with its records, a
/// key and a value in Base64.
fn records(value: Option<&Value>) -> Result<Memory> {
    let mut store = Memory::new();
    let Some(Value::Object(tables)) = value else {
        return match value {
            None | Some(Value::Null) => Ok(store),
            Some(_) => err("the argument 'records' is not a map of tables"),
        };
    };
    for (table, held) in tables {
        let Value::Array(held) = held else {
            return err(format!("the table '{table}' is not a list of records"));
        };
        let mut puts = Vec::new();
        for record in held {
            let pair = record.as_array().map(Vec::as_slice);
            let (Some([Value::String(key), Value::String(value)]),) = (pair,) else {
                return err(format!(
                    "a record of the table '{table}' is not a key and a value"
                ));
            };
            puts.push(Change::put(
                table,
                cesr::b64_decode(key)?,
                cesr::b64_decode(value)?,
            ));
        }
        let placed = store.apply(&puts);
        puts.iter_mut().for_each(Change::wipe);
        placed?;
    }
    Ok(store)
}

fn exported(store: &Memory) -> Result<Value> {
    let mut tables = serde_json::Map::new();
    for table in store.tables() {
        let held: Vec<Value> = store
            .range(table, &[])?
            .into_iter()
            .map(|(key, value)| {
                let value = zeroize::Zeroizing::new(value);
                // Moved in: `json!` would copy the texts and leave the first copies.
                Value::Array(vec![
                    Value::String(cesr::b64_encode(&key)),
                    Value::String(cesr::b64_encode(&value)),
                ])
            })
            .collect();
        tables.insert(table.to_string(), Value::Array(held));
    }
    Ok(Value::Object(tables))
}

/// One write as `party.changes` gives it: the table, the key and the value in Base64, and no
/// value where the key was removed.
fn change(change: &Change) -> Value {
    match change {
        Change::Put { table, key, value } => {
            let mut given = json!({ "table": table, "key": cesr::b64_encode(key), "value": null });
            given["value"] = Value::String(cesr::b64_encode(value));
            given
        }
        Change::Delete { table, key } => json!({ "table": table, "key": cesr::b64_encode(key) }),
    }
}

fn signer(args: &Args, transferable: bool) -> Result<Signer> {
    Signer::from_qb64(&secret(args, "seed")?, transferable)
}

fn open(args: &Args) -> Result<Value> {
    let store = records(args.get("records"))?;
    let logs = scoped(&store, "log")?;
    let kind = optional_text(args, "kind")?.unwrap_or_else(|| "controller".into());
    let mut pre = None;
    let kind = match kind.as_str() {
        "controller" => {
            // The identifiers the host names as the party's own are known as the store is
            // replayed, as when the log took its events, whether or not the records hold them.
            let own = texts(args, "own")?;
            let named: Vec<&str> = own.iter().map(String::as_str).collect();
            let log = Log::open_owning(&logs, &named)?;
            let mut c = Controller {
                registries: tel::Registries::open(&scoped(&store, "tel")?, &log)?,
                states: registry::Registries::open(&scoped(&store, "registry")?, &log)?,
                endpoints: Endpoints::open(&scoped(&store, "endpoint")?, &log)?,
                ipex: Ipex::open(&scoped(&store, "ipex")?, &log)?,
                exchanges: Exchanges::open(&scoped(&store, "exchange")?, &log)?,
                escrow: routed::Escrow::open(&scoped(&store, "escrow")?)?,
                juror: Juror::open(&scoped(&store, "juror")?)?,
                keeper: keep::Keeper::open(
                    &scoped(&store, "keeper")?,
                    optional_secret(args, "keeper_seed")?
                        .as_ref()
                        .map(|seed| seed.as_str()),
                )?,
                ..Default::default()
            };
            for (_, raw) in store.range(CREDENTIALS, &[])? {
                let credential = Credential::from_bytes(&raw)?;
                c.credentials
                    .insert(credential.said().to_string(), credential);
            }
            for (key, raw) in store.range(SCHEMAS, &[])? {
                let schema = serde_json::from_slice(&raw)
                    .or_else(|e| err(format!("a stored schema is not JSON: {e}")))?;
                c.schemas
                    .insert(String::from_utf8_lossy(&key).into_owned(), schema);
            }
            let gatherings = scoped(&store, "gathering")?;
            for (key, _) in store.range(GATHERINGS, &[])? {
                let said = String::from_utf8_lossy(&key).into_owned();
                if let Some(gathering) = Gathering::open(&gatherings, &said, &log)? {
                    c.gatherings.insert(said, gathering);
                }
            }
            c.promulgations = witness::Promulgations::open(&scoped(&store, "promulgation")?, &log)?;
            c.log = log;
            Kind::Controller(Box::new(c))
        }
        "witness" => {
            let mut witness = Witness::open(signer(args, false)?, &logs)?;
            let own = witness.pre().to_string();
            if args.contains_key("serves") {
                witness.serve_only(Some(texts(args, "serves")?));
            }
            pre = Some(own);
            Kind::Witness(Box::new(witness))
        }
        "watcher" => {
            let key = match args.contains_key("seed") {
                true => Some(signer(args, false)?),
                false => None,
            };
            let watcher = Watcher::open(key, &logs)?;
            pre = watcher.pre();
            Kind::Watcher(Box::new(watcher))
        }
        "registrar" => {
            let own = text(args, "pre")?;
            let mut registrar = Registrar::new(&own)?;
            registrar.log = Log::open_owning(&logs, &[&own])?;
            registrar.log.own(&own);
            pre = Some(own);
            Kind::Registrar(Box::new(registrar))
        }
        "observer" => Kind::Observer(Box::new(Observer::open(&logs)?)),
        other => return err(format!("'{other}' is not a kind of party")),
    };
    let service = !matches!(kind, Kind::Controller(_));
    let mut party = Party {
        endpoints: match service {
            true => Endpoints::open(
                &scoped(&store, "endpoint")?,
                match &kind {
                    Kind::Witness(w) => &w.log,
                    Kind::Watcher(w) => &w.log,
                    Kind::Registrar(r) => &r.log,
                    Kind::Observer(o) => &o.log,
                    Kind::Controller(c) => &c.log,
                },
            )?,
            false => Endpoints::new(),
        },
        mailbox: match service {
            true => Mailbox::open(&scoped(&store, "mailbox")?)?,
            false => Mailbox::new(),
        },
        kind,
        store,
        saved: BTreeMap::new(),
        pending: flag(args, "changes", false).then(Vec::new),
    };
    // The party goes on in the store the host kept. A state machine that was just read owes
    // it nothing; one that gives its tables whole writes what the store already holds, and the
    // host, which gave those records, is owed none of it.
    party.save()?;
    if let Some(pending) = party.pending.as_mut() {
        pending.iter_mut().for_each(Change::wipe);
        pending.clear();
    }
    let handle = LAST.fetch_add(1, Ordering::Relaxed) + 1;
    PARTIES.with(|parties| parties.borrow_mut().insert(handle, party));
    Ok(json!({ "party": handle, "pre": pre }))
}

fn checked(checked: &Checked) -> Value {
    match checked {
        Checked::By(authors) => {
            json!({ "outcome": "checked", "by": authors.iter().map(|a| a.pre.clone()).collect::<Vec<_>>() })
        }
        Checked::Waits(why) => json!({ "outcome": "waits", "why": why }),
    }
}

fn named(event: &Event) -> Value {
    json!({ "type": event.ilk(), "said": event.said() })
}

/// Whether an exchange message has this route.
fn routed_to(event: &Event, route: &str) -> bool {
    matches!(event.ilk(), "exn" | "xip") && said::text(&event.ked, "r").is_ok_and(|r| r == route)
}

/// Whether a routed message goes to a state machine of the party's: an endpoint record, the
/// credential exchange, a group gathering or an exchange transaction.
fn stateful(event: &Event) -> bool {
    let route = said::text(&event.ked, "r").unwrap_or_default();
    match event.ilk() {
        "rpy" => route.starts_with("/end/role/") || route == "/loc/scheme",
        "exn" | "xip" => true,
        _ => false,
    }
}

/// Takes one message into a controller's state. One that a state machine cannot check yet,
/// for want of its signer's log, is kept with the messages that wait and offered again when
/// it is released.
fn take_one(c: &mut Controller, message: Message, source: Source) -> Result<Value> {
    if !stateful(&message.event) {
        return place(c, message, source);
    }
    let answer = place(c, message.clone(), source)?;
    if answer["outcome"] == "waits" {
        c.escrow.offer(message, &c.log)?;
    }
    Ok(answer)
}

/// Gives one message to the part of a controller's state that its type names.
fn place(c: &mut Controller, message: Message, source: Source) -> Result<Value> {
    let ilk = message.event.ilk().to_string();
    let route = said::text(&message.event.ked, "r")
        .unwrap_or_default()
        .to_string();
    if acdc::is_credential_body(&message.event.ked) {
        let credential = Credential::from_bytes(&message.event.raw)?;
        c.credentials
            .insert(credential.said().to_string(), credential);
        return Ok(json!({ "outcome": "held" }));
    }
    Ok(match ilk.as_str() {
        "icp" | "rot" | "ixn" | "dip" | "drt" | "rct" => {
            json!({ "outcome": outcome(&c.log.receive(message, source)?) })
        }
        "rip" | "upd" | "bup" => {
            let event = registry::Transaction::from_sad(message.event.ked.clone())?;
            // The blocks attached open the registry's blinded updates for whoever holds them.
            registry_outcome(c.states.receive(event, message.blinded, &c.log)?)
        }
        ilk if observer::is_registry_event(ilk) => {
            // What waits, for its anchor or for the registry, is held as a key event is: a chain
            // that comes with its last credential first has each registry before the logs that
            // approve its issuer.
            registry_outcome(c.registries.receive(message, &c.log)?)
        }
        "rpy" if route.starts_with("/end/role/") || route == "/loc/scheme" => {
            match c.endpoints.process(&message, &c.log)? {
                endpoint::Outcome::Accepted => json!({ "outcome": "accepted" }),
                endpoint::Outcome::Stale(why) => json!({ "outcome": "stale", "why": why }),
                endpoint::Outcome::Waits(why) => json!({ "outcome": "waits", "why": why }),
            }
        }
        "exn" | "xip" if route.starts_with("/ipex/") => checked(&c.ipex.accept(&message, &c.log)?),
        "exn" if route.starts_with("/multisig/") => {
            let (event, _) = group::proposed(&message.event)?;
            match c.gatherings.get_mut(event.said()) {
                Some(gathering) => checked(&gathering.accept(&message, &c.log)?),
                None => {
                    let mut gathering = Gathering::new(event.clone(), &c.log)?;
                    let taken = checked(&gathering.accept(&message, &c.log)?);
                    c.gatherings.insert(event.said().to_string(), gathering);
                    taken
                }
            }
        }
        "exn" | "xip" => checked(&c.exchanges.accept(&message, &c.log)?),
        _ => checked(&c.escrow.offer(message, &c.log)?),
    })
}

fn registry_outcome(outcome: tel::Outcome) -> Value {
    json!({ "outcome": match outcome {
        tel::Outcome::Accepted => "accepted",
        tel::Outcome::Waits(_) => "escrowed",
    } })
}

fn take(party: &mut Party, args: &Args) -> Result<Value> {
    let stream = bytes(args, "stream")?;
    let source = match flag(args, "local", false) {
        true => Source::Local,
        false => Source::Remote,
    };
    let messages = Message::parse_bytes(&stream)?;
    let (mut taken, mut refused) = (Vec::new(), Vec::new());
    // The Merkle proofs of registry events in the stream, by registry, come with it.
    if let Some(proofs) = args.get("proofs") {
        let Some(by_registry) = proofs.as_object() else {
            return err("'proofs' is a map by registry");
        };
        let states = match &mut party.kind {
            Kind::Controller(c) => &mut c.states,
            Kind::Observer(o) => &mut o.registries,
            _ => return err("this party holds no registries of the specification"),
        };
        for (rd, proofs) in by_registry {
            states.offer_proofs(rd, proofs)?;
        }
    }
    match &mut party.kind {
        Kind::Controller(c) => {
            for message in messages {
                // A grant's parts are taken first, each with the attachments the grant carries
                // for it, as keripy takes them: the credential then verifies.
                if routed_to(&message.event, "/ipex/grant") {
                    for part in ipex::parts(&message)? {
                        let name = named(&part.event);
                        match take_one(c, part, source) {
                            Ok(Value::Object(mut answer)) => {
                                answer.insert("message".into(), name);
                                answer.insert("part_of".into(), json!(message.event.said()));
                                taken.push(Value::Object(answer));
                            }
                            Ok(_) => {}
                            Err(e) => refused.push(json!({ "message": name, "reason": e.0, "part_of": message.event.said() })),
                        }
                    }
                }
                let name = named(&message.event);
                match take_one(c, message, source) {
                    Ok(Value::Object(mut answer)) => {
                        answer.insert("message".into(), name);
                        taken.push(Value::Object(answer));
                    }
                    Ok(_) => {}
                    Err(e) => refused.push(json!({ "message": name, "reason": e.0 })),
                }
            }
            c.registries.retry(&c.log);
            c.states.retry(&c.log);
            let mut released = Vec::new();
            for freed in c.escrow.retry(&c.log) {
                released.push(match freed {
                    // A message for a state machine goes to it now that it can be checked.
                    Released::Checked(message, _) if stateful(&message.event) => {
                        let name = named(&message.event);
                        match place(c, message, Source::Remote) {
                            Ok(Value::Object(mut answer)) => {
                                answer.insert("message".into(), name);
                                Value::Object(answer)
                            }
                            Ok(_) => continue,
                            Err(e) => json!({ "message": name, "outcome": "refused", "reason": e.0 }),
                        }
                    }
                    Released::Checked(message, authors) => json!({ "message": named(&message.event), "outcome": "checked", "by": authors.iter().map(|a| a.pre.clone()).collect::<Vec<_>>() }),
                    Released::Refused(message, why) => json!({ "message": named(&message.event), "outcome": "refused", "reason": why }),
                });
            }
            Ok(json!({ "taken": taken, "refused": refused, "released": released }))
        }
        kind => {
            for message in messages {
                let name = named(&message.event);
                let done = match kind {
                    Kind::Witness(w) if observer::is_registry_event(message.event.ilk()) => {
                        w.take_registry(message).map(|taken| match taken {
                            tel::Outcome::Accepted => "accepted",
                            tel::Outcome::Waits(_) => "escrowed",
                        })
                    }
                    Kind::Witness(w) => {
                        let taken = w.log.receive(message, source).map(|o| outcome(&o));
                        w.retry_registries();
                        taken
                    }
                    Kind::Watcher(w) => w.see(message).map(|o| outcome(&o)),
                    Kind::Registrar(r) => r.log.receive(message, source).map(|o| outcome(&o)),
                    Kind::Observer(o) if observer::is_registry_event(message.event.ilk()) => {
                        o.take(message).map(|taken| match taken {
                            tel::Outcome::Accepted => "accepted",
                            tel::Outcome::Waits(_) => "escrowed",
                        })
                    }
                    Kind::Observer(o) => {
                        let taken = o.log.receive(message, source).map(|o| outcome(&o));
                        o.retry();
                        taken
                    }
                    Kind::Controller(_) => unreachable!("matched above"),
                };
                match done {
                    Ok(o) => taken.push(json!({ "message": name, "outcome": o })),
                    Err(e) => refused.push(json!({ "message": name, "reason": e.0 })),
                }
            }
            Ok(json!({ "taken": taken, "refused": refused, "released": [] }))
        }
    }
}

fn response(response: Response) -> Value {
    let headers: serde_json::Map<String, Value> = response
        .headers
        .iter()
        .map(|(name, value)| (name.clone(), json!(value)))
        .collect();
    json!({
        "status": response.status,
        "headers": headers,
        "body": given(&response.body),
    })
}

fn request_of(args: &Args) -> Result<Request> {
    let headers = match args.get("headers") {
        Some(Value::Object(headers)) => headers
            .iter()
            .map(|(name, value)| (name.clone(), value.as_str().unwrap_or_default().to_string()))
            .collect(),
        _ => vec![],
    };
    Ok(Request {
        method: optional_text(args, "method")?.unwrap_or_else(|| "GET".into()),
        path: text(args, "path")?,
        headers,
        body: optional_bytes(args, "body")?.unwrap_or_default(),
    })
}

/// A service's answer to an HTTP request, or to a stream on a direct connection.
fn serve(party: &mut Party, args: &Args, direct: bool) -> Result<Value> {
    let now = text(args, "now")?;
    let (endpoints, mailbox) = (&mut party.endpoints, &mut party.mailbox);
    if direct {
        let stream = bytes(args, "stream")?;
        let back = match &mut party.kind {
            Kind::Witness(w) => http::witness_stream(w, endpoints, mailbox, &stream, &now),
            Kind::Watcher(w) => http::watcher_stream(w, endpoints, mailbox, &stream, &now),
            Kind::Observer(o) => http::observer_stream(o, endpoints, mailbox, &stream, &now),
            _ => {
                return err(
                    "a direct connection is answered by a witness, a watcher or an observer",
                )
            }
        };
        return Ok(json!({ "stream": given(&back) }));
    }
    let request = request_of(args)?;
    Ok(response(match &mut party.kind {
        Kind::Witness(w) => http::witness(w, endpoints, mailbox, &request, &now),
        Kind::Watcher(w) => http::watcher(w, endpoints, mailbox, &request, &now),
        Kind::Registrar(r) => http::registrar(r, endpoints, mailbox, &request, &now),
        Kind::Observer(o) => http::observer(o, endpoints, mailbox, &request, &now),
        Kind::Controller(_) => return err("a controller answers no requests: only a service does"),
    }))
}

fn credential_named(c: &Controller, args: &Args) -> Result<Credential> {
    let raw = bytes(args, "credential")?;
    if let Some(held) = std::str::from_utf8(&raw)
        .ok()
        .and_then(|said| c.credentials.get(said))
    {
        return Ok(held.clone());
    }
    match raw.first() {
        // A credential's own bytes open with a map head or, in the CESR-native form, a count code.
        Some(b'{' | b'-') | None => Credential::from_bytes(&raw),
        Some(_) if std::str::from_utf8(&raw).is_err() => Credential::from_bytes(&raw),
        Some(_) => err(format!(
            "the party holds no credential {}",
            String::from_utf8_lossy(&raw)
        )),
    }
}

fn held(
    c: &Controller,
) -> (
    impl Fn(&str) -> Option<Credential> + '_,
    impl Fn(&str) -> Option<Value> + '_,
) {
    (
        |said: &str| c.credentials.get(said).cloned(),
        |said: &str| c.schemas.get(said).cloned(),
    )
}

fn evidence(e: &Evidence) -> Result<Value> {
    Ok(
        json!({ "pre": e.pre, "sn": count(e.sn), "held": encoded(&e.held)?, "other": encoded(&e.other)? }),
    )
}

fn one(stream: &[u8]) -> Result<Message> {
    let mut messages = Message::parse_bytes(stream)?;
    match messages.len() {
        1 => Ok(messages.remove(0)),
        n => err(format!("one message was expected, and the text holds {n}")),
    }
}

fn indexed(text: &str) -> Result<IndexedSignature> {
    match IndexedSignature::parse(text)? {
        (signature, used) if used == text.len() => Ok(signature),
        _ => err("an indexed signature has trailing text"),
    }
}

fn controller_op(c: &mut Controller, operation: &str, args: &Args) -> Result<Value> {
    match operation {
        "own" => {
            let pre = text(args, "pre")?;
            c.log.own(&pre);
            Ok(json!({}))
        }
        "hold" => {
            for raw in bytes_list(args, "credentials")? {
                let credential = Credential::from_bytes(&raw)?;
                c.credentials
                    .insert(credential.said().to_string(), credential);
            }
            for schema in args
                .get("schemas")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let Value::Object(map) = schema else {
                    return err("a schema is a map");
                };
                crate::schema::check(map)?;
                c.schemas
                    .insert(crate::schema::said(map)?.to_string(), schema.clone());
            }
            Ok(json!({ "credentials": c.credentials.len(), "schemas": c.schemas.len() }))
        }
        "verify" => {
            let credential = credential_named(c, args)?;
            let (credentials, schemas) = held(c);
            let held = Held {
                log: &c.log,
                registries: &c.registries,
                states: &c.states,
                credentials: &credentials,
                schemas: match flag(args, "schema", !c.schemas.is_empty()) {
                    true => Some(&schemas),
                    false => None,
                },
            };
            let (trusted, asked) = (trusted(args)?, asked(args)?);
            let last = |id: &str| asked.get(id).cloned();
            let policy = Policy {
                trusted: trusted.as_deref(),
                asked: Some(&last),
            };
            Ok(json!({ "report": report(&verify::credential_under(&credential, &held, &policy)) }))
        }
        "registry" => {
            let (rd, credential) = (text(args, "registry")?, text(args, "credential")?);
            let stated = match c.states.state(&rd, &credential)? {
                registry::State::Unstated => json!({ "known": true, "state": null }),
                registry::State::Stated(s) => {
                    json!({ "known": true, "state": s.state, "at": count(s.at), "anchored_at": count(s.anchored_at) })
                }
                registry::State::Hidden(s) => {
                    json!({ "known": false, "state": s.map(|s| s.state) })
                }
            };
            Ok(
                json!({ "status": status(&c.registries.status(&rd, &credential)?), "stated": stated }),
            )
        }
        "disclose" if args.contains_key("salt") => {
            // The salt the issuer shares opens every blinded update of the registry that names
            // one of the credentials and states given, or a placeholder.
            let rd = text(args, "registry")?;
            let salt = crate::salt::raw(&secret(args, "salt")?)?;
            let credentials = texts(args, "credentials")?;
            let credentials: Vec<&str> = credentials.iter().map(String::as_str).collect();
            let states = match args.contains_key("states") {
                true => texts(args, "states")?,
                false => vec!["issued".into(), "revoked".into()],
            };
            let states: Vec<&str> = states.iter().map(String::as_str).collect();
            let bound_said = optional_text(args, "bound_said")?;
            let bound = match &bound_said {
                Some(bd) => Some((number(args, "bound_sn", None)?.into(), bd.as_str())),
                None => None,
            };
            let n = c.states.disclose_with_salt(
                &rd,
                &salt,
                tier(args)?,
                &credentials,
                &states,
                bound,
            )?;
            Ok(json!({ "disclosed": n }))
        }
        "disclose" => {
            let rd = text(args, "registry")?;
            let blocks = registry::Blinded::read(&text(args, "attachment")?)?;
            let n = blocks.len();
            for block in blocks {
                c.states.disclose(&rd, block)?;
            }
            Ok(json!({ "disclosed": n }))
        }
        "bulk" => {
            let credential = credential_named(c, args)?;
            let registry = optional_text(args, "registry")?;
            let factor = text(args, "factor")?;
            let anchor = match args.get("inclusion") {
                Some(inclusion) if !inclusion.is_null() => {
                    let proof = bulk::TreeProof {
                        factor,
                        inclusion: merkle::Proof::read(inclusion)?,
                    };
                    bulk::verify_in_tree(
                        &credential,
                        &proof,
                        registry.as_deref(),
                        &c.log,
                        &c.states,
                    )?
                }
                _ => {
                    let proof = bulk::Proof {
                        factor,
                        blinded: texts(args, "blinded")?,
                    };
                    bulk::verify(&credential, &proof, registry.as_deref(), &c.log, &c.states)?
                }
            };
            Ok(match anchor {
                bulk::Anchor::Direct { anchored_at } => {
                    json!({ "anchored_at": count(anchored_at) })
                }
                bulk::Anchor::Registry(s) => {
                    json!({ "state": s.state, "anchored_at": count(s.anchored_at) })
                }
            })
        }
        "endpoints" => {
            let (cid, role) = (text(args, "cid")?, text(args, "role")?);
            let found: Vec<Value> = c
                .endpoints
                .endpoints(&cid, &role, &c.log)?
                .into_iter()
                .map(|e| json!({ "eid": e.eid, "scheme": e.scheme, "url": e.url }))
                .collect();
            Ok(
                json!({ "endpoints": found, "authorized": c.endpoints.authorized(&cid, &role, &c.log)? }),
            )
        }
        "introduced" => {
            let oobi = endpoint::Oobi::parse(&text(args, "url")?)?;
            let mut response = Response::status(number(args, "status", None)? as u16);
            response.headers = request_of(&{
                let mut a = args.clone();
                a.insert("path".into(), json!("/"));
                a
            })?
            .headers;
            response.body = optional_bytes(args, "body")?.unwrap_or_default();
            let introduced = http::introduced(&oobi, &response, &mut c.log, &mut c.endpoints)?;
            Ok(match introduced {
                http::Introduced::Endpoints(found) => {
                    let found: Vec<Value> = found
                        .into_iter()
                        .map(|e| json!({ "eid": e.eid, "scheme": e.scheme, "url": e.url }))
                        .collect();
                    json!({ "endpoints": found })
                }
                http::Introduced::More(more) => {
                    let urls: Vec<Value> = more.into_iter().map(|o| json!(o.url)).collect();
                    json!({ "more": urls })
                }
                http::Introduced::Data(data) => json!({ "data": data }),
            })
        }
        "reach" => {
            let pre = text(args, "pre")?;
            let named = |(way, eid): (Way, String)| -> Result<Value> {
                let urls: Vec<String> = c
                    .endpoints
                    .locations(&eid)?
                    .into_iter()
                    .map(|e| e.url)
                    .collect();
                Ok(json!({ "eid": eid, "forward": way == Way::Forward, "urls": urls }))
            };
            Ok(match mailbox::reach(&c.endpoints, &c.log, &pre)? {
                Reach::Each(each) => json!({
                    "each": each.into_iter().map(named).collect::<Result<Vec<_>>>()?,
                }),
                Reach::OneOf(witnesses) => json!({
                    "one_of": witnesses
                        .into_iter()
                        .map(|eid| named((Way::Forward, eid)))
                        .collect::<Result<Vec<_>>>()?,
                }),
                Reach::Unknown => json!({}),
            })
        }
        "compare" => {
            let Some(Value::Object(sad)) = args.get("notice") else {
                return err("the argument 'notice' is missing or is not a map");
            };
            let standing = match notice::compare(&Notice::from_sad(sad)?, &c.log)? {
                notice::Standing::Same => "same",
                notice::Standing::Behind => "behind",
                notice::Standing::Ahead => "ahead",
                notice::Standing::Conflicts => "conflicts",
            };
            Ok(json!({ "standing": standing }))
        }
        "approve" => {
            let message = one(&bytes(args, "message")?)?;
            let policy = delegation::Policy {
                any_witness_change: flag(args, "any_witness_change", false),
            };
            let source = match flag(args, "local", false) {
                true => Source::Local,
                false => Source::Remote,
            };
            Ok(json!({ "seal": delegation::approve(&c.log, &message, source, policy)? }))
        }
        "approval" => {
            let delegated = event_arg(args, "event")?;
            match delegation::approval(&c.log, &text(args, "delegator")?, &delegated)? {
                Some(message) => Ok(json!({ "approved": true, "message": encoded(&message)? })),
                None => Ok(json!({ "approved": false })),
            }
        }
        "promulgate" => {
            let message = one(&bytes(args, "message")?)?;
            let said = c.promulgations.start(&mut c.log, message, Source::Local)?;
            visit(c, &said)
        }
        "visited" => {
            let said = text(args, "said")?;
            let Some(spreading) = c.promulgations.get_mut(&said) else {
                return err(format!("no event {said} is being spread to its witnesses"));
            };
            let Some(due) = spreading.next() else {
                return err("no visit is due");
            };
            let answer = match args.get("status").and_then(Value::as_u64) {
                Some(status) => {
                    let mut response = Response::status(status as u16);
                    response.headers = request_of(&{
                        let mut a = args.clone();
                        a.insert("path".into(), json!("/"));
                        a
                    })?
                    .headers;
                    response.body = optional_bytes(args, "body")?.unwrap_or_default();
                    http::answer(&due, &response)
                }
                None => witness::Answer::Silent,
            };
            spreading.visited(&mut c.log, answer)?;
            visit(c, &said)
        }
        "gather" => {
            let event = event_arg(args, "event")?;
            let said = event.said().to_string();
            if !c.gatherings.contains_key(&said) {
                c.gatherings
                    .insert(said.clone(), Gathering::new(event, &c.log)?);
            }
            let gathering = c.gatherings.get_mut(&said).expect("just placed");
            let mut signed = None;
            if args.contains_key("seed") {
                signed = Some(gathering.sign(&signer(args, true)?)?.encode()?);
            } else if let Some(member) = optional_text(args, "member")? {
                // The member's key is the keeper's: the first of its current keys that the
                // keeper holds.
                let keys = c.log.latest(&member)?.map(|state| state.keys);
                let held = c.keeper.as_ref().and_then(|keeper| {
                    keys.iter()
                        .flatten()
                        .find_map(|key| keeper.signer(key).ok())
                });
                let Some(held) = held else {
                    return err(format!(
                        "the party's keeper holds no current key of {member}"
                    ));
                };
                signed = Some(gathering.sign(&held)?.encode()?);
            }
            for signature in texts(args, "signatures")? {
                gathering.add(indexed(&signature)?)?;
            }
            let mut message = None;
            if let Some(exn) = optional_bytes(args, "proposal")? {
                let exn = Event::from_bytes(crate::acdc::kind_at(&exn)?, &exn)?;
                let made = gathering.message(
                    exn,
                    indexed(&text(args, "member_signature")?)?,
                    indexed(signed.as_deref().ok_or_else(|| crate::Error("a proposal goes out with the member's signature on the group event: give 'seed'".into()))?)?,
                )?;
                message = Some(encoded(&made)?);
            }
            let ready = gathering.ready();
            let complete = match ready {
                true => Some(encoded(&gathering.complete())?),
                false => None,
            };
            Ok(
                json!({ "said": said, "signature": signed, "message": message, "ready": ready, "complete": complete }),
            )
        }
        "ipex" => {
            let said = text(args, "said")?;
            if let Some(to) = optional_text(args, "owed_to")? {
                c.ipex.oblige(&said, &text(args, "responsible")?, &to);
            }
            if flag(args, "condition_met", false) {
                c.ipex.condition_met(&said);
            }
            let thread: Vec<Value> = c.ipex.thread(&said).into_iter().map(named).collect();
            let contingent: Vec<Value> = c
                .ipex
                .contingent()
                .iter()
                .map(|x| json!({ "commitment": x.commitment, "responsible": x.responsible, "to": x.to, "due": x.due, "fulfilled": x.fulfilled }))
                .collect();
            Ok(json!({
                "step": c.ipex.step(&said).map(|step| step.route()),
                "answered": c.ipex.is_answered(&said),
                "thread": thread,
                "contingent": contingent,
            }))
        }
        "admit" => {
            let grant = text(args, "grant")?;
            let (credentials, schemas) = held(c);
            let held = Held {
                log: &c.log,
                registries: &c.registries,
                states: &c.states,
                credentials: &credentials,
                schemas: match c.schemas.is_empty() {
                    true => None,
                    false => Some(&schemas),
                },
            };
            let (trusted, asked) = (trusted(args)?, asked(args)?);
            let last = |id: &str| asked.get(id).cloned();
            let policy = Policy {
                trusted: trusted.as_deref(),
                asked: Some(&last),
            };
            Ok(json!({ "report": report(&c.ipex.verify_under(&grant, &held, &policy)?) }))
        }
        "examine" => {
            let found = c.juror.examine(&c.log)?;
            let pre = optional_text(args, "pre")?;
            let listed: Vec<Value> = match &pre {
                Some(pre) => c
                    .juror
                    .evidence(pre)?
                    .iter()
                    .map(evidence)
                    .collect::<Result<_>>()?,
                None => vec![],
            };
            Ok(json!({ "found": found, "evidence": listed }))
        }
        "judge" => {
            let (held, other) = (one(&bytes(args, "held")?)?, one(&bytes(args, "other")?)?);
            let evidence = Evidence {
                pre: held.event.pre().to_string(),
                sn: held.event.sn()?,
                held,
                other,
            };
            Ok(match watch::judge(&c.log, &evidence) {
                watch::Verdict::Duplicitous { sn } => {
                    json!({ "duplicitous": true, "sn": count(sn) })
                }
                watch::Verdict::Unproven(why) => json!({ "duplicitous": false, "why": why }),
            })
        }
        "waiting" => {
            let waiting: Vec<Value> = c.escrow.waiting().map(|m| named(&m.event)).collect();
            Ok(json!({ "waiting": waiting }))
        }
        other => keeper_op(c, other, args),
    }
}

/// The next visit of an event's spreading, as the request to send, or that it is done. A
/// spreading with no visit left is no longer kept.
fn visit(c: &mut Controller, said: &str) -> Result<Value> {
    let Some(spreading) = c.promulgations.get(said) else {
        return err(format!("no event {said} is being spread to its witnesses"));
    };
    let next = match spreading.next() {
        Some(visit) => {
            let request = http::visit(&visit)?;
            let headers: serde_json::Map<String, Value> = request
                .headers
                .iter()
                .map(|(n, v)| (n.clone(), json!(v)))
                .collect();
            json!({ "witness": visit.witness, "method": request.method, "path": request.path, "headers": headers, "body": given(&request.body) })
        }
        None => Value::Null,
    };
    let done = next.is_null();
    let answer = json!({ "said": said, "visit": next, "witnessed": spreading.witnessed(), "message": encoded(spreading.message())? });
    if done {
        c.promulgations.remove(said);
    }
    Ok(answer)
}

/// The places `places` gives, one for each key: `index`, and `ondex`, a number or null.
fn places(args: &Args) -> Result<Vec<(u32, Option<u32>)>> {
    let place = |v: &Value| v.as_u64().and_then(|n| u32::try_from(n).ok());
    super::list(args, "places")
        .iter()
        .map(|given| {
            let ondex = match given.get("ondex") {
                None | Some(Value::Null) => Some(None),
                Some(v) => place(v).map(Some),
            };
            match (given.get("index").and_then(place), ondex) {
                (Some(index), Some(ondex)) => Ok((index, ondex)),
                _ => err("a place holds 'index', a whole number, and 'ondex', one or null"),
            }
        })
        .collect()
}

fn keeper_op(c: &mut Controller, operation: &str, args: &Args) -> Result<Value> {
    if operation == "keeper" {
        let mut keeper = keep::Keeper::new(
            optional_secret(args, "salt")?.as_ref().map(|s| s.as_str()),
            tier(args)?,
        )?;
        if let Some(seed) = optional_secret(args, "keeper_seed")? {
            keeper.protect(&seed)?;
        }
        let aeid = keeper.aeid().to_string();
        c.keeper = Some(keeper);
        return Ok(json!({ "aeid": aeid }));
    }
    let Some(keeper) = c.keeper.as_mut() else {
        return err("the party has no keeper: make one with 'party.keeper'");
    };
    match operation {
        "keeper.incept" => {
            let (stem, salt) = (
                optional_text(args, "stem")?,
                optional_secret(args, "key_salt")?,
            );
            let terms = keep::Terms {
                count: number(args, "count", Some(1))? as usize,
                next_count: number(args, "next_count", Some(1))? as usize,
                algo: match flag(args, "random", false) {
                    true => keep::Algo::Randy,
                    false => keep::Algo::Salty,
                },
                stem: stem.as_deref(),
                salt: salt.as_ref().map(|salt| salt.as_str()),
                transferable: flag(args, "transferable", true),
                ..Default::default()
            };
            let keys = keeper.incept(&terms)?;
            Ok(json!({ "keys": keys.keys, "next": keys.next }))
        }
        "keeper.rename" => {
            keeper.rename(&text(args, "old")?, &text(args, "new")?)?;
            Ok(json!({}))
        }
        "keeper.rotate" => {
            let keys = keeper.rotate(
                &text(args, "pre")?,
                number(args, "next_count", Some(1))? as usize,
            )?;
            Ok(json!({ "keys": keys.keys, "next": keys.next }))
        }
        "keeper.replace" => {
            let keys = keeper.replace(&text(args, "pre")?, &text(args, "with")?)?;
            Ok(json!({ "keys": keys.keys }))
        }
        "keeper.forget" => {
            keeper.forget(&text(args, "pre")?)?;
            Ok(json!({}))
        }
        "keeper.sign" => {
            let (pre, signed) = (text(args, "pre")?, bytes(args, "text")?);
            let signatures = match args.contains_key("places") {
                true => keeper.sign_at(&pre, &signed, &places(args)?)?,
                false => keeper.sign(&pre, &signed)?,
            };
            let signatures: Vec<String> = signatures
                .iter()
                .map(IndexedSignature::encode)
                .collect::<Result<_>>()?;
            Ok(json!({ "signatures": signatures }))
        }
        #[cfg(feature = "x25519")]
        "keeper.decrypt" => {
            let plain = keeper.decrypt(&text(args, "pre")?, &text(args, "cipher")?)?;
            match std::str::from_utf8(&plain) {
                Ok(text) => Ok(json!({ "plain": text })),
                Err(_) => err("the cipher does not hold text"),
            }
        }
        "keeper.protect" => {
            // Every secret is sealed again, to the key of the new seed; without one, they are
            // held in the clear.
            match optional_secret(args, "keeper_seed")? {
                Some(seed) => keeper.protect(&seed)?,
                None => keeper.unprotect()?,
            }
            Ok(json!({ "aeid": keeper.aeid() }))
        }
        "keeper.identifiers" => {
            Ok(json!({ "identifiers": keeper.identifiers().collect::<Vec<_>>() }))
        }
        other => err(format!("'party.{other}' is not an operation of this crate")),
    }
}

fn with(args: &Args, run: impl FnOnce(&mut Party) -> Result<Value>) -> Result<Value> {
    let handle = number(args, "party", None)?;
    PARTIES.with(|parties| {
        let mut parties = parties.borrow_mut();
        let Some(party) = parties.get_mut(&handle) else {
            return err(format!("no party {handle} is open"));
        };
        let answer = run(party);
        // What a call changed is written whether or not the call's answer is a refusal.
        party.save()?;
        answer
    })
}

fn poll(args: &Args) -> Result<Value> {
    let handles: Vec<u64> = args
        .get("parties")
        .and_then(Value::as_array)
        .map(|list| list.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default();
    let (pre, quorum) = (
        text(args, "pre")?,
        number(args, "quorum", Some(1))? as usize,
    );
    PARTIES.with(|parties| {
        let parties = parties.borrow();
        let mut watchers = Vec::new();
        for handle in &handles {
            match parties.get(handle).map(|p| &p.kind) {
                Some(Kind::Watcher(w)) => watchers.push(w.as_ref()),
                _ => return err(format!("the party {handle} is not an open watcher")),
            }
        }
        Ok(match watch::poll(&watchers, &pre, quorum)? {
            watch::Agreement::Unknown => json!({ "agreement": "unknown" }),
            watch::Agreement::Agreed { sn, said } => {
                json!({ "agreement": "agreed", "sn": count(sn), "said": said })
            }
            watch::Agreement::Short { have, need } => {
                json!({ "agreement": "short", "have": have, "need": need })
            }
            watch::Agreement::Conflict { sn } => {
                json!({ "agreement": "conflict", "sn": count(sn) })
            }
            watch::Agreement::Lagging { least, most } => {
                json!({ "agreement": "lagging", "least": count(least), "most": count(most) })
            }
        })
    })
}

pub(super) fn run(operation: &str, args: &Args) -> Option<Result<Value>> {
    let operation = operation.strip_prefix("party.")?;
    Some(match operation {
        "open" => open(args),
        "close" => number(args, "party", None).map(|handle| {
            let closed = PARTIES.with(|parties| parties.borrow_mut().remove(&handle).is_some());
            json!({ "closed": closed })
        }),
        "poll" => poll(args),
        "export" => with(args, |party| {
            Ok(wipe::labelled("records", exported(&party.store)?))
        }),
        "changes" => with(args, |party| match party.pending.as_mut() {
            Some(pending) => {
                let mut taken = std::mem::take(pending);
                let given: Vec<Value> = taken.iter().map(change).collect();
                taken.iter_mut().for_each(Change::wipe);
                Ok(wipe::labelled("changes", Value::Array(given)))
            }
            None => err("the party was opened without 'changes', so it keeps none to give"),
        }),
        "take" => with(args, |party| take(party, args)),
        "request" => with(args, |party| serve(party, args, false)),
        "stream" => with(args, |party| serve(party, args, true)),
        "state" => with(args, |party| {
            let log = party.log();
            Ok(match optional_text(args, "pre")? {
                Some(pre) => json!({ "identifier": identifier(log, &pre)? }),
                None => {
                    json!({ "identifiers": log.identifiers().map(|pre| identifier(log, pre)).collect::<Result<Vec<_>>>()? })
                }
            })
        }),
        "log" if args.contains_key("registry") => with(args, |party| {
            let rd = text(args, "registry")?;
            let credential = optional_text(args, "credential")?;
            if party.tel().is_none() && party.states().is_none() {
                return err("this party holds no registries");
            }
            let mut messages = match party.tel() {
                Some(tel) => tel.replay(&rd, credential.as_deref(), party.log())?,
                None => Vec::new(),
            };
            if messages.is_empty() {
                if let Some(states) = party.states() {
                    messages = states.replay(&rd, credential.as_deref(), party.log())?;
                }
            }
            if messages.is_empty() {
                return err(format!("the party holds no registry {rd}"));
            }
            let mut stream = Vec::new();
            for message in messages {
                stream.extend(message.encode_bytes()?);
            }
            Ok(json!({ "stream": given(&stream) }))
        }),
        "log" => with(args, |party| {
            let pre = text(args, "pre")?;
            let Some(kel) = party.log().read(&pre)? else {
                return err(format!("the party holds no log of {pre}"));
            };
            let mut stream = Vec::new();
            for message in kel.replay_messages(0) {
                stream.extend(message?.encode_bytes()?);
            }
            Ok(json!({ "stream": given(&stream) }))
        }),
        "replies" => with(args, |party| {
            // The signed replies behind the services of an identifier: the URLs of its
            // witnesses, and whoever it authorized as its mailbox or agent with their URLs.
            let pre = text(args, "pre")?;
            let Kind::Controller(c) = &party.kind else {
                return err("only a controller gives the replies behind an identifier");
            };
            let Some(kel) = c.log.read(&pre)? else {
                return err(format!("the party holds no log of {pre}"));
            };
            let mut replies: Vec<Vec<u8>> = Vec::new();
            if let Some(state) = kel.state() {
                for witness in &state.witnesses {
                    replies.extend(c.endpoints.location_proofs(witness)?);
                }
            }
            for role in ["mailbox", "agent"] {
                replies.extend(c.endpoints.proofs(&pre, role, &c.log)?);
            }
            let mut stream = Vec::new();
            for (at, reply) in replies.iter().enumerate() {
                if !replies[..at].contains(reply) {
                    stream.extend(reply);
                }
            }
            Ok(json!({ "stream": given(&stream) }))
        }),
        "notice" => with(args, |party| {
            let pre = text(args, "pre")?;
            let Some(kel) = party.log().read(&pre)? else {
                return err(format!("the party holds no log of {pre}"));
            };
            Ok(json!({ "notice": Notice::of(&kel, &text(args, "dt")?)?.to_sad()? }))
        }),
        "tally" => with(args, |party| {
            let (pre, sn) = (text(args, "pre")?, number(args, "sn", None)?.into());
            let log = party.log();
            Ok(match witness::tally(log, &pre, sn)? {
                Some(t) => {
                    json!({ "held": true, "receipts": t.receipts, "threshold": t.threshold, "witnesses": t.witnesses, "agreed": witness::agreed(log, &pre, sn, None)? })
                }
                None => json!({ "held": false }),
            })
        }),
        "trim" => with(args, |party| {
            let (now, before) = (text(args, "now")?, optional_text(args, "before")?);
            let bytes = match args.contains_key("bytes") {
                true => Some(number(args, "bytes", None)? as usize),
                false => None,
            };
            let removed = party.mailbox.trim(&now, before.as_deref(), bytes)?;
            Ok(json!({ "removed": removed }))
        }),
        "proofs" => with(args, |party| {
            let rd = text(args, "registry")?;
            let states = match &party.kind {
                Kind::Controller(c) => &c.states,
                Kind::Observer(o) => &o.registries,
                _ => return err("this party holds no registries of the specification"),
            };
            match states.registry(&rd)? {
                Some(held) => Ok(json!({ "held": true, "proofs": held.proofs()? })),
                None => Ok(json!({ "held": false })),
            }
        }),
        "wanted" => with(args, |party| {
            let wanted: Vec<Value> = party
                .log()
                .wanted()?
                .iter()
                .map(|(registrar, e)| json!({ "registrar": registrar, "pre": e.pre, "sn": count(e.sn), "said": e.said }))
                .collect();
            Ok(json!({ "wanted": wanted }))
        }),
        "anchored" => with(args, |party| {
            let (pre, said) = (text(args, "pre")?, text(args, "said")?);
            let registrar = text(args, "registrar")?;
            let log = match &mut party.kind {
                Kind::Controller(c) => &mut c.log,
                Kind::Witness(w) => &mut w.log,
                Kind::Watcher(w) => &mut w.log,
                Kind::Registrar(r) => &mut r.log,
                Kind::Observer(o) => &mut o.log,
            };
            log.anchored_on_ledger(&pre, &said, &registrar)?;
            Ok(json!({ "wanted": log.wanted()?.len() }))
        }),
        "due" => with(args, |party| match &mut party.kind {
            Kind::Registrar(r) => {
                let anchored = number(args, "anchored", Some(0))? as usize;
                for entry in r.due().iter().take(anchored).cloned().collect::<Vec<_>>() {
                    r.anchored(&entry)?;
                }
                let due: Vec<Value> = r
                    .due()
                    .iter()
                    .map(|e| json!({ "pre": e.pre, "sn": count(e.sn), "said": e.said }))
                    .collect();
                Ok(json!({ "due": due }))
            }
            _ => err("only a registrar owes its ledger entries"),
        }),
        other => with(args, |party| {
            controller_op(party.controller()?, other, args)
        }),
    })
}
