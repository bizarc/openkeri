//! The body of each fuzz target. A target in `fuzz_targets/` calls one of these, and so does the
//! regression test that replays each committed finding on stable Rust.
//!
//! A target fails by panicking: a panic in the code under test, or an assertion here that a
//! round trip or a "never accepts" rule broke.

use std::cell::RefCell;

use openkeri::acdc::{self, Credential, Signed};
use openkeri::cesr::{self, Counter, Indexed, Primitive};
use openkeri::endpoint::{self, Endpoints, Oobi, Outcome as EndpointOutcome};
use openkeri::event::{Event, Message};
use openkeri::group;
use openkeri::http::{self, Request, Response, Url};
use openkeri::ipex::Ipex;
use openkeri::kel::{Log, Source};
use openkeri::mailbox::{self, Mailbox};
use openkeri::notice::Notice;
use openkeri::observer::Observer;
use openkeri::registrar::Registrar;
use openkeri::registry::{self, Blinded, Transaction, TypedMedia};
use openkeri::routed::{self, Checked, Exchanges};
use openkeri::said::{self, Kind, Sad};
use openkeri::schema;
use openkeri::seal::Seal;
use openkeri::store::{self, Change, Memory, Store};
use openkeri::stream::{self, Element, Frame, Group, Reader};
use openkeri::tel::Registries;
use openkeri::threshold::Threshold;
use openkeri::tsn;
use openkeri::verify::{self, Held};
use openkeri::watch::Watcher;
use openkeri::witness::Witness;
use openkeri::{bada, merkle, native, path};
use serde_json::Value;

use crate::oracle;
use crate::world::{self, World, DT1};

thread_local! {
    static WORLD: RefCell<Option<&'static World>> = const { RefCell::new(None) };
}

/// The world, made once per process.
pub fn the_world() -> &'static World {
    WORLD.with(|w| {
        *w.borrow_mut()
            .get_or_insert_with(|| Box::leak(Box::new(World::new())))
    })
}

fn text(data: &[u8]) -> Option<&str> {
    std::str::from_utf8(data).ok()
}

const KINDS: [Kind; 4] = [Kind::Json, Kind::Cbor, Kind::Mgpk, Kind::Cesr];

fn is_key_event(ilk: &str) -> bool {
    matches!(ilk, "icp" | "rot" | "ixn" | "dip" | "drt" | "rct")
}

// ---- F1 ----

/// One primitive, indexed signature or count code at the head of the input, in either domain.
/// What is read must write back as the characters it was read from, and read the same in the
/// other domain.
/// The ML-DSA-65 experiment, in a build that has it: the bytes as a signature of a fixed key,
/// which never verifies; the text as a key that a fixed signature is checked against; and the
/// first 32 bytes as a seed that signs the rest, which verifies.
#[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
fn ml_dsa(data: &[u8]) {
    use openkeri::keys::{self, Algorithm, Signer};
    thread_local! {
        static FIXED: (String, Vec<u8>) = {
            let signer = Signer::new(Algorithm::MlDsa65, &[1; 32], true).expect("a seed");
            (signer.public_key(), signer.sign(b"abc"))
        };
    }
    FIXED.with(|(key, signature)| {
        assert!(
            !matches!(keys::verify(key, b"abc", data), Ok(true)) || data == signature,
            "bytes that the key never signed verify"
        );
        if let Some(t) = text(data) {
            if matches!(Algorithm::of_key(t), Ok((Algorithm::MlDsa65, _))) {
                let _ = keys::verify(t, b"abc", signature);
            }
        }
    });
    if let Some((seed, message)) = data.split_at_checked(32) {
        let signer = Signer::new(Algorithm::MlDsa65, seed, false).expect("32 bytes are a seed");
        let signature = signer.sign(message);
        assert_eq!(
            keys::verify(&signer.public_key(), message, &signature),
            Ok(true)
        );
        let indexed = signer.sign_indexed(message, u32::from(seed[0]));
        let written = indexed.encode().expect("an indexed signature writes");
        assert_eq!(
            cesr::IndexedSignature::parse(&written).expect("and reads back"),
            (indexed, written.len())
        );
    }
}

pub fn cesr_primitive(data: &[u8]) {
    #[cfg(all(openkeri_unstable, feature = "ml-dsa"))]
    ml_dsa(data);
    if let Ok((p, used)) = Primitive::parse_binary(data) {
        assert!(used <= data.len());
        primitive_round_trip(&p);
    }
    if let Ok((i, used)) = Indexed::parse_binary(data) {
        assert!(used <= data.len());
        indexed_round_trip(&i);
    }
    if let Ok((c, used)) = Counter::parse_binary(data) {
        assert!(used <= data.len());
        counter_round_trip(&c);
    }
    let _ = cesr::b64_to_int(text(data).unwrap_or(""));
    let Some(t) = text(data) else {
        let _ = cesr::to_text(data);
        return;
    };
    if let Ok((p, used)) = Primitive::parse_text(t) {
        assert_eq!(p.text().expect("a primitive read writes"), t[..used]);
        primitive_round_trip(&p);
    }
    if let Ok((i, used)) = Indexed::parse_text(t) {
        assert_eq!(
            i.text().expect("an indexed signature read writes"),
            t[..used]
        );
        indexed_round_trip(&i);
    }
    if let Ok((c, used)) = Counter::parse_text(t) {
        assert_eq!(c.text().expect("a count code read writes"), t[..used]);
        counter_round_trip(&c);
    }
    if let Ok(binary) = cesr::to_binary(t) {
        assert_eq!(cesr::to_text(&binary).expect("whole groups"), t);
    }
    if let Ok((code, raw)) = cesr::decode(t) {
        let _ = cesr::encode(code, &raw);
    }
    let _ = cesr::b64_decode(t);
    let _ = cesr::sizes(t);
    let _ = cesr::number_of(t);
    let _ = cesr::datetime_of(t);
    let _ = cesr::instant(t);
    let _ = cesr::datetime(t);
    let _ = cesr::parse_counter(t);
    let _ = openkeri::cesr::IndexedSignature::parse(t);
}

fn primitive_round_trip(p: &Primitive) {
    let text = p.text().expect("a primitive read writes as text");
    let binary = p.binary().expect("a primitive read writes as binary");
    assert_eq!(cesr::to_binary(&text).expect("whole groups"), binary);
    let (back, used) = Primitive::parse_binary(&binary).expect("its binary form reads back");
    assert_eq!((&back, used), (p, binary.len()));
    let (back, used) = Primitive::parse_text(&text).expect("its text form reads back");
    assert_eq!((&back, used), (p, text.len()));
}

fn indexed_round_trip(i: &Indexed) {
    let text = i.text().expect("writes as text");
    let binary = i.binary().expect("writes as binary");
    assert_eq!(cesr::to_binary(&text).expect("whole groups"), binary);
    let (back, used) = Indexed::parse_binary(&binary).expect("its binary form reads back");
    assert_eq!((&back, used), (i, binary.len()));
}

fn counter_round_trip(c: &Counter) {
    let text = c.text().expect("writes as text");
    let binary = c.binary().expect("writes as binary");
    assert_eq!(cesr::to_binary(&text).expect("whole groups"), binary);
    let (back, used) = Counter::parse_binary(&binary).expect("its binary form reads back");
    assert_eq!((&back, used), (c, binary.len()));
}

// ---- F2 ----

/// A whole stream: frames, the groups inside them, cutting a stream that is still arriving,
/// annotation. The frames of a stream with no annotation write back as the stream.
pub fn cesr_stream(data: &[u8]) {
    let (last, end) = stream::cut(data);
    assert!(last <= end && end <= data.len(), "cut past the stream");
    if end > 0 {
        let (_, again) = stream::cut(&data[..end]);
        assert!(again <= end);
    }
    let mut reader = Reader::new(data);
    let mut written = Vec::new();
    let mut whole = true;
    loop {
        match reader.next_frame() {
            Ok(Some(frame)) => {
                match &frame {
                    Frame::Message(body) => written.extend(&body.bytes),
                    Frame::Group(group) => {
                        walk(group, 0);
                        if group.binary {
                            written.extend(group.to_binary().expect("a group read writes"));
                        } else {
                            written.extend(group.to_text().expect("a group read writes").bytes());
                        }
                    }
                    Frame::GenusVersion(counter) => {
                        // The domain the code arrived in is the domain of the byte at its head.
                        let at = written.len();
                        if data.get(at) == Some(&b'-') {
                            written.extend(counter.text().expect("writes").bytes());
                        } else {
                            written.extend(counter.binary().expect("writes"));
                        }
                    }
                }
                assert!(reader.position() <= reader.bytes().len());
            }
            Ok(None) => break,
            Err(_) => {
                whole = false;
                break;
            }
        }
    }
    if whole && data.iter().all(|b| b >> 5 != 0) {
        assert_eq!(written, data, "the frames do not write back as the stream");
    }
    let _ = stream::annotate(data);
    if let Some(t) = text(data) {
        let _ = stream::deannotate(t);
    }
    let _ = Message::parse_bytes(data);
}

fn walk(group: &Group, depth: usize) {
    let _ = group.name();
    if depth > 64 {
        return;
    }
    if let Ok(elements) = group.elements() {
        for element in elements {
            if let Element::Group(inner) = element {
                walk(&inner, depth + 1);
            }
        }
    }
}

// ---- F3 ----

/// One event body in the kind the first byte names. An event read writes back the same, and
/// recast into another kind reads back as what was written.
pub fn event_body(data: &[u8]) {
    let Some((&first, raw)) = data.split_first() else {
        return;
    };
    let kind = KINDS[first as usize % KINDS.len()];
    let _ = said::deserialize(kind, raw);
    let _ = said::Version::at(raw);
    let _ = Event::body(kind, raw);
    let _ = Transaction::from_bytes(kind, raw);
    if let Ok(event) = Event::from_bytes(kind, raw) {
        assert_eq!(event.raw, raw, "an event read is its bytes");
        let _ = (
            event.ilk(),
            event.pre(),
            event.said(),
            event.sn(),
            event.anchors(),
        );
        for k in KINDS {
            if let Ok(recast) = event.recast(k) {
                let back = Event::from_bytes(k, &recast.raw).expect("a recast event reads back");
                assert_eq!(back, recast, "a recast event reads back as something else");
                let fields = |e: &Event| -> Vec<String> { e.ked.keys().cloned().collect() };
                assert_eq!(
                    fields(&recast),
                    fields(&event),
                    "recasting changed the fields"
                );
            }
        }
    }
    let _ = Message::parse_bytes(raw);
    if let Some(t) = text(raw) {
        let _ = Message::parse_stream(t);
        let _ = Event::parse(t);
        let _ = said::Version::parse(t);
        let _ = said::parse_version(t);
    }
}

// ---- F4 ----

/// A field map in the CESR-native form. What is read writes back and reads the same.
pub fn cesr_native(data: &[u8]) {
    if let Ok(sad) = native::read(data) {
        if let Ok(written) = native::write(&sad) {
            let mut again = native::read(written.as_bytes()).expect("native::write reads back");
            // What is written once is written the same again.
            assert_eq!(
                native::write(&again).ok().as_deref(),
                Some(written.as_str()),
                "the native writer is not stable"
            );
            // The size in the version string is the size of the bytes read. The reader takes
            // forms the writer does not write (a number as `340000.00`), and the writer gives its
            // own, of another size; so the size is not compared. Every other field must round
            // trip exactly.
            if let Some(v) = sad.get("v") {
                again.insert("v".into(), v.clone());
            }
            assert_eq!(again, sad, "the native form did not round trip");
        }
        let _ = native::map(&sad);
    }
    let _ = Event::from_bytes(Kind::Cesr, data);
    let _ = Credential::from_bytes(data);
    if let Some(t) = text(data) {
        let _ = native::route(t);
    }
}

// ---- F5 ----

/// Key event messages, into a fresh log and into one holding the world. The accepted events
/// replayed into a fresh log reach the same key states.
pub fn kel(data: &[u8]) {
    let mut fresh = Log::new();
    let _ = fresh.receive_bytes(data, Source::Remote);
    replay_reaches_the_same_state(&fresh);
    let mut held = the_world().log.clone();
    let _ = held.process_bytes(data);
    let _ = held.receive_bytes(data, Source::Local);
    replay_reaches_the_same_state(&held);
}

fn replay_reaches_the_same_state(log: &Log) {
    let mut messages = Vec::new();
    for pre in log.identifiers() {
        let kel = log.kel(pre).expect("listed");
        messages.extend(kel.messages().map(|m| m.expect("in memory").into_owned()));
    }
    let mut replayed = Log::new();
    // Twice over: a delegated event may come before its delegator's log.
    for _ in 0..2 {
        for m in &messages {
            let _ = replayed.receive(m.clone(), Source::Remote);
        }
    }
    for pre in log.identifiers() {
        let state = log.kel(pre).and_then(|k| k.state().cloned());
        let again = replayed.kel(pre).and_then(|k| k.state().cloned());
        assert_eq!(
            again, state,
            "replaying the accepted events of {pre} gave another state"
        );
    }
}

// ---- F6 ----

/// Registry events of both kinds and their attachments, over the world's log.
pub fn tel(data: &[u8]) {
    let world = the_world();
    let mut log = world.log.clone();
    let mut registries = world.registries.clone();
    let mut states = world.states.clone();
    if let Ok(messages) = Message::parse_bytes(data) {
        for m in messages {
            if is_key_event(m.event.ilk()) {
                let _ = log.receive(m, Source::Remote);
                continue;
            }
            if let Ok(t) = Transaction::from_sad(m.event.ked.clone()) {
                let _ = states.process(t, &log);
            }
            let _ = registries.receive(m, &log);
        }
        registries.retry(&log);
    }
    for kind in [Kind::Json, Kind::Cbor, Kind::Mgpk, Kind::Cesr] {
        if let Ok(t) = Transaction::from_bytes(kind, data) {
            let _ = (
                t.ilk(),
                t.said(),
                t.registry(),
                t.sn(),
                t.seal(),
                t.anchor(),
            );
            let _ = states.process(t, &log);
        }
    }
    if let Some(t) = text(data) {
        let _ = Blinded::read(t);
        let _ = TypedMedia::read(t);
        if let Ok(blocks) = Blinded::read(t) {
            for b in blocks {
                let _ = (b.holds(), b.text());
                for rd in states
                    .identifiers()
                    .filter_map(Result::ok)
                    .collect::<Vec<_>>()
                {
                    let _ = states.disclose(&rd, b.clone());
                }
            }
        }
    }
    let registry = world.tel[0].pre();
    for c in &world.credentials {
        let _ = registries.status(registry, c.said());
        let _ = registries.replay(registry, Some(c.said()), &log);
    }
    oracle::registries_hold_only_the_world(&registries, world);
}

// ---- F7 ----

/// A credential, and what can be asked of one.
pub fn acdc(data: &[u8]) {
    let world = the_world();
    if let Ok(c) = Credential::from_bytes(data) {
        assert_eq!(c.raw, data, "a credential read is its bytes");
        let _ = (
            c.issuer(),
            c.registry(),
            c.schema(),
            c.attributes(),
            c.recipient(),
        );
        let _ = (c.aggregate(), c.aggregate_id(), c.aggregate_is_tree());
        if let Ok(compact) = c.compact() {
            assert_eq!(
                compact.said(),
                c.said(),
                "the compact form has another digest"
            );
        }
        let _ = c.fixed();
        let _ = c.disclose(&["a"]);
        let _ = c.disclose(&["e", "r"]);
        let _ = c.expand(&[]);
        for label in ["a", "e", "r", "A"] {
            let _ = c.section(label);
        }
        let _ = c.rules();
        let _ = c.edge_group();
        let _ = c.edges();
        let _ = c.unread_edges();
        let _ = c.metadata(false);
        let _ = c.metadata(true);
        let _ = (c.is_private(), c.has_private_attributes(), c.is_metadata());
        let _ = c.block_proof(0);
        let resolve = |said: &str| world.credentials.iter().find(|w| w.said() == said).cloned();
        let _ = verify::credential(&c, &world.log, &world.registries, &resolve);
    }
    if let Ok(messages) = Message::parse_bytes(data) {
        for m in messages {
            if let Ok(Some(signed)) = Signed::of(m.clone()) {
                let _ = signed.authenticate(&world.log);
            }
            let _ = openkeri::ipex::credential(&m.event);
        }
    }
    if let Ok(value) = serde_json::from_slice::<Value>(data) {
        if let Some(sad) = value.as_object() {
            let _ = acdc::is_credential_body(sad);
            let _ = acdc::is_registry_body(sad);
        }
    }
    if let Some(t) = text(data) {
        let _ = acdc::is_said(t);
    }
}

// ---- F8 ----

/// A schema and a value to check against it: the two halves of the input, at its first zero
/// byte. The schema's own checks, and the value's validation.
pub fn schema(data: &[u8]) {
    let (schema_bytes, value_bytes) = match data.iter().position(|b| *b == 0) {
        Some(at) => (&data[..at], &data[at + 1..]),
        None => (data, &[][..]),
    };
    let Ok(Value::Object(s)) = serde_json::from_slice::<Value>(schema_bytes) else {
        return;
    };
    let _ = schema::check(&s);
    let _ = schema::check_issued(&s);
    let _ = schema::said(&s);
    let _ = schema::saidify(&s);
    let _ = schema::issue(&s);
    let _ = schema::references(&Value::Object(s.clone()));
    let _ = schema::without_compact(&Value::Object(s.clone()));
    let _ = schema::follows(&s, &s, false);
    let resolve = |_: &str| None;
    if let Ok(value) = serde_json::from_slice::<Value>(value_bytes) {
        let _ = schema::validate_value(&s, &value, &resolve);
    }
    if let Ok(c) = Credential::from_bytes(value_bytes) {
        let _ = schema::validate(&s, &c, &resolve);
        let _ = schema::validate_full(&s, &c, &resolve);
    }
}

// ---- F9 ----

/// Every operation of the JSON interface, in the order of its table.
pub const OPERATIONS: &[&str] = &[
    "key",
    "incept",
    "rotate",
    "interact",
    "seal",
    "sign",
    "message",
    "registry",
    "issue",
    "revoke",
    "credential",
    "said",
    "verify",
    "namespace.split",
    "salt.new",
    "salt.nonce",
    "keep.key",
    "keep.passcode",
    "keep.derive",
    "recovery.key",
    "recovery.rotate",
    "schema.said",
    "schema.check",
    "schema.follows",
    "schema.validate",
    "merkle.root",
    "merkle.proof",
    "merkle.verify",
    "merkle.seal",
    "bulk.issue",
    "registry.incept",
    "registry.update",
    "registry.rotate",
    "registry.blind",
    "registry.block",
    "registry.unblind",
    "registry.media",
    "routed.query",
    "routed.prod",
    "routed.reply",
    "routed.bare",
    "routed.exchange",
    "endpoint.role",
    "endpoint.location",
    "oobi.parse",
    "oobi.reply",
    "group.propose",
    "ipex.apply",
    "ipex.offer",
    "ipex.grant",
    "ipex.agree",
    "ipex.admit",
    "ipex.spurn",
    "registrar.announce",
    "stream.annotate",
    "stream.deannotate",
    "party.open",
    "party.close",
    "party.export",
    "party.changes",
    "party.take",
    "party.state",
    "party.log",
    "party.notice",
    "party.tally",
    "party.poll",
    "party.wanted",
    "party.anchored",
    "party.proofs",
    "party.request",
    "party.stream",
    "party.due",
    "party.trim",
    "party.own",
    "party.hold",
    "party.verify",
    "party.registry",
    "party.disclose",
    "party.bulk",
    "party.endpoints",
    "party.reach",
    "party.compare",
    "party.approve",
    "party.approval",
    "party.promulgate",
    "party.visited",
    "party.gather",
    "party.ipex",
    "party.admit",
    "party.examine",
    "party.judge",
    "party.waiting",
    "party.keeper",
    "party.keeper.incept",
    "party.keeper.rename",
    "party.keeper.rotate",
    "party.keeper.sign",
    "party.keeper.identifiers",
];

/// Argon2's cost is the caller's to choose, and the higher tiers take seconds by design: every
/// tier is held to the test tier here so that a slow run is a finding and not the cost asked for.
fn cheapen(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (name, v) in map.iter_mut() {
                if name == "tier" {
                    *v = Value::String("test".into());
                } else {
                    cheapen(v);
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(cheapen),
        _ => {}
    }
}

/// One call of `api::call`: the first byte picks the operation, the rest are its arguments. An
/// operation on a party gets a party opened for the call and closed after it, so that no state
/// is carried from one run to the next.
pub fn api_call(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let operation = OPERATIONS[first as usize % OPERATIONS.len()];
    let mut arguments = String::from_utf8_lossy(rest).into_owned();
    let mut parsed = serde_json::from_str::<Value>(&arguments).ok();
    if let Some(value) = parsed.as_mut() {
        cheapen(value);
        arguments = value.to_string();
    }
    let answer = |text: &str| -> Value {
        serde_json::from_str(text).expect("api::call always answers JSON")
    };
    let opened = if operation.starts_with("party.") && operation != "party.open" {
        let opened = answer(&openkeri::api::call("party.open", "{}"));
        let handle = opened["party"].clone();
        if let Some(Value::Object(map)) = parsed.as_mut() {
            map.insert("party".into(), handle.clone());
            arguments = Value::Object(map.clone()).to_string();
        }
        Some(handle)
    } else {
        None
    };
    let reply = answer(&openkeri::api::call(operation, &arguments));
    assert!(reply["ok"].is_boolean(), "an answer without 'ok': {reply}");
    let close = |handle: &Value| {
        let _ = openkeri::api::call(
            "party.close",
            &serde_json::json!({ "party": handle }).to_string(),
        );
    };
    if let Some(handle) = opened {
        close(&handle);
    }
    // A party the call itself opened is closed too.
    if operation == "party.open" {
        close(&reply["party"]);
    }
}

// ---- F10 ----

/// A request as the target reads it from its input: the party, the method, whether the body
/// comes on a direct connection, the path, the headers and the body, each length before its
/// bytes. [`encode_request`] writes one.
#[derive(Debug, Default)]
pub struct FuzzRequest {
    pub party: u8,
    pub method: u8,
    pub direct: bool,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub fn encode_request(r: &FuzzRequest) -> Vec<u8> {
    let mut out = vec![r.party, r.method, r.direct as u8];
    out.extend((r.path.len() as u16).to_be_bytes());
    out.extend(r.path.as_bytes());
    out.push(r.headers.len() as u8);
    for (name, value) in &r.headers {
        out.push(name.len() as u8);
        out.extend(name.as_bytes());
        out.extend((value.len() as u16).to_be_bytes());
        out.extend(value.as_bytes());
    }
    out.extend(&r.body);
    out
}

fn decode_request(data: &[u8]) -> Option<FuzzRequest> {
    let mut at = 0usize;
    let mut take = |n: usize| -> Option<&[u8]> {
        let part = data.get(at..at.checked_add(n)?)?;
        at += n;
        Some(part)
    };
    let head = take(3)?;
    let (party, method, direct) = (head[0], head[1], head[2] & 1 == 1);
    let n = take(2)?;
    let path =
        String::from_utf8_lossy(take(u16::from_be_bytes([n[0], n[1]]) as usize)?).into_owned();
    let count = take(1)?[0];
    let mut headers = Vec::new();
    for _ in 0..count {
        let n = take(1)?[0] as usize;
        let name = String::from_utf8_lossy(take(n)?).into_owned();
        let n = take(2)?;
        let value =
            String::from_utf8_lossy(take(u16::from_be_bytes([n[0], n[1]]) as usize)?).into_owned();
        headers.push((name, value));
    }
    let body = data[at..].to_vec();
    Some(FuzzRequest {
        party,
        method,
        direct,
        path,
        headers,
        body,
    })
}

const METHODS: [&str; 5] = ["GET", "POST", "PUT", "DELETE", "HEAD"];

fn request(r: &FuzzRequest) -> Request {
    Request {
        method: METHODS[r.method as usize % METHODS.len()].into(),
        path: r.path.clone(),
        headers: r.headers.clone(),
        body: r.body.clone(),
    }
}

/// A request to each kind of party the HTTP surface serves, or bytes on a direct connection to
/// it: what `openkeri-net` hands the crate after hyper has read the wire.
pub fn http_party(data: &[u8]) {
    let Some(r) = decode_request(data) else {
        return;
    };
    let req = request(&r);
    let (mut endpoints, mut mailbox) = (Endpoints::new(), Mailbox::new());
    let witness_key = world::witness_signer(9);
    match r.party % 4 {
        0 => {
            let Ok(mut w) = Witness::new(witness_key) else {
                return;
            };
            if r.direct {
                let _ = http::witness_stream(&mut w, &mut endpoints, &mut mailbox, &r.body, DT1);
            } else {
                let _ = http::witness(&mut w, &mut endpoints, &mut mailbox, &req, DT1);
            }
        }
        1 => {
            let mut w = Watcher::new();
            if r.direct {
                let _ = http::watcher_stream(&mut w, &mut endpoints, &mut mailbox, &r.body, DT1);
            } else {
                let _ = http::watcher(&mut w, &mut endpoints, &mut mailbox, &req, DT1);
            }
        }
        2 => {
            let mut o = Observer::new();
            if r.direct {
                let _ = http::observer_stream(&mut o, &mut endpoints, &mut mailbox, &r.body, DT1);
            } else {
                let _ = http::observer(&mut o, &mut endpoints, &mut mailbox, &req, DT1);
            }
        }
        _ => {
            let Ok(mut g) = Registrar::new(&witness_key.public_key()) else {
                return;
            };
            let _ = http::registrar(&mut g, &mut endpoints, &mut mailbox, &req, DT1);
        }
    }
    let _ = req.route();
    let _ = req.param("pre");
    let _ = req.header("Content-Type");
    let _ = http::posted(&req);
    let _ = http::following(&req);
    let _ = http::messages(&Response::stream(r.body.clone()));
    let _ = http::evidence(&Response::stream(r.body.clone()));
    let _ = Url::parse(&r.path);
    let _ = mailbox::deliveries(&r.body);
    let mut topics = Default::default();
    mailbox::placed(&mut topics, &r.path);
}

// ---- F11 and F12 ----

/// A store's records written as bytes: for each record, a table name, a key and a value, each
/// after its length. What the store targets read, and what their seeds are made with.
pub fn encode_records(records: &[(String, Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (table, key, value) in records {
        out.push(table.len().min(255) as u8);
        out.extend(&table.as_bytes()[..table.len().min(255)]);
        out.extend((key.len() as u16).to_be_bytes());
        out.extend(key);
        out.extend((value.len() as u32).to_be_bytes());
        out.extend(value);
    }
    out
}

pub fn decode_records(mut data: &[u8]) -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let take = |n: usize, data: &mut &[u8]| -> Option<Vec<u8>> {
        let (head, rest) = (data.get(..n)?, data.get(n..)?);
        *data = rest;
        Some(head.to_vec())
    };
    while let Some(n) = take(1, &mut data) {
        let Some(table) = take(n[0] as usize, &mut data) else {
            break;
        };
        let Some(n) = take(2, &mut data) else { break };
        let Some(key) = take(u16::from_be_bytes([n[0], n[1]]) as usize, &mut data) else {
            break;
        };
        let Some(n) = take(4, &mut data) else { break };
        let size = u32::from_be_bytes([n[0], n[1], n[2], n[3]]) as usize;
        let Some(value) = take(size.min(data.len()), &mut data) else {
            break;
        };
        out.push((String::from_utf8_lossy(&table).into_owned(), key, value));
    }
    out
}

/// The world's state machines, written to a store in memory: what a party's store holds.
pub fn world_records() -> Vec<(String, Vec<u8>, Vec<u8>)> {
    let world = the_world();
    let mut memory = Memory::new();
    let stored = store::Stored::new(
        (
            world.log.clone(),
            world.registries.clone(),
            world.states.clone(),
        ),
        &mut memory,
    )
    .expect("the world writes to a store");
    drop(stored);
    let mut out = Vec::new();
    let tables: Vec<String> = memory.tables().map(str::to_string).collect();
    for table in tables {
        for (key, value) in memory.range(&table, &[]).expect("memory reads") {
            out.push((table.clone(), key, value));
        }
    }
    out
}

/// Everything a party opens from its store, from records the input gives. What opens must hold
/// only the world's events: a damaged record is refused, never taken as an accepted event.
fn open_everything(store: &dyn Store) {
    let world = the_world();
    let Ok(log) = Log::open(store) else {
        return;
    };
    oracle::log_holds_only_the_world(&log, world);
    if let Ok(registries) = Registries::open(store, &log) {
        oracle::registries_hold_only_the_world(&registries, world);
    }
    let _ = registry::Registries::open(store, &log);
    let _ = Endpoints::open(store, &log);
    let _ = Mailbox::open(store);
    let _ = Exchanges::open(store, &log);
    let _ = routed::Escrow::open(store);
    let _ = Ipex::open(store, &log);
    let _ = bada::Records::open(store);
    let _ = Observer::open(store);
    let _ = Watcher::open(None, store);
}

pub fn store(data: &[u8]) {
    let mut memory = Memory::new();
    let changes: Vec<Change> = decode_records(data)
        .into_iter()
        .map(|(table, key, value)| {
            let _ = store::parts(&key);
            let _ = store::unpack(&value);
            Change::put(&table, key, value)
        })
        .collect();
    if memory.apply(&changes).is_err() {
        return;
    }
    open_everything(&memory);
}

/// The bytes of a redb file, opened as `openkeri-store` opens one.
pub fn redb_file(data: &[u8]) {
    thread_local! {
        static DIR: std::path::PathBuf = {
            let dir = std::env::temp_dir().join(format!("openkeri-fuzz-redb-{}", std::process::id()));
            std::fs::create_dir_all(&dir).expect("a temporary folder");
            dir
        };
    }
    let path = DIR.with(|d| d.join("fuzz.redb"));
    if std::fs::write(&path, data).is_err() {
        return;
    }
    // Sealed as it is first, so that a file redb takes reaches the rest: an open checks the
    // seal beside the file, which bytes alone do not bring.
    let _ = std::fs::remove_file(openkeri_store::seal_path(&path));
    let _ = openkeri_store::File::seal(&path);
    if let Ok(file) = openkeri_store::File::open(&path) {
        let _ = file.tables();
        open_everything(&file);
    }
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(openkeri_store::seal_path(&path));
}

// ---- F13 ----

/// The world's key event stream, changed anywhere, events and attachments alike, into a fresh
/// log: whatever the log accepts must be the world's own events, each with enough valid
/// signatures and receipts counted again here.
pub fn never_accepts_kel(data: &[u8]) {
    let world = the_world();
    let mut log = Log::new();
    let _ = log.receive_bytes(data, Source::Remote);
    oracle::log_holds_only_the_world(&log, world);
    let mut log = Log::new();
    let _ = log.process_bytes(data);
    oracle::log_holds_only_the_world(&log, world);
}

// ---- F14 ----

/// A credential, then (after its two-byte length) a stream of key and registry events, all of
/// them changed by the fuzzer. A credential the verifier calls good must be one the world
/// issued, and the logs and registries built from the stream must hold only the world's events.
pub fn never_accepts_acdc(data: &[u8]) {
    let world = the_world();
    let Some(size) = data
        .get(..2)
        .map(|n| u16::from_be_bytes([n[0], n[1]]) as usize)
    else {
        return;
    };
    let Some(credential) = data.get(2..2 + size) else {
        return;
    };
    let rest = &data[2 + size..];
    let (log, registries, states) = build(rest);
    oracle::log_holds_only_the_world(&log, world);
    oracle::registries_hold_only_the_world(&registries, world);
    let Ok(c) = Credential::from_bytes(credential) else {
        return;
    };
    let resolve = |said: &str| world.credentials.iter().find(|w| w.said() == said).cloned();
    let report = verify::credential_with(
        &c,
        &Held {
            log: &log,
            registries: &registries,
            states: &states,
            credentials: &resolve,
            schemas: None,
        },
    );
    if report.ok {
        assert!(
            world.credentials.iter().any(|w| w.raw == c.raw),
            "verified a credential the world never issued: {}",
            String::from_utf8_lossy(&c.raw)
        );
    }
}

/// A log and registries of both kinds built from a stream of key and registry events.
pub fn build(stream: &[u8]) -> (Log, Registries, registry::Registries) {
    let mut log = Log::new();
    let mut registries = Registries::new();
    let mut states = registry::Registries::new();
    let messages = Message::parse_bytes(stream).unwrap_or_default();
    // Registry events wait for the key events that anchor them: twice over is enough here.
    for _ in 0..2 {
        for m in &messages {
            if is_key_event(m.event.ilk()) {
                let _ = log.receive(m.clone(), Source::Remote);
            } else if let Ok(t) = Transaction::from_sad(m.event.ked.clone()) {
                let _ = states.process(t, &log);
            } else {
                let _ = registries.receive(m.clone(), &log);
            }
        }
    }
    registries.retry(&log);
    (log, registries, states)
}

// ---- F15 ----

/// Routed messages (qry, rpy, pro, bar, exn) over the world's log, through everything that
/// takes one: authentication, exchanges, the escrow of what waits, IPEX, group proposals,
/// transaction state and key state replies, the mailbox's forwarding.
pub fn routed(data: &[u8]) {
    let world = the_world();
    let log = &world.log;
    let mut exchanges = Exchanges::new();
    let mut escrow = routed::Escrow::new();
    let mut ipex = Ipex::new();
    let mut endpoints = Endpoints::new();
    let mut mailbox = Mailbox::new();
    let messages = Message::parse_bytes(data).unwrap_or_default();
    for m in messages {
        let e = &m.event;
        let _ = routed::class(e.ilk());
        let _ = routed::sender(e);
        let _ = routed::authenticate(&m, log);
        for pathed in &m.pathed {
            let _ = routed::authenticate_part(e, pathed, log);
        }
        let _ = exchanges.accept(&m, log);
        let _ = ipex.accept(&m, log);
        let _ = endpoints.process(&m, log);
        let _ = Oobi::from_reply(e);
        let _ = group::proposed(e);
        if let Ok(state) = tsn::State::in_reply(e) {
            let _ = tsn::compare(&state, &world.registries, log);
        }
        let _ = Notice::in_reply(e);
        let _ = mailbox::forwarded(&m);
        let _ = mailbox::asked(e);
        let _ = mailbox.forward_at(&m, log, DT1);
        let _ = routed::embedded(e, "a");
        let _ = routed::embedded(e, "e");
        if let Some(Value::Object(a)) = e.ked.get("a") {
            let _ = routed::compact(a);
            let _ = routed::sealed(a, routed::sender(e), log);
        }
        let _ = escrow.offer(m, log);
    }
    let _ = escrow.retry(log);
    let _ = mailbox::deliveries(data);
}

// ---- F16 ----

/// The world's signed replies and exchange message, changed anywhere. A message that
/// authenticates must be one of the world's, signed by its author's key as counted here; the
/// endpoint records it leaves must be the world's, by their author, and the latest of those
/// taken, never an older one.
pub fn never_accepts_reply(data: &[u8]) {
    let world = the_world();
    let log = &world.log;
    let messages = Message::parse_bytes(data).unwrap_or_default();
    let b_key = world::signer(30).public_key();
    let mut endpoints = Endpoints::new();
    let mut taken_locations: Vec<usize> = Vec::new();
    for m in &messages {
        let original = world
            .replies
            .iter()
            .position(|r| r.event.raw == m.event.raw);
        if let Ok(Checked::By(authors)) = routed::authenticate(m, log) {
            // The world's key events are signed too, by their own controllers.
            if world.kel.iter().any(|k| k.event.raw == m.event.raw) {
                continue;
            }
            let Some(_) = original else {
                panic!(
                    "authenticated a message the world never signed: {}",
                    String::from_utf8_lossy(&m.event.raw)
                );
            };
            for author in &authors {
                assert_eq!(author.pre, world.b, "authenticated as another author");
                let by_b = |signatures: &[_]| {
                    oracle::valid_indices(std::slice::from_ref(&b_key), &m.event.raw, signatures)
                        >= 1
                };
                // Signatures with no reference are the sender's, and B sends the exchange
                // message.
                let bare = m.event.ked.get("i").and_then(Value::as_str) == Some(world.b.as_str())
                    && by_b(&m.signatures);
                let valid = bare
                    || m.endorsements
                        .iter()
                        .filter(|e| e.pre == world.b)
                        .any(|e| by_b(&e.signatures));
                assert!(
                    valid,
                    "authenticated without a valid signature by its author"
                );
            }
        }
        match endpoints.process(m, log) {
            Ok(EndpointOutcome::Accepted) | Ok(EndpointOutcome::Stale(_)) => {
                let Some(i) = original else {
                    panic!("an endpoint record was taken from a message the world never signed");
                };
                if i < 2 {
                    taken_locations.push(i);
                }
            }
            _ => {}
        }
    }
    for held in endpoints.records().all() {
        let (by, _, record) = held.expect("records in memory read back");
        assert_eq!(
            by, world.b,
            "a record held under another identifier than its author"
        );
        assert!(
            world.replies.iter().any(|r| r.event.said() == record.said),
            "a record held that the world never signed"
        );
    }
    // The two location replies: DT1's is later than DT0's. Whatever order they came in, the
    // record holds the latest of those taken.
    if let Some(&latest) = taken_locations.iter().max() {
        let want = ["http://old.example/", "http://new.example/"][latest];
        let urls: Vec<String> = endpoints
            .locations(&world.b)
            .expect("records in memory read back")
            .into_iter()
            .map(|e| e.url)
            .collect();
        assert_eq!(
            urls,
            vec![want.to_string()],
            "an older location replaced a newer one"
        );
    }
}

// ---- small parsers ----

/// A fixed private key for the cipher: the attacker's ciphertext is opened against it.
fn private_key() -> String {
    let seed = cesr::encode("A", &[7u8; 32]).expect("a seed");
    openkeri::cipher::private_from_seed(&seed)
        .expect("a private key")
        .to_string()
}

/// The small parsers that take strangers' text: the first byte picks one.
pub fn small_parsers(data: &[u8]) {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let t = String::from_utf8_lossy(rest);
    let t = t.as_ref();
    let json = serde_json::from_slice::<Value>(rest).ok();
    match first % 9 {
        0 => {
            let key = private_key();
            let _ = openkeri::cipher::decrypt(t, &key);
            // The same text as an HPKE cipher, and the bytes as what such a code holds.
            let _ = openkeri::cipher::decrypt_hpke(t, &key, b"info", b"aad");
            let _ = openkeri::cipher::open_base(&key, b"info", b"aad", rest);
        }
        1 => {
            if let Ok(o) = Oobi::parse(t) {
                let _ = (o.is_blind(), o.is_well_known());
            }
            let _ = endpoint::said_of(t);
            let _ = endpoint::sad_uri(t);
            let _ = openkeri::namespace::split(t);
        }
        2 => {
            // A reference, then (after a zero byte) the data fetched for it.
            let (reference, fetched) = match rest.iter().position(|b| *b == 0) {
                Some(at) => (&rest[..at], &rest[at + 1..]),
                None => (rest, &[][..]),
            };
            if let Ok(Value::Object(sad)) = serde_json::from_slice::<Value>(fetched) {
                let _ = endpoint::fetched(&String::from_utf8_lossy(reference), &sad);
            }
        }
        3 => {
            if let Some(v) = &json {
                let _ = Seal::read(v);
                let _ = Seal::of(v);
                let _ = Seal::misordered(v);
                if let Ok(s) = Seal::read(v) {
                    let back = Seal::read(&s.to_json()).expect("a seal read writes back");
                    assert_eq!(back, s);
                }
            }
        }
        4 => {
            // A threshold, and the indices that sign.
            if let Some(Value::Array(parts)) = &json {
                if let (Some(threshold), Some(Value::Array(indices))) =
                    (parts.first(), parts.get(1))
                {
                    if let Ok(th) = Threshold::from_json(threshold) {
                        let back = Threshold::from_json(&th.to_json()).expect("writes back");
                        assert_eq!(back, th);
                        let indices: Vec<u32> = indices
                            .iter()
                            .filter_map(Value::as_u64)
                            .map(|n| n as u32)
                            .collect();
                        let _ = th.fits(indices.len());
                        let _ = th.satisfied_by(&indices);
                    }
                }
            }
        }
        5 => {
            // A proof, a root and a leaf.
            if let Some(Value::Array(parts)) = &json {
                if let (Some(proof), Some(Value::String(root)), Some(Value::String(leaf))) =
                    (parts.first(), parts.get(1), parts.get(2))
                {
                    if let Ok(p) = merkle::Proof::read(proof) {
                        let _ = p.holds(root, leaf.as_bytes());
                        let _ = p.root_of(leaf);
                        let _ = p.root(cesr::DIGEST, leaf.as_bytes());
                    }
                }
            }
        }
        6 => {
            let _ = path::decode(t);
            if let Ok(decoded) = path::decode(t) {
                if let Ok(encoded) = path::encode(&decoded) {
                    assert_eq!(path::decode(&encoded).expect("reads back"), decoded);
                }
            }
            let _ = path::encode(t);
        }
        7 => {
            // A path into a map: the path, then (after a zero byte) the map.
            if let Some(at) = rest.iter().position(|b| *b == 0) {
                if let Ok(v) = serde_json::from_slice::<Value>(&rest[at + 1..]) {
                    let _ = path::resolve(&v, &String::from_utf8_lossy(&rest[..at]));
                }
            }
        }
        _ => {
            if let Some(Value::Object(sad)) = &json {
                let _ = said::saidify(sad, &["d"]);
                let _ = said::verify(sad, &["d"]);
                let _ = said::kind_of(sad);
                let _ = said::bytes_of(sad);
                for kind in [Kind::Json, Kind::Cbor, Kind::Mgpk, Kind::Cesr] {
                    let _ = said::serialize_as(kind, sad);
                    let _ = said::verify_in(kind, sad, &["d"]);
                }
                let _: Option<&Sad> = Some(sad);
            }
        }
    }
}

// ---- the Trust Spanning Protocol ----

/// Two parties and the messages one of them sent the other: all that was ever signed here.
pub struct TspWorld {
    pub alice: openkeri_tsp::Keys,
    pub bob: openkeri_tsp::Keys,
    bob_private: String,
    /// Alice's messages to Bob, each under a cipher or in the clear, with one signature:
    /// application messages, and then an invite, an accept, a decline and a padding message.
    pub messages: Vec<Vec<u8>>,
    alice_signer: openkeri::keys::Signer,
    /// A `did:peer:4` in its long form.
    pub long_form: String,
}

/// What follows the signed part of a message with one Ed25519 signature: the two count codes,
/// three bytes each, and the 66 bytes of the signature with its index.
const TSP_ATTACHED: usize = 72;

fn tsp_party(n: u8) -> (openkeri_tsp::Keys, openkeri::keys::Signer, String, String) {
    let signer = openkeri::keys::Signer::from_seed(&[n; 32], true);
    let seed = cesr::encode("A", &[n; 32]).expect("a seed");
    let encryption =
        openkeri::cipher::public_from_signing_key(&signer.public_key()).expect("a key");
    let long = openkeri_tsp::peer::long_form(&signer.public_key(), &encryption, "tsp://")
        .expect("a long form");
    let keys = openkeri_tsp::peer::resolve(&long).expect("its keys");
    let private = openkeri::cipher::private_from_seed(&seed)
        .expect("a private key")
        .to_string();
    (keys, signer, private, long)
}

thread_local! {
    static TSP_WORLD: RefCell<Option<&'static TspWorld>> = const { RefCell::new(None) };
}

/// The protocol's world, made once per process.
pub fn tsp_world() -> &'static TspWorld {
    TSP_WORLD.with(|w| {
        *w.borrow_mut().get_or_insert_with(|| {
            use openkeri_tsp::{accept, decline, invite, padding, seal, sign, Sender, Suite};
            let (alice, signer, _, long_form) = tsp_party(61);
            let (bob, _, bob_private, _) = tsp_party(62);
            let signers = [(0, &signer)];
            let sender = Sender {
                keys: &alice,
                signers: &signers,
            };
            let messages = vec![
                seal(&sender, &bob, b"under hpke", 3, Suite::Hpke, &[1; 32]),
                seal(
                    &sender,
                    &bob,
                    b"in a sealed box",
                    0,
                    Suite::SealedBox,
                    &[2; 32],
                ),
                sign(&sender, Some(&bob.vid), b"in the clear", 2),
                sign(&sender, None, b"to anyone", 0),
                invite(&sender, &bob, &[3; 16], 2, Suite::Hpke, &[3; 32]).map(|made| made.0),
                invite(&sender, &bob, &[4; 16], 0, Suite::SealedBox, &[4; 32]).map(|made| made.0),
                accept(&sender, &bob, &tsp_digest(), 0, Suite::Hpke, &[5; 32]).map(|made| made.0),
                decline(&sender, &bob, &tsp_digest(), 1, Suite::Hpke, &[6; 32]),
                padding(&sender, &bob, &[7; 16], 9, Suite::Hpke, &[7; 32]),
            ]
            .into_iter()
            .map(|m| m.expect("a message"))
            .collect();
            Box::leak(Box::new(TspWorld {
                alice,
                bob,
                bob_private,
                messages,
                alice_signer: signer,
                long_form,
            }))
        })
    })
}

/// A message of the Trust Spanning Protocol, as bytes and as text, with an identifier and a
/// `did:peer:4` read from the same input. Whatever opens is one of the world's own messages:
/// its signed part is byte for byte what Alice signed, counted here from the end of the input
/// and not by the crate.
pub fn tsp_message(data: &[u8]) {
    use openkeri_tsp::{peer, Message, Receiver, Vid};
    let world = tsp_world();
    if let Some(text) = text(data) {
        let _ = Vid::new(text);
        let _ = Message::parse_text(text);
        // The address of a document is read whether or not its keys are.
        let address = peer::endpoint(text);
        if let Ok(keys) = peer::resolve(text) {
            assert_eq!(peer::short_form(text).ok(), Some(keys.vid));
            if let Ok(address) = address {
                let _ = openkeri_tsp_net::Address::parse(&address);
            }
        }
    }
    let Ok(message) = Message::parse(data) else {
        return;
    };
    #[cfg(all(openkeri_unstable, feature = "pq"))]
    tsp_pq_opened(data, &message);
    let bob = Receiver {
        keys: &world.bob,
        private: &world.bob_private,
    };
    for (keys, receiver) in [
        (&world.alice, Some(&bob)),
        (&world.alice, None),
        (&world.bob, Some(&bob)),
    ] {
        let Ok(payload) = message.open(keys, receiver) else {
            continue;
        };
        assert_eq!(keys.vid, world.alice.vid, "Bob signed nothing");
        // The count codes of the signature may each be the large one, three bytes longer.
        let signed = world.messages.iter().any(|sent| {
            let part = &sent[..sent.len() - TSP_ATTACHED];
            data.starts_with(part)
                && [0, 3, 6].contains(&(data.len() - part.len()).wrapping_sub(TSP_ATTACHED))
        });
        assert!(signed, "a message opened that Alice did not sign");
        tsp_read(&payload);
    }
}

/// Two parties with the keys of the protocol's post-quantum suite, and what one of them
/// sent the other: a message under the hybrid KEM and one in the clear.
#[cfg(all(openkeri_unstable, feature = "pq"))]
pub struct TspPqWorld {
    pub alice: openkeri_tsp::Keys,
    pub bob: openkeri_tsp::Keys,
    bob_private: String,
    pub messages: Vec<Vec<u8>>,
    pub long_form: String,
}

/// What follows the signed part of a message with one ML-DSA-65 signature: the two count
/// codes, three bytes each, and the 3,312 bytes of the signature with its code.
#[cfg(all(openkeri_unstable, feature = "pq"))]
const TSP_PQ_ATTACHED: usize = 3318;

#[cfg(all(openkeri_unstable, feature = "pq"))]
fn tsp_pq_party(n: u8) -> (openkeri_tsp::Keys, openkeri::keys::Signer, String, String) {
    use openkeri::keys::{Algorithm, Signer};
    let signer = Signer::new(Algorithm::MlDsa65, &[n; 32], true).expect("a signer");
    let private = openkeri_tsp::pq::private_key(&[n; 32]).expect("a private key");
    let encryption = openkeri_tsp::pq::encryption_key_of(&private).expect("a key");
    let long = openkeri_tsp::peer::long_form(&signer.public_key(), &encryption, "tsp://")
        .expect("a long form");
    let keys = openkeri_tsp::peer::resolve(&long).expect("its keys");
    (keys, signer, private.to_string(), long)
}

#[cfg(all(openkeri_unstable, feature = "pq"))]
thread_local! {
    static TSP_PQ_WORLD: RefCell<Option<&'static TspPqWorld>> = const { RefCell::new(None) };
}

/// The post-quantum world, made once per process.
#[cfg(all(openkeri_unstable, feature = "pq"))]
pub fn tsp_pq_world() -> &'static TspPqWorld {
    TSP_PQ_WORLD.with(|w| {
        *w.borrow_mut().get_or_insert_with(|| {
            use openkeri_tsp::{seal, sign, Sender, Suite};
            let (alice, signer, _, long_form) = tsp_pq_party(63);
            let (bob, _, bob_private, _) = tsp_pq_party(64);
            let signers = [(0, &signer)];
            let sender = Sender {
                keys: &alice,
                signers: &signers,
            };
            let messages = vec![
                seal(&sender, &bob, b"under the hybrid", 3, Suite::Hpke, &[1; 32]),
                sign(&sender, Some(&bob.vid), b"in the clear", 2),
            ]
            .into_iter()
            .map(|m| m.expect("a message"))
            .collect();
            Box::leak(Box::new(TspPqWorld {
                alice,
                bob,
                bob_private,
                messages,
                long_form,
            }))
        })
    })
}

/// As the rest of [`tsp_message`], with the post-quantum world's keys: whatever opens is
/// one of that world's messages, its signed part byte for byte what its Alice signed.
#[cfg(all(openkeri_unstable, feature = "pq"))]
fn tsp_pq_opened(data: &[u8], message: &openkeri_tsp::Message) {
    let world = tsp_pq_world();
    let bob = openkeri_tsp::Receiver {
        keys: &world.bob,
        private: &world.bob_private,
    };
    for (keys, receiver) in [
        (&world.alice, Some(&bob)),
        (&world.alice, None),
        (&world.bob, Some(&bob)),
    ] {
        let Ok(payload) = message.open(keys, receiver) else {
            continue;
        };
        assert_eq!(keys.vid, world.alice.vid, "Bob signed nothing");
        let signed = world.messages.iter().any(|sent| {
            let part = &sent[..sent.len() - TSP_PQ_ATTACHED];
            data.starts_with(part)
                && [0, 3, 6].contains(&(data.len() - part.len()).wrapping_sub(TSP_PQ_ATTACHED))
        });
        assert!(
            signed,
            "a message opened that the post-quantum Alice did not sign"
        );
        tsp_read(&payload);
    }
}

/// Bob's private key, for a test that opens what the world sealed to him.
pub fn tsp_bob_private() -> &'static str {
    &tsp_world().bob_private
}

/// A digest for the world's accept and decline, which answer no invite.
fn tsp_digest() -> String {
    openkeri::digest::digest("I", b"an invite of Bob's").expect("a digest")
}

/// Reads a payload with each reader. The reader of its own type is the only one that may
/// read it. Gives whether it did.
fn tsp_read(payload: &openkeri_tsp::Payload) -> bool {
    use openkeri_tsp::Kind;
    let read = [
        (Kind::Application, payload.application().is_ok()),
        (Kind::Control, payload.control().is_ok()),
        (Kind::Invite, payload.invite().is_ok()),
        (Kind::Accept, payload.accept().is_ok()),
        (Kind::Decline, payload.decline().is_ok()),
        (Kind::Padding, payload.padding().is_ok()),
    ];
    for (kind, ok) in read {
        assert!(!ok || kind == payload.kind, "read as {kind:?}");
    }
    read.iter().any(|(_, ok)| *ok)
}

/// The types of payload [`tsp_payload`] makes, by the first byte of its input.
const TSP_TAGS: [&str; 7] = ["XRFI", "XRFA", "XRFD", "XPAD", "XSCS", "XCTL", "XHOP"];

/// A message from Alice to Bob, signed by Alice and sealed to Bob, whose payload has the
/// type and the sender field of a good one and then `fields`, which is whole groups of four
/// Base64 characters.
pub fn tsp_sealed(tag: &str, fields: &str) -> Option<String> {
    let world = tsp_world();
    let field = |vid: &openkeri_tsp::Vid| {
        cesr::Primitive::variable('B', vid.as_str().as_bytes())
            .and_then(|p| p.text())
            .ok()
    };
    let sender = field(&world.alice.vid)?;
    let head = format!("YTSP-BAA{sender}{}", field(&world.bob.vid)?);
    let inner = format!("{tag}{sender}{fields}");
    let payload = format!("{}{inner}", cesr::counter('Z', inner.len() / 4).ok()?);
    let sealed = openkeri::cipher::encrypt_hpke(
        world.bob.encryption.as_ref()?,
        b"YTSP-",
        &cesr::to_binary(&head).ok()?,
        &cesr::to_binary(&payload).ok()?,
        &[7; 32],
    )
    .ok()?;
    let content = format!("{head}{sealed}");
    let framed = format!("{}{content}", cesr::counter('E', content.len() / 4).ok()?);
    let signature = cesr::Indexed {
        code: "B".into(),
        index: 0,
        ondex: None,
        raw: world.alice_signer.sign(&cesr::to_binary(&framed).ok()?),
    }
    .text()
    .ok()?;
    Some(format!("{framed}-CAX-KAW{signature}"))
}

/// The fields of a payload of the Trust Spanning Protocol, as its receiver reads them after
/// the signature has verified and the cipher has opened: the first byte of the input picks
/// the type, and the rest is the text after the sender field. A payload is read by the
/// reader of its type or by none. A table with no relationships takes of it an invite or a
/// padding message and nothing else, an invite it takes waits under the digest that was read,
/// and a refusal leaves the table as it was.
pub fn tsp_payload(data: &[u8]) {
    use openkeri_tsp::{Event, Kind, Memory, Message, Receiver, Relationships, State, Table};
    let Some((first, rest)) = data.split_first() else {
        return;
    };
    let Some(fields) = text(rest) else {
        return;
    };
    // Base64 characters only, checked before the text is cut to whole groups of four: a cut
    // inside a character of several bytes is a panic of this target's own.
    if !fields
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return;
    }
    let fields = &fields[..fields.len() / 4 * 4];
    let world = tsp_world();
    let tag = TSP_TAGS[*first as usize % TSP_TAGS.len()];
    let Some(message) = tsp_sealed(tag, fields) else {
        return;
    };
    let bob = Receiver {
        keys: &world.bob,
        private: &world.bob_private,
    };
    let message = Message::parse_text(&message).expect("a message made here is whole");
    let payload = message
        .open(&world.alice, Some(&bob))
        .expect("signed by Alice and sealed to Bob");
    assert_eq!(payload.kind.code(), tag);
    let read = tsp_read(&payload);

    let mut table = Table::<Memory>::default();
    match table.receive(&message, &world.alice, &bob) {
        Ok(Event::Padding) => assert!(read && payload.kind == Kind::Padding),
        Ok(Event::Invited { digest, .. }) => {
            assert_eq!(payload.invite().expect("an invite").digest, digest);
            let state = table.records.state(&world.bob.vid, &world.alice.vid);
            assert_eq!(state.ok().flatten(), Some(State::Received { digest }));
        }
        Ok(event) => panic!("a table with no relationships took {event:?}"),
        Err(_) => assert_eq!(table.records, Memory::default()),
    }
}

/// Seeds for [`tsp_payload`]: the fields of a good payload of each type, with each digest
/// worked out here over the bytes the text gives for it (9.4) and not by the crate.
pub fn tsp_payload_seeds() -> Vec<Vec<u8>> {
    let world = tsp_world();
    let field = |vid: &openkeri_tsp::Vid| {
        cesr::Primitive::variable('B', vid.as_str().as_bytes())
            .and_then(|p| p.text())
            .expect("an identifier in a field")
    };
    let sender = field(&world.alice.vid);
    let head = format!("YTSP-BAA{sender}{}", field(&world.bob.vid));
    // A digest over what stands before it, 33 bytes of `#` in its place, and what follows.
    let digest = |before: &str, after: &str| {
        let mut input = cesr::to_binary(before).expect("whole groups");
        input.extend([0x23; 33]);
        input.extend(cesr::to_binary(after).expect("whole groups"));
        openkeri::digest::digest("I", &input).expect("a digest")
    };
    let nonce = cesr::encode("0A", &[3; 16]).expect("a nonce");
    let invite = digest(&format!("{head}XRFI{sender}"), &format!("{nonce}-JAA-JAA"));
    let reply = digest(&format!("{head}XRFA{sender}{invite}"), "");
    [
        (0, format!("{invite}{nonce}-JAA-JAA4BAA")),
        (0, format!("{invite}{nonce}-JAB{sender}-JAA4BAA")),
        (1, format!("{invite}{reply}4BAA")),
        (2, format!("{invite}4BAA")),
        (3, format!("{nonce}4BAA")),
        (4, "4BAA-AAB4BAA".to_string()),
        (5, "4BAA-AAB4BAA".to_string()),
        (5, String::new()),
    ]
    .into_iter()
    .map(|(first, fields)| [&[first][..], fields.as_bytes()].concat())
    .collect()
}

/// The fields of a nested or routed payload of the Trust Spanning Protocol, as its receiver
/// reads them after the signature has verified and the cipher has opened: the input is the
/// text after the sender field, so the hop list, the padding and the message inside. The
/// receiver's table has the sender as a neighbour. The table gives what the reader read: the
/// inner message of a nested payload, or the next hop of a routed one. What is inside is
/// taken down to the limit of depth and no further, a message taken at the bottom is one of
/// the world's own, and nothing here changes the table.
pub fn tsp_hop(data: &[u8]) {
    use openkeri_tsp::{Event, Memory, Message, Receiver, Table, MAX_DEPTH, MAX_HOPS};
    let Some(fields) = text(data) else {
        return;
    };
    if !fields
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return;
    }
    let fields = &fields[..fields.len() / 4 * 4];
    let world = tsp_world();
    let Some(message) = tsp_sealed("XHOP", fields) else {
        return;
    };
    let bob = Receiver {
        keys: &world.bob,
        private: &world.bob_private,
    };
    let message = Message::parse_text(&message).expect("a message made here is whole");
    let payload = message
        .open(&world.alice, Some(&bob))
        .expect("signed by Alice and sealed to Bob");
    let read = payload.hop();
    assert!(!tsp_read(&payload), "read as another type");

    // Bob took Alice's invite, so he takes a nested or a routed message from her.
    let mut table = Table::<Memory>::default();
    let invite = Message::parse(&world.messages[4]).expect("the world's invite");
    table
        .receive(&invite, &world.alice, &bob)
        .expect("an invite to a table with no relationships");
    let before = table.records.clone();
    match table.receive(&message, &world.alice, &bob) {
        Ok(Event::Nested(mut nested)) => {
            let read = read.expect("what the table took, the reader read");
            assert!(read.hops.is_empty());
            assert_eq!(nested.bytes(), &read.bytes[..]);
            let mut depth = 1;
            loop {
                let _ = table.receive_nested(&nested, &world.alice, None);
                match table.receive_nested(&nested, &world.alice, Some(&bob)) {
                    Ok(Event::Nested(next)) => {
                        depth += 1;
                        assert!(depth <= MAX_DEPTH, "taken {depth} deep");
                        nested = next;
                    }
                    Ok(Event::Application(_) | Event::Padding | Event::InviteIgnored { .. }) => {
                        assert!(
                            world.messages.iter().any(|m| m == nested.bytes()),
                            "a message the world did not sign was taken"
                        );
                        break;
                    }
                    Ok(event) => panic!("taken from inside a nested message: {event:?}"),
                    Err(_) => break,
                }
            }
        }
        Ok(Event::Forward(forward)) => {
            let read = read.expect("what the table took, the reader read");
            assert_eq!(Some(&forward.next), read.hops.first());
            assert_eq!(forward.hops[..], read.hops[1..]);
            assert!(forward.hops.len() < MAX_HOPS);
            assert_eq!(forward.bytes, read.bytes);
        }
        Ok(event) => panic!("a nested or routed payload was taken as {event:?}"),
        Err(_) => assert!(read.is_err(), "read and not taken"),
    }
    assert_eq!(table.records, before);
}

/// Seeds for [`tsp_hop`]: a nested payload around each of the world's messages, one nested
/// twice, a routed one with one hop and with two, and the least of each field.
pub fn tsp_hop_seeds() -> Vec<Vec<u8>> {
    use openkeri_tsp::{nest, Sender, Suite};
    let world = tsp_world();
    let field = |vid: &openkeri_tsp::Vid| {
        cesr::Primitive::variable('B', vid.as_str().as_bytes())
            .and_then(|p| p.text())
            .expect("an identifier in a field")
    };
    let inside = |message: &[u8]| cesr::to_text(message).expect("whole groups");
    let signers = [(0, &world.alice_signer)];
    let sender = Sender {
        keys: &world.alice,
        signers: &signers,
    };
    let twice = nest(
        &sender,
        &world.bob,
        &world.messages[0],
        1,
        Suite::Hpke,
        &[8; 32],
    )
    .expect("a nested message");
    let hop = field(&world.bob.vid);
    let two = format!("{hop}{}", field(&world.alice.vid));
    let list = |hops: &str| {
        format!(
            "{}{hops}",
            cesr::counter('J', hops.len() / 4).expect("a count")
        )
    };
    let mut seeds: Vec<String> = world
        .messages
        .iter()
        .map(|message| format!("-JAA4BAA{}", inside(message)))
        .collect();
    seeds.extend([
        format!("-JAA4BAA{}", inside(&twice)),
        format!("{}4BAA{}", list(&hop), inside(&world.messages[0])),
        format!("{}5BAAAA{}", list(&two), inside(&world.messages[1])),
        "-JAA4BAA".to_string(),
        "-JAA4BAA-EAA".to_string(),
        String::new(),
    ]);
    seeds.into_iter().map(String::into_bytes).collect()
}

/// Seeds for [`tsp_message`]: the world's messages, one of them as text, and a long form.
/// An identifier too.
pub fn tsp_seeds() -> Vec<Vec<u8>> {
    let world = tsp_world();
    let mut seeds = world.messages.clone();
    seeds.push(
        cesr::to_text(&world.messages[0])
            .expect("whole groups")
            .into_bytes(),
    );
    seeds.push(world.long_form.clone().into_bytes());
    seeds.push(world.alice.vid.as_str().as_bytes().to_vec());
    #[cfg(all(openkeri_unstable, feature = "pq"))]
    {
        let world = tsp_pq_world();
        seeds.extend(world.messages.iter().cloned());
        seeds.push(world.long_form.clone().into_bytes());
    }
    seeds
}

// ---- The transports of the Trust Spanning Protocol ----

/// What a peer of a transport sends, apart from any connection. The first byte picks which:
/// an address, the frames of a connection over TCP or TLS, or the events of a subscription.
///
/// An address that is read writes back as one that reads the same. Frames that are read are
/// a head of the input, frame for frame, each of a length that is taken, and with no fault
/// nothing is left. Events give the same however the stream is cut (the second byte is where),
/// no message of no bytes, and ids that only grow.
pub fn tsp_wire(data: &[u8]) {
    use openkeri_tsp_net::parts::{events, frames};
    use openkeri_tsp_net::{Address, Arrival, MAX_MESSAGE};
    let Some((kind, rest)) = data.split_first() else {
        return;
    };
    match kind % 3 {
        0 => {
            let Some(Ok(address)) = text(rest).map(Address::parse) else {
                return;
            };
            assert!(address.path.starts_with('/'));
            assert!(address.host.bytes().all(|b| b.is_ascii_graphic()));
            assert!(address.path.bytes().all(|b| b.is_ascii_graphic()));
            assert_eq!(Address::parse(&address.to_string()), Ok(address));
        }
        1 => {
            let (read, fault) = frames(rest);
            let mut again = Vec::new();
            for frame in &read {
                assert!(!frame.is_empty() && frame.len() <= MAX_MESSAGE);
                again.extend_from_slice(&(frame.len() as u32).to_be_bytes());
                again.extend_from_slice(frame);
            }
            assert!(rest.starts_with(&again), "read what was not sent");
            assert_eq!(fault.is_none(), again.len() == rest.len());
        }
        _ => {
            let Some((cut, stream)) = rest.split_first() else {
                return;
            };
            let after = (cut % 2 == 1).then_some(u64::from(*cut));
            let whole = events(&[stream], after);
            let at = usize::from(*cut).min(stream.len());
            assert_eq!(events(&[&stream[..at], &stream[at..]], after), whole);
            assert!(whole.1.is_none(), "a short stream has no line too long");
            let mut last = after;
            for arrival in whole.0 {
                if let Arrival::Message { bytes, id, .. } = arrival {
                    assert!(!bytes.is_empty());
                    if let Some(id) = id {
                        assert!(last.is_none_or(|last| id > last));
                        last = Some(id);
                    }
                }
            }
        }
    }
}

/// Seeds for [`tsp_wire`]: addresses of each scheme, frames whole and cut short, and events
/// with each kind of line.
pub fn tsp_wire_seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    for address in [
        "tcp://example.com:4000",
        "tls://127.0.0.1:1",
        "http://example.com/transport/did:peer:4zQm?x=1",
        "https://[::1]:8443/a",
        "http://user@example.com/",
    ] {
        seeds.push([&[0u8][..], address.as_bytes()].concat());
    }
    for frames in [
        &b"\x00\x00\x00\x03abc\x00\x00\x00\x02de"[..],
        b"\x00\x00\x00\x05he",
        b"\x00\x00\x00\x00",
        b"\x00\x80\x00\x01x",
    ] {
        seeds.push([&[1u8][..], frames].concat());
    }
    for (cut, events) in [
        (
            0u8,
            &b": keep-alive\n\nretry: 1000\nid: 1\ndata: aGVsbG8\n\n"[..],
        ),
        (9, b"id:2\r\ndata:d29ybGQ\r\n\r\nid: 2\ndata: d29ybGQ\n\n"),
        (3, b"id: 3\ndata: aGVs\ndata: bG8\n\nid: x\rdata: AAEC\r\r"),
        (4, b"id: 5\ndata: aGVsbG8=\n\ndata\n\ndata: _-8"),
    ] {
        seeds.push([&[2u8, cut][..], events].concat());
    }
    seeds
}

/// What a resolver of a `did:webs` is given before anything is verified: the identifier as
/// text, alone or with its parameters, and a `did.json` to transform.
///
/// An identifier that is read is written back as it came, is ASCII, and gives two HTTPS URLs
/// with its KERI identifier as their last folder; one made again from its parts is the same
/// identifier. A document that is transformed has the other method in its `id`, the same
/// fields, and is refused by the same transformation a second time.
pub fn webs(data: &[u8]) {
    use openkeri_webs::{to_web, to_webs, Asked, Did};
    let Some((kind, rest)) = data.split_first() else {
        return;
    };
    match kind % 2 {
        0 => {
            let Some(text) = text(rest) else {
                return;
            };
            // A URL that is read as the document's is the one its identifier gives.
            if let Ok(did) = Did::of_document_url(text) {
                assert_eq!(did.document_url(), text);
            }
            if let Ok(did) = Did::parse(text) {
                assert_eq!(did.as_str(), text);
                assert!(text.is_ascii());
                for (url, file) in [
                    (did.document_url(), "did.json"),
                    (did.stream_url(), "keri.cesr"),
                ] {
                    assert!(url.starts_with("https://"));
                    assert!(url.ends_with(&format!("/{}/{file}", did.aid())));
                    assert!(url.bytes().all(|b| b.is_ascii_graphic()));
                    assert!(!url.contains(['?', '#', '%', '@', '\\']));
                }
                let path: Vec<&str> = did.path().iter().map(String::as_str).collect();
                let again = Did::new(did.host(), did.port(), &path, did.aid()).expect("its parts");
                assert_eq!(again.document_url(), did.document_url());
                // The URL gives the identifier back, with the colon of a port as `%3A`.
                assert_eq!(Did::of_document_url(&did.document_url()), Ok(again));
                assert!(did.same_aid(&did.web()) && did.same_aid(text));
                assert_eq!(Asked::parse(text).map(|asked| asked.did), Ok(did));
            }
            if let Ok(asked) = Asked::parse(text) {
                let did = text.split('?').next().unwrap_or(text);
                assert_eq!(asked.did.as_str(), did);
                assert!(Did::parse(did).is_ok());
            }
        }
        _ => {
            let Ok(document) = serde_json::from_slice::<serde_json::Value>(rest) else {
                return;
            };
            type Transform = fn(&serde_json::Value) -> openkeri::Result<serde_json::Value>;
            let ways: [(Transform, &str, &str); 2] = [
                (to_web, "did:webs:", "did:web:"),
                (to_webs, "did:web:", "did:webs:"),
            ];
            for (transform, from, to) in ways {
                let Ok(out) = transform(&document) else {
                    continue;
                };
                let (before, after) = (document["id"].as_str(), out["id"].as_str());
                let (before, after) = (before.expect("an id"), after.expect("an id"));
                assert!(before.starts_with(from) && after.starts_with(to));
                assert_eq!(before[from.len()..], after[to.len()..]);
                assert_eq!(out["controller"], out["id"]);
                let names = |value: &serde_json::Value| -> Vec<String> {
                    value.as_object().expect("a map").keys().cloned().collect()
                };
                assert_eq!(names(&document), names(&out));
                assert!(out["alsoKnownAs"]
                    .as_array()
                    .expect("a list")
                    .iter()
                    .any(|known| known == before));
                assert!(transform(&out).is_err());
            }
        }
    }
}

/// Seeds for [`webs`]: identifiers with and without a port, a path and parameters, some that
/// are refused, and the two documents of the specification's transformation examples.
pub fn webs_seeds() -> Vec<Vec<u8>> {
    const AID: &str = "ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe";
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    for did in [
        format!("did:webs:example.com:{AID}"),
        format!("did:webs:example.com%3a3000:users:alice:{AID}"),
        format!("did:webs:127.0.0.1%3A7676:{AID}?versionId=1f&transformKeys=CesrKey"),
        format!("did:webs:w3c-ccg.github.io:user:alice:{AID}?versionId=0"),
        format!("did:webs:example.com:0D{}", "A".repeat(86)),
        format!("did:web:example.com:{AID}"),
        format!("did:webs:example.com:3000:{AID}#key"),
        "did:webs:example.com:Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M".to_string(),
    ] {
        seeds.push([&[0u8][..], did.as_bytes()].concat());
    }
    for (method, other) in [("did:webs:", "did:web:"), ("did:web:", "did:webs:")] {
        let subject = format!("{method}did-webs-service%3a7676:{AID}");
        let document = serde_json::json!({
            "id": subject,
            "controller": subject,
            "verificationMethod": [{
                "id": "#DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr",
                "type": "JsonWebKey",
                "controller": subject,
                "publicKeyJwk": {
                    "kid": "DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr",
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "evT4j6Yw3uHpwsw5NEmSR8-4x3S-BA-s6Thjd51oeOs",
                },
            }],
            "authentication": ["#DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr"],
            "assertionMethod": ["#DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr"],
            "service": [],
            "alsoKnownAs": [
                format!("{other}did-webs-service%3a7676:{AID}"),
                format!("did:web:example.com:{AID}"),
                format!("did:keri:{AID}"),
            ],
        });
        seeds.push([&[1u8][..], document.to_string().as_bytes()].concat());
    }
    seeds
}

/// An identifier published as a `did:webs`, made once: the identifier, its two files, and
/// every document a resolver may give for them, which is one for each event from the
/// designation on, in each key format.
struct WebsWorld {
    did: String,
    did_json: Vec<u8>,
    keri_cesr: Vec<u8>,
    documents: Vec<serde_json::Value>,
}

fn webs_world() -> &'static WebsWorld {
    use openkeri::endpoint::Endpoints;
    use openkeri::event::{incept, interact, rotate, seal, Event, Inception, Message, Rotation};
    use openkeri::kel::Log;
    use openkeri::keys::{key_digest, Signer};
    use openkeri::tel::{self, Registries};
    use openkeri::threshold::Threshold;
    static WORLD: std::sync::OnceLock<WebsWorld> = std::sync::OnceLock::new();
    WORLD.get_or_init(|| {
        const DT: &str = "2026-12-25T10:00:00.000000+00:00";
        let key = |n: u8| Signer::from_seed(&[n; 32], true);
        let accept = |log: &mut Log, event: &Event, by: &Signer| {
            let message = Message::new(event.clone(), vec![by.sign_indexed(&event.raw, 0)]);
            log.process(message).expect("the world's own event");
        };
        let mut log = Log::new();
        let terms = Inception::single(&key(1).public_key(), &key_digest(&key(2).public_key()));
        let icp = incept(&terms).expect("an inception");
        accept(&mut log, &icp, &key(1));
        let pre = icp.pre().to_string();
        let mut prior = icp.said().to_string();
        let mut anchor = |log: &mut Log, sn: u128, event: &Event, by: &Signer| {
            let ixn = interact(&pre, sn, &prior, vec![seal(event.pre(), 0, event.said())])
                .expect("an interaction");
            accept(log, &ixn, by);
            prior = ixn.said().to_string();
        };
        let mut registries = Registries::new();
        let vcp = tel::registry_incept(&pre, "0ABhY2Rjc3BlY3dvcmtyYXdh").expect("a registry");
        anchor(&mut log, 1, &vcp, &key(1));
        registries.process(vcp.clone(), &log).expect("the registry");
        let did = openkeri_webs::Did::new("example.com", None, &[], &pre).expect("a did");
        let ids = [did.to_string(), did.web()];
        let credential =
            openkeri_webs::aliases::designate(&pre, vcp.pre(), &ids, DT).expect("a designation");
        let iss = tel::issue(credential.said(), vcp.pre(), DT).expect("an issuance");
        anchor(&mut log, 2, &iss, &key(1));
        registries.process(iss, &log).expect("the issuance");
        let rot = rotate(&Rotation {
            pre: pre.clone(),
            sn: 3,
            prior: prior.clone(),
            keys: vec![key(2).public_key()],
            threshold: Threshold::Simple(1),
            next: vec![key_digest(&key(3).public_key())],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 0,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        })
        .expect("a rotation");
        accept(&mut log, &rot, &key(2));
        let endpoints = Endpoints::new();
        let credentials = [credential];
        let controller = openkeri_webs::Controller {
            log: &log,
            endpoints: &endpoints,
            registries: &registries,
            credentials: &credentials,
            delegator_oobi: None,
        };
        let files = openkeri_webs::publish(&did, &controller).expect("the two files");
        let mut documents = Vec::new();
        for version in 2..=3 {
            for keys in [
                "JsonWebKey",
                "CesrKey",
                "Multikey",
                "Ed25519VerificationKey2020",
            ] {
                let asked = format!("{did}?versionId={version}&transformKeys={keys}");
                let resolution =
                    openkeri_webs::resolve(&asked, Some(&files.did_json), Some(&files.keri_cesr));
                documents.push(resolution.document.expect("the world's own files resolve"));
            }
        }
        WebsWorld {
            did: did.to_string(),
            did_json: files.did_json,
            keri_cesr: files.keri_cesr,
            documents,
        }
    })
}

/// What a resolver of a `did:webs` is given: the identifier it is asked for and the two files
/// it fetched, after a known identifier that was published. The first byte chooses what the
/// input replaces: the identifier, `did.json`, `keri.cesr`, or all three (each part after two
/// bytes of its length).
///
/// A resolution that gives a document gives one of the published identifier, and one the
/// unchanged files give: no input makes a resolver accept another document. A resolution that
/// fails gives no document and no metadata, and its result has the error object of DID
/// Resolution.
pub fn webs_resolve(data: &[u8]) {
    let world = webs_world();
    let Some((kind, rest)) = data.split_first() else {
        return;
    };
    let (mut asked, mut did_json, mut keri_cesr) = (
        world.did.clone(),
        Some(world.did_json.as_slice()),
        Some(world.keri_cesr.as_slice()),
    );
    match kind % 4 {
        0 => match text(rest) {
            Some(text) => asked = text.to_string(),
            None => return,
        },
        1 => did_json = Some(rest),
        2 => keri_cesr = Some(rest),
        _ => {
            let mut rest = rest;
            let mut part = || -> Option<&[u8]> {
                let (length, after) = rest.split_first_chunk::<2>()?;
                let length = usize::from(u16::from_be_bytes(*length)).min(after.len());
                let (part, after) = after.split_at(length);
                rest = after;
                Some(part)
            };
            let (first, second, third) = (part(), part(), part());
            match first.and_then(text) {
                Some(text) => asked = text.to_string(),
                None => return,
            }
            (did_json, keri_cesr) = (second, third);
        }
    }
    let resolution = openkeri_webs::resolve(&asked, did_json, keri_cesr);
    // With the input as the stream of another location: the same answer, or no document.
    let elsewhere = openkeri_webs::Elsewhere {
        streams: &[rest],
        notices: &[],
    };
    let held = openkeri_webs::resolve_with(&asked, did_json, keri_cesr, &elsewhere);
    assert!(held == resolution || held.document.is_none());
    let result = resolution.to_json();
    match &resolution.document {
        Some(document) => {
            assert!(resolution.error.is_none() && resolution.metadata.is_some());
            assert!(asked.starts_with(&world.did), "resolved another identifier");
            assert!(
                world.documents.contains(document),
                "resolved to a document the published files do not give"
            );
            assert_eq!(&result["didDocument"], document);
        }
        None => {
            let fault = resolution.fault().expect("a failure names its error");
            assert!(resolution.metadata.is_none());
            assert!(result["didDocument"].is_null());
            assert_eq!(
                result["didResolutionMetadata"]["error"]["type"],
                fault.url()
            );
        }
    }
}

/// Seeds for [`webs_resolve`]: the published files unchanged under each kind, the identifier
/// with each parameter, and the files of the three-part kind.
pub fn webs_resolve_seeds() -> Vec<Vec<u8>> {
    let world = webs_world();
    let mut seeds: Vec<Vec<u8>> = Vec::new();
    for asked in [
        world.did.clone(),
        format!("{}?versionId=2", world.did),
        format!("{}?versionId=3&transformKeys=CesrKey", world.did),
        format!("{}?versionId=1", world.did),
        format!("{}?versionId=4", world.did),
        world.did.replace("did:webs:", "did:web:"),
    ] {
        seeds.push([&[0u8][..], asked.as_bytes()].concat());
    }
    seeds.push([&[1u8][..], &world.did_json].concat());
    seeds.push([&[2u8][..], &world.keri_cesr].concat());
    let mut all = vec![3u8];
    for part in [world.did.as_bytes(), &world.did_json, &world.keri_cesr] {
        all.extend((part.len() as u16).to_be_bytes());
        all.extend(part);
    }
    seeds.push(all);
    seeds
}
