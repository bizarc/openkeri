//! Row K19 of the roadmap: the JSON interface gives a party's records as they change, carries
//! bodies that are not text, and keeps the spreading of an event to its witnesses in the
//! records. It also takes in the answer to an introduction.

use std::collections::BTreeMap;

use openkeri::api::call;
use openkeri::cesr;
use serde_json::{json, Value};

fn answer(operation: &str, arguments: Value) -> Value {
    serde_json::from_str(&call(operation, &arguments.to_string())).unwrap()
}

fn ask(operation: &str, arguments: Value) -> Value {
    let answer = answer(operation, arguments);
    assert_eq!(answer["ok"], true, "{operation}: {answer}");
    answer
}

fn refused(operation: &str, arguments: Value) -> String {
    let answer = answer(operation, arguments);
    assert_eq!(answer["ok"], false, "{operation}: {answer}");
    s(&answer["error"])
}

fn s(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not text: {v}"))
        .to_string()
}

fn seed(n: u8) -> String {
    cesr::encode(cesr::SEED, &[n; 32]).unwrap()
}

/// Bytes from either form the interface gives.
fn raw(v: &Value) -> Vec<u8> {
    match v {
        Value::String(text) => text.as_bytes().to_vec(),
        Value::Object(map) => cesr::b64_decode(map["bytes"].as_str().unwrap()).unwrap(),
        other => panic!("not bytes: {other}"),
    }
}

fn key(n: u8) -> Value {
    ask("key", json!({ "seed": seed(n), "transferable": true }))["key"].clone()
}

const DT: &str = "2027-03-15T00:00:00.000000+00:00";
const SALT: &str = "0AAwMTIzNDU2Nzg5YWJjZGVm";

fn open(arguments: Value) -> u64 {
    ask("party.open", arguments)["party"].as_u64().unwrap()
}

fn witnesses(first: u8, count: u8) -> Vec<(String, u64)> {
    (0..count)
        .map(|n| {
            let opened = ask(
                "party.open",
                json!({ "kind": "witness", "seed": seed(first + n) }),
            );
            (s(&opened["pre"]), opened["party"].as_u64().unwrap())
        })
        .collect()
}

/// A controller with a keeper and an identifier of its own, its inception signed in the kind
/// given: the handle, the identifier and the signed message, in the form the interface gave.
fn controller(arguments: Value, witnesses: &[String], kind: &str) -> (u64, String, Value) {
    let party = open(arguments);
    ask(
        "party.keeper",
        json!({ "party": party, "salt": SALT, "tier": "test" }),
    );
    let keys = ask("party.keeper.incept", json!({ "party": party }));
    let icp = ask(
        "incept",
        json!({
            "keys": keys["keys"], "next": keys["next"], "kind": kind,
            "witnesses": witnesses, "witness_threshold": witnesses.len(),
        }),
    );
    let pre = s(&icp["pre"]);
    ask(
        "party.keeper.rename",
        json!({ "party": party, "old": keys["keys"][0], "new": pre }),
    );
    ask("party.own", json!({ "party": party, "pre": pre }));
    let message = signed(party, &pre, &icp["event"]);
    (party, pre, message)
}

/// The event signed by the party's keeper, as one message.
fn signed(party: u64, pre: &str, event: &Value) -> Value {
    let signatures = ask(
        "party.keeper.sign",
        json!({ "party": party, "pre": pre, "text": event }),
    )["signatures"]
        .clone();
    ask(
        "message",
        json!({ "event": event, "signatures": signatures }),
    )["message"]
        .clone()
}

/// Makes one visit of a spreading: the request goes to the witness party, and its answer back.
fn visit(party: u64, witnesses: &[(String, u64)], state: &Value) -> Value {
    let visit = &state["visit"];
    let witness = witnesses
        .iter()
        .find(|(pre, _)| visit["witness"] == *pre)
        .unwrap()
        .1;
    let back = ask(
        "party.request",
        json!({
            "party": witness, "method": visit["method"], "path": visit["path"],
            "headers": visit["headers"], "body": visit["body"], "now": DT,
        }),
    );
    ask(
        "party.visited",
        json!({
            "party": party, "said": state["said"],
            "status": back["status"], "headers": back["headers"], "body": back["body"],
        }),
    )
}

/// A host's copy of a party's records, kept from the writes `party.changes` gives.
#[derive(Default)]
struct Copy {
    tables: BTreeMap<String, BTreeMap<String, String>>,
    removed: usize,
}

impl Copy {
    fn follow(&mut self, party: u64) -> usize {
        let changes = ask("party.changes", json!({ "party": party }))["changes"].clone();
        let changes = changes.as_array().unwrap();
        for change in changes {
            let (table, key) = (s(&change["table"]), s(&change["key"]));
            match change.get("value") {
                Some(value) => {
                    self.tables.entry(table).or_default().insert(key, s(value));
                }
                None => {
                    self.removed += 1;
                    if let Some(held) = self.tables.get_mut(&table) {
                        held.remove(&key);
                    }
                }
            }
        }
        changes.len()
    }

    /// The copy in the shape `party.export` gives.
    fn records(&self) -> Value {
        let mut tables = serde_json::Map::new();
        for (table, held) in &self.tables {
            if held.is_empty() {
                continue;
            }
            let pairs: Vec<Value> = held.iter().map(|(k, v)| json!([k, v])).collect();
            tables.insert(table.clone(), Value::Array(pairs));
        }
        Value::Object(tables)
    }
}

#[test]
fn a_host_keeps_the_records_from_the_changes_alone() {
    let witnesses = witnesses(60, 2);
    let names: Vec<String> = witnesses.iter().map(|(pre, _)| pre.clone()).collect();
    let (party, pre, inception) = controller(json!({ "changes": true }), &names, "json");
    let mut copy = Copy::default();
    assert!(
        copy.follow(party) > 0,
        "the keeper and the identifier were written"
    );
    // Asked again with nothing done, there is nothing new.
    assert_eq!(copy.follow(party), 0);
    assert_eq!(
        copy.records(),
        ask("party.export", json!({ "party": party }))["records"]
    );

    // The spreading is in the records while visits are left, and removed when none are.
    let mut state = ask(
        "party.promulgate",
        json!({ "party": party, "message": inception }),
    );
    copy.follow(party);
    assert!(copy.tables.contains_key("promulgation/promulgation"));
    while !state["visit"].is_null() {
        state = visit(party, &witnesses, &state);
        copy.follow(party);
        assert_eq!(
            copy.records(),
            ask("party.export", json!({ "party": party }))["records"]
        );
    }
    assert_eq!(state["witnessed"], true);
    assert!(copy.removed > 0, "the spreading that was done was removed");
    assert!(copy.records().get("promulgation/promulgation").is_none());

    // An event that arrives ahead of its place waits, and the escrow is among the writes.
    let state = ask("party.state", json!({ "party": party, "pre": pre }));
    let prior = s(&state["identifier"]["events"][0]["said"]);
    let ixn = ask(
        "interact",
        json!({ "pre": pre, "sn": 2, "prior": prior, "data": [] }),
    );
    let early = signed(party, &pre, &ixn["event"]);
    ask(
        "party.take",
        json!({ "party": party, "stream": early, "local": true }),
    );
    assert!(copy.follow(party) > 0);
    assert_eq!(
        copy.records(),
        ask("party.export", json!({ "party": party }))["records"]
    );

    // The copy opens a party that is the same as the first.
    let again = open(json!({ "records": copy.records() }));
    assert_eq!(
        ask("party.state", json!({ "party": again, "pre": pre })),
        ask("party.state", json!({ "party": party, "pre": pre }))
    );
    // A party opened without `changes` keeps none to give.
    assert!(refused("party.changes", json!({ "party": again })).contains("without 'changes'"));
    // A party opened with `changes` from records owes the host nothing it gave.
    let followed = open(json!({ "records": copy.records(), "changes": true }));
    assert_eq!(
        ask("party.changes", json!({ "party": followed }))["changes"],
        json!([])
    );
}

#[test]
fn a_spreading_goes_on_after_the_party_is_opened_again() {
    let witnesses = witnesses(70, 3);
    let names: Vec<String> = witnesses.iter().map(|(pre, _)| pre.clone()).collect();
    let (party, pre, inception) = controller(json!({}), &names, "json");
    let state = ask(
        "party.promulgate",
        json!({ "party": party, "message": inception }),
    );
    // One witness is visited, and the host stops.
    let state = visit(party, &witnesses, &state);
    assert!(!state["visit"].is_null());
    let records = ask("party.export", json!({ "party": party }))["records"].clone();
    ask("party.close", json!({ "party": party }));

    // Opened again, the party is due the second witness, not the first again.
    let again = open(json!({ "records": records.clone() }));
    let mut state = ask(
        "party.visited",
        json!({ "party": again, "said": state["said"] }),
    );
    assert_eq!(
        state["visit"]["witness"], names[2],
        "the second witness was silent and the third is next"
    );
    let mut visits = 2;
    while !state["visit"].is_null() {
        state = visit(again, &witnesses, &state);
        visits += 1;
        assert!(visits <= 6, "more visits than two passes");
    }
    // The witness that was silent is sent the event again on the second pass, and answers.
    assert_eq!(state["witnessed"], true);
    let tally = ask(
        "party.tally",
        json!({ "party": again, "pre": pre, "sn": 0 }),
    );
    assert_eq!(tally["receipts"], 3);

    // A stored receipt that was altered does not open.
    let mut altered = records;
    let table = altered["promulgation/promulgation"].as_array_mut().unwrap();
    let value = s(&table[0][1]);
    let mut bytes = cesr::b64_decode(&value).unwrap();
    // The last character of the stored message is inside the receipt's signature.
    let at = bytes.len() - 2;
    bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
    table[0][1] = json!(cesr::b64_encode(&bytes));
    let why = refused("party.open", json!({ "records": altered }));
    assert!(why.contains("does not verify"), "{why}");
}

#[test]
fn events_in_cbor_pass_through_as_bytes() {
    let witnesses = witnesses(80, 1);
    let names: Vec<String> = witnesses.iter().map(|(pre, _)| pre.clone()).collect();
    let (party, pre, inception) = controller(json!({}), &names, "cbor");
    assert!(
        inception.get("bytes").is_some(),
        "a message in CBOR is bytes: {inception}"
    );
    // The visit carries the event as bytes, and the witness's answer comes back.
    let mut state = ask(
        "party.promulgate",
        json!({ "party": party, "message": inception }),
    );
    assert!(state["visit"]["body"].get("bytes").is_some());
    while !state["visit"].is_null() {
        state = visit(party, &witnesses, &state);
    }
    assert_eq!(state["witnessed"], true);

    // The log is given back as the bytes taken, with the receipt joined to the event.
    let log = ask("party.log", json!({ "party": party, "pre": pre }));
    assert_eq!(raw(&log["stream"]), raw(&state["message"]));
    assert!(raw(&state["message"]).starts_with(&raw(&inception)[..20]));

    // A verifier with no party takes the same stream as bytes.
    let checked = ask("verify", json!({ "messages": log["stream"] }));
    assert_eq!(checked["outcomes"][0]["outcome"], "accepted");
    assert_eq!(checked["identifiers"][0]["pre"], pre);

    // A second party takes the stream, and the witness serves it as bytes.
    let other = open(json!({}));
    let taken = ask(
        "party.take",
        json!({ "party": other, "stream": log["stream"] }),
    );
    assert_eq!(taken["taken"][0]["outcome"], "accepted");
    let served = ask(
        "party.request",
        json!({
            "party": witnesses[0].1, "path": format!("/query?typ=kel&pre={pre}"), "now": DT,
        }),
    );
    assert_eq!(served["status"], 200);
    assert!(served["body"].get("bytes").is_some());
    assert_eq!(raw(&served["body"]), raw(&log["stream"]));

    // The records keep the bytes, and the party opens again from them.
    let records = ask("party.export", json!({ "party": party }))["records"].clone();
    let again = open(json!({ "records": records }));
    assert_eq!(
        ask("party.log", json!({ "party": again, "pre": pre }))["stream"],
        log["stream"]
    );
}

#[test]
fn text_stays_text_and_bad_bytes_are_refused() {
    // A message in JSON is text, as before.
    let made = ask(
        "incept",
        json!({ "keys": [key(5)], "next": [], "kind": "json" }),
    );
    assert!(made["event"].is_string());
    let made = ask(
        "incept",
        json!({ "keys": [key(5)], "next": [], "kind": "mgpk" }),
    );
    assert!(made["event"].get("bytes").is_some());
    // Text given as bytes is the same argument.
    let signed = ask(
        "sign",
        json!({ "seed": seed(5), "text": "hello", "index": 0 }),
    );
    let as_bytes = ask(
        "sign",
        json!({ "seed": seed(5), "text": { "bytes": cesr::b64_encode(b"hello") }, "index": 0 }),
    );
    assert_eq!(signed, as_bytes);
    assert!(
        refused("sign", json!({ "seed": seed(5), "text": { "bytes": "*" } })).contains("Base64")
    );
    assert!(
        refused("sign", json!({ "seed": seed(5), "text": { "other": "x" } })).contains("'bytes'")
    );
    assert!(refused("sign", json!({ "seed": seed(5), "text": 7 })).contains("neither text"));
    // A stream annotated from bytes is the same as from text.
    let icp = ask(
        "incept",
        json!({ "keys": [key(5)], "next": [], "kind": "json" }),
    );
    assert_eq!(
        ask("stream.annotate", json!({ "stream": icp["event"] })),
        ask(
            "stream.annotate",
            json!({ "stream": { "bytes": cesr::b64_encode(&raw(&icp["event"])) } })
        )
    );
}

/// A witness's own replies that give its URL and make it its own controller there, signed by
/// its key, as the host of a witness gives them to it.
fn introduce_itself(witness: (&str, u64), n: u8, url: &str) {
    let (pre, party) = witness;
    let signed = |message: &Value| {
        let signature = ask(
            "sign",
            json!({ "seed": seed(n), "text": message, "indexed": false }),
        )["signature"]
            .clone();
        ask(
            "message",
            json!({ "event": message, "signatures": [], "receipts": [{ "key": pre, "signature": signature }] }),
        )["message"]
            .clone()
    };
    let location = ask(
        "endpoint.location",
        json!({ "eid": pre, "scheme": "http", "url": url, "dt": DT }),
    );
    let role = ask(
        "endpoint.role",
        json!({ "cid": pre, "role": "controller", "eid": pre, "dt": DT }),
    );
    let stream = format!(
        "{}{}",
        s(&signed(&location["message"])),
        s(&signed(&role["message"]))
    );
    ask(
        "party.stream",
        json!({ "party": party, "stream": stream, "now": DT }),
    );
}

#[test]
fn a_controller_takes_in_a_witness_introduction_and_reaches_it() {
    let witnesses = witnesses(90, 1);
    let (wit, wit_party) = (witnesses[0].0.clone(), witnesses[0].1);
    let url = "http://127.0.0.1:5642/";
    introduce_itself((&wit, wit_party), 90, url);
    let oobi = format!("http://127.0.0.1:5642/oobi/{wit}/controller");
    let answer = ask(
        "party.request",
        json!({ "party": wit_party, "path": format!("/oobi/{wit}/controller"), "now": DT }),
    );
    assert_eq!(answer["status"], 200, "{answer}");

    // The controller takes the answer in, and holds the URL the witness signed for.
    let (party, pre, inception) = controller(json!({}), std::slice::from_ref(&wit), "json");
    let introduced = ask(
        "party.introduced",
        json!({
            "party": party, "url": oobi,
            "status": answer["status"], "headers": answer["headers"], "body": answer["body"],
        }),
    );
    assert_eq!(
        introduced["endpoints"],
        json!([{ "eid": wit, "scheme": "http", "url": url }])
    );
    let reach = ask("party.reach", json!({ "party": party, "pre": wit }));
    assert_eq!(reach["each"][0]["urls"], json!([url]));

    // The spreading goes to the witness the introduction named.
    let state = ask(
        "party.promulgate",
        json!({ "party": party, "message": inception }),
    );
    assert_eq!(state["visit"]["witness"], wit);
    let state = visit(party, &witnesses, &state);
    assert_eq!(state["witnessed"], true, "{pre}");

    // An answer that is not a success is refused in words, and nothing is taken in.
    let other = open(json!({}));
    let why = refused(
        "party.introduced",
        json!({ "party": other, "url": oobi, "status": 404, "body": "" }),
    );
    assert!(why.contains("status 404"), "{why}");
    let why = refused(
        "party.introduced",
        json!({ "party": other, "url": "not a url", "status": 200, "body": "" }),
    );
    assert!(why.contains("not a URL"), "{why}");
}
