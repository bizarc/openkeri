//! Test plan 3.2: the mutants that cargo-mutants made in the JSON interface (`src/api.rs`,
//! `src/api/party.rs` and `src/api/pure.rs`) and that no other test caught. Each test below holds
//! the interface to one behaviour that a mutant of it changes, through `call` as a host uses it.
//! The mutants no test can catch, because they change nothing a caller can observe, are listed
//! with the reason at the end of the file.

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

/// The public key of a seed that cannot rotate.
fn basic(n: u8) -> String {
    s(&ask("key", json!({ "seed": seed(n), "transferable": false }))["key"])
}

const DT: &str = "2027-03-15T00:00:00.000000+00:00";
const SALT: &str = "0AAwMTIzNDU2Nzg5YWJjZGVm";
const OTHER_SALT: &str = "0AAwMTIzNDU2Nzg5YWJjZGVn";
const SCHEMA: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

fn open(arguments: Value) -> u64 {
    ask("party.open", arguments)["party"].as_u64().unwrap()
}

/// A controller with a keeper made from `salt`, and its identifier: the handle, the identifier
/// and the signed inception. The controller holds its own inception.
fn controller(salt: &str) -> (u64, String, String) {
    let party = open(json!({}));
    ask(
        "party.keeper",
        json!({ "party": party, "salt": salt, "tier": "test" }),
    );
    let keys = ask("party.keeper.incept", json!({ "party": party }));
    let icp = ask(
        "incept",
        json!({ "keys": keys["keys"], "next": keys["next"] }),
    );
    let pre = s(&icp["pre"]);
    ask(
        "party.keeper.rename",
        json!({ "party": party, "old": keys["keys"][0], "new": pre }),
    );
    ask("party.own", json!({ "party": party, "pre": pre }));
    let message = sign(party, &pre, &s(&icp["event"]));
    take(party, &message, true);
    (party, pre, message)
}

/// An event signed by the keeper of `party` for `pre`, as one message.
fn sign(party: u64, pre: &str, event: &str) -> String {
    let signed = ask(
        "party.keeper.sign",
        json!({ "party": party, "pre": pre, "text": event }),
    );
    s(&ask(
        "message",
        json!({ "event": event, "signatures": signed["signatures"] }),
    )["message"])
}

/// A routed message signed by its sender's keeper, the sender named as the signer.
fn endorsed(party: u64, pre: &str, event: &Value) -> String {
    let signed = ask(
        "party.keeper.sign",
        json!({ "party": party, "pre": pre, "text": event }),
    );
    s(&ask(
        "message",
        json!({ "event": event, "signatures": signed["signatures"], "signer": pre }),
    )["message"])
}

/// An interaction of `pre` after the event `prior`, signed by the party's keeper, and its digest.
fn interaction(party: u64, pre: &str, sn: u64, prior: &str, data: Value) -> (String, String) {
    let ixn = ask(
        "interact",
        json!({ "pre": pre, "sn": sn, "prior": prior, "data": data }),
    );
    (sign(party, pre, &s(&ixn["event"])), s(&ixn["said"]))
}

fn take(party: u64, stream: &str, local: bool) -> Value {
    let taken = ask(
        "party.take",
        json!({ "party": party, "stream": stream, "local": local }),
    );
    assert_eq!(taken["refused"], json!([]), "{taken}");
    taken
}

/// A party opened again from the records another party exported.
fn reopened(party: u64) -> u64 {
    let records = ask("party.export", json!({ "party": party }))["records"].clone();
    open(json!({ "records": records }))
}

/// An inception of one key from `seed(n)`, signed, as one message, and its identifier.
fn signed_inception(n: u8, witnesses: &[String]) -> (String, String) {
    let key = ask("key", json!({ "seed": seed(n) }));
    let next = ask("key", json!({ "seed": seed(n + 1) }));
    let icp = ask(
        "incept",
        json!({
            "keys": [key["key"]], "next": [next["digest"]],
            "witnesses": witnesses, "witness_threshold": witnesses.len(),
        }),
    );
    let signature = ask("sign", json!({ "seed": seed(n), "text": icp["event"] }));
    let message = ask(
        "message",
        json!({ "event": icp["event"], "signatures": [signature["signature"]] }),
    );
    (s(&message["message"]), s(&icp["pre"]))
}

// ---- api ----

/// A map argument given is the map the message carries: a reply's `a` holds what the host put
/// in it.
#[test]
fn a_map_argument_is_carried_into_the_message() {
    let reply = ask(
        "routed.reply",
        json!({ "sender": basic(1), "dt": DT, "route": "/news", "a": { "d": "", "word": "hello" } }),
    );
    let sad: Value = serde_json::from_str(&s(&reply["message"])).unwrap();
    assert_eq!(sad["a"]["word"], "hello", "{sad}");
}

/// A credential carries each of the terms the host gives: its schema, its recipient, its
/// nonce, its date, its edges and its rules.
#[test]
fn a_credential_carries_every_term_given() {
    let (issuer, recipient) = (basic(1), basic(2));
    let nonce = "0ABhY2Rjbm9uY2VhY2Rjbm9u";
    let edges = json!({ "d": "", "prior": { "n": SCHEMA, "s": SCHEMA } });
    let rules = json!({ "d": "", "usage": { "l": "Use it kindly." } });
    let made = ask(
        "credential",
        json!({
            "issuer": issuer, "schema": SCHEMA, "recipient": recipient, "nonce": nonce,
            "dt": DT, "data": { "grade": 86 }, "edges": edges, "rules": rules,
        }),
    );
    let sad: Value = serde_json::from_str(&s(&made["credential"])).unwrap();
    assert_eq!(sad["s"], SCHEMA, "{sad}");
    assert_eq!(sad["a"]["i"], recipient, "{sad}");
    assert_eq!(sad["u"], nonce, "{sad}");
    assert_eq!(sad["a"]["dt"], DT, "{sad}");
    assert_eq!(sad["e"]["prior"]["n"], SCHEMA, "{sad}");
    assert_eq!(sad["r"]["usage"]["l"], "Use it kindly.", "{sad}");
    // Edges and rules given as null are left out, as when they are not given.
    let bare = ask(
        "credential",
        json!({
            "issuer": issuer, "schema": SCHEMA, "dt": DT, "data": { "grade": 86 },
            "edges": null, "rules": null,
        }),
    );
    let sad: Value = serde_json::from_str(&s(&bare["credential"])).unwrap();
    assert!(sad.get("e").is_none() && sad.get("r").is_none(), "{sad}");
}

/// `version` alone names the format of a credential: version 2 in JSON, as with `kind` given.
#[test]
fn a_credential_takes_its_version_without_a_kind() {
    let terms = json!({ "issuer": basic(1), "schema": SCHEMA, "dt": DT, "data": { "grade": 86 } });
    let with = |extra: Value| {
        let mut args = terms.clone();
        args.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        ask("credential", args)["said"].clone()
    };
    let v2 = with(json!({ "version": 2, "kind": "json" }));
    assert_eq!(with(json!({ "version": 2 })), v2);
    assert_ne!(with(json!({})), v2);
}

/// Bytes in a map are taken only from a map that holds `bytes` and nothing else.
#[test]
fn bytes_in_a_map_with_more_than_bytes_are_refused() {
    let (message, _) = signed_inception(1, &[]);
    let encoded = cesr::b64_encode(message.as_bytes());
    let taken = ask("stream.annotate", json!({ "stream": { "bytes": encoded } }));
    assert!(!s(&taken["text"]).is_empty());
    refused(
        "stream.annotate",
        json!({ "stream": { "bytes": encoded, "more": 1 } }),
    );
}

/// A number argument that is given but is not a whole number is refused, even where the
/// argument has a default.
#[test]
fn a_number_given_as_text_is_refused_where_there_is_a_default() {
    let key = ask("key", json!({ "seed": seed(1) }));
    let next = ask("key", json!({ "seed": seed(2) }));
    let terms = |tally: Value| json!({ "keys": [key["key"]], "next": [next["digest"]], "witness_threshold": tally });
    ask("incept", terms(json!(0)));
    refused("incept", terms(json!("0")));
}

/// An indexed signature with text after it is refused by `message`.
#[test]
fn a_signature_with_trailing_text_is_refused_by_message() {
    let key = ask("key", json!({ "seed": seed(1) }));
    let next = ask("key", json!({ "seed": seed(2) }));
    let icp = ask(
        "incept",
        json!({ "keys": [key["key"]], "next": [next["digest"]] }),
    );
    let signature = s(&ask("sign", json!({ "seed": seed(1), "text": icp["event"] }))["signature"]);
    ask(
        "message",
        json!({ "event": icp["event"], "signatures": [signature] }),
    );
    refused(
        "message",
        json!({ "event": icp["event"], "signatures": [format!("{signature}AAAA")] }),
    );
}

/// The threshold given for a registry's backers is the one the registry event states, in
/// place of the threshold the number of backers would give.
#[test]
fn a_registry_states_the_backer_threshold_given() {
    let backers: Vec<String> = (2..5).map(basic).collect();
    let vcp = ask(
        "registry",
        json!({ "issuer": basic(1), "nonce": SALT, "backers": backers, "threshold": 1 }),
    );
    let sad: Value = serde_json::from_str(&s(&vcp["event"])).unwrap();
    assert_eq!(sad["bt"], "1", "{sad}");
    let rotated = ask(
        "registry.rotate",
        json!({ "registry": vcp["pre"], "prior": vcp["said"], "sn": 1, "backers": backers, "threshold": 1 }),
    );
    let sad: Value = serde_json::from_str(&s(&rotated["event"])).unwrap();
    assert_eq!(sad["bt"], "1", "{sad}");
}

/// `verify` with `check` reports on the credentials named there, and on no other.
#[test]
fn verify_reports_only_on_the_credentials_asked_about() {
    let made = |grade: u64| {
        ask(
            "credential",
            json!({ "issuer": basic(1), "schema": SCHEMA, "dt": DT, "data": { "grade": grade } }),
        )
    };
    let (first, second) = (made(86), made(91));
    let verified = ask(
        "verify",
        json!({
            "messages": "", "credentials": [first["credential"], second["credential"]],
            "check": [second["said"]],
        }),
    );
    let reports = verified["reports"].as_array().unwrap();
    assert_eq!(reports.len(), 1, "{verified}");
    assert_eq!(reports[0]["said"], second["said"]);
}

// ---- api/pure ----

/// `salt.new` makes a salt that the other operations take.
#[test]
fn a_new_salt_is_made() {
    let salt = s(&ask("salt.new", json!({}))["salt"]);
    ask(
        "salt.nonce",
        json!({ "salt": salt, "path": "0", "tier": "test" }),
    );
    assert_ne!(salt, s(&ask("salt.new", json!({}))["salt"]));
}

/// `keep.passcode` gives a seed and the key of that seed, which cannot rotate.
#[test]
fn a_passcode_gives_a_seed_and_its_key() {
    let made = ask(
        "keep.passcode",
        json!({ "passcode": "MyPasscodeIsLongEnough", "tier": "test" }),
    );
    assert_eq!(
        ask(
            "key",
            json!({ "seed": made["seed"], "transferable": false })
        )["key"],
        made["key"]
    );
}

/// `schema.follows` holds a newer version of a schema to the one before it.
#[test]
fn a_schema_version_follows_the_one_before() {
    let version = |v: &str| {
        ask(
            "schema.said",
            json!({ "schema": { "$id": "", "$schema": DIALECT, "version": v, "type": "object" } }),
        )["schema"]
            .clone()
    };
    let (older, newer) = (version("1.0.0"), version("1.1.0"));
    ask(
        "schema.follows",
        json!({ "older": older, "newer": newer, "breaking": false }),
    );
    refused(
        "schema.follows",
        json!({ "older": newer, "newer": older, "breaking": false }),
    );
}

/// A schema that refers to another is validated with the schema the host hands over under
/// `schemas`, found by its digest.
#[test]
fn a_referred_schema_is_found_among_those_handed_over() {
    let part = ask(
        "schema.said",
        json!({ "schema": { "$id": "", "$schema": DIALECT, "type": "string", "maxLength": 3 } }),
    );
    let whole = ask(
        "schema.said",
        json!({ "schema": {
            "$id": "", "$schema": DIALECT, "type": "object",
            "properties": { "code": { "$ref": part["said"] } },
        } }),
    );
    let validate = |code: &str| {
        ask(
            "schema.validate",
            json!({ "schema": whole["schema"], "value": { "code": code }, "schemas": [part["schema"]] }),
        )["valid"]
            .clone()
    };
    assert_eq!(validate("abc"), true);
    assert_eq!(validate("abcd"), false);
    refused(
        "schema.validate",
        json!({ "schema": whole["schema"], "value": { "code": "abc" } }),
    );
}

/// `routed.exchange` writes an exchange message, with no transaction where none is named.
#[test]
fn an_exchange_message_is_written() {
    let (sender, receiver) = (basic(1), basic(2));
    let exn = ask(
        "routed.exchange",
        json!({ "sender": sender, "receiver": receiver, "dt": DT, "route": "/talk", "a": { "word": "hi" } }),
    );
    let sad: Value = serde_json::from_str(&s(&exn["message"])).unwrap();
    assert_eq!(sad["t"], "exn");
    assert_eq!(sad["p"], "");
    assert_eq!(sad["a"]["word"], "hi");
}

/// `oobi.reply` writes the reply that names the URLs of an identifier's endpoint.
#[test]
fn an_oobi_reply_is_written() {
    let (sender, cid) = (basic(1), basic(2));
    let reply = ask(
        "oobi.reply",
        json!({ "sender": sender, "dt": DT, "cid": cid, "role": "witness", "urls": ["http://w.example/"] }),
    );
    let text = s(&reply["message"]);
    assert!(
        text.contains("\"t\":\"rpy\"") && text.contains("http://w.example/"),
        "{text}"
    );
}

/// `registrar.announce` writes the bare message that carries a registrar's metadata, with the
/// metadata's digest.
#[test]
fn a_registrar_announces_its_metadata() {
    let made = ask(
        "registrar.announce",
        json!({ "sender": basic(1), "dt": DT, "route": "/registrar", "metadata": { "ledger": "example" } }),
    );
    let sad: Value = serde_json::from_str(&s(&made["message"])).unwrap();
    assert_eq!(sad["t"], "bar");
    assert_eq!(sad["a"]["sd"], made["metadata"]);
    assert_eq!(made["metadata"]["ledger"], "example");
}

// ---- api/party ----

/// The keeper makes the keys `party.keeper.incept` asks for: how many, how many next, from
/// the salt and the stem named, at random where asked, and keys that cannot rotate where asked.
#[test]
fn a_keeper_incepts_with_the_terms_given() {
    let incept = |terms: Value| {
        let party = open(json!({}));
        ask(
            "party.keeper",
            json!({ "party": party, "salt": SALT, "tier": "test" }),
        );
        let mut args = terms;
        args["party"] = json!(party);
        ask("party.keeper.incept", args)
    };
    let plain = incept(json!({}));
    // The same salt and the same place give the same keys.
    assert_eq!(incept(json!({}))["keys"], plain["keys"]);
    let more = incept(json!({ "count": 2, "next_count": 3 }));
    assert_eq!(more["keys"].as_array().unwrap().len(), 2);
    assert_eq!(more["next"].as_array().unwrap().len(), 3);
    assert_ne!(incept(json!({ "random": true }))["keys"], plain["keys"]);
    assert_ne!(incept(json!({ "stem": "other" }))["keys"], plain["keys"]);
    assert_ne!(
        incept(json!({ "key_salt": OTHER_SALT }))["keys"],
        plain["keys"]
    );
    let fixed = incept(json!({ "transferable": false }));
    let key = s(&fixed["keys"][0]);
    assert!(key.starts_with('B'), "{key}");
    assert!(s(&plain["keys"][0]).starts_with('D'));
}

/// An observer gives the Merkle proofs of the registries it holds, and takes proofs with a
/// stream.
#[test]
fn an_observer_takes_and_gives_proofs() {
    let observer = open(json!({ "kind": "observer" }));
    let held = ask(
        "party.proofs",
        json!({ "party": observer, "registry": SCHEMA }),
    );
    assert_eq!(held["held"], false);
    ask(
        "party.take",
        json!({ "party": observer, "stream": "", "proofs": {} }),
    );
}

/// A witness, a watcher and an observer each answer a stream on a direct connection.
#[test]
fn services_answer_a_direct_stream() {
    let (message, _) = signed_inception(1, &[]);
    for kind in [
        json!({ "kind": "witness", "seed": seed(40) }),
        json!({ "kind": "watcher" }),
        json!({ "kind": "observer" }),
    ] {
        let party = open(kind.clone());
        let back = ask(
            "party.stream",
            json!({ "party": party, "stream": message, "now": DT }),
        );
        assert!(back.get("stream").is_some(), "{kind}: {back}");
    }
}

/// A witness takes a key event into its log and a registry event into its registries, where
/// the registry event waits for the event that anchors it.
#[test]
fn a_witness_takes_key_events_and_registry_events_each_to_its_place() {
    let witness = open(json!({ "kind": "witness", "seed": seed(40) }));
    let (message, pre) = signed_inception(1, &[]);
    let vcp = ask("registry", json!({ "issuer": pre, "nonce": SALT }));
    let taken = take(witness, &format!("{message}{}", s(&vcp["event"])), false);
    assert_eq!(taken["taken"][0]["outcome"], "accepted", "{taken}");
    assert_eq!(taken["taken"][1]["outcome"], "escrowed", "{taken}");
}

/// A service opened again from its records keeps its mailbox: what it held before is there to
/// remove.
#[test]
fn a_service_opened_again_keeps_its_mailbox() {
    let opened = ask("party.open", json!({ "kind": "witness", "seed": seed(40) }));
    let (witness, wit) = (opened["party"].as_u64().unwrap(), s(&opened["pre"]));
    let (message, _) = signed_inception(1, &[wit]);
    let put = ask(
        "party.request",
        json!({ "party": witness, "method": "PUT", "path": "/", "body": message, "now": DT }),
    );
    assert_eq!(put["status"], 204, "{put}");
    let records = ask("party.export", json!({ "party": witness }))["records"].clone();
    let again = open(json!({ "kind": "witness", "seed": seed(40), "records": records }));
    let later = "2027-03-16T00:00:00.000000+00:00";
    let trimmed = ask(
        "party.trim",
        json!({ "party": again, "now": later, "before": later }),
    );
    assert_eq!(trimmed["removed"], 1, "{trimmed}");
}

/// A reply about an endpoint, a location and a role, whose signer's log is not held waits, and
/// is taken into the endpoint records once the log comes.
#[test]
fn an_endpoint_reply_waits_for_its_signers_log_and_is_then_taken() {
    let (issuer, pre, inception) = controller(SALT);
    let mailbox = basic(77);
    let location = ask(
        "endpoint.location",
        json!({ "eid": pre, "scheme": "http", "url": "http://c.example/", "dt": DT }),
    );
    let role = ask(
        "endpoint.role",
        json!({ "cid": pre, "role": "mailbox", "eid": mailbox, "dt": DT }),
    );
    let stream = format!(
        "{}{}",
        endorsed(issuer, &pre, &location["message"]),
        endorsed(issuer, &pre, &role["message"])
    );
    let holder = open(json!({}));
    let early = take(holder, &stream, false);
    assert_eq!(early["taken"][0]["outcome"], "waits", "{early}");
    assert_eq!(early["taken"][1]["outcome"], "waits", "{early}");
    let later = take(holder, &inception, false);
    let released = later["released"].as_array().unwrap();
    assert_eq!(released.len(), 2, "{later}");
    assert!(
        released.iter().all(|r| r["outcome"] == "accepted"),
        "{later}"
    );
    let held = ask(
        "party.endpoints",
        json!({ "party": holder, "cid": pre, "role": "mailbox" }),
    );
    assert_eq!(held["authorized"], json!([mailbox]));
}

/// An exchange transaction: an inception and a message that follows it are taken, the
/// transaction lives on in the party's records, and a message that follows a transaction the
/// party does not hold is refused.
#[test]
fn an_exchange_transaction_is_followed_and_kept() {
    let (a, a_pre, a_icp) = controller(SALT);
    let (b, b_pre, b_icp) = controller(OTHER_SALT);
    take(a, &b_icp, false);
    take(b, &a_icp, false);
    let xip = ask(
        "routed.exchange",
        json!({
            "sender": a_pre, "receiver": b_pre, "dt": DT, "route": "/talk", "incept": true,
            "nonce": SALT, "version": 2,
        }),
    );
    let opened = take(b, &sign(a, &a_pre, &s(&xip["message"])), false);
    assert_eq!(opened["taken"][0]["outcome"], "checked", "{opened}");
    let exn = ask(
        "routed.exchange",
        json!({
            "sender": a_pre, "receiver": b_pre, "dt": DT, "route": "/talk", "version": 2,
            "transaction": xip["said"], "prior": xip["said"], "a": { "word": "hi" },
        }),
    );
    let next = sign(a, &a_pre, &s(&exn["message"]));
    // The party opened again holds the transaction, and takes the message that follows it.
    let again = reopened(b);
    let followed = take(again, &next, false);
    assert_eq!(followed["taken"][0]["outcome"], "checked", "{followed}");
    // A party that holds the sender's log and not the transaction refuses the message.
    let stranger = open(json!({}));
    take(stranger, &a_icp, false);
    let taken = ask("party.take", json!({ "party": stranger, "stream": next }));
    assert_eq!(taken["taken"], json!([]), "{taken}");
    assert_eq!(taken["refused"].as_array().unwrap().len(), 1, "{taken}");
}

/// A message that waits for its signer's log still waits in the party opened again from the
/// records.
#[test]
fn a_waiting_message_is_kept_in_the_records() {
    let (issuer, pre, _) = controller(SALT);
    let news = ask(
        "routed.reply",
        json!({ "sender": pre, "dt": DT, "route": "/news", "a": { "d": "", "word": "hello" } }),
    );
    let holder = open(json!({}));
    let early = take(holder, &endorsed(issuer, &pre, &news["message"]), false);
    assert_eq!(early["taken"][0]["outcome"], "waits");
    let again = reopened(holder);
    assert_eq!(
        ask("party.waiting", json!({ "party": again }))["waiting"][0]["said"],
        news["said"]
    );
}

/// A juror opened again from its records holds the evidence it found, and finds none new.
#[test]
fn a_juror_opened_again_finds_no_fork_twice() {
    let (party, pre, inception) = controller(SALT);
    let (first, _) = interaction(party, &pre, 1, &pre, json!([]));
    let (second, _) = interaction(party, &pre, 1, &pre, json!([{ "d": pre }]));
    let juror = open(json!({}));
    take(juror, &format!("{inception}{first}{second}"), false);
    assert_eq!(ask("party.examine", json!({ "party": juror }))["found"], 1);
    let again = reopened(juror);
    let examined = ask("party.examine", json!({ "party": again, "pre": pre }));
    assert_eq!(examined["found"], 0, "{examined}");
    assert_eq!(examined["evidence"].as_array().unwrap().len(), 1);
}

/// A registry of the specification that a party holds is held by the party opened again.
#[test]
fn a_registry_of_the_specification_is_kept_in_the_records() {
    let (issuer, pre, inception) = controller(SALT);
    let rip = ask(
        "registry.incept",
        json!({ "issuer": pre, "nonce": SALT, "dt": DT, "version": 2 }),
    );
    let rd = s(&rip["registry"]);
    let (anchor, _) = interaction(issuer, &pre, 1, &pre, json!([rip["seal"]]));
    let verifier = open(json!({}));
    take(
        verifier,
        &format!("{inception}{anchor}{}", s(&rip["event"])),
        false,
    );
    let held =
        |party: u64| ask("party.proofs", json!({ "party": party, "registry": rd }))["held"].clone();
    assert_eq!(held(verifier), true);
    assert_eq!(held(reopened(verifier)), true);
}

/// A credential granted is still a grant in the party opened again from the records.
#[test]
fn a_credential_exchange_is_kept_in_the_records() {
    let (issuer, i_pre, i_icp) = controller(SALT);
    let (holder, h_pre, h_icp) = controller(OTHER_SALT);
    take(holder, &i_icp, false);
    take(issuer, &h_icp, false);
    let made = ask(
        "credential",
        json!({ "issuer": i_pre, "recipient": h_pre, "schema": SCHEMA, "dt": DT, "data": { "grade": 86 } }),
    );
    let (anchor, _) = interaction(issuer, &i_pre, 1, &i_pre, json!([{ "d": made["said"] }]));
    take(issuer, &anchor, true);
    let grant = ask(
        "ipex.grant",
        json!({ "from": i_pre, "to": h_pre, "dt": DT, "credential": made["credential"] }),
    );
    let granted = take(
        holder,
        &format!("{anchor}{}", sign(issuer, &i_pre, &s(&grant["message"]))),
        false,
    );
    // The credential the grant embeds is taken first, then the grant.
    assert_eq!(granted["taken"][1]["part_of"], grant["said"], "{granted}");
    assert_eq!(granted["taken"][2]["outcome"], "checked", "{granted}");
    let again = reopened(holder);
    let held = ask(
        "party.ipex",
        json!({ "party": again, "said": grant["said"] }),
    );
    assert_eq!(held["step"], "/ipex/grant", "{held}");
}

/// A credential not held is named by its own bytes, in any serialization: one in CBOR is read
/// as a credential. Text that names no credential held is refused as such.
#[test]
fn a_credential_is_named_by_its_bytes_or_by_a_digest_held() {
    let party = open(json!({}));
    let made = ask(
        "credential",
        json!({ "issuer": basic(1), "schema": SCHEMA, "dt": DT, "data": { "grade": 86 }, "version": 2, "kind": "cbor" }),
    );
    assert!(made["credential"].get("bytes").is_some());
    let report = ask(
        "party.verify",
        json!({ "party": party, "credential": made["credential"] }),
    );
    assert_eq!(report["report"]["said"], made["said"]);
    let why = refused(
        "party.verify",
        json!({ "party": party, "credential": made["said"] }),
    );
    assert!(why.contains(&s(&made["said"])), "{why}");
}

/// An indexed signature with text after it is refused by `party.gather`.
#[test]
fn a_signature_with_trailing_text_is_refused_by_gather() {
    let keys: Vec<Value> = (1..3)
        .map(|n| ask("key", json!({ "seed": seed(n) }))["key"].clone())
        .collect();
    let next: Vec<Value> = (3..5)
        .map(|n| ask("key", json!({ "seed": seed(n) }))["digest"].clone())
        .collect();
    let group = ask(
        "incept",
        json!({ "keys": keys, "threshold": 2, "next": next, "next_threshold": 2 }),
    );
    let signature = s(&ask(
        "sign",
        json!({ "seed": seed(1), "text": group["event"], "index": 0 }),
    )["signature"]);
    let party = open(json!({}));
    refused(
        "party.gather",
        json!({ "party": party, "event": group["event"], "signatures": [format!("{signature}AAAA")] }),
    );
    ask(
        "party.gather",
        json!({ "party": party, "event": group["event"], "signatures": [signature] }),
    );
}

/// A copy issued in bulk is proved with the list of blinded digests where `inclusion` is given
/// as null.
#[test]
fn a_bulk_copy_is_proved_by_the_list_where_inclusion_is_null() {
    let (issuer, pre, inception) = controller(SALT);
    let set = ask(
        "bulk.issue",
        json!({
            "issuer": pre, "schema": SCHEMA, "dt": DT, "data": { "grade": 86 }, "copies": 3,
            "salt": SALT, "tier": "test", "version": 2,
        }),
    );
    let (sealed, _) = interaction(
        issuer,
        &pre,
        1,
        &pre,
        json!([set["seal"], set["root_seal"]]),
    );
    let verifier = open(json!({}));
    take(verifier, &format!("{inception}{sealed}"), false);
    let copy = &set["copies"][1];
    let proved = ask(
        "party.bulk",
        json!({
            "party": verifier, "credential": copy["credential"], "factor": copy["factor"],
            "blinded": set["blinded"], "inclusion": null,
        }),
    );
    assert_eq!(proved["anchored_at"], 1);
}

// Mutants of src/api.rs, src/api/party.rs and src/api/pure.rs that no test can catch, and why
// (cargo-mutants 27.1.0, 20 December 2026; line numbers at main bb1259a).
//
// - api.rs 261:14 guard `kind == Kind::Json` with `false` in `format`: version 1 in JSON then
//   falls to the next arm, `Format { version: 1, kind }`, which is `Format::V1` field for field.
// - api.rs 771:5 `wipe` with `()`: `wipe` zeroes the secrets in the parsed arguments, which are
//   dropped when `call` returns, and in the answer after it was written to the text handed back.
//   Neither map is reachable by the caller, so nothing it can read changes.
// - api/party.rs 424:5 `stateful` with `true`: in `take_one` a message that is not stateful is
//   placed by the same `place`; its outcome is "waits" only from the escrow arm, where the
//   message is already held, and `Escrow::offer` keeps no message twice. In `take` see the next
//   mutant.
// - api/party.rs 540:54 guard `stateful(&message.event)` with `true` in `take`: a released
//   message that is not stateful came from the escrow arm of `place`; placed again it goes to
//   that arm, whose `Escrow::offer` checks it against the same log as `retry` just did, so it
//   gives the same signers, and the entry has the same members (`message`, `outcome` "checked",
//   `by`). Only the order of the members in the JSON object differs, which JSON gives no meaning.
// - api/pure.rs 520:17 delete arm `(None, None)` in `run`: the other arm then gives
//   `Some(("", ""))`, and `routed::exchange_with` reads `None` as `("", "")`, so the message
//   is the same.
