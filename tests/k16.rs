//! Row K16 of the roadmap: the JSON interface over the modules built since K6. The operations
//! that need no state, then parties behind handles: a controller with a keeper, a witness that
//! answers requests, watchers compared as a pool, and a party exported and opened again.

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

const DT: &str = "2027-03-15T00:00:00.000000+00:00";
const SALT: &str = "0AAwMTIzNDU2Nzg5YWJjZGVm";

#[test]
fn schemas_are_given_their_digest_checked_and_run() {
    let schema = json!({
        "$id": "",
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "version": "1.0.0",
        "type": "object",
        "properties": { "grade": { "type": "integer", "maximum": 100 } },
        "required": ["grade"],
    });
    let made = ask("schema.said", json!({ "schema": schema }));
    let said = s(&made["said"]);
    assert_eq!(
        ask(
            "schema.check",
            json!({ "schema": made["schema"], "issued": true })
        )["said"],
        said
    );
    let good = ask(
        "schema.validate",
        json!({ "schema": made["schema"], "value": { "grade": 86 } }),
    );
    assert_eq!(good["valid"], true);
    let bad = ask(
        "schema.validate",
        json!({ "schema": made["schema"], "value": { "grade": 140 } }),
    );
    assert_eq!(bad["valid"], false);
    assert_eq!(bad["errors"].as_array().unwrap().len(), 1);
    // A schema whose digest does not hold is refused.
    let mut altered = made["schema"].clone();
    altered["version"] = json!("1.0.1");
    refused("schema.check", json!({ "schema": altered }));
}

#[test]
fn a_merkle_tree_proves_one_leaf() {
    let leaves = json!(["a", "b", "c", "d", "e"]);
    let root = s(&ask("merkle.root", json!({ "leaves": leaves }))["root"]);
    let proof = ask("merkle.proof", json!({ "leaves": leaves, "index": 3 }));
    assert_eq!(proof["root"], root);
    let holds = |leaf: &str| {
        ask(
            "merkle.verify",
            json!({ "proof": proof["proof"], "root": root, "leaf": leaf }),
        )["holds"]
            .clone()
    };
    assert_eq!(holds("d"), true);
    assert_eq!(holds("e"), false);
    assert!(ask("merkle.seal", json!({ "root": root }))["seal"].is_object());
}

#[test]
fn salts_namespaces_and_keys_are_derived() {
    let nonce = ask(
        "salt.nonce",
        json!({ "salt": SALT, "path": "0", "tier": "test" }),
    );
    assert_eq!(s(&nonce["nonce"]).len(), 44);
    let key = ask(
        "keep.key",
        json!({ "salt": SALT, "stem": "wallet", "tier": "test" }),
    );
    assert_eq!(key["path"], "wallet00");
    assert_eq!(
        ask("key", json!({ "seed": key["seed"] }))["key"],
        key["key"]
    );
    let other = ask(
        "keep.key",
        json!({ "salt": SALT, "tier": "test", "algorithm": "secp256r1" }),
    );
    assert!(s(&other["key"]).starts_with("1AAJ"));
    let pre = s(&key["key"]);
    let split = ask(
        "namespace.split",
        json!({ "id": format!("{pre}:mailbox/7") }),
    );
    assert_eq!(split["pre"], pre);
    assert_eq!(split["rest"], ":mailbox/7");
    refused("namespace.split", json!({ "id": "not an identifier" }));
}

#[test]
fn a_registry_of_the_specification_is_written_and_blinded() {
    let issuer = s(&ask("key", json!({ "seed": seed(1), "transferable": false }))["key"]);
    let nonce = s(&ask(
        "salt.nonce",
        json!({ "salt": SALT, "path": "registry", "tier": "test" }),
    )["nonce"]);
    let rip = ask(
        "registry.incept",
        json!({ "issuer": issuer, "nonce": nonce, "dt": DT, "version": 2 }),
    );
    let rd = s(&rip["registry"]);
    assert_eq!(rip["said"], rd);
    let blind = s(&ask(
        "registry.blind",
        json!({ "salt": SALT, "sn": 1, "tier": "test" }),
    )["nonce"]);
    let block = ask(
        "registry.block",
        json!({ "nonce": blind, "credential": rd, "state": "issued" }),
    );
    let bup = ask(
        "registry.update",
        json!({ "registry": rd, "sn": 1, "prior": rd, "dt": DT, "block": block["said"], "version": 2 }),
    );
    assert!(s(&bup["event"]).contains("\"t\":\"bup\""));
    let found = ask(
        "registry.unblind",
        json!({ "block": block["said"], "nonce": blind, "credentials": [rd], "states": ["issued", "revoked"] }),
    );
    assert_eq!(found["found"], true);
    assert_eq!(found["state"], "issued");
    let upd = ask(
        "registry.update",
        json!({ "registry": rd, "sn": 1, "prior": rd, "dt": DT, "credential": rd, "state": "revoked", "version": 2 }),
    );
    assert!(s(&upd["event"]).contains("\"ts\":\"revoked\""));
    let media = ask(
        "registry.media",
        json!({ "nonce": blind, "media_type": "text/plain", "value": "hello" }),
    );
    assert!(s(&media["attachment"]).starts_with("-c"));
}

#[test]
fn registry_events_with_backers_are_written() {
    let issuer = s(&ask("key", json!({ "seed": seed(1), "transferable": false }))["key"]);
    let backer = s(&ask("key", json!({ "seed": seed(2), "transferable": false }))["key"]);
    let vcp = ask(
        "registry",
        json!({ "issuer": issuer, "nonce": SALT, "backers": [backer], "threshold": 1 }),
    );
    assert!(s(&vcp["event"]).contains(&backer));
    let registry = s(&vcp["pre"]);
    let bis = ask(
        "issue",
        json!({ "credential": registry, "registry": registry, "dt": DT, "management": vcp["said"], "management_sn": 0 }),
    );
    assert!(s(&bis["event"]).contains("\"t\":\"bis\""));
    let vrt = ask(
        "registry.rotate",
        json!({ "registry": registry, "prior": vcp["said"], "sn": 1, "backers": [backer], "cuts": [backer], "threshold": 0 }),
    );
    assert!(s(&vrt["event"]).contains("\"t\":\"vrt\""));
}

#[test]
fn routed_messages_endpoints_and_exchange_steps_are_written() {
    let pre = s(&ask("key", json!({ "seed": seed(1), "transferable": false }))["key"]);
    let other = s(&ask("key", json!({ "seed": seed(2), "transferable": false }))["key"]);
    let reply = ask(
        "routed.reply",
        json!({ "sender": pre, "dt": DT, "route": "/news", "a": { "d": "", "word": "hello" } }),
    );
    assert!(s(&reply["message"]).contains("\"t\":\"rpy\""));
    let query = ask(
        "routed.query",
        json!({ "sender": pre, "dt": DT, "route": "logs", "q": { "i": other }, "version": 2 }),
    );
    assert!(s(&query["message"]).contains("\"t\":\"qry\""));
    let role = ask(
        "endpoint.role",
        json!({ "cid": pre, "role": "mailbox", "eid": other, "dt": DT }),
    );
    assert!(s(&role["message"]).contains("/end/role/add"));
    let location = ask(
        "endpoint.location",
        json!({ "eid": other, "scheme": "http", "url": "http://127.0.0.1:5642/", "dt": DT }),
    );
    assert!(s(&location["message"]).contains("/loc/scheme"));
    let oobi = ask(
        "oobi.parse",
        json!({ "url": format!("http://127.0.0.1:5642/oobi/{pre}/witness/{other}") }),
    );
    assert_eq!(oobi["id"], pre);
    assert_eq!(oobi["role"], "witness");
    assert_eq!(oobi["eid"], other);
    let apply = ask(
        "ipex.apply",
        json!({ "from": pre, "to": other, "dt": DT, "schema": "EAbc", "attributes": {} }),
    );
    assert!(s(&apply["message"]).contains("/ipex/apply"));
    let spurn = ask(
        "ipex.spurn",
        json!({ "from": other, "to": pre, "dt": DT, "answers": apply["message"] }),
    );
    assert!(s(&spurn["message"]).contains(&s(&apply["said"])));
    refused("ipex.agree", json!({ "from": pre, "to": other, "dt": DT }));
    let annotated = s(&ask("stream.annotate", json!({ "stream": reply["message"] }))["text"]);
    assert_eq!(
        ask("stream.deannotate", json!({ "text": annotated }))["stream"],
        reply["message"]
    );
}

#[test]
fn a_set_is_issued_in_bulk() {
    let issuer = s(&ask("key", json!({ "seed": seed(1), "transferable": false }))["key"]);
    let set = ask(
        "bulk.issue",
        json!({
            "issuer": issuer, "schema": "EBfdlu8R27Fbx-ehrqwImnK-8Cm79sqbAQ4MmvEAYqao", "dt": DT,
            "data": { "grade": 86 }, "copies": 3, "salt": SALT, "tier": "test", "version": 2,
        }),
    );
    let copies = set["copies"].as_array().unwrap();
    assert_eq!(copies.len(), 3);
    assert_eq!(set["blinded"].as_array().unwrap().len(), 3);
    assert_ne!(copies[0]["said"], copies[1]["said"]);
    let leaf = s(&set["blinded"][1]);
    let holds = ask(
        "merkle.verify",
        json!({ "proof": copies[1]["inclusion"], "root": set["root"], "leaf": leaf }),
    );
    assert_eq!(holds["holds"], true);
}

fn open(arguments: Value) -> u64 {
    ask("party.open", arguments)["party"].as_u64().unwrap()
}

/// A controller with a keeper, and its identifier with the witnesses given: the handle, the
/// identifier and the signed inception.
fn controller(salt: &str, witnesses: &[String]) -> (u64, String, String) {
    let party = open(json!({}));
    ask(
        "party.keeper",
        json!({ "party": party, "salt": salt, "tier": "test" }),
    );
    let keys = ask("party.keeper.incept", json!({ "party": party }));
    let icp = ask(
        "incept",
        json!({
            "keys": keys["keys"], "next": keys["next"],
            "witnesses": witnesses, "witness_threshold": witnesses.len(),
        }),
    );
    let pre = s(&icp["pre"]);
    ask(
        "party.keeper.rename",
        json!({ "party": party, "old": keys["keys"][0], "new": pre }),
    );
    ask("party.own", json!({ "party": party, "pre": pre }));
    let message = sign(party, &pre, &s(&icp["event"]));
    (party, pre, message)
}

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

/// Spreads an event to its witnesses: each visit the controller is given goes to the witness
/// party as a request, and its answer comes back.
fn spread(party: u64, witnesses: &[(String, u64)], message: &str) -> Value {
    let mut state = ask(
        "party.promulgate",
        json!({ "party": party, "message": message }),
    );
    let mut visits = 0;
    while !state["visit"].is_null() {
        let visit = state["visit"].clone();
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
        state = ask(
            "party.visited",
            json!({
                "party": party, "said": state["said"],
                "status": back["status"], "headers": back["headers"], "body": back["body"],
            }),
        );
        visits += 1;
        assert!(visits <= 2 * witnesses.len(), "more visits than two passes");
    }
    state
}

#[test]
fn a_controller_with_a_keeper_spreads_its_events_to_witness_parties() {
    let witnesses: Vec<(String, u64)> = (0..2)
        .map(|n| {
            let opened = ask(
                "party.open",
                json!({ "kind": "witness", "seed": seed(40 + n) }),
            );
            (s(&opened["pre"]), opened["party"].as_u64().unwrap())
        })
        .collect();
    let names: Vec<String> = witnesses.iter().map(|(pre, _)| pre.clone()).collect();
    let (party, pre, inception) = controller(SALT, &names);

    let spread_state = spread(party, &witnesses, &inception);
    assert_eq!(spread_state["witnessed"], true);
    let tally = ask(
        "party.tally",
        json!({ "party": party, "pre": pre, "sn": 0 }),
    );
    assert_eq!(
        (tally["receipts"].clone(), tally["agreed"].clone()),
        (json!(2), json!(true))
    );
    // Each witness holds the event and both receipts.
    for (_, witness) in &witnesses {
        let held = ask(
            "party.tally",
            json!({ "party": witness, "pre": pre, "sn": 0 }),
        );
        assert_eq!(held["receipts"], 2);
    }

    // The keeper rotates, and the rotation is spread the same way.
    let state = ask("party.state", json!({ "party": party, "pre": pre }));
    let prior = s(&state["identifier"]["events"][0]["said"]);
    let keys = ask("party.keeper.rotate", json!({ "party": party, "pre": pre }));
    let rot = ask(
        "rotate",
        json!({
            "pre": pre, "sn": 1, "prior": prior, "keys": keys["keys"], "next": keys["next"],
            "witness_threshold": 2,
        }),
    );
    let rotation = sign(party, &pre, &s(&rot["event"]));
    assert_eq!(spread(party, &witnesses, &rotation)["witnessed"], true);
    let state = ask("party.state", json!({ "party": party, "pre": pre }));
    assert_eq!(state["identifier"]["sn"], 1);
    assert_eq!(state["identifier"]["keys"], keys["keys"]);

    // The party is exported and opened again: the log and the keeper are as they were.
    let records = ask("party.export", json!({ "party": party }))["records"].clone();
    assert!(records
        .as_object()
        .unwrap()
        .keys()
        .any(|table| table.starts_with("log/")));
    let again = open(json!({ "records": records, "own": [pre] }));
    assert_eq!(
        ask("party.state", json!({ "party": again, "pre": pre })),
        state
    );
    let signed = ask(
        "party.keeper.sign",
        json!({ "party": again, "pre": pre, "text": "hello" }),
    );
    assert_eq!(
        signed,
        ask(
            "party.keeper.sign",
            json!({ "party": party, "pre": pre, "text": "hello" })
        )
    );
    let exported = ask("party.export", json!({ "party": again }))["records"].clone();
    for (table, held) in records.as_object().unwrap() {
        assert_eq!(exported[table], *held, "the table {table} differs");
    }
    assert_eq!(
        exported.as_object().unwrap().len(),
        records.as_object().unwrap().len()
    );

    // A witness is opened again from its records with its seed, and still answers for the log.
    let kept = ask("party.export", json!({ "party": witnesses[0].1 }))["records"].clone();
    let reopened = ask(
        "party.open",
        json!({ "kind": "witness", "seed": seed(40), "records": kept }),
    );
    assert_eq!(reopened["pre"], witnesses[0].0);
    let log = ask(
        "party.request",
        json!({
            "party": reopened["party"], "path": format!("/query?typ=kel&pre={pre}"), "now": DT,
        }),
    );
    assert_eq!(log["status"], 200);
    assert!(s(&log["body"]).contains(&s(&rot["said"])));

    assert_eq!(
        ask("party.close", json!({ "party": again }))["closed"],
        true
    );
    assert!(refused("party.state", json!({ "party": again })).contains("no party"));
    assert!(refused(
        "party.request",
        json!({ "party": party, "path": "/", "now": DT })
    )
    .contains("only a service"));
}

/// An interaction of `pre` after the event `prior`, signed by the party's keeper.
fn interaction(party: u64, pre: &str, sn: u64, prior: &str, data: Value) -> (String, String) {
    let ixn = ask(
        "interact",
        json!({ "pre": pre, "sn": sn, "prior": prior, "data": data }),
    );
    (sign(party, pre, &s(&ixn["event"])), s(&ixn["said"]))
}

#[test]
fn watchers_are_compared_and_a_fork_is_judged() {
    let (party, pre, inception) = controller(SALT, &[]);
    ask(
        "party.take",
        json!({ "party": party, "stream": inception, "local": true }),
    );
    let (first, _) = interaction(party, &pre, 1, &pre, json!([]));
    let (second, _) = interaction(party, &pre, 1, &pre, json!([{ "d": pre }]));

    let watchers: Vec<u64> = (0..2).map(|_| open(json!({ "kind": "watcher" }))).collect();
    for watcher in &watchers {
        let taken = ask(
            "party.take",
            json!({ "party": watcher, "stream": inception }),
        );
        assert_eq!(taken["taken"][0]["outcome"], "accepted");
    }
    let poll = |quorum: u64| {
        ask(
            "party.poll",
            json!({ "parties": watchers, "pre": pre, "quorum": quorum }),
        )
    };
    assert_eq!(poll(2)["agreement"], "agreed");
    assert_eq!(poll(3)["agreement"], "short");
    ask(
        "party.take",
        json!({ "party": watchers[0], "stream": first }),
    );
    assert_eq!(poll(2)["agreement"], "lagging");
    ask(
        "party.take",
        json!({ "party": watchers[1], "stream": second }),
    );
    let conflict = poll(2);
    assert_eq!(
        (conflict["agreement"].clone(), conflict["sn"].clone()),
        (json!("conflict"), json!(1))
    );

    // A juror that sees both versions holds evidence, and a judge with only the inception
    // finds it proven.
    let juror = open(json!({}));
    let seen = ask(
        "party.take",
        json!({ "party": juror, "stream": format!("{inception}{first}{second}") }),
    );
    assert_eq!(seen["taken"][2]["outcome"], "fork");
    let examined = ask("party.examine", json!({ "party": juror, "pre": pre }));
    assert_eq!(examined["found"], 1);
    let evidence = &examined["evidence"][0];
    let judge = open(json!({}));
    ask("party.take", json!({ "party": judge, "stream": inception }));
    let verdict = ask(
        "party.judge",
        json!({ "party": judge, "held": evidence["held"], "other": evidence["other"] }),
    );
    assert_eq!(
        (verdict["duplicitous"].clone(), verdict["sn"].clone()),
        (json!(true), json!(1))
    );
    let unproven = ask(
        "party.judge",
        json!({ "party": judge, "held": evidence["held"], "other": evidence["held"] }),
    );
    assert_eq!(unproven["duplicitous"], false);
    // The juror's evidence is in its records.
    let records = ask("party.export", json!({ "party": juror }))["records"].clone();
    let again = open(json!({ "records": records }));
    assert_eq!(
        ask("party.examine", json!({ "party": again, "pre": pre }))["evidence"],
        examined["evidence"]
    );
}

#[test]
fn a_verifier_party_checks_a_credential_and_reads_endpoints_and_notices() {
    let (issuer, pre, inception) = controller(SALT, &[]);
    ask(
        "party.take",
        json!({ "party": issuer, "stream": inception, "local": true }),
    );
    let anchor = |made: &Value, sn: u64, at: u64, prior: &str| {
        let seal = ask(
            "seal",
            json!({ "pre": made["pre"], "sn": sn, "said": made["said"] }),
        );
        let (message, said) = interaction(issuer, &pre, at, prior, json!([seal["seal"]]));
        ask(
            "party.take",
            json!({ "party": issuer, "stream": message, "local": true }),
        );
        (message, said)
    };
    let vcp = ask("registry", json!({ "issuer": pre, "nonce": SALT }));
    let registry = s(&vcp["pre"]);
    let (first, at_1) = anchor(&vcp, 0, 1, &pre);
    let made = ask(
        "credential",
        json!({
            "issuer": pre, "schema": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
            "registry": registry, "dt": DT, "data": { "grade": 86 },
        }),
    );
    let said = s(&made["said"]);
    let mut iss = ask(
        "issue",
        json!({ "credential": said, "registry": registry, "dt": DT }),
    );
    iss["pre"] = json!(said);
    let (second, at_2) = anchor(&iss, 0, 2, &at_1);

    // A verifier with no keys takes the log, the registry events and the credential in one
    // stream, each in its own form.
    let verifier = open(json!({}));
    let stream = format!(
        "{inception}{first}{second}{}{}{}",
        s(&vcp["event"]),
        s(&iss["event"]),
        s(&made["credential"])
    );
    let taken = ask("party.take", json!({ "party": verifier, "stream": stream }));
    assert_eq!(taken["refused"], json!([]), "{taken}");
    assert_eq!(taken["taken"].as_array().unwrap().len(), 6);
    assert_eq!(taken["taken"][5]["outcome"], "held");
    let report = ask(
        "party.verify",
        json!({ "party": verifier, "credential": said }),
    )["report"]
        .clone();
    assert_eq!(report["ok"], true, "{report}");
    let standing = ask(
        "party.registry",
        json!({ "party": verifier, "registry": registry, "credential": said }),
    );
    assert_eq!(standing["status"]["state"], "issued");

    // The issuers trusted and when a registry was last asked for, with a party and without.
    let texts = |v: &Value| v.as_array().unwrap().iter().map(s).collect::<Vec<_>>();
    let open_questions = texts(&report["unchecked"]);
    assert_eq!(open_questions.len(), 3, "{open_questions:?}");
    assert_eq!(
        (&report["trusted"], &report["state_as_of"]),
        (&Value::Null, &Value::Null)
    );
    let root = s(&report["issuer"]);
    let verified = |mut terms: Value, operation: &str| {
        let more = match operation {
            "party.verify" => json!({ "party": verifier, "credential": said }),
            _ => json!({
                "messages": format!("{inception}{first}{second}"),
                "registry_events": [vcp["event"], iss["event"]],
                "credentials": [made["credential"]],
            }),
        };
        let all = terms.as_object_mut().unwrap();
        all.extend(more.as_object().unwrap().clone());
        let answer = answer(operation, terms);
        match operation {
            "party.verify" => answer["report"].clone(),
            _ => answer["reports"][0].clone(),
        }
    };
    for operation in ["party.verify", "verify"] {
        let report = verified(
            json!({ "trusted": [root], "asked": { (registry.clone()): DT } }),
            operation,
        );
        assert_eq!(report["ok"], true, "{operation}: {report}");
        assert_eq!(report["trusted"], root.as_str());
        assert_eq!(report["registry"], registry.as_str());
        assert_eq!(
            (&report["asked_at"], &report["state_as_of"]),
            (&json!(DT), &json!(DT))
        );
        // What is left is the schema, which was not given.
        assert_eq!(texts(&report["unchecked"]).len(), 1, "{report}");
        for no_one in [json!([]), json!([registry])] {
            let report = verified(json!({ "trusted": no_one }), operation);
            assert_eq!(report["ok"], false, "{operation}: {report}");
        }
        // Arguments that cannot be read are refused, and never taken as not given.
        for wrong in [
            json!({ "trusted": root }),
            json!({ "trusted": [1] }),
            json!({ "asked": DT }),
            json!({ "asked": { (registry.clone()): 1 } }),
        ] {
            assert_eq!(verified(wrong, operation), Value::Null, "{operation}");
        }
    }

    // The same parts with the registry's events ahead of the log that anchors them, as a chain
    // that keripy exports has them: in one stream, or in two with the party's records exported
    // and opened between them. An event waits, unread as an issuance, until its anchor comes.
    let state = |party: &Value| {
        ask(
            "party.registry",
            json!({ "party": party, "registry": registry, "credential": said }),
        )["status"]["state"]
            .clone()
    };
    let (early, late) = (
        format!(
            "{}{}{}",
            s(&iss["event"]),
            s(&vcp["event"]),
            s(&made["credential"])
        ),
        format!("{inception}{first}{second}"),
    );
    let one = json!(open(json!({})));
    let taken = ask(
        "party.take",
        json!({ "party": one, "stream": format!("{early}{late}") }),
    );
    assert_eq!(taken["refused"], json!([]), "{taken}");
    assert_eq!(state(&one), "issued");
    let two = json!(open(json!({})));
    let taken = ask("party.take", json!({ "party": two, "stream": early }));
    assert_eq!(taken["refused"], json!([]), "{taken}");
    for event in 0..2 {
        assert_eq!(taken["taken"][event]["outcome"], "escrowed", "{taken}");
    }
    assert_ne!(state(&two), "issued");
    let records = ask("party.export", json!({ "party": two }))["records"].clone();
    let two = json!(open(json!({ "records": records })));
    ask(
        "party.take",
        json!({ "party": two, "stream": format!("{inception}{first}") }),
    );
    assert_ne!(state(&two), "issued", "the issuance has no anchor yet");
    ask("party.take", json!({ "party": two, "stream": second }));
    assert_eq!(state(&two), "issued");
    let report = ask("party.verify", json!({ "party": two, "credential": said }));
    assert_eq!(report["report"]["ok"], true, "{report}");

    // After a revocation the same question gets another answer.
    let mut rev = ask(
        "revoke",
        json!({ "credential": said, "registry": registry, "prior": iss["said"], "dt": DT }),
    );
    rev["pre"] = json!(said);
    let (third, _) = anchor(&rev, 1, 3, &at_2);
    ask(
        "party.take",
        json!({ "party": verifier, "stream": format!("{third}{}", s(&rev["event"])) }),
    );
    let report = ask(
        "party.verify",
        json!({ "party": verifier, "credential": said }),
    )["report"]
        .clone();
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"]["state"], "revoked");

    // The registry's events come back as a stream, each with the place of its anchor, and
    // another verifier takes them with the issuer's log.
    let replayed = s(&ask(
        "party.log",
        json!({ "party": verifier, "registry": registry }),
    )["stream"]);
    let other = open(json!({}));
    let taken = ask(
        "party.take",
        json!({
            "party": other,
            "stream": format!("{inception}{first}{second}{third}{replayed}{}", s(&made["credential"])),
        }),
    );
    assert_eq!(taken["refused"], json!([]), "{taken}");
    let standing = ask(
        "party.registry",
        json!({ "party": other, "registry": registry, "credential": said }),
    );
    assert_eq!(standing["status"]["state"], "revoked", "{standing}");
    let one = s(&ask(
        "party.log",
        json!({ "party": verifier, "registry": registry, "credential": said }),
    )["stream"]);
    assert_eq!(one, replayed, "the registry holds one credential");
    assert!(
        refused("party.log", json!({ "party": verifier, "registry": pre }))
            .contains("holds no registry")
    );

    // The issuer names a mailbox, signed; the verifier holds the authorization once it has
    // the reply. A reply signed by a stranger is refused.
    let mailbox = ask("key", json!({ "seed": seed(77), "transferable": false }));
    let role = ask(
        "endpoint.role",
        json!({ "cid": pre, "role": "mailbox", "eid": mailbox["key"], "dt": DT }),
    );
    let signed = ask(
        "party.keeper.sign",
        json!({ "party": issuer, "pre": pre, "text": role["message"] }),
    );
    let stranger = ask("sign", json!({ "seed": seed(78), "text": role["message"] }));
    let forged = ask(
        "message",
        json!({ "event": role["message"], "signatures": [stranger["signature"]], "signer": pre }),
    );
    let taken = ask(
        "party.take",
        json!({ "party": verifier, "stream": forged["message"] }),
    );
    assert_eq!(taken["taken"], json!([]), "{taken}");
    let reply = s(&ask(
        "message",
        json!({ "event": role["message"], "signatures": signed["signatures"], "signer": pre }),
    )["message"]);
    let taken = ask("party.take", json!({ "party": verifier, "stream": reply }));
    assert_eq!(taken["taken"][0]["outcome"], "accepted", "{taken}");
    let held = ask(
        "party.endpoints",
        json!({ "party": verifier, "cid": pre, "role": "mailbox" }),
    );
    assert_eq!(held["authorized"], json!([mailbox["key"]]));

    // A key state notice from the issuer's log stands as "same" with the verifier, and as
    // "ahead" with a party that holds nothing.
    let notice = ask(
        "party.notice",
        json!({ "party": issuer, "pre": pre, "dt": DT }),
    )["notice"]
        .clone();
    assert_eq!(notice["s"], "3");
    assert_eq!(
        ask(
            "party.compare",
            json!({ "party": verifier, "notice": notice })
        )["standing"],
        "same"
    );
    let empty = open(json!({}));
    assert_eq!(
        ask("party.compare", json!({ "party": empty, "notice": notice }))["standing"],
        "ahead"
    );

    // The verifier's records hold all of it.
    let records = ask("party.export", json!({ "party": verifier }))["records"].clone();
    let again = open(json!({ "records": records }));
    let report = ask(
        "party.verify",
        json!({ "party": again, "credential": said }),
    )["report"]
        .clone();
    assert_eq!(report["status"]["state"], "revoked");
    let held = ask(
        "party.endpoints",
        json!({ "party": again, "cid": pre, "role": "mailbox" }),
    );
    assert_eq!(held["authorized"], json!([mailbox["key"]]));
}

fn take(party: u64, stream: &str, local: bool) -> Value {
    let taken = ask(
        "party.take",
        json!({ "party": party, "stream": stream, "local": local }),
    );
    assert_eq!(taken["refused"], json!([]), "{taken}");
    taken
}

/// An exchange message signed by its sender's keeper.
fn signed_by(party: u64, pre: &str, message: &Value) -> String {
    sign(party, pre, &s(&message["message"]))
}

#[test]
fn two_members_gather_signatures_on_a_group_event() {
    let (a, a_pre, a_icp) = controller(SALT, &[]);
    let (b, b_pre, b_icp) = controller("0AAwMTIzNDU2Nzg5YWJjZGVn", &[]);
    for party in [a, b] {
        take(party, &format!("{a_icp}{b_icp}"), true);
    }
    let key = |party: u64, pre: &str| {
        ask("party.state", json!({ "party": party, "pre": pre }))["identifier"]["keys"][0].clone()
    };
    let next = |n: u8| ask("key", json!({ "seed": seed(n) }))["digest"].clone();
    let group = ask(
        "incept",
        json!({
            "keys": [key(a, &a_pre), key(b, &b_pre)], "threshold": 2,
            "next": [next(61), next(62)], "next_threshold": 2,
        }),
    );
    let members = json!([a_pre, b_pre]);

    // The first member signs the group event and proposes it to the second.
    let mine = ask(
        "party.gather",
        json!({ "party": a, "event": group["event"], "member": a_pre }),
    );
    assert_eq!(mine["ready"], false);
    let proposal = ask(
        "group.propose",
        json!({
            "member": a_pre, "dt": DT, "signing": members, "rotating": members, "event": group["event"],
        }),
    );
    let member_signature = ask(
        "party.keeper.sign",
        json!({ "party": a, "pre": a_pre, "text": proposal["message"] }),
    )["signatures"][0]
        .clone();
    let sent = ask(
        "party.gather",
        json!({
            "party": a, "event": group["event"], "member": a_pre,
            "proposal": proposal["message"], "member_signature": member_signature,
        }),
    );
    // The second member takes the proposal, which starts its own gathering, and signs.
    let taken = take(b, &s(&sent["message"]), false);
    assert_eq!(taken["taken"][0]["outcome"], "checked");
    let theirs = ask(
        "party.gather",
        json!({ "party": b, "event": group["event"], "member": b_pre }),
    );
    assert_eq!(theirs["ready"], true);
    ask("party.own", json!({ "party": b, "pre": group["pre"] }));
    let accepted = take(b, &s(&theirs["complete"]), true);
    assert_eq!(accepted["taken"][0]["outcome"], "accepted");
    assert_eq!(
        ask("party.state", json!({ "party": b, "pre": group["pre"] }))["identifier"]["keys"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // A gathering in flight is in the records.
    let records = ask("party.export", json!({ "party": a }))["records"].clone();
    let again = open(json!({ "records": records }));
    let resumed = ask(
        "party.gather",
        json!({ "party": again, "event": group["event"], "signatures": [theirs["signature"]] }),
    );
    assert_eq!(resumed["ready"], true);
}

#[test]
fn a_group_rotation_brings_in_a_key_the_prior_event_did_not_commit_to() {
    let party = open(json!({}));
    let key = |n: u8| ask("key", json!({ "seed": seed(n) }))["key"].clone();
    let next = |n: u8| ask("key", json!({ "seed": seed(n) }))["digest"].clone();
    let gather = |event: &Value, n: u8| {
        ask(
            "party.gather",
            json!({ "party": party, "event": event, "seed": seed(n) }),
        )
    };
    // Two keys now; the next threshold is met by one committed key alone.
    let group = ask(
        "incept",
        json!({
            "keys": [key(71), key(72)], "threshold": 2,
            "next": [next(73)], "next_threshold": 1,
        }),
    );
    gather(&group["event"], 71);
    let complete = gather(&group["event"], 72)["complete"].clone();
    ask("party.own", json!({ "party": party, "pre": group["pre"] }));
    take(party, &s(&complete), true);

    // The rotation puts a key the inception never committed to first, and the committed one
    // second: one signature meets the new threshold, but only the committed key meets the
    // prior next threshold.
    let rotation = ask(
        "rotate",
        json!({
            "pre": group["pre"], "sn": 1, "prior": group["said"],
            "keys": [key(74), key(73)], "threshold": 1,
            "next": [next(75)], "next_threshold": 1,
        }),
    );
    let brought_in = gather(&rotation["event"], 74);
    assert_eq!(brought_in["ready"], false, "{brought_in}");
    let committed = gather(&rotation["event"], 73);
    assert_eq!(committed["ready"], true, "{committed}");
    let taken = take(party, &s(&committed["complete"]), true);
    assert_eq!(taken["taken"][0]["outcome"], "accepted", "{taken}");
    let state = ask(
        "party.state",
        json!({ "party": party, "pre": group["pre"] }),
    );
    assert_eq!(state["identifier"]["sn"], 1, "{state}");
}

#[test]
fn every_gathering_of_a_party_is_kept_in_its_records() {
    let (a, a_pre, a_icp) = controller(SALT, &[]);
    let (b, b_pre, b_icp) = controller("0AAwMTIzNDU2Nzg5YWJjZGVn", &[]);
    for party in [a, b] {
        take(party, &format!("{a_icp}{b_icp}"), true);
    }
    let key = |pre: &str| {
        ask("party.state", json!({ "party": a, "pre": pre }))["identifier"]["keys"][0].clone()
    };
    let next = |n: u8| ask("key", json!({ "seed": seed(n) }))["digest"].clone();
    // Two groups of the same members, each with an event in gathering.
    let events: Vec<Value> = [(61, 62), (63, 64)]
        .into_iter()
        .map(|(x, y)| {
            ask(
                "incept",
                json!({
                    "keys": [key(&a_pre), key(&b_pre)], "threshold": 2,
                    "next": [next(x), next(y)], "next_threshold": 2,
                }),
            )["event"]
                .clone()
        })
        .collect();
    for event in &events {
        ask(
            "party.gather",
            json!({ "party": a, "event": event, "member": a_pre }),
        );
    }
    let records = ask("party.export", json!({ "party": a }))["records"].clone();
    let again = open(json!({ "records": records }));
    for event in &events {
        let theirs = ask(
            "party.gather",
            json!({ "party": b, "event": event, "member": b_pre }),
        );
        let resumed = ask(
            "party.gather",
            json!({ "party": again, "event": event, "signatures": [theirs["signature"]] }),
        );
        assert_eq!(resumed["ready"], true, "{resumed}");
    }
}

#[test]
fn a_credential_is_granted_and_admitted_and_a_message_waits_for_its_signers_log() {
    let (issuer, i_pre, i_icp) = controller(SALT, &[]);
    let (holder, h_pre, h_icp) = controller("0AAwMTIzNDU2Nzg5YWJjZGVn", &[]);
    take(issuer, &i_icp, true);
    take(holder, &h_icp, true);

    // A message from a party whose log is not held waits, and is released when the log comes.
    let news = ask(
        "routed.reply",
        json!({ "sender": i_pre, "dt": DT, "route": "/news", "a": { "d": "", "word": "hello" } }),
    );
    let signed = ask(
        "party.keeper.sign",
        json!({ "party": issuer, "pre": i_pre, "text": news["message"] }),
    );
    let reply = ask(
        "message",
        json!({ "event": news["message"], "signatures": signed["signatures"], "signer": i_pre }),
    );
    let early = take(holder, &s(&reply["message"]), false);
    assert_eq!(early["taken"][0]["outcome"], "waits");
    assert_eq!(
        ask("party.waiting", json!({ "party": holder }))["waiting"][0]["said"],
        news["said"]
    );
    let later = take(holder, &i_icp, false);
    assert_eq!(later["released"][0]["outcome"], "checked");
    assert_eq!(later["released"][0]["by"], json!([i_pre]));
    take(issuer, &h_icp, false);

    // The issuer makes a credential with no registry and seals its digest in its log.
    let made = ask(
        "credential",
        json!({
            "issuer": i_pre, "recipient": h_pre, "schema": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
            "dt": DT, "data": { "grade": 86 },
        }),
    );
    let (anchor, _) = interaction(issuer, &i_pre, 1, &i_pre, json!([{ "d": made["said"] }]));
    take(issuer, &anchor, true);

    // It grants the credential; the holder checks it and admits it; the issuer sees the answer.
    let grant = ask(
        "ipex.grant",
        json!({ "from": i_pre, "to": h_pre, "dt": DT, "credential": made["credential"] }),
    );
    let granted = take(
        holder,
        &format!("{anchor}{}", signed_by(issuer, &i_pre, &grant)),
        false,
    );
    // The grant's credential is taken as a part of it, before the grant, and is then held.
    let taken = granted["taken"].as_array().unwrap();
    assert_eq!(taken[1]["part_of"], grant["said"], "{granted}");
    assert_eq!(taken[1]["outcome"], "held", "{granted}");
    assert_eq!(taken[2]["message"]["said"], grant["said"], "{granted}");
    assert_eq!(taken[2]["outcome"], "checked", "{granted}");
    let verified = ask(
        "party.verify",
        json!({ "party": holder, "credential": made["said"] }),
    );
    assert_eq!(verified["report"]["said"], made["said"], "{verified}");
    let held = ask(
        "party.ipex",
        json!({ "party": holder, "said": grant["said"] }),
    );
    assert_eq!(
        (held["step"].clone(), held["answered"].clone()),
        (json!("/ipex/grant"), json!(false))
    );
    let report = ask(
        "party.admit",
        json!({ "party": holder, "grant": grant["said"] }),
    )["report"]
        .clone();
    assert_eq!(report["ok"], true, "{report}");
    for (root, held) in [(&i_pre, true), (&h_pre, false)] {
        let report = ask(
            "party.admit",
            json!({ "party": holder, "grant": grant["said"], "trusted": [root] }),
        )["report"]
            .clone();
        assert_eq!(report["ok"], held, "{report}");
    }
    let admit = ask(
        "ipex.admit",
        json!({ "from": h_pre, "to": i_pre, "dt": DT, "answers": grant["message"] }),
    );
    let admitted = signed_by(holder, &h_pre, &admit);
    take(issuer, &signed_by(issuer, &i_pre, &grant), true);
    assert_eq!(
        take(issuer, &admitted, false)["taken"][0]["outcome"],
        "checked"
    );
    let seen = ask(
        "party.ipex",
        json!({ "party": issuer, "said": grant["said"] }),
    );
    assert_eq!(seen["answered"], true);
    let thread = ask(
        "party.ipex",
        json!({ "party": issuer, "said": admit["said"] }),
    )["thread"]
        .clone();
    assert_eq!(thread.as_array().unwrap().len(), 2);
    assert_eq!(thread[0]["said"], grant["said"]);
    // An admit that answers nothing held is refused.
    // At a party that holds neither log the admit waits; once its signer's log comes it is
    // offered again, and refused, since it answers no grant held there.
    let stray = open(json!({}));
    assert_eq!(
        take(stray, &admitted, false)["taken"][0]["outcome"],
        "waits"
    );
    let released = take(stray, &h_icp, false)["released"].clone();
    assert_eq!(released[0]["outcome"], "refused", "{released}");
    assert_eq!(
        ask("party.waiting", json!({ "party": stray }))["waiting"],
        json!([])
    );
}

#[test]
fn a_grant_carries_the_attachments_of_each_part_it_embeds() {
    let (issuer, i_pre, i_icp) = controller(SALT, &[]);
    let (_, h_pre, _) = controller("0AAwMTIzNDU2Nzg5YWJjZGVn", &[]);
    take(issuer, &i_icp, true);
    let made = ask(
        "credential",
        json!({
            "issuer": i_pre, "recipient": h_pre, "schema": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
            "dt": DT, "data": { "grade": 86 },
        }),
    );
    let (anchor, _) = interaction(issuer, &i_pre, 1, &i_pre, json!([{ "d": made["said"] }]));

    // The anchor is given as it travels, signed; the credential has no attachments.
    let grant = ask(
        "ipex.grant",
        json!({ "from": i_pre, "to": h_pre, "dt": DT, "credential": made["credential"], "anchor": anchor }),
    );
    assert_eq!(
        grant["parts"],
        json!([{ "path": "-e-anc", "message": anchor }])
    );
    let signed = ask(
        "party.keeper.sign",
        json!({ "party": issuer, "pre": i_pre, "text": grant["message"] }),
    );
    let sent = ask(
        "message",
        json!({ "event": grant["message"], "signatures": signed["signatures"], "signer": i_pre, "parts": grant["parts"] }),
    );
    let read = openkeri::event::Message::parse_bytes(s(&sent["message"]).as_bytes())
        .unwrap()
        .remove(0);
    let anchored = openkeri::event::Message::parse_bytes(anchor.as_bytes())
        .unwrap()
        .remove(0);
    assert_eq!(read.pathed.len(), 1);
    assert_eq!(read.pathed[0].path, "-e-anc");
    assert_eq!(read.pathed[0].signatures, anchored.signatures);
    assert_eq!(read.pathed[0].message(&read.event).unwrap(), anchored);

    // A part with no message is refused.
    let bare = refused(
        "message",
        json!({ "event": grant["message"], "signatures": signed["signatures"], "parts": [{ "path": "-e-anc" }] }),
    );
    assert!(bare.contains("'path' and its 'message'"), "{bare}");
}

#[test]
fn a_delegator_approves_a_bulk_copy_is_proved_and_an_observer_serves_a_registry() {
    let (delegator, d_pre, d_icp) = controller(SALT, &[]);
    take(delegator, &d_icp, true);

    // A delegated inception is checked by the delegator's party, which gives the seal to anchor.
    let delegate = open(json!({}));
    ask(
        "party.keeper",
        json!({ "party": delegate, "salt": "0AAwMTIzNDU2Nzg5YWJjZGVn", "tier": "test" }),
    );
    let keys = ask("party.keeper.incept", json!({ "party": delegate }));
    let dip = ask(
        "incept",
        json!({ "keys": keys["keys"], "next": keys["next"], "delegator": d_pre }),
    );
    let e_pre = s(&dip["pre"]);
    ask(
        "party.keeper.rename",
        json!({ "party": delegate, "old": keys["keys"][0], "new": e_pre }),
    );
    let request = sign(delegate, &e_pre, &s(&dip["event"]));
    let approved = ask(
        "party.approve",
        json!({ "party": delegator, "message": request, "local": true }),
    );
    assert_eq!(approved["seal"]["i"], e_pre);
    assert_eq!(
        ask(
            "party.approval",
            json!({ "party": delegator, "delegator": d_pre, "event": dip["event"] })
        )["approved"],
        false
    );
    let (anchor, at_1) = interaction(delegator, &d_pre, 1, &d_pre, json!([approved["seal"]]));
    take(delegator, &anchor, true);
    let approval = ask(
        "party.approval",
        json!({ "party": delegator, "delegator": d_pre, "event": dip["event"] }),
    );
    assert_eq!(approval["approved"], true);

    // A set issued in bulk is sealed in the issuer's log, and one copy is proved to a verifier
    // both ways: with the list of blinded digests, and with a proof under the Merkle root.
    let set = ask(
        "bulk.issue",
        json!({
            "issuer": d_pre, "schema": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q", "dt": DT,
            "data": { "grade": 86 }, "copies": 3, "salt": SALT, "tier": "test", "version": 2,
        }),
    );
    let (sealed, _) = interaction(
        delegator,
        &d_pre,
        2,
        &at_1,
        json!([set["seal"], set["root_seal"]]),
    );
    take(delegator, &sealed, true);
    let verifier = open(json!({}));
    take(verifier, &format!("{d_icp}{anchor}{sealed}"), false);
    let copy = &set["copies"][1];
    let listed = ask(
        "party.bulk",
        json!({ "party": verifier, "credential": copy["credential"], "factor": copy["factor"], "blinded": set["blinded"] }),
    );
    assert_eq!(listed["anchored_at"], 2);
    let in_tree = ask(
        "party.bulk",
        json!({ "party": verifier, "credential": copy["credential"], "factor": copy["factor"], "inclusion": copy["inclusion"] }),
    );
    assert_eq!(in_tree["anchored_at"], 2);
    refused(
        "party.bulk",
        json!({ "party": verifier, "credential": copy["credential"], "factor": set["copies"][0]["factor"], "blinded": set["blinded"] }),
    );

    // An observer takes a log and a registry and serves the registry's events.
    let vcp = ask("registry", json!({ "issuer": d_pre, "nonce": SALT }));
    let seal = ask(
        "seal",
        json!({ "pre": vcp["pre"], "sn": 0, "said": vcp["said"] }),
    );
    let (third, _) = interaction(
        delegator,
        &d_pre,
        3,
        &s(
            &ask("party.state", json!({ "party": delegator, "pre": d_pre }))["identifier"]
                ["events"][2]["said"],
        ),
        json!([seal["seal"]]),
    );
    let observer = open(json!({ "kind": "observer" }));
    let taken = take(
        observer,
        &format!("{d_icp}{anchor}{sealed}{third}{}", s(&vcp["event"])),
        false,
    );
    assert_eq!(taken["taken"][4]["outcome"], "accepted", "{taken}");
    let served = ask(
        "party.request",
        json!({ "party": observer, "path": format!("/query?typ=tel&reg={}", s(&vcp["pre"])), "now": DT }),
    );
    assert_eq!(served["status"], 200);
    assert!(s(&served["body"]).contains(&s(&vcp["said"])));

    // A registrar party owes its ledger nothing until an event names it.
    let registrar = open(
        json!({ "kind": "registrar", "pre": ask("key", json!({ "seed": seed(90), "transferable": false }))["key"] }),
    );
    assert_eq!(
        ask("party.due", json!({ "party": registrar }))["due"],
        json!([])
    );
    assert!(refused("party.due", json!({ "party": observer })).contains("registrar"));
}

#[test]
fn a_party_follows_a_registry_of_the_specification_through_a_blinded_update() {
    let (issuer, pre, inception) = controller(SALT, &[]);
    take(issuer, &inception, true);
    let nonce = s(&ask(
        "salt.nonce",
        json!({ "salt": SALT, "path": "registry", "tier": "test" }),
    )["nonce"]);
    let rip = ask(
        "registry.incept",
        json!({ "issuer": pre, "nonce": nonce, "dt": DT, "version": 2 }),
    );
    let rd = s(&rip["registry"]);
    let credential = s(&ask(
        "credential",
        json!({
            "issuer": pre, "schema": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q", "registry": rd,
            "dt": DT, "data": { "grade": 86 }, "version": 2,
        }),
    )["said"]);
    let blind = s(&ask(
        "registry.blind",
        json!({ "salt": SALT, "sn": 1, "tier": "test" }),
    )["nonce"]);
    let block = ask(
        "registry.block",
        json!({ "nonce": blind, "credential": credential, "state": "issued" }),
    );
    let bup = ask(
        "registry.update",
        json!({ "registry": rd, "sn": 1, "prior": rd, "dt": DT, "block": block["said"], "version": 2 }),
    );
    let (first, at_1) = interaction(issuer, &pre, 1, &pre, json!([rip["seal"]]));
    let (second, _) = interaction(issuer, &pre, 2, &at_1, json!([bup["seal"]]));

    let verifier = open(json!({}));
    let stream = format!(
        "{inception}{first}{second}{}{}",
        s(&rip["event"]),
        s(&bup["event"])
    );
    assert_eq!(
        take(verifier, &stream, false)["taken"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    // Until the block is disclosed the state is not known; after, it is.
    let ask_state = || {
        ask(
            "party.registry",
            json!({ "party": verifier, "registry": rd, "credential": credential }),
        )["stated"]
            .clone()
    };
    assert_eq!(ask_state()["known"], false);
    assert_eq!(
        ask(
            "party.disclose",
            json!({ "party": verifier, "registry": rd, "attachment": block["attachment"] })
        )["disclosed"],
        1
    );
    let stated = ask_state();
    assert_eq!(
        (stated["known"].clone(), stated["state"].clone()),
        (json!(true), json!("issued"))
    );
}

/// A party gives a registry of the specification back as a stream: each event with the place of
/// its anchor, and each blinded update with the block it holds for it. Named for one credential,
/// the stream leaves out the blocks of any other.
#[test]
fn a_party_gives_a_registry_of_the_specification_with_its_blocks() {
    let (issuer, pre, inception) = controller(SALT, &[]);
    take(issuer, &inception, true);
    let nonce = s(&ask(
        "salt.nonce",
        json!({ "salt": SALT, "path": "registry", "tier": "test" }),
    )["nonce"]);
    let rip = ask(
        "registry.incept",
        json!({ "issuer": pre, "nonce": nonce, "dt": DT, "version": 2 }),
    );
    let rd = s(&rip["registry"]);
    let made = |grade: u64| {
        s(&ask(
            "credential",
            json!({
                "issuer": pre, "schema": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
                "registry": rd, "dt": DT, "data": { "grade": grade }, "version": 2,
            }),
        )["said"])
    };
    let (first, second) = (made(86), made(91));
    // A placeholder, then each credential issued, each event anchored in its own interaction.
    let mut stream = inception.clone();
    let (rip_anchor, mut prior_kel) = interaction(issuer, &pre, 1, &pre, json!([rip["seal"]]));
    take(issuer, &rip_anchor, true);
    take(issuer, &s(&rip["event"]), true);
    stream.push_str(&rip_anchor);
    let mut prior = rd.clone();
    for (sn, credential) in [(1u64, ""), (2, first.as_str()), (3, second.as_str())] {
        let blind = s(&ask(
            "registry.blind",
            json!({ "salt": SALT, "sn": sn, "tier": "test" }),
        )["nonce"]);
        let state = if credential.is_empty() { "" } else { "issued" };
        let block = ask(
            "registry.block",
            json!({ "nonce": blind, "credential": credential, "state": state }),
        );
        let bup = ask(
            "registry.update",
            json!({ "registry": rd, "sn": sn, "prior": prior, "dt": DT, "block": block["said"], "version": 2 }),
        );
        let (anchor, said) = interaction(issuer, &pre, sn + 1, &prior_kel, json!([bup["seal"]]));
        take(issuer, &anchor, true);
        take(
            issuer,
            &format!("{}{}", s(&bup["event"]), s(&block["attachment"])),
            true,
        );
        stream.push_str(&anchor);
        prior = s(&bup["said"]);
        prior_kel = said;
    }
    let state = |party: u64, credential: &str| {
        ask(
            "party.registry",
            json!({ "party": party, "registry": rd, "credential": credential }),
        )["stated"]
            .clone()
    };

    // The whole registry, with every block: a verifier reads both credentials.
    let whole = s(&ask("party.log", json!({ "party": issuer, "registry": rd }))["stream"]);
    assert_eq!(whole.matches("\"t\":\"bup\"").count(), 3);
    let verifier = open(json!({}));
    take(verifier, &format!("{stream}{whole}"), false);
    assert_eq!(state(verifier, &first)["state"], "issued");
    assert_eq!(state(verifier, &second)["state"], "issued");

    // For the first credential: the second's block stays with the issuer, so the second's state
    // is not known, and neither is the first's, since a later event may change it.
    let one = s(&ask(
        "party.log",
        json!({ "party": issuer, "registry": rd, "credential": first }),
    )["stream"]);
    assert!(one.len() < whole.len());
    let other = open(json!({}));
    take(other, &format!("{stream}{one}"), false);
    assert_eq!(state(other, &second)["known"], false);
    assert_eq!(state(other, &first)["known"], false);
    assert!(
        refused("party.log", json!({ "party": issuer, "registry": first })).contains("no registry")
    );
}

/// The issuer seals the salt of a blinded registry to the holder's key; the holder opens it
/// with its keeper, and the salt opens the updates it took without their blocks.
#[test]
fn a_salt_sealed_to_the_holder_opens_the_blinded_updates_it_holds() {
    let (issuer, pre, inception) = controller(SALT, &[]);
    let (holder, h_pre, h_icp) = controller("0AAwMTIzNDU2Nzg5YWJjZGVn", &[]);
    take(issuer, &inception, true);
    take(holder, &h_icp, true);
    let nonce = s(&ask(
        "salt.nonce",
        json!({ "salt": SALT, "path": "registry", "tier": "test" }),
    )["nonce"]);
    let rip = ask(
        "registry.incept",
        json!({ "issuer": pre, "nonce": nonce, "dt": DT, "version": 2 }),
    );
    let rd = s(&rip["registry"]);
    let credential = s(&ask(
        "credential",
        json!({
            "issuer": pre, "schema": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
            "registry": rd, "dt": DT, "data": { "grade": 86 }, "version": 2,
        }),
    )["said"]);
    let (rip_anchor, prior_kel) = interaction(issuer, &pre, 1, &pre, json!([rip["seal"]]));
    let blind = s(&ask(
        "registry.blind",
        json!({ "salt": SALT, "sn": 1, "tier": "test" }),
    )["nonce"]);
    let block = ask(
        "registry.block",
        json!({ "nonce": blind, "credential": credential, "state": "issued" }),
    );
    let bup = ask(
        "registry.update",
        json!({ "registry": rd, "sn": 1, "prior": rd, "dt": DT, "block": block["said"], "version": 2 }),
    );
    let (bup_anchor, _) = interaction(issuer, &pre, 2, &prior_kel, json!([bup["seal"]]));

    // The holder takes the registry without the block: the state is hidden.
    take(
        holder,
        &format!(
            "{inception}{rip_anchor}{bup_anchor}{}{}",
            s(&rip["event"]),
            s(&bup["event"])
        ),
        false,
    );
    let stated = |party: u64| {
        ask(
            "party.registry",
            json!({ "party": party, "registry": rd, "credential": credential }),
        )["stated"]
            .clone()
    };
    assert_eq!(stated(holder)["known"], false);

    // The salt, sealed to the holder's key, opens only with the holder's keeper.
    let key = openkeri::event::Message::parse_bytes(h_icp.as_bytes()).unwrap()[0]
        .event
        .ked["k"][0]
        .clone();
    let sealed = ask("cipher.encrypt", json!({ "key": key, "secret": SALT }));
    assert!(!s(&sealed["cipher"]).contains(SALT));
    assert!(refused(
        "party.keeper.decrypt",
        json!({ "party": issuer, "pre": h_pre, "cipher": sealed["cipher"] })
    )
    .contains("does not hold"));
    let opened = ask(
        "party.keeper.decrypt",
        json!({ "party": holder, "pre": h_pre, "cipher": sealed["cipher"] }),
    );
    assert_eq!(opened["plain"], SALT);
    let disclosed = ask(
        "party.disclose",
        json!({ "party": holder, "registry": rd, "salt": opened["plain"], "tier": "test", "credentials": [credential] }),
    );
    assert_eq!(disclosed["disclosed"], 1);
    assert_eq!(stated(holder)["state"], "issued");
}

/// The blocks that open a blinded update travel attached to it, in a `-a` group: a party that
/// takes the update with them reads the state, and the message writes them back as it read them.
#[test]
fn blinded_blocks_attached_to_an_update_open_it() {
    let (issuer, pre, inception) = controller(SALT, &[]);
    take(issuer, &inception, true);
    let nonce = s(&ask(
        "salt.nonce",
        json!({ "salt": SALT, "path": "registry", "tier": "test" }),
    )["nonce"]);
    let rip = ask(
        "registry.incept",
        json!({ "issuer": pre, "nonce": nonce, "dt": DT, "version": 2 }),
    );
    let rd = s(&rip["registry"]);
    let credential = s(&ask(
        "credential",
        json!({
            "issuer": pre, "schema": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q", "registry": rd,
            "dt": DT, "data": { "grade": 86 }, "version": 2,
        }),
    )["said"]);
    let blind = s(&ask(
        "registry.blind",
        json!({ "salt": SALT, "sn": 1, "tier": "test" }),
    )["nonce"]);
    let block = ask(
        "registry.block",
        json!({ "nonce": blind, "credential": credential, "state": "issued" }),
    );
    let bup = ask(
        "registry.update",
        json!({ "registry": rd, "sn": 1, "prior": rd, "dt": DT, "block": block["said"], "version": 2 }),
    );
    let (first, at_1) = interaction(issuer, &pre, 1, &pre, json!([rip["seal"]]));
    let (second, _) = interaction(issuer, &pre, 2, &at_1, json!([bup["seal"]]));

    // The update with its block attached reads back with the block, and writes the same text.
    let attached = format!("{}{}", s(&bup["event"]), s(&block["attachment"]));
    let read = openkeri::event::Message::parse_stream(&attached).unwrap();
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].blinded.len(), 1);
    assert_eq!(read[0].encode().unwrap(), attached);

    let verifier = open(json!({}));
    let stream = format!("{inception}{first}{second}{}{attached}", s(&rip["event"]));
    assert_eq!(
        take(verifier, &stream, false)["taken"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    let stated = ask(
        "party.registry",
        json!({ "party": verifier, "registry": rd, "credential": credential }),
    )["stated"]
        .clone();
    assert_eq!(
        (stated["known"].clone(), stated["state"].clone()),
        (json!(true), json!("issued"))
    );
}

/// A keeper's secrets are sealed again under a new seed: its records open with the new seed and
/// sign as before, and no longer open with the old one; without a seed, they are in the clear.
#[test]
fn a_keeper_is_sealed_again_under_a_new_seed() {
    let party = open(json!({}));
    let first = ask(
        "party.keeper",
        json!({ "party": party, "salt": SALT, "tier": "test", "keeper_seed": seed(1) }),
    );
    let keys = ask("party.keeper.incept", json!({ "party": party }));
    let pre = s(&keys["keys"][0]);
    let before = ask(
        "party.keeper.sign",
        json!({ "party": party, "pre": pre, "text": "hello" }),
    );
    let moved = ask(
        "party.keeper.protect",
        json!({ "party": party, "keeper_seed": seed(2) }),
    );
    assert_ne!(moved["aeid"], first["aeid"]);
    let records = ask("party.export", json!({ "party": party }))["records"].clone();
    assert!(!records.to_string().contains(SALT));
    let again = open(json!({ "records": records, "keeper_seed": seed(2) }));
    assert_eq!(
        ask(
            "party.keeper.sign",
            json!({ "party": again, "pre": pre, "text": "hello" })
        ),
        before
    );
    refused(
        "party.open",
        json!({ "records": records, "keeper_seed": seed(1) }),
    );

    let clear = ask("party.keeper.protect", json!({ "party": again }));
    assert_eq!(clear["aeid"], "");
    let records = ask("party.export", json!({ "party": again }))["records"].clone();
    let open_again = open(json!({ "records": records }));
    assert_eq!(
        ask(
            "party.keeper.sign",
            json!({ "party": open_again, "pre": pre, "text": "hello" })
        ),
        before
    );
}

/// Next keys held elsewhere: the online keeper's new key is made apart, and comes into use with
/// a rotation the offline keeper's key signs too, naming its place in the prior next keys.
#[test]
fn a_keeper_replaces_an_identifiers_keys_when_the_next_keys_are_held_elsewhere() {
    let tier = json!("test");
    let offline = open(json!({}));
    ask(
        "party.keeper",
        json!({ "party": offline, "tier": tier, "keeper_seed": seed(3) }),
    );
    let first = ask("party.keeper.incept", json!({ "party": offline }));
    let held = s(&first["keys"][0]);

    let online = open(json!({}));
    ask(
        "party.keeper",
        json!({ "party": online, "salt": SALT, "tier": tier, "keeper_seed": seed(1) }),
    );
    let keys = ask(
        "party.keeper.incept",
        json!({ "party": online, "next_count": 0 }),
    );
    let icp = ask(
        "incept",
        json!({
            "keys": keys["keys"], "next": [openkeri::keys::key_digest(&held)],
            "threshold": 1, "next_threshold": 1, "self_addressing": true,
        }),
    );
    let pre = s(&icp["pre"]);
    ask(
        "party.keeper.rename",
        json!({ "party": online, "old": keys["keys"][0], "new": pre }),
    );
    let take = |event: &Value, signatures: Vec<Value>| {
        let message = ask(
            "message",
            json!({ "event": event, "signatures": signatures }),
        );
        let taken = ask(
            "party.take",
            json!({ "party": online, "stream": message["message"], "local": true }),
        );
        taken["taken"][0]["outcome"].clone()
    };
    let sign = |party: &u64, pre: &str, event: &Value, places: Value| {
        let mut args = json!({ "party": party, "pre": pre, "text": event });
        if !places.is_null() {
            args["places"] = places;
        }
        ask("party.keeper.sign", args)["signatures"][0].clone()
    };
    assert_eq!(
        take(
            &icp["event"],
            vec![sign(&online, &pre, &icp["event"], Value::Null)]
        ),
        "accepted"
    );

    let fresh = ask(
        "party.keeper.incept",
        json!({ "party": online, "next_count": 0, "random": true }),
    );
    let new = s(&fresh["keys"][0]);
    let rot = ask(
        "rotate",
        json!({
            "pre": pre, "sn": 1, "prior": icp["said"], "keys": [new, held],
            "threshold": ["1", "0"], "next": first["next"], "next_threshold": 1,
        }),
    );
    // Refusals leave the keeper as it was.
    for (operation, args) in [
        ("party.keeper.replace", json!({ "pre": pre, "with": pre })),
        ("party.keeper.replace", json!({ "pre": pre, "with": "no" })),
        ("party.keeper.replace", json!({ "pre": "no", "with": new })),
        ("party.keeper.forget", json!({ "pre": "no" })),
        (
            "party.keeper.sign",
            json!({ "pre": pre, "text": "x", "places": [] }),
        ),
        (
            "party.keeper.sign",
            json!({ "pre": pre, "text": "x", "places": [{ "ondex": 0 }] }),
        ),
        (
            "party.keeper.sign",
            json!({ "pre": pre, "text": "x", "places": [{ "index": 0, "ondex": "0" }] }),
        ),
    ] {
        let mut args = args;
        args["party"] = json!(online);
        refused(operation, args);
    }
    let holder = ask("party.keeper.incept", json!({ "party": online }));
    let why = refused(
        "party.keeper.replace",
        json!({ "party": online, "pre": pre, "with": holder["keys"][0] }),
    );
    assert!(why.contains("has next keys"), "{why}");

    let by_offline = sign(
        &offline,
        &held,
        &rot["event"],
        json!([{ "index": 1, "ondex": 0 }]),
    );
    let replaced = ask(
        "party.keeper.replace",
        json!({ "party": online, "pre": pre, "with": new }),
    );
    assert_eq!(replaced["keys"], json!([new]));
    let by_online = sign(
        &online,
        &pre,
        &rot["event"],
        json!([{ "index": 0, "ondex": null }]),
    );
    assert_eq!(take(&rot["event"], vec![by_online, by_offline]), "accepted");

    // The new key signs alone from here on, and after the party is opened again.
    let ixn = ask(
        "interact",
        json!({ "pre": pre, "sn": 2, "prior": rot["said"], "data": [] }),
    );
    let records = ask("party.export", json!({ "party": online }))["records"].clone();
    let again = open(json!({ "records": records, "keeper_seed": seed(1) }));
    let signed = sign(&again, &pre, &ixn["event"], Value::Null);
    assert_eq!(take(&ixn["event"], vec![signed]), "accepted");

    // The record the key was made under is gone, and a record is erased with its seeds.
    let held = ask("party.keeper.identifiers", json!({ "party": online }));
    assert!(!held["identifiers"]
        .as_array()
        .unwrap()
        .contains(&json!(new)));
    let spare = ask(
        "party.keeper.incept",
        json!({ "party": online, "random": true }),
    );
    let key = s(&spare["keys"][0]);
    ask(
        "party.keeper.forget",
        json!({ "party": online, "pre": key }),
    );
    refused(
        "party.keeper.sign",
        json!({ "party": online, "pre": key, "text": "x" }),
    );
    let records = ask("party.export", json!({ "party": online }))["records"].to_string();
    let stored = |key: &str| {
        let found = serde_json::from_str::<Value>(&records).unwrap()["keeper/keep.keeper"][0][1]
            .as_str()
            .map(|v| String::from_utf8(cesr::b64_decode(v).unwrap()).unwrap())
            .unwrap();
        found.contains(key)
    };
    assert!(stored(&new));
    assert!(!stored(&key));
}

/// The seeds of the keys two replacements back are erased, and the last retired ones are kept.
#[test]
fn a_replaced_key_is_kept_one_rotation_longer() {
    use openkeri::keep::{Algo, Keeper, Terms};
    use openkeri::salt::Tier;
    let mut keeper = Keeper::new(Some(SALT), Tier::Test).unwrap();
    let first = keeper.incept(&Terms::default()).unwrap().keys[0].clone();
    let next = keeper.record(&first).unwrap().next.keys[0].clone();
    let mut alone = || {
        let terms = Terms {
            next_count: 0,
            algo: Algo::Randy,
            ..Default::default()
        };
        keeper.incept(&terms).unwrap().keys[0].clone()
    };
    let (second, third) = (alone(), alone());
    keeper.replace(&first, &second).unwrap();
    assert!(keeper.signer(&first).is_ok());
    assert!(keeper.signer(&next).is_err());
    keeper.replace(&first, &third).unwrap();
    assert!(keeper.signer(&first).is_err());
    assert!(keeper.signer(&second).is_ok());
    assert_eq!(keeper.record(&first).unwrap().new.keys, [third]);
}
