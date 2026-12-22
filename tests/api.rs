//! The JSON interface end to end, as a host uses it: two parties make their
//! identifiers and registries, one credential hangs from the other, and a
//! verifier with no keys checks the lot. Then each of three changes breaks it:
//! a revocation, a fork, and an event signed by a key that was rotated away.

use openkeri::api::call;
use openkeri::cesr;
use serde_json::{json, Value};

fn ask(operation: &str, arguments: Value) -> Value {
    let answer: Value = serde_json::from_str(&call(operation, &arguments.to_string())).unwrap();
    assert_eq!(answer["ok"], true, "{operation}: {answer}");
    answer
}

fn s(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

/// One party: its seeds by position, its identifier, and the messages and registry events it has published.
struct Party {
    seeds: Vec<String>,
    key: usize,
    pre: String,
    sn: u64,
    prior: String,
    registry: String,
    messages: String,
    registry_events: Vec<String>,
}

const DT: &str = "2027-03-15T00:00:00.000000+00:00";

impl Party {
    fn new(n: u8) -> Self {
        let seeds: Vec<String> = (0..3)
            .map(|i| cesr::encode(cesr::SEED, &[n + i; 32]).unwrap())
            .collect();
        let key = ask("key", json!({ "seed": seeds[0] }));
        let next = ask("key", json!({ "seed": seeds[1] }));
        let icp = ask(
            "incept",
            json!({ "keys": [key["key"]], "next": [next["digest"]] }),
        );
        let mut party = Self {
            seeds,
            key: 0,
            pre: s(&icp["pre"]),
            sn: 0,
            prior: s(&icp["said"]),
            registry: String::new(),
            messages: String::new(),
            registry_events: vec![],
        };
        party.publish(&s(&icp["event"]));
        let vcp = ask(
            "registry",
            json!({ "issuer": party.pre, "nonce": "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U" }),
        );
        party.registry = s(&vcp["pre"]);
        party.anchor(&vcp, 0);
        party
    }

    fn publish(&mut self, event: &str) {
        let signature = ask(
            "sign",
            json!({ "seed": self.seeds[self.key], "text": event }),
        );
        self.messages += &s(&ask(
            "message",
            json!({ "event": event, "signatures": [signature["signature"]] }),
        )["message"]);
    }

    /// Anchors a registry event in the party's log with an interaction, and publishes both.
    fn anchor(&mut self, made: &Value, sn: u64) {
        let seal = ask(
            "seal",
            json!({ "pre": made["pre"], "sn": sn, "said": made["said"] }),
        );
        let ixn = ask(
            "interact",
            json!({ "pre": self.pre, "sn": self.sn + 1, "prior": self.prior, "data": [seal["seal"]] }),
        );
        self.publish(&s(&ixn["event"]));
        self.sn += 1;
        self.prior = s(&ixn["said"]);
        self.registry_events.push(s(&made["event"]));
    }

    fn issue(&mut self, data: Value, edges: Value) -> Value {
        let made = ask(
            "credential",
            json!({ "issuer": self.pre, "schema": "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q", "registry": self.registry, "dt": DT, "data": data, "edges": edges }),
        );
        let iss = ask(
            "issue",
            json!({ "credential": made["said"], "registry": self.registry, "dt": DT }),
        );
        self.anchor(&iss, 0);
        json!({ "credential": made["credential"], "said": made["said"], "issuance": iss["said"] })
    }
}

fn verify(parties: &[&Party], credentials: &[&Value]) -> Value {
    let messages: String = parties.iter().map(|p| p.messages.as_str()).collect();
    let events: Vec<&String> = parties.iter().flat_map(|p| &p.registry_events).collect();
    let raws: Vec<&Value> = credentials.iter().map(|c| &c["credential"]).collect();
    ask(
        "verify",
        json!({ "messages": messages, "registry_events": events, "credentials": raws }),
    )
}

fn story() -> (Party, Party, Value, Value) {
    let mut verifier = Party::new(1);
    let mut custodian = Party::new(21);
    let figure = verifier.issue(
        json!({ "name": "inputs.y1_coverage", "value": 0.88 }),
        Value::Null,
    );
    let edges = json!({ "d": "", "confirms": { "n": figure["said"] } });
    let own = custodian.issue(
        json!({ "name": "inputs.y1_registry_coverage", "value": 0.88 }),
        edges,
    );
    (verifier, custodian, figure, own)
}

#[test]
fn two_parties_chained_credentials_verify_with_no_keys() {
    let (verifier, custodian, figure, own) = story();
    let answer = verify(&[&verifier, &custodian], &[&figure, &own]);
    assert_eq!(answer["refused"], json!([]));
    assert_eq!(answer["identifiers"].as_array().unwrap().len(), 2);
    for report in answer["reports"].as_array().unwrap() {
        assert_eq!(report["ok"], true, "{report}");
    }
    let chained = answer["reports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["said"] == own["said"])
        .unwrap();
    assert_eq!(chained["edges"][0]["report"]["said"], figure["said"]);
    // A number in the attributes is written as it was given.
    assert!(s(&figure["credential"]).contains("\"value\":0.88"));
}

#[test]
fn a_revocation_fails_the_credential_and_the_one_that_hangs_from_it() {
    let (mut verifier, custodian, figure, own) = story();
    let rev = ask(
        "revoke",
        json!({ "credential": figure["said"], "registry": verifier.registry, "prior": figure["issuance"], "dt": "2027-09-01T00:00:00.000000+00:00" }),
    );
    verifier.anchor(&rev, 1);
    let answer = verify(&[&verifier, &custodian], &[&figure, &own]);
    let by_said = |said: &Value| {
        answer["reports"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["said"] == *said)
            .unwrap()
            .clone()
    };
    assert_eq!(by_said(&figure["said"])["status"]["state"], "revoked");
    assert_eq!(
        by_said(&figure["said"])["problems"],
        json!(["The credential is revoked."])
    );
    assert_eq!(by_said(&own["said"])["ok"], false);
    assert_eq!(by_said(&own["said"])["status"]["state"], "issued");
}

#[test]
fn a_fork_in_the_issuers_log_fails_its_credentials() {
    let (mut verifier, custodian, figure, own) = story();
    // The verifier signs a second event at sequence number 1, where its log already anchors the registry.
    let first = s(&ask(
        "verify",
        json!({ "messages": verifier.messages, "registry_events": [], "credentials": [] }),
    )["identifiers"][0]["events"][0]["said"]);
    let other = ask(
        "interact",
        json!({ "pre": verifier.pre, "sn": 1, "prior": first, "data": [{ "d": "another history" }] }),
    );
    verifier.publish(&s(&other["event"]));
    let answer = verify(&[&verifier, &custodian], &[&figure, &own]);
    let forked = answer["identifiers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|i| i["pre"] == verifier.pre.as_str())
        .unwrap();
    assert_eq!(forked["duplicitous"], true);
    assert_eq!(forked["forks"][0]["sn"], 1);
    assert!(answer["reports"]
        .as_array()
        .unwrap()
        .iter()
        .all(|r| r["ok"] == false));
}

#[test]
fn after_a_rotation_an_issuance_signed_by_the_old_key_is_refused() {
    let (mut verifier, custodian, figure, own) = story();
    let next = ask("key", json!({ "seed": verifier.seeds[1] }));
    let after = ask("key", json!({ "seed": verifier.seeds[2] }));
    let rot = ask(
        "rotate",
        json!({ "pre": verifier.pre, "sn": verifier.sn + 1, "prior": verifier.prior, "keys": [next["key"]], "next": [after["digest"]] }),
    );
    verifier.key = 1;
    verifier.publish(&s(&rot["event"]));
    verifier.sn += 1;
    verifier.prior = s(&rot["said"]);

    // What was issued before the rotation still verifies, and the report shows both sets of keys.
    let answer = verify(&[&verifier, &custodian], &[&figure, &own]);
    let report = answer["reports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["said"] == figure["said"])
        .unwrap();
    assert_eq!(report["ok"], true);
    assert_ne!(report["keys_at_issuance"], report["keys_now"]);

    // The old key issues another credential: its anchoring event is refused, so the credential is not issued.
    verifier.key = 0;
    let late = verifier.issue(
        json!({ "name": "inputs.y2_coverage", "value": 0.86 }),
        Value::Null,
    );
    let answer = verify(&[&verifier, &custodian], &[&figure, &own, &late]);
    assert!(s(&answer["refused"][0]["reason"]).contains("does not verify"));
    let report = answer["reports"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["said"] == late["said"])
        .unwrap();
    assert_eq!(
        (report["ok"].clone(), report["status"]["state"].clone()),
        (json!(false), json!("not issued"))
    );
}

#[test]
fn a_wrong_argument_is_an_error_in_words() {
    let answer: Value = serde_json::from_str(&call("incept", "{}")).unwrap();
    assert_eq!(answer["ok"], false);
    let answer: Value = serde_json::from_str(&call("nothing", "{}")).unwrap();
    assert!(s(&answer["error"]).contains("not an operation"));
}

#[test]
fn a_map_gets_its_own_digest_under_the_label_asked_for() {
    let answer: Value = serde_json::from_str(&call(
        "said",
        &json!({ "data": { "$id": "", "type": "object" }, "label": "$id" }).to_string(),
    ))
    .unwrap();
    assert_eq!(answer["ok"], true);
    let said = s(&answer["said"]);
    assert!(said.starts_with('E') && said.len() == 44);
    assert_eq!(answer["data"]["$id"], answer["said"]);
    // The digest is over the map with the field filled by a placeholder, so it does not depend on what the field held.
    let again: Value = serde_json::from_str(&call(
        "said",
        &json!({ "data": { "$id": "anything", "type": "object" }, "label": "$id" }).to_string(),
    ))
    .unwrap();
    assert_eq!(again["said"], answer["said"]);
}

/// A controller party restarts from its exported records with what it took from a local
/// source: the identifiers it names as its own are in the records (`kel.own`), and the log
/// replays each from the place it was named at. Two cases. Its own identifier's inception,
/// taken locally before the witness receipt came, waits in escrow, and after the restart the
/// receipt brings it in. An inception it witnesses, taken locally on the controller's signature
/// alone, as a witness takes it, verifies again on reopening, whether or not `own` is given
/// again. Where the records have lost the names, and `own` gives them again, the party opens
/// with them known from the start of the replay (`Log::open_owning`).
#[test]
fn a_controller_party_reopens_with_what_it_took_from_a_local_source() {
    let seed = |n: u8| cesr::encode(cesr::SEED, &[n; 32]).unwrap();
    let witness = s(&ask("key", json!({ "seed": seed(50), "transferable": false }))["key"]);
    let key = ask("key", json!({ "seed": seed(1) }));
    let next = ask("key", json!({ "seed": seed(2) }));
    let icp = ask(
        "incept",
        json!({ "keys": [key["key"]], "next": [next["digest"]], "witnesses": [witness], "witness_threshold": 1 }),
    );
    let pre = s(&icp["pre"]);
    let signature =
        ask("sign", json!({ "seed": seed(1), "text": icp["event"] }))["signature"].clone();
    let alone = s(&ask(
        "message",
        json!({ "event": icp["event"], "signatures": [signature] }),
    )["message"]);
    let receipt =
        ask("sign", json!({ "seed": seed(50), "text": icp["event"] }))["signature"].clone();
    let receipted = s(&ask(
        "message",
        json!({ "event": icp["event"], "signatures": [signature], "witness_signatures": [receipt] }),
    )["message"]);
    let take = |party: &Value, stream: &str| {
        ask(
            "party.take",
            json!({ "party": party, "stream": stream, "local": true }),
        )["taken"][0]["outcome"]
            .clone()
    };
    let reopened = |party: &Value, own: Option<&str>| {
        let records = ask("party.export", json!({ "party": party }))["records"].clone();
        let mut args = json!({ "records": records });
        if let Some(own) = own {
            args["own"] = json!([own]);
        }
        ask("party.open", args)["party"].clone()
    };
    let sn = |party: &Value| {
        ask("party.state", json!({ "party": party, "pre": pre }))["identifier"]["sn"].clone()
    };

    // The controller of the identifier.
    let controller = ask("party.open", json!({}))["party"].clone();
    ask("party.own", json!({ "party": controller, "pre": pre }));
    assert_eq!(take(&controller, &alone), "escrowed");
    let again = reopened(&controller, None);
    assert_eq!(sn(&again), Value::Null);
    assert_eq!(take(&again, &receipted), "accepted");
    assert_eq!(sn(&reopened(&again, None),), 0);

    // A controller party that names the witness as its own.
    let witnessing = ask("party.open", json!({ "own": [witness] }))["party"].clone();
    assert_eq!(take(&witnessing, &alone), "accepted");
    for own in [None, Some(witness.as_str())] {
        let again = reopened(&witnessing, own);
        assert_eq!(sn(&again), 0);
        assert_eq!(sn(&reopened(&again, None)), 0);
    }

    // Records without the table of its own names, from a host that kept only part of them:
    // given `own` again, the party replays them with the witness known from the start, and
    // writes the name back.
    let mut records = ask("party.export", json!({ "party": witnessing }))["records"].clone();
    assert!(records
        .as_object_mut()
        .unwrap()
        .remove("log/kel.own")
        .is_some());
    let again = ask(
        "party.open",
        json!({ "records": records, "own": [witness] }),
    )["party"]
        .clone();
    assert_eq!(sn(&again), 0);
    assert_eq!(sn(&reopened(&again, None)), 0);
}
