//! The did:webs operations: each answers as `openkeri_webs` does, and what is not theirs goes
//! to `openkeri::api::call` unchanged.

use openkeri_json::call;
use serde_json::{json, Value};

fn run(operation: &str, arguments: Value) -> Value {
    serde_json::from_str(&call(operation, &arguments.to_string())).unwrap()
}

fn ok(operation: &str, arguments: Value) -> Value {
    let answer = run(operation, arguments);
    assert_eq!(answer["ok"], true, "{operation}: {answer}");
    answer
}

fn refused(operation: &str, arguments: Value) -> String {
    let answer = run(operation, arguments);
    assert_eq!(answer["ok"], false, "{operation}: {answer}");
    answer["error"].as_str().unwrap().to_string()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

const DT: &str = "2026-12-25T10:00:00.000000+00:00";

/// An identifier made through the interface, with a registry and its two aliases designated.
struct World {
    seed: Value,
    pre: Value,
    did: Value,
    /// The key events, then the registry's.
    stream: String,
    credential: Value,
    /// The digest of the last key event, at sequence number 2.
    last: Value,
}

impl World {
    fn signed(&self, event: &Value) -> String {
        let sign = json!({ "seed": self.seed, "text": event, "index": 0 });
        let signature = ok("sign", sign)["signature"].clone();
        let message = ok(
            "message",
            json!({ "event": event, "signatures": [signature] }),
        );
        text(&message["message"]).to_string()
    }

    fn interact(&self, sn: u64, prior: &Value, data: Value) -> (Value, String) {
        let ixn = json!({ "pre": self.pre, "sn": sn, "prior": prior, "data": data });
        let ixn = ok("interact", ixn);
        let message = self.signed(&ixn["event"]);
        (ixn, message)
    }

    fn new() -> Self {
        let key = |ridx: u64| {
            let key = json!({ "salt": "0AAwMTIzNDU2Nzg5YWJjZGVm", "tier": "test", "ridx": ridx });
            ok("keep.key", key)
        };
        let (now, next) = (key(0), key(1));
        let next = ok("key", json!({ "seed": next["seed"] }));
        let icp = ok(
            "incept",
            json!({ "keys": [now["key"]], "next": [next["digest"]] }),
        );
        let mut world = World {
            seed: now["seed"].clone(),
            pre: icp["pre"].clone(),
            did: Value::Null,
            stream: String::new(),
            credential: Value::Null,
            last: Value::Null,
        };
        world.did = ok(
            "webs.did",
            json!({ "host": "example.com", "aid": world.pre }),
        );
        let seal = |of: &Value| {
            ok(
                "seal",
                json!({ "pre": of["pre"], "sn": 0, "said": of["said"] }),
            )["seal"]
                .clone()
        };
        let anchored = |event: &Value, at: u64, ixn: &Value| {
            let message =
                json!({ "event": event["event"], "source_sn": at, "source_said": ixn["said"] });
            text(&ok("message", message)["message"]).to_string()
        };
        let registry = json!({ "issuer": world.pre, "nonce": "0ABhY2Rjc3BlY3dvcmtyYXdh" });
        let registry = ok("registry", registry);
        let (first, first_message) = world.interact(1, &icp["said"], json!([seal(&registry)]));
        let designate = json!({
            "issuer": world.pre, "registry": registry["pre"],
            "ids": [world.did["web"], world.did["did"]], "dt": DT,
        });
        let credential = ok("webs.designate", designate);
        let issue =
            json!({ "credential": credential["said"], "registry": registry["pre"], "dt": DT });
        let issued = ok("issue", issue);
        let (second, second_message) = world.interact(2, &first["said"], json!([seal(&issued)]));
        world.stream = [
            world.signed(&icp["event"]),
            first_message,
            second_message,
            anchored(&registry, 1, &first),
            anchored(&issued, 2, &second),
        ]
        .concat();
        world.credential = credential["credential"].clone();
        world.last = second["said"].clone();
        world
    }

    fn held(&self) -> Value {
        json!({ "did": self.did["did"], "stream": self.stream, "credentials": [self.credential] })
    }
}

/// The three sample identifiers of the specification's section "Target System(s)", and their
/// URLs.
#[test]
fn the_sample_identifiers_of_the_specification_give_its_urls() {
    let aid = "EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR";
    for (did, base, port, path) in [
        (
            format!("did:webs:w3c-ccg.github.io:{aid}"),
            format!("https://w3c-ccg.github.io/{aid}"),
            Value::Null,
            json!([]),
        ),
        (
            format!("did:webs:w3c-ccg.github.io:user:alice:{aid}"),
            format!("https://w3c-ccg.github.io/user/alice/{aid}"),
            Value::Null,
            json!(["user", "alice"]),
        ),
        (
            format!("did:webs:example.com%3a3000:user:alice:{aid}"),
            format!("https://example.com:3000/user/alice/{aid}"),
            json!(3000),
            json!(["user", "alice"]),
        ),
    ] {
        let read = ok("webs.parse", json!({ "did": did }));
        assert_eq!(read["document_url"], format!("{base}/did.json"));
        assert_eq!(read["stream_url"], format!("{base}/keri.cesr"));
        assert_eq!(read["aid"], aid);
        assert_eq!((&read["port"], &read["path"]), (&port, &path));
        assert_eq!(read["keri"], format!("did:keri:{aid}"));
        // The identifier is read back from the URL of its document, and written from its parts.
        // An identifier written here has the colon of its port as `%3A`; one that is read
        // stays as it came.
        let same = |other: Value| {
            assert_eq!(
                text(&other["did"]).to_lowercase(),
                text(&read["did"]).to_lowercase()
            );
            for part in ["host", "port", "path", "aid", "document_url", "stream_url"] {
                assert_eq!(other[part], read[part], "{part}");
            }
        };
        same(ok("webs.parse", json!({ "url": read["document_url"] })));
        let written = json!({ "host": read["host"], "port": port, "path": path, "aid": aid });
        same(ok("webs.did", written));
    }
}

#[test]
fn an_identifier_that_cannot_be_read_is_refused() {
    let aid = "EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR";
    for arguments in [
        json!({ "did": format!("did:web:example.com:{aid}") }),
        json!({ "did": format!("did:webs:example.com:{aid}?versionId=01") }),
        json!({ "did": format!("did:webs:example.com:{aid}#key") }),
        json!({ "did": format!("did:webs:example.com:{aid}"), "url": "https://example.com" }),
        json!({}),
    ] {
        refused("webs.parse", arguments);
    }
    refused(
        "webs.did",
        json!({ "host": "example.com", "aid": aid, "port": 65536 }),
    );
    refused(
        "webs.did",
        json!({ "host": "example.com", "aid": aid, "port": "80" }),
    );
    refused(
        "webs.did",
        json!({ "host": "example.com", "aid": "not-an-aid" }),
    );
}

/// The schema the crate holds has the digest the specification gives, by `schema.said`.
#[test]
fn the_schema_has_the_digest_of_the_specification() {
    let held = ok("webs.schema", json!({}));
    assert_eq!(held["said"], "EN6Oh5XSD5_q2Hgu-aqpdfbVepdpYpFlgz6zvJL5b_r5");
    let schema: Value = serde_json::from_str(text(&held["schema"])).unwrap();
    assert_eq!(
        ok("schema.said", json!({ "schema": schema }))["said"],
        held["said"]
    );
    assert_eq!(held["rules"], openkeri_webs::aliases::rules());
}

#[test]
fn the_files_published_are_those_of_the_crate_and_resolve() {
    let world = World::new();
    let files = ok("webs.publish", world.held());
    let (did_json, keri_cesr) = (text(&files["did_json"]), text(&files["keri_cesr"]));

    // What the crate resolves from the same bytes.
    let did = text(&world.did["did"]);
    let direct = openkeri_webs::resolve(did, Some(did_json.as_bytes()), Some(keri_cesr.as_bytes()));
    assert!(direct.error.is_none(), "{:?}", direct.error);
    let resolve = json!({ "did": did, "did_json": did_json, "keri_cesr": keri_cesr });
    let resolved = ok("webs.resolve", resolve);
    assert_eq!(resolved["resolved"], true);
    assert_eq!(resolved["resolution"], direct.to_json());
    assert_eq!(resolved["resolution"]["didDocument"], files["document"]);
    assert_eq!(
        resolved["resolution"]["didDocumentMetadata"],
        files["metadata"]
    );
    assert_eq!(files["metadata"]["versionId"], "2");

    // The stream published is one the operations take again, with its credential in it.
    let again = json!({ "did": did, "stream": keri_cesr });
    assert_eq!(ok("webs.publish", again.clone()), files);
    let derived = ok("webs.document", again);
    assert_eq!(derived["document"], files["document"]);
    let designated = ok(
        "webs.designated",
        json!({ "aid": world.pre, "stream": keri_cesr }),
    );
    assert_eq!(
        designated["ids"],
        json!([world.did["web"], world.did["did"]])
    );

    // The two transformations of the specification.
    let web = ok("webs.to_web", json!({ "document": files["document"] }));
    assert_eq!(
        web["document"],
        serde_json::from_str::<Value>(did_json).unwrap()
    );
    let webs = ok("webs.to_webs", json!({ "document": web["document"] }));
    assert_eq!(webs["document"], files["document"]);

    // A file as bytes is the file as text.
    let b64 = |text: &str| json!({ "bytes": openkeri::cesr::b64_encode(text.as_bytes()) });
    let resolve = json!({ "did": did, "did_json": b64(did_json), "keri_cesr": b64(keri_cesr) });
    assert_eq!(ok("webs.resolve", resolve), resolved);
}

#[test]
fn a_document_is_derived_as_the_identifier_stood_at_a_version() {
    let world = World::new();
    let files = ok("webs.publish", world.held());
    let did = text(&world.did["did"]);
    let at = |query: &str| json!({ "did": format!("{did}?{query}"), "stream": files["keri_cesr"] });
    // The aliases were designated at the second event, and not before.
    let now = ok("webs.document", at("versionId=2&transformKeys=CesrKey"));
    assert_eq!(now["document"]["verificationMethod"][0]["type"], "CesrKey");
    assert_eq!(now["metadata"]["versionId"], "2");
    let before = refused("webs.document", at("versionId=1"));
    assert!(before.contains("designated aliases"), "{before}");
    let resolve = json!({
        "did": format!("{did}?versionId=7"),
        "did_json": files["did_json"], "keri_cesr": files["keri_cesr"],
    });
    let missing = ok("webs.resolve", resolve);
    assert_eq!(missing["resolved"], false);
    let error = &missing["resolution"]["didResolutionMetadata"]["error"];
    assert_eq!(error["type"], "https://www.w3.org/ns/did#NOT_FOUND");
}

/// A resolution that fails is an answer with its error; arguments that cannot be read are a
/// refusal.
#[test]
fn a_failed_resolution_is_an_answer_and_bad_arguments_are_a_refusal() {
    let world = World::new();
    let files = ok("webs.publish", world.held());
    let did = &world.did["did"];
    for (did_json, keri_cesr, fault) in [
        (Value::Null, files["keri_cesr"].clone(), "NOT_FOUND"),
        (files["did_json"].clone(), json!(""), "NOT_FOUND"),
        (
            json!("{}"),
            files["keri_cesr"].clone(),
            "INVALID_DID_DOCUMENT",
        ),
        (
            files["did_json"].clone(),
            json!(world.stream),
            "INVALID_DID_DOCUMENT",
        ),
    ] {
        let resolve = json!({ "did": did, "did_json": did_json, "keri_cesr": keri_cesr });
        let failed = ok("webs.resolve", resolve);
        assert_eq!(failed["resolved"], false, "{failed}");
        assert_eq!(failed["resolution"]["didDocument"], Value::Null);
        let kind = text(&failed["resolution"]["didResolutionMetadata"]["error"]["type"]);
        assert!(kind.ends_with(fault), "{kind}");
    }
    for (not_one, fault) in [
        ("did:web:example.com", "METHOD_NOT_SUPPORTED"),
        ("did:webs:example.com", "INVALID_DID"),
    ] {
        let failed = ok(
            "webs.resolve",
            json!({ "did": not_one, "did_json": "", "keri_cesr": "" }),
        );
        assert_eq!(failed["resolved"], false);
        let kind = text(&failed["resolution"]["didResolutionMetadata"]["error"]["type"]);
        assert!(kind.ends_with(fault), "{kind}");
    }

    refused("webs.resolve", json!({ "did_json": "", "keri_cesr": "" }));
    refused("webs.resolve", json!({ "did": did, "did_json": 7 }));
    refused("webs.resolve", json!({ "did": did, "notices": [7] }));
    refused("webs.resolve", json!({ "did": did, "streams": "one" }));
    refused("webs.publish", json!({ "did": did }));
    refused(
        "webs.publish",
        json!({ "did": did, "stream": world.stream }),
    );
    refused("webs.to_web", json!({ "document": "text" }));
    assert_eq!(
        refused("webs.fetch", json!({})),
        "'webs.fetch' is not an operation of this crate"
    );
    // Text that is not a JSON map is refused as `openkeri` refuses it.
    for arguments in ["[1,", "{\"a\":", "7", ""] {
        assert_eq!(
            call("webs.schema", arguments),
            openkeri::api::call("said", arguments)
        );
        assert!(call("webs.schema", arguments).contains("not a JSON map"));
    }
}

/// What the resolver holds from elsewhere: another stream of the identifier, and a watcher's
/// notice. One that agrees leaves the resolution as it is; a fork fails it.
#[test]
fn a_fork_found_elsewhere_fails_the_resolution() {
    let world = World::new();
    let files = ok("webs.publish", world.held());
    let (did, keri_cesr) = (&world.did["did"], text(&files["keri_cesr"]));
    let resolve = |more: Value| {
        let mut arguments =
            json!({ "did": did, "did_json": files["did_json"], "keri_cesr": keri_cesr });
        arguments
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        ok("webs.resolve", arguments)
    };
    let alone = resolve(json!({}));
    assert_eq!(alone["resolved"], true);

    // A watcher that holds the same log, and the same stream published at another place.
    let party = ok("party.open", json!({}));
    ok(
        "party.take",
        json!({ "party": party["party"], "stream": world.stream }),
    );
    let notice = ok(
        "party.notice",
        json!({ "party": party["party"], "pre": world.pre, "dt": DT }),
    );
    assert_eq!(
        resolve(json!({ "notices": [notice["notice"]], "streams": [keri_cesr] })),
        alone
    );

    // Another history: a third event that this stream does not have, and then another third.
    let (_, third) = world.interact(3, &world.last, json!([]));
    let longer = format!("{keri_cesr}{third}");
    assert_eq!(resolve(json!({ "streams": [longer] })), alone);
    let (_, other) = world.interact(3, &world.last, json!([{ "d": world.last }]));
    let ours = json!({ "did": did, "stream": format!("{}{third}", world.stream), "credentials": [world.credential] });
    let ours = ok("webs.publish", ours);
    let forked = json!({
        "did": did, "did_json": ours["did_json"], "keri_cesr": ours["keri_cesr"],
        "streams": [format!("{keri_cesr}{other}")],
    });
    let forked = ok("webs.resolve", forked);
    assert_eq!(forked["resolved"], false, "{forked}");
    let detail = text(&forked["resolution"]["didResolutionMetadata"]["error"]["detail"]);
    assert!(detail.contains("fork"), "{detail}");
}

/// An operation that is not of a sibling crate is answered by `openkeri`, text for text.
#[test]
fn every_other_operation_is_openkeris() {
    for (operation, arguments) in [
        (
            "salt.nonce",
            r#"{"salt":"0AAwMTIzNDU2Nzg5YWJjZGVm","path":"a","tier":"test"}"#,
        ),
        ("said", r#"{"data":{"d":"","b":1,"a":2}}"#),
        ("key", "{}"),
        ("no-such-operation", "{}"),
        ("websparse", "{}"),
        ("said", "not JSON"),
    ] {
        assert_eq!(
            call(operation, arguments),
            openkeri::api::call(operation, arguments)
        );
    }
}
