//! Introductions, endpoint and location records, contacts, mailboxes, watchers and evidence of
//! duplicity, as a controller works with them from the command line, against openkeri's own
//! witnesses and watchers run in the test process.

mod common;

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::services::Services;
use common::*;
use openkeri::api::call;
use openkeri_serve::Kind;
use serde_json::{json, Value};

fn text(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not text: {v}"))
        .to_string()
}

/// A store with a keeper, which has resolved service `n`'s introduction under `alias`.
fn resolved(store: &Path, services: &Services, n: usize, alias: &str) {
    ok(&run(
        store,
        None,
        &["oobi", "resolve", &services.oobi(n), "--alias", alias],
        None,
    ));
}

/// A controller with one identifier, `alice`, witnessed by service 0.
fn alice(dir: &Path, services: &Services) -> (PathBuf, String) {
    let store = keeper(dir);
    resolved(&store, services, 0, "w0");
    let made = json(&openkeri(
        &store,
        &["id", "new", "alice", "--witness", "w0", "--json"],
    ));
    assert_eq!(made["outcome"], "accepted", "{made}");
    (store, text(&made["pre"]))
}

#[test]
fn an_identifier_is_introduced_by_its_witness_and_its_endpoints() {
    let services = Services::witnesses(1);
    let dir = dir();
    let (store, pre) = alice(&dir, &services);
    let wit = services.pre(0);

    // Its introduction is at its witness.
    let made = json(&run(
        &store,
        None,
        &["oobi", "make", "alice", "--json"],
        None,
    ));
    let url = format!("{}oobi/{pre}/witness/{wit}", services.url(0));
    assert_eq!(made["urls"], json!([url]));
    let shown = json(&run(
        &store,
        None,
        &["endpoint", "show", "alice", "--role", "witness", "--json"],
        None,
    ));
    assert_eq!(
        shown["endpoints"],
        json!([{ "role": "witness", "eid": wit, "urls": [services.url(0)] }])
    );

    // Another controller resolves it, and holds it as a contact.
    let other = dir.join("other.redb");
    let resolved = json(&run(
        &other,
        None,
        &["oobi", "resolve", &url, "--alias", "alice", "--json"],
        None,
    ));
    assert_eq!(resolved["pre"], pre);
    assert_eq!(resolved["role"], "witness");
    let contacts = json(&run(&other, None, &["contact", "list", "--json"], None));
    assert_eq!(contacts["contacts"][0]["alias"], "alice");
    assert_eq!(contacts["contacts"][0]["sn"], 0);
    assert_eq!(contacts["contacts"][0]["oobi"], url);
    ok(&run(
        &other,
        None,
        &["contact", "rename", "alice", "al"],
        None,
    ));
    let shown = json(&run(&other, None, &["id", "show", "al", "--json"], None));
    assert_eq!(shown["pre"], pre);
    let why = refused(&run(
        &other,
        None,
        &["contact", "rename", "alice", "x"],
        None,
    ));
    assert!(why.contains("not the alias of a contact"), "{why}");

    // The witness keeps its mailbox; the record says so, and the witness is given it.
    let added = json(&openkeri(
        &store,
        &[
            "endpoint", "add", "alice", "--role", "mailbox", "--eid", "w0", "--json",
        ],
    ));
    assert_eq!(added["given"], true, "{added}");
    let mailbox = json(&run(
        &store,
        None,
        &["oobi", "make", "alice", "--role", "mailbox", "--json"],
        None,
    ));
    assert_eq!(
        mailbox["urls"],
        json!([format!("{}oobi/{pre}/mailbox/{wit}", services.url(0))])
    );

    // The identifier is its own controller endpoint at a URL it signs for.
    ok(&openkeri(
        &store,
        &[
            "location",
            "add",
            "alice",
            "--url",
            "http://alice.example/keri",
        ],
    ));
    ok(&openkeri(
        &store,
        &[
            "endpoint",
            "add",
            "alice",
            "--role",
            "controller",
            "--eid",
            "alice",
        ],
    ));
    let controller = json(&run(
        &store,
        None,
        &["oobi", "make", "alice", "--role", "controller", "--json"],
        None,
    ));
    assert_eq!(
        controller["urls"],
        json!([format!(
            "http://alice.example/keri/oobi/{pre}/controller/{pre}"
        )])
    );

    // A role withdrawn is no longer shown.
    ok(&openkeri(
        &store,
        &[
            "endpoint",
            "add",
            "alice",
            "--role",
            "controller",
            "--eid",
            "alice",
            "--remove",
        ],
    ));
    let why = refused(&run(
        &store,
        None,
        &["oobi", "make", "alice", "--role", "controller"],
        None,
    ));
    assert!(why.contains("no endpoint"), "{why}");
}

#[test]
fn a_mailbox_is_read_from_where_it_was_left_off() {
    let services = Services::witnesses(1);
    let dir = dir();
    let (store, _) = alice(&dir, &services);
    // The inception posted to the witness as keripy's controller posts it: the witness leaves
    // its receipt in the identifier's mailbox.
    let exported = json(&run(
        &store,
        None,
        &["log", "export", "alice", "--json"],
        None,
    ));
    services.post(0, text(&exported["stream"]).as_bytes());
    let read = json(&openkeri(&store, &["mailbox", "read", "alice", "--json"]));
    let host = &read["hosts"][0];
    assert_eq!(host["host"], services.pre(0));
    assert_eq!(host["reached"], true, "{read}");
    assert!(host["messages"].as_u64().unwrap() >= 1, "{read}");
    assert_eq!(host["refused"], json!([]), "{read}");
    // Read again, nothing is new.
    let again = json(&openkeri(
        &store,
        &["mailbox", "read", "alice", "--wait", "1", "--json"],
    ));
    assert_eq!(again["hosts"][0]["messages"], 0, "{again}");
    // An identifier with no witness and no mailbox has no host to read.
    ok(&openkeri(&store, &["id", "new", "solo"]));
    let why = refused(&openkeri(&store, &["mailbox", "read", "solo"]));
    assert!(why.contains("no host keeps the mailbox"), "{why}");
}

/// What `watcher ask` gives once the watchers agree or the time is up.
fn asked_until_agreed(store: &Path, name: &str) -> Value {
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let asked = json(&run(store, None, &["watcher", "ask", name, "--json"], None));
        if asked["agreement"] == "agreed" || Instant::now() > until {
            return asked;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[test]
fn a_watcher_follows_an_identifier_and_agrees_with_its_log() {
    let mut services = Services::witnesses(1);
    let dir = dir();
    let (store, pre) = alice(&dir, &services);
    // The watcher takes requests from alice.
    let watcher = services.start(Kind::Watcher, json!({ "controllers": [pre], "every": 0.2 }));
    resolved(&store, &services, watcher, "wat");
    let added = json(&openkeri(
        &store,
        &["watcher", "add", "alice", "--watcher", "wat", "--json"],
    ));
    assert_eq!(added["watch"], pre);
    assert_eq!(
        added["oobi"],
        format!("{}oobi/{pre}/witness/{}", services.url(0), services.pre(0))
    );
    let asked = asked_until_agreed(&store, "alice");
    assert_eq!(asked["agreement"], "agreed", "{asked}");
    assert_eq!(asked["watchers"][0]["standing"], "same");

    // After an interaction the watcher catches up.
    ok(&openkeri(
        &store,
        &["id", "interact", "alice", "--data", "{}"],
    ));
    let asked = asked_until_agreed(&store, "alice");
    assert_eq!(asked["agreement"], "agreed", "{asked}");

    // A watcher that was not asked to watch is refused by name.
    let why = refused(&run(&store, None, &["watcher", "ask", "w0"], None));
    assert!(why.contains("no watcher was asked"), "{why}");
    let printed = ok(&run(&store, None, &["duplicity", "show", "alice"], None));
    assert!(printed.contains("no evidence of duplicity"), "{printed}");
}

/// A call to the interface that must succeed.
fn ask(operation: &str, arguments: Value) -> Value {
    let answer: Value = serde_json::from_str(&call(operation, &arguments.to_string())).unwrap();
    assert_eq!(answer["ok"], true, "{operation}: {answer}");
    answer
}

/// The seed of a key, from one byte.
fn seed(n: u8) -> String {
    openkeri::cesr::encode(openkeri::cesr::SEED, &[n; 32]).unwrap()
}

/// An event signed by one key, as one message.
fn signed(event: &Value, n: u8) -> String {
    let signature = ask(
        "sign",
        json!({ "seed": seed(n), "text": event, "index": 0 }),
    );
    text(
        &ask(
            "message",
            json!({ "event": event, "signatures": [signature["signature"]] }),
        )["message"],
    )
}

#[test]
fn a_fork_shown_to_a_watcher_is_evidence_of_duplicity() {
    // An identifier whose controller signs two versions of its second event: one goes to the
    // watcher first, the other to the controller here.
    let key = |n: u8| ask("key", json!({ "seed": seed(n), "transferable": true }));
    let icp = ask(
        "incept",
        json!({ "keys": [key(1)["key"]], "next": [key(2)["digest"]] }),
    );
    let pre = text(&icp["pre"]);
    let inception = signed(&icp["event"], 1);
    let version = |note: &str| {
        let ixn = ask(
            "interact",
            json!({ "pre": pre, "sn": 1, "prior": icp["said"], "data": [{ "note": note }] }),
        );
        signed(&ixn["event"], 1)
    };
    let (first, second) = (version("first"), version("second"));

    let mut services = Services::new();
    let watcher = services.start(Kind::Watcher, json!({}));
    services.publish(watcher, format!("{inception}{first}").as_bytes());
    services.publish(watcher, format!("{inception}{second}").as_bytes());

    let dir = dir();
    let store = keeper(&dir);
    resolved(&store, &services, watcher, "wat");
    let shown = dir.join("shown.cesr");
    std::fs::write(&shown, format!("{inception}{second}")).unwrap();
    ok(&run(
        &store,
        None,
        &["log", "import", shown.to_str().unwrap()],
        None,
    ));

    // The watcher holds the version it saw first, which is not the one held here.
    let asked = json(&run(
        &store,
        None,
        &["watcher", "ask", &pre, "--watcher", "wat", "--json"],
        None,
    ));
    assert_eq!(asked["agreement"], "conflict", "{asked}");
    assert_eq!(asked["watchers"][0]["standing"], "conflicts");

    // Its evidence, taken in here, shows the fork.
    let before = json(&run(
        &store,
        None,
        &["duplicity", "show", &pre, "--json"],
        None,
    ));
    assert_eq!(before["duplicitous"], false, "{before}");
    let after = json(&run(
        &store,
        None,
        &["duplicity", "show", &pre, "--watcher", "wat", "--json"],
        None,
    ));
    assert_eq!(
        after["watchers"][0]["answer"], "evidence taken in",
        "{after}"
    );
    assert_eq!(after["duplicitous"], true, "{after}");
    assert_eq!(after["evidence"][0]["sn"], 1, "{after}");
    // The evidence stays in the store.
    let again = json(&run(
        &store,
        None,
        &["duplicity", "show", &pre, "--json"],
        None,
    ));
    assert_eq!(again["duplicitous"], true);
}
