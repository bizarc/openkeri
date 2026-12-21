//! Delegated identifiers, as their controllers work with them from the command line: the
//! delegate's event waits, the delegator approves it from the request the delegate gives, and
//! the delegate finishes with the delegator's log. With openkeri's own witnesses run in the
//! test process where witnesses are needed.

mod common;

use std::path::Path;

use common::services::Services;
use common::*;
use serde_json::{json, Value};

fn text(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not text: {v}"))
        .to_string()
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn one_controller_delegates_to_an_identifier_of_its_own() {
    let dir = dir();
    let store = keeper(&dir);
    let boss = json(&openkeri(&store, &["id", "new", "boss", "--json"]));
    let made = json(&openkeri(
        &store,
        &["id", "new", "sub", "--delegator", "boss", "--json"],
    ));
    assert_eq!(
        made["outcome"], "waits for its delegator's approval",
        "{made}"
    );
    assert_eq!(made["delegator"], boss["pre"]);
    let sub = text(&made["pre"]);

    // Until the delegator approves, nothing more is made, and the event is pending.
    let why = refused(&openkeri(
        &store,
        &["id", "interact", "sub", "--data", "{}"],
    ));
    assert!(why.contains("waits for its delegator's approval"), "{why}");
    let pending = json(&run(&store, None, &["pending", "--json"], None));
    assert_eq!(pending["pending"][0]["kind"], "approval", "{pending}");
    assert_eq!(pending["pending"][0]["said"], made["said"]);
    let shown = json(&run(&store, None, &["id", "show", "sub", "--json"], None));
    assert_eq!(shown["approval"]["sn"], 0, "{shown}");

    // The delegate gives its request; the delegator approves it.
    let request = dir.join("request.cesr");
    ok(&run(
        &store,
        None,
        &["delegation", "request", "sub", "--out", path(&request)],
        None,
    ));
    let approved = json(&openkeri(
        &store,
        &["delegation", "approve", "boss", path(&request), "--json"],
    ));
    assert_eq!(approved["approved"], true, "{approved}");
    assert_eq!(approved["seal"]["i"], sub);
    assert_eq!(approved["anchor"]["sn"], 1);

    let finished = json(&run(
        &store,
        None,
        &["delegation", "finish", "sub", "--json"],
        None,
    ));
    assert_eq!(finished["outcome"], "accepted", "{finished}");
    let shown = json(&run(&store, None, &["id", "show", "sub", "--json"], None));
    assert_eq!(shown["sn"], 0);
    assert_eq!(shown["delegator"], boss["pre"]);
    assert_eq!(shown["events"][0]["type"], "dip");
    let printed = ok(&run(&store, None, &["pending"], None));
    assert!(printed.contains("nothing is pending"), "{printed}");

    // A rotation of a delegated identifier waits for approval in the same way.
    let rotated = json(&openkeri(&store, &["id", "rotate", "sub", "--json"]));
    assert_eq!(rotated["outcome"], "waits for its delegator's approval");
    ok(&run(
        &store,
        None,
        &["delegation", "request", "sub", "--out", path(&request)],
        None,
    ));
    ok(&openkeri(
        &store,
        &["delegation", "approve", "boss", path(&request)],
    ));
    ok(&run(&store, None, &["delegation", "finish", "sub"], None));
    let shown = json(&run(&store, None, &["id", "show", "sub", "--json"], None));
    assert_eq!(shown["sn"], 1);
    assert_eq!(shown["events"][1]["type"], "drt");
    ok(&openkeri(
        &store,
        &["id", "interact", "sub", "--data", "{}"],
    ));

    // Nothing waits now.
    let why = refused(&run(&store, None, &["delegation", "request", "sub"], None));
    assert!(why.contains("no delegated event"), "{why}");
    // The delegator approves only a delegated event.
    let log = dir.join("log.cesr");
    ok(&run(
        &store,
        None,
        &["log", "export", "boss", "--out", path(&log)],
        None,
    ));
    let why = refused(&openkeri(
        &store,
        &["delegation", "approve", "boss", path(&log)],
    ));
    assert!(why.contains("not a delegated"), "{why}");
}

/// A store with a keeper, which has resolved each of the witnesses' introductions as w0, w1...
fn controller(dir: &Path, name: &str, services: &Services) -> std::path::PathBuf {
    let store = dir.join(format!("{name}.redb"));
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    for n in 0..services.len() {
        ok(&run(
            &store,
            None,
            &[
                "oobi",
                "resolve",
                &services.oobi(n),
                "--alias",
                &format!("w{n}"),
            ],
            None,
        ));
    }
    store
}

#[test]
fn a_delegator_elsewhere_approves_and_the_delegates_witnesses_hold_the_event() {
    let services = Services::witnesses(2);
    let dir = dir();

    // The delegator, witnessed by w0, and its introduction there.
    let a = controller(&dir, "a", &services);
    let boss = json(&openkeri(
        &a,
        &[
            "id",
            "new",
            "boss",
            "--witness",
            "w0",
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(boss["outcome"], "accepted", "{boss}");
    let boss_oobi =
        text(&json(&run(&a, None, &["oobi", "make", "boss", "--json"], None))["urls"][0]);

    // The delegate, also witnessed by w0, knows the delegator by its introduction.
    let b = controller(&dir, "b", &services);
    ok(&run(
        &b,
        None,
        &["oobi", "resolve", &boss_oobi, "--alias", "boss"],
        None,
    ));
    let made = json(&openkeri(
        &b,
        &[
            "id",
            "new",
            "sub",
            "--delegator",
            "boss",
            "--witness",
            "w0",
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(
        made["outcome"], "waits for its delegator's approval",
        "{made}"
    );
    assert_eq!(
        made["receipts"]["receipts"], 1,
        "the witness receipts it while it waits"
    );
    let sub = text(&made["pre"]);

    // The delegator approves the request; the delegate takes its log from its introduction.
    let request = dir.join("request.cesr");
    ok(&run(
        &b,
        None,
        &["delegation", "request", "sub", "--out", path(&request)],
        None,
    ));
    let approved = json(&openkeri(
        &a,
        &[
            "delegation",
            "approve",
            "boss",
            path(&request),
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(approved["approved"], true, "{approved}");
    let finished = json(&run(
        &b,
        None,
        &["delegation", "finish", "sub", "--wait", "10", "--json"],
        None,
    ));
    assert_eq!(finished["outcome"], "accepted", "{finished}");
    assert_eq!(finished["witnesses"][0]["given"], true, "{finished}");
    // The delegator's log holds the delegate too.
    let held = json(&run(&a, None, &["id", "show", &sub, "--json"], None));
    assert_eq!(held["delegator"], boss["pre"]);

    // A third controller, introduced to the delegator and then the delegate, holds both: the
    // witness holds the delegated event now that it has the anchor.
    let c = dir.join("c.redb");
    ok(&run(&c, None, &["oobi", "resolve", &boss_oobi], None));
    let sub_oobi = text(&json(&run(&b, None, &["oobi", "make", "sub", "--json"], None))["urls"][0]);
    ok(&run(
        &c,
        None,
        &["oobi", "resolve", &sub_oobi, "--alias", "sub"],
        None,
    ));
    let seen = json(&run(&c, None, &["id", "show", "sub", "--json"], None));
    assert_eq!(seen["sn"], 0, "{seen}");
    assert_eq!(seen["delegator"], boss["pre"]);

    // A rotation that adds as many witnesses as the prior threshold is not approved by
    // default: whoever holds the next keys could otherwise move the identifier.
    let rotated = json(&openkeri(
        &b,
        &[
            "id",
            "rotate",
            "sub",
            "--add-witness",
            "w1",
            "--toad",
            "1",
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(
        rotated["outcome"], "waits for its delegator's approval",
        "{rotated}"
    );
    ok(&run(
        &b,
        None,
        &["delegation", "request", "sub", "--out", path(&request)],
        None,
    ));
    let why = refused(&openkeri(
        &a,
        &["delegation", "approve", "boss", path(&request)],
    ));
    assert!(why.contains("prior tally"), "{why}");
    let approval = dir.join("approval.cesr");
    let approved = json(&openkeri(
        &a,
        &[
            "delegation",
            "approve",
            "boss",
            path(&request),
            "--any-witness-change",
            "--wait",
            "5",
            "--out",
            path(&approval),
            "--json",
        ],
    ));
    assert_eq!(approved["approved"], true, "{approved}");
    // This time the delegate takes the delegator's log from the file.
    let finished = json(&run(
        &b,
        None,
        &[
            "delegation",
            "finish",
            "sub",
            "--from",
            path(&approval),
            "--json",
        ],
        None,
    ));
    assert_eq!(finished["outcome"], "accepted", "{finished}");
    let shown = json(&run(&b, None, &["id", "show", "sub", "--json"], None));
    assert_eq!(shown["sn"], 1);
    assert_eq!(shown["witnesses"], json!(services.pres()));
}

#[test]
fn a_request_reaches_the_delegators_mailbox_by_way_of_a_proxy() {
    let services = Services::witnesses(1);
    let dir = dir();

    // The delegator, witnessed by w0, which keeps its mailbox.
    let a = controller(&dir, "a", &services);
    let boss = json(&openkeri(
        &a,
        &[
            "id",
            "new",
            "boss",
            "--witness",
            "w0",
            "--wait",
            "5",
            "--json",
        ],
    ));
    let boss_oobi =
        text(&json(&run(&a, None, &["oobi", "make", "boss", "--json"], None))["urls"][0]);
    let empty = json(&run(&a, None, &["delegation", "list", "--json"], None));
    assert_eq!(empty["requests"], json!([]));

    // The delegate signs nothing until its inception holds, so a proxy of its controller's
    // signs what carries the request.
    let b = controller(&dir, "b", &services);
    ok(&run(
        &b,
        None,
        &["oobi", "resolve", &boss_oobi, "--alias", "boss"],
        None,
    ));
    ok(&openkeri(
        &b,
        &["id", "new", "px", "--witness", "w0", "--wait", "5"],
    ));
    let made = json(&openkeri(
        &b,
        &[
            "id",
            "new",
            "sub",
            "--delegator",
            "boss",
            "--witness",
            "w0",
            "--wait",
            "5",
            "--proxy",
            "px",
            "--json",
        ],
    ));
    assert_eq!(
        made["outcome"], "waits for its delegator's approval",
        "{made}"
    );
    assert_eq!(made["request"]["sent"], json!([services.pre(0)]), "{made}");

    // The delegator reads its mailbox, finds the request, and approves it by its digest.
    let read = json(&openkeri(&a, &["mailbox", "read", "boss", "--json"]));
    assert_eq!(read["hosts"][0]["refused"], json!([]), "{read}");
    let listed = json(&run(
        &a,
        None,
        &["delegation", "list", "boss", "--json"],
        None,
    ));
    let request = &listed["requests"][0];
    assert_eq!(request["said"], made["said"], "{listed}");
    assert_eq!(request["type"], "dip");
    let proxy = json(&run(&b, None, &["id", "show", "px", "--json"], None));
    assert_eq!(request["notice_from"], proxy["pre"], "{listed} {read}");
    let said = text(&made["said"]);
    let approved = json(&openkeri(
        &a,
        &[
            "delegation",
            "approve",
            "boss",
            &said,
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(approved["approved"], true, "{approved}");
    assert_eq!(approved["delegator"], boss["pre"]);
    let empty = json(&run(&a, None, &["delegation", "list", "--json"], None));
    assert_eq!(empty["requests"], json!([]));

    let finished = json(&run(
        &b,
        None,
        &["delegation", "finish", "sub", "--wait", "10", "--json"],
        None,
    ));
    assert_eq!(finished["outcome"], "accepted", "{finished}");

    // A rotation's request goes the same way, sent after the fact.
    let rotated = json(&openkeri(
        &b,
        &["id", "rotate", "sub", "--wait", "5", "--json"],
    ));
    assert_eq!(rotated["outcome"], "waits for its delegator's approval");
    let sent = json(&openkeri(
        &b,
        &["delegation", "request", "sub", "--proxy", "px", "--json"],
    ));
    assert_eq!(sent["sent"], json!([services.pre(0)]), "{sent}");
    ok(&openkeri(&a, &["mailbox", "read", "boss"]));
    let listed = json(&run(&a, None, &["delegation", "list", "--json"], None));
    assert_eq!(listed["requests"][0]["type"], "drt", "{listed}");
    let said = text(&listed["requests"][0]["said"]);
    ok(&openkeri(
        &a,
        &["delegation", "approve", "boss", &said, "--wait", "5"],
    ));
    let finished = json(&run(
        &b,
        None,
        &["delegation", "finish", "sub", "--wait", "10", "--json"],
        None,
    ));
    assert_eq!(finished["outcome"], "accepted", "{finished}");
}
