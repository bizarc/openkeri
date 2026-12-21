//! Multi-signature groups, as two controllers work with one from the command line: one member
//! proposes each event, the other reads its mailbox and joins, and each finishes once the
//! signatures meet the threshold. With openkeri's own witness run in the test process; it
//! keeps each member's mailbox and witnesses the group.

mod common;

use std::path::{Path, PathBuf};

use common::services::Services;
use common::*;
use serde_json::{json, Value};

fn text(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not text: {v}"))
        .to_string()
}

/// A store with a keeper and an identifier witnessed by w0, which keeps its mailbox.
fn member(dir: &Path, name: &str, services: &Services) -> (PathBuf, String, String) {
    let store = dir.join(format!("{name}.redb"));
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    ok(&run(
        &store,
        None,
        &["oobi", "resolve", &services.oobi(0), "--alias", "w0"],
        None,
    ));
    let made = json(&openkeri(
        &store,
        &[
            "id",
            "new",
            name,
            "--witness",
            "w0",
            "--wait",
            "5",
            "--json",
        ],
    ));
    let oobi = text(&json(&run(&store, None, &["oobi", "make", name, "--json"], None))["urls"][0]);
    (store, text(&made["pre"]), oobi)
}

/// Gives one controller's log of an identifier to another.
fn pass_log(from: &Path, to: &Path, name: &str, dir: &Path) {
    let file = dir.join(format!("{name}.cesr"));
    ok(&run(
        from,
        None,
        &["log", "export", name, "--out", file.to_str().unwrap()],
        None,
    ));
    ok(&run(
        to,
        None,
        &["log", "import", file.to_str().unwrap()],
        None,
    ));
}

#[test]
fn two_controllers_make_a_group_and_sign_its_events_together() {
    let services = Services::witnesses(1);
    let dir = dir();
    let (a, alice, alice_oobi) = member(&dir, "alice", &services);
    let (b, bob, bob_oobi) = member(&dir, "bob", &services);
    ok(&run(
        &a,
        None,
        &["oobi", "resolve", &bob_oobi, "--alias", "bob"],
        None,
    ));
    ok(&run(
        &b,
        None,
        &["oobi", "resolve", &alice_oobi, "--alias", "alice"],
        None,
    ));

    // Alice proposes the group; it waits for Bob.
    let proposed = json(&openkeri(
        &a,
        &[
            "group",
            "new",
            "team",
            "--member",
            "alice",
            "--participant",
            "alice",
            "--participant",
            "bob",
            "--witness",
            "w0",
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(proposed["ready"], false, "{proposed}");
    assert_eq!(
        proposed["outcome"], "waits for the other members' signatures",
        "{proposed}"
    );
    assert_eq!(
        proposed["sent"][&bob],
        json!([services.pre(0)]),
        "{proposed}"
    );
    let said = text(&proposed["said"]);
    let group = text(&proposed["pre"]);
    let pending = json(&run(&a, None, &["pending", "--json"], None));
    assert_eq!(pending["pending"][0]["kind"], "group", "{pending}");

    // Bob reads his mailbox, finds the proposal, and joins: with both signatures the event is
    // complete, and the witness receipts it.
    let read = json(&openkeri(&b, &["mailbox", "read", "bob", "--json"]));
    assert_eq!(read["hosts"][0]["refused"], json!([]), "{read}");
    let listed = json(&run(&b, None, &["group", "list", "--json"], None));
    assert_eq!(listed["proposals"][0]["said"], said.as_str(), "{listed}");
    assert_eq!(listed["proposals"][0]["joined"], false);
    assert_eq!(listed["proposals"][0]["signed"], json!([alice]));
    let joined = json(&openkeri(
        &b,
        &[
            "group", "join", &said, "--member", "bob", "--alias", "team", "--wait", "5", "--json",
        ],
    ));
    assert_eq!(joined["ready"], true, "{joined}");
    assert_eq!(joined["outcome"], "accepted", "{joined}");
    assert_eq!(joined["pre"], group.as_str());

    // Alice reads Bob's signature from her mailbox and finishes.
    ok(&openkeri(&a, &["mailbox", "read", "alice"]));
    let finished = json(&openkeri(
        &a,
        &["group", "finish", &said, "--wait", "5", "--json"],
    ));
    assert_eq!(finished["outcome"], "accepted", "{finished}");
    for store in [&a, &b] {
        let shown = json(&run(
            store,
            None,
            &["group", "show", "team", "--json"],
            None,
        ));
        assert_eq!(shown["state"]["sn"], 0, "{shown}");
        assert_eq!(shown["smids"], json!([alice, bob]));
        assert_eq!(shown["state"]["keys"].as_array().unwrap().len(), 2);
        let printed = ok(&run(store, None, &["pending"], None));
        assert!(printed.contains("nothing is pending"), "{printed}");
    }

    // An interaction, proposed by Bob this time.
    let proposed = json(&openkeri(
        &b,
        &[
            "group",
            "interact",
            "team",
            "--data",
            r#"{"d":"x"}"#,
            "--json",
        ],
    ));
    assert_eq!(proposed["ready"], false, "{proposed}");
    let said = text(&proposed["said"]);
    let read = json(&openkeri(&a, &["mailbox", "read", "alice", "--json"]));
    assert_eq!(read["hosts"][0]["refused"], json!([]), "{read}");
    let joined = json(&openkeri(
        &a,
        &[
            "group", "join", &said, "--member", "alice", "--wait", "5", "--json",
        ],
    ));
    assert_eq!(joined["outcome"], "accepted", "{joined}");
    ok(&openkeri(&b, &["mailbox", "read", "bob"]));
    let finished = json(&openkeri(&b, &["group", "finish", &said, "--json"]));
    assert_eq!(finished["outcome"], "accepted", "{finished}");

    // A rotation: each member rotates its own identifier, and the other takes its log; the
    // group's new keys are the members' new keys.
    ok(&openkeri(&a, &["id", "rotate", "alice", "--wait", "5"]));
    ok(&openkeri(&b, &["id", "rotate", "bob", "--wait", "5"]));
    pass_log(&a, &b, "alice", &dir);
    pass_log(&b, &a, "bob", &dir);
    let proposed = json(&openkeri(&a, &["group", "rotate", "team", "--json"]));
    assert_eq!(proposed["ready"], false, "{proposed}");
    let said = text(&proposed["said"]);
    let read = json(&openkeri(&b, &["mailbox", "read", "bob", "--json"]));
    assert_eq!(read["hosts"][0]["refused"], json!([]), "{read}");
    let joined = json(&openkeri(
        &b,
        &[
            "group", "join", &said, "--member", "bob", "--wait", "5", "--json",
        ],
    ));
    assert_eq!(
        joined["outcome"],
        "accepted",
        "{joined} {read} {}",
        ok(&run(&b, None, &["pending", "--json"], None))
    );
    ok(&openkeri(&a, &["mailbox", "read", "alice"]));
    let finished = json(&openkeri(&a, &["group", "finish", &said, "--json"]));
    assert_eq!(finished["outcome"], "accepted", "{finished}");
    let alice_now = json(&run(&a, None, &["id", "show", "alice", "--json"], None));
    for store in [&a, &b] {
        let shown = json(&run(
            store,
            None,
            &["group", "show", "team", "--json"],
            None,
        ));
        assert_eq!(shown["state"]["sn"], 2, "{shown}");
        assert_eq!(shown["state"]["keys"][0], alice_now["keys"][0], "{shown}");
    }
}

#[test]
fn a_group_is_refused_without_the_members_own_identifier_or_a_held_log() {
    let dir = dir();
    let store = keeper(&dir);
    ok(&openkeri(&store, &["id", "new", "alice"]));
    ok(&openkeri(&store, &["id", "new", "carol"]));
    let why = refused(&openkeri(
        &store,
        &[
            "group",
            "new",
            "team",
            "--member",
            "alice",
            "--participant",
            "carol",
        ],
    ));
    assert!(why.contains("not among the participants"), "{why}");
    let why = refused(&openkeri(
        &store,
        &[
            "group",
            "new",
            "team",
            "--member",
            "alice",
            "--participant",
            "alice",
            "--participant",
            "EBnobodyEverMadeThisIdentifierAtAllxxxxxxxxx",
        ],
    ));
    assert!(why.contains("is not held"), "{why}");
    let why = refused(&openkeri(
        &store,
        &["group", "join", "Enothing", "--member", "alice"],
    ));
    assert!(why.contains("was proposed here"), "{why}");
}
