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

#[test]
fn a_delegated_group_waits_for_its_delegator_and_finishes_with_it() {
    let services = Services::witnesses(1);
    let dir = dir();
    let (a, _, alice_oobi) = member(&dir, "alice", &services);
    let (b, bob, bob_oobi) = member(&dir, "bob", &services);
    // The delegator is another identifier of alice's controller.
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
    ok(&run(
        &b,
        None,
        &["oobi", "resolve", &boss_oobi, "--alias", "boss"],
        None,
    ));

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
            "--delegator",
            "boss",
            "--json",
        ],
    ));
    let said = text(&proposed["said"]);
    ok(&openkeri(&b, &["mailbox", "read", "bob"]));
    let joined = json(&openkeri(
        &b,
        &[
            "group", "join", &said, "--member", "bob", "--alias", "team", "--wait", "5", "--json",
        ],
    ));
    assert_eq!(
        joined["outcome"], "waits for its delegator's approval",
        "{joined}"
    );
    assert_eq!(joined["delegator"], Value::Null);
    let pending = json(&run(&b, None, &["pending", "--json"], None));
    assert_eq!(pending["pending"][0]["kind"], "approval", "{pending}");
    let printed = ok(&run(&b, None, &["group", "show", "team"], None));
    assert!(printed.contains("not complete"), "{printed}");

    // Bob's controller gives the request; the delegator approves it.
    let request = dir.join("team.cesr");
    ok(&run(
        &b,
        None,
        &[
            "delegation",
            "request",
            "team",
            "--out",
            request.to_str().unwrap(),
        ],
        None,
    ));
    let approved = json(&openkeri(
        &a,
        &[
            "delegation",
            "approve",
            "boss",
            request.to_str().unwrap(),
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(approved["approved"], true, "{approved}");
    assert_eq!(approved["delegator"], boss["pre"]);
    let finished = json(&run(
        &b,
        None,
        &["delegation", "finish", "team", "--wait", "10", "--json"],
        None,
    ));
    assert_eq!(finished["outcome"], "accepted", "{finished}");
    let shown = json(&run(&b, None, &["group", "show", "team", "--json"], None));
    assert_eq!(shown["state"]["delegator"], boss["pre"], "{shown}");
    assert_eq!(shown["smids"][1], bob.as_str());

    // Alice's side: her signature and bob's, then the delegator's anchor, which her
    // controller made itself.
    ok(&openkeri(&a, &["mailbox", "read", "alice"]));
    let finished = json(&openkeri(
        &a,
        &["group", "finish", &said, "--wait", "5", "--json"],
    ));
    assert_eq!(finished["outcome"], "accepted", "{finished}");
}

#[test]
fn a_rotation_drops_a_member_and_a_later_one_takes_it_back() {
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

    // Either member's next key is enough to rotate.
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
            "--next-threshold",
            "1",
            "--json",
        ],
    ));
    let said = text(&proposed["said"]);
    ok(&openkeri(&b, &["mailbox", "read", "bob"]));
    let joined = json(&openkeri(
        &b,
        &[
            "group", "join", &said, "--member", "bob", "--alias", "team", "--wait", "5", "--json",
        ],
    ));
    assert_eq!(joined["outcome"], "accepted", "{joined}");
    ok(&openkeri(&a, &["mailbox", "read", "alice"]));
    ok(&openkeri(&a, &["group", "finish", &said, "--wait", "5"]));

    // Alice alone from now on: her signature is enough, so the rotation completes at once.
    ok(&openkeri(&a, &["id", "rotate", "alice", "--wait", "5"]));
    let rotated = json(&openkeri(
        &a,
        &[
            "group",
            "rotate",
            "team",
            "--signing",
            "alice",
            "--rotating",
            "alice",
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(rotated["outcome"], "accepted", "{rotated}");
    let shown = json(&run(&a, None, &["group", "show", "team", "--json"], None));
    assert_eq!(shown["smids"], json!([alice]), "{shown}");
    assert_eq!(shown["state"]["keys"].as_array().unwrap().len(), 1);

    // Bob comes back: alice proposes, bob takes in the group's log and joins.
    ok(&openkeri(&a, &["id", "rotate", "alice", "--wait", "5"]));
    let proposed = json(&openkeri(
        &a,
        &[
            "group",
            "rotate",
            "team",
            "--signing",
            "alice",
            "--signing",
            "bob",
            "--rotating",
            "alice",
            "--rotating",
            "bob",
            "--json",
        ],
    ));
    assert_eq!(proposed["ready"], false, "{proposed}");
    let said = text(&proposed["said"]);
    pass_log(&a, &b, "alice", &dir);
    let team_log = dir.join("team.cesr");
    ok(&run(
        &a,
        None,
        &["log", "export", "team", "--out", team_log.to_str().unwrap()],
        None,
    ));
    ok(&openkeri(&b, &["mailbox", "read", "bob"]));
    let joined = json(&openkeri(
        &b,
        &[
            "group",
            "join",
            &said,
            "--member",
            "bob",
            "--log",
            team_log.to_str().unwrap(),
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(joined["outcome"], "accepted", "{joined}");
    ok(&openkeri(&a, &["mailbox", "read", "alice"]));
    let finished = json(&openkeri(&a, &["group", "finish", &said, "--json"]));
    assert_eq!(finished["outcome"], "accepted", "{finished}");
    for store in [&a, &b] {
        let shown = json(&run(
            store,
            None,
            &["group", "show", "team", "--json"],
            None,
        ));
        assert_eq!(shown["state"]["sn"], 2, "{shown}");
        assert_eq!(shown["smids"], json!([alice, bob]), "{shown}");
    }
}

/// A member a rotation brings in took the group's log as any validator does, before the group
/// was one of its own. Its store opens after it joins, and goes on with the group.
#[test]
fn a_new_member_joins_a_group_whose_log_it_imported_before() {
    let services = Services::witnesses(1);
    let dir = dir();
    let (a, _, alice_oobi) = member(&dir, "alice", &services);
    let (b, _, bob_oobi) = member(&dir, "bob", &services);
    let resolve = |store: &Path, oobi: &str, alias: &str| {
        let args = ["oobi", "resolve", oobi, "--alias", alias];
        ok(&run(store, None, &args, None));
    };
    resolve(&a, &bob_oobi, "bob");
    resolve(&b, &alice_oobi, "alice");
    let told = |store: &Path, args: &[&str]| {
        let mut all = args.to_vec();
        all.push("--json");
        json(&openkeri(store, &all))
    };
    // No witness: with alice's own, a group of her alone would be her own identifier.
    let made = told(
        &a,
        &[
            "group",
            "new",
            "team",
            "--member",
            "alice",
            "--participant",
            "alice",
            "--wait",
            "5",
        ],
    );
    assert_eq!(made["outcome"], "accepted", "{made}");
    // Alice commits to a next key of bob's, who holds the group's log from here on.
    ok(&openkeri(&a, &["id", "rotate", "alice", "--wait", "5"]));
    let args = [
        "group",
        "rotate",
        "team",
        "--signing",
        "alice",
        "--rotating",
        "alice",
        "--rotating",
        "bob",
        "--next-threshold",
        "1",
        "--wait",
        "5",
    ];
    assert_eq!(told(&a, &args)["outcome"], "accepted");
    let log = dir.join("team.cesr");
    let log = log.to_str().unwrap();
    ok(&run(
        &a,
        None,
        &["log", "export", "team", "--out", log],
        None,
    ));
    ok(&run(&b, None, &["log", "import", log], None));

    ok(&openkeri(&a, &["id", "rotate", "alice", "--wait", "5"]));
    ok(&openkeri(&b, &["id", "rotate", "bob", "--wait", "5"]));
    pass_log(&a, &b, "alice", &dir);
    pass_log(&b, &a, "bob", &dir);
    let args = [
        "group",
        "rotate",
        "team",
        "--signing",
        "alice",
        "--signing",
        "bob",
        "--rotating",
        "alice",
        "--rotating",
        "bob",
    ];
    let said = text(&told(&a, &args)["said"]);
    ok(&openkeri(&b, &["mailbox", "read", "bob"]));
    let args = [
        "group", "join", &said, "--member", "bob", "--alias", "team", "--wait", "5",
    ];
    told(&b, &args);
    // Bob's store opens, with the event his signature completed, and alice completes hers.
    let shown = told(&b, &["group", "show", "team"]);
    assert_eq!(shown["state"]["sn"], 2, "{shown}");
    ok(&openkeri(&a, &["mailbox", "read", "alice"]));
    let finished = told(&a, &["group", "finish", &said, "--wait", "5"]);
    assert_eq!(finished["outcome"], "accepted", "{finished}");
}

#[test]
fn a_group_that_would_be_an_identifier_held_already_is_refused() {
    use openkeri::store::{Change, Store};

    let dir = dir();
    let store = keeper(&dir);
    let alice = text(&json(&openkeri(&store, &["id", "new", "alice", "--json"]))["pre"]);
    ok(&openkeri(&store, &["id", "new", "carol"]));
    let alone = [
        "--member",
        "alice",
        "--participant",
        "alice",
        "--threshold",
        "1",
    ];
    let of = |alias: &str, rest: &[&str]| {
        let mut args = vec!["group", "new", alias];
        args.extend(rest);
        openkeri(&store, &args)
    };

    // Alice alone, with the settings she began with, is alice.
    let why = refused(&of("team", &alone));
    assert!(why.contains("own identifier 'alice' again"), "{why}");
    let why = refused(&openkeri(&store, &["group", "show", "team"]));
    assert!(why.contains("team"), "{why}");

    // The same members with the same settings are the group made before.
    let both = [
        "--member",
        "alice",
        "--participant",
        "alice",
        "--participant",
        "carol",
    ];
    ok(&of("pair", &both));
    let why = refused(&of("again", &both));
    assert!(
        why.contains("the group 'pair' is this group already"),
        "{why}"
    );

    // A proposal that names alice's own inception as a group's is not joined.
    let log = openkeri(&store, &["log", "export", "alice"]);
    let inception = openkeri::event::Message::parse_bytes(&log.stdout)
        .unwrap()
        .remove(0);
    let said = inception.event.said().to_string();
    let record = json!({
        "said": said, "gid": alice, "route": "/multisig/icp",
        "event": String::from_utf8(inception.event.raw.clone()).unwrap(),
        "smids": [alice], "rmids": [alice], "signed": [],
    });
    openkeri_store::File::open(&store)
        .unwrap()
        .apply(&[Change::put(
            "cli/proposals",
            said.as_bytes().to_vec(),
            record.to_string().into_bytes(),
        )])
        .unwrap();
    let args = [
        "group", "join", &said, "--member", "alice", "--alias", "team",
    ];
    let why = refused(&openkeri(&store, &args));
    assert!(why.contains("own identifier 'alice' again"), "{why}");

    // The store still opens, and alice is still an identifier that rotates by herself.
    ok(&openkeri(&store, &["id", "rotate", "alice"]));
}
