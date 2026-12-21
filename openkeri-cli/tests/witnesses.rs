//! Witnesses, as a controller works with them from the command line: openkeri's own witnesses
//! run in this process, each on a port of its own, as the binary `openkeri-serve` runs them,
//! and the command line reaches them over HTTP.

mod common;

use std::path::{Path, PathBuf};

use common::services::Services;
use common::*;
use serde_json::{json, Value};

/// A store with a keeper, which has resolved the introductions of the witnesses as w0, w1, ...
fn controller(dir: &Path, witnesses: &Services) -> PathBuf {
    let store = keeper(dir);
    for n in 0..witnesses.len() {
        let alias = format!("w{n}");
        let resolved = json(&run(
            &store,
            None,
            &[
                "oobi",
                "resolve",
                &witnesses.oobi(n),
                "--alias",
                &alias,
                "--json",
            ],
            None,
        ));
        assert_eq!(resolved["pre"], witnesses.pre(n));
        assert_eq!(
            resolved["endpoints"],
            json!([{ "eid": witnesses.pre(n), "scheme": "http", "url": witnesses.url(n) }])
        );
    }
    store
}

fn text(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not text: {v}"))
        .to_string()
}

#[test]
fn an_identifier_with_witnesses_holds_once_they_receipt() {
    let witnesses = Services::witnesses(3);
    let dir = dir();
    let store = controller(&dir, &witnesses);

    // Three witnesses and keripy's default threshold for three, which is all three.
    let made = json(&openkeri(
        &store,
        &[
            "id",
            "new",
            "alice",
            "--witness",
            "w0",
            "--witness",
            "w1",
            "--witness",
            "w2",
            "--json",
        ],
    ));
    assert_eq!(made["outcome"], "accepted", "{made}");
    assert_eq!(made["toad"], 3);
    assert_eq!(made["receipts"]["receipts"], 3);
    assert_eq!(made["witnesses"], json!(witnesses.pres()));
    let pre = text(&made["pre"]);

    let shown = json(&openkeri(&store, &["id", "show", "alice", "--json"]));
    assert_eq!(shown["witnesses"], json!(witnesses.pres()));
    assert_eq!(shown["witness_threshold"], 3);
    assert!(shown["waiting"].is_null());
    let receipts = json(&run(
        &store,
        None,
        &["receipts", "show", "alice", "--json"],
        None,
    ));
    assert_eq!(receipts["receipts"], 3);
    assert_eq!(receipts["witnessed"], true);
    assert_eq!(receipts["agreed"], true);

    // An interaction goes to the witnesses too, and so does a rotation that cuts one of them
    // and sets the threshold to one.
    let ixn = json(&openkeri(
        &store,
        &[
            "id",
            "interact",
            "alice",
            "--data",
            r#"{"note":"one"}"#,
            "--json",
        ],
    ));
    assert_eq!(ixn["outcome"], "accepted", "{ixn}");
    assert_eq!(ixn["receipts"]["receipts"], 3);
    let rot = json(&openkeri(
        &store,
        &[
            "id",
            "rotate",
            "alice",
            "--cut-witness",
            "w2",
            "--toad",
            "1",
            "--json",
        ],
    ));
    assert_eq!(rot["outcome"], "accepted", "{rot}");
    assert_eq!(rot["witnesses"], json!(witnesses.pres()[..2]));
    assert_eq!(rot["receipts"]["receipts"], 2);
    let shown = json(&openkeri(&store, &["id", "show", "alice", "--json"]));
    assert_eq!(shown["sn"], 2);
    assert_eq!(shown["witness_threshold"], 1);
    assert_eq!(shown["witnesses"], json!(witnesses.pres()[..2]));

    // The log goes out with its receipts, and a controller that knows none of the witnesses
    // takes it in, every receipt verified.
    let exported = dir.join("alice.cesr");
    ok(&run(
        &store,
        None,
        &[
            "log",
            "export",
            "alice",
            "--out",
            exported.to_str().unwrap(),
        ],
        None,
    ));
    let other = dir.join("other.redb");
    let taken = json(&run(
        &other,
        None,
        &["log", "import", exported.to_str().unwrap(), "--json"],
        None,
    ));
    assert_eq!(taken["refused"], json!([]), "{taken}");
    let theirs = json(&run(&other, None, &["id", "show", &pre, "--json"], None));
    assert_eq!(theirs["events"], shown["events"]);
    let tally = json(&run(
        &other,
        None,
        &["receipts", "show", &pre, "--sn", "0", "--json"],
        None,
    ));
    assert_eq!(tally["receipts"], 3);
    assert!(ok(&openkeri(&store, &["pending"])).contains("nothing is pending"));
}

#[test]
fn an_event_waits_while_its_witness_is_down_and_holds_after_a_gather() {
    let mut witnesses = Services::witnesses(1);
    let dir = dir();
    let store = controller(&dir, &witnesses);
    witnesses.stop(0);

    // The witness does not answer: the inception waits, and the command says what is next.
    let made = json(&openkeri(
        &store,
        &["id", "new", "bob", "--witness", "w0", "--json"],
    ));
    assert_eq!(made["outcome"], "waits for witness receipts", "{made}");
    assert_eq!(made["receipts"]["receipts"], 0);
    let said = text(&made["said"]);
    let printed = ok(&openkeri(&store, &["pending"]));
    assert!(
        printed.contains("openkeri receipts gather bob"),
        "{printed}"
    );
    let pending = json(&openkeri(&store, &["pending", "--json"]));
    assert_eq!(pending["pending"][0]["said"], said);
    assert_eq!(pending["pending"][0]["witnessed"], false);

    // Nothing more can be made on it, and the log holds nothing of it yet.
    let why = refused(&openkeri(
        &store,
        &["id", "interact", "bob", "--data", "{}"],
    ));
    assert!(why.contains("waits for witness receipts"), "{why}");
    let shown = json(&openkeri(&store, &["id", "show", "bob", "--json"]));
    assert!(shown["sn"].is_null());
    assert_eq!(shown["waiting"]["said"], said);
    let listed = json(&openkeri(&store, &["id", "list", "--json"]));
    assert_eq!(listed["identifiers"][0]["alias"], "bob");
    assert!(listed["identifiers"][0]["sn"].is_null());

    // A gather while the witness is still down changes nothing.
    let still = json(&openkeri(&store, &["receipts", "gather", "bob", "--json"]));
    assert_eq!(still["events"][0]["witnessed"], false);

    // The witness is back: the event is sent again, and holds.
    witnesses.again(0);
    let gathered = json(&openkeri(&store, &["receipts", "gather", "bob", "--json"]));
    assert_eq!(gathered["events"][0]["witnessed"], true, "{gathered}");
    assert_eq!(gathered["events"][0]["receipts"], 1);
    let shown = json(&openkeri(&store, &["id", "show", "bob", "--json"]));
    assert_eq!(shown["sn"], 0);
    assert!(shown["waiting"].is_null());
    let pending = json(&openkeri(&store, &["pending", "--json"]));
    assert_eq!(pending["pending"], json!([]));
    let why = refused(&openkeri(&store, &["receipts", "gather", "bob"]));
    assert!(
        why.contains("has a receipt from each of its witnesses"),
        "{why}"
    );

    // Now the next event can be made.
    let ixn = json(&openkeri(
        &store,
        &["id", "interact", "bob", "--data", "{}", "--json"],
    ));
    assert_eq!(ixn["outcome"], "accepted", "{ixn}");
}

#[test]
fn a_recovery_rotation_is_receipted_and_others_take_it_from_the_witness() {
    let services = Services::witnesses(1);
    let dir = dir();
    let store = controller(&dir, &services);
    let made = json(&openkeri(
        &store,
        &[
            "id",
            "new",
            "alice",
            "--witness",
            "w0",
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(made["outcome"], "accepted", "{made}");
    let pre = text(&made["pre"]);
    let oobi = text(
        &json(&run(
            &store,
            None,
            &["oobi", "make", "alice", "--json"],
            None,
        ))["urls"][0],
    );
    let interacted = json(&openkeri(
        &store,
        &[
            "id", "interact", "alice", "--data", "{}", "--wait", "5", "--json",
        ],
    ));
    assert_eq!(interacted["outcome"], "accepted", "{interacted}");

    // Another controller holds the interaction before the recovery.
    let other = dir.join("other.redb");
    ok(&run(
        &other,
        None,
        &["oobi", "resolve", &oobi, "--alias", "alice"],
        None,
    ));
    let held = json(&run(&other, None, &["id", "show", &pre, "--json"], None));
    assert_eq!(held["sn"], 1);

    let recovered = json(&openkeri(
        &store,
        &[
            "id",
            "rotate",
            "alice",
            "--recover",
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(recovered["outcome"], "accepted", "{recovered}");
    assert_eq!(recovered["sn"], 1);
    assert_eq!(recovered["receipts"]["receipts"], 1, "{recovered}");

    // What the witness replays brings the other controller the rotation over the interaction.
    ok(&run(
        &other,
        None,
        &["oobi", "resolve", &oobi, "--alias", "alice"],
        None,
    ));
    let held = json(&run(&other, None, &["id", "show", &pre, "--json"], None));
    assert_eq!(held["sn"], 1, "{held}");
    assert_eq!(held["keys"], recovered["keys"], "{held}");
    assert_eq!(held["events"][1]["type"], "rot", "{held}");
}

#[test]
fn witness_terms_that_cannot_hold_are_refused() {
    let witnesses = Services::witnesses(2);
    let dir = dir();
    let store = controller(&dir, &witnesses);
    let why = refused(&openkeri(
        &store,
        &["id", "new", "c", "--witness", "w0", "--toad", "2"],
    ));
    assert!(why.contains("more than the 1 witnesses"), "{why}");
    ok(&openkeri(&store, &["id", "new", "c", "--witness", "w0"]));
    let why = refused(&openkeri(
        &store,
        &["id", "rotate", "c", "--cut-witness", "w1"],
    ));
    assert!(why.contains("is not a witness"), "{why}");
    let why = refused(&openkeri(
        &store,
        &["id", "rotate", "c", "--add-witness", "w0"],
    ));
    assert!(why.contains("already a witness"), "{why}");
    // A rotation that adds the second witness: both receipt it, with the default threshold.
    let rot = json(&openkeri(
        &store,
        &["id", "rotate", "c", "--add-witness", "w1", "--json"],
    ));
    assert_eq!(rot["outcome"], "accepted", "{rot}");
    assert_eq!(rot["toad"], 2);
    assert_eq!(rot["receipts"]["receipts"], 2);
    // An alias of a contact is not one of the controller's own identifiers.
    let why = refused(&openkeri(&store, &["id", "interact", "w0", "--data", "{}"]));
    assert!(
        why.contains("not an alias of an identifier of this controller"),
        "{why}"
    );
    // The alias of a contact cannot be taken again for another identifier.
    let why = refused(&run(
        &store,
        None,
        &["oobi", "resolve", &witnesses.oobi(1), "--alias", "w0"],
        None,
    ));
    assert!(why.contains("is taken"), "{why}");
}

#[test]
fn a_witness_with_no_known_url_is_named() {
    let witnesses = Services::witnesses(1);
    let dir = dir();
    // No introduction resolved: the witness is named by its prefix alone.
    let store = keeper(&dir);
    let made = json(&openkeri(
        &store,
        &["id", "new", "d", "--witness", &witnesses.pre(0), "--json"],
    ));
    assert_eq!(made["outcome"], "waits for witness receipts");
    assert_eq!(made["unreached"], json!([witnesses.pre(0)]));
    let printed = ok(&openkeri(&store, &["receipts", "gather", "d"]));
    assert!(printed.contains("no URL for"), "{printed}");
    // Once the introduction is resolved, the gather reaches it.
    ok(&run(
        &store,
        None,
        &["oobi", "resolve", &witnesses.oobi(0)],
        None,
    ));
    let gathered = json(&openkeri(&store, &["receipts", "gather", "d", "--json"]));
    assert_eq!(gathered["events"][0]["witnessed"], true, "{gathered}");
}
