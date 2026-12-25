//! The command line as a person or a script runs it: each test runs the binary as a process,
//! against a store file of its own.

mod common;

use common::*;
use serde_json::Value;

#[test]
fn a_keeper_is_sealed_under_its_passcode() {
    let dir = dir();
    let store = dir.join("controller.redb");
    let made = json(&openkeri(
        &store,
        &["keeper", "new", "--tier", "test", "--json"],
    ));
    assert_eq!(made["sealed"], true);
    let aeid = made["aeid"].as_str().unwrap();
    assert!(
        aeid.starts_with('B'),
        "the aeid is a key that cannot rotate: {aeid}"
    );
    // Showing the keeper needs no passcode.
    let shown = json(&run(&store, None, &["keeper", "show", "--json"], None));
    assert_eq!(shown["sealed"], true);
    assert_eq!(shown["aeid"], aeid);
    assert_eq!(shown["tier"], "test");
    // The store holds no passcode, and no salt or seed in the clear.
    let raw = std::fs::read(&store).unwrap();
    assert!(!raw
        .windows(PASSCODE.len())
        .any(|w| w == PASSCODE.as_bytes()));
    // A store has one keeper.
    let again = refused(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    assert!(again.contains("already has a keeper"), "{again}");
}

#[test]
fn a_passcode_comes_from_a_file_and_a_short_one_is_refused() {
    let dir = dir();
    let store = dir.join("controller.redb");
    let short = refused(&run(
        &store,
        Some("too-short"),
        &["keeper", "new", "--tier", "test"],
        None,
    ));
    assert!(short.contains("21 characters"), "{short}");
    let file = dir.join("passcode");
    std::fs::write(&file, format!("{PASSCODE}\n")).unwrap();
    let file = file.to_str().unwrap();
    ok(&run(
        &store,
        None,
        &["keeper", "new", "--tier", "test", "--passcode-file", file],
        None,
    ));
    ok(&run(
        &store,
        None,
        &["id", "new", "alice", "--passcode-file", file],
        None,
    ));
    // The same passcode from the variable opens it too.
    ok(&openkeri(
        &store,
        &["id", "interact", "alice", "--data", "{}"],
    ));
}

#[test]
fn a_command_that_needs_keys_and_has_no_passcode_says_so() {
    let dir = dir();
    let store = keeper(&dir);
    let without = refused(&run(&store, None, &["id", "new", "alice"], None));
    assert!(without.contains("passcode"), "{without}");
    let wrong = refused(&run(
        &store,
        Some("not-the-passcode-of-this-keeper"),
        &["id", "new", "alice"],
        None,
    ));
    assert!(wrong.contains("does not open the keeper"), "{wrong}");
    // Nothing was made.
    let listed = json(&openkeri(&store, &["id", "list", "--json"]));
    assert_eq!(listed["identifiers"].as_array().unwrap().len(), 0);
}

#[test]
fn a_store_with_no_keeper_is_told_to_make_one() {
    let dir = dir();
    let store = dir.join("controller.redb");
    let none = refused(&openkeri(&store, &["id", "new", "alice"]));
    assert!(none.contains("openkeri keeper new"), "{none}");
}

#[test]
fn an_identifier_is_made_rotated_and_interacted() {
    let dir = dir();
    let store = keeper(&dir);
    let made = json(&openkeri(&store, &["id", "new", "alice", "--json"]));
    let pre = made["pre"].as_str().unwrap().to_string();
    assert!(pre.starts_with('E'), "a self-addressing prefix: {pre}");
    assert_eq!(made["said"], made["pre"]);
    assert_eq!(made["sn"], 0);
    assert_eq!(made["outcome"], "accepted");
    let first_keys = made["keys"].clone();

    let rotated = json(&openkeri(&store, &["id", "rotate", "alice", "--json"]));
    assert_eq!(rotated["sn"], 1);
    assert_eq!(rotated["pre"], pre.as_str());
    assert_eq!(rotated["outcome"], "accepted");
    assert_ne!(rotated["keys"], first_keys, "the next keys came into use");

    let seal = format!(r#"{{"i": "{pre}", "s": "0", "d": "{pre}"}}"#);
    let interacted = json(&openkeri(
        &store,
        &["id", "interact", "alice", "--data", &seal, "--json"],
    ));
    assert_eq!(interacted["sn"], 2);

    // By alias or by prefix, with no passcode.
    for name in ["alice", pre.as_str()] {
        let shown = json(&run(&store, None, &["id", "show", name, "--json"], None));
        assert_eq!(shown["pre"], pre.as_str());
        assert_eq!(shown["alias"], "alice");
        assert_eq!(shown["sn"], 2);
        assert_eq!(shown["keys"], rotated["keys"]);
        let types: Vec<&str> = shown["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["type"].as_str().unwrap())
            .collect();
        assert_eq!(types, ["icp", "rot", "ixn"]);
    }
    let text = ok(&run(&store, None, &["id", "show", "alice"], None));
    assert!(
        text.contains(&format!("identifier         {pre}")),
        "{text}"
    );
    assert!(text.contains("rot"), "{text}");

    let listed = json(&run(&store, None, &["id", "list", "--json"], None));
    assert_eq!(listed["identifiers"][0]["alias"], "alice");
    assert_eq!(listed["identifiers"][0]["own"], true);
    assert_eq!(listed["identifiers"][0]["sn"], 2);
}

#[test]
fn an_alias_is_taken_once_and_a_failed_command_changes_nothing() {
    let dir = dir();
    let store = keeper(&dir);
    ok(&openkeri(&store, &["id", "new", "alice"]));
    let taken = refused(&openkeri(&store, &["id", "new", "alice"]));
    assert!(taken.contains("taken"), "{taken}");
    // Bad data is refused before anything is signed.
    let bad = refused(&openkeri(
        &store,
        &["id", "interact", "alice", "--data", "not json"],
    ));
    assert!(bad.contains("not JSON"), "{bad}");
    let held = json(&openkeri(&store, &["keeper", "show", "--json"]));
    assert_eq!(held["identifiers"].as_array().unwrap().len(), 1);
    let shown = json(&openkeri(&store, &["id", "show", "alice", "--json"]));
    assert_eq!(shown["sn"], 0);
    // Another controller's identifier cannot be rotated here.
    let other = refused(&openkeri(&store, &["id", "rotate", "bob"]));
    assert!(other.contains("not an alias"), "{other}");
}

#[test]
fn several_keys_and_weighted_thresholds() {
    let dir = dir();
    let store = keeper(&dir);
    let made = json(&openkeri(
        &store,
        &[
            "id",
            "new",
            "many",
            "--keys",
            "3",
            "--next",
            "3",
            "--threshold",
            "2",
            "--next-threshold",
            "1/2,1/2,1/2",
            "--json",
        ],
    ));
    assert_eq!(made["keys"].as_array().unwrap().len(), 3);
    assert_eq!(made["next"].as_array().unwrap().len(), 3);
    let rotated = json(&openkeri(
        &store,
        &[
            "id",
            "rotate",
            "many",
            "--threshold",
            "1/2,1/2,1/2",
            "--next",
            "2",
            "--json",
        ],
    ));
    assert_eq!(rotated["outcome"], "accepted");
    assert_eq!(rotated["keys"].as_array().unwrap().len(), 3);
    assert_eq!(rotated["next"].as_array().unwrap().len(), 2);
    let again = json(&openkeri(&store, &["id", "rotate", "many", "--json"]));
    assert_eq!(again["keys"].as_array().unwrap().len(), 2);
    assert_eq!(again["sn"], 2);
}

#[test]
fn a_non_transferable_identifier_cannot_rotate() {
    let dir = dir();
    let store = keeper(&dir);
    let made = json(&openkeri(
        &store,
        &["id", "new", "once", "--non-transferable", "--json"],
    ));
    let pre = made["pre"].as_str().unwrap();
    assert!(pre.starts_with('B'), "the prefix is the key: {pre}");
    assert_eq!(made["keys"][0], pre);
    let rotate = refused(&openkeri(&store, &["id", "rotate", "once"]));
    assert!(rotate.contains("cannot rotate"), "{rotate}");
    let no_next = refused(&openkeri(&store, &["id", "new", "never", "--next", "0"]));
    assert!(no_next.contains("--non-transferable"), "{no_next}");
}

#[test]
fn events_in_version_2_and_each_serialization() {
    let dir = dir();
    let store = keeper(&dir);
    for kind in ["json", "cbor", "mgpk", "cesr"] {
        let alias = format!("v2-{kind}");
        let made = json(&openkeri(
            &store,
            &[
                "id",
                "new",
                &alias,
                "--version",
                "2",
                "--kind",
                kind,
                "--json",
            ],
        ));
        assert_eq!(made["outcome"], "accepted", "{kind}");
        let rotated = json(&openkeri(&store, &["id", "rotate", &alias, "--json"]));
        assert_eq!(rotated["outcome"], "accepted", "{kind}");
        let interacted = json(&openkeri(
            &store,
            &["id", "interact", &alias, "--data", "[]", "--json"],
        ));
        assert_eq!(interacted["sn"], 2, "{kind}");
    }
    for kind in ["cbor", "mgpk"] {
        let alias = format!("v1-{kind}");
        ok(&openkeri(&store, &["id", "new", &alias, "--kind", kind]));
        ok(&openkeri(&store, &["id", "rotate", &alias]));
    }
    let v1_cesr = refused(&openkeri(
        &store,
        &["id", "new", "v1-cesr", "--kind", "cesr"],
    ));
    assert!(v1_cesr.contains("version 2"), "{v1_cesr}");
}

#[test]
fn a_log_goes_out_and_comes_in_verified() {
    let dir = dir();
    let store = keeper(&dir);
    let made = json(&openkeri(&store, &["id", "new", "alice", "--json"]));
    let pre = made["pre"].as_str().unwrap().to_string();
    ok(&openkeri(&store, &["id", "rotate", "alice"]));
    ok(&openkeri(
        &store,
        &["id", "interact", "alice", "--data", "{}"],
    ));
    let file = dir.join("alice.cesr");
    ok(&run(
        &store,
        None,
        &["log", "export", "alice", "--out", file.to_str().unwrap()],
        None,
    ));
    let stream = std::fs::read(&file).unwrap();
    // Standard output gives the same stream.
    let out = run(&store, None, &["log", "export", "alice"], None);
    assert_eq!(ok(&out).as_bytes(), stream.as_slice());

    // Another controller, with no keeper, takes it in from a file or from standard input.
    let other = dir.join("other.redb");
    let taken = json(&run(
        &other,
        None,
        &["log", "import", file.to_str().unwrap(), "--json"],
        None,
    ));
    let outcomes: Vec<&str> = taken["taken"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(outcomes, ["accepted", "accepted", "accepted"]);
    let third = dir.join("third.redb");
    let text = ok(&run(&third, None, &["log", "import", "-"], Some(&stream)));
    assert!(text.contains("accepted   rot"), "{text}");
    let shown = json(&run(&third, None, &["id", "show", &pre, "--json"], None));
    assert_eq!(shown["sn"], 2);
    assert_eq!(shown["alias"], Value::Null);
    let listed = json(&run(&third, None, &["id", "list", "--json"], None));
    assert_eq!(listed["identifiers"][0]["own"], false);
    // A log already held is a duplicate.
    let again = json(&run(
        &third,
        None,
        &["log", "import", "-", "--json"],
        Some(&stream),
    ));
    assert_eq!(again["taken"][0]["outcome"], "duplicate");
}

#[test]
fn a_recovery_rotation_supersedes_the_interactions_since_the_last_rotation() {
    let dir = dir();
    let store = keeper(&dir);
    let made = json(&openkeri(&store, &["id", "new", "alice", "--json"]));
    let pre = made["pre"].as_str().unwrap().to_string();
    // Nothing to recover from yet: no interaction follows the inception.
    let why = refused(&openkeri(&store, &["id", "rotate", "alice", "--recover"]));
    assert!(why.contains("nothing to recover from"), "{why}");
    for n in 1..=2 {
        ok(&openkeri(
            &store,
            &[
                "id",
                "interact",
                "alice",
                "--data",
                &format!(r#"{{"n": {n}}}"#),
            ],
        ));
    }
    let before = dir.join("before.cesr");
    ok(&run(
        &store,
        None,
        &["log", "export", "alice", "--out", before.to_str().unwrap()],
        None,
    ));

    let recovered = json(&openkeri(
        &store,
        &["id", "rotate", "alice", "--recover", "--json"],
    ));
    assert_eq!(recovered["outcome"], "recovered", "{recovered}");
    assert_eq!(recovered["sn"], 1);
    assert_ne!(
        recovered["keys"], made["keys"],
        "the next keys came into use"
    );
    let shown = json(&run(&store, None, &["id", "show", "alice", "--json"], None));
    assert_eq!(shown["sn"], 1);
    assert_eq!(shown["superseded"], 2, "{shown}");
    assert_eq!(shown["keys"], recovered["keys"]);
    let types: Vec<&str> = shown["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["type"].as_str().unwrap())
        .collect();
    assert_eq!(types, ["icp", "rot"]);
    // The identifier goes on from the rotation.
    let next = json(&openkeri(
        &store,
        &["id", "interact", "alice", "--data", "{}", "--json"],
    ));
    assert_eq!(next["sn"], 2);
    assert_eq!(next["outcome"], "accepted");

    // Another controller that holds the interactions takes the rotation over them.
    let after = dir.join("after.cesr");
    ok(&run(
        &store,
        None,
        &["log", "export", "alice", "--out", after.to_str().unwrap()],
        None,
    ));
    let other = dir.join("other.redb");
    ok(&run(
        &other,
        None,
        &["log", "import", before.to_str().unwrap()],
        None,
    ));
    let held = json(&run(&other, None, &["id", "show", &pre, "--json"], None));
    assert_eq!(held["sn"], 2);
    let taken = json(&run(
        &other,
        None,
        &["log", "import", after.to_str().unwrap(), "--json"],
        None,
    ));
    let outcomes: Vec<&str> = taken["taken"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["outcome"].as_str().unwrap())
        .collect();
    assert!(outcomes.contains(&"recovered"), "{taken}");
    let held = json(&run(&other, None, &["id", "show", &pre, "--json"], None));
    assert_eq!(held["sn"], 2);
    assert_eq!(held["keys"], recovered["keys"]);
    assert_eq!(
        held["events"],
        json(&run(&store, None, &["id", "show", "alice", "--json"], None))["events"]
    );
}

#[test]
fn a_tampered_log_is_refused() {
    let dir = dir();
    let store = keeper(&dir);
    ok(&openkeri(&store, &["id", "new", "alice"]));
    let stream = ok(&run(&store, None, &["log", "export", "alice"], None));
    // The signature no longer matches the event.
    let tampered = stream.replacen("\"kt\":\"1\"", "\"kt\":\"2\"", 1);
    assert_ne!(tampered, stream);
    let other = dir.join("other.redb");
    let output = run(
        &other,
        None,
        &["log", "import", "-", "--json"],
        Some(tampered.as_bytes()),
    );
    let taken: Value = serde_json::from_slice(&output.stdout).unwrap_or(Value::Null);
    let accepted = taken["taken"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|t| t["outcome"] == "accepted");
    assert!(!accepted, "{taken}");
    let listed = json(&run(&other, None, &["id", "list", "--json"], None));
    assert_eq!(listed["identifiers"].as_array().unwrap().len(), 0);
}

#[test]
fn an_event_that_comes_early_waits_for_the_one_before() {
    let dir = dir();
    let store = keeper(&dir);
    let made = json(&openkeri(&store, &["id", "new", "alice", "--json"]));
    let rotated = json(&openkeri(&store, &["id", "rotate", "alice", "--json"]));
    let other = dir.join("other.redb");
    let rot = rotated["message"].as_str().unwrap();
    let early = json(&run(
        &other,
        None,
        &["log", "import", "-", "--json"],
        Some(rot.as_bytes()),
    ));
    assert_eq!(early["taken"][0]["outcome"], "escrowed");
    let icp = made["message"].as_str().unwrap();
    ok(&run(
        &other,
        None,
        &["log", "import", "-"],
        Some(icp.as_bytes()),
    ));
    let shown = json(&run(
        &other,
        None,
        &["id", "show", made["pre"].as_str().unwrap(), "--json"],
        None,
    ));
    assert_eq!(
        shown["sn"], 1,
        "the rotation was let through once its inception came"
    );
}

#[test]
fn the_same_salt_makes_the_same_identifier() {
    let dir = dir();
    let salt = "0AAopenkeri-cli-salt-001";
    let mut prefixes = Vec::new();
    for n in 0..2 {
        let store = dir.join(format!("{n}.redb"));
        ok(&run(
            &store,
            None,
            &[
                "keeper",
                "new",
                "--tier",
                "test",
                "--no-passcode",
                "--salt",
                salt,
            ],
            None,
        ));
        let made = json(&run(&store, None, &["id", "new", "a", "--json"], None));
        let rotated = json(&run(&store, None, &["id", "rotate", "a", "--json"], None));
        prefixes.push((made["pre"].clone(), rotated["said"].clone()));
    }
    assert_eq!(prefixes[0], prefixes[1]);
    // A keeper with no passcode is not sealed.
    let shown = json(&run(
        &dir.join("0.redb"),
        None,
        &["keeper", "show", "--json"],
        None,
    ));
    assert_eq!(shown["sealed"], false);
}

#[test]
fn pending_lists_nothing_for_a_controller_that_waits_on_no_one() {
    let dir = dir();
    let store = keeper(&dir);
    ok(&openkeri(&store, &["id", "new", "alice"]));
    let pending = json(&run(&store, None, &["pending", "--json"], None));
    assert_eq!(pending["pending"].as_array().unwrap().len(), 0);
    assert!(ok(&run(&store, None, &["pending"], None)).contains("nothing is pending"));
}

#[test]
fn a_refusal_with_json_is_a_json_object() {
    let dir = dir();
    let store = dir.join("controller.redb");
    let output = openkeri(&store, &["id", "show", "nobody", "--json"]);
    assert!(!output.status.success());
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["ok"], false);
    assert!(value["error"].as_str().unwrap().contains("holds no events"));
}

#[test]
fn every_command_has_help() {
    let dir = dir();
    let store = dir.join("controller.redb");
    for args in [
        vec!["--help"],
        vec!["keeper", "--help"],
        vec!["keeper", "new", "--help"],
        vec!["keeper", "show", "--help"],
        vec!["keeper", "passcode", "--help"],
        vec!["salt", "--help"],
        vec!["salt", "new", "--help"],
        vec!["key", "--help"],
        vec!["key", "derive", "--help"],
        vec!["recovery", "--help"],
        vec!["recovery", "key", "--help"],
        vec!["recovery", "rotate", "--help"],
        vec!["id", "--help"],
        vec!["id", "new", "--help"],
        vec!["id", "rotate", "--help"],
        vec!["id", "interact", "--help"],
        vec!["id", "show", "--help"],
        vec!["id", "list", "--help"],
        vec!["log", "--help"],
        vec!["log", "export", "--help"],
        vec!["log", "import", "--help"],
        vec!["pending", "--help"],
        vec!["receipts", "--help"],
        vec!["receipts", "gather", "--help"],
        vec!["receipts", "show", "--help"],
        vec!["witness", "--help"],
        vec!["witness", "authenticate", "--help"],
        vec!["oobi", "--help"],
        vec!["oobi", "resolve", "--help"],
        vec!["oobi", "make", "--help"],
        vec!["endpoint", "--help"],
        vec!["endpoint", "add", "--help"],
        vec!["endpoint", "show", "--help"],
        vec!["location", "add", "--help"],
        vec!["contact", "list", "--help"],
        vec!["contact", "rename", "--help"],
        vec!["mailbox", "read", "--help"],
        vec!["watcher", "add", "--help"],
        vec!["watcher", "ask", "--help"],
        vec!["duplicity", "show", "--help"],
        vec!["delegation", "--help"],
        vec!["delegation", "request", "--help"],
        vec!["delegation", "approve", "--help"],
        vec!["delegation", "finish", "--help"],
        vec!["delegation", "list", "--help"],
        vec!["group", "--help"],
        vec!["group", "new", "--help"],
        vec!["group", "join", "--help"],
        vec!["group", "rotate", "--help"],
        vec!["group", "interact", "--help"],
        vec!["group", "finish", "--help"],
        vec!["group", "list", "--help"],
        vec!["group", "show", "--help"],
        vec!["schema", "--help"],
        vec!["schema", "add", "--help"],
        vec!["schema", "check", "--help"],
        vec!["schema", "list", "--help"],
        vec!["registry", "--help"],
        vec!["registry", "new", "--help"],
        vec!["registry", "list", "--help"],
        vec!["registry", "show", "--help"],
        vec!["registry", "rotate", "--help"],
        vec!["registry", "refresh", "--help"],
        vec!["credential", "--help"],
        vec!["credential", "issue", "--help"],
        vec!["credential", "revoke", "--help"],
        vec!["credential", "verify", "--help"],
        vec!["credential", "list", "--help"],
        vec!["credential", "show", "--help"],
        vec!["credential", "export", "--help"],
        vec!["credential", "import", "--help"],
        vec!["exchange", "--help"],
        vec!["exchange", "apply", "--help"],
        vec!["exchange", "offer", "--help"],
        vec!["exchange", "agree", "--help"],
        vec!["exchange", "grant", "--help"],
        vec!["exchange", "admit", "--help"],
        vec!["exchange", "spurn", "--help"],
        vec!["exchange", "join", "--help"],
        vec!["stream", "--help"],
        vec!["stream", "annotate", "--help"],
        vec!["stream", "deannotate", "--help"],
        vec!["stream", "verify", "--help"],
        vec!["exchange", "list", "--help"],
        vec!["exchange", "show", "--help"],
    ] {
        let text = ok(&openkeri(&store, &args));
        assert!(text.contains("Usage: openkeri"), "{args:?}: {text}");
        assert!(text.lines().count() > 3, "{args:?}: {text}");
    }
    assert!(!store.exists(), "help opens no store");
}

#[test]
fn the_alias_is_the_stem_of_the_key_path_as_in_keripy() {
    let dir = dir();
    let store = dir.join("controller.redb");
    // keripy 1.3.6's `kli init --salt 0AAopenkeri-cli-salt-001 --nopasscode` and then
    // `kli incept --alias same` made this identifier, in this repository's CI.
    let salt = "0AAopenkeri-cli-salt-001";
    ok(&run(
        &store,
        None,
        &["keeper", "new", "--no-passcode", "--salt", salt],
        None,
    ));
    let made = json(&run(&store, None, &["id", "new", "same", "--json"], None));
    assert_eq!(made["pre"], "EOiE6jnwibZeVJChlYgXL169c65T8ygU63N0V6KoNQFE");
    assert_eq!(
        made["keys"][0],
        "DLdozAJG9X3Q3TRko7-JUupESNPEyhGANroZS1dRl2_n"
    );
    // Another alias, another path, other keys; --stem names the path instead.
    let other = json(&run(&store, None, &["id", "new", "other", "--json"], None));
    assert_ne!(other["keys"], made["keys"]);
    let second = dir.join("second.redb");
    ok(&run(
        &second,
        None,
        &["keeper", "new", "--no-passcode", "--salt", salt],
        None,
    ));
    let named = json(&run(
        &second,
        None,
        &["id", "new", "third", "--stem", "same", "--json"],
        None,
    ));
    assert_eq!(named["pre"], made["pre"]);
}

/// A store file put back from an older copy is refused, as rolled back, and `openkeri seal`
/// takes a copy put back on purpose. Test plan 5.3.
#[test]
fn an_older_copy_of_the_store_is_refused_until_it_is_sealed() {
    let dir = dir();
    let store = dir.join("controller.redb");
    json(&openkeri(
        &store,
        &["keeper", "new", "--tier", "test", "--json"],
    ));
    let older = std::fs::read(&store).unwrap();
    ok(&openkeri(&store, &["id", "new", "alice"]));
    std::fs::write(&store, &older).unwrap();
    let rolled = refused(&run(&store, None, &["keeper", "show"], None));
    assert!(rolled.contains("rolled back"), "{rolled}");
    let sealed = json(&run(&store, None, &["seal", "--json"], None));
    assert!(sealed["commits"].as_u64().unwrap() > 0, "{sealed}");
    let shown = json(&run(&store, None, &["keeper", "show", "--json"], None));
    assert_eq!(shown["sealed"], true);
}

/// A reader that closes the pipe, as `head` does, ends no command in a crash: each does its
/// work and gives its own exit code.
#[test]
fn a_closed_pipe_is_no_crash() {
    let store = dir().join("store.redb");
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    ok(&openkeri(&store, &["id", "new", "alice"]));
    let closed = |args: &[&str]| {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_openkeri"))
            .args(args)
            .env("OPENKERI_STORE", &store)
            .env("OPENKERI_PASSCODE", PASSCODE)
            .env_remove("OPENKERI_PASSCODE_FILE")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let ended = child.wait_with_output().unwrap();
        let said = String::from_utf8_lossy(&ended.stderr).into_owned();
        assert!(!said.contains("panicked"), "{args:?}: {said}");
        ended.status.code()
    };
    assert_eq!(closed(&["id", "show", "alice"]), Some(0));
    assert_eq!(closed(&["id", "rotate", "alice", "--json"]), Some(0));
    assert_eq!(closed(&["log", "export", "alice"]), Some(0));
    assert_eq!(closed(&["id", "show", "nobody", "--json"]), Some(1));
    // The rotation was made, though nobody read its report.
    let shown = json(&openkeri(&store, &["id", "show", "alice", "--json"]));
    assert_eq!(shown["sn"], 1, "{shown}");
}

/// Step 11, item 1: the store is backed up to a file and put back. A backup behind the store
/// is put back only with `--forget`, and the identifier is then as the backup held it.
#[test]
fn a_store_is_backed_up_and_put_back() {
    let dir = dir();
    let store = dir.join("controller.redb");
    let kept = dir.join("kept.backup");
    let kept = kept.to_str().unwrap();
    openkeri(&store, &["keeper", "new", "--tier", "test"]);
    let made = json(&openkeri(&store, &["id", "new", "alice", "--json"]));
    let backed = json(&run(&store, None, &["backup", kept, "--json"], None));
    assert_eq!(backed["backup"], kept);
    let held = backed["commits"].as_u64().unwrap();

    // Put back at once, it is the latest: nothing is forgotten.
    let same = json(&run(&store, None, &["restore", kept, "--json"], None));
    assert_eq!(same["latest"], true);
    assert_eq!(same["commits"], held);

    json(&openkeri(&store, &["id", "rotate", "alice", "--json"]));
    let behind = refused(&run(&store, None, &["restore", kept], None));
    assert!(behind.contains("--forget"), "{behind}");
    let shown = json(&run(&store, None, &["id", "show", "alice", "--json"], None));
    assert_eq!(shown["sn"], 1);

    let back = json(&run(
        &store,
        None,
        &["restore", kept, "--forget", "--json"],
        None,
    ));
    assert_eq!(back["latest"], false);
    assert_eq!(back["held"], held);
    assert!(back["commits"].as_u64().unwrap() > held);
    assert!(back["forgotten"].as_u64().unwrap() > 0);
    let shown = json(&run(&store, None, &["id", "show", "alice", "--json"], None));
    assert_eq!(shown["pre"], made["pre"]);
    assert_eq!(shown["sn"], 0);
    // The keeper came back with it: the identifier rotates again.
    let rotated = json(&openkeri(&store, &["id", "rotate", "alice", "--json"]));
    assert_eq!(rotated["outcome"], "accepted");

    // A backup is not a store.
    let not = refused(&run(
        std::path::Path::new(kept),
        None,
        &["id", "show", "alice"],
        None,
    ));
    assert!(not.contains("is a backup"), "{not}");
}

/// Step 11, item 5: `migrate` leaves a store of this version's format as it is.
#[test]
fn a_store_of_this_format_needs_no_migration() {
    let dir = dir();
    let store = dir.join("controller.redb");
    openkeri(&store, &["keeper", "new", "--tier", "test"]);
    let done = json(&run(&store, None, &["migrate", "--json"], None));
    assert_eq!(done["from"], done["to"]);
    assert_eq!(done["copy"], Value::Null);
    json(&openkeri(&store, &["id", "new", "alice", "--json"]));
}
