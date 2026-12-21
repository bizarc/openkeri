//! Keys: salts, a new passcode for the keeper, a passkey's keys, and a recovery code that
//! commits an identifier to its key and then signs the identifier's exit rotation.

mod common;

use std::path::Path;

use common::*;

/// Two secrets, as URL-safe Base64 of 32 bytes.
const CODE: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const OTHER: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";

fn write(dir: &Path, name: &str, text: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_string()
}

#[test]
fn a_salt_is_made_at_random_and_makes_a_keeper() {
    let dir = dir();
    let store = dir.join("controller.redb");
    let one = json(&run(&store, None, &["salt", "new", "--json"], None));
    let two = ok(&run(&store, None, &["salt", "new"], None));
    let one = one["salt"].as_str().unwrap();
    assert!(one.starts_with("0A") && one.len() == 24, "{one}");
    assert_ne!(one, two.trim());
    assert!(!store.exists(), "a salt opens no store");
    ok(&openkeri(
        &store,
        &["keeper", "new", "--tier", "test", "--salt", one],
    ));
}

#[test]
fn the_keeper_is_sealed_under_a_new_passcode() {
    let dir = dir();
    let store = dir.join("controller.redb");
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    ok(&openkeri(&store, &["id", "new", "alice"]));
    let before = json(&run(&store, None, &["keeper", "show", "--json"], None));
    let new = "a-new-passcode-of-thirty-chars";
    let file = write(&dir, "new-passcode", &format!("{new}\n"));
    let changed = json(&openkeri(
        &store,
        &["keeper", "passcode", "--new-passcode-file", &file, "--json"],
    ));
    assert_eq!(changed["sealed"], true);
    assert_ne!(changed["aeid"], before["aeid"]);
    assert!(changed["aeid"].as_str().unwrap().starts_with('B'));

    // The old passcode no longer opens the keeper; the new one does, and the keys are the same.
    let refusal = refused(&openkeri(
        &store,
        &["id", "interact", "alice", "--data", "{}"],
    ));
    assert!(refusal.contains("passcode does not open"), "{refusal}");
    let file_flag = write(&dir, "passcode", new);
    let interacted = json(&run(
        &store,
        None,
        &[
            "--passcode-file",
            &file_flag,
            "id",
            "interact",
            "alice",
            "--data",
            "{}",
            "--json",
        ],
        None,
    ));
    assert_eq!(interacted["outcome"], "accepted");

    // Without a passcode, the secrets are in the clear; then sealed again.
    let clear = json(&run(
        &store,
        Some(new),
        &["keeper", "passcode", "--no-passcode", "--json"],
        None,
    ));
    assert_eq!(clear["sealed"], false);
    ok(&run(
        &store,
        None,
        &["id", "interact", "alice", "--data", "{}"],
        None,
    ));
    ok(&run(
        &store,
        None,
        &[
            "keeper",
            "passcode",
            "--new-passcode-file",
            &write(&dir, "p", PASSCODE),
        ],
        None,
    ));
    ok(&openkeri(
        &store,
        &["id", "interact", "alice", "--data", "{}"],
    ));

    // Without a new passcode and with no terminal, it says what to give.
    let refusal = refused(&openkeri(&store, &["keeper", "passcode"]));
    assert!(refusal.contains("OPENKERI_NEW_PASSCODE"), "{refusal}");
}

#[test]
fn a_passkeys_secret_gives_its_keys() {
    let dir = dir();
    let store = dir.join("none.redb");
    let secret = write(&dir, "secret", &format!("{CODE}\n"));
    let first = json(&run(
        &store,
        None,
        &["key", "derive", "--secret-file", &secret, "--json"],
        None,
    ));
    assert!(first.get("seed").is_none(), "the seed is never shown");
    assert!(first["key"].as_str().unwrap().starts_with('D'));
    assert!(first["digest"].as_str().unwrap().starts_with('E'));
    let again = json(&run(
        &store,
        None,
        &["key", "derive", "--secret-file", &secret, "--json"],
        None,
    ));
    assert_eq!(again, first);
    let next = json(&run(
        &store,
        None,
        &[
            "key",
            "derive",
            "--secret-file",
            &secret,
            "--rotation",
            "1",
            "--json",
        ],
        None,
    ));
    assert_ne!(next["key"], first["key"]);
    assert_ne!(next["path"], first["path"]);
    let other = json(&run(
        &store,
        None,
        &[
            "key",
            "derive",
            "--secret-file",
            &secret,
            "--algorithm",
            "secp256k1",
            "--json",
        ],
        None,
    ));
    assert_ne!(other["key"], first["key"]);
    let words = ok(&run(
        &store,
        None,
        &["key", "derive", "--secret-file", &secret],
        None,
    ));
    assert!(words.contains(first["digest"].as_str().unwrap()), "{words}");
    let empty = write(&dir, "empty", "\n");
    refused(&run(
        &store,
        None,
        &["key", "derive", "--secret-file", &empty],
        None,
    ));
    assert!(!store.exists(), "deriving opens no store");
}

#[test]
fn a_recovery_code_signs_the_exit_rotation_it_was_committed_to() {
    let dir = dir();
    let store = dir.join("controller.redb");
    let code = write(&dir, "code", CODE);
    let recovery = json(&run(
        &store,
        None,
        &["recovery", "key", "--code-file", &code, "--json"],
        None,
    ));
    let digest = recovery["digest"].as_str().unwrap().to_string();

    // The identifier commits to the recovery key as its next key.
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    refused(&openkeri(
        &store,
        &["id", "new", "carol", "--next-digest", "not-a-digest"],
    ));
    let made = json(&openkeri(
        &store,
        &["id", "new", "carol", "--next-digest", &digest, "--json"],
    ));
    assert_eq!(made["next"], serde_json::json!([digest]));
    let pre = made["pre"].as_str().unwrap().to_string();
    let refusal = refused(&openkeri(&store, &["id", "rotate", "carol"]));
    assert!(refusal.contains("recovery rotate"), "{refusal}");

    // The new wallet's next key, from a passkey's secret.
    let wallet = write(&dir, "wallet", OTHER);
    let next = json(&run(
        &store,
        None,
        &[
            "key",
            "derive",
            "--secret-file",
            &wallet,
            "--rotation",
            "1",
            "--json",
        ],
        None,
    ));
    let next = next["digest"].as_str().unwrap().to_string();

    // Another code does not sign it.
    let wrong = write(&dir, "wrong", OTHER);
    refused(&run(
        &store,
        None,
        &[
            "recovery",
            "rotate",
            "carol",
            "--code-file",
            &wrong,
            "--next",
            &next,
        ],
        None,
    ));
    let rotated = json(&run(
        &store,
        None,
        &[
            "recovery",
            "rotate",
            "carol",
            "--code-file",
            &code,
            "--next",
            &next,
            "--json",
        ],
        None,
    ));
    assert_eq!(rotated["outcome"], "accepted", "{rotated}");
    assert_eq!(rotated["sn"], 1);
    assert_eq!(rotated["keys"], serde_json::json!([recovery["key"]]));
    let shown = json(&run(&store, None, &["id", "show", "carol", "--json"], None));
    assert_eq!(shown["sn"], 1);
    assert_eq!(shown["keys"], rotated["keys"]);

    // Another controller takes the log and holds the rotation.
    let exported = dir.join("carol.cesr");
    ok(&run(
        &store,
        None,
        &[
            "log",
            "export",
            "carol",
            "--out",
            exported.to_str().unwrap(),
        ],
        None,
    ));
    let other = dir.join("other.redb");
    ok(&run(
        &other,
        None,
        &["log", "import", exported.to_str().unwrap()],
        None,
    ));
    let held = json(&run(&other, None, &["id", "show", &pre, "--json"], None));
    assert_eq!(held["keys"], rotated["keys"]);

    // The code has signed its one rotation: carol's next key is now the wallet's.
    refused(&run(
        &store,
        None,
        &[
            "recovery",
            "rotate",
            "carol",
            "--code-file",
            &code,
            "--next",
            &next,
        ],
        None,
    ));
}

#[test]
fn a_rotation_commits_to_keys_held_elsewhere() {
    let dir = dir();
    let store = dir.join("controller.redb");
    let code = write(&dir, "code", CODE);
    let digest = json(&run(
        &store,
        None,
        &["recovery", "key", "--code-file", &code, "--json"],
        None,
    ))["digest"]
        .clone();
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    ok(&openkeri(&store, &["id", "new", "dave"]));
    let rotated = json(&openkeri(
        &store,
        &[
            "id",
            "rotate",
            "dave",
            "--next-digest",
            digest.as_str().unwrap(),
            "--json",
        ],
    ));
    assert_eq!(rotated["next"], serde_json::json!([digest]));
    let next = write(&dir, "next", OTHER);
    let next = json(&run(
        &store,
        None,
        &["key", "derive", "--secret-file", &next, "--json"],
        None,
    ))["digest"]
        .as_str()
        .unwrap()
        .to_string();
    let exit = json(&run(
        &store,
        None,
        &[
            "recovery",
            "rotate",
            "dave",
            "--code-file",
            &code,
            "--next",
            &next,
            "--json",
        ],
        None,
    ));
    assert_eq!(exit["sn"], 2);
    assert_eq!(exit["outcome"], "accepted");
}
