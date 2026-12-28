//! The credential exchange (IPEX), as two controllers work it from the command line: each step
//! goes to the other's mailbox at its witness, and the other reads it with `mailbox read`.
//! With openkeri's own witness run in the test process.

mod common;

use std::path::{Path, PathBuf};

use common::services::Services;
use common::*;
use serde_json::{json as value, Value};

const SCHEMA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../openkeri-net/tests/data/schema.json"
);
const SCHEMA_SAID: &str = "EAJUzx2s17wuQMiOi1M-9bRXYp8ZJqWMc-S8k_p7GH4Q";
const SPEC_SCHEMA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/spec.json");
const SPEC_SAID: &str = "EGDRvIE61qpQkqOY2m5zbVmzld4TkeH-3a5LCb-zRyaW";
const LEI: &str = r#"{"LEI": "5493001KJTIIGC8Y1R17"}"#;

fn text(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not text: {v}"))
        .to_string()
}

/// A store with a keeper and an identifier witnessed by w0, which keeps its mailbox.
fn party(dir: &Path, name: &str, services: &Services) -> (PathBuf, String, String) {
    let store = dir.join(format!("{name}.redb"));
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    ok(&openkeri(
        &store,
        &["oobi", "resolve", &services.oobi(0), "--alias", "w0"],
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
    let oobi = text(&json(&openkeri(&store, &["oobi", "make", name, "--json"]))["urls"][0]);
    (store, text(&made["pre"]), oobi)
}

fn read(store: &Path, name: &str) {
    ok(&openkeri(store, &["mailbox", "read", name, "--wait", "1"]));
}

/// The messages of the exchange a store holds, by step.
fn messages(store: &Path) -> Vec<Value> {
    json(&openkeri(store, &["exchange", "list", "--json"]))["messages"]
        .as_array()
        .unwrap()
        .clone()
}

fn the(store: &Path, step: &str) -> Value {
    messages(store)
        .into_iter()
        .rev()
        .find(|m| m["step"] == step)
        .unwrap_or_else(|| panic!("no {step} is held"))
}

fn send(store: &Path, args: &[&str]) -> String {
    let mut all = vec!["exchange"];
    all.extend_from_slice(args);
    all.push("--json");
    let sent = json(&openkeri(store, &all));
    assert_eq!(sent["hosts"].as_array().unwrap().len(), 1, "{sent}");
    text(&sent["said"])
}

#[test]
fn an_issuer_and_a_holder_go_through_every_step_of_the_exchange() {
    let services = Services::witnesses(1);
    let dir = dir();
    let (acme, _, acme_oobi) = party(&dir, "acme", &services);
    let (bob, bob_pre, bob_oobi) = party(&dir, "bob", &services);
    ok(&openkeri(
        &acme,
        &["oobi", "resolve", &bob_oobi, "--alias", "bob"],
    ));
    ok(&openkeri(
        &bob,
        &["oobi", "resolve", &acme_oobi, "--alias", "acme"],
    ));
    ok(&openkeri(&acme, &["schema", "add", SCHEMA]));
    ok(&openkeri(&bob, &["schema", "add", SCHEMA]));
    let registry = json(&openkeri(
        &acme,
        &["registry", "new", "acme", "main", "--wait", "5", "--json"],
    ));
    assert_eq!(registry["outcome"], "accepted", "{registry}");
    let issue = || {
        let made = json(&openkeri(
            &acme,
            &[
                "credential",
                "issue",
                "acme",
                "--registry",
                "main",
                "--schema",
                SCHEMA_SAID,
                "--data",
                LEI,
                "--recipient",
                &bob_pre,
                "--wait",
                "5",
                "--json",
            ],
        ));
        assert_eq!(made["outcome"], "accepted", "{made}");
        text(&made["credential"])
    };
    let said = issue();

    // bob asks, acme offers, bob agrees, acme grants, bob admits.
    let apply = send(
        &bob,
        &["apply", "bob", "--to", "acme", "--schema", SCHEMA_SAID],
    );
    read(&acme, "acme");
    let held = the(&acme, "apply");
    assert_eq!(held["said"], apply.as_str());
    assert_eq!(held["turn"], "yours", "{held}");
    let pending = json(&openkeri(&acme, &["pending", "--json"]));
    assert!(
        pending.to_string().contains("openkeri exchange offer acme"),
        "{pending}"
    );

    // The metadata form is of version 2 credentials only.
    let metadata = openkeri(
        &acme,
        &[
            "exchange",
            "offer",
            "acme",
            &said,
            "--answers",
            &apply,
            "--metadata",
        ],
    );
    assert!(refused(&metadata).contains("version 2"));
    let offer = send(&acme, &["offer", "acme", &said, "--answers", &apply]);
    assert_eq!(the(&acme, "offer")["credential"], said.as_str());
    read(&bob, "bob");
    assert_eq!(the(&bob, "apply")["turn"], "answered");
    assert_eq!(the(&bob, "offer")["turn"], "yours");
    let agree = send(&bob, &["agree", "bob", &offer]);
    read(&acme, "acme");
    let grant = send(&acme, &["grant", "acme", &said, "--answers", &agree]);
    // A message is answered once.
    let again = openkeri(
        &acme,
        &["exchange", "grant", "acme", &said, "--answers", &agree],
    );
    assert!(refused(&again).contains("answered already"));

    read(&bob, "bob");
    assert_eq!(the(&bob, "grant")["turn"], "yours");
    assert_eq!(the(&bob, "grant")["credential"], said.as_str());

    // An issuer bob does not trust, and a name that is no one's: neither is admitted, nothing
    // is held or sent, and the grant is still his to answer.
    let trusting = |root: &str, more: &[&str]| {
        let mut args = vec!["exchange", "admit", "bob", &grant, "--trust", root];
        args.extend(more);
        openkeri(&bob, &args)
    };
    let not = refused(&trusting("bob", &[]));
    assert!(
        not.contains("does not lead back to a trusted issuer"),
        "{not}"
    );
    assert!(refused(&trusting("nobody", &[])).contains("'nobody' is neither"));
    refused(&openkeri(&bob, &["credential", "verify", &said]));
    assert_eq!(the(&bob, "grant")["turn"], "yours");
    let admitted = json(&trusting("acme", &["--json"]));
    assert_eq!(admitted["verified"], true, "{admitted}");
    assert_eq!(admitted["trusted"], registry["issuer"], "{admitted}");
    assert!(!admitted["unchecked"].to_string().contains("trusted root"));
    assert_eq!(admitted["credential"], said.as_str());
    let verified = json(&openkeri(&bob, &["credential", "verify", &said, "--json"]));
    assert_eq!(verified["ok"], true, "{verified}");
    read(&acme, "acme");
    assert_eq!(the(&acme, "grant")["turn"], "answered");
    assert_eq!(the(&acme, "admit")["turn"], "done");
    let shown = json(&openkeri(&acme, &["exchange", "show", &grant, "--json"]));
    assert!(
        shown["message"]["thread"].as_array().unwrap().len() >= 4,
        "{shown}"
    );

    // The note of a message is shown, and cannot act on the terminal.
    let noted = send(
        &acme,
        &[
            "apply",
            "acme",
            "--to",
            "bob",
            "--schema",
            SCHEMA_SAID,
            "--note",
            "Code 4821\u{1b}[2J",
        ],
    );
    read(&bob, "bob");
    let shown = json(&openkeri(&bob, &["exchange", "show", &noted, "--json"]));
    assert_eq!(shown["message"]["note"], "Code 4821\u{1b}[2J");
    let shown = openkeri(&bob, &["exchange", "show", &noted]);
    let shown = String::from_utf8(shown.stdout).unwrap();
    assert!(shown.contains("Code 4821 [2J"), "{shown}");

    // A grant may start an exchange; bob refuses this one, and it cannot then be admitted.
    let second = issue();
    let grant = send(&acme, &["grant", "acme", &second]);
    read(&bob, "bob");
    send(&bob, &["spurn", "bob", &grant]);
    assert!(
        refused(&openkeri(&bob, &["exchange", "admit", "bob", &grant]))
            .contains("answered already")
    );
    read(&acme, "acme");
    assert_eq!(the(&acme, "spurn")["turn"], "done");
    assert!(json(&openkeri(&bob, &["credential", "list", "--json"]))
        .to_string()
        .contains(&said));
}

#[test]
fn a_credential_of_a_registry_of_the_specification_is_granted_in_version_2() {
    let services = Services::witnesses(1);
    let dir = dir();
    let (acme, _, acme_oobi) = party(&dir, "acme", &services);
    let (bob, bob_pre, bob_oobi) = party(&dir, "bob", &services);
    ok(&openkeri(
        &acme,
        &["oobi", "resolve", &bob_oobi, "--alias", "bob"],
    ));
    ok(&openkeri(
        &bob,
        &["oobi", "resolve", &acme_oobi, "--alias", "acme"],
    ));
    ok(&openkeri(&acme, &["schema", "add", SPEC_SCHEMA]));
    ok(&openkeri(&bob, &["schema", "add", SPEC_SCHEMA]));
    ok(&openkeri(
        &acme,
        &["registry", "new", "acme", "open", "--spec", "--wait", "5"],
    ));
    let made = json(&openkeri(
        &acme,
        &[
            "credential",
            "issue",
            "acme",
            "--registry",
            "open",
            "--schema",
            SPEC_SAID,
            "--data",
            LEI,
            "--recipient",
            &bob_pre,
            "--wait",
            "5",
            "--json",
        ],
    ));
    let said = text(&made["credential"]);
    // The offer shows the metadata form, with a digest of its own; the grant, the credential.
    let offer = send(
        &acme,
        &["offer", "acme", &said, "--metadata", "--version", "2"],
    );
    let shown = the(&acme, "offer");
    assert_ne!(shown["credential"], said.as_str(), "{shown}");
    read(&bob, "bob");
    let agree = send(&bob, &["agree", "bob", &offer]);
    read(&acme, "acme");
    let grant = send(&acme, &["grant", "acme", &said, "--answers", &agree]);
    read(&bob, "bob");
    assert_eq!(the(&bob, "grant")["credential"], said.as_str());
    let admitted = json(&openkeri(
        &bob,
        &["exchange", "admit", "bob", &grant, "--json"],
    ));
    assert_eq!(admitted["verified"], true, "{admitted}");
    read(&acme, "acme");
    assert_eq!(the(&acme, "grant")["turn"], "answered");

    // A blindable registry: its blocks stay with acme, and the grant carries the registry's
    // salt sealed to bob's key, which opens the state for bob alone.
    ok(&openkeri(
        &acme,
        &[
            "registry",
            "new",
            "acme",
            "hidden",
            "--blindable",
            "--wait",
            "5",
        ],
    ));
    let made = json(&openkeri(
        &acme,
        &[
            "credential",
            "issue",
            "acme",
            "--registry",
            "hidden",
            "--schema",
            SPEC_SAID,
            "--data",
            LEI,
            "--recipient",
            &bob_pre,
            "--wait",
            "5",
            "--json",
        ],
    ));
    let hidden = text(&made["credential"]);
    let sent = json(&openkeri(
        &acme,
        &["exchange", "grant", "acme", &hidden, "--json"],
    ));
    assert_eq!(sent["sealed_salt"], true, "{sent}");
    let grant = text(&sent["said"]);
    read(&bob, "bob");
    let admitted = json(&openkeri(
        &bob,
        &["exchange", "admit", "bob", &grant, "--json"],
    ));
    assert_eq!(admitted["verified"], true, "{admitted}");
    assert!(admitted["disclosed"].as_u64().unwrap() >= 1, "{admitted}");
    let state_at = |store: &Path| {
        json(&openkeri(store, &["credential", "list", "--json"]))["credentials"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["said"] == hidden.as_str())
            .map(|c| c["state"].clone())
            .unwrap()
    };
    assert_eq!(state_at(&bob), "issued");

    // bob passes it on to carol: the salt, opened with bob's keeper, goes sealed to carol's.
    let (carol, _, carol_oobi) = party(&dir, "carol", &services);
    ok(&openkeri(
        &bob,
        &["oobi", "resolve", &carol_oobi, "--alias", "carol"],
    ));
    ok(&openkeri(
        &carol,
        &["oobi", "resolve", &bob_oobi, "--alias", "bob"],
    ));
    ok(&openkeri(&carol, &["schema", "add", SPEC_SCHEMA]));
    let onward = send(&bob, &["grant", "bob", &hidden, "--to", "carol"]);
    read(&carol, "carol");
    let admitted = json(&openkeri(
        &carol,
        &["exchange", "admit", "carol", &onward, "--json"],
    ));
    assert_eq!(admitted["verified"], true, "{admitted}");
    assert_eq!(state_at(&carol), "issued");

    // Another, which reaches bob as a file and not by a grant: bob holds its blocks and no salt.
    ok(&openkeri(
        &acme,
        &[
            "registry",
            "new",
            "acme",
            "filed",
            "--blindable",
            "--wait",
            "5",
        ],
    ));
    let made = json(&openkeri(
        &acme,
        &[
            "credential",
            "issue",
            "acme",
            "--registry",
            "filed",
            "--schema",
            SPEC_SAID,
            "--data",
            LEI,
            "--recipient",
            &bob_pre,
            "--wait",
            "5",
            "--json",
        ],
    ));
    let filed = text(&made["credential"]);
    let export = dir.join("filed.cesr");
    ok(&openkeri(
        &acme,
        &[
            "credential",
            "export",
            &filed,
            "--out",
            export.to_str().unwrap(),
        ],
    ));
    ok(&openkeri(
        &bob,
        &["credential", "import", export.to_str().unwrap()],
    ));
    // With no salt to give, the grant lets carol read the state now and no later one.
    let sent = json(&openkeri(
        &bob,
        &[
            "exchange", "grant", "bob", &filed, "--to", "carol", "--json",
        ],
    ));
    assert_eq!(sent["state_only"], true, "{sent}");
    assert_eq!(sent["sealed_salt"], false, "{sent}");
    read(&carol, "carol");
    let admitted = json(&openkeri(
        &carol,
        &["exchange", "admit", "carol", &text(&sent["said"]), "--json"],
    ));
    assert_eq!(admitted["verified"], true, "{admitted}");
    assert_eq!(admitted["disclosed"], 1, "{admitted}");

    // acme gives bob the salt in a file. Another registry's salt is refused.
    let salts = dir.join("salts.json");
    ok(&openkeri(
        &acme,
        &[
            "registry",
            "salt",
            "filed",
            "--out",
            salts.to_str().unwrap(),
        ],
    ));
    let mut given: Value = serde_json::from_slice(&std::fs::read(&salts).unwrap()).unwrap();
    let right = given["registrySalts"][0]["salt"].clone();
    given["registrySalts"][0]["salt"] = value!("0AAAAAAAAAAAAAAAAAAAAAAA");
    let wrong = dir.join("wrong.json");
    std::fs::write(&wrong, given.to_string()).unwrap();
    let no = openkeri(&bob, &["credential", "salts", wrong.to_str().unwrap()]);
    assert!(refused(&no).contains("opens none"), "{}", refused(&no));
    let took = json(&openkeri(
        &bob,
        &["credential", "salts", salts.to_str().unwrap(), "--json"],
    ));
    assert_eq!(took["salts"][0]["state"], "issued", "{took}");
    assert!(!took.to_string().contains(right.as_str().unwrap()));
    // With it bob reads a later update that comes without its block, and can seal it onward.
    ok(&openkeri(
        &acme,
        &["credential", "revoke", "acme", &filed, "--wait", "5"],
    ));
    ok(&openkeri(
        &acme,
        &[
            "credential",
            "export",
            &filed,
            "--out",
            export.to_str().unwrap(),
        ],
    ));
    let bare = without_blocks(&std::fs::read(&export).unwrap());
    std::fs::write(&export, bare).unwrap();
    ok(&openkeri(
        &bob,
        &["credential", "import", export.to_str().unwrap()],
    ));
    let took = json(&openkeri(
        &bob,
        &["credential", "salts", salts.to_str().unwrap(), "--json"],
    ));
    assert_eq!(took["salts"][0]["state"], "revoked", "{took}");
    let sent = json(&openkeri(
        &bob,
        &[
            "exchange", "grant", "bob", &filed, "--to", "carol", "--json",
        ],
    ));
    assert_eq!(sent["sealed_salt"], true, "{sent}");
    // Asked to, it keeps the salt back though it holds it.
    let sent = json(&openkeri(
        &bob,
        &[
            "exchange",
            "grant",
            "bob",
            &filed,
            "--to",
            "carol",
            "--state-only",
            "--json",
        ],
    ));
    assert_eq!(sent["sealed_salt"], false, "{sent}");
    assert_eq!(sent["state_only"], true, "{sent}");

    // A grant to an identifier whose log is not held cannot seal the salt to its key.
    let no = openkeri(
        &acme,
        &["exchange", "grant", "acme", &hidden, "--to", "carol"],
    );
    assert!(refused(&no).contains("not held"), "{}", refused(&no));
}

/// A stream without the blocks that open its blinded updates.
fn without_blocks(stream: &[u8]) -> Vec<u8> {
    let mut messages = openkeri::event::Message::parse_bytes(stream).unwrap();
    messages.iter_mut().for_each(|m| m.blinded.clear());
    messages
        .iter()
        .flat_map(|m| m.encode_bytes().unwrap())
        .collect()
}

/// Gives one controller's log of an identifier to another.
fn pass_log(from: &Path, to: &Path, name: &str, dir: &Path) {
    let file = dir.join(format!(
        "{name}-{}.cesr",
        to.file_stem().unwrap().to_string_lossy()
    ));
    ok(&openkeri(
        from,
        &["log", "export", name, "--out", file.to_str().unwrap()],
    ));
    ok(&openkeri(to, &["log", "import", file.to_str().unwrap()]));
}

fn pending(store: &Path) -> Value {
    json(&openkeri(store, &["pending", "--json"]))
}

#[test]
fn a_group_admits_a_credential_and_grants_it_on_once_its_members_sign() {
    let services = Services::witnesses(1);
    let dir = dir();
    let (acme, _, acme_oobi) = party(&dir, "acme", &services);
    let (alice, _, alice_oobi) = party(&dir, "alice", &services);
    let (bob, _, bob_oobi) = party(&dir, "bob", &services);
    let (carol, carol_pre, carol_oobi) = party(&dir, "carol", &services);
    ok(&openkeri(
        &alice,
        &["oobi", "resolve", &bob_oobi, "--alias", "bob"],
    ));
    ok(&openkeri(
        &bob,
        &["oobi", "resolve", &alice_oobi, "--alias", "alice"],
    ));
    for store in [&alice, &bob] {
        ok(&openkeri(
            store,
            &["oobi", "resolve", &acme_oobi, "--alias", "acme"],
        ));
        ok(&openkeri(
            store,
            &["oobi", "resolve", &carol_oobi, "--alias", "carol"],
        ));
    }

    // alice and bob make the group 'team': both sign each of its events.
    let proposed = json(&openkeri(
        &alice,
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
    let icp = text(&proposed["said"]);
    let team = text(&proposed["pre"]);
    read(&bob, "bob");
    ok(&openkeri(
        &bob,
        &[
            "group", "join", &icp, "--member", "bob", "--alias", "team", "--wait", "5",
        ],
    ));
    read(&alice, "alice");
    ok(&openkeri(&alice, &["group", "finish", &icp, "--wait", "5"]));
    for store in [&acme, &carol] {
        pass_log(&alice, store, "team", &dir);
    }
    for store in [&acme, &alice, &bob, &carol] {
        ok(&openkeri(store, &["schema", "add", SCHEMA]));
    }

    // acme grants a credential to the group: a member reads the group's mailbox.
    ok(&openkeri(
        &acme,
        &["registry", "new", "acme", "main", "--wait", "5"],
    ));
    let made = json(&openkeri(
        &acme,
        &[
            "credential",
            "issue",
            "acme",
            "--registry",
            "main",
            "--schema",
            SCHEMA_SAID,
            "--data",
            LEI,
            "--recipient",
            &team,
            "--wait",
            "5",
            "--json",
        ],
    ));
    let said = text(&made["credential"]);
    let grant = send(&acme, &["grant", "acme", &said]);
    read(&alice, "team");
    read(&bob, "team");
    assert_eq!(the(&alice, "grant")["turn"], "yours");

    // alice admits for the group: it waits for bob, who joins. His signature makes enough,
    // and alice's key signs first, so, as keripy elects, alice sends it at her next read.
    let admit = json(&openkeri(
        &alice,
        &["exchange", "admit", "team", &grant, "--json"],
    ));
    assert_eq!(admit["verified"], true, "{admit}");
    assert!(admit["unchecked"].to_string().contains("No trusted root"));
    assert_eq!(admit["waiting"], true, "{admit}");
    assert_eq!(admit["hosts"], serde_json::json!([]), "{admit}");
    let admit_said = text(&admit["said"]);
    let alice_waits = pending(&alice);
    assert!(
        alice_waits
            .to_string()
            .contains("the signatures of the group's other members"),
        "{alice_waits}"
    );
    read(&bob, "bob");
    let bob_waits = pending(&bob);
    assert!(
        bob_waits
            .to_string()
            .contains(&format!("openkeri exchange join team {admit_said}")),
        "{bob_waits}"
    );
    let joined = json(&openkeri(
        &bob,
        &["exchange", "join", "team", &admit_said, "--json"],
    ));
    assert_eq!(joined["waiting"], false, "{joined}");
    assert_eq!(joined["lead"], false, "{joined}");
    assert_eq!(joined["hosts"], serde_json::json!([]), "{joined}");
    let again = openkeri(&bob, &["exchange", "join", "team", &admit_said]);
    assert!(
        refused(&again).contains("signed the message"),
        "{}",
        refused(&again)
    );
    assert!(!pending(&bob).to_string().contains(&admit_said));
    read(&alice, "alice");
    read(&acme, "acme");
    assert_eq!(the(&acme, "grant")["turn"], "answered");
    assert_eq!(the(&acme, "admit")["from"], team.as_str());
    assert!(
        !pending(&alice).to_string().contains(&admit_said),
        "{}",
        pending(&alice)
    );
    let again = openkeri(&alice, &["exchange", "admit", "team", &grant]);
    assert!(
        refused(&again).contains("answered already"),
        "{}",
        refused(&again)
    );

    // The group grants the credential on to carol. bob, who never held it, verifies what he
    // signs with what alice sent him with her proposal; alice sends it once he has.
    let onward = json(&openkeri(
        &alice,
        &[
            "exchange", "grant", "team", &said, "--to", "carol", "--json",
        ],
    ));
    assert_eq!(onward["waiting"], true, "{onward}");
    let onward = text(&onward["said"]);
    read(&bob, "bob");
    assert!(pending(&bob).to_string().contains(&onward));
    ok(&openkeri(&bob, &["exchange", "join", "team", &onward]));
    read(&alice, "alice");
    read(&carol, "carol");
    let admitted = json(&openkeri(
        &carol,
        &["exchange", "admit", "carol", &onward, "--json"],
    ));
    assert_eq!(admitted["verified"], true, "{admitted}");

    // bob starts one: he grants carol, as the group, a credential of his own that alice does not
    // hold. alice, whose key signs first, sends it as she joins, with what verifies it.
    ok(&openkeri(
        &bob,
        &["registry", "new", "bob", "bobs", "--wait", "5"],
    ));
    let made = json(&openkeri(
        &bob,
        &[
            "credential",
            "issue",
            "bob",
            "--registry",
            "bobs",
            "--schema",
            SCHEMA_SAID,
            "--data",
            LEI,
            "--recipient",
            &carol_pre,
            "--wait",
            "5",
            "--json",
        ],
    ));
    let bobs = text(&made["credential"]);
    let started = json(&openkeri(
        &bob,
        &[
            "exchange", "grant", "team", &bobs, "--to", "carol", "--json",
        ],
    ));
    assert_eq!(started["waiting"], true, "{started}");
    let started = text(&started["said"]);
    read(&alice, "alice");
    assert!(pending(&alice).to_string().contains(&started));
    let joined = json(&openkeri(
        &alice,
        &["exchange", "join", "team", &started, "--json"],
    ));
    assert_eq!(joined["waiting"], false, "{joined}");
    assert_eq!(joined["lead"], true, "{joined}");
    assert_eq!(joined["registry_held"], true, "{joined}");
    assert_eq!(
        joined["hosts"].as_array().map(Vec::len),
        Some(1),
        "{joined}"
    );
    read(&carol, "carol");
    let admitted = json(&openkeri(
        &carol,
        &["exchange", "admit", "carol", &started, "--json"],
    ));
    assert_eq!(admitted["verified"], true, "{admitted}");

    // Not a group of this controller's, and nothing proposed.
    let no = openkeri(&carol, &["exchange", "join", "team", &onward]);
    assert!(refused(&no).contains("not a group"), "{}", refused(&no));
    let no = openkeri(&bob, &["exchange", "join", "team", &said]);
    assert!(refused(&no).contains("no message"), "{}", refused(&no));
}

/// Two members of a group sign a message of the exchange and tell a third, who never joined the
/// group and does not hold its log. Its mailbox read notes the message, and goes on past it.
#[test]
fn a_mailbox_is_read_past_a_message_of_a_group_not_joined() {
    let services = Services::witnesses(1);
    let dir = dir();
    let (alice, _, alice_oobi) = party(&dir, "alice", &services);
    let (bob, _, bob_oobi) = party(&dir, "bob", &services);
    let (carol, _, carol_oobi) = party(&dir, "carol", &services);
    for (store, others) in [
        (&alice, [("bob", &bob_oobi), ("carol", &carol_oobi)]),
        (&bob, [("alice", &alice_oobi), ("carol", &carol_oobi)]),
        (&carol, [("alice", &alice_oobi), ("bob", &bob_oobi)]),
    ] {
        for (name, oobi) in others {
            ok(&openkeri(
                store,
                &["oobi", "resolve", oobi, "--alias", name],
            ));
        }
    }
    let mut group = vec!["group", "new", "team", "--member", "alice"];
    for name in ["alice", "bob", "carol"] {
        group.extend(["--participant", name]);
    }
    group.extend([
        "--threshold",
        "2",
        "--witness",
        "w0",
        "--wait",
        "5",
        "--json",
    ]);
    let icp = text(&json(&openkeri(&alice, &group))["said"]);
    read(&bob, "bob");
    let args = [
        "group", "join", &icp, "--member", "bob", "--alias", "team", "--wait", "5",
    ];
    ok(&openkeri(&bob, &args));
    read(&alice, "alice");
    ok(&openkeri(&alice, &["group", "finish", &icp, "--wait", "5"]));

    // The group asks carol for a credential. alice proposes the message and bob signs it, and
    // each tells carol, whose store holds no log of the group.
    let args = [
        "exchange",
        "apply",
        "team",
        "--to",
        "carol",
        "--schema",
        SCHEMA_SAID,
        "--json",
    ];
    let apply = text(&json(&openkeri(&alice, &args))["said"]);
    read(&bob, "bob");
    ok(&openkeri(&bob, &["exchange", "join", "team", &apply]));
    let mailbox = ["mailbox", "read", "carol", "--wait", "1", "--json"];
    let first = json(&openkeri(&carol, &mailbox));
    assert!(
        first["hosts"][0]["messages"].as_u64().unwrap() >= 3,
        "{first}"
    );
    // The place moved on: nothing is left to read, and the store still takes what comes next.
    let next = json(&openkeri(&carol, &mailbox));
    assert_eq!(next["hosts"][0]["messages"], 0, "{next}");
}
