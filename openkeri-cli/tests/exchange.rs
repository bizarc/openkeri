//! The credential exchange (IPEX), as two controllers work it from the command line: each step
//! goes to the other's mailbox at its witness, and the other reads it with `mailbox read`.
//! With openkeri's own witness run in the test process.

mod common;

use std::path::{Path, PathBuf};

use common::services::Services;
use common::*;
use serde_json::Value;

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
    let admitted = json(&openkeri(
        &bob,
        &["exchange", "admit", "bob", &grant, "--json"],
    ));
    assert_eq!(admitted["verified"], true, "{admitted}");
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

    // A blindable registry's blocks would pass through bob's mailbox host: not granted.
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
    let no = openkeri(&acme, &["exchange", "grant", "acme", &hidden]);
    assert!(refused(&no).contains("blindable"));
}
