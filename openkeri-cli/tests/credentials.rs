//! Schemas, registries and credentials: an issuer issues and revokes, and a holder takes the
//! credential in and verifies it.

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
const LEI: &str = r#"{"LEI": "5493001KJTIIGC8Y1R17"}"#;

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

/// A store with a keeper, an identifier and the schema held.
fn issuer(dir: &Path, name: &str, witness: Option<&Services>) -> PathBuf {
    let store = dir.join(format!("{name}.redb"));
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    match witness {
        None => ok(&openkeri(&store, &["id", "new", name])),
        Some(services) => {
            ok(&run(
                &store,
                None,
                &["oobi", "resolve", &services.oobi(0), "--alias", "w0"],
                None,
            ));
            ok(&openkeri(
                &store,
                &["id", "new", name, "--witness", "w0", "--wait", "5"],
            ))
        }
    };
    let added = json(&run(
        &store,
        None,
        &["schema", "add", SCHEMA, "--json"],
        None,
    ));
    assert_eq!(added["said"], SCHEMA_SAID);
    store
}

fn issue(store: &Path, name: &str, registry: &str, data: &str, extra: &[&str]) -> Value {
    let mut args = vec![
        "credential",
        "issue",
        name,
        "--registry",
        registry,
        "--schema",
        SCHEMA_SAID,
        "--data",
        data,
        "--json",
    ];
    args.extend_from_slice(extra);
    json(&openkeri(store, &args))
}

#[test]
fn a_schema_is_checked_and_held() {
    let dir = dir();
    let checked = ok(&run(
        &dir.join("none.redb"),
        None,
        &["schema", "check", SCHEMA],
        None,
    ));
    assert!(checked.contains(SCHEMA_SAID), "{checked}");
    let store = issuer(&dir, "acme", None);
    let listed = ok(&run(&store, None, &["schema", "list"], None));
    assert!(listed.contains("Legal entity identifier"), "{listed}");
    // A schema whose digest is not its own is refused.
    let bad = dir.join("bad.json");
    let mut schema: Value =
        serde_json::from_str(&std::fs::read_to_string(SCHEMA).unwrap()).unwrap();
    schema["title"] = "changed".into();
    std::fs::write(&bad, schema.to_string()).unwrap();
    refused(&run(
        &store,
        None,
        &["schema", "add", bad.to_str().unwrap()],
        None,
    ));
}

#[test]
fn an_issuer_issues_and_revokes_and_a_holder_verifies() {
    let dir = dir();
    let acme = issuer(&dir, "acme", None);
    let made = json(&openkeri(
        &acme,
        &["registry", "new", "acme", "main", "--json"],
    ));
    assert_eq!(made["outcome"], "accepted", "{made}");
    let registry = text(&made["registry"]);
    refused(&openkeri(&acme, &["registry", "new", "acme", "main"]));

    // The holder, with an identifier the credential is issued to.
    let holder = dir.join("holder.redb");
    ok(&openkeri(&holder, &["keeper", "new", "--tier", "test"]));
    let bob = json(&openkeri(&holder, &["id", "new", "bob", "--json"]));
    let bob = text(&bob["pre"]);

    // Data the schema does not allow is refused; data it allows is issued.
    let wrong = openkeri(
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
            r#"{"name": "x"}"#,
        ],
    );
    assert!(refused(&wrong).contains("schema"));
    let issued = issue(&acme, "acme", "main", LEI, &["--recipient", &bob]);
    assert_eq!(issued["outcome"], "accepted", "{issued}");
    assert_eq!(issued["registry"], registry.as_str());
    let said = text(&issued["credential"]);
    let listed = json(&run(&acme, None, &["credential", "list", "--json"], None));
    assert_eq!(listed["credentials"][0]["state"], "issued", "{listed}");
    assert_eq!(listed["credentials"][0]["recipient"], bob.as_str());
    let verified = json(&run(
        &acme,
        None,
        &["credential", "verify", &said, "--json"],
        None,
    ));
    assert_eq!(verified["ok"], true, "{verified}");
    let shown = ok(&run(&acme, None, &["credential", "show", &said], None));
    assert!(shown.contains("5493001KJTIIGC8Y1R17"), "{shown}");
    let registries = ok(&run(&acme, None, &["registry", "show", "main"], None));
    assert!(registries.contains(&said), "{registries}");

    // The export, verified from the file alone by a store that takes nothing in.
    let file = dir.join("credential.cesr");
    ok(&run(
        &acme,
        None,
        &[
            "credential",
            "export",
            &said,
            "--out",
            file.to_str().unwrap(),
        ],
        None,
    ));
    let looker = dir.join("looker.redb");
    ok(&openkeri(&looker, &["keeper", "new", "--tier", "test"]));
    let checked = json(&run(
        &looker,
        None,
        &["credential", "verify", file.to_str().unwrap(), "--json"],
        None,
    ));
    assert_eq!(checked["ok"], true, "{checked}");
    let none = ok(&run(&looker, None, &["credential", "list"], None));
    assert!(none.contains("no credential is held"), "{none}");

    // The holder takes it in.
    let taken = json(&run(
        &holder,
        None,
        &["credential", "import", file.to_str().unwrap(), "--json"],
        None,
    ));
    assert_eq!(taken["credentials"][0], said.as_str(), "{taken}");
    let held = json(&run(&holder, None, &["credential", "list", "--json"], None));
    assert_eq!(held["credentials"][0]["issued"], false);
    assert_eq!(held["credentials"][0]["state"], "issued", "{held}");

    // Revoked, it no longer verifies, here or at the holder once it has the new events.
    let revoked = json(&openkeri(
        &acme,
        &["credential", "revoke", "acme", &said, "--json"],
    ));
    assert_eq!(revoked["outcome"], "accepted", "{revoked}");
    refused(&openkeri(&acme, &["credential", "revoke", "acme", &said]));
    let failed = run(&acme, None, &["credential", "verify", &said], None);
    assert!(ok_or_err(&failed).contains("revoked"));
    ok(&run(
        &acme,
        None,
        &[
            "credential",
            "export",
            &said,
            "--out",
            file.to_str().unwrap(),
        ],
        None,
    ));
    ok(&run(
        &holder,
        None,
        &["credential", "import", file.to_str().unwrap()],
        None,
    ));
    let held = json(&run(&holder, None, &["credential", "list", "--json"], None));
    assert_eq!(held["credentials"][0]["state"], "revoked", "{held}");
    // Only its issuer revokes a credential.
    refused(&openkeri(&holder, &["credential", "revoke", "bob", &said]));
}

/// What a command printed, to standard output or as its error.
fn ok_or_err(output: &std::process::Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn a_witnessed_issuer_waits_for_its_anchor_and_gives_its_witness_the_registry() {
    let mut services = Services::witnesses(1);
    let dir = dir();
    let acme = issuer(&dir, "acme", Some(&services));
    let made = json(&openkeri(
        &acme,
        &["registry", "new", "acme", "main", "--wait", "5", "--json"],
    ));
    assert_eq!(made["outcome"], "accepted", "{made}");
    assert_eq!(made["witnesses"][0]["given"], true, "{made}");

    // With its witness away, the issuance waits for the anchor's receipt.
    services.stop(0);
    let issued = issue(&acme, "acme", "main", LEI, &[]);
    assert_eq!(
        issued["outcome"], "waits for witness receipts on its anchor",
        "{issued}"
    );
    let said = text(&issued["credential"]);
    let pending = json(&run(&acme, None, &["pending", "--json"], None));
    let kinds: Vec<Value> = pending["pending"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["kind"].clone())
        .collect();
    assert!(kinds.contains(&"registry".into()), "{pending}");
    services.again(0);
    let gathered = json(&openkeri(
        &acme,
        &["receipts", "gather", "acme", "--wait", "5", "--json"],
    ));
    assert_eq!(
        gathered["registry_events"].as_array().unwrap().len(),
        1,
        "{gathered}"
    );
    assert_eq!(
        gathered["registry_events"][0]["witnesses"][0]["given"],
        true
    );
    let held = json(&run(&acme, None, &["credential", "list", "--json"], None));
    assert_eq!(held["credentials"][0]["said"], said.as_str());
    assert_eq!(held["credentials"][0]["state"], "issued", "{held}");
    let pending = ok(&run(&acme, None, &["pending"], None));
    assert!(pending.contains("nothing is pending"), "{pending}");
}

#[test]
fn a_registry_with_backers_counts_each_event_once_its_backers_sign() {
    // w0 witnesses the issuer; w1 and w2 back the registry.
    let mut services = Services::witnesses(3);
    let dir = dir();
    let acme = issuer(&dir, "acme", Some(&services));
    for n in [1, 2] {
        ok(&run(
            &acme,
            None,
            &[
                "oobi",
                "resolve",
                &services.oobi(n),
                "--alias",
                &format!("b{n}"),
            ],
            None,
        ));
    }
    let (b1, b2) = (services.pre(1), services.pre(2));
    let made = json(&openkeri(
        &acme,
        &[
            "registry",
            "new",
            "acme",
            "main",
            "--backer",
            &b1,
            "--backer",
            &b2,
            "--backer-threshold",
            "2",
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(made["outcome"], "accepted", "{made}");
    assert_eq!(made["backers"][0]["outcome"], "signed", "{made}");
    assert_eq!(made["backers"][1]["outcome"], "signed", "{made}");
    assert_eq!(made["witnesses"][0]["given"], true, "{made}");
    let shown = ok(&run(&acme, None, &["registry", "show", "main"], None));
    assert!(shown.contains("2 of 2 sign each event"), "{shown}");
    assert!(shown.contains(&b2), "{shown}");

    // With a backer away, the issuance waits for its signature.
    services.stop(2);
    let issued = issue(&acme, "acme", "main", LEI, &[]);
    assert_eq!(
        issued["outcome"], "waits for its backers' signatures",
        "{issued}"
    );
    assert_eq!(issued["backers"][0]["outcome"], "signed", "{issued}");
    assert_eq!(issued["backers"][1]["outcome"], "not reached", "{issued}");
    let said = text(&issued["credential"]);
    let pending = ok(&run(&acme, None, &["pending"], None));
    assert!(pending.contains("backers' signatures"), "{pending}");
    // The credential cannot be revoked while its issuance waits.
    let refused = openkeri(&acme, &["credential", "revoke", "acme", &said]);
    let why = ok_or_err(&refused);
    assert!(why.contains("not issued"), "{why}");
    services.again(2);
    let gathered = json(&openkeri(
        &acme,
        &["receipts", "gather", "acme", "--wait", "5", "--json"],
    ));
    assert_eq!(
        gathered["registry_events"][0]["accepted"], true,
        "{gathered}"
    );
    let held = json(&run(&acme, None, &["credential", "list", "--json"], None));
    assert_eq!(held["credentials"][0]["state"], "issued", "{held}");

    // The export carries the backers' signatures: a store that takes nothing in verifies it.
    let file = dir.join("backed.cesr");
    ok(&run(
        &acme,
        None,
        &[
            "credential",
            "export",
            &said,
            "--out",
            file.to_str().unwrap(),
        ],
        None,
    ));
    let looker = dir.join("looker.redb");
    ok(&openkeri(&looker, &["keeper", "new", "--tier", "test"]));
    let checked = json(&run(
        &looker,
        None,
        &["credential", "verify", file.to_str().unwrap(), "--json"],
        None,
    ));
    assert_eq!(checked["ok"], true, "{checked}");

    // A rotation cuts a backer; the events after it need the one left.
    let rotated = json(&openkeri(
        &acme,
        &[
            "registry",
            "rotate",
            "main",
            "--cut",
            &b2,
            "--backer-threshold",
            "1",
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(rotated["outcome"], "accepted", "{rotated}");
    let shown = ok(&run(&acme, None, &["registry", "show", "main"], None));
    assert!(shown.contains("1 of 1 sign each event"), "{shown}");
    services.stop(2);
    let revoked = json(&openkeri(
        &acme,
        &[
            "credential",
            "revoke",
            "acme",
            &said,
            "--wait",
            "5",
            "--json",
        ],
    ));
    assert_eq!(revoked["outcome"], "accepted", "{revoked}");
    assert_eq!(revoked["backers"].as_array().unwrap().len(), 1, "{revoked}");
    let held = json(&run(&acme, None, &["credential", "list", "--json"], None));
    assert_eq!(held["credentials"][0]["state"], "revoked", "{held}");

    // A registry that states NB has no backers to change.
    ok(&openkeri(
        &acme,
        &["registry", "new", "acme", "plain", "--wait", "5"],
    ));
    let refused = openkeri(&acme, &["registry", "rotate", "plain", "--add", &b1]);
    assert!(!refused.status.success());
    let why = ok_or_err(&refused);
    assert!(why.contains("states 'NB'"), "{why}");
}
