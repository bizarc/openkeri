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

    // Whose chain it is: said to be unchecked, unless a trusted issuer is named.
    let verify = |store: &Path, what: &str, trust: &[&str]| {
        let mut args = vec!["credential", "verify", what];
        trust.iter().for_each(|t| args.extend(["--trust", *t]));
        run(store, None, &args, None)
    };
    let from = path(&file);
    let plainly = ok(&verify(&looker, from, &[]));
    assert!(plainly.contains("yes, but no trusted root was checked"));
    assert!(plainly.contains("a later revocation would not show"));
    let issuer = text(&made["issuer"]);
    let by_root = ok(&verify(&looker, from, &[&bob, &issuer]));
    assert!(by_root.contains(&format!("yes, trusted through {issuer}")));
    assert!(!by_root.contains("No trusted root"), "{by_root}");
    let not = ok_or_err(&verify(&looker, from, &[&bob]));
    assert!(
        not.contains("does not lead back to a trusted issuer"),
        "{not}"
    );
    refused(&verify(&looker, from, &[&bob]));
    // A name that is no one's is an error, and never a root that is passed over.
    assert!(refused(&verify(&looker, from, &["nobody"])).contains("'nobody' is neither"));
    // The issuer makes its registry's events, so what it holds of them is current.
    let own = ok(&verify(&acme, &said, &["acme"]));
    assert!(
        own.contains("as of") && !own.contains("last asked"),
        "{own}"
    );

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

const SPEC_SCHEMA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/spec.json");
const SPEC_SAID: &str = "EGDRvIE61qpQkqOY2m5zbVmzld4TkeH-3a5LCb-zRyaW";
const PRIVATE_SCHEMA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/private.json");
const PRIVATE_SAID: &str = "ELkYgkpsUUBoSzv-ZSiWJkptpd_qNBnFXnc8Fvuq7FKb";

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// A credential's state at a store, as `credential list` gives it.
fn state_at(store: &Path, said: &str) -> String {
    let listed = json(&run(store, None, &["credential", "list", "--json"], None));
    listed["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["said"] == said)
        .map(|c| text(&c["state"]))
        .unwrap_or_else(|| panic!("{said} is not held: {listed}"))
}

fn exported(store: &Path, said: &str, file: &Path) -> String {
    ok(&run(
        store,
        None,
        &["credential", "export", said, "--out", path(file)],
        None,
    ));
    std::fs::read_to_string(file).unwrap()
}

#[test]
fn registries_of_the_specification_state_credentials_in_the_open_and_blinded() {
    let dir = dir();
    let acme = issuer(&dir, "acme", None);
    for schema in [SPEC_SCHEMA, PRIVATE_SCHEMA] {
        ok(&run(&acme, None, &["schema", "add", schema], None));
    }
    let holder = dir.join("holder.redb");
    ok(&openkeri(&holder, &["keeper", "new", "--tier", "test"]));
    let bob = text(&json(&openkeri(&holder, &["id", "new", "bob", "--json"]))["pre"]);
    // The issuer holds the holder's log, so a blinded update is bound to its latest event.
    let bob_log = dir.join("bob.cesr");
    ok(&run(
        &holder,
        None,
        &["log", "export", "bob", "--out", path(&bob_log)],
        None,
    ));
    ok(&run(&acme, None, &["log", "import", path(&bob_log)], None));
    let looker = dir.join("looker.redb");
    ok(&openkeri(&looker, &["keeper", "new", "--tier", "test"]));
    let verify_file = |file: &Path| {
        json(&run(
            &looker,
            None,
            &["credential", "verify", path(file), "--json"],
            None,
        ))
    };

    // In the open: `rip`, then `upd` for each change of state.
    let open = json(&openkeri(
        &acme,
        &["registry", "new", "acme", "open", "--spec", "--json"],
    ));
    assert_eq!(open["outcome"], "accepted", "{open}");
    assert_eq!(open["kind"], "spec");
    let shown = ok(&run(&acme, None, &["registry", "show", "open"], None));
    assert!(shown.contains("of the ACDC specification"), "{shown}");
    let wrong = openkeri(
        &acme,
        &[
            "credential",
            "issue",
            "acme",
            "--registry",
            "open",
            "--schema",
            SCHEMA_SAID,
            "--data",
            LEI,
        ],
    );
    assert!(refused(&wrong).contains("schema"));
    let issued = json(&openkeri(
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
            &bob,
            "--json",
        ],
    ));
    assert_eq!(issued["outcome"], "accepted", "{issued}");
    let said = text(&issued["credential"]);
    assert_eq!(state_at(&acme, &said), "issued");
    let file = dir.join("open.cesr");
    let stream = exported(&acme, &said, &file);
    assert!(stream.contains("\"t\":\"rip\"") && stream.contains("\"t\":\"upd\""));
    assert!(
        stream.contains("\"rd\":"),
        "a version 2 credential names its registry in rd"
    );
    assert_eq!(verify_file(&file)["ok"], true);
    let revoked = json(&openkeri(
        &acme,
        &["credential", "revoke", "acme", &said, "--json"],
    ));
    assert_eq!(revoked["outcome"], "accepted", "{revoked}");
    assert_eq!(state_at(&acme, &said), "revoked");
    assert!(
        refused(&openkeri(&acme, &["credential", "revoke", "acme", &said])).contains("not issued")
    );
    assert!(refused(&openkeri(&acme, &["registry", "refresh", "open"])).contains("not blindable"));

    // Blindable: a placeholder follows the inception, and each update hides its state.
    let sealed = json(&openkeri(
        &acme,
        &["registry", "new", "acme", "sealed", "--blindable", "--json"],
    ));
    assert_eq!(sealed["outcome"], "accepted", "{sealed}");
    assert_eq!(sealed["placeholder"]["outcome"], "accepted", "{sealed}");
    let issued = json(&openkeri(
        &acme,
        &[
            "credential",
            "issue",
            "acme",
            "--registry",
            "sealed",
            "--schema",
            SPEC_SAID,
            "--data",
            LEI,
            "--recipient",
            &bob,
            "--private",
            "--json",
        ],
    ));
    assert_eq!(issued["outcome"], "accepted", "{issued}");
    assert_eq!(issued["private"], true);
    let said = text(&issued["credential"]);
    assert_eq!(state_at(&acme, &said), "issued");
    let shown = ok(&run(&acme, None, &["registry", "show", "sealed"], None));
    assert!(
        shown.contains("blindable") && shown.contains("updates   2,"),
        "{shown}"
    );
    let another = openkeri(
        &acme,
        &[
            "credential",
            "issue",
            "acme",
            "--registry",
            "sealed",
            "--schema",
            SPEC_SAID,
            "--data",
            LEI,
        ],
    );
    assert!(refused(&another).contains("for one credential"));

    // The export carries the blocks: the holder and a verifier read the state from them.
    let file = dir.join("sealed.cesr");
    let stream = exported(&acme, &said, &file);
    assert_eq!(stream.matches("\"t\":\"bup\"").count(), 2);
    assert!(
        !stream.contains("\"ts\""),
        "the registry states nothing in the open"
    );
    assert_eq!(verify_file(&file)["ok"], true);
    let taken = json(&run(
        &holder,
        None,
        &["credential", "import", path(&file), "--json"],
        None,
    ));
    assert_eq!(taken["credentials"][0], said.as_str(), "{taken}");
    assert_eq!(state_at(&holder, &said), "issued");

    // Published again under a new blind: a verifier without the new block does not know the
    // state, and with it reads that nothing changed.
    let refreshed = json(&openkeri(
        &acme,
        &["registry", "refresh", "sealed", "--json"],
    ));
    assert_eq!(refreshed["outcome"], "accepted", "{refreshed}");
    assert_eq!(refreshed["state"], "issued");
    assert_eq!(state_at(&acme, &said), "issued");

    // Revoked: the issuer's new export tells the holder, and the holder's own export passes
    // the blocks on to a verifier.
    let revoked = json(&openkeri(
        &acme,
        &["credential", "revoke", "acme", &said, "--json"],
    ));
    assert_eq!(revoked["outcome"], "accepted", "{revoked}");
    assert_eq!(state_at(&acme, &said), "revoked");
    let file = dir.join("sealed-revoked.cesr");
    exported(&acme, &said, &file);
    ok(&run(
        &holder,
        None,
        &["credential", "import", path(&file), "--json"],
        None,
    ));
    assert_eq!(state_at(&holder, &said), "revoked");
    let passed = dir.join("passed-on.cesr");
    let stream = exported(&holder, &said, &passed);
    assert_eq!(stream.matches("\"t\":\"bup\"").count(), 4);
    let checked = run(
        &looker,
        None,
        &["credential", "verify", path(&passed), "--json"],
        None,
    );
    assert!(
        ok_or_err(&checked).contains("revoked"),
        "{}",
        ok_or_err(&checked)
    );

    // A private credential from a registry as keripy keeps it: nonces in both places.
    ok(&openkeri(&acme, &["registry", "new", "acme", "main"]));
    let issued = json(&openkeri(
        &acme,
        &[
            "credential",
            "issue",
            "acme",
            "--registry",
            "main",
            "--schema",
            PRIVATE_SAID,
            "--data",
            LEI,
            "--recipient",
            &bob,
            "--private",
            "--json",
        ],
    ));
    assert_eq!(issued["outcome"], "accepted", "{issued}");
    let said = text(&issued["credential"]);
    let shown = json(&run(
        &acme,
        None,
        &["credential", "show", &said, "--json"],
        None,
    ));
    let (top, inner) = (&shown["credential"]["u"], &shown["credential"]["a"]["u"]);
    assert!(
        top.is_string() && inner.is_string() && top != inner,
        "{shown}"
    );
    let file = dir.join("private.cesr");
    exported(&acme, &said, &file);
    assert_eq!(verify_file(&file)["ok"], true);
}

#[test]
fn a_set_issued_in_bulk_shows_one_copy_at_a_time_and_falls_together() {
    let dir = dir();
    let acme = issuer(&dir, "acme", None);
    ok(&run(&acme, None, &["schema", "add", SPEC_SCHEMA], None));
    let holder = dir.join("holder.redb");
    ok(&openkeri(&holder, &["keeper", "new", "--tier", "test"]));
    let bob = text(&json(&openkeri(&holder, &["id", "new", "bob", "--json"]))["pre"]);
    let looker = dir.join("looker.redb");
    ok(&openkeri(&looker, &["keeper", "new", "--tier", "test"]));
    let copies = |registry: Option<&str>, n: &str| {
        let mut args = vec![
            "credential",
            "issue",
            "acme",
            "--schema",
            SPEC_SAID,
            "--data",
            LEI,
            "--copies",
            n,
            "--recipient",
            &bob,
            "--json",
        ];
        if let Some(registry) = registry {
            args.extend_from_slice(&["--registry", registry]);
        }
        openkeri(&acme, &args)
    };

    // A registry as keripy keeps it states credentials by their own digests: no set.
    ok(&openkeri(&acme, &["registry", "new", "acme", "main"]));
    let no = copies(Some("main"), "3");
    assert!(!no.status.success() && ok_or_err(&no).contains("registry of the specification"));
    // A registry, or copies sealed in the log: one or the other is given.
    refused(&openkeri(
        &acme,
        &[
            "credential",
            "issue",
            "acme",
            "--schema",
            SPEC_SAID,
            "--data",
            LEI,
        ],
    ));

    // Through a blindable registry: one update states the set by its aggregate.
    ok(&openkeri(
        &acme,
        &["registry", "new", "acme", "bulk", "--blindable"],
    ));
    let set = json(&copies(Some("bulk"), "3"));
    assert_eq!(set["outcome"], "accepted", "{set}");
    let made: Vec<String> = set["copies"].as_array().unwrap().iter().map(text).collect();
    assert_eq!(made.len(), 3);
    assert!(made[0] != made[1] && made[1] != made[2] && made[0] != made[2]);
    for said in &made {
        assert_eq!(state_at(&acme, said), "issued");
    }
    let no = copies(Some("bulk"), "2");
    assert!(!no.status.success() && ok_or_err(&no).contains("for one credential"));

    // One copy goes out with its proof beside the stream; the verifier and the holder see
    // that copy only.
    let file = dir.join("copy.json");
    let written = exported(&acme, &made[1], &file);
    let envelope: Value = serde_json::from_str(&written).unwrap();
    assert_eq!(envelope["copy"]["blinded"].as_array().unwrap().len(), 3);
    for other in [&made[0], &made[2]] {
        assert!(
            !written.contains(other.as_str()),
            "another copy's digest went out"
        );
    }
    let checked = json(&run(
        &looker,
        None,
        &["credential", "verify", path(&file), "--json"],
        None,
    ));
    assert_eq!(checked["ok"], true, "{checked}");
    let unchecked = checked["report"]["unchecked"].to_string();
    assert!(
        unchecked.contains("No trusted root") && unchecked.contains("schema and the edges"),
        "{unchecked}"
    );
    // A copy is trusted where its issuer is, from its file or held.
    let shown = json(&run(&acme, None, &["id", "show", "acme", "--json"], None));
    let issuer = text(&shown["pre"]);
    for (store, what) in [(&looker, path(&file)), (&acme, made[1].as_str())] {
        let verify = |root: &str| {
            let args = ["credential", "verify", what, "--trust", root];
            run(store, None, &args, None)
        };
        ok(&verify(&issuer));
        refused(&verify(&bob));
        assert!(ok_or_err(&verify(&bob)).contains("does not lead back"));
    }
    let taken = json(&run(
        &holder,
        None,
        &["credential", "import", path(&file), "--json"],
        None,
    ));
    assert_eq!(
        taken["credentials"],
        serde_json::json!([made[1]]),
        "{taken}"
    );
    assert_eq!(state_at(&holder, &made[1]), "issued");

    // A copy with another copy's factor is no copy of the set.
    let other = dir.join("other.json");
    let theirs: Value = serde_json::from_str(&exported(&acme, &made[0], &other)).unwrap();
    let mut forged = envelope.clone();
    forged["copy"]["factor"] = theirs["copy"]["factor"].clone();
    let forged_file = dir.join("forged.json");
    std::fs::write(&forged_file, forged.to_string()).unwrap();
    let failed = run(
        &looker,
        None,
        &["credential", "verify", path(&forged_file)],
        None,
    );
    assert!(
        ok_or_err(&failed).contains("not issued"),
        "{}",
        ok_or_err(&failed)
    );

    // Revoking one copy revokes the set, every copy with it.
    let revoked = json(&openkeri(
        &acme,
        &["credential", "revoke", "acme", &made[2], "--json"],
    ));
    assert_eq!(revoked["outcome"], "accepted", "{revoked}");
    for said in &made {
        assert_eq!(state_at(&acme, said), "revoked");
    }
    exported(&acme, &made[1], &file);
    ok(&run(
        &holder,
        None,
        &["credential", "import", path(&file)],
        None,
    ));
    assert_eq!(state_at(&holder, &made[1]), "revoked");

    // With no registry the set is sealed in the issuer's log, and nothing revokes it.
    let sealed = json(&copies(None, "2"));
    let first = text(&sealed["copies"][0]);
    assert_eq!(state_at(&acme, &first), "issued");
    let file = dir.join("sealed.json");
    exported(&acme, &first, &file);
    let checked = json(&run(
        &looker,
        None,
        &["credential", "verify", path(&file), "--json"],
        None,
    ));
    assert_eq!(checked["ok"], true, "{checked}");
    assert!(
        refused(&openkeri(&acme, &["credential", "revoke", "acme", &first]))
            .contains("nothing can revoke it")
    );
}
