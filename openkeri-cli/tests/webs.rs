//! `openkeri did webs`: an identifier designates a web address, the two files are written,
//! and they resolve from disk. A file changed after it was written does not.

mod common;

use std::path::{Path, PathBuf};

use common::{dir, json, ok, openkeri, run};
use serde_json::Value;

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

/// A store with a keeper, an identifier and a registry, and the identifier's prefix.
fn controller(dir: &Path, name: &str) -> (PathBuf, String) {
    let store = dir.join(format!("{name}.redb"));
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    let made = json(&openkeri(&store, &["id", "new", name, "--json"]));
    ok(&openkeri(&store, &["registry", "new", name, "reg"]));
    (store, text(&made["pre"]))
}

/// Why a command failed: what it wrote, on either stream.
fn refused(output: &std::process::Output) -> String {
    assert!(!output.status.success(), "the command succeeded");
    let mut text = String::from_utf8_lossy(&output.stdout).to_string();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    text
}

fn resolve(dir: &Path, did: &str, at: &Path) -> std::process::Output {
    run(
        &dir.join("none.redb"),
        None,
        &[
            "did",
            "webs",
            "resolve",
            did,
            "--did-json",
            at.join("did.json").to_str().unwrap(),
            "--keri-cesr",
            at.join("keri.cesr").to_str().unwrap(),
            "--json",
        ],
        None,
    )
}

#[test]
fn an_identifier_is_designated_published_and_resolved() {
    let dir = dir();
    let (store, pre) = controller(&dir, "acme");
    let did = format!("did:webs:example.com:{pre}");
    let out = dir.join("site");
    let publish = |did: &str| {
        let out = out.to_str().unwrap();
        openkeri(
            &store,
            &[
                "did", "webs", "publish", "acme", did, "--out", out, "--json",
            ],
        )
    };

    // Before any alias is designated nothing is published.
    let why = refused(&publish(&did));
    assert!(why.contains("has designated no alias"), "{why}");
    // A did:webs of another identifier is not this identifier's to designate.
    let other = "did:webs:example.com:EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR";
    let why = refused(&openkeri(
        &store,
        &["did", "webs", "alias", "acme", other, "--registry", "reg"],
    ));
    assert!(why.contains("not of"), "{why}");
    let why = refused(&openkeri(
        &store,
        &[
            "did",
            "webs",
            "alias",
            "acme",
            "did:web:example.com",
            "--registry",
            "reg",
        ],
    ));
    assert!(why.contains("did:webs"), "{why}");

    // The alias: a credential of the method's schema, which the command holds by itself.
    let designated = json(&openkeri(
        &store,
        &[
            "did",
            "webs",
            "alias",
            "acme",
            &did,
            "--registry",
            "reg",
            "--json",
        ],
    ));
    assert_eq!(
        designated["schema"],
        "EN6Oh5XSD5_q2Hgu-aqpdfbVepdpYpFlgz6zvJL5b_r5"
    );
    let shown = json(&openkeri(
        &store,
        &[
            "credential",
            "show",
            &text(&designated["credential"]),
            "--json",
        ],
    ));
    assert_eq!(shown["ok"], true, "{shown}");

    // The two files.
    let published = json(&publish(&did));
    assert_eq!(published["did"], did);
    assert_eq!(published["version"], "2");
    assert_eq!(
        text(&published["document_url"]),
        format!("https://example.com/{pre}/did.json")
    );
    let document: Value =
        serde_json::from_slice(&std::fs::read(out.join("did.json")).unwrap()).unwrap();
    assert_eq!(text(&document["id"]), format!("did:web:example.com:{pre}"));

    // They resolve, with no store and no passcode.
    let resolved = json(&resolve(&dir, &did, &out));
    let result = &resolved["resolution"];
    assert_eq!(text(&result["didDocument"]["id"]), did);
    assert_eq!(result["didDocumentMetadata"]["versionId"], "2");
    assert_eq!(
        result["didResolutionMetadata"]["contentType"],
        "application/did+json"
    );
    let cesr = json(&resolve(
        &dir,
        &format!("{did}?transformKeys=CesrKey"),
        &out,
    ));
    assert_eq!(
        cesr["resolution"]["didDocument"]["verificationMethod"][0]["type"],
        "CesrKey"
    );

    // An address that was not designated is neither published nor resolved from these files.
    let elsewhere = format!("did:webs:other.example:{pre}");
    let why = refused(&publish(&elsewhere));
    assert!(why.contains("designated aliases"), "{why}");
    let why = refused(&resolve(&dir, &elsewhere, &out));
    assert!(why.contains("INVALID_DID_DOCUMENT"), "{why}");

    // After a rotation the old files still agree with each other, and the new document does
    // not agree with the old stream.
    let before = dir.join("before");
    std::fs::create_dir_all(&before).unwrap();
    for file in ["did.json", "keri.cesr"] {
        std::fs::copy(out.join(file), before.join(file)).unwrap();
    }
    ok(&openkeri(&store, &["id", "rotate", "acme"]));
    let published = json(&publish(&did));
    assert_eq!(published["version"], "3");
    ok(&resolve(&dir, &did, &out));
    std::fs::copy(before.join("keri.cesr"), out.join("keri.cesr")).unwrap();
    let why = refused(&resolve(&dir, &did, &out));
    assert!(why.contains("INVALID_DID_DOCUMENT"), "{why}");

    // A second address, designated in a second credential: both resolve from the new files.
    let second = format!("did:webs:other.example%3A8443:users:{pre}");
    ok(&openkeri(
        &store,
        &["did", "webs", "alias", "acme", &second, "--registry", "reg"],
    ));
    ok(&publish(&did));
    let resolved = json(&resolve(&dir, &did, &out));
    assert_eq!(
        resolved["resolution"]["didDocumentMetadata"]["equivalentId"][0],
        second
    );
    let there = dir.join("there");
    let there_text = there.to_str().unwrap();
    ok(&openkeri(
        &store,
        &[
            "did", "webs", "publish", "acme", &second, "--out", there_text,
        ],
    ));
    ok(&resolve(&dir, &second, &there));

    // Revoked, the first address is no longer published.
    ok(&openkeri(
        &store,
        &[
            "credential",
            "revoke",
            "acme",
            &text(&designated["credential"]),
        ],
    ));
    let why = refused(&publish(&did));
    assert!(why.contains("designated aliases"), "{why}");
    ok(&openkeri(
        &store,
        &[
            "did", "webs", "publish", "acme", &second, "--out", there_text,
        ],
    ));
    ok(&resolve(&dir, &second, &there));
}

#[test]
fn a_resolution_that_fails_has_the_error_of_did_resolution() {
    let dir = dir();
    let none = dir.join("none.redb");
    std::fs::write(dir.join("did.json"), b"{}").unwrap();
    std::fs::write(dir.join("keri.cesr"), b"x").unwrap();
    let failed = resolve(&dir, "did:web:example.com", &dir);
    assert!(!failed.status.success());
    let why = refused(&failed);
    assert!(why.contains("METHOD_NOT_SUPPORTED"), "{why}");
    // One file without the other is not a way to ask.
    let asked = run(
        &none,
        None,
        &[
            "did",
            "webs",
            "resolve",
            "did:webs:example.com:x",
            "--did-json",
            "a",
        ],
        None,
    );
    assert!(!asked.status.success());
}

/// A witnessed identifier: the document has a service for the witness, from the witness's
/// own signed reply, and the stream has the receipts.
#[test]
fn a_witnessed_identifier_is_published_with_its_witness() {
    use common::services::Services;
    let dir = dir();
    let services = Services::witnesses(1);
    let store = dir.join("acme.redb");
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
            "acme",
            "--witness",
            "w0",
            "--wait",
            "5",
            "--json",
        ],
    ));
    let pre = text(&made["pre"]);
    ok(&openkeri(
        &store,
        &["registry", "new", "acme", "reg", "--wait", "5"],
    ));
    let did = format!("did:webs:example.com:{pre}");
    ok(&openkeri(
        &store,
        &[
            "did",
            "webs",
            "alias",
            "acme",
            &did,
            "--registry",
            "reg",
            "--wait",
            "5",
        ],
    ));
    let out = dir.join("site");
    ok(&openkeri(
        &store,
        &[
            "did",
            "webs",
            "publish",
            "acme",
            &did,
            "--out",
            out.to_str().unwrap(),
        ],
    ));
    let resolved = json(&resolve(&dir, &did, &out));
    let services_listed = resolved["resolution"]["didDocument"]["service"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(services_listed.len(), 1, "{resolved}");
    assert_eq!(services_listed[0]["type"], "witness");
    assert_eq!(
        text(&services_listed[0]["id"]),
        format!("#{}/witness", services.pre(0))
    );
    let url = services.url(0);
    assert!(
        services_listed[0]
            .to_string()
            .contains(url.trim_end_matches('/')),
        "{resolved}"
    );
}

/// A delegated identifier whose delegator has a witness: with no introduction given, the
/// delegator's service is made from the location that the witness signed, and the stream has
/// that location, so the files resolve.
#[test]
fn a_delegated_identifier_is_published_with_its_delegators_service_by_the_rule() {
    use common::services::Services;
    let dir = dir();
    let services = Services::witnesses(1);
    let store = dir.join("acme.redb");
    ok(&openkeri(&store, &["keeper", "new", "--tier", "test"]));
    ok(&run(
        &store,
        None,
        &["oobi", "resolve", &services.oobi(0), "--alias", "w0"],
        None,
    ));
    let boss = json(&openkeri(
        &store,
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
    let made = json(&openkeri(
        &store,
        &["id", "new", "sub", "--delegator", "boss", "--json"],
    ));
    let pre = text(&made["pre"]);
    let request = dir.join("request.cesr");
    ok(&run(
        &store,
        None,
        &[
            "delegation",
            "request",
            "sub",
            "--out",
            request.to_str().unwrap(),
        ],
        None,
    ));
    ok(&openkeri(
        &store,
        &[
            "delegation",
            "approve",
            "boss",
            request.to_str().unwrap(),
            "--wait",
            "5",
        ],
    ));
    ok(&run(&store, None, &["delegation", "finish", "sub"], None));
    ok(&openkeri(&store, &["registry", "new", "sub", "reg"]));
    let did = format!("did:webs:example.com:{pre}");
    ok(&openkeri(
        &store,
        &["did", "webs", "alias", "sub", &did, "--registry", "reg"],
    ));
    let out = dir.join("site");
    ok(&openkeri(
        &store,
        &[
            "did",
            "webs",
            "publish",
            "sub",
            &did,
            "--out",
            out.to_str().unwrap(),
        ],
    ));
    let resolved = json(&resolve(&dir, &did, &out));
    let listed = resolved["resolution"]["didDocument"]["service"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(listed.len(), 1, "{resolved}");
    assert_eq!(listed[0]["type"], "DelegatorOOBI");
    assert_eq!(listed[0]["id"], made["said"]);
    let by_rule = format!(
        "{}/oobi/{}/witness/{}",
        services.url(0).trim_end_matches('/'),
        text(&boss["pre"]),
        services.pre(0)
    );
    assert_eq!(text(&listed[0]["serviceEndpoint"]), by_rule, "{resolved}");

    // An introduction that is given is the one published, where it is to the delegator.
    let given = format!("https://boss.example/oobi/{}", text(&boss["pre"]));
    ok(&openkeri(
        &store,
        &[
            "did",
            "webs",
            "publish",
            "sub",
            &did,
            "--out",
            out.to_str().unwrap(),
            "--delegator-oobi",
            &given,
        ],
    ));
    let resolved = json(&resolve(&dir, &did, &out));
    assert_eq!(
        text(&resolved["resolution"]["didDocument"]["service"][0]["serviceEndpoint"]),
        given
    );
    // The witness at a place it did not sign for is refused.
    let moved = format!(
        "https://evil.example/oobi/{}/witness/{}",
        text(&boss["pre"]),
        services.pre(0)
    );
    let why = refused(&openkeri(
        &store,
        &[
            "did",
            "webs",
            "publish",
            "sub",
            &did,
            "--out",
            out.to_str().unwrap(),
            "--delegator-oobi",
            &moved,
        ],
    ));
    assert!(
        why.contains("is not at a location that the witness"),
        "{why}"
    );
}
