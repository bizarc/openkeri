//! Streams as files: a credential's export is annotated and made again byte for byte, and
//! verified, whole and altered, by a controller that holds nothing of it.

mod common;

use common::*;

const SCHEMA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../openkeri-net/tests/data/schema.json"
);
const SCHEMA_SAID: &str = "EAJUzx2s17wuQMiOi1M-9bRXYp8ZJqWMc-S8k_p7GH4Q";

#[test]
fn a_stream_is_annotated_made_again_and_verified() {
    let dir = dir();
    let acme = dir.join("acme.redb");
    ok(&openkeri(&acme, &["keeper", "new", "--tier", "test"]));
    ok(&openkeri(&acme, &["id", "new", "acme"]));
    ok(&openkeri(&acme, &["schema", "add", SCHEMA]));
    ok(&openkeri(&acme, &["registry", "new", "acme", "main"]));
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
            r#"{"LEI": "5493001KJTIIGC8Y1R17"}"#,
            "--json",
        ],
    ));
    let said = made["credential"].as_str().unwrap().to_string();
    let file = dir.join("credential.cesr");
    ok(&openkeri(
        &acme,
        &[
            "credential",
            "export",
            &said,
            "--out",
            file.to_str().unwrap(),
        ],
    ));
    let stream = std::fs::read(&file).unwrap();

    // Each code named, one per line; and the stream again, byte for byte, from standard input.
    let text = ok(&run(
        &acme,
        None,
        &["stream", "annotate", file.to_str().unwrap()],
        None,
    ));
    assert!(text.lines().count() > 10, "{text}");
    let annotated = dir.join("credential.txt");
    std::fs::write(&annotated, &text).unwrap();
    let again = run(
        &acme,
        None,
        &["stream", "deannotate", "-"],
        Some(text.as_bytes()),
    );
    assert!(again.status.success());
    assert_eq!(again.stdout, stream);
    let out = dir.join("again.cesr");
    ok(&run(
        &acme,
        None,
        &[
            "stream",
            "deannotate",
            annotated.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ],
        None,
    ));
    assert_eq!(std::fs::read(&out).unwrap(), stream);
    let json_text = json(&run(
        &acme,
        None,
        &["stream", "annotate", file.to_str().unwrap(), "--json"],
        None,
    ));
    assert_eq!(json_text["text"], text.as_str());

    // A controller that holds only the schema verifies the stream: the issuer's log, the
    // registry and the credential. Nothing is written.
    let looker = dir.join("looker.redb");
    ok(&openkeri(&looker, &["keeper", "new", "--tier", "test"]));
    ok(&openkeri(&looker, &["schema", "add", SCHEMA]));
    let verified = json(&run(
        &looker,
        None,
        &["stream", "verify", file.to_str().unwrap(), "--json"],
        None,
    ));
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["refused"], serde_json::json!([]));
    assert_eq!(verified["credentials"][0]["said"], said.as_str());
    assert_eq!(verified["credentials"][0]["state"], "issued");
    assert!(
        verified["taken"].as_array().unwrap().len() >= 4,
        "{verified}"
    );
    let listed = ok(&run(&looker, None, &["id", "list"], None));
    assert!(
        !listed.contains(made["issuer"].as_str().unwrap_or("none")),
        "{listed}"
    );
    let words = ok(&run(
        &looker,
        None,
        &["stream", "verify", file.to_str().unwrap()],
        None,
    ));
    assert!(words.contains("the stream verifies"), "{words}");
    let checked = json(&run(
        &looker,
        None,
        &["stream", "verify", "-", "--check", &said, "--json"],
        Some(&stream),
    ));
    assert_eq!(checked["credentials"].as_array().unwrap().len(), 1);
    let absent = run(
        &looker,
        None,
        &[
            "stream",
            "verify",
            file.to_str().unwrap(),
            "--check",
            SCHEMA_SAID,
        ],
        None,
    );
    assert!(refused(&absent).contains("holds no credential"));

    // A stream whose credential says other than it was issued with does not verify.
    let altered = String::from_utf8(stream.clone())
        .unwrap()
        .replace("5493001KJTIIGC8Y1R17", "5493001KJTIIGC8Y1R18")
        .into_bytes();
    let bad = run(&looker, None, &["stream", "verify", "-"], Some(&altered));
    assert!(!bad.status.success());

    // Not a stream, and not text.
    let junk = dir.join("junk");
    std::fs::write(&junk, [0xff, 0xfe, 0x00]).unwrap();
    assert!(!run(
        &looker,
        None,
        &["stream", "deannotate", junk.to_str().unwrap()],
        None
    )
    .status
    .success());
    assert!(!run(
        &looker,
        None,
        &["stream", "verify", junk.to_str().unwrap()],
        None
    )
    .status
    .success());
}
