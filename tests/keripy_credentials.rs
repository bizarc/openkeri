//! The crate against keripy's published vectors for credentials and registry
//! events (tests/vectors/keripy_credentials.json names their source).

use openkeri::acdc::{credential, Credential, Terms};
use openkeri::event::Event;
use openkeri::said::{self, Sad};
use openkeri::{cesr, tel};
use serde_json::{json, Value};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/keripy_credentials.json")).unwrap()
}

fn s(v: &Value, name: &str) -> String {
    v[name].as_str().unwrap().to_string()
}

fn map(value: Value) -> Sad {
    value.as_object().unwrap().clone()
}

#[test]
fn a_block_digest_matches() {
    let v = vectors();
    let block = map(
        json!({ "d": "", "LEI": "254900OPPU84GM83MG36", "personLegalName": "John Doe", "engagementContextRole": "Project Manager" }),
    );
    let done = said::saidify(&block, &["d"]).unwrap();
    assert_eq!(done["d"], v["attributes_said_before_recipient"]);
}

#[test]
fn a_credential_with_a_registry_and_a_source_matches_byte_for_byte() {
    let v = vectors();
    let expected = Credential::parse(&s(&v, "credential")).unwrap();
    let terms = Terms {
        issuer: "EBNHFK056fqNSG_MDE7d_Eqk0bazefvd4eeQLMPPNBnM".into(),
        schema: "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
        registry: Some("ECQoH02zJRCTNz-Wl3nnkUD_RVSzSwcoNvmfa18AWt3M".into()),
        dt: "2021-06-27T21:26:21.233257+00:00".into(),
        data: map(json!({
            "LEI": "254900OPPU84GM83MG36",
            "personLegalName": "John Doe",
            "engagementContextRole": "Project Manager",
            "i": "EM_S2MdMaKgP6P2Yyno6-flV6GqrwPencTIw8tCMR7iB"
        })),
        edges: Some(
            json!([{ "qualifiedvLEIIssuervLEICredential": "EGtyThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sHYTGFD" }]),
        ),
        ..Terms::default()
    };
    assert_eq!(credential(&terms).unwrap(), expected);
    assert_eq!(
        expected.registry(),
        Some("ECQoH02zJRCTNz-Wl3nnkUD_RVSzSwcoNvmfa18AWt3M")
    );
}

#[test]
fn a_private_credential_with_a_recipient_matches_byte_for_byte() {
    let v = vectors();
    let terms = Terms {
        issuer: "EYNHFK056fqNSG_MDE7d_Eqk0bazefvd4eeQLMPPNBnM".into(),
        schema: "EZllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
        registry: Some("ETQoH02zJRCTNz-Wl3nnkUD_RVSzSwcoNvmfa18AWt3M".into()),
        recipient: Some("EM_S2MdMaKgP6P2Yyno6-flV6GqrwPencTIw8tCMR7iB".into()),
        nonce: Some(cesr::encode(cesr::NUMBER, b"0123456789abcdef").unwrap()),
        dt: "2021-06-27T21:26:21.233257+00:00".into(),
        data: map(
            json!({ "LEI": "254900OPPU84GM83MG36", "personLegalName": "John Doe", "engagementContextRole": "Project Manager" }),
        ),
        ..Terms::default()
    };
    assert_eq!(
        credential(&terms).unwrap().text().unwrap(),
        s(&v, "credential_private")
    );
}

/// keripy gives a private credential two nonces, one at its top and one in its attributes
/// (`private_credential_nonce`, `private_subject_nonce`); version 1 writes each where it goes.
#[test]
fn a_private_credential_holds_a_nonce_of_its_own_in_its_attributes() {
    let top = cesr::encode(cesr::NUMBER, b"0123456789abcdef").unwrap();
    let inner = cesr::encode(cesr::NUMBER, b"fedcba9876543210").unwrap();
    let terms = Terms {
        issuer: "EYNHFK056fqNSG_MDE7d_Eqk0bazefvd4eeQLMPPNBnM".into(),
        schema: "EZllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
        registry: Some("ETQoH02zJRCTNz-Wl3nnkUD_RVSzSwcoNvmfa18AWt3M".into()),
        nonce: Some(top.clone()),
        attribute_nonce: Some(inner.clone()),
        dt: "2021-06-27T21:26:21.233257+00:00".into(),
        data: map(json!({ "LEI": "254900OPPU84GM83MG36" })),
        ..Terms::default()
    };
    let made = credential(&terms).unwrap();
    assert_eq!(made.sad["u"], json!(top));
    assert_eq!(made.sad["a"]["u"], json!(inner));
    assert_eq!(Credential::parse(made.text().unwrap()).unwrap(), made);
}

#[test]
fn a_credential_with_a_changed_attribute_is_refused() {
    let v = vectors();
    assert!(Credential::parse(&s(&v, "credential").replace("John Doe", "Jane Doe")).is_err());
}

#[test]
fn registry_events_match_byte_for_byte() {
    let v = vectors();
    let vcp = tel::registry_incept(
        "DAtNTPnDFBnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM",
        "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U",
    )
    .unwrap();
    assert_eq!(vcp.text(), s(&v, "vcp"));
    assert_eq!(Event::parse(&s(&v, "vcp")).unwrap(), vcp);

    let credential = "DAtNTPnDFBnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM";
    let registry = "EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw";
    let dt = "2021-01-01T00:00:00.000000+00:00";
    assert_eq!(
        tel::issue(credential, registry, dt).unwrap().text(),
        s(&v, "iss")
    );
    let rev = tel::revoke(
        credential,
        registry,
        "EB2L3ycqK9645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg",
        dt,
    )
    .unwrap();
    assert_eq!(rev.text(), s(&v, "rev"));
}

#[test]
fn a_seal_source_couple_matches() {
    let v = vectors();
    let couple = format!(
        "{}{}",
        cesr::number(1),
        "EFEUzOixM-Avz6VPmQoB59eYQ2oan9ltJ1JOSe-QQFRq"
    );
    assert_eq!(couple, s(&v, "seal_source_couple"));
    assert_eq!(cesr::number_of(&couple[..24]).unwrap(), 1);
}
