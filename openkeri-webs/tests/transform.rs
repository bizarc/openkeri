//! The two transformations: the examples of the specification byte for byte, and a refusal for
//! each document a transformation cannot be applied to.

mod common;

use common::*;
use openkeri::endpoint::Endpoints;
use openkeri_webs::{document, to_web, to_webs, Held, KeyFormat};
use serde_json::{json, Value};

/// The `did:webs` document of the sections "Transformation to did:web DID document" and
/// "Transformation to did:webs DID document".
const WEBS: &str = r##"{
        "id": "did:webs:did-webs-service%3a7676:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
        "controller": "did:webs:did-webs-service%3a7676:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
        "verificationMethod": [
            {
                "id": "#DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr",
                "type": "JsonWebKey",
                "controller": "did:webs:did-webs-service%3a7676:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
                "publicKeyJwk": {
                    "kid": "DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr",
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": "evT4j6Yw3uHpwsw5NEmSR8-4x3S-BA-s6Thjd51oeOs"
                }
            }
        ],
        "authentication": [
          "#DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr"
        ],
        "assertionMethod": [
          "#DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr"
        ],
        "service": [],
        "alsoKnownAs": [
            "did:web:did-webs-service%3a7676:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
            "did:web:example.com:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
            "did:web:foo.com:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
            "did:webs:foo.com:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
            "did:keri:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe"
        ]
    }"##;

/// The `did:web` document of the same two sections.
const WEB: &str = r##"{
      "id": "did:web:did-webs-service%3a7676:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
      "controller": "did:web:did-webs-service%3a7676:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
      "verificationMethod": [
          {
              "id": "#DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr",
              "type": "JsonWebKey",
              "controller": "did:web:did-webs-service%3a7676:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
              "publicKeyJwk": {
                  "kid": "DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr",
                  "kty": "OKP",
                  "crv": "Ed25519",
                  "x": "evT4j6Yw3uHpwsw5NEmSR8-4x3S-BA-s6Thjd51oeOs"
              }
          }
      ],
      "authentication": [
        "#DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr"
      ],
      "assertionMethod": [
        "#DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr"
      ],
      "service": [],
      "alsoKnownAs": [
          "did:webs:did-webs-service%3a7676:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
          "did:web:example.com:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
          "did:web:foo.com:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
          "did:webs:foo.com:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
          "did:keri:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe"
      ]
    }"##;

fn read(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

fn same_bytes(a: &Value, b: &Value) {
    assert_eq!(
        serde_json::to_string(a).unwrap(),
        serde_json::to_string(b).unwrap()
    );
}

#[test]
fn the_did_web_example_of_the_specification() {
    same_bytes(&to_web(&read(WEBS)).unwrap(), &read(WEB));
}

#[test]
fn the_did_webs_example_of_the_specification() {
    same_bytes(&to_webs(&read(WEB)).unwrap(), &read(WEBS));
}

/// A derived document, published and read back, is the derived document.
#[test]
fn a_derived_document_goes_to_did_web_and_back() {
    let s = subject(vec![signer(1), signer(2)], threshold(json!("2")));
    let aliases = s.aliases();
    let endpoints = Endpoints::new();
    let held = Held {
        log: &s.log,
        endpoints: &endpoints,
        aliases: &aliases,
        delegator_oobi: None,
    };
    let derived = document(&s.did(), &held, None, KeyFormat::JsonWebKey)
        .unwrap()
        .document;
    let published = to_web(&derived).unwrap();
    assert_eq!(published["id"], s.did().web());
    assert_eq!(published["controller"], s.did().web());
    for method in published["verificationMethod"].as_array().unwrap() {
        assert_eq!(method["controller"], s.did().web());
    }
    assert_eq!(published["alsoKnownAs"][0], s.did().to_string());
    same_bytes(&to_webs(&published).unwrap(), &derived);
}

/// Only what names the subject changes: a verification method with another controller, and
/// every other field, stay as they are.
#[test]
fn nothing_but_the_subject_is_rewritten() {
    let mut doc = read(WEBS);
    let other = "did:webs:foo.com:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe";
    doc["verificationMethod"][0]["controller"] = other.into();
    doc["service"] = json!([{ "id": "#x", "type": "did:webs:did-webs-service%3a7676:x", "serviceEndpoint": doc["id"].clone() }]);
    doc["extra"] = doc["id"].clone();
    let web = to_web(&doc).unwrap();
    assert_eq!(web["verificationMethod"][0]["controller"], other);
    assert_eq!(web["service"], doc["service"]);
    assert_eq!(web["extra"], doc["id"]);
    assert_eq!(web["alsoKnownAs"][3], other);
}

#[test]
fn a_document_the_transformation_cannot_be_applied_to_is_refused() {
    let refused = |doc: &Value, why: &str| {
        let error = to_webs(doc).expect_err(why).to_string();
        assert!(error.contains(why), "refused with: {error}");
    };
    let web = read(WEB);
    let change = |f: &dyn Fn(&mut Value)| {
        let mut doc = web.clone();
        f(&mut doc);
        doc
    };
    // Not a document at all.
    for doc in [
        json!(null),
        json!([]),
        json!("did:web:x"),
        json!({}),
        json!({ "id": 1 }),
    ] {
        refused(&doc, "id is not a did:web identifier");
    }
    // Already a did:webs document, or of another method.
    refused(&read(WEBS), "id is not a did:web identifier");
    refused(
        &change(&|d| d["id"] = "did:key:z6Mk".into()),
        "id is not a did:web identifier",
    );
    // The controller is not the subject, or is absent.
    refused(
        &change(&|d| d["controller"] = "did:web:evil.example:E".into()),
        "controller is not its id",
    );
    refused(
        &change(&|d| {
            d.as_object_mut().unwrap().remove("controller");
        }),
        "controller is not its id",
    );
    refused(
        &change(&|d| d["controller"] = json!([d["id"].clone()])),
        "controller is not its id",
    );
    // No alsoKnownAs, or one without the did:webs form, or with it twice.
    refused(
        &change(&|d| {
            d.as_object_mut().unwrap().remove("alsoKnownAs");
        }),
        "no alsoKnownAs list",
    );
    refused(
        &change(&|d| d["alsoKnownAs"] = json!("x")),
        "no alsoKnownAs list",
    );
    refused(
        &change(&|d| {
            d["alsoKnownAs"].as_array_mut().unwrap().remove(0);
        }),
        "lacks did:webs:did-webs-service",
    );
    refused(
        &change(&|d| d["alsoKnownAs"] = json!([])),
        "lacks did:webs:did-webs-service",
    );
    refused(
        &change(&|d| {
            let first = d["alsoKnownAs"][0].clone();
            d["alsoKnownAs"].as_array_mut().unwrap().push(first);
        }),
        "more than once",
    );
    // Verification methods that are not a list of maps.
    refused(
        &change(&|d| d["verificationMethod"] = json!({})),
        "verificationMethod is not a list",
    );
    refused(
        &change(&|d| d["verificationMethod"] = json!(["x"])),
        "is not a map",
    );

    // The same the other way.
    let error = to_web(&web).unwrap_err().to_string();
    assert!(error.contains("id is not a did:webs identifier"), "{error}");
}
