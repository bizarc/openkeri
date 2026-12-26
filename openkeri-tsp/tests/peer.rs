//! `did:peer:4`: which documents are read, and what a long form must be.

mod common;

use common::*;
use openkeri::cesr;
use openkeri_tsp::{peer, seal, Message, Suite};
use serde_json::{json, Value};

fn refused(long: &str, why: &str) {
    match peer::resolve(long) {
        Ok(keys) => panic!("read, and should be refused ({why}): {keys:?}"),
        Err(e) => assert!(
            e.0.contains(why),
            "refused for another reason: {} (not: {why})",
            e.0
        ),
    }
}

#[test]
fn a_long_form_reads_back_as_the_keys_it_was_made_from() {
    let alice = party(1);
    let signing = alice.keys.signing[0].clone();
    let encryption = alice.keys.encryption.clone().unwrap();
    let long = peer::long_form(&signing, &encryption, "https://example.com/tsp").unwrap();
    let keys = peer::resolve(&long).unwrap();
    assert_eq!(keys.signing, std::slice::from_ref(&signing));
    assert_eq!(keys.encryption, Some(encryption.clone()));
    assert_eq!(keys.threshold, openkeri::threshold::Threshold::Simple(1));
    // The short form is the identifier, and it is the long form without its document.
    let short = keys.vid.as_str();
    assert!(
        short.starts_with("did:peer:4zQm") && short.len() == 57,
        "{short}"
    );
    assert!(long.starts_with(&format!("{short}:z")));
    assert_eq!(peer::short_form(&long).unwrap(), keys.vid);
    assert_eq!(peer::short_form(short).unwrap(), keys.vid);
    // Another endpoint is another document, and so another identifier.
    assert_ne!(party(1).keys.vid, keys.vid);
    // The key that cannot rotate is the same key.
    let fixed = cesr::encode("B", &cesr::decode(&signing).unwrap().1).unwrap();
    assert_eq!(
        peer::long_form(&fixed, &encryption, "https://example.com/tsp").unwrap(),
        long
    );

    assert!(peer::long_form(&encryption, &encryption, "x")
        .unwrap_err()
        .0
        .contains("not an Ed25519 public key code"));
    assert!(peer::long_form(&signing, &signing, "x").is_err());
    assert!(peer::short_form("did:peer:2.Ez6L")
        .unwrap_err()
        .0
        .contains("is not a did:peer:4"));
    assert!(peer::short_form("did:web:example.com").is_err());
}

#[test]
fn a_long_form_is_the_hash_and_the_document_it_names() {
    let alice = party(1);
    let long = peer::long_form(
        &alice.keys.signing[0],
        alice.keys.encryption.as_ref().unwrap(),
        "tsp://",
    )
    .unwrap();
    refused(alice.keys.vid.as_str(), "resolves from its long form");
    refused(
        "did:peer:2.Ez6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc",
        "resolves from its long form",
    );
    refused("did:web:example.com", "resolves from its long form");
    refused("", "resolves from its long form");
    // One character of the document changed, and one of the hash.
    let at = long.len() - 5;
    let other = if &long[at..at + 1] == "2" { "3" } else { "2" };
    refused(
        &format!("{}{other}{}", &long[..at], &long[at + 1..]),
        "not the one its hash names",
    );
    let other = if &long[15..16] == "2" { "3" } else { "2" };
    refused(
        &format!("{}{other}{}", &long[..15], &long[16..]),
        "not the one its hash names",
    );
    // More after the document is not the document.
    refused(&format!("{long}:more"), "not the one its hash names");
    // A long form past the limit is not decoded.
    let endpoint = "x".repeat(8000);
    let huge = peer::long_form(
        &alice.keys.signing[0],
        alice.keys.encryption.as_ref().unwrap(),
        &endpoint,
    )
    .unwrap();
    refused(&huge, "over 8192 characters");
    let fits = peer::long_form(
        &alice.keys.signing[0],
        alice.keys.encryption.as_ref().unwrap(),
        &"x".repeat(5300),
    )
    .unwrap();
    assert!(fits.len() < 8192 && fits.len() > 7500, "{}", fits.len());
    assert!(peer::resolve(&fits).is_ok());
}

#[test]
fn a_document_is_read_with_one_key_to_sign_and_one_to_encrypt_to() {
    // The two keys of the first identifier of the protocol's vectors, as Multikeys.
    let sign = json!({"id": "#key-1", "type": "Multikey", "publicKeyMultibase": "z6MkmxmKn3HK5yuyyxUKRdxzee72attgMjqZSYLZPxpGQHDy"});
    let vectors: Value = serde_json::from_str(include_str!("data/tsp_sdk-vectors.json")).unwrap();
    let encrypt = vectors["vids"]["alice"]["document"]["verificationMethod"][1].clone();
    assert_eq!(encrypt["id"], "#key-2");
    let read = |document: Value| peer::resolve(&peer::of_document(&document).unwrap());
    let why = |document: Value| read(document).unwrap_err().0;

    let whole = json!({
        "verificationMethod": [sign, encrypt],
        "authentication": ["#key-1"],
        "keyAgreement": ["#key-2"],
    });
    let keys = read(whole.clone()).unwrap();
    let expected = peer::resolve(vectors["vids"]["alice"]["idLongForm"].as_str().unwrap()).unwrap();
    assert_eq!(keys.signing, expected.signing);
    assert_eq!(keys.encryption, expected.encryption);
    assert_ne!(
        keys.vid, expected.vid,
        "another document is another identifier"
    );

    // The methods written out where they are used, with no list of them.
    let embedded = json!({"authentication": [sign], "keyAgreement": [encrypt]});
    let keys = read(embedded).unwrap();
    assert_eq!(keys.signing, expected.signing);
    assert_eq!(keys.encryption, expected.encryption);

    let with = |field: &str, value: Value| {
        let mut document = whole.clone();
        document[field] = value;
        document
    };
    // None, two, and a name the document does not have.
    assert!(why(with("authentication", json!([]))).contains("exactly one authentication key"));
    assert!(why(with("authentication", json!(["#key-1", "#key-1"])))
        .contains("exactly one authentication key"));
    assert!(why(with("authentication", json!("#key-1"))).contains("exactly one authentication key"));
    assert!(why(with("keyAgreement", json!([]))).contains("exactly one keyAgreement key"));
    assert!(why(with("keyAgreement", json!(["#key-2", "#key-1"])))
        .contains("exactly one keyAgreement key"));
    assert!(why(with("authentication", json!(["#key-9"])))
        .contains("names '#key-9', which the document does not have"));
    assert!(
        why(with("verificationMethod", json!(null))).contains("which the document does not have")
    );
    // The keys the wrong way round: each is of the other's kind.
    assert!(why(with("authentication", json!(["#key-2"]))).contains("is not an Ed25519 key"));
    assert!(why(with("keyAgreement", json!(["#key-1"]))).contains("is not an X25519 key"));
    // A method of another type, one with no key, and a key that is too short.
    let mut other = sign.clone();
    other["type"] = json!("JsonWebKey2020");
    assert!(why(with("authentication", json!([other])))
        .contains("the authentication key is not a Multikey"));
    assert!(why(with(
        "authentication",
        json!([{"id": "#k", "type": "Multikey"}])
    ))
    .contains("is not a Multikey"));
    assert!(why(with("authentication", json!([7]))).contains("is not a Multikey"));
    let mut short = sign.clone();
    short["publicKeyMultibase"] = json!("z6Mk");
    assert!(why(with("authentication", json!([short]))).contains("is not an Ed25519 key"));
    let mut plain = sign.clone();
    plain["publicKeyMultibase"] = json!("6MkmxmKn3HK5yuyyxUKRdxzee72attgMjqZSYLZPxpGQHDy");
    assert!(why(with("authentication", json!([plain]))).contains("behind the letter z"));
}

#[test]
fn two_parties_with_did_peer_identifiers_exchange_a_message() {
    let (alice, bob) = (party(1), party(2));
    let signers = [(0, &alice.signer)];
    for (suite, body) in [
        (Suite::Hpke, &b"over hpke"[..]),
        (Suite::SealedBox, b"in a sealed box"),
    ] {
        let message = seal(
            &sender(&alice, &signers),
            &bob.keys,
            body,
            9,
            suite,
            &[1; 32],
        )
        .unwrap();
        let message = Message::parse(&message).unwrap();
        let payload = message.open(&alice.keys, Some(&bob.receiver())).unwrap();
        assert_eq!(&payload.application().unwrap()[..], body);
        assert_eq!(payload.sender, alice.keys.vid);
        assert_eq!(payload.receiver, Some(bob.keys.vid.clone()));
    }
}

#[test]
fn the_address_of_a_did_peer_is_the_uri_of_its_one_tsp_service() {
    let alice = party(1);
    let signing = alice.keys.signing[0].clone();
    let encryption = alice.keys.encryption.clone().unwrap();
    let long = peer::long_form(&signing, &encryption, "https://example.com/tsp").unwrap();
    assert_eq!(peer::endpoint(&long).unwrap(), "https://example.com/tsp");
    // It is given as it is written: what sends to it reads it.
    let odd = peer::long_form(&signing, &encryption, "not an address").unwrap();
    assert_eq!(peer::endpoint(&odd).unwrap(), "not an address");
    // The short form has no document, and a changed one is not the one the hash names.
    let short = peer::short_form(&long).unwrap();
    assert!(peer::endpoint(short.as_str()).is_err());
    let mut changed = long.clone();
    changed.pop();
    changed.push(if long.ends_with('1') { '2' } else { '1' });
    assert!(peer::endpoint(&changed)
        .unwrap_err()
        .0
        .contains("not the one its hash names"));

    let address = |document: Value| peer::endpoint(&peer::of_document(&document).unwrap());
    let why = |document: Value| address(document).unwrap_err().0;
    let tsp = |uri: &str| json!({"id": "#tsp", "type": "tsp", "serviceEndpoint": {"uri": uri}});
    let other = json!({"id": "#x", "type": "other", "serviceEndpoint": {"uri": "tcp://x:1"}});
    // A service of another type is passed over.
    let found = address(json!({"service": [other, tsp("tcp://example.com:4000")]}));
    assert_eq!(found.unwrap(), "tcp://example.com:4000");
    let one = "exactly one service of type tsp";
    assert!(why(json!({})).contains(one));
    assert!(why(json!({"service": []})).contains(one));
    assert!(why(json!({"service": [other]})).contains(one));
    assert!(why(json!({"service": [tsp("tcp://a:1"), tsp("tcp://b:1")]})).contains(one));
    let no_uri = "has no uri";
    assert!(why(json!({"service": [{"type": "tsp"}]})).contains(no_uri));
    assert!(
        why(json!({"service": [{"type": "tsp", "serviceEndpoint": "tcp://a:1"}]})).contains(no_uri)
    );
    assert!(
        why(json!({"service": [{"type": "tsp", "serviceEndpoint": {"uri": 5}}]})).contains(no_uri)
    );
}
