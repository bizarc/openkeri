//! The document: the examples of the specification, each rule of derivation, and a refusal for
//! each thing a document cannot be derived from.

mod common;

use common::*;
use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, Inception, Message};
use openkeri::kel::{KeyState, Log, Outcome};
use openkeri::keys::{key_digest, Algorithm};
use openkeri::threshold::Threshold;
use openkeri_webs::{document, verification_methods, Did, Held, KeyFormat};
use serde_json::{json, Value};

/// A key state with the keys and threshold of an example of the specification, whose
/// identifier nobody holds the keys of.
fn state_of(pre: &str, keys: &[&str], threshold_: Value) -> KeyState {
    KeyState {
        pre: pre.into(),
        sn: 0,
        said: pre.into(),
        keys: keys.iter().map(|k| k.to_string()).collect(),
        threshold: threshold(threshold_),
        next: vec![],
        next_threshold: Threshold::Simple(0),
        witnesses: vec![],
        witness_threshold: 0,
        last_establishment: 0,
        delegator: None,
        config: vec![],
        registrar_backers: false,
    }
}

fn derive(subject: &Subject, endpoints: &Endpoints) -> openkeri_webs::Derived {
    let aliases = subject.aliases();
    let held = Held {
        log: &subject.log,
        endpoints,
        aliases: &aliases,
        delegator_oobi: None,
    };
    document(&subject.did(), &held, None, KeyFormat::JsonWebKey).unwrap()
}

fn refused(subject: &Subject, held: &Held, version: Option<u128>, why: &str) {
    let error = document(&subject.did(), held, version, KeyFormat::JsonWebKey)
        .expect_err(why)
        .to_string();
    assert!(error.contains(why), "refused with: {error}");
}

/// The example of the section "Ed25519", byte for byte.
#[test]
fn the_ed25519_example_of_the_specification() {
    let aid = "ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe";
    let did = Did::parse(&format!("did:webs:did-webs-service%3a7676:{aid}")).unwrap();
    let state = state_of(
        aid,
        &["DHr0-I-mMN7h6cLMOTRJkkfPuMd0vgQPrOk4Y3edaHjr"],
        json!("1"),
    );
    let methods = verification_methods(&did, &state, KeyFormat::JsonWebKey).unwrap();
    let expected: Value = serde_json::from_str(
        r##"[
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
]"##,
    )
    .unwrap();
    assert_eq!(Value::Array(methods.clone()), expected);
    // The fields are in the order of the example as well.
    assert_eq!(
        serde_json::to_string(&methods[0]).unwrap(),
        serde_json::to_string(&expected[0]).unwrap()
    );
}

/// The key of the "Full Example": its `x` is the 32 bytes of the key, encoded again.
#[test]
fn the_key_of_the_full_example_of_the_specification() {
    let aid = "EEOqE46OOSl1k1JO3ggQTGuQR3nnWE8bYjOPnJ53m8CP";
    let did = Did::parse(&format!("did:webs:did-webs-service%3a7702:{aid}")).unwrap();
    let state = state_of(
        aid,
        &["DJg7AQUSKAEo-Pkgj4tVF7L0-FqJt0QFxFh5878AcZv6"],
        json!("1"),
    );
    let methods = verification_methods(&did, &state, KeyFormat::JsonWebKey).unwrap();
    assert_eq!(
        methods[0]["publicKeyJwk"],
        jwk_ed25519(
            "DJg7AQUSKAEo-Pkgj4tVF7L0-FqJt0QFxFh5878AcZv6",
            "mDsBBRIoASj4-SCPi1UXsvT4Wom3RAXEWHnzvwBxm_o"
        )
    );
}

const K1: &str = "1AAAAg299p5IMvuw71HW_TlbzGq5cVOQ7bRbeDuhheF-DPYk";
const E1: &str = "DA-vW9ynSkvOWv5e7idtikLANdS6pGO2IHJy7v0rypvE";
const E2: &str = "DLWJrsKIHrrn1Q1jy2oEi8Bmv6aEcwuyIqgngVf2nNwu";
/// The identifier of these examples in the specification is `Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M`,
/// which is not a CESR primitive: its second character holds bits that a digest of 32 bytes
/// has as zero. The specification's own grammar holds an identifier to the CESR code tables,
/// so the examples are run here with the identifier of its other examples.
const THREE: &str = "ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe";
const THREE_IN_THE_TEXT: &str = "Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M";

/// An example of the specification, with the identifier that is a CESR primitive in place of
/// the one that is not.
fn example(text: &str) -> Value {
    serde_json::from_str(&text.replace(THREE_IN_THE_TEXT, THREE)).unwrap()
}

fn three_keys(threshold_: Value, format: KeyFormat) -> Vec<Value> {
    let did = Did::parse(&format!("did:webs:example.com:{THREE}")).unwrap();
    let state = state_of(THREE, &[K1, E1, E2], threshold_);
    verification_methods(&did, &state, format).unwrap()
}

/// The first example of the section "Thresholds": `kt` is 2. The conditional proof is as the
/// specification has it, byte for byte. The coordinates of the three keys in the example are
/// not those of its keys (the two Ed25519 values are the key's text with its code cut off),
/// so each key is held to its own bytes here.
#[test]
fn the_threshold_example_of_the_specification() {
    let methods = three_keys(json!("2"), KeyFormat::JsonWebKey);
    let expected: Value = example(
        r##"{
              "id": "#Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M",
              "type": "ConditionalProof2022",
              "controller": "did:webs:example.com:Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M",
              "threshold": 2,
              "conditionThreshold": [
                "#1AAAAg299p5IMvuw71HW_TlbzGq5cVOQ7bRbeDuhheF-DPYk",
                "#DA-vW9ynSkvOWv5e7idtikLANdS6pGO2IHJy7v0rypvE",
                "#DLWJrsKIHrrn1Q1jy2oEi8Bmv6aEcwuyIqgngVf2nNwu"
              ]
            }"##,
    );
    assert_eq!(methods[0], expected);
    assert_eq!(
        serde_json::to_string(&methods[0]).unwrap(),
        serde_json::to_string(&expected).unwrap()
    );
    assert_eq!(methods.len(), 4);
    let ids: Vec<&str> = methods[1..]
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, [format!("#{K1}"), format!("#{E1}"), format!("#{E2}")]);
    for method in &methods[1..] {
        assert_eq!(method["type"], "JsonWebKey");
        assert_eq!(
            method["controller"],
            format!("did:webs:example.com:{THREE}")
        );
    }
    assert_eq!(methods[1]["publicKeyJwk"]["kty"], "EC");
    assert_eq!(methods[1]["publicKeyJwk"]["crv"], "secp256k1");
    // The 32 bytes of each Ed25519 key, encoded again: not the key's text less its code.
    assert_eq!(
        methods[2]["publicKeyJwk"],
        jwk_ed25519(E1, "D69b3KdKS85a_l7uJ22KQsA11LqkY7YgcnLu_SvKm8Q")
    );
    assert_eq!(
        methods[3]["publicKeyJwk"],
        jwk_ed25519(E2, "tYmuwogeuufVDWPLagSLwGa_poRzC7IiqCeBV_ac3C4")
    );
}

/// The second example of "Thresholds": `kt` is `["1/2", "1/3", "1/4"]`, so the threshold is 12
/// and the weights are 6, 4 and 3.
#[test]
fn the_weighted_threshold_example_of_the_specification() {
    let methods = three_keys(json!(["1/2", "1/3", "1/4"]), KeyFormat::JsonWebKey);
    let expected: Value = example(
        r##"{
              "id": "#Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M",
              "type": "ConditionalProof2022",
              "controller": "did:webs:example.com:Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M",
              "threshold": 12,
              "conditionWeightedThreshold": [
                {
                  "condition": "#1AAAAg299p5IMvuw71HW_TlbzGq5cVOQ7bRbeDuhheF-DPYk",
                  "weight": 6
                },
                {
                  "condition": "#DA-vW9ynSkvOWv5e7idtikLANdS6pGO2IHJy7v0rypvE",
                  "weight": 4
                },
                {
                  "condition": "#DLWJrsKIHrrn1Q1jy2oEi8Bmv6aEcwuyIqgngVf2nNwu",
                  "weight": 3
                }
              ]
            }"##,
    );
    assert_eq!(methods[0], expected);
    assert_eq!(
        serde_json::to_string(&methods[0]).unwrap(),
        serde_json::to_string(&expected).unwrap()
    );
}

/// The example of "CesrKey and publicKeyCesr", byte for byte.
#[test]
fn the_cesr_key_example_of_the_specification() {
    let methods = three_keys(json!("1"), KeyFormat::CesrKey);
    let expected: Value = example(
        r##"[
    {
      "id": "#1AAAAg299p5IMvuw71HW_TlbzGq5cVOQ7bRbeDuhheF-DPYk",
      "type": "CesrKey",
      "controller": "did:webs:example.com:Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M",
      "publicKeyCesr": "1AAAAg299p5IMvuw71HW_TlbzGq5cVOQ7bRbeDuhheF-DPYk"
    },
    {
      "id": "#DA-vW9ynSkvOWv5e7idtikLANdS6pGO2IHJy7v0rypvE",
      "type": "CesrKey",
      "controller": "did:webs:example.com:Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M",
      "publicKeyCesr": "DA-vW9ynSkvOWv5e7idtikLANdS6pGO2IHJy7v0rypvE"
    },
    {
      "id": "#DLWJrsKIHrrn1Q1jy2oEi8Bmv6aEcwuyIqgngVf2nNwu",
      "type": "CesrKey",
      "controller": "did:webs:example.com:Ew-o5dU5WjDrxDBK4b4HrF82_rYb6MX6xsegjq4n0Y7M",
      "publicKeyCesr": "DLWJrsKIHrrn1Q1jy2oEi8Bmv6aEcwuyIqgngVf2nNwu"
    }
  ]"##,
    );
    assert_eq!(
        serde_json::to_string(&methods).unwrap(),
        serde_json::to_string(&expected).unwrap()
    );
}

/// The key of the "Secp256k1" example is not a point of the curve, so it is no key.
#[test]
fn the_secp256k1_example_key_of_the_specification_is_not_on_the_curve() {
    let aid = "EDP1vHcw_wc4M__Fj53-cJaBnZZASd-aMTaSyWEQ-PC2";
    let did = Did::parse(&format!("did:webs:example.com:{aid}")).unwrap();
    let state = state_of(
        aid,
        &["1AAAAmbFVu-Wf8NCd63B9V0zsy7EgB_ocX2_n_Nh1FCmgF0Y"],
        json!("1"),
    );
    let error = verification_methods(&did, &state, KeyFormat::JsonWebKey).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("not an ECDSA secp256k1 public key"),
        "{error}"
    );
}

/// A key on each curve is its two coordinates, and they are the key: the compressed form made
/// again from them is the key's bytes.
#[test]
fn a_key_on_a_curve_is_its_two_coordinates() {
    for (algorithm, crv) in [
        (Algorithm::Secp256k1, "secp256k1"),
        (Algorithm::Secp256r1, "P-256"),
    ] {
        let s = subject(vec![signer_of(algorithm, 7)], Threshold::Simple(1));
        let methods = verification_methods(&s.did(), &s.state(), KeyFormat::JsonWebKey).unwrap();
        let jwk = &methods[0]["publicKeyJwk"];
        let key = s.now[0].public_key();
        assert_eq!(jwk["kid"], key);
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], crv);
        let x = openkeri::cesr::b64_decode(jwk["x"].as_str().unwrap()).unwrap();
        let y = openkeri::cesr::b64_decode(jwk["y"].as_str().unwrap()).unwrap();
        assert_eq!((x.len(), y.len()), (32, 32));
        let (_, raw) = openkeri::cesr::decode(&key).unwrap();
        assert_eq!(raw[0], 2 + (y[31] & 1));
        assert_eq!(&raw[1..], &x[..]);
        assert_eq!(
            serde_json::to_string(jwk).unwrap(),
            format!(
                r#"{{"kid":"{key}","kty":"EC","crv":"{crv}","x":"{}","y":"{}"}}"#,
                jwk["x"].as_str().unwrap(),
                jwk["y"].as_str().unwrap()
            )
        );
    }
}

/// The specification has no rule for an Ed448 key. RFC 8037 has its JSON Web Key form.
#[test]
fn an_ed448_key_is_an_octet_key_pair() {
    let s = subject(vec![signer_of(Algorithm::Ed448, 7)], Threshold::Simple(1));
    let methods = verification_methods(&s.did(), &s.state(), KeyFormat::JsonWebKey).unwrap();
    let jwk = &methods[0]["publicKeyJwk"];
    assert_eq!((&jwk["kty"], &jwk["crv"]), (&json!("OKP"), &json!("Ed448")));
    let x = openkeri::cesr::b64_decode(jwk["x"].as_str().unwrap()).unwrap();
    assert_eq!(x, openkeri::cesr::decode(&s.now[0].public_key()).unwrap().1);
    assert_eq!(x.len(), 57);
}

/// The whole document of an identifier with one key: the shape of the "Full Example".
#[test]
fn the_document_of_one_key() {
    let s = single();
    let derived = derive(&s, &Endpoints::new());
    let (did, key) = (s.did().to_string(), s.now[0].public_key());
    let x = derived.document["verificationMethod"][0]["publicKeyJwk"]["x"].clone();
    let expected = json!({
        "id": did,
        "controller": did,
        "verificationMethod": [{
            "id": format!("#{key}"),
            "type": "JsonWebKey",
            "controller": did,
            "publicKeyJwk": { "kid": key, "kty": "OKP", "crv": "Ed25519", "x": x },
        }],
        "authentication": [format!("#{key}")],
        "assertionMethod": [format!("#{key}")],
        "service": [],
        "alsoKnownAs": [s.did().web(), format!("did:keri:{}", s.pre)],
    });
    assert_eq!(
        serde_json::to_string(&derived.document).unwrap(),
        serde_json::to_string(&expected).unwrap()
    );
    assert_eq!(
        derived.metadata.to_json(),
        json!({ "versionId": "0", "equivalentId": [] })
    );
}

#[test]
fn with_a_threshold_of_one_each_key_authenticates_and_asserts() {
    let s = subject(vec![signer(1), signer(2)], Threshold::Simple(1));
    let doc = derive(&s, &Endpoints::new()).document;
    let ids = json!([
        format!("#{}", s.now[0].public_key()),
        format!("#{}", s.now[1].public_key())
    ]);
    assert_eq!(doc["authentication"], ids);
    assert_eq!(doc["assertionMethod"], ids);
    assert_eq!(doc["verificationMethod"].as_array().unwrap().len(), 2);
}

#[test]
fn with_a_threshold_above_one_or_weights_the_conditional_proof_authenticates_and_asserts() {
    for threshold_ in [
        json!("2"),
        json!(["1/2", "1/2"]),
        json!(["1"]),
        json!(["1", "1"]),
    ] {
        let keys = if threshold_ == json!(["1"]) {
            vec![signer(1)]
        } else {
            vec![signer(1), signer(2)]
        };
        let s = subject(keys, threshold(threshold_.clone()));
        let doc = derive(&s, &Endpoints::new()).document;
        let proof = json!([format!("#{}", s.pre)]);
        assert_eq!(doc["authentication"], proof, "{threshold_}");
        assert_eq!(doc["assertionMethod"], proof);
        assert_eq!(doc["verificationMethod"][0]["type"], "ConditionalProof2022");
        assert_eq!(doc["verificationMethod"][0]["id"], format!("#{}", s.pre));
    }
}

#[test]
fn weights_are_written_over_their_lowest_common_denominator() {
    for (weights, lcd, numerators) in [
        (json!(["1/2", "1/2", "1/2"]), 2, vec![1, 1, 1]),
        (json!(["2/4", "1/6", "1/3"]), 12, vec![6, 2, 4]),
        (json!(["1", "1/3"]), 3, vec![3, 1]),
        (json!(["0", "1"]), 1, vec![0, 1]),
        (json!(["3/7", "2/5", "1/3"]), 105, vec![45, 42, 35]),
    ] {
        let did = Did::parse(&format!("did:webs:example.com:{THREE}")).unwrap();
        let keys: Vec<&str> = [K1, E1, E2][..numerators.len()].to_vec();
        let state = state_of(THREE, &keys, weights.clone());
        let methods = verification_methods(&did, &state, KeyFormat::CesrKey).unwrap();
        assert_eq!(methods[0]["threshold"], lcd, "{weights}");
        let got: Vec<u64> = methods[0]["conditionWeightedThreshold"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["weight"].as_u64().unwrap())
            .collect();
        assert_eq!(got, numerators, "{weights}");
    }
}

#[test]
fn a_threshold_the_specification_has_no_rule_for_is_refused() {
    let did = Did::parse(&format!("did:webs:example.com:{THREE}")).unwrap();
    for (threshold_, why) in [
        (json!([["1/2", "1/2"], ["1"]]), "more than one clause"),
        (
            json!([{"1/2": ["1/2", "1/2"]}, "1/2"]),
            "weighs a group of keys",
        ),
        (
            json!(["1", "1/18446744073709551557", "1/18446744073709551533"]),
            "too large",
        ),
    ] {
        let state = state_of(THREE, &[K1, E1, E2], threshold_);
        let error = verification_methods(&did, &state, KeyFormat::JsonWebKey).unwrap_err();
        assert!(error.to_string().contains(why), "{error}");
    }
    let mut state = state_of(THREE, &[E1], json!("1"));
    state.threshold = Threshold::Simple(0);
    let error = verification_methods(&did, &state, KeyFormat::JsonWebKey).unwrap_err();
    assert!(error.to_string().contains("no keys"), "{error}");
}

#[test]
fn a_key_state_of_another_identifier_or_a_key_that_is_no_key_is_refused() {
    let did = Did::parse(&format!("did:webs:example.com:{THREE}")).unwrap();
    let other = state_of(
        "EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR",
        &[E1],
        json!("1"),
    );
    assert!(verification_methods(&did, &other, KeyFormat::JsonWebKey).is_err());
    for key in [
        "",
        "E",
        THREE,
        "DA-vW9ynSkvOWv5e7idtikLANdS6pGO2IHJy7v0rypv",
        "0BAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        for format in [KeyFormat::JsonWebKey, KeyFormat::CesrKey] {
            let state = state_of(THREE, &[key], json!("1"));
            assert!(
                verification_methods(&did, &state, format).is_err(),
                "'{key}'"
            );
        }
    }
}

/// A witness of the log with a URL it signed for is a service, as in the "Full Example":
/// `#<witness>/witness`, with a URL for each scheme.
#[test]
fn a_witness_with_a_url_is_a_service() {
    let (w1, w2, w3) = (witness(61), witness(62), witness(63));
    let now = signer(1);
    let mut terms = Inception::single(&now.public_key(), &key_digest(&signer(2).public_key()));
    terms.witnesses = vec![w1.public_key(), w2.public_key(), w3.public_key()];
    terms.witness_threshold = 2;
    let icp = incept(&terms).unwrap();
    let mut log = Log::new();
    let mut message = Message::new(icp.clone(), vec![now.sign_indexed(&icp.raw, 0)]);
    for (i, w) in [&w1, &w2, &w3].into_iter().enumerate() {
        message
            .witness_signatures
            .push(w.sign_indexed(&icp.raw, i as u32));
    }
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
    let s = Subject {
        log,
        pre: icp.pre().into(),
        said: icp.said().into(),
        now: vec![now],
        next: vec![signer(2)],
    };
    let mut endpoints = Endpoints::new();
    location(
        &mut endpoints,
        &s.log,
        &w2,
        "tcp",
        "tcp://wit2.example.com:5631/",
        T0,
    );
    location(
        &mut endpoints,
        &s.log,
        &w2,
        "https",
        "https://wit2.example.com:5641/",
        T0,
    );
    location(
        &mut endpoints,
        &s.log,
        &w1,
        "http",
        "http://wit1.example.com:5642/",
        T0,
    );
    // A URL of something that is not a witness of the log is no service.
    location(
        &mut endpoints,
        &s.log,
        &witness(64),
        "http",
        "http://other.example.com/",
        T0,
    );
    let doc = derive(&s, &endpoints).document;
    let expected = json!([
        {
            "id": format!("#{}/witness", w1.public_key()),
            "type": "witness",
            "serviceEndpoint": { "http": "http://wit1.example.com:5642/" }
        },
        {
            "id": format!("#{}/witness", w2.public_key()),
            "type": "witness",
            "serviceEndpoint": {
                "https": "https://wit2.example.com:5641/",
                "tcp": "tcp://wit2.example.com:5631/"
            }
        }
    ]);
    assert_eq!(
        serde_json::to_string(&doc["service"]).unwrap(),
        serde_json::to_string(&expected).unwrap()
    );
    // A URL withdrawn is no longer a service.
    location(&mut endpoints, &s.log, &w1, "http", "", T1);
    let doc = derive(&s, &endpoints).document;
    assert_eq!(doc["service"].as_array().unwrap().len(), 1);
}

/// A mailbox and an agent are services where the identifier authorized them and each signed
/// for a URL; one alone gives no service, and a role cut gives none.
#[test]
fn a_mailbox_and_an_agent_are_services_once_authorized_and_located() {
    let s = single();
    let (mailbox, agent, stranger) = (witness(71), witness(72), witness(73));
    let mut endpoints = Endpoints::new();
    location(
        &mut endpoints,
        &s.log,
        &mailbox,
        "http",
        "http://mailbox.example.com:5635/",
        T0,
    );
    location(
        &mut endpoints,
        &s.log,
        &agent,
        "http",
        "http://agent.example.com:5636/",
        T0,
    );
    location(
        &mut endpoints,
        &s.log,
        &stranger,
        "http",
        "http://stranger.example.com/",
        T0,
    );
    assert_eq!(derive(&s, &endpoints).document["service"], json!([]));
    role(
        &mut endpoints,
        &s,
        "mailbox",
        &mailbox.public_key(),
        true,
        T0,
    );
    role(&mut endpoints, &s, "agent", &agent.public_key(), true, T0);
    // Authorized, with no URL: no service.
    role(
        &mut endpoints,
        &s,
        "agent",
        &witness(74).public_key(),
        true,
        T0,
    );
    // A role the specification has no service for.
    role(
        &mut endpoints,
        &s,
        "watcher",
        &stranger.public_key(),
        true,
        T0,
    );
    let doc = derive(&s, &endpoints).document;
    assert_eq!(
        doc["service"],
        json!([
            {
                "id": format!("#{}/mailbox", mailbox.public_key()),
                "type": "mailbox",
                "serviceEndpoint": { "http": "http://mailbox.example.com:5635/" }
            },
            {
                "id": format!("#{}/agent", agent.public_key()),
                "type": "agent",
                "serviceEndpoint": { "http": "http://agent.example.com:5636/" }
            }
        ])
    );
    role(
        &mut endpoints,
        &s,
        "mailbox",
        &mailbox.public_key(),
        false,
        T1,
    );
    let doc = derive(&s, &endpoints).document;
    assert_eq!(doc["service"].as_array().unwrap().len(), 1);
    assert_eq!(doc["service"][0]["type"], "agent");
}

/// The example of "Designated Aliases event details": five designated identifiers, resolved as
/// the first `did:webs` of them.
#[test]
fn the_designated_aliases_example_of_the_specification() {
    let s = single();
    let aid = &s.pre;
    let did = Did::parse(&format!("did:webs:did-webs-service%3a7676:{aid}")).unwrap();
    let aliases = vec![
        format!("did:web:did-webs-service%3a7676:{aid}"),
        format!("did:webs:did-webs-service%3a7676:{aid}"),
        format!("did:web:example.com:{aid}"),
        format!("did:web:foo.com:{aid}"),
        format!("did:webs:foo.com:{aid}"),
    ];
    let endpoints = Endpoints::new();
    let held = Held {
        log: &s.log,
        endpoints: &endpoints,
        aliases: &aliases,
        delegator_oobi: None,
    };
    let derived = document(&did, &held, None, KeyFormat::JsonWebKey).unwrap();
    assert_eq!(
        derived.document["alsoKnownAs"],
        json!([
            format!("did:web:did-webs-service%3a7676:{aid}"),
            format!("did:web:example.com:{aid}"),
            format!("did:web:foo.com:{aid}"),
            format!("did:webs:foo.com:{aid}"),
            format!("did:keri:{aid}"),
        ])
    );
    assert_eq!(
        derived.metadata.equivalent,
        [format!("did:webs:foo.com:{aid}")]
    );
    assert_eq!(
        derived.metadata.to_json(),
        json!({ "versionId": "0", "equivalentId": [format!("did:webs:foo.com:{aid}")] })
    );
    // An alias designated twice is listed once.
    let mut twice = aliases.clone();
    twice.extend(aliases.clone());
    let held = Held {
        aliases: &twice,
        ..held
    };
    let again = document(&did, &held, None, KeyFormat::JsonWebKey).unwrap();
    assert_eq!(again.document, derived.document);
}

#[test]
fn an_identifier_that_is_not_a_designated_alias_has_no_document() {
    let s = single();
    let endpoints = Endpoints::new();
    let held = Held {
        log: &s.log,
        endpoints: &endpoints,
        aliases: &[],
        delegator_oobi: None,
    };
    refused(&s, &held, None, "is not among the designated aliases");
    // The did:web form alone does not designate the did:webs.
    let only_web = vec![s.did().web()];
    refused(
        &s,
        &Held {
            aliases: &only_web,
            ..held
        },
        None,
        "is not among the designated aliases",
    );
    // The same host with the other spelling of the port's colon is another text.
    let other = vec![format!("did:webs:example.com%3a443:{}", s.pre)];
    refused(
        &s,
        &Held {
            aliases: &other,
            ..held
        },
        None,
        "is not among the designated aliases",
    );
}

#[test]
fn an_alias_of_another_identifier_or_another_method_is_refused() {
    let s = single();
    let endpoints = Endpoints::new();
    for alias in [
        "did:webs:example.com:EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR".to_string(),
        "did:web:example.com".to_string(),
        format!("did:key:{}", s.pre),
        format!("did:keri:{}", s.pre),
        format!("https://example.com/{}", s.pre),
        format!("did:webs:exa mple.com:{}", s.pre),
    ] {
        let mut aliases = s.aliases();
        aliases.push(alias);
        let held = Held {
            log: &s.log,
            endpoints: &endpoints,
            aliases: &aliases,
            delegator_oobi: None,
        };
        refused(&s, &held, None, "is not a did:webs or a did:web of");
    }
}

#[test]
fn a_log_that_is_not_held_has_no_document() {
    let s = single();
    let endpoints = Endpoints::new();
    let aliases = s.aliases();
    let empty = Log::new();
    let held = Held {
        log: &empty,
        endpoints: &endpoints,
        aliases: &aliases,
        delegator_oobi: None,
    };
    refused(&s, &held, None, "is not held");
}

/// `versionId`: the keys of the log at that sequence number, and the metadata of the examples
/// "Use of versionId" and "Use of nextVersionId".
#[test]
fn a_version_is_the_document_at_that_sequence_number() {
    let mut s = single();
    let first = s.now[0].public_key();
    s.rotate(false);
    s.rotate(false);
    let last = s.now[0].public_key();
    let endpoints = Endpoints::new();
    let aliases = s.aliases();
    let held = Held {
        log: &s.log,
        endpoints: &endpoints,
        aliases: &aliases,
        delegator_oobi: None,
    };
    let at = |version| document(&s.did(), &held, version, KeyFormat::JsonWebKey).unwrap();

    let latest = at(None);
    assert_eq!(
        latest.document["authentication"],
        json!([format!("#{last}")])
    );
    assert_eq!(
        latest.metadata.to_json(),
        json!({ "versionId": "2", "equivalentId": [] })
    );

    let zero = at(Some(0));
    assert_eq!(
        zero.document["authentication"],
        json!([format!("#{first}")])
    );
    assert_eq!(
        zero.metadata.to_json(),
        json!({ "versionId": "0", "nextVersionId": "1", "equivalentId": [] })
    );
    let one = at(Some(1));
    assert_eq!(
        one.metadata.to_json(),
        json!({ "versionId": "1", "nextVersionId": "2", "equivalentId": [] })
    );
    // The last version asked for by its number has no next.
    let two = at(Some(2));
    assert_eq!(
        two.metadata.to_json(),
        json!({ "versionId": "2", "equivalentId": [] })
    );
    assert_eq!(two.document, latest.document);

    refused(
        &s,
        &held,
        Some(3),
        "is not the sequence number of an event of the log",
    );
    refused(
        &s,
        &held,
        Some(u128::MAX),
        "is not the sequence number of an event of the log",
    );
}

/// An identifier rotated to no next keys is deactivated: the document stands, and says so.
#[test]
fn an_identifier_with_no_next_keys_is_deactivated() {
    let mut s = single();
    assert!(!derive(&s, &Endpoints::new()).metadata.deactivated);
    s.rotate(true);
    let derived = derive(&s, &Endpoints::new());
    assert!(derived.metadata.deactivated);
    assert_eq!(
        derived.metadata.to_json(),
        json!({ "versionId": "1", "equivalentId": [], "deactivated": true })
    );
    assert_eq!(
        derived.document["verificationMethod"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

/// A delegated identifier names where its delegator's log is found, as in the example of
/// "Delegator Service Endpoint": the digest of the seal, the type, and an introduction.
#[test]
fn a_delegated_identifier_names_an_introduction_to_its_delegator() {
    let (s, delegator) = delegated();
    let endpoints = Endpoints::new();
    let aliases = s.aliases();
    let oobi = format!("http://example.com:3902/oobi/{delegator}");
    let held = Held {
        log: &s.log,
        endpoints: &endpoints,
        aliases: &aliases,
        delegator_oobi: Some(&oobi),
    };
    let derived = document(&s.did(), &held, None, KeyFormat::JsonWebKey).unwrap();
    assert_eq!(
        serde_json::to_string(&derived.document["service"]).unwrap(),
        serde_json::to_string(&json!([{
            "id": s.said,
            "type": "DelegatorOOBI",
            "serviceEndpoint": oobi,
        }]))
        .unwrap()
    );
    // The digest is the one in the seal of the delegator's log.
    let kel = s.log.kel(&delegator).unwrap();
    let anchor = kel.event_at(1).unwrap().unwrap();
    assert_eq!(anchor.anchors()[0]["d"], s.said);
    // Witness form of an introduction, with a role and a witness: the delegator has none.
    let w = witness(61).public_key();
    let longer = format!("https://wit.example.com/oobi/{delegator}/witness/{w}");
    let held = Held {
        delegator_oobi: Some(&longer),
        ..held
    };
    refused(&s, &held, None, "is not a witness of the delegator");
}

/// With no introduction given, the rule makes one from the delegator's witnesses: the first
/// in its log's order with a signed location held, at `https` before `http`. One that is
/// given and names a witness is held to the same witnesses and locations.
#[test]
fn the_rule_gives_the_introduction_to_a_delegator_with_witnesses() {
    let (delegator, witnesses) = witnessed();
    let (s, delegator) = delegated_by(delegator, &witnesses);
    let w: Vec<String> = witnesses.iter().map(|w| w.public_key()).collect();
    let aliases = s.aliases();
    let url_of = |endpoints: &Endpoints, given: Option<&str>| {
        let held = Held {
            log: &s.log,
            endpoints,
            aliases: &aliases,
            delegator_oobi: given,
        };
        document(&s.did(), &held, None, KeyFormat::JsonWebKey)
            .map(|d| {
                d.document["service"][0]["serviceEndpoint"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .map_err(|e| e.to_string())
    };
    let mut endpoints = Endpoints::new();
    let error = url_of(&endpoints, None).unwrap_err();
    assert!(
        error.contains("no witness of the delegator has a signed location"),
        "{error}"
    );

    // The second witness alone has a location: the rule takes it, without the last slash.
    location(
        &mut endpoints,
        &s.log,
        &witnesses[1],
        "http",
        "http://w2.example:5642/",
        "2026-01-01T00:00:00.000000+00:00",
    );
    let second = format!("http://w2.example:5642/oobi/{delegator}/witness/{}", w[1]);
    assert_eq!(url_of(&endpoints, None).unwrap(), second);
    assert_eq!(
        openkeri_webs::delegator_oobi(&s.log, &endpoints, &delegator, None).unwrap(),
        second
    );
    // Its https location goes before its http one.
    location(
        &mut endpoints,
        &s.log,
        &witnesses[1],
        "https",
        "https://w2.example",
        "2026-01-01T00:00:00.000000+00:00",
    );
    let secure = format!("https://w2.example/oobi/{delegator}/witness/{}", w[1]);
    assert_eq!(url_of(&endpoints, None).unwrap(), secure);
    // The first witness of the log goes before the second.
    location(
        &mut endpoints,
        &s.log,
        &witnesses[0],
        "http",
        "http://w1.example:5642",
        "2026-01-01T00:00:00.000000+00:00",
    );
    let first = format!("http://w1.example:5642/oobi/{delegator}/witness/{}", w[0]);
    assert_eq!(url_of(&endpoints, None).unwrap(), first);

    // Given: either location of a witness, and a plain introduction, are taken as given.
    for given in [
        &second,
        &secure,
        &first,
        &format!("https://delegator.example/oobi/{delegator}"),
    ] {
        assert_eq!(&url_of(&endpoints, Some(given)).unwrap(), given);
    }
    // The third witness has signed for no location held, so its URL is held to the form.
    let third = format!("https://anywhere.example/oobi/{delegator}/witness/{}", w[2]);
    assert_eq!(url_of(&endpoints, Some(&third)).unwrap(), third);
    // A witness at a place it did not sign for, and a witness of nobody.
    let moved = format!("https://evil.example/oobi/{delegator}/witness/{}", w[0]);
    let error = url_of(&endpoints, Some(&moved)).unwrap_err();
    assert!(
        error.contains("is not at a location that the witness"),
        "{error}"
    );
    let stranger = format!(
        "http://w1.example:5642/oobi/{delegator}/witness/{}",
        witness(77).public_key()
    );
    let error = url_of(&endpoints, Some(&stranger)).unwrap_err();
    assert!(
        error.contains("is not a witness of the delegator"),
        "{error}"
    );
}

#[test]
fn a_delegated_identifier_without_an_introduction_to_its_delegator_has_no_document() {
    let (s, delegator) = delegated();
    let endpoints = Endpoints::new();
    let aliases = s.aliases();
    let held = Held {
        log: &s.log,
        endpoints: &endpoints,
        aliases: &aliases,
        delegator_oobi: None,
    };
    refused(&s, &held, None, "None was given");
    for url in [
        // An introduction to the delegate, to another identifier, to nobody, and no URL.
        format!("http://example.com:3902/oobi/{}", s.pre),
        "http://example.com:3902/oobi/EKTh4PkRBiNWHQd263Eueu39gWmg7AfIfnEmNy6jinGR".to_string(),
        "http://example.com:3902/oobi".to_string(),
        format!("http://example.com:3902/{delegator}"),
    ] {
        let held = Held {
            delegator_oobi: Some(&url),
            ..held
        };
        refused(&s, &held, None, "is not an introduction to the delegator");
    }
    let held = Held {
        delegator_oobi: Some("not a url"),
        ..held
    };
    assert!(document(&s.did(), &held, None, KeyFormat::JsonWebKey).is_err());
}

/// An introduction given for an identifier that is not delegated is not put in its document.
#[test]
fn an_identifier_that_is_not_delegated_has_no_delegator_service() {
    let s = single();
    let endpoints = Endpoints::new();
    let aliases = s.aliases();
    let oobi = format!("http://example.com:3902/oobi/{}", s.pre);
    let held = Held {
        log: &s.log,
        endpoints: &endpoints,
        aliases: &aliases,
        delegator_oobi: Some(&oobi),
    };
    let derived = document(&s.did(), &held, None, KeyFormat::JsonWebKey).unwrap();
    assert_eq!(derived.document["service"], json!([]));
}

/// Base-58-btc read back, for the tests of `publicKeyMultibase`.
fn from_base58(text: &str) -> Vec<u8> {
    const ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut bytes: Vec<u8> = Vec::new();
    for character in text.chars() {
        let mut carry = ALPHABET.find(character).expect("a base-58 character") as u32;
        for byte in bytes.iter_mut() {
            carry += u32::from(*byte) * 58;
            *byte = carry as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push(carry as u8);
            carry >>= 8;
        }
    }
    let zeros = text.chars().take_while(|c| *c == '1').count();
    bytes.extend(std::iter::repeat_n(0, zeros));
    bytes.reverse();
    bytes
}

/// `transformKeys=Multikey`: each key is the multicodec header of its algorithm and the key,
/// in base-58-btc after `z`. The headers of an Ed25519 and a P-256 key are those of
/// Controlled Identifiers 1.0, and the other two are the varints of the multicodec table's
/// codes. The texts begin as the same keys begin in `did:key`.
#[test]
fn a_key_of_each_algorithm_as_a_multikey() {
    for (algorithm, header, begins, size) in [
        (Algorithm::Ed25519, [0xed_u8, 0x01], "z6Mk", 32),
        (Algorithm::Secp256r1, [0x80, 0x24], "zDn", 33),
        (Algorithm::Secp256k1, [0xe7, 0x01], "zQ3s", 33),
        (Algorithm::Ed448, [0x83, 0x24], "z", 57),
    ] {
        let s = subject(vec![signer_of(algorithm, 3)], Threshold::Simple(1));
        let did = s.did();
        let kel = s.log.read(&s.pre).unwrap().unwrap();
        let state = kel.state().unwrap();
        let methods = verification_methods(&did, state, KeyFormat::Multikey).unwrap();
        let key = s.now[0].public_key();
        let method = &methods[0];
        assert_eq!(method["id"], format!("#{key}"));
        assert_eq!(method["type"], "Multikey");
        assert_eq!(method["controller"], did.as_str());
        assert_eq!(method.as_object().unwrap().len(), 4);
        let text = method["publicKeyMultibase"].as_str().unwrap();
        assert!(text.starts_with(begins), "{algorithm:?}: {text}");
        let bytes = from_base58(&text[1..]);
        assert_eq!(bytes[..2], header);
        assert_eq!(bytes.len(), 2 + size);
        assert_eq!(bytes[2..], openkeri::cesr::decode(&key).unwrap().1[..]);

        // The older form is for an Ed25519 key alone, with the same text.
        let older = verification_methods(&did, state, KeyFormat::Ed25519VerificationKey2020);
        match algorithm {
            Algorithm::Ed25519 => {
                let older = older.unwrap();
                assert_eq!(older[0]["type"], "Ed25519VerificationKey2020");
                assert_eq!(older[0]["publicKeyMultibase"], text);
                assert_eq!(older[0]["id"], format!("#{key}"));
            }
            _ => {
                let error = older.unwrap_err().to_string();
                assert!(
                    error.contains("is the form of an Ed25519 key alone"),
                    "{error}"
                );
            }
        }
    }
    // Base-58-btc itself: the vectors of the Bitcoin alphabet's draft
    // (draft-msporny-base58-03, section 5).
    assert_eq!(from_base58("2NEpo7TZRRrLZSi2U"), b"Hello World!");
    assert_eq!(from_base58("11233QC4"), [0, 0, 0x28, 0x7f, 0xb4, 0xcd]);
}

/// A threshold over keys keeps its method in each form, and its conditions name the same ids.
#[test]
fn a_threshold_keeps_its_method_in_every_key_format() {
    let s = subject(vec![signer(1), signer(2)], Threshold::Simple(2));
    let did = s.did();
    let kel = s.log.read(&s.pre).unwrap().unwrap();
    let state = kel.state().unwrap();
    let as_jwk = verification_methods(&did, state, KeyFormat::JsonWebKey).unwrap();
    for format in [
        KeyFormat::Multikey,
        KeyFormat::Ed25519VerificationKey2020,
        KeyFormat::CesrKey,
    ] {
        let methods = verification_methods(&did, state, format).unwrap();
        assert_eq!(methods.len(), 3);
        assert_eq!(
            methods[0], as_jwk[0],
            "the threshold's own method does not change"
        );
        for (method, jwk) in methods[1..].iter().zip(&as_jwk[1..]) {
            assert_eq!(method["id"], jwk["id"]);
            assert_eq!(method["type"], format.name());
        }
    }
}
