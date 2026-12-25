//! What a build without the ML-DSA-65 experiment does with its codes: it refuses them, as it
//! refuses any code its table does not have. The experiment is built only with the feature
//! `ml-dsa` and `--cfg openkeri_unstable` together (`tests/ml_dsa.rs`); this file is every other
//! build, the default one among them.
#![cfg(not(all(openkeri_unstable, feature = "ml-dsa")))]

use openkeri::cesr::{self, Indexed, IndexedSignature};
use openkeri::event::{incept, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{self, key_digest, Algorithm, Signer};

/// A primitive as keripy's development branch writes it: the code, then the lead bytes and the
/// raw bytes in Base64.
fn primitive(code: &str, lead: usize, raw: &[u8]) -> String {
    let mut bytes = vec![0; lead];
    bytes.extend_from_slice(raw);
    assert!(bytes.len().is_multiple_of(3));
    format!("{code}{}", cesr::b64_encode(&bytes))
}

fn ml_dsa_key(code: &str) -> String {
    let key = primitive(code, 1, &[7; 1952]);
    assert_eq!(key.len(), 2608);
    key
}

#[test]
fn the_algorithms_are_the_four() {
    let names: Vec<&str> = Algorithm::ALL.iter().map(|a| a.name()).collect();
    assert_eq!(
        names,
        ["Ed25519", "ECDSA secp256k1", "ECDSA secp256r1", "Ed448"]
    );
    assert_eq!(Algorithm::of_signature_code("1AAV"), None);
    for code in ["0G", "0H", "3G", "3H"] {
        assert_eq!(Algorithm::of_indexed_code(code), None, "{code}");
    }
}

#[test]
fn the_codes_are_not_in_the_table() {
    for code in ["2AAC", "2AAD", "2AAE", "1AAV"] {
        let error = cesr::sizes(code).unwrap_err();
        assert!(error.0.contains("not a primitive code"), "{code}: {error}");
        assert!(cesr::encode(code, &[7; 32]).is_err(), "{code}");
    }
}

#[test]
fn a_key_a_seed_and_a_signature_are_refused() {
    for code in ["2AAD", "2AAE"] {
        let key = ml_dsa_key(code);
        assert!(cesr::decode(&key).is_err(), "{code}");
        assert!(Algorithm::of_key(&key).is_err(), "{code}");
        assert!(keys::is_transferable(&key).is_err(), "{code}");
        assert!(keys::verify(&key, b"abc", &[7; 3309]).is_err(), "{code}");
    }
    let seed = primitive("2AAC", 1, &[7; 32]);
    assert_eq!(seed.len(), 48);
    assert!(Signer::from_qb64(&seed, true).is_err());

    let signature = primitive("1AAV", 0, &[7; 3309]);
    assert_eq!(signature.len(), 4416);
    assert!(cesr::decode(&signature).is_err());
}

#[test]
fn an_indexed_signature_is_refused() {
    for code in ["0GAA", "0HAA", "3GAAAAAA", "3HAAAAAA"] {
        let text = format!("{code}{}", cesr::b64_encode(&[7; 3309]));
        let error = Indexed::parse_text(&text).unwrap_err();
        assert!(
            error.0.contains("not an indexed signature code"),
            "{code}: {error}"
        );
        assert!(IndexedSignature::parse(&text).is_err(), "{code}");
    }
    assert!(Indexed {
        code: "0G".into(),
        index: 0,
        ondex: Some(0),
        raw: vec![7; 3309],
    }
    .text()
    .is_err());
}

/// An event on such a key is not accepted. The builder writes the key it is given, as it does
/// with any text, so the event is well formed: it is the validator that refuses it, at the code
/// of its signature and, with a signature under a code it knows, at the code of the key.
#[test]
fn an_event_on_such_a_key_is_refused() {
    let known = Signer::from_seed(&[1; 32], true);
    let next = key_digest(&known.public_key());
    let key = ml_dsa_key("2AAE");
    let mut terms = Inception::single(&key, &next);
    terms.self_addressing = true;
    let icp = incept(&terms).unwrap();
    let text = String::from_utf8(icp.raw.clone()).unwrap();

    // As keripy's development branch would send it: one indexed signature under `0G`.
    let stream = format!("{text}-AAB0GAA{}", cesr::b64_encode(&[7; 3309]));
    let error = Log::new().process_stream(&stream).unwrap_err();
    assert!(error.0.contains("not an indexed signature code"), "{error}");

    // With an Ed25519 signature in its place, the key's own code is what is refused.
    let message = Message::new(icp.clone(), vec![known.sign_indexed(&icp.raw, 0)]);
    let error = Log::new().process(message).unwrap_err();
    assert!(
        error.0.contains("does not start a public key code"),
        "{error}"
    );
}
