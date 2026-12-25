//! The ML-DSA-65 experiment (roadmap row K25): keys, signatures and events on keys of FIPS 204,
//! under the codes keripy's development branch has. It is built only with the feature `ml-dsa`
//! and `--cfg openkeri_unstable`; `tests/ml_dsa_off.rs` holds what a build without them refuses.
//!
//! The known answers are in `tests/data/ml-dsa-65/`: NIST's (the ACVP server's files for FIPS
//! 204) and Wycheproof's. The README there names each file's source and what was taken from it.
#![cfg(all(openkeri_unstable, feature = "ml-dsa"))]

use openkeri::cesr::{self, Indexed, IndexedSignature};
use openkeri::event::{incept, rotate, Inception, Message, Rotation};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{self, key_digest, Algorithm, Signer};
use openkeri::threshold::Threshold;
use proptest::prelude::*;
use serde_json::Value;

const NIST: &str = include_str!("data/ml-dsa-65/nist.json");
const WYCHEPROOF: &str = include_str!("data/ml-dsa-65/wycheproof.json");

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2));
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn field<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().unwrap()
}

fn bytes(value: &Value, name: &str) -> Vec<u8> {
    unhex(field(value, name))
}

fn list<'a>(text: &'a Value, name: &str) -> &'a Vec<Value> {
    text[name].as_array().unwrap()
}

fn signer(n: u8, transferable: bool) -> Signer {
    Signer::new(Algorithm::MlDsa65, &[n; 32], transferable).unwrap()
}

/// A public key primitive from the 1,952 bytes of a vector.
fn key(raw: &[u8]) -> String {
    cesr::encode("2AAE", raw).unwrap()
}

// ---- known answers ----

/// FIPS 204's key generation: each of NIST's 25 seeds gives NIST's public key, byte for byte,
/// under either key code.
#[test]
fn a_seed_gives_the_key_nist_gives() {
    let nist: Value = serde_json::from_str(NIST).unwrap();
    let cases = list(&nist, "keygen");
    assert_eq!(cases.len(), 25);
    for case in cases {
        let seed = bytes(case, "seed");
        let public = bytes(case, "pk");
        let made = Signer::new(Algorithm::MlDsa65, &seed, true).unwrap();
        assert_eq!(made.public_key(), key(&public), "tcId {}", case["tcId"]);
        assert_eq!(made.algorithm(), Algorithm::MlDsa65);
        let fixed = Signer::new(Algorithm::MlDsa65, &seed, false).unwrap();
        assert_eq!(
            fixed.public_key(),
            cesr::encode("2AAD", &public).unwrap(),
            "tcId {}",
            case["tcId"]
        );
    }
}

/// NIST's signatures are verified as NIST made them. One made with an empty context verifies,
/// whether its signer was deterministic or hedged; a changed one does not; and one that is valid
/// under a context of its own is refused, since a signature here has an empty context.
#[test]
fn nists_signatures_verify_only_with_an_empty_context() {
    let nist: Value = serde_json::from_str(NIST).unwrap();
    let cases = list(&nist, "verify");
    let (mut held, mut refused, mut under_context) = (0, 0, 0);
    for case in cases {
        let verdict = keys::verify(
            &key(&bytes(case, "pk")),
            &bytes(case, "message"),
            &bytes(case, "signature"),
        )
        .unwrap();
        let passed = case["testPassed"].as_bool().unwrap();
        let context = field(case, "context");
        assert_eq!(
            verdict,
            passed && context.is_empty(),
            "tcId {}",
            case["tcId"]
        );
        match (passed, context.is_empty()) {
            (true, true) => held += 1,
            (true, false) => under_context += 1,
            (false, _) => refused += 1,
        }
    }
    assert_eq!((held, refused, under_context), (2, 1, 2));
}

/// Signing is FIPS 204's deterministic variant with an empty context: each of Wycheproof's 40
/// seeds and messages gives Wycheproof's signature, byte for byte, and it verifies.
#[test]
fn a_seed_and_a_message_give_the_signature_wycheproof_gives() {
    let vectors: Value = serde_json::from_str(WYCHEPROOF).unwrap();
    let cases = list(&vectors, "sign");
    assert_eq!(cases.len(), 40);
    for case in cases {
        let made = Signer::new(Algorithm::MlDsa65, &bytes(case, "seed"), true).unwrap();
        let message = bytes(case, "msg");
        let signature = made.sign(&message);
        assert_eq!(signature, bytes(case, "sig"), "tcId {}", case["tcId"]);
        assert!(keys::verify(&made.public_key(), &message, &signature).unwrap());
    }
}

/// Wycheproof's signatures for verifying: the valid ones verify, and each invalid one is
/// refused. One of another size is an error; one of the right size that FIPS 204's decoding or
/// its checks refuse is no signature of the key.
#[test]
fn wycheproofs_signatures_are_accepted_and_refused_as_marked() {
    let vectors: Value = serde_json::from_str(WYCHEPROOF).unwrap();
    let keys_of: Vec<String> = list(&vectors, "keys")
        .iter()
        .map(|k| key(&unhex(k.as_str().unwrap())))
        .collect();
    let (mut valid, mut invalid, mut wrong_size) = (0, 0, 0);
    for case in list(&vectors, "verify") {
        let public = &keys_of[case["key"].as_u64().unwrap() as usize];
        let signature = bytes(case, "sig");
        let verdict = keys::verify(public, &bytes(case, "msg"), &signature);
        let name = format!("tcId {}: {}", case["tcId"], field(case, "comment"));
        match (field(case, "result"), signature.len()) {
            ("valid", _) => {
                assert!(verdict.unwrap(), "{name}");
                valid += 1;
            }
            ("invalid", 3309) => {
                assert!(!verdict.unwrap(), "{name}");
                invalid += 1;
            }
            ("invalid", _) => {
                let error = verdict.unwrap_err();
                assert!(error.0.contains("3309 bytes"), "{name}: {error}");
                wrong_size += 1;
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    assert_eq!((valid, invalid, wrong_size), (12, 29, 3));
}

// ---- codes ----

/// The codes are keripy's, and each primitive has the size keripy's table gives it.
#[test]
fn the_codes_and_sizes_are_keripys() {
    let algorithm = Algorithm::MlDsa65;
    assert_eq!(algorithm.name(), "ML-DSA-65");
    assert_eq!(algorithm.seed_code(), "2AAC");
    assert_eq!(algorithm.key_code(true), "2AAE");
    assert_eq!(algorithm.key_code(false), "2AAD");
    assert_eq!(algorithm.signature_code(), "1AAV");
    assert_eq!(algorithm.indexed_codes(), ["0G", "0H", "3G", "3H"]);
    assert_eq!(Algorithm::ALL.len(), 5);
    assert_eq!(Algorithm::of_signature_code("1AAV"), Some(algorithm));
    for code in ["0G", "0H", "3G", "3H"] {
        assert_eq!(Algorithm::of_indexed_code(code), Some(algorithm));
    }

    for (code, full, lead) in [
        ("2AAC", 48, 1),
        ("2AAD", 2608, 1),
        ("2AAE", 2608, 1),
        ("1AAV", 4416, 0),
    ] {
        let sizes = cesr::sizes(code).unwrap();
        assert_eq!((sizes.full, sizes.lead), (Some(full), lead), "{code}");
    }

    let made = signer(1, true);
    let public = made.public_key();
    assert!(public.starts_with("2AAE"));
    assert_eq!(public.len(), 2608);
    assert_eq!(Algorithm::of_key(&public).unwrap(), (algorithm, true));
    let fixed = signer(1, false).public_key();
    assert!(fixed.starts_with("2AAD"));
    assert_eq!(Algorithm::of_key(&fixed).unwrap(), (algorithm, false));
    assert!(!keys::is_transferable(&fixed).unwrap());
    // The two codes hold the same 1,952 bytes.
    assert_eq!(cesr::decode(&public).unwrap().1.len(), 1952);
    assert_eq!(
        cesr::decode(&public).unwrap().1,
        cesr::decode(&fixed).unwrap().1
    );

    let signature = made.sign_qb64(b"abc");
    assert!(signature.starts_with("1AAV"));
    assert_eq!(signature.len(), 4416);
    assert_eq!(cesr::decode(&signature).unwrap().1.len(), 3309);

    // A seed primitive makes the same signer as its 32 bytes.
    let seed = cesr::encode("2AAC", &[1; 32]).unwrap();
    assert_eq!(seed.len(), 48);
    let again = Signer::from_qb64(&seed, true).unwrap();
    assert_eq!(again.public_key(), public);
    assert_eq!(again.sign(b"abc"), made.sign(b"abc"));
}

/// An indexed signature takes the shortest of the four codes that holds its indices, and reads
/// back as it was, in text and in binary.
#[test]
fn an_indexed_signature_takes_the_shortest_code_and_reads_back() {
    let made = signer(2, true);
    let raw = made.sign(b"abc");
    for (index, ondex, code, full) in [
        (0, Some(0), "0G", 4416),
        (3, Some(5), "0G", 4416),
        (63, Some(63), "0G", 4416),
        (1, None, "0H", 4416),
        (64, Some(64), "3G", 4420),
        (3, Some(64), "3G", 4420),
        (70, None, "3H", 4420),
    ] {
        let signature = IndexedSignature {
            index,
            ondex,
            raw: raw.clone(),
            algorithm: Algorithm::MlDsa65,
        };
        let text = signature.encode().unwrap();
        assert!(text.starts_with(code), "{index} {ondex:?}: {}", &text[..8]);
        assert_eq!(text.len(), full);
        let (back, used) = IndexedSignature::parse(&text).unwrap();
        assert_eq!((back, used), (signature.clone(), full));
        let (indexed, _) = Indexed::parse_text(&text).unwrap();
        let binary = indexed.binary().unwrap();
        assert_eq!(binary.len(), full / 4 * 3);
        assert_eq!(
            Indexed::parse_binary(&binary).unwrap(),
            (indexed, binary.len())
        );
    }
    // keripy takes the long code wherever the two indices differ, small ones too. That form
    // is read, and written back as it was under its code; this crate's own choice for the
    // same indices is the short code.
    let long = Indexed {
        code: "3G".into(),
        index: 3,
        ondex: Some(5),
        raw: raw.clone(),
    };
    let text = long.text().unwrap();
    assert!(text.starts_with("3GAADAAF"), "{}", &text[..8]);
    let (read, used) = IndexedSignature::parse(&text).unwrap();
    assert_eq!((read.index, read.ondex, used), (3, Some(5), 4420));
    assert_eq!(Indexed::parse_text(&text).unwrap().0, long);
    assert!(read.encode().unwrap().starts_with("0GDF"));

    // What `sign_indexed` gives is of the algorithm of the key.
    let signed = made.sign_indexed(b"abc", 4);
    assert_eq!(signed.algorithm, Algorithm::MlDsa65);
    assert!(signed.encode().unwrap().starts_with("0GEE"));
}

// ---- refusals ----

/// A seed is 32 bytes, a key 1,952 and a signature 3,309: other sizes make nothing.
#[test]
fn other_sizes_are_refused() {
    for size in [0, 31, 33, 57, 64] {
        let error = Signer::new(Algorithm::MlDsa65, &vec![7; size], true)
            .err()
            .unwrap();
        assert!(
            error.0.contains("not a seed of an ML-DSA-65 key"),
            "{error}"
        );
    }
    for (code, size) in [("2AAC", 31), ("2AAE", 1951), ("2AAD", 1953), ("1AAV", 3308)] {
        assert!(cesr::encode(code, &vec![7; size]).is_err(), "{code} {size}");
    }
    let made = signer(3, true);
    let signature = made.sign(b"abc");
    for cut in [0, 64, 3308] {
        let error = keys::verify(&made.public_key(), b"abc", &signature[..cut]).unwrap_err();
        assert!(
            error.0.contains("an ML-DSA-65 signature is 3309 bytes"),
            "{error}"
        );
    }
    let mut longer = signature.clone();
    longer.push(0);
    assert!(keys::verify(&made.public_key(), b"abc", &longer).is_err());
    // The same bytes under an indexed code of another size.
    assert!(Indexed {
        code: "0G".into(),
        index: 0,
        ondex: Some(0),
        raw: signature[..3308].to_vec(),
    }
    .text()
    .is_err());
}

/// A signature verifies only with its key and its message, and a changed bit anywhere in it is
/// refused.
#[test]
fn a_signature_is_of_its_key_and_message_only() {
    let made = signer(4, true);
    let other = signer(5, true);
    let signature = made.sign(b"abc");
    assert!(keys::verify(&made.public_key(), b"abc", &signature).unwrap());
    assert!(!keys::verify(&made.public_key(), b"abd", &signature).unwrap());
    assert!(!keys::verify(&made.public_key(), b"", &signature).unwrap());
    assert!(!keys::verify(&other.public_key(), b"abc", &signature).unwrap());
    // The key that cannot rotate is the same key: the code does not enter the signature.
    assert!(keys::verify(&signer(4, false).public_key(), b"abc", &signature).unwrap());
    for at in [0, 1, 47, 48, 1700, 3225, 3308] {
        for bit in [0, 7] {
            let mut changed = signature.clone();
            changed[at] ^= 1 << bit;
            assert!(
                !keys::verify(&made.public_key(), b"abc", &changed).unwrap(),
                "byte {at}, bit {bit}"
            );
        }
    }
    // A changed key does not verify what the key signed.
    let mut raw = cesr::decode(&made.public_key()).unwrap().1;
    raw[40] ^= 1;
    assert!(!keys::verify(&key(&raw), b"abc", &signature).unwrap());
}

/// A key of one algorithm does not take a signature of another.
#[test]
fn a_signature_of_another_algorithm_is_refused() {
    let lattice = signer(6, true);
    let curve = Signer::from_seed(&[6; 32], true);
    assert!(keys::verify(&curve.public_key(), b"abc", &lattice.sign(b"abc")).is_err());
    assert!(keys::verify(&lattice.public_key(), b"abc", &curve.sign(b"abc")).is_err());
    // An Ed25519 signature's bytes under an ML-DSA-65 code are not a signature of that code.
    let wrong = IndexedSignature {
        algorithm: Algorithm::MlDsa65,
        ..IndexedSignature::both(0, curve.sign(b"abc"))
    };
    assert!(wrong.encode().is_err());
}

/// A primitive that is not canonical is refused: the lead byte of a key or a seed is zero, and
/// so are the unused bits of an indexed code.
#[test]
fn a_primitive_that_is_not_canonical_is_refused() {
    let public = signer(7, true).public_key();
    // The lead byte is the first three of the four characters after the code.
    let mut text = public.clone().into_bytes();
    text[4] = b'B';
    let text = String::from_utf8(text).unwrap();
    assert!(cesr::decode(&text).is_err());
    assert!(keys::verify(&text, b"abc", &[0; 3309]).is_err());

    let seed = cesr::encode("2AAC", &[7; 32]).unwrap();
    let mut text = seed.into_bytes();
    // The low two bits of the lead byte are the high two of the second character.
    assert_eq!(text[5], b'A');
    text[5] = b'Q';
    assert!(Signer::from_qb64(&String::from_utf8(text).unwrap(), true).is_err());

    // A truncated key, and one with more after it.
    assert!(cesr::decode(&public[..2604]).is_err());
    assert!(cesr::decode(&format!("{public}AAAA")).is_err());

    // The current-only code has no other index.
    let signature = signer(7, true).sign_indexed(b"abc", 1);
    let current = IndexedSignature {
        ondex: None,
        ..signature
    }
    .encode()
    .unwrap();
    assert!(current.starts_with("0HBA"));
    let mut text = current.into_bytes();
    text[3] = b'B';
    assert!(Indexed::parse_text(&String::from_utf8(text).unwrap()).is_err());
}

// ---- events ----

fn rotation(pre: &str, sn: u128, prior: &str, keys: &[&Signer], next: &[&Signer]) -> Rotation {
    Rotation {
        pre: pre.into(),
        sn,
        prior: prior.into(),
        keys: keys.iter().map(|k| k.public_key()).collect(),
        threshold: Threshold::Simple(keys.len() as u64),
        next: next.iter().map(|k| key_digest(&k.public_key())).collect(),
        next_threshold: Threshold::Simple(next.len() as u64),
        witness_threshold: 1,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    }
}

/// A log runs on ML-DSA-65 keys: two keys with a threshold of two, a witness whose key is
/// ML-DSA-65, and a rotation to an ML-DSA-65 key and an Ed25519 key side by side. The messages
/// are written and read back with each signature under its code.
#[test]
fn a_log_runs_on_ml_dsa_65_keys() {
    let first = [signer(11, true), signer(12, true)];
    let second = [signer(13, true), Signer::from_seed(&[14; 32], true)];
    let third = signer(15, true);
    let witness = signer(21, false);

    let mut terms = Inception::single(&first[0].public_key(), &key_digest(&second[0].public_key()));
    terms.keys.push(first[1].public_key());
    terms.threshold = Threshold::Simple(2);
    terms.next.push(key_digest(&second[1].public_key()));
    terms.next_threshold = Threshold::Simple(2);
    terms.self_addressing = true;
    terms.witnesses = vec![witness.public_key()];
    terms.witness_threshold = 1;
    let icp = incept(&terms).unwrap();
    let signed = |event: &openkeri::event::Event, by: &[Signer]| {
        let signatures = by
            .iter()
            .enumerate()
            .map(|(i, key)| key.sign_indexed(&event.raw, i as u32))
            .collect();
        let mut message = Message::new(event.clone(), signatures);
        message.receipts = vec![(witness.public_key(), witness.sign(&event.raw))];
        message
    };
    let message = signed(&icp, &first);

    let text = message.encode().unwrap();
    let attachments = &text[icp.raw.len()..];
    assert!(attachments.contains("0GAA"), "{}", &attachments[..12]);
    assert!(attachments.contains("0GBB"));
    assert!(attachments.contains(&format!("{}1AAV", witness.public_key())));
    assert_eq!(Message::parse_stream(&text).unwrap(), vec![message.clone()]);
    assert_eq!(
        Message::parse_bytes(&message.encode_bytes().unwrap()).unwrap(),
        vec![message.clone()]
    );

    // One signature of two does not meet the threshold, and neither does a signature by
    // another key at the second index.
    let mut short = message.clone();
    short.signatures.truncate(1);
    assert_ne!(Log::new().process(short).ok(), Some(Outcome::Accepted));
    let mut forged = message.clone();
    forged.signatures[1] = signer(99, true).sign_indexed(&icp.raw, 1);
    assert_ne!(Log::new().process(forged).ok(), Some(Outcome::Accepted));
    // Without the witness's receipt the event is not accepted, and a receipt signed by
    // another key is not the witness's.
    let mut bare = message.clone();
    bare.receipts.clear();
    assert_ne!(Log::new().process(bare).ok(), Some(Outcome::Accepted));
    let mut stranger = message.clone();
    stranger.receipts[0].1 = signer(98, false).sign(&icp.raw);
    assert_ne!(Log::new().process(stranger).ok(), Some(Outcome::Accepted));

    let mut log = Log::new();
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);

    // A rotation to keys that were not committed to is refused.
    let strangers = [signer(31, true), signer(32, true)];
    let wrong = rotate(&rotation(
        icp.pre(),
        1,
        icp.said(),
        &[&strangers[0], &strangers[1]],
        &[&third],
    ))
    .unwrap();
    assert!(log
        .process(signed(&wrong, &strangers))
        .unwrap_err()
        .0
        .contains("committed"));

    // The rotation to the committed keys: an ML-DSA-65 key and an Ed25519 key.
    let rot = rotate(&rotation(
        icp.pre(),
        1,
        icp.said(),
        &[&second[0], &second[1]],
        &[&third],
    ))
    .unwrap();
    let message = signed(&rot, &second);
    let text = message.encode().unwrap();
    assert_eq!(Message::parse_stream(&text).unwrap(), vec![message.clone()]);
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);

    // The whole log, read again from its text by a validator that has seen nothing.
    let mut again = Log::new();
    let whole = format!("{}{}", signed(&icp, &first).encode().unwrap(), text);
    assert_eq!(
        again.process_stream(&whole).unwrap(),
        vec![Outcome::Accepted, Outcome::Accepted]
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    /// Any seed signs any message, the signature verifies, and it does not verify after any one
    /// bit of the signature or of the message has changed.
    #[test]
    fn what_a_seed_signs_verifies_and_only_as_it_was_signed(
        seed in any::<[u8; 32]>(),
        message in proptest::collection::vec(any::<u8>(), 1..300),
        at in any::<proptest::sample::Index>(),
        bit in 0u8..8,
    ) {
        let made = Signer::new(Algorithm::MlDsa65, &seed, true).unwrap();
        let public = made.public_key();
        let signature = made.sign(&message);
        prop_assert_eq!(signature.len(), 3309);
        prop_assert!(keys::verify(&public, &message, &signature).unwrap());
        prop_assert_eq!(&made.sign(&message), &signature);

        let mut changed = signature.clone();
        changed[at.index(3309)] ^= 1 << bit;
        prop_assert!(!keys::verify(&public, &message, &changed).unwrap());

        let mut other = message.clone();
        other[at.index(message.len())] ^= 1 << bit;
        prop_assert!(!keys::verify(&public, &other, &signature).unwrap());

        // The indexed forms read back.
        let indexed = made.sign_indexed(&message, at.index(4096) as u32);
        let text = indexed.encode().unwrap();
        prop_assert_eq!(IndexedSignature::parse(&text).unwrap(), (indexed, text.len()));
    }

    /// Bytes that no key signed are not a signature: 3,309 of them verify with no key here.
    #[test]
    fn bytes_that_were_never_signed_do_not_verify(
        seed in any::<[u8; 32]>(),
        fill in any::<u8>(),
        head in proptest::collection::vec(any::<u8>(), 0..3309),
    ) {
        let public = Signer::new(Algorithm::MlDsa65, &seed, true).unwrap().public_key();
        let mut signature = vec![fill; 3309];
        signature[..head.len()].copy_from_slice(&head);
        prop_assert!(!keys::verify(&public, b"abc", &signature).unwrap());
    }
}
