//! Row K15 of the roadmap: what rows K2 to K8 left in the core crate.

use openkeri::cesr::{self, IndexedSignature};
use openkeri::event::{incept, rotate, Inception, Message, Rotation};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{self, key_digest, Algorithm, Signer};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn ed448(n: u8, transferable: bool) -> Signer {
    Signer::new(Algorithm::Ed448, &[n; 57], transferable).unwrap()
}

/// The first two test vectors of RFC 8032, section 7.4: the empty message and one byte.
#[test]
fn ed448_keys_and_signatures_match_rfc_8032() {
    let vectors = [
        (
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
            "",
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600",
        ),
        (
            "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
            "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
            "03",
            "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00",
        ),
    ];
    for (secret, public, message, signature) in vectors {
        let (public, message, signature) = (unhex(public), unhex(message), unhex(signature));
        for transferable in [true, false] {
            let signer = Signer::new(Algorithm::Ed448, &unhex(secret), transferable).unwrap();
            assert_eq!(signer.algorithm(), Algorithm::Ed448);
            let key = signer.public_key();
            assert_eq!(&key[..4], if transferable { "1AAD" } else { "1AAC" });
            assert_eq!(cesr::decode(&key).unwrap().1, public);
            assert_eq!(signer.sign(&message), signature);
            assert!(signer.sign_qb64(&message).starts_with("1AAE"));
            assert!(keys::verify(&key, &message, &signature).unwrap());
            assert!(!keys::verify(&key, b"another message", &signature).unwrap());
            let mut forged = signature.clone();
            forged[0] ^= 1;
            assert!(!keys::verify(&key, &message, &forged).unwrap_or(false));
            assert!(keys::verify(&key, &message, &signature[..113]).is_err());
        }
    }
    // A private key is 57 bytes. The seed code `K` holds 56, and makes no signer.
    assert!(Signer::new(Algorithm::Ed448, &[1; 56], true).is_err());
    let carried = cesr::encode("K", &[1; 56]).unwrap();
    assert_eq!(cesr::decode(&carried).unwrap().1, vec![1; 56]);
    assert!(Signer::from_qb64(&carried, true).is_err());
}

/// A log whose keys are Ed448, with a witness on Ed448, rotated to Ed25519.
#[test]
fn a_log_runs_on_ed448_keys() {
    let (first, second, third) = (
        ed448(1, true),
        ed448(2, true),
        Signer::from_seed(&[3; 32], true),
    );
    let witness = ed448(11, false);
    let mut terms = Inception::single(&first.public_key(), &key_digest(&second.public_key()));
    terms.self_addressing = true;
    terms.witnesses = vec![witness.public_key()];
    terms.witness_threshold = 1;
    let icp = incept(&terms).unwrap();
    let mut message = Message::new(icp.clone(), vec![first.sign_indexed(&icp.raw, 0)]);
    message.witness_signatures = vec![witness.sign_indexed(&icp.raw, 0)];

    // Each signature travels under an indexed Ed448 code, and reads back the same.
    let text = message.encode().unwrap();
    let attachments = &text[icp.raw.len()..];
    assert!(
        attachments.starts_with("-AAB0AAA"),
        "{}",
        &attachments[..12]
    );
    assert_eq!(Message::parse_stream(&text).unwrap(), vec![message.clone()]);

    let mut log = Log::new();
    assert_eq!(log.process(message.clone()).unwrap(), Outcome::Accepted);
    let mut forged = message.clone();
    forged.signatures = vec![IndexedSignature {
        algorithm: Algorithm::Ed448,
        ..IndexedSignature::both(0, ed448(9, true).sign(&icp.raw))
    }];
    assert!(Log::new().process(forged).is_err());

    // The rotation is signed by the Ed448 key committed to, and moves the log to Ed25519.
    let rot = rotate(&Rotation {
        pre: icp.pre().to_string(),
        sn: 1,
        prior: icp.said().to_string(),
        keys: vec![second.public_key()],
        threshold: openkeri::threshold::Threshold::Simple(1),
        next: vec![key_digest(&third.public_key())],
        next_threshold: openkeri::threshold::Threshold::Simple(1),
        witness_threshold: 1,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        config: vec![],
        delegated: false,
    })
    .unwrap();
    let mut message = Message::new(rot.clone(), vec![second.sign_indexed(&rot.raw, 0)]);
    message.receipts = vec![(witness.public_key(), witness.sign(&rot.raw))];
    let text = message.encode().unwrap();
    assert_eq!(Message::parse_stream(&text).unwrap(), vec![message.clone()]);
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
    assert_eq!(log.kel(icp.pre()).unwrap().state().unwrap().sn, 1);
}
