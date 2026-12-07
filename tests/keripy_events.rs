//! The crate against keripy's published vectors for keys, digests, events and
//! a signature (tests/vectors/keripy_events.json names their source).

use openkeri::cesr::{self, IndexedSignature};
use openkeri::event::{incept, interact, receipt, rotate, Event, Inception, Rotation};
use openkeri::keys::{key_digest, verify, Signer};
use openkeri::threshold::Threshold;
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors/keripy_events.json")).unwrap()
}

fn seed(v: &Value, name: &str) -> [u8; 32] {
    let hex = v[name].as_str().unwrap();
    let bytes: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

fn s(v: &Value, name: &str) -> String {
    v[name].as_str().unwrap().to_string()
}

#[test]
fn keys_and_next_key_digests_match() {
    let v = vectors();
    assert_eq!(
        Signer::from_seed(&seed(&v, "seed0"), false).public_key(),
        s(&v, "key0_non_transferable")
    );
    assert_eq!(
        Signer::from_seed(&seed(&v, "seed0"), true).public_key(),
        s(&v, "key0")
    );
    let key1 = Signer::from_seed(&seed(&v, "seed1"), true).public_key();
    assert_eq!(key_digest(&key1), s(&v, "next1"));
    // A seed round-trips through its primitive.
    let seed_text = cesr::encode(cesr::SEED, &seed(&v, "seed0")).unwrap();
    assert_eq!(
        Signer::from_qb64(&seed_text, true).unwrap().public_key(),
        s(&v, "key0")
    );
}

#[test]
fn inception_events_match_byte_for_byte() {
    let v = vectors();
    let none = Inception {
        next: vec![],
        next_threshold: Threshold::Simple(0),
        self_addressing: false,
        ..Inception::single("", "")
    };

    let abandoned = Inception {
        keys: vec![s(&v, "key0_non_transferable")],
        ..none.clone()
    };
    assert_eq!(
        incept(&abandoned).unwrap().text(),
        s(&v, "icp_non_transferable")
    );

    let abandoned = Inception {
        keys: vec![s(&v, "key0")],
        ..none
    };
    assert_eq!(incept(&abandoned).unwrap().text(), s(&v, "icp_abandoned"));

    let own = Inception::single(&s(&v, "key0"), &s(&v, "next1"));
    assert_eq!(incept(&own).unwrap().text(), s(&v, "icp_self_addressing"));

    let basic = Inception {
        self_addressing: false,
        ..own
    };
    assert_eq!(incept(&basic).unwrap().text(), s(&v, "icp_basic"));
}

#[test]
fn rotation_interaction_receipt_and_delegated_events_match() {
    let v = vectors();
    let icp = Event::parse(&s(&v, "icp_basic")).unwrap();
    let key1 = Signer::from_seed(&seed(&v, "seed1"), true).public_key();
    let key2 = Signer::from_seed(&seed(&v, "seed2"), true).public_key();
    let terms = Rotation {
        pre: icp.pre().to_string(),
        sn: 1,
        prior: icp.said().to_string(),
        keys: vec![key1.clone()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&key2)],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    };
    assert_eq!(rotate(&terms).unwrap().text(), s(&v, "rot"));

    let ixn = Event::parse(&s(&v, "ixn")).unwrap();
    let again = interact(ixn.pre(), 2, ixn.ked["p"].as_str().unwrap(), vec![]).unwrap();
    assert_eq!(again, ixn);
    assert_eq!(
        receipt(ixn.pre(), 2, ixn.said()).unwrap().text(),
        s(&v, "rct")
    );

    let dip = Inception {
        delegator: Some("EAdHxtdjCQUM-TVO8CgJAKb8ykXsFe4u9epTUQFCL7Yd".into()),
        ..Inception::single(&key1, &s(&v, "next1"))
    };
    let dip = incept(&dip).unwrap();
    assert_eq!(dip.text(), s(&v, "dip"));

    let drt = Event::parse(&s(&v, "drt")).unwrap();
    let terms = Rotation {
        pre: dip.pre().to_string(),
        sn: 4,
        prior: drt.ked["p"].as_str().unwrap().to_string(),
        keys: vec![drt.ked["k"][0].as_str().unwrap().to_string()],
        next: vec![key_digest(&key2)],
        delegated: true,
        config: vec![],
        ..terms
    };
    assert_eq!(rotate(&terms).unwrap(), drt);
}

#[test]
fn a_signature_matches_and_verifies() {
    let v = vectors();
    let signer = Signer::from_seed(&seed(&v, "seed0"), true);
    let icp = s(&v, "icp_self_addressing");
    let signature = signer.sign_indexed(icp.as_bytes(), 0);
    assert_eq!(
        signature.encode().unwrap(),
        s(&v, "signature0_over_icp_self_addressing")
    );
    let (parsed, used) =
        IndexedSignature::parse(&s(&v, "signature0_over_icp_self_addressing")).unwrap();
    assert_eq!((parsed.index, parsed.ondex, used), (0, Some(0), 88));
    assert!(verify(&s(&v, "key0"), icp.as_bytes(), &parsed.raw).unwrap());
    assert!(!verify(&s(&v, "key0"), b"another message", &parsed.raw).unwrap());
}

#[test]
fn an_event_whose_bytes_changed_is_refused() {
    let v = vectors();
    let changed = s(&v, "icp_basic").replace("\"bt\":\"0\"", "\"bt\":\"1\"");
    assert!(Event::parse(&changed).is_err());
    // The same fields with a space added are not the bytes the digest covers.
    let spaced = s(&v, "icp_basic").replace("\"s\":\"0\"", "\"s\": \"0\"");
    assert!(Event::parse(&spaced).is_err());
}
