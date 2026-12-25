//! The other side of openkeri-tsp's exchange with `tsp_sdk`, the reference implementation of
//! the Trust Spanning Protocol (OpenWallet Foundation Labs).
//!
//! This file is not built in this repository. CI copies it into a checkout of `tsp_sdk` at a
//! pinned commit, as one of that crate's examples, and runs it there with that crate's own
//! lock file (`.github/workflows/ci.yml`, job `tsp`):
//!
//! ```text
//! cargo run --locked -p tsp_sdk --example openkeri_exchange -- make THEIRS.json
//! cargo run --locked -p tsp_sdk --example openkeri_exchange -- check THEIRS.json OURS.json ANSWERS.json
//! ```
//!
//! `make` writes `did:peer:4` identifiers with their private keys, messages from the first
//! to the second, each made by `tsp_sdk`, and two invites to a relationship from its store.
//! `check` reads what openkeri-tsp made: the messages from the second to the first, its
//! accept of one invite and its decline of the other, messages under the relationship, and
//! an invite of its own. It stops unless `tsp_sdk` takes each as it should, and writes its
//! answers: the accept of that invite, an application message and the end of the first
//! relationship. The keys are published test keys.
//!
//! The parties: Alice, Carol and Erin are `tsp_sdk`'s, and Bob, Dave and Frank are
//! openkeri-tsp's. Alice invites Bob, who accepts; Dave invites Carol, who accepts; Erin
//! invites Frank, who declines.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::{json, Value};
use tsp_sdk::cesr::CryptoType;
use tsp_sdk::definitions::{Payload, RelationshipStatus, VerifiedVid};
use tsp_sdk::vid::OwnedVid;
use tsp_sdk::{ReceivedTspMessage, SecureStore};

/// The two parties: the same on every run, since each is made from its seed.
fn party(n: u8) -> OwnedVid {
    let mut seed = [0_u8; 32];
    seed[0] = 0xB0 | n;
    OwnedVid::new_did_peer_from_seed("tsp://".parse().unwrap(), seed)
}

fn described(vid: &OwnedVid) -> Value {
    let mut value = serde_json::to_value(vid).expect("a party in JSON");
    value["idLongForm"] = json!(tsp_sdk::vid::introduction_identifier(vid.vid()));
    value
}

fn b64(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

fn unb64(value: &Value) -> Vec<u8> {
    Base64UrlUnpadded::decode_vec(value.as_str().expect("Base64 text")).expect("Base64")
}

/// A store that holds `ours` with its private keys and knows `theirs` by its public ones.
fn store(ours: &OwnedVid, theirs: &OwnedVid) -> SecureStore {
    let store = SecureStore::new();
    store.add_private_vid(ours.clone(), None).expect("our identifier in the store");
    store
        .add_verified_vid(theirs.vid().clone(), None)
        .expect("their identifier in the store");
    store
}

/// An invite from `ours` to `theirs` out of a new store, and its digest.
fn invite(ours: &OwnedVid, theirs: &OwnedVid) -> Value {
    let store = store(ours, theirs);
    let (_, message) = store
        .make_relationship_request(ours.identifier(), theirs.identifier(), None)
        .expect("an invite");
    let status = store
        .relation_status_for_vid_pair(ours.identifier(), theirs.identifier())
        .expect("the state of the pair");
    let RelationshipStatus::Unidirectional { invite_digest } = status else {
        panic!("after its invite tsp_sdk holds the pair as {status}");
    };
    json!({"message": b64(&message), "digest": b64(&invite_digest)})
}

/// The store `invite` made, as it stood after the invite: the digest is all it kept.
fn store_after_invite(ours: &OwnedVid, theirs: &OwnedVid, invite: &Value) -> SecureStore {
    let store = store(ours, theirs);
    let invite_digest: [u8; 32] = unb64(&invite["digest"]).try_into().expect("32 bytes");
    store
        .set_relation_and_status_for_vid(
            theirs.identifier(),
            RelationshipStatus::Unidirectional { invite_digest },
            ours.identifier(),
        )
        .expect("the state of the pair");
    store
}

fn make(path: &str) {
    let (alice, bob) = (party(1), party(2));
    let sealed = |crypto: CryptoType, n: u8, body: &[u8]| {
        tsp_sdk::crypto::seal_reproducibly(
            &alice,
            &bob,
            Payload::Content(body),
            None,
            crypto,
            [n; 32],
            None,
        )
        .expect("a sealed message")
    };
    let bodies: [&[u8]; 4] = [
        b"tsp_sdk to openkeri under HPKE",
        b"tsp_sdk to openkeri in a sealed box",
        b"tsp_sdk to openkeri, signed only",
        b"",
    ];
    let messages = [
        ("hpke", sealed(CryptoType::HpkeBase, 1, bodies[0])),
        ("sealed box", sealed(CryptoType::SealedBox, 2, bodies[1])),
        (
            "signed",
            tsp_sdk::crypto::sign(&alice, Some(&bob), bodies[2]).expect("a signed message"),
        ),
        ("hpke", sealed(CryptoType::HpkeBase, 3, bodies[3])),
    ];
    let messages: Vec<Value> = messages
        .iter()
        .zip(bodies)
        .map(|((how, message), body)| json!({"how": how, "body": b64(body), "message": b64(message)}))
        .collect();
    let file = json!({
        "made_by": "tsp_sdk",
        "alice": described(&alice),
        "bob": described(&bob),
        "carol": described(&party(3)),
        "dave": described(&party(4)),
        "erin": described(&party(5)),
        "frank": described(&party(6)),
        "messages": messages,
        "invite_to_bob": invite(&alice, &bob),
        "invite_to_frank": invite(&party(5), &party(6)),
    });
    std::fs::write(path, serde_json::to_string_pretty(&file).unwrap()).expect("the file written");
    println!("tsp_sdk wrote {path}: two identifiers and {} messages", messages.len());
}

fn read(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).expect("the file")).expect("JSON")
}

fn check(theirs: &str, path: &str, answers: &str) {
    let (alice, bob) = (party(1), party(2));
    let made = read(theirs);
    let file = read(path);
    let messages = file["messages"].as_array().expect("messages");
    assert!(messages.len() >= 5, "the file has {} messages", messages.len());
    for entry in messages {
        let how = entry["how"].as_str().expect("how");
        let body = Base64UrlUnpadded::decode_vec(entry["body"].as_str().unwrap()).unwrap();
        let mut message =
            Base64UrlUnpadded::decode_vec(entry["message"].as_str().unwrap()).unwrap();
        match how {
            "hpke" | "sealed box" => {
                // From Bob to Alice: Alice opens it, with Bob's keys to verify it.
                let (payload, crypto, _signature) =
                    tsp_sdk::crypto::open(&alice, &bob, &mut message)
                        .unwrap_or_else(|e| panic!("tsp_sdk does not open the {how} message: {e}"));
                let Payload::Content(read) = payload else {
                    panic!("the {how} message is not an application message to tsp_sdk");
                };
                assert_eq!(&read[..], &body[..], "{how}");
                let expected = if how == "hpke" {
                    matches!(crypto, CryptoType::HpkeBase)
                } else {
                    matches!(crypto, CryptoType::SealedBox)
                };
                assert!(expected, "tsp_sdk read another cipher than {how}");
            }
            "signed" | "signed, to no one" => {
                let (read, _kind) = tsp_sdk::crypto::verify(&bob, &mut message)
                    .unwrap_or_else(|e| panic!("tsp_sdk does not verify the {how} message: {e}"));
                assert_eq!(&read[..], &body[..], "{how}");
            }
            other => panic!("the file has a message of a kind this check does not know: {other}"),
        }
        println!("tsp_sdk read openkeri's message: {how}, {} bytes", body.len());
    }
    println!("tsp_sdk read {path}: {} messages", messages.len());

    // Bob accepted Alice's invite: the accept names its digest, and the two are related.
    let relationship = &file["relationship"];
    let alice_store = store_after_invite(&alice, &bob, &made["invite_to_bob"]);
    let mut accept = unb64(&relationship["accept"]);
    match alice_store.open_message(&mut accept).expect("openkeri's accept") {
        ReceivedTspMessage::AcceptRelationship { thread_id, .. } => {
            assert_eq!(thread_id.to_vec(), unb64(&made["invite_to_bob"]["digest"]));
        }
        _ => panic!("openkeri's accept is not an accept to tsp_sdk"),
    }
    let status = alice_store
        .relation_status_for_vid_pair(alice.identifier(), bob.identifier())
        .expect("the state of the pair");
    assert!(
        matches!(status, RelationshipStatus::Bidirectional { .. }),
        "after openkeri's accept tsp_sdk holds the pair as {status}"
    );
    println!("tsp_sdk took openkeri's accept: Alice and Bob are {status}");

    // Under the relationship its store takes Bob's application message and his padding.
    let mut message = unb64(&relationship["message"]);
    match alice_store.open_message(&mut message).expect("openkeri's message") {
        ReceivedTspMessage::GenericMessage { message, .. } => {
            assert_eq!(message.to_vec(), unb64(&relationship["body"]));
        }
        _ => panic!("openkeri's application message is not one to tsp_sdk"),
    }
    let mut padding = unb64(&relationship["padding"]);
    match alice_store.open_message(&mut padding).expect("openkeri's padding") {
        ReceivedTspMessage::PaddingMessage { .. } => {}
        _ => panic!("openkeri's padding message is not one to tsp_sdk"),
    }
    println!("tsp_sdk took openkeri's application message and its padding message");

    // Frank declined Erin's invite: they are unrelated again.
    let (erin, frank) = (party(5), party(6));
    let erin_store = store_after_invite(&erin, &frank, &made["invite_to_frank"]);
    let mut decline = unb64(&relationship["decline"]);
    match erin_store.open_message(&mut decline).expect("openkeri's decline") {
        ReceivedTspMessage::CancelRelationship { reply_expected, .. } => {
            assert!(!reply_expected, "a declined invite needs no answer");
        }
        _ => panic!("openkeri's decline is not a decline to tsp_sdk"),
    }
    let status = erin_store
        .relation_status_for_vid_pair(erin.identifier(), frank.identifier())
        .expect("the state of the pair");
    assert!(matches!(status, RelationshipStatus::Unrelated), "{status}");
    println!("tsp_sdk took openkeri's decline: Erin and Frank are {status}");

    // Dave invites Carol, whose store has not seen him: his invite names him by the long form
    // of his identifier. tsp_sdk resolves it, verifies the invite's digest and accepts.
    let (carol, dave) = (party(3), party(4));
    let carol_store = SecureStore::new();
    carol_store.add_private_vid(carol.clone(), None).expect("our identifier in the store");
    let mut invite = unb64(&relationship["invite"]);
    let thread_id = match carol_store.open_message(&mut invite).expect("openkeri's invite") {
        ReceivedTspMessage::RequestRelationship { thread_id, .. } => thread_id,
        _ => panic!("openkeri's invite is not an invite to tsp_sdk"),
    };
    assert_eq!(thread_id.to_vec(), unb64(&relationship["invite_digest"]));
    let (_, accept) = carol_store
        .make_relationship_accept(carol.identifier(), dave.identifier(), thread_id, None)
        .expect("tsp_sdk's accept");
    println!("tsp_sdk took openkeri's invite and accepted it");

    // Its answers: that accept, a message from Alice to Bob, and the end of their relationship.
    let body = b"tsp_sdk to openkeri, in a relationship";
    let (_, message) = alice_store
        .seal_message(alice.identifier(), bob.identifier(), body)
        .expect("a message under the relationship");
    let (_, cancel) = alice_store
        .make_relationship_cancel(alice.identifier(), bob.identifier())
        .expect("the end of the relationship");
    let file = json!({
        "made_by": "tsp_sdk",
        "accept": b64(&accept),
        "message": b64(&message),
        "body": b64(body),
        "cancel": b64(&cancel),
    });
    std::fs::write(answers, serde_json::to_string_pretty(&file).unwrap())
        .expect("the answers written");
    println!("tsp_sdk wrote {answers}: an accept, a message and a decline");
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[1..] {
        ["make", path] => make(path),
        ["check", theirs, ours, answers] => check(theirs, ours, answers),
        _ => {
            eprintln!("usage: openkeri_exchange make THEIRS | check THEIRS OURS ANSWERS");
            std::process::exit(2);
        }
    }
}
