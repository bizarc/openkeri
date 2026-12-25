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
//!
//! Nested and routed messages go both ways too:
//!
//! - Inside Alice's relationship with Bob, Bob invites a nested relationship from Olga, his
//!   new identifier. `tsp_sdk` accepts from a new identifier of its own and sends a message
//!   of the nested relationship.
//! - Gina (`tsp_sdk`) invites a nested relationship inside hers with Hank (openkeri-tsp),
//!   who accepts from Pat and sends a message of it.
//! - Ivan (`tsp_sdk`) sends a message to Kim (`tsp_sdk`) through Judy (openkeri-tsp), who is
//!   the intermediary and sends it on.
//! - Lena (openkeri-tsp) sends a message to Nick (openkeri-tsp) through Mallory (`tsp_sdk`),
//!   who is the intermediary and sends it on.
//!
//! The relationships of these four with their neighbours are set in each store and not
//! formed by messages: forming one is what the first part exchanges.

use base64ct::{Base64UrlUnpadded, Encoding};
use serde_json::{json, Value};
use tsp_sdk::cesr::CryptoType;
use tsp_sdk::definitions::{
    Payload, PendingNestedRelationship, ReceivedRelationshipDelivery, RelationshipStatus,
    VerifiedVid,
};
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

/// A relationship between `ours` and `theirs` that stands both ways, set in `store` and not
/// formed by messages. openkeri-tsp sets the same two digests on its side.
fn related(
    store: &SecureStore,
    ours: &OwnedVid,
    theirs: &OwnedVid,
    pending: Vec<PendingNestedRelationship>,
) {
    let status = RelationshipStatus::Bidirectional {
        invite_digest: [0x11; 32],
        reply_digest: [0x22; 32],
        outstanding_nested_requests: pending,
    };
    store
        .set_relation_and_status_for_vid(theirs.identifier(), status, ours.identifier())
        .expect("the state of the pair");
}

/// A store that holds `ours` and knows each of `theirs`, related both ways to each.
fn neighbours(ours: &OwnedVid, theirs: &[&OwnedVid]) -> SecureStore {
    let store = SecureStore::new();
    store.add_private_vid(ours.clone(), None).expect("our identifier in the store");
    for vid in theirs {
        store
            .add_verified_vid(vid.vid().clone(), None)
            .expect("their identifier in the store");
        related(&store, ours, vid, vec![]);
    }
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
    // Gina invites a nested relationship inside hers with Hank, from an identifier her store
    // makes for it. The file has that identifier with its keys, for `check` to take it up.
    let (gina, hank) = (party(7), party(8));
    let gina_store = neighbours(&gina, &[&hank]);
    let ((_, nested_invite), nested_vid) = gina_store
        .make_nested_relationship_request(gina.identifier(), hank.identifier())
        .expect("a nested invite");
    let status = gina_store
        .relation_status_for_vid_pair(gina.identifier(), hank.identifier())
        .expect("the state of the pair");
    let RelationshipStatus::Bidirectional { outstanding_nested_requests, .. } = status else {
        panic!("after its nested invite tsp_sdk holds the pair as {status}");
    };
    let [waits] = &outstanding_nested_requests[..] else {
        panic!("one nested invite waits, and tsp_sdk holds {}", outstanding_nested_requests.len());
    };
    assert_eq!(waits.local_nested_vid, nested_vid.identifier());

    // Ivan sends to Kim through Judy: his route to Kim is Judy and then Kim, the identifier
    // Judy knows Kim by.
    let (ivan, judy, kim) = (party(9), party(10), party(11));
    let ivan_store = neighbours(&ivan, &[&judy, &kim]);
    ivan_store
        .set_route_for_vid(kim.identifier(), [judy.identifier(), kim.identifier()])
        .expect("a route");
    let routed_body = b"tsp_sdk to tsp_sdk, through openkeri";
    let (_, routed) = ivan_store
        .seal_message(ivan.identifier(), kim.identifier(), routed_body)
        .expect("a routed message");

    let file = json!({
        "made_by": "tsp_sdk",
        "gina": described(&gina),
        "hank": described(&hank),
        "ivan": described(&ivan),
        "judy": described(&judy),
        "kim": described(&kim),
        "lena": described(&party(12)),
        "mallory": described(&party(13)),
        "nick": described(&party(14)),
        "olga": described(&party(15)),
        "pat": described(&party(0)),
        "nested": {
            "invite": b64(&nested_invite),
            "digest": b64(&waits.thread_id),
            "new": serde_json::to_value(&nested_vid).expect("an identifier in JSON"),
        },
        "routed": {"message": b64(&routed), "body": b64(routed_body)},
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
    let mut control = unb64(&relationship["control"]);
    match alice_store.open_message(&mut control).expect("openkeri's control message") {
        ReceivedTspMessage::ControlMessage { message, .. } => {
            assert_eq!(message.to_vec(), unb64(&relationship["control_body"]));
        }
        _ => panic!("openkeri's generic control message is not one to tsp_sdk"),
    }
    println!("tsp_sdk took openkeri's application message, its padding message and its generic control message");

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

    // Inside Alice's relationship with Bob, Bob invites a nested relationship from Olga.
    // tsp_sdk verifies Olga from the invite, accepts from a new identifier of its own, and
    // sends a message of the nested relationship.
    let nested = &file["nested"];
    let mut invite = unb64(&nested["invite"]);
    let (thread_id, olga) = match alice_store.open_message(&mut invite).expect("openkeri's nested invite") {
        ReceivedTspMessage::RequestRelationship {
            thread_id,
            delivery: ReceivedRelationshipDelivery::Nested { nested_vid },
            ..
        } => (thread_id, nested_vid),
        _ => panic!("openkeri's nested invite is not one to tsp_sdk"),
    };
    assert_eq!(thread_id.to_vec(), unb64(&nested["invite_digest"]));
    assert_eq!(olga, party(15).identifier());
    let ((_, nested_accept), alice_new) = alice_store
        .make_nested_relationship_accept(alice.identifier(), &olga, thread_id)
        .expect("tsp_sdk's nested accept");
    let nested_body = b"tsp_sdk to openkeri, in a nested relationship";
    let (_, nested_message) = alice_store
        .seal_message(alice_new.identifier(), &olga, nested_body)
        .expect("a message of the nested relationship");
    println!("tsp_sdk took openkeri's nested invite and accepted it");

    // Gina's nested invite to Hank: his accept comes from Pat, and then a message from Pat.
    let (gina, hank) = (party(7), party(8));
    // Read from text: the keys of an identifier are read as borrowed strings.
    let gina_new: OwnedVid = serde_json::from_str(&made["nested"]["new"].to_string())
        .expect("the identifier of the invite");
    let thread_id: [u8; 32] = unb64(&made["nested"]["digest"]).try_into().expect("32 bytes");
    let gina_store = store(&gina, &hank);
    gina_store.add_private_vid(gina_new.clone(), None).expect("our identifier in the store");
    gina_store
        .set_parent_for_vid(gina_new.identifier(), Some(gina.identifier()))
        .expect("the outer identifier");
    let waits = PendingNestedRelationship {
        thread_id,
        local_nested_vid: gina_new.identifier().to_string(),
    };
    related(&gina_store, &gina, &hank, vec![waits]);
    let mut answer = unb64(&nested["accept"]);
    match gina_store.open_message(&mut answer).expect("openkeri's nested accept") {
        ReceivedTspMessage::AcceptRelationship {
            thread_id: answered,
            delivery: ReceivedRelationshipDelivery::Nested { nested_vid },
            ..
        } => {
            assert_eq!(answered, thread_id);
            assert_eq!(nested_vid, party(0).identifier());
        }
        _ => panic!("openkeri's nested accept is not one to tsp_sdk"),
    }
    let mut message = unb64(&nested["message"]);
    match gina_store.open_message(&mut message).expect("openkeri's nested message") {
        ReceivedTspMessage::GenericMessage { sender, message, .. } => {
            assert_eq!(sender, party(0).identifier());
            assert_eq!(message.to_vec(), unb64(&nested["body"]));
        }
        _ => panic!("openkeri's nested message is not an application message to tsp_sdk"),
    }
    println!("tsp_sdk took openkeri's nested accept and a message of the nested relationship");

    // Judy sent Ivan's message on: Kim gets it from her as a nested message, and it is Ivan's.
    let (ivan, judy, kim) = (party(9), party(10), party(11));
    let kim_store = neighbours(&kim, &[&judy, &ivan]);
    let mut sent_on = unb64(&file["routed"]["sent_on"]);
    match kim_store.open_message(&mut sent_on).expect("what openkeri sent on") {
        ReceivedTspMessage::GenericMessage { sender, message, .. } => {
            assert_eq!(sender, ivan.identifier());
            assert_eq!(message.to_vec(), unb64(&made["routed"]["body"]));
        }
        _ => panic!("what openkeri sent on is not an application message to tsp_sdk"),
    }
    println!("tsp_sdk took its own routed message from openkeri, the intermediary");

    // Lena's message to Nick comes to Mallory, who sends it on.
    let (lena, mallory, nick) = (party(12), party(13), party(14));
    let mallory_store = neighbours(&mallory, &[&lena, &nick]);
    let mut routed = unb64(&file["routed"]["message"]);
    let (next_hop, route, inner) = match mallory_store.open_message(&mut routed).expect("openkeri's routed message") {
        ReceivedTspMessage::ForwardRequest { next_hop, route, opaque_payload, .. } => {
            (next_hop, route, opaque_payload)
        }
        _ => panic!("openkeri's routed message is not one to send on to tsp_sdk"),
    };
    assert_eq!(next_hop, nick.identifier());
    assert!(route.is_empty(), "the next hop is the last");
    let (_, routed_on) = mallory_store
        .forward_routed_message(&next_hop, route.iter().map(|hop| hop.as_ref()).collect(), &inner)
        .expect("tsp_sdk sends it on");
    println!("tsp_sdk took openkeri's routed message and sent it on");

    // Its answers: that accept, a message from Alice to Bob, and the end of their relationship.
    let body = b"tsp_sdk to openkeri, in a relationship";
    let (_, message) = alice_store
        .seal_message(alice.identifier(), bob.identifier(), body)
        .expect("a message under the relationship");
    let control_body = b"tsp_sdk to openkeri, a generic control message";
    let (_, control) = alice_store
        .seal_control_message(alice.identifier(), bob.identifier(), control_body, Default::default())
        .expect("a generic control message under the relationship");
    let (_, cancel) = alice_store
        .make_relationship_cancel(alice.identifier(), bob.identifier())
        .expect("the end of the relationship");
    let file = json!({
        "made_by": "tsp_sdk",
        "accept": b64(&accept),
        "message": b64(&message),
        "body": b64(body),
        "control": b64(&control),
        "control_body": b64(control_body),
        "cancel": b64(&cancel),
        "nested_accept": b64(&nested_accept),
        "nested_message": b64(&nested_message),
        "nested_body": b64(nested_body),
        "routed_on": b64(&routed_on),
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
