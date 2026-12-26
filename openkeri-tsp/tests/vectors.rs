//! The test vectors of the protocol's Appendix A, as its reference implementation publishes
//! them (`tests/data/README.md`): each identifier and each message is read, and each direct
//! message is made again from the same keys, byte for byte.

use openkeri::cesr;
use openkeri::keys::Signer;
use openkeri_tsp::{
    accept, decline, invite, nest, peer, refer, route, seal, sign, Introduction, Keys, Kind,
    Message, Receiver, Sender, Suite, Vid,
};
use serde_json::Value;

fn vectors() -> Value {
    serde_json::from_str(include_str!("data/tsp_sdk-vectors.json")).unwrap()
}

/// 32 bytes from the unpadded Base64 the file writes them in.
fn bytes32(value: &Value) -> [u8; 32] {
    let text = value.as_str().unwrap();
    assert_eq!(text.len(), 43, "{text}");
    cesr::b64_decode(&format!("{text}A")).unwrap()[..32]
        .try_into()
        .unwrap()
}

struct Party {
    keys: Keys,
    signer: Signer,
    private: String,
}

fn party(vids: &Value, name: &str) -> Party {
    let vid = &vids[name];
    Party {
        keys: peer::resolve(vid["idLongForm"].as_str().unwrap()).unwrap(),
        signer: Signer::from_seed(&bytes32(&vid["sigkey"]), true),
        private: cesr::encode("O", &bytes32(&vid["enckey"])).unwrap(),
    }
}

fn classical(vid: &Value) -> bool {
    vid["sigKeyType"] == "Ed25519" && vid["encKeyType"] == "X25519"
}

#[test]
fn each_identifier_resolves_to_its_keys_and_is_made_again() {
    let file = vectors();
    let mut read = 0;
    for (name, vid) in file["vids"].as_object().unwrap() {
        let long = vid["idLongForm"].as_str().unwrap();
        if !classical(vid) {
            // With the experiment built these resolve: tests/pq.rs reads them.
            if cfg!(all(openkeri_unstable, feature = "pq")) {
                continue;
            }
            let refused = peer::resolve(long).unwrap_err().0;
            assert!(
                refused.contains("is not an Ed25519 key"),
                "{name}: {refused}"
            );
            continue;
        }
        let keys = peer::resolve(long).unwrap();
        assert_eq!(keys.vid.as_str(), vid["id"].as_str().unwrap(), "{name}");
        assert_eq!(peer::short_form(long).unwrap(), keys.vid);
        let signing = cesr::encode("D", &bytes32(&vid["publicSigkey"])).unwrap();
        let encryption = cesr::encode("C", &bytes32(&vid["publicEnckey"])).unwrap();
        assert_eq!(keys.signing, std::slice::from_ref(&signing), "{name}");
        assert_eq!(
            keys.encryption.as_deref(),
            Some(encryption.as_str()),
            "{name}"
        );

        // The private halves in the file are the halves of these keys.
        let party = party(&file["vids"], name);
        assert_eq!(party.signer.public_key(), signing, "{name}");

        // The same keys and endpoint give the same identifier, document and all.
        let endpoint = vid["transport"].as_str().unwrap();
        // The address this crate reads from the document is the one the file gives.
        assert_eq!(peer::endpoint(long).unwrap(), endpoint, "{name}");
        assert_eq!(
            peer::long_form(&signing, &encryption, endpoint).unwrap(),
            long
        );
        read += 1;
    }
    assert_eq!(read, 7);
}

/// What a vector's message holds, by the file's own account of it.
fn expected_kind(vector: &Value) -> Kind {
    match vector["layout"][1].as_str().unwrap() {
        "XSCS" => Kind::Application,
        "XHOP" => Kind::Hop,
        "XRFI" => Kind::Invite,
        "XRFA" => Kind::Accept,
        "XRFD" => Kind::Decline,
        other => panic!("{other}"),
    }
}

fn suite(vector: &Value) -> Option<Suite> {
    match vector["expect"]["crypto"].as_str().unwrap() {
        "HpkeBase" => Some(Suite::Hpke),
        "SealedBox" => Some(Suite::SealedBox),
        "Plaintext" => None,
        other => panic!("{other}"),
    }
}

#[test]
fn each_message_verifies_and_opens_to_the_payload_the_file_gives() {
    let file = vectors();
    let mut opened = 0;
    for vector in file["vectors"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let text = vector["message"].as_str().unwrap();
        if vector["expect"]["signature"] == "MlDsa65" {
            // The post-quantum vector: its signature is under a code this crate does not read
            // unless the experiment is built, and then tests/pq.rs reads it.
            if cfg!(all(openkeri_unstable, feature = "pq")) {
                continue;
            }
            let refused = Message::parse_text(text).err().unwrap().0;
            assert!(refused.contains("indexed signature code"), "{refused}");
            continue;
        }
        let sender = party(&file["vids"], vector["sender"].as_str().unwrap());
        let receiver = party(&file["vids"], vector["receiver"].as_str().unwrap());

        let message = Message::parse_text(text).unwrap();
        assert_eq!(message.sender(), &sender.keys.vid, "{name}");
        assert_eq!(message.receiver(), Some(&receiver.keys.vid), "{name}");
        assert_eq!(message.suite(), suite(vector), "{name}");
        // The binary form is the same message.
        let binary = cesr::to_binary(text).unwrap();
        assert_eq!(Message::parse(&binary).unwrap().sender(), message.sender());

        let to = Receiver {
            keys: &receiver.keys,
            private: &receiver.private,
        };
        let payload = message.open(&sender.keys, Some(&to)).unwrap();
        assert_eq!(
            payload.text(),
            vector["payload_plaintext"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(payload.kind, expected_kind(vector), "{name}");
        assert_eq!(payload.signed_by, [0], "{name}");
        assert_eq!(payload.suite, suite(vector), "{name}");

        match vector["expect"]["payload"]["content"].as_str() {
            Some(content) => {
                assert_eq!(
                    &payload.application().unwrap()[..],
                    content.as_bytes(),
                    "{name}"
                );
            }
            None => {
                let refused = payload.application().err().unwrap().0;
                assert!(
                    refused.contains("is not the application's"),
                    "{name}: {refused}"
                );
                assert!(refused.contains(&payload.kind.code()), "{name}: {refused}");
            }
        }

        // No one else opens it, and it is no one else's.
        if message.suite().is_some() {
            let other = Receiver {
                keys: &receiver.keys,
                private: &sender.private,
            };
            assert!(message.open(&sender.keys, Some(&other)).is_err(), "{name}");
            assert!(message.open(&sender.keys, None).is_err(), "{name}");
        }
        assert!(message.open(&receiver.keys, Some(&to)).is_err(), "{name}");
        opened += 1;
    }
    assert_eq!(opened, 10);
}

#[test]
fn each_direct_message_is_made_again_byte_for_byte() {
    let file = vectors();
    let mut made = 0;
    for vector in file["vectors"].as_array().unwrap() {
        let Some(content) = vector["expect"]["payload"]["content"].as_str() else {
            continue;
        };
        if vector["expect"]["signature"] != "Ed25519" {
            continue;
        }
        let name = vector["name"].as_str().unwrap();
        let alice = party(&file["vids"], vector["sender"].as_str().unwrap());
        let bob = party(&file["vids"], vector["receiver"].as_str().unwrap());
        let signers = [(0, &alice.signer)];
        let sender = Sender {
            keys: &alice.keys,
            signers: &signers,
        };
        let message = match suite(vector) {
            // The 32 bytes the cipher's one-time key is made from: the keying material of
            // HPKE's encapsulation, and the sealed box's one-time private key.
            Some(Suite::Hpke) => {
                let once = bytes32(&vector["ephemeral"]["ikmE"]);
                seal(
                    &sender,
                    &bob.keys,
                    content.as_bytes(),
                    0,
                    Suite::Hpke,
                    &once,
                )
            }
            Some(Suite::SealedBox) => {
                let once = bytes32(&vector["ephemeral"]["secret"]);
                seal(
                    &sender,
                    &bob.keys,
                    content.as_bytes(),
                    0,
                    Suite::SealedBox,
                    &once,
                )
            }
            None => sign(&sender, Some(&bob.keys.vid), content.as_bytes(), 0),
        }
        .unwrap();
        assert_eq!(
            cesr::to_text(&message).unwrap(),
            vector["message"].as_str().unwrap(),
            "{name}"
        );
        made += 1;
    }
    assert_eq!(made, 3);
}

/// 16 bytes from the unpadded Base64 the file writes a nonce in.
fn bytes16(value: &Value) -> [u8; 16] {
    let text = value.as_str().unwrap();
    assert_eq!(text.len(), 22, "{text}");
    cesr::b64_decode(&format!("{text}AA")).unwrap()[..16]
        .try_into()
        .unwrap()
}

/// A digest as a message writes it, from the 32 bytes the file gives and the cipher.
fn digest_text(value: &Value, suite: Suite) -> String {
    let code = match suite {
        Suite::Hpke => "I",
        Suite::SealedBox => "F",
    };
    cesr::encode(code, &bytes32(value)).unwrap()
}

#[test]
fn each_relationship_message_is_made_again_byte_for_byte_and_its_fields_are_read() {
    let file = vectors();
    let mut made = 0;
    for vector in file["vectors"].as_array().unwrap() {
        let name = vector["name"].as_str().unwrap();
        let kind = expected_kind(vector);
        if !matches!(kind, Kind::Invite | Kind::Accept | Kind::Decline) {
            continue;
        }
        let from = party(&file["vids"], vector["sender"].as_str().unwrap());
        let to = party(&file["vids"], vector["receiver"].as_str().unwrap());
        let signers = [(0, &from.signer)];
        let sender = Sender {
            keys: &from.keys,
            signers: &signers,
        };
        let suite = suite(vector).unwrap();
        let once = match suite {
            Suite::Hpke => bytes32(&vector["ephemeral"]["ikmE"]),
            Suite::SealedBox => bytes32(&vector["ephemeral"]["secret"]),
        };
        let expect = &vector["expect"]["payload"];
        let receiver = Receiver {
            keys: &to.keys,
            private: &to.private,
        };
        let read = Message::parse_text(vector["message"].as_str().unwrap()).unwrap();
        let payload = read.open(&from.keys, Some(&receiver)).unwrap();

        let message = match kind {
            Kind::Invite => {
                let expect = &expect["request_relationship"];
                let nonce = bytes16(&vector["nonce"]);
                let digest = digest_text(&expect["thread_id"], suite);
                let fields = payload.invite().unwrap();
                assert_eq!(fields.digest, digest, "{name}");
                assert_eq!(fields.nonce, nonce, "{name}");
                assert!(fields.reply_path.is_empty(), "{name}");
                let (message, made) = if expect["referral"].is_null() {
                    assert!(fields.referral.is_none(), "{name}");
                    invite(&sender, &to.keys, &nonce, 0, suite, &once).unwrap()
                } else {
                    // The new identifier signs too, and the referral writes its long form.
                    let new = party(&file["vids"], "alice_referred");
                    let written = Vid::new(expect["referral"]["new_vid"].as_str().unwrap());
                    let written = written.unwrap();
                    let referral = fields.referral.unwrap();
                    assert_eq!(referral.vid, written, "{name}");
                    assert_eq!(referral.identifier().unwrap(), new.keys.vid, "{name}");
                    assert_eq!(referral.verify(&new.keys).unwrap(), [0], "{name}");
                    // It is the new identifier's signature and no one else's.
                    assert!(referral.verify(&from.keys).is_err(), "{name}");
                    let signers = [(0, &new.signer)];
                    let new = Sender {
                        keys: &new.keys,
                        signers: &signers,
                    };
                    let new = Introduction {
                        signer: &new,
                        written: &written,
                    };
                    refer(&sender, &new, &to.keys, &nonce, 0, suite, &once).unwrap()
                };
                assert_eq!(made, digest, "{name}");
                message
            }
            Kind::Accept => {
                let expect = &expect["accept_relationship"];
                let digest = digest_text(&expect["thread_id"], suite);
                let reply = digest_text(&expect["reply_thread_id"], suite);
                let fields = payload.accept().unwrap();
                assert_eq!((&fields.digest, &fields.reply_digest), (&digest, &reply));
                let (message, made) = accept(&sender, &to.keys, &digest, 0, suite, &once).unwrap();
                assert_eq!(made, reply, "{name}");
                message
            }
            _ => {
                let digest = digest_text(&expect["cancel_relationship"]["thread_id"], suite);
                assert_eq!(payload.decline().unwrap().digest, digest, "{name}");
                decline(&sender, &to.keys, &digest, 0, suite, &once).unwrap()
            }
        };
        assert_eq!(
            cesr::to_text(&message).unwrap(),
            vector["message"].as_str().unwrap(),
            "{name}"
        );
        // A payload of one type is not read as another.
        assert!(payload.application().is_err(), "{name}");
        assert!(payload.padding().is_err(), "{name}");
        made += 1;
    }
    assert_eq!(made, 5);
}

/// The keying material of the inner message of each of the two vectors, which the file does
/// not give: it has the outer message's alone. These are the first 32 bytes of the generator's
/// random source for the inner message (`tests/data/README.md` has the command). The test
/// below holds each to the message itself: the message made from it is the file's, byte for
/// byte.
const INNER_IKM: [(&str, &str); 2] = [
    (
        "nested-direct",
        "68OuRJXTMoFrOka2mWv_hHG6jaPrC8-5xYYQiP4x2qQ",
    ),
    ("routed", "u2fih8gMxJcod0M0aAteiApWeR547SXwyJFNTBnacQ8"),
];

#[test]
fn the_nested_and_the_routed_message_are_made_again_byte_for_byte_and_read() {
    let file = vectors();
    let vids = &file["vids"];
    let (inner_from, inner_to) = (party(vids, "nested_alice"), party(vids, "nested_bob"));
    for (name, ikm) in INNER_IKM {
        let vectors = file["vectors"].as_array().unwrap();
        let vector = vectors.iter().find(|v| v["name"] == name).unwrap();
        let kind = if name == "routed" { "routed" } else { "nested" };
        let expect = &vector["expect"]["payload"][kind];
        let content = expect["inner_content"].as_str().unwrap();
        assert_eq!(expect["inner_sender"], inner_from.keys.vid.as_str());
        assert_eq!(expect["inner_receiver"], inner_to.keys.vid.as_str());
        let hops: Vec<Vid> = expect["hops"]
            .as_array()
            .map(|hops| {
                hops.iter()
                    .map(|h| Vid::new(h.as_str().unwrap()).unwrap())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(hops.len(), if name == "routed" { 2 } else { 0 });

        // The inner message, from its sender's keys and its own keying material.
        let signers = [(0, &inner_from.signer)];
        let sender = Sender {
            keys: &inner_from.keys,
            signers: &signers,
        };
        let once = bytes32(&Value::String(ikm.into()));
        let inner = seal(
            &sender,
            &inner_to.keys,
            content.as_bytes(),
            0,
            Suite::Hpke,
            &once,
        )
        .unwrap();

        // The outer message around it.
        let from = party(vids, vector["sender"].as_str().unwrap());
        let to = party(vids, vector["receiver"].as_str().unwrap());
        let signers = [(0, &from.signer)];
        let sender = Sender {
            keys: &from.keys,
            signers: &signers,
        };
        let once = bytes32(&vector["ephemeral"]["ikmE"]);
        let made = if hops.is_empty() {
            // A routed message with no hop is not made, and a nested one has none.
            assert!(route(&sender, &to.keys, &hops, &inner, 0, Suite::Hpke, &once).is_err());
            nest(&sender, &to.keys, &inner, 0, Suite::Hpke, &once)
        } else {
            route(&sender, &to.keys, &hops, &inner, 0, Suite::Hpke, &once)
        }
        .unwrap();
        assert_eq!(
            cesr::to_text(&made).unwrap(),
            vector["message"].as_str().unwrap(),
            "{name}"
        );

        // Read: the receiver of the outer message finds the hops and the inner message, and
        // the inner one opens for its own receiver to the bytes the file gives.
        let receiver = Receiver {
            keys: &to.keys,
            private: &to.private,
        };
        let opened = Message::parse(&made)
            .unwrap()
            .open(&from.keys, Some(&receiver))
            .unwrap();
        let read = opened.hop().unwrap();
        assert_eq!(read.hops, hops, "{name}");
        assert_eq!(read.bytes, inner, "{name}");
        let message = read.message().unwrap();
        assert_eq!(message.sender(), &inner_from.keys.vid);
        assert_eq!(message.receiver(), Some(&inner_to.keys.vid));
        let receiver = Receiver {
            keys: &inner_to.keys,
            private: &inner_to.private,
        };
        let inner_payload = read.open(&inner_from.keys, Some(&receiver)).unwrap();
        assert_eq!(
            &inner_payload.application().unwrap()[..],
            content.as_bytes()
        );
        assert_eq!(
            inner_payload.text(),
            vector["inner"]["payload_plaintext"].as_str().unwrap()
        );
        // No other reader takes the outer payload.
        assert!(opened.application().is_err() && opened.invite().is_err());
    }
}

#[test]
fn the_file_is_the_one_the_data_note_names() {
    let file = vectors();
    assert_eq!(file["tsp_version"], "1.0");
    assert_eq!(file["vectors"].as_array().unwrap().len(), 11);
    assert_eq!(file["vids"].as_object().unwrap().len(), 9);
    let _ = Vid::new("did:peer:4zQmUL61Nc1F7ioiKxHNqwnJXX4srhFsKKPo6TrCmhM3dfpq").unwrap();
}
