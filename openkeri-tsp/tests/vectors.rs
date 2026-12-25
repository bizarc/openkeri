//! The test vectors of the protocol's Appendix A, as its reference implementation publishes
//! them (`tests/data/README.md`): each identifier and each message is read, and each direct
//! message is made again from the same keys, byte for byte.

use openkeri::cesr;
use openkeri::keys::Signer;
use openkeri_tsp::{peer, seal, sign, Keys, Kind, Message, Receiver, Sender, Suite, Vid};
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
            // The post-quantum vector: its signature is under a code this stage does not read.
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
                    refused.contains("is not read in this stage"),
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

#[test]
fn the_file_is_the_one_the_data_note_names() {
    let file = vectors();
    assert_eq!(file["tsp_version"], "1.0");
    assert_eq!(file["vectors"].as_array().unwrap().len(), 11);
    assert_eq!(file["vids"].as_object().unwrap().len(), 9);
    let _ = Vid::new("did:peer:4zQmUL61Nc1F7ioiKxHNqwnJXX4srhFsKKPo6TrCmhM3dfpq").unwrap();
}
