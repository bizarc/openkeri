//! The exchange with `tsp_sdk`, the protocol's reference implementation, both ways. The
//! tests are ignored unless CI gives them their files: `tools/tsp/exchange.rs` is the other
//! side, built inside a checkout of `tsp_sdk` (the `tsp` job of `.github/workflows/ci.yml`).
//!
//! `tsp_sdk` writes its file first: `did:peer:4` identifiers with their private keys,
//! messages from the first to the second, and two invites to a relationship. This crate reads
//! that file, and writes its own for `tsp_sdk` to read: messages from the second to the
//! first, its accept of one invite, its decline of the other, messages under the
//! relationship, and an invite of its own. `tsp_sdk` answers that invite and ends the first
//! relationship, and this crate reads those answers.

use openkeri::cesr;
use openkeri::keys::Signer;
use openkeri_tsp::{
    padding, peer, seal, sign, Event, Keys, Memory, Message, Receiver, Relationships, Sender,
    State, Suite, Table, Vid,
};
use serde_json::{json, Value};

/// 32 bytes from unpadded Base64.
fn bytes32(value: &Value) -> [u8; 32] {
    let text = value.as_str().unwrap();
    assert_eq!(text.len(), 43, "{text}");
    cesr::b64_decode(&format!("{text}A")).unwrap()[..32]
        .try_into()
        .unwrap()
}

/// Bytes of any length from unpadded Base64, and back.
fn unb64(text: &str) -> Vec<u8> {
    let fill = (4 - text.len() % 4) % 4;
    let mut bytes = cesr::b64_decode(&format!("{text}{}", "A".repeat(fill))).unwrap();
    bytes.truncate(bytes.len() - fill);
    bytes
}

fn b64(bytes: &[u8]) -> String {
    let fill = (3 - bytes.len() % 3) % 3;
    let text = cesr::b64_encode(&[bytes, &vec![0; fill]].concat());
    text[..text.len() - fill].to_string()
}

struct Party {
    keys: Keys,
    signer: Signer,
    private: String,
}

/// A party of `tsp_sdk`'s file, from its keys. The identifier this crate makes from the same
/// keys is the one `tsp_sdk` made.
fn party(described: &Value) -> Party {
    let signer = Signer::from_seed(&bytes32(&described["sigkey"]), true);
    let encryption = cesr::encode("C", &bytes32(&described["publicEnckey"])).unwrap();
    let theirs = described["idLongForm"].as_str().unwrap();
    let ours = peer::long_form(&signer.public_key(), &encryption, "tsp://").unwrap();
    assert_eq!(
        ours, theirs,
        "the same keys give the same did:peer:4 in both"
    );
    let keys = peer::resolve(theirs).unwrap();
    assert_eq!(keys.vid.as_str(), described["id"].as_str().unwrap());
    Party {
        keys,
        signer,
        private: cesr::encode("O", &bytes32(&described["enckey"])).unwrap(),
    }
}

fn theirs() -> Value {
    let path =
        std::env::var("OPENKERI_TSP_THEIRS").expect("OPENKERI_TSP_THEIRS names tsp_sdk's file");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
#[ignore = "needs the file tsp_sdk wrote: see the tsp job of ci.yml"]
fn this_crate_reads_tsp_sdks_file() {
    let file = theirs();
    assert_eq!(file["made_by"], "tsp_sdk");
    let (alice, bob) = (party(&file["alice"]), party(&file["bob"]));
    let messages = file["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 4);
    for entry in messages {
        let how = entry["how"].as_str().unwrap();
        let body = unb64(entry["body"].as_str().unwrap());
        let message = Message::parse(&unb64(entry["message"].as_str().unwrap())).unwrap();
        assert_eq!(message.sender(), &alice.keys.vid, "{how}");
        assert_eq!(message.receiver(), Some(&bob.keys.vid), "{how}");
        let suite = match how {
            "hpke" => Some(Suite::Hpke),
            "sealed box" => Some(Suite::SealedBox),
            "signed" => None,
            other => panic!("{other}"),
        };
        assert_eq!(message.suite(), suite, "{how}");
        let to = Receiver {
            keys: &bob.keys,
            private: &bob.private,
        };
        let payload = message.open(&alice.keys, Some(&to)).unwrap();
        assert_eq!(&payload.application().unwrap()[..], &body[..], "{how}");
        assert_eq!(payload.signed_by, [0]);
        // It is Alice's and no one else's.
        assert!(message.open(&bob.keys, Some(&to)).is_err(), "{how}");
        println!(
            "this crate read tsp_sdk's message: {how}, {} bytes",
            body.len()
        );
    }
}

#[test]
#[ignore = "needs the file tsp_sdk wrote, and writes one for it: see the tsp job of ci.yml"]
fn this_crate_writes_its_file_for_tsp_sdk() {
    let file = theirs();
    let (alice, bob) = (party(&file["alice"]), party(&file["bob"]));
    let signers = [(0, &bob.signer)];
    let sender = Sender {
        keys: &bob.keys,
        signers: &signers,
    };
    let sealed = |how: &str, suite: Suite, body: &[u8], pad: usize, n: u8| {
        let message = seal(&sender, &alice.keys, body, pad, suite, &[n; 32]).unwrap();
        json!({"how": how, "body": b64(body), "message": b64(&message)})
    };
    let signed = |how: &str, to: Option<&openkeri_tsp::Vid>, body: &[u8], pad: usize| {
        let message = sign(&sender, to, body, pad).unwrap();
        json!({"how": how, "body": b64(body), "message": b64(&message)})
    };
    let long = vec![0xa5u8; 20_000];
    let messages = vec![
        sealed("hpke", Suite::Hpke, b"openkeri to tsp_sdk under HPKE", 0, 1),
        sealed(
            "sealed box",
            Suite::SealedBox,
            b"openkeri to tsp_sdk in a sealed box",
            0,
            2,
        ),
        signed(
            "signed",
            Some(&alice.keys.vid),
            b"openkeri to tsp_sdk, signed only",
            0,
        ),
        signed("signed, to no one", None, b"openkeri to anyone", 0),
        // Padding of each length of lead bytes, which the receiver drops.
        sealed("hpke", Suite::Hpke, b"with a byte of padding", 1, 3),
        sealed(
            "sealed box",
            Suite::SealedBox,
            b"with two bytes of padding",
            2,
            4,
        ),
        signed(
            "signed",
            Some(&alice.keys.vid),
            b"with 300 bytes of padding",
            300,
        ),
        // No bytes at all, and enough for the long codes.
        sealed("hpke", Suite::Hpke, b"", 0, 5),
        sealed("hpke", Suite::Hpke, &long, 0, 6),
        signed("signed", Some(&alice.keys.vid), &long, 0),
    ];
    let count = messages.len();
    let (relationship, ..) = relationships(&file);
    let ours = json!({
        "made_by": "openkeri-tsp",
        "messages": messages,
        "relationship": relationship,
    });
    let path =
        std::env::var("OPENKERI_TSP_OURS").expect("OPENKERI_TSP_OURS names the file to write");
    std::fs::write(&path, serde_json::to_string_pretty(&ours).unwrap()).unwrap();
    println!("this crate wrote {path}: {count} messages");
}

/// A digest as a message writes it, from the 32 bytes `tsp_sdk` gives of it. Its store makes
/// its messages under HPKE, where the digest is SHA2-256.
fn digest_text(value: &Value) -> String {
    cesr::encode("I", &bytes32(value)).unwrap()
}

impl Party {
    fn receiver(&self) -> Receiver<'_> {
        Receiver {
            keys: &self.keys,
            private: &self.private,
        }
    }
}

/// This crate's part in the relationships, from `tsp_sdk`'s file. Bob takes Alice's invite
/// and accepts it, and sends a message and a padding message under the relationship. Frank
/// takes Erin's invite and declines it. Dave invites Carol.
///
/// Gives what goes into this crate's file, with Bob's table and Dave's as they then stand.
/// Nothing here is random, so a second call gives the same messages and the same tables.
fn relationships(file: &Value) -> (Value, Table<Memory>, Table<Memory>) {
    let (alice, bob) = (party(&file["alice"]), party(&file["bob"]));
    let (carol, dave) = (party(&file["carol"]), party(&file["dave"]));
    let (erin, frank) = (party(&file["erin"]), party(&file["frank"]));
    let take = |table: &mut Table<Memory>, invite: &Value, from: &Party, to: &Party| {
        let message = Message::parse(&unb64(invite["message"].as_str().unwrap())).unwrap();
        let event = table.receive(&message, &from.keys, &to.receiver()).unwrap();
        // The digest this crate verified is the one tsp_sdk kept.
        let digest = digest_text(&invite["digest"]);
        assert_eq!(
            event,
            Event::Invited {
                digest,
                reply_path: vec![]
            }
        );
    };

    let mut bob_table = Table::<Memory>::default();
    // tsp_sdk introduces Alice the same way: the envelope names her long form.
    let invite = unb64(file["invite_to_bob"]["message"].as_str().unwrap());
    let written = Message::parse(&invite).unwrap();
    let long = file["alice"]["idLongForm"].as_str().unwrap();
    assert_eq!(written.sender().as_str(), long);
    take(&mut bob_table, &file["invite_to_bob"], &alice, &bob);
    let signers = [(0, &bob.signer)];
    let from_bob = Sender {
        keys: &bob.keys,
        signers: &signers,
    };
    let accept = bob_table
        .accept(&from_bob, &alice.keys, 0, Suite::Hpke, &[11; 32])
        .unwrap();
    let body = b"openkeri to tsp_sdk, in a relationship";
    let message = bob_table
        .seal(&from_bob, &alice.keys, body, 5, Suite::Hpke, &[12; 32])
        .unwrap();
    let pad = padding(
        &from_bob,
        &alice.keys,
        &[13; 16],
        100,
        Suite::Hpke,
        &[13; 32],
    )
    .unwrap();

    let mut frank_table = Table::<Memory>::default();
    take(&mut frank_table, &file["invite_to_frank"], &erin, &frank);
    let signers = [(0, &frank.signer)];
    let from_frank = Sender {
        keys: &frank.keys,
        signers: &signers,
    };
    let decline = frank_table
        .decline(&from_frank, &erin.keys, 0, Suite::Hpke, &[14; 32])
        .unwrap();

    // Carol has not seen Dave's identifier: his invite introduces it by its long form.
    let mut dave_table = Table::<Memory>::default();
    let signers = [(0, &dave.signer)];
    let introduced = Keys {
        vid: Vid::new(file["dave"]["idLongForm"].as_str().unwrap()).unwrap(),
        ..dave.keys.clone()
    };
    let from_dave = Sender {
        keys: &introduced,
        signers: &signers,
    };
    let invite = dave_table
        .invite(
            &from_dave,
            &carol.keys,
            &[15; 16],
            0,
            Suite::Hpke,
            &[15; 32],
        )
        .unwrap();
    let state = dave_table.records.state(&dave.keys.vid, &carol.keys.vid);
    let Some(State::Invited { digest }) = state.unwrap() else {
        panic!("an invite that waits");
    };

    let ours = json!({
        "accept": b64(&accept),
        "message": b64(&message),
        "body": b64(body),
        "padding": b64(&pad),
        "decline": b64(&decline),
        "invite": b64(&invite),
        "invite_digest": b64(&cesr::decode(&digest).unwrap().1),
    });
    (ours, bob_table, dave_table)
}

#[test]
#[ignore = "needs tsp_sdk's file and its answers: see the tsp job of ci.yml"]
fn this_crate_reads_tsp_sdks_answers() {
    let file = theirs();
    let path = std::env::var("OPENKERI_TSP_ANSWERS").expect("OPENKERI_TSP_ANSWERS names the file");
    let answers: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(answers["made_by"], "tsp_sdk");
    let (alice, bob) = (party(&file["alice"]), party(&file["bob"]));
    let (carol, dave) = (party(&file["carol"]), party(&file["dave"]));
    let (ours, mut bob_table, mut dave_table) = relationships(&file);
    let message = |name: &str| Message::parse(&unb64(answers[name].as_str().unwrap())).unwrap();

    // Carol accepted Dave's invite: her accept names its digest, and the two are related.
    let event = dave_table
        .receive(&message("accept"), &carol.keys, &dave.receiver())
        .unwrap();
    let Event::Accepted { digest, .. } = event else {
        panic!("tsp_sdk's accept is not an accept: {event:?}");
    };
    assert_eq!(digest, digest_text(&ours["invite_digest"]));
    let state = dave_table.records.state(&dave.keys.vid, &carol.keys.vid);
    assert!(matches!(state.unwrap(), Some(State::Both { .. })));
    println!("this crate took tsp_sdk's accept: Dave and Carol are related both ways");

    // Under her relationship with Bob, Alice's application message is taken.
    let event = bob_table
        .receive(&message("message"), &alice.keys, &bob.receiver())
        .unwrap();
    let Event::Application(body) = event else {
        panic!("tsp_sdk's message is not the application's: {event:?}");
    };
    assert_eq!(&body[..], &unb64(answers["body"].as_str().unwrap())[..]);
    println!(
        "this crate took tsp_sdk's message under the relationship: {} bytes",
        body.len()
    );

    // Alice ends it. It stood both ways, so an answer is due, and the pair is unrelated.
    let event = bob_table
        .receive(&message("cancel"), &alice.keys, &bob.receiver())
        .unwrap();
    let invite = digest_text(&file["invite_to_bob"]["digest"]);
    assert_eq!(
        event,
        Event::Ended {
            answer: Some(invite)
        }
    );
    let state = bob_table.records.state(&bob.keys.vid, &alice.keys.vid);
    assert_eq!(state.unwrap(), None);
    // Her message from before the end is no longer taken.
    assert!(bob_table
        .receive(&message("message"), &alice.keys, &bob.receiver())
        .is_err());
    println!("this crate took tsp_sdk's decline: Bob and Alice are unrelated");
}
