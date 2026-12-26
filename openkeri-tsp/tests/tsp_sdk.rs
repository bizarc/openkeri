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
//!
//! Nested and routed messages go both ways in the same three files: a nested relationship
//! that each side invites and the other accepts, with a message of it, and a routed message
//! from each side for which the other is the intermediary. The header of
//! `tools/tsp/exchange.rs` names the parties.

use openkeri::cesr;
use openkeri::keys::Signer;
use openkeri_tsp::{
    padding, peer, seal, sign, Event, Keys, Memory, Message, Nested, Receiver, Relationships,
    Sender, State, Suite, Table, Vid,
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
    let (nested, routed) = nested_and_routed(&file);
    let ours = json!({
        "made_by": "openkeri-tsp",
        "messages": messages,
        "relationship": relationship,
        "nested": nested,
        "routed": routed,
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
    let control_body = b"openkeri to tsp_sdk, a generic control message";
    let control = bob_table
        .seal_control(
            &from_bob,
            &alice.keys,
            control_body,
            3,
            Suite::Hpke,
            &[24; 32],
        )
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
        "control": b64(&control),
        "control_body": b64(control_body),
        "decline": b64(&decline),
        "invite": b64(&invite),
        "invite_digest": b64(&cesr::decode(&digest).unwrap().1),
    });
    (ours, bob_table, dave_table)
}

/// The party's sender under the long form of its identifier, which introduces it.
fn introduced<T>(party: &Party, described: &Value, make: impl FnOnce(&Sender) -> T) -> T {
    let keys = Keys {
        vid: Vid::new(described["idLongForm"].as_str().unwrap()).unwrap(),
        ..party.keys.clone()
    };
    let signers = [(0, &party.signer)];
    make(&Sender {
        keys: &keys,
        signers: &signers,
    })
}

fn as_sender<T>(party: &Party, make: impl FnOnce(&Sender) -> T) -> T {
    let signers = [(0, &party.signer)];
    make(&Sender {
        keys: &party.keys,
        signers: &signers,
    })
}

/// A table in which `ours` has a relationship that stands both ways with each of `theirs`:
/// set, not formed by messages, with the two digests `tsp_sdk`'s side sets too.
fn neighbours(ours: &Party, theirs: &[&Party]) -> Table<Memory> {
    let mut table = Table::<Memory>::default();
    for party in theirs {
        let state = State::Both {
            digest: cesr::encode("I", &[0x11; 32]).unwrap(),
            reply_digest: cesr::encode("I", &[0x22; 32]).unwrap(),
        };
        let pair = (&ours.keys.vid, &party.keys.vid);
        table
            .records
            .set_state(pair.0, pair.1, Some(state))
            .unwrap();
    }
    table
}

fn nested(event: openkeri_tsp::Result<Event>) -> Nested {
    match event.unwrap() {
        Event::Nested(nested) => nested,
        other => panic!("not a nested message: {other:?}"),
    }
}

/// Bob's invite of a nested relationship inside his with Alice, from Olga, his new
/// identifier. Gives the message and its digest, and leaves the invite waiting in `table`.
fn nested_invite(file: &Value, table: &mut Table<Memory>) -> (Vec<u8>, String) {
    let (alice, bob, olga) = (
        party(&file["alice"]),
        party(&file["bob"]),
        party(&file["olga"]),
    );
    let message = introduced(&olga, &file["olga"], |new| {
        as_sender(&bob, |outer| {
            table.invite_nested(
                new,
                outer,
                &alice.keys,
                &[16; 16],
                0,
                Suite::Hpke,
                &[16; 32],
            )
        })
    })
    .unwrap();
    // The digest, read back from the message with Alice's published key.
    let opened = Message::parse(&message)
        .unwrap()
        .open(&bob.keys, Some(&alice.receiver()))
        .unwrap();
    let inner = opened.hop().unwrap();
    let digest = inner
        .open(&olga.keys, None)
        .unwrap()
        .invite()
        .unwrap()
        .digest;
    (message, digest)
}

/// This crate's part in the nested and the routed exchange, from `tsp_sdk`'s file: what goes
/// into this crate's file under `nested` and under `routed`. Nothing here is random.
fn nested_and_routed(file: &Value) -> (Value, Value) {
    // Bob invites a nested relationship inside his with Alice.
    let (_, mut bob_table, _) = relationships(file);
    let (invite, digest) = nested_invite(file, &mut bob_table);

    // Gina invited one inside hers with Hank. He verifies her new identifier from the invite
    // itself, accepts from Pat, and sends a message of the nested relationship.
    let (gina, hank, pat) = (
        party(&file["gina"]),
        party(&file["hank"]),
        party(&file["pat"]),
    );
    let mut hank_table = neighbours(&hank, &[&gina]);
    let theirs = Message::parse(&unb64(file["nested"]["invite"].as_str().unwrap())).unwrap();
    let inner = nested(hank_table.receive(&theirs, &gina.keys, &hank.receiver()));
    let read = inner.message().unwrap();
    assert_eq!((read.receiver(), read.suite()), (None, None));
    let gina_new = peer::resolve(read.sender().as_str()).unwrap();
    assert_eq!(
        gina_new.vid.as_str(),
        file["nested"]["new"]["id"].as_str().unwrap()
    );
    let event = hank_table.receive_nested(&inner, &gina_new, None).unwrap();
    let Event::NestedInvited {
        digest: theirs,
        new,
    } = event
    else {
        panic!("tsp_sdk's nested invite is not one: {event:?}");
    };
    assert_eq!(theirs, digest_text(&file["nested"]["digest"]));
    assert_eq!(new, gina_new.vid);
    println!("this crate took tsp_sdk's nested invite from {new}");
    let accept = introduced(&pat, &file["pat"], |ours| {
        as_sender(&hank, |outer| {
            hank_table.accept_nested(
                &theirs,
                ours,
                &new,
                outer,
                &gina.keys,
                0,
                Suite::Hpke,
                &[17; 32],
            )
        })
    })
    .unwrap();
    let body = b"openkeri to tsp_sdk, in a nested relationship";
    let inner = as_sender(&pat, |from| {
        hank_table.seal(from, &gina_new, body, 0, Suite::Hpke, &[18; 32])
    })
    .unwrap();
    let message = as_sender(&hank, |outer| {
        hank_table.nest(&inner, outer, &gina.keys, 0, Suite::Hpke, &[19; 32])
    })
    .unwrap();
    let nested_part = json!({
        "invite": b64(&invite),
        "invite_digest": b64(&cesr::decode(&digest).unwrap().1),
        "accept": b64(&accept),
        "message": b64(&message),
        "body": b64(body),
    });

    // Ivan's message to Kim comes to Judy, the intermediary: she is given Kim as the next
    // hop, with no hop after, and sends it on to Kim as a nested message.
    let (ivan, judy, kim) = (
        party(&file["ivan"]),
        party(&file["judy"]),
        party(&file["kim"]),
    );
    let mut judy_table = neighbours(&judy, &[&ivan, &kim]);
    let held = judy_table.records.clone();
    let theirs = Message::parse(&unb64(file["routed"]["message"].as_str().unwrap())).unwrap();
    let event = judy_table
        .receive(&theirs, &ivan.keys, &judy.receiver())
        .unwrap();
    let Event::Forward(forward) = event else {
        panic!("tsp_sdk's routed message is not one to send on: {event:?}");
    };
    assert_eq!((&forward.next, forward.hops.len()), (&kim.keys.vid, 0));
    let sent_on = as_sender(&judy, |from| {
        judy_table.forward(&forward, from, &kim.keys, 0, Suite::Hpke, &[20; 32])
    })
    .unwrap();
    assert_eq!(judy_table.records, held);
    // What Judy passed on unread is Ivan's message to Kim: Kim's published key opens it.
    let inner = Message::parse(&forward.bytes).unwrap();
    let payload = inner.open(&ivan.keys, Some(&kim.receiver())).unwrap();
    let theirs = unb64(file["routed"]["body"].as_str().unwrap());
    assert_eq!(&payload.application().unwrap()[..], &theirs[..]);
    println!("this crate took tsp_sdk's routed message as its intermediary and sent it on");

    // Lena's message to Nick goes through Mallory.
    let (lena, mallory, nick) = (
        party(&file["lena"]),
        party(&file["mallory"]),
        party(&file["nick"]),
    );
    let mut lena_table = neighbours(&lena, &[&mallory, &nick]);
    let way = [mallory.keys.vid.clone(), nick.keys.vid.clone()];
    lena_table
        .set_route(&lena.keys.vid, &nick.keys.vid, &lena.keys.vid, &way)
        .unwrap();
    let body = b"openkeri to openkeri, through tsp_sdk";
    let inner = as_sender(&lena, |from| {
        lena_table.seal(from, &nick.keys, body, 0, Suite::Hpke, &[21; 32])
    })
    .unwrap();
    let routed = as_sender(&lena, |via| {
        lena_table.route(&inner, via, &mallory.keys, 0, Suite::Hpke, &[22; 32])
    })
    .unwrap();
    let routed_part = json!({
        "sent_on": b64(&sent_on),
        "message": b64(&routed),
        "body": b64(body),
    });
    (nested_part, routed_part)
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

    // Her generic control message is taken too, as its own type.
    let event = bob_table
        .receive(&message("control"), &alice.keys, &bob.receiver())
        .unwrap();
    let Event::Control(body) = event else {
        panic!("tsp_sdk's control message is not a generic control message: {event:?}");
    };
    assert_eq!(
        &body[..],
        &unb64(answers["control_body"].as_str().unwrap())[..]
    );
    println!(
        "this crate took tsp_sdk's generic control message: {} bytes",
        body.len()
    );

    // Alice's endpoint accepted Bob's invite of a nested relationship, from a new identifier
    // that her accept introduces, and sent a message of the nested relationship.
    let olga = party(&file["olga"]);
    let (_, invited) = nested_invite(&file, &mut bob_table);
    let inner = nested(bob_table.receive(&message("nested_accept"), &alice.keys, &bob.receiver()));
    let read = inner.message().unwrap();
    assert_eq!(
        (read.receiver(), read.suite()),
        (Some(&olga.keys.vid), None)
    );
    let alice_new = peer::resolve(read.sender().as_str()).unwrap();
    let event = bob_table
        .receive_nested(&inner, &alice_new, Some(&olga.receiver()))
        .unwrap();
    let Event::Accepted { digest, .. } = event else {
        panic!("tsp_sdk's nested accept is not an accept: {event:?}");
    };
    assert_eq!(digest, invited);
    let state = bob_table.records.state(&olga.keys.vid, &alice_new.vid);
    assert!(matches!(state.unwrap(), Some(State::Both { .. })));
    println!(
        "this crate took tsp_sdk's nested accept: Olga and {} are related",
        alice_new.vid
    );
    let inner = nested(bob_table.receive(&message("nested_message"), &alice.keys, &bob.receiver()));
    let event = bob_table
        .receive_nested(&inner, &alice_new, Some(&olga.receiver()))
        .unwrap();
    let Event::Application(body) = event else {
        panic!("tsp_sdk's nested message is not the application's: {event:?}");
    };
    assert_eq!(
        &body[..],
        &unb64(answers["nested_body"].as_str().unwrap())[..]
    );
    println!(
        "this crate took tsp_sdk's message of the nested relationship: {} bytes",
        body.len()
    );

    // Mallory sent Lena's message on: Nick gets it from her as a nested message, and it is
    // Lena's.
    let (lena, mallory, nick) = (
        party(&file["lena"]),
        party(&file["mallory"]),
        party(&file["nick"]),
    );
    let mut nick_table = neighbours(&nick, &[&mallory, &lena]);
    let inner = nested(nick_table.receive(&message("routed_on"), &mallory.keys, &nick.receiver()));
    let event = nick_table
        .receive_nested(&inner, &lena.keys, Some(&nick.receiver()))
        .unwrap();
    let Event::Application(body) = event else {
        panic!("what tsp_sdk sent on is not the application's: {event:?}");
    };
    let (_, routed) = nested_and_routed(&file);
    assert_eq!(&body[..], &unb64(routed["body"].as_str().unwrap())[..]);
    println!("this crate took its own routed message from tsp_sdk, the intermediary");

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
