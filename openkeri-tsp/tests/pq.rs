//! The post-quantum suite, an experiment (the module `pq`): built only with the feature `pq`
//! and `--cfg openkeri_unstable`. The identifiers and the message of the protocol's Appendix
//! A that have post-quantum keys are read; messages, a relationship, a nested message and a
//! routed one are exchanged between identifiers with such keys; and each rule has a refusal.
//!
//! What a build without the experiment does with the same vectors is in `tests/vectors.rs`:
//! it refuses them.
#![cfg(all(openkeri_unstable, feature = "pq"))]

mod common;

use common::{bytes, group, head, payload};
use openkeri::cesr::{self, Indexed};
use openkeri::cipher;
use openkeri::event::{incept, Inception, Message as Signed};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{key_digest, Algorithm, Signer};
use openkeri::threshold::Threshold;
use openkeri_tsp::{
    keri, nest, peer, pq, seal, sign, Event, Forward, Keys, Kind, Memory, Message, Nested,
    Receiver, Relationships, Sender, State, Suite, Table, Vid,
};
use proptest::prelude::*;
use serde_json::Value;

type Ends = Table<Memory>;

fn refused<T>(result: openkeri_tsp::Result<T>, why: &str) {
    let Err(error) = result else {
        panic!("not refused; expected: {why}");
    };
    assert!(
        error.0.contains(why),
        "refused for: {}\nexpected: {why}",
        error.0
    );
}

struct Party {
    keys: Keys,
    signer: Signer,
    private: String,
    long: String,
}

impl Party {
    fn receiver(&self) -> Receiver<'_> {
        Receiver {
            keys: &self.keys,
            private: &self.private,
        }
    }

    /// The party's keys under the long form of its identifier: how it is introduced.
    fn introduced(&self) -> Keys {
        Keys {
            vid: Vid::new(&self.long).unwrap(),
            ..self.keys.clone()
        }
    }
}

fn ml_dsa(n: u8) -> Signer {
    Signer::new(Algorithm::MlDsa65, &[n; 32], true).unwrap()
}

/// A `did:peer:4` with an ML-DSA-65 key and a key of the hybrid KEM.
fn party(n: u8) -> Party {
    let signer = ml_dsa(n);
    let private = pq::private_key(&[n; 32]).unwrap().to_string();
    let encryption = pq::encryption_key_of(&private).unwrap();
    let long = peer::long_form(&signer.public_key(), &encryption, "tsp://").unwrap();
    Party {
        keys: peer::resolve(&long).unwrap(),
        signer,
        private,
        long,
    }
}

/// A `did:peer:4` with an Ed25519 key and an X25519 key.
fn classical(n: u8) -> Party {
    let party = common::party(n);
    let encryption = party.keys.encryption.clone().unwrap();
    Party {
        long: peer::long_form(&party.signer.public_key(), &encryption, "tsp://").unwrap(),
        keys: party.keys,
        signer: party.signer,
        private: party.private,
    }
}

fn as_sender<T>(party: &Party, make: impl FnOnce(&Sender) -> T) -> T {
    let signers = [(0, &party.signer)];
    make(&Sender {
        keys: &party.keys,
        signers: &signers,
    })
}

fn introduced<T>(party: &Party, make: impl FnOnce(&Sender) -> T) -> T {
    let keys = party.introduced();
    let signers = [(0, &party.signer)];
    make(&Sender {
        keys: &keys,
        signers: &signers,
    })
}

fn take(table: &mut Ends, message: &[u8], from: &Party, to: &Party) -> openkeri_tsp::Result<Event> {
    table.receive(&Message::parse(message)?, &from.keys, &to.receiver())
}

fn relate(ours: &mut Ends, a: &Party, theirs: &mut Ends, b: &Party) {
    let message = as_sender(a, |from| {
        ours.invite(from, &b.keys, &[1; 16], 0, Suite::Hpke, &[1; 32])
    })
    .unwrap();
    assert!(matches!(
        take(theirs, &message, a, b).unwrap(),
        Event::Invited { .. }
    ));
    let message = as_sender(b, |from| {
        theirs.accept(from, &a.keys, 0, Suite::Hpke, &[2; 32])
    })
    .unwrap();
    assert!(matches!(
        take(ours, &message, b, a).unwrap(),
        Event::Accepted { .. }
    ));
}

fn forwarded(event: openkeri_tsp::Result<Event>) -> Forward {
    match event.unwrap() {
        Event::Forward(forward) => forward,
        other => panic!("{other:?}"),
    }
}

fn arrived(event: openkeri_tsp::Result<Event>) -> Nested {
    match event.unwrap() {
        Event::Nested(nested) => nested,
        other => panic!("{other:?}"),
    }
}

fn application(event: openkeri_tsp::Result<Event>) -> Vec<u8> {
    match event.unwrap() {
        Event::Application(bytes) => bytes.to_vec(),
        other => panic!("{other:?}"),
    }
}

/// A sealed message from `a` to `b` with the body `hello`, in bytes.
fn hello(a: &Party, b: &Party) -> Vec<u8> {
    as_sender(a, |from| {
        seal(from, &b.keys, b"hello", 0, Suite::Hpke, &[9; 32])
    })
    .unwrap()
}

/// The parts of a message in text: the frame and what it counts, and the signature group.
fn parts(message: &[u8]) -> (String, String) {
    let text = cesr::to_text(message).unwrap();
    let at = text.rfind("-C").unwrap();
    // The last `-C` at a group boundary that counts the rest of the text.
    let at = (0..=at)
        .rev()
        .find(|at| {
            at % 4 == 0 && text[*at..].starts_with("-C") && {
                let count = cesr::b64_to_int(&text[at + 2..at + 4]).unwrap() as usize;
                count * 4 + 4 == text.len() - at
            }
        })
        .unwrap();
    (text[..at].to_string(), text[at..].to_string())
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("data/tsp_sdk-vectors.json")).unwrap()
}

fn unbase64(value: &Value) -> Vec<u8> {
    let text = value.as_str().unwrap();
    let filled = format!("{text}{}", "A".repeat((4 - text.len() % 4) % 4));
    let size = text.len() * 3 / 4;
    cesr::b64_decode(&filled).unwrap()[..size].to_vec()
}

#[test]
fn the_identifiers_of_the_appendix_resolve_to_their_keys_and_are_made_again() {
    let file = vectors();
    let mut read = 0;
    for (name, vid) in file["vids"].as_object().unwrap() {
        if vid["sigKeyType"] != "MlDsa65" {
            continue;
        }
        assert_eq!(vid["encKeyType"], "MLKEM768-X25519", "{name}");
        let long = vid["idLongForm"].as_str().unwrap();
        let keys = peer::resolve(long).unwrap();
        assert_eq!(keys.vid.as_str(), vid["id"].as_str().unwrap(), "{name}");

        let signing = cesr::encode("2AAE", &unbase64(&vid["publicSigkey"])).unwrap();
        let encryption = pq::encryption_key(&unbase64(&vid["publicEnckey"])).unwrap();
        assert_eq!(keys.signing, std::slice::from_ref(&signing), "{name}");
        assert_eq!(keys.encryption.as_deref(), Some(encryption.as_str()));
        assert_eq!(keys.threshold, Threshold::Simple(1));

        // The seed in the file is the seed of this encryption key: a known answer for the
        // key generation of the hybrid KEM.
        let seed: [u8; 32] = unbase64(&vid["enckey"]).try_into().unwrap();
        let private = pq::private_key(&seed).unwrap();
        assert_eq!(pq::encryption_key_of(&private).unwrap(), encryption);

        // The same keys and endpoint give the same identifier, document and all.
        let endpoint = vid["transport"].as_str().unwrap();
        assert_eq!(
            peer::long_form(&signing, &encryption, endpoint).unwrap(),
            long
        );
        assert_eq!(peer::endpoint(long).unwrap(), endpoint);
        read += 1;
    }
    assert_eq!(read, 2);
}

#[test]
fn the_message_of_the_appendix_verifies_and_opens() {
    let file = vectors();
    let found = file["vectors"].as_array().unwrap().iter();
    let found: Vec<&Value> = found
        .filter(|vector| vector["expect"]["signature"] == "MlDsa65")
        .collect();
    let [vector] = found[..] else {
        panic!("one post-quantum vector");
    };
    assert_eq!(vector["name"], "direct-hpke-base-pq");
    let vids = &file["vids"];
    let sender = &vids[vector["sender"].as_str().unwrap()];
    let receiver = &vids[vector["receiver"].as_str().unwrap()];
    let from = peer::resolve(sender["idLongForm"].as_str().unwrap()).unwrap();
    let to = peer::resolve(receiver["idLongForm"].as_str().unwrap()).unwrap();
    let seed: [u8; 32] = unbase64(&receiver["enckey"]).try_into().unwrap();
    let private = pq::private_key(&seed).unwrap();

    let text = vector["message"].as_str().unwrap();
    let message = Message::parse_text(text).unwrap();
    assert_eq!(
        (message.sender(), message.receiver()),
        (&from.vid, Some(&to.vid))
    );
    assert_eq!(message.suite(), Some(Suite::Hpke));
    let opened = message
        .open(
            &from,
            Some(&Receiver {
                keys: &to,
                private: &private,
            }),
        )
        .unwrap();
    assert_eq!(opened.kind, Kind::Application);
    assert_eq!(opened.signed_by, [0]);
    assert_eq!(
        &opened.application().unwrap()[..],
        vector["expect"]["payload"]["content"]
            .as_str()
            .unwrap()
            .as_bytes()
    );
    // The payload under the cipher is the one the file gives.
    assert_eq!(opened.text(), vector["payload_plaintext"].as_str().unwrap());

    // With the sender's keys for the receiver's, or another seed, it does not open.
    let wrong = pq::private_key(&[1; 32]).unwrap();
    let other = Receiver {
        keys: &to,
        private: &wrong,
    };
    refused(message.open(&from, Some(&other)), "does not open");
    refused(message.open(&to, None), "the message is from");
}

#[test]
fn messages_cross_between_post_quantum_identifiers_and_to_and_from_the_others() {
    let (a, b, c) = (party(1), party(2), classical(3));
    for (from, to) in [(&a, &b), (&b, &a), (&a, &c), (&c, &a)] {
        let message = hello(from, to);
        let read = Message::parse(&message).unwrap();
        assert_eq!(read.suite(), Some(Suite::Hpke));
        let opened = read.open(&from.keys, Some(&to.receiver())).unwrap();
        assert_eq!(&opened.application().unwrap()[..], b"hello");
        assert_eq!(opened.signed_by, [0]);

        // The signature is the sender's kind and the cipher the receiver's.
        let (framed, attached) = parts(&message);
        let post_quantum = from.signer.algorithm() == Algorithm::MlDsa65;
        assert_eq!(attached.len(), if post_quantum { 8 + 4416 } else { 8 + 88 });
        assert_eq!(&attached[8..12] == "1AAQ", post_quantum);
        let hybrid = pq::encryption_key_of(&to.private).is_ok();
        assert_eq!(framed.len() > 1120 * 4 / 3, hybrid);

        // Signed only, to no one.
        let message = as_sender(from, |from| sign(from, None, b"all", 3)).unwrap();
        let opened = Message::parse(&message).unwrap().open(&from.keys, None);
        assert_eq!(&opened.unwrap().application().unwrap()[..], b"all");
    }

    // The same 32 bytes give the same message, and other bytes another.
    assert_eq!(hello(&a, &b), hello(&a, &b));
    let other = as_sender(&a, |from| {
        seal(from, &b.keys, b"hello", 0, Suite::Hpke, &[8; 32])
    });
    assert_ne!(other.unwrap(), hello(&a, &b));
}

#[test]
fn a_relationship_a_nested_message_and_a_routed_one_work_with_these_keys() {
    let (a1, a2, b1, b2) = (party(1), party(2), party(3), party(4));
    let (p1, p2) = (party(11), party(12));
    let (mut alice, mut bob, mut p) = (Ends::default(), Ends::default(), Ends::default());
    relate(&mut alice, &a1, &mut p, &p1);
    relate(&mut p, &p2, &mut bob, &b1);
    let state = alice.records.state(&a1.keys.vid, &p1.keys.vid).unwrap();
    assert!(matches!(state, Some(State::Both { .. })), "{state:?}");
    let said = as_sender(&a1, |from| {
        alice.seal(from, &p1.keys, b"to P", 0, Suite::Hpke, &[3; 32])
    });
    assert_eq!(application(take(&mut p, &said.unwrap(), &a1, &p1)), b"to P");

    // A message inside another, with no table asked.
    let inner = hello(&a2, &b2);
    let outer = as_sender(&a1, |outer| {
        nest(outer, &p1.keys, &inner, 0, Suite::Hpke, &[4; 32])
    });
    let nested = arrived(take(&mut p, &outer.unwrap(), &a1, &p1));
    assert_eq!(nested.message().unwrap().sender(), &a2.keys.vid);

    // Over P to Bob: Alice's new identifier invites Bob's, introduced by its long form.
    let way = [p1.keys.vid.clone(), b1.keys.vid.clone()];
    alice
        .set_route(&a2.keys.vid, &b2.keys.vid, &a1.keys.vid, &way)
        .unwrap();
    let inner = introduced(&a2, |from| {
        alice.invite(from, &b2.keys, &[5; 16], 0, Suite::Hpke, &[5; 32])
    })
    .unwrap();
    let message = as_sender(&a1, |via| {
        alice.route(&inner, via, &p1.keys, 0, Suite::Hpke, &[6; 32])
    })
    .unwrap();
    let forward = forwarded(take(&mut p, &message, &a1, &p1));
    assert_eq!((&forward.next, &forward.hops), (&b1.keys.vid, &vec![]));
    let message = as_sender(&p2, |from| {
        p.forward(&forward, from, &b1.keys, 0, Suite::Hpke, &[7; 32])
    })
    .unwrap();
    let nested = arrived(take(&mut bob, &message, &p2, &b1));
    let from = peer::resolve(nested.message().unwrap().sender().as_str()).unwrap();
    assert_eq!(from.signing, a2.keys.signing);
    let event = bob.receive_nested(&nested, &a2.introduced(), Some(&b2.receiver()));
    assert!(matches!(event.unwrap(), Event::Invited { .. }));
}

#[test]
fn an_ml_dsa_signature_is_the_one_signature_of_the_one_key() {
    let (a, b, c) = (party(1), party(2), classical(3));
    let message = hello(&a, &b);
    let (framed, attached) = parts(&message);
    let signature = &attached[8..];
    let open = |text: &str, from: &Party| {
        Message::parse_text(text).and_then(|m| m.open(&from.keys, Some(&b.receiver())))
    };
    open(&format!("{framed}{attached}"), &a).unwrap();
    let regroup = |inner: &str| group('C', &group('K', inner));

    // Twice, or beside a signature with an index, before it or after.
    let why = "an ML-DSA-65 signature names no key";
    refused(
        open(&format!("{framed}{}", regroup(&signature.repeat(2))), &a),
        why,
    );
    let indexed = common::signature(&framed, &c.signer, 0);
    for both in [
        format!("{signature}{indexed}"),
        format!("{indexed}{signature}"),
    ] {
        refused(open(&format!("{framed}{}", regroup(&both)), &a), why);
    }

    // One changed character of the signature, or the signature of another key.
    let mut changed = signature.to_string();
    let swap = if &changed[2000..2001] == "A" {
        "B"
    } else {
        "A"
    };
    changed.replace_range(2000..2001, swap);
    refused(
        open(&format!("{framed}{}", regroup(&changed)), &a),
        "does not verify",
    );
    let (_, others) = parts(&hello(&party(4), &b));
    refused(open(&format!("{framed}{others}"), &a), "does not verify");

    // The other algorithm's signature under each kind of key.
    let from_c = hello(&c, &b);
    let (c_framed, _) = parts(&from_c);
    refused(open(&format!("{c_framed}{attached}"), &c), "64 bytes");
    refused(
        open(&format!("{framed}{}", regroup(&indexed)), &a),
        "3309 bytes",
    );

    // The signature's code with an index, which is the proposal the text has not taken.
    let raw = cesr::b64_decode(&signature[4..]).unwrap();
    let proposed = Indexed {
        code: "0H".into(),
        index: 0,
        ondex: None,
        raw,
    };
    refused(
        open(
            &format!("{framed}{}", regroup(&proposed.text().unwrap())),
            &a,
        ),
        "is not the code of a signature this crate reads",
    );
}

#[test]
fn keys_are_held_to_one_ml_dsa_key_and_a_whole_hybrid_key() {
    let (a, b) = (party(1), party(2));

    // An ML-DSA-65 key among several keys, with either kind beside it.
    let mut several = a.keys.clone();
    several
        .signing
        .push(common::party(3).keys.signing[0].clone());
    let why = "has an ML-DSA-65 key among several";
    refused(
        seal(
            &Sender {
                keys: &several,
                signers: &[(0, &a.signer)],
            },
            &b.keys,
            b"x",
            0,
            Suite::Hpke,
            &[1; 32],
        ),
        why,
    );
    several.signing = vec![a.keys.signing[0].clone(), b.keys.signing[0].clone()];
    let opened = Message::parse(&hello(&a, &b)).unwrap();
    refused(opened.open(&several, Some(&b.receiver())), why);

    // A public key of the hybrid KEM is 1,216 bytes whose ML-KEM part is in range.
    let whole = cipher::hybrid_public_from_seed(&[5; 32]).unwrap();
    assert_eq!(whole.len(), 1216);
    pq::encryption_key(&whole).unwrap();
    let why = "not a public key of the hybrid KEM";
    refused(pq::encryption_key(&whole[..1215]), why);
    refused(pq::encryption_key(&[whole.clone(), vec![0]].concat()), why);
    refused(pq::encryption_key(&[0xff; 1216]), why);
    refused(pq::encryption_key(&[]), why);

    // Bytes of another length are no encryption key of either kind.
    let mut wrong = b.keys.clone();
    wrong.encryption = Some(bytes(&whole[..1215]));
    assert!(as_sender(&a, |from| seal(
        from,
        &wrong,
        b"x",
        0,
        Suite::Hpke,
        &[1; 32]
    ))
    .is_err());

    // A private key is the seed, 32 bytes as bytes, and nothing else opens.
    let message = Message::parse(&hello(&a, &b)).unwrap();
    let why = "the private key is not the seed of a hybrid KEM key";
    let x25519 = common::party(2).private;
    for private in [x25519.as_str(), &bytes(&[2; 31]), &bytes(&[2; 33]), ""] {
        let receiver = Receiver {
            keys: &b.keys,
            private,
        };
        refused(message.open(&a.keys, Some(&receiver)), why);
    }
    assert!(pq::encryption_key_of(&x25519).is_err());
}

#[test]
fn the_kem_is_the_one_of_the_receivers_key_and_a_sealed_box_has_no_hybrid_form() {
    let (a, b, c) = (party(1), party(2), classical(3));
    refused(
        as_sender(&a, |from| {
            seal(from, &b.keys, b"x", 0, Suite::SealedBox, &[1; 32])
        }),
        "which a sealed box cannot seal to",
    );
    // To a receiver with an X25519 key the sealed box is what it was.
    let boxed = as_sender(&a, |from| {
        seal(from, &c.keys, b"x", 0, Suite::SealedBox, &[1; 32])
    })
    .unwrap();
    let opened = Message::parse(&boxed).unwrap();
    assert_eq!(opened.suite(), Some(Suite::SealedBox));
    opened.open(&a.keys, Some(&c.receiver())).unwrap();

    // A message made by hand with a sealed box to the hybrid key's holder.
    let top = head(a.keys.vid.as_str(), b.keys.vid.as_str());
    let inside = payload(&bytes(a.keys.vid.as_str().as_bytes()), b"x");
    let boxed = cipher::encrypt(
        'C',
        c.keys.encryption.as_ref().unwrap(),
        &cesr::to_binary(&inside).unwrap(),
        &[8; 32],
    )
    .unwrap();
    let framed = group('E', &format!("{top}{boxed}"));
    let signature = format!(
        "1AAQ{}",
        cesr::b64_encode(&a.signer.sign(&cesr::to_binary(&framed).unwrap()))
    );
    let text = format!("{framed}{}", group('C', &group('K', &signature)));
    refused(
        Message::parse_text(&text).and_then(|m| m.open(&a.keys, Some(&b.receiver()))),
        "a sealed box has no hybrid form",
    );

    // An X25519 cipher to the holder of a hybrid key, and a hybrid cipher to the holder of
    // an X25519 key: each is opened with the receiver's KEM and fails.
    let to_c = hello(&a, &c);
    let crossed = Message::parse(&to_c).unwrap();
    let as_b = Receiver {
        keys: &Keys {
            vid: c.keys.vid.clone(),
            ..b.keys.clone()
        },
        private: &b.private,
    };
    refused(crossed.open(&a.keys, Some(&as_b)), "a hybrid HPKE cipher");
    let crossed = Message::parse(&hello(&a, &b)).unwrap();
    let as_c = Receiver {
        keys: &Keys {
            vid: b.keys.vid.clone(),
            ..c.keys.clone()
        },
        private: &c.private,
    };
    refused(crossed.open(&a.keys, Some(&as_c)), "does not open");
}

fn top_len(a: &Party, c: &Party) -> usize {
    head(a.keys.vid.as_str(), c.keys.vid.as_str()).len()
}

#[test]
fn a_changed_cipher_or_envelope_does_not_open() {
    let (a, b) = (party(1), party(2));
    let message = hello(&a, &b);
    let (framed, _) = parts(&message);
    let resign = |framed: &str| {
        let signature = a.signer.sign(&cesr::to_binary(framed).unwrap());
        let signature = format!("1AAQ{}", cesr::b64_encode(&signature));
        format!("{framed}{}", group('C', &group('K', &signature)))
    };
    let open =
        |text: &str| Message::parse_text(text).and_then(|m| m.open(&a.keys, Some(&b.receiver())));
    open(&resign(&framed)).unwrap();

    // A character in the encapsulated key, in the ciphertext and in the tag, each signed anew.
    let start = 4 + top_len(&a, &b) + 4;
    for at in [start + 8, start + 1120 * 4 / 3 + 8, framed.len() - 2] {
        let mut changed = framed.clone();
        let swap = if &changed[at..at + 1] == "A" {
            "B"
        } else {
            "A"
        };
        changed.replace_range(at..at + 1, swap);
        refused(open(&resign(&changed)), "does not open");
    }

    // The same cipher under another receiver in the envelope: HPKE is bound to the envelope.
    let c = party(3);
    let moved = framed.replacen(
        &bytes(b.keys.vid.as_str().as_bytes()),
        &bytes(c.keys.vid.as_str().as_bytes()),
        1,
    );
    assert_ne!(moved, framed);
    let as_c = Receiver {
        keys: &Keys {
            vid: c.keys.vid.clone(),
            ..b.keys.clone()
        },
        private: &b.private,
    };
    refused(
        Message::parse_text(&resign(&moved)).and_then(|m| m.open(&a.keys, Some(&as_c))),
        "does not open",
    );
}

#[test]
fn a_did_peer_with_these_keys_is_held_to_their_sizes() {
    let a = party(1);
    let (signing, encryption) = (&a.keys.signing[0], a.keys.encryption.as_ref().unwrap());

    // Either key may be of either kind.
    let c = common::party(3);
    let c_encryption = c.keys.encryption.as_ref().unwrap();
    for (sign, encrypt) in [(signing, c_encryption), (&c.keys.signing[0], encryption)] {
        let long = peer::long_form(sign, encrypt, "tsp://").unwrap();
        let keys = peer::resolve(&long).unwrap();
        assert_eq!(
            (&keys.signing[0], keys.encryption.as_ref()),
            (sign, Some(encrypt))
        );
    }
    // A key that cannot rotate is written the same, and read as one that can.
    let fixed = cesr::encode("2AAD", &cesr::decode(signing).unwrap().1).unwrap();
    assert_eq!(
        peer::long_form(&fixed, encryption, "tsp://").unwrap(),
        a.long
    );

    // A document with a key of the right prefix and the wrong size.
    let document = |sign: &[u8], encrypt: &[u8]| {
        let key = |bytes: &[u8]| format!("z{}", base58(bytes));
        peer::of_document(&serde_json::json!({
            "@context": "https://www.w3.org/ns/did/v1",
            "verificationMethod": [
                {"id": "#key-1", "type": "Multikey", "publicKeyMultibase": key(sign)},
                {"id": "#key-2", "type": "Multikey", "publicKeyMultibase": key(encrypt)},
            ],
            "authentication": ["#key-1"],
            "keyAgreement": ["#key-2"],
            "service": [{"id": "#tsp", "type": "tsp", "serviceEndpoint": {"uri": "tsp://"}}],
        }))
        .unwrap()
    };
    let sign = [
        &[0x81, 0x80, 0xc0, 0x01][..],
        &cesr::decode(signing).unwrap().1,
    ]
    .concat();
    let whole = cipher::hybrid_public_from_seed(&[1; 32]).unwrap();
    let encrypt = [&[0x80, 0x80, 0xc0, 0x01][..], &whole].concat();
    assert_eq!(document(&sign, &encrypt), a.long);
    refused(
        peer::resolve(&document(&sign[..sign.len() - 1], &encrypt)),
        "the key is not an Ed25519 key or an ML-DSA-65 key",
    );
    refused(
        peer::resolve(&document(&sign, &encrypt[..encrypt.len() - 1])),
        "not a public key of the hybrid KEM",
    );
    // The table's own code for ML-DSA-65, which tsp_sdk does not write in a did:peer:4.
    let table = [&[0x91, 0x24][..], &sign[4..]].concat();
    refused(
        peer::resolve(&document(&table, &encrypt)),
        "the key is not an Ed25519 key or an ML-DSA-65 key",
    );
    // The two prefixes the other way round.
    refused(
        peer::resolve(&document(&encrypt, &sign)),
        "the key is not an Ed25519 key or an ML-DSA-65 key",
    );
}

/// Base58 in Bitcoin's alphabet, for the documents made by hand.
fn base58(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let mut digits: Vec<u8> = Vec::new();
    for byte in bytes {
        let mut carry = *byte as u32;
        for digit in digits.iter_mut() {
            carry += (*digit as u32) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    let mut text: Vec<u8> = vec![b'1'; zeros];
    text.extend(digits.iter().rev().map(|d| ALPHABET[*d as usize]));
    String::from_utf8(text).unwrap()
}

#[test]
fn a_keri_identifier_with_an_ml_dsa_key_is_refused() {
    let (now, next) = (ml_dsa(1), ml_dsa(2));
    let mut terms = Inception::single(&now.public_key(), &key_digest(&next.public_key()));
    terms.self_addressing = true;
    let icp = incept(&terms).unwrap();
    let mut log = Log::new();
    let signature = now.sign_indexed(&icp.raw, 0);
    let outcome = log.process(Signed::new(icp.clone(), vec![signature]));
    assert_eq!(outcome.unwrap(), Outcome::Accepted);
    let state = log.kel(icp.pre()).unwrap().state().unwrap().clone();
    let vid = keri::vid(icp.pre()).unwrap();
    refused(
        keri::keys(&vid, &state),
        "the log of a KERI identifier publishes no key of the hybrid KEM",
    );

    // Whoever fills the keys in by hand answers for them: the message is made and read.
    let by_hand = Party {
        keys: Keys {
            vid,
            signing: state.keys.clone(),
            threshold: state.threshold.clone(),
            encryption: Some(pq::encryption_key_of(&pq::private_key(&[1; 32]).unwrap()).unwrap()),
        },
        signer: now,
        private: pq::private_key(&[1; 32]).unwrap().to_string(),
        long: String::new(),
    };
    let b = party(2);
    let message = Message::parse(&hello(&by_hand, &b)).unwrap();
    message.open(&by_hand.keys, Some(&b.receiver())).unwrap();
}

proptest! {
    // ML-DSA-65 signs slowly in a test build: few cases, each a whole exchange.
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn any_body_padding_and_bytes_round_trip(
        body in proptest::collection::vec(any::<u8>(), 0..300),
        pad in 0usize..40,
        once in any::<[u8; 32]>(),
        seeds in (1u8..=255, 1u8..=255),
    ) {
        let (a, b) = (party(seeds.0), party(seeds.1));
        let message = as_sender(&a, |from| seal(from, &b.keys, &body, pad, Suite::Hpke, &once));
        let message = message.unwrap();
        prop_assert_eq!(message.len() % 3, 0);
        let opened = Message::parse(&message).unwrap().open(&a.keys, Some(&b.receiver()));
        let opened = opened.unwrap();
        prop_assert_eq!(&opened.application().unwrap()[..], &body[..]);
    }

    #[test]
    fn any_changed_byte_is_refused(at in any::<prop::sample::Index>(), bit in 0u8..8) {
        let (a, b) = (party(1), party(2));
        let mut message = hello(&a, &b);
        let at = at.index(message.len());
        message[at] ^= 1 << bit;
        let opened = Message::parse(&message)
            .and_then(|m| m.open(&a.keys, Some(&b.receiver())));
        prop_assert!(opened.is_err());
    }
}
