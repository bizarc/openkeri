//! Each rule a message is held to, with a message that breaks that rule and nothing else.

mod common;

use common::*;
use openkeri::cesr;
use openkeri_tsp::{seal, sign, Kind, Message, Payload, Suite, Vid};

fn refused<T>(result: openkeri_tsp::Result<T>, why: &str) {
    match result {
        Ok(_) => panic!("accepted, and should be refused: {why}"),
        Err(e) => assert!(
            e.0.contains(why),
            "refused for another reason: {} (not: {why})",
            e.0
        ),
    }
}

/// Alice to Bob, the body `hello`, and the parts the message is made of.
struct Case {
    alice: Party,
    bob: Party,
    head: String,
    field: String,
}

fn case() -> Case {
    let (alice, bob) = (party(1), party(2));
    Case {
        head: head(alice.keys.vid.as_str(), bob.keys.vid.as_str()),
        field: bytes(alice.keys.vid.as_str().as_bytes()),
        alice,
        bob,
    }
}

impl Case {
    /// The message whose envelope is this case's and whose payload, sealed with HPKE, is `payload`.
    fn sealing(&self, payload: &str) -> String {
        let cipher = hpke(&self.head, payload, &self.bob);
        signed(&format!("{}{cipher}", self.head), &self.alice.signer)
    }

    /// The message whose payload, in the clear, is `payload`.
    fn clear(&self, payload: &str) -> String {
        signed(&format!("{}{payload}", self.head), &self.alice.signer)
    }

    fn open(&self, text: &str) -> openkeri_tsp::Result<Payload> {
        Message::parse_text(text)?.open(&self.alice.keys, Some(&self.bob.receiver()))
    }

    fn body(&self, text: &str) -> openkeri_tsp::Result<Vec<u8>> {
        Ok(self.open(text)?.application()?.to_vec())
    }
}

#[test]
fn the_messages_the_other_tests_bend_are_good_as_they_stand() {
    let c = case();
    let good = c.sealing(&payload(&c.field, b"hello"));
    assert_eq!(c.body(&good).unwrap(), b"hello");
    let boxed = sealed_box(&payload(&c.field, b"hello"), &c.bob);
    let good = signed(&format!("{}{boxed}", c.head), &c.alice.signer);
    assert_eq!(c.body(&good).unwrap(), b"hello");
    for field in [c.field.as_str(), "4BAA"] {
        assert_eq!(
            c.body(&c.clear(&payload(field, b"hello"))).unwrap(),
            b"hello"
        );
    }
    // What the crate makes is what these helpers make.
    let signers = [(0, &c.alice.signer)];
    let made = seal(
        &sender(&c.alice, &signers),
        &c.bob.keys,
        b"hello",
        0,
        Suite::Hpke,
        &[7; 32],
    );
    assert_eq!(
        cesr::to_text(&made.unwrap()).unwrap(),
        c.sealing(&payload(&c.field, b"hello"))
    );
    let made = sign(
        &sender(&c.alice, &signers),
        Some(&c.bob.keys.vid),
        b"hello",
        0,
    );
    assert_eq!(
        cesr::to_text(&made.unwrap()).unwrap(),
        c.clear(&payload("4BAA", b"hello"))
    );
}

#[test]
fn a_message_is_whole_groups_and_starts_with_its_frame() {
    let c = case();
    let good = c.sealing(&payload(&c.field, b"hello"));
    let binary = cesr::to_binary(&good).unwrap();
    refused(
        Message::parse(&binary[..binary.len() - 1]),
        "whole groups of three bytes",
    );
    refused(
        Message::parse_text(&good[..good.len() - 1]),
        "whole groups of four",
    );
    refused(
        Message::parse_text(&format!("{}é=", &good[..good.len() - 3])),
        "whole groups of four",
    );
    refused(Message::parse(&[]), "does not start with a count code");
    // A payload group, a genus and version code, a primitive: none is a frame.
    refused(
        Message::parse_text(&payload(&c.field, b"hello")),
        "starts with the count code -E",
    );
    refused(
        Message::parse_text(&format!("-_AAACAA{good}")),
        "starts with the count code -E",
    );
    refused(
        Message::parse_text(&c.head),
        "does not start with a count code",
    );
    // The frame counts more than there is.
    let long = format!("-E{}{}", cesr::int_to_b64(4000, 2).unwrap(), &good[4..]);
    refused(
        Message::parse_text(&long),
        "ends before what its frame counts",
    );
    // A large count code with a small count is the same count.
    let content = format!(
        "{}{}",
        c.head,
        hpke(&c.head, &payload(&c.field, b"hello"), &c.bob)
    );
    let framed = format!(
        "--E{}{content}",
        cesr::int_to_b64(content.len() as u64 / 4, 5).unwrap()
    );
    let large = format!(
        "{framed}{}",
        group('C', &group('K', &signature(&framed, &c.alice.signer, 0)))
    );
    assert_eq!(c.body(&large).unwrap(), b"hello");
}

#[test]
fn the_envelope_states_the_protocol_and_its_major_version() {
    let c = case();
    let with = |version: &str| {
        let head = c.head.replacen("YTSP-BAA", version, 1);
        let cipher = hpke(&head, &payload(&c.field, b"hello"), &c.bob);
        signed(&format!("{head}{cipher}"), &c.alice.signer)
    };
    refused(c.open(&with("YTSQ-BAA")), "protocol's code, YTSP-");
    refused(c.open(&with("YTSPABAA")), "protocol's code, YTSP-");
    refused(c.open(&with("XTSPXTSP")), "protocol's code, YTSP-");
    refused(c.open(&with("YTSP-CAA")), "major version 1");
    refused(c.open(&with("YTSP-AAA")), "major version 1");
    // A later minor version of major 1 is read, and the cipher is bound to the version as sent.
    assert_eq!(c.body(&with("YTSP-BAB")).unwrap(), b"hello");
    let rebound = hpke(&c.head, &payload(&c.field, b"hello"), &c.bob);
    let moved = c.head.replacen("YTSP-BAA", "YTSP-BAB", 1);
    refused(
        c.open(&signed(&format!("{moved}{rebound}"), &c.alice.signer)),
        "does not open",
    );
}

#[test]
fn the_envelope_names_a_sender_and_each_name_is_an_identifier() {
    let c = case();
    let bob = bytes(c.bob.keys.vid.as_str().as_bytes());
    let enveloped = |sender: &str, receiver: &str| {
        signed(
            &format!("YTSP-BAA{sender}{receiver}{}", payload("4BAA", b"hello")),
            &c.alice.signer,
        )
    };
    assert!(c.open(&enveloped(&c.field, &bob)).is_ok());
    refused(c.open(&enveloped("4BAA", &bob)), "names no sender");
    refused(c.open(&enveloped(&bytes(b"alice"), &bob)), "a DID or a URN");
    refused(
        c.open(&enveloped(&bytes(&[0xff, 0xfe, 0xfd]), &bob)),
        "the sender is not text",
    );
    refused(
        c.open(&enveloped(&c.field, &bytes(b"bob"))),
        "a DID or a URN",
    );
    refused(
        c.open(&enveloped(&c.field, &bytes(&[0xc3, 0x28, 0x41]))),
        "the receiver is not text",
    );
    // Text of the `A` family, and a digest: neither is the `B` family an identifier is under.
    refused(
        c.open(&enveloped("4AABAAAA", &bob)),
        "the sender is a primitive of the B family",
    );
    let digest = cesr::digest(b"x");
    refused(
        c.open(&enveloped(&c.field, &digest)),
        "the receiver is a primitive of the B family",
    );
    // No identifier is written one way.
    refused(
        c.open(&enveloped("7AABAAAA", &bob)),
        "the sender is empty, which is written 4BAA",
    );
    refused(
        c.open(&enveloped(&c.field, "7AABAAAA")),
        "the receiver is empty, which is written 4BAA",
    );
    // Lead bytes are zero: the same identifier with a bit set in its lead byte is refused.
    let urn = bytes(b"urn:ab:cd");
    assert!(urn.starts_with("4BAD"));
    let leading = bytes(b"urn:ab:c");
    assert!(leading.starts_with("5BADA"), "{leading}");
    assert!(Message::parse_text(&enveloped(&c.field, &leading)).is_ok());
    let set = leading.replacen("5BADA", "5BADB", 1);
    refused(
        Message::parse_text(&enveloped(&c.field, &set)),
        "non-zero padding bits",
    );
}

#[test]
fn the_payload_is_one_cipher_or_one_group_and_fills_the_frame() {
    let c = case();
    let good = hpke(&c.head, &payload(&c.field, b"hello"), &c.bob);
    let with = |body: &str| signed(&format!("{}{body}", c.head), &c.alice.signer);
    assert!(c.open(&with(&good)).is_ok());
    // Other families of the same size, and a fixed-size primitive.
    for family in ["4D", "4E", "4B", "4A"] {
        let other = format!("{family}{}", &good[2..]);
        refused(
            c.open(&with(&other)),
            "is not the code of a cipher the protocol uses",
        );
    }
    refused(
        c.open(&with(&cesr::digest(b"x"))),
        "is not the code of a cipher the protocol uses",
    );
    refused(
        c.open(&with(&format!("{good}4BAA"))),
        "counts more than the envelope and its cipher",
    );
    refused(c.open(&with("")), "ends inside a primitive");
    // A confidential message names its receiver.
    let nobody = head(c.alice.keys.vid.as_str(), "");
    refused(
        c.open(&signed(
            &format!(
                "{nobody}{}",
                hpke(&nobody, &payload(&c.field, b"hello"), &c.bob)
            ),
            &c.alice.signer,
        )),
        "a confidential message names its receiver",
    );
    // In the clear: the group is the payload's, and counts exactly what the frame holds.
    let clear = payload("4BAA", b"hello");
    assert!(c.open(&with(&clear)).is_ok());
    refused(
        c.open(&with(&format!("{clear}4BAA"))),
        "the count code of the payload counts",
    );
    refused(
        c.open(&with(&group('A', &clear[4..]))),
        "the payload starts with the count code -Z",
    );
    refused(
        c.open(&with(&clear[..clear.len() - 4])),
        "the count code of the payload counts",
    );
}

#[test]
fn the_signature_is_one_group_of_indexed_signatures_and_ends_the_message() {
    let c = case();
    let framed = group('E', &format!("{}{}", c.head, payload("4BAA", b"hello")));
    let one = signature(&framed, &c.alice.signer, 0);
    let with = |attached: &str| format!("{framed}{attached}");
    assert!(c.open(&with(&group('C', &group('K', &one)))).is_ok());

    refused(c.open(&with("")), "does not start with a count code");
    refused(
        c.open(&with(&group('K', &one))),
        "the signature starts with the count code -C",
    );
    refused(
        c.open(&with(&group('C', &group('J', &one)))),
        "the signature group starts with the count code -K",
    );
    refused(
        c.open(&with(&group('C', &one))),
        "does not start with a count code",
    );
    // Octets after the group, inside it after the signatures' group, and counts that are off.
    refused(
        c.open(&with(&format!("{}4BAA", group('C', &group('K', &one))))),
        "the count code of the signature counts",
    );
    refused(
        c.open(&with(&group('C', &format!("{}4BAA", group('K', &one))))),
        "the count code of the signature group counts",
    );
    refused(
        c.open(&with(&format!("-CAW{}", group('K', &one)))),
        "the count code of the signature counts",
    );
    refused(
        c.open(&with(&format!("-CAX-KAV{one}"))),
        "the count code of the signature group counts",
    );
    // No signature, and half of one.
    refused(c.open(&with("-CAB-KAA")), "the message has no signature");
    refused(
        c.open(&with(&group('C', &group('K', &one[..44])))),
        "ends inside an indexed signature",
    );
    // Other codes: Ed25519 with both indices, and a signature with no index, whose code `0B`
    // is that of a longer indexed signature.
    let both = format!("A{}", &one[1..]);
    refused(
        c.open(&with(&group('C', &group('K', &both)))),
        "is not the code of a signature this stage reads",
    );
    let bare = c.alice.signer.sign_qb64(&cesr::to_binary(&framed).unwrap());
    refused(
        c.open(&with(&group('C', &group('K', &bare)))),
        "ends inside an indexed signature of 156 characters",
    );
    // One key signs once.
    let twice = format!("{one}{one}");
    refused(
        c.open(&with(&group('C', &group('K', &twice)))),
        "two signatures name the key 0",
    );
    // The unused bits of a signature are zero. Its 64 bytes take 86 characters and four bits
    // less: the first character after the code holds those four bits, which are zero.
    let at = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let value = at.iter().position(|&a| a == one.as_bytes()[2]).unwrap();
    assert!(value < 4);
    let set = format!("{}{}{}", &one[..2], at[value | 32] as char, &one[3..]);
    refused(
        c.open(&with(&group('C', &group('K', &set)))),
        "non-zero padding bits",
    );
}

#[test]
fn every_signature_is_by_a_key_of_the_sender_and_verifies() {
    let c = case();
    let framed = group('E', &format!("{}{}", c.head, payload("4BAA", b"hello")));
    let attach = |sig: &str| format!("{framed}{}", group('C', &group('K', sig)));
    let good = attach(&signature(&framed, &c.alice.signer, 0));
    let message = Message::parse_text(&good).unwrap();
    assert!(message.open(&c.alice.keys, None).is_ok());

    // The keys of someone else, for this message and under the sender's name.
    refused(message.open(&c.bob.keys, None), "and the keys are those of");
    let mut posing = c.bob.keys.clone();
    posing.vid = c.alice.keys.vid.clone();
    refused(
        message.open(&posing, None),
        "the signature of key 0 does not verify",
    );
    // A key the sender does not have.
    refused(
        c.open(&attach(&signature(&framed, &c.alice.signer, 1))),
        "has no signing key 1",
    );
    // Another key's signature, a signature over other bytes, and one changed bit of the message.
    refused(
        c.open(&attach(&signature(&framed, &c.bob.signer, 0))),
        "does not verify",
    );
    let other = group('E', &format!("{}{}", c.head, payload("4BAA", b"hellp")));
    refused(
        c.open(&attach(&signature(&other, &c.alice.signer, 0))),
        "does not verify",
    );
    let mut bytes = cesr::to_binary(&good).unwrap();
    let at = bytes.len() - 80;
    bytes[at] ^= 1;
    refused(
        Message::parse(&bytes).and_then(|m| m.open(&c.alice.keys, None)),
        "does not verify",
    );

    // Keys this stage cannot use are refused before anything is verified.
    let mut none = c.alice.keys.clone();
    none.signing.clear();
    refused(message.open(&none, None), "has no signing key");
    let mut tight = c.alice.keys.clone();
    tight.threshold = openkeri::threshold::Threshold::Simple(2);
    refused(
        message.open(&tight, None),
        "does not fit its 1 signing keys",
    );
    let mut other = c.alice.keys.clone();
    // A secp256k1 key, by its code.
    other.signing[0] = cesr::encode("1AAB", &[2; 33]).unwrap();
    refused(message.open(&other, None), "not Ed25519");
    let mut odd = c.alice.keys.clone();
    odd.encryption = Some(c.alice.signer.public_key());
    refused(message.open(&odd, None), "expected a 'C' primitive");
}

#[test]
fn a_message_opens_only_for_the_receiver_it_names() {
    let c = case();
    let carol = party(3);
    let sealed = Message::parse_text(&c.sealing(&payload(&c.field, b"hello"))).unwrap();
    refused(
        sealed.open(&c.alice.keys, None),
        "it opens with the receiver's key",
    );
    refused(
        sealed.open(&c.alice.keys, Some(&carol.receiver())),
        "the message is to",
    );
    // Bob's name with another key behind it.
    let mut wrong = c.bob.receiver();
    wrong.private = &carol.private;
    refused(
        sealed.open(&c.alice.keys, Some(&wrong)),
        "does not open with this key",
    );
    // The same for the sealed box.
    let boxed = sealed_box(&payload(&c.field, b"hello"), &c.bob);
    let boxed =
        Message::parse_text(&signed(&format!("{}{boxed}", c.head), &c.alice.signer)).unwrap();
    refused(
        boxed.open(&c.alice.keys, Some(&wrong)),
        "does not open with this key",
    );
    refused(
        boxed.open(&c.alice.keys, None),
        "it opens with the receiver's key",
    );

    // In the clear: anyone verifies it, and a receiver it does not name refuses it.
    let clear = Message::parse_text(&c.clear(&payload("4BAA", b"hello"))).unwrap();
    assert!(clear.open(&c.alice.keys, None).is_ok());
    assert!(clear.open(&c.alice.keys, Some(&c.bob.receiver())).is_ok());
    refused(
        clear.open(&c.alice.keys, Some(&carol.receiver())),
        "the message is to",
    );
    // One that names no receiver is anyone's.
    let nobody = head(c.alice.keys.vid.as_str(), "");
    let open = signed(
        &format!("{nobody}{}", payload("4BAA", b"hello")),
        &c.alice.signer,
    );
    let open = Message::parse_text(&open).unwrap();
    assert_eq!(open.receiver(), None);
    assert!(open.open(&c.alice.keys, Some(&carol.receiver())).is_ok());
    assert!(open.open(&c.alice.keys, None).is_ok());
}

/// The attack the sender field is there for: Mallory lifts Alice's cipher to Bob into an
/// envelope of her own and signs it, to pass Alice's words as hers.
#[test]
fn a_cipher_lifted_into_another_senders_envelope_is_refused() {
    let c = case();
    let mallory = party(9);
    let theirs = head(mallory.keys.vid.as_str(), c.bob.keys.vid.as_str());
    let inner = payload(&c.field, b"hello");

    // HPKE binds the cipher to the envelope's sender, so it does not open at all.
    let lifted = signed(
        &format!("{theirs}{}", hpke(&c.head, &inner, &c.bob)),
        &mallory.signer,
    );
    let lifted = Message::parse_text(&lifted).unwrap();
    refused(
        lifted.open(&mallory.keys, Some(&c.bob.receiver())),
        "does not open",
    );

    // The sealed box binds nothing: it opens, and the sender field gives the lift away.
    let lifted = signed(
        &format!("{theirs}{}", sealed_box(&inner, &c.bob)),
        &mallory.signer,
    );
    let lifted = Message::parse_text(&lifted).unwrap();
    refused(
        lifted.open(&mallory.keys, Some(&c.bob.receiver())),
        "names a sender other than the envelope's",
    );
    // The same field under HPKE, sealed by Mallory herself under her own envelope.
    let own = signed(
        &format!("{theirs}{}", hpke(&theirs, &inner, &c.bob)),
        &mallory.signer,
    );
    refused(
        Message::parse_text(&own)
            .unwrap()
            .open(&mallory.keys, Some(&c.bob.receiver())),
        "names a sender other than the envelope's",
    );
}

#[test]
fn the_payload_is_a_group_with_a_type_and_the_sender() {
    let c = case();
    assert!(c.open(&c.sealing(&payload(&c.field, b"hello"))).is_ok());
    // Under either cipher the sender field is there.
    refused(
        c.open(&c.sealing(&payload("4BAA", b"hello"))),
        "a confidential payload names its sender",
    );
    let boxed = sealed_box(&payload("4BAA", b"hello"), &c.bob);
    refused(
        c.open(&signed(&format!("{}{boxed}", c.head), &c.alice.signer)),
        "a confidential payload names its sender",
    );
    // In the clear it is empty or the sender's.
    let bob = bytes(c.bob.keys.vid.as_str().as_bytes());
    refused(
        c.open(&c.clear(&payload(&bob, b"hello"))),
        "names a sender other than the envelope's",
    );
    refused(
        c.open(&c.sealing(&payload(&bytes(b"alice"), b"hello"))),
        "a DID or a URN",
    );
    refused(
        c.open(&c.sealing(&payload("7AABAAAA", b"hello"))),
        "is empty, which is written 4BAA",
    );

    // What is under the cipher is a payload group that counts all of it.
    let fields = format!("XSCS{}4BAA{}", c.field, group('A', &bytes(b"hello")));
    refused(
        c.open(&c.sealing(&group('A', &fields))),
        "the payload starts with the count code -Z",
    );
    refused(
        c.open(&c.sealing(&fields)),
        "does not start with a count code",
    );
    refused(
        c.open(&c.sealing(&format!("{}4BAA", group('Z', &fields)))),
        "the count code of the payload counts",
    );
    let short = format!(
        "-Z{}{fields}",
        cesr::int_to_b64(fields.len() as u64 / 4 - 1, 2).unwrap()
    );
    refused(
        c.open(&c.sealing(&short)),
        "the count code of the payload counts",
    );
    // A plaintext that is not whole groups is no payload.
    let ragged = openkeri::cipher::encrypt_hpke(
        c.bob.keys.encryption.as_ref().unwrap(),
        b"YTSP-",
        &cesr::to_binary(&c.head).unwrap(),
        b"four",
        &[7; 32],
    )
    .unwrap();
    refused(
        c.open(&signed(&format!("{}{ragged}", c.head), &c.alice.signer)),
        "whole groups of three bytes",
    );

    // The type is one the protocol defines.
    let typed = |tag: &str| c.sealing(&group('Z', &format!("{tag}{}4BAA", c.field)));
    refused(c.open(&typed("XABC")), "of no type the protocol defines");
    refused(c.open(&typed("XSCs")), "of no type the protocol defines");
    refused(c.open(&typed("0KSC")), "of no type the protocol defines");
    // The types of later stages are named, and not read.
    for (tag, kind) in [
        ("XCTL", Kind::Control),
        ("XHOP", Kind::Hop),
        ("XPAD", Kind::Padding),
        ("XRFI", Kind::Invite),
        ("XRFA", Kind::Accept),
        ("XRFD", Kind::Decline),
    ] {
        let payload = c.open(&typed(tag)).unwrap();
        assert_eq!(payload.kind, kind);
        assert_eq!(kind.code(), tag);
        refused(
            payload.application(),
            &format!("type {tag} is not read in this stage"),
        );
    }
    assert_eq!(Kind::Application.code(), "XSCS");
}

#[test]
fn the_applications_bytes_are_one_primitive_in_one_group_after_the_padding() {
    let c = case();
    let with =
        |after_sender: &str| c.sealing(&group('Z', &format!("XSCS{}{after_sender}", c.field)));
    let stream = group('A', &bytes(b"hello"));
    assert_eq!(c.body(&with(&format!("4BAA{stream}"))).unwrap(), b"hello");
    // Padding of any size and content is dropped.
    for pad in [&b"x"[..], b"xy", b"xyz", &[0u8; 300], &[0xff; 5000]] {
        assert_eq!(
            c.body(&with(&format!("{}{stream}", bytes(pad)))).unwrap(),
            b"hello"
        );
    }
    // No bytes at all is a body too.
    assert_eq!(
        c.body(&with(&format!("4BAA{}", group('A', "4BAA"))))
            .unwrap(),
        b""
    );

    refused(
        c.body(&with(&stream)),
        "a count code where a primitive is expected",
    );
    refused(
        c.body(&with(&format!("4AAA{stream}"))),
        "the padding field is a primitive of the B family",
    );
    refused(
        c.body(&with(&format!("7AABAAAA{stream}"))),
        "the padding field is empty, which is written 4BAA",
    );
    refused(c.body(&with("4BAA")), "does not start with a count code");
    refused(
        c.body(&with(&format!("4BAA{}", bytes(b"hello")))),
        "does not start with a count code",
    );
    refused(
        c.body(&with(&format!("4BAA{}", group('J', &bytes(b"hello"))))),
        "the application's bytes starts with the count code -A",
    );
    refused(
        c.body(&with(&format!("4BAA{stream}4BAA"))),
        "the count code of the application's bytes counts",
    );
    refused(c.body(&with("4BAA-AAA")), "ends inside a primitive");
    refused(
        c.body(&with(&format!(
            "4BAA{}",
            group('A', &format!("{}4BAA", bytes(b"hello")))
        ))),
        "one primitive, and more follows",
    );
    refused(
        c.body(&with(&format!("4BAA{}", group('A', &cesr::digest(b"x"))))),
        "the application's bytes is a primitive of the B family",
    );
    refused(
        c.body(&with(&format!("4BAA{}", group('A', "7AABAAAA")))),
        "the application's bytes is empty, which is written 4BAA",
    );
}

#[test]
fn an_identifier_is_a_did_or_a_urn_and_nothing_more() {
    for good in [
        "did:peer:4zQmUL61Nc1F7ioiKxHNqwnJXX4srhFsKKPo6TrCmhM3dfpq",
        "did:web:example.com",
        "did:webs:example.com%3A8080:dws:EKYGGh-FtAphGmSZbsuBs_t4qpsjYJ2ZqvMKluq9OxmP",
        "did:a:b",
        "did:x::a",
        "did:x1:a.b-c_d",
        "urn:keri:EKYGGh-FtAphGmSZbsuBs_t4qpsjYJ2ZqvMKluq9OxmP",
        "URN:Ab:x",
        "urn:a-b:c/d:e@f!$&'()*+,;=~",
        "urn:ab:%2F",
    ] {
        assert_eq!(Vid::new(good).unwrap().as_str(), good);
    }
    for bad in [
        "",
        "did",
        "did:",
        "did:a",
        "did:a:",
        "did:A:b",
        "did::b",
        "did:a:b:",
        "DID:a:b",
        "did:a:b c",
        "did:a:b#key-1",
        "did:a:b/path",
        "did:a:b?q=1",
        "did:a:%zz",
        "did:a:b%2",
        "did:a:é",
        "urn",
        "urn:ab",
        "urn:ab:",
        "urn:a:c",
        "urn:-ab:c",
        "urn:ab-:c",
        "urn:a_b:c",
        "urn:abcdefghijklmnopqrstuvwxyz0123456:c",
        "urn:ab:/c",
        "urn:ab:c?+r",
        "urn:ab:c?=q",
        "urn:ab:c#f",
        "urn:ab:c d",
        "urn:ab:%2",
        "urx:ab:c",
        "https://example.com",
    ] {
        refused(Vid::new(bad), "a DID or a URN");
    }
}
