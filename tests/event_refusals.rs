//! A refusal test for each check of `event` that no other test reaches (test plan 3.1): the
//! builders' own terms, the version and fields of an event read whole, and each group of
//! attachments read off a stream. Each test breaks one rule and expects that rule's error.

use openkeri::event::{
    incept, incept_as, interact, rotate, rotate_as, Event, Format, Inception, Message, Rotation,
};
use openkeri::keys::{key_digest, Signer};
use openkeri::registry::Blinded;
use openkeri::said::{self, Kind};
use openkeri::threshold::Threshold;
use serde_json::{json, Value};

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn terms() -> Inception {
    Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    )
}

fn refused<T: std::fmt::Debug>(result: openkeri::error::Result<T>, expected: &str) {
    match result {
        Err(e) => assert!(
            e.0.contains(expected),
            "expected '{expected}', got '{}'",
            e.0
        ),
        Ok(value) => panic!("expected '{expected}', got {value:?}"),
    }
}

/// The inception of key 1 in `format`, its text, and its text with one signature attached.
fn icp_in(format: Format) -> (Event, String, String) {
    let icp = incept_as(&terms(), format).unwrap();
    let text = icp.text();
    let signed = Message::new(icp.clone(), vec![signer(1).sign_indexed(&icp.raw, 0)]);
    let attached = signed.attachments().unwrap();
    (icp, text, attached)
}

/// The text of one indexed signature by key 1 over the event: the group's body after its
/// four-character count code.
fn indexed_text(signed_attachments: &str) -> String {
    signed_attachments[4..].to_string()
}

/// A sequence number as a primitive: 24 characters.
const SN0: &str = "0AAAAAAAAAAAAAAAAAAAAAAA";

// The builders.

#[test]
fn an_identifier_that_is_its_key_has_exactly_one_key() {
    let mut terms = terms();
    terms.self_addressing = false;
    terms.keys.push(signer(3).public_key());
    terms.threshold = Threshold::Simple(1);
    refused(
        incept(&terms),
        "an identifier that is its key has exactly one key",
    );
}

fn rotation(icp: &Event) -> Rotation {
    Rotation {
        pre: icp.pre().into(),
        sn: 1,
        prior: icp.said().into(),
        keys: vec![signer(2).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&signer(3).public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    }
}

#[test]
fn a_rotation_is_not_the_first_event() {
    let icp = incept(&terms()).unwrap();
    refused(
        rotate(&Rotation {
            sn: 0,
            ..rotation(&icp)
        }),
        "a rotation is not the first event",
    );
}

#[test]
fn a_version_1_rotation_holds_no_configuration_traits() {
    let icp = incept(&terms()).unwrap();
    refused(
        rotate_as(
            &Rotation {
                config: vec!["DND".into()],
                ..rotation(&icp)
            },
            Format::V1,
        ),
        "a version 1 rotation holds no configuration traits",
    );
}

#[test]
fn an_interaction_is_not_the_first_event() {
    let icp = incept(&terms()).unwrap();
    refused(
        interact(icp.pre(), 0, icp.said(), vec![]),
        "an interaction is not the first event",
    );
}

// An event read whole.

/// The inception's fields with `v` replaced, digested again, read back.
fn with_version(v: &str) -> openkeri::error::Result<Event> {
    let icp = incept(&terms()).unwrap();
    let mut ked = icp.ked.clone();
    ked.insert("v".into(), Value::String(v.into()));
    let ked = said::saidify(&ked, &["d", "i"])?;
    Event::from_sad(ked)
}

#[test]
fn a_version_1_string_in_the_cesr_kind_is_refused() {
    // The version string parser refuses this text first; the format it states is refused too.
    refused(
        with_version("KERI10CESR000000_"),
        "a native message states the version of its code table",
    );
    refused(
        Format::of(&said::Version::v1("KERI", Kind::Cesr, 0)),
        "is not one this crate reads",
    );
}

#[test]
fn an_event_of_another_protocol_is_refused() {
    refused(
        with_version("KEXI10JSON000000_"),
        "does not name the KERI or ACDC protocol",
    );
}

#[test]
fn a_version_2_message_of_an_unknown_kind_is_refused() {
    let icp = incept_as(&terms(), Format::v2(Kind::Json)).unwrap();
    let mut ked = icp.ked.clone();
    ked.insert("t".into(), json!("xyz"));
    refused(
        Event::from_sad(ked),
        "a version 2 'xyz' message is not one this crate reads as an event",
    );
}

#[test]
fn a_version_1_message_of_an_unknown_kind_is_read_as_it_is() {
    let mut ked = said::Sad::new();
    ked.insert("v".into(), json!("KERI10JSON000000_"));
    ked.insert("t".into(), json!("xyz"));
    ked.insert("d".into(), json!(""));
    let ked = said::saidify(&ked, &["d"]).unwrap();
    let event = Event::from_sad(ked).unwrap();
    assert_eq!(event.ilk(), "xyz");
}

#[test]
fn an_event_with_no_version_2_form_is_not_reformatted() {
    let icp = incept(&terms()).unwrap();
    let issuance = openkeri::tel::issue(
        icp.said(),
        "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q",
        "2027-01-01T00:00:00.000000+00:00",
    )
    .unwrap();
    refused(
        issuance.reformat(Format::v2(Kind::Json)),
        "a 'iss' message has no version 2 form in this crate",
    );
}

#[test]
fn blinded_blocks_have_no_version_1_code() {
    let icp = incept(&terms()).unwrap();
    let mut message = Message::new(icp, vec![]);
    message.blinded = vec![Blinded {
        d: String::new(),
        u: String::new(),
        td: String::new(),
        ts: String::new(),
        bound: None,
    }];
    refused(
        message.attachments(),
        "the version 1.00 count code table has no code for blinded blocks",
    );
}

#[test]
fn an_endorser_signing_again_with_another_key_adds_it() {
    let icp = incept(&terms()).unwrap();
    let mut message = Message::new(icp.clone(), vec![]);
    let at = Some((0, icp.said().to_string()));
    message.endorse(
        icp.pre().into(),
        at.clone(),
        vec![signer(1).sign_indexed(&icp.raw, 0)],
    );
    message.endorse(
        icp.pre().into(),
        at.clone(),
        vec![signer(1).sign_indexed(&icp.raw, 0)],
    );
    message.endorse(
        icp.pre().into(),
        at,
        vec![signer(4).sign_indexed(&icp.raw, 1)],
    );
    assert_eq!(message.endorsements.len(), 1);
    assert_eq!(message.endorsements[0].signatures.len(), 2);
}

// Attachments read off a stream.

#[test]
fn a_receipt_couple_with_another_kind_of_signature_is_refused() {
    let (icp, text, _) = icp_in(Format::V1);
    // A key and a digest where its signature goes.
    let stream = format!("{text}-CAB{}{}", signer(3).public_key(), icp.said());
    refused(
        Message::parse_stream(&stream),
        "expected a '0B' primitive, found 'E'",
    );
}

#[test]
fn a_group_that_holds_part_of_an_item_is_refused() {
    let (_, text, _) = icp_in(Format::v2(Kind::Json));
    // Version 2 counts in quadlets: a key alone is half a receipt couple.
    let stream = format!("{text}-MAL{}", signer(3).public_key());
    refused(
        Message::parse_bytes(stream.as_bytes()),
        "does not hold whole items",
    );
}

#[test]
fn a_second_seal_source_couple_is_a_seal_beside_the_first() {
    let (icp, text, attached) = icp_in(Format::V1);
    let couple = format!("{SN0}{}", icp.said());
    let stream = format!("{text}{attached}-GAC{couple}{couple}");
    let messages = Message::parse_stream(&stream).unwrap();
    assert_eq!(messages[0].seal_source, Some((0, icp.said().to_string())));
    assert_eq!(messages[0].seals.len(), 1);
}

#[test]
fn receipt_quadruples_that_are_not_whole_are_refused() {
    let (icp, text, _) = icp_in(Format::v2(Kind::Json));
    // An identifier alone, under the version 2 code for receipt quadruples.
    let stream = format!("{text}-NAL{}", icp.pre());
    refused(
        Message::parse_bytes(stream.as_bytes()),
        "the receipt quadruples are not whole",
    );
}

#[test]
fn a_receipt_quadruple_of_the_wrong_parts_is_refused() {
    let (icp, text, _) = icp_in(Format::v2(Kind::Json));
    // A digest where the indexed signature goes. The reader, which knows the parts of a
    // quadruple, refuses it before the quadruple is read.
    let stream = format!("{text}-NAn{}{SN0}{}{}", icp.pre(), icp.said(), icp.said());
    refused(
        Message::parse_bytes(stream.as_bytes()),
        "the text ends inside an indexed signature",
    );
}

#[test]
fn signature_groups_that_are_not_whole_are_refused() {
    let (icp, text, _) = icp_in(Format::v2(Kind::Json));
    // Version 2's last-establishment signature group: an identifier and no group after it.
    let stream = format!("{text}-YAL{}", icp.pre());
    refused(
        Message::parse_bytes(stream.as_bytes()),
        "the signature groups are not whole",
    );
}

#[test]
fn a_signature_group_that_does_not_end_with_a_group_is_refused() {
    let (icp, text, _) = icp_in(Format::v2(Kind::Json));
    let stream = format!("{text}-YAW{}{}", icp.pre(), icp.said());
    refused(
        Message::parse_bytes(stream.as_bytes()),
        "a signature group ends with a group of indexed signatures",
    );
}

#[test]
fn a_signature_group_that_ends_with_witness_signatures_is_refused() {
    let (icp, text, attached) = icp_in(Format::V1);
    // A version 1 last-establishment group whose signatures are under the witness code.
    let witnessed = format!("-BAB{}", indexed_text(&attached));
    let stream = format!("{text}{attached}-HAB{}{witnessed}", icp.pre());
    refused(
        Message::parse_stream(&stream),
        "a '-H' signature group ends with a group of controller indexed signatures, not '-B'",
    );
}

#[test]
fn pathed_material_that_does_not_start_with_its_path_is_refused() {
    let (_, text, attached) = icp_in(Format::V1);
    // Pathed material, one group long in quadlets, holding only a group of signatures.
    let body = attached.clone();
    let stream = format!("{text}{attached}-LA{}{body}", count2(body.len() / 4));
    refused(
        Message::parse_stream(&stream),
        "pathed material starts with its path",
    );
}

/// Two base64 characters counting `n`.
fn count2(n: usize) -> String {
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    format!("{}{}", B64[n / 64] as char, B64[n % 64] as char)
}

fn genus_v2() -> String {
    openkeri::cesr::Counter::genus_version(2, 0)
        .unwrap()
        .text()
        .unwrap()
}

#[test]
fn an_enclosed_message_of_two_primitives_is_refused() {
    let icp = incept_as(&terms(), Format::v2(Kind::Json)).unwrap();
    let held = openkeri::cesr::Primitive::variable('B', &icp.raw)
        .unwrap()
        .text()
        .unwrap();
    let body = format!("{held}{}", icp.said());
    let stream = format!(
        "{}{}{body}",
        genus_v2(),
        openkeri::cesr::counter('H', body.len() / 4).unwrap()
    );
    refused(
        Message::parse_bytes(stream.as_bytes()),
        "an enclosed message is one primitive that holds its bytes",
    );
}

#[test]
fn an_enclosed_primitive_with_more_than_its_message_is_refused() {
    let icp = incept_as(&terms(), Format::v2(Kind::Json)).unwrap();
    let mut raw = icp.raw.clone();
    raw.extend_from_slice(b"{}");
    let held = openkeri::cesr::Primitive::variable('B', &raw)
        .unwrap()
        .text()
        .unwrap();
    let stream = format!(
        "{}{}{held}",
        genus_v2(),
        openkeri::cesr::counter('H', held.len() / 4).unwrap()
    );
    refused(
        Message::parse_bytes(stream.as_bytes()),
        "the enclosed primitive does not hold one whole message",
    );
}

// Pathed material.

use openkeri::event::Pathed;

#[test]
fn pathed_material_on_a_part_that_is_not_a_message_reads_back() {
    let icp = incept(&terms()).unwrap();
    let mut message = Message::new(icp.clone(), vec![]);
    let mut part = Pathed::new("-k");
    part.signatures = vec![signer(1).sign_indexed(&icp.raw, 0)];
    message.pathed = vec![part];
    let stream = format!("{}{}", icp.text(), message.attachments().unwrap());
    let read = Message::parse_stream(&stream).unwrap();
    assert_eq!(read[0].pathed, message.pathed);
}

#[test]
fn pathed_material_inside_a_part_that_is_not_a_message_is_refused() {
    let icp = incept(&terms()).unwrap();
    let mut message = Message::new(icp.clone(), vec![]);
    let mut inner = Pathed::new("-0");
    inner.signatures = vec![signer(1).sign_indexed(&icp.raw, 0)];
    let mut part = Pathed::new("-k");
    part.pathed = vec![inner];
    message.pathed = vec![part];
    let stream = format!("{}{}", icp.text(), message.attachments().unwrap());
    refused(
        Message::parse_stream(&stream),
        "pathed material holds pathed material only for a part that is a message",
    );
}

// The branches of `event` that no test takes, and why no input reaches them (measured on 19
// December 2026 with `cargo llvm-cov --branch`; line numbers in `src/event.rs` at that time).
//
// - `said_labels`, an inception with no `i` field (43): every inception and registry inception
//   is held to its fields, `i` among them, before its digest is checked.
// - `from_sad`, a protocol other than KERI or ACDC (167): `Version::parse` refuses the version
//   string first.
// - `from_bytes`, a version string naming another kind than the bytes (217): the event is
//   serialized again in the kind its version string names, and those bytes differ from the
//   bytes given, which is refused first.
// - `attach`, an element of another kind in a group of indexed signatures or source couples
//   (981, 1007, 1084), a receipt quadruple of the wrong parts (1038), and a signature group
//   ending with another group than controller signatures (1074): the stream reader knows the
//   parts of each group and refuses these while reading it; the first three are
//   `unreachable!`.
