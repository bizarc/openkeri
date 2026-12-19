//! A test for each check of `stream` that no other test reaches (test plan 3.1): frames of each
//! kind, groups read in the binary domain, the elements of a group, and annotated streams. Each
//! refusal test breaks one rule and expects that rule's error.

use openkeri::cesr::{to_binary, Counter};
use openkeri::event::{incept, Event, Inception, Message};
use openkeri::keys::{key_digest, Signer};
use openkeri::said::Kind;
use openkeri::stream::{annotate, cut, Element, Frame, Reader};

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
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

fn icp() -> Event {
    incept(&Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    ))
    .unwrap()
}

/// The first frame of `bytes`.
fn first(bytes: &[u8]) -> openkeri::error::Result<Option<Frame>> {
    Reader::new(bytes).next_frame()
}

/// A sequence number as a primitive: 24 characters.
const SN0: &str = "0AAAAAAAAAAAAAAAAAAAAAAA";

// Frames.

#[test]
fn a_genus_other_than_keri_acdc_is_refused() {
    refused(
        first(b"-_AABCAA"),
        "the genus 'AAB' is not KERI/ACDC, the one this crate holds",
    );
}

#[test]
fn bytes_that_start_no_frame_are_refused() {
    // `A` has the start bits 010, which only `_` uses among them.
    refused(
        first(b"AAAA"),
        "the stream does not start a frame at byte 0",
    );
    // `0` has the start bits 001, which only `-` uses among them.
    refused(
        first(b"0AAA"),
        "the stream does not start a frame at byte 0",
    );
}

#[test]
fn a_stream_that_ends_inside_a_field_map_is_refused() {
    let text = icp().text();
    refused(
        first(&text.as_bytes()[..60]),
        "the stream ends inside a field map",
    );
}

#[test]
fn control_bytes_between_frames_are_skipped() {
    let icp = icp();
    let message = Message::new(icp.clone(), vec![signer(1).sign_indexed(&icp.raw, 0)]);
    let stream = format!("{}\n\r\n{}", icp.text(), message.attachments().unwrap());
    assert_eq!(Message::parse_stream(&stream).unwrap(), [message]);
}

#[test]
fn a_text_group_of_characters_outside_base64_is_refused() {
    // The ESSR payload of version 1 is counted in quadlets and carried whole.
    refused(
        first(b"-ZAB!AAA"),
        "the group '-Z' frames 4 characters, and they are not all Base64",
    );
}

#[test]
fn a_native_message_of_another_protocol_does_not_state_a_table() {
    // A `-F` group of a stream that states no table, starting as a native message of a
    // protocol other than KERI or ACDC, is read under version 1, as a transferable indexed
    // signature group, whose first element here is a tag.
    let mut reader = Reader::new(b"-FAB0OXXXXCAACAAAAAAAAAA");
    let read = reader.next_frame();
    assert_eq!(reader.table(), openkeri::cesr::Table::V1);
    refused(
        read,
        "a 'A' primitive is 44 characters, and the text ends before that",
    );
}

// Groups in the binary domain.

#[test]
fn attachments_in_binary_read_as_in_text() {
    let icp = icp();
    let mut message = Message::new(icp.clone(), vec![signer(1).sign_indexed(&icp.raw, 0)]);
    message.endorse(
        icp.pre().into(),
        Some((0, icp.said().to_string())),
        vec![signer(1).sign_indexed(&icp.raw, 0)],
    );
    let mut stream = icp.raw.clone();
    stream.extend(to_binary(&message.attachments().unwrap()).unwrap());
    assert_eq!(Message::parse_bytes(&stream).unwrap(), [message]);
}

#[test]
fn receipt_quadruples_in_binary_read_as_in_text() {
    let icp = icp();
    let signature = signer(1).sign_indexed(&icp.raw, 0).encode().unwrap();
    let quadruple = format!("-DAB{}{SN0}{}{signature}", icp.pre(), icp.said());
    let mut stream = icp.raw.clone();
    stream.extend(to_binary(&quadruple).unwrap());
    let read = Message::parse_bytes(&stream).unwrap();
    assert_eq!(read[0].endorsements.len(), 1);
    assert_eq!(
        read,
        Message::parse_stream(&format!("{}{quadruple}", icp.text())).unwrap()
    );
}

// The elements of a group.

fn group(text: &[u8]) -> openkeri::stream::Group {
    match first(text).unwrap() {
        Some(Frame::Group(group)) => group,
        other => panic!("expected a group, got {other:?}"),
    }
}

#[test]
fn a_genus_and_version_code_inside_a_group_that_keeps_its_table_is_an_element() {
    let genus = Counter::genus_version(2, 0).unwrap().text().unwrap();
    // Pathed material holds two quadlets: the genus and version code.
    let elements = group(format!("-LAC{genus}").as_bytes()).elements().unwrap();
    assert!(matches!(&elements[..], [Element::GenusVersion(_)]));
    // One that comes after a primitive is an element too.
    let elements = group(format!("-LAE1AAFAAAA{genus}").as_bytes())
        .elements()
        .unwrap();
    assert!(matches!(
        &elements[..],
        [Element::Primitive(_), Element::GenusVersion(_)]
    ));
}

#[test]
fn a_nested_group_that_runs_past_its_group_is_refused() {
    // Pathed material one quadlet long, holding a count of 25 quadlets of attachments.
    refused(
        group(b"-LAB-VAZ").elements(),
        "a nested group runs past the end of the group that holds it",
    );
}

// Annotated streams.

#[test]
fn a_group_carried_whole_is_annotated_as_it_stands() {
    let annotated = annotate(b"-ZAA-ZABAAAA").unwrap();
    assert_eq!(annotated.matches("-Z").count(), 2);
    assert_eq!(annotated.matches("carried whole").count(), 1);
}

#[test]
fn an_empty_group_of_a_code_the_table_does_not_list_is_annotated_with_no_body() {
    // Version 2 lifts off a group of a code it does not list, since every count is of
    // quadlets; `-d` is one, here with nothing in it.
    let genus = Counter::genus_version(2, 0).unwrap().text().unwrap();
    let annotated = annotate(format!("{genus}-dAA").as_bytes()).unwrap();
    assert!(annotated.contains("-dAA  # a code the table does not list, count 0\n"));
    assert!(!annotated.contains("carried whole"));
}

#[test]
fn a_field_map_that_is_not_text_has_no_place_in_an_annotated_stream() {
    let cbor = icp().recast(Kind::Cbor).unwrap();
    refused(
        annotate(&cbor.raw),
        "a field map in CBOR is not text, and has no place in an annotated stream",
    );
}

#[test]
fn an_annotated_stream_is_not_cut() {
    let icp = icp();
    let annotated = annotate(icp.text().as_bytes()).unwrap();
    assert_eq!(cut(annotated.as_bytes()), (0, 0));
}
