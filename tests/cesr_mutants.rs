//! Tests that kill the mutants of `src/cesr.rs` and `src/stream.rs` that no other test caught
//! (test plan 3.2). Each test holds the code to one behaviour that a mutant of it changes. The
//! mutants no test can catch, because they change nothing a caller can observe, are listed with
//! the reason at the end of the file.

use openkeri::cesr::{
    b64_decode, instant, Contents, Counter, GroupKind, IndexedSignature, Primitive, Table,
};
use openkeri::keys::Algorithm;
use openkeri::stream::{annotate, frames, Frame, Group, Reader};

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

// cesr

#[test]
fn base64_text_one_past_a_whole_group_is_refused() {
    // Five characters: one group of four and a lone character, which encodes no whole byte, even
    // when, as `A`, it carries only zero bits.
    refused(
        b64_decode("AAAAA"),
        "Base64 text of this length encodes no whole number of bytes",
    );
    refused(
        b64_decode("A"),
        "Base64 text of this length encodes no whole number of bytes",
    );
}

#[test]
fn a_count_code_or_an_op_code_where_a_primitive_belongs_is_named() {
    refused(
        Primitive::parse_text("-AAB"),
        "the text starts with a count code where a primitive is expected",
    );
    refused(
        Primitive::parse_text("_AAA"),
        "the text starts with an op code, and none is defined",
    );
}

#[test]
fn a_variable_primitive_of_1500_bytes_takes_the_small_code() {
    // 1,500 bytes are 500 three-byte groups, under the 4,096 a small code's two soft characters
    // count to.
    let primitive = Primitive::variable('B', &[0u8; 1500]).unwrap();
    assert_eq!(primitive.code, "4B");
    let large = Primitive::variable('B', &[0u8; 12288]).unwrap();
    assert_eq!(large.code, "7AAB");
}

#[test]
fn a_tag_of_eleven_characters_takes_the_code_z() {
    let tag = Primitive::tag("abcdefghijk").unwrap();
    assert_eq!(tag.code, "Z");
    assert_eq!(tag.soft, "abcdefghijk");
    assert_eq!(tag.text().unwrap(), "Zabcdefghijk");
}

#[test]
fn an_instant_at_23_59_with_a_half_hour_offset_is_read() {
    // 23:59 at +05:30 is 18:29 UTC: 1,796,581,740 seconds after 1970.
    assert_eq!(
        instant("2026-12-06T23:59:00.000000+05:30").unwrap(),
        1_796_581_740_000_000
    );
    assert_eq!(
        instant("2026-12-06T18:29:00.000000+00:00").unwrap(),
        1_796_581_740_000_000
    );
    refused(
        instant("2026-12-06T24:00:00.000000+00:00"),
        "is not a date and time",
    );
    refused(
        instant("2026-12-06T23:60:00.000000+00:00"),
        "is not a date and time",
    );
}

#[test]
fn an_ed25519_signature_at_index_64_takes_the_big_code() {
    // One character holds an index to 63; 64 needs the four-character code `2A`, with two
    // characters for each index (`BA` is 64).
    let text = IndexedSignature::both(64, vec![0u8; 64]).encode().unwrap();
    assert_eq!(text.len(), 92);
    assert!(text.starts_with("2ABABA"), "{text}");
    let small = IndexedSignature::both(63, vec![0u8; 64]).encode().unwrap();
    assert_eq!(small.len(), 88);
    assert!(small.starts_with("A_"), "{small}");
}

#[test]
fn an_ed448_signature_whose_other_index_is_64_takes_the_big_code() {
    // The short code `0A` has one character for each index; an other index of 64 needs `3A`,
    // with three characters for each.
    let signature = IndexedSignature {
        index: 0,
        ondex: Some(64),
        raw: vec![0u8; 114],
        algorithm: Algorithm::Ed448,
    };
    let text = signature.encode().unwrap();
    assert_eq!(text.len(), 160);
    assert!(text.starts_with("3AAAAABA"), "{text}");
    let small = IndexedSignature {
        ondex: Some(63),
        ..signature
    };
    let text = small.encode().unwrap();
    assert_eq!(text.len(), 156);
    assert!(text.starts_with("0AA_"), "{text}");
}

#[test]
fn the_version_1_table_holds_the_generic_message_and_enclosed_message_groups() {
    let kind = |name, allows_override| GroupKind {
        name,
        counts_groups: true,
        contents: Contents::Mixed,
        item: 0,
        nested: false,
        allows_override,
        since: 0,
    };
    assert_eq!(Table::V1.group('T'), Some(kind("generic group", true)));
    assert_eq!(
        Table::V1.group('U'),
        Some(kind("message with attachments", true))
    );
    assert_eq!(
        Table::V1.group('W'),
        Some(kind("enclosed non-native message", false))
    );
}

// stream

#[test]
fn an_unknown_version_1_count_code_in_a_stream_of_version_1_00_is_refused_as_such() {
    // The stream states no later minor version, so the code is simply not in the table.
    let mut reader = Reader::new(b"-JAB");
    let refused = reader.next_frame().unwrap_err();
    assert_eq!(
        refused.0,
        "the count code '-J' is not in the version 1.00 table"
    );
}

/// A digest primitive: `E` and 43 characters.
const DIGEST: &str = "EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// A sequence number primitive: `0A` and 22 characters.
const NUMBER: &str = "0AAAAAAAAAAAAAAAAAAAAAAA";

#[test]
fn a_group_of_two_receipt_quadruples_gives_eight_elements() {
    let signature = "A".repeat(88);
    let quadruple = format!("{DIGEST}{NUMBER}{DIGEST}{signature}");
    let group = Group {
        counter: Counter::new('D', 2).unwrap(),
        table: Table::V1,
        text: quadruple.repeat(2),
        binary: false,
    };
    let elements = group.elements().unwrap();
    assert_eq!(elements.len(), 8);
    for (i, element) in elements.iter().enumerate() {
        let indexed = matches!(element, openkeri::stream::Element::Indexed(_));
        assert_eq!(indexed, i % 4 == 3, "element {i}: {element:?}");
    }
}

#[test]
fn an_annotated_nested_group_is_set_in_one_level_further() {
    // Attachments (23 groups of four) holding one controller indexed signature.
    let signature = "A".repeat(88);
    let stream = format!("-VAX-AAB{signature}");
    let expected = format!(
        "\n-VAX  # attachments, count 23\n  -AAB  # controller indexed signatures, count 1\n    {signature}  # code A, index 0\n"
    );
    assert_eq!(annotate(stream.as_bytes()).unwrap(), expected);
}

#[test]
fn a_stream_that_is_not_annotated_is_read_as_it_stands() {
    // Text that starts with a count code is not annotated, so its line feed stays.
    let reader = Reader::new(b"-VAA\n");
    assert_eq!(reader.bytes(), b"-VAA\n");
}

#[test]
fn a_reader_states_the_minor_version_it_reads() {
    assert_eq!(Reader::new(b"").minor(), 0);
    // `-_AAA` with major `B` (1) and minor `AC` (2).
    let mut reader = Reader::new(b"-_AAABAC");
    assert!(matches!(
        reader.next_frame().unwrap(),
        Some(Frame::GenusVersion(_))
    ));
    assert_eq!(reader.minor(), 2);
}

#[test]
fn a_lower_case_letter_does_not_start_a_frame() {
    // `a` starts with the bits `011`, as `{` does, but it does not start a JSON map.
    let mut reader = Reader::new(b"abc");
    refused(
        reader.next_frame(),
        "the stream does not start a frame at byte 0",
    );
}

#[test]
fn a_field_map_of_just_its_version_string_is_framed() {
    // `{"v":"` and a version 1 string of 17 characters stating 23 (0x17) bytes.
    let v1 = b"{\"v\":\"KERI10JSON000017_";
    assert_eq!(v1.len(), 23);
    let read = frames(v1).unwrap();
    assert_eq!(read.len(), 1);
    let Frame::Message(body) = &read[0] else {
        panic!("{read:?}");
    };
    assert_eq!(body.bytes, v1);
    // A version 2 string is 19 characters: `AAAZ` states 25 bytes.
    let v2 = b"{\"v\":\"KERICAACAAJSONAAAZ.";
    assert_eq!(v2.len(), 25);
    let read = frames(v2).unwrap();
    assert_eq!(read.len(), 1);
    let Frame::Message(body) = &read[0] else {
        panic!("{read:?}");
    };
    assert_eq!(body.bytes, v2);
}

/// A version 2 string is 19 characters, so a field map that starts with one and states a size
/// that ends inside it frames a message that does not hold its own version string. The reader
/// framed it, and refused only the stray bytes after it.
#[test]
fn a_version_2_field_map_that_ends_inside_its_version_string_is_refused() {
    for v2 in [
        &b"{\"v\":\"KERICAACAAJSONAAAY."[..],
        &b"{\"v\":\"KERICAACAAJSONAAAX."[..],
    ] {
        let mut reader = Reader::new(v2);
        refused(reader.next_frame(), "holds the version string itself");
    }
    // A version 1 field map one byte short of its version string.
    refused(
        frames(b"{\"v\":\"KERI10JSON000016_"),
        "holds the version string itself",
    );
}

#[test]
fn a_native_version_inside_a_group_other_than_a_native_message_leaves_the_table() {
    // Version 1.00 attachments of four groups of four, holding a tag that reads as a native
    // message's version (`KERI`, version 2.00, table 2.00) and then a three-character tag. Only
    // `-F` and `-G` start a native message, so the table stays version 1.
    let mut reader = Reader::new(b"-VAE0OKERICAACAAXabc");
    let Some(Frame::Group(group)) = reader.next_frame().unwrap() else {
        panic!("expected a group");
    };
    assert_eq!(group.table, Table::V1);
    assert_eq!(group.text, "0OKERICAACAAXabc");
    assert_eq!(reader.table(), Table::V1);
}

// Mutants of src/cesr.rs and src/stream.rs that no test can catch, and why (cargo-mutants 27.1.0, 20 December 2026; line numbers at main 5ac0b86).
//
// Each `|` below joins values whose set bits do not overlap, so `^` gives the same value.
// - cesr.rs 50:13 `|` with `^` in `b64_encode`: the first byte shifted 16 and the second shifted 8 share no bits.
// - cesr.rs 51:13 `|` with `^` in `b64_encode`: the third byte takes the low 8 bits, which the two shifted bytes leave zero.
// - cesr.rs 102:20 `|` with `^` in `ascii_to_int`: `n << 6` has its low 6 bits zero, and a Base64 value is below 64.
// - cesr.rs 934:41 `|` with `^` in `Counter::genus_version`: the major is shifted 12, and the minor is checked below 4,096 just above.
//
// - cesr.rs 74:18 `<` with `<=` in `b64_decode_ascii`: with `whole` 3 the mask is `(1 << 0) - 1`, zero,
//   so the unused-bits test is false either way.
// - cesr.rs 540:55 `*` with `/` in `instant`: it is the `*` that gives the offset its sign, by
//   `-1` or `1`, and dividing by either gives the same as multiplying by it.
