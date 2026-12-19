//! A refusal test for each check of `cesr` that no other test reaches (test plan 3.1): Base64
//! text and binary, primitives, dates and times, indexed signatures and count codes. Each test
//! breaks one rule and expects that rule's error.

use openkeri::cesr::{
    b64_decode, datetime, datetime_of, instant, parse_counter, to_text, Counter, Indexed,
    IndexedSignature, Primitive,
};
use openkeri::keys::{Algorithm, Signer};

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

fn primitive(code: &str, soft: &str, raw: Vec<u8>) -> Primitive {
    Primitive {
        code: code.into(),
        soft: soft.into(),
        raw,
    }
}

/// A digest primitive in text: `E` and 43 characters.
const DIGEST: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";

// Base64 text and binary.

#[test]
fn base64_text_with_unused_bits_set_is_refused() {
    // `B` is 000001: one byte takes the first 8 of the 12 bits, and the last 4 must be zero.
    refused(b64_decode("AB"), "Base64 text has non-zero unused bits");
}

#[test]
fn binary_of_part_of_a_group_has_no_text_form() {
    refused(
        to_text(&[1, 2]),
        "binary is converted to text in whole groups of three bytes",
    );
}

// Primitives.

#[test]
fn a_code_outside_the_table_is_refused() {
    // The form of a large variable-size code with a kind letter the table does not have.
    refused(
        primitive("7AAZ", "", vec![]).text(),
        "'7AAZ' is not a primitive code of the table",
    );
}

#[test]
fn only_a_variable_size_primitive_of_the_a_family_is_base64_text() {
    let (digest, _) = Primitive::parse_text(DIGEST).unwrap();
    refused(
        digest.as_base64_text(),
        "a 'E' primitive is not Base64 text",
    );
    let bytes = Primitive::variable('B', b"abc").unwrap();
    refused(bytes.as_base64_text(), "is not Base64 text");
}

#[test]
fn a_variable_size_primitive_carries_no_soft_value() {
    refused(
        primitive("4B", "AB", vec![1, 2, 3]).text(),
        "a '4B' primitive carries its size, not a value",
    );
}

#[test]
fn a_variable_size_code_fits_its_number_of_bytes() {
    // `4B` has no lead bytes, so it holds a whole number of three-byte groups.
    refused(
        primitive("4B", "", vec![1, 2]).text(),
        "the code '4B' does not fit 2 bytes",
    );
}

#[test]
fn a_small_variable_size_code_holds_fewer_than_4096_groups() {
    refused(
        primitive("4B", "", vec![0; 3 * 4096]).text(),
        "12288 bytes are too many for the code '4B'",
    );
}

#[test]
fn a_fixed_size_code_carries_its_own_characters() {
    refused(
        primitive("1AAF", "AB", vec![]).text(),
        "the code '1AAF' carries 4 characters of its own, not 2",
    );
}

#[test]
fn binary_that_ends_inside_a_primitive_is_refused() {
    let binary = openkeri::cesr::to_binary(DIGEST).unwrap();
    refused(
        Primitive::parse_binary(&binary[..30]),
        "the bytes end inside a primitive",
    );
}

// Dates and times.

#[test]
fn an_offset_has_a_sign() {
    refused(
        datetime("2026-12-06T10:00:00.000000x00:00"),
        "is not a date and time with microseconds and an offset",
    );
}

#[test]
fn a_date_and_time_out_of_range_is_refused() {
    for iso in [
        "2026-13-06T10:00:00.000000+00:00",
        "2026-12-00T10:00:00.000000+00:00",
        "2026-12-06T24:00:00.000000+00:00",
        "2026-12-06T10:60:00.000000+00:00",
    ] {
        refused(instant(iso), "is not a date and time");
    }
}

#[test]
fn a_negative_offset_is_behind_utc() {
    let utc = instant("2026-12-06T15:30:00.000000+00:00").unwrap();
    let behind = instant("2026-12-06T10:00:00.000000-05:30").unwrap();
    assert_eq!(utc, behind);
}

#[test]
fn a_date_and_time_primitive_of_the_wrong_length_is_refused() {
    refused(
        datetime_of("1AAG2026-12-06"),
        "expected a date and time under the code '1AAG'",
    );
}

// Indexed signatures.

fn signature() -> Vec<u8> {
    Signer::from_seed(&[1; 32], true).sign(b"event")
}

#[test]
fn an_indexed_signature_of_the_wrong_length_is_refused() {
    refused(
        Indexed {
            code: "A".into(),
            index: 0,
            ondex: None,
            raw: vec![0; 63],
        }
        .text(),
        "a signature under the code 'A' is 64 bytes, not 63",
    );
}

#[test]
fn a_code_for_both_indices_carries_one() {
    refused(
        Indexed {
            code: "A".into(),
            index: 0,
            ondex: Some(1),
            raw: signature(),
        }
        .text(),
        "the code 'A' says both indices are the same",
    );
}

#[test]
fn an_indexed_signature_with_padding_bits_set_is_refused() {
    let text = IndexedSignature::both(0, signature()).encode().unwrap();
    // The third character's first four bits are padding; `_` sets them.
    let broken = format!("{}_{}", &text[..2], &text[3..]);
    refused(
        Indexed::parse_text(&broken),
        "the indexed signature has non-zero padding bits",
    );
}

#[test]
fn binary_that_ends_inside_an_indexed_signature_is_refused() {
    let text = IndexedSignature::both(0, signature()).encode().unwrap();
    let binary = openkeri::cesr::to_binary(&text).unwrap();
    refused(
        Indexed::parse_binary(&binary[..40]),
        "the bytes end inside an indexed signature",
    );
}

#[test]
fn a_two_character_code_takes_the_big_form_for_a_large_other_index() {
    let signature = IndexedSignature {
        index: 0,
        ondex: Some(70),
        raw: vec![0; 114],
        algorithm: Algorithm::Ed448,
    };
    assert!(signature.encode().unwrap().starts_with("3A"));
}

#[test]
fn a_code_that_is_not_an_indexed_signature_code_is_refused() {
    refused(
        IndexedSignature::from_indexed(Indexed {
            code: "Z".into(),
            index: 0,
            ondex: None,
            raw: vec![],
        }),
        "'Z' is not an indexed signature code",
    );
}

// Count codes.

#[test]
fn a_count_code_letter_is_a_letter() {
    refused(
        Counter::new('1', 1),
        "'1' is not the letter of a count code",
    );
}

#[test]
fn a_table_version_is_in_range() {
    for (major, minor) in [(64, 0), (2, 4096)] {
        refused(
            Counter::genus_version(major, minor),
            "a table version is a major below 64 and a minor below 4,096",
        );
    }
}

#[test]
fn a_count_code_starts_with_a_dash() {
    refused(
        Counter::parse_text("AAAB"),
        "the text does not start with a count code",
    );
}

#[test]
fn binary_that_ends_inside_a_count_code_is_refused() {
    let binary = Counter::new('A', 1).unwrap().binary().unwrap();
    refused(
        Counter::parse_binary(&binary[..2]),
        "the bytes end inside a count code",
    );
}

#[test]
fn a_genus_and_version_code_is_not_a_count() {
    let text = Counter::genus_version(2, 0).unwrap().text().unwrap();
    refused(
        parse_counter(&text),
        "the text starts with a genus and version code, not a count",
    );
}
