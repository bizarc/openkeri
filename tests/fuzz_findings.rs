//! What the fuzz targets found, each as the smallest input that showed it, kept as an ordinary
//! test so that it runs with every `cargo test`. The same inputs sit under `fuzz/regressions/`,
//! where the fuzz crate's own test replays them through their targets.

use openkeri::cesr::Primitive;
use openkeri::event::Message;
use openkeri::stream;

/// Found by `cesr_primitive` on 18 December 2026 (and by nine other targets that read CESR).
/// `6F` is a variable-size code whose raw value is led by two zero bytes; a size of zero
/// leaves no room for them. The parser indexed past the empty body and panicked.
#[test]
fn a_variable_primitive_too_short_for_its_lead_bytes_is_refused() {
    let refused = Primitive::parse_text("6FAA1").unwrap_err();
    assert!(refused.0.contains("lead bytes"), "{refused}");
    assert!(Primitive::parse_binary(&openkeri::cesr::to_binary("6FAA").unwrap()).is_err());
    // A count code group holding one.
    assert!(stream::frames(b"-FAB5AAA").is_err());
    assert!(Message::parse_bytes(b"-FAB5AAA").is_err());
}

/// Found by `event_body` on 18 December 2026 (and by `tel`, `acdc` and `kel`). A group under
/// `-F` whose body starts `0O` is checked for a native message's version tag, and the check cut
/// the text at fixed byte offsets: inside a character of more than one byte it panicked.
#[test]
fn a_group_whose_version_tag_is_not_ascii_is_refused_without_a_panic() {
    let input: &[u8] = &[
        45, 70, 65, 95, 48, 79, 162, 162, 90, 162, 90, 162, 90, 88, 65, 162, 90, 162, 162, 90,
    ];
    assert!(Message::parse_bytes(input).is_err());
    let _ = stream::frames(input);
    let _ = stream::cut(input);
}

/// Finding 3 (`cesr_native`, 18 December 2026): the native form wrote each weight of a weighted
/// threshold reduced (`2/4` as `1s2`, `0/2` as `0`) and read one as it was written (`0s2` as
/// `0/2`), so a field map read from native bytes with an unreduced weight was written back as
/// other bytes, which read as another field map. The reader now checks and reduces each weight,
/// as keripy's `Tholder` does.
#[test]
fn a_native_threshold_with_an_unreduced_weight_round_trips() {
    let input = include_bytes!("findings/native-unreduced-weight.cesr");
    let read = openkeri::native::read(input).expect("reads");
    assert_eq!(read["nt"][1], "0");
    // The same bytes with a weight above 1 in place of `1s2` are refused.
    let text = std::str::from_utf8(input).expect("text");
    assert_eq!(text.matches("A1s2c0s2c1s2").count(), 1);
    let over = text.replace("A1s2c0s2c1s2", "A5s3c0s2c1s2");
    let refused = openkeri::native::read(over.as_bytes()).unwrap_err();
    assert!(
        refused.0.contains("is not a weight between 0 and 1"),
        "{refused}"
    );
    let written = openkeri::native::write(&read).expect("writes");
    let again = openkeri::native::read(written.as_bytes()).expect("reads back");
    assert_eq!(again, read, "the native form did not round trip");
}

/// Finding 7 (`cesr_stream`, a timeout): a field map whose version string states a size of zero
/// was framed as a message of no bytes, and the reader never moved past it.
#[test]
fn a_field_map_whose_version_states_too_small_a_size_is_refused() {
    for text in [
        "{\"KERI10JSON000000_\",oK",
        "{\"v\":\"KERI10JSON000005_\",\"t\":\"icp\"}",
    ] {
        let refused = openkeri::stream::frames(text.as_bytes()).unwrap_err();
        assert!(
            refused.0.contains("holds the version string itself"),
            "{refused}"
        );
        assert!(openkeri::event::Message::parse_bytes(text.as_bytes()).is_err());
    }
}

/// Found by the property P7 in CI on 19 December 2026: a tag that starts with `_`, such as a
/// value `_` or a label `_a`, read back without its leading underscores, because the native
/// reader stripped them after the parser had already taken off the tag's pad. A credential with
/// the attribute `"ba": "_"` did not read back.
#[test]
fn a_native_tag_that_starts_with_an_underscore_reads_back() {
    use openkeri::acdc::{self, Credential, Terms};
    use openkeri::event::Format;
    use openkeri::said::Kind;
    for (label, value) in [("ba", "_"), ("_a", "x"), ("b", "__"), ("_", "_a_b_")] {
        let mut data = serde_json::Map::new();
        data.insert(label.into(), serde_json::Value::String(value.into()));
        let terms = Terms {
            issuer: "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
            schema: "EBllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q".into(),
            dt: "2027-03-15T00:00:00.000000+00:00".into(),
            data,
            ..Terms::default()
        };
        let native = Format {
            version: 2,
            kind: Kind::Cesr,
        };
        let credential = acdc::credential_as(&terms, native).expect("a native credential");
        let back = Credential::from_bytes(&credential.raw)
            .unwrap_or_else(|e| panic!("{label}: {value} did not read back: {e}"));
        assert_eq!(back, credential);
    }
}

// Finding 10: the sum of a clause's weights overflowed 128 bits when several weights had large
// denominators that share no factors. The fuzz build panicked; a release build wrapped and could
// answer wrongly. The sum now goes on exactly past 128 bits.

#[test]
fn a_threshold_whose_weights_outgrow_128_bits_is_read_without_a_panic() {
    // The input the first long fuzz run found (target `small_parsers`, 19 December 2026).
    let threshold = serde_json::json!([[
        "1/222222",
        "1/222622222",
        "1622/22622202026222222",
        "1/222622222",
        "1622/2262220200"
    ]]);
    // These weights sum to far less than one, so no set of signatures meets the clause.
    let refused = openkeri::threshold::Threshold::from_json(&threshold).unwrap_err();
    assert!(refused.0.contains("sum to less than one"), "{}", refused.0);
}

/// Three weights whose denominators are primes near 2^61, 2^63 and 2^64: their sum's
/// denominator is near 2^188.
const P61: u64 = 2_305_843_009_213_693_951;
const P63: u64 = 9_223_372_036_854_775_783;
const P64: u64 = 18_446_744_073_709_551_557;

#[test]
fn weights_past_128_bits_that_fall_short_of_one_are_refused() {
    // (P61 - 1)/P61 + 1/P63 + 1/P64 = 1 - 1/P61 + 1/P63 + 1/P64, and 1/P63 + 1/P64 < 1/P61.
    let threshold = serde_json::json!([[
        format!("{}/{P61}", P61 - 1),
        format!("1/{P63}"),
        format!("1/{P64}")
    ]]);
    let refused = openkeri::threshold::Threshold::from_json(&threshold).unwrap_err();
    assert!(refused.0.contains("sum to less than one"), "{}", refused.0);
}

#[test]
fn weights_past_128_bits_that_reach_one_are_met_exactly() {
    // (P63 - 1)/P63 + 1/P61 + 1/P64 = 1 - 1/P63 + 1/P61 + 1/P64, and 1/P61 > 1/P63.
    let threshold = serde_json::json!([[
        format!("{}/{P63}", P63 - 1),
        format!("1/{P61}"),
        format!("1/{P64}")
    ]]);
    let threshold = openkeri::threshold::Threshold::from_json(&threshold).unwrap();
    assert!(threshold.satisfied_by(&[0, 1, 2]));
    assert!(threshold.satisfied_by(&[0, 1]));
    // Without the key worth 1/P61, the sum falls 1/P63 - 1/P64 short of one.
    assert!(!threshold.satisfied_by(&[0, 2]));
    assert!(!threshold.satisfied_by(&[1, 2]));
}
