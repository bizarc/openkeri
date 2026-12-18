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

/// Found by `cesr_native` on 18 December 2026; reported, not fixed (see `fuzz/README.md`). The
/// native form writes each weight of a weighted threshold reduced (`2/4` as `1s2`, `0/2` as
/// `0`), and reads one as it is written (`0s2` as `0/2`). So a field map read from native bytes
/// with an unreduced weight is written back as other bytes, which read as another field map.
/// Which side should give way is for the specification to say: keripy reduces fractions. Run
/// with `cargo test --test fuzz_findings -- --ignored`.
#[test]
#[ignore = "reported finding: native thresholds with unreduced weights do not round trip"]
fn a_native_threshold_with_an_unreduced_weight_round_trips() {
    let input = include_bytes!("findings/native-unreduced-weight.cesr");
    let read = openkeri::native::read(input).expect("reads");
    assert_eq!(read["nt"][1], "0/2");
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
