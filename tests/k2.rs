//! Row K2 of the roadmap: CESR framing. Every code of the tables has its
//! size, text and binary convert both ways, both count code tables are read,
//! and one reader lifts JSON, CBOR, MessagePack and count code groups off a
//! stream. The literal values come from the CESR specification (the SAID
//! and path examples) and from keripy's tests (primitives, counters, the
//! CBOR and MessagePack maps).

use openkeri::cesr::{self, Counter, Indexed, IndexedSignature, Primitive, Table};
use openkeri::event::{incept, Event, Inception, Message};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{key_digest, Signer};
use openkeri::path;
use openkeri::said::{self, Kind, Sad, Version};
use openkeri::stream::{self, Element, Frame, Reader};
use serde_json::{json, Value};

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn witness(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

/// An inception with one key, three witnesses and a threshold of two.
fn inception() -> Event {
    let mut terms = Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    );
    terms.witnesses = (1..=3).map(|n| witness(n).public_key()).collect();
    terms.witness_threshold = 2;
    incept(&terms).unwrap()
}

/// The inception with its controller's signature, two witness signatures and a receipt.
fn message(event: Event) -> Message {
    let mut message = Message::new(event.clone(), vec![signer(1).sign_indexed(&event.raw, 0)]);
    message.witness_signatures = (1..=2)
        .map(|n| IndexedSignature::both(n as u32 - 1, witness(n).sign(&event.raw)))
        .collect();
    message.receipts = vec![(witness(3).public_key(), witness(3).sign(&event.raw))];
    message
}

/// The fixed-size codes of the specification's master table, each with its size in characters.
const FIXED: &[(&str, usize)] = &[
    ("A", 44),
    ("B", 44),
    ("C", 44),
    ("D", 44),
    ("E", 44),
    ("F", 44),
    ("G", 44),
    ("H", 44),
    ("I", 44),
    ("J", 44),
    ("K", 76),
    ("L", 76),
    ("M", 4),
    ("N", 12),
    ("O", 44),
    ("P", 124),
    ("Q", 44),
    ("R", 8),
    ("S", 16),
    ("T", 20),
    ("U", 24),
    ("V", 4),
    ("W", 4),
    ("X", 4),
    ("Y", 8),
    ("Z", 12),
    ("a", 44),
    ("0A", 24),
    ("0B", 88),
    ("0C", 88),
    ("0D", 88),
    ("0E", 88),
    ("0F", 88),
    ("0G", 88),
    ("0H", 8),
    ("0I", 88),
    ("0J", 4),
    ("0K", 4),
    ("0L", 8),
    ("0M", 8),
    ("0N", 12),
    ("0O", 12),
    ("0P", 32),
    ("0Q", 28),
    ("0R", 76),
    ("0S", 72),
    ("1AAA", 48),
    ("1AAB", 48),
    ("1AAC", 80),
    ("1AAD", 80),
    ("1AAE", 156),
    ("1AAF", 8),
    ("1AAG", 36),
    ("1AAH", 100),
    ("1AAI", 48),
    ("1AAJ", 48),
    ("1AAK", 4),
    ("1AAL", 4),
    ("1AAM", 4),
    ("1AAN", 12),
    ("1AAO", 4),
    ("1AAP", 4),
];

#[test]
fn every_primitive_code_is_carried_in_text_and_in_binary() {
    let mut codes = 0;
    for &(code, full) in FIXED {
        let z = cesr::sizes(code).unwrap();
        assert_eq!(z.full, Some(full), "{code}");
        let code_size = z.hard + z.soft;
        let raw = vec![0xA5u8; (full - code_size + code_size % 4) / 4 * 3 - code_size % 4 - z.lead];
        let primitive = Primitive {
            code: code.into(),
            soft: "B".repeat(z.soft - z.extra),
            raw,
        };
        let text = primitive.text().unwrap();
        assert_eq!(text.len(), full, "{code}");
        // The primitive is lifted off the head of a longer text by its code alone.
        let longer = format!("{text}{}", cesr::number(7));
        assert_eq!(
            Primitive::parse_text(&longer).unwrap(),
            (primitive.clone(), full)
        );
        let binary = primitive.binary().unwrap();
        assert_eq!(binary.len(), full / 4 * 3);
        let mut longer = binary.clone();
        longer.extend_from_slice(&[1, 2, 3]);
        assert_eq!(
            Primitive::parse_binary(&longer).unwrap(),
            (primitive, binary.len())
        );
        codes += 1;
    }
    // The variable sizes: seven families, each with three small and three large codes.
    for family in ['A', 'B', 'C', 'D', 'E', 'F', 'H'] {
        for (length, code) in [
            (6, "4"),
            (5, "5"),
            (4, "6"),
            (12288, "7AA"),
            (12287, "8AA"),
            (12286, "9AA"),
        ] {
            let raw = vec![0x5Au8; length];
            let primitive = Primitive::variable(family, &raw).unwrap();
            assert_eq!(primitive.code, format!("{code}{family}"));
            let text = primitive.text().unwrap();
            assert_eq!(
                Primitive::parse_text(&text).unwrap(),
                (primitive.clone(), text.len())
            );
            let binary = primitive.binary().unwrap();
            assert_eq!(
                Primitive::parse_binary(&binary).unwrap(),
                (primitive, binary.len())
            );
            codes += 1;
        }
    }
    assert_eq!(codes, 104);
    assert!(cesr::sizes("4G").is_err());
    assert!(cesr::sizes("1AAZ").is_err());
    assert!(Primitive::parse_text("-AAB").is_err());
    assert!(Primitive::parse_text("_AAA").is_err());
}

#[test]
fn primitives_match_keripy_in_both_domains() {
    // Bytes, with zero, one and two lead bytes.
    let texter = Primitive::variable('B', b"How ya doing babe?").unwrap();
    assert_eq!(texter.text().unwrap(), "4BAGSG93IHlhIGRvaW5nIGJhYmU_");
    assert_eq!(
        texter.binary().unwrap(),
        [&[0xe0, 0x10, 0x06][..], b"How ya doing babe?"].concat()
    );
    assert_eq!(
        Primitive::variable('B', b"abcde").unwrap().text().unwrap(),
        "5BACAGFiY2Rl"
    );
    assert_eq!(
        Primitive::variable('B', b"abcd").unwrap().text().unwrap(),
        "6BACAABhYmNk"
    );
    assert_eq!(
        Primitive::variable('B', b"abcdef").unwrap().text().unwrap(),
        "4BACYWJjZGVm"
    );
    assert_eq!(
        Primitive::variable('B', b"").unwrap().text().unwrap(),
        "4BAA"
    );
    // A lead byte that is not zero is refused.
    assert!(Primitive::parse_text("5BAC_2FiY2Rl").is_err());
    assert!(Primitive::parse_text("6BAC__9hYmNk").is_err());

    // Tags: the value rides in the code and there are no raw bytes.
    for (tag, text) in [
        ("v", "0J_v"),
        ("icp", "Xicp"),
        ("EO", "0KEO"),
        ("ACDCCAACAA", "0OACDCCAACAA"),
    ] {
        let primitive = Primitive::tag(tag).unwrap();
        assert_eq!(primitive.text().unwrap(), text);
        let (read, _) = Primitive::parse_text(text).unwrap();
        assert_eq!((read.soft.as_str(), read.raw.len()), (tag, 0));
    }
    assert!(Primitive::parse_text("0JAv").is_err());

    // Numbers.
    assert_eq!(cesr::encode("M", &[0, 1]).unwrap(), "MAAB");
    assert_eq!(cesr::encode("M", &[0xff, 0xff]).unwrap(), "MP__");
    assert_eq!(cesr::encode("0H", &[0xff; 4]).unwrap(), "0HD_____");
    assert_eq!(cesr::encode("R", &[0xff; 5]).unwrap(), "RP______");

    // A date-time, in keripy's substitution of `c` for `:`, `d` for `.` and `p` for `+`.
    let dater = b"\xdbM\xb4\xfbO>\xdbd\xf5\xed\xcetsO]\xf7\xcf=\xdbZt\xd1\xcd4";
    let primitive = Primitive::new("1AAG", dater);
    assert_eq!(
        primitive.text().unwrap(),
        "1AAG2020-08-22T17c50c09d988921p00c00"
    );
    assert_eq!(
        primitive.binary().unwrap(),
        [&[0xd4, 0x00, 0x06][..], dater].concat()
    );
}

#[test]
fn indexed_codes_of_every_algorithm_are_carried() {
    for (code, full, bytes) in [
        ("A", 88, 64),
        ("B", 88, 64),
        ("C", 88, 64),
        ("D", 88, 64),
        ("E", 88, 64),
        ("F", 88, 64),
        ("0A", 156, 114),
        ("0B", 156, 114),
        ("2A", 92, 64),
        ("2B", 92, 64),
        ("2C", 92, 64),
        ("2D", 92, 64),
        ("2E", 92, 64),
        ("2F", 92, 64),
        ("3A", 160, 114),
        ("3B", 160, 114),
    ] {
        let current_only = matches!(&code[code.len() - 1..], "B" | "D" | "F");
        let both_same = code.len() == 1;
        let indexed = Indexed {
            code: code.into(),
            index: 5,
            ondex: match (current_only, both_same) {
                (true, _) => None,
                (false, true) => Some(5),
                (false, false) => Some(9),
            },
            raw: vec![3u8; bytes],
        };
        let text = indexed.text().unwrap();
        assert_eq!(text.len(), full, "{code}");
        assert_eq!(Indexed::parse_text(&text).unwrap(), (indexed.clone(), full));
        let binary = indexed.binary().unwrap();
        assert_eq!(
            Indexed::parse_binary(&binary).unwrap(),
            (indexed.clone(), full / 4 * 3)
        );
        // Each code names the algorithm of its signature.
        let ed25519 = matches!(code, "A" | "B" | "2A" | "2B");
        let signature = IndexedSignature::from_indexed(indexed).unwrap();
        assert_eq!(
            signature.algorithm == openkeri::keys::Algorithm::Ed25519,
            ed25519,
            "{code}"
        );
    }
    // A code for the current list only carries no other index.
    assert!(Indexed::parse_text(&format!("2BAFAJ{}", "A".repeat(86))).is_err());
    assert!(Indexed::parse_text(&format!("2GAFAA{}", "A".repeat(86))).is_err());
}

#[test]
fn count_codes_are_small_large_and_genus_version() {
    let small = Counter::new('A', 1).unwrap();
    assert_eq!(small.text().unwrap(), "-AAB");
    assert_eq!(small.binary().unwrap(), cesr::b64_decode("-AAB").unwrap());
    // keripy: a large attachments group of 100,024,000.
    let large = Counter::new('V', 100_024_000).unwrap();
    assert_eq!(large.text().unwrap(), "--VF9j7A");
    assert_eq!(
        Counter::parse_text("--VF9j7AEAAA").unwrap(),
        (large.clone(), 8)
    );
    assert_eq!(
        Counter::parse_binary(&large.binary().unwrap()).unwrap(),
        (large, 6)
    );
    assert_eq!(
        Counter::parse_binary(&small.binary().unwrap()).unwrap(),
        (small, 3)
    );

    let genus = Counter::genus_version(2, 0).unwrap();
    assert_eq!(genus.text().unwrap(), "-_AAACAA");
    assert_eq!(
        Counter::genus_version(1, 0).unwrap().text().unwrap(),
        "-_AAABAA"
    );
    let (read, used) = Counter::parse_text("-_AAACAQ").unwrap();
    assert!(read.is_genus_version());
    assert_eq!((read.version(), used), ((2, 16), 8));

    // A digit after the dash selects a count code table that does not exist.
    assert!(Counter::parse_text("-0AB").is_err());
    assert!(Counter::parse_text("---AAAAB").is_err());

    // The same letter is a different group in each table.
    assert_eq!(
        Table::V1.group('A').unwrap().name,
        "controller indexed signatures"
    );
    assert_eq!(Table::V2.group('A').unwrap().name, "generic pipeline group");
    assert!(!Table::V1.group('A').unwrap().counts_groups);
    assert!(('A'..='Z')
        .chain('a'..='c')
        .all(|l| Table::V2.group(l).is_some_and(|k| k.counts_groups)));
    assert!(Table::V2.group('d').is_none());
}

#[test]
fn text_and_binary_convert_as_a_whole() {
    let message = message(inception());
    let text = message.encode().unwrap();
    let size = message.event.raw.len();
    let attachments = &text[size..];

    // B(cat(t)) = cat(B(t)): the attachments convert in one piece or part by part.
    let whole = cesr::to_binary(attachments).unwrap();
    let mut parts = Vec::new();
    for frame in stream::frames(attachments.as_bytes()).unwrap() {
        let Frame::Group(group) = frame else {
            panic!("only groups follow the event")
        };
        parts.extend(group.to_binary().unwrap());
    }
    assert_eq!(whole, parts);
    assert_eq!(cesr::to_text(&whole).unwrap(), attachments);
    assert!(cesr::to_binary("-AA").is_err());

    // The same message with its attachments in binary reads back as the same message.
    let mut bytes = message.event.raw.clone();
    bytes.extend_from_slice(&whole);
    assert_eq!(Message::parse_bytes(&bytes).unwrap(), vec![message.clone()]);
    // Two of them, one in each domain, in one stream.
    let mut both = bytes.clone();
    both.extend_from_slice(text.as_bytes());
    assert_eq!(
        Message::parse_bytes(&both).unwrap(),
        vec![message.clone(), message.clone()]
    );

    let mut log = Log::new();
    assert_eq!(log.process_bytes(&bytes).unwrap(), vec![Outcome::Accepted]);
}

/// A group of the version 2.00 table: its count is of the four-character groups it frames.
fn v2(letter: char, body: &str) -> String {
    assert_eq!(body.len() % 4, 0);
    format!("{}{body}", cesr::counter(letter, body.len() / 4).unwrap())
}

#[test]
fn the_version_2_count_table_is_read_when_the_stream_names_it() {
    let message = message(inception());
    let event = message.event.text();
    let signatures: String = message
        .signatures
        .iter()
        .map(|s| s.encode().unwrap())
        .collect();
    let witnesses: String = message
        .witness_signatures
        .iter()
        .map(|s| s.encode().unwrap())
        .collect();
    let receipt = format!(
        "{}{}",
        message.receipts[0].0,
        cesr::encode(cesr::SIGNATURE, &message.receipts[0].1).unwrap()
    );
    let groups = format!(
        "{}{}{}",
        v2('K', &signatures),
        v2('L', &witnesses),
        v2('M', &receipt)
    );

    // At the top level, after a genus and version code.
    let stream = format!("{event}-_AAACAA{groups}");
    assert_eq!(
        Message::parse_stream(&stream).unwrap(),
        vec![message.clone()]
    );
    // Inside an attachments group, which may be large, and in binary.
    let stream = format!("-_AAACAA{event}{}", v2('C', &groups));
    assert_eq!(
        Message::parse_stream(&stream).unwrap(),
        vec![message.clone()]
    );
    let mut bytes = message.event.raw.clone();
    bytes.extend(cesr::to_binary(&format!("-_AAACAA{}", v2('C', &groups))).unwrap());
    assert_eq!(Message::parse_bytes(&bytes).unwrap(), vec![message.clone()]);
    // With the code first inside the attachments group, which overrides the table for that group only.
    let stream = format!("{event}{}", v2('V', &format!("-_AAACAA{groups}")));
    assert_eq!(
        Message::parse_stream(&stream).unwrap(),
        vec![message.clone()]
    );

    // The override works the other way too: version 1.00 groups inside a version 2.00 attachments group.
    let old = &message.encode().unwrap()[event.len()..];
    let stream = format!("-_AAACAA{event}{}", v2('C', &format!("-_AAABAA{old}")));
    assert_eq!(
        Message::parse_stream(&stream).unwrap(),
        vec![message.clone()]
    );
    // First inside a group that allows no override, the code changes nothing: `-K` is still read as 2.00.
    let list = v2('J', &format!("-_AAABAA{}", v2('K', &signatures)));
    let frames = stream::frames(format!("-_AAACAA{list}").as_bytes()).unwrap();
    let Frame::Group(list) = &frames[1] else {
        panic!()
    };
    let elements = list.elements().unwrap();
    assert!(
        matches!(&elements[..], [Element::GenusVersion(_), Element::Group(g)] if g.table == Table::V2)
    );

    // Without the code the same letters are version 1.00 groups, and `-K` is not one of them.
    assert!(Message::parse_stream(&format!("{event}{groups}")).is_err());

    // A version 2.00 group the crate does not act on is lifted off whole, and the stream goes on.
    let stream = format!("-_AAACAA{}{}", v2('Z', "AAAABBBB"), v2('d', "CCCC"));
    let frames = stream::frames(stream.as_bytes()).unwrap();
    assert_eq!(frames.len(), 3);
    let Frame::Group(payload) = &frames[1] else {
        panic!()
    };
    assert_eq!(
        (payload.name(), payload.text.as_str()),
        (Some("ESSR payload"), "AAAABBBB")
    );
    assert!(payload.elements().is_err());
    let Frame::Group(unknown) = &frames[2] else {
        panic!()
    };
    assert_eq!((unknown.name(), unknown.text.as_str()), (None, "CCCC"));

    // A transferable indexed signature group: an identifier, a number, a digest and a nested group.
    let inner = format!(
        "{}{}{}{}",
        message.event.pre(),
        cesr::number(0),
        message.event.said(),
        v2('K', &signatures)
    );
    let frames = stream::frames(format!("-_AAACAA{}", v2('X', &inner)).as_bytes()).unwrap();
    let Frame::Group(group) = &frames[1] else {
        panic!()
    };
    let elements = group.elements().unwrap();
    assert_eq!(elements.len(), 4);
    let Element::Group(nested) = &elements[3] else {
        panic!()
    };
    assert!(matches!(
        nested.elements().unwrap()[..],
        [Element::Indexed(_)]
    ));
}

#[test]
fn version_1_groups_are_framed_by_the_codes_inside_them() {
    let message = message(inception());
    let event = message.event.text();
    let text = message.encode().unwrap();
    let attachments = &text[event.len()..];

    // `-V` counts the four-character groups of the attachments it frames.
    let framed = format!("{event}{}", v2('V', attachments));
    assert_eq!(
        Message::parse_stream(&framed).unwrap(),
        vec![message.clone()]
    );
    // A count that stops short cuts a signature in two, and is refused.
    let short = format!(
        "{event}{}{attachments}",
        cesr::counter('V', attachments.len() / 4 - 1).unwrap()
    );
    assert!(Message::parse_stream(&short).is_err());

    // A transferable indexed signature group counts items; each item ends with a nested group.
    let signature = message.signatures[0].encode().unwrap();
    let item = format!(
        "{}{}{}-AAB{signature}",
        message.event.pre(),
        cesr::number(0),
        message.event.said()
    );
    let stream = format!("-FAC{item}{item}-CAA");
    let frames = stream::frames(stream.as_bytes()).unwrap();
    assert_eq!(frames.len(), 2);
    let Frame::Group(group) = &frames[0] else {
        panic!()
    };
    assert_eq!(group.text, format!("{item}{item}"));
    assert_eq!(group.elements().unwrap().len(), 8);
    // The group is read as an endorsement: the signer, the event of its log whose keys signed, and
    // the signatures.
    let read = Message::parse_stream(&format!("{event}-FAB{item}")).unwrap();
    let [endorsement] = &read[0].endorsements[..] else {
        panic!()
    };
    assert_eq!(endorsement.pre, message.event.pre());
    assert_eq!(endorsement.at, Some((0, message.event.said().to_string())));
    assert_eq!(endorsement.signatures, message.signatures[..1]);
    // A letter the version 1.00 table lacks cannot be skipped, because its count is not a size.
    assert!(stream::frames(b"-JAB").is_err());
}

#[test]
fn a_stream_starts_with_any_of_the_eight_cases() {
    let event = inception();
    // A count code first, with no event before it.
    assert_eq!(stream::frames(b"-CAA").unwrap().len(), 1);
    assert!(Message::parse_stream("-CAA").is_err());
    // An op code, and text that starts no frame.
    assert!(stream::frames(b"_AAA").unwrap_err().0.contains("op code"));
    assert!(stream::frames(b"DAAA").is_err());
    // Annotated text: white space and comments come off, and the stream is read again.
    let annotated = format!(
        "\n{}\n  -AAB   # one controller signature\n    {}\n",
        event.text(),
        signer(1).sign_indexed(&event.raw, 0).encode().unwrap()
    );
    let read = Message::parse_stream(&annotated).unwrap();
    assert_eq!((read.len(), read[0].signatures.len()), (1, 1));

    // JSON, CBOR and MessagePack maps in one stream, each lifted by its version string.
    let cbor = event.recast(Kind::Cbor).unwrap();
    let mgpk = event.recast(Kind::Mgpk).unwrap();
    assert_ne!(cbor.said(), event.said());
    let mut bytes = Vec::new();
    for e in [&event, &cbor, &mgpk] {
        bytes.extend(
            Message::new(e.clone(), vec![signer(1).sign_indexed(&e.raw, 0)])
                .encode_bytes()
                .unwrap(),
        );
    }
    let kinds: Vec<Kind> = stream::frames(&bytes)
        .unwrap()
        .iter()
        .filter_map(|f| match f {
            Frame::Message(body) => Some(body.version.kind),
            _ => None,
        })
        .collect();
    assert_eq!(kinds, [Kind::Json, Kind::Cbor, Kind::Mgpk]);
    let read = Message::parse_bytes(&bytes).unwrap();
    assert_eq!(read.len(), 3);
    assert_eq!((&read[1].event, &read[2].event), (&cbor, &mgpk));
    // Each is a different identifier, and each log accepts its inception only with enough receipts.
    let mut log = Log::new();
    for e in [cbor, mgpk] {
        let bytes = message(e).encode_bytes().unwrap();
        assert_eq!(log.process_bytes(&bytes).unwrap(), vec![Outcome::Accepted]);
    }
    // Bytes that say one kind and are another are refused.
    let mut wrong = event.raw.clone();
    wrong[12..16].copy_from_slice(b"CBOR");
    assert!(stream::frames(&wrong).is_err());
}

#[test]
fn cbor_and_messagepack_maps_match_keripy() {
    let map = |kind: &str| -> Sad {
        serde_json::from_value(
            json!({"v": format!("ACDC10{kind}000000_"), "d": "", "i": "", "s": ""}),
        )
        .unwrap()
    };
    let cbor = said::saidify(&map("CBOR"), &["d"]).unwrap();
    assert_eq!(cbor["v"], "ACDC10CBOR00004b_");
    assert_eq!(cbor["d"], "EGahYhEMb_Sz0L1UwhrUvbyxyzoi_G85-pD9jRjhnqgU");
    let bytes = said::bytes_of(&cbor).unwrap();
    assert_eq!(
        bytes,
        b"\xa4avqACDC10CBOR00004b_adx,EGahYhEMb_Sz0L1UwhrUvbyxyzoi_G85-pD9jRjhnqgUai`as`"
    );
    assert_eq!(said::deserialize(Kind::Cbor, &bytes).unwrap(), cbor);
    assert!(said::verify(&cbor, &["d"]));

    let mgpk = said::saidify(&map("MGPK"), &["d"]).unwrap();
    assert_eq!(mgpk["d"], "EGV5wdF1nRbSXatBgZDpAxlGL6BuATjpUYBuk0AQW7GC");
    let bytes = said::bytes_of(&mgpk).unwrap();
    assert_eq!(
        bytes,
        b"\x84\xa1v\xb1ACDC10MGPK00004b_\xa1d\xd9,EGV5wdF1nRbSXatBgZDpAxlGL6BuATjpUYBuk0AQW7GC\xa1i\xa0\xa1s\xa0"
    );
    assert_eq!(said::deserialize(Kind::Mgpk, &bytes).unwrap(), mgpk);

    // The reader lifts each off a stream by the size its version string states.
    let stream = [said::bytes_of(&cbor).unwrap(), bytes].concat();
    let frames = stream::frames(&stream).unwrap();
    assert!(
        matches!(&frames[..], [Frame::Message(a), Frame::Message(b)] if a.bytes.len() == 75 && b.bytes.len() == 75)
    );
}

#[test]
fn version_strings_come_in_two_forms() {
    let one = Version::parse("KERI10JSON0000fd_").unwrap();
    assert_eq!(
        (
            one.protocol.as_str(),
            one.major,
            one.minor,
            one.genus,
            one.kind,
            one.size
        ),
        ("KERI", 1, 0, None, Kind::Json, 253)
    );
    assert_eq!(one.text().unwrap(), "KERI10JSON0000fd_");
    let two = Version::parse("KERICAACAAJSONAAEt.").unwrap();
    assert_eq!(
        (two.major, two.minor, two.genus, two.kind, two.size),
        (2, 0, Some((2, 0)), Kind::Json, 301)
    );
    assert_eq!(two.text().unwrap(), "KERICAACAAJSONAAEt.");
    assert_eq!(Version::parse("ACDCCAQCAACESRAAAA.").unwrap().minor, 16);
    // Any protocol of four capital letters, and any of the four kinds.
    assert_eq!(Version::parse("TSPX1cMGPK000180_").unwrap().minor, 12);
    for bad in [
        "KERI10JSON0000FD_",
        "KERI10YAML0000fd_",
        "keri10JSON0000fd_",
        "KERI10JSON0000fd.",
        "KERICAACAAJSONAAEt_",
        "KERI10JSON0000fd",
    ] {
        assert!(Version::parse(bad).is_err(), "{bad}");
    }

    // keripy's version 2 inception is lifted off a stream whole, and the table after it is 2.00.
    let event = concat!(
        r#"{"v":"KERICAACAAJSONAAEt.","t":"icp","d":"EAAaPtGJw566KVqqKQvVu2GKViXDzQCJWeQWhy4tdujg","#,
        r#""i":"DNG2arBDtHK_JyHRAq-emRdC6UM-yIpCAeJIWDiXp4Hx","s":"0","kt":"1","#,
        r#""k":["DNG2arBDtHK_JyHRAq-emRdC6UM-yIpCAeJIWDiXp4Hx"],"nt":"1","#,
        r#""n":["EFXIx7URwmw7AVQTBcMxPXfOOJ2YYA1SJAam69DXV8D2"],"bt":"0","b":[],"c":[],"a":[]}"#
    );
    assert_eq!(event.len(), 301);
    let mut reader = Reader::new(format!("{event}-KAA").as_bytes());
    assert!(
        matches!(reader.next_frame().unwrap(), Some(Frame::Message(body)) if body.bytes.len() == 301)
    );
    assert_eq!(reader.table(), Table::V2);
    assert!(
        matches!(reader.next_frame().unwrap(), Some(Frame::Group(g)) if g.name() == Some("controller indexed signatures"))
    );
    // Its digest holds, and since row K4 it reads as a version 2 event.
    let sad: Sad = serde_json::from_str(event).unwrap();
    assert!(said::verify(&sad, &["d"]));
    assert_eq!(Event::parse(event).unwrap().format().version, 2);
}

#[test]
fn the_specifications_said_examples_hold() {
    let text = "field_0_01234567field_1_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789field_2_98765432";
    assert_eq!(
        said::saidify_text(text, 16).unwrap(),
        "field_0_01234567ENI2bDYghiu1KYYkFrPofH8tJ5tNiNt8WrTIc4s_5IIHfield_2_98765432"
    );
    assert!(said::saidify_text(text, 40).is_err());

    let map: Sad =
        serde_json::from_str(r#"{"said":"","first":"Sue","last":"Smith","role":"Founder"}"#)
            .unwrap();
    let done = said::saidify(&map, &["said"]).unwrap();
    assert_eq!(
        said::serialize(&done),
        r#"{"said":"EJymtAC4piy_HkHWRs4JSRv0sb53MZJr8BQ4SMixXIVJ","first":"Sue","last":"Smith","role":"Founder"}"#
    );

    let schema: Sad = serde_json::from_str(
        r#"{"$id":"","$schema":"http://json-schema.org/draft-07/schema#","type":"object","properties":{"full_name":{"type":"string"}}}"#,
    )
    .unwrap();
    assert_eq!(
        said::saidify(&schema, &["$id"]).unwrap()["$id"],
        "EGU_SHY-8ywNBJOqPKHr4sXV9tOtOwpYzYOM63_zUCDW"
    );
}

#[test]
fn sad_paths_resolve_and_encode_as_the_specification_shows() {
    let sad: Value = json!({
        "v": "ACDCCAACAAJSONAAIe.",
        "t": "acm",
        "d": "EO3117lnAbjDt66qe2PtgHooXKAYQT_C6SIbESMcJ5lN",
        "i": "EEDGM_DvZ9qFEAPf_FX08J3HX49ycrVvYVXe9isaP5SW",
        "s": "EGU_SHY-8ywNBJOqPKHr4sXV9tOtOwpYzYOM63_zUCDW",
        "a": {
            "d": "ED1wMKzV72L7YI1yJ3NXlClPUgvEerw4jRocOYxaZGtH",
            "i": "ECsGDKWAYtHBCkiDrzajkxs3Iw2g-dls3bLUsRP4yVdT",
            "dt": "2025-06-09T17:35:54.169967+00:00",
            "personal": {"name": "John Doe", "home": "Atlanta"},
            "p": [
                {"ref0": {"name": "Amy", "i": "ECmiMVHTfZIjhA_rovnfx73T3G_FJzIQtzDn1meBVLAz"}},
                {"ref1": {"name": "Bob", "i": "ECWJZFBtllh99fESUOrBvT3EtBujWtDKCmyzDAXWhYmf"}}
            ]
        }
    });
    let personal = json!({"name": "John Doe", "home": "Atlanta"});
    for (at, encoded, value) in [
        ("-", "6AABAAA-", sad.clone()),
        ("-a-personal", "4AADA-a-personal", personal.clone()),
        ("-5-3", "4AAB-5-3", personal),
        ("-5-3-name", "6AADAAA-5-3-name", json!("John Doe")),
        ("-a-personal-1", "6AAEAAA-a-personal-1", json!("Atlanta")),
        (
            "-a-p-1-0",
            "4AAC-a-p-1-0",
            json!({"name": "Bob", "i": "ECWJZFBtllh99fESUOrBvT3EtBujWtDKCmyzDAXWhYmf"}),
        ),
        ("-a-p-0-0-name", "6AAEAAA-a-p-0-0-name", json!("Amy")),
        (
            "-a-p-0-ref0-i",
            "6AAEAAA-a-p-0-ref0-i",
            json!("ECmiMVHTfZIjhA_rovnfx73T3G_FJzIQtzDn1meBVLAz"),
        ),
    ] {
        assert_eq!(path::resolve(&sad, at).unwrap(), &value, "{at}");
        assert_eq!(path::encode(at).unwrap(), encoded, "{at}");
        assert_eq!(path::decode(encoded).unwrap(), at);
    }
    // A trailing dash is ignored.
    assert_eq!(
        path::resolve(&sad, "-a-personal-").unwrap()["home"],
        "Atlanta"
    );
    // In a list every component is a number; a path does not go through text; a place must exist.
    assert!(path::resolve(&sad, "-a-p-ref0").is_err());
    assert!(path::resolve(&sad, "-t-0").is_err());
    assert!(path::resolve(&sad, "-a-9").is_err());
    assert!(path::resolve(&sad, "a").is_err());
}
