//! Roadmap row K4: the version 2 formats, against the examples of the KERI and ACDC
//! specifications.

use openkeri::event::Event;
use openkeri::said::Kind;

/// The byte strings of the KERI specification's examples (`tests/vectors/keri_spec_v2.json`): the
/// JSON message bodies of the body of the specification, and the CESR-native ones of its annex.
fn spec_examples() -> Vec<String> {
    serde_json::from_str(include_str!("vectors/keri_spec_v2.json")).unwrap()
}

fn is_key_event_or_receipt(example: &str) -> bool {
    ["icp", "rot", "ixn", "dip", "drt", "rct"].iter().any(|t| {
        example.contains(&format!("\"t\":\"{t}\"")) || example[16..].starts_with(&format!("X{t}"))
    })
}

#[test]
fn the_specifications_version_2_events_read_and_write_back_to_the_same_bytes() {
    let mut json = 0;
    let mut native = 0;
    for example in spec_examples() {
        if !is_key_event_or_receipt(&example) {
            continue;
        }
        let kind = if example.starts_with('{') {
            json += 1;
            Kind::Json
        } else {
            native += 1;
            Kind::Cesr
        };
        // Reading checks the size, the digest and that the fields write back to these bytes.
        let event = Event::from_bytes(kind, example.as_bytes())
            .unwrap_or_else(|e| panic!("{e}: {example}"));
        assert_eq!(event.format().version, 2);
        // The same event in the other kind and back is the same event.
        let other = if kind == Kind::Json {
            Kind::Cesr
        } else {
            Kind::Json
        };
        let back = event.recast(other).unwrap().recast(kind).unwrap();
        if event.ilk() != "icp" && event.ilk() != "dip" {
            assert_eq!(back.raw, event.raw, "{}", event.ilk());
        }
    }
    assert_eq!((json, native), (7, 6));
}

#[test]
fn a_version_2_credential_has_the_digest_of_its_most_compact_form() {
    use openkeri::acdc::Credential;
    // The accreditation credential of the ACDC specification, expanded and most compact.
    let examples: serde_json::Value =
        serde_json::from_str(include_str!("vectors/acdc_spec_v2.json")).unwrap();
    let expanded = Credential::parse(examples["expanded"].as_str().unwrap()).unwrap();
    let compact = Credential::parse(examples["compact"].as_str().unwrap()).unwrap();
    assert_eq!(expanded.said(), compact.said());
    assert_eq!(expanded.compact().unwrap(), compact);
    assert_eq!(
        expanded.registry(),
        Some("EPtolmh_NE2vC02oFc7FOiWkPcEiKUPWm5uu_Gv1JZDw")
    );
    assert_eq!(
        expanded.recipient(),
        Some("ECmiMVHTfZIjhA_rovnfx73T3G_FJzIQtzDn1meBVLAz")
    );

    // A changed attribute breaks the attribute block's digest, and so the credential.
    let forged = examples["expanded"]
        .as_str()
        .unwrap()
        .replace("gold", "lead");
    let refused = Credential::parse(&forged).unwrap_err().to_string();
    assert!(refused.contains("most compact form"), "{refused}");
}

// ---- a log in version 2 ----

use openkeri::acdc::{credential_as, Credential, Terms};
use openkeri::cesr::IndexedSignature;
use openkeri::event::{
    incept, incept_as, interact_as, receipt_as, rotate_as, seal, Format, Inception, Message,
    Rotation,
};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::stream::{Frame, Reader};
use openkeri::tel::{self, Registries};
use openkeri::threshold::Threshold;
use openkeri::verify;
use serde_json::json;

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn witness(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

fn rotation(pre: &str, sn: u128, prior: &str, n: u8) -> Rotation {
    Rotation {
        pre: pre.into(),
        sn,
        prior: prior.into(),
        keys: vec![signer(n).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&signer(n + 1).public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 1,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    }
}

#[test]
fn a_log_runs_on_version_2_events_in_each_kind() {
    for kind in [Kind::Json, Kind::Cbor, Kind::Mgpk, Kind::Cesr] {
        let format = Format::v2(kind);
        let terms = Inception {
            witnesses: vec![witness(1).public_key()],
            witness_threshold: 1,
            ..Inception::single(
                &signer(1).public_key(),
                &key_digest(&signer(2).public_key()),
            )
        };
        let witnessed = |event: Event, by: &Signer| {
            let mut message = signed(event.clone(), by);
            message.witness_signatures =
                vec![IndexedSignature::both(0, witness(1).sign(&event.raw))];
            message
        };
        let icp = incept_as(&terms, format).unwrap();
        assert_eq!(icp.format(), format);
        // The identifier is the digest of the bytes, so each kind makes its own.
        assert_ne!(icp.pre(), incept(&terms).unwrap().pre());
        let ixn = interact_as(
            icp.pre(),
            1,
            icp.said(),
            vec![seal(icp.pre(), 0, icp.said())],
            format,
        )
        .unwrap();
        let rot = rotate_as(&rotation(icp.pre(), 2, ixn.said(), 2), format).unwrap();
        assert!(rot.ked.contains_key("c"), "a version 2 rotation has traits");

        // The whole log as one stream, then read back and processed.
        let mut stream = Vec::new();
        for message in [
            witnessed(icp.clone(), &signer(1)),
            witnessed(ixn.clone(), &signer(1)),
            witnessed(rot.clone(), &signer(2)),
        ] {
            stream.extend(message.encode_bytes().unwrap());
        }
        let mut log = Log::new();
        let outcomes = log.process_bytes(&stream).unwrap();
        assert_eq!(outcomes.len(), 3, "{kind:?}");
        let state = log.kel(icp.pre()).unwrap().state().unwrap().clone();
        assert_eq!((state.sn, &state.keys), (2, &vec![signer(2).public_key()]));

        // The attachments of a version 2 event are under the version 2.00 table: `-K` for the
        // controller's signatures, counted in quadlets (one 88-character signature is 22).
        let text =
            String::from_utf8_lossy(&witnessed(ixn.clone(), &signer(1)).encode_bytes().unwrap())
                .into_owned();
        assert!(text.contains("-KAW") && text.contains("-LAW"), "{kind:?}");

        // A receipt sent after the event, in the same format.
        let mut later = Message::new(
            receipt_as(icp.pre(), 2, rot.said(), format).unwrap(),
            vec![],
        );
        later.witness_signatures = vec![IndexedSignature::both(0, witness(1).sign(&rot.raw))];
        let bytes = later.encode_bytes().unwrap();
        log.process_bytes(&bytes).unwrap();
    }
}

#[test]
fn a_native_message_is_found_in_a_stream_without_a_code_table_stated() {
    let icp = incept_as(
        &Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        ),
        Format::v2(Kind::Cesr),
    )
    .unwrap();
    let bytes = signed(icp.clone(), &signer(1)).encode_bytes().unwrap();
    assert!(bytes.starts_with(b"-F"));

    // Under the version 1.00 table `-F` is a group of signatures. The version primitive that a
    // native message starts with tells the reader which it is, in text and in binary.
    let text = String::from_utf8(bytes.clone()).unwrap();
    for stream in [bytes.clone(), openkeri::cesr::to_binary(&text).unwrap()] {
        let mut reader = Reader::new(&stream);
        let Some(Frame::Group(group)) = reader.next_frame().unwrap() else {
            panic!("the message is a group")
        };
        assert_eq!(group.name(), Some("native message with fixed fields"));
        assert_eq!(group.to_text().unwrap().as_bytes(), &icp.raw[..]);
        let messages = Message::parse_bytes(&stream).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].event, icp);
        assert_eq!(messages[0].signatures.len(), 1);
    }
}

#[test]
fn the_two_versions_keep_their_own_fields() {
    let icp = incept(&Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    ))
    .unwrap();
    let v1 = openkeri::event::rotate(&rotation(icp.pre(), 1, icp.said(), 2)).unwrap();
    assert!(!v1.ked.contains_key("c"));

    // To version 2 and back: the rotation gains an empty list of traits and gives it up again.
    let v2 = v1.reformat(Format::v2(Kind::Json)).unwrap();
    assert_eq!(v2.ked["c"], json!([]));
    assert!(v2.text().starts_with("{\"v\":\"KERICAACAAJSON"));
    assert_eq!(v2.reformat(Format::V1).unwrap(), v1);

    // A version 2 rotation that states a trait has no version 1 form.
    let with_trait = rotate_as(
        &Rotation {
            config: vec!["NRB".into()],
            ..rotation(icp.pre(), 1, icp.said(), 2)
        },
        Format::v2(Kind::Cesr),
    )
    .unwrap();
    assert!(with_trait.reformat(Format::V1).is_err());
    assert!(
        with_trait.text().contains("-JABXNRB"),
        "{}",
        with_trait.text()
    );

    // A trait that says what kind of log this is cannot arrive in a rotation.
    let mut log = Log::new();
    log.process(signed(icp.clone(), &signer(1))).unwrap();
    let late = rotate_as(
        &Rotation {
            config: vec!["EO".into()],
            witness_threshold: 0,
            ..rotation(icp.pre(), 1, icp.said(), 2)
        },
        Format::v2(Kind::Json),
    )
    .unwrap();
    let refused = log.process(signed(late, &signer(2))).unwrap_err();
    assert!(refused.0.contains("inception only"), "{refused}");

    // A version 1 rotation with the version 2 field is refused, and so is the other way round.
    let swap = |event: &Event, from: &str, to: &str| {
        let mut ked = event.ked.clone();
        ked.insert(
            "v".into(),
            json!(event.ked["v"].as_str().unwrap().replace(from, to)),
        );
        Event::from_sad(ked).unwrap_err().to_string()
    };
    assert!(swap(&v2, "KERICAACAAJSON", "KERI10JSON00").contains("17 characters"));
    let v2_string = v2.ked["v"].as_str().unwrap().to_string();
    let mut ked = v1.ked.clone();
    ked.insert("v".into(), json!(v2_string));
    let refused = Event::from_sad(ked).unwrap_err().to_string();
    assert!(refused.contains("version 2 'rot'"), "{refused}");

    // The native form belongs to version 2.
    assert!(v1
        .reformat(Format {
            version: 1,
            kind: Kind::Cesr
        })
        .is_err());
}

#[test]
fn numbers_and_thresholds_take_their_native_forms() {
    // A sequence number takes the smallest number code that holds it; a weighted threshold is
    // Base64 text, with a nested clause under `k` and `v`.
    let icp = incept_as(
        &Inception {
            keys: (1..=3).map(|n| signer(n).public_key()).collect(),
            threshold: Threshold::Weighted(vec![vec![(1, 2).into(), (1, 2).into(), (1, 2).into()]]),
            next: (4..=6)
                .map(|n| key_digest(&signer(n).public_key()))
                .collect(),
            next_threshold: Threshold::Simple(2),
            ..Inception::single("", "")
        },
        Format::v2(Kind::Cesr),
    )
    .unwrap();
    assert!(icp.text().contains("4AADA1s2c1s2c1s2"), "{}", icp.text());
    for (sn, code) in [(1u128, "MAAB"), (65_535, "MP__"), (65_536, "RAAAAQAA")] {
        let ixn = interact_as(icp.pre(), sn, icp.said(), vec![], Format::v2(Kind::Cesr)).unwrap();
        assert!(ixn.text().contains(&format!("{}{code}", icp.pre())), "{sn}");
        assert_eq!(
            Event::from_bytes(Kind::Cesr, &ixn.raw)
                .unwrap()
                .sn()
                .unwrap(),
            sn
        );
    }

    // The threshold of the KERI specification's annex, in both directions.
    let nested = json!([
        [{"1/2": ["1/2", "1/2", "1/2"]}, "1/2", {"1/2": ["1", "1"]}],
        ["1/2", {"1/2": ["1", "1"]}]
    ]);
    let mut ked = icp.ked.clone();
    ked.insert("kt".into(), nested.clone());
    ked.insert("d".into(), json!(""));
    ked.insert("i".into(), json!(""));
    let made = openkeri::said::saidify(&ked, &["d", "i"]).unwrap();
    let text = openkeri::native::write(&made).unwrap();
    assert!(
        text.contains("1s2k1s2v1s2v1s2c1s2c1s2k1v1a1s2c1s2k1v1"),
        "{text}"
    );
    assert_eq!(
        openkeri::native::read(text.as_bytes()).unwrap()["kt"],
        nested
    );
}

// ---- a credential in version 2 ----

#[test]
fn a_version_2_credential_is_written_natively_and_verifies_against_its_registry() {
    const DT: &str = "2027-03-15T00:00:00.000000+00:00";
    const SCHEMA: &str = "EAllThM1rLBSMZ_ozM1uAnFvSfC0N1jaQ42aKU5sCZ5Q";
    let (mut log, mut registries) = (Log::new(), Registries::new());
    let icp = incept(&Inception::single(
        &signer(1).public_key(),
        &key_digest(&signer(2).public_key()),
    ))
    .unwrap();
    log.process(signed(icp.clone(), &signer(1))).unwrap();
    let vcp =
        tel::registry_incept(icp.pre(), "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U").unwrap();
    let mut prior = icp.said().to_string();
    let mut anchor = |event: &Event, sn: u128, log: &mut Log| {
        let ixn = openkeri::event::interact(
            icp.pre(),
            sn,
            &prior,
            vec![seal(event.pre(), event.sn().unwrap(), event.said())],
        )
        .unwrap();
        log.process(signed(ixn.clone(), &signer(1))).unwrap();
        prior = ixn.said().into();
    };
    anchor(&vcp, 1, &mut log);
    registries.process(vcp.clone(), &log).unwrap();

    let terms = Terms {
        issuer: icp.pre().into(),
        schema: SCHEMA.into(),
        registry: Some(vcp.pre().into()),
        nonce: Some("0ABhY2Rjc3BlY3dvcmtyYXdh".into()),
        dt: DT.into(),
        data: json!({ "coverage": 0.88, "name": "Sunspot College", "tags": ["a", null, true] })
            .as_object()
            .unwrap()
            .clone(),
        rules: Some(json!({ "d": "", "l": "Provided on an AS IS basis." })),
        ..Terms::default()
    };
    for kind in [Kind::Json, Kind::Cesr] {
        let made = credential_as(&terms, Format::v2(kind)).unwrap();
        assert_eq!(made.sad["t"], "acm");
        assert_eq!(made.registry(), Some(vcp.pre()));
        if kind == Kind::Cesr {
            assert!(
                made.text().unwrap().starts_with("-G"),
                "{}",
                made.text().unwrap()
            );
            assert!(
                made.text()
                    .unwrap()
                    .contains("0J_v0OACDCCAACAA0J_tXacm0J_d"),
                "{}",
                made.text().unwrap()
            );
        }
        // Read back: the same credential, its numbers, lists and text as they were.
        let read = Credential::from_bytes(&made.raw).unwrap();
        assert_eq!(read, made);
        assert_eq!(read.attributes().unwrap()["coverage"], json!(0.88));
        assert_eq!(read.attributes().unwrap()["tags"], json!(["a", null, true]));

        // The most compact form has the same digest and reads on its own.
        let compact = made.compact().unwrap();
        assert_eq!(compact.said(), made.said());
        assert!(compact.sad["a"].is_string() && compact.sad["r"].is_string());
        assert_eq!(Credential::from_bytes(&compact.raw).unwrap(), compact);

        // With fixed fields: every field present, the absent ones empty, and no labels natively.
        let fixed = made.fixed().unwrap();
        assert_eq!(fixed.sad["t"], "act");
        assert_eq!(fixed.sad["e"], json!({}));
        assert_ne!(fixed.said(), made.said());
        assert_eq!(Credential::from_bytes(&fixed.raw).unwrap(), fixed);
        if kind == Kind::Cesr {
            assert!(
                fixed.text().unwrap().starts_with("-F"),
                "{}",
                fixed.text().unwrap()
            );
            assert!(
                fixed.text().unwrap()[4..].starts_with("0OACDCCAACAAXactE"),
                "{}",
                fixed.text().unwrap()
            );
            assert!(
                fixed.text().unwrap().contains("-IAA-I"),
                "an empty edge section, then the rules"
            );
        }
        let mut short = fixed.sad.clone();
        short.remove("e");
        let bytes = openkeri::said::serialize_as(Kind::Json, &{
            let mut json = short.clone();
            json.insert("v".into(), json!("ACDCCAACAAJSONAAAA."));
            json
        })
        .unwrap();
        assert!(Credential::parse(&String::from_utf8(bytes).unwrap())
            .unwrap_err()
            .to_string()
            .contains("all present"));

        // A block changed after the digest was made is refused.
        let mut forged = made.sad.clone();
        forged["a"]["name"] = json!("Moonshadow College");
        let bytes = openkeri::said::serialize_as(kind, &forged).unwrap();
        assert!(Credential::parse(&String::from_utf8(bytes).unwrap()).is_err());
    }

    // Issued in the registry its `rd` names, the JSON one verifies.
    let made = credential_as(&terms, Format::v2(Kind::Json)).unwrap();
    let iss = tel::issue(made.said(), vcp.pre(), DT).unwrap();
    anchor(&iss, 2, &mut log);
    registries.process(iss, &log).unwrap();
    let report = verify::credential(&made, &log, &registries, &|_| None);
    assert_eq!(report.problems, Vec::<String>::new());
}
