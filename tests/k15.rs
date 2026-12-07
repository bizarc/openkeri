//! Row K15 of the roadmap: what rows K2 to K8 left in the core crate.

use openkeri::cesr::{self, IndexedSignature};
use openkeri::event::{incept, rotate, Inception, Message, Rotation};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{self, key_digest, Algorithm, Signer};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn ed448(n: u8, transferable: bool) -> Signer {
    Signer::new(Algorithm::Ed448, &[n; 57], transferable).unwrap()
}

/// The first two test vectors of RFC 8032, section 7.4: the empty message and one byte.
#[test]
fn ed448_keys_and_signatures_match_rfc_8032() {
    let vectors = [
        (
            "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b",
            "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180",
            "",
            "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600",
        ),
        (
            "c4eab05d357007c632f3dbb48489924d552b08fe0c353a0d4a1f00acda2c463afbea67c5e8d2877c5e3bc397a659949ef8021e954e0a12274e",
            "43ba28f430cdff456ae531545f7ecd0ac834a55d9358c0372bfa0c6c6798c0866aea01eb00742802b8438ea4cb82169c235160627b4c3a9480",
            "03",
            "26b8f91727bd62897af15e41eb43c377efb9c610d48f2335cb0bd0087810f4352541b143c4b981b7e18f62de8ccdf633fc1bf037ab7cd779805e0dbcc0aae1cbcee1afb2e027df36bc04dcecbf154336c19f0af7e0a6472905e799f1953d2a0ff3348ab21aa4adafd1d234441cf807c03a00",
        ),
    ];
    for (secret, public, message, signature) in vectors {
        let (public, message, signature) = (unhex(public), unhex(message), unhex(signature));
        for transferable in [true, false] {
            let signer = Signer::new(Algorithm::Ed448, &unhex(secret), transferable).unwrap();
            assert_eq!(signer.algorithm(), Algorithm::Ed448);
            let key = signer.public_key();
            assert_eq!(&key[..4], if transferable { "1AAD" } else { "1AAC" });
            assert_eq!(cesr::decode(&key).unwrap().1, public);
            assert_eq!(signer.sign(&message), signature);
            assert!(signer.sign_qb64(&message).starts_with("1AAE"));
            assert!(keys::verify(&key, &message, &signature).unwrap());
            assert!(!keys::verify(&key, b"another message", &signature).unwrap());
            let mut forged = signature.clone();
            forged[0] ^= 1;
            assert!(!keys::verify(&key, &message, &forged).unwrap_or(false));
            assert!(keys::verify(&key, &message, &signature[..113]).is_err());
        }
    }
    // An indexed signature travels under each of the four indexed Ed448 codes.
    let signer = ed448(5, true);
    let raw = signer.sign(b"abc");
    for (index, ondex, code) in [
        (3, Some(3), "0A"),
        (3, Some(9), "0A"),
        (3, None, "0B"),
        (70, Some(70), "3A"),
        (70, None, "3B"),
    ] {
        let indexed = IndexedSignature {
            index,
            ondex,
            raw: raw.clone(),
            algorithm: Algorithm::Ed448,
        };
        let text = indexed.encode().unwrap();
        assert!(text.starts_with(code), "{code}: {}", &text[..8]);
        let (read, used) = cesr::Indexed::parse_text(&text).unwrap();
        assert_eq!(used, text.len());
        let read = IndexedSignature::from_indexed(read).unwrap();
        assert_eq!(read, indexed);
        assert!(keys::verify(&signer.public_key(), b"abc", &read.raw).unwrap());
    }
    // A private key is 57 bytes. The seed code `K` holds 56, and makes no signer.
    assert!(Signer::new(Algorithm::Ed448, &[1; 56], true).is_err());
    let carried = cesr::encode("K", &[1; 56]).unwrap();
    assert_eq!(cesr::decode(&carried).unwrap().1, vec![1; 56]);
    assert!(Signer::from_qb64(&carried, true).is_err());
}

/// A log whose keys are Ed448, with a witness on Ed448, rotated to Ed25519.
#[test]
fn a_log_runs_on_ed448_keys() {
    let (first, second, third) = (
        ed448(1, true),
        ed448(2, true),
        Signer::from_seed(&[3; 32], true),
    );
    let witness = ed448(11, false);
    let mut terms = Inception::single(&first.public_key(), &key_digest(&second.public_key()));
    terms.self_addressing = true;
    terms.witnesses = vec![witness.public_key()];
    terms.witness_threshold = 1;
    let icp = incept(&terms).unwrap();
    let mut message = Message::new(icp.clone(), vec![first.sign_indexed(&icp.raw, 0)]);
    message.witness_signatures = vec![witness.sign_indexed(&icp.raw, 0)];

    // Each signature travels under an indexed Ed448 code, and reads back the same.
    let text = message.encode().unwrap();
    let attachments = &text[icp.raw.len()..];
    assert!(
        attachments.starts_with("-AAB0AAA"),
        "{}",
        &attachments[..12]
    );
    assert_eq!(Message::parse_stream(&text).unwrap(), vec![message.clone()]);

    let mut log = Log::new();
    assert_eq!(log.process(message.clone()).unwrap(), Outcome::Accepted);
    let mut forged = message.clone();
    forged.signatures = vec![IndexedSignature {
        algorithm: Algorithm::Ed448,
        ..IndexedSignature::both(0, ed448(9, true).sign(&icp.raw))
    }];
    assert!(Log::new().process(forged).is_err());

    // The rotation is signed by the Ed448 key committed to, and moves the log to Ed25519.
    let rot = rotate(&Rotation {
        pre: icp.pre().to_string(),
        sn: 1,
        prior: icp.said().to_string(),
        keys: vec![second.public_key()],
        threshold: openkeri::threshold::Threshold::Simple(1),
        next: vec![key_digest(&third.public_key())],
        next_threshold: openkeri::threshold::Threshold::Simple(1),
        witness_threshold: 1,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        config: vec![],
        delegated: false,
    })
    .unwrap();
    let mut message = Message::new(rot.clone(), vec![second.sign_indexed(&rot.raw, 0)]);
    message.receipts = vec![(witness.public_key(), witness.sign(&rot.raw))];
    let text = message.encode().unwrap();
    assert_eq!(Message::parse_stream(&text).unwrap(), vec![message.clone()]);
    assert_eq!(log.process(message).unwrap(), Outcome::Accepted);
    assert_eq!(log.kel(icp.pre()).unwrap().state().unwrap().sn, 1);
}

/// The X25519 keys that go with an Ed25519 pair are libsodium's: the pair of its own
/// conversion test (`test/default/ed25519_convert.c`), from the seed to both keys.
#[test]
fn the_x25519_keys_of_an_ed25519_pair_are_libsodiums() {
    use openkeri::cipher;
    let seed = unhex("421151a459faeade3d247115f94aedae42318124095afabe4d1451a559faedee");
    let signer = Signer::new(Algorithm::Ed25519, &seed, true).unwrap();
    let public = cipher::public_from_signing_key(&signer.public_key()).unwrap();
    assert_eq!(
        cesr::decode(&public).unwrap().1,
        unhex("f1814f0e8ff1043d8a44d25babff3cedcae6c22c3edaa48f857ae70de2baae50")
    );
    let private = cipher::private_from_seed(&cesr::encode(cesr::SEED, &seed).unwrap()).unwrap();
    assert_eq!(
        cesr::decode(&private).unwrap().1,
        unhex("8052030376d47112be7f73ed7a019293dd12ad910b654455798b4667d73de166")
    );
}

mod credentials {
    use openkeri::acdc::{self, credential_as, Credential, Signed, Terms};
    use openkeri::event::{incept, interact, Format, Inception, Message};
    use openkeri::kel::{Log, Source};
    use openkeri::keys::{key_digest, Signer};
    use openkeri::routed::Checked;
    use openkeri::said::{self, Kind, Sad, Version};
    use openkeri::seal::Seal;
    use serde_json::{json, Value};

    const SCHEMA: &str = "EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B";
    const ISSUER: &str = "EN2IWjHH-XKtnB10vQXMcVEzAZBgietjFHjrxk0zXCnV";
    const KINDS: [Kind; 4] = [Kind::Json, Kind::Cbor, Kind::Mgpk, Kind::Cesr];

    fn issuer(log: &mut Log) -> (Signer, String, String) {
        let signer = Signer::from_seed(&[21; 32], true);
        let next = Signer::from_seed(&[22; 32], true);
        let icp = incept(&Inception::single(
            &signer.public_key(),
            &key_digest(&next.public_key()),
        ))
        .unwrap();
        let (pre, said) = (icp.pre().to_string(), icp.said().to_string());
        let message = Message::new(icp.clone(), vec![signer.sign_indexed(&icp.raw, 0)]);
        log.receive(message, Source::Local).unwrap();
        (signer, pre, said)
    }

    fn terms(issuer: &str, name: &str) -> Terms {
        let Value::Object(data) = json!({ "name": name, "score": 7 }) else {
            unreachable!()
        };
        Terms {
            issuer: issuer.into(),
            schema: SCHEMA.into(),
            dt: "2026-12-07T00:00:00.000000+00:00".into(),
            data,
            ..Terms::default()
        }
    }

    /// A version 2 credential is written and read in each serialization, and its compact form
    /// has its digest in each.
    #[test]
    fn a_credential_is_written_in_cbor_and_messagepack() {
        let mut saids = Vec::new();
        for kind in KINDS {
            let made = credential_as(&terms(ISSUER, "Ada"), Format::v2(kind)).unwrap();
            let version = Version::parse(made.sad["v"].as_str().unwrap()).unwrap();
            assert_eq!((version.kind, version.size), (kind, made.raw.len()));
            let read = Credential::from_bytes(&made.raw).unwrap();
            assert_eq!(read, made);
            assert_eq!(read.attributes().unwrap()["name"], "Ada");
            assert_eq!(made.text().is_ok(), matches!(kind, Kind::Json | Kind::Cesr));
            let compact = made.compact().unwrap();
            assert_eq!(compact.said(), made.said());
            assert_eq!(Credential::from_bytes(&compact.raw).unwrap(), compact);
            // One changed byte of the attributes is refused.
            let at = made
                .raw
                .windows(3)
                .position(|w| w == b"Ada")
                .expect("the name is in the bytes");
            let mut forged = made.raw.clone();
            forged[at] = b'I';
            assert!(Credential::from_bytes(&forged).is_err());
            saids.push(made.said().to_string());
        }
        // The digest is over the bytes, so each serialization has its own.
        saids.sort();
        saids.dedup();
        assert_eq!(saids.len(), KINDS.len());
        // Version 1 is JSON only.
        let cbor = Format {
            version: 1,
            kind: Kind::Cbor,
        };
        assert!(credential_as(&terms(ISSUER, "Ada"), cbor).is_err());
    }

    /// Credentials in four serializations, each with attachments of its own, in one stream
    /// with a key event between them.
    #[test]
    fn signed_credentials_stream_in_line_with_other_messages() {
        let mut log = Log::new();
        let (signer, pre, icp_said) = issuer(&mut log);
        let witness = Signer::from_seed(&[23; 32], false);
        let made: Vec<Credential> = KINDS
            .iter()
            .map(|kind| credential_as(&terms(&pre, "Ada"), Format::v2(*kind)).unwrap())
            .collect();

        // The issuer's log seals the last credential's digest.
        let seal = Seal::digest(made[3].said()).unwrap().to_json();
        let ixn = interact(&pre, 1, &icp_said, vec![seal]).unwrap();
        let sealing = Message::new(ixn.clone(), vec![signer.sign_indexed(&ixn.raw, 0)]);
        log.receive(sealing.clone(), Source::Local).unwrap();

        let mut stream = Vec::new();
        for (n, credential) in made.iter().enumerate() {
            let mut signed = Signed::new(credential.clone());
            match n {
                // Signed by the issuer's keys, under its latest establishment event.
                0 | 1 => signed.message.endorse(
                    pre.clone(),
                    None,
                    vec![signer.sign_indexed(&credential.raw, 0)],
                ),
                // Signed by the issuer's keys under a named event, and by a key that cannot
                // rotate.
                2 => {
                    signed.message.endorse(
                        pre.clone(),
                        Some((0, icp_said.clone())),
                        vec![signer.sign_indexed(&credential.raw, 0)],
                    );
                    signed
                        .message
                        .receipts
                        .push((witness.public_key(), witness.sign(&credential.raw)));
                }
                // Sealed in the issuer's log.
                _ => signed.message.seal_source = Some((1, ixn.said().to_string())),
            }
            stream.extend(signed.encode().unwrap());
            if n == 1 {
                stream.extend(sealing.encode_bytes().unwrap());
            }
        }

        let read = acdc::read_stream(&stream).unwrap();
        assert_eq!(read.len(), 4);
        for (signed, credential) in read.iter().zip(&made) {
            assert_eq!(&signed.credential, credential);
            let Checked::By(authors) = signed.authenticate(&log).unwrap() else {
                panic!("the issuer's log is held")
            };
            assert!(authors.iter().any(|a| a.pre == pre));
        }
        assert_eq!(read[2].message.receipts.len(), 1);
        // The whole stream holds five messages; the key event is the third.
        let all = Message::parse_bytes(&stream).unwrap();
        assert_eq!(all.len(), 5);
        assert_eq!(all[2].event.ilk(), "ixn");
        assert!(Signed::of(all[2].clone()).unwrap().is_none());

        // A credential with no attachment is not vouched for here.
        assert!(Signed::new(made[0].clone()).authenticate(&log).is_err());
        // A signature by another key is refused.
        let mut forged = Signed::new(made[0].clone());
        let other = Signer::from_seed(&[29; 32], true);
        forged
            .message
            .endorse(pre.clone(), None, vec![other.sign_indexed(&made[0].raw, 0)]);
        assert!(forged.authenticate(&log).is_err());
        // A credential whose bytes changed in the stream is refused when the stream is read.
        let at = stream.windows(3).position(|w| w == b"Ada").unwrap();
        let mut changed = stream.clone();
        changed[at] = b'I';
        assert!(acdc::read_stream(&changed).is_err());
    }

    /// A version 2 credential that states no message type is of type `acm`.
    #[test]
    fn a_credential_without_a_message_type_is_read_as_acm() {
        let typed = credential_as(&terms(ISSUER, "Ada"), Format::v2(Kind::Json))
            .unwrap()
            .compact()
            .unwrap();
        assert_eq!(typed.message_type(), Some("acm"));
        let mut sad: Sad = typed.sad.clone();
        sad.shift_remove("t");
        let mut version = Version::parse(sad["v"].as_str().unwrap()).unwrap();
        version.size = said::serialize(&sad).len();
        sad.insert("v".into(), Value::String(version.text().unwrap()));
        let sad = said::saidify(&sad, &["d"]).unwrap();
        let text = said::serialize(&sad);
        assert!(!text.contains("\"t\""));
        let read = Credential::parse(&text).unwrap();
        assert_eq!(read.message_type(), Some("acm"));
        assert_ne!(read.said(), typed.said());
        assert_eq!(read.schema(), SCHEMA);
        // A version 1 credential has no message type.
        let v1 = acdc::credential(&terms(ISSUER, "Ada")).unwrap();
        assert_eq!(v1.message_type(), None);
    }

    /// A reserved label among the attributes keeps its meaning at every level, in what is
    /// written and in what is read.
    #[test]
    fn reserved_labels_among_attributes_keep_their_meaning() {
        let format = Format::v2(Kind::Json);
        for (label, field) in [("u", "nonce"), ("i", "recipient"), ("dt", "dt")] {
            let mut terms = terms(ISSUER, "Ada");
            terms.data.insert(label.into(), json!("anything"));
            let refused = credential_as(&terms, format).unwrap_err().0;
            assert!(refused.contains(field), "{refused}");
        }
        for label in ["n", "o", "w", "l"] {
            let mut terms = terms(ISSUER, "Ada");
            terms.data.insert(label.into(), json!("anything"));
            assert!(credential_as(&terms, format)
                .unwrap_err()
                .0
                .contains("reserved"));
            // At a lower level too.
            let mut terms = self::terms(ISSUER, "Ada");
            terms
                .data
                .insert("address".into(), json!({ "city": "Paris", label: 1 }));
            assert!(credential_as(&terms, format)
                .unwrap_err()
                .0
                .contains("reserved"));
            let mut terms = self::terms(ISSUER, "Ada");
            terms.aggregate = Some(vec![json!({ "name": "Ada", label: "x" })]);
            assert!(credential_as(&terms, format)
                .unwrap_err()
                .0
                .contains("reserved"));
        }
        // `i`, `dt` and `rd` are read with their meaning inside a nested block.
        for (label, bad) in [
            ("i", "not an identifier"),
            ("dt", "yesterday"),
            ("rd", "a registry"),
        ] {
            let mut terms = terms(ISSUER, "Ada");
            terms.data.insert("inner".into(), json!({ label: bad }));
            assert!(credential_as(&terms, format).is_err(), "{label}");
        }
        let mut terms = terms(ISSUER, "Ada");
        terms.recipient = Some(ISSUER.into());
        terms.data.insert(
            "inner".into(),
            json!({ "i": ISSUER, "dt": "2026-12-07T00:00:00.000000+00:00", "rd": SCHEMA }),
        );
        let made = credential_as(&terms, format).unwrap();
        assert_eq!(made.recipient(), Some(ISSUER));

        // A credential someone else wrote with an attribute named `l` is refused when read.
        let mut sad = credential_as(&self::terms(ISSUER, "Ada"), format)
            .unwrap()
            .sad;
        let Value::Object(a) = &mut sad["a"] else {
            unreachable!()
        };
        a.insert("l".into(), json!("text"));
        a.insert("d".into(), json!(""));
        let a = said::saidify(a, &["d"]).unwrap();
        let mut compact = sad.clone();
        compact.insert("a".into(), a["d"].clone());
        let d = said::saidify(&compact, &["d"]).unwrap()["d"].clone();
        sad.insert("a".into(), Value::Object(a));
        sad.insert("d".into(), d);
        let mut version = Version::parse(sad["v"].as_str().unwrap()).unwrap();
        version.size = said::serialize(&sad).len();
        sad.insert("v".into(), Value::String(version.text().unwrap()));
        let refused = Credential::parse(&said::serialize(&sad)).unwrap_err().0;
        assert!(refused.contains("reserved"), "{refused}");
    }

    /// A group that averages reads one property of each far credential, named by a JSON
    /// Pointer or a SAD path, and an edge carries a reference into the credential it points to.
    #[test]
    fn a_group_averages_a_property_of_the_credentials_its_edges_point_to() {
        let format = Format::v2(Kind::Json);
        let scored = |name: &str, score: f64| {
            let mut terms = terms(ISSUER, name);
            terms.data.insert("score".into(), json!(score));
            terms
                .data
                .insert("address".into(), json!({ "city": "Paris" }));
            credential_as(&terms, format).unwrap()
        };
        let far = [scored("Ada", 4.0), scored("Bo", 8.0), scored("Cy", 9.0)];
        let find = |said: &str| far.iter().find(|c| c.said() == said);

        // A reference reads the same by JSON Pointer and by SAD path, by label or by place.
        assert_eq!(far[0].at("/a/score").unwrap(), &json!(4.0));
        assert_eq!(far[0].at("-a-score").unwrap(), &json!(4.0));
        assert_eq!(far[0].at("/a/address/city").unwrap(), "Paris");
        assert_eq!(far[0].at("-a-address-city").unwrap(), "Paris");
        assert_eq!(far[0].at("/i").unwrap(), ISSUER);
        assert_eq!(far[0].at("-4").unwrap(), SCHEMA);
        assert!(far[0].at("/a/absent").is_err());
        assert!(far[0].at("a/score").is_err());
        // The compact form holds the attribute section as a digest: nothing is there to read.
        assert!(far[0].compact().unwrap().at("/a/score").is_err());

        let mut terms = terms(ISSUER, "Dee");
        terms.edges = Some(json!({
            "d": "",
            "o": "WAVG",
            "first": { "n": far[0].said(), "w": 1, "of": "/a/score" },
            "rest": {
                "o": "AVG",
                "w": 3,
                "second": { "n": far[1].said() },
                "third": far[2].said(),
            },
        }));
        let near = credential_as(&terms, format).unwrap();
        let group = near.edge_group().unwrap().unwrap();
        assert_eq!(group.operator, "WAVG");
        // The edge's own property names the part of the far credential it is about.
        let first = &group.edges()[0];
        assert_eq!(first.properties["of"], "/a/score");
        let reference = first.properties["of"].as_str().unwrap();
        assert_eq!(
            find(&first.said).unwrap().at(reference).unwrap(),
            &json!(4.0)
        );

        // The inner group averages 8 and 9; the outer weighs 4 once and that three times.
        let average = group.average_of("/a/score", &find).unwrap();
        assert!((average - (4.0 + 3.0 * 8.5) / 4.0).abs() < 1e-12);
        assert_eq!(group.average_of("-a-score", &find).unwrap(), average);

        // A far credential that is not held, or holds no number there, gives no average.
        let fewer = |said: &str| far[..2].iter().find(|c| c.said() == said);
        assert!(group
            .average_of("/a/score", &fewer)
            .unwrap_err()
            .0
            .contains("not held"));
        assert!(group
            .average_of("/a/name", &find)
            .unwrap_err()
            .0
            .contains("no number"));
        let compacted: Vec<Credential> = far.iter().map(|c| c.compact().unwrap()).collect();
        let hidden = |said: &str| compacted.iter().find(|c| c.said() == said);
        assert!(group.average_of("/a/score", &hidden).is_err());
    }

    /// The registry's digest may sit inside a block of the aggregate section.
    #[test]
    fn the_registry_is_named_inside_a_block_of_the_aggregate_section() {
        let registry = "EPtkyMbfxNj0qxtnfm5vGDb7UjE2EZRLKbJQ7Va2CZRL";
        let mut terms = terms(ISSUER, "Ada");
        terms.aggregate = Some(vec![
            json!({ "u": "0AAxyHwW6htOZ_rANOaZb2N2", "name": "Ada" }),
            json!({ "u": "0AAxyHwW6htOZ_rANOaZb2N3", "rd": registry }),
        ]);
        for kind in KINDS {
            let made = credential_as(&terms, Format::v2(kind)).unwrap();
            assert!(made.sad.get("rd").is_none());
            assert_eq!(made.registry(), Some(registry));
            let read = Credential::from_bytes(&made.raw).unwrap();
            assert_eq!(read.registry(), Some(registry));
            // A form that discloses only the first block does not show the registry.
            let partly = made.disclose(&["A", "A.1"]).unwrap();
            assert_eq!(partly.registry(), None);
            let other = made.disclose(&["A", "A.2"]).unwrap();
            assert_eq!(other.registry(), Some(registry));
        }
    }
}

mod schemas {
    use openkeri::said::Sad;
    use openkeri::schema;
    use serde_json::{json, Value};

    fn schema_of(value: Value) -> Sad {
        let Value::Object(map) = value else {
            unreachable!()
        };
        map
    }

    fn with(version: Option<&str>, compact_first: bool) -> Sad {
        let digest = json!({ "description": "attribute section SAID", "type": "string" });
        let block = json!({
            "description": "attribute section",
            "type": "object",
            "properties": { "d": { "type": "string" }, "name": { "type": "string" } },
        });
        let one_of = if compact_first {
            json!([digest, block])
        } else {
            json!([block, digest])
        };
        let mut schema = schema_of(json!({
            "$id": "",
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "A name",
            "type": "object",
            "properties": { "a": { "oneOf": one_of } },
        }));
        if let Some(version) = version {
            schema.shift_insert(2, "version".into(), json!(version));
        }
        schema
    }

    /// An issuer's schema states its version and puts the compact variant first. A verifier
    /// still reads one that does neither.
    #[test]
    fn an_issuer_publishes_a_schema_with_a_version_and_the_compact_variant_first() {
        let made = schema::issue(&with(Some("1.0.0"), true)).unwrap();
        schema::check(&made).unwrap();
        schema::check_issued(&made).unwrap();

        let unversioned = with(None, true);
        assert!(schema::issue(&unversioned)
            .unwrap_err()
            .0
            .contains("version"));
        let read = schema::saidify(&unversioned).unwrap();
        schema::check(&read).unwrap();
        assert!(schema::check_issued(&read).is_err());

        let misordered = with(Some("1.0.0"), false);
        assert!(schema::issue(&misordered)
            .unwrap_err()
            .0
            .contains("/properties/a/oneOf"));
        let read = schema::saidify(&misordered).unwrap();
        schema::check(&read).unwrap();
        // Either order reads the same once the compact variant is taken out.
        assert_eq!(
            schema::without_compact(&Value::Object(read))["properties"]["a"]["oneOf"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(schema::issue(&with(Some("1.0"), true)).is_err());
    }
}

/// An empty nonce, credential digest or state in a blinded block is the empty primitive, and
/// a state is text under a tag or text code.
#[test]
fn an_empty_value_in_a_blinded_block_is_the_empty_primitive() {
    use openkeri::registry::Blinded;
    let nonce = "0AAxyHwW6htOZ_rANOaZb2N2";
    let empty = Blinded::new("", "", "").unwrap();
    let text = empty.text().unwrap();
    assert_eq!(&text[empty.d.len()..], "1AAP1AAP1AAP");
    assert!(empty.holds());
    assert_eq!(
        Blinded::read(&empty.attachment().unwrap()).unwrap(),
        [empty]
    );

    // A placeholder keeps its nonce, with the digest and the state empty.
    let placeholder = Blinded::new(nonce, "", "").unwrap();
    let text = placeholder.text().unwrap();
    assert_eq!(&text[placeholder.d.len()..], format!("{nonce}1AAP1AAP"));
    // A bound block with no event of the recipient yet has an empty digest there too.
    let bound = Blinded::bound(nonce, "", "", 0, "").unwrap();
    assert!(bound.text().unwrap().ends_with("1AAP"));
    assert_eq!(
        Blinded::read(&bound.attachment().unwrap()).unwrap(),
        [bound]
    );

    // A state is a tag where it fits one, and text otherwise.
    let said = "EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B";
    for state in ["issued", "revoked"] {
        let block = Blinded::new(nonce, said, state).unwrap();
        let text = block.text().unwrap();
        let tail = &text[block.d.len() + nonce.len() + said.len()..];
        assert!(!tail.starts_with("1AAP"), "{state}: {tail}");
        let read = Blinded::read(&block.attachment().unwrap()).unwrap();
        assert_eq!(read[0].ts, state);
    }
}

mod streams {
    use openkeri::cesr::{Counter, Table};
    use openkeri::event::{incept, Inception, Message};
    use openkeri::keys::{key_digest, Signer};
    use openkeri::stream::{self, Frame, Reader};

    fn message() -> Message {
        let signer = Signer::from_seed(&[31; 32], true);
        let witness = Signer::from_seed(&[32; 32], false);
        let mut terms = Inception::single(&signer.public_key(), &key_digest(&signer.public_key()));
        terms.witnesses = vec![witness.public_key()];
        terms.witness_threshold = 1;
        let icp = incept(&terms).unwrap();
        let mut message = Message::new(icp.clone(), vec![signer.sign_indexed(&icp.raw, 0)]);
        message.receipts = vec![(witness.public_key(), witness.sign(&icp.raw))];
        message.first_seen = Some((0, "2026-12-07T00:00:00.000000+00:00".into()));
        message
    }

    /// A stream is written as annotated text and read back the same, by the reader and by
    /// taking the annotation out.
    #[test]
    fn a_stream_is_annotated_and_read_back() {
        let message = message();
        let plain = message.encode().unwrap();
        let two = format!("{plain}{plain}");
        let annotated = stream::annotate(two.as_bytes()).unwrap();
        // One frame to a line: the event, then each group with its name and what it holds.
        assert!(annotated.starts_with('\n'));
        let lines: Vec<&str> = annotated.trim_start().lines().collect();
        assert!(lines[0].starts_with("{\"v\":\"KERI10JSON"));
        assert!(lines[1].starts_with("-AAB  # "), "{}", lines[1]);
        assert!(lines[2].starts_with("  AA") && lines[2].contains("index 0"));
        assert!(lines
            .iter()
            .all(|l| l.starts_with('{') || l.contains("  # ")));
        assert_eq!(stream::deannotate(&annotated), two);
        // The text starts with a line feed, and the reader takes it as it is.
        let with_lead = annotated.clone();
        assert_eq!(
            Message::parse_stream(&with_lead).unwrap(),
            vec![message.clone(), message.clone()]
        );
        assert_eq!(
            stream::frames(with_lead.as_bytes()).unwrap(),
            stream::frames(two.as_bytes()).unwrap()
        );
        // The same under the version 2 table, where groups nest.
        let signer = Signer::from_seed(&[33; 32], true);
        let v2 = openkeri::event::incept_as(
            &Inception::single(&signer.public_key(), &key_digest(&signer.public_key())),
            openkeri::event::Format::v2(openkeri::said::Kind::Json),
        )
        .unwrap();
        let mut second = Message::new(v2.clone(), vec![signer.sign_indexed(&v2.raw, 0)]);
        second.first_seen = Some((0, "2026-12-07T00:00:00.000000+00:00".into()));
        let text = second.encode().unwrap();
        let annotated = stream::annotate(text.as_bytes()).unwrap();
        assert!(annotated.lines().any(|l| l.starts_with("  ")));
        assert_eq!(stream::deannotate(&annotated), text);
        assert_eq!(Message::parse_stream(&annotated).unwrap(), vec![second]);
        // Binary has no place in text.
        let binary = openkeri::cesr::to_binary(&plain[message.event.raw.len()..]).unwrap();
        assert!(stream::annotate(&binary).is_err());
    }

    /// A stream states the minor version of its table. A later one than the crate holds is
    /// read with the codes held, and a code it may have added is carried whole.
    #[test]
    fn a_later_minor_version_of_a_table_is_read_with_the_codes_held() {
        let genus = |major: u64, minor: u64| {
            Counter {
                code: "-_AAA".into(),
                count: (major << 12) | minor,
            }
            .text()
            .unwrap()
        };
        assert_eq!((Table::V1.minor(), Table::V2.minor()), (0, 0));
        // Every code held was in minor version 0 of its table.
        for table in [Table::V1, Table::V2] {
            for letter in ('A'..='Z').chain('a'..='z') {
                if let Some(kind) = table.group(letter) {
                    assert_eq!(kind.since, 0);
                    assert!(table.group_at(letter, 0).is_some());
                }
            }
        }
        // Version 2.01 with a code the 2.00 table lacks: the group is lifted off whole.
        let unknown = "-zAC";
        assert!(Table::V2.group('z').is_none());
        let text = format!("{}{unknown}AAAAAAAA-KAB{}", genus(2, 1), "AAAA");
        let mut reader = Reader::new(text.as_bytes());
        assert!(matches!(
            reader.next_frame().unwrap(),
            Some(Frame::GenusVersion(_))
        ));
        assert_eq!((reader.table(), reader.minor()), (Table::V2, 1));
        let Some(Frame::Group(carried)) = reader.next_frame().unwrap() else {
            panic!("a group")
        };
        assert_eq!((carried.name(), carried.text.as_str()), (None, "AAAAAAAA"));
        assert!(carried.elements().is_err());
        assert!(matches!(
            reader.next_frame().unwrap(),
            Some(Frame::Group(_))
        ));
        // Version 1.01 with an unknown code cannot be sized, and the error says why.
        let text = format!("{}-zAB", genus(1, 1));
        let refused = stream::frames(text.as_bytes()).unwrap_err().0;
        assert!(refused.contains("states version 1.01"), "{refused}");
        // A major version the crate does not hold is refused.
        assert!(stream::frames(genus(3, 0).as_bytes()).is_err());
    }
}

/// Typed and blinded media values travel under `-c`, several to a group, each held to its
/// digest.
#[test]
fn typed_and_blinded_media_values_are_attached_and_read() {
    use openkeri::registry::TypedMedia;
    use openkeri::stream::{self, Element, Frame};
    let nonce = "0AAxyHwW6htOZ_rANOaZb2N2";
    let json = TypedMedia::new(nonce, "application/json", "{\"name\":\"Ada\"}").unwrap();
    let plain = TypedMedia::new("", "text/plain", "a line of text").unwrap();
    assert!(json.holds() && plain.holds());
    assert_ne!(
        json.d,
        TypedMedia::new(
            "0AAxyHwW6htOZ_rANOaZb2N3",
            "application/json",
            "{\"name\":\"Ada\"}"
        )
        .unwrap()
        .d
    );
    let attachment = TypedMedia::attach(&[json.clone(), plain.clone()]).unwrap();
    assert!(attachment.starts_with("-c"));
    assert_eq!(
        TypedMedia::read(&attachment).unwrap(),
        [json.clone(), plain]
    );

    // The stream reader frames the group and reads eight primitives inside it.
    let genus = openkeri::cesr::Counter {
        code: "-_AAA".into(),
        count: 2 << 12,
    };
    let frames = stream::frames((genus.text().unwrap() + &attachment).as_bytes()).unwrap();
    let Frame::Group(group) = &frames[1] else {
        panic!("a group")
    };
    assert_eq!(
        group.name(),
        Some("typed and blinded media type quadruples")
    );
    let elements = group.elements().unwrap();
    assert_eq!(elements.len(), 8);
    assert!(elements.iter().all(|e| matches!(e, Element::Primitive(_))));

    // A changed value does not hold to the digest.
    let mut forged = json.clone();
    forged.value = "{\"name\":\"Bo\"}".into();
    assert!(!forged.holds());
    let text = TypedMedia::attach(&[json]).unwrap();
    let swapped = text.replacen(nonce, "0AAxyHwW6htOZ_rANOaZb2N3", 1);
    assert!(TypedMedia::read(&swapped).is_err());
    assert!(TypedMedia::new(nonce, "", "x").is_err());
    assert!(TypedMedia::attach(&[]).is_err());
}

mod waiting {
    use openkeri::event::{incept, rotate, Format, Inception, Message, Rotation};
    use openkeri::kel::{Log, Source};
    use openkeri::keys::{key_digest, Signer};
    use openkeri::routed::{self, Checked, Escrow, Heading, Released};
    use openkeri::said::Sad;
    use openkeri::store::{Memory, Stored};
    use openkeri::threshold::Threshold;
    use serde_json::{json, Value};

    const DT: &str = "2026-12-07T00:00:00.000000+00:00";

    struct Party {
        keys: [Signer; 3],
        pre: String,
        icp: Message,
        rot: Message,
    }

    fn party(n: u8) -> Party {
        let keys = [n, n + 1, n + 2].map(|seed| Signer::from_seed(&[seed; 32], true));
        let icp = incept(&Inception::single(
            &keys[0].public_key(),
            &key_digest(&keys[1].public_key()),
        ))
        .unwrap();
        let rot = rotate(&Rotation {
            pre: icp.pre().to_string(),
            sn: 1,
            prior: icp.said().to_string(),
            keys: vec![keys[1].public_key()],
            threshold: Threshold::Simple(1),
            next: vec![key_digest(&keys[2].public_key())],
            next_threshold: Threshold::Simple(1),
            witness_threshold: 0,
            cuts: vec![],
            adds: vec![],
            data: vec![],
            config: vec![],
            delegated: false,
        })
        .unwrap();
        Party {
            pre: icp.pre().to_string(),
            icp: Message::new(icp.clone(), vec![keys[0].sign_indexed(&icp.raw, 0)]),
            rot: Message::new(rot.clone(), vec![keys[1].sign_indexed(&rot.raw, 0)]),
            keys,
        }
    }

    /// A reply from the party at a route, signed by one of its keys under an event of its log.
    fn reply(party: &Party, route: &str, key: usize, at: Option<u128>) -> Message {
        let Value::Object(a): Value = json!({ "said": route }) else {
            unreachable!()
        };
        let a: Sad = a;
        let heading = Heading {
            sender: &party.pre,
            dt: DT,
            route,
        };
        let event = routed::reply(heading, a, Format::V1).unwrap();
        let mut message = Message::new(event.clone(), vec![]);
        let at = at.map(|sn| {
            let said = [&party.icp, &party.rot][sn as usize]
                .event
                .said()
                .to_string();
            (sn, said)
        });
        message.endorse(
            party.pre.clone(),
            at,
            vec![party.keys[key].sign_indexed(&event.raw, 0)],
        );
        message
    }

    /// A message whose signer's log is not held waits, and is checked when the log arrives.
    #[test]
    fn a_routed_message_waits_for_its_signers_log() {
        let (a, b) = (party(40), party(50));
        let mut log = Log::new();
        let mut escrow = Escrow::new();

        // Nothing of either log is held: both replies wait, once each.
        let first = reply(&a, "/one", 0, Some(0));
        let after_rotation = reply(&a, "/two", 1, Some(1));
        let forged = reply(&b, "/three", 2, Some(0));
        for message in [&first, &after_rotation, &forged, &first] {
            assert!(matches!(
                escrow.offer(message.clone(), &log).unwrap(),
                Checked::Waits(_)
            ));
        }
        assert_eq!(escrow.len(), 3);
        assert!(escrow.retry(&log).is_empty());

        // The inception of the first log arrives: its first reply is checked, and the one
        // signed under the rotation still waits.
        log.receive(a.icp.clone(), Source::Remote).unwrap();
        let released = escrow.retry(&log);
        let [Released::Checked(message, authors)] = &released[..] else {
            panic!("{released:?}")
        };
        assert_eq!((message, authors[0].pre.as_str()), (&first, a.pre.as_str()));
        assert_eq!(escrow.len(), 2);

        // The second log arrives: the reply signed by a key that is not its key is refused
        // and dropped.
        log.receive(b.icp.clone(), Source::Remote).unwrap();
        let released = escrow.retry(&log);
        assert!(matches!(&released[..], [Released::Refused(m, _)] if *m == forged));
        assert_eq!(escrow.waiting().collect::<Vec<_>>(), [&after_rotation]);

        // The escrow is written to a store and opened again, and the rotation releases what
        // waited.
        let stored = Stored::new(escrow, Memory::new()).unwrap();
        let (_, store) = stored.into_parts();
        let mut again = Stored::open(store, |s| Escrow::open(s)).unwrap();
        assert_eq!(again.len(), 1);
        log.receive(a.rot.clone(), Source::Remote).unwrap();
        let released = again.update(|escrow| escrow.retry(&log)).unwrap();
        assert!(matches!(&released[..], [Released::Checked(m, _)] if *m == after_rotation));
        let (_, store) = again.into_parts();
        assert!(Escrow::open(&store).unwrap().is_empty());

        // A message that can be checked on arrival is not kept, whether it holds or not.
        let mut escrow = Escrow::new();
        assert!(matches!(
            escrow.offer(reply(&a, "/four", 1, None), &log).unwrap(),
            Checked::By(_)
        ));
        assert!(escrow.offer(reply(&a, "/five", 0, None), &log).is_err());
        assert!(escrow.is_empty());

        // At its limit the escrow drops the oldest.
        let c = party(60);
        escrow.limit = 2;
        for route in ["/a", "/b", "/c"] {
            escrow.offer(reply(&c, route, 0, Some(0)), &log).unwrap();
        }
        let routes: Vec<_> = escrow
            .waiting()
            .map(|m| m.event.ked["r"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(routes, ["/b", "/c"]);
    }
}
