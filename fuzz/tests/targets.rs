//! On stable Rust, with `cargo test` in `fuzz/`: every finding committed under `regressions/`
//! replayed through its target, and checks that the "never accepts" targets' oracles would see
//! a forgery (the world's own inputs pass them, and what they must refuse is refused).

use std::fs;
use std::path::Path;

use openkeri::kel::{Log, Source};
use openkeri::routed::{self, Checked};
use openkeri::verify::{self, Held};
use openkeri_fuzz::{oracle, targets, world};

type Target = fn(&[u8]);

const TARGETS: &[(&str, Target)] = &[
    ("cesr_primitive", targets::cesr_primitive),
    ("cesr_stream", targets::cesr_stream),
    ("event_body", targets::event_body),
    ("cesr_native", targets::cesr_native),
    ("kel", targets::kel),
    ("tel", targets::tel),
    ("acdc", targets::acdc),
    ("schema", targets::schema),
    ("api_call", targets::api_call),
    ("http_party", targets::http_party),
    ("store", targets::store),
    ("redb_file", targets::redb_file),
    ("never_accepts_kel", targets::never_accepts_kel),
    ("never_accepts_acdc", targets::never_accepts_acdc),
    ("routed", targets::routed),
    ("never_accepts_reply", targets::never_accepts_reply),
    ("small_parsers", targets::small_parsers),
    ("tsp_message", targets::tsp_message),
    ("tsp_payload", targets::tsp_payload),
    ("tsp_hop", targets::tsp_hop),
    ("tsp_wire", targets::tsp_wire),
    ("webs", targets::webs),
    ("webs_resolve", targets::webs_resolve),
];

#[test]
fn every_committed_finding_passes_its_target() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("regressions");
    let mut replayed = 0;
    for (name, target) in TARGETS {
        let Ok(entries) = fs::read_dir(root.join(name)) else {
            continue;
        };
        for entry in entries {
            let path = entry.expect("an entry").path();
            if path.extension().is_some_and(|e| e == "md") {
                continue;
            }
            let data = fs::read(&path).expect("a finding");
            println!("{name}: {}", path.display());
            target(&data);
            replayed += 1;
        }
    }
    println!("{replayed} findings replayed");
}

#[test]
fn every_regressions_folder_names_a_target() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("regressions");
    for entry in fs::read_dir(root).expect("the regressions folder") {
        let entry = entry.expect("an entry");
        if entry.path().is_dir() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                TARGETS.iter().any(|(t, _)| *t == name),
                "no target named {name}"
            );
        }
    }
}

#[test]
fn the_world_passes_its_own_oracles() {
    let world = targets::the_world();
    oracle::log_holds_only_the_world(&world.log, world);
    oracle::registries_hold_only_the_world(&world.registries, world);
    let mut log = Log::new();
    log.receive_bytes(&world.kel_stream(), Source::Remote)
        .unwrap();
    oracle::log_holds_only_the_world(&log, world);
    assert_eq!(log.identifiers().count(), 3);
}

#[test]
fn the_world_s_credentials_verify_from_its_streams_and_the_revoked_one_does_not() {
    let world = targets::the_world();
    let mut stream = world.kel_stream();
    stream.extend(world.tel_stream());
    for t in &world.transactions {
        stream.extend(&t.raw);
    }
    let (log, registries, states) = targets::build(&stream);
    let resolve = |said: &str| world.credentials.iter().find(|c| c.said() == said).cloned();
    let held = Held {
        log: &log,
        registries: &registries,
        states: &states,
        credentials: &resolve,
        schemas: None,
    };
    let ok: Vec<bool> = world
        .credentials
        .iter()
        .map(|c| verify::credential_with(c, &held).ok)
        .collect();
    // The first is issued; the second revoked in keripy's registry; the third revoked in the
    // specification's.
    assert_eq!(ok, vec![true, false, false]);
}

#[test]
fn a_changed_credential_is_not_verified() {
    let world = targets::the_world();
    let c = &world.credentials[0];
    let mut changed = c.sad.clone();
    changed.insert("i".into(), world.a.clone().into());
    let changed = openkeri::said::saidify(&changed, &["d"]).unwrap();
    let raw = openkeri::said::serialize(&changed);
    let Ok(changed) = openkeri::acdc::Credential::parse(&raw) else {
        return;
    };
    let resolve = |_: &str| None;
    let report = verify::credential(&changed, &world.log, &world.registries, &resolve);
    assert!(!report.ok);
}

#[test]
fn the_world_s_replies_authenticate_and_the_latest_location_holds() {
    let world = targets::the_world();
    for m in &world.replies {
        match routed::authenticate(m, &world.log).unwrap() {
            Checked::By(authors) => assert_eq!(authors[0].pre, world.b),
            Checked::Waits(why) => panic!("waits: {why}"),
        }
    }
    // In order, and the newer location first: both end at the newer.
    targets::never_accepts_reply(&world.reply_stream());
    let mut backwards = world.replies[1].encode_bytes().unwrap();
    backwards.extend(world.replies[0].encode_bytes().unwrap());
    targets::never_accepts_reply(&backwards);
}

#[test]
#[should_panic(expected = "never signed")]
fn the_reply_oracle_sees_a_record_the_world_never_signed() {
    // A reply signed by B's key but not one of the world's: the oracle must call it a forgery.
    let world = targets::the_world();
    let event = openkeri::endpoint::Endpoints::location_reply(
        routed::Heading {
            sender: "",
            dt: world::DT2,
            route: "",
        },
        &world.b,
        "http",
        "http://forged.example/",
        openkeri::event::Format::V1,
    )
    .unwrap();
    let mut m = openkeri::event::Message::new(event.clone(), vec![]);
    m.endorse(
        world.b.clone(),
        Some(world.b_est.clone()),
        vec![world::signer(30).sign_indexed(&event.raw, 0)],
    );
    targets::never_accepts_reply(&m.encode_bytes().unwrap());
}

#[test]
#[should_panic(expected = "never made")]
fn the_log_oracle_sees_an_event_the_world_never_made() {
    let other = openkeri::event::incept(&openkeri::event::Inception::single(
        &world::signer(90).public_key(),
        &openkeri::keys::key_digest(&world::signer(91).public_key()),
    ))
    .unwrap();
    let m = openkeri::event::Message::new(
        other.clone(),
        vec![world::signer(90).sign_indexed(&other.raw, 0)],
    );
    targets::never_accepts_kel(&m.encode_bytes().unwrap());
}

#[test]
fn every_target_takes_the_world_s_streams() {
    let world = targets::the_world();
    let inputs = [
        world.kel_stream(),
        world.reply_stream(),
        world.tel_stream(),
        vec![],
        vec![0],
    ];
    for (_, target) in TARGETS {
        for input in &inputs {
            target(input);
        }
    }
}

/// The world's own messages pass the target, and a message the world did not sign does not
/// open: the same payload under another sender's signature, and a message with one byte changed.
#[test]
fn the_tsp_target_takes_the_world_s_messages_and_nothing_opens_that_alice_did_not_sign() {
    use openkeri_tsp::Message;
    let world = targets::tsp_world();
    for seed in targets::tsp_seeds() {
        targets::tsp_message(&seed);
    }
    for sent in &world.messages {
        let opened = Message::parse(sent).unwrap().open(&world.alice, None);
        // Those in the clear open for anyone; those under a cipher need Bob's key.
        assert_eq!(
            opened.is_ok(),
            Message::parse(sent).unwrap().suite().is_none()
        );
        for at in [5, sent.len() / 2, sent.len() - 1] {
            let mut changed = sent.clone();
            changed[at] ^= 4;
            targets::tsp_message(&changed);
            let refused = Message::parse(&changed).and_then(|m| m.open(&world.alice, None));
            assert!(refused.is_err(), "byte {at}");
        }
    }
}

/// With the post-quantum suite built: the target takes that world's messages and its long
/// form, and a changed byte anywhere opens nothing.
#[cfg(all(openkeri_unstable, feature = "pq"))]
#[test]
fn the_tsp_target_takes_the_post_quantum_world_s_messages() {
    use openkeri_tsp::{peer, Message};
    let world = targets::tsp_pq_world();
    assert_eq!(peer::resolve(&world.long_form).unwrap(), world.alice);
    for sent in &world.messages {
        targets::tsp_message(sent);
        let opened = Message::parse(sent).unwrap().open(&world.alice, None);
        assert_eq!(
            opened.is_ok(),
            Message::parse(sent).unwrap().suite().is_none()
        );
        for at in [5, sent.len() / 2, sent.len() - 1] {
            let mut changed = sent.clone();
            changed[at] ^= 4;
            targets::tsp_message(&changed);
            let refused = Message::parse(&changed).and_then(|m| m.open(&world.alice, None));
            assert!(refused.is_err(), "byte {at}");
        }
    }
    assert!(targets::tsp_seeds().contains(&world.long_form.clone().into_bytes()));
}

/// Each seed of the payload target is taken by it, the first of them as an invite whose
/// digest holds, and the same invite with one character of its nonce changed is refused.
#[test]
fn the_tsp_payload_target_takes_a_good_invite_and_refuses_one_whose_digest_does_not_hold() {
    use openkeri_tsp::{Event, Memory, Message, Receiver, Table};
    let world = targets::tsp_world();
    let seeds = targets::tsp_payload_seeds();
    for seed in &seeds {
        targets::tsp_payload(seed);
    }
    let bob = Receiver {
        keys: &world.bob,
        private: targets::tsp_bob_private(),
    };
    let take = |fields: &str| {
        let text = targets::tsp_sealed("XRFI", fields).unwrap();
        let message = Message::parse_text(&text).unwrap();
        Table::<Memory>::default().receive(&message, &world.alice, &bob)
    };
    let fields = std::str::from_utf8(&seeds[0][1..]).unwrap();
    assert!(matches!(take(fields).unwrap(), Event::Invited { .. }));
    // The last character of the nonce: 44 of the digest, 24 of the nonce.
    let mut changed = fields.to_string();
    changed.replace_range(67..68, if &fields[67..68] == "A" { "B" } else { "A" });
    let error = take(&changed).unwrap_err().0;
    assert!(
        error.contains("is not the digest of this message"),
        "{error}"
    );
    let mut changed = seeds[0].clone();
    changed[68] ^= 1;
    targets::tsp_payload(&changed);
}

/// Each seed of the nested and routed target is taken by it. The first is a nested payload
/// whose inner message a table takes as the world's own, and the same with a hop in front
/// is for an intermediary.
#[test]
fn the_tsp_hop_target_takes_a_nested_message_and_gives_a_routed_one_to_send_on() {
    use openkeri_tsp::{Event, Memory, Message, Receiver, Table};
    let world = targets::tsp_world();
    let seeds = targets::tsp_hop_seeds();
    for seed in &seeds {
        targets::tsp_hop(seed);
    }
    let bob = Receiver {
        keys: &world.bob,
        private: targets::tsp_bob_private(),
    };
    let mut table = Table::<Memory>::default();
    let invite = Message::parse(&world.messages[4]).unwrap();
    table.receive(&invite, &world.alice, &bob).unwrap();
    let mut take = |fields: &str| {
        let text = targets::tsp_sealed("XHOP", fields).unwrap();
        let message = Message::parse_text(&text).unwrap();
        table.receive(&message, &world.alice, &bob)
    };
    let nested = std::str::from_utf8(&seeds[0]).unwrap();
    let Event::Nested(inner) = take(nested).unwrap() else {
        panic!("a nested message");
    };
    assert_eq!(inner.bytes(), &world.messages[0][..]);
    let routed = std::str::from_utf8(&seeds[world.messages.len() + 1]).unwrap();
    let Event::Forward(forward) = take(routed).unwrap() else {
        panic!("a routed message");
    };
    assert_eq!((&forward.next, forward.hops.len()), (&world.bob.vid, 0));
    // One character of the inner message changed: the target still runs, and nothing is
    // taken from inside.
    let mut changed = seeds[0].clone();
    let last = changed.len() - 1;
    changed[last] = if changed[last] == b'A' { b'B' } else { b'A' };
    targets::tsp_hop(&changed);
}

/// Each seed of the transports' target is taken by it, and its faults are the ones a
/// receiver reports.
#[test]
fn the_tsp_wire_target_reads_addresses_frames_and_events() {
    use openkeri_tsp_net::parts::{events, frames};
    let seeds = targets::tsp_wire_seeds();
    for seed in &seeds {
        targets::tsp_wire(seed);
    }
    assert!(openkeri_tsp_net::Address::parse(std::str::from_utf8(&seeds[0][1..]).unwrap()).is_ok());
    assert!(
        openkeri_tsp_net::Address::parse(std::str::from_utf8(&seeds[4][1..]).unwrap()).is_err()
    );
    assert_eq!(
        frames(&seeds[5][1..]),
        (vec![b"abc".to_vec(), b"de".to_vec()], None)
    );
    assert!(frames(&seeds[6][1..])
        .1
        .unwrap()
        .contains("ended inside a message"));
    assert!(frames(&seeds[7][1..]).1.unwrap().contains("no bytes"));
    assert!(frames(&seeds[8][1..]).1.unwrap().contains("longer than"));
    let (arrivals, fault) = events(&[&seeds[9][2..]], None);
    assert_eq!((arrivals.len(), fault), (1, None));
}

/// Each seed of the did:webs target is taken by it: the identifiers that are read and the ones
/// that are refused, and the two documents, each of which one transformation takes.
#[test]
fn the_webs_target_reads_identifiers_and_transforms_documents() {
    use openkeri_webs::{to_web, to_webs, Asked};
    let seeds = targets::webs_seeds();
    for seed in &seeds {
        targets::webs(seed);
    }
    let read = |i: usize| std::str::from_utf8(&seeds[i][1..]).unwrap().to_string();
    for i in 0..5 {
        assert!(Asked::parse(&read(i)).is_ok(), "seed {i}");
    }
    for i in 5..8 {
        assert!(Asked::parse(&read(i)).is_err(), "seed {i}");
    }
    let webs: serde_json::Value = serde_json::from_str(&read(8)).unwrap();
    let web: serde_json::Value = serde_json::from_str(&read(9)).unwrap();
    assert_eq!(to_web(&webs).unwrap()["id"], web["id"]);
    assert!(to_webs(&web).is_ok() && to_web(&web).is_err());
}

/// Each seed of the did:webs resolver's target is taken by it. The first three ask for what
/// the published files give, and the next three for what they do not.
#[test]
fn the_webs_resolve_target_resolves_the_published_files() {
    let seeds = targets::webs_resolve_seeds();
    for seed in &seeds {
        targets::webs_resolve(seed);
    }
    assert_eq!(seeds.len(), 9);
    let (did_json, keri_cesr) = (&seeds[6][1..], &seeds[7][1..]);
    for (i, resolves) in [true, true, true, false, false, false]
        .into_iter()
        .enumerate()
    {
        let asked = std::str::from_utf8(&seeds[i][1..]).unwrap();
        let resolution = openkeri_webs::resolve(asked, Some(did_json), Some(keri_cesr));
        assert_eq!(resolution.document.is_some(), resolves, "seed {i}");
    }
    // A changed stream beside the published document gives nothing.
    let mut changed = seeds[7].clone();
    let middle = changed.len() / 2;
    changed[middle] ^= 1;
    targets::webs_resolve(&changed);
    let asked = std::str::from_utf8(&seeds[0][1..]).unwrap();
    assert!(
        openkeri_webs::resolve(asked, Some(did_json), Some(&changed[1..]))
            .document
            .is_none()
    );
}
