//! Roadmap row K17, the part in this crate: a mailbox that removes what it
//! no longer keeps, the answer to a mailbox query as a plain stream, where a
//! message for a recipient goes, and a watcher that keeps and gives evidence
//! of duplicity. The services that run these are in the sibling crate
//! `openkeri-serve`.

use std::collections::BTreeMap;

use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, interact, Endorsement, Event, Format, Inception, Message};
use openkeri::http::{self, Request, Response};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox::{self, Mailbox, Reach, Way};
use openkeri::routed::Heading;
use openkeri::store::{Memory, Stored};
use openkeri::watch::{self, Verdict, Watcher};
use openkeri::witness::Witness;
use serde_json::json;

const T0: &str = "2026-12-01T10:00:00.000000+00:00";
const T1: &str = "2026-12-03T10:00:00.000000+00:00";
const T2: &str = "2026-12-05T10:00:00.000000+00:00";
const NOW: &str = "2026-12-07T10:00:00.000000+00:00";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn witness_key(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn terms(base: u8, witnesses: &[u8], tally: u64) -> Inception {
    Inception {
        witnesses: witnesses
            .iter()
            .map(|n| witness_key(*n).public_key())
            .collect(),
        witness_threshold: tally,
        ..Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        )
    }
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

fn endorsed(event: Event, pre: &str, by: &Signer) -> Message {
    let mut message = Message::new(event.clone(), vec![]);
    message.endorsements.push(Endorsement {
        pre: pre.into(),
        at: None,
        signatures: vec![by.sign_indexed(&event.raw, 0)],
    });
    message
}

fn topics(names: &[&str]) -> BTreeMap<String, u64> {
    names.iter().map(|name| (name.to_string(), 0)).collect()
}

#[test]
fn a_mailbox_removes_what_is_older_than_it_keeps_and_never_gives_a_place_again() {
    let mut mailbox = Mailbox::new();
    assert_eq!(mailbox.put_at("EAbc", "/receipt", b"one", T0).unwrap(), 0);
    assert_eq!(mailbox.put_at("EAbc", "/receipt", b"two", T1).unwrap(), 1);
    assert_eq!(mailbox.put_at("EAbc", "/receipt", b"three", T2).unwrap(), 2);
    assert_eq!(mailbox.put_at("EXyz", "/reply", b"four", T0).unwrap(), 0);

    // With no limit nothing goes.
    assert_eq!(mailbox.trim(NOW, None, None).unwrap(), 0);
    // What came before the time given goes, for every recipient.
    assert_eq!(mailbox.trim(NOW, Some(T1), None).unwrap(), 2);
    assert_eq!(mailbox.count("EAbc", "/receipt").unwrap(), 2);
    assert_eq!(mailbox.count("EXyz", "/reply").unwrap(), 0);
    // The places of what is left are what they were, and the next is one past the last.
    assert_eq!(
        mailbox.from("EAbc", "/receipt", 0).unwrap(),
        vec![(1, b"two".to_vec()), (2, b"three".to_vec())]
    );
    assert_eq!(mailbox.from("EAbc", "/receipt", 2).unwrap().len(), 1);
    assert_eq!(mailbox.next("EAbc", "/receipt").unwrap(), 3);
    assert_eq!(mailbox.next("EXyz", "/reply").unwrap(), 1);
    assert_eq!(mailbox.put_at("EXyz", "/reply", b"five", NOW).unwrap(), 1);

    // A reader that was at a place now gone is sent what is held from there on.
    let mut places = topics(&["/receipt"]);
    let events = mailbox.events("EAbc", &mut places).unwrap();
    let deliveries = mailbox::deliveries(&events);
    assert_eq!(
        deliveries.iter().map(|d| d.place).collect::<Vec<_>>(),
        vec![1, 2]
    );
    assert_eq!(places["/receipt"], 3);
}

#[test]
fn a_mailbox_keeps_no_more_than_its_limit_for_one_recipient() {
    let mut mailbox = Mailbox::new();
    mailbox.put_at("EAbc", "/receipt", &[1; 40], T0).unwrap();
    mailbox.put_at("EAbc", "/reply", &[2; 40], T1).unwrap();
    mailbox.put_at("EAbc", "/receipt", &[3; 40], T2).unwrap();
    mailbox.put_at("EXyz", "/receipt", &[4; 90], T0).unwrap();
    assert_eq!(mailbox.size("EAbc").unwrap(), 120);

    // The oldest of a recipient goes first, whatever its topic, until the rest fits. A
    // recipient within the limit loses nothing.
    assert_eq!(mailbox.trim(NOW, None, Some(100)).unwrap(), 1);
    assert_eq!(mailbox.size("EAbc").unwrap(), 80);
    assert_eq!(mailbox.from("EAbc", "/receipt", 0).unwrap()[0].0, 1);
    assert_eq!(mailbox.count("EAbc", "/reply").unwrap(), 1);
    assert_eq!(mailbox.size("EXyz").unwrap(), 90);
    assert_eq!(mailbox.trim(NOW, None, Some(50)).unwrap(), 2);
    assert_eq!(
        (mailbox.size("EAbc").unwrap(), mailbox.size("EXyz").unwrap()),
        (40, 0)
    );
    // One message larger than the limit is not kept.
    assert_eq!(mailbox.trim(NOW, None, Some(10)).unwrap(), 1);
    assert_eq!(mailbox.size("EAbc").unwrap(), 0);
    assert_eq!(mailbox.next("EAbc", "/receipt").unwrap(), 2);
}

#[test]
fn what_a_mailbox_removes_is_removed_from_its_store_and_its_places_survive() {
    let mut stored = Stored::new(Mailbox::new(), Memory::new()).unwrap();
    stored
        .update(|mailbox| {
            mailbox.put_at("EAbc", "/receipt", b"one", T0).unwrap();
            mailbox.put_at("EAbc", "/receipt", b"two", T2).unwrap();
            // A message whose time is not known, as one stored before times were kept.
            mailbox.put("EAbc", "/reply", b"three").unwrap();
        })
        .unwrap();
    // Three messages, and the time of two.
    assert_eq!(stored.store().len(), 5);

    // The message with no time is taken to have come at the first removal that finds it.
    stored
        .update(|mailbox| assert_eq!(mailbox.trim(T1, Some(T1), None).unwrap(), 1))
        .unwrap();
    // One message and its time went; one time and one first place were written.
    assert_eq!(stored.store().len(), 5);
    let (_, store) = stored.into_parts();
    let opened = Mailbox::open(&store).unwrap();
    assert_eq!(
        opened.from("EAbc", "/receipt", 0).unwrap(),
        vec![(1, b"two".to_vec())]
    );
    assert_eq!(opened.count("EAbc", "/reply").unwrap(), 1);

    // The reply came at T1 by the store's record, so a later removal takes it by its age.
    let mut stored = Stored::open(store, |store| Mailbox::open(store)).unwrap();
    stored
        .update(|mailbox| assert_eq!(mailbox.trim(NOW, Some(NOW), None).unwrap(), 2))
        .unwrap();
    // Nothing is held, and each topic's first place is on record.
    assert_eq!(stored.store().len(), 2);
    let (_, store) = stored.into_parts();
    let mut opened = Mailbox::open(&store).unwrap();
    assert_eq!(opened.count("EAbc", "/receipt").unwrap(), 0);
    // A place is not given twice, though the store holds no message.
    assert_eq!(opened.put_at("EAbc", "/receipt", b"four", NOW).unwrap(), 2);
    assert_eq!(opened.put_at("EAbc", "/reply", b"five", NOW).unwrap(), 1);

    // A message put and removed before anything was written leaves nothing in the store.
    let mut stored = Stored::new(Mailbox::new(), Memory::new()).unwrap();
    stored
        .update(|mailbox| {
            mailbox.put_at("EAbc", "/receipt", b"gone", T0).unwrap();
            mailbox.put_at("EAbc", "/receipt", b"kept", T2).unwrap();
            mailbox.trim(NOW, Some(T1), None).unwrap();
        })
        .unwrap();
    let (_, store) = stored.into_parts();
    assert_eq!(
        Mailbox::open(&store)
            .unwrap()
            .from("EAbc", "/receipt", 0)
            .unwrap(),
        vec![(1, b"kept".to_vec())]
    );
}

struct Host {
    witness: Witness,
    endpoints: Endpoints,
    mailbox: Mailbox,
}

impl Host {
    fn new(n: u8) -> Self {
        Self {
            witness: Witness::new(witness_key(n)).unwrap(),
            endpoints: Endpoints::new(),
            mailbox: Mailbox::new(),
        }
    }

    fn answer(&mut self, request: &Request) -> Response {
        http::witness(
            &mut self.witness,
            &mut self.endpoints,
            &mut self.mailbox,
            request,
            NOW,
        )
    }
}

#[test]
fn a_reader_that_asks_for_a_plain_stream_gets_messages_that_are_not_text() {
    let mut host = Host::new(1);
    // An inception in CBOR: the witness's receipt of it is CBOR too, and not text.
    let event = incept(&terms(1, &[1], 1))
        .unwrap()
        .recast(openkeri::said::Kind::Cbor)
        .unwrap();
    let icp = signed(event, &signer(1));
    let pre = icp.event.pre().to_string();
    let posted = host.answer(&http::put(&icp.encode_bytes().unwrap(), "/"));
    assert_eq!(posted.status, 204, "{}", posted.reason());
    assert_eq!(host.mailbox.count(&pre, "/receipt").unwrap(), 1);
    // A text message beside it, under another topic.
    host.mailbox
        .put_at(&pre, "/reply", b"{\"text\":1}", NOW)
        .unwrap();

    let query = mailbox::query(
        &pre,
        NOW,
        &pre,
        host.witness.pre(),
        &topics(&["/receipt", "/reply"]),
    )
    .unwrap();
    let query = endorsed(query, &pre, &signer(1));

    // As server-sent events only the text travels; the place moves past the other all the
    // same, so a connection kept open does not offer it again.
    let request = http::post(&query, None, "/").unwrap();
    let events = host.answer(&request);
    assert_eq!(events.header("Content-Type"), Some("text/event-stream"));
    let deliveries = mailbox::deliveries(&events.body);
    assert_eq!(deliveries.len(), 1);
    assert_eq!(deliveries[0].topic, "/reply");
    let mut places = topics(&["/receipt", "/reply"]);
    assert!(!host.mailbox.events(&pre, &mut places).unwrap().is_empty());
    assert_eq!(places["/receipt"], 1);

    // Asked for as a plain stream, both come as they are, with the places in a header.
    let mut plain = request.clone();
    plain
        .headers
        .push((mailbox::ACCEPT.into(), http::CESR_STREAM.into()));
    let stream = host.answer(&plain);
    assert_eq!(stream.status, 200);
    assert_eq!(stream.header("Content-Type"), Some(http::CESR_STREAM));
    assert_eq!(stream.header(mailbox::NEXT), Some("/receipt=1,/reply=1"));
    let receipt = host.mailbox.from(&pre, "/receipt", 0).unwrap()[0]
        .1
        .to_vec();
    assert!(std::str::from_utf8(&receipt).is_err() || receipt.contains(&b'\n'));
    let mut both = receipt.clone();
    both.extend(b"{\"text\":1}");
    assert_eq!(stream.body, both);
    let read = Message::parse_bytes(&receipt).unwrap().remove(0);
    assert_eq!(read.event.ilk(), "rct");

    // The reader moves to the places the header gives.
    let mut places = topics(&["/receipt", "/reply", "/replay"]);
    mailbox::placed(&mut places, stream.header(mailbox::NEXT).unwrap());
    assert_eq!(
        (places["/receipt"], places["/reply"], places["/replay"]),
        (1, 1, 0)
    );
    assert_eq!(mailbox::places(&places), "/receipt=1,/replay=0,/reply=1");

    // On a direct connection the messages go back as they are too.
    let back = http::witness_stream(
        &mut host.witness,
        &mut host.endpoints,
        &mut host.mailbox,
        &query.encode_bytes().unwrap(),
        NOW,
    );
    assert_eq!(back, both);
}

/// The signed replies by which `eid`, a key that cannot rotate, gives its URL.
fn located(endpoints: &mut Endpoints, log: &Log, by: &Signer, url: &str) {
    let eid = by.public_key();
    let heading = Heading {
        sender: &eid,
        dt: NOW,
        route: "",
    };
    let event = Endpoints::location_reply(heading, &eid, "http", url, Format::V1).unwrap();
    let mut reply = Message::new(event.clone(), vec![]);
    reply.receipts.push((eid.clone(), by.sign(&event.raw)));
    endpoints.process(&reply, log).unwrap();
}

/// The signed reply by which the identifier keyed by `base` names `eid` in a role.
fn named(endpoints: &mut Endpoints, log: &Log, base: u8, pre: &str, role: &str, eid: &str) {
    let heading = Heading {
        sender: pre,
        dt: NOW,
        route: "",
    };
    let event = Endpoints::role_reply(heading, pre, role, eid, true, Format::V1).unwrap();
    endpoints
        .process(&endorsed(event, pre, &signer(base)), log)
        .unwrap();
}

#[test]
fn a_message_goes_where_the_recipient_says_and_else_to_one_of_its_witnesses() {
    let mut log = Log::new();
    let mut endpoints = Endpoints::new();
    let icp = incept(&terms(1, &[1, 2], 1)).unwrap();
    let pre = icp.pre().to_string();
    let mut inception = signed(icp.clone(), &signer(1));
    inception.witness_signatures = vec![witness_key(1).sign_indexed(&icp.raw, 0)];
    assert_eq!(log.process(inception).unwrap(), Outcome::Accepted);

    // Witnesses with no URL on record are nowhere to send to.
    assert_eq!(
        mailbox::reach(&endpoints, &log, &pre).unwrap(),
        Reach::Unknown
    );
    assert_eq!(
        mailbox::reach(&endpoints, &log, "EUnknown").unwrap(),
        Reach::Unknown
    );

    // With a URL for one witness, a forwarding message goes to it.
    located(&mut endpoints, &log, &witness_key(1), "http://one.example/");
    assert_eq!(
        mailbox::reach(&endpoints, &log, &pre).unwrap(),
        Reach::OneOf(vec![witness_key(1).public_key()])
    );
    located(&mut endpoints, &log, &witness_key(2), "http://two.example/");
    let Reach::OneOf(witnesses) = mailbox::reach(&endpoints, &log, &pre).unwrap() else {
        panic!("the witnesses take the message");
    };
    assert_eq!(witnesses.len(), 2);

    // A host the recipient names as its mailbox takes the place of the witnesses.
    let host = witness_key(7);
    located(&mut endpoints, &log, &host, "http://mailbox.example/");
    named(&mut endpoints, &log, 1, &pre, "mailbox", &host.public_key());
    assert_eq!(
        mailbox::reach(&endpoints, &log, &pre).unwrap(),
        Reach::Each(vec![(Way::Forward, host.public_key())])
    );

    // An agent of its own is sent the message as it is, and the mailbox still gets a copy.
    let agent = witness_key(8);
    located(&mut endpoints, &log, &agent, "http://agent.example/");
    named(&mut endpoints, &log, 1, &pre, "agent", &agent.public_key());
    assert_eq!(
        mailbox::reach(&endpoints, &log, &pre).unwrap(),
        Reach::Each(vec![
            (Way::Direct, agent.public_key()),
            (Way::Forward, host.public_key())
        ])
    );
}

#[test]
fn a_watcher_keeps_evidence_of_a_fork_it_sees_and_gives_it_to_whoever_asks() {
    // A controller whose tally is 1 of 3 witnesses can show two versions of an event, each
    // with a receipt.
    let icp = incept(&terms(1, &[0, 1, 2], 1)).unwrap();
    let pre = icp.pre().to_string();
    let mut inception = signed(icp.clone(), &signer(1));
    inception.witness_signatures = vec![witness_key(0).sign_indexed(&icp.raw, 0)];
    let version = |data: Vec<serde_json::Value>, by: u8| {
        let ixn = interact(&pre, 1, icp.said(), data).unwrap();
        let mut message = signed(ixn.clone(), &signer(1));
        message.witness_signatures = vec![witness_key(by).sign_indexed(&ixn.raw, by as u32)];
        message
    };
    let a = version(vec![], 0);
    let b = version(vec![json!({ "d": icp.said() })], 1);
    let stream = |messages: &[&Message]| -> Vec<u8> {
        messages
            .iter()
            .flat_map(|m| m.encode_bytes().unwrap())
            .collect()
    };

    let mut stored = Stored::new(
        (Watcher::new(), Endpoints::new(), Mailbox::new()),
        Memory::new(),
    )
    .unwrap();
    let ask = |held: &mut (Watcher, Endpoints, Mailbox), request: &Request| {
        http::watcher(&mut held.0, &mut held.1, &mut held.2, request, NOW)
    };
    let asked = http::duplicity_query(&pre);
    assert_eq!(asked.route(), "/duplicity");

    // One version: nothing to report.
    let first = stored
        .update(|held| {
            let put = ask(held, &http::put(&stream(&[&inception, &a]), "/"));
            assert_eq!(put.status, 204, "{}", put.reason());
            ask(held, &asked)
        })
        .unwrap();
    assert_eq!(first.status, 204);
    assert!(http::evidence(&first).unwrap().is_empty());
    assert_eq!(
        ask(stored.held_mut(), &Request::get("/duplicity")).status,
        400
    );

    // The other version arrives, as a peer's copy of the log would: the watcher keeps the
    // one it saw first, and its juror keeps the pair.
    let second = stored
        .update(|held| {
            assert_eq!(ask(held, &http::put(&stream(&[&b]), "/")).status, 204);
            ask(held, &asked)
        })
        .unwrap();
    assert_eq!(second.status, 200);
    let evidence = http::evidence(&second).unwrap();
    assert_eq!(evidence.len(), 1);
    assert_eq!(
        (evidence[0].pre.as_str(), evidence[0].sn),
        (pre.as_str(), 1)
    );
    assert_eq!(evidence[0].held.event.said(), a.event.said());
    assert_eq!(evidence[0].other.event.said(), b.event.said());
    assert_eq!(evidence[0].other.witness_signatures.len(), 1);

    // A judge that holds only the inception finds the fork for itself.
    let mut judge = Log::new();
    judge.process(inception.clone()).unwrap();
    assert_eq!(
        watch::judge(&judge, &evidence[0]),
        Verdict::Duplicitous { sn: 1 }
    );

    // A second watcher that saw only one version takes the evidence as any stream, checks it
    // by taking it in, and then holds and gives the same evidence.
    let mut peer = (Watcher::new(), Endpoints::new(), Mailbox::new());
    assert_eq!(
        ask(&mut peer, &http::put(&stream(&[&inception, &b]), "/")).status,
        204
    );
    assert_eq!(ask(&mut peer, &asked).status, 204);
    assert_eq!(ask(&mut peer, &http::put(&second.body, "/")).status, 204);
    let theirs = http::evidence(&ask(&mut peer, &asked)).unwrap();
    assert_eq!(theirs.len(), 1);
    // It saw the other version first, so that is the one it holds.
    assert_eq!(theirs[0].held.event.said(), b.event.said());
    assert_eq!(theirs[0].other.event.said(), a.event.said());

    // Half a piece of evidence, or two events at different places, is not evidence.
    let half = Response::stream(stream(&[&a]));
    assert!(http::evidence(&half)
        .unwrap_err()
        .0
        .contains("one is missing"));
    let apart = Response::stream(stream(&[&inception, &a]));
    assert!(http::evidence(&apart)
        .unwrap_err()
        .0
        .contains("not at one place"));

    // The evidence is in the watcher's store, and a watcher opened from it still gives it.
    let (_, store) = stored.into_parts();
    let mut opened = (
        Watcher::open(None, &store).unwrap(),
        Endpoints::new(),
        Mailbox::new(),
    );
    assert_eq!(opened.0.juror.evidence(&pre).unwrap().len(), 1);
    assert_eq!(ask(&mut opened, &asked).body, second.body);
}

#[test]
fn a_credential_travels_with_its_logs_in_one_stream_as_keripy_exports_it() {
    use openkeri::acdc::{credential, Signed, Terms};
    use openkeri::event::seal;
    use openkeri::routed::Checked;
    use openkeri::seal::Seal;
    use openkeri::tel::{self, Registries, Status};
    use openkeri::verify::{credential_with, Held};

    // An issuer, a registry anchored in its log, a credential, and its issuance anchored too.
    let icp = incept(&terms(1, &[], 0)).unwrap();
    let pre = icp.pre().to_string();
    let mut log = Log::new();
    log.process(signed(icp.clone(), &signer(1))).unwrap();
    let vcp = tel::registry_incept(&pre, "0AAxyHwW6htOZ_rANOaZb2N2").unwrap();
    let anchor = interact(&pre, 1, icp.said(), vec![seal(vcp.pre(), 0, vcp.said())]).unwrap();
    log.process(signed(anchor.clone(), &signer(1))).unwrap();
    let mut registries = Registries::new();
    registries.process(vcp.clone(), &log).unwrap();
    let made = credential(&Terms {
        issuer: pre.clone(),
        schema: "EAJUzx2s17wuQMiOi1M-9bRXYp8ZJqWMc-S8k_p7GH4Q".into(),
        registry: Some(vcp.pre().to_string()),
        dt: NOW.into(),
        data: json!({ "LEI": "5493001KJTIIGC8Y1R17" })
            .as_object()
            .unwrap()
            .clone(),
        ..Terms::default()
    })
    .unwrap();
    let iss = tel::issue(made.said(), vcp.pre(), NOW).unwrap();
    let sealing = interact(&pre, 2, anchor.said(), vec![seal(iss.pre(), 0, iss.said())]).unwrap();
    log.process(signed(sealing.clone(), &signer(1))).unwrap();
    registries.process(iss.clone(), &log).unwrap();

    // The stream: key events, the registry's events with the place of each anchor, and the
    // credential with the place of the event that seals its issuance.
    let mut stream = Vec::new();
    for message in log
        .kel(&pre)
        .unwrap()
        .replay_messages(0)
        .map(Result::unwrap)
        .collect::<Vec<_>>()
    {
        stream.extend(message.encode_bytes().unwrap());
    }
    for message in registries.replay(vcp.pre(), None, &log).unwrap() {
        assert!(message.seal_source.is_some());
        stream.extend(message.encode_bytes().unwrap());
    }
    let mut carried = Signed::new(made.clone());
    // keripy names the registry's record of the credential: its issuance event.
    carried.message.seals.push(Seal::Event {
        i: iss.pre().to_string(),
        s: 0,
        d: iss.said().to_string(),
    });
    stream.extend(carried.encode().unwrap());
    // The credential's attachment is keripy's group of seal source triples.
    assert!(String::from_utf8_lossy(&stream).contains(&format!("-IAB{}", made.said())));
    // Before the issuer's log seals that record, the credential waits.
    let mut early = Log::new();
    early.process(signed(icp.clone(), &signer(1))).unwrap();
    assert!(matches!(
        carried.authenticate(&early).unwrap(),
        Checked::Waits(_)
    ));
    // A triple that names the issuer's own sealing event is taken too.
    let mut direct = Signed::new(made.clone());
    direct.message.seals.push(Seal::Event {
        i: pre.clone(),
        s: 2,
        d: sealing.said().to_string(),
    });
    assert!(matches!(direct.authenticate(&log).unwrap(), Checked::By(_)));

    // A reader that holds nothing takes it in order and verifies the credential.
    let (mut theirs, mut held, mut found) = (Log::new(), Registries::new(), Vec::new());
    for message in Message::parse_bytes(&stream).unwrap() {
        match message.event.ilk() {
            "icp" | "ixn" => {
                theirs.process(message).unwrap();
            }
            "vcp" | "iss" => {
                assert_eq!(
                    held.receive(message, &theirs).unwrap(),
                    tel::Outcome::Accepted
                );
            }
            _ => found.push(Signed::of(message).unwrap().unwrap()),
        }
    }
    assert_eq!(found.len(), 1);
    assert!(matches!(
        found[0].authenticate(&theirs).unwrap(),
        Checked::By(_)
    ));
    let report = credential_with(
        &found[0].credential,
        &Held {
            log: &theirs,
            registries: &held,
            states: &openkeri::registry::Registries::new(),
            credentials: &|_| None,
            schemas: None,
        },
    );
    assert!(report.ok, "{:?}", report.problems);
    assert!(matches!(
        held.status(vcp.pre(), made.said()).unwrap(),
        Status::Issued { .. }
    ));
}

#[test]
fn the_json_interface_trims_a_mailbox_and_says_where_a_message_goes() {
    use openkeri::api::call;
    let ask = |operation: &str, args: serde_json::Value| -> serde_json::Value {
        let answer = call(operation, &args.to_string());
        let answer: serde_json::Value = serde_json::from_str(&answer).unwrap();
        assert!(answer["error"].is_null(), "{operation}: {answer}");
        answer
    };
    let seed = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let witness = ask("party.open", json!({ "kind": "witness", "seed": seed }));
    let (party, wit) = (witness["party"].clone(), witness["pre"].as_str().unwrap());

    // An event that names the witness, posted to it: the receipt goes to the mailbox.
    let event = incept(&Inception {
        witnesses: vec![wit.to_string()],
        witness_threshold: 1,
        ..terms(1, &[], 0)
    })
    .unwrap();
    let pre = event.pre().to_string();
    let icp = signed(event, &signer(1));
    let stream = String::from_utf8(icp.encode_bytes().unwrap()).unwrap();
    let put = ask(
        "party.request",
        json!({ "party": party, "method": "PUT", "path": "/", "body": stream, "now": T0 }),
    );
    assert_eq!(put["status"], 204, "{put}");

    // Nothing is older than the day before; all of it is older than the day after.
    let kept = ask(
        "party.trim",
        json!({ "party": party, "now": T1, "before": "2026-11-30T10:00:00.000000+00:00" }),
    );
    assert_eq!(kept["removed"], 0);
    let gone = ask(
        "party.trim",
        json!({ "party": party, "now": T1, "before": T1 }),
    );
    assert_eq!(gone["removed"], 1);
    let none = ask(
        "party.trim",
        json!({ "party": party, "now": T1, "bytes": 0 }),
    );
    assert_eq!(none["removed"], 0);

    // A controller that holds the identifier's log and the witness's URL knows where a
    // message for it goes: to its witness, wrapped.
    let controller = ask("party.open", json!({}));
    let handle = controller["party"].clone();
    let replayed = ask("party.log", json!({ "party": party, "pre": pre }));
    ask(
        "party.take",
        json!({ "party": handle, "stream": replayed["stream"] }),
    );
    let unknown = ask("party.reach", json!({ "party": handle, "pre": pre }));
    assert!(unknown["each"].is_null() && unknown["one_of"].is_null());
    let key = Signer::from_qb64(seed, false).unwrap();
    let heading = Heading {
        sender: wit,
        dt: NOW,
        route: "",
    };
    let located =
        Endpoints::location_reply(heading, wit, "http", "http://w.example/", Format::V1).unwrap();
    let mut reply = Message::new(located.clone(), vec![]);
    reply
        .receipts
        .push((wit.to_string(), key.sign(&located.raw)));
    let reply = String::from_utf8(reply.encode_bytes().unwrap()).unwrap();
    ask("party.take", json!({ "party": handle, "stream": reply }));
    let reach = ask("party.reach", json!({ "party": handle, "pre": pre }));
    assert_eq!(reach["one_of"][0]["eid"], wit);
    assert_eq!(reach["one_of"][0]["forward"], true);
    assert_eq!(reach["one_of"][0]["urls"][0], "http://w.example/");
    for party in [party, handle] {
        ask("party.close", json!({ "party": party }));
    }
}

/// A forwarded message that itself holds a message, as keripy's request to a delegator and
/// its proposal to a group do: the outer pathed material carries the inner message's own.
#[test]
fn a_forwarded_message_keeps_what_the_message_it_wraps_carries() {
    let sender = signer(40);
    let icp = incept(&terms(40, &[], 0)).unwrap();
    let pre = icp.pre().to_string();
    let held = signed(icp.clone(), &sender);
    // The message to forward: an exchange that holds the inception at `-e-evt`, with the
    // inception's signature as pathed material.
    let e =
        openkeri::routed::embed(vec![("evt", serde_json::Value::Object(icp.ked.clone()))]).unwrap();
    let heading = Heading {
        sender: &pre,
        dt: T0,
        route: "/delegate/request",
    };
    let request = openkeri::routed::exchange_with(
        heading,
        "",
        None,
        Default::default(),
        Default::default(),
        e,
        Format::V1,
    )
    .unwrap();
    let mut request = endorsed(request, &pre, &sender);
    request
        .pathed
        .push(openkeri::event::Pathed::of("-e-evt", &held));

    let recipient = incept(&terms(42, &[], 0)).unwrap().pre().to_string();
    let wrapped = mailbox::forwarding(&pre, T0, &recipient, "delegate", &request).unwrap();
    let mut wrapped = wrapped;
    wrapped.endorsements.push(Endorsement {
        pre: pre.clone(),
        at: None,
        signatures: vec![sender.sign_indexed(&wrapped.event.raw, 0)],
    });
    assert_eq!(wrapped.pathed[0].pathed.len(), 1);

    // It reads back the same from its bytes, nested material and all.
    let read = Message::parse_bytes(&wrapped.encode_bytes().unwrap()).unwrap();
    assert_eq!(read, vec![wrapped.clone()]);

    // A mailbox keeps the wrapped message with what it carries.
    let mut log = Log::new();
    log.process(held.clone()).unwrap();
    let mut mailbox = Mailbox::new();
    mailbox.forward(&wrapped, &log).unwrap();
    let (to, topic, inner) = mailbox::forwarded(&wrapped).unwrap();
    assert_eq!(
        (to.as_str(), topic.as_str()),
        (recipient.as_str(), "/delegate")
    );
    assert_eq!(inner, request);
    let again = inner.pathed[0].message(&inner.event).unwrap();
    assert_eq!(again, held);
}

/// A query for a log that names a seal is held until the log anchors the seal, and the
/// answer goes to the asker's mailbox: how a keripy delegate learns that its delegator
/// approved it.
#[test]
fn a_query_that_names_a_seal_is_answered_when_the_log_anchors_it() {
    let mut host = Host::new(2);
    let approver = incept(&terms(50, &[2], 1)).unwrap();
    let asker = incept(&terms(52, &[2], 1)).unwrap();
    for (event, by) in [(&approver, signer(50)), (&asker, signer(52))] {
        let request = http::post(&signed(event.clone(), &by), None, "/").unwrap();
        assert!(host.answer(&request).status < 300);
    }
    let awaited = openkeri::event::seal(
        "EAJUzx2s17wuQMiOi1M-9bRXYp8ZJqWMc-S8k_p7GH4Q",
        0,
        asker.said(),
    );
    let q = json!({ "i": approver.pre(), "src": host.witness.pre(), "a": awaited })
        .as_object()
        .unwrap()
        .clone();
    let heading = Heading {
        sender: "",
        dt: NOW,
        route: "logs",
    };
    let query = openkeri::routed::query(heading, "", q, Format::V1).unwrap();
    let query = endorsed(query, asker.pre(), &signer(52));
    let request = http::post(&query, None, "/").unwrap();

    // Nothing anchors the seal yet: the query is taken, and nothing is answered.
    let first = host.answer(&request);
    assert!(
        first.status < 300,
        "{}",
        String::from_utf8_lossy(&first.body)
    );
    assert!(first.body.is_empty());
    let replayed = |host: &Host| {
        let stream = host
            .mailbox
            .stream(asker.pre(), &mut topics(&["/replay"]))
            .unwrap();
        Message::parse_bytes(&stream).unwrap()
    };
    assert!(replayed(&host).is_empty());

    // The log anchors it: the asker's mailbox holds the log, the sealing event included.
    let sealing = interact(approver.pre(), 1, approver.said(), vec![awaited.clone()]).unwrap();
    let request = http::post(&signed(sealing.clone(), &signer(50)), None, "/").unwrap();
    assert!(host.answer(&request).status < 300);
    let held = replayed(&host);
    assert_eq!(held.len(), 2);
    assert_eq!(held[1].event.said(), sealing.said());
    assert_eq!(held[1].witness_signatures.len(), 1);

    // Asked again, the answer comes at once.
    let request = http::post(&query, None, "/").unwrap();
    assert!(!host.answer(&request).body.is_empty());
}
