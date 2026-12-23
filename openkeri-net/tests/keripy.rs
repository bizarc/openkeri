//! This crate's client against a running keripy witness. The tests here are
//! ignored unless asked for, since they need one:
//!
//! ```text
//! KERIPY_WITNESS_HTTP=http://127.0.0.1:5642/ \
//! KERIPY_WITNESS_TCP=tcp://127.0.0.1:5632 \
//! cargo test -p openkeri-net --test keripy -- --ignored
//! ```
//!
//! CI starts keripy 1.3.6 from PyPI as one witness and runs them (the job
//! `keripy` in `.github/workflows/ci.yml`). What they show is what works
//! against keripy as it is, a key state query included: keripy answers it
//! through the asker's mailbox, which is read.
//!
//! The rest exchange credentials with keripy's command line, and each needs
//! more from the job that runs it. One reads the stream `kli vc export
//! --full` wrote (`KERIPY_EXPORT` names the file). Two issue a credential to
//! an identifier of keripy's (`KERIPY_HOLDER`), one from a registry with no
//! backers and one from a registry with a backer, and write the stream `kli
//! vc import` takes (`OPENKERI_EXPORT` names the file). Three carry the
//! credential exchange (IPEX) both ways, as `kli ipex grant` and `kli ipex
//! admit` do: this crate admits a grant keripy made (`KERIPY_GRANT`), grants
//! keripy's holder the credential it issued (`OPENKERI_GRANT` names the file
//! the grant is written to), and takes the admit keripy sends back.
//! `tests/KERIPY.md` at the root of the repository lists every flow.

use std::time::Duration;

use openkeri::acdc::{credential, Signed, Terms};
use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{
    incept, interact, rotate, seal, Event, Format, Inception, Message, Pathed, Rotation,
};
use openkeri::http::Introduced;
use openkeri::ipex::{self, Envelope, Ipex, Issuance};
use openkeri::kel::{Log, Outcome, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox::{self, Reach};
use openkeri::routed::{self, Checked};
use openkeri::said::{self, Sad};
use openkeri::schema;
use openkeri::seal::Seal;
use openkeri::tel::{self, Registries};
use openkeri::threshold::Threshold;
use openkeri::verify::{credential_with, Held};
use openkeri::witness::{self, Answer, Promulgation, Visit};
use openkeri_net::Client;
use serde_json::{json, Value};

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

fn url(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} names the keripy witness to test with"))
}

/// The witness's identifier and the endpoints it signs for, from its introduction.
async fn introduced(client: &Client, log: &mut Log, endpoints: &mut Endpoints) -> String {
    let oobi = Oobi::parse(&format!("{}oobi", url("KERIPY_WITNESS_HTTP"))).unwrap();
    let found = client.introduce(&oobi, log, endpoints).await;
    let Introduced::Endpoints(found) = found.expect("the witness answers its introduction") else {
        panic!("the witness answers with its endpoints")
    };
    assert!(!found.is_empty(), "the witness signs for no URL");
    found[0].eid.clone()
}

fn inception(base: u8, witness: &str) -> Inception {
    Inception {
        witnesses: vec![witness.to_string()],
        witness_threshold: 1,
        ..Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        )
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running keripy witness"]
async fn a_keripy_witness_receipts_this_crates_events_over_http() {
    let client = Client::new().timeout(Duration::from_secs(20));
    let http_url = url("KERIPY_WITNESS_HTTP");
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let wit = introduced(&client, &mut log, &mut endpoints).await;
    let urls: Vec<String> = endpoints
        .locations(&wit)
        .unwrap()
        .into_iter()
        .map(|e| e.url)
        .collect();
    println!("witness {wit} at {urls:?}");
    assert_eq!(
        Client::place(&endpoints, &wit).unwrap().as_deref(),
        Some(http_url.as_str())
    );

    // An inception, an interaction and a rotation, each receipted by the witness.
    let icp = incept(&inception(1, &wit)).unwrap();
    let pre = icp.pre().to_string();
    log.own(&pre);
    let ixn = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let rot = rotate(&Rotation {
        pre: pre.clone(),
        sn: 2,
        prior: ixn.said().into(),
        keys: vec![signer(2).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&signer(3).public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 1,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        config: vec![],
        delegated: false,
    })
    .unwrap();
    for (event, by) in [(icp, 1), (ixn, 1), (rot, 2)] {
        let ilk = event.ilk().to_string();
        let mut round =
            Promulgation::start(&mut log, signed(event, &signer(by)), Source::Local).unwrap();
        client
            .promulgate(&mut round, &mut log, &endpoints)
            .await
            .unwrap();
        assert!(round.witnessed(), "the witness did not receipt the {ilk}");
    }
    assert_eq!(log.kel(&pre).unwrap().state().unwrap().sn, 2);

    // The log as the witness gives it verifies in a log that has seen nothing.
    let mut validator = Log::new();
    let replay = client.log(&http_url, &pre, None).await.unwrap();
    assert_eq!(replay.len(), 3);
    for message in replay {
        validator.receive(message, Source::Remote).unwrap();
    }
    for sn in 0..3 {
        assert_eq!(
            witness::tally(&validator, &pre, sn)
                .unwrap()
                .unwrap()
                .receipts,
            1
        );
    }
    assert_eq!(client.log(&http_url, &pre, Some(2)).await.unwrap().len(), 1);

    // Its receipts for one event, asked for by sequence number.
    let receipts = client.receipts(&http_url, &pre, 1).await.unwrap().unwrap();
    assert_eq!(receipts.event.ilk(), "rct");
    assert_eq!(
        receipts.witness_signatures.len() + receipts.receipts.len(),
        1
    );

    // The introduction for the identifier itself, asked of its witness, proves the witness's
    // endpoint and brings the log.
    let oobi = Oobi::parse(&format!("{http_url}oobi/{pre}/witness")).unwrap();
    let (mut fresh, mut found) = (Log::new(), Endpoints::new());
    let Introduced::Endpoints(proven) = client
        .introduce(&oobi, &mut fresh, &mut found)
        .await
        .unwrap()
    else {
        panic!("the witness answers with the endpoints")
    };
    assert!(proven.iter().any(|e| e.eid == wit && e.url == http_url));
    assert_eq!(fresh.kel(&pre).unwrap().state().unwrap().sn, 2);

    // keripy takes a signed query for a key state, answers 204, and leaves the notice in the
    // asker's mailbox at the witness: the query is sent, and the mailbox read.
    let sign = |event: Event| {
        let mut message = Message::new(event.clone(), vec![]);
        message.endorse(
            pre.clone(),
            None,
            vec![signer(2).sign_indexed(&event.raw, 0)],
        );
        message
    };
    let mut places = std::collections::BTreeMap::new();
    let mut notice = None;
    // The witness answers the query on a later turn of its own loop, so the mailbox is read
    // until the notice is in it.
    for _ in 0..10 {
        notice = client
            .key_state_by_mailbox(
                &http_url,
                &pre,
                &wit,
                &pre,
                &fresh,
                &mut places,
                Duration::from_secs(1),
                sign,
            )
            .await
            .unwrap();
        if notice.is_some() {
            break;
        }
    }
    let Some(notice) = notice else {
        // What the mailbox holds, under every topic the witness writes, for whoever reads the
        // failure.
        let all = ["/reply", "/receipt", "/replay"]
            .into_iter()
            .map(|topic| (topic.to_string(), 0))
            .collect();
        let now = openkeri_net::now();
        let reads = sign(openkeri::mailbox::query(&pre, &now, &pre, &wit, &all).unwrap());
        let held = client
            .mailbox(&http_url, &reads, Duration::from_secs(3))
            .await;
        let mut seen = String::new();
        for delivery in held.iter().flatten() {
            let judged = openkeri::http::key_state(
                &openkeri::http::Response::stream(delivery.message.clone()),
                &wit,
                &fresh,
            );
            seen.push_str(&format!(
                "\n{} {}: {}\n  read as a key state notice: {:?}",
                delivery.topic,
                delivery.place,
                String::from_utf8_lossy(&delivery.message),
                judged.map(|n| (n.pre, n.sn)),
            ));
        }
        panic!(
            "the witness left no key state notice in the mailbox; the read gave {:?} and the mailbox holds:{seen}",
            held.as_ref().map(Vec::len)
        );
    };
    assert_eq!((notice.pre.as_str(), notice.sn), (pre.as_str(), 2));
    eprintln!(
        "key state of {pre} read from the mailbox at sequence number {}",
        notice.sn
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running keripy witness"]
async fn a_keripy_witness_receipts_this_crates_events_over_tcp() {
    let client = Client::new().timeout(Duration::from_secs(20));
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let wit = introduced(&client, &mut log, &mut endpoints).await;

    let icp = incept(&inception(11, &wit)).unwrap();
    let pre = icp.pre().to_string();
    log.own(&pre);
    let mut round = Promulgation::start(&mut log, signed(icp, &signer(11)), Source::Local).unwrap();
    let visit: Visit = round.next().unwrap();
    let answer = client.visit_at(&visit, &url("KERIPY_WITNESS_TCP")).await;
    assert!(matches!(answer, Answer::Receipt(_)), "{answer:?}");
    round.visited(&mut log, answer).unwrap();
    assert!(round.witnessed());
    assert_eq!(witness::tally(&log, &pre, 0).unwrap().unwrap().receipts, 1);
}

/// Sends an event to the witness and has it receipted.
async fn witnessed(client: &Client, log: &mut Log, endpoints: &Endpoints, event: Event, by: u8) {
    let ilk = event.ilk().to_string();
    let mut round = Promulgation::start(log, signed(event, &signer(by)), Source::Local).unwrap();
    client.promulgate(&mut round, log, endpoints).await.unwrap();
    assert!(round.witnessed(), "the witness did not receipt the {ilk}");
}

/// A message signed as keripy endorses an exchange message: by the identifier, under its
/// latest establishment event.
fn endorsed_at(message: &mut Message, pre: &str, at: (u128, String), by: &Signer) {
    let signatures = vec![by.sign_indexed(&message.event.raw, 0)];
    message.endorse(pre.to_string(), Some(at), signatures);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running keripy witness"]
async fn a_keripy_witness_keeps_what_this_crate_forwards() {
    let client = Client::new().timeout(Duration::from_secs(20));
    let http_url = url("KERIPY_WITNESS_HTTP");
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let wit = introduced(&client, &mut log, &mut endpoints).await;

    // A sender and a recipient, each with the keripy witness as its only witness.
    let sender = incept(&inception(41, &wit)).unwrap();
    let recipient = incept(&inception(51, &wit)).unwrap();
    let (from, to) = (sender.pre().to_string(), recipient.pre().to_string());
    log.own(&from);
    log.own(&to);
    witnessed(&client, &mut log, &endpoints, sender.clone(), 41).await;
    witnessed(&client, &mut log, &endpoints, recipient.clone(), 51).await;

    // The recipient has named no endpoint of its own and no mailbox, so a message for it
    // goes to its witness.
    assert_eq!(
        mailbox::reach(&endpoints, &log, &to).unwrap(),
        Reach::OneOf(vec![wit.clone()])
    );

    // The message: an interaction event of the sender, signed. It goes wrapped in a
    // forwarding message that the sender signs under its inception.
    let note = interact(&from, 1, sender.said(), vec![]).unwrap();
    let note = signed(note, &signer(41));
    let at = (0, sender.said().to_string());
    let took = client
        .deliver(
            &endpoints,
            &log,
            &from,
            &to,
            "challenge",
            &note,
            |mut forward| {
                endorsed_at(&mut forward, &from, at.clone(), &signer(41));
                forward
            },
        )
        .await
        .expect("the keripy witness takes the forwarding message");
    assert_eq!(took, vec![wit.clone()]);

    // The recipient reads its mailbox at the witness, and finds the message as it was sent.
    let mut places: std::collections::BTreeMap<String, u64> =
        [("/challenge".to_string(), 0)].into_iter().collect();
    let mut arrived = Vec::new();
    for _ in 0..10 {
        let now = openkeri_net::now();
        let mut reads = Message::new(
            mailbox::query(&to, &now, &to, &wit, &places).unwrap(),
            vec![],
        );
        let signatures = vec![signer(51).sign_indexed(&reads.event.raw, 0)];
        reads.endorse(to.clone(), None, signatures);
        arrived = client
            .mailbox(&http_url, &reads, Duration::from_secs(1))
            .await
            .unwrap();
        if !arrived.is_empty() {
            break;
        }
    }
    assert_eq!(arrived.len(), 1, "the witness holds the forwarded message");
    assert_eq!(arrived[0].topic, "/challenge");
    let held = Message::parse_bytes(&arrived[0].message).unwrap().remove(0);
    assert_eq!(held.event.said(), note.event.said());
    assert_eq!(held.signatures, note.signatures);
    mailbox::read(&mut places, &arrived);
    assert_eq!(places["/challenge"], 1);
    eprintln!("a message for {to} was forwarded by keripy's witness and read from its mailbox");
}

fn schema_file() -> (Sad, String) {
    let path = std::env::var("KERIPY_SCHEMA")
        .unwrap_or_else(|_| concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/schema.json").into());
    let text = std::fs::read_to_string(&path).expect("the schema file is read");
    let held: Value = serde_json::from_str(&text).expect("the schema is JSON");
    let held = held.as_object().expect("a schema is a map").clone();
    let said = schema::said(&held).unwrap().to_string();
    (held, said)
}

/// Reads a stream as `kli vc export --full` writes it into a log and registries: the issuer's
/// key events, the registry's events, the credential's events, and the credential with the
/// place of its anchor. Gives the credential, which is verified against all of it and against
/// the schema.
fn read_into(stream: &[u8], course: &Sad, log: &mut Log, registries: &mut Registries) -> Signed {
    let mut credentials = Vec::new();
    for message in Message::parse_bytes(stream).expect("the export parses as one stream") {
        let ilk = message.event.ilk().to_string();
        match ilk.as_str() {
            "icp" | "rot" | "ixn" | "dip" | "drt" => {
                log.receive(message, Source::Remote).unwrap();
            }
            "vcp" | "vrt" | "iss" | "rev" | "bis" | "brv" => {
                let taken = registries.receive(message, log).unwrap();
                assert_eq!(
                    taken,
                    openkeri::tel::Outcome::Accepted,
                    "a {ilk} is anchored, and signed by the backers it needs"
                );
            }
            _ => credentials.push(
                Signed::of(message)
                    .unwrap()
                    .expect("what is not an event is the credential"),
            ),
        }
    }
    assert_eq!(credentials.len(), 1, "the export holds one credential");
    let signed = credentials.remove(0);
    // The place the credential names in its issuer's log seals it.
    match signed.authenticate(log).unwrap() {
        Checked::Waits(why) => panic!("the credential's anchor is not found: {why}"),
        Checked::By(_) => {}
    }
    let said = signed.credential.said().to_string();
    let report = verified(&signed.credential, course, log, registries);
    assert!(report.ok, "the credential verifies: {:?}", report.problems);
    let registry = signed.credential.registry().expect("it names a registry");
    assert!(matches!(
        registries.status(registry, &said).unwrap(),
        openkeri::tel::Status::Issued { .. }
    ));
    signed
}

/// A credential verified against the logs and registries held, and against the schema.
fn verified(
    credential: &openkeri::acdc::Credential,
    course: &Sad,
    log: &Log,
    registries: &Registries,
) -> openkeri::verify::Report {
    let schema_said = schema::said(course).unwrap().to_string();
    assert_eq!(credential.schema(), schema_said);
    let schemas = |named: &str| (named == schema_said).then(|| Value::Object(course.clone()));
    credential_with(
        credential,
        &Held {
            log,
            registries,
            states: &openkeri::registry::Registries::new(),
            credentials: &|_| None,
            schemas: Some(&schemas),
        },
    )
}

/// Reads a stream as `kli vc export --full` writes it, on its own. Gives the digest of the
/// credential.
fn read_export(stream: &[u8], course: &Sad) -> String {
    let (mut log, mut registries) = (Log::new(), Registries::new());
    read_into(stream, course, &mut log, &mut registries)
        .credential
        .said()
        .to_string()
}

/// A file a step before wrote, from its first message on, whatever a command printed before it.
fn stream_in(variable: &str) -> Vec<u8> {
    let path = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} names a file"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path} is read: {e}"));
    let start = bytes.iter().position(|b| *b == b'{').expect("a message");
    bytes[start..].to_vec()
}

#[test]
fn the_schema_of_the_credential_checks_holds_its_own_digest() {
    let (held, said) = schema_file();
    schema::check(&held).unwrap();
    assert_eq!(said, "EAJUzx2s17wuQMiOi1M-9bRXYp8ZJqWMc-S8k_p7GH4Q");
}

#[test]
#[ignore = "needs a credential exported by keripy"]
fn this_crate_verifies_a_credential_keripy_issued() {
    let (course, _) = schema_file();
    let said = read_export(&stream_in("KERIPY_EXPORT"), &course);
    if let Ok(expected) = std::env::var("KERIPY_CREDENTIAL") {
        assert_eq!(said, expected.trim());
    }
    eprintln!("credential {said}, issued by keripy, verifies with its logs and its schema");
}

/// The base of the keys of this crate's issuer in the job: `this_crate_issues_a_credential_keripy_takes`
/// makes it, and the exchange tests that follow sign for it.
const ISSUER: u8 = 61;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running keripy witness"]
async fn this_crate_issues_a_credential_keripy_takes() {
    issue_to_keripy(ISSUER, None).await;
}

/// The same from a registry with one backer, which signs the registry's inception and the
/// issuance (`bis`): keripy, taking them, checks the backer's signatures against the threshold.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running keripy witness"]
async fn this_crate_issues_from_a_registry_with_a_backer_keripy_takes() {
    issue_to_keripy(81, Some(90)).await;
}

/// An issuer of keys made from `base`, witnessed by keripy's witness, issues a credential to
/// keripy's holder and writes the stream. With `backer`, the registry has one backer, a key that
/// cannot rotate made from that seed, and a threshold of one.
async fn issue_to_keripy(base: u8, backer: Option<u8>) {
    let client = Client::new().timeout(Duration::from_secs(20));
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let wit = introduced(&client, &mut log, &mut endpoints).await;
    let holder = std::env::var("KERIPY_HOLDER").expect("KERIPY_HOLDER names who it is issued to");
    let out = std::env::var("OPENKERI_EXPORT").expect("OPENKERI_EXPORT names the file to write");
    let (course, schema_said) = schema_file();
    let now = openkeri_net::now();
    let backer = backer.map(|n| Signer::from_seed(&[n; 32], false));
    let backed = |event: &Event| {
        let mut message = Message::new(event.clone(), vec![]);
        if let Some(backer) = &backer {
            message
                .witness_signatures
                .push(backer.sign_indexed(&event.raw, 0));
        }
        message
    };

    // The issuer, witnessed by keripy's witness; a registry, anchored in its log; the
    // credential; and its issuance, anchored too.
    let icp = incept(&inception(base, &wit)).unwrap();
    let pre = icp.pre().to_string();
    log.own(&pre);
    witnessed(&client, &mut log, &endpoints, icp.clone(), base).await;
    let mut registries = Registries::new();
    let nonce = openkeri::keys::Signer::from_seed(&[base + 1; 32], false).public_key();
    let nonce = format!("0A{}", &nonce[2..24]);
    let vcp = match &backer {
        None => tel::registry_incept(&pre, &nonce).unwrap(),
        Some(backer) => {
            tel::registry_incept_backed(&pre, &nonce, &[backer.public_key()], Some(1)).unwrap()
        }
    };
    let anchor = interact(&pre, 1, icp.said(), vec![seal(vcp.pre(), 0, vcp.said())]).unwrap();
    witnessed(&client, &mut log, &endpoints, anchor.clone(), base).await;
    registries.process_message(&backed(&vcp), &log).unwrap();

    let data = json!({ "LEI": "5493001KJTIIGC8Y1R17" });
    let made = credential(&Terms {
        issuer: pre.clone(),
        schema: schema_said.clone(),
        registry: Some(vcp.pre().to_string()),
        recipient: Some(holder.trim().to_string()),
        dt: now.clone(),
        data: data.as_object().unwrap().clone(),
        ..Terms::default()
    })
    .unwrap();
    let iss = match &backer {
        None => tel::issue(made.said(), vcp.pre(), &now).unwrap(),
        Some(_) => tel::backed_issue(made.said(), vcp.pre(), 0, vcp.said(), &now).unwrap(),
    };
    let sealing = interact(&pre, 2, anchor.said(), vec![seal(iss.pre(), 0, iss.said())]).unwrap();
    witnessed(&client, &mut log, &endpoints, sealing.clone(), base).await;
    registries.process_message(&backed(&iss), &log).unwrap();

    // One stream, in the order keripy exports: the key events with the witness's receipts,
    // the registry's events, the credential's, and the credential with the place of the
    // event that seals its issuance.
    let mut stream = Vec::new();
    for message in log
        .kel(&pre)
        .unwrap()
        .replay_messages(0)
        .map(Result::unwrap)
    {
        stream.extend(message.encode_bytes().unwrap());
    }
    for message in registries.replay(vcp.pre(), None, &log).unwrap() {
        stream.extend(message.encode_bytes().unwrap());
    }
    let mut signed = Signed::new(made.clone());
    signed.message.seals.push(Seal::Event {
        i: pre.clone(),
        s: 2,
        d: sealing.said().to_string(),
    });
    stream.extend(signed.encode().unwrap());

    // What is written is what this crate itself verifies.
    assert_eq!(read_export(&stream, &course), made.said());
    std::fs::write(&out, &stream).expect("the export is written");
    // The digest goes out alone on the last line, for the script that hands it to keripy.
    println!("{}", made.said());
}

// ---- the credential exchange (IPEX), as `kli ipex grant` and `kli ipex admit` carry it ----

/// The latest establishment event of an identifier the log holds: its sequence number and
/// digest, under which keripy endorses an exchange message.
fn established(log: &Log, pre: &str) -> (u128, String) {
    let kel = log
        .kel(pre)
        .unwrap_or_else(|| panic!("the log of {pre} is held"));
    let sn = kel.state().expect("a state").last_establishment;
    (
        sn,
        kel.event_at(sn)
            .expect("the event")
            .unwrap()
            .said()
            .to_string(),
    )
}

/// A grant of a credential, as `kli ipex grant` makes one: the credential, the registry event
/// that issued it and the key event that anchors that, embedded under `e`, each with its own
/// attachments as pathed material (the place of its anchor, the place of the issuance's anchor,
/// the issuer's and the witnesses' signatures), and the message endorsed by the issuer under
/// its latest establishment event.
fn grant_as_keripy(
    from: &str,
    by: &Signer,
    to: &str,
    signed: &Signed,
    log: &Log,
    registries: &Registries,
    dt: &str,
) -> Message {
    let credential = &signed.credential;
    let registry = credential.registry().expect("it names a registry");
    let iss = registries
        .replay(registry, Some(credential.said()), log)
        .unwrap()
        .into_iter()
        .rev()
        .find(|m| matches!(m.event.ilk(), "iss" | "bis"))
        .expect("the credential's issuance is held");
    let (at, _) = iss
        .seal_source
        .clone()
        .expect("the issuance names its anchor");
    let anc = log
        .kel(from)
        .expect("the issuer's log is held")
        .replay_messages(0)
        .map(Result::unwrap)
        .find(|m| m.event.sn().unwrap() == at)
        .expect("the anchoring event is held");
    let envelope = Envelope {
        from,
        to,
        dt,
        note: "",
        format: Format::V1,
        nonce: "",
    };
    let issuance = Issuance {
        iss: Some(iss.event.ked.clone()),
        anc: Some(anc.event.ked.clone()),
    };
    let event = ipex::grant(&envelope, credential, &issuance, None).unwrap();
    let mut message = Message::new(event, vec![]);
    message.pathed = vec![
        Pathed::of("-e-acdc", &signed.message),
        Pathed::of("-e-iss", &iss),
        Pathed::of("-e-anc", &anc),
    ];
    endorsed_at(&mut message, from, established(log, from), by);
    message
}

/// Takes a grant as `kli ipex admit` takes one: the message's endorsement, its place as an
/// exchange, and each part it embeds with the attachments it carries for that part, taken as
/// this crate takes the part on its own. The credential then verifies. Gives the exchange.
fn take_grant(grant: &Message, log: &mut Log, registries: &mut Registries, course: &Sad) -> Ipex {
    let mut ipex = Ipex::new();
    match ipex.accept(grant, log).expect("the grant is taken") {
        Checked::Waits(why) => panic!("the grant waits: {why}"),
        Checked::By(_) => {}
    }
    let paths: Vec<&str> = grant.pathed.iter().map(|p| p.path.as_str()).collect();
    for label in ["anc", "iss", "acdc"] {
        let (_, path) = routed::embedded(&grant.event, label)
            .unwrap_or_else(|| panic!("the grant embeds '{label}'"));
        let pathed = grant
            .pathed
            .iter()
            .find(|p| p.path == path)
            .unwrap_or_else(|| panic!("no attachments for '{label}' at {path}: {paths:?}"));
        let part = pathed.message(&grant.event).unwrap();
        match label {
            "anc" => {
                let outcome = log.receive(part, Source::Remote).unwrap();
                assert!(
                    matches!(outcome, Outcome::Accepted | Outcome::Duplicate),
                    "the anchoring event: {outcome:?}"
                );
            }
            "iss" => assert_eq!(
                registries.receive(part, log).unwrap(),
                tel::Outcome::Accepted,
                "the issuance"
            ),
            _ => {
                let signed = Signed::of(part).unwrap().expect("the part is a credential");
                match signed.authenticate(log).unwrap() {
                    Checked::Waits(why) => panic!("the credential's anchor is not found: {why}"),
                    Checked::By(_) => {}
                }
            }
        }
    }
    let (granted, _) = ipex::credential(&grant.event).unwrap();
    let report = verified(&granted, course, log, registries);
    assert!(
        report.ok,
        "the credential granted verifies: {:?}",
        report.problems
    );
    ipex
}

/// An admit of a grant, endorsed by the party the grant went to.
fn admit_by(from: &str, by: &Signer, grant: &Message, log: &Log, dt: &str) -> Message {
    let to = said::text(&grant.event.ked, "i").unwrap();
    let envelope = Envelope {
        from,
        to,
        dt,
        note: "",
        format: Format::V1,
        nonce: "",
    };
    let event = ipex::admit(&envelope, &grant.event).unwrap();
    let mut message = Message::new(event, vec![]);
    endorsed_at(&mut message, from, established(log, from), by);
    message
}

/// The exchange both ways in one process, with no witness: an issuer grants a credential as
/// keripy does, and the holder takes the grant and admits it. What the tests against keripy
/// send is made and checked here first.
#[test]
fn a_grant_made_as_keripy_makes_one_is_taken_and_admitted() {
    let (course, schema_said) = schema_file();
    let dt = "2026-12-21T00:00:00.000000+00:00";
    let mut log = Log::new();
    let mut registries = Registries::new();
    let single = |base: u8| {
        incept(&Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        ))
        .unwrap()
    };
    let (icp, held) = (single(101), single(111));
    let (issuer, holder) = (icp.pre().to_string(), held.pre().to_string());
    log.receive(signed(icp.clone(), &signer(101)), Source::Remote)
        .unwrap();
    log.receive(signed(held, &signer(111)), Source::Remote)
        .unwrap();
    let vcp = tel::registry_incept(&issuer, "0AAAAAAAAAAAAAAAAAAAAAAA").unwrap();
    let anchor = interact(&issuer, 1, icp.said(), vec![seal(vcp.pre(), 0, vcp.said())]).unwrap();
    log.receive(signed(anchor.clone(), &signer(101)), Source::Remote)
        .unwrap();
    registries.process(vcp.clone(), &log).unwrap();
    let made = credential(&Terms {
        issuer: issuer.clone(),
        schema: schema_said,
        registry: Some(vcp.pre().to_string()),
        recipient: Some(holder.clone()),
        dt: dt.into(),
        data: json!({ "LEI": "5493001KJTIIGC8Y1R17" })
            .as_object()
            .unwrap()
            .clone(),
        ..Terms::default()
    })
    .unwrap();
    let iss = tel::issue(made.said(), vcp.pre(), dt).unwrap();
    let sealing = interact(
        &issuer,
        2,
        anchor.said(),
        vec![seal(iss.pre(), 0, iss.said())],
    )
    .unwrap();
    log.receive(signed(sealing.clone(), &signer(101)), Source::Remote)
        .unwrap();
    registries.process(iss, &log).unwrap();
    let mut issued = Signed::new(made.clone());
    issued.message.seals.push(Seal::Event {
        i: issuer.clone(),
        s: 2,
        d: sealing.said().to_string(),
    });

    let grant = grant_as_keripy(
        &issuer,
        &signer(101),
        &holder,
        &issued,
        &log,
        &registries,
        dt,
    );
    let grant = Message::parse_bytes(&grant.encode_bytes().unwrap())
        .unwrap()
        .remove(0);
    assert_eq!(said::text(&grant.event.ked, "rp").unwrap(), holder);
    let mut ipex = take_grant(&grant, &mut log, &mut registries, &course);
    assert_eq!(
        ipex::credential(&grant.event).unwrap().0.said(),
        made.said()
    );
    let admit = admit_by(&holder, &signer(111), &grant, &log, dt);
    let admit = Message::parse_bytes(&admit.encode_bytes().unwrap())
        .unwrap()
        .remove(0);
    assert!(matches!(ipex.accept(&admit, &log).unwrap(), Checked::By(_)));
    assert!(ipex.is_answered(grant.event.said()));
}

/// The stream of a registry with a backer, in one process with no witness: the backer's
/// signatures travel with the registry's inception and the issuance, and the stream reads back
/// verified. Without them the issuance waits.
#[test]
fn a_registry_with_a_backer_goes_out_with_the_backers_signatures() {
    let (course, schema_said) = schema_file();
    let dt = "2026-12-21T00:00:00.000000+00:00";
    let backer = Signer::from_seed(&[121; 32], false);
    let mut log = Log::new();
    let mut registries = Registries::new();
    let icp = incept(&Inception::single(
        &signer(121).public_key(),
        &key_digest(&signer(122).public_key()),
    ))
    .unwrap();
    let issuer = icp.pre().to_string();
    log.receive(signed(icp.clone(), &signer(121)), Source::Remote)
        .unwrap();
    let vcp = tel::registry_incept_backed(
        &issuer,
        "0AAAAAAAAAAAAAAAAAAAAAAB",
        &[backer.public_key()],
        Some(1),
    )
    .unwrap();
    let anchor = interact(&issuer, 1, icp.said(), vec![seal(vcp.pre(), 0, vcp.said())]).unwrap();
    log.receive(signed(anchor.clone(), &signer(121)), Source::Remote)
        .unwrap();
    let backed = |event: &Event| {
        let mut message = Message::new(event.clone(), vec![]);
        message
            .witness_signatures
            .push(backer.sign_indexed(&event.raw, 0));
        message
    };
    registries.process_message(&backed(&vcp), &log).unwrap();
    let made = credential(&Terms {
        issuer: issuer.clone(),
        schema: schema_said,
        registry: Some(vcp.pre().to_string()),
        dt: dt.into(),
        data: json!({ "LEI": "5493001KJTIIGC8Y1R17" })
            .as_object()
            .unwrap()
            .clone(),
        ..Terms::default()
    })
    .unwrap();
    let bis = tel::backed_issue(made.said(), vcp.pre(), 0, vcp.said(), dt).unwrap();
    let sealing = interact(
        &issuer,
        2,
        anchor.said(),
        vec![seal(bis.pre(), 0, bis.said())],
    )
    .unwrap();
    log.receive(signed(sealing.clone(), &signer(121)), Source::Remote)
        .unwrap();
    assert!(
        registries.process(bis.clone(), &log).is_err(),
        "an issuance no backer signed waits"
    );
    registries.process_message(&backed(&bis), &log).unwrap();
    let mut stream = Vec::new();
    for message in log
        .kel(&issuer)
        .unwrap()
        .replay_messages(0)
        .map(Result::unwrap)
    {
        stream.extend(message.encode_bytes().unwrap());
    }
    for message in registries.replay(vcp.pre(), None, &log).unwrap() {
        assert_eq!(
            message.witness_signatures.len(),
            1,
            "{}",
            message.event.ilk()
        );
        stream.extend(message.encode_bytes().unwrap());
    }
    let mut issued = Signed::new(made.clone());
    issued.message.seals.push(Seal::Event {
        i: issuer.clone(),
        s: 2,
        d: sealing.said().to_string(),
    });
    stream.extend(issued.encode().unwrap());
    assert_eq!(read_export(&stream, &course), made.said());
}

/// keripy's issuer granted its credential to this crate's issuer of the step before
/// (`kli ipex grant`, which also wrote the grant to `KERIPY_GRANT`). This crate takes the
/// grant, with keripy's logs from its export, admits it, and sends the admit to the keripy
/// issuer's mailbox at the witness, as `kli ipex admit` would. The admit's digest is the last
/// line printed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running keripy witness and a grant keripy made"]
async fn this_crate_admits_a_grant_keripy_made() {
    let client = Client::new().timeout(Duration::from_secs(20));
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let wit = introduced(&client, &mut log, &mut endpoints).await;
    let (course, _) = schema_file();
    let mut registries = Registries::new();
    let theirs = read_into(
        &stream_in("KERIPY_EXPORT"),
        &course,
        &mut log,
        &mut registries,
    );
    let ours = read_into(
        &stream_in("OPENKERI_EXPORT"),
        &course,
        &mut log,
        &mut registries,
    );
    let us = ours.credential.issuer().to_string();
    let grant = Message::parse_bytes(&stream_in("KERIPY_GRANT"))
        .expect("the grant parses")
        .remove(0);
    assert_eq!(said::text(&grant.event.ked, "r").unwrap(), "/ipex/grant");
    // keripy 1.3.6 names the party a grant goes to in its attributes (`a.i`) and leaves `rp`
    // empty: `protocoling.ipexGrantExn` passes the recipient in the payload only, and
    // `exchanging.exchange` sets `rp` to "" when given no recipient.
    assert_eq!(grant.event.ked["a"]["i"].as_str(), Some(us.as_str()));
    let rp = said::text(&grant.event.ked, "rp").unwrap();
    assert!(rp.is_empty() || rp == us, "rp names {rp}");
    let mut ipex = take_grant(&grant, &mut log, &mut registries, &course);
    assert_eq!(
        ipex::credential(&grant.event).unwrap().0.said(),
        theirs.credential.said()
    );

    let admit = admit_by(&us, &signer(ISSUER), &grant, &log, &openkeri_net::now());
    assert!(matches!(ipex.accept(&admit, &log).unwrap(), Checked::By(_)));
    let issuer = said::text(&grant.event.ked, "i").unwrap().to_string();
    let at = established(&log, &us);
    let took = client
        .deliver(
            &endpoints,
            &log,
            &us,
            &issuer,
            "credential",
            &admit,
            |mut forward| {
                endorsed_at(&mut forward, &us, at.clone(), &signer(ISSUER));
                forward
            },
        )
        .await
        .expect("the keripy witness takes the admit for the issuer's mailbox");
    assert_eq!(took, vec![wit]);
    eprintln!("grant {} admitted", grant.event.said());
    println!("{}", admit.event.said());
}

/// This crate's issuer of the step before grants the credential it issued to keripy's holder
/// (`KERIPY_HOLDER`), as `kli ipex grant` does, through the holder's mailbox at the witness.
/// The grant is written to `OPENKERI_GRANT`, and its digest is the last line printed.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running keripy witness and keripy's holder"]
async fn this_crate_grants_a_credential_keripy_admits() {
    let client = Client::new().timeout(Duration::from_secs(20));
    let http_url = url("KERIPY_WITNESS_HTTP");
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let wit = introduced(&client, &mut log, &mut endpoints).await;
    let holder = std::env::var("KERIPY_HOLDER").expect("KERIPY_HOLDER names the holder");
    let holder = holder.trim();
    let out = std::env::var("OPENKERI_GRANT").expect("OPENKERI_GRANT names the file to write");
    let (course, _) = schema_file();
    let mut registries = Registries::new();
    let ours = read_into(
        &stream_in("OPENKERI_EXPORT"),
        &course,
        &mut log,
        &mut registries,
    );
    let us = ours.credential.issuer().to_string();
    let oobi = Oobi::parse(&format!("{http_url}oobi/{holder}/witness/{wit}")).unwrap();
    client
        .introduce(&oobi, &mut log, &mut endpoints)
        .await
        .expect("the holder's introduction resolves");

    let grant = grant_as_keripy(
        &us,
        &signer(ISSUER),
        holder,
        &ours,
        &log,
        &registries,
        &openkeri_net::now(),
    );
    // What goes out is what this crate takes itself.
    let bytes = grant.encode_bytes().unwrap();
    let reread = Message::parse_bytes(&bytes).unwrap().remove(0);
    take_grant(&reread, &mut log, &mut registries, &course);
    let at = established(&log, &us);
    let took = client
        .deliver(
            &endpoints,
            &log,
            &us,
            holder,
            "credential",
            &grant,
            |mut forward| {
                endorsed_at(&mut forward, &us, at.clone(), &signer(ISSUER));
                forward
            },
        )
        .await
        .expect("the keripy witness takes the grant for the holder's mailbox");
    assert_eq!(took, vec![wit]);
    std::fs::write(&out, &bytes).expect("the grant is written");
    println!("{}", grant.event.said());
}

/// keripy's holder admitted the grant of the test before (`kli ipex admit`), and sent the admit
/// to this crate's issuer. The issuer reads its mailbox at the witness and takes the admit.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running keripy witness and an admit keripy sent"]
async fn this_crate_takes_the_admit_keripy_sent() {
    let client = Client::new().timeout(Duration::from_secs(20));
    let http_url = url("KERIPY_WITNESS_HTTP");
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let wit = introduced(&client, &mut log, &mut endpoints).await;
    let holder = std::env::var("KERIPY_HOLDER").expect("KERIPY_HOLDER names the holder");
    let holder = holder.trim();
    let (course, _) = schema_file();
    let mut registries = Registries::new();
    let ours = read_into(
        &stream_in("OPENKERI_EXPORT"),
        &course,
        &mut log,
        &mut registries,
    );
    let us = ours.credential.issuer().to_string();
    let oobi = Oobi::parse(&format!("{http_url}oobi/{holder}/witness/{wit}")).unwrap();
    client
        .introduce(&oobi, &mut log, &mut endpoints)
        .await
        .expect("the holder's introduction resolves");
    let grant = Message::parse_bytes(&stream_in("OPENKERI_GRANT"))
        .unwrap()
        .remove(0);
    let mut ipex = Ipex::new();
    assert!(matches!(ipex.accept(&grant, &log).unwrap(), Checked::By(_)));

    // The admit is in the issuer's mailbox under /credential, among whatever else keripy sent.
    let mut places: std::collections::BTreeMap<String, u64> =
        [("/credential".to_string(), 0)].into_iter().collect();
    let mut seen = Vec::new();
    let mut admit = None;
    for _ in 0..20 {
        let now = openkeri_net::now();
        let mut reads = Message::new(
            mailbox::query(&us, &now, &us, &wit, &places).unwrap(),
            vec![],
        );
        let signatures = vec![signer(ISSUER).sign_indexed(&reads.event.raw, 0)];
        reads.endorse(us.clone(), None, signatures);
        let arrived = client
            .mailbox(&http_url, &reads, Duration::from_secs(1))
            .await
            .unwrap();
        mailbox::read(&mut places, &arrived);
        for delivery in &arrived {
            let Ok(messages) = Message::parse_bytes(&delivery.message) else {
                continue;
            };
            for message in messages {
                let field = |label: &str| said::text(&message.event.ked, label).unwrap_or("");
                seen.push(format!("{} {}", message.event.ilk(), field("r")));
                if field("r") == "/ipex/admit" && field("p") == grant.event.said() {
                    admit = Some(message.clone());
                }
            }
        }
        if admit.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let admit = admit.unwrap_or_else(|| {
        panic!(
            "no admit of {} arrived; the mailbox held {seen:?}",
            grant.event.said()
        )
    });
    assert_eq!(said::text(&admit.event.ked, "i").unwrap(), holder);
    match ipex.accept(&admit, &log).unwrap() {
        Checked::Waits(why) => panic!("the admit waits: {why}"),
        Checked::By(_) => {}
    }
    assert!(ipex.is_answered(grant.event.said()));
    eprintln!(
        "keripy's holder admitted grant {} with {}",
        grant.event.said(),
        admit.event.said()
    );
}
