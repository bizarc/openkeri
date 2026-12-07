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

use std::time::Duration;

use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{incept, interact, rotate, Event, Inception, Message, Rotation};
use openkeri::http::Introduced;
use openkeri::kel::{Log, Source};
use openkeri::keys::{key_digest, Signer};
use openkeri::threshold::Threshold;
use openkeri::witness::{self, Answer, Promulgation, Visit};
use openkeri_net::Client;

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
        .into_iter()
        .map(|e| e.url)
        .collect();
    println!("witness {wit} at {urls:?}");
    assert_eq!(
        Client::place(&endpoints, &wit).as_deref(),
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
        assert_eq!(witness::tally(&validator, &pre, sn).unwrap().receipts, 1);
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
    assert_eq!(witness::tally(&log, &pre, 0).unwrap().receipts, 1);
}
