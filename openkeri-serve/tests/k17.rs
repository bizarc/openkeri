//! Roadmap row K17: a mailbox that removes what it no longer keeps, the
//! plain answer to a mailbox query, delivery to a recipient's witness, and
//! watchers that compare what they hold and report duplicity. Each service
//! is started from a configuration as the binary starts it.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{incept, interact, Endorsement, Event, Inception, Message};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox;
use openkeri::watch::{self, Verdict};
use openkeri_net::Client;
use openkeri_serve::{new_key, run, Config, Kind, Running};
use serde_json::{json, Value};

const NOW: &str = "2026-12-07T10:00:00.000000+00:00";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// A directory of its own for one test, under the system's temporary directory.
fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "openkeri-serve-{}-{}-{name}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A port nothing listens on now, for a service to be started on. It is below the ports a system
/// gives out by itself, so no connection another test makes takes it first, and it is given once.
fn free_port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let start = std::process::id() % 120 * 100;
    loop {
        let next = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let port = 20_000 + ((start + next) % 12_000) as u16;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn config(dir: &std::path::Path, settings: Value) -> Config {
    let mut settings = settings;
    settings["store"] = json!("state.redb");
    if settings["http"].is_null() {
        settings["http"] = json!("127.0.0.1:0");
    }
    Config::parse(&settings.to_string(), Some(dir)).unwrap()
}

fn url(running: &Running) -> String {
    format!("http://{}/", running.http)
}

fn client() -> Client {
    Client::new().timeout(Duration::from_secs(5))
}

/// A controller with one key: its events, signed, as it makes them.
struct Controller {
    key: u8,
    pre: String,
    sn: u128,
    prior: String,
    sent: Vec<Message>,
}

impl Controller {
    fn new(key: u8, terms: Inception) -> Self {
        let event = incept(&terms).unwrap();
        let signature = signer(key).sign_indexed(&event.raw, 0);
        Self {
            key,
            pre: event.pre().into(),
            sn: 0,
            prior: event.said().into(),
            sent: vec![Message::new(event, vec![signature])],
        }
    }

    fn witnessed_by(key: u8, witness: &str) -> Self {
        Self::new(
            key,
            Inception {
                witnesses: vec![witness.into()],
                witness_threshold: 1,
                ..Self::terms(key)
            },
        )
    }

    fn terms(key: u8) -> Inception {
        Inception::single(
            &signer(key).public_key(),
            &key_digest(&signer(key + 1).public_key()),
        )
    }

    fn interact(&mut self, data: Vec<Value>) -> Message {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, data).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        let signature = signer(self.key).sign_indexed(&ixn.raw, 0);
        let message = Message::new(ixn, vec![signature]);
        self.sent.push(message.clone());
        message
    }

    fn sign(&self, event: Event) -> Message {
        let mut message = Message::new(event.clone(), vec![]);
        message.endorsements.push(Endorsement {
            pre: self.pre.clone(),
            at: None,
            signatures: vec![signer(self.key).sign_indexed(&event.raw, 0)],
        });
        message
    }

    fn reads(&self, host: &str, places: &BTreeMap<String, u64>) -> Message {
        self.sign(mailbox::query(&self.pre, NOW, &self.pre, host, places).unwrap())
    }
}

fn places(names: &[&str]) -> BTreeMap<String, u64> {
    names.iter().map(|name| (name.to_string(), 0)).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_witness_removes_old_messages_from_its_mailbox_and_its_store() {
    let dir = scratch("limits");
    let own = new_key(dir.join("witness.key")).unwrap();
    let port = free_port();
    // A message is kept for about three seconds, and the mailbox is looked over ten times
    // a second.
    let settings = json!({
        "key": "witness.key",
        "http": format!("127.0.0.1:{port}"),
        "urls": [format!("http://127.0.0.1:{port}/")],
        "mailbox": {"days": 3.0 / 86_400.0, "megabytes": 0},
        "every": 0.1,
    });
    let witness = run(Kind::Witness, &config(&dir, settings.clone()))
        .await
        .unwrap();
    let (client, at) = (client(), url(&witness));
    let mut controller = Controller::witnessed_by(1, &own);
    client.post(&at, &controller.sent[0], None).await.unwrap();

    // The receipt is in the mailbox, and comes as a plain stream to a reader that asks so.
    let mut read = places(&["/receipt"]);
    let query = controller.reads(&own, &read);
    let stream = client.mailbox_stream(&at, &query, &mut read).await.unwrap();
    let receipt = Message::parse_bytes(&stream).unwrap().remove(0);
    assert_eq!(receipt.event.ilk(), "rct");
    assert_eq!(read["/receipt"], 1);

    // Once it is older than the witness keeps, it is gone, and a reader that asks from the
    // start is moved past it.
    tokio::time::sleep(Duration::from_millis(4000)).await;
    let mut again = places(&["/receipt"]);
    let query = controller.reads(&own, &again);
    let stream = client
        .mailbox_stream(&at, &query, &mut again)
        .await
        .unwrap();
    assert!(stream.is_empty());
    assert_eq!(again["/receipt"], 1);

    // The store lost it too: opened again, the witness gives the next receipt the next
    // place, not the first one over again.
    witness.stop().await;
    let witness = run(Kind::Witness, &config(&dir, settings)).await.unwrap();
    let ixn = controller.interact(vec![]);
    client.post(&at, &ixn, None).await.unwrap();
    let mut read = places(&["/receipt"]);
    let query = controller.reads(&own, &read);
    let stream = client.mailbox_stream(&at, &query, &mut read).await.unwrap();
    assert_eq!(Message::parse_bytes(&stream).unwrap().len(), 1);
    assert_eq!(read["/receipt"], 2);
    witness.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_is_delivered_to_the_mailbox_at_the_recipients_witness() {
    let dir = scratch("delivered");
    let own = new_key(dir.join("witness.key")).unwrap();
    let port = free_port();
    let witness = run(
        Kind::Witness,
        &config(
            &dir,
            json!({
                "key": "witness.key",
                "http": format!("127.0.0.1:{port}"),
                "urls": [format!("http://127.0.0.1:{port}/")],
            }),
        ),
    )
    .await
    .unwrap();
    let (client, at) = (client(), url(&witness));
    let recipient = Controller::witnessed_by(1, &own);
    client.post(&at, &recipient.sent[0], None).await.unwrap();
    // The sender has no witness. The host holds its log, so it can check what it forwards.
    let mut sender = Controller::new(5, Controller::terms(5));
    client.post(&at, &sender.sent[0], None).await.unwrap();

    // The sender learns the recipient from its introduction at its witness: its log with the
    // witness's receipt, and the URL the witness signs for.
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let oobi = Oobi::parse(&format!("{at}oobi/{}/witness/{own}", recipient.pre)).unwrap();
    client
        .introduce(&oobi, &mut log, &mut endpoints)
        .await
        .unwrap();
    assert_eq!(
        mailbox::reach(&endpoints, &log, &recipient.pre).unwrap(),
        mailbox::Reach::OneOf(vec![own.clone()])
    );
    assert_eq!(
        mailbox::reach(&endpoints, &log, &sender.pre).unwrap(),
        mailbox::Reach::Unknown
    );

    // The message goes to the witness, wrapped, and the recipient reads it from its mailbox.
    let note = sender.interact(vec![json!({"d": recipient.prior})]);
    let took = client
        .deliver(
            &endpoints,
            &log,
            &sender.pre,
            &recipient.pre,
            "challenge",
            &note,
            |mut forward| {
                forward.endorsements.push(Endorsement {
                    pre: sender.pre.clone(),
                    at: None,
                    signatures: vec![signer(5).sign_indexed(&forward.event.raw, 0)],
                });
                forward
            },
        )
        .await
        .unwrap();
    assert_eq!(took, vec![own.clone()]);
    let mut read = places(&["/challenge"]);
    let query = recipient.reads(&own, &read);
    let stream = client.mailbox_stream(&at, &query, &mut read).await.unwrap();
    let arrived = Message::parse_bytes(&stream).unwrap().remove(0);
    assert_eq!(arrived.event.said(), note.event.said());
    assert_eq!(arrived.signatures.len(), 1);
    assert_eq!(read["/challenge"], 1);

    // No one is known for a recipient with no endpoint, mailbox or witness.
    let nowhere = client
        .deliver(
            &endpoints,
            &log,
            &recipient.pre,
            &sender.pre,
            "challenge",
            &note,
            |forward| forward,
        )
        .await;
    assert!(nowhere.unwrap_err().0.contains("no endpoint"));
    witness.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn watchers_that_compare_what_they_hold_report_a_controller_that_showed_two_logs() {
    // One controller, two versions of its second event: one shown to each watcher.
    let mut controller = Controller::new(1, Controller::terms(1));
    let inception = controller.sent[0].clone();
    let (pre, prior) = (controller.pre.clone(), controller.prior.clone());
    let a = controller.interact(vec![]);
    let b = {
        let ixn = interact(&pre, 1, &prior, vec![json!({"d": prior})]).unwrap();
        let signature = signer(1).sign_indexed(&ixn.raw, 0);
        Message::new(ixn, vec![signature])
    };

    // Each watcher is first shown its version, with no peer to ask, and stopped.
    let ports = [free_port(), free_port()];
    let dirs = [scratch("peer"), scratch("peer")];
    let client = client();
    let urls = ports.map(|port| format!("http://127.0.0.1:{port}/"));
    for (own, version) in [(0, &a), (1, &b)] {
        let settings = json!({"http": format!("127.0.0.1:{}", ports[own])});
        let alone = run(Kind::Watcher, &config(&dirs[own], settings))
            .await
            .unwrap();
        let mut stream = inception.encode_bytes().unwrap();
        stream.extend(version.encode_bytes().unwrap());
        client.publish(&urls[own], &stream).await.unwrap();
        assert!(client.duplicity(&urls[own], &pre).await.unwrap().is_empty());
        alone.stop().await;
    }

    // Opened again, each follows the identifier and names the other as its peer. The
    // introduction it is given leads nowhere: what it holds is what it was shown.
    let nowhere = format!("http://127.0.0.1:{}/oobi/{pre}", free_port());
    let mut watchers = Vec::new();
    for (own, peer) in [(0, 1), (1, 0)] {
        let settings = json!({
            "http": format!("127.0.0.1:{}", ports[own]),
            "watch": [nowhere.clone()],
            "peers": [urls[peer].clone()],
            "every": 0.2,
        });
        watchers.push(
            run(Kind::Watcher, &config(&dirs[own], settings))
                .await
                .unwrap(),
        );
    }

    // On a later round each fetches the other's copy, finds the version it was not shown,
    // and holds the pair as evidence, with the version it saw first as the one held.
    let mut judge = Log::new();
    judge.process(inception.clone()).unwrap();
    for (at, first) in [(&urls[0], &a), (&urls[1], &b)] {
        let mut evidence = Vec::new();
        for _ in 0..50 {
            evidence = client.duplicity(at, &pre).await.unwrap();
            if !evidence.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(evidence.len(), 1, "the watcher at {at} reports the fork");
        assert_eq!(evidence[0].held.event.said(), first.event.said());
        // Anyone who holds the inception checks the evidence without trusting the watcher.
        assert_eq!(
            watch::judge(&judge, &evidence[0]),
            Verdict::Duplicitous { sn: 1 }
        );
        // Each still gives the log it saw first.
        let held = client.log(at, &pre, Some(1)).await.unwrap();
        assert_eq!(held[0].event.said(), first.event.said());
    }
    // An identifier neither was shown twice has nothing against it.
    assert!(client
        .duplicity(&urls[0], "EUnknown")
        .await
        .unwrap()
        .is_empty());
    for watcher in watchers {
        watcher.stop().await;
    }
}

#[test]
fn a_configuration_sets_the_mailbox_limits_and_a_watchers_peers() {
    let parse = |text: &str| Config::parse(text, None);
    // With nothing said, a message is kept thirty days and a recipient ten megabytes.
    let plain = parse(r#"{"store": "s", "http": "h"}"#).unwrap();
    assert_eq!(plain.mailbox_age, Some(Duration::from_secs(30 * 86_400)));
    assert_eq!(plain.mailbox_bytes, Some(10 * 1_048_576));
    assert!(plain.peers.is_empty());
    // With nothing said, ten thousand logs are kept in memory; 0 keeps them all.
    assert_eq!(plain.cache, Some(10_000));
    let all = parse(r#"{"store": "s", "http": "h", "cache": 0}"#).unwrap();
    assert_eq!(all.cache, None);
    let some = parse(r#"{"store": "s", "http": "h", "cache": 50}"#).unwrap();
    assert_eq!(some.cache, Some(50));
    assert!(parse(r#"{"store": "s", "http": "h", "cache": "all"}"#).is_err());

    let set = parse(
        r#"{"store": "s", "http": "h", "peers": ["https://watcher.example/"],
            "mailbox": {"days": 0.5, "megabytes": 2}}"#,
    )
    .unwrap();
    assert_eq!(set.mailbox_age, Some(Duration::from_secs(43_200)));
    assert_eq!(set.mailbox_bytes, Some(2 * 1_048_576));
    assert_eq!(set.peers, vec!["https://watcher.example/".to_string()]);

    // A limit of 0 is no limit, and one limit set leaves the other at its default.
    let off = parse(r#"{"store": "s", "http": "h", "mailbox": {"days": 0}}"#).unwrap();
    assert_eq!(off.mailbox_age, None);
    assert_eq!(off.mailbox_bytes, Some(10 * 1_048_576));

    for (text, words) in [
        (
            r#"{"store": "s", "http": "h", "mailbox": {"days": -1}}"#,
            "'mailbox.days'",
        ),
        (
            r#"{"store": "s", "http": "h", "mailbox": {"megabytes": "ten"}}"#,
            "'mailbox.megabytes'",
        ),
        (
            r#"{"store": "s", "http": "h", "mailbox": {"hours": 1}}"#,
            "'mailbox.hours' is not a setting",
        ),
        (r#"{"store": "s", "http": "h", "mailbox": 30}"#, "'mailbox'"),
        (r#"{"store": "s", "http": "h", "peers": "one"}"#, "'peers'"),
    ] {
        let refused = parse(text).err().unwrap();
        assert!(refused.0.contains(words), "{text}: {refused}");
    }
}
