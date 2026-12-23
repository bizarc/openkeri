//! Test plan section 4, adversarial protocol scenarios, against the services:
//! 4.1 duplicity shown to two witness services and a watcher service, and 4.2
//! replay of events, receipts and replies to their HTTP endpoints. Each
//! service is started from a configuration as the binary starts it, and each
//! is stopped and started again on its store partway through, to show that
//! a restart forgets nothing an attack could use. The library's side of each
//! scenario is in `tests/attacks_kel.rs` of the core crate.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use openkeri::endpoint::Endpoints;
use openkeri::event::{incept, interact, Event, Format, Inception, Message};
use openkeri::http::{self, Request, Response};
use openkeri::kel::Source;
use openkeri::keys::{key_digest, Signer};
use openkeri::registrar::{self, Registered};
use openkeri::routed::Heading;
use openkeri::seal::Seal;
use openkeri::store::{Memory, Stored};
use openkeri_net::{open_registrar, open_registrar_through, Client};
use openkeri_serve::{new_key, run, Config, Kind, Running};
use serde_json::{json, Value};

const T0: &str = "2026-12-06T10:00:00.000000+00:00";
const T1: &str = "2026-12-06T10:00:01.000000+00:00";
const T2: &str = "2026-12-06T10:00:02.000000+00:00";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// A directory of its own for one test, under the system's temporary directory.
fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "openkeri-attacks-{}-{}-{name}",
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

fn client() -> Client {
    Client::new().timeout(Duration::from_secs(5))
}

/// A service of one kind, with its directory and port, that can be stopped and started again
/// on the same store.
struct Service {
    kind: Kind,
    dir: PathBuf,
    settings: Value,
    running: Option<Running>,
}

impl Service {
    async fn start(kind: Kind, name: &str, keyed: bool) -> (Self, Option<String>) {
        let dir = scratch(name);
        let key = keyed.then(|| new_key(dir.join("service.key")).unwrap());
        let port = free_port();
        let mut settings = json!({
            "store": "state.redb",
            "http": format!("127.0.0.1:{port}"),
            "urls": [format!("http://127.0.0.1:{port}/")],
        });
        if keyed {
            settings["key"] = json!("service.key");
        }
        let mut service = Self {
            kind,
            dir,
            settings,
            running: None,
        };
        service.restart().await;
        (service, key)
    }

    fn config(&self) -> Config {
        Config::parse(&self.settings.to_string(), Some(Path::new(&self.dir))).unwrap()
    }

    async fn restart(&mut self) {
        if let Some(running) = self.running.take() {
            running.stop().await;
        }
        self.running = Some(run(self.kind, &self.config()).await.unwrap());
    }

    fn url(&self) -> String {
        format!("http://{}/", self.running.as_ref().unwrap().http)
    }

    async fn stop(mut self) {
        if let Some(running) = self.running.take() {
            running.stop().await;
        }
    }
}

async fn send(at: &str, request: &Request) -> Response {
    client().send(at, request).await.unwrap()
}

/// Posts a key event to a witness's `/receipts`, as keripy's controller does.
async fn to_receipts(at: &str, message: &Message) -> Response {
    send(at, &http::post(message, None, "/receipts").unwrap()).await
}

fn receipt_in(response: &Response) -> Message {
    assert_eq!(response.status, 200, "{}", response.reason());
    Message::parse_bytes(&response.body).unwrap().remove(0)
}

fn signed(event: &Event, n: u8) -> Message {
    Message::new(event.clone(), vec![signer(n).sign_indexed(&event.raw, 0)])
}

/// The digests of the events an endpoint gives for an identifier's log, in order.
async fn served(at: &str, pre: &str) -> Vec<String> {
    client()
        .log(at, pre, None)
        .await
        .unwrap()
        .iter()
        .map(|m| m.event.said().to_string())
        .collect()
}

fn stream(messages: &[&Message]) -> Vec<u8> {
    messages
        .iter()
        .flat_map(|m| m.encode_bytes().unwrap())
        .collect()
}

// ---- 4.1 duplicity ----

#[tokio::test(flavor = "multi_thread")]
async fn duplicity_two_witness_services_receipt_one_version_each_and_a_watcher_keeps_the_fork() {
    let (mut w0, key0) = Service::start(Kind::Witness, "w0", true).await;
    let (w1, key1) = Service::start(Kind::Witness, "w1", true).await;
    let (at0, at1) = (w0.url(), w1.url());
    // A controller with the two witnesses and a tally of one.
    let icp = incept(&Inception {
        witnesses: vec![key0.unwrap(), key1.unwrap()],
        witness_threshold: 1,
        ..Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        )
    })
    .unwrap();
    let pre = icp.pre().to_string();
    let mut inception = signed(&icp, 1);
    for at in [&at0, &at1] {
        let receipt = receipt_in(&to_receipts(at, &inception).await);
        inception
            .witness_signatures
            .extend(receipt.witness_signatures);
    }
    let a = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let b = interact(&pre, 1, icp.said(), vec![json!({ "d": icp.said() })]).unwrap();

    // Step 1: `a` to witness 0 and `b` to witness 1. Each receipts what it saw first.
    let a_by_0 = receipt_in(&to_receipts(&at0, &signed(&a, 1)).await);
    let b_by_1 = receipt_in(&to_receipts(&at1, &signed(&b, 1)).await);
    assert_eq!(a_by_0.event.said(), a.said());
    assert_eq!(b_by_1.event.said(), b.said());

    // Step 2: each is shown the other version, at `/receipts` and at `/`. Neither signs it.
    for (at, other) in [(&at0, &b), (&at1, &a)] {
        assert_eq!(to_receipts(at, &signed(other, 1)).await.status, 409);
        let posted = client().post(at, &signed(other, 1), None).await.unwrap();
        assert!(posted.body.is_empty(), "{}", posted.status);
    }

    // Step 3: each is given the other's receipt. A receipt of another version is refused.
    for (at, other) in [(&at0, &b_by_1), (&at1, &a_by_0)] {
        assert_eq!(client().post(at, other, None).await.unwrap().status, 409);
    }

    // Each serves the version it saw first, with its own receipt only.
    for (at, first) in [(&at0, &a), (&at1, &b)] {
        assert_eq!(served(at, &pre).await, [icp.said(), first.said()]);
        let held = client().receipts(at, &pre, 1).await.unwrap().unwrap();
        assert_eq!(held.event.said(), first.said());
        assert_eq!(held.witness_signatures.len(), 1);
    }

    // Step 4: a watcher is given the log with `a`, then `b`. It keeps `a`, holds `b` as
    // evidence, and reports the fork to whoever asks.
    let (mut watcher, _) = Service::start(Kind::Watcher, "watcher", false).await;
    let mut shown_a = signed(&a, 1);
    shown_a.witness_signatures = a_by_0.witness_signatures.clone();
    let mut shown_b = signed(&b, 1);
    shown_b.witness_signatures = b_by_1.witness_signatures.clone();
    let watching = watcher.url();
    client()
        .publish(&watching, &stream(&[&inception, &shown_a]))
        .await
        .unwrap();
    assert!(client()
        .duplicity(&watching, &pre)
        .await
        .unwrap()
        .is_empty());
    client()
        .publish(&watching, &stream(&[&shown_b]))
        .await
        .unwrap();
    let reported = |at: String| {
        let pre = pre.clone();
        async move { client().duplicity(&at, &pre).await.unwrap() }
    };
    let evidence = reported(watching.clone()).await;
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].held.event.said(), a.said());
    assert_eq!(evidence[0].other.event.said(), b.said());
    assert_eq!(served(&watching, &pre).await, [icp.said(), a.said()]);

    // Step 5: the watcher and witness 0 are stopped and started again on their stores. The
    // evidence stays, each serves the version first seen, and witness 0 still refuses `b`.
    watcher.restart().await;
    w0.restart().await;
    let (watching, at0) = (watcher.url(), w0.url());
    let evidence = reported(watching.clone()).await;
    assert_eq!(evidence.len(), 1);
    assert_eq!(evidence[0].other.event.said(), b.said());
    assert_eq!(served(&watching, &pre).await, [icp.said(), a.said()]);
    assert_eq!(served(&at0, &pre).await, [icp.said(), a.said()]);
    assert_eq!(to_receipts(&at0, &signed(&b, 1)).await.status, 409);
    // The fork shown again is recorded once.
    client()
        .publish(&watching, &stream(&[&shown_b]))
        .await
        .unwrap();
    assert_eq!(reported(watching).await.len(), 1);

    watcher.stop().await;
    w0.stop().await;
    w1.stop().await;
}

#[test]
fn duplicity_a_registrar_that_took_events_before_its_ledger_opens_again_from_its_store() {
    // A ledger registrar backer, opened from its store as a service opens it.
    let own = Signer::from_seed(&[150; 32], false).public_key();
    let open = |store: Memory| Stored::open(store, |s| open_registrar(&own, s));
    let mut stored = open(Memory::new()).unwrap();
    let metadata = registrar::describe(vec![("url", json!("https://registrar.example/"))]).unwrap();
    let block = metadata["d"].as_str().unwrap();
    let icp = incept(&Inception {
        data: vec![Seal::backer(&own, block).unwrap().to_json()],
        witnesses: vec![own.clone()],
        witness_threshold: 1,
        config: vec!["RB".into()],
        ..Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        )
    })
    .unwrap();
    let pre = icp.pre().to_string();
    let a = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let b = interact(&pre, 1, icp.said(), vec![json!({ "d": icp.said() })]).unwrap();
    let mut register = |event: &Event| {
        stored
            .update(|r| r.register(signed(event, 1), Source::Local))
            .unwrap()
            .unwrap()
    };
    // It takes the controller's events, and owes its ledger an entry for each; it has written
    // none yet. A second version of the interaction is discarded and kept as a fork.
    assert!(matches!(register(&icp), Registered::Anchor(_)));
    assert!(matches!(register(&a), Registered::Anchor(_)));
    assert_eq!(register(&b), Registered::Discarded);

    // Stopped before it wrote its ledger, it opens again with the same log and fork, and
    // still takes the events it backs from a local source only.
    let (_, store) = stored.into_parts();
    let mut stored = open(store).unwrap();
    let kel = stored.log.kel(&pre).unwrap();
    assert_eq!(kel.event_at(1).unwrap().unwrap().said(), a.said());
    assert_eq!(kel.forks().unwrap()[0].event.said(), b.said());
    let c = interact(&pre, 2, a.said(), vec![]).unwrap();
    let remote = stored
        .update(|r| r.register(signed(&c, 1), Source::Remote))
        .unwrap()
        .unwrap();
    assert!(matches!(remote, Registered::Waits(_)), "{remote:?}");
    let (_, store) = stored.into_parts();
    let through = open_registrar_through(&own, &store, 1).unwrap();
    assert_eq!(through.log.kel(&pre).unwrap().forks().unwrap().len(), 1);
}

// ---- 4.2 replay ----

/// The URLs in the location replies an endpoint gives in its introduction of `pre`.
async fn introduced_urls(at: &str, pre: &str) -> Vec<String> {
    let answer = send(at, &Request::get(&format!("/oobi/{pre}"))).await;
    assert_eq!(answer.status, 200, "{}", answer.reason());
    Message::parse_bytes(&answer.body)
        .unwrap()
        .iter()
        .filter(|m| m.event.ilk() == "rpy" && m.event.ked["a"]["eid"] == pre)
        .map(|m| m.event.ked["a"]["url"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn replay_events_receipts_and_replies_sent_again_to_the_services_change_nothing() {
    let (mut witness, own) = Service::start(Kind::Witness, "replayed", true).await;
    let at = witness.url();
    let icp = incept(&Inception {
        witnesses: vec![own.unwrap()],
        witness_threshold: 1,
        ..Inception::single(
            &signer(1).public_key(),
            &key_digest(&signer(2).public_key()),
        )
    })
    .unwrap();
    let pre = icp.pre().to_string();
    let ixn = interact(&pre, 1, icp.said(), vec![]).unwrap();
    let (first, second) = (signed(&icp, 1), signed(&ixn, 1));
    let receipts = [
        receipt_in(&to_receipts(&at, &first).await),
        receipt_in(&to_receipts(&at, &second).await),
    ];
    let log_before = client().log(&at, &pre, None).await.unwrap();

    // Step 1: each event again, in order and out of order, at `/receipts` and at `/`. The
    // witness gives the receipt it gave before and changes nothing.
    for (message, receipt) in [(&first, &receipts[0]), (&second, &receipts[1])]
        .into_iter()
        .chain([(&second, &receipts[1]), (&first, &receipts[0])])
    {
        assert_eq!(&receipt_in(&to_receipts(&at, message).await), receipt);
        assert!(client().post(&at, message, None).await.unwrap().status < 300);
    }
    // Step 2: its own receipts again, as receipt messages.
    for receipt in receipts.iter().rev() {
        assert!(client().post(&at, receipt, None).await.unwrap().status < 300);
    }
    assert_eq!(client().log(&at, &pre, None).await.unwrap(), log_before);

    // Step 3: the controller's location replies: the newest, then older ones and the same one
    // again. The witness keeps the newest.
    let location = |dt: &str, url: &str| {
        let reply = Endpoints::location_reply(
            Heading {
                sender: &pre,
                dt,
                route: "",
            },
            &pre,
            "http",
            url,
            Format::V1,
        )
        .unwrap();
        let mut message = Message::new(reply.clone(), vec![]);
        message.endorse(
            pre.clone(),
            Some((0, icp.said().to_string())),
            vec![signer(1).sign_indexed(&reply.raw, 0)],
        );
        message
    };
    let newest = location(T1, "http://b.example/");
    assert!(client().post(&at, &newest, None).await.unwrap().status < 300);
    assert_eq!(introduced_urls(&at, &pre).await, ["http://b.example/"]);
    for replayed in [
        location(T0, "http://a.example/"),
        newest.clone(),
        location(T1, "http://other.example/"),
    ] {
        client().post(&at, &replayed, None).await.unwrap();
        assert_eq!(introduced_urls(&at, &pre).await, ["http://b.example/"]);
    }

    // Step 4: the witness is stopped and started again on its store. The older reply is still
    // older, and the events are still duplicates.
    witness.restart().await;
    let at = witness.url();
    client()
        .post(&at, &location(T0, "http://a.example/"), None)
        .await
        .unwrap();
    assert_eq!(introduced_urls(&at, &pre).await, ["http://b.example/"]);
    assert_eq!(&receipt_in(&to_receipts(&at, &second).await), &receipts[1]);
    assert_eq!(client().log(&at, &pre, None).await.unwrap(), log_before);
    // A later reply is still taken.
    client()
        .post(&at, &location(T2, "http://c.example/"), None)
        .await
        .unwrap();
    assert_eq!(introduced_urls(&at, &pre).await, ["http://c.example/"]);

    // Step 5: a watcher given the log twice, then its events newest first, holds it once.
    let (watcher, _) = Service::start(Kind::Watcher, "replay-watcher", false).await;
    let watching = watcher.url();
    let whole = client().log(&at, &pre, None).await.unwrap();
    let refs: Vec<&Message> = whole.iter().collect();
    for _ in 0..2 {
        client().publish(&watching, &stream(&refs)).await.unwrap();
    }
    let reversed: Vec<&Message> = whole.iter().rev().collect();
    client()
        .publish(&watching, &stream(&reversed))
        .await
        .unwrap();
    assert_eq!(served(&watching, &pre).await, [icp.said(), ixn.said()]);
    assert!(client()
        .duplicity(&watching, &pre)
        .await
        .unwrap()
        .is_empty());

    watcher.stop().await;
    witness.stop().await;
}
