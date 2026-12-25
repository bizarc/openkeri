//! Roadmap row K14: the services, each started from a configuration as the
//! binary starts it, and reached over loopback sockets.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{
    incept, interact, rotate, Endorsement, Event, Format, Inception, Message, Rotation,
};
use openkeri::http::{self, Introduced, Request};
use openkeri::kel::{Escrow, Log, Outcome};
use openkeri::keys::{key_digest, Signer};
use openkeri::ledger::{self, Entry, Found, Ledger, Read};
use openkeri::mailbox;
use openkeri::merkle;
use openkeri::registrar;
use openkeri::registry;
use openkeri::said::Kind as Serialization;
use openkeri::seal::Seal;
use openkeri::tel;
use openkeri::threshold::Threshold;
use openkeri_net::{Client, LEDGER_SIGNATURE};
use openkeri_serve::{new_key, read_key, run, Config, FileLedger, Kind, Running, Source};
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

#[tokio::test(flavor = "multi_thread")]
async fn a_witness_runs_from_its_configuration_keeps_a_mailbox_and_opens_again() {
    let dir = scratch("witness");
    let own = new_key(dir.join("witness.key")).unwrap();
    assert_eq!(read_key(dir.join("witness.key")).unwrap().public_key(), own);
    // A key file is never written over.
    assert!(new_key(dir.join("witness.key")).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join("witness.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let (port, tcp) = (free_port(), free_port());
    let settings = json!({
        "key": "witness.key",
        "http": format!("127.0.0.1:{port}"),
        "tcp": format!("127.0.0.1:{tcp}"),
        "urls": [format!("http://127.0.0.1:{port}/"), format!("tcp://127.0.0.1:{tcp}/")],
        "hold": 3,
    });
    let running = run(Kind::Witness, &config(&dir, settings.clone()))
        .await
        .unwrap();
    assert_eq!(running.identifier.as_deref(), Some(own.as_str()));
    assert_eq!(running.tcp.unwrap().port(), tcp);
    let (client, at) = (client(), url(&running));

    // The witness introduces itself with the URLs it was configured with, signed.
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let oobi = Oobi::parse(&format!("{at}oobi/{own}/controller")).unwrap();
    let Introduced::Endpoints(found) = client
        .introduce(&oobi, &mut log, &mut endpoints)
        .await
        .unwrap()
    else {
        panic!("the witness's introduction gives its endpoints");
    };
    assert!(found.iter().any(|e| e.scheme == "http" && e.url == at));
    assert!(endpoints
        .locations(&own)
        .unwrap()
        .iter()
        .any(|e| e.scheme == "tcp"));

    // A controller posts its inception as keripy does, and reads the receipt from its mailbox.
    let mut controller = Controller::witnessed_by(1, &own);
    assert_eq!(
        client
            .post(&at, &controller.sent[0], None)
            .await
            .unwrap()
            .status,
        204
    );
    let mut places: BTreeMap<String, u64> = [("/receipt".to_string(), 0)].into();
    let quiet = Duration::from_millis(300);
    let query = controller.reads(&own, &places);
    let deliveries = client.mailbox(&at, &query, quiet).await.unwrap();
    assert_eq!(deliveries.len(), 1);
    mailbox::read(&mut places, &deliveries);
    assert_eq!(places["/receipt"], 1);
    let receipt = Message::parse_bytes(&deliveries[0].message)
        .unwrap()
        .remove(0);
    assert_eq!(receipt.event.said(), controller.sent[0].event.said());

    // The connection stays open: a receipt made after the query was answered arrives on it.
    let waiting = {
        let (client, at, query) = (client.clone(), at.clone(), controller.reads(&own, &places));
        tokio::spawn(async move { client.mailbox(&at, &query, quiet).await })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    let ixn = controller.interact(vec![]);
    assert_eq!(client.post(&at, &ixn, None).await.unwrap().status, 204);
    let later = waiting.await.unwrap().unwrap();
    assert_eq!(later.len(), 1);
    assert_eq!(later[0].place, 1);
    mailbox::read(&mut places, &later);

    // A mailbox with nothing new is held open for the time configured, then ends empty.
    let started = std::time::Instant::now();
    let none = client
        .mailbox(&at, &controller.reads(&own, &places), quiet)
        .await
        .unwrap();
    assert!(none.is_empty());
    assert!(
        started.elapsed() >= Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );

    // The key state it holds, asked for as of a keripy witness: read from the mailbox.
    let mut log = Log::new();
    let notice = client
        .key_state_by_mailbox(
            &at,
            &controller.pre,
            &own,
            &controller.pre,
            &log,
            &mut places,
            quiet,
            |e| controller.sign(e),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (notice.pre.as_str(), notice.sn),
        (controller.pre.as_str(), 1)
    );
    assert_eq!(places["/reply"], 1);

    // Over TCP the receipt comes back on the connection.
    let ixn = controller.interact(vec![]);
    let back = openkeri_net::tcp::exchange(
        &format!("tcp://127.0.0.1:{tcp}"),
        &ixn.encode_bytes().unwrap(),
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    assert_eq!(Message::parse_bytes(&back).unwrap()[0].event.ilk(), "rct");

    // Stopped and started again on the same store: the log, the receipts and the mailbox are
    // as they were, and this time the witness serves a list that leaves this controller out.
    running.stop().await;
    let mut listed = settings.clone();
    listed["serves"] = json!(["EAnotherIdentifier"]);
    let running = run(Kind::Witness, &config(&dir, listed)).await.unwrap();
    assert_eq!(running.identifier.as_deref(), Some(own.as_str()));
    let held = client.log(&at, &controller.pre, None).await.unwrap();
    assert_eq!(held.len(), 3);
    for message in held {
        log.process(message).unwrap();
    }
    assert!(openkeri::witness::agreed(&log, &controller.pre, 2, None).unwrap());
    let all: BTreeMap<String, u64> = [("/receipt".to_string(), 0)].into();
    let again = client
        .mailbox(&at, &controller.reads(&own, &all), quiet)
        .await
        .unwrap();
    assert_eq!(again.len(), 3);
    let ixn = controller.interact(vec![]);
    let refused = client
        .send(&at, &http::post(&ixn, None, "/receipts").unwrap())
        .await
        .unwrap();
    assert_eq!(refused.status, 403);
    running.stop().await;

    // A witness with no key in its configuration does not start.
    let keyless = run(Kind::Witness, &config(&scratch("keyless"), json!({}))).await;
    assert!(keyless.err().unwrap().0.contains("needs 'key'"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_watcher_follows_an_identifier_through_its_witness() {
    let dir = scratch("watched");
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
    let mut controller = Controller::witnessed_by(1, &own);
    client.post(&at, &controller.sent[0], None).await.unwrap();

    // The watcher is given the identifier's introduction at its witness, and fetches on a
    // short round.
    let dir = scratch("watcher");
    new_key(dir.join("watcher.key")).unwrap();
    let watcher = run(
        Kind::Watcher,
        &config(
            &dir,
            json!({
                "key": "watcher.key",
                "watch": [format!("{at}oobi/{}/witness/{own}", controller.pre)],
                "every": 0.2,
            }),
        ),
    )
    .await
    .unwrap();
    assert!(watcher.identifier.is_some());
    let watching = url(&watcher);
    let watched = controller.pre.clone();
    let holds = |sn: u128| {
        let (client, watching, pre) = (client.clone(), watching.clone(), watched.clone());
        async move {
            for _ in 0..50 {
                let held = client.log(&watching, &pre, Some(sn)).await;
                if held.is_ok_and(|held| !held.is_empty()) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            false
        }
    };
    assert!(holds(0).await, "the watcher holds the inception");

    // A later event reaches the watcher on a later round, with the witness's receipt.
    let ixn = controller.interact(vec![]);
    client.post(&at, &ixn, None).await.unwrap();
    assert!(holds(1).await, "the watcher holds the interaction");
    let mut log = Log::new();
    for message in client.log(&watching, &controller.pre, None).await.unwrap() {
        log.process(message).unwrap();
    }
    assert!(openkeri::witness::agreed(&log, &controller.pre, 1, None).unwrap());

    // It signs the key state it gives.
    let asker = Signer::from_seed(&[77; 32], false);
    let notice = client
        .key_state(
            &watching,
            &controller.pre,
            watcher.identifier.as_ref().unwrap(),
            &log,
            |query| {
                let mut message = Message::new(query.clone(), vec![]);
                message
                    .receipts
                    .push((asker.public_key(), asker.sign(&query.raw)));
                message
            },
        )
        .await
        .unwrap();
    assert_eq!(notice.sn, 1);
    watcher.stop().await;
    witness.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_observer_keeps_a_copy_of_the_registries_a_registrar_publishes() {
    let registrar = run(Kind::Registrar, &config(&scratch("registrar"), json!({})))
        .await
        .unwrap();
    let (client, at) = (client(), url(&registrar));
    assert!(registrar.identifier.is_none());

    // The issuer hands its registrar its log and a registry with one credential issued.
    let mut issuer = Controller::new(1, Controller::terms(1));
    let credential = "EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B";
    let vcp =
        tel::registry_incept(&issuer.pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U").unwrap();
    let registry = vcp.pre().to_string();
    let publish = |issuer: &mut Controller, event: Event| {
        let seal =
            json!({"i": event.pre(), "s": format!("{:x}", event.sn().unwrap()), "d": event.said()});
        issuer.interact(vec![seal]);
        let mut message = Message::new(event, vec![]);
        message.seal_source = Some((issuer.sn, issuer.prior.clone()));
        message
    };
    let vcp = publish(&mut issuer, vcp);
    let iss = publish(&mut issuer, tel::issue(credential, &registry, NOW).unwrap());
    for message in issuer.sent.iter().chain([&vcp, &iss]) {
        assert_eq!(client.post(&at, message, None).await.unwrap().status, 204);
    }
    let asks = Request::get(&format!("/query?typ=tel&reg={registry}&vcid={credential}"));
    let published = client.send(&at, &asks).await.unwrap();
    assert_eq!(published.status, 200);

    // The observer follows the registrar and comes to hold the same, which it serves.
    let dir = scratch("observer");
    let follow = Source {
        url: at.clone(),
        issuers: vec![issuer.pre.clone()],
        registries: vec![registry.clone()],
        specification: vec![],
    };
    let mut settings = config(&dir, json!({"every": 0.2}));
    settings.follow = vec![follow];
    let observer = run(Kind::Observer, &settings).await.unwrap();
    let observing = url(&observer);
    let mut copied = None;
    for _ in 0..50 {
        let answer = client.send(&observing, &asks).await.unwrap();
        if answer.status == 200 {
            copied = Some(answer.body);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(copied.as_ref(), Some(&published.body));

    // A revocation at the registrar reaches the observer on a later round.
    let rev = publish(
        &mut issuer,
        tel::revoke(credential, &registry, iss.event.said(), NOW).unwrap(),
    );
    client
        .post(&at, issuer.sent.last().unwrap(), None)
        .await
        .unwrap();
    assert_eq!(client.post(&at, &rev, None).await.unwrap().status, 204);
    let mut events = 0;
    for _ in 0..50 {
        let answer = client.send(&observing, &asks).await.unwrap();
        events = Message::parse_bytes(&answer.body).unwrap().len();
        if events == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(events, 3);

    // The observer opens again from its store with what it copied.
    observer.stop().await;
    registrar.stop().await;
    settings.follow.clear();
    let observer = run(Kind::Observer, &settings).await.unwrap();
    let answer = client.send(&url(&observer), &asks).await.unwrap();
    assert_eq!(Message::parse_bytes(&answer.body).unwrap().len(), 3);
    observer.stop().await;
}

/// What stands in front of a registrar in a test: it passes each request on, and keeps the
/// path and query of each.
struct Recorded {
    inner: std::sync::Arc<dyn openkeri_net::Handler>,
    asked: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
}

impl openkeri_net::Handler for Recorded {
    fn request(&self, request: Request) -> openkeri::http::Response {
        self.asked.lock().unwrap().push(request.path.clone());
        self.inner.request(request)
    }

    fn stream(&self, bytes: &[u8]) -> Vec<u8> {
        self.inner.stream(bytes)
    }

    fn follow(
        &self,
        request: &Request,
        first: &openkeri::http::Response,
    ) -> Option<openkeri_net::Follow> {
        self.inner.follow(request, first)
    }
}

/// Test plan 5.1: an observer that fetched a registry whole every round did work that grew
/// with everything the registrar held, under its lock, and its readers waited longer each
/// round. After its first round it asks for the issuer's log from the last event it holds,
/// and for the credentials the new anchors name.
#[tokio::test(flavor = "multi_thread")]
async fn an_observer_asks_a_registrar_for_what_is_new_after_its_first_round() {
    let registrar = run(Kind::Registrar, &config(&scratch("asked"), json!({})))
        .await
        .unwrap();
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = format!("http://{}/", listener.local_addr().unwrap());
    let recorded = Recorded {
        inner: registrar.handler.clone(),
        asked: asked.clone(),
    };
    tokio::spawn(openkeri_net::serve(
        listener,
        std::sync::Arc::new(recorded),
        None,
    ));
    let (client, at) = (client(), url(&registrar));

    let mut issuer = Controller::new(1, Controller::terms(1));
    let vcp =
        tel::registry_incept(&issuer.pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U").unwrap();
    let registry = vcp.pre().to_string();
    let publish = |issuer: &mut Controller, event: Event| {
        let seal =
            json!({"i": event.pre(), "s": format!("{:x}", event.sn().unwrap()), "d": event.said()});
        issuer.interact(vec![seal]);
        let mut message = Message::new(event, vec![]);
        message.seal_source = Some((issuer.sn, issuer.prior.clone()));
        message
    };
    let credentials: Vec<String> = (0..3)
        .map(|n| openkeri::cesr::digest(format!("credential {n}").as_bytes()))
        .collect();
    let mut sent = 0;
    let mut tel_events = vec![publish(&mut issuer, vcp)];
    for credential in &credentials[..2] {
        tel_events.push(publish(
            &mut issuer,
            tel::issue(credential, &registry, NOW).unwrap(),
        ));
    }
    for message in issuer.sent[sent..].iter().chain(&tel_events) {
        assert_eq!(client.post(&at, message, None).await.unwrap().status, 204);
    }
    sent = issuer.sent.len();

    let mut settings = config(&scratch("asking"), json!({"every": 0.5}));
    settings.follow = vec![Source {
        url: front.clone(),
        issuers: vec![issuer.pre.clone()],
        registries: vec![registry.clone()],
        specification: vec![],
    }];
    let observer = run(Kind::Observer, &settings).await.unwrap();
    let observing = url(&observer);
    let last = |credential: &str| {
        let (client, observing, registry) = (client.clone(), observing.clone(), registry.clone());
        let credential = credential.to_string();
        async move {
            let asks = Request::get(&format!("/query?typ=tel&reg={registry}&vcid={credential}"));
            let answer = client.send(&observing, &asks).await.unwrap();
            Message::parse_bytes(&answer.body)
                .unwrap_or_default()
                .last()
                .map(|m| m.event.ilk().to_string())
        }
    };
    let held = |credential: String, ilk: &'static str| async move {
        for _ in 0..100 {
            if last(&credential).await.as_deref() == Some(ilk) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        false
    };
    assert!(held(credentials[1].clone(), "iss").await);
    tokio::time::sleep(Duration::from_millis(700)).await;
    asked.lock().unwrap().clear();

    // A third credential, and the first revoked.
    let iss = tel_events[1].event.said().to_string();
    let more = [
        publish(
            &mut issuer,
            tel::issue(&credentials[2], &registry, NOW).unwrap(),
        ),
        publish(
            &mut issuer,
            tel::revoke(&credentials[0], &registry, &iss, NOW).unwrap(),
        ),
    ];
    for message in issuer.sent[sent..].iter().chain(&more) {
        assert_eq!(client.post(&at, message, None).await.unwrap().status, 204);
    }
    assert!(held(credentials[2].clone(), "iss").await);
    assert!(held(credentials[0].clone(), "rev").await);
    tokio::time::sleep(Duration::from_millis(300)).await;

    let paths = asked.lock().unwrap().clone();
    assert!(!paths.is_empty());
    for path in &paths {
        if path.contains("typ=kel") {
            assert!(
                path.contains("&fn="),
                "the whole log was asked for again: {path}"
            );
        }
        if path.contains("typ=tel") {
            assert!(
                path.contains("&vcid="),
                "the whole registry was asked for again: {path}"
            );
        }
    }
    for credential in [&credentials[2], &credentials[0]] {
        assert!(
            paths
                .iter()
                .any(|p| p.contains(&format!("vcid={credential}"))),
            "{paths:?}"
        );
    }
    // What it holds is the registrar's, as when it fetched everything.
    let whole = Request::get(&format!("/query?typ=tel&reg={registry}"));
    assert_eq!(
        client.send(&observing, &whole).await.unwrap().body,
        client.send(&at, &whole).await.unwrap().body
    );
    observer.stop().await;
    registrar.stop().await;
}

/// A registrar that does not know how to give a part of a registry, and gives it whole.
struct Unparted(Recorded);

impl openkeri_net::Handler for Unparted {
    fn request(&self, mut request: Request) -> openkeri::http::Response {
        if let Some(at) = request.path.find("&limit=") {
            request.path.truncate(at);
        }
        self.0.request(request)
    }

    fn stream(&self, bytes: &[u8]) -> Vec<u8> {
        self.0.stream(bytes)
    }
}

/// The load run of 25 December 2026: every tenth minute an observer fetched its registries
/// whole, each in one answer, and the memory of both services grew with the registry. It asks
/// for 250 credentials at a time, and ends with the same registry, also where the registrar
/// does not know the question.
#[tokio::test(flavor = "multi_thread")]
async fn an_observer_fetches_a_large_registry_in_parts() {
    // A part and some more; a whole number of parts; and as many as a part, from a registrar
    // that gives everything each time.
    for (name, count, parts, knows) in [
        ("parts", 620, 3, true),
        ("whole-parts", 500, 3, true),
        ("unparted", 620, 1, false),
        ("unparted-equal", 250, 2, false),
    ] {
        let registrar = run(Kind::Registrar, &config(&scratch(name), json!({})))
            .await
            .unwrap();
        let mut issuer = Controller::new(1, Controller::terms(1));
        let vcp = tel::registry_incept(&issuer.pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U")
            .unwrap();
        let registry = vcp.pre().to_string();
        let issued = (0..count).map(|n| {
            let credential = openkeri::cesr::digest(format!("credential {n}").as_bytes());
            tel::issue(&credential, &registry, NOW).unwrap()
        });
        let events: Vec<Event> = std::iter::once(vcp).chain(issued).collect();
        let mut messages = Vec::new();
        for some in events.chunks(50) {
            let seals = some.iter().map(
                |e| json!({"i": e.pre(), "s": format!("{:x}", e.sn().unwrap()), "d": e.said()}),
            );
            issuer.interact(seals.collect());
            for event in some {
                let mut message = Message::new(event.clone(), vec![]);
                message.seal_source = Some((issuer.sn, issuer.prior.clone()));
                messages.push(message);
            }
        }
        let sent: Vec<&Message> = issuer.sent.iter().chain(&messages).collect();
        for some in sent.chunks(100) {
            let mut stream = Vec::new();
            for message in some {
                stream.extend(message.encode_bytes().unwrap());
            }
            let answer = registrar.handler.request(openkeri::http::put(&stream, "/"));
            assert_eq!(answer.status, 204);
        }

        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front = format!("http://{}/", listener.local_addr().unwrap());
        let recorded = Recorded {
            inner: registrar.handler.clone(),
            asked: asked.clone(),
        };
        let handler: std::sync::Arc<dyn openkeri_net::Handler> = match knows {
            true => std::sync::Arc::new(recorded),
            false => std::sync::Arc::new(Unparted(recorded)),
        };
        tokio::spawn(openkeri_net::serve(listener, handler, None));
        let mut settings = config(&scratch(&format!("{name}-observer")), json!({"every": 0.2}));
        settings.follow = vec![Source {
            url: front,
            issuers: vec![issuer.pre.clone()],
            registries: vec![registry.clone()],
            specification: vec![],
        }];
        let observer = run(Kind::Observer, &settings).await.unwrap();
        let whole = Request::get(&format!("/query?typ=tel&reg={registry}"));
        let wanted = registrar.handler.request(whole.clone()).body;
        let mut same = false;
        for _ in 0..200 {
            same = observer.handler.request(whole.clone()).body == wanted;
            if same {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(same, "{name}");
        // Rounds after the first ask for nothing more of the registry.
        tokio::time::sleep(Duration::from_millis(700)).await;
        let paths = asked.lock().unwrap().clone();
        let fetched: Vec<&String> = paths.iter().filter(|p| p.contains("typ=tel")).collect();
        assert_eq!(fetched.len(), parts, "{name}: {fetched:?}");
        if knows {
            assert!(fetched.iter().all(|p| p.contains("&limit=250")), "{name}");
        }
        observer.stop().await;
        registrar.stop().await;
    }
}

/// Test plan 5.1 (22 December 2026): an observer that asks only for what is new still comes to
/// what it would have fetched whole. A revocation that reaches the registrar long after its
/// anchor, when the observer has stopped asking for it by name, is taken in; and so is a
/// recovery at a lower sequence number than the last event the observer holds, which a query
/// from that number on leaves out.
#[tokio::test(flavor = "multi_thread")]
async fn an_observer_takes_a_late_revocation_and_a_recovery_with_a_shorter_log() {
    let registrar = run(Kind::Registrar, &config(&scratch("late"), json!({})))
        .await
        .unwrap();
    let (client, at) = (client(), url(&registrar));
    let mut issuer = Controller::new(1, Controller::terms(1));
    let vcp =
        tel::registry_incept(&issuer.pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U").unwrap();
    let registry = vcp.pre().to_string();
    let anchored = |issuer: &mut Controller, event: Event| {
        let seal =
            json!({"i": event.pre(), "s": format!("{:x}", event.sn().unwrap()), "d": event.said()});
        issuer.interact(vec![seal]);
        let mut message = Message::new(event, vec![]);
        message.seal_source = Some((issuer.sn, issuer.prior.clone()));
        message
    };
    let credential = openkeri::cesr::digest(b"a credential");
    let vcp = anchored(&mut issuer, vcp);
    let iss = anchored(
        &mut issuer,
        tel::issue(&credential, &registry, NOW).unwrap(),
    );
    // Where the recovery will go: after the issuance.
    let (sn, prior) = (issuer.sn, issuer.prior.clone());
    let revoke = tel::revoke(&credential, &registry, iss.event.said(), NOW).unwrap();
    for message in issuer.sent.iter().chain([&vcp, &iss]) {
        assert_eq!(client.post(&at, message, None).await.unwrap().status, 204);
    }

    let mut settings = config(&scratch("late-observer"), json!({"every": 0.05}));
    settings.follow = vec![Source {
        url: at.clone(),
        issuers: vec![issuer.pre.clone()],
        registries: vec![registry.clone()],
        specification: vec![],
    }];
    let observer = run(Kind::Observer, &settings).await.unwrap();
    let observing = url(&observer);
    // The type of the last event the observer serves for a query, once it is `wanted`.
    let comes = |query: String, wanted: String| {
        let (client, observing) = (client.clone(), observing.clone());
        async move {
            for _ in 0..600 {
                let answer = client.send(&observing, &Request::get(&query)).await;
                let last = answer
                    .ok()
                    .and_then(|a| Message::parse_bytes(&a.body).ok())
                    .and_then(|m| m.last().map(|m| m.event.said().to_string()));
                if last.as_deref() == Some(wanted.as_str()) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            false
        }
    };
    let history = format!("/query?typ=tel&reg={registry}&vcid={credential}");
    let log = format!("/query?typ=kel&pre={}", issuer.pre);
    assert!(comes(history.clone(), iss.event.said().into()).await);

    // The revocation's anchor now, and the revocation after many more rounds than it is asked
    // for by name.
    let revoked = anchored(&mut issuer, revoke);
    let anchor = issuer.sent.last().unwrap().clone();
    assert_eq!(client.post(&at, &anchor, None).await.unwrap().status, 204);
    assert!(comes(log.clone(), anchor.event.said().into()).await);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(client.post(&at, &revoked, None).await.unwrap().status, 204);
    assert!(
        comes(history, revoked.event.said().into()).await,
        "the late revocation never came"
    );

    // Two more interactions, then a rotation that supersedes from the revocation's anchor on.
    for _ in 0..2 {
        let more = issuer.interact(vec![]);
        assert_eq!(client.post(&at, &more, None).await.unwrap().status, 204);
    }
    assert!(comes(log.clone(), issuer.prior.clone()).await);
    let recovery = rotate(&Rotation {
        pre: issuer.pre.clone(),
        sn: sn + 1,
        prior,
        keys: vec![signer(2).public_key()],
        threshold: Threshold::Simple(1),
        next: vec![key_digest(&signer(3).public_key())],
        next_threshold: Threshold::Simple(1),
        witness_threshold: 0,
        cuts: vec![],
        adds: vec![],
        data: vec![],
        delegated: false,
        config: vec![],
    })
    .unwrap();
    let signature = signer(2).sign_indexed(&recovery.raw, 0);
    let recovery = Message::new(recovery, vec![signature]);
    assert_eq!(client.post(&at, &recovery, None).await.unwrap().status, 204);
    assert!(
        comes(log, recovery.event.said().into()).await,
        "the observer kept the log the recovery superseded"
    );
    observer.stop().await;
    registrar.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ledger_registrar_writes_each_event_it_backs_on_its_ledger_file() {
    let dir = scratch("ledger");
    let own = new_key(dir.join("registrar.key")).unwrap();
    let settings = config(
        &dir,
        json!({"key": "registrar.key", "ledger": "ledger.jsonl"}),
    );
    let running = run(Kind::Ledger, &settings).await.unwrap();
    assert_eq!(running.identifier.as_deref(), Some(own.as_str()));
    let (client, at) = (client(), url(&running));

    // An identifier whose backer is this registrar.
    let block = registrar::describe(vec![("ledger", json!("file"))]).unwrap();
    let controller = Controller::new(
        1,
        Inception {
            data: vec![Seal::backer(&own, block["d"].as_str().unwrap())
                .unwrap()
                .to_json()],
            witnesses: vec![own.clone()],
            witness_threshold: 1,
            config: vec!["RB".into()],
            ..Controller::terms(1)
        },
    );
    let icp = &controller.sent[0];
    let registered = client
        .send(&at, &http::post(icp, None, "/receipts").unwrap())
        .await
        .unwrap();
    assert_eq!(registered.status, 202);

    // The entry is on the ledger by the time the answer is back, and anyone can ask for it.
    // The answer is the registrar's own word: it names the registrar and the entry, and the
    // registrar's key signed it.
    let entry = Entry {
        pre: controller.pre.clone(),
        sn: 0,
        said: icp.event.said().to_string(),
    };
    let find = Request::get(&format!(
        "/ledger?pre={}&sn=0&said={}",
        controller.pre,
        icp.event.said()
    ));
    let found = client.send(&at, &find).await.unwrap();
    assert_eq!(found.status, 200);
    assert!(found.header(LEDGER_SIGNATURE).is_some());
    let answer = serde_json::from_slice::<Value>(&found.body).unwrap();
    assert_eq!(answer["r"], own.as_str());
    assert_eq!(answer["final"], true);
    let reference = answer["ref"].as_str().unwrap().to_string();
    assert!(reference.starts_with("0:E"), "{reference}");
    assert_eq!(
        client.ledger(&at, &own, &entry).await.unwrap(),
        Found::Final(reference.clone())
    );
    // Asked in the name of another registrar, the same answer is refused: that one did not
    // sign it.
    let other = Signer::from_seed(&[40; 32], false).public_key();
    let refused = client.ledger(&at, &other, &entry).await.err().unwrap();
    assert!(
        refused.0.contains("not signed by the registrar"),
        "{refused}"
    );
    let absent = Entry {
        sn: 1,
        said: "ENothing".into(),
        ..entry.clone()
    };
    assert_eq!(
        client.ledger(&at, &own, &absent).await.unwrap(),
        Found::Absent
    );
    assert_eq!(
        client
            .send(&at, &Request::get("/ledger"))
            .await
            .unwrap()
            .status,
        400
    );

    // A validator holds the event back until a ledger of its backer holds it. It asks the
    // registrar what its log waits on, and counts the entry the answer gives as final.
    let mut validator = Log::new();
    assert_eq!(
        validator
            .receive(icp.clone(), openkeri::kel::Source::Remote)
            .unwrap(),
        Outcome::Escrowed(Escrow::PartlyWitnessed)
    );
    assert_eq!(
        validator.wanted().unwrap(),
        vec![(own.clone(), entry.clone())]
    );
    for (registrar, wanted) in validator.wanted().unwrap() {
        if client
            .ledger(&at, &registrar, &wanted)
            .await
            .unwrap()
            .is_final()
        {
            validator
                .anchored_on_ledger(&wanted.pre, &wanted.said, &registrar)
                .unwrap();
        }
    }
    assert!(validator.kel(&controller.pre).is_some());
    assert!(validator.wanted().unwrap().is_empty());

    // The same event again writes nothing more. After a restart the entry is still found.
    client
        .send(&at, &http::post(icp, None, "/receipts").unwrap())
        .await
        .unwrap();
    running.stop().await;
    let ledger = FileLedger::open(dir.join("ledger.jsonl")).unwrap();
    assert_eq!(ledger.len(), 1);
    assert_eq!(
        ledger.find(&entry).unwrap(),
        Found::Final(reference.clone())
    );
    // A validator that can read the file reads it itself.
    let mut reader = Log::new();
    reader
        .receive(icp.clone(), openkeri::kel::Source::Remote)
        .unwrap();
    assert_eq!(reader.read_ledger(&own, &ledger).unwrap(), 1);
    assert!(reader.kel(&controller.pre).is_some());
    drop(ledger);
    let running = run(Kind::Ledger, &settings).await.unwrap();
    let found = client.send(&url(&running), &find).await.unwrap();
    assert!(String::from_utf8_lossy(&found.body).contains(&reference));
    running.stop().await;

    // A ledger registrar with no ledger file in its configuration does not start.
    let dir = scratch("ledgerless");
    new_key(dir.join("k")).unwrap();
    let ledgerless = run(Kind::Ledger, &config(&dir, json!({"key": "k"}))).await;
    assert!(ledgerless.err().unwrap().0.contains("needs 'ledger'"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_watcher_reads_a_registrars_ledger_before_it_holds_an_event_the_registrar_backs() {
    let dir = scratch("backer");
    let own = new_key(dir.join("registrar.key")).unwrap();
    let port = free_port();
    let settings = config(
        &dir,
        json!({
            "key": "registrar.key",
            "ledger": "ledger.jsonl",
            "http": format!("127.0.0.1:{port}"),
            "urls": [format!("http://127.0.0.1:{port}/")],
        }),
    );
    let registrar = run(Kind::Ledger, &settings).await.unwrap();
    let (client, at) = (client(), url(&registrar));

    // The watcher learns where the registrar is from the registrar's own introduction.
    let watcher = run(
        Kind::Watcher,
        &config(
            &scratch("reader"),
            json!({ "watch": [format!("{at}oobi/{own}/controller")], "every": 0.2 }),
        ),
    )
    .await
    .unwrap();
    let watching = url(&watcher);

    // It is sent an event the registrar backs before the registrar has seen it: the event
    // waits, since no ledger holds it.
    let block = registrar::describe(vec![("ledger", json!("file"))]).unwrap();
    let controller = Controller::new(
        1,
        Inception {
            data: vec![Seal::backer(&own, block["d"].as_str().unwrap())
                .unwrap()
                .to_json()],
            witnesses: vec![own.clone()],
            witness_threshold: 1,
            config: vec!["RB".into()],
            ..Controller::terms(1)
        },
    );
    let icp = &controller.sent[0];
    client.post(&watching, icp, None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(600)).await;
    let held = client.log(&watching, &controller.pre, None).await;
    assert!(held.is_err() || held.unwrap().is_empty());

    // The registrar anchors it, and the watcher's next round reads the ledger and holds it.
    let registered = client
        .send(&at, &http::post(icp, None, "/receipts").unwrap())
        .await
        .unwrap();
    assert_eq!(registered.status, 202);
    let mut held = false;
    for _ in 0..50 {
        let log = client.log(&watching, &controller.pre, None).await;
        if log.is_ok_and(|log| !log.is_empty()) {
            held = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(held);
    watcher.stop().await;
    registrar.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_observer_follows_a_registry_whose_events_are_anchored_under_merkle_roots() {
    let registrar = run(Kind::Registrar, &config(&scratch("proving"), json!({})))
        .await
        .unwrap();
    let (client, at) = (client(), url(&registrar));
    let format = Format::v2(Serialization::Json);

    // A registry whose inception and first update the issuer anchors under one root.
    let mut issuer = Controller::new(1, Controller::terms(1));
    let rip = registry::incept(&issuer.pre, "0ABhY2Rjc3BlY3dvcmtyYXcw", NOW, format).unwrap();
    let rd = rip.said().to_string();
    let credential = "EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B";
    let upd = registry::update(&rd, 1, &rd, NOW, credential, "issued", format).unwrap();
    let leaves = vec![rd.clone(), upd.said().to_string()];
    let root = merkle::root("E", &leaves).unwrap();
    issuer.interact(vec![merkle::seal(&root).unwrap().to_json()]);
    for message in &issuer.sent {
        assert_eq!(client.post(&at, message, None).await.unwrap().status, 204);
    }
    let proofs = json!({
        "0": merkle::proof("E", &leaves, 0).unwrap().to_json(),
        "1": merkle::proof("E", &leaves, 1).unwrap().to_json(),
    });
    let stream = [rip.raw.clone(), upd.raw.clone()].concat();
    let handed = client
        .send(
            &at,
            &http::put(
                proofs.to_string().as_bytes(),
                &format!("/registry/{rd}/proofs"),
            ),
        )
        .await
        .unwrap();
    assert_eq!(handed.status, 204);
    let published = client
        .send(&at, &http::put(&stream, "/registry"))
        .await
        .unwrap();
    assert_eq!(published.status, 204, "{}", published.reason());

    // The observer follows the registrar: it fetches the proofs with the events and takes
    // the events in under them, then serves both itself.
    let mut settings = config(&scratch("following"), json!({"every": 0.2}));
    settings.follow = vec![Source {
        url: at.clone(),
        issuers: vec![issuer.pre.clone()],
        registries: vec![],
        specification: vec![rd.clone()],
    }];
    let observer = run(Kind::Observer, &settings).await.unwrap();
    let observing = url(&observer);
    let mut copied = Vec::new();
    for _ in 0..50 {
        let answer = client
            .send(&observing, &Request::get(&format!("/registry/{rd}")))
            .await
            .unwrap();
        if answer.status == 200 && answer.body == stream {
            copied = answer.body;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(copied, stream);
    let served = client
        .send(&observing, &Request::get(&format!("/registry/{rd}/proofs")))
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&served.body).unwrap(),
        proofs
    );
    observer.stop().await;
    registrar.stop().await;
}

#[test]
fn a_ledger_file_is_a_chain_that_shows_a_line_that_was_changed() {
    let dir = scratch("chain");
    let path = dir.join("ledger.jsonl");
    let entry = |n: u128| Entry {
        pre: "EIdentifier".into(),
        sn: n,
        said: format!("EDigest{n}"),
    };
    let mut ledger = FileLedger::open(&path).unwrap();
    assert!(ledger.is_empty());
    let first = ledger.anchor(&entry(0)).unwrap();
    let second = ledger.anchor(&entry(1)).unwrap();
    assert!(first.is_final() && second.is_final());
    assert_ne!(first, second);
    assert_eq!(ledger.anchor(&entry(0)).unwrap(), first);
    assert_eq!(ledger.len(), 2);
    assert_eq!(ledger.find(&entry(1)).unwrap(), second);
    let other = Entry {
        said: "EDigest0".into(),
        ..entry(1)
    };
    assert_eq!(ledger.find(&other).unwrap(), Found::Absent);

    // The file ledger keeps what this crate asks of any ledger.
    let checked = ledger::check(&mut ledger, "the file ledger").unwrap();
    assert_eq!((checked.finals, checked.pending), (3, 0));
    assert_eq!(ledger.len(), 5);
    // A tag is used once: the second run finds its entries already there.
    assert!(ledger::check(&mut ledger, "the file ledger").is_err());

    // A reader of the file sees what its writer adds, and an earlier reference still holds.
    let mut reader = FileLedger::open(&path).unwrap();
    ledger.anchor(&entry(2)).unwrap();
    assert_eq!(reader.find(&entry(2)).unwrap(), Found::Absent);
    assert_eq!(reader.refresh().unwrap(), 1);
    assert!(reader.find(&entry(2)).unwrap().is_final());
    assert!(reader.holds(first.reference().unwrap()));
    assert!(!reader.holds("0:ENotTheLine"));
    assert!(!reader.holds("99:ENoSuchLine"));

    // Opened again it holds the same; with its first line changed it does not open.
    assert_eq!(FileLedger::open(&path).unwrap().len(), 6);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen("EDigest0", "EDigestX", 1)).unwrap();
    let broken = FileLedger::open(&path).err().unwrap();
    assert!(broken.0.contains("line 2"), "{broken}");
    // The reader that held the file as it was is told so, and keeps what it read.
    let rewritten = reader.refresh().err().unwrap();
    assert!(rewritten.0.contains("line 2"), "{rewritten}");
    assert_eq!(reader.len(), 6);
}

#[test]
fn a_configuration_is_one_json_object_with_known_settings() {
    let base = PathBuf::from("/etc/openkeri");
    let config = Config::parse(
        r#"{"store": "state.redb", "key": "/keys/witness.key", "http": "0.0.0.0:5642",
            "tls": {"certificate": ["chain.der", "root.der"], "key": "tls.der"},
            "serves": [], "fanout": 3, "hold": 10, "every": 0.5,
            "follow": [{"url": "https://registrar.example/", "issuers": ["EIssuer"]}]}"#,
        Some(&base),
    )
    .unwrap();
    assert_eq!(config.store, base.join("state.redb"));
    assert_eq!(config.key, Some(PathBuf::from("/keys/witness.key")));
    assert_eq!(config.tls.as_ref().unwrap().0.len(), 2);
    assert_eq!(config.tls.as_ref().unwrap().1, base.join("tls.der"));
    assert_eq!(config.serves, Some(vec![]));
    assert_eq!(
        (config.fanout, config.hold),
        (Some(3), Duration::from_secs(10))
    );
    assert_eq!(config.every, Duration::from_millis(500));
    assert_eq!(config.follow[0].issuers, vec!["EIssuer".to_string()]);
    assert!(config.follow[0].registries.is_empty());

    // Defaults: no list of identifiers, thirty seconds of hold, a round a minute.
    let plain = Config::parse(r#"{"store": "s", "http": "127.0.0.1:0"}"#, None).unwrap();
    assert_eq!(plain.serves, None);
    assert_eq!(
        (plain.hold, plain.every),
        (Duration::from_secs(30), Duration::from_secs(60))
    );

    for (text, words) in [
        (r#"{"http": "127.0.0.1:0"}"#, "'store'"),
        (r#"{"store": "s"}"#, "'http'"),
        (
            r#"{"store": "s", "http": "h", "port": 1}"#,
            "'port' is not a setting",
        ),
        (r#"{"store": "s", "http": "h", "fanout": 0}"#, "'fanout'"),
        (r#"{"store": "s", "http": "h", "hold": "long"}"#, "'hold'"),
        (
            r#"{"store": "s", "http": "h", "tls": {"key": "k"}}"#,
            "'tls'",
        ),
        (r#"{"store": "s", "http": "h", "follow": [{}]}"#, "'url'"),
        (r#"["store"]"#, "one JSON object"),
        ("not json", "not right"),
    ] {
        let refused = Config::parse(text, None).err().unwrap();
        assert!(refused.0.contains(words), "{text}: {refused}");
    }
    assert_eq!(Kind::named("ledger"), Some(Kind::Ledger));
    assert_eq!(Kind::named("juror"), None);
    for kind in [
        Kind::Witness,
        Kind::Watcher,
        Kind::Registrar,
        Kind::Observer,
        Kind::Ledger,
    ] {
        assert_eq!(Kind::named(kind.name()), Some(kind));
    }
}
