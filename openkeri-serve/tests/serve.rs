//! Roadmap row K14: the services, each started from a configuration as the
//! binary starts it, and reached over loopback sockets.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{incept, interact, Endorsement, Event, Inception, Message};
use openkeri::http::{self, Introduced, Request};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox;
use openkeri::registrar;
use openkeri::seal::Seal;
use openkeri::tel;
use openkeri_net::{Client, Ledger};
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

/// A port nothing listens on now.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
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
    assert!(endpoints.locations(&own).iter().any(|e| e.scheme == "tcp"));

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
    assert!(openkeri::witness::agreed(&log, &controller.pre, 2, None));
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
    assert!(openkeri::witness::agreed(&log, &controller.pre, 1, None));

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
    let find = Request::get(&format!(
        "/ledger?pre={}&sn=0&said={}",
        controller.pre,
        icp.event.said()
    ));
    let found = client.send(&at, &find).await.unwrap();
    assert_eq!(found.status, 200);
    let reference = serde_json::from_slice::<Value>(&found.body).unwrap()["reference"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(reference.starts_with("0:E"), "{reference}");
    let missing = Request::get(&format!(
        "/ledger?pre={}&sn=1&said=ENothing",
        controller.pre
    ));
    assert_eq!(client.send(&at, &missing).await.unwrap().status, 404);
    assert_eq!(
        client
            .send(&at, &Request::get("/ledger"))
            .await
            .unwrap()
            .status,
        400
    );

    // The same event again writes nothing more. After a restart the entry is still found.
    client
        .send(&at, &http::post(icp, None, "/receipts").unwrap())
        .await
        .unwrap();
    running.stop().await;
    let ledger = FileLedger::open(dir.join("ledger.jsonl")).unwrap();
    assert_eq!(ledger.len(), 1);
    assert_eq!(
        ledger.find(&controller.pre, 0, icp.event.said()).unwrap(),
        Some(reference.clone())
    );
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

#[test]
fn a_ledger_file_is_a_chain_that_shows_a_line_that_was_changed() {
    let dir = scratch("chain");
    let path = dir.join("ledger.jsonl");
    let entry = |n: u128| registrar::Entry {
        pre: "EIdentifier".into(),
        sn: n,
        said: format!("EDigest{n}"),
    };
    let mut ledger = FileLedger::open(&path).unwrap();
    assert!(ledger.is_empty());
    let first = ledger.anchor(&entry(0)).unwrap();
    let second = ledger.anchor(&entry(1)).unwrap();
    assert_ne!(first, second);
    assert_eq!(ledger.anchor(&entry(0)).unwrap(), first);
    assert_eq!(ledger.len(), 2);
    assert_eq!(
        ledger.find("EIdentifier", 1, "EDigest1").unwrap(),
        Some(second.clone())
    );
    assert_eq!(ledger.find("EIdentifier", 1, "EDigest0").unwrap(), None);

    // Opened again it holds the same; with its first line changed it does not open.
    assert_eq!(FileLedger::open(&path).unwrap().len(), 2);
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen("EDigest0", "EDigestX", 1)).unwrap();
    let broken = FileLedger::open(&path).err().unwrap();
    assert!(broken.0.contains("line 2"), "{broken}");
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
