//! Roadmap row K23: a witness that uses codes, and a watcher and an observer told what to follow
//! while they run, each started from a configuration as the binary starts it. The witness's
//! operator admits a controller on the admission port, the controller gets its secret at
//! `POST /aids`, and its events are receipted only with a code. A controller asks a watcher to
//! watch an identifier with keripy's `/watcher/{watcher}/add`, and an observer to follow a
//! registry with openkeri's `/observer/add`. Each keeps what it was told in its store.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use openkeri::codes::{base32_decode, password};
use openkeri::event::{incept, interact, Endorsement, Event, Format, Inception, Message};
use openkeri::http::{self, Request};
use openkeri::keys::{key_digest, Signer};
use openkeri::routed::{self, Heading};
use openkeri::tel;
use openkeri_net::Client;
use openkeri_serve::{new_key, run, Config, Kind};
use serde_json::{json, Value};

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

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

fn config(dir: &std::path::Path, settings: &Value) -> Config {
    let mut settings = settings.clone();
    settings["store"] = json!("state.redb");
    Config::parse(&settings.to_string(), Some(dir)).unwrap()
}

fn json_request(method: &str, path: &str, body: Value) -> Request {
    Request {
        method: method.into(),
        path: path.into(),
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: body.to_string().into_bytes(),
    }
}

fn with_code(message: &Message, key: &[u8]) -> Request {
    let now = openkeri_net::now();
    let step = (openkeri::cesr::instant(&now).unwrap() / 1_000_000 / 30) as u64;
    let mut request = http::post(message, None, "/receipts").unwrap();
    request.headers.push((
        "Authorization".into(),
        format!("{}#{now}", password(key, step)),
    ));
    request
}

#[tokio::test]
async fn a_witness_admits_controllers_on_its_own_port_and_receipts_only_with_codes() {
    let dir = scratch("codes");
    let own = new_key(dir.join("witness.key")).unwrap();
    let (port, admission) = (free_port(), free_port());
    let settings = json!({
        "key": "witness.key",
        "http": format!("127.0.0.1:{port}"),
        "urls": [format!("http://127.0.0.1:{port}/")],
        "codes": true,
        "admission": format!("127.0.0.1:{admission}"),
    });
    let witness = run(Kind::Witness, &config(&dir, &settings)).await.unwrap();
    assert_eq!(witness.admission.unwrap().port(), admission);
    let client = Client::new().timeout(Duration::from_secs(5));
    let (public, private) = (
        format!("http://127.0.0.1:{port}/"),
        format!("http://127.0.0.1:{admission}/"),
    );

    let controller = signer(1);
    let terms = Inception {
        witnesses: vec![own.clone()],
        witness_threshold: 1,
        ..Inception::single(
            &controller.public_key(),
            &key_digest(&signer(2).public_key()),
        )
    };
    let icp_event = incept(&terms).unwrap();
    let icp = Message::new(
        icp_event.clone(),
        vec![controller.sign_indexed(&icp_event.raw, 0)],
    );
    let pre = icp.event.pre().to_string();

    // The public port neither admits nor receipts without a code.
    let admit = json_request("POST", "/witnesses", json!({ "aid": pre }));
    let refused = client.send(&public, &admit).await.unwrap();
    assert_ne!(refused.status, 200);
    let refused = client
        .send(&public, &http::post(&icp, None, "/receipts").unwrap())
        .await
        .unwrap();
    assert_eq!(refused.status, 401);

    // The admission port admits.
    let admitted = client.send(&private, &admit).await.unwrap();
    assert_eq!(admitted.status, 200, "{}", admitted.reason());
    let body: Value = serde_json::from_slice(&admitted.body).unwrap();
    assert_eq!(body["eid"], own.as_str());

    // The controller registers, as keripy does, with its log as JSON here.
    let kel = String::from_utf8(icp.encode_bytes().unwrap()).unwrap();
    let registered = client
        .send(
            &public,
            &json_request("POST", "/aids", json!({ "kel": kel })),
        )
        .await
        .unwrap();
    assert_eq!(registered.status, 200, "{}", registered.reason());
    let body: Value = serde_json::from_slice(&registered.body).unwrap();
    let opened = controller.decrypt(body["totp"].as_str().unwrap()).unwrap();
    let text = openkeri::cesr::decode_as("A", std::str::from_utf8(&opened).unwrap()).unwrap();
    let key = base32_decode(std::str::from_utf8(&text).unwrap()).unwrap();

    let receipted = client.send(&public, &with_code(&icp, &key)).await.unwrap();
    assert_eq!(receipted.status, 200, "{}", receipted.reason());

    // Opened again, the witness still knows the controller and its secret.
    witness.stop().await;
    let witness = run(Kind::Witness, &config(&dir, &settings)).await.unwrap();
    let ixn_event = interact(&pre, 1, icp.event.said(), vec![]).unwrap();
    let ixn = Message::new(
        ixn_event.clone(),
        vec![controller.sign_indexed(&ixn_event.raw, 0)],
    );
    let refused = client
        .send(&public, &http::post(&ixn, None, "/receipts").unwrap())
        .await
        .unwrap();
    assert_eq!(refused.status, 401);
    let receipted = client.send(&public, &with_code(&ixn, &key)).await.unwrap();
    assert_eq!(receipted.status, 200, "{}", receipted.reason());
    witness.stop().await;
}

#[test]
fn the_admission_port_is_only_for_a_witness_that_uses_codes() {
    let dir = scratch("admission-settings");
    let settings = json!({ "http": "127.0.0.1:0", "codes": true, "admission": "127.0.0.1:0" });
    let parsed = config(&dir, &settings);
    assert!(parsed.codes);
    assert_eq!(parsed.admission.as_deref(), Some("127.0.0.1:0"));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    for (kind, settings) in [
        (
            Kind::Watcher,
            json!({ "http": "127.0.0.1:0", "codes": true }),
        ),
        (
            Kind::Witness,
            json!({ "http": "127.0.0.1:0", "admission": "127.0.0.1:0" }),
        ),
    ] {
        let refused = runtime.block_on(run(kind, &config(&dir, &settings)));
        assert!(refused.is_err());
    }
}

/// A controller with one key and no witnesses, which signs its requests.
struct Controller {
    key: u8,
    pre: String,
    sn: u128,
    prior: String,
    sent: Vec<Message>,
}

impl Controller {
    fn new(key: u8, witnesses: Vec<String>) -> Self {
        let terms = Inception {
            witness_threshold: witnesses.len() as u64,
            witnesses,
            ..Inception::single(
                &signer(key).public_key(),
                &key_digest(&signer(key + 1).public_key()),
            )
        };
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

    fn interact(&mut self, data: Vec<Value>) -> Message {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, data).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        let message = Message::new(
            ixn.clone(),
            vec![signer(self.key).sign_indexed(&ixn.raw, 0)],
        );
        self.sent.push(message.clone());
        message
    }

    /// A reply at `route`, signed.
    fn reply(&self, route: &str, a: Value, dt: &str) -> Message {
        let heading = Heading {
            sender: &self.pre,
            dt,
            route,
        };
        let Value::Object(a) = a else {
            panic!("the attributes are a map")
        };
        let event: Event = routed::reply(heading, a, Format::V1).unwrap();
        let mut message = Message::new(event.clone(), vec![]);
        message.endorsements.push(Endorsement {
            pre: self.pre.clone(),
            at: None,
            signatures: vec![signer(self.key).sign_indexed(&event.raw, 0)],
        });
        message
    }
}

async fn eventually(mut check: impl AsyncFnMut() -> bool) -> bool {
    for _ in 0..60 {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn a_watcher_watches_what_a_controller_it_takes_requests_from_asks_it_to() {
    let dir = scratch("watched-witness");
    let own = new_key(dir.join("witness.key")).unwrap();
    let port = free_port();
    let witness = run(
        Kind::Witness,
        &config(
            &dir,
            &json!({
                "key": "witness.key",
                "http": format!("127.0.0.1:{port}"),
                "urls": [format!("http://127.0.0.1:{port}/")],
            }),
        ),
    )
    .await
    .unwrap();
    let client = Client::new().timeout(Duration::from_secs(5));
    let at = format!("http://127.0.0.1:{port}/");
    let mut watched = Controller::new(5, vec![own.clone()]);
    client.post(&at, &watched.sent[0], None).await.unwrap();

    // The watcher takes requests from one controller, and has nothing in its settings to watch.
    let asker = Controller::new(1, vec![]);
    let stranger = Controller::new(3, vec![]);
    let dir = scratch("watcher");
    new_key(dir.join("watcher.key")).unwrap();
    let settings = json!({
        "key": "watcher.key",
        "http": "127.0.0.1:0",
        "controllers": [asker.pre.clone()],
        "every": 0.2,
    });
    let watcher = run(Kind::Watcher, &config(&dir, &settings)).await.unwrap();
    let wat = watcher.identifier.clone().unwrap();
    let watching = format!("http://{}/", watcher.http);
    let (oid, oobi) = (
        watched.pre.clone(),
        format!("{at}oobi/{}/witness/{own}", watched.pre),
    );
    let add = |by: &Controller, dt: &str| {
        by.reply(
            &format!("/watcher/{wat}/add"),
            json!({ "cid": by.pre, "oid": oid, "oobi": oobi }),
            dt,
        )
    };

    // A stranger's request is held but not followed.
    for message in stranger
        .sent
        .iter()
        .cloned()
        .chain([add(&stranger, "2026-12-13T10:00:00.000000+00:00")])
    {
        client.post(&watching, &message, None).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(client
        .log(&watching, &watched.pre, Some(0))
        .await
        .map_or(true, |l| l.is_empty()));

    // As keripy's `kli watcher add` does: the asker's log, then the request.
    for message in asker
        .sent
        .iter()
        .cloned()
        .chain([add(&asker, "2026-12-13T10:00:00.000000+00:00")])
    {
        let posted = client.post(&watching, &message, None).await.unwrap();
        assert!(posted.status < 300, "{}", posted.reason());
    }
    let holds = |sn: u128| {
        let (client, watching, pre) = (client.clone(), watching.clone(), watched.pre.clone());
        async move {
            eventually(async || {
                client
                    .log(&watching, &pre, Some(sn))
                    .await
                    .is_ok_and(|held| !held.is_empty())
            })
            .await
        }
    };
    assert!(holds(0).await, "the watcher holds the inception");

    // Opened again, it still watches: a later event reaches it.
    watcher.stop().await;
    let watcher = run(Kind::Watcher, &config(&dir, &settings)).await.unwrap();
    let watching = format!("http://{}/", watcher.http);
    let ixn = watched.interact(vec![]);
    client.post(&at, &ixn, None).await.unwrap();
    let holds = |sn: u128| {
        let (client, watching, pre) = (client.clone(), watching.clone(), watched.pre.clone());
        async move {
            eventually(async || {
                client
                    .log(&watching, &pre, Some(sn))
                    .await
                    .is_ok_and(|held| !held.is_empty())
            })
            .await
        }
    };
    assert!(holds(1).await, "the watcher holds the interaction");

    // Told to stop, by a later request, it stops: the next event does not reach it.
    let cut = asker.reply(
        &format!("/watcher/{wat}/cut"),
        json!({ "cid": asker.pre, "oid": watched.pre }),
        "2026-12-13T11:00:00.000000+00:00",
    );
    assert!(client.post(&watching, &cut, None).await.unwrap().status < 300);
    // An older add, replayed, changes nothing.
    client
        .post(
            &watching,
            &add(&asker, "2026-12-13T10:30:00.000000+00:00"),
            None,
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let ixn = watched.interact(vec![]);
    client.post(&at, &ixn, None).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert!(client
        .log(&watching, &watched.pre, Some(2))
        .await
        .map_or(true, |l| l.is_empty()));
    watcher.stop().await;
    witness.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_observer_follows_a_registry_a_controller_asks_it_to() {
    let registrar = run(
        Kind::Registrar,
        &config(&scratch("registrar"), &json!({ "http": "127.0.0.1:0" })),
    )
    .await
    .unwrap();
    let client = Client::new().timeout(Duration::from_secs(5));
    let at = format!("http://{}/", registrar.http);

    // The issuer publishes a registry of keripy's kind, with one credential, at its registrar.
    let mut issuer = Controller::new(1, vec![]);
    let credential = "EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B";
    let vcp =
        tel::registry_incept(&issuer.pre, "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U").unwrap();
    let registry = vcp.pre().to_string();
    let mut publish = |event: Event| {
        let seal =
            json!({"i": event.pre(), "s": format!("{:x}", event.sn().unwrap()), "d": event.said()});
        issuer.interact(vec![seal]);
        let mut message = Message::new(event, vec![]);
        message.seal_source = Some((issuer.sn, issuer.prior.clone()));
        message
    };
    let vcp = publish(vcp);
    let iss =
        publish(tel::issue(credential, &registry, "2026-12-13T10:00:00.000000+00:00").unwrap());
    for message in issuer.sent.iter().chain([&vcp, &iss]) {
        assert_eq!(client.post(&at, message, None).await.unwrap().status, 204);
    }

    // The observer takes requests from the issuer, and has nothing in its settings to follow.
    let dir = scratch("observer");
    let settings =
        json!({ "http": "127.0.0.1:0", "controllers": [issuer.pre.clone()], "every": 0.2 });
    let observer = run(Kind::Observer, &config(&dir, &settings)).await.unwrap();
    let observing = format!("http://{}/", observer.http);
    let asks = Request::get(&format!("/query?typ=tel&reg={registry}&vcid={credential}"));
    client
        .post(&observing, &issuer.sent[0], None)
        .await
        .unwrap();
    let add = issuer.reply(
        "/observer/add",
        json!({ "cid": issuer.pre, "oid": registry, "url": at, "issuer": issuer.pre, "kind": "keripy" }),
        "2026-12-13T10:00:00.000000+00:00",
    );
    let posted = client.post(&observing, &add, None).await.unwrap();
    assert!(posted.status < 300, "{}", posted.reason());
    assert!(
        eventually(async || client
            .send(&observing, &asks)
            .await
            .is_ok_and(|a| a.status == 200))
        .await,
        "the observer holds the registry"
    );

    // Opened again with the registrar gone, it still holds what it copied.
    observer.stop().await;
    registrar.stop().await;
    let observer = run(Kind::Observer, &config(&dir, &settings)).await.unwrap();
    let answer = client
        .send(&format!("http://{}/", observer.http), &asks)
        .await
        .unwrap();
    assert_eq!(answer.status, 200);
    observer.stop().await;
}

#[test]
fn a_watcher_needs_a_key_to_take_requests() {
    let dir = scratch("keyless-watcher");
    let settings = json!({ "http": "127.0.0.1:0", "controllers": ["EBWNHdSXCJnFJL5OuQPyM5K0neuniccMBdXt3gIXOf2B"] });
    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(runtime
        .block_on(run(Kind::Watcher, &config(&dir, &settings)))
        .is_err());
}

/// A witness whose `controllers` are its operators takes their signed admissions on its public
/// port, so it needs no private network to its operator, and keeps them across a restart.
#[tokio::test]
async fn a_witness_takes_signed_admissions_from_its_operators_over_the_public_port() {
    let dir = scratch("signed-admission");
    let own = new_key(dir.join("witness.key")).unwrap();
    let port = free_port();
    let public = format!("http://127.0.0.1:{port}/");
    let client = Client::new().timeout(Duration::from_secs(5));

    // The operator: one key, no witnesses.
    let op_key = signer(70);
    let op_event = incept(&Inception::single(
        &op_key.public_key(),
        &key_digest(&signer(71).public_key()),
    ))
    .unwrap();
    let op_icp = Message::new(
        op_event.clone(),
        vec![op_key.sign_indexed(&op_event.raw, 0)],
    );
    let cid = op_event.pre().to_string();
    let op_log = op_icp.encode_bytes().unwrap();

    let settings = json!({
        "key": "witness.key",
        "http": format!("127.0.0.1:{port}"),
        "urls": [public.clone()],
        "codes": true,
        "controllers": [cid.clone()],
    });
    let witness = run(Kind::Witness, &config(&dir, &settings)).await.unwrap();

    let controller = signer(72);
    let terms = Inception {
        witnesses: vec![own.clone()],
        witness_threshold: 1,
        ..Inception::single(
            &controller.public_key(),
            &key_digest(&signer(73).public_key()),
        )
    };
    let icp_event = incept(&terms).unwrap();
    let icp = Message::new(
        icp_event.clone(),
        vec![controller.sign_indexed(&icp_event.raw, 0)],
    );
    let pre = icp_event.pre().to_string();
    let kel = String::from_utf8(icp.encode_bytes().unwrap()).unwrap();
    let register = json_request("POST", "/aids", json!({ "kel": kel }));

    let reply = |admit: bool, dt: &str| {
        let heading = Heading {
            sender: &cid,
            dt,
            route: "",
        };
        let event = openkeri::endpoint::Endpoints::admission_reply(
            heading,
            &cid,
            &own,
            &pre,
            admit,
            Format::V1,
        )
        .unwrap();
        let mut message = Message::new(event.clone(), vec![]);
        message.endorsements.push(Endorsement {
            pre: cid.clone(),
            at: None,
            signatures: vec![op_key.sign_indexed(&event.raw, 0)],
        });
        message
    };

    // Not admitted yet.
    let refused = client.send(&public, &register).await.unwrap();
    assert_ne!(refused.status, 200);

    client
        .admit(&public, &op_log, &reply(true, &openkeri_net::now()))
        .await
        .unwrap();
    let registered = client.send(&public, &register).await.unwrap();
    assert_eq!(registered.status, 200, "{}", registered.reason());
    let body: Value = serde_json::from_slice(&registered.body).unwrap();
    let opened = controller.decrypt(body["totp"].as_str().unwrap()).unwrap();
    let text = openkeri::cesr::decode_as("A", std::str::from_utf8(&opened).unwrap()).unwrap();
    let key = base32_decode(std::str::from_utf8(&text).unwrap()).unwrap();
    let receipted = client.send(&public, &with_code(&icp, &key)).await.unwrap();
    assert_eq!(receipted.status, 200, "{}", receipted.reason());

    // Opened again, it still holds the admission and the secret.
    witness.stop().await;
    let witness = run(Kind::Witness, &config(&dir, &settings)).await.unwrap();
    let ixn_event = interact(&pre, 1, icp.event.said(), vec![]).unwrap();
    let ixn = Message::new(
        ixn_event.clone(),
        vec![controller.sign_indexed(&ixn_event.raw, 0)],
    );
    let receipted = client.send(&public, &with_code(&ixn, &key)).await.unwrap();
    assert_eq!(receipted.status, 200, "{}", receipted.reason());

    // A later withdrawal takes the secret away.
    tokio::time::sleep(Duration::from_millis(5)).await;
    client
        .admit(&public, &op_log, &reply(false, &openkeri_net::now()))
        .await
        .unwrap();
    let refused = client.send(&public, &register).await.unwrap();
    assert_ne!(refused.status, 200);
    witness.stop().await;
}

#[test]
fn controllers_of_a_witness_need_codes() {
    let dir = scratch("operators-settings");
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let settings = json!({ "http": "127.0.0.1:0", "controllers": ["EAbc"] });
    let refused = runtime.block_on(run(Kind::Witness, &config(&dir, &settings)));
    assert!(refused.is_err());
}
