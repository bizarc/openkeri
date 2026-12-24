//! `GET /health` on every port of every service, the counters on their own port, and
//! `openkeri-serve health`, which a container's health check calls.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use openkeri::event::{incept, interact, Inception, Message};
use openkeri::http::{Request, Response};
use openkeri::keys::{key_digest, Sign, Signer};
use openkeri::ledger::{Entry, Ledger};
use openkeri_net::Client;
use openkeri_serve::{new_key, probe, run, run_with_key, Config, FileLedger, Kind, Running};
use serde_json::{json, Value};

const KINDS: [Kind; 5] = [
    Kind::Witness,
    Kind::Watcher,
    Kind::Registrar,
    Kind::Observer,
    Kind::Ledger,
];

// The certificate the transport's tests use, for `localhost` and 127.0.0.1, signed by itself.
const CERTIFICATE: &[u8] = include_bytes!("../../openkeri-net/tests/data/localhost.cert.der");
const KEY: &[u8] = include_bytes!("../../openkeri-net/tests/data/localhost.key.der");

fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "openkeri-health-{}-{}-{name}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A configuration under `dir` with a key and a ledger file, which a service that needs
/// neither leaves alone, and its counters on a port of their own.
fn config(dir: &Path, more: Value) -> Config {
    if !dir.join("service.key").exists() {
        new_key(dir.join("service.key")).unwrap();
    }
    let mut settings = json!({
        "store": "state.redb",
        "key": "service.key",
        "ledger": "ledger.jsonl",
        "http": "127.0.0.1:0",
        "metrics": "127.0.0.1:0",
    });
    for (name, value) in more.as_object().unwrap() {
        settings[name] = value.clone();
    }
    Config::parse(&settings.to_string(), Some(dir)).unwrap()
}

async fn ask(address: std::net::SocketAddr, method: &str, path: &str) -> Response {
    let mut request = Request::get(path);
    request.method = method.into();
    Client::new()
        .timeout(Duration::from_secs(5))
        .send(&format!("http://{address}/"), &request)
        .await
        .unwrap()
}

async fn counters(running: &Running) -> String {
    let page = ask(running.metrics.unwrap(), "GET", "/metrics").await;
    assert_eq!(page.status, 200);
    let kind = page.header("Content-Type").unwrap();
    assert!(kind.starts_with("text/plain; version=0.0.4"), "{kind}");
    String::from_utf8(page.body).unwrap()
}

fn holds(page: &str, line: &str) {
    assert!(page.lines().any(|l| l == line), "no '{line}' in:\n{page}");
}

/// Every service answers for its health, on its own port and on its counters', and says why it
/// is not healthy once its store is no longer in its place.
#[tokio::test(flavor = "multi_thread")]
async fn every_service_answers_for_its_health() {
    for kind in KINDS {
        let dir = scratch(kind.name());
        let running = run(kind, &config(&dir, json!({}))).await.unwrap();
        let service = kind.name();
        for port in [running.http, running.metrics.unwrap()] {
            for method in ["GET", "HEAD"] {
                assert_eq!(ask(port, method, "/health").await.status, 204, "{service}");
            }
        }
        let page = counters(&running).await;
        holds(
            &page,
            &format!("openkeri_healthy{{service=\"{service}\"}} 1"),
        );
        // The counters are not on the port the public reaches.
        assert_ne!(ask(running.http, "GET", "/metrics").await.status, 200);

        // Windows does not remove a file that is open.
        if cfg!(unix) {
            std::fs::remove_file(dir.join("state.redb")).unwrap();
            for port in [running.http, running.metrics.unwrap()] {
                let ill = ask(port, "GET", "/health").await;
                assert_eq!(ill.status, 503, "{service}");
                assert!(ill.reason().contains("state.redb"), "{}", ill.reason());
            }
            holds(
                &counters(&running).await,
                &format!("openkeri_healthy{{service=\"{service}\"}} 0"),
            );
        }
        running.stop().await;
    }
}

/// A ledger registrar is not healthy where its ledger file cannot be written or was cut short,
/// and is again once the file is put right.
#[tokio::test(flavor = "multi_thread")]
async fn a_ledger_registrars_health_is_its_ledger_files_too() {
    let dir = scratch("ledger-file");
    let path = dir.join("ledger.jsonl");
    let entry = Entry {
        pre: "EIdentifier".into(),
        sn: 0,
        said: "EDigest".into(),
    };
    let mut ledger = FileLedger::open(&path).unwrap();
    ledger.check().unwrap();
    ledger.anchor(&entry).unwrap();
    ledger.check().unwrap();

    let running = run(Kind::Ledger, &config(&dir, json!({}))).await.unwrap();
    assert_eq!(ask(running.http, "GET", "/health").await.status, 204);
    holds(
        &counters(&running).await,
        "openkeri_ledger_due{service=\"ledger\"} 0",
    );
    let whole = std::fs::read(&path).unwrap();
    std::fs::write(&path, b"").unwrap();
    let ill = ask(running.http, "GET", "/health").await;
    assert_eq!(ill.status, 503);
    assert!(ill.reason().contains("shorter"), "{}", ill.reason());
    std::fs::write(&path, &whole).unwrap();
    assert_eq!(ask(running.http, "GET", "/health").await.status, 204);
    std::fs::remove_file(&path).unwrap();
    let ill = ask(running.http, "GET", "/health").await;
    assert!(ill.reason().contains("ledger file"), "{}", ill.reason());
    running.stop().await;
}

/// The counters follow what a witness does: each request by its port and status, streams,
/// events accepted and events that wait. Health is not counted.
#[tokio::test(flavor = "multi_thread")]
async fn a_witness_counts_what_it_does() {
    let dir = scratch("counts");
    let settings = json!({ "tcp": "127.0.0.1:0", "codes": true, "admission": "127.0.0.1:0" });
    let running = run(Kind::Witness, &config(&dir, settings)).await.unwrap();
    let fresh = counters(&running).await;
    assert!(!fresh.contains("requests_total"), "{fresh}");
    assert!(!fresh.contains("rounds_total"), "{fresh}");
    holds(&fresh, "openkeri_logs{service=\"witness\"} 0");
    holds(
        &fresh,
        "openkeri_events_accepted_total{service=\"witness\",log=\"key\"} 0",
    );

    let (first, second) = (
        Signer::from_seed(&[1; 32], true),
        Signer::from_seed(&[2; 32], true),
    );
    let signed = |event: openkeri::event::Event| {
        let signature = first.sign_indexed(&event.raw, 0);
        Message::new(event, vec![signature])
    };
    let icp = incept(&Inception::single(
        &first.public_key(),
        &key_digest(&second.public_key()),
    ))
    .unwrap();
    let ixn = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let late = interact(icp.pre(), 2, ixn.said(), vec![]).unwrap();
    let client = Client::new().timeout(Duration::from_secs(5));
    let at = format!("http://{}/", running.http);
    client.post(&at, &signed(icp), None).await.unwrap();
    client.post(&at, &signed(late), None).await.unwrap();
    assert_eq!(ask(running.http, "GET", "/nothing").await.status, 404);
    let admission = running.admission.unwrap();
    assert_eq!(ask(admission, "GET", "/health").await.status, 204);
    assert_eq!(ask(admission, "GET", "/witnesses").await.status, 200);

    let page = counters(&running).await;
    for line in [
        "openkeri_requests_total{service=\"witness\",port=\"http\",status=\"204\"} 2",
        "openkeri_requests_total{service=\"witness\",port=\"http\",status=\"404\"} 1",
        "openkeri_requests_total{service=\"witness\",port=\"admission\",status=\"200\"} 1",
        "openkeri_streams_total{service=\"witness\"} 0",
        "openkeri_logs{service=\"witness\"} 1",
        "openkeri_events_accepted_total{service=\"witness\",log=\"key\"} 1",
        "openkeri_events_accepted_total{service=\"witness\",log=\"registry\"} 0",
        "openkeri_escrowed{service=\"witness\",log=\"key\"} 1",
        "openkeri_escrowed{service=\"witness\",log=\"registry\"} 0",
    ] {
        holds(&page, line);
    }
    // Each line is a comment or one sample: a name, its labels and a whole number.
    for line in page.lines().filter(|l| !l.starts_with('#')) {
        let (name, value) = line.rsplit_once(' ').unwrap();
        assert!(
            name.starts_with("openkeri_") && name.ends_with('}'),
            "{line}"
        );
        value.parse::<u64>().unwrap();
    }

    // The event that was missing comes over a direct connection, and the one that waited with it.
    let tcp = format!("tcp://{}", running.tcp.unwrap());
    let stream = signed(ixn).encode_bytes().unwrap();
    openkeri_net::tcp::exchange(&tcp, &stream, Duration::from_millis(500))
        .await
        .unwrap();
    let page = counters(&running).await;
    let streams = "openkeri_streams_total{service=\"witness\"} ";
    let taken = page.lines().find_map(|l| l.strip_prefix(streams)).unwrap();
    assert_ne!(taken, "0");
    holds(
        &page,
        "openkeri_events_accepted_total{service=\"witness\",log=\"key\"} 3",
    );
    holds(
        &page,
        "openkeri_escrowed{service=\"witness\",log=\"key\"} 0",
    );
    running.stop().await;

    // The events accepted go on from the store, and the requests start again.
    let running = run(Kind::Witness, &config(&dir, json!({}))).await.unwrap();
    let page = counters(&running).await;
    holds(
        &page,
        "openkeri_events_accepted_total{service=\"witness\",log=\"key\"} 3",
    );
    assert!(!page.contains("requests_total"), "{page}");
    running.stop().await;
}

/// A request the server refuses by itself is counted too: one over the count of connections, and
/// one whose body is too large.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_over_the_count_is_counted_as_refused() {
    let settings = json!({ "limits": { "connections": 1 } });
    let dir = scratch("over");
    let running = run(Kind::Registrar, &config(&dir, settings)).await.unwrap();
    let held = tokio::net::TcpStream::connect(running.http).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(ask(running.http, "GET", "/health").await.status, 503);
    drop(held);
    holds(
        &counters(&running).await,
        "openkeri_requests_total{service=\"registrar\",port=\"http\",status=\"503\"} 1",
    );

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut large = tokio::net::TcpStream::connect(running.http).await.unwrap();
    let head = b"PUT / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999\r\n\r\n";
    large.write_all(head).await.unwrap();
    let mut answer = String::new();
    large.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 413"), "{answer}");
    holds(
        &counters(&running).await,
        "openkeri_requests_total{service=\"registrar\",port=\"http\",status=\"413\"} 1",
    );
    running.stop().await;
}

/// A watcher and an observer count the rounds they make.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_that_fetches_counts_its_rounds() {
    let nowhere = "http://127.0.0.1:1/";
    for (kind, settings) in [
        (
            Kind::Watcher,
            json!({ "watch": [format!("{nowhere}oobi/EIdentifier")] }),
        ),
        (
            Kind::Observer,
            json!({ "follow": [{ "url": nowhere, "issuers": ["EIssuer"] }] }),
        ),
    ] {
        let mut settings = settings;
        settings["every"] = json!(0.05);
        let running = run(kind, &config(&scratch("rounds"), settings))
            .await
            .unwrap();
        let start = format!("openkeri_rounds_total{{service=\"{}\"}} ", kind.name());
        let mut rounds = 0;
        for _ in 0..100 {
            let page = counters(&running).await;
            let line = page.lines().find_map(|l| l.strip_prefix(&start)).unwrap();
            rounds = line.parse::<u64>().unwrap();
            if rounds >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(rounds >= 2, "{} made {rounds} rounds", kind.name());
        // A peer out of reach is no fault of the service.
        assert_eq!(ask(running.http, "GET", "/health").await.status, 204);
        running.stop().await;
    }
}

async fn health_command(path: PathBuf) -> Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_openkeri-serve"))
            .args(["health", path.to_str().unwrap()])
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

/// `openkeri-serve health` ends with 0 where the service that runs from the configuration is
/// healthy, and with 1 and the reason where it is not or does not run; over HTTPS it takes the
/// certificate the configuration names and no other.
#[tokio::test(flavor = "multi_thread")]
async fn the_binary_asks_a_running_service_for_its_health() {
    for secure in [false, true] {
        let dir = scratch("probe");
        std::fs::write(dir.join("tls.der"), CERTIFICATE).unwrap();
        std::fs::write(dir.join("tls.key"), KEY).unwrap();
        // The port is one that was free a moment ago: the command reads it from the file.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let mut settings =
            json!({ "store": "state.redb", "http": format!("0.0.0.0:{port}"), "every": 1 });
        if secure {
            settings["tls"] = json!({ "certificate": "tls.der", "key": "tls.key" });
        }
        let path = dir.join("config.json");
        std::fs::write(&path, settings.to_string()).unwrap();
        let running = run(Kind::Registrar, &Config::read(&path).unwrap())
            .await
            .unwrap();
        let healthy = health_command(path.clone()).await;
        let said = String::from_utf8_lossy(&healthy.stderr).into_owned();
        assert_eq!(healthy.status.code(), Some(0), "{said}");

        if secure {
            let mut other = CERTIFICATE.to_vec();
            *other.last_mut().unwrap() ^= 1;
            std::fs::write(dir.join("other.der"), other).unwrap();
            settings["tls"]["certificate"] = json!("other.der");
            let config = Config::parse(&settings.to_string(), Some(&dir)).unwrap();
            let refused = tokio::task::spawn_blocking(move || probe(&config));
            assert!(refused.await.unwrap().is_err());
        }
        if cfg!(unix) {
            std::fs::remove_file(dir.join("state.redb")).unwrap();
            let ill = health_command(path.clone()).await;
            let said = String::from_utf8_lossy(&ill.stderr).into_owned();
            assert_eq!(ill.status.code(), Some(1));
            assert!(
                said.contains("not healthy: 503") && said.contains("state.redb"),
                "{said}"
            );
        }
        running.stop().await;
        let gone = health_command(path).await;
        assert_eq!(gone.status.code(), Some(1));
    }
}

/// A port given as 0 is another one on each start, so there is nothing to ask.
#[test]
fn a_service_with_no_fixed_port_cannot_be_asked() {
    let config = config(&scratch("portless"), json!({}));
    assert!(probe(&config).unwrap_err().0.contains("port 0"));
}

/// A key held elsewhere: it takes its time over each signature, or does not sign at all.
struct Elsewhere {
    signer: Signer,
    takes: Duration,
    away: Arc<AtomicBool>,
}

impl Sign for Elsewhere {
    fn public_key(&self) -> String {
        self.signer.public_key()
    }
    fn sign(&self, message: &[u8]) -> openkeri::Result<Vec<u8>> {
        std::thread::sleep(self.takes);
        match self.away.load(Ordering::Relaxed) {
            true => Err(openkeri::Error("the key service timed out".into())),
            false => Ok(self.signer.sign(message)),
        }
    }
}

fn elsewhere(takes: Duration) -> (Elsewhere, Arc<AtomicBool>) {
    let away = Arc::new(AtomicBool::new(false));
    let signer = Signer::from_seed(&[101; 32], false);
    let key = Elsewhere {
        signer,
        takes,
        away: away.clone(),
    };
    (key, away)
}

/// Each service that has a key takes one held elsewhere, and says so where it does not sign as
/// the service starts.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_signs_with_a_key_held_elsewhere() {
    let urls = json!({ "key": null, "urls": ["http://127.0.0.1:1/"] });
    for kind in [Kind::Witness, Kind::Watcher, Kind::Ledger] {
        let dir = scratch("elsewhere");
        let (key, _) = elsewhere(Duration::ZERO);
        let own = key.public_key();
        let running = run_with_key(kind, &config(&dir, urls.clone()), key)
            .await
            .unwrap();
        assert_eq!(running.identifier.as_deref(), Some(own.as_str()));
        let introduction = ask(running.http, "GET", &format!("/oobi/{own}/controller")).await;
        assert_eq!(introduction.status, 200, "{}", kind.name());
        running.stop().await;

        let (key, away) = elsewhere(Duration::ZERO);
        away.store(true, Ordering::Relaxed);
        let dir = scratch("away");
        let refused = run_with_key(kind, &config(&dir, urls.clone()), key).await;
        let error = refused.err().expect("the key does not sign");
        assert!(error.0.contains("timed out"), "{error}");
    }
    let dir = scratch("two-keys");
    let (key, _) = elsewhere(Duration::ZERO);
    let refused = run_with_key(Kind::Witness, &config(&dir, json!({})), key).await;
    assert!(refused.is_err());
    let (key, _) = elsewhere(Duration::ZERO);
    let refused = run_with_key(Kind::Observer, &config(&dir, urls), key).await;
    assert!(refused.is_err());
}

/// While a key takes its time over a signature, the service still answers for its health, on a
/// runtime with one thread too; a key that does not sign is a `503` in the counters.
#[tokio::test]
async fn a_slow_key_does_not_hold_up_the_health_route() {
    let dir = scratch("slow");
    let (key, away) = elsewhere(Duration::from_secs(1));
    let witness = key.public_key();
    let settings = config(&dir, json!({ "key": null }));
    let running = run_with_key(Kind::Witness, &settings, key).await.unwrap();
    let icp = incept(&Inception {
        witnesses: vec![witness],
        witness_threshold: 1u64.into(),
        ..Inception::single(
            &Signer::from_seed(&[1; 32], true).public_key(),
            &key_digest(&Signer::from_seed(&[2; 32], true).public_key()),
        )
    })
    .unwrap();
    let signature = Signer::from_seed(&[1; 32], true).sign_indexed(&icp.raw, 0);
    let post =
        openkeri::http::post(&Message::new(icp, vec![signature]), None, "/receipts").unwrap();
    let url = format!("http://{}/", running.http);
    let send = |post: Request, url: String| async move {
        let client = Client::new().timeout(Duration::from_secs(10));
        client.send(&url, &post).await.unwrap()
    };

    let receipt = tokio::spawn(send(post.clone(), url.clone()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let health = ask(running.http, "GET", "/health").await;
    assert_eq!(health.status, 204);
    assert!(!receipt.is_finished(), "the health route waited on the key");
    assert_eq!(receipt.await.unwrap().status, 200);

    away.store(true, Ordering::Relaxed);
    assert_eq!(send(post, url).await.status, 503);
    let page = counters(&running).await;
    holds(
        &page,
        "openkeri_requests_total{service=\"witness\",port=\"http\",status=\"503\"} 1",
    );
    running.stop().await;
}
