//! Test plan 5.4 for the services: many mailbox queries held open at once, connections over
//! the limit, a process with no file descriptor to spare, and the `limits` setting. The
//! servers' own faults are tested in `openkeri-net/tests/faults.rs`.
//!
//! What is measured is printed: run with `--nocapture` to see it.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use openkeri::event::{incept, interact, Endorsement, Event, Inception, Message};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox;
use openkeri_net::{Client, Limits, LIMITS};
use openkeri_serve::{new_key, run, Config, Kind, Running};
use serde_json::{json, Value};

const NOW: &str = "2026-12-21T10:00:00.000000+00:00";

/// The most any one step of a test may take: a hang fails the test instead of stopping it.
const HARD: Duration = Duration::from_secs(30);

async fn within<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(HARD, future).await.expect("no hang")
}

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "openkeri-faults-{}-{}-{name}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(dir: &std::path::Path, settings: Value) -> Config {
    let mut settings = settings;
    settings["store"] = json!("state.redb");
    settings["http"] = json!("127.0.0.1:0");
    Config::parse(&settings.to_string(), Some(dir)).unwrap()
}

fn url(running: &Running) -> String {
    format!("http://{}/", running.http)
}

fn tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// A controller with one key, witnessed by one witness.
struct Controller {
    pre: String,
    sn: u128,
    prior: String,
    inception: Message,
}

impl Controller {
    fn new(witness: &str) -> Self {
        let event = incept(&Inception {
            witnesses: vec![witness.into()],
            witness_threshold: 1,
            ..Inception::single(
                &signer(1).public_key(),
                &key_digest(&signer(2).public_key()),
            )
        })
        .unwrap();
        let signature = signer(1).sign_indexed(&event.raw, 0);
        Self {
            pre: event.pre().into(),
            sn: 0,
            prior: event.said().into(),
            inception: Message::new(event, vec![signature]),
        }
    }

    fn interact(&mut self) -> Message {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, vec![]).unwrap();
        self.sn += 1;
        self.prior = ixn.said().into();
        let signature = signer(1).sign_indexed(&ixn.raw, 0);
        Message::new(ixn, vec![signature])
    }

    fn sign(&self, event: Event) -> Message {
        let mut message = Message::new(event.clone(), vec![]);
        message.endorsements.push(Endorsement {
            pre: self.pre.clone(),
            at: None,
            signatures: vec![signer(1).sign_indexed(&event.raw, 0)],
        });
        message
    }

    fn reads(&self, host: &str, places: &BTreeMap<String, u64>) -> Message {
        self.sign(mailbox::query(&self.pre, NOW, &self.pre, host, places).unwrap())
    }
}

/// A witness with a short hold and these limits, and a controller it has a receipt for.
async fn witness(name: &str, hold: f64, limits: Value) -> (Running, Controller, String) {
    let dir = scratch(name);
    let own = new_key(dir.join("witness.key")).unwrap();
    let settings = json!({"key": "witness.key", "hold": hold, "limits": limits});
    let running = run(Kind::Witness, &config(&dir, settings)).await.unwrap();
    let controller = Controller::new(&own);
    let client = Client::new().timeout(Duration::from_secs(5));
    let posted = client
        .post(&url(&running), &controller.inception, None)
        .await;
    assert_eq!(posted.unwrap().status, 204);
    (running, controller, own)
}

/// Starts `count` mailbox queries of the controller's, each read until its connection ends,
/// and gives each one's outcome and how long it took.
fn holders(
    count: usize,
    at: &str,
    query: &Message,
) -> Vec<tokio::task::JoinHandle<(openkeri::Result<Vec<mailbox::Delivery>>, Duration)>> {
    let client = Client::new().timeout(Duration::from_secs(10));
    (0..count)
        .map(|_| {
            let (client, at, query) = (client.clone(), at.to_string(), query.clone());
            tokio::spawn(async move {
                let started = Instant::now();
                // A quiet longer than the hold: each reads until the witness ends the answer.
                let read = client.mailbox(&at, &query, Duration::from_secs(8)).await;
                (read, started.elapsed())
            })
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn many_mailbox_queries_held_at_once_are_each_sent_what_arrives_and_end_with_the_hold() {
    within(async {
        let hold = Duration::from_secs(3);
        let (running, mut controller, own) = witness("holders", 3.0, json!({})).await;
        let at = url(&running);
        let base = tasks();
        let places: BTreeMap<String, u64> = [("/receipt".to_string(), 1)].into();
        let query = controller.reads(&own, &places);
        let client = Client::new().timeout(Duration::from_secs(5));

        // Two hundred readers wait on the mailbox at once.
        let count = 200;
        let started = Instant::now();
        let waiting = holders(count, &at, &query);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let busy = tasks() - base - count;

        // Meanwhile the witness takes an event, whose receipt reaches every reader, and
        // answers others.
        let ixn = controller.interact();
        assert_eq!(client.post(&at, &ixn, None).await.unwrap().status, 204);
        // Two hundred signed queries are verified one after the other, so a request that
        // comes with them waits its turn: a bounded wait, measured here.
        let mut answered = vec![];
        for _ in 0..5 {
            let asked = Instant::now();
            let log = client.log(&at, &controller.pre, None).await;
            answered.push(asked.elapsed());
            assert_eq!(log.unwrap().len(), 2);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(answered.iter().all(|t| *t < Duration::from_secs(2)), "{answered:?}");

        let mut longest = Duration::ZERO;
        for reader in waiting {
            let (read, took) = reader.await.unwrap();
            let read = read.unwrap();
            assert_eq!(read.len(), 1);
            assert_eq!((read[0].topic.as_str(), read[0].place), ("/receipt", 1));
            longest = longest.max(took);
        }
        // Each ends with its hold, measured from when it was asked.
        assert!(longest >= hold, "{longest:?}");
        assert!(longest < hold + Duration::from_secs(4), "{longest:?}");
        let all = started.elapsed();

        // With nothing new, two hundred more end empty with their hold, and nothing of them
        // stays.
        let places: BTreeMap<String, u64> = [("/receipt".to_string(), 2)].into();
        let query = controller.reads(&own, &places);
        let mut longest_empty = Duration::ZERO;
        for reader in holders(count, &at, &query) {
            let (read, took) = reader.await.unwrap();
            assert!(read.unwrap().is_empty());
            assert!(took >= hold, "{took:?}");
            longest_empty = longest_empty.max(took);
        }
        assert!(longest_empty < hold + Duration::from_secs(4), "{longest_empty:?}");
        let started = Instant::now();
        while tasks() > base {
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "{} tasks",
                tasks()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        println!(
            "{count} mailbox queries held at once: {busy} server tasks; other requests \
             answered in {answered:?}, 100 ms apart; each sent the receipt and ended within {longest:?} \
             ({all:?} for all); {count} more ended empty within {longest_empty:?}; tasks back \
             to {base}"
        );
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_query_over_the_count_of_connections_is_refused_with_a_reason() {
    within(async {
        let (running, controller, own) =
            witness("over", 2.0, json!({"connections": 20, "head": 5})).await;
        let at = url(&running);
        let places: BTreeMap<String, u64> = [("/receipt".to_string(), 1)].into();
        let query = controller.reads(&own, &places);
        let first = holders(20, &at, &query);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let started = Instant::now();
        for reader in holders(10, &at, &query) {
            let (read, took) = reader.await.unwrap();
            let refused = read.unwrap_err();
            assert_eq!(
                refused.0,
                "the mailbox query was refused: 503 the server has no connection to spare"
            );
            assert!(took < Duration::from_secs(1), "{took:?}");
        }
        assert!(started.elapsed() < Duration::from_secs(1));
        for reader in first {
            assert!(reader.await.unwrap().0.unwrap().is_empty());
        }
        // Their hold over, the places are free again.
        let client = Client::new().timeout(Duration::from_secs(5));
        let answer = client.mailbox(&at, &query, Duration::from_millis(100));
        assert!(answer.await.unwrap().is_empty());
        running.stop().await;
    })
    .await;
}

/// A process with no file descriptor to spare cannot take a connection. It takes it once one is
/// free, and goes on serving. Before, the HTTP server ended on the first such failure and the
/// binary stopped, with a panic as it did.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_service_with_no_file_descriptor_to_spare_goes_on_serving() {
    within(async {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let dir = scratch("descriptors");
        new_key(dir.join("witness.key")).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let settings = json!({
            "store": "state.redb", "key": "witness.key", "http": format!("127.0.0.1:{port}"),
        });
        std::fs::write(dir.join("witness.json"), settings.to_string()).unwrap();
        /// Stopped when dropped, so that a test that fails leaves no service running.
        struct Service(std::process::Child);
        impl Drop for Service {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let service = Command::new("sh")
            .arg("-c")
            .arg("ulimit -n 64 && exec \"$0\" witness \"$1\"")
            .arg(env!("CARGO_BIN_EXE_openkeri-serve"))
            .arg(dir.join("witness.json"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut service = Service(service);
        let mut said = BufReader::new(service.0.stderr.take().unwrap());
        let mut line = String::new();
        said.read_line(&mut line).unwrap();
        assert!(line.contains("listening"), "{line}");
        let lines = std::thread::spawn(move || {
            let mut rest = String::new();
            let _ = std::io::Read::read_to_string(&mut said, &mut rest);
            rest
        });

        // A hundred connections: more than the process has descriptors for.
        let address: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let mut held = Vec::new();
        for _ in 0..100 {
            if let Ok(connection) =
                std::net::TcpStream::connect_timeout(&address, Duration::from_millis(500))
            {
                held.push(connection);
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(
            service.0.try_wait().unwrap().is_none(),
            "the service stopped: {}",
            lines.join().unwrap()
        );
        drop(held);

        // The descriptors free again, it answers.
        let client = Client::new().timeout(Duration::from_secs(2));
        let started = Instant::now();
        let mut answer = client.fetch(&format!("http://{address}/oobi")).await;
        while answer.is_err() && started.elapsed() < Duration::from_secs(10) {
            tokio::time::sleep(Duration::from_millis(100)).await;
            answer = client.fetch(&format!("http://{address}/oobi")).await;
        }
        let answered = answer.map(|a| a.status);
        assert!(answered.is_ok(), "{answered:?}");
        assert!(service.0.try_wait().unwrap().is_none());
        drop(service);
        println!(
            "a witness limited to 64 descriptors, sent 100 connections: still running, and \
             answered {:?} {:?} after they closed",
            answered,
            started.elapsed()
        );
    })
    .await;
}

#[test]
fn the_limits_setting() {
    let dir = scratch("limits");
    let read = |limits: Value| {
        let settings = json!({"store": "s", "http": "h", "limits": limits});
        Config::parse(&settings.to_string(), Some(&dir))
    };
    assert_eq!(read(Value::Null).unwrap().limits, LIMITS);
    assert_eq!(read(json!({})).unwrap().limits, LIMITS);
    let set = read(json!({
        "connections": 10, "head": 1.5, "body": 2, "send": 3, "idle": 4,
    }))
    .unwrap();
    assert_eq!(
        set.limits,
        Limits {
            connections: 10,
            head: Duration::from_millis(1500),
            body: Duration::from_secs(2),
            send: Duration::from_secs(3),
            idle: Duration::from_secs(4),
        }
    );
    let partly = read(json!({"connections": 5})).unwrap().limits;
    assert_eq!(
        partly,
        Limits {
            connections: 5,
            ..LIMITS
        }
    );
    for (limits, why) in [
        (json!({"connections": 0}), "'limits.connections'"),
        (json!({"connections": -1}), "'limits.connections'"),
        (json!({"head": 0}), "'limits.head'"),
        (json!({"body": "long"}), "'limits.body'"),
        (json!({"send": -2}), "'limits.send'"),
        (json!({"wait": 1}), "'limits.wait' is not a setting"),
        (json!(5), "'limits' holds"),
    ] {
        let refused = read(limits.clone()).unwrap_err();
        assert!(refused.0.contains(why), "{limits}: {refused}");
    }
}
