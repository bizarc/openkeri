//! Test plan 3.2: the mutants that cargo-mutants made in `openkeri-serve` (its configuration,
//! its ledger file, the services `run` starts and the binary) and that no other test caught.
//! Each test below holds the crate to one behaviour that a mutant of it changes, through the
//! library as a host uses it or through the binary as an operator runs it. The mutants no test
//! can catch, because they change nothing anyone can observe, are listed with the reason at the
//! end of the file.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{incept, interact, Endorsement, Event, Format, Inception, Message};
use openkeri::http::{Introduced, Request};
use openkeri::kel::Log;
use openkeri::keys::{key_digest, Signer};
use openkeri::ledger::{Entry, Ledger};
use openkeri::mailbox;
use openkeri::routed::{self, Heading};
use openkeri_net::Client;
use openkeri_serve::{new_key, read_key, run, Config, FileLedger, Kind, Running};
use serde_json::{json, Value};

const NOW: &str = "2026-12-07T10:00:00.000000+00:00";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// A directory of its own for one test, under the system's temporary directory.
fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "openkeri-serve-mutants-{}-{}-{name}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(dir: &Path, settings: Value) -> Config {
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

/// Whether `check` comes true within six seconds.
async fn eventually(mut check: impl AsyncFnMut() -> bool) -> bool {
    for _ in 0..60 {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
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

    fn interact(&mut self) -> Message {
        let ixn = interact(&self.pre, self.sn + 1, &self.prior, vec![]).unwrap();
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

    /// A reply at `route`, signed.
    fn reply(&self, route: &str, a: Value) -> Message {
        let heading = Heading {
            sender: &self.pre,
            dt: NOW,
            route,
        };
        let Value::Object(a) = a else {
            panic!("the attributes are a map")
        };
        self.sign(routed::reply(heading, a, Format::V1).unwrap())
    }
}

// The configuration.

/// A mailbox limit of 0 turns the limit off, a positive one is kept, and a negative one is
/// refused.
#[test]
fn a_mailbox_limit_of_zero_is_no_limit() {
    let parse = |mailbox: Value| {
        Config::parse(
            &json!({ "store": "s", "http": "h", "mailbox": mailbox }).to_string(),
            None,
        )
    };
    let off = parse(json!({ "days": 0, "megabytes": 0.0 })).unwrap();
    assert_eq!((off.mailbox_age, off.mailbox_bytes), (None, None));
    let set = parse(json!({ "days": 1, "megabytes": 0.5 })).unwrap();
    assert_eq!(set.mailbox_age, Some(Duration::from_secs(86_400)));
    assert_eq!(set.mailbox_bytes, Some(524_288));
    for wrong in [json!({ "days": -1 }), json!({ "megabytes": -0.5 })] {
        assert!(parse(wrong).is_err());
    }
}

/// `log` is true or false, and true turns the log on.
#[test]
fn the_log_setting_is_true_or_false() {
    let parse = |log: Value| {
        Config::parse(
            &json!({ "store": "s", "http": "h", "log": log }).to_string(),
            None,
        )
    };
    assert!(parse(json!(true)).unwrap().log);
    assert!(!parse(json!(false)).unwrap().log);
    assert!(
        !Config::parse(r#"{"store": "s", "http": "h"}"#, None)
            .unwrap()
            .log
    );
    assert!(parse(json!("yes")).is_err());
}

/// A relative path is taken under the configuration's directory, and an absolute one as it is.
#[test]
fn a_relative_path_is_under_the_configurations_directory() {
    let dir = scratch("paths");
    let absolute = dir.join("elsewhere").join("ledger.jsonl");
    std::fs::write(
        dir.join("config.json"),
        json!({ "store": "state.redb", "http": "h", "ledger": absolute }).to_string(),
    )
    .unwrap();
    let read = Config::read(dir.join("config.json")).unwrap();
    assert_eq!(read.store, dir.join("state.redb"));
    assert_eq!(read.ledger, Some(absolute));
}

// The ledger file.

/// A ledger with an entry is not empty.
#[test]
fn a_ledger_with_an_entry_is_not_empty() {
    let path = scratch("ledger-empty").join("ledger.jsonl");
    let mut ledger = FileLedger::open(&path).unwrap();
    assert!(ledger.is_empty());
    ledger
        .anchor(&Entry {
            pre: "EIdentifier".into(),
            sn: 0,
            said: "EDigest".into(),
        })
        .unwrap();
    assert!(!ledger.is_empty());
    assert!(!FileLedger::open(&path).unwrap().is_empty());
}

/// A reader is told when the file was cut short under it, keeps what it read, and holds no
/// line past its end.
#[test]
fn a_ledger_cut_short_is_refused_and_holds_nothing_past_its_end() {
    let path = scratch("ledger-cut").join("ledger.jsonl");
    let mut ledger = FileLedger::open(&path).unwrap();
    let mut references = Vec::new();
    for sn in 0..2u128 {
        let found = ledger
            .anchor(&Entry {
                pre: "EIdentifier".into(),
                sn,
                said: format!("EDigest{sn}"),
            })
            .unwrap();
        references.push(found.reference().unwrap().to_string());
    }
    let mut reader = FileLedger::open(&path).unwrap();
    assert_eq!(reader.len(), 2);
    // A reference to the place one past the last line is not held, whatever its digest.
    let (_, digest) = references[1].split_once(':').unwrap();
    assert!(!reader.holds(&format!("2:{digest}")));
    assert!(reader.holds(&references[1]));

    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, format!("{}\n", text.lines().next().unwrap())).unwrap();
    let cut = reader.refresh().err().unwrap();
    assert!(cut.0.contains("no longer begins"), "{cut}");
    assert_eq!(reader.len(), 2);
}

// The services.

/// `wait` runs as long as the service's server does.
#[tokio::test(flavor = "multi_thread")]
async fn waiting_on_a_running_service_does_not_end_while_it_serves() {
    let running = run(
        Kind::Registrar,
        &config(
            &scratch("wait"),
            json!({ "mailbox": { "days": 0, "megabytes": 0 } }),
        ),
    )
    .await
    .unwrap();
    let at = url(&running);
    let waiting = tokio::spawn(running.wait());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!waiting.is_finished(), "wait ended while the server ran");
    // And it still answers.
    let answer = client()
        .send(&at, &Request::get("/nothing-here"))
        .await
        .unwrap();
    assert_eq!(answer.status, 404);
    waiting.abort();
}

/// A service whose TLS files cannot be read does not start without them.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_with_tls_files_that_cannot_be_read_does_not_start() {
    let refused = run(
        Kind::Registrar,
        &config(
            &scratch("tls"),
            json!({ "tls": { "certificate": "missing.der", "key": "missing-key.der" } }),
        ),
    )
    .await
    .err()
    .unwrap();
    assert!(refused.0.contains("could not be read"), "{refused}");
}

/// A witness with an admission port but without codes does not start, even with its key.
#[tokio::test(flavor = "multi_thread")]
async fn a_witness_without_codes_has_no_admission_port() {
    let dir = scratch("admission");
    new_key(dir.join("witness.key")).unwrap();
    let refused = run(
        Kind::Witness,
        &config(
            &dir,
            json!({ "key": "witness.key", "admission": "127.0.0.1:0" }),
        ),
    )
    .await
    .err()
    .unwrap();
    assert!(refused.0.contains("'admission'"), "{refused}");
}

/// A witness's introduction gives its URLs and says, signed, that it is its own controller.
#[tokio::test(flavor = "multi_thread")]
async fn a_witness_introduces_itself_as_its_own_controller() {
    let dir = scratch("introduced");
    let own = new_key(dir.join("witness.key")).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let at = format!("http://127.0.0.1:{port}/");
    let witness = run(
        Kind::Witness,
        &config(
            &dir,
            json!({ "key": "witness.key", "http": format!("127.0.0.1:{port}"), "urls": [at] }),
        ),
    )
    .await
    .unwrap();
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    let oobi = Oobi::parse(&format!("{at}oobi/{own}/controller")).unwrap();
    let introduced = client()
        .introduce(&oobi, &mut log, &mut endpoints)
        .await
        .unwrap();
    assert!(matches!(introduced, Introduced::Endpoints(_)));
    assert_eq!(
        endpoints.authorized(&own, "controller", &log).unwrap(),
        vec![own.clone()]
    );
    witness.stop().await;
}

/// A watcher follows what a controller asks it to watch as well as what its settings name,
/// and asks the identifier's witnesses for its log: an identifier it was asked to watch
/// without an introduction is followed through the witnesses its log names.
#[tokio::test(flavor = "multi_thread")]
async fn a_watcher_asks_the_witnesses_of_what_it_was_asked_to_watch() {
    let dir = scratch("witness-of-watched");
    let own = new_key(dir.join("witness.key")).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let at = format!("http://127.0.0.1:{port}/");
    let witness = run(
        Kind::Witness,
        &config(
            &dir,
            json!({ "key": "witness.key", "http": format!("127.0.0.1:{port}"), "urls": [at] }),
        ),
    )
    .await
    .unwrap();
    let client = client();
    // `named` is in the watcher's settings; `asked` is what a controller asks it to watch.
    let named = Controller::new(1, vec![own.clone()]);
    let mut asked = Controller::new(5, vec![own.clone()]);
    for controller in [&named, &asked] {
        client.post(&at, &controller.sent[0], None).await.unwrap();
    }
    let asker = Controller::new(9, vec![]);

    let dir = scratch("watcher");
    new_key(dir.join("watcher.key")).unwrap();
    let watcher = run(
        Kind::Watcher,
        &config(
            &dir,
            json!({
                "key": "watcher.key",
                "watch": [format!("{at}oobi/{}/witness/{own}", named.pre)],
                "controllers": [asker.pre],
                "every": 0.2,
            }),
        ),
    )
    .await
    .unwrap();
    let watching = url(&watcher);
    let wat = watcher.identifier.clone().unwrap();
    let holds = |pre: &str, sn: u128| {
        let (client, watching, pre) = (client.clone(), watching.clone(), pre.to_string());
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
    // Through the introduction it is given, it learns the witness's URL.
    assert!(
        holds(&named.pre, 0).await,
        "the watcher holds what it names"
    );

    // It is handed the inception of `asked`, receipted, and asked to watch it, with no
    // introduction.
    for message in client.log(&at, &asked.pre, None).await.unwrap() {
        client.post(&watching, &message, None).await.unwrap();
    }
    let mut requests = asker.sent.clone();
    requests.push(asker.reply(
        &format!("/watcher/{wat}/add"),
        json!({ "cid": asker.pre, "oid": asked.pre }),
    ));
    for message in requests {
        let posted = client.post(&watching, &message, None).await.unwrap();
        assert!(posted.status < 300, "{}", posted.reason());
    }
    assert!(holds(&asked.pre, 0).await);

    // A later event, sent to the witness alone, reaches the watcher from the witness.
    let ixn = asked.interact();
    client.post(&at, &ixn, None).await.unwrap();
    assert!(
        holds(&asked.pre, 1).await,
        "the watcher holds the interaction"
    );
    watcher.stop().await;
    witness.stop().await;
}

// The binary.

const BINARY: &str = env!("CARGO_BIN_EXE_openkeri-serve");

fn binary(arguments: &[&str]) -> Output {
    Command::new(BINARY).args(arguments).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// `key` makes a key file and prints the identifier that signs with it; a second time on the
/// same file it fails, and says why.
#[test]
fn the_binary_makes_a_key_file_once() {
    let path = scratch("binary-key").join("service.key");
    let made = binary(&["key", path.to_str().unwrap()]);
    assert!(made.status.success(), "{}", text(&made.stderr));
    assert_eq!(
        text(&made.stdout).trim(),
        read_key(&path).unwrap().public_key()
    );
    let again = binary(&["key", path.to_str().unwrap()]);
    assert_eq!(again.status.code(), Some(1));
    assert!(text(&again.stderr).starts_with("openkeri-serve: "));
}

/// Help is printed on standard output; a call it does not know gets the usage on standard
/// error and the exit status 2.
#[test]
fn the_binary_prints_its_usage() {
    for asked in ["help", "--help", "-h"] {
        let help = binary(&[asked]);
        assert!(help.status.success(), "{asked}");
        assert!(text(&help.stdout).contains("openkeri-serve key <file>"));
    }
    for wrong in [&[][..], &["juror", "config.json"], &["witness"]] {
        let refused = binary(wrong);
        assert_eq!(refused.status.code(), Some(2), "{wrong:?}");
        assert!(text(&refused.stderr).contains("openkeri-serve key <file>"));
        assert!(refused.stdout.is_empty());
    }
}

/// A service whose configuration cannot be read fails with the reason, and the exit status 1.
#[test]
fn the_binary_says_why_a_service_did_not_start() {
    let missing = scratch("binary-missing").join("config.json");
    let failed = binary(&["witness", missing.to_str().unwrap()]);
    assert_eq!(failed.status.code(), Some(1));
    let said = text(&failed.stderr);
    assert!(
        said.starts_with("openkeri-serve: ") && said.contains("could not be read"),
        "{said}"
    );
}

/// The binary running a service, and the lines it writes to standard error.
struct Serving {
    child: Child,
    lines: mpsc::Receiver<String>,
    seen: Vec<String>,
}

impl Serving {
    fn start(kind: &str, config: &Path) -> Self {
        let mut child = Command::new(BINARY)
            .args([kind, config.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (send, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            lines,
            seen: Vec::new(),
        }
    }

    /// The first line it wrote that `wanted` takes, waiting up to ten seconds for it.
    fn line(&mut self, wanted: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(line) = self.seen.iter().find(|line| wanted(line)) {
                return line.clone();
            }
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) => self.seen.push(line),
                Err(_) => panic!("no such line; it wrote {:#?}", self.seen),
            }
        }
    }

    /// The address after `prefix` on the line that starts with it.
    fn address(&mut self, prefix: &str) -> String {
        let line = self.line(|line| line.starts_with(prefix));
        line[prefix.len()..].to_string()
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The binary runs a witness from its configuration until it is stopped. With `log` on, each
/// request is written to standard error on one line: the method, the path, the type of each
/// message in brackets and its route in parentheses where it has them, the status, and the
/// reason where it was refused; and each stream on a direct connection with how much went
/// back. A mailbox query is still held open, and a stream still answered, as without the log.
#[tokio::test(flavor = "multi_thread")]
async fn the_binary_runs_a_witness_that_logs_each_request() {
    let dir = scratch("binary-witness");
    let own = new_key(dir.join("witness.key")).unwrap();
    std::fs::write(
        dir.join("config.json"),
        json!({
            "store": "state.redb", "key": "witness.key", "http": "127.0.0.1:0",
            "tcp": "127.0.0.1:0", "hold": 3, "log": true,
        })
        .to_string(),
    )
    .unwrap();
    let mut serving = Serving::start("witness", &dir.join("config.json"));
    let at = format!(
        "http://{}/",
        serving.address("witness listening on http://")
    );
    let tcp = format!("tcp://{}", serving.address("witness listening on tcp://"));
    assert_eq!(serving.address("identifier "), own);
    let client = client();

    // An event, accepted: its type, no route, and no reason.
    let mut controller = Controller::new(1, vec![own.clone()]);
    let posted = client.post(&at, &controller.sent[0], None).await.unwrap();
    assert_eq!(posted.status, 204);
    let line = serving.line(|line| line.contains("[icp]"));
    assert!(line.starts_with("POST /"), "{line}");
    assert!(line.ends_with("-> 204"), "{line}");
    assert!(!line.contains('('), "{line}");

    // A request with no message: neither brackets nor parentheses, and the reason it was
    // refused.
    let refused = client
        .send(&at, &Request::get("/nothing-here"))
        .await
        .unwrap();
    assert!(refused.status >= 400);
    let reason = refused.reason();
    assert!(!reason.is_empty());
    let line = serving.line(|line| line.starts_with("GET /nothing-here"));
    assert!(
        line.ends_with(&format!("-> {} {}", refused.status, text(&refused.body))),
        "{line}"
    );
    assert!(line.contains(&reason) && !line.contains('['), "{line}");

    // A mailbox query: its type and its route. The connection is held open, and a receipt made
    // after it was answered arrives on it.
    let mut places: BTreeMap<String, u64> = [("/receipt".to_string(), 0)].into();
    let quiet = Duration::from_millis(300);
    let first = client
        .mailbox(&at, &controller.reads(&own, &places), quiet)
        .await
        .unwrap();
    assert_eq!(first.len(), 1);
    mailbox::read(&mut places, &first);
    let query = controller.reads(&own, &places);
    let route = serde_json::from_slice::<Value>(&query.event.raw).unwrap()["r"]
        .as_str()
        .unwrap()
        .to_string();
    let line = serving.line(|line| line.contains("[qry]"));
    assert!(line.contains(&format!("[qry] ({route}) -> 200")), "{line}");
    let waiting = {
        let (client, at) = (client.clone(), at.clone());
        tokio::spawn(async move { client.mailbox(&at, &query, quiet).await })
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    let ixn = controller.interact();
    assert_eq!(client.post(&at, &ixn, None).await.unwrap().status, 204);
    let later = waiting.await.unwrap().unwrap();
    assert_eq!(later.len(), 1, "the receipt arrives on the held connection");

    // A stream on a direct connection is answered with the receipt, and logged with its size.
    let ixn = controller.interact();
    let back =
        openkeri_net::tcp::exchange(&tcp, &ixn.encode_bytes().unwrap(), Duration::from_secs(5))
            .await
            .unwrap();
    assert_eq!(Message::parse_bytes(&back).unwrap()[0].event.ilk(), "rct");
    let line = serving.line(|line| line.starts_with("stream "));
    assert_eq!(line, format!("stream [ixn] -> {} bytes", back.len()));
}

// Mutants of openkeri-serve that no test can catch, and why (cargo-mutants 27.1.0,
// 21 December 2026): none remain. Two were equivalent because of redundant code, which was
// removed instead of listed here:
//
// - config.rs `limit`: `Some(0.0)` was matched before the guard `n > 0.0`, so `>` with `>=`
//   changed nothing. The guard is now `n >= 0.0`, and `n > 0.0` decides between no limit and
//   a limit (`a_mailbox_limit_of_zero_is_no_limit`).
// - config.rs `Config::parse`: the guard `Path::new(text).is_relative()` before `base.join`
//   never changed a path, since `Path::join` with an absolute path gives that path. The guard
//   is gone (`a_relative_path_is_under_the_configurations_directory`).
