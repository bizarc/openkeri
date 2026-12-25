//! The levels of a service's log, and its log file (step 11 of the order of work, item 6).

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use openkeri::http::Request;
use openkeri_net::Client;
use openkeri_serve::{new_key, Config, Level};
use serde_json::{json, Value};

fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "okl-{}-{}-{name}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// `log` is a level by its name, or true for `requests` and false for `service`; `log_file`
/// is a path under the configuration's directory.
#[test]
fn the_log_has_a_level_and_a_file() {
    let parse = |more: Value| {
        let mut settings = json!({ "store": "s", "http": "h" });
        for (name, value) in more.as_object().unwrap() {
            settings[name] = value.clone();
        }
        Config::parse(&settings.to_string(), Some(Path::new("/etc/witness")))
    };
    let unset = parse(json!({})).unwrap();
    assert_eq!(
        (unset.level, unset.log, unset.log_file),
        (Level::Service, false, None)
    );
    for (given, level) in [
        (json!(false), Level::Service),
        (json!(true), Level::Requests),
        (json!("errors"), Level::Errors),
        (json!("service"), Level::Service),
        (json!("requests"), Level::Requests),
    ] {
        let config = parse(json!({ "log": given })).unwrap();
        assert_eq!(config.level, level);
        assert_eq!(config.log, level == Level::Requests);
    }
    for wrong in [json!("debug"), json!(2), json!(["errors"])] {
        assert!(parse(json!({ "log": wrong })).is_err());
    }
    let filed = parse(json!({ "log_file": "witness.log" })).unwrap();
    assert_eq!(
        filed.log_file,
        Some(PathBuf::from("/etc/witness/witness.log"))
    );
    assert!(parse(json!({ "log_file": 1 })).is_err());
    assert!(Level::Errors < Level::Service && Level::Service < Level::Requests);
}

/// A witness run by the binary, stopped when it is dropped.
struct Serving {
    child: Child,
    port: u16,
}

impl Serving {
    fn start(dir: &Path, log: Value) -> Self {
        new_key(dir.join("witness.key")).unwrap();
        // A port that was free a moment ago.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .unwrap()
            .port();
        let settings = json!({
            "store": "state.redb", "key": "witness.key",
            "http": format!("127.0.0.1:{port}"), "log": log, "log_file": "witness.log",
        });
        std::fs::write(dir.join("config.json"), settings.to_string()).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_openkeri-serve"))
            .arg("witness")
            .arg(dir.join("config.json"))
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let serving = Self { child, port };
        for _ in 0..200 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                return serving;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the witness did not start");
    }

    async fn ask(&self, path: &str) -> u16 {
        Client::new()
            .timeout(Duration::from_secs(5))
            .send(
                &format!("http://127.0.0.1:{}/", self.port),
                &Request::get(path),
            )
            .await
            .unwrap()
            .status
    }

    /// Stops the witness and gives what it wrote to standard error.
    fn stop(mut self) -> String {
        use std::io::Read;
        self.signal("TERM");
        if !cfg!(unix) {
            let _ = self.child.kill();
        }
        let mut errors = String::new();
        if let Some(mut stderr) = self.child.stderr.take() {
            let _ = stderr.read_to_string(&mut errors);
        }
        let _ = self.child.wait();
        errors
    }

    fn signal(&self, name: &str) {
        if cfg!(unix) {
            let status = Command::new("kill")
                .args([&format!("-{name}"), &self.child.id().to_string()])
                .status()
                .unwrap();
            assert!(status.success());
        }
    }
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Waits until the file holds a line with `part`, and gives the file's lines.
fn lines_with(path: &Path, part: &str) -> Vec<String> {
    for _ in 0..200 {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if text.lines().any(|line| line.contains(part)) {
            return text.lines().map(String::from).collect();
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("no line with '{part}' in {}", path.display());
}

/// With a log file, the service's lines and each request go to the file, with the time before
/// each, and standard error stays empty. After the file is moved away and the service is told
/// (SIGHUP), the lines that follow go to a new file of the same name.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_log_file_takes_every_line_and_is_opened_again() {
    let dir = scratch("file");
    let (log, moved) = (dir.join("witness.log"), dir.join("witness.log.1"));
    let serving = Serving::start(&dir, json!("requests"));
    let started = lines_with(&log, "identifier ");
    let listening = started
        .iter()
        .find(|line| line.contains("witness listening on http://"))
        .expect("where it listens");
    // The time first: a date, `T`, and a time.
    let (time, _) = listening.split_once(' ').unwrap();
    assert!(time.len() >= 20 && time.as_bytes()[10] == b'T', "{time}");

    assert_eq!(serving.ask("/first").await, 404);
    lines_with(&log, "GET /first -> 404");

    std::fs::rename(&log, &moved).unwrap();
    serving.signal("HUP");
    // The signal is taken in its own time: ask until a line is in the new file.
    for _ in 0..200 {
        serving.ask("/second").await;
        if log.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    serving.ask("/second").await;
    lines_with(&log, "GET /second -> 404");
    let old = std::fs::read_to_string(&moved).unwrap();
    assert!(
        old.contains("GET /first") && !old.contains("identifier \n"),
        "{old}"
    );
    let new = std::fs::read_to_string(&log).unwrap();
    assert!(
        !new.contains("GET /first") && !new.contains("listening"),
        "{new}"
    );

    let errors = serving.stop();
    assert_eq!(errors, "", "standard error is empty with a log file");
    lines_with(&log, "interrupted: stopping");
}

/// At the level `errors` a service that runs well writes nothing, and at `service` it writes
/// where it listens and no request.
#[tokio::test(flavor = "multi_thread")]
async fn a_level_leaves_out_what_is_above_it() {
    for (level, listens) in [("errors", false), ("service", true)] {
        let dir = scratch(level);
        let log = dir.join("witness.log");
        let serving = Serving::start(&dir, json!(level));
        assert_eq!(serving.ask("/nothing").await, 404);
        if listens {
            lines_with(&log, "identifier ");
        }
        serving.stop();
        let text = std::fs::read_to_string(&log).unwrap();
        assert_eq!(text.contains("listening on"), listens, "{level}: {text}");
        assert!(!text.contains("/nothing"), "{level}: {text}");
        if !listens && cfg!(unix) {
            assert_eq!(text, "", "{level}");
        }
    }
}
