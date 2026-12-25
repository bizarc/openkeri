//! `openkeri-serve backup` and `restore`, the socket a running service takes a backup on, and
//! the position of a store kept elsewhere (step 11 of the order of work, items 1 and 2).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use openkeri::event::{incept, interact, Event, Inception, Message};
use openkeri::http::Request;
use openkeri::keys::{key_digest, Signer};
use openkeri_net::Client;
use openkeri_serve::{backup, control_path, listing, new_key, restore, run, Config, Kind, Running};
use serde_json::json;

/// A directory with a short name: a Unix socket's path is at most about 100 bytes.
fn scratch() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "okb-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A witness's configuration, in a file as the binary reads it.
fn config(dir: &Path) -> Config {
    if !dir.join("service.key").exists() {
        new_key(dir.join("service.key")).unwrap();
    }
    let settings = json!({
        "store": "state.redb",
        "key": "service.key",
        "http": "127.0.0.1:0",
        "metrics": "127.0.0.1:0",
    });
    std::fs::write(dir.join("config.json"), settings.to_string()).unwrap();
    Config::read(dir.join("config.json")).unwrap()
}

async fn binary(arguments: Vec<String>) -> Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_openkeri-serve"))
            .args(arguments)
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The value of the first counter whose line starts with `name`.
async fn counter(running: &Running, name: &str) -> u64 {
    let page = Client::new()
        .timeout(Duration::from_secs(5))
        .send(
            &format!("http://{}/", running.metrics.unwrap()),
            &Request::get("/metrics"),
        )
        .await
        .unwrap();
    let page = text(&page.body);
    let line = page
        .lines()
        .find(|line| line.starts_with(name))
        .unwrap_or_else(|| panic!("no {name} in:\n{page}"));
    line.rsplit(' ').next().unwrap().parse().unwrap()
}

/// An identifier's inception and its first two interaction events, signed.
fn events() -> [Message; 3] {
    let (first, second) = (
        Signer::from_seed(&[1; 32], true),
        Signer::from_seed(&[2; 32], true),
    );
    let signed = |event: Event| {
        let signature = first.sign_indexed(&event.raw, 0);
        Message::new(event, vec![signature])
    };
    let icp = incept(&Inception::single(
        &first.public_key(),
        &key_digest(&second.public_key()),
    ))
    .unwrap();
    let one = interact(icp.pre(), 1, icp.said(), vec![]).unwrap();
    let two = interact(icp.pre(), 2, one.said(), vec![]).unwrap();
    [signed(icp), signed(one), signed(two)]
}

async fn post(running: &Running, message: &Message) {
    Client::new()
        .timeout(Duration::from_secs(5))
        .post(&format!("http://{}/", running.http), message, None)
        .await
        .unwrap();
}

const ACCEPTED: &str = "openkeri_events_accepted_total{service=\"witness\",log=\"key\"}";

/// A running witness is backed up by the binary without stopping. The backup is put back only
/// by forgetting what the witness took after it; the witness then holds what the backup held,
/// counts on past every count it had, and shows that it was put back.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_running_witness_is_backed_up_and_put_back() {
    let dir = scratch();
    let settings = config(&dir);
    let (file, kept) = (
        dir.join("config.json").to_str().unwrap().to_string(),
        dir.join("kept.backup").to_str().unwrap().to_string(),
    );
    let [icp, one, two] = events();
    let running = run(Kind::Witness, &settings).await.unwrap();
    post(&running, &icp).await;

    // The socket is the owner's alone.
    use std::os::unix::fs::PermissionsExt;
    let socket = control_path(&settings.store);
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    let made = binary(vec!["backup".into(), file.clone(), kept.clone()]).await;
    assert!(made.status.success(), "{}", text(&made.stderr));
    let at_backup = openkeri_store::backup_position(&kept).unwrap();
    assert!(text(&made.stdout).contains(&format!("at {} commits", at_backup.commits)));
    assert_eq!(at_backup.id, running.position().unwrap().id);

    post(&running, &one).await;
    post(&running, &two).await;
    assert_eq!(counter(&running, ACCEPTED).await, 3);
    let before = running.position().unwrap();
    assert!(before.commits > at_backup.commits);
    let commits = format!(
        "openkeri_store_commits{{service=\"witness\",store=\"{}\"}}",
        before.id
    );
    assert_eq!(counter(&running, &commits).await, before.commits);
    assert_eq!(counter(&running, "openkeri_store_restores{").await, 0);

    // Nothing is put back under a running service.
    let held = binary(vec![
        "restore".into(),
        file.clone(),
        kept.clone(),
        "--forget".into(),
    ])
    .await;
    assert!(!held.status.success());
    assert!(
        text(&held.stderr).contains("held by a process"),
        "{}",
        text(&held.stderr)
    );
    running.stop().await;
    assert!(!socket.exists(), "a stopped service leaves no socket");

    // The backup is behind the store: it is not put back unless that is meant.
    let refused = binary(vec!["restore".into(), file.clone(), kept.clone()]).await;
    assert!(!refused.status.success());
    let why = text(&refused.stderr);
    assert!(why.contains("forgets") && why.contains("--forget"), "{why}");
    let done = binary(vec![
        "restore".into(),
        file.clone(),
        kept.clone(),
        "--forget".into(),
    ])
    .await;
    assert!(done.status.success(), "{}", text(&done.stderr));
    let said = text(&done.stdout);
    assert!(
        said.contains("are forgotten") && said.contains("tell the controllers"),
        "{said}"
    );

    // It starts even at the position known before: the count went on past it.
    let mut settings = settings;
    settings.known = Some(before.clone());
    let running = run(Kind::Witness, &settings).await.unwrap();
    assert_eq!(counter(&running, ACCEPTED).await, 1);
    assert!(running.position().unwrap().commits > before.commits);
    assert_eq!(counter(&running, "openkeri_store_restores{").await, 1);
    // What was forgotten is taken again.
    post(&running, &one).await;
    assert_eq!(counter(&running, ACCEPTED).await, 2);
    running.stop().await;
}

/// With no service on the store, the backup is read from the file, and a backup at the count
/// of the store and its seal is put back without forgetting anything.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_service_is_backed_up_from_its_file() {
    let dir = scratch();
    let settings = config(&dir);
    let kept = dir.join("kept.backup");
    let missing = backup(&settings, &kept).unwrap_err().0;
    assert!(missing.contains("there is no store"), "{missing}");

    let running = run(Kind::Witness, &settings).await.unwrap();
    post(&running, &events()[0]).await;
    let position = running.position().unwrap();
    running.stop().await;

    assert_eq!(backup(&settings, &kept).unwrap(), position.commits);
    // The store is damaged: the backup is at the seal's count, so it is the latest.
    let bytes = std::fs::read(&settings.store).unwrap();
    std::fs::write(&settings.store, &bytes[..bytes.len() / 2]).unwrap();
    run(Kind::Witness, &settings)
        .await
        .err()
        .expect("a store cut short");
    let done = restore(&settings, &kept, false).unwrap();
    assert!(done.latest);
    assert_eq!(done.commits, position.commits);
    let running = run(Kind::Witness, &settings).await.unwrap();
    assert_eq!(counter(&running, ACCEPTED).await, 1);
    assert_eq!(counter(&running, "openkeri_store_restores{").await, 0);
    running.stop().await;
}

/// Item 2: an older copy of the store and its seal, put back together, is served by a service
/// that knows no better, and refused by one started with the position it had kept.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_copy_is_refused_at_a_known_position() {
    let dir = scratch();
    let mut settings = config(&dir);
    let seal = openkeri_store::seal_path(&settings.store);
    let [icp, one, _] = events();

    let running = run(Kind::Witness, &settings).await.unwrap();
    post(&running, &icp).await;
    running.stop().await;
    let older = (
        std::fs::read(&settings.store).unwrap(),
        std::fs::read(&seal).unwrap(),
    );

    let running = run(Kind::Witness, &settings).await.unwrap();
    post(&running, &one).await;
    let known = running.position().unwrap();
    running.stop().await;

    std::fs::write(&settings.store, &older.0).unwrap();
    std::fs::write(&seal, &older.1).unwrap();
    let running = run(Kind::Witness, &settings).await.unwrap();
    assert_eq!(counter(&running, ACCEPTED).await, 1);
    running.stop().await;

    settings.known = Some(known);
    let refused = run(Kind::Witness, &settings).await.err().unwrap().0;
    assert!(refused.contains("rolled back with its seal"), "{refused}");
}

/// Items 3 and 4: a service gives the size of its store's file among its counters, and lists
/// its store, running and stopped: the position, the file, and each table.
#[tokio::test(flavor = "multi_thread")]
async fn a_service_lists_its_store_and_counts_its_size() {
    let dir = scratch();
    let settings = config(&dir);
    let file = dir.join("config.json").to_str().unwrap().to_string();
    let running = run(Kind::Witness, &settings).await.unwrap();
    post(&running, &events()[0]).await;

    let bytes = counter(&running, "openkeri_store_bytes{").await;
    assert_eq!(bytes, std::fs::metadata(&settings.store).unwrap().len());

    // From the running service, on Unix, where it has a socket.
    if cfg!(unix) {
        let listed = listing(&settings).unwrap();
        assert_eq!(listed.position, running.position().unwrap());
        assert_eq!(listed.file, bytes);
        assert_eq!(listed.restores, 0);
        assert!(listed.tables.iter().any(|table| table.entries > 0));
        let printed = binary(vec!["store".into(), file.clone()]).await;
        assert!(printed.status.success(), "{}", text(&printed.stderr));
        let printed = text(&printed.stdout);
        assert!(
            printed.contains(&format!("id       {}", listed.position.id)),
            "{printed}"
        );
        assert!(
            printed.contains(&format!("commits  {}", listed.position.commits)),
            "{printed}"
        );
        for table in &listed.tables {
            let row = printed
                .lines()
                .find(|line| line.split_whitespace().next() == Some(table.name.as_str()))
                .unwrap_or_else(|| panic!("no row for {} in:\n{printed}", table.name));
            let columns: Vec<&str> = row.split_whitespace().collect();
            assert_eq!(columns[1], table.entries.to_string());
            assert_eq!(columns[3], table.bytes.to_string());
        }
    }
    let position = running.position().unwrap();
    running.stop().await;

    // From the file, with no service on it.
    let listed = listing(&settings).unwrap();
    assert_eq!(listed.position, position);
    let names: Vec<&str> = listed
        .tables
        .iter()
        .map(|table| table.name.as_str())
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(names, sorted);
    assert!(listed.file >= listed.tables.iter().map(|table| table.bytes).sum::<u64>());
}

/// Item 5: the binary brings a store up to its format, and not under a service that runs.
#[tokio::test(flavor = "multi_thread")]
async fn the_binary_migrates_a_stopped_services_store() {
    let dir = scratch();
    let settings = config(&dir);
    let file = dir.join("config.json").to_str().unwrap().to_string();
    let running = run(Kind::Witness, &settings).await.unwrap();
    let held = binary(vec!["migrate".into(), file.clone()]).await;
    assert!(!held.status.success());
    assert!(
        text(&held.stderr).contains("held by a process"),
        "{}",
        text(&held.stderr)
    );
    let position = running.position().unwrap();
    running.stop().await;

    let done = binary(vec!["migrate".into(), file.clone()]).await;
    assert!(done.status.success(), "{}", text(&done.stderr));
    assert!(
        text(&done.stdout).contains("nothing to do"),
        "{}",
        text(&done.stdout)
    );
    let running = run(Kind::Witness, &settings).await.unwrap();
    assert_eq!(running.position().unwrap(), position);
    running.stop().await;
}
