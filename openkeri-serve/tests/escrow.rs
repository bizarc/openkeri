//! `openkeri-serve escrow`: what a service holds waiting, listed and dropped (step 11 of the
//! order of work, item 7).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use openkeri::event::{incept, interact, Event, Inception, Message};
use openkeri::http::Request;
use openkeri::keys::{key_digest, Signer};
use openkeri_net::Client;
use openkeri_serve::{clear_escrow, escrowed, new_key, run, Config, Kind, Running};
use serde_json::json;

/// A directory with a short name: a Unix socket's path is at most about 100 bytes.
fn scratch() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "oke-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn config(dir: &Path) -> Config {
    new_key(dir.join("service.key")).unwrap();
    let settings = json!({
        "store": "state.redb", "key": "service.key",
        "http": "127.0.0.1:0", "metrics": "127.0.0.1:0",
    });
    std::fs::write(dir.join("config.json"), settings.to_string()).unwrap();
    Config::read(dir.join("config.json")).unwrap()
}

fn binary(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_openkeri-serve"))
        .args(arguments)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// An identifier's inception and its first two interaction events, signed. Each `seed` gives
/// another identifier.
fn events(seed: u8) -> [Message; 3] {
    let (first, second) = (
        Signer::from_seed(&[seed; 32], true),
        Signer::from_seed(&[seed + 1; 32], true),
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

/// The value of the counter whose line starts with `name`.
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

const ACCEPTED: &str = "openkeri_events_accepted_total{service=\"witness\",log=\"key\"}";
const ESCROWED: &str = "openkeri_escrowed{service=\"witness\",log=\"key\"}";

/// A running witness lists the events that came before the one they follow, and drops those
/// of one identifier on the operator's word. What was accepted stays, the event that was
/// dropped is taken when it is sent again, and the other identifier's event still waits.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_running_witness_lists_and_drops_what_waits() {
    let dir = scratch();
    let settings = config(&dir);
    let file = dir.join("config.json").to_str().unwrap().to_string();
    let ([icp, one, two], [other_icp, _, other_two]) = (events(1), events(11));
    let running = run(Kind::Witness, &settings).await.unwrap();
    for message in [&icp, &two, &other_icp, &other_two] {
        post(&running, message).await;
    }
    assert_eq!(counter(&running, ACCEPTED).await, 2);
    assert_eq!(counter(&running, ESCROWED).await, 2);

    let waiting = escrowed(&settings, None).unwrap();
    assert_eq!(waiting.len(), 2);
    let held = &waiting[0];
    assert_eq!(
        (held.escrow.as_str(), held.identifier.as_str(), held.number),
        ("key", icp.event.pre(), 2)
    );
    assert_eq!(
        (held.kind.as_str(), held.digest.as_str(), held.why.as_str()),
        ("ixn", two.event.said(), "the event before it")
    );
    assert_eq!(held.from.as_deref(), Some("remote"));
    assert_eq!(
        escrowed(&settings, Some(other_icp.event.pre())).unwrap(),
        vec![waiting[1].clone()]
    );

    // The binary lists them, one to a line.
    let (path, of) = (file.clone(), icp.event.pre().to_string());
    let listed = tokio::task::spawn_blocking(move || binary(&["escrow", &path, "--of", &of]))
        .await
        .unwrap();
    assert!(listed.status.success(), "{}", text(&listed.stderr));
    let out = text(&listed.stdout);
    assert!(
        out.contains(two.event.said()) && out.contains("1 waiting messages"),
        "{out}"
    );
    assert!(!out.contains(other_two.event.said()), "{out}");

    // It drops those of one identifier.
    let (path, of) = (file.clone(), icp.event.pre().to_string());
    let cleared =
        tokio::task::spawn_blocking(move || binary(&["escrow", &path, "--clear", "--of", &of]))
            .await
            .unwrap();
    assert!(cleared.status.success(), "{}", text(&cleared.stderr));
    assert!(text(&cleared.stdout).contains("dropped 1 waiting messages"));
    assert_eq!(counter(&running, ESCROWED).await, 1);
    assert_eq!(counter(&running, ACCEPTED).await, 2);

    // The event before it comes: the one that was dropped is not there to follow it, and is
    // taken when it is sent again.
    post(&running, &one).await;
    assert_eq!(counter(&running, ACCEPTED).await, 3);
    post(&running, &two).await;
    assert_eq!(counter(&running, ACCEPTED).await, 4);
    assert_eq!(escrowed(&settings, None).unwrap().len(), 1);

    // An option the command does not know changes nothing.
    let path = file.clone();
    let wrong = tokio::task::spawn_blocking(move || binary(&["escrow", &path, "--all"]))
        .await
        .unwrap();
    assert_eq!(wrong.status.code(), Some(2));
    assert_eq!(counter(&running, ESCROWED).await, 1);
    running.stop().await;
}

/// Where no service runs, the store is opened: what waits is listed from it and dropped in
/// it, and the service that starts on it afterwards holds nothing waiting and every event it
/// accepted.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_services_escrow_is_listed_and_dropped_in_its_store() {
    let dir = scratch();
    let settings = config(&dir);
    let [icp, one, two] = events(21);
    let running = run(Kind::Witness, &settings).await.unwrap();
    post(&running, &icp).await;
    post(&running, &two).await;
    assert_eq!(counter(&running, ESCROWED).await, 1);
    running.stop().await;

    let waiting = escrowed(&settings, None).unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].digest, two.event.said());
    assert_eq!(clear_escrow(&settings, Some("someone-else")).unwrap(), 0);
    assert_eq!(clear_escrow(&settings, None).unwrap(), 1);
    assert_eq!(escrowed(&settings, None).unwrap(), vec![]);

    let running = run(Kind::Witness, &settings).await.unwrap();
    assert_eq!(counter(&running, ESCROWED).await, 0);
    assert_eq!(counter(&running, ACCEPTED).await, 1);
    post(&running, &one).await;
    assert_eq!(counter(&running, ACCEPTED).await, 2);
    running.stop().await;
}
