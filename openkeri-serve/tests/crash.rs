//! Test plan 5.2 and 5.3: the services under stress, run as the binary `openkeri-serve` runs
//! them, each in a process of its own.
//!
//! - **5.2, killed while it writes.** A witness, a registrar, a watcher and an observer are
//!   each killed with `SIGKILL` at random points while a client sends them events (or, for the
//!   watcher and the observer, while they fetch), and started again on the same store. Each
//!   time it starts, the store must open; every event the client had an answer for, and every
//!   event the service had served, must be served again; and everything it serves must be an
//!   event the client made, whole, which a fresh log accepts with what came with it.
//! - **5.3, a damaged store.** A witness's store holding real state is copied with bits
//!   flipped, cut short, or swapped for an older copy of itself, and the witness is started on
//!   each copy. It must refuse to open, or open and refuse the request; it must never serve
//!   what was damaged.
//!
//! The default run is short. `OPENKERI_CRASH_ROUNDS` sets how many times each service is killed
//! (and scales the damage cases with it), and `OPENKERI_CRASH_SEED` the seed; both are printed,
//! so that a failure can be run again. `OPENKERI_SERVE_BIN` runs another build of the binary.

#![cfg(unix)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openkeri::event::{incept, interact, rotate, Endorsement, Event, Inception, Message, Rotation};
use openkeri::http::{self, Request};
use openkeri::kel::{Log, Outcome};
use openkeri::keys::{key_digest, Signer};
use openkeri::mailbox;
use openkeri::observer::Observer;
use openkeri::tel;
use openkeri::threshold::Threshold;
use openkeri_net::Client;
use openkeri_serve::{new_key, run, Config, Kind};
use serde_json::{json, Value};

const NOW: &str = "2026-12-21T10:00:00.000000+00:00";
/// The binary: `OPENKERI_SERVE_BIN` where it is set, else the one cargo built for these tests.
fn binary() -> String {
    std::env::var("OPENKERI_SERVE_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_openkeri-serve").to_string())
}

// ---- the run's settings ----

/// How many times each service is killed: `OPENKERI_CRASH_ROUNDS`, or `default`.
fn rounds(default: usize) -> usize {
    std::env::var("OPENKERI_CRASH_ROUNDS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(default)
}

/// The seed of one test: `OPENKERI_CRASH_SEED` mixed with the test's name, so that each test
/// has a sequence of its own and one seed runs them all again.
fn seed(test: &str) -> u64 {
    let base = std::env::var("OPENKERI_CRASH_SEED")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0x5eed_0f0e_4ec4);
    test.bytes()
        .fold(Rng(base).next(), |acc, b| Rng(acc ^ u64::from(b)).next())
}

/// splitmix64: small, and the same everywhere.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number below `n`.
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

// ---- processes ----

fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "openkeri-crash-{}-{}-{name}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Removes a test's directories once it passed: a failed test leaves them to look at.
fn tidy(dirs: &[&Path]) {
    for dir in dirs {
        let _ = std::fs::remove_dir_all(dir);
    }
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

/// How many answers to writes came back, and how long they took in all, in microseconds.
static ANSWERS: (AtomicU64, AtomicU64) = (AtomicU64::new(0), AtomicU64::new(0));

fn answered(since: Instant) {
    ANSWERS.0.fetch_add(1, Ordering::Relaxed);
    ANSWERS
        .1
        .fetch_add(since.elapsed().as_micros() as u64, Ordering::Relaxed);
}

/// The mean time an answer to a write took, so far.
fn mean_answer() -> Duration {
    let count = ANSWERS.0.load(Ordering::Relaxed).max(1);
    Duration::from_micros(ANSWERS.1.load(Ordering::Relaxed) / count)
}

/// How long a service runs before it is killed: at random, up to 400 milliseconds or the time
/// of eight answers to writes, whichever is longer, and up to 3 seconds until a write has been
/// answered. Where the disk is slow to sync, as macOS's full sync is, a write takes long, and
/// the service is let to make several.
fn window(rng: &mut Rng) -> Duration {
    let floor = match ANSWERS.0.load(Ordering::Relaxed) {
        0 => Duration::from_secs(3),
        _ => Duration::from_millis(400),
    };
    let most = floor.max(mean_answer() * 8);
    Duration::from_micros(rng.below(most.as_micros() as u64))
}

/// A client that waits long: a write may wait on a slow disk's sync, and a follower that has
/// just started takes in what it fetches, under its lock, while it is asked.
fn client() -> Client {
    Client::new().timeout(Duration::from_secs(30))
}

/// A service run as the binary runs it, from a configuration file in `dir`, on one port from
/// start to start.
struct Service {
    kind: &'static str,
    dir: PathBuf,
    port: u16,
    settings: Value,
}

impl Service {
    fn new(kind: &'static str, dir: &Path, settings: Value) -> Self {
        Self {
            kind,
            dir: dir.to_path_buf(),
            port: free_port(),
            settings,
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/", self.port)
    }

    /// Starts the process. `cache` is the configuration's `cache`: `None` leaves it out.
    fn spawn(&self, cache: Option<u64>) -> Process {
        let mut settings = self.settings.clone();
        settings["store"] = json!("state.redb");
        settings["http"] = json!(format!("127.0.0.1:{}", self.port));
        if let Some(cache) = cache {
            settings["cache"] = json!(cache);
        }
        let config = self.dir.join("config.json");
        std::fs::write(&config, settings.to_string()).unwrap();
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("stderr.log"))
            .unwrap();
        let child = Command::new(binary())
            .arg(self.kind)
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        Process(child)
    }

    /// Waits until the process listens, and gives how long that took. An error where it ended
    /// first: it refused to start.
    async fn listening(&self, child: &mut Child) -> Result<Duration, String> {
        let started = Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return Err(format!("{} ended with {status}", self.kind));
            }
            if std::net::TcpStream::connect(("127.0.0.1", self.port)).is_ok() {
                return Ok(started.elapsed());
            }
            if started.elapsed() > Duration::from_secs(60) {
                kill(child);
                panic!("{} did not listen within a minute", self.kind);
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    fn stderr(&self) -> String {
        std::fs::read_to_string(self.dir.join("stderr.log")).unwrap_or_default()
    }

    /// The `cache` setting for one start: left out (the default, 10,000), every log in memory,
    /// or one log in memory, so that nearly every request reads back from the file.
    fn any_cache(rng: &mut Rng) -> Option<u64> {
        [None, Some(0), Some(1)][rng.below(3) as usize]
    }
}

/// A service's process, killed where a test ends without having stopped it, as when it fails.
struct Process(Child);

impl std::ops::Deref for Process {
    type Target = Child;
    fn deref(&self) -> &Child {
        &self.0
    }
}

impl std::ops::DerefMut for Process {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        kill(&mut self.0);
    }
}

/// SIGKILL, and the process is gone before this returns.
fn kill(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// SIGINT: the binary stops as when it is interrupted, and closes its store.
fn interrupt(child: &mut Child) {
    let status = Command::new("kill")
        .arg("-INT")
        .arg(child.id().to_string())
        .status()
        .unwrap();
    assert!(status.success());
    let status = child.wait().unwrap();
    assert!(
        status.success(),
        "an interrupted service ends well: {status}"
    );
}

// ---- controllers ----

fn signer(id: u8, index: u32) -> Signer {
    let mut seed = [0x5a; 32];
    seed[0] = id;
    seed[1..5].copy_from_slice(&index.to_le_bytes());
    Signer::from_seed(&seed, true)
}

/// A controller with one key at a time: every event it made, in order.
#[derive(Clone)]
struct Controller {
    id: u8,
    /// The index of the current key; the next is `index + 1`.
    index: u32,
    pre: String,
    witnessed: bool,
    built: Vec<Message>,
    /// How many of `built` are known to be held: answered, or served.
    held: usize,
    /// Whether each event was last sent to `/`, whose receipt goes to the mailbox.
    to_mailbox: Vec<bool>,
    /// The index of the key that signs, after each event.
    keys: Vec<u32>,
}

impl Controller {
    fn new(id: u8, witness: Option<&str>) -> Self {
        let mut terms = Inception::single(
            &signer(id, 0).public_key(),
            &key_digest(&signer(id, 1).public_key()),
        );
        if let Some(witness) = witness {
            terms.witnesses = vec![witness.into()];
            terms.witness_threshold = 1;
        }
        let event = incept(&terms).unwrap();
        let signature = signer(id, 0).sign_indexed(&event.raw, 0);
        Self {
            id,
            index: 0,
            pre: event.pre().into(),
            witnessed: witness.is_some(),
            built: vec![Message::new(event, vec![signature])],
            held: 0,
            to_mailbox: vec![false],
            keys: vec![0],
        }
    }

    fn prior(&self) -> String {
        self.built.last().unwrap().event.said().into()
    }

    fn sn(&self) -> u128 {
        self.built.len() as u128
    }

    fn push(&mut self, event: Event) -> Message {
        let signature = signer(self.id, self.index).sign_indexed(&event.raw, 0);
        let message = Message::new(event, vec![signature]);
        self.built.push(message.clone());
        self.to_mailbox.push(false);
        self.keys.push(self.index);
        message
    }

    fn interact(&mut self, data: Vec<Value>) -> Message {
        let event = interact(&self.pre, self.sn(), &self.prior(), data).unwrap();
        self.push(event)
    }

    fn rotate(&mut self) -> Message {
        self.index += 1;
        let event = rotate(&Rotation {
            pre: self.pre.clone(),
            sn: self.sn(),
            prior: self.prior(),
            keys: vec![signer(self.id, self.index).public_key()],
            threshold: Threshold::Simple(1),
            next: vec![key_digest(&signer(self.id, self.index + 1).public_key())],
            next_threshold: Threshold::Simple(1),
            witness_threshold: u64::from(self.witnessed),
            cuts: vec![],
            adds: vec![],
            data: vec![],
            delegated: false,
            config: vec![],
        })
        .unwrap();
        self.push(event)
    }

    /// The next event: an interaction, or now and then a rotation.
    fn next_event(&mut self, rng: &mut Rng) -> Message {
        if rng.chance(25) {
            self.rotate()
        } else {
            self.interact(vec![json!({"n": rng.next().to_string()})])
        }
    }

    /// A mailbox query, signed with the key of the last event held: an event made after it, a
    /// rotation among them, may not have reached the host.
    fn reads(&self, host: &str, places: &BTreeMap<String, u64>) -> Message {
        let index = self.keys[self.held.max(1) - 1];
        let event = mailbox::query(&self.pre, NOW, &self.pre, host, places).unwrap();
        let mut message = Message::new(event.clone(), vec![]);
        message.endorsements.push(Endorsement {
            pre: self.pre.clone(),
            at: None,
            signatures: vec![signer(self.id, index).sign_indexed(&event.raw, 0)],
        });
        message
    }
}

// ---- what a service serves, and the checks on it ----

/// A key event log as served: nothing where none is held.
async fn served_kel(client: &Client, at: &str, pre: &str) -> Result<Vec<Message>, String> {
    let response = client
        .send(at, &http::log_query(pre, None))
        .await
        .map_err(|e| e.0)?;
    match response.status {
        404 => Ok(Vec::new()),
        _ => http::messages(&response).map_err(|e| e.0),
    }
}

/// A registry of keripy's kind as served, every credential's events: nothing where none is
/// held.
async fn served_tel(client: &Client, at: &str, registry: &str) -> Result<Vec<Message>, String> {
    let request = Request::get(&format!("/query?typ=tel&reg={registry}"));
    let response = client.send(at, &request).await.map_err(|e| e.0)?;
    match response.status {
        404 => Ok(Vec::new()),
        _ => http::messages(&response).map_err(|e| e.0),
    }
}

/// Every served event is the controller's own event at its place, whole, and a fresh log
/// accepts it with what came with it (for a witnessed identifier, its witness's receipt).
/// Gives how many are served.
fn check_kel(
    served: &[Message],
    controller: &Controller,
    log: &mut Log,
    service: &str,
) -> Result<usize, String> {
    for (sn, message) in served.iter().enumerate() {
        let Some(made) = controller.built.get(sn) else {
            return Err(format!(
                "{service} serves an event at {sn} of {} that was never made",
                controller.pre
            ));
        };
        if made.event.raw != message.event.raw {
            return Err(format!(
                "{service} serves an event at {sn} of {} that differs from the one made",
                controller.pre
            ));
        }
        match log.process(message.clone()) {
            Ok(Outcome::Accepted) => {}
            other => {
                return Err(format!(
                    "{service} serves event {sn} of {}, which a fresh log does not accept: \
                     {other:?}",
                    controller.pre
                ))
            }
        }
    }
    Ok(served.len())
}

/// Every served registry event is one the issuer made, and a fresh observer that holds the
/// issuer's served log takes it. Gives the digests of those served.
fn check_tel(
    served: &[Message],
    made: &BTreeSet<String>,
    observer: &mut Observer,
    service: &str,
) -> Result<BTreeSet<String>, String> {
    let mut saids = BTreeSet::new();
    for message in served {
        let said = message.event.said().to_string();
        if !made.contains(&said) {
            return Err(format!(
                "{service} serves a registry event that was never made: {said}"
            ));
        }
        match observer.take(message.clone()) {
            Ok(tel::Outcome::Accepted) => {}
            other => {
                return Err(format!(
                    "{service} serves registry event {said}, which a fresh observer does not \
                     take: {other:?}"
                ))
            }
        }
        saids.insert(said);
    }
    Ok(saids)
}

/// After a start: what the service serves of a controller is a verified prefix of what it
/// made, and holds at least what was held before. What is served is held from now on.
async fn check_controller(
    client: &Client,
    at: &str,
    controller: &mut Controller,
    service: &str,
) -> Result<(), String> {
    let served = served_kel(client, at, &controller.pre).await?;
    let count = check_kel(&served, controller, &mut Log::new(), service)?;
    if count < controller.held {
        return Err(format!(
            "{service} lost events of {}: {} were held, {count} are served",
            controller.pre, controller.held
        ));
    }
    controller.held = count;
    Ok(())
}

// ---- 5.2: an interrupt ----

/// Found by these tests (21 December 2026): the binary caught an interrupt only once it waited
/// for one, after the service listened and it had printed where; an interrupt that came as soon
/// as the service listened ended the process by the signal's default, and the store was left as
/// after a kill. The handler is now in place before the service starts.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupt_as_soon_as_it_listens_stops_it_cleanly() {
    let dir = scratch("interrupted");
    let service = Service::new("registrar", &dir, json!({}));
    for _ in 0..rounds(8) * 3 {
        let mut child = service.spawn(None);
        service.listening(&mut child).await.unwrap();
        interrupt(&mut child);
    }
    tidy(&[&dir]);
}

/// SIGTERM, as a service manager or a container's stop sends it, stops a service as an
/// interrupt does, and closes its store: before, it ended the process by the signal's default,
/// and the store was left as after a kill.
#[tokio::test(flavor = "multi_thread")]
async fn a_terminate_signal_stops_it_cleanly() {
    let dir = scratch("terminated");
    let service = Service::new("registrar", &dir, json!({}));
    for _ in 0..3 {
        let mut child = service.spawn(None);
        service.listening(&mut child).await.unwrap();
        let status = Command::new("kill")
            .arg("-TERM")
            .arg(child.id().to_string())
            .status()
            .unwrap();
        assert!(status.success());
        let status = child.wait().unwrap();
        assert!(status.success(), "a terminated service ends well: {status}");
    }
    assert!(service.stderr().contains("interrupted: stopping"));
    tidy(&[&dir]);
}

// ---- 5.2: a witness ----

/// Sends a controller's events to a witness, one at a time, until a request fails. Each is
/// sent to `/receipts`, whose answer is the receipt, or to `/`, whose answer is `204` and whose
/// receipt goes to the mailbox. An event is held once its answer has come back.
async fn witness_writer(
    client: Client,
    at: String,
    mut controller: Controller,
    mut rng: Rng,
) -> Controller {
    loop {
        let next = controller.held;
        if next == controller.built.len() {
            controller.next_event(&mut rng);
        }
        let message = controller.built[next].clone();
        let to_mailbox = rng.chance(50);
        controller.to_mailbox[next] = to_mailbox;
        let sent = Instant::now();
        if to_mailbox {
            match client.post(&at, &message, None).await {
                Ok(response) => assert_eq!(response.status, 204, "{}", response.reason()),
                Err(_) => return controller,
            }
        } else {
            let request = http::post(&message, None, "/receipts").unwrap();
            match client.send(&at, &request).await {
                Ok(response) => {
                    assert_eq!(response.status, 200, "{}", response.reason());
                    let receipt = &http::messages(&response).unwrap()[0];
                    assert_eq!(receipt.event.ilk(), "rct");
                    assert_eq!(receipt.event.said(), message.event.said());
                }
                Err(_) => return controller,
            }
        }
        answered(sent);
        controller.held = next + 1;
    }
}

/// Every receipt the mailbox holds is for an event the witness serves, and every served event
/// that was last sent to `/` has its receipt there.
async fn check_mailbox(client: &Client, at: &str, witness: &str, controller: &Controller) {
    let mut places: BTreeMap<String, u64> = [("/receipt".to_string(), 0)].into();
    let mut receipted = BTreeSet::new();
    loop {
        let query = controller.reads(witness, &places);
        let deliveries = client
            .mailbox(at, &query, Duration::from_millis(300))
            .await
            .unwrap();
        if deliveries.is_empty() {
            break;
        }
        mailbox::read(&mut places, &deliveries);
        for delivery in deliveries {
            let receipt = Message::parse_bytes(&delivery.message).unwrap().remove(0);
            assert_eq!(receipt.event.ilk(), "rct");
            receipted.insert(receipt.event.said().to_string());
        }
    }
    let served = &controller.built[..controller.held];
    let saids: BTreeSet<&str> = served.iter().map(|m| m.event.said()).collect();
    for said in &receipted {
        assert!(
            saids.contains(said.as_str()),
            "the mailbox holds a receipt for {said}, which the witness does not serve"
        );
    }
    for (message, to_mailbox) in served.iter().zip(&controller.to_mailbox) {
        if *to_mailbox {
            assert!(
                receipted.contains(message.event.said()),
                "an event sent to / is served, but its receipt is not in the mailbox"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_witness_killed_while_it_writes_keeps_every_event_it_answered_for() {
    let seed = seed("witness");
    let rounds = rounds(8);
    eprintln!("witness: seed {seed}, {rounds} rounds");
    let mut rng = Rng(seed);
    let dir = scratch("witness");
    let witness = new_key(dir.join("witness.key")).unwrap();
    let mut service = Service::new("witness", &dir, json!({"key": "witness.key", "hold": 1}));
    service.settings["urls"] = json!([service.url()]);
    let (client, at) = (client(), service.url());
    let mut controllers: Vec<Controller> = (1..=3)
        .map(|id| Controller::new(id, Some(&witness)))
        .collect();
    let (mut startup, mut killed_at_start, mut answered) = (Duration::from_millis(50), 0, 0);

    for round in 0..=rounds {
        let mut child = service.spawn(Service::any_cache(&mut rng));
        // Now and then killed as it opens its store and writes its introduction.
        if round < rounds && rng.chance(20) {
            let delay = rng.below(startup.as_micros() as u64 + 1);
            tokio::time::sleep(Duration::from_micros(delay)).await;
            kill(&mut child);
            killed_at_start += 1;
            continue;
        }
        match service.listening(&mut child).await {
            Ok(took) => startup = took,
            Err(why) => panic!("round {round}: {why}\n{}", service.stderr()),
        }
        for controller in &mut controllers {
            if let Err(why) = check_controller(&client, &at, controller, "the witness").await {
                kill(&mut child);
                panic!("round {round}, seed {seed}: {why}");
            }
        }
        if round == rounds {
            for controller in controllers.iter().filter(|c| c.held > 0) {
                check_mailbox(&client, &at, &witness, controller).await;
            }
            interrupt(&mut child);
            break;
        }
        let before: usize = controllers.iter().map(|c| c.held).sum();
        let writers: Vec<_> = controllers
            .drain(..)
            .map(|controller| {
                let rng = Rng(rng.next());
                tokio::spawn(witness_writer(client.clone(), at.clone(), controller, rng))
            })
            .collect();
        tokio::time::sleep(window(&mut rng)).await;
        kill(&mut child);
        for writer in writers {
            controllers.push(writer.await.unwrap());
        }
        answered += controllers.iter().map(|c| c.held).sum::<usize>() - before;
    }
    let events: usize = controllers.iter().map(|c| c.held).sum();
    eprintln!(
        "witness: {rounds} kills ({killed_at_start} as it started), {answered} events answered, \
         {events} served at the end; an answer took {:?} on average",
        mean_answer()
    );
    assert!(
        answered > 0,
        "seed {seed}: no write was answered, so none was tested"
    );
    tidy(&[&dir]);
}

// ---- 5.2: a registrar ----

/// An issuer with one registry of keripy's kind, and what it sends, in order. A registry event
/// goes after the interaction that anchors it.
#[derive(Clone)]
struct Issuer {
    controller: Controller,
    registry: String,
    sends: Vec<Message>,
    /// How many of `sends` are known to be held.
    held: usize,
    /// Credentials issued, with the digest of the issuance and whether it was revoked.
    issued: Vec<(String, String, bool)>,
    /// The digests of the registry events made.
    tel: BTreeSet<String>,
}

impl Issuer {
    fn new(id: u8) -> Self {
        let controller = Controller::new(id, None);
        let icp = controller.built[0].clone();
        let nonce = "A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U";
        let vcp = tel::registry_incept(&controller.pre, nonce).unwrap();
        let mut issuer = Self {
            controller,
            registry: vcp.pre().to_string(),
            sends: vec![icp],
            held: 0,
            issued: Vec::new(),
            tel: BTreeSet::new(),
        };
        issuer.publish(vcp);
        issuer
    }

    fn publish(&mut self, event: Event) {
        let sn = format!("{:x}", event.sn().unwrap());
        let seal = json!({"i": event.pre(), "s": sn, "d": event.said()});
        let ixn = self.controller.interact(vec![seal]);
        let mut message = Message::new(event, vec![]);
        message.seal_source = Some((ixn.event.sn().unwrap(), ixn.event.said().into()));
        self.tel.insert(message.event.said().into());
        self.sends.push(ixn);
        self.sends.push(message);
    }

    /// The next step: a credential issued, one revoked, a rotation or a plain interaction.
    fn step(&mut self, rng: &mut Rng) {
        let open: Vec<usize> = (0..self.issued.len())
            .filter(|i| !self.issued[*i].2)
            .collect();
        match rng.below(10) {
            0..=4 => {
                let credential = openkeri::digest::digest("E", &rng.next().to_le_bytes()).unwrap();
                let iss = tel::issue(&credential, &self.registry, NOW).unwrap();
                self.issued
                    .push((credential, iss.said().to_string(), false));
                self.publish(iss);
            }
            5 | 6 if !open.is_empty() => {
                let at = open[rng.below(open.len() as u64) as usize];
                let (credential, prior, _) = self.issued[at].clone();
                self.issued[at].2 = true;
                self.publish(tel::revoke(&credential, &self.registry, &prior, NOW).unwrap());
            }
            7 => {
                let rot = self.controller.rotate();
                self.sends.push(rot);
            }
            _ => {
                let ixn = self.controller.interact(vec![]);
                self.sends.push(ixn);
            }
        }
    }

    fn is_tel(&self, message: &Message) -> bool {
        self.tel.contains(message.event.said())
    }
}

async fn registrar_writer(client: Client, at: String, mut issuer: Issuer, mut rng: Rng) -> Issuer {
    loop {
        let next = issuer.held;
        if next == issuer.sends.len() {
            issuer.step(&mut rng);
        }
        let message = issuer.sends[next].clone();
        let sent = Instant::now();
        match client.post(&at, &message, None).await {
            Ok(response) => {
                assert_eq!(response.status, 204, "{}", response.reason());
                answered(sent);
                issuer.held = next + 1;
            }
            Err(_) => return issuer,
        }
    }
}

/// What a registrar or an observer serves of an issuer: its log and its registry. The registry
/// is asked for first: a service takes an event of the log before the registry event it anchors,
/// so the log asked for after holds the anchor of every registry event served before, while one
/// asked for before may lack the anchor of an event taken in between.
async fn served_issuer(
    client: &Client,
    at: &str,
    issuer: &Issuer,
) -> Result<(Vec<Message>, Vec<Message>), String> {
    let tel = served_tel(client, at, &issuer.registry).await?;
    let kel = served_kel(client, at, &issuer.controller.pre).await?;
    Ok((kel, tel))
}

/// The issuer's log and registry as served are made by the issuer and verified: gives how many
/// of the log's events are served, and the registry events served.
fn check_issuer(
    (kel, tel): &(Vec<Message>, Vec<Message>),
    issuer: &Issuer,
    service: &str,
) -> Result<(usize, BTreeSet<String>), String> {
    let mut observer = Observer::new();
    let count = check_kel(kel, &issuer.controller, &mut observer.log, service)?;
    let saids = check_tel(tel, &issuer.tel, &mut observer, service)?;
    Ok((count, saids))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registrar_killed_while_it_writes_keeps_every_event_it_answered_for() {
    let seed = seed("registrar");
    let rounds = rounds(8);
    eprintln!("registrar: seed {seed}, {rounds} rounds");
    let mut rng = Rng(seed);
    let dir = scratch("registrar");
    let service = Service::new("registrar", &dir, json!({}));
    let (client, at) = (client(), service.url());
    let mut issuers: Vec<Issuer> = (1..=2).map(|id| Issuer::new(id * 10)).collect();
    let (mut startup, mut killed_at_start, mut answered) = (Duration::from_millis(50), 0, 0);

    for round in 0..=rounds {
        let mut child = service.spawn(Service::any_cache(&mut rng));
        if round < rounds && rng.chance(20) {
            let delay = rng.below(startup.as_micros() as u64 + 1);
            tokio::time::sleep(Duration::from_micros(delay)).await;
            kill(&mut child);
            killed_at_start += 1;
            continue;
        }
        match service.listening(&mut child).await {
            Ok(took) => startup = took,
            Err(why) => panic!("round {round}: {why}\n{}", service.stderr()),
        }
        for issuer in &mut issuers {
            let served = served_issuer(&client, &at, issuer).await.unwrap();
            let (count, tel) = check_issuer(&served, issuer, "the registrar")
                .unwrap_or_else(|why| panic!("round {round}, seed {seed}: {why}"));
            // The issuer's messages are served from the first on, with none missing between:
            // they were sent one at a time, each after the answer to the one before.
            let held = |m: &Message| match issuer.is_tel(m) {
                true => tel.contains(m.event.said()),
                false => (m.event.sn().unwrap() as usize) < count,
            };
            let served = issuer.sends.iter().take_while(|m| held(m)).count();
            assert!(
                !issuer.sends[served..].iter().any(held),
                "round {round}, seed {seed}: the registrar serves a message but not one sent \
                 before it"
            );
            assert!(
                served >= issuer.held,
                "round {round}, seed {seed}: the registrar lost messages: {} were held, \
                 {served} are served",
                issuer.held
            );
            issuer.held = served;
        }
        if round == rounds {
            interrupt(&mut child);
            break;
        }
        let before: usize = issuers.iter().map(|i| i.held).sum();
        let writers: Vec<_> = issuers
            .drain(..)
            .map(|issuer| {
                let rng = Rng(rng.next());
                tokio::spawn(registrar_writer(client.clone(), at.clone(), issuer, rng))
            })
            .collect();
        tokio::time::sleep(window(&mut rng)).await;
        kill(&mut child);
        for writer in writers {
            issuers.push(writer.await.unwrap());
        }
        answered += issuers.iter().map(|i| i.held).sum::<usize>() - before;
    }
    let held: usize = issuers.iter().map(|i| i.held).sum();
    eprintln!(
        "registrar: {rounds} kills ({killed_at_start} as it started), {answered} messages \
         answered, {held} served at the end; an answer took {:?} on average",
        mean_answer()
    );
    assert!(
        answered > 0,
        "seed {seed}: no write was answered, so none was tested"
    );
    tidy(&[&dir]);
}

// ---- 5.2: a watcher and an observer, killed while they fetch ----

/// Sends a request to a service run in this process, which is not killed, every few
/// milliseconds until stopped.
async fn feed<T: Send + 'static>(
    state: Arc<Mutex<T>>,
    stop: Arc<AtomicBool>,
    mut next: impl FnMut(&mut T) -> (String, Request) + Send + 'static,
) {
    let client = client();
    while !stop.load(Ordering::Relaxed) {
        let (at, request) = next(&mut state.lock().unwrap());
        let response = client.send(&at, &request).await.unwrap();
        assert!(
            response.status < 300,
            "the source refused: {}",
            response.reason()
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_watcher_killed_while_it_fetches_keeps_what_it_served() {
    let seed = seed("watcher");
    let rounds = rounds(5);
    eprintln!("watcher: seed {seed}, {rounds} rounds");
    let mut rng = Rng(seed);

    // The witness the watcher fetches from runs in this process and is not killed.
    let source = scratch("watched-witness");
    let witness = new_key(source.join("witness.key")).unwrap();
    let port = free_port();
    let wat = format!("http://127.0.0.1:{port}/");
    let settings = json!({
        "store": "state.redb",
        "key": "witness.key",
        "http": format!("127.0.0.1:{port}"),
        "urls": [wat],
    });
    let config = Config::parse(&settings.to_string(), Some(&source)).unwrap();
    let running = run(Kind::Witness, &config).await.unwrap();
    let client = client();
    let controllers: Vec<Controller> = (1..=2)
        .map(|id| Controller::new(id, Some(&witness)))
        .collect();
    for controller in &controllers {
        let request = http::post(&controller.built[0], None, "/receipts").unwrap();
        assert_eq!(client.send(&wat, &request).await.unwrap().status, 200);
    }

    let dir = scratch("watcher");
    new_key(dir.join("watcher.key")).unwrap();
    let watch: Vec<String> = controllers
        .iter()
        .map(|c| format!("{wat}oobi/{}/witness/{witness}", c.pre))
        .collect();
    let service = Service::new(
        "watcher",
        &dir,
        json!({"key": "watcher.key", "watch": watch, "every": 0.1}),
    );
    let at = service.url();
    let shared = Arc::new(Mutex::new((controllers, Rng(rng.next()))));
    // The most events of each identifier the watcher was seen to serve.
    let seen: Arc<Mutex<BTreeMap<String, usize>>> = Arc::default();

    for round in 0..=rounds {
        let mut child = service.spawn(Service::any_cache(&mut rng));
        service
            .listening(&mut child)
            .await
            .unwrap_or_else(|why| panic!("round {round}: {why}\n{}", service.stderr()));
        let made = shared.lock().unwrap().0.clone();
        for controller in &made {
            let served = served_kel(&client, &at, &controller.pre).await.unwrap();
            let count = check_kel(&served, controller, &mut Log::new(), "the watcher")
                .unwrap_or_else(|why| panic!("round {round}, seed {seed}: {why}"));
            let before = seen.lock().unwrap().get(&controller.pre).copied();
            assert!(
                count >= before.unwrap_or(0),
                "round {round}, seed {seed}: the watcher served {before:?} events of {} before \
                 it was killed, and {count} after",
                controller.pre
            );
        }
        if round == rounds {
            interrupt(&mut child);
            break;
        }
        // The controllers go on at the witness while the watcher fetches, and the watcher's
        // answers are read as it goes: what it serves once, it must serve after a restart.
        let stop = Arc::new(AtomicBool::new(false));
        let feeding = tokio::spawn(feed(shared.clone(), stop.clone(), {
            let wat = wat.clone();
            move |(controllers, rng): &mut (Vec<Controller>, Rng)| {
                let which = rng.below(controllers.len() as u64) as usize;
                let message = controllers[which].next_event(rng);
                (
                    wat.clone(),
                    http::post(&message, None, "/receipts").unwrap(),
                )
            }
        }));
        let reading = tokio::spawn({
            let (shared, stop, at, seen) = (shared.clone(), stop.clone(), at.clone(), seen.clone());
            async move {
                let client = Client::new().timeout(Duration::from_secs(2));
                let pres: Vec<String> = shared
                    .lock()
                    .unwrap()
                    .0
                    .iter()
                    .map(|c| c.pre.clone())
                    .collect();
                while !stop.load(Ordering::Relaxed) {
                    for (which, pre) in pres.iter().enumerate() {
                        let Ok(served) = served_kel(&client, &at, pre).await else {
                            continue;
                        };
                        // What was made is read after the answer, so that it holds every event
                        // the watcher could have fetched.
                        let controller = shared.lock().unwrap().0[which].clone();
                        let count = check_kel(&served, &controller, &mut Log::new(), "the watcher")
                            .unwrap_or_else(|why| panic!("{why}"));
                        let mut seen = seen.lock().unwrap();
                        let most = seen.entry(controller.pre.clone()).or_default();
                        *most = (*most).max(count);
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        });
        tokio::time::sleep(window(&mut rng)).await;
        kill(&mut child);
        stop.store(true, Ordering::Relaxed);
        feeding.await.unwrap();
        reading.await.unwrap();
    }
    running.stop().await;
    tidy(&[&source, &dir]);
    let made: usize = shared.lock().unwrap().0.iter().map(|c| c.built.len()).sum();
    let served: usize = seen.lock().unwrap().values().sum();
    eprintln!("watcher: {rounds} kills; {made} events made, {served} seen served");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_observer_killed_while_it_fetches_keeps_what_it_served() {
    let seed = seed("observer");
    let rounds = rounds(5);
    eprintln!("observer: seed {seed}, {rounds} rounds");
    let mut rng = Rng(seed);

    // The registrar the observer follows runs in this process and is not killed.
    let source = scratch("followed-registrar");
    let config = Config::parse(
        &json!({"store": "state.redb", "http": "127.0.0.1:0"}).to_string(),
        Some(&source),
    )
    .unwrap();
    let running = run(Kind::Registrar, &config).await.unwrap();
    let rat = format!("http://{}/", running.http);
    let client = client();
    let mut issuer = Issuer::new(30);
    for message in &issuer.sends {
        let response = client.post(&rat, message, None).await.unwrap();
        assert_eq!(response.status, 204);
    }
    issuer.held = issuer.sends.len();

    let dir = scratch("observer");
    let follow = json!([{
        "url": rat,
        "issuers": [issuer.controller.pre],
        "registries": [issuer.registry],
    }]);
    let service = Service::new("observer", &dir, json!({"follow": follow, "every": 0.05}));
    let at = service.url();
    let shared = Arc::new(Mutex::new((issuer, Rng(rng.next()))));
    // The most events of the issuer's log, and the registry events, the observer was seen to
    // serve.
    let seen: Arc<Mutex<(usize, BTreeSet<String>)>> = Arc::default();

    for round in 0..=rounds {
        let mut child = service.spawn(Service::any_cache(&mut rng));
        service
            .listening(&mut child)
            .await
            .unwrap_or_else(|why| panic!("round {round}: {why}\n{}", service.stderr()));
        let issuer = shared.lock().unwrap().0.clone();
        let served = served_issuer(&client, &at, &issuer).await.unwrap();
        let (count, tel) = check_issuer(&served, &issuer, "the observer")
            .unwrap_or_else(|why| panic!("round {round}, seed {seed}: {why}"));
        {
            let seen = seen.lock().unwrap();
            assert!(
                count >= seen.0 && tel.is_superset(&seen.1),
                "round {round}, seed {seed}: the observer served {} events and {} registry \
                 events before it was killed, and {count} and {} after",
                seen.0,
                seen.1.len(),
                tel.len()
            );
        }
        if round == rounds {
            interrupt(&mut child);
            break;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let feeding = tokio::spawn(feed(shared.clone(), stop.clone(), {
            let rat = rat.clone();
            move |(issuer, rng): &mut (Issuer, Rng)| {
                if issuer.held == issuer.sends.len() {
                    issuer.step(rng);
                }
                let message = issuer.sends[issuer.held].clone();
                issuer.held += 1;
                (rat.clone(), http::post(&message, None, "/").unwrap())
            }
        }));
        let reading = tokio::spawn({
            let (shared, stop, at, seen) = (shared.clone(), stop.clone(), at.clone(), seen.clone());
            async move {
                let client = Client::new().timeout(Duration::from_secs(2));
                let first = shared.lock().unwrap().0.clone();
                while !stop.load(Ordering::Relaxed) {
                    if let Ok(served) = served_issuer(&client, &at, &first).await {
                        // What was made is read after the answer, so that it holds every event
                        // the observer could have fetched.
                        let issuer = shared.lock().unwrap().0.clone();
                        let (count, tel) = check_issuer(&served, &issuer, "the observer")
                            .unwrap_or_else(|why| panic!("{why}"));
                        let mut seen = seen.lock().unwrap();
                        seen.0 = seen.0.max(count);
                        seen.1.extend(tel);
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        });
        tokio::time::sleep(window(&mut rng)).await;
        kill(&mut child);
        stop.store(true, Ordering::Relaxed);
        feeding.await.unwrap();
        reading.await.unwrap();
    }
    running.stop().await;
    tidy(&[&source, &dir]);
    let (kel, tel) = seen.lock().unwrap().clone();
    let made = shared.lock().unwrap().0.sends.len();
    eprintln!(
        "observer: {rounds} kills; {made} messages made, {kel} events and {} registry events \
         seen served",
        tel.len()
    );
}

// ---- 5.3: a damaged store ----

/// What a service serves, by request: the bytes of each message.
type Served = BTreeMap<String, Vec<Vec<u8>>>;

/// How a service took copies of a damaged store.
#[derive(Debug, Default)]
struct Outcomes {
    /// It did not start.
    refused: usize,
    /// It started and served the same as from the whole store: the damage was in a part of
    /// the file that holds nothing.
    same: usize,
    /// It started and served an older state: what it serves is valid, but events it had
    /// accepted are missing.
    older: Vec<String>,
    /// It started and refused a request it answered from the whole store, other than as a log
    /// it does not hold: what was done, and the answer.
    refused_requests: Vec<String>,
}

async fn serves(client: &Client, at: &str, asks: &[String]) -> Result<Served, String> {
    let mut out = Served::new();
    for path in asks {
        let response = client
            .send(at, &Request::get(path))
            .await
            .map_err(|e| e.0)?;
        // A log not held is served as none: what it held was forgotten.
        let messages = match response.status {
            404 => Vec::new(),
            _ => http::messages(&response).map_err(|e| e.0)?,
        };
        out.insert(
            path.clone(),
            messages.iter().map(|m| m.encode_bytes().unwrap()).collect(),
        );
    }
    Ok(out)
}

/// Whether `part` is `whole` with messages missing from the end of some answers, and no other
/// change.
fn older(part: &Served, whole: &Served) -> bool {
    part.len() == whole.len()
        && part.iter().all(|(path, messages)| {
            let all = &whole[path];
            messages.len() <= all.len() && messages[..] == all[..messages.len()]
        })
}

/// Starts the service on a copy of the store, and sees what it serves.
async fn on_copy(
    service: &Service,
    (bytes, seal): (&[u8], Option<&[u8]>),
    asks: &[String],
    whole: &Served,
    outcomes: &mut Outcomes,
    what: &str,
) {
    std::fs::write(service.dir.join("state.redb"), bytes).unwrap();
    let sealed = service.dir.join("state.redb.seal");
    match seal {
        Some(seal) => std::fs::write(&sealed, seal).unwrap(),
        None => {
            let _ = std::fs::remove_file(&sealed);
        }
    }
    let mut child = service.spawn(None);
    if service.listening(&mut child).await.is_err() {
        outcomes.refused += 1;
        return;
    }
    match serves(&client(), &service.url(), asks).await {
        Ok(served) if &served == whole => outcomes.same += 1,
        Ok(served) if older(&served, whole) => outcomes.older.push(what.to_string()),
        Ok(_) => {
            kill(&mut child);
            panic!("{what}: the service serves what it never held");
        }
        Err(why) => outcomes.refused_requests.push(format!("{what}: {why}")),
    }
    kill(&mut child);
}

/// A store and its seal, as files.
type Files = (Vec<u8>, Vec<u8>);

/// A witness's store, made by the binary: two controllers' events, with an older copy taken
/// on the way. Gives the store and its seal as the binary left them, stopped or killed, the
/// older copy of both, the requests to ask, and their answers from the whole store.
async fn witness_store(
    service: &Service,
    witness: &str,
    killed: bool,
) -> (Files, Files, Vec<String>, Served) {
    let read = || {
        (
            std::fs::read(service.dir.join("state.redb")).unwrap(),
            std::fs::read(service.dir.join("state.redb.seal")).unwrap(),
        )
    };
    let client = client();
    let at = service.url();
    let mut controllers: Vec<Controller> = (1..=2)
        .map(|id| Controller::new(id, Some(witness)))
        .collect();
    let mut rng = Rng(seed("damaged witness"));
    let mut older = (Vec::new(), Vec::new());
    for part in 0..2 {
        let mut child = service.spawn(None);
        service.listening(&mut child).await.unwrap();
        for controller in &mut controllers {
            for _ in 0..12 {
                if controller.held == controller.built.len() {
                    controller.next_event(&mut rng);
                }
                let message = &controller.built[controller.held];
                let request = http::post(message, None, "/receipts").unwrap();
                assert_eq!(client.send(&at, &request).await.unwrap().status, 200);
                controller.held += 1;
            }
        }
        if part == 1 && killed {
            kill(&mut child);
        } else {
            interrupt(&mut child);
        }
        if part == 0 {
            older = read();
        }
    }
    let whole = read();
    let asks: Vec<String> = controllers
        .iter()
        .map(|c| format!("/query?typ=kel&pre={}", c.pre))
        .collect();
    let mut child = service.spawn(None);
    service.listening(&mut child).await.unwrap();
    let served = serves(&client, &at, &asks).await.unwrap();
    kill(&mut child);
    for (controller, path) in controllers.iter().zip(&asks) {
        assert_eq!(served[path].len(), controller.held);
    }
    (whole, older, asks, served)
}

/// One damaged copy: which kind of damage, what was done, the file, and the seal beside it.
type Case = (usize, String, Vec<u8>, Option<Vec<u8>>);

/// How many copies are tried at once, each by a service of its own.
const WORKERS: usize = 4;

async fn damage(killed: bool) {
    let name = if killed { "killed" } else { "stopped" };
    let seed = seed(&format!("damage {name}"));
    let mut rng = Rng(seed);
    let scale = rounds(8);
    let dir = scratch(&format!("damaged-{name}"));
    let witness = new_key(dir.join("witness.key")).unwrap();
    let service = |dir: &Path| {
        let mut service = Service::new("witness", dir, json!({"key": "witness.key"}));
        service.settings["urls"] = json!([service.url()]);
        service
    };
    let ((whole, seal), (older_copy, older_seal), asks, served) =
        witness_store(&service(&dir), &witness, killed).await;
    let len = whole.len();
    eprintln!("damage ({name}): a store of {len} bytes; seed {seed}; scale {scale}");

    // Each case: which kind of damage, what was done, the damaged file, and the seal beside it.
    let mut cases: Vec<Case> = Vec::new();
    let sealed = Some(seal.clone());
    let (flipped, cut, swapped) = (0, 1, 2);

    // (a) Flipped bits. redb's header is 320 bytes: the magic number, the god byte at 9 (which
    // commit slot is the latest, and how the last writer left the file), the region sizes, then
    // two commit slots of 128 bytes, each with a checksum over itself. Every bit of the god
    // byte, a bit of every byte before the slots and of every few bytes in them, and bits at
    // random over the whole file, one at a time and several at once.
    for bit in 0..8 {
        let mut bytes = whole.clone();
        bytes[9] ^= 1 << bit;
        let what = format!("bit {bit} of the god byte flipped");
        cases.push((flipped, what, bytes, sealed.clone()));
    }
    let step = if scale >= 32 { 1 } else { 4 };
    for at in (0..64).chain((64..320).step_by(step)).filter(|at| *at != 9) {
        let mut bytes = whole.clone();
        bytes[at] ^= 1 << rng.below(8);
        cases.push((
            flipped,
            format!("a bit flipped at {at}"),
            bytes,
            sealed.clone(),
        ));
    }
    for case in 0..scale * 4 {
        let mut bytes = whole.clone();
        let count = if case % 2 == 0 { 1 } else { 1 + rng.below(16) };
        let mut places = Vec::new();
        for _ in 0..count {
            let at = rng.below(len as u64) as usize;
            bytes[at] ^= 1 << rng.below(8);
            places.push(at);
        }
        let what = format!("bits flipped at {places:?}");
        cases.push((flipped, what, bytes, sealed.clone()));
    }

    // (b) Cut short: at the edges of the header and of pages, and at random.
    let edges = [
        0,
        1,
        64,
        191,
        320,
        4095,
        4096,
        4097,
        len / 2,
        len - 4096,
        len - 1,
    ];
    let mut lengths: BTreeSet<usize> = edges.into_iter().filter(|n| *n < len).collect();
    for _ in 0..scale * 2 {
        lengths.insert(rng.below(len as u64) as usize);
    }
    for at in lengths {
        let what = format!("cut to {at} bytes");
        cases.push((cut, what, whole[..at].to_vec(), sealed.clone()));
    }

    // (c) Older copies: of the store, beside the latest seal; of both; the latest store beside
    // the older seal, or with none.
    let swaps = [
        ("an older copy", &older_copy, Some(&seal)),
        (
            "an older copy with its seal",
            &older_copy,
            Some(&older_seal),
        ),
        ("an older seal", &whole, Some(&older_seal)),
        ("the seal removed", &whole, None),
    ];
    for (what, store, seal) in swaps {
        cases.push((swapped, what.into(), store.clone(), seal.cloned()));
    }

    let count = cases.len();
    let (asks, served) = (Arc::new(asks), Arc::new(served));
    let mut shares: Vec<Vec<_>> = vec![Vec::new(); WORKERS];
    for (n, case) in cases.into_iter().enumerate() {
        shares[n % WORKERS].push(case);
    }
    let (mut workers, mut dirs) = (Vec::new(), vec![dir.clone()]);
    for share in shares {
        let worker = scratch(&format!("damaged-{name}-worker"));
        dirs.push(worker.clone());
        std::fs::copy(dir.join("witness.key"), worker.join("witness.key")).unwrap();
        let service = service(&worker);
        let (asks, served) = (asks.clone(), served.clone());
        workers.push(tokio::spawn(async move {
            let mut outcomes: [Outcomes; 3] = Default::default();
            for (kind, what, bytes, seal) in share {
                let copy = (&bytes[..], seal.as_deref());
                on_copy(&service, copy, &asks, &served, &mut outcomes[kind], &what).await;
            }
            outcomes
        }));
    }
    let mut outcomes: [Outcomes; 3] = Default::default();
    for worker in workers {
        for (all, one) in outcomes.iter_mut().zip(worker.await.unwrap()) {
            all.refused += one.refused;
            all.same += one.same;
            all.older.extend(one.older);
            all.refused_requests.extend(one.refused_requests);
        }
    }
    let [flips, cuts, swapped] = outcomes;
    eprintln!("damage ({name}): {count} copies");
    eprintln!("damage ({name}): bits flipped: {flips:?}");
    eprintln!("damage ({name}): cut short: {cuts:?}");
    eprintln!("damage ({name}): an older copy: {swapped:?}");
    // Nothing it never held is served: `on_copy` fails on that. Nor is an older state, for any
    // damage: a store older than its seal is refused, one whose latest commit was damaged
    // after a kill included, which redb takes for a commit a crash tore, and drops.
    assert!(
        flips.older.is_empty(),
        "seed {seed}: a flipped bit rolled the store back: {:?}",
        flips.older
    );
    assert!(
        cuts.older.is_empty(),
        "seed {seed}: a cut rolled the store back: {:?}",
        cuts.older
    );
    // An older copy of the store and a missing seal are refused. The latest store beside an
    // older seal is served whole: a power cut leaves the same. An older copy of both, put back together, is a sound store and seal of an
    // earlier state, and nothing on the host tells it from the latest: it is served. See the
    // README's limits.
    assert_eq!(
        swapped.older,
        vec!["an older copy with its seal".to_string()],
        "{swapped:?}"
    );
    assert_eq!(swapped.refused, 2, "{swapped:?}");
    tidy(&dirs.iter().map(PathBuf::as_path).collect::<Vec<_>>());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_store_is_refused_or_served_whole_after_a_stop() {
    damage(false).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_store_is_refused_or_served_whole_after_a_kill() {
    damage(true).await;
}
