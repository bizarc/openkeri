//! Runnable KERI services on [`openkeri`]: each a party of the core crate
//! behind the servers of `openkeri-net`, with its state in a file of
//! `openkeri-store`.
//!
//! - A **witness** signs the events of the identifiers that name it, tells
//!   the other witnesses, and keeps a mailbox for its controllers.
//! - A **watcher** follows identifiers by their introductions, keeps the
//!   first version it sees of each log, and answers for what it holds.
//! - A **registrar** takes credential registries from their issuers, and an
//!   **observer** keeps a copy of the registries it follows, so a verifier
//!   checks a credential's state without reaching its issuer.
//! - A **ledger** registrar anchors the events that name it on a ledger.
//!
//! Each answers `GET /health`: `204` where it can do its work, and `503` with
//! the reason where it cannot. With the `metrics` setting it gives its counters
//! as text on a port of its own.
//!
//! [`run`] starts one from a [`Config`]; the binary `openkeri-serve` reads
//! the configuration from a file and runs until it is interrupted.
//! [`run_with_key`] starts one whose key is held elsewhere than in a file.

#![forbid(unsafe_code)]

mod config;
mod control;
mod escrow;
mod health;
mod ledger;
mod log;
mod probe;

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

use openkeri::cesr;
use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{Format, Message};
use openkeri::http::{self, Request, Response};
use openkeri::keys::{signature_by, Sign, Signer};
use openkeri::observer::Observer;
use openkeri::routed::Heading;
use openkeri::tel;
use openkeri::watch::Watcher;
use openkeri::witness::Witness;
use openkeri::{keep, Error, Result};
use openkeri_net::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use openkeri_net::rustls::ServerConfig;
use openkeri_net::{
    open_registrar, open_registrar_through, AdmissionHost, Client, Follow, Handler, Host,
    RegistrarHost, Shelf, WitnessHost,
};
use openkeri_store::{File, Position};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

use health::{goes_on, writes, Admission, Check, Measure, Metrics, Observed, Sizes};
use ledger::Shared;

pub use config::{Config, Kind, Source};
pub use control::{backup, control_path, listing, restore, Listing};
pub use escrow::{clear_escrow, escrowed, Waiting};
pub use ledger::FileLedger;
pub use log::{Level, Log};
pub use probe::probe;

/// What removes from one host's mailbox: given the age and the size it keeps.
type Trim = Box<dyn Fn(Option<Duration>, Option<usize>) -> Result<usize> + Send>;

/// The longest a service waits between two removals from its mailbox.
pub const TRIM: Duration = Duration::from_secs(60);

fn failed(what: &str, error: impl std::fmt::Display) -> Error {
    Error(format!("{what}: {error}"))
}

/// Writes a new signing seed to a file that only its owner can read, and gives the public key
/// of a key that cannot rotate, which is the identifier of a witness or a ledger registrar
/// that signs with it. A file already there is left as it is, and that is an error.
pub fn new_key(path: impl AsRef<Path>) -> Result<String> {
    // The seed and its text are wiped when dropped: the file is where the seed is kept.
    let mut seed = Zeroizing::new([0u8; 32]);
    keep::entropy(&mut seed[..])?;
    let text = Zeroizing::new(cesr::encode("A", &seed[..])?);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path.as_ref())
        .map_err(|e| failed("the key file could not be made", e))?;
    // Joined in one piece of memory: `format!` would leave a part behind as it grew.
    let line = Zeroizing::new([text.as_str(), "\n"].concat());
    std::io::Write::write_all(&mut file, line.as_bytes())
        .map_err(|e| failed("the key file could not be written", e))?;
    Ok(Signer::from_qb64(&text, false)?.public_key())
}

/// The signer a key file holds, for a key that cannot rotate.
pub fn read_key(path: impl AsRef<Path>) -> Result<Signer> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path.as_ref())
            .map_err(|e| failed("the key file could not be read", e))?,
    );
    Signer::from_qb64(text.trim(), false)
}

/// A service that is running.
pub struct Running {
    /// Which service it is.
    pub kind: Kind,
    /// The address its HTTP server listens on.
    pub http: SocketAddr,
    /// The address it takes direct connections on, where it does.
    pub tcp: Option<SocketAddr>,
    /// The address of a witness's admission port, where it has one.
    pub admission: Option<SocketAddr>,
    /// The address its counters are given on, where they are.
    pub metrics: Option<SocketAddr>,
    /// The identifier it signs as, where it has a key.
    pub identifier: Option<String>,
    /// What answers its requests: the same handler its servers call.
    pub handler: Arc<dyn Handler>,
    tasks: Vec<JoinHandle<()>>,
    store: File,
    /// The service's log: what starts it writes its own lines there too.
    pub log: Log,
}

impl Running {
    /// Where the service's store is now: its identifier and its count of commits. A program
    /// that keeps this off the host, and starts the service with it in [`Config::known`], has
    /// an older copy of the store and its seal refused ([`File::open_at`]).
    pub fn position(&self) -> Result<Position> {
        self.store.position()
    }

    /// Stops the servers and the rounds of fetching, and waits until nothing of the service
    /// holds its store, so that the store can be opened again at once. A connection a peer
    /// keeps open is waited for two seconds at most. What was written to the store stays.
    pub async fn stop(self) {
        for task in &self.tasks {
            task.abort();
        }
        for task in self.tasks {
            let _ = task.await;
        }
        for _ in 0..200 {
            if Arc::strong_count(&self.handler) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Runs until its HTTP server ends, which it does not of itself: it is stopped, or its
    /// task panicked.
    pub async fn wait(mut self) {
        if !self.tasks.is_empty() {
            // Awaited here, it is not awaited again by `stop`, which would panic.
            let _ = self.tasks.remove(0).await;
        }
        self.stop().await;
    }
}

fn scheme_of(url: &str) -> &str {
    url.split_once("://").map_or("http", |(scheme, _)| scheme)
}

/// The signed replies by which a party with a key gives the URLs it is reached at, and says
/// it is its own controller there: what its introduction is answered with.
fn own_replies(
    pre: &str,
    urls: &[String],
    sign: impl Fn(&[u8]) -> Result<Vec<u8>>,
) -> Result<Vec<Message>> {
    let now = openkeri_net::now();
    let heading = Heading {
        sender: pre,
        dt: &now,
        route: "",
    };
    let mut events = Vec::new();
    for url in urls {
        events.push(Endpoints::location_reply(
            heading,
            pre,
            scheme_of(url),
            url,
            Format::V1,
        )?);
    }
    if !urls.is_empty() {
        events.push(Endpoints::role_reply(
            heading,
            pre,
            "controller",
            pre,
            true,
            Format::V1,
        )?);
    }
    events
        .into_iter()
        .map(|event| {
            let signature = sign(&event.raw)?;
            let mut message = Message::new(event, vec![]);
            message.receipts.push((pre.to_string(), signature));
            Ok(message)
        })
        .collect()
}

fn tls_of(config: &Config) -> Result<Option<Arc<ServerConfig>>> {
    let Some((chain, key)) = &config.tls else {
        return Ok(None);
    };
    let read = |path: &Path| {
        std::fs::read(path).map_err(|e| failed(&format!("{} could not be read", path.display()), e))
    };
    let chain = chain
        .iter()
        .map(|path| read(path).map(CertificateDer::from))
        .collect::<Result<Vec<_>>>()?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(read(key)?));
    let provider = Arc::new(openkeri_net::rustls::crypto::aws_lc_rs::default_provider());
    let tls = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| failed("TLS could not be set up", e))?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(|e| failed("the certificate and key were not taken", e))?;
    Ok(Some(Arc::new(tls)))
}

fn needs<'a, T>(kind: Kind, setting: &str, value: &'a Option<T>) -> Result<&'a T> {
    value.as_ref().ok_or_else(|| {
        Error(format!(
            "a {} needs '{setting}' in its configuration",
            kind.name()
        ))
    })
}

/// Hands a fetched stream to the service's own handler, as if it had been sent to it.
fn hand(handler: &Arc<dyn Handler>, stream: &[u8], path: &str) {
    if !stream.is_empty() {
        handler.request(http::put(stream, path));
    }
}

/// An identifier a watcher follows: from its `watch` setting, an introduction and the
/// identifier it names; from a controller's `/watcher/{watcher}/add`, the identifier and the
/// introduction where the request gave one.
#[derive(Debug, Clone)]
struct Target {
    oobi: Option<String>,
    pre: Option<String>,
}

/// What a watcher follows this round: its `watch` setting, then what the controllers it takes
/// requests from asked it to watch ([`openkeri::endpoint::Endpoints::watched`]).
fn targets(
    host: &Host<Watcher>,
    watch: &[String],
    own: Option<&str>,
    by: &[String],
) -> Vec<Target> {
    let mut targets: Vec<Target> = watch
        .iter()
        .map(|url| Target {
            oobi: Some(url.clone()),
            pre: Oobi::parse(url).ok().and_then(|oobi| oobi.id),
        })
        .collect();
    if let (Some(own), false) = (own, by.is_empty()) {
        for watched in unread(host.with(|_, endpoints| endpoints.watched(own, by))) {
            if !targets
                .iter()
                .any(|t| t.pre.as_deref() == Some(watched.oid.as_str()))
            {
                targets.push(Target {
                    oobi: watched.oobi,
                    pre: Some(watched.oid),
                });
            }
        }
    }
    targets
}

/// Notes in the service's log that a round of a service left something out, since its store did
/// not give back what it holds. Requests for the same are answered with the error.
fn unread<T: Default>(read: openkeri::Result<T>) -> T {
    read.unwrap_or_else(|e| {
        log::error(&format!(
            "openkeri-serve: what is held could not be read: {e}"
        ));
        T::default()
    })
}

/// One round of a watcher: each introduction is fetched and taken in, then the log of each
/// identifier is fetched from every witness the watcher has a URL for.
async fn watch_round<T: openkeri_net::Service>(
    client: &Client,
    host: &Host<T>,
    handler: &Arc<dyn Handler>,
    watch: &[Target],
) {
    for target in watch {
        if let Some(oobi) = target.oobi.as_deref().and_then(|url| Oobi::parse(url).ok()) {
            if let Ok(response) = client.fetch(&oobi.url).await {
                if response.status == 200 {
                    hand(handler, &response.body, "/");
                }
            }
        }
        let Some(pre) = target.pre.clone() else {
            continue;
        };
        let witnesses = unread(host.with(|party, endpoints| {
            let kel = party.log().read(&pre)?;
            let mut urls = Vec::new();
            for witness in kel
                .iter()
                .filter_map(|kel| kel.state())
                .flat_map(|s| &s.witnesses)
            {
                urls.extend(Client::place(endpoints, witness)?);
            }
            urls.retain(|url| !url.starts_with("tcp://"));
            Ok(urls)
        }));
        for witness in witnesses {
            if let Ok(response) = client.send(&witness, &http::log_query(&pre, None)).await {
                if response.status == 200 {
                    hand(handler, &response.body, "/");
                }
            }
        }
    }
}

/// One round of a watcher's reading of ledgers. An event whose backers are ledger registrars
/// waits until enough of their ledgers hold it. For each entry the watcher's log waits on,
/// it asks the registrar, where it has a URL for it, and records an entry the registrar's
/// signed answer gives as final.
async fn ledger_round(client: &Client, host: &Host<Watcher>) {
    let wanted = unread(host.with(|watcher, endpoints| {
        let mut wanted = Vec::new();
        for (registrar, entry) in watcher.log.wanted()? {
            if let Some(url) = Client::place(endpoints, &registrar)? {
                if !url.starts_with("tcp://") {
                    wanted.push((registrar, entry, url));
                }
            }
        }
        Ok(wanted)
    }));
    for (registrar, entry, url) in wanted {
        if let Ok(found) = client.ledger(&url, &registrar, &entry).await {
            if found.is_final() {
                unread(host.with(|watcher, _| {
                    watcher
                        .log
                        .anchored_on_ledger(&entry.pre, &entry.said, &registrar)
                }));
            }
        }
    }
}

/// One round of a watcher among its peers: from each peer, its copy of the log of each
/// identifier the watcher follows, and the evidence of duplicity it holds against it. Both are
/// taken in as from anyone. A version that differs from the one the watcher saw first is a
/// fork in its own log, which its juror keeps as evidence and the watcher then gives to others.
async fn peer_round(
    client: &Client,
    handler: &Arc<dyn Handler>,
    watch: &[Target],
    peers: &[String],
) {
    for target in watch {
        let Some(pre) = target.pre.clone() else {
            continue;
        };
        for peer in peers {
            for request in [http::log_query(&pre, None), http::duplicity_query(&pre)] {
                if let Ok(response) = client.send(peer, &request).await {
                    if response.status == 200 {
                        hand(handler, &response.body, "/");
                    }
                }
            }
        }
    }
}

/// What an observer has fetched from the registrars it follows, kept between its rounds so that
/// a round asks for what is new and not for everything again.
#[derive(Default)]
struct Following {
    /// The place, in the order the registrar first saw an issuer's events, of the last one the
    /// observer took in, and that event's digest, by registrar URL and issuer.
    logs: BTreeMap<(String, String), (u128, String)>,
    /// The registries, by registrar URL, fetched whole since the service started, and how many
    /// rounds ago each was.
    whole: BTreeMap<(String, String), u32>,
    /// The registry events that new anchors in an issuer's log name and the observer does not
    /// hold yet, by registrar URL, registry and credential: the sequence number of the event
    /// in the credential's history, and how many rounds have asked for it.
    due: BTreeMap<(String, String, String), (u128, u32)>,
}

/// How many rounds an event an anchor names is asked for before the registry is fetched whole
/// again. An anchor may name something that is not in the registry, and an event may reach the
/// registrar after the anchor that names it.
const ASKED: u32 = 5;

/// How many rounds go by before a registry is fetched whole again whatever the anchors say. A
/// revocation may reach the registrar long after its anchor did, when it is no longer asked for
/// by name, and the observer would answer that the credential stands: this bounds for how long.
const WHOLE: u32 = 60;

/// How many credentials an observer asks a registrar for at a time where it fetches a registry
/// whole, so that neither of them holds a large registry in memory at once.
const PART: usize = 250;

/// Fetches a registry of keripy's kind whole from a registrar, [`PART`] credentials at a time,
/// and gives whether it came to the end.
async fn fetch_whole(
    client: &Client,
    host: &Host<Observer>,
    handler: &Arc<dyn Handler>,
    url: &str,
    registry: &str,
) -> bool {
    let mut after: Option<String> = None;
    loop {
        let request = http::registry_page(registry, after.as_deref(), PART);
        let response = match client.send(url, &request).await {
            Ok(response) if response.status == 200 => response,
            _ => return false,
        };
        hand(handler, &response.body, "/");
        let given: BTreeSet<String> = http::messages(&response)
            .unwrap_or_default()
            .iter()
            .map(|message| message.event.pre().to_string())
            .filter(|pre| pre != registry)
            .collect();
        // Fewer is the last part, and more the whole registry, from a registrar that does not
        // know the question.
        if given.len() != PART {
            return true;
        }
        // The next part goes on from a credential the observer took in, and each time from a
        // later one: a registrar cannot keep it asking with credentials nobody issued.
        let taken = unread(host.with(|observer, _| {
            for credential in given.iter().rev() {
                if observer.tel.status(registry, credential)? != tel::Status::NotIssued {
                    return Ok(Some(credential.clone()));
                }
            }
            Ok(None)
        }));
        match taken {
            Some(last) if after.as_ref().is_none_or(|after| last > *after) => after = Some(last),
            // A registrar that does not know the question, with as many credentials as a part
            // has, gives them again.
            Some(_) => return true,
            None => return false,
        }
    }
}

/// One round of an observer: from each registrar it follows, the issuers' logs first, since
/// they anchor the registries, then the registries. The Merkle proofs of a registry of the
/// specification come before its events, which are taken in under them.
///
/// After a registry of keripy's kind was fetched whole once, a round asks each issuer's log
/// from the last event taken in, by its place in the registrar's order, and then only the credentials whose events the new
/// anchors name: what a round costs follows what changed, not what the registrar holds. Every
/// [`WHOLE`] rounds it fetches the registry whole again.
async fn follow_round(
    client: &Client,
    host: &Host<Observer>,
    handler: &Arc<dyn Handler>,
    follow: &[Source],
    following: &mut Following,
) {
    for rounds in following.whole.values_mut() {
        *rounds += 1;
    }
    following.whole.retain(|_, rounds| *rounds < WHOLE);
    for source in follow {
        // The anchors the issuers' new events hold: (issuer, what the seal names, its sn).
        let mut anchors: Vec<(String, String, u128)> = Vec::new();
        for issuer in &source.issuers {
            let key = (source.url.clone(), issuer.clone());
            let last = following.logs.get(&key).cloned();
            let asks = match &last {
                Some((seen, _)) => http::log_query_seen(issuer, *seen),
                None => http::log_query(issuer, None),
            };
            let Ok(mut response) = client.send(&source.url, &asks).await else {
                continue;
            };
            let mut messages = http::messages(&response).unwrap_or_default();
            // The place of the first message in the registrar's order: where the query asked
            // from, if the event there is the one it was.
            let mut place = last.as_ref().map_or(0, |(seen, _)| *seen);
            let joins = last.as_ref().is_none_or(|(_, said)| {
                messages
                    .first()
                    .is_some_and(|first| first.event.said() == said)
            });
            if !joins {
                // The registrar's order is another now, as when it was set up again, or it gives
                // logs whole: the whole log.
                if !messages
                    .first()
                    .is_some_and(|m| m.event.sn().is_ok_and(|sn| sn == 0))
                {
                    let whole = http::log_query(issuer, None);
                    match client.send(&source.url, &whole).await {
                        Ok(whole) => response = whole,
                        Err(_) => continue,
                    }
                    messages = http::messages(&response).unwrap_or_default();
                }
                place = 0;
            }
            if response.status != 200 {
                continue;
            }
            hand(handler, &response.body, "/");
            // The next round asks from the last event before the first one the observer did not
            // take in: one that waits, for receipts for example, is fetched again.
            let taken = unread(host.with(|observer, _| {
                let Some(kel) = observer.log.read(issuer)? else {
                    return Ok(0);
                };
                for (at, message) in messages.iter().enumerate() {
                    // The log knows each event it took in by its digest, superseded or not.
                    if kel.first_seen(message.event.said())?.is_none() {
                        return Ok(at);
                    }
                }
                Ok(messages.len())
            }));
            if let Some(end) = taken.checked_sub(1) {
                let said = messages[end].event.said().to_string();
                following.logs.insert(key, (place + end as u128, said));
            }
            // The event asked from was looked at in the round that took it in.
            let looked = usize::from(joins && last.is_some());
            for message in messages.iter().take(taken).skip(looked) {
                for seal in message.event.anchors() {
                    let (Some(i), Some(s)) = (seal["i"].as_str(), seal["s"].as_str()) else {
                        continue;
                    };
                    if let Ok(s) = u128::from_str_radix(s, 16) {
                        anchors.push((issuer.clone(), i.to_string(), s));
                    }
                }
            }
        }
        for registry in &source.registries {
            let key = (source.url.clone(), registry.clone());
            let issuer = unread(host.with(|observer, _| {
                let held = observer.tel.registry(registry)?;
                Ok(held.map(|held| held.issuer.clone()))
            }));
            for (by, named, sn) in &anchors {
                if issuer.as_deref() != Some(by.as_str()) {
                    continue;
                }
                if named == registry {
                    // A management event: the registry whole, which carries them.
                    following.whole.remove(&key);
                } else {
                    following
                        .due
                        .entry((source.url.clone(), registry.clone(), named.clone()))
                        .or_insert((*sn, 0));
                }
            }
            if issuer.is_none() || !following.whole.contains_key(&key) {
                if fetch_whole(client, host, handler, &source.url, registry).await {
                    following.whole.insert(key.clone(), 0);
                    following
                        .due
                        .retain(|(url, reg, _), _| (url, reg) != (&key.0, &key.1));
                }
                continue;
            }
            let due: Vec<(String, u128)> = following
                .due
                .iter()
                .filter(|((url, reg, _), _)| (url, reg) == (&key.0, &key.1))
                .map(|((_, _, credential), (sn, _))| (credential.clone(), *sn))
                .collect();
            for (credential, sn) in due {
                // Whether the event is held, in any of the registries followed here: an anchor
                // does not say which registry of its issuer the event is in.
                let holds = |credential: &str| {
                    unread(host.with(|observer, _| {
                        for registry in &source.registries {
                            let held = match observer.tel.status(registry, credential)? {
                                tel::Status::NotIssued => false,
                                tel::Status::Issued { .. } => sn == 0,
                                tel::Status::Revoked { .. } => sn <= 1,
                            };
                            if held {
                                return Ok(true);
                            }
                        }
                        Ok(false)
                    }))
                };
                if !holds(&credential) {
                    let request =
                        Request::get(&format!("/query?typ=tel&reg={registry}&vcid={credential}"));
                    if let Ok(response) = client.send(&source.url, &request).await {
                        if response.status == 200 {
                            hand(handler, &response.body, "/");
                        }
                    }
                }
                let held = holds(&credential);
                let entry = (source.url.clone(), registry.clone(), credential);
                if held {
                    following.due.remove(&entry);
                } else if let Some((_, asked)) = following.due.get_mut(&entry) {
                    *asked += 1;
                    if *asked >= ASKED {
                        following.due.remove(&entry);
                        following.whole.remove(&key);
                    }
                }
            }
        }
        for rd in &source.specification {
            let proofs = format!("/registry/{rd}/proofs");
            for (request, path) in [
                (Request::get(&proofs), proofs.clone()),
                (Request::get(&format!("/registry/{rd}")), "/registry".into()),
            ] {
                if let Ok(response) = client.send(&source.url, &request).await {
                    if response.status == 200 {
                        hand(handler, &response.body, &path);
                    }
                }
            }
        }
    }
}

/// A handler that writes to the service's log. At the level `requests`: each request and its
/// answer, as one line with the method, the path, the type and the route of each message in
/// the body, the status, and the reason where the request is refused. At every level: a request
/// answered with a status of 500 or more, with the reason. It writes no body and no header.
struct Logged(Arc<dyn Handler>, Log);

/// The values of the field `label` in a stream of JSON messages, in the order they appear.
fn fields(body: &[u8], label: &str) -> Vec<String> {
    let text = String::from_utf8_lossy(body);
    let mark = format!("\"{label}\":\"");
    text.match_indices(&mark)
        .filter_map(|(at, _)| {
            let rest = &text[at + mark.len()..];
            rest.find('"').map(|end| rest[..end].to_string())
        })
        .collect()
}

impl Logged {
    fn line(request: &Request, response: &Response) -> String {
        let mut line = format!("{} {}", request.method, request.path);
        let (types, routes) = (fields(&request.body, "t"), fields(&request.body, "r"));
        if !types.is_empty() {
            line += &format!(" [{}]", types.join(" "));
        }
        if !routes.is_empty() {
            line += &format!(" ({})", routes.join(" "));
        }
        line += &format!(" -> {}", response.status);
        if response.status >= 400 {
            line += &format!(" {}", String::from_utf8_lossy(&response.body));
        }
        line
    }
}

impl Handler for Logged {
    fn request(&self, request: Request) -> Response {
        if self.1.level() == Level::Requests {
            let response = self.0.request(request.clone());
            self.1.request(&Self::line(&request, &response));
            return response;
        }
        let asked = format!("{} {}", request.method, request.path);
        let response = self.0.request(request);
        if response.status >= 500 {
            self.1.error(&format!(
                "{asked} -> {} {}",
                response.status,
                String::from_utf8_lossy(&response.body)
            ));
        }
        response
    }

    fn stream(&self, bytes: &[u8]) -> Vec<u8> {
        let answer = self.0.stream(bytes);
        if self.1.level() == Level::Requests {
            self.1.request(&format!(
                "stream [{}] -> {} bytes",
                fields(bytes, "t").join(" "),
                answer.len()
            ));
        }
        answer
    }

    fn follow(&self, request: &Request, first: &Response) -> Option<Follow> {
        self.0.follow(request, first)
    }
}

/// What a running service answers about its escrow, under its host's lock. What it dropped
/// is removed from its store before it answers, and written to its log.
fn operator<T>(host: &Host<T>, log: &Log) -> control::Escrows
where
    T: openkeri_net::Service + escrow::Holds,
{
    let (host, log) = (host.clone(), log.clone());
    Arc::new(move |request| {
        let answer = host.with(|party, _| escrow::answer(party, request))?;
        if let Some(stopped) = host.stopped() {
            return Err(Error(stopped));
        }
        if let Some(gone) = answer["cleared"].as_u64() {
            log.service(&format!(
                "the operator cleared the escrow: {gone} waiting messages dropped"
            ));
        }
        Ok(answer)
    })
}

/// Starts a service: opens its store, takes up the state it holds, and listens. It runs on
/// the tokio runtime it is called in, until [`Running::stop`]. It signs with the key in the file
/// that `key` names, where it has a key.
pub async fn run(kind: Kind, config: &Config) -> Result<Running> {
    let signer: Option<Box<dyn Sign>> = match kind {
        Kind::Witness | Kind::Ledger => Some(Box::new(read_key(needs(kind, "key", &config.key)?)?)),
        Kind::Watcher => match &config.key {
            Some(path) => Some(Box::new(read_key(path)?)),
            None => None,
        },
        Kind::Registrar | Kind::Observer => None,
    };
    start(kind, config, signer).await
}

/// Starts a service that signs with this key, wherever it is held, in place of one in a file: for
/// a program that keeps its key in a key service or a hardware module. A service signs as it
/// starts, where `urls` are set, so a key that does not sign then is an error here. The
/// configuration names no `key`.
pub async fn run_with_key(
    kind: Kind,
    config: &Config,
    signer: impl Sign + 'static,
) -> Result<Running> {
    if config.key.is_some() {
        return Err(Error(
            "'key' names a key file, and the service was given its key".into(),
        ));
    }
    if matches!(kind, Kind::Registrar | Kind::Observer) {
        return Err(Error(format!(
            "a service of kind {} has no key",
            kind.name()
        )));
    }
    start(kind, config, Some(Box::new(signer))).await
}

async fn start(kind: Kind, config: &Config, signer: Option<Box<dyn Sign>>) -> Result<Running> {
    let keyless = || Error(format!("a service of kind {} needs a key", kind.name()));
    if config.admission.is_some() && !(kind == Kind::Witness && config.codes) {
        return Err(Error("'admission' is for a witness that uses codes".into()));
    }
    if config.codes && kind != Kind::Witness {
        return Err(Error("'codes' is for a witness".into()));
    }
    if kind == Kind::Witness && !config.controllers.is_empty() && !config.codes {
        return Err(Error(
            "'controllers' is for a witness that uses codes, whose operators they are".into(),
        ));
    }
    let log = Log::open(config)?;
    let file = match &config.known {
        Some(known) => File::open_at(&config.store, known)?,
        None => File::open(&config.store)?,
    };
    if let Some(mark) = file.restored()? {
        log.service(&format!(
            "the store {} was put back {} from a backup that was not shown to be the latest, \
             last from one at {} commits: what it took after that backup was forgotten",
            config.store.display(),
            match mark.times {
                1 => "once".to_string(),
                times => format!("{times} times"),
            },
            mark.from
        ));
    }
    let store = || -> Shelf { Box::new(file.clone()) };
    let client = Client::new();
    let tls = tls_of(config)?;
    let mut tasks: Vec<JoinHandle<()>> = Vec::new();
    let mut streams = false;
    let mut admission: Option<Arc<dyn Handler>> = None;
    // What removes from the service's mailbox what it no longer keeps.
    let mut trims: Vec<Trim> = Vec::new();
    // What its health is told by, and what its counters are read from.
    let mut checks: Vec<Check> = vec![Box::new({
        let file = file.clone();
        move || file.check()
    })];
    let measure: Measure;
    let escrows: control::Escrows;
    let rounds = Arc::new(AtomicU64::new(0));

    let (handler, identifier): (Arc<dyn Handler>, Option<String>) = match kind {
        Kind::Witness => {
            let signer = signer.ok_or_else(keyless)?;
            let host = match config.cache {
                Some(limit) => Host::open_through(file.clone(), |store| {
                    Witness::open_through(signer, store, limit)
                })?,
                None => Host::open(store(), |store| Witness::open(signer, store))?,
            }
            .hold(config.hold);
            let pre = host.with(|witness, _| witness.pre().to_string());
            let replies = host.with(|witness, _| {
                witness.serve_only(config.serves.clone());
                witness.codes.require(config.codes);
                witness.take_admissions_from(config.controllers.clone());
                own_replies(&pre, &config.urls, |bytes| witness.sign(bytes))
            })?;
            host.with(|witness, endpoints| {
                replies
                    .iter()
                    .try_for_each(|reply| endpoints.process(reply, &witness.log).map(|_| ()))?;
                // Admissions held from before, by operators listed now.
                witness.admissions(endpoints, &openkeri_net::now())?;
                Ok::<_, openkeri::Error>(())
            })?;
            trims.push(Box::new({
                let host = host.clone();
                move |before, bytes| host.trim(before, bytes)
            }));
            checks.push(writes(&host));
            escrows = operator(&host, &log);
            measure = Box::new({
                let host = host.clone();
                move || {
                    host.with(|witness, _| Sizes {
                        registry_events: Some(witness.tel.accepted()),
                        registry_escrow: Some(witness.tel.escrowed().count()),
                        ..Sizes::of(&witness.log)
                    })
                }
            });
            let mut host = WitnessHost::over(host, client.clone());
            if let Some(fanout) = config.fanout {
                host = host.fanout(fanout);
            }
            if config.admission.is_some() {
                admission = Some(Arc::new(AdmissionHost::new(
                    host.clone(),
                    config.urls.clone(),
                )));
            }
            streams = true;
            (Arc::new(host), Some(pre))
        }
        Kind::Watcher => {
            let keyed = |watcher: Watcher| match signer {
                Some(signer) => watcher.keyed(signer),
                None => Ok(watcher),
            };
            let host = match config.cache {
                Some(limit) => Host::open_through(file.clone(), |store| {
                    Watcher::open_through(None, store, limit).and_then(keyed)
                })?,
                None => Host::open(store(), |store| Watcher::open(None, store).and_then(keyed))?,
            }
            .hold(config.hold);
            let pre = host.with(|watcher, _| watcher.pre());
            if let Some(pre) = &pre {
                let replies = host.with(|watcher, _| {
                    own_replies(pre, &config.urls, |bytes| {
                        Ok(watcher.sign(bytes)?.unwrap_or_default())
                    })
                })?;
                host.with(|watcher, endpoints| {
                    replies
                        .iter()
                        .try_for_each(|reply| endpoints.process(reply, &watcher.log).map(|_| ()))
                })?;
            }
            let handler: Arc<dyn Handler> = Arc::new(host.clone());
            trims.push(Box::new({
                let host = host.clone();
                move |before, bytes| host.trim(before, bytes)
            }));
            checks.push(writes(&host));
            escrows = operator(&host, &log);
            measure = Box::new({
                let host = host.clone();
                move || host.with(|watcher, _| Sizes::of(&watcher.log))
            });
            if !config.controllers.is_empty() && pre.is_none() {
                return Err(Error(
                    "'controllers' is for a watcher with a key, which their requests name".into(),
                ));
            }
            if !config.watch.is_empty() || !config.controllers.is_empty() {
                let (client, handler, watch, peers, every, by, own, rounds) = (
                    client.clone(),
                    handler.clone(),
                    config.watch.clone(),
                    config.peers.clone(),
                    config.every,
                    config.controllers.clone(),
                    pre.clone(),
                    rounds.clone(),
                );
                let following = tokio::spawn(log::LOG.scope(log.clone(), async move {
                    loop {
                        let watch = targets(&host, &watch, own.as_deref(), &by);
                        watch_round(&client, &host, &handler, &watch).await;
                        ledger_round(&client, &host).await;
                        peer_round(&client, &handler, &watch, &peers).await;
                        rounds.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(every.max(Duration::from_millis(50))).await;
                    }
                }));
                checks.push(goes_on(&following, "following what it watches"));
                tasks.push(following);
            }
            streams = true;
            (handler, pre)
        }
        Kind::Registrar | Kind::Observer => {
            let host = match config.cache {
                Some(limit) => {
                    Host::open_through(file.clone(), |store| Observer::open_through(store, limit))?
                }
                None => Host::open(store(), |store| Observer::open(store))?,
            }
            .hold(config.hold);
            trims.push(Box::new({
                let host = host.clone();
                move |before, bytes| host.trim(before, bytes)
            }));
            checks.push(writes(&host));
            escrows = operator(&host, &log);
            measure = Box::new({
                let host = host.clone();
                move || {
                    host.with(|observer, _| Sizes {
                        registry_events: Some(observer.tel.accepted()),
                        registry_escrow: Some(
                            observer.tel.escrowed().count()
                                + observer.registries.escrowed().count(),
                        ),
                        ..Sizes::of(&observer.log)
                    })
                }
            });
            let handler: Arc<dyn Handler> = Arc::new(host.clone());
            if !config.follow.is_empty() || !config.controllers.is_empty() {
                let (client, handler, every, by, rounds) = (
                    client.clone(),
                    handler.clone(),
                    config.every,
                    config.controllers.clone(),
                    rounds.clone(),
                );
                let fixed = config.follow.clone();
                let following = tokio::spawn(log::LOG.scope(log.clone(), async move {
                    let mut following = Following::default();
                    loop {
                        // The `follow` setting, then what the controllers it takes requests
                        // from asked it to follow ([`openkeri::endpoint::Endpoints::followed`]).
                        let mut follow = fixed.clone();
                        for asked in unread(host.with(|_, endpoints| endpoints.followed(&by))) {
                            let keripy = asked.kind == "keripy";
                            follow.push(Source {
                                url: asked.url,
                                issuers: vec![asked.issuer],
                                registries: if keripy {
                                    vec![asked.oid.clone()]
                                } else {
                                    vec![]
                                },
                                specification: if keripy { vec![] } else { vec![asked.oid] },
                            });
                        }
                        follow_round(&client, &host, &handler, &follow, &mut following).await;
                        rounds.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(every.max(Duration::from_millis(50))).await;
                    }
                }));
                checks.push(goes_on(&following, "following its registrars"));
                tasks.push(following);
            }
            (handler, None)
        }
        Kind::Ledger => {
            let signer = signer.ok_or_else(keyless)?;
            let pre = signer.public_key();
            let ledger = Shared::new(FileLedger::open(needs(kind, "ledger", &config.ledger)?)?);
            let host = match config.cache {
                Some(limit) => Host::open_through(file.clone(), |store| {
                    open_registrar_through(&pre, store, limit)
                })?,
                None => Host::open(store(), |store| open_registrar(&pre, store))?,
            }
            .hold(config.hold);
            // Its introduction gives the URLs its ledger is asked at.
            let replies = own_replies(&pre, &config.urls, |bytes| {
                signature_by(&signer, &pre, bytes)
            })?;
            host.with(|registrar, endpoints| {
                replies
                    .iter()
                    .try_for_each(|reply| endpoints.process(reply, &registrar.log).map(|_| ()))
            })?;
            trims.push(Box::new({
                let host = host.clone();
                move |before, bytes| host.trim(before, bytes)
            }));
            checks.push(writes(&host));
            escrows = operator(&host, &log);
            checks.push(Box::new({
                let ledger = ledger.clone();
                move || ledger.check()
            }));
            measure = Box::new({
                let host = host.clone();
                move || {
                    host.with(|registrar, _| Sizes {
                        ledger_due: Some(registrar.due().len()),
                        ..Sizes::of(&registrar.log)
                    })
                }
            });
            let host = RegistrarHost::new(host, signer, Box::new(ledger))?;
            // What was owed when the service last stopped is written first.
            host.settle();
            (Arc::new(host), Some(pre))
        }
    };

    let handler: Arc<dyn Handler> = Arc::new(Logged(handler, log.clone()));

    if config.mailbox_age.is_some() || config.mailbox_bytes.is_some() {
        let (age, bytes, every) = (config.mailbox_age, config.mailbox_bytes, config.every);
        let trimming = tokio::spawn(log::LOG.scope(log.clone(), async move {
            loop {
                for trim in &trims {
                    unread(trim(age, bytes));
                }
                tokio::time::sleep(every.clamp(Duration::from_millis(50), TRIM)).await;
            }
        }));
        checks.push(goes_on(&trimming, "trimming its mailbox"));
        tasks.push(trimming);
    }
    // The operator's socket. A service that cannot listen there runs all the same, as one
    // whose store is too deep in directories for a socket's name: its backup is then made
    // while it is stopped.
    #[cfg(not(unix))]
    drop(escrows);
    #[cfg(unix)]
    match control::listen(control_path(&config.store), file.clone(), escrows) {
        Ok(listening) => tasks.push(listening),
        Err(why) => log.service(&format!(
            "nothing is asked of the service while it runs: {why}"
        )),
    }
    let follows = matches!(kind, Kind::Watcher | Kind::Registrar | Kind::Observer);
    let service = Arc::new(Observed::new(
        kind,
        handler,
        checks,
        measure,
        follows.then_some(rounds),
        file.clone(),
    ));
    let handler: Arc<dyn Handler> = service.clone();

    let bind = |address: String| async move {
        TcpListener::bind(&address)
            .await
            .map_err(|e| failed(&format!("{address} could not be listened on"), e))
    };
    let limits = config.limits;
    let listener = bind(config.http.clone()).await?;
    let http = listener
        .local_addr()
        .map_err(|e| failed("the listener has no address", e))?;
    let serving = handler.clone();
    tasks.insert(
        0,
        tokio::spawn(async move {
            let _ = openkeri_net::serve_with(listener, serving, tls, limits).await;
        }),
    );
    let mut admitting = None;
    if let (Some(handler), Some(address)) = (admission, &config.admission) {
        let handler = Arc::new(Admission::new(service.clone(), handler));
        let listener = bind(address.clone()).await?;
        admitting = listener.local_addr().ok();
        tasks.push(tokio::spawn(async move {
            let _ = openkeri_net::serve_with(listener, handler, None, limits).await;
        }));
    }
    let mut metrics = None;
    if let Some(address) = &config.metrics {
        let handler = Arc::new(Metrics::new(service.clone()));
        let listener = bind(address.clone()).await?;
        metrics = listener.local_addr().ok();
        tasks.push(tokio::spawn(async move {
            let _ = openkeri_net::serve_with(listener, handler, None, limits).await;
        }));
    }
    // The handler given is the last holder of the service once its servers stop.
    drop(service);
    let mut tcp = None;
    if let (true, Some(address)) = (streams, &config.tcp) {
        let listener = bind(address.clone()).await?;
        tcp = listener.local_addr().ok();
        let serving = handler.clone();
        tasks.push(tokio::spawn(async move {
            let _ = openkeri_net::tcp::serve_with(listener, serving, limits).await;
        }));
    }
    Ok(Running {
        kind,
        http,
        tcp,
        admission: admitting,
        metrics,
        identifier,
        handler,
        tasks,
        store: file,
        log,
    })
}
