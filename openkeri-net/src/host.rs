use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use openkeri::endpoint::Endpoints;
use openkeri::http::{self, Request, Response};
use openkeri::kel::Log;
use openkeri::keys::{signature_text, Sign};
use openkeri::ledger::{Entry, Found, Ledger};
use openkeri::mailbox::{self, Mailbox};
use openkeri::observer::Observer;
use openkeri::registrar::Registrar;
use openkeri::store::{Memory, Persist, Store, Stored};
use openkeri::watch::Watcher;
use openkeri::witness::{Answer, Visit, Witness};
use openkeri::Result;

use crate::server::Follow;
use crate::{Client, Handler};

/// The store behind a host: any store that can move between threads.
pub type Shelf = Box<dyn Store + Send>;

/// How long a mailbox query's connection is kept open for what arrives later, unless the host
/// is told another time.
pub const HOLD: Duration = Duration::from_secs(30);

/// A lock that a panic elsewhere does not close: the state behind it is only ever changed
/// through the core crate's functions, which leave it whole.
fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// What a host puts behind a server: a party of the core crate that answers requests.
pub trait Service: Persist + Send + 'static {
    /// The answer to an HTTP request.
    fn request(
        &mut self,
        endpoints: &mut Endpoints,
        mailbox: &mut Mailbox,
        request: &Request,
        now: &str,
    ) -> Response;

    /// What goes back on a direct connection.
    fn stream(
        &mut self,
        endpoints: &mut Endpoints,
        mailbox: &mut Mailbox,
        bytes: &[u8],
        now: &str,
    ) -> Vec<u8>;

    /// The party's logs.
    fn log(&self) -> &Log;
}

macro_rules! service {
    ($party:ty, $request:path, $stream:path) => {
        impl Service for $party {
            fn request(
                &mut self,
                endpoints: &mut Endpoints,
                mailbox: &mut Mailbox,
                request: &Request,
                now: &str,
            ) -> Response {
                $request(self, endpoints, mailbox, request, now)
            }
            fn stream(
                &mut self,
                endpoints: &mut Endpoints,
                mailbox: &mut Mailbox,
                bytes: &[u8],
                now: &str,
            ) -> Vec<u8> {
                $stream(self, endpoints, mailbox, bytes, now)
            }
            fn log(&self) -> &Log {
                &self.log
            }
        }
    };
}

service!(Witness, http::witness, http::witness_stream);
service!(Watcher, http::watcher, http::watcher_stream);
service!(Observer, http::observer, http::observer_stream);

impl Service for Registrar {
    fn request(
        &mut self,
        endpoints: &mut Endpoints,
        mailbox: &mut Mailbox,
        request: &Request,
        now: &str,
    ) -> Response {
        http::registrar(self, endpoints, mailbox, request, now)
    }
    /// A registrar takes its events over HTTP, where each gets an answer.
    fn stream(&mut self, _: &mut Endpoints, _: &mut Mailbox, _: &[u8], _: &str) -> Vec<u8> {
        Vec::new()
    }
    fn log(&self) -> &Log {
        &self.log
    }
}

/// The state of a host: the party, its endpoint records and the mailbox it keeps.
type Held<T> = Stored<(T, Endpoints, Mailbox), Shelf>;

struct Shared<T: Service> {
    state: Mutex<Held<T>>,
    /// Why the host stopped, where its store refused a write. What is in memory is then ahead
    /// of the store, so the host answers nothing more until it is opened again.
    stopped: Mutex<Option<String>>,
    hold: Mutex<Duration>,
}

/// A party behind a server, with a store behind the party. Each request is answered as the
/// core crate's function for the party answers it, and what the request changed is written to
/// the store, in one batch, before the answer goes out.
///
/// A mailbox query is answered with what the mailbox holds, and its connection is kept open
/// for [`HOLD`] and sent what arrives meanwhile.
pub struct Host<T: Service> {
    shared: Arc<Shared<T>>,
}

impl<T: Service> Clone for Host<T> {
    fn clone(&self) -> Self {
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl<T: Service> Host<T> {
    /// A host that keeps its state in memory alone.
    pub fn new(party: T, endpoints: Endpoints) -> Self {
        Self::stored(party, endpoints, Mailbox::new(), Box::new(Memory::new()))
            .expect("a store in memory takes every write")
    }

    /// A host for a state built in memory, which writes what the store lacks of it.
    pub fn stored(party: T, endpoints: Endpoints, mailbox: Mailbox, store: Shelf) -> Result<Self> {
        Ok(Self::holding(Stored::new(
            (party, endpoints, mailbox),
            store,
        )?))
    }

    /// A host for a state read from a store: `load` reads the party, and the endpoint records
    /// and the mailbox are read against its logs.
    pub fn open(store: Shelf, load: impl FnOnce(&dyn Store) -> Result<T>) -> Result<Self> {
        Ok(Self::holding(Stored::open(store, |store| {
            let party = load(store.as_ref())?;
            let endpoints = Endpoints::open(store.as_ref(), party.log())?;
            let mailbox = Mailbox::open(store.as_ref())?;
            Ok((party, endpoints, mailbox))
        })?))
    }

    /// The same, read through the store: `load` reads the party from `store`, as
    /// [`openkeri::witness::Witness::open_through`] does, and the endpoint records and the
    /// messages of the mailbox stay in the store, and each is read back when it is asked for. A clone of `store` must be the same
    /// store, as a clone of a file is.
    pub fn open_through<S>(store: S, load: impl FnOnce(&S) -> Result<T>) -> Result<Self>
    where
        S: Store + Clone + Send + Sync + 'static,
    {
        let party = load(&store)?;
        let endpoints = Endpoints::open_through(&store, party.log())?;
        let mailbox = Mailbox::open_through(&store)?;
        let shelf: Shelf = Box::new(store);
        Ok(Self::holding(Stored::open(shelf, |_| {
            Ok((party, endpoints, mailbox))
        })?))
    }

    fn holding(state: Held<T>) -> Self {
        Self {
            shared: Arc::new(Shared {
                state: Mutex::new(state),
                stopped: Mutex::new(None),
                hold: Mutex::new(HOLD),
            }),
        }
    }

    /// Sets how long a mailbox query's connection is kept open.
    pub fn hold(self, hold: Duration) -> Self {
        *locked(&self.shared.hold) = hold;
        self
    }

    /// Why the host stopped answering, where its store refused a write.
    pub fn stopped(&self) -> Option<String> {
        locked(&self.shared.stopped).clone()
    }

    /// Reads or changes the party, its endpoint records and its mailbox, under the host's
    /// lock, and writes what changed.
    pub fn change<R>(&self, f: impl FnOnce(&mut T, &mut Endpoints, &mut Mailbox) -> R) -> R {
        let mut state = locked(&self.shared.state);
        let (party, endpoints, mailbox) = state.held_mut();
        let result = f(party, endpoints, mailbox);
        if let Err(e) = state.flush() {
            locked(&self.shared.stopped).get_or_insert(e.0);
        }
        result
    }

    /// Reads or changes the party and its endpoint records, as [`Host::change`] does.
    pub fn with<R>(&self, f: impl FnOnce(&mut T, &mut Endpoints) -> R) -> R {
        self.change(|party, endpoints, _| f(party, endpoints))
    }

    /// Removes from the mailbox what the host no longer keeps ([`Mailbox::trim`]): messages
    /// that came longer ago than `age`, and the oldest messages of a recipient that holds more
    /// than `bytes`. Gives how many went. What was removed is removed from the store too. An
    /// error where the store does not give back what the mailbox holds.
    pub fn trim(&self, age: Option<Duration>, bytes: Option<usize>) -> Result<usize> {
        let now = crate::now();
        let before = age.map(crate::clock::ago);
        self.change(|_, _, mailbox| mailbox.trim(&now, before.as_deref(), bytes))
    }

    fn refusal(&self) -> Option<Response> {
        self.stopped().map(|why| {
            Response::refused(
                503,
                format!("the store refused a write, so nothing is served: {why}"),
            )
        })
    }
}

impl<T: Service> Handler for Host<T> {
    fn request(&self, request: Request) -> Response {
        if let Some(refusal) = self.refusal() {
            return refusal;
        }
        let now = crate::now();
        let response = self
            .change(|party, endpoints, mailbox| party.request(endpoints, mailbox, &request, &now));
        // An answer is given only for what the store took.
        self.refusal().unwrap_or(response)
    }

    fn stream(&self, bytes: &[u8]) -> Vec<u8> {
        if self.stopped().is_some() {
            return Vec::new();
        }
        let now = crate::now();
        let back =
            self.change(|party, endpoints, mailbox| party.stream(endpoints, mailbox, bytes, &now));
        match self.stopped() {
            Some(_) => Vec::new(),
            None => back,
        }
    }

    fn follow(&self, request: &Request, first: &Response) -> Option<Follow> {
        if first.status != 200 || first.header("Content-Type") != Some(mailbox::EVENT_STREAM) {
            return None;
        }
        let (pre, mut topics): (String, BTreeMap<String, u64>) = http::following(request)?;
        mailbox::read(&mut topics, &mailbox::deliveries(&first.body));
        let shared = self.shared.clone();
        Some(Follow {
            hold: *locked(&self.shared.hold),
            more: Box::new(move || {
                let state = locked(&shared.state);
                state.2.events(&pre, &mut topics)
            }),
        })
    }
}

/// A watcher behind a server: it answers each request as [`openkeri::http::watcher`] does.
pub type WatcherHost = Host<Watcher>;

/// A registrar or an observer of credential registries behind a server: it answers each
/// request as [`openkeri::http::observer`] does.
pub type ObserverHost = Host<Observer>;

/// Opens a ledger registrar from a store: its logs as stored, under its identifier.
pub fn open_registrar(pre: &str, store: &dyn Store) -> Result<Registrar> {
    registrar_over(pre, Log::open_owning(store, &[pre])?)
}

/// The same, with its logs read through the store: at most `limit` of them in memory
/// ([`Log::open_through`]).
pub fn open_registrar_through<S>(pre: &str, store: &S, limit: usize) -> Result<Registrar>
where
    S: Store + Clone + Send + Sync + 'static,
{
    registrar_over(pre, Log::open_through_owning(store, limit, &[pre])?)
}

fn registrar_over(pre: &str, log: Log) -> Result<Registrar> {
    let mut registrar = Registrar::new(pre)?;
    registrar.log = log;
    registrar.log.own(pre);
    Ok(registrar)
}

/// A witness behind a server: it answers each request as [`openkeri::http::witness`] does, and
/// after a request that brought it a receipt it passes its receipts on to the other witnesses
/// of the event. It reaches them at the URLs their signed replies give, which arrive as any
/// message does: posted to `/`.
///
/// Who may have an event receipted is the witness's to say: it signs for an identifier that
/// names it, and where its operator gave it a list ([`Witness::serve_only`]), only for the
/// identifiers on it.
#[derive(Clone)]
pub struct WitnessHost {
    host: Host<Witness>,
    client: Client,
    fanout: usize,
}

impl WitnessHost {
    /// A host for a witness, kept in memory, which tells every other witness of an event in
    /// one round.
    pub fn new(witness: Witness, endpoints: Endpoints, client: Client) -> Self {
        Self::over(Host::new(witness, endpoints), client)
    }

    /// A host that tells at most `fanout` witnesses of an event in one round, and the rest in
    /// the rounds that later requests start.
    pub fn with_fanout(
        witness: Witness,
        endpoints: Endpoints,
        client: Client,
        fanout: usize,
    ) -> Self {
        Self::over(Host::new(witness, endpoints), client).fanout(fanout)
    }

    /// A witness host over a host made with a store ([`Host::stored`], [`Host::open`]).
    pub fn over(host: Host<Witness>, client: Client) -> Self {
        Self {
            host,
            client,
            fanout: usize::MAX,
        }
    }

    /// Sets how many witnesses of an event are told in one round.
    pub fn fanout(mut self, fanout: usize) -> Self {
        self.fanout = fanout;
        self
    }

    /// The host behind: its state, its store and its mailbox.
    pub fn host(&self) -> &Host<Witness> {
        &self.host
    }

    /// Reads or changes the witness and its endpoint records, under the host's lock.
    pub fn with<R>(&self, f: impl FnOnce(&mut Witness, &mut Endpoints) -> R) -> R {
        self.host.with(f)
    }

    /// Makes one round of gossip now, and gives the count of visits that were answered. The
    /// host does this by itself after a request; this is for a caller that wants it done at a
    /// time of its own, such as on a timer, since a visit that failed is due again.
    ///
    /// An error where the store does not give back what is to be told. It stays due.
    pub async fn gossip(&self) -> Result<usize> {
        told(self.clone()).await
    }

    fn after(&self) {
        let due = self.with(|witness, _| witness.gossip_due());
        if due {
            // Where the store does not give back what is to be told, it stays due, and each
            // request for it is answered with the error.
            tokio::spawn(told(self.clone()));
        }
    }
}

/// One round: every visit due, each to the URL its witness signed for.
async fn told(host: WitnessHost) -> Result<usize> {
    // The URLs are read under the lock, and the visits made with it released.
    let visits = host.with(
        |witness, endpoints| -> Result<Vec<(Visit, Option<String>)>> {
            let visits = witness.gossip(host.fanout)?;
            let urls: Result<Vec<_>> = visits
                .iter()
                .map(|visit| Client::place(endpoints, &visit.witness))
                .collect();
            match urls {
                Ok(urls) => Ok(visits.into_iter().zip(urls).collect()),
                Err(e) => {
                    visits.iter().for_each(|visit| witness.untold(visit));
                    Err(e)
                }
            }
        },
    )?;
    let mut made = 0;
    for (visit, url) in &visits {
        let answer = match url {
            Some(url) => host.client.visit_at(visit, url).await,
            None => Answer::Silent,
        };
        match answer {
            Answer::Silent => host.with(|witness, _| witness.untold(visit)),
            _ => made += 1,
        }
    }
    Ok(made)
}

impl Handler for WitnessHost {
    fn request(&self, request: Request) -> Response {
        let response = self.host.request(request);
        self.after();
        response
    }

    fn stream(&self, bytes: &[u8]) -> Vec<u8> {
        let back = self.host.stream(bytes);
        self.after();
        back
    }

    fn follow(&self, request: &Request, first: &Response) -> Option<Follow> {
        self.host.follow(request, first)
    }
}

/// A witness's admission port ([`openkeri::http::witness_admission`]): where its operator
/// admits and withdraws the controllers whose events need codes. It answers over the same state
/// as the witness's public server, and what it changes is written to the store before it
/// answers. It belongs on an address the public cannot reach.
#[cfg(feature = "codes")]
#[derive(Clone)]
pub struct AdmissionHost {
    host: WitnessHost,
    urls: Vec<String>,
}

#[cfg(feature = "codes")]
impl AdmissionHost {
    /// The admission port of a witness reached from outside at `urls`.
    pub fn new(host: WitnessHost, urls: Vec<String>) -> Self {
        Self { host, urls }
    }
}

#[cfg(feature = "codes")]
impl Handler for AdmissionHost {
    fn request(&self, request: Request) -> Response {
        let now = crate::now();
        self.host
            .with(|witness, _| http::witness_admission(witness, &request, &self.urls, &now))
    }
}

/// The header that carries a registrar's signature over its answer to `GET /ledger`.
pub const LEDGER_SIGNATURE: &str = "Openkeri-Signature";

/// The answer a registrar signs for one entry of its ledger: the registrar `r`, the event's
/// identifier `i`, sequence number `s` in hex and digest `d`, the ledger's reference `ref`,
/// and whether the ledger holds the entry for good, `final`.
pub fn ledger_answer(registrar: &str, entry: &Entry, found: &Found) -> Option<Vec<u8>> {
    let body = serde_json::json!({
        "r": registrar,
        "i": entry.pre,
        "s": format!("{:x}", entry.sn),
        "d": entry.said,
        "ref": found.reference()?,
        "final": found.is_final(),
    });
    Some(body.to_string().into_bytes())
}

/// A ledger registrar behind a server. It answers each request as
/// [`openkeri::http::registrar`] does; after each request it writes the entries the registrar
/// owes on its ledger and records the ones the ledger holds for good.
///
/// It also answers `GET /ledger?pre={identifier}&sn={number}&said={digest}` with what its
/// ledger holds for that event ([`ledger_answer`]), signed with the registrar's key in the
/// header [`LEDGER_SIGNATURE`], or `404` where the ledger holds no such entry. The signature
/// makes the answer the registrar's own word, whoever passes it on;
/// [`Client::ledger`](crate::Client::ledger) checks it. A validator that can read the ledger
/// itself needs no such answer.
///
/// Where the key does not sign, the answer is `503`.
///
/// An entry the ledger refuses or holds as pending stays owed, and is anchored again after
/// the next request.
#[derive(Clone)]
pub struct RegistrarHost {
    host: Host<Registrar>,
    signer: Arc<dyn Sign>,
    ledger: Arc<Mutex<Box<dyn Ledger + Send>>>,
}

impl RegistrarHost {
    /// A host for a registrar that signs its ledger answers with `signer`, which must be the
    /// key the registrar is named by.
    pub fn new(
        host: Host<Registrar>,
        signer: impl Sign + 'static,
        ledger: Box<dyn Ledger + Send>,
    ) -> Result<Self> {
        let pre = host.with(|registrar, _| registrar.pre().to_string());
        if signer.public_key() != pre {
            return Err(openkeri::Error(format!(
                "the key signs as {}, and the registrar is {pre}",
                signer.public_key()
            )));
        }
        Ok(Self {
            host,
            signer: Arc::new(signer),
            ledger: Arc::new(Mutex::new(ledger)),
        })
    }

    /// The host behind: its state and its store.
    pub fn host(&self) -> &Host<Registrar> {
        &self.host
    }

    /// Writes every entry owed on the ledger, and gives the count the ledger holds for good.
    pub fn settle(&self) -> usize {
        let due: Vec<Entry> = self.host.with(|registrar, _| registrar.due().to_vec());
        let mut written = 0;
        for entry in due {
            // The ledger is written first: an entry recorded as anchored is on the ledger. It
            // is written outside the host's lock, since a ledger may take its time.
            let anchored = locked(&self.ledger).anchor(&entry);
            if anchored.is_ok_and(|found| found.is_final()) {
                // An entry whose record cannot be read back stays owed, and is found on the
                // ledger the next time.
                let recorded = self.host.with(|registrar, _| registrar.anchored(&entry));
                written += usize::from(recorded.is_ok());
            }
        }
        written
    }
}

impl Handler for RegistrarHost {
    fn request(&self, request: Request) -> Response {
        if (request.method.as_str(), request.route()) == ("GET", "/ledger") {
            let (Some(pre), Some(said)) = (request.param("pre"), request.param("said")) else {
                return Response::refused(400, "'pre' and 'said' query params are required");
            };
            // A sequence number in decimal digits, as the client writes it; none is 0. Anything
            // else is refused, not read as 0: `parse` alone also takes a sign.
            let sn = match request.param("sn") {
                None => 0,
                Some(text) => match text.parse::<u128>() {
                    Ok(sn) if text.bytes().all(|b| b.is_ascii_digit()) => sn,
                    _ => return Response::refused(400, "'sn' is not a sequence number in decimal"),
                },
            };
            let entry = Entry { pre, sn, said };
            let found = locked(&self.ledger).find(&entry);
            let own = self.signer.public_key();
            return match found.map(|found| ledger_answer(&own, &entry, &found)) {
                Ok(Some(body)) => match signature_text(&self.signer, &own, &body) {
                    Ok(signature) => Response {
                        status: 200,
                        headers: vec![
                            ("Content-Type".into(), "application/json".into()),
                            (LEDGER_SIGNATURE.into(), signature),
                        ],
                        body,
                    },
                    Err(e) => Response::refused(503, e),
                },
                Ok(None) => Response::refused(404, "the ledger holds no entry for that event"),
                Err(e) => Response::refused(503, e),
            };
        }
        let response = self.host.request(request);
        self.settle();
        response
    }

    fn follow(&self, request: &Request, first: &Response) -> Option<Follow> {
        self.host.follow(request, first)
    }
}
