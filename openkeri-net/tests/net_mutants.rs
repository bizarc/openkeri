//! Tests that kill the mutants of `openkeri-net/src` that no other test caught (test plan 3.2).
//! Each test holds the code to one behaviour that a mutant of it changes. The mutants no test
//! can catch, because they change nothing a caller can observe, are listed with the reason at
//! the end of the file.
//!
//! Every server here listens on the loopback address, on a port the system picks.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use openkeri::endpoint::{Endpoints, Oobi};
use openkeri::event::{self, incept, interact, Event, Format, Inception, Message};
use openkeri::http::{self, Introduced, Request, Response};
use openkeri::kel::{Log, Source};
use openkeri::keys::{self, key_digest, Signer};
use openkeri::ledger::{self, Entry, Found};
use openkeri::mailbox::{self, Delivery, Mailbox};
use openkeri::registrar::{self, Registered, Registrar};
use openkeri::routed::Heading;
use openkeri::seal::Seal;
use openkeri::store::{Change, Memory, Shared, Store};
use openkeri::watch::{Evidence, Watcher};
use openkeri::witness::{self, Answer, Visit, Witness};
use openkeri_net::{
    ledger_answer, open_registrar, serve, tcp, Client, Follow, Handler, Host, RegistrarHost,
    WatcherHost, WitnessHost, LEDGER_SIGNATURE, MAX_BODY,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const NOW: &str = "2026-12-20T10:00:00.000000+00:00";

fn signer(n: u8) -> Signer {
    Signer::from_seed(&[n; 32], true)
}

/// A key that cannot rotate: a witness's, a registrar's or a host's.
fn backer(n: u8) -> Signer {
    Signer::from_seed(&[100 + n; 32], false)
}

fn signed(event: Event, by: &Signer) -> Message {
    let signature = by.sign_indexed(&event.raw, 0);
    Message::new(event, vec![signature])
}

/// A message signed by a key that cannot rotate, as a receipt couple.
fn receipted(event: Event, by: &Signer) -> Message {
    let mut message = Message::new(event.clone(), vec![]);
    message
        .receipts
        .push((by.public_key(), by.sign(&event.raw)));
    message
}

fn terms(base: u8, witnesses: &[String], tally: u64) -> Inception {
    Inception {
        witnesses: witnesses.to_vec(),
        witness_threshold: tally,
        ..Inception::single(
            &signer(base).public_key(),
            &key_digest(&signer(base + 1).public_key()),
        )
    }
}

/// The inception of the controller `signer(base)`, signed.
fn inception(base: u8, witnesses: &[String], tally: u64) -> Message {
    signed(
        incept(&terms(base, witnesses, tally)).unwrap(),
        &signer(base),
    )
}

/// The signed reply by which `by` gives its URL for `scheme`.
fn location(by: &Signer, scheme: &str, url: &str) -> Message {
    let eid = by.public_key();
    let heading = Heading {
        sender: &eid,
        dt: NOW,
        route: "",
    };
    receipted(
        Endpoints::location_reply(heading, &eid, scheme, url, Format::V1).unwrap(),
        by,
    )
}

/// The reply by which the controller `signer(base)`, whose inception is `icp`, lets `eid` act
/// in `role` for it. It is signed under that inception.
fn role(base: u8, icp: &Message, role: &str, eid: &str) -> Message {
    let cid = icp.event.pre();
    let heading = Heading {
        sender: cid,
        dt: NOW,
        route: "",
    };
    let reply = Endpoints::role_reply(heading, cid, role, eid, true, Format::V1).unwrap();
    let mut message = Message::new(reply.clone(), vec![]);
    let at = (0, icp.event.said().to_string());
    message.endorse(
        cid.to_string(),
        Some(at),
        vec![signer(base).sign_indexed(&reply.raw, 0)],
    );
    message
}

/// Signs an event as the controller `signer(base)`, `pre`, endorses a query.
fn endorsed(event: Event, pre: &str, base: u8) -> Message {
    let mut message = Message::new(event.clone(), vec![]);
    message.endorse(
        pre.to_string(),
        None,
        vec![signer(base).sign_indexed(&event.raw, 0)],
    );
    message
}

fn client() -> Client {
    Client::new().timeout(Duration::from_secs(5))
}

/// Serves a handler over HTTP, and gives its URL.
async fn served(handler: Arc<dyn Handler>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(serve(listener, handler, None));
    url
}

/// Serves a handler over TCP, and gives its address.
async fn served_tcp(handler: Arc<dyn Handler>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(tcp::serve(listener, handler));
    address
}

/// A witness served over HTTP, which signs for its own URL: its host, identifier and URL.
async fn witness_served(n: u8) -> (WitnessHost, String, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let witness = Witness::new(backer(n)).unwrap();
    let pre = witness.pre().to_string();
    let host = WitnessHost::new(witness, Endpoints::new(), client());
    tokio::spawn(serve(listener, Arc::new(host.clone()), None));
    host.with(|witness, endpoints| {
        endpoints
            .process(&location(&backer(n), "http", &url), &witness.log)
            .unwrap();
    });
    (host, pre, url)
}

/// A handler that answers every request with one status and records each request.
struct Recorder {
    status: u16,
    seen: Mutex<Vec<Request>>,
}

impl Recorder {
    fn new(status: u16) -> Arc<Self> {
        Arc::new(Self {
            status,
            seen: Mutex::new(Vec::new()),
        })
    }

    fn seen(&self) -> Vec<Request> {
        self.seen.lock().unwrap().clone()
    }
}

impl Handler for Recorder {
    fn request(&self, request: Request) -> Response {
        self.seen.lock().unwrap().push(request);
        Response::status(self.status)
    }
}

/// A handler that answers every request with one JSON body.
struct Json(Vec<u8>);

impl Handler for Json {
    fn request(&self, _: Request) -> Response {
        Response {
            status: 200,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body: self.0.clone(),
        }
    }
}

/// A handler that answers every request with a first part, keeps the connection open for
/// `hold`, and sends the parts queued, one each time it is asked.
struct Held {
    first: Vec<u8>,
    parts: Arc<Mutex<VecDeque<Vec<u8>>>>,
    hold: Duration,
}

impl Held {
    fn new(first: Vec<u8>, parts: Vec<Vec<u8>>, hold: Duration) -> Arc<Self> {
        Arc::new(Self {
            first,
            parts: Arc::new(Mutex::new(parts.into())),
            hold,
        })
    }
}

impl Handler for Held {
    fn request(&self, _: Request) -> Response {
        Response {
            status: 200,
            headers: vec![("Content-Type".into(), mailbox::EVENT_STREAM.into())],
            body: self.first.clone(),
        }
    }

    fn follow(&self, _: &Request, _: &Response) -> Option<Follow> {
        let parts = self.parts.clone();
        Some(Follow {
            hold: self.hold,
            more: Box::new(move || Ok(parts.lock().unwrap().pop_front().unwrap_or_default())),
        })
    }
}

/// A handler that answers each stream on a direct connection as a function says.
type Answering = Box<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

struct Streams(Answering);

impl Streams {
    fn new(answer: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Self(Box::new(answer)))
    }
}

impl Handler for Streams {
    fn request(&self, _: Request) -> Response {
        Response::status(404)
    }

    fn stream(&self, bytes: &[u8]) -> Vec<u8> {
        (self.0)(bytes)
    }
}

/// A handler that serves HTTP only, and so answers nothing on a direct connection.
struct Plain;

impl Handler for Plain {
    fn request(&self, _: Request) -> Response {
        Response::status(404)
    }
}

/// A mailbox query, signed by a key that cannot rotate and whose log no one holds.
fn any_query() -> Message {
    let asker = backer(50).public_key();
    let topics = BTreeMap::from([("/reply".to_string(), 0)]);
    let event = mailbox::query(&asker, NOW, &asker, &asker, &topics).unwrap();
    receipted(event, &backer(50))
}

// ---- lib.rs ----

#[test]
fn the_limit_on_a_body_is_sixteen_mebibytes() {
    assert_eq!(MAX_BODY, 16_777_216);
}

// ---- clock.rs ----

/// A host whose mailbox holds three messages for `p`: two from 2020 and one from now.
fn host_with_mail() -> WatcherHost {
    let host = WatcherHost::new(Watcher::new(), Endpoints::new());
    host.change(|_, _, mailbox| {
        mailbox
            .put_at("p", "/reply", b"one", "2020-01-01T00:00:00.000000+00:00")
            .unwrap();
        mailbox
            .put_at("p", "/reply", b"two", "2020-01-02T00:00:00.000000+00:00")
            .unwrap();
        mailbox
            .put_at("p", "/reply", b"three", &openkeri_net::now())
            .unwrap();
    });
    host
}

#[test]
fn a_trim_by_age_counts_back_from_now_and_gives_how_many_went() {
    let host = host_with_mail();
    // A day before now is after both messages of 2020 and before the third.
    let day = Duration::from_secs(86_400);
    assert_eq!(host.trim(Some(day), None).unwrap(), 2);
    assert_eq!(
        host.change(|_, _, mailbox| mailbox.count("p", "/reply").unwrap()),
        1
    );
    assert_eq!(host.trim(Some(day), None).unwrap(), 0);
    // By size: the one left is five bytes.
    assert_eq!(host.trim(None, Some(4)).unwrap(), 1);
}

#[test]
fn a_time_on_the_first_of_march_is_written_as_that_day() {
    // 1970-03-01, the first day of a year as the calendar's arithmetic counts years: the
    // count of whole years there decides whether it is read as 1 March or as 29 February.
    let host = WatcherHost::new(Watcher::new(), Endpoints::new());
    host.change(|_, _, mailbox| {
        mailbox
            .put_at("p", "/reply", b"one", "1970-03-01T00:00:00.000000+00:00")
            .unwrap();
        mailbox
            .put_at("p", "/reply", b"two", "1970-03-02T00:00:00.000000+00:00")
            .unwrap();
    });
    // The span back from now to 1970-03-01T12:00:00Z, 5,140,800 seconds after 1970 began.
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let span = since - Duration::from_secs(5_140_800);
    assert_eq!(host.trim(Some(span), None).unwrap(), 1);
}

// ---- host.rs ----

#[test]
fn a_registrar_answers_nothing_on_a_direct_connection() {
    let registrar = Registrar::new(&backer(0).public_key()).unwrap();
    let host = Host::new(registrar, Endpoints::new());
    let icp = inception(1, &[], 0).encode_bytes().unwrap();
    assert_eq!(host.stream(&icp), Vec::<u8>::new());
}

#[test]
fn a_registrar_opened_from_a_store_reads_its_endpoints_against_its_own_logs() {
    let store = Shared::new(Memory::new());
    let own = backer(0).public_key();
    let mut registrar = Registrar::new(&own).unwrap();
    let icp = inception(1, &[], 0);
    let cid = icp.event.pre().to_string();
    registrar.log.receive(icp.clone(), Source::Remote).unwrap();
    // A record signed by a controller whose key rotates: it verifies only against its log.
    let mut endpoints = Endpoints::new();
    let reply = role(1, &icp, "controller", &backer(1).public_key());
    endpoints.process(&reply, &registrar.log).unwrap();
    Host::stored(
        registrar,
        endpoints,
        Mailbox::new(),
        Box::new(store.clone()),
    )
    .unwrap();

    let opened = Host::<Registrar>::open(Box::new(store), |store| open_registrar(&own, store));
    let opened = opened.unwrap();
    let roles = opened.with(|registrar, endpoints| endpoints.roles(&cid, &registrar.log).unwrap());
    assert_eq!(roles, ["controller"]);
}

/// A store that refuses every write once it is told to.
struct Failing {
    memory: Memory,
    fail: Arc<AtomicBool>,
}

impl Store for Failing {
    fn get(&self, table: &str, key: &[u8]) -> openkeri::Result<Option<Vec<u8>>> {
        self.memory.get(table, key)
    }

    fn range(&self, table: &str, prefix: &[u8]) -> openkeri::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.memory.range(table, prefix)
    }

    fn apply(&mut self, changes: &[Change]) -> openkeri::Result<()> {
        match self.fail.load(Ordering::SeqCst) {
            true => Err(openkeri::Error("the disk is full".into())),
            false => self.memory.apply(changes),
        }
    }
}

#[test]
fn a_host_whose_store_refused_a_write_says_why_and_serves_nothing() {
    let fail = Arc::new(AtomicBool::new(false));
    let store = Failing {
        memory: Memory::new(),
        fail: fail.clone(),
    };
    let host = Host::stored(
        Watcher::new(),
        Endpoints::new(),
        Mailbox::new(),
        Box::new(store),
    )
    .unwrap();
    assert_eq!(host.stopped(), None);
    assert_eq!(host.request(Request::get("/nothing")).status, 404);

    fail.store(true, Ordering::SeqCst);
    host.change(|_, _, mailbox| mailbox.put("p", "/reply", b"one"))
        .unwrap();
    let why = host.stopped().expect("the host stopped");
    assert!(why.contains("the disk is full"), "{why}");
    let refused = host.request(Request::get("/nothing"));
    assert_eq!(refused.status, 503);
    assert!(
        refused
            .reason()
            .starts_with("the store refused a write, so nothing is served: "),
        "{}",
        refused.reason()
    );
    assert!(refused.reason().contains("the disk is full"));
}

/// A witness host that holds the log of the controller `signer(1)`, with a mailbox query that
/// controller signed for its `/reply` topic, as a request.
fn witness_with_query() -> (WitnessHost, String, Request) {
    let witness = Witness::new(backer(0)).unwrap();
    let w = witness.pre().to_string();
    let host = Host::new(witness, Endpoints::new()).hold(Duration::from_millis(1500));
    let host = WitnessHost::over(host, client());
    let icp = inception(1, std::slice::from_ref(&w), 1);
    let pre = icp.event.pre().to_string();
    host.with(|witness, _| witness.witness(icp, Source::Local).unwrap());
    let topics = BTreeMap::from([("/reply".to_string(), 0)]);
    let query = mailbox::query(&pre, NOW, &pre, &w, &topics).unwrap();
    let request = http::post(&endorsed(query, &pre, 1), None, "/").unwrap();
    (host, pre, request)
}

fn answer(status: u16, content_type: &str) -> Response {
    Response {
        status,
        headers: vec![("Content-Type".into(), content_type.into())],
        body: b"retry: 5000\n\n".to_vec(),
    }
}

#[test]
fn a_mailbox_answer_is_followed_with_what_arrives_later() {
    let (host, pre, request) = witness_with_query();
    let first = host.host().request(request.clone());
    assert_eq!(first.status, 200);
    assert_eq!(first.header("Content-Type"), Some(mailbox::EVENT_STREAM));
    let mut follow = host
        .follow(&request, &first)
        .expect("the answer is followed");
    assert_eq!(follow.hold, Duration::from_millis(1500));
    assert_eq!((follow.more)().unwrap(), Vec::<u8>::new());
    host.host()
        .change(|_, _, mailbox| mailbox.put(&pre, "/reply", b"later"))
        .unwrap();
    assert_eq!(
        (follow.more)().unwrap(),
        b"id: 0\nevent: /reply\nretry: 5000\ndata: later\n\n"
    );
    assert_eq!((follow.more)().unwrap(), Vec::<u8>::new());
}

#[test]
fn only_an_event_stream_in_a_200_is_followed() {
    let (host, _, request) = witness_with_query();
    assert!(host
        .follow(&request, &answer(200, mailbox::EVENT_STREAM))
        .is_some());
    assert!(host
        .follow(&request, &answer(200, "application/json"))
        .is_none());
    assert!(host
        .follow(&request, &answer(404, mailbox::EVENT_STREAM))
        .is_none());
    // A request that is not a mailbox query is not followed, whatever its answer.
    assert!(host
        .follow(&Request::get("/"), &answer(200, mailbox::EVENT_STREAM))
        .is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_round_of_gossip_counts_the_visits_answered_and_keeps_the_rest_due() {
    // Three witnesses of an event: `a` holds its own receipt, `b` is served, and `c` has no URL.
    let (b, b_pre, b_url) = witness_served(1).await;
    let a = WitnessHost::new(Witness::new(backer(0)).unwrap(), Endpoints::new(), client());
    let witnesses = [0, 1, 2].map(|n| backer(n).public_key());
    let icp = inception(1, &witnesses, 1);
    let pre = icp.event.pre().to_string();
    a.with(|witness, endpoints| {
        witness.witness(icp.clone(), Source::Local).unwrap();
        endpoints
            .process(&location(&backer(1), "http", &b_url), &witness.log)
            .unwrap();
    });
    assert_eq!(b_pre, witnesses[1]);
    b.with(|witness, _| witness.witness(icp, Source::Local).unwrap());

    assert_eq!(a.gossip().await.unwrap(), 1);
    let receipts = b.with(|w, _| witness::tally(&w.log, &pre, 0).unwrap().unwrap().receipts);
    assert_eq!(receipts, 2);
    // The visit to `c` was not made, so it is due again.
    assert!(a.with(|witness, _| witness.gossip_due()));
}

#[test]
fn a_ledger_answer_names_the_registrar_and_the_entry() {
    let entry = Entry {
        pre: "EPre".into(),
        sn: 26,
        said: "EDigest".into(),
    };
    assert_eq!(
        ledger_answer("BRegistrar", &entry, &Found::Pending("tx-9".into())),
        Some(
            br#"{"r":"BRegistrar","i":"EPre","s":"1a","d":"EDigest","ref":"tx-9","final":false}"#
                .to_vec()
        )
    );
    assert_eq!(
        ledger_answer("BRegistrar", &entry, &Found::Final("tx-9".into())),
        Some(
            br#"{"r":"BRegistrar","i":"EPre","s":"1a","d":"EDigest","ref":"tx-9","final":true}"#
                .to_vec()
        )
    );
    assert_eq!(ledger_answer("BRegistrar", &entry, &Found::Absent), None);
}

/// The inception of the controller `signer(base)`, whose one registrar backer is `backer(0)`.
fn registered(base: u8) -> Message {
    let block = registrar::describe(vec![("ledger", json!("example"))]).unwrap();
    let key = backer(0).public_key();
    let seal = Seal::backer(&key, block["d"].as_str().unwrap()).unwrap();
    let backed = Inception {
        data: vec![seal.to_json()],
        config: vec!["RB".into()],
        ..terms(base, &[key], 1)
    };
    signed(incept(&backed).unwrap(), &signer(base))
}

/// A registrar host for `backer(0)` over a ledger in memory, and the entries it owes for the
/// inceptions of two controllers.
fn registrar_host() -> (RegistrarHost, Vec<Entry>) {
    let registrar = Registrar::new(&backer(0).public_key()).unwrap();
    let host = Host::new(registrar, Endpoints::new());
    let ledger = Box::new(ledger::Memory::new());
    let host = RegistrarHost::new(host, backer(0), ledger).unwrap();
    let entries = [1, 3]
        .iter()
        .map(|base| {
            let registered = host
                .host()
                .with(|registrar, _| registrar.register(registered(*base), Source::Local));
            match registered.unwrap() {
                Registered::Anchor(entry) => entry,
                other => panic!("the registrar backs the event: {other:?}"),
            }
        })
        .collect();
    (host, entries)
}

#[test]
fn a_registrar_host_settles_every_entry_it_owes_and_counts_them() {
    let (host, entries) = registrar_host();
    assert_eq!(entries.len(), 2);
    assert_eq!(host.settle(), 2);
    assert_eq!(host.settle(), 0);
    assert!(host.host().with(|registrar, _| registrar.due().is_empty()));
}

#[test]
fn a_registrar_host_answers_for_its_ledger_signed() {
    let (host, entries) = registrar_host();
    host.settle();
    let own = backer(0).public_key();
    let entry = &entries[0];
    let path = format!("/ledger?pre={}&sn=0&said={}", entry.pre, entry.said);
    let response = host.request(Request::get(&path));
    assert_eq!(response.status, 200);
    let expected = format!(
        r#"{{"r":"{own}","i":"{}","s":"0","d":"{}","ref":"0","final":true}}"#,
        entry.pre, entry.said
    );
    assert_eq!(String::from_utf8(response.body.clone()).unwrap(), expected);
    let signature = response.header(LEDGER_SIGNATURE).unwrap();
    let (_, raw) = openkeri::cesr::decode(signature).unwrap();
    assert!(keys::verify(&own, &response.body, &raw).unwrap());
    // With no sequence number, it is 0.
    let path = format!("/ledger?pre={}&said={}", entry.pre, entry.said);
    assert_eq!(host.request(Request::get(&path)).status, 200);
    // An entry the ledger does not hold.
    let path = format!("/ledger?pre={}&sn=1&said={}", entry.pre, entry.said);
    assert_eq!(host.request(Request::get(&path)).status, 404);
    // Any other request is the registrar's.
    assert_eq!(host.request(Request::get("/nothing")).status, 404);
}

#[test]
fn a_registrar_host_refuses_a_sequence_number_that_is_not_decimal_digits() {
    // Each of these was read as 0, or as 0 with its sign dropped, and answered for the entry
    // at 0: a malformed query answered as another one.
    let (host, entries) = registrar_host();
    host.settle();
    let entry = &entries[0];
    for sn in ["x", "", "%2B0", "-0", "0x0", "%200"] {
        let path = format!("/ledger?pre={}&sn={sn}&said={}", entry.pre, entry.said);
        let response = host.request(Request::get(&path));
        assert_eq!(response.status, 400, "sn={sn}");
        assert_eq!(
            response.reason(),
            "'sn' is not a sequence number in decimal",
            "sn={sn}"
        );
    }
    let path = format!("/ledger?pre={}&sn=00&said={}", entry.pre, entry.said);
    assert_eq!(host.request(Request::get(&path)).status, 200);
}

#[test]
fn every_host_follows_a_mailbox_answer() {
    let (_, _, request) = witness_with_query();
    let (host, _) = registrar_host();
    assert!(host
        .follow(&request, &answer(200, mailbox::EVENT_STREAM))
        .is_some());
    let watcher = WatcherHost::new(Watcher::new(), Endpoints::new());
    assert!(watcher
        .follow(&request, &answer(200, mailbox::EVENT_STREAM))
        .is_some());
}

// ---- server.rs ----

#[tokio::test(flavor = "multi_thread")]
async fn a_handler_that_serves_no_streams_answers_none() {
    let address = served_tcp(Arc::new(Plain)).await;
    let mut connection = TcpStream::connect(address).await.unwrap();
    connection.write_all(b"abc").await.unwrap();
    connection.shutdown().await.unwrap();
    let mut back = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), connection.read_to_end(&mut back));
    read.await.unwrap().unwrap();
    assert_eq!(back, b"");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_followed_answer_sends_each_part_then_ends_when_its_hold_is_up() {
    let held = Held::new(
        b"first".to_vec(),
        vec![b"second".to_vec(), vec![], b"third".to_vec()],
        Duration::from_millis(900),
    );
    let url = served(held).await;
    let started = Instant::now();
    let response = client()
        .timeout(Duration::from_secs(4))
        .send(&url, &Request::get("/"))
        .await
        .unwrap();
    // A part is sent each beat of 250 milliseconds: the second after one, the third after three.
    assert_eq!(response.body, b"firstsecondthird");
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(900), "{took:?}");
    assert!(took < Duration::from_millis(2500), "{took:?}");
}

// ---- tcp.rs ----

/// A server that reads `ask` bytes, sends `bytes` and closes the connection: its URL.
async fn sends_and_closes(ask: usize, bytes: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("tcp://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let (mut connection, _) = listener.accept().await.unwrap();
        let mut asked = vec![0u8; ask];
        connection.read_exact(&mut asked).await.unwrap();
        let _ = connection.write_all(&bytes).await;
    });
    url
}

async fn exchanged(url: &str, wait: Duration) -> openkeri::Result<Vec<u8>> {
    let exchange = tcp::exchange(url, b"ask", wait);
    tokio::time::timeout(Duration::from_secs(10), exchange)
        .await
        .expect("the exchange ends")
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_with_no_wait_holds_the_connection_for_three_quiet_spells() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("tcp://{}", listener.local_addr().unwrap());
    let started = Instant::now();
    assert_eq!(exchanged(&url, Duration::ZERO).await.unwrap(), b"");
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(300), "{took:?}");
    assert!(took < Duration::from_secs(2), "{took:?}");
    drop(listener);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_ends_when_the_other_end_closes() {
    let url = sends_and_closes(3, b"hello".to_vec()).await;
    let started = Instant::now();
    assert_eq!(
        exchanged(&url, Duration::from_secs(5)).await.unwrap(),
        b"hello"
    );
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_reads_an_answer_of_many_pieces_whole() {
    let answer: Vec<u8> = (0..1 << 20).map(|n: u32| (n % 251) as u8).collect();
    let url = sends_and_closes(3, answer.clone()).await;
    assert_eq!(
        exchanged(&url, Duration::from_secs(5)).await.unwrap(),
        answer
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_takes_an_answer_at_the_limit_and_refuses_one_over_it() {
    let url = sends_and_closes(3, vec![b'x'; MAX_BODY]).await;
    let back = exchanged(&url, Duration::from_secs(5)).await.unwrap();
    assert_eq!(back.len(), 16_777_216);
    // Over the limit the answer was cut short and given as if whole; it is an error now.
    let url = sends_and_closes(3, vec![b'x'; MAX_BODY + 1]).await;
    let refused = exchanged(&url, Duration::from_secs(5)).await.unwrap_err();
    assert_eq!(
        refused.0, "the answer is larger than is read: 16777216",
        "{refused}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exchange_waits_three_quiet_spells_for_more_of_an_answer() {
    // Two whole messages, 200 milliseconds apart: a pause of two quiet spells does not end the
    // answer.
    let first = inception(1, &[], 0).encode_bytes().unwrap();
    let second = inception(3, &[], 0).encode_bytes().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("tcp://{}", listener.local_addr().unwrap());
    let (one, two) = (first.clone(), second.clone());
    tokio::spawn(async move {
        let (mut connection, _) = listener.accept().await.unwrap();
        let mut asked = [0u8; 3];
        connection.read_exact(&mut asked).await.unwrap();
        connection.write_all(&one).await.unwrap();
        tokio::time::sleep(tcp::QUIET * 2).await;
        connection.write_all(&two).await.unwrap();
        // Held open: the answer ends by the quiet after it.
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let started = Instant::now();
    let back = exchanged(&url, Duration::from_secs(5)).await.unwrap();
    assert_eq!(back, [first, second].concat());
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(500), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

/// Wraps what it is given in angle brackets.
fn bracketed() -> Arc<Streams> {
    Streams::new(|bytes| [b"<", bytes, b">"].concat())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_closes_is_answered_for_what_it_held() {
    // What is not a frame is never whole: it is handed on only when the connection closes, and
    // the handler is asked nothing before that.
    let address = served_tcp(bracketed()).await;
    let mut connection = TcpStream::connect(address).await.unwrap();
    connection.write_all(b"abc").await.unwrap();
    tokio::time::sleep(tcp::QUIET * 3).await;
    connection.shutdown().await.unwrap();
    let mut back = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), connection.read_to_end(&mut back));
    read.await.unwrap().unwrap();
    assert_eq!(back, b"<abc>");
}

/// Answers with the count of bytes it is given.
fn counted() -> Arc<Streams> {
    Streams::new(|bytes| bytes.len().to_string().into_bytes())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_takes_a_stream_at_the_limit() {
    let address = served_tcp(counted()).await;
    let mut connection = TcpStream::connect(address).await.unwrap();
    connection.write_all(&vec![b'x'; MAX_BODY]).await.unwrap();
    connection.shutdown().await.unwrap();
    let mut back = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(60), connection.read_to_end(&mut back));
    read.await.unwrap().unwrap();
    assert_eq!(back, b"16777216");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_connection_that_goes_over_the_limit_is_closed_unanswered() {
    let address = served_tcp(counted()).await;
    let mut connection = TcpStream::connect(address).await.unwrap();
    // One byte alone, then all but one byte of the limit, then two bytes together, so that the
    // stream held passes the limit without ever being exactly at it.
    connection.write_all(b"x").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    connection
        .write_all(&vec![b'x'; MAX_BODY - 2])
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let _ = connection.write_all(b"xx").await;
    let _ = connection.shutdown().await;
    let mut back = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(60), connection.read_to_end(&mut back));
    // The server closes the connection with the last bytes unread, which may reset it.
    let _ = read.await.unwrap();
    assert_eq!(back, b"");
}

#[tokio::test(start_paused = true)]
async fn a_connection_idle_for_exactly_the_limit_is_kept_until_it_is_over_it() {
    // The clock is the runtime's, paused: it moves only when every task waits, straight to the
    // next timer, so each quiet spell is exactly `QUIET` long.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let idle = tcp::QUIET * 3;
    tokio::spawn(tcp::serve_for(listener, Arc::new(Plain), idle));
    let started = tokio::time::Instant::now();
    let mut connection = TcpStream::connect(address).await.unwrap();
    let mut buffer = [0u8; 8];
    assert_eq!(connection.read(&mut buffer).await.unwrap(), 0);
    // At three spells it has been idle for exactly the limit, which is not over it.
    assert_eq!(started.elapsed(), tcp::QUIET * 4);
}

// ---- client.rs ----

/// What a connection answers, read as it comes, for at most `wait`.
async fn answered(
    connection: &mut tokio::net::tcp::OwnedReadHalf,
    want: usize,
    wait: Duration,
) -> Vec<u8> {
    let mut back = vec![0u8; want];
    match tokio::time::timeout(wait, connection.read_exact(&mut back)).await {
        Ok(Ok(_)) => back,
        _ => Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_with_a_whole_one_behind_it_is_handled_as_it_arrives() {
    // Two whole messages and the start of a third, then a byte at a time with no quiet spell
    // between: the first is handled at once, not when the stream next falls quiet.
    let m = any_query().encode_bytes().unwrap();
    let address = served_tcp(bracketed()).await;
    let (mut reading, mut writing) = TcpStream::connect(address).await.unwrap().into_split();
    writing
        .write_all(&[&m[..], &m[..], &m[..10]].concat())
        .await
        .unwrap();
    let rest = m[10..].to_vec();
    let drip = tokio::spawn(async move {
        for byte in &rest[..20] {
            tokio::time::sleep(Duration::from_millis(20)).await;
            writing.write_all(&[*byte]).await.unwrap();
        }
        writing
    });
    let first = answered(&mut reading, m.len() + 2, Duration::from_millis(300)).await;
    assert_eq!(first, [b"<", &m[..], b">"].concat());
    drop(drip.await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_whole_message_is_handled_when_the_stream_falls_quiet() {
    // Two whole messages in one piece: the first is handled as it arrives, the second when the
    // stream falls quiet, with the connection still open.
    let m = any_query().encode_bytes().unwrap();
    let address = served_tcp(bracketed()).await;
    let (mut reading, mut writing) = TcpStream::connect(address).await.unwrap().into_split();
    writing.write_all(&[&m[..], &m[..]].concat()).await.unwrap();
    let back = answered(&mut reading, 2 * (m.len() + 2), Duration::from_secs(2)).await;
    assert_eq!(back, [b"<", &m[..], b"><", &m[..], b">"].concat());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_still_arriving_is_not_handed_on_when_the_stream_falls_quiet() {
    // Two whole messages and the start of a third; quiet; then the rest of the third. The
    // first is handled at once, and the other two together once the third is whole: the part
    // of the third is never handed on alone.
    let m = any_query().encode_bytes().unwrap();
    let address = served_tcp(bracketed()).await;
    let (mut reading, mut writing) = TcpStream::connect(address).await.unwrap().into_split();
    writing
        .write_all(&[&m[..], &m[..], &m[..10]].concat())
        .await
        .unwrap();
    tokio::time::sleep(tcp::QUIET * 3).await;
    writing.write_all(&m[10..]).await.unwrap();
    let want = [b"<", &m[..], b"><", &m[..], &m[..], b">"].concat();
    let back = answered(&mut reading, want.len(), Duration::from_secs(2)).await;
    assert_eq!(back, want);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_answer_is_read_until_a_message_came_and_then_quiet() {
    let event = b"id: 0\nevent: /reply\nretry: 5000\ndata: hello\n\n".to_vec();
    // Nothing whole comes at first: the event comes on the second beat.
    let held = Held::new(
        b"retry: 5000\n\n".to_vec(),
        vec![vec![], event],
        Duration::from_secs(10),
    );
    let url = served(held).await;
    let client = Client::new().timeout(Duration::from_secs(3));
    let started = Instant::now();
    let held = client
        .mailbox(&url, &any_query(), Duration::from_millis(150))
        .await
        .unwrap();
    assert_eq!(
        held,
        [Delivery {
            place: 0,
            topic: "/reply".into(),
            message: b"hello".to_vec(),
        }]
    );
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(450), "{took:?}");
    assert!(took < Duration::from_millis(2500), "{took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_answer_with_nothing_whole_is_read_for_the_clients_time() {
    let held = Held::new(b"retry: 5000\n\n".to_vec(), vec![], Duration::from_secs(10));
    let url = served(held).await;
    let client = Client::new().timeout(Duration::from_secs(1));
    let started = Instant::now();
    let held = client
        .mailbox(&url, &any_query(), Duration::from_millis(100))
        .await
        .unwrap();
    assert!(held.is_empty(), "{held:?}");
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(950), "{took:?}");
    assert!(took < Duration::from_secs(4), "{took:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mailbox_answer_is_read_up_to_the_limit_and_no_further() {
    let client = Client::new().timeout(Duration::from_secs(60));
    // At the limit: taken, with nothing whole in it.
    let held = Held::new(vec![b'x'; MAX_BODY], vec![], Duration::from_millis(300));
    let url = served(held).await;
    let held = client
        .mailbox(&url, &any_query(), Duration::from_millis(100))
        .await;
    assert!(held.unwrap().is_empty());
    // One byte under, then two: over the limit without ever being at it.
    let held = Held::new(
        vec![b'x'; MAX_BODY - 1],
        vec![b"xx".to_vec()],
        Duration::from_millis(600),
    );
    let url = served(held).await;
    let refused = client
        .mailbox(&url, &any_query(), Duration::from_millis(100))
        .await
        .unwrap_err();
    assert_eq!(refused.0, "the answer is larger than is read: 16777216");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_state_is_read_from_the_mailbox_and_the_mailbox_as_it_is_kept() {
    let client = client();
    let (host, w, url) = witness_served(0).await;
    let a_icp = inception(1, std::slice::from_ref(&w), 1);
    let b_icp = inception(3, std::slice::from_ref(&w), 1);
    let (a, b) = (a_icp.event.pre().to_string(), b_icp.event.pre().to_string());
    host.with(|witness, _| {
        witness.witness(a_icp, Source::Local).unwrap();
        witness.witness(b_icp, Source::Local).unwrap();
    });
    let sign = |event: Event| endorsed(event, &a, 1);

    // The key state of `b`, asked by `a`, goes into `a`'s mailbox too.
    let state = client.key_state(&url, &b, &w, &Log::new(), sign).await;
    assert_eq!(state.unwrap().pre, b);
    // Asked through the mailbox, the latest notice for `a` is given, past the one for `b`.
    let mut places = BTreeMap::new();
    let quiet = Duration::from_millis(300);
    let notice = client
        .key_state_by_mailbox(&url, &a, &w, &a, &Log::new(), &mut places, quiet, sign)
        .await
        .unwrap();
    assert_eq!(notice.map(|notice| notice.pre), Some(a.clone()));
    assert_eq!(places, BTreeMap::from([("/reply".to_string(), 2)]));

    // The mailbox holds the two notices, read as server-sent events and as a plain stream.
    let topics = BTreeMap::from([("/reply".to_string(), 0)]);
    let reads = sign(mailbox::query(&a, NOW, &a, &w, &topics).unwrap());
    let held = client.mailbox(&url, &reads, quiet).await.unwrap();
    let held: Vec<(u64, &str)> = held.iter().map(|d| (d.place, d.topic.as_str())).collect();
    assert_eq!(held, [(0, "/reply"), (1, "/reply")]);
    let mut places = topics.clone();
    let stream = client.mailbox_stream(&url, &reads, &mut places).await;
    let notices = Message::parse_bytes(&stream.unwrap()).unwrap();
    let pres: Vec<&str> = notices
        .iter()
        .map(|m| m.event.ked["a"]["i"].as_str().unwrap())
        .collect();
    assert_eq!(pres, [b.as_str(), a.as_str()]);
    assert_eq!(places, BTreeMap::from([("/reply".to_string(), 2)]));

    // A key state the witness cannot give is a refusal.
    let unknown = signer(9).public_key();
    let refused = client
        .key_state_by_mailbox(
            &url,
            &unknown,
            &w,
            &a,
            &Log::new(),
            &mut places,
            quiet,
            sign,
        )
        .await
        .unwrap_err();
    assert!(refused
        .0
        .starts_with("the key state query was refused: 404"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_watcher_gives_the_evidence_it_holds() {
    let host = WatcherHost::new(Watcher::new(), Endpoints::new());
    let url = served(Arc::new(host.clone())).await;
    let icp = inception(1, &[], 0);
    let pre = icp.event.pre().to_string();
    let said = icp.event.said().to_string();
    let seal = json!({ "i": pre, "s": "0", "d": said });
    let held = signed(interact(&pre, 1, &said, vec![]).unwrap(), &signer(1));
    let other = signed(interact(&pre, 1, &said, vec![seal]).unwrap(), &signer(1));
    let (held_said, other_said) = (
        held.event.said().to_string(),
        other.event.said().to_string(),
    );
    host.with(|watcher, _| {
        watcher.juror.take(Evidence {
            pre: pre.clone(),
            sn: 1,
            held,
            other,
        })
    })
    .unwrap();
    let evidence = client().duplicity(&url, &pre).await.unwrap();
    let found: Vec<(u128, &str, &str)> = evidence
        .iter()
        .map(|e| (e.sn, e.held.event.said(), e.other.event.said()))
        .collect();
    assert_eq!(found, [(1, held_said.as_str(), other_said.as_str())]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_message_goes_to_every_host_that_acts_for_its_recipient_and_counts_where_taken() {
    // The recipient's controller, agent and mailbox host, in that order, answer 204, 300 and
    // 204: only the two in 2xx took it.
    let icp = inception(1, &[], 0);
    let recipient = icp.event.pre().to_string();
    let mut log = Log::new();
    log.receive(icp.clone(), Source::Remote).unwrap();
    let mut endpoints = Endpoints::new();
    let mut hosts = Vec::new();
    for (n, (acts, status)) in [("controller", 204), ("agent", 300), ("mailbox", 204)]
        .into_iter()
        .enumerate()
    {
        let key = backer(n as u8 + 1);
        let recorder = Recorder::new(status);
        let url = served(recorder.clone()).await;
        endpoints
            .process(&role(1, &icp, acts, &key.public_key()), &log)
            .unwrap();
        endpoints
            .process(&location(&key, "http", &url), &log)
            .unwrap();
        hosts.push((key.public_key(), recorder));
    }
    let sender = signer(5).public_key();
    let took = client()
        .deliver(
            &endpoints,
            &log,
            &sender,
            &recipient,
            "challenge",
            &icp,
            |m| m,
        )
        .await
        .unwrap();
    assert_eq!(took, [hosts[0].0.clone(), hosts[2].0.clone()]);
    for (_, recorder) in &hosts {
        assert_eq!(recorder.seen().len(), 1);
    }
    // The controller is sent the message as it is, the mailbox host a forwarding message.
    assert_eq!(hosts[0].1.seen()[0].body, icp.event.raw);
    let forward = http::posted(&hosts[2].1.seen()[0]).unwrap();
    assert_eq!(mailbox::forwarded(&forward[0]).unwrap().0, recipient);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admission_is_sent_after_the_operators_log_in_one_request() {
    let operator_log = inception(1, &[], 0).encode_bytes().unwrap();
    let reply = location(&backer(1), "http", "http://127.0.0.1:1/");
    let recorder = Recorder::new(204);
    let url = served(recorder.clone()).await;
    client().admit(&url, &operator_log, &reply).await.unwrap();
    let seen = recorder.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].method, "PUT");
    assert_eq!(
        seen[0].body,
        [operator_log.clone(), reply.encode_bytes().unwrap()].concat()
    );
    let url = served(Recorder::new(403)).await;
    assert!(client().admit(&url, &operator_log, &reply).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_introduction_followed_elsewhere_gives_what_the_first_one_names() {
    let client = client();
    let (_, w, w_url) = witness_served(0).await;
    // `x` signed for a URL of its own, which the asker holds already.
    let x = backer(7).public_key();
    let (mut log, mut endpoints) = (Log::new(), Endpoints::new());
    endpoints
        .process(&location(&backer(7), "http", "http://x.example/"), &log)
        .unwrap();
    // An endpoint that introduces `x` points on to the witness, which answers for itself.
    let heading = Heading {
        sender: "",
        dt: NOW,
        route: "",
    };
    let there = format!("{w_url}oobi/{w}/controller");
    let reply = Oobi::reply(heading, &w, "controller", &[&there], Format::V1).unwrap();
    let pointer = served(Arc::new(Json(reply.raw.clone()))).await;
    let oobi = Oobi::parse(&format!("{pointer}oobi/{x}/controller")).unwrap();
    let found = client.introduce(&oobi, &mut log, &mut endpoints).await;
    let Introduced::Endpoints(found) = found.unwrap() else {
        panic!("the introduction gives endpoints")
    };
    let urls: Vec<&str> = found.iter().map(|e| e.url.as_str()).collect();
    assert_eq!(urls, ["http://x.example/"]);
    // What was followed in is held all the same.
    assert_eq!(endpoints.locations(&w).unwrap()[0].url, w_url);
}

#[test]
fn an_endpoint_is_reached_over_https_before_http() {
    let by = backer(1);
    let mut endpoints = Endpoints::new();
    for (scheme, url) in [
        ("http", "http://h.example/"),
        ("https", "https://h.example/"),
        ("tcp", "tcp://h.example:5631"),
    ] {
        endpoints
            .process(&location(&by, scheme, url), &Log::new())
            .unwrap();
    }
    assert_eq!(
        Client::place(&endpoints, &by.public_key())
            .unwrap()
            .as_deref(),
        Some("https://h.example/")
    );
}

/// A visit made over TCP, which must end within ten seconds.
async fn visited(visit: &Visit, url: &str) -> Answer {
    let client = client();
    tokio::time::timeout(Duration::from_secs(10), client.visit_at(visit, url))
        .await
        .expect("the visit ends")
}

/// A visit of the inception of `signer(1)`, with one witness, `backer(0)`.
fn visit_of_inception() -> Visit {
    Visit {
        witness: backer(0).public_key(),
        message: inception(1, &[backer(0).public_key()], 1),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_receipt_sent_over_tcp_is_taken_without_an_answer() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("tcp://{}", listener.local_addr().unwrap());
    let event = visit_of_inception().message.event;
    let rct = event::receipt(event.pre(), 0, event.said()).unwrap();
    let visit = Visit {
        witness: backer(0).public_key(),
        message: Message::new(rct, vec![]),
    };
    assert_eq!(visited(&visit, &url).await, Answer::Taken);
    drop(listener);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_event_sent_over_tcp_is_answered_only_by_a_receipt_of_it() {
    let visit = visit_of_inception();
    let event = &visit.message.event;
    let receipt = Message::new(
        event::receipt(event.pre(), 0, event.said()).unwrap(),
        vec![],
    );
    let other = inception(3, &[backer(0).public_key()], 1).event;
    let other_receipt = Message::new(
        event::receipt(other.pre(), 0, other.said()).unwrap(),
        vec![],
    );

    // The event sent back, and a receipt of another event: neither is its receipt.
    let wrong = [
        visit.message.encode_bytes().unwrap(),
        other_receipt.encode_bytes().unwrap(),
    ]
    .concat();
    let address = served_tcp(Streams::new(move |_| wrong.clone())).await;
    let answer = visited(&visit, &format!("tcp://{address}")).await;
    assert_eq!(answer, Answer::Silent);

    // The event sent back ahead of its receipt, as keripy sends its own inception.
    let right = [
        visit.message.encode_bytes().unwrap(),
        receipt.encode_bytes().unwrap(),
    ]
    .concat();
    let address = served_tcp(Streams::new(move |_| right.clone())).await;
    let answer = visited(&visit, &format!("tcp://{address}")).await;
    let Answer::Receipt(given) = answer else {
        panic!("the witness answers with its receipt: {answer:?}")
    };
    assert_eq!(
        (given.event.ilk(), given.event.said()),
        ("rct", receipt.event.said())
    );
}

/// A registrar's answer to `GET /ledger`, signed by `backer(0)` whatever it says.
struct Forger {
    body: Mutex<Vec<u8>>,
}

impl Handler for Forger {
    fn request(&self, _: Request) -> Response {
        let body = self.body.lock().unwrap().clone();
        Response {
            status: 200,
            headers: vec![(LEDGER_SIGNATURE.into(), backer(0).sign_qb64(&body))],
            body,
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ledger_answer_counts_only_where_it_names_the_registrar_and_the_entry() {
    let registrar = backer(0).public_key();
    let forger = Arc::new(Forger {
        body: Mutex::new(Vec::new()),
    });
    let url = served(forger.clone()).await;
    let entry = Entry {
        pre: "EPre".into(),
        sn: 10,
        said: "EDigest".into(),
    };
    let client = client();
    let answer = |r: &str, i: &str, s: &str, d: &str, last: bool| {
        let body = json!({ "r": r, "i": i, "s": s, "d": d, "ref": "7", "final": last });
        *forger.body.lock().unwrap() = body.to_string().into_bytes();
        let entry = entry.clone();
        let (client, url, registrar) = (client.clone(), url.clone(), registrar.clone());
        async move { client.ledger(&url, &registrar, &entry).await }
    };
    let r = registrar.as_str();
    let found = answer(r, "EPre", "a", "EDigest", true).await;
    assert_eq!(found.unwrap(), Found::Final("7".into()));
    let found = answer(r, "EPre", "a", "EDigest", false).await;
    assert_eq!(found.unwrap(), Found::Pending("7".into()));
    let other = backer(1).public_key();
    for (r, i, s, d) in [
        (other.as_str(), "EPre", "a", "EDigest"),
        (r, "EOther", "a", "EDigest"),
        (r, "EPre", "10", "EDigest"),
        (r, "EPre", "a", "EOther"),
    ] {
        let refused = answer(r, i, s, d, true).await.unwrap_err();
        assert_eq!(
            refused.0, "the ledger answer is for another registrar or another entry",
            "{r} {i} {s} {d}"
        );
    }
    // Signed by a key that is not the registrar's.
    let found = client.ledger(&url, &other, &entry).await.unwrap_err();
    assert_eq!(found.0, "the ledger answer is not signed by the registrar");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_carries_its_own_host_and_length_whatever_its_headers_say() {
    let recorder = Recorder::new(204);
    let url = served(recorder.clone()).await;
    let host = url.trim_start_matches("http://").trim_end_matches('/');
    let request = Request {
        method: "POST".into(),
        path: "/".into(),
        headers: vec![
            ("Host".into(), "elsewhere.example".into()),
            ("Content-Length".into(), "999".into()),
            ("X-Kept".into(), "yes".into()),
        ],
        body: b"abc".to_vec(),
    };
    let response = client().send(&url, &request).await.unwrap();
    assert_eq!(response.status, 204);
    let seen = recorder.seen();
    assert_eq!(seen.len(), 1);
    let values = |name: &str| -> Vec<String> {
        seen[0]
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .collect()
    };
    assert_eq!(values("Host"), [host]);
    assert_eq!(values("Content-Length"), ["3"]);
    assert_eq!(values("X-Kept"), ["yes"]);
    assert_eq!(seen[0].body, b"abc");
}

// Mutants of openkeri-net/src that no test can catch, and why (cargo-mutants 27.1.0, 20 December 2026; line numbers at main 24c4b1a).
//
// - server.rs 40:9 `Handler::stream` with `vec![]`: the default body is `Vec::new()`, the same
//   empty vector.
// - host.rs 104:9 `<impl Service for Registrar>::stream` with `vec![]`: as above, the body is
//   `Vec::new()`.

/// A key that is out of reach.
struct Away(Signer);

impl keys::Sign for Away {
    fn public_key(&self) -> String {
        self.0.public_key()
    }
    fn sign(&self, _: &[u8]) -> openkeri::Result<Vec<u8>> {
        Err(openkeri::Error("the key service timed out".into()))
    }
}

#[test]
fn a_registrar_host_whose_key_does_not_sign_gives_no_ledger_answer() {
    let registrar = Registrar::new(&backer(0).public_key()).unwrap();
    let host = Host::new(registrar, Endpoints::new());
    let ledger = Box::new(ledger::Memory::new());
    let host = RegistrarHost::new(host, Away(backer(0)), ledger).unwrap();
    let entry = host.host().with(|registrar, _| {
        match registrar.register(registered(1), Source::Local).unwrap() {
            Registered::Anchor(entry) => entry,
            other => panic!("the registrar backs the event: {other:?}"),
        }
    });
    // What it writes on its ledger needs no signature of its own.
    assert_eq!(host.settle(), 1);
    let path = format!("/ledger?pre={}&sn=0&said={}", entry.pre, entry.said);
    let response = host.request(Request::get(&path));
    assert_eq!(response.status, 503);
    assert!(response.header(LEDGER_SIGNATURE).is_none());
    assert!(response.reason().contains("timed out"));
}
